package com.mrtt.client

import android.content.Context
import android.util.AtomicFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URL
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.UUID

internal enum class GeoKind(val label: String, val prefix: String) {
    IP("GeoIP", "geoip"), SITE("GeoSite", "geosite")
}

internal data class GeoSource(
    val id: String,
    val name: String,
    val kind: GeoKind,
    val url: String,
    val builtIn: Boolean = false,
)

internal class GeoDatabases(context: Context) {
    private val app = context.applicationContext
    private val root = File(app.filesDir, "geo")
    private val preferences = app.getSharedPreferences("geo_sources", Context.MODE_PRIVATE)

    fun sources(): List<GeoSource> {
        val items = JSONArray(preferences.getString("custom", "[]"))
        return defaults + List(items.length()) { index ->
            val item = items.getJSONObject(index)
            GeoSource(item.getString("id"), item.getString("name"), GeoKind.valueOf(item.getString("kind")), item.getString("url"))
        }
    }

    private fun file(source: GeoSource) = File(root, "${source.id}.dat")

    fun installed(source: GeoSource) = file(source).isFile

    fun lastChecked(source: GeoSource): Long = preferences.getLong("checked:${source.id}", 0L)

    suspend fun add(name: String, kind: GeoKind, url: String, progress: (Float?) -> Unit): GeoSource = withContext(Dispatchers.IO) {
        val address = URL(url.trim())
        require(address.protocol == "https" && address.userInfo == null &&
            address.host.lowercase() in setOf("github.com", "raw.githubusercontent.com")) {
            "Укажите прямую HTTPS-ссылку на .dat в GitHub"
        }
        check(name.isNotBlank())
        val source = GeoSource(UUID.randomUUID().toString(), name.trim(), kind, address.toExternalForm())
        mutations.withLock {
            download(source, progress)
            writeCustom(sources().filterNot { it.builtIn } + source)
        }
        source
    }

    suspend fun update(source: GeoSource, progress: (Float?) -> Unit = {}) = withContext(Dispatchers.IO) {
        mutations.withLock {
            check(sources().any { it.id == source.id })
            download(source, progress)
        }
    }

    suspend fun remove(source: GeoSource) = withContext(Dispatchers.IO) {
        mutations.withLock {
            require(!source.builtIn)
            writeCustom(sources().filterNot { it.builtIn || it.id == source.id })
            AtomicFile(file(source)).delete()
            preferences.edit().remove("version:${source.id}").remove("checked:${source.id}").apply()
        }
    }

    private fun writeCustom(entries: List<GeoSource>) {
        val arr = JSONArray()
        for (entry in entries) arr.put(JSONObject().put("id", entry.id).put("name", entry.name)
            .put("kind", entry.kind.name).put("url", entry.url))
        check(preferences.edit().putString("custom", arr.toString()).commit())
    }

    suspend fun installMissingDefaults(progress: (Float?) -> Unit = {}) = withContext(Dispatchers.IO) {
        val failures = mutableListOf<String>()
        for (source in defaults) {
            if (installed(source)) continue
            try {
                mutations.withLock { if (!installed(source)) download(source, progress) }
            } catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { failures += "${source.name} ${source.kind.label}" }
        }
        check(failures.isEmpty()) { "Не удалось загрузить: ${failures.joinToString()}" }
    }

    private suspend fun download(source: GeoSource, progress: (Float?) -> Unit) {
        progress(null)
        root.mkdirs()
        var target = URL(source.url)
        val connect = TunnelHttpConnection.route(MAX_BYTES)
        val installedFile = file(source)
        val atomic = AtomicFile(installedFile)
        val versionKey = "version:${source.id}"
        fun recordCheck(version: String?) {
            preferences.edit().putString(versionKey, version)
                .putLong("checked:${source.id}", System.currentTimeMillis()).apply()
        }
        val temp = File.createTempFile("geo-download-", ".dat", root)
        try {
            repeat(6) { hop ->
                require(target.protocol == "https" && target.userInfo == null &&
                    (target.host == "github.com" || target.host == "raw.githubusercontent.com" ||
                        target.host.endsWith(".githubusercontent.com"))) { "Недопустимый адрес геобазы" }
                val connection = connect(target).apply {
                    instanceFollowRedirects = false
                    connectTimeout = 12_000
                    readTimeout = 45_000
                }
                try {
                    val status = connection.responseCode
                    if (status in setOf(301, 302, 303, 307, 308)) {
                        check(hop < 5) { "Слишком много перенаправлений" }
                        target = URL(target, checkNotNull(connection.getHeaderField("Location")))
                    } else {
                        check(status in 200..299) { "HTTP $status" }
                        val version = connection.getHeaderField("ETag")?.let { "etag:$it" }
                            ?: connection.getHeaderField("Last-Modified")?.let { "modified:$it" }
                        val validator = version?.let { "${target.host}:$it" }
                        if (validator != null && installedFile.isFile && validator == preferences.getString(versionKey, null)) {
                            recordCheck(validator)
                            return
                        }
                        check(connection.contentLengthLong <= MAX_BYTES) { "Геобаза слишком большая" }
                        val expected = connection.contentLengthLong
                        var lastProgress = 0L
                        val copied = temp.outputStream().use { output ->
                            connection.inputStream.use { input ->
                                val buffer = ByteArray(16384)
                                var total = 0L
                                while (true) {
                                    currentCoroutineContext().ensureActive()
                                    val count = input.read(buffer)
                                    if (count < 0) break
                                    total += count
                                    check(total <= MAX_BYTES) { "Геобаза слишком большая" }
                                    output.write(buffer, 0, count)
                                    val now = android.os.SystemClock.elapsedRealtime()
                                    if (expected > 0 && now - lastProgress >= 100) {
                                        lastProgress = now
                                        progress((total.toFloat() / expected).coerceIn(0f, 1f))
                                    }
                                }
                                total
                            }
                        }
                        currentCoroutineContext().ensureActive()
                        check(expected < 0 || expected == copied) { "Геобаза загрузилась не полностью" }
                        if (installedFile.length() == copied && installedFile.isFile &&
                            temp.geoDigest().contentEquals(installedFile.geoDigest())) {
                            recordCheck(validator)
                            return
                        }
                        check(temp.mapGeo { GeoDat.tags(it) }.isNotEmpty()) { "Файл не содержит геокатегорий" }
                        currentCoroutineContext().ensureActive()
                        val output = atomic.startWrite()
                        try {
                            temp.inputStream().use { it.copyTo(output) }
                            atomic.finishWrite(output)
                        } catch (e: Exception) {
                            atomic.failWrite(output)
                            throw e
                        }
                        recordCheck(validator)
                        return
                    }
                } finally {
                    connection.disconnect()
                }
            }
        } finally {
            temp.delete()
        }
    }

    fun suggestions(prefix: String): List<String> = sources().asSequence().filter(::installed)
        .flatMap { source ->
            tags(source).asSequence().mapMany(source)
        }.filter { it.startsWith(prefix, ignoreCase = true) }.distinct().sorted().toList()

    private fun Sequence<String>.mapMany(source: GeoSource) = flatMap { tag ->
        sequenceOf("${source.kind.prefix}:$tag", "${source.kind.prefix}:${source.id}:$tag")
    }

    fun tags(source: GeoSource): Set<String> {
        val file = file(source)
        val stamp = file.lastModified()
        val key = file.absolutePath
        tagCache[key]?.takeIf { it.first == stamp }?.let { return it.second }
        return runCatching { file.mapGeo { GeoDat.tags(it) } }.getOrDefault(emptySet())
            .also { tagCache[key] = stamp to it }
    }

    fun entries(selector: String, limit: Int): List<String> {
        val parts = selector.lowercase().split(':')
        require(parts.size in 2..3)
        val kind = GeoKind.entries.first { it.prefix == parts.first() }
        val candidates = sources().filter { it.kind == kind && (parts.size == 2 || it.id == parts[1]) && installed(it) }
        check(candidates.isNotEmpty()) { "Сначала загрузите базу ${kind.label}" }
        for (source in candidates) {
            val result = file(source).mapGeo { GeoDat.entries(it, kind, parts.last(), limit) }
            if (result != null) return result
        }
        error("Нет категории $selector в установленных геобазах")
    }

    companion object {
        const val MAX_BYTES = 128 * 1024 * 1024
        private val mutations = Mutex()
        private val tagCache = java.util.concurrent.ConcurrentHashMap<String, Pair<Long, Set<String>>>()
        private val defaults = GeoKind.entries.flatMap { kind ->
            listOf(
                GeoSource("runetfreedom-${kind.prefix}", "Runetfreedom", kind,
                    "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/${kind.prefix}.dat", true),
                GeoSource("roscomvpn-${kind.prefix}", "RoscomVPN", kind,
                    "https://github.com/hydraponique/roscomvpn-${kind.prefix}/releases/latest/download/${kind.prefix}.dat", true),
            )
        }

        fun kindOf(rule: String): GeoKind? = GeoKind.entries.firstOrNull { rule.startsWith("${it.prefix}:", ignoreCase = true) }
    }
}

private fun File.geoDigest(): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    inputStream().use { input ->
        val buffer = ByteArray(16384)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            digest.update(buffer, 0, read)
        }
    }
    return digest.digest()
}

private fun <T> File.mapGeo(block: (ByteBuffer) -> T): T = inputStream().use { input ->
    check(length() in 1..GeoDatabases.MAX_BYTES.toLong()) { "Недопустимый размер геобазы" }
    block(input.channel.map(FileChannel.MapMode.READ_ONLY, 0, length()))
}

internal object GeoDat {
    private class Field(val number: Int, val value: Long, val start: Int, val length: Int)
    private fun fields(data: ByteBuffer, start: Int = 0, end: Int = data.limit()) = sequence {
        var index = start
        fun varint(): Long {
            var result = 0L
            for (shift in 0..63 step 7) {
                require(index < end) { "Повреждённая геобаза" }
                val byte = data[index++].toInt() and 255
                result = result or ((byte and 127).toLong() shl shift)
                if (byte < 128) return result
            }
            error("Повреждённая геобаза")
        }
        while (index < end) {
            val tag = varint()
            val number = (tag ushr 3).toInt()
            require(number > 0)
            when ((tag and 7).toInt()) {
                0 -> yield(Field(number, varint(), index, -1))
                2 -> {
                    val size = varint()
                    require(size >= 0 && size <= end - index) { "Повреждённая геобаза" }
                    val offset = index
                    index += size.toInt()
                    yield(Field(number, 0, offset, size.toInt()))
                }
                1, 5 -> {
                    index += if ((tag and 7) == 1L) 8 else 4
                    require(index <= end)
                }
                else -> error("Повреждённая геобаза")
            }
        }
    }

    private fun children(data: ByteBuffer, field: Field) = fields(data, field.start, field.start + field.length)
    private fun tag(data: ByteBuffer, entry: Field): String? =
        children(data, entry).firstOrNull { it.number == 1 && it.length in 1..128 }
            ?.let { text(data, it).lowercase() }
            ?.takeIf { it.matches(Regex("[a-z0-9_.-]+")) }

    private fun text(data: ByteBuffer, field: Field): String {
        val bytes = ByteArray(field.length)
        val buffer = data.duplicate()
        buffer.position(field.start)
        buffer.get(bytes)
        return String(bytes, Charsets.UTF_8)
    }

    fun tags(data: ByteArray) = tags(ByteBuffer.wrap(data))
    fun entries(data: ByteArray, kind: GeoKind, tag: String, limit: Int) = entries(ByteBuffer.wrap(data), kind, tag, limit)

    fun tags(data: ByteBuffer): Set<String> = fields(data).filter { it.number == 1 && it.length > 0 }
        .mapNotNull { tag(data, it) }.toSet()

    fun entries(data: ByteBuffer, kind: GeoKind, tag: String, limit: Int): List<String>? {
        val category = fields(data).firstOrNull { it.number == 1 && it.length > 0 && tag(data, it) == tag } ?: return null
        val results = linkedSetOf<String>()
        for (item in children(data, category)) {
            if (kind == GeoKind.IP && item.number == 3 && item.length == -1 && item.value == 1L) {
                error("Обратные категории GeoIP не поддерживаются")
            }
            if (item.number != 2 || item.length <= 0) continue
            val record = children(data, item).toList()
            val result = when (kind) {
                GeoKind.IP -> {
                    val ip = record.firstOrNull { it.number == 1 && it.length == 4 } ?: continue
                    val prefix = record.firstOrNull { it.number == 2 && it.length == -1 }?.value ?: 0L
                    if (prefix !in 0L..32L) continue
                    (ip.start until ip.start + 4).joinToString(".") { (data[it].toInt() and 255).toString() } + "/$prefix"
                }
                GeoKind.SITE -> {
                    val type = record.firstOrNull { it.number == 1 && it.length == -1 }?.value ?: 0L
                    if (type != 2L && type != 3L) continue
                    val domain = record.firstOrNull { it.number == 2 && it.length in 1..253 } ?: continue
                    val host = text(data, domain)
                    if (type == 2L) "*.$host" else host
                }
            }
            results += result
            check(results.size <= limit) { "Категория $tag содержит больше $limit записей" }
        }
        check(results.isNotEmpty()) { "В категории $tag нет поддерживаемых записей" }
        return results.toList()
    }
}
