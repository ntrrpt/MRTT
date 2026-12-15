package com.mrtt.client

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.*
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.TimeUnit

internal class PersonalMax(context: Context) {
    private val app = context.applicationContext
    private val values = app.getSharedPreferences("personal_max", Context.MODE_PRIVATE)
    private val secrets = SecureStringStore(app)

    fun group(): String? = load()?.optString("group_id")?.takeIf(String::isNotBlank)

    suspend fun bind(account: JSONObject) = mutex.withLock {
        require(account.getString("group_id").matches(Regex("-?[0-9]{1,63}")))
        save(account)
    }

    private fun load(): JSONObject? = values.getString("session", null)?.let {
        JSONObject(checkNotNull(secrets.decrypt(it)) { "Привяжите MAX повторно" })
    }

    private fun save(account: JSONObject) {
        check(values.edit().putString("session", secrets.encrypt(account.toString())).commit()) { "Не удалось сохранить MAX" }
    }

    suspend fun credentials(): VkTurnCreds = mutex.withLock {
        withContext(Dispatchers.IO) {
            val account = checkNotNull(load()) { "Привяжите свой аккаунт MAX" }
            val authorization = authorize(account)
            val device = account.getString("device_id")
            val data = JSONObject().put("auth_token", authorization).put("client_type", "SDK_JS")
                .put("client_version", "1.1").put("device_id", device).put("version", 3)
            val key = retry { calls("auth.anonymLogin", "session_data" to data.toString()) }.getString("session_key")
            var conversation = account.optString("conversation_id")
            fun createCall(): String {
                val id = UUID.randomUUID().toString()
                val payload = JSONObject().put("chat_id", account.getString("group_id")).put("is_video", false)
                // MAX часто отвечает на startConversation ошибкой (1114), но TURN по своему id выдаёт.
                val started = runCatching {
                    calls("vchat.startConversation", "session_key" to key, "conversationId" to id,
                        "isVideo" to "false", "protocolVersion" to "5", "payload" to payload.toString())
                }.getOrNull() ?: return id
                return started.optString("id").takeIf { it.length == 36 }
                    ?: started.optString("conversationId").takeIf { it.length == 36 } ?: id
            }
            if (conversation.isBlank()) conversation = createCall()
            val response = try {
                calls("vchat.getConversationParams", "session_key" to key, "conversationId" to conversation)
            } catch (_: CallGone) {
                conversation = createCall()
                calls("vchat.getConversationParams", "session_key" to key, "conversationId" to conversation)
            }
            val candidates = buildList {
                response.optJSONObject("turn_server")?.let(::add)
                for (field in listOf("turn_servers", "iceServers")) {
                    val array = response.optJSONArray(field) ?: continue
                    for (i in 0 until array.length()) array.optJSONObject(i)?.let(::add)
                }
            }
            val result = checkNotNull(candidates.firstNotNullOfOrNull { turn ->
                val user = turn.optString("username")
                val password = turn.optString("credential").ifBlank { turn.optString("password") }
                val urls = when (val value = turn.opt("urls")) {
                    is JSONArray -> (0 until value.length()).map { value.optString(it) }
                    is String -> listOf(value)
                    else -> listOf(turn.optString("url"))
                }.map(String::trim).filter { it.startsWith("turn:") || it.startsWith("turns:") }.take(8)
                VkTurnCreds(user, password, urls).takeIf { user.isNotBlank() && password.isNotBlank() && urls.isNotEmpty() }
            }) { "MAX не выдал TURN" }
            if (account.optString("conversation_id") != conversation) save(account.put("conversation_id", conversation))
            result
        }
    }

    /**
     * Вход в MAX, как у web.max.ru: двоичные кадры с msgpack (см. [MaxFrames]),
     * INIT (6) с профилем веб-клиента, LOGIN (19) сохранённым токеном, затем
     * токен звонков (158). Сессия привязана к deviceId из окна входа.
     */
    private suspend fun authorize(account: JSONObject): String = withTimeoutOrNull(15_000) {
        val messages = Channel<ByteArray>(32)
        val socket = http.newWebSocket(Request.Builder().url("wss://api.oneme.ru/websocket")
            .header("Origin", "https://web.max.ru").header("User-Agent", DESKTOP_AGENT).build(), object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                    // Уведомления сервера (cmd 0) — сообщения, набор текста, статусы
                    // в чатах аккаунта. Когда пользователь пишет в MAX, их много;
                    // в очередь ответов они не попадают и не могут её переполнить.
                    if (bytes.size >= 10 && bytes[0].toInt() == 10 && bytes[1].toInt() == MaxFrames.CMD_PUSH) return
                    if (bytes.size > 4 shl 20 || messages.trySend(bytes.toByteArray()).isFailure) {
                        messages.close(IllegalStateException("Некорректный ответ MAX"))
                        webSocket.cancel()
                    }
                }
                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    messages.close(IllegalStateException("MAX недоступен"))
                }
                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { messages.close() }
            })
        try {
            var seq = 0
            suspend fun exchange(op: Int, payload: Map<String, Any?>): Map<String, Any?> {
                val id = ++seq
                check(socket.send(MaxFrames.encode(id, op, payload).toByteString())) { "MAX разорвал соединение" }
                repeat(64) {
                    val raw = messages.receive()
                    val head = MaxFrames.header(raw) ?: return@repeat
                    // Чужой кадр (не наш seq/opcode) не разбираем: его тело может
                    // быть в неподдерживаемом сжатии, но к запросу оно не относится.
                    if (head.seq != id || head.opcode != op || head.cmd == MaxFrames.CMD_PUSH) return@repeat
                    val answer = MaxFrames.decode(raw)
                    if (answer.cmd == 3) {
                        val name = answer.payload["error"]?.toString().orEmpty()
                        check(name.isNotBlank() && !name.startsWith("login.")) { "MAX отклонил сессию. Привяжите аккаунт повторно." }
                        error("MAX отказал: $name")
                    }
                    if (answer.cmd == 1) return answer.payload
                }
                error("MAX не ответил на запрос")
            }
            exchange(6, mapOf("userAgent" to WEB_AGENT, "deviceId" to account.getString("device_id"),
                "clientSessionId" to System.currentTimeMillis()))
            val reply = exchange(19, mapOf("token" to account.getString("token"), "interactive" to true, "chatsCount" to 0,
                "chatsSync" to 0, "contactsSync" to 0, "presenceSync" to 0, "draftsSync" to 0))
            @Suppress("UNCHECKED_CAST")
            val updated = ((reply["tokenAttrs"] as? Map<String, Any?>)?.get("LOGIN") as? Map<String, Any?>)?.get("token") as? String
                ?: reply["token"] as? String
            if (!updated.isNullOrBlank() && updated != account.getString("token")) save(account.put("token", updated))
            val token = exchange(158, emptyMap())["token"] as? String
            check(!token.isNullOrBlank() && token != account.getString("token")) { "MAX не выдал токен звонка" }
            token
        } finally { socket.cancel(); messages.cancel() }
    } ?: error("MAX не ответил вовремя")

    private fun calls(method: String, vararg fields: Pair<String, String>): JSONObject {
        val body = FormBody.Builder().add("method", method).add("format", "JSON").add("application_key", "CNHIJPLGDIHBABABA")
        fields.forEach { (key, value) -> body.add(key, value) }
        val request = Request.Builder().url("https://calls.okcdn.ru/fb.do").header("Origin", "https://web.max.ru")
            .post(body.build()).build()
        return http.newCall(request).execute().use { response ->
            check(response.isSuccessful) { "Сервис звонков MAX недоступен" }
            val source = checkNotNull(response.body).source()
            check(!source.request(1_048_577)) { "Слишком большой ответ MAX" }
            val json = JSONObject(source.readUtf8())
            // Ошибка Calls приходит плоской или вложенной: {"error":{"error_code":300,"error_msg":"...not.found..."}}.
            val nested = json.optJSONObject("error")
            val code = nested?.optString("error_code") ?: json.optString("error_code")
            val message = nested?.optString("error_msg") ?: json.optString("error_msg")
            if (method == "vchat.getConversationParams" && (code == "951" || code == "300" && "not.found" in message)) throw CallGone()
            check(nested == null && listOf("error", "error_code", "error_msg").all { json.optString(it) in listOf("", "null", "false", "0") }) {
                "MAX отклонил операцию звонка. Проверьте группу и сессию."
            }
            json
        }
    }

    private fun <T> retry(block: () -> T): T {
        repeat(2) { attempt -> runCatching(block).onSuccess { return it }; Thread.sleep(250L * (attempt + 1)) }
        return block()
    }

    private class CallGone : Exception()
    companion object {
        const val TURN_KEY = "personal-max"
        private const val DESKTOP_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"
        /** Профиль веб-клиента в INIT, как его шлёт web.max.ru; сессия привязана только к deviceId. */
        private val WEB_AGENT = mapOf("deviceType" to "WEB", "pushDeviceType" to "WEBPUSH", "locale" to "ru",
            "deviceLocale" to "ru", "osVersion" to "Windows", "deviceName" to "Chrome", "headerUserAgent" to DESKTOP_AGENT,
            "isPwa" to false, "appVersion" to "26.12.1", "screen" to "1080x1920 1.0x", "timezone" to "Europe/Moscow")
        const val MAX_WORKERS = 100
        private val mutex = Mutex()
        private val http = OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
            .connectTimeout(8, TimeUnit.SECONDS).callTimeout(10, TimeUnit.SECONDS).build()
    }
}
