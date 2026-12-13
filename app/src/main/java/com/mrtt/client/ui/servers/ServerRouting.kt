package com.mrtt.client.ui

import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.DragHandle
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.mrtt.client.GeoDatabases
import com.mrtt.client.GeoKind
import com.mrtt.client.ManagedServer
import com.mrtt.client.PeerAddress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.IDN
import java.util.Locale
import java.util.UUID

private const val ROUTING_ENTRY = "entry"
private const val ROUTING_BLOCK = "block"
private val ipv4Shape = Regex("[0-9.]+(?:/[0-9]+)?(?:-[0-9.]+)?")
private val routingHostname = Regex("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

private val routingZone = Regex("[a-z]{2,63}|xn--[a-z0-9][a-z0-9-]{0,57}[a-z0-9]")

internal fun compileRoutingSelector(selector: String): Pair<String, Boolean> {
    val exact = selector.startsWith("full:")
    val host = selector.removePrefix("full:").removePrefix("domain:").removePrefix("*.")
    if (selector.matches(ipv4Shape)) return selector to true
    require(':' !in host) { "Неизвестный тип правила или IPv6-адрес: $selector" }
    val ascii = runCatching { IDN.toASCII(host.removeSuffix("."), IDN.USE_STD3_ASCII_RULES) }
        .getOrDefault("").lowercase(Locale.ROOT)
    val zone = (selector.startsWith("*.") || selector.startsWith("domain:")) && routingZone.matches(ascii)
    require(ascii.length <= 253 && (routingHostname.matches(ascii) || zone)) { "Некорректный домен: $selector" }
    return (if (exact) ascii else "*.$ascii") to false
}

internal data class NodeRoute(val selectors: List<String>, val exit: String, val key: UUID = UUID.randomUUID())
internal data class NodeRoutingProfile(val id: String, val name: String, val rules: List<NodeRoute>)

private fun JSONArray?.values(): List<String> = this?.let { values -> List(values.length(), values::getString) }.orEmpty()

internal fun parseNodeRouting(profiles: JSONArray?): List<NodeRoutingProfile> {
    if (profiles == null) return emptyList()
    return List(profiles.length()) { index ->
        val profile = profiles.getJSONObject(index)
        val rules = profile.optJSONArray("rules") ?: JSONArray()
        NodeRoutingProfile(profile.getString("id"), profile.getString("name"), List(rules.length()) { ruleIndex ->
            val route = rules.getJSONObject(ruleIndex)
            NodeRoute(route.optJSONArray("selectors").values(), route.getString("exit"))
        })
    }
}

@Composable
internal fun ServerRoutingSection(server: ManagedServer, servers: List<ManagedServer>) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var state by remember(server.id) { mutableStateOf<ExitState?>(null) }
    var editing by remember(server.id) { mutableStateOf<NodeRoutingProfile?>(null) }
    var message by remember(server.id) { mutableStateOf("") }
    var busy by remember(server.id) { mutableStateOf(false) }
    val targets = servers.filter { it.id != server.id && it.adminCertPin.isNotBlank() &&
        !PeerAddress.host(it.ip).equals(PeerAddress.host(server.ip), true) }
    var remoteWarps by remember(server.id) { mutableStateOf<List<Pair<ManagedServer, ServerExit>>>(emptyList()) }
    fun perform(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        message = ""
        scope.launch {
            try {
                block()
                state = loadExits(context, server, emptyList())
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { message = e.message ?: "Не удалось обновить маршрутизацию" }
            finally { busy = false }
        }
    }
    LaunchedEffect(server.id) { perform {} }
    LaunchedEffect(server.id, targets) {
        remoteWarps = coroutineScope {
            targets.map { node ->
                async {
                    try {
                        loadExits(context, node, emptyList()).exits.filter { it.kind == "warp" }.map { node to it }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        emptyList()
                    }
                }
            }.awaitAll().flatten()
        }
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        AppSectionCard(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Профили маршрутизации", style = MaterialTheme.typography.titleMedium)
            if (state == null && busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            state?.let { data ->
                if (data.routingProfiles.isEmpty()) Text("Профилей пока нет", color = MaterialTheme.colorScheme.onSurfaceVariant)
                data.routingProfiles.forEach { profile ->
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(profile.name, style = MaterialTheme.typography.bodyLarge)
                            Text("Правил · ${profile.rules.size}", style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(enabled = !busy, onClick = { editing = profile }) {
                            Icon(Icons.Filled.Edit, "Редактировать ${profile.name}")
                        }
                    }
                }
                if (!data.supportsNodeRouting) {
                    Text("Обновите MRTT на VPS, чтобы сохранять профили маршрутизации.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                OutlinedButton(enabled = !busy && data.supportsNodeRouting, onClick = {
                    editing = NodeRoutingProfile(UUID.randomUUID().toString().take(8), "", emptyList())
                }) { Text("Создать профиль") }
            }
            if (editing == null && message.isNotBlank()) {
                Text(message, color = MaterialTheme.colorScheme.error)
                if (state == null) TextButton(onClick = { perform {} }) { Text("Повторить") }
            }
        }
    }

    val data = state
    val profile = editing
    if (data != null && profile != null) {
        val existing = data.routingProfiles.any { it.id == profile.id }
        val pendingWarps = remoteWarps.filter { (node, warp) ->
            data.exits.none { it.remoteId == warp.id && it.host.equals(PeerAddress.host(node.ip), true) }
        }.associateBy { (node, warp) -> "warp:${node.id}:${warp.id}" }
        val options = listOf(
            EXIT_DIRECT to "Выход подключения",
            ROUTING_ENTRY to "Входная нода [${server.ip}]",
            ROUTING_BLOCK to "Блокировать",
        ) +
            data.exits.map { it.id to it.label } +
            targets.filter { node -> data.exits.none { it.kind.isEmpty() && it.host.equals(PeerAddress.host(node.ip), true) } }
                .map { "node:${it.id}" to "${it.name.ifBlank { "VPS" }} [${it.ip}]" } +
            pendingWarps.map { (id, remote) -> id to "WARP MASQUE · ${remote.first.name.ifBlank { "VPS" }} [${remote.first.ip}]" }
        RoutingProfileDialog(profile, options, existing, busy, message, { editing = null }, {
            perform {
                deleteNodeRouting(context, server, profile.id)
                editing = null
            }
        }) { changed ->
            perform {
                val databases = GeoDatabases(context)
                val compiled = withContext(Dispatchers.IO) {
                    changed.rules.map { rule ->
                        val networks = linkedSetOf<String>()
                        val domains = linkedSetOf<String>()
                        for (selector in rule.selectors) when (GeoDatabases.kindOf(selector)) {
                            GeoKind.IP -> networks.addAll(databases.entries(selector, 20_000))
                            GeoKind.SITE -> domains.addAll(databases.entries(selector, 20_000))
                            null -> {
                                val (value, network) = compileRoutingSelector(selector)
                                if (network) networks += value else domains += value
                            }
                        }
                        require(networks.size + domains.size <= 20_000) {
                            "В правиле больше 20 000 записей. Разделите категории на несколько правил."
                        }
                        JSONObject().put("selectors", JSONArray(rule.selectors))
                            .put("networks", JSONArray(networks.toList())).put("domains", JSONArray(domains.toList()))
                    }
                }
                val newExits = mutableMapOf<String, String>()
                for (id in changed.rules.map { it.exit }.distinct().filter { it.startsWith("node:") }) {
                    val node = targets.single { it.id == id.removePrefix("node:") }
                    addExit(context, server, node)
                    newExits[id] = loadExits(context, server, emptyList()).exits
                        .single { it.kind.isEmpty() && it.host.equals(PeerAddress.host(node.ip), true) }.id
                }
                for (id in changed.rules.map { it.exit }.distinct().filter { it.startsWith("warp:") }) {
                    val (node, warp) = pendingWarps.getValue(id)
                    addRemoteWarp(context, server, node, warp)
                    newExits[id] = loadExits(context, server, emptyList()).exits
                        .single { it.remoteId == warp.id && it.host.equals(PeerAddress.host(node.ip), true) }.id
                }
                for ((index, entry) in compiled.withIndex()) {
                    val exit = changed.rules[index].exit
                    entry.put("exit", newExits[exit] ?: exit)
                }
                saveNodeRouting(context, server, JSONObject().put("id", changed.id).put("name", changed.name)
                    .put("rules", JSONArray(compiled)))
                editing = null
            }
        }
    }
}

@Composable
private fun RoutingProfileDialog(
    profile: NodeRoutingProfile,
    options: List<Pair<String, String>>,
    existing: Boolean,
    busy: Boolean,
    message: String,
    onClose: () -> Unit,
    onDelete: () -> Unit,
    onSave: (NodeRoutingProfile) -> Unit,
) {
    var name by remember(profile.id) { mutableStateOf(profile.name) }
    var rules by remember(profile.id) { mutableStateOf(profile.rules) }
    var selected by remember(profile.id) { mutableStateOf<NodeRoute?>(null) }
    var deleting by remember { mutableStateOf(false) }
    fun move(key: UUID, direction: Int): Boolean {
        val from = rules.indexOfFirst { it.key == key }
        val to = from + direction
        if (from !in rules.indices || to !in rules.indices) return false
        rules = rules.toMutableList().apply { add(to, removeAt(from)) }
        return true
    }
    MrttDialog(onDismissRequest = { if (!busy) onClose() }, title = {
        Text(if (existing) "Профиль маршрутизации" else "Новый профиль маршрутизации")
    }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(name, { name = it.take(64) }, enabled = !busy, label = { Text("Название") },
                modifier = Modifier.fillMaxWidth(), singleLine = true)
            Text("Верхнее совпавшее правило имеет приоритет. «Выход подключения» использует выход профиля, включая выход каскада.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            rules.forEach { rule ->
                key(rule.key) {
                    HorizontalDivider()
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.DragHandle, "Перетащить правило",
                            Modifier.size(44.dp).padding(10.dp).semantics {
                                customActions = listOf(
                                    CustomAccessibilityAction("Выше") { move(rule.key, -1) },
                                    CustomAccessibilityAction("Ниже") { move(rule.key, 1) },
                                )
                            }.pointerInput(rule.key, busy) {
                                if (busy) return@pointerInput
                                var shift = 0f
                                val step = 60.dp.toPx()
                                detectVerticalDragGestures(onDragStart = { shift = 0f }) { change, distance ->
                                    change.consume()
                                    shift += distance
                                    if (shift > step && move(rule.key, 1)) shift -= step
                                    if (shift < -step && move(rule.key, -1)) shift += step
                                }
                            })
                        Column(Modifier.weight(1f)) {
                            Text(rule.selectors.joinToString(", "), maxLines = 2,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                            Text(options.firstOrNull { it.first == rule.exit }?.second ?: "Выход подключения",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(enabled = !busy, onClick = { selected = rule }) {
                            Icon(Icons.Filled.Edit, "Редактировать правило")
                        }
                        IconButton(enabled = !busy, onClick = { rules = rules.filterNot { it.key == rule.key } }) {
                            Icon(Icons.Filled.DeleteOutline, "Убрать правило")
                        }
                    }
                }
            }
            TextButton(enabled = !busy && rules.size < 64, onClick = { selected = NodeRoute(emptyList(), EXIT_DIRECT) }) {
                Text("Добавить правило")
            }
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (message.isNotBlank()) Text(message, color = MaterialTheme.colorScheme.error)
            if (existing) TextButton(enabled = !busy, onClick = { deleting = true }) {
                Text("Удалить профиль", color = MaterialTheme.colorScheme.error)
            }
        }
    }, confirmButton = {
        Button(enabled = !busy && name.isNotBlank(),
            onClick = { onSave(profile.copy(name = name.trim(), rules = rules)) }) { Text("Сохранить") }
    }, dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text("Закрыть") } })

    selected?.let { rule ->
        var selectors by remember(rule.key) { mutableStateOf(rule.selectors.joinToString("\n")) }
        var exit by remember(rule.key) { mutableStateOf(rule.exit) }
        val values = selectors.lowercase(Locale.ROOT).split(Regex("[\\s,]+")).filter(String::isNotBlank).distinct()
        val current = selectors.substringAfterLast('\n').trim()
        MrttDialog(onDismissRequest = { selected = null }, title = { Text("Правило маршрутизации") }, text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                MrttChoice("Выход", exit, options) { exit = it }
                OutlinedTextField(selectors, { selectors = it.take(4096) }, Modifier.fillMaxWidth(),
                    label = { Text("Домены, адреса и геокатегории") },
                    placeholder = { Text("2ip.io, geosite:youtube\ngeoip:ru, 1.1.1.1, 192.0.2.0/24") }, minLines = 3)
                GeoRuleSuggestions(current) { suggestion ->
                    selectors = selectors.substringBeforeLast('\n', "").let {
                        if (it.isBlank()) suggestion + "\n" else "$it\n$suggestion\n"
                    }
                }
            }
        }, confirmButton = {
            Button(enabled = values.size in 1..64, onClick = {
                val updated = rule.copy(selectors = values, exit = exit)
                rules = if (rules.any { it.key == rule.key }) rules.map { if (it.key == rule.key) updated else it }
                    else rules + updated
                selected = null
            }) { Text("Применить") }
        }, dismissButton = { TextButton(onClick = { selected = null }) { Text("Отмена") } })
    }
    if (deleting) MrttDialog(onDismissRequest = { deleting = false }, title = { Text("Удалить профиль маршрутизации?") },
        text = { Text("Подключения с профилем «${profile.name}» продолжат использовать свой обычный выход.") },
        confirmButton = { Button(onClick = { deleting = false; onDelete() }) { Text("Удалить") } },
        dismissButton = { TextButton(onClick = { deleting = false }) { Text("Отмена") } })
}
