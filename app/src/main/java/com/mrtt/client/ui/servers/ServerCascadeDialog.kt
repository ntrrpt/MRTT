package com.mrtt.client.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.ui.Alignment
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mrtt.client.ManagedServer
import com.mrtt.client.AdminApiClient
import com.mrtt.client.PeerAddress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun ServerCascadeDialog(entry: ManagedServer, servers: List<ManagedServer>, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var exit by remember { mutableStateOf<ManagedServer?>(null) }
    var endpoint by remember { mutableStateOf("") }
    var configured by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    fun apply(action: String) {
        val selected = exit
        busy = true
        scope.launch {
            try {
                val status = withContext(Dispatchers.IO) {
                    val script = context.assets.open("cascade-deploy.sh").bufferedReader().use { it.readText() }
                    fun quoted(value: String) = "'" + value.replace("'", "'\"'\"'") + "'"
                    ManagedServerSSH.connect(context, entry).use { ssh ->
                        val command = "bash -c ${quoted(script)} mrtt-cascade"
                        // Доступ, с которым каскад сейчас ходит на выход: после замены
                        // или выключения его надо отозвать, иначе на выходном VPS
                        // копятся годовые доступы от каждой установки.
                        if (action != "install" && action != "remove") return@use ssh.runRoot("$command $action")
                        val previous = readCascadeAccess(ssh)
                        if (action == "remove") {
                            val result = ssh.runRoot("$command remove")
                            revokeCascadeAccess(previous, servers)
                            return@use result
                        }
                        val target = requireNotNull(selected)
                        val peer = requireNotNull(cascadePeer(target)) { "Некорректный адрес выходного VPS" }
                        require(!PeerAddress.host(target.ip).removeSurrounding("[", "]")
                            .equals(PeerAddress.host(entry.ip).removeSurrounding("[", "]"), ignoreCase = true))
                        val port = if (target.manualPortsEnabled) target.dtlsPort else 56000
                        ManagedServerSSH.connect(context, target).use {
                            it.runRoot("systemctl is-active --quiet mrtt && ip link show mrttraw0 >/dev/null && " +
                                // В Docker порт держит процесс контейнера mrtt-server, а не клиент docker из службы.
                                "pid=\$(docker inspect -f '{{.State.Pid}}' mrtt-server 2>/dev/null || systemctl show -p MainPID --value mrtt) && " +
                                "ss -H -lunp 'sport = :$port' | grep -Fq \"pid=\$pid,\" && " +
                                "test ! -f /etc/systemd/system/mrtt-cascade.service")
                        }
                        val architecture = when (ssh.runRoot("uname -m")) {
                            "x86_64" -> "amd64"
                            "aarch64", "arm64" -> "arm64"
                            "armv7l", "armv8l" -> "armv7"
                            else -> error("Архитектура входного VPS не поддерживается")
                        }
                        val stage = ssh.runRoot("umask 077; mktemp -d /etc/.mrtt-cascade.XXXXXXXX")
                        check(stage.matches(Regex("/etc/\\.mrtt-cascade\\.[A-Za-z0-9]{8}")))
                        try {
                            val binary = context.assets.open("cascade-linux-$architecture").use { it.readBytes() }
                            ssh.runRoot("umask 077; cat > '$stage/client'; chmod 700 '$stage/client'", binary, 180_000)
                            val route = context.assets.open("cascade.sh").use { it.readBytes() }
                            ssh.runRoot("umask 077; cat > '$stage/route'; chmod 700 '$stage/route'", route)
                            AdminApiClient.configureServer(target.ip, target.apiPort, target.adminCertPin)
                            val name = "Каскад · ${entry.name.ifBlank { entry.ip }}"
                            val access = AdminApiClient.createPassword(target.ip, target.apiPort, target.adminApiToken, "", 365, 1, name)
                            val password = (access as? AdminApiClient.Result.Success)?.value?.password
                                ?: error("Не удалось создать доступ на выходном VPS")
                            val secret = password.toByteArray()
                            val device = "mrtt-cascade-" + java.util.UUID.randomUUID().toString().replace("-", "")
                            try {
                                ssh.runRoot("umask 077; cat > '$stage/password'", secret)
                            } catch (e: Exception) {
                                withContext(kotlinx.coroutines.NonCancellable) {
                                    AdminApiClient.deletePassword(target.ip, target.apiPort, target.adminApiToken, password)
                                }
                                throw e
                            } finally {
                                secret.fill(0)
                            }
                            try {
                                // До 25 с ждём новый выход и столько же — восстановления прежнего.
                                ssh.runRoot("$command install '$stage' '$peer' '$device'", timeoutMs = 120_000, errorMessage = { output ->
                                    val lines = output.lines().map(String::trim)
                                    when {
                                        "rollback_failed" in lines ->
                                            "Выбранный выход не заработал, и прежний каскад восстановить не удалось. Проверьте входной VPS."
                                        "blocked" in lines ->
                                            "Выбранный выход не заработал за 25 с. Прежний каскад восстановлен."
                                        else -> null
                                    }
                                })
                            } catch (e: Exception) {
                                // Отказ или обрыв SSH: отзываем новый доступ, только если
                                // входной VPS точно им не пользуется.
                                val current = runCatching { readCascadeAccess(ssh) }.getOrNull()
                                if (current != null && current.password != password) {
                                    withContext(kotlinx.coroutines.NonCancellable) {
                                        runCatching { AdminApiClient.deletePassword(target.ip, target.apiPort, target.adminApiToken, password) }
                                    }
                                }
                                throw e
                            }
                            if (previous.password.isNotEmpty() && previous.password != password) {
                                revokeCascadeAccess(previous, servers)
                            }
                            ssh.runRoot("$command status")
                        } finally {
                            runCatching { ssh.runRoot("rm -f -- '$stage/client' '$stage/route' '$stage/password'; rmdir -- '$stage'") }
                        }
                    }
                }
                val lines = status.lines()
                endpoint = lines.getOrNull(1).orEmpty()
                configured = lines.firstOrNull() in listOf("active", "blocked")
                message = when (lines.firstOrNull()) {
                    "active" -> "Каскад работает. Трафик выходит через второй VPS."
                    "blocked" -> "Выход недоступен. Прямой выход заблокирован."
                    "disabled" -> "Каскад выключен."
                    else -> "Каскад выключен. Обычная маршрутизация восстановлена."
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalStateException) {
                message = e.message?.takeIf { it.startsWith("Выбранный выход") }
                    ?: "Не удалось настроить каскад. Проверьте SSH и установку MRTT на обоих VPS."
            } catch (_: Exception) {
                message = "Не удалось настроить каскад. Проверьте SSH и установку MRTT на обоих VPS."
            } finally {
                busy = false
                confirmRemove = false
            }
        }
    }

    LaunchedEffect(entry.id) { apply("status") }
    val exits = servers.filter { it.id != entry.id && !PeerAddress.host(it.ip).equals(PeerAddress.host(entry.ip), true) && it.adminCertPin.isNotBlank() }

    MrttDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Каскад · ${entry.name.ifBlank { entry.ip }}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(if (confirmRemove) "Выключить каскад и разрешить обычный выход через входной VPS?"
                else "Выходной VPS")
                if (!confirmRemove) {
                    if (exits.isEmpty()) Text("Сначала добавьте второй VPS и установите на него MRTT.", style = MaterialTheme.typography.bodySmall)
                    exits.forEach { server ->
                        val port = if (server.manualPortsEnabled) server.dtlsPort else 56000
                        FilterChip(selected = exit?.id == server.id, enabled = !busy, onClick = { exit = server },
                            modifier = Modifier.fillMaxWidth(), label = {
                                Column {
                                    Text(server.name.ifBlank { server.ip })
                                    Text("${server.ip}:$port", style = MaterialTheme.typography.bodySmall)
                                }
                            })
                    }
                    if (endpoint.isNotEmpty()) Text("Адрес выходного VPS: $endpoint", style = MaterialTheme.typography.bodyMedium)
                    TextButton(enabled = !busy && configured, onClick = { confirmRemove = true }) { Text("Выключить для всех") }
                }
                if (message.isNotEmpty()) Text(message)
            }
        },
        confirmButton = {
            Button(
                enabled = !busy && (confirmRemove || exit != null),
                onClick = { apply(if (confirmRemove) "remove" else "install") },
            ) { Text(if (busy) "Выполняется…" else if (confirmRemove) "Выключить" else "Включить для всех") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = { if (confirmRemove) confirmRemove = false else onClose() }) { Text("Отмена") } },
    )
}

/** Доступ глобального каскада на выходном VPS, как он записан на входном. */
private data class CascadeAccess(val password: String, val peer: String)

private fun readCascadeAccess(ssh: ManagedServerSSH): CascadeAccess {
    val password = ssh.runRoot("if [ -r /etc/mrtt-cascade/password ]; then cat /etc/mrtt-cascade/password; fi").trim()
    val peer = ssh.runRoot("if [ -r /etc/mrtt-cascade/peer ]; then cat /etc/mrtt-cascade/peer; fi").trim()
    return CascadeAccess(password, peer)
}

/** host:port выхода для cascade-deploy.sh; IPv6 — в квадратных скобках. */
internal fun cascadePeer(target: ManagedServer): String? {
    val host = PeerAddress.host(target.ip).removeSurrounding("[", "]")
    val port = if (target.manualPortsEnabled) target.dtlsPort else 56000
    if (port !in 1..65535) return null
    return when {
        host.matches(Regex("[A-Za-z0-9.-]{1,253}")) -> "$host:$port"
        ':' in host && host.matches(Regex("[0-9A-Fa-f:.]{2,45}")) -> "[$host]:$port"
        else -> null
    }
}

/** Отзывает прежний доступ на том VPS из списка, куда указывал каскад; ошибки не мешают операции. */
private suspend fun revokeCascadeAccess(access: CascadeAccess, servers: List<ManagedServer>) {
    if (access.password.isEmpty() || access.peer.isEmpty()) return
    val exit = servers.firstOrNull { it.adminApiToken.isNotBlank() && cascadePeer(it).equals(access.peer, ignoreCase = true) } ?: return
    withContext(kotlinx.coroutines.NonCancellable) {
        runCatching {
            AdminApiClient.configureServer(exit.ip, exit.apiPort, exit.adminCertPin)
            AdminApiClient.deletePassword(exit.ip, exit.apiPort, exit.adminApiToken, access.password)
        }
    }
}

internal fun ExitState.cascadeRows() = exits.filter { it.isManagedCascade || it.id == defaultExit }

internal fun cascadeCandidates(entry: ManagedServer, servers: List<ManagedServer>, exits: List<ServerExit>): List<ManagedServer> {
    fun host(server: ManagedServer) = PeerAddress.host(server.ip).removeSurrounding("[", "]").lowercase()
    val used = exits.filter { it.kind.isEmpty() }.map { it.host.lowercase() }.toSet() + host(entry)
    return servers.filter { it.id != entry.id && it.adminCertPin.isNotBlank() && host(it) !in used }
        .distinctBy(::host)
}

@Composable
internal fun ServerCascadeSection(entry: ManagedServer, servers: List<ManagedServer>) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var loaded by remember(entry.id) { mutableStateOf<ExitState?>(null) }
    var statuses by remember(entry.id) { mutableStateOf<Map<String, String>>(emptyMap()) }
    var defaultExit by remember(entry.id) { mutableStateOf("") }
    var message by remember(entry.id) { mutableStateOf("") }
    var busy by remember(entry.id) { mutableStateOf(false) }
    var adding by remember(entry.id) { mutableStateOf(false) }
    var removing by remember(entry.id) { mutableStateOf<ServerExit?>(null) }
    var revision by remember { mutableIntStateOf(0) }

    LaunchedEffect(entry.id, revision) {
        try {
            val state = loadExits(context, entry, emptyList())
            loaded = state
            defaultExit = state.defaultExit
            statuses = emptyMap()
            busy = false
            val visible = state.cascadeRows()
            statuses = try {
                exitStatuses(context, entry, visible)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                visible.associate { it.id to "" }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            busy = false
            message = "Не удалось прочитать настройки выхода. Проверьте SSH и обновите MRTT на сервере."
        }
    }
    fun act(done: String, block: suspend (ExitState) -> Unit) {
        if (busy) return
        val state = loaded ?: return
        busy = true
        scope.launch {
            message = try {
                block(state)
                revision++
                done
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                revision++
                e.message?.takeIf { it.isNotBlank() && it.length < 160 } ?: "Не удалось применить. Проверьте SSH на обоих VPS."
            }
        }
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        AppSectionCard(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Выход по умолчанию", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            val state = loaded
            if (state == null) {
                Text(message.ifEmpty { "Загружаем…" }, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                return@AppSectionCard
            }
            val candidates = cascadeCandidates(entry, servers, state.exits)
            val routes = listOf("" to "Входная нода [${entry.ip}]") +
                state.exits.map { it.id to it.label } +
                candidates.map { "node:${it.id}" to "${it.name.ifBlank { "VPS" }} [${it.ip}]" }
            MrttChoice("Маршрут", defaultExit, routes, !busy) { defaultExit = it }
            Text("Этот маршрут используется, если у профиля нет своего выхода. Каскад передаёт TCP и UDP через MRTT. Если выход недоступен, трафик через него блокируется.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Button(
                onClick = {
                    val choice = defaultExit
                    act("Настройки выхода сохранены") { current ->
                        if (choice.startsWith("node:")) {
                            val target = candidates.single { it.id == choice.removePrefix("node:") }
                            addExit(context, entry, target)
                            val updated = loadExits(context, entry, emptyList())
                            val host = PeerAddress.host(target.ip).removeSurrounding("[", "]")
                            val id = updated.exits.single { it.kind.isEmpty() && it.host.equals(host, true) }.id
                            saveExitSettings(context, entry, updated, id)
                        } else {
                            saveExitSettings(context, entry, current, choice)
                        }
                    }
                },
                enabled = !busy && defaultExit != state.defaultExit,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Сохранить маршрут") }
            if (candidates.isNotEmpty()) {
                OutlinedButton(onClick = { adding = true }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                    Text("Добавить выход")
                }
                if (adding) {
                    var chosen by remember(candidates) { mutableStateOf(candidates.first().id) }
                    MrttDialog(
                        onDismissRequest = { adding = false },
                        title = { Text("Добавить выход") },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                MrttChoice("Сервер", chosen, candidates.map {
                                    it.id to "${it.name.ifBlank { "VPS" }} [${it.ip}]"
                                }) { chosen = it }
                                Text("Маршрут по умолчанию останется прежним. Выход можно назначить профилю или выбрать в правиле.",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                        },
                        confirmButton = {
                            Button(onClick = {
                                val target = candidates.single { it.id == chosen }
                                adding = false
                                act("Выход добавлен") { addExit(context, entry, target) }
                            }) { Text("Добавить") }
                        },
                        dismissButton = { TextButton(onClick = { adding = false }) { Text("Отмена") } },
                    )
                }
            }
            if (busy) Text("Применяем изменения…", style = MaterialTheme.typography.bodySmall)
            else if (message.isNotEmpty()) Text(message, style = MaterialTheme.typography.bodySmall)
            state.cascadeRows().forEach { exit ->
                HorizontalDivider()
                val target = servers.firstOrNull {
                    PeerAddress.host(it.ip).removeSurrounding("[", "]").equals(exit.host, ignoreCase = true)
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(exit.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                        if (exit.id == state.defaultExit) Text("По умолчанию", style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary)
                        Text(
                            when (statuses[exit.id]) {
                                null -> "Проверяем…"
                                "" -> "Статус недоступен"
                                "active" -> "Работает"
                                "blocked" -> "Нет связи: клиенты этого выхода без интернета"
                                else -> "Туннель не запущен"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (statuses[exit.id] !in listOf("blocked", "disabled")) MaterialTheme.colorScheme.onSurfaceVariant
                                else MaterialTheme.colorScheme.error,
                        )
                    }
                    if (exit.isManagedCascade) TextButton(enabled = !busy, onClick = { removing = exit }) { Text("Удалить") }
                }
                if (target != null && exit.isManagedCascade) OutlinedButton(
                    enabled = !busy,
                    onClick = { act("Каскад обновлён") { updateExit(context, entry, exit, target) } },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Обновить каскад") }
            }
        }
    }

    removing?.let { exit ->
        MrttDialog(
            onDismissRequest = { removing = null },
            title = { Text("Убрать выход") },
            text = { Text("Профили с выходом ${exit.label} вернутся к маршруту сервера. Связанные правила сохранятся и переключатся на выход подключения.") },
            confirmButton = {
                Button(onClick = {
                    removing = null
                    act("Выход ${exit.name} убран") {
                        val target = servers.firstOrNull { PeerAddress.host(it.ip).equals(exit.host, ignoreCase = true) }
                            ?: error("Добавьте выходной VPS в список серверов для отзыва доступа.")
                        removeExit(context, entry, target, exit)
                    }
                }) { Text("Убрать") }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Отмена") } },
        )
    }
}
