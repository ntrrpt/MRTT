package com.mrtt.client.ui

import android.content.Intent
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mrtt.client.DeployManager
import com.mrtt.client.ManagedServer
import com.mrtt.client.TurnBindingConfig
import com.mrtt.client.ServersStore
import com.mrtt.client.TunnelService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun ServerForm(serverId: String?, onSave: (String) -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val store = remember(context) { ServersStore(context) }
    val servers by store.servers.collectAsStateWithLifecycle(initialValue = emptyList())
    val server = servers.firstOrNull { it.id == serverId }
    if (serverId != null && server == null) return
    val initial = server ?: ManagedServer(
        id = "", name = "", ip = "", sshLogin = "root", sshPassword = "", sshUseKey = false,
        sshPrivateKey = "", sshKeyPassphrase = "", sshKeyName = "", sshPort = "22",
        dns1 = "1.1.1.1", dns2 = "1.0.0.1",
    )
    var form by remember(serverId) { mutableStateOf(initial) }
    var udp by remember(serverId) { mutableStateOf(initial.dtlsPort.toString()) }
    var tcp by remember(serverId) { mutableStateOf(initial.apiPort.toString()) }
    var raw by remember(serverId) { mutableStateOf(initial.rawPort.toString()) }
    var saving by remember { mutableStateOf(false) }
    val pickKey = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) scope.launch {
            try {
                val key = withContext(Dispatchers.IO) {
                    requireNotNull(context.contentResolver.openInputStream(uri)).bufferedReader().use { reader ->
                        val buffer = CharArray(4096)
                        val output = StringBuilder()
                        while (true) {
                            val n = reader.read(buffer)
                            if (n < 0) break
                            require(output.length + n <= 65_536)
                            output.append(buffer, 0, n)
                        }
                        output.toString().trim().also { require(it.lineSequence().first().matches(Regex("-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"))) }
                    }
                }
                form = form.copy(sshPrivateKey = key, sshKeyName = "SSH-ключ из файла")
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { Toast.makeText(context, "Не удалось прочитать приватный SSH-ключ", Toast.LENGTH_SHORT).show() }
        }
    }
    val ports = listOf(form.sshPort, udp, tcp, raw).map { it.toIntOrNull() ?: 0 }
    val portsClash = serverPortsClash(ports)
    val valid = form.ip.isNotBlank() && form.sshLogin.isNotBlank() &&
        ports.all { it in 1..65535 } && !portsClash &&
        (if (form.sshUseKey) form.sshPrivateKey.isNotBlank() else form.sshPassword.isNotEmpty()) &&
        (form.dnsDomain.isBlank() || validTunnelDomain(form.dnsDomain))
    MrttDialog(
        onDismissRequest = { if (!saving) onClose() },
        title = { Text(if (serverId == null) "Новый сервер" else "Сервер", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ServerField(form.name, { form = form.copy(name = it) }, "Название (необязательно)")
                ServerField(form.ip, { form = form.copy(ip = it.filterNot(Char::isWhitespace)) }, "IP или домен VPS")
                Text("Доступ по SSH", style = MaterialTheme.typography.titleSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ServerField(form.sshLogin, { form = form.copy(sshLogin = it.filterNot(Char::isWhitespace)) }, "SSH-логин", Modifier.weight(1f))
                    ServerField(form.sshPort, { form = form.copy(sshPort = it.filter(Char::isDigit).take(5)) }, "SSH-порт", Modifier.weight(.7f))
                }
                ConnectionModeSwitch(listOf(ConnectionModeOption("password", "Пароль"), ConnectionModeOption("key", "SSH-ключ")),
                    if (form.sshUseKey) "key" else "password", !saving, { form = form.copy(sshUseKey = it == "key") })
                if (form.sshUseKey) {
                    OutlinedButton(onClick = { pickKey.launch("*/*") }, modifier = Modifier.fillMaxWidth(),
                        enabled = !saving, shape = CircleShape) { Text("Выбрать файл SSH-ключа") }
                    OutlinedTextField(form.sshPrivateKey, { form = form.copy(sshPrivateKey = it) },
                         label = { Text("Приватный ключ (PEM / OpenSSH)") }, minLines = 3, maxLines = 5,
                         shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth())
                    ServerField(form.sshKeyPassphrase, { form = form.copy(sshKeyPassphrase = it) }, "Пароль ключа (если есть)", secret = true)
                } else {
                    ServerField(form.sshPassword, { form = form.copy(sshPassword = it) }, "SSH-пароль", secret = true)
                }
                HorizontalDivider()
                Text("Порты MRTT", style = MaterialTheme.typography.titleSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ServerField(udp, { udp = it.filter(Char::isDigit).take(5) }, "Порт MRTT", Modifier.weight(1f))
                    ServerField(tcp, { tcp = it.filter(Char::isDigit).take(5) }, "TCP-порт API", Modifier.weight(1f))
                }
                ServerField(raw, { raw = it.filter(Char::isDigit).take(5) }, "UDP-порт raw-режима")
                if (portsClash && ports.all { it in 1..65535 }) {
                    Text("Порты SSH и API должны различаться, как и UDP-порты MRTT и raw-режима.", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error)
                }
                HorizontalDivider()
                Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text("Установить в Docker")
                        Text("Сервер работает в контейнере с сетью VPS, Docker ставится сам.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = form.docker, onCheckedChange = { form = form.copy(docker = it) }, enabled = !saving)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ServerField(form.dns1, { form = form.copy(dns1 = it) }, "DNS 1", Modifier.weight(1f))
                    ServerField(form.dns2, { form = form.copy(dns2 = it) }, "DNS 2", Modifier.weight(1f))
                }
                ServerField(form.dnsDomain, { form = form.copy(dnsDomain = it.lowercase().filterNot(Char::isWhitespace).take(120)) },
                    "Домен MDTT")
                Text(
                    dnsTunnelHint(form.dnsDomain, form.ip),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (form.dnsDomain.isNotBlank() && !validTunnelDomain(form.dnsDomain)) MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            Button(enabled = valid && !saving, shape = CircleShape, modifier = Modifier.weight(1f).heightIn(min = 52.dp), onClick = {
                saving = true
                val updated = form.copy(name = form.name.trim(), dtlsPort = ports[1], manualPortsEnabled = ports[1] != 56000, apiPort = ports[2], rawPort = ports[3])
                scope.launch {
                    try {
                        val withRegion = if (updated.ip != server?.ip || updated.country.isBlank()) {
                            updated.copy(country = lookupServerCountry(updated.ip))
                        } else updated
                        val id = if (serverId == null) store.addServer(withRegion).id else {
                            store.updateServer(withRegion)
                            serverId
                        }
                        onSave(id)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        Toast.makeText(context, "Не удалось сохранить сервер", Toast.LENGTH_SHORT).show()
                    } finally { saving = false }
                }
            }) { Text("Сохранить") }
        },
        dismissButton = { OutlinedButton(enabled = !saving, shape = CircleShape,
            modifier = Modifier.weight(1f).heightIn(min = 52.dp), onClick = onClose) { Text("Отмена") } },
    )
}

@Composable
private fun ServerField(value: String, onChange: (String) -> Unit, label: String, modifier: Modifier = Modifier.fillMaxWidth(), secret: Boolean = false) {
    OutlinedTextField(value, onChange, modifier = modifier, label = { Text(label, maxLines = 1) }, singleLine = true, shape = CircleShape,
        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None)
}

@Composable
internal fun ServerInstallDialog(server: ManagedServer, uninstall: Boolean = false, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var progress by remember { mutableStateOf(false) }
    val otherDeploy by DeployManager.isDeploying.collectAsStateWithLifecycle()
    var outcome by remember { mutableStateOf<DeployOutcome?>(null) }
    BackHandler(enabled = progress) {}
    MrttDialog(
        onDismissRequest = { if (!progress) onClose() },
        title = { Text(if (uninstall) "Удаление MRTT" else "Установка MRTT") },
        text = {
            if (progress || outcome != null) MultiDeployStatusRow(server.name.ifBlank { server.ip }, outcome ?: DeployOutcome.InProgress, true)
            else Text(if (uninstall) "Удалить MRTT с ${server.ip}?" else "Установить или обновить MRTT на ${server.ip}?")
        },
        confirmButton = {
            if (!progress) TextButton(enabled = !otherDeploy || outcome is DeployOutcome.Success, onClick = {
                if (outcome is DeployOutcome.Success) { onClose(); return@TextButton }
                if (!uninstall) {
                    if (DeploymentQueue.start(context, listOf(server))) onClose()
                    else Toast.makeText(context, "Установка уже выполняется", Toast.LENGTH_SHORT).show()
                    return@TextButton
                }
                scope.launch {
                    if (DeploymentQueue.running) return@launch
                    progress = true
                    outcome = null
                    val app = context.applicationContext
                    try {
                        DeployManager.init(app)
                        app.startForegroundService(Intent(app, TunnelService::class.java).apply { action = "UNINSTALL_START" })
                        DeployManager.startDeploy()
                        withContext(Dispatchers.IO) {
                            val script = app.assets.open("deploy.sh").use { it.readBytes() }
                            val sshPort = server.sshPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 22
                            ManagedServerSSH.connect(app, server).use { ssh ->
                                ssh.runRoot("MRTT_DTLS_PORT=${server.dtlsPort} MRTT_ADMIN_PORT=${server.apiPort} MRTT_SSH_PORT=$sshPort bash -s -- uninstall", script)
                            }
                        }
                        outcome = DeployOutcome.Success
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        outcome = DeployOutcome.Failed("Операция не выполнена")
                    } finally {
                        DeployManager.stopDeploy()
                        runCatching { app.startService(Intent(app, TunnelService::class.java).apply { action = "DEPLOY_STOP" }) }
                        progress = false
                    }
                }
            }) { Text(when (outcome) {
                is DeployOutcome.Success -> "Готово"
                is DeployOutcome.Failed -> "Ещё раз"
                else -> if (uninstall) "Удалить" else "Установить"
            }) }
        },
        dismissButton = { TextButton(enabled = !progress, onClick = onClose) { Text("Закрыть") } },
    )
}

/** Поддомен, который делегируется на VPS: минимум три уровня, например t.example.com. */
internal fun validTunnelDomain(domain: String): Boolean =
    domain.matches(TurnBindingConfig.DNS_DOMAIN) && domain.count { it == '.' } >= 2

/** Что создать у регистратора, чтобы DNS-серверы присылали запросы туннеля на этот VPS. */
internal fun dnsTunnelHint(domain: String, ip: String): String {
    if (domain.isBlank()) {
        return "Через MDTT конфиги с серверной привязкой получают TURN. Укажите поддомен своего домена."
    }
    if (!validTunnelDomain(domain)) return "Нужен поддомен, например t.example.com."
    val nsHost = domain.substringBefore('.') + "-ns." + domain.substringAfter('.')
    val address = ip.takeIf { it.matches(Regex("""[0-9.]+""")) } ?: "IP сервера"
    return "У регистратора добавьте две записи:\nA  $nsHost → $address\nNS $domain → $nsHost\nMDTT поставится при установке MRTT."
}

internal fun serverPortsClash(ports: List<Int>): Boolean {
    val (ssh, mrtt, api, raw) = ports
    return api == ssh || raw == mrtt
}
