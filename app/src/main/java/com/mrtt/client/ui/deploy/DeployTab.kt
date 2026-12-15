package com.mrtt.client.ui

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Key
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import com.mrtt.client.TunnelService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import android.widget.Toast
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.ChannelSftp
import com.jcraft.jsch.JSch
import com.jcraft.jsch.JSchException
import com.jcraft.jsch.Session
import com.jcraft.jsch.SftpException
import com.mrtt.client.DeployManager
import com.mrtt.client.ManagedServer
import com.mrtt.client.ServersStore
import com.mrtt.client.SettingsStore
import com.mrtt.client.TunnelManager
import com.mrtt.client.MRTTColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.security.SecureRandom
import java.util.Properties

private const val CMD_TIMEOUT = 900000L // 15 minutes

private data class DeployResult(
    val success: Boolean,
    val adminApiToken: String = "",
    val adminCertPin: String = "",
    val message: String = "",
    /** Ключ MDTT, если DNS-туннель встал; иначе пусто и [dnsError] — почему. */
    val dnsKey: String = "",
    val dnsError: String = "",
)

private fun generateAdminApiToken(): String {
    val bytes = ByteArray(32)
    SecureRandom().nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

internal sealed class DeployOutcome {
    object Cancelled : DeployOutcome()
    object InProgress : DeployOutcome()
    object Success : DeployOutcome()
    data class Failed(val message: String) : DeployOutcome()
}

/**
 * showLiveProgress — true для сервера, который прямо сейчас разворачивается
 * (см. activeDeployingServerId в ServersTab.kt): вместо голого спиннера
 * показывает тот же детальный прогресс (шаг + % + полоса), что и на экране
 * одиночного деплоя, читая общий DeployManager.deployProgress/currentStep —
 * они относятся к текущему серверу, потому что мультидеплой строго
 * последовательный (см. performMultiDeploy).
 */
@Composable
internal fun MultiDeployStatusRow(name: String, outcome: DeployOutcome, showLiveProgress: Boolean = false) {
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            when (outcome) {
                is DeployOutcome.InProgress -> CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                is DeployOutcome.Success -> Icon(Icons.Default.CheckCircle, contentDescription = null, tint = MRTTColors.connected, modifier = Modifier.size(16.dp))
                is DeployOutcome.Cancelled -> Text("—", color = MaterialTheme.colorScheme.onSurfaceVariant)
                is DeployOutcome.Failed -> Icon(Icons.Default.Error, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
            }
            Text(
                name,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (outcome is DeployOutcome.InProgress && showLiveProgress) {
                val progress by DeployManager.deployProgress.collectAsStateWithLifecycle()
                Text(
                    "${(progress * 100).toInt()}%",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (outcome is DeployOutcome.Failed) {
            Text(outcome.message, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        if (outcome == DeployOutcome.Cancelled) {
            Text("Остановлено", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (outcome is DeployOutcome.InProgress && showLiveProgress) {
            val progress by DeployManager.deployProgress.collectAsStateWithLifecycle()
            val step by DeployManager.currentStep.collectAsStateWithLifecycle()
            val animatedProgress by animateFloatAsState(
                targetValue = progress,
                animationSpec = tween(durationMillis = 400, easing = androidx.compose.animation.core.FastOutSlowInEasing),
                label = "multi_deploy_progress",
            )
            Text(
                step,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            LinearProgressIndicator(
                progress = { animatedProgress },
                modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)),
                color = MaterialTheme.colorScheme.primary,
                trackColor = MaterialTheme.colorScheme.surfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SaveServerNameDialog(
    initialName: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var name by rememberSaveable { mutableStateOf(initialName) }
    androidx.compose.ui.window.Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
            contentColor = MaterialTheme.colorScheme.onSurface,
            tonalElevation = 8.dp
        ) {
            Column(modifier = Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Text("Название сервера", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Например, Frankfurt #1") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton(onClick = onDismiss, modifier = Modifier.weight(1f).height(48.dp), shape = RoundedCornerShape(16.dp)) {
                        Text("Отмена")
                    }
                    Button(
                        onClick = { onConfirm(name.trim().ifBlank { initialName }) },
                        modifier = Modifier.weight(1f).height(48.dp),
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(contentColor = MaterialTheme.colorScheme.onPrimary),
                    ) { Text("Сохранить") }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MultiDeployConfirmDialog(
    servers: List<ManagedServer>,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    MrttDialog(onDismissRequest = onDismiss, title = { Text("Установка на серверы") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            for (server in servers) {
                Text(server.name.takeIf { it.isNotBlank() && it != server.ip }?.let { "$it · ${server.ip}" } ?: server.ip)
            }
        }
    }, confirmButton = { Button(onClick = onConfirm) { Text("Установить") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } })
}

// ==================== SSH ====================

private data class SshAuth(
    val password: String,
    val privateKey: String,
    val keyPassphrase: String,
) {
    val usesKey: Boolean get() = privateKey.isNotBlank()
    val sudoPassword: String get() = password
}

private fun buildSshAuth(
    useKey: Boolean,
    password: String,
    privateKey: String,
    keyPassphrase: String,
): SshAuth {
    return if (useKey) {
        SshAuth(password = password, privateKey = privateKey, keyPassphrase = keyPassphrase)
    } else {
        SshAuth(password = password, privateKey = "", keyPassphrase = "")
    }
}

private class SSHClient(private val session: Session, private val pass: String) {

    fun exec(command: String, timeout: Long = CMD_TIMEOUT, stoppable: Boolean = false): String {
        if (!session.isConnected) {
            DeployManager.writeError("SSH exec: сессия разорвана перед командой: ${command.take(80)}")
            return "error: session is down"
        }

        var channel: ChannelExec? = null
        var remoteInput: java.io.OutputStream? = null
        val result = StringBuilder()

        return try {
            channel = session.openChannel("exec") as ChannelExec
            // Пароль sudo читается из stdin только там, где команда сама просит
            // sudo -S (rootCommand). Прежняя замена всех "sudo " портила
            // "command -v sudo >/dev/null" и текст установщика внутри кавычек.
            val cmd = command

            channel.setCommand(cmd)
            val outStream = channel.outputStream.also { remoteInput = it }
            val input = channel.inputStream
            val err = channel.errStream
            channel.connect(15000)

            if (cmd.contains("sudo -S")) {
                outStream.write("$pass\n".toByteArray())
                outStream.flush()
            }

            val reader = input.bufferedReader()
            val errReader = err.bufferedReader()
            val startTime = System.currentTimeMillis()
            val progressRegex = Regex("^MRTT_PROGRESS\\|(\\d+\\.?\\d*)\\|(.+)$")

            while (!channel.isClosed || reader.ready() || errReader.ready()) {
                if (System.currentTimeMillis() - startTime > timeout) {
                    DeployManager.writeError("SSH timeout (${timeout/1000}s): ${command.take(80)}")
                    if (stoppable) runCatching { outStream.close() }
                    try { channel.disconnect() } catch (_: Exception) {}
                    return "error: timeout"
                }

                if (reader.ready()) {
                    val line = reader.readLine()
                    if (line != null) {
                        val match = progressRegex.find(line.trim())
                        if (match != null) {
                            val p = match.groupValues[1].toFloatOrNull() ?: 0f
                            DeployManager.updateProgress(p, match.groupValues[2])
                        } else if (!line.contains("MRTT_PROGRESS")) {
                            val clean = line.replace(Regex("\u001B\\[[;\\d]*m"), "")
                            result.appendLine(clean)
                            if (clean.contains("[✗]") || clean.contains("FAIL") ||
                                (clean.contains("error", true) && !clean.contains("2>/dev/null"))) {
                                DeployManager.writeError("REMOTE: $clean")
                                TunnelManager.addDeployErrorLog("REMOTE: $clean")
                            }
                        }
                    }
                }
                if (errReader.ready()) {
                    val line = errReader.readLine()
                    if (line != null && !line.contains("password for")) {
                        val clean = line.replace(Regex("\u001B\\[[;\\d]*m"), "")
                        result.appendLine(clean)
                        if (clean.isNotBlank() && !clean.startsWith("Warning:")) {
                            DeployManager.writeError("STDERR: $clean")
                            TunnelManager.addDeployErrorLog("STDERR: $clean")
                        }
                    }
                }
                if (!reader.ready() && !errReader.ready()) Thread.sleep(100)
            }

            result.toString()
        } catch (e: InterruptedException) {
            throw e
        } catch (e: java.io.InterruptedIOException) {
            throw e
        } catch (e: Exception) {
            DeployManager.writeError("SSH exec error: ${e.message} | cmd: ${command.take(80)}")
            TunnelManager.addDeployErrorLog("SSH exec error: ${e.message}")
            "error: ${e.message}"
        } finally {
            if (stoppable) runCatching { remoteInput?.close() }
            try { channel?.disconnect() } catch (_: Exception) {}
        }
    }

    fun upload(files: List<File>, remoteDir: String) {
        check(session.isConnected) { "SSH-сессия разорвана перед загрузкой файлов" }
        var sftp: ChannelSftp? = null
        var index = 0
        val sftpFailure = try {
            val channel = (session.openChannel("sftp") as ChannelSftp).also { sftp = it }
            channel.connect(15_000)
            for (file in files) {
                val destination = "$remoteDir/${file.name}"
                channel.put(file.absolutePath, destination)
                channel.chmod(0b110_000_000, destination) // 0600, regardless of the SFTP server's umask.
                index++
            }
            return
        } catch (e: Exception) {
            if (e !is JSchException && e !is SftpException) throw e
            e
        } finally {
            sftp?.disconnect()
        }

        TunnelManager.addDeployLog("SFTP недоступен. Пробую загрузку через SSH.")
        for (file in files.drop(index)) {
            try {
                val destination = "$remoteDir/${file.name}"
                try {
                    uploadViaExec(file, destination)
                } catch (e: JSchException) {
                    if (e.message != "channel is not opened." || !session.isConnected) throw e
                    // Retry just the staged file. The installer has not started yet.
                    Thread.sleep(500)
                    uploadViaExec(file, destination)
                }
            } catch (e: InterruptedException) {
                throw e
            } catch (e: java.io.InterruptedIOException) {
                throw e
            } catch (e: Exception) {
                e.addSuppressed(sftpFailure)
                throw IllegalStateException("Не удалось загрузить ${file.name} по SSH (${e.message})", e)
            }
        }
    }

    private fun uploadViaExec(localFile: File, remotePath: String) {
        val channel = session.openChannel("exec") as ChannelExec
        try {
            localFile.inputStream().use { input ->
                val target = shellQuote(remotePath)
                channel.setCommand("umask 077; cat > $target && chmod 600 -- $target && test \"\$(wc -c < $target)\" -eq ${localFile.length()}")
                channel.setInputStream(input, true)
                channel.connect(15_000)
                val deadline = android.os.SystemClock.elapsedRealtime() + 180_000
                while (!channel.isClosed) {
                    check(android.os.SystemClock.elapsedRealtime() < deadline) { "Истекло время передачи файла по SSH" }
                    Thread.sleep(50)
                }
                check(channel.exitStatus == 0) { "VPS не принял файл по SSH" }
            }
        } finally { channel.disconnect() }
    }
}

private fun createSSHSession(context: Context, host: String, user: String, port: Int, auth: SshAuth): Session {
    val authMode = if (auth.usesKey) "SSH-ключ" else "пароль"
    TunnelManager.addDeployLog("SSH $user@$host:$port ($authMode)…")
    try {
        val jsch = JSch().apply { hostKeyRepository = com.mrtt.client.DeployHostKeys(context) }
        if (auth.usesKey) {
            val keyBytes = normalizePrivateKey(auth.privateKey).toByteArray(Charsets.UTF_8)
            val passphraseBytes = auth.keyPassphrase.takeIf { it.isNotBlank() }?.toByteArray(Charsets.UTF_8)
            jsch.addIdentity("deploy-key", keyBytes, null, passphraseBytes)
        }
        val session = jsch.getSession(user, host, port)
        if (!auth.usesKey) {
            session.setPassword(auth.password)
        }
        session.setConfig(Properties().apply {
            put("StrictHostKeyChecking", "yes")
            put("ServerAliveInterval", "10")
            put("ServerAliveCountMax", "6")
            put("ConnectTimeout", "15000")
            put(
                "PreferredAuthentications",
                if (auth.usesKey) "publickey" else "password,keyboard-interactive,publickey"
            )
            // Старые серверы принимают RSA-ключ только с подписью ssh-rsa.
            put("PubkeyAcceptedAlgorithms", JSch.getConfig("PubkeyAcceptedAlgorithms") + ",ssh-rsa")
        })
        session.connect(20000)
        TunnelManager.addDeployLog("SSH подключено")
        return session
    } catch (e: Exception) {
        val msg = e.message?.take(160) ?: e.javaClass.simpleName
        DeployManager.writeError("SSH не удалось: $msg")
        throw e
    }
}

private fun shellQuote(value: String): String {
    return "'" + value.replace("'", "'\"'\"'") + "'"
}

internal class ManagedServerSSH private constructor(private val session: Session, private val server: ManagedServer) : AutoCloseable {
    companion object {
        fun connect(context: Context, server: ManagedServer): ManagedServerSSH {
            val auth = buildSshAuth(server.sshUseKey, server.sshPassword, server.sshPrivateKey, server.sshKeyPassphrase)
            return ManagedServerSSH(createSSHSession(context, server.ip, server.sshLogin, server.sshPort.toInt(), auth), server)
        }
    }

    fun runRoot(
        command: String,
        stdin: ByteArray = byteArrayOf(),
        timeoutMs: Long = 60_000,
        errorMessage: ((String) -> String?)? = null,
    ): String {
        val channel = session.openChannel("exec") as ChannelExec
        val usePassword = server.sshLogin != "root" && server.sshPassword.isNotEmpty()
        val script = when {
            server.sshLogin == "root" -> "exec bash -c ${shellQuote(command)}"
            usePassword -> "IFS= read -r pw && sudo -S -p '' -v <<< \"\$pw\" && sudo -n bash -c ${shellQuote(command)}; exit \$?"
            else -> "exec sudo -n bash -c ${shellQuote(command)}"
        }
        val input = if (usePassword) (server.sshPassword + "\n").toByteArray() + stdin else stdin
        try {
            channel.setCommand("bash -c ${shellQuote(script)} 2>/dev/null")
            channel.setInputStream(input.inputStream())
            val reader = channel.inputStream
            channel.connect(15_000)
            val result = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            val deadline = android.os.SystemClock.elapsedRealtime() + timeoutMs
            while (!channel.isClosed || reader.available() > 0) {
                check(android.os.SystemClock.elapsedRealtime() < deadline) { "Время выполнения SSH-команды истекло" }
                val count = minOf(reader.available(), buffer.size)
                if (count > 0) {
                    val read = reader.read(buffer, 0, count)
                    if (read > 0) result.write(buffer, 0, read)
                    check(result.size() <= 32_768) { "Слишком длинный ответ VPS" }
                } else Thread.sleep(50)
            }
            val output = result.toString(Charsets.UTF_8.name()).trim()
            check(channel.exitStatus == 0) {
                errorMessage?.invoke(output) ?: "VPS не выполнил операцию (код ${channel.exitStatus})"
            }
            return output
        } finally {
            channel.disconnect()
            if (usePassword) input.fill(0)
        }
    }

    override fun close() = session.disconnect()
}

private fun rootCommand(command: String): String {
    val quoted = shellQuote(command)
    return "if command -v sudo >/dev/null 2>&1; then sudo -S bash -c $quoted; " +
        "elif [ \"\$(id -u)\" = \"0\" ]; then bash -c $quoted; " +
        "else echo 'error: root privileges required and sudo not found'; exit 1; fi"
}

// ==================== Deploy ====================

private suspend fun performDeploy(
    context: Context,
    host: String, user: String, port: Int,
    sshAuth: SshAuth,
    adminApiToken: String,
    dtlsPort: Int, directPort: Int?, rawPort: Int?, dns1: String, dns2: String,
    dnsTunnelDomain: String,
    apiPort: Int = 56002,
    docker: Boolean = false,
    onProgress: (Float, String) -> Unit
): DeployResult = withContext(Dispatchers.IO) {
    var session: Session? = null
    val staging = java.nio.file.Files.createTempDirectory(context.cacheDir.toPath(), "mrtt-deploy-").toFile()
    var remoteStaging: String? = null
    var status = ""
    try {
        onProgress(0.02f, "Подключение...")
        val connected = runInterruptible {
            createSSHSession(context, host, user, port, sshAuth).also { session = it }
        }
        DeployManager.activeSession = connected
        val ssh = SSHClient(connected, sshAuth.sudoPassword)

        onProgress(0.05f, "Подготовка файлов...")
        val serverArch = when (val machine = runInterruptible { ssh.exec("uname -m", timeout = 15_000).trim() }) {
            "x86_64", "amd64" -> "amd64"
            "aarch64", "arm64" -> "arm64"
            "armv7l", "armv7" -> "armv7"
            else -> throw IllegalStateException("Нет сборки сервера для архитектуры: ${machine.take(64)}")
        }
        val dnsServers = "${if(dns1.isNotBlank()) dns1 else "1.1.1.1"}${if(dns2.isNotBlank()) ",$dns2" else ""}"

        val scriptFile = File(staging, "deploy.sh")
        val serverFile = File(staging, "mrtt-server")
        val adminTokenFile = File(staging, "mrtt-admin.token")
        val mdttFile = File(staging, "mdtt-server")
        try {
            context.assets.open("deploy.sh").use { inp -> FileOutputStream(scriptFile).use { out -> inp.copyTo(out) } }
            context.assets.open("server-linux-$serverArch").use { inp -> FileOutputStream(serverFile).use { out -> inp.copyTo(out) } }
            if (dnsTunnelDomain.isNotBlank()) {
                context.assets.open("mdtt-server-linux-$serverArch").use { inp -> FileOutputStream(mdttFile).use { out -> inp.copyTo(out) } }
            }
            FileOutputStream(adminTokenFile).use { it.write(adminApiToken.toByteArray(Charsets.UTF_8)) }
        } catch (e: Exception) {
            DeployManager.writeError("Assets extraction failed: ${e.message}")
            status = "Ошибка: файлы не найдены в assets"
            return@withContext DeployResult(false, message = status)
        }

        onProgress(0.06f, "Загрузка на сервер...")
        val remoteDir = runInterruptible {
            ssh.exec("mktemp -d /tmp/mrtt-deploy.XXXXXXXX", timeout = 15_000).trim().also {
                check(it.matches(Regex("/tmp/mrtt-deploy\\.[a-zA-Z0-9]{8}"))) { "Не удалось создать защищённый каталог на сервере" }
                remoteStaging = it
            }
        }
        val files = listOf(scriptFile, serverFile, adminTokenFile, mdttFile).filter { it.exists() }
        runInterruptible { ssh.upload(files, remoteDir) }

        onProgress(0.08f, "Установка...")
        val rawPortEnv = if (rawPort != null) "MRTT_RAW_PORT=$rawPort " else ""
        val install = "env MRTT_UPLOAD_DIR=$remoteDir MRTT_DNS_SERVERS=${shellQuote(dnsServers)} MRTT_DTLS_PORT=$dtlsPort MRTT_ADMIN_PORT=$apiPort MRTT_DOCKER=${if (docker) 1 else 0} MRTT_SSH_PORT=$port MRTT_DNS_TUNNEL_DOMAIN=${shellQuote(dnsTunnelDomain)} ${rawPortEnv}bash $remoteDir/deploy.sh"
        // Closing the SSH input stops the installer and its subprocesses, not just the local progress reader.
        val watchedInstall = """
            exec 3<&0
            setsid $install </dev/null &
            installer=${'$'}!
            (
                while IFS= read -r -u 3 _; do :; done
                kill -TERM -- "-${'$'}installer" 2>/dev/null || kill -TERM "${'$'}installer" 2>/dev/null || :
            ) &
            monitor=${'$'}!
            wait "${'$'}installer"
            result=${'$'}?
            kill "${'$'}monitor" 2>/dev/null || :
            exit "${'$'}result"
        """.trimIndent()
        val output = runInterruptible { ssh.exec(rootCommand(watchedInstall), timeout = CMD_TIMEOUT, stoppable = true) }
        val installError = Regex("""MRTT_DEPLOY_ERROR\|([^\r\n]{1,240})""").find(output)?.groupValues?.get(1)
        val certPin = Regex("MRTT_ADMIN_PIN\\|(sha256/[A-Za-z0-9+/=]+)")
            .find(output)
            ?.groupValues
            ?.getOrNull(1)
            .orEmpty()

        val dnsError = Regex("""MRTT_DNS_ERROR\|(.{1,200})""").find(output)?.groupValues?.get(1).orEmpty()
        // Первая установка не удалась, и скрипт не смог убрать её остатки.
        if (output.lines().any { it.trim() == "MRTT_DEPLOY_CLEANUP_FAILED" }) {
            TunnelManager.addDeployErrorLog("Частичную установку MRTT убрать не удалось: проверьте службы mrtt и mdtt на VPS")
        }
        if (output.contains("MRTT_DEPLOY_OK") && certPin.isNotBlank()) {
            status = "success"
            TunnelManager.addDeploySuccessLog("Деплой успешно завершен. Сервис активен.")
            val dnsKey = Regex("""MRTT_DNS_KEY\|([0-9a-f]{32})""").find(output)?.groupValues?.get(1).orEmpty()
            if (dnsError.isNotBlank()) TunnelManager.addDeployErrorLog("MDTT не установлен: $dnsError")
            return@withContext DeployResult(true, adminApiToken, certPin, dnsKey = dnsKey, dnsError = dnsError)
        } else if (installError != null) {
            DeployManager.writeError(installError)
            status = installError
            return@withContext DeployResult(false, message = status)
        } else if (dnsError.isNotBlank()) {
            // check_dns_tunnel / setup_dns_tunnel прерывают установку без
            // MRTT_DEPLOY_ERROR: раньше их причина подменялась сообщением про
            // админ-панель или «Сервис MRTT не запустился».
            DeployManager.writeError("MDTT: $dnsError")
            status = "MDTT: $dnsError"
            return@withContext DeployResult(false, message = status)
        } else if (output.contains("CreateTUN") && output.contains("operation not permitted")) {
            DeployManager.writeError("Server cannot create TUN: operation not permitted")
            status = "Сервер не смог создать TUN-интерфейс"
            return@withContext DeployResult(false, message = status)
        } else if (output.contains("error:")) {
            DeployManager.writeError("Deploy script output contains error")
            status = "Ошибка выполнения скрипта (см. errors.log)"
            return@withContext DeployResult(false, message = status)
        } else if (certPin.isBlank()) {
            DeployManager.writeError("Admin TLS pin not found in deploy output")
            status = "Ошибка настройки защищённой админ-панели"
            return@withContext DeployResult(false, message = status)
        } else {
            DeployManager.writeError("MRTT service did not become active")
            status = "Сервис MRTT не запустился"
            return@withContext DeployResult(false, message = status)
        }

    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Exception) {
        DeployManager.writeError("Deploy critical: ${e.message}\n${e.stackTraceToString().take(500)}")
        status = "Ошибка: ${e.message?.take(100)}"
        return@withContext DeployResult(false, message = status)
    } finally {
        staging.deleteRecursively()
        val connected = session
        val remoteDir = remoteStaging
        if (connected != null && connected.isConnected && remoteDir != null) {
            runCatching {
                SSHClient(connected, sshAuth.sudoPassword).exec(
                    "rm -f -- $remoteDir/deploy.sh $remoteDir/mrtt-server $remoteDir/mrtt-admin.token $remoteDir/mrtt-main.password $remoteDir/mdtt-server && rmdir -- $remoteDir",
                    timeout = 5_000,
                )
            }
        }
        try { session?.disconnect() } catch (_: Exception) {}
        DeployManager.activeSession = null
        DeployManager.stopDeploy(status)
    }
}


/**
 * Деплой по очереди на несколько ManagedServer сразу — та же механика, что
 * раньше жила прямо в DeployTab() (кнопка "Установить на выбранные"), но
 * вынесена сюда как самостоятельная suspend-функция, чтобы ServersTab.kt мог
 * вызвать её со своего экрана списка серверов (режим множественного выбора),
 * не завязываясь на весь UI DeployTab/DeployScreen. onServerStarted/
 * onServerFinished — колбэки для обновления статус-строк в вызывающем UI.
 */
internal suspend fun performMultiDeploy(
    context: Context,
    servers: List<ManagedServer>,
    onServerStarted: (String) -> Unit,
    onServerFinished: (String, DeployOutcome) -> Unit,
) {
    // direct/raw порты — общие глобальные настройки (SettingsStore), не
    // per-server поля ManagedServer, тот же источник, что читает одиночный
    // деплой (см. effectiveDirectPort выше в этом файле; raw-порт задаётся в форме сервера).
    // Раньше здесь жёстко передавались null — это отключало -listen-raw/
    // -listen-direct на сервере при КАЖДОМ деплое через мультисервер-режим,
    // из-за чего Raw-режим переставал работать после такого деплоя (порт
    // просто не поднимался на сервере, хотя TURN/DTLS-уровень отрабатывал
    // нормально — воркеры регистрировались, но GETCONF_RAW слать было некуда).
    val settingsStore = SettingsStore(context.applicationContext)
    val effectiveDirectPort = settingsStore.serverDirectPort.first().coerceIn(1, 65535)

    for (server in servers) {
        onServerStarted(server.id)
        try {
            DeployManager.startDeploy()
            val effectiveLogin = server.sshLogin.ifBlank { "root" }
            val effectiveDtlsPort = if (server.manualPortsEnabled) server.dtlsPort.coerceIn(1, 65535) else 56000
            val sshAuth = buildSshAuth(
                useKey = server.sshUseKey,
                password = server.sshPassword,
                privateKey = server.sshPrivateKey,
                keyPassphrase = server.sshKeyPassphrase,
            )
            val deployToken = server.adminApiToken.ifBlank { generateAdminApiToken() }
            val result = performDeploy(
                context = context,
                host = server.ip,
                user = effectiveLogin,
                port = server.sshPort.toIntOrNull() ?: 22,
                sshAuth = sshAuth,
                adminApiToken = deployToken,
                dtlsPort = effectiveDtlsPort,
                directPort = effectiveDirectPort,
                rawPort = server.rawPort.coerceIn(1, 65535).takeIf { it != effectiveDtlsPort },
                dns1 = server.dns1,
                dns2 = server.dns2,
                dnsTunnelDomain = server.dnsDomain,
                apiPort = server.apiPort.coerceIn(1, 65535),
                docker = server.docker,
                onProgress = { p, s -> DeployManager.updateProgress(p, s) }
            )
            if (result.success) {
                ServersStore(context).updateServer(
                    server.copy(
                        adminApiToken = result.adminApiToken,
                        adminCertPin = result.adminCertPin,
                        dnsKey = result.dnsKey,
                    )
                )
            }
            onServerFinished(server.id, if (result.success) DeployOutcome.Success else DeployOutcome.Failed(result.message))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            onServerFinished(server.id, DeployOutcome.Failed(e.message ?: "Ошибка"))
        } finally {
            DeployManager.stopDeploy()
        }
    }
}
