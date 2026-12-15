package com.mrtt.client.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.mrtt.client.*
import com.mrtt.client.R
import com.jcraft.jsch.JSchException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.UUID

private const val accountCommand = "/usr/local/bin/mrtt-server --provider-accounts-dir /etc/mrtt/max-accounts --provider-key-file /etc/mrtt/max.key"

private class ServerBinaryMissing : IllegalStateException()

private fun accountReadError(error: Exception): String = when (error) {
    is ServerBinaryMissing -> "MRTT не установлен на VPS или его бинарник недоступен. Проверьте деплой."
    is JSchException -> "Не удалось прочитать аккаунты по SSH (${error.message.orEmpty()})."
    is JSONException -> "Сервер вернул некорректный список аккаунтов. Проверьте версию MRTT на VPS."
    else -> "Не удалось прочитать аккаунты на VPS. Проверьте права sudo и хранилище аккаунтов."
}

@Composable
internal fun VkOwnerDialog(server: ManagedServer, existingId: String? = null, onSaved: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var id by remember { mutableStateOf(existingId ?: "vk-owner") }
    var message by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    MrttDialog(onDismissRequest = { if (!busy) onClose() }, title = { Text(if (existingId == null) "Привязка VK" else "Обновить VK") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (existingId == null) OutlinedTextField(id, { id = it.take(64) }, modifier = Modifier.fillMaxWidth(), label = { Text("Имя аккаунта на сервере") },
                singleLine = true, shape = MaterialTheme.shapes.small)
            Text("После входа аккаунт можно выбрать в конфиге или подписке.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (message.isNotBlank()) Text(message)
        }
    }, confirmButton = {
        TextButton(enabled = !busy && id.matches(Regex("[A-Za-z0-9_-]{1,64}")), onClick = {
            val idToSave = id
            scope.launch {
                busy = true
                try {
                    if (!VkAuthWebViewManager.hasVkSessionCookie()) VkAuthWebViewManager.loginOnly(context).getOrThrow()
                    val session = VkCallHashGenerator.webSession(context)
                    if (session == null) {
                        message = "VK не выдал доступ для текущей сессии. Проверьте вход в VK и повторите."
                        return@launch
                    }
                    val (token, cookies) = session
                    // The VPS gets its own IP-bound token from the same VK session.
                    val bytes = JSONObject().put("transport", "vk").put("token", token)
                        .put("device_id", UUID.randomUUID().toString())
                        .put("cookies", cookies).toString().toByteArray()
                    try {
                        withContext(Dispatchers.IO) {
                            ManagedServerSSH.connect(context, server).use { it.runRoot(providerImportCommand(idToSave), bytes) }
                        }
                    } finally { bytes.fill(0) }
                    onSaved()
                    onClose()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    message = "Не удалось сохранить аккаунт. Проверьте вход в VK и SSH-доступ."
                } finally { busy = false }
            }
        }) { Text(if (busy) "Сохранение…" else "Войти и сохранить") }
    }, dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text("Закрыть") } })
}

@Composable
internal fun ProviderAccountFields(
    server: ManagedServer,
    selected: Map<String, String>,
    preferred: String,
    enabled: Boolean,
    onSelected: (Map<String, String>) -> Unit,
    onPreferred: (String) -> Unit,
    manage: Boolean = false,
    onAccountList: (Result<Map<String, String>>?) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var accounts by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var busy by remember { mutableStateOf(true) }
    var message by remember { mutableStateOf("") }
    var refreshAccount by remember { mutableStateOf<Pair<String, String>?>(null) }
    var revision by remember { mutableIntStateOf(0) }
    var tab by remember { mutableStateOf("vk") }
    var pendingRemove by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf(false) }

    LaunchedEffect(server.id, revision) {
        busy = true
        message = ""
        onAccountList(null)
        try {
            accounts = listServerAccounts(context, server)
            onAccountList(Result.success(accounts))
            if (accounts.isEmpty()) message = "На VPS пока нет аккаунтов. Привяжите VK или MAX."
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            accounts = emptyMap()
            message = accountReadError(e)
            onAccountList(Result.failure(e))
        } finally { busy = false }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (manage) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (provider in listOf("vk", "max")) {
                FilterChip(selected = tab == provider, onClick = { tab = provider }, modifier = Modifier.weight(1f),
                    shape = CircleShape, leadingIcon = {
                        Icon(painterResource(if (provider == "vk") R.drawable.ic_mobile_vk else R.drawable.ic_mobile_max), null)
                    }, label = { Text(provider.uppercase()) })
            }
        } else Text("Аккаунты транспорта", style = MaterialTheme.typography.titleSmall)
        accounts.filterValues { !manage || it == tab }.forEach { (id, provider) ->
            if (manage) AppSectionCard(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Icon(painterResource(if (provider == "vk") R.drawable.ic_mobile_vk else R.drawable.ic_mobile_max), null)
                    Text(id, Modifier.weight(1f).padding(start = 10.dp), style = MaterialTheme.typography.titleSmall, maxLines = 2)
                    IconButton(enabled = enabled && !busy && !removing, onClick = { pendingRemove = id }) {
                        Icon(Icons.Filled.DeleteOutline, "Удалить аккаунт")
                    }
                }
                OutlinedButton(modifier = Modifier.fillMaxWidth(), enabled = enabled && !busy && !removing,
                    onClick = { refreshAccount = provider to id }) { Text("Обновить привязку") }
            } else
            Row {
                val label = "${provider.uppercase()} · $id"
                FilterChip(selected = selected[provider] == id, enabled = enabled && !busy, onClick = {
                    onSelected(if (selected[provider] == id) selected - provider else selected + (provider to id))
                }, label = { Text(label, maxLines = 1) }, modifier = Modifier.weight(1f))
            }
        }
        if (manage) {
            if (!busy && tab !in accounts.values && message.isBlank()) Text("Аккаунтов пока нет", style = MaterialTheme.typography.bodySmall)
            Button(enabled = enabled && !busy, onClick = { refreshAccount = tab to "" }, modifier = Modifier.fillMaxWidth(), shape = CircleShape) {
                Text("Привязать ${tab.uppercase()}")
            }
        }
        if (selected.size > 1) {
            Text("Транспорт при импорте")
            ConnectionModeSwitch(listOf(ConnectionModeOption("vk", "VK"), ConnectionModeOption("max", "MAX")),
                preferred, enabled && !busy, onPreferred)
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (message.isNotEmpty()) Text(if (!manage && accounts.isEmpty()) "На VPS нет привязанных аккаунтов: конфиг будет без серверной привязки, её можно добавить позже. Раздел «Управление аккаунтами» находится в «Пользователях»." else message)
    }
    refreshAccount?.let { (provider, id) ->
        val close: () -> Unit = { refreshAccount = null }
        if (provider == "max") MaxOwnerDialog(server, id.takeIf(String::isNotBlank), onSaved = { revision++ }, onClose = close)
        else VkOwnerDialog(server, id.takeIf(String::isNotBlank), onSaved = { revision++ }, onClose = close)
    }
    pendingRemove?.let { id ->
        MrttDialog(onDismissRequest = { if (!removing) pendingRemove = null }, title = { Text("Удалить аккаунт?") }, text = {
            Text("$id будет удалён с сервера. Выданные для него привязки перестанут работать.")
        }, confirmButton = {
            TextButton(enabled = !removing, onClick = {
                removing = true
                scope.launch {
                    try {
                        require(id.matches(Regex("[A-Za-z0-9_-]{1,64}")))
                        withContext(Dispatchers.IO) {
                            ManagedServerSSH.connect(context, server).use {
                                it.runRoot("$accountCommand --turn-bindings /etc/mrtt/turn-bindings.json --provider-remove '$id'")
                            }
                        }
                        revision++
                    } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { message = "Аккаунт не удалён. Проверьте SSH и обновите MRTT на VPS." }
                    finally { removing = false; pendingRemove = null }
                }
            }) { Text("Удалить", color = MaterialTheme.colorScheme.error) }
        }, dismissButton = { TextButton(enabled = !removing, onClick = { pendingRemove = null }) { Text("Отмена") } })
    }
}

/**
 * Привязывает к конфигу аккаунты VK/MAX только на сервере: ссылка конфига не меняется,
 * клиент выводит ключ привязки из пароля. Пустой список отвязывает конфиг.
 */
internal suspend fun bindConfigAccounts(context: Context, server: ManagedServer, accounts: Map<String, String>,
    days: Int, password: String) {
    val host = PeerAddress.host(server.ip).removeSurrounding("[", "]")
    val address = if (':' in host) "[$host]" else host
    val peer = "$address:${if (server.manualPortsEnabled) server.dtlsPort else 56000}"
    withContext(Dispatchers.IO) {
        val body = JSONObject().put("accounts", JSONArray(accounts.values.toList())).put("peer", peer)
            .put("days", if (days <= 0) 365 else days.coerceAtMost(365)).put("password", password)
        ManagedServerSSH.connect(context, server).use { ssh ->
            val payload = body.toString().toByteArray()
            try {
                ssh.runRoot(issueBindingCommand(accounts.isEmpty()), payload)
            } finally { payload.fill(0) }
        }
    }
}

/**
 * Без аккаунтов на сервере нет хранилища (/etc/mrtt/max-accounts), и mrtt-server
 * падает ещё до разбора запроса. Пустой список только отвязывает конфиг: без
 * хранилища отвязывать нечего, поэтому команда сразу выходит.
 */
internal fun issueBindingCommand(noAccounts: Boolean): String {
    val issue = "$accountCommand --turn-bindings /etc/mrtt/turn-bindings.json --issue-turn-binding"
    return if (noAccounts) "if [ ! -d /etc/mrtt/max-accounts ] || [ ! -e /etc/mrtt/max.key ]; then echo '{}'; exit 0; fi; $issue" else issue
}

/** Какой аккаунт VK/MAX сервер выдаёт каждому конфигу; порядок совпадает с [passwords]. */
internal suspend fun configBindings(context: Context, server: ManagedServer, passwords: List<String>): List<Map<String, String>> =
    withContext(Dispatchers.IO) {
        if (passwords.isEmpty()) return@withContext emptyList()
        ManagedServerSSH.connect(context, server).use { ssh ->
            val payload = JSONObject().put("passwords", JSONArray(passwords)).toString().toByteArray()
            val reply = try {
                JSONArray(ssh.runRoot("/usr/local/bin/mrtt-server --turn-bindings /etc/mrtt/turn-bindings.json --list-turn-bindings", payload))
            } finally { payload.fill(0) }
            List(reply.length()) { i -> reply.getJSONObject(i).let { item -> item.keys().asSequence().associateWith(item::getString) } }
        }
    }

internal fun copyAccessLink(context: Context, link: String) {
    val clip = ClipData.newPlainText("MRTT", link)
    if (android.os.Build.VERSION.SDK_INT >= 24) clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
}

/** Аккаунты VK и MAX этого сервера: ID → провайдер. */
internal suspend fun listServerAccounts(context: Context, server: ManagedServer): Map<String, String> = withContext(Dispatchers.IO) {
    ManagedServerSSH.connect(context, server).use { ssh ->
        // The first import provisions the store. A partially created store still goes through server validation.
        val response = ssh.runRoot("""
            if [ ! -x /usr/local/bin/mrtt-server ]; then
                printf '%s\n' MRTT_SERVER_BINARY_MISSING
            elif [ ! -e /etc/mrtt/max-accounts ] && [ ! -L /etc/mrtt/max-accounts ] &&
                 [ ! -e /etc/mrtt/max.key ] && [ ! -L /etc/mrtt/max.key ]; then
                printf '%s\n' '{}'
            else
                $accountCommand --provider-list
            fi
        """.trimIndent())
        if (response == "MRTT_SERVER_BINARY_MISSING") throw ServerBinaryMissing()
        val result = JSONObject(response)
        result.keys().asSequence().associateWith(result::getString).toSortedMap()
    }
}

/**
 * Два слота: аккаунт VK и аккаунт MAX, каждый можно оставить пустым, и сервис,
 * который выбирает ссылка конфига. [selected] — провайдер → ID аккаунта.
 */
@Composable
internal fun AccountSlots(
    server: ManagedServer,
    selected: Map<String, String>,
    defaultProvider: String,
    enabled: Boolean,
    onSelected: (Map<String, String>) -> Unit,
    onDefaultProvider: (String) -> Unit,
) {
    val context = LocalContext.current
    var accounts by remember(server.id) { mutableStateOf<Map<String, String>?>(null) }
    var error by remember(server.id) { mutableStateOf<String?>(null) }
    LaunchedEffect(server.id) {
        try {
            accounts = listServerAccounts(context, server)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            error = accountReadError(e)
        }
    }
    AccountSlotFields(accounts, error, selected, defaultProvider, enabled, onSelected, onDefaultProvider)
}

@Composable
internal fun AccountSlotFields(
    loaded: Map<String, String>?,
    error: String?,
    selected: Map<String, String>,
    defaultProvider: String,
    enabled: Boolean,
    onSelected: (Map<String, String>) -> Unit,
    onDefaultProvider: (String) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        for ((provider, title) in listOf("vk" to "Аккаунт VK", "max" to "Аккаунт MAX")) {
            val options = listOf("" to "Нет") + loaded.orEmpty().filterValues { it == provider }.keys.map { it to it }
            MrttChoice(title, selected[provider].orEmpty(), options, enabled && loaded != null) { id ->
                onSelected(if (id.isEmpty()) selected - provider else selected + (provider to id))
            }
        }
        MrttChoice("Сервис по умолчанию", defaultProvider, listOf("vk" to "VK", "max" to "MAX"), enabled, onSelect = onDefaultProvider)
        if (error != null || loaded?.isEmpty() == true) {
            Text(error ?: "Аккаунтов на сервере пока нет. Добавьте их во вкладке «Аккаунты».", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
