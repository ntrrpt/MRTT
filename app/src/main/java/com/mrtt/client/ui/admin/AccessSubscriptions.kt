package com.mrtt.client.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.mrtt.client.AdminApiClient
import com.mrtt.client.LegacyMrttLink
import com.mrtt.client.ManagedServer
import com.mrtt.client.PeerAddress
import com.mrtt.client.SecureStringStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

private data class AccessSubscription(
    val id: String,
    val name: String,
    val sources: Set<String>,
    val accounts: Map<String, String> = emptyMap(),
    val provider: String = "vk",
    val members: List<AdminApiClient.AdminPassword> = emptyList(),
    val enabled: Boolean = true,
    val legacy: Boolean = false,
    val groupId: String = "",
    val maxDevices: Int = 0,
    val expiresAt: Long? = null,
    val devices: List<String> = emptyList(),
    val admission: JSONObject? = null,
    val nodes: List<String> = emptyList(),
)

private fun JSONObject.strings(name: String): Map<String, String> = optJSONObject(name)?.let { obj ->
    obj.keys().asSequence().associateWith(obj::getString)
}.orEmpty()

private suspend fun ManagedServer.subscriptions(body: JSONObject? = null): List<AccessSubscription> {
    AdminApiClient.configureServer(ip, apiPort, adminCertPin)
    val result = AdminApiClient.manage(ip, apiPort, adminApiToken, "/admin/subscriptions", body)
    val reply = when (result) {
        is AdminApiClient.Result.Success -> result.value
        is AdminApiClient.Result.Failure -> error(result.message)
    }.getJSONArray("subscriptions")
    return List(reply.length()) { index ->
        val item = reply.getJSONObject(index)
        val members = item.getJSONArray("members")
        val configs = List(members.length(), members::getJSONObject)
        AccessSubscription(item.getString("id"), item.getString("name"),
            configs.map { it.getString("source") }.toSet(), item.strings("accounts"),
            item.optString("provider", "vk"), configs.map(AdminApiClient::parsePassword), item.getBoolean("enabled"),
            groupId = item.optString("group_id"), maxDevices = item.optInt("max_devices"),
            expiresAt = item.optLong("expires_at").takeUnless { item.isNull("expires_at") },
            devices = item.optJSONArray("devices").strings(),
            admission = item.optJSONObject("admission"), nodes = item.optJSONArray("nodes").strings())
    }.sortedBy { it.name.lowercase() }
}

private fun JSONArray?.strings(): List<String> = this?.let { values -> List(values.length(), values::getString) }.orEmpty()

private fun ManagedServer.address(): String {
    val host = PeerAddress.host(ip).removeSurrounding("[", "]")
    return if (':' in host) "[$host]:$apiPort" else "$host:$apiPort"
}

private fun newAdmissionToken(): String = (UUID.randomUUID().toString() + UUID.randomUUID().toString()).replace("-", "")

private suspend fun linkedSubscriptions(
    server: ManagedServer, servers: List<ManagedServer>, subscription: AccessSubscription,
): Map<ManagedServer, AccessSubscription> = coroutineScope {
    val peers = subscription.nodes.filter { it != server.address() }
    val calls = peers.map { address ->
        val node = servers.firstOrNull { it.address() == address } ?: error("VPS $address отсутствует в списке")
        async { node to node.subscriptions().firstOrNull { it.id == subscription.id } }
    }
    mapOf(server to subscription) + calls.map { it.await() }.mapNotNull { (node, fragment) ->
        fragment?.let { node to it }
    }.toMap()
}

internal suspend fun removeServerSubscriptions(deleted: ManagedServer, servers: List<ManagedServer>) {
    if (deleted.adminApiToken.isBlank()) return
    for (subscription in deleted.subscriptions()) {
        val remaining = linkedSubscriptions(deleted, servers, subscription).filterKeys { it.id != deleted.id }
            .filterValues { it.members.isNotEmpty() || it.admission?.optString("endpoint").orEmpty().isBlank() }
        val remainingAddresses = JSONArray(remaining.keys.map { it.address() })
        val authority = when {
            remaining.isEmpty() -> null
            subscription.admission?.optString("endpoint").orEmpty().isBlank() -> remaining.keys.first()
            else -> remaining.keys.firstOrNull { it.address() == subscription.admission?.optString("endpoint") }
        }
        if (authority != null) {
            val token = subscription.admission?.optString("token")?.takeIf { it.isNotBlank() } ?: newAdmissionToken()
            val deviceList = JSONArray(remaining.values.flatMap { it.devices }.plus(subscription.devices).distinct())
            val ordered = listOf(authority) + remaining.keys.filter { it.id != authority.id }
            for (node in ordered) {
                val admission = JSONObject().put("token", token)
                if (node.id != authority.id) admission.put("endpoint", authority.address()).put("pin", authority.adminCertPin)
                val mutation = subscription.request("admission").put("admission", admission).put("nodes", remainingAddresses)
                if (node.id == authority.id) mutation.put("admitted_devices", deviceList)
                node.subscriptions(mutation)
            }
        }
        deleted.subscriptions(subscription.request("delete"))
    }
}

private data class NodeProfiles(val server: ManagedServer, val profiles: List<AdminApiClient.AdminPassword>?, val error: String? = null)

private fun AccessSubscription.request(operation: String) = JSONObject()
    .put("op", operation).put("id", id).put("name", name).put("sources", JSONArray(sources.toList()))
    .put("accounts", JSONObject(accounts)).put("provider", provider).put("enabled", enabled)
    .put("group_id", groupId)

@Composable
internal fun AccessSubscriptions(server: ManagedServer, servers: List<ManagedServer>, profiles: List<AdminApiClient.AdminPassword>, exits: ExitState,
    createOnEntry: Boolean, onCreateOpened: () -> Unit, onChanged: () -> Unit, modifier: Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var subscriptions by remember(server.id) { mutableStateOf<List<AccessSubscription>?>(null) }
    var previousSubscriptions by remember(server.id) { mutableStateOf<List<AccessSubscription>>(emptyList()) }
    var editing by remember(server.id) { mutableStateOf<AccessSubscription?>(null) }
    var details by remember(server.id) { mutableStateOf<AccessSubscription?>(null) }
    var deleting by remember(server.id) { mutableStateOf<AccessSubscription?>(null) }
    var bulk by remember(server.id) { mutableStateOf(false) }
    var message by remember(server.id) { mutableStateOf("") }
    var saving by remember(server.id) { mutableStateOf(false) }
    val legacyStore = remember(context) {
        context.getSharedPreferences("managed_subscriptions", android.content.Context.MODE_PRIVATE)
    }

    fun perform(block: suspend () -> Unit) {
        if (saving) return
        saving = true
        message = ""
        scope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { message = e.message ?: "Не удалось выполнить операцию." }
            finally { saving = false }
        }
    }

    suspend fun applyDefaults(node: ManagedServer, subscription: AccessSubscription) {
        val sources = subscription.sources.toList()
        val inherited = sources.zip(configBindings(context, node, sources)).toMap()
        val sourceDefaults = loadWorkerLimits(context, node, sources).defaults
        for ((entry, source) in subscription.members.zip(sources)) {
            val accounts = inherited[source].orEmpty() + subscription.accounts
            val inheritedProvider = sourceDefaults[source].orEmpty()
            val provider = when {
                subscription.provider in subscription.accounts -> subscription.provider
                inheritedProvider in accounts -> inheritedProvider
                subscription.provider in accounts -> subscription.provider
                else -> accounts.keys.firstOrNull() ?: subscription.provider
            }
            val remaining = entry.expiresAt - System.currentTimeMillis() / 1000
            val days = if (entry.expiresAt == 0L) 365 else ((remaining + 86_399) / 86_400).coerceIn(1, 365).toInt()
            bindConfigAccounts(context, node, accounts, days, entry.password)
            setConfigDefaultProvider(context, node, entry.password, provider)
        }
    }

    LaunchedEffect(server.id) {
        try {
            previousSubscriptions = withContext(Dispatchers.IO) {
                val saved = legacyStore.getString(server.id, null) ?: return@withContext emptyList()
                val items = JSONArray(checkNotNull(SecureStringStore(context).decrypt(saved)))
                List(items.length()) { index ->
                    val item = items.getJSONObject(index)
                    val members = item.getJSONArray("members")
                    AccessSubscription(item.getString("id"), item.getString("name"),
                        List(members.length(), members::getString).toSet(), item.strings("accounts"),
                        item.optString("provider", "vk"), legacy = true)
                }
            }
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { message = "Не удалось прочитать старые подписки." }
        try { subscriptions = server.subscriptions() }
        catch (e: CancellationException) { throw e }
        catch (e: Exception) { message = e.message ?: "Не удалось загрузить подписки." }
    }
    LaunchedEffect(createOnEntry, subscriptions != null) {
        if (createOnEntry && subscriptions != null) {
            editing = AccessSubscription(UUID.randomUUID().toString(), "", emptySet())
            onCreateOpened()
        }
    }

    LazyColumn(modifier, contentPadding = PaddingValues(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (message.isNotBlank()) item { Text(message, color = MaterialTheme.colorScheme.error) }
        if (subscriptions == null && message.isNotBlank()) item {
            OutlinedButton(onClick = { perform { subscriptions = server.subscriptions() } }) { Text("Повторить") }
        }
        if (!subscriptions.isNullOrEmpty()) item {
            OutlinedButton(enabled = !saving, onClick = { bulk = true }) { Text("Настройки всех подписок") }
        }
        val managed = subscriptions.orEmpty()
        items(managed + previousSubscriptions.filter { old -> managed.none { it.id == old.id } }, key = { it.id }) { subscription ->
            AppSectionCard(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f).clickable(enabled = !subscription.legacy) { details = subscription }) {
                        Text(subscription.name, style = MaterialTheme.typography.titleMedium)
                        Text(if (subscription.legacy) "Переиздать с отдельными ключами" else "Конфигов · ${subscription.members.size}",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (!subscription.legacy) Switch(subscription.enabled, enabled = !saving, onCheckedChange = { enabled ->
                        perform {
                            val fragments = linkedSubscriptions(server, servers, subscription)
                            for ((node, fragment) in fragments) node.subscriptions(fragment.copy(enabled = enabled).request("enable"))
                            subscriptions = server.subscriptions()
                            onChanged()
                        }
                    })
                    IconButton(enabled = !saving && subscriptions != null, onClick = { editing = subscription }) {
                        Icon(Icons.Filled.Edit, if (subscription.legacy) "Переиздать подписку" else "Редактировать подписку")
                    }
                    if (!subscription.legacy) IconButton(enabled = !saving, onClick = { deleting = subscription }) {
                        Icon(Icons.Filled.DeleteOutline, "Удалить подписку")
                    }
                }
            }
        }
        if (managed.isEmpty() && previousSubscriptions.isEmpty() && subscriptions != null) item { Text("Подписок пока нет") }
    }

    if (bulk) {
        var accounts by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
        var provider by remember { mutableStateOf("vk") }
        MrttDialog(onDismissRequest = { if (!saving) bulk = false }, title = { Text("Для всех подписок") },
            text = { AccountSlots(server, accounts, provider, !saving, { accounts = it }, { provider = it }) },
            confirmButton = {
                Button(enabled = !saving, onClick = {
                    perform {
                        for (subscription in subscriptions.orEmpty()) {
                            val fragments = linkedSubscriptions(server, servers, subscription)
                            for ((node, fragment) in fragments) {
                                val updated = fragment.copy(accounts = if (node.id == server.id) accounts else fragment.accounts,
                                    provider = provider)
                                applyDefaults(node, updated)
                                node.subscriptions(updated.request("defaults"))
                            }
                            subscriptions = server.subscriptions()
                        }
                        bulk = false
                        onChanged()
                    }
                }) { Text("Применить") }
            },
            dismissButton = { TextButton(enabled = !saving, onClick = { bulk = false }) { Text("Отмена") } })
    }

    editing?.let { initial ->
        key(initial.id) {
            var name by remember { mutableStateOf(initial.name) }
            var fragments by remember { mutableStateOf<Map<ManagedServer, AccessSubscription>?>(null) }
            var nodeProfiles by remember { mutableStateOf<List<NodeProfiles>>(emptyList()) }
            var selectedSources by remember { mutableStateOf(mapOf(server.id to initial.sources)) }
            var accountsByNode by remember { mutableStateOf(mapOf(server.id to initial.accounts)) }
            var accountNodeId by remember { mutableStateOf(server.id) }
            val candidatesByNode = (listOf(server) + servers.filter { it.id != server.id && it.adminApiToken.isNotBlank() })
            LaunchedEffect(initial.id, candidatesByNode) {
                try {
                    val current = linkedSubscriptions(server, servers, initial)
                    selectedSources = current.mapKeys { it.key.id }.mapValues { it.value.sources }
                    accountsByNode = current.mapKeys { it.key.id }.mapValues { it.value.accounts }
                    fragments = current
                    nodeProfiles = coroutineScope {
                        val queries = candidatesByNode.map { node ->
                            async {
                                if (node.id == server.id) NodeProfiles(node, profiles) else {
                                    AdminApiClient.configureServer(node.ip, node.apiPort, node.adminCertPin)
                                    when (val result = AdminApiClient.listPasswords(node.ip, node.apiPort, node.adminApiToken)) {
                                        is AdminApiClient.Result.Success -> NodeProfiles(node, result.value)
                                        is AdminApiClient.Result.Failure -> NodeProfiles(node, null, result.message)
                                    }
                                }
                            }
                        }
                        queries.map { it.await() }
                    }
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) { message = e.message ?: "Не удалось загрузить список VPS" }
            }
            var provider by remember { mutableStateOf(initial.provider) }
            var exit by remember { mutableStateOf<String?>(null) }
            var deviceLimit by remember { mutableStateOf(initial.maxDevices.coerceAtLeast(0).toString()) }
            var daysInput by remember { mutableStateOf("") }
            val maxDevices = deviceLimit.trim().toIntOrNull()?.takeIf { it in 0..10000 }
            val days = daysInput.trim().toIntOrNull()?.takeIf { it in 0..365 }
            MrttDialog(onDismissRequest = { if (!saving) editing = null }, title = { Text("Подписка MRTT") }, text = {
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(name, { name = it.take(100) }, Modifier.fillMaxWidth(),
                        label = { Text("Название") }, singleLine = true)
                    OutlinedTextField(deviceLimit, { value -> if (value.all(Char::isDigit)) deviceLimit = value.take(5) }, Modifier.fillMaxWidth(),
                        label = { Text("Лимит устройств подписки") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        supportingText = { Text("0 — без лимита устройств подписки") })
                    OutlinedTextField(daysInput, { daysInput = it.take(3) }, Modifier.fillMaxWidth(),
                        label = { Text("Срок действия, дней") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        supportingText = { Text(when (val expiry = initial.expiresAt) {
                            // Сервер не различает 0 и «нет срока» (effectiveExpiryLocked): срок
                            // берётся из профилей. Узлы подписки получают 0 от основного VPS.
                            null, 0L -> "0 — без собственного срока. Действуют сроки профилей"
                            else -> "До ${java.text.DateFormat.getDateInstance().format(java.util.Date(expiry * 1000))}. Пусто — сохранить"
                        }) })
                    if (initial.legacy) Text("Старые ссылки используют пароль исходного конфига. Раздайте новую ссылку после переиздания.")
                    if (candidatesByNode.size > 1) MrttChoice("Аккаунты подписки на VPS", accountNodeId,
                        candidatesByNode.map { it.id to "${it.name.ifBlank { "VPS" }} · ${it.ip}" },
                        enabled = !saving) { accountNodeId = it }
                    val accountNode = candidatesByNode.first { it.id == accountNodeId }
                    key(accountNodeId) {
                        AccountSlots(accountNode, accountsByNode[accountNodeId].orEmpty(), provider, !saving,
                            { accountsByNode = accountsByNode + (accountNodeId to it) }, { provider = it })
                    }
                    if (exits.exits.isNotEmpty()) {
                        MrttChoice("Каскад", exit ?: "keep", listOf("keep" to "Сохранить текущий",
                            "" to "Общий каскад сервера", EXIT_DIRECT to "Напрямую") + exits.exits.map { it.id to it.name },
                            enabled = !saving) { exit = it.takeUnless { value -> value == "keep" } }
                    }
                    Text("Профили подписки", style = MaterialTheme.typography.titleSmall)
                    if (nodeProfiles.isEmpty() && message.isBlank()) LinearProgressIndicator(Modifier.fillMaxWidth())
                    for (group in nodeProfiles) {
                        HorizontalDivider(Modifier.padding(top = 4.dp))
                        Text(group.server.name.ifBlank { "VPS" }, style = MaterialTheme.typography.titleSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            ServerCountryFlag(group.server.country)
                            Text(group.server.ip, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        val configured = selectedSources[group.server.id].orEmpty()
                        val available = group.profiles?.filter { !it.isDeactivated || it.password in configured }
                        if (available == null) Text(group.error.orEmpty(), color = MaterialTheme.colorScheme.error)
                        else if (available.isEmpty()) Text("Нет доступных профилей", style = MaterialTheme.typography.bodySmall)
                        else for (profile in available) {
                            val selected = profile.password in configured
                            val toggle = { checked: Boolean ->
                                selectedSources = selectedSources + (group.server.id to if (checked) configured + profile.password
                                    else configured - profile.password)
                            }
                            Row(Modifier.fillMaxWidth().toggleable(selected, enabled = !saving, role = Role.Checkbox,
                                onValueChange = toggle), verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(selected, onCheckedChange = null, modifier = Modifier.padding(12.dp))
                                Column {
                                    Text(profile.label.ifBlank { "Профиль MRTT" })
                                    if (profile.maxDevices > 0 && initial.name !in profile.subscriptionSlots &&
                                        profile.deviceIds.size + profile.subscriptionSlots.size >= profile.maxDevices) {
                                        Text("Лимит устройств профиля заполнен", style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                    if (message.isNotBlank()) Text(message, color = MaterialTheme.colorScheme.error)
                }
            }, confirmButton = {
                Button(enabled = !saving && name.isNotBlank() && maxDevices != null && fragments != null &&
                    (daysInput.isBlank() || days != null) && selectedSources.values.any { it.isNotEmpty() },
                    onClick = {
                    perform {
                        val current = checkNotNull(fragments)
                        val authorityAddress = initial.admission?.optString("endpoint").orEmpty()
                        val authority = if (authorityAddress.isBlank()) server
                            else current.keys.firstOrNull { it.address() == authorityAddress }
                                ?: error("VPS с устройствами подписки недоступен")
                        val nodes = listOf(authority) + candidatesByNode.filter { it.id != authority.id && !selectedSources[it.id].isNullOrEmpty() }
                        val isShared = initial.admission != null || nodes.size > 1
                        val token = if (isShared) initial.admission?.optString("token")?.takeIf { it.isNotBlank() }
                            ?: newAdmissionToken() else ""
                        var sharedExpiry: Long? = null
                        val sortedNodes = JSONArray(nodes.map { it.address() })
                        for (node in nodes) {
                            val old = current.entries.firstOrNull { it.key.id == node.id }?.value
                            val updated = (old ?: initial).copy(
                                name = name.trim(), sources = selectedSources[node.id].orEmpty(),
                                accounts = accountsByNode[node.id].orEmpty(), provider = provider,
                                groupId = old?.groupId.orEmpty(),
                            )
                            val mutation = updated.request("save").put("max_devices", maxDevices).put("nodes", sortedNodes)
                            if (isShared) {
                                val admission = JSONObject().put("token", token)
                                if (node.id != authority.id) admission.put("endpoint", authority.address()).put("pin", authority.adminCertPin)
                                mutation.put("admission", admission)
                            }
                            if (node.id == authority.id && days != null) mutation.put("days", days)
                            if (node.id != authority.id) sharedExpiry?.let { mutation.put("shared_expiry", it) }
                            val saved = node.subscriptions(mutation).first { it.id == initial.id }
                            if (node.id == authority.id) sharedExpiry = saved.expiresAt ?: 0L
                            applyDefaults(node, saved)
                            if (node.id == server.id && saved.members.isNotEmpty()) exit?.let {
                                setSubscriptionExit(context, node, saved.members.map { member -> member.password }, it)
                            }
                            if (initial.enabled != saved.enabled) node.subscriptions(saved.copy(enabled = initial.enabled).request("enable"))
                        }
                        for ((node, fragment) in current) {
                            if (nodes.none { it.id == node.id } && !fragment.legacy) node.subscriptions(fragment.request("delete"))
                        }
                        if (initial.legacy) {
                            withContext(Dispatchers.IO) {
                                val secrets = SecureStringStore(context)
                                val saved = legacyStore.getString(server.id, null)
                                if (saved != null) {
                                    val data = JSONArray(checkNotNull(secrets.decrypt(saved)))
                                    val remaining = JSONArray()
                                    for (index in 0 until data.length()) {
                                        val old = data.getJSONObject(index)
                                        if (old.getString("id") != initial.id) remaining.put(old)
                                    }
                                    check(legacyStore.edit().putString(server.id, secrets.encrypt(remaining.toString())).commit())
                                }
                            }
                            previousSubscriptions = previousSubscriptions.filterNot { it.id == initial.id }
                        }
                        subscriptions = server.subscriptions()
                        editing = null
                        onChanged()
                    }
                }) { Text("Сохранить") }
            }, dismissButton = { TextButton(enabled = !saving, onClick = { editing = null }) { Text("Отмена") } })
        }
    }

    deleting?.let { subscription ->
        MrttDialog(onDismissRequest = { if (!saving) deleting = null }, title = { Text("Удалить подписку?") },
            text = { Text("Сервер отзовёт все ключи подписки «${subscription.name}».") },
            confirmButton = { Button(enabled = !saving, onClick = {
                perform {
                    val fragments = linkedSubscriptions(server, servers, subscription)
                    for ((node, fragment) in fragments) node.subscriptions(fragment.request("delete"))
                    subscriptions = server.subscriptions()
                    deleting = null
                    onChanged()
                }
            }) { Text("Удалить") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { deleting = null }) { Text("Отмена") } })
    }

    details?.let { subscription ->
        var fragments by remember(subscription.id) { mutableStateOf<Map<ManagedServer, AccessSubscription>?>(null) }
        var loadError by remember(subscription.id) { mutableStateOf("") }
        var providers by remember(subscription.id) { mutableStateOf<Map<ManagedServer, WorkerLimitState>>(emptyMap()) }
        LaunchedEffect(subscription.id) {
            try {
                val linked = linkedSubscriptions(server, servers, subscription)
                providers = coroutineScope {
                    val queries = linked.map { (node, fragment) ->
                        async {
                            val defaults = try { loadWorkerLimits(context, node, fragment.members.map { it.password }) }
                            catch (e: CancellationException) { throw e }
                            catch (_: Exception) { WorkerLimitState() }
                            node to defaults
                        }
                    }
                    queries.map { it.await() }.toMap()
                }
                fragments = linked
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { loadError = e.message ?: "Не удалось загрузить профили подписки" }
        }
        val link = remember(fragments, providers) {
            val links = fragments.orEmpty().flatMap { (node, part) ->
                val port = if (node.manualPortsEnabled) node.dtlsPort else 56000
                part.members.map { member ->
                    val provider = providers[node]?.defaults?.get(member.password)?.takeIf(String::isNotBlank) ?: part.provider
                    member.label to accessProfileLink(member, node.ip, port, serverAccessJson(node, provider))
                }
            }
            if (links.isEmpty()) null else runCatching { LegacyMrttLink.shareSubscription(subscription.name, links) }.getOrNull()
        }
        val devices = fragments.orEmpty().values.flatMap { it.devices }.distinct().sorted()
        val qr by produceState<android.graphics.Bitmap?>(null, link) {
            value = withContext(Dispatchers.Default) { link?.let { generateQrCode(it, 720) } }
        }
        MrttDialog(onDismissRequest = { details = null }, title = { Text(subscription.name) },
            text = {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(if (subscription.enabled) "Подписка включена" else "Подписка отключена")
                    fragments.orEmpty().forEach { (node, fragment) ->
                        if (fragment.members.isNotEmpty()) Text("${node.name.ifBlank { "VPS" }} · ${node.ip} · ${fragment.members.size}")
                    }
                    Text("Устройства · ${devices.size} / ${subscription.maxDevices.takeIf { it > 0 } ?: "∞"}")
                    devices.forEach { id ->
                        Text(id.take(12), style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (loadError.isNotBlank()) Text(loadError, color = MaterialTheme.colorScheme.error)
                    else if (fragments == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                    else if (link == null) Text("Нет доступной ссылки подписки.")
                    else if (qr == null) Text("Если QR-код не появился, скопируйте ссылку.")
                    qr?.let { image ->
                        Image(image.asImageBitmap(), "QR-код подписки", Modifier.size(244.dp).background(Color.White).padding(10.dp))
                    }
                }
            }, confirmButton = {
                if (link != null) Button(onClick = { copyAccessLink(context, link) }) { Text("Копировать ссылку") }
            },
            dismissButton = { TextButton(onClick = { details = null }) { Text("Закрыть") } })
    }
}
