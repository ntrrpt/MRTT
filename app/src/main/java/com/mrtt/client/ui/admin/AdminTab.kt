package com.mrtt.client.ui

import com.mrtt.client.BINDING_PORT
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PauseCircle
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mrtt.client.AdminApiClient
import com.mrtt.client.ConnectionProfile
import com.mrtt.client.LegacyMrttLink
import com.mrtt.client.PeerAddress
import com.mrtt.client.ManagedServer
import com.mrtt.client.MRTTColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.material3.DropdownMenuItem
import androidx.activity.compose.BackHandler
import androidx.compose.material3.Switch
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.runtime.produceState
import androidx.compose.ui.platform.LocalContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccessListScreen(server: ManagedServer, servers: List<ManagedServer>, onBack: () -> Unit, section: Int = -1) {
    // section >= 0: раздел экрана сервера (0 конфиги, 1 подписки, 2 аккаунты) без своей шапки, как в MRTT 1.0.
    val embedded = section >= 0
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current

    val deployIp = server.ip
    val adminToken = server.adminApiToken
    val serverPort = server.apiPort
    val adminCertPin = server.adminCertPin

    AdminApiClient.configureServer(deployIp, serverPort, adminCertPin)

    var passwords by remember { mutableStateOf<List<AdminApiClient.AdminPassword>>(emptyList()) }
    // Какие аккаунты VK/MAX сервер выдаёт каждому конфигу (пароль → провайдер → аккаунт).
    var bindings by remember { mutableStateOf<Map<String, Map<String, String>>>(emptyMap()) }
    // Выходы каскада сервера и выход каждого конфига.
    var exitState by remember { mutableStateOf(ExitState()) }
    // Лимиты потоков серверной привязки: аккаунты и каждый конфиг.
    var workerLimits by remember { mutableStateOf(WorkerLimitState()) }
    var isLoading by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var showCreateSheet by remember { mutableStateOf(false) }
    var pendingDelete by remember { mutableStateOf<AdminApiClient.AdminPassword?>(null) }
    var busyPassword by remember { mutableStateOf<String?>(null) }
    var detailsEntry by remember { mutableStateOf<AdminApiClient.AdminPassword?>(null) }
    var editEntry by remember { mutableStateOf<AdminApiClient.AdminPassword?>(null) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var showActions by remember { mutableStateOf(false) }
    var providerAction by remember { mutableStateOf("") }
    var subscriptionsSelected by rememberSaveable { mutableStateOf(false) }
    var createSubscriptionOnEntry by remember { mutableStateOf(false) }
    var showCreateMenu by remember { mutableStateOf(false) }
    val back = {
        when {
            providerAction == "accounts" -> providerAction = ""
            subscriptionsSelected -> subscriptionsSelected = false
            else -> onBack()
        }
    }
    BackHandler(enabled = subscriptionsSelected || providerAction == "accounts", onBack = back)

    val filteredPasswords = remember(passwords, searchQuery) {
        val q = searchQuery.trim()
        passwords.filter { entry ->
            q.isBlank() || entry.label.contains(q, ignoreCase = true) || entry.password.contains(q, ignoreCase = true)
        }.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { entry: AdminApiClient.AdminPassword -> entry.label }.thenBy { it.password })
    }

    fun refresh() {
        if (deployIp.isBlank() || adminToken.isBlank() || adminCertPin.isBlank()) return
        isLoading = true
        errorMessage = null
        scope.launch {
            when (val result = AdminApiClient.listPasswords(deployIp, serverPort, adminToken)) {
                is AdminApiClient.Result.Success -> {
                    passwords = result.value
                    errorMessage = null
                    val list = result.value.map { it.password }
                    bindings = runCatching { list.zip(configBindings(context, server, list)).toMap() }.getOrDefault(bindings)
                    exitState = runCatching { loadExits(context, server, list) }.getOrDefault(exitState)
                    workerLimits = runCatching { loadWorkerLimits(context, server, list) }.getOrDefault(workerLimits)
                }
                is AdminApiClient.Result.Failure -> {
                    errorMessage = result.message
                }
            }
            isLoading = false
        }
    }

    LaunchedEffect(deployIp, adminToken, adminCertPin, serverPort) {
        refresh()
    }

    Box(modifier = Modifier.fillMaxSize()) {
        if (deployIp.isBlank() || adminToken.isBlank() || adminCertPin.isBlank()) {
            Box(
                modifier = Modifier.fillMaxSize().padding(horizontal = 24.dp),
                contentAlignment = Alignment.Center,
            ) {
                Column(
                    modifier = Modifier.widthIn(max = 340.dp).fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        Icons.Filled.Devices,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(48.dp),
                    )
                    Spacer(modifier = Modifier.height(24.dp))
                    Text(
                        "Для этого сервера ещё не настроена защищённая админ-панель — обновите сервер через деплой",
                        style = MaterialTheme.typography.bodyMedium.copy(lineHeight = 22.sp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(modifier = Modifier.height(30.dp))
                    OutlinedButton(
                        onClick = onBack,
                        modifier = Modifier.widthIn(max = 304.dp).fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Text("Назад к списку серверов")
                    }
                }
            }
        } else {
            Column(modifier = Modifier.fillMaxSize()) {
                if (embedded) {
                    when (section) {
                        0 -> Button(onClick = { showCreateSheet = true }, shape = CircleShape,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp)) { Text("Создать конфиг") }
                        1 -> Button(onClick = { createSubscriptionOnEntry = true }, shape = CircleShape,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp)) { Text("Создать подписку") }
                    }
                } else Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconButton(onClick = back) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Назад",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Text(
                         when {
                             providerAction == "accounts" -> "Аккаунты"
                             subscriptionsSelected -> "Подписки"
                             else -> "Пользователи"
                         },
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = { refresh() }, enabled = !isLoading) {
                        Icon(
                            Icons.Filled.Refresh,
                            contentDescription = "Обновить",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (providerAction != "accounts") Box {
                        IconButton(onClick = { showCreateMenu = true }) { Icon(Icons.Filled.Add, "Создать") }
                        MrttMenu(expanded = showCreateMenu, onDismissRequest = { showCreateMenu = false }) {
                            DropdownMenuItem(text = { Text("Создать конфиг") }, onClick = {
                                showCreateMenu = false
                                showCreateSheet = true
                            })
                            DropdownMenuItem(text = { Text("Создать подписку") }, onClick = {
                                showCreateMenu = false
                                createSubscriptionOnEntry = true
                                subscriptionsSelected = true
                            })
                        }
                    }
                    if (providerAction != "accounts" && !subscriptionsSelected) Box {
                        IconButton(onClick = { showActions = true }) { Icon(Icons.Filled.MoreVert, "Действия") }
                        MrttMenu(expanded = showActions, onDismissRequest = { showActions = false }) {
                            DropdownMenuItem(text = { Text("Подписки") }, onClick = {
                                showActions = false
                                createSubscriptionOnEntry = false
                                subscriptionsSelected = true
                            })
                            DropdownMenuItem(text = { Text("Управление аккаунтами") }, onClick = {
                                showActions = false
                                providerAction = "accounts"
                            })
                            DropdownMenuItem(text = { Text("Каскад") }, onClick = {
                                showActions = false
                                providerAction = "Каскад"
                            })
                        }
                    }
                }

                if (providerAction == "accounts" || section == 2) {
                    var accountList by remember(server.id) { mutableStateOf<Result<Map<String, String>>?>(null) }
                    Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        ProviderAccountFields(server, emptyMap(), "vk", true, {}, {}, manage = true,
                            onAccountList = { accountList = it })
                        ApplyAccountsToAllCard(server, passwords, accountList) { refresh() }
                    }
                } else {
                val subscriptionsShown = if (embedded) section == 1 else subscriptionsSelected
                if (!subscriptionsShown) OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 4.dp),
                    placeholder = { Text("Поиск") },
                    singleLine = true,
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(Icons.Filled.Close, contentDescription = "Очистить")
                            }
                        }
                    },
                    shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),
                )

                errorMessage?.let { msg ->
                    AppSectionCard(
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                    ) {
                        Text(
                            "Не удалось загрузить: $msg",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }

                if (subscriptionsShown) {
                    AccessSubscriptions(server, servers, passwords, exitState, createSubscriptionOnEntry,
                        { createSubscriptionOnEntry = false }, { refresh() }, Modifier.weight(1f))
                } else if (isLoading && passwords.isEmpty()) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator()
                    }
                } else if (passwords.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            "Паролей пока нет",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else if (filteredPasswords.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            "Ничего не найдено по запросу «$searchQuery»",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 4.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        items(filteredPasswords, key = { it.password }) { entry ->
                            AdminPasswordCard(
                                entry = entry,
                                accounts = bindings[entry.password].orEmpty(),
                                exit = exitLabel(exitState, entry.password, server.ip),
                                isBusy = busyPassword == entry.password,
                                onOpenDetails = { detailsEntry = entry },
                                onEdit = { editEntry = entry },
                                onToggleActive = {
                                    busyPassword = entry.password
                                    scope.launch {
                                        val result = if (entry.isDeactivated) {
                                            AdminApiClient.activatePassword(deployIp, serverPort, adminToken, entry.password)
                                        } else {
                                            AdminApiClient.deactivatePassword(deployIp, serverPort, adminToken, entry.password)
                                        }
                                        when (result) {
                                            is AdminApiClient.Result.Failure -> errorMessage = result.message
                                            is AdminApiClient.Result.Success -> passwords = passwords.map {
                                                if (it.password == entry.password) result.value else it
                                            }
                                        }
                                        busyPassword = null
                                    }
                                },
                                onDelete = { pendingDelete = entry },
                            )
                        }
                        item { Spacer(modifier = Modifier.height(96.dp)) }
                    }
                }
                }
            }
        }
    }

    when (providerAction) {
        "Каскад" -> ServerCascadeDialog(server, servers) { providerAction = "" }
    }

    if (showCreateSheet) {
        var saving by remember { mutableStateOf(false) }
        var failure by remember { mutableStateOf("") }
        PasswordFormSheet(
            existing = null,
            server = server,
            saving = saving,
            failure = failure,
            onDismiss = { showCreateSheet = false },
            exits = exitState.exits,
            onSubmit = { label, days, maxDevices, accounts, provider, exit ->
                saving = true
                failure = ""
                scope.launch {
                    try {
                        val lifetime = days ?: 30
                        when (val result = AdminApiClient.createPassword(deployIp, serverPort, adminToken, "", lifetime, maxDevices, label)) {
                            is AdminApiClient.Result.Failure -> failure = result.message
                            is AdminApiClient.Result.Success -> {
                                val entry = result.value
                                try {
                                    if (exit.isNotEmpty()) setConfigExit(context, server, entry.password, exit)
                                    if (accounts.isNotEmpty()) {
                                        bindConfigAccounts(context, server, accounts, lifetime, entry.password)
                                        setConfigDefaultProvider(context, server, entry.password, provider)
                                        // Окно деталей строит ссылку из workerLimits; refresh() ещё не
                                        // успел их перечитать, и первая ссылка выходила без prov:max.
                                        workerLimits = workerLimits.copy(defaults = workerLimits.defaults + (entry.password to provider))

                                    }
                                } catch (e: Exception) {
                                    withContext(kotlinx.coroutines.NonCancellable) {
                                        AdminApiClient.deletePassword(deployIp, serverPort, adminToken, entry.password)
                                    }
                                    throw e
                                }
                                showCreateSheet = false
                                detailsEntry = entry
                                refresh()
                            }
                        }
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (_: Exception) { failure = "Не удалось сохранить привязку. Проверьте SSH и доступность сервера." }
                    finally { saving = false }
                }
            }
        )
    }

    editEntry?.let { entry ->
        var saving by remember(entry.password) { mutableStateOf(false) }
        var failure by remember(entry.password) { mutableStateOf("") }
        PasswordFormSheet(
            existing = entry,
            server = server,
            saving = saving,
            failure = failure,
            initialAccounts = bindings[entry.password].orEmpty(),
            exits = exitState.exits,
            initialExit = exitState.configs[entry.password].orEmpty(),
            initialDefault = workerLimits.defaults[entry.password].orEmpty(),
            onDismiss = { editEntry = null },
            onSubmit = { label, days, maxDevices, accounts, provider, exit ->
                saving = true
                failure = ""
                scope.launch {
                    var apiSaved = false
                    try {
                    // expiresAt == 0 — бессрочный пароль: раньше привязка получала 1 день и слетала назавтра.
                    val remaining = if (entry.expiresAt == 0L) 365 else
                        ((entry.expiresAt - System.currentTimeMillis() / 1000 + 86_399) / 86_400).coerceIn(1, 365).toInt()
                    val result = AdminApiClient.updatePassword(
                        host = deployIp,
                        port = serverPort,
                        adminPassword = adminToken,
                        password = entry.password,
                        label = label,
                        vkHash = null,
                        maxDevices = maxDevices,
                        days = days,
                    )
                    if (result is AdminApiClient.Result.Failure) {
                        failure = result.message
                    } else {
                        apiSaved = true
                        // Ссылка конфига не меняется: меняется только то, какой аккаунт сервер выдаёт этому паролю.
                        if (accounts != bindings[entry.password].orEmpty()) {
                            bindConfigAccounts(context, server, accounts, days ?: remaining, entry.password)
                        }
                        if (exit != exitState.configs[entry.password].orEmpty()) setConfigExit(context, server, entry.password, exit)
                        if (accounts.isNotEmpty()) {
                            if (provider != workerLimits.defaults[entry.password]) setConfigDefaultProvider(context, server, entry.password, provider)

                        }
                        editEntry = null
                        refresh()
                    }
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (_: Exception) {
                        // Название, срок и лимит уже записаны через API: раньше это
                        // выглядело как полный отказ, а список не перечитывался.
                        failure = if (apiSaved) {
                            refresh()
                            "Название, срок и лимит устройств сохранены, но аккаунты, выход или провайдер не применены. Проверьте SSH и сохраните ещё раз."
                        } else "Не удалось сохранить конфиг. Проверьте SSH и доступность сервера."
                    }
                    finally { saving = false }
                }
            }
        )
    }

    detailsEntry?.let { entry ->
        PasswordDetailsSheet(
            entry = entry,
            server = server,
            serverId = server.id,
            host = deployIp,
            port = serverPort,
            peerPort = if (server.manualPortsEnabled) server.dtlsPort else 56000,
            adminPassword = adminToken,
            access = serverAccessJson(server, workerLimits.defaults[entry.password]),
            onDismiss = { detailsEntry = null },
            onEntryUpdated = { updated ->
                detailsEntry = updated
                passwords = passwords.map { if (it.password == updated.password) updated else it }
            },
            onError = { msg -> errorMessage = msg },
        )
    }

    pendingDelete?.let { entry ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text("Удалить пароль?") },
            text = { Text("Пароль «${entry.label}» и все привязанные устройства будут удалены безвозвратно.") },
            confirmButton = {
                TextButton(onClick = {
                    val target = entry.password
                    pendingDelete = null
                    busyPassword = target
                    scope.launch {
                        val result = AdminApiClient.deletePassword(deployIp, serverPort, adminToken, target)
                        if (result is AdminApiClient.Result.Failure) {
                            errorMessage = result.message
                        }
                        busyPassword = null
                        refresh()
                    }
                }) {
                    Text("Удалить", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) { Text("Отмена") }
            }
        )
    }
}

@Composable
private fun AdminPasswordCard(
    entry: AdminApiClient.AdminPassword,
    accounts: Map<String, String>,
    exit: String,
    isBusy: Boolean,
    onOpenDetails: () -> Unit,
    onEdit: () -> Unit,
    onToggleActive: () -> Unit,
    onDelete: () -> Unit,
) {
    val dateFormat = remember { SimpleDateFormat("dd.MM.yyyy", Locale.getDefault()) }
    val expiresText = if (entry.expiresAt > 0) {
        dateFormat.format(Date(entry.expiresAt * 1000))
    } else {
        "бессрочно"
    }

    val titleText = entry.label.ifBlank { "Конфиг MRTT" }

    AppSectionCard(
        modifier = Modifier.clickable(onClick = onOpenDetails),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 18.dp),
        shadowElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        titleText,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        softWrap = false,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                }
            }
            Switch(checked = !entry.isDeactivated, onCheckedChange = { onToggleActive() }, enabled = !isBusy,
                modifier = Modifier.semantics { contentDescription = "Доступ к конфигу" })
            IconButton(onClick = onEdit, enabled = !isBusy) {
                Icon(Icons.Filled.Edit, "Редактировать конфиг", modifier = Modifier.size(20.dp))
            }
            IconButton(onClick = onDelete, enabled = !isBusy) {
                Icon(Icons.Filled.DeleteOutline, "Удалить", modifier = Modifier.size(20.dp))
            }
        }

        // Настройки конфига отдельными строками на всю ширину: ничего не обрезается.
        Row(Modifier.fillMaxWidth()) {
            InfoStat(label = "Аккаунт VK", value = accounts["vk"] ?: "нет", modifier = Modifier.weight(1f))
            InfoStat(label = "Аккаунт MAX", value = accounts["max"] ?: "нет", modifier = Modifier.weight(1f))
        }
        Row(Modifier.fillMaxWidth()) {
            InfoStat(label = "Выход по умолчанию", value = exit, modifier = Modifier.weight(1f))
        }
        entry.subscriptionSlots.forEach { name ->
            Text("Подписка - $name", style = MaterialTheme.typography.bodySmall)
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            InfoStat(label = "Истекает", value = expiresText, modifier = Modifier.weight(1f))
            InfoStat(label = "Устройства", value = "${entry.deviceIds.size + entry.subscriptionSlots.size}/${entry.maxDevices.takeIf { it > 0 } ?: "∞"}", modifier = Modifier.weight(1f))
            InfoStat(label = "Трафик", value = formatBytes(entry.upBytes + entry.downBytes), modifier = Modifier.weight(1f))
        }

    }
}

@Composable
private fun StatusChip(text: String, color: Color) {
    Surface(
        color = color.copy(alpha = 0.16f),
        contentColor = color,
        shape = androidx.compose.foundation.shape.RoundedCornerShape(8.dp),
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
private fun InfoStat(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
            maxLines = 1,
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            softWrap = false,
            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
        )
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0) return "0 МБ"
    val mb = bytes / 1024.0 / 1024.0
    return if (mb >= 1024) "%.2f ГБ".format(mb / 1024.0) else "%.1f МБ".format(mb)
}

/**
 * Форма создания/редактирования пароля доступа — один и тот же UI для
 * обоих случаев, различается только заголовком/кнопкой и тем, что при
 * редактировании поля предзаполнены текущими значениями. days трактуется
 * как "продлить ещё на N дней от сейчас" в обоих случаях — так же, как
 * работает /new в Telegram-боте.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PasswordFormSheet(
    existing: AdminApiClient.AdminPassword?,
    server: ManagedServer? = null,
    saving: Boolean = false,
    failure: String = "",
    onDismiss: () -> Unit,
    initialAccounts: Map<String, String> = emptyMap(),
    exits: List<ServerExit> = emptyList(),
    initialExit: String = "",
    initialDefault: String = "",
    onSubmit: (label: String, days: Int?, maxDevices: Int, accounts: Map<String, String>, provider: String, exit: String) -> Unit,
) {
    val isEdit = existing != null
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var label by rememberSaveable(existing?.password) { mutableStateOf(existing?.label.orEmpty()) }
    var daysInput by rememberSaveable(existing?.password) { mutableStateOf(if (isEdit) "" else "30") }
    var maxDevicesInput by rememberSaveable(existing?.password) {
        mutableStateOf(existing?.maxDevices?.takeIf { it > 0 }?.toString().orEmpty())
    }

    var accounts by remember(initialAccounts) { mutableStateOf(initialAccounts) }
    var provider by remember(initialAccounts, initialDefault) {
        mutableStateOf(initialDefault.ifBlank { initialAccounts.keys.firstOrNull() ?: "vk" })
    }
    var exit by remember(initialExit) { mutableStateOf(initialExit) }
    ModalBottomSheet(onDismissRequest = { if (!saving) onDismiss() }, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                if (isEdit) "Редактировать профиль" else "Новый профиль",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )

            OutlinedTextField(
                value = label,
                onValueChange = { label = it },
                label = { Text("Имя (кому выдан)") },
                placeholder = { Text("например, Иван Петров") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = daysInput,
                    onValueChange = { value -> if (value.all { it.isDigit() } && value.length <= 3) daysInput = value },
                    label = { Text(if (isEdit) "Продлить (дней)" else "Дней") },
                    supportingText = { Text("0 — бессрочно") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                )
                OutlinedTextField(
                    value = maxDevicesInput,
                    onValueChange = { value -> if (value.all { it.isDigit() } && value.length <= 2) maxDevicesInput = value },
                    label = { Text("Устройств") },
                    placeholder = { Text("Без лимита") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                )
            }
            if (isEdit) {
                Text(
                    "Оставьте «Продлить» пустым, чтобы не менять срок действия.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (server != null) {
                AccountSlots(server, accounts, provider, !saving, { accounts = it }, { provider = it })
                MrttChoice("Выходной IP", exit, listOf("" to "Как на сервере", EXIT_DIRECT to "Этот сервер") +
                    exits.map { it.id to it.name }, !saving) { exit = it }
                if (isEdit && accounts.isNotEmpty()) Text("Для выбранных аккаунтов будет создана новая ссылка.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (failure.isNotBlank()) Text(failure, color = MaterialTheme.colorScheme.error)
            Button(
                onClick = {
                    val days = if (isEdit) {
                        daysInput.toIntOrNull()?.coerceIn(0, 365)
                    } else {
                        daysInput.toIntOrNull()?.coerceIn(0, 365) ?: 30
                    }
                    val maxDevices = maxDevicesInput.toIntOrNull()?.takeIf { it > 0 } ?: -1
                    onSubmit(label.trim(), days, maxDevices, accounts, provider, exit)
                },
                // Без аккаунтов получается обычная ссылка: пользователь войдёт своим аккаунтом или привязку добавят позже.
                enabled = !saving && label.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (saving) "Создаём…" else if (isEdit) "Сохранить" else "Создать")
            }
            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PasswordDetailsSheet(
    entry: AdminApiClient.AdminPassword,
    server: ManagedServer,
    serverId: String,
    host: String,
    port: Int,
    peerPort: Int,
    adminPassword: String,
    access: String,
    onDismiss: () -> Unit,
    onEntryUpdated: (AdminApiClient.AdminPassword) -> Unit,
    onError: (String) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var unbindingDeviceId by remember(entry.password) { mutableStateOf<String?>(null) }

    val link by produceState<String?>(null, entry, host, peerPort) {
        value = withContext(Dispatchers.IO) {
            accessProfileLink(entry, host, peerPort, access)
        }
    }
    val mrttLink = link ?: return
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            ProfileLinkPreview(entry.label.ifBlank { entry.password }, mrttLink) {
                clipboard.setText(AnnotatedString(mrttLink))
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            InfoStat(label = "Пароль", value = entry.password)
            Spacer(modifier = Modifier.height(4.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                InfoStat(
                    label = "Устройства",
                    value = "${entry.deviceIds.size + entry.subscriptionSlots.size}/${entry.maxDevices.takeIf { it > 0 } ?: "∞"}",
                    modifier = Modifier.weight(1f),
                )
                InfoStat(
                    label = "Трафик",
                    value = formatBytes(entry.upBytes + entry.downBytes),
                    modifier = Modifier.weight(1f),
                )
            }
            // Как в MRTT 1.0: сброс трафика и группа с правилом маршрутизации.
            ConfigManageRows(server, entry) {
                scope.launch {
                    (AdminApiClient.listPasswords(host, port, adminPassword) as? AdminApiClient.Result.Success)
                        ?.value?.firstOrNull { it.password == entry.password }?.let(onEntryUpdated)
                }
            }

            if (entry.deviceIds.isNotEmpty() || entry.subscriptionSlots.isNotEmpty()) {
                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                Text(
                    "Привязанные устройства",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    entry.subscriptionSlots.forEach { name ->
                        Text("Подписка - $name", style = MaterialTheme.typography.bodyMedium)
                    }
                    entry.deviceIds.forEach { deviceId ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                deviceId,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                maxLines = 1,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            if (unbindingDeviceId == deviceId) {
                                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            } else {
                                IconButton(
                                    onClick = {
                                        unbindingDeviceId = deviceId
                                        scope.launch {
                                            val result = AdminApiClient.unbindDevice(host, port, adminPassword, entry.password, deviceId)
                                            when (result) {
                                                is AdminApiClient.Result.Success -> onEntryUpdated(result.value)
                                                is AdminApiClient.Result.Failure -> onError(result.message)
                                            }
                                            unbindingDeviceId = null
                                        }
                                    },
                                    modifier = Modifier.size(32.dp),
                                ) {
                                    Icon(
                                        Icons.Filled.Close,
                                        contentDescription = "Открепить устройство",
                                        tint = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

internal fun accessProfileLink(entry: AdminApiClient.AdminPassword, host: String, peerPort: Int, access: String = ""): String {
    val hostname = PeerAddress.host(host).removeSurrounding("[", "]")
    val address = if (':' in hostname) "[$hostname]" else hostname
    val name = entry.label.ifBlank { "MRTT $hostname" }
    return LegacyMrttLink.shareProfile(ConnectionProfile("", name, "$address:$peerPort", "", 9, 9000,
        entry.password, diagKey = entry.diagKey, serverAccess = access))
}

/**
 * Что кладётся в ссылку конфига, чтобы получать TURN без прямой связи с VPS:
 * отпечаток сертификата API и параметры DNS-туннеля, если он установлен.
 */
internal fun serverAccessJson(server: ManagedServer, provider: String? = null): String {
    if (server.adminCertPin.isBlank()) return ""
    val access = org.json.JSONObject().put("pin", server.adminCertPin)
    // Порт API, если он не стандартный: по нему приложение получает TURN от сервера.
    if (server.apiPort != BINDING_PORT) access.put("bp", server.apiPort)
    if (provider == "vk" || provider == "max") access.put("prov", provider)
    if (server.dnsDomain.isNotBlank() && server.dnsKey.isNotBlank()) access.put("dns", server.dnsDomain).put("dk", server.dnsKey)
    return access.toString()
}

@Composable
internal fun LinkRow(label: String, value: String, onCopy: () -> Unit) {
    Column {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
        )
        Spacer(modifier = Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                value,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                maxLines = 1,
                softWrap = false,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            IconButton(onClick = onCopy, modifier = Modifier.size(36.dp)) {
                Icon(
                    Icons.Filled.ContentCopy,
                    contentDescription = "Скопировать",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

/** Через что выходит конфиг с учётом приоритета, как это решает сервер. */
private fun exitLabel(state: ExitState, password: String, entryHost: String): String {
    val own = state.configs[password].orEmpty()
    val chosen = own.ifEmpty { state.defaultExit }
    val exit = state.exits.firstOrNull { it.id == chosen } ?: return "Входная нода [$entryHost]"
    return "${exit.name} [${exit.host}]"
}

/** Один выбор аккаунтов VK/MAX и сервиса по умолчанию для всех конфигов сервера сразу. */
@Composable
private fun ApplyAccountsToAllCard(
    server: ManagedServer,
    configs: List<AdminApiClient.AdminPassword>,
    accountList: Result<Map<String, String>>?,
    onApplied: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var accounts by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var provider by remember { mutableStateOf("vk") }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    val available = accountList?.getOrNull()
    LaunchedEffect(available) {
        if (available != null) accounts = accounts.filter { (provider, id) -> available[id] == provider }
    }
    AppSectionCard(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Для всех конфигов", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        val loadError = if (accountList?.isFailure == true) "Не удалось загрузить список аккаунтов VPS." else null
        AccountSlotFields(available, loadError, accounts, provider, !busy && available != null, { accounts = it }, { provider = it })
        Button(enabled = !busy && configs.isNotEmpty() && available != null && accounts.all { (provider, id) -> available[id] == provider },
            shape = CircleShape, modifier = Modifier.fillMaxWidth(), onClick = {
            busy = true
            scope.launch {
                // Итог по каждому конфигу: при обрыве SSH на середине раньше было
                // неизвестно, какие конфиги уже получили новые аккаунты.
                val failed = mutableListOf<String>()
                try {
                    for (entry in configs) {
                        try {
                            val days = if (entry.expiresAt == 0L) 365 else
                                ((entry.expiresAt - System.currentTimeMillis() / 1000 + 86_399) / 86_400).coerceIn(1, 365).toInt()
                            bindConfigAccounts(context, server, accounts, days, entry.password)
                            setConfigDefaultProvider(context, server, entry.password, provider)
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            failed += entry.label.ifBlank { entry.password.take(6) + "…" }
                        }
                    }
                    if (failed.size < configs.size) onApplied()
                    message = if (failed.isEmpty()) "Применено к конфигам: ${configs.size}"
                    else "Применено: ${configs.size - failed.size} из ${configs.size}. Не применено: ${failed.joinToString()}. " +
                        "Проверьте SSH и обновите MRTT на сервере."
                } finally { busy = false }
            }
        }) { Text(if (busy) "Применяем…" else "Применить ко всем конфигам") }
        if (message.isNotEmpty()) Text(message, style = MaterialTheme.typography.bodySmall)
    }
}
