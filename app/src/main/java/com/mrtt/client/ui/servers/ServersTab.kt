package com.mrtt.client.ui

import androidx.compose.ui.graphics.Color

import android.content.Intent
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.People
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.mrtt.client.ManagedServer
import com.mrtt.client.ServersStore
import kotlinx.coroutines.launch

private sealed class ServersTabScreen {
    object ServerList : ServersTabScreen()
    data class ServerOverview(val serverId: String) : ServersTabScreen()
    data class AccessList(val serverId: String) : ServersTabScreen()
}

@Composable
internal fun ServersTab(serversStore: ServersStore, servers: List<ManagedServer>?) {
    LaunchedEffect(servers?.map { it.id to it.ip }) {
        for (server in servers.orEmpty().filter { it.country.isBlank() }) {
            serversStore.backfillCountry(server.id, server.ip, lookupServerCountry(server.ip))
        }
    }
    var screen by rememberSaveable(stateSaver = ServersTabScreenSaver) {
        mutableStateOf<ServersTabScreen>(ServersTabScreen.ServerList)
    }
    var editing by rememberSaveable { mutableStateOf<String?>(null) }

    // На экранах конкретного сервера системный жест «Назад» должен вернуться
    // к списку серверов, а не закрыть Activity.
    BackHandler(enabled = screen !is ServersTabScreen.ServerList) {
        screen = when (val current = screen) {
            is ServersTabScreen.AccessList -> ServersTabScreen.ServerOverview(current.serverId)
            is ServersTabScreen.ServerOverview -> ServersTabScreen.ServerList
            is ServersTabScreen.ServerList -> ServersTabScreen.ServerList
        }
    }

    val screenStateHolder = rememberSaveableStateHolder()
    val screenKey = when (val current = screen) {
        ServersTabScreen.ServerList -> "list"
        is ServersTabScreen.ServerOverview -> "overview:${current.serverId}"
        is ServersTabScreen.AccessList -> "access:${current.serverId}"
    }
    screenStateHolder.SaveableStateProvider(screenKey) {
        when (val s = screen) {
            is ServersTabScreen.ServerList -> ServerListScreen(
                loadedServers = servers,
                onOpenServer = { id -> screen = ServersTabScreen.ServerOverview(id) },
                onAddServer = { editing = "" },
            )
            is ServersTabScreen.ServerOverview -> ServerOverviewHost(
                serversStore = serversStore,
                servers = servers,
                serverId = s.serverId,
                onOpenAccess = { screen = ServersTabScreen.AccessList(s.serverId) },
                onOpenDeploy = { editing = s.serverId },
                onBack = { screen = ServersTabScreen.ServerList },
            )
            is ServersTabScreen.AccessList -> AccessListHost(
                servers = servers,
                serverId = s.serverId,
                onBack = { screen = ServersTabScreen.ServerOverview(s.serverId) },
            )
        }
    }
    editing?.let { id ->
        ServerForm(id.ifEmpty { null }, onSave = { savedId ->
            editing = null
            screen = ServersTabScreen.ServerOverview(savedId)
        }, onClose = { editing = null })
    }
}

/**
 * Простой saver для sealed-состояния навигации: сериализуем в пару
 * (тип, id-или-null) строками — тот же подход, что и остальной rememberSaveable
 * в этом файле, без внешних зависимостей вроде kotlinx.serialization.
 */
private val ServersTabScreenSaver = androidx.compose.runtime.saveable.Saver<ServersTabScreen, List<String>>(
    save = { state ->
        when (state) {
            is ServersTabScreen.ServerList -> listOf("list")
            is ServersTabScreen.ServerOverview -> listOf("overview", state.serverId)
            is ServersTabScreen.AccessList -> listOf("access", state.serverId)
        }
    },
    restore = { saved ->
        when (saved.getOrNull(0)) {
            "overview" -> ServersTabScreen.ServerOverview(saved.getOrElse(1) { "" })
            "access" -> ServersTabScreen.AccessList(saved.getOrElse(1) { "" })
            "deploy" -> saved.getOrNull(1)?.takeIf(String::isNotBlank)?.let { ServersTabScreen.ServerOverview(it) }
                ?: ServersTabScreen.ServerList
            else -> ServersTabScreen.ServerList
        }
    }
)

/**
 * Ждём появления сервера с нужным id в потоке ServersStore.servers (после
 * навигации из ServerList он гарантированно там уже есть) и передаём его в
 * AccessListScreen. Если сервер вдруг исчез (удалили в другом месте) —
 * откатываемся на список.
 */
@Composable
private fun AccessListHost(
    servers: List<ManagedServer>?,
    serverId: String,
    onBack: () -> Unit,
) {
    val server = servers?.find { it.id == serverId }
    LaunchedEffect(servers, serverId) {
        if (servers != null && server == null) {
            onBack()
        }
    }

    if (server != null) {
        AccessListScreen(server = server, servers = servers.orEmpty(), onBack = onBack)
    } else {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }
    }
}

@Composable
private fun ServerOverviewHost(
    serversStore: ServersStore,
    servers: List<ManagedServer>?,
    serverId: String,
    onOpenAccess: () -> Unit,
    onOpenDeploy: () -> Unit,
    onBack: () -> Unit,
) {
    val server = servers?.find { it.id == serverId }
    val scope = rememberCoroutineScope()
    var showActions by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var deleteError by remember { mutableStateOf("") }
    // Очистка не удалась (VPS уже удалён у хостера или недоступен): даём удалить
    // запись только из приложения, иначе мёртвый VPS нельзя убрать из списка.
    var cleanupFailed by remember { mutableStateOf(false) }
    val context = LocalContext.current
    var showRename by remember { mutableStateOf(false) }
    var showInstall by remember { mutableStateOf(false) }
    var showUninstall by remember { mutableStateOf(false) }

    LaunchedEffect(servers, serverId) {
        if (servers != null && server == null) onBack()
    }

    if (server == null) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }
    } else {
        ServerOverviewScreen(
            server = server,
            servers = servers.orEmpty(),
            onOpenAccess = onOpenAccess,
            onOpenDeploy = onOpenDeploy,
            onInstall = { showInstall = true },
            onUninstall = { showUninstall = true },
            onBack = onBack,
            showActions = showActions,
            onShowActions = { showActions = it },
            onRename = { showRename = true },
            onDelete = { deleteError = ""; cleanupFailed = false; showDeleteConfirm = true },
        )
        if (showInstall) ServerInstallDialog(server) { showInstall = false }
        if (showUninstall) ServerInstallDialog(server, uninstall = true) { showUninstall = false }
        if (showRename) {
            SaveServerNameDialog(
                initialName = server.name.ifBlank { server.ip },
                onDismiss = { showRename = false },
                onConfirm = { name ->
                    scope.launch { serversStore.updateServer(server.copy(name = name)) }
                    showRename = false
                }
            )
        }
        if (showDeleteConfirm) {
            MrttDialog(
                onDismissRequest = { if (!deleting) showDeleteConfirm = false },
                title = { Text("Удалить VPS?") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Каскады с этим VPS будут удалены, а его профили исчезнут из подписок. Связанные правила серверной маршрутизации переключатся на «Напрямую».")
                        if (deleting) LinearProgressIndicator(Modifier.fillMaxWidth())
                        if (deleteError.isNotBlank()) Text(deleteError, color = MaterialTheme.colorScheme.error)
                        if (cleanupFailed) Text("Можно удалить VPS только из приложения. Каскады и подписки, которые " +
                            "ссылаются на него на других VPS, тогда останутся — уберите их вручную.")
                    }
                },
                confirmButton = {
                    Button(
                        enabled = !deleting,
                        onClick = {
                            deleting = true
                            deleteError = ""
                            val force = cleanupFailed
                            scope.launch {
                                try {
                                    if (!force) {
                                        removeServerCascades(context, server, servers.orEmpty())
                                        removeServerSubscriptions(server, servers.orEmpty())
                                    }
                                    serversStore.deleteServer(server.id)
                                    onBack()
                                } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                                catch (e: Exception) {
                                    deleteError = e.message ?: "Не удалось проверить каскады на VPS"
                                    cleanupFailed = true
                                } finally { deleting = false }
                            }
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    ) { Text(if (cleanupFailed) "Удалить без очистки" else "Удалить") }
                },
                dismissButton = { TextButton(enabled = !deleting, onClick = { showDeleteConfirm = false }) { Text("Отмена") } },
            )
        }
    }
}

@Composable
private fun ServerOverviewScreen(
    server: ManagedServer,
    servers: List<ManagedServer>,
    onOpenAccess: () -> Unit,
    onOpenDeploy: () -> Unit,
    onInstall: () -> Unit,
    onUninstall: () -> Unit,
    onBack: () -> Unit,
    showActions: Boolean,
    onShowActions: (Boolean) -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    val deployments by DeploymentQueue.entries.collectAsStateWithLifecycle()
    val activeDeployment by DeploymentQueue.activeId.collectAsStateWithLifecycle()
    val deployment = deployments.firstOrNull { it.id == server.id }
    val deployOutcome = deployment?.outcome
    Column(
        modifier = Modifier.fillMaxSize(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .statusBarsPadding()
                .padding(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 20.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Назад к серверам",
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
            Column(
                modifier = Modifier.weight(1f).padding(horizontal = 8.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    server.name.ifBlank { server.ip },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (server.name.isNotBlank() && server.name != server.ip) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        ServerCountryFlag(server.country)
                        Text(server.ip, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            Box {
                IconButton(onClick = { onShowActions(true) }) {
                    Icon(
                        Icons.Filled.MoreVert,
                        contentDescription = "Действия с сервером",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                MrttMenu(
                    expanded = showActions,
                    onDismissRequest = { onShowActions(false) },
                ) {
                    DropdownMenuItem(text = { Text("Изменить доступ") }, onClick = {
                        onShowActions(false)
                        onOpenDeploy()
                    })
                    DropdownMenuItem(text = { Text("Установить / обновить") }, enabled = deployment == null || deployOutcome != null && deployOutcome != DeployOutcome.InProgress, onClick = {
                        onShowActions(false)
                        onInstall()
                    })
                    DropdownMenuItem(text = { Text("Удалить MRTT с сервера") }, onClick = {
                        onShowActions(false)
                        onUninstall()
                    })
                    DropdownMenuItem(
                        text = { Text("Переименовать") },
                        onClick = {
                            onShowActions(false)
                            onRename()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("Убрать из списка", color = MaterialTheme.colorScheme.error) },
                        onClick = {
                            onShowActions(false)
                            onDelete()
                        },
                    )
                }
            }
        }
        // Как в MRTT 1.0: статус установки, затем разделы сервера вкладками, без скрытых меню.
            if (deployment != null && deployOutcome != DeployOutcome.Success) Box(Modifier.padding(horizontal = 20.dp, vertical = 8.dp)) {
                AppSectionCard(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (deployOutcome == null) {
                        Text("Ожидает установки", style = MaterialTheme.typography.bodyMedium)
                    } else {
                        val title = if (deployOutcome is DeployOutcome.Failed) "Установка не удалась" else "Установка MRTT"
                        MultiDeployStatusRow(title, deployOutcome, showLiveProgress = activeDeployment == server.id)
                    }
                    if (deployOutcome is DeployOutcome.Failed || deployOutcome == DeployOutcome.Cancelled) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = onInstall, shape = CircleShape, modifier = Modifier.weight(1f)) { Text("Ещё раз") }
                            OutlinedButton(onClick = onOpenDeploy, shape = CircleShape, modifier = Modifier.weight(1f)) { Text("Изменить доступ") }
                        }
                    } else {
                        Text("Подробности во вкладке «Логи»", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            if (deployment != null && (deployOutcome == null || deployOutcome == DeployOutcome.InProgress)) return@Column
        var section by rememberSaveable(server.id) { mutableIntStateOf(0) }
        ScrollableTabRow(
            selectedTabIndex = section,
            edgePadding = 20.dp,
            containerColor = Color.Transparent,
            divider = {},
        ) {
            SERVER_SECTIONS.forEachIndexed { index, title ->
                Tab(selected = section == index, onClick = { section = index }, text = { Text(title) })
            }
        }
        Box(Modifier.weight(1f).fillMaxWidth()) {
            if (section == 3) ServerCascadeSection(server, servers)
            else if (section == 4) ServerRoutingSection(server, servers)
            else if (section == 5) ServerOutboundsSection(server, servers)
            else key(section) { AccessListScreen(server = server, servers = servers, onBack = onBack, section = section) }
        }
    }
}

private val SERVER_SECTIONS = listOf("Конфиги", "Подписки", "Аккаунты", "Каскад", "Маршрутизация", "Исходящие")

@Composable
private fun ServerActionCard(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    description: String,
    onClick: () -> Unit,
) {
    AppSectionCard(
        modifier = Modifier.clickable(onClick = onClick),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(0.dp),
        shape = RoundedCornerShape(24.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = RoundedCornerShape(16.dp), color = MaterialTheme.colorScheme.secondaryContainer) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSecondaryContainer,
                    modifier = Modifier.padding(10.dp).size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Icon(
                Icons.AutoMirrored.Filled.ArrowForward,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ServerListScreen(
    loadedServers: List<ManagedServer>?,
    onOpenServer: (String) -> Unit,
    onAddServer: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val servers = loadedServers.orEmpty()

    var multiSelectMode by rememberSaveable { mutableStateOf(false) }
    var selectedForDeploy by rememberSaveable { mutableStateOf<Set<String>>(emptySet()) }
    var showMultiDeployConfirm by remember { mutableStateOf(false) }

    fun exitMultiSelect() {
        multiSelectMode = false
        selectedForDeploy = emptySet()
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        if (multiSelectMode) "Выберите серверы" else "Серверы",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        if (multiSelectMode) "Выбрано: ${selectedForDeploy.size}" else "VPS, на которые вы ставите MRTT. Установка и настройка подключения выполняются по SSH.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (multiSelectMode) {
                    TextButton(onClick = ::exitMultiSelect) {
                        Text("Отмена")
                    }
                }
            }

            if (servers.size > 1 && !multiSelectMode) {
                OutlinedButton(
                    onClick = { multiSelectMode = true },
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 6.dp),
                    shape = CircleShape,
                ) {
                    Icon(Icons.Filled.CloudUpload, contentDescription = null, modifier = Modifier.size(19.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Обновить несколько серверов", fontWeight = FontWeight.SemiBold)
                }
            }

            if (loadedServers != null && servers.isEmpty()) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    AppSectionCard(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Icon(Icons.Filled.Dns, contentDescription = null, modifier = Modifier.size(24.dp))
                            Text("Серверов пока нет", fontWeight = FontWeight.SemiBold)
                        }
                        Text(
                            "1. Добавьте VPS: адрес, SSH-логин и пароль или ключ.\n" +
                                "2. Откройте сервер и установите MRTT.\n" +
                                "3. Создайте конфиги и подписки и раздайте их ссылкой или QR-кодом.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    AddServerButton(onAddServer)
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(
                        start = 20.dp,
                        end = 20.dp,
                        top = 4.dp,
                        bottom = 24.dp,
                    ),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    items(servers, key = { it.id }) { server ->
                        if (multiSelectMode) {
                            ServerCard(
                                server = server,
                                multiSelectMode = true,
                                isChecked = selectedForDeploy.contains(server.id),
                                onCheckedChange = { checked ->
                                    selectedForDeploy = if (checked) selectedForDeploy + server.id else selectedForDeploy - server.id
                                },
                                onOpenServer = { onOpenServer(server.id) },
                            )
                        } else {
                            ServerCard(
                                server = server,
                                multiSelectMode = false,
                                isChecked = false,
                                onCheckedChange = {},
                                onOpenServer = { onOpenServer(server.id) },
                            )
                        }
                    }
                    if (!multiSelectMode) item(key = "add-server") { AddServerButton(onAddServer) }
                }
            }

            if (multiSelectMode && selectedForDeploy.isNotEmpty()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    Button(
                        onClick = { showMultiDeployConfirm = true },
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp).height(48.dp),
                        shape = CircleShape,
                        colors = ButtonDefaults.buttonColors(contentColor = MaterialTheme.colorScheme.onPrimary),
                    ) {
                        Text("Установить на выбранные (${selectedForDeploy.size})", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

    }

    if (showMultiDeployConfirm) {
        val targets = servers.filter { selectedForDeploy.contains(it.id) }
        MultiDeployConfirmDialog(
            servers = targets,
            onDismiss = { showMultiDeployConfirm = false },
            onConfirm = {
                showMultiDeployConfirm = false
                if (DeploymentQueue.start(context, targets)) exitMultiSelect()
                else android.widget.Toast.makeText(context, "Установка уже выполняется", android.widget.Toast.LENGTH_SHORT).show()
            }
        )
    }


}

@Composable
private fun AddServerButton(onClick: () -> Unit) {
    val shape = RoundedCornerShape(percent = 50)
    Surface(onClick = onClick, color = Color.Transparent, shape = shape, contentColor = MaterialTheme.colorScheme.onSurface,
        modifier = Modifier.fillMaxWidth().height(52.dp).mrttGlass(shape)) {
        Row(horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Add, contentDescription = null)
            Text("Добавить сервер", modifier = Modifier.padding(start = 8.dp))
        }
    }
}
@Composable
private fun ServerCard(
    server: ManagedServer,
    multiSelectMode: Boolean,
    isChecked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    onOpenServer: () -> Unit,
) {
    AppSectionCard(
        modifier = Modifier.clickable {
            if (multiSelectMode) onCheckedChange(!isChecked) else onOpenServer()
        },
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 15.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
        shadowElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (multiSelectMode) {
                Checkbox(checked = isChecked, onCheckedChange = onCheckedChange)
                Spacer(modifier = Modifier.width(8.dp))
            } else {
                Icon(Icons.Filled.Dns, contentDescription = null, modifier = Modifier.size(24.dp))
                Spacer(modifier = Modifier.width(12.dp))
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    server.name.ifBlank { server.ip },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    ServerCountryFlag(server.country)
                    Text(
                        "${server.ip} · SSH ${server.sshPort} · UDP ${server.dtlsPort}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
