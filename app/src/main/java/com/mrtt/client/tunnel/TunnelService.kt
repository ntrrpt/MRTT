package com.mrtt.client

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.LinkProperties
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.collectLatest

private const val TUNNEL_NOTIFICATION_CHANNEL_ID = NotificationHelper.TUNNEL_CHANNEL_ID
private const val TUNNEL_NOTIFICATION_ID = 1
// Окно живости Go при включённом экране (15 с) плюс запас на строку статистики.
private const val NETWORK_HEALTH_SETTLE_MS = 17_000L

class TunnelService : Service() {
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var updateJob: Job? = null
    private var lastNotificationText: String? = null
    
    // Network Monitoring
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var networkRecoveryJob: Job? = null
    private var lastNetworkRecoveryAttemptMs = 0L
    private var screenStateReceiver: BroadcastReceiver? = null
    private var wakeRecoveryJob: Job? = null
    private var wakeGraceUntilMs = 0L
    private var screenOffAtMs = 0L
    private var deviceWasInteractive = true
    private val activeNetworks = mutableSetOf<Network>()
    private val networkCaps = mutableMapOf<Network, NetworkCapabilities>()
    private val networkLinks = mutableMapOf<Network, LinkProperties>()
    private val wifiAtStart = mutableSetOf<Network>()
    private var wifiStopJob: Job? = null
    private var lastUnderlyingFingerprint = ""
    private var isTunnelPaused = false
    private var recoveringFromNetworkLoss = false
    private var lastVpnReconnectAttemptMs = 0L
    private var validatedNewWifi = false

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureTunnelChannel(this)
        createNotificationChannel()
        // Сразу берем лок при создании
        acquireWakeLock()
        setupNetworkCallback()
        setupScreenStateReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            restoreTunnel()
            return START_STICKY
        }

        when (intent.action) {
            "START", "START_FORCED", "START_SAVED" -> {
                val notification = createNotification("Запуск...")
                startPersistentForeground(notification)

                val appContext = applicationContext
                TunnelManager.scope.launch {
                    try {
                        val store = SettingsStore(appContext)
                        SettingsStore.awaitMigrations(appContext)
                        val connection = store.savedConnection()
                        val basePeer = intent.getStringExtra("peer")?.takeIf { it.isNotEmpty() } ?: connection.peer
                        val manualPortsEnabled = store.manualPortsEnabled.first()
                        val connectionMode = SettingsStore.CONNECTION_MODE_RAWTUN
                        val serverDtlsPort = if (manualPortsEnabled) store.serverDtlsPort.first() else 56000
                        val serverDirectPort = if (manualPortsEnabled) store.serverDirectPort.first() else 56002
                        val serverRawPort = if (manualPortsEnabled) store.serverRawPort.first() else 56003
                        val peerWithPort = if (basePeer.isBlank()) basePeer else PeerAddress.ensurePort(basePeer, serverDtlsPort)
                        val vkAnonPath = SettingsStore.normalizeVkAnonPath(
                            intent.getStringExtra("vk_anon_path")?.takeIf { it.isNotEmpty() }
                                ?: store.vkAnonPath.first()
                        )
                        val goDnsArg = intent.getStringExtra("go_dns_arg")?.takeIf { it.isNotEmpty() }
                            ?: connection.goDns
                        val obfsMode = SettingsStore.normalizeObfsMode(
                            intent.getStringExtra("obfs_mode")?.takeIf { it.isNotEmpty() }
                                ?: store.obfsMode.first()
                        )
                        val socksPort = SettingsStore.normalizeSocksPort(
                            intent.getIntExtra("socks_port", 0).takeIf { it > 0 }
                                ?: store.socksPort.first()
                        )
                        val socksAuthEnabled = if (intent.hasExtra("socks_auth_enabled")) {
                            intent.getBooleanExtra("socks_auth_enabled", false)
                        } else {
                            store.socksAuthEnabled.first()
                        }
                        val socksUsername = intent.getStringExtra("socks_username")
                            ?: store.socksUsername.first()
                        val socksPassword = intent.getStringExtra("socks_password")
                            ?: store.socksPassword.first()
                        
                        val params = TunnelParams(
                            peer = peerWithPort,
                            profileId = connection.id,
                            vkHashes = intent.getStringExtra("vk_hashes")?.takeIf { it.isNotEmpty() } ?: connection.hashes,
                            secondaryVkHash = intent.getStringExtra("secondary_vk_hash")?.takeIf { it.isNotEmpty() } ?: connection.secondaryHash,
                            workersPerHash = intent.getIntExtra("workers_per_hash", 0).takeIf { it > 0 } ?: connection.workers,
                            port = intent.getIntExtra("port", 0).takeIf { it > 0 } ?: connection.listenPort,
                            sni = intent.getStringExtra("sni")?.takeIf { it.isNotEmpty() } ?: connection.sni,
                            connectionPassword = intent.getStringExtra("connection_password")?.takeIf { it.isNotEmpty() } ?: connection.password,
                            protocol = intent.getStringExtra("protocol")?.takeIf { it.isNotEmpty() } ?: connection.protocol,
                            captchaMode = sanitizeCaptchaMode(intent.getStringExtra("captcha_mode")?.takeIf { it.isNotEmpty() } ?: store.captchaMode.first()),
                            captchaSolveMethod = intent.getStringExtra("captcha_solve_method")?.takeIf { it.isNotEmpty() } ?: store.captchaSolveMethod.first(),
                            vkAuthMode = intent.getStringExtra("vk_auth_mode")?.takeIf { it.isNotEmpty() } ?: store.vkAuthMode.first(),
                            vkAnonPath = vkAnonPath,
                            goDnsArg = goDnsArg,
                            obfsMode = obfsMode,
                            connectionMode = connectionMode,
                            socksPort = socksPort,
                            socksAuthEnabled = socksAuthEnabled,
                            socksUsername = socksUsername,
                            socksPassword = socksPassword,
                            nativeSrtp = store.nativeSrtpMode.first(),
                            turnTransport = store.turnTransport.first(),
                            turnHosts = store.turnHosts.first(),
                            detailedLogs = store.detailedLogs.first(),
                            diagKey = connection.diagKey,
                            diagPorts = diagPortsArg(basePeer, serverDtlsPort, serverDirectPort, serverRawPort)
                        )
                        launch(Dispatchers.Main) {
                            startTunnel(
                                params,
                                forceStart = intent.action == "START_FORCED" || intent.action == "START_SAVED"
                            )
                        }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        launch(Dispatchers.Main) { stopTunnel() }
                    }
                }
            }
            "SWITCH_PROFILE" -> {
                val profileId = intent.getStringExtra("profile_id")
                TunnelManager.scope.launch(Dispatchers.Main) {
                    if (profileId == null || SettingsStore(applicationContext).currentProfileId.first() != profileId) return@launch
                    if (!TunnelManager.running.value && !TunnelManager.isConnecting.value &&
                        !TunnelManager.isReconnecting.value) return@launch
                    updateJob?.cancel()
                    TunnelManager.stop(force = true)
                    TunnelManager.beginConnecting("Переключаем профиль…")
                    onStartCommand(Intent(applicationContext, TunnelService::class.java).apply {
                        action = "START_SAVED"
                    }, 0, startId)
                }
            }
            "STOP" -> stopTunnel()
            "DEPLOY_START", "UNINSTALL_START" -> {
                // Удаление MRTT идёт отдельным SSH-сеансом вне очереди установки и
                // прервать его нельзя: кнопка «Отменить» лишь писала в журнал об
                // отмене и снимала блокировку, пока команда на VPS продолжалась.
                val notification = if (intent.action == "UNINSTALL_START") {
                    createNotification("Удаление MRTT с сервера...", actionName = null)
                } else createNotification("Установка на сервер...", "DEPLOY_CANCEL", "Отменить")
                startPersistentForeground(notification)
                acquireWakeLock()
                if (!TunnelManager.running.value && !TunnelManager.isConnecting.value &&
                    !TunnelManager.isReconnecting.value) return START_NOT_STICKY
            }
            "DEPLOY_CANCEL" -> {
                if (!com.mrtt.client.ui.DeploymentQueue.stopActive()) {
                    DeployManager.writeError("[!] ❌ Установка отменена пользователем")
                    DeployManager.stopDeploy("error: Отменена пользователем")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                }
            }
            "DEPLOY_STOP" -> {
                // Туннель, который сейчас подключается или переподключается, деплой не трогает.
                if (!TunnelManager.running.value && !TunnelManager.isConnecting.value &&
                    !TunnelManager.isReconnecting.value) {
                    stopTunnel()
                } else {
                    updateNotification("Туннель активен")
                }
            }
        }
        return START_STICKY
    }

    private fun restoreTunnel() {
        val notification = createNotification("Восстановление соединения...")
        startPersistentForeground(notification)
        
        val appContext = applicationContext
        TunnelManager.scope.launch {
            try {
                val store = SettingsStore(appContext)
                SettingsStore.awaitMigrations(appContext)
                val connection = store.savedConnection()
                val basePeer = connection.peer
                val manualPortsEnabled = store.manualPortsEnabled.first()
                val serverDtlsPort = if (manualPortsEnabled) store.serverDtlsPort.first() else 56000
                val serverDirectPort = if (manualPortsEnabled) store.serverDirectPort.first() else 56002
                val serverRawPort = if (manualPortsEnabled) store.serverRawPort.first() else 56003
                val peerWithPort = if (basePeer.isBlank()) basePeer else PeerAddress.ensurePort(basePeer, serverDtlsPort)
                val params = TunnelParams(
                    peer = peerWithPort,
                    profileId = connection.id,
                    vkHashes = connection.hashes,
                    secondaryVkHash = connection.secondaryHash,
                    workersPerHash = connection.workers,
                    port = connection.listenPort,
                    sni = connection.sni,
                    connectionPassword = connection.password,
                    captchaMode = sanitizeCaptchaMode(store.captchaMode.first()),
                    captchaSolveMethod = store.captchaSolveMethod.first(),
                    vkAuthMode = store.vkAuthMode.first(),
                    vkAnonPath = SettingsStore.normalizeVkAnonPath(store.vkAnonPath.first()),
                    goDnsArg = connection.goDns,
                    obfsMode = SettingsStore.normalizeObfsMode(store.obfsMode.first()),
                    connectionMode = SettingsStore.CONNECTION_MODE_RAWTUN,
                    socksPort = SettingsStore.normalizeSocksPort(store.socksPort.first()),
                    socksAuthEnabled = store.socksAuthEnabled.first(),
                    socksUsername = store.socksUsername.first(),
                    socksPassword = store.socksPassword.first(),
                    nativeSrtp = store.nativeSrtpMode.first(),
                    turnTransport = store.turnTransport.first(),
                    turnHosts = store.turnHosts.first(),
                    detailedLogs = store.detailedLogs.first(),
                    diagKey = connection.diagKey,
                    diagPorts = diagPortsArg(basePeer, serverDtlsPort, serverDirectPort, serverRawPort)
                )
                if (params.peer.isNotEmpty() && params.connectionPassword.isNotBlank()) {
                    launch(Dispatchers.Main) {
                        startTunnel(params)
                    }
                } else {
                    launch(Dispatchers.Main) {
                        stopTunnel()
                    }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                launch(Dispatchers.Main) {
                    stopTunnel()
                }
            }
        }
    }

    private fun startTunnel(params: TunnelParams, forceStart: Boolean = false) {
        // Учитываем и невалидированный Wi‑Fi: иначе через секунду VALIDATED
        // выглядит как «переход на Wi‑Fi» и стоп по опции убивает ручной старт.
        wifiStopJob?.cancel()
        wifiAtStart.clear()
        connectivityManager?.let { cm ->
            wifiAtStart.addAll(cm.allNetworks.filter { isWifi(cm.getNetworkCapabilities(it)) })
        }
        validatedNewWifi = false
        updateNotification("Подключение...")
        acquireWakeLock()
        acquireWifiLock()

        // Подготавливаем CaptchaWebViewManager (не создаёт WebView — просто сохраняет контекст)
        // Вызываем всегда — дёшево, а WebView создаётся на лету при каждом запросе капчи
        CaptchaWebViewManager.onTunnelStart(applicationContext)

        TunnelManager.start(this, params, isSwitching = false, forceStart = forceStart)
        startStatsUpdater()
    }

    /**
     * Смена режима (WG ↔ Raw) при включённом туннеле: сервис остаётся в
     * foreground, туннель останавливается и сразу поднимается заново с
     * сохранёнными настройками — как «Остановить» → «Подключить», но одним
     * нажатием. SOCKS5 сюда не попадает: ему не нужен VPN, а обратному
     * переходу нужно разрешение VPN — это делается обычной кнопкой.
     */
    private fun switchMode(rawMode: String?) {
        val mode = SettingsStore.normalizeConnectionMode(rawMode ?: return)
        if (mode == SettingsStore.CONNECTION_MODE_SOCKS) return
        val current = TunnelManager.currentConnectionMode()
        if (current == null || current == SettingsStore.CONNECTION_MODE_SOCKS) return
        if (current == mode) return
        val appContext = applicationContext
        TunnelManager.scope.launch {
            SettingsStore(appContext).saveConnectionMode(mode)
            launch(Dispatchers.Main) {
                val title = if (mode == SettingsStore.CONNECTION_MODE_RAWTUN) "Raw" else "VPN"
                updateJob?.cancel()
                TunnelManager.stop(force = true)
                TunnelManager.beginConnecting("Переключаемся на $title…")
                updateNotification("Переключаемся на $title…")
                onStartCommand(Intent(appContext, TunnelService::class.java).apply { action = "START_SAVED" }, 0, 0)
            }
        }
    }

    private fun stopTunnel() {
        networkRecoveryJob?.cancel()
        wakeRecoveryJob?.cancel()
        wifiStopJob?.cancel()
        updateJob?.cancel()

        // Уничтожаем текущий WebView (если капча решается) и чистим контекст
        CaptchaWebViewManager.onTunnelStop()

        TunnelManager.stop()
        releaseWakeLock()
        releaseWifiLock()
        stopForeground(STOP_FOREGROUND_REMOVE)
        getSystemService(NotificationManager::class.java).cancel(TUNNEL_NOTIFICATION_ID)
        TunnelWidgetProvider.updateWidgetState(applicationContext, false, "Нажмите для подключения")
        QuickToggleTileService.requestTileUpdate(applicationContext)
        AppShortcuts.refreshAsync(applicationContext)
        stopSelf()
    }

    private fun setupNetworkCallback() {
        connectivityManager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        activeNetworks.clear()
        
        networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                super.onAvailable(network)
                val wasEmpty = activeNetworks.isEmpty()
                activeNetworks.add(network)
                checkWifiStopOnTransition()
                if (wasEmpty) {
                    if (isTunnelPaused) {
                        isTunnelPaused = false
                        Log.d("TunnelService", "Сеть появилась, возобновляем туннель")
                        recoveringFromNetworkLoss = true
                        updateNotification("Ожидание сети...")
                        scheduleNetworkReturnRecovery()
                    } else {
                        noteUnderlyingNetworkChange()
                    }
                } else {
                    noteUnderlyingNetworkChange()
                }
            }

            override fun onLost(network: Network) {
                super.onLost(network)
                activeNetworks.remove(network)
                networkCaps.remove(network)
                networkLinks.remove(network)
                wifiAtStart.remove(network)
                checkWifiStopOnTransition()
                if (activeNetworks.isEmpty() && TunnelManager.running.value && !isTunnelPaused) {
                    isTunnelPaused = true
                    recoveringFromNetworkLoss = true
                    lastUnderlyingFingerprint = ""
                    Log.d("TunnelService", "Сеть потеряна, приостанавливаем туннель")
                    TunnelManager.pause()
                    updateNotification("Ожидание сети...")
                } else {
                    noteUnderlyingNetworkChange()
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                super.onCapabilitiesChanged(network, networkCapabilities)
                if (network !in activeNetworks) return
                networkCaps[network] = networkCapabilities
                checkWifiStopOnTransition()
                noteUnderlyingNetworkChange()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                super.onLinkPropertiesChanged(network, linkProperties)
                if (network !in activeNetworks) return
                networkLinks[network] = linkProperties
                noteUnderlyingNetworkChange()
            }
        }

        // ВАЖНО: Слушаем только реальные (не VPN) сети с доступом в интернет.
        // Иначе интерфейс VPN (tun0) считается активной сетью, и при "Режиме полёта" activeNetworks не падает до 0.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
            
        connectivityManager?.registerNetworkCallback(
            request, networkCallback!!, android.os.Handler(mainLooper),
        )
    }

    private fun isWifi(caps: NetworkCapabilities?): Boolean =
        caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

    private fun hasNewValidatedWifi(): Boolean = networkCaps.any { (network, caps) ->
        network !in wifiAtStart && isWifi(caps) && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    private fun networkCapabilityFingerprint(caps: NetworkCapabilities): String {
        val transports = buildList {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add("wifi")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add("cell")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add("eth")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add("vpn")
        }.joinToString("+")
        val internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        return "$transports|internet=$internet"
    }

    /**
     * Отпечаток сетей для поиска смены сети. Раньше в него шли только сети с
     * NET_CAPABILITY_VALIDATED: в сетях с белыми списками (проверка Android
     * заблокирована) отпечаток всегда пуст и смена сети не замечалась вовсе.
     * Флаг проверки в отпечаток не входит: его появление — не смена сети.
     */
    private fun activeUnderlyingFingerprint(): String = networkCaps.mapNotNull { (network, caps) ->
        if (network !in activeNetworks) return@mapNotNull null
        val link = networkLinks[network] ?: return@mapNotNull null
        val addresses = link.linkAddresses.map { it.toString() }.sorted()
        val routes = link.routes.map { it.toString() }.sorted()
        "$network:${networkCapabilityFingerprint(caps)}:${link.interfaceName}:${link.dnsServers}:$addresses:$routes"
    }.sorted().joinToString("|")

    private fun noteUnderlyingNetworkChange() {
        val fingerprint = activeUnderlyingFingerprint()
        if (fingerprint.isEmpty()) return
        if (lastUnderlyingFingerprint.isEmpty()) {
            lastUnderlyingFingerprint = fingerprint
            // Первое событие после потери сети раньше просто запоминалось: если
            // восстановление уже сдалось, туннель так и оставался без процесса.
            if (recoveringFromNetworkLoss && !isTunnelPaused && TunnelManager.running.value &&
                networkRecoveryJob?.isActive != true) {
                scheduleNetworkReturnRecovery()
            }
            return
        }
        if (fingerprint == lastUnderlyingFingerprint) return
        lastUnderlyingFingerprint = fingerprint
        handleNetworkChange()
    }

    private fun checkWifiStopOnTransition() {
        val nowOnWifi = hasNewValidatedWifi()
        val transitionedToWifi = nowOnWifi && !validatedNewWifi
        validatedNewWifi = nowOnWifi
        if (!nowOnWifi) wifiStopJob?.cancel()
        if (!transitionedToWifi || !TunnelManager.running.value) return

        wifiStopJob = TunnelManager.scope.launch(Dispatchers.Main.immediate) {
            if (!SettingsStore(applicationContext).stopOnWifi.first() ||
                !TunnelManager.running.value || !hasNewValidatedWifi()) return@launch
            TunnelManager.addNetworkLog("[СЕТЬ] Wi‑Fi: туннель отключён (опция «Отключать на Wi‑Fi»)")
            stopTunnel()
        }
    }

    private fun handleNetworkChange() {
        if (recoveringFromNetworkLoss) scheduleNetworkReturnRecovery() else scheduleNetworkRecovery()
    }

    private fun scheduleNetworkReturnRecovery() {
        networkRecoveryJob?.cancel()
        networkRecoveryJob = TunnelManager.scope.launch(Dispatchers.Main.immediate) {
            if (!TunnelManager.running.value || isTunnelPaused) return@launch
            TunnelManager.addNetworkLog("[СЕТЬ] Сеть появилась. Ждём подтверждения и стабилизации.")
            delay(5_000)
            val validationDeadline = System.currentTimeMillis() + 25_000L
            while (!hasValidatedUnderlyingNetwork() && System.currentTimeMillis() < validationDeadline) {
                if (!TunnelManager.running.value || isTunnelPaused) return@launch
                delay(1_000)
            }
            if (!TunnelManager.running.value || isTunnelPaused || !hasUsableUnderlyingNetwork()) return@launch
            if (!hasValidatedUnderlyingNetwork()) {
                // Android не подтвердил сеть (белые списки, закрытая проверка
                // connectivitycheck), но сеть есть: раньше туннель ждал вечно.
                TunnelManager.addNetworkLog("[СЕТЬ] Android не подтвердил сеть за 30 с — подключаемся без подтверждения.")
            }
            recoveringFromNetworkLoss = false
            performNetworkRecovery("сеть появилась")
        }
    }

    private fun scheduleNetworkRecovery() {
        networkRecoveryJob?.cancel()
        networkRecoveryJob = TunnelManager.scope.launch(Dispatchers.Main.immediate) {
            if (!TunnelManager.running.value || isTunnelPaused) return@launch
            TunnelManager.addNetworkLog("[СЕТЬ] Сеть изменилась. Ждём стабилизации и переподключаемся.")
            val changedAt = System.currentTimeMillis()
            delay(4_000)
            if (wakeGraceUntilMs > System.currentTimeMillis()) {
                // После включения экрана потоки проверяют себя сами (окно живости
                // ~10 с). Ждём, пока они не ожили ПОСЛЕ смены сети, но не дольше
                // 15 с: раньше ждали все 30 с окна и пропускали перезапуск, если
                // старые потоки успели прислать статистику до смены сети.
                // Go считает поток мёртвым после 15 с тишины (экран включён).
                // Раньше 17 с «воркеры живы» может сообщить старый поток,
                // получивший последний пакет ещё до смены сети; после 17 с
                // живым считается только поток, что-то получивший уже после неё.
                while (System.currentTimeMillis() < changedAt + 20_000L) {
                    if (!TunnelManager.running.value || isTunnelPaused) return@launch
                    if (System.currentTimeMillis() - changedAt >= NETWORK_HEALTH_SETTLE_MS &&
                        TunnelManager.hasHealthyRestartSince(changedAt)) return@launch
                    delay(1_000)
                }
                if (System.currentTimeMillis() - changedAt >= NETWORK_HEALTH_SETTLE_MS &&
                    TunnelManager.hasHealthyRestartSince(changedAt)) return@launch
            }
            val validationDeadline = System.currentTimeMillis() + 10_000L
            while (!hasValidatedUnderlyingNetwork() && System.currentTimeMillis() < validationDeadline) {
                if (!TunnelManager.running.value || isTunnelPaused) return@launch
                delay(1_000)
            }
            if (!TunnelManager.running.value || isTunnelPaused || !hasUsableUnderlyingNetwork()) return@launch
            performNetworkRecovery("смена сети")
        }
    }

    private suspend fun performNetworkRecovery(reason: String) {
        if (!TunnelManager.running.value || isTunnelPaused || !hasUsableUnderlyingNetwork()) return
        lastNetworkRecoveryAttemptMs = System.currentTimeMillis()
        updateNotification("Переподключение...")
        TunnelManager.addNetworkLog("[СЕТЬ] Перезапускаем транспорт для новой сети.")
        // Сбой DNS/VK сразу после появления сети раньше выключал туннель насовсем
        // (reconnectAll без preserveVpn → stop). Мягкий перезапуск при сбое
        // повторяется через 10–60 с, пока сеть не заработает.
        TunnelManager.restartTransport(reason, force = true)
    }

    private fun hasUsableUnderlyingNetwork(): Boolean = activeNetworks.isNotEmpty()

    private fun hasValidatedUnderlyingNetwork(): Boolean = networkCaps.values.any {
        it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    private fun setupScreenStateReceiver() {
        deviceWasInteractive = (getSystemService(POWER_SERVICE) as PowerManager).isInteractive
        TunnelManager.setScreenOn(deviceWasInteractive)
        if (!deviceWasInteractive) screenOffAtMs = System.currentTimeMillis()
        screenStateReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: android.content.Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        deviceWasInteractive = false
                        TunnelManager.setScreenOn(false)
                        screenOffAtMs = System.currentTimeMillis()
                        wakeRecoveryJob?.cancel()
                        wakeRecoveryJob = null
                        wakeGraceUntilMs = 0L
                        TunnelManager.addNetworkLog("[СОН] Экран выключен. Не перезапускаем VPN из-за фоновых событий сети.")
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        deviceWasInteractive = true
                        TunnelManager.setScreenOn(true)
                        val now = System.currentTimeMillis()
                        val screenOffDurationMs = if (screenOffAtMs > 0L) now - screenOffAtMs else 0L
                        screenOffAtMs = 0L
                        scheduleWakeRecovery(screenOffDurationMs)
                    }
                }
            }
        }
        registerReceiver(screenStateReceiver, IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        })
    }

    /**
     * После пробуждения потоки сами проверяют себя (go_client/liveness.go):
     * при включении экрана каждый сразу шлёт keepalive, мёртвые снимаются
     * за несколько секунд и переподнимаются, живые остаются. Поэтому здесь
     * только страховка: если через 25 с не ожило ничего — перезапускаем
     * транспорт. Раньше Raw после минуты сна перезапускался всегда, а это
     * ~6 с без связи и пачка запросов кредов к VK на каждое включение экрана.
     */
    private fun scheduleWakeRecovery(screenOffDurationMs: Long) {
        wakeRecoveryJob?.cancel()
        wakeGraceUntilMs = System.currentTimeMillis() + 30_000L
        wakeRecoveryJob = TunnelManager.scope.launch(Dispatchers.Main.immediate) {
            if (!TunnelManager.running.value || isTunnelPaused) return@launch
            TunnelManager.addNetworkLog(
                "[СОН] Устройство проснулось (экран был выключен ${screenOffDurationMs / 1000} с); потоки проверяют себя сами."
            )
            delay(25_000)
            if (!deviceWasInteractive || !TunnelManager.running.value || isTunnelPaused || !hasUsableUnderlyingNetwork()) return@launch
            if (TunnelManager.hasRecentTransportActivity(45_000L)) {
                TunnelManager.addNetworkLog("[СОН] Туннель работает после пробуждения.")
                return@launch
            }
            // Недавний перезапуск по смене сети: раньше пробуждение тогда просто
            // отменялось, даже если туннель так и не ожил. Ждём конца паузы и
            // проверяем ещё раз.
            val wait = 120_000L - (System.currentTimeMillis() - lastNetworkRecoveryAttemptMs)
            if (wait > 0) {
                delay(wait)
                if (!deviceWasInteractive || !TunnelManager.running.value || isTunnelPaused ||
                    !hasUsableUnderlyingNetwork() || TunnelManager.hasRecentTransportActivity(45_000L)) return@launch
            }
            val now = System.currentTimeMillis()
            lastNetworkRecoveryAttemptMs = now
            updateNotification("Восстановление после сна...")
            TunnelManager.addNetworkLog("[СОН] Туннель не ожил после пробуждения. Перезапускаем транспорт.")
            TunnelManager.restartTransport("пробуждение после сна", force = true)
        }
    }

    private fun sanitizeCaptchaMode(mode: String?): String {
        return when (mode?.lowercase()) {
            "auto" -> "auto"
            "rjs" -> "rjs"
            "wv" -> "wv"
            else -> "auto"
        }
    }


    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "mrtt:tunnel_cpu"
        ).apply { 
            setReferenceCounted(false)
            acquire() 
        }
    }

    @Suppress("DEPRECATION")
    private fun acquireWifiLock() {
        if (wifiLock?.isHeld == true) return
        val wm = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
        
        // Используем WIFI_MODE_FULL_LOW_LATENCY для Android 10+, 
        // это предотвращает отключение радиомодуля при выключенном экране
        val mode = if (Build.VERSION.SDK_INT >= 29) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        
        wifiLock = wm.createWifiLock(mode, "mrtt:wifi_perf").apply { 
            setReferenceCounted(false)
            acquire() 
        }
    }

    private fun releaseWakeLock() {
        if (wakeLock?.isHeld == true) {
            wakeLock?.release()
        }
        wakeLock = null
    }

    private fun releaseWifiLock() {
        if (wifiLock?.isHeld == true) {
            wifiLock?.release()
        }
        wifiLock = null
    }

    private fun startStatsUpdater() {
        updateJob?.cancel()
        updateJob = TunnelManager.scope.launch(Dispatchers.Main) {
            // Сторож следит за пропажей уже поднятого VPN-интерфейса, а не за его
            // отсутствием во время подключения (капча, VK-креды и т.д.).
            var wasEverUp = false
            delay(1000)

            val reconnectObserver = launch {
                TunnelManager.isReconnecting.collectLatest { reconnecting ->
                    if (reconnecting && TunnelManager.running.value && !isTunnelPaused) {
                        updateNotification("Переподключение...")
                    }
                }
            }

            try {
                while (isActive) {
                    if (!TunnelManager.running.value && !isTunnelPaused) {
                        if (TunnelManager.isReconnecting.value || TunnelManager.transportRestartInProgress) {
                            delay(2000)
                            continue
                        }
                        // Старт ещё идёт (вход по аккаунту VK, DNS, капча…) — FGS нельзя убивать,
                        // иначе Android снимает уведомление и усыпляет приложение.
                        if (TunnelManager.isConnecting.value) {
                            val connectingText = TunnelManager.stats.value.trim().ifEmpty { "Подключение..." }
                            updateNotification(connectingText)
                            delay(2000)
                            continue
                        }
                        // Туннель полностью остановлен (не на паузе) — убиваем сервис
                        stopSelf()
                        break
                    }
                    if (!isTunnelPaused && !TunnelManager.isReconnecting.value) {
                        updateNotification(buildTunnelNotificationText())
                    }
                    delay(2000)
                }
            } finally {
                reconnectObserver.cancel()
            }
        }
    }

    private fun buildTunnelNotificationText(): String {
        val socks = TunnelManager.activeSocksListenAddress()
        if (socks != null) {
            val statsText = TunnelManager.stats.value.trim()
            return when {
                statsText.isEmpty() || statsText == "Ожидание данных..." || statsText.startsWith("SOCKS") ->
                    "SOCKS $socks"
                else -> "$statsText · $socks"
            }
        }
        val statsText = TunnelManager.stats.value.trim()
        val text = when {
            statsText.isEmpty() -> "Туннель активен"
            statsText == "Ожидание данных..." -> "Туннель активен"
            else -> statsText
        }
        return TunnelManager.activeProviderLabel?.let { "$it | $text" } ?: text
    }

    private fun createNotificationChannel() {
        NotificationHelper.ensureTunnelChannel(this)
    }

    private fun createNotification(text: String, actionName: String? = "STOP", actionTitle: String = "Отключить"): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        
        val stopIntent = actionName?.let { name ->
            PendingIntent.getService(
                this, if (name == "STOP") 1 else 2,
                Intent(this, TunnelService::class.java).apply { action = name },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        }

        return NotificationCompat.Builder(this, TUNNEL_NOTIFICATION_CHANNEL_ID)
            .setContentTitle("MRTT")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_connected)
            .setOngoing(true)
            .setLocalOnly(true)
            .setContentIntent(openIntent)
            .apply { if (stopIntent != null) addAction(R.drawable.ic_stop, actionTitle, stopIntent) }
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_DEFAULT)
            // ВАЖНО: Делаем уведомление публичным (видимым на локскрине)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            // Категория SERVICE помогает системе понять важность
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setShowWhen(true)
            .setUsesChronometer(false)
            .setWhen(System.currentTimeMillis())
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
    }

    private fun startPersistentForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(TUNNEL_NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(TUNNEL_NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        if (lastNotificationText == text) return
        lastNotificationText = text
        val notification = createNotification(text)
        // Обновляем через startForeground — так надёжнее на Android 13+ и китайских прошивках.
        startPersistentForeground(notification)
        TunnelWidgetProvider.updateWidgetState(applicationContext, TunnelManager.running.value, text)
        QuickToggleTileService.requestTileUpdate(applicationContext)
        AppShortcuts.refreshAsync(applicationContext)
    }

    override fun onDestroy() {
        wifiStopJob?.cancel()
        super.onDestroy()
        networkRecoveryJob?.cancel()
        wakeRecoveryJob?.cancel()
        screenStateReceiver?.let { unregisterReceiver(it) }
        networkCallback?.let {
            connectivityManager?.unregisterNetworkCallback(it)
        }
        stopTunnel()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
