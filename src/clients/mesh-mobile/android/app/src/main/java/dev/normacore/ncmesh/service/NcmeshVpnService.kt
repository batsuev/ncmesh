package dev.normacore.ncmesh.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import dev.normacore.ncmesh.R
import dev.normacore.ncmesh.model.ExportBackupResult
import dev.normacore.ncmesh.model.HubIdentitiesSnapshot
import dev.normacore.ncmesh.model.ImportBackupResult
import dev.normacore.ncmesh.model.TunStats
import dev.normacore.ncmesh.model.VpnSnapshot
import dev.normacore.ncmesh.nativebridge.VpnEngineBridge
import dev.normacore.ncmesh.settings.NcmeshSettings
import dev.normacore.ncmesh.store.AndroidKeystoreSeedStore
import dev.normacore.ncmesh.store.PreparedSeedDir
import dev.normacore.ncmesh.store.SeedCustodyPosture
import dev.normacore.ncmesh.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

/**
 * Shared in-process controller connecting NcmeshVpnService and VpnStore cleanly without
 * duplicating handles or leaking VPN state across Activity recreations.
 */
object VpnServiceRegistry {
    private val _running = MutableStateFlow(false)
    val running: StateFlow<Boolean> = _running.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private val _seedCustodyPosture = MutableStateFlow("Not initialized")
    val seedCustodyPosture: StateFlow<String> = _seedCustodyPosture.asStateFlow()

    @Volatile
    private var activeService: NcmeshVpnService? = null

    internal fun attach(service: NcmeshVpnService) {
        activeService = service
    }

    internal fun detach(service: NcmeshVpnService) {
        if (activeService === service) {
            activeService = null
            _running.value = false
        }
    }

    internal fun setRunning(running: Boolean, error: String? = null) {
        _running.value = running
        _lastError.value = error
    }

    internal fun setSeedCustodyPosture(label: String) {
        _seedCustodyPosture.value = label
    }

    fun currentService(): NcmeshVpnService? = activeService
}

/**
 * Full Android VpnService foreground service driving ncmesh-vpn-core over Android's TUN fd.
 *
 * Hot L3 packets flow strictly inside native C/Rust threads (ncmesh_jni.c <-> libncmesh_vpn_core.a)
 * with zero JNI calls per packet, while Kotlin manages VpnService.Builder, ConnectivityManager
 * host-route handoff, network handover wake notifications, and control actions.
 */
class NcmeshVpnService : VpnService() {
    private val settings: NcmeshSettings = NcmeshSettings.Standard
    private val seedStore: AndroidKeystoreSeedStore = AndroidKeystoreSeedStore(settings)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()

    @Volatile
    private var bridge: VpnEngineBridge? = null

    @Volatile
    private var tunPfd: ParcelFileDescriptor? = null

    @Volatile
    private var activeStateDir: File? = null

    @Volatile
    private var activePreparedSeed: PreparedSeedDir? = null

    @Volatile
    private var lastConfigFingerprint: String = ""

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        VpnServiceRegistry.attach(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                scope.launch {
                    stopTunnelInternal()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            else -> {
                promoteForeground("Starting ncmesh VPN tunnel…")
                scope.launch {
                    startTunnelInternal()
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        scope.launch {
            stopTunnelInternal()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        val currentBridge = bridge
        val currentPfd = tunPfd
        val stateDir = activeStateDir
        val prepared = activePreparedSeed
        unregisterNetworkCallback()
        bridge = null
        tunPfd = null
        activeStateDir = null
        activePreparedSeed = null
        lastConfigFingerprint = ""
        runCatching { currentBridge?.detachTunFd() }
        runCatching { currentBridge?.stop() }
        runCatching { currentBridge?.close() }
        runCatching { currentPfd?.close() }
        if (stateDir != null && prepared != null) {
            runCatching { seedStore.wipeRuntimeSeed(stateDir, prepared.seedDir, prepared.managedTransientDir) }
        }
        VpnServiceRegistry.detach(this)
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun startTunnelInternal() {
        lifecycleMutex.withLock {
            if (bridge != null && tunPfd != null) {
                VpnServiceRegistry.setRunning(true, null)
                return
            }

            try {
                val stateDir = File(filesDir, settings.storage.stateDirName).apply { mkdirs() }
                val preparedSeed = seedStore.prepareRuntimeSeedDir(stateDir)
                activeStateDir = stateDir
                activePreparedSeed = preparedSeed
                VpnServiceRegistry.setSeedCustodyPosture(preparedSeed.posture.displayLabel)

                val hostRoutes = collectHostRoutesHandoff()
                val nodeName = buildDefaultNodeName()

                val created = VpnEngineBridge.create(
                    stateDir = stateDir.absolutePath,
                    seedDir = preparedSeed.seedDir.absolutePath,
                    nodeName = nodeName,
                    listenAddr = settings.tunnel.defaultListenAddr,
                    useDefaultRelays = settings.security.defaultUseDefaultRelays,
                    relayOnly = settings.security.defaultRelayOnly,
                    extraOccupiedCidrs = hostRoutes.ifBlank { null },
                )
                created.start()
                bridge = created

                // Seal newly generated (or existing) master seed into Android Keystore immediately.
                val sealedPosture = if (preparedSeed.managedTransientDir) {
                    seedStore.sealMasterSeedFromRuntime(stateDir, preparedSeed.seedDir)
                } else {
                    preparedSeed.posture
                }
                VpnServiceRegistry.setSeedCustodyPosture(sealedPosture.displayLabel)

                val snap = created.snapshot("default")
                reconcileTunInterfaceLocked(created, snap)
                registerNetworkCallback()
                VpnServiceRegistry.setRunning(true, null)
                updateNotification(snap)

                scope.launch {
                    monitorTunnelConfigLoop()
                }
            } catch (t: Throwable) {
                VpnServiceRegistry.setRunning(false, t.message ?: "Failed to start Android VPN tunnel")
                stopTunnelLocked()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private suspend fun stopTunnelInternal() = lifecycleMutex.withLock {
        stopTunnelLocked()
        VpnServiceRegistry.setRunning(false, null)
    }

    private fun stopTunnelLocked() {
        unregisterNetworkCallback()
        lastConfigFingerprint = ""
        val currentBridge = bridge
        val currentPfd = tunPfd
        val stateDir = activeStateDir
        val prepared = activePreparedSeed
        bridge = null
        tunPfd = null
        activeStateDir = null
        activePreparedSeed = null
        runCatching { currentBridge?.detachTunFd() }
        runCatching { currentBridge?.stop() }
        runCatching { currentBridge?.close() }
        runCatching { currentPfd?.close() }
        if (stateDir != null && prepared != null) {
            runCatching { seedStore.wipeRuntimeSeed(stateDir, prepared.seedDir, prepared.managedTransientDir) }
        }
    }

    private suspend fun monitorTunnelConfigLoop() {
        while (scope.isActive) {
            delay(settings.tunnel.activePollIntervalMs)
            lifecycleMutex.withLock {
                val active = bridge ?: return@monitorTunnelConfigLoop
                runCatching {
                    val snap = active.snapshot("default")
                    reconcileTunInterfaceLocked(active, snap)
                    updateNotification(snap)
                }
            }
        }
    }

    private fun reconcileTunInterfaceLocked(active: VpnEngineBridge, snapshot: VpnSnapshot) {
        val underlayDns = collectUnderlayDnsServers()
        val plan = AndroidRoutePlan.buildTunnelPlan(
            snapshot = snapshot,
            appPackageName = packageName,
            underlayDnsServers = underlayDns,
            settings = settings,
        )
        val fp = plan.configFingerprint()
        if (fp == lastConfigFingerprint && tunPfd != null) {
            return
        }

        val builder = Builder()
            .setSession(settings.tunnel.sessionName)
            .setMtu(plan.mtu)

        for (addr in plan.ipv6Addresses) {
            builder.addAddress(addr.address, addr.prefixLength)
        }
        for (addr in plan.ipv4Addresses) {
            builder.addAddress(addr.address, addr.prefixLength)
        }
        for (route in plan.routes) {
            builder.addRoute(route.address, route.prefixLength)
        }
        for (dns in plan.dnsServers) {
            runCatching { builder.addDnsServer(dns) }
        }
        for (domain in plan.searchDomains) {
            builder.addSearchDomain(domain)
        }
        for (pkg in plan.disallowedPackages) {
            runCatching { builder.addDisallowedApplication(pkg) }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val newPfd = builder.establish()
            ?: throw IllegalStateException("Android VpnService.Builder.establish() returned null (VPN permission missing or revoked)")

        val oldPfd = tunPfd
        active.attachTunFd(newPfd.fd)
        tunPfd = newPfd
        lastConfigFingerprint = fp
        runCatching { oldPfd?.close() }
    }

    private fun collectHostRoutesHandoff(): String {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return ""
        val entries = mutableListOf<HostRouteEntry>()
        val activeNetwork = cm.activeNetwork
        val lp = activeNetwork?.let { cm.getLinkProperties(it) }
        if (lp != null) {
            val iface = lp.interfaceName ?: "android0"
            for (linkAddr in lp.linkAddresses) {
                val host = linkAddr.address?.hostAddress?.substringBefore('%') ?: continue
                entries.add(HostRouteEntry(iface, "$host/${linkAddr.prefixLength}"))
            }
            for (route in lp.routes) {
                val dst = route.destination ?: continue
                val host = dst.address?.hostAddress?.substringBefore('%') ?: continue
                entries.add(HostRouteEntry(route.`interface` ?: iface, "$host/${dst.prefixLength}"))
            }
        }
        return AndroidRoutePlan.formatHostRouteHandoff(entries, settings)
    }

    private fun collectUnderlayDnsServers(): List<String> {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
        val active = cm.activeNetwork ?: return emptyList()
        val lp = cm.getLinkProperties(active) ?: return emptyList()
        return lp.dnsServers.mapNotNull { addr ->
            addr.hostAddress?.substringBefore('%')
        }
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                scope.launch {
                    runCatching { bridge?.notifyWake() }
                }
            }

            override fun onLost(network: Network) {
                scope.launch {
                    runCatching { bridge?.notifyWake() }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(request, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val channel = NotificationChannel(
                settings.tunnel.notificationChannelId,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, NcmeshVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, settings.tunnel.notificationChannelId)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", stopIntent)
            .build()
    }

    private fun promoteForeground(text: String) {
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                settings.tunnel.notificationId,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(settings.tunnel.notificationId, notification)
        }
    }

    private fun updateNotification(snapshot: VpnSnapshot) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val exitSuffix = if (!snapshot.exitNodeId.isNullOrBlank()) " • Exit Node" else ""
        val text = "${snapshot.local.fqdn.ifBlank { "ncmesh" }} • ${snapshot.metrics.peersOnline}/${snapshot.metrics.peersTotal} peers$exitSuffix"
        nm.notify(settings.tunnel.notificationId, buildNotification(text))
    }

    private fun buildDefaultNodeName(): String {
        val raw = Build.MODEL.orEmpty().lowercase().replace(Regex("[^a-z0-9-]"), "-")
            .trim('-')
            .take(24)
        return if (raw.isNotEmpty()) "${settings.tunnel.defaultNodeNamePrefix}-$raw" else settings.tunnel.defaultNodeNamePrefix
    }

    // ---- Control passthrough methods invoked by VpnStore ----

    fun snapshot(identityId: String): VpnSnapshot? = bridge?.snapshot(identityId)
    fun identities(): HubIdentitiesSnapshot? = bridge?.identities()
    fun tunStats(): TunStats = bridge?.tunStats() ?: TunStats()
    fun diagnosticsText(identityId: String): String? = bridge?.diagnosticsText(identityId)

    fun shareUri(identityId: String, permanentPrivate: Boolean, includeRelays: Boolean, includeDirect: Boolean): String? =
        bridge?.shareUri(identityId, permanentPrivate, includeRelays, includeDirect)

    fun pairUri(identityId: String, uri: String) { bridge?.pairUri(identityId, uri) }
    fun addRelay(identityId: String, endpoint: String, isTcp: Boolean) { bridge?.addRelay(identityId, endpoint, isTcp) }
    fun removeRelay(identityId: String, endpoint: String, isTcp: Boolean) { bridge?.removeRelay(identityId, endpoint, isTcp) }
    fun restoreDefaultRelays(identityId: String) { bridge?.restoreDefaultRelays(identityId) }
    fun setRelayOnly(identityId: String, enabled: Boolean) { bridge?.setRelayOnly(identityId, enabled) }
    fun setCommunityRelaysEnabled(identityId: String, enabled: Boolean) { bridge?.setCommunityRelaysEnabled(identityId, enabled) }
    fun setExitNode(identityId: String, peer: String?) { bridge?.setExitNode(identityId, peer) }
    fun setPeerExitAllowed(identityId: String, peer: String, allowed: Boolean) { bridge?.setPeerExitAllowed(identityId, peer, allowed) }
    fun setSplitDns(identityId: String, enabled: Boolean) { bridge?.setSplitDns(identityId, enabled) }
    fun setCgnatIpv4(identityId: String, enabled: Boolean) { bridge?.setCgnatIpv4(identityId, enabled) }
    fun setInboundPairingAllowed(identityId: String, allowed: Boolean) { bridge?.setInboundPairingAllowed(identityId, allowed) }
    fun reprobePeer(identityId: String, peer: String) { bridge?.reprobePeer(identityId, peer) }
    fun renamePeer(identityId: String, peer: String, newName: String) { bridge?.renamePeer(identityId, peer, newName) }
    fun disconnectPeer(identityId: String, nodeIdHex: String) { bridge?.disconnectPeer(identityId, nodeIdHex) }
    fun removePeer(identityId: String, peer: String) { bridge?.removePeer(identityId, peer) }
    fun pingPeer(identityId: String, peer: String) { bridge?.pingPeer(identityId, peer) }
    fun bindDnsName(identityId: String, label: String, peer: String) { bridge?.bindDnsName(identityId, label, peer) }
    fun unbindDnsName(identityId: String, label: String) { bridge?.unbindDnsName(identityId, label) }
    fun createIdentity(id: String, ephemeral: Boolean, autoStart: Boolean): HubIdentitiesSnapshot? = bridge?.createIdentity(id, ephemeral, autoStart)
    fun startIdentity(id: String): HubIdentitiesSnapshot? = bridge?.startIdentity(id)
    fun stopIdentity(id: String): HubIdentitiesSnapshot? = bridge?.stopIdentity(id)
    fun deleteIdentity(id: String): HubIdentitiesSnapshot? = bridge?.deleteIdentity(id)
    fun exportBackup(identityId: String, passphrase: String): ExportBackupResult? = bridge?.exportIdentityBackup(identityId, passphrase)
    fun importBackup(identityId: String, armored: String, passphrase: String): ImportBackupResult? {
        val result = bridge?.importIdentityBackup(identityId, armored, passphrase) ?: return null
        if (result.ok && (identityId.isBlank() || identityId == "default")) {
            val stateDir = activeStateDir
            val prepared = activePreparedSeed
            if (stateDir != null && prepared != null && prepared.managedTransientDir) {
                val posture: SeedCustodyPosture = seedStore.sealMasterSeedFromRuntime(stateDir, prepared.seedDir)
                VpnServiceRegistry.setSeedCustodyPosture(posture.displayLabel)
            }
        }
        return result
    }
    fun notifyWake() { bridge?.notifyWake() }

    companion object {
        const val ACTION_START = "dev.normacore.ncmesh.action.START_VPN"
        const val ACTION_STOP = "dev.normacore.ncmesh.action.STOP_VPN"

        fun startService(context: Context) {
            val intent = Intent(context, NcmeshVpnService::class.java).apply { action = ACTION_START }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopService(context: Context) {
            val intent = Intent(context, NcmeshVpnService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }
    }
}
