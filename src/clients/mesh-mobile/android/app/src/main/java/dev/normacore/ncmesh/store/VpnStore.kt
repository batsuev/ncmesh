package dev.normacore.ncmesh.store

import android.content.Context
import android.os.Build
import dev.normacore.ncmesh.model.ExportBackupResult
import dev.normacore.ncmesh.model.HubIdentitiesSnapshot
import dev.normacore.ncmesh.model.ImportBackupResult
import dev.normacore.ncmesh.model.MainTab
import dev.normacore.ncmesh.model.RuntimeMode
import dev.normacore.ncmesh.model.TunStats
import dev.normacore.ncmesh.model.UriPreviewModel
import dev.normacore.ncmesh.model.VpnSnapshot
import dev.normacore.ncmesh.nativebridge.VpnEngineBridge
import dev.normacore.ncmesh.service.NcmeshVpnService
import dev.normacore.ncmesh.service.VpnServiceRegistry
import dev.normacore.ncmesh.settings.NcmeshSettings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.File

data class VpnUiState(
    val mode: RuntimeMode = RuntimeMode.ANDROID_VPN_SERVICE,
    val selectedTab: MainTab = MainTab.PEERS,
    val selectedIdentityId: String = "default",
    val connected: Boolean = false,
    val busy: Boolean = false,
    val snapshot: VpnSnapshot = VpnSnapshot(),
    val identities: HubIdentitiesSnapshot = HubIdentitiesSnapshot(),
    val tunStats: TunStats = TunStats(),
    val shareUri: String = "",
    val pairInput: String = "",
    val uriPreview: UriPreviewModel? = null,
    val seedCustodyPosture: String = "Not initialized",
    val toastMessage: String? = null,
    val lastError: String? = null,
)

/**
 * Single-owner reactive store driving the Jetpack Compose UI.
 * Supports both Android VpnService (full OS TUN) and Local Mesh (in-process) modes.
 */
class VpnStore(
    private val appContext: Context,
    private val settings: NcmeshSettings = NcmeshSettings.Standard,
) : Closeable {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

    private val seedStore = AndroidKeystoreSeedStore(settings)

    @Volatile
    private var localBridge: VpnEngineBridge? = null

    @Volatile
    private var localStateDir: File? = null

    @Volatile
    private var localPreparedSeed: PreparedSeedDir? = null

    @Volatile
    private var foregroundActive: Boolean = true

    private var pollJob: Job? = null

    init {
        startPollingLoop()
    }

    fun setForegroundActive(active: Boolean) {
        foregroundActive = active
    }

    fun selectTab(tab: MainTab) {
        _state.update { it.copy(selectedTab = tab) }
    }

    fun setMode(mode: RuntimeMode) {
        if (_state.value.connected) {
            showToast("Disconnect before switching tunnel mode")
            return
        }
        _state.update { it.copy(mode = mode) }
    }

    fun selectIdentity(identityId: String) {
        _state.update { it.copy(selectedIdentityId = identityId) }
        refreshNow()
    }

    fun updatePairInput(rawUri: String) {
        _state.update { it.copy(pairInput = rawUri) }
        scope.launch {
            val preview = if (rawUri.isBlank()) {
                null
            } else {
                withContext(Dispatchers.IO) { VpnEngineBridge.parseUriPreview(rawUri.trim()) }
            }
            _state.update { it.copy(uriPreview = preview) }
        }
    }

    fun clearToast() {
        _state.update { it.copy(toastMessage = null) }
    }

    fun connectAndroidVpnService() {
        _state.update { it.copy(mode = RuntimeMode.ANDROID_VPN_SERVICE, busy = true, lastError = null) }
        NcmeshVpnService.startService(appContext)
        scope.launch {
            delay(400L)
            refreshNow()
            _state.update { it.copy(busy = false) }
        }
    }

    fun connectLocalMesh() {
        scope.launch {
            _state.update { it.copy(mode = RuntimeMode.LOCAL_MESH, busy = true, lastError = null) }
            try {
                withContext(Dispatchers.IO) {
                    if (localBridge == null) {
                        val stateDir = File(appContext.filesDir, settings.storage.stateDirName).apply { mkdirs() }
                        val preparedSeed = seedStore.prepareRuntimeSeedDir(stateDir)
                        localStateDir = stateDir
                        localPreparedSeed = preparedSeed

                        val hostCidrs = VpnEngineBridge.probeHostOccupiedCidrs()
                        val modelSlug = Build.MODEL.orEmpty().lowercase()
                            .replace(Regex("[^a-z0-9-]"), "-")
                            .trim('-')
                            .take(24)
                        val nodeName = if (modelSlug.isNotEmpty()) {
                            "${settings.tunnel.defaultNodeNamePrefix}-$modelSlug"
                        } else {
                            settings.tunnel.defaultNodeNamePrefix
                        }
                        val created = VpnEngineBridge.create(
                            stateDir = stateDir.absolutePath,
                            seedDir = preparedSeed.seedDir.absolutePath,
                            nodeName = nodeName,
                            listenAddr = settings.tunnel.defaultListenAddr,
                            useDefaultRelays = settings.security.defaultUseDefaultRelays,
                            relayOnly = settings.security.defaultRelayOnly,
                            extraOccupiedCidrs = hostCidrs,
                        )
                        created.start()
                        val sealedPosture = if (preparedSeed.managedTransientDir) {
                            seedStore.sealMasterSeedFromRuntime(stateDir, preparedSeed.seedDir)
                        } else {
                            preparedSeed.posture
                        }
                        _state.update { it.copy(seedCustodyPosture = sealedPosture.displayLabel) }
                        localBridge = created
                    }
                }
                refreshNow()
                showToast("Local Mesh started")
            } catch (t: Throwable) {
                _state.update { it.copy(lastError = t.message ?: "Failed to start Local Mesh") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun disconnect() {
        scope.launch {
            _state.update { it.copy(busy = true) }
            try {
                if (_state.value.mode == RuntimeMode.ANDROID_VPN_SERVICE) {
                    NcmeshVpnService.stopService(appContext)
                } else {
                    withContext(Dispatchers.IO) {
                        val current = localBridge
                        val stateDir = localStateDir
                        val prepared = localPreparedSeed
                        localBridge = null
                        localStateDir = null
                        localPreparedSeed = null
                        runCatching { current?.stop() }
                        runCatching { current?.close() }
                        if (stateDir != null && prepared != null) {
                            runCatching {
                                seedStore.wipeRuntimeSeed(stateDir, prepared.seedDir, prepared.managedTransientDir)
                            }
                        }
                    }
                }
                _state.update {
                    it.copy(
                        connected = false,
                        snapshot = VpnSnapshot(),
                        tunStats = TunStats(),
                        shareUri = "",
                    )
                }
                showToast("Disconnected")
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun refreshNow() {
        scope.launch {
            refreshInternal()
        }
    }

    private fun startPollingLoop() {
        pollJob?.cancel()
        pollJob = scope.launch {
            while (isActive) {
                refreshInternal()
                val interval = if (foregroundActive) {
                    settings.tunnel.activePollIntervalMs
                } else {
                    settings.tunnel.idlePollIntervalMs
                }
                delay(interval)
            }
        }
    }

    private suspend fun refreshInternal() {
        val currentMode = _state.value.mode
        val identityId = _state.value.selectedIdentityId
        try {
            val result = withContext(Dispatchers.IO) {
                when (currentMode) {
                    RuntimeMode.ANDROID_VPN_SERVICE -> {
                        val svc = VpnServiceRegistry.currentService()
                        if (svc != null && VpnServiceRegistry.running.value) {
                            val snap = svc.snapshot(identityId) ?: svc.snapshot("default")
                            val ids = svc.identities()
                            val stats = svc.tunStats()
                            Triple(snap, ids, stats)
                        } else {
                            Triple(null, null, TunStats())
                        }
                    }
                    RuntimeMode.LOCAL_MESH -> {
                        val b = localBridge
                        if (b != null) {
                            val snap = b.snapshot(identityId)
                            val ids = b.identities()
                            Triple(snap, ids, TunStats())
                        } else {
                            Triple(null, null, TunStats())
                        }
                    }
                }
            }
            val (snap, ids, stats) = result
            val serviceError = VpnServiceRegistry.lastError.value
            val postureLabel = if (currentMode == RuntimeMode.ANDROID_VPN_SERVICE) {
                VpnServiceRegistry.seedCustodyPosture.value
            } else {
                _state.value.seedCustodyPosture
            }
            if (snap != null) {
                _state.update {
                    it.copy(
                        connected = snap.running,
                        snapshot = snap,
                        identities = ids ?: it.identities,
                        tunStats = stats,
                        seedCustodyPosture = postureLabel,
                        lastError = serviceError,
                    )
                }
            } else {
                _state.update {
                    it.copy(
                        connected = false,
                        tunStats = stats,
                        seedCustodyPosture = postureLabel,
                        lastError = serviceError ?: it.lastError,
                    )
                }
            }
        } catch (t: Throwable) {
            _state.update { it.copy(lastError = t.message) }
        }
    }

    private fun runControl(successMessage: String? = null, block: (String) -> Unit) {
        scope.launch {
            val id = _state.value.selectedIdentityId
            try {
                withContext(Dispatchers.IO) { block(id) }
                refreshInternal()
                if (successMessage != null) showToast(successMessage)
            } catch (t: Throwable) {
                _state.update { it.copy(lastError = t.message ?: "Action failed") }
                showToast(t.message ?: "Action failed")
            }
        }
    }

    private inline fun <T> withBackend(
        vpnCall: (NcmeshVpnService) -> T,
        localCall: (VpnEngineBridge) -> T,
    ): T {
        return when (_state.value.mode) {
            RuntimeMode.ANDROID_VPN_SERVICE -> {
                val svc = VpnServiceRegistry.currentService()
                    ?: throw IllegalStateException("Android VpnService is not running")
                vpnCall(svc)
            }
            RuntimeMode.LOCAL_MESH -> {
                val b = localBridge ?: throw IllegalStateException("Local Mesh is not running")
                localCall(b)
            }
        }
    }

    fun generateShareUri(permanentPrivate: Boolean, includeRelays: Boolean, includeDirect: Boolean) {
        scope.launch {
            val id = _state.value.selectedIdentityId
            try {
                val uri = withContext(Dispatchers.IO) {
                    withBackend(
                        vpnCall = { it.shareUri(id, permanentPrivate, includeRelays, includeDirect).orEmpty() },
                        localCall = { it.shareUri(id, permanentPrivate, includeRelays, includeDirect) },
                    )
                }
                _state.update { it.copy(shareUri = uri) }
            } catch (t: Throwable) {
                showToast(t.message ?: "Failed to build share URI")
            }
        }
    }

    fun pairCurrentUri() {
        val raw = _state.value.pairInput.trim()
        if (raw.isEmpty()) return
        runControl("Peer pairing initiated") { id ->
            withBackend(
                vpnCall = { it.pairUri(id, raw) },
                localCall = { it.pairUri(id, raw) },
            )
        }
        _state.update { it.copy(pairInput = "", uriPreview = null) }
    }

    fun setRelayOnly(enabled: Boolean) = runControl { id ->
        withBackend({ it.setRelayOnly(id, enabled) }, { it.setRelayOnly(id, enabled) })
    }

    fun setCommunityRelaysEnabled(enabled: Boolean) = runControl { id ->
        withBackend(
            { it.setCommunityRelaysEnabled(id, enabled) },
            { it.setCommunityRelaysEnabled(id, enabled) },
        )
    }

    fun setSplitDns(enabled: Boolean) = runControl { id ->
        withBackend({ it.setSplitDns(id, enabled) }, { it.setSplitDns(id, enabled) })
    }

    fun setCgnatIpv4(enabled: Boolean) = runControl { id ->
        withBackend({ it.setCgnatIpv4(id, enabled) }, { it.setCgnatIpv4(id, enabled) })
    }

    fun setInboundPairingAllowed(allowed: Boolean) = runControl { id ->
        withBackend(
            { it.setInboundPairingAllowed(id, allowed) },
            { it.setInboundPairingAllowed(id, allowed) },
        )
    }

    fun setExitNode(peerIdOrName: String?) = runControl(
        if (peerIdOrName.isNullOrBlank()) "Exit Node cleared" else "Exit Node selected",
    ) { id ->
        withBackend({ it.setExitNode(id, peerIdOrName) }, { it.setExitNode(id, peerIdOrName) })
    }

    fun setPeerExitAllowed(peerId: String, allowed: Boolean) = runControl { id ->
        withBackend(
            { it.setPeerExitAllowed(id, peerId, allowed) },
            { it.setPeerExitAllowed(id, peerId, allowed) },
        )
    }

    fun pingPeer(peerId: String) = runControl("Diagnostic ping sent") { id ->
        withBackend({ it.pingPeer(id, peerId) }, { it.pingPeer(id, peerId) })
    }

    fun reprobePeer(peerId: String) = runControl("Path re-probe triggered") { id ->
        withBackend({ it.reprobePeer(id, peerId) }, { it.reprobePeer(id, peerId) })
    }

    fun renamePeer(peerId: String, newName: String) = runControl("Peer renamed") { id ->
        withBackend({ it.renamePeer(id, peerId, newName) }, { it.renamePeer(id, peerId, newName) })
    }

    fun disconnectPeer(nodeIdHex: String) = runControl("Peer disconnected") { id ->
        withBackend({ it.disconnectPeer(id, nodeIdHex) }, { it.disconnectPeer(id, nodeIdHex) })
    }

    fun removePeer(peerId: String) = runControl("Peer unpaired") { id ->
        withBackend({ it.removePeer(id, peerId) }, { it.removePeer(id, peerId) })
    }

    fun bindDnsName(label: String, peerId: String) = runControl("DNS name bound") { id ->
        withBackend({ it.bindDnsName(id, label, peerId) }, { it.bindDnsName(id, label, peerId) })
    }

    fun unbindDnsName(label: String) = runControl("DNS name unbound") { id ->
        withBackend({ it.unbindDnsName(id, label) }, { it.unbindDnsName(id, label) })
    }

    fun addRelay(endpoint: String, isTcp: Boolean) = runControl("Relay added") { id ->
        withBackend({ it.addRelay(id, endpoint, isTcp) }, { it.addRelay(id, endpoint, isTcp) })
    }

    fun removeRelay(endpoint: String, isTcp: Boolean) = runControl("Relay removed") { id ->
        withBackend({ it.removeRelay(id, endpoint, isTcp) }, { it.removeRelay(id, endpoint, isTcp) })
    }

    fun restoreDefaultRelays() = runControl("Default relays restored") { id ->
        withBackend({ it.restoreDefaultRelays(id) }, { it.restoreDefaultRelays(id) })
    }

    fun createIdentity(newId: String, ephemeral: Boolean, autoStart: Boolean) = runControl("Identity '$newId' created") {
        withBackend(
            { it.createIdentity(newId, ephemeral, autoStart) },
            { it.createIdentity(newId, ephemeral, autoStart) },
        )
    }

    fun startIdentity(targetId: String) = runControl("Identity '$targetId' started") {
        withBackend({ it.startIdentity(targetId) }, { it.startIdentity(targetId) })
    }

    fun stopIdentity(targetId: String) = runControl("Identity '$targetId' stopped") {
        withBackend({ it.stopIdentity(targetId) }, { it.stopIdentity(targetId) })
    }

    fun deleteIdentity(targetId: String) = runControl("Identity '$targetId' deleted") {
        withBackend({ it.deleteIdentity(targetId) }, { it.deleteIdentity(targetId) })
        if (_state.value.selectedIdentityId == targetId) {
            _state.update { it.copy(selectedIdentityId = "default") }
        }
    }

    suspend fun exportIdentityBackup(targetId: String, passphrase: String): ExportBackupResult {
        if (passphrase.toByteArray().size < settings.security.minBackupPassphraseBytes) {
            return ExportBackupResult(
                ok = false,
                error = "Passphrase must be at least ${settings.security.minBackupPassphraseBytes} bytes",
            )
        }
        return withContext(Dispatchers.IO) {
            withBackend(
                vpnCall = {
                    it.exportBackup(targetId, passphrase)
                        ?: ExportBackupResult(ok = false, error = "VPN service not running")
                },
                localCall = { it.exportIdentityBackup(targetId, passphrase) },
            )
        }
    }

    suspend fun importIdentityBackup(
        targetId: String,
        armored: String,
        passphrase: String,
    ): ImportBackupResult {
        return withContext(Dispatchers.IO) {
            val res = withBackend(
                vpnCall = {
                    it.importBackup(targetId, armored, passphrase)
                        ?: ImportBackupResult(ok = false, error = "VPN service not running")
                },
                localCall = {
                    val imported = it.importIdentityBackup(targetId, armored, passphrase)
                    if (imported.ok && (targetId.isBlank() || targetId == "default")) {
                        val stateDir = localStateDir
                        val prepared = localPreparedSeed
                        if (stateDir != null && prepared != null && prepared.managedTransientDir) {
                            val posture = seedStore.sealMasterSeedFromRuntime(stateDir, prepared.seedDir)
                            _state.update { s -> s.copy(seedCustodyPosture = posture.displayLabel) }
                        }
                    }
                    imported
                },
            )
            res
        }.also {
            if (it.ok) refreshNow()
        }
    }

    suspend fun fetchDiagnosticsText(): String = withContext(Dispatchers.IO) {
        val id = _state.value.selectedIdentityId
        withBackend(
            vpnCall = { it.diagnosticsText(id).orEmpty() },
            localCall = { it.diagnosticsText(id) },
        )
    }

    fun notifyWake() = runControl("Wake / path re-probe sent") {
        withBackend({ it.notifyWake() }, { it.notifyWake() })
    }

    fun showToast(message: String) {
        _state.update { it.copy(toastMessage = message) }
    }

    override fun close() {
        pollJob?.cancel()
        val current = localBridge
        val stateDir = localStateDir
        val prepared = localPreparedSeed
        localBridge = null
        localStateDir = null
        localPreparedSeed = null
        runCatching { current?.stop() }
        runCatching { current?.close() }
        if (stateDir != null && prepared != null) {
            runCatching { seedStore.wipeRuntimeSeed(stateDir, prepared.seedDir, prepared.managedTransientDir) }
        }
        scope.cancel()
    }
}
