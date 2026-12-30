package dev.normacore.ncmesh.store

import android.content.Context
import dev.normacore.ncmesh.model.ExportBackupResult
import dev.normacore.ncmesh.model.HubIdentitiesSnapshot
import dev.normacore.ncmesh.model.ImportBackupResult
import dev.normacore.ncmesh.model.MainTab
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

data class VpnUiState(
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
    val seedCustodyPosture: String = "Android Keystore (pending start)",
    val toastMessage: String? = null,
    val lastError: String? = null,
)

/**
 * Single-owner reactive store driving the Jetpack Compose UI over Android's NcmeshVpnService.
 */
class VpnStore(
    private val appContext: Context,
    private val settings: NcmeshSettings = NcmeshSettings.Standard,
) : Closeable {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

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
        _state.update { it.copy(busy = true, lastError = null) }
        NcmeshVpnService.startService(appContext)
        scope.launch {
            delay(400L)
            refreshNow()
            _state.update { it.copy(busy = false) }
        }
    }

    fun disconnect() {
        scope.launch {
            _state.update { it.copy(busy = true) }
            try {
                NcmeshVpnService.stopService(appContext)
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
        val identityId = _state.value.selectedIdentityId
        try {
            val result = withContext(Dispatchers.IO) {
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
            val (snap, ids, stats) = result
            val serviceError = VpnServiceRegistry.lastError.value
            val postureLabel = VpnServiceRegistry.seedCustodyPosture.value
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

    private fun requireService(): NcmeshVpnService =
        VpnServiceRegistry.currentService()
            ?: throw IllegalStateException("VPN service is not running")

    private fun runControl(successMessage: String? = null, block: (NcmeshVpnService, String) -> Unit) {
        scope.launch {
            val id = _state.value.selectedIdentityId
            try {
                withContext(Dispatchers.IO) { block(requireService(), id) }
                refreshInternal()
                if (successMessage != null) showToast(successMessage)
            } catch (t: Throwable) {
                _state.update { it.copy(lastError = t.message ?: "Action failed") }
                showToast(t.message ?: "Action failed")
            }
        }
    }

    fun generateShareUri(permanentPrivate: Boolean, includeRelays: Boolean, includeDirect: Boolean) {
        scope.launch {
            val id = _state.value.selectedIdentityId
            try {
                val uri = withContext(Dispatchers.IO) {
                    requireService().shareUri(id, permanentPrivate, includeRelays, includeDirect).orEmpty()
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
        runControl("Peer pairing initiated") { svc, id -> svc.pairUri(id, raw) }
        _state.update { it.copy(pairInput = "", uriPreview = null) }
    }

    fun setRelayOnly(enabled: Boolean) = runControl { svc, id -> svc.setRelayOnly(id, enabled) }
    fun setCommunityRelaysEnabled(enabled: Boolean) = runControl { svc, id -> svc.setCommunityRelaysEnabled(id, enabled) }
    fun setSplitDns(enabled: Boolean) = runControl { svc, id -> svc.setSplitDns(id, enabled) }
    fun setCgnatIpv4(enabled: Boolean) = runControl { svc, id -> svc.setCgnatIpv4(id, enabled) }
    fun setInboundPairingAllowed(allowed: Boolean) = runControl { svc, id -> svc.setInboundPairingAllowed(id, allowed) }

    fun setExitNode(peerIdOrName: String?) = runControl(
        if (peerIdOrName.isNullOrBlank()) "Exit Node cleared" else "Exit Node selected",
    ) { svc, id -> svc.setExitNode(id, peerIdOrName) }

    fun setPeerExitAllowed(peerId: String, allowed: Boolean) = runControl { svc, id ->
        svc.setPeerExitAllowed(id, peerId, allowed)
    }

    fun pingPeer(peerId: String) = runControl("Diagnostic ping sent") { svc, id -> svc.pingPeer(id, peerId) }
    fun reprobePeer(peerId: String) = runControl("Path re-probe triggered") { svc, id -> svc.reprobePeer(id, peerId) }
    fun renamePeer(peerId: String, newName: String) = runControl("Peer renamed") { svc, id -> svc.renamePeer(id, peerId, newName) }
    fun disconnectPeer(nodeIdHex: String) = runControl("Peer disconnected") { svc, id -> svc.disconnectPeer(id, nodeIdHex) }
    fun removePeer(peerId: String) = runControl("Peer unpaired") { svc, id -> svc.removePeer(id, peerId) }
    fun bindDnsName(label: String, peerId: String) = runControl("DNS name bound") { svc, id -> svc.bindDnsName(id, label, peerId) }
    fun unbindDnsName(label: String) = runControl("DNS name unbound") { svc, id -> svc.unbindDnsName(id, label) }
    fun addRelay(endpoint: String, isTcp: Boolean) = runControl("Relay added") { svc, id -> svc.addRelay(id, endpoint, isTcp) }
    fun removeRelay(endpoint: String, isTcp: Boolean) = runControl("Relay removed") { svc, id -> svc.removeRelay(id, endpoint, isTcp) }
    fun restoreDefaultRelays() = runControl("Default relays restored") { svc, id -> svc.restoreDefaultRelays(id) }

    fun createIdentity(newId: String, ephemeral: Boolean, autoStart: Boolean) =
        runControl("Identity '$newId' created") { svc, _ -> svc.createIdentity(newId, ephemeral, autoStart) }

    fun startIdentity(targetId: String) =
        runControl("Identity '$targetId' started") { svc, _ -> svc.startIdentity(targetId) }

    fun stopIdentity(targetId: String) =
        runControl("Identity '$targetId' stopped") { svc, _ -> svc.stopIdentity(targetId) }

    fun deleteIdentity(targetId: String) = runControl("Identity '$targetId' deleted") { svc, _ ->
        svc.deleteIdentity(targetId)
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
            requireService().exportBackup(targetId, passphrase)
                ?: ExportBackupResult(ok = false, error = "VPN service not running")
        }
    }

    suspend fun importIdentityBackup(
        targetId: String,
        armored: String,
        passphrase: String,
    ): ImportBackupResult {
        return withContext(Dispatchers.IO) {
            requireService().importBackup(targetId, armored, passphrase)
                ?: ImportBackupResult(ok = false, error = "VPN service not running")
        }.also {
            if (it.ok) refreshNow()
        }
    }

    suspend fun fetchDiagnosticsText(): String = withContext(Dispatchers.IO) {
        requireService().diagnosticsText(_state.value.selectedIdentityId).orEmpty()
    }

    fun notifyWake() = runControl("Wake / path re-probe sent") { svc, _ -> svc.notifyWake() }

    fun showToast(message: String) {
        _state.update { it.copy(toastMessage = message) }
    }

    override fun close() {
        pollJob?.cancel()
        scope.cancel()
    }
}
