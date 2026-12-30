package dev.normacore.ncmesh.nativebridge

import dev.normacore.ncmesh.model.ExportBackupResult
import dev.normacore.ncmesh.model.HubIdentitiesSnapshot
import dev.normacore.ncmesh.model.ImportBackupResult
import dev.normacore.ncmesh.model.NcmeshJson
import dev.normacore.ncmesh.model.TunStats
import dev.normacore.ncmesh.model.UriPreviewModel
import dev.normacore.ncmesh.model.VpnSnapshot
import java.io.Closeable
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

class NcmeshNativeException(message: String, val statusCode: Int = NcmeshNative.STATUS_ERR_INTERNAL) :
    Exception(message)

/**
 * Thread-safe, lifecycle-guarded bridge over NcmeshNative.
 * Uses a RWLock so concurrent snapshot/control calls never race with destroy().
 */
class VpnEngineBridge private constructor(
    private var handle: Long,
) : Closeable {
    private val lock = ReentrantReadWriteLock()

    private inline fun <T> withHandle(block: (Long) -> T): T = lock.read {
        val h = handle
        if (h == 0L) {
            throw NcmeshNativeException("VPN engine handle is closed", NcmeshNative.STATUS_ERR_NOT_STARTED)
        }
        block(h)
    }

    private fun checkStatus(op: String, rc: Int) {
        if (rc != NcmeshNative.STATUS_OK && rc != NcmeshNative.STATUS_ERR_ALREADY_STARTED) {
            throw NcmeshNativeException("$op failed: ${NcmeshNative.statusName(rc)}", rc)
        }
    }

    fun start() = withHandle { h ->
        checkStatus("start", NcmeshNative.nativeStart(h))
    }

    fun stop() = withHandle { h ->
        val rc = NcmeshNative.nativeStop(h)
        if (rc != NcmeshNative.STATUS_OK && rc != NcmeshNative.STATUS_ERR_NOT_STARTED) {
            throw NcmeshNativeException("stop failed: ${NcmeshNative.statusName(rc)}", rc)
        }
    }

    fun attachTunFd(tunFd: Int) = withHandle { h ->
        checkStatus("attachTunFd", NcmeshNative.nativeAttachTunFd(h, tunFd))
    }

    fun detachTunFd() = lock.read {
        val h = handle
        if (h != 0L) {
            NcmeshNative.nativeDetachTunFd(h)
        }
    }

    fun tunStats(): TunStats = lock.read {
        val h = handle
        if (h == 0L) return TunStats()
        val raw = NcmeshNative.nativeGetTunStats(h) ?: return TunStats()
        if (raw.size < 3) return TunStats()
        TunStats(rxPackets = raw[0], txPackets = raw[1], writeErrors = raw[2])
    }

    fun snapshot(identityId: String? = "default"): VpnSnapshot = withHandle { h ->
        val json = NcmeshNative.nativeIdentitySnapshotJson(h, identityId)
            ?: throw NcmeshNativeException("snapshot returned null")
        NcmeshJson.decodeFromString(VpnSnapshot.serializer(), json)
    }

    fun identities(): HubIdentitiesSnapshot = withHandle { h ->
        val json = NcmeshNative.nativeIdentitiesJson(h)
            ?: throw NcmeshNativeException("identities returned null")
        NcmeshJson.decodeFromString(HubIdentitiesSnapshot.serializer(), json)
    }

    fun diagnosticsText(identityId: String? = "default"): String = withHandle { h ->
        NcmeshNative.nativeIdentityDiagnosticsText(h, identityId)
            ?: throw NcmeshNativeException("diagnostics returned null")
    }

    fun shareUri(
        identityId: String? = "default",
        permanentPrivate: Boolean,
        includeRelays: Boolean,
        includeDirect: Boolean,
    ): String = withHandle { h ->
        NcmeshNative.nativeIdentityShareUri(h, identityId, permanentPrivate, includeRelays, includeDirect)
            ?: throw NcmeshNativeException("share_uri returned null")
    }

    fun pairUri(identityId: String? = "default", uri: String) = withHandle { h ->
        checkStatus("pair_uri", NcmeshNative.nativeIdentityPairUri(h, identityId, uri))
    }

    fun addRelay(identityId: String? = "default", endpoint: String, isTcp: Boolean) = withHandle { h ->
        checkStatus("add_relay", NcmeshNative.nativeIdentityAddRelay(h, identityId, endpoint, isTcp))
    }

    fun removeRelay(identityId: String? = "default", endpoint: String, isTcp: Boolean) = withHandle { h ->
        checkStatus("remove_relay", NcmeshNative.nativeIdentityRemoveRelay(h, identityId, endpoint, isTcp))
    }

    fun restoreDefaultRelays(identityId: String? = "default") = withHandle { h ->
        checkStatus("restore_default_relays", NcmeshNative.nativeIdentityRestoreDefaultRelays(h, identityId))
    }

    fun setRelayOnly(identityId: String? = "default", relayOnly: Boolean) = withHandle { h ->
        checkStatus("set_relay_only", NcmeshNative.nativeIdentitySetRelayOnly(h, identityId, relayOnly))
    }

    fun setCommunityRelaysEnabled(identityId: String? = "default", enabled: Boolean) = withHandle { h ->
        checkStatus(
            "set_community_relays_enabled",
            NcmeshNative.nativeIdentitySetCommunityRelaysEnabled(h, identityId, enabled),
        )
    }

    fun setExitNode(identityId: String? = "default", peerIdOrName: String?) = withHandle { h ->
        checkStatus("set_exit_node", NcmeshNative.nativeIdentitySetExitNode(h, identityId, peerIdOrName))
    }

    fun setPeerExitAllowed(identityId: String? = "default", peerIdOrName: String, allowed: Boolean) = withHandle { h ->
        checkStatus(
            "set_peer_exit_allowed",
            NcmeshNative.nativeIdentitySetPeerExitAllowed(h, identityId, peerIdOrName, allowed),
        )
    }

    fun setSplitDns(identityId: String? = "default", enabled: Boolean) = withHandle { h ->
        checkStatus("set_split_dns", NcmeshNative.nativeIdentitySetSplitDns(h, identityId, enabled))
    }

    fun setCgnatIpv4(identityId: String? = "default", enabled: Boolean) = withHandle { h ->
        checkStatus("set_cgnat_ipv4", NcmeshNative.nativeIdentitySetCgnatIpv4(h, identityId, enabled))
    }

    fun setInboundPairingAllowed(identityId: String? = "default", allowed: Boolean) = withHandle { h ->
        checkStatus(
            "set_inbound_pairing_allowed",
            NcmeshNative.nativeIdentitySetInboundPairingAllowed(h, identityId, allowed),
        )
    }

    fun reprobePeer(identityId: String? = "default", peerIdOrName: String) = withHandle { h ->
        checkStatus("reprobe_peer", NcmeshNative.nativeIdentityReprobePeer(h, identityId, peerIdOrName))
    }

    fun renamePeer(identityId: String? = "default", peerIdOrName: String, newName: String) = withHandle { h ->
        checkStatus("rename_peer", NcmeshNative.nativeIdentityRenamePeer(h, identityId, peerIdOrName, newName))
    }

    fun disconnectPeer(identityId: String? = "default", peerNodeIdHex: String) = withHandle { h ->
        checkStatus("disconnect_peer", NcmeshNative.nativeIdentityDisconnectPeer(h, identityId, peerNodeIdHex))
    }

    fun removePeer(identityId: String? = "default", peerIdOrName: String) = withHandle { h ->
        checkStatus("remove_peer", NcmeshNative.nativeIdentityRemovePeer(h, identityId, peerIdOrName))
    }

    fun pingPeer(identityId: String? = "default", peerIdOrName: String) = withHandle { h ->
        checkStatus("ping_peer", NcmeshNative.nativeIdentityPingPeer(h, identityId, peerIdOrName))
    }

    fun bindDnsName(identityId: String? = "default", label: String, peerIdOrName: String) = withHandle { h ->
        checkStatus("bind_dns_name", NcmeshNative.nativeIdentityBindDnsName(h, identityId, label, peerIdOrName))
    }

    fun unbindDnsName(identityId: String? = "default", label: String) = withHandle { h ->
        checkStatus("unbind_dns_name", NcmeshNative.nativeIdentityUnbindDnsName(h, identityId, label))
    }

    fun createIdentity(identityId: String, ephemeral: Boolean, autoStart: Boolean): HubIdentitiesSnapshot =
        withHandle { h ->
            checkStatus("identity_create", NcmeshNative.nativeIdentityCreate(h, identityId, ephemeral, autoStart))
            identities()
        }

    fun startIdentity(identityId: String): HubIdentitiesSnapshot = withHandle { h ->
        checkStatus("identity_start", NcmeshNative.nativeIdentityStart(h, identityId))
        identities()
    }

    fun stopIdentity(identityId: String): HubIdentitiesSnapshot = withHandle { h ->
        checkStatus("identity_stop", NcmeshNative.nativeIdentityStop(h, identityId))
        identities()
    }

    fun deleteIdentity(identityId: String): HubIdentitiesSnapshot = withHandle { h ->
        checkStatus("identity_delete", NcmeshNative.nativeIdentityDelete(h, identityId))
        identities()
    }

    fun exportIdentityBackup(identityId: String? = "default", passphrase: String): ExportBackupResult =
        withHandle { h ->
            val json = NcmeshNative.nativeIdentityExportBackupJson(h, identityId, passphrase)
                ?: throw NcmeshNativeException("export_backup returned null")
            NcmeshJson.decodeFromString(ExportBackupResult.serializer(), json)
        }

    fun importIdentityBackup(
        identityId: String? = "default",
        armoredBackup: String,
        passphrase: String,
    ): ImportBackupResult = withHandle { h ->
        val json = NcmeshNative.nativeIdentityImportBackupJson(h, identityId, armoredBackup, passphrase)
            ?: throw NcmeshNativeException("import_backup returned null")
        NcmeshJson.decodeFromString(ImportBackupResult.serializer(), json)
    }

    fun notifyWake() = withHandle { h ->
        checkStatus("notify_wake", NcmeshNative.nativeNotifyWake(h))
    }

    override fun close() {
        lock.write {
            val h = handle
            if (h != 0L) {
                handle = 0L
                NcmeshNative.nativeDestroy(h)
            }
        }
    }

    companion object {
        fun probeHostOccupiedCidrs(): String? = NcmeshNative.nativeProbeHostOccupiedCidrs()

        fun parseUriPreview(uri: String): UriPreviewModel {
            val json = NcmeshNative.nativeParseUriPreviewJson(uri)
                ?: return UriPreviewModel(valid = false, error = "Invalid URI input")
            return runCatching {
                NcmeshJson.decodeFromString(UriPreviewModel.serializer(), json)
            }.getOrElse {
                UriPreviewModel(valid = false, error = it.message ?: "Failed to decode URI preview")
            }
        }

        fun create(
            stateDir: String,
            seedDir: String? = null,
            nodeName: String? = null,
            listenAddr: String? = null,
            useDefaultRelays: Boolean = true,
            relayOnly: Boolean = false,
            extraOccupiedCidrs: String? = null,
        ): VpnEngineBridge {
            val handle = NcmeshNative.nativeCreateWithHostRoutes(
                stateDir = stateDir,
                seedDir = seedDir,
                nodeName = nodeName,
                listenAddr = listenAddr,
                useDefaultRelays = useDefaultRelays,
                relayOnly = relayOnly,
                extraOccupiedCidrs = extraOccupiedCidrs,
            )
            if (handle == 0L) {
                throw NcmeshNativeException("Failed to initialize ncmesh-vpn-core handle")
            }
            return VpnEngineBridge(handle)
        }
    }
}
