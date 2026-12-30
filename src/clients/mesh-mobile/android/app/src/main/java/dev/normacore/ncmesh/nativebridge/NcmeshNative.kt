package dev.normacore.ncmesh.nativebridge

/**
 * Direct JNI binding to libncmesh_vpn_android.so (ncmesh_jni.c + libncmesh_vpn_core.a).
 * All method names are strictly camelCase (no underscores) to match JNI symbol names cleanly.
 */
object NcmeshNative {
    const val STATUS_OK = 0
    const val STATUS_ERR_INVALID_ARG = -1
    const val STATUS_ERR_NOT_STARTED = -2
    const val STATUS_ERR_ALREADY_STARTED = -3
    const val STATUS_ERR_BUSY = -4
    const val STATUS_ERR_NOT_FOUND = -5
    const val STATUS_ERR_IO = -6
    const val STATUS_ERR_INTERNAL = -7
    const val STATUS_ERR_PANIC = -8

    init {
        System.loadLibrary("ncmesh_vpn_android")
    }

    @JvmStatic external fun nativeProbeHostOccupiedCidrs(): String?

    @JvmStatic external fun nativeCreateWithHostRoutes(
        stateDir: String,
        seedDir: String?,
        nodeName: String?,
        listenAddr: String?,
        useDefaultRelays: Boolean,
        relayOnly: Boolean,
        extraOccupiedCidrs: String?,
    ): Long

    @JvmStatic external fun nativeStart(handle: Long): Int
    @JvmStatic external fun nativeStop(handle: Long): Int
    @JvmStatic external fun nativeDestroy(handle: Long)

    @JvmStatic external fun nativeAttachTunFd(handle: Long, tunFd: Int): Int
    @JvmStatic external fun nativeDetachTunFd(handle: Long)
    @JvmStatic external fun nativeGetTunStats(handle: Long): LongArray?

    @JvmStatic external fun nativeParseUriPreviewJson(uri: String): String?
    @JvmStatic external fun nativeIdentitiesJson(handle: Long): String?

    @JvmStatic external fun nativeIdentityCreate(
        handle: Long,
        identityId: String,
        ephemeral: Boolean,
        autoStart: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentityStart(handle: Long, identityId: String?): Int
    @JvmStatic external fun nativeIdentityStop(handle: Long, identityId: String?): Int
    @JvmStatic external fun nativeIdentityDelete(handle: Long, identityId: String): Int

    @JvmStatic external fun nativeIdentitySnapshotJson(handle: Long, identityId: String?): String?
    @JvmStatic external fun nativeIdentityDiagnosticsText(handle: Long, identityId: String?): String?

    @JvmStatic external fun nativeIdentityShareUri(
        handle: Long,
        identityId: String?,
        permanentPrivate: Boolean,
        includeRelays: Boolean,
        includeDirect: Boolean,
    ): String?

    @JvmStatic external fun nativeIdentityPairUri(
        handle: Long,
        identityId: String?,
        uri: String,
    ): Int

    @JvmStatic external fun nativeIdentityAddRelay(
        handle: Long,
        identityId: String?,
        endpoint: String,
        isTcp: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentityRemoveRelay(
        handle: Long,
        identityId: String?,
        endpoint: String,
        isTcp: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentityRestoreDefaultRelays(
        handle: Long,
        identityId: String?,
    ): Int

    @JvmStatic external fun nativeIdentitySetRelayOnly(
        handle: Long,
        identityId: String?,
        relayOnly: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentitySetCommunityRelaysEnabled(
        handle: Long,
        identityId: String?,
        enabled: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentitySetExitNode(
        handle: Long,
        identityId: String?,
        peerIdOrName: String?,
    ): Int

    @JvmStatic external fun nativeIdentitySetPeerExitAllowed(
        handle: Long,
        identityId: String?,
        peerIdOrName: String,
        allowed: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentitySetSplitDns(
        handle: Long,
        identityId: String?,
        enabled: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentitySetCgnatIpv4(
        handle: Long,
        identityId: String?,
        enabled: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentitySetInboundPairingAllowed(
        handle: Long,
        identityId: String?,
        allowed: Boolean,
    ): Int

    @JvmStatic external fun nativeIdentityReprobePeer(
        handle: Long,
        identityId: String?,
        peerIdOrName: String,
    ): Int

    @JvmStatic external fun nativeIdentityRenamePeer(
        handle: Long,
        identityId: String?,
        peerIdOrName: String,
        newName: String,
    ): Int

    @JvmStatic external fun nativeIdentityDisconnectPeer(
        handle: Long,
        identityId: String?,
        peerNodeIdHex: String,
    ): Int

    @JvmStatic external fun nativeIdentityRemovePeer(
        handle: Long,
        identityId: String?,
        peerIdOrName: String,
    ): Int

    @JvmStatic external fun nativeIdentityPingPeer(
        handle: Long,
        identityId: String?,
        peerIdOrName: String,
    ): Int

    @JvmStatic external fun nativeIdentityBindDnsName(
        handle: Long,
        identityId: String?,
        label: String,
        peerIdOrName: String,
    ): Int

    @JvmStatic external fun nativeIdentityUnbindDnsName(
        handle: Long,
        identityId: String?,
        label: String,
    ): Int

    @JvmStatic external fun nativeIdentityExportBackupJson(
        handle: Long,
        identityId: String?,
        passphrase: String,
    ): String?

    @JvmStatic external fun nativeIdentityImportBackupJson(
        handle: Long,
        identityId: String?,
        armoredBackup: String,
        passphrase: String,
    ): String?

    @JvmStatic external fun nativeNotifyWake(handle: Long): Int

    fun statusName(code: Int): String = when (code) {
        STATUS_OK -> "OK"
        STATUS_ERR_INVALID_ARG -> "INVALID_ARG"
        STATUS_ERR_NOT_STARTED -> "NOT_STARTED"
        STATUS_ERR_ALREADY_STARTED -> "ALREADY_STARTED"
        STATUS_ERR_BUSY -> "BUSY"
        STATUS_ERR_NOT_FOUND -> "NOT_FOUND"
        STATUS_ERR_IO -> "IO"
        STATUS_ERR_INTERNAL -> "INTERNAL"
        STATUS_ERR_PANIC -> "PANIC"
        else -> "ERR($code)"
    }
}
