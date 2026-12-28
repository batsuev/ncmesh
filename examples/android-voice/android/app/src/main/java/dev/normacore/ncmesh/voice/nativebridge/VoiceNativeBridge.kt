package dev.normacore.ncmesh.voice.nativebridge

interface VoiceNativeCallback {
    fun onNativeAudioFrame(
        peerId: String,
        codec: Int,
        flags: Int,
        seq: Int,
        level: Int,
        payload: ByteArray,
    )

    fun onNativeEvent(eventJson: String)
}

object VoiceNativeBridge {
    @Volatile
    private var loaded = false

    fun ensureLoaded() {
        if (loaded) return
        synchronized(this) {
            if (!loaded) {
                System.loadLibrary("ncmesh_voice_android")
                loaded = true
            }
        }
    }

    external fun nativeCreate(
        stateDir: String,
        seedDir: String?,
        displayName: String,
        listenAddr: String,
        relaysCsv: String,
        useDefaultRelays: Boolean,
    ): Long

    external fun nativeSetCallback(handle: Long, callback: VoiceNativeCallback?)
    external fun nativeStart(handle: Long)
    external fun nativeStop(handle: Long)
    external fun nativeDestroy(handle: Long)

    external fun nativeSendAudioFrame(
        handle: Long,
        codec: Int,
        speaking: Boolean,
        dtx: Boolean,
        level: Int,
        payload: ByteArray,
        payloadLen: Int,
    ): Boolean

    external fun nativeCreateRoom(handle: Long, roomName: String): String
    external fun nativeJoinRoom(handle: Long, inviteToken: String)
    external fun nativePlaceCall(handle: Long, callAddress: String, roomName: String?): String
    external fun nativeCancelOutgoingRing(handle: Long)
    external fun nativeAcceptIncomingCall(handle: Long, callId: String)
    external fun nativeDeclineIncomingCall(handle: Long, callId: String, reason: String)
    external fun nativeLeaveCall(handle: Long)
    external fun nativeSetMuted(handle: Long, muted: Boolean)
    external fun nativeSetRoomLocked(handle: Long, locked: Boolean)
    external fun nativeSetDisplayName(handle: Long, displayName: String)
    external fun nativeGetStatusJson(handle: Long): String
}
