package dev.normacore.ncmesh.voice

/**
 * Centralized settings for the native Android `ncmesh Voice` example app.
 * Mirrors `examples/browser-voice/settings.mjs` and `examples/android-voice/rust/src/settings.rs`.
 */
data class VoiceAppSettings(
    val audio: AudioSettings = AudioSettings(),
    val jitter: JitterSettings = JitterSettings(),
    val telecom: TelecomSettings = TelecomSettings(),
    val storage: StorageSettings = StorageSettings(),
    val network: NetworkSettings = NetworkSettings(),
    val ui: UiSettings = UiSettings(),
) {
    data class AudioSettings(
        val captureSampleRateHz: Int = 16_000,
        val captureFrameMs: Int = 20,
        val captureFrameSamples: Int = 320, // 16_000 * 0.02
        val playbackSampleRateHz: Int = 48_000,
        val playbackFrameSamples: Int = 960, // 48_000 * 0.02
        val codecOpus48k: Int = 0,
        val codecUlaw16k: Int = 1,
        val vadThreshold: Float = 0.006f,
        val vadHangoverFrames: Int = 14, // 280 ms tail
        val opusDecodeTimeoutUs: Long = 5_000L,
    )

    data class JitterSettings(
        val targetMs: Int = 60,
        val frameMs: Int = 20,
        val maxBufferedFrames: Int = 16,
    )

    data class TelecomSettings(
        val phoneAccountId: String = "ncmesh_voice_account_v1",
        val callUriScheme: String = "ncmesh-call",
        val standbyChannelId: String = "ncmesh_voice_standby",
        val ongoingCallChannelId: String = "ncmesh_voice_ongoing_call",
        val incomingCallChannelId: String = "ncmesh_voice_incoming_call",
        val standbyNotificationId: Int = 4201,
        val activeCallNotificationId: Int = 4202,
        val incomingCallNotificationId: Int = 4203,
    )

    data class StorageSettings(
        val stateDirName: String = "ncmesh-voice-state",
        val runtimeSeedDirName: String = ".runtime-seed",
        val rawSeedFileName: String = ".crypto_seed",
        val wrappedSeedFileName: String = ".crypto_seed.ks.v1",
        val seedByteLength: Int = 32,
        val keystoreAlias: String = "dev.normacore.ncmesh.voice.root_seed.v1",
        val prefsName: String = "ncmesh_voice_prefs",
        val maxSavedContacts: Int = 32,
    )

    data class NetworkSettings(
        val defaultListenAddr: String = "[::]:0",
        val defaultRelaysCsv: String = "webrtc://mesh.normacore.dev,wss://mesh.normacore.dev",
        val statusPollIntervalMs: Long = 1_000L,
    )

    data class UiSettings(
        val minFontSp: Int = 12,
        val maxQrPayloadBytes: Int = 2_900,
        val qrSizePx: Int = 640,
        val maxDisplayNameChars: Int = 32,
        val toastDurationMs: Long = 3_000L,
    )

    companion object {
        val Standard = VoiceAppSettings()
    }
}
