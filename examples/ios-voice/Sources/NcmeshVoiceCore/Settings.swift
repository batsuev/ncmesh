import Foundation

/// Centralized settings for the native iOS `ncmesh` voice app (zero inline constants).
public struct NcmeshVoiceSettings: Sendable, Equatable {
    public struct AudioSettings: Sendable, Equatable {
        public var txSampleRate: Int
        public var playbackSampleRate: Int
        public var frameDurationMs: Int
        public var ulawFrameBytes: Int
        public var playbackFrameSamples: Int
        public var jitterTargetMs: Int
        public var maxBufferedFrames: Int
        public var vadThreshold: Float
        public var vadHangoverFrames: Int

        public init(
            txSampleRate: Int = 16_000,
            playbackSampleRate: Int = 48_000,
            frameDurationMs: Int = 20,
            ulawFrameBytes: Int = 320,
            playbackFrameSamples: Int = 960,
            jitterTargetMs: Int = 40,
            maxBufferedFrames: Int = 8,
            vadThreshold: Float = 0.008,
            vadHangoverFrames: Int = 12
        ) {
            self.txSampleRate = txSampleRate
            self.playbackSampleRate = playbackSampleRate
            self.frameDurationMs = frameDurationMs
            self.ulawFrameBytes = ulawFrameBytes
            self.playbackFrameSamples = playbackFrameSamples
            self.jitterTargetMs = jitterTargetMs
            self.maxBufferedFrames = maxBufferedFrames
            self.vadThreshold = vadThreshold
            self.vadHangoverFrames = vadHangoverFrames
        }
    }

    public struct NetworkSettings: Sendable, Equatable {
        public var defaultListenAddr: String
        public var defaultRelaysCsv: String
        public var statusPollIntervalSeconds: Double

        public init(
            defaultListenAddr: String = "[::]:0",
            defaultRelaysCsv: String = "webrtc://mesh.normacore.dev,wss://mesh.normacore.dev",
            statusPollIntervalSeconds: Double = 1.0
        ) {
            self.defaultListenAddr = defaultListenAddr
            self.defaultRelaysCsv = defaultRelaysCsv
            self.statusPollIntervalSeconds = statusPollIntervalSeconds
        }
    }

    public struct StorageSettings: Sendable, Equatable {
        public var stateDirName: String
        public var runtimeSeedDirName: String
        public var rawSeedFileName: String
        public var seedByteLength: Int
        public var keychainServiceName: String
        public var keychainAccountName: String
        public var maxSavedContacts: Int
        public var maxCallHistoryItems: Int

        public init(
            stateDirName: String = "ncmesh-voice-state",
            runtimeSeedDirName: String = ".runtime-seed",
            rawSeedFileName: String = ".crypto_seed",
            seedByteLength: Int = 32,
            keychainServiceName: String = "dev.normacore.ncmesh.voice.ios.seed",
            keychainAccountName: String = "voice-root-seed",
            maxSavedContacts: Int = 64,
            maxCallHistoryItems: Int = 100
        ) {
            self.stateDirName = stateDirName
            self.runtimeSeedDirName = runtimeSeedDirName
            self.rawSeedFileName = rawSeedFileName
            self.seedByteLength = seedByteLength
            self.keychainServiceName = keychainServiceName
            self.keychainAccountName = keychainAccountName
            self.maxSavedContacts = maxSavedContacts
            self.maxCallHistoryItems = maxCallHistoryItems
        }
    }

    public struct UiSettings: Sendable, Equatable {
        public var maxDisplayNameChars: Int
        public var toastDurationSeconds: Double

        public init(
            maxDisplayNameChars: Int = 32,
            toastDurationSeconds: Double = 2.6
        ) {
            self.maxDisplayNameChars = maxDisplayNameChars
            self.toastDurationSeconds = toastDurationSeconds
        }
    }

    public var audio: AudioSettings
    public var network: NetworkSettings
    public var storage: StorageSettings
    public var ui: UiSettings

    public init(
        audio: AudioSettings = AudioSettings(),
        network: NetworkSettings = NetworkSettings(),
        storage: StorageSettings = StorageSettings(),
        ui: UiSettings = UiSettings()
    ) {
        self.audio = audio
        self.network = network
        self.storage = storage
        self.ui = ui
    }

    public static let standard = NcmeshVoiceSettings()

    public func resolveStateDirectory(fileManager: FileManager = .default) -> URL {
        let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fileManager.temporaryDirectory
        let dir = base.appendingPathComponent(storage.stateDirName, isDirectory: true)
        try? fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
