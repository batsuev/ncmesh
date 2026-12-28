import Foundation

/// Centralized iOS client settings (zero inline magic constants in app/extension logic).
public struct NcmeshIosSettings: Sendable, Equatable {
    public struct TunnelSettings: Sendable, Equatable {
        public var mtu: Int
        public var splitDnsDomain: String
        public var defaultListenAddr: String
        public var defaultNodeNamePrefix: String
        public var providerBundleIdentifier: String
        public var tunnelLocalizedDescription: String
        public var serverAddressPlaceholder: String
        public var activePollIntervalSeconds: Double
        public var idlePollIntervalSeconds: Double
        public var ipcTimeoutSeconds: Double
        public var maxIpcResponseBytes: Int
        public var maxPacketBatchSize: Int

        public init(
            mtu: Int = 1280,
            splitDnsDomain: String = "mesh",
            defaultListenAddr: String = "[::]:0",
            defaultNodeNamePrefix: String = "ios",
            providerBundleIdentifier: String = "dev.normacore.ncmesh.ios.tunnel",
            tunnelLocalizedDescription: String = "ncmesh VPN",
            serverAddressPlaceholder: String = "127.0.0.1",
            activePollIntervalSeconds: Double = 1.5,
            idlePollIntervalSeconds: Double = 5.0,
            ipcTimeoutSeconds: Double = 5.0,
            maxIpcResponseBytes: Int = 2 * 1024 * 1024,
            maxPacketBatchSize: Int = 64
        ) {
            self.mtu = mtu
            self.splitDnsDomain = splitDnsDomain
            self.defaultListenAddr = defaultListenAddr
            self.defaultNodeNamePrefix = defaultNodeNamePrefix
            self.providerBundleIdentifier = providerBundleIdentifier
            self.tunnelLocalizedDescription = tunnelLocalizedDescription
            self.serverAddressPlaceholder = serverAddressPlaceholder
            self.activePollIntervalSeconds = activePollIntervalSeconds
            self.idlePollIntervalSeconds = idlePollIntervalSeconds
            self.ipcTimeoutSeconds = ipcTimeoutSeconds
            self.maxIpcResponseBytes = maxIpcResponseBytes
            self.maxPacketBatchSize = maxPacketBatchSize
        }
    }

    public struct StorageSettings: Sendable, Equatable {
        public var appGroupIdentifier: String
        public var stateDirName: String
        public var runtimeSeedDirName: String
        public var rawSeedFileName: String
        public var seedByteLength: Int
        public var keychainServiceName: String
        public var keychainAccountName: String
        public var keychainAccessGroup: String?

        public init(
            appGroupIdentifier: String = "group.dev.normacore.ncmesh",
            stateDirName: String = "ncmesh-state",
            runtimeSeedDirName: String = ".runtime-seed",
            rawSeedFileName: String = ".crypto_seed",
            seedByteLength: Int = 32,
            keychainServiceName: String = "dev.normacore.ncmesh.ios.seed",
            keychainAccountName: String = "root-crypto-seed",
            keychainAccessGroup: String? = nil
        ) {
            self.appGroupIdentifier = appGroupIdentifier
            self.stateDirName = stateDirName
            self.runtimeSeedDirName = runtimeSeedDirName
            self.rawSeedFileName = rawSeedFileName
            self.seedByteLength = seedByteLength
            self.keychainServiceName = keychainServiceName
            self.keychainAccountName = keychainAccountName
            self.keychainAccessGroup = keychainAccessGroup
        }
    }

    public struct UiSettings: Sendable, Equatable {
        public var minFontPt: Double
        public var maxEventsDisplayed: Int
        public var maxQrCodePayloadBytes: Int
        public var toastDurationSeconds: Double

        public init(
            minFontPt: Double = 12.0,
            maxEventsDisplayed: Int = 200,
            maxQrCodePayloadBytes: Int = 2900,
            toastDurationSeconds: Double = 3.5
        ) {
            self.minFontPt = minFontPt
            self.maxEventsDisplayed = maxEventsDisplayed
            self.maxQrCodePayloadBytes = maxQrCodePayloadBytes
            self.toastDurationSeconds = toastDurationSeconds
        }
    }

    public struct SecuritySettings: Sendable, Equatable {
        public var minBackupPassphraseBytes: Int
        public var defaultUseDefaultRelays: Bool
        public var defaultRelayOnly: Bool

        public init(
            minBackupPassphraseBytes: Int = 8,
            defaultUseDefaultRelays: Bool = true,
            defaultRelayOnly: Bool = false
        ) {
            self.minBackupPassphraseBytes = minBackupPassphraseBytes
            self.defaultUseDefaultRelays = defaultUseDefaultRelays
            self.defaultRelayOnly = defaultRelayOnly
        }
    }

    public var tunnel: TunnelSettings
    public var storage: StorageSettings
    public var ui: UiSettings
    public var security: SecuritySettings

    public init(
        tunnel: TunnelSettings = TunnelSettings(),
        storage: StorageSettings = StorageSettings(),
        ui: UiSettings = UiSettings(),
        security: SecuritySettings = SecuritySettings()
    ) {
        self.tunnel = tunnel
        self.storage = storage
        self.ui = ui
        self.security = security
    }

    public static let standard = NcmeshIosSettings()

    public func resolveStateDirectory(fileManager: FileManager = .default) -> URL {
        if let container = fileManager.containerURL(
            forSecurityApplicationGroupIdentifier: storage.appGroupIdentifier
        ) {
            let dir = container.appendingPathComponent(storage.stateDirName, isDirectory: true)
            try? fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }
        let appSupport = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fileManager.temporaryDirectory
        let dir = appSupport.appendingPathComponent(storage.stateDirName, isDirectory: true)
        try? fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
