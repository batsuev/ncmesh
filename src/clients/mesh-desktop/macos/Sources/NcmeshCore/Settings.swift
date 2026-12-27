import Foundation

/// Centralized per-subsystem settings for `NcmeshCore`, `TunnelController`, and `PacketTunnelProvider`.
/// Exposed via context-scoped accessors rather than inline literals so limits, timeouts,
/// and tunnel parameters can be overridden cleanly in tests or future config files.
public struct NcmeshSettings: Sendable, Equatable {
    public struct TunnelConfig: Sendable, Equatable {
        public let defaultInterfaceName: String
        public let mtuBytes: Int
        public let overlayIpv6Prefix: String
        public let overlayIpv6PrefixLength: Int
        public let defaultLocalOverlayIpv6: String
        public let cgnatIpv4Network: String
        public let cgnatIpv4PrefixLength: Int
        public let cgnatIpv4SubnetMask: String
        public let defaultLocalCgnatIpv4: String
        public let tunnelFallbackIpv4: String
        public let splitDnsMatchDomains: [String]
        public let dnsServerIpv6: String
        public let dnsServerIpv4: String
        public let dnsIpv6HostOffset: UInt8
        public let dnsIpv4HostOffset: UInt8
        public let dnsMaxIpv6PrefixLength: Int
        public let tunnelRemoteAddress: String
        public let defaultUnderlayInterface: String
        public let peerTimeoutSeconds: Int
        public let excludedBaseIpv6Cidrs: [String]
        public let excludedBaseIpv4Cidrs: [String]
        public let excludedRfc1918Ipv4Cidrs: [String]

        public init(
            defaultInterfaceName: String = "utun",
            mtuBytes: Int = 1280,
            overlayIpv6Prefix: String = "fd00::",
            overlayIpv6PrefixLength: Int = 16,
            defaultLocalOverlayIpv6: String = "fd00::1",
            cgnatIpv4Network: String = "100.64.0.0",
            cgnatIpv4PrefixLength: Int = 10,
            cgnatIpv4SubnetMask: String = "255.192.0.0",
            defaultLocalCgnatIpv4: String = "100.64.0.1",
            tunnelFallbackIpv4: String = "192.0.2.2",
            splitDnsMatchDomains: [String] = ["mesh"],
            dnsServerIpv6: String = "fd00::53",
            dnsServerIpv4: String = "100.64.0.53",
            dnsIpv6HostOffset: UInt8 = 0x53,
            dnsIpv4HostOffset: UInt8 = 53,
            dnsMaxIpv6PrefixLength: Int = 120,
            tunnelRemoteAddress: String = "192.0.2.1",
            defaultUnderlayInterface: String = "en0",
            peerTimeoutSeconds: Int = 10,
            excludedBaseIpv6Cidrs: [String] = ["fe80::/10", "::1/128"],
            excludedBaseIpv4Cidrs: [String] = ["127.0.0.0/8", "169.254.0.0/16"],
            excludedRfc1918Ipv4Cidrs: [String] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        ) {
            self.defaultInterfaceName = defaultInterfaceName
            self.mtuBytes = mtuBytes
            self.overlayIpv6Prefix = overlayIpv6Prefix
            self.overlayIpv6PrefixLength = overlayIpv6PrefixLength
            self.defaultLocalOverlayIpv6 = defaultLocalOverlayIpv6
            self.cgnatIpv4Network = cgnatIpv4Network
            self.cgnatIpv4PrefixLength = cgnatIpv4PrefixLength
            self.cgnatIpv4SubnetMask = cgnatIpv4SubnetMask
            self.defaultLocalCgnatIpv4 = defaultLocalCgnatIpv4
            self.tunnelFallbackIpv4 = tunnelFallbackIpv4
            self.splitDnsMatchDomains = splitDnsMatchDomains
            self.dnsServerIpv6 = dnsServerIpv6
            self.dnsServerIpv4 = dnsServerIpv4
            self.dnsIpv6HostOffset = dnsIpv6HostOffset
            self.dnsIpv4HostOffset = dnsIpv4HostOffset
            self.dnsMaxIpv6PrefixLength = dnsMaxIpv6PrefixLength
            self.tunnelRemoteAddress = tunnelRemoteAddress
            self.defaultUnderlayInterface = defaultUnderlayInterface
            self.peerTimeoutSeconds = peerTimeoutSeconds
            self.excludedBaseIpv6Cidrs = excludedBaseIpv6Cidrs
            self.excludedBaseIpv4Cidrs = excludedBaseIpv4Cidrs
            self.excludedRfc1918Ipv4Cidrs = excludedRfc1918Ipv4Cidrs
        }
    }

    public struct BundleConfig: Sendable, Equatable {
        public let appBundleIdentifier: String
        public let tunnelExtensionBundleIdentifier: String
        public let appGroupIdentifier: String
        public let vpnProfileDescription: String
        public let versionString: String
        public let stateDirectoryName: String
        public let stateDirectoryOverridePath: String?
        public let seedDirectoryPosixPermissions: Int
        public let appleTeamIdLength: Int

        public init(
            appBundleIdentifier: String = "net.normacore.ncmesh.desktop",
            tunnelExtensionBundleIdentifier: String = "net.normacore.ncmesh.desktop.tunnel",
            appGroupIdentifier: String = "group.net.normacore.ncmesh.desktop",
            vpnProfileDescription: String = "ncmesh Mesh VPN",
            versionString: String = "0.3.2",
            stateDirectoryName: String = "ncmesh-vpn",
            stateDirectoryOverridePath: String? = nil,
            seedDirectoryPosixPermissions: Int = 0o700,
            appleTeamIdLength: Int = 10
        ) {
            self.appBundleIdentifier = appBundleIdentifier
            self.tunnelExtensionBundleIdentifier = tunnelExtensionBundleIdentifier
            self.appGroupIdentifier = appGroupIdentifier
            self.vpnProfileDescription = vpnProfileDescription
            self.versionString = versionString
            self.stateDirectoryName = stateDirectoryName
            self.stateDirectoryOverridePath = stateDirectoryOverridePath
            self.seedDirectoryPosixPermissions = seedDirectoryPosixPermissions
            self.appleTeamIdLength = appleTeamIdLength
        }
    }

    public struct TelemetryConfig: Sendable, Equatable {
        public let historyWindowSamples: Int
        public let heartbeatIntervalSeconds: Double
        public let enginePollIntervalSeconds: Double
        public let routeSyncIntervalSeconds: Int
        public let ipcTimeoutSeconds: Double
        public let terminateTimeoutSeconds: Double
        public let rekeyCycleSeconds: Int
        public let dnsRefreshIntervalSeconds: Int
        public let maxRetainedEvents: Int
        public let simulatedReprobeDelayNanoseconds: UInt64
        public let onboardingDismissDelayNanoseconds: UInt64
        public let previewInitialUptimeSeconds: Int
        public let previewInitialRekeySeconds: Int
        public let previewInitialDnsRefreshSeconds: Int
        public let previewInitialDownMbps: Double
        public let previewInitialUpMbps: Double
        public let previewInitialDnsQueriesAnswered: UInt64
        public let previewInitialDynamicTcpTrunks: Int
        public let previewInitialInFlightQueries: Int

        public init(
            historyWindowSamples: Int = 20,
            heartbeatIntervalSeconds: Double = 1.0,
            enginePollIntervalSeconds: Double = 1.0,
            routeSyncIntervalSeconds: Int = 5,
            ipcTimeoutSeconds: Double = 5.0,
            terminateTimeoutSeconds: Double = 2.0,
            rekeyCycleSeconds: Int = 120,
            dnsRefreshIntervalSeconds: Int = 60,
            maxRetainedEvents: Int = 25,
            simulatedReprobeDelayNanoseconds: UInt64 = 650_000_000,
            onboardingDismissDelayNanoseconds: UInt64 = 550_000_000,
            previewInitialUptimeSeconds: Int = 8078,
            previewInitialRekeySeconds: Int = 102,
            previewInitialDnsRefreshSeconds: Int = 34,
            previewInitialDownMbps: Double = 14.2,
            previewInitialUpMbps: Double = 3.8,
            previewInitialDnsQueriesAnswered: UInt64 = 12,
            previewInitialDynamicTcpTrunks: Int = 2,
            previewInitialInFlightQueries: Int = 6
        ) {
            self.historyWindowSamples = historyWindowSamples
            self.heartbeatIntervalSeconds = heartbeatIntervalSeconds
            self.enginePollIntervalSeconds = enginePollIntervalSeconds
            self.routeSyncIntervalSeconds = routeSyncIntervalSeconds
            self.ipcTimeoutSeconds = ipcTimeoutSeconds
            self.terminateTimeoutSeconds = terminateTimeoutSeconds
            self.rekeyCycleSeconds = rekeyCycleSeconds
            self.dnsRefreshIntervalSeconds = dnsRefreshIntervalSeconds
            self.maxRetainedEvents = maxRetainedEvents
            self.simulatedReprobeDelayNanoseconds = simulatedReprobeDelayNanoseconds
            self.onboardingDismissDelayNanoseconds = onboardingDismissDelayNanoseconds
            self.previewInitialUptimeSeconds = previewInitialUptimeSeconds
            self.previewInitialRekeySeconds = previewInitialRekeySeconds
            self.previewInitialDnsRefreshSeconds = previewInitialDnsRefreshSeconds
            self.previewInitialDownMbps = previewInitialDownMbps
            self.previewInitialUpMbps = previewInitialUpMbps
            self.previewInitialDnsQueriesAnswered = previewInitialDnsQueriesAnswered
            self.previewInitialDynamicTcpTrunks = previewInitialDynamicTcpTrunks
            self.previewInitialInFlightQueries = previewInitialInFlightQueries
        }
    }

    public struct CapacityConfig: Sendable, Equatable {
        public let dynamicTcpTrunksMax: Int
        public let inFlightQueriesMax: Int
        public let perPeerLearnedUdpCap: Int
        public let perPeerLearnedTcpCap: Int
        public let hubMaxPeers: Int
        public let maxNodeNameLength: Int
        public let publicNodeIdMaxLength: Int
        public let redactedIdPrefixLength: Int

        public init(
            dynamicTcpTrunksMax: Int = 16,
            inFlightQueriesMax: Int = 4096,
            perPeerLearnedUdpCap: Int = 4,
            perPeerLearnedTcpCap: Int = 2,
            hubMaxPeers: Int = 128,
            maxNodeNameLength: Int = 64,
            publicNodeIdMaxLength: Int = 96,
            redactedIdPrefixLength: Int = 8
        ) {
            self.dynamicTcpTrunksMax = dynamicTcpTrunksMax
            self.inFlightQueriesMax = inFlightQueriesMax
            self.perPeerLearnedUdpCap = perPeerLearnedUdpCap
            self.perPeerLearnedTcpCap = perPeerLearnedTcpCap
            self.hubMaxPeers = hubMaxPeers
            self.maxNodeNameLength = maxNodeNameLength
            self.publicNodeIdMaxLength = publicNodeIdMaxLength
            self.redactedIdPrefixLength = redactedIdPrefixLength
        }
    }

    /// Single-master-key Keychain and encrypted backup settings.
    ///
    /// **Single-master-key invariant:** macOS Keychain stores ONLY ONE item per installation
    /// (`keychainServiceName` + `keychainAccountName`, defaulting to `"root-crypto-seed"` for
    /// zero-migration backward compatibility with existing `ncmesh.app` installs). Child local
    /// identities are derived deterministically from that single master seed, and imported
    /// external `.ncmesh-id` backups are wrapped at rest using a key derived from the same
    /// master seed — never creating additional Keychain entries.
    public struct IdentitySecurityConfig: Sendable, Equatable {
        public let keychainServiceName: String
        public let keychainAccountName: String
        public let seedFilename: String
        public let seedByteLength: Int
        public let seedFilePosixPermissions: Int
        public let minBackupPassphraseLength: Int
        public let maxBackupPassphraseLength: Int
        public let backupFileExtension: String
        public let defaultBackupFilename: String
        public let exportAuthReason: String
        public let importAuthReason: String

        /// Canonical Keychain service for the single local master seed.
        public var masterKeychainServiceName: String { keychainServiceName }

        /// Canonical Keychain account for the single local master seed (reuses `"root-crypto-seed"`).
        public var masterKeychainAccountName: String { keychainAccountName }

        /// Enforced invariant: macOS Keychain stores at most one seed item (the master seed).
        public var maxKeychainSeedItems: Int { 1 }

        public init(
            keychainServiceName: String = "net.normacore.ncmesh.desktop.seed",
            keychainAccountName: String = "root-crypto-seed",
            seedFilename: String = ".crypto_seed",
            seedByteLength: Int = 32,
            seedFilePosixPermissions: Int = 0o600,
            minBackupPassphraseLength: Int = 8,
            maxBackupPassphraseLength: Int = 512,
            backupFileExtension: String = "ncmesh-id",
            defaultBackupFilename: String = "ncmesh-identity.ncmesh-id",
            exportAuthReason: String = "Authenticate to export your encrypted ncmesh identity backup.",
            importAuthReason: String = "Authenticate to restore an ncmesh identity backup on this Mac."
        ) {
            self.keychainServiceName = keychainServiceName
            self.keychainAccountName = keychainAccountName
            self.seedFilename = seedFilename
            self.seedByteLength = seedByteLength
            self.seedFilePosixPermissions = seedFilePosixPermissions
            self.minBackupPassphraseLength = minBackupPassphraseLength
            self.maxBackupPassphraseLength = maxBackupPassphraseLength
            self.backupFileExtension = backupFileExtension
            self.defaultBackupFilename = defaultBackupFilename
            self.exportAuthReason = exportAuthReason
            self.importAuthReason = importAuthReason
        }
    }

    /// Loopback-only Streamable HTTP MCP server settings hosted by `ncmesh.app`.
    public struct LocalMcpConfig: Sendable, Equatable {
        public let defaultPort: UInt16
        public let maxRequestBytes: Int
        public let maxConcurrentConnections: Int
        public let tokenByteLength: Int
        public let protocolVersion: String
        public let serverName: String
        public let pathPrefix: String
        public let enabledByDefault: Bool
        public let localMcpDiscoveryFilename: String
        public let dispatchTimeoutSeconds: TimeInterval

        public init(
            defaultPort: UInt16 = 47629,
            maxRequestBytes: Int = 262_144,
            maxConcurrentConnections: Int = 16,
            tokenByteLength: Int = 16,
            protocolVersion: String = "2025-03-26",
            serverName: String = "ncmesh-macos",
            pathPrefix: String = "/mcp",
            enabledByDefault: Bool = true,
            localMcpDiscoveryFilename: String = "local-mcp.json",
            dispatchTimeoutSeconds: TimeInterval = 15.0
        ) {
            self.defaultPort = defaultPort
            self.maxRequestBytes = maxRequestBytes
            self.maxConcurrentConnections = maxConcurrentConnections
            self.tokenByteLength = tokenByteLength
            self.protocolVersion = protocolVersion
            self.serverName = serverName
            self.pathPrefix = pathPrefix
            self.enabledByDefault = enabledByDefault
            self.localMcpDiscoveryFilename = localMcpDiscoveryFilename
            self.dispatchTimeoutSeconds = dispatchTimeoutSeconds
        }
    }

    /// USB hardware security key custody settings (FIDO2 CTAP2 `hmac-secret` + optional `ykchalresp`).
    public struct HardwareKeyConfig: Sendable, Equatable {
        public let envelopeFilename: String
        public let fido2RpId: String
        public let fido2UserName: String
        public let fido2UsagePage: Int
        public let fido2Usage: Int
        public let yubicoVendorId: Int
        public let ctapTimeoutSeconds: Double
        public let chalRespTimeoutSeconds: Double
        public let extensionLeaseSeconds: Double
        public let extensionLeaseCheckIntervalSeconds: Double
        public let sessionSeedDirPrefix: String
        public let ykChalRespSearchPaths: [String]
        public let ykInfoSearchPaths: [String]
        public let maxSlots: Int
        public let maxLabelLength: Int
        public let maxCborDepth: Int

        public init(
            envelopeFilename: String = ".crypto_seed.hwkey",
            fido2RpId: String = "ncmesh.hwkey",
            fido2UserName: String = "ncmesh-node",
            fido2UsagePage: Int = 0xF1D0,
            fido2Usage: Int = 0x01,
            yubicoVendorId: Int = 0x1050,
            ctapTimeoutSeconds: Double = 35.0,
            chalRespTimeoutSeconds: Double = 30.0,
            extensionLeaseSeconds: Double = 15.0,
            extensionLeaseCheckIntervalSeconds: Double = 2.0,
            sessionSeedDirPrefix: String = "ncmesh-hwkey-",
            ykChalRespSearchPaths: [String] = [
                "/opt/homebrew/bin/ykchalresp",
                "/usr/local/bin/ykchalresp",
                "/usr/bin/ykchalresp"
            ],
            ykInfoSearchPaths: [String] = [
                "/opt/homebrew/bin/ykinfo",
                "/usr/local/bin/ykinfo",
                "/usr/bin/ykinfo"
            ],
            maxSlots: Int = 8,
            maxLabelLength: Int = 64,
            maxCborDepth: Int = 12
        ) {
            self.envelopeFilename = envelopeFilename
            self.fido2RpId = fido2RpId
            self.fido2UserName = fido2UserName
            self.fido2UsagePage = fido2UsagePage
            self.fido2Usage = fido2Usage
            self.yubicoVendorId = yubicoVendorId
            self.ctapTimeoutSeconds = ctapTimeoutSeconds
            self.chalRespTimeoutSeconds = chalRespTimeoutSeconds
            self.extensionLeaseSeconds = extensionLeaseSeconds
            self.extensionLeaseCheckIntervalSeconds = extensionLeaseCheckIntervalSeconds
            self.sessionSeedDirPrefix = sessionSeedDirPrefix
            self.ykChalRespSearchPaths = ykChalRespSearchPaths
            self.ykInfoSearchPaths = ykInfoSearchPaths
            self.maxSlots = maxSlots
            self.maxLabelLength = maxLabelLength
            self.maxCborDepth = maxCborDepth
        }
    }

    public let tunnel: TunnelConfig
    public let bundle: BundleConfig
    public let telemetry: TelemetryConfig
    public let capacity: CapacityConfig
    public let identitySecurity: IdentitySecurityConfig
    public let localMcp: LocalMcpConfig
    public let hardwareKey: HardwareKeyConfig

    public static let standard = NcmeshSettings()

    public init(
        tunnel: TunnelConfig = TunnelConfig(),
        bundle: BundleConfig = BundleConfig(),
        telemetry: TelemetryConfig = TelemetryConfig(),
        capacity: CapacityConfig = CapacityConfig(),
        identitySecurity: IdentitySecurityConfig = IdentitySecurityConfig(),
        localMcp: LocalMcpConfig = LocalMcpConfig(),
        hardwareKey: HardwareKeyConfig = HardwareKeyConfig()
    ) {
        self.tunnel = tunnel
        self.bundle = bundle
        self.telemetry = telemetry
        self.capacity = capacity
        self.identitySecurity = identitySecurity
        self.localMcp = localMcp
        self.hardwareKey = hardwareKey
    }

    // MARK: - Context-Scoped Accessors

    public func tunnelMtuBytes() -> Int { tunnel.mtuBytes }
    public func defaultOverlayIpv6Cidr() -> String {
        "\(tunnel.overlayIpv6Prefix)/\(tunnel.overlayIpv6PrefixLength)"
    }
    public func defaultCgnatIpv4Cidr() -> String {
        "\(tunnel.cgnatIpv4Network)/\(tunnel.cgnatIpv4PrefixLength)"
    }
    public func hubCapacitySummary(mtuBytes: Int? = nil) -> String {
        "\(capacity.hubMaxPeers) peers max · MTU \(mtuBytes ?? tunnel.mtuBytes)"
    }
    public func telemetryHistoryLength() -> Int { telemetry.historyWindowSamples }
    public func maxEventCount() -> Int { telemetry.maxRetainedEvents }
    public func maxNodeNameLength() -> Int { capacity.maxNodeNameLength }
    public func publicNodeIdMaxLength() -> Int { capacity.publicNodeIdMaxLength }
    public func redactedIdPrefixLength() -> Int { capacity.redactedIdPrefixLength }
    public func routeSyncIntervalSeconds() -> Int { max(1, telemetry.routeSyncIntervalSeconds) }
    public func ipcTimeoutSeconds() -> Double { max(0.05, telemetry.ipcTimeoutSeconds) }
    public func terminateTimeoutSeconds() -> Double { max(0.1, telemetry.terminateTimeoutSeconds) }
    public func heartbeatNanoseconds() -> UInt64 {
        UInt64(max(0.1, telemetry.heartbeatIntervalSeconds) * 1_000_000_000)
    }
    public func enginePollNanoseconds() -> UInt64 {
        UInt64(max(0.2, telemetry.enginePollIntervalSeconds) * 1_000_000_000)
    }
    public func masterKeychainServiceName() -> String { identitySecurity.masterKeychainServiceName }
    public func masterKeychainAccountName() -> String { identitySecurity.masterKeychainAccountName }
    public func hardwareKeyEnvelopeFilename() -> String { hardwareKey.envelopeFilename }
    public func hardwareKeyExtensionLeaseSeconds() -> Double { max(3.0, hardwareKey.extensionLeaseSeconds) }
    public func hardwareKeyLeaseCheckIntervalSeconds() -> Double {
        max(0.5, hardwareKey.extensionLeaseCheckIntervalSeconds)
    }
    public func defaultStateDirectoryURL() -> URL {
        if let overridePath = bundle.stateDirectoryOverridePath, !overridePath.isEmpty {
            return URL(fileURLWithPath: overridePath, isDirectory: true)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent(bundle.stateDirectoryName, isDirectory: true)
    }

    public func localMcpDiscoveryFileURL() -> URL {
        if let overridePath = bundle.stateDirectoryOverridePath, !overridePath.isEmpty {
            return URL(fileURLWithPath: overridePath, isDirectory: true)
                .appendingPathComponent(localMcp.localMcpDiscoveryFilename, isDirectory: false)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base
            .appendingPathComponent("ncmesh", isDirectory: true)
            .appendingPathComponent(localMcp.localMcpDiscoveryFilename, isDirectory: false)
    }
}
