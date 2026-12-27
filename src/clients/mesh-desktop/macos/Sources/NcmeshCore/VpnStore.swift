import AppKit
import Foundation
import NetworkExtension
import Observation

/// Describes a version mismatch between the running `MeshTunnelExtension` and the host `NcmeshApp`.
public struct StaleExtensionNotice: Equatable, Sendable {
    public let runningLabel: String
    public let expectedLabel: String
    public let summary: String

    public init(runningLabel: String, expectedLabel: String, summary: String) {
        self.runningLabel = runningLabel
        self.expectedLabel = expectedLabel
        self.summary = summary
    }
}

/// Errors surfaced by Touch ID–gated encrypted identity backup export & import flows.
public enum IdentityBackupError: Error, LocalizedError, Equatable, Sendable {
    case unsupportedInPreview
    case extensionNotConnected
    case invalidPassphrase(String)
    case emptyBackupPayload
    case authenticationCancelled
    case authenticationFailed(String)
    case operationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedInPreview:
            return "Switch to Local Mesh or System Extension mode to export or import a real identity."
        case .extensionNotConnected:
            return "Connect the System Extension tunnel first to export or restore its container identity."
        case let .invalidPassphrase(message):
            return message
        case .emptyBackupPayload:
            return "Selected backup file is empty."
        case .authenticationCancelled:
            return "Authentication was cancelled."
        case let .authenticationFailed(message):
            return "Authentication failed: \(message)"
        case let .operationFailed(message):
            return message
        }
    }
}

/// Central `@MainActor @Observable` application coordinator driving the Menu Bar Popover
/// and Desktop Dashboard SwiftUI surfaces, backed by:
/// - `.liveLocal`: real in-process Rust `ncmesh-vpn-core` engine off `@MainActor` via `LiveEngineActor` (default)
/// - `.systemExtension`: macOS `NETunnelProviderManager` + `OSSystemExtensionManager` via `TunnelController` & `ExtensionIPCClient`
/// - `.preview`: explicit opt-in deterministic demo scenarios via `PreviewScenarioEngine`
@MainActor
@Observable
public final class VpnStore {
    // MARK: - Configuration & Dependencies

    public let settings: NcmeshSettings
    private let liveEngine: LiveEngineActor
    private let tunnelController: TunnelController

    private var heartbeatTask: Task<Void, Never>?
    private var reprobeTasks: [String: Task<Void, Never>] = [:]
    private var operationChain: Task<Void, Never>?
    private var heartbeatPollInFlightGeneration: UInt64?
    private var pollGenerationCounter: UInt64 = 0
    private var isExtensionToggleInFlight: Bool = false
    @ObservationIgnored private nonisolated(unsafe) var willTerminateObserver: (any NSObjectProtocol)?

    private var liveDiagnosticsCache: String?
    private var liveShareUriCache: String?
    private var lastLiveShareOptions: ShareUriOptions?
    private var detectedTunnelInterfaceName: String?
    private var shouldAutoDetectSystemExtension: Bool = false
    private var shouldSyncKeychainSeed: Bool = false
    private var isShutDown: Bool = false
    private let keychainSeedStore: KeychainSeedStore
    private let hardwareKeyCustody: HardwareKeyCustody
    @ObservationIgnored private let hardwareKeyMonitor: MacHidHardwareKeyMonitor
    @ObservationIgnored private var activeHwkeySessionDir: TransientHwkeySeedDir? = nil
    @ObservationIgnored private var activeHwkeyDevice: AttachedHardwareKey? = nil
    private let biometricAuthorizer: any BiometricAuthorizing
    private let hostAppVersionsProvider: @Sendable () -> (shortVersion: String?, bundleVersion: String?)
    private var detectedTunnelInfo: TunnelRuntimeInfo? = nil
    private let persistLocalMcpPreference: Bool
    private static let localMcpEnabledDefaultsKey = "net.normacore.ncmesh.localMcpEnabled"

    private static let timestampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    // MARK: - Mode & Navigation State

    public var engineMode: EngineMode = .liveLocal
    public var isLiveEngineAvailable: Bool = true
    public var lastEngineError: String?
    public var extensionConnectionStatus: NEVPNStatus = .invalid
    public var backgroundExtensionStatus: NEVPNStatus = .invalid
    public var staleExtensionNotice: StaleExtensionNotice? = nil
    public var isKeychainSeedProtected: Bool = false
    public var hwkeyStatus: HardwareKeyStatus = .empty
    public var activeHwkeySlotLabel: String? = nil
    public var isHwkeyOperationInFlight: Bool = false
    public var hwkeyProgressMessage: String? = nil
    public var lastHwkeyStatusMessage: String? = nil
    public var lastHwkeyError: String? = nil
    public var hwkeyPinPromptReason: String? = nil
    public var isIdentityBackupInFlight: Bool = false
    public var lastIdentityBackupStatus: String? = nil
    public var lastIdentityBackupError: String? = nil

    public var selectedTab: MainTab = .peers
    public var eventFilter: EventFilter = .all
    public var peerSearchQuery: String = ""
    public var scenario: DemoScenario = .healthy

    // MARK: - Tunnel & Routing State

    public var vpnEnabled: Bool = true
    public var relayOnly: Bool = false
    public var communityRelaysEnabled: Bool = false
    public var exitNodeId: String? = nil
    public var splitDnsEnabled: Bool = true
    public var ipv4CgnatEnabled: Bool = true
    public var inboundPairingAllowed: Bool = true
    public var revokedPeersCount: UInt64 = 0

    public var selectedPeerId: String? = nil {
        didSet {
            if oldValue != selectedPeerId {
                selectedHopIndex = nil
            }
        }
    }
    public var selectedHopIndex: Int? = nil

    // MARK: - Telemetry & Counters

    public var uptimeSeconds: Int = 0
    public var rekeySecondsRemaining: Int? = nil
    public var totalRekeys: UInt64 = 0
    public var dnsRefreshSecondsRemaining: Int = 0
    public var downMbps: Double = 0.0
    public var upMbps: Double = 0.0
    public var spoofDrops: UInt64 = 0
    public var dnsQueriesAnswered: UInt64 = 0
    public var duplicatePeerDetections: UInt64 = 0
    public var nonIpDropsTotal: UInt64 = 0
    public var configuredUdpRelays: Int = 0
    public var configuredTcpRelays: Int = 0
    public var healthyRelaysCount: Int = 0
    public var relaysTotal: Int = 0
    public var underlayExcludedIps: [String] = []
    public var localListenAddress: String = ""

    // MARK: - Built-in Local Agent MCP Server

    public var localMcpEnabled: Bool = false
    public var localMcpEndpointURL: String? = nil
    public var localMcpMaskedEndpoint: String? = nil
    public var localMcpError: String? = nil
    @ObservationIgnored private var localMcpServer: LocalMcpServer? = nil

    // MARK: - Domain Collections & Identity

    public var localIdentity: LocalIdentity
    public var identities: [LocalIdentitySummary] = []
    public var focusedIdentityId: String = "default"
    public var isNewIdentitySheetPresented: Bool = false
    public var posture: TunnelPosture
    public var capacity: RelayCapacityMetrics
    public var onboarding: ExtensionOnboardingState

    public var peers: [PeerItem]
    public var dnsBindings: [DnsBindingItem]
    public var relays: [RelayItem]
    public var events: [MeshLogEvent]

    // MARK: - Form Inputs (Pair & Share / Relays)

    public var shareOptions: ShareUriOptions = ShareUriOptions() {
        didSet {
            if (engineMode == .liveLocal || engineMode == .systemExtension), oldValue != shareOptions {
                enqueueOperation { [weak self] in
                    await self?.refreshShareUriAsync()
                }
            }
        }
    }

    public var importUriText: String = ""
    public var lastImportedUriRedacted: String = ""
    public var newRelayAddress: String = ""
    public var newRelayProtocol: RelayProtocol = .udp

    // MARK: - Initialization & Shutdown

    public init(
        settings: NcmeshSettings = .standard,
        initialMode: EngineMode = .liveLocal,
        autoStartHeartbeat: Bool = true,
        backendFactory: (@Sendable (NcmeshSettings) throws -> any VpnEngineBackend)? = nil,
        tunnelController: TunnelController? = nil,
        autoDetectSystemExtension: Bool? = nil,
        hostAppVersionsProvider: (@Sendable () -> (shortVersion: String?, bundleVersion: String?))? = nil,
        keychainSeedStore: KeychainSeedStore? = nil,
        biometricAuthorizer: (any BiometricAuthorizing)? = nil,
        autoStartLocalMcp: Bool? = nil,
        hardwareKeyCustody: HardwareKeyCustody? = nil,
        hardwareKeyMonitor: MacHidHardwareKeyMonitor? = nil
    ) {
        self.settings = settings
        self.keychainSeedStore = keychainSeedStore ?? KeychainSeedStore(settings: settings)
        self.hardwareKeyCustody = hardwareKeyCustody ?? HardwareKeyCustody(settings: settings)
        self.hardwareKeyMonitor = hardwareKeyMonitor ?? MacHidHardwareKeyMonitor(settings: settings)
        self.biometricAuthorizer = biometricAuthorizer ?? LocalAuthenticationAuthorizer()
        self.shouldSyncKeychainSeed = (keychainSeedStore != nil)
            || (backendFactory == nil && settings.bundle.stateDirectoryOverridePath == nil)
        self.hostAppVersionsProvider = hostAppVersionsProvider ?? {
            (
                shortVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
                bundleVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
            )
        }
        self.liveEngine = LiveEngineActor(
            settings: settings,
            backendFactory: backendFactory
        )
        self.tunnelController = tunnelController ?? TunnelController(settings: settings)
        self.shouldAutoDetectSystemExtension = autoDetectSystemExtension
            ?? (initialMode == .liveLocal && backendFactory == nil && settings.bundle.stateDirectoryOverridePath == nil)
        self.persistLocalMcpPreference = (
            autoStartLocalMcp == nil
            && backendFactory == nil
            && settings.bundle.stateDirectoryOverridePath == nil
        )
        self.engineMode = initialMode
        self.dnsRefreshSecondsRemaining = settings.telemetry.dnsRefreshIntervalSeconds

        let defaultOverlayV6Cidr = settings.defaultOverlayIpv6Cidr()
        let defaultCgnatV4Cidr = settings.defaultCgnatIpv4Cidr()
        self.localIdentity = Self.emptyLocalIdentity()
        self.posture = TunnelPosture(
            interfaceName: settings.tunnel.defaultInterfaceName,
            interfaceModeLabel: "In-Process (ncmesh-vpn-core)",
            overlaySubnet: "\(defaultOverlayV6Cidr) (ULA /128)",
            cgnatSubnet: defaultCgnatV4Cidr,
            overlayIpv6PrefixCidr: defaultOverlayV6Cidr,
            overlayIpv6ShiftReason: nil,
            cgnatIpv4ShiftReason: nil,
            dnsServersSummary: "\(settings.tunnel.dnsServerIpv6) · \(settings.tunnel.dnsServerIpv4)",
            mtuBytes: settings.tunnelMtuBytes(),
            identitySeedPosture: "0600 State Dir",
            loopGuardPosture: "In-Process UDP Socket",
            peerTimeoutPosture: "\(settings.tunnel.peerTimeoutSeconds) s (ncmesh \(settings.bundle.versionString))",
            hubCapacitySummary: settings.hubCapacitySummary(mtuBytes: settings.tunnelMtuBytes())
        )
        self.capacity = RelayCapacityMetrics(
            dynamicTcpTrunksUsed: 0,
            dynamicTcpTrunksMax: settings.capacity.dynamicTcpTrunksMax,
            inFlightQueriesUsed: 0,
            inFlightQueriesMax: settings.capacity.inFlightQueriesMax,
            perPeerUdpCap: settings.capacity.perPeerLearnedUdpCap,
            perPeerTcpCap: settings.capacity.perPeerLearnedTcpCap
        )
        self.onboarding = ExtensionOnboardingState(
            statusMessage: "macOS requires one-time approval to create \(settings.tunnel.defaultInterfaceName) without sudo."
        )
        self.peers = []
        self.dnsBindings = []
        self.relays = []
        self.events = []

        self.tunnelController.onWake = { [weak self] in
            self?.handleSystemWake()
        }
        self.tunnelController.onStatusChange = { [weak self] status in
            self?.handleExtensionStatusChange(status)
        }

        self.willTerminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.handleApplicationWillTerminate()
            }
        }

        activateMode(initialMode, isInitialLaunch: true)

        if autoStartHeartbeat {
            startHeartbeat()
        }

        let shouldStartMcp: Bool
        if let explicit = autoStartLocalMcp {
            shouldStartMcp = explicit
        } else if persistLocalMcpPreference {
            if UserDefaults.standard.object(forKey: Self.localMcpEnabledDefaultsKey) != nil {
                shouldStartMcp = UserDefaults.standard.bool(forKey: Self.localMcpEnabledDefaultsKey)
            } else {
                shouldStartMcp = settings.localMcp.enabledByDefault
            }
        } else {
            shouldStartMcp = false
        }
        if shouldStartMcp {
            setLocalMcpEnabled(true)
        }
    }

    deinit {
        if let willTerminateObserver {
            NotificationCenter.default.removeObserver(willTerminateObserver)
        }
    }

    /// Gracefully stops timers and shuts down the live Rust engine off `@MainActor`.
    public func shutdown() {
        guard !isShutDown else { return }
        isShutDown = true
        stopHeartbeat()
        stopLocalMcpServerInternal()
        teardownHardwareKeyMonitoringAndSeed()
        vpnEnabled = false
        let engine = liveEngine
        enqueueOperation {
            await engine.shutdown()
        }
    }

    /// Async shutdown hook awaiting full engine lease flush and session teardown.
    public func shutdownAsync() async {
        shutdown()
        await waitForPendingOperations()
    }

    /// Awaits all currently queued async live/extension operations (for deterministic tests).
    public func waitForPendingOperations() async {
        await operationChain?.value
    }

    private func handleApplicationWillTerminate() {
        guard !isShutDown else { return }
        isShutDown = true
        stopHeartbeat()
        stopLocalMcpServerInternal()
        teardownHardwareKeyMonitoringAndSeed()
        operationChain?.cancel()
        operationChain = nil
        let engine = liveEngine
        let timeout = settings.terminateTimeoutSeconds()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            engine.shutdownImmediately()
            group.leave()
        }
        _ = group.wait(timeout: .now() + timeout)
    }

    // MARK: - Computed Properties for SwiftUI

    public var runningIdentitiesCount: Int {
        identities.filter(\.running).count
    }

    public var focusedIdentitySummary: LocalIdentitySummary? {
        identities.first(where: { $0.id == focusedIdentityId }) ?? identities.first
    }

    /// Computes effective system default-route (`0.0.0.0/0` & `::/0`) exit ownership across all running identities,
    /// mirroring `MultiIdentityHub::inject_outbound_packet` precedence rules.
    public var systemExitRouteState: SystemExitRouteState {
        // Synthesize up-to-date exit state by combining hub summaries with the focused identity's live `exitNodeId`.
        var activeExits: [(identityId: String, peerId: String, peerName: String)] = []
        if identities.isEmpty {
            if vpnEnabled, let exit = exitNodeId, !exit.isEmpty {
                let label = resolvePeer(exit)?.name ?? String(exit.prefix(8))
                activeExits.append((focusedIdentityId, exit, label))
            }
        } else {
            for item in identities where item.running {
                if item.id == focusedIdentityId {
                    if let exit = exitNodeId, !exit.isEmpty {
                        let label = resolvePeer(exit)?.name ?? item.exitDisplayName ?? String(exit.prefix(8))
                        activeExits.append((item.id, exit, label))
                    }
                } else if let exit = item.exitNodeId, !exit.isEmpty {
                    let label = item.exitDisplayName ?? String(exit.prefix(8))
                    activeExits.append((item.id, exit, label))
                }
            }
        }

        switch activeExits.count {
        case 0:
            return .none
        case 1:
            let only = activeExits[0]
            return .active(identityId: only.identityId, peerId: only.peerId, peerName: only.peerName)
        default:
            if let def = activeExits.first(where: { $0.identityId == "default" }) {
                let others = activeExits.filter { $0.identityId != "default" }.map(\.identityId)
                return .defaultPrecedence(
                    defaultPeerId: def.peerId,
                    defaultPeerName: def.peerName,
                    otherIdentityIds: others
                )
            }
            return .ambiguous(identityIds: activeExits.map(\.identityId))
        }
    }

    /// Opens the New Identity sheet from any surface (Menu Bar, Toolbar, Sidebar, or Identities view).
    public func presentNewIdentitySheet() {
        isNewIdentitySheetPresented = true
    }

    private var extensionIdentityIdParam: String? {
        focusedIdentityId == "default" ? nil : focusedIdentityId
    }

    /// Non-optional binding helper for SwiftUI `Picker` (`""` means Off).
    public var exitNodeSelection: String {
        get { exitNodeId ?? "" }
        set { setExitNode(newValue.isEmpty ? nil : newValue) }
    }

    public var connectionStatus: ConnectionStatus {
        guard vpnEnabled else { return .offline }
        if engineMode == .systemExtension && (extensionConnectionStatus == .connecting || extensionConnectionStatus == .reasserting) {
            return .reconnecting
        }
        if engineMode == .preview && scenario == .wake {
            return .reconnecting
        }
        if peers.contains(where: { $0.status == .reconnecting }) && onlinePeers.isEmpty {
            return .reconnecting
        }
        return .connected
    }

    public var connectionStatusTone: SemanticTone {
        guard vpnEnabled else { return .neutral }
        if engineMode == .preview && (scenario == .wake || scenario == .corp) {
            return .warn
        }
        if connectionStatus == .reconnecting {
            return .warn
        }
        return .ok
    }

    public var menuBarTitle: String {
        connectionStatus.displayTitle
    }

    public var menuBarModeLabel: String {
        switch systemExitRouteState {
        case .active(let identityId, _, let peerName):
            let shortPeer = peerName.replacingOccurrences(of: ".mesh", with: "")
            return identityId == "default" ? "Exit: \(shortPeer)" : "Exit (\(identityId)): \(shortPeer)"
        case .defaultPrecedence(_, let peerName, _):
            let shortPeer = peerName.replacingOccurrences(of: ".mesh", with: "")
            return "Exit (default): \(shortPeer)"
        case .ambiguous:
            return "Exit Conflict"
        case .none:
            return relayOnly ? "Relay-Only" : "Mesh"
        }
    }

    public var localListenPort: String? {
        let trimmed = localListenAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let portSubstring: Substring
        if trimmed.hasPrefix("[") {
            guard let closeBracket = trimmed.firstIndex(of: "]") else { return nil }
            let afterBracket = trimmed[trimmed.index(after: closeBracket)...]
            guard afterBracket.hasPrefix(":") else { return nil }
            portSubstring = afterBracket.dropFirst()
        } else {
            guard let colon = trimmed.lastIndex(of: ":"),
                  trimmed.firstIndex(of: ":") == colon else {
                return nil
            }
            portSubstring = trimmed[trimmed.index(after: colon)...]
        }
        let port = String(portSubstring)
        guard !port.isEmpty, port.allSatisfy(\.isNumber), let num = UInt16(port), num > 0 else {
            return nil
        }
        return port
    }

    public var localListenSummary: String? {
        if let port = localListenPort {
            return "UDP :\(port)"
        }
        let trimmed = localListenAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : "UDP \(trimmed)"
    }

    public var menuBarSubtitle: String {
        switch engineMode {
        case .liveLocal:
            if vpnEnabled {
                if let port = localListenPort {
                    return "Local Mesh · UDP :\(port) · \(formattedUptime)"
                }
                return "Local Mesh · \(formattedUptime)"
            }
            return lastEngineError == nil ? "Local Mesh stopped" : "Local Mesh error"
        case .preview, .systemExtension:
            if vpnEnabled {
                return "\(posture.interfaceName) · MTU \(posture.mtuBytes) · \(formattedUptime)"
            }
            return "Tunnel stopped · \(posture.interfaceName) idle"
        }
    }

    public var underlayLabel: String {
        guard vpnEnabled else { return "Offline" }
        switch engineMode {
        case .liveLocal:
            if let port = localListenPort {
                return "UDP :\(port)"
            }
            return "UDP"
        case .systemExtension:
            return "System Ext · \(posture.interfaceName)"
        case .preview:
            if scenario == .corp {
                return "\(settings.tunnel.defaultUnderlayInterface) · TCP/443"
            }
            return "\(settings.tunnel.defaultUnderlayInterface) · UDP"
        }
    }

    public var windowStatusLabel: String {
        guard vpnEnabled else { return "Offline" }
        if connectionStatus == .reconnecting {
            return "Reconnecting…"
        }
        if let exit = exitNodeId, !exit.isEmpty {
            let exitName = resolvePeer(exit)?.name ?? "\(exit).mesh"
            return "Online · Exit \(exitName)"
        }
        if relayOnly {
            return "Connected · Relay-Only"
        }
        if engineMode == .liveLocal {
            return "Online · Local Mesh"
        }
        return "Online · Direct & Relayed"
    }

    public var extensionStatusLabel: String {
        switch engineMode {
        case .liveLocal:
            return vpnEnabled ? "Local Mesh (no utun)" : "Local Mesh Stopped"
        case .systemExtension:
            return vpnEnabled ? "\(posture.interfaceName) Active" : "\(posture.interfaceName) Offline"
        case .preview:
            return vpnEnabled ? "\(posture.interfaceName) Demo" : "\(posture.interfaceName) Offline"
        }
    }

    public var exitNodeHint: String {
        switch systemExitRouteState {
        case .active(let identityId, _, let peerName):
            if identityId == focusedIdentityId {
                return "System 0/0 via '\(identityId)' → \(peerName)"
            }
            return "Active on '\(identityId)' → \(peerName)"
        case .defaultPrecedence(_, let defaultPeerName, let others):
            return "'default' → \(defaultPeerName) wins 0/0 (\(others.joined(separator: ", ")) also set)"
        case .ambiguous(let ids):
            return "Conflict: \(ids.joined(separator: " & ")) both set exit"
        case .none:
            if eligibleExitPeers.isEmpty {
                return "For '\(focusedIdentityId)' · allow a peer as Exit first"
            }
            return "For '\(focusedIdentityId)' · overlay only (\(posture.overlayIpv6PrefixCidr))"
        }
    }

    public var onlinePeers: [PeerItem] {
        guard vpnEnabled else { return [] }
        return peers.filter { $0.isOnline }
    }

    public var directPeerCount: Int {
        onlinePeers.filter { $0.isDirect }.count
    }

    public var relayedPeerCount: Int {
        max(0, onlinePeers.count - directPeerCount)
    }

    public var eligibleExitPeers: [PeerItem] {
        peers.filter { $0.canExit }
    }

    public var filteredPeers: [PeerItem] {
        let query = peerSearchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return peers }
        return peers.filter { peer in
            peer.name.lowercased().contains(query)
                || peer.slug.lowercased().contains(query)
                || peer.ipv6.lowercased().contains(query)
                || peer.shortId.lowercased().contains(query)
                || peer.transport.lowercased().contains(query)
        }
    }

    public var selectedPeer: PeerItem? {
        if let id = selectedPeerId, let match = peers.first(where: { $0.id == id }) {
            return match
        }
        return peers.first
    }

    public var filteredEvents: [MeshLogEvent] {
        switch eventFilter {
        case .all:
            return events
        case .route:
            return events.filter { $0.kind == .route }
        case .security:
            return events.filter { $0.kind == .security }
        }
    }

    public var formattedUptime: String {
        let hrs = uptimeSeconds / 3600
        let mins = (uptimeSeconds % 3600) / 60
        let secs = uptimeSeconds % 60
        return String(format: "%02d:%02d:%02d", hrs, mins, secs)
    }

    public var formattedRekeyCountdown: String {
        guard vpnEnabled, let remaining = rekeySecondsRemaining else { return "—" }
        let mins = remaining / 60
        let secs = remaining % 60
        return String(format: "%02d:%02d", mins, secs)
    }

    public var formattedThroughputShort: String {
        guard vpnEnabled else { return "0.0 / 0.0M" }
        return String(format: "%.1f / %.1fM", downMbps, upMbps)
    }

    public var peerOnlineSummary: String {
        "\(onlinePeers.count)/\(peers.count) online"
    }

    public var healthyRelaysFraction: Double {
        let total = max(relaysTotal, relays.count)
        guard total > 0, healthyRelaysCount > 0 else { return 0 }
        return min(1.0, Double(healthyRelaysCount) / Double(total))
    }

    public var dynamicTcpTrunksUsed: Int {
        if engineMode == .liveLocal || engineMode == .systemExtension {
            return capacity.dynamicTcpTrunksUsed
        }
        return relays.filter { $0.proto == .tcp && $0.isPeerScoped }.count
    }

    public var generatedShareUri: String {
        switch engineMode {
        case .liveLocal, .systemExtension:
            return liveShareUriCache ?? ""
        case .preview:
            return PreviewScenarioEngine.buildShareUri(
                identity: localIdentity,
                relays: relays,
                options: shareOptions,
                relayOnly: relayOnly
            )
        }
    }

    public var parsedImportUri: ParsedPairingUri {
        UriParser.parse(importUriText, useFfiPreview: engineMode != .preview, settings: settings)
    }

    public var diagnosticsBundle: String {
        switch engineMode {
        case .liveLocal:
            if let cached = liveDiagnosticsCache, !cached.isEmpty {
                return cached
            }
            let statusLine = lastEngineError.map { "error: \($0)" } ?? "status: \(vpnEnabled ? "running" : "stopped")"
            return [
                "ncmesh-macos \(settings.bundle.versionString) · Local Mesh (in-process ncmesh-vpn-core)",
                "seed: [PRIVATE 0600 — omitted]",
                "local: \(localIdentity.shortId) · overlay: \(localIdentity.ipv6) · udp: \(localListenAddress.isEmpty ? "unbound" : localListenAddress)",
                statusLine
            ].joined(separator: "\n")

        case .systemExtension:
            if let cached = liveDiagnosticsCache, !cached.isEmpty {
                return cached
            }
            let statusLine = lastEngineError.map { "error: \($0)" } ?? "status: \(vpnEnabled ? "active" : "stopped")"
            return [
                "ncmesh-macos \(settings.bundle.versionString) · MeshTunnelExtension (\(posture.interfaceName), MTU \(posture.mtuBytes))",
                "seed: [PRIVATE 0700 Ext Container — omitted]",
                "local: \(localIdentity.shortId) · overlay: \(localIdentity.ipv6) · loop-guard: \(posture.loopGuardPosture)",
                statusLine
            ].joined(separator: "\n")

        case .preview:
            return PreviewScenarioEngine.buildDiagnostics(
                settings: settings,
                posture: posture,
                vpnEnabled: vpnEnabled,
                localIdentity: localIdentity,
                peers: peers,
                spoofDrops: spoofDrops,
                lastImportedUriRedacted: lastImportedUriRedacted
            )
        }
    }

    public func tone(for peer: PeerItem) -> SemanticTone {
        guard vpnEnabled, peer.status != .offline else { return .neutral }
        if peer.status == .reconnecting || peer.isTcpFallback {
            return .warn
        }
        if peer.isDirect {
            return .ok
        }
        return .primary
    }

    public func dotTone(for peer: PeerItem) -> SemanticTone {
        guard vpnEnabled, peer.status != .offline else { return .neutral }
        if peer.status == .reconnecting || peer.isTcpFallback {
            return .warn
        }
        return .ok
    }

    // MARK: - Heartbeat Lifecycle

    public func startHeartbeat() {
        heartbeatTask?.cancel()
        let intervalNs = settings.heartbeatNanoseconds()
        heartbeatTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: intervalNs)
                guard !Task.isCancelled else { break }
                self?.heartbeatTick()
            }
        }
    }

    public func stopHeartbeat() {
        heartbeatTask?.cancel()
        heartbeatTask = nil
        cancelAllReprobeTasks()
    }

    private func cancelAllReprobeTasks() {
        for (_, task) in reprobeTasks {
            task.cancel()
        }
        reprobeTasks.removeAll()
    }

    /// Exposed for deterministic unit testing without wall-clock sleeps.
    public func heartbeatTick() {
        switch engineMode {
        case .preview:
            guard vpnEnabled else { return }
            let rates = PreviewScenarioEngine.tickTelemetry(
                peers: &peers,
                uptimeSeconds: &uptimeSeconds,
                rekeySecondsRemaining: &rekeySecondsRemaining,
                dnsRefreshSecondsRemaining: &dnsRefreshSecondsRemaining,
                settings: settings
            )
            downMbps = rates.downMbps
            upMbps = rates.upMbps
            syncDerivedPreviewCounts()
        case .liveLocal:
            pollLiveBackendSnapshot()
        case .systemExtension:
            pollSystemExtensionStatus()
        }
    }

    // MARK: - Engine Mode Switching

    public func setEngineMode(_ mode: EngineMode) {
        guard mode != engineMode || mode == .liveLocal else { return }
        if engineMode == .liveLocal && mode != .liveLocal {
            let engine = liveEngine
            enqueueOperation {
                try? await engine.stop()
            }
        }
        activateMode(mode, isInitialLaunch: false)
    }

    private func activateMode(_ mode: EngineMode, isInitialLaunch: Bool) {
        lastEngineError = nil

        switch mode {
        case .preview:
            engineMode = .preview
            cancelAllReprobeTasks()
            pollGenerationCounter &+= 1
            heartbeatPollInFlightGeneration = nil
            isExtensionToggleInFlight = false
            liveDiagnosticsCache = nil
            liveShareUriCache = nil
            lastLiveShareOptions = nil
            localListenAddress = ""
            uptimeSeconds = settings.telemetry.previewInitialUptimeSeconds
            rekeySecondsRemaining = settings.telemetry.previewInitialRekeySeconds
            dnsRefreshSecondsRemaining = settings.telemetry.previewInitialDnsRefreshSeconds
            downMbps = settings.telemetry.previewInitialDownMbps
            upMbps = settings.telemetry.previewInitialUpMbps
            spoofDrops = 0
            dnsQueriesAnswered = settings.telemetry.previewInitialDnsQueriesAnswered
            nonIpDropsTotal = 0
            underlayExcludedIps = []
            let defaultOverlayV6Cidr = settings.defaultOverlayIpv6Cidr()
            let defaultCgnatV4Cidr = settings.defaultCgnatIpv4Cidr()
            detectedTunnelInterfaceName = nil
            posture.interfaceName = settings.tunnel.defaultInterfaceName
            posture.interfaceModeLabel = "\(settings.tunnel.defaultInterfaceName) (Demo)"
            posture.overlayIpv6PrefixCidr = defaultOverlayV6Cidr
            posture.overlaySubnet = "\(defaultOverlayV6Cidr) (ULA /128)"
            posture.cgnatSubnet = defaultCgnatV4Cidr
            posture.overlayIpv6ShiftReason = nil
            posture.cgnatIpv4ShiftReason = nil
            posture.addressSpaceProbeSource = "Demo scenario (canonical)"
            posture.addressSpaceConflicts = []
            posture.dnsServersSummary = ipv4CgnatEnabled
                ? "\(settings.tunnel.dnsServerIpv6) · \(settings.tunnel.dnsServerIpv4)"
                : settings.tunnel.dnsServerIpv6
            posture.identitySeedPosture = "0700 Ext Container"
            posture.loopGuardPosture = "Dynamic Excluded Routes"
            posture.hubCapacitySummary = settings.hubCapacitySummary(mtuBytes: settings.tunnelMtuBytes())
            capacity = RelayCapacityMetrics(
                dynamicTcpTrunksUsed: settings.telemetry.previewInitialDynamicTcpTrunks,
                dynamicTcpTrunksMax: settings.capacity.dynamicTcpTrunksMax,
                inFlightQueriesUsed: settings.telemetry.previewInitialInFlightQueries,
                inFlightQueriesMax: settings.capacity.inFlightQueriesMax,
                perPeerUdpCap: settings.capacity.perPeerLearnedUdpCap,
                perPeerTcpCap: settings.capacity.perPeerLearnedTcpCap
            )
            localIdentity = PreviewScenarioEngine.defaultIdentity()
            focusedIdentityId = "default"
            peers = PreviewScenarioEngine.defaultPeers()
            dnsBindings = []
            relays = PreviewScenarioEngine.defaultRelays()
            events = PreviewScenarioEngine.defaultEvents()
            identities = [
                LocalIdentitySummary(
                    id: "default",
                    kind: "default",
                    generation: 0,
                    ephemeral: false,
                    running: true,
                    nodeId: localIdentity.nodeIdHex,
                    shortId: localIdentity.shortId,
                    overlayIpv6: localIdentity.ipv6,
                    cgnatIpv4: localIdentity.ipv4,
                    peersOnline: UInt64(peers.filter(\.isOnline).count),
                    peersTotal: UInt64(peers.count),
                    rxMbps: downMbps,
                    txMbps: upMbps,
                    dnsBindingsCount: UInt64(dnsBindings.count)
                ),
                LocalIdentitySummary(
                    id: "work",
                    kind: "derived",
                    generation: 1,
                    ephemeral: false,
                    running: true,
                    nodeId: String(repeating: "7a", count: 48),
                    shortId: "7a7a7a7a",
                    overlayIpv6: "fd00:7a7a::1",
                    cgnatIpv4: "100.64.7.1",
                    peersOnline: 1,
                    peersTotal: 1,
                    rxMbps: 1.4,
                    txMbps: 0.6,
                    dnsBindingsCount: 0
                )
            ]
            selectedPeerId = peers.first(where: { $0.id == "prod-eu-1" })?.id ?? peers.first?.id
            if importUriText.isEmpty {
                importUriText = "ncmesh://priv_e4c9a10b3f72...@mesh.normacore.dev:443?tcp=mesh.normacore.dev:443#build-box"
            }
            if lastImportedUriRedacted.isEmpty {
                lastImportedUriRedacted = "ncmesh://priv_e4c9a10b...@mesh.normacore.dev:443?[REDACTED]"
            }
            applyScenario(scenario, silent: true)
            syncDerivedPreviewCounts()
            if !isInitialLaunch {
                logEvent(
                    kind: .route,
                    title: "Switched to Demo Scenarios (Mock)",
                    detail: "Simulated peers and telemetry active for offline demonstration.",
                    tone: .primary
                )
            }

        case .liveLocal:
            engineMode = .liveLocal
            resetRuntimeState()
            posture.interfaceModeLabel = "In-Process (ncmesh-vpn-core)"
            posture.identitySeedPosture = "0600 State Dir"
            posture.loopGuardPosture = "In-Process UDP Socket"
            vpnEnabled = true

            let runAutoDetect = isInitialLaunch && shouldAutoDetectSystemExtension
            enqueueOperation { [weak self] in
                guard let self, self.engineMode == .liveLocal else { return }
                if runAutoDetect {
                    let detected = await self.tunnelController.detectInstalledManagerStatus()
                    guard self.engineMode == .liveLocal else { return }
                    self.backgroundExtensionStatus = detected.status
                    self.extensionConnectionStatus = detected.status
                    if detected.installed && (detected.status == .connected || detected.status == .connecting) {
                        await self.attachToRunningSystemExtension(initialStatus: detected.status)
                        return
                    }
                }
                do {
                    self.refreshHardwareKeyStatusSync()
                    if self.hwkeyStatus.hasEnvelope {
                        self.isKeychainSeedProtected = false
                        self.vpnEnabled = false
                        self.posture.identitySeedPosture = "Hardware Key (Locked)"
                        self.logEvent(
                            kind: .security,
                            title: "Hardware security key required",
                            detail: "Identity is sealed in .crypto_seed.hwkey — attach an enrolled key and click Connect.",
                            tone: .warn
                        )
                        return
                    }
                    self.syncLocalKeychainSeed(saveAfterStart: false)
                    try await self.liveEngine.start()
                    self.syncLocalKeychainSeed(saveAfterStart: true)
                    self.isLiveEngineAvailable = true
                    await self.pollLiveBackendSnapshotAsync(forceShareUri: true)
                } catch {
                    self.isLiveEngineAvailable = false
                    self.vpnEnabled = false
                    self.lastEngineError = error.localizedDescription
                    self.localIdentity = Self.emptyLocalIdentity()
                    self.peers = []
                    self.relays = []
                    self.logEvent(
                        kind: .security,
                        title: "Local Mesh engine failed to start",
                        detail: error.localizedDescription,
                        tone: .error
                    )
                }
            }

        case .systemExtension:
            engineMode = .systemExtension
            resetRuntimeState()
            extensionConnectionStatus = tunnelController.currentConnectionStatus
            backgroundExtensionStatus = extensionConnectionStatus
            vpnEnabled = (
                extensionConnectionStatus == .connected
                || extensionConnectionStatus == .connecting
                || extensionConnectionStatus == .reasserting
            )
            posture.interfaceName = settings.tunnel.defaultInterfaceName
            posture.interfaceModeLabel = "\(settings.tunnel.defaultInterfaceName) (System Ext)"
            posture.identitySeedPosture = "0700 Ext Container"
            posture.loopGuardPosture = "Dynamic Excluded Routes"
            posture.hubCapacitySummary = settings.hubCapacitySummary(mtuBytes: settings.tunnelMtuBytes())

            enqueueOperation { [weak self] in
                guard let self, self.engineMode == .systemExtension else { return }
                let result = await self.tunnelController.checkOrPrepareManager()
                switch result {
                case .ready:
                    self.onboarding.installStep = .completed
                    self.onboarding.approvalStep = .completed
                    self.onboarding.vpnProfileStep = .completed
                    if self.extensionConnectionStatus == .connected {
                        self.onboarding.connectStep = .completed
                    }
                    self.logEvent(
                        kind: .security,
                        title: "System Extension ready",
                        detail: "NETunnelProviderManager profile loaded for \(self.settings.bundle.tunnelExtensionBundleIdentifier).",
                        tone: .ok
                    )
                    await self.pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
                case .needsApproval(let reason):
                    self.lastEngineError = reason
                    self.onboarding.statusMessage = reason
                    self.onboarding.isSheetPresented = true
                    self.logEvent(
                        kind: .security,
                        title: "System Extension approval needed",
                        detail: reason,
                        tone: .warn
                    )
                }
            }
        }
    }

    private func attachToRunningSystemExtension(initialStatus: NEVPNStatus) async {
        engineMode = .systemExtension
        resetRuntimeState()
        extensionConnectionStatus = initialStatus
        backgroundExtensionStatus = initialStatus
        vpnEnabled = (initialStatus == .connected || initialStatus == .connecting || initialStatus == .reasserting)
        posture.interfaceName = settings.tunnel.defaultInterfaceName
        posture.interfaceModeLabel = "\(settings.tunnel.defaultInterfaceName) (System Ext)"
        posture.identitySeedPosture = "0700 Ext Container"
        posture.loopGuardPosture = "Dynamic Excluded Routes"
        posture.hubCapacitySummary = settings.hubCapacitySummary(mtuBytes: settings.tunnelMtuBytes())
        onboarding.installStep = .completed
        onboarding.approvalStep = .completed
        onboarding.vpnProfileStep = .completed
        onboarding.connectStep = (initialStatus == .connected) ? .completed : .active
        logEvent(
            kind: .route,
            title: "Attached to active System Extension",
            detail: "Detected running \(settings.bundle.vpnProfileDescription) tunnel on launch — switched to System Extension mode.",
            tone: .ok
        )
        await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
    }

    private func resetRuntimeState() {
        cancelAllReprobeTasks()
        pollGenerationCounter &+= 1
        heartbeatPollInFlightGeneration = nil
        isExtensionToggleInFlight = false
        detectedTunnelInterfaceName = nil
        detectedTunnelInfo = nil
        staleExtensionNotice = nil
        localListenAddress = ""
        liveDiagnosticsCache = nil
        liveShareUriCache = nil
        lastLiveShareOptions = nil
        localIdentity = Self.emptyLocalIdentity()
        identities = []
        focusedIdentityId = "default"
        peers = []
        dnsBindings = []
        relays = []
        events = []
        selectedPeerId = nil
        selectedHopIndex = nil
        exitNodeId = nil
        inboundPairingAllowed = true
        revokedPeersCount = 0
        peerSearchQuery = ""
        newRelayAddress = ""
        eventFilter = .all
        importUriText = ""
        lastImportedUriRedacted = ""
        uptimeSeconds = 0
        rekeySecondsRemaining = nil
        totalRekeys = 0
        downMbps = 0.0
        upMbps = 0.0
        spoofDrops = 0
        dnsQueriesAnswered = 0
        nonIpDropsTotal = 0
        configuredUdpRelays = 0
        configuredTcpRelays = 0
        healthyRelaysCount = 0
        relaysTotal = 0
        underlayExcludedIps = []
        let defaultOverlayV6Cidr = settings.defaultOverlayIpv6Cidr()
        let defaultCgnatV4Cidr = settings.defaultCgnatIpv4Cidr()
        posture.interfaceName = settings.tunnel.defaultInterfaceName
        posture.overlayIpv6PrefixCidr = defaultOverlayV6Cidr
        posture.overlaySubnet = "\(defaultOverlayV6Cidr) (ULA /128)"
        posture.cgnatSubnet = defaultCgnatV4Cidr
        posture.overlayIpv6ShiftReason = nil
        posture.cgnatIpv4ShiftReason = nil
        posture.addressSpaceProbeSource = ""
        posture.addressSpaceConflicts = []
        posture.dnsServersSummary = "\(settings.tunnel.dnsServerIpv6) · \(settings.tunnel.dnsServerIpv4)"
        posture.hubCapacitySummary = settings.hubCapacitySummary(mtuBytes: settings.tunnelMtuBytes())
    }

    // MARK: - User Actions

    public func toggleVpn() {
        setVpnEnabled(!vpnEnabled)
    }

    public func setVpnEnabled(_ enabled: Bool) {
        let previous = vpnEnabled
        vpnEnabled = enabled
        switch engineMode {
        case .preview:
            logEvent(
                kind: .security,
                title: enabled ? "Tunnel online" : "Tunnel offline",
                detail: enabled
                    ? "MeshTunnelExtension bound \(posture.interfaceName) (MTU \(posture.mtuBytes), \(posture.overlayIpv6PrefixCidr))."
                    : "Sent RECORD_CLOSE to active peers.",
                tone: enabled ? .ok : .warn
            )

        case .liveLocal:
            enqueueOperation { [weak self] in
                guard let self, self.engineMode == .liveLocal else { return }
                do {
                    if enabled {
                        let dirs = self.resolveHardwareKeyDirectories()
                        if self.hardwareKeyCustody.hasEnvelope(stateDir: dirs.stateDir, seedDir: dirs.seedDir) {
                            try await self.startLiveLocalWithHardwareKey(pin: nil)
                        } else {
                            try await self.liveEngine.start()
                        }
                        self.liveShareUriCache = nil
                    } else {
                        try await self.liveEngine.stop()
                        self.teardownHardwareKeyMonitoringAndSeed()
                        await self.liveEngine.configureSeedDirectoryOverride(nil)
                    }
                    self.lastEngineError = nil
                    await self.pollLiveBackendSnapshotAsync(forceShareUri: enabled)
                } catch {
                    self.vpnEnabled = previous
                    if let hwErr = error as? HardwareKeyError, hwErr.needsPinPrompt {
                        self.hwkeyPinPromptReason = hwErr.localizedDescription
                    }
                    self.lastEngineError = error.localizedDescription
                    self.logEvent(kind: .security, title: "Engine toggle failed", detail: error.localizedDescription, tone: .error)
                }
            }

        case .systemExtension:
            let relayOnlyFlag = relayOnly
            let exitId = exitNodeId
            let splitDnsFlag = splitDnsEnabled
            let cgnatFlag = ipv4CgnatEnabled
            isExtensionToggleInFlight = true
            enqueueOperation { [weak self] in
                guard let self else { return }
                defer { self.isExtensionToggleInFlight = false }
                guard self.engineMode == .systemExtension else { return }
                do {
                    if enabled {
                        let dirs = self.resolveHardwareKeyDirectories()
                        if self.hardwareKeyCustody.hasEnvelope(stateDir: dirs.stateDir, seedDir: dirs.seedDir) {
                            try await self.startSystemExtensionWithHardwareKey(
                                relayOnly: relayOnlyFlag,
                                exitNodeId: exitId,
                                splitDns: splitDnsFlag,
                                cgnatIpv4: cgnatFlag,
                                pin: nil
                            )
                        } else {
                            try await self.tunnelController.startTunnel(
                                relayOnly: relayOnlyFlag,
                                exitNodeId: exitId,
                                splitDns: splitDnsFlag,
                                cgnatIpv4: cgnatFlag
                            )
                        }
                        self.lastEngineError = nil
                        await self.pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
                    } else {
                        await self.tunnelController.stopTunnel()
                        self.teardownHardwareKeyMonitoringAndSeed()
                        self.lastEngineError = nil
                    }
                } catch {
                    self.vpnEnabled = previous
                    if let hwErr = error as? HardwareKeyError, hwErr.needsPinPrompt {
                        self.hwkeyPinPromptReason = hwErr.localizedDescription
                    }
                    self.lastEngineError = error.localizedDescription
                    self.logEvent(kind: .security, title: "System Extension error", detail: error.localizedDescription, tone: .error)
                }
            }
        }
    }

    public func toggleRelayOnly() {
        setRelayOnly(!relayOnly)
    }

    public func setRelayOnly(_ enabled: Bool) {
        let previous = relayOnly
        relayOnly = enabled
        switch engineMode {
        case .preview:
            if enabled {
                PreviewScenarioEngine.applyRelayOnlyEnabled(to: &peers)
                logEvent(
                    kind: .security,
                    title: "Relay-only mode enabled",
                    detail: "studio-mac.mesh moved to relay-fra; local IP hidden.",
                    tone: .primary
                )
            } else {
                applyScenario(scenario, silent: true)
                logEvent(
                    kind: .route,
                    title: "Direct UDP re-enabled",
                    detail: "Resuming direct path probing where lower cost.",
                    tone: .ok
                )
            }

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setRelayOnly",
                refreshShareUri: true,
                rollback: { [weak self] in self?.relayOnly = previous }
            ) { engine in
                try await engine.setRelayOnly(enabled, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setRelayOnly",
                refreshShareUri: true,
                rollback: { [weak self] in self?.relayOnly = previous }
            ) { controller in
                try await controller.setRelayOnly(enabled, identityId: targetIdentity)
            }
        }
    }

    public func setCommunityRelaysEnabled(_ enabled: Bool) {
        let previous = communityRelaysEnabled
        communityRelaysEnabled = enabled
        switch engineMode {
        case .preview:
            logEvent(
                kind: .route,
                title: enabled ? "Community relays enabled" : "Community relays disabled",
                detail: enabled
                    ? "Discovering and probing verified volunteer edge relays."
                    : "Restricted to configured operator/custom relays.",
                tone: enabled ? .ok : .primary
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setCommunityRelaysEnabled",
                refreshShareUri: false,
                rollback: { [weak self] in self?.communityRelaysEnabled = previous }
            ) { engine in
                try await engine.setCommunityRelaysEnabled(enabled, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setCommunityRelaysEnabled",
                refreshShareUri: false,
                rollback: { [weak self] in self?.communityRelaysEnabled = previous }
            ) { controller in
                try await controller.setCommunityRelaysEnabled(enabled, identityId: targetIdentity)
            }
        }
    }

    public func setExitNode(_ peerId: String?) {
        let previous = exitNodeId
        let normalized = (peerId?.isEmpty == true) ? nil : peerId
        exitNodeId = normalized
        switch engineMode {
        case .preview:
            if let id = normalized {
                let name = resolvePeer(id)?.name ?? "\(id).mesh"
                logEvent(
                    kind: .route,
                    title: "Exit node: \(name)",
                    detail: "Full tunnel (0/0, ::/0) with dynamic excluded underlay routes.",
                    tone: .primary
                )
            } else {
                logEvent(
                    kind: .route,
                    title: "Exit node disabled",
                    detail: "Returned to mesh-only overlay (\(posture.overlayIpv6PrefixCidr)).",
                    tone: .ok
                )
            }

        case .liveLocal:
            let target = normalized.map { resolvePeer($0)?.nodeIdHex ?? $0 }
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setExitNode",
                rollback: { [weak self] in self?.exitNodeId = previous }
            ) { engine in
                try await engine.setExitNode(target, identityId: targetIdentity)
            }

        case .systemExtension:
            let target = normalized.map { resolvePeer($0)?.nodeIdHex ?? $0 }
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setExitNode",
                rollback: { [weak self] in self?.exitNodeId = previous }
            ) { controller in
                try await controller.setExitNode(target, identityId: targetIdentity)
            }
        }
    }

    /// Authorizes `peerId` as an exit node if needed, clears any competing exit nodes on sibling active identities
    /// so macOS has a single unambiguous default route, and activates `peerId` on the focused identity.
    public func activatePeerAsSystemExit(peerId: String) {
        let targetIdentity = focusedIdentityId
        let peer = resolvePeer(peerId)
        let targetHex = peer?.nodeIdHex ?? peerId
        let needsAllow = !(peer?.canExit ?? false)
        let siblingExitIds = identities
            .filter { $0.id != targetIdentity && $0.hasActiveExitNode }
            .map(\.id)

        let previousExit = exitNodeId
        let previousPeers = peers
        if needsAllow, let idx = peers.firstIndex(where: { $0.id == peerId }) {
            peers[idx].canExit = true
        }
        exitNodeId = peerId

        switch engineMode {
        case .preview:
            let name = peer?.name ?? "\(peerId).mesh"
            logEvent(
                kind: .route,
                title: "System exit: \(targetIdentity) → \(name)",
                detail: "Authorized peer and routed default traffic (0.0.0.0/0, ::/0) via '\(targetIdentity)'.",
                tone: .primary
            )

        case .liveLocal:
            enqueueLiveMutation(
                op: "activatePeerAsSystemExit",
                rollback: { [weak self] in
                    self?.exitNodeId = previousExit
                    self?.peers = previousPeers
                }
            ) { engine in
                for siblingId in siblingExitIds {
                    try await engine.setExitNode(nil, identityId: siblingId)
                }
                if needsAllow {
                    try await engine.setPeerExitAllowed(peerNodeIdHex: targetHex, allowed: true, identityId: targetIdentity)
                }
                try await engine.setExitNode(targetHex, identityId: targetIdentity)
            }

        case .systemExtension:
            let extIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "activatePeerAsSystemExit",
                rollback: { [weak self] in
                    self?.exitNodeId = previousExit
                    self?.peers = previousPeers
                }
            ) { controller in
                for siblingId in siblingExitIds {
                    let sibParam: String? = (siblingId == "default") ? nil : siblingId
                    try await controller.setExitNode(nil, identityId: sibParam)
                }
                if needsAllow {
                    try await controller.setPeerExitAllowed(peerId: targetHex, allowed: true, identityId: extIdentity)
                }
                try await controller.setExitNode(targetHex, identityId: extIdentity)
            }
        }
    }

    /// Clears active exit nodes across all running identities, returning macOS to mesh-only overlay routing.
    public func clearAllSystemExits() {
        let activeExitIdentities = identities.filter(\.hasActiveExitNode).map(\.id)
        let idsToClear = Set(activeExitIdentities + (exitNodeId != nil ? [focusedIdentityId] : []))
        guard !idsToClear.isEmpty else { return }

        let previousExit = exitNodeId
        exitNodeId = nil

        switch engineMode {
        case .preview:
            logEvent(
                kind: .route,
                title: "All exit nodes cleared",
                detail: "Returned to mesh-only overlay (\(posture.overlayIpv6PrefixCidr)).",
                tone: .ok
            )

        case .liveLocal:
            enqueueLiveMutation(
                op: "clearAllSystemExits",
                rollback: { [weak self] in self?.exitNodeId = previousExit }
            ) { engine in
                for id in idsToClear.sorted() {
                    try await engine.setExitNode(nil, identityId: id)
                }
            }

        case .systemExtension:
            enqueueExtensionMutation(
                op: "clearAllSystemExits",
                rollback: { [weak self] in self?.exitNodeId = previousExit }
            ) { controller in
                for id in idsToClear.sorted() {
                    let param: String? = (id == "default") ? nil : id
                    try await controller.setExitNode(nil, identityId: param)
                }
            }
        }
    }

    /// Clears exit nodes on every sibling identity while preserving `identityId`'s active exit node.
    public func keepExclusiveExitOnIdentity(_ identityId: String) {
        let siblingsToClear = identities
            .filter { $0.id != identityId && $0.hasActiveExitNode }
            .map(\.id)
        guard !siblingsToClear.isEmpty else { return }

        switch engineMode {
        case .preview:
            break
        case .liveLocal:
            enqueueLiveMutation(op: "keepExclusiveExitOnIdentity") { engine in
                for id in siblingsToClear {
                    try await engine.setExitNode(nil, identityId: id)
                }
            }
        case .systemExtension:
            enqueueExtensionMutation(op: "keepExclusiveExitOnIdentity") { controller in
                for id in siblingsToClear {
                    let param: String? = (id == "default") ? nil : id
                    try await controller.setExitNode(nil, identityId: param)
                }
            }
        }
    }

    public func setSplitDnsEnabled(_ enabled: Bool) {
        let previous = splitDnsEnabled
        splitDnsEnabled = enabled
        switch engineMode {
        case .preview:
            logEvent(
                kind: .route,
                title: "Split DNS \(enabled ? "enabled" : "disabled")",
                detail: enabled ? "Intercepting *.mesh queries on local resolver." : "Split DNS match domain paused.",
                tone: .primary
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setSplitDns",
                rollback: { [weak self] in self?.splitDnsEnabled = previous }
            ) { engine in
                try await engine.setSplitDns(enabled, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setSplitDns",
                rollback: { [weak self] in self?.splitDnsEnabled = previous }
            ) { controller in
                try await controller.setSplitDns(enabled, identityId: targetIdentity)
            }
        }
    }

    public func setIpv4CgnatEnabled(_ enabled: Bool) {
        let previous = ipv4CgnatEnabled
        ipv4CgnatEnabled = enabled
        switch engineMode {
        case .preview:
            posture.dnsServersSummary = enabled
                ? "\(settings.tunnel.dnsServerIpv6) · \(settings.tunnel.dnsServerIpv4)"
                : settings.tunnel.dnsServerIpv6
            logEvent(
                kind: .route,
                title: "IPv4 overlay map \(enabled ? "enabled" : "disabled")",
                detail: enabled
                    ? "Mapping peers deterministically into \(posture.cgnatSubnet)."
                    : "Overlay restricted to IPv6 \(posture.overlayIpv6PrefixCidr).",
                tone: .primary
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setCgnatIpv4",
                rollback: { [weak self] in self?.ipv4CgnatEnabled = previous }
            ) { engine in
                try await engine.setCgnatIpv4(enabled, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setCgnatIpv4",
                rollback: { [weak self] in self?.ipv4CgnatEnabled = previous }
            ) { controller in
                try await controller.setCgnatIpv4(enabled, identityId: targetIdentity)
            }
        }
    }

    public func setInboundPairingAllowed(_ allowed: Bool) {
        let previous = inboundPairingAllowed
        inboundPairingAllowed = allowed
        switch engineMode {
        case .preview:
            if let idx = identities.firstIndex(where: { $0.id == focusedIdentityId }) {
                let cur = identities[idx]
                identities[idx] = LocalIdentitySummary(
                    id: cur.id,
                    kind: cur.kind,
                    generation: cur.generation,
                    ephemeral: cur.ephemeral,
                    running: cur.running,
                    relayOnly: cur.relayOnly,
                    splitDnsEnabled: cur.splitDnsEnabled,
                    inboundPairingAllowed: allowed,
                    exitNodeId: cur.exitNodeId,
                    exitNodeName: cur.exitNodeName,
                    nodeId: cur.nodeId,
                    shortId: cur.shortId,
                    overlayIpv6: cur.overlayIpv6,
                    cgnatIpv4: cur.cgnatIpv4,
                    peersOnline: cur.peersOnline,
                    peersTotal: cur.peersTotal,
                    rxMbps: cur.rxMbps,
                    txMbps: cur.txMbps,
                    dnsBindingsCount: cur.dnsBindingsCount
                )
            }
            logEvent(
                kind: .security,
                title: allowed ? "Inbound pairing unlocked" : "Pairing locked (paired only)",
                detail: allowed
                    ? "Accepting new inbound peer enrollments on '\(focusedIdentityId)'."
                    : "Rejecting new unknown inbound enrollments on '\(focusedIdentityId)'.",
                tone: allowed ? .primary : .ok
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setInboundPairingAllowed",
                rollback: { [weak self] in self?.inboundPairingAllowed = previous }
            ) { engine in
                try await engine.setInboundPairingAllowed(allowed, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setInboundPairingAllowed",
                rollback: { [weak self] in self?.inboundPairingAllowed = previous }
            ) { controller in
                try await controller.setInboundPairingAllowed(allowed, identityId: targetIdentity)
            }
        }
    }

    public func applyScenario(_ nextScenario: DemoScenario, silent: Bool = false) {
        if engineMode != .preview {
            setEngineMode(.preview)
        }
        scenario = nextScenario
        vpnEnabled = true
        selectedHopIndex = nil

        if let notice = PreviewScenarioEngine.applyScenario(
            nextScenario,
            peers: &peers,
            relays: &relays,
            relayOnly: &relayOnly,
            selectedPeerId: &selectedPeerId
        ), !silent {
            logEvent(kind: notice.kind, title: notice.title, detail: notice.detail, tone: notice.tone)
        }
        syncDerivedPreviewCounts()
    }

    public func selectPeer(_ peerId: String) {
        selectedPeerId = peerId
        selectedHopIndex = nil
        selectedTab = .peers
    }

    public func selectHop(_ index: Int?) {
        selectedHopIndex = (index != nil && selectedHopIndex == index) ? nil : index
    }

    // MARK: - Simultaneous Multi-Identity Actions

    /// Focuses Peers / Relays / Pair & Share / DNS / Live Events on `id` WITHOUT stopping any
    /// other simultaneously running identity.
    public func selectFocusedIdentity(_ id: String) {
        let trimmed = id.trimmingCharacters(in: .whitespacesAndNewlines)
        let target = trimmed.isEmpty ? "default" : trimmed
        let changed = (focusedIdentityId != target)
        focusedIdentityId = target
        if changed {
            liveShareUriCache = nil
            liveDiagnosticsCache = nil
            lastLiveShareOptions = nil
            selectedPeerId = nil
            selectedHopIndex = nil
        }

        switch engineMode {
        case .preview:
            if let summary = identities.first(where: { $0.id == target }) {
                var nextIdentity = LocalIdentity(
                    hostname: "\(summary.id).mesh",
                    shortId: summary.shortId,
                    nodeIdHex: summary.nodeId,
                    ipv6: summary.overlayIpv6,
                    ipv4: summary.cgnatIpv4,
                    defaultShareUri: ""
                )
                nextIdentity.defaultShareUri = PreviewScenarioEngine.buildShareUri(
                    identity: nextIdentity,
                    relays: relays,
                    options: shareOptions,
                    relayOnly: relayOnly
                )
                localIdentity = nextIdentity
            }

        case .liveLocal:
            enqueueOperation { [weak self] in
                await self?.pollLiveBackendSnapshotAsync(forceShareUri: true)
            }

        case .systemExtension:
            enqueueOperation { [weak self] in
                await self?.pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
            }
        }
    }

    /// Creates a new local identity derived deterministically from the single master key
    /// (zero extra Keychain entries) and optionally starts it simultaneously alongside siblings.
    public func createLocalIdentity(name: String, ephemeral: Bool, autoStart: Bool) {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanName.isEmpty, cleanName != "default" else {
            lastEngineError = "Enter a valid identity name (lowercase letters, digits, hyphens, or underscores; not 'default')."
            return
        }

        switch engineMode {
        case .preview:
            guard !identities.contains(where: { $0.id == cleanName }) else {
                lastEngineError = "An identity named '\(cleanName)' already exists."
                return
            }
            let nextGen = (identities.map(\.generation).max() ?? 0) + 1
            let hexByte = String(format: "%02x", Int((nextGen + 0x20) & 0xFF))
            let newItem = LocalIdentitySummary(
                id: cleanName,
                kind: "derived",
                generation: nextGen,
                ephemeral: ephemeral,
                running: autoStart,
                nodeId: String(repeating: hexByte, count: 48),
                shortId: String(repeating: hexByte, count: 4),
                overlayIpv6: "fd00:\(hexByte)\(hexByte)::1",
                cgnatIpv4: "100.64.\(min(254, Int(nextGen) + 10)).1",
                peersOnline: 0,
                peersTotal: 0,
                rxMbps: 0.0,
                txMbps: 0.0,
                dnsBindingsCount: 0
            )
            identities.append(newItem)
            lastEngineError = nil
            logEvent(
                kind: .security,
                title: "Created local identity '\(cleanName)'",
                detail: "Derived from single master key (\(ephemeral ? "ephemeral" : "persistent"), \(autoStart ? "started" : "stopped")).",
                tone: .ok
            )

        case .liveLocal:
            enqueueLiveMutation(
                op: "createLocalIdentity",
                onSuccess: { [weak self] in
                    self?.logEvent(
                        kind: .security,
                        title: "Created local identity '\(cleanName)'",
                        detail: "Derived from single master key (\(ephemeral ? "ephemeral" : "persistent"), \(autoStart ? "active" : "stopped")).",
                        tone: .ok
                    )
                }
            ) { engine in
                try await engine.createIdentity(id: cleanName, ephemeral: ephemeral, autoStart: autoStart)
            }

        case .systemExtension:
            enqueueExtensionMutation(
                op: "createLocalIdentity",
                onSuccess: { [weak self] in
                    self?.logEvent(
                        kind: .security,
                        title: "Created local identity '\(cleanName)'",
                        detail: "Derived from single master key (\(ephemeral ? "ephemeral" : "persistent"), \(autoStart ? "active" : "stopped")).",
                        tone: .ok
                    )
                }
            ) { controller in
                try await controller.createIdentity(id: cleanName, ephemeral: ephemeral, autoStart: autoStart)
            }
        }
    }

    /// Starts `id` simultaneously alongside all other currently running identities.
    public func startLocalIdentity(_ id: String) {
        let target = id.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }

        switch engineMode {
        case .preview:
            guard let idx = identities.firstIndex(where: { $0.id == target }) else { return }
            let cur = identities[idx]
            identities[idx] = LocalIdentitySummary(
                id: cur.id,
                kind: cur.kind,
                generation: cur.generation,
                ephemeral: cur.ephemeral,
                running: true,
                nodeId: cur.nodeId,
                shortId: cur.shortId,
                overlayIpv6: cur.overlayIpv6,
                cgnatIpv4: cur.cgnatIpv4,
                peersOnline: cur.peersOnline,
                peersTotal: cur.peersTotal,
                rxMbps: cur.rxMbps,
                txMbps: cur.txMbps,
                dnsBindingsCount: cur.dnsBindingsCount
            )
            logEvent(kind: .route, title: "Started identity '\(target)'", detail: "Active simultaneously on single utun.", tone: .ok)

        case .liveLocal:
            let refreshShare = (target == focusedIdentityId)
            enqueueLiveMutation(op: "startLocalIdentity", refreshShareUri: refreshShare) { engine in
                try await engine.startIdentity(id: target)
            }

        case .systemExtension:
            let refreshShare = (target == focusedIdentityId)
            enqueueExtensionMutation(op: "startLocalIdentity", refreshShareUri: refreshShare) { controller in
                try await controller.startIdentity(id: target)
            }
        }
    }

    /// Stops ONLY `id` without disturbing sibling running identities.
    public func stopLocalIdentity(_ id: String) {
        let target = id.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }

        switch engineMode {
        case .preview:
            guard let idx = identities.firstIndex(where: { $0.id == target }) else { return }
            let cur = identities[idx]
            identities[idx] = LocalIdentitySummary(
                id: cur.id,
                kind: cur.kind,
                generation: cur.generation,
                ephemeral: cur.ephemeral,
                running: false,
                nodeId: cur.nodeId,
                shortId: cur.shortId,
                overlayIpv6: cur.overlayIpv6,
                cgnatIpv4: cur.cgnatIpv4,
                peersOnline: 0,
                peersTotal: cur.peersTotal,
                rxMbps: 0.0,
                txMbps: 0.0,
                dnsBindingsCount: cur.dnsBindingsCount
            )
            logEvent(kind: .route, title: "Stopped identity '\(target)'", detail: "Sibling identities remain online.", tone: .warn)

        case .liveLocal:
            enqueueLiveMutation(op: "stopLocalIdentity") { engine in
                try await engine.stopIdentity(id: target)
            }

        case .systemExtension:
            enqueueExtensionMutation(op: "stopLocalIdentity") { controller in
                try await controller.stopIdentity(id: target)
            }
        }
    }

    /// Permanently deletes a non-default identity (stopping it first if running).
    public func deleteLocalIdentity(_ id: String) {
        let target = id.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty, target != "default" else {
            lastEngineError = "The default master identity cannot be deleted."
            return
        }
        let wasFocused = (focusedIdentityId == target)
        if wasFocused {
            focusedIdentityId = "default"
            liveShareUriCache = nil
            liveDiagnosticsCache = nil
            lastLiveShareOptions = nil
            selectedPeerId = nil
            selectedHopIndex = nil
        }

        switch engineMode {
        case .preview:
            identities.removeAll { $0.id == target }
            if wasFocused {
                selectFocusedIdentity("default")
            }
            logEvent(kind: .security, title: "Deleted identity '\(target)'", detail: "Removed non-default local identity slot.", tone: .warn)

        case .liveLocal:
            enqueueLiveMutation(op: "deleteLocalIdentity", refreshShareUri: wasFocused) { engine in
                try await engine.deleteIdentity(id: target)
            }

        case .systemExtension:
            enqueueExtensionMutation(op: "deleteLocalIdentity", refreshShareUri: wasFocused) { controller in
                try await controller.deleteIdentity(id: target)
            }
        }
    }

    // MARK: - Peer Actions (Reprobe, Ping, Rename, Remove, Exit Permission)

    public func forceReprobe(peerId: String) {
        guard let idx = peerIndex(for: peerId) else { return }
        let peer = peers[idx]

        switch engineMode {
        case .preview:
            logEvent(
                kind: .route,
                title: "Manual PATH_CHALLENGE → \(peer.name)",
                detail: "Probing direct UDP + all active relay circuits.",
                tone: .primary
            )
            if peer.status == .offline {
                peers[idx].status = .reconnecting
                peers[idx].transport = "Reconnecting…"
                reprobeTasks[peer.id]?.cancel()
                let delayNs = settings.telemetry.simulatedReprobeDelayNanoseconds
                let targetId = peer.id
                reprobeTasks[targetId] = Task { [weak self] in
                    defer {
                        self?.reprobeTasks.removeValue(forKey: targetId)
                    }
                    try? await Task.sleep(nanoseconds: delayNs)
                    guard !Task.isCancelled, let self, self.engineMode == .preview else { return }
                    guard let liveIdx = self.peers.firstIndex(where: { $0.id == targetId }) else { return }
                    PreviewScenarioEngine.bringPeerOnlineAfterReprobe(&self.peers[liveIdx])
                    self.logEvent(
                        kind: .route,
                        title: "\(self.peers[liveIdx].name) online",
                        detail: "Connected via relay-eu (44 ms).",
                        tone: .ok
                    )
                }
            }

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "reprobePeer") { engine in
                try await engine.reprobePeer(peerNodeIdHex: peer.nodeIdHex, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "reprobePeer") { controller in
                try await controller.reprobePeer(peerId: peer.nodeIdHex, identityId: targetIdentity)
            }
        }
    }

    public func pingPeer(peerId: String) {
        guard let idx = peerIndex(for: peerId) else { return }
        let peer = peers[idx]

        switch engineMode {
        case .preview:
            guard peer.isOnline else {
                lastEngineError = "Cannot ping offline peer \(peer.name)."
                return
            }
            let rtt = UInt64(max(1.0, (peer.rttMs ?? 12.0).rounded()))
            peers[idx].lastPingRttMs = rtt
            logEvent(
                kind: .route,
                title: "Ping \(peer.name): \(rtt) ms",
                detail: "Simulated authenticated diagnostic ping/pong succeeded.",
                tone: .ok
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "pingPeer") { engine in
                try await engine.pingPeer(peerNodeIdHex: peer.nodeIdHex, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "pingPeer") { controller in
                try await controller.pingPeer(peerId: peer.nodeIdHex, identityId: targetIdentity)
            }
        }
    }

    public func renamePeer(peerId: String, newName: String) {
        guard let idx = peerIndex(for: peerId) else { return }
        let peer = peers[idx]
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        let stripped = trimmed.lowercased().hasSuffix(".mesh")
            ? String(trimmed.dropLast(5))
            : trimmed
        guard let sanitized = VpnFFIBridge.sanitizeNodeName(stripped, maxLength: settings.maxNodeNameLength()),
              !sanitized.isEmpty else {
            lastEngineError = "Invalid peer name. Enter a short hostname label (letters, digits, hyphens, underscores)."
            return
        }

        switch engineMode {
        case .preview:
            let oldName = peer.name
            peers[idx].slug = sanitized
            peers[idx].name = "\(sanitized).mesh"
            logEvent(
                kind: .route,
                title: "Renamed peer \(oldName) → \(peers[idx].name)",
                detail: "Peer identity \(peer.shortId) preserved.",
                tone: .ok
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "renamePeer") { engine in
                try await engine.renamePeer(peerNodeIdHex: peer.nodeIdHex, newName: sanitized, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "renamePeer") { controller in
                try await controller.renamePeer(peerId: peer.nodeIdHex, newName: sanitized, identityId: targetIdentity)
            }
        }
    }

    public func bindDnsName(label: String, peerId: String) {
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            lastEngineError = "Invalid *.mesh DNS name."
            return
        }
        let targetPeerId = resolvePeer(peerId)?.nodeIdHex ?? peerId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targetPeerId.isEmpty else {
            lastEngineError = "Peer could not be found for DNS name binding."
            return
        }

        switch engineMode {
        case .preview:
            guard let peer = resolvePeer(peerId) else {
                lastEngineError = "Peer could not be found for DNS name binding."
                return
            }
            let normalized = trimmedLabel.lowercased().hasSuffix(".mesh")
                ? String(trimmedLabel.lowercased().dropLast(5))
                : trimmedLabel.lowercased()
            let binding = DnsBindingItem(
                id: normalized,
                label: normalized,
                fqdn: "\(normalized).mesh",
                nodeIdHex: peer.nodeIdHex,
                overlayIpv6: peer.ipv6,
                cgnatIpv4: peer.ipv4
            )
            dnsBindings.removeAll { $0.label == normalized }
            dnsBindings.append(binding)
            dnsBindings.sort { $0.label < $1.label }
            logEvent(
                kind: .route,
                title: "Bound \(binding.fqdn) → \(peer.name)",
                detail: "Resolves to \(peer.ipv6) · \(peer.ipv4).",
                tone: .ok
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "bindDnsName") { engine in
                try await engine.bindDnsName(label: trimmedLabel, peerNodeIdHex: targetPeerId, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "bindDnsName") { controller in
                try await controller.bindDnsName(label: trimmedLabel, peerId: targetPeerId, identityId: targetIdentity)
            }
        }
    }

    public func unbindDnsName(label: String) {
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            lastEngineError = "Invalid *.mesh DNS name."
            return
        }

        switch engineMode {
        case .preview:
            let normalized = trimmedLabel.lowercased().hasSuffix(".mesh")
                ? String(trimmedLabel.lowercased().dropLast(5))
                : trimmedLabel.lowercased()
            dnsBindings.removeAll { $0.label == normalized }
            logEvent(
                kind: .route,
                title: "Unbound \(normalized).mesh",
                detail: "Removed custom split-DNS alias.",
                tone: .warn
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "unbindDnsName") { engine in
                try await engine.unbindDnsName(label: trimmedLabel, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "unbindDnsName") { controller in
                try await controller.unbindDnsName(label: trimmedLabel, identityId: targetIdentity)
            }
        }
    }

    public func disconnectPeer(peerId: String) {
        guard let idx = peerIndex(for: peerId) else { return }
        let peer = peers[idx]

        switch engineMode {
        case .preview:
            peers[idx].status = .offline
            peers[idx].transport = "Offline"
            peers[idx].rttMs = nil
            peers[idx].lossPct = nil
            peers[idx].rxMbps = 0.0
            peers[idx].txMbps = 0.0
            syncDerivedPreviewCounts()
            logEvent(
                kind: .security,
                title: "Disconnected \(peer.name)",
                detail: "Closed active session without removing or revoking peer.",
                tone: .warn
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "disconnectPeer") { engine in
                try await engine.disconnectPeer(peerNodeIdHex: peer.nodeIdHex, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "disconnectPeer") { controller in
                try await controller.disconnectPeer(peerId: peer.nodeIdHex, identityId: targetIdentity)
            }
        }
    }

    public func removePeer(peerId: String) {
        guard let idx = peerIndex(for: peerId) else { return }
        let peer = peers[idx]

        switch engineMode {
        case .preview:
            peers.remove(at: idx)
            dnsBindings.removeAll { $0.nodeIdHex == peer.nodeIdHex }
            if exitNodeId == peer.id || exitNodeId == peer.nodeIdHex {
                exitNodeId = nil
            }
            if selectedPeerId == peer.id {
                selectedPeerId = peers.first?.id
            }
            syncDerivedPreviewCounts()
            logEvent(
                kind: .security,
                title: "Unpaired \(peer.name)",
                detail: "Removed peer contact while preserving anti-replay floor.",
                tone: .warn
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "removePeer") { engine in
                try await engine.removePeer(peerNodeIdHex: peer.nodeIdHex, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "removePeer") { controller in
                try await controller.removePeer(peerId: peer.nodeIdHex, identityId: targetIdentity)
            }
        }
    }

    public func togglePeerExitPermission(peerId: String) {
        guard let idx = peerIndex(for: peerId) else { return }
        let previousAllowed = peers[idx].canExit
        let previousExitNode = exitNodeId
        let nextAllowed = !previousAllowed
        peers[idx].canExit = nextAllowed
        let peer = peers[idx]
        let clearingActiveExit = !nextAllowed && (exitNodeId == peer.id || exitNodeId == peer.nodeIdHex)
        if clearingActiveExit {
            exitNodeId = nil
        }

        switch engineMode {
        case .preview:
            if clearingActiveExit {
                logEvent(
                    kind: .route,
                    title: "Exit node disabled",
                    detail: "Returned to mesh-only overlay (\(posture.overlayIpv6PrefixCidr)).",
                    tone: .ok
                )
            }
            logEvent(
                kind: .security,
                title: "Exit-node permission \(nextAllowed ? "granted" : "revoked") (\(peer.name))",
                detail: nextAllowed
                    ? "L3 filter permits non-overlay src_ip when selected as exit node."
                    : "L3 filter enforces strict src_ip == peer overlay_ipv6().",
                tone: .primary
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "setPeerExitAllowed",
                rollback: { [weak self] in
                    guard let self else { return }
                    if let rollbackIdx = self.peerIndex(for: peer.id) {
                        self.peers[rollbackIdx].canExit = previousAllowed
                    }
                    self.exitNodeId = previousExitNode
                }
            ) { engine in
                try await engine.setPeerExitAllowed(
                    peerNodeIdHex: peer.nodeIdHex,
                    allowed: nextAllowed,
                    identityId: targetIdentity
                )
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "setPeerExitAllowed",
                rollback: { [weak self] in
                    guard let self else { return }
                    if let rollbackIdx = self.peerIndex(for: peer.id) {
                        self.peers[rollbackIdx].canExit = previousAllowed
                    }
                    self.exitNodeId = previousExitNode
                }
            ) { controller in
                try await controller.setPeerExitAllowed(
                    peerId: peer.nodeIdHex,
                    allowed: nextAllowed,
                    identityId: targetIdentity
                )
            }
        }
    }

    // MARK: - Relay Actions

    public func addRelay(address: String? = nil, proto: RelayProtocol? = nil) {
        let addr = (address ?? newRelayAddress).trimmingCharacters(in: .whitespacesAndNewlines)
        let selectedProto = proto ?? newRelayProtocol
        let fromInputField = (address == nil)
        guard !addr.isEmpty else { return }

        switch engineMode {
        case .preview:
            if fromInputField { newRelayAddress = "" }
            let item = RelayItem(
                address: addr,
                proto: selectedProto,
                scope: "Operator · DNS Pool",
                resolvedIps: "resolving…",
                rttText: "Probing…",
                lossText: "0.0%",
                health: .healthy,
                isPeerScoped: false
            )
            relays.insert(item, at: 0)
            syncDerivedPreviewCounts()
            logEvent(
                kind: .route,
                title: "Added \(selectedProto.rawValue) relay \(addr)",
                detail: "Started HELLO/CHALLENGE probe and \(settings.telemetry.dnsRefreshIntervalSeconds) s DNS watcher.",
                tone: .ok
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(
                op: "addRelay",
                onSuccess: { [weak self] in
                    if fromInputField { self?.newRelayAddress = "" }
                }
            ) { engine in
                try await engine.addRelay(address: addr, proto: selectedProto, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(
                op: "addRelay",
                onSuccess: { [weak self] in
                    if fromInputField { self?.newRelayAddress = "" }
                }
            ) { controller in
                try await controller.addRelay(address: addr, proto: selectedProto, identityId: targetIdentity)
            }
        }
    }

    public func removeRelay(id: String) {
        guard let idx = relays.firstIndex(where: { $0.id == id }) else { return }
        let removed = relays[idx]

        switch engineMode {
        case .preview:
            relays.remove(at: idx)
            syncDerivedPreviewCounts()
            logEvent(
                kind: .route,
                title: "Removed relay \(removed.address)",
                detail: "Retired circuit and cleaned up connector.",
                tone: .warn
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "removeRelay") { engine in
                try await engine.removeRelay(address: removed.address, proto: removed.proto, identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "removeRelay") { controller in
                try await controller.removeRelay(address: removed.address, proto: removed.proto, identityId: targetIdentity)
            }
        }
    }

    public func restoreDefaultRelays() {
        switch engineMode {
        case .preview:
            let defaults = PreviewScenarioEngine.defaultRelays()
            var restored = 0
            for item in defaults {
                let exists = relays.contains(where: {
                    $0.proto == item.proto
                        && $0.address.caseInsensitiveCompare(item.address) == .orderedSame
                })
                if !exists {
                    relays.append(item)
                    restored += 1
                }
            }
            syncDerivedPreviewCounts()
            logEvent(
                kind: .route,
                title: "Restored default relays",
                detail: restored > 0
                    ? "Restored \(restored) default operator relay(s)."
                    : "All default operator relays are already configured.",
                tone: .ok
            )

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueLiveMutation(op: "restoreDefaultRelays") { engine in
                try await engine.restoreDefaultRelays(identityId: targetIdentity)
            }

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueExtensionMutation(op: "restoreDefaultRelays") { controller in
                try await controller.restoreDefaultRelays(identityId: targetIdentity)
            }
        }
    }

    // MARK: - Pairing Import

    @discardableResult
    public func importPeerFromCurrentUri() -> Bool {
        let current = importUriText
        return importPeer(uri: current, clearInputOnSuccess: engineMode != .preview)
    }

    @discardableResult
    public func importPeer(uri rawUri: String, clearInputOnSuccess: Bool = false) -> Bool {
        let parsed = UriParser.parse(rawUri, useFfiPreview: engineMode != .preview, settings: settings)
        guard parsed.isValid else {
            lastEngineError = parsed.errorMessage ?? "Invalid pairing URI."
            return false
        }
        lastImportedUriRedacted = parsed.redactedUri
        let trimmed = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)

        switch engineMode {
        case .preview:
            let id = parsed.peerId
            if !peers.contains(where: { $0.id == id }) {
                let newPeer = PreviewScenarioEngine.makeImportedPeer(
                    parsed: parsed,
                    relayOnly: relayOnly,
                    settings: settings
                )
                peers.insert(newPeer, at: 0)
            }
            selectedPeerId = id
            selectedTab = .peers
            syncDerivedPreviewCounts()
            logEvent(
                kind: .security,
                title: "Paired \(parsed.peerName)",
                detail: "Verified ML-DSA-65 identity; assigned /128 route in \(posture.overlayIpv6PrefixCidr) (\(parsed.redactedUri)).",
                tone: .ok
            )
            return true

        case .liveLocal:
            let targetIdentity = focusedIdentityId
            enqueueOperation { [weak self] in
                guard let self, self.engineMode == .liveLocal else { return }
                do {
                    try await self.liveEngine.pairUri(trimmed, identityId: targetIdentity)
                    self.lastEngineError = nil
                    if clearInputOnSuccess {
                        self.importUriText = ""
                    }
                    await self.pollLiveBackendSnapshotAsync(forceShareUri: false)
                    self.selectImportedPeer(parsed)
                    self.selectedTab = .peers
                } catch {
                    self.lastEngineError = error.localizedDescription
                    self.logEvent(
                        kind: .security,
                        title: "Pairing failed",
                        detail: "\(error.localizedDescription) (\(parsed.redactedUri))",
                        tone: .error
                    )
                }
            }
            return true

        case .systemExtension:
            let targetIdentity = extensionIdentityIdParam
            enqueueOperation { [weak self] in
                guard let self, self.engineMode == .systemExtension else { return }
                do {
                    try await self.tunnelController.pairUri(trimmed, identityId: targetIdentity)
                    self.lastEngineError = nil
                    if clearInputOnSuccess {
                        self.importUriText = ""
                    }
                    await self.pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                    self.selectImportedPeer(parsed)
                    self.selectedTab = .peers
                } catch {
                    self.lastEngineError = error.localizedDescription
                    self.logEvent(
                        kind: .security,
                        title: "Pairing failed",
                        detail: "\(error.localizedDescription) (\(parsed.redactedUri))",
                        tone: .error
                    )
                }
            }
            return true
        }
    }

    private func selectImportedPeer(_ parsed: ParsedPairingUri) {
        if let short = parsed.shortId,
           let match = peers.first(where: { $0.shortId == short }) {
            selectedPeerId = match.id
        } else if !parsed.peerId.isEmpty,
                  let match = peers.first(where: { $0.id == parsed.peerId || $0.slug == parsed.peerId }) {
            selectedPeerId = match.id
        }
    }

    // MARK: - Onboarding, Wake & Logging

    /// Synchronizes `<stateDir>/.crypto_seed` with the local macOS Keychain (`ThisDeviceOnly`)
    /// when running against a real local state directory and updates `posture.identitySeedPosture`
    /// honestly based on whether Keychain storage succeeded.
    @discardableResult
    public func syncLocalKeychainSeed(saveAfterStart: Bool = false) -> KeychainSeedPosture {
        let stateDir = settings.defaultStateDirectoryURL()
        KeychainSeedStore.excludeDirectoryFromBackup(stateDir)
        if hardwareKeyCustody.hasEnvelope(stateDir: stateDir) {
            if shouldSyncKeychainSeed {
                _ = keychainSeedStore.deleteMasterSeed()
            }
            isKeychainSeedProtected = false
            if engineMode == .liveLocal {
                posture.identitySeedPosture = activeHwkeySlotLabel.map { "Hardware Key (\($0))" }
                    ?? "Hardware Key (Locked)"
            }
            return .diskOnlyFallback(reason: "Sealed with hardware security key (.crypto_seed.hwkey)")
        }
        guard shouldSyncKeychainSeed else {
            isKeychainSeedProtected = false
            return .diskOnlyFallback(reason: "Keychain sync skipped for isolated backend")
        }
        let result = saveAfterStart
            ? keychainSeedStore.saveMasterSeedToKeychain(stateDir: stateDir)
            : keychainSeedStore.syncMasterSeed(stateDir: stateDir)
        isKeychainSeedProtected = result.isKeychainProtected
        if engineMode == .liveLocal {
            posture.identitySeedPosture = result.displayLabel(fallbackLabel: "0600 State Dir")
        }
        return result
    }

    /// Authenticates via Touch ID / macOS login password and exports an encrypted cross-OS
    /// `.ncmesh-id` backup for `identityId` (defaults to `focusedIdentityId`), bundling
    /// `.crypto_seed`, paired peer keys, anti-replay counters, and desktop routing state.
    public func exportIdentityBackup(
        identityId: String? = nil,
        passphrase: String
    ) async throws -> IdentityBackupExportPayload {
        guard engineMode != .preview else {
            throw IdentityBackupError.unsupportedInPreview
        }
        let sec = settings.identitySecurity
        let passCount = passphrase.utf8.count
        if passCount < sec.minBackupPassphraseLength {
            throw IdentityBackupError.invalidPassphrase(
                "Passphrase must be at least \(sec.minBackupPassphraseLength) characters."
            )
        }
        if passCount > sec.maxBackupPassphraseLength {
            throw IdentityBackupError.invalidPassphrase(
                "Passphrase must be at most \(sec.maxBackupPassphraseLength) bytes."
            )
        }
        if engineMode == .systemExtension && !(vpnEnabled && extensionConnectionStatus == .connected) {
            throw IdentityBackupError.extensionNotConnected
        }

        let trimmedTarget = identityId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetId = (trimmedTarget?.isEmpty == false) ? trimmedTarget! : focusedIdentityId

        isIdentityBackupInFlight = true
        lastIdentityBackupError = nil
        defer { isIdentityBackupInFlight = false }

        switch await biometricAuthorizer.authenticate(reason: sec.exportAuthReason) {
        case .authenticated:
            break
        case .cancelled:
            throw IdentityBackupError.authenticationCancelled
        case let .failed(reason):
            let err = IdentityBackupError.authenticationFailed(reason)
            lastIdentityBackupError = err.localizedDescription
            throw err
        }

        do {
            let payload: IdentityBackupExportPayload
            switch engineMode {
            case .liveLocal:
                payload = try await liveEngine.exportIdentityBackup(
                    identityId: targetId,
                    passphrase: passphrase
                )
            case .systemExtension:
                payload = try await tunnelController.exportIdentityBackup(
                    passphrase: passphrase,
                    identityId: targetId == "default" ? nil : targetId
                )
            case .preview:
                throw IdentityBackupError.unsupportedInPreview
            }

            guard payload.ok, payload.armored != nil else {
                let message = payload.error ?? "Identity backup export failed."
                lastIdentityBackupError = message
                throw IdentityBackupError.operationFailed(message)
            }

            let shortId = payload.shortId ?? localIdentity.shortId
            let summary = "Exported encrypted identity '\(targetId)' (\(shortId), \(payload.peerFiles) peer state files)."
            lastIdentityBackupStatus = summary
            logEvent(
                kind: .security,
                title: "Exported encrypted identity backup",
                detail: "Identity '\(targetId)' (\(shortId)) sealed with PBKDF2-HMAC-SHA-384 + ChaCha20 + HMAC-SHA-384 (\(payload.peerFiles) peer files).",
                tone: .ok
            )
            return payload
        } catch let backupError as IdentityBackupError {
            lastIdentityBackupError = backupError.localizedDescription
            throw backupError
        } catch {
            let err = IdentityBackupError.operationFailed(error.localizedDescription)
            lastIdentityBackupError = err.localizedDescription
            throw err
        }
    }

    /// Authenticates via Touch ID / macOS login password, verifies and restores an encrypted
    /// cross-OS `.ncmesh-id` backup into `identityId` (defaults to `focusedIdentityId`).
    ///
    /// **Single-master-key Keychain invariant:** Only restoring `"default"` syncs the master seed
    /// into macOS Keychain; importing into a non-default identity slot wraps the imported seed
    /// under the existing single master key without ever touching Keychain!
    public func importIdentityBackup(
        identityId: String? = nil,
        armoredBackup: String,
        passphrase: String
    ) async throws -> IdentityBackupImportPayload {
        guard engineMode != .preview else {
            throw IdentityBackupError.unsupportedInPreview
        }
        let trimmedBackup = armoredBackup.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedBackup.isEmpty else {
            throw IdentityBackupError.emptyBackupPayload
        }
        let sec = settings.identitySecurity
        let passCount = passphrase.utf8.count
        if passCount < sec.minBackupPassphraseLength {
            throw IdentityBackupError.invalidPassphrase(
                "Passphrase must be at least \(sec.minBackupPassphraseLength) characters."
            )
        }
        if passCount > sec.maxBackupPassphraseLength {
            throw IdentityBackupError.invalidPassphrase(
                "Passphrase must be at most \(sec.maxBackupPassphraseLength) bytes."
            )
        }
        if engineMode == .systemExtension && !(vpnEnabled && extensionConnectionStatus == .connected) {
            throw IdentityBackupError.extensionNotConnected
        }

        let trimmedTarget = identityId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetId = (trimmedTarget?.isEmpty == false) ? trimmedTarget! : focusedIdentityId

        isIdentityBackupInFlight = true
        lastIdentityBackupError = nil
        defer { isIdentityBackupInFlight = false }

        switch await biometricAuthorizer.authenticate(reason: sec.importAuthReason) {
        case .authenticated:
            break
        case .cancelled:
            throw IdentityBackupError.authenticationCancelled
        case let .failed(reason):
            let err = IdentityBackupError.authenticationFailed(reason)
            lastIdentityBackupError = err.localizedDescription
            throw err
        }

        do {
            let payload: IdentityBackupImportPayload
            switch engineMode {
            case .liveLocal:
                await waitForPendingOperations()
                let result = try await liveEngine.importIdentityBackup(
                    identityId: targetId,
                    armoredBackup: trimmedBackup,
                    passphrase: passphrase
                )
                guard result.ok else {
                    let message = result.error ?? "Identity backup import failed."
                    lastIdentityBackupError = message
                    throw IdentityBackupError.operationFailed(message)
                }
                if targetId == "default" {
                    // Only the single master ("default") seed ever touches macOS Keychain.
                    _ = syncLocalKeychainSeed(saveAfterStart: true)
                }
                liveShareUriCache = nil
                await pollLiveBackendSnapshotAsync(forceShareUri: true)
                payload = result

            case .systemExtension:
                payload = try await tunnelController.importIdentityBackup(
                    armoredBackup: trimmedBackup,
                    passphrase: passphrase,
                    identityId: targetId == "default" ? nil : targetId
                )
                guard payload.ok else {
                    let message = payload.error ?? "System Extension rejected identity backup import."
                    lastIdentityBackupError = message
                    throw IdentityBackupError.operationFailed(message)
                }
                liveShareUriCache = nil
                await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: true)

            case .preview:
                throw IdentityBackupError.unsupportedInPreview
            }

            let shortId = payload.shortId ?? localIdentity.shortId
            let summary = "Restored identity '\(targetId)' (\(shortId), \(payload.peerFiles) peer state files)."
            lastIdentityBackupStatus = summary
            lastEngineError = nil
            logEvent(
                kind: .security,
                title: "Restored encrypted identity backup",
                detail: "Loaded identity '\(targetId)' (\(shortId), \(payload.peerFiles) peer files, \(payload.sameIdentity ? "same identity — monotonic counters preserved" : "switched identity")).",
                tone: .ok
            )
            return payload
        } catch let backupError as IdentityBackupError {
            lastIdentityBackupError = backupError.localizedDescription
            throw backupError
        } catch {
            let err = IdentityBackupError.operationFailed(error.localizedDescription)
            lastIdentityBackupError = err.localizedDescription
            throw err
        }
    }

    /// Writes an ASCII-armored `.ncmesh-id` backup file atomically with owner-only `0600` permissions.
    public nonisolated static func writePrivateBackupFile(
        _ armored: String,
        to destinationURL: URL,
        settings: NcmeshSettings = .standard
    ) throws {
        guard let data = armored.data(using: .utf8) else {
            throw IdentityBackupError.operationFailed("Failed to encode backup as UTF-8.")
        }
        let fm = FileManager.default
        let parent = destinationURL.deletingLastPathComponent()
        let tmpURL = parent.appendingPathComponent(".ncmesh-id.\(UUID().uuidString).tmp")
        do {
            try data.write(to: tmpURL, options: [])
            try fm.setAttributes(
                [.posixPermissions: settings.identitySecurity.seedFilePosixPermissions],
                ofItemAtPath: tmpURL.path
            )
            if fm.fileExists(atPath: destinationURL.path) {
                _ = try fm.replaceItemAt(destinationURL, withItemAt: tmpURL)
            } else {
                try fm.moveItem(at: tmpURL, to: destinationURL)
            }
            try? fm.setAttributes(
                [.posixPermissions: settings.identitySecurity.seedFilePosixPermissions],
                ofItemAtPath: destinationURL.path
            )
        } catch {
            try? fm.removeItem(at: tmpURL)
            throw error
        }
    }

    public func presentOnboarding(_ show: Bool) {
        onboarding.isSheetPresented = show
    }

    /// Disconnects a stale running System Extension (if connected) and triggers the
    /// standard `OSSystemExtensionRequest` upgrade & auto-reconnect flow.
    public func upgradeStaleSystemExtension() {
        guard !onboarding.isApprovalRequestInFlight else { return }
        detectedTunnelInfo = nil
        onboarding.isSheetPresented = true
        if engineMode == .systemExtension && vpnEnabled {
            onboarding.statusMessage = "Stopping outdated System Extension before upgrading…"
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.tunnelController.stopTunnel()
                self.requestSystemExtensionApproval()
            }
        } else {
            requestSystemExtensionApproval()
        }
    }

    public func requestSystemExtensionApproval() {
        guard !onboarding.isApprovalRequestInFlight else { return }
        onboarding.isApprovalRequestInFlight = true
        onboarding.installStep = .active
        onboarding.approvalStep = .active
        onboarding.vpnProfileStep = .pending
        onboarding.connectStep = .pending
        onboarding.statusMessage = "Submitting System Extension activation request…"

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.onboarding.isApprovalRequestInFlight = false }

            let result = await self.tunnelController.activateSystemExtension { [weak self] prompt in
                guard let self else { return }
                self.onboarding.installStep = .completed
                self.onboarding.approvalStep = .active
                self.onboarding.statusMessage = prompt
                self.logEvent(
                    kind: .security,
                    title: "Awaiting macOS Network Extension approval",
                    detail: prompt,
                    tone: .warn
                )
            }

            switch result {
            case .ready:
                self.onboarding.installStep = .completed
                self.onboarding.approvalStep = .completed
                self.onboarding.vpnProfileStep = .active
                self.onboarding.statusMessage = "System Extension approved — configuring VPN profile & host routes…"

                let managerResult = await self.tunnelController.checkOrPrepareManager()
                switch managerResult {
                case .ready:
                    self.onboarding.vpnProfileStep = .completed
                    self.onboarding.connectStep = .active
                    self.onboarding.statusMessage = "VPN profile ready — connecting tunnel (auto conflict-free routes)…"
                    self.lastEngineError = nil

                    let desiredRelayOnly = self.relayOnly
                    let desiredExitId = self.exitNodeId
                    let desiredSplitDns = self.splitDnsEnabled
                    let desiredCgnat = self.ipv4CgnatEnabled

                    if self.engineMode != .systemExtension {
                        if self.engineMode == .liveLocal {
                            try? await self.liveEngine.stop()
                        }
                        self.engineMode = .systemExtension
                        self.resetRuntimeState()
                        self.relayOnly = desiredRelayOnly
                        self.splitDnsEnabled = desiredSplitDns
                        self.ipv4CgnatEnabled = desiredCgnat
                        self.posture.interfaceName = self.settings.tunnel.defaultInterfaceName
                        self.posture.interfaceModeLabel = "\(self.settings.tunnel.defaultInterfaceName) (System Ext)"
                        self.posture.identitySeedPosture = "0700 Ext Container"
                        self.posture.loopGuardPosture = "Dynamic Excluded Routes"
                        self.posture.hubCapacitySummary = self.settings.hubCapacitySummary(mtuBytes: self.settings.tunnelMtuBytes())
                    }

                    self.logEvent(
                        kind: .security,
                        title: "MeshTunnelExtension approved",
                        detail: "System Extension active and VPN profile installed — starting tunnel automatically.",
                        tone: .ok
                    )

                    self.isExtensionToggleInFlight = true
                    do {
                        try await self.tunnelController.startTunnel(
                            relayOnly: desiredRelayOnly,
                            exitNodeId: desiredExitId,
                            splitDns: desiredSplitDns,
                            cgnatIpv4: desiredCgnat
                        )
                        self.isExtensionToggleInFlight = false
                        self.vpnEnabled = true
                        if self.extensionConnectionStatus == .connected
                            || self.tunnelController.currentConnectionStatus == .connected {
                            await self.pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
                            self.onboarding.connectStep = .completed
                            self.onboarding.statusMessage = "Connected ✓ — \(self.posture.interfaceName) active with conflict-free routes."
                            self.scheduleOnboardingDismissAfterConnect()
                        } else {
                            self.onboarding.statusMessage = "Starting tunnel (\(self.posture.interfaceName) · auto conflict-free routes)…"
                        }
                    } catch {
                        self.isExtensionToggleInFlight = false
                        self.onboarding.connectStep = .failed
                        self.onboarding.statusMessage = "VPN profile ready, but tunnel start failed: \(error.localizedDescription)"
                        self.lastEngineError = error.localizedDescription
                        self.logEvent(
                            kind: .security,
                            title: "Automatic tunnel start failed",
                            detail: error.localizedDescription,
                            tone: .error
                        )
                    }

                case .needsApproval(let reason):
                    self.onboarding.vpnProfileStep = .failed
                    self.onboarding.statusMessage = reason
                    self.lastEngineError = reason
                    self.logEvent(
                        kind: .security,
                        title: "VPN profile setup incomplete",
                        detail: reason,
                        tone: .warn
                    )
                }

            case .needsApproval(let reason):
                self.onboarding.approvalStep = .failed
                self.onboarding.statusMessage = reason
                self.logEvent(
                    kind: .security,
                    title: "System Extension approval needed",
                    detail: reason,
                    tone: .warn
                )
            }
        }
    }

    private func scheduleOnboardingDismissAfterConnect() {
        let delayNs = settings.telemetry.onboardingDismissDelayNanoseconds
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: delayNs)
            if self?.onboarding.isConnected == true {
                self?.onboarding.isSheetPresented = false
            }
        }
    }

    public func simulateExtensionApproval() {
        guard engineMode == .preview else { return }
        onboarding.installStep = .completed
        onboarding.approvalStep = .completed
        onboarding.vpnProfileStep = .completed
        onboarding.connectStep = .completed
        onboarding.statusMessage = "Connected ✓ — System Extension active and VPN profile installed (Demo)."
        logEvent(
            kind: .security,
            title: "MeshTunnelExtension approved",
            detail: "Simulated approval and tunnel connection completed in Demo Scenarios mode.",
            tone: .ok
        )
        let delayNs = settings.telemetry.onboardingDismissDelayNanoseconds
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: delayNs)
            self?.onboarding.isSheetPresented = false
        }
    }

    public func handleSystemWake() {
        switch engineMode {
        case .preview:
            applyScenario(.wake)
        case .liveLocal:
            enqueueLiveMutation(op: "notifyWake") { engine in
                try await engine.notifyWake()
            }
        case .systemExtension:
            enqueueExtensionMutation(op: "notifyWake") { controller in
                try await controller.notifyWake()
            }
        }
    }

    private func handleExtensionStatusChange(_ status: NEVPNStatus) {
        extensionConnectionStatus = status
        backgroundExtensionStatus = status
        guard engineMode == .systemExtension else { return }
        switch status {
        case .connected:
            vpnEnabled = true
            let wasOnboardingConnecting = onboarding.connectStep == .active
            enqueueOperation { [weak self] in
                guard let self else { return }
                await self.pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
                if wasOnboardingConnecting || self.onboarding.connectStep == .active {
                    self.onboarding.connectStep = .completed
                    self.onboarding.statusMessage = "Connected ✓ — \(self.posture.interfaceName) active with conflict-free routes."
                    self.scheduleOnboardingDismissAfterConnect()
                }
            }
        case .connecting, .reasserting:
            vpnEnabled = true
        case .disconnected, .disconnecting, .invalid:
            vpnEnabled = false
            detectedTunnelInterfaceName = nil
            posture.interfaceName = settings.tunnel.defaultInterfaceName
            posture.interfaceModeLabel = "\(settings.tunnel.defaultInterfaceName) (System Ext)"
        @unknown default:
            break
        }
    }

    public func logEvent(kind: EventKind, title: String, detail: String, tone: SemanticTone = .primary) {
        let entry = MeshLogEvent(
            timestamp: Self.currentTimestampString(),
            kind: kind,
            tone: tone,
            title: title,
            detail: detail.isEmpty ? title : detail
        )
        events.insert(entry, at: 0)
        let cap = settings.maxEventCount()
        if events.count > cap {
            events.removeLast(events.count - cap)
        }
    }

    // MARK: - Static URI Helpers (Backward-Compatible Forwarding)

    public nonisolated static func redactUriSecrets(_ raw: String) -> String {
        UriParser.redactUriSecrets(raw)
    }

    public nonisolated static func parsePairingUri(_ raw: String) -> ParsedPairingUri {
        UriParser.parsePairingUri(raw)
    }

    // MARK: - Polling & Async Operation Queue

    public func pollLiveBackendSnapshot() {
        guard heartbeatPollInFlightGeneration == nil else { return }
        let generation = pollGenerationCounter
        heartbeatPollInFlightGeneration = generation
        enqueueOperation { [weak self] in
            defer {
                if let self, self.heartbeatPollInFlightGeneration == generation {
                    self.heartbeatPollInFlightGeneration = nil
                }
            }
            await self?.pollLiveBackendSnapshotAsync(forceShareUri: false)
        }
    }

    public func pollLiveBackendSnapshotAsync(forceShareUri: Bool = false) async {
        guard engineMode == .liveLocal else { return }
        let needsShare = forceShareUri || liveShareUriCache == nil || lastLiveShareOptions != shareOptions
        let requestedOptions = shareOptions
        let requestedIdentity = focusedIdentityId
        do {
            let bundle = try await liveEngine.fetchPollBundle(
                identityId: requestedIdentity,
                shareOptions: requestedOptions,
                includeShareUri: needsShare
            )
            guard engineMode == .liveLocal else { return }
            if let idsJson = bundle.identitiesJson,
               let parsedIds = try? VpnSnapshotDecoder.decodeIdentities(idsJson),
               !parsedIds.identities.isEmpty {
                identities = parsedIds.identities
                if !identities.contains(where: { $0.id == focusedIdentityId }) {
                    focusedIdentityId = "default"
                }
            }
            if let share = bundle.shareUri {
                liveShareUriCache = share
                lastLiveShareOptions = requestedOptions
            }
            if let diag = bundle.diagnosticsText {
                liveDiagnosticsCache = diag
            }
            let snapshot = try VpnSnapshotDecoder.decode(bundle.snapshotJson)
            applyLiveSnapshot(snapshot)
        } catch {
            if engineMode == .liveLocal {
                lastEngineError = error.localizedDescription
            }
        }
    }

    public func pollSystemExtensionStatus() {
        guard heartbeatPollInFlightGeneration == nil else { return }
        let generation = pollGenerationCounter
        heartbeatPollInFlightGeneration = generation
        enqueueOperation { [weak self] in
            defer {
                if let self, self.heartbeatPollInFlightGeneration == generation {
                    self.heartbeatPollInFlightGeneration = nil
                }
            }
            await self?.pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: false)
        }
    }

    public func pollSystemExtensionStatusAsync(
        forceShareUri: Bool = false,
        surfaceSessionErrors: Bool = false
    ) async {
        guard engineMode == .systemExtension else { return }
        let needsShare = forceShareUri || liveShareUriCache == nil || lastLiveShareOptions != shareOptions
        let requestedOptions = shareOptions
        let extIdentityId = extensionIdentityIdParam
        do {
            let snapshotJson = try await tunnelController.requestSnapshotJson(identityId: extIdentityId)
            guard engineMode == .systemExtension else { return }
            let snapshot = try VpnSnapshotDecoder.decode(snapshotJson)
            if let idPayload = try? await tunnelController.requestIdentities(),
               engineMode == .systemExtension,
               !idPayload.identities.isEmpty {
                identities = idPayload.identities
                if !identities.contains(where: { $0.id == focusedIdentityId }) {
                    focusedIdentityId = "default"
                }
            }
            if needsShare, let uri = try? await tunnelController.requestShareUri(
                options: requestedOptions,
                identityId: extIdentityId
            ) {
                guard engineMode == .systemExtension else { return }
                liveShareUriCache = uri
                lastLiveShareOptions = requestedOptions
            }
            if let diag = try? await tunnelController.requestDiagnosticsText(identityId: extIdentityId) {
                guard engineMode == .systemExtension else { return }
                liveDiagnosticsCache = diag
            }
            if detectedTunnelInfo == nil || detectedTunnelInterfaceName == nil || forceShareUri {
                if let info = try? await tunnelController.requestTunnelInfo() {
                    guard engineMode == .systemExtension else { return }
                    detectedTunnelInfo = info
                    if let iface = info.interfaceName, !iface.isEmpty {
                        detectedTunnelInterfaceName = iface
                    }
                }
            }
            guard engineMode == .systemExtension else { return }
            if let activeDevice = activeHwkeyDevice, vpnEnabled {
                let custody = hardwareKeyCustody
                let stillPresent = await Task.detached(priority: .utility) {
                    custody.enumerateAttachedKeys().contains { activeDevice.matchesRemoval($0) }
                }.value
                if !stillPresent {
                    handleHardwareKeyDetached()
                    return
                }
                try? await tunnelController.sendHwkeyKeepalive()
            }
            applyLiveSnapshot(snapshot)
            updateStaleExtensionNotice(snapshotVersion: snapshot.version)
        } catch {
            if surfaceSessionErrors && engineMode == .systemExtension {
                lastEngineError = error.localizedDescription
            }
        }
    }

    private func refreshShareUriAsync() async {
        let requestedOptions = shareOptions
        switch engineMode {
        case .liveLocal:
            let targetIdentity = focusedIdentityId
            if let uri = try? await liveEngine.shareUri(options: requestedOptions, identityId: targetIdentity),
               engineMode == .liveLocal {
                liveShareUriCache = uri
                lastLiveShareOptions = requestedOptions
                localIdentity.defaultShareUri = uri
            }
        case .systemExtension:
            let extIdentityId = extensionIdentityIdParam
            do {
                let uri = try await tunnelController.requestShareUri(
                    options: requestedOptions,
                    identityId: extIdentityId
                )
                guard engineMode == .systemExtension else { return }
                liveShareUriCache = uri
                lastLiveShareOptions = requestedOptions
                localIdentity.defaultShareUri = uri
            } catch {
                if engineMode == .systemExtension {
                    lastEngineError = error.localizedDescription
                }
            }
        case .preview:
            break
        }
    }

    private func updateStaleExtensionNotice(snapshotVersion: String?) {
        guard engineMode == .systemExtension else {
            staleExtensionNotice = nil
            return
        }
        let hostVersions = hostAppVersionsProvider()
        let appShort = Self.sanitizedVersionToken(hostVersions.shortVersion) ?? settings.bundle.versionString
        let appBuild = Self.sanitizedVersionToken(hostVersions.bundleVersion)
        let notice = Self.detectStaleExtension(
            appShortVersion: appShort,
            appBundleVersion: appBuild,
            extensionSnapshotVersion: snapshotVersion,
            tunnelInfo: detectedTunnelInfo
        )
        let previous = staleExtensionNotice
        staleExtensionNotice = notice
        if let notice, previous != notice {
            logEvent(
                kind: .security,
                title: "System Extension upgrade available",
                detail: notice.summary,
                tone: .warn
            )
        }
    }

    private nonisolated static func sanitizedVersionToken(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              !trimmed.contains("$(")
        else {
            return nil
        }
        return trimmed
    }

    private nonisolated static func formatVersionLabel(short: String, build: String?) -> String {
        if let build, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    /// Pure version-mismatch detector comparing the host app's marketing/build versions against
    /// the running `MeshTunnelExtension` snapshot & `get_tunnel_info` metadata.
    public nonisolated static func detectStaleExtension(
        appShortVersion: String,
        appBundleVersion: String?,
        extensionSnapshotVersion: String?,
        tunnelInfo: TunnelRuntimeInfo?
    ) -> StaleExtensionNotice? {
        guard let expectedShort = sanitizedVersionToken(appShortVersion) else {
            return nil
        }
        let expectedBuild = sanitizedVersionToken(appBundleVersion)
        let runningShort = sanitizedVersionToken(tunnelInfo?.shortVersion)
            ?? sanitizedVersionToken(extensionSnapshotVersion)
        let runningBuild = sanitizedVersionToken(tunnelInfo?.bundleVersion)

        let expectedLabel = formatVersionLabel(short: expectedShort, build: expectedBuild)

        if let runningShort, runningShort != expectedShort {
            let runningLabel = formatVersionLabel(short: runningShort, build: runningBuild)
            return StaleExtensionNotice(
                runningLabel: runningLabel,
                expectedLabel: expectedLabel,
                summary: "Running MeshTunnelExtension \(runningLabel) is older than this app (\(expectedLabel)). Upgrade to keep QUIC UDP cover and routes in sync."
            )
        }

        if let expectedBuild, tunnelInfo != nil {
            if let runningBuild, runningBuild != expectedBuild {
                let runningLabel = formatVersionLabel(short: runningShort ?? expectedShort, build: runningBuild)
                return StaleExtensionNotice(
                    runningLabel: runningLabel,
                    expectedLabel: expectedLabel,
                    summary: "Running MeshTunnelExtension \(runningLabel) does not match this app build (\(expectedLabel)). Upgrade to activate the latest extension."
                )
            }
            let isStampedTimestampBuild = expectedBuild.count >= 8 && expectedBuild.allSatisfy(\.isNumber)
            if runningBuild == nil && isStampedTimestampBuild {
                let runningLabel = runningShort ?? expectedShort
                return StaleExtensionNotice(
                    runningLabel: runningLabel,
                    expectedLabel: expectedLabel,
                    summary: "Running MeshTunnelExtension \(runningLabel) predates build \(expectedBuild). Upgrade to activate the latest extension."
                )
            }
        }

        return nil
    }

    private func applyLiveSnapshot(_ snap: VpnCoreSnapshot) {
        let mapped = SnapshotMapper.map(snap, defaultShareUri: liveShareUriCache ?? "")
        let extensionTransitioning = engineMode == .systemExtension && (
            isExtensionToggleInFlight
            || extensionConnectionStatus == .connecting
            || extensionConnectionStatus == .disconnecting
            || extensionConnectionStatus == .reasserting
        )
        let hubRunning = identities.isEmpty ? mapped.running : identities.contains(where: \.running)
        if !extensionTransitioning {
            vpnEnabled = hubRunning
        }
        relayOnly = mapped.relayOnly
        communityRelaysEnabled = mapped.communityRelaysEnabled
        splitDnsEnabled = mapped.splitDnsEnabled
        ipv4CgnatEnabled = mapped.cgnatIpv4Enabled
        inboundPairingAllowed = mapped.inboundPairingAllowed
        revokedPeersCount = mapped.revokedPeersCount
        uptimeSeconds = mapped.uptimeSeconds
        rekeySecondsRemaining = mapped.rekeySecondsRemaining
        totalRekeys = mapped.totalRekeys
        dnsRefreshSecondsRemaining = mapped.dnsRefreshSecondsRemaining
        downMbps = mapped.downMbps
        upMbps = mapped.upMbps
        spoofDrops = mapped.spoofDrops
        dnsQueriesAnswered = mapped.dnsQueriesAnswered
        duplicatePeerDetections = mapped.duplicatePeerDetections
        nonIpDropsTotal = mapped.nonIpDropsTotal
        configuredUdpRelays = mapped.configuredUdpRelays
        configuredTcpRelays = mapped.configuredTcpRelays
        healthyRelaysCount = mapped.healthyRelaysCount
        relaysTotal = mapped.relaysTotal
        underlayExcludedIps = mapped.underlayExcludedIps
        localListenAddress = mapped.localListenAddress

        posture.mtuBytes = mapped.mtuBytes
        posture.hubCapacitySummary = settings.hubCapacitySummary(mtuBytes: mapped.mtuBytes)
        posture.overlaySubnet = mapped.overlaySubnet
        posture.cgnatSubnet = mapped.cgnatSubnet
        posture.overlayIpv6PrefixCidr = mapped.overlayIpv6PrefixCidr
        posture.overlayIpv6ShiftReason = mapped.overlayIpv6ShiftReason
        posture.cgnatIpv4ShiftReason = mapped.cgnatIpv4ShiftReason
        posture.addressSpaceProbeSource = mapped.addressSpaceProbeSource
        posture.addressSpaceConflicts = mapped.addressSpaceConflicts
        posture.dnsServersSummary = mapped.dnsServersSummary
        if engineMode == .liveLocal {
            posture.interfaceName = settings.tunnel.defaultInterfaceName
            if let summary = localListenSummary {
                posture.interfaceModeLabel = "In-Process · \(summary)"
                posture.loopGuardPosture = "In-Process UDP Socket (\(localListenAddress))"
            } else {
                posture.interfaceModeLabel = "In-Process (ncmesh-vpn-core)"
                posture.loopGuardPosture = "In-Process UDP Socket"
            }
            posture.identitySeedPosture = isKeychainSeedProtected
                ? "Keychain (ThisDeviceOnly)"
                : "0600 State Dir"
        } else if engineMode == .systemExtension {
            let resolvedInterface = detectedTunnelInterfaceName ?? settings.tunnel.defaultInterfaceName
            posture.interfaceName = resolvedInterface
            posture.interfaceModeLabel = "\(resolvedInterface) (System Ext)"
            posture.identitySeedPosture = "0700 Ext Container"
            let count = mapped.underlayExcludedIps.count
            posture.loopGuardPosture = count > 0
                ? "Dynamic Excluded Routes (\(count) underlay IPs)"
                : "Dynamic Excluded Routes"
        }

        localIdentity = mapped.localIdentity
        capacity = mapped.capacity
        peers = mapped.peers
        dnsBindings = mapped.dnsBindings
        exitNodeId = mapped.exitNodeId
        relays = mapped.relays
        events = mapped.events

        if let current = selectedPeerId, !peers.contains(where: { $0.id == current }) {
            selectedPeerId = peers.first?.id
        } else if selectedPeerId == nil {
            selectedPeerId = peers.first?.id
        }
    }

    // MARK: - Private Operation Helpers

    @discardableResult
    private func enqueueOperation(_ work: @escaping @MainActor () async -> Void) -> Task<Void, Never> {
        let previous = operationChain
        let next = Task { @MainActor in
            await previous?.value
            await work()
        }
        operationChain = next
        return next
    }

    private func enqueueLiveMutation(
        op: String,
        refreshShareUri: Bool = false,
        onSuccess: (@MainActor () -> Void)? = nil,
        rollback: (@MainActor () -> Void)? = nil,
        _ work: @escaping @Sendable (LiveEngineActor) async throws -> Void
    ) {
        let engine = liveEngine
        enqueueOperation { [weak self] in
            guard let self, self.engineMode == .liveLocal else { return }
            do {
                try await work(engine)
                self.lastEngineError = nil
                onSuccess?()
                await self.pollLiveBackendSnapshotAsync(forceShareUri: refreshShareUri)
            } catch {
                rollback?()
                let detail = error.localizedDescription
                self.lastEngineError = detail
                self.logEvent(kind: .security, title: Self.friendlyMutationErrorTitle(op), detail: detail, tone: .error)
            }
        }
    }

    private func enqueueExtensionMutation(
        op: String,
        refreshShareUri: Bool = false,
        onSuccess: (@MainActor () -> Void)? = nil,
        rollback: (@MainActor () -> Void)? = nil,
        _ work: @escaping @MainActor (TunnelController) async throws -> Void
    ) {
        enqueueOperation { [weak self] in
            guard let self, self.engineMode == .systemExtension else { return }
            do {
                try await work(self.tunnelController)
                self.lastEngineError = nil
                onSuccess?()
                await self.pollSystemExtensionStatusAsync(forceShareUri: refreshShareUri, surfaceSessionErrors: false)
            } catch {
                rollback?()
                let detail = error.localizedDescription
                self.lastEngineError = detail
                self.logEvent(kind: .security, title: Self.friendlyMutationErrorTitle(op), detail: detail, tone: .error)
            }
        }
    }

    private func peerIndex(for identifier: String) -> Int? {
        peers.firstIndex(where: { $0.id == identifier || $0.nodeIdHex == identifier || $0.slug == identifier })
    }

    private func resolvePeer(_ identifier: String) -> PeerItem? {
        peerIndex(for: identifier).map { peers[$0] }
    }

    private func syncDerivedPreviewCounts() {
        totalRekeys = peers.reduce(UInt64(0)) { $0 &+ $1.rekeysTotal }
        configuredUdpRelays = relays.filter { $0.proto == .udp }.count
        configuredTcpRelays = relays.filter { $0.proto == .tcp }.count
        healthyRelaysCount = relays.filter { $0.health == .healthy }.count
        relaysTotal = relays.count
    }

    private static func friendlyMutationErrorTitle(_ op: String) -> String {
        switch op {
        case "addRelay": return "Could not add relay"
        case "removeRelay": return "Could not remove relay"
        case "restoreDefaultRelays": return "Could not restore default relays"
        case "setRelayOnly": return "Could not update relay-only mode"
        case "setCommunityRelaysEnabled": return "Could not update community relays"
        case "setExitNode": return "Could not update exit node"
        case "setPeerExitAllowed": return "Could not update exit permission"
        case "setSplitDns": return "Could not update split DNS"
        case "setCgnatIpv4": return "Could not update IPv4 CGNAT map"
        case "setInboundPairingAllowed": return "Could not update pairing lock"
        case "reprobePeer": return "Could not re-probe peer"
        case "renamePeer": return "Could not rename peer"
        case "bindDnsName": return "Could not bind *.mesh DNS name"
        case "unbindDnsName": return "Could not remove *.mesh DNS name"
        case "disconnectPeer": return "Could not disconnect peer"
        case "removePeer": return "Could not unpair peer"
        case "pingPeer": return "Could not ping peer"
        case "notifyWake": return "Wake recovery failed"
        case "createLocalIdentity": return "Could not create local identity"
        case "startLocalIdentity": return "Could not start local identity"
        case "stopLocalIdentity": return "Could not stop local identity"
        case "deleteLocalIdentity": return "Could not delete local identity"
        default: return "VPN action failed"
        }
    }

    private static func currentTimestampString() -> String {
        timestampFormatter.string(from: Date())
    }

    // MARK: - Local Loopback MCP Server Controls

    /// Ready-to-paste JSON snippet configuring an MCP client (Claude Desktop, Cursor, etc.) to
    /// talk to the running `ncmesh.app` via its built-in `--mcp-stdio` bridge without hardcoding tokens.
    public var localMcpStdioConfigJson: String {
        let commandPath: String = {
            if let exe = Bundle.main.executablePath,
               exe.contains(".app/Contents/MacOS/") {
                return exe
            }
            return "/Applications/ncmesh.app/Contents/MacOS/NcmeshApp"
        }()
        let payload: [String: Any] = [
            "mcpServers": [
                "ncmesh": [
                    "command": commandPath,
                    "args": ["--mcp-stdio"]
                ]
            ]
        ]
        if let data = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ),
           let json = String(data: data, encoding: .utf8) {
            return json
        }
        return #"{"mcpServers":{"ncmesh":{"command":"/Applications/ncmesh.app/Contents/MacOS/NcmeshApp","args":["--mcp-stdio"]}}}"#
    }

    /// Location of the `0600` loopback MCP discovery file when running.
    public var localMcpDiscoveryFileURL: URL? {
        localMcpServer?.discoveryFileURL
    }

    /// Starts or stops the built-in loopback-only MCP Streamable HTTP server (`127.0.0.1:<port>/mcp/<token>`).
    public func setLocalMcpEnabled(_ enabled: Bool, preferredPort: UInt16? = nil) {
        if persistLocalMcpPreference {
            UserDefaults.standard.set(enabled, forKey: Self.localMcpEnabledDefaultsKey)
        }
        if enabled {
            if let existing = localMcpServer, existing.isRunning {
                localMcpEnabled = true
                localMcpEndpointURL = existing.endpointURLString
                localMcpMaskedEndpoint = existing.maskedEndpointDisplay
                localMcpError = nil
                return
            }
            let bridge = VpnStoreMcpBridge(store: self)
            let server = LocalMcpServer(
                settings: settings,
                handler: bridge,
                discoveryFileURL: settings.localMcpDiscoveryFileURL()
            )
            do {
                let port = try server.start(preferredPort: preferredPort)
                localMcpServer = server
                localMcpEnabled = true
                localMcpEndpointURL = server.endpointURLString
                localMcpMaskedEndpoint = server.maskedEndpointDisplay
                localMcpError = nil
                logEvent(
                    kind: .security,
                    title: "Local Agent MCP server listening",
                    detail: "Loopback 127.0.0.1:\(port)\(settings.localMcp.pathPrefix)/•••• (token-gated, Origin rejected).",
                    tone: .ok
                )
            } catch {
                localMcpServer = nil
                localMcpEnabled = false
                localMcpEndpointURL = nil
                localMcpMaskedEndpoint = nil
                localMcpError = error.localizedDescription
            }
        } else {
            stopLocalMcpServerInternal()
            logEvent(
                kind: .security,
                title: "Local Agent MCP server stopped",
                detail: "Loopback MCP listener closed and capability token cleared.",
                tone: .neutral
            )
        }
    }

    /// Immediately rotates the 128-bit capability token for the running loopback MCP server.
    public func rotateLocalMcpToken() {
        guard let server = localMcpServer, server.isRunning else { return }
        do {
            _ = try server.rotateToken()
            localMcpEndpointURL = server.endpointURLString
            localMcpMaskedEndpoint = server.maskedEndpointDisplay
            localMcpError = nil
            logEvent(
                kind: .security,
                title: "Rotated local MCP capability token",
                detail: "Previous MCP URL invalidated immediately.",
                tone: .ok
            )
        } catch {
            localMcpError = error.localizedDescription
        }
    }

    private func stopLocalMcpServerInternal() {
        localMcpServer?.stop()
        localMcpServer = nil
        localMcpEnabled = false
        localMcpEndpointURL = nil
        localMcpMaskedEndpoint = nil
    }

    private func fetchFreshIdentitiesPayload() async throws -> HubIdentitiesPayload {
        switch engineMode {
        case .liveLocal:
            let raw = try await liveEngine.identitiesJson()
            return try VpnSnapshotDecoder.decodeIdentities(raw)
        case .systemExtension:
            return try await tunnelController.requestIdentities()
        case .preview:
            let running = identities.filter(\.running)
            return HubIdentitiesPayload(
                identities: identities,
                activeLocalIpv6Addrs: running.map(\.overlayIpv6).filter { !$0.isEmpty },
                activeLocalIpv4Addrs: running.map(\.cgnatIpv4).filter { !$0.isEmpty }
            )
        }
    }

    private func buildSystemExitStatusDict(from items: [LocalIdentitySummary]) -> [String: Any] {
        var activeExits: [(identityId: String, peerId: String, peerName: String)] = []
        for item in items where item.running {
            if let exitId = item.exitNodeId, !exitId.isEmpty {
                let peerName = item.exitDisplayName ?? String(exitId.prefix(8))
                activeExits.append((item.id, exitId, peerName))
            }
        }

        let stateStr: String
        let owningIdentity: Any
        let peerId: Any
        let peerName: Any
        let conflicting: [String]

        switch activeExits.count {
        case 0:
            stateStr = "none"
            owningIdentity = NSNull()
            peerId = NSNull()
            peerName = NSNull()
            conflicting = []
        case 1:
            let only = activeExits[0]
            stateStr = "active"
            owningIdentity = only.identityId
            peerId = only.peerId
            peerName = only.peerName
            conflicting = []
        default:
            if let def = activeExits.first(where: { $0.identityId == "default" }) {
                stateStr = "default_precedence"
                owningIdentity = "default"
                peerId = def.peerId
                peerName = def.peerName
                conflicting = activeExits.filter { $0.identityId != "default" }.map(\.identityId)
            } else {
                stateStr = "ambiguous"
                owningIdentity = NSNull()
                peerId = NSNull()
                peerName = NSNull()
                conflicting = activeExits.map(\.identityId)
            }
        }

        let activeExitRows: [[String: Any]] = activeExits.map { entry in
            [
                "identity": entry.identityId,
                "peer_id": entry.peerId,
                "peer_name": entry.peerName
            ]
        }

        return [
            "state": stateStr,
            "owning_identity": owningIdentity,
            "peer_id": peerId,
            "peer_name": peerName,
            "conflicting_identities": conflicting,
            "active_exits": activeExitRows
        ]
    }

    private func buildUnifiedIdentityListDict(payload: HubIdentitiesPayload) -> [String: Any] {
        let rows: [[String: Any]] = payload.identities.map { item in
            [
                "id": item.id,
                "kind": item.kind,
                "generation": item.generation,
                "ephemeral": item.ephemeral,
                "running": item.running,
                "relay_only": item.relayOnly,
                "community_relays_enabled": item.communityRelaysEnabled,
                "split_dns_enabled": item.splitDnsEnabled,
                "inbound_pairing_allowed": item.inboundPairingAllowed,
                "exit_node_id": item.exitNodeId.map { $0 as Any } ?? NSNull(),
                "exit_node_name": item.exitNodeName.map { $0 as Any } ?? NSNull(),
                "node_id": item.nodeId,
                "short_id": item.shortId,
                "overlay_ipv6": item.overlayIpv6,
                "cgnat_ipv4": item.cgnatIpv4,
                "peers_online": item.peersOnline,
                "peers_total": item.peersTotal,
                "rx_mbps": item.rxMbps,
                "tx_mbps": item.txMbps,
                "dns_bindings_count": item.dnsBindingsCount
            ]
        }
        return [
            "focused_identity": focusedIdentityId,
            "system_exit": buildSystemExitStatusDict(from: payload.identities),
            "identities": rows,
            "active_local_ipv6_addrs": payload.activeLocalIpv6Addrs,
            "active_local_ipv4_addrs": payload.activeLocalIpv4Addrs
        ]
    }

    /// Dispatches a live MCP tool invocation from `LocalMcpServer` directly against the active backend.
    internal func executeLocalMcpTool(name: String, argumentsJsonData: Data) async -> LocalMcpToolResult {
        let args = ((try? JSONSerialization.jsonObject(with: argumentsJsonData)) as? [String: Any]) ?? [:]
        let targetId: String = {
            if let raw = (args["identity"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !raw.isEmpty {
                return raw
            }
            return focusedIdentityId
        }()

        do {
            switch name {
            case "identity_list":
                let payload = try await fetchFreshIdentitiesPayload()
                return LocalMcpToolResult.json(buildUnifiedIdentityListDict(payload: payload))

            case "identity_create":
                guard let idName = (args["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !idName.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'name' argument.", isError: true)
                }
                let ephemeral = (args["ephemeral"] as? Bool) ?? false
                let autoStart = (args["auto_start"] as? Bool) ?? true
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.createIdentity(id: idName, ephemeral: ephemeral, autoStart: autoStart)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.createIdentity(id: idName, ephemeral: ephemeral, autoStart: autoStart)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot create real identities in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": idName, "ephemeral": ephemeral, "auto_start": autoStart])

            case "identity_start":
                guard let idName = (args["identity"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !idName.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'identity' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.startIdentity(id: idName)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.startIdentity(id: idName)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot start real identities in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": idName, "running": true])

            case "identity_stop":
                guard let idName = (args["identity"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !idName.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'identity' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.stopIdentity(id: idName)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.stopIdentity(id: idName)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot stop real identities in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": idName, "running": false])

            case "identity_delete":
                guard let idName = (args["identity"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !idName.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'identity' argument.", isError: true)
                }
                guard idName != "default" else {
                    return LocalMcpToolResult(text: "The primary 'default' identity cannot be deleted.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.deleteIdentity(id: idName)
                    if focusedIdentityId == idName { focusedIdentityId = "default" }
                    await pollLiveBackendSnapshotAsync(forceShareUri: true)
                case .systemExtension:
                    try await tunnelController.deleteIdentity(id: idName)
                    if focusedIdentityId == idName { focusedIdentityId = "default" }
                    await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot delete real identities in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "deleted": idName])

            case "mesh_status":
                switch engineMode {
                case .liveLocal:
                    let json = try await liveEngine.snapshotJson(identityId: targetId)
                    return LocalMcpToolResult(text: json, isError: false)
                case .systemExtension:
                    let json = try await tunnelController.requestSnapshotJson(identityId: targetId)
                    return LocalMcpToolResult(text: json, isError: false)
                case .preview:
                    return LocalMcpToolResult.json([
                        "mode": "preview",
                        "focused_identity": focusedIdentityId,
                        "peers_online": onlinePeers.count,
                        "peers_total": peers.count
                    ])
                }

            case "mesh_diagnostics":
                switch engineMode {
                case .liveLocal:
                    let text = try await liveEngine.diagnosticsText(identityId: targetId)
                    return LocalMcpToolResult(text: text, isError: false)
                case .systemExtension:
                    let text = try await tunnelController.requestDiagnosticsText(identityId: targetId)
                    return LocalMcpToolResult(text: text, isError: false)
                case .preview:
                    return LocalMcpToolResult(text: diagnosticsBundle, isError: false)
                }

            case "mesh_pair_uri":
                guard let uri = (args["uri"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !uri.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'uri' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.pairUri(uri, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.pairUri(uri, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot pair real peers in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "redacted_uri": Self.redactUriSecrets(uri)])

            case "mesh_share_uri":
                let options = ShareUriOptions(
                    permanentPrivate: (args["permanent_private"] as? Bool) ?? true,
                    embedOperatorRelays: (args["include_relays"] as? Bool) ?? true,
                    includeDirectLanHint: (args["include_direct"] as? Bool) ?? false
                )
                let uri: String
                switch engineMode {
                case .liveLocal:
                    uri = try await liveEngine.shareUri(options: options, identityId: targetId)
                case .systemExtension:
                    uri = try await tunnelController.requestShareUri(options: options, identityId: targetId)
                case .preview:
                    uri = generatedShareUri
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "uri": uri])

            case "mesh_unpair":
                guard let peer = (args["peer"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !peer.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'peer' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.removePeer(peerNodeIdHex: peer, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.removePeer(peerId: peer, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot unpair real peers in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "removed_peer": peer])

            case "mesh_rename_peer":
                guard let peer = (args["peer"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      let newName = (args["new_name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !peer.isEmpty, !newName.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'peer' or 'new_name' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.renamePeer(peerNodeIdHex: peer, newName: newName, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.renamePeer(peerId: peer, newName: newName, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot rename real peers in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "peer": peer, "new_name": newName])

            case "mesh_ping_peer":
                guard let peer = (args["peer"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !peer.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'peer' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.pingPeer(peerNodeIdHex: peer, identityId: targetId)
                case .systemExtension:
                    try await tunnelController.pingPeer(peerId: peer, identityId: targetId)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot ping real peers in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "peer": peer])

            case "mesh_reprobe_peer":
                guard let peer = (args["peer"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !peer.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'peer' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.reprobePeer(peerNodeIdHex: peer, identityId: targetId)
                case .systemExtension:
                    try await tunnelController.reprobePeer(peerId: peer, identityId: targetId)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot re-probe real peers in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "peer": peer])

            case "mesh_add_relay":
                guard let address = (args["address"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !address.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'address' argument.", isError: true)
                }
                let isTcp = (args["is_tcp"] as? Bool) ?? false
                let proto: RelayProtocol = isTcp ? .tcp : .udp
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.addRelay(address: address, proto: proto, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: true)
                case .systemExtension:
                    try await tunnelController.addRelay(address: address, proto: proto, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot add relays in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "address": address, "is_tcp": isTcp])

            case "mesh_remove_relay":
                guard let address = (args["address"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !address.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'address' argument.", isError: true)
                }
                let isTcp = (args["is_tcp"] as? Bool) ?? false
                let proto: RelayProtocol = isTcp ? .tcp : .udp
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.removeRelay(address: address, proto: proto, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: true)
                case .systemExtension:
                    try await tunnelController.removeRelay(address: address, proto: proto, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot remove relays in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "address": address, "is_tcp": isTcp])

            case "mesh_set_relay_only":
                guard let enabled = args["enabled"] as? Bool else {
                    return LocalMcpToolResult(text: "Missing required boolean 'enabled' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.setRelayOnly(enabled, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: true)
                case .systemExtension:
                    try await tunnelController.setRelayOnly(enabled, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot change relay-only in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "relay_only": enabled])

            case "mesh_set_community_relays_enabled":
                guard let enabled = args["enabled"] as? Bool else {
                    return LocalMcpToolResult(text: "Missing required boolean 'enabled' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.setCommunityRelaysEnabled(enabled, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.setCommunityRelaysEnabled(enabled, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot change community relays in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "community_relays_enabled": enabled])

            case "mesh_set_exit_node":
                let rawPeer = (args["peer"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                let peer: String? = (rawPeer?.isEmpty == false) ? rawPeer : nil
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.setExitNode(peer, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.setExitNode(peer, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot change exit node in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "exit_node": peer.map { $0 as Any } ?? NSNull()])

            case "mesh_set_peer_exit_allowed":
                let rawPeerId = ((args["peer_id"] as? String) ?? (args["peer"] as? String))?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard let peerId = rawPeerId, !peerId.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'peer_id' argument.", isError: true)
                }
                guard let allowed = args["allowed"] as? Bool else {
                    return LocalMcpToolResult(text: "Missing required boolean 'allowed' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.setPeerExitAllowed(peerNodeIdHex: peerId, allowed: allowed, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.setPeerExitAllowed(peerId: peerId, allowed: allowed, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot change exit permission in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "peer_id": peerId, "allowed": allowed])

            case "mesh_system_exit_status":
                let payload = try await fetchFreshIdentitiesPayload()
                return LocalMcpToolResult.json(buildSystemExitStatusDict(from: payload.identities))

            case "mesh_clear_system_exit":
                let payload = try await fetchFreshIdentitiesPayload()
                let idsWithExit = payload.identities
                    .filter { !($0.exitNodeId?.isEmpty ?? true) }
                    .map(\.id)
                switch engineMode {
                case .liveLocal:
                    for id in idsWithExit {
                        try await liveEngine.setExitNode(nil, identityId: id)
                    }
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    for id in idsWithExit {
                        let extId: String? = (id == "default") ? nil : id
                        try await tunnelController.setExitNode(nil, identityId: extId)
                    }
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    exitNodeId = nil
                }
                return LocalMcpToolResult.json(["ok": true, "cleared_identities": idsWithExit])

            case "mesh_pair_local":
                guard let idA = (args["a"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      let idB = (args["b"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !idA.isEmpty, !idB.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'a' or 'b' identity argument.", isError: true)
                }
                guard idA != idB else {
                    return LocalMcpToolResult(text: "Cannot pair an identity with itself ('\(idA)').", isError: true)
                }
                let localPairOptions = ShareUriOptions(
                    permanentPrivate: true,
                    embedOperatorRelays: true,
                    includeDirectLanHint: true
                )
                switch engineMode {
                case .liveLocal:
                    let uriA = try await liveEngine.shareUri(options: localPairOptions, identityId: idA)
                    let uriB = try await liveEngine.shareUri(options: localPairOptions, identityId: idB)
                    try await liveEngine.pairUri(uriA, identityId: idB)
                    try await liveEngine.pairUri(uriB, identityId: idA)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    let paramA: String? = (idA == "default") ? nil : idA
                    let paramB: String? = (idB == "default") ? nil : idB
                    let uriA = try await tunnelController.requestShareUri(options: localPairOptions, identityId: paramA)
                    let uriB = try await tunnelController.requestShareUri(options: localPairOptions, identityId: paramB)
                    try await tunnelController.pairUri(uriA, identityId: paramB)
                    try await tunnelController.pairUri(uriB, identityId: paramA)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot pair local identities in Demo Scenarios mode.", isError: true)
                }
                // Never include either private ncmesh:// URI in tool output.
                return LocalMcpToolResult.json(["ok": true, "a": idA, "b": idB, "paired": true])

            case "mesh_disconnect_peer":
                let rawPeerId = ((args["peer_id"] as? String) ?? (args["peer"] as? String))?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard let peerId = rawPeerId, !peerId.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'peer_id' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.disconnectPeer(peerNodeIdHex: peerId, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.disconnectPeer(peerId: peerId, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot disconnect real peers in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "peer_id": peerId, "disconnected": true])

            case "mesh_set_inbound_pairing_allowed":
                guard let allowed = args["allowed"] as? Bool else {
                    return LocalMcpToolResult(text: "Missing required boolean 'allowed' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.setInboundPairingAllowed(allowed, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.setInboundPairingAllowed(allowed, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot change inbound pairing lock in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "inbound_pairing_allowed": allowed])

            case "dns_list":
                switch engineMode {
                case .liveLocal:
                    let json = try await liveEngine.snapshotJson(identityId: targetId)
                    let snap = try VpnSnapshotDecoder.decode(json)
                    let bindings = snap.dnsBindings.map { b -> [String: Any] in
                        [
                            "label": b.label,
                            "fqdn": b.fqdn,
                            "node_id": b.nodeId,
                            "overlay_ipv6": b.overlayIpv6,
                            "cgnat_ipv4": b.cgnatIpv4
                        ]
                    }
                    return LocalMcpToolResult.json(["identity": targetId, "dns_bindings": bindings])
                case .systemExtension:
                    let json = try await tunnelController.requestSnapshotJson(identityId: targetId)
                    let snap = try VpnSnapshotDecoder.decode(json)
                    let bindings = snap.dnsBindings.map { b -> [String: Any] in
                        [
                            "label": b.label,
                            "fqdn": b.fqdn,
                            "node_id": b.nodeId,
                            "overlay_ipv6": b.overlayIpv6,
                            "cgnat_ipv4": b.cgnatIpv4
                        ]
                    }
                    return LocalMcpToolResult.json(["identity": targetId, "dns_bindings": bindings])
                case .preview:
                    let bindings = dnsBindings.map { b -> [String: Any] in
                        ["label": b.label, "fqdn": b.fqdn, "node_id": b.nodeIdHex, "overlay_ipv6": b.overlayIpv6, "cgnat_ipv4": b.cgnatIpv4]
                    }
                    return LocalMcpToolResult.json(["identity": targetId, "dns_bindings": bindings])
                }

            case "dns_bind":
                guard let label = (args["label"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      let peer = (args["peer"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !label.isEmpty, !peer.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'label' or 'peer' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.bindDnsName(label: label, peerNodeIdHex: peer, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.bindDnsName(label: label, peerId: peer, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot bind real DNS names in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "label": label, "peer": peer])

            case "dns_unbind":
                guard let label = (args["label"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !label.isEmpty else {
                    return LocalMcpToolResult(text: "Missing required 'label' argument.", isError: true)
                }
                switch engineMode {
                case .liveLocal:
                    try await liveEngine.unbindDnsName(label: label, identityId: targetId)
                    await pollLiveBackendSnapshotAsync(forceShareUri: false)
                case .systemExtension:
                    try await tunnelController.unbindDnsName(label: label, identityId: targetId)
                    await pollSystemExtensionStatusAsync(forceShareUri: false, surfaceSessionErrors: true)
                case .preview:
                    return LocalMcpToolResult(text: "Cannot unbind real DNS names in Demo Scenarios mode.", isError: true)
                }
                return LocalMcpToolResult.json(["ok": true, "identity": targetId, "unbound": label])

            default:
                return LocalMcpToolResult(text: "Unknown tool: \(name)", isError: true)
            }
        } catch {
            return LocalMcpToolResult(text: error.localizedDescription, isError: true)
        }
    }

    internal func listLocalMcpResources() -> [LocalMcpResource] {
        [
            LocalMcpResource(
                uri: "ncmesh://identities",
                name: "Local Identities",
                description: "Simultaneous local ncmesh identities, overlay addresses, and running status.",
                mimeType: "application/json"
            ),
            LocalMcpResource(
                uri: "ncmesh://status",
                name: "Focused Identity Status",
                description: "Live JSON snapshot for the currently focused identity.",
                mimeType: "application/json"
            ),
            LocalMcpResource(
                uri: "ncmesh://diagnostics",
                name: "Redacted Diagnostics",
                description: "Redacted diagnostics bundle (never exposes seeds or ?query secrets).",
                mimeType: "text/plain"
            )
        ]
    }

    internal func readLocalMcpResource(uri: String) async -> LocalMcpResourceContent? {
        switch uri {
        case "ncmesh://identities":
            let res = await executeLocalMcpTool(name: "identity_list", argumentsJsonData: Data("{}".utf8))
            return LocalMcpResourceContent(uri: uri, mimeType: "application/json", text: res.text)
        case "ncmesh://status":
            let res = await executeLocalMcpTool(name: "mesh_status", argumentsJsonData: Data("{}".utf8))
            return LocalMcpResourceContent(uri: uri, mimeType: "application/json", text: res.text)
        case "ncmesh://diagnostics":
            let res = await executeLocalMcpTool(name: "mesh_diagnostics", argumentsJsonData: Data("{}".utf8))
            return LocalMcpResourceContent(uri: uri, mimeType: "text/plain", text: res.text)
        default:
            return nil
        }
    }

    private static func emptyLocalIdentity() -> LocalIdentity {
        LocalIdentity(
            hostname: "initializing.mesh",
            shortId: "—",
            nodeIdHex: "",
            ipv6: "—",
            ipv4: "—",
            defaultShareUri: ""
        )
    }

    // MARK: - Hardware Security Key Custody (FIDO2 CTAP2 hmac-secret & ChalResp)

    public func resolveHardwareKeyDirectories() -> (stateDir: URL, seedDir: URL?) {
        switch engineMode {
        case .systemExtension:
            let storage = AppGroupStorage.resolveDirectories(settings: settings)
            return (storage.stateDir, storage.seedDir)
        case .liveLocal, .preview:
            return (settings.defaultStateDirectoryURL(), nil)
        }
    }

    public func refreshHardwareKeyStatus() {
        guard engineMode != .preview else {
            hwkeyStatus = .empty
            return
        }
        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        Task { @MainActor [weak self] in
            guard let self else { return }
            let result: Result<HardwareKeyStatus, Error> = await Task.detached(priority: .userInitiated) {
                Result { try custody.inspect(stateDir: dirs.stateDir, seedDir: dirs.seedDir) }
            }.value
            switch result {
            case let .success(status):
                self.hwkeyStatus = status
                if status.hasEnvelope {
                    self.isKeychainSeedProtected = false
                    self.posture.identitySeedPosture = self.activeHwkeySlotLabel.map { "Hardware Key (\($0))" }
                        ?? "Hardware Key (Attach-Only)"
                }
            case let .failure(err):
                self.lastHwkeyError = err.localizedDescription
            }
        }
    }

    private func refreshHardwareKeyStatusSync() {
        let dirs = resolveHardwareKeyDirectories()
        if let status = try? hardwareKeyCustody.inspect(stateDir: dirs.stateDir, seedDir: dirs.seedDir) {
            hwkeyStatus = status
        }
    }

    public func connectWithHardwareKey(pin: String?) async {
        hwkeyPinPromptReason = nil
        lastHwkeyError = nil
        let previous = vpnEnabled
        vpnEnabled = true
        switch engineMode {
        case .liveLocal:
            do {
                try await startLiveLocalWithHardwareKey(pin: pin)
                liveShareUriCache = nil
                lastEngineError = nil
                await pollLiveBackendSnapshotAsync(forceShareUri: true)
            } catch {
                vpnEnabled = previous
                if let hwErr = error as? HardwareKeyError, hwErr.needsPinPrompt {
                    hwkeyPinPromptReason = hwErr.localizedDescription
                }
                lastHwkeyError = error.localizedDescription
                lastEngineError = error.localizedDescription
            }
        case .systemExtension:
            isExtensionToggleInFlight = true
            defer { isExtensionToggleInFlight = false }
            do {
                try await startSystemExtensionWithHardwareKey(
                    relayOnly: relayOnly,
                    exitNodeId: exitNodeId,
                    splitDns: splitDnsEnabled,
                    cgnatIpv4: ipv4CgnatEnabled,
                    pin: pin
                )
                lastEngineError = nil
                await pollSystemExtensionStatusAsync(forceShareUri: true, surfaceSessionErrors: false)
            } catch {
                vpnEnabled = previous
                if let hwErr = error as? HardwareKeyError, hwErr.needsPinPrompt {
                    hwkeyPinPromptReason = hwErr.localizedDescription
                }
                lastHwkeyError = error.localizedDescription
                lastEngineError = error.localizedDescription
            }
        case .preview:
            break
        }
    }

    public func enrollHardwareKey(
        mode: HardwareKeyMode,
        label: String,
        chalRespSlot: UInt8 = 2,
        pin: String? = nil,
        pinRequired: Bool = false
    ) async throws {
        guard engineMode != .preview else {
            throw HardwareKeyError.envelopeError("Switch to Local Mesh or System Extension mode to enroll a hardware key.")
        }
        isHwkeyOperationInFlight = true
        lastHwkeyError = nil
        lastHwkeyStatusMessage = nil
        hwkeyProgressMessage = "Preparing hardware security key enrollment…"
        defer {
            isHwkeyOperationInFlight = false
            hwkeyProgressMessage = nil
        }

        // Stop active engine/tunnel cleanly before sealing .crypto_seed on disk.
        if engineMode == .liveLocal {
            try? await liveEngine.stop()
            await liveEngine.shutdown()
        } else if engineMode == .systemExtension && vpnEnabled {
            await tunnelController.stopTunnel()
        }
        teardownHardwareKeyMonitoringAndSeed()
        vpnEnabled = false

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let statusCb: @Sendable (String) -> Void = { [weak self] msg in
            Task { @MainActor in
                self?.hwkeyProgressMessage = msg
            }
        }
        let updated: HardwareKeyStatus = try await Task.detached(priority: .userInitiated) {
            try custody.enroll(
                stateDir: dirs.stateDir,
                seedDir: dirs.seedDir,
                mode: mode,
                label: label,
                chalRespSlot: chalRespSlot,
                pin: pin,
                pinRequired: pinRequired,
                generateIfMissing: true,
                keepPlaintext: false,
                onStatus: statusCb
            )
        }.value

        if shouldSyncKeychainSeed {
            _ = keychainSeedStore.deleteMasterSeed()
        }
        isKeychainSeedProtected = false
        hwkeyStatus = updated
        posture.identitySeedPosture = "Hardware Key (Locked)"
        lastHwkeyStatusMessage = "Enrolled '\(label)' (\(mode.displayName)). Plaintext seed wiped from disk & Keychain."
        logEvent(
            kind: .security,
            title: "Hardware security key enrolled",
            detail: "Sealed identity into .crypto_seed.hwkey with slot '\(label)' (\(mode.displayName)).",
            tone: .ok
        )
    }

    public func addBackupHardwareKey(
        unlockPin: String?,
        newMode: HardwareKeyMode,
        newLabel: String,
        newChalRespSlot: UInt8 = 2,
        newPin: String?,
        newPinRequired: Bool = false
    ) async throws {
        guard engineMode != .preview else {
            throw HardwareKeyError.envelopeError("Hardware keys are unavailable in Demo mode.")
        }
        isHwkeyOperationInFlight = true
        lastHwkeyError = nil
        lastHwkeyStatusMessage = nil
        hwkeyProgressMessage = "Authenticate with an enrolled key, then enroll your backup key…"
        defer {
            isHwkeyOperationInFlight = false
            hwkeyProgressMessage = nil
        }

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let statusCb: @Sendable (String) -> Void = { [weak self] msg in
            Task { @MainActor in
                self?.hwkeyProgressMessage = msg
            }
        }
        let updated: HardwareKeyStatus = try await Task.detached(priority: .userInitiated) {
            try custody.addBackupSlot(
                stateDir: dirs.stateDir,
                seedDir: dirs.seedDir,
                unlockPin: unlockPin,
                newMode: newMode,
                newLabel: newLabel,
                newChalRespSlot: newChalRespSlot,
                newPin: newPin,
                newPinRequired: newPinRequired,
                onStatus: statusCb
            )
        }.value

        hwkeyStatus = updated
        lastHwkeyStatusMessage = "Added backup hardware key '\(newLabel)' (\(updated.slots.count) slots enrolled)."
        logEvent(
            kind: .security,
            title: "Backup hardware key added",
            detail: "Added slot '\(newLabel)' (\(newMode.displayName)); \(updated.slots.count) slots active.",
            tone: .ok
        )
    }

    public func verifyHardwareKey(pin: String? = nil) async throws {
        guard engineMode != .preview else { return }
        isHwkeyOperationInFlight = true
        lastHwkeyError = nil
        lastHwkeyStatusMessage = nil
        hwkeyProgressMessage = "Touch your hardware security key to verify…"
        defer {
            isHwkeyOperationInFlight = false
            hwkeyProgressMessage = nil
        }

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let statusCb: @Sendable (String) -> Void = { [weak self] msg in
            Task { @MainActor in
                self?.hwkeyProgressMessage = msg
            }
        }
        let verified = try await Task.detached(priority: .userInitiated) {
            try custody.verifyUnlock(
                stateDir: dirs.stateDir,
                seedDir: dirs.seedDir,
                pin: pin,
                onStatus: statusCb
            )
        }.value

        let shortNode = String(verified.nodeId.prefix(8))
        lastHwkeyStatusMessage = "Verified unlock via '\(verified.slot.label)' (node \(shortNode)…)."
        refreshHardwareKeyStatus()
    }

    public func removeHardwareKeySlot(_ selector: String) async throws {
        guard engineMode != .preview else { return }
        isHwkeyOperationInFlight = true
        lastHwkeyError = nil
        lastHwkeyStatusMessage = nil
        defer { isHwkeyOperationInFlight = false }

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let updated = try await Task.detached(priority: .userInitiated) {
            try custody.removeSlot(stateDir: dirs.stateDir, seedDir: dirs.seedDir, selector: selector)
        }.value

        hwkeyStatus = updated
        lastHwkeyStatusMessage = "Removed hardware key slot '\(selector)'."
        logEvent(
            kind: .security,
            title: "Hardware key slot removed",
            detail: "Removed '\(selector)'; \(updated.slots.count) enrolled slot(s) remaining.",
            tone: .warn
        )
    }

    public func unsealHardwareKey(pin: String? = nil, keepSealed: Bool = false) async throws {
        guard engineMode != .preview else { return }
        isHwkeyOperationInFlight = true
        lastHwkeyError = nil
        lastHwkeyStatusMessage = nil
        hwkeyProgressMessage = "Touch your hardware security key to unseal…"
        defer {
            isHwkeyOperationInFlight = false
            hwkeyProgressMessage = nil
        }

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let statusCb: @Sendable (String) -> Void = { [weak self] msg in
            Task { @MainActor in
                self?.hwkeyProgressMessage = msg
            }
        }
        let nodeId = try await Task.detached(priority: .userInitiated) {
            try custody.unseal(
                stateDir: dirs.stateDir,
                seedDir: dirs.seedDir,
                pin: pin,
                keepSealed: keepSealed,
                onStatus: statusCb
            )
        }.value

        teardownHardwareKeyMonitoringAndSeed()
        await liveEngine.configureSeedDirectoryOverride(nil)
        if !keepSealed && engineMode == .liveLocal {
            syncLocalKeychainSeed(saveAfterStart: true)
        }
        refreshHardwareKeyStatus()
        let shortNode = String(nodeId.prefix(8))
        lastHwkeyStatusMessage = keepSealed
            ? "Exported plaintext .crypto_seed for \(shortNode)… (kept .crypto_seed.hwkey)."
            : "Unsealed identity \(shortNode)… back to local disk/Keychain custody."
        logEvent(
            kind: .security,
            title: "Hardware key custody unsealed",
            detail: lastHwkeyStatusMessage ?? "",
            tone: .warn
        )
    }

    private func startLiveLocalWithHardwareKey(pin: String?) async throws {
        isHwkeyOperationInFlight = true
        hwkeyProgressMessage = "Touch your hardware security key to unlock…"
        defer {
            isHwkeyOperationInFlight = false
            hwkeyProgressMessage = nil
        }

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let statusCb: @Sendable (String) -> Void = { [weak self] msg in
            Task { @MainActor in
                self?.hwkeyProgressMessage = msg
            }
        }
        let session = try await Task.detached(priority: .userInitiated) {
            try custody.unlockSession(
                stateDir: dirs.stateDir,
                seedDir: dirs.seedDir,
                pin: pin,
                onStatus: statusCb
            )
        }.value

        var rawSeed = session.seedBox.copyBytes()
        defer {
            wipeMutableData(&rawSeed)
            session.seedBox.wipeNow()
        }
        let transientDir = try TransientHwkeySeedDir(seedBytes: rawSeed, settings: settings)
        activeHwkeySessionDir?.cleanup()
        activeHwkeySessionDir = transientDir
        activeHwkeySlotLabel = session.slot.label
        activeHwkeyDevice = session.device

        await liveEngine.configureSeedDirectoryOverride(transientDir.directoryURL)
        do {
            try await liveEngine.start()
        } catch {
            teardownHardwareKeyMonitoringAndSeed()
            await liveEngine.configureSeedDirectoryOverride(nil)
            throw error
        }

        isLiveEngineAvailable = true
        isKeychainSeedProtected = false
        posture.identitySeedPosture = "Hardware Key (\(session.slot.label))"
        hardwareKeyMonitor.startMonitoring(target: session.device) { [weak self] in
            Task { @MainActor in
                self?.handleHardwareKeyDetached()
            }
        }
        logEvent(
            kind: .security,
            title: "Unlocked with hardware key",
            detail: "Session unlocked via '\(session.slot.label)' (\(session.device.displayName)); attach-only monitor active.",
            tone: .ok
        )
    }

    private func startSystemExtensionWithHardwareKey(
        relayOnly: Bool,
        exitNodeId: String?,
        splitDns: Bool,
        cgnatIpv4: Bool,
        pin: String?
    ) async throws {
        isHwkeyOperationInFlight = true
        hwkeyProgressMessage = "Touch your hardware security key to unlock System Extension…"
        defer {
            isHwkeyOperationInFlight = false
            hwkeyProgressMessage = nil
        }

        let dirs = resolveHardwareKeyDirectories()
        let custody = hardwareKeyCustody
        let statusCb: @Sendable (String) -> Void = { [weak self] msg in
            Task { @MainActor in
                self?.hwkeyProgressMessage = msg
            }
        }
        let session = try await Task.detached(priority: .userInitiated) {
            try custody.unlockSession(
                stateDir: dirs.stateDir,
                seedDir: dirs.seedDir,
                pin: pin,
                onStatus: statusCb
            )
        }.value

        var rawSeed = session.seedBox.copyBytes()
        defer {
            wipeMutableData(&rawSeed)
            session.seedBox.wipeNow()
        }

        try await tunnelController.startTunnel(
            relayOnly: relayOnly,
            exitNodeId: exitNodeId,
            splitDns: splitDns,
            cgnatIpv4: cgnatIpv4,
            hwkeySessionSeed: rawSeed,
            hwkeySlotLabel: session.slot.label
        )
        activeHwkeySlotLabel = session.slot.label
        activeHwkeyDevice = session.device
        posture.identitySeedPosture = "Hardware Key (\(session.slot.label))"
        hardwareKeyMonitor.startMonitoring(target: session.device) { [weak self] in
            Task { @MainActor in
                self?.handleHardwareKeyDetached()
            }
        }
        logEvent(
            kind: .security,
            title: "System Extension unlocked with hardware key",
            detail: "Unlocked via '\(session.slot.label)' (\(session.device.displayName)); instant detach protection active.",
            tone: .ok
        )
    }

    /// Invoked immediately when `IOHIDManager` reports the unlocking hardware key was unplugged.
    public func handleHardwareKeyDetached() {
        guard activeHwkeyDevice != nil || activeHwkeySessionDir != nil else { return }
        let removedLabel = activeHwkeySlotLabel ?? "hardware key"
        teardownHardwareKeyMonitoringAndSeed()
        vpnEnabled = false
        posture.identitySeedPosture = "Hardware Key (Locked)"
        lastHwkeyStatusMessage = nil
        lastHwkeyError = "Hardware key '\(removedLabel)' unplugged — tunnel stopped and session seed wiped."

        let mode = engineMode
        let engine = liveEngine
        enqueueOperation { [weak self] in
            guard let self else { return }
            if mode == .liveLocal {
                try? await engine.stop()
                await engine.configureSeedDirectoryOverride(nil)
            } else if mode == .systemExtension {
                await self.tunnelController.stopTunnel()
            }
            self.refreshHardwareKeyStatus()
        }
        logEvent(
            kind: .security,
            title: "Hardware security key unplugged",
            detail: "'\(removedLabel)' removed — tunnel stopped and transient session seed wiped immediately.",
            tone: .warn
        )
    }

    private func teardownHardwareKeyMonitoringAndSeed() {
        hardwareKeyMonitor.stopMonitoring()
        activeHwkeySessionDir?.cleanup()
        activeHwkeySessionDir = nil
        activeHwkeySlotLabel = nil
        activeHwkeyDevice = nil
    }
}

/// Strict-concurrency bridge routing `LocalMcpServer` background calls safely onto `@MainActor VpnStore`.
private final class VpnStoreMcpBridge: LocalMcpRequestHandling, @unchecked Sendable {
    private weak var store: VpnStore?

    init(store: VpnStore) {
        self.store = store
    }

    func callTool(name: String, arguments: [String: Any]) async -> LocalMcpToolResult {
        let data = (try? JSONSerialization.data(withJSONObject: arguments)) ?? Data("{}".utf8)
        guard let store else {
            return LocalMcpToolResult(text: "ncmesh app store is no longer available.", isError: true)
        }
        return await store.executeLocalMcpTool(name: name, argumentsJsonData: data)
    }

    func listResources() async -> [LocalMcpResource] {
        guard let store else { return [] }
        return await store.listLocalMcpResources()
    }

    func readResource(uri: String) async -> LocalMcpResourceContent? {
        guard let store else { return nil }
        return await store.readLocalMcpResource(uri: uri)
    }
}
