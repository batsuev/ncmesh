import AppKit
import Foundation
import NetworkExtension
import os
import SystemExtensions

public enum SystemExtensionCheckResult: Sendable, Equatable {
    case ready
    case needsApproval(String)
}

/// Manages macOS `NETunnelProviderManager`, `OSSystemExtensionManager` activation,
/// typed app-to-extension IPC via `ExtensionIPCClient`, `NEVPNStatusDidChange`,
/// and `NSWorkspace.didWakeNotification`.
@MainActor
public final class TunnelController {
    private let settings: NcmeshSettings
    private var manager: NETunnelProviderManager?
    private let injectedIPCClient: ExtensionIPCClient?
    private let systemExtensionActivator: (@MainActor @Sendable (@escaping @MainActor @Sendable (String) -> Void) async -> SystemExtensionCheckResult)?
    private let installedStatusDetector: (@MainActor @Sendable () async -> (installed: Bool, status: NEVPNStatus))?
    private let hostOccupiedCidrsProvider: (@Sendable () -> String?)?
    private nonisolated(unsafe) var wakeObserver: (any NSObjectProtocol)?
    private nonisolated(unsafe) var statusObserver: (any NSObjectProtocol)?
    private var activeExtensionDelegate: SystemExtensionActivationDelegate?
    private var pendingActivationContinuations: [CheckedContinuation<SystemExtensionCheckResult, Never>] = []
    private var pendingApprovalCallbacks: [@MainActor @Sendable (String) -> Void] = []

    public var onWake: (@MainActor @Sendable () -> Void)?
    public var onStatusChange: (@MainActor @Sendable (NEVPNStatus) -> Void)?
    public var onApprovalRequired: (@MainActor @Sendable (String) -> Void)?

    public init(
        settings: NcmeshSettings = .standard,
        ipcClient: ExtensionIPCClient? = nil,
        systemExtensionActivator: (@MainActor @Sendable (@escaping @MainActor @Sendable (String) -> Void) async -> SystemExtensionCheckResult)? = nil,
        installedStatusDetector: (@MainActor @Sendable () async -> (installed: Bool, status: NEVPNStatus))? = nil,
        hostOccupiedCidrsProvider: (@Sendable () -> String?)? = nil
    ) {
        self.settings = settings
        self.injectedIPCClient = ipcClient
        self.systemExtensionActivator = systemExtensionActivator
        self.installedStatusDetector = installedStatusDetector
        self.hostOccupiedCidrsProvider = hostOccupiedCidrsProvider

        self.wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.onWake?()
            }
        }

        self.statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let conn = notification.object as? NEVPNConnection
            let status = conn?.status
            let connId = conn.map(ObjectIdentifier.init)
            Task { @MainActor in
                self?.handleStatusNotification(connectionId: connId, status: status)
            }
        }
    }

    deinit {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
    }

    public var currentConnectionStatus: NEVPNStatus {
        manager?.connection.status ?? .invalid
    }

    internal var hasActiveExtensionDelegate: Bool {
        activeExtensionDelegate != nil
    }

    internal func handleStatusNotification(connectionId: ObjectIdentifier?, status: NEVPNStatus?) {
        guard let manager = self.manager,
              let connectionId,
              connectionId == ObjectIdentifier(manager.connection),
              let status else {
            return
        }
        self.onStatusChange?(status)
    }

    private var ipcClient: ExtensionIPCClient {
        if let injectedIPCClient {
            return injectedIPCClient
        }
        return ExtensionIPCClient(
            transport: TunnelSessionIPCTransport(
                timeoutSeconds: settings.ipcTimeoutSeconds()
            ) { [weak self] in
                self?.manager?.connection as? NETunnelProviderSession
            }
        )
    }

    private struct UncheckedSendableManagers: @unchecked Sendable {
        let value: [NETunnelProviderManager]
    }

    private static func loadAllManagers() async throws -> [NETunnelProviderManager] {
        let box: UncheckedSendableManagers = try await withCheckedThrowingContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: UncheckedSendableManagers(value: managers ?? []))
                }
            }
        }
        return box.value
    }

    private static func savePreferences(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            manager.saveToPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    private static func loadPreferences(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            manager.loadFromPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    /// Read-only check of whether the `ncmesh Mesh VPN` profile is already installed and its current status.
    /// Does NOT save preferences or trigger any OS permission prompt.
    public func detectInstalledManagerStatus() async -> (installed: Bool, status: NEVPNStatus) {
        if let installedStatusDetector {
            return await installedStatusDetector()
        }
        if injectedIPCClient != nil {
            return (false, .invalid)
        }
        do {
            let managers = try await Self.loadAllManagers()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == settings.bundle.tunnelExtensionBundleIdentifier
            }) {
                self.manager = existing
                return (true, existing.connection.status)
            }
            return (false, .invalid)
        } catch {
            return (false, .invalid)
        }
    }

    private func probeHostOccupiedCidrs() -> String? {
        let raw = hostOccupiedCidrsProvider?() ?? VpnFFIBridge.probeHostOccupiedCidrs()
        return raw.flatMap { $0.isEmpty ? nil : $0 }
    }

    /// Loads or installs the `NETunnelProviderManager` configuration for `MeshTunnelExtension`.
    /// Persists fresh unsandboxed `host_occupied_cidrs` into `providerConfiguration` so even
    /// System Settings / `scutil --nc start` launches receive full host route visibility.
    /// Returns `.needsApproval` gracefully when running unsigned or before user approval.
    public func checkOrPrepareManager() async -> SystemExtensionCheckResult {
        if injectedIPCClient != nil {
            return .ready
        }
        do {
            let hostCidrs = probeHostOccupiedCidrs()
            let managers = try await Self.loadAllManagers()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == settings.bundle.tunnelExtensionBundleIdentifier
            }) {
                var needsSave = false
                if !existing.isEnabled {
                    existing.isEnabled = true
                    needsSave = true
                }
                if let hostCidrs,
                   let proto = existing.protocolConfiguration as? NETunnelProviderProtocol {
                    let stored = proto.providerConfiguration?["host_occupied_cidrs"] as? String
                    if stored != hostCidrs {
                        var config = proto.providerConfiguration ?? [:]
                        config["host_occupied_cidrs"] = hostCidrs
                        proto.providerConfiguration = config
                        existing.protocolConfiguration = proto
                        needsSave = true
                    }
                }
                if needsSave {
                    try await Self.savePreferences(existing)
                    try await Self.loadPreferences(existing)
                }
                self.manager = existing
                self.onStatusChange?(existing.connection.status)
                return .ready
            }

            let created = NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = settings.bundle.tunnelExtensionBundleIdentifier
            proto.serverAddress = settings.tunnel.tunnelRemoteAddress
            if let hostCidrs {
                proto.providerConfiguration = ["host_occupied_cidrs": hostCidrs]
            }
            created.protocolConfiguration = proto
            created.localizedDescription = settings.bundle.vpnProfileDescription
            created.isEnabled = true

            try await Self.savePreferences(created)
            try await Self.loadPreferences(created)
            self.manager = created
            self.onStatusChange?(created.connection.status)
            return .ready
        } catch {
            return .needsApproval(
                "System Extension or VPN entitlement not active yet (\(error.localizedDescription)). Approve in System Settings → General → Login Items & Extensions → Network Extensions or use Local Mesh / Demo Scenarios mode."
            )
        }
    }

    /// Submits an `OSSystemExtensionRequest` to activate `MeshTunnelExtension`.
    /// Keeps the delegate retained across `requestNeedsUserApproval` so `didFinishWithResult(.completed)`
    /// still fires after the user clicks Allow in System Settings, and coalesces concurrent callers.
    public func activateSystemExtension(
        onApprovalRequired: (@MainActor @Sendable (String) -> Void)? = nil
    ) async -> SystemExtensionCheckResult {
        if let activator = systemExtensionActivator {
            return await activator { [weak self] message in
                onApprovalRequired?(message)
                self?.onApprovalRequired?(message)
            }
        }
        let bundleId = settings.bundle.tunnelExtensionBundleIdentifier
        return await beginActivation(onApprovalRequired: onApprovalRequired) { delegate in
            let request = OSSystemExtensionRequest.activationRequest(
                forExtensionWithIdentifier: bundleId,
                queue: .main
            )
            request.delegate = delegate
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    internal func beginActivation(
        onApprovalRequired: (@MainActor @Sendable (String) -> Void)? = nil,
        submit: (SystemExtensionActivationDelegate) -> Void
    ) async -> SystemExtensionCheckResult {
        if let existingDelegate = activeExtensionDelegate {
            if let onApprovalRequired {
                pendingApprovalCallbacks.append(onApprovalRequired)
                if existingDelegate.isWaitingForUserApproval {
                    onApprovalRequired(SystemExtensionActivationDelegate.approvalPromptMessage)
                }
            }
            return await withCheckedContinuation { continuation in
                pendingActivationContinuations.append(continuation)
            }
        }

        return await withCheckedContinuation { continuation in
            pendingActivationContinuations.append(continuation)
            if let onApprovalRequired {
                pendingApprovalCallbacks.append(onApprovalRequired)
            }

            let delegate = SystemExtensionActivationDelegate(
                onApprovalRequired: { [weak self] message in
                    Task { @MainActor in
                        guard let self else { return }
                        for callback in self.pendingApprovalCallbacks {
                            callback(message)
                        }
                        self.onApprovalRequired?(message)
                    }
                },
                onFinish: { [weak self] result in
                    Task { @MainActor in
                        guard let self else { return }
                        self.activeExtensionDelegate = nil
                        let continuations = self.pendingActivationContinuations
                        self.pendingActivationContinuations.removeAll()
                        self.pendingApprovalCallbacks.removeAll()
                        for cont in continuations {
                            cont.resume(returning: result)
                        }
                    }
                }
            )
            self.activeExtensionDelegate = delegate
            submit(delegate)
        }
    }

    public func startTunnel(
        relayOnly: Bool,
        exitNodeId: String?,
        splitDns: Bool,
        cgnatIpv4: Bool,
        hwkeySessionSeed: Data? = nil,
        hwkeySlotLabel: String? = nil
    ) async throws {
        if injectedIPCClient != nil {
            onStatusChange?(.connected)
            return
        }
        if manager == nil {
            let status = await checkOrPrepareManager()
            if case .needsApproval(let reason) = status {
                throw VpnBridgeError.engineUnavailable(reason)
            }
        }
        guard let manager else {
            throw VpnBridgeError.engineUnavailable("NETunnelProviderManager unavailable")
        }
        let hostCidrs = probeHostOccupiedCidrs()
        if let hostCidrs,
           let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
            let stored = proto.providerConfiguration?["host_occupied_cidrs"] as? String
            if stored != hostCidrs {
                var config = proto.providerConfiguration ?? [:]
                config["host_occupied_cidrs"] = hostCidrs
                proto.providerConfiguration = config
                manager.protocolConfiguration = proto
                try? await Self.savePreferences(manager)
                try? await Self.loadPreferences(manager)
            }
        }
        var options: [String: NSObject] = [
            "relay_only": NSNumber(value: relayOnly),
            "split_dns": NSNumber(value: splitDns),
            "cgnat_ipv4": NSNumber(value: cgnatIpv4)
        ]
        if let nodeName = VpnFFIBridge.defaultNonBlockingNodeName(settings: settings) {
            options["node_name"] = nodeName as NSString
        }
        if let exitNodeId, !exitNodeId.isEmpty {
            options["exit_node_id"] = exitNodeId as NSString
        }
        if let hostCidrs {
            options["host_occupied_cidrs"] = hostCidrs as NSString
        }
        if let hwkeySessionSeed, !hwkeySessionSeed.isEmpty {
            // Passed strictly in memory-only startTunnel XPC options (never persisted in providerConfiguration).
            options["hwkey_session_seed"] = hwkeySessionSeed as NSData
            options["hwkey_lease_seconds"] = NSNumber(value: settings.hardwareKeyExtensionLeaseSeconds())
            if let hwkeySlotLabel, !hwkeySlotLabel.isEmpty {
                options["hwkey_slot_label"] = hwkeySlotLabel as NSString
            }
        }
        try manager.connection.startVPNTunnel(options: options)
    }

    public func stopTunnel() async {
        if injectedIPCClient != nil {
            onStatusChange?(.disconnected)
            return
        }
        manager?.connection.stopVPNTunnel()
    }

    /// Allows deterministic testing of `NEVPNStatusDidChange` delivery.
    public func simulateStatusChange(_ status: NEVPNStatus) {
        onStatusChange?(status)
    }

    // MARK: - Typed IPC Delegation

    public func requestSnapshotJson(identityId: String? = nil) async throws -> String {
        try await ipcClient.getSnapshotJson(identityId: identityId)
    }

    public func requestDiagnosticsText(identityId: String? = nil) async throws -> String {
        try await ipcClient.getDiagnosticsText(identityId: identityId)
    }

    public func requestShareUri(options: ShareUriOptions, identityId: String? = nil) async throws -> String {
        try await ipcClient.shareUri(options: options, identityId: identityId)
    }

    public func requestIdentities() async throws -> HubIdentitiesPayload {
        try await ipcClient.listIdentities()
    }

    public func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) async throws {
        try await ipcClient.createIdentity(id: id, ephemeral: ephemeral, autoStart: autoStart)
    }

    public func startIdentity(id: String) async throws {
        try await ipcClient.startIdentity(id: id)
    }

    public func stopIdentity(id: String) async throws {
        try await ipcClient.stopIdentity(id: id)
    }

    public func deleteIdentity(id: String) async throws {
        try await ipcClient.deleteIdentity(id: id)
    }

    public func requestTunnelInfo() async throws -> TunnelRuntimeInfo {
        try await ipcClient.requestTunnelInfo()
    }

    public func setRelayOnly(_ enabled: Bool, identityId: String? = nil) async throws {
        try await ipcClient.setRelayOnly(enabled, identityId: identityId)
    }

    public func setCommunityRelaysEnabled(_ enabled: Bool, identityId: String? = nil) async throws {
        try await ipcClient.setCommunityRelaysEnabled(enabled, identityId: identityId)
    }

    public func setExitNode(_ peerId: String?, identityId: String? = nil) async throws {
        try await ipcClient.setExitNode(peerId, identityId: identityId)
    }

    public func setPeerExitAllowed(peerId: String, allowed: Bool, identityId: String? = nil) async throws {
        try await ipcClient.setPeerExitAllowed(peerId: peerId, allowed: allowed, identityId: identityId)
    }

    public func setSplitDns(_ enabled: Bool, identityId: String? = nil) async throws {
        try await ipcClient.setSplitDns(enabled, identityId: identityId)
    }

    public func setCgnatIpv4(_ enabled: Bool, identityId: String? = nil) async throws {
        try await ipcClient.setCgnatIpv4(enabled, identityId: identityId)
    }

    public func setInboundPairingAllowed(_ allowed: Bool, identityId: String? = nil) async throws {
        try await ipcClient.setInboundPairingAllowed(allowed, identityId: identityId)
    }

    public func pairUri(_ uri: String, identityId: String? = nil) async throws {
        try await ipcClient.pairUri(uri, identityId: identityId)
    }

    public func addRelay(address: String, proto: RelayProtocol, identityId: String? = nil) async throws {
        try await ipcClient.addRelay(address: address, proto: proto, identityId: identityId)
    }

    public func removeRelay(address: String, proto: RelayProtocol, identityId: String? = nil) async throws {
        try await ipcClient.removeRelay(address: address, proto: proto, identityId: identityId)
    }

    public func restoreDefaultRelays(identityId: String? = nil) async throws {
        try await ipcClient.restoreDefaultRelays(identityId: identityId)
    }

    public func reprobePeer(peerId: String, identityId: String? = nil) async throws {
        try await ipcClient.reprobePeer(peerId: peerId, identityId: identityId)
    }

    public func renamePeer(peerId: String, newName: String, identityId: String? = nil) async throws {
        try await ipcClient.renamePeer(peerId: peerId, newName: newName, identityId: identityId)
    }

    public func bindDnsName(label: String, peerId: String, identityId: String? = nil) async throws {
        try await ipcClient.bindDnsName(label: label, peerId: peerId, identityId: identityId)
    }

    public func unbindDnsName(label: String, identityId: String? = nil) async throws {
        try await ipcClient.unbindDnsName(label: label, identityId: identityId)
    }

    public func disconnectPeer(peerId: String, identityId: String? = nil) async throws {
        try await ipcClient.disconnectPeer(peerId: peerId, identityId: identityId)
    }

    public func removePeer(peerId: String, identityId: String? = nil) async throws {
        try await ipcClient.removePeer(peerId: peerId, identityId: identityId)
    }

    public func pingPeer(peerId: String, identityId: String? = nil) async throws {
        try await ipcClient.pingPeer(peerId: peerId, identityId: identityId)
    }

    public func notifyWake() async throws {
        try await ipcClient.notifyWake()
    }

    public func sendHwkeyKeepalive() async throws {
        try await ipcClient.hwkeyKeepalive()
    }

    public func exportIdentityBackup(
        passphrase: String,
        identityId: String? = nil
    ) async throws -> IdentityBackupExportPayload {
        try await ipcClient.exportIdentityBackup(passphrase: passphrase, identityId: identityId)
    }

    public func importIdentityBackup(
        armoredBackup: String,
        passphrase: String,
        identityId: String? = nil
    ) async throws -> IdentityBackupImportPayload {
        try await ipcClient.importIdentityBackup(
            armoredBackup: armoredBackup,
            passphrase: passphrase,
            identityId: identityId
        )
    }
}

internal final class SystemExtensionActivationDelegate: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    static let approvalPromptMessage = "Open System Settings → General → Login Items & Extensions → Network Extensions and allow MeshTunnelExtension."

    private struct State {
        var completed = false
        var waitingForUserApproval = false
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private let onApprovalRequired: @Sendable (String) -> Void
    private let onFinish: @Sendable (SystemExtensionCheckResult) -> Void

    init(
        onApprovalRequired: @escaping @Sendable (String) -> Void,
        onFinish: @escaping @Sendable (SystemExtensionCheckResult) -> Void
    ) {
        self.onApprovalRequired = onApprovalRequired
        self.onFinish = onFinish
    }

    var isWaitingForUserApproval: Bool {
        stateLock.withLock { $0.waitingForUserApproval && !$0.completed }
    }

    var isCompleted: Bool {
        stateLock.withLock { $0.completed }
    }

    private func finish(_ result: SystemExtensionCheckResult) {
        let shouldDeliver = stateLock.withLock { state -> Bool in
            guard !state.completed else { return false }
            state.completed = true
            state.waitingForUserApproval = false
            return true
        }
        if shouldDeliver {
            onFinish(result)
        }
    }

    func handleNeedsUserApproval() {
        let shouldNotify = stateLock.withLock { state -> Bool in
            guard !state.completed else { return false }
            state.waitingForUserApproval = true
            return true
        }
        if shouldNotify {
            onApprovalRequired(Self.approvalPromptMessage)
        }
    }

    func handleDidFinish(result: OSSystemExtensionRequest.Result) {
        switch result {
        case .completed:
            finish(.ready)
        case .willCompleteAfterReboot:
            finish(.needsApproval("Extension installed and will activate after reboot."))
        @unknown default:
            finish(.ready)
        }
    }

    func handleDidFail(error: any Error) {
        finish(.needsApproval("System Extension activation failed: \(error.localizedDescription)"))
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        handleNeedsUserApproval()
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        handleDidFinish(result: result)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        handleDidFail(error: error)
    }
}
