import Foundation
@preconcurrency import NetworkExtension
import Observation
import os

/// Structured JSON IPC message exchanged between the iOS app and `NcmeshPacketTunnel`.
public struct IosTunnelIpcRequest: Codable, Sendable, Equatable {
    public var action: String
    public var identityId: String?
    public var uri: String?
    public var peerId: String?
    public var newName: String?
    public var label: String?
    public var endpoint: String?
    public var isTcp: Bool?
    public var enabled: Bool?
    public var permanentPrivate: Bool?
    public var includeRelays: Bool?
    public var includeDirect: Bool?
    public var ephemeral: Bool?
    public var autoStart: Bool?
    public var armored: String?
    public var passphrase: String?

    enum CodingKeys: String, CodingKey {
        case action
        case identityId = "identity_id"
        case uri
        case peerId = "peer_id"
        case newName = "new_name"
        case label, endpoint
        case isTcp = "is_tcp"
        case enabled
        case permanentPrivate = "permanent_private"
        case includeRelays = "include_relays"
        case includeDirect = "include_direct"
        case ephemeral
        case autoStart = "auto_start"
        case armored, passphrase
    }

    public init(
        action: String,
        identityId: String? = nil,
        uri: String? = nil,
        peerId: String? = nil,
        newName: String? = nil,
        label: String? = nil,
        endpoint: String? = nil,
        isTcp: Bool? = nil,
        enabled: Bool? = nil,
        permanentPrivate: Bool? = nil,
        includeRelays: Bool? = nil,
        includeDirect: Bool? = nil,
        ephemeral: Bool? = nil,
        autoStart: Bool? = nil,
        armored: String? = nil,
        passphrase: String? = nil
    ) {
        self.action = action
        self.identityId = identityId
        self.uri = uri
        self.peerId = peerId
        self.newName = newName
        self.label = label
        self.endpoint = endpoint
        self.isTcp = isTcp
        self.enabled = enabled
        self.permanentPrivate = permanentPrivate
        self.includeRelays = includeRelays
        self.includeDirect = includeDirect
        self.ephemeral = ephemeral
        self.autoStart = autoStart
        self.armored = armored
        self.passphrase = passphrase
    }
}

public enum TunnelIpcError: Error, LocalizedError, Sendable {
    case notConnected
    case timeout
    case oversizedResponse
    case emptyResponse
    case remote(String)

    public var errorDescription: String? {
        switch self {
        case .notConnected: return "iOS VPN tunnel is not active"
        case .timeout: return "VPN extension IPC timed out"
        case .oversizedResponse: return "VPN extension response exceeded size limit"
        case .emptyResponse: return "VPN extension returned an empty reply"
        case .remote(let msg): return msg
        }
    }
}

private struct OneShotIpcState {
    var resumed: Bool = false
    var continuation: CheckedContinuation<Data, any Error>?
    var earlyResult: Result<Data, any Error>?
    var timerTask: Task<Void, Never>?
}

/// Manages `NETunnelProviderManager` preferences, tunnel lifecycle, and bounded IPC.
@MainActor
@Observable
public final class VpnStore {
    public let settings: NcmeshIosSettings
    public var selectedTab: MainTab = .peers
    public var selectedIdentityId: String = "default"
    public var connected: Bool = false
    public var busy: Bool = false
    public var snapshot: VpnSnapshot = VpnSnapshot()
    public var identities: HubIdentitiesSnapshot = HubIdentitiesSnapshot()
    public var shareUri: String = ""
    public var pairInput: String = ""
    public var uriPreview: UriPreviewModel?
    public var seedCustodyPosture: String = "iOS Keychain (pending start)"
    public var toastMessage: String?
    public var lastError: String?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTask: Task<Void, Never>?
    private var foregroundActive: Bool = true

    public init(settings: NcmeshIosSettings = .standard) {
        self.settings = settings
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.syncStatusFromManager()
                await self?.refreshNow()
            }
        }
        Task { @MainActor [weak self] in
            await self?.loadOrCreateManager()
            self?.startPolling()
        }
    }

    public func setForegroundActive(_ active: Bool) {
        foregroundActive = active
        if active {
            Task { @MainActor [weak self] in
                await self?.refreshNow()
            }
        }
    }

    public func updatePairInput(_ raw: String) {
        pairInput = raw
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            uriPreview = nil
            return
        }
        uriPreview = VpnFfiBridge.parseUriPreview(trimmed)
    }

    public func showToast(_ message: String) {
        toastMessage = message
    }

    public func clearToast() {
        toastMessage = nil
    }

    public func selectIdentity(_ id: String) {
        selectedIdentityId = id
        Task { @MainActor [weak self] in
            await self?.refreshNow()
        }
    }

    public func connect() async {
        busy = true
        lastError = nil
        defer { busy = false }
        do {
            let mgr = try await ensureConfiguredManager()
            try mgr.connection.startVPNTunnel()
            try? await Task.sleep(for: .milliseconds(450))
            syncStatusFromManager()
            await refreshNow()
        } catch {
            lastError = error.localizedDescription
            showToast(error.localizedDescription)
        }
    }

    public func disconnect() {
        manager?.connection.stopVPNTunnel()
        connected = false
        snapshot = VpnSnapshot()
        shareUri = ""
        showToast("Disconnected")
    }

    public func refreshNow() async {
        syncStatusFromManager()
        guard let mgr = manager,
              mgr.connection.status == .connected || mgr.connection.status == .connecting
        else {
            connected = false
            return
        }
        do {
            let reply = try await sendIpc(IosTunnelIpcRequest(action: "get_status", identityId: selectedIdentityId))
            if let snap = reply.snapshot {
                snapshot = snap
                connected = snap.running
            }
            if let ids = reply.identities {
                identities = ids
            }
            if let custody = reply.seedCustody, !custody.isEmpty {
                seedCustodyPosture = custody
            }
            lastError = nil
        } catch {
            if mgr.connection.status != .connected {
                connected = false
            }
        }
    }

    public func generateShareUri(permanentPrivate: Bool, includeRelays: Bool, includeDirect: Bool) async {
        guard connected else { return }
        do {
            let reply = try await sendIpc(
                IosTunnelIpcRequest(
                    action: "share_uri",
                    identityId: selectedIdentityId,
                    permanentPrivate: permanentPrivate,
                    includeRelays: includeRelays,
                    includeDirect: includeDirect
                )
            )
            shareUri = reply.shareUri ?? ""
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func pairCurrentUri() async {
        let raw = pairInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return }
        await runControl(
            IosTunnelIpcRequest(action: "pair_uri", identityId: selectedIdentityId, uri: raw),
            successToast: "Peer pairing initiated"
        )
        pairInput = ""
        uriPreview = nil
    }

    public func setRelayOnly(_ enabled: Bool) async {
        await runControl(IosTunnelIpcRequest(action: "set_relay_only", identityId: selectedIdentityId, enabled: enabled))
    }

    public func setCommunityRelaysEnabled(_ enabled: Bool) async {
        await runControl(IosTunnelIpcRequest(action: "set_community_relays", identityId: selectedIdentityId, enabled: enabled))
    }

    public func setSplitDns(_ enabled: Bool) async {
        await runControl(IosTunnelIpcRequest(action: "set_split_dns", identityId: selectedIdentityId, enabled: enabled))
    }

    public func setCgnatIpv4(_ enabled: Bool) async {
        await runControl(IosTunnelIpcRequest(action: "set_cgnat_ipv4", identityId: selectedIdentityId, enabled: enabled))
    }

    public func setInboundPairingAllowed(_ allowed: Bool) async {
        await runControl(IosTunnelIpcRequest(action: "set_inbound_pairing", identityId: selectedIdentityId, enabled: allowed))
    }

    public func setExitNode(_ peerId: String?) async {
        await runControl(
            IosTunnelIpcRequest(action: "set_exit_node", identityId: selectedIdentityId, peerId: peerId),
            successToast: (peerId?.isEmpty ?? true) ? "Exit Node cleared" : "Exit Node selected"
        )
    }

    public func setPeerExitAllowed(_ peerId: String, allowed: Bool) async {
        await runControl(
            IosTunnelIpcRequest(action: "set_peer_exit_allowed", identityId: selectedIdentityId, peerId: peerId, enabled: allowed)
        )
    }

    public func pingPeer(_ peerId: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "ping_peer", identityId: selectedIdentityId, peerId: peerId),
            successToast: "Diagnostic ping sent"
        )
    }

    public func reprobePeer(_ peerId: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "reprobe_peer", identityId: selectedIdentityId, peerId: peerId),
            successToast: "Path re-probe triggered"
        )
    }

    public func renamePeer(_ peerId: String, newName: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "rename_peer", identityId: selectedIdentityId, peerId: peerId, newName: newName),
            successToast: "Peer renamed"
        )
    }

    public func disconnectPeer(_ nodeIdHex: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "disconnect_peer", identityId: selectedIdentityId, peerId: nodeIdHex),
            successToast: "Peer disconnected"
        )
    }

    public func removePeer(_ peerId: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "remove_peer", identityId: selectedIdentityId, peerId: peerId),
            successToast: "Peer unpaired"
        )
    }

    public func bindDnsName(label: String, peerId: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "bind_dns_name", identityId: selectedIdentityId, peerId: peerId, label: label),
            successToast: "DNS name bound"
        )
    }

    public func unbindDnsName(label: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "unbind_dns_name", identityId: selectedIdentityId, label: label),
            successToast: "DNS name unbound"
        )
    }

    public func addRelay(endpoint: String, isTcp: Bool) async {
        await runControl(
            IosTunnelIpcRequest(action: "add_relay", identityId: selectedIdentityId, endpoint: endpoint, isTcp: isTcp),
            successToast: "Relay added"
        )
    }

    public func removeRelay(endpoint: String, isTcp: Bool) async {
        await runControl(
            IosTunnelIpcRequest(action: "remove_relay", identityId: selectedIdentityId, endpoint: endpoint, isTcp: isTcp),
            successToast: "Relay removed"
        )
    }

    public func restoreDefaultRelays() async {
        await runControl(
            IosTunnelIpcRequest(action: "restore_default_relays", identityId: selectedIdentityId),
            successToast: "Default relays restored"
        )
    }

    public func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) async {
        await runControl(
            IosTunnelIpcRequest(action: "identity_create", identityId: id, ephemeral: ephemeral, autoStart: autoStart),
            successToast: "Identity '\(id)' created"
        )
    }

    public func startIdentity(_ id: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "identity_start", identityId: id),
            successToast: "Identity '\(id)' started"
        )
    }

    public func stopIdentity(_ id: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "identity_stop", identityId: id),
            successToast: "Identity '\(id)' stopped"
        )
    }

    public func deleteIdentity(_ id: String) async {
        await runControl(
            IosTunnelIpcRequest(action: "identity_delete", identityId: id),
            successToast: "Identity '\(id)' deleted"
        )
        if selectedIdentityId == id {
            selectedIdentityId = "default"
        }
    }

    public func exportIdentityBackup(id: String, passphrase: String) async -> ExportBackupResult {
        guard passphrase.utf8.count >= settings.security.minBackupPassphraseBytes else {
            return ExportBackupResult(
                ok: false,
                error: "Passphrase must be at least \(settings.security.minBackupPassphraseBytes) bytes"
            )
        }
        do {
            let reply = try await sendIpc(
                IosTunnelIpcRequest(action: "export_backup", identityId: id, passphrase: passphrase)
            )
            return reply.exportBackup ?? ExportBackupResult(ok: false, error: reply.error ?? "Export failed")
        } catch {
            return ExportBackupResult(ok: false, error: error.localizedDescription)
        }
    }

    public func importIdentityBackup(id: String, armored: String, passphrase: String) async -> ImportBackupResult {
        do {
            let reply = try await sendIpc(
                IosTunnelIpcRequest(
                    action: "import_backup",
                    identityId: id,
                    armored: armored,
                    passphrase: passphrase
                )
            )
            let res = reply.importBackup ?? ImportBackupResult(ok: false, error: reply.error ?? "Import failed")
            if res.ok { await refreshNow() }
            return res
        } catch {
            return ImportBackupResult(ok: false, error: error.localizedDescription)
        }
    }

    public func fetchDiagnostics() async throws -> String {
        let reply = try await sendIpc(IosTunnelIpcRequest(action: "diagnostics", identityId: selectedIdentityId))
        return reply.diagnostics ?? ""
    }

    public func notifyWake() async {
        await runControl(
            IosTunnelIpcRequest(action: "notify_wake"),
            successToast: "Wake / path re-probe sent"
        )
    }

    private func runControl(_ req: IosTunnelIpcRequest, successToast: String? = nil) async {
        do {
            _ = try await sendIpc(req)
            await refreshNow()
            if let successToast { showToast(successToast) }
        } catch {
            lastError = error.localizedDescription
            showToast(error.localizedDescription)
        }
    }

    private func loadOrCreateManager() async {
        if let managers = try? await NETunnelProviderManager.loadAllFromPreferences(),
           let existing = managers.first(where: {
               ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                   == settings.tunnel.providerBundleIdentifier
           })
        {
            manager = existing
            syncStatusFromManager()
            await refreshNow()
        }
    }

    private func ensureConfiguredManager() async throws -> NETunnelProviderManager {
        let existingManagers = try await NETunnelProviderManager.loadAllFromPreferences()
        let mgr = existingManagers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == settings.tunnel.providerBundleIdentifier
        }) ?? NETunnelProviderManager()

        let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = settings.tunnel.providerBundleIdentifier
        proto.serverAddress = settings.tunnel.serverAddressPlaceholder
        if let hostRoutes = VpnFfiBridge.probeHostOccupiedCidrs(), !hostRoutes.isEmpty {
            proto.providerConfiguration = ["host_occupied_cidrs": hostRoutes]
        }

        mgr.localizedDescription = settings.tunnel.tunnelLocalizedDescription
        mgr.protocolConfiguration = proto
        mgr.isEnabled = true
        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
        manager = mgr
        return mgr
    }

    private func syncStatusFromManager() {
        guard let status = manager?.connection.status else {
            connected = false
            return
        }
        connected = (status == .connected)
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.refreshNow()
                let delaySec = self.foregroundActive
                    ? self.settings.tunnel.activePollIntervalSeconds
                    : self.settings.tunnel.idlePollIntervalSeconds
                try? await Task.sleep(for: .seconds(delaySec))
            }
        }
    }

    private func sendIpc(_ req: IosTunnelIpcRequest) async throws -> TunnelStatusEnvelope {
        guard let session = manager?.connection as? NETunnelProviderSession else {
            throw TunnelIpcError.notConnected
        }
        let payload = try JSONEncoder().encode(req)
        let maxBytes = settings.tunnel.maxIpcResponseBytes
        let timeoutSec = max(0.05, settings.tunnel.ipcTimeoutSeconds)
        let stateLock = OSAllocatedUnfairLock(initialState: OneShotIpcState())

        @Sendable func complete(_ result: Result<Data, any Error>) {
            let (cont, timer) = stateLock.withLock { state -> (CheckedContinuation<Data, any Error>?, Task<Void, Never>?) in
                guard !state.resumed else { return (nil, nil) }
                state.resumed = true
                let c = state.continuation
                let t = state.timerTask
                state.continuation = nil
                state.timerTask = nil
                if c == nil {
                    state.earlyResult = result
                }
                return (c, t)
            }
            timer?.cancel()
            cont?.resume(with: result)
        }

        let responseData: Data = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let early: Result<Data, any Error>? = stateLock.withLock { state in
                    if let res = state.earlyResult {
                        state.earlyResult = nil
                        return res
                    }
                    state.continuation = continuation
                    state.timerTask = Task {
                        try? await Task.sleep(for: .seconds(timeoutSec))
                        complete(.failure(TunnelIpcError.timeout))
                    }
                    return nil
                }
                if let early {
                    continuation.resume(with: early)
                    return
                }
                do {
                    try session.sendProviderMessage(payload) { data in
                        if let data {
                            complete(.success(data))
                        } else {
                            complete(.failure(TunnelIpcError.emptyResponse))
                        }
                    }
                } catch {
                    complete(.failure(error))
                }
            }
        } onCancel: {
            complete(.failure(CancellationError()))
        }

        guard responseData.count <= maxBytes else {
            throw TunnelIpcError.oversizedResponse
        }
        let envelope = try JSONDecoder().decode(TunnelStatusEnvelope.self, from: responseData)
        if !envelope.ok {
            throw TunnelIpcError.remote(envelope.error ?? "Tunnel operation failed")
        }
        return envelope
    }
}
