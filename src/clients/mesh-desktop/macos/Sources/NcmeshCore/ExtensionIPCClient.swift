import Foundation
import NetworkExtension
import os

/// Typed errors surfaced by `ExtensionIPCClient` instead of silently swallowing IPC failures.
public enum ExtensionIPCError: Error, LocalizedError, Equatable, Sendable {
    case sessionUnavailable(String)
    case timedOut(seconds: Double)
    case encodingFailed(action: String, detail: String)
    case transportFailed(action: String, detail: String)
    case emptyResponse(action: String)
    case invalidResponse(action: String, detail: String)
    case remoteError(action: String, message: String)

    public var errorDescription: String? {
        switch self {
        case .sessionUnavailable(let reason):
            return reason
        case .timedOut(let seconds):
            return "System Extension IPC timed out after \(String(format: "%.1f", seconds)) s."
        case .encodingFailed(let action, let detail):
            return "Failed to encode IPC request '\(action)': \(detail)"
        case .transportFailed(let action, let detail):
            return "Extension IPC '\(action)' failed: \(detail)"
        case .emptyResponse(let action):
            return "System Extension returned an empty response for '\(action)'."
        case .invalidResponse(let action, let detail):
            return "System Extension returned an invalid response for '\(action)': \(detail)"
        case .remoteError(_, let message):
            return message
        }
    }
}

/// Abstract IPC transport so `ExtensionIPCClient` can be thoroughly tested without a live `NETunnelProviderSession`.
public protocol ExtensionIPCTransport: Sendable {
    func sendProviderMessage(_ data: Data) async throws -> Data?
}

private struct OneShotIPCContinuationState {
    var resumed: Bool = false
    var continuation: CheckedContinuation<Data?, any Error>?
    var earlyResult: Result<Data?, any Error>?
    var timerTask: Task<Void, Never>?
}

/// Live `NETunnelProviderSession` transport adapter with bounded timeout and one-shot continuation guard.
public struct TunnelSessionIPCTransport: ExtensionIPCTransport, @unchecked Sendable {
    private let sessionProvider: @MainActor () -> NETunnelProviderSession?
    private let timeoutSeconds: Double

    public init(
        timeoutSeconds: Double = NcmeshSettings.standard.ipcTimeoutSeconds(),
        sessionProvider: @escaping @MainActor () -> NETunnelProviderSession?
    ) {
        self.timeoutSeconds = max(0.05, timeoutSeconds)
        self.sessionProvider = sessionProvider
    }

    public func sendProviderMessage(_ data: Data) async throws -> Data? {
        let timeout = timeoutSeconds
        return try await Self.awaitOneShotResponse(timeoutSeconds: timeout) { complete in
            Task { @MainActor in
                guard let session = sessionProvider() else {
                    complete(.failure(
                        ExtensionIPCError.sessionUnavailable("System Extension tunnel session is not active.")
                    ))
                    return
                }
                let status = session.status
                guard status == .connected || status == .connecting || status == .reasserting else {
                    complete(.failure(
                        ExtensionIPCError.sessionUnavailable(
                            "System Extension tunnel is not connected (status: \(status.rawValue))."
                        )
                    ))
                    return
                }
                do {
                    try session.sendProviderMessage(data) { response in
                        complete(.success(response))
                    }
                } catch {
                    complete(.failure(error))
                }
            }
        }
    }

    /// Runs a callback-based IPC dispatch with a bounded timeout, cancellation support, and
    /// `OSAllocatedUnfairLock`-guarded one-shot resumption so a dead/crashed SYSX never deadlocks callers.
    internal static func awaitOneShotResponse(
        timeoutSeconds: Double,
        dispatch: @escaping @Sendable (@escaping @Sendable (Result<Data?, any Error>) -> Void) -> Void
    ) async throws -> Data? {
        let boundedTimeout = max(0.05, timeoutSeconds)
        let stateLock = OSAllocatedUnfairLock<OneShotIPCContinuationState>(
            initialState: OneShotIPCContinuationState()
        )

        @Sendable func complete(_ result: Result<Data?, any Error>) {
            let (continuation, timer) = stateLock.withLock { state -> (CheckedContinuation<Data?, any Error>?, Task<Void, Never>?) in
                guard !state.resumed else { return (nil, nil) }
                state.resumed = true
                let cont = state.continuation
                let timerTask = state.timerTask
                state.continuation = nil
                state.timerTask = nil
                if cont == nil {
                    state.earlyResult = result
                }
                return (cont, timerTask)
            }
            timer?.cancel()
            continuation?.resume(with: result)
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let earlyResult: Result<Data?, any Error>? = stateLock.withLock { state in
                    if let early = state.earlyResult {
                        state.earlyResult = nil
                        return early
                    }
                    if state.resumed {
                        return .failure(CancellationError())
                    }
                    state.continuation = continuation
                    return nil
                }
                if let earlyResult {
                    continuation.resume(with: earlyResult)
                    return
                }

                let timeoutNs = UInt64(boundedTimeout * 1_000_000_000)
                let timer = Task.detached {
                    try? await Task.sleep(nanoseconds: timeoutNs)
                    guard !Task.isCancelled else { return }
                    complete(.failure(ExtensionIPCError.timedOut(seconds: boundedTimeout)))
                }
                let shouldCancelTimer = stateLock.withLock { state -> Bool in
                    if state.resumed {
                        return true
                    }
                    state.timerTask = timer
                    return false
                }
                if shouldCancelTimer {
                    timer.cancel()
                    return
                }

                dispatch(complete)
            }
        } onCancel: {
            complete(.failure(CancellationError()))
        }
    }
}

/// Runtime interface, storage, and bundle version metadata returned by `PacketTunnelProvider`'s `get_tunnel_info` IPC.
public struct TunnelRuntimeInfo: Equatable, Sendable {
    public let interfaceName: String?
    public let appGroupUsed: Bool
    public let stateDir: String?
    public let shortVersion: String?
    public let bundleVersion: String?
    public let hwkeyActive: Bool
    public let hwkeySlotLabel: String?

    public init(
        interfaceName: String?,
        appGroupUsed: Bool,
        stateDir: String?,
        shortVersion: String? = nil,
        bundleVersion: String? = nil,
        hwkeyActive: Bool = false,
        hwkeySlotLabel: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.appGroupUsed = appGroupUsed
        self.stateDir = stateDir
        self.shortVersion = shortVersion
        self.bundleVersion = bundleVersion
        self.hwkeyActive = hwkeyActive
        self.hwkeySlotLabel = hwkeySlotLabel
    }
}

/// Typed IPC client communicating with `MeshTunnelExtension`'s `PacketTunnelProvider.handleAppMessage`.
public struct ExtensionIPCClient: Sendable {
    private struct AckResponse: Decodable {
        let ok: Bool
        let error: String?
        let uri: String?
    }

    private struct TunnelInfoResponse: Decodable {
        let ok: Bool
        let error: String?
        let interfaceName: String?
        let appGroupUsed: Bool?
        let stateDir: String?
        let shortVersion: String?
        let bundleVersion: String?
        let hwkeyActive: Bool?
        let hwkeySlot: String?

        private enum CodingKeys: String, CodingKey {
            case ok
            case error
            case interfaceName = "interface_name"
            case appGroupUsed = "app_group_used"
            case stateDir = "state_dir"
            case shortVersion = "short_version"
            case bundleVersion = "bundle_version"
            case hwkeyActive = "hwkey_active"
            case hwkeySlot = "hwkey_slot"
        }
    }

    private let transport: any ExtensionIPCTransport

    public init(transport: any ExtensionIPCTransport) {
        self.transport = transport
    }

    // MARK: - Queries

    public func getSnapshotJson(identityId: String? = nil) async throws -> String {
        let data = try await sendRaw(
            action: "get_snapshot",
            payload: withIdentityId(["action": "get_snapshot"], identityId: identityId)
        )
        try checkIfErrorEnvelope(data, action: "get_snapshot")
        guard let json = String(data: data, encoding: .utf8), !json.isEmpty else {
            throw ExtensionIPCError.invalidResponse(action: "get_snapshot", detail: "Invalid UTF-8 snapshot payload.")
        }
        return json
    }

    public func getDiagnosticsText(identityId: String? = nil) async throws -> String {
        let data = try await sendRaw(
            action: "get_diagnostics",
            payload: withIdentityId(["action": "get_diagnostics"], identityId: identityId)
        )
        try checkIfErrorEnvelope(data, action: "get_diagnostics")
        guard let text = String(data: data, encoding: .utf8) else {
            throw ExtensionIPCError.invalidResponse(action: "get_diagnostics", detail: "Invalid UTF-8 diagnostics payload.")
        }
        return text
    }

    public func shareUri(options: ShareUriOptions, identityId: String? = nil) async throws -> String {
        let ack = try await sendAck(
            action: "share_uri",
            payload: withIdentityId([
                "action": "share_uri",
                "permanent_private": options.permanentPrivate,
                "include_relays": options.embedOperatorRelays,
                "include_direct": options.includeDirectLanHint
            ], identityId: identityId)
        )
        guard let uri = ack.uri, !uri.isEmpty else {
            throw ExtensionIPCError.invalidResponse(action: "share_uri", detail: "Missing 'uri' in share_uri response.")
        }
        return uri
    }

    public func listIdentitiesJson() async throws -> String {
        let data = try await sendRaw(action: "list_identities", payload: ["action": "list_identities"])
        try checkIfErrorEnvelope(data, action: "list_identities")
        guard let json = String(data: data, encoding: .utf8), !json.isEmpty else {
            throw ExtensionIPCError.invalidResponse(action: "list_identities", detail: "Invalid UTF-8 identities payload.")
        }
        return json
    }

    public func listIdentities() async throws -> HubIdentitiesPayload {
        let json = try await listIdentitiesJson()
        do {
            return try VpnSnapshotDecoder.decodeIdentities(json)
        } catch {
            throw ExtensionIPCError.invalidResponse(action: "list_identities", detail: error.localizedDescription)
        }
    }

    public func requestTunnelInfo() async throws -> TunnelRuntimeInfo {
        let data = try await sendRaw(action: "get_tunnel_info", payload: ["action": "get_tunnel_info"])
        let parsed: TunnelInfoResponse
        do {
            parsed = try JSONDecoder().decode(TunnelInfoResponse.self, from: data)
        } catch {
            throw ExtensionIPCError.invalidResponse(action: "get_tunnel_info", detail: error.localizedDescription)
        }
        guard parsed.ok else {
            let message = parsed.error?.trimmingCharacters(in: .whitespacesAndNewlines)
            throw ExtensionIPCError.remoteError(
                action: "get_tunnel_info",
                message: (message?.isEmpty == false) ? message! : "System Extension rejected 'get_tunnel_info'."
            )
        }
        let cleanedInterface = parsed.interfaceName?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .nilIfEmpty
        let cleanedStateDir = parsed.stateDir?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .nilIfEmpty
        let cleanedShortVersion = parsed.shortVersion?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .nilIfEmpty
        let cleanedBundleVersion = parsed.bundleVersion?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .nilIfEmpty
        let cleanedHwkeySlot = parsed.hwkeySlot?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .nilIfEmpty
        return TunnelRuntimeInfo(
            interfaceName: cleanedInterface,
            appGroupUsed: parsed.appGroupUsed ?? false,
            stateDir: cleanedStateDir,
            shortVersion: cleanedShortVersion,
            bundleVersion: cleanedBundleVersion,
            hwkeyActive: parsed.hwkeyActive ?? false,
            hwkeySlotLabel: cleanedHwkeySlot
        )
    }

    // MARK: - Multi-Identity Lifecycle

    public func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) async throws {
        _ = try await sendAck(
            action: "create_identity",
            payload: [
                "action": "create_identity",
                "id": id,
                "ephemeral": ephemeral,
                "auto_start": autoStart
            ]
        )
    }

    public func startIdentity(id: String) async throws {
        _ = try await sendAck(
            action: "start_identity",
            payload: ["action": "start_identity", "id": id]
        )
    }

    public func stopIdentity(id: String) async throws {
        _ = try await sendAck(
            action: "stop_identity",
            payload: ["action": "stop_identity", "id": id]
        )
    }

    public func deleteIdentity(id: String) async throws {
        _ = try await sendAck(
            action: "delete_identity",
            payload: ["action": "delete_identity", "id": id]
        )
    }

    // MARK: - Mutations

    public func setRelayOnly(_ enabled: Bool, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_relay_only",
            payload: withIdentityId(["action": "set_relay_only", "enabled": enabled], identityId: identityId)
        )
    }

    public func setCommunityRelaysEnabled(_ enabled: Bool, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_community_relays_enabled",
            payload: withIdentityId(
                ["action": "set_community_relays_enabled", "enabled": enabled],
                identityId: identityId
            )
        )
    }

    public func setExitNode(_ peerId: String?, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_exit_node",
            payload: withIdentityId(["action": "set_exit_node", "peer_id": peerId ?? ""], identityId: identityId)
        )
    }

    public func setPeerExitAllowed(peerId: String, allowed: Bool, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_peer_exit_allowed",
            payload: withIdentityId(
                ["action": "set_peer_exit_allowed", "peer_id": peerId, "allowed": allowed],
                identityId: identityId
            )
        )
    }

    public func setSplitDns(_ enabled: Bool, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_split_dns",
            payload: withIdentityId(["action": "set_split_dns", "enabled": enabled], identityId: identityId)
        )
    }

    public func setCgnatIpv4(_ enabled: Bool, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_cgnat_ipv4",
            payload: withIdentityId(["action": "set_cgnat_ipv4", "enabled": enabled], identityId: identityId)
        )
    }

    public func setInboundPairingAllowed(_ allowed: Bool, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "set_inbound_pairing_allowed",
            payload: withIdentityId(["action": "set_inbound_pairing_allowed", "allowed": allowed], identityId: identityId)
        )
    }

    public func pairUri(_ uri: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "pair_uri",
            payload: withIdentityId(["action": "pair_uri", "uri": uri], identityId: identityId)
        )
    }

    public func addRelay(address: String, proto: RelayProtocol, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "add_relay",
            payload: withIdentityId(
                ["action": "add_relay", "address": address, "is_tcp": proto == .tcp],
                identityId: identityId
            )
        )
    }

    public func removeRelay(address: String, proto: RelayProtocol, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "remove_relay",
            payload: withIdentityId(
                ["action": "remove_relay", "address": address, "is_tcp": proto == .tcp],
                identityId: identityId
            )
        )
    }

    public func restoreDefaultRelays(identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "restore_default_relays",
            payload: withIdentityId(["action": "restore_default_relays"], identityId: identityId)
        )
    }

    public func reprobePeer(peerId: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "reprobe_peer",
            payload: withIdentityId(["action": "reprobe_peer", "peer_id": peerId], identityId: identityId)
        )
    }

    public func renamePeer(peerId: String, newName: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "rename_peer",
            payload: withIdentityId(
                ["action": "rename_peer", "peer_id": peerId, "new_name": newName],
                identityId: identityId
            )
        )
    }

    public func bindDnsName(label: String, peerId: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "bind_dns_name",
            payload: withIdentityId(
                ["action": "bind_dns_name", "label": label, "peer_id": peerId],
                identityId: identityId
            )
        )
    }

    public func unbindDnsName(label: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "unbind_dns_name",
            payload: withIdentityId(
                ["action": "unbind_dns_name", "label": label],
                identityId: identityId
            )
        )
    }

    public func disconnectPeer(peerId: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "disconnect_peer",
            payload: withIdentityId(["action": "disconnect_peer", "peer_id": peerId], identityId: identityId)
        )
    }

    public func removePeer(peerId: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "remove_peer",
            payload: withIdentityId(["action": "remove_peer", "peer_id": peerId], identityId: identityId)
        )
    }

    public func pingPeer(peerId: String, identityId: String? = nil) async throws {
        _ = try await sendAck(
            action: "ping_peer",
            payload: withIdentityId(["action": "ping_peer", "peer_id": peerId], identityId: identityId)
        )
    }

    public func notifyWake() async throws {
        _ = try await sendAck(action: "notify_wake", payload: ["action": "notify_wake"])
    }

    public func exportIdentityBackup(
        passphrase: String,
        identityId: String? = nil
    ) async throws -> IdentityBackupExportPayload {
        let data = try await sendRaw(
            action: "export_identity_backup",
            payload: withIdentityId(
                ["action": "export_identity_backup", "passphrase": passphrase],
                identityId: identityId
            )
        )
        guard let json = String(data: data, encoding: .utf8) else {
            throw ExtensionIPCError.invalidResponse(action: "export_identity_backup", detail: "Response was not valid UTF-8.")
        }
        let parsed: IdentityBackupExportPayload
        do {
            parsed = try VpnSnapshotDecoder.decodeIdentityExport(json)
        } catch {
            throw ExtensionIPCError.invalidResponse(action: "export_identity_backup", detail: error.localizedDescription)
        }
        guard parsed.ok else {
            let msg = parsed.error?.trimmingCharacters(in: .whitespacesAndNewlines)
            throw ExtensionIPCError.remoteError(
                action: "export_identity_backup",
                message: (msg?.isEmpty == false) ? msg! : "System Extension rejected identity export."
            )
        }
        return parsed
    }

    public func importIdentityBackup(
        armoredBackup: String,
        passphrase: String,
        identityId: String? = nil
    ) async throws -> IdentityBackupImportPayload {
        let data = try await sendRaw(
            action: "import_identity_backup",
            payload: withIdentityId([
                "action": "import_identity_backup",
                "armored_backup": armoredBackup,
                "passphrase": passphrase
            ], identityId: identityId)
        )
        guard let json = String(data: data, encoding: .utf8) else {
            throw ExtensionIPCError.invalidResponse(action: "import_identity_backup", detail: "Response was not valid UTF-8.")
        }
        let parsed: IdentityBackupImportPayload
        do {
            parsed = try VpnSnapshotDecoder.decodeIdentityImport(json)
        } catch {
            throw ExtensionIPCError.invalidResponse(action: "import_identity_backup", detail: error.localizedDescription)
        }
        guard parsed.ok else {
            let msg = parsed.error?.trimmingCharacters(in: .whitespacesAndNewlines)
            throw ExtensionIPCError.remoteError(
                action: "import_identity_backup",
                message: (msg?.isEmpty == false) ? msg! : "System Extension rejected identity import."
            )
        }
        return parsed
    }

    public func hwkeyKeepalive() async throws {
        _ = try await sendAck(action: "hwkey_keepalive", payload: ["action": "hwkey_keepalive"])
    }

    // MARK: - Private Helpers

    private func withIdentityId(_ payload: [String: Any], identityId: String?) -> [String: Any] {
        guard let trimmed = identityId?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return payload
        }
        var copy = payload
        copy["identity_id"] = trimmed
        return copy
    }

    private func sendRaw(action: String, payload: [String: Any]) async throws -> Data {
        let body: Data
        do {
            body = try JSONSerialization.data(withJSONObject: payload)
        } catch {
            throw ExtensionIPCError.encodingFailed(action: action, detail: error.localizedDescription)
        }

        let response: Data?
        do {
            response = try await transport.sendProviderMessage(body)
        } catch let ipcError as ExtensionIPCError {
            throw ipcError
        } catch {
            throw ExtensionIPCError.transportFailed(action: action, detail: error.localizedDescription)
        }

        guard let response, !response.isEmpty else {
            throw ExtensionIPCError.emptyResponse(action: action)
        }
        return response
    }

    private func sendAck(action: String, payload: [String: Any]) async throws -> AckResponse {
        let data = try await sendRaw(action: action, payload: payload)
        let ack: AckResponse
        do {
            ack = try JSONDecoder().decode(AckResponse.self, from: data)
        } catch {
            throw ExtensionIPCError.invalidResponse(action: action, detail: error.localizedDescription)
        }
        guard ack.ok else {
            let message = ack.error?.trimmingCharacters(in: .whitespacesAndNewlines)
            throw ExtensionIPCError.remoteError(
                action: action,
                message: (message?.isEmpty == false) ? message! : "System Extension rejected '\(action)'."
            )
        }
        return ack
    }

    private func checkIfErrorEnvelope(_ data: Data, action: String) throws {
        if let envelope = try? JSONDecoder().decode(AckResponse.self, from: data), !envelope.ok {
            let message = envelope.error?.trimmingCharacters(in: .whitespacesAndNewlines)
            throw ExtensionIPCError.remoteError(
                action: action,
                message: (message?.isEmpty == false) ? message! : "System Extension rejected '\(action)'."
            )
        }
    }
}

private extension String {
    var nilIfEmpty: String? {
        isEmpty ? nil : self
    }
}
