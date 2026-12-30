import CNcmeshVpn
import Foundation

public enum VpnFfiError: Error, LocalizedError, Sendable {
    case handleCreationFailed
    case closed
    case status(operation: String, code: Int32)
    case nullResponse(operation: String)
    case invalidUtf8(operation: String)

    public var errorDescription: String? {
        switch self {
        case .handleCreationFailed:
            return "Failed to initialize ncmesh-vpn-core handle"
        case .closed:
            return "VPN engine handle is closed"
        case .status(let op, let code):
            return "\(op) failed with status \(code)"
        case .nullResponse(let op):
            return "\(op) returned null"
        case .invalidUtf8(let op):
            return "\(op) returned invalid UTF-8"
        }
    }
}

private final class InboundCallbackBox: @unchecked Sendable {
    let handler: @Sendable (Data, UInt8) -> Void
    init(_ handler: @escaping @Sendable (Data, UInt8) -> Void) {
        self.handler = handler
    }
}

private func cInboundPacketTrampoline(
    context: UnsafeMutableRawPointer?,
    packet: UnsafePointer<UInt8>?,
    len: Int,
    af: UInt8
) {
    guard let context, let packet, len > 0 else { return }
    let box = Unmanaged<InboundCallbackBox>.fromOpaque(context).takeUnretainedValue()
    box.handler(Data(bytes: packet, count: len), af)
}

/// Thread-safe (`pthread_rwlock_t`) Swift bridge over `ncmesh_vpn.h` / `libncmesh_vpn_core.a`.
public final class VpnFfiBridge: @unchecked Sendable {
    private var rwlock = pthread_rwlock_t()
    private var handle: OpaquePointer?
    private var inboundBox: Unmanaged<InboundCallbackBox>?

    public static func probeHostOccupiedCidrs() -> String? {
        guard let ptr = ncmesh_vpn_probe_host_occupied_cidrs() else { return nil }
        defer { ncmesh_vpn_free_string(ptr) }
        return String(cString: ptr)
    }

    public static func parseUriPreview(_ uri: String) -> UriPreviewModel {
        guard let ptr = uri.withCString({ ncmesh_vpn_parse_uri_preview_json($0) }) else {
            return UriPreviewModel(valid: false, error: "Invalid URI input")
        }
        defer { ncmesh_vpn_free_string(ptr) }
        let json = String(cString: ptr)
        guard let data = json.data(using: .utf8),
              let model = try? JSONDecoder().decode(UriPreviewModel.self, from: data)
        else {
            return UriPreviewModel(valid: false, error: "Failed to decode URI preview")
        }
        return model
    }

    public init(
        stateDir: String,
        seedDir: String? = nil,
        nodeName: String? = nil,
        listenAddr: String? = "[::]:0",
        useDefaultRelays: Bool = true,
        relayOnly: Bool = false,
        extraOccupiedCidrs: String? = nil
    ) throws {
        pthread_rwlock_init(&rwlock, nil)
        let created: OpaquePointer? = stateDir.withCString { cState in
            withOptionalCString(seedDir) { cSeed in
                withOptionalCString(nodeName) { cName in
                    withOptionalCString(listenAddr) { cListen in
                        withOptionalCString(extraOccupiedCidrs) { cExtra in
                            ncmesh_vpn_create_with_host_routes(
                                cState,
                                cSeed,
                                cName,
                                cListen,
                                useDefaultRelays,
                                relayOnly,
                                cExtra
                            )
                        }
                    }
                }
            }
        }
        guard let created else {
            pthread_rwlock_destroy(&rwlock)
            throw VpnFfiError.handleCreationFailed
        }
        self.handle = created
    }

    deinit {
        close()
        pthread_rwlock_destroy(&rwlock)
    }

    public func close() {
        pthread_rwlock_wrlock(&rwlock)
        let oldHandle = handle
        handle = nil
        let oldBox = inboundBox
        inboundBox = nil
        pthread_rwlock_unlock(&rwlock)

        if let oldHandle {
            ncmesh_vpn_set_inbound_callback(oldHandle, nil, nil)
            ncmesh_vpn_destroy(oldHandle)
        }
        oldBox?.release()
    }

    private func withReadHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        guard let handle else { throw VpnFfiError.closed }
        return try body(handle)
    }

    private func check(_ op: String, _ rc: Int32) throws {
        if rc != NCMESH_VPN_OK.rawValue && rc != NCMESH_VPN_ERR_ALREADY_STARTED.rawValue {
            throw VpnFfiError.status(operation: op, code: rc)
        }
    }

    private func takeString(_ op: String, _ ptr: UnsafeMutablePointer<CChar>?) throws -> String {
        guard let ptr else { throw VpnFfiError.nullResponse(operation: op) }
        defer { ncmesh_vpn_free_string(ptr) }
        return String(cString: ptr)
    }

    public func start() throws {
        try withReadHandle { try check("start", ncmesh_vpn_start($0)) }
    }

    public func stop() throws {
        try withReadHandle { h in
            let rc = ncmesh_vpn_stop(h)
            if rc != NCMESH_VPN_OK.rawValue && rc != NCMESH_VPN_ERR_NOT_STARTED.rawValue {
                throw VpnFfiError.status(operation: "stop", code: rc)
            }
        }
    }

    public func setInboundCallback(_ handler: (@Sendable (Data, UInt8) -> Void)?) throws {
        pthread_rwlock_wrlock(&rwlock)
        guard let h = handle else {
            pthread_rwlock_unlock(&rwlock)
            throw VpnFfiError.closed
        }
        let previous = inboundBox
        if let handler {
            let retained = Unmanaged.passRetained(InboundCallbackBox(handler))
            inboundBox = retained
            let rc = ncmesh_vpn_set_inbound_callback(h, cInboundPacketTrampoline, retained.toOpaque())
            pthread_rwlock_unlock(&rwlock)
            previous?.release()
            try check("set_inbound_callback", rc)
        } else {
            inboundBox = nil
            let rc = ncmesh_vpn_set_inbound_callback(h, nil, nil)
            pthread_rwlock_unlock(&rwlock)
            previous?.release()
            try check("set_inbound_callback", rc)
        }
    }

    @discardableResult
    public func injectOutboundPacket(_ packet: Data) -> Int32 {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        guard let handle else { return NCMESH_VPN_ERR_NOT_STARTED.rawValue }
        return packet.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else {
                return NCMESH_VPN_ERR_INVALID_ARG.rawValue
            }
            return ncmesh_vpn_inject_outbound_packet(handle, base, raw.count)
        }
    }

    public func snapshot(identityId: String = "default") throws -> VpnSnapshot {
        let json: String = try withReadHandle { h in
            let ptr = identityId.withCString { ncmesh_vpn_identity_snapshot_json(h, $0) }
            return try takeString("snapshot", ptr)
        }
        guard let data = json.data(using: .utf8) else { throw VpnFfiError.invalidUtf8(operation: "snapshot") }
        return try JSONDecoder().decode(VpnSnapshot.self, from: data)
    }

    public func identities() throws -> HubIdentitiesSnapshot {
        let json: String = try withReadHandle { h in
            try takeString("identities", ncmesh_vpn_identities_json(h))
        }
        guard let data = json.data(using: .utf8) else { throw VpnFfiError.invalidUtf8(operation: "identities") }
        return try JSONDecoder().decode(HubIdentitiesSnapshot.self, from: data)
    }

    public func diagnosticsText(identityId: String = "default") throws -> String {
        try withReadHandle { h in
            let ptr = identityId.withCString { ncmesh_vpn_identity_diagnostics_text(h, $0) }
            return try takeString("diagnostics", ptr)
        }
    }

    public func shareUri(
        identityId: String = "default",
        permanentPrivate: Bool,
        includeRelays: Bool,
        includeDirect: Bool
    ) throws -> String {
        try withReadHandle { h in
            let ptr = identityId.withCString {
                ncmesh_vpn_identity_share_uri(h, $0, permanentPrivate, includeRelays, includeDirect)
            }
            return try takeString("share_uri", ptr)
        }
    }

    public func pairUri(identityId: String = "default", uri: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                uri.withCString { ncmesh_vpn_identity_pair_uri(h, cId, $0) }
            }
            try check("pair_uri", rc)
        }
    }

    public func addRelay(identityId: String = "default", endpoint: String, isTcp: Bool) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                endpoint.withCString { ncmesh_vpn_identity_add_relay(h, cId, $0, isTcp) }
            }
            try check("add_relay", rc)
        }
    }

    public func removeRelay(identityId: String = "default", endpoint: String, isTcp: Bool) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                endpoint.withCString { ncmesh_vpn_identity_remove_relay(h, cId, $0, isTcp) }
            }
            try check("remove_relay", rc)
        }
    }

    public func restoreDefaultRelays(identityId: String = "default") throws {
        try withReadHandle { h in
            try check("restore_default_relays", identityId.withCString { ncmesh_vpn_identity_restore_default_relays(h, $0) })
        }
    }

    public func setRelayOnly(identityId: String = "default", enabled: Bool) throws {
        try withReadHandle { h in
            try check("set_relay_only", identityId.withCString { ncmesh_vpn_identity_set_relay_only(h, $0, enabled) })
        }
    }

    public func setCommunityRelaysEnabled(identityId: String = "default", enabled: Bool) throws {
        try withReadHandle { h in
            try check("set_community_relays", identityId.withCString { ncmesh_vpn_identity_set_community_relays_enabled(h, $0, enabled) })
        }
    }

    public func setExitNode(identityId: String = "default", peerIdOrName: String?) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                withOptionalCString(peerIdOrName) { ncmesh_vpn_identity_set_exit_node(h, cId, $0) }
            }
            try check("set_exit_node", rc)
        }
    }

    public func setPeerExitAllowed(identityId: String = "default", peerIdOrName: String, allowed: Bool) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                peerIdOrName.withCString { ncmesh_vpn_identity_set_peer_exit_allowed(h, cId, $0, allowed) }
            }
            try check("set_peer_exit_allowed", rc)
        }
    }

    public func setSplitDns(identityId: String = "default", enabled: Bool) throws {
        try withReadHandle { h in
            try check("set_split_dns", identityId.withCString { ncmesh_vpn_identity_set_split_dns(h, $0, enabled) })
        }
    }

    public func setCgnatIpv4(identityId: String = "default", enabled: Bool) throws {
        try withReadHandle { h in
            try check("set_cgnat_ipv4", identityId.withCString { ncmesh_vpn_identity_set_cgnat_ipv4(h, $0, enabled) })
        }
    }

    public func setInboundPairingAllowed(identityId: String = "default", allowed: Bool) throws {
        try withReadHandle { h in
            try check("set_inbound_pairing", identityId.withCString { ncmesh_vpn_identity_set_inbound_pairing_allowed(h, $0, allowed) })
        }
    }

    public func pingPeer(identityId: String = "default", peerIdOrName: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                peerIdOrName.withCString { ncmesh_vpn_identity_ping_peer(h, cId, $0) }
            }
            try check("ping_peer", rc)
        }
    }

    public func reprobePeer(identityId: String = "default", peerIdOrName: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                peerIdOrName.withCString { ncmesh_vpn_identity_reprobe_peer(h, cId, $0) }
            }
            try check("reprobe_peer", rc)
        }
    }

    public func renamePeer(identityId: String = "default", peerIdOrName: String, newName: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                peerIdOrName.withCString { cPeer in
                    newName.withCString { ncmesh_vpn_identity_rename_peer(h, cId, cPeer, $0) }
                }
            }
            try check("rename_peer", rc)
        }
    }

    public func disconnectPeer(identityId: String = "default", nodeIdHex: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                nodeIdHex.withCString { ncmesh_vpn_identity_disconnect_peer(h, cId, $0) }
            }
            try check("disconnect_peer", rc)
        }
    }

    public func removePeer(identityId: String = "default", peerIdOrName: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                peerIdOrName.withCString { ncmesh_vpn_identity_remove_peer(h, cId, $0) }
            }
            try check("remove_peer", rc)
        }
    }

    public func bindDnsName(identityId: String = "default", label: String, peerIdOrName: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                label.withCString { cLabel in
                    peerIdOrName.withCString { ncmesh_vpn_identity_bind_dns_name(h, cId, cLabel, $0) }
                }
            }
            try check("bind_dns_name", rc)
        }
    }

    public func unbindDnsName(identityId: String = "default", label: String) throws {
        try withReadHandle { h in
            let rc = identityId.withCString { cId in
                label.withCString { ncmesh_vpn_identity_unbind_dns_name(h, cId, $0) }
            }
            try check("unbind_dns_name", rc)
        }
    }

    public func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) throws -> HubIdentitiesSnapshot {
        try withReadHandle { h in
            let rc = id.withCString { ncmesh_vpn_identity_create(h, $0, ephemeral, autoStart) }
            try check("identity_create", rc)
        }
        return try identities()
    }

    public func startIdentity(id: String) throws -> HubIdentitiesSnapshot {
        try withReadHandle { h in
            try check("identity_start", id.withCString { ncmesh_vpn_identity_start(h, $0) })
        }
        return try identities()
    }

    public func stopIdentity(id: String) throws -> HubIdentitiesSnapshot {
        try withReadHandle { h in
            try check("identity_stop", id.withCString { ncmesh_vpn_identity_stop(h, $0) })
        }
        return try identities()
    }

    public func deleteIdentity(id: String) throws -> HubIdentitiesSnapshot {
        try withReadHandle { h in
            try check("identity_delete", id.withCString { ncmesh_vpn_identity_delete(h, $0) })
        }
        return try identities()
    }

    public func exportIdentityBackup(identityId: String = "default", passphrase: String) throws -> ExportBackupResult {
        let json: String = try withReadHandle { h in
            let ptr = identityId.withCString { cId in
                passphrase.withCString { ncmesh_vpn_identity_export_backup_json(h, cId, $0) }
            }
            return try takeString("export_backup", ptr)
        }
        guard let data = json.data(using: .utf8) else { throw VpnFfiError.invalidUtf8(operation: "export_backup") }
        return try JSONDecoder().decode(ExportBackupResult.self, from: data)
    }

    public func importIdentityBackup(
        identityId: String = "default",
        armored: String,
        passphrase: String
    ) throws -> ImportBackupResult {
        let json: String = try withReadHandle { h in
            let ptr = identityId.withCString { cId in
                armored.withCString { cArmored in
                    passphrase.withCString { ncmesh_vpn_identity_import_backup_json(h, cId, cArmored, $0) }
                }
            }
            return try takeString("import_backup", ptr)
        }
        guard let data = json.data(using: .utf8) else { throw VpnFfiError.invalidUtf8(operation: "import_backup") }
        return try JSONDecoder().decode(ImportBackupResult.self, from: data)
    }

    public func notifyWake() throws {
        try withReadHandle { try check("notify_wake", ncmesh_vpn_notify_wake($0)) }
    }
}

private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) throws -> R) rethrows -> R {
    guard let value else { return try body(nil) }
    return try value.withCString(body)
}
