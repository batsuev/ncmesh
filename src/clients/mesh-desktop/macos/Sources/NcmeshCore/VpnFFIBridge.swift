import CNcmeshVpn
import Darwin
import Foundation

// MARK: - Rust JSON Snapshot Schema Models

public struct VpnCoreSnapshot: Decodable, Sendable {
    public let version: String
    public let running: Bool
    public let status: String
    public let relayOnly: Bool
    public let communityRelaysEnabled: Bool
    public let splitDnsEnabled: Bool
    public let cgnatIpv4Enabled: Bool
    public let inboundPairingAllowed: Bool
    public let revokedPeersCount: UInt64
    public let exitNodeId: String?
    public let uptimeSec: UInt64
    public let mtu: UInt16
    public let overlayIpv6Prefix: String
    public let cgnatIpv4Prefix: String
    public let overlayIpv6Dns: String?
    public let cgnatIpv4Dns: String?
    public let overlayIpv6Shifted: Bool
    public let overlayIpv6ShiftReason: String?
    public let cgnatIpv4Shifted: Bool
    public let cgnatIpv4ShiftReason: String?
    public let addressSpaceProbeSource: String?
    public let addressSpaceConflicts: [String]
    public let local: LocalNodeSnapshot
    public let metrics: MetricsSnapshot
    public let peers: [PeerSnapshot]
    public let dnsBindings: [DnsBindingSnapshot]
    public let relays: [RelaySnapshot]
    public let events: [EventSnapshot]
    public let underlayExcludedIps: [String]
    public let activeLocalIpv6Addrs: [String]
    public let activeLocalIpv4Addrs: [String]

    private enum CodingKeys: String, CodingKey {
        case version, running, status, relayOnly, communityRelaysEnabled, splitDnsEnabled, cgnatIpv4Enabled
        case inboundPairingAllowed, revokedPeersCount
        case exitNodeId, uptimeSec, mtu, overlayIpv6Prefix, cgnatIpv4Prefix
        case overlayIpv6Dns, cgnatIpv4Dns, overlayIpv6Shifted, overlayIpv6ShiftReason
        case cgnatIpv4Shifted, cgnatIpv4ShiftReason
        case addressSpaceProbeSource, addressSpaceConflicts
        case local, metrics, peers, dnsBindings, relays, events, underlayExcludedIps
        case activeLocalIpv6Addrs, activeLocalIpv4Addrs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(String.self, forKey: .version)
        running = try c.decode(Bool.self, forKey: .running)
        status = try c.decode(String.self, forKey: .status)
        relayOnly = try c.decode(Bool.self, forKey: .relayOnly)
        communityRelaysEnabled = try c.decodeIfPresent(Bool.self, forKey: .communityRelaysEnabled) ?? false
        splitDnsEnabled = try c.decode(Bool.self, forKey: .splitDnsEnabled)
        cgnatIpv4Enabled = try c.decode(Bool.self, forKey: .cgnatIpv4Enabled)
        inboundPairingAllowed = try c.decodeIfPresent(Bool.self, forKey: .inboundPairingAllowed) ?? true
        revokedPeersCount = try c.decodeIfPresent(UInt64.self, forKey: .revokedPeersCount) ?? 0
        exitNodeId = try c.decodeIfPresent(String.self, forKey: .exitNodeId)
        uptimeSec = try c.decode(UInt64.self, forKey: .uptimeSec)
        mtu = try c.decode(UInt16.self, forKey: .mtu)
        overlayIpv6Prefix = try c.decode(String.self, forKey: .overlayIpv6Prefix)
        cgnatIpv4Prefix = try c.decode(String.self, forKey: .cgnatIpv4Prefix)
        overlayIpv6Dns = try c.decodeIfPresent(String.self, forKey: .overlayIpv6Dns)
        cgnatIpv4Dns = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4Dns)
        overlayIpv6Shifted = try c.decodeIfPresent(Bool.self, forKey: .overlayIpv6Shifted) ?? false
        overlayIpv6ShiftReason = try c.decodeIfPresent(String.self, forKey: .overlayIpv6ShiftReason)
        cgnatIpv4Shifted = try c.decodeIfPresent(Bool.self, forKey: .cgnatIpv4Shifted) ?? false
        cgnatIpv4ShiftReason = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4ShiftReason)
        addressSpaceProbeSource = try c.decodeIfPresent(String.self, forKey: .addressSpaceProbeSource)
        addressSpaceConflicts = try c.decodeIfPresent([String].self, forKey: .addressSpaceConflicts) ?? []
        local = try c.decode(LocalNodeSnapshot.self, forKey: .local)
        metrics = try c.decode(MetricsSnapshot.self, forKey: .metrics)
        peers = try c.decodeIfPresent([PeerSnapshot].self, forKey: .peers) ?? []
        dnsBindings = try c.decodeIfPresent([DnsBindingSnapshot].self, forKey: .dnsBindings) ?? []
        relays = try c.decodeIfPresent([RelaySnapshot].self, forKey: .relays) ?? []
        events = try c.decodeIfPresent([EventSnapshot].self, forKey: .events) ?? []
        underlayExcludedIps = try c.decodeIfPresent([String].self, forKey: .underlayExcludedIps) ?? []
        activeLocalIpv6Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv6Addrs) ?? []
        activeLocalIpv4Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv4Addrs) ?? []
    }

    public struct LocalNodeSnapshot: Decodable, Sendable {
        public let nodeId: String
        public let shortId: String
        public let name: String
        public let fqdn: String
        public let overlayIpv6: String
        public let cgnatIpv4: String
        public let listenAddr: String
    }

    public struct MetricsSnapshot: Decodable, Sendable {
        public let rxBytesTotal: UInt64
        public let txBytesTotal: UInt64
        public let rxPacketsTotal: UInt64
        public let txPacketsTotal: UInt64
        public let rxMbps: Double
        public let txMbps: Double
        public let spoofDropsTotal: UInt64
        public let txQueueDropsTotal: UInt64
        public let rxQueueDropsTotal: UInt64
        public let dnsQueriesAnswered: UInt64
        public let duplicatePeerDetections: UInt64
        public let peersOnline: UInt64
        public let peersTotal: UInt64
        public let directPeers: UInt64
        public let relayedPeers: UInt64
        public let tcpRelayedPeers: UInt64
        public let dynamicTcpTrunks: UInt64
        public let maxDynamicTcpTrunks: UInt64
        public let inFlightQueries: UInt64
        public let maxInFlightQueries: UInt64
        public let perPeerUdpRelayCap: UInt64
        public let perPeerTcpRelayCap: UInt64
        public let dnsRefreshInSec: UInt64
        public let rekeyInSec: UInt64?
        public let configuredUdpRelays: UInt64?
        public let configuredTcpRelays: UInt64?
        public let healthyRelays: UInt64?
        public let relaysTotal: UInt64?
        public let nonIpDropsTotal: UInt64?
        public let totalRekeys: UInt64?

        private enum CodingKeys: String, CodingKey {
            case rxBytesTotal, txBytesTotal, rxPacketsTotal, txPacketsTotal
            case rxMbps, txMbps, spoofDropsTotal, txQueueDropsTotal, rxQueueDropsTotal
            case dnsQueriesAnswered, duplicatePeerDetections, peersOnline, peersTotal, directPeers, relayedPeers
            case tcpRelayedPeers, dynamicTcpTrunks, maxDynamicTcpTrunks
            case inFlightQueries, maxInFlightQueries
            case perPeerUdpRelayCap, perPeerTcpRelayCap
            case dnsRefreshInSec, rekeyInSec
            case configuredUdpRelays, configuredTcpRelays, healthyRelays, relaysTotal
            case nonIpDropsTotal, totalRekeys
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            rxBytesTotal = try c.decodeIfPresent(UInt64.self, forKey: .rxBytesTotal) ?? 0
            txBytesTotal = try c.decodeIfPresent(UInt64.self, forKey: .txBytesTotal) ?? 0
            rxPacketsTotal = try c.decodeIfPresent(UInt64.self, forKey: .rxPacketsTotal) ?? 0
            txPacketsTotal = try c.decodeIfPresent(UInt64.self, forKey: .txPacketsTotal) ?? 0
            rxMbps = try c.decodeIfPresent(Double.self, forKey: .rxMbps) ?? 0.0
            txMbps = try c.decodeIfPresent(Double.self, forKey: .txMbps) ?? 0.0
            spoofDropsTotal = try c.decodeIfPresent(UInt64.self, forKey: .spoofDropsTotal) ?? 0
            txQueueDropsTotal = try c.decodeIfPresent(UInt64.self, forKey: .txQueueDropsTotal) ?? 0
            rxQueueDropsTotal = try c.decodeIfPresent(UInt64.self, forKey: .rxQueueDropsTotal) ?? 0
            dnsQueriesAnswered = try c.decodeIfPresent(UInt64.self, forKey: .dnsQueriesAnswered) ?? 0
            duplicatePeerDetections = try c.decodeIfPresent(UInt64.self, forKey: .duplicatePeerDetections) ?? 0
            peersOnline = try c.decodeIfPresent(UInt64.self, forKey: .peersOnline) ?? 0
            peersTotal = try c.decodeIfPresent(UInt64.self, forKey: .peersTotal) ?? 0
            directPeers = try c.decodeIfPresent(UInt64.self, forKey: .directPeers) ?? 0
            relayedPeers = try c.decodeIfPresent(UInt64.self, forKey: .relayedPeers) ?? 0
            tcpRelayedPeers = try c.decodeIfPresent(UInt64.self, forKey: .tcpRelayedPeers) ?? 0
            let defaults = NcmeshSettings.standard
            dynamicTcpTrunks = try c.decodeIfPresent(UInt64.self, forKey: .dynamicTcpTrunks) ?? 0
            maxDynamicTcpTrunks = try c.decodeIfPresent(UInt64.self, forKey: .maxDynamicTcpTrunks)
                ?? UInt64(defaults.capacity.dynamicTcpTrunksMax)
            inFlightQueries = try c.decodeIfPresent(UInt64.self, forKey: .inFlightQueries) ?? 0
            maxInFlightQueries = try c.decodeIfPresent(UInt64.self, forKey: .maxInFlightQueries)
                ?? UInt64(defaults.capacity.inFlightQueriesMax)
            perPeerUdpRelayCap = try c.decodeIfPresent(UInt64.self, forKey: .perPeerUdpRelayCap)
                ?? UInt64(defaults.capacity.perPeerLearnedUdpCap)
            perPeerTcpRelayCap = try c.decodeIfPresent(UInt64.self, forKey: .perPeerTcpRelayCap)
                ?? UInt64(defaults.capacity.perPeerLearnedTcpCap)
            dnsRefreshInSec = try c.decodeIfPresent(UInt64.self, forKey: .dnsRefreshInSec)
                ?? UInt64(defaults.telemetry.dnsRefreshIntervalSeconds)
            rekeyInSec = try c.decodeIfPresent(UInt64.self, forKey: .rekeyInSec)
            configuredUdpRelays = try c.decodeIfPresent(UInt64.self, forKey: .configuredUdpRelays)
            configuredTcpRelays = try c.decodeIfPresent(UInt64.self, forKey: .configuredTcpRelays)
            healthyRelays = try c.decodeIfPresent(UInt64.self, forKey: .healthyRelays)
            relaysTotal = try c.decodeIfPresent(UInt64.self, forKey: .relaysTotal)
            nonIpDropsTotal = try c.decodeIfPresent(UInt64.self, forKey: .nonIpDropsTotal)
            totalRekeys = try c.decodeIfPresent(UInt64.self, forKey: .totalRekeys)
        }
    }

    public struct PeerSnapshot: Decodable, Sendable {
        public let id: String
        public let shortId: String
        public let name: String
        public let fqdn: String
        public let overlayIpv6: String
        public let cgnatIpv4: String
        public let role: String
        public let floor: UInt64
        public let canExit: Bool
        public let isActiveExit: Bool
        public let status: String
        public let transportKind: String
        public let transportLabel: String
        public let endpoint: String?
        public let rttMs: UInt64?
        public let rttMinMs: UInt64?
        public let rttMaxMs: UInt64?
        public let rttAvgMs: Double?
        public let jitterMs: Double?
        public let lastPingRttMs: UInt64?
        public let lossPct: Double?
        public let lossBp: UInt32?
        public let rxMbps: Double
        public let txMbps: Double
        public let rxBytes: UInt64
        public let txBytes: UInt64
        public let rxRawBytes: UInt64
        public let rxPackets: UInt64
        public let txPackets: UInt64
        public let rxMessages: UInt64
        public let spoofDrops: UInt64
        public let txDrops: UInt64
        public let nonIpDrops: UInt64
        public let sessionUptimeSec: UInt64
        public let lastRxAgeSec: UInt64?
        public let lastTxAgeSec: UInt64?
        public let lastRecordSeq: UInt64?
        public let lastRecordNum: UInt64?
        public let migrationsTotal: UInt64
        public let rekeysTotal: UInt64
        public let reconnectsTotal: UInt64
        public let hopCount: UInt8
        public let clientTransport: String?
        public let historyRtt: [Double]
        public let historyMbps: [Double]
        public let hops: [HopSnapshot]
        public let edges: [EdgeSnapshot]
        public let candidates: [CandidateSnapshot]
        public let note: String

        private enum CodingKeys: String, CodingKey {
            case id, shortId, name, fqdn, overlayIpv6, cgnatIpv4, role, floor
            case canExit, isActiveExit, status, transportKind, transportLabel, endpoint
            case rttMs, rttMinMs, rttMaxMs, rttAvgMs, jitterMs, lastPingRttMs, lossPct, lossBp
            case rxMbps, txMbps, rxBytes, txBytes, rxRawBytes, rxPackets, txPackets, rxMessages
            case spoofDrops, txDrops, nonIpDrops
            case sessionUptimeSec, lastRxAgeSec, lastTxAgeSec, lastRecordSeq, lastRecordNum
            case migrationsTotal, rekeysTotal, reconnectsTotal, hopCount, clientTransport
            case historyRtt, historyMbps, hops, edges, candidates, note
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            shortId = try c.decode(String.self, forKey: .shortId)
            name = try c.decode(String.self, forKey: .name)
            fqdn = try c.decode(String.self, forKey: .fqdn)
            overlayIpv6 = try c.decode(String.self, forKey: .overlayIpv6)
            cgnatIpv4 = try c.decode(String.self, forKey: .cgnatIpv4)
            role = try c.decode(String.self, forKey: .role)
            floor = try c.decode(UInt64.self, forKey: .floor)
            canExit = try c.decode(Bool.self, forKey: .canExit)
            isActiveExit = try c.decode(Bool.self, forKey: .isActiveExit)
            status = try c.decode(String.self, forKey: .status)
            transportKind = try c.decode(String.self, forKey: .transportKind)
            transportLabel = try c.decode(String.self, forKey: .transportLabel)
            endpoint = try c.decodeIfPresent(String.self, forKey: .endpoint)
            rttMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMs)
            rttMinMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMinMs)
            rttMaxMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMaxMs)
            rttAvgMs = try c.decodeIfPresent(Double.self, forKey: .rttAvgMs)
            jitterMs = try c.decodeIfPresent(Double.self, forKey: .jitterMs)
            lastPingRttMs = try c.decodeIfPresent(UInt64.self, forKey: .lastPingRttMs)
            lossPct = try c.decodeIfPresent(Double.self, forKey: .lossPct)
            lossBp = try c.decodeIfPresent(UInt32.self, forKey: .lossBp)
            rxMbps = try c.decodeIfPresent(Double.self, forKey: .rxMbps) ?? 0.0
            txMbps = try c.decodeIfPresent(Double.self, forKey: .txMbps) ?? 0.0
            rxBytes = try c.decodeIfPresent(UInt64.self, forKey: .rxBytes) ?? 0
            txBytes = try c.decodeIfPresent(UInt64.self, forKey: .txBytes) ?? 0
            rxRawBytes = try c.decodeIfPresent(UInt64.self, forKey: .rxRawBytes) ?? 0
            rxPackets = try c.decodeIfPresent(UInt64.self, forKey: .rxPackets) ?? 0
            txPackets = try c.decodeIfPresent(UInt64.self, forKey: .txPackets) ?? 0
            rxMessages = try c.decodeIfPresent(UInt64.self, forKey: .rxMessages) ?? 0
            spoofDrops = try c.decodeIfPresent(UInt64.self, forKey: .spoofDrops) ?? 0
            txDrops = try c.decodeIfPresent(UInt64.self, forKey: .txDrops) ?? 0
            nonIpDrops = try c.decodeIfPresent(UInt64.self, forKey: .nonIpDrops) ?? 0
            sessionUptimeSec = try c.decodeIfPresent(UInt64.self, forKey: .sessionUptimeSec) ?? 0
            lastRxAgeSec = try c.decodeIfPresent(UInt64.self, forKey: .lastRxAgeSec)
            lastTxAgeSec = try c.decodeIfPresent(UInt64.self, forKey: .lastTxAgeSec)
            lastRecordSeq = try c.decodeIfPresent(UInt64.self, forKey: .lastRecordSeq)
            lastRecordNum = try c.decodeIfPresent(UInt64.self, forKey: .lastRecordNum)
            migrationsTotal = try c.decodeIfPresent(UInt64.self, forKey: .migrationsTotal) ?? 0
            rekeysTotal = try c.decodeIfPresent(UInt64.self, forKey: .rekeysTotal) ?? 0
            reconnectsTotal = try c.decodeIfPresent(UInt64.self, forKey: .reconnectsTotal) ?? 0
            hopCount = try c.decodeIfPresent(UInt8.self, forKey: .hopCount) ?? 0
            clientTransport = try c.decodeIfPresent(String.self, forKey: .clientTransport)
            historyRtt = try c.decodeIfPresent([Double].self, forKey: .historyRtt) ?? []
            historyMbps = try c.decodeIfPresent([Double].self, forKey: .historyMbps) ?? []
            hops = try c.decodeIfPresent([HopSnapshot].self, forKey: .hops) ?? []
            edges = try c.decodeIfPresent([EdgeSnapshot].self, forKey: .edges) ?? []
            candidates = try c.decodeIfPresent([CandidateSnapshot].self, forKey: .candidates) ?? []
            note = try c.decodeIfPresent(String.self, forKey: .note) ?? ""
        }
    }

    public struct HopSnapshot: Decodable, Sendable {
        public let label: String
        public let sub: String
        public let kind: String
        public let detail: String?
    }

    public struct EdgeSnapshot: Decodable, Sendable {
        public let label: String
        public let rtt: String
        public let style: String
    }

    public struct CandidateSnapshot: Decodable, Sendable {
        public let path: String
        public let rttMs: UInt64?
        public let lossPct: Double?
        public let score: Double?
        public let active: Bool
    }

    public struct RelayEndpointSnapshot: Decodable, Sendable {
        public let addr: String
        public let ip: String
        public let family: String
        public let rttMs: UInt64?
        public let status: String
        public let live: Bool
    }

    public struct RelaySnapshot: Decodable, Sendable {
        public let addr: String
        public let proto: String
        public let scope: String
        public let ips: String
        public let rttMs: UInt64?
        public let lossPct: Double
        public let status: String
        public let resolvedEndpoints: [RelayEndpointSnapshot]?
    }

    public struct EventSnapshot: Decodable, Sendable {
        public let seq: UInt64
        public let ts: String
        public let kind: String
        public let tone: String
        public let title: String
        public let detail: String
    }

    public struct DnsBindingSnapshot: Decodable, Equatable, Sendable {
        public let label: String
        public let fqdn: String
        public let nodeId: String
        public let overlayIpv6: String
        public let cgnatIpv4: String
    }
}

public struct VpnUriPreviewPayload: Decodable, Sendable {
    public let valid: Bool
    public let peerName: String?
    public let fqdn: String?
    public let nodeId: String?
    public let shortId: String?
    public let overlayIpv6: String?
    public let cgnatIpv4: String?
    public let isPermanentPrivate: Bool
    public let embeddedRelay: String?
    public let hasQueryParams: Bool
    public let redactedUri: String
    public let error: String?
}

public struct IdentityBackupExportPayload: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let nodeId: String?
    public let shortId: String?
    public let peerFiles: UInt64
    public let hasDesktopState: Bool
    public let armored: String?
    public let error: String?

    public init(
        ok: Bool,
        nodeId: String?,
        shortId: String?,
        peerFiles: UInt64,
        hasDesktopState: Bool,
        armored: String?,
        error: String?
    ) {
        self.ok = ok
        self.nodeId = nodeId
        self.shortId = shortId
        self.peerFiles = peerFiles
        self.hasDesktopState = hasDesktopState
        self.armored = armored
        self.error = error
    }
}

public struct IdentityBackupImportPayload: Decodable, Equatable, Sendable {
    public let ok: Bool
    public let nodeId: String?
    public let shortId: String?
    public let peerFiles: UInt64
    public let restoredDesktopState: Bool
    public let sameIdentity: Bool
    public let error: String?

    public init(
        ok: Bool,
        nodeId: String?,
        shortId: String?,
        peerFiles: UInt64,
        restoredDesktopState: Bool,
        sameIdentity: Bool,
        error: String?
    ) {
        self.ok = ok
        self.nodeId = nodeId
        self.shortId = shortId
        self.peerFiles = peerFiles
        self.restoredDesktopState = restoredDesktopState
        self.sameIdentity = sameIdentity
        self.error = error
    }
}

public enum VpnSnapshotDecoder {
    public static func decode(_ json: String) throws -> VpnCoreSnapshot {
        guard let data = json.data(using: .utf8) else {
            throw VpnBridgeError.invalidUtf8
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try decoder.decode(VpnCoreSnapshot.self, from: data)
        } catch {
            throw VpnBridgeError.invalidSnapshotJson(error.localizedDescription)
        }
    }

    public static func decodeUriPreview(_ json: String) throws -> VpnUriPreviewPayload {
        guard let data = json.data(using: .utf8) else {
            throw VpnBridgeError.invalidUtf8
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try decoder.decode(VpnUriPreviewPayload.self, from: data)
        } catch {
            throw VpnBridgeError.invalidSnapshotJson(error.localizedDescription)
        }
    }

    public static func decodeIdentityExport(_ json: String) throws -> IdentityBackupExportPayload {
        guard let data = json.data(using: .utf8) else {
            throw VpnBridgeError.invalidUtf8
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try decoder.decode(IdentityBackupExportPayload.self, from: data)
        } catch {
            throw VpnBridgeError.invalidSnapshotJson(error.localizedDescription)
        }
    }

    public static func decodeIdentityImport(_ json: String) throws -> IdentityBackupImportPayload {
        guard let data = json.data(using: .utf8) else {
            throw VpnBridgeError.invalidUtf8
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try decoder.decode(IdentityBackupImportPayload.self, from: data)
        } catch {
            throw VpnBridgeError.invalidSnapshotJson(error.localizedDescription)
        }
    }

    public static func decodeIdentities(_ json: String) throws -> HubIdentitiesPayload {
        guard let data = json.data(using: .utf8) else {
            throw VpnBridgeError.invalidUtf8
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try decoder.decode(HubIdentitiesPayload.self, from: data)
        } catch {
            throw VpnBridgeError.invalidSnapshotJson(error.localizedDescription)
        }
    }
}

// MARK: - Inbound Packet Callback Trampoline

private final class InboundCallbackBox: @unchecked Sendable {
    let handler: @Sendable (Data, UInt8) -> Void

    init(handler: @escaping @Sendable (Data, UInt8) -> Void) {
        self.handler = handler
    }
}

private let cInboundTrampoline: NcmeshInboundPacketCallback = { context, packetPtr, length, af in
    guard let context, let packetPtr, length > 0 else { return }
    let box = Unmanaged<InboundCallbackBox>.fromOpaque(context).takeUnretainedValue()
    let data = Data(bytes: packetPtr, count: length)
    box.handler(data, af)
}

// MARK: - POSIX Read-Write Lock Wrapper

/// Lightweight `pthread_rwlock_t` wrapper so concurrent L3 dataplane packet injection and
/// Rust FFI queries share read access without blocking each other, while `shutdown()` and
/// `setInboundCallback` acquire exclusive write access for lifetime safety.
private final class PosixReadWriteLock: @unchecked Sendable {
    private var rwlock = pthread_rwlock_t()

    init() {
        let rc = pthread_rwlock_init(&rwlock, nil)
        precondition(rc == 0, "pthread_rwlock_init failed with errno \(rc)")
    }

    deinit {
        pthread_rwlock_destroy(&rwlock)
    }

    func withReadLock<T>(_ body: () throws -> T) rethrows -> T {
        let rc = pthread_rwlock_rdlock(&rwlock)
        precondition(rc == 0, "pthread_rwlock_rdlock failed with errno \(rc)")
        defer { pthread_rwlock_unlock(&rwlock) }
        return try body()
    }

    func withWriteLock<T>(_ body: () throws -> T) rethrows -> T {
        let rc = pthread_rwlock_wrlock(&rwlock)
        precondition(rc == 0, "pthread_rwlock_wrlock failed with errno \(rc)")
        defer { pthread_rwlock_unlock(&rwlock) }
        return try body()
    }
}

// MARK: - VpnFFIBridge

/// Safe, thread-safe Swift wrapper around the `ncmesh-vpn-core` C ABI (`ncmesh_vpn.h`).
public final class VpnFFIBridge: VpnEngineBackend, @unchecked Sendable {
    private let rwLock = PosixReadWriteLock()
    private var handle: OpaquePointer?
    private var retainedCallbackContext: UnsafeMutableRawPointer?

    public let stateDirectoryURL: URL

    /// Sanitizes a candidate node label (stripping `.local`/`.mesh`, ASCII `[a-z0-9_-]`, bounded length).
    public static func sanitizeNodeName(_ raw: String, maxLength: Int) -> String? {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.hasSuffix(".local") {
            trimmed = String(trimmed.dropLast(6))
        } else if lower.hasSuffix(".mesh") {
            trimmed = String(trimmed.dropLast(5))
        }
        let sanitized = trimmed
            .lowercased()
            .replacingOccurrences(of: " ", with: "-")
            .filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        let truncated = String(sanitized.prefix(max(1, maxLength)))
        return truncated.isEmpty ? nil : truncated
    }

    /// Non-blocking hostname derivation using `ProcessInfo.processInfo.hostName` (avoids blocking `Host.current()`).
    public static func defaultNonBlockingNodeName(settings: NcmeshSettings = .standard) -> String? {
        sanitizeNodeName(ProcessInfo.processInfo.hostName, maxLength: settings.maxNodeNameLength())
    }

    /// Probes the host routing table and interfaces from the unsandboxed GUI app so occupied
    /// CIDRs (`<iface>\t<cidr>\n`) can be handed off to the sandboxed `MeshTunnelExtension`.
    public static func probeHostOccupiedCidrs() -> String? {
        guard let raw = ncmesh_vpn_probe_host_occupied_cidrs() else {
            return nil
        }
        defer { ncmesh_vpn_free_string(raw) }
        let value = String(cString: raw)
        return value.isEmpty ? nil : value
    }

    public init(
        settings: NcmeshSettings = .standard,
        stateDir: URL? = nil,
        seedDir: URL? = nil,
        nodeName: String? = nil,
        listenAddr: String? = nil,
        useDefaultRelays: Bool = true,
        relayOnly: Bool = false,
        extraOccupiedCidrs: String? = nil
    ) throws {
        let resolvedStateDir = stateDir ?? settings.defaultStateDirectoryURL()
        try FileManager.default.createDirectory(at: resolvedStateDir, withIntermediateDirectories: true)
        KeychainSeedStore.excludeDirectoryFromBackup(resolvedStateDir)
        if let seedDir {
            try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
            try? FileManager.default.setAttributes(
                [.posixPermissions: settings.bundle.seedDirectoryPosixPermissions],
                ofItemAtPath: seedDir.path
            )
            KeychainSeedStore.excludeDirectoryFromBackup(seedDir)
        }
        self.stateDirectoryURL = resolvedStateDir

        let maxNameLen = settings.maxNodeNameLength()
        let rawName = nodeName ?? ProcessInfo.processInfo.hostName
        let resolvedName = Self.sanitizeNodeName(rawName, maxLength: maxNameLen)
        let normalizedExtraCidrs: String? = extraOccupiedCidrs.flatMap { $0.isEmpty ? nil : $0 }

        let created: OpaquePointer? = resolvedStateDir.path.withCString { statePtr in
            Self.withOptionalCString(seedDir?.path) { seedPtr in
                Self.withOptionalCString(resolvedName) { namePtr in
                    Self.withOptionalCString(listenAddr) { listenPtr in
                        if let normalizedExtraCidrs {
                            return normalizedExtraCidrs.withCString { extraPtr in
                                ncmesh_vpn_create_with_host_routes(
                                    statePtr,
                                    seedPtr,
                                    namePtr,
                                    listenPtr,
                                    useDefaultRelays,
                                    relayOnly,
                                    extraPtr
                                )
                            }
                        } else {
                            return ncmesh_vpn_create(
                                statePtr,
                                seedPtr,
                                namePtr,
                                listenPtr,
                                useDefaultRelays,
                                relayOnly
                            )
                        }
                    }
                }
            }
        }

        guard let created else {
            throw VpnBridgeError.engineUnavailable("ncmesh_vpn_create returned NULL for state dir \(resolvedStateDir.path)")
        }
        self.handle = created
    }

    deinit {
        shutdown()
    }

    /// Idempotently stops the engine, clears callbacks, and destroys the underlying C handle.
    public func shutdown() {
        let (handleToDestroy, callbackToRelease): (OpaquePointer?, UnsafeMutableRawPointer?) = rwLock.withWriteLock {
            let h = handle
            let cb = retainedCallbackContext
            handle = nil
            retainedCallbackContext = nil
            return (h, cb)
        }

        if let handleToDestroy {
            _ = ncmesh_vpn_set_inbound_callback(handleToDestroy, nil, nil)
            _ = ncmesh_vpn_stop(handleToDestroy)
            ncmesh_vpn_destroy(handleToDestroy)
        }
        if let callbackToRelease {
            Unmanaged<InboundCallbackBox>.fromOpaque(callbackToRelease).release()
        }
    }

    // MARK: - VpnEngineBackend

    public func start() throws {
        try withHandle { h in
            let code = ncmesh_vpn_start(h)
            if code != NCMESH_VPN_OK.rawValue && code != NCMESH_VPN_ERR_ALREADY_STARTED.rawValue {
                throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_start")
            }
        }
    }

    public func stop() throws {
        try withHandle { h in
            let code = ncmesh_vpn_stop(h)
            if code != NCMESH_VPN_OK.rawValue && code != NCMESH_VPN_ERR_NOT_STARTED.rawValue {
                throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_stop")
            }
        }
    }

    public func setRelayOnly(_ enabled: Bool) throws {
        try withHandle { h in
            try checkStatus(ncmesh_vpn_set_relay_only(h, enabled), operation: "ncmesh_vpn_set_relay_only")
        }
    }

    public func setCommunityRelaysEnabled(_ enabled: Bool) throws {
        try withHandle { h in
            try checkStatus(
                ncmesh_vpn_set_community_relays_enabled(h, enabled),
                operation: "ncmesh_vpn_set_community_relays_enabled"
            )
        }
    }

    public func setExitNode(_ peerNodeIdHex: String?) throws {
        try withHandle { h in
            let code: Int32 = Self.withOptionalCString(peerNodeIdHex) { ptr in
                ncmesh_vpn_set_exit_node(h, ptr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_set_exit_node")
        }
    }

    public func setPeerExitAllowed(peerNodeIdHex: String, allowed: Bool) throws {
        try withHandle { h in
            let code = peerNodeIdHex.withCString { ptr in
                ncmesh_vpn_set_peer_exit_allowed(h, ptr, allowed)
            }
            try checkStatus(code, operation: "ncmesh_vpn_set_peer_exit_allowed")
        }
    }

    public func setSplitDns(_ enabled: Bool) throws {
        try withHandle { h in
            try checkStatus(ncmesh_vpn_set_split_dns(h, enabled), operation: "ncmesh_vpn_set_split_dns")
        }
    }

    public func setCgnatIpv4(_ enabled: Bool) throws {
        try withHandle { h in
            try checkStatus(ncmesh_vpn_set_cgnat_ipv4(h, enabled), operation: "ncmesh_vpn_set_cgnat_ipv4")
        }
    }

    public func setInboundPairingAllowed(_ allowed: Bool) throws {
        try withHandle { h in
            try checkStatus(
                ncmesh_vpn_set_inbound_pairing_allowed(h, allowed),
                operation: "ncmesh_vpn_set_inbound_pairing_allowed"
            )
        }
    }

    public func pairUri(_ uri: String) throws {
        try withHandle { h in
            let code = uri.withCString { ptr in
                ncmesh_vpn_pair_uri(h, ptr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_pair_uri")
        }
    }

    public func shareUri(options: ShareUriOptions) throws -> String {
        try withHandle { h in
            let raw = ncmesh_vpn_share_uri(
                h,
                options.permanentPrivate,
                options.embedOperatorRelays,
                options.includeDirectLanHint
            )
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_share_uri")
        }
    }

    public func addRelay(address: String, proto: RelayProtocol) throws {
        try withHandle { h in
            let code = address.withCString { ptr in
                ncmesh_vpn_add_relay(h, ptr, proto == .tcp)
            }
            try checkStatus(code, operation: "ncmesh_vpn_add_relay")
        }
    }

    public func removeRelay(address: String, proto: RelayProtocol) throws {
        try withHandle { h in
            let code = address.withCString { ptr in
                ncmesh_vpn_remove_relay(h, ptr, proto == .tcp)
            }
            try checkStatus(code, operation: "ncmesh_vpn_remove_relay")
        }
    }

    public func restoreDefaultRelays() throws {
        try withHandle { h in
            try checkStatus(
                ncmesh_vpn_restore_default_relays(h),
                operation: "ncmesh_vpn_restore_default_relays"
            )
        }
    }

    public func reprobePeer(peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = peerNodeIdHex.withCString { ptr in
                ncmesh_vpn_reprobe_peer(h, ptr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_reprobe_peer")
        }
    }

    public func renamePeer(peerNodeIdHex: String, newName: String) throws {
        try withHandle { h in
            let code = peerNodeIdHex.withCString { peerPtr in
                newName.withCString { namePtr in
                    ncmesh_vpn_rename_peer(h, peerPtr, namePtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_rename_peer")
        }
    }

    public func bindDnsName(label: String, peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = label.withCString { labelPtr in
                peerNodeIdHex.withCString { peerPtr in
                    ncmesh_vpn_bind_dns_name(h, labelPtr, peerPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_bind_dns_name")
        }
    }

    public func unbindDnsName(label: String) throws {
        try withHandle { h in
            let code = label.withCString { labelPtr in
                ncmesh_vpn_unbind_dns_name(h, labelPtr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_unbind_dns_name")
        }
    }

    public func disconnectPeer(peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = peerNodeIdHex.withCString { ptr in
                ncmesh_vpn_disconnect_peer(h, ptr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_disconnect_peer")
        }
    }

    public func removePeer(peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = peerNodeIdHex.withCString { ptr in
                ncmesh_vpn_remove_peer(h, ptr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_remove_peer")
        }
    }

    public func pingPeer(peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = peerNodeIdHex.withCString { ptr in
                ncmesh_vpn_ping_peer(h, ptr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_ping_peer")
        }
    }

    public func notifyWake() throws {
        try withHandle { h in
            let code = ncmesh_vpn_notify_wake(h)
            if code != NCMESH_VPN_OK.rawValue && code != NCMESH_VPN_ERR_NOT_STARTED.rawValue {
                throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_notify_wake")
            }
        }
    }

    public func snapshotJson() throws -> String {
        try withHandle { h in
            let raw = ncmesh_vpn_snapshot_json(h)
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_snapshot_json")
        }
    }

    public func diagnosticsText() throws -> String {
        try withHandle { h in
            let raw = ncmesh_vpn_diagnostics_text(h)
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_diagnostics_text")
        }
    }

    // MARK: - Simultaneous Multi-Identity Hub FFI

    public func identitiesJson() throws -> String {
        try withHandle { h in
            let raw = ncmesh_vpn_identities_json(h)
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_identities_json")
        }
    }

    public func identities() throws -> HubIdentitiesPayload {
        let json = try identitiesJson()
        return try VpnSnapshotDecoder.decodeIdentities(json)
    }

    public func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) throws {
        try withHandle { h in
            let code = id.withCString { idPtr in
                ncmesh_vpn_identity_create(h, idPtr, ephemeral, autoStart)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_create")
        }
    }

    public func startIdentity(id: String) throws {
        try withHandle { h in
            let code = id.withCString { idPtr in
                ncmesh_vpn_identity_start(h, idPtr)
            }
            if code != NCMESH_VPN_OK.rawValue && code != NCMESH_VPN_ERR_ALREADY_STARTED.rawValue {
                throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_identity_start")
            }
        }
    }

    public func stopIdentity(id: String) throws {
        try withHandle { h in
            let code = id.withCString { idPtr in
                ncmesh_vpn_identity_stop(h, idPtr)
            }
            if code != NCMESH_VPN_OK.rawValue && code != NCMESH_VPN_ERR_NOT_STARTED.rawValue {
                throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_identity_stop")
            }
        }
    }

    public func deleteIdentity(id: String) throws {
        try withHandle { h in
            let code = id.withCString { idPtr in
                ncmesh_vpn_identity_delete(h, idPtr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_delete")
        }
    }

    public func snapshotJson(identityId: String) throws -> String {
        try withHandle { h in
            let raw = identityId.withCString { idPtr in
                ncmesh_vpn_identity_snapshot_json(h, idPtr)
            }
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_identity_snapshot_json")
        }
    }

    public func diagnosticsText(identityId: String) throws -> String {
        try withHandle { h in
            let raw = identityId.withCString { idPtr in
                ncmesh_vpn_identity_diagnostics_text(h, idPtr)
            }
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_identity_diagnostics_text")
        }
    }

    public func shareUri(identityId: String, options: ShareUriOptions) throws -> String {
        try withHandle { h in
            let raw = identityId.withCString { idPtr in
                ncmesh_vpn_identity_share_uri(
                    h,
                    idPtr,
                    options.permanentPrivate,
                    options.embedOperatorRelays,
                    options.includeDirectLanHint
                )
            }
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_identity_share_uri")
        }
    }

    public func pairUri(identityId: String, uri: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                uri.withCString { uriPtr in
                    ncmesh_vpn_identity_pair_uri(h, idPtr, uriPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_pair_uri")
        }
    }

    public func addRelay(identityId: String, address: String, proto: RelayProtocol) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                address.withCString { addrPtr in
                    ncmesh_vpn_identity_add_relay(h, idPtr, addrPtr, proto == .tcp)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_add_relay")
        }
    }

    public func removeRelay(identityId: String, address: String, proto: RelayProtocol) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                address.withCString { addrPtr in
                    ncmesh_vpn_identity_remove_relay(h, idPtr, addrPtr, proto == .tcp)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_remove_relay")
        }
    }

    public func restoreDefaultRelays(identityId: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                ncmesh_vpn_identity_restore_default_relays(h, idPtr)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_restore_default_relays")
        }
    }

    public func setRelayOnly(identityId: String, enabled: Bool) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                ncmesh_vpn_identity_set_relay_only(h, idPtr, enabled)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_relay_only")
        }
    }

    public func setCommunityRelaysEnabled(identityId: String, enabled: Bool) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                ncmesh_vpn_identity_set_community_relays_enabled(h, idPtr, enabled)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_community_relays_enabled")
        }
    }

    public func setExitNode(identityId: String, peerNodeIdHex: String?) throws {
        try withHandle { h in
            let code: Int32 = identityId.withCString { idPtr in
                Self.withOptionalCString(peerNodeIdHex) { peerPtr in
                    ncmesh_vpn_identity_set_exit_node(h, idPtr, peerPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_exit_node")
        }
    }

    public func setPeerExitAllowed(identityId: String, peerNodeIdHex: String, allowed: Bool) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                peerNodeIdHex.withCString { peerPtr in
                    ncmesh_vpn_identity_set_peer_exit_allowed(h, idPtr, peerPtr, allowed)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_peer_exit_allowed")
        }
    }

    public func setSplitDns(identityId: String, enabled: Bool) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                ncmesh_vpn_identity_set_split_dns(h, idPtr, enabled)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_split_dns")
        }
    }

    public func setCgnatIpv4(identityId: String, enabled: Bool) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                ncmesh_vpn_identity_set_cgnat_ipv4(h, idPtr, enabled)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_cgnat_ipv4")
        }
    }

    public func setInboundPairingAllowed(identityId: String, allowed: Bool) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                ncmesh_vpn_identity_set_inbound_pairing_allowed(h, idPtr, allowed)
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_set_inbound_pairing_allowed")
        }
    }

    public func reprobePeer(identityId: String, peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                peerNodeIdHex.withCString { peerPtr in
                    ncmesh_vpn_identity_reprobe_peer(h, idPtr, peerPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_reprobe_peer")
        }
    }

    public func renamePeer(identityId: String, peerNodeIdHex: String, newName: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                peerNodeIdHex.withCString { peerPtr in
                    newName.withCString { namePtr in
                        ncmesh_vpn_identity_rename_peer(h, idPtr, peerPtr, namePtr)
                    }
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_rename_peer")
        }
    }

    public func bindDnsName(identityId: String, label: String, peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                label.withCString { labelPtr in
                    peerNodeIdHex.withCString { peerPtr in
                        ncmesh_vpn_identity_bind_dns_name(h, idPtr, labelPtr, peerPtr)
                    }
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_bind_dns_name")
        }
    }

    public func unbindDnsName(identityId: String, label: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                label.withCString { labelPtr in
                    ncmesh_vpn_identity_unbind_dns_name(h, idPtr, labelPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_unbind_dns_name")
        }
    }

    public func disconnectPeer(identityId: String, peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                peerNodeIdHex.withCString { peerPtr in
                    ncmesh_vpn_identity_disconnect_peer(h, idPtr, peerPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_disconnect_peer")
        }
    }

    public func removePeer(identityId: String, peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                peerNodeIdHex.withCString { peerPtr in
                    ncmesh_vpn_identity_remove_peer(h, idPtr, peerPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_remove_peer")
        }
    }

    public func pingPeer(identityId: String, peerNodeIdHex: String) throws {
        try withHandle { h in
            let code = identityId.withCString { idPtr in
                peerNodeIdHex.withCString { peerPtr in
                    ncmesh_vpn_identity_ping_peer(h, idPtr, peerPtr)
                }
            }
            try checkStatus(code, operation: "ncmesh_vpn_identity_ping_peer")
        }
    }

    public func exportIdentityBackupJson(identityId: String, passphrase: String) throws -> String {
        try withHandle { h in
            let raw = identityId.withCString { idPtr in
                passphrase.withCString { passPtr in
                    ncmesh_vpn_identity_export_backup_json(h, idPtr, passPtr)
                }
            }
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_identity_export_backup_json")
        }
    }

    public func exportIdentityBackup(identityId: String, passphrase: String) throws -> IdentityBackupExportPayload {
        let json = try exportIdentityBackupJson(identityId: identityId, passphrase: passphrase)
        return try VpnSnapshotDecoder.decodeIdentityExport(json)
    }

    public func importIdentityBackupJson(
        identityId: String,
        armoredBackup: String,
        passphrase: String
    ) throws -> String {
        try withHandle { h in
            let raw = identityId.withCString { idPtr in
                armoredBackup.withCString { armoredPtr in
                    passphrase.withCString { passPtr in
                        ncmesh_vpn_identity_import_backup_json(h, idPtr, armoredPtr, passPtr)
                    }
                }
            }
            return try Self.takeOwnedCString(raw, operation: "ncmesh_vpn_identity_import_backup_json")
        }
    }

    public func importIdentityBackup(
        identityId: String,
        armoredBackup: String,
        passphrase: String
    ) throws -> IdentityBackupImportPayload {
        let json = try importIdentityBackupJson(
            identityId: identityId,
            armoredBackup: armoredBackup,
            passphrase: passphrase
        )
        return try VpnSnapshotDecoder.decodeIdentityImport(json)
    }

    // MARK: - L3 Packet Data Plane (used by PacketTunnelProvider & loopback tests)

    /// Injects an outbound L3 IPv4/IPv6 packet into the Rust engine.
    /// Returns `true` if queued/handled, or `false` if dropped due to bounded queue backpressure (`NCMESH_VPN_ERR_BUSY`).
    @discardableResult
    public func injectOutboundPacket(_ packet: Data) throws -> Bool {
        guard !packet.isEmpty else { return false }
        return try withHandle { h in
            let code: Int32 = packet.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                    return NCMESH_VPN_ERR_INVALID_ARG.rawValue
                }
                return ncmesh_vpn_inject_outbound_packet(h, base, packet.count)
            }
            if code == NCMESH_VPN_OK.rawValue {
                return true
            }
            if code == NCMESH_VPN_ERR_BUSY.rawValue {
                return false
            }
            throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_inject_outbound_packet")
        }
    }

    /// Registers or clears the inbound L3 packet callback (`(packetData, addressFamily)` where `af` is 4 or 6).
    public func setInboundCallback(_ handler: (@Sendable (Data, UInt8) -> Void)?) throws {
        var previousContext: UnsafeMutableRawPointer?
        try rwLock.withWriteLock {
            guard let h = handle else {
                throw VpnBridgeError.engineUnavailable("VpnFFIBridge handle has been shut down")
            }
            previousContext = retainedCallbackContext
            if let handler {
                let box = InboundCallbackBox(handler: handler)
                let opaque = Unmanaged.passRetained(box).toOpaque()
                let code = ncmesh_vpn_set_inbound_callback(h, cInboundTrampoline, opaque)
                if code != NCMESH_VPN_OK.rawValue {
                    Unmanaged<InboundCallbackBox>.fromOpaque(opaque).release()
                    throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_set_inbound_callback")
                }
                retainedCallbackContext = opaque
            } else {
                let code = ncmesh_vpn_set_inbound_callback(h, nil, nil)
                if code != NCMESH_VPN_OK.rawValue {
                    throw VpnBridgeError.ffiError(code: code, operation: "ncmesh_vpn_set_inbound_callback(nil)")
                }
                retainedCallbackContext = nil
            }
        }
        if let previousContext {
            Unmanaged<InboundCallbackBox>.fromOpaque(previousContext).release()
        }
    }

    // MARK: - Stateless URI Preview via Rust FFI

    public func parseUriPreview(_ uri: String) throws -> VpnUriPreviewPayload {
        try Self.parseUriPreview(uri)
    }

    public static func parseUriPreview(_ uri: String) throws -> VpnUriPreviewPayload {
        let raw = uri.withCString { ptr in
            ncmesh_vpn_parse_uri_preview_json(ptr)
        }
        let json = try takeOwnedCString(raw, operation: "ncmesh_vpn_parse_uri_preview_json")
        return try VpnSnapshotDecoder.decodeUriPreview(json)
    }

    // MARK: - Cross-OS Encrypted Identity Backup & Restore via Rust FFI

    /// Exports `<seedDir>/.crypto_seed`, `<stateDir>/peers/*`, and desktop state into a
    /// passphrase-encrypted ASCII-armored `.ncmesh-id` JSON payload.
    public static func exportIdentityBackupJson(
        stateDir: URL,
        seedDir: URL? = nil,
        passphrase: String
    ) throws -> String {
        let raw: UnsafeMutablePointer<CChar>? = stateDir.path.withCString { statePtr in
            Self.withOptionalCString(seedDir?.path) { seedPtr in
                passphrase.withCString { passPtr in
                    ncmesh_vpn_export_identity_backup_json(statePtr, seedPtr, passPtr)
                }
            }
        }
        return try takeOwnedCString(raw, operation: "ncmesh_vpn_export_identity_backup_json")
    }

    public static func exportIdentityBackup(
        stateDir: URL,
        seedDir: URL? = nil,
        passphrase: String
    ) throws -> IdentityBackupExportPayload {
        let json = try exportIdentityBackupJson(stateDir: stateDir, seedDir: seedDir, passphrase: passphrase)
        return try VpnSnapshotDecoder.decodeIdentityExport(json)
    }

    /// Verifies, decrypts, and atomically restores an ASCII-armored `.ncmesh-id` backup.
    public static func importIdentityBackupJson(
        stateDir: URL,
        seedDir: URL? = nil,
        armoredBackup: String,
        passphrase: String
    ) throws -> String {
        let raw: UnsafeMutablePointer<CChar>? = stateDir.path.withCString { statePtr in
            Self.withOptionalCString(seedDir?.path) { seedPtr in
                armoredBackup.withCString { armoredPtr in
                    passphrase.withCString { passPtr in
                        ncmesh_vpn_import_identity_backup_json(statePtr, seedPtr, armoredPtr, passPtr)
                    }
                }
            }
        }
        return try takeOwnedCString(raw, operation: "ncmesh_vpn_import_identity_backup_json")
    }

    public static func importIdentityBackup(
        stateDir: URL,
        seedDir: URL? = nil,
        armoredBackup: String,
        passphrase: String
    ) throws -> IdentityBackupImportPayload {
        let json = try importIdentityBackupJson(
            stateDir: stateDir,
            seedDir: seedDir,
            armoredBackup: armoredBackup,
            passphrase: passphrase
        )
        return try VpnSnapshotDecoder.decodeIdentityImport(json)
    }

    // MARK: - Private FFI Helpers

    private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        try rwLock.withReadLock {
            guard let h = handle else {
                throw VpnBridgeError.engineUnavailable("VpnFFIBridge handle has been shut down")
            }
            return try body(h)
        }
    }

    private func checkStatus(_ code: Int32, operation: String) throws {
        if code != NCMESH_VPN_OK.rawValue {
            throw VpnBridgeError.ffiError(code: code, operation: operation)
        }
    }

    private static func takeOwnedCString(_ ptr: UnsafeMutablePointer<CChar>?, operation: String) throws -> String {
        guard let ptr else {
            throw VpnBridgeError.ffiError(code: NCMESH_VPN_ERR_INTERNAL.rawValue, operation: operation)
        }
        defer { ncmesh_vpn_free_string(ptr) }
        return String(cString: ptr)
    }

    private static func withOptionalCString<R>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
        if let string {
            return string.withCString { body($0) }
        }
        return body(nil)
    }
}
