import Foundation

// MARK: - Navigation & Mode Enums

public enum MainTab: String, CaseIterable, Identifiable, Sendable {
    case peers
    case identities
    case relays
    case pair
    case events
    case settings

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .peers: return "Peers & Paths"
        case .identities: return "Identities"
        case .relays: return "Relays"
        case .pair: return "Pair & Share"
        case .events: return "Live Events"
        case .settings: return "Tunnel & Security"
        }
    }

    public var systemImage: String {
        switch self {
        case .peers: return "point.3.connected.trianglepath.dotted"
        case .identities: return "person.2.badge.key"
        case .relays: return "server.rack"
        case .pair: return "link"
        case .events: return "waveform.path.ecg"
        case .settings: return "shield.lefthalf.filled"
        }
    }
}

public enum EventFilter: String, CaseIterable, Identifiable, Sendable {
    case all
    case route
    case security

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .all: return "All"
        case .route: return "Routes"
        case .security: return "Security"
        }
    }
}

public enum DemoScenario: String, CaseIterable, Identifiable, Sendable {
    case healthy
    case corp
    case failover
    case wake

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .healthy: return "Normal"
        case .corp: return "UDP Blocked (TCP/443)"
        case .failover: return "Relay Failover"
        case .wake: return "Sleep / Wake"
        }
    }

    public var caption: String {
        switch self {
        case .healthy: return "Direct LAN + 2-hop federated relay"
        case .corp: return "100% UDP egress blocked — automatic Tier-3 TCP/443 bridge"
        case .failover: return "relay-fra 22% probe loss — federated reroute via relay-lon in 940 ms"
        case .wake: return "macOS wake detected via MonotonicClock — re-probing active circuits"
        }
    }
}

public enum EngineMode: String, CaseIterable, Identifiable, Sendable {
    case liveLocal
    case systemExtension
    case preview

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .liveLocal: return "Local Mesh (In-Process)"
        case .systemExtension: return "System Extension (\(NcmeshSettings.standard.tunnel.defaultInterfaceName))"
        case .preview: return "Demo Scenarios (Mock)"
        }
    }

    public var shortLabel: String {
        switch self {
        case .liveLocal: return "Local Mesh"
        case .systemExtension: return "System Extension"
        case .preview: return "Demo Scenarios"
        }
    }
}

// MARK: - Semantic Tones & Status

/// Semantic tone used exclusively to encode link/tunnel state.
public enum SemanticTone: String, Sendable, Hashable {
    case ok
    case primary
    case warn
    case error
    case neutral
}

public enum ConnectionStatus: String, Sendable, Hashable {
    case connected
    case reconnecting
    case offline

    public var displayTitle: String {
        switch self {
        case .connected: return "Connected"
        case .reconnecting: return "Reconnecting…"
        case .offline: return "Offline"
        }
    }
}

public enum PeerConnectionStatus: String, Sendable, Hashable {
    case connected
    case reconnecting
    case offline

    public var displayTitle: String {
        switch self {
        case .connected: return "Online"
        case .reconnecting: return "Reconnecting…"
        case .offline: return "Offline"
        }
    }
}

// MARK: - Peer & Topology Models

public enum HopKind: String, Sendable, Hashable {
    case endpoint
    case relay
}

public struct HopNode: Identifiable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let subtitle: String
    public let kind: HopKind
    public let detail: String?

    public init(
        id: String = UUID().uuidString,
        label: String,
        subtitle: String,
        kind: HopKind,
        detail: String? = nil
    ) {
        self.id = id
        self.label = label
        self.subtitle = subtitle
        self.kind = kind
        self.detail = detail
    }
}

public struct HopEdge: Identifiable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let rttText: String
    public let tone: SemanticTone

    public init(
        id: String = UUID().uuidString,
        label: String,
        rttText: String,
        tone: SemanticTone
    ) {
        self.id = id
        self.label = label
        self.rttText = rttText
        self.tone = tone
    }
}

public struct PathCandidate: Identifiable, Hashable, Sendable {
    public let id: String
    public let path: String
    public let rttMs: Double?
    public let lossPct: Double?
    public let scoreMs: Double?
    public let isActive: Bool

    public init(
        id: String = UUID().uuidString,
        path: String,
        rttMs: Double?,
        lossPct: Double?,
        scoreMs: Double?,
        isActive: Bool
    ) {
        self.id = id
        self.path = path
        self.rttMs = rttMs
        self.lossPct = lossPct
        self.scoreMs = scoreMs
        self.isActive = isActive
    }
}

public struct PeerItem: Identifiable, Hashable, Sendable {
    public let id: String
    public var nodeIdHex: String
    public var slug: String
    public var name: String
    public var shortId: String
    public var ipv6: String
    public var ipv4: String
    public var role: String
    public var floor: UInt64
    public var canExit: Bool
    public var status: PeerConnectionStatus
    public var transport: String
    public var endpoint: String?
    public var rttMs: Double?
    public var rttMinMs: UInt64?
    public var rttAvgMs: Double?
    public var rttMaxMs: UInt64?
    public var jitterMs: Double?
    public var lastPingRttMs: UInt64?
    public var lossPct: Double?
    public var lossBp: UInt32?
    public var rxMbps: Double
    public var txMbps: Double
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var rxRawBytes: UInt64
    public var rxPackets: UInt64
    public var txPackets: UInt64
    public var rxMessages: UInt64
    public var sessionUptimeSec: UInt64
    public var lastRxAgeSec: UInt64?
    public var lastTxAgeSec: UInt64?
    public var lastRecordSeq: UInt64?
    public var lastRecordNum: UInt64?
    public var migrationsTotal: UInt64
    public var rekeysTotal: UInt64
    public var reconnectsTotal: UInt64
    public var hopCount: UInt8
    public var clientTransport: String?
    public var spoofDrops: UInt64
    public var txDrops: UInt64
    public var nonIpDrops: UInt64
    public var historyRtt: [Double]
    public var historyMbps: [Double]
    public var hops: [HopNode]
    public var edges: [HopEdge]
    public var candidates: [PathCandidate]
    public var note: String

    public init(
        id: String,
        nodeIdHex: String,
        slug: String? = nil,
        name: String,
        shortId: String,
        ipv6: String,
        ipv4: String,
        role: String,
        floor: UInt64,
        canExit: Bool,
        status: PeerConnectionStatus,
        transport: String,
        endpoint: String? = nil,
        rttMs: Double?,
        rttMinMs: UInt64? = nil,
        rttAvgMs: Double? = nil,
        rttMaxMs: UInt64? = nil,
        jitterMs: Double? = nil,
        lastPingRttMs: UInt64? = nil,
        lossPct: Double?,
        lossBp: UInt32? = nil,
        rxMbps: Double,
        txMbps: Double,
        rxBytes: UInt64 = 0,
        txBytes: UInt64 = 0,
        rxRawBytes: UInt64 = 0,
        rxPackets: UInt64 = 0,
        txPackets: UInt64 = 0,
        rxMessages: UInt64 = 0,
        sessionUptimeSec: UInt64 = 0,
        lastRxAgeSec: UInt64? = nil,
        lastTxAgeSec: UInt64? = nil,
        lastRecordSeq: UInt64? = nil,
        lastRecordNum: UInt64? = nil,
        migrationsTotal: UInt64 = 0,
        rekeysTotal: UInt64 = 0,
        reconnectsTotal: UInt64 = 0,
        hopCount: UInt8 = 0,
        clientTransport: String? = nil,
        spoofDrops: UInt64 = 0,
        txDrops: UInt64 = 0,
        nonIpDrops: UInt64 = 0,
        historyRtt: [Double],
        historyMbps: [Double],
        hops: [HopNode],
        edges: [HopEdge],
        candidates: [PathCandidate],
        note: String
    ) {
        self.id = id
        self.nodeIdHex = nodeIdHex
        let trimmedSlug = slug?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.slug = trimmedSlug.isEmpty
            ? name.replacingOccurrences(of: ".mesh", with: "")
            : trimmedSlug
        self.name = name
        self.shortId = shortId
        self.ipv6 = ipv6
        self.ipv4 = ipv4
        self.role = role
        self.floor = floor
        self.canExit = canExit
        self.status = status
        self.transport = transport
        self.endpoint = endpoint
        self.rttMs = rttMs
        self.rttMinMs = rttMinMs
        self.rttAvgMs = rttAvgMs
        self.rttMaxMs = rttMaxMs
        self.jitterMs = jitterMs
        self.lastPingRttMs = lastPingRttMs
        self.lossPct = lossPct
        self.lossBp = lossBp
        self.rxMbps = rxMbps
        self.txMbps = txMbps
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.rxRawBytes = rxRawBytes
        self.rxPackets = rxPackets
        self.txPackets = txPackets
        self.rxMessages = rxMessages
        self.sessionUptimeSec = sessionUptimeSec
        self.lastRxAgeSec = lastRxAgeSec
        self.lastTxAgeSec = lastTxAgeSec
        self.lastRecordSeq = lastRecordSeq
        self.lastRecordNum = lastRecordNum
        self.migrationsTotal = migrationsTotal
        self.rekeysTotal = rekeysTotal
        self.reconnectsTotal = reconnectsTotal
        self.hopCount = hopCount
        self.clientTransport = clientTransport
        self.spoofDrops = spoofDrops
        self.txDrops = txDrops
        self.nonIpDrops = nonIpDrops
        self.historyRtt = historyRtt
        self.historyMbps = historyMbps
        self.hops = hops
        self.edges = edges
        self.candidates = candidates
        self.note = note
    }

    public var displayLabel: String {
        if !slug.isEmpty {
            return slug
        }
        let stripped = name.replacingOccurrences(of: ".mesh", with: "")
        return stripped.isEmpty ? shortId : stripped
    }

    public var isDirect: Bool {
        transport.hasPrefix("Direct")
    }

    public var isTcpFallback: Bool {
        transport.contains("TCP")
    }

    public var isOnline: Bool {
        status == .connected
    }

    /// Uses the larger of L3 IP bytes and raw authenticated mesh bytes so non-IP browser messages also report real volume.
    public var effectiveRxBytes: UInt64 {
        max(rxBytes, rxRawBytes)
    }

    /// Combined transferred bytes (effective RX + TX), saturating on overflow.
    public var totalTransferredBytes: UInt64 {
        let (sum, overflow) = effectiveRxBytes.addingReportingOverflow(txBytes)
        return overflow ? UInt64.max : sum
    }

    /// Human-readable client transport token (`Direct`, `UDP`, `TCP/443`, `WebRTC`, or fallback).
    public var displayClientTransport: String {
        switch clientTransport?.lowercased() {
        case "direct":
            return "Direct"
        case "udp":
            return "UDP"
        case "tcp":
            return "TCP/443"
        case "webrtc":
            return "WebRTC"
        case let other? where !other.isEmpty:
            return other
        default:
            if !isOnline {
                return "Offline"
            }
            if isDirect {
                return "Direct"
            }
            if isTcpFallback {
                return "TCP/443"
            }
            return "UDP"
        }
    }

    /// Active path score in ms from the selected candidate, falling back to `RTT + 5 ms/loss%` when available.
    public var activeScoreMs: Double? {
        if let active = candidates.first(where: { $0.isActive }), let score = active.scoreMs {
            return score
        }
        guard let rtt = rttMs else { return nil }
        let loss = lossPct ?? 0.0
        return rtt + 5.0 * loss
    }
}

// MARK: - Peer Stats Formatting Helpers

public enum PeerStatsFormatter {
    private static let kib: Double = 1024.0
    private static let mib: Double = 1024.0 * 1024.0
    private static let gib: Double = 1024.0 * 1024.0 * 1024.0

    /// Formats byte counts cleanly as `B`, `KB`, `MB`, or `GB`.
    public static func bytes(_ count: UInt64) -> String {
        if count < 1024 {
            return "\(count) B"
        }
        let d = Double(count)
        if d < mib {
            return String(format: "%.1f KB", d / kib)
        }
        if d < gib {
            return String(format: "%.1f MB", d / mib)
        }
        return String(format: "%.2f GB", d / gib)
    }

    /// Formats session uptime in seconds as compact `HH:MM:SS`.
    public static func uptime(_ seconds: UInt64) -> String {
        let hrs = seconds / 3600
        let mins = (seconds % 3600) / 60
        let secs = seconds % 60
        return String(format: "%02llu:%02llu:%02llu", hrs, mins, secs)
    }

    /// Formats relative age in seconds as `"just now"`, `"4s ago"`, `"2m ago"`, `"3h ago"`, `"2d ago"`, or `"—"`.
    public static func relativeAge(_ seconds: UInt64?) -> String {
        guard let sec = seconds else { return "—" }
        if sec == 0 {
            return "just now"
        }
        if sec < 60 {
            return "\(sec)s ago"
        }
        if sec < 3600 {
            return "\(sec / 60)m ago"
        }
        if sec < 86_400 {
            return "\(sec / 3600)h ago"
        }
        return "\(sec / 86_400)d ago"
    }

    /// Formats packet or message counters compactly while preserving exact integers below 10,000.
    public static func compactCount(_ count: UInt64) -> String {
        if count < 10_000 {
            return "\(count)"
        }
        if count < 1_000_000 {
            return String(format: "%.1fK", Double(count) / 1_000.0)
        }
        return String(format: "%.2fM", Double(count) / 1_000_000.0)
    }
}

// MARK: - DNS Binding Models

public struct DnsBindingItem: Identifiable, Hashable, Sendable {
    public let id: String
    public var label: String
    public var fqdn: String
    public var nodeIdHex: String
    public var overlayIpv6: String
    public var cgnatIpv4: String

    public init(
        id: String? = nil,
        label: String,
        fqdn: String,
        nodeIdHex: String,
        overlayIpv6: String,
        cgnatIpv4: String
    ) {
        self.id = id ?? label
        self.label = label
        self.fqdn = fqdn
        self.nodeIdHex = nodeIdHex
        self.overlayIpv6 = overlayIpv6
        self.cgnatIpv4 = cgnatIpv4
    }
}

// MARK: - Relay Models

public enum RelayProtocol: String, CaseIterable, Identifiable, Sendable, Hashable {
    case udp = "UDP"
    case tcp = "TCP"

    public var id: String { rawValue }

    public var pickerLabel: String {
        switch self {
        case .udp: return "UDP"
        case .tcp: return "TCP/443"
        }
    }
}

public enum RelayHealth: String, Sendable, Hashable {
    case healthy
    case degraded
    case probing
}

public struct RelayEndpointItem: Identifiable, Hashable, Sendable {
    public let id: String
    public var addr: String
    public var ip: String
    public var family: String
    public var rttMs: UInt64?
    public var health: RelayHealth
    public var isLive: Bool

    public init(
        id: String? = nil,
        addr: String,
        ip: String,
        family: String,
        rttMs: UInt64? = nil,
        health: RelayHealth,
        isLive: Bool = false
    ) {
        self.id = id ?? addr
        self.addr = addr
        self.ip = ip
        self.family = family
        self.rttMs = rttMs
        self.health = health
        self.isLive = isLive
    }
}

public struct RelayItem: Identifiable, Hashable, Sendable {
    public let id: String
    public var address: String
    public var proto: RelayProtocol
    public var scope: String
    public var resolvedIps: String
    public var resolvedEndpoints: [RelayEndpointItem]
    public var rttText: String
    public var lossText: String
    public var health: RelayHealth
    public var isPeerScoped: Bool

    public init(
        id: String = UUID().uuidString,
        address: String,
        proto: RelayProtocol,
        scope: String,
        resolvedIps: String,
        resolvedEndpoints: [RelayEndpointItem] = [],
        rttText: String,
        lossText: String,
        health: RelayHealth,
        isPeerScoped: Bool = false
    ) {
        self.id = id
        self.address = address
        self.proto = proto
        self.scope = scope
        self.resolvedIps = resolvedIps
        self.resolvedEndpoints = resolvedEndpoints
        self.rttText = rttText
        self.lossText = lossText
        self.health = health
        self.isPeerScoped = isPeerScoped
    }
}

// MARK: - Event Models

public enum EventKind: String, Sendable, Hashable {
    case route
    case security
}

public struct MeshLogEvent: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let timestamp: String
    public let kind: EventKind
    public let tone: SemanticTone
    public let title: String
    public let detail: String

    public init(
        id: UUID = UUID(),
        timestamp: String,
        kind: EventKind,
        tone: SemanticTone,
        title: String,
        detail: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.tone = tone
        self.title = title
        self.detail = detail
    }
}

// MARK: - Pairing & Redaction

public struct ShareUriOptions: Equatable, Sendable {
    public var permanentPrivate: Bool
    public var embedOperatorRelays: Bool
    public var includeDirectLanHint: Bool

    public init(
        permanentPrivate: Bool = true,
        embedOperatorRelays: Bool = true,
        includeDirectLanHint: Bool = false
    ) {
        self.permanentPrivate = permanentPrivate
        self.embedOperatorRelays = embedOperatorRelays
        self.includeDirectLanHint = includeDirectLanHint
    }
}

public struct ParsedPairingUri: Equatable, Sendable {
    public let isValid: Bool
    public let errorMessage: String?
    public let peerName: String
    public let peerId: String
    public let shortId: String?
    public let overlayIpv6: String?
    public let cgnatIpv4: String?
    public let isPermanentPrivate: Bool
    public let embeddedRelay: String
    public let hasQuerySecrets: Bool
    public let redactedUri: String

    public init(
        isValid: Bool,
        errorMessage: String?,
        peerName: String,
        peerId: String,
        shortId: String? = nil,
        overlayIpv6: String? = nil,
        cgnatIpv4: String? = nil,
        isPermanentPrivate: Bool,
        embeddedRelay: String,
        hasQuerySecrets: Bool,
        redactedUri: String
    ) {
        self.isValid = isValid
        self.errorMessage = errorMessage
        self.peerName = peerName
        self.peerId = peerId
        self.shortId = shortId
        self.overlayIpv6 = overlayIpv6
        self.cgnatIpv4 = cgnatIpv4
        self.isPermanentPrivate = isPermanentPrivate
        self.embeddedRelay = embeddedRelay
        self.hasQuerySecrets = hasQuerySecrets
        self.redactedUri = redactedUri
    }
}

// MARK: - Local Identity, Tunnel Posture, Capacity & Onboarding

public struct LocalIdentity: Equatable, Sendable {
    public var hostname: String
    public var shortId: String
    public var nodeIdHex: String
    public var ipv6: String
    public var ipv4: String
    public var defaultShareUri: String

    public init(
        hostname: String,
        shortId: String,
        nodeIdHex: String,
        ipv6: String,
        ipv4: String,
        defaultShareUri: String
    ) {
        self.hostname = hostname
        self.shortId = shortId
        self.nodeIdHex = nodeIdHex
        self.ipv6 = ipv6
        self.ipv4 = ipv4
        self.defaultShareUri = defaultShareUri
    }
}

/// Summary of one local identity slot managed simultaneously by `MultiIdentityHub`.
public struct LocalIdentitySummary: Identifiable, Hashable, Equatable, Decodable, Sendable {
    public let id: String
    public let kind: String
    public let generation: UInt64
    public let ephemeral: Bool
    public let running: Bool
    public let relayOnly: Bool
    public let communityRelaysEnabled: Bool
    public let splitDnsEnabled: Bool
    public let inboundPairingAllowed: Bool
    public let exitNodeId: String?
    public let exitNodeName: String?
    public let nodeId: String
    public let shortId: String
    public let overlayIpv6: String
    public let cgnatIpv4: String
    public let peersOnline: UInt64
    public let peersTotal: UInt64
    public let rxMbps: Double
    public let txMbps: Double
    public let dnsBindingsCount: UInt64

    public init(
        id: String,
        kind: String,
        generation: UInt64 = 0,
        ephemeral: Bool = false,
        running: Bool = false,
        relayOnly: Bool = false,
        communityRelaysEnabled: Bool = false,
        splitDnsEnabled: Bool = true,
        inboundPairingAllowed: Bool = true,
        exitNodeId: String? = nil,
        exitNodeName: String? = nil,
        nodeId: String,
        shortId: String,
        overlayIpv6: String,
        cgnatIpv4: String,
        peersOnline: UInt64 = 0,
        peersTotal: UInt64 = 0,
        rxMbps: Double = 0.0,
        txMbps: Double = 0.0,
        dnsBindingsCount: UInt64 = 0
    ) {
        self.id = id
        self.kind = kind
        self.generation = generation
        self.ephemeral = ephemeral
        self.running = running
        self.relayOnly = relayOnly
        self.communityRelaysEnabled = communityRelaysEnabled
        self.splitDnsEnabled = splitDnsEnabled
        self.inboundPairingAllowed = inboundPairingAllowed
        self.exitNodeId = exitNodeId
        self.exitNodeName = exitNodeName
        self.nodeId = nodeId
        self.shortId = shortId
        self.overlayIpv6 = overlayIpv6
        self.cgnatIpv4 = cgnatIpv4
        self.peersOnline = peersOnline
        self.peersTotal = peersTotal
        self.rxMbps = rxMbps
        self.txMbps = txMbps
        self.dnsBindingsCount = dnsBindingsCount
    }

    private enum CodingKeys: String, CodingKey {
        case id, kind, generation, ephemeral, running, relayOnly, communityRelaysEnabled
        case splitDnsEnabled, inboundPairingAllowed
        case exitNodeId, exitNodeName
        case nodeId, shortId, overlayIpv6, cgnatIpv4
        case peersOnline, peersTotal, rxMbps, txMbps, dnsBindingsCount
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "derived"
        generation = try c.decodeIfPresent(UInt64.self, forKey: .generation) ?? 0
        ephemeral = try c.decodeIfPresent(Bool.self, forKey: .ephemeral) ?? false
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        relayOnly = try c.decodeIfPresent(Bool.self, forKey: .relayOnly) ?? false
        communityRelaysEnabled = try c.decodeIfPresent(Bool.self, forKey: .communityRelaysEnabled) ?? false
        splitDnsEnabled = try c.decodeIfPresent(Bool.self, forKey: .splitDnsEnabled) ?? true
        inboundPairingAllowed = try c.decodeIfPresent(Bool.self, forKey: .inboundPairingAllowed) ?? true
        let rawExitId = try c.decodeIfPresent(String.self, forKey: .exitNodeId)
        exitNodeId = (rawExitId?.isEmpty == false) ? rawExitId : nil
        let rawExitName = try c.decodeIfPresent(String.self, forKey: .exitNodeName)
        exitNodeName = (rawExitName?.isEmpty == false) ? rawExitName : nil
        nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId) ?? ""
        shortId = try c.decodeIfPresent(String.self, forKey: .shortId) ?? ""
        overlayIpv6 = try c.decodeIfPresent(String.self, forKey: .overlayIpv6) ?? ""
        cgnatIpv4 = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4) ?? ""
        peersOnline = try c.decodeIfPresent(UInt64.self, forKey: .peersOnline) ?? 0
        peersTotal = try c.decodeIfPresent(UInt64.self, forKey: .peersTotal) ?? 0
        rxMbps = try c.decodeIfPresent(Double.self, forKey: .rxMbps) ?? 0.0
        txMbps = try c.decodeIfPresent(Double.self, forKey: .txMbps) ?? 0.0
        dnsBindingsCount = try c.decodeIfPresent(UInt64.self, forKey: .dnsBindingsCount) ?? 0
    }

    public var isDefault: Bool {
        id == "default" || kind == "default"
    }

    public var hasActiveExitNode: Bool {
        running && !(exitNodeId?.isEmpty ?? true)
    }

    public var exitDisplayName: String? {
        guard let id = exitNodeId, !id.isEmpty else { return nil }
        if let name = exitNodeName, !name.isEmpty {
            return name.hasSuffix(".mesh") ? name : "\(name).mesh"
        }
        return String(id.prefix(8))
    }

    public var kindBadgeLabel: String {
        switch kind.lowercased() {
        case "default":
            return "Master"
        case "imported":
            return "Imported"
        default:
            return generation > 0 ? "Derived #\(generation)" : "Derived"
        }
    }
}

/// Effective macOS system default-route (`0.0.0.0/0` & `::/0`) exit ownership across all simultaneous identities.
public enum SystemExitRouteState: Equatable, Sendable {
    /// No active identity has an exit node; only mesh overlay traffic enters `utun`.
    case none
    /// Exactly one active identity carries the Mac's default route.
    case active(identityId: String, peerId: String, peerName: String)
    /// `default` carries unbound OS default traffic; sibling identities only route sockets explicitly bound to their overlay IP.
    case defaultPrecedence(defaultPeerId: String, defaultPeerName: String, otherIdentityIds: [String])
    /// Multiple non-default active identities have exit nodes enabled; `MultiIdentityHub` drops ambiguous unbound default packets.
    case ambiguous(identityIds: [String])

    public var owningIdentityId: String? {
        switch self {
        case .active(let identityId, _, _):
            return identityId
        case .defaultPrecedence:
            return "default"
        case .none, .ambiguous:
            return nil
        }
    }

    public var isConflictOrOverlap: Bool {
        switch self {
        case .defaultPrecedence, .ambiguous:
            return true
        case .none, .active:
            return false
        }
    }
}

/// Hub-level response decoded from `ncmesh_vpn_identities_json` / `list_identities`.
public struct HubIdentitiesPayload: Decodable, Equatable, Sendable {
    public let identities: [LocalIdentitySummary]
    public let activeLocalIpv6Addrs: [String]
    public let activeLocalIpv4Addrs: [String]
    public let allUnderlayExcludedIps: [String]

    public init(
        identities: [LocalIdentitySummary],
        activeLocalIpv6Addrs: [String] = [],
        activeLocalIpv4Addrs: [String] = [],
        allUnderlayExcludedIps: [String] = []
    ) {
        self.identities = identities
        self.activeLocalIpv6Addrs = activeLocalIpv6Addrs
        self.activeLocalIpv4Addrs = activeLocalIpv4Addrs
        self.allUnderlayExcludedIps = allUnderlayExcludedIps
    }

    private enum CodingKeys: String, CodingKey {
        case identities, activeLocalIpv6Addrs, activeLocalIpv4Addrs, allUnderlayExcludedIps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        identities = try c.decodeIfPresent([LocalIdentitySummary].self, forKey: .identities) ?? []
        activeLocalIpv6Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv6Addrs) ?? []
        activeLocalIpv4Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv4Addrs) ?? []
        allUnderlayExcludedIps = try c.decodeIfPresent([String].self, forKey: .allUnderlayExcludedIps) ?? []
    }
}

public struct TunnelPosture: Equatable, Sendable {
    public var interfaceName: String
    public var interfaceModeLabel: String
    public var overlaySubnet: String
    public var cgnatSubnet: String
    public var overlayIpv6PrefixCidr: String
    public var overlayIpv6ShiftReason: String?
    public var cgnatIpv4ShiftReason: String?
    public var addressSpaceProbeSource: String
    public var addressSpaceConflicts: [String]
    public var dnsServersSummary: String
    public var mtuBytes: Int
    public var transportSummary: String
    public var identitySeedPosture: String
    public var antiSpoofPosture: String
    public var loopGuardPosture: String
    public var peerTimeoutPosture: String
    public var ffiGuardPosture: String
    public var hubCapacitySummary: String
    public var sessionCipherSummary: String
    public var pqSuiteSummary: String
    public var signingSuiteSummary: String

    public init(
        interfaceName: String = NcmeshSettings.standard.tunnel.defaultInterfaceName,
        interfaceModeLabel: String = "\(NcmeshSettings.standard.tunnel.defaultInterfaceName) (System Ext)",
        overlaySubnet: String = "\(NcmeshSettings.standard.defaultOverlayIpv6Cidr()) (ULA /128)",
        cgnatSubnet: String = NcmeshSettings.standard.defaultCgnatIpv4Cidr(),
        overlayIpv6PrefixCidr: String = NcmeshSettings.standard.defaultOverlayIpv6Cidr(),
        overlayIpv6ShiftReason: String? = nil,
        cgnatIpv4ShiftReason: String? = nil,
        addressSpaceProbeSource: String = "",
        addressSpaceConflicts: [String] = [],
        dnsServersSummary: String = "\(NcmeshSettings.standard.tunnel.dnsServerIpv6) · \(NcmeshSettings.standard.tunnel.dnsServerIpv4)",
        mtuBytes: Int = NcmeshSettings.standard.tunnel.mtuBytes,
        transportSummary: String = "Datagram (No TCP-in-TCP)",
        identitySeedPosture: String = "0700 Ext Container",
        antiSpoofPosture: String = "Strict src_ip == peer",
        loopGuardPosture: String = "Dynamic Excluded Routes",
        peerTimeoutPosture: String = "\(NcmeshSettings.standard.tunnel.peerTimeoutSeconds) s (ncmesh \(NcmeshSettings.standard.bundle.versionString))",
        ffiGuardPosture: String = "catch_unwind + zeroize",
        hubCapacitySummary: String = NcmeshSettings.standard.hubCapacitySummary(),
        sessionCipherSummary: String = "PQ R1",
        pqSuiteSummary: String = "ML-KEM-768",
        signingSuiteSummary: String = "ML-DSA-65"
    ) {
        self.interfaceName = interfaceName
        self.interfaceModeLabel = interfaceModeLabel
        self.overlaySubnet = overlaySubnet
        self.cgnatSubnet = cgnatSubnet
        self.overlayIpv6PrefixCidr = overlayIpv6PrefixCidr
        self.overlayIpv6ShiftReason = overlayIpv6ShiftReason
        self.cgnatIpv4ShiftReason = cgnatIpv4ShiftReason
        self.addressSpaceProbeSource = addressSpaceProbeSource
        self.addressSpaceConflicts = addressSpaceConflicts
        self.dnsServersSummary = dnsServersSummary
        self.mtuBytes = mtuBytes
        self.transportSummary = transportSummary
        self.identitySeedPosture = identitySeedPosture
        self.antiSpoofPosture = antiSpoofPosture
        self.loopGuardPosture = loopGuardPosture
        self.peerTimeoutPosture = peerTimeoutPosture
        self.ffiGuardPosture = ffiGuardPosture
        self.hubCapacitySummary = hubCapacitySummary
        self.sessionCipherSummary = sessionCipherSummary
        self.pqSuiteSummary = pqSuiteSummary
        self.signingSuiteSummary = signingSuiteSummary
    }
}

public struct RelayCapacityMetrics: Equatable, Sendable {
    public var dynamicTcpTrunksUsed: Int
    public var dynamicTcpTrunksMax: Int
    public var inFlightQueriesUsed: Int
    public var inFlightQueriesMax: Int
    public var perPeerUdpCap: Int
    public var perPeerTcpCap: Int

    public init(
        dynamicTcpTrunksUsed: Int = 0,
        dynamicTcpTrunksMax: Int = NcmeshSettings.standard.capacity.dynamicTcpTrunksMax,
        inFlightQueriesUsed: Int = 0,
        inFlightQueriesMax: Int = NcmeshSettings.standard.capacity.inFlightQueriesMax,
        perPeerUdpCap: Int = NcmeshSettings.standard.capacity.perPeerLearnedUdpCap,
        perPeerTcpCap: Int = NcmeshSettings.standard.capacity.perPeerLearnedTcpCap
    ) {
        self.dynamicTcpTrunksUsed = dynamicTcpTrunksUsed
        self.dynamicTcpTrunksMax = dynamicTcpTrunksMax
        self.inFlightQueriesUsed = inFlightQueriesUsed
        self.inFlightQueriesMax = inFlightQueriesMax
        self.perPeerUdpCap = perPeerUdpCap
        self.perPeerTcpCap = perPeerTcpCap
    }

    public var tcpTrunkUsageFraction: Double {
        guard dynamicTcpTrunksMax > 0 else { return 0 }
        return min(1.0, Double(dynamicTcpTrunksUsed) / Double(dynamicTcpTrunksMax))
    }

    public var inFlightUsageFraction: Double {
        guard inFlightQueriesMax > 0, inFlightQueriesUsed > 0 else { return 0 }
        return min(1.0, Double(inFlightQueriesUsed) / Double(inFlightQueriesMax))
    }
}

public enum ExtensionOnboardingStepState: String, Sendable, Hashable {
    case pending
    case active
    case completed
    case failed
}

public struct ExtensionOnboardingState: Equatable, Sendable {
    public var isSheetPresented: Bool
    public var isApprovalRequestInFlight: Bool
    public var installStep: ExtensionOnboardingStepState
    public var approvalStep: ExtensionOnboardingStepState
    public var vpnProfileStep: ExtensionOnboardingStepState
    public var connectStep: ExtensionOnboardingStepState
    public var statusMessage: String

    public init(
        isSheetPresented: Bool = false,
        isApprovalRequestInFlight: Bool = false,
        installStep: ExtensionOnboardingStepState = .pending,
        approvalStep: ExtensionOnboardingStepState = .pending,
        vpnProfileStep: ExtensionOnboardingStepState = .pending,
        connectStep: ExtensionOnboardingStepState = .pending,
        statusMessage: String = "macOS requires one-time approval to create \(NcmeshSettings.standard.tunnel.defaultInterfaceName) without sudo."
    ) {
        self.isSheetPresented = isSheetPresented
        self.isApprovalRequestInFlight = isApprovalRequestInFlight
        self.installStep = installStep
        self.approvalStep = approvalStep
        self.vpnProfileStep = vpnProfileStep
        self.connectStep = connectStep
        self.statusMessage = statusMessage
    }

    public var isApproved: Bool {
        installStep == .completed && approvalStep == .completed && vpnProfileStep == .completed
    }

    public var isConnected: Bool {
        isApproved && connectStep == .completed
    }
}

// MARK: - Engine Backend Abstraction

public enum VpnBridgeError: Error, LocalizedError, Sendable {
    case engineUnavailable(String)
    case ffiError(code: Int32, operation: String)
    case invalidUtf8
    case invalidSnapshotJson(String)

    public var errorDescription: String? {
        switch self {
        case .engineUnavailable(let msg):
            return msg
        case .ffiError(let code, let operation):
            return Self.friendlyFfiErrorMessage(code: code, operation: operation)
        case .invalidUtf8:
            return "Invalid UTF-8 string returned from the VPN engine."
        case .invalidSnapshotJson(let detail):
            return "Failed to parse VPN engine snapshot: \(detail)"
        }
    }

    public static func friendlyFfiErrorMessage(code: Int32, operation: String) -> String {
        switch (operation, code) {
        case ("ncmesh_vpn_add_relay", -1), ("ncmesh_vpn_identity_add_relay", -1):
            return "Invalid relay address. Enter host or host:port (e.g. mesh.normacore.dev:443 for UDP or TCP)."
        case ("ncmesh_vpn_add_relay", -4), ("ncmesh_vpn_identity_add_relay", -4):
            return "Relay list is full. Remove an existing relay before adding another."
        case ("ncmesh_vpn_add_relay", -6), ("ncmesh_vpn_identity_add_relay", -6):
            return "Unable to apply relay configuration due to a network or socket error."
        case ("ncmesh_vpn_remove_relay", -1), ("ncmesh_vpn_identity_remove_relay", -1):
            return "Invalid relay address."
        case ("ncmesh_vpn_remove_relay", -5), ("ncmesh_vpn_identity_remove_relay", -5):
            return "Relay was not found in the active relay list."
        case ("ncmesh_vpn_restore_default_relays", -6), ("ncmesh_vpn_identity_restore_default_relays", -6):
            return "Unable to restore default relays due to a network or socket error."
        case ("ncmesh_vpn_pair_uri", -1), ("ncmesh_vpn_identity_pair_uri", -1):
            return "Invalid pairing URI. Paste a complete ncmesh:// link from your peer."
        case ("ncmesh_vpn_pair_uri", -4), ("ncmesh_vpn_identity_pair_uri", -4):
            return "Peer table is full. Remove an existing peer before pairing another."
        case ("ncmesh_vpn_set_exit_node", -1), ("ncmesh_vpn_identity_set_exit_node", -1):
            return "This peer is not authorized as an exit node. Enable exit permission for the peer first."
        case ("ncmesh_vpn_set_exit_node", -5), ("ncmesh_vpn_identity_set_exit_node", -5):
            return "Selected exit node peer could not be found."
        case ("ncmesh_vpn_set_peer_exit_allowed", -5), ("ncmesh_vpn_identity_set_peer_exit_allowed", -5):
            return "Peer could not be found."
        case ("ncmesh_vpn_set_inbound_pairing_allowed", -6), ("ncmesh_vpn_identity_set_inbound_pairing_allowed", -6):
            return "Unable to save inbound pairing setting to disk."
        case ("ncmesh_vpn_reprobe_peer", -5), ("ncmesh_vpn_identity_reprobe_peer", -5):
            return "Peer could not be found for path re-probing."
        case ("ncmesh_vpn_rename_peer", -1), ("ncmesh_vpn_identity_rename_peer", -1):
            return "Invalid peer name. Enter a short hostname label (letters, digits, hyphens, underscores)."
        case ("ncmesh_vpn_rename_peer", -5), ("ncmesh_vpn_identity_rename_peer", -5):
            return "Peer could not be found to rename."
        case ("ncmesh_vpn_bind_dns_name", -1), ("ncmesh_vpn_identity_bind_dns_name", -1):
            return "Invalid *.mesh DNS name or collision with an existing hostname."
        case ("ncmesh_vpn_bind_dns_name", -4), ("ncmesh_vpn_identity_bind_dns_name", -4):
            return "DNS binding limit reached. Remove an existing binding before adding another."
        case ("ncmesh_vpn_bind_dns_name", -5), ("ncmesh_vpn_identity_bind_dns_name", -5):
            return "Peer could not be found for DNS name binding."
        case ("ncmesh_vpn_unbind_dns_name", -1), ("ncmesh_vpn_identity_unbind_dns_name", -1):
            return "Invalid *.mesh DNS name."
        case ("ncmesh_vpn_unbind_dns_name", -5), ("ncmesh_vpn_identity_unbind_dns_name", -5):
            return "DNS name binding was not found."
        case ("ncmesh_vpn_disconnect_peer", -1), ("ncmesh_vpn_identity_disconnect_peer", -1):
            return "Invalid peer identifier."
        case ("ncmesh_vpn_disconnect_peer", -5), ("ncmesh_vpn_identity_disconnect_peer", -5):
            return "Peer could not be found to disconnect."
        case ("ncmesh_vpn_remove_peer", -5), ("ncmesh_vpn_identity_remove_peer", -5):
            return "Peer could not be found to unpair."
        case ("ncmesh_vpn_ping_peer", -2), ("ncmesh_vpn_identity_ping_peer", -2):
            return "Start the VPN engine before pinging a peer."
        case ("ncmesh_vpn_ping_peer", -5), ("ncmesh_vpn_identity_ping_peer", -5):
            return "Peer could not be found for diagnostic ping."
        case ("ncmesh_vpn_start", -6), ("ncmesh_vpn_identity_start", -6):
            return "Failed to start the VPN engine. Check that the local UDP port is available."
        case ("ncmesh_vpn_share_uri", -2), ("ncmesh_vpn_identity_share_uri", -2):
            return "Start the VPN engine before generating a shareable pairing URI."
        case ("ncmesh_vpn_identity_create", -1):
            return "Invalid identity name (or name already exists). Use lowercase letters, digits, hyphens, or underscores (not 'default')."
        case ("ncmesh_vpn_identity_create", -4):
            return "Maximum local identities limit reached. Delete an unused identity first."
        case ("ncmesh_vpn_identity_delete", -1):
            return "The default master identity cannot be deleted."
        case ("ncmesh_vpn_identity_delete", -5):
            return "Identity could not be found."
        case ("ncmesh_vpn_identity_start", -5):
            return "Identity could not be found to start."
        case ("ncmesh_vpn_identity_stop", -5):
            return "Identity could not be found to stop."
        case ("ncmesh_vpn_identity_snapshot_json", -5),
             ("ncmesh_vpn_identity_diagnostics_text", -5),
             ("ncmesh_vpn_identity_share_uri", -5),
             ("ncmesh_vpn_identity_set_relay_only", -5),
             ("ncmesh_vpn_identity_set_community_relays_enabled", -5),
             ("ncmesh_vpn_identity_set_split_dns", -5),
             ("ncmesh_vpn_identity_set_cgnat_ipv4", -5),
             ("ncmesh_vpn_identity_set_inbound_pairing_allowed", -5),
             ("ncmesh_vpn_identity_restore_default_relays", -5),
             ("ncmesh_vpn_identity_export_backup_json", -5),
             ("ncmesh_vpn_identity_import_backup_json", -5):
            return "The requested local identity could not be found."
        default:
            break
        }

        let opName = friendlyOperationName(operation)
        switch code {
        case -1:
            return "Invalid input for \(opName)."
        case -2:
            return "VPN engine is not running. Start the engine and try again."
        case -3:
            return "VPN engine is already running."
        case -4:
            return "VPN engine is busy or at capacity. Please try again."
        case -5:
            return "The requested item could not be found."
        case -6:
            return "Network or filesystem I/O error during \(opName)."
        case -7:
            return "Internal VPN engine error during \(opName)."
        case -8:
            return "Unexpected VPN engine fault during \(opName)."
        default:
            return "VPN engine error during \(opName) (status \(code))."
        }
    }

    private static func friendlyOperationName(_ operation: String) -> String {
        switch operation {
        case "ncmesh_vpn_start": return "starting the VPN engine"
        case "ncmesh_vpn_stop": return "stopping the VPN engine"
        case "ncmesh_vpn_set_relay_only": return "updating relay-only mode"
        case "ncmesh_vpn_set_community_relays_enabled": return "updating community relays"
        case "ncmesh_vpn_set_exit_node": return "updating the exit node"
        case "ncmesh_vpn_set_peer_exit_allowed": return "updating exit node permission"
        case "ncmesh_vpn_set_split_dns": return "updating split DNS"
        case "ncmesh_vpn_set_cgnat_ipv4": return "updating IPv4 CGNAT mapping"
        case "ncmesh_vpn_set_inbound_pairing_allowed": return "updating inbound pairing policy"
        case "ncmesh_vpn_pair_uri": return "pairing with a peer"
        case "ncmesh_vpn_share_uri": return "generating a shareable URI"
        case "ncmesh_vpn_add_relay": return "adding a relay"
        case "ncmesh_vpn_remove_relay": return "removing a relay"
        case "ncmesh_vpn_restore_default_relays": return "restoring default relays"
        case "ncmesh_vpn_reprobe_peer": return "re-probing peer paths"
        case "ncmesh_vpn_rename_peer": return "renaming a peer"
        case "ncmesh_vpn_bind_dns_name": return "binding a *.mesh DNS name"
        case "ncmesh_vpn_unbind_dns_name": return "removing a *.mesh DNS name binding"
        case "ncmesh_vpn_disconnect_peer": return "disconnecting a peer"
        case "ncmesh_vpn_remove_peer": return "removing a peer"
        case "ncmesh_vpn_ping_peer": return "pinging a peer"
        case "ncmesh_vpn_notify_wake": return "recovering after wake"
        case "ncmesh_vpn_snapshot_json": return "reading engine status"
        case "ncmesh_vpn_diagnostics_text": return "collecting diagnostics"
        case "ncmesh_vpn_parse_uri_preview_json": return "parsing a pairing URI"
        case "ncmesh_vpn_inject_outbound_packet": return "sending a tunnel packet"
        case "ncmesh_vpn_set_inbound_callback", "ncmesh_vpn_set_inbound_callback(nil)":
            return "configuring tunnel packet delivery"
        case "ncmesh_vpn_export_identity_backup_json": return "exporting an identity backup"
        case "ncmesh_vpn_import_identity_backup_json": return "importing an identity backup"
        case "ncmesh_vpn_identities_json": return "listing local identities"
        case "ncmesh_vpn_identity_create": return "creating a local identity"
        case "ncmesh_vpn_identity_start": return "starting a local identity"
        case "ncmesh_vpn_identity_stop": return "stopping a local identity"
        case "ncmesh_vpn_identity_delete": return "deleting a local identity"
        case "ncmesh_vpn_identity_snapshot_json": return "reading identity status"
        case "ncmesh_vpn_identity_diagnostics_text": return "collecting identity diagnostics"
        case "ncmesh_vpn_identity_share_uri": return "generating an identity shareable URI"
        case "ncmesh_vpn_identity_pair_uri": return "pairing a peer on this identity"
        case "ncmesh_vpn_identity_add_relay": return "adding a relay"
        case "ncmesh_vpn_identity_remove_relay": return "removing a relay"
        case "ncmesh_vpn_identity_restore_default_relays": return "restoring default relays"
        case "ncmesh_vpn_identity_set_relay_only": return "updating relay-only mode"
        case "ncmesh_vpn_identity_set_community_relays_enabled": return "updating community relays"
        case "ncmesh_vpn_identity_set_exit_node": return "updating the exit node"
        case "ncmesh_vpn_identity_set_peer_exit_allowed": return "updating exit node permission"
        case "ncmesh_vpn_identity_set_split_dns": return "updating split DNS"
        case "ncmesh_vpn_identity_set_cgnat_ipv4": return "updating IPv4 CGNAT mapping"
        case "ncmesh_vpn_identity_set_inbound_pairing_allowed": return "updating inbound pairing policy"
        case "ncmesh_vpn_identity_reprobe_peer": return "re-probing peer paths"
        case "ncmesh_vpn_identity_rename_peer": return "renaming a peer"
        case "ncmesh_vpn_identity_bind_dns_name": return "binding a *.mesh DNS name"
        case "ncmesh_vpn_identity_unbind_dns_name": return "removing a *.mesh DNS name binding"
        case "ncmesh_vpn_identity_disconnect_peer": return "disconnecting a peer"
        case "ncmesh_vpn_identity_remove_peer": return "removing a peer"
        case "ncmesh_vpn_identity_ping_peer": return "pinging a peer"
        case "ncmesh_vpn_identity_export_backup_json": return "exporting an identity backup"
        case "ncmesh_vpn_identity_import_backup_json": return "importing an identity backup"
        default:
            return "the VPN operation"
        }
    }
}

/// Abstract backend implemented by `VpnFFIBridge` (live Rust `ncmesh-vpn-core`) and test doubles.
public protocol VpnEngineBackend: AnyObject, Sendable {
    func start() throws
    func stop() throws
    func setRelayOnly(_ enabled: Bool) throws
    func setCommunityRelaysEnabled(_ enabled: Bool) throws
    func setExitNode(_ peerNodeIdHex: String?) throws
    func setPeerExitAllowed(peerNodeIdHex: String, allowed: Bool) throws
    func setSplitDns(_ enabled: Bool) throws
    func setCgnatIpv4(_ enabled: Bool) throws
    func setInboundPairingAllowed(_ allowed: Bool) throws
    func pairUri(_ uri: String) throws
    func shareUri(options: ShareUriOptions) throws -> String
    func addRelay(address: String, proto: RelayProtocol) throws
    func removeRelay(address: String, proto: RelayProtocol) throws
    func restoreDefaultRelays() throws
    func reprobePeer(peerNodeIdHex: String) throws
    func renamePeer(peerNodeIdHex: String, newName: String) throws
    func bindDnsName(label: String, peerNodeIdHex: String) throws
    func unbindDnsName(label: String) throws
    func disconnectPeer(peerNodeIdHex: String) throws
    func removePeer(peerNodeIdHex: String) throws
    func pingPeer(peerNodeIdHex: String) throws
    func notifyWake() throws
    func shutdown()
    func snapshotJson() throws -> String
    func diagnosticsText() throws -> String
    func parseUriPreview(_ uri: String) throws -> VpnUriPreviewPayload

    // Simultaneous Multi-Identity Hub operations
    func identitiesJson() throws -> String
    func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) throws
    func startIdentity(id: String) throws
    func stopIdentity(id: String) throws
    func deleteIdentity(id: String) throws
    func snapshotJson(identityId: String) throws -> String
    func diagnosticsText(identityId: String) throws -> String
    func shareUri(identityId: String, options: ShareUriOptions) throws -> String
    func pairUri(identityId: String, uri: String) throws
    func addRelay(identityId: String, address: String, proto: RelayProtocol) throws
    func removeRelay(identityId: String, address: String, proto: RelayProtocol) throws
    func restoreDefaultRelays(identityId: String) throws
    func setRelayOnly(identityId: String, enabled: Bool) throws
    func setCommunityRelaysEnabled(identityId: String, enabled: Bool) throws
    func setExitNode(identityId: String, peerNodeIdHex: String?) throws
    func setPeerExitAllowed(identityId: String, peerNodeIdHex: String, allowed: Bool) throws
    func setSplitDns(identityId: String, enabled: Bool) throws
    func setCgnatIpv4(identityId: String, enabled: Bool) throws
    func setInboundPairingAllowed(identityId: String, allowed: Bool) throws
    func reprobePeer(identityId: String, peerNodeIdHex: String) throws
    func renamePeer(identityId: String, peerNodeIdHex: String, newName: String) throws
    func bindDnsName(identityId: String, label: String, peerNodeIdHex: String) throws
    func unbindDnsName(identityId: String, label: String) throws
    func disconnectPeer(identityId: String, peerNodeIdHex: String) throws
    func removePeer(identityId: String, peerNodeIdHex: String) throws
    func pingPeer(identityId: String, peerNodeIdHex: String) throws
    func exportIdentityBackupJson(identityId: String, passphrase: String) throws -> String
    func importIdentityBackupJson(identityId: String, armoredBackup: String, passphrase: String) throws -> String
}

public extension VpnEngineBackend {
    func shutdown() {}

    func parseUriPreview(_ uri: String) throws -> VpnUriPreviewPayload {
        try VpnFFIBridge.parseUriPreview(uri)
    }

    func identitiesJson() throws -> String {
        #"{"identities":[],"active_local_ipv6_addrs":[],"active_local_ipv4_addrs":[],"all_underlay_excluded_ips":[]}"#
    }

    func createIdentity(id: String, ephemeral: Bool, autoStart: Bool) throws {
        throw VpnBridgeError.engineUnavailable("Multi-identity create is not supported by this backend.")
    }

    func startIdentity(id: String) throws {
        if id.isEmpty || id == "default" {
            try start()
            return
        }
        throw VpnBridgeError.engineUnavailable("Multi-identity start is not supported by this backend.")
    }

    func stopIdentity(id: String) throws {
        if id.isEmpty || id == "default" {
            try stop()
            return
        }
        throw VpnBridgeError.engineUnavailable("Multi-identity stop is not supported by this backend.")
    }

    func deleteIdentity(id: String) throws {
        throw VpnBridgeError.engineUnavailable("Multi-identity delete is not supported by this backend.")
    }

    func snapshotJson(identityId: String) throws -> String {
        try snapshotJson()
    }

    func diagnosticsText(identityId: String) throws -> String {
        try diagnosticsText()
    }

    func shareUri(identityId: String, options: ShareUriOptions) throws -> String {
        try shareUri(options: options)
    }

    func pairUri(identityId: String, uri: String) throws {
        try pairUri(uri)
    }

    func addRelay(identityId: String, address: String, proto: RelayProtocol) throws {
        try addRelay(address: address, proto: proto)
    }

    func removeRelay(identityId: String, address: String, proto: RelayProtocol) throws {
        try removeRelay(address: address, proto: proto)
    }

    func restoreDefaultRelays(identityId: String) throws {
        try restoreDefaultRelays()
    }

    func setRelayOnly(identityId: String, enabled: Bool) throws {
        try setRelayOnly(enabled)
    }

    func setCommunityRelaysEnabled(_ enabled: Bool) throws {}

    func setCommunityRelaysEnabled(identityId: String, enabled: Bool) throws {
        try setCommunityRelaysEnabled(enabled)
    }

    func setExitNode(identityId: String, peerNodeIdHex: String?) throws {
        try setExitNode(peerNodeIdHex)
    }

    func setPeerExitAllowed(identityId: String, peerNodeIdHex: String, allowed: Bool) throws {
        try setPeerExitAllowed(peerNodeIdHex: peerNodeIdHex, allowed: allowed)
    }

    func setSplitDns(identityId: String, enabled: Bool) throws {
        try setSplitDns(enabled)
    }

    func setCgnatIpv4(identityId: String, enabled: Bool) throws {
        try setCgnatIpv4(enabled)
    }

    func setInboundPairingAllowed(_ allowed: Bool) throws {
        throw VpnBridgeError.engineUnavailable("Inbound pairing lock is not supported by this backend.")
    }

    func setInboundPairingAllowed(identityId: String, allowed: Bool) throws {
        try setInboundPairingAllowed(allowed)
    }

    func reprobePeer(identityId: String, peerNodeIdHex: String) throws {
        try reprobePeer(peerNodeIdHex: peerNodeIdHex)
    }

    func renamePeer(identityId: String, peerNodeIdHex: String, newName: String) throws {
        try renamePeer(peerNodeIdHex: peerNodeIdHex, newName: newName)
    }

    func bindDnsName(identityId: String, label: String, peerNodeIdHex: String) throws {
        try bindDnsName(label: label, peerNodeIdHex: peerNodeIdHex)
    }

    func unbindDnsName(identityId: String, label: String) throws {
        try unbindDnsName(label: label)
    }

    func disconnectPeer(peerNodeIdHex: String) throws {
        throw VpnBridgeError.engineUnavailable("Disconnect peer is not supported by this backend.")
    }

    func disconnectPeer(identityId: String, peerNodeIdHex: String) throws {
        try disconnectPeer(peerNodeIdHex: peerNodeIdHex)
    }

    func removePeer(identityId: String, peerNodeIdHex: String) throws {
        try removePeer(peerNodeIdHex: peerNodeIdHex)
    }

    func pingPeer(identityId: String, peerNodeIdHex: String) throws {
        try pingPeer(peerNodeIdHex: peerNodeIdHex)
    }

    func exportIdentityBackupJson(identityId: String, passphrase: String) throws -> String {
        throw VpnBridgeError.engineUnavailable("Hub identity backup export is not supported by this backend.")
    }

    func importIdentityBackupJson(identityId: String, armoredBackup: String, passphrase: String) throws -> String {
        throw VpnBridgeError.engineUnavailable("Hub identity backup import is not supported by this backend.")
    }
}
