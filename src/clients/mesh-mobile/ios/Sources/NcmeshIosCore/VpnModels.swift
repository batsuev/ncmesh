import Foundation

public enum MainTab: String, CaseIterable, Identifiable, Sendable {
    case peers = "Peers"
    case pair = "Pair"
    case relays = "Relays"
    case identities = "Identities"
    case tunnel = "Tunnel"

    public var id: String { rawValue }
}

public struct VpnSnapshot: Codable, Sendable, Equatable {
    public var running: Bool
    public var relayOnly: Bool
    public var communityRelaysEnabled: Bool
    public var splitDns: Bool
    public var cgnatIpv4: Bool
    public var inboundPairingAllowed: Bool
    public var exitServer: Bool
    public var exitNodeId: String?
    public var uptimeSec: UInt64
    public var mtu: Int
    public var overlayIpv6Prefix: String
    public var cgnatIpv4Prefix: String
    public var overlayIpv6Dns: String
    public var cgnatIpv4Dns: String?
    public var overlayIpv6Shifted: Bool
    public var overlayIpv6ShiftReason: String?
    public var cgnatIpv4Shifted: Bool
    public var cgnatIpv4ShiftReason: String?
    public var addressSpaceProbeSource: String
    public var addressSpaceConflicts: [String]
    public var underlayExcludedIps: [String]
    public var activeLocalIpv6Addrs: [String]
    public var activeLocalIpv4Addrs: [String]
    public var local: LocalIdentityModel
    public var metrics: VpnMetrics
    public var peers: [PeerModel]
    public var dnsBindings: [DnsBindingModel]
    public var relays: [RelayModel]
    public var events: [EventModel]

    enum CodingKeys: String, CodingKey {
        case running
        case relayOnly = "relay_only"
        case communityRelaysEnabled = "community_relays_enabled"
        case splitDns = "split_dns_enabled"
        case cgnatIpv4 = "cgnat_ipv4_enabled"
        case inboundPairingAllowed = "inbound_pairing_allowed"
        case exitServer = "exit_server"
        case exitNodeId = "exit_node_id"
        case uptimeSec = "uptime_sec"
        case mtu
        case overlayIpv6Prefix = "overlay_ipv6_prefix"
        case cgnatIpv4Prefix = "cgnat_ipv4_prefix"
        case overlayIpv6Dns = "overlay_ipv6_dns"
        case cgnatIpv4Dns = "cgnat_ipv4_dns"
        case overlayIpv6Shifted = "overlay_ipv6_shifted"
        case overlayIpv6ShiftReason = "overlay_ipv6_shift_reason"
        case cgnatIpv4Shifted = "cgnat_ipv4_shifted"
        case cgnatIpv4ShiftReason = "cgnat_ipv4_shift_reason"
        case addressSpaceProbeSource = "address_space_probe_source"
        case addressSpaceConflicts = "address_space_conflicts"
        case underlayExcludedIps = "underlay_excluded_ips"
        case activeLocalIpv6Addrs = "active_local_ipv6_addrs"
        case activeLocalIpv4Addrs = "active_local_ipv4_addrs"
        case local, metrics, peers
        case dnsBindings = "dns_bindings"
        case relays, events
    }

    public init(
        running: Bool = false,
        relayOnly: Bool = false,
        communityRelaysEnabled: Bool = false,
        splitDns: Bool = true,
        cgnatIpv4: Bool = true,
        inboundPairingAllowed: Bool = true,
        exitServer: Bool = false,
        exitNodeId: String? = nil,
        uptimeSec: UInt64 = 0,
        mtu: Int = 1280,
        overlayIpv6Prefix: String = "fd00::/16",
        cgnatIpv4Prefix: String = "100.64.0.0/10",
        overlayIpv6Dns: String = "fd00::53",
        cgnatIpv4Dns: String? = nil,
        overlayIpv6Shifted: Bool = false,
        overlayIpv6ShiftReason: String? = nil,
        cgnatIpv4Shifted: Bool = false,
        cgnatIpv4ShiftReason: String? = nil,
        addressSpaceProbeSource: String = "",
        addressSpaceConflicts: [String] = [],
        underlayExcludedIps: [String] = [],
        activeLocalIpv6Addrs: [String] = [],
        activeLocalIpv4Addrs: [String] = [],
        local: LocalIdentityModel = LocalIdentityModel(),
        metrics: VpnMetrics = VpnMetrics(),
        peers: [PeerModel] = [],
        dnsBindings: [DnsBindingModel] = [],
        relays: [RelayModel] = [],
        events: [EventModel] = []
    ) {
        self.running = running
        self.relayOnly = relayOnly
        self.communityRelaysEnabled = communityRelaysEnabled
        self.splitDns = splitDns
        self.cgnatIpv4 = cgnatIpv4
        self.inboundPairingAllowed = inboundPairingAllowed
        self.exitServer = exitServer
        self.exitNodeId = exitNodeId
        self.uptimeSec = uptimeSec
        self.mtu = mtu
        self.overlayIpv6Prefix = overlayIpv6Prefix
        self.cgnatIpv4Prefix = cgnatIpv4Prefix
        self.overlayIpv6Dns = overlayIpv6Dns
        self.cgnatIpv4Dns = cgnatIpv4Dns
        self.overlayIpv6Shifted = overlayIpv6Shifted
        self.overlayIpv6ShiftReason = overlayIpv6ShiftReason
        self.cgnatIpv4Shifted = cgnatIpv4Shifted
        self.cgnatIpv4ShiftReason = cgnatIpv4ShiftReason
        self.addressSpaceProbeSource = addressSpaceProbeSource
        self.addressSpaceConflicts = addressSpaceConflicts
        self.underlayExcludedIps = underlayExcludedIps
        self.activeLocalIpv6Addrs = activeLocalIpv6Addrs
        self.activeLocalIpv4Addrs = activeLocalIpv4Addrs
        self.local = local
        self.metrics = metrics
        self.peers = peers
        self.dnsBindings = dnsBindings
        self.relays = relays
        self.events = events
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        self.relayOnly = try c.decodeIfPresent(Bool.self, forKey: .relayOnly) ?? false
        self.communityRelaysEnabled = try c.decodeIfPresent(Bool.self, forKey: .communityRelaysEnabled) ?? false
        self.splitDns = try c.decodeIfPresent(Bool.self, forKey: .splitDns) ?? true
        self.cgnatIpv4 = try c.decodeIfPresent(Bool.self, forKey: .cgnatIpv4) ?? true
        self.inboundPairingAllowed = try c.decodeIfPresent(Bool.self, forKey: .inboundPairingAllowed) ?? true
        self.exitServer = try c.decodeIfPresent(Bool.self, forKey: .exitServer) ?? false
        self.exitNodeId = try c.decodeIfPresent(String.self, forKey: .exitNodeId)
        self.uptimeSec = try c.decodeIfPresent(UInt64.self, forKey: .uptimeSec) ?? 0
        self.mtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? 1280
        self.overlayIpv6Prefix = try c.decodeIfPresent(String.self, forKey: .overlayIpv6Prefix) ?? "fd00::/16"
        self.cgnatIpv4Prefix = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4Prefix) ?? "100.64.0.0/10"
        self.overlayIpv6Dns = try c.decodeIfPresent(String.self, forKey: .overlayIpv6Dns) ?? "fd00::53"
        self.cgnatIpv4Dns = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4Dns)
        self.overlayIpv6Shifted = try c.decodeIfPresent(Bool.self, forKey: .overlayIpv6Shifted) ?? false
        self.overlayIpv6ShiftReason = try c.decodeIfPresent(String.self, forKey: .overlayIpv6ShiftReason)
        self.cgnatIpv4Shifted = try c.decodeIfPresent(Bool.self, forKey: .cgnatIpv4Shifted) ?? false
        self.cgnatIpv4ShiftReason = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4ShiftReason)
        self.addressSpaceProbeSource = try c.decodeIfPresent(String.self, forKey: .addressSpaceProbeSource) ?? ""
        self.addressSpaceConflicts = try c.decodeIfPresent([String].self, forKey: .addressSpaceConflicts) ?? []
        self.underlayExcludedIps = try c.decodeIfPresent([String].self, forKey: .underlayExcludedIps) ?? []
        self.activeLocalIpv6Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv6Addrs) ?? []
        self.activeLocalIpv4Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv4Addrs) ?? []
        self.local = try c.decodeIfPresent(LocalIdentityModel.self, forKey: .local) ?? LocalIdentityModel()
        self.metrics = try c.decodeIfPresent(VpnMetrics.self, forKey: .metrics) ?? VpnMetrics()
        self.peers = try c.decodeIfPresent([PeerModel].self, forKey: .peers) ?? []
        self.dnsBindings = try c.decodeIfPresent([DnsBindingModel].self, forKey: .dnsBindings) ?? []
        self.relays = try c.decodeIfPresent([RelayModel].self, forKey: .relays) ?? []
        self.events = try c.decodeIfPresent([EventModel].self, forKey: .events) ?? []
    }
}

public struct LocalIdentityModel: Codable, Sendable, Equatable {
    public var nodeId: String
    public var shortId: String
    public var name: String
    public var fqdn: String
    public var overlayIpv6: String
    public var cgnatIpv4: String
    public var listenAddr: String

    enum CodingKeys: String, CodingKey {
        case nodeId = "node_id"
        case shortId = "short_id"
        case name, fqdn
        case overlayIpv6 = "overlay_ipv6"
        case cgnatIpv4 = "cgnat_ipv4"
        case listenAddr = "listen_addr"
    }

    public init(
        nodeId: String = "",
        shortId: String = "",
        name: String = "",
        fqdn: String = "",
        overlayIpv6: String = "",
        cgnatIpv4: String = "",
        listenAddr: String = ""
    ) {
        self.nodeId = nodeId
        self.shortId = shortId
        self.name = name
        self.fqdn = fqdn
        self.overlayIpv6 = overlayIpv6
        self.cgnatIpv4 = cgnatIpv4
        self.listenAddr = listenAddr
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId) ?? ""
        self.shortId = try c.decodeIfPresent(String.self, forKey: .shortId) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn) ?? ""
        self.overlayIpv6 = try c.decodeIfPresent(String.self, forKey: .overlayIpv6) ?? ""
        self.cgnatIpv4 = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4) ?? ""
        self.listenAddr = try c.decodeIfPresent(String.self, forKey: .listenAddr) ?? ""
    }
}

public struct VpnMetrics: Codable, Sendable, Equatable {
    public var rxBytesTotal: UInt64
    public var txBytesTotal: UInt64
    public var rxPacketsTotal: UInt64
    public var txPacketsTotal: UInt64
    public var rxMbps: Double
    public var txMbps: Double
    public var spoofDropsTotal: UInt64
    public var nonIpDropsTotal: UInt64
    public var dnsQueriesAnswered: UInt64
    public var duplicatePeerDetections: UInt64
    public var peersOnline: Int
    public var peersTotal: Int
    public var directPeers: Int
    public var relayedPeers: Int
    public var healthyRelays: Int
    public var relaysTotal: Int
    public var totalRekeys: UInt64

    enum CodingKeys: String, CodingKey {
        case rxBytesTotal = "rx_bytes_total"
        case txBytesTotal = "tx_bytes_total"
        case rxPacketsTotal = "rx_packets_total"
        case txPacketsTotal = "tx_packets_total"
        case rxMbps = "rx_mbps"
        case txMbps = "tx_mbps"
        case spoofDropsTotal = "spoof_drops_total"
        case nonIpDropsTotal = "non_ip_drops_total"
        case dnsQueriesAnswered = "dns_queries_answered"
        case duplicatePeerDetections = "duplicate_peer_detections"
        case peersOnline = "peers_online"
        case peersTotal = "peers_total"
        case directPeers = "direct_peers"
        case relayedPeers = "relayed_peers"
        case healthyRelays = "healthy_relays"
        case relaysTotal = "relays_total"
        case totalRekeys = "total_rekeys"
    }

    public init(
        rxBytesTotal: UInt64 = 0,
        txBytesTotal: UInt64 = 0,
        rxPacketsTotal: UInt64 = 0,
        txPacketsTotal: UInt64 = 0,
        rxMbps: Double = 0,
        txMbps: Double = 0,
        spoofDropsTotal: UInt64 = 0,
        nonIpDropsTotal: UInt64 = 0,
        dnsQueriesAnswered: UInt64 = 0,
        duplicatePeerDetections: UInt64 = 0,
        peersOnline: Int = 0,
        peersTotal: Int = 0,
        directPeers: Int = 0,
        relayedPeers: Int = 0,
        healthyRelays: Int = 0,
        relaysTotal: Int = 0,
        totalRekeys: UInt64 = 0
    ) {
        self.rxBytesTotal = rxBytesTotal
        self.txBytesTotal = txBytesTotal
        self.rxPacketsTotal = rxPacketsTotal
        self.txPacketsTotal = txPacketsTotal
        self.rxMbps = rxMbps
        self.txMbps = txMbps
        self.spoofDropsTotal = spoofDropsTotal
        self.nonIpDropsTotal = nonIpDropsTotal
        self.dnsQueriesAnswered = dnsQueriesAnswered
        self.duplicatePeerDetections = duplicatePeerDetections
        self.peersOnline = peersOnline
        self.peersTotal = peersTotal
        self.directPeers = directPeers
        self.relayedPeers = relayedPeers
        self.healthyRelays = healthyRelays
        self.relaysTotal = relaysTotal
        self.totalRekeys = totalRekeys
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.rxBytesTotal = try c.decodeIfPresent(UInt64.self, forKey: .rxBytesTotal) ?? 0
        self.txBytesTotal = try c.decodeIfPresent(UInt64.self, forKey: .txBytesTotal) ?? 0
        self.rxPacketsTotal = try c.decodeIfPresent(UInt64.self, forKey: .rxPacketsTotal) ?? 0
        self.txPacketsTotal = try c.decodeIfPresent(UInt64.self, forKey: .txPacketsTotal) ?? 0
        self.rxMbps = try c.decodeIfPresent(Double.self, forKey: .rxMbps) ?? 0
        self.txMbps = try c.decodeIfPresent(Double.self, forKey: .txMbps) ?? 0
        self.spoofDropsTotal = try c.decodeIfPresent(UInt64.self, forKey: .spoofDropsTotal) ?? 0
        self.nonIpDropsTotal = try c.decodeIfPresent(UInt64.self, forKey: .nonIpDropsTotal) ?? 0
        self.dnsQueriesAnswered = try c.decodeIfPresent(UInt64.self, forKey: .dnsQueriesAnswered) ?? 0
        self.duplicatePeerDetections = try c.decodeIfPresent(UInt64.self, forKey: .duplicatePeerDetections) ?? 0
        self.peersOnline = try c.decodeIfPresent(Int.self, forKey: .peersOnline) ?? 0
        self.peersTotal = try c.decodeIfPresent(Int.self, forKey: .peersTotal) ?? 0
        self.directPeers = try c.decodeIfPresent(Int.self, forKey: .directPeers) ?? 0
        self.relayedPeers = try c.decodeIfPresent(Int.self, forKey: .relayedPeers) ?? 0
        self.healthyRelays = try c.decodeIfPresent(Int.self, forKey: .healthyRelays) ?? 0
        self.relaysTotal = try c.decodeIfPresent(Int.self, forKey: .relaysTotal) ?? 0
        self.totalRekeys = try c.decodeIfPresent(UInt64.self, forKey: .totalRekeys) ?? 0
    }
}

public struct PeerModel: Codable, Identifiable, Sendable, Equatable {
    public var id: String
    public var shortId: String
    public var name: String
    public var fqdn: String
    public var overlayIpv6: String
    public var cgnatIpv4: String
    public var canExit: Bool
    public var isActiveExit: Bool
    public var status: String
    public var transportKind: String
    public var transportLabel: String
    public var endpoint: String?
    public var rttMs: UInt64?
    public var rxMbps: Double
    public var txMbps: Double

    enum CodingKeys: String, CodingKey {
        case id
        case shortId = "short_id"
        case name, fqdn
        case overlayIpv6 = "overlay_ipv6"
        case cgnatIpv4 = "cgnat_ipv4"
        case canExit = "can_exit"
        case isActiveExit = "is_active_exit"
        case status
        case transportKind = "transport_kind"
        case transportLabel = "transport_label"
        case endpoint
        case rttMs = "rtt_ms"
        case rxMbps = "rx_mbps"
        case txMbps = "tx_mbps"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        self.shortId = try c.decodeIfPresent(String.self, forKey: .shortId) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn) ?? ""
        self.overlayIpv6 = try c.decodeIfPresent(String.self, forKey: .overlayIpv6) ?? ""
        self.cgnatIpv4 = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4) ?? ""
        self.canExit = try c.decodeIfPresent(Bool.self, forKey: .canExit) ?? false
        self.isActiveExit = try c.decodeIfPresent(Bool.self, forKey: .isActiveExit) ?? false
        self.status = try c.decodeIfPresent(String.self, forKey: .status) ?? "offline"
        self.transportKind = try c.decodeIfPresent(String.self, forKey: .transportKind) ?? "none"
        self.transportLabel = try c.decodeIfPresent(String.self, forKey: .transportLabel) ?? ""
        self.endpoint = try c.decodeIfPresent(String.self, forKey: .endpoint)
        self.rttMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMs)
        self.rxMbps = try c.decodeIfPresent(Double.self, forKey: .rxMbps) ?? 0
        self.txMbps = try c.decodeIfPresent(Double.self, forKey: .txMbps) ?? 0
    }

    public var rttDisplay: String {
        if let rttMs { return "\(rttMs) ms" }
        return "—"
    }

    public var throughputDisplay: String {
        String(format: "%.2f / %.2f Mbps", rxMbps, txMbps)
    }
}

public struct RelayModel: Codable, Identifiable, Sendable, Equatable {
    public var addr: String
    public var proto: String
    public var ips: String
    public var rttMs: UInt64?
    public var lossPct: Double
    public var status: String

    public var id: String { "\(proto):\(addr)" }
    public var isTcp: Bool { proto.caseInsensitiveCompare("TCP") == .orderedSame }
    public var rttDisplay: String { rttMs.map { "\($0) ms" } ?? "—" }
    public var lossDisplay: String { String(format: "%.1f%%", lossPct) }

    enum CodingKeys: String, CodingKey {
        case addr, proto, ips
        case rttMs = "rtt_ms"
        case lossPct = "loss_pct"
        case status
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.addr = try c.decodeIfPresent(String.self, forKey: .addr) ?? ""
        self.proto = try c.decodeIfPresent(String.self, forKey: .proto) ?? "UDP"
        self.ips = try c.decodeIfPresent(String.self, forKey: .ips) ?? ""
        self.rttMs = try c.decodeIfPresent(UInt64.self, forKey: .rttMs)
        self.lossPct = try c.decodeIfPresent(Double.self, forKey: .lossPct) ?? 0
        self.status = try c.decodeIfPresent(String.self, forKey: .status) ?? "degraded"
    }
}

public struct DnsBindingModel: Codable, Identifiable, Sendable, Equatable {
    public var label: String
    public var fqdn: String
    public var nodeId: String
    public var overlayIpv6: String
    public var cgnatIpv4: String

    public var id: String { label }

    enum CodingKeys: String, CodingKey {
        case label, fqdn
        case nodeId = "node_id"
        case overlayIpv6 = "overlay_ipv6"
        case cgnatIpv4 = "cgnat_ipv4"
    }
}

public struct EventModel: Codable, Identifiable, Sendable, Equatable {
    public var seq: UInt64
    public var ts: String
    public var kind: String
    public var tone: String
    public var title: String
    public var detail: String

    public var id: UInt64 { seq }
}

public struct HubIdentitiesSnapshot: Codable, Sendable, Equatable {
    public var identities: [IdentitySummary]
    public var activeLocalIpv6Addrs: [String]
    public var activeLocalIpv4Addrs: [String]
    public var allUnderlayExcludedIps: [String]

    enum CodingKeys: String, CodingKey {
        case identities
        case activeLocalIpv6Addrs = "active_local_ipv6_addrs"
        case activeLocalIpv4Addrs = "active_local_ipv4_addrs"
        case allUnderlayExcludedIps = "all_underlay_excluded_ips"
    }

    public init(
        identities: [IdentitySummary] = [],
        activeLocalIpv6Addrs: [String] = [],
        activeLocalIpv4Addrs: [String] = [],
        allUnderlayExcludedIps: [String] = []
    ) {
        self.identities = identities
        self.activeLocalIpv6Addrs = activeLocalIpv6Addrs
        self.activeLocalIpv4Addrs = activeLocalIpv4Addrs
        self.allUnderlayExcludedIps = allUnderlayExcludedIps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.identities = try c.decodeIfPresent([IdentitySummary].self, forKey: .identities) ?? []
        self.activeLocalIpv6Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv6Addrs) ?? []
        self.activeLocalIpv4Addrs = try c.decodeIfPresent([String].self, forKey: .activeLocalIpv4Addrs) ?? []
        self.allUnderlayExcludedIps = try c.decodeIfPresent([String].self, forKey: .allUnderlayExcludedIps) ?? []
    }
}

public struct IdentitySummary: Codable, Identifiable, Sendable, Equatable {
    public var id: String
    public var kind: String
    public var generation: UInt64
    public var ephemeral: Bool
    public var running: Bool
    public var overlayIpv6: String
    public var cgnatIpv4: String
    public var peersOnline: Int
    public var peersTotal: Int

    public var statusLabel: String { running ? "Running" : "Stopped" }
    public var peersSummary: String { "\(peersOnline)/\(peersTotal) peers" }

    enum CodingKeys: String, CodingKey {
        case id, kind, generation, ephemeral, running
        case overlayIpv6 = "overlay_ipv6"
        case cgnatIpv4 = "cgnat_ipv4"
        case peersOnline = "peers_online"
        case peersTotal = "peers_total"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? "default"
        self.kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "default"
        self.generation = try c.decodeIfPresent(UInt64.self, forKey: .generation) ?? 0
        self.ephemeral = try c.decodeIfPresent(Bool.self, forKey: .ephemeral) ?? false
        self.running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        self.overlayIpv6 = try c.decodeIfPresent(String.self, forKey: .overlayIpv6) ?? ""
        self.cgnatIpv4 = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4) ?? ""
        self.peersOnline = try c.decodeIfPresent(Int.self, forKey: .peersOnline) ?? 0
        self.peersTotal = try c.decodeIfPresent(Int.self, forKey: .peersTotal) ?? 0
    }
}

public struct UriPreviewModel: Codable, Sendable, Equatable {
    public var valid: Bool
    public var error: String?
    public var peerName: String?
    public var fqdn: String?
    public var nodeId: String?
    public var shortId: String?
    public var overlayIpv6: String?
    public var cgnatIpv4: String?
    public var isPermanentPrivate: Bool
    public var embeddedRelay: String?
    public var hasQueryParams: Bool
    public var redactedUri: String?

    enum CodingKeys: String, CodingKey {
        case valid, error
        case peerName = "peer_name"
        case fqdn
        case nodeId = "node_id"
        case shortId = "short_id"
        case overlayIpv6 = "overlay_ipv6"
        case cgnatIpv4 = "cgnat_ipv4"
        case isPermanentPrivate = "is_permanent_private"
        case embeddedRelay = "embedded_relay"
        case hasQueryParams = "has_query_params"
        case redactedUri = "redacted_uri"
    }

    public init(
        valid: Bool = false,
        error: String? = nil,
        peerName: String? = nil,
        fqdn: String? = nil,
        nodeId: String? = nil,
        shortId: String? = nil,
        overlayIpv6: String? = nil,
        cgnatIpv4: String? = nil,
        isPermanentPrivate: Bool = false,
        embeddedRelay: String? = nil,
        hasQueryParams: Bool = false,
        redactedUri: String? = nil
    ) {
        self.valid = valid
        self.error = error
        self.peerName = peerName
        self.fqdn = fqdn
        self.nodeId = nodeId
        self.shortId = shortId
        self.overlayIpv6 = overlayIpv6
        self.cgnatIpv4 = cgnatIpv4
        self.isPermanentPrivate = isPermanentPrivate
        self.embeddedRelay = embeddedRelay
        self.hasQueryParams = hasQueryParams
        self.redactedUri = redactedUri
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.valid = try c.decodeIfPresent(Bool.self, forKey: .valid) ?? false
        self.error = try c.decodeIfPresent(String.self, forKey: .error)
        self.peerName = try c.decodeIfPresent(String.self, forKey: .peerName)
        self.fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn)
        self.nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId)
        self.shortId = try c.decodeIfPresent(String.self, forKey: .shortId)
        self.overlayIpv6 = try c.decodeIfPresent(String.self, forKey: .overlayIpv6)
        self.cgnatIpv4 = try c.decodeIfPresent(String.self, forKey: .cgnatIpv4)
        self.isPermanentPrivate = try c.decodeIfPresent(Bool.self, forKey: .isPermanentPrivate) ?? false
        self.embeddedRelay = try c.decodeIfPresent(String.self, forKey: .embeddedRelay)
        self.hasQueryParams = try c.decodeIfPresent(Bool.self, forKey: .hasQueryParams) ?? false
        self.redactedUri = try c.decodeIfPresent(String.self, forKey: .redactedUri)
    }
}

public struct ExportBackupResult: Codable, Sendable, Equatable {
    public var ok: Bool
    public var nodeId: String?
    public var shortId: String?
    public var peerFiles: Int
    public var armored: String?
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case nodeId = "node_id"
        case shortId = "short_id"
        case peerFiles = "peer_files"
        case armored, error
    }

    public init(
        ok: Bool = false,
        nodeId: String? = nil,
        shortId: String? = nil,
        peerFiles: Int = 0,
        armored: String? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.nodeId = nodeId
        self.shortId = shortId
        self.peerFiles = peerFiles
        self.armored = armored
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId)
        self.shortId = try c.decodeIfPresent(String.self, forKey: .shortId)
        self.peerFiles = try c.decodeIfPresent(Int.self, forKey: .peerFiles) ?? 0
        self.armored = try c.decodeIfPresent(String.self, forKey: .armored)
        self.error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct ImportBackupResult: Codable, Sendable, Equatable {
    public var ok: Bool
    public var nodeId: String?
    public var shortId: String?
    public var peerFiles: Int
    public var sameIdentity: Bool
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case nodeId = "node_id"
        case shortId = "short_id"
        case peerFiles = "peer_files"
        case sameIdentity = "same_identity"
        case error
    }

    public init(
        ok: Bool = false,
        nodeId: String? = nil,
        shortId: String? = nil,
        peerFiles: Int = 0,
        sameIdentity: Bool = false,
        error: String? = nil
    ) {
        self.ok = ok
        self.nodeId = nodeId
        self.shortId = shortId
        self.peerFiles = peerFiles
        self.sameIdentity = sameIdentity
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.nodeId = try c.decodeIfPresent(String.self, forKey: .nodeId)
        self.shortId = try c.decodeIfPresent(String.self, forKey: .shortId)
        self.peerFiles = try c.decodeIfPresent(Int.self, forKey: .peerFiles) ?? 0
        self.sameIdentity = try c.decodeIfPresent(Bool.self, forKey: .sameIdentity) ?? false
        self.error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct TunnelStatusEnvelope: Codable, Sendable, Equatable {
    public var ok: Bool
    public var error: String?
    public var seedCustody: String?
    public var snapshot: VpnSnapshot?
    public var identities: HubIdentitiesSnapshot?
    public var shareUri: String?
    public var diagnostics: String?
    public var exportBackup: ExportBackupResult?
    public var importBackup: ImportBackupResult?

    enum CodingKeys: String, CodingKey {
        case ok, error
        case seedCustody = "seed_custody"
        case snapshot, identities
        case shareUri = "share_uri"
        case diagnostics
        case exportBackup = "export_backup"
        case importBackup = "import_backup"
    }

    public init(
        ok: Bool = true,
        error: String? = nil,
        seedCustody: String? = nil,
        snapshot: VpnSnapshot? = nil,
        identities: HubIdentitiesSnapshot? = nil,
        shareUri: String? = nil,
        diagnostics: String? = nil,
        exportBackup: ExportBackupResult? = nil,
        importBackup: ImportBackupResult? = nil
    ) {
        self.ok = ok
        self.error = error
        self.seedCustody = seedCustody
        self.snapshot = snapshot
        self.identities = identities
        self.shareUri = shareUri
        self.diagnostics = diagnostics
        self.exportBackup = exportBackup
        self.importBackup = importBackup
    }
}
