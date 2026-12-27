import Foundation

/// Pure mapped representation of a decoded `VpnCoreSnapshot` ready to be applied to `VpnStore`.
public struct MappedLiveSnapshot: Sendable {
    public let running: Bool
    public let relayOnly: Bool
    public let communityRelaysEnabled: Bool
    public let splitDnsEnabled: Bool
    public let cgnatIpv4Enabled: Bool
    public let inboundPairingAllowed: Bool
    public let revokedPeersCount: UInt64
    public let uptimeSeconds: Int
    public let rekeySecondsRemaining: Int?
    public let totalRekeys: UInt64
    public let dnsRefreshSecondsRemaining: Int
    public let downMbps: Double
    public let upMbps: Double
    public let spoofDrops: UInt64
    public let dnsQueriesAnswered: UInt64
    public let duplicatePeerDetections: UInt64
    public let nonIpDropsTotal: UInt64
    public let configuredUdpRelays: Int
    public let configuredTcpRelays: Int
    public let healthyRelaysCount: Int
    public let relaysTotal: Int
    public let mtuBytes: Int
    public let overlayIpv6PrefixCidr: String
    public let cgnatIpv4PrefixCidr: String
    public let overlaySubnet: String
    public let cgnatSubnet: String
    public let overlayIpv6Dns: String
    public let cgnatIpv4Dns: String?
    public let overlayIpv6Shifted: Bool
    public let overlayIpv6ShiftReason: String?
    public let cgnatIpv4Shifted: Bool
    public let cgnatIpv4ShiftReason: String?
    public let addressSpaceProbeSource: String
    public let addressSpaceConflicts: [String]
    public let dnsServersSummary: String
    public let localListenAddress: String
    public let localIdentity: LocalIdentity
    public let capacity: RelayCapacityMetrics
    public let peers: [PeerItem]
    public let dnsBindings: [DnsBindingItem]
    public let relays: [RelayItem]
    public let events: [MeshLogEvent]
    public let exitNodeId: String?
    public let underlayExcludedIps: [String]
    public let activeLocalIpv6Addrs: [String]
    public let activeLocalIpv4Addrs: [String]
}

/// Pure, side-effect-free mapper converting `VpnCoreSnapshot` into `NcmeshCore` view models.
/// Uses immutable `p.id` (96-char hex NodeId) as `PeerItem.id` so peer renames never break
/// selection state or Exit Node picker bindings.
public enum SnapshotMapper {
    public static func map(
        _ snap: VpnCoreSnapshot,
        defaultShareUri: String = ""
    ) -> MappedLiveSnapshot {
        let localIdentity = LocalIdentity(
            hostname: snap.local.fqdn,
            shortId: snap.local.shortId,
            nodeIdHex: snap.local.nodeId,
            ipv6: snap.local.overlayIpv6,
            ipv4: snap.local.cgnatIpv4,
            defaultShareUri: defaultShareUri
        )

        let capacity = RelayCapacityMetrics(
            dynamicTcpTrunksUsed: Int(snap.metrics.dynamicTcpTrunks),
            dynamicTcpTrunksMax: Int(snap.metrics.maxDynamicTcpTrunks),
            inFlightQueriesUsed: Int(snap.metrics.inFlightQueries),
            inFlightQueriesMax: Int(snap.metrics.maxInFlightQueries),
            perPeerUdpCap: Int(snap.metrics.perPeerUdpRelayCap),
            perPeerTcpCap: Int(snap.metrics.perPeerTcpRelayCap)
        )

        let peers: [PeerItem] = snap.peers.map { mapPeer($0) }
        let dnsBindings: [DnsBindingItem] = snap.dnsBindings.map { mapDnsBinding($0) }
        let relays: [RelayItem] = snap.relays.map { mapRelay($0) }
        let events: [MeshLogEvent] = snap.events.map { mapEvent($0) }

        let resolvedExitNodeId: String? = snap.exitNodeId.flatMap { raw in
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            guard let match = peers.first(where: {
                ($0.id == trimmed || $0.nodeIdHex == trimmed || $0.slug == trimmed) && $0.canExit
            }) else {
                return nil
            }
            return match.id
        }

        let totalRekeys = snap.metrics.totalRekeys
            ?? peers.reduce(UInt64(0)) { $0 &+ $1.rekeysTotal }
        let configuredUdp = snap.metrics.configuredUdpRelays.map(Int.init)
            ?? relays.filter { $0.proto == .udp }.count
        let configuredTcp = snap.metrics.configuredTcpRelays.map(Int.init)
            ?? relays.filter { $0.proto == .tcp }.count
        let healthyRelays = snap.metrics.healthyRelays.map(Int.init)
            ?? relays.filter { $0.health == .healthy }.count
        let relaysTotal = snap.metrics.relaysTotal.map(Int.init)
            ?? relays.count
        let nonIpDropsTotal = snap.metrics.nonIpDropsTotal
            ?? peers.reduce(UInt64(0)) { $0 &+ $1.nonIpDrops }

        let overlayV6Prefix = snap.overlayIpv6Prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        let cgnatV4Prefix = snap.cgnatIpv4Prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedV4 = cgnatV4Prefix.lowercased()
        let v4PrefixAvailable = !normalizedV4.isEmpty && normalizedV4 != "unavailable" && normalizedV4 != "disabled"

        let resolvedDnsV6: String = {
            if let explicit = snap.overlayIpv6Dns?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
                return explicit
            }
            return TunnelRouteBuilder.deriveDnsIpv6(from: overlayV6Prefix) ?? NcmeshSettings.standard.tunnel.dnsServerIpv6
        }()
        let resolvedDnsV4: String? = {
            guard v4PrefixAvailable else { return nil }
            if let explicit = snap.cgnatIpv4Dns?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
                return explicit
            }
            return TunnelRouteBuilder.deriveDnsIpv4(from: cgnatV4Prefix)
        }()

        let dnsServersSummary: String
        if snap.cgnatIpv4Enabled, let dnsV4 = resolvedDnsV4 {
            dnsServersSummary = "\(resolvedDnsV6) · \(dnsV4)"
        } else {
            dnsServersSummary = resolvedDnsV6
        }

        let v6ShiftReason = snap.overlayIpv6ShiftReason
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap { $0.isEmpty ? nil : $0 }
        let v4ShiftReason = snap.cgnatIpv4ShiftReason
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap { $0.isEmpty ? nil : $0 }
        let probeSource = (snap.addressSpaceProbeSource ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let conflicts = snap.addressSpaceConflicts
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        return MappedLiveSnapshot(
            running: snap.running,
            relayOnly: snap.relayOnly,
            communityRelaysEnabled: snap.communityRelaysEnabled,
            splitDnsEnabled: snap.splitDnsEnabled,
            cgnatIpv4Enabled: snap.cgnatIpv4Enabled,
            inboundPairingAllowed: snap.inboundPairingAllowed,
            revokedPeersCount: snap.revokedPeersCount,
            uptimeSeconds: Int(snap.uptimeSec),
            rekeySecondsRemaining: snap.metrics.rekeyInSec.map { Int($0) },
            totalRekeys: totalRekeys,
            dnsRefreshSecondsRemaining: Int(snap.metrics.dnsRefreshInSec),
            downMbps: snap.metrics.rxMbps,
            upMbps: snap.metrics.txMbps,
            spoofDrops: snap.metrics.spoofDropsTotal,
            dnsQueriesAnswered: snap.metrics.dnsQueriesAnswered,
            duplicatePeerDetections: snap.metrics.duplicatePeerDetections,
            nonIpDropsTotal: nonIpDropsTotal,
            configuredUdpRelays: configuredUdp,
            configuredTcpRelays: configuredTcp,
            healthyRelaysCount: healthyRelays,
            relaysTotal: relaysTotal,
            mtuBytes: Int(snap.mtu),
            overlayIpv6PrefixCidr: overlayV6Prefix,
            cgnatIpv4PrefixCidr: cgnatV4Prefix,
            overlaySubnet: "\(overlayV6Prefix) (ULA /128)",
            cgnatSubnet: cgnatV4Prefix,
            overlayIpv6Dns: resolvedDnsV6,
            cgnatIpv4Dns: resolvedDnsV4,
            overlayIpv6Shifted: snap.overlayIpv6Shifted || v6ShiftReason != nil,
            overlayIpv6ShiftReason: v6ShiftReason,
            cgnatIpv4Shifted: snap.cgnatIpv4Shifted || v4ShiftReason != nil,
            cgnatIpv4ShiftReason: v4ShiftReason,
            addressSpaceProbeSource: probeSource,
            addressSpaceConflicts: conflicts,
            dnsServersSummary: dnsServersSummary,
            localListenAddress: snap.local.listenAddr,
            localIdentity: localIdentity,
            capacity: capacity,
            peers: peers,
            dnsBindings: dnsBindings,
            relays: relays,
            events: events,
            exitNodeId: resolvedExitNodeId,
            underlayExcludedIps: snap.underlayExcludedIps,
            activeLocalIpv6Addrs: snap.activeLocalIpv6Addrs,
            activeLocalIpv4Addrs: snap.activeLocalIpv4Addrs
        )
    }

    public static func mapPeer(_ p: VpnCoreSnapshot.PeerSnapshot) -> PeerItem {
        let status: PeerConnectionStatus
        switch p.status.lowercased() {
        case "connected":
            status = .connected
        case "reconnecting":
            status = .reconnecting
        default:
            status = .offline
        }

        // Stable identity: always prefer immutable 96-char hex NodeId (`p.id`) over mutable display name.
        let stableId = !p.id.isEmpty ? p.id : (!p.shortId.isEmpty ? p.shortId : p.name)
        let displaySlug = !p.name.isEmpty ? p.name : p.shortId

        return PeerItem(
            id: stableId,
            nodeIdHex: p.id,
            slug: displaySlug,
            name: p.fqdn,
            shortId: p.shortId,
            ipv6: p.overlayIpv6,
            ipv4: p.cgnatIpv4,
            role: p.role,
            floor: p.floor,
            canExit: p.canExit,
            status: status,
            transport: p.transportLabel,
            endpoint: p.endpoint,
            rttMs: p.rttMs.map { Double($0) },
            rttMinMs: p.rttMinMs,
            rttAvgMs: p.rttAvgMs,
            rttMaxMs: p.rttMaxMs,
            jitterMs: p.jitterMs,
            lastPingRttMs: p.lastPingRttMs,
            lossPct: p.lossPct,
            lossBp: p.lossBp,
            rxMbps: p.rxMbps,
            txMbps: p.txMbps,
            rxBytes: p.rxBytes,
            txBytes: p.txBytes,
            rxRawBytes: p.rxRawBytes,
            rxPackets: p.rxPackets,
            txPackets: p.txPackets,
            rxMessages: p.rxMessages,
            sessionUptimeSec: p.sessionUptimeSec,
            lastRxAgeSec: p.lastRxAgeSec,
            lastTxAgeSec: p.lastTxAgeSec,
            lastRecordSeq: p.lastRecordSeq,
            lastRecordNum: p.lastRecordNum,
            migrationsTotal: p.migrationsTotal,
            rekeysTotal: p.rekeysTotal,
            reconnectsTotal: p.reconnectsTotal,
            hopCount: p.hopCount,
            clientTransport: p.clientTransport,
            spoofDrops: p.spoofDrops,
            txDrops: p.txDrops,
            nonIpDrops: p.nonIpDrops,
            historyRtt: p.historyRtt,
            historyMbps: p.historyMbps,
            hops: p.hops.enumerated().map { idx, h in
                HopNode(
                    id: "\(p.shortId)-h\(idx)",
                    label: h.label,
                    subtitle: h.sub,
                    kind: h.kind == "relay" ? .relay : .endpoint,
                    detail: h.detail
                )
            },
            edges: p.edges.enumerated().map { idx, e in
                let edgeTone: SemanticTone = e.style == "ok" ? .ok : (e.style == "warn" ? .warn : .primary)
                return HopEdge(id: "\(p.shortId)-e\(idx)", label: e.label, rttText: e.rtt, tone: edgeTone)
            },
            candidates: p.candidates.enumerated().map { idx, c in
                PathCandidate(
                    id: "\(p.shortId)-c\(idx)",
                    path: c.path,
                    rttMs: c.rttMs.map { Double($0) },
                    lossPct: c.lossPct,
                    scoreMs: c.score,
                    isActive: c.active
                )
            },
            note: p.note
        )
    }

    public static func mapDnsBinding(_ b: VpnCoreSnapshot.DnsBindingSnapshot) -> DnsBindingItem {
        DnsBindingItem(
            id: b.label,
            label: b.label,
            fqdn: b.fqdn,
            nodeIdHex: b.nodeId,
            overlayIpv6: b.overlayIpv6,
            cgnatIpv4: b.cgnatIpv4
        )
    }

    public static func mapRelay(_ r: VpnCoreSnapshot.RelaySnapshot) -> RelayItem {
        let proto: RelayProtocol = r.proto.uppercased() == "TCP" ? .tcp : .udp
        let health: RelayHealth
        switch r.status.lowercased() {
        case "healthy", "ok", "online":
            health = .healthy
        case "probing", "resolving", "pending":
            health = .probing
        default:
            health = .degraded
        }
        let rttText: String
        if let rtt = r.rttMs {
            rttText = "\(rtt) ms"
        } else if health == .degraded {
            rttText = "Degraded"
        } else if health == .probing {
            rttText = "Probing…"
        } else {
            rttText = "Active"
        }
        let resolvedEndpoints: [RelayEndpointItem] = (r.resolvedEndpoints ?? []).map { ep in
            let epHealth: RelayHealth
            switch ep.status.lowercased() {
            case "healthy", "ok", "online":
                epHealth = .healthy
            case "pending", "probing", "resolving":
                epHealth = .probing
            default:
                epHealth = .degraded
            }
            return RelayEndpointItem(
                addr: ep.addr,
                ip: ep.ip,
                family: ep.family,
                rttMs: ep.rttMs,
                health: epHealth,
                isLive: ep.live
            )
        }
        return RelayItem(
            id: "\(r.proto)-\(r.addr)",
            address: r.addr,
            proto: proto,
            scope: r.scope,
            resolvedIps: r.ips,
            resolvedEndpoints: resolvedEndpoints,
            rttText: rttText,
            lossText: String(format: "%.1f%%", r.lossPct),
            health: health,
            isPeerScoped: r.scope.lowercased().hasPrefix("peer")
        )
    }

    public static func mapEvent(_ e: VpnCoreSnapshot.EventSnapshot) -> MeshLogEvent {
        let kind: EventKind = e.kind == "security" ? .security : .route
        let tone: SemanticTone
        switch e.tone {
        case "ok":
            tone = .ok
        case "warn":
            tone = .warn
        case "err", "error":
            tone = .error
        default:
            tone = .primary
        }
        return MeshLogEvent(
            timestamp: e.ts,
            kind: kind,
            tone: tone,
            title: e.title,
            detail: e.detail
        )
    }
}
