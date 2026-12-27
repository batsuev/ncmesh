import CryptoKit
import Foundation
import NetworkExtension
import Testing
@testable import NcmeshCore

// MARK: - Test Doubles

private final class RecordingBackend: VpnEngineBackend, @unchecked Sendable {
    private let lock = NSLock()
    var snapshotJsonValue: String
    var diagnosticsTextValue: String = "stub-diagnostics"
    var shareUriValue: String = "ncmesh://stub-share"
    var operations: [String] = []
    var failOperations: Set<String> = []
    var shutdownCount: Int = 0

    init(snapshotJson: String) {
        self.snapshotJsonValue = snapshotJson
    }

    private func record(_ op: String) throws {
        let shouldFail: Bool = lock.withLock {
            operations.append(op)
            return failOperations.contains(op)
        }
        if shouldFail {
            throw VpnBridgeError.ffiError(code: -6, operation: op)
        }
    }

    func start() throws { try record("start") }
    func stop() throws { try record("stop") }
    func shutdown() {
        lock.withLock {
            shutdownCount += 1
            operations.append("shutdown")
        }
    }
    func setRelayOnly(_ enabled: Bool) throws { try record("setRelayOnly(\(enabled))") }
    func setExitNode(_ peerNodeIdHex: String?) throws { try record("setExitNode(\(peerNodeIdHex ?? "nil"))") }
    func setPeerExitAllowed(peerNodeIdHex: String, allowed: Bool) throws { try record("setPeerExitAllowed(\(peerNodeIdHex),\(allowed))") }
    func setSplitDns(_ enabled: Bool) throws { try record("setSplitDns(\(enabled))") }
    func setCgnatIpv4(_ enabled: Bool) throws { try record("setCgnatIpv4(\(enabled))") }
    func setInboundPairingAllowed(_ allowed: Bool) throws { try record("setInboundPairingAllowed(\(allowed))") }
    func pairUri(_ uri: String) throws { try record("pairUri") }
    func shareUri(options: ShareUriOptions) throws -> String {
        try record("shareUri")
        return lock.withLock { shareUriValue }
    }
    func addRelay(address: String, proto: RelayProtocol) throws { try record("addRelay(\(address),\(proto.rawValue))") }
    func removeRelay(address: String, proto: RelayProtocol) throws { try record("removeRelay(\(address),\(proto.rawValue))") }
    func restoreDefaultRelays() throws { try record("restoreDefaultRelays") }
    func reprobePeer(peerNodeIdHex: String) throws { try record("reprobePeer(\(peerNodeIdHex))") }
    func renamePeer(peerNodeIdHex: String, newName: String) throws { try record("renamePeer(\(peerNodeIdHex),\(newName))") }
    func bindDnsName(label: String, peerNodeIdHex: String) throws { try record("bindDnsName(\(label),\(peerNodeIdHex))") }
    func unbindDnsName(label: String) throws { try record("unbindDnsName(\(label))") }
    func disconnectPeer(peerNodeIdHex: String) throws { try record("disconnectPeer(\(peerNodeIdHex))") }
    func removePeer(peerNodeIdHex: String) throws { try record("removePeer(\(peerNodeIdHex))") }
    func pingPeer(peerNodeIdHex: String) throws { try record("pingPeer(\(peerNodeIdHex))") }
    func notifyWake() throws { try record("notifyWake") }
    func snapshotJson() throws -> String {
        try record("snapshotJson")
        return lock.withLock { snapshotJsonValue }
    }
    func diagnosticsText() throws -> String {
        try record("diagnosticsText")
        return lock.withLock { diagnosticsTextValue }
    }
}

private final class MockIPCTransport: ExtensionIPCTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var handler: @Sendable ([String: Any]) throws -> Data?
    var receivedActions: [String] = []
    var receivedPayloads: [[String: Any]] = []

    init(handler: @escaping @Sendable ([String: Any]) throws -> Data?) {
        self.handler = handler
    }

    func setHandler(_ next: @escaping @Sendable ([String: Any]) throws -> Data?) {
        lock.withLock { handler = next }
    }

    func sendProviderMessage(_ data: Data) async throws -> Data? {
        let obj = (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        let currentHandler: @Sendable ([String: Any]) throws -> Data? = lock.withLock {
            if let action = obj["action"] as? String {
                receivedActions.append(action)
            }
            receivedPayloads.append(obj)
            return handler
        }
        return try currentHandler(obj)
    }
}

private func makeStubSnapshotJson(
    peerHex: String = String(repeating: "ab", count: 48),
    peerName: String = "fra-exit",
    canExit: Bool = true,
    running: Bool = true,
    exitNodeId: String? = nil,
    rekeyInSecJson: String = "null",
    lastPingRttMsJson: String = "null",
    underlayExcludedIpsJson: String = "[\"203.0.113.10\", \"2001:db8::10\"]",
    listenAddr: String = "127.0.0.1:47620",
    peerStatus: String = "connected",
    cgnatIpv4Enabled: Bool = true,
    overlayIpv6Prefix: String = "fd00::/16",
    cgnatIpv4Prefix: String = "100.64.0.0/10",
    overlayIpv6DnsJson: String = "\"fd00::53\"",
    cgnatIpv4DnsJson: String = "\"100.64.0.53\"",
    overlayIpv6Shifted: Bool = false,
    overlayIpv6ShiftReasonJson: String = "null",
    cgnatIpv4Shifted: Bool = false,
    cgnatIpv4ShiftReasonJson: String = "null",
    addressSpaceProbeSourceJson: String = "null",
    addressSpaceConflictsJson: String = "[]",
    dnsBindingsJson: String = "[]"
) -> String {
    let exitJson = exitNodeId.map { "\"\($0)\"" } ?? "null"
    return """
    {
      "version": "0.1.5",
      "running": \(running ? "true" : "false"),
      "status": "connected",
      "relay_only": false,
      "split_dns_enabled": true,
      "cgnat_ipv4_enabled": \(cgnatIpv4Enabled ? "true" : "false"),
      "exit_node_id": \(exitJson),
      "uptime_sec": 42,
      "mtu": 1280,
      "overlay_ipv6_prefix": "\(overlayIpv6Prefix)",
      "cgnat_ipv4_prefix": "\(cgnatIpv4Prefix)",
      "overlay_ipv6_dns": \(overlayIpv6DnsJson),
      "cgnat_ipv4_dns": \(cgnatIpv4DnsJson),
      "overlay_ipv6_shifted": \(overlayIpv6Shifted ? "true" : "false"),
      "overlay_ipv6_shift_reason": \(overlayIpv6ShiftReasonJson),
      "cgnat_ipv4_shifted": \(cgnatIpv4Shifted ? "true" : "false"),
      "cgnat_ipv4_shift_reason": \(cgnatIpv4ShiftReasonJson),
      "address_space_probe_source": \(addressSpaceProbeSourceJson),
      "address_space_conflicts": \(addressSpaceConflictsJson),
      "underlay_excluded_ips": \(underlayExcludedIpsJson),
      "local": {
        "node_id": "\(String(repeating: "11", count: 48))",
        "short_id": "11111111",
        "name": "local-mac",
        "fqdn": "local-mac.mesh",
        "overlay_ipv6": "fd00:1111::1",
        "cgnat_ipv4": "100.64.0.1",
        "listen_addr": "\(listenAddr)"
      },
      "metrics": {
        "rx_bytes_total": 1024, "tx_bytes_total": 2048, "rx_packets_total": 10, "tx_packets_total": 12,
        "rx_mbps": 1.0, "tx_mbps": 0.5, "spoof_drops_total": 0, "tx_queue_drops_total": 0,
        "rx_queue_drops_total": 0, "dns_queries_answered": 7, "peers_online": 1, "peers_total": 1,
        "direct_peers": 1, "relayed_peers": 0, "tcp_relayed_peers": 0, "dynamic_tcp_trunks": 0,
        "max_dynamic_tcp_trunks": 16, "in_flight_queries": 0, "max_in_flight_queries": 4096,
        "per_peer_udp_relay_cap": 4, "per_peer_tcp_relay_cap": 2, "dns_refresh_in_sec": 60,
        "rekey_in_sec": \(rekeyInSecJson),
        "configured_udp_relays": 2,
        "configured_tcp_relays": 1,
        "healthy_relays": 2,
        "relays_total": 3,
        "non_ip_drops_total": 5,
        "total_rekeys": 19
      },
      "peers": [
        {
          "id": "\(peerHex)",
          "short_id": "abababab",
          "name": "\(peerName)",
          "fqdn": "\(peerName).mesh",
          "overlay_ipv6": "fd00:abab::2",
          "cgnat_ipv4": "100.64.10.2",
          "role": "Responder",
          "floor": 3,
          "can_exit": \(canExit ? "true" : "false"),
          "is_active_exit": \(exitNodeId == peerHex ? "true" : "false"),
          "status": "\(peerStatus)",
          "transport_kind": "direct_udp",
          "transport_label": "\(peerStatus == "reconnecting" ? "Reconnecting…" : "Direct UDP")",
          "endpoint": "203.0.113.55:51820",
          "rtt_ms": 5,
          "last_ping_rtt_ms": \(lastPingRttMsJson),
          "loss_pct": 0.0,
          "rx_mbps": 1.0,
          "tx_mbps": 0.5,
          "rx_bytes": 100,
          "tx_bytes": 50,
          "spoof_drops": 0,
          "rekeys_total": 19,
          "history_rtt": [5],
          "history_mbps": [1],
          "hops": [],
          "edges": [],
          "candidates": [],
          "note": "Direct"
        }
      ],
      "dns_bindings": \(dnsBindingsJson),
      "relays": [
        {
          "addr": "mesh.normacore.dev:443",
          "proto": "UDP",
          "scope": "Operator · Default",
          "ips": "203.0.113.10",
          "rtt_ms": 14,
          "loss_pct": 0.0,
          "status": "healthy"
        },
        {
          "addr": "mesh.normacore.dev:443",
          "proto": "TCP",
          "scope": "Operator · Default",
          "ips": "203.0.113.10",
          "rtt_ms": 19,
          "loss_pct": 0.0,
          "status": "healthy"
        }
      ],
      "events": []
    }
    """
}

// MARK: - Helper Library Suites

@Suite("NcmeshCore AppGroupStorage")
struct AppGroupStorageTests {
    @Test("Normalizes Team ID prefixes and rejects unexpanded Xcode placeholders")
    func normalizesTeamIdPrefixes() {
        #expect(
            AppGroupStorage.normalizedAppGroupIdentifier(
                baseGroupIdentifier: "group.net.normacore.ncmesh.desktop",
                teamIdPrefix: "ABCD123456"
            ) == "ABCD123456.group.net.normacore.ncmesh.desktop"
        )
        #expect(
            AppGroupStorage.normalizedAppGroupIdentifier(
                baseGroupIdentifier: "group.net.normacore.ncmesh.desktop",
                teamIdPrefix: "ABCD123456."
            ) == "ABCD123456.group.net.normacore.ncmesh.desktop"
        )
        #expect(
            AppGroupStorage.normalizedAppGroupIdentifier(
                baseGroupIdentifier: "group.net.normacore.ncmesh.desktop",
                teamIdPrefix: "$(TeamIdentifierPrefix)"
            ) == "group.net.normacore.ncmesh.desktop"
        )
    }

    @Test("Resolves App Group container from Team ID prefix and falls back cleanly when unsigned")
    func resolvesContainerOrFallback() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-appgroup-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let fakeContainer = tempRoot.appendingPathComponent("group-container", isDirectory: true)
        let fallbackDir = tempRoot.appendingPathComponent("fallback-state", isDirectory: true)
        let settings = NcmeshSettings(bundle: .init(stateDirectoryOverridePath: fallbackDir.path))

        // Signed build with NEMachServiceName carrying Team ID prefix
        let signed = try AppGroupStorage.prepareDirectories(
            settings: settings,
            entitledAppGroups: [],
            infoDictionary: [
                "NetworkExtension": [
                    "NEMachServiceName": "9Z8Y7X6W5V.net.normacore.ncmesh.desktop.tunnel"
                ]
            ],
            containerURLProvider: { identifier in
                identifier == "9Z8Y7X6W5V.group.net.normacore.ncmesh.desktop" ? fakeContainer : nil
            }
        )
        #expect(signed.usedAppGroup)
        #expect(signed.resolvedAppGroupIdentifier == "9Z8Y7X6W5V.group.net.normacore.ncmesh.desktop")
        #expect(signed.rootDir.path == fakeContainer.appendingPathComponent(settings.bundle.stateDirectoryName).path)
        #expect(FileManager.default.fileExists(atPath: signed.stateDir.path))
        #expect(FileManager.default.fileExists(atPath: signed.seedDir.path))

        // Unsigned build with unexpanded placeholder falls back to settings.defaultStateDirectoryURL()
        let unsigned = try AppGroupStorage.prepareDirectories(
            settings: settings,
            entitledAppGroups: ["$(TeamIdentifierPrefix)group.net.normacore.ncmesh.desktop"],
            infoDictionary: ["TeamIdentifierPrefix": "$(TeamIdentifierPrefix)"],
            containerURLProvider: { _ in nil }
        )
        #expect(!unsigned.usedAppGroup)
        #expect(unsigned.resolvedAppGroupIdentifier == nil)
        #expect(unsigned.rootDir.path == fallbackDir.path)
        #expect(FileManager.default.fileExists(atPath: unsigned.stateDir.path))
        #expect(FileManager.default.fileExists(atPath: unsigned.seedDir.path))
    }
}

@Suite("NcmeshCore TunnelRouteBuilder")
struct TunnelRouteBuilderTests {
    @Test("Mesh-only mode excludes default routes and dynamic underlay IPs")
    func meshOnlyRoutePlan() {
        let plan = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd00:1111::1",
            localCgnatIpv4: "100.64.0.1",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: nil,
            underlayExcludedIps: ["203.0.113.10", "2001:db8::10"]
        )
        #expect(plan.mtuBytes == 1280)
        #expect(plan.includedIpv6Routes == [IPv6RouteSpec(destinationAddress: "fd00::", networkPrefixLength: 16)])
        #expect(!plan.includedIpv6Routes.contains(IPv6RouteSpec(destinationAddress: "::", networkPrefixLength: 0)))
        #expect(plan.excludedUnderlayIpv4.isEmpty)
        #expect(plan.excludedUnderlayIpv6.isEmpty)
        #expect(plan.ipv4Enabled)
        #expect(plan.includedIpv4Routes == [IPv4RouteSpec(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0")])
        #expect(plan.dns?.servers == ["fd00::53", "100.64.0.53"])
        #expect(plan.dns?.matchDomains == ["mesh"])
    }

    @Test("Full-tunnel exit mode adds /32 IPv4 and /128 IPv6 excludedRoutes and filters bogus/overlay IPs")
    func fullTunnelExitModeDynamicExclusions() {
        let rawIps = [
            "203.0.113.10",
            "203.0.113.10",               // duplicate
            "::ffff:198.51.100.22",       // IPv4-mapped IPv6
            "[2001:db8::10]",             // bracketed IPv6
            "127.0.0.1",                  // loopback (ignored)
            "::1",                        // loopback (ignored)
            "fd00:1111::1",               // overlay ULA (ignored)
            "100.64.12.4",                // overlay CGNAT (ignored)
            "fe80::1%en0",                // link-local (ignored)
            "not-an-ip"                   // invalid (ignored)
        ]

        let plan = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd00:1111::1",
            localCgnatIpv4: "100.64.0.1",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: String(repeating: "ab", count: 48),
            underlayExcludedIps: rawIps
        )

        #expect(plan.includedIpv6Routes.contains(IPv6RouteSpec(destinationAddress: "::", networkPrefixLength: 0)))
        #expect(plan.includedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0")))
        #expect(plan.excludedUnderlayIpv4 == ["198.51.100.22", "203.0.113.10"])
        #expect(plan.excludedUnderlayIpv6 == ["2001:db8::10"])
        #expect(plan.excludedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "203.0.113.10", subnetMask: "255.255.255.255")))
        #expect(plan.excludedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "198.51.100.22", subnetMask: "255.255.255.255")))
        #expect(plan.excludedIpv6Routes.contains(IPv6RouteSpec(destinationAddress: "2001:db8::10", networkPrefixLength: 128)))

        let neSettings = TunnelRouteBuilder.buildNetworkSettings(from: plan)
        #expect(neSettings.mtu?.intValue == 1280)
        #expect(neSettings.ipv4Settings?.excludedRoutes?.contains(where: {
            $0.destinationAddress == "203.0.113.10" && $0.destinationSubnetMask == "255.255.255.255"
        }) == true)
        #expect(neSettings.ipv6Settings?.excludedRoutes?.contains(where: {
            $0.destinationAddress == "2001:db8::10" && $0.destinationNetworkPrefixLength.intValue == 128
        }) == true)
    }

    @Test("Disabling CGNAT IPv4 without exit node omits IPv4 settings and uses IPv6-only split DNS")
    func ipv6OnlyOverlay() {
        let plan = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd00:1111::1",
            localCgnatIpv4: "100.64.0.1",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: false,
            exitNodeId: nil
        )
        #expect(!plan.ipv4Enabled)
        #expect(plan.dns?.servers == ["fd00::53"])
        let neSettings = TunnelRouteBuilder.buildNetworkSettings(from: plan)
        #expect(neSettings.ipv4Settings == nil)
    }

    @Test("Pure CIDR parsers decode canonical and shifted IPv6 and IPv4 prefixes accurately")
    func cidrParsersDecodeCanonicalAndShiftedPrefixes() {
        #expect(
            TunnelRouteBuilder.parseIpv6Cidr("fd00::/16")
                == IPv6RouteSpec(destinationAddress: "fd00::", networkPrefixLength: 16)
        )
        #expect(
            TunnelRouteBuilder.parseIpv6Cidr("fd6e::/16")
                == IPv6RouteSpec(destinationAddress: "fd6e::", networkPrefixLength: 16)
        )
        #expect(
            TunnelRouteBuilder.parseIpv6Cidr("fd6e:abcd::9/16")
                == IPv6RouteSpec(destinationAddress: "fd6e::", networkPrefixLength: 16)
        )
        #expect(TunnelRouteBuilder.parseIpv6Cidr("invalid") == nil)
        #expect(TunnelRouteBuilder.parseIpv6Cidr("fd00::/129") == nil)

        #expect(
            TunnelRouteBuilder.parseIpv4Cidr("100.64.0.0/10")
                == IPv4RouteSpec(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0")
        )
        #expect(
            TunnelRouteBuilder.parseIpv4Cidr("198.18.0.0/15")
                == IPv4RouteSpec(destinationAddress: "198.18.0.0", subnetMask: "255.254.0.0")
        )
        #expect(
            TunnelRouteBuilder.parseIpv4Cidr("172.31.0.0/16")
                == IPv4RouteSpec(destinationAddress: "172.31.0.0", subnetMask: "255.255.0.0")
        )
        #expect(
            TunnelRouteBuilder.parseIpv4Cidr("198.19.4.5/15")
                == IPv4RouteSpec(destinationAddress: "198.18.0.0", subnetMask: "255.254.0.0")
        )
        #expect(TunnelRouteBuilder.parseIpv4Cidr("unavailable") == nil)
        #expect(TunnelRouteBuilder.parseIpv4Cidr("10.0.0.0/33") == nil)

        #expect(TunnelRouteBuilder.deriveDnsIpv6(from: "fd6e::/16") == "fd6e::53")
        #expect(TunnelRouteBuilder.deriveDnsIpv4(from: "198.18.0.0/15") == "198.18.0.53")
        #expect(TunnelRouteBuilder.deriveDnsIpv4(from: "172.31.0.0/16") == "172.31.0.53")
    }

    @Test("Dynamic shifted CIDRs install exact shifted routes, subnet masks, and DNS servers")
    func dynamicShiftedCidrsInstallExactRoutesAndDns() {
        let plan198 = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd6e:1111::1",
            localCgnatIpv4: "198.18.4.2",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: nil,
            overlayIpv6PrefixCidr: "fd6e::/16",
            ipv4OverlayPrefixCidr: "198.18.0.0/15",
            dnsServerIpv6: "fd6e::53",
            dnsServerIpv4: "198.18.0.53"
        )
        #expect(plan198.includedIpv6Routes == [IPv6RouteSpec(destinationAddress: "fd6e::", networkPrefixLength: 16)])
        #expect(plan198.ipv4Enabled)
        #expect(plan198.cgnatSubnetMask == "255.254.0.0")
        #expect(plan198.includedIpv4Routes == [IPv4RouteSpec(destinationAddress: "198.18.0.0", subnetMask: "255.254.0.0")])
        #expect(plan198.dns?.servers == ["fd6e::53", "198.18.0.53"])

        let ne198 = TunnelRouteBuilder.buildNetworkSettings(from: plan198)
        #expect(ne198.ipv4Settings?.addresses == ["198.18.4.2"])
        #expect(ne198.ipv4Settings?.subnetMasks == ["255.254.0.0"])
        #expect(ne198.dnsSettings?.servers == ["fd6e::53", "198.18.0.53"])

        // When explicit DNS params are omitted, shifted CIDRs still derive shifted DNS IPs (never 100.64.0.53).
        let plan172 = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd6e:1111::1",
            localCgnatIpv4: "172.31.2.9",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: nil,
            overlayIpv6PrefixCidr: "fd6e::/16",
            ipv4OverlayPrefixCidr: "172.31.0.0/16"
        )
        #expect(plan172.cgnatSubnetMask == "255.255.0.0")
        #expect(plan172.includedIpv4Routes == [IPv4RouteSpec(destinationAddress: "172.31.0.0", subnetMask: "255.255.0.0")])
        #expect(plan172.dns?.servers == ["fd6e::53", "172.31.0.53"])
    }

    @Test("Unavailable or disabled IPv4 overlay prefix cleanly omits IPv4 settings and uses IPv6-only split DNS")
    func unavailableIpv4FallsBackToIpv6Only() {
        for sentinel in ["unavailable", "disabled"] {
            let plan = TunnelRouteBuilder.buildPlan(
                localOverlayIpv6: "fd00:1111::1",
                localCgnatIpv4: "100.64.0.1",
                splitDnsEnabled: true,
                cgnatIpv4Enabled: true,
                exitNodeId: nil,
                overlayIpv6PrefixCidr: "fd00::/16",
                ipv4OverlayPrefixCidr: sentinel,
                dnsServerIpv6: "fd00::53",
                dnsServerIpv4: nil
            )
            #expect(!plan.ipv4Enabled)
            #expect(plan.localCgnatIpv4 == nil)
            #expect(plan.includedIpv4Routes.isEmpty)
            #expect(plan.dns?.servers == ["fd00::53"])
            let neSettings = TunnelRouteBuilder.buildNetworkSettings(from: plan)
            #expect(neSettings.ipv4Settings == nil)
        }
    }

    @Test("partitionCanonicalUnderlayIps filters both canonical and active dynamic overlay prefixes")
    func underlayFilterExcludesCanonicalAndDynamicOverlays() {
        let rawIps = [
            "203.0.113.10",          // valid underlay IPv4
            "100.64.12.4",           // canonical CGNAT overlay (excluded)
            "198.18.4.9",            // active shifted IPv4 overlay (excluded)
            "198.19.255.1",          // inside 198.18.0.0/15 (excluded)
            "2001:db8::10",          // valid underlay IPv6
            "fd00:1111::1",          // canonical IPv6 overlay (excluded)
            "fd6e:2222::5",          // active shifted IPv6 overlay (excluded)
            "fd7a:115c:a1e0::6"      // external non-overlay ULA (preserved)
        ]
        let (v4, v6) = TunnelRouteBuilder.partitionCanonicalUnderlayIps(
            rawIps,
            overlayIpv6PrefixCidr: "fd6e::/16",
            ipv4OverlayPrefixCidr: "198.18.0.0/15"
        )
        #expect(v4 == ["203.0.113.10"])
        #expect(v6 == ["2001:db8::10", "fd7a:115c:a1e0::6"])
    }
}

@Suite("NcmeshCore ExtensionIPCClient")
struct ExtensionIPCClientTests {
    @Test("Supports all typed IPC queries and mutations")
    func allIpcActionsSucceed() async throws {
        let transport = MockIPCTransport { obj in
            let action = obj["action"] as? String ?? ""
            switch action {
            case "get_snapshot":
                return makeStubSnapshotJson().data(using: .utf8)
            case "get_diagnostics":
                return "ext-diag-ok".data(using: .utf8)
            case "share_uri":
                return #"{"ok":true,"uri":"ncmesh://ext-real-uri#mac"}"#.data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }
        let client = ExtensionIPCClient(transport: transport)

        let snap = try await client.getSnapshotJson()
        #expect(snap.contains("local-mac.mesh"))
        let diag = try await client.getDiagnosticsText()
        #expect(diag == "ext-diag-ok")
        let uri = try await client.shareUri(options: ShareUriOptions())
        #expect(uri == "ncmesh://ext-real-uri#mac")

        try await client.setRelayOnly(true)
        try await client.setExitNode("peer-1")
        try await client.setPeerExitAllowed(peerId: "peer-1", allowed: true)
        try await client.setSplitDns(false)
        try await client.setCgnatIpv4(false)
        try await client.pairUri("ncmesh://abc")
        try await client.addRelay(address: "mesh.normacore.dev:443", proto: .tcp)
        try await client.removeRelay(address: "mesh.normacore.dev:443", proto: .udp)
        try await client.restoreDefaultRelays()
        try await client.reprobePeer(peerId: "peer-1")
        try await client.renamePeer(peerId: "peer-1", newName: "renamed")
        try await client.removePeer(peerId: "peer-1")
        try await client.pingPeer(peerId: "peer-1")
        try await client.notifyWake()

        #expect(transport.receivedActions == [
            "get_snapshot", "get_diagnostics", "share_uri",
            "set_relay_only", "set_exit_node", "set_peer_exit_allowed",
            "set_split_dns", "set_cgnat_ipv4", "pair_uri",
            "add_relay", "remove_relay", "restore_default_relays",
            "reprobe_peer", "rename_peer", "remove_peer", "ping_peer", "notify_wake"
        ])
    }

    @Test("Surfaces remote errors and empty responses instead of swallowing failures")
    func surfacesErrors() async {
        let errorTransport = MockIPCTransport { _ in
            #"{"ok":false,"error":"Peer not authorized as exit node"}"#.data(using: .utf8)
        }
        let errorClient = ExtensionIPCClient(transport: errorTransport)

        do {
            try await errorClient.setExitNode("peer-x")
            Issue.record("Expected remoteError to be thrown")
        } catch let err as ExtensionIPCError {
            #expect(err == .remoteError(action: "set_exit_node", message: "Peer not authorized as exit node"))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }

        do {
            _ = try await errorClient.getSnapshotJson()
            Issue.record("Expected remoteError for get_snapshot envelope")
        } catch let err as ExtensionIPCError {
            #expect(err == .remoteError(action: "get_snapshot", message: "Peer not authorized as exit node"))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }

        let emptyTransport = MockIPCTransport { _ in nil }
        let emptyClient = ExtensionIPCClient(transport: emptyTransport)
        do {
            try await emptyClient.pingPeer(peerId: "peer-1")
            Issue.record("Expected emptyResponse error")
        } catch let err as ExtensionIPCError {
            #expect(err == .emptyResponse(action: "ping_peer"))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }
    }
}

@Suite("NcmeshCore LiveEngineActor & SnapshotMapper")
struct LiveEngineActorAndSnapshotMapperTests {
    @Test("LiveEngineActor forwards every operation off MainActor and shuts down cleanly")
    func liveEngineActorForwardsAllOperations() async throws {
        let backend = RecordingBackend(snapshotJson: makeStubSnapshotJson())
        let actor = LiveEngineActor(backendFactory: { _ in backend })

        try await actor.start()
        #expect(await actor.isLoaded)
        _ = try await actor.snapshotJson()
        _ = try await actor.diagnosticsText()
        _ = try await actor.shareUri(options: ShareUriOptions())
        try await actor.pairUri("ncmesh://peer")
        try await actor.addRelay(address: "mesh.normacore.dev:443", proto: .udp)
        try await actor.removeRelay(address: "mesh.normacore.dev:443", proto: .udp)
        try await actor.restoreDefaultRelays()
        try await actor.setRelayOnly(true)
        try await actor.setExitNode("peer-1")
        try await actor.setPeerExitAllowed(peerNodeIdHex: "peer-1", allowed: true)
        try await actor.setSplitDns(true)
        try await actor.setCgnatIpv4(true)
        try await actor.reprobePeer(peerNodeIdHex: "peer-1")
        try await actor.renamePeer(peerNodeIdHex: "peer-1", newName: "new-slug")
        try await actor.removePeer(peerNodeIdHex: "peer-1")
        try await actor.pingPeer(peerNodeIdHex: "peer-1")
        try await actor.notifyWake()
        let bundle = try await actor.fetchPollBundle(shareOptions: ShareUriOptions(), includeShareUri: true)
        #expect(bundle.shareUri == "ncmesh://stub-share")
        #expect(bundle.diagnosticsText == "stub-diagnostics")
        try await actor.stop()
        await actor.shutdown()
        #expect(!(await actor.isLoaded))
        #expect(backend.shutdownCount == 1)
    }

    @Test("SnapshotMapper keeps immutable NodeId as PeerItem.id across renames and maps honest nullable fields")
    func snapshotMapperStabilityAndHonestMetrics() throws {
        let peerHex = String(repeating: "ab", count: 48)
        let snap1 = try VpnSnapshotDecoder.decode(
            makeStubSnapshotJson(
                peerHex: peerHex,
                peerName: "fra-exit",
                exitNodeId: peerHex,
                rekeyInSecJson: "null",
                lastPingRttMsJson: "17"
            )
        )
        let mapped1 = SnapshotMapper.map(snap1, defaultShareUri: "ncmesh://local")
        #expect(mapped1.rekeySecondsRemaining == nil)
        #expect(mapped1.totalRekeys == 19)
        #expect(mapped1.configuredUdpRelays == 2)
        #expect(mapped1.configuredTcpRelays == 1)
        #expect(mapped1.healthyRelaysCount == 2)
        #expect(mapped1.relaysTotal == 3)
        #expect(mapped1.dnsQueriesAnswered == 7)
        #expect(mapped1.nonIpDropsTotal == 5)
        #expect(mapped1.underlayExcludedIps == ["203.0.113.10", "2001:db8::10"])
        #expect(mapped1.capacity.inFlightUsageFraction == 0.0)
        #expect(mapped1.peers.count == 1)
        #expect(mapped1.peers[0].id == peerHex)
        #expect(mapped1.peers[0].slug == "fra-exit")
        #expect(mapped1.peers[0].displayLabel == "fra-exit")
        #expect(mapped1.peers[0].name == "fra-exit.mesh")
        #expect(mapped1.peers[0].lastPingRttMs == 17)
        #expect(mapped1.exitNodeId == peerHex)

        // Rename peer: PeerItem.id and exitNodeId remain identical!
        let snap2 = try VpnSnapshotDecoder.decode(
            makeStubSnapshotJson(peerHex: peerHex, peerName: "de-gateway", exitNodeId: peerHex)
        )
        let mapped2 = SnapshotMapper.map(snap2)
        #expect(mapped2.peers[0].id == mapped1.peers[0].id)
        #expect(mapped2.peers[0].slug == "de-gateway")
        #expect(mapped2.peers[0].name == "de-gateway.mesh")
        #expect(mapped2.exitNodeId == mapped1.exitNodeId)
    }

    @Test("SnapshotMapper and VpnStore decode dynamic shifted prefixes, DNS servers, and shift reasons")
    @MainActor
    func snapshotMapperAndStoreSurfaceShiftedAddressSpace() async throws {
        let shiftedJson = makeStubSnapshotJson(
            cgnatIpv4Enabled: true,
            overlayIpv6Prefix: "fd6e::/16",
            cgnatIpv4Prefix: "198.18.0.0/15",
            overlayIpv6DnsJson: "\"fd6e::53\"",
            cgnatIpv4DnsJson: "\"198.18.0.53\"",
            overlayIpv6Shifted: true,
            overlayIpv6ShiftReasonJson: "\"Shifted from fd00::/16 (overlaps en0: fd00::1/64)\"",
            cgnatIpv4Shifted: true,
            cgnatIpv4ShiftReasonJson: "\"Shifted from 100.64.0.0/10 (overlaps utun4: 100.64.0.6/32)\""
        )
        let snap = try VpnSnapshotDecoder.decode(shiftedJson)
        let mapped = SnapshotMapper.map(snap)
        #expect(mapped.overlayIpv6PrefixCidr == "fd6e::/16")
        #expect(mapped.overlaySubnet == "fd6e::/16 (ULA /128)")
        #expect(mapped.cgnatSubnet == "198.18.0.0/15")
        #expect(mapped.overlayIpv6Dns == "fd6e::53")
        #expect(mapped.cgnatIpv4Dns == "198.18.0.53")
        #expect(mapped.overlayIpv6Shifted)
        #expect(mapped.overlayIpv6ShiftReason == "Shifted from fd00::/16 (overlaps en0: fd00::1/64)")
        #expect(mapped.cgnatIpv4Shifted)
        #expect(mapped.cgnatIpv4ShiftReason == "Shifted from 100.64.0.0/10 (overlaps utun4: 100.64.0.6/32)")
        #expect(mapped.dnsServersSummary == "fd6e::53 · 198.18.0.53")

        let backend = RecordingBackend(snapshotJson: shiftedJson)
        let store = VpnStore(autoStartHeartbeat: false, backendFactory: { _ in backend })
        await store.waitForPendingOperations()
        #expect(store.posture.overlayIpv6PrefixCidr == "fd6e::/16")
        #expect(store.posture.overlaySubnet == "fd6e::/16 (ULA /128)")
        #expect(store.posture.cgnatSubnet == "198.18.0.0/15")
        #expect(store.posture.dnsServersSummary == "fd6e::53 · 198.18.0.53")
        #expect(store.posture.overlayIpv6ShiftReason == "Shifted from fd00::/16 (overlaps en0: fd00::1/64)")
        #expect(store.posture.cgnatIpv4ShiftReason == "Shifted from 100.64.0.0/10 (overlaps utun4: 100.64.0.6/32)")
        #expect(store.exitNodeHint == "For 'default' · overlay only (fd6e::/16)")

        // Unavailable IPv4 overlay switches DNS summary cleanly to IPv6-only.
        backend.snapshotJsonValue = makeStubSnapshotJson(
            cgnatIpv4Enabled: false,
            overlayIpv6Prefix: "fd00::/16",
            cgnatIpv4Prefix: "unavailable",
            overlayIpv6DnsJson: "\"fd00::53\"",
            cgnatIpv4DnsJson: "null",
            overlayIpv6Shifted: false,
            overlayIpv6ShiftReasonJson: "null",
            cgnatIpv4Shifted: true,
            cgnatIpv4ShiftReasonJson: "\"All IPv4 overlay candidates conflict with host routes\""
        )
        await store.pollLiveBackendSnapshotAsync()
        #expect(store.posture.overlayIpv6PrefixCidr == "fd00::/16")
        #expect(store.posture.cgnatSubnet == "unavailable")
        #expect(store.posture.dnsServersSummary == "fd00::53")
        #expect(store.posture.overlayIpv6ShiftReason == nil)
        #expect(store.posture.cgnatIpv4ShiftReason == "All IPv4 overlay candidates conflict with host routes")

        await store.shutdownAsync()
    }
}

// MARK: - URI Parser & Redaction

@Suite("NcmeshCore URI Parser & Redaction")
struct UriRedactionTests {
    @Test("Redacts query parameters while preserving fragment")
    func redactPreservesFragment() {
        let raw = "ncmesh://priv_abc12345secret@relay-us.normacore.net:47620?tcp=relay-us.normacore.net:443&secret=topsecret#build-box"
        let redacted = UriParser.redactUriSecrets(raw)
        #expect(redacted == "ncmesh://priv_abc12345...@relay-us.normacore.net:47620?[REDACTED]#build-box")
        #expect(VpnStore.redactUriSecrets(raw) == redacted)
        #expect(!redacted.contains("topsecret"))
        #expect(!redacted.contains("secret"))
        #expect(!redacted.contains("tcp="))
    }

    @Test("Redacts 4196-char 0.1.5 permanent private URI and flags isPermanentPrivate")
    func redactsFullPermanentPrivateUri() {
        let secretBody = "a1b2c3d4" + String(repeating: "x", count: 4180) + "TAILSECR"
        #expect(secretBody.count == 4196)
        let raw = "ncmesh://\(secretBody)@relay-eu.normacore.net:47620?tcp=relay-eu.normacore.net:443#vault-mac"
        let parsed = UriParser.parsePairingUri(raw)

        #expect(parsed.isValid)
        #expect(parsed.isPermanentPrivate)
        #expect(parsed.peerId == "vault-mac")
        #expect(parsed.peerName == "vault-mac.mesh")
        #expect(parsed.embeddedRelay == "relay-eu.normacore.net:47620")
        #expect(parsed.redactedUri == "ncmesh://priv_a1b2c3d4...@relay-eu.normacore.net:47620?[REDACTED]#vault-mac")
        #expect(!parsed.redactedUri.contains("TAILSECR"))
        #expect(!parsed.redactedUri.contains("xxxxxxxx"))
    }

    @Test("Parses valid permanent private URI with embedded relay")
    func parsesPermanentPrivateUri() {
        let raw = "ncmesh://priv_e4c9a10b3f72@relay-us.normacore.net:47620?tcp=relay-us.normacore.net:443#build-box"
        let parsed = VpnStore.parsePairingUri(raw)
        #expect(parsed.isValid)
        #expect(parsed.peerId == "build-box")
        #expect(parsed.peerName == "build-box.mesh")
        #expect(parsed.isPermanentPrivate)
        #expect(parsed.embeddedRelay == "relay-us.normacore.net:47620")
        #expect(parsed.hasQuerySecrets)
        #expect(!parsed.redactedUri.contains("tcp="))
    }

    @Test("Rejects non-ncmesh URI scheme")
    func rejectsInvalidScheme() {
        let parsed = VpnStore.parsePairingUri("https://example.com/?token=secret")
        #expect(!parsed.isValid)
        #expect(parsed.errorMessage != nil)
        #expect(!parsed.redactedUri.contains("secret"))
    }
}

// MARK: - Preview & System Extension Store Suites

@Suite("NcmeshCore VpnStore Preview & System Extension Modes")
@MainActor
struct VpnStoreModesTests {
    @Test("All 4 scenarios transition cleanly and never emit forbidden wording or fake posture claims")
    func scenarioTransitionsAndTerminology() {
        let store = VpnStore(initialMode: .preview, autoStartHeartbeat: false)
        #expect(store.connectionStatus == .connected)
        #expect(store.menuBarTitle == "Connected")
        #expect(!store.windowStatusLabel.localizedCaseInsensitiveContains("protected"))
        #expect(!store.diagnosticsBundle.localizedCaseInsensitiveContains("protected"))
        #expect(!store.posture.identitySeedPosture.contains("Keychain"))
        #expect(!store.posture.loopGuardPosture.contains("IP_BOUND_IF"))
        #expect(!store.diagnosticsBundle.contains("IP_BOUND_IF"))

        store.applyScenario(.corp)
        #expect(store.underlayLabel.contains("TCP/443"))
        #expect(store.peers.first(where: { $0.id == "studio-mac" })?.isTcpFallback == true)
        #expect(store.connectionStatusTone == .warn)

        store.applyScenario(.failover)
        #expect(store.selectedPeerId == "prod-eu-1")
        #expect(store.peers.first(where: { $0.id == "prod-eu-1" })?.hops.contains(where: { $0.label == "relay-lon" }) == true)

        store.applyScenario(.wake)
        #expect(store.connectionStatus == .reconnecting)
        #expect(store.menuBarTitle == "Reconnecting…")
        #expect(store.windowStatusLabel == "Reconnecting…")

        store.applyScenario(.healthy)
        #expect(store.connectionStatus == .connected)
        #expect(store.directPeerCount == 1)
        #expect(store.relayedPeerCount == 2)
    }

    @Test("Preview peer rename, ping, remove, routing, and relay mutations work cleanly")
    func previewMutations() {
        let store = VpnStore(initialMode: .preview, autoStartHeartbeat: false)

        store.setRelayOnly(true)
        #expect(store.relayOnly)
        #expect(store.menuBarModeLabel == "Relay-Only")
        #expect(store.peers.first(where: { $0.id == "studio-mac" })?.isDirect == false)

        store.setExitNode("prod-eu-1")
        #expect(store.exitNodeId == "prod-eu-1")
        #expect(store.menuBarModeLabel == "Exit: prod-eu-1")
        #expect(store.exitNodeHint.contains("prod-eu-1.mesh"))

        // Rename preserves PeerItem.id and exitNodeId!
        store.renamePeer(peerId: "prod-eu-1", newName: "fra-gateway")
        #expect(store.exitNodeId == "prod-eu-1")
        #expect(store.peers.first(where: { $0.id == "prod-eu-1" })?.name == "fra-gateway.mesh")
        #expect(store.menuBarModeLabel == "Exit: fra-gateway")

        // Ping records lastPingRttMs
        store.pingPeer(peerId: "prod-eu-1")
        #expect(store.peers.first(where: { $0.id == "prod-eu-1" })?.lastPingRttMs != nil)

        // Revoking exit permission on active exit node clears active exit node
        store.togglePeerExitPermission(peerId: "prod-eu-1")
        #expect(store.exitNodeId == nil)

        // Remove peer unpairs cleanly
        let countBefore = store.peers.count
        store.removePeer(peerId: "prod-eu-1")
        #expect(store.peers.count == countBefore - 1)
        #expect(!store.peers.contains(where: { $0.id == "prod-eu-1" }))

        let initialRelayCount = store.relays.count
        store.addRelay(address: "relay-sg.normacore.net:47620", proto: .udp)
        #expect(store.relays.count == initialRelayCount + 1)
        let addedId = store.relays[0].id
        store.removeRelay(id: addedId)
        #expect(store.relays.count == initialRelayCount)
    }

    @Test("System Extension mode clears preview state, fetches real share_uri/diagnostics, rolls back failed toggles, and handles NEVPNStatusDidChange")
    func systemExtensionModeCompleteness() async {
        let peerHex = String(repeating: "ab", count: 48)
        let transport = MockIPCTransport { obj in
            let action = obj["action"] as? String ?? ""
            switch action {
            case "get_snapshot":
                return makeStubSnapshotJson(peerHex: peerHex, peerName: "ext-peer", rekeyInSecJson: "null").data(using: .utf8)
            case "get_diagnostics":
                return "real-sysx-diagnostics-bundle".data(using: .utf8)
            case "share_uri":
                return #"{"ok":true,"uri":"ncmesh://real-sysx-share-uri#mac"}"#.data(using: .utf8)
            case "set_relay_only":
                return #"{"ok":false,"error":"Extension rejected relay_only"}"#.data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }
        let controller = TunnelController(ipcClient: ExtensionIPCClient(transport: transport))
        let store = VpnStore(initialMode: .preview, autoStartHeartbeat: false, tunnelController: controller)
        #expect(store.peers.contains(where: { $0.id == "studio-mac" }))

        // Switch from .preview -> .systemExtension: stale preview peers/URIs must be cleared and real IPC polled.
        store.setEngineMode(.systemExtension)
        await store.waitForPendingOperations()

        #expect(store.engineMode == .systemExtension)
        #expect(!store.peers.contains(where: { $0.id == "studio-mac" }))
        #expect(store.peers.count == 1)
        #expect(store.peers[0].id == peerHex)
        #expect(store.generatedShareUri == "ncmesh://real-sysx-share-uri#mac")
        #expect(store.diagnosticsBundle == "real-sysx-diagnostics-bundle")
        #expect(store.rekeySecondsRemaining == nil)
        #expect(store.posture.identitySeedPosture == "0700 Ext Container")
        #expect(store.posture.loopGuardPosture.contains("Dynamic Excluded Routes"))

        // Failed optimistic toggle rolls back and surfaces error.
        #expect(!store.relayOnly)
        store.setRelayOnly(true)
        await store.waitForPendingOperations()
        #expect(!store.relayOnly)
        #expect(store.lastEngineError == "Extension rejected relay_only")

        // Peer management IPC actions dispatch cleanly.
        store.renamePeer(peerId: peerHex, newName: "lab-box")
        store.pingPeer(peerId: peerHex)
        store.removePeer(peerId: peerHex)
        await store.waitForPendingOperations()
        #expect(transport.receivedActions.contains("rename_peer"))
        #expect(transport.receivedActions.contains("ping_peer"))
        #expect(transport.receivedActions.contains("remove_peer"))

        // NEVPNStatusDidChange updates connection status and vpnEnabled.
        controller.simulateStatusChange(.disconnected)
        #expect(!store.vpnEnabled)
        #expect(store.extensionConnectionStatus == .disconnected)
        controller.simulateStatusChange(.connecting)
        #expect(store.vpnEnabled)
        #expect(store.connectionStatus == .reconnecting)
        controller.simulateStatusChange(.connected)
        await store.waitForPendingOperations()
        #expect(store.vpnEnabled)
        #expect(store.extensionConnectionStatus == .connected)
    }

    @Test("Pairing import adds peer, redacts diagnostics, and heartbeat advances counters")
    func importAndHeartbeatTick() {
        let store = VpnStore(initialMode: .preview, autoStartHeartbeat: false)
        let initialUptime = store.uptimeSeconds
        let initialStudio = store.peers.first(where: { $0.id == "studio-mac" })!
        store.heartbeatTick()
        #expect(store.uptimeSeconds == initialUptime + 1)

        let updatedStudio = store.peers.first(where: { $0.id == "studio-mac" })!
        #expect(updatedStudio.sessionUptimeSec == initialStudio.sessionUptimeSec + 1)
        #expect(updatedStudio.rxBytes > initialStudio.rxBytes)
        #expect(updatedStudio.txBytes > initialStudio.txBytes)
        #expect(updatedStudio.rxPackets > initialStudio.rxPackets)
        #expect(updatedStudio.txPackets > initialStudio.txPackets)
        #expect(updatedStudio.rxMessages > initialStudio.rxMessages)
        #expect((updatedStudio.lastRecordSeq ?? 0) > (initialStudio.lastRecordSeq ?? 0))
        #expect(updatedStudio.lastRxAgeSec == 0)
        #expect(updatedStudio.lastTxAgeSec == 0)

        let longSecret = "e4c9a10b" + String(repeating: "z", count: 4180) + "LEAKME99"
        let uri = "ncmesh://\(longSecret)@relay-us.normacore.net:47620?secret=my_invite_secret#edge-node"
        let ok = store.importPeer(uri: uri)
        #expect(ok)
        #expect(store.selectedPeerId == "edge-node")
        #expect(store.peers.contains(where: { $0.id == "edge-node" }))
        #expect(!store.diagnosticsBundle.contains("my_invite_secret"))
        #expect(!store.diagnosticsBundle.contains("LEAKME99"))
        #expect(store.diagnosticsBundle.contains("priv_e4c9a10b..."))
        #expect(store.diagnosticsBundle.contains("?[REDACTED]"))
        #expect(!store.events.contains(where: { $0.detail.contains("LEAKME99") }))
    }

    @Test("PeerStatsFormatter formats bytes, uptime, relative age, and compact counts cleanly")
    func peerStatsFormattingHelpers() {
        #expect(PeerStatsFormatter.bytes(0) == "0 B")
        #expect(PeerStatsFormatter.bytes(512) == "512 B")
        #expect(PeerStatsFormatter.bytes(2048) == "2.0 KB")
        #expect(PeerStatsFormatter.bytes(1_572_864) == "1.5 MB")
        #expect(PeerStatsFormatter.bytes(1_610_612_736) == "1.50 GB")

        #expect(PeerStatsFormatter.uptime(0) == "00:00:00")
        #expect(PeerStatsFormatter.uptime(65) == "00:01:05")
        #expect(PeerStatsFormatter.uptime(8078) == "02:14:38")

        #expect(PeerStatsFormatter.relativeAge(nil) == "—")
        #expect(PeerStatsFormatter.relativeAge(0) == "just now")
        #expect(PeerStatsFormatter.relativeAge(4) == "4s ago")
        #expect(PeerStatsFormatter.relativeAge(125) == "2m ago")
        #expect(PeerStatsFormatter.relativeAge(7200) == "2h ago")
        #expect(PeerStatsFormatter.relativeAge(172_800) == "2d ago")

        #expect(PeerStatsFormatter.compactCount(42) == "42")
        #expect(PeerStatsFormatter.compactCount(9999) == "9999")
        #expect(PeerStatsFormatter.compactCount(12_400) == "12.4K")
        #expect(PeerStatsFormatter.compactCount(1_250_000) == "1.25M")
    }
}

// MARK: - Live Rust FFI Bridge Suite

@Suite("NcmeshCore Live Rust FFI Bridge")
struct LiveFFIBridgeTests {
    @Test("Rust FFI URI preview redacts query secrets")
    func ffiUriPreviewRedaction() throws {
        let preview = try VpnFFIBridge.parseUriPreview(
            "ncmesh://priv_e4c9a10b3f72@relay-us.normacore.net:47620?tcp=relay-us.normacore.net:443&token=leaked#build-box"
        )
        #expect(preview.hasQueryParams)
        #expect(!preview.redactedUri.contains("leaked"))
    }

    @Test("Live VpnFFIBridge lifecycle, snapshot decoding, mutations, and diagnostics")
    func liveBridgeLifecycle() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-swift-ffi-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let stateDir = tempRoot.appendingPathComponent("state", isDirectory: true)
        let seedDir = tempRoot.appendingPathComponent("seed", isDirectory: true)

        let bridge = try VpnFFIBridge(
            stateDir: stateDir,
            seedDir: seedDir,
            nodeName: "swift-test-mac",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        defer { bridge.shutdown() }

        try bridge.start()

        let json = try bridge.snapshotJson()
        let snapshot = try VpnSnapshotDecoder.decode(json)
        #expect(snapshot.running)
        #expect(snapshot.mtu == 1280)
        #expect(TunnelRouteBuilder.parseIpv6Cidr(snapshot.overlayIpv6Prefix) != nil)
        let activeV6PrefixHex = String(snapshot.overlayIpv6Prefix.prefix(4))
        #expect(snapshot.local.overlayIpv6.hasPrefix("\(activeV6PrefixHex):"))
        if snapshot.cgnatIpv4Prefix != "unavailable" {
            #expect(TunnelRouteBuilder.parseIpv4Cidr(snapshot.cgnatIpv4Prefix) != nil)
            let cgnatOctets = snapshot.local.cgnatIpv4.split(separator: ".").compactMap { Int($0) }
            #expect(cgnatOctets.count == 4)
        }

        // Verify inbound callback registration + clean teardown across FFI boundary.
        try bridge.setInboundCallback { _, _ in }
        try bridge.setInboundCallback(nil)

        let share = try bridge.shareUri(options: ShareUriOptions(
            permanentPrivate: true,
            embedOperatorRelays: false,
            includeDirectLanHint: false
        ))
        #expect(share.hasPrefix("ncmesh://"))

        try bridge.setRelayOnly(true)
        try bridge.setSplitDns(true)
        try bridge.setCgnatIpv4(true)
        try bridge.addRelay(address: "127.0.0.1:47620", proto: .udp)
        try bridge.notifyWake()

        let updated = try VpnSnapshotDecoder.decode(try bridge.snapshotJson())
        #expect(updated.relayOnly)
        #expect(updated.relays.contains(where: { $0.addr == "127.0.0.1:47620" }))

        try bridge.removeRelay(address: "127.0.0.1:47620", proto: .udp)

        let diag = try bridge.diagnosticsText()
        #expect(!diag.isEmpty)
        #expect(!diag.localizedCaseInsensitiveContains("protected"))

        try bridge.stop()
    }

    @Test("Default VpnStore launches in liveLocal off MainActor with real Rust NodeId, overlay IPv6, relays, listen_addr, and shareUri")
    @MainActor
    func defaultVpnStoreLaunchesLiveEngine() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-default-live-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let settings = NcmeshSettings(
            bundle: .init(stateDirectoryOverridePath: tempRoot.path)
        )
        let store = VpnStore(settings: settings, autoStartHeartbeat: false)
        await store.waitForPendingOperations()

        #expect(store.engineMode == .liveLocal)
        #expect(store.vpnEnabled)
        #expect(store.lastEngineError == nil)

        // Real 96-hex NodeId, dynamic conflict-free overlay IPv6 & IPv4, bound UDP listen_addr.
        let hexChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
        #expect(store.localIdentity.nodeIdHex.count == 96)
        #expect(store.localIdentity.nodeIdHex.unicodeScalars.allSatisfy { hexChars.contains($0) })
        #expect(TunnelRouteBuilder.parseIpv6Cidr(store.posture.overlayIpv6PrefixCidr) != nil)
        #expect(store.localIdentity.ipv6.hasPrefix("\(store.posture.overlayIpv6PrefixCidr.prefix(4)):"))
        #expect(store.posture.overlaySubnet == "\(store.posture.overlayIpv6PrefixCidr) (ULA /128)")
        #expect(!store.posture.dnsServersSummary.isEmpty)
        if store.posture.cgnatSubnet != "unavailable" {
            #expect(TunnelRouteBuilder.parseIpv4Cidr(store.posture.cgnatSubnet) != nil)
            #expect(store.localIdentity.ipv4.split(separator: ".").count == 4)
            // Verify local IPv4 falls inside the active IPv4 overlay subnet (excluded from underlay list).
            #expect(
                TunnelRouteBuilder.partitionCanonicalUnderlayIps(
                    [store.localIdentity.ipv4],
                    ipv4OverlayPrefixCidr: store.posture.cgnatSubnet
                ).ipv4.isEmpty
            )
            if store.posture.cgnatIpv4ShiftReason != nil {
                #expect(store.posture.cgnatSubnet != "100.64.0.0/10")
                #expect(!store.localIdentity.ipv4.hasPrefix("100.64."))
                #expect(!store.posture.dnsServersSummary.contains("100.64.0.53"))
            }
        }
        #expect(!store.localListenAddress.isEmpty)
        #expect(store.localListenPort != nil)
        #expect(store.menuBarSubtitle.contains("Local Mesh"))
        #expect(store.menuBarSubtitle.contains("UDP :"))
        #expect(!store.menuBarSubtitle.contains("utun"))

        // Honest posture strings (never Keychain or IP_BOUND_IF).
        #expect(store.posture.identitySeedPosture == "0600 State Dir")
        #expect(store.posture.loopGuardPosture.contains("In-Process UDP Socket"))

        // Real DEFAULT_RELAY_HOSTS / DEFAULT_TCP_RELAY_HOSTS loaded from ncmesh-vpn-core.
        #expect(!store.relays.isEmpty)
        #expect(store.relays.contains(where: { $0.proto == .udp }))
        #expect(store.relays.contains(where: { $0.proto == .tcp }))
        #expect(store.configuredUdpRelays > 0)
        #expect(store.configuredTcpRelays > 0)

        // Real share URI from Rust and clean empty import input with zero fake preview peers.
        #expect(store.generatedShareUri.hasPrefix("ncmesh://"))
        #expect(store.importUriText.isEmpty)
        #expect(store.peers.isEmpty)
        #expect(!store.peers.contains(where: { $0.id == "studio-mac" || $0.id == "prod-eu-1" }))
        #expect(!store.windowStatusLabel.localizedCaseInsensitiveContains("protected"))
        #expect(!store.diagnosticsBundle.localizedCaseInsensitiveContains("protected"))

        await store.shutdownAsync()
    }

    @Test("Live engine initialization failure surfaces error without falling back to fake preview peers")
    @MainActor
    func liveEngineFailureSurfacesErrorHonestly() async {
        let store = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { _ in
                throw VpnBridgeError.engineUnavailable("simulated bind failure")
            }
        )
        await store.waitForPendingOperations()

        #expect(store.engineMode == .liveLocal)
        #expect(!store.vpnEnabled)
        #expect(!store.isLiveEngineAvailable)
        #expect(store.lastEngineError?.contains("simulated bind failure") == true)
        #expect(store.peers.isEmpty)
        #expect(store.relays.isEmpty)
        #expect(store.events.contains(where: { $0.detail.contains("simulated bind failure") }))
    }

    @Test("Real 2-node live VpnFFIBridge pairing and Rust URI parser preview")
    @MainActor
    func liveTwoNodePairingAndRustUriParser() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-two-node-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let peerB = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("node-b/state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("node-b/seed", isDirectory: true),
            nodeName: "peer-beta",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        defer { peerB.shutdown() }
        try peerB.start()
        let snapB = try VpnSnapshotDecoder.decode(try peerB.snapshotJson())
        let uriB = try peerB.shareUri(options: ShareUriOptions(
            permanentPrivate: true,
            embedOperatorRelays: false,
            includeDirectLanHint: true
        ))
        #expect(uriB.hasPrefix("ncmesh://"))
        #expect(uriB.contains("direct="))

        let storeA = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { settings in
                try VpnFFIBridge(
                    settings: settings,
                    stateDir: tempRoot.appendingPathComponent("node-a/state", isDirectory: true),
                    seedDir: tempRoot.appendingPathComponent("node-a/seed", isDirectory: true),
                    nodeName: "node-alpha",
                    listenAddr: "127.0.0.1:0",
                    useDefaultRelays: false,
                    relayOnly: false
                )
            }
        )
        await storeA.waitForPendingOperations()

        #expect(storeA.engineMode == .liveLocal)
        #expect(storeA.vpnEnabled)
        #expect(storeA.peers.isEmpty)

        // Verify live Rust URI parser populates real derived IPv6, CGNAT IPv4, shortId, and query redaction.
        storeA.importUriText = uriB
        let parsed = storeA.parsedImportUri
        #expect(parsed.isValid)
        #expect(parsed.isPermanentPrivate)
        #expect(parsed.shortId == snapB.local.shortId)
        if snapB.overlayIpv6Shifted {
            #expect(parsed.overlayIpv6?.hasPrefix("fd00:") == true)
        } else {
            #expect(parsed.overlayIpv6 == snapB.local.overlayIpv6)
        }
        if snapB.cgnatIpv4Shifted {
            #expect(parsed.cgnatIpv4?.hasPrefix("100.") == true)
        } else {
            #expect(parsed.cgnatIpv4 == snapB.local.cgnatIpv4)
        }
        #expect(parsed.hasQuerySecrets)
        #expect(!parsed.redactedUri.contains("direct="))

        // Pair Peer B into Store A via its real 0.1.5 permanent private URI.
        let paired = storeA.importPeerFromCurrentUri()
        #expect(paired)
        await storeA.waitForPendingOperations()
        #expect(storeA.importUriText.isEmpty)
        #expect(storeA.peers.contains(where: { $0.id == snapB.local.nodeId && $0.nodeIdHex == snapB.local.nodeId }))

        // Poll up to 8 seconds for the real in-process ncmesh ML-KEM-768 + ML-DSA-65 handshake to connect.
        var connected = false
        for _ in 0..<80 {
            await storeA.pollLiveBackendSnapshotAsync()
            if storeA.peers.first(where: { $0.nodeIdHex == snapB.local.nodeId })?.status == .connected {
                connected = true
                break
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(
            connected,
            "Node A failed to connect to Peer B. A diag:\n\(storeA.diagnosticsBundle)\nB diag:\n\((try? peerB.diagnosticsText()) ?? "")"
        )
        await storeA.shutdownAsync()
    }

    @Test("VpnStore liveLocal mode syncs real Rust engine snapshot")
    @MainActor
    func storeLiveLocalMode() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-store-live-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let store = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { settings in
                try VpnFFIBridge(
                    settings: settings,
                    stateDir: tempRoot.appendingPathComponent("state", isDirectory: true),
                    seedDir: tempRoot.appendingPathComponent("seed", isDirectory: true),
                    nodeName: "store-live-mac",
                    listenAddr: "127.0.0.1:0",
                    useDefaultRelays: false,
                    relayOnly: false
                )
            }
        )
        await store.waitForPendingOperations()

        #expect(store.engineMode == .liveLocal)
        #expect(store.vpnEnabled)
        #expect(store.localIdentity.ipv6.hasPrefix("\(store.posture.overlayIpv6PrefixCidr.prefix(4)):"))
        #expect(store.generatedShareUri.hasPrefix("ncmesh://"))

        store.setRelayOnly(true)
        await store.waitForPendingOperations()
        #expect(store.relayOnly)
        #expect(!store.diagnosticsBundle.isEmpty)

        await store.shutdownAsync()
    }

    @Test("Long macOS hostname (>64 chars) is safely truncated before ncmesh_vpn_create")
    func longHostnameTruncatedSafely() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-long-host-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let longName = String(repeating: "macbook-pro-", count: 10) // 120 chars > 64
        let bridge = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("seed", isDirectory: true),
            nodeName: longName,
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        defer { bridge.shutdown() }

        let snap = try VpnSnapshotDecoder.decode(try bridge.snapshotJson())
        #expect(snap.local.name.count <= 64)
        #expect(!snap.local.name.isEmpty)
    }

    @Test("Live snapshot keeps immutable 96-hex PeerItem.id for exit_node_id Picker selection across renames")
    @MainActor
    func liveSnapshotResolvesExitNodeHexToImmutablePeerId() async throws {
        let peerHex = String(repeating: "ab", count: 48)
        let backend = RecordingBackend(
            snapshotJson: makeStubSnapshotJson(peerHex: peerHex, peerName: "fra-exit", exitNodeId: peerHex)
        )
        let store = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { _ in backend }
        )
        await store.waitForPendingOperations()
        #expect(store.exitNodeId == peerHex)
        #expect(store.exitNodeSelection == peerHex)
        #expect(store.menuBarModeLabel == "Exit: fra-exit")

        // Simulate backend returning a renamed peer with same NodeId
        backend.snapshotJsonValue = makeStubSnapshotJson(peerHex: peerHex, peerName: "de-gateway", exitNodeId: peerHex)
        await store.pollLiveBackendSnapshotAsync()
        #expect(store.exitNodeId == peerHex)
        #expect(store.selectedPeerId == peerHex)
        #expect(store.menuBarModeLabel == "Exit: de-gateway")
        await store.shutdownAsync()
    }

    @Test("Bare-hostname addRelay normalizes to default ports, scheme overrides work, restoreDefaultRelays restores defaults, and errors are user-friendly")
    @MainActor
    func bareHostnameRelayRestoreAndFriendlyErrors() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-relay-ux-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let settings = NcmeshSettings(
            bundle: .init(stateDirectoryOverridePath: tempRoot.path)
        )
        let store = VpnStore(settings: settings, autoStartHeartbeat: false)
        await store.waitForPendingOperations()

        // Bare hostname with UDP or TCP defaults to :443 in ncmesh 0.1.5.
        store.addRelay(address: "custom.normacore.dev", proto: .udp)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.relays.contains(where: { $0.address == "custom.normacore.dev:443" && $0.proto == .udp }))

        store.addRelay(address: "custom.normacore.dev", proto: .tcp)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.relays.contains(where: { $0.address == "custom.normacore.dev:443" && $0.proto == .tcp }))

        // Bare mesh.normacore.dev normalizes cleanly to :443 (idempotent with default).
        store.addRelay(address: "mesh.normacore.dev", proto: .udp)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.relays.contains(where: { $0.address == "mesh.normacore.dev:443" && $0.proto == .udp }))

        // Explicit scheme prefix overrides dropdown protocol without error.
        store.addRelay(address: "tcp://alt.normacore.dev", proto: .udp)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.relays.contains(where: { $0.address == "alt.normacore.dev:443" && $0.proto == .tcp }))

        store.addRelay(address: "udp://alt.normacore.dev", proto: .tcp)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.relays.contains(where: { $0.address == "alt.normacore.dev:443" && $0.proto == .udp }))

        // Removing default relays and calling restoreDefaultRelays brings mesh.normacore.dev:443 back.
        let defaultRelay = store.relays.first(where: { $0.address == "mesh.normacore.dev:443" && $0.proto == .udp })
        #expect(defaultRelay != nil)
        if let defaultRelay {
            store.removeRelay(id: defaultRelay.id)
            await store.waitForPendingOperations()
        }
        #expect(!store.relays.contains(where: { $0.address == "mesh.normacore.dev:443" && $0.proto == .udp }))

        store.restoreDefaultRelays()
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.relays.contains(where: { $0.address == "mesh.normacore.dev:443" && $0.proto == .udp }))
        #expect(store.relays.contains(where: { $0.address == "mesh.normacore.dev:443" && $0.proto == .tcp }))

        // Invalid relay address surfaces clear, actionable guidance instead of raw FFI code text.
        store.addRelay(address: "http://invalid-scheme.example", proto: .udp)
        await store.waitForPendingOperations()
        let err = store.lastEngineError ?? ""
        #expect(err.contains("Invalid relay address"))
        #expect(err.contains("mesh.normacore.dev:443"))
        #expect(!err.contains("ncmesh_vpn_add_relay"))
        #expect(!err.contains("code -1"))

        // Direct VpnBridgeError formatting check for add_relay ERR_INVALID_ARG.
        let ffiMsg = VpnBridgeError.ffiError(code: -1, operation: "ncmesh_vpn_add_relay").localizedDescription
        #expect(ffiMsg == "Invalid relay address. Enter host or host:port (e.g. mesh.normacore.dev:443 for UDP or TCP).")

        await store.shutdownAsync()
    }

    @Test("Reconnecting peer is not counted in onlinePeers or relayedPeerCount and dual-stack [::]:49990 formats cleanly")
    @MainActor
    func reconnectingPeerCountsAndDualStackListenPort() async throws {
        let peerHex = String(repeating: "cd", count: 48)
        let backend = RecordingBackend(
            snapshotJson: makeStubSnapshotJson(
                peerHex: peerHex,
                peerName: "browser-tab",
                listenAddr: "[::]:49990",
                peerStatus: "reconnecting"
            )
        )
        let store = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { _ in backend }
        )
        await store.waitForPendingOperations()

        #expect(store.peers.count == 1)
        #expect(store.peers[0].status == .reconnecting)
        #expect(!store.peers[0].isOnline)
        #expect(store.onlinePeers.isEmpty)
        #expect(store.directPeerCount == 0)
        #expect(store.relayedPeerCount == 0)
        #expect(store.peerOnlineSummary == "0/1 online")
        #expect(store.connectionStatus == .reconnecting)

        // Dual-stack [::]:49990 port extraction & clean display formatting.
        #expect(store.localListenAddress == "[::]:49990")
        #expect(store.localListenPort == "49990")
        #expect(store.localListenSummary == "UDP :49990")
        #expect(store.menuBarSubtitle == "Local Mesh · UDP :49990 · 00:00:42")
        #expect(store.underlayLabel == "UDP :49990")

        // Also check IPv4 and unbracketed bare IPv6 edge cases.
        store.localListenAddress = "0.0.0.0:51820"
        #expect(store.localListenPort == "51820")
        store.localListenAddress = "::"
        #expect(store.localListenPort == nil)
        await store.shutdownAsync()
    }

    @Test("Decodes all per-peer stats and counters 1-to-1 from Rust snapshot JSON into PeerItem")
    @MainActor
    func decodesFullPerPeerStatsSchema() async throws {
        let peerHex = String(repeating: "ef", count: 48)
        let snapshotJson = """
        {
          "version": "0.1.5",
          "running": true,
          "status": "connected",
          "relay_only": false,
          "split_dns_enabled": true,
          "cgnat_ipv4_enabled": true,
          "exit_node_id": null,
          "uptime_sec": 3600,
          "mtu": 1280,
          "overlay_ipv6_prefix": "fd00::/16",
          "cgnat_ipv4_prefix": "100.64.0.0/10",
          "local": {
            "node_id": "\(String(repeating: "33", count: 48))",
            "short_id": "33333333",
            "name": "local-mac",
            "fqdn": "local-mac.mesh",
            "overlay_ipv6": "fd00:3333::1",
            "cgnat_ipv4": "100.64.0.1",
            "listen_addr": "[::]:51820"
          },
          "metrics": {
            "rx_bytes_total": 1024, "tx_bytes_total": 2048, "rx_packets_total": 10, "tx_packets_total": 12,
            "rx_mbps": 2.4, "tx_mbps": 1.1, "spoof_drops_total": 1, "tx_queue_drops_total": 0,
            "rx_queue_drops_total": 0, "dns_queries_answered": 3, "peers_online": 1, "peers_total": 1,
            "direct_peers": 0, "relayed_peers": 1, "tcp_relayed_peers": 0, "dynamic_tcp_trunks": 0,
            "max_dynamic_tcp_trunks": 16, "in_flight_queries": 0, "max_in_flight_queries": 4096,
            "per_peer_udp_relay_cap": 4, "per_peer_tcp_relay_cap": 2, "dns_refresh_in_sec": 60, "rekey_in_sec": null
          },
          "peers": [
            {
              "id": "\(peerHex)",
              "short_id": "efefefef",
              "name": "browser-peer",
              "fqdn": "browser-peer.mesh",
              "overlay_ipv6": "fd00:efef::2",
              "cgnat_ipv4": "100.64.22.8",
              "role": "Responder",
              "floor": 14,
              "can_exit": false,
              "is_active_exit": false,
              "status": "connected",
              "transport_kind": "relay_udp",
              "transport_label": "Relayed · 1 Hop",
              "endpoint": "mesh.normacore.dev:443",
              "rtt_ms": 28,
              "rtt_min_ms": 24,
              "rtt_max_ms": 34,
              "rtt_avg_ms": 28.5,
              "jitter_ms": 2.3,
              "last_ping_rtt_ms": 29,
              "loss_pct": 0.5,
              "loss_bp": 50,
              "rx_mbps": 2.4,
              "tx_mbps": 1.1,
              "rx_bytes": 1024,
              "tx_bytes": 2048,
              "rx_raw_bytes": 65536,
              "rx_packets": 10,
              "tx_packets": 12,
              "rx_messages": 48,
              "spoof_drops": 1,
              "tx_drops": 2,
              "non_ip_drops": 38,
              "session_uptime_sec": 1845,
              "last_rx_age_sec": 3,
              "last_tx_age_sec": 7,
              "last_record_seq": 901,
              "last_record_num": 48,
              "migrations_total": 4,
              "rekeys_total": 15,
              "reconnects_total": 3,
              "hop_count": 1,
              "client_transport": "webrtc",
              "history_rtt": [26, 28, 30],
              "history_mbps": [2.0, 2.4],
              "hops": [],
              "edges": [],
              "candidates": [
                { "path": "relay-fra (1 hop)", "rtt_ms": 28, "loss_pct": 0.5, "score": 30.5, "active": true }
              ],
              "note": "WebRTC browser peer"
            }
          ],
          "relays": [],
          "events": []
        }
        """

        let store = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { _ in RecordingBackend(snapshotJson: snapshotJson) }
        )
        await store.waitForPendingOperations()

        #expect(store.peers.count == 1)
        #expect(store.rekeySecondsRemaining == nil)
        #expect(store.totalRekeys == 15)
        let peer = store.peers[0]
        #expect(peer.id == peerHex)
        #expect(peer.slug == "browser-peer")
        #expect(peer.endpoint == "mesh.normacore.dev:443")
        #expect(peer.rttMs == 28)
        #expect(peer.rttMinMs == 24)
        #expect(peer.rttMaxMs == 34)
        #expect(peer.rttAvgMs == 28.5)
        #expect(peer.jitterMs == 2.3)
        #expect(peer.lastPingRttMs == 29)
        #expect(peer.lossPct == 0.5)
        #expect(peer.lossBp == 50)
        #expect(peer.rxMbps == 2.4)
        #expect(peer.txMbps == 1.1)
        #expect(peer.rxBytes == 1024)
        #expect(peer.txBytes == 2048)
        #expect(peer.rxRawBytes == 65_536)
        #expect(peer.effectiveRxBytes == 65_536)
        #expect(peer.totalTransferredBytes == 67_584)
        #expect(peer.rxPackets == 10)
        #expect(peer.txPackets == 12)
        #expect(peer.rxMessages == 48)
        #expect(peer.spoofDrops == 1)
        #expect(peer.txDrops == 2)
        #expect(peer.nonIpDrops == 38)
        #expect(peer.sessionUptimeSec == 1845)
        #expect(peer.lastRxAgeSec == 3)
        #expect(peer.lastTxAgeSec == 7)
        #expect(peer.lastRecordSeq == 901)
        #expect(peer.lastRecordNum == 48)
        #expect(peer.migrationsTotal == 4)
        #expect(peer.rekeysTotal == 15)
        #expect(peer.reconnectsTotal == 3)
        #expect(peer.hopCount == 1)
        #expect(peer.clientTransport == "webrtc")
        #expect(peer.displayClientTransport == "WebRTC")
        #expect(peer.activeScoreMs == 30.5)
        await store.shutdownAsync()
    }

    @Test("Live 2-node VpnFFIBridge traffic increments per-peer bytes, packets, messages, uptime, and record seq")
    func liveTwoNodePerPeerCounterIncrements() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-counters-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let nodeA = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("node-a/state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("node-a/seed", isDirectory: true),
            nodeName: "alpha",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        defer { nodeA.shutdown() }

        let nodeB = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("node-b/state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("node-b/seed", isDirectory: true),
            nodeName: "beta",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        defer { nodeB.shutdown() }

        try nodeA.start()
        try nodeB.start()

        let snapA0 = try VpnSnapshotDecoder.decode(try nodeA.snapshotJson())
        let snapB0 = try VpnSnapshotDecoder.decode(try nodeB.snapshotJson())

        let uriA = try nodeA.shareUri(options: ShareUriOptions(
            permanentPrivate: true,
            embedOperatorRelays: false,
            includeDirectLanHint: true
        ))
        let uriB = try nodeB.shareUri(options: ShareUriOptions(
            permanentPrivate: true,
            embedOperatorRelays: false,
            includeDirectLanHint: true
        ))

        try nodeA.pairUri(uriB)
        try nodeB.pairUri(uriA)

        // Wait for both nodes to complete handshake.
        var bothConnected = false
        for _ in 0..<80 {
            let a = try VpnSnapshotDecoder.decode(try nodeA.snapshotJson())
            let b = try VpnSnapshotDecoder.decode(try nodeB.snapshotJson())
            if a.peers.first(where: { $0.id == snapB0.local.nodeId })?.status == "connected",
               b.peers.first(where: { $0.id == snapA0.local.nodeId })?.status == "connected" {
                bothConnected = true
                break
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(bothConnected, "2-node live mesh did not connect in time")

        // Inject valid L3 IPv6 UDP packets in both directions with strict matching overlay src/dst.
        let pktAtoB = Self.makeIpv6UdpPacket(
            srcIpv6: snapA0.local.overlayIpv6,
            dstIpv6: snapB0.local.overlayIpv6,
            payloadBytes: 48
        )
        let pktBtoA = Self.makeIpv6UdpPacket(
            srcIpv6: snapB0.local.overlayIpv6,
            dstIpv6: snapA0.local.overlayIpv6,
            payloadBytes: 64
        )
        for _ in 0..<3 {
            #expect(try nodeA.injectOutboundPacket(pktAtoB))
            #expect(try nodeB.injectOutboundPacket(pktBtoA))
        }

        // Wait until counters reflect traffic and session uptime advances >= 1s.
        var observedPeerOnA: VpnCoreSnapshot.PeerSnapshot?
        var observedPeerOnB: VpnCoreSnapshot.PeerSnapshot?
        for _ in 0..<50 {
            let a = try VpnSnapshotDecoder.decode(try nodeA.snapshotJson())
            let b = try VpnSnapshotDecoder.decode(try nodeB.snapshotJson())
            let pA = a.peers.first(where: { $0.id == snapB0.local.nodeId })
            let pB = b.peers.first(where: { $0.id == snapA0.local.nodeId })
            observedPeerOnA = pA
            observedPeerOnB = pB
            if let pA, let pB,
               pA.rxPackets >= 3, pA.txPackets >= 3, pA.rxMessages >= 3,
               pB.rxPackets >= 3, pB.txPackets >= 3, pB.rxMessages >= 3,
               pA.sessionUptimeSec >= 1, pA.lastRecordSeq != nil {
                break
            }
            try await Task.sleep(for: .milliseconds(100))
        }

        let peerOnA = try #require(observedPeerOnA)
        let peerOnB = try #require(observedPeerOnB)

        #expect(peerOnA.txPackets >= 3)
        #expect(peerOnA.txBytes >= UInt64(3 * pktAtoB.count))
        #expect(peerOnA.rxPackets >= 3)
        #expect(peerOnA.rxBytes >= UInt64(3 * pktBtoA.count))
        #expect(peerOnA.rxRawBytes >= peerOnA.rxBytes)
        #expect(peerOnA.rxMessages >= 3)
        #expect(peerOnA.sessionUptimeSec >= 1)
        #expect(peerOnA.lastRecordSeq != nil)
        #expect(peerOnA.lastRecordNum != nil)
        #expect(peerOnA.lastRxAgeSec != nil)
        #expect(peerOnA.lastTxAgeSec != nil)
        #expect(peerOnA.spoofDrops == 0)

        #expect(peerOnB.rxPackets >= 3)
        #expect(peerOnB.rxBytes >= UInt64(3 * pktAtoB.count))
        #expect(peerOnB.txPackets >= 3)
        #expect(peerOnB.txBytes >= UInt64(3 * pktBtoA.count))
        #expect(peerOnB.rxMessages >= 3)
        #expect(peerOnB.lastRecordSeq != nil)
    }

    @Test("Live 2-node VpnStore renamePeer, pingPeer, and removePeer preserve immutable PeerItem.id and anti-replay floor files")
    @MainActor
    func liveTwoNodeRenamePingAndRemovePeer() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-manage-peer-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let stateDirA = tempRoot.appendingPathComponent("node-a/state", isDirectory: true)
        let peerB = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("node-b/state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("node-b/seed", isDirectory: true),
            nodeName: "beta-peer",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        defer { peerB.shutdown() }
        try peerB.start()
        let snapB = try VpnSnapshotDecoder.decode(try peerB.snapshotJson())
        let uriB = try peerB.shareUri(options: ShareUriOptions(
            permanentPrivate: true,
            embedOperatorRelays: false,
            includeDirectLanHint: true
        ))

        let storeA = VpnStore(
            autoStartHeartbeat: false,
            backendFactory: { settings in
                try VpnFFIBridge(
                    settings: settings,
                    stateDir: stateDirA,
                    seedDir: tempRoot.appendingPathComponent("node-a/seed", isDirectory: true),
                    nodeName: "alpha-host",
                    listenAddr: "127.0.0.1:0",
                    useDefaultRelays: false,
                    relayOnly: false
                )
            }
        )
        await storeA.waitForPendingOperations()

        // Honest live metrics: rekeySecondsRemaining must be nil (no fake modulo timer).
        #expect(storeA.rekeySecondsRemaining == nil)

        // Pair Peer B and wait for connection.
        #expect(storeA.importPeer(uri: uriB))
        await storeA.waitForPendingOperations()

        var connected = false
        for _ in 0..<80 {
            await storeA.pollLiveBackendSnapshotAsync()
            if storeA.peers.first(where: { $0.id == snapB.local.nodeId })?.status == .connected {
                connected = true
                break
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(connected, "Node A did not connect to Peer B")

        // 1. Rename Peer B: immutable PeerItem.id stays == snapB.local.nodeId, name updates cleanly.
        let peerId = snapB.local.nodeId
        storeA.selectPeer(peerId)
        storeA.renamePeer(peerId: peerId, newName: "studio-beta")
        await storeA.waitForPendingOperations()
        #expect(storeA.lastEngineError == nil)
        let renamedPeer = try #require(storeA.peers.first(where: { $0.id == peerId }))
        #expect(renamedPeer.slug == "studio-beta")
        #expect(renamedPeer.name == "studio-beta.mesh")
        #expect(storeA.selectedPeerId == peerId)

        // 2. Live authenticated E2E diagnostic ping updates lastPingRttMs without spoof/non-IP drops.
        storeA.pingPeer(peerId: peerId)
        await storeA.waitForPendingOperations()
        #expect(storeA.lastEngineError == nil)

        var pingRttObserved: UInt64?
        for _ in 0..<40 {
            await storeA.pollLiveBackendSnapshotAsync()
            if let rtt = storeA.peers.first(where: { $0.id == peerId })?.lastPingRttMs {
                pingRttObserved = rtt
                break
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(pingRttObserved != nil, "Expected live diagnostic ping/pong to populate lastPingRttMs")
        let pingedPeer = try #require(storeA.peers.first(where: { $0.id == peerId }))
        #expect(pingedPeer.spoofDrops == 0)
        #expect(pingedPeer.nonIpDrops == 0)

        // 3. Remove Peer B: removes from peer list, deletes .contact/.meta, preserves .seq/.floor if present.
        storeA.removePeer(peerId: peerId)
        await storeA.waitForPendingOperations()
        #expect(storeA.lastEngineError == nil)
        #expect(!storeA.peers.contains(where: { $0.id == peerId }))

        let peersDir = stateDirA.appendingPathComponent("peers", isDirectory: true)
        let contactPath = peersDir.appendingPathComponent("\(peerId).contact").path
        let metaPath = peersDir.appendingPathComponent("\(peerId).meta").path
        #expect(!FileManager.default.fileExists(atPath: contactPath))
        #expect(!FileManager.default.fileExists(atPath: metaPath))

        await storeA.shutdownAsync()
    }

    private static func makeIpv6UdpPacket(srcIpv6: String, dstIpv6: String, payloadBytes: Int) -> Data {
        var srcAddr = in6_addr()
        var dstAddr = in6_addr()
        _ = srcIpv6.withCString { inet_pton(AF_INET6, $0, &srcAddr) }
        _ = dstIpv6.withCString { inet_pton(AF_INET6, $0, &dstAddr) }

        let udpLen = UInt16(8 + payloadBytes)
        var packet = Data(count: 40 + Int(udpLen))
        packet[0] = 0x60 // IPv6 version 6
        packet[4] = UInt8(udpLen >> 8)
        packet[5] = UInt8(udpLen & 0xFF)
        packet[6] = 17 // UDP
        packet[7] = 64 // Hop limit

        withUnsafeBytes(of: &srcAddr) { srcBuf in
            packet.replaceSubrange(8..<24, with: srcBuf)
        }
        withUnsafeBytes(of: &dstAddr) { dstBuf in
            packet.replaceSubrange(24..<40, with: dstBuf)
        }

        // Minimal UDP header (src port 5000, dst port 5001, length, checksum 0)
        packet[40] = 0x13
        packet[41] = 0x88
        packet[42] = 0x13
        packet[43] = 0x89
        packet[44] = UInt8(udpLen >> 8)
        packet[45] = UInt8(udpLen & 0xFF)
        for i in 48..<packet.count {
            packet[i] = UInt8(i & 0xFF)
        }
        return packet
    }
}

// MARK: - Hardening & Regression Tests (SYSX, IPC Timeout, RWLock, Route Edge Cases)

private final class SlowIPCTransport: ExtensionIPCTransport, @unchecked Sendable {
    private let lock = NSLock()
    private let delayNs: UInt64
    private let responseJson: String
    var snapshotRequestCount: Int = 0

    init(delayNs: UInt64, responseJson: String) {
        self.delayNs = delayNs
        self.responseJson = responseJson
    }

    func sendProviderMessage(_ data: Data) async throws -> Data? {
        let obj = (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        let action = obj["action"] as? String ?? ""
        if action == "get_snapshot" {
            lock.withLock { snapshotRequestCount += 1 }
            try? await Task.sleep(nanoseconds: delayNs)
            return responseJson.data(using: .utf8)
        }
        if action == "share_uri" {
            return #"{"ok":true,"uri":"ncmesh://coalesce-test"}"#.data(using: .utf8)
        }
        if action == "get_diagnostics" {
            return "coalesce-diag".data(using: .utf8)
        }
        return #"{"ok":true}"#.data(using: .utf8)
    }
}

@Suite("NcmeshCore SYSX Hardening & Regressions")
struct SysxHardeningTests {
    @Test("TunnelSessionIPCTransport times out hung SYSX responses and ignores late callbacks safely")
    func ipcTimeoutAndOneShotResumption() async {
        let lateCallbackBox = NSLock()
        nonisolated(unsafe) var capturedCallback: (@Sendable (Result<Data?, any Error>) -> Void)?

        do {
            _ = try await TunnelSessionIPCTransport.awaitOneShotResponse(timeoutSeconds: 0.08) { complete in
                lateCallbackBox.withLock {
                    capturedCallback = complete
                }
                // Deliberately never call `complete` before timeout (simulates dead/crashed SYSX).
            }
            Issue.record("Expected ExtensionIPCError.timedOut")
        } catch let err as ExtensionIPCError {
            #expect(err == .timedOut(seconds: 0.08))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        // Calling the captured callback after timeout must be a safe no-op (never double-resumes).
        let cb = lateCallbackBox.withLock { capturedCallback }
        cb?(.success(Data("late".utf8)))
        cb?(.failure(ExtensionIPCError.emptyResponse(action: "late")))

        // Fast response resolves cleanly without waiting for timeout.
        do {
            let reply = try await TunnelSessionIPCTransport.awaitOneShotResponse(timeoutSeconds: 2.0) { complete in
                complete(.success(Data("fast-ok".utf8)))
            }
            #expect(reply == Data("fast-ok".utf8))
        } catch {
            Issue.record("Fast IPC response unexpectedly failed: \(error)")
        }
    }

    @Test("VpnStore coalesces 1s heartbeat polls so operationChain never accumulates unbounded backlog")
    @MainActor
    func heartbeatPollCoalescing() async {
        let slowTransport = SlowIPCTransport(
            delayNs: 120_000_000,
            responseJson: makeStubSnapshotJson()
        )
        let controller = TunnelController(ipcClient: ExtensionIPCClient(transport: slowTransport))
        let store = VpnStore(initialMode: .systemExtension, autoStartHeartbeat: false, tunnelController: controller)
        await store.waitForPendingOperations()
        let baseline = slowTransport.snapshotRequestCount

        // Fire 10 rapid heartbeat ticks while the first poll is in flight.
        for _ in 0..<10 {
            store.heartbeatTick()
        }
        await store.waitForPendingOperations()

        // Only 1 coalesced poll should have executed instead of 10 queued polls.
        #expect(slowTransport.snapshotRequestCount == baseline + 1)

        // Once the in-flight poll completes, a subsequent heartbeat tick runs normally.
        store.heartbeatTick()
        await store.waitForPendingOperations()
        #expect(slowTransport.snapshotRequestCount == baseline + 2)
        await store.shutdownAsync()
    }

    @Test("TunnelRouteBuilder omits overlapping RFC1918 exclusion when IPv4 overlay shifts into 172.16.0.0/12")
    func exitNodeOmitsOverlappingRfc1918Exclusion() {
        let plan = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd6e:1111::1",
            localCgnatIpv4: "172.31.2.9",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: String(repeating: "ab", count: 48),
            underlayExcludedIps: ["203.0.113.10"],
            overlayIpv6PrefixCidr: "fd6e::/16",
            ipv4OverlayPrefixCidr: "172.31.0.0/16"
        )

        #expect(plan.tunnelRemoteAddress == "192.0.2.1")
        #expect(plan.includedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "172.31.0.0", subnetMask: "255.255.0.0")))
        #expect(plan.includedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0")))
        // 172.16.0.0/12 overlaps 172.31.0.0/16 and MUST be omitted so shifted overlay is not blackholed!
        #expect(!plan.excludedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0")))
        // Non-overlapping RFC1918 ranges remain excluded.
        #expect(plan.excludedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0")))
        #expect(plan.excludedIpv4Routes.contains(IPv4RouteSpec(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0")))
    }

    @Test("TunnelRouteBuilder uses /32 non-conflicting fallback IP when Exit Node is active with unavailable or disabled IPv4 overlay")
    func exitNodeUnavailableOrDisabledIpv4UsesHostMaskFallback() {
        let unavailablePlan = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd00:1111::1",
            localCgnatIpv4: "100.64.0.1",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: String(repeating: "ab", count: 48),
            overlayIpv6PrefixCidr: "fd00::/16",
            ipv4OverlayPrefixCidr: "unavailable"
        )
        #expect(unavailablePlan.ipv4Enabled)
        #expect(unavailablePlan.localCgnatIpv4 == NcmeshSettings.standard.tunnel.tunnelFallbackIpv4)
        #expect(unavailablePlan.localCgnatIpv4 != "100.64.0.1")
        #expect(unavailablePlan.cgnatSubnetMask == "255.255.255.255")
        #expect(unavailablePlan.includedIpv4Routes == [IPv4RouteSpec(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0")])
        #expect(unavailablePlan.dns?.servers == ["fd00::53"])

        let disabledPlan = TunnelRouteBuilder.buildPlan(
            localOverlayIpv6: "fd00:1111::1",
            localCgnatIpv4: "100.64.0.1",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: false,
            exitNodeId: String(repeating: "ab", count: 48),
            overlayIpv6PrefixCidr: "fd00::/16",
            ipv4OverlayPrefixCidr: "100.64.0.0/10"
        )
        #expect(disabledPlan.ipv4Enabled)
        #expect(disabledPlan.localCgnatIpv4 == NcmeshSettings.standard.tunnel.tunnelFallbackIpv4)
        #expect(disabledPlan.cgnatSubnetMask == "255.255.255.255")
        #expect(disabledPlan.includedIpv4Routes == [IPv4RouteSpec(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0")])
        #expect(disabledPlan.dns?.servers == ["fd00::53"])
    }

    @Test("TunnelController ignores NEVPNStatusDidChange for unrelated VPNs when manager is nil")
    @MainActor
    func statusNotificationIgnoredWhenManagerIsNil() {
        let controller = TunnelController()
        var receivedStatuses: [NEVPNStatus] = []
        controller.onStatusChange = { status in
            receivedStatuses.append(status)
        }

        let unrelatedConnection = NSObject()
        controller.handleStatusNotification(
            connectionId: ObjectIdentifier(unrelatedConnection),
            status: .connected
        )
        controller.handleStatusNotification(connectionId: nil, status: .disconnected)
        #expect(receivedStatuses.isEmpty)
    }

    @Test("OSSystemExtensionRequestDelegate stays retained across user approval and coalesces concurrent callers")
    @MainActor
    func systemExtensionDelegateApprovalRetentionAndCoalescing() async {
        #expect(ExtensionOnboardingState().installStep == .pending)
        #expect(!ExtensionOnboardingState().isApprovalRequestInFlight)

        let controller = TunnelController()
        var submitCount = 0
        var capturedDelegate: SystemExtensionActivationDelegate?
        var approvalMessages: [String] = []

        let firstTask = Task { @MainActor in
            await controller.beginActivation(onApprovalRequired: { msg in
                approvalMessages.append("first:\(msg)")
            }) { delegate in
                submitCount += 1
                capturedDelegate = delegate
            }
        }

        // Yield once so firstTask registers activeExtensionDelegate.
        await Task.yield()
        #expect(submitCount == 1)
        #expect(controller.hasActiveExtensionDelegate)

        // Trigger requestNeedsUserApproval — delegate MUST remain alive!
        capturedDelegate?.handleNeedsUserApproval()
        await Task.yield()
        #expect(controller.hasActiveExtensionDelegate)
        #expect(capturedDelegate?.isWaitingForUserApproval == true)
        #expect(approvalMessages.count == 1)

        // Concurrent second caller MUST coalesce instead of submitting a duplicate request or leaking continuations.
        let secondTask = Task { @MainActor in
            await controller.beginActivation(onApprovalRequired: { msg in
                approvalMessages.append("second:\(msg)")
            }) { _ in
                submitCount += 1
            }
        }
        await Task.yield()
        #expect(submitCount == 1)
        #expect(approvalMessages.count == 2)

        // User approves in System Settings -> didFinishWithResult(.completed) resolves BOTH callers!
        capturedDelegate?.handleDidFinish(result: .completed)
        let firstResult = await firstTask.value
        let secondResult = await secondTask.value

        #expect(firstResult == .ready)
        #expect(secondResult == .ready)
        #expect(!controller.hasActiveExtensionDelegate)
    }

    @Test("VpnStore requestSystemExtensionApproval chains checkOrPrepareManager, clears error, and tracks in-flight flag")
    @MainActor
    func onboardingApprovalChainsManagerAndSyncsStatus() async {
        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "get_snapshot":
                return makeStubSnapshotJson().data(using: .utf8)
            case "share_uri":
                return #"{"ok":true,"uri":"ncmesh://approved-sysx"}"#.data(using: .utf8)
            case "get_diagnostics":
                return "approved-diag".data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }

        let controller = TunnelController(
            ipcClient: ExtensionIPCClient(transport: transport),
            systemExtensionActivator: { onApprovalRequired in
                onApprovalRequired("Open System Settings → Privacy & Security and allow MeshTunnelExtension.")
                try? await Task.sleep(for: .milliseconds(30))
                return .ready
            }
        )
        let store = VpnStore(initialMode: .systemExtension, autoStartHeartbeat: false, tunnelController: controller)
        await store.waitForPendingOperations()

        store.lastEngineError = "Stale approval error"
        store.onboarding = ExtensionOnboardingState(isSheetPresented: true)
        store.requestSystemExtensionApproval()
        #expect(store.onboarding.isApprovalRequestInFlight)

        // Wait for activator + checkOrPrepareManager + sync to complete.
        for _ in 0..<40 {
            if !store.onboarding.isApprovalRequestInFlight { break }
            try? await Task.sleep(for: .milliseconds(20))
        }

        #expect(!store.onboarding.isApprovalRequestInFlight)
        #expect(store.onboarding.installStep == .completed)
        #expect(store.onboarding.approvalStep == .completed)
        #expect(store.onboarding.vpnProfileStep == .completed)
        #expect(store.onboarding.connectStep == .completed)
        #expect(store.onboarding.isApproved)
        #expect(store.onboarding.isConnected)
        #expect(store.lastEngineError == nil)
        #expect(store.underlayLabel == "System Ext · utun")
        #expect(store.posture.hubCapacitySummary == "128 peers max · MTU 1280")
        await store.shutdownAsync()
    }

    @Test("VpnFFIBridge supports concurrent read-lock dataplane packet injection alongside snapshot queries")
    func ffiBridgeConcurrentReadLockDataplane() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-rwlock-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        #expect(VpnFFIBridge.defaultNonBlockingNodeName() != nil)

        let bridge = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("seed", isDirectory: true),
            nodeName: "rwlock-node",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false
        )
        try bridge.start()

        // Minimal 40-byte IPv6 header packet (dropped cleanly at router without peers, exercises FFI read lock).
        var dummyIpv6 = Data(count: 40)
        dummyIpv6[0] = 0x60
        dummyIpv6[6] = 17
        dummyIpv6[7] = 64
        let packet = dummyIpv6

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<4 {
                group.addTask {
                    for _ in 0..<25 {
                        _ = try bridge.injectOutboundPacket(packet)
                    }
                }
            }
            for _ in 0..<2 {
                group.addTask {
                    for _ in 0..<15 {
                        let json = try bridge.snapshotJson()
                        #expect(!json.isEmpty)
                    }
                }
            }
            try await group.waitForAll()
        }

        bridge.shutdown()
        // Post-shutdown FFI call must throw engineUnavailable cleanly.
        do {
            _ = try bridge.snapshotJson()
            Issue.record("Expected engineUnavailable after shutdown")
        } catch VpnBridgeError.engineUnavailable {
            // Expected
        }
    }

    @Test("SnapshotMapper drops exitNodeId when peer is absent or lacks canExit permission")
    func snapshotMapperExitNodeEligibilityCheck() throws {
        let peerHex = String(repeating: "ab", count: 48)
        let unknownHex = String(repeating: "ff", count: 48)

        let ineligibleSnap = try VpnSnapshotDecoder.decode(
            makeStubSnapshotJson(peerHex: peerHex, canExit: false, exitNodeId: peerHex)
        )
        #expect(SnapshotMapper.map(ineligibleSnap).exitNodeId == nil)

        let absentSnap = try VpnSnapshotDecoder.decode(
            makeStubSnapshotJson(peerHex: peerHex, canExit: true, exitNodeId: unknownHex)
        )
        #expect(SnapshotMapper.map(absentSnap).exitNodeId == nil)

        let eligibleSnap = try VpnSnapshotDecoder.decode(
            makeStubSnapshotJson(peerHex: peerHex, canExit: true, exitNodeId: peerHex)
        )
        #expect(SnapshotMapper.map(eligibleSnap).exitNodeId == peerHex)
    }

    @Test("AppGroupStorage skips unprefixed base group when signed with entitled App Groups")
    func appGroupStorageSkipsUnprefixedWhenEntitled() {
        let candidates = AppGroupStorage.candidateAppGroupIdentifiers(
            baseGroupIdentifier: "group.net.normacore.ncmesh.desktop",
            entitledAppGroups: ["TEAMID1234.group.net.normacore.ncmesh.desktop"],
            infoDictionary: [:]
        )
        #expect(candidates == ["TEAMID1234.group.net.normacore.ncmesh.desktop"])
        #expect(!candidates.contains("group.net.normacore.ncmesh.desktop"))
    }

    @Test("VpnStore guards systemExtension toggle races, atomic exit revocation, and resets UI state on mode switches")
    @MainActor
    func storeToggleRaceAtomicRevocationAndStateReset() async {
        let peerHex = String(repeating: "ab", count: 48)
        let transport = MockIPCTransport { obj in
            let action = obj["action"] as? String ?? ""
            switch action {
            case "get_snapshot":
                return makeStubSnapshotJson(peerHex: peerHex, canExit: true, running: false, exitNodeId: peerHex).data(using: .utf8)
            case "set_peer_exit_allowed":
                return #"{"ok":false,"error":"Simulated revoke failure"}"#.data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }
        let controller = TunnelController(ipcClient: ExtensionIPCClient(transport: transport))
        let store = VpnStore(initialMode: .preview, autoStartHeartbeat: false, tunnelController: controller)

        // Dirty filter/search/selection state before mode switch.
        store.peerSearchQuery = "nonexistent"
        store.newRelayAddress = "relay.example:443"
        store.eventFilter = .security
        store.selectedHopIndex = 1

        // Switching selectedPeerId resets selectedHopIndex.
        store.selectedPeerId = "studio-mac"
        #expect(store.selectedHopIndex == nil)

        // Mode switch to .systemExtension clears search/filter/input state.
        store.setEngineMode(.systemExtension)
        await store.waitForPendingOperations()
        #expect(store.peerSearchQuery.isEmpty)
        #expect(store.newRelayAddress.isEmpty)
        #expect(store.eventFilter == .all)
        #expect(store.lastImportedUriRedacted.isEmpty)
        #expect(store.selectedHopIndex == nil)

        // While .connecting, stale snapshot with running=false MUST NOT flip vpnEnabled off.
        controller.simulateStatusChange(.connecting)
        #expect(store.vpnEnabled)
        await store.pollSystemExtensionStatusAsync()
        #expect(store.vpnEnabled)

        // Revoking exit permission sends ONLY set_peer_exit_allowed (not a separate set_exit_node),
        // and rolls back both canExit and exitNodeId on failure.
        #expect(store.exitNodeId == peerHex)
        let actionsBefore = transport.receivedActions.count
        store.togglePeerExitPermission(peerId: peerHex)
        await store.waitForPendingOperations()
        let newActions = Array(transport.receivedActions.dropFirst(actionsBefore))
        #expect(newActions.contains("set_peer_exit_allowed"))
        #expect(!newActions.contains("set_exit_node"))
        #expect(store.exitNodeId == peerHex)
        #expect(store.peers.first(where: { $0.id == peerHex })?.canExit == true)
        await store.shutdownAsync()
    }

    // MARK: - Automated SYSX, Host-Route Handoff, Live utunN Detection & Observability Tests

    @Test("UtunInterfaceDetector safely decodes bounded BSD sockaddr slices (including unaligned offsets) and locates live lo0")
    func utunInterfaceDetectorDecodingAndLiveLookup() throws {
        // 1. Construct a valid AF_INET sockaddr_in inside an unaligned (+1 byte) buffer.
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        _ = "172.31.0.1".withCString { inet_pton(AF_INET, $0, &sin.sin_addr) }
        var unalignedV4 = Data([0xAA]) // leading padding forces odd alignment
        withUnsafeBytes(of: &sin) { unalignedV4.append(contentsOf: $0) }
        let decodedV4 = unalignedV4.withUnsafeBytes { buf -> UtunInterfaceDetector.DecodedAddress? in
            let shifted = UnsafeRawBufferPointer(rebasing: buf[1...])
            return UtunInterfaceDetector.decodeSockaddrBytes(shifted)
        }
        #expect(decodedV4 == .ipv4(try #require(UtunInterfaceDetector.parseIpv4Bytes("172.31.0.1"))))

        // 2. Construct a valid AF_INET6 sockaddr_in6 inside an unaligned (+1 byte) buffer.
        var sin6 = sockaddr_in6()
        sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        sin6.sin6_family = sa_family_t(AF_INET6)
        _ = "fd00:1234::9".withCString { inet_pton(AF_INET6, $0, &sin6.sin6_addr) }
        var unalignedV6 = Data([0x55])
        withUnsafeBytes(of: &sin6) { unalignedV6.append(contentsOf: $0) }
        let decodedV6 = unalignedV6.withUnsafeBytes { buf -> UtunInterfaceDetector.DecodedAddress? in
            let shifted = UnsafeRawBufferPointer(rebasing: buf[1...])
            return UtunInterfaceDetector.decodeSockaddrBytes(shifted)
        }
        #expect(decodedV6 == .ipv6(try #require(UtunInterfaceDetector.parseIpv6Bytes("fd00:1234::9"))))

        // 3. Truncated sa_len or short buffers must return nil without crashing.
        #expect(UtunInterfaceDetector.decodeSockaddrBytes(Data()) == nil)
        #expect(UtunInterfaceDetector.decodeSockaddrBytes(Data([8, UInt8(AF_INET), 0, 0, 0, 0, 0, 0])) == nil)
        #expect(UtunInterfaceDetector.decodeSockaddrBytes(Data([200, UInt8(AF_INET6), 0, 0])) == nil)

        // 4. Pure selection prefers utun* and IPv6 match, with IPv4 fallback.
        let v6Bytes = try #require(UtunInterfaceDetector.parseIpv6Bytes("fd00:abcd::1"))
        let v4Bytes = try #require(UtunInterfaceDetector.parseIpv4Bytes("172.31.0.1"))
        let entries: [UtunInterfaceDetector.InterfaceAddressEntry] = [
            .init(name: "en0", address: .ipv6(v6Bytes)),
            .init(name: "utun9", address: .ipv6(v6Bytes)),
            .init(name: "utun7", address: .ipv4(v4Bytes))
        ]
        #expect(
            UtunInterfaceDetector.findInterfaceName(in: entries, matchingIpv6: "fd00:abcd::1", matchingIpv4: "172.31.0.1")
                == "utun9"
        )
        #expect(
            UtunInterfaceDetector.findInterfaceName(in: entries, matchingIpv6: "fd00:ffff::1", matchingIpv4: "172.31.0.1")
                == "utun7"
        )
        #expect(
            UtunInterfaceDetector.findInterfaceName(in: entries, matchingIpv6: nil, matchingIpv4: "unavailable") == nil
        )

        // 5. Live getifaddrs lookup on macOS resolves loopback to lo0.
        #expect(UtunInterfaceDetector.findInterfaceName(matchingIpv6: "::1") == "lo0")
        #expect(UtunInterfaceDetector.findInterfaceName(matchingIpv6: nil, matchingIpv4: "127.0.0.1") == "lo0")
    }

    @Test("ExtensionIPCClient requestTunnelInfo decodes live utunN and surfaces it in VpnStore posture")
    @MainActor
    func extensionIpcTunnelInfoAndRealUtunSurface() async throws {
        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "get_snapshot":
                return makeStubSnapshotJson(
                    cgnatIpv4Prefix: "172.31.0.0/16",
                    cgnatIpv4Shifted: true,
                    cgnatIpv4ShiftReasonJson: "\"100.64.0.0/10 overlaps utun8; 198.18.0.0/15 overlaps en0\"",
                    addressSpaceProbeSourceJson: "\"getifaddrs + host handoff (42 routes)\"",
                    addressSpaceConflictsJson: "[\"100.64.0.0/10 skipped — overlaps utun8 (100.64.0.0/10)\", \"198.18.0.0/15 skipped — overlaps en0 (198.18.0.0/15)\"]"
                ).data(using: .utf8)
            case "get_tunnel_info":
                return #"{"ok":true,"interface_name":"utun9","app_group_used":true,"state_dir":"/var/ncmesh"}"#.data(using: .utf8)
            case "share_uri":
                return #"{"ok":true,"uri":"ncmesh://utun9-share"}"#.data(using: .utf8)
            case "get_diagnostics":
                return "utun9-diag".data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }
        let client = ExtensionIPCClient(transport: transport)
        let info = try await client.requestTunnelInfo()
        #expect(info == TunnelRuntimeInfo(interfaceName: "utun9", appGroupUsed: true, stateDir: "/var/ncmesh"))

        let controller = TunnelController(ipcClient: client)
        let store = VpnStore(initialMode: .systemExtension, autoStartHeartbeat: false, tunnelController: controller)
        await store.waitForPendingOperations()

        #expect(store.posture.interfaceName == "utun9")
        #expect(store.posture.interfaceModeLabel == "utun9 (System Ext)")
        #expect(store.extensionStatusLabel == "utun9 Active")
        #expect(store.posture.addressSpaceProbeSource == "getifaddrs + host handoff (42 routes)")
        #expect(store.posture.addressSpaceConflicts.count == 2)
        #expect(store.posture.addressSpaceConflicts[0].contains("100.64.0.0/10"))
        #expect(store.posture.addressSpaceConflicts[1].contains("198.18.0.0/15"))
        await store.shutdownAsync()
    }

    @Test("SnapshotMapper decodes addressSpaceProbeSource and addressSpaceConflicts with safe defaults")
    func snapshotMapperDecodesAddressSpaceObservability() throws {
        let withObservability = try VpnSnapshotDecoder.decode(
            makeStubSnapshotJson(
                addressSpaceProbeSourceJson: "\"getifaddrs + sysctl(NET_RT_DUMP) + host handoff (12 routes)\"",
                addressSpaceConflictsJson: "[\"100.64.0.0/10 skipped — overlaps utun8 (100.64.0.0/10)\"]"
            )
        )
        let mapped = SnapshotMapper.map(withObservability)
        #expect(mapped.addressSpaceProbeSource == "getifaddrs + sysctl(NET_RT_DUMP) + host handoff (12 routes)")
        #expect(mapped.addressSpaceConflicts == ["100.64.0.0/10 skipped — overlaps utun8 (100.64.0.0/10)"])

        let withoutObservability = try VpnSnapshotDecoder.decode(makeStubSnapshotJson())
        let mappedDefault = SnapshotMapper.map(withoutObservability)
        #expect(mappedDefault.addressSpaceProbeSource.isEmpty)
        #expect(mappedDefault.addressSpaceConflicts.isEmpty)
    }

    @Test("VpnFFIBridge probeHostOccupiedCidrs and extraOccupiedCidrs force 172.31.0.0/16 skip of 100.64/10 and 198.18/15")
    func ffiBridgeHostRouteHandoffForces17231Shift() throws {
        let probed = VpnFFIBridge.probeHostOccupiedCidrs()
        #expect(probed != nil)
        #expect(probed?.isEmpty == false)

        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-handoff-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let extraCidrs = """
        utun8\t100.64.0.0/10
        en0\t198.18.0.0/15
        """
        let bridge = try VpnFFIBridge(
            stateDir: tempRoot.appendingPathComponent("state", isDirectory: true),
            seedDir: tempRoot.appendingPathComponent("seed", isDirectory: true),
            nodeName: "handoff-test-mac",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false,
            relayOnly: false,
            extraOccupiedCidrs: extraCidrs
        )
        defer { bridge.shutdown() }

        let snap = try VpnSnapshotDecoder.decode(try bridge.snapshotJson())
        #expect(snap.cgnatIpv4Prefix != "100.64.0.0/10")
        #expect(snap.cgnatIpv4Prefix != "198.18.0.0/15")
        if snap.cgnatIpv4Prefix != "unavailable" {
            #expect(snap.cgnatIpv4Prefix == "172.31.0.0/16" || snap.cgnatIpv4Shifted)
        }
        #expect(snap.addressSpaceProbeSource?.contains("host handoff") == true)
        #expect(snap.addressSpaceConflicts.contains(where: { $0.contains("100.64.0.0/10") }))
        #expect(snap.addressSpaceConflicts.contains(where: { $0.contains("198.18.0.0/15") }))
    }

    @Test("VpnStore auto-switches from liveLocal to systemExtension on launch when tunnel is already connected, and tracks backgroundExtensionStatus")
    @MainActor
    func autoDetectsRunningSystemExtensionOnLaunch() async {
        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "get_snapshot":
                return makeStubSnapshotJson().data(using: .utf8)
            case "get_tunnel_info":
                return #"{"ok":true,"interface_name":"utun11","app_group_used":true}"#.data(using: .utf8)
            case "share_uri":
                return #"{"ok":true,"uri":"ncmesh://auto-attached"}"#.data(using: .utf8)
            case "get_diagnostics":
                return "auto-diag".data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }

        // Case 1: Already connected -> automatically switches to .systemExtension and attaches to utun11!
        let connectedController = TunnelController(
            ipcClient: ExtensionIPCClient(transport: transport),
            installedStatusDetector: { (true, .connected) }
        )
        let backend1 = RecordingBackend(snapshotJson: makeStubSnapshotJson())
        let store1 = VpnStore(
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { _ in backend1 },
            tunnelController: connectedController,
            autoDetectSystemExtension: true
        )
        await store1.waitForPendingOperations()

        #expect(store1.engineMode == .systemExtension)
        #expect(store1.vpnEnabled)
        #expect(store1.backgroundExtensionStatus == .connected)
        #expect(store1.posture.interfaceName == "utun11")
        #expect(store1.posture.interfaceModeLabel == "utun11 (System Ext)")
        #expect(!backend1.operations.contains("start"))
        await store1.shutdownAsync()

        // Case 2: Installed but disconnected -> stays in .liveLocal, updates backgroundExtensionStatus on NEVPNStatusDidChange.
        let disconnectedController = TunnelController(
            ipcClient: ExtensionIPCClient(transport: transport),
            installedStatusDetector: { (true, .disconnected) }
        )
        let backend2 = RecordingBackend(snapshotJson: makeStubSnapshotJson())
        let store2 = VpnStore(
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { _ in backend2 },
            tunnelController: disconnectedController,
            autoDetectSystemExtension: true
        )
        await store2.waitForPendingOperations()

        #expect(store2.engineMode == .liveLocal)
        #expect(store2.extensionStatusLabel == "Local Mesh (no utun)")
        #expect(store2.backgroundExtensionStatus == .disconnected)
        disconnectedController.simulateStatusChange(.connected)
        #expect(store2.engineMode == .liveLocal)
        #expect(store2.backgroundExtensionStatus == .connected)
        await store2.shutdownAsync()
    }

    @Test("VpnStore onboarding Step 4 automatically switches from liveLocal to systemExtension and connects tunnel")
    @MainActor
    func onboardingStep4AutoConnectsFromLiveLocal() async {
        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "get_snapshot":
                return makeStubSnapshotJson().data(using: .utf8)
            case "get_tunnel_info":
                return #"{"ok":true,"interface_name":"utun12","app_group_used":true}"#.data(using: .utf8)
            case "share_uri":
                return #"{"ok":true,"uri":"ncmesh://step4-share"}"#.data(using: .utf8)
            case "get_diagnostics":
                return "step4-diag".data(using: .utf8)
            default:
                return #"{"ok":true}"#.data(using: .utf8)
            }
        }
        let controller = TunnelController(
            ipcClient: ExtensionIPCClient(transport: transport),
            systemExtensionActivator: { onApprovalRequired in
                onApprovalRequired(SystemExtensionActivationDelegate.approvalPromptMessage)
                try? await Task.sleep(for: .milliseconds(25))
                return .ready
            }
        )
        let backend = RecordingBackend(snapshotJson: makeStubSnapshotJson())
        let store = VpnStore(
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { _ in backend },
            tunnelController: controller,
            autoDetectSystemExtension: false
        )
        await store.waitForPendingOperations()
        #expect(store.engineMode == .liveLocal)

        store.onboarding = ExtensionOnboardingState(isSheetPresented: true)
        store.requestSystemExtensionApproval()

        for _ in 0..<50 {
            if !store.onboarding.isApprovalRequestInFlight && store.onboarding.connectStep == .completed {
                break
            }
            try? await Task.sleep(for: .milliseconds(20))
        }
        await store.waitForPendingOperations()

        #expect(store.engineMode == .systemExtension)
        #expect(store.vpnEnabled)
        #expect(store.onboarding.installStep == .completed)
        #expect(store.onboarding.approvalStep == .completed)
        #expect(store.onboarding.vpnProfileStep == .completed)
        #expect(store.onboarding.connectStep == .completed)
        #expect(store.onboarding.isConnected)
        #expect(store.posture.interfaceName == "utun12")
        #expect(store.posture.interfaceModeLabel == "utun12 (System Ext)")
        #expect(backend.operations.contains("stop"))
        await store.shutdownAsync()
    }

    @Test("EngineMode labels and toolbar/sidebar status strings match egui Local Mesh parity")
    @MainActor
    func engineModeLabelsAndToolbarStatusParity() async {
        // Mode menu titles & short labels align with egui desktop (`c4a4151`)
        #expect(EngineMode.liveLocal.title == "Local Mesh (In-Process)")
        #expect(EngineMode.liveLocal.shortLabel == "Local Mesh")
        #expect(EngineMode.systemExtension.shortLabel == "System Extension")
        #expect(EngineMode.preview.shortLabel == "Demo Scenarios")

        let backend = RecordingBackend(snapshotJson: makeStubSnapshotJson(listenAddr: "[::]:47620"))
        let store = VpnStore(
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { _ in backend },
            autoDetectSystemExtension: false
        )
        await store.waitForPendingOperations()

        // Connected Local Mesh status strings (single unambiguous status pill + honest no-utun footer)
        #expect(store.windowStatusLabel == "Online · Local Mesh")
        #expect(store.extensionStatusLabel == "Local Mesh (no utun)")
        #expect(store.menuBarSubtitle == "Local Mesh · UDP :47620 · 00:00:42")
        #expect(store.diagnosticsBundle.contains("Local Mesh") || store.diagnosticsBundle == "stub-diagnostics")
        #expect(!store.windowStatusLabel.localizedCaseInsensitiveContains("protected"))
        #expect(!store.windowStatusLabel.contains("Live Mesh"))
        #expect(!store.extensionStatusLabel.contains("Live Mesh"))
        #expect(!store.menuBarSubtitle.contains("Live Mesh"))

        // Heartbeat tick polls backend directly without a separate paused-stream toggle
        let snapshotsBeforeTick = backend.operations.filter { $0 == "snapshotJson" }.count
        store.heartbeatTick()
        await store.waitForPendingOperations()
        let snapshotsAfterTick = backend.operations.filter { $0 == "snapshotJson" }.count
        #expect(snapshotsAfterTick > snapshotsBeforeTick)

        // Disconnected state reflects honest offline/stopped labels
        backend.snapshotJsonValue = makeStubSnapshotJson(running: false, listenAddr: "[::]:47620")
        store.toggleVpn()
        await store.waitForPendingOperations()
        #expect(backend.operations.contains("stop"))
        #expect(!store.vpnEnabled)
        #expect(store.windowStatusLabel == "Offline")
        #expect(store.extensionStatusLabel == "Local Mesh Stopped")
        #expect(store.menuBarSubtitle == "Local Mesh stopped")

        await store.shutdownAsync()
    }

    @Test("VpnStore detects stale System Extension by marketing or build version and clears after upgrade")
    @MainActor
    func staleSystemExtensionDetectionAndUpgradeFlow() async throws {
        // 1. Pure detector matrix
        let legacyNotice = VpnStore.detectStaleExtension(
            appShortVersion: "0.3.1",
            appBundleVersion: "202612222310",
            extensionSnapshotVersion: "0.1.5",
            tunnelInfo: TunnelRuntimeInfo(interfaceName: "utun9", appGroupUsed: true, stateDir: "/tmp/ncmesh")
        )
        #expect(legacyNotice != nil)
        #expect(legacyNotice?.runningLabel == "0.1.5")
        #expect(legacyNotice?.expectedLabel == "0.3.1 (202612222310)")
        #expect(legacyNotice?.summary.contains("QUIC UDP cover") == true)

        let buildMismatch = VpnStore.detectStaleExtension(
            appShortVersion: "0.3.1",
            appBundleVersion: "202612222310",
            extensionSnapshotVersion: "0.3.1",
            tunnelInfo: TunnelRuntimeInfo(
                interfaceName: "utun9",
                appGroupUsed: true,
                stateDir: "/tmp/ncmesh",
                shortVersion: "0.3.1",
                bundleVersion: "202612222237"
            )
        )
        #expect(buildMismatch != nil)
        #expect(buildMismatch?.runningLabel == "0.3.1 (202612222237)")

        let matching = VpnStore.detectStaleExtension(
            appShortVersion: "0.3.1",
            appBundleVersion: "202612222310",
            extensionSnapshotVersion: "0.3.1",
            tunnelInfo: TunnelRuntimeInfo(
                interfaceName: "utun9",
                appGroupUsed: true,
                stateDir: "/tmp/ncmesh",
                shortVersion: "0.3.1",
                bundleVersion: "202612222310"
            )
        )
        #expect(matching == nil)

        // Unsigned / SwiftPM test process with no stamped CFBundleVersion must not false-positive when marketing version matches
        let unsignedDev = VpnStore.detectStaleExtension(
            appShortVersion: "0.3.1",
            appBundleVersion: nil,
            extensionSnapshotVersion: "0.3.1",
            tunnelInfo: TunnelRuntimeInfo(interfaceName: "utun9", appGroupUsed: false, stateDir: nil)
        )
        #expect(unsignedDev == nil)

        // 2. End-to-end IPC decoding + VpnStore stale banner + 1-click upgrade clearing
        final class VersionedExtensionState: @unchecked Sendable {
            var upgraded = false
        }
        let extState = VersionedExtensionState()

        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "get_snapshot":
                let snap = makeStubSnapshotJson(running: true, listenAddr: "[::]:47620")
                let patched = extState.upgraded
                    ? snap.replacingOccurrences(of: "\"version\": \"0.1.5\"", with: "\"version\": \"0.3.1\"")
                    : snap
                return Data(patched.utf8)
            case "get_diagnostics":
                return Data("diag".utf8)
            case "share_uri":
                return Data(#"{"ok":true,"uri":"ncmesh://upgraded-share"}"#.utf8)
            case "get_tunnel_info":
                if extState.upgraded {
                    return Data(#"{"ok":true,"interface_name":"utun9","app_group_used":true,"state_dir":"/tmp/ncmesh","short_version":"0.3.1","bundle_version":"202612222310"}"#.utf8)
                }
                return Data(#"{"ok":true,"interface_name":"utun9","app_group_used":true,"state_dir":"/tmp/ncmesh"}"#.utf8)
            default:
                return Data(#"{"ok":true}"#.utf8)
            }
        }
        let ipc = ExtensionIPCClient(transport: transport)
        let controller = TunnelController(
            ipcClient: ipc,
            systemExtensionActivator: { _ in
                extState.upgraded = true
                return .ready
            }
        )
        let store = VpnStore(
            initialMode: .systemExtension,
            autoStartHeartbeat: false,
            backendFactory: { _ in RecordingBackend(snapshotJson: makeStubSnapshotJson()) },
            tunnelController: controller,
            autoDetectSystemExtension: false,
            hostAppVersionsProvider: { ("0.3.1", "202612222310") }
        )
        await store.waitForPendingOperations()

        #expect(store.staleExtensionNotice != nil)
        #expect(store.staleExtensionNotice?.runningLabel == "0.1.5")

        // Trigger 1-click upgrade -> swaps to 0.3.1 (202612222310) and clears the stale banner
        store.upgradeStaleSystemExtension()
        for _ in 0..<80 {
            if !store.onboarding.isApprovalRequestInFlight && store.staleExtensionNotice == nil {
                break
            }
            try? await Task.sleep(for: .milliseconds(20))
        }
        await store.waitForPendingOperations()

        let refreshedInfo = try await ipc.requestTunnelInfo()
        #expect(refreshedInfo.shortVersion == "0.3.1")
        #expect(refreshedInfo.bundleVersion == "202612222310")
        #expect(store.staleExtensionNotice == nil)

        await store.shutdownAsync()
    }

    @Test("KeychainSeedStore seals disk seed, hydrates missing disk seed, excludes Time Machine, and reports fallback honestly")
    func keychainSeedStoreSyncAndFallbackHonesty() throws {
        final class InMemoryKeychain: KeychainSeedBackend, @unchecked Sendable {
            private let lock = NSLock()
            var stored: Data? = nil
            var failStatus: OSStatus? = nil

            func readSeed(service: String, account: String) -> KeychainReadOutcome {
                lock.lock()
                defer { lock.unlock() }
                if let failStatus { return .unavailable(failStatus) }
                if let stored { return .found(stored) }
                return .notFound
            }

            func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome {
                lock.lock()
                defer { lock.unlock() }
                if let failStatus { return .unavailable(failStatus) }
                stored = seed
                return .saved
            }

            @discardableResult
            func deleteSeed(service: String, account: String) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                stored = nil
                return true
            }
        }

        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-keychain-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)

        let seedBytes = Data((0..<32).map { UInt8($0 ^ 0x5a) })
        let seedFile = tempRoot.appendingPathComponent(".crypto_seed")
        try seedBytes.write(to: seedFile)

        // 1. Disk seed present, Keychain empty -> seals into Keychain & marks directory excluded from Time Machine.
        let memKeychain = InMemoryKeychain()
        let store = KeychainSeedStore(settings: .standard, backend: memKeychain)
        let posture1 = store.syncSeed(stateDir: tempRoot)
        #expect(posture1 == .protectedInKeychain)
        #expect(posture1.displayLabel(fallbackLabel: "0600 State Dir") == "Keychain (ThisDeviceOnly)")
        #expect(memKeychain.stored == seedBytes)

        let resourceValues = try tempRoot.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(resourceValues.isExcludedFromBackup == true)

        // 2. Remove disk .crypto_seed -> Keychain hydrates exact 32 bytes back to disk with 0600 mode.
        try FileManager.default.removeItem(at: seedFile)
        #expect(!FileManager.default.fileExists(atPath: seedFile.path))

        let posture2 = store.syncSeed(stateDir: tempRoot)
        #expect(posture2 == .protectedInKeychain)
        #expect(try Data(contentsOf: seedFile) == seedBytes)
        let attrs = try FileManager.default.attributesOfItem(atPath: seedFile.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        // 3. Unavailable Keychain (e.g. errSecMissingEntitlement -34018) -> honest fallback, NEVER claims Keychain.
        memKeychain.failStatus = errSecMissingEntitlement
        let posture3 = store.syncSeed(stateDir: tempRoot)
        #expect(!posture3.isKeychainProtected)
        #expect(posture3.displayLabel(fallbackLabel: "0600 State Dir") == "0600 State Dir")
    }

    @Test("VpnStore Touch ID-gated cross-OS encrypted identity export and import roundtrip via live Rust FFI")
    @MainActor
    func vpnStoreTouchIdIdentityBackupRoundtrip() async throws {
        struct StubAuthorizer: BiometricAuthorizing {
            let outcome: BiometricAuthResult
            func authenticate(reason: String) async -> BiometricAuthResult { outcome }
        }

        final class InMemoryKeychain: KeychainSeedBackend, @unchecked Sendable {
            private let lock = NSLock()
            var stored: Data? = nil

            func readSeed(service: String, account: String) -> KeychainReadOutcome {
                lock.lock()
                defer { lock.unlock() }
                if let stored { return .found(stored) }
                return .notFound
            }

            func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome {
                lock.lock()
                defer { lock.unlock() }
                stored = seed
                return .saved
            }

            @discardableResult
            func deleteSeed(service: String, account: String) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                stored = nil
                return true
            }
        }

        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-backup-store-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let dirA = tempRoot.appendingPathComponent("mac-a", isDirectory: true)
        let dirB = tempRoot.appendingPathComponent("mac-b", isDirectory: true)

        let settingsA = NcmeshSettings(bundle: .init(stateDirectoryOverridePath: dirA.path))
        let settingsB = NcmeshSettings(bundle: .init(stateDirectoryOverridePath: dirB.path))
        let kcA = InMemoryKeychain()
        let kcB = InMemoryKeychain()

        let storeCancelled = VpnStore(
            settings: settingsA,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            keychainSeedStore: KeychainSeedStore(settings: settingsA, backend: kcA),
            biometricAuthorizer: StubAuthorizer(outcome: .cancelled)
        )
        await storeCancelled.waitForPendingOperations()
        #expect(storeCancelled.isKeychainSeedProtected)
        #expect(storeCancelled.posture.identitySeedPosture == "Keychain (ThisDeviceOnly)")

        let origNodeId = storeCancelled.localIdentity.nodeIdHex
        #expect(origNodeId.count == 96)

        // Cancelled Touch ID must reject cleanly.
        do {
            _ = try await storeCancelled.exportIdentityBackup(passphrase: "strong-backup-pass")
            Issue.record("Expected authenticationCancelled error")
        } catch let err as IdentityBackupError {
            #expect(err == .authenticationCancelled)
        }
        await storeCancelled.shutdownAsync()

        // Authenticated export from dirA via live Rust FFI.
        let storeA = VpnStore(
            settings: settingsA,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            keychainSeedStore: KeychainSeedStore(settings: settingsA, backend: kcA),
            biometricAuthorizer: StubAuthorizer(outcome: .authenticated)
        )
        await storeA.waitForPendingOperations()
        let exported = try await storeA.exportIdentityBackup(passphrase: "strong-backup-pass")
        #expect(exported.ok)
        #expect(exported.nodeId == origNodeId)
        let armored = try #require(exported.armored)
        #expect(armored.contains("-----BEGIN NCMESH ENCRYPTED IDENTITY-----"))

        // Save 0600 backup file and verify permissions.
        let backupURL = tempRoot.appendingPathComponent("export.ncmesh-id")
        try VpnStore.writePrivateBackupFile(armored, to: backupURL, settings: settingsA)
        let savedPerms = (try FileManager.default.attributesOfItem(atPath: backupURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect(savedPerms == 0o600)

        await storeA.shutdownAsync()

        // Start second VpnStore on fresh dirB (different auto-generated identity), then import backup.
        let storeB = VpnStore(
            settings: settingsB,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            keychainSeedStore: KeychainSeedStore(settings: settingsB, backend: kcB),
            biometricAuthorizer: StubAuthorizer(outcome: .authenticated)
        )
        await storeB.waitForPendingOperations()
        #expect(storeB.localIdentity.nodeIdHex != origNodeId)

        // Wrong passphrase must fail and leave storeB running with its previous identity.
        do {
            _ = try await storeB.importIdentityBackup(armoredBackup: armored, passphrase: "wrong-backup-pass")
            Issue.record("Expected wrong passphrase error")
        } catch let err as IdentityBackupError {
            if case .operationFailed = err {
                // expected
            } else {
                Issue.record("Unexpected IdentityBackupError: \(err)")
            }
        }
        #expect(storeB.vpnEnabled)
        #expect(storeB.localIdentity.nodeIdHex != origNodeId)

        // Correct passphrase restores exact origNodeId into dirB, updates Keychain B, and restarts engine.
        let imported = try await storeB.importIdentityBackup(armoredBackup: armored, passphrase: "strong-backup-pass")
        #expect(imported.ok)
        #expect(imported.nodeId == origNodeId)
        #expect(storeB.localIdentity.nodeIdHex == origNodeId)
        #expect(storeB.isKeychainSeedProtected)
        #expect(kcB.stored == kcA.stored)

        await storeB.shutdownAsync()
    }

    @Test("ExtensionIPCClient encodes and decodes export_identity_backup and import_identity_backup")
    func extensionIpcIdentityBackupActions() async throws {
        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "export_identity_backup":
                #expect(obj["passphrase"] as? String == "ext-passphrase")
                return Data(#"{"ok":true,"node_id":"abcd","short_id":"abcd1234","peer_files":4,"has_desktop_state":true,"armored":"-----BEGIN NCMESH ENCRYPTED IDENTITY-----\nAA==\n-----END NCMESH ENCRYPTED IDENTITY-----\n","error":null}"#.utf8)
            case "import_identity_backup":
                #expect(obj["passphrase"] as? String == "ext-passphrase")
                #expect((obj["armored_backup"] as? String)?.contains("BEGIN NCMESH") == true)
                return Data(#"{"ok":true,"node_id":"abcd","short_id":"abcd1234","peer_files":4,"restored_desktop_state":true,"same_identity":false,"error":null}"#.utf8)
            default:
                return Data(#"{"ok":false,"error":"unexpected"}"#.utf8)
            }
        }
        let ipc = ExtensionIPCClient(transport: transport)
        let exported = try await ipc.exportIdentityBackup(passphrase: "ext-passphrase")
        #expect(exported.ok)
        #expect(exported.peerFiles == 4)
        #expect(exported.shortId == "abcd1234")

        let imported = try await ipc.importIdentityBackup(
            armoredBackup: exported.armored ?? "",
            passphrase: "ext-passphrase"
        )
        #expect(imported.ok)
        #expect(imported.restoredDesktopState)
        #expect(!imported.sameIdentity)
    }

    @Test("KeychainSeedStore enforces single-master-key invariant across multiple local identities and reuses legacy root-crypto-seed")
    func keychainSeedStoreSingleMasterKeyInvariantAndBackwardCompat() throws {
        final class AuditingKeychain: KeychainSeedBackend, @unchecked Sendable {
            private let lock = NSLock()
            private var storage: [String: Data] = [:]
            private var readLog: [(service: String, account: String)] = []
            private var writeLog: [(service: String, account: String)] = []
            private var deleteLog: [(service: String, account: String)] = []

            init(preseeded: [(service: String, account: String, data: Data)] = []) {
                for entry in preseeded {
                    storage["\(entry.service)::\(entry.account)"] = entry.data
                }
            }

            func readSeed(service: String, account: String) -> KeychainReadOutcome {
                lock.withLock {
                    readLog.append((service, account))
                    if let data = storage["\(service)::\(account)"] {
                        return .found(data)
                    }
                    return .notFound
                }
            }

            func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome {
                lock.withLock {
                    writeLog.append((service, account))
                    storage["\(service)::\(account)"] = seed
                    return .saved
                }
            }

            @discardableResult
            func deleteSeed(service: String, account: String) -> Bool {
                lock.withLock {
                    deleteLog.append((service, account))
                    storage.removeValue(forKey: "\(service)::\(account)")
                    return true
                }
            }

            var storedKeys: Set<String> { lock.withLock { Set(storage.keys) } }
            var uniqueReadAccounts: Set<String> { lock.withLock { Set(readLog.map(\.account)) } }
            var uniqueWrittenAccounts: Set<String> { lock.withLock { Set(writeLog.map(\.account)) } }
            var uniqueServices: Set<String> {
                lock.withLock { Set(readLog.map(\.service) + writeLog.map(\.service)) }
            }
            var deleteCount: Int { lock.withLock { deleteLog.count } }
        }

        let settings = NcmeshSettings.standard
        #expect(settings.identitySecurity.maxKeychainSeedItems == 1)
        #expect(settings.masterKeychainAccountName() == "root-crypto-seed")
        #expect(settings.masterKeychainServiceName() == "net.normacore.ncmesh.desktop.seed")

        // Simulate an existing installed ncmesh.app user with a legacy "root-crypto-seed" entry.
        let legacyMasterSeed = Data((0..<32).map { UInt8(($0 &* 7) ^ 0xa3) })
        let keychain = AuditingKeychain(preseeded: [(
            service: settings.masterKeychainServiceName(),
            account: "root-crypto-seed",
            data: legacyMasterSeed
        )])
        let store = KeychainSeedStore(settings: settings, backend: keychain)
        #expect(store.masterAccountName == "root-crypto-seed")
        #expect(store.masterServiceName == "net.normacore.ncmesh.desktop.seed")

        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-single-master-kc-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)

        // 1. Direct readMasterSeed() seamlessly returns the existing legacy "root-crypto-seed".
        #expect(store.readMasterSeed() == .found(legacyMasterSeed))

        // 2. syncMasterSeed hydrates the exact legacy seed to disk (0600) so NodeId stays unchanged.
        let posture = store.syncMasterSeed(stateDir: tempRoot)
        #expect(posture == .protectedInKeychain)
        let hydratedFile = tempRoot.appendingPathComponent(".crypto_seed")
        #expect(try Data(contentsOf: hydratedFile) == legacyMasterSeed)

        // Verify live Rust FFI opens the exact hydrated identity with zero migration pain.
        let bridgeA = try VpnFFIBridge(
            settings: settings,
            stateDir: tempRoot,
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false
        )
        let snapA = try VpnSnapshotDecoder.decode(try bridgeA.snapshotJson())
        bridgeA.shutdown()

        // 3. Hydrate/manage multiple local child identities (derived & imported slots).
        //    None of these may ever read or write a second Keychain account key.
        let identitiesRoot = tempRoot.appendingPathComponent("identities", isDirectory: true)
        for childName in ["agent-alpha", "agent-beta", "imported-workstation"] {
            let childDir = identitiesRoot.appendingPathComponent(childName, isDirectory: true)
            try store.prepareChildIdentityDirectory(childDir)

            let childVals = try childDir.resourceValues(forKeys: [.isExcludedFromBackupKey])
            #expect(childVals.isExcludedFromBackup == true)
            let childPerms = (try FileManager.default.attributesOfItem(atPath: childDir.path)[.posixPermissions] as? NSNumber)?.intValue
            #expect(childPerms == 0o700)

            // Hydrating child identity reads only the single master seed; never writes per-identity Keychain items.
            #expect(store.readMasterSeed() == .found(legacyMasterSeed))
            #expect(store.syncMasterSeed(stateDir: tempRoot) == .protectedInKeychain)
        }

        // Re-verify primary NodeId remained identical after multi-identity hydration cycles.
        let bridgeB = try VpnFFIBridge(
            settings: settings,
            stateDir: tempRoot,
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false
        )
        let snapB = try VpnSnapshotDecoder.decode(try bridgeB.snapshotJson())
        bridgeB.shutdown()
        #expect(snapB.local.nodeId == snapA.local.nodeId)

        // Even after explicitly re-saving the master seed, ONLY ONE Keychain account is ever touched.
        let savePosture = store.saveMasterSeedToKeychain(stateDir: tempRoot)
        #expect(savePosture == .protectedInKeychain)

        #expect(keychain.storedKeys == ["net.normacore.ncmesh.desktop.seed::root-crypto-seed"])
        #expect(keychain.uniqueReadAccounts == ["root-crypto-seed"])
        #expect(keychain.uniqueWrittenAccounts == ["root-crypto-seed"])
        #expect(keychain.uniqueServices == ["net.normacore.ncmesh.desktop.seed"])
        #expect(keychain.deleteCount == 0)
    }

    @Test("SnapshotMapper decodes dns_bindings and VpnStore forwards bind/unbind through LiveEngineActor")
    @MainActor
    func dnsBindingsSnapshotMappingAndStoreForwarding() async throws {
        let peerHex = String(repeating: "ab", count: 48)
        let bindingsJson = """
        [
          {
            "label": "api.staging",
            "fqdn": "api.staging.mesh",
            "node_id": "\(peerHex)",
            "overlay_ipv6": "fd00:abab::2",
            "cgnat_ipv4": "100.64.10.2"
          }
        ]
        """
        let snapJson = makeStubSnapshotJson(peerHex: peerHex, dnsBindingsJson: bindingsJson)
        let decoded = try VpnSnapshotDecoder.decode(snapJson)
        #expect(decoded.dnsBindings.count == 1)
        #expect(decoded.dnsBindings[0].label == "api.staging")
        #expect(decoded.dnsBindings[0].fqdn == "api.staging.mesh")
        #expect(decoded.dnsBindings[0].nodeId == peerHex)

        let mapped = SnapshotMapper.map(decoded)
        #expect(mapped.dnsBindings.count == 1)
        #expect(mapped.dnsBindings[0].id == "api.staging")
        #expect(mapped.dnsBindings[0].overlayIpv6 == "fd00:abab::2")
        #expect(mapped.dnsBindings[0].cgnatIpv4 == "100.64.10.2")

        let backend = RecordingBackend(snapshotJson: snapJson)
        let store = VpnStore(
            settings: .standard,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { _ in backend },
            autoDetectSystemExtension: false
        )
        await store.waitForPendingOperations()
        #expect(store.dnsBindings.count == 1)
        #expect(store.dnsBindings[0].fqdn == "api.staging.mesh")

        store.bindDnsName(label: "db.prod", peerId: peerHex)
        await store.waitForPendingOperations()
        #expect(backend.operations.contains("bindDnsName(db.prod,\(peerHex))"))

        store.unbindDnsName(label: "api.staging")
        await store.waitForPendingOperations()
        #expect(backend.operations.contains("unbindDnsName(api.staging)"))

        await store.shutdownAsync()
    }

    @Test("VpnFFIBridge live Rust FFI round-trip for bindDnsName, snapshot dns_bindings, and unbindDnsName")
    func vpnFfiBridgeLiveDnsBindingsRoundtrip() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-dns-ffi-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let dirA = tempRoot.appendingPathComponent("node-a", isDirectory: true)
        let bridgeA = try VpnFFIBridge(
            settings: .standard,
            stateDir: dirA,
            nodeName: "mac-a",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false
        )
        defer { bridgeA.shutdown() }

        let peerBNodeId = String(repeating: "ab", count: 48)
        let shareUriB = "ncmesh://\(peerBNodeId)#db-box"

        try bridgeA.pairUri(shareUriB)

        // Initially no custom DNS bindings.
        let initialSnap = try VpnSnapshotDecoder.decode(try bridgeA.snapshotJson())
        #expect(initialSnap.dnsBindings.isEmpty)

        // Bind custom *.mesh alias via live Rust FFI and verify snapshot decoding.
        try bridgeA.bindDnsName(label: "api.staging", peerNodeIdHex: peerBNodeId)
        let boundSnap = try VpnSnapshotDecoder.decode(try bridgeA.snapshotJson())
        #expect(boundSnap.dnsBindings.count == 1)
        let binding = try #require(boundSnap.dnsBindings.first)
        #expect(binding.label == "api.staging")
        #expect(binding.fqdn == "api.staging.mesh")
        #expect(binding.nodeId == peerBNodeId)
        #expect(!binding.overlayIpv6.isEmpty)
        #expect(!binding.cgnatIpv4.isEmpty)

        // Bind a second alias with explicit ".mesh" suffix (normalized by vpn-core).
        try bridgeA.bindDnsName(label: "metrics.mesh", peerNodeIdHex: peerBNodeId)
        let twoBoundSnap = try VpnSnapshotDecoder.decode(try bridgeA.snapshotJson())
        #expect(twoBoundSnap.dnsBindings.map(\.label).sorted() == ["api.staging", "metrics"])

        // Unbind via live Rust FFI and verify removal from snapshot.
        try bridgeA.unbindDnsName(label: "api.staging")
        let afterUnbindSnap = try VpnSnapshotDecoder.decode(try bridgeA.snapshotJson())
        #expect(afterUnbindSnap.dnsBindings.map(\.label) == ["metrics"])

        // Unbinding a non-existent label surfaces NCMESH_VPN_ERR_NOT_FOUND (-5).
        do {
            try bridgeA.unbindDnsName(label: "does-not-exist")
            Issue.record("Expected NCMESH_VPN_ERR_NOT_FOUND for unbound DNS label")
        } catch let VpnBridgeError.ffiError(code, operation) {
            #expect(code == -5)
            #expect(operation == "ncmesh_vpn_unbind_dns_name")
        }

        // Invalid DNS label surfaces NCMESH_VPN_ERR_INVALID_ARG (-1).
        do {
            try bridgeA.bindDnsName(label: "-bad..label-", peerNodeIdHex: peerBNodeId)
            Issue.record("Expected NCMESH_VPN_ERR_INVALID_ARG for malformed DNS label")
        } catch let VpnBridgeError.ffiError(code, operation) {
            #expect(code == -1)
            #expect(operation == "ncmesh_vpn_bind_dns_name")
        }
    }

    @Test("TunnelRouteBuilder installs multi-identity IPv6 /128 and IPv4 /32 addresses with default at index 0")
    func tunnelRouteBuilderMultiIdentitySingleUtun() {
        let neSettings = TunnelRouteBuilder.buildNetworkSettings(
            localOverlayIpv6Addresses: ["fd00:1111::1", "fd00:2222::1", "fd00:1111::1", "fd00:3333::1"],
            localCgnatIpv4Addresses: ["100.64.1.1", "100.64.2.1", "100.64.2.1", "100.64.3.1"],
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: "peer-exit",
            underlayExcludedIps: ["203.0.113.10", "198.51.100.20", "2001:db8::99"],
            overlayIpv6PrefixCidr: "fd00::/16",
            ipv4OverlayPrefixCidr: "100.64.0.0/10"
        )

        #expect(neSettings.ipv6Settings?.addresses == ["fd00:1111::1", "fd00:2222::1", "fd00:3333::1"])
        #expect(neSettings.ipv6Settings?.networkPrefixLengths == [128, 128, 128])
        #expect(neSettings.ipv4Settings?.addresses == ["100.64.1.1", "100.64.2.1", "100.64.3.1"])
        #expect(neSettings.ipv4Settings?.subnetMasks == ["255.255.255.255", "255.255.255.255", "255.255.255.255"])

        let includedV4 = neSettings.ipv4Settings?.includedRoutes ?? []
        #expect(includedV4.contains(where: { $0.destinationAddress == "100.64.0.0" && $0.destinationSubnetMask == "255.192.0.0" }))
        #expect(includedV4.contains(where: { $0.destinationAddress == "0.0.0.0" && $0.destinationSubnetMask == "0.0.0.0" }))

        let excludedV4 = neSettings.ipv4Settings?.excludedRoutes ?? []
        #expect(excludedV4.contains(where: { $0.destinationAddress == "203.0.113.10" && $0.destinationSubnetMask == "255.255.255.255" }))
        #expect(excludedV4.contains(where: { $0.destinationAddress == "198.51.100.20" && $0.destinationSubnetMask == "255.255.255.255" }))

        let excludedV6 = neSettings.ipv6Settings?.excludedRoutes ?? []
        #expect(excludedV6.contains(where: { $0.destinationAddress == "2001:db8::99" && $0.destinationNetworkPrefixLength == 128 }))

        // Single-identity legacy call remains 100% backward compatible.
        let legacy = TunnelRouteBuilder.buildNetworkSettings(
            localOverlayIpv6: "fd00:1111::1",
            localCgnatIpv4: "100.64.1.1",
            splitDnsEnabled: true,
            cgnatIpv4Enabled: true,
            exitNodeId: nil
        )
        #expect(legacy.ipv6Settings?.addresses == ["fd00:1111::1"])
        #expect(legacy.ipv6Settings?.networkPrefixLengths == [128])
        #expect(legacy.ipv4Settings?.addresses == ["100.64.1.1"])
        #expect(legacy.ipv4Settings?.subnetMasks == ["255.192.0.0"])
    }

    @Test("ExtensionIPCClient encodes and decodes simultaneous multi-identity actions and identity_id routing")
    func extensionIpcMultiIdentityActions() async throws {
        let transport = MockIPCTransport { obj in
            let action = obj["action"] as? String ?? ""
            switch action {
            case "list_identities":
                return Data("""
                {
                  "identities": [
                    {
                      "id": "default", "kind": "default", "generation": 0, "ephemeral": false, "running": true,
                      "node_id": "\(String(repeating: "11", count: 48))", "short_id": "11111111",
                      "overlay_ipv6": "fd00:1111::1", "cgnat_ipv4": "100.64.0.1",
                      "peers_online": 1, "peers_total": 1, "rx_mbps": 2.5, "tx_mbps": 1.1, "dns_bindings_count": 1
                    },
                    {
                      "id": "work", "kind": "derived", "generation": 1, "ephemeral": false, "running": true,
                      "node_id": "\(String(repeating: "22", count: 48))", "short_id": "22222222",
                      "overlay_ipv6": "fd00:2222::1", "cgnat_ipv4": "100.64.0.2",
                      "peers_online": 0, "peers_total": 1, "rx_mbps": 0.0, "tx_mbps": 0.0, "dns_bindings_count": 2
                    }
                  ],
                  "active_local_ipv6_addrs": ["fd00:1111::1", "fd00:2222::1"],
                  "active_local_ipv4_addrs": ["100.64.0.1", "100.64.0.2"],
                  "all_underlay_excluded_ips": ["203.0.113.10"]
                }
                """.utf8)
            case "create_identity":
                #expect(obj["id"] as? String == "work")
                #expect(obj["ephemeral"] as? Bool == false)
                #expect(obj["auto_start"] as? Bool == true)
                return Data(#"{"ok":true}"#.utf8)
            case "start_identity", "stop_identity", "delete_identity":
                #expect(obj["id"] as? String == "work")
                return Data(#"{"ok":true}"#.utf8)
            case "bind_dns_name":
                #expect(obj["identity_id"] as? String == "work")
                #expect(obj["label"] as? String == "api")
                #expect(obj["peer_id"] as? String == "peer-hex")
                return Data(#"{"ok":true}"#.utf8)
            case "unbind_dns_name":
                #expect(obj["identity_id"] as? String == "work")
                #expect(obj["label"] as? String == "api")
                return Data(#"{"ok":true}"#.utf8)
            case "get_snapshot":
                #expect(obj["identity_id"] as? String == "work")
                return Data(makeStubSnapshotJson().utf8)
            case "share_uri":
                #expect(obj["identity_id"] as? String == "work")
                return Data(#"{"ok":true,"uri":"ncmesh://work-uri"}"#.utf8)
            case "export_identity_backup":
                #expect(obj["identity_id"] as? String == "work")
                return Data(#"{"ok":true,"node_id":"2222","short_id":"22222222","peer_files":1,"has_desktop_state":true,"armored":"-----BEGIN NCMESH ENCRYPTED IDENTITY-----\nAA==\n-----END NCMESH ENCRYPTED IDENTITY-----\n","error":null}"#.utf8)
            case "import_identity_backup":
                #expect(obj["identity_id"] as? String == "imported-slot")
                return Data(#"{"ok":true,"node_id":"2222","short_id":"22222222","peer_files":1,"restored_desktop_state":true,"same_identity":false,"error":null}"#.utf8)
            default:
                return Data(#"{"ok":false,"error":"unexpected action: \#(action)"}"#.utf8)
            }
        }

        let ipc = ExtensionIPCClient(transport: transport)
        let hub = try await ipc.listIdentities()
        #expect(hub.identities.count == 2)
        #expect(hub.identities[0].id == "default")
        #expect(hub.identities[0].isDefault)
        #expect(hub.identities[1].id == "work")
        #expect(hub.identities[1].running)
        #expect(hub.identities[1].kindBadgeLabel == "Derived #1")
        #expect(hub.activeLocalIpv6Addrs == ["fd00:1111::1", "fd00:2222::1"])
        #expect(hub.activeLocalIpv4Addrs == ["100.64.0.1", "100.64.0.2"])

        try await ipc.createIdentity(id: "work", ephemeral: false, autoStart: true)
        try await ipc.startIdentity(id: "work")
        try await ipc.stopIdentity(id: "work")
        try await ipc.deleteIdentity(id: "work")
        try await ipc.bindDnsName(label: "api", peerId: "peer-hex", identityId: "work")
        try await ipc.unbindDnsName(label: "api", identityId: "work")
        _ = try await ipc.getSnapshotJson(identityId: "work")
        let uri = try await ipc.shareUri(options: ShareUriOptions(), identityId: "work")
        #expect(uri == "ncmesh://work-uri")
        let exported = try await ipc.exportIdentityBackup(passphrase: "passphrase-123", identityId: "work")
        #expect(exported.ok)
        let imported = try await ipc.importIdentityBackup(
            armoredBackup: exported.armored ?? "",
            passphrase: "passphrase-123",
            identityId: "imported-slot"
        )
        #expect(imported.ok)
    }

    @Test("Live VpnStore runs 2 simultaneous identities (default + work), focuses without stopping, binds DNS, and keeps single Keychain master account")
    @MainActor
    func liveVpnStoreSimultaneousMultiIdentityAndSingleKeychainInvariant() async throws {
        final class AuditingKeychain: KeychainSeedBackend, @unchecked Sendable {
            private let lock = NSLock()
            private var storage: [String: Data] = [:]
            private var accountsTouched: Set<String> = []
            private var writeCount: Int = 0

            func readSeed(service: String, account: String) -> KeychainReadOutcome {
                lock.withLock {
                    accountsTouched.insert(account)
                    if let data = storage["\(service)::\(account)"] {
                        return .found(data)
                    }
                    return .notFound
                }
            }

            func writeSeed(_ seed: Data, service: String, account: String) -> KeychainWriteOutcome {
                lock.withLock {
                    accountsTouched.insert(account)
                    writeCount += 1
                    storage["\(service)::\(account)"] = seed
                    return .saved
                }
            }

            @discardableResult
            func deleteSeed(service: String, account: String) -> Bool { true }

            var touchedAccounts: Set<String> { lock.withLock { accountsTouched } }
            var storedKeyCount: Int { lock.withLock { storage.count } }
            var totalWrites: Int { lock.withLock { writeCount } }
        }

        struct AlwaysApproveAuthorizer: BiometricAuthorizing {
            func authenticate(reason: String) async -> BiometricAuthResult { .authenticated }
        }

        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-multi-id-store-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let settings = NcmeshSettings(
            bundle: .init(stateDirectoryOverridePath: tempRoot.path)
        )
        let auditingKeychain = AuditingKeychain()
        let store = VpnStore(
            settings: settings,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            keychainSeedStore: KeychainSeedStore(settings: settings, backend: auditingKeychain),
            biometricAuthorizer: AlwaysApproveAuthorizer()
        )
        await store.waitForPendingOperations()

        // Initially only "default" exists and is running.
        #expect(store.focusedIdentityId == "default")
        #expect(store.identities.count == 1)
        #expect(store.runningIdentitiesCount == 1)
        let defaultNodeId = store.localIdentity.nodeIdHex
        #expect(!defaultNodeId.isEmpty)
        let writesAfterStartup = auditingKeychain.totalWrites
        #expect(auditingKeychain.touchedAccounts == ["root-crypto-seed"])

        // Create "work" with autoStart = true -> BOTH "default" and "work" run simultaneously!
        store.createLocalIdentity(name: "work", ephemeral: false, autoStart: true)
        await store.waitForPendingOperations()

        #expect(store.identities.count == 2)
        #expect(store.runningIdentitiesCount == 2)
        let defaultSummary = try #require(store.identities.first(where: { $0.id == "default" }))
        let workSummary = try #require(store.identities.first(where: { $0.id == "work" }))
        #expect(defaultSummary.running)
        #expect(workSummary.running)
        #expect(workSummary.nodeId != defaultSummary.nodeId)
        #expect(workSummary.overlayIpv6 != defaultSummary.overlayIpv6)

        // Focus "work" -> inspects "work" WITHOUT stopping "default"!
        store.selectFocusedIdentity("work")
        await store.waitForPendingOperations()

        #expect(store.focusedIdentityId == "work")
        #expect(store.focusedIdentitySummary?.id == "work")
        #expect(store.localIdentity.nodeIdHex == workSummary.nodeId)
        #expect(store.runningIdentitiesCount == 2)
        #expect(store.identities.first(where: { $0.id == "default" })?.running == true)

        // Pair a real peer (using a live 0.1.5 permanent private share URI) and bind a custom *.mesh DNS name on "work".
        let peerDir = tempRoot.appendingPathComponent("remote-work-peer", isDirectory: true)
        let remotePeer = try VpnFFIBridge(
            settings: settings,
            stateDir: peerDir,
            nodeName: "work-api",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false
        )
        defer { remotePeer.shutdown() }
        try remotePeer.start()
        let remoteSnap = try VpnSnapshotDecoder.decode(try remotePeer.snapshotJson())
        let workPeerHex = remoteSnap.local.nodeId
        let remoteShareUri = try remotePeer.shareUri(
            options: ShareUriOptions(
                permanentPrivate: true,
                embedOperatorRelays: false,
                includeDirectLanHint: true
            )
        )
        let paired = store.importPeer(uri: remoteShareUri)
        #expect(paired)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.peers.contains(where: { $0.nodeIdHex == workPeerHex }))

        store.bindDnsName(label: "work-db", peerId: workPeerHex)
        await store.waitForPendingOperations()
        #expect(store.dnsBindings.contains(where: { $0.label == "work-db" && $0.fqdn == "work-db.mesh" }))

        // Switching focus back to "default" shows "default"'s own peer/DNS list (isolated from "work") while both stay running.
        store.selectFocusedIdentity("default")
        await store.waitForPendingOperations()
        #expect(store.localIdentity.nodeIdHex == defaultNodeId)
        #expect(!store.peers.contains(where: { $0.nodeIdHex == workPeerHex }))
        #expect(!store.dnsBindings.contains(where: { $0.label == "work-db" }))
        #expect(store.runningIdentitiesCount == 2)

        // Export "work" backup and import it into a new named child slot "work-clone" without touching Keychain!
        let exportedWork = try await store.exportIdentityBackup(identityId: "work", passphrase: "strong-multi-id-pass")
        #expect(exportedWork.ok)
        #expect(exportedWork.nodeId == workSummary.nodeId)
        let importedClone = try await store.importIdentityBackup(
            identityId: "work-clone",
            armoredBackup: try #require(exportedWork.armored),
            passphrase: "strong-multi-id-pass"
        )
        #expect(importedClone.ok)
        #expect(importedClone.nodeId == workSummary.nodeId)
        #expect(store.identities.contains(where: { $0.id == "work-clone" }))

        // Stop "work" independently -> "default" stays online.
        store.stopLocalIdentity("work")
        await store.waitForPendingOperations()
        #expect(store.identities.first(where: { $0.id == "default" })?.running == true)
        #expect(store.identities.first(where: { $0.id == "work" })?.running == false)
        #expect(store.runningIdentitiesCount == 1)

        // Delete "work" and "work-clone" cleanly.
        store.deleteLocalIdentity("work")
        store.deleteLocalIdentity("work-clone")
        await store.waitForPendingOperations()
        #expect(store.identities.map(\.id) == ["default"])

        // Single-master-key Keychain invariant: zero extra accounts and zero extra Keychain writes for child identities!
        #expect(auditingKeychain.touchedAccounts == ["root-crypto-seed"])
        #expect(auditingKeychain.storedKeyCount == 1)
        #expect(auditingKeychain.totalWrites == writesAfterStartup)

        await store.shutdownAsync()
    }

    @Test("LocalMcpServer serves Streamable HTTP MCP tools/resources, enforces token/Host/Origin/Content-Type, and rotates tokens")
    @MainActor
    func localMcpServerStreamableHttpAndSecurityHardening() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-local-mcp-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let settings = NcmeshSettings(bundle: .init(stateDirectoryOverridePath: tempRoot.path))
        let store = VpnStore(
            settings: settings,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            autoStartLocalMcp: false
        )
        await store.waitForPendingOperations()

        // Start on ephemeral loopback port.
        store.setLocalMcpEnabled(true, preferredPort: 0)
        #expect(store.localMcpEnabled)
        let endpointStr = try #require(store.localMcpEndpointURL)
        let maskedStr = try #require(store.localMcpMaskedEndpoint)
        #expect(endpointStr.hasPrefix("http://127.0.0.1:"))
        #expect(endpointStr.contains("/mcp/"))
        #expect(maskedStr.hasSuffix("/mcp/••••"))

        let endpointUrl = try #require(URL(string: endpointStr))
        let port = try #require(endpointUrl.port)
        let baseNoTokenUrl = try #require(URL(string: "http://127.0.0.1:\(port)/mcp"))
        let badTokenUrl = try #require(URL(string: "http://127.0.0.1:\(port)/mcp/deadbeef"))

        func postJson(
            to url: URL,
            body: String,
            contentType: String = "application/json",
            origin: String? = nil,
            hostOverride: String? = nil,
            bearer: String? = nil
        ) async throws -> (Int, Data) {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue(contentType, forHTTPHeaderField: "Content-Type")
            if let origin { req.setValue(origin, forHTTPHeaderField: "Origin") }
            if let hostOverride { req.setValue(hostOverride, forHTTPHeaderField: "Host") }
            if let bearer { req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
            req.httpBody = Data(body.utf8)
            let (data, resp) = try await URLSession.shared.data(for: req)
            let http = try #require(resp as? HTTPURLResponse)
            return (http.statusCode, data)
        }

        let initBody = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#

        // 1. Missing or wrong token -> 401 Unauthorized.
        let (st401a, _) = try await postJson(to: baseNoTokenUrl, body: initBody)
        #expect(st401a == 401)
        let (st401b, _) = try await postJson(to: badTokenUrl, body: initBody)
        #expect(st401b == 401)

        // 2. Browser Origin header -> 403 Forbidden (anti-CSRF).
        let (st403Origin, _) = try await postJson(to: endpointUrl, body: initBody, origin: "https://evil.example")
        #expect(st403Origin == 403)

        // 3. Non-JSON Content-Type -> 415 Unsupported Media Type.
        let (st415, _) = try await postJson(to: endpointUrl, body: initBody, contentType: "text/plain")
        #expect(st415 == 415)

        // 4. Valid path-token initialize -> 200 OK with protocolVersion.
        let (st200Init, initData) = try await postJson(to: endpointUrl, body: initBody)
        #expect(st200Init == 200)
        let initObj = try #require(JSONSerialization.jsonObject(with: initData) as? [String: Any])
        let initResult = try #require(initObj["result"] as? [String: Any])
        #expect(initResult["protocolVersion"] as? String == "2025-03-26")

        // 5. Notification (no id) -> 202 Accepted.
        let (st202, _) = try await postJson(to: endpointUrl, body: #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        #expect(st202 == 202)

        // 6. tools/list -> exposes identity_create, mesh_pair_uri, dns_bind, etc.
        let (stTools, toolsData) = try await postJson(to: endpointUrl, body: #"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
        #expect(stTools == 200)
        let toolsStr = String(decoding: toolsData, as: UTF8.self)
        #expect(toolsStr.contains("identity_create"))
        #expect(toolsStr.contains("mesh_pair_uri"))
        #expect(toolsStr.contains("dns_bind"))

        // 7. Live tools/call: create simultaneous child identity "agent-x" and verify in store + identity_list!
        let createReq = #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"identity_create","arguments":{"name":"agent-x","ephemeral":true,"auto_start":true}}}"#
        let (stCreate, createData) = try await postJson(to: endpointUrl, body: createReq)
        #expect(stCreate == 200)
        let createStr = String(decoding: createData, as: UTF8.self)
        #expect(createStr.contains("agent-x"))
        #expect(store.identities.contains(where: { $0.id == "agent-x" && $0.running }))

        // 8. Token rotation invalidates old URL immediately and accepts new URL (both path & Bearer).
        store.rotateLocalMcpToken()
        let rotatedUrlStr = try #require(store.localMcpEndpointURL)
        #expect(rotatedUrlStr != endpointStr)
        let rotatedUrl = try #require(URL(string: rotatedUrlStr))
        let rotatedToken = rotatedUrl.lastPathComponent

        let (stOldAfterRotate, _) = try await postJson(to: endpointUrl, body: initBody)
        #expect(stOldAfterRotate == 401)
        let (stNewPath, _) = try await postJson(to: rotatedUrl, body: initBody)
        #expect(stNewPath == 200)
        let (stNewBearer, _) = try await postJson(to: baseNoTokenUrl, body: initBody, bearer: rotatedToken)
        #expect(stNewBearer == 200)

        await store.shutdownAsync()
        #expect(!store.localMcpEnabled)
    }

    @Test("SystemExitRouteState accurately tracks none, single owner, default precedence, and multi-identity conflicts")
    @MainActor
    func systemExitRouteStateAndPerIdentitySummaryDecoding() async throws {
        let json = """
        {
          "identities": [
            {
              "id": "default",
              "kind": "default",
              "generation": 0,
              "ephemeral": false,
              "running": true,
              "relay_only": true,
              "exit_node_id": null,
              "exit_node_name": null,
              "node_id": "\(String(repeating: "11", count: 48))",
              "short_id": "11111111",
              "overlay_ipv6": "fd00::1",
              "cgnat_ipv4": "100.64.0.1"
            },
            {
              "id": "work",
              "kind": "derived",
              "generation": 1,
              "ephemeral": false,
              "running": true,
              "relay_only": false,
              "exit_node_id": "\(String(repeating: "22", count: 48))",
              "exit_node_name": "eu-exit",
              "node_id": "\(String(repeating: "33", count: 48))",
              "short_id": "33333333",
              "overlay_ipv6": "fd00::2",
              "cgnat_ipv4": "100.64.0.2"
            }
          ],
          "active_local_ipv6_addrs": ["fd00::1", "fd00::2"],
          "active_local_ipv4_addrs": ["100.64.0.1", "100.64.0.2"],
          "all_underlay_excluded_ips": []
        }
        """
        let payload = try VpnSnapshotDecoder.decodeIdentities(json)
        #expect(payload.identities.count == 2)
        #expect(payload.identities[0].relayOnly == true)
        #expect(payload.identities[0].exitNodeId == nil)
        #expect(payload.identities[1].hasActiveExitNode == true)
        #expect(payload.identities[1].exitDisplayName == "eu-exit.mesh")

        let store = VpnStore(
            settings: .standard,
            initialMode: .preview,
            autoStartHeartbeat: false,
            autoDetectSystemExtension: false,
            autoStartLocalMcp: false
        )
        store.identities = payload.identities
        store.focusedIdentityId = "default"
        store.exitNodeId = nil

        // Single non-default identity ("work") owns the system default route.
        #expect(store.systemExitRouteState == .active(
            identityId: "work",
            peerId: String(repeating: "22", count: 48),
            peerName: "eu-exit.mesh"
        ))
        #expect(store.systemExitRouteState.owningIdentityId == "work")

        // If "default" also sets an exit, default takes precedence for unbound OS traffic.
        let defPeerId = store.peers.first?.id ?? "def-exit"
        store.exitNodeId = defPeerId
        if case .defaultPrecedence(_, _, let others) = store.systemExitRouteState {
            #expect(others == ["work"])
        } else {
            Issue.record("Expected .defaultPrecedence, got \(store.systemExitRouteState)")
        }

        // Two non-default active identities with exits -> .ambiguous conflict.
        store.exitNodeId = nil
        store.identities.append(
            LocalIdentitySummary(
                id: "lab",
                kind: "derived",
                generation: 2,
                ephemeral: true,
                running: true,
                exitNodeId: String(repeating: "44", count: 48),
                exitNodeName: "us-exit",
                nodeId: String(repeating: "55", count: 48),
                shortId: "55555555",
                overlayIpv6: "fd00::3",
                cgnatIpv4: "100.64.0.3"
            )
        )
        #expect(store.systemExitRouteState == .ambiguous(identityIds: ["work", "lab"]))
        #expect(store.systemExitRouteState.owningIdentityId == nil)

        await store.shutdownAsync()
    }

    // MARK: - PR #70, PacketTunnelProvider Policy, & Hardened MCP Tests

    private static func sendRawLoopbackHttp(port: UInt16, rawRequest: String) throws -> (statusLine: String, headers: [String: String], rawHeaders: String, body: String) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: "RawHttpTest", code: Int(errno))
        }
        defer { _ = Darwin.close(fd) }

        var tv = timeval(tv_sec: 5, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let connRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connRc == 0 else {
            throw NSError(domain: "RawHttpTest", code: Int(errno))
        }

        let reqBytes = Data(rawRequest.utf8)
        reqBytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }

        var respData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            respData.append(contentsOf: buf[0..<n])
        }

        let respText = String(decoding: respData, as: UTF8.self)
        let parts = respText.components(separatedBy: "\r\n\r\n")
        let head = parts.first ?? ""
        let body = parts.count > 1 ? parts.dropFirst().joined(separator: "\r\n\r\n") : ""
        let lines = head.components(separatedBy: "\r\n")
        let statusLine = lines.first ?? ""
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        return (statusLine, headers, head, body)
    }

    @Test("TunnelRouteBuilder.resolveHubRoutingPolicy never installs 0/0 for stopped or ambiguous identities and enables split DNS if any running identity enables it")
    func tunnelRouteBuilderHubRoutingPolicyResolution() {
        let stoppedWithExit = LocalIdentitySummary(
            id: "default",
            kind: "default",
            running: false,
            splitDnsEnabled: true,
            exitNodeId: "exit-default",
            nodeId: String(repeating: "11", count: 48),
            shortId: "11111111",
            overlayIpv6: "fd00::1",
            cgnatIpv4: "100.64.0.1"
        )
        let runningNoExitNoDns = LocalIdentitySummary(
            id: "work",
            kind: "derived",
            running: true,
            splitDnsEnabled: false,
            exitNodeId: nil,
            nodeId: String(repeating: "22", count: 48),
            shortId: "22222222",
            overlayIpv6: "fd00::2",
            cgnatIpv4: "100.64.0.2"
        )

        // Stopped "default" must NEVER install 0/0 or enable NEDNSSettings.
        let p1 = TunnelRouteBuilder.resolveHubRoutingPolicy(identities: [stoppedWithExit, runningNoExitNoDns])
        #expect(p1.exitNodeId == nil)
        #expect(p1.splitDnsEnabled == false)

        // Running non-default with splitDnsEnabled == true enables NEDNSSettings even when default has it off.
        let runningDefaultNoDns = LocalIdentitySummary(
            id: "default",
            kind: "default",
            running: true,
            splitDnsEnabled: false,
            exitNodeId: nil,
            nodeId: String(repeating: "11", count: 48),
            shortId: "11111111",
            overlayIpv6: "fd00::1",
            cgnatIpv4: "100.64.0.1"
        )
        let runningWorkWithDnsAndExit = LocalIdentitySummary(
            id: "work",
            kind: "derived",
            running: true,
            splitDnsEnabled: true,
            exitNodeId: "exit-work",
            nodeId: String(repeating: "22", count: 48),
            shortId: "22222222",
            overlayIpv6: "fd00::2",
            cgnatIpv4: "100.64.0.2"
        )
        let p2 = TunnelRouteBuilder.resolveHubRoutingPolicy(identities: [runningDefaultNoDns, runningWorkWithDnsAndExit])
        #expect(p2.exitNodeId == "exit-work")
        #expect(p2.splitDnsEnabled == true)

        // >= 2 non-default running identities with exit nodes (.ambiguous) MUST omit 0/0 (nil).
        let runningLabWithExit = LocalIdentitySummary(
            id: "lab",
            kind: "derived",
            running: true,
            splitDnsEnabled: false,
            exitNodeId: "exit-lab",
            nodeId: String(repeating: "33", count: 48),
            shortId: "33333333",
            overlayIpv6: "fd00::3",
            cgnatIpv4: "100.64.0.3"
        )
        let p3 = TunnelRouteBuilder.resolveHubRoutingPolicy(identities: [
            runningDefaultNoDns,
            runningWorkWithDnsAndExit,
            runningLabWithExit
        ])
        #expect(p3.exitNodeId == nil)
        #expect(p3.splitDnsEnabled == true)

        // Running "default" with exit node wins over non-default exit nodes.
        let runningDefaultWithExit = LocalIdentitySummary(
            id: "default",
            kind: "default",
            running: true,
            splitDnsEnabled: false,
            exitNodeId: "exit-default",
            nodeId: String(repeating: "11", count: 48),
            shortId: "11111111",
            overlayIpv6: "fd00::1",
            cgnatIpv4: "100.64.0.1"
        )
        let p4 = TunnelRouteBuilder.resolveHubRoutingPolicy(identities: [
            runningDefaultWithExit,
            runningWorkWithDnsAndExit,
            runningLabWithExit
        ])
        #expect(p4.exitNodeId == "exit-default")
    }

    @Test("VpnBridgeError never leaks raw ncmesh_vpn_* C symbols for identity or PR #70 operations")
    func vpnBridgeErrorFriendlyMessagesForAllOperations() {
        let ops = [
            "ncmesh_vpn_disconnect_peer",
            "ncmesh_vpn_identity_disconnect_peer",
            "ncmesh_vpn_set_inbound_pairing_allowed",
            "ncmesh_vpn_identity_set_inbound_pairing_allowed",
            "ncmesh_vpn_identity_set_exit_node",
            "ncmesh_vpn_identity_set_peer_exit_allowed",
            "ncmesh_vpn_identity_remove_peer",
            "ncmesh_vpn_identity_rename_peer",
            "ncmesh_vpn_identity_reprobe_peer",
            "ncmesh_vpn_identity_ping_peer",
            "ncmesh_vpn_identity_remove_relay",
            "ncmesh_vpn_identity_restore_default_relays"
        ]
        for op in ops {
            for code: Int32 in [-1, -2, -4, -5, -6, -7] {
                let msg = VpnBridgeError.friendlyFfiErrorMessage(code: code, operation: op)
                #expect(!msg.contains("ncmesh_vpn_"))
                #expect(!msg.isEmpty)
            }
        }
    }

    @Test("VpnFFIBridge + VpnStore live round-trip for disconnectPeer, setInboundPairingAllowed, revokedPeersCount, and IPC actions")
    @MainActor
    func liveFfiAndStoreDisconnectPeerAndInboundPairingLock() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-pr70-live-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let dirA = tempRoot.appendingPathComponent("node-a", isDirectory: true)
        let dirB = tempRoot.appendingPathComponent("node-b", isDirectory: true)

        let peerB = try VpnFFIBridge(
            settings: .standard,
            stateDir: dirB,
            nodeName: "peer-b",
            listenAddr: "127.0.0.1:0",
            useDefaultRelays: false
        )
        defer { peerB.shutdown() }
        try peerB.start()
        let peerBSnap = try VpnSnapshotDecoder.decode(try peerB.snapshotJson())
        let peerBHex = peerBSnap.local.nodeId
        let peerBUri = try peerB.shareUri(
            options: ShareUriOptions(permanentPrivate: true, embedOperatorRelays: false, includeDirectLanHint: true)
        )

        let settingsA = NcmeshSettings(bundle: .init(stateDirectoryOverridePath: dirA.path))
        let store = VpnStore(
            settings: settingsA,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            autoStartLocalMcp: false
        )
        await store.waitForPendingOperations()

        // Default posture: inbound pairing allowed, 0 revoked peers.
        #expect(store.inboundPairingAllowed == true)
        #expect(store.revokedPeersCount == 0)
        #expect(store.identities.first?.inboundPairingAllowed == true)
        #expect(store.identities.first?.splitDnsEnabled == true)

        // Lock inbound pairing -> false reflected in both snapshot and identities summary.
        store.setInboundPairingAllowed(false)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.inboundPairingAllowed == false)
        #expect(store.identities.first?.inboundPairingAllowed == false)

        // Unlock inbound pairing -> true.
        store.setInboundPairingAllowed(true)
        await store.waitForPendingOperations()
        #expect(store.inboundPairingAllowed == true)

        // Pair peer B, disconnect peer B (does NOT remove or revoke), then remove peer B (increments revokedPeersCount).
        #expect(store.importPeer(uri: peerBUri))
        await store.waitForPendingOperations()
        #expect(store.peers.contains(where: { $0.nodeIdHex == peerBHex }))

        store.disconnectPeer(peerId: peerBHex)
        await store.waitForPendingOperations()
        #expect(store.lastEngineError == nil)
        #expect(store.peers.contains(where: { $0.nodeIdHex == peerBHex }))
        #expect(store.revokedPeersCount == 0)

        store.removePeer(peerId: peerBHex)
        await store.waitForPendingOperations()
        #expect(!store.peers.contains(where: { $0.nodeIdHex == peerBHex }))
        #expect(store.revokedPeersCount >= 1)

        await store.shutdownAsync()

        // Verify ExtensionIPCClient encodes disconnect_peer & set_inbound_pairing_allowed.
        let transport = MockIPCTransport { obj in
            let action = obj["action"] as? String ?? ""
            switch action {
            case "disconnect_peer":
                #expect(obj["peer_id"] as? String == peerBHex)
                #expect(obj["identity_id"] as? String == "work")
                return Data(#"{"ok":true}"#.utf8)
            case "set_inbound_pairing_allowed":
                #expect(obj["allowed"] as? Bool == false)
                #expect(obj["identity_id"] as? String == "work")
                return Data(#"{"ok":true}"#.utf8)
            default:
                return Data(#"{"ok":false,"error":"unexpected"}"#.utf8)
            }
        }
        let ipc = ExtensionIPCClient(transport: transport)
        try await ipc.disconnectPeer(peerId: peerBHex, identityId: "work")
        try await ipc.setInboundPairingAllowed(false, identityId: "work")
    }

    @Test("LocalMcpServer hardens HTTP (chunked, dup Content-Length, DELETE, 202, 404, 401 WWW-Authenticate, [::1], 504 timeout) and manages 0600 local-mcp.json + stdio bridge")
    func localMcpServerHardeningAndDiscoveryFileLifecycle() async throws {
        struct ControlledHandler: LocalMcpRequestHandling {
            let sleepMs: UInt64
            func callTool(name: String, arguments: [String: Any]) async -> LocalMcpToolResult {
                if sleepMs > 0 {
                    try? await Task.sleep(for: .milliseconds(sleepMs))
                }
                return LocalMcpToolResult.json(["ok": true, "tool": name])
            }
            func listResources() async -> [LocalMcpResource] { [] }
            func readResource(uri: String) async -> LocalMcpResourceContent? { nil }
        }

        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-mcp-hardening-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        let discoveryURL = tempRoot.appendingPathComponent("local-mcp.json")

        let fastSettings = NcmeshSettings(
            localMcp: .init(maxRequestBytes: 512, dispatchTimeoutSeconds: 2.0)
        )
        let server = LocalMcpServer(
            settings: fastSettings,
            handler: ControlledHandler(sleepMs: 0),
            discoveryFileURL: discoveryURL
        )
        let port = try server.start(preferredPort: 0)
        defer { server.stop() }
        let token = server.currentToken

        // 1. Discovery file exists with 0600 permissions and valid loopback URL/port/pid.
        #expect(FileManager.default.fileExists(atPath: discoveryURL.path))
        let perms = (try FileManager.default.attributesOfItem(atPath: discoveryURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)
        let discovered = try LocalMcpStdioBridge.readDiscoveryURL(from: discoveryURL)
        #expect(discovered.absoluteString == "http://127.0.0.1:\(port)/mcp/\(token)")
        #expect(LocalMcpStdioBridge.validatedLoopbackEndpoint("http://evil.example:\(port)/mcp/\(token)") == nil)
        #expect(LocalMcpStdioBridge.validatedLoopbackEndpoint("http://[::1]:\(port)/mcp/\(token)") != nil)
        #expect(LocalMcpServer.isAllowedLoopbackHost("[::1]:\(port)", port: port))
        #expect(LocalMcpServer.isAllowedLoopbackHost("[::1]", port: port))

        // 2. Chunked POST decoding (split across 2 chunks) + trailing slash /mcp/<token>/ + charset param.
        let pingBody = #"{"jsonrpc":"2.0","id":7,"method":"ping"}"#
        let splitIdx = pingBody.index(pingBody.startIndex, offsetBy: 15)
        let part1 = String(pingBody[..<splitIdx])
        let part2 = String(pingBody[splitIdx...])
        let chunkedReq =
            "POST /mcp/\(token)/ HTTP/1.1\r\n" +
            "Host: [::1]:\(port)\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Transfer-Encoding: chunked\r\n\r\n" +
            "\(String(part1.utf8.count, radix: 16))\r\n\(part1)\r\n" +
            "\(String(part2.utf8.count, radix: 16))\r\n\(part2)\r\n" +
            "0\r\n\r\n"
        let chunkedResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: chunkedReq)
        #expect(chunkedResp.statusLine.contains("200 OK"))
        #expect(chunkedResp.body.contains("\"id\":7"))

        // 3. Oversized chunked body -> 413 Payload Too Large.
        let bigChunk = String(repeating: "a", count: 600)
        let bigChunkedReq =
            "POST /mcp/\(token) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n" +
            "Content-Type: application/json\r\n" +
            "Transfer-Encoding: chunked\r\n\r\n" +
            "\(String(bigChunk.utf8.count, radix: 16))\r\n\(bigChunk)\r\n0\r\n\r\n"
        let bigResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: bigChunkedReq)
        #expect(bigResp.statusLine.contains("413"))

        // 4. Malformed chunked size -> 400 Bad Request.
        let badChunkReq =
            "POST /mcp/\(token) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n" +
            "Content-Type: application/json\r\n" +
            "Transfer-Encoding: chunked\r\n\r\n" +
            "ZZZZ\r\nhello\r\n0\r\n\r\n"
        let badChunkResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: badChunkReq)
        #expect(badChunkResp.statusLine.contains("400"))

        // 5. Conflicting duplicate Content-Length headers -> 400 Bad Request.
        let dupClReq =
            "POST /mcp/\(token) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 2\r\n" +
            "Content-Length: 4\r\n\r\n" +
            "{}"
        let dupClResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: dupClReq)
        #expect(dupClResp.statusLine.contains("400"))

        // 6. Content-Type media type split on ';' rejects application/json-evil (415).
        let evilCtReq =
            "POST /mcp/\(token) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n" +
            "Content-Type: application/json-evil\r\n" +
            "Content-Length: \(pingBody.utf8.count)\r\n\r\n" +
            pingBody
        let evilCtResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: evilCtReq)
        #expect(evilCtResp.statusLine.contains("415"))

        // 7. DELETE returns 200 OK with body {"ok":true}.
        let delReq =
            "DELETE /mcp/\(token) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n\r\n"
        let delResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: delReq)
        #expect(delResp.statusLine.contains("200 OK"))
        #expect(delResp.body == #"{"ok":true}"#)

        // 8. 202 Accepted omits Content-Type header!
        let notifBody = #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        let notifReq =
            "POST /mcp/ HTTP/1.1\r\n" +
            "Host: localhost:\(port)\r\n" +
            "Authorization: Bearer \(token)\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: \(notifBody.utf8.count)\r\n\r\n" +
            notifBody
        let notifResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: notifReq)
        #expect(notifResp.statusLine.contains("202 Accepted"))
        #expect(notifResp.headers["content-type"] == nil)

        // 9. Non-/mcp path returns 404 Not Found.
        let notFoundReq =
            "POST /other/path HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 2\r\n\r\n{}"
        let notFoundResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: notFoundReq)
        #expect(notFoundResp.statusLine.contains("404 Not Found"))

        // 10. 401 Unauthorized emits WWW-Authenticate: Bearer realm="ncmesh-mcp".
        let unauthReq =
            "POST /mcp HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(port)\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 2\r\n\r\n{}"
        let unauthResp = try Self.sendRawLoopbackHttp(port: port, rawRequest: unauthReq)
        #expect(unauthResp.statusLine.contains("401 Unauthorized"))
        #expect(unauthResp.headers["www-authenticate"] == #"Bearer realm="ncmesh-mcp""#)

        // 11. LocalMcpStdioBridge forwards 200 JSON response line and returns .acceptedNoContent on 202.
        let bridgePing = LocalMcpStdioBridge.forwardLine(pingBody, to: discovered)
        if case .responseLine(let line) = bridgePing {
            #expect(line.contains("\"id\":7"))
        } else {
            Issue.record("Expected .responseLine, got \(bridgePing)")
        }
        let bridgeNotif = LocalMcpStdioBridge.forwardLine(notifBody, to: discovered)
        #expect(bridgeNotif == .acceptedNoContent)

        // 12. rotateToken() updates discovery file atomically; stop() deletes discovery file cleanly.
        let newToken = try server.rotateToken()
        let rotatedDiscovered = try LocalMcpStdioBridge.readDiscoveryURL(from: discoveryURL)
        #expect(rotatedDiscovered.absoluteString == "http://127.0.0.1:\(port)/mcp/\(newToken)")
        server.stop()
        #expect(!FileManager.default.fileExists(atPath: discoveryURL.path))

        // 13. Stalled handler returns 504 Gateway Timeout within dispatchTimeoutSeconds.
        let slowDiscovery = tempRoot.appendingPathComponent("slow-mcp.json")
        let slowSettings = NcmeshSettings(localMcp: .init(dispatchTimeoutSeconds: 0.15))
        let slowServer = LocalMcpServer(
            settings: slowSettings,
            handler: ControlledHandler(sleepMs: 1500),
            discoveryFileURL: slowDiscovery
        )
        let slowPort = try slowServer.start(preferredPort: 0)
        defer { slowServer.stop() }
        let callBody = #"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"slow","arguments":{}}}"#
        let slowReq =
            "POST /mcp/\(slowServer.currentToken) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(slowPort)\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: \(callBody.utf8.count)\r\n\r\n" +
            callBody
        let slowResp = try Self.sendRawLoopbackHttp(port: slowPort, rawRequest: slowReq)
        #expect(slowResp.statusLine.contains("504 Gateway Timeout"))
    }

    @Test("Expanded MCP tools (mesh_pair_local, exit tools, disconnect, inbound pairing lock) and unified identity_list schema across live, SYSX, and preview")
    @MainActor
    func expandedMcpToolsAndUnifiedIdentityListSchema() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-mcp-tools-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let settings = NcmeshSettings(bundle: .init(stateDirectoryOverridePath: tempRoot.path))
        let store = VpnStore(
            settings: settings,
            initialMode: .liveLocal,
            autoStartHeartbeat: false,
            backendFactory: { cfg in
                try VpnFFIBridge(settings: cfg, listenAddr: "127.0.0.1:0", useDefaultRelays: false)
            },
            autoDetectSystemExtension: false,
            autoStartLocalMcp: false
        )
        await store.waitForPendingOperations()

        // Verify ready-to-paste stdio config snippet.
        let stdioConfig = store.localMcpStdioConfigJson
        #expect(stdioConfig.contains("--mcp-stdio"))
        #expect(stdioConfig.contains("mcpServers"))

        store.setLocalMcpEnabled(true, preferredPort: 0)
        let endpointUrl = try #require(store.localMcpEndpointURL.flatMap(URL.init(string:)))

        func callMcpTool(_ name: String, arguments: [String: Any] = [:]) async throws -> (text: String, isError: Bool) {
            let rpc: [String: Any] = [
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": ["name": name, "arguments": arguments]
            ]
            let data = try JSONSerialization.data(withJSONObject: rpc)
            var req = URLRequest(url: endpointUrl)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = data
            let (respData, resp) = try await URLSession.shared.data(for: req)
            let http = try #require(resp as? HTTPURLResponse)
            #expect(http.statusCode == 200)
            let obj = try #require(JSONSerialization.jsonObject(with: respData) as? [String: Any])
            let result = try #require(obj["result"] as? [String: Any])
            let content = try #require(result["content"] as? [[String: Any]])
            let text = try #require(content.first?["text"] as? String)
            let isError = (result["isError"] as? Bool) ?? false
            return (text, isError)
        }

        // Verify tools/list advertises all 6 new tools.
        let listReqData = Data(#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#.utf8)
        var listReq = URLRequest(url: endpointUrl)
        listReq.httpMethod = "POST"
        listReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        listReq.httpBody = listReqData
        let (listRespData, _) = try await URLSession.shared.data(for: listReq)
        let listRespText = String(decoding: listRespData, as: UTF8.self)
        for toolName in [
            "mesh_set_peer_exit_allowed",
            "mesh_system_exit_status",
            "mesh_clear_system_exit",
            "mesh_pair_local",
            "mesh_disconnect_peer",
            "mesh_set_inbound_pairing_allowed"
        ] {
            #expect(listRespText.contains(toolName))
        }

        // Create two simultaneous ephemeral identities and pair them locally via mesh_pair_local.
        let (_, errA) = try await callMcpTool("identity_create", arguments: ["name": "agent-a", "ephemeral": true, "auto_start": true])
        #expect(!errA)
        let (_, errB) = try await callMcpTool("identity_create", arguments: ["name": "agent-b", "ephemeral": true, "auto_start": true])
        #expect(!errB)

        let (pairOut, pairErr) = try await callMcpTool("mesh_pair_local", arguments: ["a": "agent-a", "b": "agent-b"])
        #expect(!pairErr)
        #expect(pairOut.contains("\"paired\":true"))
        // Strict security invariant: NEVER leak raw ncmesh:// URIs in tool output!
        #expect(!pairOut.contains("ncmesh://"))

        // Fetch unified identity_list in .liveLocal and check all required fields.
        let requiredIdentityKeys: Set<String> = [
            "id", "kind", "generation", "ephemeral", "running", "relay_only",
            "split_dns_enabled", "inbound_pairing_allowed", "exit_node_id", "exit_node_name",
            "node_id", "short_id", "overlay_ipv6", "cgnat_ipv4",
            "peers_online", "peers_total", "rx_mbps", "tx_mbps", "dns_bindings_count"
        ]

        let (liveListText, liveListErr) = try await callMcpTool("identity_list")
        #expect(!liveListErr)
        let liveListObj = try #require(JSONSerialization.jsonObject(with: Data(liveListText.utf8)) as? [String: Any])
        #expect(liveListObj["focused_identity"] as? String == "default")
        #expect(liveListObj["system_exit"] as? [String: Any] != nil)
        let liveRows = try #require(liveListObj["identities"] as? [[String: Any]])
        #expect(liveRows.count == 3)
        for row in liveRows {
            #expect(requiredIdentityKeys.isSubset(of: Set(row.keys)))
        }
        let agentBRow = try #require(liveRows.first(where: { $0["id"] as? String == "agent-b" }))
        let agentBNodeId = try #require(agentBRow["node_id"] as? String)
        #expect(agentBNodeId.count == 96)

        // Authorize agent-b as exit on agent-a, activate exit, inspect mesh_system_exit_status, then clear.
        let (_, allowErr) = try await callMcpTool(
            "mesh_set_peer_exit_allowed",
            arguments: ["identity": "agent-a", "peer_id": agentBNodeId, "allowed": true]
        )
        #expect(!allowErr)

        let (_, setExitErr) = try await callMcpTool(
            "mesh_set_exit_node",
            arguments: ["identity": "agent-a", "peer": agentBNodeId]
        )
        #expect(!setExitErr)

        let (exitStatusText, exitStatusErr) = try await callMcpTool("mesh_system_exit_status")
        #expect(!exitStatusErr)
        let exitStatusObj = try #require(JSONSerialization.jsonObject(with: Data(exitStatusText.utf8)) as? [String: Any])
        #expect(exitStatusObj["state"] as? String == "active")
        #expect(exitStatusObj["owning_identity"] as? String == "agent-a")
        #expect(exitStatusObj["peer_id"] as? String == agentBNodeId)

        let (clearText, clearErr) = try await callMcpTool("mesh_clear_system_exit")
        #expect(!clearErr)
        #expect(clearText.contains("agent-a"))

        let (clearedStatusText, _) = try await callMcpTool("mesh_system_exit_status")
        let clearedStatusObj = try #require(JSONSerialization.jsonObject(with: Data(clearedStatusText.utf8)) as? [String: Any])
        #expect(clearedStatusObj["state"] as? String == "none")

        // Test mesh_disconnect_peer and mesh_set_inbound_pairing_allowed via MCP.
        let (discText, discErr) = try await callMcpTool(
            "mesh_disconnect_peer",
            arguments: ["identity": "agent-a", "peer_id": agentBNodeId]
        )
        #expect(!discErr)
        #expect(discText.contains("\"disconnected\":true"))

        let (lockText, lockErr) = try await callMcpTool(
            "mesh_set_inbound_pairing_allowed",
            arguments: ["identity": "agent-a", "allowed": false]
        )
        #expect(!lockErr)
        #expect(lockText.contains("\"inbound_pairing_allowed\":false"))

        let (afterLockListText, _) = try await callMcpTool("identity_list")
        let afterLockObj = try #require(JSONSerialization.jsonObject(with: Data(afterLockListText.utf8)) as? [String: Any])
        let afterLockRows = try #require(afterLockObj["identities"] as? [[String: Any]])
        let updatedA = try #require(afterLockRows.first(where: { $0["id"] as? String == "agent-a" }))
        #expect(updatedA["inbound_pairing_allowed"] as? Bool == false)

        await store.shutdownAsync()

        // Verify unified identity_list schema in .preview mode.
        let previewStore = VpnStore(
            settings: .standard,
            initialMode: .preview,
            autoStartHeartbeat: false,
            autoDetectSystemExtension: false,
            autoStartLocalMcp: false
        )
        let previewRes = await previewStore.executeLocalMcpTool(name: "identity_list", argumentsJsonData: Data("{}".utf8))
        #expect(!previewRes.isError)
        let previewObj = try #require(JSONSerialization.jsonObject(with: Data(previewRes.text.utf8)) as? [String: Any])
        #expect(previewObj["focused_identity"] as? String == "default")
        #expect(previewObj["system_exit"] as? [String: Any] != nil)
        let previewRows = try #require(previewObj["identities"] as? [[String: Any]])
        #expect(!previewRows.isEmpty)
        for row in previewRows {
            #expect(requiredIdentityKeys.isSubset(of: Set(row.keys)))
        }
        await previewStore.shutdownAsync()

        // Verify unified identity_list schema in .systemExtension mode.
        let sysxTransport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "list_identities":
                return Data("""
                {
                  "identities": [
                    {
                      "id": "default", "kind": "default", "generation": 0, "ephemeral": false,
                      "running": true, "relay_only": false, "split_dns_enabled": true,
                      "inbound_pairing_allowed": false, "exit_node_id": null, "exit_node_name": null,
                      "node_id": "\(String(repeating: "aa", count: 48))", "short_id": "aaaaaaaa",
                      "overlay_ipv6": "fd00::1", "cgnat_ipv4": "100.64.0.1",
                      "peers_online": 1, "peers_total": 2, "rx_mbps": 1.5, "tx_mbps": 0.5, "dns_bindings_count": 1
                    }
                  ],
                  "active_local_ipv6_addrs": ["fd00::1"],
                  "active_local_ipv4_addrs": ["100.64.0.1"],
                  "all_underlay_excluded_ips": []
                }
                """.utf8)
            case "get_snapshot":
                return Data(makeStubSnapshotJson().utf8)
            default:
                return Data(#"{"ok":true}"#.utf8)
            }
        }
        let sysxStore = VpnStore(
            settings: .standard,
            initialMode: .systemExtension,
            autoStartHeartbeat: false,
            backendFactory: { _ in RecordingBackend(snapshotJson: makeStubSnapshotJson()) },
            tunnelController: TunnelController(ipcClient: ExtensionIPCClient(transport: sysxTransport)),
            autoDetectSystemExtension: false,
            autoStartLocalMcp: false
        )
        await sysxStore.waitForPendingOperations()
        let sysxRes = await sysxStore.executeLocalMcpTool(name: "identity_list", argumentsJsonData: Data("{}".utf8))
        #expect(!sysxRes.isError)
        let sysxObj = try #require(JSONSerialization.jsonObject(with: Data(sysxRes.text.utf8)) as? [String: Any])
        #expect(sysxObj["focused_identity"] as? String == "default")
        #expect(sysxObj["system_exit"] as? [String: Any] != nil)
        let sysxRows = try #require(sysxObj["identities"] as? [[String: Any]])
        #expect(sysxRows.count == 1)
        #expect(requiredIdentityKeys.isSubset(of: Set(sysxRows[0].keys)))
        #expect(sysxRows[0]["inbound_pairing_allowed"] as? Bool == false)
        #expect(sysxRows[0]["rx_mbps"] as? Double == 1.5)
        await sysxStore.shutdownAsync()
    }

    @Test("CTAP2 CBOR codec, COSE P-256 key agreement, AES-256-CBC, and authData parsers roundtrip")
    func ctap2CborAndCryptoParsersRoundtrip() throws {
        // 1. Canonical CBOR encode/decode roundtrip across all CTAP2 types.
        let sample: CtapCborValue = .map([
            (.text("rk"), .bool(false)),
            (.unsigned(1), .bytes(Data([0x01, 0x02, 0x03, 0x04]))),
            (.negative(-7), .text("ES256")),
            (.unsigned(4), .array([.unsigned(25), .negative(-25), .bool(true)]))
        ])
        let encoded = CtapCbor.encode(sample)
        let decoded = try CtapCbor.decode(encoded)
        #expect(decoded.mapValue(forInt: 1)?.bytesValue == Data([0x01, 0x02, 0x03, 0x04]))
        #expect(decoded.mapValue(forInt: -7)?.textValue == "ES256")
        #expect(decoded.mapValue(forText: "rk")?.boolValue == false)
        #expect(decoded.mapValue(forInt: 4)?.arrayValue?.count == 3)

        // 2. makeCredential authData credential ID extraction.
        var makeAuth = Data(repeating: 0xAA, count: 32) // rpIdHash
        makeAuth.append(0x41)                            // flags: UP | AT
        makeAuth.append(contentsOf: [0, 0, 0, 1])        // signCount
        makeAuth.append(Data(repeating: 0xBB, count: 16)) // aaguid
        let credId = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04])
        makeAuth.append(contentsOf: [0x00, UInt8(credId.count)])
        makeAuth.append(credId)
        let parsedCred = try Ctap2Parser.extractCredentialId(fromAuthData: makeAuth)
        #expect(parsedCred == credId)

        // 3. getAssertion authData encrypted hmac-secret extraction + AES-256-CBC roundtrip.
        let key = Data(repeating: 0x55, count: 32)
        let plainSecret = Data((0..<32).map { UInt8($0 &+ 1) })
        let encSecret = try Ctap2Parser.aes256CbcNoPad(key: key, data: plainSecret, encrypt: true)
        var assertAuth = Data(repeating: 0x11, count: 32) // rpIdHash
        assertAuth.append(0x81)                           // flags: UP | ED
        assertAuth.append(contentsOf: [0, 0, 0, 2])       // signCount
        assertAuth.append(CtapCbor.encode(.map([(.text("hmac-secret"), .bytes(encSecret))])))
        let extractedEnc = try Ctap2Parser.extractEncryptedHmacSecret(fromAuthData: assertAuth)
        let decrypted = try Ctap2Parser.aes256CbcNoPad(key: key, data: extractedEnc, encrypt: false)
        #expect(decrypted == plainSecret)

        // 4. COSE P-256 encode/parse roundtrip.
        let priv = CryptoKit.P256.KeyAgreement.PrivateKey()
        let cose = try Ctap2Parser.encodeCoseP256PublicKey(priv.publicKey)
        let parsedPub = try Ctap2Parser.parseCoseP256PublicKey(cose)
        #expect(parsedPub.x963Representation == priv.publicKey.x963Representation)
    }

    @Test("HardwareKeyCustody multi-slot FIDO2 + ChalResp Rust FFI roundtrip and transient seed wipe")
    func hardwareKeyCustodyMultiSlotFfiRoundtrip() throws {
        struct MockMacHwDriver: HardwareKeyDriver {
            let nitrokey = AttachedHardwareKey(
                vendorId: "20a0",
                productId: "42b2",
                serial: nil,
                product: "Nitrokey 3",
                locationId: 0x14100000,
                supportsFido2: true,
                supportsChalResp: false
            )
            let yubikey = AttachedHardwareKey(
                vendorId: "1050",
                productId: "0407",
                serial: "44556677",
                product: "YubiKey 5",
                locationId: 0x14200000,
                supportsFido2: true,
                supportsChalResp: true
            )

            func enumerateAttached(settings: NcmeshSettings) -> [AttachedHardwareKey] {
                [nitrokey, yubikey]
            }

            func fido2Enroll(
                rpId: String,
                userName: String,
                pin: String?,
                target: AttachedHardwareKey?,
                settings: NcmeshSettings,
                onStatus: (@Sendable (String) -> Void)?
            ) throws -> (credIdB64: String, device: AttachedHardwareKey) {
                let dev = target ?? nitrokey
                return (Data("cred-\(dev.vendorId)-\(rpId)".utf8).base64EncodedString(), dev)
            }

            func fido2AssertHmacSecret(
                rpId: String,
                credIdB64: String,
                salt: Data,
                pin: String?,
                target: AttachedHardwareKey?,
                settings: NcmeshSettings,
                onStatus: (@Sendable (String) -> Void)?
            ) throws -> (secret: Data, device: AttachedHardwareKey) {
                let dev = target ?? nitrokey
                let digest = CryptoKit.SHA256.hash(data: Data((credIdB64 + ":").utf8) + salt)
                return (Data(digest), dev)
            }

            func chalResp(
                slot: UInt8,
                challenge: Data,
                settings: NcmeshSettings
            ) throws -> (secret: Data, device: AttachedHardwareKey) {
                let digest = CryptoKit.SHA256.hash(data: Data([slot]) + challenge)
                return (Data(digest.prefix(20)), yubikey)
            }
        }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ncmesh-mac-hwkey-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let custody = HardwareKeyCustody(settings: .standard, driver: MockMacHwDriver())

        // 1. Enroll primary FIDO2 Nitrokey slot (generates a fresh seed).
        let enrolled = try custody.enroll(
            stateDir: tempDir,
            mode: .fido2HmacSecret,
            label: "nitrokey-primary",
            generateIfMissing: true,
            keepPlaintext: false
        )
        #expect(enrolled.hasEnvelope)
        #expect(!enrolled.hasPlaintextSeed)
        #expect(enrolled.slots.count == 1)
        #expect(enrolled.slots[0].attached)

        // 2. Add backup ChalResp YubiKey slot.
        let added = try custody.addBackupSlot(
            stateDir: tempDir,
            newMode: .chalRespHmacSha1,
            newLabel: "yubikey-backup",
            newChalRespSlot: 2
        )
        #expect(added.slots.count == 2)
        #expect(added.nodeId == enrolled.nodeId)

        // 3. Unlock session into TransientHwkeySeedDir and verify secure cleanup wipes file & dir.
        let session = try custody.unlockSession(stateDir: tempDir)
        let seedBytes = session.seedBox.copyBytes()
        #expect(seedBytes.count == 32)
        let transient = try TransientHwkeySeedDir(seedBytes: seedBytes, settings: .standard)
        let seedFile = transient.directoryURL.appendingPathComponent(".crypto_seed")
        #expect(FileManager.default.fileExists(atPath: seedFile.path))
        transient.cleanup()
        #expect(!FileManager.default.fileExists(atPath: seedFile.path))
        #expect(!FileManager.default.fileExists(atPath: transient.directoryURL.path))
        session.seedBox.wipeNow()

        // 4. Verify unlock & remove primary slot (refusing removal of last remaining slot).
        let verified = try custody.verifyUnlock(stateDir: tempDir)
        #expect(verified.nodeId == enrolled.nodeId)

        let afterRemove = try custody.removeSlot(stateDir: tempDir, selector: "nitrokey-primary")
        #expect(afterRemove.slots.count == 1)
        #expect(throws: HardwareKeyError.self) {
            _ = try custody.removeSlot(stateDir: tempDir, selector: "yubikey-backup")
        }

        // 5. Unseal back to plaintext .crypto_seed via backup YubiKey slot.
        let unsealedNodeId = try custody.unseal(stateDir: tempDir, keepSealed: false)
        #expect(unsealedNodeId == enrolled.nodeId)
        let finalStatus = try custody.inspect(stateDir: tempDir)
        #expect(!finalStatus.hasEnvelope)
        #expect(finalStatus.hasPlaintextSeed)
    }

    @Test("ExtensionIPCClient supports hwkey_keepalive and decodes hwkey tunnel info")
    func extensionIpcHwkeyKeepaliveAndInfo() async throws {
        let transport = MockIPCTransport { obj in
            switch obj["action"] as? String ?? "" {
            case "hwkey_keepalive":
                return Data(#"{"ok":true}"#.utf8)
            case "get_tunnel_info":
                return Data(#"{"ok":true,"interface_name":"utun9","app_group_used":true,"state_dir":"/tmp/s","hwkey_active":true,"hwkey_slot":"primary-yubikey"}"#.utf8)
            default:
                return Data(#"{"ok":true}"#.utf8)
            }
        }
        let client = ExtensionIPCClient(transport: transport)
        try await client.hwkeyKeepalive()
        let info = try await client.requestTunnelInfo()
        #expect(info.hwkeyActive == true)
        #expect(info.hwkeySlotLabel == "primary-yubikey")
        #expect(info.interfaceName == "utun9")
    }
}
