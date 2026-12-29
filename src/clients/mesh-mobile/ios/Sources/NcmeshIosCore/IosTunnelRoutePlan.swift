import Foundation
@preconcurrency import NetworkExtension

public struct IosCidrRoute: Sendable, Equatable, Hashable {
    public let address: String
    public let prefixLength: Int
    public let isIpv6: Bool

    public init(address: String, prefixLength: Int, isIpv6: Bool) {
        self.address = address
        self.prefixLength = prefixLength
        self.isIpv6 = isIpv6
    }

    public var cidrString: String { "\(address)/\(prefixLength)" }

    public var ipv4SubnetMask: String {
        guard !isIpv6 else { return "" }
        let mask: UInt32 = prefixLength == 0 ? 0 : (~UInt32(0) << (32 - prefixLength))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }
}

public struct IosTunnelPlan: Sendable, Equatable {
    public let mtu: Int
    public let ipv6Addresses: [String]
    public let ipv6PrefixLength: Int
    public let ipv4Addresses: [String]
    public let ipv4SubnetMask: String
    public let includedIpv6Routes: [IosCidrRoute]
    public let excludedIpv6Routes: [IosCidrRoute]
    public let includedIpv4Routes: [IosCidrRoute]
    public let excludedIpv4Routes: [IosCidrRoute]
    public let dnsServers: [String]
    public let matchDomains: [String]
    public let exitNodeActive: Bool

    public func configFingerprint() -> String {
        [
            "mtu=\(mtu)",
            "v6=\(ipv6Addresses.joined(separator: ","))/\(ipv6PrefixLength)",
            "v4=\(ipv4Addresses.joined(separator: ","))/\(ipv4SubnetMask)",
            "inc6=\(includedIpv6Routes.map(\.cidrString).joined(separator: ","))",
            "exc6=\(excludedIpv6Routes.map(\.cidrString).joined(separator: ","))",
            "inc4=\(includedIpv4Routes.map(\.cidrString).joined(separator: ","))",
            "exc4=\(excludedIpv4Routes.map(\.cidrString).joined(separator: ","))",
            "dns=\(dnsServers.joined(separator: ","))",
            "match=\(matchDomains.joined(separator: ","))",
            "exit=\(exitNodeActive)",
        ].joined(separator: "|")
    }

    public func buildNetworkSettings(settings: NcmeshIosSettings = .standard) -> NEPacketTunnelNetworkSettings {
        let net = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: settings.tunnel.serverAddressPlaceholder)
        net.mtu = NSNumber(value: mtu)

        if !ipv6Addresses.isEmpty {
            let v6 = NEIPv6Settings(
                addresses: ipv6Addresses,
                networkPrefixLengths: ipv6Addresses.map { _ in NSNumber(value: ipv6PrefixLength) }
            )
            v6.includedRoutes = includedIpv6Routes.map {
                NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength))
            }
            v6.excludedRoutes = excludedIpv6Routes.map {
                NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength))
            }
            net.ipv6Settings = v6
        }

        if !ipv4Addresses.isEmpty {
            let v4 = NEIPv4Settings(
                addresses: ipv4Addresses,
                subnetMasks: ipv4Addresses.map { _ in ipv4SubnetMask }
            )
            v4.includedRoutes = includedIpv4Routes.map {
                NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.ipv4SubnetMask)
            }
            v4.excludedRoutes = excludedIpv4Routes.map {
                NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.ipv4SubnetMask)
            }
            net.ipv4Settings = v4
        }

        if !dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: dnsServers)
            dns.matchDomains = matchDomains
            net.dnsSettings = dns
        }

        return net
    }
}

public enum IosTunnelRoutePlan {
    public static func parseCidr(_ raw: String) -> IosCidrRoute? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let slash = trimmed.firstIndex(of: "/") else { return nil }
        let addr = String(trimmed[..<slash]).trimmingCharacters(in: .whitespaces)
        let prefixStr = String(trimmed[trimmed.index(after: slash)...]).trimmingCharacters(in: .whitespaces)
        guard let prefix = Int(prefixStr) else { return nil }
        let isV6 = addr.contains(":")
        if isV6 {
            guard prefix >= 0, prefix <= 128, addr.count >= 2 else { return nil }
        } else {
            guard prefix >= 0, prefix <= 32, isValidIpv4(addr) else { return nil }
        }
        return IosCidrRoute(address: addr, prefixLength: prefix, isIpv6: isV6)
    }

    public static func buildPlan(
        snapshot: VpnSnapshot,
        settings: NcmeshIosSettings = .standard
    ) -> IosTunnelPlan {
        let mtu = snapshot.mtu >= 1280 ? snapshot.mtu : settings.tunnel.mtu
        let v6Prefix = parseCidr(snapshot.overlayIpv6Prefix) ?? IosCidrRoute(address: "fd00::", prefixLength: 16, isIpv6: true)
        let v4Prefix = parseCidr(snapshot.cgnatIpv4Prefix)

        let rawV6 = snapshot.activeLocalIpv6Addrs.isEmpty
            ? (snapshot.local.overlayIpv6.isEmpty ? [] : [snapshot.local.overlayIpv6])
            : snapshot.activeLocalIpv6Addrs
        let v6Addrs = deduplicated(rawV6.filter { $0.contains(":") })

        let v4Addrs: [String]
        if snapshot.cgnatIpv4 {
            let rawV4 = snapshot.activeLocalIpv4Addrs.isEmpty
                ? (snapshot.local.cgnatIpv4.isEmpty ? [] : [snapshot.local.cgnatIpv4])
                : snapshot.activeLocalIpv4Addrs
            v4Addrs = deduplicated(rawV4.filter { isValidIpv4($0) })
        } else {
            v4Addrs = []
        }

        let exitActive = !(snapshot.exitNodeId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

        var inc6 = [v6Prefix]
        var inc4: [IosCidrRoute] = []
        if !v4Addrs.isEmpty, let v4Prefix {
            inc4.append(v4Prefix)
        }

        var exc6: [IosCidrRoute] = []
        var exc4: [IosCidrRoute] = []
        if exitActive {
            inc6.append(IosCidrRoute(address: "::", prefixLength: 0, isIpv6: true))
            if !v4Addrs.isEmpty {
                inc4.append(IosCidrRoute(address: "0.0.0.0", prefixLength: 0, isIpv6: false))
            }
            for ip in deduplicated(snapshot.underlayExcludedIps) {
                if ip.contains(":") {
                    exc6.append(IosCidrRoute(address: ip, prefixLength: 128, isIpv6: true))
                } else if isValidIpv4(ip), !v4Addrs.isEmpty {
                    exc4.append(IosCidrRoute(address: ip, prefixLength: 32, isIpv6: false))
                }
            }
        }

        var dnsServers: [String] = []
        var matchDomains: [String] = []
        if snapshot.splitDns {
            if snapshot.overlayIpv6Dns.contains(":") {
                dnsServers.append(snapshot.overlayIpv6Dns)
            }
            if !v4Addrs.isEmpty, let v4Dns = snapshot.cgnatIpv4Dns, isValidIpv4(v4Dns) {
                dnsServers.append(v4Dns)
            }
            if !dnsServers.isEmpty {
                matchDomains = [settings.tunnel.splitDnsDomain]
            }
        }

        let v4Mask = v4Prefix?.ipv4SubnetMask ?? "255.255.255.255"

        return IosTunnelPlan(
            mtu: mtu,
            ipv6Addresses: v6Addrs,
            ipv6PrefixLength: v6Prefix.prefixLength,
            ipv4Addresses: v4Addrs,
            ipv4SubnetMask: v4Mask,
            includedIpv6Routes: inc6,
            excludedIpv6Routes: exc6,
            includedIpv4Routes: inc4,
            excludedIpv4Routes: exc4,
            dnsServers: dnsServers,
            matchDomains: matchDomains,
            exitNodeActive: exitActive
        )
    }

    public static func isValidIpv4(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard let val = Int(part), val >= 0, val <= 255 else { return false }
            return String(val) == part
        }
    }

    private static func deduplicated(_ items: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for raw in items {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, seen.insert(trimmed).inserted {
                out.append(trimmed)
            }
        }
        return out
    }
}
