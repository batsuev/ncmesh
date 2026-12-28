package dev.normacore.ncmesh.service

import dev.normacore.ncmesh.model.VpnSnapshot
import dev.normacore.ncmesh.settings.NcmeshSettings

data class CidrSpec(
    val address: String,
    val prefixLength: Int,
    val isIpv6: Boolean,
) {
    fun toCidrString(): String = "$address/$prefixLength"
}

data class HostRouteEntry(
    val ifaceName: String,
    val cidr: String,
)

/**
 * Pure-Kotlin plan translated directly into Android VpnService.Builder calls.
 * Deterministic and JVM-unit-testable without requiring an Android emulator.
 */
data class AndroidTunnelPlan(
    val mtu: Int,
    val ipv6Addresses: List<CidrSpec>,
    val ipv4Addresses: List<CidrSpec>,
    val routes: List<CidrSpec>,
    val dnsServers: List<String>,
    val searchDomains: List<String>,
    val disallowedPackages: List<String>,
    val exitNodeActive: Boolean,
) {
    /** Stable key so NcmeshVpnService only rebuilds the TUN fd when L3 config actually changes. */
    fun configFingerprint(): String = buildString {
        append("mtu=").append(mtu)
        append("|v6=").append(ipv6Addresses.joinToString(",") { it.toCidrString() })
        append("|v4=").append(ipv4Addresses.joinToString(",") { it.toCidrString() })
        append("|routes=").append(routes.joinToString(",") { it.toCidrString() })
        append("|dns=").append(dnsServers.joinToString(","))
        append("|search=").append(searchDomains.joinToString(","))
        append("|excl=").append(disallowedPackages.joinToString(","))
        append("|exit=").append(exitNodeActive)
    }
}

object AndroidRoutePlan {
    fun parseCidr(raw: String): CidrSpec? {
        val trimmed = raw.trim()
        val slash = trimmed.indexOf('/')
        if (slash <= 0 || slash >= trimmed.lastIndex) return null
        val addr = trimmed.substring(0, slash).trim()
        val prefix = trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
        val isV6 = addr.contains(':')
        val maxPrefix = if (isV6) 128 else 32
        if (prefix !in 0..maxPrefix) return null
        if (!isV6 && !isValidIpv4Literal(addr)) return null
        if (isV6 && addr.length < 2) return null
        return CidrSpec(address = addr, prefixLength = prefix, isIpv6 = isV6)
    }

    /**
     * Builds the VpnService.Builder L3 configuration for a live VpnSnapshot.
     *
     * Key invariants:
     * 1. Always excludes [appPackageName] via addDisallowedApplication so ncmesh underlay UDP/TCP
     *    sockets never loop back into the Android TUN (even under Exit Node ::/0 + 0.0.0.0/0).
     * 2. Uses host-prefix /128 and /32 interface addresses so simultaneous multi-identity local
     *    IPs never conflict on the single Android TUN, paired with narrow overlay routes.
     * 3. Under Exit Node mode, adds 0.0.0.0/0 only when IPv4 is active on the hub.
     * 4. When Split DNS is enabled, orders local *.mesh DNS first (fd00::53 / 100.64.0.53),
     *    followed by underlay DNS servers so non-.mesh REFUSED replies fall through immediately.
     */
    fun buildTunnelPlan(
        snapshot: VpnSnapshot,
        appPackageName: String,
        underlayDnsServers: List<String> = emptyList(),
        settings: NcmeshSettings = NcmeshSettings.Standard,
    ): AndroidTunnelPlan {
        val mtu = snapshot.mtu.takeIf { it >= 1280 } ?: settings.tunnel.mtu

        val v6List = (snapshot.activeLocalIpv6Addrs.ifEmpty {
            listOfNotNull(snapshot.local.overlayIpv6.takeIf { it.isNotBlank() })
        }).map { it.trim() }
            .filter { it.contains(':') }
            .distinct()
            .map { CidrSpec(address = it, prefixLength = 128, isIpv6 = true) }

        val v4List = if (snapshot.cgnatIpv4) {
            (snapshot.activeLocalIpv4Addrs.ifEmpty {
                listOfNotNull(snapshot.local.cgnatIpv4.takeIf { it.isNotBlank() })
            }).map { it.trim() }
                .filter { isValidIpv4Literal(it) }
                .distinct()
                .map { CidrSpec(address = it, prefixLength = 32, isIpv6 = false) }
        } else {
            emptyList()
        }

        val exitActive = !snapshot.exitNodeId.isNullOrBlank()
        val routes = LinkedHashSet<CidrSpec>()

        parseCidr(snapshot.overlayIpv6Prefix)?.takeIf { it.isIpv6 }?.let { routes.add(it) }
        if (v4List.isNotEmpty()) {
            parseCidr(snapshot.cgnatIpv4Prefix)?.takeIf { !it.isIpv6 }?.let { routes.add(it) }
        }

        if (exitActive) {
            routes.add(CidrSpec(address = "::", prefixLength = 0, isIpv6 = true))
            if (v4List.isNotEmpty()) {
                routes.add(CidrSpec(address = "0.0.0.0", prefixLength = 0, isIpv6 = false))
            }
        }

        val dnsServers = LinkedHashSet<String>()
        val searchDomains = mutableListOf<String>()
        if (snapshot.splitDns) {
            val v6Dns = snapshot.overlayIpv6Dns.trim()
            if (v6Dns.contains(':')) {
                dnsServers.add(v6Dns)
            }
            if (v4List.isNotEmpty()) {
                val v4Dns = snapshot.cgnatIpv4Dns?.trim().orEmpty()
                if (isValidIpv4Literal(v4Dns)) {
                    dnsServers.add(v4Dns)
                }
            }
            // Append underlay DNS servers after local *.mesh DNS so non-.mesh REFUSED replies
            // immediately fall through on Android netd without stalling normal internet DNS.
            for (rawDns in underlayDnsServers) {
                val cleaned = rawDns.trim()
                if (cleaned.isEmpty()) continue
                if (cleaned.contains(':') || (v4List.isNotEmpty() && isValidIpv4Literal(cleaned))) {
                    dnsServers.add(cleaned)
                }
            }
            searchDomains.add(settings.tunnel.splitDnsDomain)
        }

        val disallowed = if (appPackageName.isNotBlank()) listOf(appPackageName.trim()) else emptyList()

        return AndroidTunnelPlan(
            mtu = mtu,
            ipv6Addresses = v6List,
            ipv4Addresses = v4List,
            routes = routes.toList(),
            dnsServers = dnsServers.toList(),
            searchDomains = searchDomains,
            disallowedPackages = disallowed,
            exitNodeActive = exitActive,
        )
    }

    /**
     * Formats Android ConnectivityManager LinkProperties entries into the canonical
     * "<iface>\t<cidr>\n" handoff format accepted by ncmesh_vpn_create_with_host_routes,
     * excluding self-TUN and loopback interfaces and capping the output deterministically.
     */
    fun formatHostRouteHandoff(
        entries: List<HostRouteEntry>,
        settings: NcmeshSettings = NcmeshSettings.Standard,
    ): String {
        val prefixes = settings.tunnel.selfInterfacePrefixes
        val cap = settings.tunnel.hostRouteHandoffMaxEntries
        val seen = LinkedHashSet<String>()
        val out = StringBuilder()

        for (entry in entries) {
            if (seen.size >= cap) break
            val iface = entry.ifaceName.trim().replace('\t', '_').replace('\n', '_')
            val cidr = parseCidr(entry.cidr) ?: continue
            if (iface.isEmpty()) continue
            if (prefixes.any { iface.startsWith(it, ignoreCase = true) }) continue
            if (cidr.prefixLength == 0) continue

            val line = "$iface\t${cidr.toCidrString()}"
            if (seen.add(line)) {
                out.append(line).append('\n')
            }
        }
        return out.toString()
    }

    fun isValidIpv4Literal(text: String): Boolean {
        val parts = text.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            val v = part.toIntOrNull()
            v != null && v in 0..255 && part == v.toString()
        }
    }
}
