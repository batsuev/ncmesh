package dev.normacore.ncmesh

import dev.normacore.ncmesh.model.LocalIdentityModel
import dev.normacore.ncmesh.model.VpnSnapshot
import dev.normacore.ncmesh.service.AndroidRoutePlan
import dev.normacore.ncmesh.service.HostRouteEntry
import dev.normacore.ncmesh.settings.NcmeshSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidRoutePlanTest {
    @Test
    fun meshOnlyPlanUsesNarrowOverlayRoutesAndExcludesSelfPackage() {
        val snap = VpnSnapshot(
            running = true,
            splitDns = true,
            cgnatIpv4 = true,
            overlayIpv6Prefix = "fd00::/16",
            cgnatIpv4Prefix = "100.64.0.0/10",
            overlayIpv6Dns = "fd00::53",
            cgnatIpv4Dns = "100.64.0.53",
            local = LocalIdentityModel(
                overlayIpv6 = "fd00::1234",
                cgnatIpv4 = "100.64.1.2",
            ),
            activeLocalIpv6Addrs = listOf("fd00::1234", "fd00::5678"),
            activeLocalIpv4Addrs = listOf("100.64.1.2", "100.64.2.3"),
        )

        val plan = AndroidRoutePlan.buildTunnelPlan(
            snapshot = snap,
            appPackageName = "dev.normacore.ncmesh",
            underlayDnsServers = listOf("1.1.1.1", "2606:4700:4700::1111"),
        )

        assertEquals(1280, plan.mtu)
        assertFalse(plan.exitNodeActive)
        assertEquals(listOf("fd00::1234/128", "fd00::5678/128"), plan.ipv6Addresses.map { it.toCidrString() })
        assertEquals(listOf("100.64.1.2/32", "100.64.2.3/32"), plan.ipv4Addresses.map { it.toCidrString() })
        assertEquals(listOf("fd00::/16", "100.64.0.0/10"), plan.routes.map { it.toCidrString() })
        assertEquals(
            listOf("fd00::53", "100.64.0.53", "1.1.1.1", "2606:4700:4700::1111"),
            plan.dnsServers,
        )
        assertEquals(listOf("mesh"), plan.searchDomains)
        assertEquals(listOf("dev.normacore.ncmesh"), plan.disallowedPackages)
    }

    @Test
    fun exitNodePlanAddsDefaultRoutesAndRespectsIpv4DisabledGuard() {
        val snapNoV4 = VpnSnapshot(
            running = true,
            splitDns = true,
            cgnatIpv4 = false,
            exitNodeId = "peer-exit-01",
            overlayIpv6Prefix = "fd6e::/16",
            overlayIpv6Dns = "fd6e::53",
            cgnatIpv4Dns = "198.18.0.53",
            local = LocalIdentityModel(
                overlayIpv6 = "fd6e::42",
                cgnatIpv4 = "198.18.0.2",
            ),
        )

        val planNoV4 = AndroidRoutePlan.buildTunnelPlan(
            snapshot = snapNoV4,
            appPackageName = "dev.normacore.ncmesh",
            underlayDnsServers = listOf("8.8.8.8", "2001:4860:4860::8888"),
        )

        assertTrue(planNoV4.exitNodeActive)
        assertTrue(planNoV4.ipv4Addresses.isEmpty())
        assertEquals(listOf("fd6e::/16", "::/0"), planNoV4.routes.map { it.toCidrString() })
        // IPv4 DNS servers must be omitted when CGNAT IPv4 is disabled.
        assertEquals(listOf("fd6e::53", "2001:4860:4860::8888"), planNoV4.dnsServers)

        val snapWithV4 = snapNoV4.copy(
            cgnatIpv4 = true,
            cgnatIpv4Prefix = "198.18.0.0/15",
        )
        val planWithV4 = AndroidRoutePlan.buildTunnelPlan(
            snapshot = snapWithV4,
            appPackageName = "dev.normacore.ncmesh",
        )
        assertEquals(
            listOf("fd6e::/16", "198.18.0.0/15", "::/0", "0.0.0.0/0"),
            planWithV4.routes.map { it.toCidrString() },
        )
        assertNotEquals(planNoV4.configFingerprint(), planWithV4.configFingerprint())
    }

    @Test
    fun hostRouteHandoffExcludesSelfTunLoopbackDefaultsAndCapsEntries() {
        val tinySettings = NcmeshSettings(
            tunnel = NcmeshSettings.TunnelSettings(hostRouteHandoffMaxEntries = 2),
        )
        val handoff = AndroidRoutePlan.formatHostRouteHandoff(
            entries = listOf(
                HostRouteEntry("tun0", "fd00::/16"),
                HostRouteEntry("lo", "127.0.0.0/8"),
                HostRouteEntry("wlan0", "0.0.0.0/0"),
                HostRouteEntry("wlan0", "192.168.1.0/24"),
                HostRouteEntry("wlan0", "192.168.1.0/24"),
                HostRouteEntry("rmnet0", "100.64.0.0/10"),
                HostRouteEntry("rmnet0", "10.0.0.0/8"),
            ),
            settings = tinySettings,
        )

        assertEquals("wlan0\t192.168.1.0/24\nrmnet0\t100.64.0.0/10\n", handoff)
    }
}
