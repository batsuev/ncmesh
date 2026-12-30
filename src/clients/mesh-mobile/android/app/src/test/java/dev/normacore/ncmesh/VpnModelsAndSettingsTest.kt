package dev.normacore.ncmesh

import dev.normacore.ncmesh.model.ExportBackupResult
import dev.normacore.ncmesh.model.HubIdentitiesSnapshot
import dev.normacore.ncmesh.model.ImportBackupResult
import dev.normacore.ncmesh.model.NcmeshJson
import dev.normacore.ncmesh.model.UriPreviewModel
import dev.normacore.ncmesh.model.VpnSnapshot
import dev.normacore.ncmesh.settings.NcmeshSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnModelsAndSettingsTest {
    @Test
    fun decodesRealVpnCoreSnapshotJsonContract() {
        val raw = """
            {
              "running": true,
              "relay_only": true,
              "community_relays_enabled": true,
              "split_dns_enabled": true,
              "cgnat_ipv4_enabled": true,
              "inbound_pairing_allowed": false,
              "exit_node_id": "abcd1234",
              "mtu": 1280,
              "overlay_ipv6_prefix": "fd00::/16",
              "cgnat_ipv4_prefix": "100.64.0.0/10",
              "overlay_ipv6_dns": "fd00::53",
              "cgnat_ipv4_dns": "100.64.0.53",
              "address_space_probe_source": "getifaddrs + host handoff (2 routes)",
              "active_local_ipv6_addrs": ["fd00::1"],
              "active_local_ipv4_addrs": ["100.64.0.1"],
              "local": {
                "node_id": "0123456789abcdef",
                "short_id": "01234567",
                "name": "android-pixel",
                "fqdn": "android-pixel.mesh",
                "overlay_ipv6": "fd00::1",
                "cgnat_ipv4": "100.64.0.1"
              },
              "metrics": {
                "peers_online": 1,
                "peers_total": 2,
                "dns_queries_answered": 7
              },
              "peers": [
                {
                  "id": "abcd1234",
                  "short_id": "abcd",
                  "name": "exit-box",
                  "fqdn": "exit-box.mesh",
                  "overlay_ipv6": "fd00::2",
                  "cgnat_ipv4": "100.64.0.2",
                  "can_exit": true,
                  "is_active_exit": true,
                  "status": "online",
                  "transport_kind": "direct",
                  "transport_label": "Direct UDP",
                  "rtt_ms": 14
                }
              ],
              "future_unseen_field": {"ignored": true}
            }
        """.trimIndent()

        val snap = NcmeshJson.decodeFromString(VpnSnapshot.serializer(), raw)
        assertTrue(snap.running)
        assertTrue(snap.relayOnly)
        assertTrue(snap.communityRelaysEnabled)
        assertTrue(snap.splitDns)
        assertTrue(snap.cgnatIpv4)
        assertFalse(snap.inboundPairingAllowed)
        assertEquals("android-pixel.mesh", snap.local.fqdn)
        assertEquals(7L, snap.metrics.dnsQueriesAnswered)
        assertEquals(1, snap.peers.size)
        assertEquals("14 ms", snap.peers[0].rttDisplay)
    }

    @Test
    fun decodesIdentitiesUriPreviewAndBackupPayloads() {
        val ids = NcmeshJson.decodeFromString(
            HubIdentitiesSnapshot.serializer(),
            """{"identities":[{"id":"default","kind":"default","running":true,"peers_online":1,"peers_total":3}],"active_local_ipv6_addrs":["fd00::1"]}""",
        )
        assertEquals(1, ids.identities.size)
        assertEquals("1/3 peers", ids.identities[0].peersSummary)

        val preview = NcmeshJson.decodeFromString(
            UriPreviewModel.serializer(),
            """{"valid":true,"short_id":"1234abcd","is_permanent_private":true,"has_query_params":true,"redacted_uri":"ncmesh://priv_<redacted>?<redacted>"}""",
        )
        assertTrue(preview.valid)
        assertTrue(preview.isPermanentPrivate)
        assertTrue(preview.hasQueryParams)
        assertFalse(preview.redactedUri!!.contains("topsecret"))

        val exported = NcmeshJson.decodeFromString(
            ExportBackupResult.serializer(),
            """{"ok":true,"short_id":"1234abcd","peer_files":2,"armored":"-----BEGIN NCMESH ENCRYPTED IDENTITY-----"}""",
        )
        assertTrue(exported.ok)
        assertEquals(2, exported.peerFiles)

        val imported = NcmeshJson.decodeFromString(
            ImportBackupResult.serializer(),
            """{"ok":false,"error":"invalid passphrase"}""",
        )
        assertFalse(imported.ok)
        assertEquals("invalid passphrase", imported.error)
    }

    @Test
    fun enforcesCentralizedSettingsInvariants() {
        val std = NcmeshSettings.Standard
        assertEquals(1280, std.tunnel.mtu)
        assertTrue(std.ui.minFontSp >= 12f)
        assertTrue(std.security.minBackupPassphraseBytes >= 8)
        assertTrue(std.tunnel.tunMaxPacketBytes >= std.tunnel.mtu)
    }
}
