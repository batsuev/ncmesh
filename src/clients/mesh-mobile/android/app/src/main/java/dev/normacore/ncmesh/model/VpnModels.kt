package dev.normacore.ncmesh.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

val NcmeshJson: Json = Json {
    ignoreUnknownKeys = true
    coerceInputValues = true
    isLenient = true
}

enum class RuntimeMode(val label: String) {
    ANDROID_VPN_SERVICE("Android VpnService"),
    LOCAL_MESH("Local Mesh (In-Process)"),
}

enum class MainTab(val label: String) {
    PEERS("Peers"),
    RELAYS("Relays"),
    PAIR_SHARE("Pair"),
    IDENTITIES("IDs"),
    EVENTS("Events"),
    TUNNEL_SECURITY("Tunnel"),
}

data class TunStats(
    val rxPackets: Long = 0L,
    val txPackets: Long = 0L,
    val writeErrors: Long = 0L,
)

@Serializable
data class VpnSnapshot(
    @SerialName("running") val running: Boolean = false,
    @SerialName("relay_only") val relayOnly: Boolean = false,
    @SerialName("community_relays_enabled") val communityRelaysEnabled: Boolean = false,
    @SerialName("split_dns_enabled") val splitDns: Boolean = true,
    @SerialName("cgnat_ipv4_enabled") val cgnatIpv4: Boolean = true,
    @SerialName("inbound_pairing_allowed") val inboundPairingAllowed: Boolean = true,
    @SerialName("exit_server") val exitServer: Boolean = false,
    @SerialName("exit_node_id") val exitNodeId: String? = null,
    @SerialName("uptime_sec") val uptimeSec: Long = 0L,
    @SerialName("mtu") val mtu: Int = 1280,
    @SerialName("overlay_ipv6_prefix") val overlayIpv6Prefix: String = "fd00::/16",
    @SerialName("cgnat_ipv4_prefix") val cgnatIpv4Prefix: String = "100.64.0.0/10",
    @SerialName("overlay_ipv6_dns") val overlayIpv6Dns: String = "fd00::53",
    @SerialName("cgnat_ipv4_dns") val cgnatIpv4Dns: String? = null,
    @SerialName("overlay_ipv6_shifted") val overlayIpv6Shifted: Boolean = false,
    @SerialName("overlay_ipv6_shift_reason") val overlayIpv6ShiftReason: String? = null,
    @SerialName("cgnat_ipv4_shifted") val cgnatIpv4Shifted: Boolean = false,
    @SerialName("cgnat_ipv4_shift_reason") val cgnatIpv4ShiftReason: String? = null,
    @SerialName("address_space_probe_source") val addressSpaceProbeSource: String = "",
    @SerialName("address_space_conflicts") val addressSpaceConflicts: List<String> = emptyList(),
    @SerialName("underlay_excluded_ips") val underlayExcludedIps: List<String> = emptyList(),
    @SerialName("active_local_ipv6_addrs") val activeLocalIpv6Addrs: List<String> = emptyList(),
    @SerialName("active_local_ipv4_addrs") val activeLocalIpv4Addrs: List<String> = emptyList(),
    @SerialName("local") val local: LocalIdentityModel = LocalIdentityModel(),
    @SerialName("metrics") val metrics: VpnMetrics = VpnMetrics(),
    @SerialName("peers") val peers: List<PeerModel> = emptyList(),
    @SerialName("dns_bindings") val dnsBindings: List<DnsBindingModel> = emptyList(),
    @SerialName("relays") val relays: List<RelayModel> = emptyList(),
    @SerialName("events") val events: List<EventModel> = emptyList(),
)

@Serializable
data class LocalIdentityModel(
    @SerialName("node_id") val nodeId: String = "",
    @SerialName("short_id") val shortId: String = "",
    @SerialName("name") val name: String = "",
    @SerialName("fqdn") val fqdn: String = "",
    @SerialName("overlay_ipv6") val overlayIpv6: String = "",
    @SerialName("cgnat_ipv4") val cgnatIpv4: String = "",
    @SerialName("listen_addr") val listenAddr: String = "",
)

@Serializable
data class VpnMetrics(
    @SerialName("rx_bytes_total") val rxBytesTotal: Long = 0L,
    @SerialName("tx_bytes_total") val txBytesTotal: Long = 0L,
    @SerialName("rx_packets_total") val rxPacketsTotal: Long = 0L,
    @SerialName("tx_packets_total") val txPacketsTotal: Long = 0L,
    @SerialName("rx_mbps") val rxMbps: Double = 0.0,
    @SerialName("tx_mbps") val txMbps: Double = 0.0,
    @SerialName("spoof_drops_total") val spoofDropsTotal: Long = 0L,
    @SerialName("non_ip_drops_total") val nonIpDropsTotal: Long = 0L,
    @SerialName("tx_queue_drops_total") val txQueueDropsTotal: Long = 0L,
    @SerialName("rx_queue_drops_total") val rxQueueDropsTotal: Long = 0L,
    @SerialName("dns_queries_answered") val dnsQueriesAnswered: Long = 0L,
    @SerialName("duplicate_peer_detections") val duplicatePeerDetections: Long = 0L,
    @SerialName("peers_online") val peersOnline: Int = 0,
    @SerialName("peers_total") val peersTotal: Int = 0,
    @SerialName("direct_peers") val directPeers: Int = 0,
    @SerialName("relayed_peers") val relayedPeers: Int = 0,
    @SerialName("tcp_relayed_peers") val tcpRelayedPeers: Int = 0,
    @SerialName("healthy_relays") val healthyRelays: Int = 0,
    @SerialName("relays_total") val relaysTotal: Int = 0,
    @SerialName("total_rekeys") val totalRekeys: Long = 0L,
)

@Serializable
data class PeerModel(
    @SerialName("id") val id: String = "",
    @SerialName("short_id") val shortId: String = "",
    @SerialName("name") val name: String = "",
    @SerialName("fqdn") val fqdn: String = "",
    @SerialName("overlay_ipv6") val overlayIpv6: String = "",
    @SerialName("cgnat_ipv4") val cgnatIpv4: String = "",
    @SerialName("role") val role: String = "",
    @SerialName("floor") val floor: Long = 0L,
    @SerialName("can_exit") val canExit: Boolean = false,
    @SerialName("is_active_exit") val isActiveExit: Boolean = false,
    @SerialName("status") val status: String = "offline",
    @SerialName("transport_kind") val transportKind: String = "none",
    @SerialName("transport_label") val transportLabel: String = "",
    @SerialName("endpoint") val endpoint: String? = null,
    @SerialName("rtt_ms") val rttMs: Long? = null,
    @SerialName("last_ping_rtt_ms") val lastPingRttMs: Long? = null,
    @SerialName("loss_pct") val lossPct: Double? = null,
    @SerialName("rx_mbps") val rxMbps: Double = 0.0,
    @SerialName("tx_mbps") val txMbps: Double = 0.0,
    @SerialName("hops") val hops: List<HopItem> = emptyList(),
    @SerialName("edges") val edges: List<EdgeItem> = emptyList(),
) {
    val rttDisplay: String
        get() = rttMs?.let { "$it ms" } ?: "—"

    val throughputDisplay: String
        get() = String.format(java.util.Locale.US, "%.2f / %.2f Mbps", rxMbps, txMbps)
}

@Serializable
data class HopItem(
    @SerialName("label") val label: String = "",
    @SerialName("sub") val sub: String = "",
    @SerialName("kind") val kind: String = "",
    @SerialName("detail") val detail: String? = null,
)

@Serializable
data class EdgeItem(
    @SerialName("label") val label: String = "",
    @SerialName("rtt") val rtt: String = "",
    @SerialName("style") val style: String = "",
)

@Serializable
data class RelayModel(
    @SerialName("addr") val addr: String = "",
    @SerialName("proto") val proto: String = "UDP",
    @SerialName("scope") val scope: String = "",
    @SerialName("ips") val ips: String = "",
    @SerialName("rtt_ms") val rttMs: Long? = null,
    @SerialName("loss_pct") val lossPct: Double = 0.0,
    @SerialName("status") val status: String = "degraded",
) {
    val isTcp: Boolean
        get() = proto.equals("TCP", ignoreCase = true)

    val rttDisplay: String
        get() = rttMs?.let { "$it ms" } ?: "—"

    val lossDisplay: String
        get() = String.format(java.util.Locale.US, "%.1f%%", lossPct)
}

@Serializable
data class DnsBindingModel(
    @SerialName("label") val label: String = "",
    @SerialName("fqdn") val fqdn: String = "",
    @SerialName("node_id") val nodeId: String = "",
    @SerialName("overlay_ipv6") val overlayIpv6: String = "",
    @SerialName("cgnat_ipv4") val cgnatIpv4: String = "",
)

@Serializable
data class EventModel(
    @SerialName("seq") val seq: Long = 0L,
    @SerialName("ts") val ts: String = "",
    @SerialName("kind") val kind: String = "",
    @SerialName("tone") val tone: String = "",
    @SerialName("title") val title: String = "",
    @SerialName("detail") val detail: String = "",
)

@Serializable
data class HubIdentitiesSnapshot(
    @SerialName("identities") val identities: List<IdentitySummary> = emptyList(),
    @SerialName("active_local_ipv6_addrs") val activeLocalIpv6Addrs: List<String> = emptyList(),
    @SerialName("active_local_ipv4_addrs") val activeLocalIpv4Addrs: List<String> = emptyList(),
    @SerialName("all_underlay_excluded_ips") val allUnderlayExcludedIps: List<String> = emptyList(),
)

@Serializable
data class IdentitySummary(
    @SerialName("id") val id: String = "default",
    @SerialName("kind") val kind: String = "default",
    @SerialName("generation") val generation: Long = 0L,
    @SerialName("ephemeral") val ephemeral: Boolean = false,
    @SerialName("running") val running: Boolean = false,
    @SerialName("relay_only") val relayOnly: Boolean = false,
    @SerialName("community_relays_enabled") val communityRelaysEnabled: Boolean = false,
    @SerialName("split_dns_enabled") val splitDnsEnabled: Boolean = true,
    @SerialName("inbound_pairing_allowed") val inboundPairingAllowed: Boolean = true,
    @SerialName("exit_node_id") val exitNodeId: String? = null,
    @SerialName("node_id") val nodeId: String = "",
    @SerialName("short_id") val shortId: String = "",
    @SerialName("overlay_ipv6") val overlayIpv6: String = "",
    @SerialName("cgnat_ipv4") val cgnatIpv4: String = "",
    @SerialName("peers_online") val peersOnline: Int = 0,
    @SerialName("peers_total") val peersTotal: Int = 0,
    @SerialName("rx_mbps") val rxMbps: Double = 0.0,
    @SerialName("tx_mbps") val txMbps: Double = 0.0,
    @SerialName("dns_bindings_count") val dnsBindingsCount: Int = 0,
) {
    val statusLabel: String
        get() = if (running) "Running" else "Stopped"

    val peersSummary: String
        get() = "$peersOnline/$peersTotal peers"
}

@Serializable
data class UriPreviewModel(
    @SerialName("valid") val valid: Boolean = false,
    @SerialName("error") val error: String? = null,
    @SerialName("peer_name") val peerName: String? = null,
    @SerialName("fqdn") val fqdn: String? = null,
    @SerialName("node_id") val nodeId: String? = null,
    @SerialName("short_id") val shortId: String? = null,
    @SerialName("overlay_ipv6") val overlayIpv6: String? = null,
    @SerialName("cgnat_ipv4") val cgnatIpv4: String? = null,
    @SerialName("is_permanent_private") val isPermanentPrivate: Boolean = false,
    @SerialName("embedded_relay") val embeddedRelay: String? = null,
    @SerialName("has_query_params") val hasQueryParams: Boolean = false,
    @SerialName("redacted_uri") val redactedUri: String? = null,
)

@Serializable
data class ExportBackupResult(
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("node_id") val nodeId: String? = null,
    @SerialName("short_id") val shortId: String? = null,
    @SerialName("peer_files") val peerFiles: Int = 0,
    @SerialName("has_desktop_state") val hasDesktopState: Boolean = false,
    @SerialName("armored") val armored: String? = null,
    @SerialName("error") val error: String? = null,
)

@Serializable
data class ImportBackupResult(
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("node_id") val nodeId: String? = null,
    @SerialName("short_id") val shortId: String? = null,
    @SerialName("peer_files") val peerFiles: Int = 0,
    @SerialName("restored_desktop_state") val restoredDesktopState: Boolean = false,
    @SerialName("same_identity") val sameIdentity: Boolean = false,
    @SerialName("error") val error: String? = null,
)
