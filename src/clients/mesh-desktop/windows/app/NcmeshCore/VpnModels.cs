using System.Text.Json.Serialization;

namespace NcmeshCore;

public enum RuntimeMode
{
    WindowsService,
    LocalMesh,
}

public enum MainTab
{
    Peers,
    Relays,
    PairShare,
    Identities,
    Events,
    TunnelSecurity,
}

public enum SemanticTone
{
    Neutral,
    Primary,
    Success,
    Warning,
    Error,
}

public sealed record VpnSnapshot
{
    [JsonPropertyName("running")]
    public bool Running { get; init; }

    [JsonPropertyName("relay_only")]
    public bool RelayOnly { get; init; }

    [JsonPropertyName("community_relays_enabled")]
    public bool CommunityRelaysEnabled { get; init; }

    [JsonPropertyName("split_dns_enabled")]
    public bool SplitDns { get; init; } = true;

    [JsonPropertyName("cgnat_ipv4_enabled")]
    public bool CgnatIpv4 { get; init; } = true;

    [JsonPropertyName("inbound_pairing_allowed")]
    public bool InboundPairingAllowed { get; init; } = true;

    [JsonPropertyName("exit_server")]
    public bool ExitServer { get; init; }

    [JsonPropertyName("exit_node_id")]
    public string? ExitNodeId { get; init; }

    [JsonPropertyName("uptime_sec")]
    public ulong UptimeSec { get; init; }

    [JsonPropertyName("mtu")]
    public ulong Mtu { get; init; } = 1280;

    [JsonPropertyName("overlay_ipv6_prefix")]
    public string OverlayIpv6Prefix { get; init; } = "fd00::/16";

    [JsonPropertyName("cgnat_ipv4_prefix")]
    public string CgnatIpv4Prefix { get; init; } = "100.64.0.0/10";

    [JsonPropertyName("overlay_ipv6_dns")]
    public string OverlayIpv6Dns { get; init; } = "fd00::53";

    [JsonPropertyName("cgnat_ipv4_dns")]
    public string? CgnatIpv4Dns { get; init; }

    [JsonPropertyName("overlay_ipv6_shifted")]
    public bool OverlayIpv6Shifted { get; init; }

    [JsonPropertyName("overlay_ipv6_shift_reason")]
    public string? OverlayIpv6ShiftReason { get; init; }

    [JsonPropertyName("cgnat_ipv4_shifted")]
    public bool CgnatIpv4Shifted { get; init; }

    [JsonPropertyName("cgnat_ipv4_shift_reason")]
    public string? CgnatIpv4ShiftReason { get; init; }

    [JsonPropertyName("address_space_probe_source")]
    public string AddressSpaceProbeSource { get; init; } = "";

    [JsonPropertyName("address_space_conflicts")]
    public List<string> AddressSpaceConflicts { get; init; } = [];

    [JsonPropertyName("underlay_excluded_ips")]
    public List<string> UnderlayExcludedIps { get; init; } = [];

    [JsonPropertyName("active_local_ipv6_addrs")]
    public List<string> ActiveLocalIpv6Addrs { get; init; } = [];

    [JsonPropertyName("active_local_ipv4_addrs")]
    public List<string> ActiveLocalIpv4Addrs { get; init; } = [];

    [JsonPropertyName("local")]
    public LocalIdentityModel Local { get; init; } = new();

    [JsonPropertyName("metrics")]
    public VpnMetrics Metrics { get; init; } = new();

    [JsonPropertyName("peers")]
    public List<PeerModel> Peers { get; init; } = [];

    [JsonPropertyName("dns_bindings")]
    public List<DnsBindingModel> DnsBindings { get; init; } = [];

    [JsonPropertyName("relays")]
    public List<RelayModel> Relays { get; init; } = [];

    [JsonPropertyName("events")]
    public List<EventModel> Events { get; init; } = [];
}

public sealed record LocalIdentityModel
{
    [JsonPropertyName("node_id")]
    public string NodeId { get; init; } = "";

    [JsonPropertyName("short_id")]
    public string ShortId { get; init; } = "";

    [JsonPropertyName("name")]
    public string Name { get; init; } = "";

    [JsonPropertyName("fqdn")]
    public string Fqdn { get; init; } = "";

    [JsonPropertyName("overlay_ipv6")]
    public string OverlayIpv6 { get; init; } = "";

    [JsonPropertyName("cgnat_ipv4")]
    public string CgnatIpv4 { get; init; } = "";

    [JsonPropertyName("listen_addr")]
    public string ListenAddr { get; init; } = "";
}

public sealed record VpnMetrics
{
    [JsonPropertyName("rx_bytes_total")]
    public ulong RxBytesTotal { get; init; }

    [JsonPropertyName("tx_bytes_total")]
    public ulong TxBytesTotal { get; init; }

    [JsonPropertyName("rx_packets_total")]
    public ulong RxPacketsTotal { get; init; }

    [JsonPropertyName("tx_packets_total")]
    public ulong TxPacketsTotal { get; init; }

    [JsonPropertyName("rx_mbps")]
    public double RxMbps { get; init; }

    [JsonPropertyName("tx_mbps")]
    public double TxMbps { get; init; }

    [JsonPropertyName("spoof_drops_total")]
    public ulong SpoofDropsTotal { get; init; }

    [JsonPropertyName("non_ip_drops_total")]
    public ulong NonIpDropsTotal { get; init; }

    [JsonPropertyName("tx_queue_drops_total")]
    public ulong TxQueueDropsTotal { get; init; }

    [JsonPropertyName("rx_queue_drops_total")]
    public ulong RxQueueDropsTotal { get; init; }

    [JsonPropertyName("dns_queries_answered")]
    public ulong DnsQueriesAnswered { get; init; }

    [JsonPropertyName("duplicate_peer_detections")]
    public ulong DuplicatePeerDetections { get; init; }

    [JsonPropertyName("peers_online")]
    public ulong PeersOnline { get; init; }

    [JsonPropertyName("peers_total")]
    public ulong PeersTotal { get; init; }

    [JsonPropertyName("direct_peers")]
    public ulong DirectPeers { get; init; }

    [JsonPropertyName("relayed_peers")]
    public ulong RelayedPeers { get; init; }

    [JsonPropertyName("tcp_relayed_peers")]
    public ulong TcpRelayedPeers { get; init; }

    [JsonPropertyName("healthy_relays")]
    public ulong HealthyRelays { get; init; }

    [JsonPropertyName("relays_total")]
    public ulong RelaysTotal { get; init; }

    [JsonPropertyName("total_rekeys")]
    public ulong TotalRekeys { get; init; }
}

public sealed record PeerModel
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("short_id")]
    public string ShortId { get; init; } = "";

    [JsonPropertyName("name")]
    public string Name { get; init; } = "";

    [JsonPropertyName("fqdn")]
    public string Fqdn { get; init; } = "";

    [JsonPropertyName("overlay_ipv6")]
    public string OverlayIpv6 { get; init; } = "";

    [JsonPropertyName("cgnat_ipv4")]
    public string CgnatIpv4 { get; init; } = "";

    [JsonPropertyName("role")]
    public string Role { get; init; } = "";

    [JsonPropertyName("floor")]
    public ulong Floor { get; init; }

    [JsonPropertyName("can_exit")]
    public bool CanExit { get; init; }

    [JsonPropertyName("is_active_exit")]
    public bool IsActiveExit { get; init; }

    [JsonPropertyName("status")]
    public string Status { get; init; } = "offline";

    [JsonPropertyName("transport_kind")]
    public string TransportKind { get; init; } = "none";

    [JsonPropertyName("transport_label")]
    public string TransportLabel { get; init; } = "";

    [JsonPropertyName("endpoint")]
    public string? Endpoint { get; init; }

    [JsonPropertyName("rtt_ms")]
    public ulong? RttMs { get; init; }

    [JsonPropertyName("last_ping_rtt_ms")]
    public ulong? LastPingRttMs { get; init; }

    [JsonPropertyName("loss_pct")]
    public double? LossPct { get; init; }

    [JsonPropertyName("rx_mbps")]
    public double RxMbps { get; init; }

    [JsonPropertyName("tx_mbps")]
    public double TxMbps { get; init; }

    [JsonPropertyName("hops")]
    public List<HopItem> Hops { get; init; } = [];

    [JsonPropertyName("edges")]
    public List<EdgeItem> Edges { get; init; } = [];

    public string RttDisplay => RttMs.HasValue ? $"{RttMs.Value} ms" : "—";
    public string ThroughputDisplay => $"{RxMbps:F2} / {TxMbps:F2} Mbps";
}

public sealed record HopItem
{
    [JsonPropertyName("label")]
    public string Label { get; init; } = "";

    [JsonPropertyName("sub")]
    public string Sub { get; init; } = "";

    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "";

    [JsonPropertyName("detail")]
    public string? Detail { get; init; }
}

public sealed record EdgeItem
{
    [JsonPropertyName("label")]
    public string Label { get; init; } = "";

    [JsonPropertyName("rtt")]
    public string Rtt { get; init; } = "";

    [JsonPropertyName("style")]
    public string Style { get; init; } = "";
}

public sealed record RelayModel
{
    [JsonPropertyName("addr")]
    public string Addr { get; init; } = "";

    [JsonPropertyName("proto")]
    public string Proto { get; init; } = "UDP";

    [JsonPropertyName("scope")]
    public string Scope { get; init; } = "";

    [JsonPropertyName("ips")]
    public string Ips { get; init; } = "";

    [JsonPropertyName("rtt_ms")]
    public ulong? RttMs { get; init; }

    [JsonPropertyName("loss_pct")]
    public double LossPct { get; init; }

    [JsonPropertyName("status")]
    public string Status { get; init; } = "degraded";

    public bool IsTcp => string.Equals(Proto, "TCP", StringComparison.OrdinalIgnoreCase);
    public string RttDisplay => RttMs.HasValue ? $"{RttMs.Value} ms" : "—";
    public string LossDisplay => $"{LossPct:F1}%";
}

public sealed record DnsBindingModel
{
    [JsonPropertyName("label")]
    public string Label { get; init; } = "";

    [JsonPropertyName("fqdn")]
    public string Fqdn { get; init; } = "";

    [JsonPropertyName("node_id")]
    public string NodeId { get; init; } = "";

    [JsonPropertyName("overlay_ipv6")]
    public string OverlayIpv6 { get; init; } = "";

    [JsonPropertyName("cgnat_ipv4")]
    public string CgnatIpv4 { get; init; } = "";
}

public sealed record EventModel
{
    [JsonPropertyName("seq")]
    public ulong Seq { get; init; }

    [JsonPropertyName("ts")]
    public string Ts { get; init; } = "";

    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "";

    [JsonPropertyName("tone")]
    public string Tone { get; init; } = "";

    [JsonPropertyName("title")]
    public string Title { get; init; } = "";

    [JsonPropertyName("detail")]
    public string Detail { get; init; } = "";
}

public sealed record HubIdentitiesSnapshot
{
    [JsonPropertyName("identities")]
    public List<IdentitySummary> Identities { get; init; } = [];

    [JsonPropertyName("active_local_ipv6_addrs")]
    public List<string> ActiveLocalIpv6Addrs { get; init; } = [];

    [JsonPropertyName("active_local_ipv4_addrs")]
    public List<string> ActiveLocalIpv4Addrs { get; init; } = [];

    [JsonPropertyName("all_underlay_excluded_ips")]
    public List<string> AllUnderlayExcludedIps { get; init; } = [];
}

public sealed record IdentitySummary
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "default";

    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "default";

    [JsonPropertyName("generation")]
    public ulong Generation { get; init; }

    [JsonPropertyName("ephemeral")]
    public bool Ephemeral { get; init; }

    [JsonPropertyName("running")]
    public bool Running { get; init; }

    [JsonPropertyName("relay_only")]
    public bool RelayOnly { get; init; }

    [JsonPropertyName("community_relays_enabled")]
    public bool CommunityRelaysEnabled { get; init; }

    [JsonPropertyName("split_dns_enabled")]
    public bool SplitDnsEnabled { get; init; }

    [JsonPropertyName("inbound_pairing_allowed")]
    public bool InboundPairingAllowed { get; init; }

    [JsonPropertyName("exit_node_id")]
    public string? ExitNodeId { get; init; }

    [JsonPropertyName("node_id")]
    public string NodeId { get; init; } = "";

    [JsonPropertyName("short_id")]
    public string ShortId { get; init; } = "";

    [JsonPropertyName("overlay_ipv6")]
    public string OverlayIpv6 { get; init; } = "";

    [JsonPropertyName("cgnat_ipv4")]
    public string CgnatIpv4 { get; init; } = "";

    [JsonPropertyName("peers_online")]
    public ulong PeersOnline { get; init; }

    [JsonPropertyName("peers_total")]
    public ulong PeersTotal { get; init; }

    [JsonPropertyName("rx_mbps")]
    public double RxMbps { get; init; }

    [JsonPropertyName("tx_mbps")]
    public double TxMbps { get; init; }

    [JsonPropertyName("dns_bindings_count")]
    public ulong DnsBindingsCount { get; init; }

    public string StatusLabel => Running ? "Running" : "Stopped";
    public string PeersSummary => $"{PeersOnline}/{PeersTotal} peers";
}

public sealed record UriPreviewModel
{
    [JsonPropertyName("valid")]
    public bool Valid { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }

    [JsonPropertyName("node_id")]
    public string? NodeId { get; init; }

    [JsonPropertyName("short_id")]
    public string? ShortId { get; init; }

    [JsonPropertyName("overlay_ipv6")]
    public string? OverlayIpv6 { get; init; }

    [JsonPropertyName("cgnat_ipv4")]
    public string? CgnatIpv4 { get; init; }

    [JsonPropertyName("is_permanent_private")]
    public bool IsPermanentPrivate { get; init; }

    [JsonPropertyName("has_query_params")]
    public bool HasQueryParams { get; init; }

    [JsonPropertyName("embedded_relay")]
    public string? EmbeddedRelay { get; init; }

    [JsonPropertyName("redacted_uri")]
    public string? RedactedUri { get; init; }
}

public sealed record ExportBackupResult
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("node_id")]
    public string? NodeId { get; init; }

    [JsonPropertyName("short_id")]
    public string? ShortId { get; init; }

    [JsonPropertyName("peer_files")]
    public ulong PeerFiles { get; init; }

    [JsonPropertyName("has_desktop_state")]
    public bool HasDesktopState { get; init; }

    [JsonPropertyName("armored")]
    public string? Armored { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }
}

public sealed record ImportBackupResult
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("node_id")]
    public string? NodeId { get; init; }

    [JsonPropertyName("short_id")]
    public string? ShortId { get; init; }

    [JsonPropertyName("peer_files")]
    public ulong PeerFiles { get; init; }

    [JsonPropertyName("restored_desktop_state")]
    public bool RestoredDesktopState { get; init; }

    [JsonPropertyName("same_identity")]
    public bool SameIdentity { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }
}

public sealed record TunnelSummary
{
    [JsonPropertyName("interface")]
    public string Interface { get; init; } = "";

    [JsonPropertyName("interface_luid")]
    public ulong InterfaceLuid { get; init; }

    [JsonPropertyName("state_dir")]
    public string StateDir { get; init; } = "";

    [JsonPropertyName("running")]
    public bool Running { get; init; }

    [JsonPropertyName("local_overlay_ipv6")]
    public string LocalOverlayIpv6 { get; init; } = "";

    [JsonPropertyName("local_cgnat_ipv4")]
    public string? LocalCgnatIpv4 { get; init; }

    [JsonPropertyName("overlay_ipv6_prefix")]
    public string OverlayIpv6Prefix { get; init; } = "";

    [JsonPropertyName("cgnat_ipv4_prefix")]
    public string? CgnatIpv4Prefix { get; init; }

    [JsonPropertyName("split_dns_enabled")]
    public bool SplitDnsEnabled { get; init; }

    [JsonPropertyName("split_dns_domain")]
    public string SplitDnsDomain { get; init; } = "mesh";

    [JsonPropertyName("exit_node_id")]
    public string? ExitNodeId { get; init; }

    [JsonPropertyName("probe_source")]
    public string ProbeSource { get; init; } = "";

    [JsonPropertyName("seed_custody")]
    public string? SeedCustody { get; init; }
}

public sealed record DaemonTunnelListReply
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }

    [JsonPropertyName("tunnels")]
    public List<TunnelSummary> Tunnels { get; init; } = [];
}

public sealed record GenericIpcReply
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }
}

public sealed record ShareUriReply
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("uri")]
    public string? Uri { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }
}

public sealed record PingReply
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("rtt_ms")]
    public ulong RttMs { get; init; }

    [JsonPropertyName("error")]
    public string? Error { get; init; }
}
