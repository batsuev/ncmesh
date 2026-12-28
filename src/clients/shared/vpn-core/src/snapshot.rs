//! Honest JSON state snapshots, hop topology serialization, underlay loop-guard
//! IP collection, and redacted diagnostics text bundles.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Instant;

use ncmesh::service::TransportKind;
use ncmesh::{RelayTransport, canonicalize_socket_addr};

use crate::engine::EngineState;
use crate::json::JsonWriter;
use crate::relay_probe::{RelayEntry, RelayProbeState};
use crate::router::{PeerEntry, sanitize_label, short_node_id};
use crate::settings::VpnSettings;
use crate::workers::HotCounters;

/// Collects deduplicated non-loopback underlay IPs (resolved relay IPs + connected
/// direct/relayed peer underlay IPs) so macOS full-tunnel `excludedRoutes` can prevent
/// underlay routing loops when an Exit Node is active.
pub(crate) fn collect_underlay_excluded_ips(state: &EngineState) -> Vec<String> {
    let mut seen: HashSet<IpAddr> = HashSet::new();
    let mut out: Vec<String> = Vec::new();

    let mut push_if_valid = |sock: SocketAddr| {
        let ip = canonicalize_socket_addr(sock).ip();
        if !ip.is_unspecified() && !ip.is_loopback() && seen.insert(ip) {
            out.push(ip.to_string());
        }
    };

    for relay in &state.relays {
        for &sock in &relay.resolved_addrs {
            push_if_valid(sock);
        }
    }

    for peer in state.router.peers_ordered() {
        if !peer.connected {
            continue;
        }
        match peer.transport {
            Some(TransportKind::Direct(addr)) => push_if_valid(addr),
            Some(TransportKind::Relayed { relay, .. })
            | Some(TransportKind::RelayedTcp { relay, .. }) => push_if_valid(relay),
            None => {}
        }
    }

    out
}

/// Hub-level aggregated single-`utun` metadata injected into `snapshot_json`
/// so `PacketTunnelProvider` receives all active local addresses and unioned
/// loop-guard exclusions in one snapshot.
#[derive(Debug, Clone)]
pub(crate) struct HubSnapshotExtras {
    pub(crate) active_local_ipv6_addrs: Vec<String>,
    pub(crate) active_local_ipv4_addrs: Vec<String>,
    pub(crate) union_underlay_excluded_ips: Vec<String>,
}

/// Builds the full JSON snapshot string for Swift / UI consumption.
pub(crate) fn snapshot_json(st: &EngineState, counters: &HotCounters, cfg: &VpnSettings) -> String {
    snapshot_json_with_hub_extras(st, counters, cfg, None)
}

/// Builds the full JSON snapshot string with optional hub-level aggregated `utun` metadata.
pub(crate) fn snapshot_json_with_hub_extras(
    st: &EngineState,
    counters: &HotCounters,
    cfg: &VpnSettings,
    hub_extras: Option<&HubSnapshotExtras>,
) -> String {
    let tun = cfg.tunnel();
    let lim = cfg.limits();
    let tmr = cfg.timers();

    let uptime_sec = st.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
    let status_str = if !st.running {
        "offline"
    } else if st.reconnecting {
        "reconnecting"
    } else {
        "connected"
    };

    let mut peers_online = 0u64;
    let mut direct_peers = 0u64;
    let mut relayed_peers = 0u64;
    let mut tcp_relayed_peers = 0u64;
    let mut total_rekeys = 0u64;
    for p in st.router.peers_ordered() {
        total_rekeys = total_rekeys.saturating_add(p.rekeys_total);
        if p.connected {
            peers_online += 1;
            match p.transport {
                Some(TransportKind::Direct(_)) => direct_peers += 1,
                Some(TransportKind::Relayed { .. }) => relayed_peers += 1,
                Some(TransportKind::RelayedTcp { .. }) => tcp_relayed_peers += 1,
                None => {}
            }
        }
    }

    let configured_udp_relays = st.relays.iter().filter(|r| !r.is_tcp).count() as u64;
    let configured_tcp_relays = st.relays.iter().filter(|r| r.is_tcp).count() as u64;
    let healthy_relays = st
        .relays
        .iter()
        .filter(|r| r.probe_state == RelayProbeState::Healthy)
        .count() as u64;
    let relays_total = st.relays.len() as u64;
    let dynamic_tcp_trunks = configured_tcp_relays;

    let dns_period = tmr.dns_refresh_interval_secs().max(1);
    let dns_refresh_in = match st.next_dns_refresh_at {
        Some(deadline) => deadline.saturating_duration_since(Instant::now()).as_secs(),
        None => dns_period,
    };

    let underlay_excluded_ips = match hub_extras {
        Some(extras) => extras.union_underlay_excluded_ips.clone(),
        None => collect_underlay_excluded_ips(st),
    };
    let loc_snapshot = st.router.local();
    let active_local_ipv6_addrs: Vec<String> = match hub_extras {
        Some(extras) => extras.active_local_ipv6_addrs.clone(),
        None if st.running => vec![loc_snapshot.overlay_ipv6.to_string()],
        None => Vec::new(),
    };
    let active_local_ipv4_addrs: Vec<String> = match hub_extras {
        Some(extras) => extras.active_local_ipv4_addrs.clone(),
        None if st.running
            && st.cgnat_ipv4_enabled
            && st.router.address_space().ipv4_prefix.is_some() =>
        {
            vec![loc_snapshot.cgnat_ipv4.to_string()]
        }
        None => Vec::new(),
    };

    let mut w = JsonWriter::with_capacity(lim.snapshot_json_initial_capacity());
    w.begin_object();
    w.field_str("version", env!("CARGO_PKG_VERSION"), true);
    w.field_bool("running", st.running, false);
    w.field_str("status", status_str, false);
    w.field_bool("relay_only", st.relay_only, false);
    w.field_bool(
        "community_relays_enabled",
        st.community_relays_enabled,
        false,
    );
    w.field_bool("split_dns_enabled", st.split_dns_enabled, false);
    w.field_bool("cgnat_ipv4_enabled", st.cgnat_ipv4_enabled, false);
    w.field_bool("inbound_pairing_allowed", st.inbound_pairing_allowed, false);
    w.field_u64("revoked_peers_count", st.revoked_peers.len() as u64, false);
    w.field_bool("exit_server", st.router.exit_server(), false);
    let exit_hex = st.router.active_exit_node().map(|n| n.to_string());
    w.field_opt_str("exit_node_id", exit_hex.as_deref(), false);
    w.field_u64("uptime_sec", uptime_sec, false);
    let plan = st.router.address_space();
    let v6_prefix_str = plan.ipv6_prefix.to_string();
    let v4_prefix_str = plan
        .ipv4_prefix
        .map(|c| c.to_string())
        .unwrap_or_else(|| "unavailable".to_string());
    let v6_dns_str = plan.ipv6_dns_server.to_string();
    let v4_dns_str = plan.ipv4_dns_server.map(|ip| ip.to_string());

    w.field_u64("mtu", u64::from(tun.mtu()), false);
    w.field_str("overlay_ipv6_prefix", &v6_prefix_str, false);
    w.field_str("cgnat_ipv4_prefix", &v4_prefix_str, false);
    w.field_str("overlay_ipv6_dns", &v6_dns_str, false);
    w.field_opt_str("cgnat_ipv4_dns", v4_dns_str.as_deref(), false);
    w.field_bool("overlay_ipv6_shifted", plan.ipv6_shifted, false);
    w.field_opt_str(
        "overlay_ipv6_shift_reason",
        plan.ipv6_shift_reason.as_deref(),
        false,
    );
    w.field_bool("cgnat_ipv4_shifted", plan.ipv4_shifted, false);
    w.field_opt_str(
        "cgnat_ipv4_shift_reason",
        plan.ipv4_shift_reason.as_deref(),
        false,
    );
    let probe_source_str = if plan.probe_source_summary.is_empty() {
        "static override"
    } else {
        plan.probe_source_summary.as_str()
    };
    w.field_str("address_space_probe_source", probe_source_str, false);

    // address_space_conflicts
    w.comma();
    w.key("address_space_conflicts");
    w.begin_array();
    for (idx, conflict) in plan.detected_conflicts.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.str_val(conflict);
    }
    w.end_array();

    // underlay_excluded_ips
    w.comma();
    w.key("underlay_excluded_ips");
    w.begin_array();
    for (idx, ip) in underlay_excluded_ips.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.str_val(ip);
    }
    w.end_array();

    // active_local_ipv6_addrs (single-utun active addresses, "default" first when running)
    w.comma();
    w.key("active_local_ipv6_addrs");
    w.begin_array();
    for (idx, ip) in active_local_ipv6_addrs.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.str_val(ip);
    }
    w.end_array();

    // active_local_ipv4_addrs (single-utun active addresses, "default" first when running)
    w.comma();
    w.key("active_local_ipv4_addrs");
    w.begin_array();
    for (idx, ip) in active_local_ipv4_addrs.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.str_val(ip);
    }
    w.end_array();

    // local
    w.comma();
    w.key("local");
    w.begin_object();
    let loc = st.router.local();
    w.field_str("node_id", &loc.node_id.to_string(), true);
    w.field_str("short_id", &loc.short_id, false);
    w.field_str("name", &loc.name, false);
    w.field_str("fqdn", &loc.fqdn(cfg), false);
    w.field_str("overlay_ipv6", &loc.overlay_ipv6.to_string(), false);
    w.field_str("cgnat_ipv4", &loc.cgnat_ipv4.to_string(), false);
    w.field_str("listen_addr", &loc.listen_addr, false);
    w.end_object();

    // metrics
    w.comma();
    w.key("metrics");
    w.begin_object();
    w.field_u64(
        "rx_bytes_total",
        counters.rx_bytes_total.load(Ordering::Relaxed),
        true,
    );
    w.field_u64(
        "tx_bytes_total",
        counters.tx_bytes_total.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "rx_packets_total",
        counters.rx_packets_total.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "tx_packets_total",
        counters.tx_packets_total.load(Ordering::Relaxed),
        false,
    );
    w.field_f64("rx_mbps", st.total_rx_mbps, false);
    w.field_f64("tx_mbps", st.total_tx_mbps, false);
    w.field_u64(
        "spoof_drops_total",
        counters.spoof_drops_total.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "non_ip_drops_total",
        counters.non_ip_drops_total.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "tx_queue_drops_total",
        counters.tx_queue_drops_total.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "rx_queue_drops_total",
        counters.rx_queue_drops_total.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "dns_queries_answered",
        counters.dns_queries_answered.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "duplicate_peer_detections",
        counters.duplicate_peer_detections.load(Ordering::Relaxed),
        false,
    );
    w.field_u64("peers_online", peers_online, false);
    w.field_u64("peers_total", st.router.peer_count() as u64, false);
    w.field_u64("direct_peers", direct_peers, false);
    w.field_u64("relayed_peers", relayed_peers, false);
    w.field_u64("tcp_relayed_peers", tcp_relayed_peers, false);
    w.field_u64("configured_udp_relays", configured_udp_relays, false);
    w.field_u64("configured_tcp_relays", configured_tcp_relays, false);
    w.field_u64("healthy_relays", healthy_relays, false);
    w.field_u64("relays_total", relays_total, false);
    w.field_u64("total_rekeys", total_rekeys, false);
    w.field_u64("dynamic_tcp_trunks", dynamic_tcp_trunks, false);
    w.field_u64(
        "max_dynamic_tcp_trunks",
        lim.max_dynamic_tcp_trunks() as u64,
        false,
    );
    w.field_u64(
        "in_flight_queries",
        counters.in_flight_dns_queries.load(Ordering::Relaxed),
        false,
    );
    w.field_u64(
        "max_in_flight_queries",
        lim.max_in_flight_queries() as u64,
        false,
    );
    w.field_u64(
        "per_peer_udp_relay_cap",
        lim.per_peer_udp_relay_cap() as u64,
        false,
    );
    w.field_u64(
        "per_peer_tcp_relay_cap",
        lim.per_peer_tcp_relay_cap() as u64,
        false,
    );
    w.field_u64("dns_refresh_in_sec", dns_refresh_in, false);
    // Honest null: ncmesh 0.1.5 manages per-peer session rekeys internally without exposing a countdown.
    w.field_opt_u64("rekey_in_sec", None, false);
    w.end_object();

    // peers
    w.comma();
    w.key("peers");
    w.begin_array();
    let active_exit = st.router.active_exit_node();
    for (idx, peer) in st.router.peers_ordered().enumerate() {
        if idx > 0 {
            w.comma();
        }
        write_peer_json(
            &mut w,
            peer,
            active_exit == Some(peer.node_id),
            &st.relays,
            cfg,
        );
    }
    w.end_array();

    // dns_bindings
    w.comma();
    w.key("dns_bindings");
    w.begin_array();
    for (idx, binding) in st.router.list_dns_bindings().iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_str("label", &binding.label, true);
        w.field_str("fqdn", &binding.fqdn, false);
        w.field_str("node_id", &binding.node_id.to_string(), false);
        w.field_str("overlay_ipv6", &binding.overlay_ipv6.to_string(), false);
        w.field_str("cgnat_ipv4", &binding.cgnat_ipv4.to_string(), false);
        w.end_object();
    }
    w.end_array();

    // relays
    w.comma();
    w.key("relays");
    w.begin_array();
    for (idx, r) in st.relays.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_str("addr", &r.addr, true);
        w.field_str("proto", if r.is_tcp { "TCP" } else { "UDP" }, false);
        w.field_str("scope", &r.scope, false);
        w.field_str("ips", &r.ips, false);
        w.field_opt_u64("rtt_ms", r.rtt_ms, false);
        w.field_f64("loss_pct", r.loss_pct, false);
        w.field_str(
            "status",
            if r.healthy { "healthy" } else { "degraded" },
            false,
        );
        w.comma();
        w.key("resolved_endpoints");
        w.begin_array();
        for (ep_idx, ep) in r.resolved_endpoints.iter().enumerate() {
            if ep_idx > 0 {
                w.comma();
            }
            let addr_str = ep.addr.to_string();
            let ip_str = ep.addr.ip().to_string();
            let family = if ep.addr.is_ipv6() { "v6" } else { "v4" };
            w.begin_object();
            w.field_str("addr", &addr_str, true);
            w.field_str("ip", &ip_str, false);
            w.field_str("family", family, false);
            w.field_opt_u64("rtt_ms", ep.rtt_ms, false);
            w.field_str("status", ep.status.as_str(), false);
            w.field_bool("live", ep.live, false);
            w.end_object();
        }
        w.end_array();
        w.end_object();
    }
    w.end_array();

    // events
    w.comma();
    w.key("events");
    w.begin_array();
    for (idx, ev) in st.events.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_u64("seq", ev.seq, true);
        w.field_str("ts", &ev.ts, false);
        w.field_str("kind", ev.kind, false);
        w.field_str("tone", ev.tone, false);
        w.field_str("title", &ev.title, false);
        w.field_str("detail", &ev.detail, false);
        w.end_object();
    }
    w.end_array();

    w.end_object();
    w.finish()
}

/// Builds a redacted diagnostics text bundle safe for sharing in bug reports.
///
/// Never includes `.crypto_seed`, private contact pins, or `?query` secrets.
pub(crate) fn diagnostics_text(
    st: &EngineState,
    counters: &HotCounters,
    cfg: &VpnSettings,
) -> String {
    let tun = cfg.tunnel();
    let diag = cfg.diagnostics();
    let loc = st.router.local();
    let plan = st.router.address_space();
    let cgnat_summary = match (plan.ipv4_prefix, st.cgnat_ipv4_enabled) {
        (None, _) => "unavailable".to_string(),
        (Some(cidr), true) => cidr.to_string(),
        (Some(_), false) => "disabled".to_string(),
    };

    let mut out = String::with_capacity(diag.text_initial_capacity());
    let _ = writeln!(
        out,
        "ncmesh-vpn-core {} · status={} · MTU {} · overlay={} · cgnat={} · relay_only={} · community_relays={} · inbound_pairing_allowed={} · revoked_peers={} · duplicate_peer_detections={} · exit_server={}",
        env!("CARGO_PKG_VERSION"),
        if st.running { "online" } else { "offline" },
        tun.mtu(),
        plan.ipv6_prefix,
        cgnat_summary,
        st.relay_only,
        st.community_relays_enabled,
        st.inbound_pairing_allowed,
        st.revoked_peers.len(),
        counters.duplicate_peer_detections.load(Ordering::Relaxed),
        st.router.exit_server(),
    );
    let probe_source_str = if plan.probe_source_summary.is_empty() {
        "static override"
    } else {
        plan.probe_source_summary.as_str()
    };
    let _ = writeln!(out, "address_space_probe_source: {probe_source_str}");
    if plan.ipv6_shifted || plan.ipv4_shifted {
        let dns_v4_str = plan
            .ipv4_dns_server
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "none".to_string());
        let _ = writeln!(
            out,
            "address_space: dns_v6={} dns_v4={} ipv6_shifted={} ipv4_shifted={}",
            plan.ipv6_dns_server, dns_v4_str, plan.ipv6_shifted, plan.ipv4_shifted
        );
        if let Some(ref reason) = plan.ipv6_shift_reason {
            let _ = writeln!(out, "ipv6_shift: {reason}");
        }
        if let Some(ref reason) = plan.ipv4_shift_reason {
            let _ = writeln!(out, "ipv4_shift: {reason}");
        }
    }
    for conflict in &plan.detected_conflicts {
        let _ = writeln!(out, "address_space_conflict: {conflict}");
    }
    let _ = writeln!(out, "seed: [PRIVATE 0600 — omitted]");
    let _ = writeln!(
        out,
        "local: {}... ({}) · overlay: {} · cgnat: {} · listen: {}",
        loc.short_id,
        loc.fqdn(cfg),
        loc.overlay_ipv6,
        loc.cgnat_ipv4,
        loc.listen_addr,
    );
    let _ = writeln!(
        out,
        "counters: rx_pkts={} tx_pkts={} spoof_drops={} non_ip_drops={} tx_drops={} rx_drops={} dns_answered={}",
        counters.rx_packets_total.load(Ordering::Relaxed),
        counters.tx_packets_total.load(Ordering::Relaxed),
        counters.spoof_drops_total.load(Ordering::Relaxed),
        counters.non_ip_drops_total.load(Ordering::Relaxed),
        counters.tx_queue_drops_total.load(Ordering::Relaxed),
        counters.rx_queue_drops_total.load(Ordering::Relaxed),
        counters.dns_queries_answered.load(Ordering::Relaxed),
    );

    for peer in st.router.peers_ordered().take(diag.max_peer_lines()) {
        let hops = format_relay_trace(peer);
        let rtt = peer
            .rtt_ms
            .map(|m| format!("{m}ms"))
            .unwrap_or_else(|| "—".to_string());
        let loss = peer
            .loss_pct()
            .map(|l| format!("{l:.1}%"))
            .unwrap_or_else(|| "—".to_string());
        let _ = writeln!(
            out,
            "peer {}: {} {} rtt={} loss={} floor={} can_exit={} rx_pkts={} tx_pkts={} rx_msgs={} migrations={} rekeys={} spoof_drops={} non_ip_drops={}{}",
            sanitize_label(&peer.name, cfg),
            peer.status_str().to_ascii_uppercase(),
            peer.transport_kind_str(),
            rtt,
            loss,
            peer.floor,
            peer.can_exit,
            peer.rx_packets,
            peer.tx_packets,
            peer.rx_messages,
            peer.migrations_total,
            peer.rekeys_total,
            peer.spoof_drops,
            peer.non_ip_drops,
            hops,
        );
    }

    for binding in st
        .router
        .list_dns_bindings()
        .iter()
        .take(cfg.dns().max_dns_bindings())
    {
        let short = short_node_id(&binding.node_id, cfg);
        let _ = writeln!(
            out,
            "dns_binding {} -> {}... ({}, {})",
            binding.fqdn, short, binding.overlay_ipv6, binding.cgnat_ipv4,
        );
    }

    for relay in &st.relays {
        let rtt = relay
            .rtt_ms
            .map(|m| format!("{m}ms"))
            .unwrap_or_else(|| "—".to_string());
        let eps_detail = if relay.resolved_endpoints.is_empty() {
            relay.ips.clone()
        } else {
            relay
                .resolved_endpoints
                .iter()
                .map(|ep| {
                    let st_tag = if ep.live { "live" } else { ep.status.as_str() };
                    match ep.rtt_ms {
                        Some(ms) => format!("{}({st_tag},{ms}ms)", ep.addr.ip()),
                        None => format!("{}({st_tag})", ep.addr.ip()),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "relay {} {}: {} ips=[{}] rtt={} loss={:.1}%",
            relay.addr,
            if relay.is_tcp { "TCP" } else { "UDP" },
            if relay.healthy { "HEALTHY" } else { "DEGRADED" },
            eps_detail,
            rtt,
            relay.loss_pct,
        );
    }

    if let Some(ref last_uri) = st.last_uri_redacted {
        let _ = writeln!(out, "last_uri_import: {last_uri}");
    }

    for ev in st.events.iter().take(diag.max_events()) {
        let _ = writeln!(
            out,
            "[{}] ({}) {} — {}",
            ev.ts, ev.kind, ev.title, ev.detail
        );
    }
    out
}

fn relay_transport_display(transport: RelayTransport) -> &'static str {
    match transport {
        RelayTransport::Udp => "UDP",
        RelayTransport::Tcp => "TCP",
        RelayTransport::WebRtc => "WebRTC",
        RelayTransport::Unknown => "Relay",
    }
}

pub(crate) fn format_relay_trace(peer: &PeerEntry) -> String {
    let Some(trace) = peer.relay_trace else {
        return String::new();
    };
    let parts: Vec<String> = trace
        .links()
        .map(|link| format!("{}({})", link.id_hex(), link.incoming.as_str()))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" hops=[{}]", parts.join("->"))
    }
}

fn lookup_relay_probe_rtt(
    relays: &[RelayEntry],
    relay_sock: SocketAddr,
    is_tcp: bool,
) -> Option<u64> {
    let target = canonicalize_socket_addr(relay_sock);
    relays.iter().find_map(|r| {
        if r.is_tcp == is_tcp
            && r.resolved_addrs
                .iter()
                .any(|&s| canonicalize_socket_addr(s) == target)
        {
            r.rtt_ms
        } else {
            None
        }
    })
}

pub(crate) fn write_peer_json(
    w: &mut JsonWriter,
    peer: &PeerEntry,
    is_active_exit: bool,
    relays: &[RelayEntry],
    settings: &VpnSettings,
) {
    w.begin_object();
    w.field_str("id", &peer.node_id.to_string(), true);
    w.field_str("short_id", &peer.short_id, false);
    w.field_str("name", &peer.name, false);
    w.field_str("fqdn", &peer.fqdn(settings), false);
    w.field_str("overlay_ipv6", &peer.overlay_ipv6.to_string(), false);
    w.field_str("cgnat_ipv4", &peer.cgnat_ipv4.to_string(), false);
    w.field_str(
        "role",
        if peer.is_initiator {
            "Initiator"
        } else {
            "Responder"
        },
        false,
    );
    w.field_u64("floor", peer.floor, false);
    w.field_bool("can_exit", peer.can_exit, false);
    w.field_bool("is_active_exit", is_active_exit, false);
    w.field_str("status", peer.status_str(), false);
    w.field_str("transport_kind", peer.transport_kind_str(), false);
    w.field_str("transport_label", &peer.transport_label(), false);
    let ep = peer.endpoint_str();
    w.field_opt_str("endpoint", ep.as_deref(), false);
    w.field_opt_u64("rtt_ms", peer.rtt_ms, false);
    w.field_opt_u64("last_ping_rtt_ms", peer.last_ping_rtt_ms, false);
    w.field_opt_u64("rtt_min_ms", peer.rtt_min_ms, false);
    w.field_opt_u64("rtt_max_ms", peer.rtt_max_ms, false);
    w.field_opt_f64("rtt_avg_ms", peer.rtt_avg_ms, false);
    w.field_opt_f64("jitter_ms", peer.jitter_ms, false);
    w.field_opt_f64("loss_pct", peer.loss_pct(), false);
    w.field_opt_u64("loss_bp", peer.loss_bp.map(u64::from), false);
    w.field_f64("rx_mbps", peer.rx_mbps, false);
    w.field_f64("tx_mbps", peer.tx_mbps, false);
    w.field_u64("rx_bytes", peer.rx_bytes, false);
    w.field_u64("tx_bytes", peer.tx_bytes, false);
    w.field_u64("rx_packets", peer.rx_packets, false);
    w.field_u64("tx_packets", peer.tx_packets, false);
    w.field_u64("rx_messages", peer.rx_messages, false);
    w.field_u64("rx_raw_bytes", peer.rx_raw_bytes, false);
    w.field_u64("spoof_drops", peer.spoof_drops, false);
    w.field_u64("non_ip_drops", peer.non_ip_drops, false);
    w.field_u64("tx_drops", peer.tx_drops, false);
    w.field_u64("session_uptime_sec", peer.session_uptime_sec(), false);
    w.field_opt_u64("last_rx_age_sec", peer.last_rx_age_sec(), false);
    w.field_opt_u64("last_tx_age_sec", peer.last_tx_age_sec(), false);
    w.field_opt_u64("last_record_seq", peer.last_record_seq, false);
    w.field_opt_u64("last_record_num", peer.last_record_num, false);
    w.field_u64("migrations_total", peer.migrations_total, false);
    w.field_u64("rekeys_total", peer.rekeys_total, false);
    w.field_u64("reconnects_total", peer.reconnects_total, false);
    w.field_u64("hop_count", u64::from(peer.hop_count()), false);
    w.field_opt_str("client_transport", peer.client_transport(), false);

    // history_rtt
    w.comma();
    w.key("history_rtt");
    w.begin_array();
    for (i, &v) in peer.history_rtt.iter().enumerate() {
        if i > 0 {
            w.comma();
        }
        w.f64_val(v);
    }
    w.end_array();

    // history_mbps
    w.comma();
    w.key("history_mbps");
    w.begin_array();
    for (i, &v) in peer.history_mbps.iter().enumerate() {
        if i > 0 {
            w.comma();
        }
        w.f64_val(v);
    }
    w.end_array();

    // hops & edges & candidates derived from live transport & relay_trace
    write_peer_topology_json(w, peer, relays, settings);

    w.field_str("note", &peer.note, false);
    w.end_object();
}

pub(crate) fn write_peer_topology_json(
    w: &mut JsonWriter,
    peer: &PeerEntry,
    relays: &[RelayEntry],
    settings: &VpnSettings,
) {
    struct HopItem {
        label: String,
        sub: String,
        kind: &'static str,
        detail: Option<String>,
    }
    struct EdgeItem {
        label: String,
        rtt: String,
        style: &'static str,
    }

    let mut hops: Vec<HopItem> = Vec::new();
    let mut edges: Vec<EdgeItem> = Vec::new();

    if peer.connected || peer.reconnecting {
        match &peer.transport {
            Some(TransportKind::Direct(addr)) => {
                let direct_rtt = peer
                    .rtt_ms
                    .map(|m| format!("{m} ms"))
                    .unwrap_or_else(|| "probing".to_string());
                hops.push(HopItem {
                    label: "You".to_string(),
                    sub: "UDP".to_string(),
                    kind: "endpoint",
                    detail: None,
                });
                hops.push(HopItem {
                    label: peer.name.clone(),
                    sub: "Direct UDP".to_string(),
                    kind: "endpoint",
                    detail: Some(format!("Direct UDP endpoint {addr}")),
                });
                edges.push(EdgeItem {
                    label: "Direct UDP".to_string(),
                    rtt: direct_rtt,
                    style: if peer.reconnecting { "warn" } else { "ok" },
                });
            }
            Some(TransportKind::Relayed { relay, .. })
            | Some(TransportKind::RelayedTcp { relay, .. }) => {
                let is_local_tcp = matches!(peer.transport, Some(TransportKind::RelayedTcp { .. }));
                // Honest per-edge RTT: edge 0 (You -> closest relay) uses that relay's probe RTT
                // when available, never the total E2E peer RTT; unknown per-hop RTTs stay "".
                let edge0_rtt = lookup_relay_probe_rtt(relays, *relay, is_local_tcp)
                    .map(|m| format!("{m} ms"))
                    .unwrap_or_default();

                hops.push(HopItem {
                    label: "You".to_string(),
                    sub: if is_local_tcp {
                        "TCP/443".to_string()
                    } else if peer.relay_only {
                        "Relay-Only".to_string()
                    } else {
                        "UDP".to_string()
                    },
                    kind: "endpoint",
                    detail: None,
                });
                if let Some(trace) = peer.relay_trace
                    && trace.links().len() > 0
                {
                    // RelayTrace is ordered from remote peer towards local; reverse for You -> Peer view.
                    let mut trace_links: Vec<_> = trace.links().collect();
                    trace_links.reverse();
                    let hop_count = trace_links.len();
                    for link in &trace_links {
                        let short = link.id_hex();
                        let transport_text = relay_transport_display(link.incoming);
                        let short_cap = settings.limits().short_id_hex_len();
                        hops.push(HopItem {
                            label: format!("relay-{}", &short[..short.len().min(short_cap)]),
                            sub: short.clone(),
                            kind: "relay",
                            detail: Some(format!("Relay hop {short} · {transport_text}")),
                        });
                    }
                    // Edge 0: local link (You -> closest relay)
                    edges.push(EdgeItem {
                        label: if is_local_tcp {
                            "TCP/443".to_string()
                        } else {
                            "UDP".to_string()
                        },
                        rtt: edge0_rtt,
                        style: if is_local_tcp { "warn" } else { "primary" },
                    });
                    // Edges 1..hop_count: inter-relay trunks (per-hop RTT not exposed by ncmesh)
                    for link in trace_links.iter().take(hop_count.saturating_sub(1)) {
                        let (label, style) = match link.incoming {
                            RelayTransport::Tcp => ("Trunk TCP", "warn"),
                            RelayTransport::Udp => ("Trunk UDP", "primary"),
                            RelayTransport::WebRtc => ("WebRTC", "ok"),
                            RelayTransport::Unknown => ("Trunk", "primary"),
                        };
                        edges.push(EdgeItem {
                            label: label.to_string(),
                            rtt: String::new(),
                            style,
                        });
                    }
                    // Final edge: remote peer's ingress link into its first relay
                    let remote_ingress = trace.client_transport();
                    let (ingress_label, ingress_style) = match remote_ingress {
                        RelayTransport::WebRtc => ("WebRTC", "ok"),
                        RelayTransport::Tcp => ("TCP", "warn"),
                        RelayTransport::Udp => ("UDP", "primary"),
                        RelayTransport::Unknown => ("Relay", "primary"),
                    };
                    edges.push(EdgeItem {
                        label: ingress_label.to_string(),
                        rtt: String::new(),
                        style: ingress_style,
                    });
                    hops.push(HopItem {
                        label: peer.name.clone(),
                        sub: match remote_ingress {
                            RelayTransport::Unknown => "Peer".to_string(),
                            other => relay_transport_display(other).to_string(),
                        },
                        kind: "endpoint",
                        detail: (remote_ingress == RelayTransport::WebRtc)
                            .then(|| "Browser peer via WebRTC data channel".to_string()),
                    });
                } else {
                    hops.push(HopItem {
                        label: if is_local_tcp {
                            "relay-tcp".to_string()
                        } else {
                            "relay".to_string()
                        },
                        sub: relay.to_string(),
                        kind: "relay",
                        detail: Some(if is_local_tcp {
                            format!("Tier-3 TCP/443 Relay {relay}")
                        } else {
                            format!("Tier-2 UDP Relay {relay}")
                        }),
                    });
                    edges.push(EdgeItem {
                        label: if is_local_tcp {
                            "TCP/443".to_string()
                        } else {
                            "UDP".to_string()
                        },
                        rtt: edge0_rtt,
                        style: if is_local_tcp { "warn" } else { "primary" },
                    });
                    edges.push(EdgeItem {
                        label: if is_local_tcp {
                            "Bridge".to_string()
                        } else {
                            "UDP".to_string()
                        },
                        rtt: String::new(),
                        style: "primary",
                    });
                    hops.push(HopItem {
                        label: peer.name.clone(),
                        sub: if is_local_tcp {
                            "Peer".to_string()
                        } else {
                            "UDP".to_string()
                        },
                        kind: "endpoint",
                        detail: None,
                    });
                }
            }
            None => {}
        }
    }

    w.comma();
    w.key("hops");
    w.begin_array();
    for (i, h) in hops.iter().enumerate() {
        if i > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_str("label", &h.label, true);
        w.field_str("sub", &h.sub, false);
        w.field_str("kind", h.kind, false);
        w.field_opt_str("detail", h.detail.as_deref(), false);
        w.end_object();
    }
    w.end_array();

    w.comma();
    w.key("edges");
    w.begin_array();
    for (i, e) in edges.iter().enumerate() {
        if i > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_str("label", &e.label, true);
        w.field_str("rtt", &e.rtt, false);
        w.field_str("style", e.style, false);
        w.end_object();
    }
    w.end_array();

    // candidates
    w.comma();
    w.key("candidates");
    w.begin_array();
    if let Some(ep) = peer.endpoint_str() {
        let loss_pct = peer.loss_pct().unwrap_or(0.0);
        let score = peer
            .rtt_ms
            .map(|r| (r as f64) + settings.timers().loss_penalty_ms_per_pct() * loss_pct);
        w.begin_object();
        w.field_str("path", &format!("{} ({ep})", peer.transport_label()), true);
        w.field_opt_u64("rtt_ms", peer.rtt_ms, false);
        w.field_opt_f64("loss_pct", peer.loss_pct(), false);
        w.field_opt_f64("score", score, false);
        w.field_bool("active", peer.connected, false);
        w.end_object();
    }
    w.end_array();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::VpnConfig;
    use ncmesh::{CircuitId, NodeId, RelayLink, RelayTrace, UDP_CAP};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    #[test]
    fn webrtc_relay_trace_renders_honestly_without_placeholder_rtts() {
        let settings = VpnSettings::default();
        let peer_id = NodeId([0x33; 48]);
        let mut peer = PeerEntry::new(
            peer_id,
            Some("browser-peer"),
            Ipv4Addr::new(100, 64, 1, 2),
            &settings,
        );

        let webrtc_link = RelayLink {
            id: [0xab; 8],
            incoming: RelayTransport::WebRtc,
        };
        let trace = {
            let mut body = Vec::new();
            body.extend_from_slice(&[0x08, 0x01, 0x10, 0x01, 0x1a, 48]);
            body.extend_from_slice(&[7u8; 48]);
            body.extend_from_slice(&[0x21, 1, 0, 0, 0, 0, 0, 0, 0, 0x2a, 16]);
            body.extend_from_slice(&[42u8; 16]);
            let mut rec = Vec::with_capacity(body.len() + 2);
            rec.push((5u8 << 3) | 2);
            rec.push(body.len() as u8);
            rec.extend_from_slice(&body);
            assert!(RelayTrace::eligible(&rec));

            let mut pkt = [0u8; UDP_CAP];
            let n =
                ncmesh::relay_forward_wrap_ttl(&CircuitId([9u8; 16]), 3, &rec, &mut pkt).unwrap();
            let stamped_len = webrtc_link.report(None, &mut pkt, n);
            RelayTrace::from_forward(&pkt[..stamped_len]).expect("valid WebRTC RelayTrace")
        };

        let relay_sock: SocketAddr = "157.230.241.17:443".parse().unwrap();
        peer.connected = true;
        peer.transport = Some(TransportKind::Relayed {
            relay: relay_sock,
            circuit_id: CircuitId([9u8; 16]),
        });
        peer.relay_trace = Some(trace);
        peer.rtt_ms = Some(99); // Total E2E RTT = 99 ms; must NOT appear on edge 0!

        // Without relay probe RTT: edge 0 must be "", and ingress edge must be "" (no "hop"/"circuit").
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_object();
        w.field_str("id", "test", true);
        write_peer_topology_json(&mut w, &peer, &[], &settings);
        w.end_object();
        let json_no_probe = w.finish();
        assert!(json_no_probe.contains("\"label\":\"WebRTC\""));
        assert!(json_no_probe.contains("Relay hop abababababababab · WebRTC"));
        assert!(json_no_probe.contains("\"sub\":\"WebRTC\""));
        assert!(!json_no_probe.contains("\"rtt\":\"99 ms\""));
        assert!(!json_no_probe.contains("\"rtt\":\"hop\""));
        assert!(!json_no_probe.contains("\"rtt\":\"circuit\""));

        // With relay probe RTT = 14 ms: edge 0 uses 14 ms, ingress edge stays "".
        let mut relay_entry =
            RelayEntry::from_endpoint(relay_sock.to_string(), false, false, Some(relay_sock));
        relay_entry.rtt_ms = Some(14);
        let mut w2 = JsonWriter::with_capacity(1024);
        w2.begin_object();
        w2.field_str("id", "test", true);
        write_peer_topology_json(&mut w2, &peer, &[relay_entry], &settings);
        w2.end_object();
        let json_with_probe = w2.finish();
        assert!(json_with_probe.contains("\"rtt\":\"14 ms\""));
        assert!(!json_with_probe.contains("\"rtt\":\"99 ms\""));
        assert!(!json_with_probe.contains("\"rtt\":\"hop\""));
    }

    #[test]
    fn underlay_excluded_ips_dedups_relays_and_direct_peers_excluding_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let mut st = EngineState::new(&cfg);

        // Resolved relays (including loopback which must be filtered and duplicate IP across UDP/TCP).
        let mut r_udp = RelayEntry::from_endpoint(
            "157.230.241.17:443".to_string(),
            false,
            false,
            Some("157.230.241.17:443".parse().unwrap()),
        );
        r_udp.probe_state = RelayProbeState::Healthy;
        let r_tcp = RelayEntry::from_endpoint(
            "157.230.241.17:443".to_string(),
            true,
            false,
            Some("157.230.241.17:443".parse().unwrap()),
        );
        let r_loop = RelayEntry::from_endpoint(
            "127.0.0.1:443".to_string(),
            false,
            true,
            Some("127.0.0.1:443".parse().unwrap()),
        );
        st.relays = vec![r_udp, r_tcp, r_loop];

        let p1 = NodeId([0x11; 48]);
        let e1 = st.router.upsert_peer(p1, Some("direct-wan"), None).unwrap();
        e1.connected = true;
        e1.transport = Some(TransportKind::Direct("203.0.113.10:51820".parse().unwrap()));

        let p2 = NodeId([0x22; 48]);
        let e2 = st
            .router
            .upsert_peer(p2, Some("direct-loopback"), None)
            .unwrap();
        e2.connected = true;
        e2.transport = Some(TransportKind::Direct("127.0.0.1:51821".parse().unwrap()));

        let p3 = NodeId([0x33; 48]);
        let e3 = st
            .router
            .upsert_peer(p3, Some("offline-peer"), None)
            .unwrap();
        e3.connected = false;
        e3.transport = Some(TransportKind::Direct("198.51.100.5:51822".parse().unwrap()));

        let excluded = collect_underlay_excluded_ips(&st);
        assert_eq!(excluded, vec!["157.230.241.17", "203.0.113.10"]);

        let counters = HotCounters::default();
        let snap = snapshot_json(&st, &counters, &cfg.settings);
        assert!(snap.contains("\"underlay_excluded_ips\":[\"157.230.241.17\",\"203.0.113.10\"]"));
        assert!(snap.contains("\"rekey_in_sec\":null"));
        assert!(snap.contains("\"configured_udp_relays\":2"));
        assert!(snap.contains("\"configured_tcp_relays\":1"));
        assert!(snap.contains("\"healthy_relays\":1"));
        assert!(snap.contains("\"relays_total\":3"));
        assert!(snap.contains("\"non_ip_drops_total\":0"));
        assert!(snap.contains("\"total_rekeys\":0"));
    }

    #[test]
    fn peer_entry_bounded_rtt_jitter_rekeys_raw_mbps_and_json_export() {
        use ncmesh::service::PeerStatus;

        let settings = VpnSettings::default().with_rtt_sample_window_len(4);
        assert_eq!(settings.queues().rtt_sample_window_len(), 4);

        let peer_id = NodeId([0x55; 48]);
        let mut peer = PeerEntry::new(
            peer_id,
            Some("stats-peer"),
            Ipv4Addr::new(100, 64, 2, 10),
            &settings,
        );

        assert_eq!(peer.rtt_min_ms, None);
        assert_eq!(peer.last_ping_rtt_ms, None);

        let mut status = PeerStatus {
            peer_id,
            connected: true,
            state: ncmesh::service::PeerState::Connected,
            next_auth_retry_ms: None,
            is_initiator: true,
            floor: 1,
            transport: Some(TransportKind::Direct("127.0.0.1:40000".parse().unwrap())),
            relay_url: None,
            relay_trace: None,
            rtt_ms: None,
            loss_bp: Some(250),
        };
        assert!(!peer.apply_mesh_status(&status, false, &settings));
        status.floor = 2;
        assert!(peer.apply_mesh_status(&status, false, &settings));
        status.floor = 3;
        assert!(peer.apply_mesh_status(&status, false, &settings));
        assert_eq!(peer.rekeys_total, 2);

        for rtt in [100u64, 10, 20, 10, 20] {
            status.rtt_ms = Some(rtt);
            peer.apply_mesh_status(&status, false, &settings);
        }
        assert_eq!(peer.rtt_samples.len(), 4);
        assert_eq!(peer.rtt_min_ms, Some(10));
        assert_eq!(peer.rtt_max_ms, Some(20));
        assert_eq!(peer.rtt_avg_ms, Some(15.0));
        assert_eq!(peer.jitter_ms, Some(10.0));

        peer.last_ping_rtt_ms = Some(17);
        peer.rx_raw_bytes = 1_000_000;
        peer.tx_bytes = 250_000;
        peer.sample_telemetry(1.0, &settings);
        peer.rx_packets = 12;
        peer.tx_packets = 9;
        peer.rx_messages = 15;
        peer.non_ip_drops = 3;
        peer.spoof_drops = 1;
        peer.tx_drops = 2;
        peer.migrations_total = 4;
        peer.reconnects_total = 5;
        peer.last_record_seq = Some(7);
        peer.last_record_num = Some(42);
        peer.last_rx_at = Some(Instant::now() - Duration::from_secs(3));
        peer.last_tx_at = Some(Instant::now() - Duration::from_secs(1));
        peer.connected_since = Some(Instant::now() - Duration::from_secs(12));

        let mut w = JsonWriter::with_capacity(2048);
        write_peer_json(&mut w, &peer, false, &[], &settings);
        let json = w.finish();
        for expected in [
            "\"rtt_ms\":20",
            "\"last_ping_rtt_ms\":17",
            "\"rtt_min_ms\":10",
            "\"rtt_max_ms\":20",
            "\"rtt_avg_ms\":15",
            "\"jitter_ms\":10",
            "\"loss_pct\":2.5",
            "\"loss_bp\":250",
            "\"rx_mbps\":8",
            "\"tx_mbps\":2",
            "\"rx_bytes\":0",
            "\"tx_bytes\":250000",
            "\"rx_packets\":12",
            "\"tx_packets\":9",
            "\"rx_messages\":15",
            "\"rx_raw_bytes\":1000000",
            "\"spoof_drops\":1",
            "\"non_ip_drops\":3",
            "\"tx_drops\":2",
            "\"last_record_seq\":7",
            "\"last_record_num\":42",
            "\"migrations_total\":4",
            "\"rekeys_total\":2",
            "\"reconnects_total\":5",
            "\"hop_count\":0",
            "\"client_transport\":\"direct\"",
        ] {
            assert!(
                json.contains(expected),
                "missing expected JSON field `{expected}` in:\n{json}"
            );
        }
    }
}
