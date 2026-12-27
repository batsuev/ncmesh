//! Typed UI state and `serde` models decoding `ncmesh-vpn-core` snapshots and
//! `ncmesh-vpnd` multi-interface IPC responses.

use std::time::Instant;

use serde::Deserialize;

/// Primary navigation tabs mirroring macOS `MainTab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MainTab {
    Peers,
    Relays,
    PairShare,
    Events,
    TunnelSecurity,
}

impl MainTab {
    pub const fn title(self) -> &'static str {
        match self {
            Self::Peers => "Peers & Paths",
            Self::Relays => "Relays",
            Self::PairShare => "Pair & Share",
            Self::Events => "Live Events",
            Self::TunnelSecurity => "Tunnel & Security",
        }
    }
}

/// Live Events category filter mirroring macOS `EventFilter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFilter {
    All,
    Route,
    Security,
}

impl EventFilter {
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Route => "Routes",
            Self::Security => "Security",
        }
    }
}

/// Active engine mode mirroring macOS `EngineMode` (Daemon TUN vs in-process Live Mesh).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    /// Attached to Linux `ncmesh-vpnd` kernel TUN daemon over Unix domain socket.
    Daemon,
    /// In-process `ncmesh-vpn-core` (`MeshService` without requiring root/TUN).
    LiveLocal,
}

impl RuntimeMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Daemon => "Kernel Daemon (TUN)",
            Self::LiveLocal => "Local Mesh (In-Process)",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Daemon => "Daemon TUN",
            Self::LiveLocal => "Local Mesh",
        }
    }
}

/// Semantic tone used exclusively for link/tunnel health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticTone {
    Ok,
    Primary,
    Warn,
    Error,
    Neutral,
}

/// Transient notification banner displayed in the top workspace area.
#[derive(Debug, Clone)]
pub struct ToastMessage {
    pub text: String,
    pub tone: SemanticTone,
    pub created_at: Instant,
}

/// Summary of one TUN interface managed by `ncmesh-vpnd` (`list_tunnels`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct DaemonTunnelItem {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub ifindex: u32,
    #[serde(default)]
    pub state_dir: String,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub local_overlay_ipv6: String,
    #[serde(default)]
    pub local_cgnat_ipv4: Option<String>,
    #[serde(default)]
    pub overlay_ipv6_prefix: String,
    #[serde(default)]
    pub cgnat_ipv4_prefix: Option<String>,
    #[serde(default)]
    pub split_dns_enabled: bool,
    #[serde(default)]
    pub split_dns_domain: String,
    #[serde(default)]
    pub exit_node_id: Option<String>,
    #[serde(default)]
    pub probe_source: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DaemonTunnelListReply {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub tunnels: Vec<DaemonTunnelItem>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GenericIpcReply {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
}

/// Full JSON snapshot decoded from `ncmesh-vpn-core` (`snapshot.rs`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VpnSnapshot {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub relay_only: bool,
    #[serde(default)]
    pub community_relays_enabled: bool,
    #[serde(default)]
    pub split_dns_enabled: bool,
    #[serde(default)]
    pub cgnat_ipv4_enabled: bool,
    #[serde(default)]
    pub exit_node_id: Option<String>,
    #[serde(default)]
    pub uptime_sec: u64,
    #[serde(default)]
    pub mtu: u64,
    #[serde(default)]
    pub overlay_ipv6_prefix: String,
    #[serde(default)]
    pub cgnat_ipv4_prefix: String,
    #[serde(default)]
    pub overlay_ipv6_dns: String,
    #[serde(default)]
    pub cgnat_ipv4_dns: Option<String>,
    #[serde(default)]
    pub overlay_ipv6_shifted: bool,
    #[serde(default)]
    pub overlay_ipv6_shift_reason: Option<String>,
    #[serde(default)]
    pub cgnat_ipv4_shifted: bool,
    #[serde(default)]
    pub cgnat_ipv4_shift_reason: Option<String>,
    #[serde(default)]
    pub address_space_probe_source: String,
    #[serde(default)]
    pub address_space_conflicts: Vec<String>,
    #[serde(default)]
    pub underlay_excluded_ips: Vec<String>,
    #[serde(default)]
    pub local: LocalSnapshot,
    #[serde(default)]
    pub metrics: MetricsSnapshot,
    #[serde(default)]
    pub peers: Vec<PeerSnapshot>,
    #[serde(default)]
    pub relays: Vec<RelaySnapshot>,
    #[serde(default)]
    pub events: Vec<EventSnapshot>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LocalSnapshot {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub overlay_ipv6: String,
    #[serde(default)]
    pub cgnat_ipv4: String,
    #[serde(default)]
    pub listen_addr: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MetricsSnapshot {
    #[serde(default)]
    pub rx_bytes_total: u64,
    #[serde(default)]
    pub tx_bytes_total: u64,
    #[serde(default)]
    pub rx_packets_total: u64,
    #[serde(default)]
    pub tx_packets_total: u64,
    #[serde(default)]
    pub rx_mbps: f64,
    #[serde(default)]
    pub tx_mbps: f64,
    #[serde(default)]
    pub spoof_drops_total: u64,
    #[serde(default)]
    pub non_ip_drops_total: u64,
    #[serde(default)]
    pub tx_queue_drops_total: u64,
    #[serde(default)]
    pub rx_queue_drops_total: u64,
    #[serde(default)]
    pub dns_queries_answered: u64,
    #[serde(default)]
    pub duplicate_peer_detections: u64,
    #[serde(default)]
    pub peers_online: u64,
    #[serde(default)]
    pub peers_total: u64,
    #[serde(default)]
    pub direct_peers: u64,
    #[serde(default)]
    pub relayed_peers: u64,
    #[serde(default)]
    pub tcp_relayed_peers: u64,
    #[serde(default)]
    pub configured_udp_relays: u64,
    #[serde(default)]
    pub configured_tcp_relays: u64,
    #[serde(default)]
    pub healthy_relays: u64,
    #[serde(default)]
    pub relays_total: u64,
    #[serde(default)]
    pub total_rekeys: u64,
    #[serde(default)]
    pub dns_refresh_in_sec: u64,
    #[serde(default)]
    pub per_peer_udp_relay_cap: u64,
    #[serde(default)]
    pub per_peer_tcp_relay_cap: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PeerSnapshot {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub overlay_ipv6: String,
    #[serde(default)]
    pub cgnat_ipv4: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub floor: u64,
    #[serde(default)]
    pub can_exit: bool,
    #[serde(default)]
    pub is_active_exit: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub transport_kind: String,
    #[serde(default)]
    pub transport_label: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub last_ping_rtt_ms: Option<u64>,
    #[serde(default)]
    pub rtt_min_ms: Option<u64>,
    #[serde(default)]
    pub rtt_max_ms: Option<u64>,
    #[serde(default)]
    pub rtt_avg_ms: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub loss_pct: Option<f64>,
    #[serde(default)]
    pub rx_mbps: f64,
    #[serde(default)]
    pub tx_mbps: f64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub spoof_drops: u64,
    #[serde(default)]
    pub non_ip_drops: u64,
    #[serde(default)]
    pub tx_drops: u64,
    #[serde(default)]
    pub session_uptime_sec: u64,
    #[serde(default)]
    pub migrations_total: u64,
    #[serde(default)]
    pub rekeys_total: u64,
    #[serde(default)]
    pub reconnects_total: u64,
    #[serde(default)]
    pub hop_count: u64,
    #[serde(default)]
    pub client_transport: Option<String>,
    #[serde(default)]
    pub history_rtt: Vec<f64>,
    #[serde(default)]
    pub history_mbps: Vec<f64>,
    #[serde(default)]
    pub hops: Vec<HopSnapshot>,
    #[serde(default)]
    pub edges: Vec<EdgeSnapshot>,
    #[serde(default)]
    pub candidates: Vec<PathCandidateSnapshot>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PathCandidateSnapshot {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub loss_pct: Option<f64>,
    #[serde(default, alias = "score")]
    pub score_ms: Option<f64>,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HopSnapshot {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EdgeSnapshot {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub rtt: String,
    #[serde(default)]
    pub style: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RelayEndpointSnapshot {
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub live: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RelaySnapshot {
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub ips: String,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub loss_pct: f64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub resolved_endpoints: Vec<RelayEndpointSnapshot>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EventSnapshot {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub tone: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub detail: String,
}

/// Shared state updated by the background Tokio worker and read by the `eframe` UI thread.
#[derive(Debug, Clone)]
pub struct BackendState {
    pub mode: RuntimeMode,
    pub daemon_available: bool,
    pub daemon_socket_path: String,
    pub daemon_tunnels: Vec<DaemonTunnelItem>,
    pub selected_interface: Option<String>,
    pub snapshot: VpnSnapshot,
    pub share_uri: Option<String>,
    pub diagnostics_text: String,
    pub last_error: Option<String>,
    pub toast: Option<ToastMessage>,
}

impl Default for BackendState {
    fn default() -> Self {
        Self {
            mode: RuntimeMode::LiveLocal,
            daemon_available: false,
            daemon_socket_path: String::new(),
            daemon_tunnels: Vec::new(),
            selected_interface: None,
            snapshot: VpnSnapshot::default(),
            share_uri: None,
            diagnostics_text: String::new(),
            last_error: None,
            toast: None,
        }
    }
}

impl BackendState {
    pub fn connection_tone(&self) -> SemanticTone {
        if !self.snapshot.running {
            return SemanticTone::Neutral;
        }
        match self.snapshot.status.as_str() {
            "connected" => SemanticTone::Ok,
            "reconnecting" => SemanticTone::Warn,
            _ => SemanticTone::Neutral,
        }
    }

    pub fn connection_label(&self) -> &'static str {
        if !self.snapshot.running {
            return "Offline";
        }
        match self.snapshot.status.as_str() {
            "connected" => "Connected",
            "reconnecting" => "Reconnecting…",
            _ => "Offline",
        }
    }

    pub fn active_interface_summary(&self) -> String {
        match self.mode {
            RuntimeMode::Daemon => {
                if let Some(ref iface) = self.selected_interface {
                    if let Some(item) = self.daemon_tunnels.iter().find(|t| &t.interface == iface) {
                        format!(
                            "{} (ifindex {}, ~{})",
                            item.interface, item.ifindex, item.split_dns_domain
                        )
                    } else {
                        iface.clone()
                    }
                } else {
                    "Daemon disconnected".to_string()
                }
            }
            RuntimeMode::LiveLocal => "In-process MeshService (no TUN)".to_string(),
        }
    }
}

/// Formats byte counts cleanly (`1.2 KiB`, `4.8 MiB`, etc.).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats elapsed uptime seconds cleanly (`2h 14m`, `45s`, etc.).
pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_vpn_core_snapshot_json() {
        let raw = r#"{
            "version": "0.3.1",
            "running": true,
            "status": "connected",
            "relay_only": false,
            "split_dns_enabled": true,
            "cgnat_ipv4_enabled": true,
            "exit_node_id": null,
            "uptime_sec": 95,
            "mtu": 1280,
            "overlay_ipv6_prefix": "fd00::/16",
            "cgnat_ipv4_prefix": "100.64.0.0/10",
            "overlay_ipv6_dns": "fd00::53",
            "cgnat_ipv4_dns": "100.64.0.53",
            "address_space_probe_source": "getifaddrs + netlink(RTM_GETROUTE)",
            "address_space_conflicts": [],
            "underlay_excluded_ips": [],
            "local": {
                "node_id": "abcd",
                "short_id": "abcd",
                "name": "workstation",
                "fqdn": "workstation.mesh",
                "overlay_ipv6": "fd00::1",
                "cgnat_ipv4": "100.64.0.2",
                "listen_addr": "[::]:51820"
            },
            "metrics": {
                "rx_bytes_total": 2048,
                "tx_bytes_total": 4096,
                "peers_online": 1,
                "peers_total": 1
            },
            "peers": [],
            "relays": [
                {
                    "addr": "mesh.normacore.dev:443",
                    "proto": "UDP",
                    "scope": "Operator · DNS Pool (2/3 IPs)",
                    "ips": "157.230.241.17 · 2a03:b0c0:3:d0::1 (+1)",
                    "rtt_ms": 18,
                    "loss_pct": 33.3,
                    "status": "healthy",
                    "resolved_endpoints": [
                        {"addr": "157.230.241.17:443", "ip": "157.230.241.17", "family": "v4", "rtt_ms": 18, "status": "healthy", "live": true},
                        {"addr": "[2a03:b0c0:3:d0::1]:443", "ip": "2a03:b0c0:3:d0::1", "family": "v6", "rtt_ms": 22, "status": "healthy", "live": false},
                        {"addr": "165.22.10.5:443", "ip": "165.22.10.5", "family": "v4", "rtt_ms": null, "status": "unreachable", "live": false}
                    ]
                }
            ],
            "events": []
        }"#;
        let snap: VpnSnapshot = serde_json::from_str(raw).expect("valid snapshot");
        assert!(snap.running);
        assert_eq!(snap.mtu, 1280);
        assert_eq!(snap.local.fqdn, "workstation.mesh");
        assert_eq!(snap.relays.len(), 1);
        assert_eq!(snap.relays[0].resolved_endpoints.len(), 3);
        assert!(snap.relays[0].resolved_endpoints[0].live);
        assert_eq!(snap.relays[0].resolved_endpoints[1].family, "v6");
        assert_eq!(snap.relays[0].resolved_endpoints[2].status, "unreachable");
        assert_eq!(format_bytes(snap.metrics.rx_bytes_total), "2.0 KiB");
        assert_eq!(format_uptime(snap.uptime_sec), "1m 35s");
    }
}
