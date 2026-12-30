use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::Parser;
use mesh_relay::{RateLimits, RelayConfig, RelayServer, TlsConfig};
use ncmesh::{NodeId, RelayRateLimits};

/// Standalone Mesh UDP/TCP relay, reflexive endpoint discovery,
/// and multi-hop intra-mesh federation daemon.
#[derive(Debug, Parser)]
#[command(name = "mesh-relay", version, about)]
struct Cli {
    /// Tier-2 UDP socket address(es) to listen on (repeatable, e.g. -l 0.0.0.0:47620 -l 0.0.0.0:443).
    #[arg(short = 'l', long = "listen", default_value = "0.0.0.0:47620")]
    listen: Vec<SocketAddr>,

    /// Tier-3 TCP fallback listener address(es) for UDP-blocked firewalls (repeatable, e.g. -t 0.0.0.0:443).
    #[arg(short = 't', long = "tcp-listen")]
    tcp_listen: Vec<SocketAddr>,

    /// UDP address(es) accepting WebRTC data channels from browsers (repeatable). Without a value: 0.0.0.0:47621.
    #[arg(short = 'w', long = "webrtc-listen", num_args = 0..=1, default_missing_value = "0.0.0.0:47621")]
    webrtc_listen: Vec<SocketAddr>,

    /// PEM certificate chain enabling real TLS 1.3 + WebSocket (`wss://`) on `--tcp-listen`.
    #[arg(long = "tls-cert")]
    tls_cert: Option<PathBuf>,

    /// PEM private key matching `--tls-cert`.
    #[arg(long = "tls-key")]
    tls_key: Option<PathBuf>,

    /// Optional directory storing this relay's persistent ML-DSA-65 federation identity.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Public UDP endpoint(s) advertised to peer relays in gossip and link-state advertisements.
    #[arg(long = "advertise-udp")]
    advertise_udp: Vec<SocketAddr>,

    /// Public TCP endpoint(s) advertised to peer relays in gossip and link-state advertisements.
    #[arg(long = "advertise-tcp")]
    advertise_tcp: Vec<SocketAddr>,

    /// Public WebRTC UDP endpoint(s) advertised to Core relays for browser peer discovery.
    #[arg(long = "advertise-webrtc")]
    advertise_webrtc: Vec<SocketAddr>,

    /// Public TLS WebSocket (`wss://`) `host:port` advertised to Core relays for browser discovery.
    #[arg(long = "advertise-wss")]
    advertise_wss: Option<String>,

    /// Seed peer relay endpoint(s) (`host:port`, `udp://host:port`, or `tcp://host:port`).
    #[arg(long = "peer-relay")]
    peer_relay: Vec<String>,

    /// Seed peer relay TCP trunk endpoint(s) (`host:port` or `tcp://host:port`), e.g. for NATed edge relays.
    #[arg(long = "peer-tcp-relay")]
    peer_tcp_relay: Vec<String>,

    /// Optional allowlist of trusted 96-hex-char peer relay NodeIds (repeatable; empty = open mesh).
    #[arg(long = "allow-relay-id")]
    allow_relay_id: Vec<String>,

    /// Disable automatic transitive relay peering via gossip (keep static `--peer-relay` links only).
    #[arg(long)]
    no_relay_gossip: bool,

    /// Accept un-allowlisted community/volunteer edge relays into an isolated Tier-1 leaf pool.
    #[arg(long)]
    allow_volunteer_relays: bool,

    /// Maximum concurrent relay circuit slots (1..=65536).
    #[arg(long, default_value_t = 4096)]
    slots: u32,

    /// Maximum concurrent live circuits and Tier-3 TCP connections permitted per client IPv4 /32 or IPv6 /64.
    #[arg(long, default_value_t = 64)]
    per_ip: u32,

    /// Token-bucket burst capacity for HELLO/CHALLENGE cookie issuance.
    #[arg(long, default_value_t = 1024)]
    work_capacity: u32,

    /// Milliseconds between work-bucket token refills.
    #[arg(long, default_value_t = 1)]
    work_interval_ms: u64,

    /// Per-circuit FORWARD bandwidth limit in Mbps on this open relay (0 = unlimited).
    #[arg(long, default_value_t = RateLimits::default_circuit_mbps())]
    max_circuit_mbps: u32,

    /// Per-circuit FORWARD packet-rate limit in packets/sec (0 = unlimited; defaults to 160 * --max-circuit-mbps).
    #[arg(long)]
    max_circuit_pps: Option<u32>,

    /// Total global FORWARD bandwidth limit across all circuits in Mbps (0 = unlimited).
    #[arg(long, default_value_t = RateLimits::default_total_mbps())]
    max_total_mbps: u32,

    /// Total global FORWARD packet-rate limit across all circuits in packets/sec (0 = unlimited; defaults to 160 * --max-total-mbps).
    #[arg(long)]
    max_total_pps: Option<u32>,

    /// Interval in seconds between periodic stats log lines (0 to disable).
    #[arg(long, default_value_t = 60)]
    stats_interval_secs: u64,
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();
    let (ips, peer_hosts) = ncmesh::dns::Hosts::parse(&cli.peer_relay, &cli.peer_tcp_relay, &[])?;
    let mut allowed_relay_ids = std::collections::HashSet::with_capacity(cli.allow_relay_id.len());
    for hex_id in &cli.allow_relay_id {
        let id = NodeId::from_hex(hex_id.trim())
            .map_err(|e| anyhow::anyhow!("invalid --allow-relay-id '{hex_id}': {e}"))?;
        allowed_relay_ids.insert(id);
    }
    let relay_connect_hook: Option<mesh_relay::PeerConnectHook> = if allowed_relay_ids.is_empty() {
        if cli.allow_volunteer_relays
            && (!cli.peer_relay.is_empty() || !cli.peer_tcp_relay.is_empty())
        {
            bail!(
                "--allow-volunteer-relays with --peer-relay/--peer-tcp-relay requires --allow-relay-id to distinguish trusted Core relays from untrusted volunteers"
            );
        }
        None
    } else {
        Some(std::sync::Arc::new(move |id| {
            allowed_relay_ids.contains(&id).into()
        }))
    };

    let tls = match (&cli.tls_cert, &cli.tls_key) {
        (Some(cert), Some(key)) => Some(TlsConfig::from_files(cert, key)?),
        (None, None) => None,
        _ => bail!("--tls-cert and --tls-key must be provided together"),
    };

    let config = RelayConfig {
        listen_addrs: cli.listen,
        tcp_listen_addrs: cli.tcp_listen,
        webrtc_listen_addrs: cli.webrtc_listen,
        slots: cli.slots,
        per_ip: cli.per_ip,
        work_capacity: cli.work_capacity,
        work_interval_ms: cli.work_interval_ms,
        rate_limits: RelayRateLimits::from_mbps_and_pps(
            cli.max_circuit_mbps,
            RateLimits::resolve_pps(cli.max_circuit_pps, cli.max_circuit_mbps),
            cli.max_total_mbps,
            RateLimits::resolve_pps(cli.max_total_pps, cli.max_total_mbps),
        ),
        stats_interval: Duration::from_secs(cli.stats_interval_secs),
        state_dir: cli.state_dir,
        advertise_udp_addrs: cli.advertise_udp,
        advertise_tcp_addrs: cli.advertise_tcp,
        advertise_webrtc_addrs: cli.advertise_webrtc,
        advertise_wss: cli.advertise_wss,
        peer_relays: ips.udp,
        peer_tcp_relays: ips.tcp,
        peer_hosts,
        client_connect_hook: None,
        relay_connect_hook,
        duplicate_observer: None,
        enable_gossip: !cli.no_relay_gossip,
        allow_volunteer_relays: cli.allow_volunteer_relays,
        allow_non_global_volunteers: false,
        tls,
        wss_canary_roots_pem: None,
        ..RelayConfig::default()
    };

    let server = RelayServer::bind(config).await?;
    let _ = server.run(wait_for_shutdown_signal()).await?;
    Ok(())
}
