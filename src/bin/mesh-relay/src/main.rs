use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use mesh::{NodeId, RelayRateLimits};
use mesh_relay::{RelayConfig, RelayServer};

/// Standalone NormaCore `"MRY\0"` untrusted UDP/TCP relay, reflexive endpoint discovery,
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

    /// Optional directory storing this relay's persistent ML-DSA-65 federation identity.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Public UDP endpoint(s) advertised to peer relays in gossip and link-state advertisements.
    #[arg(long = "advertise-udp")]
    advertise_udp: Vec<SocketAddr>,

    /// Public TCP endpoint(s) advertised to peer relays in gossip and link-state advertisements.
    #[arg(long = "advertise-tcp")]
    advertise_tcp: Vec<SocketAddr>,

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

    /// Maximum concurrent relay circuit slots (1..=65536).
    #[arg(long, default_value_t = 4096)]
    slots: u32,

    /// Maximum concurrent live circuits and Tier-3 TCP connections permitted per client IPv4 /32 or IPv6 /64.
    #[arg(long, default_value_t = 8)]
    per_ip: u32,

    /// Token-bucket burst capacity for HELLO/CHALLENGE cookie issuance.
    #[arg(long, default_value_t = 1024)]
    work_capacity: u32,

    /// Milliseconds between work-bucket token refills.
    #[arg(long, default_value_t = 1)]
    work_interval_ms: u64,

    /// Per-circuit FORWARD bandwidth limit in Mbps on this open relay (0 = unlimited).
    #[arg(long, default_value_t = 16)]
    max_circuit_mbps: u32,

    /// Per-circuit FORWARD packet-rate limit in packets/sec (0 = unlimited).
    #[arg(long, default_value_t = 1250)]
    max_circuit_pps: u32,

    /// Total global FORWARD bandwidth limit across all circuits in Mbps (0 = unlimited).
    #[arg(long, default_value_t = 500)]
    max_total_mbps: u32,

    /// Total global FORWARD packet-rate limit across all circuits in packets/sec (0 = unlimited).
    #[arg(long, default_value_t = 80000)]
    max_total_pps: u32,

    /// Interval in seconds between periodic stats log lines (0 to disable).
    #[arg(long, default_value_t = 60)]
    stats_interval_secs: u64,
}

fn resolve_host_port(spec: &str) -> Result<Vec<SocketAddr>> {
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let addrs: Vec<SocketAddr> = spec
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve peer relay endpoint '{spec}'"))?
        .collect();
    if addrs.is_empty() {
        bail!("peer relay endpoint '{spec}' resolved to zero addresses");
    }
    Ok(addrs)
}

fn parse_peer_relays(
    raw_udp: &[String],
    raw_tcp: &[String],
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>)> {
    let mut udp = Vec::new();
    let mut tcp = Vec::new();

    for entry in raw_udp {
        let s = entry.trim();
        if let Some(rest) = s.strip_prefix("tcp://") {
            for a in resolve_host_port(rest)? {
                if !tcp.contains(&a) {
                    tcp.push(a);
                }
            }
        } else {
            let clean = s.strip_prefix("udp://").unwrap_or(s);
            for a in resolve_host_port(clean)? {
                if !udp.contains(&a) {
                    udp.push(a);
                }
            }
        }
    }
    for entry in raw_tcp {
        let s = entry.trim();
        let clean = s.strip_prefix("tcp://").unwrap_or(s);
        for a in resolve_host_port(clean)? {
            if !tcp.contains(&a) {
                tcp.push(a);
            }
        }
    }
    Ok((udp, tcp))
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
    let (peer_relays, peer_tcp_relays) = parse_peer_relays(&cli.peer_relay, &cli.peer_tcp_relay)?;
    let mut allowed_relay_ids = Vec::with_capacity(cli.allow_relay_id.len());
    for hex_id in &cli.allow_relay_id {
        let id = NodeId::from_hex(hex_id.trim())
            .map_err(|e| anyhow::anyhow!("invalid --allow-relay-id '{hex_id}': {e}"))?;
        if !allowed_relay_ids.contains(&id) {
            allowed_relay_ids.push(id);
        }
    }

    let config = RelayConfig {
        listen_addrs: cli.listen,
        tcp_listen_addrs: cli.tcp_listen,
        slots: cli.slots,
        per_ip: cli.per_ip,
        work_capacity: cli.work_capacity,
        work_interval_ms: cli.work_interval_ms,
        rate_limits: RelayRateLimits::from_mbps_and_pps(
            cli.max_circuit_mbps,
            cli.max_circuit_pps,
            cli.max_total_mbps,
            cli.max_total_pps,
        ),
        stats_interval: Duration::from_secs(cli.stats_interval_secs),
        state_dir: cli.state_dir,
        advertise_udp_addrs: cli.advertise_udp,
        advertise_tcp_addrs: cli.advertise_tcp,
        peer_relays,
        peer_tcp_relays,
        allowed_relay_ids,
        enable_gossip: !cli.no_relay_gossip,
    };

    let server = RelayServer::bind(config).await?;
    let _ = server.run(wait_for_shutdown_signal()).await?;
    Ok(())
}
