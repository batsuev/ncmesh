//! `ncmesh-vpnd`: Linux kernel TUN daemon reflecting macOS `MeshTunnelExtension`.
//!
//! Manages 1..N concurrent `/dev/net/tun` interfaces backed by `ncmesh-vpn-core`,
//! applies Netlink addresses/routes/underlay bypasses, configures `systemd-resolved`
//! `~mesh` split DNS, watches Netlink underlay changes, and serves Unix-socket JSON IPC.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::sync::Arc;

use clap::Parser;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use log::{error, info};
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use ncmesh_vpn_linux::DaemonManager;
use ncmesh_vpn_linux::{LinuxVpnSettings, TunnelSpec};

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-vpnd",
    version,
    about = "ncmesh Linux kernel TUN daemon (supports single or multiple concurrent interfaces)"
)]
struct Args {
    /// Unix domain socket path for `ncmesh-vpnctl` JSON IPC.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Optional POSIX group name or numeric GID granted `0660` IPC socket access
    /// so an unprivileged `ncmesh-desktop` GUI can attach to the kernel daemon.
    #[arg(long)]
    socket_group: Option<String>,

    /// Primary TUN interface name (ignored when --tunnel is supplied).
    #[arg(long)]
    interface: Option<String>,

    /// Persistent state directory for the primary TUN interface.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Optional external root seed directory for the primary interface.
    #[arg(long)]
    seed_dir: Option<PathBuf>,

    /// Human-readable node label (without .mesh suffix).
    #[arg(long)]
    node_name: Option<String>,

    /// Local UDP bind address for ncmesh transport.
    #[arg(long, default_value = "[::]:0")]
    listen: SocketAddr,

    /// Additional or multi-interface tunnel spec: `<iface>:<state_dir>[:<dns_domain>]`.
    /// May be repeated to host multiple concurrent TUN interfaces in one daemon.
    #[arg(long = "tunnel")]
    tunnels: Vec<String>,

    /// Split-DNS routing domain for the primary interface (default: "mesh").
    #[arg(long)]
    dns_domain: Option<String>,

    /// Disable direct UDP probes and address hints (relay-only privacy mode).
    #[arg(long)]
    relay_only: bool,

    /// Opt in to pure-mesh community/volunteer edge relay discovery.
    #[arg(long)]
    community_relays: bool,

    /// Reject unknown inbound peer enrollments (strict paired-only mode).
    #[arg(long)]
    paired_only: bool,

    /// Do not include default operator relays.
    #[arg(long)]
    no_default_relays: bool,

    /// Disable local *.mesh split-DNS responder.
    #[arg(long)]
    no_split_dns: bool,

    /// Disable deterministic IPv4 overlay mapping (IPv6-only mode).
    #[arg(long)]
    no_cgnat_ipv4: bool,

    /// Skip calling `resolvectl` (leave host DNS untouched; @fd00::53 remains directly reachable).
    #[arg(long)]
    no_manage_dns: bool,

    /// Optional Exit Node peer ID or name to activate on startup.
    #[arg(long)]
    exit_node: Option<String>,

    /// Act as a server-side Exit Node (enable OS IP forwarding, scoped NAT/masquerade,
    /// and egress forwarding for explicitly authorized peers).
    #[arg(long)]
    exit_server: bool,

    /// Generate a fresh RAM-only identity (tmpfs/ramfs) and securely wipe +
    /// remove `.crypto_seed` and all state on shutdown (never writes to persistent disk).
    #[arg(long)]
    ephemeral: bool,

    /// Require a hardware-key-sealed `.crypto_seed.hwkey` unlocked only in RAM (`tmpfs`/`ramfs`)
    /// with continuous physical presence monitoring (stops tunnel and wipes RAM if unplugged).
    /// Supports any FIDO2 `hmac-secret` security key (YubiKey, Nitrokey, SoloKey, Titan, etc.)
    /// or HMAC-SHA1 Challenge-Response token. Enabled automatically when `.crypto_seed.hwkey` exists.
    #[arg(long, alias = "yubikey")]
    hwkey: bool,

    /// Optional WAN egress interface name for `--exit-server` NAT/masquerade
    /// (auto-detected from the host default gateway if omitted).
    #[arg(long)]
    exit_wan_iface: Option<String>,
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
fn parse_tunnel_spec_arg(raw: &str, args: &Args) -> Result<TunnelSpec, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!(
            "invalid --tunnel '{raw}': expected <iface>:<state_dir>[:<dns_domain>]"
        ));
    }
    let iface = parts[0].trim();
    let state_dir = PathBuf::from(parts[1].trim());
    if iface.is_empty() || state_dir.as_os_str().is_empty() {
        return Err(format!(
            "invalid --tunnel '{raw}': interface and state_dir must be non-empty"
        ));
    }
    let mut spec = TunnelSpec::new(iface, state_dir);
    spec.listen_addr = args.listen;
    spec.use_default_relays = !args.no_default_relays;
    spec.relay_only = args.relay_only;
    spec.community_relays_enabled = args.community_relays;
    spec.paired_only = args.paired_only;
    spec.split_dns = !args.no_split_dns;
    spec.cgnat_ipv4 = !args.no_cgnat_ipv4;
    spec.manage_dns = !args.no_manage_dns;
    spec.exit_server = args.exit_server;
    spec.ephemeral = args.ephemeral;
    spec.hwkey = args.hwkey;
    spec.exit_wan_interface = args.exit_wan_iface.clone();
    spec.exit_node_id = args.exit_node.clone();
    if parts.len() == 3 && !parts[2].trim().is_empty() {
        spec.dns_domain = Some(parts[2].trim().to_string());
    }
    validate_spec_flags(&spec)?;
    Ok(spec)
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
fn validate_spec_flags(spec: &TunnelSpec) -> Result<(), String> {
    if spec.ephemeral && spec.seed_dir.is_some() {
        return Err(
            "--ephemeral cannot be combined with --seed-dir (ephemeral identities must be generated fresh in RAM)"
                .to_string(),
        );
    }
    if spec.ephemeral && spec.hwkey {
        return Err(
            "--ephemeral cannot be combined with --hwkey (hardware key custody protects a persistent identity in RAM)"
                .to_string(),
        );
    }
    if spec.exit_server && spec.exit_node_id.is_some() {
        return Err(
            "--exit-server cannot be combined with --exit-node on the same interface".to_string(),
        );
    }
    Ok(())
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", test)),
    allow(dead_code)
)]
fn build_tunnel_specs(args: &Args, settings: &LinuxVpnSettings) -> Result<Vec<TunnelSpec>, String> {
    if !args.tunnels.is_empty() {
        return args
            .tunnels
            .iter()
            .map(|raw| parse_tunnel_spec_arg(raw, args))
            .collect();
    }

    let iface = args
        .interface
        .clone()
        .unwrap_or_else(|| settings.tunnel().default_interface_name().to_string());
    let state_dir = if args.ephemeral {
        args.state_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(settings.ephemeral().default_base_dir()))
    } else {
        args.state_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(settings.ipc().default_state_dir()).join(&iface))
    };

    let mut spec = TunnelSpec::new(iface, state_dir);
    spec.seed_dir = args.seed_dir.clone();
    spec.node_name = args.node_name.clone();
    spec.listen_addr = args.listen;
    spec.use_default_relays = !args.no_default_relays;
    spec.relay_only = args.relay_only;
    spec.community_relays_enabled = args.community_relays;
    spec.paired_only = args.paired_only;
    spec.split_dns = !args.no_split_dns;
    spec.cgnat_ipv4 = !args.no_cgnat_ipv4;
    spec.manage_dns = !args.no_manage_dns;
    spec.exit_server = args.exit_server;
    spec.ephemeral = args.ephemeral;
    spec.hwkey = args.hwkey;
    spec.exit_wan_interface = args.exit_wan_iface.clone();
    spec.dns_domain = args.dns_domain.clone();
    spec.exit_node_id = args.exit_node.clone();
    validate_spec_flags(&spec)?;
    Ok(vec![spec])
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    let settings = LinuxVpnSettings::default().with_socket_group(args.socket_group.clone());

    let specs = match build_tunnel_specs(&args, &settings) {
        Ok(s) => s,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let socket_path = args
        .socket
        .unwrap_or_else(|| PathBuf::from(settings.ipc().default_socket_path()));

    let ipc_server = match ncmesh_vpn_linux::ipc::unix_socket::UnixIpcServer::bind(
        socket_path.clone(),
        settings.clone(),
    ) {
        Ok(s) => s,
        Err(err) => {
            error!(
                "failed to bind IPC socket '{}': {err}",
                socket_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let manager = match DaemonManager::start_all(specs, settings.clone()).await {
        Ok(m) => m,
        Err(err) => {
            error!("failed to start ncmesh-vpnd: {err}");
            return ExitCode::FAILURE;
        }
    };

    info!(
        "ncmesh-vpnd ready on {} ({} tunnel(s))",
        ipc_server.socket_path().display(),
        manager.list_summaries().len()
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ipc_mgr = Arc::clone(&manager);
    let ipc_handler = Arc::new(move |req| {
        let m = Arc::clone(&ipc_mgr);
        async move { m.handle_ipc(req).await }
    });
    let ipc_task = tokio::spawn(async move {
        if let Err(err) = ipc_server.serve(ipc_handler, shutdown_rx).await {
            error!("IPC server exited with error: {err}");
        }
    });

    let mut hk_detached_rx = manager.subscribe_hwkey_detach();
    tokio::select! {
        _ = wait_for_shutdown_signal() => {
            info!("Shutdown signal received — tearing down Linux tunnels cleanly");
        }
        _ = async {
            loop {
                if *hk_detached_rx.borrow() {
                    break;
                }
                if hk_detached_rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => {
            info!("Enrolled hardware security key detached — all guarded tunnels locked and RAM seeds wiped; exiting");
        }
    }
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(settings.timers().shutdown_timeout(), ipc_task).await;
    manager.shutdown().await;
    ExitCode::SUCCESS
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
async fn wait_for_shutdown_signal() {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(s) = sigterm.as_mut() {
                let _ = s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn main() -> ExitCode {
    let _ = Args::parse();
    eprintln!("ncmesh-vpnd requires Linux (/dev/net/tun) or FreeBSD (/dev/tun).");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ephemeral_exit_server_spec_using_ram_base_dir() {
        let settings = LinuxVpnSettings::default();
        let args = Args::parse_from([
            "ncmesh-vpnd",
            "--interface",
            "ncmesh0",
            "--exit-server",
            "--ephemeral",
            "--exit-wan-iface",
            "eth0",
        ]);
        let specs = build_tunnel_specs(&args, &settings).expect("valid specs");
        assert_eq!(specs.len(), 1);
        let spec = &specs[0];
        assert!(spec.exit_server);
        assert!(spec.ephemeral);
        assert_eq!(spec.exit_wan_interface.as_deref(), Some("eth0"));
        assert_eq!(
            spec.state_dir,
            PathBuf::from(settings.ephemeral().default_base_dir())
        );
    }

    #[test]
    fn builds_paired_only_specs_for_primary_and_multi_tunnel() {
        let settings = LinuxVpnSettings::default();
        let single_args = Args::parse_from(["ncmesh-vpnd", "--paired-only"]);
        let single = build_tunnel_specs(&single_args, &settings).expect("valid single spec");
        assert_eq!(single.len(), 1);
        assert!(single[0].paired_only);

        let multi_args = Args::parse_from([
            "ncmesh-vpnd",
            "--paired-only",
            "--tunnel",
            "ncmesh0:/tmp/state0",
            "--tunnel",
            "ncmesh1:/tmp/state1:work",
        ]);
        let multi = build_tunnel_specs(&multi_args, &settings).expect("valid multi specs");
        assert_eq!(multi.len(), 2);
        assert!(multi[0].paired_only);
        assert!(multi[1].paired_only);
    }

    #[test]
    fn rejects_conflicting_exit_server_and_ephemeral_flag_combinations() {
        let settings = LinuxVpnSettings::default();
        let conflict_exit =
            Args::parse_from(["ncmesh-vpnd", "--exit-server", "--exit-node", "peer1"]);
        assert!(build_tunnel_specs(&conflict_exit, &settings).is_err());

        let conflict_seed = Args::parse_from([
            "ncmesh-vpnd",
            "--ephemeral",
            "--seed-dir",
            "/var/lib/ncmesh/seed",
        ]);
        assert!(build_tunnel_specs(&conflict_seed, &settings).is_err());

        let conflict_hwkey = Args::parse_from(["ncmesh-vpnd", "--ephemeral", "--hwkey"]);
        assert!(build_tunnel_specs(&conflict_hwkey, &settings).is_err());

        let hwkey_spec =
            build_tunnel_specs(&Args::parse_from(["ncmesh-vpnd", "--hwkey"]), &settings)
                .expect("valid --hwkey spec");
        assert!(hwkey_spec[0].hwkey);

        let yk_alias_spec =
            build_tunnel_specs(&Args::parse_from(["ncmesh-vpnd", "--yubikey"]), &settings)
                .expect("valid --yubikey alias spec");
        assert!(yk_alias_spec[0].hwkey);
    }
}
