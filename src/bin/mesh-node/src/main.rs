use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use log::{info, warn};
use ncmesh::service::{
    MeshEvent, MeshService, MeshServiceConfig, PeerConfig, PeerEvent, TransportKind,
};
use ncmesh::store::DurableStore;
use ncmesh::stream::{MeshStreamMux, PORT_NORMFS, PORT_WEB, proxy_tcp_listener};
use ncmesh::{MeshAddress, NodeId, PublicKey};

/// Standalone NormaCore mesh peer node binary (post-quantum secure channel).
#[derive(Debug, Parser)]
#[command(name = "mesh-node", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate (or load existing) durable ML-DSA-65 identity derived from `.crypto_seed`.
    Keygen {
        /// Directory holding `.crypto_seed`, `identity.pub`, and `peers/` sequence state.
        #[arg(long)]
        state_dir: PathBuf,

        /// Optional external directory containing `.crypto_seed` (e.g. Station data directory).
        #[arg(long)]
        seed_dir: Option<PathBuf>,

        /// Optional path to also write a copy of the 1,952-byte public key.
        #[arg(long)]
        out_pub: Option<PathBuf>,
        /// Write a confidential two-key contact for out-of-band provisioning with --peer.
        #[arg(long)]
        out_contact: Option<PathBuf>,
    },

    /// Print this node's shareable `ncmesh://` address (with optional relay / LAN hints).
    Address {
        /// Directory holding `.crypto_seed` (or `--seed-dir`) and `identity.pub`.
        #[arg(long)]
        state_dir: PathBuf,

        /// Optional external directory containing `.crypto_seed` (e.g. Station data directory).
        #[arg(long)]
        seed_dir: Option<PathBuf>,

        /// Optional human label appended as `#<name>` to the `ncmesh://` URI.
        #[arg(long)]
        name: Option<String>,

        /// Optional Tier-2 UDP relay(s) to embed in the `ncmesh://` URI (omitting uses default/known relays).
        #[arg(short = 'r', long = "relay")]
        relays: Vec<String>,

        /// Optional Tier-3 TCP relay(s) to embed in the `ncmesh://` URI.
        #[arg(short = 't', long = "tcp-relay")]
        tcp_relays: Vec<String>,

        /// Optional direct UDP hint(s) (`?direct=HOST:PORT`) to embed in the `ncmesh://` URI.
        #[arg(long = "direct")]
        direct_addrs: Vec<String>,
    },

    /// Run the async multi-peer mesh endpoint.
    Run {
        /// Directory holding `.crypto_seed`, `identity.pub`, and `peers/` sequence state.
        #[arg(long)]
        state_dir: PathBuf,

        /// Optional external directory containing `.crypto_seed` (e.g. Station data directory).
        #[arg(long)]
        seed_dir: Option<PathBuf>,

        /// Optional human label included as `#<name>` in shareable `ncmesh://` addresses.
        #[arg(long)]
        name: Option<String>,

        /// Local UDP socket address to bind.
        #[arg(short = 'l', long, default_value = "[::]:0")]
        listen: SocketAddr,

        /// Tier-2 open `mesh-relay` UDP server address(es) for ID broadcast & NAT traversal.
        #[arg(short = 'r', long = "relay")]
        relays: Vec<String>,

        /// Tier-3 open `mesh-relay` TCP fallback address(es) when outbound UDP is blocked.
        #[arg(short = 't', long = "tcp-relay")]
        tcp_relays: Vec<String>,

        /// Opt in to resolving `DEFAULT_RELAY_HOSTS` (`mesh.normacore.dev`).
        #[arg(long)]
        use_default_relays: bool,

        /// Opt in to automatic pure-mesh discovery and RTT probing of verified community relays.
        #[arg(long)]
        community_relays: bool,

        /// Private two-key contact file with optional direct UDP address: `<CONTACT_PATH>[@HOST:PORT]`.
        #[arg(short = 'p', long = "peer")]
        peers: Vec<String>,

        /// Private two-key URI for first pairing or public ID for a saved peer.
        #[arg(short = 'c', long = "connect")]
        connect_addrs: Vec<String>,

        /// Maximum number of peers.
        #[arg(long, default_value_t = 128)]
        max_peers: usize,

        /// Print the permanent private address on stdout at startup. Anyone who has it can pair.
        #[arg(long)]
        print_address: bool,

        /// Silence before pinging a peer, in milliseconds (default: 2000).
        #[arg(long)]
        direct_keepalive_ms: Option<u64>,

        /// Further silence before trying another relay, in milliseconds (default: 1000).
        #[arg(long)]
        direct_dead_ms: Option<u64>,

        /// Total silence before closing the session and its streams, in milliseconds (default: 10000).
        #[arg(long)]
        peer_timeout_ms: Option<u64>,

        /// Optional relay presence keepalive interval override in milliseconds (default: 10000).
        #[arg(long)]
        discovery_keepalive_ms: Option<u64>,

        /// Disable automatic relay -> direct UDP hole-punch probing (keep traffic relayed).
        #[arg(long)]
        no_direct_upgrade: bool,

        /// Use relayed transport and suppress local direct endpoint hints.
        #[arg(long)]
        relay_only: bool,

        /// Emit path updates without identifiers for transport diagnostics.
        #[arg(long)]
        observe_paths: bool,

        /// Optional UTF-8 payload (`1..=8192` B) to send periodically to connected peers.
        #[arg(long)]
        send_message: Option<String>,

        /// Interval in milliseconds for `--send-message`.
        #[arg(long, default_value_t = 500)]
        send_interval_ms: u64,

        /// Optional: exit cleanly (sending CLOSE) once at least N messages have arrived from every expected peer.
        #[arg(long)]
        exit_after_messages: Option<usize>,
    },

    /// Expose a remote Station's NormFS TCP server (`:8888`) and/or Web UI + WebSocket (`:8889`)
    /// on local `127.0.0.1` ports over an end-to-end encrypted post-quantum `mesh` session.
    Proxy {
        /// Directory holding `.crypto_seed`, `identity.pub`, and `peers/` sequence state.
        #[arg(long)]
        state_dir: PathBuf,

        /// Optional external directory containing `.crypto_seed`.
        #[arg(long)]
        seed_dir: Option<PathBuf>,

        /// Optional human label for this client node.
        #[arg(long)]
        name: Option<String>,

        /// Local UDP socket address to bind for mesh transport.
        #[arg(short = 'l', long, default_value = "[::]:0")]
        listen: SocketAddr,

        /// Tier-2 open `mesh-relay` UDP server address(es).
        #[arg(short = 'r', long = "relay")]
        relays: Vec<String>,

        /// Tier-3 open `mesh-relay` TCP fallback address(es).
        #[arg(short = 't', long = "tcp-relay")]
        tcp_relays: Vec<String>,

        /// Opt in to resolving `DEFAULT_RELAY_HOSTS` (`mesh.normacore.dev`).
        #[arg(long)]
        use_default_relays: bool,

        /// Opt in to automatic pure-mesh discovery and RTT probing of verified community relays.
        #[arg(long)]
        community_relays: bool,

        /// Use relayed transport and suppress local direct endpoint hints.
        #[arg(long)]
        relay_only: bool,

        /// Target Station `ncmesh://...` address, public or private (mutually exclusive with `--peer`).
        #[arg(short = 'c', long = "connect")]
        connect: Option<String>,

        /// Target Station private `.contact` file (`<CONTACT_PATH>[@HOST:PORT]`, alternative to `--connect`).
        #[arg(short = 'p', long = "peer")]
        peer: Option<String>,

        /// Local TCP address to expose remote NormFS TCP server (`PORT_NORMFS = 1`).
        /// Defaults to `127.0.0.1:8888` when neither `--normfs-listen` nor `--web-listen` is specified.
        #[arg(long)]
        normfs_listen: Option<SocketAddr>,

        /// Local TCP address to expose remote Station Web UI + WebSocket (`PORT_WEB = 2`).
        /// Defaults to `127.0.0.1:8889` when neither `--normfs-listen` nor `--web-listen` is specified.
        #[arg(long)]
        web_listen: Option<SocketAddr>,

        /// Maximum concurrent local TCP connections per proxied listener.
        #[arg(long, default_value_t = 32)]
        max_connections: usize,
    },
}

fn open_store(state_dir: &Path, seed_dir: Option<&Path>) -> Result<DurableStore> {
    match seed_dir {
        Some(sd) => DurableStore::open_with_seed_dir(state_dir, sd).with_context(|| {
            format!(
                "failed to open state dir {} with seed dir {}",
                state_dir.display(),
                sd.display()
            )
        }),
        None => DurableStore::open(state_dir)
            .with_context(|| format!("failed to open state dir {}", state_dir.display())),
    }
}

// Never include a private share or user-supplied label in diagnostics.
fn redact_uri_for_diag(_: &str) -> &'static str {
    "ncmesh://[REDACTED]?[REDACTED]"
}

fn parse_peer_spec(spec: &str) -> Result<(PeerConfig, Option<MeshAddress>)> {
    let (contact_path_str, direct) = match spec.rsplit_once('@') {
        Some((left, right)) if right.contains(':') => (left, vec![right.to_owned()]),
        _ => (spec, Vec::new()),
    };
    let (ips, hosts) = ncmesh::dns::Hosts::parse(&[], &[], &direct)?;
    let contact_path = Path::new(contact_path_str);
    let raw = fs::read(contact_path)
        .with_context(|| format!("failed to read peer contact {}", contact_path.display()))?;
    let public_key = PublicKey::from_contact_bytes(&raw)
        .with_context(|| format!("invalid peer contact in {}", contact_path.display()))?;
    let name = contact_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_owned);
    let named = (!hosts.is_empty()).then(|| {
        let mut addr = MeshAddress::new(public_key.node_id());
        addr.hosts = hosts;
        addr
    });
    Ok((
        PeerConfig {
            public_key,
            direct_addr: ips.direct.first().copied(),
            name,
        },
        named,
    ))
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

    match cli.command {
        Commands::Keygen {
            state_dir,
            seed_dir,
            out_pub,
            out_contact,
        } => {
            let store = open_store(&state_dir, seed_dir.as_deref())?;
            let (_seed, pk) = store
                .load_or_generate_identity()
                .context("failed to load or generate ML-DSA-65 identity")?;
            if let Some(out) = out_contact {
                DurableStore::write_contact(&out, &pk)?;
            }
            if let Some(out) = out_pub {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, pk.as_bytes())
                    .with_context(|| format!("failed to write {}", out.display()))?;
            }
            println!("{}", pk.node_id());
            Ok(())
        }
        Commands::Address {
            state_dir,
            seed_dir,
            name,
            relays,
            tcp_relays,
            direct_addrs,
        } => {
            let pk = match DurableStore::read_only_identity(&state_dir, seed_dir.as_deref())
                .context("failed to inspect existing ML-DSA-65 identity")?
            {
                Some(existing_pk) => existing_pk,
                None => {
                    let store = open_store(&state_dir, seed_dir.as_deref())?;
                    let (_seed, generated_pk) = store
                        .load_or_generate_identity()
                        .context("failed to load or generate ML-DSA-65 identity")?;
                    generated_pk
                }
            };
            let id = pk.node_id();
            let (ips, hosts) = ncmesh::dns::Hosts::parse(&relays, &tcp_relays, &direct_addrs)?;
            let mut addr = MeshAddress::new(id)
                .with_relays(ips.udp)
                .with_tcp_relays(ips.tcp)
                .with_direct_addrs(ips.direct);
            addr.hosts = hosts;
            if let Some(n) = name {
                addr = addr.with_name(n);
            }
            info!(
                "node_id={} short={} overlay_ipv6={}",
                id,
                addr.qualified_name(),
                id.overlay_ipv6()
            );
            println!("{}", addr.to_uri());
            Ok(())
        }
        Commands::Run {
            state_dir,
            seed_dir,
            name,
            listen,
            relays,
            tcp_relays,
            use_default_relays,
            community_relays,
            peers,
            connect_addrs,
            max_peers,
            print_address,
            direct_keepalive_ms,
            direct_dead_ms,
            peer_timeout_ms,
            discovery_keepalive_ms,
            no_direct_upgrade,
            relay_only,
            observe_paths,
            send_message,
            send_interval_ms,
            exit_after_messages,
        } => {
            if let Some(target) = exit_after_messages {
                if target == 0 {
                    bail!("--exit-after-messages requires >= 1");
                }
                if peers.is_empty() && connect_addrs.is_empty() && !print_address {
                    bail!(
                        "--exit-after-messages requires at least one --peer, --connect, or --print-address"
                    );
                }
            }

            let mut parsed_peers = Vec::with_capacity(peers.len());
            let mut parsed_addresses = Vec::with_capacity(connect_addrs.len());
            for spec in &peers {
                let (p, named) = parse_peer_spec(spec)?;
                parsed_peers.push(p);
                parsed_addresses.extend(named);
            }
            for uri in &connect_addrs {
                let addr = MeshAddress::parse(uri).map_err(|e| {
                    anyhow!(
                        "invalid --connect address {:?}: {e}",
                        redact_uri_for_diag(uri)
                    )
                })?;
                parsed_addresses.push(addr);
            }

            let has_explicit_relays =
                !relays.is_empty() || !tcp_relays.is_empty() || use_default_relays;
            let mut cfg = MeshServiceConfig::new(state_dir, listen);
            cfg.root_seed_dir = seed_dir;
            cfg.node_name = name;
            cfg.set_relays(&relays, &tcp_relays)?;
            cfg.use_default_relays = use_default_relays;
            cfg.enable_community_relays = community_relays;
            cfg.peers = parsed_peers;
            cfg.peer_addresses = parsed_addresses;
            cfg.max_peers = max_peers.max(1);
            if no_direct_upgrade {
                cfg.auto_upgrade_direct = false;
            }
            if relay_only {
                cfg.relay_only = true;
                cfg.auto_upgrade_direct = false;
            }
            if let Some(ms) = direct_keepalive_ms {
                cfg.direct_keepalive_interval = Duration::from_millis(ms.max(100));
            }
            if let Some(ms) = direct_dead_ms {
                cfg.direct_dead_timeout = Duration::from_millis(ms.max(200));
            }
            if let Some(ms) = peer_timeout_ms {
                cfg.peer_timeout = Duration::from_millis(ms.max(1000));
            }
            if let Some(ms) = discovery_keepalive_ms {
                cfg.discovery_keepalive_interval = Duration::from_millis(ms.max(200));
            }

            let mut expected_peers: Vec<NodeId> =
                cfg.peers.iter().map(|p| p.public_key.node_id()).collect();
            for addr in &cfg.peer_addresses {
                if !expected_peers.contains(&addr.node_id) {
                    expected_peers.push(addr.node_id);
                }
            }
            let mut recv_counts: HashMap<NodeId, usize> =
                expected_peers.iter().map(|&id| (id, 0usize)).collect();

            let (handle, mut events, mut paths, join) = if observe_paths {
                let (handle, events, paths, join) = MeshService::start_observed(cfg).await?;
                (handle, events, Some(paths), join)
            } else {
                let (handle, events, join) = MeshService::start(cfg)
                    .await
                    .context("failed to start mesh-node service")?;
                (handle, events, None, join)
            };
            let public_addr = handle
                .shareable_address(has_explicit_relays)
                .await
                .map_err(|e| anyhow!("failed to build shareable address: {e}"))?;
            info!(
                "mesh-node {} ({}) listening on {} shareable={}",
                handle.local_node_id(),
                handle.local_node_id().overlay_ipv6(),
                handle.local_addr(),
                public_addr.to_uri()
            );

            if print_address {
                let address = handle
                    .private_address(has_explicit_relays)
                    .await
                    .map_err(|e| anyhow!("failed to read the private address: {e}"))?;
                println!("ADDRESS {}", address.to_uri());
                let _ = io::stdout().flush();
            }

            let shutdown_sig = wait_for_shutdown_signal();
            tokio::pin!(shutdown_sig);

            let send_enabled = send_message.is_some();
            let mut send_ticker =
                tokio::time::interval(Duration::from_millis(send_interval_ms.max(20)));
            send_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut goal_met_at: Option<tokio::time::Instant> = None;

            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_sig => {
                        info!("shutdown signal received; sending CLOSE to active peers");
                        break;
                    }
                    // An absolute deadline must win even when the receive
                    // queue is continuously ready and sending is disabled.
                    _ = async {
                        if let Some(deadline) = goal_met_at {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if goal_met_at.is_some() => break,
                    _ = send_ticker.tick(), if send_enabled => {
                        if let Some(msg) = &send_message {
                            for st in handle.all_statuses().await {
                                if st.connected
                                    && let Err(err) = handle.send_message(st.peer_id, msg.as_bytes().to_vec()).await
                                {
                                    warn!("send_message to {} failed: {err}", st.peer_id);
                                }
                            }
                        }
                    }
                    path = async { paths.as_mut().unwrap().recv().await }, if paths.is_some() => {
                        match path {
                            Some(PeerEvent::Active(status)) => {
                                let kind = match status.transport {
                                    Some(TransportKind::RelayedTcp { .. }) => "tcp-relay",
                                    Some(TransportKind::Relayed { .. }) => "udp-relay",
                                    Some(TransportKind::Direct(_)) => "direct",
                                    None => "unknown",
                                };
                                let hops = status.relay_trace.map_or(0, |trace| trace.hops().count());
                                println!("PATH active {kind} hops={hops}");
                            }
                            Some(PeerEvent::Closed { .. }) => println!("PATH closed"),
                            Some(PeerEvent::DuplicateDetected {
                                peer_id,
                                active_endpoint,
                                conflicting_endpoint,
                            }) => {
                                warn!(
                                    "DUPLICATE peer={peer_id} active={active_endpoint} conflicting={conflicting_endpoint}"
                                );
                            }
                            Some(PeerEvent::WaitingAuth {
                                peer_id,
                                next_request_at_ms,
                                retry_after_ms,
                            }) => {
                                println!(
                                    "PATH waiting_auth peer={peer_id} next_request_at_ms={next_request_at_ms} retry_after_ms={retry_after_ms}"
                                );
                            }
                            None => paths = None,
                        }
                    }
                    maybe_ev = events.recv() => {
                        let Some(ev) = maybe_ev else { break; };
                        match ev {
                            MeshEvent::PeerConnected { peer_id, transport } => {
                                println!("CONNECTED peer={peer_id} transport={transport:?}");
                                let _ = io::stdout().flush();
                                recv_counts.entry(peer_id).or_insert(0);
                                if let Some(msg) = &send_message {
                                    let _ = handle.send_message(peer_id, msg.as_bytes().to_vec()).await;
                                }
                            }
                            MeshEvent::PeerMigrated { peer_id, transport } => {
                                println!("MIGRATED peer={peer_id} transport={transport:?}");
                                let _ = io::stdout().flush();
                            }
                            MeshEvent::MessageReceived { peer_id, payload, .. } => {
                                let text = String::from_utf8_lossy(&payload);
                                println!("MESSAGE peer={peer_id} len={} text={text:?}", payload.len());
                                let _ = io::stdout().flush();
                                *recv_counts.entry(peer_id).or_insert(0) += 1;
                                if let Some(goal) = exit_after_messages
                                    && !recv_counts.is_empty()
                                    && recv_counts.values().all(|&c| c >= goal)
                                    && goal_met_at.is_none()
                                {
                                    // Send one final round so our peer also reaches its receive goal before we close.
                                    if let Some(msg) = &send_message {
                                        for &pid in recv_counts.keys() {
                                            let _ = handle.send_message(pid, msg.as_bytes().to_vec()).await;
                                        }
                                    }
                                    goal_met_at = Some(tokio::time::Instant::now() + Duration::from_millis(250));
                                }
                            }
                            MeshEvent::PeerClosed { peer_id, reason } => {
                                println!("CLOSED peer={peer_id} reason={reason}");
                                let _ = io::stdout().flush();
                            }
                            MeshEvent::DuplicatePeerDetected {
                                peer_id,
                                active_endpoint,
                                conflicting_endpoint,
                            } => {
                                warn!(
                                    "DUPLICATE peer={peer_id} active={active_endpoint} conflicting={conflicting_endpoint}"
                                );
                            }
                            MeshEvent::PeerWaitingAuth {
                                peer_id,
                                next_request_at_ms,
                                retry_after_ms,
                            } => {
                                println!(
                                    "WAITING_AUTH peer={peer_id} next_request_at_ms={next_request_at_ms} retry_after_ms={retry_after_ms}"
                                );
                                let _ = io::stdout().flush();
                            }
                        }
                    }

                }
            }

            drop(events);
            drop(paths);
            handle.shutdown().await;
            let _ = join.await;
            Ok(())
        }
        Commands::Proxy {
            state_dir,
            seed_dir,
            name,
            listen,
            relays,
            tcp_relays,
            use_default_relays,
            community_relays,
            relay_only,
            connect,
            peer,
            normfs_listen,
            web_listen,
            max_connections,
        } => {
            let (parsed_peers, parsed_addresses, target_id) = match (connect, peer) {
                (Some(uri), None) => {
                    let addr = MeshAddress::parse(&uri).map_err(|e| {
                        anyhow!(
                            "invalid --connect address {:?}: {e}",
                            redact_uri_for_diag(&uri)
                        )
                    })?;
                    let tid = addr.node_id;
                    (Vec::new(), vec![addr], tid)
                }
                (None, Some(spec)) => {
                    let (p, named) = parse_peer_spec(&spec)?;
                    let tid = p.public_key.node_id();
                    (vec![p], named.into_iter().collect(), tid)
                }
                _ => {
                    bail!(
                        "`mesh-node proxy` requires exactly one target: `--connect <ncmesh://...>` or `--peer <contact>`"
                    );
                }
            };

            let target_address = MeshAddress::new(target_id);
            let (bind_normfs, bind_web) = if normfs_listen.is_none() && web_listen.is_none() {
                (
                    Some("127.0.0.1:8888".parse::<SocketAddr>().unwrap()),
                    Some("127.0.0.1:8889".parse::<SocketAddr>().unwrap()),
                )
            } else {
                (normfs_listen, web_listen)
            };

            let normfs_listener = match bind_normfs {
                Some(addr) => Some(
                    tokio::net::TcpListener::bind(addr)
                        .await
                        .with_context(|| format!("failed to bind --normfs-listen {addr}"))?,
                ),
                None => None,
            };
            let web_listener = match bind_web {
                Some(addr) => Some(
                    tokio::net::TcpListener::bind(addr)
                        .await
                        .with_context(|| format!("failed to bind --web-listen {addr}"))?,
                ),
                None => None,
            };

            let mut cfg = MeshServiceConfig::new(state_dir, listen);
            cfg.root_seed_dir = seed_dir;
            cfg.node_name = name;
            cfg.set_relays(&relays, &tcp_relays)?;
            cfg.use_default_relays = use_default_relays;
            cfg.enable_community_relays = community_relays;
            if relay_only {
                cfg.relay_only = true;
                cfg.auto_upgrade_direct = false;
            }
            cfg.peers = parsed_peers;
            cfg.peer_addresses = parsed_addresses;

            let (handle, events, join) = MeshService::start(cfg)
                .await
                .context("failed to start mesh-node proxy service")?;
            let (mux, mut pass_events) = MeshStreamMux::new(handle.clone(), events);

            let mut proxy_tasks = tokio::task::JoinSet::new();
            if let Some(listener) = normfs_listener {
                let local = listener.local_addr()?;
                info!(
                    "NormFS TCP proxy listening on {local} -> {target_address} (port {PORT_NORMFS})"
                );
                println!("PROXY_NORMFS {local}");
                let mux_c = mux.clone();
                proxy_tasks.spawn(async move {
                    proxy_tcp_listener(listener, mux_c, target_id, PORT_NORMFS, max_connections)
                        .await
                        .context("NormFS TCP proxy stopped")
                });
            }
            if let Some(listener) = web_listener {
                let local = listener.local_addr()?;
                info!(
                    "Station Web/WS proxy listening on http://{local} -> {target_address} (port {PORT_WEB})"
                );
                println!("PROXY_WEB http://{local}");
                let mux_c = mux.clone();
                proxy_tasks.spawn(async move {
                    proxy_tcp_listener(listener, mux_c, target_id, PORT_WEB, max_connections)
                        .await
                        .context("Station Web/WS TCP proxy stopped")
                });
            }
            let _ = io::stdout().flush();

            let shutdown_sig = wait_for_shutdown_signal();
            tokio::pin!(shutdown_sig);

            let result = loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_sig => {
                        info!("shutdown signal received; closing mesh proxy");
                        break Ok(());
                    }
                    stopped = proxy_tasks.join_next() => {
                        break match stopped {
                            Some(Ok(Err(err))) => Err(err),
                            Some(Err(err)) => Err(err.into()),
                            _ => Err(anyhow!("proxy listener stopped unexpectedly")),
                        };
                    }
                    maybe_ev = pass_events.recv() => {
                        let Some(ev) = maybe_ev else { break Err(anyhow!("mesh proxy event stream closed unexpectedly")); };
                        match ev {
                            MeshEvent::PeerConnected { peer_id, transport } => {
                                info!("target station {peer_id} connected ({transport:?})");
                            }
                            MeshEvent::PeerMigrated { peer_id, transport } => {
                                info!("target station {peer_id} migrated route ({transport:?})");
                            }
                            MeshEvent::PeerClosed { peer_id, reason } => {
                                warn!("target station {peer_id} closed session (reason={reason})");
                            }
                            MeshEvent::DuplicatePeerDetected {
                                peer_id,
                                active_endpoint,
                                conflicting_endpoint,
                            } => {
                                warn!(
                                    "duplicate M1 rejected for station {peer_id} from {conflicting_endpoint} (live on {active_endpoint})"
                                );
                            }
                            MeshEvent::PeerWaitingAuth {
                                peer_id,
                                next_request_at_ms,
                                retry_after_ms,
                            } => {
                                info!(
                                    "station {peer_id} waiting auth (next_request_at_ms={next_request_at_ms}, retry_after_ms={retry_after_ms})"
                                );
                            }
                            MeshEvent::MessageReceived { .. } => {}
                        }
                    }
                }
            };

            proxy_tasks.shutdown().await;
            drop(pass_events);
            mux.shutdown().await;
            handle.shutdown().await;
            let _ = join.await;
            result
        }
    }
}
