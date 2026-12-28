pub mod federation;
mod settings;
mod webrtc;
mod ws;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use log::{debug, info, warn};
use ncmesh::cover;
use ncmesh::dns::{Dns, Hosts, parse_wss_host_port};
use ncmesh::protobuf::{self as pb, encode_endpoint};
pub use ncmesh::service::{
    ConnectDecision, DEFAULT_WAITING_AUTH_RETRY_MS, PeerAuthHook, PeerConnectHook,
};
use ncmesh::store::DurableStore;
use ncmesh::{
    CircuitId, EncodedPath, MonotonicClock, NodeId, RELAY_BIND_SIZE, RELAY_HELLO_SIZE,
    RELAY_MAX_SLOTS, RELAY_TCP_IDLE_TIMEOUT, RelayCandidate, RelayDatagramKind, RelayHop,
    RelayLink, RelayPeers, RelayRateLimits, RelayState, RelayTransport, RelayTrunkHeader,
    SigningSeed, UDP_CAP, canonicalize_socket_addr, random_bytes, relay_bind_encode,
    relay_bind_node, relay_challenge_check, relay_forward_unwrap, relay_forward_unwrap_ttl,
    relay_forward_wrap, relay_forward_wrap_ttl, relay_hello_encode, relay_hello_node,
    relay_peers_decode, relay_peers_encode, relay_trunk_decode, relay_trunk_encode,
    relay_trunk_step,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::federation::{
    BridgeTable, FederationEngine, OutboundTrunkPacket, PendingBindLookup, RelayDuplicateEvent,
    TrunkEndpoint, is_federation_packet,
};
pub use crate::federation::{RelayTier, VerifiedVolunteer, VolunteerPolicy};
pub use crate::webrtc::WEBRTC_CERT_SHA256;
use crate::webrtc::{BoundWebRtcListener, Outbound as WebRtcOutbound};
pub use crate::ws::TlsConfig;
use crate::ws::WsServer;

/// Diagnostic event emitted when a relay observes conflicting live endpoints
/// for the same `NodeId` (client or federated relay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateEvent {
    /// A client `NodeId` bound a new slot (not a handover) from `conflicting_ip`
    /// while already holding a live slot on this relay from `active_ip`.
    ClientMultiIpBind {
        node_id: NodeId,
        active_ip: IpAddr,
        conflicting_ip: IpAddr,
    },
    /// An authenticated relay handshake from `conflicting_endpoint` was rejected
    /// because `relay_id` already has a live trunk on `active_endpoint`.
    RelayEndpointConflict {
        relay_id: NodeId,
        active_endpoint: SocketAddr,
        conflicting_endpoint: SocketAddr,
    },
    /// Two distinct ML-DSA-65 signed LinkState advertisements arrived with the
    /// same `(relay_id, sequence)`.
    RelayLsaEquivocation {
        relay_id: NodeId,
        sequence: u64,
        via_neighbor: NodeId,
    },
}

/// Optional observer notified when duplicate-identity conflicts are detected.
pub type DuplicateObserver = Arc<dyn Fn(DuplicateEvent) + Send + Sync>;

#[derive(Clone)]
pub struct RelayConfig {
    /// Tier-2 UDP listener addresses (e.g. `0.0.0.0:47620` or `0.0.0.0:443`).
    pub listen_addrs: Vec<SocketAddr>,
    /// Tier-3 TCP listener addresses for UDP-blocked firewall fallback (e.g. `0.0.0.0:443`).
    pub tcp_listen_addrs: Vec<SocketAddr>,
    /// UDP addresses accepting WebRTC data channels from browser clients.
    pub webrtc_listen_addrs: Vec<SocketAddr>,
    pub slots: u32,
    pub per_ip: u32,
    pub work_capacity: u32,
    pub work_interval_ms: u64,
    pub rate_limits: RelayRateLimits,
    pub stats_interval: Duration,
    /// Optional state directory for persisting this relay's `ML-DSA-65` federation identity.
    pub state_dir: Option<PathBuf>,
    /// Optional public UDP endpoint(s) advertised to peer relays in gossip & LSAs.
    pub advertise_udp_addrs: Vec<SocketAddr>,
    /// Optional public TCP endpoint(s) advertised to peer relays in gossip & LSAs.
    pub advertise_tcp_addrs: Vec<SocketAddr>,
    /// Optional public WebRTC UDP endpoint(s) advertised to Core relays for browser discovery.
    pub advertise_webrtc_addrs: Vec<SocketAddr>,
    /// Optional public TLS WebSocket (`wss://`) `host:port` advertised to Core relays
    /// for browser discovery (verified via multi-`A`/`AAAA` DNS + TCP forwarding canary).
    pub advertise_wss: Option<String>,
    /// Seed neighbor relays dialed over UDP trunks (with automatic TCP fallback if also listed).
    pub peer_relays: Vec<SocketAddr>,
    /// Named federation seeds. Refreshed while this server is running.
    pub peer_hosts: Hosts,
    /// Seed neighbor relays dialed over Tier-3 TCP trunks (supports NATed/UDP-blocked edge relays).
    pub peer_tcp_relays: Vec<SocketAddr>,
    /// Optional hook invoked before admitting a client `HELLO` or `BIND`, keyed by
    /// the client's 48-byte public `NodeId`. Returning `false` drops the request
    /// immediately before cookie/slot processing. `None` admits all clients.
    pub client_connect_hook: Option<PeerConnectHook>,
    /// Optional hook invoked before admitting a peer relay into federation, keyed by
    /// the peer relay's 48-byte public `NodeId`. Returning `false` rejects handshakes,
    /// gossip, LSAs, and presence from that relay. `None` uses the open `/24` & `/48`
    /// subnet-diversity mesh policy.
    pub relay_connect_hook: Option<PeerConnectHook>,
    /// Optional tri-state client authorization hook supporting `Allow`, `Deny`, and
    /// deferred `WaitingAuth` wire replies on client `HELLO` / `BIND`. Takes precedence
    /// over `client_connect_hook` when set.
    pub client_auth_hook: Option<PeerAuthHook>,
    /// Optional tri-state federation relay authorization hook supporting `Allow`, `Deny`,
    /// and deferred `WaitingAuth` wire replies on `NeighborHello` / `AuthInit`. Takes
    /// precedence over `relay_connect_hook` when set.
    pub relay_auth_hook: Option<PeerAuthHook>,
    /// Default fallback retry interval advertised in `WAITING_AUTH` wire replies when
    /// an auth hook omits an explicit timestamp. Defaults to `2 s`.
    pub auth_wait_retry: Duration,
    /// Optional observer invoked when duplicate-identity conflicts are detected
    /// (multi-IP client binds without handover, duplicate relay endpoints, or
    /// relay LSA equivocation).
    pub duplicate_observer: Option<DuplicateObserver>,
    /// Enable automatic transitive relay discovery and peering via gossip.
    pub enable_gossip: bool,
    /// Accept un-allowlisted community/volunteer edge relays into an isolated Tier-1
    /// leaf pool (return-routable, `/24`+`/48` subnet-diverse, health-gated, excluded
    /// from Core LSAs/gossip/HRW and unable to evict Core relays).
    pub allow_volunteer_relays: bool,
    /// Allow loopback/private/CGNAT volunteer addresses when `allow_volunteer_relays`
    /// is enabled (for local integration tests only; keep `false` on public WAN relays).
    pub allow_non_global_volunteers: bool,
    /// Optional real TLS 1.3 + WebSocket (`wss://`) configuration multiplexed on `--tcp-listen`.
    pub tls: Option<TlsConfig>,
    /// Optional extra PEM CA roots trusted by active `wss://` volunteer canaries
    /// (in addition to WebPKI roots; primarily for local loopback TLS tests).
    pub wss_canary_roots_pem: Option<Vec<u8>>,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("listen_addrs", &self.listen_addrs)
            .field("tcp_listen_addrs", &self.tcp_listen_addrs)
            .field("webrtc_listen_addrs", &self.webrtc_listen_addrs)
            .field("slots", &self.slots)
            .field("per_ip", &self.per_ip)
            .field("work_capacity", &self.work_capacity)
            .field("work_interval_ms", &self.work_interval_ms)
            .field("rate_limits", &self.rate_limits)
            .field("stats_interval", &self.stats_interval)
            .field("state_dir", &self.state_dir)
            .field("advertise_udp_addrs", &self.advertise_udp_addrs)
            .field("advertise_tcp_addrs", &self.advertise_tcp_addrs)
            .field("advertise_webrtc_addrs", &self.advertise_webrtc_addrs)
            .field("advertise_wss", &self.advertise_wss)
            .field("peer_relays", &self.peer_relays)
            .field("peer_hosts", &self.peer_hosts)
            .field("peer_tcp_relays", &self.peer_tcp_relays)
            .field("client_connect_hook", &self.client_connect_hook.is_some())
            .field("relay_connect_hook", &self.relay_connect_hook.is_some())
            .field("client_auth_hook", &self.client_auth_hook.is_some())
            .field("relay_auth_hook", &self.relay_auth_hook.is_some())
            .field("auth_wait_retry", &self.auth_wait_retry)
            .field("duplicate_observer", &self.duplicate_observer.is_some())
            .field("enable_gossip", &self.enable_gossip)
            .field("allow_volunteer_relays", &self.allow_volunteer_relays)
            .field(
                "allow_non_global_volunteers",
                &self.allow_non_global_volunteers,
            )
            .field("tls", &self.tls)
            .field(
                "wss_canary_roots_pem_len",
                &self.wss_canary_roots_pem.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 47620)],
            tcp_listen_addrs: Vec::new(),
            webrtc_listen_addrs: Vec::new(),
            slots: 4096,
            // A peer takes one per transport, and an office shares one address.
            per_ip: 64,
            work_capacity: 1024,
            work_interval_ms: 1,
            rate_limits: RelayRateLimits::default(),
            stats_interval: Duration::from_secs(60),
            state_dir: None,
            advertise_udp_addrs: Vec::new(),
            advertise_tcp_addrs: Vec::new(),
            advertise_webrtc_addrs: Vec::new(),
            advertise_wss: None,
            peer_relays: Vec::new(),
            peer_hosts: Hosts::default(),
            peer_tcp_relays: Vec::new(),
            client_connect_hook: None,
            relay_connect_hook: None,
            client_auth_hook: None,
            relay_auth_hook: None,
            auth_wait_retry: settings::AuthWait::default_retry(),
            duplicate_observer: None,
            enable_gossip: true,
            allow_volunteer_relays: false,
            allow_non_global_volunteers: false,
            tls: None,
            wss_canary_roots_pem: None,
        }
    }
}

impl RelayConfig {
    pub fn validate(&self) -> Result<()> {
        if self.listen_addrs.is_empty()
            && self.tcp_listen_addrs.is_empty()
            && self.webrtc_listen_addrs.is_empty()
        {
            bail!("at least one --listen, --tcp-listen or --webrtc-listen address is required");
        }
        if self.slots == 0 || self.slots > RELAY_MAX_SLOTS {
            bail!("--slots must be between 1 and {RELAY_MAX_SLOTS}");
        }
        if self.per_ip == 0 {
            bail!("--per-ip must be >= 1");
        }
        if self.work_capacity == 0 {
            bail!("--work-capacity must be >= 1");
        }
        if self.work_interval_ms == 0 {
            bail!("--work-interval-ms must be >= 1");
        }
        if let Some(wss) = &self.advertise_wss
            && parse_wss_host_port(wss.as_bytes()).is_none()
        {
            bail!("--advertise-wss must be a valid host:port without scheme or path");
        }
        if let Some(tls) = &self.tls {
            if self.tcp_listen_addrs.is_empty() {
                bail!("--tls-cert/--tls-key requires at least one --tcp-listen address");
            }
            tls.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct AtomicRelayStats {
    pub packets_in: AtomicU64,
    pub challenges_sent: AtomicU64,
    pub peers_sent: AtomicU64,
    pub forwards_sent: AtomicU64,
    pub trunk_forwards_sent: AtomicU64,
    pub rejected: AtomicU64,
    pub send_errors: AtomicU64,
    /// Sampled during maintenance, periodic reporting and shutdown.
    pub active_circuits: AtomicU64,
    pub active_tcp_conns: AtomicU64,
    pub active_webrtc_conns: AtomicU64,
    pub active_peer_relays: AtomicU64,
    pub active_volunteers: AtomicU64,
    pub verified_volunteers: AtomicU64,
    /// Sampled during maintenance, periodic reporting and shutdown.
    pub active_bridges: AtomicU64,
    pub duplicate_client_binds: AtomicU64,
    pub duplicate_relays: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStatsSnapshot {
    pub packets_in: u64,
    pub challenges_sent: u64,
    pub peers_sent: u64,
    pub forwards_sent: u64,
    pub trunk_forwards_sent: u64,
    pub rejected: u64,
    pub send_errors: u64,
    pub active_circuits: u64,
    pub active_tcp_conns: u64,
    pub active_webrtc_conns: u64,
    pub active_peer_relays: u64,
    pub active_volunteers: u64,
    pub verified_volunteers: u64,
    pub active_bridges: u64,
    pub duplicate_client_binds: u64,
    pub duplicate_relays: u64,
}

impl AtomicRelayStats {
    pub fn snapshot(&self) -> RelayStatsSnapshot {
        RelayStatsSnapshot {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            challenges_sent: self.challenges_sent.load(Ordering::Relaxed),
            peers_sent: self.peers_sent.load(Ordering::Relaxed),
            forwards_sent: self.forwards_sent.load(Ordering::Relaxed),
            trunk_forwards_sent: self.trunk_forwards_sent.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
            active_circuits: self.active_circuits.load(Ordering::Relaxed),
            active_tcp_conns: self.active_tcp_conns.load(Ordering::Relaxed),
            active_webrtc_conns: self.active_webrtc_conns.load(Ordering::Relaxed),
            active_peer_relays: self.active_peer_relays.load(Ordering::Relaxed),
            active_volunteers: self.active_volunteers.load(Ordering::Relaxed),
            verified_volunteers: self.verified_volunteers.load(Ordering::Relaxed),
            active_bridges: self.active_bridges.load(Ordering::Relaxed),
            duplicate_client_binds: self.duplicate_client_binds.load(Ordering::Relaxed),
            duplicate_relays: self.duplicate_relays.load(Ordering::Relaxed),
        }
    }
}

fn encode_listener_client_path(
    socket_id: &[u8; 16],
    listener_local: SocketAddr,
    peer_addr: SocketAddr,
) -> Result<EncodedPath, ncmesh::MeshError> {
    let remote = canonicalize_socket_addr(peer_addr);
    let local = match (listener_local, remote) {
        (SocketAddr::V6(v6), SocketAddr::V4(_)) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6.port())
        }
        (loc, _) => canonicalize_socket_addr(loc),
    };
    EncodedPath::from_sockets(socket_id, 1, local, remote, &[])
}

#[derive(Clone)]
struct BoundUdpSocket {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    socket_id: [u8; 16],
    /// Set on a mesh UDP listener. A WebRTC socket carries real DTLS.
    cover: Option<Arc<SocketCover>>,
}

/// The QUIC shape of one UDP listener's traffic.
struct SocketCover {
    state: Mutex<cover::Cover>,
    started: std::time::Instant,
}

impl SocketCover {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(cover::Cover::new(settings::Cover::flows())),
            started: std::time::Instant::now(),
        })
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

/// Room for one covered datagram and a byte that shows it was too long.
const UDP_RX_BUF: usize = cover::UDP_DATAGRAM_CAP + 1;

impl BoundUdpSocket {
    fn encode_client_path(&self, peer_addr: SocketAddr) -> Result<EncodedPath, ncmesh::MeshError> {
        encode_listener_client_path(&self.socket_id, self.local_addr, peer_addr)
    }

    async fn send_to_peer(&self, payload: &[u8], dst_remote: SocketAddr) -> io::Result<usize> {
        let target = match (self.local_addr, dst_remote) {
            (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            (_, dst) => dst,
        };
        let Some(shape) = &self.cover else {
            return self.socket.send_to(payload, target).await;
        };
        let mut wire = [0u8; cover::OUT_CAP];
        let out = shape
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outgoing(dst_remote, payload, shape.now_ms(), &mut wire);
        let mut sent = Ok(0);
        for datagram in out.datagrams(&wire) {
            sent = self.socket.send_to(datagram, target).await;
        }
        sent
    }

    /// Takes the mesh packet out of a received datagram and moves it to the
    /// front of `buf`. Answers a greeting. Returns `None` when the datagram
    /// carried no mesh packet.
    async fn uncover(
        &self,
        peer_addr: SocketAddr,
        buf: &mut [u8; UDP_RX_BUF],
        len: usize,
    ) -> Option<usize> {
        let Some(shape) = &self.cover else {
            return Some(len);
        };
        let seen = shape
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .incoming(peer_addr, &buf[..len], shape.now_ms());
        match seen {
            cover::Incoming::Packet(std::borrow::Cow::Borrowed(packet)) => {
                let (at, n) = (len - packet.len(), packet.len());
                buf.copy_within(at..at + n, 0);
                Some(n)
            }
            // A packet that arrived in two parts.
            cover::Incoming::Packet(std::borrow::Cow::Owned(packet)) => {
                buf[..packet.len()].copy_from_slice(&packet);
                Some(packet.len())
            }
            cover::Incoming::Reply(reply) => {
                let _ = self.socket.send_to(&reply[..], peer_addr).await;
                None
            }
            cover::Incoming::Ignore => None,
        }
    }
}

struct BoundTcpListener {
    listener: Option<TcpListener>,
    local_addr: SocketAddr,
    socket_id: [u8; 16],
}

impl BoundTcpListener {
    fn encode_client_path(&self, peer_addr: SocketAddr) -> Result<EncodedPath, ncmesh::MeshError> {
        encode_listener_client_path(&self.socket_id, self.local_addr, peer_addr)
    }
}

struct TcpClientHandle {
    conn_id: u64,
    tx: mpsc::Sender<Box<[u8]>>,
}

struct OutboundTcpTrunk {
    tx: mpsc::Sender<Box<[u8]>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for OutboundTcpTrunk {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl OutboundTcpTrunk {
    async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

struct OutboundTcpFrame {
    peer_addr: SocketAddr,
    len: usize,
    buf: [u8; UDP_CAP],
}

enum InboundEvent {
    UdpPacket {
        sock_idx: usize,
        peer_addr: SocketAddr,
        len: usize,
        buf: [u8; UDP_RX_BUF],
    },
    TcpConnected {
        tcp_idx: usize,
        peer_addr: SocketAddr,
        conn_id: u64,
        tx: mpsc::Sender<Box<[u8]>>,
    },
    TcpPacket {
        tcp_idx: usize,
        peer_addr: SocketAddr,
        len: usize,
        buf: [u8; UDP_CAP],
    },
    TcpDisconnected {
        tcp_idx: usize,
        peer_addr: SocketAddr,
        conn_id: u64,
    },
    WebRtcConnected {
        idx: usize,
        peer_addr: SocketAddr,
        conn_id: u64,
    },
    WebRtcPacket {
        idx: usize,
        peer_addr: SocketAddr,
        len: usize,
        buf: [u8; UDP_CAP],
    },
    WebRtcDisconnected {
        idx: usize,
        peer_addr: SocketAddr,
        conn_id: u64,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum ListenerRef {
    Udp(usize),
    Tcp(usize),
    WebRtc(usize),
}

enum RelayCommand {
    SetClientConnectHook {
        hook: Option<PeerConnectHook>,
        done: oneshot::Sender<()>,
    },
    SetRelayConnectHook {
        hook: Option<PeerConnectHook>,
        done: oneshot::Sender<()>,
    },
    SetClientAuthHook {
        hook: Option<PeerAuthHook>,
        done: oneshot::Sender<()>,
    },
    SetRelayAuthHook {
        hook: Option<PeerAuthHook>,
        done: oneshot::Sender<()>,
    },
    NotifyClientAuthUpdated {
        peer_id: NodeId,
        done: oneshot::Sender<()>,
    },
    NotifyRelayAuthUpdated {
        relay_id: NodeId,
        done: oneshot::Sender<()>,
    },
    DisconnectPeer {
        peer_id: NodeId,
        done: oneshot::Sender<()>,
    },
    VerifiedVolunteers {
        done: oneshot::Sender<Vec<VerifiedVolunteer>>,
    },
}

/// Runtime control handle for a running [`RelayServer`].
#[derive(Clone)]
pub struct RelayHandle {
    cmd_tx: mpsc::Sender<RelayCommand>,
}

impl RelayHandle {
    /// Installs or clears the client connect hook (keyed by 48-byte public `NodeId`).
    pub async fn set_client_connect_hook(&self, hook: Option<PeerConnectHook>) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::SetClientConnectHook { hook, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Installs or clears the federation relay connect hook (keyed by 48-byte public `NodeId`).
    pub async fn set_relay_connect_hook(&self, hook: Option<PeerConnectHook>) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::SetRelayConnectHook { hook, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Installs or clears the tri-state client authorization hook (`Allow` / `Deny` / `WaitingAuth`).
    pub async fn set_client_auth_hook(&self, hook: Option<PeerAuthHook>) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::SetClientAuthHook { hook, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Installs or clears the tri-state federation relay authorization hook (`Allow` / `Deny` / `WaitingAuth`).
    pub async fn set_relay_auth_hook(&self, hook: Option<PeerAuthHook>) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::SetRelayAuthHook { hook, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Immediately wakes a client out of `WAITING_AUTH` (sending `AUTH_WAIT_READY` if
    /// the client is now allowed and a return endpoint/nonce was recorded).
    pub async fn notify_client_auth_updated(&self, peer_id: NodeId) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::NotifyClientAuthUpdated { peer_id, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Immediately wakes a federated peer relay out of `WAITING_AUTH` (sending
    /// `AUTH_WAIT_READY` if the relay is now allowed and a return endpoint/nonce was recorded).
    pub async fn notify_relay_auth_updated(&self, relay_id: NodeId) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::NotifyRelayAuthUpdated { relay_id, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Idempotently breaks all active client circuits, client TCP/WebRTC sockets,
    /// pending bind lookups, and federated relay trunks/handshakes associated with
    /// `peer_id`.
    pub async fn disconnect_peer(&self, peer_id: NodeId) -> Result<()> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::DisconnectPeer { peer_id, done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }

    /// Returns the bounded list of health-verified Tier-1 volunteer edge relays
    /// currently connected to this relay, ordered by link quality and uptime.
    pub async fn verified_volunteers(&self) -> Result<Vec<VerifiedVolunteer>> {
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(RelayCommand::VerifiedVolunteers { done })
            .await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("relay server stopped"))
    }
}

struct WaitingClientEntry {
    listener: ListenerRef,
    remote: SocketAddr,
    nonce: [u8; 16],
    next_retry_mono_ms: u64,
    next_request_at_ms: u64,
    retry_after_ms: u32,
    last_reply_ms: u64,
}

struct ClientCircuitMeta {
    node_id: NodeId,
    addr: SocketAddr,
    expires_ms: u64,
    last_dir_ms: u64,
    self_token: Option<[u8; ncmesh::RELAY_TOKEN_SIZE]>,
}

pub struct RelayServer {
    dns: Dns,
    config: RelayConfig,
    _identity_store: Option<DurableStore>,
    sockets: Vec<BoundUdpSocket>,
    tcp_listeners: Vec<BoundTcpListener>,
    tcp_clients: HashMap<(usize, SocketAddr), TcpClientHandle>,
    ws_server: Option<Arc<WsServer>>,
    wss_tls_client: Arc<rustls::ClientConfig>,
    webrtc_listeners: Vec<BoundWebRtcListener>,
    /// Connection ID of each open data channel.
    webrtc_clients: HashMap<(usize, SocketAddr), u64>,
    outbound_tcp_trunks: HashMap<SocketAddr, OutboundTcpTrunk>,
    out_tcp_in_tx: mpsc::Sender<OutboundTcpFrame>,
    out_tcp_in_rx: Option<mpsc::Receiver<OutboundTcpFrame>>,
    client_connect_hook: Option<PeerConnectHook>,
    client_auth_hook: Option<PeerAuthHook>,
    waiting_clients: HashMap<NodeId, WaitingClientEntry>,
    duplicate_observer: Option<DuplicateObserver>,
    /// O(1) index of active client `(slot_idx, ip)` per `NodeId` for detecting
    /// concurrent multi-IP binds without scanning the relay slot table.
    client_slots_by_node: HashMap<NodeId, Vec<(u16, IpAddr)>>,
    cmd_tx: mpsc::Sender<RelayCommand>,
    cmd_rx: Option<mpsc::Receiver<RelayCommand>>,
    live_clients: Vec<(NodeId, u16)>,
    /// O(1) index of active client circuits for authenticating `RelaysRequest`
    /// without scanning the relay slot table.
    live_client_circuits: HashMap<CircuitId, ClientCircuitMeta>,
    canary_tasks: tokio::task::JoinSet<(NodeId, bool, Option<bool>)>,
    canary_in_flight: HashSet<NodeId>,
    state: RelayState,
    federation: FederationEngine,
    trunk_budgets: HashMap<NodeId, ncmesh::TrunkBudget>,
    bridges: BridgeTable,
    pending_bind_lookups: Vec<PendingBindLookup>,
    clock: Arc<MonotonicClock>,
    stats: Arc<AtomicRelayStats>,
}

fn generate_unique_socket_id(used: &[[u8; 16]]) -> Result<[u8; 16]> {
    let mut id = [0u8; 16];
    random_bytes(&mut id).context("failed to generate random socket_id")?;
    while id == [0u8; 16] || used.contains(&id) {
        random_bytes(&mut id).context("failed to regenerate socket_id")?;
    }
    Ok(id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum TcpSourceBucket {
    Ipv4([u8; 4]),
    Ipv6Prefix64([u8; 8]),
}

impl TcpSourceBucket {
    fn from_socket_addr(addr: SocketAddr) -> Self {
        match canonicalize_socket_addr(addr).ip() {
            IpAddr::V4(v4) => Self::Ipv4(v4.octets()),
            IpAddr::V6(v6) => {
                let oct = v6.octets();
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&oct[..8]);
                Self::Ipv6Prefix64(prefix)
            }
        }
    }
}

struct TcpPerIpLimiter {
    limit: u32,
    counts: Mutex<HashMap<TcpSourceBucket, u32>>,
}

struct TcpIpPermit {
    limiter: Arc<TcpPerIpLimiter>,
    bucket: TcpSourceBucket,
}

impl Drop for TcpIpPermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.limiter.counts.lock()
            && let Some(entry) = map.get_mut(&self.bucket)
        {
            if *entry <= 1 {
                map.remove(&self.bucket);
            } else {
                *entry -= 1;
            }
        }
    }
}

impl TcpPerIpLimiter {
    fn new(limit: u32) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            counts: Mutex::new(HashMap::new()),
        })
    }

    fn try_acquire(self: &Arc<Self>, peer_addr: SocketAddr) -> Option<TcpIpPermit> {
        let bucket = TcpSourceBucket::from_socket_addr(peer_addr);
        let mut map = self.counts.lock().ok()?;
        let cur = map.get(&bucket).copied().unwrap_or(0);
        if cur >= self.limit {
            return None;
        }
        map.insert(bucket, cur + 1);
        drop(map);
        Some(TcpIpPermit {
            limiter: Arc::clone(self),
            bucket,
        })
    }
}

// Own both halves in the connection task. Selecting between whole loops
// avoids cancelling a partial frame whenever the other side makes progress.
async fn write_tcp_packets(
    writer: tokio::net::tcp::OwnedWriteHalf,
    out_rx: &mut mpsc::Receiver<Box<[u8]>>,
) -> io::Result<()> {
    use tokio::io::{AsyncWriteExt, BufWriter};
    let mut writer = BufWriter::with_capacity(32 * 1024, writer);
    while let Some(first) = out_rx.recv().await {
        tokio::time::timeout(settings::TcpServer::write_timeout(), async {
            cover::write_tls_frame(&mut writer, &first).await?;
            for _ in 0..31 {
                let Ok(more) = out_rx.try_recv() else { break };
                cover::write_tls_frame(&mut writer, &more).await?;
            }
            writer.flush().await
        })
        .await??;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn tcp_client_worker(
    tcp_idx: usize,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    conn_id: u64,
    ip_permit: TcpIpPermit,
    permit: tokio::sync::OwnedSemaphorePermit,
    ev_tx: mpsc::Sender<InboundEvent>,
    ws_server: Option<Arc<WsServer>>,
    stats: Arc<AtomicRelayStats>,
) {
    use tokio::io::BufReader;

    let _ip_permit = ip_permit;
    let _permit = permit;
    let peer_canon = canonicalize_socket_addr(peer_addr);
    let _ = stream.set_nodelay(true);

    enum AcceptedTcp {
        Cover(TcpStream),
        WebSocket(ws::WsReader, ws::WsWriter),
    }

    // A client opens like a TLS client, inside a timeout. When real TLS +
    // WebSocket is enabled on this listener, ClientHellos carrying the native
    // cover tag enter the cover frame loop and all others fall through to real
    // TLS 1.3 + HTTP/WebSocket.
    let accepted = tokio::time::timeout(settings::Cover::handshake_timeout(), async {
        match ws_server {
            None => {
                cover::tls_accept(&mut stream).await?;
                Ok::<_, io::Error>(Some(AcceptedTcp::Cover(stream)))
            }
            Some(ws) => {
                let peek = cover::tls_peek_hello(&mut stream).await?;
                if peek.is_cover() {
                    cover::tls_accept_hello(&mut stream, peek).await?;
                    Ok(Some(AcceptedTcp::Cover(stream)))
                } else {
                    match ws::accept_websocket(stream, peek.into_raw(), &ws).await? {
                        Some((reader, writer)) => Ok(Some(AcceptedTcp::WebSocket(reader, writer))),
                        None => Ok(None),
                    }
                }
            }
        }
    })
    .await;
    let Ok(Ok(Some(accepted))) = accepted else {
        return;
    };

    let (out_tx, mut out_rx) = mpsc::channel::<Box<[u8]>>(settings::TcpServer::client_tx_queue());

    if ev_tx
        .send(InboundEvent::TcpConnected {
            tcp_idx,
            peer_addr: peer_canon,
            conn_id,
            tx: out_tx,
        })
        .await
        .is_err()
    {
        return;
    }

    match accepted {
        AcceptedTcp::Cover(stream) => {
            let (raw_reader, raw_writer) = stream.into_split();
            let read_packets = async {
                let mut reader = BufReader::with_capacity(32 * 1024, raw_reader);
                let mut buf = [0u8; UDP_CAP];
                while let Ok(Ok(Some(len))) = tokio::time::timeout(
                    RELAY_TCP_IDLE_TIMEOUT,
                    cover::read_tls_frame(&mut reader, &mut buf),
                )
                .await
                {
                    if ev_tx
                        .send(InboundEvent::TcpPacket {
                            tcp_idx,
                            peer_addr: peer_canon,
                            len,
                            buf,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = read_packets => {},
                _ = write_tcp_packets(raw_writer, &mut out_rx) => {},
            }
        }
        AcceptedTcp::WebSocket(mut reader, writer) => {
            let (pong_tx, mut pong_rx) =
                mpsc::channel::<Vec<u8>>(settings::WebSocket::pong_queue());
            let read_packets = async {
                let mut buf = [0u8; UDP_CAP];
                while let Ok(Ok(Some(len))) = tokio::time::timeout(
                    RELAY_TCP_IDLE_TIMEOUT,
                    ws::read_ws_frame(&mut reader, &mut buf, &pong_tx),
                )
                .await
                {
                    // WebSocket only carries client traffic, never inter-relay federation.
                    if is_federation_packet(&buf[..len]) {
                        stats.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if ev_tx
                        .send(InboundEvent::TcpPacket {
                            tcp_idx,
                            peer_addr: peer_canon,
                            len,
                            buf,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = read_packets => {},
                _ = ws::write_ws_packets(writer, &mut out_rx, &mut pong_rx, settings::TcpServer::write_timeout()) => {},
            }
        }
    }
    let _ = ev_tx
        .send(InboundEvent::TcpDisconnected {
            tcp_idx,
            peer_addr: peer_canon,
            conn_id,
        })
        .await;
}

fn spawn_outbound_tcp_trunk(
    peer_addr: SocketAddr,
    mut out_rx: mpsc::Receiver<Box<[u8]>>,
    in_tx: mpsc::Sender<OutboundTcpFrame>,
) -> tokio::task::JoinHandle<()> {
    use tokio::io::BufReader;

    let peer_canon = canonicalize_socket_addr(peer_addr);
    tokio::spawn(async move {
        loop {
            if out_rx.is_closed() {
                return;
            }
            // A trunk opens like a TLS client too, inside the connect timeout.
            let dialed = tokio::time::timeout(
                settings::TcpServer::trunk_connect_timeout(),
                cover::connect(peer_addr, cover::server_name()),
            )
            .await;
            let stream = match dialed {
                Ok(Ok(s)) => s,
                _ => {
                    tokio::time::sleep(settings::TcpServer::trunk_reconnect_delay()).await;
                    if out_rx.is_closed() {
                        return;
                    }
                    while out_rx.try_recv().is_ok() {}
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let (raw_reader, raw_writer) = stream.into_split();

            let read_packets = async {
                let mut reader = BufReader::with_capacity(32 * 1024, raw_reader);
                let mut rx_buf = [0u8; UDP_CAP];
                while let Ok(Ok(Some(len))) = tokio::time::timeout(
                    RELAY_TCP_IDLE_TIMEOUT,
                    cover::read_tls_frame(&mut reader, &mut rx_buf),
                )
                .await
                {
                    if in_tx
                        .send(OutboundTcpFrame {
                            peer_addr: peer_canon,
                            len,
                            buf: rx_buf,
                        })
                        .await
                        .is_err()
                    {
                        return true;
                    }
                }
                false
            };
            let shutdown_all = tokio::select! {
                closed = read_packets => closed,
                result = write_tcp_packets(raw_writer, &mut out_rx) => result.is_ok(),
            };
            if shutdown_all {
                return;
            }
            tokio::time::sleep(settings::TcpServer::trunk_reconnect_delay()).await;
        }
    })
}

fn reserve_trunk_frames(
    tx: &mpsc::Sender<Box<[u8]>>,
    count: usize,
) -> Option<mpsc::PermitIterator<'_, Box<[u8]>>> {
    tx.try_reserve_many(count).ok()
}

/// Active end-to-end client `HELLO -> CHALLENGE -> BIND -> FORWARD` canary probe
/// against a volunteer relay's advertised UDP or TCP endpoint. Detects blackhole
/// volunteers that answer Core trunk pings while dropping real client data.
async fn run_volunteer_canary(addr: SocketAddr, is_tcp: bool, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async move {
        let mut raw_a = [0u8; 48];
        let mut raw_b = [0u8; 48];
        let mut magic = [0u8; 32];
        if random_bytes(&mut raw_a).is_err()
            || random_bytes(&mut raw_b).is_err()
            || random_bytes(&mut magic).is_err()
        {
            return false;
        }
        let id_a = NodeId(raw_a);
        let id_b = NodeId(raw_b);
        if id_a == NodeId::ZERO || id_b == NodeId::ZERO || id_a == id_b {
            return false;
        }

        let canary_inner = pb::Probe {
            nonce: &magic,
            commitment: &raw_a,
            padding: &[0u8; 71],
        }
        .encode();
        if canary_inner.is_empty() {
            return false;
        }

        if is_tcp {
            use tokio::io::{AsyncWriteExt, BufReader, BufWriter};
            let (Ok(sa), Ok(sb)) = (
                cover::connect(addr, cover::server_name()).await,
                cover::connect(addr, cover::server_name()).await,
            ) else {
                return false;
            };
            let _ = sa.set_nodelay(true);
            let _ = sb.set_nodelay(true);
            let (ra, wa) = sa.into_split();
            let (rb, wb) = sb.into_split();
            let mut ra = BufReader::new(ra);
            let mut wa = BufWriter::new(wa);
            let mut rb = BufReader::new(rb);
            let mut wb = BufWriter::new(wb);

            let tcp_bind = async |r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
                                  w: &mut BufWriter<tokio::net::tcp::OwnedWriteHalf>,
                                  self_id: &NodeId,
                                  target_id: &NodeId|
                   -> Option<RelayPeers> {
                let mut nonce = [0u8; 16];
                random_bytes(&mut nonce).ok()?;
                let mut hello = [0u8; RELAY_HELLO_SIZE];
                relay_hello_encode(self_id, &nonce, &mut hello);
                cover::write_tls_frame(w, &hello).await.ok()?;
                w.flush().await.ok()?;

                let mut rx = [0u8; UDP_CAP];
                let clen = cover::read_tls_frame(r, &mut rx).await.ok()??;
                relay_challenge_check(&rx[..clen], self_id, &nonce).ok()?;

                let mut bind = [0u8; RELAY_BIND_SIZE];
                relay_bind_encode(&rx[..clen], self_id, &nonce, target_id, &mut bind).ok()?;
                cover::write_tls_frame(w, &bind).await.ok()?;
                w.flush().await.ok()?;

                let plen = cover::read_tls_frame(r, &mut rx).await.ok()??;
                relay_peers_decode(&rx[..plen], &nonce).ok()
            };

            if tcp_bind(&mut ra, &mut wa, &id_a, &NodeId::ZERO)
                .await
                .is_none()
            {
                return false;
            }
            let Some(peers_b) = tcp_bind(&mut rb, &mut wb, &id_b, &id_a).await else {
                return false;
            };
            let Some(cand) = peers_b.candidates.first() else {
                return false;
            };
            let mut fwd = [0u8; UDP_CAP];
            let Ok(flen) = relay_forward_wrap(&cand.circuit_id, &canary_inner, &mut fwd) else {
                return false;
            };
            if cover::write_tls_frame(&mut wb, &fwd[..flen]).await.is_err()
                || wb.flush().await.is_err()
            {
                return false;
            }
            let mut rx = [0u8; UDP_CAP];
            let Ok(Some(len)) = cover::read_tls_frame(&mut ra, &mut rx).await else {
                return false;
            };
            relay_forward_unwrap(&rx[..len]).is_ok_and(|(_, inner)| inner == canary_inner)
        } else {
            let bind_addr: SocketAddr = match addr {
                SocketAddr::V4(v4) if v4.ip().is_loopback() => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
                }
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(v6) if v6.ip().is_loopback() => {
                    SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0)
                }
                SocketAddr::V6(_) => {
                    SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
                }
            };
            let (Ok(sock_a), Ok(sock_b)) = (
                cover::Socket::bind(bind_addr).await,
                cover::Socket::bind(bind_addr).await,
            ) else {
                return false;
            };

            let udp_bind = async |sock: &cover::Socket,
                                  self_id: &NodeId,
                                  target_id: &NodeId|
                   -> Option<RelayPeers> {
                let mut nonce = [0u8; 16];
                random_bytes(&mut nonce).ok()?;
                let mut hello = [0u8; RELAY_HELLO_SIZE];
                relay_hello_encode(self_id, &nonce, &mut hello);
                sock.send_to(&hello, addr).await.ok()?;

                let mut rx = [0u8; UDP_CAP];
                let (clen, from) = sock.recv_from(&mut rx).await.ok()?;
                if canonicalize_socket_addr(from) != canonicalize_socket_addr(addr) {
                    return None;
                }
                relay_challenge_check(&rx[..clen], self_id, &nonce).ok()?;

                let mut bind = [0u8; RELAY_BIND_SIZE];
                relay_bind_encode(&rx[..clen], self_id, &nonce, target_id, &mut bind).ok()?;
                sock.send_to(&bind, addr).await.ok()?;

                let (plen, from2) = sock.recv_from(&mut rx).await.ok()?;
                if canonicalize_socket_addr(from2) != canonicalize_socket_addr(addr) {
                    return None;
                }
                relay_peers_decode(&rx[..plen], &nonce).ok()
            };

            if udp_bind(&sock_a, &id_a, &NodeId::ZERO).await.is_none() {
                return false;
            }
            let Some(peers_b) = udp_bind(&sock_b, &id_b, &id_a).await else {
                return false;
            };
            let Some(cand) = peers_b.candidates.first() else {
                return false;
            };
            let mut fwd = [0u8; UDP_CAP];
            let Ok(flen) = relay_forward_wrap(&cand.circuit_id, &canary_inner, &mut fwd) else {
                return false;
            };
            if sock_b.send_to(&fwd[..flen], addr).await.is_err() {
                return false;
            }
            let mut rx = [0u8; UDP_CAP];
            let Ok((len, from)) = sock_a.recv_from(&mut rx).await else {
                return false;
            };
            canonicalize_socket_addr(from) == canonicalize_socket_addr(addr)
                && relay_forward_unwrap(&rx[..len]).is_ok_and(|(_, inner)| inner == canary_inner)
        }
    })
    .await
    .unwrap_or(false)
}

/// Verifies that every resolved `A`/`AAAA` IP for a volunteer's advertised
/// `wss://` hostname is valid, bounded in count, includes the volunteer's own
/// observed trunk IP (proving ownership), and contains zero private/loopback
/// /CGNAT records when `allow_non_global` is false (anti-DNS-rebinding/SSRF).
fn validate_wss_resolved_ips(ep_ip: IpAddr, resolved: &[IpAddr], allow_non_global: bool) -> bool {
    let ep_canon = canonicalize_socket_addr(SocketAddr::new(ep_ip, 1)).ip();
    let mut unique: Vec<IpAddr> = Vec::new();
    for &ip in resolved {
        let canon = canonicalize_socket_addr(SocketAddr::new(ip, 1)).ip();
        if !unique.contains(&canon) {
            unique.push(canon);
        }
    }
    if unique.is_empty() || unique.len() > settings::Volunteer::max_wss_dns_addrs() {
        return false;
    }
    if !unique.contains(&ep_canon) {
        return false;
    }
    if !allow_non_global
        && unique
            .iter()
            .any(|ip| !ncmesh::service::is_global_wan_ip(*ip))
    {
        return false;
    }
    true
}

/// Resolves all `A`/`AAAA` records of a volunteer's advertised `wss://`
/// `host:port`, checks multi-DNS ownership and WAN scope on the full set, and
/// verifies real TLS 1.3 + RFC 6455 WebSocket forwarding on EVERY resolved IP
/// concurrently inside one bounded `timeout` budget so a malicious multi-`A`
/// volunteer cannot starve Core canary slots.
async fn verify_wss_multi_dns(
    ep_ip: IpAddr,
    wss_host_port: &str,
    allow_non_global: bool,
    tls_client: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> bool {
    let Some((raw_host, _port)) = wss_host_port.rsplit_once(':') else {
        return false;
    };
    let host_only = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_owned();
    let host_header = wss_host_port.to_owned();
    tokio::time::timeout(timeout, async move {
        let Ok(addrs) = tokio::net::lookup_host(host_header.as_str()).await else {
            return false;
        };
        let mut targets: Vec<SocketAddr> = Vec::new();
        let mut ips: Vec<IpAddr> = Vec::new();
        for raw in addrs {
            let canon = canonicalize_socket_addr(raw);
            if canon.port() == 0 {
                return false;
            }
            if !targets.contains(&canon) {
                targets.push(canon);
                ips.push(canon.ip());
            }
        }
        if !validate_wss_resolved_ips(ep_ip, &ips, allow_non_global) {
            return false;
        }
        let mut jobs = tokio::task::JoinSet::new();
        for target in targets {
            let h_only = host_only.clone();
            let h_hdr = host_header.clone();
            let tls = Arc::clone(&tls_client);
            jobs.spawn(
                async move { ws::run_wss_forwarding_canary(target, &h_only, &h_hdr, tls).await },
            );
        }
        while let Some(res) = jobs.join_next().await {
            if !matches!(res, Ok(true)) {
                jobs.abort_all();
                return false;
            }
        }
        true
    })
    .await
    .unwrap_or(false)
}

impl RelayServer {
    pub async fn bind(config: RelayConfig) -> Result<Self> {
        config.validate()?;
        let clock = Arc::new(MonotonicClock::new());
        let now_ms = clock.now_ms();
        let mut state = RelayState::new(
            config.slots,
            config.per_ip,
            config.work_capacity,
            config.work_interval_ms,
            now_ms,
        )
        .context("failed to initialize mesh relay state")?;
        state
            .set_limits(config.rate_limits, now_ms)
            .context("failed to configure open-relay FORWARD rate limits")?;

        let (identity_store, relay_seed) = if let Some(ref dir) = config.state_dir {
            let store = DurableStore::open(dir).with_context(|| {
                format!("failed to open relay state directory {}", dir.display())
            })?;
            let (seed, _pk) = store
                .load_or_generate_identity()
                .context("failed to load or generate relay ML-DSA-65 identity")?;
            (Some(store), seed)
        } else {
            (
                None,
                SigningSeed::generate().context("failed to generate ephemeral relay identity")?,
            )
        };

        let mut used_ids: Vec<[u8; 16]> =
            Vec::with_capacity(config.listen_addrs.len() + config.tcp_listen_addrs.len());
        let mut sockets = Vec::with_capacity(config.listen_addrs.len());
        for addr in &config.listen_addrs {
            let sock = UdpSocket::bind(addr)
                .await
                .with_context(|| format!("failed to bind Tier-2 UDP relay socket on {addr}"))?;
            let local_addr = sock
                .local_addr()
                .context("failed to query bound UDP socket local address")?;
            let socket_id = generate_unique_socket_id(&used_ids)?;
            used_ids.push(socket_id);
            sockets.push(BoundUdpSocket {
                socket: Arc::new(sock),
                local_addr,
                socket_id,
                cover: Some(SocketCover::new()),
            });
        }

        let ws_server = config
            .tls
            .as_ref()
            .map(|tls| WsServer::new(tls).map(Arc::new))
            .transpose()?;
        let wss_tls_client =
            ws::build_wss_canary_client_config(config.wss_canary_roots_pem.as_deref())?;

        let mut tcp_listeners = Vec::with_capacity(config.tcp_listen_addrs.len());
        for addr in &config.tcp_listen_addrs {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("failed to bind Tier-3 TCP relay listener on {addr}"))?;
            let local_addr = listener
                .local_addr()
                .context("failed to query bound TCP listener local address")?;
            let socket_id = generate_unique_socket_id(&used_ids)?;
            used_ids.push(socket_id);
            tcp_listeners.push(BoundTcpListener {
                listener: Some(listener),
                local_addr,
                socket_id,
            });
        }

        let mut webrtc_listeners = Vec::with_capacity(config.webrtc_listen_addrs.len());
        for addr in &config.webrtc_listen_addrs {
            let socket_id = generate_unique_socket_id(&used_ids)?;
            used_ids.push(socket_id);
            webrtc_listeners.push(BoundWebRtcListener::bind(*addr, socket_id).await?);
        }

        let adv_udp = config.advertise_udp_addrs.first().copied().or_else(|| {
            sockets
                .iter()
                .map(|s| s.local_addr)
                .find(|a| !a.ip().is_unspecified())
        });
        let adv_tcp = config
            .advertise_tcp_addrs
            .first()
            .copied()
            .or_else(|| {
                tcp_listeners
                    .iter()
                    .map(|l| l.local_addr)
                    .find(|a| !a.ip().is_unspecified())
            })
            .or_else(|| tcp_listeners.first().map(|l| l.local_addr));
        let adv_webrtc = config
            .advertise_webrtc_addrs
            .first()
            .copied()
            .or_else(|| {
                webrtc_listeners
                    .iter()
                    .map(|l| l.udp.local_addr)
                    .find(|a| !a.ip().is_unspecified())
            })
            .or_else(|| webrtc_listeners.first().map(|l| l.udp.local_addr));

        let mut federation = FederationEngine::new(
            relay_seed,
            adv_udp,
            adv_tcp,
            &config.peer_relays,
            &config.peer_tcp_relays,
            config.relay_connect_hook.clone(),
            config.enable_gossip,
        )
        .context("failed to initialize relay federation engine")?;
        federation.set_adv_webrtc(adv_webrtc);
        federation.set_adv_wss(config.advertise_wss.clone());
        federation.set_relay_auth_hook(config.relay_auth_hook.clone());
        let auth_wait_ms = settings::AuthWait::clamp_retry_ms(
            u32::try_from(config.auth_wait_retry.as_millis()).unwrap_or(u32::MAX),
            settings::AuthWait::default_retry_ms(),
        );
        federation.set_auth_wait_retry_ms(auth_wait_ms);
        federation.set_volunteer_policy(VolunteerPolicy {
            enabled: config.allow_volunteer_relays,
            allow_non_global: config.allow_non_global_volunteers,
            require_canary: config.allow_volunteer_relays,
        });

        let (out_tcp_in_tx, out_tcp_in_rx) = mpsc::channel(512);
        let (cmd_tx, cmd_rx) = mpsc::channel(settings::command_queue());
        let client_connect_hook = config.client_connect_hook.clone();
        let client_auth_hook = config.client_auth_hook.clone();
        let duplicate_observer = config.duplicate_observer.clone();

        let mut dns = Dns::default();
        dns.track([&config.peer_hosts]);
        Ok(Self {
            config,
            dns,
            _identity_store: identity_store,
            sockets,
            tcp_listeners,
            tcp_clients: HashMap::new(),
            ws_server,
            wss_tls_client,
            webrtc_listeners,
            webrtc_clients: HashMap::new(),
            outbound_tcp_trunks: HashMap::new(),
            out_tcp_in_tx,
            out_tcp_in_rx: Some(out_tcp_in_rx),
            client_connect_hook,
            client_auth_hook,
            waiting_clients: HashMap::new(),
            duplicate_observer,
            client_slots_by_node: HashMap::new(),
            cmd_tx,
            cmd_rx: Some(cmd_rx),
            live_clients: Vec::new(),
            live_client_circuits: HashMap::new(),
            canary_tasks: tokio::task::JoinSet::new(),
            canary_in_flight: HashSet::new(),
            state,
            federation,
            trunk_budgets: HashMap::new(),
            bridges: BridgeTable::new(),
            pending_bind_lookups: Vec::new(),
            clock,
            stats: Arc::new(AtomicRelayStats::default()),
        })
    }

    /// Returns a cloneable runtime control handle for updating connect hooks
    /// and disconnecting peers by public `NodeId` while `run()` is executing.
    pub fn handle(&self) -> RelayHandle {
        RelayHandle {
            cmd_tx: self.cmd_tx.clone(),
        }
    }

    /// This relay's self-certifying 48-byte `ML-DSA-65` `NodeId`.
    pub fn local_relay_id(&self) -> NodeId {
        self.federation.local_node_id()
    }

    /// Bound Tier-2 UDP listener addresses.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.sockets.iter().map(|s| s.local_addr).collect()
    }

    /// Bound Tier-3 TCP listener addresses.
    pub fn tcp_local_addrs(&self) -> Vec<SocketAddr> {
        self.tcp_listeners.iter().map(|l| l.local_addr).collect()
    }

    /// Bound WebRTC listener addresses.
    pub fn webrtc_local_addrs(&self) -> Vec<SocketAddr> {
        self.webrtc_listeners
            .iter()
            .map(|l| l.udp.local_addr)
            .collect()
    }

    /// `webrtc://ip:port` for each WebRTC listener.
    pub fn webrtc_urls(&self) -> Vec<String> {
        self.webrtc_local_addrs()
            .iter()
            .map(|addr| format!("webrtc://{addr}"))
            .collect()
    }

    pub fn stats(&self) -> Arc<AtomicRelayStats> {
        Arc::clone(&self.stats)
    }

    pub fn clock(&self) -> Arc<MonotonicClock> {
        Arc::clone(&self.clock)
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn resolve_listener_by_id(&self, socket_id: &[u8; 16]) -> Option<ListenerRef> {
        if let Some(i) = self.sockets.iter().position(|s| &s.socket_id == socket_id) {
            return Some(ListenerRef::Udp(i));
        }
        if let Some(i) = self
            .tcp_listeners
            .iter()
            .position(|l| &l.socket_id == socket_id)
        {
            return Some(ListenerRef::Tcp(i));
        }
        self.webrtc_listeners
            .iter()
            .position(|l| &l.udp.socket_id == socket_id)
            .map(ListenerRef::WebRtc)
    }

    fn record_sent_stat(&self, kind: Option<RelayDatagramKind>) {
        match kind {
            Some(RelayDatagramKind::Challenge) => {
                self.stats.challenges_sent.fetch_add(1, Ordering::Relaxed);
            }
            Some(RelayDatagramKind::Peers) => {
                self.stats.peers_sent.fetch_add(1, Ordering::Relaxed);
            }
            Some(RelayDatagramKind::Forward) => {
                self.stats.forwards_sent.fetch_add(1, Ordering::Relaxed);
            }
            Some(RelayDatagramKind::TrunkForward) => {
                self.stats
                    .trunk_forwards_sent
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    fn collect_live_local_clients(&self, now_ms: u64) -> Vec<(NodeId, u16)> {
        self.state
            .live_slots(now_ms)
            .into_iter()
            .map(|snap| (snap.node_id, snap.slot_idx))
            .collect()
    }

    fn ensure_outbound_tcp_connector(&mut self, peer_addr: SocketAddr) {
        let canon = canonicalize_socket_addr(peer_addr);
        if self.outbound_tcp_trunks.contains_key(&canon) {
            return;
        }
        let (tx, rx) = mpsc::channel::<Box<[u8]>>(settings::TcpServer::client_tx_queue());
        let task = spawn_outbound_tcp_trunk(canon, rx, self.out_tcp_in_tx.clone());
        self.outbound_tcp_trunks
            .insert(canon, OutboundTcpTrunk { tx, task });
    }

    async fn send_trunk_data(
        &mut self,
        dst: TrunkEndpoint,
        payload: &[u8],
        source: Option<(&ncmesh::RelaySlotSnapshot, u64)>,
    ) -> bool {
        let tx = if dst.is_tcp {
            let Some(tx) = self.tcp_trunk_sender(dst.addr) else {
                return false;
            };
            Some(tx.clone())
        } else {
            None
        };
        let mut slots = None;
        let frames = self.federation.wrap_trunk(dst, payload, |count, bytes| {
            if let Some(tx) = &tx {
                slots = reserve_trunk_frames(tx, count);
                if slots.is_none() {
                    return false;
                }
            }
            if let Some((source, now)) = source
                && !self
                    .state
                    .charge_trunk_source(source, count as u32, bytes, now)
            {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            true
        });
        let Some(frames) = frames else {
            return false;
        };
        if let Some(slots) = slots {
            for (slot, frame) in slots.zip(frames) {
                slot.send(frame.payload.into_boxed_slice());
            }
            return true;
        }
        for frame in frames {
            if !self.send_trunk_bytes(frame.dst, &frame.payload).await {
                return false;
            }
        }
        true
    }

    fn tcp_trunk_sender(&mut self, addr: SocketAddr) -> Option<&mpsc::Sender<Box<[u8]>>> {
        let addr = canonicalize_socket_addr(addr);
        if !self.outbound_tcp_trunks.contains_key(&addr) {
            if let Some(key) = self
                .tcp_clients
                .keys()
                .find(|(_, peer)| *peer == addr)
                .copied()
            {
                return Some(&self.tcp_clients[&key].tx);
            }
            if !self.federation.wants_tcp(addr) {
                return None;
            }
            self.ensure_outbound_tcp_connector(addr);
        }
        self.outbound_tcp_trunks.get(&addr).map(|conn| &conn.tx)
    }

    async fn send_trunk_bytes(&mut self, dst: TrunkEndpoint, payload: &[u8]) -> bool {
        let dst_canon = canonicalize_socket_addr(dst.addr);
        if dst.is_tcp {
            self.tcp_trunk_sender(dst_canon)
                .is_some_and(|tx| tx.try_send(payload.into()).is_ok())
        } else {
            let sock_opt = self
                .sockets
                .iter()
                .find(|s| s.local_addr.is_ipv6() == dst_canon.is_ipv6())
                .or_else(|| self.sockets.first());
            let Some(sock) = sock_opt else {
                self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            match sock.send_to_peer(payload, dst_canon).await {
                Ok(_) => true,
                Err(_) => {
                    self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        }
    }

    async fn send_to_listener_client(
        &self,
        listener: ListenerRef,
        remote: SocketAddr,
        payload: &[u8],
        kind: Option<RelayDatagramKind>,
    ) {
        match listener {
            ListenerRef::Udp(out_idx) => {
                match self.sockets[out_idx].send_to_peer(payload, remote).await {
                    Ok(_) => self.record_sent_stat(kind),
                    Err(err) => {
                        self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                        debug!(
                            "UDP send_to {} via {} failed: {err}",
                            remote, self.sockets[out_idx].local_addr
                        );
                    }
                }
            }
            ListenerRef::Tcp(tcp_idx) => {
                let remote_canon = canonicalize_socket_addr(remote);
                if let Some(client) = self.tcp_clients.get(&(tcp_idx, remote_canon)) {
                    let boxed: Box<[u8]> = payload.into();
                    match client.tx.try_send(boxed) {
                        Ok(()) => self.record_sent_stat(kind),
                        Err(_) => {
                            self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                            debug!("Tier-3 TCP relay tx queue full/closed for {remote_canon}");
                        }
                    }
                } else {
                    self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                    debug!("no live Tier-3 TCP session for {remote_canon} on listener {tcp_idx}");
                }
            }
            ListenerRef::WebRtc(idx) => {
                if self.send_to_webrtc_client(idx, remote, payload) {
                    self.record_sent_stat(kind);
                } else {
                    self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                    debug!("WebRTC client {remote} on listener {idx} is gone or too slow");
                }
            }
        }
    }

    fn send_to_webrtc_client(&self, idx: usize, remote: SocketAddr, payload: &[u8]) -> bool {
        self.webrtc_clients
            .get(&(idx, canonicalize_socket_addr(remote)))
            .is_some_and(|id| {
                self.webrtc_listeners[idx]
                    .tx
                    .try_send(WebRtcOutbound::Send(*id, payload.into()))
                    .is_ok()
            })
    }

    fn close_webrtc_client(&mut self, idx: usize, remote: SocketAddr) {
        if let Some(id) = self
            .webrtc_clients
            .remove(&(idx, canonicalize_socket_addr(remote)))
        {
            let _ = self.webrtc_listeners[idx]
                .tx
                .try_send(WebRtcOutbound::Close(id));
            self.stats
                .active_webrtc_conns
                .store(self.webrtc_clients.len() as u64, Ordering::Relaxed);
        }
    }

    async fn handle_command(&mut self, cmd: RelayCommand) {
        match cmd {
            RelayCommand::SetClientConnectHook { hook, done } => {
                self.client_connect_hook = hook;
                let _ = done.send(());
            }
            RelayCommand::SetRelayConnectHook { hook, done } => {
                self.federation.set_relay_connect_hook(hook);
                let _ = done.send(());
            }
            RelayCommand::SetClientAuthHook { hook, done } => {
                self.client_auth_hook = hook;
                let _ = done.send(());
            }
            RelayCommand::SetRelayAuthHook { hook, done } => {
                self.federation.set_relay_auth_hook(hook);
                let _ = done.send(());
            }
            RelayCommand::NotifyClientAuthUpdated { peer_id, done } => {
                let prev = self.waiting_clients.remove(&peer_id);
                if matches!(self.client_auth_decision(peer_id), ConnectDecision::Allow)
                    && let Some(entry) = prev
                {
                    let reply = pb::WaitingAuth {
                        nonce: &entry.nonce,
                        peer: self.federation.local_node_id().as_bytes(),
                        retry_after_ms: 0,
                        next_request_ms: Self::unix_now_ms(),
                        status: pb::AUTH_WAIT_READY,
                    }
                    .encode();
                    if !reply.is_empty() {
                        self.send_to_listener_client(entry.listener, entry.remote, &reply, None)
                            .await;
                    }
                }
                let _ = done.send(());
            }
            RelayCommand::NotifyRelayAuthUpdated { relay_id, done } => {
                let now = self.now_ms();
                self.federation.notify_relay_auth_updated(relay_id, now);
                self.flush_federation_io(now).await;
                let _ = done.send(());
            }
            RelayCommand::DisconnectPeer { peer_id, done } => {
                self.disconnect_peer_now(peer_id).await;
                let _ = done.send(());
            }
            RelayCommand::VerifiedVolunteers { done } => {
                let now = self.now_ms();
                let _ = done.send(self.federation.verified_volunteers(now));
            }
        }
    }

    fn unix_now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }

    fn client_auth_decision(&self, id: NodeId) -> ConnectDecision {
        if let Some(hook) = &self.client_auth_hook {
            return hook(id);
        }
        match &self.client_connect_hook {
            Some(hook) => ConnectDecision::from(hook(id)),
            None => ConnectDecision::Allow,
        }
    }

    fn resolve_client_auth_wait(&self, next_request_at_ms: Option<u64>) -> (u32, u64) {
        let now_unix = Self::unix_now_ms();
        let fallback = settings::AuthWait::clamp_retry_ms(
            u32::try_from(self.config.auth_wait_retry.as_millis()).unwrap_or(u32::MAX),
            settings::AuthWait::default_retry_ms(),
        );
        match next_request_at_ms {
            Some(target_ms) => {
                let raw_delta = target_ms.saturating_sub(now_unix);
                let retry_after_ms = settings::AuthWait::clamp_retry_ms(
                    u32::try_from(raw_delta).unwrap_or(u32::MAX),
                    fallback,
                );
                let clean_ts = if raw_delta == u64::from(retry_after_ms) {
                    target_ms
                } else {
                    now_unix.saturating_add(u64::from(retry_after_ms))
                };
                (retry_after_ms, clean_ts)
            }
            None => (fallback, now_unix.saturating_add(u64::from(fallback))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn defer_client(
        &mut self,
        src_listener: ListenerRef,
        peer_addr: SocketAddr,
        client_id: NodeId,
        nonce: [u8; 16],
        next_request_at_ms: Option<u64>,
        req_len: usize,
        now: u64,
    ) {
        let (retry_after_ms, clean_ts) = self.resolve_client_auth_wait(next_request_at_ms);
        let next_mono = now.saturating_add(u64::from(retry_after_ms));
        let can_reply = match self.waiting_clients.get_mut(&client_id) {
            Some(entry) => {
                let ok = entry.last_reply_ms == 0
                    || now.saturating_sub(entry.last_reply_ms)
                        >= settings::AuthWait::reply_cooldown_ms();
                if now >= entry.next_retry_mono_ms {
                    entry.next_retry_mono_ms = next_mono;
                    entry.next_request_at_ms = clean_ts;
                    entry.retry_after_ms = retry_after_ms;
                }
                entry.listener = src_listener;
                entry.remote = peer_addr;
                entry.nonce = nonce;
                if ok {
                    entry.last_reply_ms = now;
                }
                ok
            }
            None => {
                if self.waiting_clients.len() >= settings::AuthWait::max_tracked_peers() {
                    self.waiting_clients
                        .retain(|_, e| now < e.next_retry_mono_ms);
                }
                if self.waiting_clients.len() >= settings::AuthWait::max_tracked_peers()
                    && let Some(evict) = self
                        .waiting_clients
                        .iter()
                        .min_by_key(|(_, e)| e.next_retry_mono_ms)
                        .map(|(&id, _)| id)
                {
                    self.waiting_clients.remove(&evict);
                }
                self.waiting_clients.insert(
                    client_id,
                    WaitingClientEntry {
                        listener: src_listener,
                        remote: peer_addr,
                        nonce,
                        next_retry_mono_ms: next_mono,
                        next_request_at_ms: clean_ts,
                        retry_after_ms,
                        last_reply_ms: now,
                    },
                );
                true
            }
        };
        if !can_reply {
            return;
        }
        let (r_ms, r_ts) = self
            .waiting_clients
            .get(&client_id)
            .map_or((retry_after_ms, clean_ts), |e| {
                (e.retry_after_ms, e.next_request_at_ms)
            });
        let reply = pb::WaitingAuth {
            nonce: &nonce,
            peer: self.federation.local_node_id().as_bytes(),
            retry_after_ms: r_ms,
            next_request_ms: r_ts,
            status: pb::AUTH_WAIT_PENDING,
        }
        .encode();
        if !reply.is_empty() && reply.len() <= req_len {
            self.send_to_listener_client(src_listener, peer_addr, &reply, None)
                .await;
        }
    }

    async fn disconnect_peer_now(&mut self, peer_id: NodeId) {
        let now = self.now_ms();

        // 1. Tear down any local client circuits, TCP/WebRTC sessions, and pending binds.
        self.waiting_clients.remove(&peer_id);
        let cleared_paths = self.state.release_node(&peer_id);
        self.client_slots_by_node.remove(&peer_id);
        for path in cleared_paths {
            if let Ok(dec) = path.decode()
                && let Some(listener) = self.resolve_listener_by_id(&dec.socket_id)
            {
                match listener {
                    ListenerRef::Udp(_) => {}
                    ListenerRef::Tcp(tcp_idx) => {
                        let remote_canon = canonicalize_socket_addr(dec.remote);
                        self.tcp_clients.remove(&(tcp_idx, remote_canon));
                    }
                    ListenerRef::WebRtc(idx) => {
                        self.close_webrtc_client(idx, dec.remote);
                    }
                }
            }
        }
        self.pending_bind_lookups
            .retain(|p| p.client_node_id != peer_id);
        self.live_clients.retain(|(id, _)| *id != peer_id);
        self.live_client_circuits
            .retain(|_, meta| meta.node_id != peer_id);
        self.federation.purge_local_client_presence(peer_id);

        // 2. Tear down any federated peer relay neighbor, pending auth, bridges, and TCP trunks.
        let disconnected_trunks = self.federation.disconnect_relay(peer_id, now);
        self.trunk_budgets.remove(&peer_id);
        self.bridges.remove_relay(peer_id);
        for ep in disconnected_trunks {
            if ep.is_tcp {
                if let Some(conn) = self.outbound_tcp_trunks.remove(&ep.addr) {
                    conn.stop().await;
                }
                self.tcp_clients.retain(|(_, peer), _| *peer != ep.addr);
            }
        }

        // 3. Refresh gauges and push any topology updates to remaining neighbors.
        self.stats
            .active_circuits
            .store(self.state.active_circuits(now) as u64, Ordering::Relaxed);
        self.stats
            .active_tcp_conns
            .store(self.tcp_clients.len() as u64, Ordering::Relaxed);
        self.stats
            .active_webrtc_conns
            .store(self.webrtc_clients.len() as u64, Ordering::Relaxed);
        self.stats
            .active_bridges
            .store(self.bridges.retained_count() as u64, Ordering::Relaxed);
        self.flush_federation_io(now).await;
    }

    fn build_remote_candidates(
        &mut self,
        target_peer_id: &NodeId,
        max_count: usize,
        now_ms: u64,
    ) -> Vec<RelayCandidate> {
        let mut out = Vec::new();
        if max_count == 0 {
            return out;
        }
        let records = self.federation.cached_presence(target_peer_id, now_ms);
        let state_ref = &self.state;
        for rec in records {
            if out.len() >= max_count {
                break;
            }
            if let Some(bridge) =
                self.bridges
                    .get_or_insert(rec.home_short, rec.slot_idx, now_ms, |cid| {
                        state_ref.has_circuit(cid, now_ms)
                    })
                && !out
                    .iter()
                    .any(|c: &RelayCandidate| c.circuit_id == bridge.vcid)
            {
                out.push(RelayCandidate {
                    circuit_id: bridge.vcid,
                });
            }
        }
        out
    }

    async fn flush_federation_io(&mut self, now_ms: u64) {
        for tcp_addr in self.federation.drain_needed_tcp_connectors() {
            self.ensure_outbound_tcp_connector(tcp_addr);
        }
        let packets: Vec<OutboundTrunkPacket> = self.federation.drain_outbox();
        for pkt in packets {
            let _ = self.send_trunk_bytes(pkt.dst, &pkt.payload).await;
        }
        let resolved = self.federation.drain_resolved_clients();
        if !resolved.is_empty() && !self.pending_bind_lookups.is_empty() {
            self.complete_ready_bind_lookups(&resolved, now_ms).await;
        }
        for dup in self.federation.drain_duplicate_events() {
            self.stats.duplicate_relays.fetch_add(1, Ordering::Relaxed);
            let ev = match dup {
                RelayDuplicateEvent::DuplicateRelayEndpoint {
                    relay_id,
                    active_endpoint,
                    conflicting_endpoint,
                } => {
                    warn!(
                        "duplicate relay {} handshake from {} rejected (live trunk on {})",
                        &relay_id.to_string()[..12],
                        conflicting_endpoint,
                        active_endpoint
                    );
                    DuplicateEvent::RelayEndpointConflict {
                        relay_id,
                        active_endpoint,
                        conflicting_endpoint,
                    }
                }
                RelayDuplicateEvent::RelayLsaEquivocation {
                    relay_id,
                    sequence,
                    via_neighbor,
                } => {
                    warn!(
                        "relay LSA equivocation detected for {} at seq={} via {}",
                        &relay_id.to_string()[..12],
                        sequence,
                        &via_neighbor.to_string()[..12]
                    );
                    DuplicateEvent::RelayLsaEquivocation {
                        relay_id,
                        sequence,
                        via_neighbor,
                    }
                }
            };
            if let Some(obs) = &self.duplicate_observer {
                obs(ev);
            }
        }
        self.stats.active_peer_relays.store(
            self.federation.active_neighbor_count() as u64,
            Ordering::Relaxed,
        );
        self.stats.active_volunteers.store(
            self.federation.active_volunteer_count() as u64,
            Ordering::Relaxed,
        );
        self.stats.verified_volunteers.store(
            self.federation.verified_volunteer_count(now_ms) as u64,
            Ordering::Relaxed,
        );
    }

    fn record_client_bind_slot(
        &mut self,
        node_id: NodeId,
        slot_idx: u16,
        client_ip: IpAddr,
        is_handover: bool,
        now_ms: u64,
    ) {
        let state_ref = &self.state;
        let entry = self.client_slots_by_node.entry(node_id).or_default();
        entry.retain(|(s, _)| {
            state_ref
                .live_slot(*s, now_ms)
                .is_some_and(|snap| snap.node_id == node_id)
        });
        let already_known = entry.iter_mut().find(|(s, _)| *s == slot_idx);
        let conflict_ip = if let Some((_, ip)) = already_known {
            *ip = client_ip;
            None
        } else {
            let other = if !is_handover {
                entry
                    .iter()
                    .find(|(_, ip)| *ip != client_ip)
                    .map(|(_, ip)| *ip)
            } else {
                None
            };
            entry.push((slot_idx, client_ip));
            other
        };
        if let Some(active_ip) = conflict_ip {
            self.stats
                .duplicate_client_binds
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                "duplicate multi-IP client bind for {} from {} (live slot from {})",
                &node_id.to_string()[..12],
                client_ip,
                active_ip
            );
            if let Some(obs) = &self.duplicate_observer {
                obs(DuplicateEvent::ClientMultiIpBind {
                    node_id,
                    active_ip,
                    conflicting_ip: client_ip,
                });
            }
        }
    }

    async fn complete_ready_bind_lookups(&mut self, newly_resolved: &[NodeId], now_ms: u64) {
        let mut remaining = Vec::with_capacity(self.pending_bind_lookups.len());
        let drained = std::mem::take(&mut self.pending_bind_lookups);
        let mut pkt_buf = [0u8; UDP_CAP];

        for pending in drained {
            let hit = newly_resolved.contains(&pending.target_peer_id)
                || !self
                    .federation
                    .cached_presence(&pending.target_peer_id, now_ms)
                    .is_empty();
            let expired = now_ms >= pending.deadline_ms;
            if !hit && !expired {
                remaining.push(pending);
                continue;
            }
            let cands = if hit {
                self.build_remote_candidates(&pending.target_peer_id, 4, now_ms)
            } else {
                Vec::new()
            };
            let msg = RelayPeers {
                nonce: pending.bind_nonce,
                self_circuit: pending.self_circuit,
                self_token: pending.self_token,
                self_addr: pending.client_addr,
                peer_id: pending.target_peer_id,
                candidates: cands,
            };
            if let Ok(wlen) = relay_peers_encode(&msg, &mut pkt_buf) {
                self.send_to_listener_client(
                    pending.client_listener,
                    pending.client_addr,
                    &pkt_buf[..wlen],
                    Some(RelayDatagramKind::Peers),
                )
                .await;
            }
        }
        self.pending_bind_lookups = remaining;
    }

    async fn handle_outbound_tcp_trunk_frame(
        &mut self,
        peer_addr: SocketAddr,
        datagram: &[u8],
        tx_buf: &mut [u8; UDP_CAP],
    ) {
        self.stats.packets_in.fetch_add(1, Ordering::Relaxed);
        let now = self.now_ms();
        let trunk_ep = TrunkEndpoint {
            addr: canonicalize_socket_addr(peer_addr),
            is_tcp: true,
        };
        if is_federation_packet(datagram) {
            if let Some(packet) = self.receive_federation_frame(trunk_ep, datagram, now) {
                self.handle_trunk_forward(trunk_ep, &packet, tx_buf, now)
                    .await;
            }
            self.flush_federation_io(now).await;
            return;
        }
        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
    }

    fn receive_federation_frame(
        &mut self,
        ep: TrunkEndpoint,
        datagram: &[u8],
        now: u64,
    ) -> Option<Vec<u8>> {
        let bytes = ep.wire_bytes(datagram.len());
        self.federation
            .on_packet_with_budget(ep, datagram, &self.live_clients, now, |neighbor| {
                let budget = self
                    .trunk_budgets
                    .entry(neighbor)
                    .or_insert_with(|| self.state.trunk_budget(now));
                let accepted = self.state.charge_trunk(budget, bytes, now);
                if !accepted {
                    self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                }
                accepted
            })
    }

    async fn handle_trunk_forward(
        &mut self,
        src_trunk: TrunkEndpoint,
        datagram: &[u8],
        tx_buf: &mut [u8; UDP_CAP],
        now: u64,
    ) {
        let Some(neighbor) = self.federation.neighbor_id(src_trunk) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let hop = RelayHop {
            id: self.federation.local_short_id(),
            tcp: src_trunk.is_tcp,
        };
        let previous = Some((datagram, neighbor.short_relay_id()));
        let Ok((hdr, inner)) = relay_trunk_decode(datagram) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let src_is_volunteer = self.federation.is_volunteer_neighbor(&neighbor);
        if src_is_volunteer && hdr.src_relay != neighbor.short_relay_id() {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let dst_short = hdr.dst_relay;
        if dst_short != self.federation.local_short_id() {
            if src_is_volunteer {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            // Zero-per-flow-state intermediate transit relay step (`hop_ttl >= 2` proved in C11).
            let Ok((wlen, hdr)) = relay_trunk_step(datagram, tx_buf) else {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let Some(route) = self
                .federation
                .next_hop_with_budget(&hdr.dst_relay, hdr.hop_ttl)
            else {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let wlen = hop.report(previous, tx_buf, wlen);
            if route.neighbor_ep == src_trunk {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if self
                .send_trunk_data(route.neighbor_ep, &tx_buf[..wlen], None)
                .await
            {
                self.record_sent_stat(Some(RelayDatagramKind::TrunkForward));
            }
            return;
        }

        // Egress home relay: unwrap TRUNK_FORWARD and deliver a FORWARD frame to local client.
        if self.federation.next_hop(&hdr.src_relay).is_none() {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(dst_slot) = self.state.live_slot(hdr.dst_slot, now) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(decoded_dst) = dst_slot.client_path.decode() else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(target_listener) = self.resolve_listener_by_id(&decoded_dst.socket_id) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let state_ref = &self.state;
        let Some(rev_bridge) =
            self.bridges
                .reverse(neighbor, hdr.src_relay, hdr.src_slot, now, |cid| {
                    state_ref.has_circuit(cid, now)
                })
        else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(wlen) = relay_forward_wrap_ttl(&rev_bridge.vcid, hdr.hop_ttl - 1, inner, tx_buf)
        else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // The exit knows the recipient's Bind preference. Trunks retain the
        // prefix even when the sender did not request reports for itself.
        let wlen = if dst_slot.report_path {
            hop.report(previous, tx_buf, wlen)
        } else {
            wlen
        };
        self.send_to_listener_client(
            target_listener,
            decoded_dst.remote,
            &tx_buf[..wlen],
            Some(RelayDatagramKind::Forward),
        )
        .await;
    }

    async fn handle_relays_request(
        &mut self,
        src_listener: ListenerRef,
        peer_addr: SocketAddr,
        peer_canon: SocketAddr,
        datagram: &[u8],
        now: u64,
    ) {
        let Some(req) = pb::RelaysRequest::read(datagram) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let (Ok(nonce), Ok(circuit_raw)) = (
            <[u8; 16]>::try_from(req.nonce),
            <[u8; 16]>::try_from(req.circuit),
        ) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let circuit = CircuitId(circuit_raw);
        let Some(meta) = self.live_client_circuits.get_mut(&circuit) else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if meta.addr != peer_canon || now >= meta.expires_ms {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if meta.last_dir_ms != 0
            && now.saturating_sub(meta.last_dir_ms)
                < settings::Volunteer::client_directory_interval_ms()
        {
            return;
        }
        meta.last_dir_ms = now;
        let client_token = meta.self_token;

        let mask = if req.transports == 0 {
            u32::MAX
        } else {
            req.transports
        };
        let sample = self.federation.sample_global_volunteers(now, &nonce);
        let mut udp_enc: Vec<Vec<u8>> = if mask & ncmesh::service::RELAYS_TRANSPORT_UDP != 0 {
            sample
                .udp
                .into_iter()
                .map(|a| encode_endpoint(Some(a)))
                .collect()
        } else {
            Vec::new()
        };
        let mut tcp_enc: Vec<Vec<u8>> = if mask & ncmesh::service::RELAYS_TRANSPORT_TCP != 0 {
            sample
                .tcp
                .into_iter()
                .map(|a| encode_endpoint(Some(a)))
                .collect()
        } else {
            Vec::new()
        };
        let mut webrtc_enc: Vec<Vec<u8>> = if mask & ncmesh::service::RELAYS_TRANSPORT_WEBRTC != 0 {
            sample
                .webrtc
                .into_iter()
                .map(|a| encode_endpoint(Some(a)))
                .collect()
        } else {
            Vec::new()
        };
        let mut wss_enc: Vec<Vec<u8>> = if mask & ncmesh::service::RELAYS_TRANSPORT_WSS != 0 {
            sample.wss.into_iter().map(String::into_bytes).collect()
        } else {
            Vec::new()
        };
        let payload = loop {
            let udp_refs: Vec<&[u8]> = udp_enc.iter().map(Vec::as_slice).collect();
            let tcp_refs: Vec<&[u8]> = tcp_enc.iter().map(Vec::as_slice).collect();
            let webrtc_refs: Vec<&[u8]> = webrtc_enc.iter().map(Vec::as_slice).collect();
            let wss_refs: Vec<&[u8]> = wss_enc.iter().map(Vec::as_slice).collect();
            let mac = client_token.map(|tok| {
                ncmesh::service::relays_reply_mac(
                    &tok,
                    &nonce,
                    &udp_refs,
                    &tcp_refs,
                    &webrtc_refs,
                    &wss_refs,
                )
            });
            let msg = pb::RelaysReply {
                nonce: &nonce,
                udp: udp_refs,
                tcp: tcp_refs,
                webrtc: webrtc_refs,
                wss: wss_refs,
                origin: &[],
                sequence: 0,
                mac: mac.as_ref().map_or(&[][..], |m| &m[..]),
            };
            if let Ok(encoded) = msg.try_encode()
                && encoded.len() <= UDP_CAP
            {
                break encoded;
            }
            if wss_enc.len() >= webrtc_enc.len()
                && wss_enc.len() >= tcp_enc.len()
                && wss_enc.len() >= udp_enc.len()
                && !wss_enc.is_empty()
            {
                wss_enc.pop();
            } else if webrtc_enc.len() >= tcp_enc.len()
                && webrtc_enc.len() >= udp_enc.len()
                && !webrtc_enc.is_empty()
            {
                webrtc_enc.pop();
            } else if tcp_enc.len() >= udp_enc.len() && !tcp_enc.is_empty() {
                tcp_enc.pop();
            } else if !udp_enc.is_empty() {
                udp_enc.pop();
            } else {
                return;
            }
        };
        self.send_to_listener_client(src_listener, peer_addr, &payload, None)
            .await;
    }

    async fn handle_datagram(
        &mut self,
        src_listener: ListenerRef,
        peer_addr: SocketAddr,
        datagram: &[u8],
        tx_buf: &mut [u8; UDP_CAP],
    ) {
        self.stats.packets_in.fetch_add(1, Ordering::Relaxed);
        if datagram.len() > UDP_CAP {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = self.now_ms();
        let is_tcp = matches!(src_listener, ListenerRef::Tcp(_));
        let peer_canon = canonicalize_socket_addr(peer_addr);
        let trunk_ep = TrunkEndpoint {
            addr: peer_canon,
            is_tcp,
        };

        // 1. Inter-relay federation control plane (neighbor auth, LSAs, HRW presence).
        if is_federation_packet(datagram) {
            // Relays use UDP or TCP. A data channel only carries client traffic,
            // and its address would alias a UDP trunk endpoint.
            if matches!(src_listener, ListenerRef::WebRtc(_)) {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if let Some(packet) = self.receive_federation_frame(trunk_ep, datagram, now) {
                self.handle_trunk_forward(trunk_ep, &packet, tx_buf, now)
                    .await;
            }
            self.flush_federation_io(now).await;
            return;
        }

        // 1b. Client in-band global verified volunteer catalog query (`RelaysRequest`).
        //     Requires a live 16-byte bound circuit matching `peer_canon` (O(1) lookup,
        //     proving IP return-routability with zero UDP amplification).
        if pb::packet_kind(datagram) == pb::PACKET_RELAYS_REQUEST {
            self.handle_relays_request(src_listener, peer_addr, peer_canon, datagram, now)
                .await;
            return;
        }

        let in_kind = RelayDatagramKind::classify(datagram);

        // A Trunk is only valid inside an authenticated neighbor envelope.
        if in_kind == Some(RelayDatagramKind::TrunkForward) {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let client_path_res = match src_listener {
            ListenerRef::Udp(i) => self.sockets[i].encode_client_path(peer_addr),
            ListenerRef::Tcp(i) => self.tcp_listeners[i].encode_client_path(peer_addr),
            ListenerRef::WebRtc(i) => self.webrtc_listeners[i].udp.encode_client_path(peer_addr),
        };
        let Ok(client_path) = client_path_res else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let ingress = RelayLink {
            id: self.federation.local_short_id(),
            incoming: match src_listener {
                ListenerRef::Udp(_) => RelayTransport::Udp,
                ListenerRef::Tcp(_) => RelayTransport::Tcp,
                ListenerRef::WebRtc(_) => RelayTransport::WebRtc,
            },
        };

        // 3. Ingress client FORWARD targeting a multi-hop Virtual Bridge Circuit (`vcid`).
        if in_kind == Some(RelayDatagramKind::Forward)
            && let Ok((dst_cid, in_ttl, inner)) = relay_forward_unwrap_ttl(datagram)
            && let Some(bridge) = self.bridges.lookup_vcid(&dst_cid, now)
        {
            if in_ttl < 2 {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let Some(source) = self.state.find_slot_by_path(&client_path, now) else {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let Some(route) = self
                .federation
                .next_hop_with_budget(&bridge.remote_relay, in_ttl - 1)
            else {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let hdr = RelayTrunkHeader {
                hop_ttl: in_ttl - 1,
                src_relay: self.federation.local_short_id(),
                dst_relay: bridge.remote_relay,
                src_slot: source.slot_idx,
                dst_slot: bridge.remote_slot,
            };
            let Ok(wlen) = relay_trunk_encode(&hdr, inner, tx_buf) else {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let wlen = ingress.report(None, tx_buf, wlen);
            if self
                .send_trunk_data(route.neighbor_ep, &tx_buf[..wlen], Some((&source, now)))
                .await
            {
                self.record_sent_stat(Some(RelayDatagramKind::TrunkForward));
            }
            return;
        }

        // 4. Local C11 relay engine (`HELLO`, `BIND`, or 1-hop local `FORWARD`).
        if self.client_auth_hook.is_some() || self.client_connect_hook.is_some() {
            let client_info: Option<(NodeId, Option<[u8; 16]>)> = match in_kind {
                Some(RelayDatagramKind::Hello) => relay_hello_node(datagram).map(|id| {
                    let nonce =
                        pb::Hello::read(datagram).and_then(|h| <[u8; 16]>::try_from(h.nonce).ok());
                    (id, nonce)
                }),
                Some(RelayDatagramKind::Bind) => {
                    relay_bind_node(datagram).map(|id| (id, ncmesh::relay_bind_nonce(datagram)))
                }
                _ => None,
            };
            if let Some((id, nonce_opt)) = client_info {
                match self.client_auth_decision(id) {
                    ConnectDecision::Allow => {
                        self.waiting_clients.remove(&id);
                    }
                    ConnectDecision::Deny => {
                        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    ConnectDecision::WaitingAuth { next_request_at_ms } => {
                        if let Some(nonce) = nonce_opt {
                            self.defer_client(
                                src_listener,
                                peer_addr,
                                id,
                                nonce,
                                next_request_at_ms,
                                datagram.len(),
                                now,
                            )
                            .await;
                        }
                        return;
                    }
                }
            }
        }
        let bind_nonce_opt = if in_kind == Some(RelayDatagramKind::Bind) {
            ncmesh::relay_bind_nonce(datagram)
        } else {
            None
        };
        let handover_prev = if bind_nonce_opt.is_some()
            && self.state.find_slot_by_path(&client_path, now).is_none()
        {
            ncmesh::relay_bind_token(datagram)
                .and_then(|tok| self.state.find_slot_by_token(&tok, now))
        } else {
            None
        };

        self.state.set_trace_hop(ingress);
        let Ok((mut out_len, dst_path)) = self.state.receive(datagram, &client_path, tx_buf, now)
        else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let Ok(decoded_dst) = dst_path.decode() else {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let target_listener = self
            .resolve_listener_by_id(&decoded_dst.socket_id)
            .unwrap_or(src_listener);
        let kind = RelayDatagramKind::classify(&tx_buf[..out_len]);

        // 5. On successful client BIND: publish presence to HRW Rendezvous shards and augment
        //    PEERS with remote multi-hop Virtual Bridge Circuits (or initiate an async HRW query).
        //    Any superseded TCP connection from a circuit hand-over is retired AFTER Peers is
        //    queued on the new socket so the old FIN does not race ahead of Peers.
        let mut retire_tcp = None;
        if let Some(bind_nonce) = bind_nonce_opt {
            let decoded_peers = relay_peers_decode(&tx_buf[..out_len], &bind_nonce).ok();
            let mut bound_node_id = NodeId::ZERO;
            if let Some(slot_snap) = self.state.find_slot_by_path(&client_path, now) {
                bound_node_id = slot_snap.node_id;
                let prev = self.live_client_circuits.get(&slot_snap.circuit_id);
                let last_dir_ms = prev.map_or(0, |m| m.last_dir_ms);
                let self_token = decoded_peers
                    .as_ref()
                    .and_then(|p| p.self_token)
                    .or_else(|| prev.and_then(|m| m.self_token));
                self.live_client_circuits.insert(
                    slot_snap.circuit_id,
                    ClientCircuitMeta {
                        node_id: slot_snap.node_id,
                        addr: peer_canon,
                        expires_ms: slot_snap.expires_ms,
                        last_dir_ms,
                        self_token,
                    },
                );
                if let Some((prev_slot, prev_path)) = handover_prev
                    && prev_slot == slot_snap.slot_idx
                    && prev_path != client_path
                    && self.state.find_slot_by_path(&prev_path, now).is_none()
                    && let Ok(prev_dec) = prev_path.decode()
                    && let Some(ListenerRef::Tcp(old_tcp_idx)) =
                        self.resolve_listener_by_id(&prev_dec.socket_id)
                {
                    retire_tcp = Some((old_tcp_idx, canonicalize_socket_addr(prev_dec.remote)));
                }
                let is_handover = handover_prev
                    .as_ref()
                    .is_some_and(|(prev_slot, _)| *prev_slot == slot_snap.slot_idx);
                self.record_client_bind_slot(
                    slot_snap.node_id,
                    slot_snap.slot_idx,
                    canonicalize_socket_addr(decoded_dst.remote).ip(),
                    is_handover,
                    now,
                );
                self.federation.publish_local_client_presence(
                    slot_snap.node_id,
                    slot_snap.slot_idx,
                    now,
                );
            }

            if let Some(mut peers_msg) = decoded_peers
                && peers_msg.peer_id != NodeId::ZERO
                && peers_msg.candidates.len() < 4
            {
                let room = 4 - peers_msg.candidates.len();
                let remote_cands = self.build_remote_candidates(&peers_msg.peer_id, room, now);
                if !remote_cands.is_empty() {
                    peers_msg.candidates.extend(remote_cands);
                    if let Ok(new_len) = relay_peers_encode(&peers_msg, tx_buf) {
                        out_len = new_len;
                    }
                } else if peers_msg.candidates.is_empty()
                    && self.pending_bind_lookups.len()
                        < settings::Federation::max_pending_bind_lookups()
                    && self.federation.initiate_route_query(peers_msg.peer_id)
                {
                    self.pending_bind_lookups.push(PendingBindLookup {
                        client_listener: target_listener,
                        client_addr: decoded_dst.remote,
                        client_node_id: bound_node_id,
                        self_circuit: peers_msg.self_circuit,
                        self_token: peers_msg.self_token,
                        bind_nonce,
                        target_peer_id: peers_msg.peer_id,
                        deadline_ms: now
                            .saturating_add(settings::Federation::pending_bind_lookup_timeout_ms()),
                    });
                    if let Some(old_key) = retire_tcp
                        && self.tcp_clients.remove(&old_key).is_some()
                    {
                        self.stats
                            .active_tcp_conns
                            .store(self.tcp_clients.len() as u64, Ordering::Relaxed);
                    }
                    self.flush_federation_io(now).await;
                    return;
                }
            }
            self.flush_federation_io(now).await;
        }

        self.send_to_listener_client(
            target_listener,
            decoded_dst.remote,
            &tx_buf[..out_len],
            kind,
        )
        .await;
        if let Some(old_key) = retire_tcp
            && self.tcp_clients.remove(&old_key).is_some()
        {
            self.stats
                .active_tcp_conns
                .store(self.tcp_clients.len() as u64, Ordering::Relaxed);
        }
    }

    async fn refresh_seeds(&mut self) {
        let mut resolved = self.dns.endpoints(&self.config.peer_hosts, None);
        resolved.udp.retain(|a| {
            self.sockets
                .iter()
                .any(|s| s.local_addr.is_ipv4() == a.is_ipv4())
        });
        resolved.udp.extend_from_slice(&self.config.peer_relays);
        resolved.tcp.extend_from_slice(&self.config.peer_tcp_relays);
        for addr in self
            .federation
            .replace_seeds(&resolved.udp, &resolved.tcp, self.now_ms())
        {
            if let Some(conn) = self.outbound_tcp_trunks.remove(&addr) {
                conn.stop().await;
            }
        }
        self.on_federation_tick().await;
    }

    fn schedule_volunteer_canaries(&mut self, now: u64) {
        let max_conc = settings::Volunteer::max_concurrent_canaries();
        let avail = max_conc.saturating_sub(self.canary_in_flight.len());
        if avail == 0 {
            return;
        }
        let due = self
            .federation
            .volunteers_needing_canary(now, &self.canary_in_flight, avail);
        let timeout = settings::Volunteer::canary_timeout();
        let allow_non_global = self.config.allow_non_global_volunteers;
        for target in due {
            let relay_id = target.relay_id;
            let checking_wss = target.wss.is_some();
            self.federation
                .mark_canary_started(relay_id, checking_wss, now);
            self.canary_in_flight.insert(relay_id);
            let tls_client = Arc::clone(&self.wss_tls_client);
            self.canary_tasks.spawn(async move {
                let passed = run_volunteer_canary(target.addr, target.is_tcp, timeout).await;
                let wss_result = if let Some(wss) = target.wss.as_deref() {
                    if passed {
                        Some(
                            verify_wss_multi_dns(
                                target.ep_ip,
                                wss,
                                allow_non_global,
                                tls_client,
                                timeout,
                            )
                            .await,
                        )
                    } else {
                        Some(false)
                    }
                } else {
                    None
                };
                (relay_id, passed, wss_result)
            });
        }
    }

    async fn on_canary_finished(
        &mut self,
        relay_id: NodeId,
        passed: bool,
        wss_result: Option<bool>,
    ) {
        self.canary_in_flight.remove(&relay_id);
        let now = self.now_ms();
        self.federation
            .record_canary_result(relay_id, passed, wss_result, now);
        self.stats.verified_volunteers.store(
            self.federation.verified_volunteer_count(now) as u64,
            Ordering::Relaxed,
        );
        self.flush_federation_io(now).await;
    }

    async fn on_federation_tick(&mut self) {
        let now = self.now_ms();
        self.bridges.prune(now);
        // Reuse the maintenance snapshots. Counting tables on each packet
        // would make even a cached bridge hit linear in the relay size.
        self.stats
            .active_bridges
            .store(self.bridges.retained_count() as u64, Ordering::Relaxed);
        let circuits = if self.federation.active_neighbor_count() == 0 {
            self.live_clients.clear();
            self.state.active_circuits(now)
        } else {
            self.live_clients = self.collect_live_local_clients(now);
            self.live_clients
                .sort_unstable_by_key(|(id, slot)| (id.0, *slot));
            self.live_clients.len()
        };
        self.stats
            .active_circuits
            .store(circuits as u64, Ordering::Relaxed);
        // A TCP socket can still accept writes long after its route is
        // gone. Retire it before dispatching the next handshake.
        for addr in self.federation.tick_and_retire_tcp(&self.live_clients, now) {
            if let Some(conn) = self.outbound_tcp_trunks.remove(&addr) {
                conn.stop().await;
            }
        }
        if !self.pending_bind_lookups.is_empty() {
            self.complete_ready_bind_lookups(&[], now).await;
        }
        self.trunk_budgets
            .retain(|id, _| self.federation.has_neighbor(id));
        self.live_client_circuits
            .retain(|_, meta| now < meta.expires_ms);
        self.waiting_clients
            .retain(|_, entry| now < entry.next_retry_mono_ms);
        self.schedule_volunteer_canaries(now);
        let state_ref = &self.state;
        self.client_slots_by_node.retain(|node_id, slots| {
            slots.retain(|(s, _)| {
                state_ref
                    .live_slot(*s, now)
                    .is_some_and(|snap| snap.node_id == *node_id)
            });
            !slots.is_empty()
        });
        self.flush_federation_io(now).await;
        let retired: Vec<_> = self
            .outbound_tcp_trunks
            .extract_if(|addr, _| !self.federation.wants_tcp(*addr))
            .collect();
        for (_, conn) in retired {
            conn.stop().await;
        }
    }

    fn log_periodic_stats(&self) {
        let now = self.now_ms();
        let active = self.state.active_circuits(now) as u64;
        self.stats.active_circuits.store(active, Ordering::Relaxed);
        self.stats
            .active_tcp_conns
            .store(self.tcp_clients.len() as u64, Ordering::Relaxed);
        self.stats.active_peer_relays.store(
            self.federation.active_neighbor_count() as u64,
            Ordering::Relaxed,
        );
        self.stats.active_volunteers.store(
            self.federation.active_volunteer_count() as u64,
            Ordering::Relaxed,
        );
        self.stats.verified_volunteers.store(
            self.federation.verified_volunteer_count(now) as u64,
            Ordering::Relaxed,
        );
        self.stats
            .active_bridges
            .store(self.bridges.active_count(now) as u64, Ordering::Relaxed);
        let snap = self.stats.snapshot();
        info!(
            "mesh-relay stats: id={} active_circuits={}/{} peer_relays={} graph_relays={} bridges={} tcp_conns={} webrtc_conns={} packets_in={} challenges={} binds={} forwards={} trunk_forwards={} rejected={} send_errors={}",
            &self.local_relay_id().to_string()[..12],
            snap.active_circuits,
            self.config.slots,
            snap.active_peer_relays,
            self.federation.known_graph_relays(),
            snap.active_bridges,
            snap.active_tcp_conns,
            snap.active_webrtc_conns,
            snap.packets_in,
            snap.challenges_sent,
            snap.peers_sent,
            snap.forwards_sent,
            snap.trunk_forwards_sent,
            snap.rejected,
            snap.send_errors,
        );
    }

    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> Result<RelayStatsSnapshot> {
        for s in &self.sockets {
            info!(
                "mesh-relay listening on UDP {} (Tier 2, id={}, slots={}, per_ip={}, peer_relays={})",
                s.local_addr,
                &self.local_relay_id().to_string()[..12],
                self.config.slots,
                self.config.per_ip,
                self.config.peer_relays.len() + self.config.peer_tcp_relays.len(),
            );
        }
        for l in &self.tcp_listeners {
            info!(
                "mesh-relay listening on TCP {} (Tier 3 fallback, id={}, max_conns={})",
                l.local_addr,
                &self.local_relay_id().to_string()[..12],
                settings::TcpServer::max_connections(),
            );
        }
        for url in self.webrtc_urls() {
            info!("mesh-relay listening for WebRTC data channels at {url}");
        }

        tokio::pin!(shutdown);
        let mut listener_result = Ok(());
        let mut tx_buf = [0u8; UDP_CAP];
        let mut out_tcp_rx = self
            .out_tcp_in_rx
            .take()
            .expect("out_tcp_in_rx initialized in bind");
        let mut cmd_rx = self.cmd_rx.take().expect("cmd_rx initialized in bind");

        let stats_enabled = !self.config.stats_interval.is_zero();
        let mut stats_ticker = tokio::time::interval(if stats_enabled {
            self.config.stats_interval
        } else {
            Duration::from_secs(3600)
        });
        stats_ticker.tick().await;

        let mut fed_ticker = tokio::time::interval(settings::Federation::tick_interval());
        fed_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Trigger initial federation dial on startup if seed peer relays are configured.
        if !self.config.peer_relays.is_empty() || !self.config.peer_tcp_relays.is_empty() {
            self.on_federation_tick().await;
        }

        // Fast path: one UDP listener, no TCP or WebRTC listeners, no outbound TCP seeds (zero channel hop).
        if self.sockets.len() == 1
            && self.tcp_listeners.is_empty()
            && self.webrtc_listeners.is_empty()
            && self.config.peer_tcp_relays.is_empty()
        {
            let sock = Arc::clone(&self.sockets[0].socket);
            let mut rx_buf = [0u8; UDP_RX_BUF];
            let listener = self.sockets[0].clone();
            let mut udp_retry = None;
            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        break;
                    }
                    Some(cmd) = cmd_rx.recv() => {
                        self.handle_command(cmd).await;
                    }
                    _ = async { tokio::time::sleep_until(udp_retry.unwrap()).await }, if udp_retry.is_some() => udp_retry = None,
                    res = sock.recv_from(&mut rx_buf), if udp_retry.is_none() => {
                        match res {
                            Ok((len, peer_addr)) => {
                                if let Some(len) = listener.uncover(peer_addr, &mut rx_buf, len).await {
                                    self.handle_datagram(
                                        ListenerRef::Udp(0),
                                        peer_addr,
                                        &rx_buf[..len],
                                        &mut tx_buf,
                                    ).await;
                                }
                            }
                            Err(err) if ncmesh::stream::udp_datagram_error(&err) => {}
                            Err(err) => {
                                warn!("UDP recv_from error: {err}");
                                udp_retry=Some(tokio::time::Instant::now()+settings::socket_retry_delay());
                            }
                        }
                    }
                    Some(frame) = out_tcp_rx.recv(), if !self.outbound_tcp_trunks.is_empty() => {
                        self.handle_outbound_tcp_trunk_frame(
                            frame.peer_addr,
                            &frame.buf[..frame.len],
                            &mut tx_buf,
                        ).await;
                    }
                    changed = self.dns.refresh() => {
                        if changed { self.refresh_seeds().await; }
                    }
                    _ = fed_ticker.tick() => {
                        self.on_federation_tick().await;
                    }
                    Some(res) = self.canary_tasks.join_next(), if !self.canary_tasks.is_empty() => {
                        if let Ok((relay_id, passed, wss_result)) = res {
                            self.on_canary_finished(relay_id, passed, wss_result).await;
                        }
                    }
                    _ = stats_ticker.tick(), if stats_enabled => {
                        self.log_periodic_stats();
                    }
                }
            }
        } else {
            let (ev_tx, mut ev_rx) = mpsc::channel::<InboundEvent>(2048);
            let mut tasks = tokio::task::JoinSet::new();

            for (idx, bound) in self.sockets.iter().enumerate() {
                let sock = Arc::clone(&bound.socket);
                let listener = bound.clone();
                let sender = ev_tx.clone();
                tasks.spawn(async move {
                    let mut buf = [0u8; UDP_RX_BUF];
                    loop {
                        match sock.recv_from(&mut buf).await {
                            Ok((len, peer_addr)) => {
                                let Some(len) = listener.uncover(peer_addr, &mut buf, len).await
                                else {
                                    continue;
                                };
                                let ev = InboundEvent::UdpPacket {
                                    sock_idx: idx,
                                    peer_addr,
                                    len,
                                    buf,
                                };
                                if sender.send(ev).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) if ncmesh::stream::udp_datagram_error(&err) => {}
                            Err(err) => {
                                warn!("UDP recv_from error on socket {idx}: {err}");
                                tokio::time::sleep(settings::socket_retry_delay()).await;
                            }
                        }
                    }
                });
            }

            let mut acceptors = tokio::task::JoinSet::new();
            let tcp_sem = Arc::new(Semaphore::new(settings::TcpServer::max_connections()));
            let tcp_ip_limiter = TcpPerIpLimiter::new(self.config.per_ip);
            let next_conn_id = Arc::new(AtomicU64::new(1));
            for (tcp_idx, bound_tcp) in self.tcp_listeners.iter_mut().enumerate() {
                if let Some(listener) = bound_tcp.listener.take() {
                    let sender = ev_tx.clone();
                    let sem = Arc::clone(&tcp_sem);
                    let ip_lim = Arc::clone(&tcp_ip_limiter);
                    let id_gen = Arc::clone(&next_conn_id);
                    let stats_ref = Arc::clone(&self.stats);
                    let ws_ref = self.ws_server.clone();
                    acceptors.spawn(async move {
                        let mut workers = tokio::task::JoinSet::new();
                        let mut delay = Duration::ZERO;
                        loop {
                            let accepted = tokio::select! {
                                biased;
                                _ = sender.closed() => break,
                                Some(_) = workers.join_next(), if !workers.is_empty() => continue,
                                result = listener.accept() => result,
                            };
                            match accepted {
                                Ok((stream, peer_addr)) => {
                                    delay = Duration::ZERO;
                                    let Some(ip_permit) = ip_lim.try_acquire(peer_addr) else {
                                        stats_ref.rejected.fetch_add(1, Ordering::Relaxed);
                                        debug!(
                                            "dropping Tier-3 TCP client {peer_addr}: per-IP/prefix cap reached"
                                        );
                                        continue;
                                    };
                                    match Arc::clone(&sem).try_acquire_owned() {
                                        Ok(permit) => {
                                            let conn_id = id_gen.fetch_add(1, Ordering::Relaxed);
                                            workers.spawn(tcp_client_worker(
                                                tcp_idx,
                                                stream,
                                                peer_addr,
                                                conn_id,
                                                ip_permit,
                                                permit,
                                                sender.clone(),
                                                ws_ref.clone(),
                                                Arc::clone(&stats_ref),
                                            ));
                                        }
                                        Err(_) => {
                                            stats_ref.rejected.fetch_add(1, Ordering::Relaxed);
                                            debug!(
                                                "dropping Tier-3 TCP client {peer_addr}: max connections reached"
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    warn!("TCP accept error on listener {tcp_idx}: {err}");
                                    delay = ncmesh::stream::accept_retry_delay(err,delay)?;
                                    tokio::select! {
                                        _ = sender.closed() => break,
                                        _ = tokio::time::sleep(delay) => {}
                                    }
                                }
                            }
                        }
                        workers.shutdown().await;
                        Ok::<_, io::Error>(())
                    });
                }
            }
            let mut webrtc_workers = tokio::task::JoinSet::new();
            for (idx, listener) in self.webrtc_listeners.iter_mut().enumerate() {
                if let Some(worker) = listener.worker(
                    idx,
                    ev_tx.clone(),
                    Arc::clone(&tcp_ip_limiter),
                    Arc::clone(&self.stats),
                ) {
                    webrtc_workers.spawn(worker);
                }
            }
            drop(ev_tx);

            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        break;
                    }
                    Some(cmd) = cmd_rx.recv() => {
                        self.handle_command(cmd).await;
                    }
                    Some(stopped) = acceptors.join_next(), if !acceptors.is_empty() => {
                        listener_result=stopped.context("TCP accept task failed").and_then(|r| r.context("TCP listener failed"));
                        break;
                    }
                    Some(stopped) = webrtc_workers.join_next(), if !webrtc_workers.is_empty() => {
                        listener_result = stopped
                            .context("WebRTC listener task failed")
                            .and_then(|()| Err(anyhow::anyhow!("WebRTC listener stopped")));
                        break;
                    }
                    maybe_ev = ev_rx.recv() => {
                        match maybe_ev {
                            Some(InboundEvent::UdpPacket { sock_idx, peer_addr, len, buf }) => {
                                self.handle_datagram(
                                    ListenerRef::Udp(sock_idx),
                                    peer_addr,
                                    &buf[..len],
                                    &mut tx_buf,
                                ).await;
                            }
                            Some(InboundEvent::TcpConnected { tcp_idx, peer_addr, conn_id, tx }) => {
                                self.tcp_clients.insert(
                                    (tcp_idx, peer_addr),
                                    TcpClientHandle { conn_id, tx },
                                );
                                self.stats
                                    .active_tcp_conns
                                    .store(self.tcp_clients.len() as u64, Ordering::Relaxed);
                            }
                            Some(InboundEvent::TcpPacket { tcp_idx, peer_addr, len, buf }) => {
                                self.handle_datagram(
                                    ListenerRef::Tcp(tcp_idx),
                                    peer_addr,
                                    &buf[..len],
                                    &mut tx_buf,
                                ).await;
                            }
                            Some(InboundEvent::TcpDisconnected { tcp_idx, peer_addr, conn_id }) => {
                                if let Some(existing) = self.tcp_clients.get(&(tcp_idx, peer_addr))
                                    && existing.conn_id == conn_id
                                {
                                    self.tcp_clients.remove(&(tcp_idx, peer_addr));
                                    // Nothing reaches the client on this
                                    // connection any more, and its next one
                                    // needs the room.
                                    if let Ok(path) =
                                        self.tcp_listeners[tcp_idx].encode_client_path(peer_addr)
                                    {
                                        self.state.release_path(&path);
                                    }
                                    self.stats
                                        .active_tcp_conns
                                        .store(self.tcp_clients.len() as u64, Ordering::Relaxed);
                                }
                            }
                            Some(InboundEvent::WebRtcConnected { idx, peer_addr, conn_id }) => {
                                self.webrtc_clients.insert((idx, peer_addr), conn_id);
                                self.stats
                                    .active_webrtc_conns
                                    .store(self.webrtc_clients.len() as u64, Ordering::Relaxed);
                            }
                            Some(InboundEvent::WebRtcPacket { idx, peer_addr, len, buf }) => {
                                self.handle_datagram(
                                    ListenerRef::WebRtc(idx),
                                    peer_addr,
                                    &buf[..len],
                                    &mut tx_buf,
                                ).await;
                            }
                            Some(InboundEvent::WebRtcDisconnected { idx, peer_addr, conn_id }) => {
                                if self.webrtc_clients.get(&(idx, peer_addr)) == Some(&conn_id) {
                                    self.webrtc_clients.remove(&(idx, peer_addr));
                                    self.stats
                                        .active_webrtc_conns
                                        .store(self.webrtc_clients.len() as u64, Ordering::Relaxed);
                                }
                            }
                            None => break,
                        }
                    }
                    Some(frame) = out_tcp_rx.recv() => {
                        self.handle_outbound_tcp_trunk_frame(
                            frame.peer_addr,
                            &frame.buf[..frame.len],
                            &mut tx_buf,
                        ).await;
                    }
                    changed = self.dns.refresh() => {
                        if changed { self.refresh_seeds().await; }
                    }
                    _ = fed_ticker.tick() => {
                        self.on_federation_tick().await;
                    }
                    Some(res) = self.canary_tasks.join_next(), if !self.canary_tasks.is_empty() => {
                        if let Ok((relay_id, passed, wss_result)) = res {
                            self.on_canary_finished(relay_id, passed, wss_result).await;
                        }
                    }
                    _ = stats_ticker.tick(), if stats_enabled => {
                        self.log_periodic_stats();
                    }
                }
            }
            ev_rx.close();
            tasks.shutdown().await;
            // Let each worker tell its clients, within a fixed time.
            let _ = tokio::time::timeout(settings::WebRtc::shutdown_timeout(), async {
                while webrtc_workers.join_next().await.is_some() {}
            })
            .await;
            webrtc_workers.shutdown().await;
            self.webrtc_clients.clear();
            self.stats.active_webrtc_conns.store(0, Ordering::Relaxed);
            while let Some(stopped) = acceptors.join_next().await {
                listener_result = listener_result.and(
                    stopped
                        .context("TCP accept task failed")
                        .and_then(|r| r.context("TCP listener failed")),
                );
            }
            self.tcp_clients.clear();
            self.stats.active_tcp_conns.store(0, Ordering::Relaxed);
        }

        self.canary_tasks.shutdown().await;
        self.canary_in_flight.clear();
        for (_, conn) in self.outbound_tcp_trunks.drain() {
            conn.stop().await;
        }
        self.log_periodic_stats();
        listener_result?;
        info!("mesh-relay shutting down cleanly");
        Ok(self.stats.snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    #[tokio::test]
    async fn split_frames_need_two_queue_slots() {
        let (tx, mut rx) = mpsc::channel(2);
        tx.try_send(vec![3].into_boxed_slice()).unwrap();
        assert!(reserve_trunk_frames(&tx, 2).is_none());
        assert_eq!(rx.len(), 1);
        rx.try_recv().unwrap();
        // Releasing an uncharged batch returns both slots.
        drop(reserve_trunk_frames(&tx, 2).unwrap());
        for slot in reserve_trunk_frames(&tx, 2).unwrap() {
            slot.send(vec![1].into_boxed_slice());
        }
        assert_eq!(rx.len(), 2);
    }

    #[tokio::test]
    async fn table_counts_refresh_on_maintenance_even_with_logging_disabled() {
        let mut server = RelayServer::bind(RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            stats_interval: Duration::ZERO,
            ..Default::default()
        })
        .await
        .unwrap();
        let now = server.now_ms();
        server
            .bridges
            .get_or_insert([1; 8], 1, now, |_| false)
            .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = client.local_addr().unwrap();
        let path = server.sockets[0].encode_client_path(addr).unwrap();
        let mut buf = [0; UDP_CAP];
        let id = NodeId([1; 48]);
        let nonce = [2; 16];
        let mut hello = [0; ncmesh::RELAY_HELLO_SIZE];
        ncmesh::relay_hello_encode(&id, &nonce, &mut hello);
        let (n, _) = server.state.receive(&hello, &path, &mut buf, now).unwrap();
        let mut bind = [0; ncmesh::RELAY_BIND_SIZE];
        ncmesh::relay_bind_encode(&buf[..n], &id, &nonce, &NodeId::ZERO, &mut bind).unwrap();
        server
            .handle_datagram(ListenerRef::Udp(0), addr, &bind, &mut buf)
            .await;

        // BIND also flushes the federation outbox. Neither operation should
        // recount an entire table just to refresh a gauge.
        let stats = server.stats.snapshot();
        assert_eq!(stats.peers_sent, 1);
        assert_eq!((stats.active_circuits, stats.active_bridges), (0, 0));
        server.on_federation_tick().await;
        let stats = server.stats.snapshot();
        assert_eq!((stats.active_circuits, stats.active_bridges), (1, 1));
    }

    #[tokio::test]
    async fn client_connect_hook_and_disconnect_peer_enforced_deterministically() {
        let id_a = NodeId([0x11; 48]);
        let id_b = NodeId([0x22; 48]);
        let id_denied = NodeId([0x33; 48]);

        let mut server = RelayServer::bind(RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            stats_interval: Duration::ZERO,
            client_connect_hook: Some(Arc::new(move |id| id == id_a || id == id_b)),
            ..Default::default()
        })
        .await
        .unwrap();

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_denied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let addr_denied = sock_denied.local_addr().unwrap();

        let mut buf = [0u8; UDP_CAP];
        let mut hello = [0u8; ncmesh::RELAY_HELLO_SIZE];
        let nonce_denied = [0x99; 16];
        ncmesh::relay_hello_encode(&id_denied, &nonce_denied, &mut hello);
        server
            .handle_datagram(ListenerRef::Udp(0), addr_denied, &hello, &mut buf)
            .await;
        let snap = server.stats.snapshot();
        assert_eq!(snap.challenges_sent, 0);
        assert_eq!(snap.rejected, 1);

        // Bind A and B (both allowed).
        let bind_pair = async |server: &mut RelayServer,
                               addr: SocketAddr,
                               self_id: &NodeId,
                               peer_id: &NodeId,
                               nonce: [u8; 16]|
               -> ncmesh::CircuitId {
            let path = server.sockets[0].encode_client_path(addr).unwrap();
            let now = server.now_ms();
            let mut hello = [0u8; ncmesh::RELAY_HELLO_SIZE];
            ncmesh::relay_hello_encode(self_id, &nonce, &mut hello);
            let mut ch = [0u8; UDP_CAP];
            let (n, _) = server.state.receive(&hello, &path, &mut ch, now).unwrap();
            let mut bind = [0u8; ncmesh::RELAY_BIND_SIZE];
            ncmesh::relay_bind_encode(&ch[..n], self_id, &nonce, peer_id, &mut bind).unwrap();
            let mut out = [0u8; UDP_CAP];
            server
                .handle_datagram(ListenerRef::Udp(0), addr, &bind, &mut out)
                .await;
            server
                .state
                .find_slot_by_path(&path, server.now_ms())
                .unwrap()
                .circuit_id
        };
        let cid_a = bind_pair(&mut server, addr_a, &id_a, &id_b, [0x01; 16]).await;
        let cid_b = bind_pair(&mut server, addr_b, &id_b, &id_a, [0x02; 16]).await;
        assert_eq!(server.state.active_circuits(server.now_ms()), 2);

        // Forward A -> B succeeds while both are active.
        let inner = ncmesh::protobuf::Probe {
            nonce: &[1; 32],
            commitment: &[2; 48],
            padding: &[0; 71],
        }
        .encode();
        let mut fwd = [0u8; UDP_CAP];
        let flen = ncmesh::relay_forward_wrap(&cid_b, &inner, &mut fwd).unwrap();
        server
            .handle_datagram(ListenerRef::Udp(0), addr_a, &fwd[..flen], &mut buf)
            .await;
        assert_eq!(server.stats.snapshot().forwards_sent, 1);

        // Revoke A via runtime hook and disconnect_peer.
        let (done_tx, _done_rx) = oneshot::channel();
        server
            .handle_command(RelayCommand::SetClientConnectHook {
                hook: Some(Arc::new(move |id| id == id_b)),
                done: done_tx,
            })
            .await;
        let (done_tx, _done_rx) = oneshot::channel();
        server
            .handle_command(RelayCommand::DisconnectPeer {
                peer_id: id_a,
                done: done_tx,
            })
            .await;
        assert_eq!(server.state.active_circuits(server.now_ms()), 1);
        assert_eq!(server.stats.snapshot().active_circuits, 1);

        // Forwarding from A or to A's old circuit is immediately rejected.
        let before_rej = server.stats.snapshot().rejected;
        server
            .handle_datagram(ListenerRef::Udp(0), addr_a, &fwd[..flen], &mut buf)
            .await;
        let flen_to_a = ncmesh::relay_forward_wrap(&cid_a, &inner, &mut fwd).unwrap();
        server
            .handle_datagram(ListenerRef::Udp(0), addr_b, &fwd[..flen_to_a], &mut buf)
            .await;
        assert_eq!(server.stats.snapshot().forwards_sent, 1);
        assert_eq!(server.stats.snapshot().rejected, before_rej + 2);

        // New HELLO from A is rejected by the updated hook, and disconnect_peer is idempotent.
        ncmesh::relay_hello_encode(&id_a, &[0x03; 16], &mut hello);
        server
            .handle_datagram(ListenerRef::Udp(0), addr_a, &hello, &mut buf)
            .await;
        assert_eq!(server.stats.snapshot().challenges_sent, 0);
        assert_eq!(server.stats.snapshot().rejected, before_rej + 3);
        server.disconnect_peer_now(id_a).await;
        assert_eq!(server.state.active_circuits(server.now_ms()), 1);
    }

    #[tokio::test]
    async fn duplicate_multi_ip_client_bind_is_reported_without_handover() {
        let events = Arc::new(Mutex::new(Vec::<DuplicateEvent>::new()));
        let events_cb = Arc::clone(&events);
        let mut server = RelayServer::bind(RelayConfig {
            listen_addrs: vec!["0.0.0.0:0".parse().unwrap()],
            stats_interval: Duration::ZERO,
            duplicate_observer: Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
            ..Default::default()
        })
        .await
        .unwrap();

        let id = NodeId([0x44; 48]);
        let do_bind = async |server: &mut RelayServer, addr: SocketAddr, nonce: [u8; 16]| {
            let path = server.sockets[0].encode_client_path(addr).unwrap();
            let now = server.now_ms();
            let mut hello = [0u8; ncmesh::RELAY_HELLO_SIZE];
            ncmesh::relay_hello_encode(&id, &nonce, &mut hello);
            let mut ch = [0u8; UDP_CAP];
            let (n, _) = server.state.receive(&hello, &path, &mut ch, now).unwrap();
            let mut bind = [0u8; ncmesh::RELAY_BIND_SIZE];
            ncmesh::relay_bind_encode(&ch[..n], &id, &nonce, &NodeId::ZERO, &mut bind).unwrap();
            let mut out = [0u8; UDP_CAP];
            server
                .handle_datagram(ListenerRef::Udp(0), addr, &bind, &mut out)
                .await;
        };

        // Two slots from the same IP (e.g. dual transport) must NOT trigger multi-IP warning.
        do_bind(&mut server, "127.0.0.1:40001".parse().unwrap(), [1; 16]).await;
        do_bind(&mut server, "127.0.0.1:40002".parse().unwrap(), [2; 16]).await;
        assert_eq!(server.stats.snapshot().duplicate_client_binds, 0);
        assert!(events.lock().unwrap().is_empty());

        // Binding the same NodeId from a different IP without a handover token reports ClientMultiIpBind.
        do_bind(&mut server, "127.0.0.2:40003".parse().unwrap(), [3; 16]).await;
        assert_eq!(server.stats.snapshot().duplicate_client_binds, 1);
        assert_eq!(
            *events.lock().unwrap(),
            vec![DuplicateEvent::ClientMultiIpBind {
                node_id: id,
                active_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                conflicting_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            }]
        );
    }

    #[tokio::test]
    async fn writer_error_closes_reader_and_releases_permits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (srv, addr) = listener.accept().await.unwrap();
        let sem = Arc::new(Semaphore::new(1));
        let lim = TcpPerIpLimiter::new(1);
        let (tx, mut rx) = mpsc::channel(10);
        let worker = tokio::spawn(tcp_client_worker(
            0,
            srv,
            addr,
            1,
            lim.try_acquire(addr).unwrap(),
            sem.clone().try_acquire_owned().unwrap(),
            tx,
            None,
            Arc::new(AtomicRelayStats::default()),
        ));
        cover::tls_connect(&mut client, "").await.unwrap();
        let Some(InboundEvent::TcpConnected { tx: out, .. }) = rx.recv().await else {
            panic!()
        };
        // Exercise the write-error path deterministically with a short frame.
        out.send(vec![0; 1].into_boxed_slice()).await.unwrap();
        timeout(Duration::from_millis(500), worker)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            rx.recv().await,
            Some(InboundEvent::TcpDisconnected { .. })
        ));
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(sem.available_permits(), 1);
        assert!(lim.try_acquire(addr).is_some());
    }

    #[tokio::test]
    async fn connector_abort_drops_the_reader() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = mpsc::channel(10);
        let (otx, mut orx) = mpsc::channel(10);
        let task = spawn_outbound_tcp_trunk(l.local_addr().unwrap(), rx, otx);
        let (mut client, _) = l.accept().await.unwrap();
        cover::tls_accept(&mut client).await.unwrap();
        tx.send(vec![1; 5].into_boxed_slice()).await.unwrap();
        let mut buf = [0; UDP_CAP];
        assert_eq!(
            timeout(
                Duration::from_secs(2),
                cover::read_tls_frame(&mut client, &mut buf)
            )
            .await
            .unwrap()
            .unwrap(),
            Some(5)
        );
        task.abort();
        let _ = task.await;
        assert!(
            timeout(Duration::from_millis(500), orx.recv())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn removing_a_tcp_seed_joins_its_connector_before_returning() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = RelayServer::bind(RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_tcp_relays: vec![addr],
            ..Default::default()
        })
        .await
        .unwrap();
        server.on_federation_tick().await;
        let (mut client, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let task = server.outbound_tcp_trunks[&addr].task.abort_handle();
        assert!(!task.is_finished());
        server.config.peer_tcp_relays.clear();
        server.refresh_seeds().await;
        assert!(!server.outbound_tcp_trunks.contains_key(&addr));
        assert!(task.is_finished());
        // A hello may already have reached the socket before removal.
        timeout(Duration::from_secs(2), async {
            let mut buf = [0; UDP_CAP];
            while client.read(&mut buf).await.unwrap() != 0 {}
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_the_server_releases_its_listener_and_clients() {
        let server = RelayServer::bind(RelayConfig {
            listen_addrs: Vec::new(),
            tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            ..Default::default()
        })
        .await
        .unwrap();
        let addr = server.tcp_local_addrs()[0];
        let stats = server.stats();
        let task = tokio::spawn(server.run(std::future::pending()));
        timeout(Duration::from_secs(2), async {
            let mut client = TcpStream::connect(addr).await.unwrap();
            cover::tls_connect(&mut client, "").await.unwrap();
            while stats.active_tcp_conns.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
            let _reopened = TcpListener::bind(addr).await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn relay_shutdown_joins_idle_clients() {
        let server = RelayServer::bind(RelayConfig {
            listen_addrs: Vec::new(),
            tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            ..Default::default()
        })
        .await
        .unwrap();
        let addr = server.tcp_local_addrs()[0];
        let stats = server.stats();
        let (stop, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(server.run(async {
            let _ = rx.await;
        }));
        let mut client = TcpStream::connect(addr).await.unwrap();
        cover::tls_connect(&mut client, "").await.unwrap();
        timeout(Duration::from_secs(2), async {
            while stats.active_tcp_conns.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        stop.send(()).unwrap();
        let snapshot = timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.active_tcp_conns, 0);
        assert_eq!(
            timeout(Duration::from_millis(500), client.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[test]
    fn wss_multi_dns_validation_enforces_ownership_scope_and_cap() {
        let ep: IpAddr = "203.0.113.10".parse().unwrap();
        let sib1: IpAddr = "203.0.113.11".parse().unwrap();
        let sib2: IpAddr = "2001:db8:abcd::1".parse().unwrap();

        // Single-A, dual-stack A+AAAA, and multi-A WAN pool owning `ep` pass.
        assert!(validate_wss_resolved_ips(ep, &[ep], false));
        assert!(validate_wss_resolved_ips(ep, &[ep, sib1, sib2], false));

        // Empty set or DNS set that does not include the volunteer's IP fails.
        assert!(!validate_wss_resolved_ips(ep, &[], false));
        assert!(!validate_wss_resolved_ips(ep, &[sib1, sib2], false));

        // Mixed public + private/loopback/CGNAT sibling A record fails (anti-SSRF/rebinding).
        for private in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "100.64.0.1", "::1"] {
            let bad: IpAddr = private.parse().unwrap();
            assert!(
                !validate_wss_resolved_ips(ep, &[ep, bad], false),
                "must reject mixed WAN + {private}"
            );
        }
        // Loopback is allowed only when `allow_non_global = true` (local tests).
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(validate_wss_resolved_ips(lo, &[lo], true));
        assert!(!validate_wss_resolved_ips(lo, &[lo], false));

        // Exceeding max_wss_dns_addrs() (8) distinct IPs fails.
        let mut too_many: Vec<IpAddr> = (10..19)
            .map(|i| format!("203.0.113.{i}").parse().unwrap())
            .collect();
        assert_eq!(too_many.len(), settings::Volunteer::max_wss_dns_addrs() + 1);
        assert!(!validate_wss_resolved_ips(ep, &too_many, false));
        too_many.pop();
        assert!(validate_wss_resolved_ips(ep, &too_many, false));
    }

    #[tokio::test]
    async fn client_auth_hook_waiting_auth_and_immediate_wakeup() {
        let approved = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let approved_hook = Arc::clone(&approved);

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir_r = std::env::temp_dir().join(format!("ncmesh-relay-wait-r-{nonce}"));
        let dir_a = std::env::temp_dir().join(format!("ncmesh-relay-wait-a-{nonce}"));
        let dir_b = std::env::temp_dir().join(format!("ncmesh-relay-wait-b-{nonce}"));
        let cfg = RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            state_dir: Some(dir_r.clone()),
            client_auth_hook: Some(Arc::new(move |_| {
                if approved_hook.load(Ordering::Acquire) {
                    ConnectDecision::Allow
                } else {
                    ConnectDecision::waiting_auth()
                }
            })),
            ..RelayConfig::default()
        };
        let server = RelayServer::bind(cfg).await.unwrap();
        let relay_addr = server.local_addrs()[0];
        let relay_id = server.federation.local_node_id();
        let relay_handle = server.handle();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let relay_task = tokio::spawn(server.run(async move {
            let _ = stop_rx.await;
        }));

        let mut cfg_b =
            ncmesh::service::MeshServiceConfig::new(dir_b.clone(), "127.0.0.1:0".parse().unwrap());
        cfg_b.relays = vec![relay_addr];
        cfg_b.relay_only = true;
        let (hb, _evb, tb) = ncmesh::service::MeshService::start(cfg_b).await.unwrap();

        let mut cfg_a =
            ncmesh::service::MeshServiceConfig::new(dir_a.clone(), "127.0.0.1:0".parse().unwrap());
        cfg_a.relays = vec![relay_addr];
        cfg_a.relay_only = true;
        let (ha, mut eva, ta) = ncmesh::service::MeshService::start(cfg_a).await.unwrap();
        let id_a = ha.local_node_id();
        let id_b = hb.local_node_id();

        // A sends HELLO to relay -> relay replies WaitingAuth(2000ms) -> A emits PeerWaitingAuth.
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if let Some(ncmesh::service::MeshEvent::PeerWaitingAuth {
                    peer_id,
                    retry_after_ms,
                    ..
                }) = eva.recv().await
                    && peer_id == relay_id
                {
                    assert_eq!(retry_after_ms, DEFAULT_WAITING_AUTH_RETRY_MS);
                    break;
                }
            }
        })
        .await
        .expect("client A should receive WaitingAuth from relay");

        // Approve both clients and wake A & B immediately.
        approved.store(true, Ordering::Release);
        relay_handle.notify_client_auth_updated(id_a).await.unwrap();
        relay_handle.notify_client_auth_updated(id_b).await.unwrap();

        let share_b = hb.private_address(false).await.unwrap();
        ha.connect_address(share_b).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(ncmesh::service::MeshEvent::PeerConnected { peer_id, .. }) =
                    eva.recv().await
                    && peer_id == id_b
                {
                    break;
                }
            }
        })
        .await
        .expect("clients should connect through relay immediately after wakeup");

        ha.shutdown().await;
        hb.shutdown().await;
        ta.await.unwrap();
        tb.await.unwrap();
        let _ = stop_tx.send(());
        let _ = relay_task.await;
        let _ = std::fs::remove_dir_all(dir_r);
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }
}
