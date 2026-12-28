use std::collections::{HashMap, VecDeque};
use std::io;
#[cfg(not(target_family = "wasm"))]
use std::net::SocketAddrV6;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::time::Duration;

use crate::dns::{Dns, Endpoints, Hosts};
use crate::quality::ProbeLoss;
use crate::rt::{self, UdpSocket};
use log::{debug, info, warn};
use tokio::sync::{mpsc, oneshot};

use crate::address::{DEFAULT_RELAY_HOSTS, DEFAULT_TCP_RELAY_HOSTS, InviteSecret, MeshAddress};
use crate::chunk::{
    DEFAULT_REASSEMBLY_SLOTS, MAX_MESSAGE_SIZE, MessageReassembler, record_wire_meta,
};
#[cfg(not(target_family = "wasm"))]
use crate::cover::{self, Cover};
use crate::introduction::{self, Contact, Sealed};
#[cfg(not(target_family = "wasm"))]
use crate::settings::UdpRelay;
use crate::settings::{self, Liveness, TcpRelay};
use crate::store::DurableStore;
use crate::{
    CircuitId, DEFAULT_VERIFY_HORIZON, ENROLL_HELLO_SIZE, EncodedPath, EnrollCookieBox,
    EnrollDatagramKind, Hub, LinkEvent, MIN_VERIFY_HORIZON, MeshError, MonotonicClock, NodeId,
    PublicKey, RECORD_MAX_PLAINTEXT, RELAY_BIND_MAX_SIZE, RELAY_HELLO_SIZE, RELAY_TOKEN_SIZE,
    RelayDatagramKind, SigningSeed, UDP_CAP, canonicalize_socket_addr, enroll_probe_encode,
    random_bytes, relay_bind_handover, relay_forward_unwrap, relay_forward_wrap,
    relay_hello_encode, relay_peers_decode, relay_peers_nonce, sys,
};

#[cfg(target_family = "wasm")]
mod browser;
#[cfg(not(target_family = "wasm"))]
mod handover;
#[cfg(not(target_family = "wasm"))]
mod hold;

const CHANNEL_ENDPOINT_HINTS: u8 = crate::protobuf::CHANNEL_HINTS as u8;
const HINTS_SUPPORT_PATH_RTT: u8 = 2;
const CHANNEL_PATH_PING: u8 = crate::protobuf::CHANNEL_PATH_PING as u8;
const CHANNEL_PATH_PONG: u8 = crate::protobuf::CHANNEL_PATH_PONG as u8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportKind {
    /// Tier 0 / Tier 1: Direct peer-to-peer UDP (LAN or hole-punched WAN).
    Direct(SocketAddr),
    /// Tier 2: Relayed UDP (relay over UDP).
    Relayed {
        relay: SocketAddr,
        circuit_id: CircuitId,
    },
    /// Tier 3: Relayed TCP (`[varint len][relay]` over `TCP_NODELAY` stream)
    /// used automatically when outbound UDP is blocked by a restrictive firewall.
    /// In a browser this is a WebRTC data channel to the relay.
    RelayedTcp {
        relay: SocketAddr,
        circuit_id: CircuitId,
    },
}

/// High-level lifecycle state of a tracked peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    Disconnected,
    WaitingAuth,
    Connected,
}

impl PeerState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::WaitingAuth => "waiting_auth",
            Self::Connected => "connected",
        }
    }
}

/// Default retry interval advertised in `WAITING_AUTH` replies when an auth hook
/// does not supply a custom timestamp (`2_000 ms`).
pub const DEFAULT_WAITING_AUTH_RETRY_MS: u32 = settings::AuthWait::default_retry_ms();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub peer_id: NodeId,
    pub connected: bool,
    pub state: PeerState,
    /// Clean Unix epoch millisecond timestamp of the next auth/connect request
    /// while `state == PeerState::WaitingAuth` (`None` otherwise).
    pub next_auth_request_ms: Option<u64>,
    pub is_initiator: bool,
    pub floor: u64,
    pub transport: Option<TransportKind>,
    /// Human-readable display URL when `transport` uses a synthetic browser
    /// address (e.g. a discovered community `wss://host:port` relay).
    pub relay_url: Option<String>,
    /// Relay-reported inbound hops on this exact circuit, when available.
    pub relay_trace: Option<crate::RelayTrace>,
    /// Last completed challenge pair for the selected path. An unanswered
    /// probe contributes to loss but does not invent an RTT.
    pub rtt_ms: Option<u64>,
    pub loss_bp: Option<u32>,
}

/// Reserved `CLOSE` reason sent on the superseded path when a silent session
/// is replaced by a fresh handshake from a different endpoint/circuit.
pub const CLOSE_REASON_SESSION_REPLACED: u8 = 0xFE;

/// Changes on the selected session, in service order. This channel carries
/// neither application messages nor periodic RTT and loss measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    /// An authenticated connection, migration, changed relay report or
    /// confirmed TCP reconnection. The selected relay can be unchanged.
    Active(PeerStatus),
    /// Only a received, authenticated CLOSE supplies a peer code.
    Closed {
        peer_id: NodeId,
        peer_code: Option<u8>,
    },
    /// A fresh authenticated `M1` handshake arrived from a different path while
    /// this peer already had a freshly active session on `active_endpoint`.
    /// The duplicate attempt was rejected without advancing `floor` or
    /// disturbing the live session.
    DuplicateDetected {
        peer_id: NodeId,
        active_endpoint: SocketAddr,
        conflicting_endpoint: SocketAddr,
    },
    /// Admission for `peer_id` is deferred pending an asynchronous access-service
    /// decision. Retries pause until `next_request_at_ms` (clean Unix epoch ms)
    /// or until an early wakeup arrives.
    WaitingAuth {
        peer_id: NodeId,
        next_request_at_ms: u64,
        retry_after_ms: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshEvent {
    PeerConnected {
        peer_id: NodeId,
        transport: TransportKind,
    },
    PeerMigrated {
        peer_id: NodeId,
        transport: TransportKind,
    },
    MessageReceived {
        peer_id: NodeId,
        payload: Vec<u8>,
        /// Authenticated (session sequence, record number) for the completing
        /// record. Retired sessions can deliver data but cannot update flow control.
        record_order: Option<(u64, u64)>,
    },
    /// The peer's stream namespace ended. The reason is zero on local
    /// close, when the peer stops answering, or on hard expiry. Use PeerEvent::Closed to distinguish a received
    /// CLOSE with code zero from a local end of session.
    PeerClosed { peer_id: NodeId, reason: u8 },
    /// A fresh authenticated `M1` handshake arrived from a different path while
    /// this peer already had a freshly active session on `active_endpoint`.
    /// The duplicate attempt was rejected without advancing `floor` or
    /// disrupting the live session.
    DuplicatePeerDetected {
        peer_id: NodeId,
        active_endpoint: SocketAddr,
        conflicting_endpoint: SocketAddr,
    },
    /// Admission for `peer_id` is deferred (`WAITING_AUTH`) pending an external
    /// asynchronous access service. `next_request_at_ms` is the clean Unix epoch
    /// millisecond timestamp of the next scheduled attempt (`retry_after_ms` from now).
    PeerWaitingAuth {
        peer_id: NodeId,
        next_request_at_ms: u64,
        retry_after_ms: u32,
    },
}

/// Lifecycle events that did not fit in the event queue. Each peer keeps its
/// last close and what followed it, which is enough for a consumer to end the
/// old session and adopt the current one. Memory is bounded by the peer table.
#[derive(Default)]
struct LifecycleBacklog {
    order: VecDeque<NodeId>,
    peers: HashMap<NodeId, PendingLifecycle>,
}

#[derive(Default)]
struct PendingLifecycle {
    closed: Option<MeshEvent>,
    then: Option<MeshEvent>,
}

impl LifecycleBacklog {
    fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    fn push(&mut self, event: MeshEvent) {
        let peer_id = match &event {
            MeshEvent::MessageReceived { .. }
            | MeshEvent::DuplicatePeerDetected { .. }
            | MeshEvent::PeerWaitingAuth { .. } => return,
            MeshEvent::PeerConnected { peer_id, .. }
            | MeshEvent::PeerMigrated { peer_id, .. }
            | MeshEvent::PeerClosed { peer_id, .. } => *peer_id,
        };
        let pending = self.peers.entry(peer_id).or_insert_with(|| {
            self.order.push_back(peer_id);
            PendingLifecycle::default()
        });
        match (&event, &mut pending.then) {
            (MeshEvent::PeerClosed { .. }, then) => {
                *then = None;
                pending.closed = Some(event);
            }
            // The consumer has yet to hear of this session. Report its
            // connection once, on the current route.
            (
                MeshEvent::PeerMigrated { transport, .. },
                Some(MeshEvent::PeerConnected {
                    transport: current, ..
                }),
            ) => *current = transport.clone(),
            (_, then) => *then = Some(event),
        }
    }

    fn pop(&mut self) -> Option<MeshEvent> {
        let peer_id = *self.order.front()?;
        let pending = self.peers.get_mut(&peer_id)?;
        let event = pending.closed.take().or_else(|| pending.then.take());
        if pending.then.is_none() {
            self.peers.remove(&peer_id);
            self.order.pop_front();
        }
        event
    }
}

/// Synchronous admission predicate evaluated with a peer's 48-byte public [`NodeId`]
/// before accepting an inbound enrollment or handshake, or initiating an outbound one.
/// Returning `false` forbids the connection.
pub type PeerConnectHook = Arc<dyn Fn(NodeId) -> bool + Send + Sync>;

/// Tri-state admission decision returned by [`PeerAuthHook`] for a peer's 48-byte
/// public [`NodeId`]. Supports immediate `Allow` / `Deny` or deferred `WaitingAuth`
/// for asynchronous external access services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectDecision {
    /// Admit the peer immediately.
    Allow,
    /// Forbid the peer (drop / reject).
    Deny,
    /// Defer admission pending an asynchronous access-service decision.
    ///
    /// `next_request_at_ms` is the optional clean Unix epoch millisecond timestamp
    /// for the next attempt. When `None`, the configured default retry interval
    /// (`DEFAULT_WAITING_AUTH_RETRY_MS`, 2 s) is used.
    WaitingAuth { next_request_at_ms: Option<u64> },
}

impl ConnectDecision {
    /// Defer admission using the centralized default retry interval (`2_000 ms`).
    pub const fn waiting_auth() -> Self {
        Self::WaitingAuth {
            next_request_at_ms: None,
        }
    }

    /// Defer admission until the specified Unix epoch millisecond timestamp.
    pub const fn waiting_auth_until_ms(next_request_at_ms: u64) -> Self {
        Self::WaitingAuth {
            next_request_at_ms: Some(next_request_at_ms),
        }
    }

    /// Defer admission for `delay` from now, expressed as a clean Unix epoch ms timestamp.
    pub fn waiting_auth_after(delay: Duration) -> Self {
        let delta = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        Self::WaitingAuth {
            next_request_at_ms: Some(rt::unix_now_ms().saturating_add(delta)),
        }
    }
}

impl From<bool> for ConnectDecision {
    fn from(allowed: bool) -> Self {
        if allowed { Self::Allow } else { Self::Deny }
    }
}

/// Tri-state admission hook evaluated with a peer's 48-byte public [`NodeId`].
/// Takes precedence over [`MeshServiceConfig::connect_hook`] when installed.
pub type PeerAuthHook = Arc<dyn Fn(NodeId) -> ConnectDecision + Send + Sync>;

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub public_key: PublicKey,
    pub direct_addr: Option<SocketAddr>,
    pub name: Option<String>,
}

#[derive(Clone)]
pub struct MeshServiceConfig {
    /// Storage and relay connections. `state_dir` and `root_seed_dir` are unused.
    #[cfg(target_family = "wasm")]
    pub host: crate::browser::Host,
    pub state_dir: PathBuf,
    /// Optional external directory containing `.crypto_seed` (e.g. Station's `station_data/`).
    /// Defaults to `state_dir` when `None`.
    pub root_seed_dir: Option<PathBuf>,
    /// Optional human label included as `#name` in shareable `ncmesh://` addresses.
    pub node_name: Option<String>,
    pub listen_addr: SocketAddr,
    /// Tier-2 relay open UDP relay server addresses.
    pub relays: Vec<SocketAddr>,
    /// Tier-3 relay-over-TCP fallback relay server addresses for UDP-blocked networks.
    pub tcp_relays: Vec<SocketAddr>,
    /// Named relays, resolved periodically without changing literal addresses.
    pub relay_hosts: Hosts,
    /// Resolve and include `DEFAULT_RELAY_HOSTS` / `DEFAULT_TCP_RELAY_HOSTS`.
    pub use_default_relays: bool,
    /// Pre-pinned peers with verification and encapsulation keys.
    pub peers: Vec<PeerConfig>,
    /// Shareable `ncmesh://...` peer addresses/invites to resolve and connect dynamically.
    pub peer_addresses: Vec<MeshAddress>,
    pub max_peers: usize,
    pub auto_connect: bool,
    pub auto_upgrade_direct: bool,
    /// Use relayed transport only and suppress all direct probes and endpoint hints.
    /// Relays do not disclose peer IP addresses in `PEERS` candidates, so neither
    /// strangers nor paired peers learn a `relay_only` node's IP address.
    pub relay_only: bool,
    pub verify_horizon: u64,
    pub tick_interval: Duration,
    pub discovery_fast_interval: Duration,
    pub discovery_keepalive_interval: Duration,
    /// Silence on a direct or relayed path before pinging the peer.
    pub direct_keepalive_interval: Duration,
    /// Further silence before trying another relay while the session stays open.
    pub direct_dead_timeout: Duration,
    /// Total silence before ending the session and resetting its streams.
    /// Pings must go unanswered for the part of this window after the
    /// keepalive interval, and for at least half of it.
    pub peer_timeout: Duration,
    /// Freshness window protecting a live session from a fresh `M1` handshake
    /// arriving from a different path (e.g. a cloned container or duplicate seed).
    pub duplicate_guard: Duration,
    /// Periodic background upgrade re-probing interval while on a relay (`RS-3` / `RS-4`).
    pub upgrade_retry_interval: Duration,
    /// Optional peer authorization hook evaluated with each peer's 48-byte public [`NodeId`].
    /// Returning `false` forbids inbound enrollments/handshakes and outbound connections for
    /// that peer. `None` allows all peers (default).
    pub connect_hook: Option<PeerConnectHook>,
    /// Optional tri-state authorization hook supporting `Allow`, `Deny`, and deferred
    /// `WaitingAuth` replies for asynchronous access services. Takes precedence over
    /// `connect_hook` when set.
    pub auth_hook: Option<PeerAuthHook>,
    /// Default fallback retry interval advertised in `WAITING_AUTH` replies when an
    /// auth hook does not supply an explicit timestamp. Defaults to `2 s`.
    pub auth_wait_retry: Duration,
    /// Enable automatic pure-mesh discovery (`RelaysRequest` / `RelaysReply`) and
    /// stateless RTT probe-and-pick of verified community/volunteer relays alongside
    /// pinned seed relays.
    pub enable_community_relays: bool,
    /// Allow loopback/private/CGNAT addresses in [`MeshHandle::add_community_relays`]
    /// and automatic community relay discovery. Keep `false` (default) on public meshes
    /// to block LAN SSRF and reflection.
    pub allow_non_global_community_relays: bool,
}

impl std::fmt::Debug for MeshServiceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshServiceConfig")
            .field("state_dir", &self.state_dir)
            .field("node_name", &self.node_name)
            .field("listen_addr", &self.listen_addr)
            .field("relays", &self.relays)
            .field("tcp_relays", &self.tcp_relays)
            .field("relay_hosts", &self.relay_hosts)
            .field("use_default_relays", &self.use_default_relays)
            .field("max_peers", &self.max_peers)
            .field("has_connect_hook", &self.connect_hook.is_some())
            .field("has_auth_hook", &self.auth_hook.is_some())
            .field("auth_wait_retry", &self.auth_wait_retry)
            .finish()
    }
}

impl MeshServiceConfig {
    /// Replace the configured UDP and TCP relay lists. DNS runs on the service, never in the parser.
    pub fn set_relays(&mut self, udp: &[String], tcp: &[String]) -> io::Result<()> {
        let (ips, hosts) = Hosts::parse(udp, tcp, &[])?;
        if ips
            .udp
            .iter()
            .any(|a| !crate::socket_reaches(self.listen_addr, *a))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP relay and listener use different address families",
            ));
        }
        self.relays = ips.udp;
        self.tcp_relays = ips.tcp;
        self.relay_hosts = hosts;
        Ok(())
    }

    /// A browser peer. It reaches others only through relays. Put WebRTC
    /// addresses in `relays` / `relay_hosts.udp` (Tier 2) and WebSocket (`wss://`)
    /// addresses in `tcp_relays` / `relay_hosts.tcp` (Tier 3).
    #[cfg(target_family = "wasm")]
    pub fn browser(host: crate::browser::Host) -> Self {
        Self {
            relay_only: true,
            auto_upgrade_direct: false,
            // An encoded path needs a local port. A page has none to report.
            ..Self::new(host, "", SocketAddr::from(([0, 0, 0, 0], 1)))
        }
    }

    pub fn new(
        #[cfg(target_family = "wasm")] host: crate::browser::Host,
        state_dir: impl Into<PathBuf>,
        listen_addr: SocketAddr,
    ) -> Self {
        Self {
            #[cfg(target_family = "wasm")]
            host,
            state_dir: state_dir.into(),
            root_seed_dir: None,
            node_name: None,
            listen_addr,
            relays: Vec::new(),
            tcp_relays: Vec::new(),
            use_default_relays: false,
            relay_hosts: Hosts::default(),
            peers: Vec::new(),
            peer_addresses: Vec::new(),
            max_peers: 128,
            auto_connect: true,
            auto_upgrade_direct: true,
            relay_only: false,
            verify_horizon: DEFAULT_VERIFY_HORIZON,
            tick_interval: Duration::from_millis(50),
            discovery_fast_interval: Duration::from_millis(400),
            discovery_keepalive_interval: Duration::from_secs(10),
            direct_keepalive_interval: Liveness::keepalive(),
            direct_dead_timeout: Liveness::failover(),
            peer_timeout: Liveness::peer_timeout(),
            duplicate_guard: Liveness::duplicate_guard(),
            upgrade_retry_interval: Duration::from_secs(30),
            connect_hook: None,
            auth_hook: None,
            auth_wait_retry: settings::AuthWait::default_retry(),
            enable_community_relays: false,
            allow_non_global_community_relays: false,
        }
    }
}

enum Command {
    SendMessage {
        peer_id: NodeId,
        payload: Vec<u8>,
        resp: oneshot::Sender<Result<(), MeshError>>,
    },
    SendBatch {
        peer_id: NodeId,
        payloads: Vec<Vec<u8>>,
    },
    RekeyPeer {
        peer_id: NodeId,
        resp: oneshot::Sender<Result<(), MeshError>>,
    },
    ClosePeer {
        peer_id: NodeId,
        reason: u8,
        resp: oneshot::Sender<Result<(), MeshError>>,
    },
    DisconnectPeer {
        peer_id: NodeId,
        reason: u8,
        resp: oneshot::Sender<()>,
    },
    SetConnectHook {
        hook: Option<PeerConnectHook>,
        resp: oneshot::Sender<()>,
    },
    SetAuthHook {
        hook: Option<PeerAuthHook>,
        resp: oneshot::Sender<()>,
    },
    NotifyAuthUpdated {
        peer_id: NodeId,
        resp: oneshot::Sender<()>,
    },
    ShareableAddress {
        include_relays: bool,
        resp: oneshot::Sender<MeshAddress>,
    },
    PrivateAddress {
        include_relays: bool,
        resp: oneshot::Sender<MeshAddress>,
    },
    ConnectAddress {
        address: Box<MeshAddress>,
        resp: oneshot::Sender<Result<NodeId, MeshError>>,
    },
    AddRelay {
        addr: SocketAddr,
        is_tcp: bool,
        resp: oneshot::Sender<()>,
    },
    AddCommunityRelays {
        candidates: Vec<(SocketAddr, bool)>,
        resp: oneshot::Sender<usize>,
    },
    SetCommunityRelays {
        candidates: Vec<(SocketAddr, bool)>,
        resp: oneshot::Sender<usize>,
    },
    CommunityRelays {
        resp: oneshot::Sender<Vec<(SocketAddr, bool)>>,
    },
    PeerStatus {
        peer_id: NodeId,
        resp: oneshot::Sender<Option<PeerStatus>>,
    },
    AllStatuses {
        resp: oneshot::Sender<Vec<PeerStatus>>,
    },
    #[cfg(target_family = "wasm")]
    ResolveDisplayUrl {
        addr: SocketAddr,
        resp: oneshot::Sender<Option<String>>,
    },
    Shutdown {
        resp: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct MeshHandle {
    pub(super) stream_seed: u64,
    local_addr: SocketAddr,
    local_pk: PublicKey,
    local_id: NodeId,
    clock: Arc<MonotonicClock>,
    cmd_tx: mpsc::Sender<Command>,
}

impl MeshHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn local_public_key(&self) -> &PublicKey {
        &self.local_pk
    }

    pub fn local_node_id(&self) -> NodeId {
        self.local_id
    }

    pub fn clock(&self) -> &Arc<MonotonicClock> {
        &self.clock
    }

    /// Builds a public shareable `ncmesh://` address for this node, optionally embedding
    /// its active UDP/TCP relay list and LAN hints for out-of-list bootstrap.
    pub async fn shareable_address(&self, include_relays: bool) -> Result<MeshAddress, MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::ShareableAddress {
                include_relays,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Returns this identity’s permanent private address. It contains both public
    /// keys. Anyone who has it can pair with this peer at any time.
    pub async fn private_address(&self, include_relays: bool) -> Result<MeshAddress, MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::PrivateAddress {
                include_relays,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Pair through an encrypted introduction or reconnect by a saved peer's ID.
    /// The address can also supply direct and relay endpoints.
    pub async fn connect_address(&self, address: MeshAddress) -> Result<NodeId, MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::ConnectAddress {
                address: Box::new(address),
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)?
    }

    /// Adds an open Tier-2 UDP or Tier-3 TCP relay at runtime and immediately broadcasts presence.
    pub async fn add_relay(&self, addr: SocketAddr, is_tcp: bool) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::AddRelay {
                addr,
                is_tcp,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Safely admits bounded, subnet-diverse community/volunteer relays alongside
    /// pinned seed relays without displacing configured seeds. Rejects non-global
    /// IPs (unless `allow_non_global_community_relays` is set for tests), enforces
    /// `/24` IPv4 and `/48` IPv6 diversity, and respects centralized community caps.
    /// Returns the number of newly admitted relays.
    pub async fn add_community_relays(
        &self,
        candidates: Vec<(SocketAddr, bool)>,
    ) -> Result<usize, MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::AddCommunityRelays {
                candidates,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Replaces the current community/volunteer relay set with a fresh bounded,
    /// subnet-diverse list (e.g. when community relays go offline or come online)
    /// without ever displacing configured seed relays. Retires removed community
    /// relays cleanly and returns the number of active community relays admitted.
    pub async fn set_community_relays(
        &self,
        candidates: Vec<(SocketAddr, bool)>,
    ) -> Result<usize, MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::SetCommunityRelays {
                candidates,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Returns the currently active community/volunteer relays `(addr, is_tcp)`.
    pub async fn community_relays(&self) -> Result<Vec<(SocketAddr, bool)>, MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::CommunityRelays { resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    pub async fn send_message(&self, peer_id: NodeId, payload: Vec<u8>) -> Result<(), MeshError> {
        if payload.is_empty() || payload.len() > MAX_MESSAGE_SIZE {
            return Err(MeshError::InvalidArgument(
                "message length must be in 1..=8192 bytes",
            ));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::SendMessage {
                peer_id,
                payload,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)?
    }

    /// Non-blocking pipelined batch send for multiplexed stream segments (`1..=8192` bytes each).
    /// Uses `try_send` so callers draining `MeshEvent`s can never deadlock against `emit_event`.
    pub fn try_send_batch(&self, peer_id: NodeId, payloads: Vec<Vec<u8>>) -> Result<(), MeshError> {
        if payloads.is_empty() {
            return Ok(());
        }
        if payloads
            .iter()
            .any(|p| p.is_empty() || p.len() > MAX_MESSAGE_SIZE)
        {
            return Err(MeshError::InvalidArgument(
                "batch message length must be in 1..=8192 bytes",
            ));
        }
        self.cmd_tx
            .try_send(Command::SendBatch { peer_id, payloads })
            .map_err(|_| MeshError::Busy)
    }

    /// Reserve before the mux commits ACKs and retransmission timers.
    pub(crate) fn reserve_stream_batch(
        &self,
        peer_id: NodeId,
    ) -> Option<impl FnOnce(Vec<Vec<u8>>) + use<>> {
        let permit = self.cmd_tx.clone().try_reserve_owned().ok()?;
        Some(move |payloads: Vec<Vec<u8>>| {
            if !payloads.is_empty() {
                permit.send(Command::SendBatch { peer_id, payloads });
            }
        })
    }

    pub async fn rekey_peer(&self, peer_id: NodeId) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::RekeyPeer { peer_id, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)?
    }

    pub async fn close_peer(&self, peer_id: NodeId, reason: u8) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::ClosePeer {
                peer_id,
                reason,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)?
    }

    /// Breaks every active session, in-flight handshake, and pending enrollment with `peer_id`
    /// and disables automatic redialing for that peer until an explicit reconnect.
    ///
    /// Unlike [`Self::close_peer`], this is idempotent and succeeds even if `peer_id` is
    /// mid-handshake, enrolling, or currently unknown.
    pub async fn disconnect_peer(&self, peer_id: NodeId, reason: u8) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::DisconnectPeer {
                peer_id,
                reason,
                resp: tx,
            })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Installs, replaces, or clears (`None`) the synchronous peer connect hook evaluated
    /// with each peer's 48-byte public [`NodeId`].
    pub async fn set_connect_hook(&self, hook: Option<PeerConnectHook>) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::SetConnectHook { hook, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Installs, replaces, or clears (`None`) the tri-state peer authorization hook
    /// supporting `Allow`, `Deny`, and `WaitingAuth`.
    pub async fn set_auth_hook(&self, hook: Option<PeerAuthHook>) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::SetAuthHook { hook, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    /// Wakes a peer out of `WAITING_AUTH` immediately after an external asynchronous
    /// access service resolves authorization.
    ///
    /// On the responder side, if `peer_id` is now allowed and a return path/nonce was
    /// recorded, sends an immediate `WaitingAuth(AUTH_WAIT_READY)` wire wakeup so the
    /// remote peer retries without waiting for the fallback timer. On the initiator side,
    /// clears the backoff and triggers an immediate connect/enroll attempt.
    pub async fn notify_auth_updated(&self, peer_id: NodeId) -> Result<(), MeshError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::NotifyAuthUpdated { peer_id, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)
    }

    pub async fn peer_status(&self, peer_id: NodeId) -> Option<PeerStatus> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::PeerStatus { peer_id, resp: tx })
            .await
            .ok()?;
        rx.await.ok()?
    }

    pub async fn all_statuses(&self) -> Vec<PeerStatus> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(Command::AllStatuses { resp: tx })
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    #[cfg(target_family = "wasm")]
    pub async fn display_relay_url(&self, addr: SocketAddr) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::ResolveDisplayUrl { addr, resp: tx })
            .await
            .ok()?;
        rx.await.ok()?
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(Command::Shutdown { resp: tx })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RelayEndpointKey {
    addr: SocketAddr,
    is_tcp: bool,
}

impl Endpoints {
    fn contains_relay(&self, key: RelayEndpointKey) -> bool {
        (if key.is_tcp { &self.tcp } else { &self.udp }).contains(&key.addr)
    }
}

#[derive(Clone, Copy, Debug)]
struct DiscoveredCandidate {
    relay: RelayEndpointKey,
    circuit_id: CircuitId,
    last_seen_ms: u64,
    failures: u32,
}

/// Holds a first dial over a TCP relay until the UDP relays have answered
/// about the same peer. A UDP lookup can run just before the other side
/// registers, and a session that starts on TCP would stay there.
#[derive(Default)]
struct TcpDialWait {
    /// When a TCP relay first offered the peer while no UDP relay had.
    offer_ms: Option<u64>,
    /// Whether a UDP relay has answered since that offer.
    udp_answered: bool,
}

impl TcpDialWait {
    /// Records a relay's answer. Returns true when a TCP relay is the first to
    /// offer the peer, so the UDP relays should be asked again. `has_udp` says
    /// whether a UDP relay already offers it.
    fn answered(
        &mut self,
        relay: RelayEndpointKey,
        offered: bool,
        has_udp: bool,
        now: u64,
    ) -> bool {
        if !relay.is_tcp {
            self.udp_answered = true;
            return false;
        }
        if !offered || has_udp || self.offer_ms.is_some() {
            return false;
        }
        self.offer_ms = Some(now);
        self.udp_answered = false;
        true
    }

    fn waits(&self, now: u64) -> bool {
        !self.udp_answered
            && self.offer_ms.is_some_and(|at| {
                now.saturating_sub(at) < settings::TcpRelay::dial_grace().as_millis() as u64
            })
    }
}

struct OutboundEnroll {
    sealed: Option<Box<Sealed>>,
    target_id: NodeId,
    name: Option<String>,
    invite: Option<InviteSecret>,
    direct_addrs: Vec<SocketAddr>,
    extra_relays: Vec<SocketAddr>,
    extra_tcp_relays: Vec<SocketAddr>,
    candidates: Vec<DiscoveredCandidate>,
    tcp_wait: TcpDialWait,
    nonce: [u8; sys::MESH_ENROLL_NONCE_SIZE],

    last_probe_ms: u64,
    attempt_step: usize,
}

struct InboundEnrollPartial {
    sender_id: NodeId,
    nonce: [u8; sys::MESH_ENROLL_NONCE_SIZE],
    have_part: [bool; sys::MESH_INTRO_PARTS],
    buf: Box<Sealed>,
    created_ms: u64,
}

struct PathSample {
    sent_ms: u64,
    path: EncodedPath,
    nonce: [u8; 16],
    rtt_ms: Option<u64>,
}

struct PathRound {
    active: PathSample,
    alternate: PathSample,
}

#[derive(Default)]
struct PathMeasurements {
    supported: Option<bool>,
    pong_available_ms: [u64; 2],
    next_ms: u64,
    earliest_ms: u64,
    direct_cursor: usize,
    relay_cursor: usize,
    relay_turn: bool,
    round: Option<PathRound>,
    confirming: Option<(EncodedPath, EncodedPath)>,
    loss: Vec<(EncodedPath, ProbeLoss, Option<u64>)>,
    /// Paths that have answered a sample, each with the samples lost in a
    /// row since its last answer, its loss record from before that row, and
    /// whether the session had to leave it as silent in that row.
    answered: Vec<(EncodedPath, u32, ProbeLoss, bool)>,
    /// The round trip of each path's last answer.
    last_rtt: Vec<(EncodedPath, u32)>,
    /// The route when paths were last sampled.
    route: Option<EncodedPath>,
    /// The path this side decided to move to and has not reached yet.
    chosen: Option<EncodedPath>,
}

impl PathMeasurements {
    fn candidates_changed(&mut self) {
        // A late discovery reply can wake an idle sampler. It must leave an
        // in-flight pair intact and respect the peer's two-pong rate limit.
        if self.round.is_none() && self.supported == Some(true) {
            self.next_ms = self.earliest_ms;
        }
    }

    fn next_alternate(
        &mut self,
        active: EncodedPath,
        paths: &[EncodedPath],
        direct_count: usize,
    ) -> Option<EncodedPath> {
        if let Some((previous, candidate)) = self.confirming
            && previous == active
            && paths.contains(&candidate)
        {
            return Some(candidate);
        }
        self.confirming = None;
        if paths.is_empty() {
            return None;
        }

        // Give both sets regular turns even when one has many addresses.
        // This only schedules probes. Both paths still compete on RTT and loss.
        let (direct, relays) = paths.split_at(direct_count);
        let relay = direct.is_empty() || (self.relay_turn && !relays.is_empty());
        self.relay_turn = !relay;
        let (choices, cursor) = if relay {
            (relays, &mut self.relay_cursor)
        } else {
            (direct, &mut self.direct_cursor)
        };
        let index = *cursor % choices.len();
        *cursor = index + 1;
        Some(choices[index])
    }

    fn observe(&mut self, sample: &PathSample) -> u32 {
        let index = match self
            .loss
            .iter()
            .position(|(path, _, _)| *path == sample.path)
        {
            Some(i) => i,
            None => {
                self.loss.push((sample.path, ProbeLoss::default(), None));
                self.loss.len() - 1
            }
        };
        if let Some(ms) = sample.rtt_ms {
            let ms = ms as u32;
            match self.last_rtt.iter_mut().find(|(p, _)| *p == sample.path) {
                Some((_, last)) => *last = ms,
                None => self.last_rtt.push((sample.path, ms)),
            }
        }
        let (_, loss, rtt) = &mut self.loss[index];
        *rtt = sample.rtt_ms;
        // Samples lost before a path first worked, such as before a hole
        // punch, say nothing about its loss now. Counting them would send a
        // session back to the relay right after it moved to the new path.
        // The same holds for a path the session had to leave as silent and
        // that is back, such as after an address change: an outage is not
        // packet loss. Only that row of samples is taken back. Lost samples
        // in a row do not show an outage by themselves: a path that loses
        // half of its packets has such rows all the time.
        let known = self
            .answered
            .iter_mut()
            .find(|(p, _, _, _)| *p == sample.path);
        match (known, sample.rtt_ms.is_some()) {
            (Some((_, lost, before, silent)), true) => {
                *lost = 0;
                if std::mem::take(silent) {
                    *loss = *before;
                }
            }
            (Some((_, lost, before, silent)), false) => {
                if *lost == 0 && !*silent {
                    *before = *loss;
                }
                *lost = lost.saturating_add(1);
            }
            (None, true) => {
                self.answered
                    .push((sample.path, 0, ProbeLoss::default(), false));
                *loss = ProbeLoss::default();
            }
            (None, false) => {}
        }
        loss.observe(sample.rtt_ms.is_some());
        loss.score_ms(sample.rtt_ms.unwrap_or(Liveness::path_sample_timeout_ms()) as u32)
    }

    /// Records that `path` went silent and the session had to leave it. Few
    /// samples may have been lost on it by then, but it is an outage.
    fn went_silent(&mut self, path: &EncodedPath) {
        let record = self.loss.iter().find(|(p, _, _)| p == path).map(|r| r.1);
        if let Some((_, lost, before, silent)) =
            self.answered.iter_mut().find(|(p, _, _, _)| p == path)
        {
            if *lost == 0 && !*silent {
                *before = record.unwrap_or_default();
            }
            *silent = true;
        }
    }

    /// Records that the session moved to `path`, which proves that it
    /// answers. If its last samples were lost, it was down and is back, so
    /// those are taken back. The other side may have noticed first and led
    /// here.
    fn moved_to(&mut self, path: &EncodedPath) {
        if let Some((_, lost, before, silent)) =
            self.answered.iter_mut().find(|(p, _, _, _)| p == path)
            && (std::mem::take(lost) > 0) | std::mem::take(silent)
            && let Some((_, loss, _)) = self.loss.iter_mut().find(|(p, _, _)| p == path)
        {
            *loss = *before;
        }
    }

    /// The price of `path` now, from its loss record and last round trip.
    fn price(&self, path: &EncodedPath) -> Option<u32> {
        let (_, rtt) = self.last_rtt.iter().find(|(p, _)| p == path)?;
        let (_, loss, _) = self.loss.iter().find(|(p, _, _)| p == path)?;
        Some(loss.score_ms(*rtt))
    }

    /// One round is decided: `confirmed` when the same pair won twice.
    fn decide(&mut self, pair: (EncodedPath, EncodedPath), wins: bool) -> Option<EncodedPath> {
        let confirmed = wins && self.confirming == Some(pair);
        self.confirming = (wins && !confirmed).then_some(pair);
        if confirmed {
            self.chosen = Some(pair.1);
        }
        confirmed.then_some(pair.1)
    }

    // Charge each missing echo to its own path once, even when the other
    // path answered on time. A round in which only the other path answered
    // is decided too, by what the active path is priced at with that loss:
    // a path that loses half of its samples would otherwise rarely finish
    // two rounds in a row, and the session would stay on it.
    fn expire_round(&mut self, now: u64) -> Option<EncodedPath> {
        let round = self.round.take()?;
        let over = |probe: &PathSample| {
            now.saturating_sub(probe.sent_ms) >= Liveness::path_sample_timeout_ms()
        };
        for probe in [&round.active, &round.alternate] {
            if probe.rtt_ms.is_some() || over(probe) {
                self.observe(probe);
            }
        }
        let pair = (round.active.path, round.alternate.path);
        let prices = (self.price(&pair.0), self.price(&pair.1));
        let wins = match prices {
            (Some(active), Some(alternate))
                if round.active.rtt_ms.is_none()
                    && over(&round.active)
                    && round.alternate.rtt_ms.is_some() =>
            {
                crate::quality::wins(active, alternate)
            }
            _ => false,
        };
        self.decide(pair, wins)
    }

    /// The session moved from `from` to `to` and this side did not decide
    /// it: the other side did, from its own samples of the same two paths.
    /// Each side sees only some of the loss, so this side takes the other's
    /// word and prices the two paths as equal. Otherwise it moves the
    /// session back, and the two sides pull it to and fro.
    fn peer_moved(&mut self, from: &EncodedPath, to: &EncodedPath) {
        let (Some(left), Some(reached)) = (self.price(from), self.price(to)) else {
            return;
        };
        if reached <= left {
            return;
        }
        let rtt = |path: &EncodedPath| {
            self.last_rtt
                .iter()
                .find(|(p, _)| p == path)
                .map_or(0, |(_, ms)| *ms)
        };
        // The slower path was chosen: the faster one loses packets.
        // The faster path was chosen: its loss is over.
        let (path, price) = if rtt(to) >= rtt(from) {
            (from, reached)
        } else {
            (to, left)
        };
        let loss = ProbeLoss::priced(price.saturating_sub(rtt(path)));
        if let Some((_, record, _)) = self.loss.iter_mut().find(|(p, _, _)| p == path) {
            *record = loss;
        }
    }

    // A round has two probes. Allow both replies together and bound return traffic.
    fn allow_pong(&mut self, now: u64) -> bool {
        if now < self.pong_available_ms[0] {
            return false;
        }
        self.pong_available_ms = [
            self.pong_available_ms[1],
            now.saturating_add(Liveness::path_confirm_interval_ms()),
        ];
        true
    }

    /// Returns a path for the normal return-routability challenge only after two
    /// paired wins. Each echo must match its own nonce, circuit and session.
    fn on_echo(&mut self, path: &EncodedPath, nonce: &[u8], now: u64) -> Option<EncodedPath> {
        let round = self.round.as_mut()?;
        let sample = [&mut round.active, &mut round.alternate]
            .into_iter()
            .find(|s| s.path == *path && s.nonce == nonce && s.rtt_ms.is_none())?;
        let elapsed = now.saturating_sub(sample.sent_ms);
        if elapsed >= Liveness::path_sample_timeout_ms() {
            return None;
        }
        sample.rtt_ms = Some(elapsed);
        round.active.rtt_ms?;
        round.alternate.rtt_ms?;
        let round = self.round.take()?;
        let pair = (round.active.path, round.alternate.path);
        let active = self.observe(&round.active);
        let alternate = self.observe(&round.alternate);
        let wins = crate::quality::wins(active, alternate);
        let winner = self.decide(pair, wins);
        self.earliest_ms = now.saturating_add(Liveness::path_confirm_interval_ms());
        if self.confirming.is_some() {
            self.next_ms = self.earliest_ms;
        }
        winner
    }
}

struct PeerRuntime {
    peer_id: NodeId,
    peer_pk: PublicKey,
    name: String,
    raw_name: Option<String>,
    persisted_floor: u64,
    durable_committed: bool,
    provisional_created_ms: u64,
    requeue_outbound_on_expiry: bool,
    pending_outbound_invite: Option<InviteSecret>,
    enroll_bootstrap_path: Option<(EncodedPath, u64)>,
    tcp_wait: TcpDialWait,
    static_direct: Option<SocketAddr>,
    lan_candidates: Vec<SocketAddr>,
    extra_relays: Vec<SocketAddr>,
    extra_tcp_relays: Vec<SocketAddr>,
    candidates: Vec<DiscoveredCandidate>,
    pending_attempt_relay: Option<(RelayEndpointKey, CircuitId)>,
    /// Set when the relay of an in-flight handshake reports the target
    /// circuit is gone and offers a replacement circuit.
    replace_dead_attempt: bool,
    reassembler: MessageReassembler,
    attempt_counter: usize,
    direct_attempt: usize,
    trace: Option<(EncodedPath, crate::RelayTrace)>,
    confirmed_tcp_generation: u64,
    last_trace_check_ms: u64,
    measurements: PathMeasurements,
    last_inbound_ms: u64,
    last_keepalive_probe_ms: u64,
    keepalive_unanswered: u32,
    /// First ping since the peer was last heard.
    unanswered_since_ms: Option<u64>,
    last_failover_ms: u64,
    /// Failed failovers since the peer was last heard. Picks the next backup.
    failover_attempts: usize,
    /// Sent on every known path in the latest failover. The first answer wins.
    failover_nonce: Option<[u8; 16]>,
    /// Whether a new handshake was offered since the peer was last heard.
    redialed: bool,
    /// True while the pending handshake in `hub` was started speculatively by
    /// `redial_silent_peer` while the current session is still live (as opposed
    /// to an initial connect or scheduled/requested rekey). Aborted immediately
    /// if any authenticated record arrives on the current session.
    speculative_redial: bool,
    /// When a silent live session on a different path is being replaced by a
    /// fresh `M1` handshake, remembers the old route so we send an authenticated
    /// `CLOSE(CLOSE_REASON_SESSION_REPLACED)` to any waking zombie once the new
    /// session activates.
    replaced_route: Option<EncodedPath>,
    /// When a new handshake went to the path the silent peer enrolled from.
    /// An enrollment is not authenticated, so that one does not use up the
    /// handshake over a relay: it only delays it.
    redialed_enrolled_ms: Option<u64>,
    /// When the local TCP relay socket carrying this peer was last replaced.
    /// Delays a silent-peer redial so pings lost on our own stalled socket do
    /// not replace a healthy session, while `timed_out` still uses the original
    /// `unanswered_since_ms`.
    tcp_reconnected_ms: Option<u64>,
    last_hints_sent_ms: u64,
    last_hints_update_ms: u64,
    last_hints_save_ms: u64,
    redial_after_ms: u64,
    last_hints_pong_ms: u64,
    /// Last 32-byte initiator nonce emitted in `Probe` for an in-flight handshake,
    /// used to authenticate inbound `WaitingAuth` replies against off-path spoofing.
    pending_handshake_nonce: Option<[u8; 32]>,
}

impl PeerRuntime {
    fn heard(&mut self, now: u64) {
        self.last_inbound_ms = now;
        self.keepalive_unanswered = 0;
        self.unanswered_since_ms = None;
        self.last_failover_ms = 0;
        self.failover_attempts = 0;
        self.failover_nonce = None;
        self.redialed = false;
        self.redialed_enrolled_ms = None;
        self.tcp_reconnected_ms = None;
        self.replace_dead_attempt = false;
    }

    fn pinged(&mut self, now: u64) {
        self.last_keepalive_probe_ms = now;
        self.keepalive_unanswered = self.keepalive_unanswered.saturating_add(1);
        self.unanswered_since_ms.get_or_insert(now);
    }

    /// Whether to offer a silent peer a new handshake, once. A peer that
    /// restarted has no session: it cannot read the pings, and when it is
    /// side B it cannot dial either, so this side would wait out the whole
    /// timeout. Failover gets its turn first, so that a peer that only
    /// changed paths is not given a new session.
    fn redial_due(&self, now: u64) -> bool {
        let wait = Liveness::redial().as_millis() as u64;
        self.keepalive_unanswered >= Liveness::min_pings()
            && self.unanswered_since_ms.is_some_and(|since| {
                let enrolled =
                    self.redialed_enrolled_ms.is_none() && self.enrolled_since(since).is_some();
                let latest = self
                    .redialed_enrolled_ms
                    .unwrap_or(since)
                    .max(self.tcp_reconnected_ms.unwrap_or(since))
                    .max(since);
                enrolled || (!self.redialed && now.saturating_sub(latest) >= wait)
            })
    }

    /// The path a peer enrolled from at or after `since`. A connected peer
    /// that does so while it is silent has restarted, and this is where it
    /// is now.
    fn enrolled_since(&self, since: u64) -> Option<EncodedPath> {
        self.enroll_bootstrap_path
            .filter(|(_, at)| *at >= since)
            .map(|(path, _)| path)
    }

    /// Measure from the first unanswered ping. After a suspend the clock can
    /// jump, and the peer still needs a chance to answer.
    fn timed_out(&self, keepalive_ms: u64, timeout_ms: u64, now: u64) -> bool {
        let window = timeout_ms.saturating_sub(keepalive_ms).max(timeout_ms / 2);
        self.keepalive_unanswered >= Liveness::min_pings()
            && self
                .unanswered_since_ms
                .is_some_and(|since| now.saturating_sub(since) >= window)
    }

    fn session_closed(&mut self, now: u64) {
        self.reassembler.clear();
        self.pending_attempt_relay = None;
        self.replace_dead_attempt = false;
        self.speculative_redial = false;
        self.last_hints_update_ms = 0;
        self.last_hints_save_ms = 0;
        self.trace = None;
        self.enroll_bootstrap_path = None;
        self.tcp_wait = TcpDialWait::default();
        self.redial_after_ms = now.saturating_add(Liveness::close_redial_ms());
        self.pending_handshake_nonce = None;
    }

    fn relay_answered(&mut self, relay: RelayEndpointKey, offered: bool, now: u64) -> bool {
        self.prune_stale_candidates(now);
        let has_udp = self.candidates.iter().any(|c| !c.relay.is_tcp);
        self.tcp_wait.answered(relay, offered, has_udp, now)
    }

    fn prune_stale_candidates(&mut self, now: u64) {
        self.candidates.retain(|c| {
            now.saturating_sub(c.last_seen_ms) <= settings::Discovery::candidate_stale_ms()
        });
    }

    fn record_failed_pending_attempt(&mut self) {
        if let Some((relay, cid)) = self.pending_attempt_relay.take()
            && let Some(cand) = self
                .candidates
                .iter_mut()
                .find(|c| c.relay == relay && c.circuit_id == cid)
        {
            cand.failures = cand.failures.saturating_add(1);
        }
    }

    fn mark_candidate_succeeded(&mut self, relay: RelayEndpointKey, cid: CircuitId) {
        self.pending_attempt_relay = None;
        if let Some(cand) = self
            .candidates
            .iter_mut()
            .find(|c| c.relay == relay && c.circuit_id == cid)
        {
            cand.failures = 0;
        }
    }

    fn upsert_candidate(
        &mut self,
        relay: RelayEndpointKey,
        circuit_id: CircuitId,
        now: u64,
    ) -> bool {
        self.prune_stale_candidates(now);
        if let Some(existing) = self
            .candidates
            .iter_mut()
            .find(|c| c.relay == relay && c.circuit_id == circuit_id)
        {
            existing.last_seen_ms = now;
            return false;
        }

        if self.candidates.len() >= settings::Discovery::max_discovered_candidates()
            && let Some((worst_idx, _)) = self.candidates.iter().enumerate().max_by_key(|(_, c)| {
                (
                    c.failures,
                    c.relay.is_tcp,
                    u64::MAX.saturating_sub(c.last_seen_ms),
                )
            })
        {
            self.candidates.swap_remove(worst_idx);
        }

        self.candidates.push(DiscoveredCandidate {
            relay,
            circuit_id,
            last_seen_ms: now,
            failures: 0,
        });
        true
    }

    /// Ordered direct UDP upgrade targets: encrypted peer `ENDPOINT_HINTS`
    /// (LAN + reflexive WAN addresses), then configured `static_direct`.
    fn direct_upgrade_targets(&self) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(self.lan_candidates.len() + 1);
        for &lan in &self.lan_candidates {
            if !lan.ip().is_unspecified() && lan.port() != 0 && !out.contains(&lan) {
                out.push(lan);
            }
        }
        if let Some(sd) = self.static_direct
            && !sd.ip().is_unspecified()
            && sd.port() != 0
            && !out.contains(&sd)
        {
            out.push(sd);
        }
        out
    }
}

struct PendingRelayQuery {
    target_peer_id: NodeId,
    sent_at_ms: u64,
    bound: bool,
}

#[derive(Default)]
struct QuerySchedule {
    last_ms: Option<u64>,
    delay_ms: u64,
    idle_retry: bool,
}

struct InboundTcpRelayFrame {
    relay_addr: SocketAddr,
    #[cfg(target_family = "wasm")]
    is_tcp: bool,
    // TCP framing requires at least five bytes. Zero signals a replacement
    // connection and triggers a new registration for just this relay.
    len: usize,
    buf: [u8; UDP_CAP],
}

#[derive(Default)]
struct TcpHealth(AtomicU8);

#[derive(Debug, PartialEq, Eq)]
enum HealthAction {
    Wait,
    Probe,
    Reconnect,
}

impl TcpHealth {
    // Both halves run in the same task. A forward arms one check, even
    // for a one-way stream. A discovery response disarms it. Further local
    // writes cannot keep pushing the deadline back on a disconnected link.
    fn received(&self, frame: &[u8]) {
        self.0.store(
            u8::from(RelayDatagramKind::classify(frame) == Some(RelayDatagramKind::Forward)),
            Ordering::Relaxed,
        );
    }

    fn sending(&self, frame: &[u8]) {
        if self.0.load(Ordering::Relaxed) == 0
            && RelayDatagramKind::classify(frame) == Some(RelayDatagramKind::Forward)
        {
            self.0.store(1, Ordering::Relaxed);
        }
    }

    #[cfg(target_family = "wasm")]
    fn arm_idle_probe(&self) {
        if self.0.load(Ordering::Relaxed) < 2 {
            self.0.store(2, Ordering::Relaxed);
        }
    }

    fn tick(&self) -> HealthAction {
        let age = self.0.load(Ordering::Relaxed);
        if age == 0 {
            return HealthAction::Wait;
        }
        self.0.store(age.saturating_add(1), Ordering::Relaxed);
        match age {
            1 => HealthAction::Wait,
            age if age <= 1 + TcpRelay::health_probes() => HealthAction::Probe,
            _ => HealthAction::Reconnect,
        }
    }
}

#[cfg(not(target_family = "wasm"))]
struct UdpStallProbe {
    probes_sent: u8,
    last_probe_ms: u64,
}

#[cfg(not(target_family = "wasm"))]
struct ReboundUdpSocket {
    id: u64,
    socket: Arc<UdpSocket>,
    cover: Arc<std::sync::Mutex<Cover>>,
    reader: rt::JoinHandle<()>,
}

#[cfg(not(target_family = "wasm"))]
struct UdpRelayState {
    tx_pkts: u64,
    rx_pkts: u64,
    last_heard_total: u64,
    last_heard_ms: u64,
    probe: Option<UdpStallProbe>,
    budget: handover::FlowBudget,
    rebound: Option<ReboundUdpSocket>,
    handover_in_flight: bool,
    next_handover_ms: u64,
}

#[cfg(not(target_family = "wasm"))]
impl UdpRelayState {
    fn new(now: u64) -> Self {
        Self {
            tx_pkts: 0,
            rx_pkts: 0,
            last_heard_total: 0,
            last_heard_ms: now,
            probe: None,
            budget: handover::FlowBudget::for_udp(),
            rebound: None,
            handover_in_flight: false,
            next_handover_ms: 0,
        }
    }
}

#[cfg(not(target_family = "wasm"))]
enum UdpRebindEvent {
    Packet {
        relay_addr: SocketAddr,
        socket_id: u64,
        payload: Box<[u8]>,
        wire_tx_delta: u64,
    },
    HandoverDone {
        relay_addr: SocketAddr,
        stalled_total: Option<u64>,
        result: Option<handover::ReadyUdp>,
    },
}

#[cfg(not(target_family = "wasm"))]
fn spawn_rebound_udp_reader(
    relay_addr: SocketAddr,
    socket_id: u64,
    socket: Arc<UdpSocket>,
    cover: Arc<std::sync::Mutex<Cover>>,
    clock: Arc<MonotonicClock>,
    tx: mpsc::Sender<UdpRebindEvent>,
) -> rt::JoinHandle<()> {
    rt::spawn(async move {
        let mut rx_buf = [0u8; cover::UDP_DATAGRAM_CAP + 1];
        loop {
            let (len, from) = match socket.recv_from(&mut rx_buf).await {
                Ok(got) => got,
                Err(err) if crate::stream::udp_datagram_error(&err) => continue,
                Err(_) => {
                    rt::sleep(settings::udp_retry_delay()).await;
                    continue;
                }
            };
            if canonicalize_socket_addr(from) != relay_addr {
                continue;
            }
            let now = clock.now_ms();
            let mut payload: Box<[u8]> = Box::new([]);
            let mut wire_tx_delta = 0u64;
            {
                let mut guard = cover.lock().unwrap_or_else(|e| e.into_inner());
                match guard.incoming(relay_addr, &rx_buf[..len], now) {
                    cover::Incoming::Packet(pkt) if pkt.len() <= UDP_CAP => {
                        payload = Box::from(&pkt[..]);
                    }
                    cover::Incoming::Reply(reply)
                        if socket.try_send_to(&reply[..], relay_addr).is_ok() =>
                    {
                        wire_tx_delta = 1;
                    }
                    _ => {}
                }
            }
            if tx
                .send(UdpRebindEvent::Packet {
                    relay_addr,
                    socket_id,
                    payload,
                    wire_tx_delta,
                })
                .await
                .is_err()
            {
                return;
            }
        }
    })
}

struct TcpRelayConnector {
    generation: u64,
    tx: mpsc::Sender<Box<[u8]>>,
    task: rt::JoinHandle<()>,
    is_global: bool,
    /// Whether the last dial of the relay failed.
    failing: Arc<AtomicBool>,
    /// Current circuit and hand-over token for this TCP relay.
    #[cfg(not(target_family = "wasm"))]
    slot: Arc<std::sync::Mutex<Option<handover::HandoverSlot>>>,
    /// Connections to the relay that stopped carrying data and were given up.
    stalls: Arc<AtomicU32>,
    standby: Standby,
}

/// A TCP relay whose connection stalled may be on a network that lets each
/// connection carry only so much. A new connection works again, and stalls
/// again. Until `until_ms` the relay is a last resort, so that a session
/// that left it is not moved back to it.
#[derive(Default)]
struct Standby {
    stalls_seen: u32,
    until_ms: u64,
    delay_ms: u64,
}

impl Standby {
    /// Takes note of the connector's count of stalls. Returns the length of
    /// a standby that starts now.
    fn observe(&mut self, stalls: u32, now: u64) -> Option<u64> {
        if stalls == self.stalls_seen {
            return None;
        }
        self.stalls_seen = stalls;
        let again = self.delay_ms > 0 && now < self.until_ms.saturating_add(self.delay_ms);
        self.delay_ms = if again {
            self.delay_ms
                .saturating_mul(2)
                .min(TcpRelay::standby_longest_ms())
        } else {
            TcpRelay::standby_first_ms()
        };
        self.until_ms = now.saturating_add(self.delay_ms);
        Some(self.delay_ms)
    }

    fn holds(&self, now: u64) -> bool {
        now < self.until_ms
    }
}

impl TcpRelayConnector {
    #[allow(clippy::too_many_arguments)]
    fn open(
        config: &MeshServiceConfig,
        relay: SocketAddr,
        #[cfg(target_family = "wasm")] is_tcp: bool,
        #[cfg(target_family = "wasm")] custom_url: Option<String>,
        inbound: mpsc::Sender<InboundTcpRelayFrame>,
        local_id: NodeId,
        is_global: bool,
    ) -> Self {
        let (tx, outbound) = mpsc::channel(TcpRelay::queue_capacity());
        let keepalive = config.discovery_keepalive_interval;
        let failing = Arc::new(AtomicBool::new(false));
        #[cfg(not(target_family = "wasm"))]
        let slot = Arc::new(std::sync::Mutex::new(None));
        let stalls = Arc::new(AtomicU32::new(0));
        #[cfg(not(target_family = "wasm"))]
        let task = spawn_tcp_relay_connector(
            relay,
            outbound,
            inbound,
            keepalive,
            local_id,
            Arc::clone(&failing),
            Arc::clone(&slot),
            Arc::clone(&stalls),
        );
        #[cfg(target_family = "wasm")]
        let task = browser::spawn_relay_connector(
            config.host.clone(),
            relay,
            is_tcp,
            custom_url,
            outbound,
            inbound,
            keepalive,
            local_id,
            Arc::clone(&failing),
            Arc::clone(&stalls),
        );
        Self {
            generation: 0,
            tx,
            task,
            is_global,
            failing,
            #[cfg(not(target_family = "wasm"))]
            slot,
            stalls,
            standby: Standby::default(),
        }
    }
}

impl Drop for TcpRelayConnector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(not(target_family = "wasm"))]
#[allow(clippy::too_many_arguments)]
fn spawn_tcp_relay_connector(
    relay_addr: SocketAddr,
    mut out_rx: mpsc::Receiver<Box<[u8]>>,
    in_tx: mpsc::Sender<InboundTcpRelayFrame>,
    keepalive: Duration,
    local_id: NodeId,
    failing: Arc<AtomicBool>,
    slot: Arc<std::sync::Mutex<Option<handover::HandoverSlot>>>,
    stalls: Arc<AtomicU32>,
) -> rt::JoinHandle<()> {
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;

    enum TcpLoopOutcome {
        Closed,
        Stalled,
        Shutdown,
        Replaced(handover::ReadyTcp),
    }

    let relay_canon = canonicalize_socket_addr(relay_addr);
    // Discovery requests expect a reply even for an idle peer. A silently
    // disconnected socket can keep accepting writes for minutes. Allow a
    // keepalive interval and a response grace period before redialing.
    let read_timeout = TcpRelay::read_timeout(keepalive);
    rt::spawn(async move {
        let mut reconnecting = false;
        let mut budget = handover::FlowBudget::for_tcp();
        let mut last_local_ip: Option<std::net::IpAddr> = None;
        let mut pending_stall_rx: Option<u64> = None;
        let mut preconnected: Option<handover::ReadyTcp> = None;
        let mut drainers = tokio::task::JoinSet::new();

        loop {
            while drainers.try_join_next().is_some() {}
            if out_rx.is_closed() {
                drainers.shutdown().await;
                return;
            }
            let ready = if let Some(ready) = preconnected.take() {
                failing.store(false, Ordering::Relaxed);
                if let (Some(prev), Some(curr)) = (last_local_ip, ready.local_ip)
                    && prev != curr
                {
                    budget = handover::FlowBudget::for_tcp();
                }
                last_local_ip = ready.local_ip;
                if !ready.kept_circuit
                    && in_tx
                        .send(InboundTcpRelayFrame {
                            relay_addr: relay_canon,
                            len: 0,
                            buf: [0; UDP_CAP],
                        })
                        .await
                        .is_err()
                {
                    drainers.shutdown().await;
                    return;
                }
                ready
            } else {
                let connect_res =
                    handover::connect_and_handover_tcp(relay_addr, local_id, &slot).await;
                failing.store(connect_res.is_err(), Ordering::Relaxed);
                match connect_res {
                    Ok(ready) => {
                        let same_interface = match (last_local_ip, ready.local_ip) {
                            (Some(prev), Some(curr)) => prev == curr,
                            _ => true,
                        };
                        if !same_interface {
                            // A route or interface change explains the previous stall;
                            // reset any learned per-flow cap from the old network.
                            pending_stall_rx = None;
                            budget = handover::FlowBudget::for_tcp();
                        } else if let Some(observed) = pending_stall_rx.take()
                            && let Some(threshold) = budget.learn(observed)
                        {
                            info!(
                                "TCP relay {relay_canon} learned flow cap ({observed} B); replacing at {threshold} B"
                            );
                        }
                        last_local_ip = ready.local_ip;
                        if reconnecting {
                            // Pending writes belong to the old registration. Re-query
                            // immediately instead of waiting for the next refresh.
                            while out_rx.try_recv().is_ok() {}
                            if in_tx
                                .send(InboundTcpRelayFrame {
                                    relay_addr: relay_canon,
                                    len: 0,
                                    buf: [0; UDP_CAP],
                                })
                                .await
                                .is_err()
                            {
                                drainers.shutdown().await;
                                return;
                            }
                        }
                        reconnecting = true;
                        ready
                    }
                    Err(_) => {
                        // A failed dial indicates an unreachable relay, not a
                        // per-flow byte budget on the previous socket.
                        pending_stall_rx = None;
                        rt::sleep(TcpRelay::reconnect_delay()).await;
                        if out_rx.is_closed() {
                            drainers.shutdown().await;
                            return;
                        }
                        reconnecting = true;
                        while out_rx.try_recv().is_ok() {}
                        continue;
                    }
                }
            };

            for (buf, len) in ready.buffered_frames {
                if in_tx
                    .send(InboundTcpRelayFrame {
                        relay_addr: relay_canon,
                        len,
                        buf,
                    })
                    .await
                    .is_err()
                {
                    drainers.shutdown().await;
                    return;
                }
            }

            let mut reader = ready.reader;
            let mut writer = ready.writer;
            let health = TcpHealth::default();
            let flow =
                handover::TcpFlowCounter::new(ready.rx_tls_bytes, ready.rx_frames, ready.tx_frames);
            let replace_notify = Notify::new();
            let mut proactive_task: Option<rt::JoinHandle<io::Result<handover::ReadyTcp>>> = None;
            if budget.should_replace(flow.rx_est()) {
                replace_notify.notify_one();
            }

            let mut outcome = {
                let read = async {
                    let mut buf = [0; UDP_CAP];
                    loop {
                        let len = match rt::timeout(
                            read_timeout,
                            cover::read_tls_frame(&mut reader, &mut buf),
                        )
                        .await
                        {
                            Ok(Ok(Some(len))) => len,
                            // The relay closed the connection: no stall.
                            Ok(_) => return TcpLoopOutcome::Closed,
                            Err(_) => return TcpLoopOutcome::Stalled,
                        };
                        health.received(&buf[..len]);
                        let est = flow.on_rx(len);
                        if budget.should_replace(est) {
                            replace_notify.notify_one();
                        }
                        if in_tx
                            .send(InboundTcpRelayFrame {
                                relay_addr: relay_canon,
                                len,
                                buf,
                            })
                            .await
                            .is_err()
                        {
                            return TcpLoopOutcome::Shutdown;
                        }
                    }
                };
                let write = async {
                    let mut timer = rt::interval(TcpRelay::health_interval());
                    timer.set_missed_tick_behavior(rt::MissedTickBehavior::Delay);
                    loop {
                        let first = tokio::select! {
                            _ = timer.tick() => {
                                // A full inbound channel is local backpressure.
                                if in_tx.capacity() == 0 { continue; }
                                match health.tick() {
                                    HealthAction::Wait => continue,
                                    HealthAction::Reconnect => return TcpLoopOutcome::Stalled,
                                    HealthAction::Probe => {
                                        // A HELLO elicits a challenge with no target lookup,
                                        // Bind, or change to normal discovery schedules.
                                        let mut nonce = [0; 16];
                                        if random_bytes(&mut nonce).is_err() { continue; }
                                        let mut hello = [0; RELAY_HELLO_SIZE];
                                        relay_hello_encode(&local_id, &nonce, &mut hello);
                                        Box::<[u8]>::from(hello)
                                    }
                                }
                            }
                            packet = out_rx.recv() => match packet {
                                Some(packet) => packet,
                                None => return TcpLoopOutcome::Shutdown,
                            }
                        };
                        let batch = async {
                            health.sending(&first);
                            cover::write_tls_frame(&mut writer, &first).await?;
                            flow.on_tx();
                            for _ in 1..TcpRelay::write_batch() {
                                let Ok(more) = out_rx.try_recv() else {
                                    break;
                                };
                                health.sending(&more);
                                cover::write_tls_frame(&mut writer, &more).await?;
                                flow.on_tx();
                            }
                            writer.flush().await
                        };
                        match rt::timeout(TcpRelay::write_timeout(), batch).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => return TcpLoopOutcome::Closed,
                            Err(_) => return TcpLoopOutcome::Stalled,
                        }
                    }
                };
                let proactive = async {
                    loop {
                        if let Some(handle) = proactive_task.as_mut() {
                            match handle.await {
                                Ok(Ok(next)) => {
                                    proactive_task = None;
                                    return TcpLoopOutcome::Replaced(next);
                                }
                                _ => {
                                    proactive_task = None;
                                    rt::sleep(TcpRelay::proactive_retry_delay()).await;
                                    if budget.should_replace(flow.rx_est()) {
                                        replace_notify.notify_one();
                                    }
                                }
                            }
                        } else {
                            replace_notify.notified().await;
                            if !budget.should_replace(flow.rx_est()) {
                                continue;
                            }
                            if slot.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
                                continue;
                            }
                            let slot_ref = Arc::clone(&slot);
                            proactive_task = Some(rt::spawn(async move {
                                handover::connect_and_handover_tcp(relay_addr, local_id, &slot_ref)
                                    .await
                            }));
                        }
                    }
                };
                tokio::select! {
                    out = read => out,
                    out = write => out,
                    out = proactive => out,
                }
            };

            // If the old socket closed or stalled while a proactive replacement
            // was already handing over the circuit, wait for it instead of
            // aborting the replacement socket (the relay retires the old socket
            // as soon as the replacement's Bind completes).
            if let Some(handle) = proactive_task.take() {
                if matches!(outcome, TcpLoopOutcome::Shutdown) {
                    handle.abort();
                    let _ = handle.await;
                } else if let Ok(Ok(next)) = handle.await {
                    outcome = TcpLoopOutcome::Replaced(next);
                }
            }

            match outcome {
                TcpLoopOutcome::Shutdown => {
                    drainers.shutdown().await;
                    return;
                }
                TcpLoopOutcome::Replaced(next) => {
                    drop(writer);
                    if drainers.len() < TcpRelay::max_draining() {
                        let drain_tx = in_tx.clone();
                        drainers.spawn(async move {
                            let deadline = rt::TimerInstant::now() + TcpRelay::drain_timeout();
                            let mut buf = [0u8; UDP_CAP];
                            while let Ok(Ok(Some(len))) = rt::timeout(
                                deadline.saturating_duration_since(rt::TimerInstant::now()),
                                cover::read_tls_frame(&mut reader, &mut buf),
                            )
                            .await
                            {
                                if drain_tx
                                    .send(InboundTcpRelayFrame {
                                        relay_addr: relay_canon,
                                        len,
                                        buf,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                    }
                    preconnected = Some(next);
                }
                TcpLoopOutcome::Stalled => {
                    stalls.fetch_add(1, Ordering::Relaxed);
                    if flow.rx_frames() > 0 {
                        pending_stall_rx = Some(flow.rx_est());
                    }
                    rt::sleep(TcpRelay::reconnect_delay()).await;
                }
                TcpLoopOutcome::Closed => {
                    pending_stall_rx = None;
                    rt::sleep(TcpRelay::reconnect_delay()).await;
                }
            }
        }
    })
}

/// Deterministic `RS-4` tie-breaker `SHA-384(min(a,b) || max(a,b) || relay)[0..8]`,
/// ensuring both endpoints rank equal-RTT relays identically without oscillation.
fn deterministic_relay_tie_break(a: &NodeId, b: &NodeId, relay: RelayEndpointKey) -> u64 {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let mut input = [0u8; sys::MESH_ID_SIZE * 2 + 19];
    input[..48].copy_from_slice(lo.as_bytes());
    input[48..96].copy_from_slice(hi.as_bytes());
    encode_wire_sockaddr(relay.addr, &mut input[96..115]);
    if relay.is_tcp {
        input[96] |= 0x80;
    }
    let mut digest = [0u8; 48];
    unsafe {
        sys::mesh_crypto_sha384(digest.as_mut_ptr(), input.as_ptr(), input.len() as u32);
    }
    u64::from_be_bytes(digest[..8].try_into().unwrap())
}

fn encode_wire_sockaddr(addr: SocketAddr, out: &mut [u8]) {
    match canonicalize_socket_addr(addr) {
        SocketAddr::V4(v4) => {
            out[0] = 4;
            out[1..3].copy_from_slice(&v4.port().to_be_bytes());
            out[3..7].copy_from_slice(&v4.ip().octets());
            out[7..19].fill(0);
        }
        SocketAddr::V6(v6) => {
            out[0] = 6;
            out[1..3].copy_from_slice(&v6.port().to_be_bytes());
            out[3..19].copy_from_slice(&v6.ip().octets());
        }
    }
}

fn encode_endpoint_hints_frame(
    lan: &[SocketAddr],
    udp_relays: &[SocketAddr],
    tcp_relays: &[SocketAddr],
    ping: bool,
) -> Vec<u8> {
    let endpoints = |list: &[SocketAddr]| {
        list.iter()
            .take(8)
            .map(|a| crate::protobuf::encode_endpoint(Some(canonicalize_socket_addr(*a))))
            .collect::<Vec<_>>()
    };
    let direct = endpoints(lan);
    let udp = endpoints(udp_relays);
    let tcp = endpoints(tcp_relays);
    crate::protobuf::Hints {
        channel: CHANNEL_ENDPOINT_HINTS.into(),
        flags: u32::from(u8::from(ping) | HINTS_SUPPORT_PATH_RTT),
        direct: direct.iter().map(Vec::as_slice).collect(),
        udp: udp.iter().map(Vec::as_slice).collect(),
        tcp: tcp.iter().map(Vec::as_slice).collect(),
    }
    .encode()
}

type DecodedEndpointHints = (
    bool,
    bool,
    Vec<SocketAddr>,
    Vec<SocketAddr>,
    Vec<SocketAddr>,
);
fn decode_endpoint_hints_frame(pt: &[u8]) -> Option<DecodedEndpointHints> {
    let h = crate::protobuf::Hints::read(pt)?;
    if h.channel != u32::from(CHANNEL_ENDPOINT_HINTS) {
        return None;
    }
    fn endpoints(list: Vec<&[u8]>) -> Option<Vec<SocketAddr>> {
        if list.len() > 8 {
            return None;
        }
        let mut result = Vec::new();
        for raw in list {
            let Some(Some(addr)) = crate::protobuf::decode_endpoint(raw) else {
                continue;
            };
            let a = canonicalize_socket_addr(addr);
            let ip = a.ip();
            if !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip,IpAddr::V4(v) if v.is_broadcast())
            {
                push_unique_sock(&mut result, a);
            }
        }
        Some(result)
    }
    Some((
        h.flags & 1 != 0,
        h.flags & u32::from(HINTS_SUPPORT_PATH_RTT) != 0,
        endpoints(h.direct)?,
        endpoints(h.udp)?,
        endpoints(h.tcp)?,
    ))
}

/// Discovers local outbound LAN interface addresses using non-transmitting UDP route
/// lookups in pure `std::net` (cross-platform Linux / macOS / Windows, zero external crates).
fn detect_local_lan_addrs(bound_addr: SocketAddr, route_hints: &[SocketAddr]) -> Vec<SocketAddr> {
    let port = bound_addr.port();
    if port == 0 {
        return Vec::new();
    }
    let bound_canon = canonicalize_socket_addr(bound_addr);
    if !bound_canon.ip().is_unspecified() {
        return vec![bound_canon];
    }

    let mut probes: Vec<SocketAddr> = vec!["192.0.2.1:80".parse().unwrap()];
    if matches!(bound_addr, SocketAddr::V6(_)) {
        probes.push("[2001:db8::1]:80".parse().unwrap());
    }
    for &h in route_hints.iter().take(4) {
        let hc = canonicalize_socket_addr(h);
        if !hc.ip().is_loopback() && !hc.ip().is_unspecified() {
            probes.push(hc);
        }
    }

    let mut out = Vec::new();
    for target in probes {
        let bind_any = match target {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) if matches!(bound_addr, SocketAddr::V6(_)) => "[::]:0",
            SocketAddr::V6(_) => continue,
        };
        if let Ok(tmp) = std::net::UdpSocket::bind(bind_any)
            && tmp.connect(target).is_ok()
            && let Ok(loc) = tmp.local_addr()
        {
            let ip = canonicalize_socket_addr(loc).ip();
            if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
                push_unique_sock(&mut out, SocketAddr::new(ip, port));
            }
        }
    }
    out
}

/// Bind `[::]` for both families, or for IPv4 alone where IPv6 is disabled.
#[cfg(not(target_family = "wasm"))]
fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let bind = |addr: SocketAddr| {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(!addr.ip().is_unspecified())?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        UdpSocket::from_std(socket.into())
    };
    match bind(addr) {
        Err(err)
            if addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                && err.kind() != io::ErrorKind::AddrInUse
                && err.kind() != io::ErrorKind::PermissionDenied =>
        {
            debug!("IPv6 is unavailable, listening on IPv4 only: {err}");
            bind(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                addr.port(),
            ))
        }
        bound => bound,
    }
}

fn push_unique_sock(list: &mut Vec<SocketAddr>, addr: SocketAddr) -> bool {
    let canon = canonicalize_socket_addr(addr);
    if list.contains(&canon) {
        false
    } else {
        list.push(canon);
        true
    }
}

fn push_capped_sock(list: &mut Vec<SocketAddr>, addr: SocketAddr, cap: usize) -> bool {
    if cap == 0 {
        return false;
    }
    let canon = canonicalize_socket_addr(addr);
    if list.contains(&canon) {
        return false;
    }
    if list.len() >= cap {
        list.remove(0);
    }
    list.push(canon);
    true
}

fn is_non_routable_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xff80) == 0xfe80
                || seg[0] == 0x2002
                || seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                || seg[..3] == [0x64, 0xff9b, 1]
        }
    }
}

fn is_private_or_cgnat_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Returns `true` if `ip` is a globally routable unicast WAN address
/// (not loopback, unspecified, multicast, link-local, RFC1918, CGNAT, or ULA).
pub fn is_global_wan_ip(ip: IpAddr) -> bool {
    !ip.is_loopback() && !is_non_routable_special_ip(ip) && !is_private_or_cgnat_ip(ip)
}

/// Bitmask values for `RelaysRequest.transports` (`0` = all transports).
pub const RELAYS_TRANSPORT_UDP: u32 = 1 << 0;
pub const RELAYS_TRANSPORT_TCP: u32 = 1 << 1;
pub const RELAYS_TRANSPORT_WEBRTC: u32 = 1 << 2;
pub const RELAYS_TRANSPORT_WSS: u32 = 1 << 3;

/// Computes the canonical 16-byte truncated HMAC-SHA384 authenticating a
/// Core -> Client `RelaysReply` under the client's bound circuit `self_token`.
pub fn relays_reply_mac(
    token: &[u8; RELAY_TOKEN_SIZE],
    nonce: &[u8; 16],
    udp: &[&[u8]],
    tcp: &[&[u8]],
    webrtc: &[&[u8]],
    wss: &[&[u8]],
) -> [u8; 16] {
    let mut data = Vec::with_capacity(64 + 16 * (udp.len() + tcp.len() + webrtc.len() + wss.len()));
    data.extend_from_slice(b"mesh/relays-reply");
    data.extend_from_slice(nonce);
    for list in [udp, tcp, webrtc, wss] {
        data.extend_from_slice(&(list.len() as u32).to_be_bytes());
        for item in list {
            data.extend_from_slice(&(item.len() as u16).to_be_bytes());
            data.extend_from_slice(item);
        }
    }
    let full = crate::hmac_sha384(token, &data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CommunitySubnetBucket {
    LoopbackPort(u16),
    Ipv4Slash24([u8; 3]),
    Ipv6Slash48([u8; 6]),
    SyntheticWss([u16; 4]),
}

impl CommunitySubnetBucket {
    fn from_addr(addr: SocketAddr) -> Self {
        let canon = canonicalize_socket_addr(addr);
        if canon.ip().is_loopback() {
            return Self::LoopbackPort(canon.port());
        }
        match canon.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::Ipv4Slash24([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                if seg[0] == 0x2001 && seg[1] == 0x0db8 && seg[2] == 0x4d53 && seg[3] == 0x0001 {
                    return Self::SyntheticWss([seg[4], seg[5], seg[6], seg[7]]);
                }
                let o = v6.octets();
                Self::Ipv6Slash48([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

/// Deterministic synthetic IPv6 address under `2001:db8:4d53:1::/64` keying a
/// community `wss://host:port` relay inside `MeshService` (disjoint from
/// `peer.mjs`'s `2001:db8:4d53:0::/64` pinned WebSocket map).
#[cfg(any(target_family = "wasm", test))]
fn synthetic_wss_addr(canon_host_port: &str) -> Option<SocketAddr> {
    let (_, port_str) = canon_host_port.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    let mut input = Vec::with_capacity(14 + canon_host_port.len());
    input.extend_from_slice(b"mesh/wss-synth");
    input.extend_from_slice(canon_host_port.as_bytes());
    let digest = crate::sha384(&input);
    let ip = std::net::Ipv6Addr::new(
        0x2001,
        0x0db8,
        0x4d53,
        0x0001,
        u16::from_be_bytes([digest[0], digest[1]]),
        u16::from_be_bytes([digest[2], digest[3]]),
        u16::from_be_bytes([digest[4], digest[5]]),
        u16::from_be_bytes([digest[6], digest[7]]),
    );
    Some(SocketAddr::new(IpAddr::V6(ip), port))
}

fn is_valid_hint_addr(addr: SocketAddr, allow_loopback: bool) -> bool {
    let canon = canonicalize_socket_addr(addr);
    if canon.port() == 0 || is_non_routable_special_ip(canon.ip()) {
        return false;
    }
    if !allow_loopback && canon.ip().is_loopback() {
        return false;
    }
    true
}

/// Check a learned relay address against the network scope of its source.
pub fn is_valid_relay_hint_addr(addr: SocketAddr, route_ip: Option<IpAddr>) -> bool {
    let allow_loopback = route_ip.is_some_and(|ip| ip.is_loopback());
    if !is_valid_hint_addr(addr, allow_loopback) {
        return false;
    }
    let canon = canonicalize_socket_addr(addr);
    is_global_wan_ip(canon.ip()) || route_ip.is_some_and(|ip| !is_global_wan_ip(ip))
}

/// Sanitizes a reflexive `direct_addr` reported in `PEERS` by an untrusted relay.
/// If the relay reports a bogus loopback, link-local, or (from a global WAN relay)
/// private RFC1918/ULA address, strips `direct_addr` to `UNSPECIFIED:0` so the
/// relay circuit remains usable while preventing internal UDP probe reflection.
fn sanitize_relay_reported_direct_addr(
    direct_addr: SocketAddr,
    relay_addr: SocketAddr,
) -> SocketAddr {
    let canon = canonicalize_socket_addr(direct_addr);
    let relay_ip = canonicalize_socket_addr(relay_addr).ip();
    let unspec = match canon {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    if canon.port() == 0 || is_non_routable_special_ip(canon.ip()) {
        return unspec;
    }
    if canon.ip().is_loopback() && !relay_ip.is_loopback() {
        return unspec;
    }
    if is_global_wan_ip(relay_ip) && !is_global_wan_ip(canon.ip()) {
        return unspec;
    }
    canon
}

#[derive(Clone, Copy, Debug)]
struct CommunityCandidate {
    addr: SocketAddr,
    is_tcp: bool,
    rtt_ms: Option<u32>,
    #[cfg(not(target_family = "wasm"))]
    last_probed_ms: u64,
    last_seen_ms: u64,
    last_failed_ms: u64,
    failures: u8,
}

pub struct MeshService {
    dns: Dns,
    peer_hosts: HashMap<NodeId, (Hosts, Endpoints)>,
    config: MeshServiceConfig,
    store: Arc<DurableStore>,
    socket: Arc<UdpSocket>,
    #[cfg(not(target_family = "wasm"))]
    cover: std::sync::Mutex<Cover>,
    local_addr: SocketAddr,
    local_pk: PublicKey,
    socket_id: [u8; 16],
    tcp_socket_id: [u8; 16],
    known_relays: Vec<SocketAddr>,
    known_tcp_relays: Vec<SocketAddr>,
    community_udp_relays: Vec<SocketAddr>,
    community_tcp_relays: Vec<SocketAddr>,
    community_catalog: HashMap<(SocketAddr, bool), CommunityCandidate>,
    #[cfg(target_family = "wasm")]
    community_wss_urls: HashMap<SocketAddr, String>,
    community_dir_requests: HashMap<(RelayEndpointKey, [u8; 16]), (u64, [u8; RELAY_TOKEN_SIZE])>,
    community_dir_cursor: usize,
    community_probes: HashMap<(SocketAddr, [u8; 16]), u64>,
    last_community_dir_poll_ms: u64,
    last_community_explore_ms: u64,
    relay_rtt_ms: HashMap<RelayEndpointKey, u64>,
    relay_slots: HashMap<RelayEndpointKey, (CircuitId, [u8; RELAY_TOKEN_SIZE])>,
    /// Own reflexive UDP address as observed by each UDP relay (`PEERS.self_addr`).
    /// Shared only with mutually authenticated paired peers inside encrypted `ENDPOINT_HINTS`.
    observed_udp_addrs: HashMap<SocketAddr, SocketAddr>,
    local_lan_addrs: Vec<SocketAddr>,
    last_lan_scan_ms: u64,
    tcp_in_tx: mpsc::Sender<InboundTcpRelayFrame>,
    tcp_connectors: HashMap<SocketAddr, TcpRelayConnector>,
    #[cfg(target_family = "wasm")]
    webrtc_connectors: HashMap<SocketAddr, TcpRelayConnector>,
    #[cfg(not(target_family = "wasm"))]
    udp_hold: hold::UdpHold,
    #[cfg(not(target_family = "wasm"))]
    udp_relays: HashMap<SocketAddr, UdpRelayState>,
    #[cfg(not(target_family = "wasm"))]
    udp_rebind_tx: mpsc::Sender<UdpRebindEvent>,
    #[cfg(not(target_family = "wasm"))]
    udp_rebind_rx: mpsc::Receiver<UdpRebindEvent>,
    #[cfg(not(target_family = "wasm"))]
    udp_handovers: tokio::task::JoinSet<()>,
    #[cfg(not(target_family = "wasm"))]
    udp_drainers: VecDeque<(u64, rt::JoinHandle<()>)>,
    #[cfg(not(target_family = "wasm"))]
    next_udp_socket_id: u64,
    tcp_in_rx: mpsc::Receiver<InboundTcpRelayFrame>,
    clock: Arc<MonotonicClock>,
    hub: Hub,
    seed: SigningSeed,
    enroll_cookies: EnrollCookieBox,
    contact_key: InviteSecret,
    outbound_enrolls: HashMap<NodeId, OutboundEnroll>,
    inbound_enrolls: Vec<InboundEnrollPartial>,
    peers: Vec<PeerRuntime>,
    peer_by_id: HashMap<NodeId, usize>,
    waiting_auth: HashMap<NodeId, WaitingAuthEntry>,
    relay_auth_wait: HashMap<RelayEndpointKey, u64>,
    pending_queries: HashMap<(RelayEndpointKey, [u8; 16]), PendingRelayQuery>,
    discovery_retries: HashMap<(RelayEndpointKey, NodeId), QuerySchedule>,
    next_retry_scan_ms: u64,
    cmd_rx: mpsc::Receiver<Command>,
    event_tx: mpsc::Sender<MeshEvent>,
    lifecycle: LifecycleBacklog,
    peer_tx: Option<mpsc::Sender<PeerEvent>>,
    pending_peer: VecDeque<PeerEvent>,
    observer_lagged: bool,
}

#[derive(Clone, Debug)]
struct WaitingAuthEntry {
    /// Monotonic `now_ms` deadline until which retries are paused / state is active.
    next_retry_mono_ms: u64,
    /// Clean Unix epoch millisecond timestamp of the next auth/connect request.
    next_request_at_ms: u64,
    /// Clamped relative retry delay in milliseconds.
    retry_after_ms: u32,
    /// Last monotonic timestamp when a wire `WaitingAuth` reply was emitted for this peer.
    last_reply_mono_ms: u64,
    /// Last observed return path and request nonce from a deferred peer (used to send an
    /// immediate `AUTH_WAIT_READY` wire wakeup when `notify_auth_updated` approves early).
    reply_path: Option<EncodedPath>,
    reply_nonce: Option<Vec<u8>>,
    /// True when this state was triggered by a remote `WaitingAuth` packet rather than
    /// our own local `auth_hook`.
    remote_deferred: bool,
}

impl MeshService {
    /// Drain events continuously. When the queue is full, new datagrams are
    /// discarded. A lifecycle change pauses packet intake until delivered,
    /// while handle commands and shutdown remain live. Path probes pause too.
    pub async fn start(
        config: MeshServiceConfig,
    ) -> io::Result<(MeshHandle, mpsc::Receiver<MeshEvent>, rt::JoinHandle<()>)> {
        let (handle, events, service) = Self::prepare(config).await?;
        Ok((handle, events, rt::spawn(service.run_loop())))
    }

    /// Like [Self::start], with a separate ordered feed for a host that
    /// journals connections. Unlike the mux's best-effort pass-through
    /// queue, raw messages cannot displace a close or a path change here.
    ///
    /// Drain both receivers independently. A stalled observer never blocks packet
    /// reads. If both bounded queues fill, the feed ends after its ordered prefix.
    /// Use [MeshHandle::all_statuses] to resynchronize after early EOF. Dropping
    /// the receiver stops observation without stopping the service.
    pub async fn start_observed(
        config: MeshServiceConfig,
    ) -> io::Result<(
        MeshHandle,
        mpsc::Receiver<MeshEvent>,
        mpsc::Receiver<PeerEvent>,
        rt::JoinHandle<()>,
    )> {
        let (handle, events, mut service) = Self::prepare(config).await?;
        let (tx, rx) = mpsc::channel(settings::peer_event_capacity());
        service.peer_tx = Some(tx);
        Ok((handle, events, rx, rt::spawn(service.run_loop())))
    }

    async fn prepare(
        mut config: MeshServiceConfig,
    ) -> io::Result<(MeshHandle, mpsc::Receiver<MeshEvent>, Self)> {
        #[cfg(not(target_family = "wasm"))]
        let (store, seed, local_pk) = {
            let store = match &config.root_seed_dir {
                Some(seed_dir) => DurableStore::open_with_seed_dir(&config.state_dir, seed_dir)?,
                None => DurableStore::open(&config.state_dir)?,
            };
            let (seed, local_pk) = store.load_or_generate_identity()?;
            (Arc::new(store), seed, local_pk)
        };
        #[cfg(target_family = "wasm")]
        let (store, seed, local_pk) = {
            browser::check_config(&config)?;
            let (store, seed, local_pk) = DurableStore::open(config.host.clone()).await?;
            (Arc::new(store), seed, local_pk)
        };
        let local_id = local_pk.node_id();
        let saved_peers = store.load_saved_peers()?;

        #[cfg(not(target_family = "wasm"))]
        let socket = bind_udp(config.listen_addr)?;
        #[cfg(target_family = "wasm")]
        let socket = UdpSocket::bind(config.listen_addr).await?;
        let local_addr = socket.local_addr()?;
        let mut socket_id = [0u8; 16];
        random_bytes(&mut socket_id).map_err(|e| io::Error::other(e.to_string()))?;
        let mut tcp_socket_id = [0u8; 16];
        random_bytes(&mut tcp_socket_id).map_err(|e| io::Error::other(e.to_string()))?;
        while tcp_socket_id == socket_id {
            random_bytes(&mut tcp_socket_id).map_err(|e| io::Error::other(e.to_string()))?;
        }

        let mut known_relays = Vec::new();
        let mut known_tcp_relays = Vec::new();
        for &r in &config.relays {
            push_unique_sock(&mut known_relays, r);
        }
        for &tr in &config.tcp_relays {
            push_unique_sock(&mut known_tcp_relays, tr);
        }
        if config.use_default_relays {
            config
                .relay_hosts
                .udp
                .extend(DEFAULT_RELAY_HOSTS.iter().map(|h| h.to_string()));
            config
                .relay_hosts
                .tcp
                .extend(DEFAULT_TCP_RELAY_HOSTS.iter().map(|h| h.to_string()));
        }
        #[cfg(not(target_family = "wasm"))]
        let mut dns = Dns::default();
        #[cfg(target_family = "wasm")]
        let mut dns = Dns::new(config.host.clone());
        dns.track([&config.relay_hosts]);

        let (tcp_in_tx, tcp_in_rx) = mpsc::channel::<InboundTcpRelayFrame>(512);
        #[cfg(not(target_family = "wasm"))]
        let (udp_rebind_tx, udp_rebind_rx) =
            mpsc::channel::<UdpRebindEvent>(UdpRelay::inbound_capacity());
        let mut tcp_connectors = HashMap::new();
        for &tcp_relay_raw in &known_tcp_relays {
            let tcp_canon = canonicalize_socket_addr(tcp_relay_raw);
            if let std::collections::hash_map::Entry::Vacant(v) = tcp_connectors.entry(tcp_canon) {
                v.insert(TcpRelayConnector::open(
                    &config,
                    tcp_canon,
                    #[cfg(target_family = "wasm")]
                    true,
                    #[cfg(target_family = "wasm")]
                    None,
                    tcp_in_tx.clone(),
                    local_id,
                    true,
                ));
            }
        }
        #[cfg(target_family = "wasm")]
        let mut webrtc_connectors = HashMap::new();
        #[cfg(target_family = "wasm")]
        for &webrtc_raw in &known_relays {
            let canon = canonicalize_socket_addr(webrtc_raw);
            if let std::collections::hash_map::Entry::Vacant(v) = webrtc_connectors.entry(canon) {
                v.insert(TcpRelayConnector::open(
                    &config,
                    canon,
                    false,
                    None,
                    tcp_in_tx.clone(),
                    local_id,
                    true,
                ));
            }
        }

        let clock = Arc::new(MonotonicClock::new());
        let now_init = clock.now_ms();
        let pool_cap = ((config.peers.len() + saved_peers.len() + 8) as u32 * 4).clamp(16, 256);
        let verify_horizon = config.verify_horizon.max(MIN_VERIFY_HORIZON);
        let mut hub = Hub::new(local_pk, pool_cap, 2, 128, 5, verify_horizon, now_init)
            .map_err(|e| io::Error::other(e.to_string()))?;

        let enroll_cookies = EnrollCookieBox::new().map_err(|e| io::Error::other(e.to_string()))?;

        if config.relay_only {
            config.auto_upgrade_direct = false;
        }
        let relay_only = config.relay_only;

        let mut peers = Vec::with_capacity(config.peers.len() + saved_peers.len());
        let mut peer_by_id = HashMap::with_capacity(config.peers.len() + saved_peers.len());

        for p in &config.peers {
            let pid = p.public_key.node_id();
            if peer_by_id.contains_key(&pid) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate peer public key ({pid})"),
                ));
            }
            let floor = store.load_floor(&pid)?;
            let idx = hub
                .add_peer(&seed, &p.public_key, floor)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let label = p
                .name
                .clone()
                .unwrap_or_else(|| pid.to_string()[..12].to_string());
            peers.push(PeerRuntime {
                peer_id: pid,
                peer_pk: p.public_key,
                name: label,
                raw_name: p.name.clone(),
                persisted_floor: floor,
                durable_committed: true,
                provisional_created_ms: now_init,
                requeue_outbound_on_expiry: false,
                pending_outbound_invite: None,
                enroll_bootstrap_path: None,
                static_direct: if relay_only {
                    None
                } else {
                    p.direct_addr.map(canonicalize_socket_addr)
                },
                lan_candidates: Vec::new(),
                extra_relays: Vec::new(),
                extra_tcp_relays: Vec::new(),
                candidates: Vec::new(),
                pending_attempt_relay: None,
                replace_dead_attempt: false,
                reassembler: MessageReassembler::new(DEFAULT_REASSEMBLY_SLOTS),
                attempt_counter: 0,
                tcp_wait: TcpDialWait::default(),
                direct_attempt: 0,
                trace: None,
                confirmed_tcp_generation: 0,
                last_trace_check_ms: 0,
                measurements: PathMeasurements::default(),
                last_inbound_ms: now_init,
                last_keepalive_probe_ms: 0,
                keepalive_unanswered: 0,
                unanswered_since_ms: None,
                last_failover_ms: 0,
                failover_attempts: 0,
                failover_nonce: None,
                redialed: false,
                speculative_redial: false,
                replaced_route: None,
                redialed_enrolled_ms: None,
                tcp_reconnected_ms: None,
                last_hints_sent_ms: 0,
                last_hints_update_ms: 0,
                last_hints_save_ms: 0,
                redial_after_ms: 0,
                last_hints_pong_ms: 0,
                pending_handshake_nonce: None,
            });
            peer_by_id.insert(pid, idx);
        }

        for sp in saved_peers {
            let pid = sp.public_key.node_id();
            if pid == local_id || peer_by_id.contains_key(&pid) {
                continue;
            }
            if peers.len() >= config.max_peers {
                break;
            }
            let floor = store.load_floor(&pid)?;
            if let Ok(idx) = hub.add_peer(&seed, &sp.public_key, floor) {
                let mut direct_sanitized = Vec::new();
                if !relay_only {
                    for d in sp.direct_addrs {
                        if is_valid_hint_addr(d, true) {
                            push_capped_sock(
                                &mut direct_sanitized,
                                d,
                                settings::Hints::max_peer_lan_hints(),
                            );
                        }
                    }
                }
                let mut relays_sanitized = Vec::new();
                if !relay_only {
                    for r in sp.relays {
                        if is_valid_hint_addr(r, true) {
                            push_capped_sock(
                                &mut relays_sanitized,
                                r,
                                settings::Discovery::max_peer_extra_udp_relays(),
                            );
                        }
                    }
                }
                let mut tcp_relays_sanitized = Vec::new();
                if !relay_only {
                    for tr in sp.tcp_relays {
                        if is_valid_hint_addr(tr, true) {
                            push_capped_sock(
                                &mut tcp_relays_sanitized,
                                tr,
                                settings::Discovery::max_peer_extra_tcp_relays(),
                            );
                        }
                    }
                }
                let label = sp
                    .name
                    .clone()
                    .unwrap_or_else(|| pid.to_string()[..12].to_string());
                peers.push(PeerRuntime {
                    peer_id: pid,
                    peer_pk: sp.public_key,
                    name: label,
                    raw_name: sp.name,
                    persisted_floor: floor,
                    durable_committed: true,
                    provisional_created_ms: now_init,
                    requeue_outbound_on_expiry: false,
                    pending_outbound_invite: None,
                    enroll_bootstrap_path: None,
                    static_direct: direct_sanitized.first().copied(),
                    lan_candidates: direct_sanitized,
                    extra_relays: relays_sanitized,
                    extra_tcp_relays: tcp_relays_sanitized,
                    candidates: Vec::new(),
                    pending_attempt_relay: None,
                    replace_dead_attempt: false,
                    reassembler: MessageReassembler::new(DEFAULT_REASSEMBLY_SLOTS),
                    attempt_counter: 0,
                    tcp_wait: TcpDialWait::default(),
                    direct_attempt: 0,
                    trace: None,
                    confirmed_tcp_generation: 0,
                    last_trace_check_ms: 0,
                    measurements: PathMeasurements::default(),
                    last_inbound_ms: now_init,
                    last_keepalive_probe_ms: 0,
                    keepalive_unanswered: 0,
                    unanswered_since_ms: None,
                    last_failover_ms: 0,
                    failover_attempts: 0,
                    failover_nonce: None,
                    redialed: false,
                    speculative_redial: false,
                    replaced_route: None,
                    redialed_enrolled_ms: None,
                    tcp_reconnected_ms: None,
                    last_hints_sent_ms: 0,
                    last_hints_update_ms: 0,
                    last_hints_save_ms: 0,
                    redial_after_ms: 0,
                    last_hints_pong_ms: 0,
                    pending_handshake_nonce: None,
                });
                peer_by_id.insert(pid, idx);
            }
        }

        let local_lan_addrs = if relay_only {
            Vec::new()
        } else {
            detect_local_lan_addrs(local_addr, &known_relays)
        };

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (event_tx, event_rx) = mpsc::channel(512);
        // A restart can reconnect before the remote session expires. Avoid
        // allocating IDs that still belong to its streams from our last run.
        let mut stream_seed = [0; 8];
        random_bytes(&mut stream_seed).map_err(|e| io::Error::other(e.to_string()))?;
        let handle = MeshHandle {
            stream_seed: u64::from_ne_bytes(stream_seed),
            local_addr,
            local_pk,
            local_id,
            clock: Arc::clone(&clock),
            cmd_tx,
        };

        let initial_addresses = config.peer_addresses.clone();
        let mut svc = Self {
            dns,
            peer_hosts: HashMap::new(),
            config,
            store,
            socket: Arc::new(socket),
            #[cfg(not(target_family = "wasm"))]
            cover: std::sync::Mutex::new(Cover::new(settings::Cover::peer_flows())),
            local_addr,
            local_pk,
            socket_id,
            tcp_socket_id,
            known_relays,
            known_tcp_relays,
            community_udp_relays: Vec::new(),
            community_tcp_relays: Vec::new(),
            community_catalog: HashMap::new(),
            #[cfg(target_family = "wasm")]
            community_wss_urls: HashMap::new(),
            community_dir_requests: HashMap::new(),
            community_dir_cursor: 0,
            community_probes: HashMap::new(),
            last_community_dir_poll_ms: 0,
            last_community_explore_ms: 0,
            relay_rtt_ms: HashMap::new(),
            relay_slots: HashMap::new(),
            observed_udp_addrs: HashMap::new(),
            local_lan_addrs,
            last_lan_scan_ms: now_init,
            tcp_in_tx,
            tcp_connectors,
            #[cfg(target_family = "wasm")]
            webrtc_connectors,
            #[cfg(not(target_family = "wasm"))]
            udp_hold: hold::UdpHold::default(),
            #[cfg(not(target_family = "wasm"))]
            udp_relays: HashMap::new(),
            #[cfg(not(target_family = "wasm"))]
            udp_rebind_tx,
            #[cfg(not(target_family = "wasm"))]
            udp_rebind_rx,
            #[cfg(not(target_family = "wasm"))]
            udp_handovers: tokio::task::JoinSet::new(),
            #[cfg(not(target_family = "wasm"))]
            udp_drainers: VecDeque::new(),
            #[cfg(not(target_family = "wasm"))]
            next_udp_socket_id: 1,
            tcp_in_rx,
            clock,
            hub,
            seed,
            enroll_cookies,
            contact_key: InviteSecret::from_contact(Contact::new(local_pk)),
            outbound_enrolls: HashMap::new(),
            inbound_enrolls: Vec::new(),
            peers,
            peer_by_id,
            waiting_auth: HashMap::new(),
            relay_auth_wait: HashMap::new(),
            pending_queries: HashMap::new(),
            discovery_retries: HashMap::new(),
            next_retry_scan_ms: 0,
            cmd_rx,
            event_tx,
            lifecycle: LifecycleBacklog::default(),
            peer_tx: None,
            pending_peer: VecDeque::new(),
            observer_lagged: false,
        };
        let initial_peer_tcp: Vec<SocketAddr> = svc
            .peers
            .iter()
            .flat_map(|p| p.extra_tcp_relays.iter().copied())
            .collect();
        for tr in initial_peer_tcp {
            svc.ensure_peer_tcp_connector(tr);
        }
        for addr in initial_addresses {
            svc.register_target_address(addr, now_init)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        }

        Ok((handle, event_rx, svc))
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn raw_peer_auth_decision(&self, peer_id: NodeId) -> ConnectDecision {
        if let Some(hook) = &self.config.auth_hook {
            return hook(peer_id);
        }
        match &self.config.connect_hook {
            Some(hook) => ConnectDecision::from(hook(peer_id)),
            None => ConnectDecision::Allow,
        }
    }

    fn is_peer_allowed(&self, peer_id: NodeId) -> bool {
        matches!(self.raw_peer_auth_decision(peer_id), ConnectDecision::Allow)
    }

    fn default_auth_wait_retry_ms(&self) -> u32 {
        let raw = u32::try_from(self.config.auth_wait_retry.as_millis()).unwrap_or(u32::MAX);
        settings::AuthWait::clamp_retry_ms(raw, settings::AuthWait::default_retry_ms())
    }

    fn resolve_auth_wait(&self, next_request_at_ms: Option<u64>) -> (u32, u64) {
        let unix_now = rt::unix_now_ms();
        let fallback = self.default_auth_wait_retry_ms();
        match next_request_at_ms {
            Some(target_ms) => {
                let raw_delta = target_ms.saturating_sub(unix_now);
                let retry_after_ms = settings::AuthWait::clamp_retry_ms(
                    u32::try_from(raw_delta).unwrap_or(u32::MAX),
                    fallback,
                );
                let clean_ts = if raw_delta == u64::from(retry_after_ms) {
                    target_ms
                } else {
                    unix_now.saturating_add(u64::from(retry_after_ms))
                };
                (retry_after_ms, clean_ts)
            }
            None => (fallback, unix_now.saturating_add(u64::from(fallback))),
        }
    }

    fn is_peer_waiting_auth(&self, peer_id: NodeId, now: u64) -> bool {
        self.waiting_auth
            .get(&peer_id)
            .is_some_and(|e| now < e.next_retry_mono_ms)
    }

    fn reap_expired_waiting_auth(&mut self, now: u64) {
        self.waiting_auth.retain(|_, e| now < e.next_retry_mono_ms);
        self.relay_auth_wait.retain(|_, until| now < *until);
    }

    /// Records `WAITING_AUTH` state for `peer_id` in the bounded table, emits
    /// `PeerWaitingAuth` / `PeerEvent::WaitingAuth` on transitions, and returns
    /// whether a wire `WaitingAuth` reply is permitted under the reply cooldown.
    #[allow(clippy::too_many_arguments)]
    fn record_waiting_auth(
        &mut self,
        peer_id: NodeId,
        retry_after_ms: u32,
        next_request_at_ms: u64,
        now: u64,
        reply_path: Option<EncodedPath>,
        reply_nonce: Option<Vec<u8>>,
        remote_deferred: bool,
    ) -> bool {
        let clamped =
            settings::AuthWait::clamp_retry_ms(retry_after_ms, self.default_auth_wait_retry_ms());
        let next_mono = now.saturating_add(u64::from(clamped));
        let (should_emit, should_reply) = match self.waiting_auth.get_mut(&peer_id) {
            Some(existing) => {
                let expired = now >= existing.next_retry_mono_ms;
                let can_reply = existing.last_reply_mono_ms == 0
                    || now.saturating_sub(existing.last_reply_mono_ms)
                        >= settings::AuthWait::reply_cooldown_ms();
                if expired || existing.remote_deferred != remote_deferred {
                    existing.next_retry_mono_ms = next_mono;
                    existing.next_request_at_ms = next_request_at_ms;
                    existing.retry_after_ms = clamped;
                    existing.remote_deferred = remote_deferred;
                }
                if reply_path.is_some() {
                    existing.reply_path = reply_path;
                }
                if reply_nonce.is_some() {
                    existing.reply_nonce = reply_nonce;
                }
                if can_reply {
                    existing.last_reply_mono_ms = now;
                }
                (expired, can_reply)
            }
            None => {
                if self.waiting_auth.len() >= settings::AuthWait::max_tracked_peers() {
                    self.waiting_auth.retain(|_, e| now < e.next_retry_mono_ms);
                }
                if self.waiting_auth.len() >= settings::AuthWait::max_tracked_peers()
                    && let Some(evict_id) = self
                        .waiting_auth
                        .iter()
                        .min_by_key(|(_, e)| e.next_retry_mono_ms)
                        .map(|(&id, _)| id)
                {
                    self.waiting_auth.remove(&evict_id);
                }
                self.waiting_auth.insert(
                    peer_id,
                    WaitingAuthEntry {
                        next_retry_mono_ms: next_mono,
                        next_request_at_ms,
                        retry_after_ms: clamped,
                        last_reply_mono_ms: now,
                        reply_path,
                        reply_nonce,
                        remote_deferred,
                    },
                );
                (true, true)
            }
        };
        if should_emit {
            let (ts, retry) = self
                .waiting_auth
                .get(&peer_id)
                .map_or((next_request_at_ms, clamped), |e| {
                    (e.next_request_at_ms, e.retry_after_ms)
                });
            self.observe(PeerEvent::WaitingAuth {
                peer_id,
                next_request_at_ms: ts,
                retry_after_ms: retry,
            });
            self.emit_event(MeshEvent::PeerWaitingAuth {
                peer_id,
                next_request_at_ms: ts,
                retry_after_ms: retry,
            });
        }
        should_reply
    }

    async fn send_waiting_auth_packet(
        &mut self,
        nonce: &[u8],
        retry_after_ms: u32,
        next_request_at_ms: u64,
        status: u32,
        path: &EncodedPath,
    ) {
        let local_id = self.hub.local_node_id();
        let pkt = crate::protobuf::WaitingAuth {
            nonce,
            peer: local_id.as_bytes(),
            retry_after_ms,
            next_request_ms: next_request_at_ms,
            status,
        }
        .encode();
        if !pkt.is_empty() && pkt.len() <= UDP_CAP {
            self.send_on_path(&pkt, path).await;
        }
    }

    async fn defer_inbound_peer(
        &mut self,
        peer_id: NodeId,
        next_request_at_ms: Option<u64>,
        nonce: Option<&[u8]>,
        in_path: &EncodedPath,
        now: u64,
    ) {
        let (retry_after_ms, clean_ts) = self.resolve_auth_wait(next_request_at_ms);
        let can_reply = self.record_waiting_auth(
            peer_id,
            retry_after_ms,
            clean_ts,
            now,
            Some(*in_path),
            nonce.map(|n| n.to_vec()),
            false,
        );
        if can_reply && let Some(n) = nonce {
            let (reply_retry, reply_ts) = self
                .waiting_auth
                .get(&peer_id)
                .map_or((retry_after_ms, clean_ts), |e| {
                    (e.retry_after_ms, e.next_request_at_ms)
                });
            self.send_waiting_auth_packet(
                n,
                reply_retry,
                reply_ts,
                crate::protobuf::AUTH_WAIT_PENDING,
                in_path,
            )
            .await;
        }
    }

    async fn handle_waiting_auth_packet(
        &mut self,
        datagram: &[u8],
        in_path: Option<&EncodedPath>,
        relay_ep: Option<RelayEndpointKey>,
        now: u64,
    ) {
        let Some(msg) = crate::protobuf::WaitingAuth::read(datagram) else {
            return;
        };
        if msg.peer.len() != 48 || (msg.nonce.len() != 16 && msg.nonce.len() != 32) {
            return;
        }
        let Ok(peer_bytes): Result<[u8; sys::MESH_ID_SIZE], _> = msg.peer.try_into() else {
            return;
        };
        let sender_id = NodeId(peer_bytes);
        if sender_id == NodeId::ZERO || sender_id == self.hub.local_node_id() {
            return;
        }

        // Case 1: Bare WaitingAuth from a relay replying to our HELLO/BIND.
        if let Some(ep) = relay_ep
            && in_path.is_none()
        {
            let Ok(nonce16): Result<[u8; 16], _> = msg.nonce.try_into() else {
                return;
            };
            let matches_query = self.pending_queries.contains_key(&(ep, nonce16));
            let matches_waiting = self.relay_auth_wait.contains_key(&ep)
                && self.waiting_auth.get(&sender_id).is_some_and(|e| {
                    e.remote_deferred && e.reply_nonce.as_deref() == Some(msg.nonce)
                });
            if !matches_query && !matches_waiting {
                return;
            }
            if msg.status == crate::protobuf::AUTH_WAIT_READY {
                self.relay_auth_wait.remove(&ep);
                self.waiting_auth.remove(&sender_id);
                for ((r, _), sched) in &mut self.discovery_retries {
                    if *r == ep {
                        sched.last_ms = None;
                        sched.delay_ms = 0;
                    }
                }
                self.send_relay_hellos(now).await;
                return;
            }
            let retry_after_ms = settings::AuthWait::clamp_retry_ms(
                msg.retry_after_ms,
                self.default_auth_wait_retry_ms(),
            );
            let next_mono = now.saturating_add(u64::from(retry_after_ms));
            let next_ts = rt::unix_now_ms().saturating_add(u64::from(retry_after_ms));
            self.relay_auth_wait.insert(ep, next_mono);
            self.record_waiting_auth(
                sender_id,
                retry_after_ms,
                next_ts,
                now,
                None,
                Some(msg.nonce.to_vec()),
                true,
            );
            return;
        }

        // Case 2: Peer-to-peer WaitingAuth (direct UDP or relayed Forward.inner).
        // Never allow an unauthenticated WaitingAuth packet to disrupt an already
        // established authenticated session.
        if let Some(&idx) = self.peer_by_id.get(&sender_id)
            && self.hub.link_is_connected(idx).unwrap_or(false)
        {
            return;
        }

        let enroll_match = msg.nonce.len() == 16
            && self
                .outbound_enrolls
                .get(&sender_id)
                .is_some_and(|e| e.nonce == msg.nonce);
        let handshake_idx = if msg.nonce.len() == 32 {
            self.peer_by_id.get(&sender_id).copied().filter(|&idx| {
                self.peers[idx]
                    .pending_handshake_nonce
                    .is_some_and(|n| n == msg.nonce)
            })
        } else {
            None
        };
        let wakeup_match = msg.status == crate::protobuf::AUTH_WAIT_READY
            && self
                .waiting_auth
                .get(&sender_id)
                .is_some_and(|e| e.remote_deferred && e.reply_nonce.as_deref() == Some(msg.nonce));

        if !enroll_match && handshake_idx.is_none() && !wakeup_match {
            return;
        }

        if msg.status == crate::protobuf::AUTH_WAIT_READY {
            self.waiting_auth.remove(&sender_id);
            if let Some(enroll) = self.outbound_enrolls.get_mut(&sender_id) {
                enroll.last_probe_ms = 0;
            }
            if let Some(&idx) = self.peer_by_id.get(&sender_id) {
                self.peers[idx].redial_after_ms = 0;
            }
            self.drive_connects_and_upgrades(now).await;
            self.poll_all_peers(now).await;
            return;
        }

        let retry_after_ms = settings::AuthWait::clamp_retry_ms(
            msg.retry_after_ms,
            self.default_auth_wait_retry_ms(),
        );
        let next_mono = now.saturating_add(u64::from(retry_after_ms));
        let next_ts = rt::unix_now_ms().saturating_add(u64::from(retry_after_ms));
        self.record_waiting_auth(
            sender_id,
            retry_after_ms,
            next_ts,
            now,
            None,
            Some(msg.nonce.to_vec()),
            true,
        );
        if let Some(idx) = handshake_idx.or_else(|| self.peer_by_id.get(&sender_id).copied())
            && !self.hub.link_is_connected(idx).unwrap_or(false)
        {
            let prev = self.peers[idx].persisted_floor;
            let _ = self.hub.abort_pending_handshake(idx, prev);
            self.peers[idx].redial_after_ms = next_mono;
        }
    }

    async fn handle_notify_auth_updated(&mut self, peer_id: NodeId, now: u64) {
        let prev = self.waiting_auth.remove(&peer_id);
        match self.raw_peer_auth_decision(peer_id) {
            ConnectDecision::Allow => {
                if let Some(entry) = prev
                    && !entry.remote_deferred
                    && let (Some(path), Some(nonce)) = (entry.reply_path, entry.reply_nonce)
                {
                    self.send_waiting_auth_packet(
                        &nonce,
                        0,
                        rt::unix_now_ms(),
                        crate::protobuf::AUTH_WAIT_READY,
                        &path,
                    )
                    .await;
                }
                if let Some(enroll) = self.outbound_enrolls.get_mut(&peer_id) {
                    enroll.last_probe_ms = 0;
                }
                if let Some(&idx) = self.peer_by_id.get(&peer_id) {
                    self.peers[idx].redial_after_ms = 0;
                }
                self.send_relay_hellos(now).await;
                self.drive_connects_and_upgrades(now).await;
                self.poll_all_peers(now).await;
            }
            ConnectDecision::WaitingAuth { next_request_at_ms } => {
                let (retry_after_ms, clean_ts) = self.resolve_auth_wait(next_request_at_ms);
                let (reply_path, reply_nonce) = prev
                    .map(|e| (e.reply_path, e.reply_nonce))
                    .unwrap_or((None, None));
                self.record_waiting_auth(
                    peer_id,
                    retry_after_ms,
                    clean_ts,
                    now,
                    reply_path,
                    reply_nonce,
                    false,
                );
            }
            ConnectDecision::Deny => {
                self.inbound_enrolls.retain(|e| e.sender_id != peer_id);
            }
        }
    }

    fn ensure_udp_relay(&mut self, addr: SocketAddr) -> bool {
        push_unique_sock(&mut self.known_relays, addr)
    }

    fn admit_community_relays(&mut self, candidates: &[(SocketAddr, bool)]) -> usize {
        let mut added = 0;
        for &(raw_addr, is_tcp) in candidates {
            let addr = canonicalize_socket_addr(raw_addr);
            if addr.port() == 0 || is_non_routable_special_ip(addr.ip()) {
                continue;
            }
            if !self.config.allow_non_global_community_relays && !is_global_wan_ip(addr.ip()) {
                continue;
            }
            #[cfg(not(target_family = "wasm"))]
            if !is_tcp && !crate::socket_reaches(self.local_addr, addr) {
                continue;
            }
            let bucket = CommunitySubnetBucket::from_addr(addr);
            if is_tcp {
                if self.community_tcp_relays.len()
                    >= settings::Discovery::max_community_tcp_relays()
                    || self.known_tcp_relays.contains(&addr)
                    || self
                        .community_tcp_relays
                        .iter()
                        .any(|a| CommunitySubnetBucket::from_addr(*a) == bucket)
                {
                    continue;
                }
                self.community_tcp_relays.push(addr);
                push_unique_sock(&mut self.known_tcp_relays, addr);
                self.ensure_configured_tcp(addr);
            } else {
                if self.community_udp_relays.len()
                    >= settings::Discovery::max_community_udp_relays()
                    || self.known_relays.contains(&addr)
                    || self
                        .community_udp_relays
                        .iter()
                        .any(|a| CommunitySubnetBucket::from_addr(*a) == bucket)
                {
                    continue;
                }
                self.community_udp_relays.push(addr);
                self.ensure_udp_relay(addr);
                #[cfg(target_family = "wasm")]
                self.ensure_configured_webrtc(addr);
            }
            added += 1;
        }
        added
    }

    fn replace_community_relays(&mut self, candidates: &[(SocketAddr, bool)]) -> usize {
        #[cfg(not(target_family = "wasm"))]
        let family = Some(self.local_addr);
        #[cfg(target_family = "wasm")]
        let family = None;
        let dns_global = self.dns.endpoints(&self.config.relay_hosts, family);

        let mut next_udp: Vec<SocketAddr> = Vec::new();
        let mut next_tcp: Vec<SocketAddr> = Vec::new();
        for &(raw_addr, is_tcp) in candidates {
            let addr = canonicalize_socket_addr(raw_addr);
            if addr.port() == 0 || is_non_routable_special_ip(addr.ip()) {
                continue;
            }
            if !self.config.allow_non_global_community_relays && !is_global_wan_ip(addr.ip()) {
                continue;
            }
            #[cfg(not(target_family = "wasm"))]
            if !is_tcp && !crate::socket_reaches(self.local_addr, addr) {
                continue;
            }
            let bucket = CommunitySubnetBucket::from_addr(addr);
            if is_tcp {
                if next_tcp.len() >= settings::Discovery::max_community_tcp_relays()
                    || self.config.tcp_relays.contains(&addr)
                    || dns_global.tcp.contains(&addr)
                    || next_tcp.contains(&addr)
                    || next_tcp
                        .iter()
                        .any(|a| CommunitySubnetBucket::from_addr(*a) == bucket)
                {
                    continue;
                }
                next_tcp.push(addr);
            } else {
                if next_udp.len() >= settings::Discovery::max_community_udp_relays()
                    || self.config.relays.contains(&addr)
                    || dns_global.udp.contains(&addr)
                    || next_udp.contains(&addr)
                    || next_udp
                        .iter()
                        .any(|a| CommunitySubnetBucket::from_addr(*a) == bucket)
                {
                    continue;
                }
                next_udp.push(addr);
            }
        }
        let count = next_udp.len() + next_tcp.len();
        self.community_udp_relays = next_udp;
        self.community_tcp_relays = next_tcp;
        self.apply_dns();
        count
    }

    fn is_pinned_seed_relay(&self, key: RelayEndpointKey) -> bool {
        #[cfg(not(target_family = "wasm"))]
        let family = Some(self.local_addr);
        #[cfg(target_family = "wasm")]
        let family = None;
        let dns_global = self.dns.endpoints(&self.config.relay_hosts, family);
        if key.is_tcp {
            self.config.tcp_relays.contains(&key.addr) || dns_global.tcp.contains(&key.addr)
        } else {
            self.config.relays.contains(&key.addr) || dns_global.udp.contains(&key.addr)
        }
    }

    async fn maybe_poll_community_directory(&mut self, now: u64) {
        if !self.config.enable_community_relays {
            return;
        }
        let interval =
            if self.community_udp_relays.is_empty() && self.community_tcp_relays.is_empty() {
                settings::Discovery::community_directory_retry_ms()
            } else {
                settings::Discovery::community_directory_poll_ms()
            };
        if self.last_community_dir_poll_ms != 0
            && now.saturating_sub(self.last_community_dir_poll_ms) < interval
        {
            return;
        }
        let mut seeds: Vec<(RelayEndpointKey, CircuitId, [u8; RELAY_TOKEN_SIZE])> = self
            .relay_slots
            .iter()
            .filter(|(ep, _)| self.is_pinned_seed_relay(**ep))
            .map(|(&ep, &(circuit, tok))| (ep, circuit, tok))
            .collect();
        if seeds.is_empty() {
            return;
        }
        seeds.sort_by_key(|(ep, _, _)| (ep.is_tcp, ep.addr));
        let idx = self.community_dir_cursor % seeds.len();
        self.community_dir_cursor = self.community_dir_cursor.wrapping_add(1);
        let (relay_ep, circuit, tok) = seeds[idx];
        let mut nonce = [0u8; 16];
        if random_bytes(&mut nonce).is_err() {
            return;
        }
        #[cfg(target_family = "wasm")]
        let transports = RELAYS_TRANSPORT_WEBRTC | RELAYS_TRANSPORT_WSS;
        #[cfg(not(target_family = "wasm"))]
        let transports = RELAYS_TRANSPORT_UDP | RELAYS_TRANSPORT_TCP;
        let pkt = crate::protobuf::RelaysRequest {
            nonce: &nonce,
            circuit: circuit.as_bytes(),
            transports,
        }
        .encode();
        if pkt.is_empty() || pkt.len() > UDP_CAP {
            return;
        }
        if self.community_dir_requests.len() >= 16 {
            self.community_dir_requests
                .retain(|_, (t, _)| now.saturating_sub(*t) < settings::Discovery::query_ttl_ms());
        }
        self.community_dir_requests
            .insert((relay_ep, nonce), (now, tok));
        self.last_community_dir_poll_ms = now;
        self.raw_send_relay(&pkt, relay_ep).await;
    }

    async fn handle_relays_reply(&mut self, from: SocketAddr, is_tcp: bool, raw: &[u8], now: u64) {
        if !self.config.enable_community_relays {
            return;
        }
        let relay_ep = RelayEndpointKey {
            addr: canonicalize_socket_addr(from),
            is_tcp,
        };
        let Some(reply) = crate::protobuf::RelaysReply::read(raw) else {
            return;
        };
        let Ok(nonce) = <[u8; 16]>::try_from(reply.nonce) else {
            return;
        };
        let Some((sent_at, tok)) = self.community_dir_requests.remove(&(relay_ep, nonce)) else {
            return;
        };
        if now.saturating_sub(sent_at) >= settings::Discovery::query_ttl_ms() {
            return;
        }
        if tok != [0u8; RELAY_TOKEN_SIZE] {
            let expected = relays_reply_mac(
                &tok,
                &nonce,
                &reply.udp,
                &reply.tcp,
                &reply.webrtc,
                &reply.wss,
            );
            if reply.mac.len() != 16 || !crate::constant_time_eq(reply.mac, &expected) {
                return;
            }
        }

        let mut ingest = |raw_ep: &[u8], ep_is_tcp: bool| {
            let Some(Some(parsed)) = crate::protobuf::decode_endpoint(raw_ep) else {
                return;
            };
            let canon = canonicalize_socket_addr(parsed);
            if canon.port() == 0 || is_non_routable_special_ip(canon.ip()) {
                return;
            }
            if !self.config.allow_non_global_community_relays && !is_global_wan_ip(canon.ip()) {
                return;
            }
            #[cfg(not(target_family = "wasm"))]
            if !ep_is_tcp && !crate::socket_reaches(self.local_addr, canon) {
                return;
            }
            if self.is_pinned_seed_relay(RelayEndpointKey {
                addr: canon,
                is_tcp: ep_is_tcp,
            }) {
                return;
            }
            let key = (canon, ep_is_tcp);
            if let Some(entry) = self.community_catalog.get_mut(&key) {
                entry.last_seen_ms = now;
            } else {
                if self.community_catalog.len() >= settings::Discovery::max_community_catalog()
                    && let Some(&oldest_key) = self
                        .community_catalog
                        .iter()
                        .min_by_key(|(_, c)| c.last_seen_ms)
                        .map(|(k, _)| k)
                {
                    self.community_catalog.remove(&oldest_key);
                }
                self.community_catalog.insert(
                    key,
                    CommunityCandidate {
                        addr: canon,
                        is_tcp: ep_is_tcp,
                        rtt_ms: None,
                        #[cfg(not(target_family = "wasm"))]
                        last_probed_ms: 0,
                        last_seen_ms: now,
                        last_failed_ms: 0,
                        failures: 0,
                    },
                );
            }
        };

        #[cfg(not(target_family = "wasm"))]
        {
            for raw_udp in reply.udp {
                ingest(raw_udp, false);
            }
            for raw_tcp in reply.tcp {
                ingest(raw_tcp, true);
            }
        }
        #[cfg(target_family = "wasm")]
        {
            for raw_webrtc in reply.webrtc {
                ingest(raw_webrtc, false);
            }
            for raw_wss in reply.wss {
                let Some(canon_wss) = crate::dns::parse_wss_host_port(raw_wss) else {
                    continue;
                };
                if let Ok(ip_addr) = canon_wss.parse::<SocketAddr>()
                    && (is_non_routable_special_ip(ip_addr.ip())
                        || (!self.config.allow_non_global_community_relays
                            && !is_global_wan_ip(ip_addr.ip())))
                {
                    continue;
                }
                if self
                    .config
                    .relay_hosts
                    .tcp
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&canon_wss))
                {
                    continue;
                }
                let Some(synth) = synthetic_wss_addr(&canon_wss) else {
                    continue;
                };
                let key = (synth, true);
                if let Some(entry) = self.community_catalog.get_mut(&key) {
                    entry.last_seen_ms = now;
                } else {
                    if self.community_catalog.len() >= settings::Discovery::max_community_catalog()
                        && let Some(&oldest_key) = self
                            .community_catalog
                            .iter()
                            .min_by_key(|(_, c)| c.last_seen_ms)
                            .map(|(k, _)| k)
                    {
                        self.community_catalog.remove(&oldest_key);
                    }
                    self.community_catalog.insert(
                        key,
                        CommunityCandidate {
                            addr: synth,
                            is_tcp: true,
                            rtt_ms: None,
                            last_seen_ms: now,
                            last_failed_ms: 0,
                            failures: 0,
                        },
                    );
                }
                self.community_wss_urls
                    .insert(synth, format!("wss://{canon_wss}"));
            }
            self.community_wss_urls.retain(|addr, _| {
                self.community_catalog.contains_key(&(*addr, true))
                    || self.community_tcp_relays.contains(addr)
            });
        }

        self.launch_community_probes(now, true).await;
        self.reconcile_community_relays(now).await;
    }

    async fn launch_community_probes(&mut self, now: u64, unprobed_only: bool) {
        if !self.config.enable_community_relays {
            return;
        }
        #[cfg(target_family = "wasm")]
        {
            let _ = (now, unprobed_only);
        }
        #[cfg(not(target_family = "wasm"))]
        {
            let explore_interval = settings::Discovery::community_explore_interval_ms();
            let mut due: Vec<(u8, u64, SocketAddr)> = self
                .community_catalog
                .values()
                .filter(|c| {
                    !c.is_tcp
                        && (c.last_probed_ms == 0
                            || (!unprobed_only
                                && now.saturating_sub(c.last_probed_ms) >= explore_interval))
                })
                .map(|c| {
                    let priority = if c.last_probed_ms == 0 {
                        0
                    } else if self.community_udp_relays.contains(&c.addr) {
                        1
                    } else {
                        2
                    };
                    (priority, c.last_probed_ms, c.addr)
                })
                .collect();
            due.sort_by_key(|&(prio, last, addr)| (prio, last, addr));
            due.truncate(settings::Discovery::community_probe_batch());
            if due.is_empty() {
                return;
            }
            if !unprobed_only {
                self.last_community_explore_ms = now;
            }
            let local_id = self.hub.local_node_id();
            for (_, _, addr) in due {
                let mut nonce = [0u8; 16];
                if random_bytes(&mut nonce).is_err() {
                    continue;
                }
                let mut hello = [0u8; RELAY_HELLO_SIZE];
                relay_hello_encode(&local_id, &nonce, &mut hello);
                if let Some(c) = self.community_catalog.get_mut(&(addr, false)) {
                    c.last_probed_ms = now;
                }
                if self.community_probes.len() < 64 {
                    self.community_probes.insert((addr, nonce), now);
                    self.raw_send_udp(&hello, addr, false).await;
                }
            }
        }
    }

    async fn tick_community_relays(&mut self, now: u64) {
        if !self.config.enable_community_relays {
            return;
        }
        self.community_dir_requests
            .retain(|_, (t, _)| now.saturating_sub(*t) < settings::Discovery::query_ttl_ms());

        let timeout = settings::Discovery::community_probe_timeout_ms();
        let mut timed_out_addrs = Vec::new();
        self.community_probes.retain(|&(addr, _), &mut sent_ms| {
            if now.saturating_sub(sent_ms) >= timeout {
                timed_out_addrs.push(addr);
                false
            } else {
                true
            }
        });
        let mut changed = false;
        for addr in timed_out_addrs {
            if let Some(c) = self.community_catalog.get_mut(&(addr, false)) {
                c.failures = c.failures.saturating_add(1);
                c.last_failed_ms = now;
                if c.rtt_ms.take().is_some() {
                    changed = true;
                }
            }
        }
        // Feed failing TCP (and browser WebRTC/WSS) connector states back into
        // `community_catalog` so unreachable community relays rotate out cleanly.
        for &addr in &self.community_tcp_relays {
            if self
                .tcp_connectors
                .get(&addr)
                .is_some_and(|conn| conn.failing.load(Ordering::Relaxed))
                && let Some(c) = self.community_catalog.get_mut(&(addr, true))
                && now.saturating_sub(c.last_failed_ms) >= timeout
            {
                c.failures = c.failures.saturating_add(1);
                c.last_failed_ms = now;
                c.rtt_ms = None;
                changed = true;
            }
        }
        #[cfg(target_family = "wasm")]
        for &addr in &self.community_udp_relays {
            if self
                .webrtc_connectors
                .get(&addr)
                .is_some_and(|conn| conn.failing.load(Ordering::Relaxed))
                && let Some(c) = self.community_catalog.get_mut(&(addr, false))
                && now.saturating_sub(c.last_failed_ms) >= timeout
            {
                c.failures = c.failures.saturating_add(1);
                c.last_failed_ms = now;
                c.rtt_ms = None;
                changed = true;
            }
        }

        let catalog_ttl = settings::Discovery::community_catalog_ttl_ms();
        let before = self.community_catalog.len();
        self.community_catalog
            .retain(|_, c| now.saturating_sub(c.last_seen_ms) <= catalog_ttl);
        #[cfg(target_family = "wasm")]
        self.community_wss_urls.retain(|addr, _| {
            self.community_catalog.contains_key(&(*addr, true))
                || self.community_tcp_relays.contains(addr)
        });
        if self.community_catalog.len() != before {
            changed = true;
        }

        if changed {
            self.reconcile_community_relays(now).await;
        }
        self.maybe_poll_community_directory(now).await;
        if self.last_community_explore_ms == 0
            || now.saturating_sub(self.last_community_explore_ms)
                >= settings::Discovery::community_explore_interval_ms()
        {
            self.launch_community_probes(now, false).await;
        }
    }

    async fn reconcile_community_relays(&mut self, now: u64) {
        if !self.config.enable_community_relays {
            return;
        }
        let max_udp = settings::Discovery::max_community_udp_relays();
        let max_tcp = settings::Discovery::max_community_tcp_relays();

        // 1. UDP / browser-WebRTC selection:
        //    Native peers rank by measured stateless HELLO/CHALLENGE RTT with hysteresis;
        //    browser peers (wasm) pick /24+/48-diverse WebRTC volunteers directly.
        #[cfg(not(target_family = "wasm"))]
        let next_udp: Vec<SocketAddr> = {
            let mut selected_udp: Vec<(SocketAddr, u32)> = self
                .community_udp_relays
                .iter()
                .filter_map(|&addr| {
                    self.community_catalog
                        .get(&(addr, false))
                        .and_then(|c| c.rtt_ms.map(|rtt| (addr, rtt)))
                })
                .collect();

            let mut ranked_udp: Vec<(u32, SocketAddr)> = self
                .community_catalog
                .values()
                .filter(|c| !c.is_tcp)
                .filter_map(|c| c.rtt_ms.map(|rtt| (rtt, c.addr)))
                .collect();
            ranked_udp.sort_by_key(|&(rtt, addr)| (rtt, addr));

            let bucket_taken = |list: &[(SocketAddr, u32)], addr: SocketAddr| {
                let b = CommunitySubnetBucket::from_addr(addr);
                list.iter()
                    .any(|(a, _)| CommunitySubnetBucket::from_addr(*a) == b)
            };

            for &(rtt, addr) in &ranked_udp {
                if selected_udp.len() >= max_udp {
                    break;
                }
                if !selected_udp.iter().any(|(a, _)| *a == addr)
                    && !bucket_taken(&selected_udp, addr)
                {
                    selected_udp.push((addr, rtt));
                }
            }

            // Hysteresis challenger swap: replace the worst active community UDP relay
            // only when an unused /24-diverse challenger beats it by >= 8 ms and >= 15%.
            if selected_udp.len() == max_udp {
                for &(cand_rtt, cand_addr) in &ranked_udp {
                    if selected_udp.iter().any(|(a, _)| *a == cand_addr)
                        || bucket_taken(&selected_udp, cand_addr)
                    {
                        continue;
                    }
                    if let Some((worst_idx, &(_, worst_rtt))) = selected_udp
                        .iter()
                        .enumerate()
                        .max_by_key(|&(_, &(a, r))| (r, a))
                        && crate::quality::wins(worst_rtt, cand_rtt)
                    {
                        selected_udp[worst_idx] = (cand_addr, cand_rtt);
                    } else {
                        break;
                    }
                }
            }
            selected_udp.sort_by_key(|&(addr, rtt)| (rtt, addr));
            selected_udp.into_iter().map(|(a, _)| a).collect()
        };
        #[cfg(target_family = "wasm")]
        let next_udp: Vec<SocketAddr> = {
            let mut ranked_webrtc: Vec<(u8, u32, SocketAddr)> = self
                .community_catalog
                .values()
                .filter(|c| !c.is_tcp)
                .map(|c| (c.failures, c.rtt_ms.unwrap_or(u32::MAX), c.addr))
                .collect();
            ranked_webrtc.sort_by_key(|&(f, rtt, addr)| (f, rtt, addr));
            let mut chosen = Vec::with_capacity(max_udp);
            for (_, _, addr) in ranked_webrtc {
                if chosen.len() >= max_udp {
                    break;
                }
                let b = CommunitySubnetBucket::from_addr(addr);
                if !chosen
                    .iter()
                    .any(|a| CommunitySubnetBucket::from_addr(*a) == b)
                {
                    chosen.push(addr);
                }
            }
            chosen
        };

        // 2. TCP / browser-WSS selection: prefer fewest failures, then own measured
        //    CHALLENGE RTT (or co-located UDP RTT), bounded by /24+/48/hostname diversity.
        let mut ranked_tcp: Vec<(u8, u32, SocketAddr)> = self
            .community_catalog
            .values()
            .filter(|c| c.is_tcp)
            .map(|c| {
                let ip_rtt = c.rtt_ms.unwrap_or_else(|| {
                    self.community_catalog
                        .values()
                        .filter(|u| !u.is_tcp && u.addr.ip() == c.addr.ip())
                        .filter_map(|u| u.rtt_ms)
                        .min()
                        .unwrap_or(u32::MAX)
                });
                (c.failures, ip_rtt, c.addr)
            })
            .collect();
        ranked_tcp.sort_by_key(|&(f, rtt, addr)| (f, rtt, addr));
        let mut next_tcp: Vec<SocketAddr> = Vec::with_capacity(max_tcp);
        for (_, _, addr) in ranked_tcp {
            if next_tcp.len() >= max_tcp {
                break;
            }
            let b = CommunitySubnetBucket::from_addr(addr);
            if !next_tcp
                .iter()
                .any(|a| CommunitySubnetBucket::from_addr(*a) == b)
            {
                next_tcp.push(addr);
            }
        }

        if next_udp != self.community_udp_relays || next_tcp != self.community_tcp_relays {
            let mut combined = Vec::with_capacity(next_udp.len() + next_tcp.len());
            for a in next_udp {
                combined.push((a, false));
            }
            for a in next_tcp {
                combined.push((a, true));
            }
            let count = self.replace_community_relays(&combined);
            if count > 0 {
                self.send_relay_hellos(now).await;
            }
            if !self.config.relay_only || self.config.enable_community_relays {
                for idx in 0..self.peers.len() {
                    if self.hub.link_is_connected(idx).unwrap_or(false) {
                        self.send_endpoint_hints(idx, now).await;
                    }
                }
            }
        }
    }

    fn ensure_configured_tcp(&mut self, addr: SocketAddr) {
        let canon = canonicalize_socket_addr(addr);
        match self.tcp_connectors.entry(canon) {
            std::collections::hash_map::Entry::Occupied(mut o) => {
                o.get_mut().is_global = true;
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                #[cfg(target_family = "wasm")]
                let custom_url = self.community_wss_urls.get(&canon).cloned();
                v.insert(TcpRelayConnector::open(
                    &self.config,
                    canon,
                    #[cfg(target_family = "wasm")]
                    true,
                    #[cfg(target_family = "wasm")]
                    custom_url,
                    self.tcp_in_tx.clone(),
                    self.hub.local_node_id(),
                    true,
                ));
            }
        }
    }

    #[cfg(target_family = "wasm")]
    fn ensure_configured_webrtc(&mut self, addr: SocketAddr) {
        let canon = canonicalize_socket_addr(addr);
        match self.webrtc_connectors.entry(canon) {
            std::collections::hash_map::Entry::Occupied(mut o) => {
                o.get_mut().is_global = true;
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(TcpRelayConnector::open(
                    &self.config,
                    canon,
                    false,
                    None,
                    self.tcp_in_tx.clone(),
                    self.hub.local_node_id(),
                    true,
                ));
            }
        }
    }

    fn apply_dns(&mut self) {
        #[cfg(not(target_family = "wasm"))]
        let family = Some(self.local_addr);
        #[cfg(target_family = "wasm")]
        let family = None;
        let global = self.dns.endpoints(&self.config.relay_hosts, family);
        self.known_relays.clone_from(&self.config.relays);
        self.known_tcp_relays.clone_from(&self.config.tcp_relays);
        for &addr in &self.community_udp_relays {
            push_unique_sock(&mut self.known_relays, addr);
        }
        for &addr in &self.community_tcp_relays {
            push_unique_sock(&mut self.known_tcp_relays, addr);
        }
        for addr in global.udp {
            self.ensure_udp_relay(addr);
        }
        for addr in global.tcp {
            push_unique_sock(&mut self.known_tcp_relays, addr);
        }
        for (hosts, ips) in self.peer_hosts.values_mut() {
            *ips = self.dns.endpoints(hosts, family);
        }
        #[cfg(target_family = "wasm")]
        {
            let webrtc: std::collections::HashSet<_> = self
                .known_relays
                .iter()
                .copied()
                .map(canonicalize_socket_addr)
                .collect();
            self.webrtc_connectors
                .retain(|addr, _| webrtc.contains(addr));
            for addr in webrtc {
                self.ensure_configured_webrtc(addr);
            }
        }
        let tcp: std::collections::HashSet<_> = self
            .known_tcp_relays
            .iter()
            .copied()
            .chain(
                self.peer_hosts
                    .values()
                    .flat_map(|(_, ips)| ips.tcp.iter().copied()),
            )
            .collect();
        for (addr, conn) in &mut self.tcp_connectors {
            conn.is_global = tcp.contains(addr);
        }
        for addr in tcp {
            self.ensure_configured_tcp(addr);
        }
        self.gc_unused_dynamic_tcp_connectors();

        // Forget stale discovery state without tearing down authenticated direct links.
        let current = |id: NodeId, key: RelayEndpointKey| {
            let global = if key.is_tcp {
                &self.known_tcp_relays
            } else {
                &self.known_relays
            };
            global.contains(&key.addr)
                || self
                    .peer_hosts
                    .get(&id)
                    .is_some_and(|(_, ips)| ips.contains_relay(key))
        };
        let keep = |id, key: RelayEndpointKey, udp: &[SocketAddr], tcp: &[SocketAddr]| {
            current(id, key) || if key.is_tcp { tcp } else { udp }.contains(&key.addr)
        };
        for p in &mut self.peers {
            let valid = |key| keep(p.peer_id, key, &p.extra_relays, &p.extra_tcp_relays);
            p.candidates.retain(|c| valid(c.relay));
            p.pending_attempt_relay = p.pending_attempt_relay.filter(|(key, _)| valid(*key));
        }
        for e in self.outbound_enrolls.values_mut() {
            e.candidates
                .retain(|c| keep(e.target_id, c.relay, &e.extra_relays, &e.extra_tcp_relays));
        }
        // The next discovery pass removes stale endpoint/target pairs.
    }

    fn gc_unused_dynamic_tcp_connectors(&mut self) {
        let peers = &self.peers;
        let outbound_enrolls = &self.outbound_enrolls;
        self.tcp_connectors.retain(|addr, conn| {
            if conn.is_global {
                return true;
            }
            let referenced = peers.iter().any(|p| p.extra_tcp_relays.contains(addr))
                || outbound_enrolls
                    .values()
                    .any(|e| e.extra_tcp_relays.contains(addr));
            if !referenced {
                conn.task.abort();
            }
            referenced
        });
        let known_relays = &self.known_relays;
        let known_tcp_relays = &self.known_tcp_relays;
        self.observed_udp_addrs.retain(|addr, _| {
            known_relays.contains(addr)
                || peers.iter().any(|p| p.extra_relays.contains(addr))
                || outbound_enrolls
                    .values()
                    .any(|e| e.extra_relays.contains(addr))
        });
        let tcp_connectors = &self.tcp_connectors;
        self.relay_rtt_ms.retain(|ep, _| {
            if self
                .peer_hosts
                .values()
                .any(|(_, ips)| ips.contains_relay(*ep))
            {
                return true;
            }
            if ep.is_tcp {
                known_tcp_relays.contains(&ep.addr) || tcp_connectors.contains_key(&ep.addr)
            } else {
                known_relays.contains(&ep.addr)
                    || peers.iter().any(|p| p.extra_relays.contains(&ep.addr))
                    || outbound_enrolls
                        .values()
                        .any(|e| e.extra_relays.contains(&ep.addr))
            }
        });
    }

    fn ensure_peer_tcp_connector(&mut self, addr: SocketAddr) -> bool {
        self.gc_unused_dynamic_tcp_connectors();
        let canon = canonicalize_socket_addr(addr);
        if self.tcp_connectors.contains_key(&canon) {
            return false;
        }
        let dyn_count = self
            .tcp_connectors
            .values()
            .filter(|c| !c.is_global)
            .count();
        if dyn_count >= settings::Discovery::max_dynamic_tcp_connectors() {
            return false;
        }
        let connector = TcpRelayConnector::open(
            &self.config,
            canon,
            #[cfg(target_family = "wasm")]
            true,
            #[cfg(target_family = "wasm")]
            None,
            self.tcp_in_tx.clone(),
            self.hub.local_node_id(),
            false,
        );
        self.tcp_connectors.insert(canon, connector);
        true
    }

    fn build_local_address(&self, include_relays: bool) -> MeshAddress {
        let mut addr = MeshAddress::new(self.hub.local_node_id());
        if let Some(name) = &self.config.node_name {
            addr = addr.with_name(name.clone());
        }
        // A page knows only WebRTC relay addresses, which an address cannot carry.
        if include_relays && cfg!(not(target_family = "wasm")) {
            addr.hosts = self.config.relay_hosts.clone();
            addr = addr
                .with_relays(self.config.relays.iter().copied())
                .with_tcp_relays(self.config.tcp_relays.iter().copied());
            if !self.config.relay_only {
                addr = addr.with_direct_addrs(self.local_lan_addrs.iter().copied());
            }
        }
        addr
    }

    fn register_target_address(
        &mut self,
        mut addr: MeshAddress,
        now: u64,
    ) -> Result<NodeId, MeshError> {
        let target_id = addr.node_id;
        match self.raw_peer_auth_decision(target_id) {
            ConnectDecision::Deny => return Err(MeshError::Rejected),
            ConnectDecision::WaitingAuth { next_request_at_ms } => {
                let (retry_after_ms, clean_ts) = self.resolve_auth_wait(next_request_at_ms);
                self.record_waiting_auth(
                    target_id,
                    retry_after_ms,
                    clean_ts,
                    now,
                    None,
                    None,
                    false,
                );
            }
            ConnectDecision::Allow => {}
        }
        if let Some(&idx) = self.peer_by_id.get(&target_id) {
            let peer = &self.peers[idx];
            if addr.invite.is_none() && peer.durable_committed {
                addr.invite = Some(InviteSecret::from_contact(Contact::new(peer.peer_pk)));
            }
            if addr
                .invite
                .as_ref()
                .is_some_and(|i| i.1.verification != peer.peer_pk)
            {
                return Err(MeshError::Rejected);
            }
        }
        let Some(contact) = &addr.invite else {
            return Err(MeshError::InvalidArgument(
                "first pairing requires a private address with both public keys",
            ));
        };
        if contact.1.verification.node_id() != target_id {
            return Err(MeshError::Rejected);
        }
        if target_id == NodeId::ZERO || target_id == self.hub.local_node_id() {
            return Err(MeshError::InvalidArgument(
                "cannot connect to zero or own NodeId",
            ));
        }

        if !self.config.relay_only
            && (!addr.hosts.is_empty() || self.peer_hosts.contains_key(&target_id))
        {
            if addr.hosts.is_empty() {
                self.peer_hosts.remove(&target_id);
            } else {
                self.peer_hosts.entry(target_id).or_default().0 = addr.hosts.clone();
            }
            self.dns.track(
                std::iter::once(&self.config.relay_hosts)
                    .chain(self.peer_hosts.values().map(|(h, _)| h)),
            );
            self.apply_dns();
        }

        if let Some(&idx) = self.peer_by_id.get(&target_id) {
            // On restart both UDP ports may have changed. Reuse enrollment to
            // give the peer that initiates the handshake a temporary return path.
            let refresh = !self.config.relay_only
                && !self.hub.link_is_connected(idx)?
                && (!addr.hosts.direct.is_empty()
                    || addr
                        .direct_addrs
                        .iter()
                        .any(|&d| is_valid_hint_addr(d, true)));
            let p = &mut self.peers[idx];
            // An explicit dial does not wait for the automatic redial timer.
            p.redial_after_ms = 0;
            if p.raw_name.is_none() && addr.name.is_some() {
                p.raw_name = addr.name.clone();
                if let Some(n) = &addr.name {
                    p.name = n.clone();
                }
            }
            if !self.config.relay_only {
                for &d in &addr.direct_addrs {
                    if is_valid_hint_addr(d, true) {
                        push_capped_sock(
                            &mut p.lan_candidates,
                            d,
                            settings::Hints::max_peer_lan_hints(),
                        );
                        if p.static_direct.is_none() {
                            p.static_direct = Some(canonicalize_socket_addr(d));
                        }
                    }
                }
                for &r in &addr.relays {
                    if is_valid_hint_addr(r, true) {
                        push_capped_sock(
                            &mut p.extra_relays,
                            r,
                            settings::Discovery::max_peer_extra_udp_relays(),
                        );
                    }
                }
                for &tr in &addr.tcp_relays {
                    if is_valid_hint_addr(tr, true) {
                        push_capped_sock(
                            &mut p.extra_tcp_relays,
                            tr,
                            settings::Discovery::max_peer_extra_tcp_relays(),
                        );
                    }
                }
            }
            let tcp_to_open = p.extra_tcp_relays.clone();
            p.measurements.candidates_changed();
            self.gc_unused_dynamic_tcp_connectors();
            for tr in tcp_to_open {
                self.ensure_peer_tcp_connector(tr);
            }
            if !refresh && self.peers[idx].durable_committed {
                return Ok(target_id);
            }
        }

        let mut nonce = [0u8; sys::MESH_ENROLL_NONCE_SIZE];
        random_bytes(&mut nonce)?;
        if nonce == [0u8; sys::MESH_ENROLL_NONCE_SIZE] {
            nonce[0] = 1;
        }

        let mut tcp_to_open = Vec::new();
        {
            let entry = self
                .outbound_enrolls
                .entry(target_id)
                .or_insert_with(|| OutboundEnroll {
                    sealed: None,
                    target_id,
                    name: addr.name.clone(),
                    invite: addr.invite.clone(),
                    direct_addrs: Vec::new(),
                    extra_relays: Vec::new(),
                    extra_tcp_relays: Vec::new(),
                    candidates: Vec::new(),
                    tcp_wait: TcpDialWait::default(),
                    nonce,

                    last_probe_ms: 0,
                    attempt_step: 0,
                });
            if addr.invite.is_some() {
                entry.sealed = None;
                entry.nonce = nonce;

                entry.invite = addr.invite;
            }
            if entry.name.is_none() && addr.name.is_some() {
                entry.name = addr.name;
            }
            if !self.config.relay_only {
                for &d in &addr.direct_addrs {
                    if is_valid_hint_addr(d, true) {
                        push_capped_sock(
                            &mut entry.direct_addrs,
                            d,
                            settings::Hints::max_peer_lan_hints(),
                        );
                    }
                }
                for &r in &addr.relays {
                    if is_valid_hint_addr(r, true) {
                        push_capped_sock(
                            &mut entry.extra_relays,
                            r,
                            settings::Discovery::max_peer_extra_udp_relays(),
                        );
                    }
                }
                for &tr in &addr.tcp_relays {
                    if is_valid_hint_addr(tr, true) {
                        push_capped_sock(
                            &mut entry.extra_tcp_relays,
                            tr,
                            settings::Discovery::max_peer_extra_tcp_relays(),
                        );
                    }
                }
            }
            tcp_to_open.extend_from_slice(&entry.extra_tcp_relays);
            entry.last_probe_ms = 0;
        }
        self.gc_unused_dynamic_tcp_connectors();
        for tr in tcp_to_open {
            self.ensure_peer_tcp_connector(tr);
        }
        let _ = now;
        Ok(target_id)
    }

    fn encode_path_with_transport(
        &self,
        remote: SocketAddr,
        label: &[u8],
        is_tcp: bool,
    ) -> Result<EncodedPath, MeshError> {
        let remote_canon = canonicalize_socket_addr(remote);
        let local_canon = if is_tcp {
            match remote_canon {
                SocketAddr::V4(_) => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.local_addr.port())
                }
                SocketAddr::V6(_) => {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), self.local_addr.port())
                }
            }
        } else {
            match (self.local_addr, remote_canon) {
                (SocketAddr::V6(v6), SocketAddr::V4(_)) if v6.ip().is_unspecified() => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6.port())
                }
                (loc, _) => canonicalize_socket_addr(loc),
            }
        };
        let sid = if is_tcp {
            &self.tcp_socket_id
        } else {
            &self.socket_id
        };
        EncodedPath::from_sockets(sid, 1, local_canon, remote_canon, label)
    }

    fn encode_path(&self, remote: SocketAddr, label: &[u8]) -> Result<EncodedPath, MeshError> {
        self.encode_path_with_transport(remote, label, false)
    }

    #[cfg(not(target_family = "wasm"))]
    fn ensure_udp_relay_tracked(&mut self, addr: SocketAddr, now: u64) {
        let canon = canonicalize_socket_addr(addr);
        if self.udp_relays.contains_key(&canon) || self.udp_relays.len() >= UdpRelay::max_tracked()
        {
            return;
        }
        self.udp_relays.insert(canon, UdpRelayState::new(now));
    }

    #[cfg(not(target_family = "wasm"))]
    fn start_udp_handover(&mut self, relay_addr: SocketAddr, stalled_total: Option<u64>, now: u64) {
        let canon = canonicalize_socket_addr(relay_addr);
        if self.udp_hold.holds(canon.ip(), now) {
            return;
        }
        self.ensure_udp_relay_tracked(canon, now);
        let Some(state) = self.udp_relays.get_mut(&canon) else {
            return;
        };
        if state.handover_in_flight || now < state.next_handover_ms {
            return;
        }
        let ep = RelayEndpointKey {
            addr: canon,
            is_tcp: false,
        };
        let prev_slot = self
            .relay_slots
            .get(&ep)
            .map(|&(circuit, token)| handover::HandoverSlot { circuit, token });
        if prev_slot.is_none() && stalled_total.is_none() {
            return;
        }
        state.handover_in_flight = true;
        let local_id = self.hub.local_node_id();
        let clock = Arc::clone(&self.clock);
        let tx = self.udp_rebind_tx.clone();
        self.udp_handovers.spawn(async move {
            let result = handover::open_and_handover_udp(canon, local_id, prev_slot, clock).await;
            let _ = tx
                .send(UdpRebindEvent::HandoverDone {
                    relay_addr: canon,
                    stalled_total,
                    result,
                })
                .await;
        });
    }

    #[cfg(not(target_family = "wasm"))]
    async fn check_udp_relay_stall(&mut self, relay_addr: SocketAddr, now: u64) {
        let canon = canonicalize_socket_addr(relay_addr);
        self.ensure_udp_relay_tracked(canon, now);
        let action = {
            let Some(state) = self.udp_relays.get_mut(&canon) else {
                return;
            };
            if state.handover_in_flight || now < state.next_handover_ms {
                return;
            }
            if now.saturating_sub(state.last_heard_ms) < UdpRelay::stall_probe_idle_ms() {
                state.probe = None;
                return;
            }
            match &mut state.probe {
                None => {
                    state.probe = Some(UdpStallProbe {
                        probes_sent: 1,
                        last_probe_ms: now,
                    });
                    Some(None)
                }
                Some(probe)
                    if now.saturating_sub(probe.last_probe_ms)
                        >= UdpRelay::stall_probe_interval_ms() =>
                {
                    if probe.probes_sent < UdpRelay::stall_probes() {
                        probe.probes_sent += 1;
                        probe.last_probe_ms = now;
                        Some(None)
                    } else {
                        let stalled_total = state.last_heard_total;
                        state.probe = None;
                        Some(Some(stalled_total))
                    }
                }
                Some(_) => None,
            }
        };
        match action {
            Some(None) => {
                // Send an unqueued Hello on the current socket to distinguish a
                // frozen 5-tuple from a silent remote peer.
                let mut nonce = [0u8; 16];
                if random_bytes(&mut nonce).is_ok() {
                    let local_id = self.hub.local_node_id();
                    let mut hello = [0u8; RELAY_HELLO_SIZE];
                    relay_hello_encode(&local_id, &nonce, &mut hello);
                    self.raw_send_udp(&hello, canon, true).await;
                }
            }
            Some(Some(stalled_total)) => {
                self.start_udp_handover(canon, Some(stalled_total), now);
            }
            None => {}
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn reap_udp_drainers(&mut self, now: u64) {
        while let Some(&(deadline, _)) = self.udp_drainers.front() {
            if now < deadline {
                break;
            }
            if let Some((_, handle)) = self.udp_drainers.pop_front() {
                handle.abort();
            }
        }
        while self.udp_handovers.try_join_next().is_some() {}
    }

    #[cfg(not(target_family = "wasm"))]
    async fn handle_udp_rebind_event(&mut self, event: UdpRebindEvent) {
        let now = self.now_ms();
        match event {
            UdpRebindEvent::Packet {
                relay_addr,
                socket_id,
                payload,
                wire_tx_delta,
            } => {
                self.udp_hold.heard(relay_addr.ip());
                let trigger_proactive = if let Some(state) = self.udp_relays.get_mut(&relay_addr)
                    && state.rebound.as_ref().is_some_and(|r| r.id == socket_id)
                {
                    state.rx_pkts = state.rx_pkts.saturating_add(1);
                    state.tx_pkts = state.tx_pkts.saturating_add(wire_tx_delta);
                    state.last_heard_total = state.tx_pkts.saturating_add(state.rx_pkts);
                    state.last_heard_ms = now;
                    state.probe = None;
                    !state.handover_in_flight && state.budget.should_replace(state.last_heard_total)
                } else {
                    false
                };
                if trigger_proactive {
                    self.start_udp_handover(relay_addr, None, now);
                }
                if !payload.is_empty() {
                    let pkt_kind = crate::protobuf::packet_kind(&payload);
                    if pkt_kind == crate::protobuf::PACKET_RELAYS_REPLY {
                        self.handle_relays_reply(relay_addr, false, &payload, now)
                            .await;
                    } else if pkt_kind == crate::protobuf::PACKET_WAITING_AUTH {
                        let ep = RelayEndpointKey {
                            addr: relay_addr,
                            is_tcp: false,
                        };
                        self.handle_waiting_auth_packet(&payload, None, Some(ep), now)
                            .await;
                    } else if let Some(kind) = RelayDatagramKind::classify(&payload) {
                        self.handle_relay_packet(relay_addr, None, &payload, kind)
                            .await;
                    }
                }
            }
            UdpRebindEvent::HandoverDone {
                relay_addr,
                stalled_total,
                result,
            } => {
                while self.udp_handovers.try_join_next().is_some() {}
                let Some(state) = self.udp_relays.get_mut(&relay_addr) else {
                    return;
                };
                state.handover_in_flight = false;
                let Some(ready) = result else {
                    state.next_handover_ms = now.saturating_add(UdpRelay::handover_retry_ms());
                    return;
                };
                if let Some(observed) = stalled_total
                    && let Some(threshold) = state.budget.learn(observed)
                {
                    info!(
                        "UDP relay {relay_addr} learned flow cap ({observed} pkts); replacing at {threshold} pkts"
                    );
                }
                if let Some(new_slot) = ready.slot {
                    let ep = RelayEndpointKey {
                        addr: relay_addr,
                        is_tcp: false,
                    };
                    if self.relay_slots.contains_key(&ep) || self.relay_slots.len() < 256 {
                        self.relay_slots
                            .insert(ep, (new_slot.circuit, new_slot.token));
                    }
                }
                let socket_id = self.next_udp_socket_id;
                self.next_udp_socket_id = self.next_udp_socket_id.wrapping_add(1).max(1);
                let reader = spawn_rebound_udp_reader(
                    relay_addr,
                    socket_id,
                    Arc::clone(&ready.socket),
                    Arc::clone(&ready.cover),
                    Arc::clone(&self.clock),
                    self.udp_rebind_tx.clone(),
                );
                let old = state.rebound.replace(ReboundUdpSocket {
                    id: socket_id,
                    socket: ready.socket,
                    cover: ready.cover,
                    reader,
                });
                state.tx_pkts = ready.wire_tx;
                state.rx_pkts = ready.wire_rx;
                state.last_heard_total = ready.wire_tx.saturating_add(ready.wire_rx);
                state.last_heard_ms = now;
                state.probe = None;
                state.next_handover_ms = 0;
                if let Some(old) = old {
                    if self.udp_drainers.len() >= 16
                        && let Some((_, stale)) = self.udp_drainers.pop_front()
                    {
                        stale.abort();
                    }
                    self.udp_drainers
                        .push_back((now.saturating_add(UdpRelay::drain_timeout_ms()), old.reader));
                }
                for (buf, len) in ready.buffered_frames {
                    let pkt_kind = crate::protobuf::packet_kind(&buf[..len]);
                    if pkt_kind == crate::protobuf::PACKET_RELAYS_REPLY {
                        self.handle_relays_reply(relay_addr, false, &buf[..len], now)
                            .await;
                    } else if pkt_kind == crate::protobuf::PACKET_WAITING_AUTH {
                        let ep = RelayEndpointKey {
                            addr: relay_addr,
                            is_tcp: false,
                        };
                        self.handle_waiting_auth_packet(&buf[..len], None, Some(ep), now)
                            .await;
                    } else if let Some(kind) = RelayDatagramKind::classify(&buf[..len]) {
                        self.handle_relay_packet(relay_addr, None, &buf[..len], kind)
                            .await;
                    }
                }
                if !ready.kept_circuit {
                    self.send_relay_hellos(now).await;
                }
            }
        }
    }

    async fn raw_send_udp(&mut self, bytes: &[u8], dst: SocketAddr, is_relay: bool) {
        let canon = canonicalize_socket_addr(dst);
        // Every datagram leaves in a QUIC short header, after a greeting
        // when the flow is new, and in two parts while the path is not
        // known to carry a full one.
        #[cfg(not(target_family = "wasm"))]
        {
            let now = self.now_ms();
            if self.udp_hold.holds(canon.ip(), now) {
                return;
            }
            if is_relay {
                self.ensure_udp_relay_tracked(canon, now);
            }
            let rebound = self
                .udp_relays
                .get(&canon)
                .and_then(|s| s.rebound.as_ref())
                .map(|r| (Arc::clone(&r.socket), Arc::clone(&r.cover)));
            let mut sent_datagrams = 0u64;
            if let Some((sock, cover)) = rebound {
                let mut wire = [0u8; cover::OUT_CAP];
                let out = cover
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .outgoing(canon, bytes, now, &mut wire);
                for datagram in out.datagrams(&wire) {
                    if let Err(err) = sock.send_to(datagram, canon).await {
                        debug!("UDP rebound send_to {canon} failed: {err}");
                    } else {
                        sent_datagrams += 1;
                    }
                }
            } else {
                let target = match (self.local_addr, dst) {
                    (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
                        SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
                    }
                    (_, d) => d,
                };
                let mut wire = [0u8; cover::OUT_CAP];
                let out = self
                    .cover
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .outgoing(dst, bytes, now, &mut wire);
                for datagram in out.datagrams(&wire) {
                    if let Err(err) = self.socket.send_to(datagram, target).await {
                        debug!("UDP send_to {target} failed: {err}");
                    } else {
                        sent_datagrams += 1;
                    }
                }
            }
            if sent_datagrams > 0
                && let Some(state) = self.udp_relays.get_mut(&canon)
            {
                state.tx_pkts = state.tx_pkts.saturating_add(sent_datagrams);
                let total = state.tx_pkts.saturating_add(state.rx_pkts);
                if !state.handover_in_flight && state.budget.should_replace(total) {
                    self.start_udp_handover(canon, None, now);
                }
            }
        }
        #[cfg(target_family = "wasm")]
        {
            let _ = is_relay;
            if let Some(conn) = self.webrtc_connectors.get(&canon) {
                let boxed: Box<[u8]> = bytes.into();
                if let Err(err) = conn.tx.try_send(boxed) {
                    debug!("WebRTC relay queue full/disconnected for {canon}: {err}");
                }
            }
        }
    }

    fn raw_send_tcp(&self, bytes: &[u8], dst: SocketAddr) {
        let dst_canon = canonicalize_socket_addr(dst);
        if let Some(conn) = self.tcp_connectors.get(&dst_canon) {
            let boxed: Box<[u8]> = bytes.into();
            if let Err(err) = conn.tx.try_send(boxed) {
                debug!("Tier-3 TCP relay queue full/disconnected for {dst_canon}: {err}");
            }
        }
    }

    async fn raw_send_relay(&mut self, bytes: &[u8], relay: RelayEndpointKey) {
        if relay.is_tcp {
            self.raw_send_tcp(bytes, relay.addr);
        } else {
            self.raw_send_udp(bytes, relay.addr, true).await;
        }
    }

    async fn send_on_path(&mut self, inner_bytes: &[u8], tx_path: &EncodedPath) {
        let Ok(dec) = tx_path.decode() else {
            return;
        };
        let is_tcp = dec.socket_id == self.tcp_socket_id;
        if let Some(cid) = dec.relay_circuit() {
            let mut wrapped = [0u8; UDP_CAP];
            if let Ok(wlen) = relay_forward_wrap(&cid, inner_bytes, &mut wrapped) {
                if is_tcp {
                    self.raw_send_tcp(&wrapped[..wlen], dec.remote);
                } else {
                    self.raw_send_udp(&wrapped[..wlen], dec.remote, true).await;
                }
            }
        } else {
            self.raw_send_udp(inner_bytes, dec.remote, false).await;
        }
    }

    fn status(&self, idx: usize) -> PeerStatus {
        let p = &self.peers[idx];
        let connected = self.hub.link_is_connected(idx).unwrap_or(false);
        let path = self.hub.route(idx).ok().flatten().filter(|_| connected);
        let quality = p
            .measurements
            .loss
            .iter()
            .find(|(r, _, _)| Some(*r) == path);
        let transport = self.classify_transport(idx);
        #[cfg(target_family = "wasm")]
        let relay_url = match transport {
            Some(TransportKind::RelayedTcp { relay, .. }) => self
                .community_wss_urls
                .get(&canonicalize_socket_addr(relay))
                .cloned(),
            _ => None,
        };
        #[cfg(not(target_family = "wasm"))]
        let relay_url = None;
        let waiting_ts = if connected {
            None
        } else {
            self.waiting_auth
                .get(&p.peer_id)
                .filter(|e| self.now_ms() < e.next_retry_mono_ms)
                .map(|e| e.next_request_at_ms)
        };
        let state = if connected {
            PeerState::Connected
        } else if waiting_ts.is_some() {
            PeerState::WaitingAuth
        } else {
            PeerState::Disconnected
        };
        PeerStatus {
            peer_id: p.peer_id,
            connected,
            state,
            next_auth_request_ms: waiting_ts,
            is_initiator: self.hub.link_is_a(idx).unwrap_or(false),
            floor: self.hub.link_floor(idx).unwrap_or(1),
            transport,
            relay_url,
            relay_trace: p.trace.filter(|(r, _)| Some(*r) == path).map(|(_, t)| t),
            rtt_ms: quality.and_then(|(_, _, ms)| *ms),
            loss_bp: quality.map(|(_, loss, _)| loss.basis_points()),
        }
    }

    fn waiting_auth_only_status(&self, peer_id: NodeId, now: u64) -> Option<PeerStatus> {
        let entry = self
            .waiting_auth
            .get(&peer_id)
            .filter(|e| now < e.next_retry_mono_ms)?;
        Some(PeerStatus {
            peer_id,
            connected: false,
            state: PeerState::WaitingAuth,
            next_auth_request_ms: Some(entry.next_request_at_ms),
            is_initiator: self.hub.local_node_id() < peer_id,
            floor: 1,
            transport: None,
            relay_url: None,
            relay_trace: None,
            rtt_ms: None,
            loss_bp: None,
        })
    }

    fn classify_transport(&self, peer_idx: usize) -> Option<TransportKind> {
        let path = self.hub.route(peer_idx).ok().flatten()?;
        let dec = path.decode().ok()?;
        if let Some(cid) = dec.relay_circuit() {
            if dec.socket_id == self.tcp_socket_id {
                Some(TransportKind::RelayedTcp {
                    relay: dec.remote,
                    circuit_id: cid,
                })
            } else {
                Some(TransportKind::Relayed {
                    relay: dec.remote,
                    circuit_id: cid,
                })
            }
        } else {
            Some(TransportKind::Direct(dec.remote))
        }
    }

    fn active_relay_endpoint(&self, peer_idx: usize) -> Option<(RelayEndpointKey, CircuitId)> {
        match self.classify_transport(peer_idx)? {
            TransportKind::Relayed { relay, circuit_id } => Some((
                RelayEndpointKey {
                    addr: relay,
                    is_tcp: false,
                },
                circuit_id,
            )),
            TransportKind::RelayedTcp { relay, circuit_id } => Some((
                RelayEndpointKey {
                    addr: relay,
                    is_tcp: true,
                },
                circuit_id,
            )),
            TransportKind::Direct(_) => None,
        }
    }

    fn observe(&mut self, event: PeerEvent) {
        let Some(tx) = &self.peer_tx else { return };
        if self.observer_lagged {
            return;
        }
        // Never skip an event and then resume as if the journal were complete.
        // On sustained overflow, finish the ordered prefix and close only this feed.
        if self.pending_peer.len() == settings::peer_event_capacity() {
            if let Ok(permit) = tx.try_reserve() {
                permit.send(self.pending_peer.pop_front().unwrap());
            } else {
                self.observer_lagged = true;
                warn!("peer observer backlog full, ending observation");
                return;
            }
        }
        if !self.pending_peer.is_empty() {
            self.pending_peer.push_back(event);
        } else if let Err(mpsc::error::TrySendError::Full(event)) = tx.try_send(event) {
            self.pending_peer.push_back(event);
        }
    }

    fn observe_path(&mut self, idx: usize) {
        if self.peer_tx.is_some() {
            self.observe(PeerEvent::Active(self.status(idx)));
        }
    }

    fn observe_close(&mut self, peer_id: NodeId, peer_code: Option<u8>) {
        self.observe(PeerEvent::Closed { peer_id, peer_code });
    }

    fn end_session(&mut self, idx: usize, now: u64, peer_code: Option<u8>) {
        let peer_id = self.peers[idx].peer_id;
        self.peers[idx].session_closed(now);
        self.observe_close(peer_id, peer_code);
        self.emit_event(MeshEvent::PeerClosed {
            peer_id,
            reason: peer_code.unwrap_or_default(),
        });
    }

    async fn close_session(&mut self, idx: usize, reason: u8, now: u64) -> Result<(), MeshError> {
        let route = self.hub.route(idx)?.ok_or(MeshError::Rejected)?;
        let mut out = [0u8; UDP_CAP];
        let n = self.hub.close(idx, reason, &mut out, now)?;
        self.end_session(idx, now, None);
        self.send_on_path(&out[..n], &route).await;
        Ok(())
    }

    async fn disconnect_peer_all(&mut self, peer_id: NodeId, reason: u8, now: u64) {
        self.outbound_enrolls.remove(&peer_id);
        self.inbound_enrolls.retain(|e| e.sender_id != peer_id);
        self.waiting_auth.remove(&peer_id);

        let Some(&idx) = self.peer_by_id.get(&peer_id) else {
            return;
        };
        let was_connected = self.hub.link_is_connected(idx).unwrap_or(false);
        let mut sent_close = false;
        if was_connected && let Ok(Some(route)) = self.hub.route(idx) {
            let mut out = [0u8; UDP_CAP];
            if let Ok(n) = self.hub.close(idx, reason, &mut out, now) {
                self.send_on_path(&out[..n], &route).await;
                sent_close = true;
            }
        }
        if !sent_close {
            let prev = self.peers[idx].persisted_floor;
            let _ = self.hub.teardown_peer(idx, prev);
        }
        if was_connected {
            self.end_session(idx, now, None);
        } else {
            self.peers[idx].session_closed(now);
        }
        self.peers[idx].reassembler = MessageReassembler::new(DEFAULT_REASSEMBLY_SLOTS);
        self.peers[idx].enroll_bootstrap_path = None;
        self.peers[idx].requeue_outbound_on_expiry = false;
        self.peers[idx].pending_outbound_invite = None;
        self.peers[idx].redial_after_ms = u64::MAX;
        if !self.peers[idx].durable_committed {
            self.remove_peer_slot(idx);
        }
    }

    /// Never blocks packet intake. A full queue drops messages. Lifecycle
    /// events wait, and later messages are dropped until they are delivered, so
    /// no message can overtake the session boundary before it.
    fn emit_event(&mut self, ev: MeshEvent) {
        let ev = if self.lifecycle.is_empty() {
            match self.event_tx.try_send(ev) {
                Err(mpsc::error::TrySendError::Full(ev)) => ev,
                _ => return,
            }
        } else {
            ev
        };
        self.lifecycle.push(ev);
        // Only a committed peer emits events, and its slot is never removed.
        debug_assert!(self.lifecycle.order.len() <= self.peers.len().max(1));
    }

    fn has_any_relays(&self) -> bool {
        !self.known_relays.is_empty()
            || !self.known_tcp_relays.is_empty()
            || self
                .peer_hosts
                .values()
                .any(|(_, ips)| !ips.udp.is_empty() || !ips.tcp.is_empty())
            || self
                .peers
                .iter()
                .any(|p| !p.extra_relays.is_empty() || !p.extra_tcp_relays.is_empty())
            || self
                .outbound_enrolls
                .values()
                .any(|e| !e.extra_relays.is_empty() || !e.extra_tcp_relays.is_empty())
    }

    /// Broadcasts this node's self-certifying `NodeId` on global operator relays for all targets,
    /// while querying peer-scoped (`Hints` / `--connect`) relays strictly for their
    /// owning peer's `NodeId` so one peer's advertised relay never learns unrelated peer IDs.
    async fn send_relay_hellos(&mut self, now: u64) {
        let fast = u64::try_from(self.config.discovery_fast_interval.as_millis())
            .unwrap_or(400)
            .max(1);
        let keepalive = u64::try_from(self.config.discovery_keepalive_interval.as_millis())
            .unwrap_or(10_000)
            .max(1);
        self.next_retry_scan_ms = now.saturating_add(fast.min(keepalive));
        if !self.has_any_relays() {
            self.discovery_retries.clear();
            self.pending_queries.clear();
            return;
        }
        #[cfg(not(target_family = "wasm"))]
        self.watch_udp_holds(now);
        let mut targets = std::collections::HashSet::new();
        let mut retries = std::collections::HashSet::new();
        let mut silent_connected = std::collections::HashSet::new();
        for (idx, p) in self.peers.iter().enumerate() {
            let connected = self.hub.link_is_connected(idx).unwrap_or(false);
            // A silent peer may have restarted and registered anew: its old
            // circuits then lead nowhere.
            let silent = p.keepalive_unanswered >= Liveness::min_pings();
            if !connected
                && (!self.is_peer_allowed(p.peer_id) || self.is_peer_waiting_auth(p.peer_id, now))
            {
                continue;
            }
            if silent || !connected {
                retries.insert(p.peer_id);
            }
            if connected && silent {
                silent_connected.insert(p.peer_id);
            }
            targets.insert(p.peer_id);
        }
        for &id in self.outbound_enrolls.keys() {
            if !self.is_peer_allowed(id) || self.is_peer_waiting_auth(id, now) {
                continue;
            }
            retries.insert(id);
            targets.insert(id);
        }
        if targets.is_empty() {
            targets.insert(NodeId::ZERO);
        }
        let mut seen = std::collections::HashSet::new();
        let mut push_pair = |relay: RelayEndpointKey, target: NodeId| {
            seen.insert((relay, target));
        };

        for &r in &self.known_relays {
            let ep = RelayEndpointKey {
                addr: canonicalize_socket_addr(r),
                is_tcp: false,
            };
            for &t in &targets {
                push_pair(ep, t);
            }
        }
        for &tr in &self.known_tcp_relays {
            let ep = RelayEndpointKey {
                addr: canonicalize_socket_addr(tr),
                is_tcp: true,
            };
            for &t in &targets {
                push_pair(ep, t);
            }
        }

        for p in &self.peers {
            if (!self.is_peer_allowed(p.peer_id) || self.is_peer_waiting_auth(p.peer_id, now))
                && !self
                    .peer_by_id
                    .get(&p.peer_id)
                    .is_some_and(|&idx| self.hub.link_is_connected(idx).unwrap_or(false))
            {
                continue;
            }
            for &r in &p.extra_relays {
                push_pair(
                    RelayEndpointKey {
                        addr: canonicalize_socket_addr(r),
                        is_tcp: false,
                    },
                    p.peer_id,
                );
            }
            for &tr in &p.extra_tcp_relays {
                let canon = canonicalize_socket_addr(tr);
                if self.tcp_connectors.contains_key(&canon) {
                    push_pair(
                        RelayEndpointKey {
                            addr: canon,
                            is_tcp: true,
                        },
                        p.peer_id,
                    );
                }
            }
        }

        for e in self.outbound_enrolls.values() {
            if !self.is_peer_allowed(e.target_id) || self.is_peer_waiting_auth(e.target_id, now) {
                continue;
            }
            for &r in &e.extra_relays {
                push_pair(
                    RelayEndpointKey {
                        addr: canonicalize_socket_addr(r),
                        is_tcp: false,
                    },
                    e.target_id,
                );
            }
            for &tr in &e.extra_tcp_relays {
                let canon = canonicalize_socket_addr(tr);
                if self.tcp_connectors.contains_key(&canon) {
                    push_pair(
                        RelayEndpointKey {
                            addr: canon,
                            is_tcp: true,
                        },
                        e.target_id,
                    );
                }
            }
        }

        for (&peer, (_, ips)) in &self.peer_hosts {
            if (!self.is_peer_allowed(peer) || self.is_peer_waiting_auth(peer, now))
                && !self
                    .peer_by_id
                    .get(&peer)
                    .is_some_and(|&idx| self.hub.link_is_connected(idx).unwrap_or(false))
            {
                continue;
            }
            for (is_tcp, addrs) in [(false, &ips.udp), (true, &ips.tcp)] {
                for &addr in addrs {
                    push_pair(RelayEndpointKey { addr, is_tcp }, peer);
                }
            }
        }

        // A newly learned endpoint can be queried immediately without
        // resetting an unrelated target. A skipped pair keeps its turn.
        self.discovery_retries.retain(|pair, _| seen.contains(pair));
        self.pending_queries.retain(|(ep, _), q| {
            seen.contains(&(*ep, q.target_peer_id))
                && now.saturating_sub(q.sent_at_ms) < settings::Discovery::query_ttl_ms()
        });
        let mut due = Vec::new();
        for pair in seen {
            if self
                .relay_auth_wait
                .get(&pair.0)
                .is_some_and(|&until| now < until)
            {
                continue;
            }
            #[cfg(not(target_family = "wasm"))]
            if !pair.0.is_tcp && self.udp_hold.holds(pair.0.addr.ip(), now) {
                continue;
            }
            let schedule = self.discovery_retries.entry(pair).or_default();
            if !retries.contains(&pair.1) {
                schedule.delay_ms = 0;
            }
            let factor = if silent_connected.contains(&pair.1) {
                settings::Discovery::silent_backoff_factor()
            } else {
                settings::Discovery::retry_backoff_factor()
            };
            let cap = fast.saturating_mul(factor.max(1));
            let age = now.saturating_sub(schedule.last_ms.unwrap_or(0));
            let regular = schedule.last_ms.is_none() || age >= keepalive;
            let retry = (retries.contains(&pair.1) || schedule.idle_retry)
                && age >= schedule.delay_ms.min(cap).max(fast);
            if regular || retry {
                due.push((schedule.last_ms, pair, regular));
            }
        }
        let capacity =
            settings::Discovery::max_pending_queries().saturating_sub(self.pending_queries.len());
        if due.len() > capacity {
            due.select_nth_unstable_by_key(capacity, |&(last, _, _)| last);
            due.truncate(capacity);
        }
        let local_id = self.hub.local_node_id();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        for (_, (relay, target_peer_id), regular) in due {
            let mut nonce = [0; 16];
            if random_bytes(&mut nonce).is_err() {
                continue;
            }
            relay_hello_encode(&local_id, &nonce, &mut hello);
            self.pending_queries.insert(
                (relay, nonce),
                PendingRelayQuery {
                    target_peer_id,
                    sent_at_ms: now,
                    bound: false,
                },
            );
            let schedule = self
                .discovery_retries
                .get_mut(&(relay, target_peer_id))
                .unwrap();
            schedule.idle_retry = target_peer_id == NodeId::ZERO && regular;
            if retries.contains(&target_peer_id) {
                let factor = if silent_connected.contains(&target_peer_id) {
                    settings::Discovery::silent_backoff_factor()
                } else {
                    settings::Discovery::retry_backoff_factor()
                };
                let cap = fast.saturating_mul(factor.max(1));
                schedule.delay_ms = schedule.delay_ms.saturating_mul(2).clamp(fast, cap);
            }
            if regular || target_peer_id != NodeId::ZERO {
                schedule.last_ms = Some(now);
            }
            #[cfg(not(target_family = "wasm"))]
            if !relay.is_tcp {
                self.udp_hold.asked(relay.addr.ip(), now);
            }
            self.raw_send_relay(&hello, relay).await;
        }
    }

    /// Holds back UDP to each address whose TCP relay cannot be reached
    /// while UDP from it is silent: there UDP may be what gets TCP blocked.
    #[cfg(not(target_family = "wasm"))]
    fn watch_udp_holds(&mut self, now: u64) {
        let connectors = &self.tcp_connectors;
        self.udp_hold
            .retain(|ip| connectors.keys().any(|addr| addr.ip() == ip));
        for (addr, connector) in connectors {
            let failing = connector.failing.load(Ordering::Relaxed);
            if let Some(delay) = self.udp_hold.observe(addr.ip(), failing, now) {
                info!(
                    "no UDP to {} for {delay} ms: its TCP relay cannot be reached and UDP is silent",
                    addr.ip()
                );
            }
        }
    }

    /// Makes the UDP relay lookups for `peer` due at the next discovery pass.
    fn ask_udp_relays_again(&mut self, peer: NodeId) {
        for ((relay, target), schedule) in &mut self.discovery_retries {
            if !relay.is_tcp && *target == peer {
                schedule.last_ms = None;
            }
        }
    }

    async fn maybe_refresh_discovery(&mut self, now: u64) {
        if !self.config.relay_only
            && now.saturating_sub(self.last_lan_scan_ms) >= settings::Hints::refresh_ms()
        {
            self.last_lan_scan_ms = now;
            let refreshed = detect_local_lan_addrs(self.local_addr, &self.known_relays);
            if refreshed != self.local_lan_addrs {
                self.local_lan_addrs = refreshed;
                for idx in 0..self.peers.len() {
                    if self.hub.link_is_connected(idx).unwrap_or(false) {
                        self.send_endpoint_hints(idx, now).await;
                    }
                }
            }
        }

        if now >= self.next_retry_scan_ms {
            self.send_relay_hellos(now).await;
        }
        self.tick_community_relays(now).await;
    }

    /// Return whether a newly authenticated direct route replaces a saved hint.
    fn seed_peer_inbound_path(&mut self, peer_idx: usize, in_path: &EncodedPath, now: u64) -> bool {
        let peer = &mut self.peers[peer_idx];
        let bootstrap = peer.enroll_bootstrap_path.take();
        let Ok(dec) = in_path.decode() else {
            return false;
        };
        let remote = canonicalize_socket_addr(dec.remote);
        if let Some(cid) = dec.relay_circuit() {
            let relay_ep = RelayEndpointKey {
                addr: remote,
                is_tcp: dec.socket_id == self.tcp_socket_id,
            };
            peer.upsert_candidate(relay_ep, cid, now);
            return false;
        }
        if self.config.relay_only
            || !is_valid_hint_addr(remote, true)
            || self
                .peer_hosts
                .get(&peer.peer_id)
                .is_some_and(|(_, ips)| ips.direct.contains(&remote))
        {
            return false;
        }
        push_capped_sock(
            &mut peer.lan_candidates,
            remote,
            settings::Hints::max_peer_lan_hints(),
        );
        if bootstrap.is_some_and(|(path, _)| path == *in_path) {
            // Reload picks the first direct address. Only promote a hint once
            // the session handshake has finished on that exact path.
            let changed = peer.static_direct != Some(remote);
            peer.static_direct = Some(remote);
            if let Some(index) = peer.lan_candidates.iter().position(|&addr| addr == remote) {
                peer.lan_candidates.swap(0, index);
            }
            return changed;
        }
        peer.static_direct.get_or_insert(remote);
        false
    }

    // A simultaneous inbound enrollment may have installed the slot
    // first. Transfer only our own dial settings, never a remote hint.
    fn attach_outbound_intent(&mut self, idx: usize) {
        let peer = &mut self.peers[idx];
        let Some(intent) = self.outbound_enrolls.remove(&peer.peer_id) else {
            return;
        };
        if !peer.durable_committed {
            peer.requeue_outbound_on_expiry = true;
            peer.pending_outbound_invite = intent.invite;
            if let Some(name) = intent.name {
                peer.name.clone_from(&name);
                peer.raw_name = Some(name);
            }
            peer.static_direct = intent.direct_addrs.first().copied();
            peer.lan_candidates = intent.direct_addrs;
            peer.extra_relays = intent.extra_relays;
            peer.extra_tcp_relays = intent.extra_tcp_relays;
            peer.candidates = intent.candidates;
        }
        self.gc_unused_dynamic_tcp_connectors();
    }

    fn remove_peer_slot(&mut self, idx: usize) {
        let _ = self.hub.remove_peer(idx);
        let removed = self.peers.swap_remove(idx);
        self.peer_by_id.remove(&removed.peer_id);
        if idx < self.peers.len() {
            self.peer_by_id.insert(self.peers[idx].peer_id, idx);
        }
        // Both expiry and a failed durable commit must restore the intent
        // before collecting connectors, so live TCP paths are retained.
        if removed.requeue_outbound_on_expiry {
            let mut nonce = [0; sys::MESH_ENROLL_NONCE_SIZE];
            if random_bytes(&mut nonce).is_ok() {
                if nonce == [0; sys::MESH_ENROLL_NONCE_SIZE] {
                    nonce[0] = 1;
                }
                self.outbound_enrolls
                    .entry(removed.peer_id)
                    .or_insert(OutboundEnroll {
                        sealed: None,
                        target_id: removed.peer_id,
                        name: removed.raw_name,
                        invite: removed.pending_outbound_invite,
                        direct_addrs: removed.lan_candidates,
                        extra_relays: removed.extra_relays,
                        extra_tcp_relays: removed.extra_tcp_relays,
                        candidates: removed.candidates,
                        tcp_wait: TcpDialWait::default(),
                        nonce,

                        last_probe_ms: 0,
                        attempt_step: 0,
                    });
            }
        }
        self.gc_unused_dynamic_tcp_connectors();
    }

    fn reap_expired_provisional_peers(&mut self, now: u64) {
        let mut idx = self.peers.len();
        while idx > 0 {
            idx -= 1;
            let connected = self.hub.link_is_connected(idx).unwrap_or(false);
            if connected || self.peers[idx].durable_committed {
                continue;
            }
            let ttl_expired = now.saturating_sub(self.peers[idx].provisional_created_ms)
                > settings::Enroll::provisional_peer_ttl_ms();
            if !ttl_expired {
                continue;
            }
            self.remove_peer_slot(idx);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install_dynamic_peer(
        &mut self,
        peer_pk: PublicKey,
        name: Option<String>,
        durable_committed: bool,
        requeue_outbound_on_expiry: bool,
        pending_outbound_invite: Option<InviteSecret>,
        enroll_bootstrap_path: Option<(EncodedPath, u64)>,
        direct_addrs: Vec<SocketAddr>,
        extra_relays: Vec<SocketAddr>,
        extra_tcp_relays: Vec<SocketAddr>,
        candidates: Vec<DiscoveredCandidate>,
        now: u64,
    ) -> Result<usize, MeshError> {
        self.reap_expired_provisional_peers(now);
        let pid = peer_pk.node_id();
        if let Some(&existing_idx) = self.peer_by_id.get(&pid) {
            return Ok(existing_idx);
        }
        if self.peers.len() >= self.config.max_peers {
            return Err(MeshError::Rejected);
        }
        let floor = self
            .store
            .load_floor(&pid)
            .map_err(|_| MeshError::Rejected)?;
        let idx = self.hub.add_peer(&self.seed, &peer_pk, floor)?;
        let label = name
            .clone()
            .unwrap_or_else(|| pid.to_string()[..12].to_string());
        self.peers.push(PeerRuntime {
            peer_id: pid,
            peer_pk,
            name: label,
            raw_name: name,
            persisted_floor: floor,
            durable_committed,
            provisional_created_ms: now,
            requeue_outbound_on_expiry,
            pending_outbound_invite,
            enroll_bootstrap_path,
            static_direct: direct_addrs.first().copied(),
            lan_candidates: direct_addrs,
            extra_relays,
            extra_tcp_relays,
            candidates,
            pending_attempt_relay: None,
            replace_dead_attempt: false,
            reassembler: MessageReassembler::new(DEFAULT_REASSEMBLY_SLOTS),
            attempt_counter: 0,
            tcp_wait: TcpDialWait::default(),
            direct_attempt: 0,
            trace: None,
            confirmed_tcp_generation: 0,
            last_trace_check_ms: 0,
            measurements: PathMeasurements::default(),
            last_inbound_ms: now,
            last_keepalive_probe_ms: 0,
            keepalive_unanswered: 0,
            unanswered_since_ms: None,
            last_failover_ms: 0,
            failover_attempts: 0,
            failover_nonce: None,
            redialed: false,
            speculative_redial: false,
            replaced_route: None,
            redialed_enrolled_ms: None,
            tcp_reconnected_ms: None,
            last_hints_sent_ms: 0,
            last_hints_update_ms: 0,
            last_hints_save_ms: 0,
            redial_after_ms: 0,
            last_hints_pong_ms: 0,
            pending_handshake_nonce: None,
        });
        self.peer_by_id.insert(pid, idx);
        Ok(idx)
    }

    /// Whether any Tier-2 (UDP / browser WebRTC) relay is answering or still
    /// completing its initial browser channel open, so a Tier-3 (TCP / WSS)
    /// first dial should wait out `dial_grace()`.
    fn has_live_udp_relay(&self) -> bool {
        #[cfg(target_family = "wasm")]
        {
            self.relay_rtt_ms.keys().any(|relay| !relay.is_tcp)
                || self
                    .webrtc_connectors
                    .values()
                    .any(|conn| !conn.failing.load(Ordering::Relaxed))
        }
        #[cfg(not(target_family = "wasm"))]
        {
            self.relay_rtt_ms.keys().any(|relay| !relay.is_tcp)
        }
    }

    async fn drive_outbound_enrolls(&mut self, now: u64) {
        if self.outbound_enrolls.is_empty() {
            return;
        }
        let local_id = self.hub.local_node_id();
        let has_live_udp = self.has_live_udp_relay();
        let relay_rtts = &self.relay_rtt_ms;
        let mut to_send: Vec<(SocketAddr, Option<CircuitId>, bool, [u8; ENROLL_HELLO_SIZE])> =
            Vec::new();
        let mut deferred_local: Vec<(NodeId, Option<u64>)> = Vec::new();

        let connect_hook = self.config.connect_hook.clone();
        let auth_hook = self.config.auth_hook.clone();
        for enroll in self.outbound_enrolls.values_mut() {
            if self
                .waiting_auth
                .get(&enroll.target_id)
                .is_some_and(|e| now < e.next_retry_mono_ms)
            {
                continue;
            }
            let decision = if let Some(hook) = &auth_hook {
                hook(enroll.target_id)
            } else if let Some(hook) = &connect_hook {
                ConnectDecision::from(hook(enroll.target_id))
            } else {
                ConnectDecision::Allow
            };
            match decision {
                ConnectDecision::Deny => continue,
                ConnectDecision::WaitingAuth { next_request_at_ms } => {
                    deferred_local.push((enroll.target_id, next_request_at_ms));
                    continue;
                }
                ConnectDecision::Allow => {}
            }
            enroll.candidates.retain(|c| {
                now.saturating_sub(c.last_seen_ms) <= settings::Discovery::candidate_stale_ms()
            });
            if enroll.last_probe_ms != 0
                && now.saturating_sub(enroll.last_probe_ms) < settings::Enroll::retry_ms()
            {
                continue;
            }
            let mut routes: Vec<(u8, u64, SocketAddr, Option<CircuitId>, bool)> = Vec::new();
            let dns = self
                .peer_hosts
                .get(&enroll.target_id)
                .into_iter()
                .flat_map(|(_, ips)| &ips.direct);
            for &d in enroll.direct_addrs.iter().chain(dns) {
                routes.push((0, 0, d, None, false));
            }
            for c in &enroll.candidates {
                let rtt = relay_rtts.get(&c.relay).copied().unwrap_or(500);
                let tier = if c.relay.is_tcp { 2 } else { 1 };
                routes.push((tier, rtt, c.relay.addr, Some(c.circuit_id), c.relay.is_tcp));
            }
            if routes.is_empty() {
                continue;
            }
            routes.sort_by_key(|(tier, rtt, _, _, _)| (*tier, *rtt));
            let pick = enroll.attempt_step % routes.len();
            // This turn stays with the TCP relay until the UDP relays answer.
            if routes[pick].0 == 2 && has_live_udp && enroll.tcp_wait.waits(now) {
                continue;
            }
            enroll.attempt_step = enroll.attempt_step.wrapping_add(1);
            enroll.last_probe_ms = now;

            let mut probe = [0u8; ENROLL_HELLO_SIZE];
            enroll_probe_encode(&enroll.nonce, &local_id, &enroll.target_id, &mut probe);
            let (_, _, addr, cid_opt, is_tcp) = routes[pick];
            to_send.push((addr, cid_opt, is_tcp, probe));
        }

        for (peer_id, next_request_at_ms) in deferred_local {
            let (retry_after_ms, clean_ts) = self.resolve_auth_wait(next_request_at_ms);
            self.record_waiting_auth(peer_id, retry_after_ms, clean_ts, now, None, None, false);
        }

        for (addr, cid_opt, is_tcp, probe) in to_send {
            let ext: &[u8] = match &cid_opt {
                Some(cid) => cid.as_bytes(),
                None => &[],
            };
            if let Ok(path) = self.encode_path_with_transport(addr, ext, is_tcp) {
                self.send_on_path(&probe, &path).await;
            }
        }
    }

    async fn handle_enroll_packet(
        &mut self,
        datagram: &[u8],
        in_path: &EncodedPath,
        kind: EnrollDatagramKind,
        now: u64,
    ) {
        let local_id = self.hub.local_node_id();
        self.reap_expired_provisional_peers(now);
        self.inbound_enrolls
            .retain(|e| now.saturating_sub(e.created_ms) <= settings::Enroll::entry_ttl_ms());

        match kind {
            EnrollDatagramKind::Probe => {
                let Some(sender_id) = crate::enroll_probe_sender(datagram) else {
                    return;
                };
                match self.raw_peer_auth_decision(sender_id) {
                    ConnectDecision::Deny => return,
                    ConnectDecision::WaitingAuth { next_request_at_ms } => {
                        let nonce =
                            crate::protobuf::EnrollProbe::read(datagram).map(|p| p.nonce.to_vec());
                        self.defer_inbound_peer(
                            sender_id,
                            next_request_at_ms,
                            nonce.as_deref(),
                            in_path,
                            now,
                        )
                        .await;
                        return;
                    }
                    ConnectDecision::Allow => {
                        self.waiting_auth.remove(&sender_id);
                    }
                }
                let mut cookie = [0u8; ENROLL_HELLO_SIZE];
                if self
                    .enroll_cookies
                    .issue_cookie(datagram, &local_id, in_path, now, &mut cookie)
                    .is_ok()
                {
                    self.send_on_path(&cookie, in_path).await;
                }
            }
            EnrollDatagramKind::Cookie => {
                if datagram.len() != ENROLL_HELLO_SIZE {
                    return;
                }
                let Some(target_id) = crate::enrollment_peer(datagram) else {
                    return;
                };
                match self.raw_peer_auth_decision(target_id) {
                    ConnectDecision::Deny => {
                        self.outbound_enrolls.remove(&target_id);
                        return;
                    }
                    ConnectDecision::WaitingAuth { next_request_at_ms } => {
                        let (retry_after_ms, clean_ts) = self.resolve_auth_wait(next_request_at_ms);
                        self.record_waiting_auth(
                            target_id,
                            retry_after_ms,
                            clean_ts,
                            now,
                            None,
                            None,
                            false,
                        );
                        return;
                    }
                    ConnectDecision::Allow => {}
                }
                let Some(out_e) = self.outbound_enrolls.get_mut(&target_id) else {
                    return;
                };
                if let Some(secret) = &out_e.invite {
                    let contact = &secret.1;
                    if out_e.sealed.is_none() {
                        let Ok(sealed) = contact.seal(&self.local_pk, &out_e.nonce) else {
                            return;
                        };
                        out_e.sealed = Some(sealed);
                    }
                    let Ok(packets) = introduction::pushes(
                        datagram,
                        &local_id,
                        &target_id,
                        &out_e.nonce,
                        out_e.sealed.as_ref().unwrap(),
                        secret.as_bytes(),
                    ) else {
                        return;
                    };
                    let pk = contact.verification;
                    // Keep the dial intent for retries until the signed handshake completes.
                    let Ok(idx) = self.install_dynamic_peer(
                        pk,
                        None,
                        false,
                        false,
                        None,
                        Some((*in_path, now)),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        now,
                    ) else {
                        return;
                    };
                    // A saved peer can move to another port too. Promote the
                    // temporary path only after the handshake confirms it.
                    if !self.hub.link_is_connected(idx).unwrap_or(false) {
                        self.peers[idx].enroll_bootstrap_path = Some((*in_path, now));
                    }
                    for packet in packets {
                        self.send_on_path(&packet, in_path).await;
                    }
                    self.drive_connects_and_upgrades(now).await;
                    self.poll_all_peers(now).await;
                }
            }
            EnrollDatagramKind::Push => {
                let Ok(verified) = self
                    .enroll_cookies
                    .verify_push(datagram, &local_id, in_path, now)
                else {
                    return;
                };

                // Check admission policy BEFORE allocating or replying!
                match self.raw_peer_auth_decision(verified.sender_id) {
                    ConnectDecision::Deny => {
                        self.inbound_enrolls
                            .retain(|e| e.sender_id != verified.sender_id);
                        return;
                    }
                    ConnectDecision::WaitingAuth { next_request_at_ms } => {
                        self.inbound_enrolls
                            .retain(|e| e.sender_id != verified.sender_id);
                        self.defer_inbound_peer(
                            verified.sender_id,
                            next_request_at_ms,
                            Some(&verified.nonce),
                            in_path,
                            now,
                        )
                        .await;
                        return;
                    }
                    ConnectDecision::Allow => {
                        self.waiting_auth.remove(&verified.sender_id);
                    }
                }
                let already_known = self.peer_by_id.contains_key(&verified.sender_id);
                if !already_known && self.peers.len() >= self.config.max_peers {
                    return;
                }
                if !introduction::authenticates(&verified, &local_id, self.contact_key.as_bytes()) {
                    return;
                }
                let part = usize::from(verified.part);
                let part_size = sys::MESH_INTRO_PART_SIZE;
                let pos = self
                    .inbound_enrolls
                    .iter()
                    .position(|e| e.sender_id == verified.sender_id && e.nonce == verified.nonce);
                let slot_idx = match pos {
                    Some(i) => i,
                    None => {
                        if self.inbound_enrolls.len() >= settings::Enroll::max_pending_inbound() {
                            return;
                        }
                        self.inbound_enrolls.push(InboundEnrollPartial {
                            sender_id: verified.sender_id,
                            nonce: verified.nonce,
                            have_part: [false; sys::MESH_INTRO_PARTS],
                            buf: Box::new([0; sys::MESH_INTRO_SIZE]),
                            created_ms: now,
                        });
                        self.inbound_enrolls.len() - 1
                    }
                };

                let entry = &mut self.inbound_enrolls[slot_idx];
                let off = part * part_size;
                entry.buf[off..off + part_size].copy_from_slice(&verified.chunk);
                entry.have_part[part] = true;
                if entry.have_part.iter().all(|v| *v) {
                    let completed = self.inbound_enrolls.swap_remove(slot_idx);
                    let Ok(keys) = self.seed.encryption() else {
                        return;
                    };
                    let Ok(peer_pk) = introduction::open(
                        &keys.dk,
                        &completed.nonce,
                        &completed.sender_id,
                        &local_id,
                        &completed.buf,
                    ) else {
                        return;
                    };
                    // P1-2: Never mutate a known peer's route table (`candidates`, `lan_candidates`,
                    // `static_direct`) on unauthenticated enrollment PUSH! Keep `in_path` purely as
                    // a temporary `enroll_bootstrap_path` until the signed handshake proves private-key ownership.
                    let ready = if let Some(&existing_idx) =
                        self.peer_by_id.get(&completed.sender_id)
                    {
                        if self.peers[existing_idx].peer_pk != peer_pk {
                            return;
                        }
                        // Also from a peer that is connected but silent: it
                        // restarted and says where it is now.
                        if !self.hub.link_is_connected(existing_idx).unwrap_or(false)
                            || self.peers[existing_idx].unanswered_since_ms.is_some()
                        {
                            self.peers[existing_idx].enroll_bootstrap_path = Some((*in_path, now));
                        }
                        true
                    } else {
                        self.install_dynamic_peer(
                            peer_pk,
                            None,
                            false,
                            false,
                            None,
                            Some((*in_path, now)),
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            now,
                        )
                        .is_ok()
                    };

                    if ready {
                        self.drive_connects_and_upgrades(now).await;
                        self.poll_all_peers(now).await;
                    }
                }
            }
        }
    }

    async fn send_endpoint_hints(&mut self, peer_idx: usize, now: u64) {
        let _ = self
            .send_endpoint_hints_with_ping(peer_idx, false, now)
            .await;
    }

    fn direct_hint_addrs(&self) -> Vec<SocketAddr> {
        if self.config.relay_only {
            return Vec::new();
        }
        let mut wan: Vec<SocketAddr> = Vec::new();
        let mut relays: Vec<SocketAddr> = self.observed_udp_addrs.keys().copied().collect();
        relays.sort_unstable();
        for relay in relays {
            if let Some(&addr) = self.observed_udp_addrs.get(&relay) {
                push_capped_sock(&mut wan, addr, settings::Hints::max_wan_direct());
            }
        }
        let max_direct = settings::Hints::max_direct();
        let lan_budget = max_direct.saturating_sub(wan.len());
        let mut out = Vec::with_capacity(max_direct);
        for &lan in &self.local_lan_addrs {
            if out.len() >= lan_budget {
                break;
            }
            push_capped_sock(&mut out, lan, max_direct);
        }
        for addr in wan {
            push_capped_sock(&mut out, addr, max_direct);
        }
        out
    }

    async fn send_endpoint_hints_on_path(
        &mut self,
        peer_idx: usize,
        ping: bool,
        route: &EncodedPath,
        now: u64,
    ) -> bool {
        let frame = if self.config.relay_only {
            if self.config.enable_community_relays {
                let hint_cap = settings::Discovery::max_hint_community_relays();
                let mut udp_relays = Vec::new();
                for &addr in self.community_udp_relays.iter().take(hint_cap) {
                    push_capped_sock(&mut udp_relays, addr, 8);
                }
                #[cfg(not(target_family = "wasm"))]
                let tcp_relays = {
                    let mut v = Vec::new();
                    for &addr in self.community_tcp_relays.iter().take(hint_cap) {
                        push_capped_sock(&mut v, addr, 8);
                    }
                    v
                };
                #[cfg(target_family = "wasm")]
                let tcp_relays: Vec<SocketAddr> = Vec::new();
                encode_endpoint_hints_frame(&[], &udp_relays, &tcp_relays, ping)
            } else {
                encode_endpoint_hints_frame(&[], &[], &[], ping)
            }
        } else {
            let direct = self.direct_hint_addrs();
            let hint_cap = settings::Discovery::max_hint_community_relays();
            let mut udp_relays = self.config.relays.clone();
            for &addr in self.community_udp_relays.iter().take(hint_cap) {
                push_capped_sock(&mut udp_relays, addr, 8);
            }
            let mut tcp_relays = self.config.tcp_relays.clone();
            for &addr in self.community_tcp_relays.iter().take(hint_cap) {
                push_capped_sock(&mut tcp_relays, addr, 8);
            }
            encode_endpoint_hints_frame(&direct, &udp_relays, &tcp_relays, ping)
        };
        let mut out = [0u8; UDP_CAP];
        if let Ok(n) = self.hub.send_raw_data(peer_idx, &frame, &mut out, now) {
            self.peers[peer_idx].last_hints_sent_ms = now;
            self.send_on_path(&out[..n], route).await;
            true
        } else {
            false
        }
    }

    async fn send_endpoint_hints_with_ping(
        &mut self,
        peer_idx: usize,
        ping: bool,
        now: u64,
    ) -> bool {
        let Some(route) = self.hub.route(peer_idx).ok().flatten() else {
            return false;
        };
        self.send_endpoint_hints_on_path(peer_idx, ping, &route, now)
            .await
    }

    /// Selects the best initial handshake path for `peer_idx`, ranking relay candidates by
    /// `(failures, is_tcp, smoothed_rtt_ms, deterministic_rs4_tie_break)` so Tier-2 lowest-RTT
    /// UDP relays always win over slower relays and Tier-3 TCP relays.
    fn select_connect_path(&mut self, peer_idx: usize, now: u64) -> Option<EncodedPath> {
        let local_id = self.hub.local_node_id();
        let has_live_udp = self.has_live_udp_relay();
        let relay_rtts = &self.relay_rtt_ms;

        let (chosen_target, chosen_relay_meta) = {
            let p = &mut self.peers[peer_idx];
            p.prune_stale_candidates(now);
            if let Some((_, ts)) = p.enroll_bootstrap_path
                && now.saturating_sub(ts) > settings::Enroll::provisional_peer_ttl_ms()
            {
                p.enroll_bootstrap_path = None;
            }
            let boot_opt = p.enroll_bootstrap_path.map(|(bp, _)| bp);
            // After CLOSE, try a newly enrolled return path once before
            // retrying the old address. Enrollment alone never replaces
            // saved endpoints. Only a completed handshake can do that.
            if p.redial_after_ms != 0 {
                p.redial_after_ms = 0;
                if let Some(path) = boot_opt {
                    p.pending_attempt_relay = None;
                    return Some(path);
                }
            }

            type RankedRelay = ((u32, bool, u64, u64), RelayEndpointKey, CircuitId);
            let mut ranked_relays: Vec<RankedRelay> = p
                .candidates
                .iter()
                .map(|c| {
                    let rtt = relay_rtts.get(&c.relay).copied().unwrap_or(500);
                    let tie = deterministic_relay_tie_break(&local_id, &p.peer_id, c.relay);
                    (
                        (c.failures, c.relay.is_tcp, rtt, tie),
                        c.relay,
                        c.circuit_id,
                    )
                })
                .collect();
            ranked_relays.sort_by_key(|(score, _, _)| *score);
            // Only when a UDP relay answers this node at all: a network that
            // blocks UDP dials over TCP at once.
            if ranked_relays.first().is_some_and(|(score, _, _)| score.1)
                && has_live_udp
                && p.tcp_wait.waits(now)
            {
                return None;
            }

            let named = self
                .peer_hosts
                .get(&p.peer_id)
                .map_or(&[][..], |(_, ips)| ips.direct.as_slice());
            let fixed = p
                .static_direct
                .or_else(|| p.lan_candidates.first().copied());
            // Only count actual direct attempts. Alternating with relays must
            // not skip every other address in an even-sized DNS answer.
            let count = named.len() + usize::from(fixed.is_some());
            let direct_hint = named
                .get(p.direct_attempt % count.max(1))
                .copied()
                .or(fixed);

            let step = p.attempt_counter;
            p.attempt_counter = p.attempt_counter.wrapping_add(1);

            if let Some(boot_path) = boot_opt {
                if direct_hint.is_none() && ranked_relays.is_empty() {
                    p.pending_attempt_relay = None;
                    return Some(boot_path);
                }
                if step > 0 && step % 3 == 2 {
                    p.pending_attempt_relay = None;
                    return Some(boot_path);
                }
            }

            match (direct_hint, ranked_relays.is_empty()) {
                (None, false) => {
                    let best_tier = (ranked_relays[0].0.0, ranked_relays[0].0.1);
                    let top_len = ranked_relays
                        .iter()
                        .take_while(|(s, _, _)| (s.0, s.1) == best_tier)
                        .count()
                        .max(1);
                    let (_, r_ep, cid) = ranked_relays[step % top_len];
                    ((r_ep.addr, Some((cid, r_ep.is_tcp))), Some((r_ep, cid)))
                }
                (Some(d), false) => {
                    if step.is_multiple_of(2) {
                        let (_, r_ep, cid) = ranked_relays[(step / 2) % ranked_relays.len()];
                        ((r_ep.addr, Some((cid, r_ep.is_tcp))), Some((r_ep, cid)))
                    } else {
                        p.direct_attempt = p.direct_attempt.wrapping_add(1);
                        ((d, None), None)
                    }
                }
                (Some(d), true) => {
                    p.direct_attempt = p.direct_attempt.wrapping_add(1);
                    ((d, None), None)
                }
                (None, true) => return None,
            }
        };

        self.peers[peer_idx].pending_attempt_relay = chosen_relay_meta;
        match chosen_target {
            (r_addr, Some((cid, is_tcp))) => self
                .encode_path_with_transport(r_addr, cid.as_bytes(), is_tcp)
                .ok(),
            (d_addr, None) => self.encode_path(d_addr, &[]).ok(),
        }
    }

    /// The relay path to probe next for a silent peer, best first. A backup can
    /// be dead too, so each further failover takes the next one.
    fn failover_candidate(
        &mut self,
        peer_idx: usize,
        active: Option<(RelayEndpointKey, CircuitId)>,
        now: u64,
    ) -> Option<(RelayEndpointKey, CircuitId)> {
        let local_id = self.hub.local_node_id();
        self.peers[peer_idx].prune_stale_candidates(now);
        let peer = &self.peers[peer_idx];
        let mut ranked: Vec<_> = peer
            .candidates
            .iter()
            .filter(|c| active != Some((c.relay, c.circuit_id)))
            .map(|c| {
                let same_relay = active.is_some_and(|(relay, _)| relay == c.relay);
                let rtt = self.relay_rtt_ms.get(&c.relay).copied().unwrap_or(500);
                let tie = deterministic_relay_tie_break(&local_id, &peer.peer_id, c.relay);
                (
                    (
                        same_relay,
                        self.on_standby(c.relay, now),
                        c.failures,
                        c.relay.is_tcp,
                        rtt,
                        tie,
                    ),
                    c.relay,
                    c.circuit_id,
                )
            })
            .collect();
        ranked.sort_by_key(|(score, _, _)| *score);
        let (_, relay, cid) = ranked.get(peer.failover_attempts % ranked.len().max(1))?;
        Some((*relay, *cid))
    }

    /// Look for a working path to a silent peer. Ping every known alternative
    /// at once and let `handle_session_packet` probe the first one that answers
    /// (unless the active path recovers first). Fall back to probing one backup
    /// directly only for peers that do not answer path pings.
    async fn fail_over(
        &mut self,
        idx: usize,
        active_relay: Option<(RelayEndpointKey, CircuitId)>,
        now: u64,
    ) -> bool {
        let mut started = false;
        if self.peers[idx].measurements.supported == Some(true)
            && let Some(active) = self.hub.route(idx).ok().flatten()
        {
            let (mut paths, direct) = self.alternative_paths(idx, &active, now, true);
            // Relays first, in case there are more paths than the limit.
            paths.rotate_left(direct);
            paths.truncate(Liveness::failover_paths());
            let mut nonce = [0; 16];
            if !paths.is_empty() && random_bytes(&mut nonce).is_ok() {
                self.peers[idx].failover_nonce = Some(nonce);
                for path in &paths {
                    self.send_path_sample(idx, path, CHANNEL_PATH_PING, &nonce)
                        .await;
                }
                started = true;
            }
        } else if let Some((relay, cid)) = self.failover_candidate(idx, active_relay, now)
            && let Ok(path) =
                self.encode_path_with_transport(relay.addr, cid.as_bytes(), relay.is_tcp)
        {
            started = self.hub.probe_path(idx, &path, now).is_ok();
        }
        if started {
            let peer = &mut self.peers[idx];
            if let Some(active) = self.hub.route(idx).ok().flatten() {
                peer.measurements.went_silent(&active);
            }
            peer.last_failover_ms = now;
            peer.failover_attempts = peer.failover_attempts.wrapping_add(1);
        }
        started
    }

    /// Starts a handshake with a peer that stays silent, over a relay when
    /// one is known: after a restart its direct port is another. The
    /// session in use stays until the new one is complete.
    async fn redial_silent_peer(&mut self, idx: usize, now: u64) {
        if !self.is_peer_allowed(self.peers[idx].peer_id) {
            return;
        }
        self.peers[idx].prune_stale_candidates(now);
        // The circuit a relay reported last: a restarted peer has a new one.
        let relay = self.peers[idx]
            .candidates
            .iter()
            .max_by_key(|c| (c.last_seen_ms, !c.relay.is_tcp))
            .map(|c| (c.relay, c.circuit_id))
            .and_then(|(relay, cid)| {
                self.encode_path_with_transport(relay.addr, cid.as_bytes(), relay.is_tcp)
                    .ok()
            });
        // A peer that enrolled again while silent restarted for certain,
        // and that says where it is now, with or without a relay.
        let peer = &mut self.peers[idx];
        let enrolled = peer
            .unanswered_since_ms
            .filter(|_| peer.redialed_enrolled_ms.is_none())
            .and_then(|since| peer.enrolled_since(since));
        // An enrollment is not authenticated. The handshake to where it
        // came from is an extra one: the one over a relay still follows if
        // the peer stays silent.
        if enrolled.is_some() {
            peer.redialed_enrolled_ms = Some(now);
        } else {
            peer.redialed = true;
        }
        let Some(path) = enrolled
            .or(relay)
            .or_else(|| self.hub.route(idx).ok().flatten())
        else {
            return;
        };
        let pid = self.peers[idx].peer_id;
        match self.store.reserve_next_seq_async(pid).await {
            Ok(seq) => match self.hub.connect(idx, seq, &path, now) {
                Ok(()) => {
                    self.peers[idx].speculative_redial =
                        self.hub.link_is_connected(idx).unwrap_or(false);
                }
                Err(err) => {
                    debug!(
                        "redial of silent peer {} rejected: {err}",
                        self.peers[idx].name
                    );
                }
            },
            Err(err) => warn!(
                "failed to persist handshake seq for {}: {err}",
                self.peers[idx].name
            ),
        }
    }

    async fn send_path_sample(
        &mut self,
        idx: usize,
        path: &EncodedPath,
        channel: u8,
        nonce: &[u8],
    ) -> u64 {
        let frame = crate::protobuf::PathSample {
            channel: channel.into(),
            nonce,
        }
        .encode();
        let mut out = [0; UDP_CAP];
        let sent_ms = self.now_ms();
        if let Ok(n) = self.hub.send_raw_data(idx, &frame, &mut out, sent_ms) {
            self.send_on_path(&out[..n], path).await;
        }
        sent_ms
    }

    fn upgrade_targets(&self, idx: usize) -> Vec<SocketAddr> {
        let peer = &self.peers[idx];
        let mut targets = peer.direct_upgrade_targets();
        if let Some((_, ips)) = self.peer_hosts.get(&peer.peer_id) {
            for addr in &ips.direct {
                push_unique_sock(&mut targets, *addr);
            }
        }
        targets
    }

    /// Whether `relay` is a TCP relay that is a last resort now.
    fn on_standby(&self, relay: RelayEndpointKey, now: u64) -> bool {
        relay.is_tcp
            && self
                .tcp_connectors
                .get(&relay.addr)
                .is_some_and(|connector| connector.standby.holds(now))
    }

    /// Every known path to the peer except `active`, and how many of them are
    /// direct. Those come first. A relay on standby is left out, unless
    /// `last_resort` is set and there is no other path.
    fn alternative_paths(
        &self,
        idx: usize,
        active: &EncodedPath,
        now: u64,
        last_resort: bool,
    ) -> (Vec<EncodedPath>, usize) {
        let mut alternatives = Vec::new();
        if self.config.auto_upgrade_direct && !self.config.relay_only {
            for addr in self.upgrade_targets(idx) {
                if let Ok(path) = self.encode_path(addr, &[])
                    && path != *active
                {
                    alternatives.push(path);
                }
            }
        }
        let direct_count = alternatives.len();
        let mut standby = Vec::new();
        for c in &self.peers[idx].candidates {
            if let Ok(path) = self.encode_path_with_transport(
                c.relay.addr,
                c.circuit_id.as_bytes(),
                c.relay.is_tcp,
            ) && path != *active
            {
                if self.on_standby(c.relay, now) {
                    standby.push(path);
                } else {
                    alternatives.push(path);
                }
            }
        }
        if last_resort && alternatives.is_empty() {
            alternatives = standby;
        }
        (alternatives, direct_count)
    }

    async fn measure_paths(&mut self, idx: usize, now: u64) {
        if now < self.peers[idx].measurements.next_ms {
            return;
        }
        let Some(active) = self.hub.route(idx).ok().flatten() else {
            return;
        };
        self.peers[idx].prune_stale_candidates(now);
        let (alternatives, direct_count) = self.alternative_paths(idx, &active, now, false);
        let tracker = &mut self.peers[idx].measurements;
        tracker.next_ms = now.saturating_add(Liveness::path_sample_interval_ms());
        tracker.route = Some(active);
        if let Some(winner) = tracker.expire_round(now) {
            let _ = self.hub.probe_path(idx, &winner, now);
        }
        let tracker = &mut self.peers[idx].measurements;
        tracker
            .loss
            .retain(|(path, _, _)| *path == active || alternatives.contains(path));
        tracker
            .answered
            .retain(|(path, _, _, _)| *path == active || alternatives.contains(path));
        tracker
            .last_rtt
            .retain(|(path, _)| *path == active || alternatives.contains(path));
        let Some(alternate) = tracker.next_alternate(active, &alternatives, direct_count) else {
            return;
        };
        let mut active_nonce = [0; 16];
        let mut alternate_nonce = [0; 16];
        if random_bytes(&mut active_nonce).is_err() || random_bytes(&mut alternate_nonce).is_err() {
            return;
        }
        let active_sent_ms = self
            .send_path_sample(idx, &active, CHANNEL_PATH_PING, &active_nonce)
            .await;
        let alternate_sent_ms = self
            .send_path_sample(idx, &alternate, CHANNEL_PATH_PING, &alternate_nonce)
            .await;
        self.peers[idx].measurements.round = Some(PathRound {
            active: PathSample {
                path: active,
                sent_ms: active_sent_ms,
                nonce: active_nonce,
                rtt_ms: None,
            },
            alternate: PathSample {
                path: alternate,
                sent_ms: alternate_sent_ms,
                nonce: alternate_nonce,
                rtt_ms: None,
            },
        });
    }

    async fn drive_connects_and_upgrades(&mut self, now: u64) {
        self.reap_expired_provisional_peers(now);
        self.reap_expired_waiting_auth(now);
        self.drive_outbound_enrolls(now).await;

        let keepalive_ms =
            u64::try_from(self.config.direct_keepalive_interval.as_millis()).unwrap_or(15_000);
        let dead_ms = u64::try_from(self.config.direct_dead_timeout.as_millis()).unwrap_or(4_500);
        let peer_timeout_ms =
            u64::try_from(self.config.peer_timeout.as_millis()).unwrap_or(u64::MAX);
        let retry_upgrade_ms =
            u64::try_from(self.config.upgrade_retry_interval.as_millis()).unwrap_or(30_000);

        let peer_count = self.peers.len();
        for idx in 0..peer_count {
            let connected = self.hub.link_is_connected(idx).unwrap_or(false);

            if !connected
                && now < self.peers[idx].redial_after_ms
                && self.peers[idx].enroll_bootstrap_path.is_none()
            {
                continue;
            }
            let mut should_connect =
                self.config.auto_connect && self.hub.connect_due(idx, now).unwrap_or(false);

            if self.config.auto_connect && !connected && self.peers[idx].replace_dead_attempt {
                self.peers[idx].replace_dead_attempt = false;
                should_connect = true;
            }

            if self.config.auto_connect
                && !connected
                && !should_connect
                && let Ok(Some(started_ms)) = self.hub.link_probing_started_ms(idx)
                && now.saturating_sub(started_ms) >= Liveness::probing_failover_ms()
            {
                self.peers[idx].prune_stale_candidates(now);
                let alt_count = self.peers[idx].candidates.len()
                    + self
                        .peer_hosts
                        .get(&self.peers[idx].peer_id)
                        .map_or(0, |(_, ips)| ips.direct.len())
                    + usize::from(
                        self.peers[idx].static_direct.is_some()
                            || !self.peers[idx].lan_candidates.is_empty(),
                    )
                    + usize::from(self.peers[idx].enroll_bootstrap_path.is_some());
                if alt_count > 1 {
                    should_connect = true;
                }
            }

            if should_connect {
                let pid = self.peers[idx].peer_id;
                if !connected && self.is_peer_waiting_auth(pid, now) {
                    should_connect = false;
                } else {
                    match self.raw_peer_auth_decision(pid) {
                        ConnectDecision::Allow => {}
                        ConnectDecision::Deny => {
                            should_connect = false;
                        }
                        ConnectDecision::WaitingAuth { next_request_at_ms } => {
                            let (retry_after_ms, clean_ts) =
                                self.resolve_auth_wait(next_request_at_ms);
                            self.record_waiting_auth(
                                pid,
                                retry_after_ms,
                                clean_ts,
                                now,
                                None,
                                None,
                                false,
                            );
                            if !connected {
                                self.peers[idx].redial_after_ms =
                                    now.saturating_add(u64::from(retry_after_ms));
                            }
                            should_connect = false;
                        }
                    }
                }
            }

            if should_connect {
                if !connected {
                    self.peers[idx].record_failed_pending_attempt();
                }
                let active_route = self.hub.route(idx).ok().flatten();
                let connect_path = active_route.or_else(|| self.select_connect_path(idx, now));
                if let Some(path) = connect_path {
                    let pid = self.peers[idx].peer_id;
                    match self.store.reserve_next_seq_async(pid).await {
                        Ok(seq) => {
                            self.peers[idx].speculative_redial = false;
                            if let Err(err) = self.hub.connect(idx, seq, &path, now) {
                                debug!(
                                    "connect(peer={}, seq={seq}) rejected: {err}",
                                    self.peers[idx].name
                                );
                            }
                        }
                        Err(err) => {
                            warn!(
                                "failed to persist handshake seq for {}: {err}",
                                self.peers[idx].name
                            );
                        }
                    }
                }
            }

            if !connected {
                continue;
            }
            if self.peers[idx].timed_out(keepalive_ms, peer_timeout_ms, now) {
                info!("mesh peer {} stopped responding", self.peers[idx].name);
                self.close_session(idx, 0, now).await.ok();
                continue;
            }

            if self.config.auto_connect
                && self.peers[idx].redial_due(now)
                && self.hub.link_is_a(idx).unwrap_or(false)
            {
                self.redial_silent_peer(idx, now).await;
            }

            let supports_rtt = self.peers[idx].measurements.supported;
            if supports_rtt == Some(true) {
                self.measure_paths(idx, now).await;
            }
            match self.classify_transport(idx) {
                Some(TransportKind::Direct(_d_addr)) => {
                    // Direct-path NAT keepalive + dead-path fallback back to best warm relay (RS-2).
                    // Note: `mesh_link_probe_path` intentionally rejects probing the *current*
                    // `active_path`, so active-path keepalive sends an AEAD-authenticated
                    // `Hints(ping=true)` DATA control frame expecting a `ping=false` pong.
                    let probe_spacing_ms = Liveness::retry_ms();
                    let probe_ready = self.peers[idx].last_keepalive_probe_ms == 0
                        || now.saturating_sub(self.peers[idx].last_keepalive_probe_ms)
                            >= probe_spacing_ms;
                    let idle_ms = now.saturating_sub(self.peers[idx].last_inbound_ms);
                    let failover_ready = self.peers[idx].last_failover_ms == 0
                        || now.saturating_sub(self.peers[idx].last_failover_ms)
                            >= Liveness::failover_retry_ms();
                    if probe_ready
                        && idle_ms >= keepalive_ms
                        && self.send_endpoint_hints_with_ping(idx, true, now).await
                    {
                        self.peers[idx].pinged(now);
                    }
                    if failover_ready
                        && idle_ms >= keepalive_ms.saturating_add(dead_ms)
                        && self.peers[idx].keepalive_unanswered >= 2
                        && self.fail_over(idx, None, now).await
                    {
                        continue;
                    }
                }
                Some(TransportKind::Relayed { .. } | TransportKind::RelayedTcp { .. }) => {
                    // A relay can reroute a busy circuit without changing
                    // either edge address. Refresh it even if no DATA goes
                    // idle. Only one side normally needs to send a check.
                    let interval = if self.hub.link_is_a(idx).unwrap_or(false) {
                        10_000
                    } else {
                        15_000
                    };
                    if now.saturating_sub(self.peers[idx].last_trace_check_ms) >= interval
                        && let Ok(Some(active)) = self.hub.route(idx)
                    {
                        self.peers[idx].last_trace_check_ms = now;
                        let mut out = [0u8; UDP_CAP];
                        if let Ok(n) = self.hub.seal_route_check(idx, &mut out, now) {
                            self.send_on_path(&out[..n], &active).await;
                        }
                    }
                    let active_rel = self.active_relay_endpoint(idx);

                    // 0. Active relay health monitor + disjoint warm-standby failover (Valve SDR model).
                    let probe_spacing_ms = Liveness::retry_ms();
                    let probe_ready = self.peers[idx].last_keepalive_probe_ms == 0
                        || now.saturating_sub(self.peers[idx].last_keepalive_probe_ms)
                            >= probe_spacing_ms;
                    let idle_ms = now.saturating_sub(self.peers[idx].last_inbound_ms);
                    let failover_ready = self.peers[idx].last_failover_ms == 0
                        || now.saturating_sub(self.peers[idx].last_failover_ms)
                            >= Liveness::failover_retry_ms();
                    if probe_ready
                        && idle_ms >= keepalive_ms
                        && self.send_endpoint_hints_with_ping(idx, true, now).await
                    {
                        self.peers[idx].pinged(now);
                    }
                    if failover_ready
                        && idle_ms >= keepalive_ms.saturating_add(dead_ms)
                        && self.peers[idx].keepalive_unanswered >= 2
                        && self.fail_over(idx, active_rel, now).await
                    {
                        if let Some((cur_r, cur_c)) = active_rel
                            && let Some(dead_cand) = self.peers[idx]
                                .candidates
                                .iter_mut()
                                .find(|c| c.relay == cur_r && c.circuit_id == cur_c)
                        {
                            dead_cand.failures = dead_cand.failures.saturating_add(1);
                        }
                        continue;
                    }

                    // If an active UDP relay stops answering and no alternative
                    // path is available, probe the relay directly and rebind to
                    // a fresh UDP 5-tuple with circuit hand-over on stall.
                    #[cfg(not(target_family = "wasm"))]
                    if let Some((active_ep, _)) = active_rel
                        && !active_ep.is_tcp
                        && idle_ms >= keepalive_ms
                        && self.peers[idx].keepalive_unanswered >= 1
                    {
                        let no_alt = self.hub.route(idx).ok().flatten().is_some_and(|active| {
                            self.alternative_paths(idx, &active, now, false)
                                .0
                                .is_empty()
                        });
                        let alts_exhausted = self.peers[idx].failover_attempts >= 1
                            && idle_ms
                                >= keepalive_ms
                                    .saturating_add(dead_ms)
                                    .saturating_add(Liveness::failover_retry_ms());
                        if (no_alt || alts_exhausted)
                            && !self.udp_hold.holds(active_ep.addr.ip(), now)
                        {
                            self.check_udp_relay_stall(active_ep.addr, now).await;
                        }
                    }

                    // Reachability alone is insufficient to displace a healthy
                    // route. Ask again for sampling support instead of blindly
                    // promoting a direct or UDP candidate.
                    if supports_rtt != Some(true) && now >= self.peers[idx].measurements.next_ms {
                        self.peers[idx].measurements.next_ms =
                            now.saturating_add(retry_upgrade_ms.max(1000));
                        self.send_endpoint_hints_with_ping(idx, true, now).await;
                    }
                }
                None => {}
            }
        }
    }

    async fn poll_all_peers(&mut self, now: u64) {
        let mut tx_buf = [0u8; UDP_CAP];
        for idx in 0..self.peers.len() {
            // Polling can expire the current session even when there is no
            // packet to send. A successful rekey keeps a current session.
            let connected = self.hub.link_is_connected(idx).unwrap_or(false);
            while let Ok(Some((n, tx_path))) = self.hub.poll_to(idx, &mut tx_buf, now) {
                let kind = unsafe { sys::mesh_datagram_kind(tx_buf.as_ptr(), n as u32) };
                if kind == sys::MESH_KIND_PROBE
                    && let Some(probe) = crate::protobuf::Probe::read(&tx_buf[..n])
                    && let Ok(nonce) = <[u8; 32]>::try_from(probe.nonce)
                {
                    self.peers[idx].pending_handshake_nonce = Some(nonce);
                }
                if self.peers[idx].speculative_redial
                    && self.hub.link_is_connected(idx).unwrap_or(false)
                    && kind == sys::MESH_KIND_PROBE
                {
                    // Probe the live session on the same path before offering a
                    // speculative replacement handshake. A peer that only had a
                    // short offline gap answers on the live session and aborts
                    // the redial; a restarted peer drops this and answers PROBE.
                    let _ = self
                        .send_endpoint_hints_on_path(idx, true, &tx_path, now)
                        .await;
                }
                self.send_on_path(&tx_buf[..n], &tx_path).await;
            }
            if connected && !self.hub.link_is_connected(idx).unwrap_or(false) {
                self.end_session(idx, now, None);
            }
        }
    }

    async fn handle_relay_packet(
        &mut self,
        from: SocketAddr,
        tcp_generation: Option<u64>,
        raw: &[u8],
        kind: RelayDatagramKind,
    ) {
        let is_tcp = tcp_generation.is_some();
        let relay_ep = RelayEndpointKey {
            addr: canonicalize_socket_addr(from),
            is_tcp,
        };
        let now = self.now_ms();
        match kind {
            RelayDatagramKind::Challenge => {
                let local_id = self.hub.local_node_id();
                let Some(nonce) = crate::protobuf::Challenge::read(raw)
                    .and_then(|c| <[u8; 16]>::try_from(c.nonce).ok())
                else {
                    return;
                };
                if !relay_ep.is_tcp
                    && let Some(sent_ms) = self.community_probes.remove(&(relay_ep.addr, nonce))
                {
                    if crate::relay_challenge_check(raw, &local_id, &nonce).is_ok() {
                        let sample_rtt =
                            u32::try_from(now.saturating_sub(sent_ms).clamp(1, 10_000))
                                .unwrap_or(10_000);
                        if let Some(c) = self.community_catalog.get_mut(&(relay_ep.addr, false)) {
                            c.rtt_ms = Some(match c.rtt_ms {
                                Some(old) => (old * 3 + sample_rtt) / 4,
                                None => sample_rtt,
                            });
                            c.failures = 0;
                        }
                        self.reconcile_community_relays(now).await;
                    }
                    return;
                }
                if let Some(q) = self.pending_queries.get_mut(&(relay_ep, nonce))
                    && !q.bound
                    && now.saturating_sub(q.sent_at_ms) < settings::Discovery::query_ttl_ms()
                {
                    let mut buf = [0u8; RELAY_BIND_MAX_SIZE];
                    let token = self.relay_slots.get(&relay_ep).map(|(_, tok)| tok);
                    let Ok(bind) = relay_bind_handover(
                        raw,
                        &local_id,
                        &nonce,
                        &q.target_peer_id,
                        token,
                        &mut buf,
                    ) else {
                        return;
                    };
                    q.bound = true;
                    let sample_rtt = now.saturating_sub(q.sent_at_ms).max(1);
                    let ewma = match self.relay_rtt_ms.get(&relay_ep).copied() {
                        Some(old) => (old.saturating_mul(7).saturating_add(sample_rtt)) / 8,
                        None => sample_rtt,
                    };
                    self.relay_rtt_ms.insert(relay_ep, ewma.max(1));
                    if let Some(c) = self
                        .community_catalog
                        .get_mut(&(relay_ep.addr, relay_ep.is_tcp))
                    {
                        let rtt32 = u32::try_from(sample_rtt.min(10_000)).unwrap_or(10_000);
                        c.rtt_ms = Some(match c.rtt_ms {
                            Some(old) => (old * 3 + rtt32) / 4,
                            None => rtt32,
                        });
                        c.failures = 0;
                    }

                    self.raw_send_relay(bind, relay_ep).await;
                }
            }
            RelayDatagramKind::Peers => {
                let Some(nonce) = relay_peers_nonce(raw) else {
                    return;
                };
                let key = (relay_ep, nonce);
                if let Some(q) = self.pending_queries.get(&key)
                    && now.saturating_sub(q.sent_at_ms) < settings::Discovery::query_ttl_ms()
                    && let Ok(peers_msg) = relay_peers_decode(raw, &nonce)
                    && peers_msg.peer_id == q.target_peer_id
                {
                    if q.target_peer_id == NodeId::ZERO
                        && let Some(s) = self.discovery_retries.get_mut(&(relay_ep, NodeId::ZERO))
                        && s.last_ms == Some(q.sent_at_ms)
                    {
                        s.idle_retry = false;
                    }
                    self.pending_queries.remove(&key);
                    let mut wan_moved_for_silent = false;
                    if !relay_ep.is_tcp && !self.config.relay_only {
                        #[cfg(not(target_family = "wasm"))]
                        let is_rebound = self
                            .udp_relays
                            .get(&relay_ep.addr)
                            .is_some_and(|s| s.rebound.is_some());
                        #[cfg(target_family = "wasm")]
                        let is_rebound = false;
                        if !is_rebound {
                            let obs = sanitize_relay_reported_direct_addr(
                                peers_msg.self_addr,
                                relay_ep.addr,
                            );
                            if !obs.ip().is_unspecified() && obs.port() != 0 {
                                let wan_moved = matches!(
                                    self.observed_udp_addrs.get(&relay_ep.addr),
                                    Some(&prev) if prev != obs
                                );
                                let changed = match self.observed_udp_addrs.get(&relay_ep.addr) {
                                    Some(&prev) => prev != obs,
                                    None => {
                                        self.observed_udp_addrs.len()
                                            < settings::Hints::max_observed_udp_relays()
                                    }
                                };
                                if changed {
                                    self.observed_udp_addrs.insert(relay_ep.addr, obs);
                                    let connected_peers: Vec<usize> = (0..self.peers.len())
                                        .filter(|&i| self.hub.link_is_connected(i).unwrap_or(false))
                                        .collect();
                                    for i in connected_peers {
                                        self.send_endpoint_hints_with_ping(i, false, now).await;
                                        if wan_moved && self.peers[i].unanswered_since_ms.is_some()
                                        {
                                            // Our UDP relay binding moved to a new WAN address.
                                            // Retry failover immediately and grant a redial grace
                                            // window like a TCP relay reconnect.
                                            self.peers[i].last_failover_ms = 0;
                                            self.peers[i].tcp_reconnected_ms = Some(now);
                                            wan_moved_for_silent = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(tok) = peers_msg.self_token {
                        if self.relay_slots.contains_key(&relay_ep) || self.relay_slots.len() < 256
                        {
                            self.relay_slots
                                .insert(relay_ep, (peers_msg.self_circuit, tok));
                        }
                        #[cfg(not(target_family = "wasm"))]
                        if relay_ep.is_tcp
                            && let Some(connector) = self.tcp_connectors.get(&relay_ep.addr)
                        {
                            *connector.slot.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(handover::HandoverSlot {
                                    circuit: peers_msg.self_circuit,
                                    token: tok,
                                });
                        }
                        if self.config.enable_community_relays
                            && self.last_community_dir_poll_ms == 0
                            && self.is_pinned_seed_relay(relay_ep)
                        {
                            self.maybe_poll_community_directory(now).await;
                        }
                    }
                    let offered = !peers_msg.candidates.is_empty();
                    let first_tcp_offer =
                        if let Some(&idx) = self.peer_by_id.get(&peers_msg.peer_id) {
                            self.peers[idx].relay_answered(relay_ep, offered, now)
                        } else if let Some(e) = self.outbound_enrolls.get_mut(&peers_msg.peer_id) {
                            let has_udp = e.candidates.iter().any(|c| !c.relay.is_tcp);
                            e.tcp_wait.answered(relay_ep, offered, has_udp, now)
                        } else {
                            false
                        };
                    if first_tcp_offer {
                        self.ask_udp_relays_again(peers_msg.peer_id);
                        self.send_relay_hellos(now).await;
                    }
                    let mut drove = false;
                    if peers_msg.peer_id != NodeId::ZERO && !peers_msg.candidates.is_empty() {
                        if let Some(&peer_idx) = self.peer_by_id.get(&peers_msg.peer_id) {
                            let connected = self.hub.link_is_connected(peer_idx).unwrap_or(false);
                            let active_rel = self.active_relay_endpoint(peer_idx);
                            let p = &mut self.peers[peer_idx];
                            let mut changed = false;
                            for cand in &peers_msg.candidates {
                                if p.upsert_candidate(relay_ep, cand.circuit_id, now) {
                                    changed = true;
                                }
                            }
                            if peers_msg.candidates.len() < sys::MESH_RELAY_MAX_CANDIDATES {
                                if let Some((pending_relay, pending_cid)) = p.pending_attempt_relay
                                    && pending_relay == relay_ep
                                    && !peers_msg
                                        .candidates
                                        .iter()
                                        .any(|c| c.circuit_id == pending_cid)
                                {
                                    p.pending_attempt_relay = None;
                                    if !connected {
                                        p.replace_dead_attempt = true;
                                    }
                                }
                                let before = p.candidates.len();
                                p.candidates.retain(|c| {
                                    c.relay != relay_ep
                                        || active_rel == Some((c.relay, c.circuit_id))
                                        || peers_msg
                                            .candidates
                                            .iter()
                                            .any(|live| live.circuit_id == c.circuit_id)
                                });
                                if p.candidates.len() != before {
                                    changed = true;
                                }
                            }
                            if changed {
                                p.measurements.candidates_changed();
                            }
                        } else if let Some(out_e) =
                            self.outbound_enrolls.get_mut(&peers_msg.peer_id)
                        {
                            for cand in &peers_msg.candidates {
                                if let Some(existing) = out_e.candidates.iter_mut().find(|c| {
                                    c.relay == relay_ep && c.circuit_id == cand.circuit_id
                                }) {
                                    existing.last_seen_ms = now;
                                } else if out_e.candidates.len()
                                    < settings::Discovery::max_discovered_candidates()
                                {
                                    out_e.candidates.push(DiscoveredCandidate {
                                        relay: relay_ep,
                                        circuit_id: cand.circuit_id,
                                        last_seen_ms: now,
                                        failures: 0,
                                    });
                                }
                            }
                            out_e.last_probe_ms = 0;
                        }
                        self.drive_connects_and_upgrades(now).await;
                        self.poll_all_peers(now).await;
                        drove = true;
                    }
                    if wan_moved_for_silent && !drove {
                        self.drive_connects_and_upgrades(now).await;
                        self.poll_all_peers(now).await;
                    }
                }
            }
            RelayDatagramKind::Forward => {
                if let Ok((src_cid, inner)) = relay_forward_unwrap(raw)
                    && let Ok(in_path) =
                        self.encode_path_with_transport(relay_ep.addr, src_cid.as_bytes(), is_tcp)
                {
                    if crate::protobuf::packet_kind(inner) == crate::protobuf::PACKET_WAITING_AUTH {
                        self.handle_waiting_auth_packet(inner, Some(&in_path), Some(relay_ep), now)
                            .await;
                    } else if let Some(ekind) = EnrollDatagramKind::classify(inner) {
                        self.handle_enroll_packet(inner, &in_path, ekind, now).await;
                    } else {
                        self.handle_session_packet(
                            inner,
                            &in_path,
                            Some((raw, tcp_generation.unwrap_or_default())),
                            now,
                        )
                        .await;
                    }
                }
            }
            RelayDatagramKind::Hello
            | RelayDatagramKind::Bind
            | RelayDatagramKind::TrunkForward => {}
        }
    }

    async fn commit_peer_if_provisional(
        &mut self,
        idx: usize,
        in_path: &EncodedPath,
        now: u64,
    ) -> Result<(), MeshError> {
        let auth_route = self.hub.route(idx).ok().flatten().unwrap_or(*in_path);
        self.attach_outbound_intent(idx);
        let refreshed = self.seed_peer_inbound_path(idx, &auth_route, now);

        if !self.peers[idx].durable_committed || refreshed {
            let pk = self.peers[idx].peer_pk;
            let name = self.peers[idx].raw_name.clone();
            let relays = self.peers[idx].extra_relays.clone();
            let tcp_relays = self.peers[idx].extra_tcp_relays.clone();
            let direct = self.peers[idx].lan_candidates.clone();
            if let Err(err) = self
                .store
                .save_peer_async(pk, name, relays, tcp_relays, direct)
                .await
            {
                warn!(
                    "failed to durably commit enrolled peer {}: {err}",
                    self.peers[idx].name
                );
                return Err(MeshError::Rejected);
            }
            self.peers[idx].durable_committed = true;
            self.peers[idx].requeue_outbound_on_expiry = false;
            self.peers[idx].pending_outbound_invite = None;
        }

        Ok(())
    }

    async fn handle_session_packet(
        &mut self,
        datagram: &[u8],
        in_path: &EncodedPath,
        forward: Option<(&[u8], u64)>,
        now: u64,
    ) {
        let record_meta = record_wire_meta(datagram).ok();
        let mut pt = [0u8; RECORD_MAX_PLAINTEXT];
        let mut reply = [0u8; 160];

        let Ok(outcome) = self
            .hub
            .receive(datagram, in_path, &mut pt, &mut reply, now)
        else {
            return;
        };

        if let (Some(idx), LinkEvent::Floor(floor)) = (outcome.peer_index, outcome.event) {
            let pid = self.peers[idx].peer_id;
            match self.raw_peer_auth_decision(pid) {
                ConnectDecision::Deny => {
                    let prev = self.peers[idx].persisted_floor;
                    let _ = self.hub.abort_pending_handshake(idx, prev);
                    return;
                }
                ConnectDecision::WaitingAuth { next_request_at_ms } => {
                    let prev = self.peers[idx].persisted_floor;
                    let _ = self.hub.abort_pending_handshake(idx, prev);
                    let nonce = crate::protobuf::Fragment::read(datagram)
                        .filter(|f| f.nonce.len() == 32)
                        .map(|f| f.nonce.to_vec());
                    self.defer_inbound_peer(
                        pid,
                        next_request_at_ms,
                        nonce.as_deref(),
                        in_path,
                        now,
                    )
                    .await;
                    return;
                }
                ConnectDecision::Allow => {
                    self.waiting_auth.remove(&pid);
                }
            }
            if self.hub.link_is_connected(idx).unwrap_or(false)
                && let Ok(Some(active_route)) = self.hub.route(idx)
                && active_route != *in_path
            {
                let idle_ms = now.saturating_sub(self.peers[idx].last_inbound_ms);
                let guard_ms =
                    u64::try_from(self.config.duplicate_guard.as_millis()).unwrap_or(u64::MAX);
                if idle_ms < guard_ms {
                    let prev = self.peers[idx].persisted_floor;
                    let _ = self.hub.abort_pending_handshake(idx, prev);
                    let active_ep = active_route
                        .decode()
                        .map(|d| d.remote)
                        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                    let conflict_ep = in_path
                        .decode()
                        .map(|d| d.remote)
                        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                    warn!(
                        "rejected duplicate M1 for active peer {} from {} (live session on {}, idle={}ms)",
                        self.peers[idx].name, conflict_ep, active_ep, idle_ms
                    );
                    let _ = self
                        .send_endpoint_hints_on_path(idx, true, &active_route, now)
                        .await;
                    self.observe(PeerEvent::DuplicateDetected {
                        peer_id: pid,
                        active_endpoint: active_ep,
                        conflicting_endpoint: conflict_ep,
                    });
                    self.emit_event(MeshEvent::DuplicatePeerDetected {
                        peer_id: pid,
                        active_endpoint: active_ep,
                        conflicting_endpoint: conflict_ep,
                    });
                    return;
                }
                self.peers[idx].replaced_route = Some(active_route);
            } else {
                self.peers[idx].replaced_route = None;
            }
            match self.store.raise_floor_async(pid, floor).await {
                Ok(()) => {
                    self.peers[idx].persisted_floor = self.peers[idx].persisted_floor.max(floor);
                    if self.hub.link_is_connected(idx).unwrap_or(false) {
                        // Prove on `in_path` that our current session is still
                        // alive before sending M2: a speculative silent-peer
                        // redial aborts before M3, whereas a restarted initiator
                        // drops this unknown session id and a real rekey ignores it.
                        let _ = self
                            .send_endpoint_hints_on_path(idx, false, in_path, now)
                            .await;
                    }
                }
                Err(err) => {
                    warn!(
                        "failed to persist sequence floor={} for {}: {err}",
                        floor, self.peers[idx].name
                    );
                    let prev = self.peers[idx].persisted_floor;
                    let _ = self.hub.abort_pending_handshake(idx, prev);
                    return;
                }
            }
        }

        if outcome.reply_len > 0 {
            self.send_on_path(&reply[..outcome.reply_len], in_path)
                .await;
        }

        if let Some(idx) = outcome.peer_index {
            if outcome.on_current_session && self.peers[idx].speculative_redial {
                let floor = self.peers[idx].persisted_floor;
                let _ = self.hub.abort_pending_handshake(idx, floor);
                self.peers[idx].speculative_redial = false;
                debug!(
                    "aborted speculative redial for {}: current session answered",
                    self.peers[idx].name
                );
            }
            // A stale session or a probe on a standby circuit must never
            // replace the trace of the currently selected route.
            let changed = matches!(outcome.event, LinkEvent::Connected | LinkEvent::Migrated);
            if changed {
                self.peers[idx].trace = None;
                self.peers[idx].last_trace_check_ms = now;
            }
            if (changed || outcome.on_current_session)
                && let Some((raw, generation)) = forward
            {
                // A redial to the same relay can keep the same circuit.
                // Only authenticated traffic on the selected path confirms
                // the new socket. A challenge or standby probe cannot.
                let confirm = generation != self.peers[idx].confirmed_tcp_generation
                    && matches!(outcome.event, LinkEvent::Data(_));
                let report = crate::RelayTrace::eligible(datagram);
                if (changed || confirm || report)
                    && self.hub.route(idx).ok().flatten().as_ref() == Some(in_path)
                {
                    if changed || confirm {
                        self.peers[idx].confirmed_tcp_generation = generation;
                    }
                    let mut updated = confirm;
                    if report {
                        self.peers[idx].last_trace_check_ms = now;
                        let next =
                            crate::RelayTrace::from_forward(raw).map(|trace| (*in_path, trace));
                        updated |= next != self.peers[idx].trace;
                        self.peers[idx].trace = next;
                    }
                    if !changed && updated {
                        self.observe_path(idx);
                    }
                }
            }

            // Sample traffic never counts as active-path liveness or adds address hints.
            if let LinkEvent::Data(n) = outcome.event
                && let Some(sample) = crate::protobuf::PathSample::read(&pt[..n])
                && sample.nonce.len() == 16
                && (sample.channel == u32::from(CHANNEL_PATH_PING)
                    || sample.channel == u32::from(CHANNEL_PATH_PONG))
            {
                if outcome.on_current_session {
                    if sample.channel == u32::from(CHANNEL_PATH_PING) {
                        if !self.peers[idx].measurements.allow_pong(now) {
                            return;
                        }
                        self.send_path_sample(idx, in_path, CHANNEL_PATH_PONG, sample.nonce)
                            .await;
                    } else if self.peers[idx]
                        .failover_nonce
                        .is_some_and(|nonce| nonce == sample.nonce)
                    {
                        self.peers[idx].failover_nonce = None;
                        if self.hub.probe_path(idx, in_path, now).is_ok() {
                            // Let this probe finish before the next failover.
                            self.peers[idx].last_failover_ms = now;
                            self.poll_all_peers(now).await;
                        }
                    } else if let Some(active) = self.hub.route(idx).ok().flatten()
                        && self.peers[idx]
                            .measurements
                            .round
                            .as_ref()
                            .is_some_and(|r| r.active.path == active)
                        && let Some(winner) =
                            self.peers[idx]
                                .measurements
                                .on_echo(in_path, sample.nonce, now)
                        && self.hub.probe_path(idx, &winner, now).is_ok()
                    {
                        self.poll_all_peers(now).await;
                    }
                }
                return;
            }

            if outcome.on_current_session {
                if self.peers[idx].last_failover_ms != 0 {
                    // Only one path probe can run. Replace the failover guess
                    // with the path the peer just used. This is a no-op if
                    // that path is already active.
                    let _ = self.hub.probe_path(idx, in_path, now);
                }
                self.peers[idx].heard(now);

                if self.config.auto_upgrade_direct
                    && self.hub.link_is_connected(idx).unwrap_or(false)
                    && self.active_relay_endpoint(idx).is_some()
                    && let Ok(dec) = in_path.decode()
                    && dec.relay_circuit().is_none()
                    && is_valid_hint_addr(dec.remote, true)
                    && !self
                        .peer_hosts
                        .get(&self.peers[idx].peer_id)
                        .is_some_and(|(_, ips)| ips.direct.contains(&dec.remote))
                    && push_capped_sock(
                        &mut self.peers[idx].lan_candidates,
                        dec.remote,
                        settings::Hints::max_peer_lan_hints(),
                    )
                {
                    self.peers[idx].measurements.candidates_changed();
                }
            }

            let pid = self.peers[idx].peer_id;
            match outcome.event {
                LinkEvent::None => {
                    if !self.hub.link_is_connected(idx).unwrap_or(false)
                        && !self.is_peer_allowed(pid)
                    {
                        let prev = self.peers[idx].persisted_floor;
                        let _ = self.hub.teardown_peer(idx, prev);
                        if !self.peers[idx].durable_committed {
                            self.remove_peer_slot(idx);
                        }
                    }
                }
                LinkEvent::Floor(_) => {}
                LinkEvent::Connected => {
                    self.peers[idx].speculative_redial = false;
                    self.peers[idx].pending_handshake_nonce = None;
                    self.peers[idx].heard(now);
                    match self.raw_peer_auth_decision(pid) {
                        ConnectDecision::Allow => {
                            self.waiting_auth.remove(&pid);
                        }
                        ConnectDecision::Deny => {
                            self.peers[idx].replaced_route = None;
                            let mut close_pkt = [0u8; UDP_CAP];
                            if let Ok(Some(route)) = self.hub.route(idx)
                                && let Ok(n) = self.hub.close(idx, 1, &mut close_pkt, now)
                            {
                                self.send_on_path(&close_pkt[..n], &route).await;
                            } else {
                                let prev = self.peers[idx].persisted_floor;
                                let _ = self.hub.teardown_peer(idx, prev);
                            }
                            if !self.peers[idx].durable_committed {
                                self.remove_peer_slot(idx);
                            }
                            return;
                        }
                        ConnectDecision::WaitingAuth { next_request_at_ms } => {
                            self.peers[idx].replaced_route = None;
                            let mut close_pkt = [0u8; UDP_CAP];
                            if let Ok(Some(route)) = self.hub.route(idx)
                                && let Ok(n) = self.hub.close(idx, 1, &mut close_pkt, now)
                            {
                                self.send_on_path(&close_pkt[..n], &route).await;
                            } else {
                                let prev = self.peers[idx].persisted_floor;
                                let _ = self.hub.teardown_peer(idx, prev);
                            }
                            if !self.peers[idx].durable_committed {
                                self.remove_peer_slot(idx);
                            }
                            let (retry_after_ms, clean_ts) =
                                self.resolve_auth_wait(next_request_at_ms);
                            self.record_waiting_auth(
                                pid,
                                retry_after_ms,
                                clean_ts,
                                now,
                                Some(*in_path),
                                None,
                                false,
                            );
                            return;
                        }
                    }
                    if let Some(old_route) = self.peers[idx].replaced_route.take()
                        && old_route != *in_path
                    {
                        let mut close_pkt = [0u8; UDP_CAP];
                        if let Ok(n) = self.hub.close_previous(
                            idx,
                            CLOSE_REASON_SESSION_REPLACED,
                            &mut close_pkt,
                            now,
                        ) {
                            self.send_on_path(&close_pkt[..n], &old_route).await;
                        }
                    }
                    self.peers[idx].measurements = PathMeasurements {
                        // Wait for the peer to advertise RTT sampling in its first Hints packet.
                        next_ms: now.saturating_add(Liveness::path_sample_timeout_ms()),
                        ..Default::default()
                    };
                    if self
                        .commit_peer_if_provisional(idx, in_path, now)
                        .await
                        .is_err()
                    {
                        let mut close_pkt = [0u8; UDP_CAP];
                        if let Ok(Some(route)) = self.hub.route(idx)
                            && let Ok(n) = self.hub.close(idx, 1, &mut close_pkt, now)
                        {
                            self.send_on_path(&close_pkt[..n], &route).await;
                        }
                        if !self.peers[idx].durable_committed {
                            self.remove_peer_slot(idx);
                        }
                        return;
                    }
                    self.peers[idx].measurements.candidates_changed();
                    if let Some(transport) = self.classify_transport(idx) {
                        if let Some((relay_ep, cid)) = self.active_relay_endpoint(idx) {
                            self.peers[idx].mark_candidate_succeeded(relay_ep, cid);
                        } else {
                            self.peers[idx].pending_attempt_relay = None;
                        }
                        info!(
                            "mesh peer {} connected ({:?})",
                            self.peers[idx].name, transport
                        );
                        self.observe_path(idx);
                        self.emit_event(MeshEvent::PeerConnected {
                            peer_id: pid,
                            transport,
                        });
                        // Flush queued READY / READY_ACK BEFORE sending Hints DATA so
                        // Side B's MESH_EVENT_ACTIVATED is normally consumed by READY. On Side B
                        // (`!is_initiator`), set `ping = true` so if WAN UDP reordering delivered
                        // Side A's initial Hints ahead of READY (swallowing it during
                        // activation), Side A immediately echoes a fresh `ping = false` copy!
                        self.poll_all_peers(now).await;
                        let is_side_b = !self.hub.link_is_a(idx).unwrap_or(true);
                        let _ = self
                            .send_endpoint_hints_with_ping(idx, is_side_b, now)
                            .await;
                    }
                }
                LinkEvent::Migrated => {
                    let tracker = &mut self.peers[idx].measurements;
                    tracker.round = None;
                    tracker.confirming = None;
                    tracker.next_ms = now.saturating_add(Liveness::path_sample_interval_ms());
                    if let Some(route) = self.hub.route(idx).ok().flatten() {
                        let tracker = &mut self.peers[idx].measurements;
                        tracker.moved_to(&route);
                        let own = tracker.chosen.take() == Some(route);
                        if let Some(left) = tracker.route.replace(route)
                            && left != route
                            && !own
                        {
                            tracker.peer_moved(&left, &route);
                        }
                    }
                    if let Some(transport) = self.classify_transport(idx) {
                        info!(
                            "mesh peer {} migrated route ({:?})",
                            self.peers[idx].name, transport
                        );
                        self.observe_path(idx);
                        self.emit_event(MeshEvent::PeerMigrated {
                            peer_id: pid,
                            transport,
                        });
                    }
                }
                LinkEvent::Data(plen) => {
                    if let Some((is_ping, supported, lan, udp_r, tcp_r)) =
                        decode_endpoint_hints_frame(&pt[..plen])
                    {
                        if !outcome.on_current_session {
                            debug!(
                                "ignoring Hints from retired previous session on peer {}",
                                self.peers[idx].name
                            );
                        } else {
                            let tracker = &mut self.peers[idx].measurements;
                            if tracker.supported != Some(supported) {
                                tracker.supported = Some(supported);
                                tracker.next_ms = now;
                            }
                            if is_ping
                                && (self.peers[idx].last_hints_pong_ms == 0
                                    || now.saturating_sub(self.peers[idx].last_hints_pong_ms)
                                        >= settings::Hints::min_inbound_pong_ms())
                            {
                                self.peers[idx].last_hints_pong_ms = now.max(1);
                                let _ = self
                                    .send_endpoint_hints_on_path(idx, false, in_path, now)
                                    .await;
                            }
                            if !self.config.relay_only || self.config.enable_community_relays {
                                let route_dec = self
                                    .hub
                                    .route(idx)
                                    .ok()
                                    .flatten()
                                    .and_then(|r| r.decode().ok());
                                let route_ip = route_dec
                                    .as_ref()
                                    .map(|d| canonicalize_socket_addr(d.remote).ip());
                                let active_direct = route_dec
                                    .as_ref()
                                    .filter(|d| d.relay_circuit().is_none())
                                    .map(|d| canonicalize_socket_addr(d.remote));
                                let allow_loopback = route_ip.is_some_and(|ip| ip.is_loopback());
                                let mut changed = false;
                                let mut new_relay = false;
                                let mut new_tcp_relay = false;
                                if !self.config.relay_only {
                                    let mut fresh_direct = Vec::new();
                                    for a in lan {
                                        if is_valid_hint_addr(a, allow_loopback)
                                            && !self
                                                .peer_hosts
                                                .get(&self.peers[idx].peer_id)
                                                .is_some_and(|(_, ips)| ips.direct.contains(&a))
                                        {
                                            push_capped_sock(
                                                &mut fresh_direct,
                                                a,
                                                settings::Hints::max_peer_lan_hints(),
                                            );
                                        }
                                    }
                                    if !fresh_direct.is_empty() {
                                        let mut next = Vec::with_capacity(
                                            settings::Hints::max_peer_lan_hints(),
                                        );
                                        if let Some(sd) = self.peers[idx].static_direct {
                                            push_capped_sock(
                                                &mut next,
                                                sd,
                                                settings::Hints::max_peer_lan_hints(),
                                            );
                                        }
                                        if let Some(cur) = active_direct {
                                            push_capped_sock(
                                                &mut next,
                                                cur,
                                                settings::Hints::max_peer_lan_hints(),
                                            );
                                        }
                                        for a in fresh_direct {
                                            push_capped_sock(
                                                &mut next,
                                                a,
                                                settings::Hints::max_peer_lan_hints(),
                                            );
                                        }
                                        if next != self.peers[idx].lan_candidates {
                                            self.peers[idx].lan_candidates = next;
                                            changed = true;
                                        }
                                    }
                                }
                                let can_update_relays = self.peers[idx].last_hints_update_ms == 0
                                    || now.saturating_sub(self.peers[idx].last_hints_update_ms)
                                        >= settings::Hints::min_inbound_save_ms();
                                if can_update_relays {
                                    for r in udp_r {
                                        if is_valid_relay_hint_addr(r, route_ip)
                                            && push_capped_sock(
                                                &mut self.peers[idx].extra_relays,
                                                r,
                                                settings::Discovery::max_peer_extra_udp_relays(),
                                            )
                                        {
                                            new_relay = true;
                                        }
                                    }
                                    for tr in tcp_r {
                                        if is_valid_relay_hint_addr(tr, route_ip)
                                            && push_capped_sock(
                                                &mut self.peers[idx].extra_tcp_relays,
                                                tr,
                                                settings::Discovery::max_peer_extra_tcp_relays(),
                                            )
                                        {
                                            new_relay = true;
                                            new_tcp_relay = true;
                                        }
                                    }
                                    self.gc_unused_dynamic_tcp_connectors();
                                    if new_tcp_relay {
                                        let tcp_to_open = self.peers[idx].extra_tcp_relays.clone();
                                        for tr in tcp_to_open {
                                            self.ensure_peer_tcp_connector(tr);
                                        }
                                    }
                                    if new_relay {
                                        self.peers[idx].last_hints_update_ms = now.max(1);
                                    }
                                }
                                if changed {
                                    self.peers[idx].measurements.candidates_changed();
                                }
                                if changed || new_relay {
                                    let can_save = self.peers[idx].durable_committed
                                        && (self.peers[idx].last_hints_save_ms == 0
                                            || now.saturating_sub(
                                                self.peers[idx].last_hints_save_ms,
                                            ) >= settings::Hints::min_inbound_save_ms());
                                    if can_save {
                                        self.peers[idx].last_hints_save_ms = now.max(1);
                                        let pk = self.peers[idx].peer_pk;
                                        let name = self.peers[idx].raw_name.clone();
                                        let relays = self.peers[idx].extra_relays.clone();
                                        let tcp_relays = self.peers[idx].extra_tcp_relays.clone();
                                        let direct = self.peers[idx].lan_candidates.clone();
                                        let _ = self
                                            .store
                                            .save_peer_async(pk, name, relays, tcp_relays, direct)
                                            .await;
                                    }
                                }
                                if new_relay {
                                    self.send_relay_hellos(now).await;
                                }
                            }
                        }
                    } else if let Some((sid, pkt_num)) = record_meta
                        && let Ok(Some(msg)) =
                            self.peers[idx]
                                .reassembler
                                .push_chunk(&sid, pkt_num, &pt[..plen], now)
                    {
                        self.emit_event(MeshEvent::MessageReceived {
                            peer_id: pid,
                            payload: msg,
                            record_order: outcome
                                .on_current_session
                                .then_some((self.hub.links[idx].session.activated, pkt_num)),
                        });
                    }
                }
                LinkEvent::Closed(reason) => {
                    info!(
                        "mesh peer {} closed session (reason={reason})",
                        self.peers[idx].name
                    );
                    self.end_session(idx, now, Some(reason));
                }
            }
        }

        self.drive_connects_and_upgrades(now).await;
        self.poll_all_peers(now).await;
    }

    async fn handle_command(&mut self, cmd: Command) -> bool {
        let now = self.now_ms();
        match cmd {
            Command::SendMessage {
                peer_id,
                payload,
                resp,
            } => {
                self.poll_all_peers(now).await;
                let res = async {
                    let &idx = self
                        .peer_by_id
                        .get(&peer_id)
                        .ok_or(MeshError::InvalidArgument("unknown peer_id"))?;
                    let route = self.hub.route(idx)?.ok_or(MeshError::Rejected)?;
                    let packets = self.hub.seal_multi_chunk_message(idx, &payload, now)?;
                    for pkt in &packets {
                        self.send_on_path(pkt, &route).await;
                    }
                    Ok(())
                }
                .await;
                let _ = resp.send(res);
                false
            }
            Command::SendBatch { peer_id, payloads } => {
                self.poll_all_peers(now).await;
                if let Some(&idx) = self.peer_by_id.get(&peer_id)
                    && let Ok(Some(route)) = self.hub.route(idx)
                {
                    for payload in &payloads {
                        if let Ok(packets) = self.hub.seal_multi_chunk_message(idx, payload, now) {
                            for pkt in &packets {
                                self.send_on_path(pkt, &route).await;
                            }
                        }
                    }
                }
                false
            }
            Command::RekeyPeer { peer_id, resp } => {
                let res = async {
                    if !self.is_peer_allowed(peer_id) {
                        return Err(MeshError::Rejected);
                    }
                    let &idx = self
                        .peer_by_id
                        .get(&peer_id)
                        .ok_or(MeshError::InvalidArgument("unknown peer_id"))?;
                    if !self.hub.link_is_a(idx)? {
                        return Err(MeshError::InvalidArgument(
                            "only side A can initiate a rekey directly",
                        ));
                    }
                    let path = self
                        .hub
                        .route(idx)?
                        .or_else(|| self.select_connect_path(idx, now))
                        .ok_or(MeshError::Rejected)?;
                    let seq = self
                        .store
                        .reserve_next_seq_async(peer_id)
                        .await
                        .map_err(|_| MeshError::Rejected)?;
                    self.peers[idx].speculative_redial = false;
                    self.hub.connect(idx, seq, &path, now)?;
                    self.poll_all_peers(now).await;
                    Ok(())
                }
                .await;
                let _ = resp.send(res);
                false
            }
            Command::ClosePeer {
                peer_id,
                reason,
                resp,
            } => {
                let res = async {
                    let &idx = self
                        .peer_by_id
                        .get(&peer_id)
                        .ok_or(MeshError::InvalidArgument("unknown peer_id"))?;
                    self.close_session(idx, reason, now).await
                }
                .await;
                let _ = resp.send(res);
                false
            }
            Command::DisconnectPeer {
                peer_id,
                reason,
                resp,
            } => {
                self.disconnect_peer_all(peer_id, reason, now).await;
                let _ = resp.send(());
                false
            }
            Command::SetConnectHook { hook, resp } => {
                self.config.connect_hook = hook;
                let _ = resp.send(());
                false
            }
            Command::SetAuthHook { hook, resp } => {
                self.config.auth_hook = hook;
                let _ = resp.send(());
                false
            }
            Command::NotifyAuthUpdated { peer_id, resp } => {
                self.handle_notify_auth_updated(peer_id, now).await;
                let _ = resp.send(());
                false
            }
            Command::ShareableAddress {
                include_relays,
                resp,
            } => {
                let _ = resp.send(self.build_local_address(include_relays));
                false
            }
            Command::PrivateAddress {
                include_relays,
                resp,
            } => {
                let address = self
                    .build_local_address(include_relays)
                    .with_invite(self.contact_key.clone());
                let _ = resp.send(address);
                false
            }
            Command::ConnectAddress { address, resp } => {
                let res = self.register_target_address(*address, now);
                if res.is_ok() {
                    self.send_relay_hellos(now).await;
                    self.drive_connects_and_upgrades(now).await;
                    self.poll_all_peers(now).await;
                }
                let _ = resp.send(res);
                false
            }
            Command::AddRelay { addr, is_tcp, resp } => {
                if is_tcp {
                    push_unique_sock(&mut self.config.tcp_relays, addr);
                    push_unique_sock(&mut self.known_tcp_relays, addr);
                    self.ensure_configured_tcp(addr);
                } else {
                    push_unique_sock(&mut self.config.relays, addr);
                    self.ensure_udp_relay(addr);
                }
                self.send_relay_hellos(now).await;
                let _ = resp.send(());
                false
            }
            Command::AddCommunityRelays { candidates, resp } => {
                let added = self.admit_community_relays(&candidates);
                if added > 0 {
                    self.send_relay_hellos(now).await;
                }
                let _ = resp.send(added);
                false
            }
            Command::SetCommunityRelays { candidates, resp } => {
                let count = self.replace_community_relays(&candidates);
                if count > 0 {
                    self.send_relay_hellos(now).await;
                }
                let _ = resp.send(count);
                false
            }
            Command::CommunityRelays { resp } => {
                let mut out = Vec::with_capacity(
                    self.community_udp_relays.len() + self.community_tcp_relays.len(),
                );
                for &a in &self.community_udp_relays {
                    out.push((a, false));
                }
                for &a in &self.community_tcp_relays {
                    out.push((a, true));
                }
                let _ = resp.send(out);
                false
            }
            Command::PeerStatus { peer_id, resp } => {
                self.reap_expired_provisional_peers(now);
                self.reap_expired_waiting_auth(now);
                self.poll_all_peers(now).await;
                let status = self
                    .peer_by_id
                    .get(&peer_id)
                    .map(|&idx| self.status(idx))
                    .or_else(|| self.waiting_auth_only_status(peer_id, now));
                let _ = resp.send(status);
                false
            }
            Command::AllStatuses { resp } => {
                self.reap_expired_provisional_peers(now);
                self.reap_expired_waiting_auth(now);
                self.poll_all_peers(now).await;
                let mut out: Vec<PeerStatus> =
                    (0..self.peers.len()).map(|idx| self.status(idx)).collect();
                for &pid in self.waiting_auth.keys() {
                    if !self.peer_by_id.contains_key(&pid)
                        && let Some(st) = self.waiting_auth_only_status(pid, now)
                    {
                        out.push(st);
                    }
                }
                let _ = resp.send(out);
                false
            }
            #[cfg(target_family = "wasm")]
            Command::ResolveDisplayUrl { addr, resp } => {
                let url = self
                    .community_wss_urls
                    .get(&canonicalize_socket_addr(addr))
                    .cloned();
                let _ = resp.send(url);
                false
            }
            Command::Shutdown { resp } => {
                let mut out = [0u8; UDP_CAP];
                for idx in 0..self.peers.len() {
                    if let Ok(Some(route)) = self.hub.route(idx)
                        && let Ok(n) = self.hub.close(idx, 0, &mut out, now)
                    {
                        self.peers[idx].reassembler.clear();
                        self.send_on_path(&out[..n], &route).await;
                    }
                }
                #[cfg(not(target_family = "wasm"))]
                let has_connectors = !self.tcp_connectors.is_empty();
                #[cfg(target_family = "wasm")]
                let has_connectors =
                    !self.tcp_connectors.is_empty() || !self.webrtc_connectors.is_empty();
                if has_connectors {
                    rt::sleep(Duration::from_millis(15)).await;
                }
                let _ = self.store.flush_leases_async().await;
                let _ = resp.send(());
                true
            }
        }
    }

    async fn run_loop(mut self) {
        let _ = &self.seed;
        #[cfg(target_family = "wasm")]
        let mut rx_buf = [0u8; UDP_CAP + 1];
        #[cfg(not(target_family = "wasm"))]
        let mut rx_buf = [0u8; cover::UDP_DATAGRAM_CAP + 1];
        let mut ticker = rt::interval(self.config.tick_interval);

        let now = self.now_ms();
        self.maybe_refresh_discovery(now).await;
        self.drive_connects_and_upgrades(now).await;
        self.poll_all_peers(now).await;

        ticker.set_missed_tick_behavior(rt::MissedTickBehavior::Skip);
        let events = self.event_tx.clone();
        let mut observer = self.peer_tx.clone();
        let mut udp_retry = None;
        loop {
            if self.observer_lagged && self.pending_peer.is_empty() {
                self.peer_tx = None;
                observer = None;
            }
            let sock = Arc::clone(&self.socket);
            tokio::select! {
                maybe_cmd = self.cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => {
                            if self.handle_command(cmd).await {
                                break;
                            }
                        }
                        None => {
                            let _ = self.store.flush_leases_async().await;
                            break;
                        }
                    }
                }
                permit = events.reserve(), if !self.lifecycle.is_empty() => {
                    match permit {
                        Ok(permit) => permit.send(self.lifecycle.pop().unwrap()),
                        Err(_) => self.lifecycle = LifecycleBacklog::default(),
                    }
                }
                permit = async { observer.as_ref().unwrap().reserve().await }, if !self.pending_peer.is_empty() => {
                    match permit {
                        Ok(permit) => { permit.send(self.pending_peer.pop_front().unwrap()); }
                        Err(_) => {
                            self.pending_peer.clear();
                            self.observer_lagged = true;
                        }
                    }
                }
                changed = self.dns.refresh() => {
                    if changed {
                        self.apply_dns();
                        self.send_relay_hellos(self.now_ms()).await;
                    }
                }
                _ = async { rt::sleep_until(udp_retry.unwrap()).await }, if udp_retry.is_some() => udp_retry = None,
                res = sock.recv_from(&mut rx_buf), if udp_retry.is_none() => {
                    if let Err(err) = &res
                        && !crate::stream::udp_datagram_error(err)
                    {
                        warn!("UDP receive failed: {err}");
                        udp_retry = Some(rt::TimerInstant::now() + settings::udp_retry_delay());
                    }
                    #[cfg(target_family = "wasm")]
                    let received = res.ok().map(|(len, from)| (&rx_buf[..len], from));
                    #[cfg(not(target_family = "wasm"))]
                    let received = res.ok().and_then(|(len, from)| {
                        let now = self.now_ms();
                        let canon_from = canonicalize_socket_addr(from);
                        self.udp_hold.heard(canon_from.ip());
                        let (result, reply_sent) = {
                            let mut cover = self.cover.lock().unwrap_or_else(|e| e.into_inner());
                            match cover.incoming(from, &rx_buf[..len], now) {
                                cover::Incoming::Packet(pkt) => (Some((pkt, from)), false),
                                cover::Incoming::Reply(reply) => {
                                    // Answer a greeting or a probe. Never wait
                                    // for the socket on the receive path.
                                    let sent = sock.try_send_to(&reply[..], from).is_ok();
                                    (None, sent)
                                }
                                cover::Incoming::Ignore => (None, false),
                            }
                        };
                        let trigger_proactive =
                            if let Some(state) = self.udp_relays.get_mut(&canon_from)
                                && state.rebound.is_none()
                            {
                                state.rx_pkts = state.rx_pkts.saturating_add(1);
                                if reply_sent {
                                    state.tx_pkts = state.tx_pkts.saturating_add(1);
                                }
                                state.last_heard_total =
                                    state.tx_pkts.saturating_add(state.rx_pkts);
                                state.last_heard_ms = now;
                                state.probe = None;
                                !state.handover_in_flight
                                    && state.budget.should_replace(state.last_heard_total)
                            } else {
                                false
                            };
                        if trigger_proactive {
                            self.start_udp_handover(canon_from, None, now);
                        }
                        result
                    });
                    if let Some((pkt, from)) = &received
                        && pkt.len() <= UDP_CAP
                    {
                        let (pkt, from) = (&pkt[..], *from);
                        let pkt_kind = crate::protobuf::packet_kind(pkt);
                        if pkt_kind == crate::protobuf::PACKET_RELAYS_REPLY {
                            let t = self.now_ms();
                            self.handle_relays_reply(from, false, pkt, t).await;
                        } else if pkt_kind == crate::protobuf::PACKET_WAITING_AUTH {
                            let t = self.now_ms();
                            let canon_from = canonicalize_socket_addr(from);
                            let ep = RelayEndpointKey {
                                addr: canon_from,
                                is_tcp: false,
                            };
                            let is_relay_src = self.known_relays.contains(&canon_from)
                                || self.pending_queries.keys().any(|(r, _)| *r == ep)
                                || self.relay_auth_wait.contains_key(&ep);
                            if is_relay_src {
                                self.handle_waiting_auth_packet(pkt, None, Some(ep), t)
                                    .await;
                            } else if !self.config.relay_only
                                && let Ok(in_path) = self.encode_path(from, &[])
                            {
                                self.handle_waiting_auth_packet(pkt, Some(&in_path), None, t)
                                    .await;
                            }
                        } else if let Some(kind) = RelayDatagramKind::classify(pkt) {
                            self.handle_relay_packet(from, None, pkt, kind).await;
                        } else if !self.config.relay_only
                            && let Ok(in_path) = self.encode_path(from, &[])
                        {
                            let t = self.now_ms();
                            if let Some(ekind) = EnrollDatagramKind::classify(pkt) {
                                self.handle_enroll_packet(pkt, &in_path, ekind, t).await;
                            } else {
                                self.handle_session_packet(pkt, &in_path, None, t).await;
                            }
                        }
                    }
                }
                maybe_rebind = async {
                    #[cfg(not(target_family = "wasm"))]
                    {
                        self.udp_rebind_rx.recv().await
                    }
                    #[cfg(target_family = "wasm")]
                    {
                        std::future::pending::<Option<()>>().await
                    }
                } => {
                    #[cfg(not(target_family = "wasm"))]
                    if let Some(ev) = maybe_rebind {
                        self.handle_udp_rebind_event(ev).await;
                    }
                    #[cfg(target_family = "wasm")]
                    let _ = maybe_rebind;
                }
                maybe_tcp = self.tcp_in_rx.recv() => {
                    let now = self.clock.now_ms();
                    if let Some(frame) = maybe_tcp {
                        #[cfg(target_family = "wasm")]
                        let is_tcp = frame.is_tcp;
                        #[cfg(not(target_family = "wasm"))]
                        let is_tcp = true;
                        #[cfg(target_family = "wasm")]
                        let connector = if is_tcp {
                            self.tcp_connectors.get_mut(&frame.relay_addr)
                        } else {
                            self.webrtc_connectors.get_mut(&frame.relay_addr)
                        };
                        #[cfg(not(target_family = "wasm"))]
                        let connector = self.tcp_connectors.get_mut(&frame.relay_addr);
                        if let Some(connector) = connector {
                            if frame.len == 0 {
                                connector.generation = connector.generation.wrapping_add(1);
                                if is_tcp {
                                    let stalls = connector.stalls.load(Ordering::Relaxed);
                                    if let Some(delay) = connector.standby.observe(stalls, now) {
                                        info!(
                                            "TCP relay {} stalled: a last resort for {delay} ms",
                                            frame.relay_addr
                                        );
                                    }
                                }
                                let ep = RelayEndpointKey { addr: frame.relay_addr, is_tcp };
                                for idx in 0..self.peers.len() {
                                    if is_tcp
                                        && self
                                            .active_relay_endpoint(idx)
                                            .is_some_and(|(active, _)| active == ep)
                                    {
                                        self.peers[idx].tcp_reconnected_ms = Some(now);
                                    }
                                }
                                self.pending_queries.retain(|(relay, _), _| *relay != ep);
                                self.discovery_retries.retain(|(relay, _), _| *relay != ep);
                                self.relay_rtt_ms.remove(&ep);
                                self.send_relay_hellos(self.now_ms()).await;
                                continue;
                            }
                            let pkt = &frame.buf[..frame.len];
                            let pkt_kind = crate::protobuf::packet_kind(pkt);
                            if pkt_kind == crate::protobuf::PACKET_RELAYS_REPLY {
                                self.handle_relays_reply(frame.relay_addr, is_tcp, pkt, now)
                                    .await;
                            } else if pkt_kind == crate::protobuf::PACKET_WAITING_AUTH {
                                let ep = RelayEndpointKey {
                                    addr: frame.relay_addr,
                                    is_tcp,
                                };
                                self.handle_waiting_auth_packet(pkt, None, Some(ep), now)
                                    .await;
                            } else if let Some(kind) = RelayDatagramKind::classify(pkt) {
                                let generation = is_tcp.then_some(connector.generation);
                                self.handle_relay_packet(frame.relay_addr, generation, pkt, kind).await;
                            }
                        }
                    }
                }
                _ = ticker.tick() => {
                    let t = self.now_ms();
                    #[cfg(not(target_family = "wasm"))]
                    self.reap_udp_drainers(t);
                    self.poll_all_peers(t).await;
                    self.maybe_refresh_discovery(t).await;
                    self.drive_connects_and_upgrades(t).await;
                    self.poll_all_peers(t).await;
                }
            }
        }

        #[cfg(not(target_family = "wasm"))]
        {
            self.udp_handovers.shutdown().await;
            for (_, handle) in self.udp_drainers {
                handle.abort();
                let _ = handle.await;
            }
            for (_, state) in self.udp_relays {
                if let Some(rebound) = state.rebound {
                    rebound.reader.abort();
                    let _ = rebound.reader.await;
                }
            }
        }
        #[cfg(target_family = "wasm")]
        for (_, mut conn) in self.webrtc_connectors {
            conn.task.abort();
            let _ = (&mut conn.task).await;
        }
        for (_, mut conn) in self.tcp_connectors {
            conn.task.abort();
            let _ = (&mut conn.task).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECV_WAIT: Duration = Duration::from_secs(5);
    /// Windows reports these for one datagram: `WSAEMSGSIZE`, `WSAENETRESET`,
    /// `WSAECONNRESET`.
    #[cfg(windows)]
    const WSAEMSGSIZE: i32 = 10040;
    #[cfg(windows)]
    const WSAENETRESET: i32 = 10052;
    #[cfg(windows)]
    const WSAECONNRESET: i32 = 10054;
    /// Half of the 100 ms pause after a receive error (`settings::udp_retry_delay`).
    #[cfg(windows)]
    const HALF_RETRY_PAUSE: Duration = Duration::from_millis(50);

    async fn recv_bounded(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        tokio::time::timeout(RECV_WAIT, socket.recv_from(buf))
            .await
            .expect("no datagram or error arrived in time")
    }

    #[tokio::test]
    async fn an_oversized_datagram_does_not_stop_the_next_receive() {
        let receiver = bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let to = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; cover::UDP_DATAGRAM_CAP + 1];
        sender
            .send_to(&[0xAB; cover::UDP_DATAGRAM_CAP + 100], to)
            .await
            .unwrap();
        sender.send_to(b"small", to).await.unwrap();
        let first = recv_bounded(&receiver, &mut buf).await;
        #[cfg(windows)]
        assert_eq!(
            first.unwrap_err().raw_os_error(),
            Some(WSAEMSGSIZE),
            "Windows fails the receive of an oversized datagram"
        );
        #[cfg(not(windows))]
        assert_eq!(first.unwrap().0, buf.len(), "cut to the buffer");
        let (len, _) = recv_bounded(&receiver, &mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"small");
    }

    #[tokio::test]
    async fn an_unreachable_port_does_not_stop_the_next_receive() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = receiver.local_addr().unwrap();
        let closed = {
            let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            gone.local_addr().unwrap()
        };
        receiver.send_to(b"nobody", closed).await.unwrap();
        let mut buf = [0u8; cover::UDP_DATAGRAM_CAP + 1];
        #[cfg(windows)]
        {
            let err = recv_bounded(&receiver, &mut buf).await.unwrap_err();
            assert!(
                matches!(err.raw_os_error(), Some(WSAECONNRESET | WSAENETRESET)),
                "unexpected error: {err}"
            );
        }
        let third = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        third.send_to(b"after", to).await.unwrap();
        let (len, _) = recv_bounded(&receiver, &mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"after");
    }

    /// One oversized datagram must not delay the answer to the next request.
    /// The peer pauses 100 ms after a receive error, so a request that follows
    /// an oversized datagram waits for it. With the pause at every round, none
    /// is answered in half of it.
    #[cfg(windows)]
    #[tokio::test]
    async fn an_oversized_datagram_does_not_delay_the_peers_answer() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _events, job) = MeshService::start(MeshServiceConfig::new(
            dir.path().join("peer"),
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let to = handle.local_addr();
        let noise = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut durations = Vec::new();
        for round in 0..5u8 {
            // A fresh address each round: the peer answers a greeting once per address.
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let greeting = cover::greeting(&[round + 1; 8], "mesh.normacore.dev").unwrap();
            noise
                .send_to(&[0xAB; cover::UDP_DATAGRAM_CAP + 100], to)
                .await
                .unwrap();
            let started = std::time::Instant::now();
            client.send_to(&greeting[..], to).await.unwrap();
            let mut buf = [0u8; cover::UDP_DATAGRAM_CAP + 1];
            let (len, from) = recv_bounded(&client, &mut buf).await.unwrap();
            assert_eq!((len, from), (cover::GREETING_LEN, to));
            durations.push(started.elapsed());
        }
        handle.shutdown().await;
        job.await.unwrap();
        assert!(
            durations.iter().any(|d| *d < HALF_RETRY_PAUSE),
            "every answer waited for the receive pause: {durations:?}"
        );
    }

    #[tokio::test]
    async fn an_unspecified_ipv6_listener_serves_both_families() {
        let listener = bind_udp("[::]:0".parse().unwrap()).unwrap();
        let local = listener.local_addr().unwrap();
        for ip in ["127.0.0.1", "::1"] {
            let Ok(client) = UdpSocket::bind(SocketAddr::new(ip.parse().unwrap(), 0)).await else {
                continue; // This machine has no IPv6.
            };
            let to = SocketAddr::new(ip.parse().unwrap(), local.port());
            assert!(crate::socket_reaches(local, to));
            client.send_to(b"hi", to).await.unwrap();
            let mut buf = [0; 8];
            let (len, from) = listener.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"hi");
            assert_eq!(canonicalize_socket_addr(from), client.local_addr().unwrap());
        }
    }

    #[test]
    fn relays_must_be_reachable_from_the_listener() {
        let (v4, v6) = ("192.0.2.1:1".to_string(), "[2001:db8::1]:1".to_string());
        let accepts = |listen: &str, relay: &String| {
            MeshServiceConfig::new("", listen.parse().unwrap())
                .set_relays(std::slice::from_ref(relay), &[])
                .is_ok()
        };
        assert!(accepts("[::]:0", &v4) && accepts("[::]:0", &v6));
        assert!(accepts("0.0.0.0:0", &v4) && !accepts("0.0.0.0:0", &v6));
        assert!(!accepts("[::1]:0", &v4) && accepts("[::1]:0", &v6));
    }

    #[tokio::test]
    async fn unknown_id_does_not_create_enrollment_or_peer_state() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let id = test_contact().node_id;
        assert!(
            svc.register_target_address(MeshAddress::new(id), 10)
                .is_err()
        );
        assert!(svc.outbound_enrolls.is_empty());
        assert!(svc.peers.is_empty());
    }

    #[tokio::test]
    async fn a_silent_peer_is_offered_one_new_handshake_before_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let public_key = SigningSeed::generate().unwrap().public_key().unwrap();
        let id = public_key.node_id();
        cfg.peers.push(PeerConfig {
            public_key,
            name: None,
            direct_addr: None,
        });
        let (_, _, svc) = MeshService::prepare(cfg).await.unwrap();
        let mut peer = svc.peers.into_iter().find(|p| p.peer_id == id).unwrap();
        let wait = Liveness::redial().as_millis() as u64;
        let timeout = Liveness::peer_timeout().as_millis() as u64;
        assert!(Liveness::keepalive().as_millis() as u64 + wait < timeout);

        peer.heard(1_000);
        assert!(!peer.redial_due(1_000 + timeout));
        // Pings start, and enough of them go unanswered for long enough.
        for ping in 0..Liveness::min_pings() {
            assert!(!peer.redial_due(3_000 + wait));
            peer.pinged(3_000 + u64::from(ping) * Liveness::retry_ms());
        }
        assert!(!peer.redial_due(3_000 + wait - 1));
        assert!(peer.redial_due(3_000 + wait));
        // A peer that enrolls again while it is silent has restarted: no
        // need to wait. An enrollment from before the silence says nothing.
        let from: SocketAddr = "203.0.113.4:41305".parse().unwrap();
        let path = EncodedPath::from_sockets(&[1; 16], 1, from, from, &[]).unwrap();
        peer.enroll_bootstrap_path = Some((path, 2_999));
        assert!(!peer.redial_due(3_000 + wait - 1));
        peer.enroll_bootstrap_path = Some((path, 3_000 + wait / 2));
        assert!(peer.redial_due(3_000 + wait / 2));
        assert_eq!(peer.enrolled_since(3_000), Some(path));
        // That handshake is an extra one, because an enrollment is not
        // authenticated: the one over a relay follows after the usual wait
        // if the peer stays silent.
        peer.redialed_enrolled_ms = Some(3_000 + wait / 2);
        assert!(!peer.redial_due(3_000 + wait));
        assert!(!peer.redial_due(3_000 + wait / 2 + wait - 1));
        assert!(peer.redial_due(3_000 + wait / 2 + wait));
        // Reconnecting our own stalled TCP relay gives the remote peer a fresh
        // redial window without extending the hard session timeout.
        peer.tcp_reconnected_ms = Some(3_000 + wait / 2 + 500);
        assert!(!peer.redial_due(3_000 + wait / 2 + wait));
        assert!(peer.redial_due(3_000 + wait / 2 + 500 + wait));
        assert!(peer.timed_out(2_000, timeout, 3_000 + timeout));
        // Each only once, until the peer is heard again.
        peer.redialed = true;
        assert!(!peer.redial_due(3_000 + 4 * wait));
        peer.heard(20_000);
        assert!(peer.tcp_reconnected_ms.is_none());
        assert!(!peer.redialed && peer.redialed_enrolled_ms.is_none());
        assert!(!peer.redial_due(20_000 + timeout));
    }

    #[tokio::test]
    async fn direct_upgrade_targets_use_encrypted_hints_and_static_direct_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let public_key = SigningSeed::generate().unwrap().public_key().unwrap();
        let id = public_key.node_id();
        let static_addr: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        cfg.peers.push(PeerConfig {
            public_key,
            name: None,
            direct_addr: Some(static_addr),
        });
        let (_, _, svc) = MeshService::prepare(cfg).await.unwrap();
        let mut peer = svc.peers.into_iter().find(|p| p.peer_id == id).unwrap();
        let hinted_lan: SocketAddr = "192.168.1.5:41000".parse().unwrap();
        let hinted_wan: SocketAddr = "203.0.113.4:38674".parse().unwrap();
        peer.lan_candidates = vec![hinted_lan, hinted_wan];
        assert_eq!(
            peer.direct_upgrade_targets(),
            [hinted_lan, hinted_wan, static_addr]
        );
    }

    #[tokio::test]
    async fn a_tcp_relay_dial_waits_for_the_udp_relays_to_answer() {
        let relay: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let (udp, tcp) = (
            RelayEndpointKey {
                addr: relay,
                is_tcp: false,
            },
            RelayEndpointKey {
                addr: relay,
                is_tcp: true,
            },
        );
        let grace = settings::TcpRelay::dial_grace().as_millis() as u64;
        // (a UDP relay answers this node, the UDP answer arrives, dial time)
        for (udp_works, answer, dial_at) in [
            (true, Some(true), 140),
            (true, Some(false), 140),
            (true, None, 140),
            (true, None, 140 + grace),
            (false, None, 140),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
            cfg.relays.push(relay);
            cfg.tcp_relays.push(relay);
            let public_key = SigningSeed::generate().unwrap().public_key().unwrap();
            let id = public_key.node_id();
            cfg.peers.push(PeerConfig {
                public_key,
                name: None,
                direct_addr: None,
            });
            let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
            let idx = svc.peer_by_id[&id];
            if udp_works {
                svc.relay_rtt_ms.insert(udp, 20);
            }
            svc.discovery_retries.entry((udp, id)).or_default().last_ms = Some(100);

            // The UDP lookup ran before the other side registered.
            assert!(!svc.peers[idx].relay_answered(udp, false, 100));
            assert!(svc.peers[idx].relay_answered(tcp, true, 140));
            svc.ask_udp_relays_again(id);
            assert_eq!(svc.discovery_retries[&(udp, id)].last_ms, None);
            svc.peers[idx].upsert_candidate(tcp, CircuitId([7; 16]), 140);
            // A second offer does not start the wait again.
            assert!(!svc.peers[idx].relay_answered(tcp, true, 141));

            if let Some(offered) = answer {
                assert!(!svc.peers[idx].relay_answered(udp, offered, 180));
                if offered {
                    svc.peers[idx].upsert_candidate(udp, CircuitId([8; 16]), 180);
                }
            }
            let path = svc.select_connect_path(idx, dial_at);
            let over_tcp = path.map(|p| p.decode().unwrap().socket_id == svc.tcp_socket_id);
            let want = match (udp_works, answer) {
                (true, Some(true)) => Some(false),
                (true, None) if dial_at < 140 + grace => None,
                _ => Some(true),
            };
            assert_eq!(over_tcp, want, "{udp_works} {answer:?} {dial_at}");
        }
    }

    #[tokio::test]
    async fn a_first_contact_over_a_tcp_relay_waits_for_the_udp_relays() {
        let relay: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let key = |is_tcp| RelayEndpointKey {
            addr: relay,
            is_tcp,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.relays.push(relay);
        cfg.tcp_relays.push(relay);
        let contact = test_contact();
        let id = contact.node_id;
        cfg.peer_addresses = vec![contact.with_direct_addrs(["127.0.0.1:9".parse().unwrap()])];
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        svc.relay_rtt_ms.insert(key(false), 20);

        let enroll = svc.outbound_enrolls.get_mut(&id).unwrap();
        assert!(enroll.tcp_wait.answered(key(true), true, false, 140));
        enroll.candidates.push(DiscoveredCandidate {
            relay: key(true),
            circuit_id: CircuitId([7; 16]),
            last_seen_ms: 140,
            failures: 0,
        });
        // (the turn, the time, whether the attempt is made)
        let grace = settings::TcpRelay::dial_grace().as_millis() as u64;
        for (turn, now, made) in [
            (1, 141, false),        // the TCP relay's turn waits
            (0, 142, true),         // the direct address does not
            (1, 140 + grace, true), // nor does TCP once the wait is over
        ] {
            let enroll = svc.outbound_enrolls.get_mut(&id).unwrap();
            (enroll.attempt_step, enroll.last_probe_ms) = (turn, 0);
            svc.drive_outbound_enrolls(now).await;
            let step = svc.outbound_enrolls[&id].attempt_step;
            assert_eq!(step == turn + 1, made, "{turn} {now}");
        }
        // A UDP relay that answers without the peer ends the wait.
        let enroll = svc.outbound_enrolls.get_mut(&id).unwrap();
        enroll.tcp_wait = TcpDialWait::default();
        assert!(enroll.tcp_wait.answered(key(true), true, false, 140));
        assert!(!enroll.tcp_wait.answered(key(false), false, false, 150));
        (enroll.attempt_step, enroll.last_probe_ms) = (1, 0);
        svc.drive_outbound_enrolls(151).await;
        assert_eq!(svc.outbound_enrolls[&id].attempt_step, 2);
    }

    #[test]
    fn only_unanswered_active_tcp_relays_need_probes() {
        let health = TcpHealth::default();
        let mut hello = [0; RELAY_HELLO_SIZE];
        relay_hello_encode(&NodeId([1; 48]), &[2; 16], &mut hello);
        let mut buf = [0; UDP_CAP];
        let mut probe = [0; ENROLL_HELLO_SIZE];
        enroll_probe_encode(&[4; 16], &NodeId([1; 48]), &NodeId([2; 48]), &mut probe);
        let len = relay_forward_wrap(&CircuitId([3; 16]), &probe, &mut buf).unwrap();
        let forward = &buf[..len];

        for _ in 0..10 {
            health.sending(&hello);
            assert_eq!(health.tick(), HealthAction::Wait);
        }
        for _ in 0..10 {
            health.received(forward);
            assert_eq!(health.tick(), HealthAction::Wait);
        }
        assert_eq!(health.tick(), HealthAction::Probe);
        health.received(&hello);
        for _ in 0..10 {
            assert_eq!(health.tick(), HealthAction::Wait);
        }
        for action in [
            HealthAction::Wait,
            HealthAction::Probe,
            HealthAction::Probe,
            HealthAction::Reconnect,
        ] {
            health.sending(forward);
            assert_eq!(health.tick(), action);
        }
    }

    #[tokio::test]
    async fn stalled_observer_orders_closes_without_blocking_commands() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.relays.push("127.0.0.1:1".parse().unwrap());
        let (handle, _events, mut service) = MeshService::prepare(cfg).await.unwrap();
        let (tx, mut observer) = mpsc::channel(1);
        service.peer_tx = Some(tx);
        let id = handle.local_node_id();
        for code in [Some(1), Some(2), None] {
            service.observe_close(id, code);
        }
        assert_eq!(service.pending_peer.len(), 2);
        let task = tokio::spawn(service.run_loop());
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(handle.peer_status(id).await.is_none());
            for code in [Some(1), Some(2), None] {
                assert_eq!(
                    observer.recv().await,
                    Some(PeerEvent::Closed {
                        peer_id: id,
                        peer_code: code
                    })
                );
            }
            handle.shutdown().await;
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn observer_overflow_ends_an_ordered_prefix_without_stopping_service() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let (handle, _events, mut service) = MeshService::prepare(cfg).await.unwrap();
        let (tx, mut observer) = mpsc::channel(1);
        service.peer_tx = Some(tx);
        let id = handle.local_node_id();
        let limit = settings::peer_event_capacity();
        for n in 0..limit + 3 {
            service.observe_close(id, Some(n as u8));
        }
        assert_eq!(service.pending_peer.len(), limit);
        let task = tokio::spawn(service.run_loop());
        tokio::time::timeout(Duration::from_secs(2), async {
            for n in 0..=limit {
                assert!(matches!(observer.recv().await, Some(PeerEvent::Closed { peer_code: Some(code), .. }) if code == n as u8));
            }
            assert!(observer.recv().await.is_none());
            assert!(handle.all_statuses().await.is_empty());
            handle.shutdown().await;
            task.await.unwrap();
        }).await.unwrap();
    }

    #[tokio::test]
    async fn stalled_observer_does_not_stop_a_second_peer() {
        let dir = tempfile::tempdir().unwrap();
        let config =
            |name| MeshServiceConfig::new(dir.path().join(name), "127.0.0.1:0".parse().unwrap());
        let (first, mut first_events, first_job) =
            MeshService::start(config("first")).await.unwrap();
        let (second, mut second_events, second_job) =
            MeshService::start(config("second")).await.unwrap();
        let cfg = config("hub");
        let (hub, mut events, mut service) = MeshService::prepare(cfg).await.unwrap();
        let (tx, mut observer) = mpsc::channel(1);
        service.peer_tx = Some(tx);
        let job = tokio::spawn(service.run_loop());
        let address = hub
            .private_address(false)
            .await
            .unwrap()
            .with_direct_addrs([hub.local_addr()]);
        tokio::time::timeout(Duration::from_secs(8), async {
            for (peer, source) in [(&first, &mut first_events), (&second, &mut second_events)] {
                peer.connect_address(address.clone()).await.unwrap();
                assert!(matches!(source.recv().await, Some(MeshEvent::PeerConnected { .. })));
                assert!(matches!(events.recv().await, Some(MeshEvent::PeerConnected { peer_id, .. }) if peer_id == peer.local_node_id()));
            }
            assert_eq!(observer.capacity(), 0);
            for (peer, value) in [(&second, 2), (&first, 1)] {
                peer.send_message(hub.local_node_id(), vec![value]).await.unwrap();
                assert!(matches!(events.recv().await, Some(MeshEvent::MessageReceived { peer_id, payload, .. }) if peer_id == peer.local_node_id() && payload == [value]));
            }
            for peer in [&first, &second] {
                assert!(matches!(observer.recv().await, Some(PeerEvent::Active(status)) if status.peer_id == peer.local_node_id()));
            }
        }).await.expect("both peers must deliver while the observer is stalled");
        for (peer, task) in [(first, first_job), (second, second_job), (hub, job)] {
            peer.shutdown().await;
            task.await.unwrap();
        }
    }

    #[test]
    fn lifecycle_backlog_keeps_the_last_session_boundary_of_each_peer() {
        let route = |port| TransportKind::Direct(([127, 0, 0, 1], port).into());
        let connected = |peer_id, port| MeshEvent::PeerConnected {
            peer_id,
            transport: route(port),
        };
        let migrated = |peer_id, port| MeshEvent::PeerMigrated {
            peer_id,
            transport: route(port),
        };
        let closed = |peer_id, reason| MeshEvent::PeerClosed { peer_id, reason };
        let (a, b, c) = (NodeId([1; 48]), NodeId([2; 48]), NodeId([3; 48]));
        let mut backlog = LifecycleBacklog::default();
        for round in 0..1000 {
            backlog.push(migrated(b, round));
            backlog.push(closed(a, round as u8));
            backlog.push(connected(a, round));
            backlog.push(migrated(a, round + 1));
            backlog.push(connected(c, round));
            backlog.push(closed(c, 9));
            backlog.push(MeshEvent::MessageReceived {
                peer_id: a,
                payload: vec![1],
                record_order: None,
            });
        }
        assert_eq!((backlog.order.len(), backlog.peers.len()), (3, 3));
        assert_eq!(backlog.pop(), Some(migrated(b, 999)));
        assert_eq!(backlog.pop(), Some(closed(a, 231)));
        // Another cycle while the previous one is only half delivered.
        backlog.push(closed(a, 4));
        backlog.push(connected(a, 5));
        for event in [closed(a, 4), connected(a, 5), closed(c, 9)] {
            assert_eq!(backlog.pop(), Some(event));
        }
        assert!(backlog.is_empty() && backlog.peers.is_empty());
        assert_eq!(backlog.pop(), None);
    }

    #[tokio::test]
    async fn stalled_event_queue_does_not_stop_other_peers() {
        let dir = tempfile::tempdir().unwrap();
        let config =
            |name| MeshServiceConfig::new(dir.path().join(name), "127.0.0.1:0".parse().unwrap());
        let (first, mut first_events, first_job) =
            MeshService::start(config("first")).await.unwrap();
        let (second, mut second_events, second_job) =
            MeshService::start(config("second")).await.unwrap();
        let (hub, mut events, mut service) = MeshService::prepare(config("hub")).await.unwrap();
        let filler = MeshEvent::MessageReceived {
            peer_id: hub.local_node_id(),
            payload: vec![0],
            record_order: None,
        };
        for _ in 0..events.max_capacity() {
            service.emit_event(filler.clone());
        }
        let job = tokio::spawn(service.run_loop());
        let address = hub
            .private_address(false)
            .await
            .unwrap()
            .with_direct_addrs([hub.local_addr()]);
        let hub_id = hub.local_node_id();
        // Either side can finish the handshake first. Commands still work here.
        let connected = async |peer: &MeshHandle| {
            while hub
                .peer_status(peer.local_node_id())
                .await
                .is_none_or(|status| !status.connected)
            {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            // The hub's queue stays full throughout, so both connections and
            // the first peer's reconnection depend on continued packet intake.
            for (peer, source) in [(&first, &mut first_events), (&second, &mut second_events)] {
                peer.connect_address(address.clone()).await.unwrap();
                assert!(matches!(
                    source.recv().await,
                    Some(MeshEvent::PeerConnected { .. })
                ));
                connected(peer).await;
            }
            first.close_peer(hub_id, 3).await.unwrap();
            while !matches!(
                first_events.recv().await.unwrap(),
                MeshEvent::PeerConnected { .. }
            ) {}
            connected(&first).await;
            assert_eq!(events.capacity(), 0);
            for _ in 0..events.max_capacity() {
                assert_eq!(events.recv().await, Some(filler.clone()));
            }
            let (a, b) = (first.local_node_id(), second.local_node_id());
            let mut seen: HashMap<NodeId, Vec<Option<u8>>> = HashMap::new();
            while seen.values().map(Vec::len).sum::<usize>() < 3 {
                match events.recv().await.unwrap() {
                    MeshEvent::PeerConnected { peer_id, .. } => {
                        seen.entry(peer_id).or_default().push(None)
                    }
                    MeshEvent::PeerClosed { peer_id, reason } => {
                        seen.entry(peer_id).or_default().push(Some(reason))
                    }
                    MeshEvent::PeerMigrated { .. } => {}
                    event => panic!("unexpected {event:?}"),
                }
            }
            assert_eq!(
                seen,
                HashMap::from([(a, vec![Some(3), None]), (b, vec![None])])
            );
            first.send_message(hub_id, vec![5]).await.unwrap();
            loop {
                match events.recv().await.unwrap() {
                    MeshEvent::MessageReceived {
                        peer_id, payload, ..
                    } => {
                        assert_eq!((peer_id, payload), (a, vec![5]));
                        break;
                    }
                    MeshEvent::PeerMigrated { .. } => {}
                    event => panic!("unexpected {event:?}"),
                }
            }
        })
        .await
        .expect("peers must connect while the event queue is stalled");
        for (peer, task) in [(first, first_job), (second, second_job), (hub, job)] {
            peer.shutdown().await;
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn stalled_events_preserve_lifecycle_and_command_progress() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let (handle, mut events, mut service) = MeshService::prepare(cfg).await.unwrap();
        let peer_id = handle.local_node_id();
        let data = MeshEvent::MessageReceived {
            peer_id,
            payload: vec![1],
            record_order: None,
        };
        let close = MeshEvent::PeerClosed { peer_id, reason: 7 };
        for _ in 0..=events.max_capacity() {
            service.emit_event(data.clone());
        }
        assert!(service.lifecycle.is_empty());
        service.emit_event(close.clone());
        // A later message cannot take the free place ahead of the close.
        assert_eq!(events.recv().await, Some(data.clone()));
        service.emit_event(MeshEvent::MessageReceived {
            peer_id,
            payload: vec![2],
            record_order: None,
        });
        assert_eq!(events.capacity(), 1);
        let task = tokio::spawn(service.run_loop());
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(handle.peer_status(peer_id).await.is_none());
            assert!(handle.send_message(peer_id, vec![1]).await.is_err());
            for _ in 1..events.max_capacity() {
                assert_eq!(events.recv().await, Some(data.clone()));
            }
            assert_eq!(events.recv().await, Some(close));
            handle.shutdown().await;
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_joins_connectors_with_a_pending_lifecycle_event() {
        let dir = tempfile::tempdir().unwrap();
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.tcp_relays.push(addr);
        let (handle, events, mut service) = MeshService::prepare(cfg).await.unwrap();
        let task = service.tcp_connectors[&addr].task.abort_handle();
        let peer_id = handle.local_node_id();
        for _ in 0..=events.max_capacity() {
            service.emit_event(MeshEvent::PeerClosed { peer_id, reason: 0 });
        }
        assert!(!service.lifecycle.is_empty());
        tokio::time::timeout(Duration::from_secs(2), async {
            let (_socket, _) = relay.accept().await.unwrap();
            let run = async {
                service.run_loop().await;
                assert!(task.is_finished(), "connector outlived service shutdown");
            };
            tokio::join!(run, handle.shutdown());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn idle_registration_retries_only_unanswered_relays_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let lost = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answered = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cfg.relays = vec![lost.local_addr().unwrap(), answered.local_addr().unwrap()];
        let (_, _, mut service) = MeshService::prepare(cfg).await.unwrap();
        service.maybe_refresh_discovery(0).await;
        assert_eq!(service.pending_queries.len(), 2);
        let addr = answered.local_addr().unwrap();
        let nonce = service
            .pending_queries
            .keys()
            .find(|(ep, _)| ep.addr == addr)
            .unwrap()
            .1;
        let msg = crate::RelayPeers {
            nonce,
            self_circuit: CircuitId([1; 16]),
            self_token: None,
            self_addr: addr,
            peer_id: NodeId::ZERO,
            candidates: vec![],
        };
        let mut out = [0; UDP_CAP];
        let n = crate::relay_peers_encode(&msg, &mut out).unwrap();
        service
            .handle_relay_packet(addr, None, &out[..n], RelayDatagramKind::Peers)
            .await;
        service.maybe_refresh_discovery(399).await;
        assert_eq!(service.pending_queries.len(), 1);
        service.maybe_refresh_discovery(400).await;
        service.maybe_refresh_discovery(800).await;
        let pending = &service.pending_queries;
        assert_eq!(pending.len(), 2);
        assert!(
            pending
                .keys()
                .all(|(ep, _)| ep.addr == lost.local_addr().unwrap())
        );
        assert!(pending.values().any(|q| q.sent_at_ms == 400));
    }

    #[tokio::test]
    async fn adding_a_relay_only_queries_the_new_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        cfg.relays.push(first_addr);
        cfg.peer_addresses.push(test_contact());
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        svc.maybe_refresh_discovery(0).await;
        let original = *svc.pending_queries.keys().next().unwrap();
        svc.known_relays.push(second_addr);
        svc.send_relay_hellos(1).await;
        svc.send_relay_hellos(2).await;
        assert_eq!(svc.pending_queries.len(), 2);
        assert!(svc.pending_queries.contains_key(&original));
        assert!(
            svc.pending_queries
                .keys()
                .any(|(ep, _)| ep.addr == second_addr)
        );
    }

    #[tokio::test]
    async fn pending_capacity_does_not_spend_a_skipped_relays_retry() {
        let dir = tempfile::tempdir().unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let addr = relay.local_addr().unwrap();
        cfg.relays.push(addr);
        let address = test_contact();
        let target = address.node_id;
        cfg.peer_addresses.push(address);
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let ep = RelayEndpointKey {
            addr,
            is_tcp: false,
        };
        svc.maybe_refresh_discovery(0).await;
        assert_eq!(svc.pending_queries.len(), 1);
        svc.pending_queries.clear();
        for n in 0..settings::Discovery::max_pending_queries() {
            svc.pending_queries.insert(
                (ep, (n as u128).to_be_bytes()),
                PendingRelayQuery {
                    target_peer_id: target,
                    sent_at_ms: 0,
                    bound: false,
                },
            );
        }
        svc.maybe_refresh_discovery(400).await;
        assert!(svc.pending_queries.values().all(|q| q.sent_at_ms == 0));
        svc.pending_queries.remove(&(ep, [0; 16]));
        svc.maybe_refresh_discovery(800).await;
        assert_eq!(
            svc.pending_queries.len(),
            settings::Discovery::max_pending_queries()
        );
        assert!(svc.pending_queries.values().any(|q| q.sent_at_ms == 800));
        svc.known_relays.clear();
        svc.send_relay_hellos(801).await;
        assert!(svc.pending_queries.is_empty() && svc.discovery_retries.is_empty());
    }

    #[tokio::test]
    async fn discovery_backoff_and_nonce_matching() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        cfg.relays.push(addr);
        let address = test_contact();
        let target = address.node_id;
        cfg.peer_addresses.push(address);
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        for now in [0, 400, 800] {
            svc.maybe_refresh_discovery(now).await;
        }
        svc.send_relay_hellos(801).await;
        assert_eq!(svc.pending_queries.len(), 2);
        let &(ep, nonce) = svc.pending_queries.keys().next().unwrap();
        let mut msg = crate::RelayPeers {
            nonce,
            self_circuit: CircuitId([1; 16]),
            self_token: None,
            self_addr: addr,
            peer_id: NodeId::ZERO,
            candidates: vec![],
        };
        for peer_id in [NodeId::ZERO, target] {
            msg.peer_id = peer_id;
            let mut out = [0; UDP_CAP];
            let n = crate::relay_peers_encode(&msg, &mut out).unwrap();
            assert_eq!(relay_peers_nonce(&out[..n]), Some(nonce));
            assert_eq!(relay_peers_nonce(&out[..n - 1]), None);
            svc.handle_relay_packet(addr, None, &out[..n], RelayDatagramKind::Peers)
                .await;
            assert_eq!(
                svc.pending_queries.contains_key(&(ep, nonce)),
                peer_id != target
            );
        }
    }

    #[tokio::test]
    async fn dns_rotation_replaces_peers_and_connectors_without_losing_pinned_relays() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.set_relays(
            &["one.test:60".into(), "127.0.0.1:61".into()],
            &["two.test:62".into()],
        )
        .unwrap();
        let address = test_contact();
        let target = address.node_id;
        cfg.peer_addresses.push(
            MeshAddress::parse(&format!(
                "{}?direct=node.test:63&relay=peer.test:64",
                address.to_uri()
            ))
            .unwrap(),
        );
        let (_handle, _events, mut s) = MeshService::prepare(cfg).await.unwrap();
        let addr = |p| SocketAddr::from(([127, 0, 0, 1], p));
        let pool: Vec<_> = (1..=20)
            .map(|i| SocketAddr::from(([127, 0, 0, i], 64)))
            .collect();
        s.dns.apply(
            [
                ("one.test:60".into(), vec![addr(60)]),
                ("two.test:62".into(), vec![addr(62)]),
                ("node.test:63".into(), vec![addr(63)]),
                ("peer.test:64".into(), pool.clone()),
            ]
            .into(),
        );
        s.apply_dns();
        assert_eq!(s.known_relays, [addr(61), addr(60)]);
        assert_eq!(s.peer_hosts[&target].1.udp, pool);
        assert_eq!(s.peer_hosts[&target].1.direct, [addr(63)]);
        assert!(s.tcp_connectors.contains_key(&addr(62)));
        let old = s.tcp_connectors[&addr(62)].task.abort_handle();
        let changed = SocketAddr::from(([127, 0, 0, 2], 62));
        let new_udp = SocketAddr::from(([127, 0, 0, 2], 60));
        s.dns.apply(
            [
                ("two.test:62".into(), vec![changed]),
                ("one.test:60".into(), vec![new_udp]),
            ]
            .into(),
        );
        s.apply_dns();
        assert_eq!(s.known_relays, [addr(61), new_udp]);
        assert!(s.tcp_connectors.contains_key(&changed));
        assert!(!s.tcp_connectors.contains_key(&addr(62)));
        tokio::task::yield_now().await;
        assert!(old.is_finished());
        let shared = s.build_local_address(true);
        assert_eq!(shared.hosts.udp, ["one.test:60"]);
        assert_eq!(shared.relays, [addr(61)]);
        for c in s.tcp_connectors.values() {
            c.task.abort();
        }
    }

    #[test]
    fn discovery_respects_the_pong_budget_and_confirmation_pair() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1111));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2222));
        let active = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[1; 16]).unwrap();
        let direct = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[]).unwrap();
        let relay = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[2; 16]).unwrap();
        let mut tracker = PathMeasurements {
            supported: Some(true),
            next_ms: Liveness::path_sample_interval_ms(),
            ..Default::default()
        };
        tracker.candidates_changed();
        assert_eq!(tracker.next_ms, 0);
        assert_eq!(tracker.next_alternate(active, &[direct], 1), Some(direct));
        let mut responder = PathMeasurements::default();
        for start in [0, 70 + Liveness::path_confirm_interval_ms()] {
            tracker.next_ms = start + Liveness::path_sample_interval_ms();
            tracker.round = Some(PathRound {
                active: PathSample {
                    path: active,
                    sent_ms: start,
                    nonce: [1; 16],
                    rtt_ms: None,
                },
                alternate: PathSample {
                    path: direct,
                    sent_ms: start,
                    nonce: [2; 16],
                    rtt_ms: None,
                },
            });
            assert!(responder.allow_pong(start + 1));
            assert!(responder.allow_pong(start + 35));
            assert_eq!(tracker.on_echo(&direct, &[2; 16], start + 2), None);
            tracker.candidates_changed();
            assert_eq!(tracker.next_ms, start + Liveness::path_sample_interval_ms());
            let winner = tracker.on_echo(&active, &[1; 16], start + 70);
            assert_eq!(winner, (start > 0).then_some(direct));
            // A relay answer arriving just after the pair must not trigger
            // an early second pair or consume the next relay's turn.
            tracker.candidates_changed();
            assert_eq!(
                tracker.next_ms,
                start + 70 + Liveness::path_confirm_interval_ms()
            );
            assert_eq!(
                tracker.next_alternate(active, &[direct, relay], 1),
                Some(if start == 0 { direct } else { relay })
            );
        }
    }

    #[test]
    fn direct_and_relay_probes_rotate_independently() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1111));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2222));
        let path =
            |label: &[u8]| EncodedPath::from_sockets(&[1; 16], 1, local, peer, label).unwrap();
        let active = path(&[42; 16]);
        let direct = path(&[]);
        let mut paths = vec![direct];
        paths.extend((1..=16).map(|id| path(&[id; 16])));
        let mut tracker = PathMeasurements::default();
        for relay in &paths[1..] {
            assert_eq!(tracker.next_alternate(active, &paths, 1), Some(direct));
            assert_eq!(tracker.next_alternate(active, &paths, 1), Some(*relay));
        }
        tracker.confirming = Some((active, direct));
        assert_eq!(
            tracker.next_alternate(active, &paths[1..], 0),
            Some(paths[1])
        );
        assert!(tracker.confirming.is_none());
        assert_eq!(tracker.next_alternate(active, &[], 0), None);
    }

    #[test]
    fn path_switch_requires_two_complete_same_path_comparisons() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1111));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2222));
        let active = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[]).unwrap();
        let other = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[2; 16]).unwrap();
        let round = |sent_ms| PathRound {
            active: PathSample {
                path: active,
                sent_ms,
                nonce: [1; 16],
                rtt_ms: None,
            },
            alternate: PathSample {
                path: other,
                sent_ms,
                nonce: [2; 16],
                rtt_ms: None,
            },
        };
        let mut tracker = PathMeasurements::default();
        for start in [0, 300, 600, 900] {
            tracker.round = Some(round(start));
            assert_eq!(tracker.on_echo(&other, &[1; 16], start + 1), None);
            assert_eq!(tracker.on_echo(&active, &[2; 16], start + 2), None);
            let delay = if start == 300 { 59 } else { 10 };
            assert_eq!(tracker.on_echo(&other, &[2; 16], start + delay), None);
            let winner = tracker.on_echo(&active, &[1; 16], start + 60);
            assert_eq!(winner, (start == 900).then_some(other));
        }
        tracker.round = Some(round(1200));
        assert_eq!(
            tracker.on_echo(&active, &[1; 16], 1200 + Liveness::path_sample_timeout_ms()),
            None
        );
        assert!(tracker.round.as_ref().unwrap().active.rtt_ms.is_none());
    }

    #[test]
    fn samples_lost_before_a_path_first_answers_are_not_held_against_it() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1111));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2222));
        let direct = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[]).unwrap();
        let relay = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[2; 16]).unwrap();
        let sample = |path, rtt_ms| PathSample {
            path,
            nonce: [0; 16],
            sent_ms: 0,
            rtt_ms,
        };
        let mut tracker = PathMeasurements::default();
        // The hole is not punched yet: three samples on the direct path are lost.
        for _ in 0..3 {
            assert!(
                tracker.observe(&sample(direct, None)) > Liveness::path_sample_timeout_ms() as u32
            );
            assert_eq!(tracker.observe(&sample(relay, Some(40))), 40);
        }
        // Its first answer is scored by its round trip alone, so it wins
        // against the relay and does not lose to it afterwards.
        let first = tracker.observe(&sample(direct, Some(2)));
        assert_eq!(first, 2);
        assert!(crate::quality::wins(40, first) && !crate::quality::wins(first, 40));
        // A loss after that counts, and an answer no longer clears it.
        let lost = tracker.observe(&sample(direct, None));
        let after = tracker.observe(&sample(direct, Some(2)));
        assert!(
            lost > Liveness::path_sample_timeout_ms() as u32 && after > 2,
            "{lost} {after}"
        );
        assert_eq!(tracker.answered.len(), 2);
        // Losses in a row stay counted too, however many: a path that
        // loses half of its packets has such rows again and again, and its
        // record must grow until the relay wins.
        let mut lossy = PathMeasurements::default();
        lossy.observe(&sample(direct, Some(2)));
        for round in 0..12 {
            // An answer, then three lost in a row.
            lossy.observe(&sample(direct, (round % 4 == 0).then_some(2)));
        }
        let settled = lossy.observe(&sample(direct, Some(2)));
        assert!(crate::quality::wins(settled, 40), "{settled}");
        // A path that the session had to leave as silent was down. When it
        // answers again, that row is taken back and what was lost before
        // it stays.
        let mut expected = tracker.loss.iter().find(|r| r.0 == direct).unwrap().1;
        tracker.observe(&sample(direct, None));
        tracker.went_silent(&direct);
        tracker.observe(&sample(direct, None));
        expected.observe(true);
        let back = tracker.observe(&sample(direct, Some(2)));
        assert!(back > 2 && back == expected.score_ms(2), "{back}");
        // Only once: the next lost sample counts.
        tracker.observe(&sample(direct, None));
        assert!(tracker.observe(&sample(direct, Some(2))) > back);
        // It is the same when the path went silent before any sample was
        // lost on it.
        tracker.went_silent(&relay);
        tracker.observe(&sample(relay, None));
        assert_eq!(tracker.observe(&sample(relay, Some(40))), 40);
        // So is a loss on a path the session then moves to: the other side found
        // it working again. A path that answered last keeps its record.
        tracker.observe(&sample(relay, None));
        tracker.moved_to(&relay);
        assert_eq!(tracker.observe(&sample(relay, Some(40))), 40);
        let before = tracker.observe(&sample(direct, Some(2)));
        tracker.moved_to(&direct);
        let after = tracker.observe(&sample(direct, Some(2)));
        assert!(
            before > 2 && after > 2 && after <= before,
            "{before} {after}"
        );
    }

    #[test]
    fn a_stalled_tcp_relay_is_a_last_resort_for_a_doubling_time() {
        let (first, longest) = (TcpRelay::standby_first_ms(), TcpRelay::standby_longest_ms());
        let mut standby = Standby::default();
        assert_eq!(standby.observe(0, 1_000), None);
        assert!(!standby.holds(1_000));
        // A stall starts it. The same count again changes nothing.
        assert_eq!(standby.observe(1, 1_000), Some(first));
        assert_eq!(standby.observe(1, 2_000), None);
        assert!(standby.holds(1_000 + first - 1) && !standby.holds(1_000 + first));
        // A stall within as long again after the standby doubles it.
        let mut now = 1_000 + 2 * first - 1;
        let mut expected = first;
        for stalls in 2..12 {
            expected = (expected * 2).min(longest);
            assert_eq!(standby.observe(stalls, now), Some(expected));
            now += 2 * expected - 1;
        }
        assert_eq!(expected, longest);
        // A relay that then worked for as long as it stood by starts over.
        assert_eq!(standby.observe(12, now + 1), Some(first));
    }

    #[test]
    fn loss_can_outweigh_latency_in_either_direction() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1111));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2222));
        let direct = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[]).unwrap();
        let relay = EncodedPath::from_sockets(&[1; 16], 1, local, peer, &[2; 16]).unwrap();
        for (active, alternate) in [(direct, relay), (relay, direct)] {
            let round = |sent_ms| PathRound {
                active: PathSample {
                    path: active,
                    nonce: [1; 16],
                    sent_ms,
                    rtt_ms: None,
                },
                alternate: PathSample {
                    path: alternate,
                    nonce: [2; 16],
                    sent_ms,
                    rtt_ms: None,
                },
            };
            let mut tracker = PathMeasurements::default();
            for start in [0, 300] {
                tracker.round = Some(round(start));
                assert_eq!(tracker.on_echo(&active, &[1; 16], start + 10), None);
                assert_eq!(tracker.on_echo(&alternate, &[2; 16], start + 10), None);
            }
            // One missed active echo. That round favors a reliable 20 ms
            // path over an intermittently lossy 10 ms path, and so does the
            // clean round after it: two in a row decide.
            tracker.round = Some(round(600));
            tracker.on_echo(&alternate, &[2; 16], 620);
            assert_eq!(tracker.expire_round(3600), None);
            assert_eq!(tracker.confirming, Some((active, alternate)));
            tracker.round = Some(round(3600));
            tracker.on_echo(&active, &[1; 16], 3610);
            assert_eq!(tracker.on_echo(&alternate, &[2; 16], 3620), Some(alternate));
            assert_eq!(tracker.chosen, Some(alternate));
            // So do two rounds in a row that the active path loses, with
            // no clean round at all.
            let mut lossy = PathMeasurements {
                round: Some(round(0)),
                ..Default::default()
            };
            lossy.on_echo(&active, &[1; 16], 10);
            lossy.on_echo(&alternate, &[2; 16], 20);
            let mut winner = None;
            for start in [300, 3300] {
                assert_eq!(winner, None);
                lossy.round = Some(round(start));
                lossy.on_echo(&alternate, &[2; 16], start + 20);
                winner = lossy.expire_round(start + 3000);
            }
            assert_eq!(winner, Some(alternate));
            // A round in which neither answers, or only the active path,
            // decides nothing.
            lossy.round = Some(round(6300));
            assert_eq!(lossy.expire_round(9300), None);
            assert_eq!(lossy.confirming, None);

            // The other side moves the session to the alternate while this
            // side still prices the active path lower. This side then
            // prices the two as equal and does not move the session back.
            let mut follower = PathMeasurements {
                round: Some(round(0)),
                ..Default::default()
            };
            follower.on_echo(&active, &[1; 16], 10);
            follower.on_echo(&alternate, &[2; 16], 20);
            let (before_active, before_alternate) = (
                follower.price(&active).unwrap(),
                follower.price(&alternate).unwrap(),
            );
            assert!(before_active < before_alternate);
            follower.peer_moved(&active, &alternate);
            let (left, reached) = (
                follower.price(&active).unwrap(),
                follower.price(&alternate).unwrap(),
            );
            assert_eq!(left, reached);
            assert!(!crate::quality::wins(reached, left));
            // The other way, to the path it already prices lower, changes
            // nothing.
            follower.peer_moved(&alternate, &active);
            assert_eq!(follower.price(&active), Some(left));
            assert_eq!(follower.price(&alternate), Some(reached));
        }
    }

    #[test]
    fn relay_reported_direct_addr_blocks_loopback_link_local_and_private_from_wan() {
        let wan_relay: SocketAddr = "203.0.113.10:47620".parse().unwrap();
        let lan_relay: SocketAddr = "172.28.0.10:47620".parse().unwrap();
        let lo_relay: SocketAddr = "127.0.0.1:47620".parse().unwrap();

        // Global WAN relay reporting a global WAN peer IP -> kept.
        let global_peer: SocketAddr = "198.51.100.77:51820".parse().unwrap();
        assert_eq!(
            sanitize_relay_reported_direct_addr(global_peer, wan_relay),
            global_peer
        );

        // Global WAN relay reporting loopback, link-local (IMDS), or RFC1918 -> stripped to 0.0.0.0:0.
        for bogus in [
            "127.0.0.1:9000",
            "169.254.169.254:80",
            "10.0.0.5:51820",
            "192.168.1.20:51820",
            "100.64.0.9:51820",
        ] {
            let sanitized = sanitize_relay_reported_direct_addr(bogus.parse().unwrap(), wan_relay);
            assert!(
                sanitized.ip().is_unspecified() && sanitized.port() == 0,
                "expected {bogus} from WAN relay to be stripped, got {sanitized}"
            );
        }

        // Private/sim relay (`172.28.0.10`) allows private WAN NAT gateway (`172.28.0.2`),
        // but STILL rejects loopback and link-local!
        let sim_nat: SocketAddr = "172.28.0.2:41234".parse().unwrap();
        assert_eq!(
            sanitize_relay_reported_direct_addr(sim_nat, lan_relay),
            sim_nat
        );
        assert!(
            sanitize_relay_reported_direct_addr("127.0.0.1:8080".parse().unwrap(), lan_relay)
                .ip()
                .is_unspecified()
        );
        assert!(
            sanitize_relay_reported_direct_addr("169.254.169.254:80".parse().unwrap(), lo_relay)
                .ip()
                .is_unspecified()
        );
        assert!(
            sanitize_relay_reported_direct_addr("[fe80::1]:51820".parse().unwrap(), lo_relay)
                .ip()
                .is_unspecified()
        );

        // WAN peer Hints: LAN field allows RFC1918 for Tier-0 same-LAN upgrade,
        // while Relay field rejects RFC1918/loopback/link-local when peer route is global WAN!
        let wan_route = Some("198.51.100.77".parse::<IpAddr>().unwrap());
        assert!(is_valid_hint_addr(
            "192.168.1.50:51820".parse().unwrap(),
            false
        ));
        assert!(!is_valid_hint_addr(
            "127.0.0.1:51820".parse().unwrap(),
            false
        ));
        assert!(!is_valid_hint_addr(
            "169.254.1.1:51820".parse().unwrap(),
            true
        ));
        assert!(!is_valid_relay_hint_addr(
            "10.0.0.99:47620".parse().unwrap(),
            wan_route
        ));
        assert!(is_valid_relay_hint_addr(
            "203.0.113.55:47620".parse().unwrap(),
            wan_route
        ));
        // Unknown route (`None`) fails closed to requiring a global WAN relay IP.
        assert!(!is_valid_relay_hint_addr(
            "10.0.0.99:47620".parse().unwrap(),
            None
        ));
        assert!(!is_valid_relay_hint_addr(
            "127.0.0.1:47620".parse().unwrap(),
            None
        ));
        assert!(is_valid_relay_hint_addr(
            "203.0.113.55:47620".parse().unwrap(),
            None
        ));
    }

    fn test_contact() -> MeshAddress {
        let pk = SigningSeed::generate().unwrap().public_key().unwrap();
        MeshAddress::new(pk.node_id()).with_invite(InviteSecret::from_contact(Contact::new(pk)))
    }

    fn test_cookie(
        svc: &MeshService,
        target: NodeId,
        path: &EncodedPath,
    ) -> [u8; ENROLL_HELLO_SIZE] {
        let mut probe = [0; ENROLL_HELLO_SIZE];
        let mut cookie = [0; ENROLL_HELLO_SIZE];
        enroll_probe_encode(
            &svc.outbound_enrolls[&target].nonce,
            &svc.hub.local_node_id(),
            &target,
            &mut probe,
        );
        EnrollCookieBox::new()
            .unwrap()
            .issue_cookie(&probe, &target, path, 100, &mut cookie)
            .unwrap();
        cookie
    }

    #[tokio::test]
    async fn sealed_enrollment_retries_after_inconsistent_fragments() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let sender = SigningSeed::derive_from_root(&[7; 32])
            .public_key()
            .unwrap();
        let target = svc.hub.local_node_id();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let path = svc.encode_path(socket.local_addr().unwrap(), &[]).unwrap();
        let mut probe = [0; ENROLL_HELLO_SIZE];
        let mut cookie = [0; ENROLL_HELLO_SIZE];
        let nonce = [4; sys::MESH_ENROLL_NONCE_SIZE];
        enroll_probe_encode(&nonce, &sender.node_id(), &target, &mut probe);
        svc.enroll_cookies
            .issue_cookie(&probe, &target, &path, 100, &mut cookie)
            .unwrap();
        let packets = svc
            .contact_key
            .introduction(&cookie, &nonce, &sender)
            .unwrap();
        let mut mixed = svc
            .contact_key
            .introduction(&cookie, &nonce, &sender)
            .unwrap();
        // Both sets have valid fragment tags. Only a consistent set can open.
        mixed[0] = packets[0];
        for packet in &mixed {
            svc.handle_enroll_packet(packet, &path, EnrollDatagramKind::Push, 101)
                .await;
        }
        assert!(svc.inbound_enrolls.is_empty());
        assert!(svc.peers.is_empty());
        for packet in packets.iter().rev() {
            svc.handle_enroll_packet(packet, &path, EnrollDatagramKind::Push, 102)
                .await;
        }
        assert_eq!(svc.peers.len(), 1);
        assert!(svc.peers[0].peer_pk == sender);
        assert!(!svc.peers[0].durable_committed);
    }

    #[tokio::test]
    async fn enrollment_retries_after_invalid_cookie_and_full_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.max_peers = 1;
        cfg.peers.push(PeerConfig {
            public_key: SigningSeed::generate().unwrap().public_key().unwrap(),
            name: None,
            direct_addr: None,
        });
        let addr = test_contact();
        let id = addr.node_id;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = socket.local_addr().unwrap();
        cfg.peer_addresses = vec![addr.with_direct_addrs([remote])];
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let path = svc.encode_path(remote, &[]).unwrap();
        let cookie = test_cookie(&svc, id, &path);
        svc.handle_enroll_packet(&cookie, &path, EnrollDatagramKind::Cookie, 100)
            .await;
        assert!(!svc.peer_by_id.contains_key(&id));
        let sealed = svc.outbound_enrolls[&id].sealed.clone().unwrap();
        svc.remove_peer_slot(0);
        svc.handle_enroll_packet(
            &[0; ENROLL_HELLO_SIZE],
            &path,
            EnrollDatagramKind::Cookie,
            101,
        )
        .await;
        assert!(svc.peers.is_empty());
        svc.handle_enroll_packet(&cookie, &path, EnrollDatagramKind::Cookie, 102)
            .await;
        assert!(svc.peer_by_id.contains_key(&id));
        assert!(!svc.peers[0].durable_committed);
        assert!(svc.outbound_enrolls[&id].sealed.as_ref().unwrap() == &sealed);
        svc.remove_peer_slot(0);
        assert!(svc.outbound_enrolls.contains_key(&id));
        assert!(
            svc.register_target_address(MeshAddress::new(id), 103)
                .is_err()
        );
    }

    #[tokio::test]
    async fn simultaneous_sealed_introductions_keep_the_dial_through_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = relay.local_addr().unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct = remote.local_addr().unwrap();
        let sender = SigningSeed::generate().unwrap().public_key().unwrap();
        let id = sender.node_id();
        let contact = InviteSecret::from_contact(Contact::new(sender));
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.peer_addresses.push(
            MeshAddress::new(id)
                .with_name("home")
                .with_invite(contact.clone())
                .with_direct_addrs([direct])
                .with_tcp_relays([tcp]),
        );
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let connector = svc.tcp_connectors[&tcp].task.id();
        let path = svc.encode_path(direct, &[]).unwrap();
        let local = svc.hub.local_node_id();

        // The other side's sealed introduction finishes before our own cookie arrives.
        let nonce = [4; sys::MESH_ENROLL_NONCE_SIZE];
        let mut probe = [0; ENROLL_HELLO_SIZE];
        let mut cookie = [0; ENROLL_HELLO_SIZE];
        enroll_probe_encode(&nonce, &id, &local, &mut probe);
        svc.enroll_cookies
            .issue_cookie(&probe, &local, &path, 100, &mut cookie)
            .unwrap();
        for part in svc
            .contact_key
            .introduction(&cookie, &nonce, &sender)
            .unwrap()
        {
            svc.handle_enroll_packet(&part, &path, EnrollDatagramKind::Push, 101)
                .await;
        }
        assert!(svc.peer_by_id.contains_key(&id));
        let reply = test_cookie(&svc, id, &path);
        svc.handle_enroll_packet(&reply, &path, EnrollDatagramKind::Cookie, 102)
            .await;
        assert_eq!(svc.peers.len(), 1);
        assert!(svc.outbound_enrolls[&id].sealed.is_some());

        let now = settings::Enroll::provisional_peer_ttl_ms() + 103;
        svc.reap_expired_provisional_peers(now);
        assert!(svc.peers.is_empty());
        let dial = &svc.outbound_enrolls[&id];
        assert_eq!(dial.name.as_deref(), Some("home"));
        assert_eq!(dial.direct_addrs, [direct]);
        assert_eq!(dial.extra_tcp_relays, [tcp]);
        assert!(dial.invite.as_ref().unwrap().as_bytes() == contact.as_bytes());
        assert_eq!(svc.tcp_connectors[&tcp].task.id(), connector);

        let retry = test_cookie(&svc, id, &path);
        svc.handle_enroll_packet(&retry, &path, EnrollDatagramKind::Cookie, now)
            .await;
        assert!(svc.peers[svc.peer_by_id[&id]].peer_pk == sender);
        assert_eq!(svc.tcp_connectors[&tcp].task.id(), connector);
    }

    #[tokio::test]
    async fn failed_peer_save_restores_the_dial_and_reuses_its_connector() {
        let dir = tempfile::tempdir().unwrap();
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = relay.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct = socket.local_addr().unwrap();
        let target = SigningSeed::generate().unwrap().public_key().unwrap();
        let id = target.node_id();
        let invite = InviteSecret::from_contact(Contact::new(target));
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.peer_addresses.push(
            MeshAddress::new(id)
                .with_direct_addrs([direct])
                .with_tcp_relays([tcp])
                .with_invite(invite.clone()),
        );
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let connector = svc.tcp_connectors[&tcp].task.id();
        let path = svc.encode_path(direct, &[]).unwrap();
        let destination = dir.path().join("peers").join(format!("{id}.contact"));
        // A directory at the destination makes publication fail even as root.
        std::fs::create_dir(&destination).unwrap();
        let mut previous = None;
        for attempt in 0..2 {
            let nonce = svc.outbound_enrolls[&id].nonce;
            assert_ne!(previous, Some(nonce));
            previous = Some(nonce);
            let cookie = test_cookie(&svc, id, &path);
            svc.handle_enroll_packet(&cookie, &path, EnrollDatagramKind::Cookie, 100)
                .await;
            let idx = svc.peer_by_id[&id];
            assert!(!svc.peers[idx].durable_committed);
            let result = svc.commit_peer_if_provisional(idx, &path, 101).await;
            if attempt == 0 {
                assert!(result.is_err());
                svc.remove_peer_slot(idx);
                let retry = &svc.outbound_enrolls[&id];
                assert_eq!(retry.direct_addrs, [direct]);
                assert_eq!(retry.extra_tcp_relays, [tcp]);
                assert!(retry.invite.as_ref().unwrap().as_bytes() == invite.as_bytes());
                std::fs::remove_dir(&destination).unwrap();
            } else {
                result.unwrap();
                assert!(svc.peers[idx].durable_committed);
                assert!(svc.outbound_enrolls.is_empty());
                assert!(destination.is_file());
            }
            assert_eq!(svc.tcp_connectors[&tcp].task.id(), connector);
        }
    }

    #[tokio::test]
    async fn duplicate_relay_challenge_preserves_the_first_rtt() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        cfg.relays = vec![addr];
        cfg.discovery_fast_interval = Duration::from_millis(settings::Discovery::query_ttl_ms());
        cfg.discovery_keepalive_interval = Duration::from_secs(30);
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        svc.maybe_refresh_discovery(0).await;
        let (ep, nonce) = *svc.pending_queries.keys().next().unwrap();
        let mut state = crate::RelayState::new(4, 4, 64, 1, 0).unwrap();
        let path = svc.encode_path(addr, &[]).unwrap();
        let mut hello = [0; RELAY_HELLO_SIZE];
        relay_hello_encode(&svc.hub.local_node_id(), &nonce, &mut hello);
        let mut buf = [0; UDP_CAP];
        let (n, _) = state.receive(&hello, &path, &mut buf, 1).unwrap();
        svc.handle_relay_packet(addr, None, &buf[..n], RelayDatagramKind::Challenge)
            .await;
        let first = svc.relay_rtt_ms[&ep];
        svc.clock.advance_by_ms(1000);
        svc.handle_relay_packet(addr, None, &buf[..n], RelayDatagramKind::Challenge)
            .await;
        assert_eq!(svc.relay_rtt_ms[&ep], first);
    }

    #[tokio::test]
    async fn idle_retry_survives_query_expiry_and_stops_on_relay_removal() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cfg.relays.push(relay.local_addr().unwrap());
        cfg.discovery_fast_interval = Duration::from_millis(settings::Discovery::query_ttl_ms());
        cfg.discovery_keepalive_interval = Duration::from_secs(30);
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        svc.maybe_refresh_discovery(0).await;
        let (ep, nonce) = *svc.pending_queries.keys().next().unwrap();
        svc.maybe_refresh_discovery(settings::Discovery::query_ttl_ms())
            .await;
        assert_eq!(svc.pending_queries.len(), 1);
        assert!(!svc.pending_queries.contains_key(&(ep, nonce)));
        svc.known_relays.clear();
        svc.send_relay_hellos(settings::Discovery::query_ttl_ms() + 1)
            .await;
        assert!(svc.pending_queries.is_empty());
    }

    #[tokio::test]
    async fn direct_hint_addrs_includes_observed_wan_and_suppresses_relay_only() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        // Even with 10 local LAN interfaces, relay-observed WAN addresses are never crowded out.
        svc.local_lan_addrs = (1..=10)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), 47620))
            .collect();
        let relay: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let wan: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        svc.observed_udp_addrs.insert(relay, wan);

        let hints = svc.direct_hint_addrs();
        assert_eq!(hints.len(), settings::Hints::max_direct());
        assert!(hints.contains(&wan), "expected WAN {wan} in {hints:?}");
        assert_eq!(hints[0], "10.0.0.1:47620".parse::<SocketAddr>().unwrap());

        // Relay-only peers never emit any direct hints.
        svc.config.relay_only = true;
        assert!(svc.direct_hint_addrs().is_empty());
    }

    async fn prepare_linked_pair(
        relay: SocketAddr,
    ) -> (
        tempfile::TempDir,
        tempfile::TempDir,
        MeshService,
        MeshService,
    ) {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let store1 = DurableStore::open(dir1.path()).unwrap();
        let store2 = DurableStore::open(dir2.path()).unwrap();
        let (_, pk1) = store1.load_or_generate_identity().unwrap();
        let (_, pk2) = store2.load_or_generate_identity().unwrap();
        drop(store1);
        drop(store2);

        let mut cfg1 = MeshServiceConfig::new(dir1.path(), "127.0.0.1:0".parse().unwrap());
        cfg1.relays.push(relay);
        cfg1.peers.push(PeerConfig {
            name: Some("peer-2".into()),
            public_key: pk2,
            direct_addr: None,
        });
        let mut cfg2 = MeshServiceConfig::new(dir2.path(), "127.0.0.1:0".parse().unwrap());
        cfg2.relays.push(relay);
        cfg2.peers.push(PeerConfig {
            name: Some("peer-1".into()),
            public_key: pk1,
            direct_addr: None,
        });
        let (_, _, svc1) = MeshService::prepare(cfg1).await.unwrap();
        let (_, _, svc2) = MeshService::prepare(cfg2).await.unwrap();
        if svc1.hub.link_is_a(0).unwrap() {
            (dir1, dir2, svc1, svc2)
        } else {
            (dir2, dir1, svc2, svc1)
        }
    }

    #[tokio::test]
    async fn peers_replaces_in_flight_handshake_when_circuit_expires() {
        let relay: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let relay_ep = RelayEndpointKey {
            addr: relay,
            is_tcp: false,
        };
        let (_dir_a, _dir_b, mut svc_a, mut svc_b) = prepare_linked_pair(relay).await;
        let now = svc_a.now_ms();
        let old_cid = CircuitId([0x11; 16]);
        let new_cid = CircuitId([0x22; 16]);
        let peer_b_id = svc_a.peers[0].peer_id;
        svc_a.peers[0].upsert_candidate(relay_ep, old_cid, now);

        svc_a.drive_connects_and_upgrades(now).await;
        assert_eq!(
            svc_a.peers[0].pending_attempt_relay,
            Some((relay_ep, old_cid))
        );
        assert!(svc_a.hub.link_probing_started_ms(0).unwrap().is_some());

        // Advance side A past PROBING into MESH_LINK_HANDSHAKE via side B's COOKIE.
        let mut tx = [0u8; UDP_CAP];
        let (probe_len, probe_path) = svc_a.hub.poll_to(0, &mut tx, now).unwrap().unwrap();
        let mut pt = [0u8; RECORD_MAX_PLAINTEXT];
        let mut cookie = [0u8; 160];
        let b_in_path = svc_b
            .encode_path_with_transport(relay, &[0x33; 16], false)
            .unwrap();
        let b_out = svc_b
            .hub
            .receive(&tx[..probe_len], &b_in_path, &mut pt, &mut cookie, now)
            .unwrap();
        assert!(b_out.reply_len > 0);
        let mut a_reply = [0u8; 160];
        svc_a
            .hub
            .receive(
                &cookie[..b_out.reply_len],
                &probe_path,
                &mut pt,
                &mut a_reply,
                now,
            )
            .unwrap();
        assert!(
            svc_a.hub.link_probing_started_ms(0).unwrap().is_none(),
            "side A must be in MESH_LINK_HANDSHAKE after COOKIE"
        );
        assert!(!svc_a.hub.connect_due(0, now).unwrap());

        // Relay reports that old_cid is gone and peer-b now has new_cid.
        let nonce = [0x44; 16];
        svc_a.pending_queries.insert(
            (relay_ep, nonce),
            PendingRelayQuery {
                target_peer_id: peer_b_id,
                sent_at_ms: now,
                bound: true,
            },
        );
        let msg = crate::RelayPeers {
            nonce,
            self_circuit: CircuitId([0x33; 16]),
            self_token: None,
            self_addr: "203.0.113.10:40000".parse().unwrap(),
            peer_id: peer_b_id,
            candidates: vec![crate::RelayCandidate {
                circuit_id: new_cid,
            }],
        };
        let mut encoded = [0u8; UDP_CAP];
        let n = crate::relay_peers_encode(&msg, &mut encoded).unwrap();
        svc_a
            .handle_relay_packet(relay, None, &encoded[..n], RelayDatagramKind::Peers)
            .await;

        assert_eq!(svc_a.peers[0].candidates.len(), 1);
        assert_eq!(svc_a.peers[0].candidates[0].circuit_id, new_cid);
        assert_eq!(
            svc_a.peers[0].pending_attempt_relay,
            Some((relay_ep, new_cid))
        );
        assert!(
            svc_a.hub.link_probing_started_ms(0).unwrap().is_some(),
            "doomed handshake on expired circuit must be replaced immediately"
        );
    }

    #[tokio::test]
    async fn silent_connected_peer_keeps_fast_discovery_and_resets_failover_on_wan_move() {
        let relay: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let (_dir_a, _dir_b, mut svc_a, mut svc_b) = prepare_linked_pair(relay).await;
        let now = svc_a.now_ms();
        let peer_b_id = svc_a.peers[0].peer_id;
        let direct_a = svc_a
            .encode_path("203.0.113.20:50000".parse().unwrap(), &[])
            .unwrap();
        let direct_b = svc_b
            .encode_path("203.0.113.10:50000".parse().unwrap(), &[])
            .unwrap();
        svc_a.hub.connect(0, 1, &direct_a, now).unwrap();

        let mut tx = [0u8; UDP_CAP];
        let mut pt = [0u8; RECORD_MAX_PLAINTEXT];
        let mut reply = [0u8; 160];
        let mut reply2 = [0u8; 160];
        for _ in 0..32 {
            while let Ok(Some((n, _))) = svc_a.hub.poll_to(0, &mut tx, now) {
                let out = svc_b
                    .hub
                    .receive(&tx[..n], &direct_b, &mut pt, &mut reply, now)
                    .unwrap();
                if out.reply_len > 0 {
                    let _ = svc_a.hub.receive(
                        &reply[..out.reply_len],
                        &direct_a,
                        &mut pt,
                        &mut reply2,
                        now,
                    );
                }
            }
            while let Ok(Some((n, _))) = svc_b.hub.poll_to(0, &mut tx, now) {
                let out = svc_a
                    .hub
                    .receive(&tx[..n], &direct_a, &mut pt, &mut reply, now)
                    .unwrap();
                if out.reply_len > 0 {
                    let _ = svc_b.hub.receive(
                        &reply[..out.reply_len],
                        &direct_b,
                        &mut pt,
                        &mut reply2,
                        now,
                    );
                }
            }
            if svc_a.hub.link_is_connected(0).unwrap() && svc_b.hub.link_is_connected(0).unwrap() {
                break;
            }
        }
        assert!(svc_a.hub.link_is_connected(0).unwrap());

        // Mark peer silent and verify discovery does not back off past fast_interval.
        for ping in 0..Liveness::min_pings() {
            svc_a.peers[0].pinged(now + u64::from(ping) * Liveness::retry_ms());
        }
        svc_a.peers[0].last_failover_ms = now;
        svc_a
            .observed_udp_addrs
            .insert(relay, "203.0.113.4:50000".parse().unwrap());
        let fast = svc_a.config.discovery_fast_interval.as_millis() as u64;
        svc_a.send_relay_hellos(now).await;
        assert_eq!(svc_a.pending_queries.len(), 1);
        svc_a.send_relay_hellos(now + fast).await;
        assert_eq!(svc_a.pending_queries.len(), 2);
        svc_a.send_relay_hellos(now + 2 * fast).await;
        assert_eq!(
            svc_a.pending_queries.len(),
            3,
            "silent connected peer must keep fast relay discovery instead of backing off"
        );

        // When the relay reports a new WAN address, failover resets and redial gets a grace window.
        let nonce = *svc_a.pending_queries.keys().next().map(|(_, n)| n).unwrap();
        let msg = crate::RelayPeers {
            nonce,
            self_circuit: CircuitId([0x55; 16]),
            self_token: None,
            self_addr: "203.0.113.5:50000".parse().unwrap(),
            peer_id: peer_b_id,
            candidates: vec![crate::RelayCandidate {
                circuit_id: CircuitId([0x66; 16]),
            }],
        };
        let mut encoded = [0u8; UDP_CAP];
        let n = crate::relay_peers_encode(&msg, &mut encoded).unwrap();
        svc_a
            .handle_relay_packet(relay, None, &encoded[..n], RelayDatagramKind::Peers)
            .await;

        assert_eq!(
            svc_a.observed_udp_addrs[&relay],
            "203.0.113.5:50000".parse().unwrap()
        );
        assert!(svc_a.peers[0].tcp_reconnected_ms.is_some());
        assert_eq!(svc_a.peers[0].last_failover_ms, 0);
    }

    #[tokio::test]
    async fn speculative_redial_aborts_on_live_session_traffic_and_preserves_session() {
        let relay: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let (_dir_a, _dir_b, mut svc_a, mut svc_b) = prepare_linked_pair(relay).await;
        let now = svc_a.now_ms();
        let addr_a = svc_a.socket.local_addr().unwrap();
        let addr_b = svc_b.socket.local_addr().unwrap();
        let direct_a = svc_a.encode_path(addr_b, &[]).unwrap();
        let direct_b = svc_b.encode_path(addr_a, &[]).unwrap();

        // Establish initial session S1 between A (initiator) and B (responder).
        svc_a.hub.connect(0, 1, &direct_a, now).unwrap();
        let mut tx = [0u8; UDP_CAP];
        let mut pt = [0u8; RECORD_MAX_PLAINTEXT];
        let mut reply = [0u8; 160];
        let mut reply2 = [0u8; 160];
        for _ in 0..32 {
            while let Ok(Some((n, _))) = svc_a.hub.poll_to(0, &mut tx, now) {
                let out = svc_b
                    .hub
                    .receive(&tx[..n], &direct_b, &mut pt, &mut reply, now)
                    .unwrap();
                if out.reply_len > 0 {
                    let _ = svc_a.hub.receive(
                        &reply[..out.reply_len],
                        &direct_a,
                        &mut pt,
                        &mut reply2,
                        now,
                    );
                }
            }
            while let Ok(Some((n, _))) = svc_b.hub.poll_to(0, &mut tx, now) {
                let out = svc_a
                    .hub
                    .receive(&tx[..n], &direct_a, &mut pt, &mut reply, now)
                    .unwrap();
                if out.reply_len > 0 {
                    let _ = svc_b.hub.receive(
                        &reply[..out.reply_len],
                        &direct_b,
                        &mut pt,
                        &mut reply2,
                        now,
                    );
                }
            }
            if svc_a.hub.link_is_connected(0).unwrap() && svc_b.hub.link_is_connected(0).unwrap() {
                break;
            }
        }
        assert!(svc_a.hub.link_is_connected(0).unwrap());
        assert!(svc_b.hub.link_is_connected(0).unwrap());
        let orig_sid_a =
            svc_a.hub.links[0].session.slot[svc_a.hub.links[0].session.current as usize].sid;

        // 1. Speculative silent-peer redial aborts immediately when B answers on S1
        //    (even via a PathSample echo, which returns early before `heard`).
        for ping in 0..Liveness::min_pings() {
            svc_a.peers[0].pinged(now + u64::from(ping) * Liveness::retry_ms());
        }
        svc_a.redial_silent_peer(0, now + 6_000).await;
        assert!(svc_a.peers[0].speculative_redial);
        assert_ne!(svc_a.hub.links[0].phase, sys::MESH_LINK_PHASE_IDLE);

        let nonce = [0x42u8; 16];
        svc_a.peers[0].failover_nonce = Some(nonce);
        let pong_frame = crate::protobuf::PathSample {
            channel: CHANNEL_PATH_PONG.into(),
            nonce: &nonce,
        }
        .encode();
        let n = svc_b
            .hub
            .send_raw_data(0, &pong_frame, &mut tx, now + 6_100)
            .unwrap();
        svc_a
            .handle_session_packet(&tx[..n], &direct_a, None, now + 6_100)
            .await;

        assert!(
            !svc_a.peers[0].speculative_redial,
            "authenticated S1 PathPong must abort a pending speculative redial"
        );
        assert_eq!(svc_a.hub.links[0].phase, sys::MESH_LINK_PHASE_IDLE);
        let cur_sid_a =
            svc_a.hub.links[0].session.slot[svc_a.hub.links[0].session.current as usize].sid;
        assert_eq!(
            cur_sid_a, orig_sid_a,
            "live session S1 must not be replaced"
        );

        // 2. Even if PROBE -> COOKIE -> M1 arrives at a still-connected Side B first,
        //    Side B emits an authenticated S1 Hints packet on `in_path` BEFORE M2 so
        //    Side A aborts the speculative redial before sending M3.
        svc_a.peers[0].heard(now + 6_200);
        for ping in 0..Liveness::min_pings() {
            svc_a.peers[0].pinged(now + 7_000 + u64::from(ping) * Liveness::retry_ms());
        }
        svc_a.redial_silent_peer(0, now + 13_000).await;
        assert!(svc_a.peers[0].speculative_redial);

        // Drive PROBE -> COOKIE -> M1 directly into svc_b.handle_session_packet (skipping
        // svc_a's accompanying S1 ping to simulate packet loss of that first ping).
        let (probe_len, _) = svc_a
            .hub
            .poll_to(0, &mut tx, now + 13_000)
            .unwrap()
            .expect("PROBE");
        assert_eq!(
            unsafe { sys::mesh_datagram_kind(tx.as_ptr(), probe_len as u32) },
            sys::MESH_KIND_PROBE
        );
        let out_cookie = svc_b
            .hub
            .receive(
                &tx[..probe_len],
                &direct_b,
                &mut pt,
                &mut reply,
                now + 13_010,
            )
            .unwrap();
        assert!(out_cookie.reply_len > 0);
        svc_a
            .hub
            .receive(
                &reply[..out_cookie.reply_len],
                &direct_a,
                &mut pt,
                &mut reply2,
                now + 13_020,
            )
            .unwrap();
        // Drain any stale datagrams from svc_a's socket before feeding M1 to svc_b.
        let mut raw_udp = [0u8; crate::cover::UDP_DATAGRAM_CAP];
        while svc_a.socket.try_recv_from(&mut raw_udp).is_ok() {}
        // Feed all M1 fragments into svc_b.handle_session_packet; on the last fragment
        // svc_b sends an S1 Hints record to addr_a BEFORE polling M2.
        while let Ok(Some((m1_len, _))) = svc_a.hub.poll_to(0, &mut tx, now + 13_020) {
            svc_b
                .handle_session_packet(&tx[..m1_len], &direct_b, None, now + 13_030)
                .await;
        }
        // Receive the first datagram sent by svc_b on UDP (unwrapping cover) and feed it to svc_a.
        let mut first_inner = None;
        for _ in 0..8 {
            let Ok(Ok((n_udp, from))) = tokio::time::timeout(
                Duration::from_millis(200),
                svc_a.socket.recv_from(&mut raw_udp),
            )
            .await
            else {
                break;
            };
            let incoming = {
                let mut cover = svc_a.cover.lock().unwrap_or_else(|e| e.into_inner());
                cover.incoming(from, &raw_udp[..n_udp], now + 13_040)
            };
            if let crate::cover::Incoming::Packet(pkt) = incoming {
                first_inner = Some(pkt.to_vec());
                break;
            }
        }
        let first_pkt = first_inner.expect("Side B must emit an S1 Hints record before M2");
        assert_eq!(
            unsafe { sys::mesh_datagram_kind(first_pkt.as_ptr(), first_pkt.len() as u32) },
            4,
            "first packet from live Side B after M1 must be an S1 record (MESH_KIND_RECORD)"
        );
        svc_a
            .handle_session_packet(&first_pkt, &direct_a, None, now + 13_050)
            .await;
        assert!(
            !svc_a.peers[0].speculative_redial,
            "Side B's S1 Hints on M1 must abort Side A's speculative redial before M3"
        );
        assert_eq!(svc_a.hub.links[0].phase, sys::MESH_LINK_PHASE_IDLE);
        assert_eq!(
            svc_a.hub.links[0].session.slot[svc_a.hub.links[0].session.current as usize].sid,
            orig_sid_a
        );

        // 3. A real (non-speculative) rekey is NOT aborted by S1 traffic.
        let rekey_seq = svc_a
            .store
            .reserve_next_seq_async(svc_a.peers[0].peer_id)
            .await
            .unwrap();
        svc_a.peers[0].speculative_redial = false;
        svc_a
            .hub
            .connect(0, rekey_seq, &direct_a, now + 14_000)
            .unwrap();
        let n_s1 = svc_b
            .hub
            .send_raw_data(0, &pong_frame, &mut tx, now + 14_010)
            .unwrap();
        svc_a
            .handle_session_packet(&tx[..n_s1], &direct_a, None, now + 14_010)
            .await;
        assert_ne!(
            svc_a.hub.links[0].phase,
            sys::MESH_LINK_PHASE_IDLE,
            "non-speculative rekey must NOT be aborted by S1 traffic"
        );
    }

    #[tokio::test]
    async fn connect_hook_blocks_inbound_enroll_probe_and_push_by_public_id() {
        let dir = tempfile::tempdir().unwrap();
        let blocked_seed = SigningSeed::generate().unwrap();
        let blocked_pk = blocked_seed.public_key().unwrap();
        let blocked_id = blocked_pk.node_id();
        let allowed_seed = SigningSeed::generate().unwrap();
        let allowed_pk = allowed_seed.public_key().unwrap();
        let allowed_id = allowed_pk.node_id();

        let allow_blocked = Arc::new(AtomicBool::new(false));
        let allow_flag = Arc::clone(&allow_blocked);

        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.connect_hook = Some(Arc::new(move |pid| {
            pid != blocked_id || allow_flag.load(Ordering::SeqCst)
        }));
        let (_, _, mut svc) = MeshService::prepare(cfg).await.unwrap();
        let local_id = svc.hub.local_node_id();
        let path = svc
            .encode_path("127.0.0.1:41234".parse().unwrap(), &[])
            .unwrap();
        let nonce = [0x42u8; sys::MESH_ENROLL_NONCE_SIZE];

        // 1. Forbidden peer's EnrollProbe is dropped before issuing a cookie.
        let mut probe = [0u8; ENROLL_HELLO_SIZE];
        enroll_probe_encode(&nonce, &blocked_id, &local_id, &mut probe);
        // Issue a valid cookie beforehand to also test EnrollPush rejection directly.
        let mut pre_cookie = [0u8; ENROLL_HELLO_SIZE];
        svc.enroll_cookies
            .issue_cookie(&probe, &local_id, &path, 100, &mut pre_cookie)
            .unwrap();

        svc.handle_enroll_packet(&probe, &path, EnrollDatagramKind::Probe, 101)
            .await;
        assert!(svc.peers.is_empty());
        assert!(svc.inbound_enrolls.is_empty());

        // 2. Even with a valid cookie and invite secret, EnrollPush from a forbidden peer is dropped
        // before buffering or installing a provisional peer.
        let contact = Contact::new(svc.local_pk);
        let sealed = contact.seal(&blocked_pk, &nonce).unwrap();
        let pushes = introduction::pushes(
            &pre_cookie,
            &blocked_id,
            &local_id,
            &nonce,
            &sealed,
            svc.contact_key.as_bytes(),
        )
        .unwrap();
        for pkt in &pushes {
            svc.handle_enroll_packet(pkt, &path, EnrollDatagramKind::Push, 102)
                .await;
        }
        assert!(
            svc.inbound_enrolls.is_empty(),
            "forbidden EnrollPush must not allocate inbound_enrolls"
        );
        assert!(
            !svc.peer_by_id.contains_key(&blocked_id),
            "forbidden peer must not be installed"
        );

        // 3. Allowed peer succeeds cleanly with the same hook active.
        let mut allowed_probe = [0u8; ENROLL_HELLO_SIZE];
        enroll_probe_encode(&nonce, &allowed_id, &local_id, &mut allowed_probe);
        let mut allowed_cookie = [0u8; ENROLL_HELLO_SIZE];
        svc.enroll_cookies
            .issue_cookie(&allowed_probe, &local_id, &path, 103, &mut allowed_cookie)
            .unwrap();
        let allowed_sealed = contact.seal(&allowed_pk, &nonce).unwrap();
        let allowed_pushes = introduction::pushes(
            &allowed_cookie,
            &allowed_id,
            &local_id,
            &nonce,
            &allowed_sealed,
            svc.contact_key.as_bytes(),
        )
        .unwrap();
        for pkt in &allowed_pushes {
            svc.handle_enroll_packet(pkt, &path, EnrollDatagramKind::Push, 104)
                .await;
        }
        assert!(svc.peer_by_id.contains_key(&allowed_id));

        // 4. Re-allowing the previously blocked peer lets it enroll.
        allow_blocked.store(true, Ordering::SeqCst);
        for pkt in &pushes {
            svc.handle_enroll_packet(pkt, &path, EnrollDatagramKind::Push, 105)
                .await;
        }
        assert!(svc.peer_by_id.contains_key(&blocked_id));
    }

    #[tokio::test]
    async fn connect_hook_blocks_outbound_connect_and_already_paired_m1() {
        let relay: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let (_dir_a, _dir_b, mut svc_a, mut svc_b) = prepare_linked_pair(relay).await;
        let id_a = svc_a.hub.local_node_id();
        let id_b = svc_b.hub.local_node_id();
        let path_ab = svc_a.encode_path(svc_b.local_addr, &[]).unwrap();
        let path_ba = svc_b.encode_path(svc_a.local_addr, &[]).unwrap();

        // Outbound register_target_address is rejected when hook forbids the target.
        let target_addr = svc_b
            .build_local_address(false)
            .with_invite(svc_b.contact_key.clone());
        svc_a.config.connect_hook = Some(Arc::new(move |pid| pid != id_b));
        assert!(svc_a.register_target_address(target_addr, 10).is_err());

        // Auto-connect must not initiate a handshake to a forbidden peer.
        svc_a.peers[0].static_direct = Some(svc_b.local_addr);
        svc_a.drive_connects_and_upgrades(20).await;
        let mut out = [0u8; UDP_CAP];
        assert!(svc_a.hub.poll_to(0, &mut out, 20).unwrap().is_none());

        // Now allow on A, forbid A on B, and feed A's full M1 into B.
        svc_a.config.connect_hook = None;
        svc_b.config.connect_hook = Some(Arc::new(move |pid| pid != id_a));
        svc_a.hub.connect(0, 1, &path_ab, 30).unwrap();

        // Drive PROBE -> COOKIE -> M1 fragments from A into B.
        let (probe_len, _) = svc_a.hub.poll_to(0, &mut out, 30).unwrap().unwrap();
        let mut pt = [0u8; RECORD_MAX_PLAINTEXT];
        let mut reply = [0u8; 160];
        let outcome = svc_b
            .hub
            .receive(&out[..probe_len], &path_ba, &mut pt, &mut reply, 31)
            .unwrap();
        assert_eq!(outcome.reply_len, 160);
        let cookie = reply;
        svc_a
            .hub
            .receive(&cookie[..160], &path_ab, &mut pt, &mut reply, 32)
            .unwrap();

        let floor_before = svc_b.peers[0].persisted_floor;
        while let Some((n, _)) = svc_a.hub.poll_to(0, &mut out, 33).unwrap() {
            svc_b
                .handle_session_packet(&out[..n], &path_ba, None, 34)
                .await;
        }
        assert_eq!(svc_b.peers[0].persisted_floor, floor_before);
        assert!(
            svc_b.hub.poll_to(0, &mut out, 35).unwrap().is_none(),
            "forbidden peer's M1 must be aborted before queuing M2"
        );
        assert!(!svc_b.hub.link_is_connected(0).unwrap());
    }

    #[tokio::test]
    async fn disconnect_peer_breaks_enrolls_handshakes_and_live_sessions_idempotently() {
        // Part 1: state-machine checks for unknown peer, pending enrolls, and mid-handshake teardown.
        let relay: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let (_dir_a, _dir_b, mut svc_a, svc_b) = prepare_linked_pair(relay).await;
        let id_b = svc_b.hub.local_node_id();
        let unknown_id = NodeId([0x99u8; sys::MESH_ID_SIZE]);

        // Idempotent for an unknown peer.
        svc_a.disconnect_peer_all(unknown_id, 7, 10).await;

        // Pending outbound/inbound enrollments and mid-handshake state are all torn down.
        let path_ab = svc_a.encode_path(svc_b.local_addr, &[]).unwrap();
        svc_a.outbound_enrolls.insert(
            id_b,
            OutboundEnroll {
                sealed: None,
                target_id: id_b,
                name: None,
                invite: None,
                direct_addrs: vec![svc_b.local_addr],
                extra_relays: Vec::new(),
                extra_tcp_relays: Vec::new(),
                candidates: Vec::new(),
                tcp_wait: TcpDialWait::default(),
                nonce: [1u8; sys::MESH_ENROLL_NONCE_SIZE],
                last_probe_ms: 0,
                attempt_step: 0,
            },
        );
        svc_a.inbound_enrolls.push(InboundEnrollPartial {
            sender_id: id_b,
            nonce: [2u8; sys::MESH_ENROLL_NONCE_SIZE],
            have_part: [false; sys::MESH_INTRO_PARTS],
            buf: Box::new([0u8; sys::MESH_INTRO_SIZE]),
            created_ms: 10,
        });
        svc_a.hub.connect(0, 1, &path_ab, 10).unwrap();
        assert!(svc_a.hub.link_probing_started_ms(0).unwrap().is_some());

        svc_a.disconnect_peer_all(id_b, 9, 11).await;
        assert!(!svc_a.outbound_enrolls.contains_key(&id_b));
        assert!(svc_a.inbound_enrolls.is_empty());
        assert!(svc_a.hub.link_probing_started_ms(0).unwrap().is_none());
        let mut out = [0u8; UDP_CAP];
        assert!(svc_a.hub.poll_to(0, &mut out, 12).unwrap().is_none());
        assert_eq!(svc_a.peers[0].redial_after_ms, u64::MAX);
        // Ensure auto-connect does not redial after disconnect_peer.
        svc_a.peers[0].static_direct = Some(svc_b.local_addr);
        svc_a.drive_connects_and_upgrades(50_000).await;
        assert!(svc_a.hub.poll_to(0, &mut out, 50_000).unwrap().is_none());
        drop(svc_a);
        drop(svc_b);

        // Part 2: live loopback session broken via MeshHandle::disconnect_peer + runtime hook update.
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let cfg1 = MeshServiceConfig::new(dir1.path(), "127.0.0.1:0".parse().unwrap());
        let cfg2 = MeshServiceConfig::new(dir2.path(), "127.0.0.1:0".parse().unwrap());
        let (h1, mut ev1, t1) = MeshService::start(cfg1).await.unwrap();
        let (h2, mut ev2, t2) = MeshService::start(cfg2).await.unwrap();
        let id1 = h1.local_node_id();
        let id2 = h2.local_node_id();

        let mut addr2 = h2.private_address(false).await.unwrap();
        addr2.direct_addrs.push(h2.local_addr());
        h1.connect_address(addr2.clone()).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(MeshEvent::PeerConnected { peer_id, .. }) = ev1.recv().await
                    && peer_id == id2
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(MeshEvent::PeerConnected { peer_id, .. }) = ev2.recv().await
                    && peer_id == id1
                {
                    break;
                }
            }
        })
        .await
        .unwrap();

        // Forbid id1 on node 2 and break all connections with id1.
        h2.set_connect_hook(Some(Arc::new(move |pid| pid != id1)))
            .await
            .unwrap();
        h2.disconnect_peer(id1, 42).await.unwrap();

        // Both sides observe PeerClosed and node 2 reports disconnected.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(MeshEvent::PeerClosed { peer_id, .. }) = ev2.recv().await
                    && peer_id == id1
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(MeshEvent::PeerClosed { peer_id, reason }) = ev1.recv().await
                    && peer_id == id2
                {
                    assert_eq!(reason, 42);
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert!(!h2.peer_status(id1).await.unwrap().connected);

        h1.shutdown().await;
        h2.shutdown().await;
        t1.await.unwrap();
        t2.await.unwrap();
    }

    #[tokio::test]
    async fn add_community_relays_enforces_wan_scope_diversity_caps_and_preserves_seeds() {
        let dir = tempfile::tempdir().unwrap();
        let seed_udp: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let seed_tcp: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.relays = vec![seed_udp];
        cfg.tcp_relays = vec![seed_tcp];
        let (_handle, _events, mut svc) = MeshService::prepare(cfg).await.unwrap();

        // 1. Non-global / special / port-0 addresses are rejected by default.
        let rejected = svc.admit_community_relays(&[
            ("127.0.0.1:47621".parse().unwrap(), false),
            ("10.0.0.1:47620".parse().unwrap(), false),
            ("192.168.1.10:47620".parse().unwrap(), true),
            ("100.64.1.2:47620".parse().unwrap(), false),
            ("169.254.1.2:47620".parse().unwrap(), false),
            ("198.51.100.1:0".parse().unwrap(), false),
        ]);
        assert_eq!(rejected, 0);
        assert!(svc.community_udp_relays.is_empty());
        assert!(svc.community_tcp_relays.is_empty());

        // 2. Global WAN UDP relays enforce /24 diversity and max_community_udp_relays() == 4.
        let udp_added = svc.admit_community_relays(&[
            ("198.51.100.1:47620".parse().unwrap(), false),
            ("198.51.100.2:47620".parse().unwrap(), false), // same /24 -> rejected
            ("198.51.101.1:47620".parse().unwrap(), false),
            ("198.51.102.1:47620".parse().unwrap(), false),
            ("198.51.103.1:47620".parse().unwrap(), false),
            ("198.51.104.1:47620".parse().unwrap(), false), // over cap (4) -> rejected
        ]);
        assert_eq!(udp_added, settings::Discovery::max_community_udp_relays());
        assert_eq!(
            svc.community_udp_relays.len(),
            settings::Discovery::max_community_udp_relays()
        );
        assert!(
            !svc.community_udp_relays
                .contains(&"198.51.100.2:47620".parse().unwrap())
        );

        // 3. Global WAN TCP relays enforce /24 diversity and max_community_tcp_relays() == 2.
        let tcp_added = svc.admit_community_relays(&[
            ("203.0.113.1:443".parse().unwrap(), true),
            ("203.0.113.2:443".parse().unwrap(), true), // same /24 -> rejected
            ("203.0.114.1:443".parse().unwrap(), true),
            ("203.0.115.1:443".parse().unwrap(), true), // over cap (2) -> rejected
        ]);
        assert_eq!(tcp_added, settings::Discovery::max_community_tcp_relays());
        assert_eq!(
            svc.community_tcp_relays.len(),
            settings::Discovery::max_community_tcp_relays()
        );

        // 4. Pinned seeds are never modified or evicted, and apply_dns retains both seeds & community relays.
        assert_eq!(svc.config.relays, vec![seed_udp]);
        assert_eq!(svc.config.tcp_relays, vec![seed_tcp]);
        svc.apply_dns();
        assert!(svc.known_relays.contains(&seed_udp));
        assert!(svc.known_tcp_relays.contains(&seed_tcp));
        for addr in &svc.community_udp_relays {
            assert!(svc.known_relays.contains(addr));
        }
        for addr in &svc.community_tcp_relays {
            assert!(svc.known_tcp_relays.contains(addr));
        }

        // 5. Rotating community relays when old ones go offline cleanly replaces
        //    retired relays with fresh ones without ever touching pinned seeds.
        let fresh_udp: SocketAddr = "198.51.110.1:47620".parse().unwrap();
        let fresh_tcp: SocketAddr = "203.0.120.1:443".parse().unwrap();
        let kept = svc.replace_community_relays(&[(fresh_udp, false), (fresh_tcp, true)]);
        assert_eq!(kept, 2);
        assert_eq!(svc.community_udp_relays, vec![fresh_udp]);
        assert_eq!(svc.community_tcp_relays, vec![fresh_tcp]);
        assert!(
            !svc.known_relays
                .contains(&"198.51.100.1:47620".parse().unwrap())
        );
        assert!(svc.known_relays.contains(&fresh_udp));
        assert!(svc.known_relays.contains(&seed_udp));
        assert!(svc.known_tcp_relays.contains(&fresh_tcp));
        assert!(svc.known_tcp_relays.contains(&seed_tcp));

        // 6. Clearing community relays to empty still preserves pinned seeds.
        assert_eq!(svc.replace_community_relays(&[]), 0);
        assert!(svc.community_udp_relays.is_empty());
        assert!(svc.community_tcp_relays.is_empty());
        assert!(svc.known_relays.contains(&seed_udp));
        assert!(svc.known_tcp_relays.contains(&seed_tcp));
    }

    #[tokio::test]
    async fn community_probe_and_pick_selects_fastest_and_rotates_with_hysteresis() {
        let dir = tempfile::tempdir().unwrap();
        let seed_udp: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.relays = vec![seed_udp];
        cfg.enable_community_relays = true;
        let (_handle, _events, mut svc) = MeshService::prepare(cfg).await.unwrap();

        let mk = |ip: &str, rtt: u32| {
            let addr: SocketAddr = ip.parse().unwrap();
            (
                (addr, false),
                CommunityCandidate {
                    addr,
                    is_tcp: false,
                    rtt_ms: Some(rtt),
                    last_probed_ms: 1_000,
                    last_seen_ms: 1_000,
                    last_failed_ms: 0,
                    failures: 0,
                },
            )
        };
        let a120: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let a90: SocketAddr = "198.51.101.1:47620".parse().unwrap();
        let a80: SocketAddr = "198.51.102.1:47620".parse().unwrap();
        let a60: SocketAddr = "198.51.103.1:47620".parse().unwrap();
        for item in [
            mk("198.51.100.1:47620", 120),
            mk("198.51.101.1:47620", 90),
            mk("198.51.102.1:47620", 80),
            mk("198.51.103.1:47620", 60),
        ] {
            svc.community_catalog.insert(item.0, item.1);
        }
        svc.reconcile_community_relays(1_000).await;
        assert_eq!(svc.community_udp_relays, vec![a60, a80, a90, a120]);

        // Marginal challenger (115ms vs worst 120ms): blocked by hysteresis (>=8ms & >=15%).
        let a115: SocketAddr = "198.51.104.1:47620".parse().unwrap();
        let (k, v) = mk("198.51.104.1:47620", 115);
        svc.community_catalog.insert(k, v);
        svc.reconcile_community_relays(1_100).await;
        assert!(!svc.community_udp_relays.contains(&a115));

        // Clearly faster challenger (25ms vs worst 120ms): wins and displaces 120ms.
        let a25: SocketAddr = "198.51.105.1:47620".parse().unwrap();
        let (k, v) = mk("198.51.105.1:47620", 25);
        svc.community_catalog.insert(k, v);
        svc.reconcile_community_relays(1_200).await;
        assert!(svc.community_udp_relays.contains(&a25));
        assert!(!svc.community_udp_relays.contains(&a120));

        // Offline probe timeout evicts a90 cleanly while preserving pinned seed.
        svc.community_probes.insert((a90, [9u8; 16]), 1_200);
        svc.tick_community_relays(1_200 + settings::Discovery::community_probe_timeout_ms() + 10)
            .await;
        assert!(!svc.community_udp_relays.contains(&a90));
        assert!(svc.known_relays.contains(&seed_udp));
    }

    #[tokio::test]
    async fn endpoint_hints_include_top_community_relays_except_in_relay_only() {
        let dir = tempfile::tempdir().unwrap();
        let seed_udp: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let c1: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let c2: SocketAddr = "198.51.101.1:47620".parse().unwrap();
        let c3: SocketAddr = "198.51.102.1:47620".parse().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.relays = vec![seed_udp];
        let (_h, _e, mut svc) = MeshService::prepare(cfg).await.unwrap();
        assert_eq!(
            svc.admit_community_relays(&[(c1, false), (c2, false), (c3, false)]),
            3
        );

        let hint_cap = settings::Discovery::max_hint_community_relays();
        let mut udp_relays = svc.config.relays.clone();
        for &addr in svc.community_udp_relays.iter().take(hint_cap) {
            push_capped_sock(&mut udp_relays, addr, 8);
        }
        let frame = encode_endpoint_hints_frame(&[], &udp_relays, &[], false);
        let parsed = crate::protobuf::Hints::read(&frame).unwrap();
        let decoded: Vec<SocketAddr> = parsed
            .udp
            .into_iter()
            .filter_map(|b| crate::protobuf::decode_endpoint(b).flatten())
            .collect();
        assert_eq!(decoded, vec![seed_udp, c1, c2]);
        assert!(!decoded.contains(&c3));
    }

    #[tokio::test]
    async fn synthetic_wss_addresses_have_distinct_buckets_and_global_scope() {
        let dir = tempfile::tempdir().unwrap();
        let seed_tcp: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.tcp_relays = vec![seed_tcp];
        let (_h, _e, mut svc) = MeshService::prepare(cfg).await.unwrap();

        let w1 = synthetic_wss_addr("edge-1.example.com:443").unwrap();
        let w2 = synthetic_wss_addr("edge-2.example.com:443").unwrap();
        let w3 = synthetic_wss_addr("edge-3.example.com:443").unwrap();
        let pinned_js_synth: SocketAddr = "[2001:db8:4d53::1]:443".parse().unwrap();

        assert_ne!(w1, w2);
        assert_ne!(w1, pinned_js_synth);
        assert!(is_global_wan_ip(w1.ip()));
        assert!(is_global_wan_ip(w2.ip()));
        assert_ne!(
            CommunitySubnetBucket::from_addr(w1),
            CommunitySubnetBucket::from_addr(w2)
        );
        // Up to max_community_tcp_relays() (2) distinct WSS relays are admitted alongside seed.
        let kept = svc.replace_community_relays(&[(w1, true), (w2, true), (w3, true)]);
        assert_eq!(kept, settings::Discovery::max_community_tcp_relays());
        assert_eq!(svc.community_tcp_relays, vec![w1, w2]);
        assert!(svc.known_tcp_relays.contains(&seed_tcp));
    }

    #[tokio::test]
    async fn relays_reply_mac_rejects_forged_and_failing_tcp_rotates_out() {
        let dir = tempfile::tempdir().unwrap();
        let seed_udp: SocketAddr = "127.0.0.1:47620".parse().unwrap();
        let mut cfg = MeshServiceConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.relays = vec![seed_udp];
        cfg.enable_community_relays = true;
        let (_h, _e, mut svc) = MeshService::prepare(cfg).await.unwrap();

        let seed_ep = RelayEndpointKey {
            addr: seed_udp,
            is_tcp: false,
        };
        let token = [0x42u8; RELAY_TOKEN_SIZE];
        let nonce = [0x17u8; 16];
        let tcp1: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let tcp2: SocketAddr = "198.51.101.1:443".parse().unwrap();
        let tcp3: SocketAddr = "198.51.102.1:443".parse().unwrap();
        let t1_enc = crate::protobuf::encode_endpoint(Some(tcp1));
        let t2_enc = crate::protobuf::encode_endpoint(Some(tcp2));
        let t3_enc = crate::protobuf::encode_endpoint(Some(tcp3));

        // 1. Forged MAC is rejected and catalog stays empty.
        svc.community_dir_requests
            .insert((seed_ep, nonce), (1_000, token));
        let forged = crate::protobuf::RelaysReply {
            nonce: &nonce,
            udp: vec![],
            tcp: vec![t1_enc.as_slice()],
            webrtc: vec![],
            wss: vec![],
            origin: &[],
            sequence: 0,
            mac: &[0xff; 16],
        }
        .try_encode()
        .unwrap();
        svc.handle_relays_reply(seed_udp, false, &forged, 1_100)
            .await;
        assert!(svc.community_catalog.is_empty());

        // 2. Valid MAC admits all 3 TCP candidates and activates the first 2.
        svc.community_dir_requests
            .insert((seed_ep, nonce), (1_200, token));
        let tcp_refs = [t1_enc.as_slice(), t2_enc.as_slice(), t3_enc.as_slice()];
        let mac = relays_reply_mac(&token, &nonce, &[], &tcp_refs, &[], &[]);
        let valid = crate::protobuf::RelaysReply {
            nonce: &nonce,
            udp: vec![],
            tcp: tcp_refs.to_vec(),
            webrtc: vec![],
            wss: vec![],
            origin: &[],
            sequence: 0,
            mac: &mac,
        }
        .try_encode()
        .unwrap();
        svc.handle_relays_reply(seed_udp, false, &valid, 1_250)
            .await;
        assert_eq!(svc.community_tcp_relays, vec![tcp1, tcp2]);

        // 3. Marking tcp1's connector as failing (while tcp2 stays healthy)
        //    rotates tcp1 out for tcp3 deterministically even without network.
        let tick_now = 1_250 + settings::Discovery::community_probe_timeout_ms() + 10;
        svc.tcp_connectors
            .get(&tcp1)
            .unwrap()
            .failing
            .store(true, Ordering::Relaxed);
        svc.tcp_connectors
            .get(&tcp2)
            .unwrap()
            .failing
            .store(false, Ordering::Relaxed);
        if let Some(c2) = svc.community_catalog.get_mut(&(tcp2, true)) {
            c2.last_failed_ms = tick_now;
            c2.failures = 0;
        }
        svc.tick_community_relays(tick_now).await;
        assert!(!svc.community_tcp_relays.contains(&tcp1));
        assert!(svc.community_tcp_relays.contains(&tcp2));
        assert!(svc.community_tcp_relays.contains(&tcp3));
    }

    fn copy_state_dir_without_lock(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name == ".store.lock" {
                continue;
            }
            let src_path = entry.path();
            let dst_path = dst.join(&name);
            if src_path.is_dir() {
                copy_state_dir_without_lock(&src_path, &dst_path);
            } else {
                std::fs::copy(&src_path, &dst_path).unwrap();
            }
        }
    }

    async fn ordered_initiator_responder_dirs() -> (tempfile::TempDir, tempfile::TempDir) {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let id1 = DurableStore::open(d1.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap()
            .1
            .node_id();
        let id2 = DurableStore::open(d2.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap()
            .1
            .node_id();
        if id1.as_bytes() < id2.as_bytes() {
            (d1, d2)
        } else {
            (d2, d1)
        }
    }

    #[tokio::test]
    async fn duplicate_m1_rejected_while_live_session_fresh_and_emits_duplicate_event() {
        let (dir_s1, dir_c) = ordered_initiator_responder_dirs().await;
        let cfg_c = MeshServiceConfig::new(dir_c.path(), "127.0.0.1:0".parse().unwrap());
        let cfg_s1 = MeshServiceConfig::new(dir_s1.path(), "127.0.0.1:0".parse().unwrap());

        let (hc, mut evc, mut obs_rx, tc) = MeshService::start_observed(cfg_c).await.unwrap();
        let (hs1, mut evs1, ts1) = MeshService::start(cfg_s1).await.unwrap();
        let id_s = hs1.local_node_id();
        let id_c = hc.local_node_id();

        let mut addr_c = hc.private_address(false).await.unwrap();
        addr_c.direct_addrs.push(hc.local_addr());
        hs1.connect_address(addr_c).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evc.recv().await {
                if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_s) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evs1.recv().await {
                if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_c) {
                    break;
                }
            }
        })
        .await
        .unwrap();

        hs1.send_message(id_c, b"before".to_vec()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evc.recv().await {
                if matches!(ev, MeshEvent::MessageReceived { peer_id, ref payload, .. } if peer_id == id_s && payload == b"before")
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
        let floor_before = hc.peer_status(id_s).await.unwrap().floor;

        // Clone S1's state_dir (excluding .store.lock) to S2 on a different port.
        let dir_s2 = tempfile::tempdir().unwrap();
        copy_state_dir_without_lock(dir_s1.path(), dir_s2.path());
        let cfg_s2 = MeshServiceConfig::new(dir_s2.path(), "127.0.0.1:0".parse().unwrap());
        let (hs2, _evs2, ts2) = MeshService::start(cfg_s2).await.unwrap();
        assert_eq!(hs2.local_node_id(), id_s);
        assert_ne!(hs2.local_addr(), hs1.local_addr());

        // S2 dials C -> C must reject duplicate M1, keep floor intact, and emit DuplicatePeerDetected.
        let mut pub_c = MeshAddress::new(id_c);
        pub_c.direct_addrs.push(hc.local_addr());
        hs2.connect_address(pub_c).await.unwrap();

        let (active_ep, conflict_ep) = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(MeshEvent::DuplicatePeerDetected {
                    peer_id,
                    active_endpoint,
                    conflicting_endpoint,
                }) = evc.recv().await
                    && peer_id == id_s
                {
                    break (active_endpoint, conflicting_endpoint);
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(active_ep, hs1.local_addr());
        assert_eq!(conflict_ep, hs2.local_addr());

        // Observer also receives PeerEvent::DuplicateDetected.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(PeerEvent::DuplicateDetected {
                    peer_id,
                    active_endpoint,
                    conflicting_endpoint,
                }) = obs_rx.recv().await
                    && peer_id == id_s
                {
                    assert_eq!(active_endpoint, hs1.local_addr());
                    assert_eq!(conflicting_endpoint, hs2.local_addr());
                    break;
                }
            }
        })
        .await
        .unwrap();

        // Floor was NOT jumped by S2's +64 seq, and S1's live session still delivers messages!
        let status_after = hc.peer_status(id_s).await.unwrap();
        assert!(status_after.connected);
        assert_eq!(status_after.floor, floor_before);

        hs1.send_message(id_c, b"still-alive".to_vec())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evc.recv().await {
                if matches!(ev, MeshEvent::MessageReceived { peer_id, ref payload, .. } if peer_id == id_s && payload == b"still-alive")
                {
                    break;
                }
            }
        })
        .await
        .unwrap();

        hs2.shutdown().await;
        hs1.shutdown().await;
        hc.shutdown().await;
        ts2.await.unwrap();
        ts1.await.unwrap();
        tc.await.unwrap();
    }

    #[tokio::test]
    async fn silent_session_takeover_sends_session_replaced_close_to_old_path() {
        let (dir_s1, dir_c) = ordered_initiator_responder_dirs().await;
        let mut cfg_c = MeshServiceConfig::new(dir_c.path(), "127.0.0.1:0".parse().unwrap());
        // Zero guard simulates a session already past the silence threshold without sleeping.
        cfg_c.duplicate_guard = Duration::ZERO;
        let cfg_s1 = MeshServiceConfig::new(dir_s1.path(), "127.0.0.1:0".parse().unwrap());

        let (hc, mut evc, tc) = MeshService::start(cfg_c).await.unwrap();
        let (hs1, mut evs1, ts1) = MeshService::start(cfg_s1).await.unwrap();
        let id_s = hs1.local_node_id();
        let id_c = hc.local_node_id();

        let mut addr_c = hc.private_address(false).await.unwrap();
        addr_c.direct_addrs.push(hc.local_addr());
        hs1.connect_address(addr_c).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evc.recv().await {
                if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_s) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evs1.recv().await {
                if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_c) {
                    break;
                }
            }
        })
        .await
        .unwrap();

        // Clone S1 -> S2 on a different port; since guard == 0, S2 takes over cleanly and
        // S1 receives an explicit authenticated CLOSE(CLOSE_REASON_SESSION_REPLACED).
        let dir_s2 = tempfile::tempdir().unwrap();
        copy_state_dir_without_lock(dir_s1.path(), dir_s2.path());
        let cfg_s2 = MeshServiceConfig::new(dir_s2.path(), "127.0.0.1:0".parse().unwrap());
        let (hs2, mut evs2, ts2) = MeshService::start(cfg_s2).await.unwrap();

        let mut pub_c = MeshAddress::new(id_c);
        pub_c.direct_addrs.push(hc.local_addr());
        hs2.connect_address(pub_c).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = evs2.recv().await {
                if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_c) {
                    break;
                }
            }
        })
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(MeshEvent::PeerClosed { peer_id, reason }) = evs1.recv().await
                    && peer_id == id_c
                {
                    assert_eq!(reason, CLOSE_REASON_SESSION_REPLACED);
                    break;
                }
            }
        })
        .await
        .unwrap();

        hs2.shutdown().await;
        hs1.shutdown().await;
        hc.shutdown().await;
        ts2.await.unwrap();
        ts1.await.unwrap();
        tc.await.unwrap();
    }

    #[test]
    fn waiting_auth_wire_packet_anti_amplification_and_relay_forward_inner() {
        let peer_id = NodeId([0x42; 48]);
        let nonce16 = [0x11u8; 16];
        let nonce32 = [0x22u8; 32];
        let ts = 1_800_000_000_000u64;

        let pkt16 = crate::protobuf::WaitingAuth {
            nonce: &nonce16,
            peer: peer_id.as_bytes(),
            retry_after_ms: DEFAULT_WAITING_AUTH_RETRY_MS,
            next_request_ms: ts,
            status: crate::protobuf::AUTH_WAIT_PENDING,
        }
        .encode();
        assert_eq!(
            crate::protobuf::packet_kind(&pkt16),
            crate::protobuf::PACKET_WAITING_AUTH
        );
        assert!(
            pkt16.len() < RELAY_HELLO_SIZE && pkt16.len() < ENROLL_HELLO_SIZE,
            "16B-nonce WaitingAuth ({} B) must be smaller than Hello ({} B) and EnrollProbe ({} B)",
            pkt16.len(),
            RELAY_HELLO_SIZE,
            ENROLL_HELLO_SIZE
        );
        let decoded16 = crate::protobuf::WaitingAuth::read(&pkt16).unwrap();
        assert_eq!(decoded16.nonce, &nonce16);
        assert_eq!(decoded16.peer, peer_id.as_bytes());
        assert_eq!(decoded16.retry_after_ms, DEFAULT_WAITING_AUTH_RETRY_MS);
        assert_eq!(decoded16.next_request_ms, ts);
        assert_eq!(decoded16.status, crate::protobuf::AUTH_WAIT_PENDING);

        let pkt32 = crate::protobuf::WaitingAuth {
            nonce: &nonce32,
            peer: peer_id.as_bytes(),
            retry_after_ms: 500,
            next_request_ms: ts,
            status: crate::protobuf::AUTH_WAIT_READY,
        }
        .encode();
        assert!(
            pkt32.len() < 160,
            "32B-nonce WaitingAuth ({} B) must be smaller than Probe (160 B)",
            pkt32.len()
        );

        // C11 relay engine must permit forwarding WaitingAuth inside Forward.inner.
        let mut fwd_buf = [0u8; UDP_CAP];
        let cid = CircuitId([0x5a; 16]);
        let n = crate::relay_forward_wrap(&cid, &pkt16, &mut fwd_buf).unwrap();
        let (out_cid, inner) = crate::relay_forward_unwrap(&fwd_buf[..n]).unwrap();
        assert_eq!(out_cid, cid);
        assert_eq!(inner, pkt16.as_slice());
    }

    #[tokio::test]
    async fn waiting_auth_wire_default_retry_and_immediate_wakeup_during_enrollment() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        let approved = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let approved_hook = Arc::clone(&approved);

        let mut cfg_b =
            MeshServiceConfig::new(dir_b.path().to_path_buf(), "127.0.0.1:0".parse().unwrap());
        cfg_b.auth_hook = Some(Arc::new(move |_| {
            if approved_hook.load(Ordering::Acquire) {
                ConnectDecision::Allow
            } else {
                ConnectDecision::waiting_auth()
            }
        }));
        let (hb, mut evb, mut pb, tb) = MeshService::start_observed(cfg_b).await.unwrap();

        let cfg_a =
            MeshServiceConfig::new(dir_a.path().to_path_buf(), "127.0.0.1:0".parse().unwrap());
        let (ha, mut eva, mut pa, ta) = MeshService::start_observed(cfg_a).await.unwrap();

        let id_a = ha.local_node_id();
        let id_b = hb.local_node_id();
        let share_b = hb
            .private_address(false)
            .await
            .unwrap()
            .with_direct_addrs([hb.local_addr()]);

        let before_unix = rt::unix_now_ms();
        ha.connect_address(share_b).await.unwrap();

        // Both initiator A (via wire WaitingAuth reply) and responder B (via auth_hook)
        // must enter WAITING_AUTH with the 2s default retry interval and a clean timestamp.
        let (a_ts, a_retry) = tokio::time::timeout(RECV_WAIT, async {
            loop {
                if let Some(MeshEvent::PeerWaitingAuth {
                    peer_id,
                    next_request_at_ms,
                    retry_after_ms,
                }) = eva.recv().await
                    && peer_id == id_b
                {
                    break (next_request_at_ms, retry_after_ms);
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(a_retry, DEFAULT_WAITING_AUTH_RETRY_MS);
        assert!(a_ts >= before_unix);

        tokio::time::timeout(RECV_WAIT, async {
            loop {
                if let Some(PeerEvent::WaitingAuth {
                    peer_id,
                    retry_after_ms,
                    ..
                }) = pa.recv().await
                    && peer_id == id_b
                {
                    assert_eq!(retry_after_ms, DEFAULT_WAITING_AUTH_RETRY_MS);
                    break;
                }
            }
        })
        .await
        .unwrap();

        tokio::time::timeout(RECV_WAIT, async {
            loop {
                if let Some(MeshEvent::PeerWaitingAuth {
                    peer_id,
                    retry_after_ms,
                    ..
                }) = evb.recv().await
                    && peer_id == id_a
                {
                    assert_eq!(retry_after_ms, DEFAULT_WAITING_AUTH_RETRY_MS);
                    break;
                }
            }
        })
        .await
        .unwrap();
        let _ = tokio::time::timeout(RECV_WAIT, pb.recv()).await.unwrap();

        let st_a = ha.peer_status(id_b).await.expect("A tracks waiting status");
        assert!(!st_a.connected);
        assert_eq!(st_a.state, PeerState::WaitingAuth);
        assert_eq!(st_a.next_auth_request_ms, Some(a_ts));

        let st_b = hb.peer_status(id_a).await.expect("B tracks waiting status");
        assert!(!st_b.connected);
        assert_eq!(st_b.state, PeerState::WaitingAuth);
        assert!(st_b.next_auth_request_ms.is_some());

        // Approve on B and call immediate wakeup API -> sends AUTH_WAIT_READY over wire so A
        // connects immediately without waiting for the 2s default fallback timer.
        let wake_start = std::time::Instant::now();
        approved.store(true, Ordering::Release);
        hb.notify_auth_updated(id_a).await.unwrap();

        tokio::time::timeout(Duration::from_millis(1500), async {
            loop {
                if let Some(MeshEvent::PeerConnected { peer_id, .. }) = eva.recv().await
                    && peer_id == id_b
                {
                    break;
                }
            }
        })
        .await
        .expect("immediate wakeup should connect before 2s fallback timer");
        assert!(wake_start.elapsed() < Duration::from_millis(1500));

        let st_a_done = ha.peer_status(id_b).await.unwrap();
        assert!(st_a_done.connected);
        assert_eq!(st_a_done.state, PeerState::Connected);
        assert_eq!(st_a_done.next_auth_request_ms, None);

        ha.shutdown().await;
        hb.shutdown().await;
        ta.await.unwrap();
        tb.await.unwrap();
    }

    #[tokio::test]
    async fn waiting_auth_paired_m1_fallback_timer_and_spoof_ignored_when_connected() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let (_, pk_a) = DurableStore::open(dir_a.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap();
        let (_, pk_b) = DurableStore::open(dir_b.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap();
        // Ensure A is the deterministic initiator (smaller NodeId) so A sends M1 to B.
        let (dir_init, dir_resp, pk_init, pk_resp) = if pk_a.node_id() < pk_b.node_id() {
            (dir_a, dir_b, pk_a, pk_b)
        } else {
            (dir_b, dir_a, pk_b, pk_a)
        };
        let id_init = pk_init.node_id();
        let id_resp = pk_resp.node_id();

        let approved = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let approved_hook = Arc::clone(&approved);

        let mut cfg_resp = MeshServiceConfig::new(
            dir_resp.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg_resp.peers = vec![PeerConfig {
            public_key: pk_init,
            direct_addr: None,
            name: Some("init".into()),
        }];
        cfg_resp.auth_wait_retry = Duration::from_millis(300);
        cfg_resp.auth_hook = Some(Arc::new(move |_| {
            if approved_hook.load(Ordering::Acquire) {
                ConnectDecision::Allow
            } else {
                ConnectDecision::waiting_auth()
            }
        }));
        let (h_resp, _ev_resp, t_resp) = MeshService::start(cfg_resp).await.unwrap();

        let mut cfg_init = MeshServiceConfig::new(
            dir_init.path().to_path_buf(),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg_init.peers = vec![PeerConfig {
            public_key: pk_resp,
            direct_addr: Some(h_resp.local_addr()),
            name: Some("resp".into()),
        }];
        let (h_init, mut ev_init, t_init) = MeshService::start(cfg_init).await.unwrap();

        // Initiator receives WaitingAuth echoing its 32-byte M1 nonce with ~300ms retry.
        tokio::time::timeout(RECV_WAIT, async {
            loop {
                if let Some(MeshEvent::PeerWaitingAuth {
                    peer_id,
                    retry_after_ms,
                    ..
                }) = ev_init.recv().await
                    && peer_id == id_resp
                {
                    assert_eq!(retry_after_ms, 300);
                    break;
                }
            }
        })
        .await
        .unwrap();

        // Approve WITHOUT calling notify_auth_updated -> fallback timer must reconnect cleanly.
        approved.store(true, Ordering::Release);
        tokio::time::timeout(RECV_WAIT, async {
            loop {
                if let Some(MeshEvent::PeerConnected { peer_id, .. }) = ev_init.recv().await
                    && peer_id == id_resp
                {
                    break;
                }
            }
        })
        .await
        .unwrap();

        // Forged/unauthenticated WaitingAuth sent from an arbitrary UDP socket while connected
        // must be ignored and must not disrupt the live authenticated session.
        let spoof_sock = crate::cover::Socket::bind("127.0.0.1:0").await.unwrap();
        let forged = crate::protobuf::WaitingAuth {
            nonce: &[0xaa; 32],
            peer: id_resp.as_bytes(),
            retry_after_ms: 5_000,
            next_request_ms: rt::unix_now_ms() + 5_000,
            status: crate::protobuf::AUTH_WAIT_PENDING,
        }
        .encode();
        spoof_sock
            .send_to(&forged, h_init.local_addr())
            .await
            .unwrap();

        h_resp
            .send_message(id_init, b"still-alive".to_vec())
            .await
            .unwrap();
        tokio::time::timeout(RECV_WAIT, async {
            loop {
                match ev_init.recv().await {
                    Some(MeshEvent::MessageReceived {
                        peer_id, payload, ..
                    }) if peer_id == id_resp && payload == b"still-alive" => break,
                    Some(MeshEvent::PeerWaitingAuth { peer_id, .. }) if peer_id == id_resp => {
                        panic!("forged WaitingAuth must not affect a connected peer");
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(
            h_init.peer_status(id_resp).await.unwrap().state,
            PeerState::Connected
        );

        h_init.shutdown().await;
        h_resp.shutdown().await;
        t_init.await.unwrap();
        t_resp.await.unwrap();
    }
}
