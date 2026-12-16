use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ncmesh::{
    CircuitId, KEM_CT_SIZE, KEM_EK_SIZE, KemDecapsKey, NodeId, PublicKey, RELAY_SHORT_ID_SIZE,
    SIG_SIZE, SigningSeed, UDP_CAP, canonicalize_socket_addr, constant_time_eq, enroll_key_check,
    hmac_sha384, kem_decaps, kem_encaps, kem_keygen, random_bytes, sha384,
};

use ncmesh::protobuf::{self as pb, decode_endpoint, encode_endpoint};
use ncmesh::quality::ProbeLoss;

const COOKIE: &[u8] = b"mesh/auth/cookie";
const TRUNK_KEYS: &[u8] = b"mesh/auth/trunk-keys";
const HRW: &[u8] = b"mesh/rendezvous";
const INIT: &[u8] = b"mesh/auth/init";
const RESP: &[u8] = b"mesh/auth/resp";
const LSA: &[u8] = b"mesh/link-state";
const PRESENCE: &[u8] = b"mesh/presence";

const INNER_PING: u8 = pb::CONTROL_PING as u8;
const INNER_PONG: u8 = pb::CONTROL_PONG as u8;
const INNER_GOSSIP_RELAYS: u8 = pb::CONTROL_GOSSIP as u8;
const INNER_PK_CHUNK: u8 = pb::CONTROL_PUBLIC_KEY as u8;
const INNER_LSA_CHUNK: u8 = pb::CONTROL_LINK_STATE as u8;
const INNER_PRESENCE_CHUNK: u8 = pb::CONTROL_PRESENCE as u8;
const INNER_ROUTE_QUERY: u8 = pb::CONTROL_QUERY as u8;

// Reserve space for both nested protobuf headers and the 32-byte MAC.
const TRUNK_BODY: usize = 1120;
const INNER_TRUNK: u8 = pb::CONTROL_TRUNK as u8;
const INNER_HEAD: u8 = pb::CONTROL_TRUNK_HEAD as u8;
const INNER_TAIL: u8 = pb::CONTROL_TRUNK_TAIL as u8;

const AUTH_CHUNKS: usize = 7;
const AUTH_CHUNK_CAP: usize = 980;
const PK_CHUNKS: usize = 2;
const PK_CHUNK_SIZE: usize = 976; // 2 * 976 == 1952
const SIGNED_BLOB_CHUNKS: usize = 4;
const SIGNED_BLOB_CHUNK_CAP: usize = 1000;

const COOKIE_BUCKET_MS: u64 = 15_000;
const HANDSHAKE_TTL_MS: u64 = 10_000;
const NEIGHBOR_IDLE_TIMEOUT_MS: u64 = 18_000;
const LSA_TTL_MS: u64 = 45_000;
const PRESENCE_TTL_MS: u64 = 35_000;
const BRIDGE_TTL_MS: u64 = 45_000;
const REASSEMBLY_TTL_MS: u64 = 10_000;

const PING_INTERVAL_MS: u64 = 2_000;
const GOSSIP_INTERVAL_MS: u64 = 5_000;
const LSA_REFRESH_INTERVAL_MS: u64 = 12_000;
const DIAL_RETRY_INTERVAL_MS: u64 = 1_500;
const PRESENCE_REPUBLISH_MS: u64 = 8_000;

// At 100 ms per tick this refreshes 8192 records in 25.6 s, within
// the 35 s presence lifetime. Reserve separate capacity for queries.
const PRESENCE_BATCH: usize = 32;
const QUERY_BATCH: usize = 4;
const MAX_OUTBOX: usize = 2048;

const MAX_PENDING_HANDSHAKES: usize = 24;
const MAX_AUTO_GOSSIP_PEERS: usize = 20;
const MAX_GRAPH_RELAYS: usize = 128;
const MAX_REASSEMBLIES: usize = 128;
const MAX_PRESENCE_RECORDS: usize = 8192;
const MAX_BRIDGES: usize = 8192;
const HRW_REPLICAS: usize = 3;
const MAX_DIRECTORY_HOPS: u8 = (MAX_GRAPH_RELAYS - 1) as u8;
const MAX_TRUNK_HOPS: u8 = 3; // <= 3 inter-relay hops == <= 4 relays total

pub fn is_federation_packet(datagram: &[u8]) -> bool {
    matches!(
        pb::packet_kind(datagram),
        pb::PACKET_NEIGHBOR_HELLO
            | pb::PACKET_NEIGHBOR_COOKIE
            | pb::PACKET_AUTH_INIT
            | pb::PACKET_AUTH_REPLY
            | pb::PACKET_AUTHENTICATED
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrunkEndpoint {
    pub addr: SocketAddr,
    pub is_tcp: bool,
}

#[derive(Clone, Debug)]
pub struct OutboundTrunkPacket {
    pub dst: TrunkEndpoint,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SubnetBucket {
    LoopbackPort(u16),
    Ipv4Slash24([u8; 3]),
    Ipv6Slash48([u8; 6]),
}

impl SubnetBucket {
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
                let o = v6.octets();
                Self::Ipv6Slash48([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

fn node(bytes: &[u8]) -> Option<NodeId> {
    Some(NodeId(bytes.try_into().ok()?))
}

fn signed(seed: &SigningSeed, message: &[u8], public_key: &[u8]) -> Option<Vec<u8>> {
    let signature = seed.sign(message).ok()?;
    Some(
        pb::Signed {
            message,
            signature: &signature,
            public_key,
        }
        .encode(),
    )
}

fn verified(pk: &PublicKey, s: &pb::Signed<'_>) -> bool {
    s.signature
        .try_into()
        .is_ok_and(|sig: &[u8; SIG_SIZE]| pk.verify(s.message, sig))
}

struct AuthenticatedPeer<const N: usize> {
    key: PublicKey,
    kem: [u8; N],
    udp: Option<SocketAddr>,
    tcp: Option<SocketAddr>,
}

fn verify_auth<const N: usize>(
    blob: &[u8],
    sender: &NodeId,
    local: &NodeId,
    nonce: &[u8; 16],
    reply: Option<&[u8; 16]>,
) -> Option<AuthenticatedPeer<N>> {
    let s = pb::Signed::read(blob)?;
    let a = pb::Auth::read(s.message)?;
    if a.signer != sender.as_bytes() || a.nonce != nonce {
        return None;
    }
    match reply {
        Some(n) if a.domain == RESP && a.peer == local.as_bytes() && a.responder_nonce == n => {}
        None if a.domain == INIT && a.peer.is_empty() && a.responder_nonce.is_empty() => {}
        _ => return None,
    }
    let key = enroll_key_check(s.public_key.try_into().ok()?, sender, local).ok()?;
    if !verified(&key, &s) {
        return None;
    }
    Some(AuthenticatedPeer {
        key,
        kem: a.kem.try_into().ok()?,
        udp: decode_endpoint(a.udp)?,
        tcp: decode_endpoint(a.tcp)?,
    })
}

#[derive(Default)]
struct WorkWindow(VecDeque<u64>);

impl WorkWindow {
    fn take(&mut self, now: u64, limit: usize) -> bool {
        while self
            .0
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 1_000)
        {
            self.0.pop_front();
        }
        if self.0.len() >= limit {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

struct OutboundHandshake {
    answered_cookie: bool,
    init_nonce: [u8; 16],
    ek: [u8; KEM_EK_SIZE],
    dk: KemDecapsKey,
    started_ms: u64,
    resp_sender_id: Option<NodeId>,
    resp_nonce: [u8; 16],
    resp_parts: [Option<Vec<u8>>; AUTH_CHUNKS],
}

struct InboundAuthAssembly {
    ep: TrunkEndpoint,
    sender_id: NodeId,
    init_nonce: [u8; 16],
    created_ms: u64,
    parts: [Option<Vec<u8>>; AUTH_CHUNKS],
}

// A single outstanding ping per authenticated neighbor. Only a matching,
// timely echo may update RTT and clear the pending loss sample.
struct TrunkQuality {
    rtt_ms: u32,
    loss: ProbeLoss,
    pending: Option<u64>,
}

impl TrunkQuality {
    fn new(initial_ms: u32) -> Self {
        Self {
            rtt_ms: initial_ms.clamp(1, 10_000),
            loss: ProbeLoss::default(),
            pending: None,
        }
    }

    fn ping(&mut self, now_ms: u64) {
        if self.pending.replace(now_ms).is_some() {
            self.loss.observe(false);
        }
    }

    fn pong(&mut self, sent_ms: u64, now_ms: u64) {
        let Some(elapsed) = now_ms.checked_sub(sent_ms) else {
            return;
        };
        if self.pending != Some(sent_ms) || elapsed >= PING_INTERVAL_MS {
            return;
        }
        self.pending = None;
        self.loss.observe(true);
        self.rtt_ms = ((self.rtt_ms * 7 + elapsed.max(1) as u32) / 8).max(1);
    }

    fn cost_ms(&self) -> u32 {
        self.loss.score_ms(self.rtt_ms)
    }
}

struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        // SAFETY: this array is exclusively borrowed for its entire length.
        unsafe { ncmesh::sys::mesh_crypto_wipe(self.0.as_mut_ptr(), N as u32) };
    }
}

struct AuthenticatedNeighbor {
    relay_id: NodeId,
    short_id: [u8; RELAY_SHORT_ID_SIZE],
    ep: TrunkEndpoint,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    tx_key: Secret<32>,
    rx: ReceiveKey,
    previous: Option<(ReceiveKey, u64)>,
    tx_seq: u64,
    quality: TrunkQuality,
    last_rx_ms: u64,
    last_ping_ms: u64,
}

struct ReceiveKey {
    key: Secret<32>,
    highest_rx_seq: u64,
    rx_window_mask: u64,
    // At most one replay window of unmatched authenticated pieces per key.
    partial: HashMap<u64, Vec<u8>>,
}

impl ReceiveKey {
    fn trunk(&mut self, kind: u8, seq: u64, body: &[u8]) -> Option<Vec<u8>> {
        let start = match kind {
            INNER_TRUNK if (1..=TRUNK_BODY).contains(&body.len()) => return Some(body.to_vec()),
            INNER_HEAD if body.len() == TRUNK_BODY => seq,
            INNER_TAIL if seq > 1 && (1..=UDP_CAP - TRUNK_BODY).contains(&body.len()) => seq - 1,
            _ => return None,
        };
        // A second head or second tail has the same sequence and was
        // rejected by accept_seq. Pieces cannot cross receive generations.
        self.partial
            .retain(|first, _| self.highest_rx_seq.saturating_sub(*first) <= 64);
        if let Some(mut other) = self.partial.remove(&start) {
            if kind == INNER_HEAD {
                return Some([body, &other].concat());
            }
            other.extend_from_slice(body);
            Some(other)
        } else {
            self.partial.insert(start, body.to_vec());
            None
        }
    }

    fn authenticates(&self, message: &[u8], tag: &[u8]) -> bool {
        constant_time_eq(&hmac_sha384(&self.key.0, message)[..32], tag)
    }

    fn accept_seq(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest_rx_seq {
            let shift = seq - self.highest_rx_seq;
            if shift >= 64 {
                self.rx_window_mask = 1;
            } else {
                self.rx_window_mask = (self.rx_window_mask << shift) | 1;
            }
            self.highest_rx_seq = seq;
            true
        } else {
            let diff = self.highest_rx_seq - seq;
            if diff >= 64 {
                return false;
            }
            let bit = 1u64 << diff;
            if (self.rx_window_mask & bit) != 0 {
                return false;
            }
            self.rx_window_mask |= bit;
            true
        }
    }
}

#[derive(Clone)]
struct VerifiedLsa {
    origin_id: NodeId,
    origin_short: [u8; RELAY_SHORT_ID_SIZE],
    seq: u64,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    neighbors: Vec<([u8; RELAY_SHORT_ID_SIZE], u16)>,
    raw_signed_blob: Vec<u8>,
    received_ms: u64,
}

#[derive(Clone, Debug)]
pub struct SignedPresence {
    pub client_id: NodeId,
    pub home_relay_id: NodeId,
    pub home_short: [u8; RELAY_SHORT_ID_SIZE],
    pub slot_idx: u16,
    pub direct_addr: Option<SocketAddr>,
    pub seq: u64,
    pub raw_signed_blob: Vec<u8>,
    pub expires_ms: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct RouteNextHop {
    pub neighbor_ep: TrunkEndpoint,
    /// Sum of link RTTs and smoothed probe-loss penalties, in milliseconds.
    pub total_cost_ms: u32,
    pub hops: u8,
}

type RelayShortId = [u8; RELAY_SHORT_ID_SIZE];
type RoutingTable = HashMap<RelayShortId, RouteNextHop>;

/// Layer i contains the cheapest paths using at most i+1 trunks. A more
/// expensive prefix may be the only one with enough hops left to reach a peer.
/// The first layer contains every usable direct link. For each larger budget,
/// a path either already fits in the preceding layer or extends one of its
/// prefixes by one edge. Replacing that prefix with the preceding layer's
/// cheapest one cannot increase cost or exceed the new budget.
fn bounded_routes(
    local: RelayShortId,
    neighbors: RoutingTable,
    edges: &HashMap<RelayShortId, Vec<(RelayShortId, u32)>>,
) -> [RoutingTable; MAX_TRUNK_HOPS as usize] {
    let mut layers: [RoutingTable; MAX_TRUNK_HOPS as usize] = Default::default();
    layers[0] = neighbors;
    for depth in 1..layers.len() {
        let previous = &layers[depth - 1];
        let mut next = previous.clone();
        for (u, prefix) in previous {
            for &(v, cost) in edges.get(u).into_iter().flatten() {
                if v == local {
                    continue;
                }
                let candidate = RouteNextHop {
                    neighbor_ep: prefix.neighbor_ep,
                    total_cost_ms: prefix.total_cost_ms.saturating_add(cost),
                    hops: prefix.hops + 1,
                };
                let rank = |r: &RouteNextHop| (r.total_cost_ms, r.hops, r.neighbor_ep);
                if next.get(&v).is_none_or(|old| rank(&candidate) < rank(old)) {
                    next.insert(v, candidate);
                }
            }
        }
        layers[depth] = next;
    }
    layers
}

/// The directory can be farther away than the peer's home relay. Use a
/// minimum-hop control path across the signed graph to reach its replicas.
fn directory_routes(
    local: RelayShortId,
    neighbors: &RoutingTable,
    edges: &HashMap<RelayShortId, Vec<(RelayShortId, u32)>>,
) -> RoutingTable {
    let mut routes = neighbors.clone();
    let mut first: Vec<_> = neighbors.keys().copied().collect();
    first.sort_unstable();
    let mut queue = VecDeque::from(first);
    while let Some(u) = queue.pop_front() {
        let prefix = routes[&u];
        if prefix.hops >= MAX_DIRECTORY_HOPS {
            continue;
        }
        for &(v, cost) in edges.get(&u).into_iter().flatten() {
            if v != local
                && let std::collections::hash_map::Entry::Vacant(slot) = routes.entry(v)
            {
                slot.insert(RouteNextHop {
                    neighbor_ep: prefix.neighbor_ep,
                    total_cost_ms: prefix.total_cost_ms.saturating_add(cost),
                    hops: prefix.hops + 1,
                });
                queue.push_back(v);
            }
        }
    }
    routes
}

struct ChunkAssembly {
    total_chunks: usize,
    created_ms: u64,
    parts: Vec<Option<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug)]
pub struct BridgeEntry {
    pub vcid: CircuitId,
    pub remote_relay: [u8; RELAY_SHORT_ID_SIZE],
    pub remote_slot: u16,
    pub direct_addr: SocketAddr,
    pub expires_ms: u64,
}

#[derive(Default)]
pub struct BridgeTable {
    by_vcid: HashMap<CircuitId, BridgeEntry>,
    by_target: HashMap<([u8; RELAY_SHORT_ID_SIZE], u16), CircuitId>,
}

impl BridgeTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.by_vcid.retain(|_, e| now_ms < e.expires_ms);
        self.by_target
            .retain(|_, vcid| self.by_vcid.contains_key(vcid));
    }

    pub fn lookup_vcid(&mut self, vcid: &CircuitId, now_ms: u64) -> Option<BridgeEntry> {
        let entry = self.by_vcid.get_mut(vcid)?;
        if now_ms >= entry.expires_ms {
            let target = (entry.remote_relay, entry.remote_slot);
            self.by_vcid.remove(vcid);
            self.by_target.remove(&target);
            return None;
        }
        entry.expires_ms = now_ms.saturating_add(BRIDGE_TTL_MS);
        Some(*entry)
    }

    pub fn active_count(&self, now_ms: u64) -> usize {
        self.by_vcid
            .values()
            .filter(|e| now_ms < e.expires_ms)
            .count()
    }

    pub fn get_or_insert<F>(
        &mut self,
        remote_relay: [u8; RELAY_SHORT_ID_SIZE],
        remote_slot: u16,
        direct_addr: Option<SocketAddr>,
        now_ms: u64,
        local_cid_taken: F,
    ) -> Option<BridgeEntry>
    where
        F: Fn(&CircuitId) -> bool,
    {
        let fallback_direct =
            direct_addr.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1));
        let key = (remote_relay, remote_slot);
        if let Some(&existing_vcid) = self.by_target.get(&key)
            && let Some(entry) = self.by_vcid.get_mut(&existing_vcid)
        {
            if now_ms < entry.expires_ms {
                entry.expires_ms = now_ms.saturating_add(BRIDGE_TTL_MS);
                if let Some(addr) = direct_addr {
                    entry.direct_addr = addr;
                }
                return Some(*entry);
            }
            self.by_vcid.remove(&existing_vcid);
            self.by_target.remove(&key);
        }

        // The maintenance tick collects other expired entries. Don't let
        // new targets evict live return paths or force a scan at capacity.
        if self.by_vcid.len() >= MAX_BRIDGES {
            return None;
        }

        let mut raw = [0u8; 16];
        for _ in 0..8 {
            random_bytes(&mut raw).ok()?;
            if raw[0] == 0 {
                raw[0] = 0xfe;
            }
            let vcid = CircuitId(raw);
            if !self.by_vcid.contains_key(&vcid) && !local_cid_taken(&vcid) {
                let entry = BridgeEntry {
                    vcid,
                    remote_relay,
                    remote_slot,
                    direct_addr: fallback_direct,
                    expires_ms: now_ms.saturating_add(BRIDGE_TTL_MS),
                };
                self.by_vcid.insert(vcid, entry);
                self.by_target.insert(key, vcid);
                return Some(entry);
            }
        }
        None
    }
}

#[derive(Clone, Debug)]
struct DiscoveredRelayTarget {
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    is_static: bool,
    udp_failures: u32,
    last_dial_ms: u64,
    failed_dials: u8,
}

pub struct PendingBindLookup {
    pub client_listener_is_tcp: bool,
    pub client_listener_idx: usize,
    pub client_addr: SocketAddr,
    pub self_circuit: CircuitId,
    pub bind_nonce: [u8; 16],
    pub target_peer_id: NodeId,
    pub deadline_ms: u64,
}

pub struct FederationEngine {
    local_seed: SigningSeed,
    local_pk: PublicKey,
    local_id: NodeId,
    local_short: [u8; RELAY_SHORT_ID_SIZE],
    cookie_secret: Secret<32>,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    allowed_relay_ids: HashSet<NodeId>,
    enable_gossip: bool,

    targets: HashMap<SocketAddr, DiscoveredRelayTarget>,
    outbound_hs: HashMap<TrunkEndpoint, OutboundHandshake>,
    inbound_hs: Vec<InboundAuthAssembly>,
    hello_work: WorkWindow,
    auth_work: WorkWindow,
    consumed: HashMap<(NodeId, [u8; 16]), u64>,
    neighbors: HashMap<NodeId, AuthenticatedNeighbor>,
    neighbor_by_ep: HashMap<TrunkEndpoint, NodeId>,

    // Matching the self-certifying ID does not prove possession.
    pending_pks: HashMap<NodeId, (PublicKey, u64)>,
    relay_pks: HashMap<NodeId, PublicKey>,
    short_to_full: HashMap<[u8; RELAY_SHORT_ID_SIZE], NodeId>,
    lsas: HashMap<NodeId, VerifiedLsa>,
    local_lsa_seq: u64,
    last_lsa_ms: u64,
    last_gossip_ms: u64,
    routes: [RoutingTable; MAX_TRUNK_HOPS as usize],
    directory: RoutingTable,

    reassemblies: HashMap<([u8; RELAY_SHORT_ID_SIZE], u8, u64), ChunkAssembly>,
    presence_by_client: HashMap<NodeId, Vec<SignedPresence>>,
    local_presence_seq: u64,
    local_published_at: HashMap<(NodeId, u16), (u64, Option<SocketAddr>)>,
    presence_cursor: usize,
    publications_left: usize,
    query_replies_left: usize,

    next_msg_id: u64,
    outbox: Vec<OutboundTrunkPacket>,
    newly_needed_tcp_peers: Vec<SocketAddr>,
    resolved_clients: Vec<NodeId>,
}

impl FederationEngine {
    pub fn new(
        local_seed: SigningSeed,
        adv_udp: Option<SocketAddr>,
        adv_tcp: Option<SocketAddr>,
        seed_udp_peers: &[SocketAddr],
        seed_tcp_peers: &[SocketAddr],
        allowed_relay_ids: &[NodeId],
        enable_gossip: bool,
    ) -> Result<Self, ncmesh::MeshError> {
        let local_pk = local_seed.public_key()?;
        let local_id = local_pk.node_id();
        let local_short = local_id.short_relay_id();
        let mut cookie_secret = Secret([0u8; 32]);
        random_bytes(&mut cookie_secret.0)?;

        let mut relay_pks = HashMap::new();
        relay_pks.insert(local_id, local_pk);
        let mut short_to_full = HashMap::new();
        short_to_full.insert(local_short, local_id);

        let mut engine = Self {
            local_seed,
            local_pk,
            local_id,
            local_short,
            cookie_secret,
            adv_udp: adv_udp.map(canonicalize_socket_addr),
            adv_tcp: adv_tcp.map(canonicalize_socket_addr),
            allowed_relay_ids: allowed_relay_ids.iter().copied().collect(),
            enable_gossip,
            targets: HashMap::new(),
            outbound_hs: HashMap::new(),
            inbound_hs: Vec::new(),
            hello_work: WorkWindow::default(),
            auth_work: WorkWindow::default(),
            consumed: HashMap::new(),
            neighbors: HashMap::new(),
            neighbor_by_ep: HashMap::new(),
            pending_pks: HashMap::new(),
            relay_pks,
            short_to_full,
            lsas: HashMap::new(),
            local_lsa_seq: 0,
            last_lsa_ms: 0,
            last_gossip_ms: 0,
            routes: Default::default(),
            directory: HashMap::new(),
            reassemblies: HashMap::new(),
            presence_by_client: HashMap::new(),
            local_presence_seq: 0,
            local_published_at: HashMap::new(),
            presence_cursor: 0,
            publications_left: PRESENCE_BATCH,
            query_replies_left: QUERY_BATCH,
            next_msg_id: 1,
            outbox: Vec::new(),
            newly_needed_tcp_peers: Vec::new(),
            resolved_clients: Vec::new(),
        };
        engine.replace_seeds(seed_udp_peers, seed_tcp_peers, 0);
        Ok(engine)
    }

    /// Reconcile both transports together. Preserve retry state for unchanged
    /// seeds and leave independently discovered neighbors alone.
    pub(crate) fn replace_seeds(
        &mut self,
        udp: &[SocketAddr],
        tcp: &[SocketAddr],
        now: u64,
    ) -> Vec<SocketAddr> {
        let mut seeds = HashMap::new();
        for (is_tcp, addresses, local) in [(false, udp, self.adv_udp), (true, tcp, self.adv_tcp)] {
            for addr in addresses.iter().copied().map(canonicalize_socket_addr) {
                if Some(addr) == local {
                    continue;
                }
                let t = seeds.entry(addr).or_insert(DiscoveredRelayTarget {
                    udp_addr: None,
                    tcp_addr: None,
                    is_static: true,
                    udp_failures: 0,
                    last_dial_ms: 0,
                    failed_dials: 0,
                });
                if is_tcp {
                    t.tcp_addr = Some(addr);
                } else {
                    t.udp_addr = Some(addr);
                }
            }
        }
        let mut retired = HashSet::new();
        self.targets.retain(|key, old| {
            if !old.is_static {
                return true;
            }
            let next = seeds.get(key);
            for (is_tcp, before, after) in [
                (false, old.udp_addr, next.and_then(|t| t.udp_addr)),
                (true, old.tcp_addr, next.and_then(|t| t.tcp_addr)),
            ] {
                if let Some(addr) = before
                    && after != before
                {
                    retired.insert(TrunkEndpoint { addr, is_tcp });
                }
            }
            next.is_some()
        });
        for (key, seed) in seeds {
            if let Some(old) = self.targets.get(&key)
                && old.is_static
                && old.udp_addr == seed.udp_addr
                && old.tcp_addr == seed.tcp_addr
            {
                continue;
            }
            if let Some(addr) = seed.tcp_addr {
                self.newly_needed_tcp_peers.push(addr);
            }
            self.targets.insert(key, seed);
        }
        self.outbound_hs.retain(|ep, _| !retired.contains(ep));
        self.outbox.retain(|packet| !retired.contains(&packet.dst));
        let mut close = Vec::new();
        let mut changed = false;
        for ep in retired {
            if ep.is_tcp && !self.targets.values().any(|t| t.tcp_addr == Some(ep.addr)) {
                close.push(ep.addr);
            }
            if let Some(id) = self.neighbor_by_ep.remove(&ep) {
                self.neighbors.remove(&id);
                changed = true;
            }
        }
        self.newly_needed_tcp_peers
            .retain(|addr| !close.contains(addr));
        if changed {
            self.recompute_routes(now);
            self.originate_and_flood_local_lsa(now);
        }
        close
    }

    pub fn local_node_id(&self) -> NodeId {
        self.local_id
    }

    pub fn local_short_id(&self) -> [u8; RELAY_SHORT_ID_SIZE] {
        self.local_short
    }

    pub fn active_neighbor_count(&self) -> usize {
        self.neighbors.len()
    }

    pub fn known_graph_relays(&self) -> usize {
        self.directory.len() + 1
    }

    pub fn is_authenticated_neighbor(&self, ep: TrunkEndpoint) -> bool {
        self.neighbor_id(ep).is_some()
    }

    pub(crate) fn has_neighbor(&self, id: &NodeId) -> bool {
        self.neighbors.contains_key(id)
    }

    pub(crate) fn neighbor_id(&self, ep: TrunkEndpoint) -> Option<NodeId> {
        let canon = TrunkEndpoint {
            addr: canonicalize_socket_addr(ep.addr),
            is_tcp: ep.is_tcp,
        };
        self.neighbor_by_ep.get(&canon).copied()
    }

    fn reachable_relays(&self) -> &RoutingTable {
        &self.routes[usize::from(MAX_TRUNK_HOPS - 1)]
    }

    pub fn next_hop(&self, dst: &RelayShortId) -> Option<RouteNextHop> {
        self.next_hop_with_budget(dst, MAX_TRUNK_HOPS)
    }

    pub(crate) fn next_hop_with_budget(
        &self,
        dst: &RelayShortId,
        budget: u8,
    ) -> Option<RouteNextHop> {
        let layer = budget.min(MAX_TRUNK_HOPS).checked_sub(1)?;
        self.routes[usize::from(layer)].get(dst).copied()
    }

    fn enqueue(&mut self, packet: OutboundTrunkPacket) {
        if self.outbox.len() < MAX_OUTBOX {
            self.outbox.push(packet);
        }
    }

    pub fn drain_outbox(&mut self) -> Vec<OutboundTrunkPacket> {
        std::mem::take(&mut self.outbox)
    }

    pub(crate) fn wants_tcp(&self, addr: SocketAddr) -> bool {
        self.targets.values().any(|t| t.tcp_addr == Some(addr))
    }

    pub fn drain_needed_tcp_connectors(&mut self) -> Vec<SocketAddr> {
        std::mem::take(&mut self.newly_needed_tcp_peers)
    }

    pub fn drain_resolved_clients(&mut self) -> Vec<NodeId> {
        std::mem::take(&mut self.resolved_clients)
    }

    pub fn cached_presence(&self, client_id: &NodeId, now_ms: u64) -> Vec<SignedPresence> {
        let Some(list) = self.presence_by_client.get(client_id) else {
            return Vec::new();
        };
        let mut live: Vec<SignedPresence> = list
            .iter()
            .filter(|p| {
                now_ms < p.expires_ms
                    && p.home_short != self.local_short
                    && self.reachable_relays().contains_key(&p.home_short)
            })
            .cloned()
            .collect();
        live.sort_by_key(|p| {
            self.reachable_relays()
                .get(&p.home_short)
                .map_or(u32::MAX, |r| r.total_cost_ms)
        });
        live
    }

    fn alloc_msg_id(&mut self) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1).max(1);
        id
    }

    fn relay_allowed(&self, relay_id: &NodeId) -> bool {
        if *relay_id == self.local_id || relay_id.short_relay_id() == self.local_short {
            return false;
        }
        self.allowed_relay_ids.is_empty() || self.allowed_relay_ids.contains(relay_id)
    }

    fn can_accept_dynamic_subnet(&self, ep: TrunkEndpoint, relay_id: NodeId) -> bool {
        if !self.allowed_relay_ids.is_empty() {
            return self.allowed_relay_ids.contains(&relay_id);
        }
        if self.targets.get(&ep.addr).is_some_and(|t| t.is_static) {
            return true;
        }
        let bucket = SubnetBucket::from_addr(ep.addr);
        !self
            .neighbors
            .values()
            .any(|n| n.relay_id != relay_id && SubnetBucket::from_addr(n.ep.addr) == bucket)
    }

    fn cookie_tag(
        &self,
        bucket: u64,
        ep: TrunkEndpoint,
        sender_id: &NodeId,
        init_nonce: &[u8; 16],
    ) -> [u8; 48] {
        let mut msg = Vec::with_capacity(COOKIE.len() + 8 + 1 + 32 + 48 + 16);
        msg.extend_from_slice(COOKIE);
        msg.extend_from_slice(&bucket.to_be_bytes());
        msg.push(u8::from(ep.is_tcp));
        msg.extend_from_slice(&encode_endpoint(Some(ep.addr)));
        msg.extend_from_slice(sender_id.as_bytes());
        msg.extend_from_slice(init_nonce);
        hmac_sha384(&self.cookie_secret.0, &msg)
    }

    fn verify_cookie(
        &self,
        bucket: u64,
        tag: &[u8; 48],
        ep: TrunkEndpoint,
        sender_id: &NodeId,
        init_nonce: &[u8; 16],
        now_ms: u64,
    ) -> bool {
        let cur = now_ms / COOKIE_BUCKET_MS;
        if bucket != cur && bucket.saturating_add(1) != cur {
            return false;
        }
        let expected = self.cookie_tag(bucket, ep, sender_id, init_nonce);
        constant_time_eq(&expected, tag)
    }

    fn start_handshake(&mut self, ep: TrunkEndpoint, now_ms: u64) {
        let ep = TrunkEndpoint {
            addr: canonicalize_socket_addr(ep.addr),
            is_tcp: ep.is_tcp,
        };
        if self.neighbor_by_ep.contains_key(&ep) {
            return;
        }
        if let Some(existing) = self.outbound_hs.get(&ep)
            && now_ms.saturating_sub(existing.started_ms) < DIAL_RETRY_INTERVAL_MS
        {
            return;
        }
        let Ok((ek, dk)) = kem_keygen() else {
            return;
        };
        let mut init_nonce = [0u8; 16];
        if random_bytes(&mut init_nonce).is_err() {
            return;
        }
        self.outbound_hs.insert(
            ep,
            OutboundHandshake {
                answered_cookie: false,
                init_nonce,
                ek,
                dk,
                started_ms: now_ms,
                resp_sender_id: None,
                resp_nonce: [0u8; 16],
                resp_parts: Default::default(),
            },
        );
        // Pad the first contact to cover the maximum cookie response.
        let pkt = pb::NeighborHello {
            node: self.local_id.as_bytes(),
            nonce: &init_nonce,
            padding: &[0; 57],
        }
        .encode();
        self.enqueue(OutboundTrunkPacket {
            dst: ep,
            payload: pkt,
        });
    }

    pub fn on_tick(
        &mut self,
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        self.outbound_hs
            .retain(|_, h| now_ms.saturating_sub(h.started_ms) <= HANDSHAKE_TTL_MS);
        self.consumed.retain(|_, expiry| now_ms < *expiry);
        self.inbound_hs
            .retain(|h| now_ms.saturating_sub(h.created_ms) <= HANDSHAKE_TTL_MS);
        self.reassemblies
            .retain(|_, r| now_ms.saturating_sub(r.created_ms) <= REASSEMBLY_TTL_MS);
        for list in self.presence_by_client.values_mut() {
            list.retain(|p| now_ms < p.expires_ms);
        }
        self.presence_by_client.retain(|_, l| !l.is_empty());

        for neighbor in self.neighbors.values_mut() {
            if neighbor
                .previous
                .as_ref()
                .is_some_and(|(_, expiry)| now_ms >= *expiry)
            {
                neighbor.previous = None;
            }
        }

        // Expire dead neighbors and old LSAs.
        let mut topology_changed = false;
        let dead_ids: Vec<NodeId> = self
            .neighbors
            .iter()
            .filter(|(_, n)| now_ms.saturating_sub(n.last_rx_ms) > NEIGHBOR_IDLE_TIMEOUT_MS)
            .map(|(id, _)| *id)
            .collect();
        for id in dead_ids {
            if let Some(removed) = self.neighbors.remove(&id) {
                self.neighbor_by_ep.remove(&removed.ep);
                topology_changed = true;
            }
        }
        self.pending_pks
            .retain(|_, (_, since)| now_ms.saturating_sub(*since) <= REASSEMBLY_TTL_MS);
        let before_lsas = self.lsas.len();
        self.lsas
            .retain(|_, lsa| now_ms.saturating_sub(lsa.received_ms) <= LSA_TTL_MS);
        self.relay_pks.retain(|id, _| {
            *id == self.local_id || self.neighbors.contains_key(id) || self.lsas.contains_key(id)
        });
        self.short_to_full
            .retain(|_, id| self.relay_pks.contains_key(id));
        if self.lsas.len() != before_lsas {
            topology_changed = true;
        }

        // Dial configured & gossip-learned targets that are not currently connected.
        let target_keys: Vec<SocketAddr> = self.targets.keys().copied().collect();
        for key in target_keys {
            let (udp_opt, tcp_opt, udp_fails, last_dial) = {
                let t = &self.targets[&key];
                (t.udp_addr, t.tcp_addr, t.udp_failures, t.last_dial_ms)
            };
            let connected = udp_opt.is_some_and(|u| {
                self.neighbor_by_ep.contains_key(&TrunkEndpoint {
                    addr: u,
                    is_tcp: false,
                })
            }) || tcp_opt.is_some_and(|t| {
                self.neighbor_by_ep.contains_key(&TrunkEndpoint {
                    addr: t,
                    is_tcp: true,
                })
            });
            if connected {
                self.targets.get_mut(&key).unwrap().failed_dials = 0;
                continue;
            }
            if last_dial != 0 && now_ms.saturating_sub(last_dial) < DIAL_RETRY_INTERVAL_MS {
                continue;
            }
            let target = &self.targets[&key];
            if !target.is_static && target.failed_dials >= 8 {
                self.targets.remove(&key);
                for (is_tcp, addr) in [(false, udp_opt), (true, tcp_opt)] {
                    if let Some(addr) = addr {
                        self.outbound_hs.remove(&TrunkEndpoint { addr, is_tcp });
                    }
                }
                continue;
            }
            let prefer_tcp = udp_opt.is_none() || (tcp_opt.is_some() && udp_fails >= 2);
            let chosen = if prefer_tcp {
                tcp_opt.map(|a| TrunkEndpoint {
                    addr: a,
                    is_tcp: true,
                })
            } else {
                udp_opt.map(|a| TrunkEndpoint {
                    addr: a,
                    is_tcp: false,
                })
            };
            if let Some(ep) = chosen {
                if let Some(t) = self.targets.get_mut(&key) {
                    t.last_dial_ms = now_ms;
                    t.failed_dials = t.failed_dials.saturating_add(1);
                    if !ep.is_tcp {
                        t.udp_failures = t.udp_failures.saturating_add(1);
                    } else if !self.newly_needed_tcp_peers.contains(&ep.addr) {
                        self.newly_needed_tcp_peers.push(ep.addr);
                    }
                }
                self.start_handshake(ep, now_ms);
            }
        }

        // Close the previous sample and send one new authenticated probe.
        let neighbor_ids: Vec<NodeId> = self.neighbors.keys().copied().collect();
        for nid in neighbor_ids {
            let should_ping = self
                .neighbors
                .get(&nid)
                .is_some_and(|n| now_ms.saturating_sub(n.last_ping_ms) >= PING_INTERVAL_MS);
            if should_ping {
                if let Some(n) = self.neighbors.get_mut(&nid) {
                    n.last_ping_ms = now_ms;
                    n.quality.ping(now_ms);
                }
                let body = pb::Ping { sent_ms: now_ms }.encode();
                self.send_mac_frame_to_neighbor(nid, INNER_PING, &body);
            }
        }

        if topology_changed
            || (!self.neighbors.is_empty()
                && (self.last_lsa_ms == 0
                    || now_ms.saturating_sub(self.last_lsa_ms) >= LSA_REFRESH_INTERVAL_MS))
        {
            self.recompute_routes(now_ms);
            self.originate_and_flood_local_lsa(now_ms);
        }

        if !self.neighbors.is_empty()
            && (self.last_gossip_ms == 0
                || now_ms.saturating_sub(self.last_gossip_ms) >= GOSSIP_INTERVAL_MS)
        {
            self.broadcast_gossip(now_ms);
        }

        self.publications_left = PRESENCE_BATCH;
        self.query_replies_left = QUERY_BATCH;
        let live: HashSet<_> = live_local_clients
            .iter()
            .map(|&(id, slot, _)| (id, slot))
            .collect();
        self.local_published_at.retain(|key, _| live.contains(key));
        if self.directory.is_empty() {
            return;
        }
        // Keep the cursor when topology changes invalidate every timestamp.
        // Repeated churn must not starve the end of the slot list.
        for _ in 0..live_local_clients.len() {
            if self.publications_left == 0 {
                break;
            }
            self.presence_cursor %= live_local_clients.len();
            let (id, slot, addr) = live_local_clients[self.presence_cursor];
            self.presence_cursor += 1;
            self.publish_local_client_presence(id, slot, addr, now_ms);
        }
    }

    fn sign_presence(
        &self,
        client: NodeId,
        slot: u16,
        direct: Option<SocketAddr>,
        sequence: u64,
    ) -> Option<Vec<u8>> {
        let message = pb::Presence {
            domain: PRESENCE,
            client: client.as_bytes(),
            home: self.local_id.as_bytes(),
            slot: slot.into(),
            direct: &encode_endpoint(direct),
            sequence,
        }
        .encode();
        signed(&self.local_seed, &message, &[])
    }

    pub fn publish_local_client_presence(
        &mut self,
        client_id: NodeId,
        slot_idx: u16,
        direct_addr: Option<SocketAddr>,
        now_ms: u64,
    ) {
        if client_id == NodeId::ZERO || self.directory.is_empty() {
            return;
        }
        let key = (client_id, slot_idx);
        if self.publications_left == 0
            || self.outbox.len() + HRW_REPLICAS * SIGNED_BLOB_CHUNKS > MAX_OUTBOX
            || self
                .local_published_at
                .get(&key)
                .is_some_and(|&(last, addr)| {
                    addr == direct_addr && now_ms.saturating_sub(last) < PRESENCE_REPUBLISH_MS
                })
        {
            return;
        }
        self.publications_left -= 1;
        self.local_published_at.insert(key, (now_ms, direct_addr));
        self.local_presence_seq = self.local_presence_seq.saturating_add(1);
        let seq = self.local_presence_seq;

        let Some(blob) = self.sign_presence(client_id, slot_idx, direct_addr, seq) else {
            return;
        };
        let shards = self.select_hrw_relays(&client_id, HRW_REPLICAS);
        for shard_id in shards {
            if shard_id == self.local_id {
                continue;
            }
            let dst_short = shard_id.short_relay_id();
            self.send_routed_signed_blob(
                INNER_PRESENCE_CHUNK,
                dst_short,
                MAX_DIRECTORY_HOPS,
                &blob,
            );
        }
    }

    pub fn initiate_route_query(&mut self, target_client_id: NodeId) -> bool {
        if target_client_id == NodeId::ZERO || self.directory.is_empty() {
            return false;
        }
        let shards = self.select_hrw_relays(&target_client_id, HRW_REPLICAS);
        let mut sent_any = false;
        let query_id = self.alloc_msg_id();
        for shard_id in shards {
            if shard_id == self.local_id {
                continue;
            }
            let shard_short = shard_id.short_relay_id();
            let Some(hop) = self.directory.get(&shard_short) else {
                continue;
            };
            let Some(&neighbor_id) = self.neighbor_by_ep.get(&hop.neighbor_ep) else {
                continue;
            };
            let body = pb::Query {
                ttl: hop.hops.into(),
                destination: &shard_short,
                requester: &self.local_short,
                id: query_id,
                target: target_client_id.as_bytes(),
            }
            .encode();
            self.send_mac_frame_to_neighbor(neighbor_id, INNER_ROUTE_QUERY, &body);
            sent_any = true;
        }
        sent_any
    }

    pub fn on_packet(
        &mut self,
        ep: TrunkEndpoint,
        datagram: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        if !is_federation_packet(datagram) {
            return None;
        }
        let ep = TrunkEndpoint {
            addr: canonicalize_socket_addr(ep.addr),
            is_tcp: ep.is_tcp,
        };
        match pb::packet_kind(datagram) {
            pb::PACKET_NEIGHBOR_HELLO => self.on_peer_hello(ep, datagram, now_ms),
            pb::PACKET_NEIGHBOR_COOKIE => self.on_peer_cookie(ep, datagram, now_ms),
            pb::PACKET_AUTH_INIT => {
                self.on_auth_init_chunk(ep, datagram, live_local_clients, now_ms)
            }
            pb::PACKET_AUTH_REPLY => {
                self.on_auth_resp_chunk(ep, datagram, live_local_clients, now_ms)
            }
            pb::PACKET_AUTHENTICATED => {
                return self.on_mac_frame(ep, datagram, live_local_clients, now_ms);
            }
            _ => {}
        }
        None
    }

    fn on_peer_hello(&mut self, ep: TrunkEndpoint, d: &[u8], now_ms: u64) {
        let Some(hello) = pb::NeighborHello::read(d) else {
            return;
        };
        let Some(sender_id) = node(hello.node) else {
            return;
        };
        if !self.relay_allowed(&sender_id) {
            return;
        }
        let Ok(nonce) = <[u8; 16]>::try_from(hello.nonce) else {
            return;
        };
        if !self.hello_work.take(now_ms, 128) {
            return;
        }
        let bucket = now_ms / COOKIE_BUCKET_MS;
        let tag = self.cookie_tag(bucket, ep, &sender_id, &nonce);

        let reply = pb::NeighborCookie {
            node: hello.node,
            nonce: &nonce,
            bucket,
            cookie: &tag,
        }
        .encode();
        if reply.len() > d.len() {
            return;
        }
        self.enqueue(OutboundTrunkPacket {
            dst: ep,
            payload: reply,
        });
    }

    fn on_peer_cookie(&mut self, ep: TrunkEndpoint, d: &[u8], _now_ms: u64) {
        let Some(cookie) = pb::NeighborCookie::read(d) else {
            return;
        };
        let Some(hs) = self.outbound_hs.get_mut(&ep) else {
            return;
        };
        if hs.answered_cookie
            || cookie.node != self.local_id.as_bytes()
            || cookie.nonce != hs.init_nonce
            || cookie.cookie.len() != 48
        {
            return;
        }
        hs.answered_cookie = true;
        let init_nonce = hs.init_nonce;
        let ek = hs.ek;

        let transcript = pb::Auth {
            domain: INIT,
            signer: self.local_id.as_bytes(),
            nonce: &init_nonce,
            kem: &ek,
            udp: &encode_endpoint(self.adv_udp),
            tcp: &encode_endpoint(self.adv_tcp),
            ..Default::default()
        }
        .encode();
        let Some(blob) = signed(&self.local_seed, &transcript, self.local_pk.as_bytes()) else {
            return;
        };
        if blob.len().div_ceil(AUTH_CHUNK_CAP) != AUTH_CHUNKS {
            return;
        }
        for idx in 0..AUTH_CHUNKS {
            let start = idx * AUTH_CHUNK_CAP;
            let end = ((idx + 1) * AUTH_CHUNK_CAP).min(blob.len());
            let part = &blob[start..end];
            let frame = pb::AuthInit {
                index: idx as u32,
                node: self.local_id.as_bytes(),
                nonce: &init_nonce,
                bucket: cookie.bucket,
                cookie: cookie.cookie,
                payload: part,
            }
            .encode();
            self.enqueue(OutboundTrunkPacket {
                dst: ep,
                payload: frame,
            });
        }
    }

    fn on_auth_init_chunk(
        &mut self,
        ep: TrunkEndpoint,
        d: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let Some(frame) = pb::AuthInit::read(d) else {
            return;
        };
        let idx = frame.index as usize;
        if idx >= AUTH_CHUNKS
            || frame.payload.is_empty()
            || frame.payload.len() > AUTH_CHUNK_CAP
            || (idx + 1 < AUTH_CHUNKS && frame.payload.len() != AUTH_CHUNK_CAP)
        {
            return;
        }
        let Some(sender_id) = node(frame.node) else {
            return;
        };
        let Ok(init_nonce) = <[u8; 16]>::try_from(frame.nonce) else {
            return;
        };
        if !self.relay_allowed(&sender_id) || !self.can_accept_dynamic_subnet(ep, sender_id) {
            return;
        }
        let bucket = frame.bucket;
        let Ok(ctag) = <[u8; 48]>::try_from(frame.cookie) else {
            return;
        };
        if self.consumed.contains_key(&(sender_id, init_nonce))
            || !self.verify_cookie(bucket, &ctag, ep, &sender_id, &init_nonce, now_ms)
        {
            return;
        }

        let pos = self
            .inbound_hs
            .iter()
            .position(|a| a.ep == ep && a.sender_id == sender_id && a.init_nonce == init_nonce);
        let slot = match pos {
            Some(i) => i,
            None => {
                // Claimed IDs are unverified. Bound pending work by source
                // even on allowlisted meshes, without evicting other peers.
                if self.inbound_hs.len() >= MAX_PENDING_HANDSHAKES
                    || self
                        .inbound_hs
                        .iter()
                        .filter(|a| {
                            a.ep.addr.ip() == ep.addr.ip()
                                || SubnetBucket::from_addr(a.ep.addr)
                                    == SubnetBucket::from_addr(ep.addr)
                        })
                        .count()
                        >= 4
                {
                    return;
                }
                self.inbound_hs.push(InboundAuthAssembly {
                    ep,
                    sender_id,
                    init_nonce,
                    created_ms: now_ms,
                    parts: Default::default(),
                });
                self.inbound_hs.len() - 1
            }
        };
        self.inbound_hs[slot].parts[idx] = Some(frame.payload.to_vec());
        if self.inbound_hs[slot].parts.iter().any(Option::is_none) {
            return;
        }
        let completed = self.inbound_hs.swap_remove(slot);
        if !self.auth_work.take(now_ms, MAX_PENDING_HANDSHAKES) {
            return;
        }
        // Consume before expensive verification, even if the signature is
        // invalid. A fresh handshake uses a fresh nonce. The work window
        // bounds consumption to 24 nonces per second for two cookie periods.
        self.consumed.insert(
            (sender_id, init_nonce),
            now_ms.saturating_add(2 * COOKIE_BUCKET_MS),
        );
        let mut blob = Vec::with_capacity(6500);
        for p in completed.parts.into_iter().flatten() {
            blob.extend_from_slice(&p);
        }
        let Some(AuthenticatedPeer {
            key: peer_pk,
            kem: ek,
            udp: peer_adv_udp,
            tcp: peer_adv_tcp,
        }) = verify_auth::<KEM_EK_SIZE>(&blob, &sender_id, &self.local_id, &init_nonce, None)
        else {
            return;
        };
        let Ok((ct, ss)) = kem_encaps(&ek) else {
            return;
        };
        let mut resp_nonce = [0u8; 16];
        if random_bytes(&mut resp_nonce).is_err() {
            return;
        }

        let transcript = pb::Auth {
            domain: RESP,
            signer: self.local_id.as_bytes(),
            peer: sender_id.as_bytes(),
            nonce: &init_nonce,
            responder_nonce: &resp_nonce,
            kem: &ct,
            udp: &encode_endpoint(self.adv_udp),
            tcp: &encode_endpoint(self.adv_tcp),
        }
        .encode();
        let Some(resp_blob) = signed(&self.local_seed, &transcript, self.local_pk.as_bytes())
        else {
            return;
        };
        if resp_blob.len().div_ceil(AUTH_CHUNK_CAP) != AUTH_CHUNKS {
            return;
        }
        for r_idx in 0..AUTH_CHUNKS {
            let start = r_idx * AUTH_CHUNK_CAP;
            let end = ((r_idx + 1) * AUTH_CHUNK_CAP).min(resp_blob.len());
            let part = &resp_blob[start..end];
            let frame = pb::AuthReply {
                index: r_idx as u32,
                node: self.local_id.as_bytes(),
                nonce: &init_nonce,
                responder_nonce: &resp_nonce,
                payload: part,
            }
            .encode();
            self.enqueue(OutboundTrunkPacket {
                dst: ep,
                payload: frame,
            });
        }

        let (rx_key, tx_key) =
            derive_trunk_keys(&ss.0, &sender_id, &self.local_id, &init_nonce, &resp_nonce);
        self.install_neighbor(
            sender_id,
            peer_pk,
            ep,
            peer_adv_udp,
            peer_adv_tcp,
            tx_key,
            rx_key,
            10,
            live_local_clients,
            now_ms,
        );
    }

    fn on_auth_resp_chunk(
        &mut self,
        ep: TrunkEndpoint,
        d: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let Some(frame) = pb::AuthReply::read(d) else {
            return;
        };
        let idx = frame.index as usize;
        if idx >= AUTH_CHUNKS
            || frame.payload.is_empty()
            || frame.payload.len() > AUTH_CHUNK_CAP
            || (idx + 1 < AUTH_CHUNKS && frame.payload.len() != AUTH_CHUNK_CAP)
        {
            return;
        }
        let Some(sender_id) = node(frame.node) else {
            return;
        };
        let Ok(init_nonce) = <[u8; 16]>::try_from(frame.nonce) else {
            return;
        };
        if !self.relay_allowed(&sender_id) || !self.can_accept_dynamic_subnet(ep, sender_id) {
            return;
        }
        let Ok(resp_nonce) = <[u8; 16]>::try_from(frame.responder_nonce) else {
            return;
        };
        let Some(hs) = self.outbound_hs.get_mut(&ep) else {
            return;
        };
        if hs.init_nonce != init_nonce {
            return;
        }
        if let Some(prev_id) = hs.resp_sender_id {
            if prev_id != sender_id || hs.resp_nonce != resp_nonce {
                return;
            }
        } else {
            hs.resp_sender_id = Some(sender_id);
            hs.resp_nonce = resp_nonce;
        }
        hs.resp_parts[idx] = Some(frame.payload.to_vec());
        if hs.resp_parts.iter().any(Option::is_none) {
            return;
        }

        let completed = self.outbound_hs.remove(&ep).unwrap();
        let mut blob = Vec::with_capacity(6400);
        for p in completed.resp_parts.into_iter().flatten() {
            blob.extend_from_slice(&p);
        }
        let Some(AuthenticatedPeer {
            key: peer_pk,
            kem: ct,
            udp: peer_adv_udp,
            tcp: peer_adv_tcp,
        }) = verify_auth::<KEM_CT_SIZE>(
            &blob,
            &sender_id,
            &self.local_id,
            &init_nonce,
            Some(&resp_nonce),
        )
        else {
            return;
        };
        let Ok(ss) = kem_decaps(&completed.dk, &ct) else {
            return;
        };
        let (tx_key, rx_key) =
            derive_trunk_keys(&ss.0, &self.local_id, &sender_id, &init_nonce, &resp_nonce);
        let init_rtt = u32::try_from(now_ms.saturating_sub(completed.started_ms).clamp(1, 10_000))
            .unwrap_or(10);
        self.install_neighbor(
            sender_id,
            peer_pk,
            ep,
            peer_adv_udp,
            peer_adv_tcp,
            tx_key,
            rx_key,
            init_rtt,
            live_local_clients,
            now_ms,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn install_neighbor(
        &mut self,
        relay_id: NodeId,
        pk: PublicKey,
        ep: TrunkEndpoint,
        adv_udp: Option<SocketAddr>,
        adv_tcp: Option<SocketAddr>,
        tx_key: Secret<32>,
        rx_key: Secret<32>,
        init_rtt_ms: u32,
        _live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let short_id = relay_id.short_relay_id();
        if !self.register_relay_pk(relay_id, pk) {
            return;
        }
        if let Some(t) = self.targets.get_mut(&ep.addr)
            && !ep.is_tcp
        {
            t.udp_failures = 0;
        }

        let prev_rx = if let Some(old) = self.neighbors.remove(&relay_id) {
            self.neighbor_by_ep.remove(&old.ep);
            // Prefer UDP trunk over TCP trunk if an active UDP trunk is already fresh!
            if !old.ep.is_tcp && ep.is_tcp && now_ms.saturating_sub(old.last_rx_ms) < 5_000 {
                self.neighbor_by_ep.insert(old.ep, relay_id);
                self.neighbors.insert(relay_id, old);
                return;
            }
            Some((old.rx, now_ms.saturating_add(10_000)))
        } else {
            None
        };

        self.neighbor_by_ep.insert(ep, relay_id);
        self.neighbors.insert(
            relay_id,
            AuthenticatedNeighbor {
                relay_id,
                short_id,
                ep,
                adv_udp,
                adv_tcp,
                tx_key,
                rx: ReceiveKey {
                    key: rx_key,
                    highest_rx_seq: 0,
                    rx_window_mask: 0,
                    partial: HashMap::new(),
                },
                previous: prev_rx,
                tx_seq: 1,
                quality: TrunkQuality::new(init_rtt_ms),
                last_rx_ms: now_ms,
                last_ping_ms: now_ms,
            },
        );

        // Exchange known relay public keys, cached LSAs, and originate a fresh LSA immediately!
        let known_pks: Vec<(NodeId, PublicKey)> =
            self.relay_pks.iter().map(|(&id, &k)| (id, k)).collect();
        for (kid, kpk) in known_pks {
            if kid != relay_id {
                self.send_pk_to_neighbor(relay_id, kid, &kpk);
            }
        }
        let existing_lsas: Vec<Vec<u8>> = self
            .lsas
            .values()
            .map(|l| l.raw_signed_blob.clone())
            .collect();
        for raw_lsa in existing_lsas {
            self.send_signed_blob_to_neighbor(relay_id, INNER_LSA_CHUNK, [0u8; 8], 1, &raw_lsa);
        }

        self.recompute_routes(now_ms);
        self.originate_and_flood_local_lsa(now_ms);
        self.broadcast_gossip(now_ms);

        self.local_published_at.clear();
    }

    fn register_relay_pk(&mut self, relay_id: NodeId, pk: PublicKey) -> bool {
        if self.relay_pks.contains_key(&relay_id) {
            return true;
        }
        if self.relay_pks.len() >= MAX_GRAPH_RELAYS
            || self.short_to_full.contains_key(&relay_id.short_relay_id())
        {
            return false;
        }
        self.pending_pks.remove(&relay_id);
        self.relay_pks.insert(relay_id, pk);
        self.short_to_full
            .insert(relay_id.short_relay_id(), relay_id);
        true
    }

    fn send_mac_frame_to_neighbor(&mut self, neighbor_id: NodeId, inner_kind: u8, body: &[u8]) {
        if let Some(packet) = self.mac_packet(neighbor_id, inner_kind, body) {
            self.enqueue(packet);
        }
    }

    pub(crate) fn wrap_trunk(
        &mut self,
        ep: TrunkEndpoint,
        packet: &[u8],
    ) -> Option<Vec<OutboundTrunkPacket>> {
        let id = self.neighbor_id(ep)?;
        if packet.is_empty() || packet.len() > UDP_CAP {
            return None;
        }
        if packet.len() <= TRUNK_BODY {
            return Some(vec![self.mac_packet(id, INNER_TRUNK, packet)?]);
        }
        let (head, tail) = packet.split_at(TRUNK_BODY);
        Some(vec![
            self.mac_packet(id, INNER_HEAD, head)?,
            self.mac_packet(id, INNER_TAIL, tail)?,
        ])
    }

    fn mac_packet(
        &mut self,
        neighbor_id: NodeId,
        inner_kind: u8,
        body: &[u8],
    ) -> Option<OutboundTrunkPacket> {
        let n = self.neighbors.get_mut(&neighbor_id)?;
        let seq = n.tx_seq;
        n.tx_seq = n.tx_seq.checked_add(1)?;

        let message = pb::Control {
            kind: inner_kind.into(),
            source: &self.local_short,
            sequence: seq,
            body,
        }
        .encode();
        let mac = hmac_sha384(&n.tx_key.0, &message);
        let frame = pb::Authenticated {
            message: &message,
            mac: &mac[..32],
        }
        .encode();
        (frame.len() <= UDP_CAP).then_some(OutboundTrunkPacket {
            dst: n.ep,
            payload: frame,
        })
    }

    fn on_mac_frame(
        &mut self,
        ep: TrunkEndpoint,
        d: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let frame = pb::Authenticated::read(d)?;
        if frame.mac.len() != 32 {
            return None;
        }
        let message = pb::Control::read(frame.message)?;
        let Ok(inner_kind) = u8::try_from(message.kind) else {
            return None;
        };
        let &neighbor_id = self.neighbor_by_ep.get(&ep)?;
        let seq = message.sequence;
        let wire_tag = frame.mac;
        let body = message.body;
        let mac_in = frame.message;
        {
            let n = self.neighbors.get_mut(&neighbor_id)?;
            if message.source != n.short_id {
                return None;
            }
            // Select the authenticating generation before changing any
            // replay state. A duplicate never falls through to another key.
            let rx = if n.rx.authenticates(mac_in, wire_tag) {
                &mut n.rx
            } else if let Some((old, expiry)) = &mut n.previous
                && now_ms < *expiry
                && old.authenticates(mac_in, wire_tag)
            {
                old
            } else {
                return None;
            };
            if !rx.accept_seq(seq) {
                return None;
            }
            n.last_rx_ms = now_ms;
            if matches!(inner_kind, INNER_TRUNK | INNER_HEAD | INNER_TAIL) {
                return rx.trunk(inner_kind, seq, body);
            }
        }

        match inner_kind {
            INNER_PING if pb::Ping::read(body).is_some() => {
                self.send_mac_frame_to_neighbor(neighbor_id, INNER_PONG, body);
            }
            INNER_PONG => {
                let pb::Ping { sent_ms } = pb::Ping::read(body)?;
                if let Some(n) = self.neighbors.get_mut(&neighbor_id) {
                    n.quality.pong(sent_ms, now_ms);
                }
            }
            INNER_GOSSIP_RELAYS => self.on_gossip_relays(ep, body),
            INNER_PK_CHUNK => self.on_pk_chunk(neighbor_id, body, now_ms),
            INNER_LSA_CHUNK => self.on_signed_blob_chunk(
                neighbor_id,
                INNER_LSA_CHUNK,
                body,
                live_local_clients,
                now_ms,
            ),
            INNER_PRESENCE_CHUNK => self.on_signed_blob_chunk(
                neighbor_id,
                INNER_PRESENCE_CHUNK,
                body,
                live_local_clients,
                now_ms,
            ),
            INNER_ROUTE_QUERY => self.on_route_query(neighbor_id, body, live_local_clients, now_ms),
            _ => {}
        }
        None
    }

    fn broadcast_gossip(&mut self, now_ms: u64) {
        self.last_gossip_ms = now_ms;
        let mut entries: Vec<(NodeId, Option<SocketAddr>, Option<SocketAddr>)> = Vec::new();
        if self.adv_udp.is_some() || self.adv_tcp.is_some() {
            entries.push((self.local_id, self.adv_udp, self.adv_tcp));
        }
        for n in self.neighbors.values() {
            if entries.len() >= 12 {
                break;
            }
            let u = n.adv_udp.or_else(|| (!n.ep.is_tcp).then_some(n.ep.addr));
            let t = n.adv_tcp.or_else(|| n.ep.is_tcp.then_some(n.ep.addr));
            if u.is_some() || t.is_some() {
                entries.push((n.relay_id, u, t));
            }
        }
        for lsa in self.lsas.values() {
            if entries.len() >= 12 {
                break;
            }
            if !entries.iter().any(|(id, _, _)| *id == lsa.origin_id)
                && (lsa.adv_udp.is_some() || lsa.adv_tcp.is_some())
            {
                entries.push((lsa.origin_id, lsa.adv_udp, lsa.adv_tcp));
            }
        }

        let advertised: Vec<_> = entries
            .into_iter()
            .map(|(id, u, t)| {
                pb::Advertisement {
                    relay: id.as_bytes(),
                    udp: &encode_endpoint(u),
                    tcp: &encode_endpoint(t),
                }
                .encode()
            })
            .collect();
        // Two full IPv6 endpoints can take a twelve-entry batch over the MTU.
        let mut gossip = pb::Gossip {
            entries: advertised.iter().map(Vec::as_slice).collect(),
        };
        let body = loop {
            let body = gossip.encode();
            if body.len() <= UDP_CAP - 64 {
                break body;
            }
            gossip.entries.pop();
        };
        let nids: Vec<NodeId> = self.neighbors.keys().copied().collect();
        for nid in nids {
            self.send_mac_frame_to_neighbor(nid, INNER_GOSSIP_RELAYS, &body);
        }
    }

    fn on_gossip_relays(&mut self, source: TrunkEndpoint, body: &[u8]) {
        if !self.enable_gossip || body.is_empty() {
            return;
        }
        let Some(gossip) = pb::Gossip::read(body) else {
            return;
        };
        if gossip.entries.len() > 16 {
            return;
        }
        for entry in gossip.entries {
            if self.targets.len() >= MAX_AUTO_GOSSIP_PEERS {
                break;
            }
            let Some(ad) = pb::Advertisement::read(entry) else {
                continue;
            };
            let Some(rid) = node(ad.relay) else { continue };
            if !self.relay_allowed(&rid) || self.neighbors.contains_key(&rid) {
                continue;
            }
            let (Some(u_opt), Some(t_opt)) = (decode_endpoint(ad.udp), decode_endpoint(ad.tcp))
            else {
                continue;
            };
            let source_ip = canonicalize_socket_addr(source.addr).ip();
            let validate = |addr| {
                let addr = canonicalize_socket_addr(addr);
                (Some(addr) != self.adv_udp
                    && Some(addr) != self.adv_tcp
                    && ncmesh::service::is_valid_relay_hint_addr(addr, Some(source_ip)))
                .then_some(addr)
            };
            let u_opt = u_opt.and_then(validate);
            let t_opt = t_opt.and_then(validate);
            let Some(primary_key) = u_opt.or(t_opt) else {
                continue;
            };
            let bucket = SubnetBucket::from_addr(primary_key);
            let subnet_taken = self
                .targets
                .keys()
                .any(|&a| SubnetBucket::from_addr(a) == bucket);
            if subnet_taken {
                continue;
            }
            self.targets.insert(
                primary_key,
                DiscoveredRelayTarget {
                    udp_addr: u_opt,
                    tcp_addr: t_opt,
                    is_static: false,
                    udp_failures: 0,
                    last_dial_ms: 0,
                    failed_dials: 0,
                },
            );
            if u_opt.is_none()
                && let Some(ta) = t_opt
                && !self.newly_needed_tcp_peers.contains(&ta)
            {
                self.newly_needed_tcp_peers.push(ta);
            }
        }
    }

    fn send_pk_to_neighbor(&mut self, neighbor_id: NodeId, owner_id: NodeId, pk: &PublicKey) {
        let msg_id = self.alloc_msg_id();
        for idx in 0..PK_CHUNKS {
            let start = idx * PK_CHUNK_SIZE;
            let end = start + PK_CHUNK_SIZE;
            let body = pb::Part {
                id: msg_id,
                index: idx as u32,
                total: PK_CHUNKS as u32,
                owner: owner_id.as_bytes(),
                payload: &pk.as_bytes()[start..end],
                ..Default::default()
            }
            .encode();
            self.send_mac_frame_to_neighbor(neighbor_id, INNER_PK_CHUNK, &body);
        }
    }

    fn on_pk_chunk(&mut self, from_neighbor: NodeId, body: &[u8], now_ms: u64) {
        let Some(part) = pb::Part::read(body) else {
            return;
        };
        let idx = part.index as usize;
        let msg_id = part.id;
        if part.payload.len() != PK_CHUNK_SIZE
            || part.total as usize != PK_CHUNKS
            || idx >= PK_CHUNKS
        {
            return;
        }
        let Some(owner_id) = node(part.owner) else {
            return;
        };
        if !self.relay_allowed(&owner_id) || self.relay_pks.contains_key(&owner_id) {
            return;
        }
        let rkey = (from_neighbor.short_relay_id(), INNER_PK_CHUNK, msg_id);
        if !self.reassemblies.contains_key(&rkey) && self.reassemblies.len() >= MAX_REASSEMBLIES {
            return;
        }
        let entry = self
            .reassemblies
            .entry(rkey)
            .or_insert_with(|| ChunkAssembly {
                total_chunks: PK_CHUNKS,
                created_ms: now_ms,
                parts: vec![None; PK_CHUNKS],
            });
        entry.parts[idx] = Some(part.payload.to_vec());
        if entry.parts.iter().any(Option::is_none) {
            return;
        }
        let done = self.reassemblies.remove(&rkey).unwrap();
        let mut raw_pk = [0u8; PublicKey::SIZE];
        raw_pk[..PK_CHUNK_SIZE].copy_from_slice(done.parts[0].as_ref().unwrap());
        raw_pk[PK_CHUNK_SIZE..].copy_from_slice(done.parts[1].as_ref().unwrap());
        let Ok(verified_pk) = enroll_key_check(&raw_pk, &owner_id, &self.local_id) else {
            return;
        };
        // A signed LSA promotes this key. Never advertise a candidate.
        if self.pending_pks.len() >= MAX_GRAPH_RELAYS
            && let Some(oldest) = self
                .pending_pks
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(&id, _)| id)
        {
            self.pending_pks.remove(&oldest);
        }
        self.pending_pks.insert(owner_id, (verified_pk, now_ms));
    }

    fn send_signed_blob_to_neighbor(
        &mut self,
        neighbor_id: NodeId,
        inner_kind: u8,
        dst_short: [u8; RELAY_SHORT_ID_SIZE],
        ctl_ttl: u8,
        blob: &[u8],
    ) {
        let msg_id = self.alloc_msg_id();
        let total = blob.len().div_ceil(SIGNED_BLOB_CHUNK_CAP);
        if total == 0 || total > SIGNED_BLOB_CHUNKS {
            return;
        }
        for idx in 0..total {
            let start = idx * SIGNED_BLOB_CHUNK_CAP;
            let end = ((idx + 1) * SIGNED_BLOB_CHUNK_CAP).min(blob.len());
            let part = &blob[start..end];
            let body = pb::Part {
                id: msg_id,
                index: idx as u32,
                total: total as u32,
                ttl: ctl_ttl.into(),
                destination: &dst_short,
                payload: part,
                ..Default::default()
            }
            .encode();
            self.send_mac_frame_to_neighbor(neighbor_id, inner_kind, &body);
        }
    }

    fn send_routed_signed_blob(
        &mut self,
        inner_kind: u8,
        dst_short: [u8; RELAY_SHORT_ID_SIZE],
        ctl_ttl: u8,
        blob: &[u8],
    ) {
        if ctl_ttl == 0 || dst_short == self.local_short {
            return;
        }
        let Some(hop) = self.directory.get(&dst_short).filter(|r| r.hops <= ctl_ttl) else {
            return;
        };
        let Some(&neighbor_id) = self.neighbor_by_ep.get(&hop.neighbor_ep) else {
            return;
        };
        self.send_signed_blob_to_neighbor(neighbor_id, inner_kind, dst_short, hop.hops, blob);
    }

    fn originate_and_flood_local_lsa(&mut self, now_ms: u64) {
        self.last_lsa_ms = now_ms;
        self.local_lsa_seq = self.local_lsa_seq.saturating_add(1);
        let seq = self.local_lsa_seq;

        let mut neigh_list: Vec<([u8; RELAY_SHORT_ID_SIZE], u16)> = self
            .neighbors
            .values()
            .take(24)
            .map(|n| {
                (
                    n.short_id,
                    u16::try_from(n.quality.cost_ms()).unwrap_or(10_000),
                )
            })
            .collect();
        neigh_list.sort_by_key(|(s, _)| *s);

        let edges: Vec<_> = neigh_list
            .iter()
            .map(|(relay, cost)| {
                pb::Edge {
                    relay,
                    cost: u32::from(*cost),
                }
                .encode()
            })
            .collect();
        let payload = pb::LinkState {
            domain: LSA,
            origin: self.local_id.as_bytes(),
            sequence: seq,
            udp: &encode_endpoint(self.adv_udp),
            tcp: &encode_endpoint(self.adv_tcp),
            neighbors: edges.iter().map(Vec::as_slice).collect(),
        }
        .encode();
        let Some(blob) = signed(&self.local_seed, &payload, &[]) else {
            return;
        };
        let local_id = self.local_id;
        let local_pk = self.local_pk;
        let nids: Vec<NodeId> = self.neighbors.keys().copied().collect();
        for nid in nids {
            self.send_pk_to_neighbor(nid, local_id, &local_pk);
            self.send_signed_blob_to_neighbor(nid, INNER_LSA_CHUNK, [0u8; 8], 1, &blob);
        }
    }

    fn on_signed_blob_chunk(
        &mut self,
        from_neighbor: NodeId,
        inner_kind: u8,
        body: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let Some(chunk) = pb::Part::read(body) else {
            return;
        };
        let msg_id = chunk.id;
        let idx = chunk.index as usize;
        let total = chunk.total as usize;
        let Ok(ctl_ttl) = u8::try_from(chunk.ttl) else {
            return;
        };
        let Ok(dst_short) = <[u8; 8]>::try_from(chunk.destination) else {
            return;
        };
        let part = chunk.payload;
        if total == 0
            || total > SIGNED_BLOB_CHUNKS
            || idx >= total
            || part.len() > SIGNED_BLOB_CHUNK_CAP
        {
            return;
        }

        let rkey = (from_neighbor.short_relay_id(), inner_kind, msg_id);
        if !self.reassemblies.contains_key(&rkey) && self.reassemblies.len() >= MAX_REASSEMBLIES {
            return;
        }
        let entry = self
            .reassemblies
            .entry(rkey)
            .or_insert_with(|| ChunkAssembly {
                total_chunks: total,
                created_ms: now_ms,
                parts: vec![None; total],
            });
        if entry.total_chunks != total {
            self.reassemblies.remove(&rkey);
            return;
        }
        entry.parts[idx] = Some(part.to_vec());
        if entry.parts.iter().any(Option::is_none) {
            return;
        }
        let done = self.reassemblies.remove(&rkey).unwrap();
        let mut blob = Vec::with_capacity(total * SIGNED_BLOB_CHUNK_CAP);
        for p in done.parts.into_iter().flatten() {
            blob.extend_from_slice(&p);
        }

        if inner_kind == INNER_LSA_CHUNK {
            self.handle_complete_lsa(from_neighbor, blob, live_local_clients, now_ms);
        } else if inner_kind == INNER_PRESENCE_CHUNK {
            if dst_short != [0u8; 8] && dst_short != self.local_short {
                if ctl_ttl >= 2 {
                    self.send_routed_signed_blob(
                        INNER_PRESENCE_CHUNK,
                        dst_short,
                        ctl_ttl - 1,
                        &blob,
                    );
                }
                return;
            }
            self.handle_complete_presence(blob, now_ms);
        }
    }

    fn handle_complete_lsa(
        &mut self,
        from_neighbor: NodeId,
        blob: Vec<u8>,
        _live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let Some(s) = pb::Signed::read(&blob) else {
            return;
        };
        let Some(lsa) = pb::LinkState::read(s.message) else {
            return;
        };
        if lsa.domain != LSA || lsa.neighbors.len() > 24 {
            return;
        }
        let Some(origin_id) = node(lsa.origin) else {
            return;
        };
        let seq = lsa.sequence;
        if !self.relay_allowed(&origin_id)
            || self.lsas.get(&origin_id).is_some_and(|old| seq <= old.seq)
        {
            return;
        }
        let Some(&origin_pk) = self
            .relay_pks
            .get(&origin_id)
            .or_else(|| self.pending_pks.get(&origin_id).map(|(key, _)| key))
        else {
            return;
        };
        if !verified(&origin_pk, &s) {
            return;
        }
        let (Some(adv_udp), Some(adv_tcp)) = (decode_endpoint(lsa.udp), decode_endpoint(lsa.tcp))
        else {
            return;
        };
        let mut neighbors = Vec::with_capacity(lsa.neighbors.len());
        for raw in lsa.neighbors {
            let Some(edge) = pb::Edge::read(raw) else {
                return;
            };
            let (Ok(id), Ok(cost)) = (edge.relay.try_into(), u16::try_from(edge.cost)) else {
                return;
            };
            neighbors.push((id, cost.max(1)));
        }
        if !self.register_relay_pk(origin_id, origin_pk) {
            return;
        }
        let was_new_relay = !self.lsas.contains_key(&origin_id);
        self.lsas.insert(
            origin_id,
            VerifiedLsa {
                origin_id,
                origin_short: origin_id.short_relay_id(),
                seq,
                adv_udp,
                adv_tcp,
                neighbors,
                raw_signed_blob: blob.clone(),
                received_ms: now_ms,
            },
        );

        // Flood verified LSA to all other authenticated neighbors.
        let others: Vec<NodeId> = self
            .neighbors
            .keys()
            .copied()
            .filter(|&id| id != from_neighbor && id != origin_id)
            .collect();
        for nid in others {
            self.send_pk_to_neighbor(nid, origin_id, &origin_pk);
            self.send_signed_blob_to_neighbor(nid, INNER_LSA_CHUNK, [0u8; 8], 1, &blob);
        }

        let prev_route_count = self.directory.len();
        self.recompute_routes(now_ms);
        if was_new_relay || self.directory.len() != prev_route_count {
            self.local_published_at.clear();
        }
    }

    fn handle_complete_presence(&mut self, blob: Vec<u8>, now_ms: u64) {
        let Some(s) = pb::Signed::read(&blob) else {
            return;
        };
        let Some(p) = pb::Presence::read(s.message) else {
            return;
        };
        let (Some(client_id), Some(home_relay_id)) = (node(p.client), node(p.home)) else {
            return;
        };
        if p.domain != PRESENCE || client_id == NodeId::ZERO || !self.relay_allowed(&home_relay_id)
        {
            return;
        }
        let Some(home_pk) = self.relay_pks.get(&home_relay_id) else {
            return;
        };
        if !verified(home_pk, &s) {
            return;
        }
        let Ok(slot_idx) = u16::try_from(p.slot) else {
            return;
        };
        let Some(direct_addr) = decode_endpoint(p.direct) else {
            return;
        };
        let seq = p.sequence;
        let total_records: usize = self.presence_by_client.values().map(Vec::len).sum();
        if total_records >= MAX_PRESENCE_RECORDS
            && !self.presence_by_client.contains_key(&client_id)
        {
            return;
        }

        let rec = SignedPresence {
            client_id,
            home_relay_id,
            home_short: home_relay_id.short_relay_id(),
            slot_idx,
            direct_addr,
            seq,
            raw_signed_blob: blob,
            expires_ms: now_ms.saturating_add(PRESENCE_TTL_MS),
        };
        let list = self.presence_by_client.entry(client_id).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|p| p.home_relay_id == home_relay_id && p.slot_idx == slot_idx)
        {
            if seq >= existing.seq {
                *existing = rec;
            }
        } else {
            if list.len() >= 4 {
                list.remove(0);
            }
            list.push(rec);
        }
        if !self.resolved_clients.contains(&client_id) {
            self.resolved_clients.push(client_id);
        }
    }

    fn on_route_query(
        &mut self,
        _from_neighbor: NodeId,
        body: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let Some(mut query) = pb::Query::read(body) else {
            return;
        };
        let Ok(ctl_ttl) = u8::try_from(query.ttl) else {
            return;
        };
        let Ok(dst_short) = <[u8; 8]>::try_from(query.destination) else {
            return;
        };
        let Ok(requester_short) = <[u8; 8]>::try_from(query.requester) else {
            return;
        };
        let Some(target_client_id) = node(query.target) else {
            return;
        };
        if dst_short != self.local_short {
            if ctl_ttl >= 2
                && let Some(hop) = self.directory.get(&dst_short).filter(|r| r.hops < ctl_ttl)
                && let Some(&nid) = self.neighbor_by_ep.get(&hop.neighbor_ep)
            {
                query.ttl = hop.hops.into();
                let fwd = query.encode();
                self.send_mac_frame_to_neighbor(nid, INNER_ROUTE_QUERY, &fwd);
            }
            return;
        }

        // The server supplies a snapshot sorted by client ID once per tick.
        let first = live_local_clients.partition_point(|(id, _, _)| id.0 < target_client_id.0);
        for &(cid, slot_idx, direct_opt) in &live_local_clients[first..] {
            if cid != target_client_id || self.query_replies_left == 0 {
                break;
            }
            self.query_replies_left -= 1;
            self.local_presence_seq = self.local_presence_seq.saturating_add(1);
            let seq = self.local_presence_seq;
            if let Some(blob) = self.sign_presence(cid, slot_idx, direct_opt, seq) {
                self.send_routed_signed_blob(
                    INNER_PRESENCE_CHUNK,
                    requester_short,
                    MAX_DIRECTORY_HOPS,
                    &blob,
                );
            }
        }

        let cached_blobs: Vec<Vec<u8>> = self
            .presence_by_client
            .get(&target_client_id)
            .map(|list| {
                list.iter()
                    .filter(|p| now_ms < p.expires_ms)
                    .map(|p| p.raw_signed_blob.clone())
                    .collect()
            })
            .unwrap_or_default();
        for blob in cached_blobs {
            self.send_routed_signed_blob(
                INNER_PRESENCE_CHUNK,
                requester_short,
                MAX_DIRECTORY_HOPS,
                &blob,
            );
        }
    }

    /// Hop-constrained minimum-cost routing over two-way links in verified `ML-DSA-65`-signed LSAs.
    fn recompute_routes(&mut self, now_ms: u64) {
        let mut declared: HashMap<([u8; 8], [u8; 8]), u32> = HashMap::new();
        for n in self.neighbors.values() {
            declared.insert((self.local_short, n.short_id), n.quality.cost_ms());
        }
        for lsa in self.lsas.values() {
            if now_ms.saturating_sub(lsa.received_ms) > LSA_TTL_MS {
                continue;
            }
            for &(v_short, cost) in &lsa.neighbors {
                declared.insert((lsa.origin_short, v_short), u32::from(cost.max(1)));
            }
        }

        // Adjacency list admitting ONLY mutually-confirmed Two-Way edges `(u, v)`.
        let mut adj: HashMap<[u8; 8], Vec<([u8; 8], u32)>> = HashMap::new();
        for (&(u, v), &c_uv) in &declared {
            if u == v {
                continue;
            }
            if let Some(&c_vu) = declared.get(&(v, u)) {
                let sym_cost = c_uv.max(c_vu).max(1);
                adj.entry(u).or_default().push((v, sym_cost));
            }
        }

        let direct = self
            .neighbors
            .values()
            .map(|n| {
                let reverse = declared
                    .get(&(n.short_id, self.local_short))
                    .copied()
                    .unwrap_or(1);
                (
                    n.short_id,
                    RouteNextHop {
                        neighbor_ep: n.ep,
                        total_cost_ms: reverse.max(n.quality.cost_ms()),
                        hops: 1,
                    },
                )
            })
            .collect();
        self.directory = directory_routes(self.local_short, &direct, &adj);
        self.routes = bounded_routes(self.local_short, direct, &adj);
    }

    /// Selects up to `k` `/24` (IPv4) and `/48` (IPv6) subnet-diverse reachable relays
    /// ordered by Highest Random Weight (`SHA-384(HRW || target_id || relay_id)`).
    fn select_hrw_relays(&self, target_client_id: &NodeId, k: usize) -> Vec<NodeId> {
        let mut candidates: Vec<(u64, NodeId, Option<SubnetBucket>)> = Vec::new();

        let self_bucket = self.adv_udp.or(self.adv_tcp).map(SubnetBucket::from_addr);
        candidates.push((
            hrw_score(target_client_id, &self.local_id),
            self.local_id,
            self_bucket,
        ));

        for short in self.directory.keys() {
            let Some(&rid) = self.short_to_full.get(short) else {
                continue;
            };
            // All relays rank the same advertised subnet. The observed trunk
            // endpoint can differ across NATs and between UDP and TCP neighbors.
            let bucket = self
                .lsas
                .get(&rid)
                .and_then(|l| l.adv_udp.or(l.adv_tcp))
                .or_else(|| {
                    self.neighbors
                        .get(&rid)
                        .and_then(|n| n.adv_udp.or(n.adv_tcp))
                })
                .map(SubnetBucket::from_addr);
            candidates.push((hrw_score(target_client_id, &rid), rid, bucket));
        }

        candidates.sort_by_key(|&(score, rid, _)| (Reverse(score), rid));
        let mut chosen = Vec::with_capacity(k);
        let mut used_subnets: Vec<SubnetBucket> = Vec::new();
        for (_, rid, bucket_opt) in &candidates {
            if chosen.len() >= k {
                break;
            }
            let Some(b) = bucket_opt else { continue };
            if !used_subnets.contains(b) {
                used_subnets.push(*b);
                chosen.push(*rid);
            }
        }
        // Keep small or partially advertised deployments reachable with best-effort replicas.
        if chosen.len() < k {
            for (_, rid, _) in &candidates {
                if chosen.len() >= k {
                    break;
                }
                if !chosen.contains(rid) {
                    chosen.push(*rid);
                }
            }
        }
        chosen
    }
}

fn hrw_score(client_id: &NodeId, relay_id: &NodeId) -> u64 {
    let mut input = [0u8; HRW.len() + 48 + 48];
    let (domain, ids) = input.split_at_mut(HRW.len());
    domain.copy_from_slice(HRW);
    ids[..48].copy_from_slice(client_id.as_bytes());
    ids[48..].copy_from_slice(relay_id.as_bytes());
    let digest = sha384(&input);
    u64::from_be_bytes(digest[..8].try_into().unwrap())
}

fn derive_trunk_keys(
    ss: &[u8; 32],
    init_id: &NodeId,
    resp_id: &NodeId,
    init_nonce: &[u8; 16],
    resp_nonce: &[u8; 16],
) -> (Secret<32>, Secret<32>) {
    let mut ctx = Vec::with_capacity(TRUNK_KEYS.len() + 2 * 48 + 2 * 16);
    ctx.extend_from_slice(TRUNK_KEYS);
    ctx.extend_from_slice(init_id.as_bytes());
    ctx.extend_from_slice(resp_id.as_bytes());
    ctx.extend_from_slice(init_nonce);
    ctx.extend_from_slice(resp_nonce);
    let prk = Secret(hmac_sha384(ss, &ctx));
    let expand = |label: &[u8]| {
        let full = Secret(hmac_sha384(&prk.0, label));
        let mut key = Secret([0; 32]);
        key.0.copy_from_slice(&full.0[..32]);
        key
    };
    (expand(b"init-to-resp"), expand(b"resp-to-init"))
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    #[test]
    fn pending_keys_need_signed_state_and_both_indexes_expire() {
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        for round in 1..=MAX_GRAPH_RELAYS + 2 {
            let seq = round as u64 * (LSA_TTL_MS + 2);
            let seed = SigningSeed::generate().unwrap();
            let pk = seed.public_key().unwrap();
            let id = pk.node_id();
            for (index, payload) in pk.as_bytes().chunks(PK_CHUNK_SIZE).enumerate() {
                let body = pb::Part {
                    owner: id.as_bytes(),
                    id: seq,
                    index: index as u32,
                    total: PK_CHUNKS as u32,
                    payload,
                    ..Default::default()
                }
                .encode();
                engine.on_pk_chunk(id, &body, seq);
            }
            assert!(engine.pending_pks.contains_key(&id));
            assert_eq!(engine.relay_pks.len(), 1);
            let payload = pb::LinkState {
                domain: LSA,
                origin: id.as_bytes(),
                sequence: 1,
                ..Default::default()
            }
            .encode();
            let signed_lsa = signed(&seed, &payload, &[]).unwrap();
            engine.handle_complete_lsa(id, signed_lsa, &[], seq);
            assert!(engine.relay_pks.contains_key(&id));
            assert!(!engine.pending_pks.contains_key(&id));
            engine.on_tick(&[], seq + LSA_TTL_MS + 1);
            assert_eq!(engine.relay_pks.len(), 1);
            assert_eq!(engine.short_to_full.len(), 1);
        }
    }

    #[test]
    fn bridge_hit_only_refreshes_the_matching_target() {
        let mut table = BridgeTable::new();
        let relay = [1; RELAY_SHORT_ID_SIZE];
        let first = table.get_or_insert(relay, 1, None, 0, |_| false).unwrap();
        let second = table.get_or_insert(relay, 2, None, 1, |_| false).unwrap();
        let addr = "127.0.0.1:42".parse().unwrap();
        let hit = table
            .get_or_insert(relay, 2, Some(addr), BRIDGE_TTL_MS, |_| false)
            .unwrap();
        assert_eq!(hit.vcid, second.vcid);
        assert_eq!(table.by_vcid[&hit.vcid].direct_addr, addr);
        assert!(table.by_vcid.contains_key(&first.vcid));
        let replacement = table
            .get_or_insert(relay, 1, None, BRIDGE_TTL_MS, |_| false)
            .unwrap();
        assert_ne!(replacement.vcid, first.vcid);
        assert!(!table.by_vcid.contains_key(&first.vcid));
        assert_eq!(table.by_target[&(relay, 1)], replacement.vcid);
        table.prune(2 * BRIDGE_TTL_MS);
        assert!(table.by_vcid.is_empty() && table.by_target.is_empty());
    }

    #[test]
    fn rekey_preserves_old_duplicates_and_independent_progress() {
        let mut receiver = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let mut sender = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let ep = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        let install = |a: &mut FederationEngine, b: &FederationEngine, key, now| {
            a.install_neighbor(
                b.local_id,
                b.local_pk,
                ep,
                None,
                None,
                Secret([key; 32]),
                Secret([key; 32]),
                1,
                &[],
                now,
            );
            a.drain_outbox();
        };
        let receiver_id = receiver.local_id;
        let ping = |a: &mut FederationEngine, seq| {
            a.neighbors.get_mut(&receiver_id).unwrap().tx_seq = seq;
            a.send_mac_frame_to_neighbor(
                receiver_id,
                INNER_PING,
                &pb::Ping { sent_ms: 1 }.encode(),
            );
            a.drain_outbox().pop().unwrap().payload
        };
        let receive = |b: &mut FederationEngine, frame: &[u8], now| {
            b.on_mac_frame(ep, frame, &[], now);
            b.drain_outbox().len()
        };
        install(&mut sender, &receiver, 1, 0);
        install(&mut receiver, &sender, 1, 0);
        let consumed = ping(&mut sender, 99);
        let delayed = ping(&mut sender, 100);
        let stale = ping(&mut sender, 101);
        assert_eq!(receive(&mut receiver, &consumed, 1), 1);
        install(&mut sender, &receiver, 2, 2);
        install(&mut receiver, &sender, 2, 2);
        assert_eq!(receive(&mut receiver, &consumed, 3), 0);
        assert_eq!(receive(&mut receiver, &delayed, 4), 1);
        assert_eq!(receive(&mut receiver, &delayed, 5), 0);
        for seq in 1..=3 {
            assert_eq!(receive(&mut receiver, &ping(&mut sender, seq), 6), 1);
        }
        assert_eq!(receive(&mut receiver, &stale, 10_002), 0);
        receiver.on_tick(&[], 10_002);
        assert!(receiver.neighbors[&sender.local_id].previous.is_none());
    }

    #[test]
    fn trunk_envelopes_authenticate_before_reassembly_and_fit_the_mtu() {
        let mut a = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let mut b = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let ep = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        a.install_neighbor(
            b.local_id,
            b.local_pk,
            ep,
            None,
            None,
            Secret([1; 32]),
            Secret([2; 32]),
            1,
            &[],
            0,
        );
        b.install_neighbor(
            a.local_id,
            a.local_pk,
            ep,
            None,
            None,
            Secret([2; 32]),
            Secret([1; 32]),
            1,
            &[],
            0,
        );
        for size in [1, TRUNK_BODY, TRUNK_BODY + 1, UDP_CAP] {
            let bytes = (0..size).map(|i| i as u8).collect::<Vec<_>>();
            let packets = a.wrap_trunk(ep, &bytes).unwrap();
            assert!(packets.iter().all(|p| p.payload.len() <= UDP_CAP));
            assert_eq!(packets.len(), size.div_ceil(TRUNK_BODY));
            let mut changed = packets[0].payload.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(b.on_packet(ep, &changed, &[], 1).is_none());
            if packets.len() == 2 {
                assert!(b.on_packet(ep, &packets[1].payload, &[], 2).is_none());
            }
            assert_eq!(b.on_packet(ep, &packets[0].payload, &[], 3), Some(bytes));
            for p in packets {
                assert!(b.on_packet(ep, &p.payload, &[], 4).is_none());
            }
        }
        assert!(a.wrap_trunk(ep, &[0; UDP_CAP + 1]).is_none());
    }

    #[test]
    fn rotated_seeds_drop_old_trunks_and_preserve_unchanged_transports() {
        let a = "127.0.0.1:8000".parse().unwrap();
        let b = "127.0.0.1:8001".parse().unwrap();
        let c = "127.0.0.1:8002".parse().unwrap();
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[a, b],
            &[a],
            &[],
            false,
        )
        .unwrap();
        assert_eq!(engine.drain_needed_tcp_connectors(), [a]);
        assert_eq!(engine.replace_seeds(&[b, c], &[c], 1), [a]);
        assert_eq!(engine.drain_needed_tcp_connectors(), [c]);
        assert!(!engine.targets.contains_key(&a));
        assert_eq!(engine.targets[&c].udp_addr, Some(c));
        assert!(engine.replace_seeds(&[c, b], &[c], 2).is_empty());
        assert!(engine.drain_needed_tcp_connectors().is_empty());
        assert_eq!(engine.replace_seeds(&[b, c], &[], 3), [c]);
        assert!(engine.targets[&c].tcp_addr.is_none());
    }

    #[test]
    fn nearby_peers_can_use_directory_replicas_beyond_the_data_hop_limit() {
        let addresses: Vec<_> = (1..=8)
            .map(|i| SocketAddr::from(([10, 0, i, 1], 47620)))
            .collect();
        let mut relays: Vec<_> = addresses
            .iter()
            .enumerate()
            .map(|(i, &addr)| {
                FederationEngine::new(
                    SigningSeed::from_bytes([i as u8; 32]),
                    Some(addr),
                    None,
                    &addresses[i.saturating_sub(1)..i],
                    &[],
                    &[],
                    false,
                )
                .unwrap()
            })
            .collect();

        // Deliver real federation packets on the eight-relay line using a virtual clock.
        let deliver = |relays: &mut [FederationEngine], now| {
            for _ in 0..128 {
                let mut delivered = false;
                for i in 0..relays.len() {
                    let src = TrunkEndpoint {
                        addr: addresses[i],
                        is_tcp: false,
                    };
                    for pkt in relays[i].drain_outbox() {
                        let j = addresses.iter().position(|a| *a == pkt.dst.addr).unwrap();
                        assert_eq!(i.abs_diff(j), 1);
                        relays[j].on_packet(src, &pkt.payload, &[], now);
                        delivered = true;
                    }
                }
                if !delivered {
                    return;
                }
            }
            panic!("federation traffic did not settle");
        };
        let mut now = 1;
        while relays.iter().any(|r| r.known_graph_relays() < relays.len()) {
            assert!(now < 60_000, "signed topology did not converge");
            for relay in &mut relays {
                relay.on_tick(&[], now);
            }
            deliver(&mut relays, now);
            now += 1_000;
        }

        // Choose a client whose three highest-ranked replicas are all at least four
        // trunks from the querying relay (index 1). The home relay (index 0) is adjacent.
        let ids: Vec<_> = relays.iter().map(FederationEngine::local_node_id).collect();
        let (client, shards) = (0u32..4096)
            .find_map(|i| {
                let mut raw = [0x55; 48];
                raw[..4].copy_from_slice(&i.to_be_bytes());
                let client = NodeId(raw);
                let mut ranked = ids.clone();
                ranked.sort_by_key(|r| (Reverse(hrw_score(&client, r)), *r));
                let shards = ranked[..HRW_REPLICAS].to_vec();
                shards
                    .iter()
                    .all(|id| ids[5..].contains(id))
                    .then_some((client, shards))
            })
            .unwrap();
        for relay in &relays {
            assert_eq!(relay.select_hrw_relays(&client, HRW_REPLICAS), shards);
        }
        relays[0].publish_local_client_presence(client, 17, None, now);
        deliver(&mut relays, now);
        for (i, relay) in relays.iter().enumerate() {
            assert_eq!(
                relay.presence_by_client.contains_key(&client),
                shards.contains(&ids[i])
            );
        }
        assert!(relays[1].initiate_route_query(client));
        deliver(&mut relays, now);
        let found = relays[1].cached_presence(&client, now);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].home_relay_id, ids[0]);
        assert_eq!(found[0].slot_idx, 17);
        assert!(relays[1].next_hop(&ids[0].short_relay_id()).is_some());
        assert!(relays[1].next_hop(&ids[5].short_relay_id()).is_none());
    }

    #[test]
    fn handshake_limits_preserve_pending_work_and_consume_each_attempt_once() {
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let peer = SigningSeed::generate()
            .unwrap()
            .public_key()
            .unwrap()
            .node_id();
        let ep = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        let hello = pb::NeighborHello {
            node: peer.as_bytes(),
            nonce: &[0; 16],
            padding: &[0; 57],
        }
        .encode();
        for _ in 0..150 {
            engine.on_peer_hello(ep, &hello, 1);
        }
        assert_eq!(engine.drain_outbox().len(), 128);
        engine.on_peer_hello(ep, &hello, 1001);
        assert_eq!(engine.drain_outbox().len(), 1);
        let chunk = |engine: &mut FederationEngine, nonce: u8, index: u32| {
            let frame = pb::AuthInit {
                node: peer.as_bytes(),
                nonce: &[nonce; 16],
                bucket: 0,
                cookie: &engine.cookie_tag(0, ep, &peer, &[nonce; 16]),
                index,
                payload: &[0; AUTH_CHUNK_CAP],
            }
            .encode();
            engine.on_auth_init_chunk(ep, &frame, &[], 1002);
        };
        for nonce in 0..10 {
            chunk(&mut engine, nonce, 0);
        }
        assert_eq!(engine.inbound_hs.len(), 4);
        assert_eq!(engine.inbound_hs[0].init_nonce, [0; 16]);
        for _ in 0..2 {
            for index in 0..AUTH_CHUNKS {
                chunk(&mut engine, 0, index as u32);
            }
        }
        assert_eq!(engine.auth_work.0.len(), 1);
        assert_eq!(engine.inbound_hs.len(), 3);
        engine.on_tick(&[], 1002 + 2 * COOKIE_BUCKET_MS);
        assert!(engine.consumed.is_empty() && engine.inbound_hs.is_empty());
    }

    #[test]
    fn cheaper_detour_does_not_consume_the_budget_for_a_further_destination() {
        // S--10--J--1--D--1--E; S--1--X--1--J.
        // E is reachable only if the more expensive one-trunk route to J survives.
        let (s, x, j, d, e) = ([1; 8], [2; 8], [3; 8], [4; 8], [5; 8]);
        let direct = |port, total_cost_ms| RouteNextHop {
            neighbor_ep: TrunkEndpoint {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                is_tcp: false,
            },
            hops: 1,
            total_cost_ms,
        };
        let via_x = direct(1, 1);
        let via_j = direct(2, 10);
        let routes = bounded_routes(
            s,
            HashMap::from([(x, via_x), (j, via_j)]),
            &HashMap::from([(x, vec![(j, 1)]), (j, vec![(d, 1)]), (d, vec![(e, 1)])]),
        );
        assert!(!routes[0].contains_key(&d));
        assert!(!routes[1].contains_key(&e));
        for (budget, dst, ms, first) in [
            (1, j, 10, via_j),
            (2, j, 2, via_x),
            (2, d, 11, via_j),
            (3, d, 3, via_x),
            (3, e, 12, via_j),
        ] {
            let route = routes[budget - 1][&dst];
            assert_eq!(route.total_cost_ms, ms);
            assert_eq!(route.neighbor_ep, first.neighbor_ep);
        }
    }

    #[test]
    fn bounded_search_matches_every_simple_path_on_four_relays() {
        // With positive costs a cycle cannot help. Enumerate all five simple
        // paths from S to D independently of the routing table algorithm.
        let [s, x, y, d] = [[0; 8], [1; 8], [2; 8], [3; 8]];
        let ep = |id: RelayShortId| TrunkEndpoint {
            addr: SocketAddr::from(([127, 0, 0, 1], u16::from(id[0]))),
            is_tcp: false,
        };
        // Each of the six undirected edges is missing, cheap, twice as
        // expensive (ties), or subject to a 31 ms loss penalty.
        for graph in 0..4096_u32 {
            let [sx, sy, sd, xy, xd, yd] =
                std::array::from_fn(|i| [0, 5, 10, 36][((graph >> (2 * i)) & 3) as usize]);
            let mut direct = HashMap::new();
            for (id, cost) in [(x, sx), (y, sy), (d, sd)] {
                if cost > 0 {
                    direct.insert(
                        id,
                        RouteNextHop {
                            neighbor_ep: ep(id),
                            hops: 1,
                            total_cost_ms: cost,
                        },
                    );
                }
            }
            let mut edges = HashMap::<_, Vec<_>>::new();
            for (u, v, cost) in [(x, y, xy), (x, d, xd), (y, d, yd)] {
                if cost > 0 {
                    edges.entry(u).or_default().push((v, cost));
                    edges.entry(v).or_default().push((u, cost));
                }
            }
            let paths: [(_, &[u32]); 5] = [
                (d, &[sd]),
                (x, &[sx, xd]),
                (y, &[sy, yd]),
                (x, &[sx, xy, yd]),
                (y, &[sy, xy, xd]),
            ];
            for (layer, routes) in bounded_routes(s, direct, &edges).iter().enumerate() {
                let expected = paths
                    .iter()
                    .filter(|(_, costs)| costs.len() <= layer + 1 && !costs.contains(&0))
                    .map(|&(via, costs)| (costs.iter().sum::<u32>(), costs.len(), ep(via)))
                    .min();
                let actual = routes
                    .get(&d)
                    .map(|r| (r.total_cost_ms, usize::from(r.hops), r.neighbor_ep));
                assert_eq!(actual, expected, "graph {graph:#x}, layer {layer}");
            }
        }
    }

    #[test]
    fn lossy_shortcut_loses_to_two_clean_trunks_and_recovers() {
        let (s, x, d) = ([1; 8], [2; 8], [3; 8]);
        let direct = |port, cost| RouteNextHop {
            neighbor_ep: TrunkEndpoint {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                is_tcp: false,
            },
            total_cost_ms: cost,
            hops: 1,
        };
        let choose = |cost| {
            let routes = bounded_routes(
                s,
                HashMap::from([(x, direct(1, 12)), (d, direct(2, cost))]),
                &HashMap::from([(x, vec![(d, 12)])]),
            );
            assert_eq!(routes[0][&d].hops, 1);
            routes[1][&d].hops
        };
        let mut link = TrunkQuality::new(10);
        assert_eq!(choose(link.cost_ms()), 1);
        assert_eq!(choose(24), 1); // Equal score, fewer trunks.
        link.ping(0);
        link.pong(1, 2); // Wrong timestamp.
        link.pong(0, PING_INTERVAL_MS); // Too late.
        link.ping(PING_INTERVAL_MS);
        assert_eq!(link.cost_ms(), 41);
        assert_eq!(choose(link.cost_ms()), 2);
        link.pong(0, PING_INTERVAL_MS + 1);
        assert_eq!(link.cost_ms(), 41);
        for i in 1..=16 {
            let sent = i * PING_INTERVAL_MS;
            link.pong(sent, sent + 10);
            let cost = link.cost_ms();
            link.pong(sent, sent + 300); // No double credit.
            assert_eq!(cost, link.cost_ms());
            link.ping(sent + PING_INTERVAL_MS);
        }
        assert_eq!(choose(link.cost_ms()), 1);
    }

    #[test]
    fn gossip_filters_each_transport_and_expires_unreachable_targets() {
        let local = "127.0.0.1:8000".parse().unwrap();
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(local),
            None,
            &[],
            &[],
            &[],
            true,
        )
        .unwrap();
        let id = SigningSeed::generate()
            .unwrap()
            .public_key()
            .unwrap()
            .node_id();
        let gossip = |engine: &mut FederationEngine, source: &str, target: &str| {
            let item = pb::Advertisement {
                relay: id.as_bytes(),
                udp: &[],
                tcp: &encode_endpoint(Some(target.parse().unwrap())),
            }
            .encode();
            engine.on_gossip_relays(
                TrunkEndpoint {
                    addr: source.parse().unwrap(),
                    is_tcp: false,
                },
                &pb::Gossip {
                    entries: vec![&item],
                }
                .encode(),
            );
        };
        for dst in [
            "[::ffff:127.0.0.1]:8001",
            "169.254.1.1:80",
            "[fe80::1]:80",
            "10.0.0.1:80",
            "[fd00::1]:80",
            "0.0.0.0:80",
            "224.0.0.1:80",
        ] {
            gossip(&mut engine, "192.0.2.1:80", dst);
        }
        gossip(&mut engine, "127.0.0.1:8002", "[::ffff:127.0.0.1]:8000");
        assert!(engine.targets.is_empty());
        gossip(&mut engine, "127.0.0.1:8002", "[::ffff:127.0.0.1]:8001");
        let target = "127.0.0.1:8001".parse().unwrap();
        assert_eq!(engine.drain_needed_tcp_connectors(), [target]);
        for tick in 1..=9 {
            engine.on_tick(&[], tick * DIAL_RETRY_INTERVAL_MS);
            engine.drain_outbox();
            engine.drain_needed_tcp_connectors();
        }
        assert!(!engine.wants_tcp(target));
        assert!(engine.targets.is_empty() && engine.outbound_hs.is_empty());
    }

    #[test]
    fn presence_refresh_is_bounded_and_advances_under_churn() {
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let ep = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        engine.directory.insert(
            [2; 8],
            RouteNextHop {
                neighbor_ep: ep,
                total_cost_ms: 1,
                hops: 1,
            },
        );
        let clients = (1..=100)
            .map(|i| (NodeId([i; 48]), u16::from(i), None))
            .collect::<Vec<_>>();
        engine.on_tick(&clients, 100);
        assert_eq!(engine.local_presence_seq, PRESENCE_BATCH as u64);
        assert!(engine.local_published_at.contains_key(&(clients[0].0, 1)));
        engine.local_published_at.clear();
        engine.on_tick(&clients, 200);
        assert_eq!(engine.local_presence_seq, (2 * PRESENCE_BATCH) as u64);
        assert!(engine.local_published_at.contains_key(&(clients[32].0, 33)));
        for _ in 0..MAX_OUTBOX + 1 {
            engine.enqueue(OutboundTrunkPacket {
                dst: ep,
                payload: Vec::new(),
            });
        }
        assert_eq!(engine.drain_outbox().len(), MAX_OUTBOX);
    }
}
