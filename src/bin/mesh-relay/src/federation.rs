use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use mesh::{
    CircuitId, KEM_CT_SIZE, KEM_EK_SIZE, KemDecapsKey, NodeId, PublicKey, RELAY_SHORT_ID_SIZE,
    SIG_SIZE, SigningSeed, UDP_CAP, canonicalize_socket_addr, constant_time_eq, enroll_key_check,
    hmac_sha384, kem_decaps, kem_encaps, kem_keygen, random_bytes, sha384,
};

pub const FED_MAGIC: [u8; 4] = *b"MRF1";

const KIND_PEER_HELLO: u8 = 1;
const KIND_PEER_COOKIE: u8 = 2;
const KIND_AUTH_INIT_CHUNK: u8 = 3;
const KIND_AUTH_RESP_CHUNK: u8 = 4;
const KIND_MAC_FRAME: u8 = 10;

const INNER_PING: u8 = 1;
const INNER_PONG: u8 = 2;
const INNER_GOSSIP_RELAYS: u8 = 3;
const INNER_PK_CHUNK: u8 = 4;
const INNER_LSA_CHUNK: u8 = 5;
const INNER_PRESENCE_CHUNK: u8 = 6;
const INNER_ROUTE_QUERY: u8 = 7;

const HELLO_FRAME_LEN: usize = 128;
const AUTH_CHUNKS: usize = 7;
const AUTH_CHUNK_CAP: usize = 940;
const PK_CHUNKS: usize = 2;
const PK_CHUNK_SIZE: usize = 976; // 2 * 976 == 1952
const SIGNED_BLOB_CHUNKS: usize = 4;
const SIGNED_BLOB_CHUNK_CAP: usize = 940;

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
    datagram.len() >= 8 && datagram.len() <= UDP_CAP && datagram[..4] == FED_MAGIC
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

fn encode_opt_addr(buf: &mut Vec<u8>, addr: Option<SocketAddr>) {
    match addr.map(canonicalize_socket_addr) {
        None => {
            buf.push(0);
            buf.extend_from_slice(&[0u8; 18]);
        }
        Some(SocketAddr::V4(v4)) => {
            buf.push(4);
            buf.extend_from_slice(&v4.port().to_be_bytes());
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&[0u8; 12]);
        }
        Some(SocketAddr::V6(v6)) => {
            buf.push(6);
            buf.extend_from_slice(&v6.port().to_be_bytes());
            buf.extend_from_slice(&v6.ip().octets());
        }
    }
}

fn decode_opt_addr(slice: &[u8]) -> Option<Option<SocketAddr>> {
    if slice.len() < 19 {
        return None;
    }
    let fam = slice[0];
    let port = u16::from_be_bytes([slice[1], slice[2]]);
    match fam {
        0 => Some(None),
        4 if port != 0 => {
            let ip = Ipv4Addr::new(slice[3], slice[4], slice[5], slice[6]);
            Some(Some(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        6 if port != 0 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&slice[3..19]);
            Some(Some(SocketAddr::new(IpAddr::V6(oct.into()), port)))
        }
        _ => None,
    }
}

struct OutboundHandshake {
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

struct AuthenticatedNeighbor {
    relay_id: NodeId,
    short_id: [u8; RELAY_SHORT_ID_SIZE],
    ep: TrunkEndpoint,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    prev_rx_key: Option<([u8; 32], u64)>,
    tx_seq: u64,
    highest_rx_seq: u64,
    rx_window_mask: u64,
    ewma_rtt_ms: u32,
    last_rx_ms: u64,
    last_ping_ms: u64,
}

impl AuthenticatedNeighbor {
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
    pub total_rtt_ms: u32,
    pub hops: u8,
}

type RelayShortId = [u8; RELAY_SHORT_ID_SIZE];
type RoutingTable = HashMap<RelayShortId, RouteNextHop>;

/// Layer i contains the cheapest paths using at most i+1 trunks. A more
/// expensive prefix may be the only one with enough hops left to reach a peer.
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
                    total_rtt_ms: prefix.total_rtt_ms.saturating_add(cost),
                    hops: prefix.hops + 1,
                };
                let rank = |r: &RouteNextHop| (r.total_rtt_ms, r.hops, r.neighbor_ep);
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
                    total_rtt_ms: prefix.total_rtt_ms.saturating_add(cost),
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
        self.prune(now_ms);
        let fallback_direct =
            direct_addr.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1));
        let key = (remote_relay, remote_slot);
        if let Some(&existing_vcid) = self.by_target.get(&key)
            && let Some(entry) = self.by_vcid.get_mut(&existing_vcid)
        {
            entry.expires_ms = now_ms.saturating_add(BRIDGE_TTL_MS);
            if direct_addr.is_some() {
                entry.direct_addr = fallback_direct;
            }
            return Some(*entry);
        }

        if self.by_vcid.len() >= MAX_BRIDGES
            && let Some(oldest_vcid) = self
                .by_vcid
                .iter()
                .min_by_key(|(_, v)| v.expires_ms)
                .map(|(k, _)| *k)
            && let Some(removed) = self.by_vcid.remove(&oldest_vcid)
        {
            self.by_target
                .remove(&(removed.remote_relay, removed.remote_slot));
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
    cookie_secret: [u8; 32],
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    allowed_relay_ids: HashSet<NodeId>,
    enable_gossip: bool,

    targets: HashMap<SocketAddr, DiscoveredRelayTarget>,
    outbound_hs: HashMap<TrunkEndpoint, OutboundHandshake>,
    inbound_hs: Vec<InboundAuthAssembly>,
    neighbors: HashMap<NodeId, AuthenticatedNeighbor>,
    neighbor_by_ep: HashMap<TrunkEndpoint, NodeId>,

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
    local_published_at: HashMap<(NodeId, u16), u64>,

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
    ) -> Result<Self, mesh::MeshError> {
        let local_pk = local_seed.public_key()?;
        let local_id = local_pk.node_id();
        let local_short = local_id.short_relay_id();
        let mut cookie_secret = [0u8; 32];
        random_bytes(&mut cookie_secret)?;

        let mut relay_pks = HashMap::new();
        relay_pks.insert(local_id, local_pk);
        let mut short_to_full = HashMap::new();
        short_to_full.insert(local_short, local_id);

        let mut targets = HashMap::new();
        for &u in seed_udp_peers {
            let canon = canonicalize_socket_addr(u);
            if Some(canon) != adv_udp {
                targets.insert(
                    canon,
                    DiscoveredRelayTarget {
                        udp_addr: Some(canon),
                        tcp_addr: None,
                        is_static: true,
                        udp_failures: 0,
                        last_dial_ms: 0,
                    },
                );
            }
        }
        for &t in seed_tcp_peers {
            let canon = canonicalize_socket_addr(t);
            if Some(canon) != adv_tcp {
                targets
                    .entry(canon)
                    .and_modify(|e| {
                        e.tcp_addr = Some(canon);
                        e.is_static = true;
                    })
                    .or_insert(DiscoveredRelayTarget {
                        udp_addr: None,
                        tcp_addr: Some(canon),
                        is_static: true,
                        udp_failures: 0,
                        last_dial_ms: 0,
                    });
            }
        }

        let mut needed_tcp: Vec<SocketAddr> = seed_tcp_peers
            .iter()
            .copied()
            .map(canonicalize_socket_addr)
            .filter(|a| Some(*a) != adv_tcp)
            .collect();
        needed_tcp.sort_unstable();
        needed_tcp.dedup();

        Ok(Self {
            local_seed,
            local_pk,
            local_id,
            local_short,
            cookie_secret,
            adv_udp: adv_udp.map(canonicalize_socket_addr),
            adv_tcp: adv_tcp.map(canonicalize_socket_addr),
            allowed_relay_ids: allowed_relay_ids.iter().copied().collect(),
            enable_gossip,
            targets,
            outbound_hs: HashMap::new(),
            inbound_hs: Vec::new(),
            neighbors: HashMap::new(),
            neighbor_by_ep: HashMap::new(),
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
            next_msg_id: 1,
            outbox: Vec::new(),
            newly_needed_tcp_peers: needed_tcp,
            resolved_clients: Vec::new(),
        })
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
        let canon = TrunkEndpoint {
            addr: canonicalize_socket_addr(ep.addr),
            is_tcp: ep.is_tcp,
        };
        self.neighbor_by_ep.contains_key(&canon)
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

    pub fn drain_outbox(&mut self) -> Vec<OutboundTrunkPacket> {
        std::mem::take(&mut self.outbox)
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
                .map_or(u32::MAX, |r| r.total_rtt_ms)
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
        let mut msg = Vec::with_capacity(110);
        msg.extend_from_slice(b"MRF1-COOKIE-V1\0");
        msg.extend_from_slice(&bucket.to_be_bytes());
        msg.push(u8::from(ep.is_tcp));
        encode_opt_addr(&mut msg, Some(ep.addr));
        msg.extend_from_slice(sender_id.as_bytes());
        msg.extend_from_slice(init_nonce);
        hmac_sha384(&self.cookie_secret, &msg)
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
                init_nonce,
                ek,
                dk,
                started_ms: now_ms,
                resp_sender_id: None,
                resp_nonce: [0u8; 16],
                resp_parts: Default::default(),
            },
        );
        let mut pkt = vec![0u8; HELLO_FRAME_LEN];
        pkt[..4].copy_from_slice(&FED_MAGIC);
        pkt[4] = KIND_PEER_HELLO;
        pkt[8..56].copy_from_slice(self.local_id.as_bytes());
        pkt[56..72].copy_from_slice(&init_nonce);
        self.outbox.push(OutboundTrunkPacket {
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
        self.inbound_hs
            .retain(|h| now_ms.saturating_sub(h.created_ms) <= HANDSHAKE_TTL_MS);
        self.reassemblies
            .retain(|_, r| now_ms.saturating_sub(r.created_ms) <= REASSEMBLY_TTL_MS);
        for list in self.presence_by_client.values_mut() {
            list.retain(|p| now_ms < p.expires_ms);
        }
        self.presence_by_client.retain(|_, l| !l.is_empty());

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
        let before_lsas = self.lsas.len();
        self.lsas
            .retain(|_, lsa| now_ms.saturating_sub(lsa.received_ms) <= LSA_TTL_MS);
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
            if connected
                || (last_dial != 0 && now_ms.saturating_sub(last_dial) < DIAL_RETRY_INTERVAL_MS)
            {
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
                    if !ep.is_tcp {
                        t.udp_failures = t.udp_failures.saturating_add(1);
                    } else if !self.newly_needed_tcp_peers.contains(&ep.addr) {
                        self.newly_needed_tcp_peers.push(ep.addr);
                    }
                }
                self.start_handshake(ep, now_ms);
            }
        }

        // Send periodic neighbor PINGs for EWMA RTT tracking.
        let neighbor_ids: Vec<NodeId> = self.neighbors.keys().copied().collect();
        for nid in neighbor_ids {
            let should_ping = self
                .neighbors
                .get(&nid)
                .is_some_and(|n| now_ms.saturating_sub(n.last_ping_ms) >= PING_INTERVAL_MS);
            if should_ping {
                if let Some(n) = self.neighbors.get_mut(&nid) {
                    n.last_ping_ms = now_ms;
                }
                let mut body = Vec::with_capacity(8);
                body.extend_from_slice(&now_ms.to_be_bytes());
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

        // Refresh HRW Rendezvous presence pointers for live local clients.
        self.local_published_at.retain(|(cid, slot), _| {
            live_local_clients
                .iter()
                .any(|(c, s, _)| c == cid && s == slot)
        });
        for &(client_id, slot_idx, direct_opt) in live_local_clients {
            if client_id == NodeId::ZERO {
                continue;
            }
            let due = self
                .local_published_at
                .get(&(client_id, slot_idx))
                .is_none_or(|&t| now_ms.saturating_sub(t) >= PRESENCE_REPUBLISH_MS);
            if due {
                self.publish_local_client_presence(client_id, slot_idx, direct_opt, now_ms);
            }
        }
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
        self.local_published_at
            .insert((client_id, slot_idx), now_ms);
        self.local_presence_seq = self.local_presence_seq.saturating_add(1);
        let seq = self.local_presence_seq;

        let mut signed_msg = Vec::with_capacity(140);
        signed_msg.extend_from_slice(b"MRF1-PRESENCE-V1\0");
        signed_msg.extend_from_slice(client_id.as_bytes());
        signed_msg.extend_from_slice(self.local_id.as_bytes());
        signed_msg.extend_from_slice(&slot_idx.to_be_bytes());
        encode_opt_addr(&mut signed_msg, direct_addr);
        signed_msg.extend_from_slice(&seq.to_be_bytes());
        let Ok(sig) = self.local_seed.sign(&signed_msg) else {
            return;
        };

        let mut blob = signed_msg;
        blob.extend_from_slice(&sig);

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
            let mut body = Vec::with_capacity(73);
            body.push(hop.hops);
            body.extend_from_slice(&shard_short);
            body.extend_from_slice(&self.local_short);
            body.extend_from_slice(&query_id.to_be_bytes());
            body.extend_from_slice(target_client_id.as_bytes());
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
    ) {
        if !is_federation_packet(datagram) {
            return;
        }
        let ep = TrunkEndpoint {
            addr: canonicalize_socket_addr(ep.addr),
            is_tcp: ep.is_tcp,
        };
        match datagram[4] {
            KIND_PEER_HELLO => self.on_peer_hello(ep, datagram, now_ms),
            KIND_PEER_COOKIE => self.on_peer_cookie(ep, datagram, now_ms),
            KIND_AUTH_INIT_CHUNK => {
                self.on_auth_init_chunk(ep, datagram, live_local_clients, now_ms)
            }
            KIND_AUTH_RESP_CHUNK => {
                self.on_auth_resp_chunk(ep, datagram, live_local_clients, now_ms)
            }
            KIND_MAC_FRAME => self.on_mac_frame(ep, datagram, live_local_clients, now_ms),
            _ => {}
        }
    }

    fn on_peer_hello(&mut self, ep: TrunkEndpoint, d: &[u8], now_ms: u64) {
        if d.len() != HELLO_FRAME_LEN {
            return;
        }
        let mut sender_arr = [0u8; 48];
        sender_arr.copy_from_slice(&d[8..56]);
        let sender_id = NodeId(sender_arr);
        if !self.relay_allowed(&sender_id) {
            return;
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&d[56..72]);
        let bucket = now_ms / COOKIE_BUCKET_MS;
        let tag = self.cookie_tag(bucket, ep, &sender_id, &nonce);

        let mut reply = vec![0u8; HELLO_FRAME_LEN];
        reply[..4].copy_from_slice(&FED_MAGIC);
        reply[4] = KIND_PEER_COOKIE;
        reply[8..56].copy_from_slice(sender_id.as_bytes());
        reply[56..72].copy_from_slice(&nonce);
        reply[72..80].copy_from_slice(&bucket.to_be_bytes());
        reply[80..128].copy_from_slice(&tag);
        self.outbox.push(OutboundTrunkPacket {
            dst: ep,
            payload: reply,
        });
    }

    fn on_peer_cookie(&mut self, ep: TrunkEndpoint, d: &[u8], _now_ms: u64) {
        if d.len() != HELLO_FRAME_LEN {
            return;
        }
        let Some(hs) = self.outbound_hs.get(&ep) else {
            return;
        };
        if &d[8..56] != self.local_id.as_bytes() || d[56..72] != hs.init_nonce {
            return;
        }
        let mut cookie_bytes = [0u8; 56];
        cookie_bytes.copy_from_slice(&d[72..128]);
        let init_nonce = hs.init_nonce;
        let ek = hs.ek;

        // Build signed initiator auth blob: pk[1952] || ek[1184] || adv_udp[19] || adv_tcp[19] || sig[3309] = 6483 B
        let mut transcript = Vec::with_capacity(1300);
        transcript.extend_from_slice(b"MRF1-AUTH-INIT-V1\0");
        transcript.extend_from_slice(self.local_id.as_bytes());
        transcript.extend_from_slice(&init_nonce);
        transcript.extend_from_slice(&ek);
        encode_opt_addr(&mut transcript, self.adv_udp);
        encode_opt_addr(&mut transcript, self.adv_tcp);
        let Ok(sig) = self.local_seed.sign(&transcript) else {
            return;
        };

        let mut blob = Vec::with_capacity(6500);
        blob.extend_from_slice(self.local_pk.as_bytes());
        blob.extend_from_slice(&ek);
        encode_opt_addr(&mut blob, self.adv_udp);
        encode_opt_addr(&mut blob, self.adv_tcp);
        blob.extend_from_slice(&sig);

        for idx in 0..AUTH_CHUNKS {
            let start = idx * AUTH_CHUNK_CAP;
            let end = ((idx + 1) * AUTH_CHUNK_CAP).min(blob.len());
            let part = &blob[start..end];
            let mut frame = Vec::with_capacity(132 + part.len());
            frame.extend_from_slice(&FED_MAGIC);
            frame.push(KIND_AUTH_INIT_CHUNK);
            frame.push(idx as u8);
            frame.extend_from_slice(&(part.len() as u16).to_be_bytes());
            frame.extend_from_slice(self.local_id.as_bytes());
            frame.extend_from_slice(&init_nonce);
            frame.extend_from_slice(&cookie_bytes);
            frame.extend_from_slice(part);
            self.outbox.push(OutboundTrunkPacket {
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
        if d.len() < 128 {
            return;
        }
        let idx = usize::from(d[5]);
        let part_len = usize::from(u16::from_be_bytes([d[6], d[7]]));
        if idx >= AUTH_CHUNKS || part_len > AUTH_CHUNK_CAP || d.len() != 128 + part_len {
            return;
        }
        let mut sender_arr = [0u8; 48];
        sender_arr.copy_from_slice(&d[8..56]);
        let sender_id = NodeId(sender_arr);
        if !self.relay_allowed(&sender_id) || !self.can_accept_dynamic_subnet(ep, sender_id) {
            return;
        }
        let mut init_nonce = [0u8; 16];
        init_nonce.copy_from_slice(&d[56..72]);
        let bucket = u64::from_be_bytes(d[72..80].try_into().unwrap());
        let mut ctag = [0u8; 48];
        ctag.copy_from_slice(&d[80..128]);
        if !self.verify_cookie(bucket, &ctag, ep, &sender_id, &init_nonce, now_ms) {
            return;
        }

        let pos = self
            .inbound_hs
            .iter()
            .position(|a| a.ep == ep && a.sender_id == sender_id && a.init_nonce == init_nonce);
        let slot = match pos {
            Some(i) => i,
            None => {
                if self.inbound_hs.len() >= MAX_PENDING_HANDSHAKES {
                    self.inbound_hs.remove(0);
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
        self.inbound_hs[slot].parts[idx] = Some(d[128..].to_vec());
        if self.inbound_hs[slot].parts.iter().any(Option::is_none) {
            return;
        }
        let completed = self.inbound_hs.swap_remove(slot);
        let mut blob = Vec::with_capacity(6500);
        for p in completed.parts.into_iter().flatten() {
            blob.extend_from_slice(&p);
        }
        let expected_len = PublicKey::SIZE + KEM_EK_SIZE + 19 + 19 + SIG_SIZE;
        if blob.len() != expected_len {
            return;
        }
        let mut raw_pk = [0u8; PublicKey::SIZE];
        raw_pk.copy_from_slice(&blob[..PublicKey::SIZE]);
        let Ok(peer_pk) = enroll_key_check(&raw_pk, &sender_id, &self.local_id) else {
            return;
        };
        let mut ek = [0u8; KEM_EK_SIZE];
        ek.copy_from_slice(&blob[PublicKey::SIZE..PublicKey::SIZE + KEM_EK_SIZE]);
        let off_addr = PublicKey::SIZE + KEM_EK_SIZE;
        let Some(peer_adv_udp) = decode_opt_addr(&blob[off_addr..off_addr + 19]) else {
            return;
        };
        let Some(peer_adv_tcp) = decode_opt_addr(&blob[off_addr + 19..off_addr + 38]) else {
            return;
        };
        let mut sig = [0u8; SIG_SIZE];
        sig.copy_from_slice(&blob[off_addr + 38..]);

        let mut transcript = Vec::with_capacity(1300);
        transcript.extend_from_slice(b"MRF1-AUTH-INIT-V1\0");
        transcript.extend_from_slice(sender_id.as_bytes());
        transcript.extend_from_slice(&init_nonce);
        transcript.extend_from_slice(&ek);
        transcript.extend_from_slice(&blob[off_addr..off_addr + 38]);
        if !peer_pk.verify(&transcript, &sig) {
            return;
        }

        let Ok((ct, ss)) = kem_encaps(&ek) else {
            return;
        };
        let mut resp_nonce = [0u8; 16];
        if random_bytes(&mut resp_nonce).is_err() {
            return;
        }

        let mut resp_transcript = Vec::with_capacity(1300);
        resp_transcript.extend_from_slice(b"MRF1-AUTH-RESP-V1\0");
        resp_transcript.extend_from_slice(self.local_id.as_bytes());
        resp_transcript.extend_from_slice(sender_id.as_bytes());
        resp_transcript.extend_from_slice(&init_nonce);
        resp_transcript.extend_from_slice(&resp_nonce);
        resp_transcript.extend_from_slice(&ct);
        encode_opt_addr(&mut resp_transcript, self.adv_udp);
        encode_opt_addr(&mut resp_transcript, self.adv_tcp);
        let Ok(resp_sig) = self.local_seed.sign(&resp_transcript) else {
            return;
        };

        // Resp blob: pk[1952] || ct[1088] || adv_udp[19] || adv_tcp[19] || sig[3309] = 6387 B
        let mut resp_blob = Vec::with_capacity(6400);
        resp_blob.extend_from_slice(self.local_pk.as_bytes());
        resp_blob.extend_from_slice(&ct);
        encode_opt_addr(&mut resp_blob, self.adv_udp);
        encode_opt_addr(&mut resp_blob, self.adv_tcp);
        resp_blob.extend_from_slice(&resp_sig);

        for r_idx in 0..AUTH_CHUNKS {
            let start = r_idx * AUTH_CHUNK_CAP;
            let end = ((r_idx + 1) * AUTH_CHUNK_CAP).min(resp_blob.len());
            let part = &resp_blob[start..end];
            let mut frame = Vec::with_capacity(88 + part.len());
            frame.extend_from_slice(&FED_MAGIC);
            frame.push(KIND_AUTH_RESP_CHUNK);
            frame.push(r_idx as u8);
            frame.extend_from_slice(&(part.len() as u16).to_be_bytes());
            frame.extend_from_slice(self.local_id.as_bytes());
            frame.extend_from_slice(&init_nonce);
            frame.extend_from_slice(&resp_nonce);
            frame.extend_from_slice(part);
            self.outbox.push(OutboundTrunkPacket {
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
        if d.len() < 88 {
            return;
        }
        let idx = usize::from(d[5]);
        let part_len = usize::from(u16::from_be_bytes([d[6], d[7]]));
        if idx >= AUTH_CHUNKS || part_len > AUTH_CHUNK_CAP || d.len() != 88 + part_len {
            return;
        }
        let mut sender_arr = [0u8; 48];
        sender_arr.copy_from_slice(&d[8..56]);
        let sender_id = NodeId(sender_arr);
        if !self.relay_allowed(&sender_id) || !self.can_accept_dynamic_subnet(ep, sender_id) {
            return;
        }
        let mut init_nonce = [0u8; 16];
        init_nonce.copy_from_slice(&d[56..72]);
        let mut resp_nonce = [0u8; 16];
        resp_nonce.copy_from_slice(&d[72..88]);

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
        hs.resp_parts[idx] = Some(d[88..].to_vec());
        if hs.resp_parts.iter().any(Option::is_none) {
            return;
        }

        let completed = self.outbound_hs.remove(&ep).unwrap();
        let mut blob = Vec::with_capacity(6400);
        for p in completed.resp_parts.into_iter().flatten() {
            blob.extend_from_slice(&p);
        }
        let expected_len = PublicKey::SIZE + KEM_CT_SIZE + 19 + 19 + SIG_SIZE;
        if blob.len() != expected_len {
            return;
        }
        let mut raw_pk = [0u8; PublicKey::SIZE];
        raw_pk.copy_from_slice(&blob[..PublicKey::SIZE]);
        let Ok(peer_pk) = enroll_key_check(&raw_pk, &sender_id, &self.local_id) else {
            return;
        };
        let mut ct = [0u8; KEM_CT_SIZE];
        ct.copy_from_slice(&blob[PublicKey::SIZE..PublicKey::SIZE + KEM_CT_SIZE]);
        let off_addr = PublicKey::SIZE + KEM_CT_SIZE;
        let Some(peer_adv_udp) = decode_opt_addr(&blob[off_addr..off_addr + 19]) else {
            return;
        };
        let Some(peer_adv_tcp) = decode_opt_addr(&blob[off_addr + 19..off_addr + 38]) else {
            return;
        };
        let mut sig = [0u8; SIG_SIZE];
        sig.copy_from_slice(&blob[off_addr + 38..]);

        let mut transcript = Vec::with_capacity(1300);
        transcript.extend_from_slice(b"MRF1-AUTH-RESP-V1\0");
        transcript.extend_from_slice(sender_id.as_bytes());
        transcript.extend_from_slice(self.local_id.as_bytes());
        transcript.extend_from_slice(&init_nonce);
        transcript.extend_from_slice(&resp_nonce);
        transcript.extend_from_slice(&ct);
        transcript.extend_from_slice(&blob[off_addr..off_addr + 38]);
        if !peer_pk.verify(&transcript, &sig) {
            return;
        }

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
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        init_rtt_ms: u32,
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let short_id = relay_id.short_relay_id();
        self.register_relay_pk(relay_id, pk);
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
            Some((old.rx_key, now_ms.saturating_add(10_000)))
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
                rx_key,
                prev_rx_key: prev_rx,
                tx_seq: 1,
                highest_rx_seq: 0,
                rx_window_mask: 0,
                ewma_rtt_ms: init_rtt_ms.max(1),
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

        for &(cid, slot_idx, direct_opt) in live_local_clients {
            if cid != NodeId::ZERO {
                self.publish_local_client_presence(cid, slot_idx, direct_opt, now_ms);
            }
        }
    }

    fn register_relay_pk(&mut self, relay_id: NodeId, pk: PublicKey) -> bool {
        if self.relay_pks.contains_key(&relay_id) {
            return false;
        }
        if self.relay_pks.len() >= MAX_GRAPH_RELAYS {
            return false;
        }
        self.relay_pks.insert(relay_id, pk);
        self.short_to_full
            .insert(relay_id.short_relay_id(), relay_id);
        true
    }

    fn send_mac_frame_to_neighbor(&mut self, neighbor_id: NodeId, inner_kind: u8, body: &[u8]) {
        if body.len() + 56 > UDP_CAP {
            return;
        }
        let Some(n) = self.neighbors.get_mut(&neighbor_id) else {
            return;
        };
        let seq = n.tx_seq;
        n.tx_seq = n.tx_seq.saturating_add(1);

        let mut frame = Vec::with_capacity(56 + body.len());
        frame.extend_from_slice(&FED_MAGIC);
        frame.push(KIND_MAC_FRAME);
        frame.push(inner_kind);
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&self.local_short);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&[0u8; 32]); // tag placeholder [24..56]
        frame.extend_from_slice(body);

        let mut mac_in = Vec::with_capacity(24 + body.len());
        mac_in.extend_from_slice(&frame[..24]);
        mac_in.extend_from_slice(body);
        let full_mac = hmac_sha384(&n.tx_key, &mac_in);
        frame[24..56].copy_from_slice(&full_mac[..32]);

        self.outbox.push(OutboundTrunkPacket {
            dst: n.ep,
            payload: frame,
        });
    }

    fn on_mac_frame(
        &mut self,
        ep: TrunkEndpoint,
        d: &[u8],
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        if d.len() < 56 {
            return;
        }
        let inner_kind = d[5];
        let body_len = usize::from(u16::from_be_bytes([d[6], d[7]]));
        if d.len() != 56 + body_len {
            return;
        }
        let Some(&neighbor_id) = self.neighbor_by_ep.get(&ep) else {
            return;
        };
        let seq = u64::from_be_bytes(d[16..24].try_into().unwrap());
        let wire_tag = &d[24..56];
        let body = &d[56..];

        let mut mac_in = Vec::with_capacity(24 + body_len);
        mac_in.extend_from_slice(&d[..24]);
        mac_in.extend_from_slice(body);

        let authed = {
            let Some(n) = self.neighbors.get_mut(&neighbor_id) else {
                return;
            };
            if d[8..16] != n.short_id {
                return;
            }
            let cur_mac = hmac_sha384(&n.rx_key, &mac_in);
            let ok_cur = constant_time_eq(&cur_mac[..32], wire_tag);
            let ok_prev = !ok_cur
                && n.prev_rx_key.is_some_and(|(pk, exp)| {
                    now_ms < exp && constant_time_eq(&hmac_sha384(&pk, &mac_in)[..32], wire_tag)
                });
            if !(ok_cur || ok_prev) || !n.accept_seq(seq) {
                return;
            }
            n.last_rx_ms = now_ms;
            true
        };
        if !authed {
            return;
        }

        match inner_kind {
            INNER_PING if body.len() == 8 => {
                self.send_mac_frame_to_neighbor(neighbor_id, INNER_PONG, body);
            }
            INNER_PONG if body.len() == 8 => {
                let sent_ms = u64::from_be_bytes(body.try_into().unwrap());
                let sample =
                    u32::try_from(now_ms.saturating_sub(sent_ms).clamp(1, 10_000)).unwrap_or(10);
                if let Some(n) = self.neighbors.get_mut(&neighbor_id) {
                    n.ewma_rtt_ms = ((n.ewma_rtt_ms * 7 + sample) / 8).max(1);
                }
            }
            INNER_GOSSIP_RELAYS => self.on_gossip_relays(body),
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

        let mut body = Vec::with_capacity(1 + entries.len() * 86);
        body.push(entries.len() as u8);
        for (id, u, t) in entries {
            body.extend_from_slice(id.as_bytes());
            encode_opt_addr(&mut body, u);
            encode_opt_addr(&mut body, t);
        }
        let nids: Vec<NodeId> = self.neighbors.keys().copied().collect();
        for nid in nids {
            self.send_mac_frame_to_neighbor(nid, INNER_GOSSIP_RELAYS, &body);
        }
    }

    fn on_gossip_relays(&mut self, body: &[u8]) {
        if !self.enable_gossip || body.is_empty() {
            return;
        }
        let count = usize::from(body[0]);
        if count > 16 || body.len() != 1 + count * 86 {
            return;
        }
        for i in 0..count {
            if self.targets.len() >= MAX_AUTO_GOSSIP_PEERS {
                break;
            }
            let off = 1 + i * 86;
            let mut rid_arr = [0u8; 48];
            rid_arr.copy_from_slice(&body[off..off + 48]);
            let rid = NodeId(rid_arr);
            if !self.relay_allowed(&rid) || self.neighbors.contains_key(&rid) {
                continue;
            }
            let Some(u_opt) = decode_opt_addr(&body[off + 48..off + 67]) else {
                continue;
            };
            let Some(t_opt) = decode_opt_addr(&body[off + 67..off + 86]) else {
                continue;
            };
            let Some(primary_key) = u_opt.or(t_opt) else {
                continue;
            };
            if Some(primary_key) == self.adv_udp || Some(primary_key) == self.adv_tcp {
                continue;
            }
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
            let mut body = Vec::with_capacity(58 + PK_CHUNK_SIZE);
            body.extend_from_slice(&msg_id.to_be_bytes());
            body.push(idx as u8);
            body.push(PK_CHUNKS as u8);
            body.extend_from_slice(owner_id.as_bytes());
            body.extend_from_slice(&pk.as_bytes()[start..end]);
            self.send_mac_frame_to_neighbor(neighbor_id, INNER_PK_CHUNK, &body);
        }
    }

    fn on_pk_chunk(&mut self, from_neighbor: NodeId, body: &[u8], now_ms: u64) {
        if body.len() != 58 + PK_CHUNK_SIZE {
            return;
        }
        let msg_id = u64::from_be_bytes(body[..8].try_into().unwrap());
        let idx = usize::from(body[8]);
        let total = usize::from(body[9]);
        if total != PK_CHUNKS || idx >= PK_CHUNKS {
            return;
        }
        let mut owner_arr = [0u8; 48];
        owner_arr.copy_from_slice(&body[10..58]);
        let owner_id = NodeId(owner_arr);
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
        entry.parts[idx] = Some(body[58..].to_vec());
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
        if self.register_relay_pk(owner_id, verified_pk) {
            let others: Vec<NodeId> = self
                .neighbors
                .keys()
                .copied()
                .filter(|&id| id != from_neighbor && id != owner_id)
                .collect();
            for nid in others {
                self.send_pk_to_neighbor(nid, owner_id, &verified_pk);
            }
        }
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
            let mut body = Vec::with_capacity(19 + part.len());
            body.extend_from_slice(&msg_id.to_be_bytes());
            body.push(idx as u8);
            body.push(total as u8);
            body.push(ctl_ttl);
            body.extend_from_slice(&dst_short);
            body.extend_from_slice(part);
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
                    u16::try_from(n.ewma_rtt_ms.clamp(1, 10_000)).unwrap_or(10_000),
                )
            })
            .collect();
        neigh_list.sort_by_key(|(s, _)| *s);

        let mut payload = Vec::with_capacity(110 + neigh_list.len() * 10);
        payload.extend_from_slice(b"MRF1-LSA-V1\0");
        payload.extend_from_slice(self.local_id.as_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        encode_opt_addr(&mut payload, self.adv_udp);
        encode_opt_addr(&mut payload, self.adv_tcp);
        payload.push(neigh_list.len() as u8);
        for (n_short, cost) in &neigh_list {
            payload.extend_from_slice(n_short);
            payload.extend_from_slice(&cost.to_be_bytes());
        }
        let Ok(sig) = self.local_seed.sign(&payload) else {
            return;
        };
        let mut blob = payload;
        blob.extend_from_slice(&sig);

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
        if body.len() < 20 {
            return;
        }
        let msg_id = u64::from_be_bytes(body[..8].try_into().unwrap());
        let idx = usize::from(body[8]);
        let total = usize::from(body[9]);
        let ctl_ttl = body[10];
        let mut dst_short = [0u8; RELAY_SHORT_ID_SIZE];
        dst_short.copy_from_slice(&body[11..19]);
        let part = &body[19..];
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
        live_local_clients: &[(NodeId, u16, Option<SocketAddr>)],
        now_ms: u64,
    ) {
        let min_len = 12 + 48 + 8 + 19 + 19 + 1 + SIG_SIZE;
        if blob.len() < min_len || &blob[..12] != b"MRF1-LSA-V1\0" {
            return;
        }
        let mut origin_arr = [0u8; 48];
        origin_arr.copy_from_slice(&blob[12..60]);
        let origin_id = NodeId(origin_arr);
        if !self.relay_allowed(&origin_id) {
            return;
        }
        let seq = u64::from_be_bytes(blob[60..68].try_into().unwrap());
        if self.lsas.get(&origin_id).is_some_and(|old| seq <= old.seq) {
            return;
        }
        let Some(&origin_pk) = self.relay_pks.get(&origin_id) else {
            return;
        };
        let Some(adv_udp) = decode_opt_addr(&blob[68..87]) else {
            return;
        };
        let Some(adv_tcp) = decode_opt_addr(&blob[87..106]) else {
            return;
        };
        let n_count = usize::from(blob[106]);
        let payload_len = 107 + n_count * 10;
        if n_count > 24 || blob.len() != payload_len + SIG_SIZE {
            return;
        }
        let mut sig = [0u8; SIG_SIZE];
        sig.copy_from_slice(&blob[payload_len..]);
        if !origin_pk.verify(&blob[..payload_len], &sig) {
            return;
        }

        let mut neighbors = Vec::with_capacity(n_count);
        for i in 0..n_count {
            let off = 107 + i * 10;
            let mut ns = [0u8; 8];
            ns.copy_from_slice(&blob[off..off + 8]);
            let cost = u16::from_be_bytes([blob[off + 8], blob[off + 9]]).max(1);
            neighbors.push((ns, cost));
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
            for &(cid, slot_idx, direct_opt) in live_local_clients {
                if cid != NodeId::ZERO {
                    self.publish_local_client_presence(cid, slot_idx, direct_opt, now_ms);
                }
            }
        }
    }

    fn handle_complete_presence(&mut self, blob: Vec<u8>, now_ms: u64) {
        let payload_len = 17 + 48 + 48 + 2 + 19 + 8; // 142
        if blob.len() != payload_len + SIG_SIZE || &blob[..17] != b"MRF1-PRESENCE-V1\0" {
            return;
        }
        let mut cli_arr = [0u8; 48];
        cli_arr.copy_from_slice(&blob[17..65]);
        let client_id = NodeId(cli_arr);
        if client_id == NodeId::ZERO {
            return;
        }
        let mut home_arr = [0u8; 48];
        home_arr.copy_from_slice(&blob[65..113]);
        let home_relay_id = NodeId(home_arr);
        if !self.relay_allowed(&home_relay_id) {
            return;
        }
        let Some(&home_pk) = self.relay_pks.get(&home_relay_id) else {
            return;
        };
        let slot_idx = u16::from_be_bytes([blob[113], blob[114]]);
        let Some(direct_addr) = decode_opt_addr(&blob[115..134]) else {
            return;
        };
        let seq = u64::from_be_bytes(blob[134..142].try_into().unwrap());
        let mut sig = [0u8; SIG_SIZE];
        sig.copy_from_slice(&blob[142..]);
        if !home_pk.verify(&blob[..payload_len], &sig) {
            return;
        }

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
        if body.len() != 73 {
            return;
        }
        let ctl_ttl = body[0];
        let mut dst_short = [0u8; 8];
        dst_short.copy_from_slice(&body[1..9]);
        let mut requester_short = [0u8; 8];
        requester_short.copy_from_slice(&body[9..17]);
        let mut target_arr = [0u8; 48];
        target_arr.copy_from_slice(&body[25..73]);
        let target_client_id = NodeId(target_arr);

        if dst_short != self.local_short {
            if ctl_ttl >= 2
                && let Some(hop) = self.directory.get(&dst_short).filter(|r| r.hops < ctl_ttl)
                && let Some(&nid) = self.neighbor_by_ep.get(&hop.neighbor_ep)
            {
                let mut fwd = body.to_vec();
                fwd[0] = hop.hops;
                self.send_mac_frame_to_neighbor(nid, INNER_ROUTE_QUERY, &fwd);
            }
            return;
        }

        // We are the queried HRW Rendezvous shard! Reply with any live local client match
        // AND any cached verified remote SignedPresence records for `target_client_id`.
        for &(cid, slot_idx, direct_opt) in live_local_clients {
            if cid == target_client_id {
                self.local_presence_seq = self.local_presence_seq.saturating_add(1);
                let seq = self.local_presence_seq;
                let mut signed_msg = Vec::with_capacity(142);
                signed_msg.extend_from_slice(b"MRF1-PRESENCE-V1\0");
                signed_msg.extend_from_slice(cid.as_bytes());
                signed_msg.extend_from_slice(self.local_id.as_bytes());
                signed_msg.extend_from_slice(&slot_idx.to_be_bytes());
                encode_opt_addr(&mut signed_msg, direct_opt);
                signed_msg.extend_from_slice(&seq.to_be_bytes());
                if let Ok(sig) = self.local_seed.sign(&signed_msg) {
                    let mut blob = signed_msg;
                    blob.extend_from_slice(&sig);
                    self.send_routed_signed_blob(
                        INNER_PRESENCE_CHUNK,
                        requester_short,
                        MAX_DIRECTORY_HOPS,
                        &blob,
                    );
                }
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

    /// Hop-constrained shortest-RTT routing over two-way links in verified `ML-DSA-65`-signed LSAs.
    fn recompute_routes(&mut self, now_ms: u64) {
        let mut declared: HashMap<([u8; 8], [u8; 8]), u32> = HashMap::new();
        for n in self.neighbors.values() {
            declared.insert((self.local_short, n.short_id), n.ewma_rtt_ms.max(1));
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
                        total_rtt_ms: reverse.max(n.ewma_rtt_ms).max(1),
                        hops: 1,
                    },
                )
            })
            .collect();
        self.directory = directory_routes(self.local_short, &direct, &adj);
        self.routes = bounded_routes(self.local_short, direct, &adj);
    }

    /// Selects up to `k` `/24` (IPv4) and `/48` (IPv6) subnet-diverse reachable relays
    /// ordered by Highest Random Weight (`SHA-384("MRF1-HRW-V1" || target_id || relay_id)`).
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
    let mut input = [0u8; 12 + 48 + 48];
    input[..12].copy_from_slice(b"MRF1-HRW-V1\0");
    input[12..60].copy_from_slice(client_id.as_bytes());
    input[60..108].copy_from_slice(relay_id.as_bytes());
    let digest = sha384(&input);
    u64::from_be_bytes(digest[..8].try_into().unwrap())
}

fn derive_trunk_keys(
    ss: &[u8; 32],
    init_id: &NodeId,
    resp_id: &NodeId,
    init_nonce: &[u8; 16],
    resp_nonce: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let mut ctx = Vec::with_capacity(148);
    ctx.extend_from_slice(b"MRF1-TRUNK-KEYS-V1\0");
    ctx.extend_from_slice(init_id.as_bytes());
    ctx.extend_from_slice(resp_id.as_bytes());
    ctx.extend_from_slice(init_nonce);
    ctx.extend_from_slice(resp_nonce);
    let prk = hmac_sha384(ss, &ctx);

    let k_i2r_full = hmac_sha384(&prk, b"init-to-resp");
    let k_r2i_full = hmac_sha384(&prk, b"resp-to-init");
    let mut k_i2r = [0u8; 32];
    let mut k_r2i = [0u8; 32];
    k_i2r.copy_from_slice(&k_i2r_full[..32]);
    k_r2i.copy_from_slice(&k_r2i_full[..32]);
    (k_i2r, k_r2i)
}

#[cfg(test)]
mod routing_tests {
    use super::*;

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
    fn cheaper_detour_does_not_consume_the_budget_for_a_further_destination() {
        // S--10--J--1--D--1--E; S--1--X--1--J.
        // E is reachable only if the more expensive one-trunk route to J survives.
        let (s, x, j, d, e) = ([1; 8], [2; 8], [3; 8], [4; 8], [5; 8]);
        let direct = |port, total_rtt_ms| RouteNextHop {
            neighbor_ep: TrunkEndpoint {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                is_tcp: false,
            },
            hops: 1,
            total_rtt_ms,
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
            assert_eq!(route.total_rtt_ms, ms);
            assert_eq!(route.neighbor_ep, first.neighbor_ep);
        }
    }
}
