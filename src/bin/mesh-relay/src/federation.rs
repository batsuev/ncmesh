use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use ncmesh::{
    CircuitId, KEM_CT_SIZE, KEM_EK_SIZE, KemDecapsKey, NodeId, PublicKey, RELAY_SHORT_ID_SIZE,
    SIG_SIZE, SigningSeed, UDP_CAP, canonicalize_socket_addr, constant_time_eq, enroll_key_check,
    hmac_sha384, kem_decaps, kem_encaps, kem_keygen, random_bytes, sha384,
};

use std::time::Duration;

use ncmesh::dns::parse_wss_host_port;
use ncmesh::protobuf::{self as pb, decode_endpoint, encode_endpoint};
use ncmesh::quality::ProbeLoss;
use ncmesh::service::{ConnectDecision, PeerConnectHook};

use crate::settings::{AuthWait, Federation as Limits, Volunteer as VolunteerLimits};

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
const INNER_VOLUNTEERS: u8 = pb::CONTROL_VOLUNTEERS as u8;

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

pub fn is_federation_packet(datagram: &[u8]) -> bool {
    matches!(
        pb::packet_kind(datagram),
        pb::PACKET_NEIGHBOR_HELLO
            | pb::PACKET_NEIGHBOR_COOKIE
            | pb::PACKET_AUTH_INIT
            | pb::PACKET_AUTH_REPLY
            | pb::PACKET_AUTHENTICATED
            | pb::PACKET_WAITING_AUTH
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrunkEndpoint {
    pub addr: SocketAddr,
    pub is_tcp: bool,
}

impl TrunkEndpoint {
    // All frames fit in the MTU, so the TCP length varint takes one or two bytes.
    pub(crate) fn wire_bytes(self, len: usize) -> u32 {
        len as u32
            + if self.is_tcp {
                1 + u32::from(len >= 128)
            } else {
                0
            }
    }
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
    // Loopback ports distinguish local relays for routing and gossip. A port
    // change must not grant a new budget for unauthenticated handshake work.
    fn handshake_source(ip: IpAddr) -> Self {
        Self::from_addr(SocketAddr::new(ip, 0))
    }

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
    webrtc: Option<SocketAddr>,
    wss: Option<String>,
}

fn verify_auth<const N: usize>(
    blob: &[u8],
    sender: &NodeId,
    local: &NodeId,
    nonce: &[u8; 16],
    domain: &[u8],
    responder_nonce: &[u8],
) -> Option<AuthenticatedPeer<N>> {
    let s = pb::Signed::read(blob)?;
    let a = pb::Auth::read(s.message)?;
    if a.domain != domain
        || a.signer != sender.as_bytes()
        || a.peer != local.as_bytes()
        || a.nonce != nonce
        || a.responder_nonce != responder_nonce
    {
        return None;
    }
    let key = enroll_key_check(s.public_key.try_into().ok()?, sender, local).ok()?;
    if !verified(&key, &s) {
        return None;
    }
    let wss = if a.wss.is_empty() {
        None
    } else {
        Some(parse_wss_host_port(a.wss)?)
    };
    Some(AuthenticatedPeer {
        key,
        kem: a.kem.try_into().ok()?,
        udp: decode_endpoint(a.udp)?,
        tcp: decode_endpoint(a.tcp)?,
        webrtc: decode_endpoint(a.webrtc)?,
        wss,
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

// Retain only admitted sources so rotating addresses cannot grow the table.
#[derive(Default)]
struct SourceWork(VecDeque<(u64, SubnetBucket)>);

impl SourceWork {
    fn take(&mut self, now: u64, addr: SocketAddr, per_source: usize, total: usize) -> bool {
        while self
            .0
            .front()
            .is_some_and(|(t, _)| now.saturating_sub(*t) >= 1_000)
        {
            self.0.pop_front();
        }
        let source = SubnetBucket::handshake_source(addr.ip());
        if self.0.len() >= total
            || self.0.iter().filter(|(_, s)| *s == source).count() >= per_source
        {
            return false;
        }
        self.0.push_back((now, source));
        true
    }
}

struct OutboundHandshake {
    init_nonce: [u8; 16],
    ek: [u8; KEM_EK_SIZE],
    dk: KemDecapsKey,
    started_ms: u64,
    resp_sender_id: Option<NodeId>,
    resp_nonce: Option<[u8; 16]>,
    resp_parts: [Option<Vec<u8>>; AUTH_CHUNKS],
}

struct InboundAuthAssembly {
    ep: TrunkEndpoint,
    sender_id: NodeId,
    init_nonce: [u8; 16],
    created_ms: u64,
    /// Uses the capacity reserved for known relay addresses.
    known: bool,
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

    fn pong(&mut self, sent_ms: u64, now_ms: u64) -> bool {
        let Some(elapsed) = now_ms.checked_sub(sent_ms) else {
            return false;
        };
        if self.pending != Some(sent_ms) || elapsed >= Limits::ping_interval_ms() {
            return false;
        }
        self.pending = None;
        self.loss.observe(true);
        self.rtt_ms = ((self.rtt_ms * 7 + elapsed.max(1) as u32) / 8).max(1);
        true
    }

    fn cost_ms(&self) -> u32 {
        self.loss.score_ms(self.rtt_ms)
    }
}

// Moving a neighbor or growing its table moves only the allocation handle.
struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
    fn zeroed() -> Self {
        Self(Box::new([0; N]))
    }
}

impl Secret<48> {
    fn hmac(key: &[u8], data: &[u8]) -> Self {
        let mut out = Self::zeroed();
        ncmesh::hmac_sha384_into(key, data, &mut out.0);
        out
    }
}

impl Secret<32> {
    fn expand(key: &[u8], label: &[u8]) -> Self {
        let full = Secret::hmac(key, label);
        let mut key = Self::zeroed();
        key.0.copy_from_slice(&full.0[..32]);
        key
    }

    fn data_key(&self) -> Self {
        Self::expand(self.0.as_ref(), b"mesh/auth/trunk-data")
    }
}

fn is_data(kind: u8) -> bool {
    matches!(kind, INNER_TRUNK | INNER_HEAD | INNER_TAIL)
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        // SAFETY: this array is exclusively borrowed for its entire length.
        unsafe { ncmesh::sys::mesh_crypto_wipe(self.0.as_mut_ptr(), N as u32) };
    }
}

/// Trust tier of an authenticated federated neighbor relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayTier {
    /// Curated backbone relay participating in full LSA flooding, gossip, and HRW Rendezvous.
    Core,
    /// Open community/volunteer edge relay admitted into an isolated, health-gated leaf pool.
    Volunteer,
}

/// Admission policy for untrusted Tier-1 volunteer edge relays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolunteerPolicy {
    /// Accept un-allowlisted edge relays into the isolated Tier-1 volunteer pool.
    pub enabled: bool,
    /// Allow loopback/private/CGNAT volunteer addresses (for local loopback tests only).
    /// Keep `false` in production WAN deployments to prevent LAN SSRF and reflection.
    pub allow_non_global: bool,
    /// Require a passing end-to-end client `HELLO -> BIND -> FORWARD` canary probe
    /// before a volunteer graduates to `Verified` (enabled by `RelayServer`).
    pub require_canary: bool,
}

/// Health-verified Tier-1 volunteer relay eligible for peer directory distribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVolunteer {
    pub relay_id: NodeId,
    pub udp_addr: Option<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    pub webrtc_addr: Option<SocketAddr>,
    pub wss_addr: Option<String>,
    pub rtt_ms: u32,
    pub loss_bp: u32,
    pub connected_since_ms: u64,
}

/// Scheduled target for a Core background forwarding canary task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanaryTarget {
    pub relay_id: NodeId,
    pub addr: SocketAddr,
    pub ep_ip: IpAddr,
    pub is_tcp: bool,
    pub wss: Option<String>,
}

/// Compact `/24`+`/48`-diverse global sample of verified volunteer endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolunteerSample {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub webrtc: Vec<SocketAddr>,
    pub wss: Vec<String>,
}

#[derive(Clone, Debug)]
struct RemoteCoreCatalog {
    seq: u64,
    udp: Vec<SocketAddr>,
    tcp: Vec<SocketAddr>,
    webrtc: Vec<SocketAddr>,
    wss: Vec<String>,
    updated_ms: u64,
}

/// A verified `AuthInit` whose sender has not yet used the new key. It owns no
/// route and cannot affect a live neighbor.
struct PendingNeighbor {
    relay_id: NodeId,
    tier: RelayTier,
    pk: PublicKey,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    adv_webrtc: Option<SocketAddr>,
    adv_wss: Option<String>,
    tx_key: Secret<32>,
    rx: ReceiveKey,
    created_ms: u64,
}

/// Staged sessions by endpoint, with an age index so that neither eviction nor
/// expiry scans the table.
#[derive(Default)]
struct PendingNeighbors {
    by_ep: HashMap<TrunkEndpoint, (u64, PendingNeighbor)>,
    by_age: BTreeMap<u64, TrunkEndpoint>,
    next: u64,
}

impl PendingNeighbors {
    fn get(&self, ep: &TrunkEndpoint) -> Option<&PendingNeighbor> {
        self.by_ep.get(ep).map(|(_, p)| p)
    }

    fn remove(&mut self, ep: &TrunkEndpoint) -> Option<PendingNeighbor> {
        let (age, pending) = self.by_ep.remove(ep)?;
        self.by_age.remove(&age);
        Some(pending)
    }

    /// A newer attempt replaces only the one from the same endpoint. The
    /// handshake work limits keep the oldest entry alive for several RTTs.
    fn insert(&mut self, ep: TrunkEndpoint, pending: PendingNeighbor) {
        self.remove(&ep);
        if self.by_ep.len() >= Limits::pending_neighbors()
            && let Some((_, oldest)) = self.by_age.pop_first()
        {
            self.by_ep.remove(&oldest);
        }
        self.by_age.insert(self.next, ep);
        self.by_ep.insert(ep, (self.next, pending));
        self.next += 1;
    }

    fn expire(&mut self, now_ms: u64) {
        while let Some((_, &ep)) = self.by_age.first_key_value()
            && self.get(&ep).is_none_or(|p| p.expired(now_ms))
        {
            self.by_age.pop_first();
            self.by_ep.remove(&ep);
        }
    }

    fn remove_by_relay(&mut self, relay_id: NodeId) -> Vec<TrunkEndpoint> {
        let eps: Vec<TrunkEndpoint> = self
            .by_ep
            .iter()
            .filter(|(_, (_, p))| p.relay_id == relay_id)
            .map(|(ep, _)| *ep)
            .collect();
        for ep in &eps {
            self.remove(ep);
        }
        eps
    }
}

impl PendingNeighbor {
    fn expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.created_ms) > Limits::handshake_ttl_ms()
    }
}

struct AuthenticatedNeighbor {
    relay_id: NodeId,
    short_id: [u8; RELAY_SHORT_ID_SIZE],
    tier: RelayTier,
    pk: PublicKey,
    ep: TrunkEndpoint,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    adv_webrtc: Option<SocketAddr>,
    adv_wss: Option<String>,
    tx_key: Secret<32>,
    tx_data_key: Secret<32>,
    tx_data_seq: u64,
    rx: ReceiveKey,
    previous: Option<(ReceiveKey, u64)>,
    // Our own dial finished, but the listener has not used the new key yet.
    awaiting_frame: bool,
    tx_seq: u64,
    quality: TrunkQuality,
    connected_ms: u64,
    verified_pongs: u32,
    canary_passed_ms: Option<u64>,
    wss_verified_ms: Option<u64>,
    last_canary_attempt_ms: u64,
    last_wss_attempt_ms: u64,
    last_rx_ms: u64,
    last_ping_ms: u64,
    pongs: WorkWindow,
    queries: WorkWindow,
    replies_left: usize,
}

struct ReceiveKey {
    key: Secret<32>,
    data_key: Secret<32>,
    control: ReplayWindow,
    data: ReplayWindow,
    // At most one replay window of unmatched authenticated pieces per key.
    partial: HashMap<u64, Vec<u8>>,
}

impl AuthenticatedNeighbor {
    fn expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_rx_ms) > Limits::neighbor_timeout_ms(self.ep.is_tcp)
    }

    fn effective_udp_addr(&self) -> Option<SocketAddr> {
        self.adv_udp
            .or_else(|| (!self.ep.is_tcp).then_some(self.ep.addr))
    }

    fn is_verified_volunteer(&self, now_ms: u64, require_canary: bool) -> bool {
        let canary_ok = !require_canary
            || self
                .canary_passed_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= VolunteerLimits::canary_ttl_ms());
        self.tier == RelayTier::Volunteer
            && !self.expired(now_ms)
            && self.verified_pongs >= VolunteerLimits::probation_pongs()
            && canary_ok
            && self.quality.loss.basis_points() <= VolunteerLimits::max_loss_bp()
            && self.quality.rtt_ms <= VolunteerLimits::max_rtt_ms()
            && (self.effective_udp_addr().is_some()
                || self.adv_tcp.is_some()
                || self.adv_webrtc.is_some())
    }

    fn has_verified_wss(&self, now_ms: u64, require_canary: bool) -> bool {
        if self.adv_wss.is_none() {
            return false;
        }
        if !require_canary {
            return true;
        }
        self.wss_verified_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= VolunteerLimits::canary_ttl_ms())
    }

    fn canary_target(&self) -> Option<(SocketAddr, bool)> {
        if let Some(udp) = self.effective_udp_addr() {
            Some((udp, false))
        } else {
            self.adv_tcp.map(|tcp| (tcp, true))
        }
    }
}

/// Validates volunteer endpoints and resolves port-only advertisements
/// (`0.0.0.0:<port>` / `[::]:<port>`) onto the verified trunk source IP so
/// NATed/VPS volunteer relays can advertise TCP and WebRTC ports zero-config.
fn resolve_volunteer_endpoints(
    ep: TrunkEndpoint,
    adv_udp: Option<SocketAddr>,
    adv_tcp: Option<SocketAddr>,
    adv_webrtc: Option<SocketAddr>,
    allow_non_global: bool,
) -> Option<(Option<SocketAddr>, Option<SocketAddr>, Option<SocketAddr>)> {
    let ep_canon = canonicalize_socket_addr(ep.addr);
    let ep_ip = ep_canon.ip();
    if ep_canon.port() == 0 {
        return None;
    }
    if !allow_non_global && !ncmesh::service::is_global_wan_ip(ep_ip) {
        return None;
    }
    let resolve_one = |opt: Option<SocketAddr>| -> Option<Option<SocketAddr>> {
        let Some(adv) = opt else {
            return Some(None);
        };
        let canon = canonicalize_socket_addr(adv);
        if canon.port() == 0 {
            return None;
        }
        let resolved = if canon.ip().is_unspecified() {
            SocketAddr::new(ep_ip, canon.port())
        } else {
            if canon.ip() != ep_ip {
                return None;
            }
            if !allow_non_global && !ncmesh::service::is_global_wan_ip(canon.ip()) {
                return None;
            }
            canon
        };
        Some(Some(resolved))
    };
    Some((
        resolve_one(adv_udp)?,
        resolve_one(adv_tcp)?,
        resolve_one(adv_webrtc)?,
    ))
}

impl ReceiveKey {
    fn new(key: Secret<32>) -> Self {
        Self {
            data_key: key.data_key(),
            key,
            control: ReplayWindow::default(),
            data: ReplayWindow::default(),
            partial: HashMap::new(),
        }
    }

    fn trunk(&mut self, kind: u8, seq: u64, body: &[u8]) -> Option<Vec<u8>> {
        let start = match kind {
            INNER_TRUNK if (1..=TRUNK_BODY).contains(&body.len()) => return Some(body.to_vec()),
            INNER_HEAD if body.len() == TRUNK_BODY => seq,
            INNER_TAIL if seq > 1 && (1..=UDP_CAP - TRUNK_BODY).contains(&body.len()) => seq - 1,
            _ => return None,
        };
        // A second head or second tail has the same sequence and was
        // rejected by the replay window. Pieces cannot cross receive generations.
        self.partial
            .retain(|first, _| self.data.highest.saturating_sub(*first) <= Limits::replay_width());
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

    fn authenticates(&self, data: bool, message: &[u8], tag: &[u8]) -> bool {
        let key = if data { &self.data_key } else { &self.key };
        constant_time_eq(&hmac_sha384(key.0.as_ref(), message)[..32], tag)
    }
}

// One epoch per 64-bit word. A jump, including over a full window,
// requires no shifts and cannot resurrect stale bits on ring wrap.
#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    words: [(u64, u64); (Limits::replay_width() as usize / 64) + 1],
}

impl ReplayWindow {
    // mac_packet starts at 1 and must reserve the successor before sending.
    fn valid(seq: u64) -> bool {
        (1..u64::MAX).contains(&seq)
    }

    fn accept(&mut self, seq: u64) -> bool {
        // Frames can be dropped after numbering, so only bound the trailing gap.
        if !Self::valid(seq) || self.highest.saturating_sub(seq) >= Limits::replay_width() {
            return false;
        }
        let epoch = seq / 64;
        let index = (epoch % self.words.len() as u64) as usize;
        let word = &mut self.words[index];
        if word.0 != epoch {
            *word = (epoch, 0);
        }
        let bit = 1u64 << (seq % 64);
        if word.1 & bit != 0 {
            return false;
        }
        word.1 |= bit;
        self.highest = self.highest.max(seq);
        true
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
    /// The neighbor whose share of the relay table this entry uses.
    via: NodeId,
}

#[derive(Clone, Debug)]
pub struct SignedPresence {
    pub client_id: NodeId,
    pub home_relay_id: NodeId,
    pub home_short: [u8; RELAY_SHORT_ID_SIZE],
    pub slot_idx: u16,
    pub seq: u64,
    pub raw_signed_blob: Vec<u8>,
    pub expires_ms: u64,
    pub(crate) is_volunteer: bool,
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
) -> [RoutingTable; Limits::max_trunk_hops() as usize] {
    let mut layers: [RoutingTable; Limits::max_trunk_hops() as usize] = Default::default();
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
        if prefix.hops >= Limits::max_directory_hops() {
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
    pub expires_ms: u64,
}

#[derive(Default)]
pub struct BridgeTable {
    by_vcid: HashMap<CircuitId, BridgeEntry>,
    reverse_owners: HashMap<CircuitId, NodeId>,
    reverse_counts: HashMap<NodeId, usize>,
    by_target: HashMap<([u8; RELAY_SHORT_ID_SIZE], u16), CircuitId>,
}

impl BridgeTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.by_vcid.retain(|_, e| now_ms < e.expires_ms);
        self.reverse_counts.clear();
        self.reverse_owners.retain(|vcid, owner| {
            if !self.by_vcid.contains_key(vcid) {
                return false;
            }
            *self.reverse_counts.entry(*owner).or_default() += 1;
            true
        });
        self.by_target
            .retain(|_, vcid| self.by_vcid.contains_key(vcid));
    }

    pub fn remove_relay(&mut self, relay_id: NodeId) {
        let short = relay_id.short_relay_id();
        let owners = &self.reverse_owners;
        self.by_vcid.retain(|vcid, e| {
            e.remote_relay != short && owners.get(vcid).copied() != Some(relay_id)
        });
        self.reverse_counts.clear();
        self.reverse_owners.retain(|vcid, owner| {
            if !self.by_vcid.contains_key(vcid) {
                return false;
            }
            *self.reverse_counts.entry(*owner).or_default() += 1;
            true
        });
        self.by_target
            .retain(|_, vcid| self.by_vcid.contains_key(vcid));
    }

    fn remove_owner(&mut self, vcid: &CircuitId) {
        if let Some(owner) = self.reverse_owners.remove(vcid)
            && let Some(n) = self.reverse_counts.get_mut(&owner)
        {
            *n -= 1;
            if *n == 0 {
                self.reverse_counts.remove(&owner);
            }
        }
    }

    pub(super) fn reverse(
        &mut self,
        neighbor: NodeId,
        relay: RelayShortId,
        slot: u16,
        now: u64,
        taken: impl Fn(&CircuitId) -> bool,
    ) -> Option<BridgeEntry> {
        let exists = self
            .by_target
            .get(&(relay, slot))
            .and_then(|id| self.by_vcid.get(id))
            .is_some_and(|entry| entry.expires_ms > now);
        if !exists
            && self.reverse_counts.get(&neighbor).copied().unwrap_or(0)
                >= Limits::per_neighbor_share(Limits::max_bridges())
        {
            return None;
        }
        let entry = self.get_or_insert(relay, slot, now, taken)?;
        if !exists {
            self.reverse_owners.insert(entry.vcid, neighbor);
            *self.reverse_counts.entry(neighbor).or_default() += 1;
        }
        Some(entry)
    }

    pub fn lookup_vcid(&mut self, vcid: &CircuitId, now_ms: u64) -> Option<BridgeEntry> {
        let entry = self.by_vcid.get_mut(vcid)?;
        if now_ms >= entry.expires_ms {
            let target = (entry.remote_relay, entry.remote_slot);
            self.by_vcid.remove(vcid);
            self.remove_owner(vcid);
            self.by_target.remove(&target);
            return None;
        }
        entry.expires_ms = now_ms.saturating_add(Limits::bridge_ttl_ms());
        Some(*entry)
    }

    /// Exact at the instant used for the most recent prune.
    pub(super) fn retained_count(&self) -> usize {
        self.by_vcid.len()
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
        now_ms: u64,
        local_cid_taken: F,
    ) -> Option<BridgeEntry>
    where
        F: Fn(&CircuitId) -> bool,
    {
        let key = (remote_relay, remote_slot);
        if let Some(&existing_vcid) = self.by_target.get(&key)
            && let Some(entry) = self.by_vcid.get_mut(&existing_vcid)
        {
            if now_ms < entry.expires_ms {
                entry.expires_ms = now_ms.saturating_add(Limits::bridge_ttl_ms());
                return Some(*entry);
            }
            self.by_vcid.remove(&existing_vcid);
            self.remove_owner(&existing_vcid);
            self.by_target.remove(&key);
        }

        // The maintenance tick collects other expired entries. Don't let
        // new targets evict live return paths or force a scan at capacity.
        if self.by_vcid.len() >= Limits::max_bridges() {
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
                    expires_ms: now_ms.saturating_add(Limits::bridge_ttl_ms()),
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
struct WaitingInboundRelay {
    ep: TrunkEndpoint,
    nonce: [u8; 16],
    next_retry_mono_ms: u64,
    retry_after_ms: u32,
    last_reply_ms: u64,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDuplicateEvent {
    /// An authenticated federation handshake arrived from `conflicting_endpoint`
    /// for a relay `NodeId` that already has a live neighbor session on `active_endpoint`.
    DuplicateRelayEndpoint {
        relay_id: NodeId,
        active_endpoint: SocketAddr,
        conflicting_endpoint: SocketAddr,
    },
    /// Two distinct ML-DSA-65 signed LinkState advertisements arrived with the
    /// same `(relay_id, sequence)` — cryptographic proof that two live relays
    /// share the same private key.
    RelayLsaEquivocation {
        relay_id: NodeId,
        sequence: u64,
        via_neighbor: NodeId,
    },
}

pub struct PendingBindLookup {
    pub(crate) client_listener: crate::ListenerRef,
    pub client_addr: SocketAddr,
    pub client_node_id: NodeId,
    pub self_circuit: CircuitId,
    pub self_token: Option<[u8; ncmesh::RELAY_TOKEN_SIZE]>,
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
    adv_webrtc: Option<SocketAddr>,
    adv_wss: Option<String>,
    relay_connect_hook: Option<PeerConnectHook>,
    auth_wait_retry_ms: u32,
    waiting_inbound: HashMap<NodeId, WaitingInboundRelay>,
    remote_auth_wait: HashMap<TrunkEndpoint, (u64, NodeId, [u8; 16])>,
    volunteer_policy: VolunteerPolicy,
    enable_gossip: bool,

    targets: HashMap<SocketAddr, DiscoveredRelayTarget>,
    outbound_hs: HashMap<TrunkEndpoint, OutboundHandshake>,
    inbound_hs: Vec<InboundAuthAssembly>,
    auth_work: SourceWork,
    known_auth_work: SourceWork,
    consumed: HashMap<(Option<TrunkEndpoint>, NodeId, [u8; 16]), u64>,
    cooldown: HashMap<SubnetBucket, u64>,
    neighbors: HashMap<NodeId, AuthenticatedNeighbor>,
    neighbor_by_ep: HashMap<TrunkEndpoint, NodeId>,
    volunteer_short_to_full: HashMap<[u8; RELAY_SHORT_ID_SIZE], NodeId>,
    volunteer_subnets: HashMap<SubnetBucket, NodeId>,
    remote_catalog: HashMap<[u8; RELAY_SHORT_ID_SIZE], RemoteCoreCatalog>,
    local_catalog_seq: u64,
    last_catalog_nonempty: bool,
    last_catalog_sync_ms: u64,
    pending_neighbors: PendingNeighbors,

    // Matching the self-certifying ID does not prove possession.
    pending_pks: HashMap<NodeId, (PublicKey, u64, NodeId)>,
    relay_pks: HashMap<NodeId, PublicKey>,
    short_to_full: HashMap<[u8; RELAY_SHORT_ID_SIZE], NodeId>,
    lsas: HashMap<NodeId, VerifiedLsa>,
    local_lsa_seq: u64,
    last_lsa_ms: u64,
    last_gossip_ms: u64,
    routes: [RoutingTable; Limits::max_trunk_hops() as usize],
    directory: RoutingTable,

    reassemblies: HashMap<([u8; RELAY_SHORT_ID_SIZE], u8, u64), ChunkAssembly>,
    presence_by_client: HashMap<NodeId, Vec<SignedPresence>>,
    total_presence_records: usize,
    total_volunteer_presence: usize,
    volunteer_presence_counts: HashMap<NodeId, usize>,
    local_presence_seq: u64,
    local_published_at: HashMap<(NodeId, u16), u64>,
    presence_cursor: usize,
    publications_left: usize,
    query_replies_left: usize,

    next_msg_id: u64,
    outbox: Vec<OutboundTrunkPacket>,
    newly_needed_tcp_peers: Vec<SocketAddr>,
    resolved_clients: Vec<NodeId>,
    duplicate_events: Vec<RelayDuplicateEvent>,
}

impl FederationEngine {
    pub fn new(
        local_seed: SigningSeed,
        adv_udp: Option<SocketAddr>,
        adv_tcp: Option<SocketAddr>,
        seed_udp_peers: &[SocketAddr],
        seed_tcp_peers: &[SocketAddr],
        relay_connect_hook: Option<PeerConnectHook>,
        enable_gossip: bool,
    ) -> Result<Self, ncmesh::MeshError> {
        let local_pk = local_seed.public_key()?;
        let local_id = local_pk.node_id();
        let local_short = local_id.short_relay_id();
        let mut cookie_secret = Secret::zeroed();
        random_bytes(cookie_secret.0.as_mut())?;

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
            adv_webrtc: None,
            adv_wss: None,
            relay_connect_hook,
            auth_wait_retry_ms: AuthWait::default_retry_ms(),
            waiting_inbound: HashMap::new(),
            remote_auth_wait: HashMap::new(),
            volunteer_policy: VolunteerPolicy::default(),
            enable_gossip,
            targets: HashMap::new(),
            outbound_hs: HashMap::new(),
            inbound_hs: Vec::new(),
            auth_work: SourceWork::default(),
            known_auth_work: SourceWork::default(),
            cooldown: HashMap::new(),
            consumed: HashMap::new(),
            neighbors: HashMap::new(),
            neighbor_by_ep: HashMap::new(),
            volunteer_short_to_full: HashMap::new(),
            volunteer_subnets: HashMap::new(),
            remote_catalog: HashMap::new(),
            local_catalog_seq: 0,
            last_catalog_nonempty: false,
            last_catalog_sync_ms: 0,
            pending_neighbors: PendingNeighbors::default(),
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
            total_presence_records: 0,
            total_volunteer_presence: 0,
            volunteer_presence_counts: HashMap::new(),
            local_presence_seq: 0,
            local_published_at: HashMap::new(),
            presence_cursor: 0,
            publications_left: Limits::presence_batch(),
            query_replies_left: Limits::query_batch(),
            next_msg_id: 1,
            outbox: Vec::new(),
            newly_needed_tcp_peers: Vec::new(),
            resolved_clients: Vec::new(),
            duplicate_events: Vec::new(),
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
        for ep in &retired {
            self.pending_neighbors.remove(ep);
        }
        self.outbox.retain(|packet| !retired.contains(&packet.dst));
        let mut close = Vec::new();
        let mut changed = false;
        for ep in retired {
            if ep.is_tcp && !self.targets.values().any(|t| t.tcp_addr == Some(ep.addr)) {
                close.push(ep.addr);
            }
            if let Some(id) = self.neighbor_by_ep.get(&ep).copied()
                && let Some(removed) = self.remove_neighbor(&id)
                && removed.tier == RelayTier::Core
            {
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

    pub fn set_volunteer_policy(&mut self, policy: VolunteerPolicy) {
        self.volunteer_policy = policy;
    }

    pub fn set_adv_webrtc(&mut self, addr: Option<SocketAddr>) {
        self.adv_webrtc = addr.map(canonicalize_socket_addr);
    }

    pub fn set_adv_wss(&mut self, addr: Option<String>) {
        self.adv_wss = addr.and_then(|raw| parse_wss_host_port(raw.as_bytes()));
    }

    pub fn active_neighbor_count(&self) -> usize {
        self.neighbors.len()
    }

    pub fn active_volunteer_count(&self) -> usize {
        self.volunteer_short_to_full.len()
    }

    pub fn verified_volunteer_count(&self, now_ms: u64) -> usize {
        let req_canary = self.volunteer_policy.require_canary;
        self.neighbors
            .values()
            .filter(|n| n.is_verified_volunteer(now_ms, req_canary))
            .count()
    }

    pub fn verified_volunteers(&self, now_ms: u64) -> Vec<VerifiedVolunteer> {
        let req_canary = self.volunteer_policy.require_canary;
        let mut out: Vec<(u32, u64, VerifiedVolunteer)> = self
            .neighbors
            .values()
            .filter(|n| n.is_verified_volunteer(now_ms, req_canary))
            .map(|n| {
                (
                    n.quality.cost_ms(),
                    n.connected_ms,
                    VerifiedVolunteer {
                        relay_id: n.relay_id,
                        udp_addr: n.effective_udp_addr(),
                        tcp_addr: n.adv_tcp,
                        webrtc_addr: n.adv_webrtc,
                        wss_addr: n
                            .has_verified_wss(now_ms, req_canary)
                            .then(|| n.adv_wss.clone())
                            .flatten(),
                        rtt_ms: n.quality.rtt_ms,
                        loss_bp: n.quality.loss.basis_points(),
                        connected_since_ms: n.connected_ms,
                    },
                )
            })
            .collect();
        out.sort_by_key(|(cost, since, v)| (*cost, *since, v.relay_id));
        out.truncate(VolunteerLimits::max_directory_results());
        out.into_iter().map(|(_, _, v)| v).collect()
    }

    pub(crate) fn volunteers_needing_canary(
        &self,
        now_ms: u64,
        in_flight: &HashSet<NodeId>,
        limit: usize,
    ) -> Vec<CanaryTarget> {
        if !self.volunteer_policy.enabled || !self.volunteer_policy.require_canary || limit == 0 {
            return Vec::new();
        }
        let mut due: Vec<(u64, CanaryTarget)> = self
            .neighbors
            .values()
            .filter(|n| {
                n.tier == RelayTier::Volunteer
                    && !n.expired(now_ms)
                    && n.verified_pongs >= VolunteerLimits::probation_pongs()
                    && !in_flight.contains(&n.relay_id)
            })
            .filter_map(|n| {
                let (addr, is_tcp) = n.canary_target()?;
                let interval = if n.canary_passed_ms.is_some() {
                    VolunteerLimits::canary_interval_ms()
                } else {
                    VolunteerLimits::canary_retry_ms()
                };
                let ready = n.last_canary_attempt_ms == 0
                    || now_ms.saturating_sub(n.last_canary_attempt_ms) >= interval;
                let wss_due = n.adv_wss.is_some()
                    && (n.last_wss_attempt_ms == 0
                        || now_ms.saturating_sub(n.last_wss_attempt_ms)
                            >= VolunteerLimits::canary_interval_ms());
                ready.then(|| {
                    (
                        n.last_canary_attempt_ms,
                        CanaryTarget {
                            relay_id: n.relay_id,
                            addr,
                            ep_ip: canonicalize_socket_addr(n.ep.addr).ip(),
                            is_tcp,
                            wss: wss_due.then(|| n.adv_wss.clone()).flatten(),
                        },
                    )
                })
            })
            .collect();
        due.sort_by_key(|(last, target)| (*last, target.relay_id));
        due.truncate(limit);
        due.into_iter().map(|(_, target)| target).collect()
    }

    pub(crate) fn mark_canary_started(
        &mut self,
        relay_id: NodeId,
        checking_wss: bool,
        now_ms: u64,
    ) {
        if let Some(n) = self.neighbors.get_mut(&relay_id)
            && n.tier == RelayTier::Volunteer
        {
            n.last_canary_attempt_ms = now_ms;
            if checking_wss {
                n.last_wss_attempt_ms = now_ms;
            }
        }
    }

    pub fn record_canary_result(
        &mut self,
        relay_id: NodeId,
        passed: bool,
        wss_result: Option<bool>,
        now_ms: u64,
    ) {
        let Some(n) = self.neighbors.get_mut(&relay_id) else {
            return;
        };
        if n.tier != RelayTier::Volunteer {
            return;
        }
        let was_verified = n.canary_passed_ms.is_some();
        n.last_canary_attempt_ms = now_ms;
        if passed {
            n.canary_passed_ms = Some(now_ms);
            match wss_result {
                Some(true) if n.adv_wss.is_some() => {
                    n.wss_verified_ms = Some(now_ms);
                    n.last_wss_attempt_ms = now_ms;
                }
                Some(false) => {
                    n.wss_verified_ms = None;
                    n.last_wss_attempt_ms = now_ms;
                }
                _ => {}
            }
        } else {
            n.canary_passed_ms = None;
            n.wss_verified_ms = None;
            if wss_result.is_some() {
                n.last_wss_attempt_ms = now_ms;
            }
            if was_verified && self.last_catalog_nonempty {
                self.last_catalog_sync_ms = 0;
            }
        }
    }

    pub fn is_volunteer_neighbor(&self, relay_id: &NodeId) -> bool {
        self.neighbors
            .get(relay_id)
            .is_some_and(|n| n.tier == RelayTier::Volunteer)
    }

    /// Samples up to 24 UDP, 24 TCP, 24 WebRTC, and 24 WSS `/24`+`/48`-diverse
    /// verified volunteer endpoints from the merged local + Core-synced global
    /// catalog, ranked deterministically by `SHA-384(seed || addr)`.
    pub fn sample_global_volunteers(&self, now_ms: u64, seed: &[u8; 16]) -> VolunteerSample {
        self.sample_volunteers_inner(now_ms, seed, true)
    }

    fn sample_local_volunteers(&self, now_ms: u64, seed: &[u8; 16]) -> VolunteerSample {
        self.sample_volunteers_inner(now_ms, seed, false)
    }

    fn sample_volunteers_inner(
        &self,
        now_ms: u64,
        seed: &[u8; 16],
        include_remote: bool,
    ) -> VolunteerSample {
        let mut udp_pool: Vec<SocketAddr> = Vec::new();
        let mut tcp_pool: Vec<SocketAddr> = Vec::new();
        let mut webrtc_pool: Vec<SocketAddr> = Vec::new();
        let mut wss_pool: Vec<String> = Vec::new();
        let push_unique = |list: &mut Vec<SocketAddr>, addr: SocketAddr| {
            let canon = canonicalize_socket_addr(addr);
            if Some(canon) != self.adv_udp
                && Some(canon) != self.adv_tcp
                && Some(canon) != self.adv_webrtc
                && !list.contains(&canon)
            {
                list.push(canon);
            }
        };
        let push_unique_wss = |list: &mut Vec<String>, host: &str| {
            if self.adv_wss.as_deref() != Some(host) && !list.iter().any(|x| x == host) {
                list.push(host.to_string());
            }
        };

        let req_canary = self.volunteer_policy.require_canary;
        for n in self
            .neighbors
            .values()
            .filter(|n| n.is_verified_volunteer(now_ms, req_canary))
        {
            if let Some(u) = n.effective_udp_addr() {
                push_unique(&mut udp_pool, u);
            }
            if let Some(t) = n.adv_tcp {
                push_unique(&mut tcp_pool, t);
            }
            if let Some(w) = n.adv_webrtc {
                push_unique(&mut webrtc_pool, w);
            }
            if n.has_verified_wss(now_ms, req_canary)
                && let Some(wss) = n.adv_wss.as_deref()
            {
                push_unique_wss(&mut wss_pool, wss);
            }
        }
        if include_remote {
            for cat in self.remote_catalog.values() {
                if now_ms.saturating_sub(cat.updated_ms) > VolunteerLimits::remote_catalog_ttl_ms()
                {
                    continue;
                }
                for &u in &cat.udp {
                    push_unique(&mut udp_pool, u);
                }
                for &t in &cat.tcp {
                    push_unique(&mut tcp_pool, t);
                }
                for &w in &cat.webrtc {
                    push_unique(&mut webrtc_pool, w);
                }
                for wss in &cat.wss {
                    push_unique_wss(&mut wss_pool, wss);
                }
            }
        }

        let pick = |pool: Vec<SocketAddr>, limit: usize| -> Vec<SocketAddr> {
            let mut ranked: Vec<(u64, SocketAddr)> = pool
                .into_iter()
                .map(|addr| {
                    let mut buf = Vec::with_capacity(16 + 24);
                    buf.extend_from_slice(seed);
                    buf.extend_from_slice(&encode_endpoint(Some(addr)));
                    let d = sha384(&buf);
                    (u64::from_be_bytes(d[..8].try_into().unwrap()), addr)
                })
                .collect();
            ranked.sort_by_key(|&(h, addr)| (h, addr));
            let mut chosen = Vec::with_capacity(limit);
            let mut used = HashSet::new();
            for (_, addr) in ranked {
                if chosen.len() >= limit {
                    break;
                }
                if used.insert(SubnetBucket::from_addr(addr)) {
                    chosen.push(addr);
                }
            }
            chosen
        };

        let mut ranked_wss: Vec<(u64, String)> = wss_pool
            .into_iter()
            .map(|host| {
                let mut buf = Vec::with_capacity(16 + host.len());
                buf.extend_from_slice(seed);
                buf.extend_from_slice(host.as_bytes());
                let d = sha384(&buf);
                (u64::from_be_bytes(d[..8].try_into().unwrap()), host)
            })
            .collect();
        ranked_wss.sort_by(|(ha, a), (hb, b)| ha.cmp(hb).then_with(|| a.cmp(b)));
        ranked_wss.truncate(VolunteerLimits::max_reply_entries());
        let wss = ranked_wss.into_iter().map(|(_, h)| h).collect();

        VolunteerSample {
            udp: pick(udp_pool, VolunteerLimits::max_reply_entries()),
            tcp: pick(tcp_pool, VolunteerLimits::max_reply_entries()),
            webrtc: pick(webrtc_pool, VolunteerLimits::max_reply_entries()),
            wss,
        }
    }

    pub fn known_graph_relays(&self) -> usize {
        self.directory
            .keys()
            .filter(|short| self.short_to_full.contains_key(*short))
            .count()
            + 1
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
        &self.routes[usize::from(Limits::max_trunk_hops() - 1)]
    }

    pub fn next_hop(&self, dst: &RelayShortId) -> Option<RouteNextHop> {
        self.next_hop_with_budget(dst, Limits::max_trunk_hops())
    }

    pub(crate) fn next_hop_with_budget(
        &self,
        dst: &RelayShortId,
        budget: u8,
    ) -> Option<RouteNextHop> {
        let layer = budget.min(Limits::max_trunk_hops()).checked_sub(1)?;
        self.routes[usize::from(layer)].get(dst).copied()
    }

    fn enqueue(&mut self, packet: OutboundTrunkPacket) {
        if self.outbox.len() < Limits::outbox_capacity() {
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

    pub fn set_relay_connect_hook(&mut self, hook: Option<PeerConnectHook>) {
        self.relay_connect_hook = hook;
    }

    pub fn set_auth_wait_retry_ms(&mut self, retry_ms: u32) {
        self.auth_wait_retry_ms = AuthWait::clamp_retry_ms(retry_ms, AuthWait::default_retry_ms());
    }

    fn relay_auth_decision(&self, relay_id: &NodeId) -> ConnectDecision {
        if *relay_id == self.local_id || relay_id.short_relay_id() == self.local_short {
            return ConnectDecision::Deny;
        }
        match &self.relay_connect_hook {
            Some(hook) => hook(*relay_id),
            None => ConnectDecision::Allow,
        }
    }

    fn resolve_auth_wait(&self, retry_after: Option<Duration>) -> u32 {
        let fallback = self.auth_wait_retry_ms;
        match retry_after {
            Some(delay) => {
                let raw = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX);
                AuthWait::clamp_retry_ms(raw, fallback)
            }
            None => fallback,
        }
    }

    fn defer_inbound_relay(
        &mut self,
        ep: TrunkEndpoint,
        sender_id: NodeId,
        nonce: [u8; 16],
        retry_after: Option<Duration>,
        req_len: usize,
        now_ms: u64,
    ) {
        let retry_after_ms = self.resolve_auth_wait(retry_after);
        let next_mono = now_ms.saturating_add(u64::from(retry_after_ms));
        let can_reply = match self.waiting_inbound.get_mut(&sender_id) {
            Some(entry) => {
                let ok = entry.last_reply_ms == 0
                    || now_ms.saturating_sub(entry.last_reply_ms) >= AuthWait::reply_cooldown_ms();
                if now_ms >= entry.next_retry_mono_ms {
                    entry.next_retry_mono_ms = next_mono;
                    entry.retry_after_ms = retry_after_ms;
                }
                entry.ep = ep;
                entry.nonce = nonce;
                if ok {
                    entry.last_reply_ms = now_ms;
                }
                ok
            }
            None => {
                if self.waiting_inbound.len() >= AuthWait::max_tracked_peers() {
                    self.waiting_inbound
                        .retain(|_, e| now_ms < e.next_retry_mono_ms);
                }
                if self.waiting_inbound.len() >= AuthWait::max_tracked_peers()
                    && let Some(evict) = self
                        .waiting_inbound
                        .iter()
                        .min_by_key(|(_, e)| e.next_retry_mono_ms)
                        .map(|(&id, _)| id)
                {
                    self.waiting_inbound.remove(&evict);
                }
                self.waiting_inbound.insert(
                    sender_id,
                    WaitingInboundRelay {
                        ep,
                        nonce,
                        next_retry_mono_ms: next_mono,
                        retry_after_ms,
                        last_reply_ms: now_ms,
                    },
                );
                true
            }
        };
        if !can_reply {
            return;
        }
        let r_ms = self
            .waiting_inbound
            .get(&sender_id)
            .map_or(retry_after_ms, |e| e.retry_after_ms);
        let reply = pb::WaitingAuth {
            nonce: &nonce,
            peer: self.local_id.as_bytes(),
            retry_after_ms: r_ms,
            status: pb::AUTH_WAIT_PENDING,
        }
        .encode();
        if !reply.is_empty() && reply.len() <= req_len {
            self.enqueue(OutboundTrunkPacket {
                dst: ep,
                payload: reply,
            });
        }
    }

    pub fn notify_relay_auth_updated(&mut self, relay_id: NodeId, now_ms: u64) {
        let prev = self.waiting_inbound.remove(&relay_id);
        if matches!(self.relay_auth_decision(&relay_id), ConnectDecision::Allow)
            && let Some(entry) = prev
        {
            let reply = pb::WaitingAuth {
                nonce: &entry.nonce,
                peer: self.local_id.as_bytes(),
                retry_after_ms: 0,
                status: pb::AUTH_WAIT_READY,
            }
            .encode();
            if !reply.is_empty() {
                self.enqueue(OutboundTrunkPacket {
                    dst: entry.ep,
                    payload: reply,
                });
            }
        }
        let mut wake_eps = Vec::new();
        self.remote_auth_wait.retain(|ep, (_, id, _)| {
            if *id == relay_id {
                wake_eps.push(*ep);
                false
            } else {
                true
            }
        });
        for ep in wake_eps {
            for t in self.targets.values_mut() {
                if t.udp_addr == Some(ep.addr) || t.tcp_addr == Some(ep.addr) {
                    t.last_dial_ms = 0;
                }
            }
            self.outbound_hs.remove(&ep);
            self.start_handshake(ep, now_ms);
        }
    }

    fn account_removed_presence(&mut self, removed: &SignedPresence) {
        self.total_presence_records = self.total_presence_records.saturating_sub(1);
        if removed.is_volunteer {
            self.total_volunteer_presence = self.total_volunteer_presence.saturating_sub(1);
            if let Some(count) = self
                .volunteer_presence_counts
                .get_mut(&removed.home_relay_id)
            {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.volunteer_presence_counts
                        .remove(&removed.home_relay_id);
                }
            }
        }
    }

    fn retain_presence(&mut self, mut keep: impl FnMut(&SignedPresence) -> bool) {
        let mut removed = Vec::new();
        for list in self.presence_by_client.values_mut() {
            let mut i = 0;
            while i < list.len() {
                if !keep(&list[i]) {
                    removed.push(list.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        self.presence_by_client.retain(|_, list| !list.is_empty());
        for rec in &removed {
            self.account_removed_presence(rec);
        }
    }

    pub fn drain_duplicate_events(&mut self) -> Vec<RelayDuplicateEvent> {
        std::mem::take(&mut self.duplicate_events)
    }

    fn record_duplicate(&mut self, ev: RelayDuplicateEvent) {
        if self.duplicate_events.len() < Limits::max_duplicate_events() {
            self.duplicate_events.push(ev);
        }
    }

    pub fn purge_local_client_presence(&mut self, client_id: NodeId) {
        self.local_published_at
            .retain(|(id, _), _| *id != client_id);
        let mut removed = Vec::new();
        if let Some(list) = self.presence_by_client.get_mut(&client_id) {
            let mut i = 0;
            while i < list.len() {
                if list[i].home_relay_id == self.local_id {
                    removed.push(list.swap_remove(i));
                } else {
                    i += 1;
                }
            }
            if list.is_empty() {
                self.presence_by_client.remove(&client_id);
            }
        }
        for rec in &removed {
            self.account_removed_presence(rec);
        }
    }

    /// Idempotently breaks all active and pending federation state for `relay_id`
    /// (wiping session keys on drop) and returns any disconnected trunk endpoints
    /// so the server can close their backing TCP connections immediately.
    pub fn disconnect_relay(&mut self, relay_id: NodeId, now_ms: u64) -> Vec<TrunkEndpoint> {
        if relay_id == self.local_id {
            return Vec::new();
        }
        let mut endpoints = Vec::new();
        let mut core_topology_changed = false;
        let mut route_changed = false;

        if let Some(removed) = self.remove_neighbor(&relay_id) {
            endpoints.push(removed.ep);
            route_changed = true;
            if removed.tier == RelayTier::Core {
                core_topology_changed = true;
            }
        }
        self.waiting_inbound.remove(&relay_id);
        self.remote_auth_wait
            .retain(|_, (_, id, _)| *id != relay_id);
        for ep in self.pending_neighbors.remove_by_relay(relay_id) {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
        self.inbound_hs.retain(|h| h.sender_id != relay_id);
        self.outbound_hs
            .retain(|ep, h| h.resp_sender_id != Some(relay_id) && !endpoints.contains(ep));
        self.outbox.retain(|pkt| !endpoints.contains(&pkt.dst));

        for ep in &endpoints {
            self.targets.retain(|_, t| {
                t.is_static || (t.udp_addr != Some(ep.addr) && t.tcp_addr != Some(ep.addr))
            });
            if ep.is_tcp {
                self.newly_needed_tcp_peers.retain(|a| *a != ep.addr);
            }
        }

        if self.lsas.remove(&relay_id).is_some() {
            core_topology_changed = true;
            route_changed = true;
        }
        self.pending_pks
            .retain(|id, (_, _, via)| *id != relay_id && *via != relay_id);
        let short = relay_id.short_relay_id();
        self.reassemblies.retain(|(src, _, _), _| *src != short);
        self.retain_presence(|p| p.home_relay_id != relay_id);
        self.relay_pks.remove(&relay_id);
        self.short_to_full.retain(|_, id| *id != relay_id);
        self.remote_catalog.remove(&short);

        if route_changed {
            self.recompute_routes(now_ms);
        }
        if core_topology_changed {
            self.originate_and_flood_local_lsa(now_ms);
        }
        endpoints
    }

    fn remove_neighbor(&mut self, id: &NodeId) -> Option<AuthenticatedNeighbor> {
        let removed = self.neighbors.remove(id)?;
        if self.neighbor_by_ep.get(&removed.ep) == Some(id) {
            self.neighbor_by_ep.remove(&removed.ep);
        }
        if removed.tier == RelayTier::Volunteer {
            if self.volunteer_short_to_full.get(&removed.short_id) == Some(id) {
                self.volunteer_short_to_full.remove(&removed.short_id);
            }
            let bucket = SubnetBucket::from_addr(removed.ep.addr);
            if self.volunteer_subnets.get(&bucket) == Some(id) {
                self.volunteer_subnets.remove(&bucket);
            }
        }
        Some(removed)
    }

    fn has_core_neighbors(&self) -> bool {
        self.neighbors.len() > self.volunteer_short_to_full.len()
    }

    fn is_static_target(&self, ep: TrunkEndpoint) -> bool {
        self.targets.values().any(|t| {
            t.is_static
                && if ep.is_tcp {
                    if ep.addr.ip().is_loopback() {
                        t.tcp_addr == Some(ep.addr)
                    } else {
                        t.tcp_addr
                            .is_some_and(|a| canonicalize_socket_addr(a).ip() == ep.addr.ip())
                    }
                } else {
                    t.udp_addr == Some(ep.addr)
                }
        })
    }

    fn core_relay_allowed(&self, relay_id: &NodeId, ep: Option<TrunkEndpoint>) -> bool {
        if *relay_id == self.local_id || relay_id.short_relay_id() == self.local_short {
            return false;
        }
        if self.relay_connect_hook.is_some() {
            return matches!(self.relay_auth_decision(relay_id), ConnectDecision::Allow);
        }
        if !self.volunteer_policy.enabled {
            return true;
        }
        ep.is_some_and(|e| self.is_static_target(e))
            || self
                .neighbors
                .get(relay_id)
                .is_some_and(|n| n.tier == RelayTier::Core)
            || self.lsas.contains_key(relay_id)
    }

    fn classify_inbound_tier(&self, relay_id: &NodeId, ep: TrunkEndpoint) -> Option<RelayTier> {
        if *relay_id == self.local_id || relay_id.short_relay_id() == self.local_short {
            return None;
        }
        if self.core_relay_allowed(relay_id, Some(ep)) {
            return Some(RelayTier::Core);
        }
        if self.volunteer_policy.enabled {
            return Some(RelayTier::Volunteer);
        }
        None
    }

    fn can_accept_dynamic_subnet(
        &self,
        ep: TrunkEndpoint,
        relay_id: NodeId,
        tier: RelayTier,
    ) -> bool {
        let bucket = SubnetBucket::from_addr(ep.addr);
        if tier == RelayTier::Volunteer {
            return self
                .volunteer_subnets
                .get(&bucket)
                .is_none_or(|&owner| owner == relay_id);
        }
        if self.relay_connect_hook.is_some() {
            return matches!(self.relay_auth_decision(&relay_id), ConnectDecision::Allow);
        }
        if self.is_static_target(ep) {
            return true;
        }
        !self.neighbors.values().any(|n| {
            n.tier == RelayTier::Core
                && n.ep != ep
                && n.relay_id != relay_id
                && SubnetBucket::from_addr(n.ep.addr) == bucket
        })
    }

    /// Configured Core seeds and current Core neighbors. The cookie proves the address
    /// first, so strangers and untrusted volunteers cannot spend the capacity reserved for Core.
    /// Gossip targets do not count because any neighbor can advertise one.
    fn is_known_address(&self, ip: IpAddr) -> bool {
        self.neighbors
            .values()
            .any(|n| n.tier == RelayTier::Core && n.ep.addr.ip() == ip)
            || self
                .targets
                .values()
                .filter(|t| t.is_static)
                .flat_map(|t| [t.udp_addr, t.tcp_addr])
                .flatten()
                .any(|addr| canonicalize_socket_addr(addr).ip() == ip)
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
        hmac_sha384(self.cookie_secret.0.as_ref(), &msg)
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
        let cur = now_ms / Limits::cookie_bucket_ms();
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
            && now_ms.saturating_sub(existing.started_ms) < Limits::dial_retry_interval_ms()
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
                resp_nonce: None,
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

    pub fn on_tick(&mut self, live_local_clients: &[(NodeId, u16)], now_ms: u64) {
        self.tick_and_retire_tcp(live_local_clients, now_ms);
    }

    pub(crate) fn tick_and_retire_tcp(
        &mut self,
        live_local_clients: &[(NodeId, u16)],
        now_ms: u64,
    ) -> Vec<SocketAddr> {
        let mut retired = Vec::new();
        self.outbound_hs
            .retain(|_, h| now_ms.saturating_sub(h.started_ms) <= Limits::handshake_ttl_ms());
        self.cooldown.retain(|_, expiry| now_ms < *expiry);
        self.consumed.retain(|_, expiry| now_ms < *expiry);
        self.inbound_hs
            .retain(|h| now_ms.saturating_sub(h.created_ms) <= Limits::handshake_ttl_ms());
        self.pending_neighbors.expire(now_ms);
        self.reassemblies
            .retain(|_, r| now_ms.saturating_sub(r.created_ms) <= Limits::reassembly_ttl_ms());
        self.retain_presence(|p| now_ms < p.expires_ms);

        for neighbor in self.neighbors.values_mut() {
            neighbor.replies_left = Limits::queries_per_neighbor();
            if neighbor
                .previous
                .as_ref()
                .is_some_and(|(_, expiry)| now_ms >= *expiry)
            {
                neighbor.previous = None;
            }
        }

        // Expire dead neighbors and old LSAs.
        let mut core_topology_changed = false;
        let mut route_changed = false;
        let dead_ids: Vec<NodeId> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.expired(now_ms))
            .map(|(id, _)| *id)
            .collect();
        for id in dead_ids {
            if let Some(removed) = self.remove_neighbor(&id) {
                if removed.ep.is_tcp {
                    retired.push(removed.ep.addr);
                }
                route_changed = true;
                if removed.tier == RelayTier::Core {
                    core_topology_changed = true;
                } else {
                    self.retain_presence(|p| p.home_relay_id != id);
                    if self.last_catalog_nonempty {
                        self.last_catalog_sync_ms = 0;
                    }
                }
            }
        }
        self.pending_pks.retain(|_, (_, since, _)| {
            now_ms.saturating_sub(*since) <= Limits::reassembly_ttl_ms()
        });
        let before_lsas = self.lsas.len();
        self.lsas
            .retain(|_, lsa| now_ms.saturating_sub(lsa.received_ms) <= Limits::lsa_ttl_ms());
        self.relay_pks.retain(|id, _| {
            *id == self.local_id
                || self
                    .neighbors
                    .get(id)
                    .is_some_and(|n| n.tier == RelayTier::Core)
                || self.lsas.contains_key(id)
        });
        self.short_to_full
            .retain(|_, id| self.relay_pks.contains_key(id));
        self.remote_catalog.retain(|origin, cat| {
            self.short_to_full.contains_key(origin)
                && now_ms.saturating_sub(cat.updated_ms) <= VolunteerLimits::remote_catalog_ttl_ms()
        });
        self.waiting_inbound
            .retain(|_, e| now_ms < e.next_retry_mono_ms);
        self.remote_auth_wait
            .retain(|_, (until, _, _)| now_ms < *until);
        if self.lsas.len() != before_lsas {
            core_topology_changed = true;
            route_changed = true;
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
            if last_dial != 0 && now_ms.saturating_sub(last_dial) < Limits::dial_retry_interval_ms()
            {
                continue;
            }
            let target = &self.targets[&key];
            if !target.is_static && target.failed_dials >= Limits::max_failed_dials() {
                self.targets.remove(&key);
                for (is_tcp, addr) in [(false, udp_opt), (true, tcp_opt)] {
                    if let Some(addr) = addr {
                        self.outbound_hs.remove(&TrunkEndpoint { addr, is_tcp });
                        if self.cooldown.len()
                            < Limits::max_cooldowns(Limits::max_auto_gossip_peers())
                        {
                            self.cooldown.insert(
                                SubnetBucket::from_addr(addr),
                                now_ms.saturating_add(Limits::target_cooldown_ms()),
                            );
                        }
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
                if self
                    .remote_auth_wait
                    .get(&ep)
                    .is_some_and(|(until, _, _)| now_ms < *until)
                {
                    continue;
                }
                if let Some(t) = self.targets.get_mut(&key) {
                    t.last_dial_ms = now_ms;
                    t.failed_dials = t.failed_dials.saturating_add(1);
                    if !ep.is_tcp {
                        t.udp_failures = t.udp_failures.saturating_add(1);
                    } else if !self.newly_needed_tcp_peers.contains(&ep.addr) {
                        self.newly_needed_tcp_peers.push(ep.addr);
                    }
                }
                self.outbound_hs.remove(&ep);
                self.start_handshake(ep, now_ms);
            }
        }

        // Close the previous sample and send one new authenticated probe.
        let neighbor_ids: Vec<NodeId> = self.neighbors.keys().copied().collect();
        for nid in neighbor_ids {
            let should_ping = self.neighbors.get(&nid).is_some_and(|n| {
                now_ms.saturating_sub(n.last_ping_ms) >= Limits::ping_interval_ms()
            });
            if should_ping {
                if let Some(n) = self.neighbors.get_mut(&nid) {
                    n.last_ping_ms = now_ms;
                    n.quality.ping(now_ms);
                }
                let body = pb::Ping { sent_ms: now_ms }.encode();
                self.send_mac_frame_to_neighbor(nid, INNER_PING, &body);
            }
        }

        let has_core = self.has_core_neighbors();
        let lsa_due = has_core
            && (self.last_lsa_ms == 0
                || now_ms.saturating_sub(self.last_lsa_ms) >= Limits::lsa_refresh_interval_ms());
        if route_changed || lsa_due {
            self.recompute_routes(now_ms);
        }
        if core_topology_changed || lsa_due {
            self.originate_and_flood_local_lsa(now_ms);
        }

        if has_core
            && (self.last_gossip_ms == 0
                || now_ms.saturating_sub(self.last_gossip_ms) >= Limits::gossip_interval_ms())
        {
            self.broadcast_gossip(now_ms);
        }

        if has_core
            && (self.last_catalog_sync_ms == 0
                || now_ms.saturating_sub(self.last_catalog_sync_ms)
                    >= VolunteerLimits::catalog_sync_interval_ms())
        {
            self.broadcast_volunteer_catalog(now_ms);
        }

        self.publications_left = Limits::presence_batch() + Limits::bind_reserve();
        self.query_replies_left = Limits::query_batch();
        let live: HashSet<_> = live_local_clients.iter().copied().collect();
        self.local_published_at.retain(|key, _| live.contains(key));
        if self.directory.is_empty() {
            return retired;
        }
        // Keep the cursor when topology changes invalidate every timestamp.
        // Repeated churn must not starve the end of the slot list.
        for _ in 0..live_local_clients.len() {
            if self.publications_left <= Limits::bind_reserve() {
                break;
            }
            self.presence_cursor %= live_local_clients.len();
            let (id, slot) = live_local_clients[self.presence_cursor];
            self.presence_cursor += 1;
            self.publish_local_client_presence(id, slot, now_ms);
        }
        retired
    }

    fn sign_presence(&self, client: NodeId, slot: u16, sequence: u64) -> Option<Vec<u8>> {
        let message = pb::Presence {
            domain: PRESENCE,
            client: client.as_bytes(),
            home: self.local_id.as_bytes(),
            slot: slot.into(),
            sequence,
        }
        .encode();
        signed(&self.local_seed, &message, &[])
    }

    pub fn publish_local_client_presence(&mut self, client_id: NodeId, slot_idx: u16, now_ms: u64) {
        if client_id == NodeId::ZERO || self.directory.is_empty() {
            return;
        }
        let key = (client_id, slot_idx);
        if self.publications_left == 0
            || self
                .local_published_at
                .get(&key)
                .is_some_and(|&last| now_ms.saturating_sub(last) < Limits::presence_republish_ms())
        {
            return;
        }
        let targets = self.select_directory_targets(&client_id);
        if self.outbox.len() + targets.len() * SIGNED_BLOB_CHUNKS > Limits::bulk_limit() {
            return;
        }
        self.publications_left -= 1;
        self.local_published_at.insert(key, now_ms);
        self.local_presence_seq = self.local_presence_seq.saturating_add(1);
        let seq = self.local_presence_seq;

        let Some(blob) = self.sign_presence(client_id, slot_idx, seq) else {
            return;
        };
        for shard_id in targets {
            let dst_short = shard_id.short_relay_id();
            self.send_routed_signed_blob(
                INNER_PRESENCE_CHUNK,
                dst_short,
                Limits::max_directory_hops(),
                &blob,
            );
        }
    }

    pub fn initiate_route_query(&mut self, target_client_id: NodeId) -> bool {
        if target_client_id == NodeId::ZERO || self.directory.is_empty() {
            return false;
        }
        let targets = self.select_directory_targets(&target_client_id);
        if targets.is_empty() {
            return false;
        }
        let mut sent_any = false;
        let query_id = self.alloc_msg_id();
        for shard_id in targets {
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
            let before = self.outbox.len();
            self.send_mac_frame_to_neighbor(neighbor_id, INNER_ROUTE_QUERY, &body);
            if self.outbox.len() > before {
                sent_any = true;
            }
        }
        sent_any
    }

    pub fn on_packet(
        &mut self,
        ep: TrunkEndpoint,
        datagram: &[u8],
        live_local_clients: &[(NodeId, u16)],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        self.on_packet_with_budget(ep, datagram, live_local_clients, now_ms, |_| true)
    }

    pub(super) fn on_packet_with_budget(
        &mut self,
        ep: TrunkEndpoint,
        datagram: &[u8],
        live_local_clients: &[(NodeId, u16)],
        now_ms: u64,
        charge: impl FnOnce(NodeId) -> bool,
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
            pb::PACKET_AUTH_INIT => self.on_auth_init_chunk(ep, datagram, now_ms),
            pb::PACKET_AUTH_REPLY => {
                self.on_auth_resp_chunk(ep, datagram, live_local_clients, now_ms)
            }
            pb::PACKET_AUTHENTICATED => {
                return self.on_mac_frame(ep, datagram, live_local_clients, now_ms, charge);
            }
            pb::PACKET_WAITING_AUTH => self.on_peer_waiting_auth(ep, datagram, now_ms),
            _ => {}
        }
        None
    }

    fn on_peer_waiting_auth(&mut self, ep: TrunkEndpoint, d: &[u8], now_ms: u64) {
        if self.neighbor_by_ep.contains_key(&ep) {
            return;
        }
        let Some(msg) = pb::WaitingAuth::read(d) else {
            return;
        };
        let Some(sender_id) = node(msg.peer) else {
            return;
        };
        if sender_id == self.local_id {
            return;
        }
        let Ok(nonce) = <[u8; 16]>::try_from(msg.nonce) else {
            return;
        };
        let matches_hs = self
            .outbound_hs
            .get(&ep)
            .is_some_and(|hs| hs.init_nonce == nonce);
        let matches_wait = self
            .remote_auth_wait
            .get(&ep)
            .is_some_and(|(_, id, n)| *id == sender_id && *n == nonce);
        if !matches_hs && !matches_wait {
            return;
        }
        if msg.status == pb::AUTH_WAIT_READY {
            self.remote_auth_wait.remove(&ep);
            for t in self.targets.values_mut() {
                if t.udp_addr == Some(ep.addr) || t.tcp_addr == Some(ep.addr) {
                    t.last_dial_ms = 0;
                    t.failed_dials = 0;
                }
            }
            self.outbound_hs.remove(&ep);
            self.start_handshake(ep, now_ms);
            return;
        }
        let retry_ms = AuthWait::clamp_retry_ms(msg.retry_after_ms, self.auth_wait_retry_ms);
        let until = now_ms.saturating_add(u64::from(retry_ms));
        if self.remote_auth_wait.len() >= AuthWait::max_tracked_peers() {
            self.remote_auth_wait.retain(|_, (exp, _, _)| now_ms < *exp);
        }
        if self.remote_auth_wait.len() < AuthWait::max_tracked_peers()
            || self.remote_auth_wait.contains_key(&ep)
        {
            self.remote_auth_wait.insert(ep, (until, sender_id, nonce));
        }
        for t in self.targets.values_mut() {
            if t.udp_addr == Some(ep.addr) || t.tcp_addr == Some(ep.addr) {
                t.failed_dials = t.failed_dials.saturating_sub(1);
                if !ep.is_tcp {
                    t.udp_failures = t.udp_failures.saturating_sub(1);
                }
            }
        }
    }

    fn on_peer_hello(&mut self, ep: TrunkEndpoint, d: &[u8], now_ms: u64) {
        let Some(hello) = pb::NeighborHello::read(d) else {
            return;
        };
        let Some(sender_id) = node(hello.node) else {
            return;
        };
        let Ok(nonce) = <[u8; 16]>::try_from(hello.nonce) else {
            return;
        };
        if let ConnectDecision::WaitingAuth { retry_after } = self.relay_auth_decision(&sender_id) {
            self.defer_inbound_relay(ep, sender_id, nonce, retry_after, d.len(), now_ms);
            return;
        }
        if self.classify_inbound_tier(&sender_id, ep).is_none() {
            return;
        }
        let bucket = now_ms / Limits::cookie_bucket_ms();
        let needed = pb::NeighborCookie {
            node: self.local_id.as_bytes(),
            nonce: &nonce,
            bucket,
            cookie: &[0; 48],
        }
        .encode()
        .len();
        // Source addresses are still unproven here, so any shared or per-source
        // limit would let spoofed hellos block a real relay. The reply keeps no
        // state, costs one MAC and is never larger than the request.
        if d.len() < needed {
            return;
        }
        let tag = self.cookie_tag(bucket, ep, &sender_id, &nonce);

        let reply = pb::NeighborCookie {
            node: self.local_id.as_bytes(),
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
        let Some(listener) = node(cookie.node) else {
            return;
        };
        if !self.core_relay_allowed(&listener, Some(ep))
            || !self.can_accept_dynamic_subnet(ep, listener, RelayTier::Core)
        {
            return;
        }
        let Some(hs) = self.outbound_hs.get_mut(&ep) else {
            return;
        };
        if hs.resp_sender_id.is_some() || cookie.nonce != hs.init_nonce || cookie.cookie.len() != 48
        {
            return;
        }
        // Sign exactly one challenge per attempt. Its MAC covers the listener's
        // time bucket, observed endpoint, transport, dialer ID and nonce.
        hs.resp_sender_id = Some(listener);
        let init_nonce = hs.init_nonce;
        let ek = hs.ek;

        let transcript = pb::Auth {
            domain: INIT,
            signer: self.local_id.as_bytes(),
            peer: listener.as_bytes(),
            nonce: &init_nonce,
            responder_nonce: cookie.cookie,
            kem: &ek,
            udp: &encode_endpoint(self.adv_udp),
            tcp: &encode_endpoint(self.adv_tcp),
            webrtc: &encode_endpoint(self.adv_webrtc),
            wss: self.adv_wss.as_deref().map(str::as_bytes).unwrap_or(&[]),
        }
        .encode();
        let Some(blob) = signed(&self.local_seed, &transcript, self.local_pk.as_bytes()) else {
            return;
        };
        if blob.len().div_ceil(AUTH_CHUNK_CAP) != AUTH_CHUNKS
            || self.outbox.len() + AUTH_CHUNKS > Limits::outbox_capacity()
        {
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

    fn on_auth_init_chunk(&mut self, ep: TrunkEndpoint, d: &[u8], now_ms: u64) {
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
        if let ConnectDecision::WaitingAuth { retry_after } = self.relay_auth_decision(&sender_id) {
            self.defer_inbound_relay(ep, sender_id, init_nonce, retry_after, d.len(), now_ms);
            return;
        }
        let Some(tier) = self.classify_inbound_tier(&sender_id, ep) else {
            return;
        };
        if !self.can_accept_dynamic_subnet(ep, sender_id, tier) {
            return;
        }
        let bucket = frame.bucket;
        let Ok(ctag) = <[u8; 48]>::try_from(frame.cookie) else {
            return;
        };
        if self
            .consumed
            .contains_key(&(Some(ep), sender_id, init_nonce))
            || self.consumed.contains_key(&(None, sender_id, init_nonce))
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
                let source = SubnetBucket::handshake_source(ep.addr.ip());
                let known = self.is_known_address(ep.addr.ip());
                if self.inbound_hs.iter().filter(|a| a.known == known).count()
                    >= Limits::max_pending_handshakes()
                    || self
                        .inbound_hs
                        .iter()
                        .filter(|a| {
                            a.known == known
                                && SubnetBucket::handshake_source(a.ep.addr.ip()) == source
                        })
                        .count()
                        >= Limits::pending_per_source()
                {
                    return;
                }
                self.inbound_hs.push(InboundAuthAssembly {
                    ep,
                    sender_id,
                    init_nonce,
                    created_ms: now_ms,
                    known,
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
        let work = if completed.known {
            &mut self.known_auth_work
        } else {
            &mut self.auth_work
        };
        if !work.take(
            now_ms,
            ep.addr,
            Limits::auth_per_source(),
            Limits::max_pending_handshakes(),
        ) {
            return;
        }
        // Consume before expensive verification, even if the signature is
        // invalid. A fresh handshake uses a fresh nonce. The work window
        // bounds consumption to 24 nonces per second, and as many again for
        // known addresses, for two cookie periods.
        self.consumed.insert(
            (Some(ep), sender_id, init_nonce),
            now_ms.saturating_add(2 * Limits::cookie_bucket_ms()),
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
            webrtc: peer_adv_webrtc,
            wss: peer_adv_wss,
        }) =
            verify_auth::<KEM_EK_SIZE>(&blob, &sender_id, &self.local_id, &init_nonce, INIT, &ctag)
        else {
            return;
        };
        // An invalid attempt spends only its endpoint's cookie. Once the
        // signature verifies, suppress duplicates across all endpoints.
        self.consumed.insert(
            (None, sender_id, init_nonce),
            now_ms.saturating_add(2 * Limits::cookie_bucket_ms()),
        );
        let (peer_adv_udp, peer_adv_tcp, peer_adv_webrtc) = if tier == RelayTier::Volunteer {
            let Some(resolved) = resolve_volunteer_endpoints(
                ep,
                peer_adv_udp,
                peer_adv_tcp,
                peer_adv_webrtc,
                self.volunteer_policy.allow_non_global,
            ) else {
                return;
            };
            resolved
        } else {
            (
                peer_adv_udp.filter(|a| !a.ip().is_unspecified()),
                peer_adv_tcp.filter(|a| !a.ip().is_unspecified()),
                peer_adv_webrtc.filter(|a| !a.ip().is_unspecified()),
            )
        };
        if !self.may_take_path(sender_id, ep, now_ms) {
            if let Some(active) = self.neighbors.get(&sender_id)
                && active.tier == RelayTier::Core
                && !active.expired(now_ms)
                && active.ep != ep
            {
                let ev = RelayDuplicateEvent::DuplicateRelayEndpoint {
                    relay_id: sender_id,
                    active_endpoint: active.ep.addr,
                    conflicting_endpoint: ep.addr,
                };
                self.record_duplicate(ev);
            }
            return;
        }
        if !self.can_install_for_tier(sender_id, ep, tier)
            || self.outbox.len() + AUTH_CHUNKS > Limits::outbox_capacity()
        {
            return;
        }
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
            webrtc: &encode_endpoint(self.adv_webrtc),
            wss: self.adv_wss.as_deref().map(str::as_bytes).unwrap_or(&[]),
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
        // A relay in the middle can forward this exchange from its own address.
        // Wait for the dialer to use the new key before changing any route.
        self.pending_neighbors.insert(
            ep,
            PendingNeighbor {
                relay_id: sender_id,
                tier,
                pk: peer_pk,
                adv_udp: peer_adv_udp,
                adv_tcp: peer_adv_tcp,
                adv_webrtc: peer_adv_webrtc,
                adv_wss: peer_adv_wss,
                tx_key,
                rx: ReceiveKey::new(rx_key),
                created_ms: now_ms,
            },
        );
    }

    fn on_auth_resp_chunk(
        &mut self,
        ep: TrunkEndpoint,
        d: &[u8],
        live_local_clients: &[(NodeId, u16)],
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
        if !self.core_relay_allowed(&sender_id, Some(ep))
            || !self.can_accept_dynamic_subnet(ep, sender_id, RelayTier::Core)
        {
            return;
        }
        let Ok(resp_nonce) = <[u8; 16]>::try_from(frame.responder_nonce) else {
            return;
        };
        let Some(hs) = self.outbound_hs.get_mut(&ep) else {
            return;
        };
        if hs.init_nonce != init_nonce
            || hs.resp_sender_id != Some(sender_id)
            || hs.resp_nonce.is_some_and(|nonce| nonce != resp_nonce)
        {
            return;
        }
        hs.resp_nonce = Some(resp_nonce);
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
            webrtc: peer_adv_webrtc,
            wss: peer_adv_wss,
        }) = verify_auth::<KEM_CT_SIZE>(
            &blob,
            &sender_id,
            &self.local_id,
            &init_nonce,
            RESP,
            &resp_nonce,
        )
        else {
            return;
        };
        // The listener may have confirmed its own dial while this one was in
        // flight. Keep that session; the unused one expires on the other side.
        if self
            .neighbors
            .get(&sender_id)
            .is_some_and(|old| !old.expired(now_ms))
        {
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
            RelayTier::Core,
            peer_pk,
            ep,
            peer_adv_udp,
            peer_adv_tcp,
            peer_adv_webrtc,
            peer_adv_wss,
            tx_key,
            rx_key,
            init_rtt,
            live_local_clients,
            now_ms,
        );
        if self.neighbor_by_ep.get(&ep) == Some(&sender_id)
            && let Some(n) = self.neighbors.get_mut(&sender_id)
        {
            n.awaiting_frame = true;
        }
    }

    /// A different path cannot displace a live one, even with a valid first
    /// frame: a relay in the middle can forward that frame too.
    fn may_take_path(&self, id: NodeId, ep: TrunkEndpoint, now_ms: u64) -> bool {
        self.neighbors.get(&id).is_none_or(|old| {
            old.expired(now_ms)
                || if old.awaiting_frame {
                    // Both relays dialed at once. Each keeps the session
                    // dialed by the lower ID, so they agree on one key.
                    id.0 < self.local_id.0
                } else {
                    old.ep == ep
                }
        })
    }

    fn confirm_pending(
        &mut self,
        ep: TrunkEndpoint,
        frame: &pb::Control<'_>,
        data: bool,
        raw: &[u8],
        tag: &[u8],
        now_ms: u64,
    ) {
        // Check the whole frame before it can replace a session or route.
        let Some(p) = self.pending_neighbors.get(&ep) else {
            return;
        };
        if frame.source != p.relay_id.short_relay_id()
            || !ReplayWindow::valid(frame.sequence)
            || p.expired(now_ms)
            || !p.rx.authenticates(data, raw, tag)
        {
            return;
        }
        if !self.may_take_path(p.relay_id, ep, now_ms) {
            if let Some(active) = self.neighbors.get(&p.relay_id)
                && active.tier == RelayTier::Core
                && !active.expired(now_ms)
                && active.ep != ep
            {
                let ev = RelayDuplicateEvent::DuplicateRelayEndpoint {
                    relay_id: p.relay_id,
                    active_endpoint: active.ep.addr,
                    conflicting_endpoint: ep.addr,
                };
                self.record_duplicate(ev);
            }
            return;
        }
        if !self.can_install_for_tier(p.relay_id, ep, p.tier) {
            return;
        }
        let p = self.pending_neighbors.remove(&ep).unwrap();
        self.install_neighbor(
            p.relay_id,
            p.tier,
            p.pk,
            ep,
            p.adv_udp,
            p.adv_tcp,
            p.adv_webrtc,
            p.adv_wss,
            p.tx_key,
            p.rx.key,
            10,
            &[],
            now_ms,
        );
    }

    fn can_install_for_tier(&self, id: NodeId, ep: TrunkEndpoint, tier: RelayTier) -> bool {
        let short = id.short_relay_id();
        if self
            .short_to_full
            .get(&short)
            .is_some_and(|known| *known != id)
        {
            return false;
        }
        match tier {
            RelayTier::Core => {
                self.relay_pks.contains_key(&id)
                    || self.relay_pks.len() < Limits::max_graph_relays()
                    || self.replaceable_key(ep).is_some()
            }
            RelayTier::Volunteer => {
                if self
                    .volunteer_short_to_full
                    .get(&short)
                    .is_some_and(|known| *known != id)
                {
                    return false;
                }
                if !self.can_accept_dynamic_subnet(ep, id, RelayTier::Volunteer) {
                    return false;
                }
                // Never evict a Core neighbor occupying this endpoint.
                if self
                    .neighbor_by_ep
                    .get(&ep)
                    .and_then(|existing| self.neighbors.get(existing))
                    .is_some_and(|n| n.tier == RelayTier::Core && n.relay_id != id)
                {
                    return false;
                }
                self.neighbors
                    .get(&id)
                    .is_some_and(|n| n.tier == RelayTier::Volunteer)
                    || self.volunteer_short_to_full.len() < VolunteerLimits::max_volunteers()
            }
        }
    }

    fn replaceable_key(&self, ep: TrunkEndpoint) -> Option<NodeId> {
        self.neighbor_by_ep
            .get(&ep)
            .copied()
            .or_else(|| self.replaceable_indirect(None))
    }

    /// Picks the oldest relay learned through the neighbor that fills most of
    /// the table. Entries left by a departed neighbor go first. A relay learned
    /// `via` another neighbor may take a place only while that neighbor would
    /// still hold no more than the largest share, so neither can evict forever.
    fn replaceable_indirect(&self, via: Option<NodeId>) -> Option<NodeId> {
        let indirect = || {
            self.relay_pks
                .keys()
                .filter(|id| **id != self.local_id && !self.neighbors.contains_key(id))
                .map(|id| (*id, self.lsas.get(id)))
        };
        let mut shares: HashMap<NodeId, usize> = HashMap::new();
        for (_, lsa) in indirect() {
            if let Some(lsa) = lsa
                && self.neighbors.contains_key(&lsa.via)
            {
                *shares.entry(lsa.via).or_default() += 1;
            }
        }
        let own = via.and_then(|v| shares.get(&v).copied()).unwrap_or(0);
        indirect()
            .map(|(id, lsa)| {
                let share = lsa
                    .and_then(|l| shares.get(&l.via).copied())
                    .unwrap_or(usize::MAX);
                (share, Reverse(lsa.map(|l| l.received_ms)), id)
            })
            .max_by_key(|&(share, age, id)| (share, age, id.0))
            .filter(|(share, ..)| via.is_none() || *share > own + 1)
            .map(|(_, _, id)| id)
    }

    fn remove_relay(&mut self, id: NodeId) {
        self.relay_pks.remove(&id);
        self.short_to_full.remove(&id.short_relay_id());
        self.lsas.remove(&id);
    }

    #[allow(clippy::too_many_arguments)]
    fn install_neighbor(
        &mut self,
        relay_id: NodeId,
        tier: RelayTier,
        pk: PublicKey,
        ep: TrunkEndpoint,
        adv_udp: Option<SocketAddr>,
        adv_tcp: Option<SocketAddr>,
        adv_webrtc: Option<SocketAddr>,
        adv_wss: Option<String>,
        tx_key: Secret<32>,
        rx_key: Secret<32>,
        init_rtt_ms: u32,
        _live_local_clients: &[(NodeId, u16)],
        now_ms: u64,
    ) {
        let short_id = relay_id.short_relay_id();
        if !self.can_install_for_tier(relay_id, ep, tier) {
            return;
        }
        if tier == RelayTier::Core {
            // If a volunteer happened to collide on the 64-bit short ID, Core takes precedence.
            if let Some(&vol_id) = self.volunteer_short_to_full.get(&short_id)
                && vol_id != relay_id
            {
                self.remove_neighbor(&vol_id);
            }
            // An authenticated direct Core neighbor takes priority over indirect graph state.
            if !self.relay_pks.contains_key(&relay_id)
                && self.relay_pks.len() >= Limits::max_graph_relays()
                && let Some(victim) = self.replaceable_key(ep)
            {
                self.remove_relay(victim);
            }
            if !self.register_relay_pk(relay_id, pk) {
                return;
            }
        }
        if let Some(t) = self.targets.get_mut(&ep.addr)
            && !ep.is_tcp
        {
            t.udp_failures = 0;
        }

        let mut connected_ms = now_ms;
        let mut verified_pongs = 0;
        let mut canary_passed_ms = None;
        let mut wss_verified_ms = None;
        let mut last_canary_attempt_ms = 0;
        let mut last_wss_attempt_ms = 0;
        let prev_rx = if let Some(old) = self.remove_neighbor(&relay_id) {
            if old.tier == tier && old.ep == ep {
                connected_ms = old.connected_ms;
                verified_pongs = old.verified_pongs;
                canary_passed_ms = old.canary_passed_ms;
                if old.adv_wss == adv_wss {
                    wss_verified_ms = old.wss_verified_ms;
                    last_wss_attempt_ms = old.last_wss_attempt_ms;
                }
                last_canary_attempt_ms = old.last_canary_attempt_ms;
            }
            Some((old.rx, now_ms.saturating_add(10_000)))
        } else {
            None
        };

        if let Some(&displaced) = self.neighbor_by_ep.get(&ep)
            && displaced != relay_id
        {
            self.remove_neighbor(&displaced);
        }
        self.neighbor_by_ep.insert(ep, relay_id);
        if tier == RelayTier::Volunteer {
            self.volunteer_short_to_full.insert(short_id, relay_id);
            self.volunteer_subnets
                .insert(SubnetBucket::from_addr(ep.addr), relay_id);
        }
        self.neighbors.insert(
            relay_id,
            AuthenticatedNeighbor {
                relay_id,
                short_id,
                tier,
                pk,
                ep,
                adv_udp,
                adv_tcp,
                adv_webrtc,
                adv_wss,
                tx_data_key: tx_key.data_key(),
                tx_data_seq: 1,
                tx_key,
                rx: ReceiveKey::new(rx_key),
                previous: prev_rx,
                awaiting_frame: false,
                tx_seq: 1,
                quality: TrunkQuality::new(init_rtt_ms),
                connected_ms,
                verified_pongs,
                canary_passed_ms,
                wss_verified_ms,
                last_canary_attempt_ms,
                last_wss_attempt_ms,
                last_rx_ms: now_ms,
                last_ping_ms: now_ms,
                pongs: WorkWindow::default(),
                queries: WorkWindow::default(),
                replies_left: Limits::queries_per_neighbor(),
            },
        );

        if tier == RelayTier::Volunteer {
            // Keep volunteers strictly isolated as 1-hop stub leaves:
            // update direct 1-hop routing without flooding Core LSAs or gossip.
            self.recompute_routes(now_ms);
            return;
        }

        // Exchange known Core relay public keys, cached Core LSAs, and originate a fresh LSA immediately!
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
        if self.relay_pks.len() >= Limits::max_graph_relays()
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
        admit: impl FnOnce(usize, u32) -> bool,
    ) -> Option<Vec<OutboundTrunkPacket>> {
        let id = self.neighbor_id(ep)?;
        if packet.is_empty() || packet.len() > UDP_CAP {
            return None;
        }
        let n = self.neighbors.get_mut(&id)?;
        let count = packet.len().div_ceil(TRUNK_BODY);
        let next = n.tx_data_seq.checked_add(count as u64)?;
        // Size the actual protobufs, including a potentially short final
        // fragment. No sequence is spent until the entire batch is admitted.
        let mut frames = Vec::with_capacity(count);
        let mut bytes = 0;
        for (i, body) in packet.chunks(TRUNK_BODY).enumerate() {
            let kind = match (count, i) {
                (1, _) => INNER_TRUNK,
                (_, 0) => INNER_HEAD,
                _ => INNER_TAIL,
            };
            let message = pb::Control {
                kind: kind.into(),
                source: &self.local_short,
                sequence: n.tx_data_seq + i as u64,
                body,
            }
            .encode();
            let size = pb::Authenticated {
                message: &message,
                mac: &[0; 32],
            }
            .encoded_len();
            if size == 0 || size > UDP_CAP {
                return None;
            }
            bytes += ep.wire_bytes(size);
            frames.push(OutboundTrunkPacket {
                dst: ep,
                payload: message,
            });
        }
        if !admit(count, bytes) {
            return None;
        }
        for frame in &mut frames {
            frame.payload = Self::authenticate(&n.tx_data_key, &frame.payload);
        }
        n.tx_data_seq = next;
        Some(frames)
    }

    fn authenticate(key: &Secret<32>, message: &[u8]) -> Vec<u8> {
        let mac = hmac_sha384(key.0.as_ref(), message);
        pb::Authenticated {
            message,
            mac: &mac[..32],
        }
        .encode()
    }

    fn mac_packet(
        &mut self,
        neighbor_id: NodeId,
        inner_kind: u8,
        body: &[u8],
    ) -> Option<OutboundTrunkPacket> {
        debug_assert!(!is_data(inner_kind));
        let n = self.neighbors.get_mut(&neighbor_id)?;
        let next = n.tx_seq.checked_add(1)?;
        let message = pb::Control {
            kind: inner_kind.into(),
            source: &self.local_short,
            sequence: n.tx_seq,
            body,
        }
        .encode();
        let payload = Self::authenticate(&n.tx_key, &message);
        if payload.len() > UDP_CAP {
            return None;
        }
        n.tx_seq = next;
        Some(OutboundTrunkPacket { dst: n.ep, payload })
    }

    fn on_mac_frame(
        &mut self,
        ep: TrunkEndpoint,
        d: &[u8],
        live_local_clients: &[(NodeId, u16)],
        now_ms: u64,
        charge: impl FnOnce(NodeId) -> bool,
    ) -> Option<Vec<u8>> {
        let frame = pb::Authenticated::read(d)?;
        if frame.mac.len() != 32 {
            return None;
        }
        let message = pb::Control::read(frame.message)?;
        let Ok(inner_kind) = u8::try_from(message.kind) else {
            return None;
        };
        let seq = message.sequence;
        let wire_tag = frame.mac;
        let body = message.body;
        let mac_in = frame.message;
        self.confirm_pending(ep, &message, is_data(inner_kind), mac_in, wire_tag, now_ms);
        let &neighbor_id = self.neighbor_by_ep.get(&ep)?;
        {
            let n = self.neighbors.get_mut(&neighbor_id)?;
            if message.source != n.short_id {
                return None;
            }
            // Select the authenticating generation before changing any
            // replay state. A duplicate never falls through to another key.
            let data = is_data(inner_kind);
            let rx = if n.rx.authenticates(data, mac_in, wire_tag) {
                &mut n.rx
            } else if let Some((old, expiry)) = &mut n.previous
                && now_ms < *expiry
                && old.authenticates(data, mac_in, wire_tag)
            {
                old
            } else {
                return None;
            };
            let window = if data { &mut rx.data } else { &mut rx.control };
            if !window.accept(seq) {
                return None;
            }
            n.last_rx_ms = now_ms;
            n.awaiting_frame = false;
            if data {
                if !charge(neighbor_id) {
                    return None;
                }
                return rx.trunk(inner_kind, seq, body);
            }
        }

        match inner_kind {
            INNER_PING
                if pb::Ping::read(body).is_some()
                    && self
                        .neighbors
                        .get_mut(&neighbor_id)?
                        .pongs
                        .take(now_ms, Limits::pongs_per_neighbor()) =>
            {
                self.send_mac_frame_to_neighbor(neighbor_id, INNER_PONG, body);
            }
            INNER_PONG => {
                let pb::Ping { sent_ms } = pb::Ping::read(body)?;
                if let Some(n) = self.neighbors.get_mut(&neighbor_id)
                    && n.quality.pong(sent_ms, now_ms)
                {
                    n.verified_pongs = n.verified_pongs.saturating_add(1);
                }
            }
            INNER_GOSSIP_RELAYS if !self.is_volunteer_neighbor(&neighbor_id) => {
                self.on_gossip_relays(ep, body)
            }
            INNER_VOLUNTEERS if !self.is_volunteer_neighbor(&neighbor_id) => {
                self.on_volunteer_catalog(neighbor_id, body, now_ms)
            }
            INNER_PK_CHUNK if !self.is_volunteer_neighbor(&neighbor_id) => {
                self.on_pk_chunk(neighbor_id, body, now_ms)
            }
            INNER_LSA_CHUNK if !self.is_volunteer_neighbor(&neighbor_id) => self
                .on_signed_blob_chunk(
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
            INNER_ROUTE_QUERY
                if self
                    .neighbors
                    .get_mut(&neighbor_id)?
                    .queries
                    .take(now_ms, Limits::queries_per_second()) =>
            {
                self.on_route_query(neighbor_id, body, live_local_clients, now_ms)
            }
            _ => {}
        }
        None
    }

    fn broadcast_gossip(&mut self, now_ms: u64) {
        self.last_gossip_ms = now_ms;
        let mut entries: Vec<(NodeId, Option<SocketAddr>, Option<SocketAddr>)> = Vec::new();
        let pub_udp = self.adv_udp.filter(|a| !a.ip().is_unspecified());
        let pub_tcp = self.adv_tcp.filter(|a| !a.ip().is_unspecified());
        if pub_udp.is_some() || pub_tcp.is_some() {
            entries.push((self.local_id, pub_udp, pub_tcp));
        }
        for n in self
            .neighbors
            .values()
            .filter(|n| n.tier == RelayTier::Core)
        {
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
        let nids: Vec<NodeId> = self
            .neighbors
            .values()
            .filter(|n| n.tier == RelayTier::Core)
            .map(|n| n.relay_id)
            .collect();
        for nid in nids {
            self.send_mac_frame_to_neighbor(nid, INNER_GOSSIP_RELAYS, &body);
        }
    }

    fn broadcast_volunteer_catalog(&mut self, now_ms: u64) {
        let mut seed = [0u8; 16];
        seed[..8].copy_from_slice(&self.local_short);
        seed[8..].copy_from_slice(&now_ms.to_be_bytes());
        // Broadcast ONLY locally attached verified volunteers keyed by our own
        // origin short ID and monotonic sequence number so catalogs propagate
        // across multi-hop Core graphs without ping-pong loops and withdraw
        // offline volunteers immediately.
        let sample = self.sample_local_volunteers(now_ms, &seed);
        let is_empty = sample.udp.is_empty()
            && sample.tcp.is_empty()
            && sample.webrtc.is_empty()
            && sample.wss.is_empty();
        if is_empty && !self.last_catalog_nonempty {
            return;
        }
        self.last_catalog_nonempty = !is_empty;
        self.last_catalog_sync_ms = now_ms;
        self.local_catalog_seq = self.local_catalog_seq.saturating_add(1);
        let seq = self.local_catalog_seq;
        let mut udp_enc: Vec<Vec<u8>> = sample
            .udp
            .into_iter()
            .map(|a| encode_endpoint(Some(a)))
            .collect();
        let mut tcp_enc: Vec<Vec<u8>> = sample
            .tcp
            .into_iter()
            .map(|a| encode_endpoint(Some(a)))
            .collect();
        let mut webrtc_enc: Vec<Vec<u8>> = sample
            .webrtc
            .into_iter()
            .map(|a| encode_endpoint(Some(a)))
            .collect();
        let mut wss_enc: Vec<Vec<u8>> = sample.wss.into_iter().map(String::into_bytes).collect();
        let body = loop {
            let msg = pb::RelaysReply {
                nonce: &[],
                udp: udp_enc.iter().map(Vec::as_slice).collect(),
                tcp: tcp_enc.iter().map(Vec::as_slice).collect(),
                webrtc: webrtc_enc.iter().map(Vec::as_slice).collect(),
                wss: wss_enc.iter().map(Vec::as_slice).collect(),
                origin: &self.local_short,
                sequence: seq,
                mac: &[],
            };
            if let Ok(encoded) = msg.try_encode()
                && encoded.len() <= UDP_CAP - 64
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
        let nids: Vec<NodeId> = self
            .neighbors
            .values()
            .filter(|n| n.tier == RelayTier::Core)
            .map(|n| n.relay_id)
            .collect();
        for nid in nids {
            self.send_mac_frame_to_neighbor(nid, INNER_VOLUNTEERS, &body);
        }
    }

    fn on_volunteer_catalog(&mut self, from_neighbor: NodeId, body: &[u8], now_ms: u64) {
        if body.is_empty() || self.is_volunteer_neighbor(&from_neighbor) {
            return;
        }
        let Some(reply) = pb::RelaysReply::read(body) else {
            return;
        };
        let origin: [u8; RELAY_SHORT_ID_SIZE] = if reply.origin.len() == RELAY_SHORT_ID_SIZE {
            reply.origin.try_into().unwrap()
        } else if reply.origin.is_empty() {
            from_neighbor.short_relay_id()
        } else {
            return;
        };
        if origin == self.local_short || !self.short_to_full.contains_key(&origin) {
            return;
        }
        let seq = reply.sequence;
        if seq > 0
            && self
                .remote_catalog
                .get(&origin)
                .is_some_and(|old| seq <= old.seq)
        {
            return;
        }
        let allow_non_global = self.volunteer_policy.allow_non_global;
        let validate = |raw: &[u8], used: &mut HashSet<SubnetBucket>| -> Option<SocketAddr> {
            let addr = decode_endpoint(raw)??;
            let canon = canonicalize_socket_addr(addr);
            if canon.port() == 0
                || Some(canon) == self.adv_udp
                || Some(canon) == self.adv_tcp
                || Some(canon) == self.adv_webrtc
                || (!allow_non_global && !ncmesh::service::is_global_wan_ip(canon.ip()))
            {
                return None;
            }
            if !used.insert(SubnetBucket::from_addr(canon)) {
                return None;
            }
            Some(canon)
        };
        let mut used_udp = HashSet::new();
        let mut udp = Vec::new();
        for raw in reply
            .udp
            .into_iter()
            .take(VolunteerLimits::max_remote_volunteers_per_core())
        {
            if let Some(a) = validate(raw, &mut used_udp) {
                udp.push(a);
            }
        }
        let mut used_tcp = HashSet::new();
        let mut tcp = Vec::new();
        for raw in reply
            .tcp
            .into_iter()
            .take(VolunteerLimits::max_remote_volunteers_per_core())
        {
            if let Some(a) = validate(raw, &mut used_tcp) {
                tcp.push(a);
            }
        }
        let mut used_webrtc = HashSet::new();
        let mut webrtc = Vec::new();
        for raw in reply
            .webrtc
            .into_iter()
            .take(VolunteerLimits::max_remote_volunteers_per_core())
        {
            if let Some(a) = validate(raw, &mut used_webrtc) {
                webrtc.push(a);
            }
        }
        let mut used_wss = HashSet::new();
        let mut wss = Vec::new();
        for raw in reply
            .wss
            .into_iter()
            .take(VolunteerLimits::max_remote_volunteers_per_core())
        {
            let Some(canon) = parse_wss_host_port(raw) else {
                continue;
            };
            if self.adv_wss.as_deref() == Some(canon.as_str()) {
                continue;
            }
            if let Ok(addr) = canon.parse::<SocketAddr>()
                && !allow_non_global
                && !ncmesh::service::is_global_wan_ip(addr.ip())
            {
                continue;
            }
            if used_wss.insert(canon.clone()) {
                wss.push(canon);
            }
        }
        if udp.is_empty() && tcp.is_empty() && webrtc.is_empty() && wss.is_empty() && seq == 0 {
            self.remote_catalog.remove(&origin);
        } else {
            // Keep sequenced empty tombstones until TTL so stale lower-seq frames
            // cannot resurrect withdrawn volunteers during multi-hop flooding.
            self.remote_catalog.insert(
                origin,
                RemoteCoreCatalog {
                    seq,
                    udp,
                    tcp,
                    webrtc,
                    wss,
                    updated_ms: now_ms,
                },
            );
        }
        if reply.origin.len() == RELAY_SHORT_ID_SIZE && seq > 0 {
            let forward_to: Vec<NodeId> = self
                .neighbors
                .values()
                .filter(|n| n.tier == RelayTier::Core && n.relay_id != from_neighbor)
                .map(|n| n.relay_id)
                .collect();
            for nid in forward_to {
                self.send_mac_frame_to_neighbor(nid, INNER_VOLUNTEERS, body);
            }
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
            if self.targets.len() >= Limits::max_auto_gossip_peers() {
                break;
            }
            let Some(ad) = pb::Advertisement::read(entry) else {
                continue;
            };
            let Some(rid) = node(ad.relay) else { continue };
            if !self.core_relay_allowed(&rid, None) || self.neighbors.contains_key(&rid) {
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
            if [u_opt, t_opt].into_iter().flatten().any(|addr| {
                let bucket = SubnetBucket::from_addr(addr);
                self.cooldown.contains_key(&bucket)
                    || self
                        .targets
                        .values()
                        .flat_map(|t| [t.udp_addr, t.tcp_addr])
                        .flatten()
                        .any(|a| SubnetBucket::from_addr(a) == bucket)
            }) {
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
        if self.outbox.len() + PK_CHUNKS > Limits::bulk_limit() {
            return;
        }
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
        if !self.core_relay_allowed(&owner_id, None) || self.relay_pks.contains_key(&owner_id) {
            return;
        }
        let rkey = (from_neighbor.short_relay_id(), INNER_PK_CHUNK, msg_id);
        if !self.reassemblies.contains_key(&rkey)
            && (self.reassemblies.len() >= Limits::max_reassemblies()
                || self.reassemblies.keys().filter(|k| k.0 == rkey.0).count()
                    >= Limits::per_neighbor_share(Limits::max_reassemblies()))
        {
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
        if self.pending_pks.contains_key(&owner_id)
            || self.pending_pks.len() >= Limits::max_graph_relays()
            || self
                .pending_pks
                .values()
                .filter(|(_, _, via)| *via == from_neighbor)
                .count()
                >= Limits::per_neighbor_share(Limits::max_graph_relays())
        {
            return;
        }
        self.pending_pks
            .insert(owner_id, (verified_pk, now_ms, from_neighbor));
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
        if total == 0
            || total > SIGNED_BLOB_CHUNKS
            || self.outbox.len() + total > Limits::bulk_limit()
        {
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
            .filter(|n| n.tier == RelayTier::Core)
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
            udp: &encode_endpoint(self.adv_udp.filter(|a| !a.ip().is_unspecified())),
            tcp: &encode_endpoint(self.adv_tcp.filter(|a| !a.ip().is_unspecified())),
            neighbors: edges.iter().map(Vec::as_slice).collect(),
        }
        .encode();
        let Some(blob) = signed(&self.local_seed, &payload, &[]) else {
            return;
        };
        let local_id = self.local_id;
        let local_pk = self.local_pk;
        let nids: Vec<NodeId> = self
            .neighbors
            .values()
            .filter(|n| n.tier == RelayTier::Core)
            .map(|n| n.relay_id)
            .collect();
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
        live_local_clients: &[(NodeId, u16)],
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
        if !self.reassemblies.contains_key(&rkey)
            && (self.reassemblies.len() >= Limits::max_reassemblies()
                || self.reassemblies.keys().filter(|k| k.0 == rkey.0).count()
                    >= Limits::per_neighbor_share(Limits::max_reassemblies()))
        {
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
            if !self.is_volunteer_neighbor(&from_neighbor) {
                self.handle_complete_lsa(from_neighbor, blob, live_local_clients, now_ms);
            }
        } else if inner_kind == INNER_PRESENCE_CHUNK {
            if dst_short != [0u8; 8] && dst_short != self.local_short {
                if !self.is_volunteer_neighbor(&from_neighbor) && ctl_ttl >= 2 {
                    self.send_routed_signed_blob(
                        INNER_PRESENCE_CHUNK,
                        dst_short,
                        ctl_ttl - 1,
                        &blob,
                    );
                }
                return;
            }
            self.handle_complete_presence(from_neighbor, blob, now_ms);
        }
    }

    fn handle_complete_lsa(
        &mut self,
        from_neighbor: NodeId,
        blob: Vec<u8>,
        _live_local_clients: &[(NodeId, u16)],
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
        if !self.core_relay_allowed(&origin_id, None) {
            return;
        }
        let same_seq_existing = if let Some(old) = self.lsas.get(&origin_id) {
            if seq < old.seq {
                return;
            }
            if seq == old.seq {
                if old.raw_signed_blob == blob {
                    return;
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        let Some(&origin_pk) = self
            .relay_pks
            .get(&origin_id)
            .or_else(|| self.pending_pks.get(&origin_id).map(|(key, _, _)| key))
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
        if same_seq_existing {
            if let Some(old) = self.lsas.get(&origin_id)
                && (old.adv_udp != adv_udp || old.adv_tcp != adv_tcp || old.neighbors != neighbors)
            {
                self.record_duplicate(RelayDuplicateEvent::RelayLsaEquivocation {
                    relay_id: origin_id,
                    sequence: seq,
                    via_neighbor: from_neighbor,
                });
            }
            return;
        }
        if neighbors.is_empty() && !self.relay_pks.contains_key(&origin_id) {
            return;
        }
        // One neighbor may fill a spare table, but must give way to others.
        if !self.relay_pks.contains_key(&origin_id)
            && self.relay_pks.len() >= Limits::max_graph_relays()
            && !self.short_to_full.contains_key(&origin_id.short_relay_id())
            && let Some(victim) = self.replaceable_indirect(Some(from_neighbor))
        {
            self.remove_relay(victim);
        }
        if !self.register_relay_pk(origin_id, origin_pk) {
            return;
        }
        let via = self
            .lsas
            .get(&origin_id)
            .map(|old| old.via)
            .filter(|via| self.neighbors.contains_key(via))
            .unwrap_or(from_neighbor);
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
                via,
            },
        );

        // Flood verified LSA to all other authenticated Core neighbors.
        let others: Vec<NodeId> = self
            .neighbors
            .values()
            .filter(|n| {
                n.tier == RelayTier::Core && n.relay_id != from_neighbor && n.relay_id != origin_id
            })
            .map(|n| n.relay_id)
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

    fn handle_complete_presence(&mut self, from_neighbor: NodeId, blob: Vec<u8>, now_ms: u64) {
        let Some(s) = pb::Signed::read(&blob) else {
            return;
        };
        let Some(p) = pb::Presence::read(s.message) else {
            return;
        };
        let (Some(client_id), Some(home_relay_id)) = (node(p.client), node(p.home)) else {
            return;
        };
        if p.domain != PRESENCE || client_id == NodeId::ZERO {
            return;
        }
        let from_is_volunteer = self.is_volunteer_neighbor(&from_neighbor);
        let home_pk = if from_is_volunteer {
            // A volunteer may only publish presence for clients directly attached to itself.
            if home_relay_id != from_neighbor {
                return;
            }
            let Some(n) = self.neighbors.get(&from_neighbor) else {
                return;
            };
            n.pk
        } else {
            if !self.core_relay_allowed(&home_relay_id, None) {
                return;
            }
            let Some(&pk) = self.relay_pks.get(&home_relay_id) else {
                return;
            };
            pk
        };
        if !verified(&home_pk, &s) {
            return;
        }
        let Ok(slot_idx) = u16::try_from(p.slot) else {
            return;
        };
        let seq = p.sequence;
        let already_exists = self.presence_by_client.get(&client_id).is_some_and(|list| {
            list.iter()
                .any(|r| r.home_relay_id == home_relay_id && r.slot_idx == slot_idx)
        });
        if !already_exists {
            if self.total_presence_records >= Limits::max_presence_records()
                && !self.presence_by_client.contains_key(&client_id)
            {
                return;
            }
            if from_is_volunteer {
                let volunteer_records = self
                    .volunteer_presence_counts
                    .get(&home_relay_id)
                    .copied()
                    .unwrap_or(0);
                if self.total_volunteer_presence >= VolunteerLimits::max_total_volunteer_presence()
                    || volunteer_records >= VolunteerLimits::max_presence_per_volunteer()
                {
                    return;
                }
            }
        }

        let rec = SignedPresence {
            client_id,
            home_relay_id,
            home_short: home_relay_id.short_relay_id(),
            slot_idx,
            seq,
            raw_signed_blob: blob,
            expires_ms: now_ms.saturating_add(Limits::presence_ttl_ms()),
            is_volunteer: from_is_volunteer,
        };
        let mut evicted: Option<SignedPresence> = None;
        let mut inserted_new = false;
        let list = self.presence_by_client.entry(client_id).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|p| p.home_relay_id == home_relay_id && p.slot_idx == slot_idx)
        {
            if seq >= existing.seq {
                *existing = rec;
            }
        } else if from_is_volunteer {
            let vol_count = list.iter().filter(|p| p.is_volunteer).count();
            if vol_count >= VolunteerLimits::max_volunteer_presence_per_client() {
                if let Some(pos) = list.iter().position(|p| p.is_volunteer) {
                    evicted = Some(list.remove(pos));
                }
                list.push(rec);
                inserted_new = true;
            } else if list.len() >= 4 {
                // Never allow a volunteer presence record to evict a Core presence record.
                if let Some(pos) = list.iter().position(|p| p.is_volunteer) {
                    evicted = Some(list.remove(pos));
                    list.push(rec);
                    inserted_new = true;
                } else {
                    return;
                }
            } else {
                list.push(rec);
                inserted_new = true;
            }
        } else {
            if list.len() >= 4 {
                // Core records evict volunteer records first before displacing another Core record.
                let pos = list.iter().position(|p| p.is_volunteer).unwrap_or(0);
                evicted = Some(list.remove(pos));
            }
            list.push(rec);
            inserted_new = true;
        }
        if let Some(old) = evicted {
            self.account_removed_presence(&old);
        }
        if inserted_new {
            self.total_presence_records += 1;
            if from_is_volunteer {
                self.total_volunteer_presence += 1;
                *self
                    .volunteer_presence_counts
                    .entry(home_relay_id)
                    .or_default() += 1;
            }
        }
        if !self.resolved_clients.contains(&client_id) {
            self.resolved_clients.push(client_id);
        }
    }

    fn on_route_query(
        &mut self,
        from_neighbor: NodeId,
        body: &[u8],
        live_local_clients: &[(NodeId, u16)],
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
        let from_is_volunteer = self.is_volunteer_neighbor(&from_neighbor);
        if dst_short != self.local_short {
            if !from_is_volunteer
                && ctl_ttl >= 2
                && let Some(hop) = self.directory.get(&dst_short).filter(|r| r.hops < ctl_ttl)
                && let Some(&nid) = self.neighbor_by_ep.get(&hop.neighbor_ep)
            {
                query.ttl = hop.hops.into();
                let fwd = query.encode();
                self.send_mac_frame_to_neighbor(nid, INNER_ROUTE_QUERY, &fwd);
            }
            return;
        }
        if from_is_volunteer && requester_short != from_neighbor.short_relay_id() {
            return;
        }

        let Some(neighbor) = self.neighbors.get(&from_neighbor) else {
            return;
        };
        let mut left = neighbor.replies_left.min(self.query_replies_left);
        if left == 0 {
            return;
        }
        // The server supplies a snapshot sorted by client ID once per tick.
        let first = live_local_clients.partition_point(|(id, _)| id.0 < target_client_id.0);
        for &(cid, slot_idx) in &live_local_clients[first..] {
            if cid != target_client_id || left == 0 {
                break;
            }
            left -= 1;
            self.query_replies_left -= 1;
            self.neighbors.get_mut(&from_neighbor).unwrap().replies_left -= 1;
            self.local_presence_seq = self.local_presence_seq.saturating_add(1);
            let seq = self.local_presence_seq;
            if let Some(blob) = self.sign_presence(cid, slot_idx, seq) {
                self.send_routed_signed_blob(
                    INNER_PRESENCE_CHUNK,
                    requester_short,
                    Limits::max_directory_hops(),
                    &blob,
                );
            }
        }

        if from_is_volunteer {
            // Volunteers are 1-hop stub leaves; only directly attached clients on
            // this Core relay are 1-hop routable back to them.
            return;
        }

        let cached_blobs: Vec<Vec<u8>> = self
            .presence_by_client
            .get(&target_client_id)
            .map(|list| {
                list.iter()
                    .filter(|p| now_ms < p.expires_ms)
                    .take(left)
                    .map(|p| p.raw_signed_blob.clone())
                    .collect()
            })
            .unwrap_or_default();
        for blob in cached_blobs {
            self.query_replies_left -= 1;
            self.neighbors.get_mut(&from_neighbor).unwrap().replies_left -= 1;
            self.send_routed_signed_blob(
                INNER_PRESENCE_CHUNK,
                requester_short,
                Limits::max_directory_hops(),
                &blob,
            );
        }
    }

    /// Hop-constrained minimum-cost routing over two-way links in verified `ML-DSA-65`-signed LSAs.
    fn recompute_routes(&mut self, now_ms: u64) {
        let mut declared: HashMap<([u8; 8], [u8; 8]), u32> = HashMap::new();
        for n in self
            .neighbors
            .values()
            .filter(|n| n.tier == RelayTier::Core)
        {
            declared.insert((self.local_short, n.short_id), n.quality.cost_ms());
        }
        for lsa in self.lsas.values() {
            if now_ms.saturating_sub(lsa.received_ms) > Limits::lsa_ttl_ms() {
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

    /// Selects remote relays to query or publish presence to for `client_id`.
    ///
    /// - When participating in the Core LSA graph (`!self.lsas.is_empty()`), use
    ///   subnet-diverse HRW sharding (`Limits::hrw_replicas()`) over the Core
    ///   LSA ring, excluding `self.local_id` from outbound sends.
    /// - Direct upstream neighbors that have not sent us a verified Core LSA
    ///   (e.g., Core relays that admitted this community relay as a 1-hop
    ///   volunteer stub leaf) do not include us in their Core HRW ring, do not
    ///   forward our route queries, and only answer our queries for clients
    ///   directly attached to that Core relay. Query/publish to every such
    ///   direct upstream without counting `self.local_id` as a candidate and
    ///   without capping at `Limits::hrw_replicas()`.
    fn select_directory_targets(&self, client_id: &NodeId) -> Vec<NodeId> {
        let mut targets = Vec::new();
        if !self.lsas.is_empty() {
            for shard_id in self.select_hrw_relays(client_id, Limits::hrw_replicas()) {
                if shard_id != self.local_id {
                    targets.push(shard_id);
                }
            }
        }

        let mut direct_upstreams: Vec<(u32, NodeId)> = self
            .neighbors
            .values()
            .filter(|n| n.tier == RelayTier::Core && !self.lsas.contains_key(&n.relay_id))
            .map(|n| (n.quality.cost_ms(), n.relay_id))
            .collect();
        direct_upstreams.sort_unstable();
        for (_, rid) in direct_upstreams
            .into_iter()
            .take(VolunteerLimits::max_upstream_fanout())
        {
            if !targets.contains(&rid) {
                targets.push(rid);
            }
        }
        targets
    }

    /// Selects up to `k` `/24` (IPv4) and `/48` (IPv6) subnet-diverse reachable relays
    /// ordered by Highest Random Weight (`SHA-384(HRW || target_id || relay_id)`).
    fn select_hrw_relays(&self, target_client_id: &NodeId, k: usize) -> Vec<NodeId> {
        let mut candidates: Vec<(u64, NodeId, Option<SubnetBucket>)> = Vec::new();

        let self_bucket = self
            .adv_udp
            .filter(|a| !a.ip().is_unspecified())
            .or_else(|| self.adv_tcp.filter(|a| !a.ip().is_unspecified()))
            .map(SubnetBucket::from_addr);
        candidates.push((
            hrw_score(target_client_id, &self.local_id),
            self.local_id,
            self_bucket,
        ));

        for short in self.directory.keys() {
            let Some(&rid) = self.short_to_full.get(short) else {
                continue;
            };
            if !self.lsas.contains_key(&rid) {
                continue;
            }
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
    let prk = Secret::hmac(ss, &ctx);
    (
        Secret::expand(prk.0.as_ref(), b"init-to-resp"),
        Secret::expand(prk.0.as_ref(), b"resp-to-init"),
    )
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
            None,
            false,
        )
        .unwrap();
        for round in 1..=Limits::max_graph_relays() + 2 {
            let seq = round as u64 * (Limits::lsa_ttl_ms() + 2);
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
            let edge = pb::Edge {
                relay: &engine.local_short,
                cost: 1,
            }
            .encode();
            let payload = pb::LinkState {
                domain: LSA,
                neighbors: vec![&edge],
                origin: id.as_bytes(),
                sequence: 1,
                ..Default::default()
            }
            .encode();
            let signed_lsa = signed(&seed, &payload, &[]).unwrap();
            engine.handle_complete_lsa(id, signed_lsa, &[], seq);
            assert!(engine.relay_pks.contains_key(&id));
            assert!(!engine.pending_pks.contains_key(&id));
            engine.on_tick(&[], seq + Limits::lsa_ttl_ms() + 1);
            assert_eq!(engine.relay_pks.len(), 1);
            assert_eq!(engine.short_to_full.len(), 1);
        }
    }

    #[test]
    fn bridge_hit_only_refreshes_the_matching_target() {
        let mut table = BridgeTable::new();
        let relay = [1; RELAY_SHORT_ID_SIZE];
        let first = table.get_or_insert(relay, 1, 0, |_| false).unwrap();
        let second = table.get_or_insert(relay, 2, 1, |_| false).unwrap();
        let hit = table
            .get_or_insert(relay, 2, Limits::bridge_ttl_ms(), |_| false)
            .unwrap();
        assert_eq!(hit.vcid, second.vcid);
        assert!(table.by_vcid.contains_key(&first.vcid));
        let replacement = table
            .get_or_insert(relay, 1, Limits::bridge_ttl_ms(), |_| false)
            .unwrap();
        assert_ne!(replacement.vcid, first.vcid);
        assert!(!table.by_vcid.contains_key(&first.vcid));
        assert_eq!(table.by_target[&(relay, 1)], replacement.vcid);
        table.prune(2 * Limits::bridge_ttl_ms());
        assert!(table.by_vcid.is_empty() && table.by_target.is_empty());
    }

    fn test_relay() -> FederationEngine {
        FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap()
    }

    fn handshake(
        client: &mut FederationEngine,
        server: &mut FederationEngine,
        ep: TrunkEndpoint,
        now: u64,
    ) -> bool {
        client.start_handshake(ep, now);
        for _ in 0..2 {
            for pkt in client.drain_outbox() {
                server.on_packet(ep, &pkt.payload, &[], now);
            }
            let replies = server.drain_outbox();
            if replies.is_empty() {
                return false;
            }
            for pkt in replies {
                client.on_packet(ep, &pkt.payload, &[], now);
            }
        }
        // The listener installs the route on the dialer's first frame.
        for pkt in client.drain_outbox() {
            server.on_packet(ep, &pkt.payload, &[], now);
        }
        server.drain_outbox();
        true
    }

    #[test]
    fn auth_init_requires_the_signed_listener_and_current_cookie() {
        let mut dialer = test_relay();
        let mut listener = test_relay();
        let ep = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        dialer.start_handshake(ep, 0);
        let hello = dialer.drain_outbox().pop().unwrap();
        listener.on_packet(ep, &hello.payload, &[], 0);
        let cookie = listener.drain_outbox().pop().unwrap();
        dialer.on_packet(ep, &cookie.payload, &[], 0);
        let frames = dialer.drain_outbox();
        assert_eq!(frames.len(), AUTH_CHUNKS);
        dialer.on_packet(ep, &cookie.payload, &[], 1);
        assert!(dialer.drain_outbox().is_empty());

        let nonce = dialer.outbound_hs[&ep].init_nonce;
        let id = dialer.local_id;
        let tag = listener.cookie_tag(0, ep, &id, &nonce);
        let blob: Vec<_> = frames
            .iter()
            .flat_map(|frame| {
                pb::AuthInit::read(&frame.payload)
                    .unwrap()
                    .payload
                    .iter()
                    .copied()
            })
            .collect();
        let matches = |recipient: NodeId, challenge: &[u8]| {
            verify_auth::<KEM_EK_SIZE>(&blob, &id, &recipient, &nonce, INIT, challenge).is_some()
        };
        assert!(matches(listener.local_id, &tag));
        assert!(!matches(test_relay().local_id, &tag));
        let moved = TrunkEndpoint {
            addr: "127.0.0.1:43".parse().unwrap(),
            ..ep
        };
        for (bucket, path) in [
            (1, ep),
            (0, moved),
            (0, TrunkEndpoint { is_tcp: true, ..ep }),
        ] {
            let other = listener.cookie_tag(bucket, path, &id, &nonce);
            assert!(!matches(listener.local_id, &other));
        }
        // A genuine exchange can finish across a bucket boundary.
        for frame in &frames {
            listener.on_packet(ep, &frame.payload, &[], Limits::cookie_bucket_ms());
        }
        assert!(listener.neighbor_id(ep).is_none());
        for reply in listener.drain_outbox() {
            dialer.on_packet(ep, &reply.payload, &[], Limits::cookie_bucket_ms());
        }
        assert_eq!(dialer.neighbor_id(ep), Some(listener.local_id));
        for frame in dialer.drain_outbox() {
            listener.on_packet(ep, &frame.payload, &[], Limits::cookie_bucket_ms());
        }
        assert_eq!(listener.neighbor_id(ep), Some(id));
        let now = 3 * Limits::cookie_bucket_ms();
        listener.neighbors.get_mut(&id).unwrap().last_rx_ms = now;
        listener.on_tick(&[], now);
        assert!(listener.consumed.is_empty());
        assert!(!listener.verify_cookie(0, &tag, ep, &id, &nonce, now));
        for frame in frames {
            listener.on_packet(ep, &frame.payload, &[], now);
        }
        assert_eq!(listener.neighbor_id(ep), Some(id));
        assert!(listener.neighbors[&id].previous.is_none());
        let data = dialer.wrap_trunk(ep, b"ok", |_, _| true).unwrap();
        assert_eq!(
            listener.on_packet(ep, &data[0].payload, &[], now),
            Some(b"ok".to_vec())
        );
    }

    #[tokio::test]
    async fn rejected_trunk_batches_preserve_sequence_and_exact_cost() {
        for is_tcp in [false, true] {
            let mut a = test_relay();
            let mut b = test_relay();
            let ep = TrunkEndpoint {
                addr: "127.0.0.1:42".parse().unwrap(),
                is_tcp,
            };
            assert!(handshake(&mut a, &mut b, ep, 0));
            let delayed = a.wrap_trunk(ep, b"first", |_, _| true).unwrap();
            for size in [1, 60, 127, 128, TRUNK_BODY, TRUNK_BODY + 1, UDP_CAP] {
                let body = vec![1; size];
                let mut cost = None;
                let before = a.neighbors[&b.local_id].tx_data_seq;
                assert!(
                    a.wrap_trunk(ep, &body, |count, bytes| {
                        cost = Some((count, bytes));
                        false
                    })
                    .is_none()
                );
                assert_eq!(a.neighbors[&b.local_id].tx_data_seq, before);
                let frames = a.wrap_trunk(ep, &body, |_, _| true).unwrap();
                let mut wire = Vec::new();
                for frame in &frames {
                    if is_tcp {
                        ncmesh::write_relay_tcp_frame(&mut wire, &frame.payload)
                            .await
                            .unwrap();
                    } else {
                        wire.extend_from_slice(&frame.payload);
                    }
                    b.on_packet(ep, &frame.payload, &[], 1);
                }
                assert_eq!(cost, Some((frames.len(), wire.len() as u32)));
                assert_eq!(
                    a.neighbors[&b.local_id].tx_data_seq,
                    before + frames.len() as u64
                );
            }
            assert_eq!(
                b.on_packet(ep, &delayed[0].payload, &[], 2),
                Some(b"first".to_vec())
            );
            a.neighbors.get_mut(&b.local_id).unwrap().tx_data_seq = u64::MAX - 1;
            assert!(
                a.wrap_trunk(ep, &[0; UDP_CAP], |_, _| panic!(
                    "cannot charge a partial batch"
                ))
                .is_none()
            );
            assert_eq!(a.neighbors[&b.local_id].tx_data_seq, u64::MAX - 1);
        }
    }

    fn udp_endpoint(addr: &str) -> TrunkEndpoint {
        TrunkEndpoint {
            addr: addr.parse().unwrap(),
            is_tcp: false,
        }
    }

    fn deliver(
        from: &mut FederationEngine,
        to: &mut FederationEngine,
        ep: TrunkEndpoint,
        now: u64,
    ) {
        for pkt in from.drain_outbox() {
            if pkt.dst == ep {
                to.on_packet(ep, &pkt.payload, &[], now);
            }
        }
    }

    // A dials a relay that forwards the whole exchange to B, including the
    // first authenticated frame, so that B sees it from another address.
    #[test]
    fn forwarded_handshake_cannot_displace_or_reserve_a_neighbor() {
        let mut a = test_relay();
        let mut b = test_relay();
        let b_id = b.local_id;
        let a_id = a.local_id;
        a.set_relay_connect_hook(Some(std::sync::Arc::new(move |id| (id == b_id).into())));
        b.set_relay_connect_hook(Some(std::sync::Arc::new(move |id| (id == a_id).into())));
        let real = udp_endpoint("192.0.2.1:42");
        let forwarder = udp_endpoint("198.51.100.9:666");

        // An unused session reserves nothing, even with no neighbor yet.
        a.start_handshake(forwarder, 1);
        deliver(&mut a, &mut b, forwarder, 1);
        deliver(&mut b, &mut a, forwarder, 1);
        let init = a.drain_outbox();
        for pkt in &init {
            b.on_packet(forwarder, &pkt.payload, &[], 1);
        }
        assert!(b.pending_neighbors.get(&forwarder).is_some());
        assert!(!b.has_neighbor(&a.local_id) && b.relay_pks.len() == 1);
        // Withhold B's reply. A's real dial still succeeds.
        b.drain_outbox();
        assert!(handshake(&mut a, &mut b, real, 2));
        assert_eq!(b.neighbor_id(real), Some(a.local_id));

        // Now use the staged key itself. The live path must keep working.
        let p = b.pending_neighbors.get(&forwarder).unwrap();
        let mut key = Secret::zeroed();
        key.0.copy_from_slice(p.rx.key.0.as_ref());
        let frame = |seq| {
            let message = pb::Control {
                kind: INNER_PING.into(),
                source: &a.local_short,
                sequence: seq,
                body: &pb::Ping { sent_ms: 3 }.encode(),
            }
            .encode();
            FederationEngine::authenticate(&key, &message)
        };
        b.on_packet(forwarder, &frame(1), &[], 3);
        assert!(b.drain_outbox().is_empty());
        assert_eq!(b.neighbor_id(real), Some(a.local_id));
        assert!(b.neighbor_id(forwarder).is_none());

        // A fresh attempt gets no reply while the path is live.
        a.start_handshake(forwarder, 4);
        deliver(&mut a, &mut b, forwarder, 4);
        deliver(&mut b, &mut a, forwarder, 4);
        deliver(&mut a, &mut b, forwarder, 4);
        assert!(b.drain_outbox().is_empty());
        let data = a.wrap_trunk(real, b"ok", |_, _| true).unwrap();
        assert_eq!(
            b.on_packet(real, &data[0].payload, &[], 5),
            Some(b"ok".to_vec())
        );

        // Expiry permits a real move to another address.
        let moved = 5 + Limits::neighbor_timeout_ms(false) + 1;
        b.on_tick(&[], moved);
        assert!(b.pending_neighbors.by_ep.is_empty());
        assert!(handshake(&mut a, &mut b, forwarder, moved));
        assert_eq!(b.neighbor_id(forwarder), Some(a.local_id));
        assert!(b.neighbor_id(real).is_none());
    }

    #[test]
    fn disconnect_relay_clears_neighbor_pending_and_enforces_updated_hook() {
        let mut a = test_relay();
        let mut b = test_relay();
        let ep = udp_endpoint("192.0.2.10:47620");
        assert!(handshake(&mut a, &mut b, ep, 1));
        assert!(b.has_neighbor(&a.local_id));
        let data = a.wrap_trunk(ep, b"before", |_, _| true).unwrap();
        assert_eq!(
            b.on_packet(ep, &data[0].payload, &[], 2),
            Some(b"before".to_vec())
        );

        let a_id = a.local_id;
        b.set_relay_connect_hook(Some(std::sync::Arc::new(move |id| (id != a_id).into())));
        let dropped = b.disconnect_relay(a_id, 3);
        assert_eq!(dropped, vec![ep]);
        assert!(!b.has_neighbor(&a_id));
        assert!(b.neighbor_id(ep).is_none());
        assert!(b.disconnect_relay(a_id, 4).is_empty());

        // Old session traffic and fresh handshakes from the banned relay both fail.
        let after = a.wrap_trunk(ep, b"after", |_, _| true).unwrap();
        assert!(b.on_packet(ep, &after[0].payload, &[], 5).is_none());
        a.disconnect_relay(b.local_id, 6);
        a.start_handshake(ep, 6);
        let hello_out = a.drain_outbox();
        assert!(!hello_out.is_empty());
        for pkt in &hello_out {
            b.on_packet(ep, &pkt.payload, &[], 6);
        }
        assert!(b.drain_outbox().is_empty());
        assert!(!b.has_neighbor(&a_id));

        // Re-allow, stage a pending neighbor, and confirm disconnect_relay clears pending state too.
        b.set_relay_connect_hook(None);
        a.start_handshake(ep, 2000);
        deliver(&mut a, &mut b, ep, 2000);
        deliver(&mut b, &mut a, ep, 2000);
        deliver(&mut a, &mut b, ep, 2000);
        assert!(b.pending_neighbors.get(&ep).is_some());
        let dropped_pending = b.disconnect_relay(a_id, 2001);
        assert_eq!(dropped_pending, vec![ep]);
        assert!(b.pending_neighbors.get(&ep).is_none());
    }

    #[test]
    fn duplicate_relay_endpoint_and_lsa_equivocation_are_identified() {
        let mut r1 = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x77; 32]),
            Some("192.0.2.1:47620".parse().unwrap()),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut r2 = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x77; 32]),
            Some("192.0.2.2:47620".parse().unwrap()),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut host = test_relay();
        let ep1 = udp_endpoint("192.0.2.1:47620");
        let ep2 = udp_endpoint("198.51.100.2:47620");

        // R1 connects to host; R2 (same seed) tries from ep2 -> rejected at AuthInit + DuplicateRelayEndpoint emitted.
        assert!(handshake(&mut r1, &mut host, ep1, 1));
        assert!(host.drain_duplicate_events().is_empty());

        r2.start_handshake(ep2, 2);
        deliver(&mut r2, &mut host, ep2, 2);
        deliver(&mut host, &mut r2, ep2, 2);
        deliver(&mut r2, &mut host, ep2, 2);
        assert!(host.drain_outbox().is_empty());
        assert_eq!(host.neighbor_id(ep1), Some(r1.local_id));
        assert!(host.neighbor_id(ep2).is_none());
        assert_eq!(
            host.drain_duplicate_events(),
            vec![RelayDuplicateEvent::DuplicateRelayEndpoint {
                relay_id: r1.local_id,
                active_endpoint: ep1.addr,
                conflicting_endpoint: ep2.addr,
            }]
        );

        // Two distinct signed LSAs with the same (origin_id, seq) trigger RelayLsaEquivocation.
        let sign_lsa = |relay: &FederationEngine, seq: u64, udp: SocketAddr| {
            let body = pb::LinkState {
                domain: LSA,
                origin: relay.local_id.as_bytes(),
                sequence: seq,
                udp: &encode_endpoint(Some(udp)),
                tcp: &encode_endpoint(None),
                neighbors: Vec::new(),
            }
            .encode();
            let sig = relay.local_seed.sign(&body).unwrap();
            pb::Signed {
                message: &body,
                signature: &sig,
                public_key: &[],
            }
            .encode()
        };
        let lsa1 = sign_lsa(&r1, 7, ep1.addr);
        let lsa2 = sign_lsa(&r2, 7, ep2.addr);
        host.handle_complete_lsa(r1.local_id, lsa1.clone(), &[], 10);
        assert!(host.drain_duplicate_events().is_empty());
        // Identical retransmission must NOT emit equivocation.
        host.handle_complete_lsa(r1.local_id, lsa1, &[], 11);
        assert!(host.drain_duplicate_events().is_empty());
        // Conflicting body at the same sequence proves duplicate private key.
        host.handle_complete_lsa(r1.local_id, lsa2, &[], 12);
        assert_eq!(
            host.drain_duplicate_events(),
            vec![RelayDuplicateEvent::RelayLsaEquivocation {
                relay_id: r1.local_id,
                sequence: 7,
                via_neighbor: r1.local_id,
            }]
        );
    }

    #[test]
    fn simultaneous_dials_agree_on_one_session() {
        // A sees B at `at_a`, and B sees A at `at_b`, for each dial.
        for same_path in [true, false] {
            for low_first in [true, false] {
                let mut x = test_relay();
                let mut y = test_relay();
                if x.local_id.0 > y.local_id.0 {
                    std::mem::swap(&mut x, &mut y);
                }
                let first = udp_endpoint("127.0.0.1:42");
                let second = if same_path {
                    first
                } else {
                    udp_endpoint("127.0.0.1:43")
                };
                x.start_handshake(first, 0);
                y.start_handshake(second, 0);
                // Cross every flight, so both dials finish before any frame.
                for _ in 0..4 {
                    let (from_x, from_y) = (x.drain_outbox(), y.drain_outbox());
                    let mut to_y = || {
                        for pkt in &from_x {
                            y.on_packet(pkt.dst, &pkt.payload, &[], 1);
                        }
                    };
                    let mut to_x = || {
                        for pkt in &from_y {
                            x.on_packet(pkt.dst, &pkt.payload, &[], 1);
                        }
                    };
                    if low_first {
                        to_y();
                        to_x();
                    } else {
                        to_x();
                        to_y();
                    }
                }
                for _ in 0..4 {
                    let (from_x, from_y) = (x.drain_outbox(), y.drain_outbox());
                    for pkt in from_x {
                        y.on_packet(pkt.dst, &pkt.payload, &[], 2);
                    }
                    for pkt in from_y {
                        x.on_packet(pkt.dst, &pkt.payload, &[], 2);
                    }
                }
                // The lower ID's dial wins. Both sides must use its key, without
                // depending on the grace period for a previous key.
                assert_eq!(x.neighbor_id(first), Some(y.local_id));
                assert_eq!(y.neighbor_id(first), Some(x.local_id));
                let (nx, ny) = (&x.neighbors[&y.local_id], &y.neighbors[&x.local_id]);
                assert!(nx.tx_key.0 == ny.rx.key.0 && ny.tx_key.0 == nx.rx.key.0);
                assert!(!nx.awaiting_frame && !ny.awaiting_frame);
            }
        }
    }

    #[test]
    fn invalid_sequence_cannot_promote_a_pending_session() {
        let mut a = test_relay();
        let mut b = test_relay();
        let ep = udp_endpoint("127.0.0.1:42");
        assert!(handshake(&mut a, &mut b, ep, 0));
        // A restarts on the same path, which may replace the live session.
        a.neighbors.clear();
        a.neighbor_by_ep.clear();
        a.start_handshake(ep, 2_000);
        deliver(&mut a, &mut b, ep, 2_000);
        deliver(&mut b, &mut a, ep, 2_000);
        deliver(&mut a, &mut b, ep, 2_000);
        deliver(&mut b, &mut a, ep, 2_000);
        a.drain_outbox();
        let old = b.neighbors[&a.local_id].rx.key.0.clone();
        let ping = pb::Ping { sent_ms: 1 }.encode();
        for (kind, body) in [(INNER_PING, ping.as_slice()), (INNER_TRUNK, b"x")] {
            for sequence in [0, u64::MAX] {
                let message = pb::Control {
                    kind: kind.into(),
                    source: &a.local_short,
                    sequence,
                    body,
                }
                .encode();
                let n = &a.neighbors[&b.local_id];
                let key = if is_data(kind) {
                    &n.tx_data_key
                } else {
                    &n.tx_key
                };
                let frame = FederationEngine::authenticate(key, &message);
                assert!(b.on_packet(ep, &frame, &[], 2_001).is_none());
                assert!(b.neighbors[&a.local_id].rx.key.0 == old);
                assert!(b.pending_neighbors.get(&ep).is_some());
            }
        }
        let data = a.wrap_trunk(ep, b"ok", |_, _| true).unwrap();
        assert_eq!(
            b.on_packet(ep, &data[0].payload, &[], 2_002),
            Some(b"ok".to_vec())
        );
        assert!(b.neighbors[&a.local_id].rx.key.0 != old);
        assert!(b.pending_neighbors.get(&ep).is_none());
    }

    #[test]
    fn pending_neighbors_are_bounded_and_expire() {
        let pk = test_relay().local_pk;
        let ep = |port: usize| TrunkEndpoint {
            addr: SocketAddr::from(([127, 0, 0, 1], port as u16)),
            is_tcp: false,
        };
        let pending = |now| PendingNeighbor {
            relay_id: pk.node_id(),
            tier: RelayTier::Core,
            pk,
            adv_udp: None,
            adv_tcp: None,
            adv_webrtc: None,
            adv_wss: None,
            tx_key: Secret::zeroed(),
            rx: ReceiveKey::new(Secret::zeroed()),
            created_ms: now,
        };
        let mut table = PendingNeighbors::default();
        let consistent = |t: &PendingNeighbors| {
            t.by_ep.len() == t.by_age.len()
                && t.by_age.iter().all(|(age, ep)| t.by_ep[ep].0 == *age)
        };
        let limit = Limits::pending_neighbors();
        for i in 1..=limit {
            table.insert(ep(i), pending(0));
        }
        // Retrying refreshes one entry and evicts nobody else.
        table.insert(ep(1), pending(1));
        assert_eq!(table.by_ep.len(), limit);
        // A new endpoint evicts the oldest, which is no longer the first.
        table.insert(ep(limit + 1), pending(1));
        assert!(table.get(&ep(2)).is_none() && table.get(&ep(1)).is_some());
        assert_eq!(table.by_ep.len(), limit);
        // A confirmed entry leaves both indexes and frees its place.
        assert!(table.remove(&ep(3)).is_some());
        table.insert(ep(limit + 2), pending(1));
        assert!(table.get(&ep(4)).is_some() && consistent(&table));
        table.expire(Limits::handshake_ttl_ms());
        assert_eq!(table.by_ep.len(), limit);
        table.expire(Limits::handshake_ttl_ms() + 1);
        assert_eq!(table.by_ep.len(), 3);
        assert!(consistent(&table));
        table.expire(Limits::handshake_ttl_ms() + 2);
        assert!(table.by_ep.is_empty() && table.by_age.is_empty());
    }

    #[test]
    fn restart_on_same_endpoint_retires_the_previous_neighbor() {
        let mut host = test_relay();
        let mut old = test_relay();
        let mut replacement = test_relay();
        let udp = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        assert!(handshake(&mut old, &mut host, udp, 1));
        assert!(handshake(&mut replacement, &mut host, udp, 1_000));
        assert!(!host.has_neighbor(&old.local_id));
        host.on_tick(&[], Limits::neighbor_timeout_ms(false) + 2);
        assert_eq!(host.neighbor_id(udp), Some(replacement.local_id));
    }

    #[test]
    fn fresh_udp_survives_a_tcp_attempt_on_both_sides() {
        let mut host = test_relay();
        let mut peer = test_relay();
        let udp = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        let tcp = TrunkEndpoint {
            is_tcp: true,
            ..udp
        };
        assert!(handshake(&mut peer, &mut host, udp, 1));
        assert!(!handshake(&mut peer, &mut host, tcp, 100));
        assert_eq!(host.neighbor_id(udp), Some(peer.local_id));
        assert_eq!(peer.neighbor_id(udp), Some(host.local_id));
        assert!(host.neighbor_id(tcp).is_none());
        assert!(peer.neighbor_id(tcp).is_none());
    }

    #[test]
    fn direct_neighbor_joins_a_full_graph_without_displacing_a_live_peer() {
        let mut host = test_relay();
        let mut first = test_relay();
        let mut second = test_relay();
        let a = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        let b = TrunkEndpoint {
            addr: "127.0.0.1:43".parse().unwrap(),
            ..a
        };
        assert!(handshake(&mut first, &mut host, a, 1));
        while host.relay_pks.len() < Limits::max_graph_relays() {
            let pk = SigningSeed::generate().unwrap().public_key().unwrap();
            assert!(host.register_relay_pk(pk.node_id(), pk));
        }
        assert!(handshake(&mut second, &mut host, b, 2));
        assert_eq!(host.neighbor_id(a), Some(first.local_id));
        assert_eq!(host.neighbor_id(b), Some(second.local_id));
        assert_eq!(host.relay_pks.len(), Limits::max_graph_relays());
        assert_eq!(host.short_to_full.len(), Limits::max_graph_relays());
    }

    #[test]
    fn endpoint_replacement_and_fresh_udp_preference_agree_on_both_sides() {
        let mut host = test_relay();
        let mut old = test_relay();
        let mut replacement = test_relay();
        let udp = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        let tcp = TrunkEndpoint {
            is_tcp: true,
            ..udp
        };
        assert!(handshake(&mut old, &mut host, udp, 1));
        assert_eq!(host.neighbor_id(udp), Some(old.local_id));
        assert!(!handshake(&mut old, &mut host, tcp, 100));
        assert_eq!(old.neighbor_id(udp), Some(host.local_id));
        assert!(handshake(&mut replacement, &mut host, udp, 1_000));
        assert!(!host.has_neighbor(&old.local_id));
        host.on_tick(&[], Limits::neighbor_timeout_ms(false) + 2);
        assert_eq!(host.neighbor_id(udp), Some(replacement.local_id));
        // Any live path keeps its place, whichever transport the new one uses.
        let expired = 1_000 + Limits::neighbor_timeout_ms(false) + 1;
        assert!(!handshake(
            &mut replacement,
            &mut host,
            tcp,
            expired - Limits::dial_retry_interval_ms()
        ));
        host.drain_outbox();
        assert!(handshake(&mut replacement, &mut host, tcp, expired));
        assert_eq!(replacement.neighbor_id(tcp), Some(host.local_id));
        assert_eq!(host.neighbor_id(tcp), Some(replacement.local_id));
        assert!(host.neighbor_id(udp).is_none());

        let mut direct = test_relay();
        host.drain_outbox();
        let next = TrunkEndpoint {
            addr: "127.0.0.1:43".parse().unwrap(),
            is_tcp: false,
        };
        assert!(handshake(&mut direct, &mut host, next, expired + 1));
        assert_eq!(host.neighbor_id(next), Some(direct.local_id));
        assert!(host.has_neighbor(&replacement.local_id));
        // Only the TCP path goes stale after three missed ping intervals.
        let deadline = expired + Limits::neighbor_timeout_ms(true);
        assert!(host.tick_and_retire_tcp(&[], deadline).is_empty());
        assert_eq!(host.tick_and_retire_tcp(&[], deadline + 1), [tcp.addr]);
        assert!(host.neighbor_id(tcp).is_none());
        assert_eq!(host.neighbor_id(next), Some(direct.local_id));
    }

    #[test]
    fn exhausted_sequence_leaves_replay_state_intact() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(1));
        assert!(window.accept(2));
        let words = window.words;
        assert!(!window.accept(u64::MAX));
        assert_eq!(window.highest, 2);
        assert_eq!(window.words, words);
        assert!(!window.accept(2));
        assert!(window.accept(3));
    }

    #[test]
    fn replay_ring_matches_a_sliding_set_across_wraps_and_jumps() {
        let mut w = ReplayWindow::default();
        let mut seen = HashSet::new();
        let mut high = 0u64;
        for seq in (1..=1040u64)
            .flat_map(|i| [i, i.saturating_sub(255), i.saturating_sub(256), i / 2])
            .chain([5000, 4745, 4744, 5000, u64::MAX, 5001])
            .chain([u64::MAX - 1, u64::MAX - 256, u64::MAX - 257, 0, 5000])
        {
            let expected = seq != 0
                && seq.checked_add(1).is_some()
                && high.saturating_sub(seq) < Limits::replay_width()
                && seen.insert(seq);
            assert_eq!(w.accept(seq), expected, "sequence {seq}");
            if expected {
                high = high.max(seq);
            }
            assert_eq!(w.highest, high);
        }
    }

    #[test]
    fn reverse_bridge_allowance_recovers_on_expiry() {
        let mut table = BridgeTable::new();
        let owner = NodeId([1; 48]);
        for slot in 0..(Limits::per_neighbor_share(Limits::max_bridges())) as u16 {
            table.reverse(owner, [1; 8], slot, 0, |_| false).unwrap();
        }
        assert!(table.reverse(owner, [1; 8], 3000, 0, |_| false).is_none());
        assert!(
            table
                .reverse(NodeId([2; 48]), [2; 8], 3000, 0, |_| false)
                .is_some()
        );
        table.prune(Limits::bridge_ttl_ms());
        assert!(table.reverse_counts.is_empty() && table.reverse_owners.is_empty());
        assert!(
            table
                .reverse(owner, [1; 8], 3000, Limits::bridge_ttl_ms(), |_| false)
                .is_some()
        );
    }

    #[test]
    fn rekey_preserves_old_duplicates_and_independent_progress() {
        let mut receiver = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut sender = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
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
                RelayTier::Core,
                b.local_pk,
                ep,
                None,
                None,
                None,
                None,
                Secret(Box::new([key; 32])),
                Secret(Box::new([key; 32])),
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
            b.on_packet(ep, frame, &[], now);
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
            None,
            false,
        )
        .unwrap();
        let mut b = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let ep = TrunkEndpoint {
            addr: "127.0.0.1:42".parse().unwrap(),
            is_tcp: false,
        };
        a.install_neighbor(
            b.local_id,
            RelayTier::Core,
            b.local_pk,
            ep,
            None,
            None,
            None,
            None,
            Secret(Box::new([1; 32])),
            Secret(Box::new([2; 32])),
            1,
            &[],
            0,
        );
        b.install_neighbor(
            a.local_id,
            RelayTier::Core,
            a.local_pk,
            ep,
            None,
            None,
            None,
            None,
            Secret(Box::new([2; 32])),
            Secret(Box::new([1; 32])),
            1,
            &[],
            0,
        );
        for size in [1, TRUNK_BODY, TRUNK_BODY + 1, UDP_CAP] {
            let bytes = (0..size).map(|i| i as u8).collect::<Vec<_>>();
            let packets = a.wrap_trunk(ep, &bytes, |_, _| true).unwrap();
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
        assert!(a.wrap_trunk(ep, &[0; UDP_CAP + 1], |_, _| true).is_none());
        b.drain_outbox();
        let ping = a
            .mac_packet(b.local_id, INNER_PING, &pb::Ping { sent_ms: 5 }.encode())
            .unwrap();
        // Simulate frames dropped after numbering. Even after losing a full
        // window, the first subsequent split packet must arrive intact.
        for _ in 0..Limits::replay_width() {
            a.wrap_trunk(ep, &[1], |_, _| true).unwrap();
        }
        let pieces = a.wrap_trunk(ep, &[7; UDP_CAP], |_, _| true).unwrap();
        let mut charged = 0;
        let mut receive = |pkt: &OutboundTrunkPacket| {
            b.on_packet_with_budget(ep, &pkt.payload, &[], 5, |_| {
                charged += 1;
                true
            })
        };
        assert_eq!(receive(&pieces[0]), None);
        assert_eq!(receive(&pieces[1]), Some(vec![7; UDP_CAP]));
        assert_eq!(charged, 2);
        let delayed = a.wrap_trunk(ep, &[8; UDP_CAP], |_, _| true).unwrap();
        b.on_packet(ep, &delayed[0].payload, &[], 6);
        for _ in 0..160 {
            let fresh = a.wrap_trunk(ep, &[1], |_, _| true).unwrap();
            assert_eq!(b.on_packet(ep, &fresh[0].payload, &[], 7), Some(vec![1]));
        }
        assert_eq!(
            b.on_packet(ep, &delayed[1].payload, &[], 8),
            Some(vec![8; UDP_CAP])
        );
        b.on_packet(ep, &ping.payload, &[], 9);
        assert_eq!(b.drain_outbox().len(), 1);

        // The last usable counter must agree on both sides and never wrap.
        a.neighbors.get_mut(&b.local_id).unwrap().tx_data_seq = u64::MAX - 1;
        let last = a.wrap_trunk(ep, &[9], |_, _| true).unwrap();
        assert_eq!(b.on_packet(ep, &last[0].payload, &[], 10), Some(vec![9]));
        assert!(a.wrap_trunk(ep, &[9], |_, _| true).is_none());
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
            None,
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
                    SigningSeed::derive_from_root(&[i as u8; 32]),
                    Some(addr),
                    None,
                    &addresses[i.saturating_sub(1)..i],
                    &[],
                    None,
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
                let shards = ranked[..Limits::hrw_replicas()].to_vec();
                shards
                    .iter()
                    .all(|id| ids[5..].contains(id))
                    .then_some((client, shards))
            })
            .unwrap();
        for relay in &relays {
            assert_eq!(
                relay.select_hrw_relays(&client, Limits::hrw_replicas()),
                shards
            );
        }
        relays[0].publish_local_client_presence(client, 17, now);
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
    fn loopback_relays_share_handshake_work_but_keep_distinct_routes() {
        let local = "127.0.0.1:1000".parse().unwrap();
        let other = "127.0.0.1:2000".parse().unwrap();
        assert_ne!(
            SubnetBucket::from_addr(local),
            SubnetBucket::from_addr(other)
        );
        let (limit, total) = (Limits::auth_per_source(), Limits::max_pending_handshakes());
        let mut work = SourceWork::default();
        for _ in 0..limit {
            assert!(work.take(0, local, limit, total));
        }
        for alias in [
            other,
            "[::1]:2000".parse().unwrap(),
            "[::ffff:127.0.0.1]:2000".parse().unwrap(),
        ] {
            assert!(!work.take(999, alias, limit, total), "{alias}");
        }
        assert!(work.take(999, "192.0.2.1:2000".parse().unwrap(), limit, total));
        assert!(work.take(1000, other, limit, total));
    }

    #[test]
    fn strangers_cannot_spend_handshake_capacity_of_known_relays() {
        let seed_ep = udp_endpoint("203.0.113.5:42");
        let mut host = test_relay();
        let mut seed = test_relay();
        let mut stranger = test_relay();
        let mut neighbor = test_relay();
        host.targets.insert(
            seed_ep.addr,
            DiscoveredRelayTarget {
                udp_addr: Some(seed_ep.addr),
                tcp_addr: None,
                is_static: true,
                udp_failures: 0,
                last_dial_ms: 0,
                failed_dials: 0,
            },
        );
        let neighbor_ep = udp_endpoint("203.0.114.5:42");
        assert!(handshake(&mut neighbor, &mut host, neighbor_ep, 1));
        let claimed = test_relay().local_id;
        let fill = |host: &mut FederationEngine, chunks: usize, now: u64, tag: u8| {
            // The first stranger shares the seed's subnet.
            for subnet in 113..121 {
                for n in 0..4 {
                    let ep = udp_endpoint(&format!("203.0.{subnet}.9:666"));
                    let nonce = [tag + n; 16];
                    for index in 0..chunks {
                        let frame = pb::AuthInit {
                            node: claimed.as_bytes(),
                            nonce: &nonce,
                            bucket: 0,
                            cookie: &host.cookie_tag(0, ep, &claimed, &nonce),
                            index: index as u32,
                            payload: &[0; AUTH_CHUNK_CAP],
                        }
                        .encode();
                        host.on_auth_init_chunk(ep, &frame, now);
                    }
                }
            }
        };
        // Spend the verification budget, then hold every assembly slot.
        fill(&mut host, AUTH_CHUNKS, 2_000, 0);
        assert_eq!(host.auth_work.0.len(), Limits::max_pending_handshakes());
        host.inbound_hs.clear();
        fill(&mut host, 1, 2_001, 100);
        assert_eq!(host.inbound_hs.len(), Limits::max_pending_handshakes());

        let other = udp_endpoint("192.0.2.1:42");
        assert!(!handshake(&mut stranger, &mut host, other, 2_002));
        assert!(handshake(&mut seed, &mut host, seed_ep, 2_002));
        assert!(host.has_neighbor(&seed.local_id));
        // A current neighbor can still reconnect after a restart.
        neighbor.neighbors.clear();
        neighbor.neighbor_by_ep.clear();
        assert!(handshake(&mut neighbor, &mut host, neighbor_ep, 2_002));
        assert!(host.is_known_address(neighbor_ep.addr.ip()));
        assert!(!host.is_known_address(other.addr.ip()));
    }

    #[test]
    fn one_neighbor_cannot_keep_the_relay_table_from_others() {
        let mut host = test_relay();
        let mut greedy = test_relay();
        let mut fair = test_relay();
        assert!(handshake(
            &mut greedy,
            &mut host,
            udp_endpoint("192.0.2.1:42"),
            1
        ));
        let advertise = |host: &mut FederationEngine, via: NodeId, now: u64| {
            let seed = SigningSeed::generate().unwrap();
            let pk = seed.public_key().unwrap();
            let id = pk.node_id();
            let edge = pb::Edge {
                relay: &via.short_relay_id(),
                cost: 1,
            }
            .encode();
            let payload = pb::LinkState {
                domain: LSA,
                neighbors: vec![&edge],
                origin: id.as_bytes(),
                sequence: 1,
                ..Default::default()
            }
            .encode();
            host.pending_pks.insert(id, (pk, now, via));
            host.handle_complete_lsa(via, signed(&seed, &payload, &[]).unwrap(), &[], now);
            host.pending_pks.clear();
            host.drain_outbox();
            host.lsas.contains_key(&id)
        };
        let share = |host: &FederationEngine, via: NodeId| {
            host.lsas
                .iter()
                .filter(|(id, lsa)| lsa.via == via && !host.neighbors.contains_key(id))
                .count()
        };
        // A relay with one neighbor learns the whole mesh through it.
        let spare = Limits::max_graph_relays() - 2;
        for _ in 0..spare {
            assert!(advertise(&mut host, greedy.local_id, 2));
        }
        assert!(!advertise(&mut host, greedy.local_id, 3));
        assert_eq!(host.relay_pks.len(), Limits::max_graph_relays());

        // A direct neighbor joins, and its relays can claim an equal share.
        assert!(handshake(
            &mut fair,
            &mut host,
            udp_endpoint("198.51.100.1:42"),
            4
        ));
        let admitted = (0..spare)
            .filter(|_| advertise(&mut host, fair.local_id, 5))
            .count();
        let (kept, gained) = (share(&host, greedy.local_id), share(&host, fair.local_id));
        assert_eq!((admitted, kept + gained), (gained, spare - 1));
        assert!(kept.abs_diff(gained) <= 1, "{kept} {gained}");
        // Neither side can now push the other out.
        for via in [greedy.local_id, fair.local_id] {
            assert!(!advertise(&mut host, via, 6));
        }
        assert!(host.has_neighbor(&greedy.local_id) && host.has_neighbor(&fair.local_id));
        assert_eq!(host.relay_pks.len(), Limits::max_graph_relays());
        assert_eq!(host.short_to_full.len(), Limits::max_graph_relays());

        // Entries of a departed neighbor give way first.
        let ep = host.neighbors[&greedy.local_id].ep;
        host.neighbors.remove(&greedy.local_id);
        host.neighbor_by_ep.remove(&ep);
        assert!(advertise(&mut host, fair.local_id, 7));
        assert_eq!(share(&host, fair.local_id), gained + 1);
    }

    #[test]
    fn handshake_limits_preserve_pending_work_and_consume_each_attempt_once() {
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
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
        let short = pb::NeighborHello {
            node: peer.as_bytes(),
            nonce: &[0; 16],
            padding: &[],
        }
        .encode();
        engine.on_peer_hello(ep, &short, 0);
        assert!(engine.drain_outbox().is_empty());
        for _ in 0..150 {
            engine.on_peer_hello(ep, &hello, 1);
        }
        let replies = engine.drain_outbox();
        assert_eq!(replies.len(), 150);
        assert!(replies.iter().all(|r| r.payload.len() <= hello.len()));
        let other = TrunkEndpoint {
            addr: "192.0.2.10:44".parse().unwrap(),
            ..ep
        };
        engine.on_peer_hello(other, &hello, 1);
        assert_eq!(engine.drain_outbox().len(), 1);
        engine.on_peer_hello(ep, &hello, 1001);
        assert_eq!(engine.drain_outbox().len(), 1);
        let chunk = |engine: &mut FederationEngine, ep: TrunkEndpoint, nonce: u8, index: u32| {
            let frame = pb::AuthInit {
                node: peer.as_bytes(),
                nonce: &[nonce; 16],
                bucket: 0,
                cookie: &engine.cookie_tag(0, ep, &peer, &[nonce; 16]),
                index,
                payload: &[0; AUTH_CHUNK_CAP],
            }
            .encode();
            engine.on_auth_init_chunk(ep, &frame, 1002);
        };
        for nonce in 0..10 {
            chunk(&mut engine, ep, nonce, 0);
        }
        let alias = TrunkEndpoint {
            addr: "[::1]:43".parse().unwrap(),
            ..ep
        };
        chunk(&mut engine, alias, 10, 0);
        assert_eq!(engine.inbound_hs.len(), Limits::pending_per_source());
        assert_eq!(engine.inbound_hs[0].init_nonce, [0; 16]);
        for _ in 0..2 {
            for index in 0..AUTH_CHUNKS {
                chunk(&mut engine, ep, 0, index as u32);
            }
        }
        assert_eq!(engine.auth_work.0.len(), 1);
        assert_eq!(engine.inbound_hs.len(), 3);
        for nonce in 1..=8 {
            for index in 0..AUTH_CHUNKS {
                chunk(&mut engine, ep, nonce, index as u32);
            }
        }
        assert_eq!(engine.auth_work.0.len(), 4);
        assert!(
            engine
                .auth_work
                .take(1002, other.addr, 4, Limits::max_pending_handshakes())
        );
        engine.on_tick(&[], 1002 + 2 * Limits::cookie_bucket_ms());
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
        link.pong(0, Limits::ping_interval_ms()); // Too late.
        link.ping(Limits::ping_interval_ms());
        assert_eq!(link.cost_ms(), 41);
        assert_eq!(choose(link.cost_ms()), 2);
        link.pong(0, Limits::ping_interval_ms() + 1);
        assert_eq!(link.cost_ms(), 41);
        for i in 1..=16 {
            let sent = i * Limits::ping_interval_ms();
            link.pong(sent, sent + 10);
            let cost = link.cost_ms();
            link.pong(sent, sent + 300); // No double credit.
            assert_eq!(cost, link.cost_ms());
            link.ping(sent + Limits::ping_interval_ms());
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
            None,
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
            "240.0.0.1:80",
            "198.19.0.1:80",
            "[64:ff9b::1]:80",
            "[64:ff9b:1::1]:80",
            "[fec0::1]:80",
            "[2002::1]:80",
        ] {
            gossip(&mut engine, "192.0.2.1:80", dst);
        }
        gossip(&mut engine, "127.0.0.1:8002", "[::ffff:127.0.0.1]:8000");
        assert!(engine.targets.is_empty());
        gossip(&mut engine, "127.0.0.1:8002", "[::ffff:127.0.0.1]:8001");
        let target = "127.0.0.1:8001".parse().unwrap();
        assert_eq!(engine.drain_needed_tcp_connectors(), [target]);
        // A distinct UDP subnet must not mask a duplicate TCP address.
        let ad = pb::Advertisement {
            relay: id.as_bytes(),
            udp: &encode_endpoint(Some("192.0.2.2:4001".parse().unwrap())),
            tcp: &encode_endpoint(Some(target)),
        }
        .encode();
        engine.on_gossip_relays(
            TrunkEndpoint {
                addr: "127.0.0.1:8002".parse().unwrap(),
                is_tcp: false,
            },
            &pb::Gossip { entries: vec![&ad] }.encode(),
        );
        assert_eq!(engine.targets.len(), 1);
        for tick in 1..=9 {
            engine.on_tick(&[], tick * Limits::dial_retry_interval_ms());
            engine.drain_outbox();
            engine.drain_needed_tcp_connectors();
        }
        gossip(&mut engine, "127.0.0.1:8002", "127.0.0.1:8001");
        assert!(!engine.wants_tcp(target));
        assert!(engine.targets.is_empty() && engine.outbound_hs.is_empty());
    }

    #[test]
    fn cached_and_fresh_presence_replies_share_fair_budgets_and_recover() {
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let target = NodeId([5; 48]);
        let mut relays = Vec::new();
        for port in [40, 41] {
            let pk = SigningSeed::generate().unwrap().public_key().unwrap();
            let id = pk.node_id();
            let ep = TrunkEndpoint {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                is_tcp: false,
            };
            engine.install_neighbor(
                id,
                RelayTier::Core,
                pk,
                ep,
                None,
                None,
                None,
                None,
                Secret::zeroed(),
                Secret::zeroed(),
                1,
                &[],
                0,
            );
            relays.push((id, ep));
        }
        let cached = SignedPresence {
            client_id: target,
            home_relay_id: relays[0].0,
            home_short: relays[0].0.short_relay_id(),
            slot_idx: 2,
            seq: 1,
            raw_signed_blob: vec![0; 4 * SIGNED_BLOB_CHUNK_CAP],
            expires_ms: 1000,
            is_volunteer: false,
        };
        engine.presence_by_client.insert(target, vec![cached; 4]);
        let live = [(target, 1)];
        for now in [100, 200] {
            engine.on_tick(&live, now);
            engine.drain_outbox();
            let before = engine.local_presence_seq;
            for &(id, ep) in &relays {
                let requester = id.short_relay_id();
                engine.directory.insert(
                    requester,
                    RouteNextHop {
                        neighbor_ep: ep,
                        total_cost_ms: 1,
                        hops: 1,
                    },
                );
                let q = pb::Query {
                    destination: &engine.local_short,
                    requester: &requester,
                    target: target.as_bytes(),
                    ttl: 1,
                    ..Default::default()
                }
                .encode();
                engine.on_route_query(id, &q, &live, now);
                let out = engine.drain_outbox();
                assert_eq!(out.len(), 2 * SIGNED_BLOB_CHUNKS);
                assert!(out.iter().all(|p| p.dst == ep));
                engine.on_route_query(id, &q, &live, now);
                assert!(engine.drain_outbox().is_empty());
            }
            assert_eq!(engine.query_replies_left, 0);
            assert_eq!(engine.local_presence_seq, before + 2);
        }
    }

    #[test]
    fn a_new_registration_is_published_during_a_full_refresh() {
        let mut engine = test_relay();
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
            .map(|i| (NodeId([i; 48]), u16::from(i)))
            .collect::<Vec<_>>();
        engine.on_tick(&clients, 100);
        assert_eq!(engine.local_presence_seq, Limits::presence_batch() as u64);
        let fresh = (NodeId([222; 48]), 222);
        engine.publish_local_client_presence(fresh.0, fresh.1, 101);
        assert!(engine.local_published_at.contains_key(&fresh));
    }

    #[test]
    fn presence_refresh_is_bounded_and_advances_under_churn() {
        let mut engine = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            None,
            &[],
            &[],
            None,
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
            .map(|i| (NodeId([i; 48]), u16::from(i)))
            .collect::<Vec<_>>();
        engine.on_tick(&clients, 100);
        assert_eq!(engine.local_presence_seq, Limits::presence_batch() as u64);
        assert!(engine.local_published_at.contains_key(&(clients[0].0, 1)));
        engine.local_published_at.clear();
        engine.on_tick(&clients, 200);
        assert_eq!(
            engine.local_presence_seq,
            (2 * Limits::presence_batch()) as u64
        );
        assert!(engine.local_published_at.contains_key(&(clients[32].0, 33)));
        assert_eq!(engine.publications_left, Limits::bind_reserve());
        engine.publish_local_client_presence(NodeId([222; 48]), 222, 201);
        assert!(
            engine
                .local_published_at
                .contains_key(&(NodeId([222; 48]), 222))
        );
        for _ in 0..Limits::outbox_capacity() + 1 {
            engine.enqueue(OutboundTrunkPacket {
                dst: ep,
                payload: Vec::new(),
            });
        }
        assert_eq!(engine.drain_outbox().len(), Limits::outbox_capacity());
    }

    fn drive_handshake_step(
        a: &mut FederationEngine,
        ep_of_a_seen_by_b: TrunkEndpoint,
        b: &mut FederationEngine,
        ep_of_b_seen_by_a: TrunkEndpoint,
        now_ms: u64,
    ) {
        for _ in 0..8 {
            let from_a = a.drain_outbox();
            let from_b = b.drain_outbox();
            if from_a.is_empty() && from_b.is_empty() {
                break;
            }
            for pkt in from_a {
                if pkt.dst == ep_of_b_seen_by_a {
                    b.on_packet(ep_of_a_seen_by_b, &pkt.payload, &[], now_ms);
                }
            }
            for pkt in from_b {
                if pkt.dst == ep_of_a_seen_by_b {
                    a.on_packet(ep_of_b_seen_by_a, &pkt.payload, &[], now_ms);
                }
            }
        }
    }

    #[test]
    fn volunteer_endpoint_validation_enforces_wan_scope_and_return_routability() {
        let core_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let core_ep = TrunkEndpoint {
            addr: core_addr,
            is_tcp: false,
        };
        let mut core = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(core_addr),
            None,
            &[],
            &[],
            Some(std::sync::Arc::new(|_| ConnectDecision::Deny)),
            true,
        )
        .unwrap();
        core.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });

        // 1. Non-global (RFC1918, CGNAT, loopback, link-local) volunteers are rejected.
        for bad_ip in [
            "10.0.0.5:47620",
            "100.64.1.5:47620",
            "127.0.0.1:47621",
            "169.254.1.5:47620",
        ] {
            let addr: SocketAddr = bad_ip.parse().unwrap();
            let ep = TrunkEndpoint {
                addr,
                is_tcp: false,
            };
            let mut vol = FederationEngine::new(
                SigningSeed::generate().unwrap(),
                Some(addr),
                None,
                &[core_addr],
                &[],
                None,
                false,
            )
            .unwrap();
            vol.on_tick(&[], 1_000);
            drive_handshake_step(&mut vol, ep, &mut core, core_ep, 1_000);
            assert_eq!(core.active_volunteer_count(), 0, "must reject {bad_ip}");
        }

        // 2. Spoofed advertised IP (different from return-routable source IP) is rejected.
        let real_addr: SocketAddr = "198.51.100.10:47620".parse().unwrap();
        let spoofed_adv: SocketAddr = "203.0.113.99:47620".parse().unwrap();
        let mut spoofer = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(spoofed_adv),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        spoofer.on_tick(&[], 2_000);
        drive_handshake_step(
            &mut spoofer,
            TrunkEndpoint {
                addr: real_addr,
                is_tcp: false,
            },
            &mut core,
            core_ep,
            2_000,
        );
        assert_eq!(core.active_volunteer_count(), 0);

        // 3. Valid global WAN volunteer advertising its own IP connects as Volunteer.
        let vol1_addr: SocketAddr = "198.51.100.10:47620".parse().unwrap();
        let vol1_ep = TrunkEndpoint {
            addr: vol1_addr,
            is_tcp: false,
        };
        let mut vol1 = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol1_addr),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol1.on_tick(&[], 3_000);
        drive_handshake_step(&mut vol1, vol1_ep, &mut core, core_ep, 3_000);
        // Send one authenticated frame (ping) to confirm PendingNeighbor on Core.
        vol1.on_tick(&[], 5_100);
        drive_handshake_step(&mut vol1, vol1_ep, &mut core, core_ep, 5_100);
        assert_eq!(core.active_volunteer_count(), 1);
        assert!(core.is_volunteer_neighbor(&vol1.local_id));

        // 4. Second volunteer from the same /24 is rejected.
        let same24_addr: SocketAddr = "198.51.100.42:47620".parse().unwrap();
        let same24_ep = TrunkEndpoint {
            addr: same24_addr,
            is_tcp: false,
        };
        let mut vol_dup24 = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(same24_addr),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol_dup24.on_tick(&[], 6_000);
        drive_handshake_step(&mut vol_dup24, same24_ep, &mut core, core_ep, 6_000);
        vol_dup24.on_tick(&[], 8_100);
        drive_handshake_step(&mut vol_dup24, same24_ep, &mut core, core_ep, 8_100);
        assert_eq!(core.active_volunteer_count(), 1);

        // 5. Volunteer from a distinct /24 is admitted.
        let vol2_addr: SocketAddr = "203.0.113.10:47620".parse().unwrap();
        let vol2_ep = TrunkEndpoint {
            addr: vol2_addr,
            is_tcp: false,
        };
        let mut vol2 = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol2_addr),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol2.on_tick(&[], 9_000);
        drive_handshake_step(&mut vol2, vol2_ep, &mut core, core_ep, 9_000);
        vol2.on_tick(&[], 11_100);
        drive_handshake_step(&mut vol2, vol2_ep, &mut core, core_ep, 11_100);
        assert_eq!(core.active_volunteer_count(), 2);
    }

    #[test]
    fn volunteer_probation_graduation_and_loss_demotion() {
        let core_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let core_ep = TrunkEndpoint {
            addr: core_addr,
            is_tcp: false,
        };
        let vol_addr: SocketAddr = "203.0.113.20:47620".parse().unwrap();
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };

        let mut core = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(core_addr),
            None,
            &[],
            &[],
            Some(std::sync::Arc::new(|_| ConnectDecision::Deny)),
            true,
        )
        .unwrap();
        core.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });
        let mut vol = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol_addr),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();

        let mut now = 1_000;
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core, core_ep, now);
        now += Limits::ping_interval_ms() + 100;
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core, core_ep, now);
        assert_eq!(core.active_volunteer_count(), 1);
        assert!(core.verified_volunteers(now).is_empty());

        // Complete probation_pongs() - 1 rounds: still in probation.
        for _ in 0..(VolunteerLimits::probation_pongs() - 1) {
            now += Limits::ping_interval_ms();
            core.on_tick(&[], now);
            drive_handshake_step(&mut core, core_ep, &mut vol, vol_ep, now + 15);
            assert!(core.verified_volunteers(now + 15).is_empty());
        }

        // Final probation pong graduates the volunteer to Verified.
        now += Limits::ping_interval_ms();
        core.on_tick(&[], now);
        drive_handshake_step(&mut core, core_ep, &mut vol, vol_ep, now + 15);
        let verified = core.verified_volunteers(now + 15);
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].relay_id, vol.local_id);
        assert_eq!(verified[0].udp_addr, Some(vol_addr));
        assert_eq!(verified[0].loss_bp, 0);

        // Drop a ping (no reply from volunteer): loss spikes above max_loss_bp -> demoted.
        now += Limits::ping_interval_ms();
        core.on_tick(&[], now);
        let _dropped = core.drain_outbox();
        now += Limits::ping_interval_ms();
        core.on_tick(&[], now);
        assert!(core.verified_volunteers(now).is_empty());
        assert_eq!(core.active_volunteer_count(), 1);
    }

    #[test]
    fn volunteers_are_isolated_from_core_lsa_gossip_hrw_and_eviction() {
        let core1_seed = SigningSeed::generate().unwrap();
        let core2_seed = SigningSeed::generate().unwrap();
        let core1_id = core1_seed.public_key().unwrap().node_id();
        let core2_id = core2_seed.public_key().unwrap().node_id();

        let core1_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let core2_addr: SocketAddr = "198.51.100.2:47620".parse().unwrap();
        let vol_addr: SocketAddr = "203.0.113.50:47620".parse().unwrap();
        let core1_ep = TrunkEndpoint {
            addr: core1_addr,
            is_tcp: false,
        };
        let core2_ep = TrunkEndpoint {
            addr: core2_addr,
            is_tcp: false,
        };
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };

        let hook: PeerConnectHook =
            std::sync::Arc::new(move |id| (id == core1_id || id == core2_id).into());
        let mut core1 = FederationEngine::new(
            core1_seed,
            Some(core1_addr),
            None,
            &[core2_addr],
            &[],
            Some(hook.clone()),
            true,
        )
        .unwrap();
        core1.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });
        let mut core2 = FederationEngine::new(
            core2_seed,
            Some(core2_addr),
            None,
            &[core1_addr],
            &[],
            Some(hook),
            true,
        )
        .unwrap();

        // Connect core1 <-> core2.
        let now = 1_000;
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now);
        core1.on_tick(&[], now + Limits::ping_interval_ms());
        drive_handshake_step(
            &mut core1,
            core1_ep,
            &mut core2,
            core2_ep,
            now + Limits::ping_interval_ms(),
        );
        assert_eq!(core1.known_graph_relays(), 2);

        // Connect volunteer to core1.
        let mut vol = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol_addr),
            None,
            &[core1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        let t = now + 4_000;
        vol.on_tick(&[], t);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, core1_ep, t);
        vol.on_tick(&[], t + Limits::ping_interval_ms());
        drive_handshake_step(
            &mut vol,
            vol_ep,
            &mut core1,
            core1_ep,
            t + Limits::ping_interval_ms(),
        );
        assert_eq!(core1.active_volunteer_count(), 1);

        // Core graph count & HRW hash ring NEVER include the volunteer.
        assert_eq!(core1.known_graph_relays(), 2);
        assert!(!core1.relay_pks.contains_key(&vol.local_id));
        for b in 1..=8u8 {
            let hrw = core1.select_hrw_relays(&NodeId([b; 48]), 10);
            assert!(!hrw.contains(&vol.local_id));
        }
        // Core1 still has a direct 1-hop route to the volunteer.
        assert_eq!(core1.next_hop(&vol.local_short).map(|r| r.hops), Some(1));

        // Volunteer can publish signed Presence for its own client, but NOT spoof core2 as home.
        let client_id = NodeId([0x55; 48]);
        let legit_blob = vol.sign_presence(client_id, 7, 1).unwrap();
        core1.handle_complete_presence(vol.local_id, legit_blob, t + 2_500);
        let cached = core1.cached_presence(&client_id, t + 2_500);
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].home_relay_id, vol.local_id);

        let spoof_client = NodeId([0x66; 48]);
        let spoof_blob = core2.sign_presence(spoof_client, 9, 1).unwrap();
        core1.handle_complete_presence(vol.local_id, spoof_blob, t + 2_500);
        assert!(core1.cached_presence(&spoof_client, t + 2_500).is_empty());

        // Core1's LSA does NOT include the volunteer and does NOT get sent to the volunteer.
        core1.drain_outbox();
        core1.originate_and_flood_local_lsa(t + 3_000);
        let out = core1.drain_outbox();
        assert!(!out.is_empty());
        assert!(out.iter().all(|p| p.dst == core2_ep));
        assert!(
            core2
                .lsas
                .get(&core1.local_id)
                .is_none_or(|lsa| { !lsa.neighbors.iter().any(|(s, _)| *s == vol.local_short) })
        );

        // Core1's Core relay_pks table is full at max_graph_relays(); adding another volunteer
        // succeeds in the separate volunteer pool and NEVER evicts any Core relay!
        while core1.relay_pks.len() < Limits::max_graph_relays() {
            let extra = SigningSeed::generate().unwrap().public_key().unwrap();
            assert!(core1.register_relay_pk(extra.node_id(), extra));
        }
        let core_pks_before = core1.relay_pks.len();
        let vol2_addr: SocketAddr = "198.51.101.50:47620".parse().unwrap();
        let vol2_ep = TrunkEndpoint {
            addr: vol2_addr,
            is_tcp: false,
        };
        let mut vol2 = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol2_addr),
            None,
            &[core1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol2.on_tick(&[], t + 4_000);
        drive_handshake_step(&mut vol2, vol2_ep, &mut core1, core1_ep, t + 4_000);
        vol2.on_tick(&[], t + 6_100);
        drive_handshake_step(&mut vol2, vol2_ep, &mut core1, core1_ep, t + 6_100);
        assert_eq!(core1.active_volunteer_count(), 2);
        assert_eq!(core1.relay_pks.len(), core_pks_before);
        assert!(core1.neighbors.contains_key(&core2.local_id));
    }

    #[test]
    fn volunteer_offline_expiry_and_reconnect_reenters_probation_cleanly() {
        let core_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let core_ep = TrunkEndpoint {
            addr: core_addr,
            is_tcp: false,
        };
        let vol_addr: SocketAddr = "203.0.113.77:47620".parse().unwrap();
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };

        let mut core = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(core_addr),
            None,
            &[],
            &[],
            Some(std::sync::Arc::new(|_| ConnectDecision::Deny)),
            true,
        )
        .unwrap();
        core.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });
        let vol_root = [0x42u8; 32];
        let mut vol = FederationEngine::new(
            SigningSeed::derive_from_root(&vol_root),
            Some(vol_addr),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();

        // 1. Connect and graduate to Verified.
        let mut now = 1_000;
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core, core_ep, now);
        now += Limits::ping_interval_ms() + 100;
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core, core_ep, now);
        for _ in 0..VolunteerLimits::probation_pongs() {
            now += Limits::ping_interval_ms();
            core.on_tick(&[], now);
            drive_handshake_step(&mut core, core_ep, &mut vol, vol_ep, now + 10);
        }
        assert_eq!(core.verified_volunteers(now + 10).len(), 1);

        // Publish a client presence record through the volunteer.
        let client_id = NodeId([0x77; 48]);
        let blob = vol.sign_presence(client_id, 3, 1).unwrap();
        core.handle_complete_presence(vol.local_id, blob, now + 10);
        assert_eq!(core.cached_presence(&client_id, now + 10).len(), 1);

        // 2. Volunteer goes offline past neighbor_timeout_ms: expired, presence & subnet slot freed.
        now += Limits::neighbor_timeout_ms(false) + 500;
        core.on_tick(&[], now);
        assert_eq!(core.active_volunteer_count(), 0);
        assert!(core.verified_volunteers(now).is_empty());
        assert!(core.cached_presence(&client_id, now).is_empty());
        assert!(core.volunteer_subnets.is_empty());

        // 3. Volunteer comes back online (restarted instance with same identity & IP):
        //    re-enters Probation cleanly and re-graduates after probation_pongs().
        let mut vol_restarted = FederationEngine::new(
            SigningSeed::derive_from_root(&vol_root),
            Some(vol_addr),
            None,
            &[core_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        now += 1_000;
        vol_restarted.on_tick(&[], now);
        drive_handshake_step(&mut vol_restarted, vol_ep, &mut core, core_ep, now);
        now += Limits::ping_interval_ms() + 100;
        vol_restarted.on_tick(&[], now);
        drive_handshake_step(&mut vol_restarted, vol_ep, &mut core, core_ep, now);
        assert_eq!(core.active_volunteer_count(), 1);
        assert!(core.verified_volunteers(now).is_empty());

        for _ in 0..VolunteerLimits::probation_pongs() {
            now += Limits::ping_interval_ms();
            core.on_tick(&[], now);
            drive_handshake_step(&mut core, core_ep, &mut vol_restarted, vol_ep, now + 10);
        }
        let verified = core.verified_volunteers(now + 10);
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].relay_id, vol_restarted.local_id);
    }

    #[test]
    fn core_catalog_syncs_verified_volunteers_worldwide_and_expires_offline() {
        let core1_seed = SigningSeed::generate().unwrap();
        let core2_seed = SigningSeed::generate().unwrap();
        let core1_id = core1_seed.public_key().unwrap().node_id();
        let core2_id = core2_seed.public_key().unwrap().node_id();
        let core1_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let core2_addr: SocketAddr = "198.51.100.2:47620".parse().unwrap();
        let vol_addr: SocketAddr = "203.0.113.88:47620".parse().unwrap();
        let core1_ep = TrunkEndpoint {
            addr: core1_addr,
            is_tcp: false,
        };
        let core2_ep = TrunkEndpoint {
            addr: core2_addr,
            is_tcp: false,
        };
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };

        let hook: PeerConnectHook =
            std::sync::Arc::new(move |id| (id == core1_id || id == core2_id).into());
        let mut core1 = FederationEngine::new(
            core1_seed,
            Some(core1_addr),
            None,
            &[core2_addr],
            &[],
            Some(hook.clone()),
            true,
        )
        .unwrap();
        core1.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });
        let mut core2 = FederationEngine::new(
            core2_seed,
            Some(core2_addr),
            None,
            &[core1_addr],
            &[],
            Some(hook),
            true,
        )
        .unwrap();
        core2.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });

        let mut now = 1_000;
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now);
        now += Limits::ping_interval_ms();
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now);

        // Volunteer connects to core1 and graduates to Verified.
        let mut vol = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol_addr),
            None,
            &[core1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        now += 1_000;
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, core1_ep, now);
        now += Limits::ping_interval_ms();
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, core1_ep, now);
        for _ in 0..VolunteerLimits::probation_pongs() {
            now += Limits::ping_interval_ms();
            core1.on_tick(&[], now);
            drive_handshake_step(&mut core1, core1_ep, &mut vol, vol_ep, now + 10);
        }
        assert_eq!(core1.verified_volunteers(now + 10).len(), 1);

        // Core1 syncs catalog to Core2 over authenticated Core trunk.
        core1.broadcast_volunteer_catalog(now + 10);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now + 20);
        let sample = core2.sample_global_volunteers(now + 20, &[7u8; 16]);
        assert_eq!(sample.udp, vec![vol_addr]);
        // Volunteer still never enters Core2's LSA/HRW/relay_pks.
        assert!(!core2.relay_pks.contains_key(&vol.local_id));
        assert!(!core2.lsas.contains_key(&vol.local_id));

        // Volunteer attempting to inject a fake catalog into Core1 is ignored.
        let fake_ep = encode_endpoint(Some("203.0.114.99:47620".parse().unwrap()));
        let fake_body = pb::RelaysReply {
            nonce: &[],
            udp: vec![fake_ep.as_slice()],
            tcp: vec![],
            webrtc: vec![],
            wss: vec![],
            origin: &[],
            sequence: 0,
            mac: &[],
        }
        .try_encode()
        .unwrap();
        core1.on_volunteer_catalog(vol.local_id, &fake_body, now + 30);
        let c1_sample = core1.sample_global_volunteers(now + 30, &[9u8; 16]);
        assert!(
            !c1_sample
                .udp
                .contains(&"203.0.114.99:47620".parse().unwrap())
        );

        // Remote catalog entry expires cleanly on Core2 after remote_catalog_ttl_ms().
        let later = now + VolunteerLimits::remote_catalog_ttl_ms() + 1_000;
        let expired = core2.sample_global_volunteers(later, &[7u8; 16]);
        assert!(expired.udp.is_empty());
    }

    #[test]
    fn volunteer_canary_gating_demotes_blackhole_and_syncs_webrtc_endpoints() {
        let core1_seed = SigningSeed::generate().unwrap();
        let core2_seed = SigningSeed::generate().unwrap();
        let core1_id = core1_seed.public_key().unwrap().node_id();
        let core2_id = core2_seed.public_key().unwrap().node_id();
        let core1_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let core2_addr: SocketAddr = "198.51.100.2:47620".parse().unwrap();
        let vol_addr: SocketAddr = "203.0.113.40:47620".parse().unwrap();
        let vol_webrtc: SocketAddr = "203.0.113.40:47621".parse().unwrap();
        let core1_ep = TrunkEndpoint {
            addr: core1_addr,
            is_tcp: false,
        };
        let core2_ep = TrunkEndpoint {
            addr: core2_addr,
            is_tcp: false,
        };
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };

        let hook: PeerConnectHook =
            std::sync::Arc::new(move |id| (id == core1_id || id == core2_id).into());
        let mut core1 = FederationEngine::new(
            core1_seed,
            Some(core1_addr),
            None,
            &[core2_addr],
            &[],
            Some(hook.clone()),
            true,
        )
        .unwrap();
        core1.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: true,
        });
        let mut core2 = FederationEngine::new(
            core2_seed,
            Some(core2_addr),
            None,
            &[core1_addr],
            &[],
            Some(hook),
            true,
        )
        .unwrap();
        core2.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: true,
        });

        let mut now = 1_000;
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now);
        now += Limits::ping_interval_ms();
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now);

        // 1. Spoofed WebRTC IP (different from observed source IP) is rejected.
        let mut spoofer = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol_addr),
            None,
            &[core1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        spoofer.set_adv_webrtc(Some("198.51.100.99:47621".parse().unwrap()));
        spoofer.on_tick(&[], now);
        drive_handshake_step(&mut spoofer, vol_ep, &mut core1, core1_ep, now);
        assert_eq!(core1.active_volunteer_count(), 0);

        // 2. Honest volunteer with matching UDP + WebRTC passes 3 trunk pongs,
        //    but stays unverified until its canary passes.
        let mut vol = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol_addr),
            None,
            &[core1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol.set_adv_webrtc(Some(vol_webrtc));
        vol.set_adv_wss(Some("Edge-Pool.Example.COM:443".to_string()));
        now += 1_000;
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, core1_ep, now);
        now += Limits::ping_interval_ms();
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, core1_ep, now);
        for _ in 0..VolunteerLimits::probation_pongs() {
            now += Limits::ping_interval_ms();
            core1.on_tick(&[], now);
            drive_handshake_step(&mut core1, core1_ep, &mut vol, vol_ep, now + 10);
        }
        assert!(core1.verified_volunteers(now + 10).is_empty());

        let due = core1.volunteers_needing_canary(now + 10, &HashSet::new(), 4);
        assert_eq!(
            due,
            vec![CanaryTarget {
                relay_id: vol.local_id,
                addr: vol_addr,
                ep_ip: vol_addr.ip(),
                is_tcp: false,
                wss: Some("edge-pool.example.com:443".to_string()),
            }]
        );
        core1.mark_canary_started(vol.local_id, true, now + 10);

        // 2b. Primary canary passes while WSS multi-DNS fails: UDP+WebRTC graduate,
        //     but WSS stays excluded until its own multi-DNS check passes.
        core1.record_canary_result(vol.local_id, true, Some(false), now + 15);
        let verified_no_wss = core1.verified_volunteers(now + 15);
        assert_eq!(verified_no_wss.len(), 1);
        assert_eq!(verified_no_wss[0].webrtc_addr, Some(vol_webrtc));
        assert_eq!(verified_no_wss[0].wss_addr, None);
        assert!(
            core1
                .sample_global_volunteers(now + 15, &[3u8; 16])
                .wss
                .is_empty()
        );

        // 2c. Once WSS multi-DNS passes, wss_addr is exposed and synced to Core2.
        core1.record_canary_result(vol.local_id, true, Some(true), now + 20);

        let verified = core1.verified_volunteers(now + 20);
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].webrtc_addr, Some(vol_webrtc));
        assert_eq!(
            verified[0].wss_addr.as_deref(),
            Some("edge-pool.example.com:443")
        );

        // 3. Core1 syncs UDP, WebRTC, and WSS endpoints to Core2.
        core1.broadcast_volunteer_catalog(now + 20);
        drive_handshake_step(&mut core1, core1_ep, &mut core2, core2_ep, now + 30);
        let c2_sample = core2.sample_global_volunteers(now + 30, &[3u8; 16]);
        assert_eq!(c2_sample.udp, vec![vol_addr]);
        assert_eq!(c2_sample.webrtc, vec![vol_webrtc]);
        assert_eq!(c2_sample.wss, vec!["edge-pool.example.com:443".to_string()]);

        // 4. Failed canary immediately demotes volunteer (including WSS) back to unverified.
        core1.record_canary_result(vol.local_id, false, Some(false), now + 40);
        assert!(core1.verified_volunteers(now + 40).is_empty());
        let demoted = core1.sample_global_volunteers(now + 40, &[3u8; 16]);
        assert!(demoted.webrtc.is_empty());
        assert!(demoted.wss.is_empty());
    }

    #[test]
    fn catalog_sync_prevents_ghost_ping_pong_and_withdraws_across_core_hops() {
        let c1_seed = SigningSeed::generate().unwrap();
        let c2_seed = SigningSeed::generate().unwrap();
        let c3_seed = SigningSeed::generate().unwrap();
        let c1_id = c1_seed.public_key().unwrap().node_id();
        let c2_id = c2_seed.public_key().unwrap().node_id();
        let c3_id = c3_seed.public_key().unwrap().node_id();
        let c1_addr: SocketAddr = "198.51.100.1:47620".parse().unwrap();
        let c2_addr: SocketAddr = "198.51.100.2:47620".parse().unwrap();
        let c3_addr: SocketAddr = "198.51.100.3:47620".parse().unwrap();
        let vol_addr: SocketAddr = "203.0.113.55:47620".parse().unwrap();
        let c1_ep = TrunkEndpoint {
            addr: c1_addr,
            is_tcp: false,
        };
        let c2_ep = TrunkEndpoint {
            addr: c2_addr,
            is_tcp: false,
        };
        let c3_ep = TrunkEndpoint {
            addr: c3_addr,
            is_tcp: false,
        };
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };

        let hook: PeerConnectHook =
            std::sync::Arc::new(move |id| (id == c1_id || id == c2_id || id == c3_id).into());
        let mk_core = |seed, addr, peers: &[SocketAddr]| {
            let mut e =
                FederationEngine::new(seed, Some(addr), None, peers, &[], Some(hook.clone()), true)
                    .unwrap();
            e.set_volunteer_policy(VolunteerPolicy {
                enabled: true,
                allow_non_global: false,
                require_canary: false,
            });
            e
        };
        // Chain topology: Core1 <-> Core2 <-> Core3 (Core1 and Core3 are NOT direct neighbors).
        let mut core1 = mk_core(c1_seed, c1_addr, &[c2_addr]);
        let mut core2 = mk_core(c2_seed, c2_addr, &[c1_addr, c3_addr]);
        let mut core3 = mk_core(c3_seed, c3_addr, &[c2_addr]);

        let mut now = 1_000;
        for _ in 0..4 {
            core1.on_tick(&[], now);
            core2.on_tick(&[], now);
            core3.on_tick(&[], now);
            drive_handshake_step(&mut core1, c1_ep, &mut core2, c2_ep, now);
            drive_handshake_step(&mut core2, c2_ep, &mut core3, c3_ep, now);
            drive_handshake_step(&mut core1, c1_ep, &mut core2, c2_ep, now);
            now += Limits::ping_interval_ms();
        }
        // Core3 must know Core1 via LSA so it accepts Core1's flooded volunteer catalog.
        assert!(core3.short_to_full.contains_key(&core1.local_short));

        // Attach Volunteer V to Core1 and graduate via 3 pongs.
        let mut vol = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            Some(vol_addr),
            None,
            &[c1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, c1_ep, now);
        now += Limits::ping_interval_ms();
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, c1_ep, now);
        for _ in 0..VolunteerLimits::probation_pongs() {
            now += Limits::ping_interval_ms();
            core1.on_tick(&[], now);
            drive_handshake_step(&mut core1, c1_ep, &mut vol, vol_ep, now + 10);
        }

        // Sync Core1 -> Core2 -> Core3 (multi-hop flood without dropping Core2's forward).
        let deliver_chain = |c1: &mut FederationEngine,
                             c2: &mut FederationEngine,
                             c3: &mut FederationEngine,
                             t: u64| {
            for _ in 0..8 {
                let p1 = c1.drain_outbox();
                let p2 = c2.drain_outbox();
                let p3 = c3.drain_outbox();
                if p1.is_empty() && p2.is_empty() && p3.is_empty() {
                    break;
                }
                for pkt in p1 {
                    if pkt.dst == c2_ep {
                        c2.on_packet(c1_ep, &pkt.payload, &[], t);
                    }
                }
                for pkt in p2 {
                    if pkt.dst == c1_ep {
                        c1.on_packet(c2_ep, &pkt.payload, &[], t);
                    } else if pkt.dst == c3_ep {
                        c3.on_packet(c2_ep, &pkt.payload, &[], t);
                    }
                }
                for pkt in p3 {
                    if pkt.dst == c2_ep {
                        c2.on_packet(c3_ep, &pkt.payload, &[], t);
                    }
                }
            }
        };
        core1.broadcast_volunteer_catalog(now + 20);
        deliver_chain(&mut core1, &mut core2, &mut core3, now + 40);
        assert_eq!(
            core2.sample_global_volunteers(now + 40, &[1u8; 16]).udp,
            vec![vol_addr]
        );
        assert_eq!(
            core3.sample_global_volunteers(now + 40, &[1u8; 16]).udp,
            vec![vol_addr]
        );

        // Even after Core2 broadcasts its own catalog back to Core1, Core1 MUST NOT
        // learn its own volunteer back into remote_catalog (zero ghost ping-pong!).
        core2.broadcast_volunteer_catalog(now + 50);
        deliver_chain(&mut core1, &mut core2, &mut core3, now + 60);

        // Volunteer V dies on Core1 -> Core1 withdraws immediately across Core2 -> Core3.
        core1.disconnect_relay(vol.local_id, now + 70);
        core1.broadcast_volunteer_catalog(now + 80);
        deliver_chain(&mut core1, &mut core2, &mut core3, now + 100);
        assert!(
            core1
                .sample_global_volunteers(now + 100, &[1u8; 16])
                .udp
                .is_empty(),
            "dead volunteer must not bounce back into Core1"
        );
        assert!(
            core2
                .sample_global_volunteers(now + 100, &[1u8; 16])
                .udp
                .is_empty(),
            "dead volunteer must withdraw immediately on Core2"
        );
        assert!(
            core3
                .sample_global_volunteers(now + 100, &[1u8; 16])
                .udp
                .is_empty(),
            "dead volunteer must withdraw immediately on Core3"
        );
    }

    #[test]
    fn volunteer_presence_cannot_evict_core_and_resolves_port_only_vps_ads() {
        let c1_seed = SigningSeed::generate().unwrap();
        let c2_seed = SigningSeed::generate().unwrap();
        let c1_id = c1_seed.public_key().unwrap().node_id();
        let c2_id = c2_seed.public_key().unwrap().node_id();
        let c1_addr: SocketAddr = "198.51.100.10:47620".parse().unwrap();
        let c2_addr: SocketAddr = "198.51.100.11:47620".parse().unwrap();
        let vol_addr: SocketAddr = "203.0.113.50:47620".parse().unwrap();
        let c1_ep = TrunkEndpoint {
            addr: c1_addr,
            is_tcp: false,
        };
        let c2_ep = TrunkEndpoint {
            addr: c2_addr,
            is_tcp: false,
        };
        let vol_ep = TrunkEndpoint {
            addr: vol_addr,
            is_tcp: false,
        };
        let hook: PeerConnectHook =
            std::sync::Arc::new(move |id| (id == c1_id || id == c2_id).into());

        let mut core1 = FederationEngine::new(
            c1_seed,
            Some(c1_addr),
            None,
            &[c2_addr],
            &[],
            Some(hook.clone()),
            true,
        )
        .unwrap();
        core1.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: false,
            require_canary: false,
        });
        let mut core2 = FederationEngine::new(
            c2_seed,
            Some(c2_addr),
            None,
            &[c1_addr],
            &[],
            Some(hook),
            true,
        )
        .unwrap();

        let mut now = 1_000;
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, c1_ep, &mut core2, c2_ep, now);
        now += Limits::ping_interval_ms();
        core1.on_tick(&[], now);
        drive_handshake_step(&mut core1, c1_ep, &mut core2, c2_ep, now);

        // Volunteer on a VPS binds 0.0.0.0:443 (TCP) & 0.0.0.0:47621 (WebRTC) with no explicit public IP.
        let mut vol = FederationEngine::new(
            SigningSeed::generate().unwrap(),
            None,
            Some("0.0.0.0:443".parse().unwrap()),
            &[c1_addr],
            &[],
            None,
            false,
        )
        .unwrap();
        vol.set_adv_webrtc(Some("0.0.0.0:47621".parse().unwrap()));
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, c1_ep, now);
        now += Limits::ping_interval_ms();
        vol.on_tick(&[], now);
        drive_handshake_step(&mut vol, vol_ep, &mut core1, c1_ep, now);
        for _ in 0..VolunteerLimits::probation_pongs() {
            now += Limits::ping_interval_ms();
            core1.on_tick(&[], now);
            drive_handshake_step(&mut core1, c1_ep, &mut vol, vol_ep, now + 10);
        }
        // Core1 automatically resolved the unspecified port-only ads onto the verified trunk IP.
        let verified = core1.verified_volunteers(now + 10);
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].udp_addr, Some(vol_addr));
        assert_eq!(
            verified[0].tcp_addr,
            Some("203.0.113.50:443".parse().unwrap())
        );
        assert_eq!(
            verified[0].webrtc_addr,
            Some("203.0.113.50:47621".parse().unwrap())
        );

        // Core2 publishes legitimate presence for `victim`, then malicious Volunteer floods
        // 5 distinct fake slots for `victim` — Core2's record MUST survive intact!
        let victim = NodeId([0xab; 48]);
        let core_blob = core2.sign_presence(victim, 1, 1).unwrap();
        core1.handle_complete_presence(c2_id, core_blob, now + 20);
        for slot in 10..15u16 {
            let fake_blob = vol.sign_presence(victim, slot, u64::from(slot)).unwrap();
            core1.handle_complete_presence(vol.local_id, fake_blob, now + 25);
        }
        let cached = core1.cached_presence(&victim, now + 30);
        assert!(
            cached.iter().any(|p| p.home_relay_id == c2_id),
            "volunteer presence flood must never evict a Core presence record"
        );
        let vol_slots = cached
            .iter()
            .filter(|p| p.home_relay_id == vol.local_id)
            .count();
        assert_eq!(
            vol_slots,
            VolunteerLimits::max_volunteer_presence_per_client()
        );
        assert_eq!(core1.total_volunteer_presence, vol_slots);
        assert_eq!(core1.total_presence_records, cached.len());
    }

    #[test]
    fn volunteer_duplicate_endpoint_is_rejected_without_flooding_core_duplicate_events() {
        let mut core2_a = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x33; 32]),
            Some("198.51.100.10:47620".parse().unwrap()),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut core2_b = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x33; 32]),
            Some("198.51.100.11:47620".parse().unwrap()),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut vol_a = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x44; 32]),
            Some("203.0.113.10:47620".parse().unwrap()),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut vol_b = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x44; 32]),
            Some("203.0.113.11:47620".parse().unwrap()),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();

        // Restrict Core tier to core2's ID and enable volunteer intake.
        let c2_id = core2_a.local_id;
        let hook: PeerConnectHook = std::sync::Arc::new(move |id| (id == c2_id).into());
        let mut core = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x11; 32]),
            Some("198.51.100.1:47620".parse().unwrap()),
            None,
            &[],
            &[],
            Some(hook),
            false,
        )
        .unwrap();
        core.set_volunteer_policy(VolunteerPolicy {
            enabled: true,
            allow_non_global: true,
            require_canary: false,
        });

        let vol_ep1 = udp_endpoint("203.0.113.10:47620");
        let vol_ep2 = udp_endpoint("203.0.113.11:47620");
        let core2_ep1 = udp_endpoint("198.51.100.10:47620");
        let core2_ep2 = udp_endpoint("198.51.100.11:47620");

        // Volunteer connects from vol_ep1; same-seed volunteer dialing from vol_ep2 is
        // deterministically rejected without emitting a Core duplicate alert.
        assert!(handshake(&mut vol_a, &mut core, vol_ep1, 10));
        assert_eq!(core.neighbor_id(vol_ep1), Some(vol_a.local_id));
        assert!(core.drain_duplicate_events().is_empty());

        vol_b.start_handshake(vol_ep2, 20);
        deliver(&mut vol_b, &mut core, vol_ep2, 20);
        deliver(&mut core, &mut vol_b, vol_ep2, 20);
        deliver(&mut vol_b, &mut core, vol_ep2, 20);
        assert!(core.drain_outbox().is_empty());
        assert_eq!(core.neighbor_id(vol_ep1), Some(vol_a.local_id));
        assert!(core.neighbor_id(vol_ep2).is_none());
        assert!(
            core.drain_duplicate_events().is_empty(),
            "untrusted volunteer endpoint conflict must not spam Core duplicate_events"
        );

        // A genuine Core relay duplicate still records DuplicateRelayEndpoint.
        assert!(handshake(&mut core2_a, &mut core, core2_ep1, 30));
        assert!(core.drain_duplicate_events().is_empty());
        core2_b.start_handshake(core2_ep2, 40);
        deliver(&mut core2_b, &mut core, core2_ep2, 40);
        deliver(&mut core, &mut core2_b, core2_ep2, 40);
        deliver(&mut core2_b, &mut core, core2_ep2, 40);
        assert!(core.drain_outbox().is_empty());
        assert_eq!(core.neighbor_id(core2_ep1), Some(core2_a.local_id));
        assert!(core.neighbor_id(core2_ep2).is_none());
        assert_eq!(
            core.drain_duplicate_events(),
            vec![RelayDuplicateEvent::DuplicateRelayEndpoint {
                relay_id: core2_a.local_id,
                active_endpoint: core2_ep1.addr,
                conflicting_endpoint: core2_ep2.addr,
            }]
        );
    }

    #[test]
    fn relay_auth_hook_waiting_auth_and_immediate_wakeup() {
        let ep_r2 = TrunkEndpoint {
            addr: "203.0.113.2:443".parse().unwrap(),
            is_tcp: false,
        };
        let ep_r1 = TrunkEndpoint {
            addr: "198.51.100.1:443".parse().unwrap(),
            is_tcp: false,
        };
        let mut r1 = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x31; 32]),
            Some(ep_r1.addr),
            None,
            &[ep_r2.addr],
            &[],
            None,
            false,
        )
        .unwrap();
        let mut r2 = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x32; 32]),
            Some(ep_r2.addr),
            None,
            &[],
            &[],
            None,
            false,
        )
        .unwrap();
        let r1_id = r1.local_id;

        let approved = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let approved_hook = std::sync::Arc::clone(&approved);
        r2.set_relay_connect_hook(Some(std::sync::Arc::new(move |_| {
            if approved_hook.load(std::sync::atomic::Ordering::Acquire) {
                ConnectDecision::Allow
            } else {
                ConnectDecision::waiting_auth()
            }
        })));

        // R1 dials R2 -> R2 replies with compact WaitingAuth(PENDING), not NeighborCookie.
        r1.on_tick(&[], 100);
        let hellos = r1.drain_outbox();
        assert_eq!(hellos.len(), 1);
        let hello_len = hellos[0].payload.len();
        assert_eq!(
            pb::packet_kind(&hellos[0].payload),
            pb::PACKET_NEIGHBOR_HELLO
        );
        r2.on_packet(ep_r1, &hellos[0].payload, &[], 100);

        let replies = r2.drain_outbox();
        assert_eq!(replies.len(), 1);
        assert_eq!(
            pb::packet_kind(&replies[0].payload),
            pb::PACKET_WAITING_AUTH
        );
        assert!(
            replies[0].payload.len() < hello_len,
            "WaitingAuth reply must be strictly smaller than NeighborHello"
        );
        let msg = pb::WaitingAuth::read(&replies[0].payload).unwrap();
        assert_eq!(msg.retry_after_ms, AuthWait::default_retry_ms());
        assert_eq!(msg.status, pb::AUTH_WAIT_PENDING);

        // R1 processes WaitingAuth(PENDING): backs off without re-dialing before 2s.
        r1.on_packet(ep_r2, &replies[0].payload, &[], 100);
        r1.on_tick(&[], 1_000);
        assert!(
            r1.drain_outbox().is_empty(),
            "R1 must respect WaitingAuth backoff until retry_after_ms"
        );
        assert_eq!(r1.active_neighbor_count(), 0);

        // R2 approves R1 early and triggers immediate wakeup -> sends AUTH_WAIT_READY.
        approved.store(true, std::sync::atomic::Ordering::Release);
        r2.notify_relay_auth_updated(r1_id, 500);
        let wakeups = r2.drain_outbox();
        assert_eq!(wakeups.len(), 1);
        let wmsg = pb::WaitingAuth::read(&wakeups[0].payload).unwrap();
        assert_eq!(wmsg.status, pb::AUTH_WAIT_READY);

        // R1 receives AUTH_WAIT_READY -> immediately dials and finishes full handshake.
        r1.on_packet(ep_r2, &wakeups[0].payload, &[], 500);
        for step in 0..6 {
            let t = 510 + step * 10;
            for pkt in r1.drain_outbox() {
                r2.on_packet(ep_r1, &pkt.payload, &[], t);
            }
            for pkt in r2.drain_outbox() {
                r1.on_packet(ep_r2, &pkt.payload, &[], t);
            }
        }
        assert_eq!(r1.active_neighbor_count(), 1);
        assert_eq!(r2.active_neighbor_count(), 1);
    }

    #[test]
    fn full_stream_segment_fits_in_single_inter_relay_trunk_frame() {
        let ep = udp_endpoint("198.51.101.10:47620");
        let mut a = test_relay();
        let b = test_relay();
        a.install_neighbor(
            b.local_id,
            RelayTier::Core,
            b.local_pk,
            ep,
            None,
            None,
            None,
            None,
            Secret(Box::new([1; 32])),
            Secret(Box::new([2; 32])),
            1,
            &[],
            0,
        );

        // Worst-case encoded Stream DATA segment with max stream_id, max seq/ack,
        // full 64-bit SACK, max 64-segment window, and 936 B payload,
        // wrapped through real Chunk -> Record -> RelayTrunk -> wrap_trunk codecs.
        let stream_payload = vec![0x5a; ncmesh::sys::MESH_STREAM_TRUNK_PAYLOAD];
        let hdr = ncmesh::sys::mesh_stream_header {
            flags: ncmesh::sys::MESH_STREAM_FLAG_DATA | ncmesh::sys::MESH_STREAM_FLAG_ACK,
            port: 0,
            stream_id: u64::MAX,
            seq: ncmesh::sys::MESH_STREAM_MAX_SEGS - 1,
            ack_next: ncmesh::sys::MESH_STREAM_MAX_SEGS,
            sack_bits: u64::MAX,
            rwnd_segs: ncmesh::sys::MESH_STREAM_MAX_WINDOW,
            payload_len: stream_payload.len() as u32,
        };
        let mut stream_buf = [0u8; ncmesh::sys::MESH_CHUNK];
        let stream_len = unsafe {
            ncmesh::sys::mesh_stream_encode(stream_buf.as_mut_ptr(), &hdr, stream_payload.as_ptr())
        } as usize;
        assert!(stream_len > 0);

        let chunk = pb::Chunk {
            channel: 1,
            base: u64::MAX,
            total: stream_len as u32,
            index: 0,
            payload: &stream_buf[..stream_len],
        }
        .encode();
        let sealed = vec![0xcc; chunk.len() + ncmesh::sys::MESH_AEAD_TAG_SIZE];
        let record_pkt = pb::Record {
            record_type: 3,
            sender: 1,
            session: &[0x11; 48],
            number: u64::MAX,
            sealed: &sealed,
        }
        .encode();

        let trunk_hdr = ncmesh::RelayTrunkHeader {
            hop_ttl: 3,
            src_relay: [0xaa; 8],
            dst_relay: [0xbb; 8],
            src_slot: u16::MAX,
            dst_slot: u16::MAX,
        };
        let mut trunk_buf = [0u8; UDP_CAP];
        let trunk_len =
            ncmesh::relay_trunk_encode(&trunk_hdr, &record_pkt, &mut trunk_buf).unwrap();
        assert!(
            trunk_len <= TRUNK_BODY,
            "worst-case stream trunk packet ({trunk_len} B) must fit in TRUNK_BODY ({TRUNK_BODY} B)"
        );

        let mut admitted_count = 0;
        let frames = a
            .wrap_trunk(ep, &trunk_buf[..trunk_len], |count, _| {
                admitted_count = count;
                true
            })
            .unwrap();
        assert_eq!(admitted_count, 1);
        assert_eq!(
            frames.len(),
            1,
            "full-size stream packet must never split across inter-relay trunks"
        );
        assert!(frames[0].payload.len() <= UDP_CAP);
    }

    #[test]
    fn relay_rate_limit_pps_scales_with_mbps_and_honors_explicit_overrides() {
        use crate::RateLimits;
        assert_eq!(RateLimits::default_circuit_mbps(), 64);
        assert_eq!(
            RateLimits::resolve_pps(None, RateLimits::default_circuit_mbps()),
            10_240
        );
        assert_eq!(RateLimits::resolve_pps(None, 16), 2_560);
        assert_eq!(RateLimits::resolve_pps(None, 0), 0);
        assert_eq!(RateLimits::resolve_pps(Some(5_000), 64), 5_000);
        assert_eq!(RateLimits::resolve_pps(Some(0), 64), 0);
        assert_eq!(
            RateLimits::resolve_pps(None, RateLimits::default_total_mbps()),
            80_000
        );
    }

    #[test]
    fn community_relay_lookup_and_presence_cover_all_connected_cores() {
        let core_addrs: [SocketAddr; 4] = [
            "198.51.100.1:47620".parse().unwrap(),
            "198.51.101.1:47620".parse().unwrap(),
            "198.51.102.1:47620".parse().unwrap(),
            "198.51.103.1:47620".parse().unwrap(),
        ];
        let core_seeds: Vec<SigningSeed> = (0u8..4)
            .map(|i| SigningSeed::derive_from_root(&[0x70 + i; 32]))
            .collect();
        let core_ids: Vec<NodeId> = core_seeds
            .iter()
            .map(|s| s.public_key().unwrap().node_id())
            .collect();
        let allowed_cores = core_ids.clone();
        let core_hook: PeerConnectHook =
            std::sync::Arc::new(move |id| allowed_cores.contains(&id).into());

        let mut cores: Vec<FederationEngine> = core_seeds
            .into_iter()
            .enumerate()
            .map(|(i, seed)| {
                let peers: Vec<SocketAddr> = core_addrs
                    .iter()
                    .enumerate()
                    .filter(|&(j, _)| j != i)
                    .map(|(_, &a)| a)
                    .collect();
                let mut eng = FederationEngine::new(
                    seed,
                    Some(core_addrs[i]),
                    None,
                    &peers,
                    &[],
                    Some(core_hook.clone()),
                    false,
                )
                .unwrap();
                eng.set_volunteer_policy(VolunteerPolicy {
                    enabled: true,
                    allow_non_global: false,
                    require_canary: false,
                });
                eng
            })
            .collect();

        let vol_addr: SocketAddr = "203.0.113.50:47620".parse().unwrap();
        let mut vol = FederationEngine::new(
            SigningSeed::derive_from_root(&[0x88; 32]),
            Some(vol_addr),
            None,
            &core_addrs[..3],
            &[],
            None,
            false,
        )
        .unwrap();
        let vol_id = vol.local_id;

        let deliver_all = |cores: &mut [FederationEngine],
                           vol: &mut FederationEngine,
                           core_clients: &[Vec<(NodeId, u16)>],
                           now: u64| {
            for _ in 0..128 {
                let mut moved = false;
                for i in 0..cores.len() {
                    let src = TrunkEndpoint {
                        addr: core_addrs[i],
                        is_tcp: false,
                    };
                    for pkt in cores[i].drain_outbox() {
                        if pkt.dst.addr == vol_addr {
                            vol.on_packet(src, &pkt.payload, &[], now);
                        } else if let Some(j) = core_addrs.iter().position(|&a| a == pkt.dst.addr) {
                            cores[j].on_packet(src, &pkt.payload, &core_clients[j], now);
                        }
                        moved = true;
                    }
                }
                let vol_src = TrunkEndpoint {
                    addr: vol_addr,
                    is_tcp: false,
                };
                for pkt in vol.drain_outbox() {
                    if let Some(j) = core_addrs.iter().position(|&a| a == pkt.dst.addr) {
                        cores[j].on_packet(vol_src, &pkt.payload, &core_clients[j], now);
                    }
                    moved = true;
                }
                if !moved {
                    return;
                }
            }
            panic!("federation traffic did not settle");
        };

        // Converge the 4-Core mesh and connect the community relay to the first 3 Cores.
        let empty_clients = vec![Vec::new(); 4];
        let mut now = 1_000;
        while cores.iter().any(|c| c.known_graph_relays() < 4) || vol.active_neighbor_count() < 3 {
            assert!(now < 30_000, "topology did not converge");
            for c in &mut cores {
                c.on_tick(&[], now);
            }
            vol.on_tick(&[], now);
            deliver_all(&mut cores, &mut vol, &empty_clients, now);
            now += Limits::ping_interval_ms();
        }
        assert!(
            vol.lsas.is_empty(),
            "community relay must not receive Core LSAs"
        );
        for c in &cores[..3] {
            assert_eq!(c.active_volunteer_count(), 1);
        }

        // Case 1 (3 Cores): pick a client where `vol` ranks in the top 3 of
        // `{vol, core0, core1, core2}` and `core2` ranks 4th (lowest HRW score).
        // Counting `vol` as a candidate previously skipped `core2` — the only Core
        // that holds the peer and can answer a volunteer's 1-hop query.
        let target_on_core2 = (0u32..4096)
            .find_map(|i| {
                let mut raw = [0x41; 48];
                raw[..4].copy_from_slice(&i.to_be_bytes());
                let cid = NodeId(raw);
                let mut ranked = [vol_id, core_ids[0], core_ids[1], core_ids[2]];
                ranked.sort_by_key(|r| (Reverse(hrw_score(&cid, r)), *r));
                (ranked[..3].contains(&vol_id) && ranked[3] == core_ids[2]).then_some(cid)
            })
            .unwrap();

        let mut core_clients = vec![Vec::new(); 4];
        core_clients[2].push((target_on_core2, 11));
        // Publish `target_on_core2` across the Core mesh so `core0`/`core1` have it cached,
        // confirming they still refuse remote-presence replies to a volunteer and that
        // resolution genuinely depends on querying `core2`.
        cores[2].publish_local_client_presence(target_on_core2, 11, now);
        deliver_all(&mut cores, &mut vol, &core_clients, now);
        assert!(vol.cached_presence(&target_on_core2, now).is_empty());

        vol.drain_outbox();
        assert!(vol.initiate_route_query(target_on_core2));
        let queried_addrs: HashSet<SocketAddr> = vol.outbox.iter().map(|p| p.dst.addr).collect();
        assert_eq!(
            queried_addrs,
            core_addrs[..3].iter().copied().collect(),
            "community relay must query all 3 connected Cores without counting itself"
        );
        deliver_all(&mut cores, &mut vol, &core_clients, now);
        let found = vol.cached_presence(&target_on_core2, now);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].home_relay_id, core_ids[2]);
        assert_eq!(found[0].slot_idx, 11);

        // Case 2 (4 Cores): add `core3` to the community relay and pick a peer on
        // `core3` where `core3` has the lowest HRW score among all 4 Cores.
        vol.replace_seeds(&core_addrs, &[], now);
        while vol.active_neighbor_count() < 4 {
            assert!(now < 60_000, "community relay did not connect to 4th Core");
            for (i, c) in cores.iter_mut().enumerate() {
                c.on_tick(&core_clients[i], now);
            }
            vol.on_tick(&[], now);
            deliver_all(&mut cores, &mut vol, &core_clients, now);
            now += Limits::ping_interval_ms();
        }
        assert!(vol.lsas.is_empty());
        assert_eq!(cores[3].active_volunteer_count(), 1);

        let target_on_core3 = (0u32..4096)
            .find_map(|i| {
                let mut raw = [0x42; 48];
                raw[..4].copy_from_slice(&i.to_be_bytes());
                let cid = NodeId(raw);
                let mut ranked = core_ids.clone();
                ranked.sort_by_key(|r| (Reverse(hrw_score(&cid, r)), *r));
                (ranked[3] == core_ids[3]).then_some(cid)
            })
            .unwrap();
        core_clients[3].push((target_on_core3, 23));
        cores[3].publish_local_client_presence(target_on_core3, 23, now);
        deliver_all(&mut cores, &mut vol, &core_clients, now);

        vol.drain_outbox();
        assert!(vol.initiate_route_query(target_on_core3));
        let queried_addrs: HashSet<SocketAddr> = vol.outbox.iter().map(|p| p.dst.addr).collect();
        assert_eq!(
            queried_addrs,
            core_addrs.iter().copied().collect(),
            "community relay must query all 4 connected Cores rather than stopping at 3"
        );
        deliver_all(&mut cores, &mut vol, &core_clients, now);
        let found3 = vol.cached_presence(&target_on_core3, now);
        assert_eq!(found3.len(), 1);
        assert_eq!(found3[0].home_relay_id, core_ids[3]);
        assert_eq!(found3[0].slot_idx, 23);

        // Case 3: community relay publishes its own client's presence to ALL 4 connected Cores
        // (including `core3` even when `core3` ranks last by HRW) so clients on any Core can find it.
        let vol_client = (0u32..4096)
            .find_map(|i| {
                let mut raw = [0x43; 48];
                raw[..4].copy_from_slice(&i.to_be_bytes());
                let cid = NodeId(raw);
                let mut ranked = [vol_id, core_ids[0], core_ids[1], core_ids[2], core_ids[3]];
                ranked.sort_by_key(|r| (Reverse(hrw_score(&cid, r)), *r));
                (ranked[4] == core_ids[3]).then_some(cid)
            })
            .unwrap();
        vol.publish_local_client_presence(vol_client, 19, now);
        deliver_all(&mut cores, &mut vol, &core_clients, now);
        for (i, c) in cores.iter().enumerate() {
            let cached = c.cached_presence(&vol_client, now);
            assert_eq!(
                cached.len(),
                1,
                "Core {i} must receive presence published by connected community relay"
            );
            assert_eq!(cached[0].home_relay_id, vol_id);
            assert_eq!(cached[0].slot_idx, 19);
        }

        // Case 4: Core relays still use 3-replica HRW sharding and never flood
        // non-shard Cores or Volunteers.
        let core_client = (0u32..4096)
            .find_map(|i| {
                let mut raw = [0x44; 48];
                raw[..4].copy_from_slice(&i.to_be_bytes());
                let cid = NodeId(raw);
                let mut ranked = core_ids.clone();
                ranked.sort_by_key(|r| (Reverse(hrw_score(&cid, r)), *r));
                (ranked[3] == core_ids[3]).then_some(cid)
            })
            .unwrap();
        cores[0].publish_local_client_presence(core_client, 31, now);
        deliver_all(&mut cores, &mut vol, &core_clients, now);
        assert_eq!(cores[1].cached_presence(&core_client, now).len(), 1);
        assert_eq!(cores[2].cached_presence(&core_client, now).len(), 1);
        assert!(cores[3].cached_presence(&core_client, now).is_empty());
        assert!(vol.cached_presence(&core_client, now).is_empty());
    }
}
