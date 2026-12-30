//! Gives mesh traffic the shape of QUIC on UDP and of TLS 1.3 on TCP, so a
//! passive filter that allows HTTPS lets it through. It hides nothing and
//! authenticates nothing: the mesh session inside does both.
//!
//! UDP. A flow opens with a real QUIC v1 Initial packet (RFC 9001), which a
//! filter can decrypt and read a ClientHello from. The other side answers
//! with its own Initial. Every mesh packet then follows a QUIC short header:
//! `[first byte][8-byte connection ID][mesh packet]`.
//!
//! Path size. A path may not carry a full datagram. With a packet that needs
//! more than [`BASE_DATAGRAM`] bytes goes, now and then, a pair of probes with
//! one nonce: `[3][nonce, 8 bytes][padding]`, once in a full datagram and once
//! in a short one. Each is answered with `[5][nonce][size, 2 bytes]`: the
//! size of the largest datagram that came from that address lately, the probe
//! included. A path is narrower than was thought when pairs in a row report
//! less: one that only loses packets still delivers some large ones. A packet
//! that does not fit the size so found goes as two parts, each under its own
//! short header: `[1][packet number, 2 bytes][0 or 1][half of the mesh
//! packet]`, until an answer reports a full datagram. A mesh packet never
//! starts with 1, 3 or 5.
//!
//! TCP. The client sends a ClientHello, the relay a ServerHello and what
//! looks like its encrypted flight, the client what looks like its Finished.
//! Each mesh frame then travels in one application-data record.
//!
//! Nothing sends or reads a plain mesh packet: a datagram or a TCP stream
//! without the cover is dropped. Keep the bytes in step
//! with `src/shared/meshgo/cover.go`.

use std::collections::{HashMap, VecDeque, hash_map::RandomState};
use std::hash::BuildHasher;
use std::io;
use std::net::SocketAddr;

use aws_lc_sys as lc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::settings::Cover as Limits;
use crate::{UDP_CAP, canonicalize_socket_addr, random_bytes, sys};

/// Bytes a short header adds in front of a mesh packet.
pub const UDP_OVERHEAD: usize = 1 + CID_LEN;
/// The largest datagram a socket can receive or send.
pub const UDP_DATAGRAM_CAP: usize = UDP_CAP + UDP_OVERHEAD;
/// A QUIC Initial fills its datagram to this size.
pub const GREETING_LEN: usize = 1200;
/// The largest datagram sent over a path found to be narrow.
/// With IP and UDP headers it takes 641 bytes over IPv4 and 661 over IPv6.
pub const BASE_DATAGRAM: usize = UDP_OVERHEAD + PART_HEADER + UDP_CAP / 2;
/// Room for the datagrams of one mesh packet: one whole, or two parts.
pub const OUT_CAP: usize = UDP_CAP + 2 * (UDP_OVERHEAD + PART_HEADER);

const PART: u8 = 1;
const PROBE: u8 = 3;
const PROBE_ACK: u8 = 5;
const PART_HEADER: usize = 4;
const NONCE_LEN: usize = 8;
/// The length of a short probe and of an answer to either probe.
const PROBE_ACK_LEN: usize = UDP_OVERHEAD + 1 + NONCE_LEN + 2;

const CID_LEN: usize = 8;
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CIPHER_CHANGE: u8 = 0x14;
const TLS_DATA: u8 = 0x17;
const TLS_CLIENT_FINISHED_LEN: usize = 53;
const TCP_COVER_TAG_KEY: &[u8] = b"ncmesh-tcp-cover-v1";

/// The server name a client puts in its ClientHello.
pub const fn server_name() -> &'static str {
    Limits::server_name()
}

/// What a received datagram is.
#[derive(Debug, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A mesh packet with no cover. Nothing sends one.
    Plain(&'a [u8]),
    /// A mesh packet taken out of a short header.
    Inner(&'a [u8]),
    /// A QUIC long header packet. It carries no mesh data.
    Greeting,
    /// Cover with nothing usable inside.
    Invalid,
}

/// Tells cover from a plain mesh packet by the first two bytes. A mesh packet
/// starts with a protobuf tag: its low three bits are 0 or 2, and the second
/// byte of a two-byte tag is never zero.
pub fn classify(buf: &[u8]) -> Datagram<'_> {
    let Some(&first) = buf.first() else {
        return Datagram::Invalid;
    };
    if first & 0x80 != 0 && buf.get(1) == Some(&0) {
        return Datagram::Greeting;
    }
    if first & 0xc0 == 0x40 && !matches!(first & 7, 0 | 2) {
        return match buf.get(UDP_OVERHEAD..) {
            Some(inner) if !inner.is_empty() => Datagram::Inner(inner),
            _ => Datagram::Invalid,
        };
    }
    Datagram::Plain(buf)
}

fn short_header(cid: u64, inner: &[u8], out: &mut [u8]) -> usize {
    let n = inner.len();
    // The low bits of a real first byte are encrypted, so they vary.
    let vary = inner.last().copied().unwrap_or(0) ^ inner.get(n / 2).copied().unwrap_or(0);
    let mut first = 0x40 | (vary & 0x3f);
    if matches!(first & 7, 0 | 2) {
        first |= 1;
    }
    out[0] = first;
    out[1..UDP_OVERHEAD].copy_from_slice(&cid.to_be_bytes());
    out[UDP_OVERHEAD..UDP_OVERHEAD + n].copy_from_slice(&inner[..n]);
    UDP_OVERHEAD + n
}

/// A bare UDP socket that speaks the cover, for tools and tests that talk to
/// a peer or relay without a `MeshService`. It sends each mesh packet whole
/// under a short header, with no greeting. It receives covered packets,
/// joins parts and answers probes.
pub struct Socket {
    inner: tokio::net::UdpSocket,
    cover: std::sync::Mutex<Cover>,
    started: std::time::Instant,
}

impl Socket {
    pub fn from_udp(inner: tokio::net::UdpSocket) -> Self {
        Self {
            inner,
            cover: std::sync::Mutex::new(Cover::new(Limits::peer_flows())),
            started: std::time::Instant::now(),
        }
    }

    pub async fn bind<A: tokio::net::ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self::from_udp(tokio::net::UdpSocket::bind(addr).await?))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Sends one mesh packet and returns its length.
    pub async fn send_to(&self, packet: &[u8], target: SocketAddr) -> io::Result<usize> {
        if packet.is_empty() || packet.len() > UDP_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mesh UDP packet length",
            ));
        }
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        let n = short_header(0x6d65_7368_7465_7374, packet, &mut out);
        self.inner.send_to(&out[..n], target).await?;
        Ok(packet.len())
    }

    /// Receives the next mesh packet into `buf`. Greetings and anything
    /// without the cover are skipped.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut raw = [0u8; UDP_DATAGRAM_CAP];
        loop {
            let (n, from) = match self.inner.recv_from(&mut raw).await {
                Ok(got) => got,
                Err(err) if crate::stream::udp_datagram_error(&err) => continue,
                Err(err) => return Err(err),
            };
            let now_ms = self.started.elapsed().as_millis() as u64;
            let seen = self
                .cover
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .incoming(from, &raw[..n], now_ms);
            match seen {
                Incoming::Packet(packet) => {
                    let len = packet.len().min(buf.len());
                    buf[..len].copy_from_slice(&packet[..len]);
                    return Ok((len, from));
                }
                // Only a probe of either size: a bare socket answers no greeting.
                Incoming::Reply(reply) if reply.len() == PROBE_ACK_LEN => {
                    self.inner.send_to(&reply, from).await?;
                }
                Incoming::Reply(_) | Incoming::Ignore => {}
            }
        }
    }
}

/// A bounded table that forgets its oldest key first.
struct Recent<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
    cap: usize,
}

impl<K: Copy + Eq + std::hash::Hash, V> Recent<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Some(slot) = self.map.get_mut(&key) {
            return Some(std::mem::replace(slot, value));
        }
        let mut evicted = None;
        // A key taken out earlier may still be in the queue, so bound the queue.
        if self.order.len() >= self.cap
            && let Some(old) = self.order.pop_front()
        {
            evicted = self.map.remove(&old);
        }
        self.map.insert(key, value);
        self.order.push_back(key);
        evicted
    }
}

struct Flow {
    last_ms: u64,
    /// The connection ID the other side named as its own in a greeting.
    cid: Option<u64>,
    /// When a greeting or a reply last went to this address.
    greeted_ms: Option<u64>,
    /// Whether anything arrived from this address since then. Until then
    /// the greeting may be lost, and it goes again after `greet_gap_ms`.
    heard: bool,
    greet_gap_ms: u64,
    /// The largest datagram sent whole. A path is taken to carry a full one
    /// until probes show otherwise.
    limit: usize,
    /// Whether an answer has settled `limit`. Until one has, a single low
    /// answer is believed, and so is the other side when it sends parts.
    sure: bool,
    /// The nonce of the latest pair of probes, and when it went.
    nonce: Option<u64>,
    probed_ms: u64,
    /// Whether that pair still waits for an answer.
    waiting: bool,
    /// Pairs in a row that reported less than `limit`, and the most that
    /// any of them reported.
    low: u32,
    low_top: usize,
    /// The largest datagram this address sent lately, and when.
    top: usize,
    top_ms: u64,
    /// The wait between pairs that get no answer at all.
    probe_gap_ms: u64,
    /// The earliest time for the next pair.
    next_probe_ms: u64,
    /// The number of the next packet sent in parts.
    next_part: u16,
}

/// The first half of a mesh packet to arrive, kept until the other does.
struct Half {
    index: u8,
    at_ms: u64,
    data: Box<[u8]>,
}

/// What to put on the wire for one mesh packet.
#[derive(Default)]
pub struct Outgoing {
    /// Send this first when it is set.
    pub greeting: Option<Box<[u8; GREETING_LEN]>>,
    /// Bytes of the first datagram written to the caller's buffer.
    pub len: usize,
    /// Bytes of a second datagram right behind the first, or 0.
    pub second: usize,
    /// Send these last when they are set: a full datagram and a short one
    /// that ask whether a full datagram arrives.
    pub probe: Option<Box<[u8; UDP_DATAGRAM_CAP]>>,
    pub short_probe: Option<[u8; PROBE_ACK_LEN]>,
}

impl Outgoing {
    /// The datagrams to send, in order. `out` is the buffer given to
    /// [`Cover::outgoing`].
    pub fn datagrams<'a>(&'a self, out: &'a [u8; OUT_CAP]) -> impl Iterator<Item = &'a [u8]> {
        let parts = [&out[..self.len], &out[self.len..self.len + self.second]];
        (self.greeting.as_ref().map(|g| &g[..]).into_iter())
            .chain(parts.into_iter().filter(|part| !part.is_empty()))
            .chain(self.probe.as_ref().map(|p| &p[..]))
            .chain(self.short_probe.as_ref().map(|p| &p[..]))
    }
}

/// What a received datagram asks for.
pub enum Incoming<'a> {
    /// A mesh packet to handle. It is owned when it arrived in two parts.
    Packet(std::borrow::Cow<'a, [u8]>),
    /// A greeting or a probe to answer with these bytes.
    Reply(Box<[u8]>),
    /// Nothing to do.
    Ignore,
}

/// Per-socket cover state: which addresses a flow is open with.
pub struct Cover {
    hasher: RandomState,
    /// One flow for each address this side has sent to.
    flows: Recent<SocketAddr, Flow>,
    /// Flows of addresses that only sent to this side so far. A sender is
    /// not authenticated, so a flood of them must not push out the flows
    /// in use: these have a small table of their own, and a flow moves to
    /// `flows` when this side first sends to its address.
    strangers: Recent<SocketAddr, Flow>,
    /// First halves by sender and packet number. Senders are not
    /// authenticated, so this is small and apart from the flows.
    halves: Recent<(SocketAddr, u16), Half>,
    /// Greetings and replies built in the current second: `[start, used]`.
    /// Replies answer senders that are not authenticated, so they have a
    /// budget of their own and cannot use up the one for greetings.
    greetings: [u64; 2],
    replies: [u64; 2],
}

impl Cover {
    /// `flows` bounds the addresses remembered.
    pub fn new(flows: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            flows: Recent::new(flows),
            strangers: Recent::new(Limits::strangers(flows)),
            halves: Recent::new(Limits::halves(flows)),
            greetings: [0; 2],
            replies: [0; 2],
        }
    }

    /// Limits greetings or replies, which are large, to a rate per second.
    fn spend(budget: &mut [u64; 2], now_ms: u64) -> bool {
        if now_ms.saturating_sub(budget[0]) >= 1000 {
            *budget = [now_ms, 0];
        }
        if budget[1] >= u64::from(Limits::greetings_per_second()) {
            return false;
        }
        budget[1] += 1;
        true
    }

    fn flow(&self, addr: &SocketAddr) -> Option<&Flow> {
        self.flows
            .map
            .get(addr)
            .or_else(|| self.strangers.map.get(addr))
    }

    fn flow_mut(&mut self, addr: &SocketAddr) -> Option<&mut Flow> {
        match self.flows.map.get_mut(addr) {
            Some(flow) => Some(flow),
            None => self.strangers.map.get_mut(addr),
        }
    }

    /// Records activity and returns how long the flow was idle, or `None`
    /// for a new flow. `sending` says this side sends to `addr`: that makes
    /// the flow one of its own.
    fn touch(&mut self, addr: SocketAddr, now_ms: u64, sending: bool) -> Option<u64> {
        if sending
            && !self.flows.map.contains_key(&addr)
            && let Some(flow) = self.strangers.map.remove(&addr)
        {
            self.flows.insert(addr, flow);
        }
        if let Some(flow) = self.flow_mut(&addr) {
            let idle = now_ms.saturating_sub(flow.last_ms);
            flow.last_ms = now_ms;
            if !sending {
                flow.heard = true;
                flow.greet_gap_ms = Limits::greeting_retry().as_millis() as u64;
            }
            return Some(idle);
        }
        let flow = Flow {
            last_ms: now_ms,
            cid: None,
            greeted_ms: None,
            heard: !sending,
            greet_gap_ms: Limits::greeting_retry().as_millis() as u64,
            limit: UDP_DATAGRAM_CAP,
            sure: false,
            nonce: None,
            probed_ms: 0,
            waiting: false,
            low: 0,
            low_top: 0,
            top: 0,
            top_ms: 0,
            probe_gap_ms: Limits::probe_wait().as_millis() as u64,
            next_probe_ms: 0,
            next_part: 0,
        };
        if sending {
            self.flows.insert(addr, flow);
        } else {
            self.strangers.insert(addr, flow);
        }
        None
    }

    fn greeted_lately(&self, addr: SocketAddr, now_ms: u64) -> bool {
        let sent = self.flow(&addr).and_then(|flow| flow.greeted_ms);
        sent.is_some_and(|at| now_ms.saturating_sub(at) < Limits::flow_idle().as_millis() as u64)
    }

    fn set_greeted(&mut self, addr: SocketAddr, now_ms: u64) {
        if let Some(flow) = self.flow_mut(&addr) {
            flow.greeted_ms = Some(now_ms);
        }
    }

    /// Reads one datagram from `src`.
    pub fn incoming<'a>(&mut self, src: SocketAddr, buf: &'a [u8], now_ms: u64) -> Incoming<'a> {
        let src = canonicalize_socket_addr(src);
        match classify(buf) {
            Datagram::Inner(packet) => {
                self.touch(src, now_ms, false);
                let seen = Limits::large_seen().as_millis() as u64;
                let mut top = buf.len();
                if let Some(flow) = self.flow_mut(&src) {
                    if buf.len() >= flow.top || now_ms.saturating_sub(flow.top_ms) >= seen {
                        flow.top = buf.len();
                        flow.top_ms = now_ms;
                    }
                    top = flow.top;
                }
                match packet[0] {
                    PART => {
                        // The other side found the path narrow. Until this
                        // side has an answer of its own, it takes that for
                        // both directions.
                        if let Some(flow) = self.flow_mut(&src)
                            && !flow.sure
                        {
                            flow.limit = BASE_DATAGRAM;
                        }
                        self.join(src, &packet[1..], now_ms)
                    }
                    // The answer is as long as a short probe.
                    PROBE if buf.len() >= PROBE_ACK_LEN => {
                        let mut ack = [0u8; PROBE_ACK_LEN];
                        let size = UDP_OVERHEAD + 1 + NONCE_LEN;
                        ack[..size].copy_from_slice(&buf[..size]);
                        ack[UDP_OVERHEAD] = PROBE_ACK;
                        ack[size..].copy_from_slice(&(top as u16).to_be_bytes());
                        Incoming::Reply(Box::new(ack))
                    }
                    PROBE_ACK => {
                        self.probe_answered(src, &packet[1..], now_ms);
                        Incoming::Ignore
                    }
                    PROBE => Incoming::Ignore,
                    _ => Incoming::Packet(packet.into()),
                }
            }
            Datagram::Greeting => {
                self.touch(src, now_ms, false);
                // Later packets to this address carry the ID it chose.
                if let Some(cid) = source_cid(buf)
                    && let Some(flow) = self.flow_mut(&src)
                {
                    flow.cid = Some(cid);
                }
                // Answer like a server, unless this side opened the flow
                // too. That also keeps a reply from being answered.
                if buf.len() >= GREETING_LEN
                    && !self.greeted_lately(src, now_ms)
                    && Self::spend(&mut self.replies, now_ms)
                    && let Some(reply) = greeting_reply(buf)
                {
                    self.set_greeted(src, now_ms);
                    return Incoming::Reply(reply as Box<[u8]>);
                }
                Incoming::Ignore
            }
            // Nothing sends a mesh packet without the cover.
            Datagram::Plain(_) | Datagram::Invalid => Incoming::Ignore,
        }
    }

    /// Takes one part of a mesh packet and returns the packet once both
    /// parts are here.
    fn join<'a>(&mut self, src: SocketAddr, part: &[u8], now_ms: u64) -> Incoming<'a> {
        let Some((&[hi, lo, index], data)) = part.split_first_chunk::<3>() else {
            return Incoming::Ignore;
        };
        if index > 1 || data.is_empty() || data.len() > UDP_CAP / 2 {
            return Incoming::Ignore;
        }
        let key = (src, u16::from_be_bytes([hi, lo]));
        let wait = Limits::part_wait().as_millis() as u64;
        match self.halves.map.get(&key) {
            Some(half) if half.index != index && now_ms.saturating_sub(half.at_ms) < wait => {
                let half = self.halves.map.remove(&key).expect("present");
                let (first, second) = if index == 1 {
                    (&half.data[..], data)
                } else {
                    (data, &half.data[..])
                };
                Incoming::Packet([first, second].concat().into())
            }
            _ => {
                let half = Half {
                    index,
                    at_ms: now_ms,
                    data: data.into(),
                };
                self.halves.insert(key, half);
                Incoming::Ignore
            }
        }
    }

    fn probe_answered(&mut self, src: SocketAddr, answer: &[u8], now_ms: u64) {
        let Some(flow) = self.flow_mut(&src) else {
            return;
        };
        let Some((nonce, &[hi, lo])) = answer.split_first_chunk::<NONCE_LEN>() else {
            return;
        };
        if flow.nonce != Some(u64::from_be_bytes(*nonce)) {
            return;
        }
        let top = usize::from(u16::from_be_bytes([hi, lo])).clamp(BASE_DATAGRAM, UDP_DATAGRAM_CAP);
        if top == UDP_DATAGRAM_CAP {
            // Even late, after the pair was given up: a full datagram arrived.
            flow.limit = top;
            flow.sure = true;
            flow.waiting = false;
            flow.low = 0;
            flow.probe_gap_ms = Limits::probe_wait().as_millis() as u64;
            flow.next_probe_ms = now_ms.saturating_add(Limits::probe_again().as_millis() as u64);
            return;
        }
        if !flow.waiting {
            return;
        }
        // A better answer to the same pair may still follow and undo this.
        flow.waiting = false;
        if top >= flow.limit {
            // As narrow as it was: ask again later.
            flow.low = 0;
            flow.next_probe_ms = Self::back_off(flow);
            return;
        }
        flow.low_top = if flow.low == 0 {
            top
        } else {
            flow.low_top.max(top)
        };
        flow.low += 1;
        if flow.sure && flow.low < Limits::narrow_pairs() {
            let retry = Limits::probe_retry().as_millis() as u64;
            flow.next_probe_ms = flow.probed_ms.saturating_add(retry);
            return;
        }
        flow.limit = flow.low_top;
        flow.sure = true;
        flow.low = 0;
        flow.next_probe_ms = Self::back_off(flow);
    }

    /// Returns when the next pair may go and doubles the wait after it.
    fn back_off(flow: &mut Flow) -> u64 {
        let next = flow.probed_ms.saturating_add(flow.probe_gap_ms);
        let longest = Limits::probe_wait_max().as_millis() as u64;
        flow.probe_gap_ms = flow.probe_gap_ms.saturating_mul(2).min(longest);
        next
    }

    /// Decides whether a pair of probes goes out with a packet. The caller
    /// asks for a packet too large for the base size, and for any packet
    /// once the address has reported less than was thought. An address that
    /// only sent a short request is so never sent a large datagram.
    fn probe_due(flow: &mut Flow, now_ms: u64) -> Option<u64> {
        if flow.waiting {
            if now_ms.saturating_sub(flow.probed_ms) < Limits::probe_wait().as_millis() as u64 {
                return None;
            }
            // No answer at all: the path is lossy or dead, not narrow.
            flow.waiting = false;
            flow.next_probe_ms = Self::back_off(flow);
        }
        if now_ms < flow.next_probe_ms {
            return None;
        }
        let mut nonce = [0u8; NONCE_LEN];
        random_bytes(&mut nonce).ok()?;
        let nonce = u64::from_be_bytes(nonce);
        flow.nonce = Some(nonce);
        flow.probed_ms = now_ms;
        flow.waiting = true;
        Some(nonce)
    }

    /// Writes the datagrams for one mesh packet to `dst` into `out`.
    /// Empty packets and packets larger than `UDP_CAP` produce no datagrams.
    pub fn outgoing(
        &mut self,
        dst: SocketAddr,
        inner: &[u8],
        now_ms: u64,
        out: &mut [u8; OUT_CAP],
    ) -> Outgoing {
        if inner.is_empty() || inner.len() > UDP_CAP {
            return Outgoing::default();
        }
        let dst = canonicalize_socket_addr(dst);
        let idle = self.touch(dst, now_ms, true);
        let chosen = self.flows.map.get(&dst).and_then(|flow| flow.cid);
        let cid = chosen.unwrap_or_else(|| self.hasher.hash_one(dst));
        let flow_idle = Limits::flow_idle().as_millis() as u64;
        // A flow opens with a greeting, and again after it was idle. A
        // greeting that nothing came back for may be lost, and a filter
        // that wants one first then passes nothing: it goes again, at a
        // growing interval. One that the budget refused goes with the next
        // packet.
        let due = self.flows.map.get(&dst).is_some_and(|flow| {
            let Some(greeted) = flow.greeted_ms else {
                return true;
            };
            let waited = now_ms.saturating_sub(greeted);
            idle.is_some_and(|idle| idle >= flow_idle)
                || (!flow.heard && waited >= flow.greet_gap_ms)
        });
        let greeting = if due && Self::spend(&mut self.greetings, now_ms) {
            if let Some(flow) = self.flows.map.get_mut(&dst) {
                if flow.greeted_ms.is_some() && !flow.heard {
                    flow.greet_gap_ms = flow.greet_gap_ms.saturating_mul(2).min(flow_idle);
                }
                flow.greeted_ms = Some(now_ms);
                flow.heard = false;
            }
            greeting(&cid.to_be_bytes(), Limits::server_name())
        } else {
            None
        };
        let mut sent = Outgoing {
            greeting,
            ..Outgoing::default()
        };
        let large = UDP_OVERHEAD + inner.len() > BASE_DATAGRAM;
        let flow = self.flows.map.get_mut(&dst);
        // A path in doubt is settled without waiting for a large packet.
        let Some(flow) = flow.filter(|flow| large || flow.low > 0) else {
            sent.len = short_header(cid, inner, out);
            return sent;
        };
        if let Some(nonce) = Self::probe_due(flow, now_ms) {
            let mut probe = Box::new([0u8; UDP_DATAGRAM_CAP]);
            // Padding that looks like the ciphertext it stands for.
            if random_bytes(&mut probe[..]).is_ok() {
                let mut head = [0u8; PROBE_ACK_LEN - UDP_OVERHEAD];
                head.copy_from_slice(&probe[..PROBE_ACK_LEN - UDP_OVERHEAD]);
                head[0] = PROBE;
                head[1..1 + NONCE_LEN].copy_from_slice(&nonce.to_be_bytes());
                let mut short = [0u8; PROBE_ACK_LEN];
                short_header(cid, &head, &mut short);
                probe[..PROBE_ACK_LEN].copy_from_slice(&short);
                sent.probe = Some(probe);
                sent.short_probe = Some(short);
            }
        }
        if UDP_OVERHEAD + inner.len() <= flow.limit {
            sent.len = short_header(cid, inner, out);
            return sent;
        }
        let number = flow.next_part;
        flow.next_part = number.wrapping_add(1);
        let (first, second) = inner.split_at(inner.len().div_ceil(2));
        let mut part = [0u8; PART_HEADER + UDP_CAP / 2];
        for (index, half) in [first, second].into_iter().enumerate() {
            part[0] = PART;
            part[1..3].copy_from_slice(&number.to_be_bytes());
            part[3] = index as u8;
            part[PART_HEADER..PART_HEADER + half.len()].copy_from_slice(half);
            let at = sent.len;
            let n = short_header(cid, &part[..PART_HEADER + half.len()], &mut out[at..]);
            if index == 0 {
                sent.len = n;
            } else {
                sent.second = n;
            }
        }
        sent
    }
}

/// The source connection ID of a long header packet, when it is 8 bytes long.
fn source_cid(packet: &[u8]) -> Option<u64> {
    let dcid_len = usize::from(*packet.get(5)?);
    let at = 6 + dcid_len;
    if usize::from(*packet.get(at)?) != CID_LEN {
        return None;
    }
    let cid = packet.get(at + 1..at + 1 + CID_LEN)?;
    Some(u64::from_be_bytes(cid.try_into().ok()?))
}

fn put16(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u16).to_be_bytes());
}

/// Appends `body` behind a big-endian length of `width` bytes.
fn block(out: &mut Vec<u8>, width: usize, body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[4 - width..]);
    out.extend_from_slice(body);
}

fn extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    block(out, 2, body);
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut out = [0; N];
    random_bytes(&mut out).ok()?;
    Some(out)
}

/// A TLS 1.3 ClientHello handshake message. `quic` carries the source
/// connection ID for the QUIC transport parameters.
fn client_hello(
    name: &str,
    client_random: &[u8; 32],
    session: &[u8],
    quic: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let mut ext = Vec::with_capacity(512);
    if !name.is_empty() {
        let mut entry = vec![0];
        block(&mut entry, 2, name.as_bytes());
        let mut list = Vec::new();
        block(&mut list, 2, &entry);
        extension(&mut ext, 0x0000, &list);
    }
    // Groups: x25519, secp256r1, secp384r1.
    extension(&mut ext, 0x000a, &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]);
    let alpn: &[u8] = if quic.is_some() {
        b"\x02h3"
    } else {
        b"\x02h2\x08http/1.1"
    };
    let mut protocols = Vec::new();
    block(&mut protocols, 2, alpn);
    extension(&mut ext, 0x0010, &protocols);
    extension(
        &mut ext,
        0x000d,
        &[0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1],
    );
    let mut share = vec![0, 0x1d];
    block(&mut share, 2, &random::<32>()?);
    let mut shares = Vec::new();
    block(&mut shares, 2, &share);
    extension(&mut ext, 0x0033, &shares);
    extension(&mut ext, 0x002d, &[1, 1]);
    extension(&mut ext, 0x002b, &[2, 3, 4]);
    if let Some(source) = quic {
        let mut params = vec![
            0x01, 4, 0x80, 0x00, 0x75, 0x30, // max_idle_timeout
            0x03, 2, 0x45, 0xc0, // max_udp_payload_size
            0x04, 4, 0x80, 0xf0, 0x00, 0x00, // initial_max_data
            0x05, 4, 0x80, 0x60, 0x00, 0x00, // stream data, local
            0x06, 4, 0x80, 0x60, 0x00, 0x00, // stream data, remote
            0x07, 4, 0x80, 0x60, 0x00, 0x00, // stream data, one way
            0x08, 2, 0x40, 0x64, // streams, both ways
            0x09, 2, 0x40, 0x67, // streams, one way
            0x0f, // initial_source_connection_id
        ];
        block(&mut params, 1, source);
        extension(&mut ext, 0x0039, &params);
    } else {
        extension(&mut ext, 0x0017, &[]);
        extension(&mut ext, 0xff01, &[0]);
        extension(&mut ext, 0x000b, &[1, 0]);
        extension(&mut ext, 0x0023, &[]);
        // Pad the message to 512 bytes, as browsers do.
        let fixed = 4 + 2 + 32 + 1 + session.len() + 2 + CIPHER_SUITES.len() + 2 + 2;
        let pad = 512usize.saturating_sub(fixed + ext.len() + 4);
        extension(&mut ext, 0x0015, &vec![0; pad]);
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(client_random);
    block(&mut body, 1, session);
    block(&mut body, 2, CIPHER_SUITES);
    body.extend_from_slice(&[1, 0]);
    block(&mut body, 2, &ext);
    let mut out = vec![1];
    block(&mut out, 3, &body);
    Some(out)
}

const CIPHER_SUITES: &[u8] = &[
    0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9,
    0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
];

/// A TLS 1.3 ServerHello handshake message.
fn server_hello(session: &[u8]) -> Option<Vec<u8>> {
    let mut ext = Vec::new();
    extension(&mut ext, 0x002b, &[3, 4]);
    let mut share = vec![0, 0x1d];
    block(&mut share, 2, &random::<32>()?);
    extension(&mut ext, 0x0033, &share);
    let mut body = vec![3, 3];
    body.extend_from_slice(&random::<32>()?);
    block(&mut body, 1, session);
    body.extend_from_slice(&[0x13, 0x01, 0]);
    block(&mut body, 2, &ext);
    let mut out = vec![2];
    block(&mut out, 3, &body);
    Some(out)
}

fn hkdf_label(secret: &[u8; 32], label: &str, out: &mut [u8]) -> bool {
    let mut info = Vec::with_capacity(16 + label.len());
    put16(&mut info, out.len());
    info.push(6 + label.len() as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    unsafe {
        lc::HKDF_expand(
            out.as_mut_ptr(),
            out.len(),
            lc::EVP_sha256(),
            secret.as_ptr(),
            secret.len(),
            info.as_ptr(),
            info.len(),
        ) == 1
    }
}

struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

/// The keys anyone can derive for the Initial packets of a connection
/// (RFC 9001, section 5.2).
fn initial_keys(dcid: &[u8], server: bool) -> Option<InitialKeys> {
    let mut initial = [0u8; 32];
    let mut len = 0usize;
    let ok = unsafe {
        lc::HKDF_extract(
            initial.as_mut_ptr(),
            &mut len,
            lc::EVP_sha256(),
            dcid.as_ptr(),
            dcid.len(),
            QUIC_V1_SALT.as_ptr(),
            QUIC_V1_SALT.len(),
        ) == 1
    };
    let mut secret = [0u8; 32];
    let mut keys = InitialKeys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    let side = if server { "server in" } else { "client in" };
    (ok && len == 32
        && hkdf_label(&initial, side, &mut secret)
        && hkdf_label(&secret, "quic key", &mut keys.key)
        && hkdf_label(&secret, "quic iv", &mut keys.iv)
        && hkdf_label(&secret, "quic hp", &mut keys.hp))
    .then_some(keys)
}

/// Builds one Initial packet that fills a datagram. `frames` is its payload
/// before padding.
fn initial_packet(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    frames: &[u8],
) -> Option<Box<[u8; GREETING_LEN]>> {
    let mut out = Box::new([0u8; GREETING_LEN]);
    let mut header = vec![0xc0, 0, 0, 0, 1];
    block(&mut header, 1, dcid);
    block(&mut header, 1, scid);
    header.push(0);
    // Length covers a one-byte packet number, the payload and the tag.
    let pn_at = header.len() + 2;
    let plain_len = GREETING_LEN.checked_sub(pn_at + 1 + 16)?;
    if frames.len() > plain_len {
        return None;
    }
    put16(&mut header, 0x4000 | (1 + plain_len + 16));
    header.push(0);
    out[..header.len()].copy_from_slice(&header);
    let mut plain = vec![0u8; plain_len];
    plain[..frames.len()].copy_from_slice(frames);

    let mut sealed = 0usize;
    let ok = unsafe {
        let mut ctx = std::mem::zeroed::<lc::EVP_AEAD_CTX>();
        let ok = lc::EVP_AEAD_CTX_init(
            &mut ctx,
            lc::EVP_aead_aes_128_gcm(),
            keys.key.as_ptr(),
            keys.key.len(),
            16,
            std::ptr::null_mut(),
        ) == 1
            && lc::EVP_AEAD_CTX_seal(
                &ctx,
                out[pn_at + 1..].as_mut_ptr(),
                &mut sealed,
                plain_len + 16,
                keys.iv.as_ptr(),
                keys.iv.len(),
                plain.as_ptr(),
                plain.len(),
                header.as_ptr(),
                header.len(),
            ) == 1;
        lc::EVP_AEAD_CTX_cleanup(&mut ctx);
        ok
    };
    if !ok || sealed != plain_len + 16 {
        return None;
    }
    // Header protection: the mask comes from the bytes after where a
    // four-byte packet number would end.
    let mut mask = [0u8; 16];
    let ok = unsafe {
        let mut aes = std::mem::zeroed::<lc::AES_KEY>();
        let ok = lc::AES_set_encrypt_key(keys.hp.as_ptr(), 128, &mut aes) == 0;
        if ok {
            lc::AES_encrypt(out[pn_at + 4..].as_ptr(), mask.as_mut_ptr(), &aes);
        }
        sys::mesh_crypto_wipe((&raw mut aes).cast(), size_of::<lc::AES_KEY>() as u32);
        ok
    };
    if !ok {
        return None;
    }
    out[0] ^= mask[0] & 0x0f;
    out[pn_at] ^= mask[1];
    Some(out)
}

fn crypto_frame(message: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x06, 0];
    put16(&mut frame, 0x4000 | message.len());
    frame.extend_from_slice(message);
    frame
}

/// Derives the 32-byte `ClientHello.legacy_session_id` tag (`HMAC-SHA256`) that
/// distinguishes native cover TCP clients from real TLS clients on the same port.
fn tcp_cover_tag(client_random: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut len = 0usize;
    let ok = unsafe {
        lc::HKDF_extract(
            out.as_mut_ptr(),
            &mut len,
            lc::EVP_sha256(),
            client_random.as_ptr(),
            client_random.len(),
            TCP_COVER_TAG_KEY.as_ptr(),
            TCP_COVER_TAG_KEY.len(),
        ) == 1
    };
    (ok && len == out.len()).then_some(out)
}

fn ct_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_cover_client_hello(record: &[u8]) -> bool {
    if record.len() < 5 + 43 || record[..3] != [TLS_HANDSHAKE, 3, 1] {
        return false;
    }
    let body = &record[5..];
    if body.len() > Limits::tls_hello_max() || body[0] != 1 || body[38] != 32 || body.len() < 71 {
        return false;
    }
    let Ok(client_random) = <&[u8; 32]>::try_from(&body[6..38]) else {
        return false;
    };
    let Some(expected) = tcp_cover_tag(client_random) else {
        return false;
    };
    ct_eq_32(&body[39..71], &expected)
}

/// The Initial packet that opens a flow, as a QUIC client sends it.
pub fn greeting(dcid: &[u8; CID_LEN], name: &str) -> Option<Box<[u8; GREETING_LEN]>> {
    let scid = random::<CID_LEN>()?;
    let client_random = random::<32>()?;
    let hello = client_hello(name, &client_random, &[], Some(&scid))?;
    initial_packet(
        &initial_keys(dcid, false)?,
        dcid,
        &scid,
        &crypto_frame(&hello),
    )
}

/// The Initial packet a QUIC server answers `request` with. It is no larger
/// than the request, so it cannot amplify traffic to a forged address.
pub fn greeting_reply(request: &[u8]) -> Option<Box<[u8; GREETING_LEN]>> {
    if request.len() < GREETING_LEN || request.get(1..5) != Some(&[0, 0, 0, 1]) {
        return None;
    }
    let dcid_len = usize::from(*request.get(5)?);
    let dcid = request.get(6..6 + dcid_len)?;
    let scid_len = usize::from(*request.get(6 + dcid_len)?);
    let scid = request.get(7 + dcid_len..7 + dcid_len + scid_len)?;
    if !(1..=20).contains(&dcid_len) || scid_len > 20 {
        return None;
    }
    // An ACK of packet 0, then the ServerHello.
    let mut frames = vec![0x02, 0, 0, 0, 0];
    frames.extend_from_slice(&crypto_frame(&server_hello(&[])?));
    initial_packet(&initial_keys(dcid, true)?, scid, dcid, &frames)
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn record(out: &mut Vec<u8>, kind: u8, version: u8, body: &[u8]) {
    out.extend_from_slice(&[kind, 3, version]);
    block(out, 2, body);
}

async fn read_record<R>(reader: &mut R, kind: u8, max: usize) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[0] != kind || header[1] != 3 || len == 0 || len > max {
        return Err(invalid("unexpected TLS record"));
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    Ok(body)
}

async fn tls_connect_counted<S>(stream: &mut S, name: &str) -> io::Result<usize>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let failed = || io::Error::other("random bytes unavailable");
    let client_random = random::<32>().ok_or_else(failed)?;
    let session = tcp_cover_tag(&client_random).ok_or_else(failed)?;
    let hello = client_hello(name, &client_random, &session, None).ok_or_else(failed)?;
    let mut out = Vec::with_capacity(hello.len() + 5);
    record(&mut out, TLS_HANDSHAKE, 1, &hello);
    stream.write_all(&out).await?;
    stream.flush().await?;

    let sh = read_record(stream, TLS_HANDSHAKE, Limits::tls_hello_max()).await?;
    let ccs = read_record(stream, TLS_CIPHER_CHANGE, 1).await?;
    let flight = read_record(stream, TLS_DATA, Limits::tls_flight_max()).await?;
    let server_bytes = (5 + sh.len()) + (5 + ccs.len()) + (5 + flight.len());

    let mut out = Vec::with_capacity(6 + 5 + TLS_CLIENT_FINISHED_LEN);
    record(&mut out, TLS_CIPHER_CHANGE, 3, &[1]);
    let finished = random::<TLS_CLIENT_FINISHED_LEN>().ok_or_else(failed)?;
    record(&mut out, TLS_DATA, 3, &finished);
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(server_bytes)
}

/// Opens a TCP connection the way a TLS 1.3 client does.
pub async fn tls_connect<S>(stream: &mut S, name: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tls_connect_counted(stream, name).await.map(|_| ())
}

/// A buffered first TLS `ClientHello` record read before deciding whether a
/// TCP connection speaks the native cover or real TLS (e.g. WebSocket).
pub struct ClientHelloPeek {
    raw: Vec<u8>,
    is_cover: bool,
}

impl ClientHelloPeek {
    /// Returns true if the `ClientHello` carries the native TCP cover tag.
    pub fn is_cover(&self) -> bool {
        self.is_cover
    }

    /// Consumes the peek and returns the exact raw TLS record bytes to replay
    /// into a real TLS acceptor.
    pub fn into_raw(self) -> Vec<u8> {
        self.raw
    }
}

/// Reads the initial TLS `ClientHello` record from `stream` and classifies
/// whether it carries the native TCP cover tag.
pub async fn tls_peek_hello<S>(stream: &mut S) -> io::Result<ClientHelloPeek>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    if header[0] != TLS_HANDSHAKE || header[1] != 3 || !matches!(header[2], 1 | 3) {
        return Err(invalid("not a ClientHello"));
    }
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if !(43..=Limits::tls_record_max()).contains(&len) {
        return Err(invalid("unexpected ClientHello length"));
    }
    let mut raw = vec![0u8; 5 + len];
    raw[..5].copy_from_slice(&header);
    stream.read_exact(&mut raw[5..]).await?;
    let is_cover = is_cover_client_hello(&raw);
    Ok(ClientHelloPeek { raw, is_cover })
}

async fn finish_tls_accept<S>(stream: &mut S, hello: &[u8]) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !(43..=Limits::tls_hello_max()).contains(&hello.len()) {
        return Err(invalid("unexpected ClientHello length"));
    }
    // Handshake header, version and random come before the session ID.
    let session_len = usize::from(hello[38]);
    let session = hello
        .get(39..39 + session_len)
        .filter(|_| hello[0] == 1 && session_len <= 32)
        .ok_or_else(|| invalid("malformed ClientHello"))?;

    let failed = || io::Error::other("random bytes unavailable");
    let reply = server_hello(session).ok_or_else(failed)?;
    let size = random::<2>().ok_or_else(failed)?;
    let spread = Limits::tls_flight_max() - Limits::tls_flight_min();
    let mut flight =
        vec![0; Limits::tls_flight_min() + usize::from(u16::from_be_bytes(size)) % spread];
    random_bytes(&mut flight).map_err(|_| failed())?;
    let mut out = Vec::with_capacity(reply.len() + flight.len() + 16);
    record(&mut out, TLS_HANDSHAKE, 3, &reply);
    record(&mut out, TLS_CIPHER_CHANGE, 3, &[1]);
    record(&mut out, TLS_DATA, 3, &flight);
    stream.write_all(&out).await?;
    stream.flush().await?;

    read_record(stream, TLS_CIPHER_CHANGE, 1).await?;
    read_record(stream, TLS_DATA, Limits::tls_flight_max()).await?;
    Ok(())
}

/// Completes the native cover handshake after [`tls_peek_hello`] matched.
pub async fn tls_accept_hello<S>(stream: &mut S, peek: ClientHelloPeek) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !peek.is_cover {
        return Err(invalid("ClientHello missing cover tag"));
    }
    finish_tls_accept(stream, &peek.raw[5..]).await
}

/// Answers a TLS 1.3 client on an accepted connection. Anything that does
/// not open with a ClientHello is an error.
pub async fn tls_accept<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut start = [0u8; 3];
    stream.read_exact(&mut start).await?;
    if start != [TLS_HANDSHAKE, 3, 1] {
        return Err(invalid("not a ClientHello"));
    }
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let len = usize::from(u16::from_be_bytes(len));
    if !(43..=Limits::tls_hello_max()).contains(&len) {
        return Err(invalid("unexpected ClientHello length"));
    }
    let mut hello = vec![0; len];
    stream.read_exact(&mut hello).await?;
    finish_tls_accept(stream, &hello).await
}

/// Writes one relay frame (`5..=1200` B) as an application-data record that
/// holds `[varint len][frame]`.
pub async fn write_tls_frame<W>(writer: &mut W, frame: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if frame.len() < 5 || frame.len() > UDP_CAP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Tier-3 TCP relay frame must be 5..=1200 bytes",
        ));
    }
    let mut out = [0u8; 5 + 2 + UDP_CAP];
    let n = unsafe { sys::mesh_tcp_prefix(out[5..].as_mut_ptr(), frame.len() as u32) } as usize;
    let body = n + frame.len();
    out[..5].copy_from_slice(&[TLS_DATA, 3, 3, (body >> 8) as u8, body as u8]);
    out[5 + n..5 + body].copy_from_slice(frame);
    writer.write_all(&out[..5 + body]).await
}

/// Reads the next frame written by [`write_tls_frame`]. Returns `Ok(None)` on
/// a clean end of stream between records.
pub async fn read_tls_frame<R>(reader: &mut R, buf: &mut [u8; UDP_CAP]) -> io::Result<Option<usize>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let body = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[..3] != [TLS_DATA, 3, 3] || !(6..=2 + UDP_CAP).contains(&body) {
        return Err(invalid("unexpected TLS record"));
    }
    let mut prefix = [0u8; 2];
    reader.read_exact(&mut prefix[..1]).await?;
    let n: u32 = if prefix[0] & 0x80 != 0 {
        reader.read_exact(&mut prefix[1..]).await?;
        2
    } else {
        1
    };
    let len = unsafe { sys::mesh_tcp_length(prefix.as_ptr(), n) } as usize;
    if !(5..=UDP_CAP).contains(&len) || n as usize + len != body {
        return Err(invalid("TLS record does not hold one relay frame"));
    }
    reader.read_exact(&mut buf[..len]).await?;
    Ok(Some(len))
}

/// Connects to a TCP relay and opens the way a TLS 1.3 client does, returning
/// the stream and the number of TLS record bytes read from the server.
pub async fn connect_counted(
    addr: SocketAddr,
    name: &str,
) -> io::Result<(tokio::net::TcpStream, usize)> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let rx_bytes = tls_connect_counted(&mut stream, name).await?;
    Ok((stream, rx_bytes))
}

/// Connects to a TCP relay and opens the way a TLS 1.3 client does. Run it
/// inside a timeout.
pub async fn connect(addr: SocketAddr, name: &str) -> io::Result<tokio::net::TcpStream> {
    connect_counted(addr, name).await.map(|(stream, _)| stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// Undoes [`initial_packet`] the way a filter would.
    fn open_initial(packet: &[u8], secret_dcid: &[u8], server: bool) -> Vec<u8> {
        let keys = initial_keys(secret_dcid, server).unwrap();
        let dcid_len = usize::from(packet[5]);
        let scid_len = usize::from(packet[6 + dcid_len]);
        let pn_at = 7 + dcid_len + scid_len + 1 + 2;
        let mut mask = [0u8; 16];
        let mut head = packet[..pn_at + 1].to_vec();
        unsafe {
            let mut aes = std::mem::zeroed::<lc::AES_KEY>();
            assert_eq!(lc::AES_set_encrypt_key(keys.hp.as_ptr(), 128, &mut aes), 0);
            lc::AES_encrypt(packet[pn_at + 4..].as_ptr(), mask.as_mut_ptr(), &aes);
        }
        head[0] ^= mask[0] & 0x0f;
        head[pn_at] ^= mask[1];
        assert_eq!(head[0], 0xc0);
        assert_eq!(head[pn_at], 0);
        let sealed = &packet[pn_at + 1..];
        let mut plain = vec![0u8; sealed.len()];
        let mut len = 0usize;
        unsafe {
            let mut ctx = std::mem::zeroed::<lc::EVP_AEAD_CTX>();
            assert_eq!(
                lc::EVP_AEAD_CTX_init(
                    &mut ctx,
                    lc::EVP_aead_aes_128_gcm(),
                    keys.key.as_ptr(),
                    16,
                    16,
                    std::ptr::null_mut()
                ),
                1
            );
            assert_eq!(
                lc::EVP_AEAD_CTX_open(
                    &ctx,
                    plain.as_mut_ptr(),
                    &mut len,
                    plain.len(),
                    keys.iv.as_ptr(),
                    12,
                    sealed.as_ptr(),
                    sealed.len(),
                    head.as_ptr(),
                    head.len()
                ),
                1
            );
            lc::EVP_AEAD_CTX_cleanup(&mut ctx);
        }
        plain.truncate(len);
        plain
    }

    #[test]
    fn initial_keys_match_rfc_9001() {
        let dcid = hex("8394c8f03e515708");
        let client = initial_keys(&dcid, false).unwrap();
        assert_eq!(client.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(client.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(client.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let server = initial_keys(&dcid, true).unwrap();
        assert_eq!(server.key.to_vec(), hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(server.iv.to_vec(), hex("0ac1493ca1905853b0bba03e"));
        assert_eq!(server.hp.to_vec(), hex("c206b8d9b9f0f37644430b490eeaa314"));
    }

    #[test]
    fn a_filter_can_read_the_greeting_and_its_reply() {
        let dcid = [7u8; CID_LEN];
        let packet = greeting(&dcid, "relay.example").unwrap();
        assert_eq!(classify(&packet[..]), Datagram::Greeting);
        let plain = open_initial(&packet[..], &dcid, false);
        // A CRYPTO frame at offset 0 that holds a ClientHello with the name.
        assert_eq!(plain[..2], [0x06, 0]);
        assert_eq!(plain[4], 1);
        assert!(plain.windows(13).any(|w| w == b"relay.example"));
        assert!(plain.windows(3).any(|w| w == b"\x02h3"));

        let reply = greeting_reply(&packet[..]).unwrap();
        assert_eq!(classify(&reply[..]), Datagram::Greeting);
        // The reply is addressed to the client's source connection ID.
        assert_eq!(reply[5], CID_LEN as u8);
        assert_eq!(reply[6..6 + CID_LEN], packet[7 + CID_LEN..7 + 2 * CID_LEN]);
        let plain = open_initial(&reply[..], &dcid, true);
        assert_eq!(plain[..6], [0x02, 0, 0, 0, 0, 0x06]);
        assert_eq!(plain[9], 2);
    }

    #[test]
    fn a_short_or_foreign_greeting_gets_no_reply() {
        let packet = greeting(&[1; CID_LEN], "").unwrap();
        assert!(greeting_reply(&packet[..GREETING_LEN - 1]).is_none());
        let mut other = *packet;
        other[4] = 2;
        assert!(greeting_reply(&other).is_none());
        let mut long = *packet;
        long[5] = 21;
        assert!(greeting_reply(&long).is_none());
    }

    #[test]
    fn every_mesh_packet_start_reads_as_plain() {
        // One-byte tags of fields 1 to 15, then two-byte tags of 16 to 40.
        for field in 1u32..=40 {
            let kind = if field == 1 { 0 } else { 2 };
            let tag = field << 3 | kind;
            let packet = if tag < 0x80 {
                vec![tag as u8, 1, 0, 0, 0, 0]
            } else {
                vec![(tag & 0x7f) as u8 | 0x80, (tag >> 7) as u8, 1, 0, 0, 0]
            };
            assert_eq!(classify(&packet), Datagram::Plain(&packet), "field {field}");
        }
    }

    #[test]
    fn a_short_header_round_trips_any_packet() {
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        for fill in 0..=255u8 {
            let inner = [fill; 40];
            let n = short_header(u64::from(fill) << 56, &inner, &mut out);
            assert_eq!(n, inner.len() + UDP_OVERHEAD);
            assert_eq!(classify(&out[..n]), Datagram::Inner(&inner));
        }
        let full = [0x2a; UDP_CAP];
        let n = short_header(1, &full, &mut out);
        assert_eq!(n, UDP_DATAGRAM_CAP);
        assert_eq!(classify(&out[..n]), Datagram::Inner(&full));
        assert_eq!(classify(&out[..UDP_OVERHEAD]), Datagram::Invalid);
    }

    #[test]
    fn invalid_packets_do_not_open_a_flow() {
        let mut cover = Cover::new(1);
        let mut out = [0; OUT_CAP];
        for size in [UDP_CAP + 1, 0] {
            let sent = cover.outgoing(addr(1), &vec![0x2a; size], 0, &mut out);
            assert_eq!(sent.datagrams(&out).count(), 0);
            assert!(cover.flow(&addr(1)).is_none());
        }
        let full = [0x2a; UDP_CAP];
        let sent = cover.outgoing(addr(1), &full, 0, &mut out);
        assert_eq!(classify(&out[..sent.len]), Datagram::Inner(&full));
    }

    #[tokio::test]
    async fn socket_send_rejects_invalid_lengths_without_truncating() {
        let socket = Socket::bind("127.0.0.1:0").await.unwrap();
        let target = socket.local_addr().unwrap();
        for size in [UDP_CAP + 1, 0] {
            let result = socket.send_to(&vec![0x2a; size], target).await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        let full = [0x2a; UDP_CAP];
        assert_eq!(socket.send_to(&full, target).await.unwrap(), UDP_CAP);
    }

    #[test]
    fn a_flow_opens_with_a_greeting_and_repeats_it_after_a_pause() {
        let mut cover = Cover::new(8);
        let mut out = [0u8; OUT_CAP];
        let mut greets = |cover: &mut Cover, now_ms| {
            cover
                .outgoing(addr(1), b"hello", now_ms, &mut out)
                .greeting
                .is_some()
        };
        let first = cover.outgoing(addr(1), b"hello", 0, &mut [0u8; OUT_CAP]);
        assert!(first.greeting.is_some());
        assert!(!greets(&mut cover, 10));
        // Nothing comes back: the greeting may be lost, and a filter that
        // wants one first would then pass nothing. It goes again, after
        // twice as long each time and at most the idle time.
        let retry = Limits::greeting_retry().as_millis() as u64;
        let idle = Limits::flow_idle().as_millis() as u64;
        let (mut at, mut gap) = (0, retry);
        for _ in 0..8 {
            assert!(!greets(&mut cover, at + gap - 1));
            at += gap;
            assert!(greets(&mut cover, at));
            gap = (2 * gap).min(idle);
        }
        assert_eq!(gap, idle);
        // A packet from the other side ends that.
        let mut wire = [0u8; OUT_CAP];
        let n = short_header(1, b"reply", &mut wire);
        assert!(matches!(
            cover.incoming(addr(1), &wire[..n], at + 1),
            Incoming::Packet(packet) if &packet[..] == b"reply"
        ));
        assert!(!greets(&mut cover, at + idle));
        assert!(!greets(&mut cover, at + 2 * idle - 1));
        // A flow that was idle opens with a greeting again, and the wait
        // for an answer starts short again.
        at += 3 * idle;
        assert!(greets(&mut cover, at));
        assert!(!greets(&mut cover, at + retry - 1));
        assert!(greets(&mut cover, at + retry));
        // A packet from the other side keeps the flow open too.
        cover.incoming(addr(1), &wire[..n], at + idle);
        assert!(!greets(&mut cover, at + 2 * idle - 1));
    }

    /// Sends `packet` and returns its datagrams apart from a greeting.
    fn send(cover: &mut Cover, to: u16, packet: &[u8], now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = [0u8; OUT_CAP];
        let sent = cover.outgoing(addr(to), packet, now_ms, &mut out);
        let skip = usize::from(sent.greeting.is_some());
        sent.datagrams(&out)
            .skip(skip)
            .map(<[u8]>::to_vec)
            .collect()
    }

    fn packet_from(cover: &mut Cover, from: u16, datagram: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        match cover.incoming(addr(from), datagram, now_ms) {
            Incoming::Packet(packet) => Some(packet.into_owned()),
            _ => None,
        }
    }

    fn large(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| if i == 0 { 0x0a } else { i as u8 })
            .collect()
    }

    /// Carries datagrams from `a` (port 1) to `b` (port 2) over a path that
    /// drops those longer than `limit`, and the answers back.
    fn carry(a: &mut Cover, b: &mut Cover, sent: &[Vec<u8>], limit: usize, now_ms: u64) {
        for datagram in sent.iter().filter(|d| d.len() <= limit) {
            if let Incoming::Reply(answer) = b.incoming(addr(1), datagram, now_ms) {
                a.incoming(addr(2), &answer, now_ms);
            }
        }
    }

    const RETRY: u64 = Limits::probe_retry().as_millis() as u64;

    /// Two ends of a path that carries only the base size, once `a` has
    /// found that out, and the time by then.
    fn narrow_pair() -> (Cover, Cover, u64) {
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        let packet = large(UDP_CAP);
        // A new path is taken at its word after one pair of probes.
        let sent = send(&mut a, 2, &packet, 0);
        assert_eq!(sent.len(), 3, "whole, with two probes");
        assert_eq!(sent[0].len(), UDP_DATAGRAM_CAP);
        assert_eq!(sent[1].len(), UDP_DATAGRAM_CAP);
        assert_eq!(sent[2].len(), PROBE_ACK_LEN);
        carry(&mut a, &mut b, &sent, BASE_DATAGRAM, 1);
        (a, b, RETRY)
    }

    #[test]
    fn a_large_packet_goes_whole_until_only_short_probes_are_answered() {
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        // A small packet goes whole and brings no probe.
        let small = large(BASE_DATAGRAM - UDP_OVERHEAD);
        let sent = send(&mut a, 2, &small, 0);
        assert_eq!(sent.len(), 1);
        assert_eq!(packet_from(&mut b, 1, &sent[0], 0), Some(small));
        // A large one goes whole too, and its probes are answered.
        let packet = large(UDP_CAP);
        let sent = send(&mut a, 2, &packet, 0);
        assert_eq!(sent.len(), 3);
        assert!(
            sent.iter()
                .all(|d| matches!(classify(d), Datagram::Inner(_)))
        );
        assert_eq!(packet_from(&mut b, 1, &sent[0], 0).as_ref(), Some(&packet));
        carry(&mut a, &mut b, &sent[1..], UDP_DATAGRAM_CAP, 1);
        let again = Limits::probe_again().as_millis() as u64;
        assert_eq!(send(&mut a, 2, &packet, again).len(), 1);
        // Small packets never bring a probe, however long the pause.
        assert_eq!(send(&mut a, 2, b"\x0asmall", 10 * again).len(), 1);
        assert_eq!(send(&mut a, 2, &packet, 10 * again).len(), 3);

        for len in [BASE_DATAGRAM - UDP_OVERHEAD + 1, 1001, UDP_CAP] {
            let (mut a, mut b, now) = narrow_pair();
            let packet = large(len);
            let sent = send(&mut a, 2, &packet, now);
            assert_eq!(sent.len(), 2, "{len}: two parts");
            assert!(sent.iter().all(|d| d.len() <= BASE_DATAGRAM));
            assert_eq!(packet_from(&mut b, 1, &sent[0], now), None);
            assert_eq!(
                packet_from(&mut b, 1, &sent[1], now).as_ref(),
                Some(&packet)
            );
            assert!(b.halves.map.is_empty());
            // The other side takes the path for narrow in its direction too.
            let back = send(&mut b, 1, &packet, now);
            assert!(back.len() >= 2 && back[0].len() <= BASE_DATAGRAM);
            // In the other order too.
            let sent = send(&mut a, 2, &packet, now + 1);
            assert_eq!(packet_from(&mut b, 1, &sent[1], now + 1), None);
            assert_eq!(
                packet_from(&mut b, 1, &sent[0], now + 1).as_ref(),
                Some(&packet)
            );

            // The path is probed again, and an answered full probe ends
            // the splitting.
            let wait = Limits::probe_wait().as_millis() as u64;
            let sent = send(&mut a, 2, &packet, now + wait);
            assert_eq!(sent.len(), 4, "two parts and two probes");
            carry(&mut a, &mut b, &sent, UDP_DATAGRAM_CAP, now + wait);
            let whole = send(&mut a, 2, &packet, now + wait + 1);
            assert_eq!(whole.len(), 1);
            assert_eq!(packet_from(&mut b, 1, &whole[0], now), Some(packet));
        }
    }

    #[test]
    fn only_the_answer_to_its_own_full_probe_opens_a_path() {
        let (mut a, mut b, now) = narrow_pair();
        let packet = large(UDP_CAP);
        let now = now + Limits::probe_wait().as_millis() as u64;
        let sent = send(&mut a, 2, &packet, now);
        let (full, short) = (&sent[2], &sent[3]);
        // A probe cut short on the way is answered as a short one.
        let Incoming::Reply(cut) = b.incoming(addr(1), &full[..BASE_DATAGRAM], now) else {
            panic!("a probe is answered");
        };
        let Incoming::Reply(short) = b.incoming(addr(1), short, now) else {
            panic!("a probe is answered");
        };
        assert_eq!(cut, short);
        let Incoming::Reply(answer) = b.incoming(addr(1), full, now) else {
            panic!("a probe is answered");
        };
        assert_eq!(answer.len(), PROBE_ACK_LEN);
        assert_ne!(answer, short);
        // A guessed answer, or the right one from another address, is ignored.
        let mut guess = answer.clone();
        guess[UDP_OVERHEAD + 1] ^= 1;
        a.incoming(addr(2), &guess, now);
        a.incoming(addr(3), &answer, now);
        a.incoming(addr(2), &short, now);
        assert_eq!(send(&mut a, 2, &packet, now + 1).len(), 2);
        // The right one counts even when it is late.
        a.incoming(addr(2), &answer, now + 10_000);
        assert_eq!(send(&mut a, 2, &packet, now + 10_001).len(), 1);
    }

    #[test]
    fn a_path_that_loses_packets_is_not_taken_for_a_narrow_one() {
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        let packet = large(UDP_CAP);
        let wait = Limits::probe_wait().as_millis() as u64;
        let longest = Limits::probe_wait_max().as_millis() as u64;
        // One large packet every 100 ms for ten minutes, nothing answered.
        let mut probes = Vec::new();
        for now in (0..6000).map(|i| i * 100) {
            let sent = send(&mut a, 2, &packet, now);
            assert_eq!(sent[0].len(), UDP_DATAGRAM_CAP, "whole at {now}");
            if sent.len() == 3 {
                probes.push(now);
            }
        }
        let gaps: Vec<u64> = probes.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(gaps[..4], [wait, 2 * wait, 4 * wait, 8 * wait]);
        assert!(gaps.iter().all(|&gap| gap <= longest));
        assert!(probes.len() < 50, "{}", probes.len());

        // Short answers alone, with pairs in between that get both or
        // neither, do not make it narrow either.
        let mut now = 600_000 + longest;
        for round in 0..20 {
            let limit = match round % 2 {
                0 => UDP_DATAGRAM_CAP,
                _ => BASE_DATAGRAM,
            };
            let sent = send(&mut a, 2, &packet, now);
            assert_eq!(sent[0].len(), UDP_DATAGRAM_CAP, "whole in round {round}");
            carry(&mut a, &mut b, &sent[1..], limit, now + 1);
            now += Limits::probe_again().as_millis() as u64;
        }
        // A full answer that follows the short one undoes it.
        let sent = send(&mut a, 2, &packet, now);
        assert_eq!(sent.len(), 3);
        carry(&mut a, &mut b, &sent[2..], UDP_DATAGRAM_CAP, now + 1);
        assert_eq!(a.flows.map[&addr(2)].low, 1);
        // A path in doubt is probed with small packets too.
        assert_eq!(send(&mut a, 2, b"\x0asmall", now + 2).len(), 1);
        let sent = send(&mut a, 2, b"\x0asmall", now + RETRY);
        assert_eq!(sent.len(), 3);
        carry(
            &mut a,
            &mut b,
            &sent[1..2],
            UDP_DATAGRAM_CAP,
            now + RETRY + 1,
        );
        assert_eq!(a.flows.map[&addr(2)].low, 0);
        assert_eq!(send(&mut a, 2, &packet, now + RETRY + 2).len(), 1);

        // An address that large packets reach answers every probe as full,
        // so losing the full probes alone shows nothing.
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        let seen = Limits::large_seen().as_millis() as u64;
        let mut now = 0;
        for round in 0..20 {
            let sent = send(&mut a, 2, &packet, now);
            // Every other large packet arrives, and no full probe.
            if round % 2 == 0 {
                carry(&mut a, &mut b, &sent[..1], UDP_DATAGRAM_CAP, now);
            }
            carry(&mut a, &mut b, &sent[1..], BASE_DATAGRAM, now);
            assert_eq!(a.flows.map[&addr(2)].low, 0, "round {round}");
            now += seen / 2 - 1;
        }
    }

    #[test]
    fn a_path_of_a_size_in_between_keeps_what_fits_whole() {
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        let limit = 1072;
        let (fits, large) = (large(800), large(UDP_CAP));
        let mut now = 0;
        // Both sizes go all the time; only the smaller one arrives.
        for _ in 0..40 {
            for packet in [&fits, &large] {
                let sent = send(&mut a, 2, packet, now);
                carry(&mut a, &mut b, &sent, limit, now);
            }
            now += 100;
        }
        assert_eq!(a.flows.map[&addr(2)].limit, UDP_OVERHEAD + fits.len());
        assert_eq!(send(&mut a, 2, &fits, now).len(), 1);
        let sent = send(&mut a, 2, &large, now);
        assert!(sent.len() >= 2 && sent[0].len() <= BASE_DATAGRAM);
        assert_eq!(packet_from(&mut b, 1, &sent[0], now), None);
        assert_eq!(packet_from(&mut b, 1, &sent[1], now), Some(large));
    }

    #[test]
    fn a_narrow_path_is_probed_less_and_less_often() {
        let (mut a, mut b, start) = narrow_pair();
        let packet = large(UDP_CAP);
        let longest = Limits::probe_wait_max().as_millis() as u64;
        let mut probes = Vec::new();
        for now in (0..6000).map(|i| start + i * 100) {
            let sent = send(&mut a, 2, &packet, now);
            assert!(sent[0].len() <= BASE_DATAGRAM, "parts at {now}");
            if sent.len() == 4 {
                probes.push(now);
                carry(&mut a, &mut b, &sent[2..], BASE_DATAGRAM, now + 1);
            }
        }
        let gaps: Vec<u64> = probes.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.windows(2).all(|w| w[0] <= w[1]), "{gaps:?}");
        assert_eq!(gaps.last(), Some(&longest));
        assert!(probes.len() < 50, "{}", probes.len());
    }

    #[test]
    fn parts_are_bounded_and_bad_ones_are_dropped() {
        let (mut a, mut b, start) = narrow_pair();
        let cap = Limits::halves(8);
        let packet = large(UDP_CAP);
        // First parts whose second never comes.
        let firsts: Vec<Vec<u8>> = (0..3 * cap)
            .map(|_| send(&mut a, 2, &packet, start).swap_remove(0))
            .collect();
        for first in &firsts {
            assert_eq!(packet_from(&mut b, 1, first, start), None);
        }
        assert_eq!(b.halves.map.len(), cap);
        assert!(b.halves.order.len() <= cap);
        // The same part twice, a part with no data, an unknown index.
        let sent = send(&mut a, 2, &packet, start);
        assert_eq!(packet_from(&mut b, 1, &sent[0], start), None);
        assert_eq!(packet_from(&mut b, 1, &sent[0], start), None);
        assert_eq!(
            packet_from(&mut b, 1, &sent[1][..UDP_OVERHEAD + PART_HEADER], start),
            None
        );
        let mut third = sent[1].clone();
        third[UDP_OVERHEAD + 3] = 2;
        assert_eq!(packet_from(&mut b, 1, &third, start), None);
        // A second part from another address does not complete it.
        assert_eq!(packet_from(&mut b, 9, &sent[1], start), None);
        // Nor does one that comes too late.
        let late = start + Limits::part_wait().as_millis() as u64;
        assert_eq!(packet_from(&mut b, 1, &sent[1], late), None);
        assert_eq!(packet_from(&mut b, 1, &sent[0], late), Some(packet));
        // An answer to no probe, and a probe too short to hold a nonce.
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        for kind in [PROBE_ACK, PROBE] {
            let n = short_header(1, &[kind, 1, 2, 3], &mut out);
            assert!(matches!(
                b.incoming(addr(1), &out[..n], start),
                Incoming::Ignore
            ));
        }
    }

    #[test]
    fn a_plain_packet_is_neither_read_nor_sent() {
        let mut cover = Cover::new(8);
        let mut out = [0u8; OUT_CAP];
        let plain = [0x12, 3, 1, 2, 3];
        assert!(matches!(
            cover.incoming(addr(1), &plain, 0),
            Incoming::Ignore
        ));
        // Neither its sender nor a silent address is ever sent one.
        for port in [1, 2] {
            for now in [0, 1_000, 60_000, 3_600_000] {
                let sent = cover.outgoing(addr(port), &plain, now, &mut out);
                assert_eq!(classify(&out[..sent.len]), Datagram::Inner(&plain));
            }
        }
    }

    #[test]
    fn the_flow_table_and_the_greeting_rate_are_bounded() {
        let mut cover = Cover::new(4);
        let mut out = [0u8; OUT_CAP];
        let n = short_header(1, b"hello", &mut out);
        let seen = out;
        // Senders are not authenticated. Their flows fill a small table of
        // their own and leave the flows this side opened alone.
        let request = greeting(&[9; CID_LEN], "").unwrap();
        for port in 1..=4 {
            assert!(
                cover
                    .outgoing(addr(port), b"hello", 0, &mut out)
                    .greeting
                    .is_some()
            );
        }
        cover.incoming(addr(1), &request[..], 0);
        for port in 100..=1100 {
            cover.incoming(addr(port), &seen[..n], 0);
            cover.incoming(addr(port + 2000), &request[..], 0);
        }
        let strangers = Limits::strangers(4);
        assert_eq!(cover.strangers.map.len(), strangers);
        assert_eq!(cover.strangers.order.len(), strangers);
        assert_eq!(cover.flows.map.len(), 4);
        for port in 1..=4 {
            assert!(cover.flows.map.contains_key(&addr(port)));
        }
        // The flow to the first address still knows the ID it was given.
        cover.outgoing(addr(1), b"hello", 1, &mut out);
        assert_eq!(out[1..UDP_OVERHEAD], request[7 + CID_LEN..7 + 2 * CID_LEN]);
        // A fifth flow of this side's own pushes out its oldest, as before.
        cover.outgoing(addr(5), b"hello", 1, &mut out);
        assert_eq!(cover.flows.map.len(), 4);
        assert!(!cover.flows.map.contains_key(&addr(1)));
        // A sender that this side then sends to becomes one of its flows
        // and keeps what was learned from it.
        cover.outgoing(addr(3100), b"hello", 2, &mut out);
        assert!(cover.flows.map.contains_key(&addr(3100)));
        assert!(!cover.strangers.map.contains_key(&addr(3100)));
        assert_eq!(out[1..UDP_OVERHEAD], request[7 + CID_LEN..7 + 2 * CID_LEN]);

        let mut cover = Cover::new(4096);
        let limit = Limits::greetings_per_second() as usize;
        let sent = (0..2 * limit)
            .filter(|&i| {
                cover
                    .outgoing(addr(i as u16), b"hello", 5, &mut out)
                    .greeting
                    .is_some()
            })
            .count();
        assert_eq!(sent, limit);
        // A flow that the budget refused a greeting gets it with a later
        // packet.
        let refused = addr(2 * limit as u16 - 1);
        assert!(
            cover
                .outgoing(refused, b"hello", 1005, &mut out)
                .greeting
                .is_some()
        );
        // Replies have a budget of their own: greetings from outside do
        // not use up the one above, and they are bounded too.
        let replied = (0..2 * limit)
            .filter(|&i| {
                let from = addr(30_000 + i as u16);
                matches!(cover.incoming(from, &request[..], 2005), Incoming::Reply(_))
            })
            .count();
        assert_eq!(replied, limit);
        assert!(
            cover
                .outgoing(addr(29_000), b"hello", 2005, &mut out)
                .greeting
                .is_some()
        );
        assert!(matches!(
            cover.incoming(addr(60_000), &request[..], 2005),
            Incoming::Ignore
        ));
        assert!(matches!(
            cover.incoming(addr(60_000), &request[..], 3005),
            Incoming::Reply(_)
        ));
        // The relay then addresses that client by the ID it chose.
        let sent = cover.outgoing(addr(60_000), b"hello", 3006, &mut out);
        assert!(sent.greeting.is_none());
        assert_eq!(out[1..UDP_OVERHEAD], request[7 + CID_LEN..7 + 2 * CID_LEN]);
        // A reply is not answered, and neither is a greeting that crossed ours.
        let mut peer = Cover::new(4);
        assert!(
            peer.outgoing(addr(1), b"hello", 0, &mut out)
                .greeting
                .is_some()
        );
        let reply = greeting_reply(&request[..]).unwrap();
        assert!(matches!(
            peer.incoming(addr(1), &reply[..], 1),
            Incoming::Ignore
        ));
        assert!(matches!(
            peer.incoming(addr(1), &request[..], 2),
            Incoming::Ignore
        ));
        // After a pause the other side opens the flow again and is answered.
        let idle = Limits::flow_idle().as_millis() as u64;
        assert!(matches!(
            peer.incoming(addr(1), &request[..], idle),
            Incoming::Reply(_)
        ));
    }

    #[tokio::test]
    async fn a_tls_client_and_server_exchange_frames() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let accept = tokio::spawn(async move {
            tls_accept(&mut server).await.unwrap();
            server
        });
        tls_connect(&mut client, "relay.example").await.unwrap();
        let mut server = accept.await.unwrap();

        let mut buf = [0u8; UDP_CAP];
        for len in [5, 127, 128, UDP_CAP] {
            let frame = vec![0x5a; len];
            write_tls_frame(&mut client, &frame).await.unwrap();
            let n = read_tls_frame(&mut server, &mut buf)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &frame[..]);
            write_tls_frame(&mut server, &frame).await.unwrap();
            let n = read_tls_frame(&mut client, &mut buf)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &frame[..]);
        }
        assert!(write_tls_frame(&mut client, &[0; 4]).await.is_err());
        drop(client);
        assert!(
            read_tls_frame(&mut server, &mut buf)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_client_hello_looks_like_a_browser() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(async move { tls_connect(&mut client, "relay.example").await });
        let mut hello = [0u8; 5 + 512];
        server.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[..5], [0x16, 3, 1, 2, 0]);
        assert_eq!(hello[5..9], [1, 0, 1, 0xfc]);
        assert!(hello.windows(13).any(|w| w == b"relay.example"));
        drop(server);
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn a_plain_client_is_refused() {
        for start in [vec![0x2a, 1, 2, 3, 4, 5], vec![0x16, 0x12, 3, 9, 9, 9]] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            client.write_all(&start).await.unwrap();
            assert!(tls_accept(&mut server).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_bad_record_is_refused() {
        let mut buf = [0u8; UDP_CAP];
        // A wrong type, an empty record, and a record with two frames in it.
        for bytes in [
            vec![0x16, 3, 3, 0, 6, 5, 1, 2, 3, 4, 5],
            vec![0x17, 3, 3, 0, 0],
            vec![0x17, 3, 3, 0, 12, 5, 1, 2, 3, 4, 5, 5, 1, 2, 3, 4, 5],
        ] {
            let mut src = &bytes[..];
            assert!(read_tls_frame(&mut src, &mut buf).await.is_err());
        }
        let (mut client, mut server) = tokio::io::duplex(8 * 1024);
        let mut big = vec![0x16, 3, 1, 0xff, 0xff];
        big.resize(4096, 0);
        client.write_all(&big).await.unwrap();
        assert!(tls_accept(&mut server).await.is_err());
    }

    #[tokio::test]
    async fn tls_peek_distinguishes_cover_tag_from_browser_hellos() {
        assert_eq!(
            tcp_cover_tag(&[0x42; 32]).unwrap().to_vec(),
            hex("d4c2d69eedb5590cf678b558653dbf220e19c6f66d1fbef0e58d59f6ee55052f")
        );

        // Native cover ClientHello matches the tag and completes via tls_accept_hello.
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let accept = tokio::spawn(async move {
            let peek = tls_peek_hello(&mut server).await.unwrap();
            assert!(peek.is_cover());
            tls_accept_hello(&mut server, peek).await.unwrap();
            server
        });
        tls_connect(&mut client, "relay.example").await.unwrap();
        let mut server = accept.await.unwrap();
        write_tls_frame(&mut client, b"hello").await.unwrap();
        let mut buf = [0u8; UDP_CAP];
        let n = read_tls_frame(&mut server, &mut buf)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");

        // An untagged (real browser) ClientHello — including a large PQ one —
        // is classified as non-cover and its exact raw bytes are preserved.
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let mut pq_hello = vec![0u8; 4096];
        pq_hello[0] = 1;
        pq_hello[38] = 32;
        let mut raw_sent = Vec::new();
        record(&mut raw_sent, TLS_HANDSHAKE, 1, &pq_hello);
        client.write_all(&raw_sent).await.unwrap();
        let peek = tls_peek_hello(&mut server).await.unwrap();
        assert!(!peek.is_cover());
        assert_eq!(peek.into_raw(), raw_sent);
    }
}
