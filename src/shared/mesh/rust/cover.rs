//! Gives mesh traffic the shape of QUIC on UDP and of TLS 1.3 on TCP, so a
//! passive filter that allows HTTPS lets it through. It hides nothing and
//! authenticates nothing: the mesh session inside does both.
//!
//! UDP. A flow opens with a real QUIC v1 Initial packet (RFC 9001), which a
//! filter can decrypt and read a ClientHello from. The other side answers
//! with its own Initial. Every mesh packet then follows a QUIC short header:
//! `[first byte][8-byte connection ID][mesh packet]`.
//!
//! Path size. A path may not carry a full datagram. Until a padded probe to
//! an address is answered, a packet that needs more than [`BASE_DATAGRAM`]
//! bytes goes as two parts, each under its own short header:
//! `[1][packet number, 2 bytes][0 or 1][half of the mesh packet]`. A probe is
//! `[3][nonce, 8 bytes][padding]` in a full datagram and its answer is
//! `[5][nonce]`. A mesh packet never starts with 1, 3 or 5.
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
/// The largest datagram sent to an address before a probe to it is answered.
/// With IP and UDP headers it takes 641 bytes over IPv4 and 661 over IPv6.
pub const BASE_DATAGRAM: usize = UDP_OVERHEAD + PART_HEADER + UDP_CAP / 2;
/// Room for the datagrams of one mesh packet: one whole, or two parts.
pub const OUT_CAP: usize = UDP_CAP + 2 * (UDP_OVERHEAD + PART_HEADER);

const PART: u8 = 1;
const PROBE: u8 = 3;
const PROBE_ACK: u8 = 5;
const PART_HEADER: usize = 4;
const NONCE_LEN: usize = 8;
const PROBE_ACK_LEN: usize = UDP_OVERHEAD + 1 + NONCE_LEN;

const CID_LEN: usize = 8;
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CIPHER_CHANGE: u8 = 0x14;
const TLS_DATA: u8 = 0x17;
const TLS_CLIENT_FINISHED_LEN: usize = 53;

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
    let n = inner.len().min(UDP_CAP).min(out.len() - UDP_OVERHEAD);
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
    pub async fn bind<A: tokio::net::ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: tokio::net::UdpSocket::bind(addr).await?,
            cover: std::sync::Mutex::new(Cover::new(Limits::peer_flows())),
            started: std::time::Instant::now(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Sends one mesh packet and returns its length.
    pub async fn send_to(&self, packet: &[u8], target: SocketAddr) -> io::Result<usize> {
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
            let (n, from) = self.inner.recv_from(&mut raw).await?;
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
                // Only a probe: a bare socket does not answer greetings.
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
    /// Whether a full datagram is known to reach this address.
    full: bool,
    /// When that was last shown.
    confirmed_ms: u64,
    /// The probe that waits for its answer: its nonce and when it went.
    probe: Option<(u64, u64)>,
    /// How long to wait for that answer before the next probe.
    probe_gap_ms: u64,
    /// Probes in a row that got no answer.
    misses: u32,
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
pub struct Outgoing {
    /// Send this first when it is set.
    pub greeting: Option<Box<[u8; GREETING_LEN]>>,
    /// Bytes of the first datagram written to the caller's buffer.
    pub len: usize,
    /// Bytes of a second datagram right behind the first, or 0.
    pub second: usize,
    /// Send this last when it is set: it asks whether a full datagram arrives.
    pub probe: Option<Box<[u8; UDP_DATAGRAM_CAP]>>,
}

impl Outgoing {
    /// The datagrams to send, in order. `out` is the buffer given to
    /// [`Cover::outgoing`].
    pub fn datagrams<'a>(&'a self, out: &'a [u8; OUT_CAP]) -> impl Iterator<Item = &'a [u8]> {
        let parts = [&out[..self.len], &out[self.len..self.len + self.second]];
        (self.greeting.as_ref().map(|g| &g[..]).into_iter())
            .chain(parts.into_iter().filter(|part| !part.is_empty()))
            .chain(self.probe.as_ref().map(|p| &p[..]))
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
    flows: Recent<SocketAddr, Flow>,
    /// First halves by sender and packet number. Senders are not
    /// authenticated, so this is small and apart from the flows.
    halves: Recent<(SocketAddr, u16), Half>,
    budget_start_ms: u64,
    budget_used: u32,
}

impl Cover {
    /// `flows` bounds the addresses remembered.
    pub fn new(flows: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            flows: Recent::new(flows),
            halves: Recent::new(Limits::halves(flows)),
            budget_start_ms: 0,
            budget_used: 0,
        }
    }

    /// Limits greetings and replies, which are large, to a rate per second.
    fn spend(&mut self, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.budget_start_ms) >= 1000 {
            self.budget_start_ms = now_ms;
            self.budget_used = 0;
        }
        if self.budget_used >= Limits::greetings_per_second() {
            return false;
        }
        self.budget_used += 1;
        true
    }

    /// Records activity and returns how long the flow was idle, or `None`
    /// for a new flow.
    fn touch(&mut self, addr: SocketAddr, now_ms: u64) -> Option<u64> {
        if let Some(flow) = self.flows.map.get_mut(&addr) {
            let idle = now_ms.saturating_sub(flow.last_ms);
            flow.last_ms = now_ms;
            return Some(idle);
        }
        let flow = Flow {
            last_ms: now_ms,
            cid: None,
            greeted_ms: None,
            full: false,
            confirmed_ms: 0,
            probe: None,
            probe_gap_ms: Limits::probe_wait().as_millis() as u64,
            misses: 0,
            next_part: 0,
        };
        self.flows.insert(addr, flow);
        None
    }

    fn greeted_lately(&self, addr: SocketAddr, now_ms: u64) -> bool {
        let sent = self.flows.map.get(&addr).and_then(|flow| flow.greeted_ms);
        sent.is_some_and(|at| now_ms.saturating_sub(at) < Limits::flow_idle().as_millis() as u64)
    }

    fn set_greeted(&mut self, addr: SocketAddr, now_ms: u64) {
        if let Some(flow) = self.flows.map.get_mut(&addr) {
            flow.greeted_ms = Some(now_ms);
        }
    }

    /// Reads one datagram from `src`.
    pub fn incoming<'a>(&mut self, src: SocketAddr, buf: &'a [u8], now_ms: u64) -> Incoming<'a> {
        let src = canonicalize_socket_addr(src);
        match classify(buf) {
            Datagram::Inner(packet) => {
                self.touch(src, now_ms);
                match packet[0] {
                    PART => self.join(src, &packet[1..], now_ms),
                    // Only a full datagram shows that one arrives.
                    PROBE if buf.len() == UDP_DATAGRAM_CAP => {
                        let mut ack = [0u8; PROBE_ACK_LEN];
                        ack[..UDP_OVERHEAD].copy_from_slice(&buf[..UDP_OVERHEAD]);
                        ack[UDP_OVERHEAD] = PROBE_ACK;
                        ack[UDP_OVERHEAD + 1..].copy_from_slice(&packet[1..1 + NONCE_LEN]);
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
                self.touch(src, now_ms);
                // Later packets to this address carry the ID it chose.
                if let Some(cid) = source_cid(buf)
                    && let Some(flow) = self.flows.map.get_mut(&src)
                {
                    flow.cid = Some(cid);
                }
                // Answer like a server, unless this side opened the flow
                // too. That also keeps a reply from being answered.
                if buf.len() >= GREETING_LEN
                    && !self.greeted_lately(src, now_ms)
                    && self.spend(now_ms)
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

    fn probe_answered(&mut self, src: SocketAddr, nonce: &[u8], now_ms: u64) {
        if let Some(flow) = self.flows.map.get_mut(&src)
            && let Some((sent, _)) = flow.probe
            && nonce == sent.to_be_bytes()
        {
            flow.full = true;
            flow.confirmed_ms = now_ms;
            flow.probe = None;
            flow.probe_gap_ms = Limits::probe_wait().as_millis() as u64;
            flow.misses = 0;
        }
    }

    /// Decides whether a probe goes out with a packet too large for the base
    /// size, and gives up on full datagrams when probes stay unanswered.
    /// Small packets never bring a probe, so an address that only sent a
    /// short request is never sent a large one.
    fn probe_due(flow: &mut Flow, now_ms: u64) -> Option<u64> {
        let wait = Limits::probe_wait().as_millis() as u64;
        if flow.full
            && now_ms.saturating_sub(flow.confirmed_ms) < Limits::probe_again().as_millis() as u64
        {
            return None;
        }
        if let Some((_, sent_ms)) = flow.probe {
            if now_ms.saturating_sub(sent_ms) < flow.probe_gap_ms {
                return None;
            }
            flow.misses += 1;
            if flow.full && flow.misses >= Limits::probe_misses() {
                flow.full = false;
            }
            if !flow.full {
                let longest = Limits::probe_wait_max().as_millis() as u64;
                flow.probe_gap_ms = (flow.probe_gap_ms * 2).clamp(wait, longest);
            }
        }
        let mut nonce = [0u8; NONCE_LEN];
        random_bytes(&mut nonce).ok()?;
        let nonce = u64::from_be_bytes(nonce);
        flow.probe = Some((nonce, now_ms));
        Some(nonce)
    }

    /// Writes the datagrams for one mesh packet to `dst` into `out`.
    pub fn outgoing(
        &mut self,
        dst: SocketAddr,
        inner: &[u8],
        now_ms: u64,
        out: &mut [u8; OUT_CAP],
    ) -> Outgoing {
        let dst = canonicalize_socket_addr(dst);
        let idle = self.touch(dst, now_ms);
        let chosen = self.flows.map.get(&dst).and_then(|flow| flow.cid);
        let cid = chosen.unwrap_or_else(|| self.hasher.hash_one(dst));
        let stale = idle.is_none_or(|idle| idle >= Limits::flow_idle().as_millis() as u64);
        let greeting = if stale && self.spend(now_ms) {
            self.set_greeted(dst, now_ms);
            greeting(&cid.to_be_bytes(), Limits::server_name())
        } else {
            None
        };
        let inner = &inner[..inner.len().min(UDP_CAP)];
        let mut sent = Outgoing {
            greeting,
            len: 0,
            second: 0,
            probe: None,
        };
        let flow = self.flows.map.get_mut(&dst);
        let Some(flow) = flow.filter(|_| UDP_OVERHEAD + inner.len() > BASE_DATAGRAM) else {
            sent.len = short_header(cid, inner, out);
            return sent;
        };
        if let Some(nonce) = Self::probe_due(flow, now_ms) {
            let mut probe = Box::new([0u8; UDP_DATAGRAM_CAP]);
            // Padding that looks like the ciphertext it stands for.
            if random_bytes(&mut probe[..]).is_ok() {
                let mut head = [0u8; 1 + NONCE_LEN];
                head[0] = PROBE;
                head[1..].copy_from_slice(&nonce.to_be_bytes());
                short_header(cid, &head, &mut probe[..UDP_OVERHEAD + head.len()]);
                sent.probe = Some(probe);
            }
        }
        if flow.full {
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
fn client_hello(name: &str, session: &[u8], quic: Option<&[u8]>) -> Option<Vec<u8>> {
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
    body.extend_from_slice(&random::<32>()?);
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

/// The Initial packet that opens a flow, as a QUIC client sends it.
pub fn greeting(dcid: &[u8; CID_LEN], name: &str) -> Option<Box<[u8; GREETING_LEN]>> {
    let scid = random::<CID_LEN>()?;
    let hello = client_hello(name, &[], Some(&scid))?;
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

/// Opens a TCP connection the way a TLS 1.3 client does.
pub async fn tls_connect<S>(stream: &mut S, name: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let failed = || io::Error::other("random bytes unavailable");
    let session = random::<32>().ok_or_else(failed)?;
    let hello = client_hello(name, &session, None).ok_or_else(failed)?;
    let mut out = Vec::with_capacity(hello.len() + 5);
    record(&mut out, TLS_HANDSHAKE, 1, &hello);
    stream.write_all(&out).await?;
    stream.flush().await?;

    read_record(stream, TLS_HANDSHAKE, Limits::tls_hello_max()).await?;
    read_record(stream, TLS_CIPHER_CHANGE, 1).await?;
    read_record(stream, TLS_DATA, Limits::tls_flight_max()).await?;

    let mut out = Vec::with_capacity(6 + 5 + TLS_CLIENT_FINISHED_LEN);
    record(&mut out, TLS_CIPHER_CHANGE, 3, &[1]);
    let finished = random::<TLS_CLIENT_FINISHED_LEN>().ok_or_else(failed)?;
    record(&mut out, TLS_DATA, 3, &finished);
    stream.write_all(&out).await?;
    stream.flush().await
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

/// Connects to a TCP relay and opens the way a TLS 1.3 client does. Run it
/// inside a timeout.
pub async fn connect(addr: SocketAddr, name: &str) -> io::Result<tokio::net::TcpStream> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    tls_connect(&mut stream, name).await?;
    Ok(stream)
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
    fn a_flow_opens_with_a_greeting_and_repeats_it_after_a_pause() {
        let mut cover = Cover::new(8);
        let mut out = [0u8; OUT_CAP];
        let first = cover.outgoing(addr(1), b"hello", 0, &mut out);
        assert!(first.greeting.is_some());
        assert_eq!(classify(&out[..first.len]), Datagram::Inner(b"hello"));
        assert!(
            cover
                .outgoing(addr(1), b"hello", 10, &mut out)
                .greeting
                .is_none()
        );
        let idle = Limits::flow_idle().as_millis() as u64;
        assert!(
            cover
                .outgoing(addr(1), b"hello", idle + 9, &mut out)
                .greeting
                .is_none()
        );
        assert!(
            cover
                .outgoing(addr(1), b"hello", 2 * idle + 9, &mut out)
                .greeting
                .is_some()
        );
        // A packet from the other side keeps the flow open too.
        let n = short_header(1, b"reply", &mut out);
        let seen = out;
        assert!(matches!(
            cover.incoming(addr(1), &seen[..n], 3 * idle),
            Incoming::Packet(packet) if &packet[..] == b"reply"
        ));
        assert!(
            cover
                .outgoing(addr(1), b"hello", 4 * idle - 1, &mut out)
                .greeting
                .is_none()
        );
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

    #[test]
    fn a_large_packet_goes_in_two_parts_until_a_probe_is_answered() {
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        // A small packet goes whole and brings no probe.
        let small = large(BASE_DATAGRAM - UDP_OVERHEAD);
        let sent = send(&mut a, 2, &small, 0);
        assert_eq!(sent.len(), 1);
        assert_eq!(packet_from(&mut b, 1, &sent[0], 0), Some(small));

        for len in [BASE_DATAGRAM - UDP_OVERHEAD + 1, 1001, UDP_CAP] {
            let (mut a, mut b) = (Cover::new(8), Cover::new(8));
            let packet = large(len);
            let sent = send(&mut a, 2, &packet, 0);
            // Two parts, then the probe.
            assert_eq!(sent.len(), 3, "{len}");
            assert!(sent[..2].iter().all(|d| d.len() <= BASE_DATAGRAM));
            assert_eq!(sent[2].len(), UDP_DATAGRAM_CAP);
            assert!(
                sent.iter()
                    .all(|d| matches!(classify(d), Datagram::Inner(_)))
            );
            assert_eq!(packet_from(&mut b, 1, &sent[0], 1), None);
            assert_eq!(packet_from(&mut b, 1, &sent[1], 1).as_ref(), Some(&packet));
            assert!(b.halves.map.is_empty());
            // In the other order too.
            let again = send(&mut a, 2, &packet, 2);
            assert_eq!(again.len(), 2, "the probe waits for its answer");
            assert_eq!(packet_from(&mut b, 1, &again[1], 3), None);
            assert_eq!(packet_from(&mut b, 1, &again[0], 3).as_ref(), Some(&packet));

            // The answer to the probe ends the splitting.
            let Incoming::Reply(answer) = b.incoming(addr(1), &sent[2], 4) else {
                panic!("a probe is answered");
            };
            assert_eq!(answer.len(), PROBE_ACK_LEN);
            assert!(matches!(a.incoming(addr(2), &answer, 5), Incoming::Ignore));
            let whole = send(&mut a, 2, &packet, 6);
            assert_eq!(whole.len(), 1);
            assert_eq!(packet_from(&mut b, 1, &whole[0], 6), Some(packet));
        }
    }

    #[test]
    fn only_the_answer_to_its_own_full_probe_opens_a_path() {
        let (mut a, mut b) = (Cover::new(8), Cover::new(8));
        let packet = large(UDP_CAP);
        let sent = send(&mut a, 2, &packet, 0);
        let probe = &sent[2];
        // A probe cut short on the way shows nothing.
        assert!(matches!(
            b.incoming(addr(1), &probe[..BASE_DATAGRAM], 1),
            Incoming::Ignore
        ));
        let Incoming::Reply(answer) = b.incoming(addr(1), probe, 1) else {
            panic!("a probe is answered");
        };
        // A guessed answer, or the right one from another address, is ignored.
        let mut guess = answer.clone();
        guess[PROBE_ACK_LEN - 1] ^= 1;
        a.incoming(addr(2), &guess, 2);
        a.incoming(addr(3), &answer, 2);
        assert_eq!(send(&mut a, 2, &packet, 3).len(), 2);
        a.incoming(addr(2), &answer, 4);
        assert_eq!(send(&mut a, 2, &packet, 5).len(), 1);
    }

    #[test]
    fn unanswered_probes_back_off_and_a_narrower_path_is_noticed() {
        let mut a = Cover::new(8);
        let mut b = Cover::new(8);
        let packet = large(UDP_CAP);
        let wait = Limits::probe_wait().as_millis() as u64;
        let longest = Limits::probe_wait_max().as_millis() as u64;
        // One large packet every 100 ms for ten minutes, nothing answered.
        let probes: Vec<u64> = (0..6000)
            .map(|i| i * 100)
            .filter(|&now| send(&mut a, 2, &packet, now).len() == 3)
            .collect();
        let gaps: Vec<u64> = probes.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(gaps[..4], [wait, 2 * wait, 4 * wait, 8 * wait]);
        assert!(gaps.iter().all(|&gap| gap <= longest));
        assert!(probes.len() < 20, "{}", probes.len());

        // Once answered, the path is probed again while large packets go.
        let mut now = 600_000 + longest;
        let sent = send(&mut a, 2, &packet, now);
        let Incoming::Reply(answer) = b.incoming(addr(1), &sent[2], now) else {
            panic!("a probe is answered");
        };
        a.incoming(addr(2), &answer, now);
        let again = Limits::probe_again().as_millis() as u64;
        assert_eq!(send(&mut a, 2, &packet, now + again - 1).len(), 1);
        // Small packets never bring a probe, however long the pause.
        assert_eq!(send(&mut a, 2, b"\x0asmall", now + 10 * again).len(), 1);
        // The path became narrower: the probes go unanswered.
        now += again;
        let mut whole = 0;
        for _ in 0..Limits::probe_misses() {
            let sent = send(&mut a, 2, &packet, now);
            assert_eq!(sent.len(), 2, "whole, with a probe");
            assert_eq!(sent[1].len(), UDP_DATAGRAM_CAP);
            whole += 1;
            now += wait;
        }
        assert_eq!(whole, Limits::probe_misses());
        let sent = send(&mut a, 2, &packet, now);
        assert_eq!(sent.len(), 3, "back to two parts");
        assert!(sent[0].len() <= BASE_DATAGRAM && sent[1].len() <= BASE_DATAGRAM);
    }

    #[test]
    fn parts_are_bounded_and_bad_ones_are_dropped() {
        let mut a = Cover::new(8);
        let mut b = Cover::new(8);
        let cap = Limits::halves(8);
        let packet = large(UDP_CAP);
        // First parts whose second never comes.
        let firsts: Vec<Vec<u8>> = (0..3 * cap as u64)
            .map(|i| send(&mut a, 2, &packet, i).swap_remove(0))
            .collect();
        for first in &firsts {
            assert_eq!(packet_from(&mut b, 1, first, 0), None);
        }
        assert_eq!(b.halves.map.len(), cap);
        assert!(b.halves.order.len() <= cap);
        // The same part twice, a part with no data, an unknown index.
        let sent = send(&mut a, 2, &packet, 0);
        assert_eq!(packet_from(&mut b, 1, &sent[0], 0), None);
        assert_eq!(packet_from(&mut b, 1, &sent[0], 0), None);
        assert_eq!(
            packet_from(&mut b, 1, &sent[1][..UDP_OVERHEAD + PART_HEADER], 0),
            None
        );
        let mut third = sent[1].clone();
        third[UDP_OVERHEAD + 3] = 2;
        assert_eq!(packet_from(&mut b, 1, &third, 0), None);
        // A second part from another address does not complete it.
        assert_eq!(packet_from(&mut b, 9, &sent[1], 0), None);
        // Nor does one that comes too late.
        let late = Limits::part_wait().as_millis() as u64;
        assert_eq!(packet_from(&mut b, 1, &sent[1], late), None);
        assert_eq!(packet_from(&mut b, 1, &sent[0], late), Some(packet));
        // An answer to no probe, and a probe too short to hold a nonce.
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        for kind in [PROBE_ACK, PROBE] {
            let n = short_header(1, &[kind, 1, 2, 3], &mut out);
            assert_eq!(packet_from(&mut b, 1, &out[..n], 0), None);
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
        for port in 1..=100 {
            cover.incoming(addr(port), &seen[..n], 0);
        }
        assert_eq!(cover.flows.map.len(), 4);
        assert_eq!(cover.flows.order.len(), 4);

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
        // The budget also covers replies. This address was not greeted.
        let request = greeting(&[9; CID_LEN], "").unwrap();
        assert!(matches!(
            cover.incoming(addr(60_000), &request[..], 5),
            Incoming::Ignore
        ));
        assert!(matches!(
            cover.incoming(addr(60_000), &request[..], 1005),
            Incoming::Reply(_)
        ));
        // The relay then addresses that client by the ID it chose.
        let sent = cover.outgoing(addr(60_000), b"hello", 1006, &mut out);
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
}
