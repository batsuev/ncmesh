//! Gives mesh traffic the shape of QUIC on UDP and of TLS 1.3 on TCP, so a
//! passive filter that allows HTTPS lets it through. It hides nothing and
//! authenticates nothing: the mesh session inside does both.
//!
//! UDP. A flow opens with a real QUIC v1 Initial packet (RFC 9001), which a
//! filter can decrypt and read a ClientHello from. The other side answers
//! with its own Initial. Every mesh packet then follows a QUIC short header:
//! `[first byte][8-byte connection ID][mesh packet]`.
//!
//! TCP. The client sends a ClientHello, the relay a ServerHello and what
//! looks like its encrypted flight, the client what looks like its Finished.
//! Each mesh frame then travels in one application-data record.
//!
//! Plain mesh packets are still read, and an address that sends them is
//! answered the same way. An address that never answers the cover gets the
//! plain packet as well, and a relay that fails the TLS handshake is dialed
//! plainly next. So peers and relays older than the cover keep working. Keep the bytes in step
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
    /// A mesh packet with no cover, from an older peer.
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

fn short_header(cid: u64, inner: &[u8], out: &mut [u8; UDP_DATAGRAM_CAP]) -> usize {
    let n = inner.len().min(UDP_CAP);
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

/// A bounded table that forgets its oldest address first.
struct Recent<V> {
    map: HashMap<SocketAddr, V>,
    order: VecDeque<SocketAddr>,
    cap: usize,
}

impl<V> Recent<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, addr: SocketAddr, value: V) -> Option<V> {
        if let Some(slot) = self.map.get_mut(&addr) {
            return Some(std::mem::replace(slot, value));
        }
        let mut evicted = None;
        if self.map.len() >= self.cap
            && let Some(old) = self.order.pop_front()
        {
            evicted = self.map.remove(&old);
        }
        self.map.insert(addr, value);
        self.order.push_back(addr);
        evicted
    }
}

struct Flow {
    last_ms: u64,
    plain: bool,
    /// The connection ID the other side named as its own in a greeting.
    cid: Option<u64>,
    /// When the first packet was sent or received.
    opened_ms: u64,
    /// Whether anything has arrived from this address.
    heard: bool,
    /// When a greeting or a reply last went to this address.
    greeted_ms: Option<u64>,
}

/// What to put on the wire for one mesh packet.
pub struct Outgoing {
    /// Send this first when it is set.
    pub greeting: Option<Box<[u8; GREETING_LEN]>>,
    /// Bytes of the datagram written to the caller's buffer.
    pub len: usize,
    /// Send the mesh packet as it is too. The address has not answered the
    /// cover, so it may be a peer or relay older than the cover.
    pub also_plain: bool,
}

/// What a received datagram asks for.
pub enum Incoming<'a> {
    /// A mesh packet to handle.
    Packet(&'a [u8]),
    /// A greeting to answer with these bytes.
    Reply(Box<[u8; GREETING_LEN]>),
    /// Nothing to do.
    Ignore,
}

/// Per-socket cover state: which addresses a flow is open with, and which of
/// them speak without cover.
pub struct Cover {
    hasher: RandomState,
    flows: Recent<Flow>,
    plain: usize,
    budget_start_ms: u64,
    budget_used: u32,
}

impl Cover {
    /// `flows` bounds the addresses remembered.
    pub fn new(flows: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            flows: Recent::new(flows),
            plain: 0,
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

    fn touch(&mut self, addr: SocketAddr, now_ms: u64, plain: Option<bool>) -> Option<u64> {
        let heard = plain.is_some();
        if let Some(flow) = self.flows.map.get_mut(&addr) {
            let idle = now_ms.saturating_sub(flow.last_ms);
            flow.last_ms = now_ms;
            flow.heard |= plain.is_some();
            if let Some(plain) = plain
                && flow.plain != plain
            {
                flow.plain = plain;
                if plain {
                    self.plain += 1;
                } else {
                    self.plain -= 1;
                }
            }
            return Some(idle);
        }
        let plain = plain.unwrap_or(false);
        self.plain += usize::from(plain);
        let flow = Flow {
            last_ms: now_ms,
            plain,
            cid: None,
            opened_ms: now_ms,
            heard,
            greeted_ms: None,
        };
        if let Some(old) = self.flows.insert(addr, flow)
            && old.plain
        {
            self.plain -= 1;
        }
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
            Datagram::Plain(packet) => {
                self.touch(src, now_ms, Some(true));
                Incoming::Packet(packet)
            }
            Datagram::Inner(packet) => {
                self.touch(src, now_ms, Some(false));
                Incoming::Packet(packet)
            }
            Datagram::Greeting => {
                self.touch(src, now_ms, Some(false));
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
                    return Incoming::Reply(reply);
                }
                Incoming::Ignore
            }
            Datagram::Invalid => Incoming::Ignore,
        }
    }

    /// Writes the datagram for one mesh packet to `dst` into `out`.
    pub fn outgoing(
        &mut self,
        dst: SocketAddr,
        inner: &[u8],
        now_ms: u64,
        out: &mut [u8; UDP_DATAGRAM_CAP],
    ) -> Outgoing {
        let dst = canonicalize_socket_addr(dst);
        let idle = self.touch(dst, now_ms, None);
        if self.plain != 0 && self.flows.map.get(&dst).is_some_and(|flow| flow.plain) {
            let n = inner.len().min(UDP_CAP);
            out[..n].copy_from_slice(&inner[..n]);
            return Outgoing {
                greeting: None,
                len: n,
                also_plain: false,
            };
        }
        let flow = self.flows.map.get(&dst);
        let chosen = flow.and_then(|flow| flow.cid);
        let also_plain = flow.is_some_and(|flow| {
            !flow.heard
                && now_ms.saturating_sub(flow.opened_ms) >= Limits::plain_after().as_millis() as u64
        });
        let cid = chosen.unwrap_or_else(|| self.hasher.hash_one(dst));
        let stale = idle.is_none_or(|idle| idle >= Limits::flow_idle().as_millis() as u64);
        let greeting = if stale && self.spend(now_ms) {
            self.set_greeted(dst, now_ms);
            greeting(&cid.to_be_bytes(), Limits::server_name())
        } else {
            None
        };
        Outgoing {
            greeting,
            len: short_header(cid, inner, out),
            also_plain,
        }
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

/// What the first bytes of an accepted TCP connection turned out to be.
pub enum Accepted {
    /// A TLS client. The handshake is done.
    Tls,
    /// A plain mesh client. These bytes were read and belong to its first frame.
    Plain(Vec<u8>),
}

/// Answers a TLS 1.3 client on an accepted connection, or reports that the
/// client speaks plain mesh frames. A mesh frame is at least 5 bytes long and
/// cannot start with `16 03 01`.
pub async fn tls_accept<S>(stream: &mut S) -> io::Result<Accepted>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut start = [0u8; 3];
    stream.read_exact(&mut start[..1]).await?;
    if start[0] != TLS_HANDSHAKE {
        return Ok(Accepted::Plain(start[..1].to_vec()));
    }
    stream.read_exact(&mut start[1..]).await?;
    if start[1..] != [3, 1] {
        return Ok(Accepted::Plain(start.to_vec()));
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
    Ok(Accepted::Tls)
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

/// Writes one relay frame, in a TLS record or with only its length prefix.
pub async fn write_frame<W>(writer: &mut W, frame: &[u8], tls: bool) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if tls {
        write_tls_frame(writer, frame).await
    } else {
        crate::write_relay_tcp_frame(writer, frame).await
    }
}

/// Reads one relay frame, from a TLS record or behind only its length prefix.
pub async fn read_frame<R>(
    reader: &mut R,
    buf: &mut [u8; UDP_CAP],
    tls: bool,
) -> io::Result<Option<usize>>
where
    R: AsyncRead + Unpin,
{
    if tls {
        read_tls_frame(reader, buf).await
    } else {
        crate::read_relay_tcp_frame(reader, buf).await
    }
}

/// Which form to dial a TCP relay in. A relay older than the cover fails the
/// TLS handshake, so the next dial after that is plain. Any other outcome
/// goes back to TLS.
#[derive(Default)]
pub struct Dial {
    plain: bool,
}

impl Dial {
    /// Whether the dial about to start opens with a TLS handshake.
    pub fn tls(&self) -> bool {
        !self.plain
    }

    /// Records how a dial ended: `connected` when TCP connected, `ready`
    /// when the relay then accepted the form.
    pub fn finished(&mut self, connected: bool, ready: bool) {
        self.plain = connected && !ready && !self.plain;
    }
}

/// Connects to a TCP relay in the form `dial` selects. Returns the stream
/// and whether it carries TLS records. Run it inside a timeout, then report
/// the outcome to [`Dial::finished`] with `connected`.
pub async fn connect(
    addr: SocketAddr,
    name: &str,
    tls: bool,
    connected: &std::sync::atomic::AtomicBool,
) -> io::Result<tokio::net::TcpStream> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    connected.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = stream.set_nodelay(true);
    if tls {
        tls_connect(&mut stream, name).await?;
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_handshake_is_followed_by_one_plain_dial() {
        let mut dial = Dial::default();
        assert!(dial.tls());
        // The relay was unreachable: keep trying TLS.
        dial.finished(false, false);
        assert!(dial.tls());
        // It connected but did not answer the ClientHello: try plain once.
        dial.finished(true, false);
        assert!(!dial.tls());
        // A plain connection that ends, or fails, goes back to TLS.
        dial.finished(true, true);
        assert!(dial.tls());
        dial.finished(true, false);
        dial.finished(true, false);
        assert!(dial.tls());
    }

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
        let mut out = [0u8; UDP_DATAGRAM_CAP];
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
            Incoming::Packet(b"reply")
        ));
        assert!(
            cover
                .outgoing(addr(1), b"hello", 4 * idle - 1, &mut out)
                .greeting
                .is_none()
        );
    }

    #[test]
    fn an_address_is_answered_in_the_form_it_last_used() {
        let mut cover = Cover::new(8);
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        let plain = [0x12, 3, 1, 2, 3];
        assert!(matches!(cover.incoming(addr(1), &plain, 0), Incoming::Packet(p) if p == plain));
        let sent = cover.outgoing(addr(1), &plain, 1, &mut out);
        assert!(sent.greeting.is_none());
        assert_eq!(out[..sent.len], plain);
        // Another address is unaffected.
        let other = cover.outgoing(addr(2), &plain, 1, &mut out);
        assert_eq!(classify(&out[..other.len]), Datagram::Inner(&plain));

        let n = short_header(1, &plain, &mut out);
        let seen = out;
        assert!(matches!(
            cover.incoming(addr(1), &seen[..n], 2),
            Incoming::Packet(_)
        ));
        let sent = cover.outgoing(addr(1), &plain, 3, &mut out);
        assert_eq!(classify(&out[..sent.len]), Datagram::Inner(&plain));
        assert_eq!(cover.plain, 0);
    }

    #[test]
    fn a_silent_address_gets_the_plain_packet_too() {
        let mut cover = Cover::new(8);
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        let wait = Limits::plain_after().as_millis() as u64;
        assert!(!cover.outgoing(addr(1), b"hello", 0, &mut out).also_plain);
        assert!(
            !cover
                .outgoing(addr(1), b"hello", wait - 1, &mut out)
                .also_plain
        );
        let late = cover.outgoing(addr(1), b"hello", wait, &mut out);
        assert!(late.also_plain);
        assert_eq!(classify(&out[..late.len]), Datagram::Inner(b"hello"));
        // Any answer ends it, for good.
        let n = short_header(1, b"reply", &mut out);
        let seen = out;
        cover.incoming(addr(1), &seen[..n], wait + 1);
        assert!(
            !cover
                .outgoing(addr(1), b"hello", 100 * wait, &mut out)
                .also_plain
        );
        // An address that spoke first never gets both forms.
        cover.incoming(addr(2), &seen[..n], 0);
        assert!(
            !cover
                .outgoing(addr(2), b"hello", 100 * wait, &mut out)
                .also_plain
        );
    }

    #[test]
    fn the_flow_table_and_the_greeting_rate_are_bounded() {
        let mut cover = Cover::new(4);
        let mut out = [0u8; UDP_DATAGRAM_CAP];
        for port in 1..=100 {
            cover.incoming(addr(port), &[0x12, 3, 1, 2, 3], 0);
        }
        assert_eq!(cover.flows.map.len(), 4);
        assert_eq!(cover.flows.order.len(), 4);
        assert_eq!(cover.plain, 4);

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
            assert!(matches!(
                tls_accept(&mut server).await.unwrap(),
                Accepted::Tls
            ));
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
    async fn a_plain_client_keeps_its_first_bytes() {
        for start in [vec![0x2a, 1, 2, 3, 4, 5], vec![0x16, 0x12, 3, 9, 9, 9]] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            client.write_all(&start).await.unwrap();
            let Accepted::Plain(read) = tls_accept(&mut server).await.unwrap() else {
                panic!("a plain client was taken for TLS");
            };
            assert_eq!(read[..], start[..read.len()]);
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
