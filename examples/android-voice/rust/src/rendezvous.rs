//! Pinned short-link live rendezvous over unmodified `mesh-relay` nodes.
//!
//! Byte-for-byte wire and cryptographic parity with `examples/browser-voice/rendezvous.mjs`
//! and `https://mymesh.dev`:
//! - Short URL (~112 chars with default relays):
//!   `https://mymesh.dev/#call=<43-char-secret>.<43-char-host-key-pin>[&r=...]`
//! - `rendezvousId = SHA-384("mymesh-voice-rv-id-v1|" || secret)` (48 bytes)
//! - `aeadKey = HKDF-SHA256(ikm = secret, salt = rendezvousId, info = "mymesh-voice-rv-key-v1", len = 32)`
//! - `pin = SHA-256(utf8(hostAddress.trim()))` (32 bytes, constant-time verified before connecting)
//! - All UDP relay traffic uses `ncmesh::cover::Socket` (QUIC cover, never plain UDP).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_sys as lc;
use ncmesh::cover::Socket as CoverSocket;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::protocol::{RoomInvite, decode_room_invite, sanitize_relay_urls};
use crate::settings::VoiceCoreSettings;

// Protobuf outer Packet field tags (matching src/shared/mesh/src/packets.h)
const PACKET_RECORD: u32 = 5;
const PACKET_HELLO: u32 = 11;
const PACKET_CHALLENGE: u32 = 12;
const PACKET_BIND: u32 = 13;
const PACKET_PEERS: u32 = 14;
const PACKET_FORWARD: u32 = 15;

const RELAY_MAX_HOPS: u32 = 4;
const HELLO_PADDING: [u8; 58] = [0u8; 58];
const ZERO_NODE_ID: [u8; 48] = [0u8; 48];

// Rendezvous encrypted envelope constants
const RV_MAGIC_0: u8 = 0x52; // 'R'
const RV_MAGIC_1: u8 = 0x56; // 'V'
const RV_VERSION: u8 = 1;
const MSG_REQ: u8 = 1;
const MSG_CHUNK: u8 = 2;

const MAX_SERVE_TRACK_CIRCUITS: usize = 128;
const SERVE_MIN_INTERVAL: Duration = Duration::from_millis(350);
const SERVE_STALE_AGE: Duration = Duration::from_secs(15);
const MAX_RESOLVED_ADDRS_PER_RELAY: usize = 4;
const MAX_TOTAL_RELAY_ADDRS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedShortCall {
    pub secret: [u8; 32],
    pub pin: [u8; 32],
    pub relays: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPeers {
    pub self_circuit: [u8; 16],
    pub candidates: Vec<[u8; 16]>,
}

pub struct RendezvousMaterial {
    pub rendezvous_id: [u8; 48],
    pub aead_key: [u8; 32],
}

impl Drop for RendezvousMaterial {
    fn drop(&mut self) {
        wipe_bytes(&mut self.aead_key);
    }
}

fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// --- Minimal Protobuf Helpers (matching rendezvous.mjs) ---

fn encode_varint(mut val: u32, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn read_varint(buf: &[u8], off: usize) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    let mut i = off;
    while i < buf.len() && shift < 35 {
        let b = buf[i];
        i += 1;
        val |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i));
        }
        shift += 7;
    }
    None
}

fn pb_bytes_field(field_num: u32, bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    encode_varint((field_num << 3) | 2, out);
    encode_varint(bytes.len() as u32, out);
    out.extend_from_slice(bytes);
}

fn pb_varint_field(field_num: u32, value: u32, out: &mut Vec<u8>) {
    if value == 0 {
        return;
    }
    encode_varint(field_num << 3, out);
    encode_varint(value, out);
}

enum PbValue<'a> {
    Varint(u32),
    Bytes(&'a [u8]),
}

fn read_pb_fields(buf: &[u8]) -> Option<Vec<(u32, PbValue<'_>)>> {
    let mut fields = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let (tag, next) = read_varint(buf, off)?;
        off = next;
        let field_num = tag >> 3;
        let wire_type = tag & 7;
        if field_num == 0 {
            return None;
        }
        match wire_type {
            0 => {
                let (val, n) = read_varint(buf, off)?;
                off = n;
                fields.push((field_num, PbValue::Varint(val)));
            }
            2 => {
                let (len, n) = read_varint(buf, off)?;
                let len = len as usize;
                let end = n.checked_add(len)?;
                if end > buf.len() {
                    return None;
                }
                fields.push((field_num, PbValue::Bytes(&buf[n..end])));
                off = end;
            }
            1 => {
                off = off.checked_add(8)?;
                if off > buf.len() {
                    return None;
                }
            }
            5 => {
                off = off.checked_add(4)?;
                if off > buf.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(fields)
}

fn unwrap_packet(buf: &[u8], expected_kind: u32) -> Option<&[u8]> {
    let fields = read_pb_fields(buf)?;
    let mut payload = None;
    for (num, val) in fields {
        match (num, val) {
            (1, PbValue::Varint(0)) => {}
            (k, PbValue::Bytes(b)) if k == expected_kind && payload.is_none() => {
                payload = Some(b);
            }
            _ => return None,
        }
    }
    payload
}

// --- Relay Wire Codecs ---

pub fn encode_relay_hello(node_id: &[u8; 48], nonce: &[u8; 16]) -> Vec<u8> {
    let mut body = Vec::with_capacity(132);
    pb_bytes_field(1, node_id, &mut body);
    pb_bytes_field(2, nonce, &mut body);
    pb_bytes_field(3, &HELLO_PADDING, &mut body);
    let mut out = Vec::with_capacity(body.len() + 4);
    pb_bytes_field(PACKET_HELLO, &body, &mut out);
    out
}

pub fn decode_relay_challenge(
    buf: &[u8],
    expected_node: &[u8; 48],
    expected_nonce: &[u8; 16],
) -> Option<([u8; 8], [u8; 48])> {
    let body = unwrap_packet(buf, PACKET_CHALLENGE)?;
    let fields = read_pb_fields(body)?;
    let mut node = None;
    let mut nonce = None;
    let mut generation = None;
    let mut tag = None;
    for (num, val) in fields {
        if let PbValue::Bytes(b) = val {
            match num {
                1 => node = Some(b),
                2 => nonce = Some(b),
                3 => generation = Some(b),
                4 => tag = Some(b),
                _ => {}
            }
        }
    }
    let node = node?;
    let nonce = nonce?;
    let gen_slice = generation?;
    let tag_slice = tag?;
    if node != expected_node || nonce != expected_nonce {
        return None;
    }
    let generation: [u8; 8] = gen_slice.try_into().ok()?;
    let tag: [u8; 48] = tag_slice.try_into().ok()?;
    Some((generation, tag))
}

pub fn encode_relay_bind(
    node_id: &[u8; 48],
    nonce: &[u8; 16],
    generation: &[u8; 8],
    tag: &[u8; 48],
    peer_id: &[u8; 48],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(192);
    pb_bytes_field(1, node_id, &mut body);
    pb_bytes_field(2, nonce, &mut body);
    pb_bytes_field(3, generation, &mut body);
    pb_bytes_field(4, tag, &mut body);
    pb_bytes_field(5, peer_id, &mut body);
    let mut out = Vec::with_capacity(body.len() + 4);
    pb_bytes_field(PACKET_BIND, &body, &mut out);
    out
}

pub fn decode_relay_peers(buf: &[u8], expected_nonce: &[u8; 16]) -> Option<RelayPeers> {
    let body = unwrap_packet(buf, PACKET_PEERS)?;
    let fields = read_pb_fields(body)?;
    let mut nonce = None;
    let mut self_circuit = None;
    let mut candidates = Vec::new();
    for (num, val) in fields {
        if let PbValue::Bytes(b) = val {
            match num {
                1 => nonce = Some(b),
                2 => self_circuit = Some(b),
                6 => {
                    if let Some(cfields) = read_pb_fields(b) {
                        for (cnum, cval) in cfields {
                            if cnum == 1
                                && let PbValue::Bytes(cb) = cval
                                && let Ok(cid) = <[u8; 16]>::try_from(cb)
                            {
                                candidates.push(cid);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if nonce? != expected_nonce {
        return None;
    }
    let self_circuit: [u8; 16] = self_circuit?.try_into().ok()?;
    Some(RelayPeers {
        self_circuit,
        candidates,
    })
}

pub fn encode_relay_forward(target_circuit: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(payload.len() + 4);
    pb_bytes_field(PACKET_RECORD, payload, &mut record);
    let mut body = Vec::with_capacity(record.len() + 24);
    pb_varint_field(1, RELAY_MAX_HOPS, &mut body);
    pb_bytes_field(2, target_circuit, &mut body);
    pb_bytes_field(3, &record, &mut body);
    let mut out = Vec::with_capacity(body.len() + 4);
    pb_bytes_field(PACKET_FORWARD, &body, &mut out);
    out
}

pub fn decode_relay_forward(buf: &[u8]) -> Option<([u8; 16], Vec<u8>)> {
    let body = unwrap_packet(buf, PACKET_FORWARD)?;
    let fields = read_pb_fields(body)?;
    let mut circuit = None;
    let mut inner = None;
    for (num, val) in fields {
        if let PbValue::Bytes(b) = val {
            match num {
                2 => circuit = Some(b),
                3 => inner = Some(b),
                _ => {}
            }
        }
    }
    let sender_circuit: [u8; 16] = circuit?.try_into().ok()?;
    let payload = unwrap_packet(inner?, PACKET_RECORD)?;
    Some((sender_circuit, payload.to_vec()))
}

// --- Cryptographic Primitives & Link Encoding ---

pub fn generate_rendezvous_secret() -> Result<[u8; 32], String> {
    let mut secret = [0u8; 32];
    ncmesh::random_bytes(&mut secret).map_err(|e| format!("random_bytes failed: {e}"))?;
    Ok(secret)
}

pub fn compute_host_key_pin(host_address: &str) -> [u8; 32] {
    let trimmed = host_address.trim().as_bytes();
    let mut out = [0u8; 32];
    unsafe {
        lc::SHA256(trimmed.as_ptr(), trimmed.len(), out.as_mut_ptr());
    }
    out
}

pub fn derive_rendezvous_material(secret: &[u8; 32]) -> Result<RendezvousMaterial, String> {
    const ID_PREFIX: &[u8] = b"mymesh-voice-rv-id-v1|";
    const KEY_INFO: &[u8] = b"mymesh-voice-rv-key-v1";

    let mut id_input = Vec::with_capacity(ID_PREFIX.len() + secret.len());
    id_input.extend_from_slice(ID_PREFIX);
    id_input.extend_from_slice(secret);

    let mut rendezvous_id = [0u8; 48];
    unsafe {
        lc::SHA384(
            id_input.as_ptr(),
            id_input.len(),
            rendezvous_id.as_mut_ptr(),
        );
    }
    wipe_bytes(&mut id_input);

    let mut prk = [0u8; 32];
    let mut prk_len = 0usize;
    let mut aead_key = [0u8; 32];
    let ok = unsafe {
        lc::HKDF_extract(
            prk.as_mut_ptr(),
            &mut prk_len,
            lc::EVP_sha256(),
            secret.as_ptr(),
            secret.len(),
            rendezvous_id.as_ptr(),
            rendezvous_id.len(),
        ) == 1
            && prk_len == 32
            && lc::HKDF_expand(
                aead_key.as_mut_ptr(),
                aead_key.len(),
                lc::EVP_sha256(),
                prk.as_ptr(),
                prk.len(),
                KEY_INFO.as_ptr(),
                KEY_INFO.len(),
            ) == 1
    };
    wipe_bytes(&mut prk);
    if !ok {
        wipe_bytes(&mut aead_key);
        return Err("HKDF-SHA256 key derivation failed".to_string());
    }

    Ok(RendezvousMaterial {
        rendezvous_id,
        aead_key,
    })
}

fn build_rv_aad(rendezvous_id: &[u8; 48], msg_type: u8) -> [u8; 62] {
    const AAD_PREFIX: &[u8; 13] = b"mymesh-rv-v1|";
    let mut aad = [0u8; 62];
    aad[..13].copy_from_slice(AAD_PREFIX);
    aad[13..61].copy_from_slice(rendezvous_id);
    aad[61] = msg_type;
    aad
}

pub fn seal_rv_message(
    aead_key: &[u8; 32],
    rendezvous_id: &[u8; 48],
    msg_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    ncmesh::random_bytes(&mut nonce).map_err(|e| format!("nonce random_bytes failed: {e}"))?;
    let aad = build_rv_aad(rendezvous_id, msg_type);

    let max_ct = plaintext.len() + 16;
    let mut out = vec![0u8; 4 + 12 + max_ct];
    out[0] = RV_MAGIC_0;
    out[1] = RV_MAGIC_1;
    out[2] = RV_VERSION;
    out[3] = msg_type;
    out[4..16].copy_from_slice(&nonce);

    let mut sealed_len = 0usize;
    let ok = unsafe {
        let mut ctx = std::mem::zeroed::<lc::EVP_AEAD_CTX>();
        let ok = lc::EVP_AEAD_CTX_init(
            &mut ctx,
            lc::EVP_aead_aes_256_gcm(),
            aead_key.as_ptr(),
            aead_key.len(),
            16,
            std::ptr::null_mut(),
        ) == 1
            && lc::EVP_AEAD_CTX_seal(
                &ctx,
                out[16..].as_mut_ptr(),
                &mut sealed_len,
                max_ct,
                nonce.as_ptr(),
                nonce.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                aad.as_ptr(),
                aad.len(),
            ) == 1;
        lc::EVP_AEAD_CTX_cleanup(&mut ctx);
        ok
    };
    if !ok {
        return Err("AES-256-GCM seal failed".to_string());
    }
    out.truncate(16 + sealed_len);
    Ok(out)
}

pub fn open_rv_message(
    aead_key: &[u8; 32],
    rendezvous_id: &[u8; 48],
    expected_type: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() < 4 + 12 + 16 {
        return None;
    }
    if payload[0] != RV_MAGIC_0 || payload[1] != RV_MAGIC_1 || payload[2] != RV_VERSION {
        return None;
    }
    let msg_type = payload[3];
    if msg_type != expected_type {
        return None;
    }
    let nonce = &payload[4..16];
    let ct = &payload[16..];
    let aad = build_rv_aad(rendezvous_id, msg_type);

    let mut plain = vec![0u8; ct.len()];
    let mut plain_len = 0usize;
    let ok = unsafe {
        let mut ctx = std::mem::zeroed::<lc::EVP_AEAD_CTX>();
        let ok = lc::EVP_AEAD_CTX_init(
            &mut ctx,
            lc::EVP_aead_aes_256_gcm(),
            aead_key.as_ptr(),
            aead_key.len(),
            16,
            std::ptr::null_mut(),
        ) == 1
            && lc::EVP_AEAD_CTX_open(
                &ctx,
                plain.as_mut_ptr(),
                &mut plain_len,
                plain.len(),
                nonce.as_ptr(),
                nonce.len(),
                ct.as_ptr(),
                ct.len(),
                aad.as_ptr(),
                aad.len(),
            ) == 1;
        lc::EVP_AEAD_CTX_cleanup(&mut ctx);
        ok
    };
    if !ok {
        return None;
    }
    plain.truncate(plain_len);
    Some(plain)
}

fn same_relay_set(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let set_a: HashSet<String> = a.iter().map(|s| s.to_ascii_lowercase()).collect();
    b.iter().all(|s| set_a.contains(&s.to_ascii_lowercase()))
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn format_short_call_url(
    secret: &[u8; 32],
    pin: &[u8; 32],
    relays: &[String],
    origin: &str,
    settings: &VoiceCoreSettings,
) -> String {
    let code = format!(
        "{}.{}",
        ncmesh::encode_b64url(secret),
        ncmesh::encode_b64url(pin)
    );
    let clean_relays =
        sanitize_relay_urls(relays.iter().map(String::as_str), settings.max_relays());
    let base = if origin.trim().is_empty() || origin.trim() == "null" {
        settings.rendezvous_origin()
    } else {
        origin.trim()
    }
    .trim_end_matches('/');

    if clean_relays.is_empty() || same_relay_set(&clean_relays, settings.default_relays()) {
        return format!("{base}/#call={code}");
    }
    let extra: Vec<String> = clean_relays
        .iter()
        .map(|r| format!("r={}", percent_encode_component(r)))
        .collect();
    format!("{base}/#call={code}&{}", extra.join("&"))
}

pub fn parse_short_call_input(raw: &str, settings: &VoiceCoreSettings) -> Option<ParsedShortCall> {
    let mut text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let mut custom_relays = Vec::new();
    if let Some((_, frag)) = text.split_once('#') {
        text = frag;
    }
    let code_str: String;
    if text.starts_with("call=") {
        let mut found_call = String::new();
        let mut raw_relays = Vec::new();
        for part in text.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                let dk = percent_decode(k);
                let dv = percent_decode(v);
                if dk == "call" && found_call.is_empty() {
                    found_call = dv.trim().to_string();
                } else if dk == "r" {
                    raw_relays.push(dv);
                }
            }
        }
        code_str = found_call;
        custom_relays =
            sanitize_relay_urls(raw_relays.iter().map(String::as_str), settings.max_relays());
    } else {
        code_str = text.to_string();
    }

    let (secret_b64, pin_b64) = code_str.split_once('.')?;
    if secret_b64.len() != 43 || pin_b64.len() != 43 || pin_b64.contains('.') {
        return None;
    }
    let mut secret = [0u8; 32];
    let mut pin = [0u8; 32];
    if ncmesh::decode_b64url(secret_b64, &mut secret).ok()? != 32 {
        return None;
    }
    if ncmesh::decode_b64url(pin_b64, &mut pin).ok()? != 32 {
        return None;
    }
    let relays = if custom_relays.is_empty() {
        settings.default_relays().to_vec()
    } else {
        custom_relays
    };
    Some(ParsedShortCall {
        secret,
        pin,
        relays,
    })
}

// --- Relay Authority Extraction & UDP QUIC-Cover Transport ---

fn normalize_authority(raw: &str, default_port: u16) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("webrtc://")
        .or_else(|| trimmed.strip_prefix("wss://"))
        .unwrap_or(trimmed);
    let authority = stripped.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return String::new();
    }
    if authority.starts_with('[') {
        if authority.contains("]:") {
            return authority.to_string();
        }
        return format!("{authority}:{default_port}");
    }
    if authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
    {
        return authority.to_string();
    }
    format!("{authority}:{default_port}")
}

async fn resolve_relay_addrs(relays: &[String]) -> Vec<SocketAddr> {
    let mut authorities = Vec::new();
    let mut seen_auth = HashSet::new();
    for r in relays {
        let auth = normalize_authority(r, 443);
        if !auth.is_empty() && seen_auth.insert(auth.to_ascii_lowercase()) {
            authorities.push(auth);
        }
    }

    let mut addrs = Vec::new();
    let mut seen_sock = HashSet::new();
    for auth in authorities {
        if let Ok(sock) = auth.parse::<SocketAddr>() {
            if seen_sock.insert(sock) {
                addrs.push(sock);
            }
            continue;
        }
        if let Ok(iter) = tokio::net::lookup_host(&auth).await {
            for sock in iter.take(MAX_RESOLVED_ADDRS_PER_RELAY) {
                if seen_sock.insert(sock) {
                    addrs.push(sock);
                    if addrs.len() >= MAX_TOTAL_RELAY_ADDRS {
                        return addrs;
                    }
                }
            }
        }
    }
    addrs
}

struct DualCoverSockets {
    v4: Option<CoverSocket>,
    v6: Option<CoverSocket>,
}

impl DualCoverSockets {
    async fn bind_for(targets: &[SocketAddr]) -> Result<Self, String> {
        let need_v4 = targets.iter().any(SocketAddr::is_ipv4);
        let need_v6 = targets.iter().any(SocketAddr::is_ipv6);
        let v4 = if need_v4 {
            Some(
                CoverSocket::bind("0.0.0.0:0")
                    .await
                    .map_err(|e| format!("bind IPv4 cover socket failed: {e}"))?,
            )
        } else {
            None
        };
        let v6 = if need_v6 {
            CoverSocket::bind("[::]:0").await.ok()
        } else {
            None
        };
        if v4.is_none() && v6.is_none() {
            return Err("failed to bind cover socket for rendezvous".to_string());
        }
        Ok(Self { v4, v6 })
    }

    async fn send_to(&self, packet: &[u8], target: SocketAddr) {
        match target {
            SocketAddr::V4(_) => {
                if let Some(s) = &self.v4 {
                    let _ = s.send_to(packet, target).await;
                }
            }
            SocketAddr::V6(_) => {
                if let Some(s) = &self.v6 {
                    let _ = s.send_to(packet, target).await;
                }
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
        match (&self.v4, &self.v6) {
            (Some(s4), Some(s6)) => {
                let mut b4 = vec![0u8; buf.len()];
                let mut b6 = vec![0u8; buf.len()];
                tokio::select! {
                    res = s4.recv_from(&mut b4) => {
                        let (n, from) = res.ok()?;
                        buf[..n].copy_from_slice(&b4[..n]);
                        Some((n, from))
                    }
                    res = s6.recv_from(&mut b6) => {
                        let (n, from) = res.ok()?;
                        buf[..n].copy_from_slice(&b6[..n]);
                        Some((n, from))
                    }
                }
            }
            (Some(s4), None) => s4.recv_from(buf).await.ok(),
            (None, Some(s6)) => s6.recv_from(buf).await.ok(),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RvGetReq {
    op: String,
    #[serde(rename = "reqId")]
    req_id: String,
}

// --- Host Rendezvous Task ---

pub struct RendezvousHostHandle {
    short_url: String,
    task: JoinHandle<()>,
}

impl RendezvousHostHandle {
    pub fn short_url(&self) -> &str {
        &self.short_url
    }

    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for RendezvousHostHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn spawn_rendezvous_host(
    rt: &tokio::runtime::Runtime,
    secret: [u8; 32],
    pin: [u8; 32],
    relays: Vec<String>,
    get_invite: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    settings: VoiceCoreSettings,
) -> Result<RendezvousHostHandle, String> {
    let mat = derive_rendezvous_material(&secret)?;
    let short_url = format_short_call_url(
        &secret,
        &pin,
        &relays,
        settings.rendezvous_origin(),
        &settings,
    );
    let task = rt.spawn(run_rendezvous_host_loop(mat, relays, get_invite, settings));
    Ok(RendezvousHostHandle { short_url, task })
}

async fn run_rendezvous_host_loop(
    mat: RendezvousMaterial,
    relays: Vec<String>,
    get_invite: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    settings: VoiceCoreSettings,
) {
    let mut targets = resolve_relay_addrs(&relays).await;
    if targets.is_empty() {
        return;
    }
    let Ok(socks) = DualCoverSockets::bind_for(&targets).await else {
        return;
    };

    let mut nonces: HashMap<SocketAddr, [u8; 16]> = HashMap::new();
    let mut bound_addrs: HashSet<SocketAddr> = HashSet::new();
    let mut last_serve: HashMap<[u8; 16], Instant> = HashMap::new();

    // Send initial HELLO to all resolved relay addresses.
    for &addr in &targets {
        let mut nonce = [0u8; 16];
        if ncmesh::random_bytes(&mut nonce).is_ok() {
            nonces.insert(addr, nonce);
            let hello = encode_relay_hello(&mat.rendezvous_id, &nonce);
            socks.send_to(&hello, addr).await;
        }
    }

    let mut refresh = tokio::time::interval(settings.rendezvous_bind_refresh());
    refresh.tick().await;
    let mut retry_unbound = tokio::time::interval(Duration::from_millis(1_200));
    retry_unbound.tick().await;

    let mut rx_buf = [0u8; 2048];
    let chunk_bytes = settings.rendezvous_chunk_bytes().max(64);
    let max_chunks = settings.rendezvous_max_chunks().max(1);

    loop {
        tokio::select! {
            _ = refresh.tick() => {
                let fresh = resolve_relay_addrs(&relays).await;
                if !fresh.is_empty() {
                    targets = fresh;
                }
                bound_addrs.clear();
                for &addr in &targets {
                    let mut nonce = [0u8; 16];
                    if ncmesh::random_bytes(&mut nonce).is_ok() {
                        nonces.insert(addr, nonce);
                        let hello = encode_relay_hello(&mat.rendezvous_id, &nonce);
                        socks.send_to(&hello, addr).await;
                    }
                }
            }
            _ = retry_unbound.tick() => {
                for &addr in &targets {
                    if !bound_addrs.contains(&addr)
                        && let Some(nonce) = nonces.get(&addr)
                    {
                        let hello = encode_relay_hello(&mat.rendezvous_id, nonce);
                        socks.send_to(&hello, addr).await;
                    }
                }
            }
            recv = socks.recv_from(&mut rx_buf) => {
                let Some((n, from)) = recv else {
                    break;
                };
                let pkt = &rx_buf[..n];

                if let Some(&nonce) = nonces.get(&from) {
                    if let Some((generation, tag)) =
                        decode_relay_challenge(pkt, &mat.rendezvous_id, &nonce)
                    {
                        let bind = encode_relay_bind(
                            &mat.rendezvous_id,
                            &nonce,
                            &generation,
                            &tag,
                            &ZERO_NODE_ID,
                        );
                        socks.send_to(&bind, from).await;
                        continue;
                    }
                    if decode_relay_peers(pkt, &nonce).is_some() {
                        bound_addrs.insert(from);
                        continue;
                    }
                }

                if let Some((sender_circuit, payload)) = decode_relay_forward(pkt) {
                    let Some(plain) = open_rv_message(
                        &mat.aead_key,
                        &mat.rendezvous_id,
                        MSG_REQ,
                        &payload,
                    ) else {
                        continue;
                    };

                    // Rate-limit per sender circuit to avoid amplification.
                    let now = Instant::now();
                    if let Some(&prev) = last_serve.get(&sender_circuit)
                        && now.duration_since(prev) < SERVE_MIN_INTERVAL
                    {
                        continue;
                    }
                    last_serve.insert(sender_circuit, now);
                    if last_serve.len() > MAX_SERVE_TRACK_CIRCUITS {
                        last_serve.retain(|_, ts| now.duration_since(*ts) <= SERVE_STALE_AGE);
                    }

                    let Ok(req) = serde_json::from_slice::<RvGetReq>(&plain) else {
                        continue;
                    };
                    if req.op != "get" || req.req_id.len() != 16 {
                        continue;
                    }

                    let Some(invite_token) = get_invite() else {
                        continue;
                    };
                    let raw = invite_token.as_bytes();
                    let total = raw.len().div_ceil(chunk_bytes);
                    if total == 0 || total > max_chunks {
                        continue;
                    }

                    let req_id_bytes = req.req_id.as_bytes();
                    for idx in 0..total {
                        let start = idx * chunk_bytes;
                        let end = (start + chunk_bytes).min(raw.len());
                        let slice = &raw[start..end];
                        let mut body = Vec::with_capacity(18 + slice.len());
                        body.extend_from_slice(req_id_bytes);
                        body.push(idx as u8);
                        body.push(total as u8);
                        body.extend_from_slice(slice);

                        if let Ok(sealed) = seal_rv_message(
                            &mat.aead_key,
                            &mat.rendezvous_id,
                            MSG_CHUNK,
                            &body,
                        ) {
                            let fwd = encode_relay_forward(&sender_circuit, &sealed);
                            socks.send_to(&fwd, from).await;
                        }
                    }
                }
            }
        }
    }
}

// --- Joiner Short-Link Resolver ---

pub async fn resolve_short_call_invite(
    parsed: &ParsedShortCall,
    settings: &VoiceCoreSettings,
) -> Result<(RoomInvite, String), String> {
    let mat = derive_rendezvous_material(&parsed.secret)?;
    let targets = resolve_relay_addrs(&parsed.relays).await;
    if targets.is_empty() {
        return Err("Could not resolve any relay for call link.".to_string());
    }
    let socks = DualCoverSockets::bind_for(&targets).await?;

    let mut joiner_node_id = [0u8; 48];
    ncmesh::random_bytes(&mut joiner_node_id).map_err(|e| format!("random_bytes failed: {e}"))?;
    let mut req_id_raw = [0u8; 8];
    ncmesh::random_bytes(&mut req_id_raw).map_err(|e| format!("random_bytes failed: {e}"))?;
    let mut req_id_str = String::with_capacity(16);
    for b in req_id_raw {
        req_id_str.push_str(&format!("{b:02x}"));
    }
    let req_plain = serde_json::to_vec(&RvGetReq {
        op: "get".to_string(),
        req_id: req_id_str.clone(),
    })
    .map_err(|e| format!("encode request failed: {e}"))?;

    let mut nonces: HashMap<SocketAddr, [u8; 16]> = HashMap::new();
    let mut candidates_by_relay: HashMap<SocketAddr, Vec<[u8; 16]>> = HashMap::new();
    let mut chunks: HashMap<u8, Vec<u8>> = HashMap::new();
    let mut expected_total: Option<u8> = None;

    for &addr in &targets {
        let mut nonce = [0u8; 16];
        if ncmesh::random_bytes(&mut nonce).is_ok() {
            nonces.insert(addr, nonce);
            let hello = encode_relay_hello(&joiner_node_id, &nonce);
            socks.send_to(&hello, addr).await;
        }
    }

    let deadline = tokio::time::sleep(settings.rendezvous_resolve_timeout());
    tokio::pin!(deadline);
    let mut poll = tokio::time::interval(settings.rendezvous_poll_interval());
    poll.tick().await;
    let mut rx_buf = [0u8; 2048];
    let max_chunks = settings.rendezvous_max_chunks().min(255) as u8;

    let invite_token = loop {
        tokio::select! {
            _ = &mut deadline => {
                return Err("Could not reach host — the call may have ended or been locked.".to_string());
            }
            _ = poll.tick() => {
                for &addr in &targets {
                    let cands = candidates_by_relay.get(&addr).cloned().unwrap_or_default();
                    if cands.is_empty() {
                        let mut nonce = [0u8; 16];
                        if ncmesh::random_bytes(&mut nonce).is_ok() {
                            nonces.insert(addr, nonce);
                            let hello = encode_relay_hello(&joiner_node_id, &nonce);
                            socks.send_to(&hello, addr).await;
                        }
                    } else if let Ok(sealed) = seal_rv_message(
                        &mat.aead_key,
                        &mat.rendezvous_id,
                        MSG_REQ,
                        &req_plain,
                    ) {
                        for cid in &cands {
                            let fwd = encode_relay_forward(cid, &sealed);
                            socks.send_to(&fwd, addr).await;
                        }
                    }
                }
            }
            recv = socks.recv_from(&mut rx_buf) => {
                let Some((n, from)) = recv else {
                    return Err("Rendezvous socket closed.".to_string());
                };
                let pkt = &rx_buf[..n];

                if let Some(&nonce) = nonces.get(&from) {
                    if let Some((generation, tag)) =
                        decode_relay_challenge(pkt, &joiner_node_id, &nonce)
                    {
                        let bind = encode_relay_bind(
                            &joiner_node_id,
                            &nonce,
                            &generation,
                            &tag,
                            &mat.rendezvous_id,
                        );
                        socks.send_to(&bind, from).await;
                        continue;
                    }
                    if let Some(peers) = decode_relay_peers(pkt, &nonce) {
                        if !peers.candidates.is_empty() {
                            candidates_by_relay.insert(from, peers.candidates.clone());
                            if let Ok(sealed) = seal_rv_message(
                                &mat.aead_key,
                                &mat.rendezvous_id,
                                MSG_REQ,
                                &req_plain,
                            ) {
                                for cid in &peers.candidates {
                                    let fwd = encode_relay_forward(cid, &sealed);
                                    socks.send_to(&fwd, from).await;
                                }
                            }
                        }
                        continue;
                    }
                }

                if let Some((_sender, payload)) = decode_relay_forward(pkt) {
                    let Some(plain) = open_rv_message(
                        &mat.aead_key,
                        &mat.rendezvous_id,
                        MSG_CHUNK,
                        &payload,
                    ) else {
                        continue;
                    };
                    if plain.len() < 18 {
                        continue;
                    }
                    if &plain[..16] != req_id_str.as_bytes() {
                        continue;
                    }
                    let idx = plain[16];
                    let total = plain[17];
                    if total == 0 || total > max_chunks || idx >= total {
                        continue;
                    }
                    match expected_total {
                        None => expected_total = Some(total),
                        Some(prev) if prev != total => continue,
                        _ => {}
                    }
                    chunks.entry(idx).or_insert_with(|| plain[18..].to_vec());
                    if chunks.len() == usize::from(total) {
                        let mut assembled = Vec::new();
                        for i in 0..total {
                            if let Some(part) = chunks.get(&i) {
                                assembled.extend_from_slice(part);
                            }
                        }
                        let token = String::from_utf8(assembled)
                            .map_err(|_| "Invalid UTF-8 in rendezvous invite".to_string())?;
                        break token;
                    }
                }
            }
        }
    };

    let invite = decode_room_invite(&invite_token, settings)?;
    let actual_pin = compute_host_key_pin(&invite.host_address);
    if !ct_eq_32(&actual_pin, &parsed.pin) {
        return Err("Link verification failed: host key fingerprint mismatch.".to_string());
    }
    Ok((invite, invite_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_url_format_and_parse_roundtrip() {
        let settings = VoiceCoreSettings::default();
        let secret = [0x11u8; 32];
        let pin = compute_host_key_pin("ncmesh://CAESexampleHostAddress123#alice");

        // Default relays omitted from URL
        let default_url = format_short_call_url(
            &secret,
            &pin,
            settings.default_relays(),
            "https://mymesh.dev",
            &settings,
        );
        assert!(default_url.starts_with("https://mymesh.dev/#call="));
        assert!(!default_url.contains("&r="));
        let parsed = parse_short_call_input(&default_url, &settings).unwrap();
        assert_eq!(parsed.secret, secret);
        assert_eq!(parsed.pin, pin);
        assert_eq!(parsed.relays, settings.default_relays());

        // Custom relay preserved via &r=
        let custom_relays = vec!["webrtc://127.0.0.1:4444".to_string()];
        let custom_url = format_short_call_url(
            &secret,
            &pin,
            &custom_relays,
            "https://mymesh.dev",
            &settings,
        );
        assert!(custom_url.contains("&r=webrtc%3A%2F%2F127.0.0.1%3A4444"));
        let parsed_custom = parse_short_call_input(&custom_url, &settings).unwrap();
        assert_eq!(parsed_custom.relays, custom_relays);

        // Bare <code>.<pin> also accepted
        let bare = default_url.split("#call=").nth(1).unwrap();
        assert!(parse_short_call_input(bare, &settings).is_some());

        // Reject invalid inputs
        assert!(parse_short_call_input("ncmesh-voice:?v=2", &settings).is_none());
        assert!(parse_short_call_input("short.code", &settings).is_none());
    }

    #[test]
    fn rv_crypto_seal_open_and_relay_codecs_roundtrip() {
        let secret = [0x42u8; 32];
        let mat = derive_rendezvous_material(&secret).unwrap();

        let sealed = seal_rv_message(&mat.aead_key, &mat.rendezvous_id, MSG_REQ, b"hello").unwrap();
        let opened = open_rv_message(&mat.aead_key, &mat.rendezvous_id, MSG_REQ, &sealed).unwrap();
        assert_eq!(opened, b"hello");

        // Wrong msg_type or tampered ciphertext must fail authentication.
        assert!(open_rv_message(&mat.aead_key, &mat.rendezvous_id, MSG_CHUNK, &sealed).is_none());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 0xff;
        assert!(open_rv_message(&mat.aead_key, &mat.rendezvous_id, MSG_REQ, &tampered).is_none());

        // Forward codec roundtrip
        let cid = [0x7au8; 16];
        let fwd = encode_relay_forward(&cid, &sealed);
        let (got_cid, got_payload) = decode_relay_forward(&fwd).unwrap();
        assert_eq!(got_cid, cid);
        assert_eq!(got_payload, sealed);
    }

    #[test]
    fn js_webcrypto_cross_language_parity_vector() {
        fn decode_hex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }

        let secret = [0x42u8; 32];
        let mat = derive_rendezvous_material(&secret).unwrap();
        assert_eq!(
            mat.rendezvous_id.as_slice(),
            decode_hex(
                "1669d21d89bc22c1ab40728c97ce5db9cbaf814e98fb9a639c9ac9c3dc0ace25db2582a745490a8fe86bf5fd3d00d31e"
            )
            .as_slice()
        );

        let pin = compute_host_key_pin("ncmesh://CAESexampleHostAddress123#alice");
        assert_eq!(
            pin.as_slice(),
            decode_hex("a0735d50a3111caf55df2e3e9f16a4f02b8a273d6ed5de2e95d05b69c19bbc59")
                .as_slice()
        );

        // Decrypt AES-256-GCM envelope sealed by browser WebCrypto (`rendezvous.mjs`).
        let mut envelope = vec![RV_MAGIC_0, RV_MAGIC_1, RV_VERSION, MSG_REQ];
        envelope.extend_from_slice(&[0x07u8; 12]);
        envelope.extend_from_slice(&decode_hex(
            "38bad59cd6d3073f65c70ebc9ec696754cef7cdfa41a53ecdaf1859a",
        ));
        let opened =
            open_rv_message(&mat.aead_key, &mat.rendezvous_id, MSG_REQ, &envelope).unwrap();
        assert_eq!(opened, b"parity-check");
    }
}
