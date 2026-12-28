//! Wire framing, room invites, direct call cards, and G.711 u-law codec.
//! Byte-for-byte compatible with `examples/browser-voice/protocol.mjs` and `audio.mjs`.

use std::collections::HashSet;
use std::io;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::settings::VoiceCoreSettings;

pub const MEDIA_MAGIC: u8 = 0x56; // 'V'
pub const MEDIA_HEADER_LEN: usize = 12;

pub const CODEC_OPUS_48K: u8 = 0;
pub const CODEC_ULAW_16K: u8 = 1;

pub const FLAG_SPEAKING: u8 = 1 << 0;
pub const FLAG_DTX: u8 = 1 << 1;

const MAX_CODEC_ID: u8 = 1;
const ULAW_BIAS: i32 = 0x84;
const ULAW_CLIP: i32 = 32_635;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaPacket<'a> {
    pub codec: u8,
    pub speaking: bool,
    pub dtx: bool,
    pub sender_slot: u16,
    pub seq: u32,
    pub level: u8,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomInvite {
    pub room_name: String,
    pub host_address: String,
    pub room_token: String,
    pub relays: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallAddress {
    pub display_name: String,
    pub address: String,
    pub relays: Vec<String>,
}

pub fn timing_safe_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_random_token(byte_len: usize) -> Result<String, String> {
    let mut buf = vec![0u8; byte_len];
    ncmesh::random_bytes(&mut buf).map_err(|e| format!("random_bytes failed: {e}"))?;
    Ok(ncmesh::encode_b64url(&buf))
}

pub fn sanitize_display_name(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        "Guest".to_string()
    } else {
        cleaned
    }
}

pub fn sanitize_relay_urls<'a, I>(urls: I, max_relays: usize) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let valid = (lower.starts_with("wss://") && trimmed.len() > 6)
            || (lower.starts_with("webrtc://") && trimmed.len() > 9);
        if !valid {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
            if out.len() >= max_relays {
                break;
            }
        }
    }
    out
}

pub fn encode_media_packet(
    codec: u8,
    speaking: bool,
    dtx: bool,
    sender_slot: u16,
    seq: u32,
    level: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if codec > MAX_CODEC_ID {
        return Err(format!("unsupported codec id: {codec}"));
    }
    if payload.is_empty() {
        return Err("audio payload must not be empty".to_string());
    }
    let mut out = Vec::with_capacity(MEDIA_HEADER_LEN + payload.len());
    let mut flags = (codec & 0x03) << 2;
    if speaking {
        flags |= FLAG_SPEAKING;
    }
    if dtx {
        flags |= FLAG_DTX;
    }
    out.push(MEDIA_MAGIC);
    out.push(flags);
    out.extend_from_slice(&sender_slot.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(level);
    out.extend_from_slice(&[0u8, 0u8, 0u8]);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn parse_media_packet(bytes: &[u8], max_packet_bytes: usize) -> Option<MediaPacket<'_>> {
    if bytes.len() < MEDIA_HEADER_LEN + 1 {
        return None;
    }
    if max_packet_bytes > 0 && bytes.len() > max_packet_bytes {
        return None;
    }
    if bytes[0] != MEDIA_MAGIC {
        return None;
    }
    let flags = bytes[1];
    let codec = (flags >> 2) & 0x03;
    if codec > MAX_CODEC_ID {
        return None;
    }
    let sender_slot = u16::from_be_bytes([bytes[2], bytes[3]]);
    let seq = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let level = bytes[8];
    Some(MediaPacket {
        codec,
        speaking: (flags & FLAG_SPEAKING) != 0,
        dtx: (flags & FLAG_DTX) != 0,
        sender_slot,
        seq,
        level,
        payload: &bytes[MEDIA_HEADER_LEN..],
    })
}

pub fn encode_control_frame<T: Serialize>(msg: &T, max_bytes: usize) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(msg).map_err(|e| format!("control json encode failed: {e}"))?;
    if body.is_empty() || body.len() > max_bytes {
        return Err(format!(
            "control message size {} out of bounds (1..={max_bytes})",
            body.len()
        ));
    }
    let len = u32::try_from(body.len()).map_err(|_| "control frame too large".to_string())?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub async fn write_control_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
) -> io::Result<()> {
    let frame = encode_control_frame(msg, max_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

pub async fn read_control_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control frame length {len} exceeds cap {max_bytes}"),
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let parsed = serde_json::from_slice(&body).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid control json: {e}"),
        )
    })?;
    Ok(Some(parsed))
}

// --- URLSearchParams-compatible form encoding/decoding ---

fn form_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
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

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn form_decode(input: &str) -> String {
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
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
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

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            pairs.push((form_decode(k), form_decode(v)));
        } else {
            pairs.push((form_decode(part), String::new()));
        }
    }
    pairs
}

pub fn encode_room_invite(
    invite: &RoomInvite,
    settings: &VoiceCoreSettings,
) -> Result<String, String> {
    let name = sanitize_display_name(&invite.room_name, settings.max_display_name_chars());
    let host = invite.host_address.trim();
    let token = invite.room_token.trim();
    let relays = sanitize_relay_urls(
        invite.relays.iter().map(String::as_str),
        settings.max_relays(),
    );

    let Some(host_body) = host.strip_prefix("ncmesh://") else {
        return Err("hostAddress must be an ncmesh:// private address".to_string());
    };
    if host_body.is_empty() || token.len() < 16 || token.len() > 128 || relays.is_empty() {
        return Err("invite missing required host, token, or relays".to_string());
    }

    let mut query = format!(
        "v=2&n={}&h={}&t={}",
        form_encode(&name),
        form_encode(host_body),
        form_encode(token),
    );
    for r in &relays {
        query.push_str("&r=");
        query.push_str(&form_encode(r));
    }
    let encoded = format!("ncmesh-voice:?{query}");
    if encoded.len() > settings.max_invite_length() {
        return Err("encoded invite exceeds maximum length".to_string());
    }
    Ok(encoded)
}

pub fn decode_room_invite(raw: &str, settings: &VoiceCoreSettings) -> Result<RoomInvite, String> {
    let mut token = raw.trim().to_string();
    if let Some(idx) = token.find('#')
        && !token.starts_with("ncmesh-voice:")
    {
        let frag = &token[idx + 1..];
        let pairs = parse_query_pairs(frag);
        if let Some((_, room)) = pairs.into_iter().find(|(k, _)| k == "room") {
            token = room;
        } else {
            token = frag.to_string();
        }
    }
    if token.starts_with("ncmesh-voice%3A") || token.starts_with("ncmesh-voice%3a") {
        token = form_decode(&token);
    }
    if token.is_empty() || token.len() > settings.max_invite_length() {
        return Err("invite payload empty or too large".to_string());
    }

    if let Some(query) = token.strip_prefix("ncmesh-voice:?") {
        let pairs = parse_query_pairs(query);
        let mut version = None;
        let mut name = None;
        let mut host_body = None;
        let mut room_token = None;
        let mut raw_relays = Vec::new();
        for (k, v) in pairs {
            match k.as_str() {
                "v" => version = Some(v),
                "n" => name = Some(v),
                "h" => host_body = Some(v),
                "t" => room_token = Some(v),
                "r" => raw_relays.push(v),
                _ => {}
            }
        }
        if version.as_deref() != Some("2") {
            return Err("unsupported invite version".to_string());
        }
        let host_body = host_body.unwrap_or_default();
        let host_body = host_body.trim();
        if host_body.is_empty() {
            return Err("invalid host address in invite".to_string());
        }
        let room_token = room_token.unwrap_or_default();
        let room_token = room_token.trim().to_string();
        if room_token.len() < 16 || room_token.len() > 128 {
            return Err("invalid room token in invite".to_string());
        }
        let relays =
            sanitize_relay_urls(raw_relays.iter().map(String::as_str), settings.max_relays());
        if relays.is_empty() {
            return Err("invite contains no valid relay URLs".to_string());
        }
        return Ok(RoomInvite {
            room_name: sanitize_display_name(
                name.as_deref().unwrap_or("Voice Room"),
                settings.max_display_name_chars(),
            ),
            host_address: format!("ncmesh://{host_body}"),
            room_token,
            relays,
        });
    }

    // Legacy base64url JSON fallback: ncmesh-voice:<b64url>
    let b64 = token.strip_prefix("ncmesh-voice:").unwrap_or(&token);
    let mut raw_buf = vec![0u8; settings.max_invite_length()];
    let decoded_len = ncmesh::decode_b64url(b64, &mut raw_buf)
        .map_err(|_| "invalid base64url invite".to_string())?;
    let val: serde_json::Value = serde_json::from_slice(&raw_buf[..decoded_len])
        .map_err(|e| format!("invalid invite json: {e}"))?;
    if val.get("v").and_then(|v| v.as_u64()) != Some(2) {
        return Err("unsupported invite version".to_string());
    }
    let host_address = val
        .get("h")
        .and_then(|v| v.as_str())
        .filter(|s| s.starts_with("ncmesh://"))
        .ok_or_else(|| "invalid host address in invite".to_string())?
        .to_string();
    let room_token = val
        .get("t")
        .and_then(|v| v.as_str())
        .filter(|s| s.len() >= 16 && s.len() <= 128)
        .ok_or_else(|| "invalid room token in invite".to_string())?
        .to_string();
    let raw_relays: Vec<&str> = val
        .get("r")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let relays = sanitize_relay_urls(raw_relays, settings.max_relays());
    if relays.is_empty() {
        return Err("invite contains no valid relay URLs".to_string());
    }
    let room_name = sanitize_display_name(
        val.get("n")
            .and_then(|v| v.as_str())
            .unwrap_or("Voice Room"),
        settings.max_display_name_chars(),
    );
    Ok(RoomInvite {
        room_name,
        host_address,
        room_token,
        relays,
    })
}

pub fn is_call_address(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("ncmesh-call:") || trimmed.starts_with("ncmesh://")
}

pub fn encode_call_address(
    card: &CallAddress,
    settings: &VoiceCoreSettings,
) -> Result<String, String> {
    let name = sanitize_display_name(&card.display_name, settings.max_display_name_chars());
    let addr = card.address.trim();
    let Some(body) = addr.strip_prefix("ncmesh://") else {
        return Err("address must be an ncmesh:// private address".to_string());
    };
    if body.is_empty() {
        return Err("empty ncmesh:// address".to_string());
    }
    let relays = sanitize_relay_urls(
        card.relays.iter().map(String::as_str),
        settings.max_relays(),
    );
    if relays.is_empty() {
        return Err("call address requires at least one valid relay".to_string());
    }
    let mut query = format!("v=1&n={}&a={}", form_encode(&name), form_encode(body));
    for r in &relays {
        query.push_str("&r=");
        query.push_str(&form_encode(r));
    }
    let encoded = format!("ncmesh-call:?{query}");
    if encoded.len() > settings.max_call_address_length() {
        return Err("encoded call address exceeds maximum length".to_string());
    }
    Ok(encoded)
}

pub fn decode_call_address(raw: &str, settings: &VoiceCoreSettings) -> Result<CallAddress, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > settings.max_call_address_length() {
        return Err("call address empty or too large".to_string());
    }
    if trimmed.starts_with("ncmesh://") {
        let label = trimmed
            .split_once('#')
            .map(|(_, frag)| form_decode(frag))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Peer".to_string());
        return Ok(CallAddress {
            display_name: sanitize_display_name(&label, settings.max_display_name_chars()),
            address: trimmed.to_string(),
            relays: settings.default_relays().to_vec(),
        });
    }
    let Some(query) = trimmed.strip_prefix("ncmesh-call:?") else {
        return Err("unsupported call address scheme".to_string());
    };
    let pairs = parse_query_pairs(query);
    let mut version = None;
    let mut name = None;
    let mut addr_body = None;
    let mut raw_relays = Vec::new();
    for (k, v) in pairs {
        match k.as_str() {
            "v" => version = Some(v),
            "n" => name = Some(v),
            "a" => addr_body = Some(v),
            "r" => raw_relays.push(v),
            _ => {}
        }
    }
    if version.as_deref() != Some("1") {
        return Err("unsupported call address version".to_string());
    }
    let addr_body = addr_body.unwrap_or_default();
    let addr_body = addr_body.trim();
    if addr_body.is_empty() {
        return Err("invalid target address in call card".to_string());
    }
    let parsed_relays =
        sanitize_relay_urls(raw_relays.iter().map(String::as_str), settings.max_relays());
    let relays = if parsed_relays.is_empty() {
        settings.default_relays().to_vec()
    } else {
        parsed_relays
    };
    Ok(CallAddress {
        display_name: sanitize_display_name(
            name.as_deref().unwrap_or("Peer"),
            settings.max_display_name_chars(),
        ),
        address: format!("ncmesh://{addr_body}"),
        relays,
    })
}

/// Bit-exact G.711 u-law encoder matching `examples/browser-voice/audio.mjs`.
pub fn linear_to_ulaw(sample16: i16) -> u8 {
    let s = i32::from(sample16);
    let sign = if s < 0 { 0x80 } else { 0 };
    let mut pcm = if s < 0 { -s } else { s };
    if pcm > ULAW_CLIP {
        pcm = ULAW_CLIP;
    }
    pcm += ULAW_BIAS;

    let mut exponent = 7i32;
    let mut mask = 0x4000;
    while (pcm & mask) == 0 && exponent > 0 {
        exponent -= 1;
        mask >>= 1;
    }
    let mantissa = (pcm >> (exponent + 3)) & 0x0f;
    (!(sign | (exponent << 4) | mantissa) & 0xff) as u8
}

/// Bit-exact G.711 u-law decoder matching `examples/browser-voice/audio.mjs`.
pub fn ulaw_to_linear(u_byte: u8) -> i16 {
    let u = (!u_byte) as i32;
    let sign = u & 0x80;
    let exponent = (u >> 4) & 0x07;
    let mantissa = u & 0x0f;
    let mut sample = ((mantissa << 3) + ULAW_BIAS) << exponent;
    sample -= ULAW_BIAS;
    let signed = if sign != 0 { -sample } else { sample };
    signed.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_packet_roundtrip_and_bounds() {
        let payload = [0xaa, 0xbb, 0xcc, 0xdd];
        let pkt = encode_media_packet(CODEC_ULAW_16K, true, false, 7, 42, 199, &payload).unwrap();
        assert_eq!(pkt.len(), MEDIA_HEADER_LEN + 4);
        let parsed = parse_media_packet(&pkt, 1024).unwrap();
        assert_eq!(parsed.codec, CODEC_ULAW_16K);
        assert!(parsed.speaking);
        assert!(!parsed.dtx);
        assert_eq!(parsed.sender_slot, 7);
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.level, 199);
        assert_eq!(parsed.payload, &payload);

        assert!(parse_media_packet(&pkt, 8).is_none());
        let mut bad = pkt.clone();
        bad[0] = 0x00;
        assert!(parse_media_packet(&bad, 1024).is_none());
    }

    #[test]
    fn room_invite_and_call_card_roundtrip() {
        let settings = VoiceCoreSettings::default();
        let inv = RoomInvite {
            room_name: "Alice's Call".to_string(),
            host_address: "ncmesh://priv_test_12345".to_string(),
            room_token: "abcdefghijklmnop12345678".to_string(),
            relays: vec![
                "webrtc://mesh.normacore.dev".to_string(),
                "wss://mesh.normacore.dev".to_string(),
            ],
        };
        let encoded = encode_room_invite(&inv, &settings).unwrap();
        assert!(encoded.starts_with("ncmesh-voice:?"));
        let decoded = decode_room_invite(&encoded, &settings).unwrap();
        assert_eq!(decoded, inv);

        let card = CallAddress {
            display_name: "Pixel Phone".to_string(),
            address: "ncmesh://priv_phone_98765".to_string(),
            relays: inv.relays.clone(),
        };
        let encoded_card = encode_call_address(&card, &settings).unwrap();
        assert!(is_call_address(&encoded_card));
        let decoded_card = decode_call_address(&encoded_card, &settings).unwrap();
        assert_eq!(decoded_card, card);
    }

    #[test]
    fn ulaw_codec_preserves_sign_and_bounds() {
        for sample in [-24_000i16, -4_000, -512, 0, 512, 4_000, 24_000] {
            let enc = linear_to_ulaw(sample);
            let dec = ulaw_to_linear(enc);
            if sample > 0 {
                assert!(dec > 0);
            } else if sample < 0 {
                assert!(dec < 0);
            }
            assert!((i32::from(sample) - i32::from(dec)).abs() < 1_000);
        }
    }
}
