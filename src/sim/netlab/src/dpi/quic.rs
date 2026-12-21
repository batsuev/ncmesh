use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use hkdf::Hkdf;
use sha2::Sha256;

use crate::dpi::tls::{
    TlsClientHello, TlsParseStatus, build_tls_client_hello_handshake,
    parse_tls_handshake_client_hello,
};
use crate::settings::DPI_QUIC_CRYPTO_CAP;

/// RFC 9001 Section 5.2 QUIC v1 Initial salt.
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9000 Section 14.1 minimum UDP datagram length carrying a client Initial packet.
pub const QUIC_MIN_INITIAL_DGRAM: usize = 1200;
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitial {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub packet_number: u32,
    pub client_hello: TlsClientHello,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicInitialResult {
    Valid(QuicInitial),
    NotQuic,
}

struct QuicInitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> bool {
    // TLS 1.3 HkdfLabel: uint16 length, opaque label<7..255> = "tls13 " + label, opaque context = "".
    let full_len = 6 + label.len();
    if full_len > 255 || out.len() > u16::MAX as usize {
        return false;
    }
    let mut info = Vec::with_capacity(2 + 1 + full_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    prk.expand(&info, out).is_ok()
}

fn derive_client_initial_keys(dcid: &[u8]) -> Option<QuicInitialKeys> {
    let initial = Hkdf::<Sha256>::new(Some(&QUIC_V1_SALT), dcid);
    let mut client_secret = [0u8; 32];
    if !hkdf_expand_label(&initial, b"client in", &mut client_secret) {
        return None;
    }
    let client_prk = Hkdf::<Sha256>::from_prk(&client_secret).ok()?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    if !hkdf_expand_label(&client_prk, b"quic key", &mut key)
        || !hkdf_expand_label(&client_prk, b"quic iv", &mut iv)
        || !hkdf_expand_label(&client_prk, b"quic hp", &mut hp)
    {
        return None;
    }
    Some(QuicInitialKeys { key, iv, hp })
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    if *pos >= data.len() {
        return None;
    }
    let first = data[*pos];
    let len = 1usize << (first >> 6);
    if *pos + len > data.len() {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &b in &data[*pos + 1..*pos + len] {
        v = (v << 8) | u64::from(b);
    }
    *pos += len;
    Some(v)
}

fn write_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn make_nonce(iv: &[u8; 12], pn: u32) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..4 {
        nonce[8 + i] ^= pn_bytes[i];
    }
    nonce
}

fn hp_mask(hp: &[u8; 16], sample: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(hp.into());
    let mut block = (*sample).into();
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Cryptographically verifies and decrypts a QUIC v1 Initial packet (RFC 9001 §5),
/// extracts its CRYPTO frame(s), and parses the embedded TLS 1.3 ClientHello.
pub fn decrypt_quic_v1_initial(udp_payload: &[u8]) -> QuicInitialResult {
    if udp_payload.len() < QUIC_MIN_INITIAL_DGRAM {
        return QuicInitialResult::NotQuic;
    }
    // Long header (0x80) + Fixed bit (0x40) + Initial type (0x00 in bits 5..4).
    if (udp_payload[0] & 0xf0) != 0xc0 {
        return QuicInitialResult::NotQuic;
    }
    let version = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    if version != QUIC_VERSION_1 {
        return QuicInitialResult::NotQuic;
    }

    let mut pos = 5usize;
    if pos >= udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }
    let dcid_len = usize::from(udp_payload[pos]);
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }
    let dcid = &udp_payload[pos..pos + dcid_len];
    pos += dcid_len;

    if pos >= udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }
    let scid_len = usize::from(udp_payload[pos]);
    pos += 1;
    if scid_len > 20 || pos + scid_len > udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }
    pos += scid_len;

    let Some(token_len) = read_varint(udp_payload, &mut pos).and_then(|v| usize::try_from(v).ok())
    else {
        return QuicInitialResult::NotQuic;
    };
    if pos + token_len > udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }
    pos += token_len;

    let Some(pkt_payload_len) =
        read_varint(udp_payload, &mut pos).and_then(|v| usize::try_from(v).ok())
    else {
        return QuicInitialResult::NotQuic;
    };
    let pn_offset = pos;
    if pkt_payload_len < 20 || pn_offset + pkt_payload_len > udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }
    if pn_offset + 4 + 16 > udp_payload.len() {
        return QuicInitialResult::NotQuic;
    }

    let Some(keys) = derive_client_initial_keys(dcid) else {
        return QuicInitialResult::NotQuic;
    };
    let sample: [u8; 16] = match udp_payload[pn_offset + 4..pn_offset + 20].try_into() {
        Ok(s) => s,
        Err(_) => return QuicInitialResult::NotQuic,
    };
    let mask = hp_mask(&keys.hp, &sample);

    let first_byte = udp_payload[0] ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first_byte & 0x03) + 1;
    if pn_len + 16 > pkt_payload_len {
        return QuicInitialResult::NotQuic;
    }

    let mut header = udp_payload[..pn_offset + pn_len].to_vec();
    header[0] = first_byte;
    let mut pn = 0u32;
    for i in 0..pn_len {
        let b = udp_payload[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | u32::from(b);
    }

    let ciphertext_start = pn_offset + pn_len;
    let ciphertext_end = pn_offset + pkt_payload_len;
    let mut buf = udp_payload[ciphertext_start..ciphertext_end].to_vec();
    let nonce_bytes = make_nonce(&keys.iv, pn);
    let cipher = Aes128Gcm::new((&keys.key).into());
    if cipher
        .decrypt_in_place((&nonce_bytes).into(), &header, &mut buf)
        .is_err()
    {
        return QuicInitialResult::NotQuic;
    }

    // Reassemble CRYPTO frames inside the decrypted Initial payload.
    let mut crypto_chunks: Vec<(usize, &[u8])> = Vec::new();
    let mut fpos = 0usize;
    let mut max_end = 0usize;
    while fpos < buf.len() {
        match buf[fpos] {
            0x00 | 0x01 => {
                // PADDING or PING
                fpos += 1;
            }
            0x06 => {
                // CRYPTO frame: offset varint, length varint, data
                fpos += 1;
                let Some(offset) =
                    read_varint(&buf, &mut fpos).and_then(|v| usize::try_from(v).ok())
                else {
                    return QuicInitialResult::NotQuic;
                };
                let Some(length) =
                    read_varint(&buf, &mut fpos).and_then(|v| usize::try_from(v).ok())
                else {
                    return QuicInitialResult::NotQuic;
                };
                let Some(end) = offset.checked_add(length) else {
                    return QuicInitialResult::NotQuic;
                };
                if fpos + length > buf.len() || end > DPI_QUIC_CRYPTO_CAP {
                    return QuicInitialResult::NotQuic;
                }
                crypto_chunks.push((offset, &buf[fpos..fpos + length]));
                max_end = max_end.max(end);
                fpos += length;
            }
            0x02 | 0x03 => {
                // ACK frame: skip if present in Initial (unusual for client packet 1).
                return QuicInitialResult::NotQuic;
            }
            _ => return QuicInitialResult::NotQuic,
        }
    }

    if max_end == 0 {
        return QuicInitialResult::NotQuic;
    }
    let mut crypto_stream = vec![0u8; max_end];
    for (offset, chunk) in crypto_chunks {
        crypto_stream[offset..offset + chunk.len()].copy_from_slice(chunk);
    }

    match parse_tls_handshake_client_hello(&crypto_stream) {
        TlsParseStatus::Valid(client_hello) => QuicInitialResult::Valid(QuicInitial {
            version,
            dcid: dcid.to_vec(),
            packet_number: pn,
            client_hello,
        }),
        TlsParseStatus::NeedMore | TlsParseStatus::NotTls => QuicInitialResult::NotQuic,
    }
}

/// Builds a genuine, RFC 9001-encrypted 1,200-byte QUIC v1 Initial UDP datagram
/// carrying a real TLS 1.3 ClientHello with the given SNI and ALPN.
pub fn build_quic_v1_initial(dcid: &[u8], sni: &str, alpn: &[&str]) -> Vec<u8> {
    let hs = build_tls_client_hello_handshake(sni, alpn);
    let mut plaintext = Vec::with_capacity(QUIC_MIN_INITIAL_DGRAM);
    // CRYPTO frame: type=0x06, offset=0, length=hs.len(), data=hs
    plaintext.push(0x06);
    write_varint(0, &mut plaintext);
    write_varint(hs.len() as u64, &mut plaintext);
    plaintext.extend_from_slice(&hs);

    // Header layout: 1 (first byte) + 4 (version) + 1 + dcid + 1 (scid=0) + 1 (token=0) + 2 (length varint) + 2 (pn_len=2)
    let header_len = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + 2;
    let target_pt_len = QUIC_MIN_INITIAL_DGRAM.saturating_sub(header_len + 16);
    if plaintext.len() < target_pt_len {
        plaintext.resize(target_pt_len, 0x00); // PADDING frames
    }

    let pn: u32 = 1;
    let pn_len = 2usize;
    let pkt_payload_len = pn_len + plaintext.len() + 16;

    let mut header = Vec::with_capacity(header_len);
    // First byte: Long header (0x80) | Fixed (0x40) | Initial (0x00) | pn_len-1 (0x01)
    header.push(0xc0 | ((pn_len as u8) - 1));
    header.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // scid len = 0
    header.push(0); // token len = 0
    // 2-byte QUIC varint for pkt_payload_len
    header.extend_from_slice(&((pkt_payload_len as u16) | 0x4000).to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&(pn as u16).to_be_bytes());

    let keys = derive_client_initial_keys(dcid).expect("valid QUIC v1 Initial keys");
    let nonce_bytes = make_nonce(&keys.iv, pn);
    let cipher = Aes128Gcm::new((&keys.key).into());
    cipher
        .encrypt_in_place((&nonce_bytes).into(), &header, &mut plaintext)
        .expect("AES-128-GCM encryption");

    let mut packet = Vec::with_capacity(header.len() + plaintext.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&plaintext);

    // Apply RFC 9001 header protection
    let sample: [u8; 16] = packet[pn_offset + 4..pn_offset + 20]
        .try_into()
        .expect("16-byte HP sample");
    let mask = hp_mask(&keys.hp, &sample);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9001 Appendix A.1 client Initial keys for DCID 0x8394c8f03e515708, and the
    /// Appendix A.2 header protection mask for its sample: an external known answer for
    /// the salt, HKDF labels and header protection, which a build-then-decrypt round trip
    /// through this module cannot catch, since both directions share them.
    #[test]
    fn client_initial_keys_match_rfc9001_appendix_a() {
        let keys = derive_client_initial_keys(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08])
            .expect("RFC 9001 sample DCID must derive keys");
        assert_eq!(
            keys.key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            keys.iv,
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            keys.hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );
        let sample = [
            0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23,
            0xdc, 0x9b,
        ];
        assert_eq!(
            hp_mask(&keys.hp, &sample)[..5],
            [0x43, 0x7b, 0x9a, 0xec, 0x36]
        );
    }
}
