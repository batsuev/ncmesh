//! Cross-OS passphrase-encrypted identity backup and restore (`.ncmesh-id`).
//!
//! Bundles an `ncmesh` node's durable cryptographic state into a single portable,
//! ASCII-armored file usable across macOS, Linux, FreeBSD, and Windows:
//! - `<seed_dir>/.crypto_seed` (32-byte root seed deriving ML-DSA-65 + ML-KEM-768 keys)
//! - `<state_dir>/peers/<96-hex>.{contact,meta,seq,floor}` (paired peers + anti-replay counters)
//! - `<state_dir>/vpn_desktop_state.tsv` (optional non-secret peer labels, relays, and routing prefs)
//!
//! Cryptographic design (zero extra Cargo dependencies; reuses `ncmesh`'s AWS-LC primitives):
//! - KDF: PBKDF2-HMAC-SHA-384 (210,000 iterations default, 32-byte CSPRNG salt)
//! - Subkeys: domain-separated `HMAC-SHA-384(master_key, label)` for encryption and MAC
//! - Encryption: RFC 8439 ChaCha20 (32-byte key, 12-byte CSPRNG nonce, initial counter = 1)
//! - Integrity: Encrypt-then-MAC `HMAC-SHA-384(mac_key, header || ciphertext)` verified in
//!   constant time via `ncmesh::constant_time_eq` before any decryption occurs
//! - Memory hygiene: all key material, seeds, and plaintext buffers are wiped via
//!   `ncmesh::sys::mesh_crypto_wipe` on drop.

use std::collections::{BTreeMap, HashSet};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use ncmesh::store::ROOT_CRYPTO_SEED_FILE;
use ncmesh::{NodeId, PublicKey, SigningSeed};

use crate::json::JsonWriter;
use crate::persistence::desktop_state_path;
use crate::router::short_node_id;
use crate::settings::VpnSettings;

/// Errors returned by identity backup export, import, and raw-seed export operations.
#[derive(Debug)]
pub enum BackupError {
    InvalidArgument(String),
    NotFound(String),
    StoreLocked(String),
    FormatError(String),
    AuthFailed,
    Io(io::Error),
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::StoreLocked(msg) => write!(f, "{msg}"),
            Self::FormatError(msg) => write!(f, "{msg}"),
            Self::AuthFailed => write!(f, "invalid passphrase or corrupted identity backup"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for BackupError {}

impl From<io::Error> for BackupError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Summary returned after sealing an encrypted `.ncmesh-id` backup.
#[derive(Debug, Clone)]
pub struct ExportIdentityResult {
    pub node_id: NodeId,
    pub short_id: String,
    pub peer_files: usize,
    pub has_desktop_state: bool,
    pub armored: String,
}

/// Summary returned after restoring an encrypted `.ncmesh-id` backup.
#[derive(Debug, Clone)]
pub struct ImportIdentityResult {
    pub node_id: NodeId,
    pub short_id: String,
    pub peer_files: usize,
    pub restored_desktop_state: bool,
    pub same_identity: bool,
}

/// Summary returned after exporting a raw 32-byte `.crypto_seed` file.
#[derive(Debug, Clone)]
pub struct RawSeedExportResult {
    pub node_id: NodeId,
    pub short_id: String,
    pub out_path: PathBuf,
}

impl ExportIdentityResult {
    /// Serializes a success JSON payload for the C FFI boundary.
    pub fn to_ok_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(self.armored.len().saturating_add(256));
        w.begin_object();
        w.field_bool("ok", true, true);
        w.field_str("node_id", &self.node_id.to_string(), false);
        w.field_str("short_id", &self.short_id, false);
        w.field_u64("peer_files", self.peer_files as u64, false);
        w.field_bool("has_desktop_state", self.has_desktop_state, false);
        w.field_str("armored", &self.armored, false);
        w.field_opt_str("error", None, false);
        w.end_object();
        w.finish()
    }

    /// Serializes a failure JSON payload for the C FFI boundary (never leaks secrets).
    pub fn error_json(msg: &str) -> String {
        let mut w = JsonWriter::with_capacity(msg.len().saturating_add(160));
        w.begin_object();
        w.field_bool("ok", false, true);
        w.field_opt_str("node_id", None, false);
        w.field_opt_str("short_id", None, false);
        w.field_u64("peer_files", 0, false);
        w.field_bool("has_desktop_state", false, false);
        w.field_opt_str("armored", None, false);
        w.field_str("error", msg, false);
        w.end_object();
        w.finish()
    }
}

impl ImportIdentityResult {
    /// Serializes a success JSON payload for the C FFI boundary.
    pub fn to_ok_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_object();
        w.field_bool("ok", true, true);
        w.field_str("node_id", &self.node_id.to_string(), false);
        w.field_str("short_id", &self.short_id, false);
        w.field_u64("peer_files", self.peer_files as u64, false);
        w.field_bool("restored_desktop_state", self.restored_desktop_state, false);
        w.field_bool("same_identity", self.same_identity, false);
        w.field_opt_str("error", None, false);
        w.end_object();
        w.finish()
    }

    /// Serializes a failure JSON payload for the C FFI boundary (never leaks secrets).
    pub fn error_json(msg: &str) -> String {
        let mut w = JsonWriter::with_capacity(msg.len().saturating_add(160));
        w.begin_object();
        w.field_bool("ok", false, true);
        w.field_opt_str("node_id", None, false);
        w.field_opt_str("short_id", None, false);
        w.field_u64("peer_files", 0, false);
        w.field_bool("restored_desktop_state", false, false);
        w.field_bool("same_identity", false, false);
        w.field_str("error", msg, false);
        w.end_object();
        w.finish()
    }
}

// ============================================================================
// Memory-wiping containers
// ============================================================================

pub(crate) fn wipe_slice(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    const MAX_CHUNK: usize = u32::MAX as usize;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let chunk_len = (bytes.len() - offset).min(MAX_CHUNK);
        unsafe {
            ncmesh::sys::mesh_crypto_wipe(bytes.as_mut_ptr().add(offset), chunk_len as u32);
        }
        offset += chunk_len;
    }
}

pub(crate) struct ZeroizingArr<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> ZeroizingArr<N> {
    pub(crate) fn new(arr: [u8; N]) -> Self {
        Self(arr)
    }

    pub(crate) fn zeroed() -> Self {
        Self([0u8; N])
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> Drop for ZeroizingArr<N> {
    fn drop(&mut self) {
        wipe_slice(&mut self.0);
    }
}

pub(crate) struct ZeroizingVec(pub(crate) Vec<u8>);

impl ZeroizingVec {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub(crate) fn from_vec(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        wipe_slice(&mut self.0);
    }
}

// ============================================================================
// Crypto primitives: PBKDF2-HMAC-SHA-384 + RFC 8439 ChaCha20 + Encrypt-then-MAC
// ============================================================================

/// Single-block (48-byte) PBKDF2-HMAC-SHA-384 per RFC 8018 §5.2.
fn pbkdf2_hmac_sha384(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> ZeroizingArr<{ ncmesh::sys::MESH_HASH_SIZE }> {
    debug_assert!(iterations >= 1);
    let mut salt_block = Vec::with_capacity(salt.len().saturating_add(4));
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = ZeroizingArr::zeroed();
    ncmesh::hmac_sha384_into(password, &salt_block, &mut u.0);
    let mut t = ZeroizingArr::new(u.0);

    let mut next_u = ZeroizingArr::zeroed();
    for _ in 1..iterations {
        ncmesh::hmac_sha384_into(password, u.as_slice(), &mut next_u.0);
        for (dst, src) in t.0.iter_mut().zip(next_u.0.iter()) {
            *dst ^= *src;
        }
        u.0.copy_from_slice(&next_u.0);
    }
    t
}

#[inline]
fn chacha20_quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> ZeroizingArr<64> {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for i in 0..8 {
        let base = i * 4;
        initial[4 + i] =
            u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
    }
    initial[12] = counter;
    for i in 0..3 {
        let base = i * 4;
        initial[13 + i] = u32::from_le_bytes([
            nonce[base],
            nonce[base + 1],
            nonce[base + 2],
            nonce[base + 3],
        ]);
    }

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = ZeroizingArr::zeroed();
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out.0[i * 4..i * 4 + 4].copy_from_slice(&word);
    }

    // Wipe stack copies of key-derived words.
    unsafe {
        ncmesh::sys::mesh_crypto_wipe(initial.as_mut_ptr().cast::<u8>(), (16 * 4) as u32);
        ncmesh::sys::mesh_crypto_wipe(working.as_mut_ptr().cast::<u8>(), (16 * 4) as u32);
    }

    out
}

/// Applies RFC 8439 ChaCha20 keystream XOR in place starting at `initial_counter`.
pub(crate) fn chacha20_xor_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    initial_counter: u32,
    data: &mut [u8],
) -> Result<(), BackupError> {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let block = chacha20_block(key, counter, nonce);
        for (byte, ks) in chunk.iter_mut().zip(block.0.iter()) {
            *byte ^= *ks;
        }
        counter = counter
            .checked_add(1)
            .ok_or_else(|| BackupError::FormatError("ChaCha20 block counter overflow".into()))?;
    }
    Ok(())
}

fn derive_subkeys(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
    settings: &VpnSettings,
) -> (
    ZeroizingArr<32>,
    ZeroizingArr<{ ncmesh::sys::MESH_HASH_SIZE }>,
) {
    let bcfg = settings.identity_backup();
    let master = pbkdf2_hmac_sha384(passphrase, salt, iterations);

    let mut enc_full = ZeroizingArr::zeroed();
    ncmesh::hmac_sha384_into(master.as_slice(), bcfg.enc_key_domain(), &mut enc_full.0);
    let mut enc_key = ZeroizingArr::<32>::zeroed();
    enc_key.0.copy_from_slice(&enc_full.0[..bcfg.enc_key_len()]);

    let mut mac_key = ZeroizingArr::zeroed();
    ncmesh::hmac_sha384_into(master.as_slice(), bcfg.mac_key_domain(), &mut mac_key.0);

    (enc_key, mac_key)
}

fn seal_envelope(
    plaintext: &[u8],
    passphrase: &[u8],
    settings: &VpnSettings,
) -> Result<Vec<u8>, BackupError> {
    let bcfg = settings.identity_backup();
    if plaintext.len() > bcfg.max_plaintext_bytes() {
        return Err(BackupError::InvalidArgument(
            "identity backup payload exceeds maximum allowed size".into(),
        ));
    }
    let ct_len = u32::try_from(plaintext.len())
        .map_err(|_| BackupError::InvalidArgument("identity backup payload too large".into()))?;

    let iterations = bcfg.default_kdf_iterations();
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    ncmesh::random_bytes(&mut salt)
        .map_err(|_| BackupError::FormatError("CSPRNG salt generation failed".into()))?;
    ncmesh::random_bytes(&mut nonce)
        .map_err(|_| BackupError::FormatError("CSPRNG nonce generation failed".into()))?;

    let (enc_key, mac_key) = derive_subkeys(passphrase, &salt, iterations, settings);

    let total_len = bcfg
        .header_len()
        .saturating_add(plaintext.len())
        .saturating_add(bcfg.mac_len());
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(bcfg.magic());
    out.push(bcfg.format_version());
    out.push(bcfg.kdf_pbkdf2_hmac_sha384_id());
    out.push(bcfg.cipher_chacha20_hmac_sha384_id());
    out.push(0u8); // reserved flags
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    debug_assert_eq!(out.len(), bcfg.header_len());

    let ct_start = out.len();
    out.extend_from_slice(plaintext);
    chacha20_xor_in_place(
        enc_key.as_array(),
        &nonce,
        bcfg.chacha20_initial_counter(),
        &mut out[ct_start..],
    )?;

    let tag = ncmesh::hmac_sha384(mac_key.as_slice(), &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn open_envelope(
    envelope: &[u8],
    passphrase: &[u8],
    settings: &VpnSettings,
) -> Result<ZeroizingVec, BackupError> {
    let bcfg = settings.identity_backup();
    let min_len = bcfg.header_len().saturating_add(bcfg.mac_len());
    if envelope.len() < min_len {
        return Err(BackupError::FormatError(
            "identity backup is truncated".into(),
        ));
    }

    if &envelope[0..8] != bcfg.magic() {
        return Err(BackupError::FormatError(
            "unrecognized identity backup header".into(),
        ));
    }
    let version = envelope[8];
    if version != bcfg.format_version() {
        return Err(BackupError::FormatError(format!(
            "unsupported identity backup version {version}"
        )));
    }
    if envelope[9] != bcfg.kdf_pbkdf2_hmac_sha384_id()
        || envelope[10] != bcfg.cipher_chacha20_hmac_sha384_id()
        || envelope[11] != 0
    {
        return Err(BackupError::FormatError(
            "unsupported identity backup cipher suite or flags".into(),
        ));
    }

    let iterations = u32::from_be_bytes([envelope[12], envelope[13], envelope[14], envelope[15]]);
    if iterations < bcfg.min_kdf_iterations() || iterations > bcfg.max_kdf_iterations() {
        return Err(BackupError::FormatError(format!(
            "identity backup KDF iteration count ({iterations}) is out of allowed bounds"
        )));
    }

    let salt = &envelope[16..48];
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&envelope[48..60]);
    let declared_ct_len =
        u32::from_be_bytes([envelope[60], envelope[61], envelope[62], envelope[63]]) as usize;
    if declared_ct_len > bcfg.max_plaintext_bytes() {
        return Err(BackupError::FormatError(
            "identity backup payload exceeds maximum allowed size".into(),
        ));
    }

    let expected_total = bcfg
        .header_len()
        .saturating_add(declared_ct_len)
        .saturating_add(bcfg.mac_len());
    if envelope.len() != expected_total {
        return Err(BackupError::FormatError(
            "identity backup length does not match header".into(),
        ));
    }

    let mac_offset = bcfg.header_len() + declared_ct_len;
    let auth_body = &envelope[..mac_offset];
    let provided_tag = &envelope[mac_offset..];

    let (enc_key, mac_key) = derive_subkeys(passphrase, salt, iterations, settings);
    let expected_tag = ncmesh::hmac_sha384(mac_key.as_slice(), auth_body);
    if !ncmesh::constant_time_eq(&expected_tag, provided_tag) {
        return Err(BackupError::AuthFailed);
    }

    let mut plaintext = ZeroizingVec::from_vec(envelope[bcfg.header_len()..mac_offset].to_vec());
    chacha20_xor_in_place(
        enc_key.as_array(),
        &nonce,
        bcfg.chacha20_initial_counter(),
        &mut plaintext.0,
    )?;
    Ok(plaintext)
}

// ============================================================================
// Standard RFC 4648 Base64 + ASCII armor
// ============================================================================

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(BASE64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, BackupError> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return Err(BackupError::FormatError(
            "invalid base64 length in identity backup".into(),
        ));
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let (chunks, _rem) = cleaned.as_chunks::<4>();
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let pad_count = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad_count > 2 || (pad_count > 0 && !is_last) {
            return Err(BackupError::FormatError(
                "invalid base64 padding in identity backup".into(),
            ));
        }

        let v0 = base64_val(chunk[0])
            .ok_or_else(|| BackupError::FormatError("invalid base64 character".into()))?;
        let v1 = base64_val(chunk[1])
            .ok_or_else(|| BackupError::FormatError("invalid base64 character".into()))?;
        let v2 = if pad_count < 2 {
            base64_val(chunk[2])
                .ok_or_else(|| BackupError::FormatError("invalid base64 character".into()))?
        } else {
            0
        };
        let v3 = if pad_count == 0 {
            base64_val(chunk[3])
                .ok_or_else(|| BackupError::FormatError("invalid base64 character".into()))?
        } else {
            0
        };

        if pad_count == 2 && (v1 & 0x0f) != 0 {
            return Err(BackupError::FormatError(
                "non-canonical base64 trailing bits".into(),
            ));
        }
        if pad_count == 1 && (v2 & 0x03) != 0 {
            return Err(BackupError::FormatError(
                "non-canonical base64 trailing bits".into(),
            ));
        }

        out.push((v0 << 2) | (v1 >> 4));
        if pad_count < 2 {
            out.push((v1 << 4) | (v2 >> 2));
        }
        if pad_count == 0 {
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

fn armor_encode(raw: &[u8], settings: &VpnSettings) -> String {
    let bcfg = settings.identity_backup();
    let b64 = base64_encode(raw);
    let width = bcfg.armor_line_width();
    let line_count = b64.len().div_ceil(width);
    let mut out = String::with_capacity(
        bcfg.armor_begin().len() + bcfg.armor_end().len() + b64.len() + line_count + 4,
    );
    out.push_str(bcfg.armor_begin());
    out.push('\n');
    for chunk in b64.as_bytes().chunks(width) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(bcfg.armor_end());
    out.push('\n');
    out
}

fn armor_decode(armored: &str, settings: &VpnSettings) -> Result<Vec<u8>, BackupError> {
    let bcfg = settings.identity_backup();
    if armored.len() > bcfg.max_armored_bytes() {
        return Err(BackupError::FormatError(
            "identity backup exceeds maximum allowed size".into(),
        ));
    }

    let mut in_block = false;
    let mut finished = false;
    let mut body = String::new();

    for raw_line in armored.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if !in_block {
            if finished {
                return Err(BackupError::FormatError(
                    "unexpected trailing content after identity backup footer".into(),
                ));
            }
            if line == bcfg.armor_begin() {
                in_block = true;
            } else {
                return Err(BackupError::FormatError(
                    "missing -----BEGIN NCMESH ENCRYPTED IDENTITY----- header".into(),
                ));
            }
        } else if line == bcfg.armor_end() {
            in_block = false;
            finished = true;
        } else {
            body.push_str(line);
        }
    }

    if !finished || in_block {
        return Err(BackupError::FormatError(
            "missing -----END NCMESH ENCRYPTED IDENTITY----- footer".into(),
        ));
    }

    base64_decode(&body)
}

// ============================================================================
// Inner plaintext TLV serialization & strict validation
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerFileKind {
    Contact,
    Meta,
    Seq,
    Floor,
}

pub(crate) fn parse_valid_peer_filename(name: &str) -> Option<(NodeId, PeerFileKind)> {
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return None;
    }
    let (hex_part, ext) = name.split_once('.')?;
    if hex_part.len() != ncmesh::sys::MESH_ID_SIZE * 2 {
        return None;
    }
    if !hex_part
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let kind = match ext {
        "contact" => PeerFileKind::Contact,
        "meta" => PeerFileKind::Meta,
        "seq" => PeerFileKind::Seq,
        "floor" => PeerFileKind::Floor,
        _ => return None,
    };
    let node_id = NodeId::from_hex(hex_part).ok()?;
    if node_id == NodeId::ZERO {
        return None;
    }
    Some((node_id, kind))
}

fn validate_peer_file_contents(
    node_id: NodeId,
    kind: PeerFileKind,
    data: &[u8],
    settings: &VpnSettings,
) -> Result<(), BackupError> {
    let bcfg = settings.identity_backup();
    match kind {
        PeerFileKind::Contact => {
            if data.len() != PublicKey::CONTACT_SIZE {
                return Err(BackupError::FormatError(
                    "peer .contact file has invalid length".into(),
                ));
            }
            let pk = PublicKey::from_contact_bytes(data).map_err(|_| {
                BackupError::FormatError("peer .contact file contains invalid key material".into())
            })?;
            if pk.node_id() != node_id {
                return Err(BackupError::FormatError(
                    "peer .contact key does not match filename NodeId".into(),
                ));
            }
        }
        PeerFileKind::Seq | PeerFileKind::Floor => {
            if data.len() != bcfg.seq_floor_file_len() {
                return Err(BackupError::FormatError(
                    "peer counter file (.seq/.floor) must be 8 bytes".into(),
                ));
            }
        }
        PeerFileKind::Meta => {
            if data.len() > bcfg.max_meta_file_bytes() {
                return Err(BackupError::FormatError(
                    "peer .meta file exceeds maximum allowed size".into(),
                ));
            }
            if std::str::from_utf8(data).is_err() {
                return Err(BackupError::FormatError(
                    "peer .meta file is not valid UTF-8".into(),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) struct DecodedPayload {
    pub(crate) root_seed: ZeroizingArr<{ ncmesh::sys::MESH_SEED_SIZE }>,
    pub(crate) node_id: NodeId,
    pub(crate) desktop_state_tsv: Option<Vec<u8>>,
    pub(crate) peer_files: BTreeMap<String, (NodeId, PeerFileKind, Vec<u8>)>,
}

/// Verifies, decrypts, and decodes an ASCII-armored `.ncmesh-id` backup purely in memory
/// without touching disk.
pub(crate) fn decode_armored_backup(
    armored_backup: &str,
    passphrase: &str,
    settings: &VpnSettings,
) -> Result<DecodedPayload, BackupError> {
    validate_passphrase(passphrase, settings)?;
    let envelope = armor_decode(armored_backup, settings)?;
    let plaintext = open_envelope(&envelope, passphrase.as_bytes(), settings)?;
    decode_plaintext_payload(&plaintext.0, settings)
}

fn encode_plaintext_payload(
    root_seed: &[u8; ncmesh::sys::MESH_SEED_SIZE],
    node_id: &NodeId,
    desktop_state_tsv: Option<&[u8]>,
    peer_files: &BTreeMap<String, Vec<u8>>,
    settings: &VpnSettings,
) -> Result<ZeroizingVec, BackupError> {
    let bcfg = settings.identity_backup();
    if peer_files.len() > bcfg.max_peer_files() {
        return Err(BackupError::InvalidArgument(
            "peer file count exceeds backup limit".into(),
        ));
    }

    let desktop_bytes = desktop_state_tsv.unwrap_or(&[]);
    if desktop_bytes.len() > settings.persistence().max_file_bytes() {
        return Err(BackupError::InvalidArgument(
            "desktop metadata exceeds maximum allowed size".into(),
        ));
    }

    let mut estimated = 8 + 32 + 48 + 4 + desktop_bytes.len() + 4;
    for (name, data) in peer_files {
        estimated = estimated
            .saturating_add(2)
            .saturating_add(name.len())
            .saturating_add(4)
            .saturating_add(data.len());
    }
    if estimated > bcfg.max_plaintext_bytes() {
        return Err(BackupError::InvalidArgument(
            "identity backup payload exceeds maximum allowed size".into(),
        ));
    }

    let mut out = ZeroizingVec::with_capacity(estimated);
    out.0.extend_from_slice(bcfg.inner_magic());
    out.0.extend_from_slice(root_seed);
    out.0.extend_from_slice(node_id.as_bytes());
    out.0
        .extend_from_slice(&(desktop_bytes.len() as u32).to_be_bytes());
    out.0.extend_from_slice(desktop_bytes);
    out.0
        .extend_from_slice(&(peer_files.len() as u32).to_be_bytes());

    for (name, data) in peer_files {
        let name_len = u16::try_from(name.len())
            .map_err(|_| BackupError::FormatError("peer filename too long".into()))?;
        let data_len = u32::try_from(data.len())
            .map_err(|_| BackupError::FormatError("peer file too large".into()))?;
        out.0.extend_from_slice(&name_len.to_be_bytes());
        out.0.extend_from_slice(name.as_bytes());
        out.0.extend_from_slice(&data_len.to_be_bytes());
        out.0.extend_from_slice(data);
    }

    Ok(out)
}

fn take_slice<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], BackupError> {
    let end = cur
        .checked_add(n)
        .ok_or_else(|| BackupError::FormatError("backup payload overflow".into()))?;
    if end > buf.len() {
        return Err(BackupError::FormatError(
            "unexpected end of identity backup payload".into(),
        ));
    }
    let slice = &buf[*cur..end];
    *cur = end;
    Ok(slice)
}

fn decode_plaintext_payload(
    raw: &[u8],
    settings: &VpnSettings,
) -> Result<DecodedPayload, BackupError> {
    let bcfg = settings.identity_backup();
    let mut cursor = 0usize;

    let magic = take_slice(raw, &mut cursor, 8)?;
    if magic != bcfg.inner_magic() {
        return Err(BackupError::FormatError(
            "invalid inner identity backup payload magic".into(),
        ));
    }

    let mut root_seed = ZeroizingArr::<{ ncmesh::sys::MESH_SEED_SIZE }>::zeroed();
    root_seed.as_mut_slice().copy_from_slice(take_slice(
        raw,
        &mut cursor,
        ncmesh::sys::MESH_SEED_SIZE,
    )?);

    let mut expected_id_bytes = [0u8; ncmesh::sys::MESH_ID_SIZE];
    expected_id_bytes.copy_from_slice(take_slice(raw, &mut cursor, ncmesh::sys::MESH_ID_SIZE)?);
    let expected_node_id = NodeId(expected_id_bytes);

    let derived_seed = SigningSeed::derive_from_root(root_seed.as_array());
    let derived_pk = derived_seed.public_key().map_err(|_| {
        BackupError::FormatError("failed to derive public key from backup seed".into())
    })?;
    let derived_node_id = derived_pk.node_id();
    if derived_node_id != expected_node_id {
        return Err(BackupError::FormatError(
            "backup seed does not match declared NodeId".into(),
        ));
    }

    let desktop_len_bytes = take_slice(raw, &mut cursor, 4)?;
    let desktop_len = u32::from_be_bytes([
        desktop_len_bytes[0],
        desktop_len_bytes[1],
        desktop_len_bytes[2],
        desktop_len_bytes[3],
    ]) as usize;
    if desktop_len > settings.persistence().max_file_bytes() {
        return Err(BackupError::FormatError(
            "desktop metadata in backup exceeds size limit".into(),
        ));
    }
    let desktop_state_tsv = if desktop_len == 0 {
        None
    } else {
        let bytes = take_slice(raw, &mut cursor, desktop_len)?;
        if std::str::from_utf8(bytes).is_err() {
            return Err(BackupError::FormatError(
                "desktop metadata in backup is not valid UTF-8".into(),
            ));
        }
        Some(bytes.to_vec())
    };

    let count_bytes = take_slice(raw, &mut cursor, 4)?;
    let peer_file_count = u32::from_be_bytes([
        count_bytes[0],
        count_bytes[1],
        count_bytes[2],
        count_bytes[3],
    ]) as usize;
    if peer_file_count > bcfg.max_peer_files() {
        return Err(BackupError::FormatError(
            "backup contains too many peer files".into(),
        ));
    }

    let mut peer_files = BTreeMap::new();
    let mut seen_names = HashSet::with_capacity(peer_file_count);
    for _ in 0..peer_file_count {
        let name_len_bytes = take_slice(raw, &mut cursor, 2)?;
        let name_len = u16::from_be_bytes([name_len_bytes[0], name_len_bytes[1]]) as usize;
        let name_bytes = take_slice(raw, &mut cursor, name_len)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| BackupError::FormatError("peer filename is not valid UTF-8".into()))?;
        let (peer_id, kind) = parse_valid_peer_filename(name).ok_or_else(|| {
            BackupError::FormatError(format!("invalid peer filename in backup: {name}"))
        })?;
        if !seen_names.insert(name.to_string()) {
            return Err(BackupError::FormatError(
                "duplicate peer filename in backup".into(),
            ));
        }

        let data_len_bytes = take_slice(raw, &mut cursor, 4)?;
        let data_len = u32::from_be_bytes([
            data_len_bytes[0],
            data_len_bytes[1],
            data_len_bytes[2],
            data_len_bytes[3],
        ]) as usize;
        let max_single = match kind {
            PeerFileKind::Contact => PublicKey::CONTACT_SIZE,
            PeerFileKind::Seq | PeerFileKind::Floor => bcfg.seq_floor_file_len(),
            PeerFileKind::Meta => bcfg.max_meta_file_bytes(),
        };
        if data_len > max_single {
            return Err(BackupError::FormatError(
                "peer file in backup exceeds expected size".into(),
            ));
        }
        let data = take_slice(raw, &mut cursor, data_len)?;
        validate_peer_file_contents(peer_id, kind, data, settings)?;
        peer_files.insert(name.to_string(), (peer_id, kind, data.to_vec()));
    }

    if cursor != raw.len() {
        return Err(BackupError::FormatError(
            "unexpected trailing bytes in identity backup payload".into(),
        ));
    }

    Ok(DecodedPayload {
        root_seed,
        node_id: derived_node_id,
        desktop_state_tsv,
        peer_files,
    })
}

// ============================================================================
// Filesystem helpers (symlink-safe, crash-atomic, 0600/0700)
// ============================================================================

fn validate_passphrase(passphrase: &str, settings: &VpnSettings) -> Result<(), BackupError> {
    let bcfg = settings.identity_backup();
    let len = passphrase.len();
    if len < bcfg.min_passphrase_bytes() {
        return Err(BackupError::InvalidArgument(format!(
            "passphrase must be at least {} characters",
            bcfg.min_passphrase_bytes()
        )));
    }
    if len > bcfg.max_passphrase_bytes() {
        return Err(BackupError::InvalidArgument(format!(
            "passphrase must be at most {} bytes",
            bcfg.max_passphrase_bytes()
        )));
    }
    Ok(())
}

pub(crate) fn ensure_private_dir(dir: &Path, settings: &VpnSettings) -> Result<(), BackupError> {
    #[cfg(not(unix))]
    let _ = settings;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(BackupError::InvalidArgument(format!(
                    "{} must be a real non-symlink directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(settings.persistence().dir_mode());
            }
            builder.create(dir)?;
            Ok(())
        }
        Err(err) => Err(BackupError::Io(err)),
    }
}

pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, BackupError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            BackupError::NotFound(format!("file not found: {}", path.display()))
        } else {
            BackupError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BackupError::InvalidArgument(format!(
            "{} must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(BackupError::FormatError(format!(
            "{} exceeds maximum allowed byte size",
            path.display()
        )));
    }
    let file = File::open(path)?;
    let mut out = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(BackupError::FormatError(format!(
            "{} grew beyond maximum allowed byte size",
            path.display()
        )));
    }
    Ok(out)
}

fn read_root_seed(
    seed_dir: &Path,
) -> Result<ZeroizingArr<{ ncmesh::sys::MESH_SEED_SIZE }>, BackupError> {
    let dir_meta = fs::symlink_metadata(seed_dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            BackupError::NotFound(format!(
                "identity seed directory does not exist: {}",
                seed_dir.display()
            ))
        } else {
            BackupError::Io(err)
        }
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(BackupError::InvalidArgument(
            "seed_dir must be a real non-symlink directory".into(),
        ));
    }

    let seed_path = seed_dir.join(ROOT_CRYPTO_SEED_FILE);
    let mut raw = ZeroizingVec::from_vec(read_regular_file_bounded(
        &seed_path,
        ncmesh::sys::MESH_SEED_SIZE,
    )?);
    if raw.0.len() != ncmesh::sys::MESH_SEED_SIZE {
        return Err(BackupError::FormatError(
            ".crypto_seed must be exactly 32 bytes".into(),
        ));
    }
    let mut seed = ZeroizingArr::zeroed();
    seed.as_mut_slice().copy_from_slice(&raw.0);
    wipe_slice(&mut raw.0);
    Ok(seed)
}

pub(crate) fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir_file = File::open(dir)?;
        dir_file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

pub(crate) fn atomic_write_private_file(
    path: &Path,
    data: &[u8],
    settings: &VpnSettings,
) -> Result<(), BackupError> {
    let parent = path.parent().ok_or_else(|| {
        BackupError::InvalidArgument("target file path has no parent directory".into())
    })?;
    ensure_private_dir(parent, settings)?;

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(BackupError::InvalidArgument(format!(
            "refusing to overwrite symlink or non-regular file {}",
            path.display()
        )));
    }

    let mut rnd = [0u8; 8];
    ncmesh::random_bytes(&mut rnd)
        .map_err(|_| BackupError::FormatError("CSPRNG temp filename failed".into()))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        let _ = write!(hex, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".ncmesh-id.{hex}.tmp"));

    #[cfg(unix)]
    let pcfg = settings.persistence();
    #[cfg(not(unix))]
    let _ = settings;
    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(pcfg.file_mode());
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(pcfg.file_mode()))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, path)?;
        sync_parent_dir(parent)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res.map_err(BackupError::Io)
}

pub(crate) fn acquire_store_lock(
    state_dir: &Path,
    settings: &VpnSettings,
) -> Result<File, BackupError> {
    let lock_path = state_dir.join(settings.identity_backup().store_lock_filename());
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(BackupError::InvalidArgument(
            "refusing to open symlinked .store.lock".into(),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(settings.persistence().file_mode());
    }
    let file = opts.open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(BackupError::StoreLocked(
            "state directory is currently in use by a running ncmesh process; stop it before importing"
                .into(),
        )),
        Err(TryLockError::Error(err)) => Err(BackupError::Io(err)),
    }
}

// ============================================================================
// Public Export / Import APIs
// ============================================================================

/// Exports `<seed_dir>/.crypto_seed`, `<state_dir>/peers/*`, and optional
/// `<state_dir>/vpn_desktop_state.tsv` into a passphrase-encrypted, ASCII-armored
/// `.ncmesh-id` string portable across all OSes.
pub fn export_identity_backup(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    passphrase: &str,
    settings: &VpnSettings,
) -> Result<ExportIdentityResult, BackupError> {
    validate_passphrase(passphrase, settings)?;
    let bcfg = settings.identity_backup();

    let state_meta = fs::symlink_metadata(state_dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            BackupError::NotFound(format!(
                "state directory does not exist: {}",
                state_dir.display()
            ))
        } else {
            BackupError::Io(err)
        }
    })?;
    if state_meta.file_type().is_symlink() || !state_meta.file_type().is_dir() {
        return Err(BackupError::InvalidArgument(
            "state_dir must be a real non-symlink directory".into(),
        ));
    }

    let effective_seed_dir = seed_dir.unwrap_or(state_dir);
    let root_seed = read_root_seed(effective_seed_dir)?;
    let signing = SigningSeed::derive_from_root(root_seed.as_array());
    let pk = signing.public_key().map_err(|_| {
        BackupError::FormatError("failed to derive public key from .crypto_seed".into())
    })?;
    let node_id = pk.node_id();
    let short_id = short_node_id(&node_id, settings);

    // Optional desktop metadata (`vpn_desktop_state.tsv`).
    let desktop_path = desktop_state_path(state_dir, settings);
    let desktop_state_tsv = match fs::symlink_metadata(&desktop_path) {
        Ok(_) => {
            let bytes =
                read_regular_file_bounded(&desktop_path, settings.persistence().max_file_bytes())?;
            if std::str::from_utf8(&bytes).is_err() {
                return Err(BackupError::FormatError(
                    "vpn_desktop_state.tsv is not valid UTF-8".into(),
                ));
            }
            Some(bytes)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(BackupError::Io(err)),
    };

    // Collect valid peer files from `<state_dir>/peers/`.
    let mut peer_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let peers_dir = state_dir.join(bcfg.peers_subdir());
    match fs::symlink_metadata(&peers_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(BackupError::InvalidArgument(
                    "peers directory must be a real non-symlink directory".into(),
                ));
            }
            for entry_res in fs::read_dir(&peers_dir)? {
                let entry = entry_res?;
                let file_name_os = entry.file_name();
                let Some(file_name) = file_name_os.to_str() else {
                    continue;
                };
                let Some((peer_id, kind)) = parse_valid_peer_filename(file_name) else {
                    continue;
                };
                if peer_files.len() >= bcfg.max_peer_files() {
                    return Err(BackupError::InvalidArgument(
                        "peer file count exceeds backup limit".into(),
                    ));
                }
                let max_bytes = match kind {
                    PeerFileKind::Contact => PublicKey::CONTACT_SIZE,
                    PeerFileKind::Seq | PeerFileKind::Floor => bcfg.seq_floor_file_len(),
                    PeerFileKind::Meta => bcfg.max_meta_file_bytes(),
                };
                let data = read_regular_file_bounded(&entry.path(), max_bytes)?;
                validate_peer_file_contents(peer_id, kind, &data, settings)?;
                peer_files.insert(file_name.to_string(), data);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(BackupError::Io(err)),
    }

    let plaintext = encode_plaintext_payload(
        root_seed.as_array(),
        &node_id,
        desktop_state_tsv.as_deref(),
        &peer_files,
        settings,
    )?;
    let envelope = seal_envelope(&plaintext.0, passphrase.as_bytes(), settings)?;
    let armored = armor_encode(&envelope, settings);

    Ok(ExportIdentityResult {
        node_id,
        short_id,
        peer_files: peer_files.len(),
        has_desktop_state: desktop_state_tsv.is_some(),
        armored,
    })
}

/// Verifies, decrypts, and atomically restores an ASCII-armored `.ncmesh-id` backup
/// into `state_dir` (and optional `seed_dir`).
///
/// Safety invariants:
/// - Verifies HMAC-SHA-384 and validates all payload contents in memory before touching disk.
/// - Refuses to overwrite while another process holds `<state_dir>/.store.lock`.
/// - When restoring over the *same* `.crypto_seed`, keeps `max(existing, backup)` for every
///   `.seq` and `.floor` counter so anti-replay monotonicity never regresses.
/// - When restoring a *different* identity, clears stale peer files and `identity.pub` so
///   `DurableStore` re-derives `identity.pub` cleanly on next start.
pub fn import_identity_backup(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    armored_backup: &str,
    passphrase: &str,
    settings: &VpnSettings,
) -> Result<ImportIdentityResult, BackupError> {
    validate_passphrase(passphrase, settings)?;
    let bcfg = settings.identity_backup();

    // Step 1: Fully authenticate, decrypt, and validate in memory before modifying disk.
    let envelope = armor_decode(armored_backup, settings)?;
    let plaintext = open_envelope(&envelope, passphrase.as_bytes(), settings)?;
    let decoded = decode_plaintext_payload(&plaintext.0, settings)?;

    // Step 2: Prepare directories and acquire `.store.lock` so no active engine races with us.
    ensure_private_dir(state_dir, settings)?;
    let effective_seed_dir = seed_dir.unwrap_or(state_dir);
    ensure_private_dir(effective_seed_dir, settings)?;
    let peers_dir = state_dir.join(bcfg.peers_subdir());
    ensure_private_dir(&peers_dir, settings)?;

    let _lock = acquire_store_lock(state_dir, settings)?;

    // Step 3: Check whether this is the same identity already present on disk.
    let seed_path = effective_seed_dir.join(ROOT_CRYPTO_SEED_FILE);
    let same_identity = match read_root_seed(effective_seed_dir) {
        Ok(existing) => ncmesh::constant_time_eq(existing.as_slice(), decoded.root_seed.as_slice()),
        Err(BackupError::NotFound(_)) => false,
        Err(_) => false,
    };

    // Step 4: If switching identities, remove stale peer files from the old identity.
    if !same_identity {
        for entry_res in fs::read_dir(&peers_dir)? {
            let entry = entry_res?;
            let fname_os = entry.file_name();
            let Some(fname) = fname_os.to_str() else {
                continue;
            };
            if parse_valid_peer_filename(fname).is_some() && !decoded.peer_files.contains_key(fname)
            {
                let meta = fs::symlink_metadata(entry.path())?;
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    // Step 5: Write `.crypto_seed` (0600, atomic) and clear stale `identity.pub`.
    atomic_write_private_file(&seed_path, decoded.root_seed.as_slice(), settings)?;
    let identity_pub_path = state_dir.join(bcfg.identity_pub_filename());
    if let Ok(meta) = fs::symlink_metadata(&identity_pub_path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
    {
        let _ = fs::remove_file(&identity_pub_path);
    }

    // Step 6: Write peer files, preserving monotonic max(.seq/.floor) when same_identity == true.
    for (fname, (_peer_id, kind, data)) in &decoded.peer_files {
        let target_path = peers_dir.join(fname);
        if same_identity && matches!(kind, PeerFileKind::Seq | PeerFileKind::Floor) {
            let backup_val = u64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            let merged_val =
                match read_regular_file_bounded(&target_path, bcfg.seq_floor_file_len()) {
                    Ok(existing) if existing.len() == bcfg.seq_floor_file_len() => {
                        let existing_val = u64::from_be_bytes([
                            existing[0],
                            existing[1],
                            existing[2],
                            existing[3],
                            existing[4],
                            existing[5],
                            existing[6],
                            existing[7],
                        ]);
                        existing_val.max(backup_val)
                    }
                    _ => backup_val,
                };
            atomic_write_private_file(&target_path, &merged_val.to_be_bytes(), settings)?;
        } else {
            atomic_write_private_file(&target_path, data, settings)?;
        }
    }

    // Step 7: Write or clear `vpn_desktop_state.tsv`.
    let desktop_path = desktop_state_path(state_dir, settings);
    let restored_desktop_state = match &decoded.desktop_state_tsv {
        Some(tsv) => {
            atomic_write_private_file(&desktop_path, tsv, settings)?;
            true
        }
        None => {
            if !same_identity
                && let Ok(meta) = fs::symlink_metadata(&desktop_path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_file()
            {
                let _ = fs::remove_file(&desktop_path);
            }
            false
        }
    };

    let short_id = short_node_id(&decoded.node_id, settings);
    Ok(ImportIdentityResult {
        node_id: decoded.node_id,
        short_id,
        peer_files: decoded.peer_files.len(),
        restored_desktop_state,
        same_identity,
    })
}

/// Exports the raw 32-byte `.crypto_seed` file (mode `0600`, atomic) for interoperability
/// with `mesh-node`, `NormFS`, or `Station` deployments.
pub fn export_raw_seed(
    seed_dir: &Path,
    out_path: &Path,
    force: bool,
    settings: &VpnSettings,
) -> Result<RawSeedExportResult, BackupError> {
    if !force && fs::symlink_metadata(out_path).is_ok() {
        return Err(BackupError::InvalidArgument(format!(
            "destination already exists: {} (pass --force to overwrite)",
            out_path.display()
        )));
    }
    let root_seed = read_root_seed(seed_dir)?;
    let signing = SigningSeed::derive_from_root(root_seed.as_array());
    let pk = signing.public_key().map_err(|_| {
        BackupError::FormatError("failed to derive public key from .crypto_seed".into())
    })?;
    let node_id = pk.node_id();
    let short_id = short_node_id(&node_id, settings);

    atomic_write_private_file(out_path, root_seed.as_slice(), settings)?;
    Ok(RawSeedExportResult {
        node_id,
        short_id,
        out_path: out_path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncmesh::store::DurableStore;

    fn fast_settings() -> VpnSettings {
        VpnSettings::default().with_backup_kdf_iterations(128, 64)
    }

    #[test]
    fn chacha20_matches_rfc_8439_section_2_4_2_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut buf = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha20_xor_in_place(&key, &nonce, 1, &mut buf).unwrap();

        let expected: [u8; 114] = [
            0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d,
            0x69, 0x81, 0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc,
            0xfd, 0x9f, 0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59,
            0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
            0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d,
            0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d,
            0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9,
            0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
            0x87, 0x4d,
        ];
        assert_eq!(buf.as_slice(), expected.as_slice());
    }

    #[test]
    fn pbkdf2_hmac_sha384_is_deterministic_and_sensitive() {
        let a = pbkdf2_hmac_sha384(b"correct-horse-battery", b"salt-0001", 64);
        let b = pbkdf2_hmac_sha384(b"correct-horse-battery", b"salt-0001", 64);
        let c = pbkdf2_hmac_sha384(b"correct-horse-batterx", b"salt-0001", 64);
        let d = pbkdf2_hmac_sha384(b"correct-horse-battery", b"salt-0002", 64);
        assert_eq!(a.as_slice(), b.as_slice());
        assert_ne!(a.as_slice(), c.as_slice());
        assert_ne!(a.as_slice(), d.as_slice());
    }

    #[test]
    fn export_and_import_roundtrip_preserves_node_id_peers_counters_and_desktop_state() {
        let settings = fast_settings();
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();

        let (expected_id, peer_id) = {
            let store = DurableStore::open(src_dir.path()).unwrap();
            let (_, local_pk) = store.load_or_generate_identity().unwrap();
            let peer_seed = SigningSeed::generate().unwrap();
            let peer_pk = peer_seed.public_key().unwrap();
            let peer_id = peer_pk.node_id();
            store
                .save_peer(&peer_pk, Some("workstation"), &[], &[], &[])
                .unwrap();
            let seq = store.reserve_next_seq(&peer_id).unwrap();
            assert!(seq >= 1);
            store.raise_floor(&peer_id, 42).unwrap();
            (local_pk.node_id(), peer_id)
        };

        fs::write(
            src_dir.path().join("vpn_desktop_state.tsv"),
            format!("version\t1\nsetting\trelay_only\t1\npeer\t{peer_id}\tworkstation\t1\t0\n"),
        )
        .unwrap();

        let exported = export_identity_backup(
            src_dir.path(),
            None,
            "correct-horse-battery-staple",
            &settings,
        )
        .unwrap();
        assert_eq!(exported.node_id, expected_id);
        assert_eq!(exported.peer_files, 4); // .contact, .meta, .seq, .floor
        assert!(exported.has_desktop_state);
        assert!(
            exported
                .armored
                .starts_with(settings.identity_backup().armor_begin())
        );
        assert!(
            exported
                .armored
                .trim_end()
                .ends_with(settings.identity_backup().armor_end())
        );

        let imported = import_identity_backup(
            dst_dir.path(),
            None,
            &exported.armored,
            "correct-horse-battery-staple",
            &settings,
        )
        .unwrap();
        assert_eq!(imported.node_id, expected_id);
        assert_eq!(imported.peer_files, 4);
        assert!(imported.restored_desktop_state);
        assert!(!imported.same_identity);

        // Verify DurableStore opens cleanly and derives identical NodeId, peers, and floor.
        let restored_store = DurableStore::open(dst_dir.path()).unwrap();
        let (_, restored_pk) = restored_store.load_or_generate_identity().unwrap();
        assert_eq!(restored_pk.node_id(), expected_id);
        assert_eq!(restored_store.load_floor(&peer_id).unwrap(), 42);
        let saved_peers = restored_store.load_saved_peers().unwrap();
        assert_eq!(saved_peers.len(), 1);
        assert_eq!(saved_peers[0].public_key.node_id(), peer_id);
        assert_eq!(saved_peers[0].name.as_deref(), Some("workstation"));
    }

    #[test]
    fn wrong_passphrase_and_tampered_ciphertext_are_rejected() {
        let settings = fast_settings();
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        {
            let store = DurableStore::open(src_dir.path()).unwrap();
            let _ = store.load_or_generate_identity().unwrap();
        }

        let exported =
            export_identity_backup(src_dir.path(), None, "my-strong-passphrase", &settings)
                .unwrap();

        let err = import_identity_backup(
            dst_dir.path(),
            None,
            &exported.armored,
            "wrong-strong-passphrase",
            &settings,
        )
        .unwrap_err();
        assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");

        // Tamper a single byte inside the decoded envelope and re-armor.
        let mut raw = armor_decode(&exported.armored, &settings).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered_armored = armor_encode(&raw, &settings);
        let err = import_identity_backup(
            dst_dir.path(),
            None,
            &tampered_armored,
            "my-strong-passphrase",
            &settings,
        )
        .unwrap_err();
        assert!(matches!(err, BackupError::AuthFailed), "got {err:?}");
    }

    #[test]
    fn reimporting_same_identity_never_regresses_seq_or_floor() {
        let settings = fast_settings();
        let dir = tempfile::tempdir().unwrap();

        let peer_id = {
            let store = DurableStore::open(dir.path()).unwrap();
            let _ = store.load_or_generate_identity().unwrap();
            let peer_pk = SigningSeed::generate().unwrap().public_key().unwrap();
            let pid = peer_pk.node_id();
            store.save_peer(&peer_pk, None, &[], &[], &[]).unwrap();
            store.raise_floor(&pid, 10).unwrap();
            let _ = store.reserve_next_seq(&pid).unwrap();
            pid
        };

        // Snapshot older backup while floor == 10.
        let older_backup =
            export_identity_backup(dir.path(), None, "passphrase-monotonic", &settings).unwrap();

        // Advance floor to 99 locally.
        {
            let store = DurableStore::open(dir.path()).unwrap();
            store.raise_floor(&peer_id, 99).unwrap();
        }

        let res = import_identity_backup(
            dir.path(),
            None,
            &older_backup.armored,
            "passphrase-monotonic",
            &settings,
        )
        .unwrap();
        assert!(res.same_identity);

        let store = DurableStore::open(dir.path()).unwrap();
        assert_eq!(store.load_floor(&peer_id).unwrap(), 99);
    }

    #[test]
    fn import_refuses_when_store_is_actively_locked() {
        let settings = fast_settings();
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        {
            let store = DurableStore::open(src_dir.path()).unwrap();
            let _ = store.load_or_generate_identity().unwrap();
        }
        let exported =
            export_identity_backup(src_dir.path(), None, "passphrase-locked-dir", &settings)
                .unwrap();

        let _active_store = DurableStore::open(dst_dir.path()).unwrap();
        let err = import_identity_backup(
            dst_dir.path(),
            None,
            &exported.armored,
            "passphrase-locked-dir",
            &settings,
        )
        .unwrap_err();
        assert!(matches!(err, BackupError::StoreLocked(_)), "got {err:?}");
    }

    #[test]
    fn short_passphrase_is_rejected() {
        let settings = fast_settings();
        let dir = tempfile::tempdir().unwrap();
        let err = export_identity_backup(dir.path(), None, "short", &settings).unwrap_err();
        assert!(matches!(err, BackupError::InvalidArgument(_)));
    }

    #[test]
    fn export_raw_seed_writes_exact_32_bytes_and_respects_force() {
        let settings = fast_settings();
        let dir = tempfile::tempdir().unwrap();
        let expected_id = {
            let store = DurableStore::open(dir.path()).unwrap();
            let (_, pk) = store.load_or_generate_identity().unwrap();
            pk.node_id()
        };

        let out_file = dir.path().join("exported.crypto_seed");
        let summary = export_raw_seed(dir.path(), &out_file, false, &settings).unwrap();
        assert_eq!(summary.node_id, expected_id);
        let original = fs::read(dir.path().join(ROOT_CRYPTO_SEED_FILE)).unwrap();
        let copied = fs::read(&out_file).unwrap();
        assert_eq!(original, copied);
        assert_eq!(copied.len(), 32);

        // Without --force, refuses to overwrite.
        let err = export_raw_seed(dir.path(), &out_file, false, &settings).unwrap_err();
        assert!(matches!(err, BackupError::InvalidArgument(_)));

        // With --force, overwrites cleanly.
        let summary2 = export_raw_seed(dir.path(), &out_file, true, &settings).unwrap();
        assert_eq!(summary2.node_id, expected_id);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_seed_file_is_rejected() {
        let settings = fast_settings();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real_seed");
        fs::write(&target, [0x11u8; 32]).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(ROOT_CRYPTO_SEED_FILE)).unwrap();

        let err =
            export_identity_backup(dir.path(), None, "valid-passphrase", &settings).unwrap_err();
        assert!(matches!(err, BackupError::InvalidArgument(_)));
    }
}
