//! Cross-platform multi-slot hardware security key seed envelope (`.crypto_seed.hwkey`).
//!
//! Shares the exact JSON schema and AWS-LC `HMAC-SHA-384` Encrypt-then-MAC format used by
//! `ncmesh-vpn-linux` so `.crypto_seed.hwkey` files are 100% portable between Linux, FreeBSD,
//! and macOS clients.
//!
//! Zero external dependencies beyond `ncmesh`: platform USB HID / FIDO2 CTAP2 `hmac-secret`
//! and Challenge-Response transports live in each OS client (`libfido2`/sysfs on Linux,
//! native `IOKit.hid` + `CryptoKit` on macOS) and supply the raw hardware-derived secret
//! bytes to this module over Rust or C FFI.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ncmesh::store::ROOT_CRYPTO_SEED_FILE;
use ncmesh::{NodeId, SigningSeed, constant_time_eq, hmac_sha384, random_bytes};

use crate::identity_keyring::ZeroizedSeed;
use crate::json::JsonWriter;
use crate::settings::VpnSettings;

const SEED_LEN: usize = 32;
const NONCE_LEN: usize = 32;
const CHALLENGE_LEN: usize = 32;
const MAC_LEN: usize = 48;
const ENC_KEY_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-enc\0";
const MAC_KEY_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-mac\0";
const MASK_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-mask\0";
const TAG_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-tag\0";

// ============================================================================
// Secret Hygiene Helpers
// ============================================================================

pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `chunk` is valid writable memory of length <= `u32::MAX`.
        unsafe {
            ncmesh::sys::mesh_crypto_wipe(chunk.as_mut_ptr(), chunk.len() as u32);
        }
    }
}

struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

// ============================================================================
// Envelope & Slot Models
// ============================================================================

/// Supported hardware security key custody mechanism for an enrolled slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareKeyMode {
    /// Standard FIDO2 CTAP2 `hmac-secret` extension (vendor-agnostic).
    Fido2HmacSecret,
    /// HMAC-SHA1 Challenge-Response on OTP Slot 1 or Slot 2.
    ChalRespHmacSha1,
}

impl HardwareKeyMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Fido2HmacSecret => "fido2_hmac_secret",
            Self::ChalRespHmacSha1 => "chalresp_hmac_sha1",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fido2" | "fido2_hmac_secret" | "fido2-hmac-secret" | "hmac-secret" | "ctap2" => {
                Ok(Self::Fido2HmacSecret)
            }
            "chalresp" | "chalresp_hmac_sha1" | "chalresp-hmac-sha1" | "hmac-sha1" | "otp" => {
                Ok(Self::ChalRespHmacSha1)
            }
            other => Err(format!(
                "unsupported hardware key mode '{other}' (expected 'fido2' or 'chalresp')"
            )),
        }
    }
}

/// Caller-supplied metadata for sealing a new hardware key slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeySlotMeta {
    pub label: String,
    pub mode: HardwareKeyMode,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub serial: Option<String>,
    pub product: Option<String>,
    pub rp_id: Option<String>,
    pub cred_id_b64: Option<String>,
    pub pin_required: bool,
    pub chalresp_slot: Option<u8>,
    pub challenge: [u8; CHALLENGE_LEN],
}

/// One enrolled hardware key slot inside `.crypto_seed.hwkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeySlot {
    pub id: String,
    pub label: String,
    pub mode: HardwareKeyMode,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub serial: Option<String>,
    pub product: Option<String>,
    pub rp_id: Option<String>,
    pub cred_id_b64: Option<String>,
    pub pin_required: bool,
    pub chalresp_slot: Option<u8>,
    pub challenge: [u8; CHALLENGE_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: [u8; SEED_LEN],
    pub mac: [u8; MAC_LEN],
}

/// Multi-slot encrypted hardware-key seed envelope stored as `<seed_dir>/.crypto_seed.hwkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyEnvelope {
    pub version: u32,
    pub node_id: NodeId,
    pub slots: Vec<HardwareKeySlot>,
}

// ============================================================================
// Cryptographic Seed Wrapping / Unwrapping (AWS-LC HMAC-SHA-384 EtM)
// ============================================================================

fn derive_slot_keys(
    hw_secret: &[u8],
    challenge: &[u8; CHALLENGE_LEN],
) -> (ZeroizedSeed, ZeroizingBytes) {
    let mut enc_in = Vec::with_capacity(ENC_KEY_DOMAIN.len() + CHALLENGE_LEN);
    enc_in.extend_from_slice(ENC_KEY_DOMAIN);
    enc_in.extend_from_slice(challenge);
    let enc_full = hmac_sha384(hw_secret, &enc_in);
    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&enc_full[..32]);

    let mut mac_in = Vec::with_capacity(MAC_KEY_DOMAIN.len() + CHALLENGE_LEN);
    mac_in.extend_from_slice(MAC_KEY_DOMAIN);
    mac_in.extend_from_slice(challenge);
    let mac_full = hmac_sha384(hw_secret, &mac_in);

    (
        ZeroizedSeed::from_bytes(enc_key),
        ZeroizingBytes::new(mac_full.to_vec()),
    )
}

fn compute_mask(enc_key: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> ZeroizedSeed {
    let mut mask_in = Vec::with_capacity(MASK_DOMAIN.len() + NONCE_LEN);
    mask_in.extend_from_slice(MASK_DOMAIN);
    mask_in.extend_from_slice(nonce);
    let full = hmac_sha384(enc_key, &mask_in);
    let mut mask = [0u8; SEED_LEN];
    mask.copy_from_slice(&full[..SEED_LEN]);
    ZeroizedSeed::from_bytes(mask)
}

#[allow(clippy::too_many_arguments)]
fn compute_slot_mac(
    mac_key: &[u8],
    version: u32,
    node_id: &NodeId,
    slot_id: &str,
    mode: HardwareKeyMode,
    challenge: &[u8; CHALLENGE_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8; SEED_LEN],
) -> [u8; MAC_LEN] {
    let mut buf = Vec::with_capacity(
        TAG_DOMAIN.len()
            + 4
            + 48
            + slot_id.len()
            + mode.as_str().len()
            + CHALLENGE_LEN
            + NONCE_LEN
            + SEED_LEN
            + 4,
    );
    buf.extend_from_slice(TAG_DOMAIN);
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(&node_id.0);
    buf.extend_from_slice(&(slot_id.len() as u16).to_be_bytes());
    buf.extend_from_slice(slot_id.as_bytes());
    buf.extend_from_slice(&(mode.as_str().len() as u16).to_be_bytes());
    buf.extend_from_slice(mode.as_str().as_bytes());
    buf.extend_from_slice(challenge);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(ciphertext);
    hmac_sha384(mac_key, &buf)
}

fn derive_node_id(seed: &[u8; SEED_LEN]) -> Result<NodeId, String> {
    let signing = SigningSeed::derive_from_root(seed);
    let pk = signing
        .public_key()
        .map_err(|_| "failed to derive ML-DSA-65 public key from .crypto_seed".to_string())?;
    Ok(pk.node_id())
}

fn wrap_seed_for_slot(
    version: u32,
    node_id: NodeId,
    slot_id: String,
    meta: HardwareKeySlotMeta,
    hw_secret: &[u8],
    seed: &ZeroizedSeed,
) -> Result<HardwareKeySlot, String> {
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce)
        .map_err(|_| "CSPRNG failed generating hardware-key nonce".to_string())?;
    let (enc_key, mac_key) = derive_slot_keys(hw_secret, &meta.challenge);
    let mask = compute_mask(enc_key.as_bytes(), &nonce);

    let mut ciphertext = [0u8; SEED_LEN];
    for ((dst, &s), &m) in ciphertext
        .iter_mut()
        .zip(seed.as_bytes().iter())
        .zip(mask.as_bytes().iter())
    {
        *dst = s ^ m;
    }
    let mac = compute_slot_mac(
        mac_key.as_slice(),
        version,
        &node_id,
        &slot_id,
        meta.mode,
        &meta.challenge,
        &nonce,
        &ciphertext,
    );

    Ok(HardwareKeySlot {
        id: slot_id,
        label: meta.label,
        mode: meta.mode,
        vendor_id: meta.vendor_id,
        product_id: meta.product_id,
        serial: meta.serial,
        product: meta.product,
        rp_id: meta.rp_id,
        cred_id_b64: meta.cred_id_b64,
        pin_required: meta.pin_required,
        chalresp_slot: meta.chalresp_slot,
        challenge: meta.challenge,
        nonce,
        ciphertext,
        mac,
    })
}

fn unwrap_seed_from_slot(
    version: u32,
    expected_node_id: NodeId,
    slot: &HardwareKeySlot,
    hw_secret: &[u8],
) -> Result<ZeroizedSeed, String> {
    let (enc_key, mac_key) = derive_slot_keys(hw_secret, &slot.challenge);
    let expected_mac = compute_slot_mac(
        mac_key.as_slice(),
        version,
        &expected_node_id,
        &slot.id,
        slot.mode,
        &slot.challenge,
        &slot.nonce,
        &slot.ciphertext,
    );
    if !constant_time_eq(&expected_mac, &slot.mac) {
        return Err(format!(
            "hardware key slot '{}' authentication failed (wrong key or tampered envelope)",
            slot.id
        ));
    }

    let mask = compute_mask(enc_key.as_bytes(), &slot.nonce);
    let mut plain = [0u8; SEED_LEN];
    for ((dst, &c), &m) in plain
        .iter_mut()
        .zip(slot.ciphertext.iter())
        .zip(mask.as_bytes().iter())
    {
        *dst = c ^ m;
    }
    let seed = ZeroizedSeed::from_bytes(plain);
    wipe_bytes(&mut plain);

    let derived = derive_node_id(seed.as_bytes())?;
    if derived != expected_node_id {
        return Err(format!(
            "hardware key slot '{}' decrypted seed NodeId mismatch (envelope corrupted)",
            slot.id
        ));
    }
    Ok(seed)
}

// ============================================================================
// Public High-Level Operations
// ============================================================================

/// Generates a fresh 32-byte CSPRNG challenge/salt encoded as 64 lowercase hex characters.
pub fn hwkey_generate_challenge_hex() -> Result<String, String> {
    let mut challenge = [0u8; CHALLENGE_LEN];
    random_bytes(&mut challenge)
        .map_err(|_| "CSPRNG failed generating hardware-key challenge".to_string())?;
    Ok(hex_encode(&challenge))
}

/// Returns `<effective_seed_dir>/.crypto_seed.hwkey`.
pub fn hwkey_envelope_path(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    settings: &VpnSettings,
) -> PathBuf {
    seed_dir
        .unwrap_or(state_dir)
        .join(settings.hwkey().envelope_filename())
}

/// Returns `<effective_seed_dir>/.crypto_seed`.
pub fn hwkey_plaintext_seed_path(state_dir: &Path, seed_dir: Option<&Path>) -> PathBuf {
    seed_dir.unwrap_or(state_dir).join(ROOT_CRYPTO_SEED_FILE)
}

/// Inspects `<seed_dir>` for `.crypto_seed.hwkey` and `.crypto_seed`, returning a structured JSON string.
pub fn hwkey_inspect_json(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    settings: &VpnSettings,
) -> String {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let plain_path = hwkey_plaintext_seed_path(state_dir, seed_dir);
    let has_plaintext = path_exists_no_follow(&plain_path);
    let has_envelope = path_exists_no_follow(&env_path);

    if !has_envelope {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_object();
        w.field_bool("ok", true, true);
        w.field_bool("has_envelope", false, false);
        w.field_bool("has_plaintext_seed", has_plaintext, false);
        w.field_opt_str("node_id", None, false);
        w.comma();
        w.key("slots");
        w.begin_array();
        w.end_array();
        w.field_opt_str("error", None, false);
        w.end_object();
        return w.finish();
    }

    match load_envelope(&env_path, settings) {
        Ok(env) => encode_inspect_ok_json(&env, has_plaintext),
        Err(err) => encode_error_json(&err),
    }
}

/// Seals `.crypto_seed` (or generates a fresh 32-byte seed when `generate_if_missing` is true)
/// into a new `.crypto_seed.hwkey` envelope using the caller-provided hardware secret.
pub fn hwkey_enroll_json(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_meta_json: &str,
    hw_secret: &[u8],
    generate_if_missing: bool,
    keep_plaintext: bool,
    settings: &VpnSettings,
) -> String {
    match hwkey_enroll_inner(
        state_dir,
        seed_dir,
        slot_meta_json,
        hw_secret,
        generate_if_missing,
        keep_plaintext,
        settings,
    ) {
        Ok(env) => encode_inspect_ok_json(
            &env,
            path_exists_no_follow(&hwkey_plaintext_seed_path(state_dir, seed_dir)),
        ),
        Err(err) => encode_error_json(&err),
    }
}

fn hwkey_enroll_inner(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_meta_json: &str,
    hw_secret: &[u8],
    generate_if_missing: bool,
    keep_plaintext: bool,
    settings: &VpnSettings,
) -> Result<HardwareKeyEnvelope, String> {
    validate_secret_len(hw_secret, settings)?;
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    if path_exists_no_follow(&env_path) {
        return Err(format!(
            "hardware key envelope already exists at '{}' (use add_slot to enroll a backup key)",
            env_path.display()
        ));
    }

    let meta = parse_slot_meta_json(slot_meta_json, settings)?;
    let plain_path = hwkey_plaintext_seed_path(state_dir, seed_dir);
    let seed = if path_exists_no_follow(&plain_path) {
        read_plaintext_seed(&plain_path, OpenOptions::new().read(true))?.0
    } else if generate_if_missing {
        let mut raw = [0u8; SEED_LEN];
        random_bytes(&mut raw).map_err(|_| "CSPRNG failed generating .crypto_seed".to_string())?;
        let s = ZeroizedSeed::from_bytes(raw);
        wipe_bytes(&mut raw);
        s
    } else {
        return Err(format!(
            "no existing plaintext seed at '{}' (enable generate_if_missing to create a new identity)",
            plain_path.display()
        ));
    };

    let node_id = derive_node_id(seed.as_bytes())?;
    let version = settings.hwkey().envelope_version();
    let slot = wrap_seed_for_slot(
        version,
        node_id,
        "key-1".to_string(),
        meta,
        hw_secret,
        &seed,
    )?;
    let envelope = HardwareKeyEnvelope {
        version,
        node_id,
        slots: vec![slot],
    };
    save_envelope(&env_path, &envelope, settings)?;

    if !keep_plaintext && path_exists_no_follow(&plain_path) {
        secure_wipe_and_remove_file(&plain_path)?;
    }
    Ok(envelope)
}

/// Unwraps `.crypto_seed.hwkey` with an enrolled slot and appends a backup hardware key slot.
#[allow(clippy::too_many_arguments)]
pub fn hwkey_add_slot_json(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    unlock_slot_selector: &str,
    unlock_secret: &[u8],
    new_slot_meta_json: &str,
    new_secret: &[u8],
    settings: &VpnSettings,
) -> String {
    match hwkey_add_slot_inner(
        state_dir,
        seed_dir,
        unlock_slot_selector,
        unlock_secret,
        new_slot_meta_json,
        new_secret,
        settings,
    ) {
        Ok(env) => encode_inspect_ok_json(
            &env,
            path_exists_no_follow(&hwkey_plaintext_seed_path(state_dir, seed_dir)),
        ),
        Err(err) => encode_error_json(&err),
    }
}

fn hwkey_add_slot_inner(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    unlock_slot_selector: &str,
    unlock_secret: &[u8],
    new_slot_meta_json: &str,
    new_secret: &[u8],
    settings: &VpnSettings,
) -> Result<HardwareKeyEnvelope, String> {
    validate_secret_len(unlock_secret, settings)?;
    validate_secret_len(new_secret, settings)?;

    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let mut env = load_envelope(&env_path, settings)?;
    if env.slots.len() >= settings.hwkey().max_slots() {
        return Err(format!(
            "cannot add another hardware key: envelope already holds maximum {} slots",
            settings.hwkey().max_slots()
        ));
    }

    let unlock_slot = find_slot(&env, unlock_slot_selector)?;
    let seed = unwrap_seed_from_slot(env.version, env.node_id, unlock_slot, unlock_secret)?;

    let meta = parse_slot_meta_json(new_slot_meta_json, settings)?;
    let slot_id = next_slot_id(slot_names(&env), &meta.label)?;
    let new_slot = wrap_seed_for_slot(env.version, env.node_id, slot_id, meta, new_secret, &seed)?;
    env.slots.push(new_slot);
    save_envelope(&env_path, &env, settings)?;
    Ok(env)
}

/// Verifies that an enrolled slot + hardware secret authenticates `.crypto_seed.hwkey` cleanly.
pub fn hwkey_verify_json(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    hw_secret: &[u8],
    settings: &VpnSettings,
) -> String {
    match hwkey_unwrap_seed_inner(
        state_dir,
        seed_dir,
        slot_selector,
        hw_secret,
        false,
        settings,
    ) {
        Ok((env, slot_id, _seed)) => {
            let mut w = JsonWriter::with_capacity(256);
            w.begin_object();
            w.field_bool("ok", true, true);
            w.field_str("node_id", &env.node_id.to_string(), false);
            w.field_str("slot_id", &slot_id, false);
            w.field_opt_str("error", None, false);
            w.end_object();
            w.finish()
        }
        Err(err) => encode_error_json(&err),
    }
}

/// Unwraps the 32-byte `.crypto_seed` from `.crypto_seed.hwkey` for live session use.
/// Refuses if a plaintext `.crypto_seed` coexists on disk alongside `.crypto_seed.hwkey`.
pub fn hwkey_unwrap_seed(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    hw_secret: &[u8],
    settings: &VpnSettings,
) -> Result<ZeroizedSeed, String> {
    let (_, _, seed) = hwkey_unwrap_seed_inner(
        state_dir,
        seed_dir,
        slot_selector,
        hw_secret,
        true,
        settings,
    )?;
    Ok(seed)
}

fn hwkey_unwrap_seed_inner(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    hw_secret: &[u8],
    reject_coexisting_plaintext: bool,
    settings: &VpnSettings,
) -> Result<(HardwareKeyEnvelope, String, ZeroizedSeed), String> {
    validate_secret_len(hw_secret, settings)?;
    let plain_path = hwkey_plaintext_seed_path(state_dir, seed_dir);
    if reject_coexisting_plaintext && path_exists_no_follow(&plain_path) {
        return Err(format!(
            "refusing hardware-key unlock while plaintext '{}' coexists on disk; remove plaintext seed or unseal explicitly",
            plain_path.display()
        ));
    }
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let env = load_envelope(&env_path, settings)?;
    let slot = find_slot(&env, slot_selector)?;
    let slot_id = slot.id.clone();
    let seed = unwrap_seed_from_slot(env.version, env.node_id, slot, hw_secret)?;
    Ok((env, slot_id, seed))
}

/// Removes an enrolled slot by ID or label. Refuses removing the last remaining slot.
pub fn hwkey_remove_slot_json(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    settings: &VpnSettings,
) -> String {
    match hwkey_remove_slot_inner(state_dir, seed_dir, slot_selector, settings) {
        Ok(env) => encode_inspect_ok_json(
            &env,
            path_exists_no_follow(&hwkey_plaintext_seed_path(state_dir, seed_dir)),
        ),
        Err(err) => encode_error_json(&err),
    }
}

fn hwkey_remove_slot_inner(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    settings: &VpnSettings,
) -> Result<HardwareKeyEnvelope, String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let mut env = load_envelope(&env_path, settings)?;
    let idx = resolve_slot_index(slot_names(&env), slot_selector)?;
    if env.slots.len() <= 1 {
        return Err(
            "refusing to remove the last remaining hardware key slot (use unseal or add a backup key first)"
                .to_string(),
        );
    }
    env.slots.remove(idx);
    save_envelope(&env_path, &env, settings)?;
    Ok(env)
}

/// Unwraps `.crypto_seed.hwkey` back to a `0600` `.crypto_seed` file on disk and removes
/// `.crypto_seed.hwkey` unless `keep_sealed` is true.
pub fn hwkey_unseal_json(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    hw_secret: &[u8],
    keep_sealed: bool,
    settings: &VpnSettings,
) -> String {
    match hwkey_unseal_inner(
        state_dir,
        seed_dir,
        slot_selector,
        hw_secret,
        keep_sealed,
        settings,
    ) {
        Ok(node_id) => {
            let mut w = JsonWriter::with_capacity(192);
            w.begin_object();
            w.field_bool("ok", true, true);
            w.field_str("node_id", &node_id.to_string(), false);
            w.field_bool("kept_sealed", keep_sealed, false);
            w.field_opt_str("error", None, false);
            w.end_object();
            w.finish()
        }
        Err(err) => encode_error_json(&err),
    }
}

fn hwkey_unseal_inner(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    slot_selector: &str,
    hw_secret: &[u8],
    keep_sealed: bool,
    settings: &VpnSettings,
) -> Result<NodeId, String> {
    let (env, _, seed) = hwkey_unwrap_seed_inner(
        state_dir,
        seed_dir,
        slot_selector,
        hw_secret,
        false,
        settings,
    )?;
    let plain_path = hwkey_plaintext_seed_path(state_dir, seed_dir);
    restore_unsealed_seed(
        &plain_path,
        seed.as_bytes(),
        settings.hwkey().envelope_file_mode(),
        settings.hwkey().seed_dir_mode(),
    )?;
    if !keep_sealed {
        let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
        fs::remove_file(&env_path).map_err(|err| {
            format!(
                "restored .crypto_seed but failed to remove '{}': {err}",
                env_path.display()
            )
        })?;
    }
    Ok(env.node_id)
}

// ============================================================================
// Envelope Persistence & JSON Encoding
// ============================================================================

pub fn load_envelope(path: &Path, settings: &VpnSettings) -> Result<HardwareKeyEnvelope, String> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            format!("hardware key envelope not found at '{}'", path.display())
        } else {
            format!(
                "failed to stat hardware key envelope '{}': {err}",
                path.display()
            )
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular hardware key envelope '{}'",
            path.display()
        ));
    }
    let max_bytes = settings.hwkey().max_envelope_bytes();
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "hardware key envelope '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    let mut raw = Vec::new();
    File::open(path)
        .map_err(|err| format!("failed to open '{}': {err}", path.display()))?
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "hardware key envelope '{}' grew past {max_bytes} bytes",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| format!("non-UTF-8 hardware key envelope '{}'", path.display()))?;
    let val = parse_json(text, settings.hwkey().max_json_depth())?;
    parse_envelope_value(&val, settings)
}

pub fn save_envelope(
    path: &Path,
    envelope: &HardwareKeyEnvelope,
    settings: &VpnSettings,
) -> Result<(), String> {
    if envelope.slots.is_empty() {
        return Err("cannot save hardware key envelope with zero enrolled slots".to_string());
    }
    if envelope.slots.len() > settings.hwkey().max_slots() {
        return Err(format!(
            "hardware key envelope exceeds maximum slot cap of {}",
            settings.hwkey().max_slots()
        ));
    }
    let payload = serialize_envelope_json(envelope);
    if payload.len() > settings.hwkey().max_envelope_bytes() {
        return Err("serialized hardware key envelope exceeds maximum allowed size".to_string());
    }
    atomic_write_0600(
        path,
        payload.as_bytes(),
        settings.hwkey().envelope_file_mode(),
        settings.hwkey().seed_dir_mode(),
        |tmp, dest| fs::rename(tmp, dest),
    )
}

fn serialize_envelope_json(env: &HardwareKeyEnvelope) -> String {
    let mut w = JsonWriter::with_capacity(512 + env.slots.len() * 512);
    w.begin_object();
    w.field_u64("version", u64::from(env.version), true);
    w.field_str("node_id", &env.node_id.to_string(), false);
    w.comma();
    w.key("slots");
    w.begin_array();
    for (idx, s) in env.slots.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_str("id", &s.id, true);
        w.field_str("label", &s.label, false);
        w.field_str("mode", s.mode.as_str(), false);
        w.field_opt_str("vendor_id", s.vendor_id.as_deref(), false);
        w.field_opt_str("product_id", s.product_id.as_deref(), false);
        w.field_opt_str("serial", s.serial.as_deref(), false);
        w.field_opt_str("product", s.product.as_deref(), false);
        w.field_opt_str("rp_id", s.rp_id.as_deref(), false);
        w.field_opt_str("cred_id_b64", s.cred_id_b64.as_deref(), false);
        w.field_bool("pin_required", s.pin_required, false);
        w.field_opt_u64("chalresp_slot", s.chalresp_slot.map(u64::from), false);
        w.field_str("challenge_hex", &hex_encode(&s.challenge), false);
        w.field_str("nonce_hex", &hex_encode(&s.nonce), false);
        w.field_str("ciphertext_hex", &hex_encode(&s.ciphertext), false);
        w.field_str("mac_hex", &hex_encode(&s.mac), false);
        w.end_object();
    }
    w.end_array();
    w.end_object();
    w.finish()
}

fn encode_inspect_ok_json(env: &HardwareKeyEnvelope, has_plaintext: bool) -> String {
    let mut w = JsonWriter::with_capacity(512 + env.slots.len() * 384);
    w.begin_object();
    w.field_bool("ok", true, true);
    w.field_bool("has_envelope", true, false);
    w.field_bool("has_plaintext_seed", has_plaintext, false);
    w.field_str("node_id", &env.node_id.to_string(), false);
    w.comma();
    w.key("slots");
    w.begin_array();
    for (idx, s) in env.slots.iter().enumerate() {
        if idx > 0 {
            w.comma();
        }
        w.begin_object();
        w.field_str("id", &s.id, true);
        w.field_str("label", &s.label, false);
        w.field_str("mode", s.mode.as_str(), false);
        w.field_opt_str("vendor_id", s.vendor_id.as_deref(), false);
        w.field_opt_str("product_id", s.product_id.as_deref(), false);
        w.field_opt_str("serial", s.serial.as_deref(), false);
        w.field_opt_str("product", s.product.as_deref(), false);
        w.field_opt_str("rp_id", s.rp_id.as_deref(), false);
        w.field_opt_str("cred_id_b64", s.cred_id_b64.as_deref(), false);
        w.field_bool("pin_required", s.pin_required, false);
        w.field_opt_u64("chalresp_slot", s.chalresp_slot.map(u64::from), false);
        w.field_str("challenge_hex", &hex_encode(&s.challenge), false);
        w.end_object();
    }
    w.end_array();
    w.field_opt_str("error", None, false);
    w.end_object();
    w.finish()
}

pub(crate) fn encode_error_json(msg: &str) -> String {
    let mut w = JsonWriter::with_capacity(msg.len() + 64);
    w.begin_object();
    w.field_bool("ok", false, true);
    w.field_str("error", msg, false);
    w.end_object();
    w.finish()
}

// ============================================================================
// Validation & Slot Helpers
// ============================================================================

fn validate_secret_len(secret: &[u8], settings: &VpnSettings) -> Result<(), String> {
    let cfg = settings.hwkey();
    if secret.len() < cfg.min_secret_len() || secret.len() > cfg.max_secret_len() {
        return Err(format!(
            "hardware key secret length {} out of bounds ({}..={})",
            secret.len(),
            cfg.min_secret_len(),
            cfg.max_secret_len()
        ));
    }
    Ok(())
}

fn slot_names(env: &HardwareKeyEnvelope) -> impl ExactSizeIterator<Item = (&str, &str)> + Clone {
    env.slots.iter().map(|s| (s.id.as_str(), s.label.as_str()))
}

fn find_slot<'a>(
    env: &'a HardwareKeyEnvelope,
    selector: &str,
) -> Result<&'a HardwareKeySlot, String> {
    let index = resolve_slot_index(slot_names(env), selector)?;
    Ok(&env.slots[index])
}

/// Exact IDs are authoritative, including in older envelopes where a label
/// can shadow another slot's ID. Never guess between ambiguous labels.
pub fn resolve_slot_index<'a>(
    slots: impl Iterator<Item = (&'a str, &'a str)> + Clone,
    selector: &str,
) -> Result<usize, String> {
    let needle = selector.trim();
    let by_id = slots.clone().any(|(id, _)| id == needle);
    let mut matches = slots.enumerate().filter(|(_, (id, label))| {
        if by_id {
            *id == needle
        } else {
            label.eq_ignore_ascii_case(needle)
        }
    });
    let (index, _) = matches
        .next()
        .ok_or_else(|| format!("hardware key slot '{needle}' not found"))?;
    if matches.next().is_some() {
        return Err(format!("ambiguous hardware key slot '{needle}'"));
    }
    Ok(index)
}

fn sanitize_label(raw: &str, settings: &VpnSettings) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("hardware key label cannot be empty".to_string());
    }
    if trimmed.len() > settings.hwkey().max_label_len() {
        return Err(format!(
            "hardware key label exceeds {} characters",
            settings.hwkey().max_label_len()
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' '))
    {
        return Err(
            "hardware key label may contain only ASCII letters, digits, spaces, '-', '_', and '.'"
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Allocate an ID without shadowing another slot's ID or label.
pub fn next_slot_id<'a>(
    slots: impl ExactSizeIterator<Item = (&'a str, &'a str)> + Clone,
    new_label: &str,
) -> Result<String, String> {
    let taken = |name: &str| {
        slots
            .clone()
            .any(|(id, label)| id.eq_ignore_ascii_case(name) || label.eq_ignore_ascii_case(name))
    };
    if taken(new_label) {
        return Err(format!(
            "hardware key slot ID or label '{new_label}' already exists"
        ));
    }
    // Each existing slot can reserve at most two names.
    (1..=2 * slots.len() + 1)
        .map(|n| format!("key-{n}"))
        .find(|id| !taken(id))
        .ok_or_else(|| "no available hardware key slot ID".to_string())
}

fn parse_slot_meta_json(raw: &str, settings: &VpnSettings) -> Result<HardwareKeySlotMeta, String> {
    if raw.len() > settings.hwkey().max_slot_meta_json_bytes() {
        return Err("hardware key slot metadata JSON exceeds maximum allowed size".to_string());
    }
    let val = parse_json(raw, settings.hwkey().max_json_depth())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "slot metadata must be a JSON object".to_string())?;
    let label = sanitize_label(req_str(obj, "label")?, settings)?;
    let mode = HardwareKeyMode::parse(req_str(obj, "mode")?)?;
    let vendor_id = opt_trimmed_str(obj, "vendor_id");
    let product_id = opt_trimmed_str(obj, "product_id");
    let serial = opt_trimmed_str(obj, "serial");
    let product = opt_trimmed_str(obj, "product");
    let rp_id = opt_trimmed_str(obj, "rp_id");
    let cred_id_b64 = opt_trimmed_str(obj, "cred_id_b64");
    let pin_required = opt_bool(obj, "pin_required").unwrap_or(false);
    let chalresp_slot = parse_chalresp_slot(obj)?;
    let challenge = decode_fixed_hex::<CHALLENGE_LEN>(req_str(obj, "challenge_hex")?)?;

    match mode {
        HardwareKeyMode::Fido2HmacSecret => {
            if rp_id.is_none() || cred_id_b64.is_none() {
                return Err("FIDO2 slot metadata requires 'rp_id' and 'cred_id_b64'".to_string());
            }
        }
        HardwareKeyMode::ChalRespHmacSha1 => {
            if !matches!(chalresp_slot, Some(1 | 2)) {
                return Err(
                    "challenge-response slot metadata requires 'chalresp_slot' 1 or 2".to_string(),
                );
            }
        }
    }

    Ok(HardwareKeySlotMeta {
        label,
        mode,
        vendor_id,
        product_id,
        serial,
        product,
        rp_id,
        cred_id_b64,
        pin_required,
        chalresp_slot,
        challenge,
    })
}

fn parse_envelope_value(
    val: &JsonValue,
    settings: &VpnSettings,
) -> Result<HardwareKeyEnvelope, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "hardware key envelope root must be a JSON object".to_string())?;
    let version = u32::try_from(req_u64(obj, "version")?)
        .map_err(|_| "hardware key envelope version out of range".to_string())?;
    if version != settings.hwkey().envelope_version() {
        return Err(format!(
            "unsupported hardware key envelope version {version} (expected {})",
            settings.hwkey().envelope_version()
        ));
    }
    let node_id = parse_node_id_hex(req_str(obj, "node_id")?)?;
    let slots_arr = obj
        .get("slots")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "hardware key envelope missing 'slots' array".to_string())?;
    if slots_arr.is_empty() {
        return Err("hardware key envelope has zero slots".to_string());
    }
    if slots_arr.len() > settings.hwkey().max_slots() {
        return Err(format!(
            "hardware key envelope exceeds maximum {} slots",
            settings.hwkey().max_slots()
        ));
    }

    let mut slots = Vec::with_capacity(slots_arr.len());
    for (idx, item) in slots_arr.iter().enumerate() {
        let so = item
            .as_object()
            .ok_or_else(|| format!("envelope slot[{idx}] must be an object"))?;
        let id = req_str(so, "id")?.trim().to_string();
        if id.is_empty() {
            return Err(format!("envelope slot[{idx}] has empty 'id'"));
        }
        if slots.iter().any(|s: &HardwareKeySlot| s.id == id) {
            return Err(format!("duplicate hardware key slot id '{id}'"));
        }
        let label = sanitize_label(req_str(so, "label")?, settings)?;
        let mode = HardwareKeyMode::parse(req_str(so, "mode")?)?;
        let vendor_id = opt_trimmed_str(so, "vendor_id");
        let product_id = opt_trimmed_str(so, "product_id");
        let serial = opt_trimmed_str(so, "serial");
        let product = opt_trimmed_str(so, "product");
        let rp_id = opt_trimmed_str(so, "rp_id");
        let cred_id_b64 = opt_trimmed_str(so, "cred_id_b64");
        let pin_required = opt_bool(so, "pin_required").unwrap_or(false);
        let chalresp_slot = parse_chalresp_slot(so)?;
        let challenge = decode_fixed_hex::<CHALLENGE_LEN>(req_str(so, "challenge_hex")?)?;
        let nonce = decode_fixed_hex::<NONCE_LEN>(req_str(so, "nonce_hex")?)?;
        let ciphertext = decode_fixed_hex::<SEED_LEN>(req_str(so, "ciphertext_hex")?)?;
        let mac = decode_fixed_hex::<MAC_LEN>(req_str(so, "mac_hex")?)?;

        match mode {
            HardwareKeyMode::Fido2HmacSecret => {
                if rp_id.is_none() || cred_id_b64.is_none() {
                    return Err(format!(
                        "FIDO2 slot '{id}' missing required 'rp_id' or 'cred_id_b64'"
                    ));
                }
            }
            HardwareKeyMode::ChalRespHmacSha1 => {
                if !matches!(chalresp_slot, Some(1 | 2)) {
                    return Err(format!(
                        "challenge-response slot '{id}' must specify chalresp_slot 1 or 2"
                    ));
                }
            }
        }

        slots.push(HardwareKeySlot {
            id,
            label,
            mode,
            vendor_id,
            product_id,
            serial,
            product,
            rp_id,
            cred_id_b64,
            pin_required,
            chalresp_slot,
            challenge,
            nonce,
            ciphertext,
            mac,
        });
    }

    Ok(HardwareKeyEnvelope {
        version,
        node_id,
        slots,
    })
}

// ============================================================================
// Crash-Atomic File & Seed Helpers
// ============================================================================

fn path_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Restore a verified seed without replacing another identity. A matching seed
/// can remain after an earlier unseal with keep_sealed or interrupted cleanup.
pub fn restore_unsealed_seed(
    path: &Path,
    seed: &[u8; SEED_LEN],
    file_mode: u32,
    dir_mode: u32,
) -> Result<(), String> {
    if path_exists_no_follow(path) {
        let (existing, file) =
            read_plaintext_seed(path, OpenOptions::new().read(true).write(true))?;
        if !constant_time_eq(existing.as_bytes(), seed) {
            return Err(format!(
                "refusing to overwrite a different seed at '{}'",
                path.display()
            ));
        }
        // A previous attempt may have stopped before syncing the directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(file_mode))
                .map_err(|err| format!("failed to secure '{}': {err}", path.display()))?;
        }
        file.sync_all()
            .map_err(|err| format!("failed to sync '{}': {err}", path.display()))?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            sync_directory(parent)?;
        }
        return Ok(());
    }

    // A second writer may create the seed while we stage it. Linking the
    // synced file publishes it only if the destination is still absent.
    atomic_write_0600(path, seed, file_mode, dir_mode, |tmp, dest| {
        fs::hard_link(tmp, dest)?;
        fs::remove_file(tmp)
    })
}

fn atomic_write_0600(
    path: &Path,
    data: &[u8],
    file_mode: u32,
    dir_mode: u32,
    publish: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("path '{}' has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create directory '{}': {err}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(dir_mode));
    }
    #[cfg(not(unix))]
    let _ = dir_mode;

    let mut suffix = [0u8; 8];
    random_bytes(&mut suffix).map_err(|_| "CSPRNG failed creating temp filename".to_string())?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("hwkey");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", hex_encode(&suffix)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(file_mode);
    }
    #[cfg(not(unix))]
    let _ = file_mode;

    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| format!("failed to create temp file '{}': {err}", tmp_path.display()))?;
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write '{}': {err}", tmp_path.display()));
    }
    drop(file);

    if let Err(err) = publish(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to publish '{}' atomically: {err}",
            path.display()
        ));
    }
    #[cfg(unix)]
    sync_directory(parent)?;
    Ok(())
}

#[cfg(unix)]
fn sync_directory(parent: &Path) -> Result<(), String> {
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|err| format!("failed to sync directory '{}': {err}", parent.display()))
}

fn read_plaintext_seed(path: &Path, options: &OpenOptions) -> Result<(ZeroizedSeed, File), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat '{}': {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular seed '{}'",
            path.display()
        ));
    }
    if meta.len() != SEED_LEN as u64 {
        return Err(format!(
            "invalid .crypto_seed length {} at '{}' (expected {SEED_LEN})",
            meta.len(),
            path.display()
        ));
    }
    let mut buf = [0u8; SEED_LEN];
    let mut f = options
        .open(path)
        .map_err(|err| format!("failed to open '{}': {err}", path.display()))?;
    f.read_exact(&mut buf)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    let seed = ZeroizedSeed::from_bytes(buf);
    wipe_bytes(&mut buf);
    Ok((seed, f))
}

fn secure_wipe_and_remove_file(path: &Path) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed to stat '{}': {err}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to wipe symlink '{}'", path.display()));
    }
    if meta.file_type().is_file() {
        let len = meta.len().min(64 * 1024) as usize;
        if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; len.max(SEED_LEN)];
            let _ = f.seek(SeekFrom::Start(0));
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    fs::remove_file(path).map_err(|err| {
        format!(
            "failed to remove plaintext seed '{}': {err}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

// ============================================================================
// Hex & Minimal Bounded RFC 8259 JSON Parser (Zero External Dependencies)
// ============================================================================

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    let clean = raw.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_string());
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let bytes = hex_decode(raw)?;
    if bytes.len() != N {
        return Err(format!("expected {N} hex bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_node_id_hex(raw: &str) -> Result<NodeId, String> {
    let bytes = decode_fixed_hex::<48>(raw)?;
    Ok(NodeId(bytes))
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            _ => None,
        }
    }
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn opt_trimmed_str(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn opt_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<bool> {
    obj.get(key).and_then(JsonValue::as_bool)
}

fn parse_chalresp_slot(obj: &BTreeMap<String, JsonValue>) -> Result<Option<u8>, String> {
    opt_u64(obj, "chalresp_slot")
        .map(u8::try_from)
        .transpose()
        .map_err(|_| "chalresp_slot out of range".to_string())
}

fn opt_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<u64> {
    obj.get(key).and_then(JsonValue::as_u64)
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, String> {
    opt_u64(obj, key).ok_or_else(|| format!("missing or non-integer field '{key}'"))
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

fn parse_json(input: &str, max_depth: usize) -> Result<JsonValue, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        max_depth,
    };
    p.skip_ws();
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after JSON value".to_string());
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > self.max_depth {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.consume_lit(b"true").map(|()| JsonValue::Bool(true)),
            Some(b'f') => self.consume_lit(b"false").map(|()| JsonValue::Bool(false)),
            Some(b'n') => self.consume_lit(b"null").map(|()| JsonValue::Null),
            Some(b'0'..=b'9') => self.parse_u64().map(JsonValue::U64),
            Some(ch) => Err(format!("unexpected JSON token '{}'", ch as char)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn consume_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 integer".to_string())?;
        s.parse::<u64>()
            .map_err(|_| format!("invalid integer '{s}'"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated JSON escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid \\u escape".to_string())?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid hex in \\u escape".to_string())?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                "invalid unicode scalar in \\u escape".to_string()
                            })?;
                            out.push(ch);
                        }
                        _ => return Err("unsupported JSON escape sequence".to_string()),
                    }
                }
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".to_string());
                }
                _ => {
                    // Rewind 1 byte and decode full UTF-8 character safely.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unexpected EOF in JSON string".to_string())?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unseal_preserves_a_different_seed_and_allows_retry_with_matching_seed() {
        let dir = tempfile::tempdir().unwrap();
        let settings = VpnSettings::default();
        let plain = hwkey_plaintext_seed_path(dir.path(), None);
        let sealed = hwkey_envelope_path(dir.path(), None, &settings);
        let meta = format!(
            r#"{{"label":"primary","mode":"chalresp","chalresp_slot":2,"challenge_hex":"{}"}}"#,
            hwkey_generate_challenge_hex().unwrap()
        );
        let secret = [0x33; 20];
        fs::write(&plain, [1; SEED_LEN]).unwrap();
        hwkey_enroll_inner(dir.path(), None, &meta, &secret, false, false, &settings).unwrap();
        let original = fs::read(&sealed).unwrap();
        let unseal = |keep| hwkey_unseal_inner(dir.path(), None, "key-1", &secret, keep, &settings);

        fs::write(&plain, [2; SEED_LEN]).unwrap();
        assert!(unseal(false).is_err());
        assert_eq!(fs::read(&plain).unwrap(), [2; SEED_LEN]);
        assert_eq!(fs::read(&sealed).unwrap(), original);

        fs::remove_file(&plain).unwrap();
        unseal(true).unwrap();
        assert!(sealed.exists());
        unseal(false).unwrap();
        assert_eq!(fs::read(&plain).unwrap(), [1; SEED_LEN]);
        assert!(!sealed.exists());
    }

    #[test]
    fn multi_slot_enroll_add_verify_unwrap_remove_and_unseal_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let settings = VpnSettings::default();

        // Initial inspect on empty directory.
        let empty = hwkey_inspect_json(dir.path(), None, &settings);
        assert!(empty.contains("\"ok\":true"));
        assert!(empty.contains("\"has_envelope\":false"));

        // Enroll primary FIDO2 slot (generates a new seed).
        let ch1 = hwkey_generate_challenge_hex().unwrap();
        assert_eq!(ch1.len(), 64);
        let meta1 = format!(
            "{{\"label\":\"mac-yubikey\",\"mode\":\"fido2\",\"vendor_id\":\"1050\",\"product_id\":\"0406\",\"product\":\"YubiKey FIDO+CCID\",\"rp_id\":\"ncmesh.hwkey\",\"cred_id_b64\":\"Y3JlZC0x\",\"pin_required\":false,\"challenge_hex\":\"{ch1}\"}}"
        );
        let secret1 = [0x11u8; 32];
        let enroll_res =
            hwkey_enroll_json(dir.path(), None, &meta1, &secret1, true, false, &settings);
        assert!(enroll_res.contains("\"ok\":true"), "{enroll_res}");
        assert!(enroll_res.contains("\"has_plaintext_seed\":false"));
        assert!(!hwkey_plaintext_seed_path(dir.path(), None).exists());

        // Unwrap via primary slot.
        let seed1 = hwkey_unwrap_seed(dir.path(), None, "key-1", &secret1, &settings).unwrap();

        // Wrong secret must fail authentication.
        let wrong_secret = [0x22u8; 32];
        assert!(hwkey_unwrap_seed(dir.path(), None, "key-1", &wrong_secret, &settings).is_err());

        // Add backup ChalResp slot.
        let ch2 = hwkey_generate_challenge_hex().unwrap();
        let meta2 = format!(
            "{{\"label\":\"backup-otp\",\"mode\":\"chalresp\",\"vendor_id\":\"1050\",\"product_id\":\"0407\",\"serial\":\"99887766\",\"chalresp_slot\":2,\"challenge_hex\":\"{ch2}\"}}"
        );
        let secret2 = [0x33u8; 20];
        let add_res = hwkey_add_slot_json(
            dir.path(),
            None,
            "mac-yubikey",
            &secret1,
            &meta2,
            &secret2,
            &settings,
        );
        assert!(add_res.contains("\"ok\":true"), "{add_res}");
        assert!(add_res.contains("\"key-2\""));

        // Both slots unwrap the exact same 32-byte seed.
        let seed2 = hwkey_unwrap_seed(dir.path(), None, "backup-otp", &secret2, &settings).unwrap();
        assert_eq!(seed1.as_bytes(), seed2.as_bytes());

        // Verify works on backup slot.
        let ver_res = hwkey_verify_json(dir.path(), None, "key-2", &secret2, &settings);
        assert!(ver_res.contains("\"ok\":true"), "{ver_res}");

        // Coexisting plaintext seed blocks unlock.
        fs::write(
            hwkey_plaintext_seed_path(dir.path(), None),
            seed1.as_bytes(),
        )
        .unwrap();
        assert!(hwkey_unwrap_seed(dir.path(), None, "key-1", &secret1, &settings).is_err());
        fs::remove_file(hwkey_plaintext_seed_path(dir.path(), None)).unwrap();

        // Remove primary slot succeeds; removing last remaining slot fails.
        let rem1 = hwkey_remove_slot_json(dir.path(), None, "mac-yubikey", &settings);
        assert!(rem1.contains("\"ok\":true"), "{rem1}");
        let rem_last = hwkey_remove_slot_json(dir.path(), None, "backup-otp", &settings);
        assert!(rem_last.contains("\"ok\":false"), "{rem_last}");

        // Unseal restores exact plaintext .crypto_seed and removes .crypto_seed.hwkey.
        let unseal = hwkey_unseal_json(dir.path(), None, "backup-otp", &secret2, false, &settings);
        assert!(unseal.contains("\"ok\":true"), "{unseal}");
        assert!(!hwkey_envelope_path(dir.path(), None, &settings).exists());
        let restored = fs::read(hwkey_plaintext_seed_path(dir.path(), None)).unwrap();
        assert_eq!(restored.as_slice(), seed1.as_bytes());
    }

    #[test]
    fn legacy_duplicate_labels_require_an_explicit_id() {
        let slots = [("key-1", "Backup"), ("key-2", "backup")];
        assert!(resolve_slot_index(slots.into_iter(), "backup").is_err());
        assert_eq!(resolve_slot_index(slots.into_iter(), "key-2").unwrap(), 1);
        assert!(next_slot_id(slots.into_iter(), "BACKUP").is_err());
    }
}
