//! Single-Master-Key Multi-Identity Keyring (`IdentityRegistry`).
//!
//! Security & architecture invariants:
//! - One 32-byte master seed (`<root>/.crypto_seed`) is the ONLY root secret stored in
//!   the OS Keychain or master seed file.
//! - Primary `"default"` identity maps directly to `<root>` + `<root>/.crypto_seed`
//!   (100% backward compatible with existing `NodeId`, peers, and desktop state).
//! - Local child identities derive deterministic 32-byte root seeds via
//!   `HMAC-SHA-384(master_seed, "ncmesh/local-identity/v1|" || id || "|" || generation_be)[0..32]`
//!   using `ncmesh::hmac_sha384_into`, wiping all intermediates via `mesh_crypto_wipe`.
//! - External `.ncmesh-id` backups imported into named identity slots are wrapped at rest
//!   in `<root>/identities/<id>/.wrapped_seed` using an AEAD key derived from the SAME
//!   master seed (`HMAC-SHA-384(master_seed, "ncmesh/identity-wrap/v1")`, ChaCha20 +
//!   Encrypt-then-MAC HMAC-SHA-384 bound to the slot `id`) so ZERO additional OS Keychain
//!   entries are ever created.
//! - Transient hydrated `.crypto_seed` files for non-default identities are securely
//!   zero-overwritten and deleted when their [`HydratedSeed`] guard is dropped.
//! - Ephemeral identities live in `0700` temp directories never written to `identities.tsv`,
//!   and are securely zero-overwritten and removed on delete or registry drop.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ncmesh::store::ROOT_CRYPTO_SEED_FILE;
use ncmesh::{NodeId, SigningSeed};

use crate::identity_backup::{
    BackupError, ImportIdentityResult, PeerFileKind, ZeroizingArr, ZeroizingVec,
    acquire_store_lock, atomic_write_private_file, chacha20_xor_in_place, decode_armored_backup,
    ensure_private_dir, parse_valid_peer_filename, read_regular_file_bounded, sync_parent_dir,
    wipe_slice,
};
use crate::persistence::desktop_state_path;
use crate::router::short_node_id;
use crate::settings::VpnSettings;

/// Errors returned by single-master-key keyring derivation, wrapping, and registry operations.
#[derive(Debug)]
pub enum KeyringError {
    InvalidArgument(String),
    NotFound(String),
    AlreadyExists(String),
    CannotDeleteDefault,
    LimitExceeded(usize),
    StoreLocked(String),
    FormatError(String),
    AuthFailed,
    Backup(BackupError),
    Io(io::Error),
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::AlreadyExists(msg) => write!(f, "{msg}"),
            Self::CannotDeleteDefault => {
                write!(f, "refusing to delete the primary \"default\" identity")
            }
            Self::LimitExceeded(max) => {
                write!(f, "identity limit exceeded (maximum {max} identities)")
            }
            Self::StoreLocked(msg) => write!(f, "{msg}"),
            Self::FormatError(msg) => write!(f, "{msg}"),
            Self::AuthFailed => {
                write!(
                    f,
                    "wrapped identity seed authentication failed (wrong master key or corrupted file)"
                )
            }
            Self::Backup(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for KeyringError {}

impl From<io::Error> for KeyringError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<BackupError> for KeyringError {
    fn from(err: BackupError) -> Self {
        match err {
            BackupError::StoreLocked(msg) => Self::StoreLocked(msg),
            BackupError::Io(io_err) => Self::Io(io_err),
            other => Self::Backup(other),
        }
    }
}

/// 32-byte root seed that wipes its memory via `mesh_crypto_wipe` on drop and
/// never prints raw key bytes in `Debug`.
pub struct ZeroizedSeed([u8; ncmesh::sys::MESH_SEED_SIZE]);

impl ZeroizedSeed {
    /// Wraps a 32-byte root seed array in a zeroizing container.
    pub fn from_bytes(bytes: [u8; ncmesh::sys::MESH_SEED_SIZE]) -> Self {
        Self(bytes)
    }

    /// Returns a shared reference to the 32-byte root seed.
    pub fn as_bytes(&self) -> &[u8; ncmesh::sys::MESH_SEED_SIZE] {
        &self.0
    }

    /// Returns the root seed bytes as a slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Derives the ML-DSA-65 `NodeId` corresponding to this 32-byte root seed.
    pub fn derive_node_id(&self) -> Result<NodeId, KeyringError> {
        let signing = SigningSeed::derive_from_root(&self.0);
        let pk = signing.public_key().map_err(|_| {
            KeyringError::FormatError("failed to derive public key from root seed".into())
        })?;
        Ok(pk.node_id())
    }
}

impl fmt::Debug for ZeroizedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizedSeed([REDACTED])")
    }
}

impl PartialEq for ZeroizedSeed {
    fn eq(&self, other: &Self) -> bool {
        ncmesh::constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for ZeroizedSeed {}

impl Drop for ZeroizedSeed {
    fn drop(&mut self) {
        wipe_slice(&mut self.0);
    }
}

/// Validates a local identity slot identifier strictly against traversal, separators,
/// symlinks, and unexpected characters (`[a-z0-9][a-z0-9_-]*` ending in `[a-z0-9]`).
pub fn validate_identity_id(id: &str, settings: &VpnSettings) -> Result<(), KeyringError> {
    let kcfg = settings.identity_keyring();
    if id.is_empty() {
        return Err(KeyringError::InvalidArgument(
            "identity id cannot be empty".into(),
        ));
    }
    if id.len() > kcfg.max_identity_id_len() {
        return Err(KeyringError::InvalidArgument(format!(
            "identity id exceeds maximum length of {} bytes",
            kcfg.max_identity_id_len()
        )));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(KeyringError::InvalidArgument(
            "identity id must start with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(KeyringError::InvalidArgument(
            "identity id must end with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(KeyringError::InvalidArgument(
            "identity id may contain only lowercase ASCII letters, digits, '-' and '_'".into(),
        ));
    }
    Ok(())
}

/// Deterministically derives a 32-byte child identity root seed from the single 32-byte
/// master seed using domain-separated `HMAC-SHA-384`:
///
/// `HMAC-SHA-384(master_seed, "ncmesh/local-identity/v1|" || id || "|" || generation_be)[0..32]`
///
/// All intermediate buffers are wiped with `mesh_crypto_wipe` before returning.
pub fn derive_child_seed(
    master_seed: &[u8; ncmesh::sys::MESH_SEED_SIZE],
    id: &str,
    generation: u64,
    settings: &VpnSettings,
) -> Result<ZeroizedSeed, KeyringError> {
    validate_identity_id(id, settings)?;
    let kcfg = settings.identity_keyring();
    if id == kcfg.default_identity_id() {
        return Err(KeyringError::InvalidArgument(
            "\"default\" identity uses the master seed directly".into(),
        ));
    }

    let domain = kcfg.child_seed_domain();
    let gen_be = generation.to_be_bytes();
    let mut input = ZeroizingVec::with_capacity(domain.len() + id.len() + 1 + gen_be.len());
    input.0.extend_from_slice(domain);
    input.0.extend_from_slice(id.as_bytes());
    input.0.push(b'|');
    input.0.extend_from_slice(&gen_be);

    let mut digest = ZeroizingArr::<{ ncmesh::sys::MESH_HASH_SIZE }>::zeroed();
    ncmesh::hmac_sha384_into(master_seed, &input.0, &mut digest.0);

    let mut child = [0u8; ncmesh::sys::MESH_SEED_SIZE];
    child.copy_from_slice(&digest.0[..ncmesh::sys::MESH_SEED_SIZE]);
    Ok(ZeroizedSeed::from_bytes(child))
}

fn derive_wrap_subkeys(
    master_seed: &[u8; ncmesh::sys::MESH_SEED_SIZE],
    settings: &VpnSettings,
) -> (
    ZeroizingArr<32>,
    ZeroizingArr<{ ncmesh::sys::MESH_HASH_SIZE }>,
) {
    let kcfg = settings.identity_keyring();
    let mut wrap_master = ZeroizingArr::<{ ncmesh::sys::MESH_HASH_SIZE }>::zeroed();
    ncmesh::hmac_sha384_into(master_seed, kcfg.wrap_master_domain(), &mut wrap_master.0);

    let mut enc_full = ZeroizingArr::<{ ncmesh::sys::MESH_HASH_SIZE }>::zeroed();
    ncmesh::hmac_sha384_into(
        wrap_master.as_slice(),
        kcfg.wrap_enc_domain(),
        &mut enc_full.0,
    );
    let mut enc_key = ZeroizingArr::<32>::zeroed();
    enc_key.as_mut_slice().copy_from_slice(&enc_full.0[..32]);

    let mut mac_key = ZeroizingArr::<{ ncmesh::sys::MESH_HASH_SIZE }>::zeroed();
    ncmesh::hmac_sha384_into(
        wrap_master.as_slice(),
        kcfg.wrap_mac_domain(),
        &mut mac_key.0,
    );

    (enc_key, mac_key)
}

fn compute_wrap_mac(
    mac_key: &[u8],
    header: &[u8],
    identity_id: &str,
    ciphertext: &[u8],
) -> ZeroizingArr<{ ncmesh::sys::MESH_HASH_SIZE }> {
    let id_bytes = identity_id.as_bytes();
    let id_len_be = (id_bytes.len() as u16).to_be_bytes();
    let mut mac_input =
        ZeroizingVec::with_capacity(header.len() + 2 + id_bytes.len() + ciphertext.len());
    mac_input.0.extend_from_slice(header);
    mac_input.0.extend_from_slice(&id_len_be);
    mac_input.0.extend_from_slice(id_bytes);
    mac_input.0.extend_from_slice(ciphertext);

    let mut tag = ZeroizingArr::<{ ncmesh::sys::MESH_HASH_SIZE }>::zeroed();
    ncmesh::hmac_sha384_into(mac_key, &mac_input.0, &mut tag.0);
    tag
}

/// Wraps an external 32-byte root seed (e.g. from an imported `.ncmesh-id` backup)
/// using RFC 8439 ChaCha20 + Encrypt-then-MAC HMAC-SHA-384 keyed solely from
/// `master_seed`, binding the ciphertext to `identity_id` so wrapped seeds cannot be
/// swapped across identity slots.
pub fn wrap_external_seed(
    master_seed: &[u8; ncmesh::sys::MESH_SEED_SIZE],
    identity_id: &str,
    external_seed: &[u8; ncmesh::sys::MESH_SEED_SIZE],
    settings: &VpnSettings,
) -> Result<Vec<u8>, KeyringError> {
    validate_identity_id(identity_id, settings)?;
    let kcfg = settings.identity_keyring();
    if identity_id == kcfg.default_identity_id() {
        return Err(KeyringError::InvalidArgument(
            "\"default\" identity does not use wrapped seeds".into(),
        ));
    }

    let mut nonce = [0u8; 12];
    ncmesh::random_bytes(&mut nonce)
        .map_err(|_| KeyringError::FormatError("CSPRNG nonce generation failed".into()))?;

    let (enc_key, mac_key) = derive_wrap_subkeys(master_seed, settings);

    let total_len = kcfg.wrap_header_len() + ncmesh::sys::MESH_SEED_SIZE + kcfg.wrap_mac_len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(kcfg.wrap_magic());
    out.push(kcfg.wrap_format_version());
    out.push(kcfg.wrap_cipher_id());
    out.push(0u8);
    out.push(0u8);
    out.extend_from_slice(&nonce);
    debug_assert_eq!(out.len(), kcfg.wrap_header_len());

    let ct_start = out.len();
    out.extend_from_slice(external_seed);
    chacha20_xor_in_place(
        enc_key.as_array(),
        &nonce,
        kcfg.wrap_chacha20_initial_counter(),
        &mut out[ct_start..],
    )?;

    let tag = compute_wrap_mac(
        mac_key.as_slice(),
        &out[..ct_start],
        identity_id,
        &out[ct_start..],
    );
    out.extend_from_slice(tag.as_slice());
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

/// Authenticates (in constant time) and unwraps a `.wrapped_seed` blob using keys
/// derived solely from `master_seed`, verifying it belongs to `identity_id`.
pub fn unwrap_external_seed(
    master_seed: &[u8; ncmesh::sys::MESH_SEED_SIZE],
    identity_id: &str,
    wrapped: &[u8],
    settings: &VpnSettings,
) -> Result<ZeroizedSeed, KeyringError> {
    validate_identity_id(identity_id, settings)?;
    let kcfg = settings.identity_keyring();
    if identity_id == kcfg.default_identity_id() {
        return Err(KeyringError::InvalidArgument(
            "\"default\" identity does not use wrapped seeds".into(),
        ));
    }

    let header_len = kcfg.wrap_header_len();
    let seed_len = ncmesh::sys::MESH_SEED_SIZE;
    let expected_len = header_len + seed_len + kcfg.wrap_mac_len();
    if wrapped.len() != expected_len {
        return Err(KeyringError::FormatError(
            "wrapped seed envelope has invalid length".into(),
        ));
    }

    if &wrapped[0..8] != kcfg.wrap_magic() {
        return Err(KeyringError::FormatError(
            "unrecognized wrapped seed header".into(),
        ));
    }
    if wrapped[8] != kcfg.wrap_format_version()
        || wrapped[9] != kcfg.wrap_cipher_id()
        || wrapped[10] != 0
        || wrapped[11] != 0
    {
        return Err(KeyringError::FormatError(
            "unsupported wrapped seed format version or cipher suite".into(),
        ));
    }

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&wrapped[12..24]);
    let header = &wrapped[..header_len];
    let ciphertext = &wrapped[header_len..header_len + seed_len];
    let provided_tag = &wrapped[header_len + seed_len..];

    let (enc_key, mac_key) = derive_wrap_subkeys(master_seed, settings);
    let expected_tag = compute_wrap_mac(mac_key.as_slice(), header, identity_id, ciphertext);
    if !ncmesh::constant_time_eq(expected_tag.as_slice(), provided_tag) {
        return Err(KeyringError::AuthFailed);
    }

    let mut plaintext = ZeroizingArr::<{ ncmesh::sys::MESH_SEED_SIZE }>::zeroed();
    plaintext.as_mut_slice().copy_from_slice(ciphertext);
    chacha20_xor_in_place(
        enc_key.as_array(),
        &nonce,
        kcfg.wrap_chacha20_initial_counter(),
        plaintext.as_mut_slice(),
    )?;

    Ok(ZeroizedSeed::from_bytes(*plaintext.as_array()))
}

/// Origin / derivation kind of a managed local identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    /// Primary `"default"` identity backed directly by `<root>` + `<root>/.crypto_seed`.
    Default,
    /// Deterministic child identity derived from the single master seed at `generation`.
    Derived { generation: u64 },
    /// External identity imported from a `.ncmesh-id` backup and wrapped at rest under the master seed.
    Imported,
}

impl IdentityKind {
    /// Canonical lowercase kind tag (`"default"`, `"derived"`, or `"imported"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Derived { .. } => "derived",
            Self::Imported => "imported",
        }
    }

    /// Monotonic derivation generation (`>= 1` for `Derived`, `0` for `Default`/`Imported`).
    pub const fn generation(self) -> u64 {
        match self {
            Self::Derived { generation } => generation,
            Self::Default | Self::Imported => 0,
        }
    }

    fn as_tsv_str(self) -> &'static str {
        self.as_str()
    }
}

/// Metadata record for a managed identity slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRecord {
    pub id: String,
    pub node_id: NodeId,
    pub short_id: String,
    pub kind: IdentityKind,
    pub ephemeral: bool,
    pub state_dir: PathBuf,
    pub seed_dir: PathBuf,
    pub created_at_unix: u64,
}

/// RAII handle for a hydrated `.crypto_seed` directory ready for `VpnEngine` / `MeshService`.
///
/// For non-default identities, dropping [`HydratedSeed`] securely zero-overwrites and deletes
/// the materialized `<seed_dir>/.crypto_seed` file so no plaintext child seed remains at rest.
/// For `"default"`, dropping leaves `<root>/.crypto_seed` untouched.
#[derive(Debug)]
pub struct HydratedSeed {
    id: String,
    node_id: NodeId,
    state_dir: PathBuf,
    seed_dir: PathBuf,
    seed_file_path: Option<PathBuf>,
    wipe_on_drop: bool,
    ephemeral: bool,
}

impl HydratedSeed {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn seed_dir(&self) -> &Path {
        &self.seed_dir
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }
}

impl Drop for HydratedSeed {
    fn drop(&mut self) {
        if self.wipe_on_drop
            && let Some(ref seed_file) = self.seed_file_path
        {
            let _ = secure_wipe_and_remove_file(seed_file);
        }
    }
}

#[derive(Debug, Clone)]
struct StoredEntry {
    record: IdentityRecord,
    ephemeral_root: Option<PathBuf>,
}

/// Manages the single-master-key keyring rooted at `<root>`:
/// - `<root>/.crypto_seed` (single 32-byte master seed; also the `"default"` identity)
/// - `<root>/identities.tsv` (crash-atomic `0600` metadata index for persistent slots)
/// - `<root>/identities/<id>/{state,seed}/` (and optional `.wrapped_seed` for imports)
/// - Ephemeral `0700` temp directories securely zero-overwritten & removed on delete/drop.
pub struct IdentityRegistry {
    root_dir: PathBuf,
    master_seed_dir: PathBuf,
    settings: VpnSettings,
    default_node_id: NodeId,
    next_generation: u64,
    entries: BTreeMap<String, StoredEntry>,
}

impl IdentityRegistry {
    /// Opens (or initializes) the single-master-key identity registry at `root_dir`,
    /// reading `<root_dir>/.crypto_seed` as the single master seed.
    ///
    /// Rejects symlinks on `root_dir`, `identities.tsv`, `identities/`, and `.crypto_seed`.
    pub fn open(root_dir: impl Into<PathBuf>, settings: VpnSettings) -> Result<Self, KeyringError> {
        Self::open_with_seed_dir(root_dir, None, settings)
    }

    /// Opens (or initializes) the single-master-key identity registry at `root_dir`
    /// while storing/reading the single master `.crypto_seed` in `master_seed_dir`
    /// (falling back to `root_dir` when `None`).
    ///
    /// Used on macOS where the single Keychain-backed master seed is hydrated into a
    /// dedicated private `seed_dir` separate from durable peer state (`state_dir`).
    pub fn open_with_seed_dir(
        root_dir: impl Into<PathBuf>,
        master_seed_dir: Option<PathBuf>,
        settings: VpnSettings,
    ) -> Result<Self, KeyringError> {
        let root_dir = root_dir.into();
        ensure_private_dir(&root_dir, &settings)?;
        let master_seed_dir = master_seed_dir.unwrap_or_else(|| root_dir.clone());
        ensure_private_dir(&master_seed_dir, &settings)?;

        let kcfg = settings.identity_keyring();
        let identities_dir = root_dir.join(kcfg.identities_subdir());
        if let Ok(meta) = fs::symlink_metadata(&identities_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(KeyringError::InvalidArgument(
                "identities directory must be a real non-symlink directory".into(),
            ));
        }

        let master_path = master_seed_dir.join(ROOT_CRYPTO_SEED_FILE);
        let default_node_id = match fs::symlink_metadata(&master_path) {
            Ok(_) => {
                let seed = read_seed_file(&master_path)?;
                seed.derive_node_id()?
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => NodeId::ZERO,
            Err(err) => return Err(KeyringError::Io(err)),
        };

        let (next_generation, entries) = load_registry_tsv(&root_dir, &settings)?;

        Ok(Self {
            root_dir,
            master_seed_dir,
            settings,
            default_node_id,
            next_generation,
            entries,
        })
    }

    /// Returns the root state directory of this keyring.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the directory holding the single master `.crypto_seed`.
    pub fn master_seed_dir(&self) -> &Path {
        &self.master_seed_dir
    }

    /// Returns the settings governing this registry.
    pub fn settings(&self) -> &VpnSettings {
        &self.settings
    }

    /// Returns the path of the single 32-byte master seed (`<master_seed_dir>/.crypto_seed`).
    pub fn master_seed_path(&self) -> PathBuf {
        self.master_seed_dir.join(ROOT_CRYPTO_SEED_FILE)
    }

    /// Re-reads `<master_seed_dir>/.crypto_seed` (if present) and updates the cached `"default"` `NodeId`.
    pub fn refresh_default_node_id(&mut self) -> Result<NodeId, KeyringError> {
        let master_path = self.master_seed_path();
        let node_id = match fs::symlink_metadata(&master_path) {
            Ok(_) => read_seed_file(&master_path)?.derive_node_id()?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => NodeId::ZERO,
            Err(err) => return Err(KeyringError::Io(err)),
        };
        self.default_node_id = node_id;
        Ok(node_id)
    }

    /// Ensures `<root>/.crypto_seed` exists (creating it atomically at `0600` if missing),
    /// validates it is a regular non-symlink 32-byte file, and returns the `"default"` `NodeId`.
    pub fn ensure_master_seed(&mut self) -> Result<NodeId, KeyringError> {
        let seed = self.load_or_create_master_seed()?;
        let node_id = seed.derive_node_id()?;
        self.default_node_id = node_id;
        Ok(node_id)
    }

    /// Lists all managed identities (`"default"` first, then persistent and ephemeral slots sorted by `id`).
    pub fn list_identities(&self) -> Vec<IdentityRecord> {
        let mut out = Vec::with_capacity(1 + self.entries.len());
        out.push(self.default_record());
        for entry in self.entries.values() {
            out.push(entry.record.clone());
        }
        out
    }

    /// Looks up a managed identity by `id` (`"default"` or any persistent/ephemeral slot).
    pub fn get_identity(&self, id: &str) -> Option<IdentityRecord> {
        if id == self.settings.identity_keyring().default_identity_id() {
            return Some(self.default_record());
        }
        self.entries.get(id).map(|e| e.record.clone())
    }

    /// Creates a new child local identity whose 32-byte root seed is deterministically derived
    /// from the single master seed via `HMAC-SHA-384`.
    ///
    /// When `ephemeral == true`, state/seed live in a private `0700` temp directory that is
    /// never persisted to `identities.tsv` and is securely zero-overwritten & deleted on
    /// [`Self::delete_identity`] or when this registry is dropped.
    pub fn create_derived_identity(
        &mut self,
        id: &str,
        ephemeral: bool,
    ) -> Result<IdentityRecord, KeyringError> {
        validate_identity_id(id, &self.settings)?;
        let kcfg = self.settings.identity_keyring();
        if id == kcfg.default_identity_id() {
            return Err(KeyringError::AlreadyExists(
                "\"default\" identity already exists".into(),
            ));
        }
        if self.entries.contains_key(id) {
            return Err(KeyringError::AlreadyExists(format!(
                "identity \"{id}\" already exists"
            )));
        }
        self.check_capacity()?;

        let master = self.load_or_create_master_seed()?;
        self.default_node_id = master.derive_node_id()?;

        let generation = self.next_generation.max(1);
        let child_seed = derive_child_seed(master.as_bytes(), id, generation, &self.settings)?;
        let node_id = child_seed.derive_node_id()?;
        let short_id = short_node_id(&node_id, &self.settings);
        let created_at_unix = now_unix_secs();

        let (state_dir, seed_dir, ephemeral_root) = if ephemeral {
            let ephem_root = create_ephemeral_identity_dir(id, &self.settings)?;
            let st_dir = ephem_root.join(kcfg.state_subdir());
            let sd_dir = ephem_root.join(kcfg.seed_subdir());
            ensure_private_dir(&st_dir, &self.settings)?;
            ensure_private_dir(&sd_dir, &self.settings)?;
            (st_dir, sd_dir, Some(ephem_root))
        } else {
            let (st_dir, sd_dir) =
                ensure_persistent_identity_dirs(&self.root_dir, id, &self.settings)?;
            (st_dir, sd_dir, None)
        };

        let record = IdentityRecord {
            id: id.to_string(),
            node_id,
            short_id,
            kind: IdentityKind::Derived { generation },
            ephemeral,
            state_dir,
            seed_dir,
            created_at_unix,
        };

        self.next_generation = generation.saturating_add(1);
        self.entries.insert(
            id.to_string(),
            StoredEntry {
                record: record.clone(),
                ephemeral_root,
            },
        );

        if !ephemeral && let Err(err) = self.save_registry_tsv() {
            self.entries.remove(id);
            let _ = secure_remove_dir_all(
                &self.persistent_identity_dir(id),
                self.settings.identity_keyring().wrapped_seed_filename(),
            );
            return Err(err);
        }

        Ok(record)
    }

    /// Verifies, decrypts, and imports an ASCII-armored `.ncmesh-id` backup into a named
    /// persistent identity slot.
    ///
    /// The imported 32-byte root seed is wrapped at rest in `<root>/identities/<id>/.wrapped_seed`
    /// using an AEAD key derived from the single master seed (zero additional Keychain entries,
    /// zero plaintext `.crypto_seed` left on disk at rest).
    pub fn import_identity(
        &mut self,
        id: &str,
        armored_backup: &str,
        passphrase: &str,
    ) -> Result<IdentityRecord, KeyringError> {
        validate_identity_id(id, &self.settings)?;
        let kcfg = self.settings.identity_keyring();
        if id == kcfg.default_identity_id() {
            return Err(KeyringError::InvalidArgument(
                "cannot import into reserved \"default\" slot; use import_identity_backup on the root directory".into(),
            ));
        }
        if self.entries.contains_key(id) {
            return Err(KeyringError::AlreadyExists(format!(
                "identity \"{id}\" already exists"
            )));
        }
        self.check_capacity()?;

        // Authenticate and validate the backup fully in memory before creating any files.
        let decoded = decode_armored_backup(armored_backup, passphrase, &self.settings)?;

        let master = self.load_or_create_master_seed()?;
        self.default_node_id = master.derive_node_id()?;

        let wrapped = wrap_external_seed(
            master.as_bytes(),
            id,
            decoded.root_seed.as_array(),
            &self.settings,
        )?;

        let identity_dir = self.persistent_identity_dir(id);
        let setup_res = (|| -> Result<(PathBuf, PathBuf), KeyringError> {
            let (state_dir, seed_dir) =
                ensure_persistent_identity_dirs(&self.root_dir, id, &self.settings)?;

            let wrapped_path = identity_dir.join(kcfg.wrapped_seed_filename());
            atomic_write_private_file(&wrapped_path, &wrapped, &self.settings)?;

            // Restore peer files and optional desktop metadata into `<id>/state/`.
            if !decoded.peer_files.is_empty() {
                let peers_dir = state_dir.join(self.settings.identity_backup().peers_subdir());
                ensure_private_dir(&peers_dir, &self.settings)?;
                for (fname, (_peer_id, _kind, data)) in &decoded.peer_files {
                    atomic_write_private_file(&peers_dir.join(fname), data, &self.settings)?;
                }
            }
            if let Some(ref tsv) = decoded.desktop_state_tsv {
                let desktop_path = desktop_state_path(&state_dir, &self.settings);
                atomic_write_private_file(&desktop_path, tsv, &self.settings)?;
            }

            Ok((state_dir, seed_dir))
        })();

        let (state_dir, seed_dir) = match setup_res {
            Ok(dirs) => dirs,
            Err(err) => {
                let _ = secure_remove_dir_all(&identity_dir, kcfg.wrapped_seed_filename());
                return Err(err);
            }
        };

        let short_id = short_node_id(&decoded.node_id, &self.settings);
        let record = IdentityRecord {
            id: id.to_string(),
            node_id: decoded.node_id,
            short_id,
            kind: IdentityKind::Imported,
            ephemeral: false,
            state_dir,
            seed_dir,
            created_at_unix: now_unix_secs(),
        };

        self.entries.insert(
            id.to_string(),
            StoredEntry {
                record: record.clone(),
                ephemeral_root: None,
            },
        );

        if let Err(err) = self.save_registry_tsv() {
            self.entries.remove(id);
            let _ = secure_remove_dir_all(
                &identity_dir,
                self.settings.identity_keyring().wrapped_seed_filename(),
            );
            return Err(err);
        }

        Ok(record)
    }

    /// Verifies, decrypts, and imports an ASCII-armored `.ncmesh-id` backup into a new OR
    /// existing persistent non-default identity slot, wrapping the imported root seed under
    /// the single master key (zero additional Keychain entries).
    ///
    /// - Refuses `"default"` (use `import_identity_backup` on the root directory) and refuses
    ///   ephemeral slots.
    /// - Acquires `<state_dir>/.store.lock` before modifying disk so no running engine races.
    /// - Preserves `max(existing, backup)` for `.seq`/`.floor` anti-replay counters when
    ///   restoring the same identity; cleans stale peer files and `identity.pub` when switching.
    pub fn import_or_replace_identity(
        &mut self,
        id: &str,
        armored_backup: &str,
        passphrase: &str,
    ) -> Result<(IdentityRecord, ImportIdentityResult), KeyringError> {
        validate_identity_id(id, &self.settings)?;
        let kcfg = self.settings.identity_keyring();
        if id == kcfg.default_identity_id() {
            return Err(KeyringError::InvalidArgument(
                "cannot import into reserved \"default\" slot; use import_identity_backup on the root directory".into(),
            ));
        }

        let existing = self.entries.get(id).cloned();
        if let Some(ref entry) = existing {
            if entry.record.ephemeral {
                return Err(KeyringError::InvalidArgument(
                    "cannot import persistent backup into an ephemeral identity".into(),
                ));
            }
        } else {
            self.check_capacity()?;
        }

        // Authenticate and validate the backup completely in memory before touching disk.
        let decoded = decode_armored_backup(armored_backup, passphrase, &self.settings)?;

        let master = self.load_or_create_master_seed()?;
        self.default_node_id = master.derive_node_id()?;

        let wrapped = wrap_external_seed(
            master.as_bytes(),
            id,
            decoded.root_seed.as_array(),
            &self.settings,
        )?;

        let identity_dir = self.persistent_identity_dir(id);
        let is_new = existing.is_none();
        let same_identity = existing
            .as_ref()
            .is_some_and(|e| e.record.node_id == decoded.node_id);

        let setup_res = (|| -> Result<(PathBuf, PathBuf), KeyringError> {
            let (state_dir, seed_dir) =
                ensure_persistent_identity_dirs(&self.root_dir, id, &self.settings)?;
            let _lock = acquire_store_lock(&state_dir, &self.settings)?;

            let peers_dir = state_dir.join(self.settings.identity_backup().peers_subdir());
            ensure_private_dir(&peers_dir, &self.settings)?;

            if !same_identity {
                for entry_res in fs::read_dir(&peers_dir)? {
                    let entry = entry_res?;
                    let fname_os = entry.file_name();
                    let Some(fname) = fname_os.to_str() else {
                        continue;
                    };
                    if parse_valid_peer_filename(fname).is_some()
                        && !decoded.peer_files.contains_key(fname)
                    {
                        let meta = fs::symlink_metadata(entry.path())?;
                        if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                            let _ = fs::remove_file(entry.path());
                        }
                    }
                }
                let pub_path =
                    state_dir.join(self.settings.identity_backup().identity_pub_filename());
                if let Ok(meta) = fs::symlink_metadata(&pub_path)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                {
                    let _ = fs::remove_file(&pub_path);
                }
            }

            let wrapped_path = identity_dir.join(kcfg.wrapped_seed_filename());
            atomic_write_private_file(&wrapped_path, &wrapped, &self.settings)?;

            for (fname, (_peer_id, kind, data)) in &decoded.peer_files {
                let dst_path = peers_dir.join(fname);
                if same_identity && matches!(kind, PeerFileKind::Seq | PeerFileKind::Floor) {
                    let backup_val = u64::from_le_bytes(data[..8].try_into().unwrap_or([0u8; 8]));
                    let existing_val = read_regular_file_bounded(&dst_path, 8)
                        .ok()
                        .filter(|b| b.len() == 8)
                        .map(|b| u64::from_le_bytes(b[..8].try_into().unwrap_or([0u8; 8])))
                        .unwrap_or(0);
                    let merged = existing_val.max(backup_val).to_le_bytes();
                    atomic_write_private_file(&dst_path, &merged, &self.settings)?;
                } else {
                    atomic_write_private_file(&dst_path, data, &self.settings)?;
                }
            }

            let desktop_path = desktop_state_path(&state_dir, &self.settings);
            if let Some(ref tsv) = decoded.desktop_state_tsv {
                atomic_write_private_file(&desktop_path, tsv, &self.settings)?;
            } else if !same_identity
                && let Ok(meta) = fs::symlink_metadata(&desktop_path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_file()
            {
                let _ = fs::remove_file(&desktop_path);
            }

            Ok((state_dir, seed_dir))
        })();

        let (state_dir, seed_dir) = match setup_res {
            Ok(dirs) => dirs,
            Err(err) => {
                if is_new {
                    let _ = secure_remove_dir_all(&identity_dir, kcfg.wrapped_seed_filename());
                }
                return Err(err);
            }
        };

        let short_id = short_node_id(&decoded.node_id, &self.settings);
        let record = IdentityRecord {
            id: id.to_string(),
            node_id: decoded.node_id,
            short_id: short_id.clone(),
            kind: IdentityKind::Imported,
            ephemeral: false,
            state_dir,
            seed_dir,
            created_at_unix: existing
                .as_ref()
                .map(|e| e.record.created_at_unix)
                .unwrap_or_else(now_unix_secs),
        };

        let prev_entry = self.entries.insert(
            id.to_string(),
            StoredEntry {
                record: record.clone(),
                ephemeral_root: None,
            },
        );

        if let Err(err) = self.save_registry_tsv() {
            match prev_entry {
                Some(prev) => {
                    self.entries.insert(id.to_string(), prev);
                }
                None => {
                    self.entries.remove(id);
                    let _ = secure_remove_dir_all(
                        &identity_dir,
                        self.settings.identity_keyring().wrapped_seed_filename(),
                    );
                }
            }
            return Err(err);
        }

        let summary = ImportIdentityResult {
            node_id: decoded.node_id,
            short_id,
            peer_files: decoded.peer_files.len(),
            restored_desktop_state: decoded.desktop_state_tsv.is_some(),
            same_identity,
        };
        Ok((record, summary))
    }

    /// Permanently deletes a non-default identity, securely zero-overwriting any seed/wrapped
    /// key material and removing its directory. Refuses deleting `"default"`, symlinked
    /// directory chains, or any identity currently locked by a running `DurableStore`.
    pub fn delete_identity(&mut self, id: &str) -> Result<(), KeyringError> {
        let kcfg = self.settings.identity_keyring();
        if id == kcfg.default_identity_id() {
            return Err(KeyringError::CannotDeleteDefault);
        }
        validate_identity_id(id, &self.settings)?;

        let entry = self
            .entries
            .get(id)
            .cloned()
            .ok_or_else(|| KeyringError::NotFound(format!("identity \"{id}\" not found")))?;

        // Verify every intermediate path component is a real non-symlink directory BEFORE
        // touching `.store.lock` or deleting anything.
        let state_dir_present = self.verify_identity_path_chain_for_delete(&entry)?;

        // Refuse deletion if a running MeshService/VpnEngine holds `.store.lock`.
        if state_dir_present {
            let lock = acquire_store_lock(&entry.record.state_dir, &self.settings)?;
            drop(lock);
        }

        let target_dir = match &entry.ephemeral_root {
            Some(ephem) => ephem.clone(),
            None => self.persistent_identity_dir(id),
        };
        let was_ephemeral = entry.record.ephemeral;

        secure_remove_dir_all(&target_dir, kcfg.wrapped_seed_filename())?;
        self.entries.remove(id);

        if !was_ephemeral {
            self.save_registry_tsv()?;
        }
        Ok(())
    }

    /// Materializes the 32-byte `.crypto_seed` for `id` so `VpnEngine` or `MeshService` can start.
    ///
    /// - `"default"`: ensures `<root>/.crypto_seed` exists and returns a guard pointing at `<root>`
    ///   (`wipe_on_drop = false`).
    /// - Derived identity: re-derives the deterministic child seed from the master seed, writes
    ///   `<seed_dir>/.crypto_seed` (`0600`, atomic), and returns a guard that securely zero-overwrites
    ///   and deletes it on drop.
    /// - Imported identity: unwraps `<identity_dir>/.wrapped_seed` using the master seed, writes
    ///   `<seed_dir>/.crypto_seed` (`0600`, atomic), and returns a guard that securely zero-overwrites
    ///   and deletes it on drop.
    pub fn hydrate_seed(&mut self, id: &str) -> Result<HydratedSeed, KeyringError> {
        let default_id = self.settings.identity_keyring().default_identity_id();
        if id == default_id {
            let node_id = self.ensure_master_seed()?;
            return Ok(HydratedSeed {
                id: default_id.to_string(),
                node_id,
                state_dir: self.root_dir.clone(),
                seed_dir: self.master_seed_dir.clone(),
                seed_file_path: None,
                wipe_on_drop: false,
                ephemeral: false,
            });
        }

        validate_identity_id(id, &self.settings)?;
        let entry = self
            .entries
            .get(id)
            .cloned()
            .ok_or_else(|| KeyringError::NotFound(format!("identity \"{id}\" not found")))?;
        let record = entry.record.clone();

        // Verify every intermediate path component is a real non-symlink directory BEFORE
        // reading `.wrapped_seed` or writing plaintext `.crypto_seed`.
        self.verify_identity_path_chain_for_hydrate(&entry)?;

        let master = self.load_or_create_master_seed()?;
        self.default_node_id = master.derive_node_id()?;

        let kcfg = self.settings.identity_keyring();
        let hydrated_seed = match record.kind {
            IdentityKind::Default => unreachable!("handled above"),
            IdentityKind::Derived { generation } => {
                derive_child_seed(master.as_bytes(), id, generation, &self.settings)?
            }
            IdentityKind::Imported => {
                let wrapped_path = self
                    .persistent_identity_dir(id)
                    .join(kcfg.wrapped_seed_filename());
                let max_wrap_len =
                    kcfg.wrap_header_len() + ncmesh::sys::MESH_SEED_SIZE + kcfg.wrap_mac_len();
                let wrapped = read_regular_file_bounded(&wrapped_path, max_wrap_len)?;
                unwrap_external_seed(master.as_bytes(), id, &wrapped, &self.settings)?
            }
        };

        let derived_node_id = hydrated_seed.derive_node_id()?;
        if derived_node_id != record.node_id {
            return Err(KeyringError::FormatError(format!(
                "hydrated seed for identity \"{id}\" does not match recorded NodeId"
            )));
        }

        let seed_file_path = record.seed_dir.join(ROOT_CRYPTO_SEED_FILE);
        atomic_write_private_file(&seed_file_path, hydrated_seed.as_slice(), &self.settings)?;

        Ok(HydratedSeed {
            id: record.id,
            node_id: record.node_id,
            state_dir: record.state_dir,
            seed_dir: record.seed_dir,
            seed_file_path: Some(seed_file_path),
            wipe_on_drop: true,
            ephemeral: record.ephemeral,
        })
    }

    fn verify_identity_path_chain_for_hydrate(
        &self,
        entry: &StoredEntry,
    ) -> Result<(), KeyringError> {
        match &entry.ephemeral_root {
            Some(ephem_root) => {
                require_real_existing_dir(ephem_root, "ephemeral identity directory")?;
                ensure_private_dir(&entry.record.state_dir, &self.settings)?;
                ensure_private_dir(&entry.record.seed_dir, &self.settings)?;
            }
            None => {
                ensure_private_dir(&self.root_dir, &self.settings)?;
                let identities_dir = self
                    .root_dir
                    .join(self.settings.identity_keyring().identities_subdir());
                ensure_private_dir(&identities_dir, &self.settings)?;
                let id_dir = identities_dir.join(&entry.record.id);
                ensure_private_dir(&id_dir, &self.settings)?;
                ensure_private_dir(&entry.record.state_dir, &self.settings)?;
                ensure_private_dir(&entry.record.seed_dir, &self.settings)?;
            }
        }
        Ok(())
    }

    /// Validates every directory component in the chain is non-symlink before deletion.
    /// Returns `Ok(true)` if `state_dir` exists as a real non-symlink directory and should be
    /// lock-checked; `Ok(false)` if the identity directory or `state_dir` is already absent.
    fn verify_identity_path_chain_for_delete(
        &self,
        entry: &StoredEntry,
    ) -> Result<bool, KeyringError> {
        match &entry.ephemeral_root {
            Some(ephem_root) => {
                if !check_optional_real_dir(ephem_root, "ephemeral identity directory")? {
                    return Ok(false);
                }
                let _ =
                    check_optional_real_dir(&entry.record.seed_dir, "ephemeral seed directory")?;
                check_optional_real_dir(&entry.record.state_dir, "ephemeral state directory")
            }
            None => {
                require_real_existing_dir(&self.root_dir, "keyring root directory")?;
                let identities_dir = self
                    .root_dir
                    .join(self.settings.identity_keyring().identities_subdir());
                if !check_optional_real_dir(&identities_dir, "identities directory")? {
                    return Ok(false);
                }
                let id_dir = identities_dir.join(&entry.record.id);
                if !check_optional_real_dir(&id_dir, "identity directory")? {
                    return Ok(false);
                }
                let _ = check_optional_real_dir(&entry.record.seed_dir, "identity seed directory")?;
                check_optional_real_dir(&entry.record.state_dir, "identity state directory")
            }
        }
    }

    fn default_record(&self) -> IdentityRecord {
        let id = self
            .settings
            .identity_keyring()
            .default_identity_id()
            .to_string();
        IdentityRecord {
            id,
            node_id: self.default_node_id,
            short_id: short_node_id(&self.default_node_id, &self.settings),
            kind: IdentityKind::Default,
            ephemeral: false,
            state_dir: self.root_dir.clone(),
            seed_dir: self.master_seed_dir.clone(),
            created_at_unix: 0,
        }
    }

    fn check_capacity(&self) -> Result<(), KeyringError> {
        let max = self.settings.identity_keyring().max_identities();
        // Total includes "default" plus all persistent & ephemeral entries.
        if 1 + self.entries.len() >= max {
            return Err(KeyringError::LimitExceeded(max));
        }
        Ok(())
    }

    fn persistent_identity_dir(&self, id: &str) -> PathBuf {
        self.root_dir
            .join(self.settings.identity_keyring().identities_subdir())
            .join(id)
    }

    fn load_or_create_master_seed(&self) -> Result<ZeroizedSeed, KeyringError> {
        ensure_private_dir(&self.master_seed_dir, &self.settings)?;
        let master_path = self.master_seed_path();
        match fs::symlink_metadata(&master_path) {
            Ok(_) => read_seed_file(&master_path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut raw = ZeroizingArr::<{ ncmesh::sys::MESH_SEED_SIZE }>::zeroed();
                ncmesh::random_bytes(raw.as_mut_slice()).map_err(|_| {
                    KeyringError::FormatError("CSPRNG master seed generation failed".into())
                })?;
                atomic_write_private_file(&master_path, raw.as_slice(), &self.settings)?;
                Ok(ZeroizedSeed::from_bytes(*raw.as_array()))
            }
            Err(err) => Err(KeyringError::Io(err)),
        }
    }

    fn save_registry_tsv(&self) -> Result<(), KeyringError> {
        ensure_private_dir(&self.root_dir, &self.settings)?;
        let kcfg = self.settings.identity_keyring();
        #[cfg(unix)]
        let pcfg = self.settings.persistence();
        let payload = serialize_registry_tsv(self.next_generation, &self.entries, &self.settings);
        if payload.len() > kcfg.max_registry_bytes() {
            return Err(KeyringError::InvalidArgument(
                "serialized identities.tsv exceeds max byte limit".into(),
            ));
        }

        let target_path = self.root_dir.join(kcfg.registry_filename());
        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(KeyringError::InvalidArgument(
                "refusing to overwrite symlink or non-regular identities.tsv".into(),
            ));
        }

        let mut rnd = [0u8; 8];
        ncmesh::random_bytes(&mut rnd)
            .map_err(|_| KeyringError::FormatError("CSPRNG temp filename failed".into()))?;
        let mut hex = String::with_capacity(16);
        for b in rnd {
            let _ = write!(hex, "{b:02x}");
        }
        let tmp_path = self.root_dir.join(format!(
            "{}{hex}{}",
            kcfg.temp_file_prefix(),
            kcfg.temp_file_suffix()
        ));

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
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
            drop(file);

            fs::rename(&tmp_path, &target_path)?;
            sync_parent_dir(&self.root_dir)?;
            Ok(())
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res.map_err(KeyringError::Io)
    }
}

impl Drop for IdentityRegistry {
    fn drop(&mut self) {
        let wrapped_name = self.settings.identity_keyring().wrapped_seed_filename();
        for entry in self.entries.values() {
            if let Some(ref ephem_root) = entry.ephemeral_root {
                let _ = secure_remove_dir_all(ephem_root, wrapped_name);
            }
        }
    }
}

// ============================================================================
// Internal filesystem & TSV helpers
// ============================================================================

fn require_real_existing_dir(path: &Path, label: &str) -> Result<(), KeyringError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            KeyringError::NotFound(format!("{label} does not exist: {}", path.display()))
        } else {
            KeyringError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(KeyringError::InvalidArgument(format!(
            "{label} must be a real non-symlink directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn check_optional_real_dir(path: &Path, label: &str) -> Result<bool, KeyringError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(KeyringError::InvalidArgument(format!(
                    "{label} must be a real non-symlink directory: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(KeyringError::Io(err)),
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_seed_file(path: &Path) -> Result<ZeroizedSeed, KeyringError> {
    let mut raw = ZeroizingVec::from_vec(read_regular_file_bounded(
        path,
        ncmesh::sys::MESH_SEED_SIZE,
    )?);
    if raw.0.len() != ncmesh::sys::MESH_SEED_SIZE {
        return Err(KeyringError::FormatError(
            ".crypto_seed must be exactly 32 bytes".into(),
        ));
    }
    let mut arr = [0u8; ncmesh::sys::MESH_SEED_SIZE];
    arr.copy_from_slice(&raw.0);
    wipe_slice(&mut raw.0);
    Ok(ZeroizedSeed::from_bytes(arr))
}

fn ensure_persistent_identity_dirs(
    root_dir: &Path,
    id: &str,
    settings: &VpnSettings,
) -> Result<(PathBuf, PathBuf), KeyringError> {
    let kcfg = settings.identity_keyring();
    let identities_dir = root_dir.join(kcfg.identities_subdir());
    ensure_private_dir(&identities_dir, settings)?;
    let id_dir = identities_dir.join(id);
    ensure_private_dir(&id_dir, settings)?;
    let state_dir = id_dir.join(kcfg.state_subdir());
    let seed_dir = id_dir.join(kcfg.seed_subdir());
    ensure_private_dir(&state_dir, settings)?;
    ensure_private_dir(&seed_dir, settings)?;
    Ok((state_dir, seed_dir))
}

fn create_ephemeral_identity_dir(
    id: &str,
    settings: &VpnSettings,
) -> Result<PathBuf, KeyringError> {
    let kcfg = settings.identity_keyring();
    #[cfg(unix)]
    let pcfg = settings.persistence();
    let mut rnd = [0u8; 16];
    ncmesh::random_bytes(&mut rnd)
        .map_err(|_| KeyringError::FormatError("CSPRNG ephemeral dir name failed".into()))?;
    let mut hex = String::with_capacity(32);
    for b in rnd {
        let _ = write!(hex, "{b:02x}");
    }
    let dir = std::env::temp_dir().join(format!("{}{id}-{hex}", kcfg.ephemeral_dir_prefix()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(pcfg.dir_mode());
    }
    builder.create(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(pcfg.dir_mode()))?;
    }
    Ok(dir)
}

/// Securely overwrites a regular non-symlink file with zeros, syncs, and removes it.
fn secure_wipe_and_remove_file(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        return fs::remove_file(path);
    }
    if meta.file_type().is_file() {
        let len = meta.len();
        if len > 0
            && let Ok(mut file) = OpenOptions::new().write(true).open(path)
        {
            let _ = file.seek(SeekFrom::Start(0));
            let zeros = [0u8; 4096];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len() as u64) as usize;
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk as u64;
            }
            let _ = file.sync_all();
        }
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Recursively removes a directory without ever following symlinks, securely zero-overwriting
/// any `.crypto_seed` or wrapped seed files before unlinking.
fn secure_remove_dir_all(dir: &Path, wrapped_seed_filename: &str) -> io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        return fs::remove_file(dir);
    }
    if !meta.file_type().is_dir() {
        return secure_wipe_and_remove_file(dir);
    }

    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        if entry_meta.file_type().is_symlink() {
            fs::remove_file(&path)?;
        } else if entry_meta.file_type().is_dir() {
            secure_remove_dir_all(&path, wrapped_seed_filename)?;
        } else {
            let fname = entry.file_name();
            let sensitive = fname
                .to_str()
                .is_some_and(|n| n == ROOT_CRYPTO_SEED_FILE || n == wrapped_seed_filename);
            if sensitive {
                secure_wipe_and_remove_file(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
    }
    fs::remove_dir(dir)
}

fn serialize_registry_tsv(
    next_generation: u64,
    entries: &BTreeMap<String, StoredEntry>,
    settings: &VpnSettings,
) -> String {
    let kcfg = settings.identity_keyring();
    let mut out = String::with_capacity(kcfg.registry_tsv_initial_capacity());
    let _ = writeln!(out, "version\t{}", kcfg.registry_schema_version());
    let _ = writeln!(out, "next_generation\t{}", next_generation.max(1));

    for entry in entries.values() {
        if entry.record.ephemeral {
            continue;
        }
        let rec = &entry.record;
        let _ = writeln!(
            out,
            "identity\t{}\t{}\t{}\t{}\t{}",
            rec.id,
            rec.kind.as_tsv_str(),
            rec.kind.generation(),
            rec.node_id,
            rec.created_at_unix,
        );
    }
    out
}

fn load_registry_tsv(
    root_dir: &Path,
    settings: &VpnSettings,
) -> Result<(u64, BTreeMap<String, StoredEntry>), KeyringError> {
    let kcfg = settings.identity_keyring();
    let path = root_dir.join(kcfg.registry_filename());
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((1, BTreeMap::new())),
        Err(err) => return Err(KeyringError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KeyringError::InvalidArgument(
            "identities.tsv must be a regular non-symlink file".into(),
        ));
    }
    let max_bytes = kcfg.max_registry_bytes();
    if meta.len() > max_bytes as u64 {
        return Err(KeyringError::FormatError(
            "identities.tsv exceeds max byte limit".into(),
        ));
    }

    let file = File::open(&path)?;
    let mut raw = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(KeyringError::FormatError(
            "identities.tsv grew beyond max byte limit".into(),
        ));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| KeyringError::FormatError("identities.tsv is not valid UTF-8".into()))?;

    let mut next_generation = 1u64;
    let mut entries: BTreeMap<String, StoredEntry> = BTreeMap::new();
    let max_non_default = kcfg.max_identities().saturating_sub(1);

    for (line_idx, raw_line) in text.lines().enumerate() {
        if line_idx >= kcfg.max_registry_lines() {
            break;
        }
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            ["version", ver_str] => {
                let ver: u32 = ver_str.trim().parse().map_err(|_| {
                    KeyringError::FormatError("invalid identities.tsv version".into())
                })?;
                if ver != kcfg.registry_schema_version() {
                    return Err(KeyringError::FormatError(format!(
                        "unsupported identities.tsv schema version {ver}"
                    )));
                }
            }
            ["next_generation", gen_str] => {
                let g: u64 = gen_str.trim().parse().map_err(|_| {
                    KeyringError::FormatError("invalid next_generation in identities.tsv".into())
                })?;
                next_generation = next_generation.max(g.max(1));
            }
            ["identity", id, kind_str, gen_str, node_id_str, created_str] => {
                if entries.len() >= max_non_default {
                    continue;
                }
                validate_identity_id(id, settings)?;
                if *id == kcfg.default_identity_id() || entries.contains_key(*id) {
                    continue;
                }
                let generation: u64 = gen_str.trim().parse().map_err(|_| {
                    KeyringError::FormatError(
                        "invalid identity generation in identities.tsv".into(),
                    )
                })?;
                let kind = match *kind_str {
                    "derived" if generation >= 1 => IdentityKind::Derived { generation },
                    "imported" => IdentityKind::Imported,
                    _ => {
                        return Err(KeyringError::FormatError(format!(
                            "invalid identity kind in identities.tsv: {kind_str}"
                        )));
                    }
                };
                if let IdentityKind::Derived { generation: g } = kind {
                    next_generation = next_generation.max(g.saturating_add(1));
                }
                let node_id = NodeId::from_hex(node_id_str.trim()).map_err(|_| {
                    KeyringError::FormatError("invalid NodeId in identities.tsv".into())
                })?;
                if node_id == NodeId::ZERO {
                    return Err(KeyringError::FormatError(
                        "zero NodeId in identities.tsv".into(),
                    ));
                }
                let created_at_unix: u64 = created_str.trim().parse().unwrap_or(0);
                let id_dir = root_dir.join(kcfg.identities_subdir()).join(id);
                let state_dir = id_dir.join(kcfg.state_subdir());
                let seed_dir = id_dir.join(kcfg.seed_subdir());
                let record = IdentityRecord {
                    id: (*id).to_string(),
                    node_id,
                    short_id: short_node_id(&node_id, settings),
                    kind,
                    ephemeral: false,
                    state_dir,
                    seed_dir,
                    created_at_unix,
                };
                entries.insert(
                    (*id).to_string(),
                    StoredEntry {
                        record,
                        ephemeral_root: None,
                    },
                );
            }
            _ => {}
        }
    }

    Ok((next_generation, entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_backup::export_identity_backup;
    use ncmesh::store::DurableStore;

    fn fast_settings() -> VpnSettings {
        VpnSettings::default().with_backup_kdf_iterations(128, 64)
    }

    #[test]
    fn derive_child_seed_is_deterministic_domain_separated_and_rejects_invalid_ids() {
        let settings = fast_settings();
        let master = [0x42u8; 32];

        let s1 = derive_child_seed(&master, "worker-a", 1, &settings).unwrap();
        let s1_repeat = derive_child_seed(&master, "worker-a", 1, &settings).unwrap();
        let s2 = derive_child_seed(&master, "worker-b", 1, &settings).unwrap();
        let s1_gen2 = derive_child_seed(&master, "worker-a", 2, &settings).unwrap();

        assert_eq!(s1, s1_repeat);
        assert_ne!(s1, s2);
        assert_ne!(s1, s1_gen2);
        assert_ne!(s1.as_bytes(), &master);

        // Verify exact spec formula: HMAC-SHA-384(master, "ncmesh/local-identity/v1|worker-a|" || 1u64.to_be_bytes())[0..32]
        let mut expected_msg = b"ncmesh/local-identity/v1|worker-a|".to_vec();
        expected_msg.extend_from_slice(&1u64.to_be_bytes());
        let expected_hmac = ncmesh::hmac_sha384(&master, &expected_msg);
        assert_eq!(s1.as_slice(), &expected_hmac[..32]);

        // Rejects "default", path traversal, uppercase, empty, trailing hyphen.
        for bad in [
            "",
            "default",
            "../escape",
            "a/b",
            "a\\b",
            ".hidden",
            "-lead",
            "trail-",
            "UPPER",
            "has space",
            "a.b",
        ] {
            assert!(
                derive_child_seed(&master, bad, 1, &settings).is_err(),
                "expected error for invalid id {bad:?}"
            );
        }
    }

    #[test]
    fn wrap_and_unwrap_external_seed_roundtrip_and_tamper_detection() {
        let settings = fast_settings();
        let master = [0x11u8; 32];
        let other_master = [0x22u8; 32];
        let external = [0x99u8; 32];

        let wrapped = wrap_external_seed(&master, "imported-1", &external, &settings).unwrap();
        // Random nonce produces distinct ciphertexts for identical plaintext.
        let wrapped2 = wrap_external_seed(&master, "imported-1", &external, &settings).unwrap();
        assert_ne!(wrapped, wrapped2);

        let unwrapped = unwrap_external_seed(&master, "imported-1", &wrapped, &settings).unwrap();
        assert_eq!(unwrapped.as_bytes(), &external);

        // Wrong master key -> AuthFailed.
        assert!(matches!(
            unwrap_external_seed(&other_master, "imported-1", &wrapped, &settings),
            Err(KeyringError::AuthFailed)
        ));

        // Slot swap (wrong identity_id AAD) -> AuthFailed.
        assert!(matches!(
            unwrap_external_seed(&master, "imported-2", &wrapped, &settings),
            Err(KeyringError::AuthFailed)
        ));

        // Tamper ciphertext byte -> AuthFailed.
        let mut tampered_ct = wrapped.clone();
        tampered_ct[28] ^= 0x01;
        assert!(matches!(
            unwrap_external_seed(&master, "imported-1", &tampered_ct, &settings),
            Err(KeyringError::AuthFailed)
        ));

        // Tamper tag byte -> AuthFailed.
        let mut tampered_tag = wrapped.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert!(matches!(
            unwrap_external_seed(&master, "imported-1", &tampered_tag, &settings),
            Err(KeyringError::AuthFailed)
        ));
    }

    #[test]
    fn registry_default_identity_preserves_existing_durable_store_node_id() {
        let settings = fast_settings();
        let root = tempfile::tempdir().unwrap();

        let expected_id = {
            let store = DurableStore::open(root.path()).unwrap();
            let (_, pk) = store.load_or_generate_identity().unwrap();
            pk.node_id()
        };

        let mut reg = IdentityRegistry::open(root.path(), settings).unwrap();
        assert_eq!(
            reg.master_seed_path(),
            root.path().join(ROOT_CRYPTO_SEED_FILE)
        );
        let default_rec = reg.get_identity("default").unwrap();
        assert_eq!(default_rec.node_id, expected_id);
        assert_eq!(default_rec.state_dir, root.path());
        assert_eq!(default_rec.seed_dir, root.path());
        assert_eq!(default_rec.kind, IdentityKind::Default);

        // Cannot delete default.
        assert!(matches!(
            reg.delete_identity("default"),
            Err(KeyringError::CannotDeleteDefault)
        ));

        // Hydrating & dropping "default" must NEVER delete <root>/.crypto_seed.
        let hydrated = reg.hydrate_seed("default").unwrap();
        assert_eq!(hydrated.node_id(), expected_id);
        drop(hydrated);
        assert!(reg.master_seed_path().exists());
    }

    #[test]
    fn registry_derived_import_hydrate_wipe_and_ephemeral_lifecycle() {
        let settings = fast_settings().with_max_identities(4);
        let root = tempfile::tempdir().unwrap();
        let ext_src = tempfile::tempdir().unwrap();

        // Create an external identity & backup to import.
        let (ext_node_id, armored_backup) = {
            let store = DurableStore::open(ext_src.path()).unwrap();
            let (_, pk) = store.load_or_generate_identity().unwrap();
            let peer_pk = SigningSeed::generate().unwrap().public_key().unwrap();
            store
                .save_peer(&peer_pk, Some("remote-db"), &[], &[], &[])
                .unwrap();
            drop(store);
            let exported =
                export_identity_backup(ext_src.path(), None, "backup-passphrase-123", &settings)
                    .unwrap();
            (pk.node_id(), exported.armored)
        };

        let ephem_state_dir: PathBuf;
        let ephem_seed_dir: PathBuf;
        let worker_node_id: NodeId;
        {
            let mut reg = IdentityRegistry::open(root.path(), settings.clone()).unwrap();
            let default_id = reg.ensure_master_seed().unwrap();
            assert_ne!(default_id, NodeId::ZERO);

            // 1. Create persistent derived child identity.
            let worker = reg.create_derived_identity("worker-1", false).unwrap();
            worker_node_id = worker.node_id;
            assert_ne!(worker.node_id, default_id);
            assert!(!worker.ephemeral);
            // No plaintext .crypto_seed at rest before hydration!
            assert!(!worker.seed_dir.join(ROOT_CRYPTO_SEED_FILE).exists());

            // Hydrate -> DurableStore sees exact NodeId -> Drop wipes .crypto_seed!
            let hydrated_worker = reg.hydrate_seed("worker-1").unwrap();
            assert!(
                hydrated_worker
                    .seed_dir()
                    .join(ROOT_CRYPTO_SEED_FILE)
                    .exists()
            );
            {
                let store = DurableStore::open_with_seed_dir(
                    hydrated_worker.state_dir(),
                    hydrated_worker.seed_dir(),
                )
                .unwrap();
                let (_, pk) = store.load_or_generate_identity().unwrap();
                assert_eq!(pk.node_id(), worker.node_id);
            }
            let worker_seed_file = hydrated_worker.seed_dir().join(ROOT_CRYPTO_SEED_FILE);
            drop(hydrated_worker);
            assert!(
                !worker_seed_file.exists(),
                "hydrated child .crypto_seed must be securely wiped and deleted on drop"
            );

            // 2. Import external .ncmesh-id backup into named slot (wrapped under master key).
            let imported = reg
                .import_identity("prod-import", &armored_backup, "backup-passphrase-123")
                .unwrap();
            assert_eq!(imported.node_id, ext_node_id);
            assert_eq!(imported.kind, IdentityKind::Imported);
            assert!(
                root.path()
                    .join("identities/prod-import/.wrapped_seed")
                    .exists()
            );
            assert!(!imported.seed_dir.join(ROOT_CRYPTO_SEED_FILE).exists());

            // Hydrate imported identity -> exact NodeId & restored peer.
            let hydrated_imp = reg.hydrate_seed("prod-import").unwrap();
            {
                let store = DurableStore::open_with_seed_dir(
                    hydrated_imp.state_dir(),
                    hydrated_imp.seed_dir(),
                )
                .unwrap();
                let (_, pk) = store.load_or_generate_identity().unwrap();
                assert_eq!(pk.node_id(), ext_node_id);
                let peers = store.load_saved_peers().unwrap();
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].name.as_deref(), Some("remote-db"));
            }
            drop(hydrated_imp);
            assert!(!imported.seed_dir.join(ROOT_CRYPTO_SEED_FILE).exists());

            // 3. Ephemeral identity (reaches max_identities=4: default + worker-1 + prod-import + ephem-1).
            let ephem = reg.create_derived_identity("ephem-1", true).unwrap();
            assert!(ephem.ephemeral);
            ephem_state_dir = ephem.state_dir.clone();
            ephem_seed_dir = ephem.seed_dir.clone();
            assert!(ephem_state_dir.exists());

            // Capacity cap enforced (4/4).
            assert!(matches!(
                reg.create_derived_identity("overflow", false),
                Err(KeyringError::LimitExceeded(4))
            ));

            // Hydrate ephemeral and drop -> wipes ephemeral .crypto_seed.
            let h_ephem = reg.hydrate_seed("ephem-1").unwrap();
            assert!(h_ephem.is_ephemeral());
            assert!(ephem_seed_dir.join(ROOT_CRYPTO_SEED_FILE).exists());
            drop(h_ephem);
            assert!(!ephem_seed_dir.join(ROOT_CRYPTO_SEED_FILE).exists());
        }

        // After registry drop, ephemeral directory is completely wiped & removed.
        assert!(!ephem_state_dir.exists());
        assert!(!ephem_seed_dir.exists());

        // Reopen registry from disk: persistent identities survive with identical NodeIds, ephemeral does not.
        let mut reopened = IdentityRegistry::open(root.path(), settings).unwrap();
        assert_eq!(reopened.list_identities().len(), 3);
        assert_eq!(
            reopened.get_identity("worker-1").unwrap().node_id,
            worker_node_id
        );
        assert_eq!(
            reopened.get_identity("prod-import").unwrap().node_id,
            ext_node_id
        );
        assert!(reopened.get_identity("ephem-1").is_none());

        // Re-hydrating after reopen derives exact same NodeIds.
        assert_eq!(
            reopened.hydrate_seed("worker-1").unwrap().node_id(),
            worker_node_id
        );
        assert_eq!(
            reopened.hydrate_seed("prod-import").unwrap().node_id(),
            ext_node_id
        );

        // Delete persistent imported identity removes directory and updates identities.tsv.
        reopened.delete_identity("prod-import").unwrap();
        assert!(reopened.get_identity("prod-import").is_none());
        assert!(!root.path().join("identities/prod-import").exists());
    }

    #[cfg(unix)]
    #[test]
    fn registry_rejects_symlinks_at_root_and_tsv() {
        let settings = fast_settings();
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        assert!(IdentityRegistry::open(&link_dir, settings.clone()).is_err());

        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        let decoy = tmp.path().join("decoy.tsv");
        fs::write(&decoy, "version\t1\n").unwrap();
        std::os::unix::fs::symlink(&decoy, root.join("identities.tsv")).unwrap();
        assert!(IdentityRegistry::open(&root, settings).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn registry_rejects_intermediate_symlinked_identity_dir_on_hydrate_and_delete() {
        let settings = fast_settings();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let attacker = tmp.path().join("attacker");
        fs::create_dir_all(attacker.join("state")).unwrap();
        fs::create_dir_all(attacker.join("seed")).unwrap();
        let sentinel = attacker.join("state/sentinel.txt");
        fs::write(&sentinel, b"do-not-touch").unwrap();

        let mut reg = IdentityRegistry::open(&root, settings.clone()).unwrap();
        reg.create_derived_identity("victim", false).unwrap();

        // Replace `<root>/identities/victim` with a symlink pointing to `attacker`.
        let victim_dir = root.join("identities/victim");
        fs::remove_dir_all(&victim_dir).unwrap();
        std::os::unix::fs::symlink(&attacker, &victim_dir).unwrap();

        // hydrate_seed must refuse and NEVER write `.crypto_seed` into `attacker/seed/`.
        assert!(
            matches!(
                reg.hydrate_seed("victim"),
                Err(KeyringError::InvalidArgument(_)) | Err(KeyringError::Backup(_))
            ),
            "expected symlink rejection on hydrate_seed"
        );
        assert!(
            !attacker.join("seed").join(ROOT_CRYPTO_SEED_FILE).exists(),
            "hydrate_seed must never write .crypto_seed through a symlinked parent"
        );

        // delete_identity must refuse and NEVER create `.store.lock` or delete `attacker` files.
        assert!(matches!(
            reg.delete_identity("victim"),
            Err(KeyringError::InvalidArgument(_))
        ));
        assert!(sentinel.exists(), "attacker sentinel must remain untouched");
        assert!(
            !attacker.join("state/.store.lock").exists(),
            "delete_identity must never touch .store.lock through a symlinked parent"
        );
    }
}
