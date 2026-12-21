use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

#[cfg(windows)]
mod windows;

use crate::settings::SeedStore;
use crate::{
    NodeId, PublicKey, RootSeed, SigningSeed, canonicalize_socket_addr, random_bytes, sys,
};

/// Root seed filename shared with NormFS / Station (`<data_dir>/.crypto_seed`).
pub const ROOT_CRYPTO_SEED_FILE: &str = ".crypto_seed";

const STORE_LOCK_FILE: &str = ".store.lock";

/// Number of initiator handshake sequence numbers reserved per durable `fsync` lease.
///
/// On sudden crash (`SIGKILL` / power loss), recovery starts at `persisted_ceiling + 1`,
/// guaranteeing strict monotonicity while reducing flash/disk `fsync` wear by `64x`.
/// On graceful shutdown, `flush_leases` checkpoints the exact highest used sequence.
pub const SEQ_LEASE_BATCH: u64 = 64;

static ACTIVE_STORE_PATHS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

#[derive(Clone, Copy, Debug)]
struct SeqLease {
    next: u64,
    ceiling: u64,
}

#[derive(Default)]
struct StoreInner {
    leases: HashMap<NodeId, SeqLease>,
    floors: HashMap<NodeId, u64>,
}

/// Persisted peer identity and learned out-of-list endpoint hints loaded on restart.
#[derive(Clone, Debug)]
pub struct SavedPeer {
    pub public_key: PublicKey,
    pub name: Option<String>,
    pub relays: Vec<SocketAddr>,
    pub tcp_relays: Vec<SocketAddr>,
    pub direct_addrs: Vec<SocketAddr>,
}

/// Crash-safe single-writer durable store for a mesh endpoint's root `.crypto_seed`
/// (from which signing and decryption keys are derived separately), dynamically
/// enrolled peer public keys & relay hints, and per-peer monotonic `seq` / `floor` counters.
///
/// Layout under `root`:
/// - `.store.lock` (exclusive non-blocking writer lock held for lifetime of `DurableStore`)
/// - `.crypto_seed` (32 bytes, mode `0600`, published without replacement)
/// - `identity.pub` (1,952 bytes, derived mesh ML-DSA-65 public key)
/// - `peers/<96-hex-peer-id>.contact` (3,136 bytes, private verification and encapsulation keys)
/// - `peers/<96-hex-peer-id>.meta` (optional name + learned out-of-list relay/direct hints)
/// - `peers/<96-hex-peer-id>.seq` (8-byte big-endian `u64`, reserved initiator seq ceiling)
/// - `peers/<96-hex-peer-id>.floor` (8-byte big-endian `u64`, responder sequence floor)
pub struct DurableStore {
    root: PathBuf,
    canonical_root: PathBuf,
    seed_dir: PathBuf,
    peers_dir: PathBuf,
    _lock_file: File,
    inner: Mutex<StoreInner>,
    seq_disk_writes: AtomicU64,
}

impl Drop for DurableStore {
    fn drop(&mut self) {
        let mut active = ACTIVE_STORE_PATHS.lock().unwrap_or_else(|e| e.into_inner());
        active.remove(&self.canonical_root);
    }
}

impl DurableStore {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        Self::open_with_seed_dir(&root, &root)
    }

    /// Opens `state_dir` for mesh durable state while sharing `<seed_dir>/.crypto_seed`
    /// with an existing Station / NormFS data directory (preserving an existing external
    /// `seed_dir`'s permissions untouched). Enforces one active writer per `state_dir`.
    pub fn open_with_seed_dir(
        state_dir: impl AsRef<Path>,
        seed_dir: impl AsRef<Path>,
    ) -> io::Result<Self> {
        let root = state_dir.as_ref().to_path_buf();
        let seed_dir = seed_dir.as_ref().to_path_buf();
        let peers_dir = root.join("peers");

        ensure_owned_private_dir(&root)?;
        if seed_dir != root {
            ensure_external_dir_exists(&seed_dir)?;
        }
        ensure_owned_private_dir(&peers_dir)?;

        let canonical_root = fs::canonicalize(&root)?;
        let lock_path = root.join(STORE_LOCK_FILE);
        let lock_file = open_and_try_lock(&lock_path)?;

        {
            let mut active = ACTIVE_STORE_PATHS.lock().unwrap_or_else(|e| e.into_inner());
            if !active.insert(canonical_root.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "mesh state directory {} is already open by another DurableStore writer",
                        root.display()
                    ),
                ));
            }
        }

        // The store lock excludes every other writer of these directories.
        // Other stores may still stage a shared seed here, so leave those.
        for dir in [&root, &peers_dir] {
            remove_staged_files(dir, |name| is_staged_file(name) && !is_staged_seed(name));
        }

        Ok(Self {
            root,
            canonical_root,
            seed_dir,
            peers_dir,
            _lock_file: lock_file,
            inner: Mutex::new(StoreInner::default()),
            seq_disk_writes: AtomicU64::new(0),
        })
    }

    /// Reads an already-initialized mesh public key without acquiring `.store.lock`
    /// or modifying directory permissions/files (e.g. for `mesh-node address` while
    /// a live `mesh-node run` daemon holds the exclusive writer lock).
    pub fn read_only_identity(
        state_dir: impl AsRef<Path>,
        seed_dir: Option<&Path>,
    ) -> io::Result<Option<PublicKey>> {
        let root = state_dir.as_ref();
        let sd = seed_dir.unwrap_or(root);
        let seed_path = sd.join(ROOT_CRYPTO_SEED_FILE);
        if seed_path.is_file() {
            let seed = derive_from_root_file(&seed_path)?;
            let pk = seed
                .public_key()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            return Ok(Some(pk));
        }
        reject_standalone_seed(root)?;
        let pub_path = root.join("identity.pub");
        if pub_path.is_file() {
            let raw = fs::read(&pub_path)?;
            let pk = PublicKey::try_from_slice(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            return Ok(Some(pk));
        }
        Ok(None)
    }

    /// Reads persisted peers under `<state_dir>/peers/` without acquiring `.store.lock`.
    pub fn inspect_saved_peers(state_dir: impl AsRef<Path>) -> io::Result<Vec<SavedPeer>> {
        read_saved_peers_from_dir(&state_dir.as_ref().join("peers"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Path to the 32-byte root `.crypto_seed` (`0600`).
    pub fn seed_path(&self) -> PathBuf {
        self.seed_dir.join(ROOT_CRYPTO_SEED_FILE)
    }

    pub fn public_key_path(&self) -> PathBuf {
        self.root.join("identity.pub")
    }

    /// Number of on-disk `.seq` atomic `fsync` writes performed since opening this store.
    pub fn seq_disk_writes(&self) -> u64 {
        self.seq_disk_writes.load(Ordering::Acquire)
    }

    /// Load or atomically publish the common root and derive both identity keys.
    pub fn load_or_generate_identity(&self) -> io::Result<(SigningSeed, PublicKey)> {
        let crypto_seed_path = self.seed_path();
        let pub_path = self.public_key_path();
        remove_stale_seeds(&self.seed_dir);

        let seed = if crypto_seed_path.exists() {
            derive_from_root_file(&crypto_seed_path)?
        } else {
            reject_standalone_seed(&self.root)?;
            create_or_load_root_seed(&crypto_seed_path)?
        };

        let pk = seed
            .public_key()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        atomic_write(&pub_path, pk.as_bytes(), false)?;
        Ok((seed, pk))
    }

    /// Store the confidential two-key pin with the same protection as the seed.
    pub fn write_contact(path: &Path, pk: &PublicKey) -> io::Result<()> {
        let mut raw = pk
            .contact_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let write = atomic_write(path, &raw, true);
        unsafe { sys::mesh_crypto_wipe(raw.as_mut_ptr(), raw.len() as u32) };
        write
    }

    /// Persists a dynamically verified peer public key and any learned out-of-list
    /// relay / direct hints. Self-certifying consistency (`pk.node_id()`) is intrinsic.
    pub fn save_peer(
        &self,
        pk: &PublicKey,
        name: Option<&str>,
        relays: &[SocketAddr],
        tcp_relays: &[SocketAddr],
        direct_addrs: &[SocketAddr],
    ) -> io::Result<()> {
        let pid = pk.node_id();
        let contact_path = self.peers_dir.join(format!("{pid}.contact"));
        Self::write_contact(&contact_path, pk)?;

        let meta_path = self.peers_dir.join(format!("{pid}.meta"));
        let mut meta = String::new();
        if let Some(n) = name
            && !n.trim().is_empty()
        {
            let clean: String = n
                .trim()
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n'))
                .take(64)
                .collect();
            if !clean.is_empty() {
                meta.push_str("name=");
                meta.push_str(&clean);
                meta.push('\n');
            }
        }
        for &r in relays {
            meta.push_str(&format!("relay={}\n", canonicalize_socket_addr(r)));
        }
        for &tr in tcp_relays {
            meta.push_str(&format!("tcp={}\n", canonicalize_socket_addr(tr)));
        }
        for &d in direct_addrs {
            meta.push_str(&format!("direct={}\n", canonicalize_socket_addr(d)));
        }
        if !meta.is_empty() || meta_path.exists() {
            atomic_write(&meta_path, meta.as_bytes(), false)?;
        }
        Ok(())
    }

    pub async fn save_peer_async(
        self: &Arc<Self>,
        pk: PublicKey,
        name: Option<String>,
        relays: Vec<SocketAddr>,
        tcp_relays: Vec<SocketAddr>,
        direct_addrs: Vec<SocketAddr>,
    ) -> io::Result<()> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            store.save_peer(&pk, name.as_deref(), &relays, &tcp_relays, &direct_addrs)
        })
        .await
        .map_err(|e| io::Error::other(format!("save_peer task failed: {e}")))?
    }

    /// Load two-key pins from `peers/*.contact` and check each ID against its filename.
    pub fn load_saved_peers(&self) -> io::Result<Vec<SavedPeer>> {
        read_saved_peers_from_dir(&self.peers_dir)
    }

    fn try_take_cached_seq(&self, peer_id: &NodeId) -> Option<u64> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = guard.leases.get_mut(peer_id)
            && lease.next <= lease.ceiling
        {
            let seq = lease.next;
            lease.next += 1;
            return Some(seq);
        }
        None
    }

    /// Reserves the next strictly increasing handshake sequence number (`>= 1`) for `peer_id`,
    /// amortizing disk `fsync`s across `SEQ_LEASE_BATCH` (`64`) reservations.
    pub fn reserve_next_seq(&self, peer_id: &NodeId) -> io::Result<u64> {
        if let Some(seq) = self.try_take_cached_seq(peer_id) {
            return Ok(seq);
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = guard.leases.get_mut(peer_id)
            && lease.next <= lease.ceiling
        {
            let seq = lease.next;
            lease.next += 1;
            return Ok(seq);
        }

        let path = self.peers_dir.join(format!("{peer_id}.seq"));
        let disk_val = read_u64_or(&path, 0)?;
        let base_used = match guard.leases.get(peer_id) {
            Some(lease) => lease.ceiling.max(disk_val),
            None => disk_val,
        };
        let max_safe = u64::MAX - 2;
        if base_used >= max_safe {
            return Err(io::Error::other("handshake sequence space exhausted"));
        }
        let new_ceiling = base_used.saturating_add(SEQ_LEASE_BATCH).min(max_safe);
        atomic_write(&path, &new_ceiling.to_be_bytes(), true)?;
        self.seq_disk_writes.fetch_add(1, Ordering::Release);

        let seq = base_used + 1;
        guard.leases.insert(
            *peer_id,
            SeqLease {
                next: seq + 1,
                ceiling: new_ceiling,
            },
        );
        Ok(seq)
    }

    pub async fn reserve_next_seq_async(self: &Arc<Self>, peer_id: NodeId) -> io::Result<u64> {
        if let Some(seq) = self.try_take_cached_seq(&peer_id) {
            return Ok(seq);
        }
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.reserve_next_seq(&peer_id))
            .await
            .map_err(|e| io::Error::other(format!("sequence persistence task failed: {e}")))?
    }

    pub fn flush_leases(&self) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (peer_id, lease) in &mut guard.leases {
            let highest_used = lease.next.saturating_sub(1);
            if highest_used < lease.ceiling {
                let path = self.peers_dir.join(format!("{peer_id}.seq"));
                let disk_val = read_u64_or(&path, 0)?;
                // Never roll back a higher ceiling observed on disk.
                if disk_val <= lease.ceiling {
                    atomic_write(&path, &highest_used.to_be_bytes(), true)?;
                    self.seq_disk_writes.fetch_add(1, Ordering::Release);
                    lease.ceiling = highest_used;
                } else {
                    lease.ceiling = disk_val;
                    lease.next = disk_val.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    pub async fn flush_leases_async(self: &Arc<Self>) -> io::Result<()> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.flush_leases())
            .await
            .map_err(|e| io::Error::other(format!("flush_leases task failed: {e}")))?
    }

    pub fn load_floor(&self, peer_id: &NodeId) -> io::Result<u64> {
        let path = self.peers_dir.join(format!("{peer_id}.floor"));
        let val = read_u64_or(&path, 1)?.max(1);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.floors.entry(*peer_id).or_insert(val);
        *entry = (*entry).max(val);
        Ok(*entry)
    }

    pub fn raise_floor(&self, peer_id: &NodeId, floor: u64) -> io::Result<()> {
        let target = floor.max(1);
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&cached) = guard.floors.get(peer_id)
                && cached >= target
            {
                return Ok(());
            }
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.peers_dir.join(format!("{peer_id}.floor"));
        let disk_cur = read_u64_or(&path, 1)?.max(1);
        let current = guard
            .floors
            .get(peer_id)
            .copied()
            .unwrap_or(1)
            .max(disk_cur);
        if target > current {
            atomic_write(&path, &target.to_be_bytes(), true)?;
            guard.floors.insert(*peer_id, target);
        } else {
            guard.floors.insert(*peer_id, current);
        }
        Ok(())
    }

    pub async fn raise_floor_async(
        self: &Arc<Self>,
        peer_id: NodeId,
        floor: u64,
    ) -> io::Result<()> {
        let target = floor.max(1);
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&cached) = guard.floors.get(&peer_id)
                && cached >= target
            {
                return Ok(());
            }
        }
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.raise_floor(&peer_id, target))
            .await
            .map_err(|e| io::Error::other(format!("floor persistence task failed: {e}")))?
    }
}

fn read_saved_peers_from_dir(peers_dir: &Path) -> io::Result<Vec<SavedPeer>> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(peers_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(err) => return Err(err),
    };
    for entry_res in entries {
        let entry = entry_res?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("contact") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(expected_id) = NodeId::from_hex(stem) else {
            continue;
        };
        let raw = fs::read(&path)?;
        let Ok(public_key) = PublicKey::from_contact_bytes(&raw) else {
            continue;
        };
        if public_key.node_id() != expected_id {
            continue;
        }

        let mut name = None;
        let mut relays = Vec::new();
        let mut tcp_relays = Vec::new();
        let mut direct_addrs = Vec::new();
        let meta_path = peers_dir.join(format!("{expected_id}.meta"));
        if let Ok(meta_str) = fs::read_to_string(&meta_path) {
            for line in meta_str.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k {
                        "name" if !v.trim().is_empty() => name = Some(v.trim().to_string()),
                        "relay" => {
                            if let Ok(a) = v.trim().parse::<SocketAddr>() {
                                let c = canonicalize_socket_addr(a);
                                if !relays.contains(&c) {
                                    relays.push(c);
                                }
                            }
                        }
                        "tcp" => {
                            if let Ok(a) = v.trim().parse::<SocketAddr>() {
                                let c = canonicalize_socket_addr(a);
                                if !tcp_relays.contains(&c) {
                                    tcp_relays.push(c);
                                }
                            }
                        }
                        "direct" => {
                            if let Ok(a) = v.trim().parse::<SocketAddr>() {
                                let c = canonicalize_socket_addr(a);
                                if !direct_addrs.contains(&c) {
                                    direct_addrs.push(c);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        out.push(SavedPeer {
            public_key,
            name,
            relays,
            tcp_relays,
            direct_addrs,
        });
    }
    out.sort_by_key(|p| p.public_key.node_id().0);
    Ok(out)
}

fn open_and_try_lock(lock_path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    let f = windows::create_file(lock_path, true)?;
    #[cfg(not(windows))]
    let f = {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(lock_path)?
    };
    #[cfg(windows)]
    reject_reparse_point(&f.metadata()?)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "store lock must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let rc = unsafe { sys::mesh_ffi_try_lock_fd(f.as_raw_fd()) };
        if rc != 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "mesh state lock {} is already held by another process",
                    lock_path.display()
                ),
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let rc = unsafe { sys::mesh_ffi_try_lock_handle(f.as_raw_handle()) };
        if rc != 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "mesh state lock {} is already held by another process",
                    lock_path.display()
                ),
            ));
        }
    }
    Ok(f)
}

#[cfg(windows)]
fn open_reparse_point(opts: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(windows)]
fn reject_reparse_point(meta: &fs::Metadata) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    if meta.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected reparse point",
        ));
    }
    Ok(())
}

fn read_exact_seed_file(
    path: &Path,
    label: &str,
    out: &mut [u8; sys::MESH_SEED_SIZE],
) -> io::Result<()> {
    use std::io::Read;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    open_reparse_point(&mut opts);
    let mut f = opts.open(path)?;
    #[cfg(windows)]
    reject_reparse_point(&f.metadata()?)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must be a regular file"),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata()?.permissions().mode() & 0o077 != 0 {
            log::warn!("{label} has group or other permissions. Restrict it to the owner.");
        }
    }

    if f.metadata()?.len() != out.len() as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label} must be exactly 32 bytes"),
        ));
    }
    f.read_exact(out)
}

// Never generate a different identity over a signing-only store.
fn reject_standalone_seed(root: &Path) -> io::Result<()> {
    match fs::symlink_metadata(root.join("identity.seed")) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a standalone signing seed is not a two-key identity",
        )),
    }
}

fn derive_from_root_file(path: &Path) -> io::Result<SigningSeed> {
    let mut root = RootSeed([0; sys::MESH_SEED_SIZE]);
    read_exact_seed_file(path, ROOT_CRYPTO_SEED_FILE, &mut root.0)?;
    Ok(SigningSeed::derive_from_root(&root.0))
}

/// Matches the names used by `write_staged` and the Go peer.
fn is_staged_file(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_suffix(".tmp"))
    else {
        return false;
    };
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    stem.strip_prefix("mesh-").is_some_and(hex)
        || stem
            .rsplit_once('.')
            .is_some_and(|(file, suffix)| !file.is_empty() && suffix.len() == 16 && hex(suffix))
}

fn is_staged_seed(name: &str) -> bool {
    is_staged_file(name)
        && name[1..]
            .strip_prefix(ROOT_CRYPTO_SEED_FILE)
            .is_some_and(|rest| rest.len() == ".0123456789abcdef.tmp".len())
}

/// Removes staging files left by a crash. The caller must know that no live
/// writer owns a matching file. A failure must not stop the store from opening.
fn remove_staged_files(dir: &Path, stale: impl Fn(&str) -> bool) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            log::warn!("cannot check for interrupted state writes: {err}");
            return;
        }
    };
    for entry in entries.flatten() {
        if entry.file_name().to_str().is_some_and(&stale)
            && entry.file_type().is_ok_and(|t| t.is_file())
            && let Err(err) = fs::remove_file(entry.path())
            && err.kind() != io::ErrorKind::NotFound
        {
            log::warn!("cannot remove an interrupted state write: {err}");
        }
    }
}

/// Creators hold the seed directory lock while a named staging file exists.
fn remove_stale_seeds(dir: &Path) {
    #[cfg(unix)]
    if let Some(_lock) = lock_seed_dir(dir, 1) {
        remove_staged_files(dir, is_staged_seed);
    }
    #[cfg(not(unix))]
    remove_staged_files(dir, |name| {
        is_staged_seed(name)
            && fs::symlink_metadata(dir.join(name))
                .and_then(|meta| meta.modified())
                .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > SeedStore::stale_age()))
    });
}

/// Locks the directory itself, so a shared one gains no extra file. Returns
/// `None` if the filesystem has no locks or another process keeps this one.
#[cfg(unix)]
fn lock_seed_dir(dir: &Path, attempts: u32) -> Option<File> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(dir)
        .ok()?;
    for attempt in 1..=attempts {
        // SAFETY: the descriptor is open for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(file);
        }
        let err = io::Error::last_os_error().kind();
        if !matches!(err, io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
            return None;
        }
        if attempt < attempts {
            std::thread::sleep(SeedStore::lock_retry());
        }
    }
    None
}

/// Last resort for filesystems without an exclusive rename or hard links. The
/// caller must hold the seed directory lock, which every mesh creator takes.
#[cfg(unix)]
fn publish_locked(tmp: &Path, path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => fs::rename(tmp, path),
        Err(err) => Err(err),
    }
}

/// Prefer an atomic exclusive rename, including on volumes without hard links.
/// Every fallback must also fail if another creator published the seed first.
fn publish_seed(tmp: &Path, path: &Path, _locked: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let from = CString::new(tmp.as_os_str().as_bytes())?;
        let to = CString::new(path.as_os_str().as_bytes())?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                1u32,
            )
        };
        #[cfg(target_vendor = "apple")]
        let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)
        ) {
            return Err(err);
        }
    }
    #[cfg(windows)]
    {
        windows::publish(tmp, path)
    }
    #[cfg(not(windows))]
    {
        match fs::hard_link(tmp, path) {
            Ok(()) => fs::remove_file(tmp),
            #[cfg(unix)]
            Err(err) if _locked && err.kind() != io::ErrorKind::AlreadyExists => {
                publish_locked(tmp, path)
            }
            Err(err) => Err(err),
        }
    }
}

fn write_root_seed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // When supported, an interrupted writer leaves no named plaintext
    // staging file. linkat publishes the synced inode without replacement.
    #[cfg(target_os = "linux")]
    if let Some(parent) = path.parent() {
        use std::{
            ffi::CString,
            os::{
                fd::AsRawFd,
                unix::{ffi::OsStrExt, fs::OpenOptionsExt},
            },
        };
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_TMPFILE)
            .open(parent)
        {
            f.write_all(bytes)?;
            f.sync_all()?;
            let to = CString::new(path.as_os_str().as_bytes())?;
            // SAFETY: f is live and both path strings are NUL-terminated.
            if unsafe {
                libc::linkat(
                    f.as_raw_fd(),
                    c"".as_ptr(),
                    libc::AT_FDCWD,
                    to.as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            } == 0
            {
                return sync_parent_dir(parent);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                return Err(err);
            }
        }
    }
    stage_seed(path, bytes, publish_seed)
}

fn stage_seed(
    path: &Path,
    bytes: &[u8],
    publish: impl FnOnce(&Path, &Path, bool) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(unix)]
    let lock = path
        .parent()
        .and_then(|dir| lock_seed_dir(dir, SeedStore::lock_attempts()));
    #[cfg(not(unix))]
    let lock = None::<File>;
    write_staged(path, bytes, true, |tmp| publish(tmp, path, lock.is_some()))
}

fn create_or_load_root_seed(path: &Path) -> io::Result<SigningSeed> {
    let root = RootSeed::generate().map_err(|e| io::Error::other(e.to_string()))?;
    match write_root_seed(path, &root.0) {
        Ok(()) => Ok(SigningSeed::derive_from_root(&root.0)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => derive_from_root_file(path),
        Err(e) => Err(e),
    }
}

/// Restore private permissions on the state root and its peers directory on every open.
fn ensure_owned_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)?;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    windows::ensure_dir(path, windows::Directory::Owned)?;
    #[cfg(not(any(unix, windows)))]
    fs::create_dir_all(path)?;
    Ok(())
}

/// Ensures an external `--seed-dir` exists without ever altering permissions on an
/// already-existing directory (preserving Station service group permissions such as `0750`).
fn ensure_external_dir_exists(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        #[cfg(windows)]
        reject_reparse_point(&fs::symlink_metadata(path)?)?;
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)?;
    }
    #[cfg(windows)]
    windows::ensure_dir(path, windows::Directory::External)?;
    #[cfg(not(any(unix, windows)))]
    fs::create_dir_all(path)?;
    Ok(())
}

fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

fn read_u64_or(path: &Path, default: u64) -> io::Result<u64> {
    match fs::read(path) {
        Ok(bytes) => {
            let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected 8-byte u64 in {}", path.display()),
                )
            })?;
            Ok(u64::from_be_bytes(arr))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(default),
        Err(err) => Err(err),
    }
}

fn atomic_write(path: &Path, data: &[u8], secret_perms: bool) -> io::Result<()> {
    write_staged(path, data, secret_perms, |tmp| fs::rename(tmp, path))
}

fn write_staged(
    path: &Path,
    data: &[u8],
    _secret_perms: bool,
    publish: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let mut suffix = [0u8; 8];
    random_bytes(&mut suffix).map_err(|e| io::Error::other(e.to_string()))?;
    let hex_suffix = u64::from_be_bytes(suffix);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.{hex_suffix:016x}.tmp"));

    #[cfg(windows)]
    let staged = windows::create_file(&tmp_path, false);
    #[cfg(not(windows))]
    let staged = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if _secret_perms { 0o600 } else { 0o644 });
        }
        opts.open(&tmp_path)
    };
    let mut f = staged.map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            io::Error::other("temporary state filename collision")
        } else {
            err
        }
    })?;
    let write_res = (|| -> io::Result<()> {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        publish(&tmp_path)?;
        sync_parent_dir(parent)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(unix))]
    use std::time::Duration;

    #[test]
    fn saved_contact_requires_both_keys() {
        let dir = tempfile::tempdir().unwrap();
        let store = DurableStore::open(dir.path()).unwrap();
        let pk = SigningSeed::generate().unwrap().public_key().unwrap();
        let path = store.peers_dir.join(format!("{}.contact", pk.node_id()));
        fs::write(&path, pk.as_bytes()).unwrap();
        assert!(store.load_saved_peers().unwrap().is_empty());
        store.save_peer(&pk, None, &[], &[], &[]).unwrap();
        let saved = store.load_saved_peers().unwrap();
        assert_eq!(saved.len(), 1);
        assert!(saved[0].public_key == pk);
        assert!(PublicKey::try_from_slice(&pk.contact_bytes().unwrap()).is_err());
    }

    #[test]
    fn standalone_seed_cannot_silently_change_identity() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("identity.seed");
        fs::write(&file, [1; 32]).unwrap();
        let store = DurableStore::open(dir.path()).unwrap();
        assert!(DurableStore::read_only_identity(dir.path(), None).is_err());
        assert!(store.load_or_generate_identity().is_err());
        assert!(!store.seed_path().exists());
        assert!(!store.public_key_path().exists());
        assert!(fs::read(file).unwrap() == [1; 32]);
    }

    #[test]
    fn concurrent_stores_publish_one_complete_seed() {
        let dir = tempfile::tempdir().unwrap();
        let stores: Vec<_> = (0..16)
            .map(|i| {
                DurableStore::open_with_seed_dir(dir.path().join(i.to_string()), dir.path())
                    .unwrap()
            })
            .collect();
        let gate = std::sync::Barrier::new(stores.len());
        std::thread::scope(|scope| {
            let jobs: Vec<_> = stores
                .iter()
                .map(|store| {
                    scope.spawn(|| {
                        gate.wait();
                        store.load_or_generate_identity().unwrap().1
                    })
                })
                .collect();
            let mut keys = jobs.into_iter().map(|job| job.join().unwrap());
            let first = keys.next().unwrap();
            assert!(keys.all(|k| k == first));
        });
        let meta = fs::metadata(stores[0].seed_path()).unwrap();
        assert_eq!(meta.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), stores.len() + 1);
    }

    #[test]
    fn failed_publication_leaves_no_seed_and_invalid_seed_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ROOT_CRYPTO_SEED_FILE);
        let failure = write_staged(&path, &[], true, |_| Err(io::Error::other("interrupted")));
        assert!(failure.is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        File::create(&path).unwrap();
        assert!(
            matches!(create_or_load_root_seed(&path),Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
    }

    // Exercises the path for filesystems without exclusive rename or links.
    #[cfg(unix)]
    #[test]
    fn locked_publication_has_one_winner_without_exclusive_rename() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ROOT_CRYPTO_SEED_FILE);
        let gate = std::sync::Barrier::new(16);
        let wins = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for i in 0..16u8 {
                let (path, gate, wins) = (&path, &gate, &wins);
                scope.spawn(move || {
                    gate.wait();
                    let result = stage_seed(path, &[i; 32], |tmp, path, locked| {
                        assert!(locked);
                        publish_locked(tmp, path)
                    });
                    match result {
                        Ok(()) => {
                            wins.fetch_add(1, Ordering::Relaxed);
                            assert!(fs::read(path).unwrap() == [i; 32]);
                        }
                        Err(err) => assert_eq!(err.kind(), io::ErrorKind::AlreadyExists),
                    }
                });
            }
        });
        assert_eq!(wins.into_inner(), 1);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_writes_are_removed_but_live_and_foreign_files_stay() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        let state = dir.path().join("state");
        fs::create_dir_all(state.join("peers")).unwrap();
        fs::create_dir(&shared).unwrap();
        let seed_tmp = "..crypto_seed.0123456789abcdef.tmp";
        let stale = [
            state.join(".identity.pub.0123456789abcdef.tmp"),
            state.join(".mesh-12345.tmp"),
            state.join("peers/.a.contact.0123456789abcdef.tmp"),
        ];
        let keep = [
            // Another store may use this state directory as its seed directory.
            state.join(seed_tmp),
            state.join(".mesh-notes.tmp"),
            shared.join(".identity.pub.0123456789abcdef.tmp"),
            shared.join(".crypto_seed.0123456789abcdef.tmp"),
            shared.join("..crypto_seed.backup.tmp"),
        ];
        for path in stale.iter().chain(&keep) {
            fs::write(path, [1; 32]).unwrap();
        }
        fs::write(shared.join(seed_tmp), [1; 32]).unwrap();
        std::os::unix::fs::symlink(&keep[1], shared.join("..crypto_seed.1111111111111111.tmp"))
            .unwrap();

        let store = DurableStore::open_with_seed_dir(&state, &shared).unwrap();
        assert!(stale.iter().all(|path| !path.exists()));
        // A creator is still publishing while it holds the directory lock.
        let creator = lock_seed_dir(&shared, 1).unwrap();
        store.load_or_generate_identity().unwrap();
        assert!(shared.join(seed_tmp).exists());
        drop(creator);
        store.load_or_generate_identity().unwrap();
        assert!(!shared.join(seed_tmp).exists());
        assert!(keep.iter().all(|path| path.exists()));
        assert!(fs::read(store.seed_path()).unwrap().len() == 32);
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlinked_private_directory() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(other.path(), &link).unwrap();
        assert!(DurableStore::open(&link).is_err());
        assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn reject_fifo_seed() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let store = DurableStore::open(dir.path()).unwrap();
        let path = std::ffi::CString::new(store.seed_path().as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(store.load_or_generate_identity().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn seed_publication_preserves_the_winner_and_shared_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o750)).unwrap();
        let store = DurableStore::open_with_seed_dir(dir.path().join("state"), &shared).unwrap();
        let path = store.seed_path();
        let winner = [1; 32];
        let result = write_staged(&path, &[2; 32], true, |tmp| {
            assert_eq!(fs::metadata(tmp)?.permissions().mode() & 0o777, 0o600);
            write_root_seed(&path, &winner)?;
            publish_seed(tmp, &path, false)
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(fs::read(&path).unwrap() == winner);
        assert_eq!(fs::read_dir(&shared).unwrap().count(), 1);
        assert_eq!(
            fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o750
        );
    }

    #[cfg(unix)]
    struct RestoreMode<'a> {
        path: &'a Path,
        mode: u32,
        armed: bool,
    }

    #[cfg(unix)]
    impl<'a> RestoreMode<'a> {
        fn make_unreadable(path: &'a Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            Self {
                path,
                mode,
                armed: true,
            }
        }

        fn restore(mut self) {
            use std::os::unix::fs::PermissionsExt;
            self.armed = false;
            fs::set_permissions(self.path, fs::Permissions::from_mode(self.mode)).unwrap();
        }
    }

    #[cfg(unix)]
    impl Drop for RestoreMode<'_> {
        fn drop(&mut self) {
            if self.armed {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(self.path, fs::Permissions::from_mode(self.mode));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_seed_fails_and_never_makes_a_new_identity() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let store = DurableStore::open(dir.path()).unwrap();
        let (_, first_pk) = store.load_or_generate_identity().unwrap();
        let seed_path = store.seed_path();
        let pub_path = store.public_key_path();
        let seed_before = fs::read(&seed_path).unwrap();
        let pub_before = fs::read(&pub_path).unwrap();
        drop(store);

        let guard = RestoreMode::make_unreadable(&seed_path);
        let store = DurableStore::open(dir.path()).unwrap();
        let err = store
            .load_or_generate_identity()
            .err()
            .expect("unreadable seed must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");
        assert_eq!(fs::read(&pub_path).unwrap(), pub_before);

        guard.restore();
        assert_eq!(fs::read(&seed_path).unwrap(), seed_before);
        let (_, again_pk) = store.load_or_generate_identity().unwrap();
        assert!(again_pk == first_pk);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_floor_is_an_error_not_zero() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let peer = NodeId([0x42; sys::MESH_ID_SIZE]);
        let store = DurableStore::open(dir.path()).unwrap();
        store.raise_floor(&peer, 7).unwrap();
        let floor_path = store.peers_dir.join(format!("{peer}.floor"));
        drop(store);

        let store = DurableStore::open(dir.path()).unwrap();
        let guard = RestoreMode::make_unreadable(&floor_path);

        let err = store
            .load_floor(&peer)
            .expect_err("unreadable floor must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");

        let err = store
            .raise_floor(&peer, 3)
            .expect_err("raise_floor on unreadable file must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");

        guard.restore();
        assert_eq!(fs::read(&floor_path).unwrap(), 7u64.to_be_bytes());
        assert_eq!(store.load_floor(&peer).unwrap(), 7);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_sequence_file_never_restarts_the_counter() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let peer = NodeId([0x42; sys::MESH_ID_SIZE]);
        let store = DurableStore::open(dir.path()).unwrap();
        let _ = store.reserve_next_seq(&peer).unwrap();
        let _ = store.reserve_next_seq(&peer).unwrap();
        let last = store.reserve_next_seq(&peer).unwrap();
        let seq_path = store.peers_dir.join(format!("{peer}.seq"));
        drop(store);

        let store = DurableStore::open(dir.path()).unwrap();
        let guard = RestoreMode::make_unreadable(&seq_path);

        let err = store
            .reserve_next_seq(&peer)
            .expect_err("unreadable sequence file must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");

        guard.restore();
        let next = store.reserve_next_seq(&peer).unwrap();
        assert!(next > last, "expected {next} > {last}");
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlinked_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_LOCK_FILE);
        std::os::unix::fs::symlink(dir.path().join("other"), path).unwrap();
        assert!(DurableStore::open(dir.path()).is_err());
        assert!(!dir.path().join("other").exists());
    }

    fn peer_id() -> NodeId {
        SigningSeed::generate()
            .unwrap()
            .public_key()
            .unwrap()
            .node_id()
    }

    #[test]
    fn second_writer_is_refused_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = DurableStore::open(dir.path()).unwrap();
        let err = DurableStore::open(dir.path()).err().expect("second writer");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(first);
        DurableStore::open(dir.path()).unwrap();
    }

    #[test]
    fn identity_survives_a_non_ascii_state_path() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("каталог-状态-データ");
        let store = DurableStore::open(&state).unwrap();
        let (_, first) = store.load_or_generate_identity().unwrap();
        assert!(state.join(ROOT_CRYPTO_SEED_FILE).is_file());
        assert!(state.join("identity.pub").is_file());
        drop(store);
        let store = DurableStore::open(&state).unwrap();
        let (_, again) = store.load_or_generate_identity().unwrap();
        assert!(first == again);
    }

    // A foreign reader without delete sharing can block the replacement on
    // Windows. Either way the floor must stay valid and no staging file remain.
    #[test]
    fn floor_overwrite_while_a_reader_holds_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = DurableStore::open(dir.path()).unwrap();
        let peer = peer_id();
        store.raise_floor(&peer, 5).unwrap();
        let path = store.peers_dir.join(format!("{peer}.floor"));

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(
                windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                    | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            );
        }
        let mut reader = opts.open(&path).unwrap();
        let mut held = [0u8; 8];
        io::Read::read_exact(&mut reader, &mut held).unwrap();
        assert_eq!(u64::from_be_bytes(held), 5);

        let raised = store.raise_floor(&peer, 7);
        #[cfg(not(windows))]
        raised.as_ref().unwrap();
        drop(reader);

        let expected = if raised.is_ok() { 7 } else { 5 };
        assert_eq!(store.load_floor(&peer).unwrap(), expected);
        let on_disk = u64::from_be_bytes(fs::read(&path).unwrap().try_into().unwrap());
        assert_eq!(on_disk, expected);

        store.raise_floor(&peer, 9).unwrap();
        assert_eq!(store.load_floor(&peer).unwrap(), 9);
        // Opening a store sweeps staging files, so look before reopening.
        let staged: Vec<_> = fs::read_dir(&store.peers_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(staged.is_empty(), "left staged files: {staged:?}");
        drop(store);
        let store = DurableStore::open(dir.path()).unwrap();
        assert_eq!(store.load_floor(&peer).unwrap(), 9);
    }

    // Windows cannot lock a seed directory, so only the age marks a file as abandoned.
    #[cfg(not(unix))]
    #[test]
    fn staged_seeds_are_removed_only_when_old() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let fresh = shared.join("..crypto_seed.0123456789abcdef.tmp");
        let old = shared.join("..crypto_seed.fedcba9876543210.tmp");
        let foreign = shared.join("..crypto_seed.backup.tmp");
        for path in [&fresh, &old, &foreign] {
            fs::write(path, [1; 32]).unwrap();
        }
        assert!(is_staged_seed(&old.file_name().unwrap().to_string_lossy()));
        assert!(is_staged_seed(
            &fresh.file_name().unwrap().to_string_lossy()
        ));
        assert!(!is_staged_seed(
            &foreign.file_name().unwrap().to_string_lossy()
        ));
        let aged =
            std::time::SystemTime::now() - SeedStore::stale_age() - Duration::from_secs(3600);
        for path in [&old, &foreign] {
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.set_modified(aged).unwrap();
        }

        let store = DurableStore::open_with_seed_dir(&state, &shared).unwrap();
        store.load_or_generate_identity().unwrap();
        assert!(fresh.exists());
        assert!(!old.exists());
        assert!(foreign.exists());
        assert!(store.seed_path().is_file());
    }

    #[cfg(windows)]
    fn link_file(target: &Path, link: &Path) {
        if let Err(err) = std::os::windows::fs::symlink_file(target, link) {
            if err.raw_os_error() == Some(1314) {
                panic!(
                    "creating Windows file symlink failed with ERROR_PRIVILEGE_NOT_HELD (1314): \
                     enable Developer Mode or grant SeCreateSymbolicLinkPrivilege: {err}"
                );
            }
            panic!("symlink_file({target:?}, {link:?}) failed: {err}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn reject_symlinked_seed_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere.seed");
        fs::write(&target, [7; 32]).unwrap();
        let store = DurableStore::open(dir.path().join("state")).unwrap();
        link_file(&target, &store.seed_path());
        assert!(store.load_or_generate_identity().is_err());
        assert!(!store.public_key_path().exists());
        assert!(fs::read(&target).unwrap() == [7; 32]);
    }

    #[cfg(windows)]
    #[test]
    fn reject_symlinked_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere.lock");
        fs::write(&target, b"").unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        link_file(&target, &state.join(STORE_LOCK_FILE));
        assert!(DurableStore::open(&state).is_err());
        assert_eq!(fs::metadata(&target).unwrap().len(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn reject_junction_seed_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let junction = dir.path().join("junction");
        fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(DurableStore::open_with_seed_dir(dir.path().join("state"), &junction).is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }
}
