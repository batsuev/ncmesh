//! Crash-atomic persistence for non-secret desktop VPN metadata.
//!
//! Stores user preferences (`relay_only`, `split_dns`, `cgnat_ipv4`), custom and
//! removed default relays, and per-peer desktop metadata (`node_id` -> friendly
//! label, `can_exit`, active exit flag) in `<state_dir>/vpn_desktop_state.tsv`.
//!
//! Security & durability invariants:
//! - NEVER persists private keys, `.crypto_seed`, invite tokens, `?query` secrets,
//!   or raw `ncmesh://` share URIs.
//! - Writes via crash-atomic `0600` temp file -> `sync_all()` -> `rename` + parent
//!   directory `sync_all()`.
//! - Enforces bounded file size and line count limits from [`VpnSettings`].

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ncmesh::NodeId;
use ncmesh::dns::Hosts;

use crate::router::{sanitize_label, validate_dns_binding_label};
use crate::settings::VpnSettings;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRelay {
    pub addr: String,
    pub is_tcp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedPeer {
    pub node_id: NodeId,
    pub name: String,
    pub can_exit: bool,
    pub is_active_exit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedDnsAlias {
    pub label: String,
    pub node_id: NodeId,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistedDesktopState {
    pub relay_only: Option<bool>,
    pub community_relays_enabled: Option<bool>,
    pub split_dns_enabled: Option<bool>,
    pub cgnat_ipv4_enabled: Option<bool>,
    pub inbound_pairing_allowed: Option<bool>,
    pub custom_relays: Vec<PersistedRelay>,
    pub removed_default_relays: Vec<PersistedRelay>,
    pub peers: Vec<PersistedPeer>,
    pub revoked_peers: Vec<NodeId>,
    pub dns_aliases: Vec<PersistedDnsAlias>,
}

/// Returns the canonical path of the persisted desktop metadata file.
pub fn desktop_state_path(state_dir: &Path, settings: &VpnSettings) -> PathBuf {
    state_dir.join(settings.persistence().state_filename())
}

/// Loads persisted non-secret desktop metadata from `<state_dir>/vpn_desktop_state.tsv`.
///
/// Returns `Ok(None)` if the file does not exist yet.
pub fn load_desktop_state(
    state_dir: &Path,
    settings: &VpnSettings,
) -> io::Result<Option<PersistedDesktopState>> {
    let path = desktop_state_path(state_dir, settings);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "persisted desktop state must be a regular non-symlink file",
        ));
    }

    let pcfg = settings.persistence();
    let max_bytes = pcfg.max_file_bytes();
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "persisted desktop state exceeds max byte limit",
        ));
    }

    let file = File::open(&path)?;
    let mut raw = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "persisted desktop state grew beyond max byte limit",
        ));
    }

    let text = String::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 desktop state"))?;
    parse_tsv(&text, settings).map(Some)
}

/// Atomically writes non-secret desktop metadata to `<state_dir>/vpn_desktop_state.tsv`
/// using a `0600` temp file -> `sync_all()` -> `rename` + parent dir `sync_all()`.
pub fn save_desktop_state(
    state_dir: &Path,
    state: &PersistedDesktopState,
    settings: &VpnSettings,
) -> io::Result<()> {
    ensure_private_dir(state_dir, settings)?;

    let payload = serialize_tsv(state, settings)?;
    let pcfg = settings.persistence();
    if payload.len() > pcfg.max_file_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "serialized desktop state exceeds max byte limit",
        ));
    }

    let target_path = desktop_state_path(state_dir, settings);
    if let Ok(meta) = fs::symlink_metadata(&target_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink or non-regular desktop state file",
        ));
    }

    let tmp_path = unique_temp_path(state_dir, settings)?;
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
        sync_parent_dir(state_dir)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn ensure_private_dir(dir: &Path, settings: &VpnSettings) -> io::Result<()> {
    #[cfg(not(unix))]
    let _ = settings;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "state_dir must be a real non-symlink directory",
                ));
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
        Err(err) => Err(err),
    }
}

fn unique_temp_path(state_dir: &Path, settings: &VpnSettings) -> io::Result<PathBuf> {
    let mut rnd = [0u8; 8];
    ncmesh::random_bytes(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        let _ = write!(hex, "{b:02x}");
    }
    let pcfg = settings.persistence();
    Ok(state_dir.join(format!(
        "{}{hex}{}",
        pcfg.temp_file_prefix(),
        pcfg.temp_file_suffix()
    )))
}

fn sync_parent_dir(dir: &Path) -> io::Result<()> {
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

fn is_safe_tsv_token(s: &str) -> bool {
    !s.is_empty()
        && !s.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\t' | b'\r' | b'\n' | b'\0')
        })
}

fn canonicalize_relay_endpoint(raw: &str, is_tcp: bool, settings: &VpnSettings) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > settings.limits().max_ffi_ident_len()
        || !is_safe_tsv_token(trimmed)
    {
        return None;
    }
    let (ips, hosts) = if is_tcp {
        Hosts::parse(&[], &[trimmed.to_string()], &[]).ok()?
    } else {
        Hosts::parse(&[trimmed.to_string()], &[], &[]).ok()?
    };
    let canonical = if is_tcp {
        ips.tcp
            .first()
            .map(SocketAddr::to_string)
            .or_else(|| hosts.tcp.first().cloned())
    } else {
        ips.udp
            .first()
            .map(SocketAddr::to_string)
            .or_else(|| hosts.udp.first().cloned())
    }?;
    is_safe_tsv_token(&canonical).then_some(canonical)
}

fn serialize_tsv(state: &PersistedDesktopState, settings: &VpnSettings) -> io::Result<String> {
    let pcfg = settings.persistence();
    let lim = settings.limits();
    let mut out = String::with_capacity(pcfg.tsv_initial_capacity());
    let _ = writeln!(out, "version\t{}", pcfg.schema_version());

    if let Some(v) = state.relay_only {
        let _ = writeln!(out, "setting\trelay_only\t{}", if v { 1 } else { 0 });
    }
    if let Some(v) = state.community_relays_enabled {
        let _ = writeln!(
            out,
            "setting\tcommunity_relays_enabled\t{}",
            if v { 1 } else { 0 }
        );
    }
    if let Some(v) = state.split_dns_enabled {
        let _ = writeln!(out, "setting\tsplit_dns\t{}", if v { 1 } else { 0 });
    }
    if let Some(v) = state.cgnat_ipv4_enabled {
        let _ = writeln!(out, "setting\tcgnat_ipv4\t{}", if v { 1 } else { 0 });
    }
    if let Some(v) = state.inbound_pairing_allowed {
        let _ = writeln!(
            out,
            "setting\tinbound_pairing_allowed\t{}",
            if v { 1 } else { 0 }
        );
    }

    let mut seen_custom: HashSet<(bool, String)> = HashSet::new();
    for r in state.custom_relays.iter().take(lim.max_relays()) {
        if let Some(addr) = canonicalize_relay_endpoint(&r.addr, r.is_tcp, settings)
            && seen_custom.insert((r.is_tcp, addr.to_ascii_lowercase()))
        {
            let proto = if r.is_tcp { "tcp" } else { "udp" };
            let _ = writeln!(out, "relay_custom\t{proto}\t{addr}");
        }
    }

    let mut seen_removed: HashSet<(bool, String)> = HashSet::new();
    for r in state.removed_default_relays.iter().take(lim.max_relays()) {
        if let Some(addr) = canonicalize_relay_endpoint(&r.addr, r.is_tcp, settings)
            && seen_removed.insert((r.is_tcp, addr.to_ascii_lowercase()))
        {
            let proto = if r.is_tcp { "tcp" } else { "udp" };
            let _ = writeln!(out, "relay_removed\t{proto}\t{addr}");
        }
    }

    let mut seen_peers: HashSet<NodeId> = HashSet::new();
    let mut has_active_exit = false;
    for peer in state.peers.iter().take(lim.max_peers()) {
        if peer.node_id == NodeId::ZERO || !seen_peers.insert(peer.node_id) {
            continue;
        }
        let clean_name = sanitize_label(&peer.name, settings);
        let safe_name = if is_safe_tsv_token(&clean_name) {
            clean_name
        } else {
            String::new()
        };
        let is_active_exit = peer.is_active_exit && peer.can_exit && !has_active_exit;
        if is_active_exit {
            has_active_exit = true;
        }
        let _ = writeln!(
            out,
            "peer\t{}\t{}\t{}\t{}",
            peer.node_id,
            safe_name,
            if peer.can_exit { 1 } else { 0 },
            if is_active_exit { 1 } else { 0 },
        );
    }

    let mut seen_revoked: HashSet<NodeId> = HashSet::new();
    for &node_id in state.revoked_peers.iter().take(lim.max_revoked_peers()) {
        if node_id == NodeId::ZERO || !seen_revoked.insert(node_id) {
            continue;
        }
        let _ = writeln!(out, "revoked_peer\t{node_id}");
    }

    let max_aliases = settings.dns().max_dns_bindings();
    let mut seen_aliases: HashSet<String> = HashSet::new();
    for alias in state.dns_aliases.iter().take(max_aliases) {
        if alias.node_id == NodeId::ZERO {
            continue;
        }
        let Ok(clean_label) = validate_dns_binding_label(&alias.label, settings) else {
            continue;
        };
        if is_safe_tsv_token(&clean_label) && seen_aliases.insert(clean_label.clone()) {
            let _ = writeln!(out, "dns_alias\t{clean_label}\t{}", alias.node_id);
        }
    }

    Ok(out)
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn parse_proto_is_tcp(raw: &str) -> Option<bool> {
    match raw.trim() {
        "tcp" => Some(true),
        "udp" => Some(false),
        _ => None,
    }
}

fn parse_tsv(text: &str, settings: &VpnSettings) -> io::Result<PersistedDesktopState> {
    let pcfg = settings.persistence();
    let lim = settings.limits();

    let mut state = PersistedDesktopState::default();
    let mut seen_custom: HashSet<(bool, String)> = HashSet::new();
    let mut seen_removed: HashSet<(bool, String)> = HashSet::new();
    let mut seen_peers: HashSet<NodeId> = HashSet::new();
    let mut seen_revoked: HashSet<NodeId> = HashSet::new();
    let mut seen_aliases: HashSet<String> = HashSet::new();
    let max_aliases = settings.dns().max_dns_bindings();
    let mut has_active_exit = false;

    for (line_idx, raw_line) in text.lines().enumerate() {
        if line_idx >= pcfg.max_lines() {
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
                    io::Error::new(io::ErrorKind::InvalidData, "invalid desktop state version")
                })?;
                if ver != pcfg.schema_version() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported desktop state schema version",
                    ));
                }
            }
            ["setting", key, val] => {
                if let Some(flag) = parse_bool_flag(val) {
                    match *key {
                        "relay_only" => state.relay_only = Some(flag),
                        "community_relays_enabled" => state.community_relays_enabled = Some(flag),
                        "split_dns" => state.split_dns_enabled = Some(flag),
                        "cgnat_ipv4" => state.cgnat_ipv4_enabled = Some(flag),
                        "inbound_pairing_allowed" => state.inbound_pairing_allowed = Some(flag),
                        _ => {}
                    }
                }
            }
            ["relay_custom", proto, raw_addr] => {
                if state.custom_relays.len() >= lim.max_relays() {
                    continue;
                }
                if let Some(is_tcp) = parse_proto_is_tcp(proto)
                    && let Some(addr) = canonicalize_relay_endpoint(raw_addr, is_tcp, settings)
                    && seen_custom.insert((is_tcp, addr.to_ascii_lowercase()))
                {
                    state.custom_relays.push(PersistedRelay { addr, is_tcp });
                }
            }
            ["relay_removed", proto, raw_addr] => {
                if state.removed_default_relays.len() >= lim.max_relays() {
                    continue;
                }
                if let Some(is_tcp) = parse_proto_is_tcp(proto)
                    && let Some(addr) = canonicalize_relay_endpoint(raw_addr, is_tcp, settings)
                    && seen_removed.insert((is_tcp, addr.to_ascii_lowercase()))
                {
                    state
                        .removed_default_relays
                        .push(PersistedRelay { addr, is_tcp });
                }
            }
            ["peer", node_id_str, raw_name, can_exit_str, active_exit_str] => {
                if state.peers.len() >= lim.max_peers() {
                    continue;
                }
                let Ok(node_id) = NodeId::from_b64url_or_hex(node_id_str.trim()) else {
                    continue;
                };
                if node_id == NodeId::ZERO || !seen_peers.insert(node_id) {
                    continue;
                }
                let name = sanitize_label(raw_name, settings);
                let can_exit = parse_bool_flag(can_exit_str).unwrap_or(false);
                let requested_active = parse_bool_flag(active_exit_str).unwrap_or(false);
                let is_active_exit = requested_active && can_exit && !has_active_exit;
                if is_active_exit {
                    has_active_exit = true;
                }
                state.peers.push(PersistedPeer {
                    node_id,
                    name,
                    can_exit,
                    is_active_exit,
                });
            }
            ["revoked_peer", node_id_str] => {
                if state.revoked_peers.len() >= lim.max_revoked_peers() {
                    continue;
                }
                let Ok(node_id) = NodeId::from_b64url_or_hex(node_id_str.trim()) else {
                    continue;
                };
                if node_id == NodeId::ZERO || !seen_revoked.insert(node_id) {
                    continue;
                }
                state.revoked_peers.push(node_id);
            }
            ["dns_alias", raw_label, node_id_str] => {
                if state.dns_aliases.len() >= max_aliases {
                    continue;
                }
                let Ok(label) = validate_dns_binding_label(raw_label, settings) else {
                    continue;
                };
                let Ok(node_id) = NodeId::from_b64url_or_hex(node_id_str.trim()) else {
                    continue;
                };
                if node_id == NodeId::ZERO || !seen_aliases.insert(label.clone()) {
                    continue;
                }
                state.dns_aliases.push(PersistedDnsAlias { label, node_id });
            }
            _ => {}
        }
    }

    Ok(state)
}
