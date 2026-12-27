//! Simultaneous Multi-Identity Single-`utun` Hub (`MultiIdentityHub`).
//!
//! Security & architecture invariants:
//! - Owns ONE [`IdentityRegistry`] rooted at a single 32-byte master seed (`<seed_dir>/.crypto_seed`).
//!   Child identities are deterministically derived via `HMAC-SHA-384` and imported identities
//!   are AEAD-wrapped at rest under keys derived from that same single master seed.
//! - Manages `1..=max_identities` simultaneously running [`VpnEngine`] instances sharing ONE
//!   conflict-free [`AddressSpacePlan`] and ONE Tokio runtime thread pool.
//! - `"default"` always maps directly to `<state_dir>` / `<seed_dir>` for 100% backward compatibility.
//! - Single-`utun` L3 packet dispatch:
//!   - Unified `*.mesh` split-DNS across all active identities (`<peer>.<identity>.mesh`,
//!     `<alias>.mesh`, and `<peer>.mesh` with `"default"` first).
//!   - Direct source match (`src_ip == I.local_ip` and `I` owns `dst_ip`) routes into `I` with
//!     zero translation.
//!   - Default/sibling-source auto-translation (`src_ip == S.local_ip` and `dst_ip` uniquely
//!     belongs to active identity `T`) records a bounded reverse NAT flow `(T, proto, l4_id, dst_ip)
//!     -> orig_src_ip`, rewrites `src_ip -> T.local_ip` with exact RFC 1624 L3/L4 checksums, and
//!     restores `dst_ip -> orig_src_ip` on `T`'s anti-spoof-validated inbound reply.
//!   - Ambiguous matches (`>= 2` non-source active identities own `dst_ip`) are dropped cleanly
//!     and logged — NEVER silently leaking under the wrong identity.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ncmesh::NodeId;

use crate::addr_space::{
    AddressSpacePlan, candidate_local_ips, merge_occupied_ranges, parse_occupied_cidrs,
    probe_host_occupied_ranges, select_address_space,
};
use crate::engine::{HubIdentityMetrics, InboundCallback, VpnConfig, VpnEngine, VpnError};
use crate::identity_backup::{
    BackupError, ExportIdentityResult, ImportIdentityResult, decode_armored_backup,
    export_identity_backup as backup_export_dir, import_identity_backup as backup_import_dir,
};
use crate::identity_keyring::{
    HydratedSeed, IdentityKind, IdentityRecord, IdentityRegistry, KeyringError,
    validate_identity_id,
};
use crate::json::JsonWriter;
use crate::packet::{
    DnsLookup, IpVersion, ParsedPacket, SplitDnsOutcome, maybe_answer_mesh_dns, parse_ip_packet,
    translate_ipv4_packet, translate_ipv6_packet,
};
use crate::router::{DnsBinding, LocalIdentity, OutboundRoute};
use crate::settings::VpnSettings;
use crate::snapshot::HubSnapshotExtras;

const IP_PROTO_ICMPV4: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ICMPV6: u8 = 58;

fn map_keyring_err(err: KeyringError) -> VpnError {
    match err {
        KeyringError::InvalidArgument(_) => VpnError::InvalidArgument("invalid identity argument"),
        KeyringError::NotFound(_) => VpnError::NotFound,
        KeyringError::AlreadyExists(_) => VpnError::InvalidArgument("identity already exists"),
        KeyringError::CannotDeleteDefault => {
            VpnError::InvalidArgument("cannot delete default identity")
        }
        KeyringError::LimitExceeded(_) => VpnError::Busy,
        KeyringError::StoreLocked(_) => VpnError::Busy,
        KeyringError::FormatError(_) | KeyringError::AuthFailed | KeyringError::Backup(_) => {
            VpnError::InvalidArgument("identity format or authentication error")
        }
        KeyringError::Io(io_err) => VpnError::Io(io_err),
    }
}

fn map_keyring_to_backup_err(err: KeyringError) -> BackupError {
    match err {
        KeyringError::InvalidArgument(msg) => BackupError::InvalidArgument(msg),
        KeyringError::NotFound(msg) => BackupError::NotFound(msg),
        KeyringError::AlreadyExists(msg) => BackupError::InvalidArgument(msg),
        KeyringError::CannotDeleteDefault => {
            BackupError::InvalidArgument("cannot delete default identity".into())
        }
        KeyringError::LimitExceeded(max) => {
            BackupError::InvalidArgument(format!("identity limit exceeded (maximum {max})"))
        }
        KeyringError::StoreLocked(msg) => BackupError::StoreLocked(msg),
        KeyringError::FormatError(msg) => BackupError::FormatError(msg),
        KeyringError::AuthFailed => BackupError::AuthFailed,
        KeyringError::Backup(b) => b,
        KeyringError::Io(io_err) => BackupError::Io(io_err),
    }
}

// ============================================================================
// Bounded Reverse-NAT Flow Table
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NatFlowKey {
    identity_id: String,
    proto: u8,
    local_l4_id: u16,
    remote_ip: IpAddr,
}

#[derive(Debug, Clone, Copy)]
struct NatFlowEntry {
    orig_src_ip: IpAddr,
    last_seen: Instant,
}

#[derive(Debug)]
struct HubNatTable {
    max_flows: usize,
    ttl: Duration,
    flows: HashMap<NatFlowKey, NatFlowEntry>,
}

impl HubNatTable {
    fn new(max_flows: usize, ttl: Duration) -> Self {
        Self {
            max_flows: max_flows.max(1),
            ttl,
            flows: HashMap::new(),
        }
    }

    fn record(&mut self, key: NatFlowKey, orig_src_ip: IpAddr, now: Instant) {
        if let Some(existing) = self.flows.get_mut(&key) {
            existing.orig_src_ip = orig_src_ip;
            existing.last_seen = now;
            return;
        }
        if self.flows.len() >= self.max_flows {
            let ttl = self.ttl;
            self.flows
                .retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= ttl);
        }
        if self.flows.len() >= self.max_flows
            && let Some(oldest_key) = self
                .flows
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(k, _)| k.clone())
        {
            self.flows.remove(&oldest_key);
        }
        self.flows.insert(
            key,
            NatFlowEntry {
                orig_src_ip,
                last_seen: now,
            },
        );
    }

    fn lookup_and_refresh(&mut self, key: &NatFlowKey, now: Instant) -> Option<IpAddr> {
        let entry = self.flows.get_mut(key)?;
        if now.saturating_duration_since(entry.last_seen) > self.ttl {
            self.flows.remove(key);
            return None;
        }
        entry.last_seen = now;
        Some(entry.orig_src_ip)
    }

    fn remove_key(&mut self, key: &NatFlowKey) {
        self.flows.remove(key);
    }

    fn remove_identity(&mut self, identity_id: &str) {
        self.flows.retain(|k, _| k.identity_id != identity_id);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.flows.len()
    }
}

/// Extracts the local-endpoint L4 flow discriminator (`src_port` on outbound TCP/UDP,
/// `dst_port` on inbound TCP/UDP, or Echo identifier on ICMPv4/ICMPv6).
fn extract_l4_local_id(packet: &[u8], parsed: &ParsedPacket, is_outbound: bool) -> u16 {
    if parsed.is_non_initial_fragment || parsed.payload_offset >= parsed.total_len {
        return 0;
    }
    let l4 = &packet[parsed.payload_offset..parsed.total_len];
    match parsed.protocol {
        IP_PROTO_TCP | IP_PROTO_UDP if l4.len() >= 4 => {
            if is_outbound {
                u16::from_be_bytes([l4[0], l4[1]])
            } else {
                u16::from_be_bytes([l4[2], l4[3]])
            }
        }
        IP_PROTO_ICMPV4 if l4.len() >= 8 => {
            let icmp_type = l4[0];
            if (is_outbound && icmp_type == 8) || (!is_outbound && icmp_type == 0) {
                u16::from_be_bytes([l4[4], l4[5]])
            } else {
                0
            }
        }
        IP_PROTO_ICMPV6 if l4.len() >= 8 => {
            let icmp_type = l4[0];
            if (is_outbound && icmp_type == 128) || (!is_outbound && icmp_type == 129) {
                u16::from_be_bytes([l4[4], l4[5]])
            } else {
                0
            }
        }
        _ => 0,
    }
}

// ============================================================================
// Unified Multi-Identity Split-DNS Resolver
// ============================================================================

struct ActiveIdentityView {
    id: String,
    engine: Arc<VpnEngine>,
    metrics: HubIdentityMetrics,
}

struct HubDnsLookup<'a> {
    default_id: &'a str,
    /// Active running identities, always with `"default"` first if running.
    active: &'a [ActiveIdentityView],
    /// Tracks which active identity answered the lookup (for `dns_queries_answered` attribution).
    matched_idx: Mutex<Option<usize>>,
}

impl<'a> HubDnsLookup<'a> {
    fn new(default_id: &'a str, active: &'a [ActiveIdentityView]) -> Self {
        Self {
            default_id,
            active,
            matched_idx: Mutex::new(None),
        }
    }

    fn matched_index(&self) -> Option<usize> {
        self.matched_idx.lock().ok().and_then(|g| *g)
    }

    fn record_match(&self, idx: usize) {
        if let Ok(mut g) = self.matched_idx.lock() {
            *g = Some(idx);
        }
    }
}

impl DnsLookup for HubDnsLookup<'_> {
    fn allow_rightmost_fallback(&self, _host_part: &str) -> bool {
        false
    }

    fn lookup_mesh_host(&self, host_part: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
        if host_part.is_empty() || host_part.split('.').any(str::is_empty) {
            return None;
        }

        // 1. Identity-qualified query: `<peer-or-alias>.<identity>.mesh`
        //    Targets `<identity>` specifically when `<identity>` matches an active identity ID.
        if let Some((target, id_candidate)) = host_part.rsplit_once('.')
            && !target.is_empty()
            && let Some((idx, entry)) = self
                .active
                .iter()
                .enumerate()
                .find(|(_, e)| e.id == id_candidate)
        {
            if let Some(ips) = entry.engine.resolve_dns_in_identity(target) {
                self.record_match(idx);
                return Some(ips);
            }
            // If not found in `<identity>`, check ONLY exact multi-label custom DNS bindings
            // matching the full `host_part` (e.g. a custom alias literally named `db.work` in
            // `"default"`). Never fall back to `<identity>`'s own local IP for an unknown peer!
            if let Some((alias_idx, ips)) = self.lookup_exact_alias_across_active(host_part) {
                self.record_match(alias_idx);
                return Some(ips);
            }
            return None;
        }

        // 2. Custom DNS bindings (`<alias>.mesh`) across active identities (`default` first,
        //    then unique target IP across non-default active identities).
        if let Some((idx, ips)) = self.lookup_exact_alias_across_active(host_part) {
            self.record_match(idx);
            return Some(ips);
        }

        // 3. Primary hostname / short_id / local node (`<peer>.mesh`):
        //    `"default"` first if running, then unique match across non-default active identities.
        if let Some((idx, def)) = self
            .active
            .iter()
            .enumerate()
            .find(|(_, e)| e.id == self.default_id)
            && let Some(ips) = def.engine.resolve_dns_in_identity(host_part)
        {
            self.record_match(idx);
            return Some(ips);
        }

        let mut unique_match: Option<(usize, (Ipv6Addr, Ipv4Addr))> = None;
        for (idx, entry) in self.active.iter().enumerate() {
            if entry.id == self.default_id {
                continue;
            }
            if let Some(ips) = entry.engine.resolve_dns_in_identity(host_part) {
                if unique_match.is_some() {
                    // Ambiguous across >= 2 non-default active identities -> NXDOMAIN.
                    return None;
                }
                unique_match = Some((idx, ips));
            }
        }
        if let Some((idx, ips)) = unique_match {
            self.record_match(idx);
            return Some(ips);
        }

        None
    }
}

impl HubDnsLookup<'_> {
    fn lookup_exact_alias_across_active(
        &self,
        host_part: &str,
    ) -> Option<(usize, (Ipv6Addr, Ipv4Addr))> {
        if let Some((idx, def)) = self
            .active
            .iter()
            .enumerate()
            .find(|(_, e)| e.id == self.default_id)
            && let Some(ips) = def.engine.lookup_dns_exact_alias(host_part)
        {
            return Some((idx, ips));
        }
        let mut unique_match: Option<(usize, (Ipv6Addr, Ipv4Addr))> = None;
        for (idx, entry) in self.active.iter().enumerate() {
            if entry.id == self.default_id {
                continue;
            }
            if let Some(ips) = entry.engine.lookup_dns_exact_alias(host_part) {
                match unique_match {
                    None => unique_match = Some((idx, ips)),
                    Some((_, prev_ips)) if prev_ips == ips => {}
                    Some(_) => return None,
                }
            }
        }
        unique_match
    }
}

// ============================================================================
// Hub Identity Summary & JSON Schema
// ============================================================================

/// Summary of one local identity slot in [`MultiIdentityHub`].
#[derive(Debug, Clone)]
pub struct LocalIdentitySnapshot {
    pub id: String,
    pub kind: IdentityKind,
    pub generation: u64,
    pub ephemeral: bool,
    pub running: bool,
    pub relay_only: bool,
    pub community_relays_enabled: bool,
    pub split_dns_enabled: bool,
    pub inbound_pairing_allowed: bool,
    pub exit_node_id: Option<String>,
    pub exit_node_name: Option<String>,
    pub node_id: String,
    pub short_id: String,
    pub overlay_ipv6: String,
    pub cgnat_ipv4: String,
    pub peers_online: u64,
    pub peers_total: u64,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub dns_bindings_count: u64,
}

/// Aggregated hub-level view of all identities and single-`utun` interface state.
#[derive(Debug, Clone)]
pub struct HubIdentitiesSnapshot {
    pub identities: Vec<LocalIdentitySnapshot>,
    pub active_local_ipv6_addrs: Vec<String>,
    pub active_local_ipv4_addrs: Vec<String>,
    pub all_underlay_excluded_ips: Vec<String>,
}

impl HubIdentitiesSnapshot {
    pub fn to_json(&self, settings: &VpnSettings) -> String {
        let mut w = JsonWriter::with_capacity(settings.hub().identities_json_initial_capacity());
        w.begin_object();
        w.key("identities");
        w.begin_array();
        for (idx, item) in self.identities.iter().enumerate() {
            if idx > 0 {
                w.comma();
            }
            w.begin_object();
            w.field_str("id", &item.id, true);
            w.field_str("kind", item.kind.as_str(), false);
            w.field_u64("generation", item.generation, false);
            w.field_bool("ephemeral", item.ephemeral, false);
            w.field_bool("running", item.running, false);
            w.field_bool("relay_only", item.relay_only, false);
            w.field_bool(
                "community_relays_enabled",
                item.community_relays_enabled,
                false,
            );
            w.field_bool("split_dns_enabled", item.split_dns_enabled, false);
            w.field_bool(
                "inbound_pairing_allowed",
                item.inbound_pairing_allowed,
                false,
            );
            w.field_opt_str("exit_node_id", item.exit_node_id.as_deref(), false);
            w.field_opt_str("exit_node_name", item.exit_node_name.as_deref(), false);
            w.field_str("node_id", &item.node_id, false);
            w.field_str("short_id", &item.short_id, false);
            w.field_str("overlay_ipv6", &item.overlay_ipv6, false);
            w.field_str("cgnat_ipv4", &item.cgnat_ipv4, false);
            w.field_u64("peers_online", item.peers_online, false);
            w.field_u64("peers_total", item.peers_total, false);
            w.field_f64("rx_mbps", item.rx_mbps, false);
            w.field_f64("tx_mbps", item.tx_mbps, false);
            w.field_u64("dns_bindings_count", item.dns_bindings_count, false);
            w.end_object();
        }
        w.end_array();

        w.comma();
        w.key("active_local_ipv6_addrs");
        w.begin_array();
        for (idx, ip) in self.active_local_ipv6_addrs.iter().enumerate() {
            if idx > 0 {
                w.comma();
            }
            w.str_val(ip);
        }
        w.end_array();

        w.comma();
        w.key("active_local_ipv4_addrs");
        w.begin_array();
        for (idx, ip) in self.active_local_ipv4_addrs.iter().enumerate() {
            if idx > 0 {
                w.comma();
            }
            w.str_val(ip);
        }
        w.end_array();

        w.comma();
        w.key("all_underlay_excluded_ips");
        w.begin_array();
        for (idx, ip) in self.all_underlay_excluded_ips.iter().enumerate() {
            if idx > 0 {
                w.comma();
            }
            w.str_val(ip);
        }
        w.end_array();

        w.end_object();
        w.finish()
    }
}

// ============================================================================
// MultiIdentityHub
// ============================================================================

struct IdentitySlot {
    engine: Arc<VpnEngine>,
    /// Keeps transient `<seed_dir>/.crypto_seed` hydrated while a non-default identity is running;
    /// dropped (securely zero-overwritten & deleted) immediately when the identity stops.
    hydrated: Option<HydratedSeed>,
}

/// Simultaneous Multi-Identity Single-`utun` Hub owning one [`IdentityRegistry`]
/// and `1..=max_identities` concurrent [`VpnEngine`] instances.
pub struct MultiIdentityHub {
    base_config: VpnConfig,
    shared_address_space: AddressSpacePlan,
    registry: Mutex<IdentityRegistry>,
    slots: RwLock<BTreeMap<String, IdentitySlot>>,
    inbound_cb: Arc<Mutex<Option<InboundCallback>>>,
    nat_table: Arc<Mutex<HubNatTable>>,
    lifecycle_lock: tokio::sync::Mutex<()>,
    runtime_handle: tokio::runtime::Handle,
    runtime: Option<tokio::runtime::Runtime>,
}

impl MultiIdentityHub {
    /// Creates a new stopped [`MultiIdentityHub`] managing `"default"` at `config.state_dir`
    /// (plus any persistent child/imported identities recorded in `<state_dir>/identities.tsv`).
    pub fn new(config: VpnConfig) -> Result<Self, VpnError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(config.settings.queues().runtime_worker_threads())
            .thread_name("ncmesh-vpn-hub")
            .enable_all()
            .build()
            .map_err(VpnError::Io)?;
        let runtime_handle = runtime.handle().clone();

        let registry = IdentityRegistry::open_with_seed_dir(
            &config.state_dir,
            config.seed_dir.clone(),
            config.settings.clone(),
        )
        .map_err(map_keyring_err)?;

        let records = registry.list_identities();
        let shared_address_space = compute_shared_address_space(&config, &records);

        let inbound_cb: Arc<Mutex<Option<InboundCallback>>> = Arc::new(Mutex::new(None));
        let nat_table = Arc::new(Mutex::new(HubNatTable::new(
            config.settings.hub().max_nat_flows(),
            config.settings.hub().nat_flow_ttl(),
        )));

        let mut slots = BTreeMap::new();
        for rec in &records {
            let engine =
                build_slot_engine(&config, rec, &shared_address_space, runtime_handle.clone());
            attach_hub_inbound_wrapper(
                &rec.id,
                &engine,
                Arc::clone(&inbound_cb),
                Arc::clone(&nat_table),
                config.settings.clone(),
            );
            slots.insert(
                rec.id.clone(),
                IdentitySlot {
                    engine,
                    hydrated: None,
                },
            );
        }

        Ok(Self {
            base_config: config,
            shared_address_space,
            registry: Mutex::new(registry),
            slots: RwLock::new(slots),
            inbound_cb,
            nat_table,
            lifecycle_lock: tokio::sync::Mutex::new(()),
            runtime_handle,
            runtime: Some(runtime),
        })
    }

    pub fn settings(&self) -> &VpnSettings {
        &self.base_config.settings
    }

    pub fn address_space(&self) -> &AddressSpacePlan {
        &self.shared_address_space
    }

    fn normalize_id<'a>(&self, id: Option<&'a str>) -> &'a str {
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        match id.map(str::trim) {
            Some(s) if !s.is_empty() => s,
            _ => default_id,
        }
    }

    fn slot_engine(&self, id: &str) -> Result<Arc<VpnEngine>, VpnError> {
        let canonical = self.normalize_id(Some(id));
        let guard = self
            .slots
            .read()
            .map_err(|_| VpnError::Internal("hub slots lock poisoned"))?;
        guard
            .get(canonical)
            .map(|s| Arc::clone(&s.engine))
            .ok_or(VpnError::NotFound)
    }

    /// Registers or clears the single hub-level inbound L3 packet callback serving ALL active identities.
    pub fn set_inbound_callback(&self, cb: Option<InboundCallback>) {
        if let Ok(mut slot) = self.inbound_cb.lock() {
            *slot = cb;
        }
    }

    // ------------------------------------------------------------------------
    // Simultaneous Identity Lifecycle Controls
    // ------------------------------------------------------------------------

    /// Starts `"default"` (backward-compatible entrypoint).
    pub fn start_blocking(&self) -> Result<(), VpnError> {
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        self.start_identity_blocking(default_id)
    }

    /// Starts `"default"` asynchronously.
    pub async fn start_async(&self) -> Result<(), VpnError> {
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        self.start_identity_async(default_id).await
    }

    /// Gracefully stops ALL running identities in the hub (idempotent).
    pub fn stop_blocking(&self) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.stop_all_async())
    }

    /// Gracefully stops ALL running identities in the hub asynchronously (idempotent).
    pub async fn stop_all_async(&self) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_all_locked().await;
        Ok(())
    }

    async fn stop_all_locked(&self) {
        let engines: Vec<(String, Arc<VpnEngine>)> = self
            .slots
            .read()
            .map(|g| {
                g.iter()
                    .map(|(id, slot)| (id.clone(), Arc::clone(&slot.engine)))
                    .collect()
            })
            .unwrap_or_default();

        for (id, engine) in engines {
            let _ = engine.stop_async().await;
            if let Ok(mut nat) = self.nat_table.lock() {
                nat.remove_identity(&id);
            }
            if let Ok(mut slots) = self.slots.write()
                && let Some(slot) = slots.get_mut(&id)
            {
                // Drop HydratedSeed AFTER MeshService stopped (securely wipes child `.crypto_seed`).
                slot.hydrated = None;
            }
        }

        // Serialize against any in-flight hub callback before returning.
        let cb = Arc::clone(&self.inbound_cb);
        let _ = tokio::task::spawn_blocking(move || {
            let _guard = cb.lock();
        })
        .await;
    }

    /// Derives a new child identity from the single master key, optionally starting it immediately.
    pub fn create_identity_blocking(
        &self,
        id: &str,
        ephemeral: bool,
        auto_start: bool,
    ) -> Result<IdentityRecord, VpnError> {
        self.runtime_handle
            .block_on(self.create_identity_async(id, ephemeral, auto_start))
    }

    /// Derives a new child identity from the single master key asynchronously.
    pub async fn create_identity_async(
        &self,
        id: &str,
        ephemeral: bool,
        auto_start: bool,
    ) -> Result<IdentityRecord, VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let clean_id = id.trim();
        validate_identity_id(clean_id, &self.base_config.settings).map_err(map_keyring_err)?;

        let (record, default_node_id) = {
            let mut reg = self
                .registry
                .lock()
                .map_err(|_| VpnError::Internal("registry lock poisoned"))?;
            let rec = reg
                .create_derived_identity(clean_id, ephemeral)
                .map_err(map_keyring_err)?;
            let def_nid = reg
                .get_identity(
                    self.base_config
                        .settings
                        .identity_keyring()
                        .default_identity_id(),
                )
                .map(|r| r.node_id)
                .unwrap_or(NodeId::ZERO);
            (rec, def_nid)
        };

        let engine = build_slot_engine(
            &self.base_config,
            &record,
            &self.shared_address_space,
            self.runtime_handle.clone(),
        );
        attach_hub_inbound_wrapper(
            &record.id,
            &engine,
            Arc::clone(&self.inbound_cb),
            Arc::clone(&self.nat_table),
            self.base_config.settings.clone(),
        );

        {
            let mut slots = self
                .slots
                .write()
                .map_err(|_| VpnError::Internal("hub slots lock poisoned"))?;
            let default_id = self
                .base_config
                .settings
                .identity_keyring()
                .default_identity_id();
            if let Some(def_slot) = slots.get(default_id) {
                def_slot
                    .engine
                    .refresh_local_node_id_if_stopped(default_node_id);
            }
            slots.insert(
                record.id.clone(),
                IdentitySlot {
                    engine,
                    hydrated: None,
                },
            );
        }

        if auto_start {
            self.start_identity_locked(&record.id).await?;
        }

        Ok(record)
    }

    /// Hydrates and starts `id` simultaneously alongside all other running identities.
    pub fn start_identity_blocking(&self, id: &str) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.start_identity_async(id))
    }

    /// Hydrates and starts `id` asynchronously alongside all other running identities.
    pub async fn start_identity_async(&self, id: &str) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let canonical = self.normalize_id(Some(id)).to_string();
        self.start_identity_locked(&canonical).await
    }

    async fn start_identity_locked(&self, id: &str) -> Result<(), VpnError> {
        let engine = {
            let slots = self
                .slots
                .read()
                .map_err(|_| VpnError::Internal("hub slots lock poisoned"))?;
            let slot = slots.get(id).ok_or(VpnError::NotFound)?;
            if slot.engine.is_running() {
                return Err(VpnError::AlreadyStarted);
            }
            Arc::clone(&slot.engine)
        };

        let hydrated = {
            let mut reg = self
                .registry
                .lock()
                .map_err(|_| VpnError::Internal("registry lock poisoned"))?;
            reg.hydrate_seed(id).map_err(map_keyring_err)?
        };

        {
            let mut slots = self
                .slots
                .write()
                .map_err(|_| VpnError::Internal("hub slots lock poisoned"))?;
            let slot = slots.get_mut(id).ok_or(VpnError::NotFound)?;
            slot.hydrated = Some(hydrated);
        }

        if let Err(err) = engine.start_async().await {
            if let Ok(mut slots) = self.slots.write()
                && let Some(slot) = slots.get_mut(id)
            {
                slot.hydrated = None;
            }
            return Err(err);
        }

        // Sync default_node_id in case starting `"default"` just created `.crypto_seed`.
        if id
            == self
                .base_config
                .settings
                .identity_keyring()
                .default_identity_id()
            && let Ok(mut reg) = self.registry.lock()
        {
            let _ = reg.refresh_default_node_id();
        }

        Ok(())
    }

    /// Stops ONLY `id` (without affecting sibling running identities), purging its NAT flows
    /// and securely wiping its transient hydrated `.crypto_seed` if non-default.
    pub fn stop_identity_blocking(&self, id: &str) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.stop_identity_async(id))
    }

    /// Stops ONLY `id` asynchronously (idempotent when already stopped).
    pub async fn stop_identity_async(&self, id: &str) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let canonical = self.normalize_id(Some(id)).to_string();
        self.stop_identity_locked(&canonical).await
    }

    async fn stop_identity_locked(&self, id: &str) -> Result<(), VpnError> {
        let engine = self.slot_engine(id)?;
        engine.stop_async().await?;
        if let Ok(mut nat) = self.nat_table.lock() {
            nat.remove_identity(id);
        }
        if let Ok(mut slots) = self.slots.write()
            && let Some(slot) = slots.get_mut(id)
        {
            slot.hydrated = None;
        }
        Ok(())
    }

    /// Permanently deletes a non-default identity (stopping it first if running).
    /// Refuses deleting `"default"`.
    pub fn delete_identity_blocking(&self, id: &str) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.delete_identity_async(id))
    }

    /// Permanently deletes a non-default identity asynchronously.
    pub async fn delete_identity_async(&self, id: &str) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let clean = id.trim();
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        if clean.is_empty() || clean == default_id {
            return Err(VpnError::InvalidArgument("cannot delete default identity"));
        }
        validate_identity_id(clean, &self.base_config.settings).map_err(map_keyring_err)?;

        let existing_engine = self
            .slots
            .read()
            .ok()
            .and_then(|g| g.get(clean).map(|s| Arc::clone(&s.engine)));
        if let Some(engine) = existing_engine {
            let _ = engine.stop_async().await;
            engine.set_inbound_callback(None);
        }
        if let Ok(mut nat) = self.nat_table.lock() {
            nat.remove_identity(clean);
        }
        if let Ok(mut slots) = self.slots.write() {
            // Drop IdentitySlot (and its HydratedSeed + VpnEngine) so `.store.lock` is released.
            slots.remove(clean);
        }

        let mut reg = self
            .registry
            .lock()
            .map_err(|_| VpnError::Internal("registry lock poisoned"))?;
        reg.delete_identity(clean).map_err(map_keyring_err)
    }

    // ------------------------------------------------------------------------
    // Encrypted Identity Backup Export & Import (Hub-Managed)
    // ------------------------------------------------------------------------

    /// Exports `id` (`"default"` or any managed derived/imported identity) into a portable,
    /// passphrase-encrypted, ASCII-armored `.ncmesh-id` backup.
    pub fn export_identity_backup(
        &self,
        id: &str,
        passphrase: &str,
    ) -> Result<ExportIdentityResult, BackupError> {
        let canonical = self.normalize_id(Some(id)).to_string();
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();

        self.runtime_handle.block_on(async {
            let _lifecycle = self.lifecycle_lock.lock().await;
            if canonical == default_id {
                return backup_export_dir(
                    &self.base_config.state_dir,
                    self.base_config.seed_dir.as_deref(),
                    passphrase,
                    &self.base_config.settings,
                );
            }

            let record = {
                let reg = self
                    .registry
                    .lock()
                    .map_err(|_| BackupError::FormatError("registry lock poisoned".into()))?;
                reg.get_identity(&canonical).ok_or_else(|| {
                    BackupError::NotFound(format!("identity \"{canonical}\" not found"))
                })?
            };

            let already_hydrated = self
                .slots
                .read()
                .ok()
                .and_then(|g| g.get(&canonical).map(|s| s.hydrated.is_some()))
                .unwrap_or(false);

            let _temp_hydrated = if already_hydrated {
                None
            } else {
                let mut reg = self
                    .registry
                    .lock()
                    .map_err(|_| BackupError::FormatError("registry lock poisoned".into()))?;
                Some(
                    reg.hydrate_seed(&canonical)
                        .map_err(map_keyring_to_backup_err)?,
                )
            };

            backup_export_dir(
                &record.state_dir,
                Some(&record.seed_dir),
                passphrase,
                &self.base_config.settings,
            )
        })
    }

    /// Stops `id` if running, verifies and imports an ASCII-armored `.ncmesh-id` backup into `id`
    /// (wrapping non-default seeds under the single master key), rebuilds `id`'s engine, and
    /// restarts `id` if it was running!
    pub fn import_identity_backup_blocking(
        &self,
        id: &str,
        armored_backup: &str,
        passphrase: &str,
    ) -> Result<ImportIdentityResult, BackupError> {
        self.runtime_handle
            .block_on(self.import_identity_backup_async(id, armored_backup, passphrase))
    }

    /// Async implementation of hub-managed identity backup import.
    pub async fn import_identity_backup_async(
        &self,
        id: &str,
        armored_backup: &str,
        passphrase: &str,
    ) -> Result<ImportIdentityResult, BackupError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let canonical = self.normalize_id(Some(id)).to_string();
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();

        if canonical != default_id {
            validate_identity_id(&canonical, &self.base_config.settings)
                .map_err(map_keyring_to_backup_err)?;
            // Validate registry preconditions (non-ephemeral slot & capacity) BEFORE stopping
            // any running identity so invalid imports never disrupt an active tunnel.
            let reg = self
                .registry
                .lock()
                .map_err(|_| BackupError::FormatError("registry lock poisoned".into()))?;
            match reg.get_identity(&canonical) {
                Some(existing) if existing.ephemeral => {
                    return Err(BackupError::InvalidArgument(
                        "cannot import persistent backup into an ephemeral identity".into(),
                    ));
                }
                Some(_) => {}
                None => {
                    let max = self
                        .base_config
                        .settings
                        .identity_keyring()
                        .max_identities();
                    if reg.list_identities().len() >= max {
                        return Err(BackupError::InvalidArgument(format!(
                            "identity limit exceeded (maximum {max})"
                        )));
                    }
                }
            }
        }

        // Validate passphrase, MAC, and backup payload in memory BEFORE stopping any running tunnel!
        let verified =
            decode_armored_backup(armored_backup, passphrase, &self.base_config.settings)?;

        // Guard against replacing the `"default"` master seed with a DIFFERENT identity while
        // persistent non-default child identities exist (which would orphan their derived/wrapped seeds).
        if canonical == default_id {
            let mut reg = self
                .registry
                .lock()
                .map_err(|_| BackupError::FormatError("registry lock poisoned".into()))?;
            let _ = reg.refresh_default_node_id();
            let current_default_node_id = reg
                .get_identity(default_id)
                .map(|r| r.node_id)
                .unwrap_or(NodeId::ZERO);
            if current_default_node_id != NodeId::ZERO
                && verified.node_id != current_default_node_id
            {
                let persistent_children: Vec<String> = reg
                    .list_identities()
                    .into_iter()
                    .filter(|r| r.id != default_id && !r.ephemeral)
                    .map(|r| r.id)
                    .collect();
                if !persistent_children.is_empty() {
                    return Err(BackupError::InvalidArgument(format!(
                        "refusing to replace \"default\" master identity while persistent child identities exist ({}): \
                         replacing the master seed would orphan their derived/wrapped seeds; delete those child identities first \
                         or import this backup into a named identity slot instead",
                        persistent_children.join(", ")
                    )));
                }
            }
        }

        let was_running = self
            .slots
            .read()
            .ok()
            .and_then(|g| g.get(&canonical).map(|s| s.engine.is_running()))
            .unwrap_or(false);

        if was_running {
            let _ = self.stop_identity_locked(&canonical).await;
        }

        let (record, result) = if canonical == default_id {
            let res = backup_import_dir(
                &self.base_config.state_dir,
                self.base_config.seed_dir.as_deref(),
                armored_backup,
                passphrase,
                &self.base_config.settings,
            )?;
            let rec = {
                let mut reg = self
                    .registry
                    .lock()
                    .map_err(|_| BackupError::FormatError("registry lock poisoned".into()))?;
                let _ = reg.refresh_default_node_id();
                reg.get_identity(default_id)
                    .ok_or_else(|| BackupError::NotFound("default identity missing".into()))?
            };
            (rec, res)
        } else {
            let mut reg = self
                .registry
                .lock()
                .map_err(|_| BackupError::FormatError("registry lock poisoned".into()))?;
            reg.import_or_replace_identity(&canonical, armored_backup, passphrase)
                .map_err(map_keyring_to_backup_err)?
        };

        // Rebuild slot's VpnEngine from the freshly imported durable state & desktop metadata.
        let new_engine = build_slot_engine(
            &self.base_config,
            &record,
            &self.shared_address_space,
            self.runtime_handle.clone(),
        );
        attach_hub_inbound_wrapper(
            &record.id,
            &new_engine,
            Arc::clone(&self.inbound_cb),
            Arc::clone(&self.nat_table),
            self.base_config.settings.clone(),
        );
        {
            let mut slots = self
                .slots
                .write()
                .map_err(|_| BackupError::FormatError("hub slots lock poisoned".into()))?;
            if let Some(old) = slots.remove(&record.id) {
                old.engine.set_inbound_callback(None);
            }
            slots.insert(
                record.id.clone(),
                IdentitySlot {
                    engine: new_engine,
                    hydrated: None,
                },
            );
        }

        if was_running {
            self.start_identity_locked(&record.id)
                .await
                .map_err(|err| {
                    BackupError::FormatError(format!(
                        "failed to restart identity after import: {err}"
                    ))
                })?;
        }

        Ok(result)
    }

    // ------------------------------------------------------------------------
    // Single-utun L3 Outbound Dispatch (Unified Split-DNS + Multi-Identity NAT)
    // ------------------------------------------------------------------------

    /// Non-blocking single-`utun` outbound L3 packet dispatch across all simultaneous active identities.
    pub fn inject_outbound_packet(&self, packet: &[u8]) -> Result<(), VpnError> {
        let parsed = parse_ip_packet(packet, &self.base_config.settings)
            .map_err(|_| VpnError::InvalidArgument("invalid IP packet"))?;

        let active = self.collect_active_views()?;
        if active.is_empty() {
            return Err(VpnError::NotStarted);
        }

        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();

        let src_owner_idx = active.iter().position(|entry| match parsed.src_ip {
            IpAddr::V6(v6) => v6 == entry.metrics.local.overlay_ipv6,
            IpAddr::V4(v4) => {
                entry.metrics.cgnat_ipv4_enabled && v4 == entry.metrics.local.cgnat_ipv4
            }
        });

        // 1. Unified split-DNS UDP/53 across ALL active identities.
        let allow_split_dns = match src_owner_idx {
            Some(idx) => active[idx].metrics.split_dns_enabled,
            None => active
                .iter()
                .any(|e| e.metrics.split_dns_enabled && !e.metrics.exit_server),
        };
        if allow_split_dns {
            let cgnat_v4_enabled = self.shared_address_space.ipv4_prefix.is_some()
                && match src_owner_idx {
                    Some(idx) => active[idx].metrics.cgnat_ipv4_enabled,
                    None => active.iter().any(|e| e.metrics.cgnat_ipv4_enabled),
                };
            let lookup = HubDnsLookup::new(default_id, &active);
            if let SplitDnsOutcome::Reply {
                packet: dns_reply,
                af,
            } = maybe_answer_mesh_dns(
                packet,
                &parsed,
                &lookup,
                cgnat_v4_enabled,
                self.shared_address_space.ipv6_dns_server,
                self.shared_address_space.ipv4_dns_server,
                &self.base_config.settings,
            ) {
                let target_idx = lookup.matched_index().or(src_owner_idx).unwrap_or(0);
                return active[target_idx]
                    .engine
                    .enqueue_synthetic_dns_reply(dns_reply, af);
            }
        }

        // 2. Direct source match: `src_ip` belongs to active identity `I` AND `I` owns `dst_ip`.
        if let Some(src_idx) = src_owner_idx {
            let owner = &active[src_idx];
            match owner
                .engine
                .resolve_outbound_route(parsed.src_ip, parsed.dst_ip)
            {
                OutboundRoute::Peer(_) | OutboundRoute::ExitNode(_) => {
                    // Direct-source traffic supersedes any stale NAT entry for this identity & flow.
                    let l4_id = extract_l4_local_id(packet, &parsed, true);
                    let stale_key = NatFlowKey {
                        identity_id: owner.id.clone(),
                        proto: parsed.protocol,
                        local_l4_id: l4_id,
                        remote_ip: parsed.dst_ip,
                    };
                    if let Ok(mut nat) = self.nat_table.lock() {
                        nat.remove_key(&stale_key);
                    }
                    return owner.engine.inject_outbound_packet_no_dns(packet);
                }
                OutboundRoute::Local => return Ok(()),
                OutboundRoute::Drop => {}
            }

            // Never translate packets addressed to another active local identity's own IP.
            if is_any_active_local_ip(&active, parsed.dst_ip) {
                return Ok(());
            }

            // 3. Default/sibling-source auto-translation:
            //    Check if `dst_ip` uniquely belongs to a paired peer (or fallback active exit node)
            //    on a non-source active identity `T`.
            let mut peer_matches: Vec<usize> = Vec::new();
            let mut exit_matches: Vec<usize> = Vec::new();
            for (idx, cand) in active.iter().enumerate() {
                if idx == src_idx {
                    continue;
                }
                let cand_src = match parsed.version {
                    IpVersion::V6 => IpAddr::V6(cand.metrics.local.overlay_ipv6),
                    IpVersion::V4 => {
                        if !cand.metrics.cgnat_ipv4_enabled {
                            continue;
                        }
                        IpAddr::V4(cand.metrics.local.cgnat_ipv4)
                    }
                };
                match cand.engine.resolve_outbound_route(cand_src, parsed.dst_ip) {
                    OutboundRoute::Peer(_) => peer_matches.push(idx),
                    OutboundRoute::ExitNode(_) => exit_matches.push(idx),
                    OutboundRoute::Local | OutboundRoute::Drop => {}
                }
            }

            let candidates = if !peer_matches.is_empty() {
                &peer_matches
            } else {
                &exit_matches
            };

            match candidates.as_slice() {
                [target_idx] => {
                    let target = &active[*target_idx];
                    let l4_id = extract_l4_local_id(packet, &parsed, true);
                    let flow_key = NatFlowKey {
                        identity_id: target.id.clone(),
                        proto: parsed.protocol,
                        local_l4_id: l4_id,
                        remote_ip: parsed.dst_ip,
                    };
                    if let Ok(mut nat) = self.nat_table.lock() {
                        nat.record(flow_key, parsed.src_ip, Instant::now());
                    }

                    let mut translated = packet[..parsed.total_len].to_vec();
                    match parsed.version {
                        IpVersion::V6 => {
                            translate_ipv6_packet(
                                &mut translated,
                                &parsed,
                                Some(target.metrics.local.overlay_ipv6),
                                None,
                            );
                        }
                        IpVersion::V4 => {
                            translate_ipv4_packet(
                                &mut translated,
                                &parsed,
                                Some(target.metrics.local.cgnat_ipv4),
                                None,
                            );
                        }
                    }
                    return target.engine.inject_outbound_packet_no_dns(&translated);
                }
                many if many.len() >= 2 => {
                    let names: Vec<&str> = many.iter().map(|&i| active[i].id.as_str()).collect();
                    let detail = format!(
                        "Dropped outbound packet to {} from {} ({}): peer exists on multiple active identities [{}]. Bind source IP or target a unique identity.",
                        parsed.dst_ip,
                        owner.id,
                        parsed.src_ip,
                        names.join(", ")
                    );
                    owner.engine.push_hub_event(
                        "security",
                        "warn",
                        "Dropped ambiguous multi-identity packet",
                        detail,
                    );
                    return Ok(());
                }
                _ => return Ok(()),
            }
        }

        // 4. Non-local `src_ip` (e.g., exit-server return traffic or test packet with external src).
        if is_any_active_local_ip(&active, parsed.dst_ip) {
            return Ok(());
        }
        let mut peer_matches: Vec<usize> = Vec::new();
        for (idx, cand) in active.iter().enumerate() {
            if matches!(
                cand.engine
                    .resolve_outbound_route(parsed.src_ip, parsed.dst_ip),
                OutboundRoute::Peer(_)
            ) {
                peer_matches.push(idx);
            }
        }
        match peer_matches.as_slice() {
            [target_idx] => active[*target_idx]
                .engine
                .inject_outbound_packet_no_dns(packet),
            many if many.len() >= 2 => {
                let names: Vec<&str> = many.iter().map(|&i| active[i].id.as_str()).collect();
                active[0].engine.push_hub_event(
                    "security",
                    "warn",
                    "Dropped ambiguous multi-identity packet",
                    format!(
                        "Dropped outbound packet to {} (src={}): destination belongs to multiple active identities [{}].",
                        parsed.dst_ip,
                        parsed.src_ip,
                        names.join(", ")
                    ),
                );
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn collect_active_views(&self) -> Result<Vec<ActiveIdentityView>, VpnError> {
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        let slots = self
            .slots
            .read()
            .map_err(|_| VpnError::Internal("hub slots lock poisoned"))?;
        let mut out = Vec::new();

        // Always place `"default"` first when running.
        if let Some(def_slot) = slots.get(default_id)
            && let Some(metrics) = def_slot.engine.hub_identity_metrics()
            && metrics.running
        {
            out.push(ActiveIdentityView {
                id: default_id.to_string(),
                engine: Arc::clone(&def_slot.engine),
                metrics,
            });
        }
        for (id, slot) in slots.iter() {
            if id == default_id {
                continue;
            }
            if let Some(metrics) = slot.engine.hub_identity_metrics()
                && metrics.running
            {
                out.push(ActiveIdentityView {
                    id: id.clone(),
                    engine: Arc::clone(&slot.engine),
                    metrics,
                });
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------
    // Hub-Level Snapshot & Aggregated utun Metadata
    // ------------------------------------------------------------------------

    /// Builds the typed hub-level identities snapshot (with `"default"` always first
    /// in `identities`, `active_local_ipv6_addrs`, and `active_local_ipv4_addrs`).
    pub fn identities_snapshot(&self) -> HubIdentitiesSnapshot {
        let records = self
            .registry
            .lock()
            .map(|r| r.list_identities())
            .unwrap_or_default();
        let slots_guard = self.slots.read().ok();
        let ipv4_available = self.shared_address_space.ipv4_prefix.is_some();

        let mut identities = Vec::with_capacity(records.len());
        let mut active_local_ipv6_addrs = Vec::new();
        let mut active_local_ipv4_addrs = Vec::new();
        let mut seen_v6 = HashSet::new();
        let mut seen_v4 = HashSet::new();
        let mut all_underlay_excluded_ips = Vec::new();
        let mut seen_excl = HashSet::new();

        for rec in &records {
            let metrics_opt = slots_guard
                .as_ref()
                .and_then(|g| g.get(&rec.id))
                .and_then(|s| s.engine.hub_identity_metrics());

            if let Some(m) = metrics_opt {
                let v6_str = m.local.overlay_ipv6.to_string();
                let v4_str = m.local.cgnat_ipv4.to_string();
                if m.running {
                    if seen_v6.insert(v6_str.clone()) {
                        active_local_ipv6_addrs.push(v6_str.clone());
                    }
                    if ipv4_available && m.cgnat_ipv4_enabled && seen_v4.insert(v4_str.clone()) {
                        active_local_ipv4_addrs.push(v4_str.clone());
                    }
                    for ip in &m.underlay_excluded_ips {
                        if seen_excl.insert(ip.clone()) {
                            all_underlay_excluded_ips.push(ip.clone());
                        }
                    }
                }
                identities.push(LocalIdentitySnapshot {
                    id: rec.id.clone(),
                    kind: rec.kind,
                    generation: rec.kind.generation(),
                    ephemeral: rec.ephemeral,
                    running: m.running,
                    relay_only: m.relay_only,
                    community_relays_enabled: m.community_relays_enabled,
                    split_dns_enabled: m.split_dns_enabled,
                    inbound_pairing_allowed: m.inbound_pairing_allowed,
                    exit_node_id: m.exit_node_id,
                    exit_node_name: m.exit_node_name,
                    node_id: m.local.node_id.to_string(),
                    short_id: m.local.short_id,
                    overlay_ipv6: v6_str,
                    cgnat_ipv4: v4_str,
                    peers_online: m.peers_online,
                    peers_total: m.peers_total,
                    rx_mbps: m.rx_mbps,
                    tx_mbps: m.tx_mbps,
                    dns_bindings_count: m.dns_bindings_count,
                });
            } else {
                let local = LocalIdentity::from_node_id_with_plan(
                    rec.node_id,
                    Some(&rec.id),
                    self.base_config.listen_addr,
                    &self.shared_address_space,
                    &self.base_config.settings,
                );
                identities.push(LocalIdentitySnapshot {
                    id: rec.id.clone(),
                    kind: rec.kind,
                    generation: rec.kind.generation(),
                    ephemeral: rec.ephemeral,
                    running: false,
                    relay_only: false,
                    community_relays_enabled: false,
                    split_dns_enabled: true,
                    inbound_pairing_allowed: true,
                    exit_node_id: None,
                    exit_node_name: None,
                    node_id: rec.node_id.to_string(),
                    short_id: rec.short_id.clone(),
                    overlay_ipv6: local.overlay_ipv6.to_string(),
                    cgnat_ipv4: local.cgnat_ipv4.to_string(),
                    peers_online: 0,
                    peers_total: 0,
                    rx_mbps: 0.0,
                    tx_mbps: 0.0,
                    dns_bindings_count: 0,
                });
            }
        }

        HubIdentitiesSnapshot {
            identities,
            active_local_ipv6_addrs,
            active_local_ipv4_addrs,
            all_underlay_excluded_ips,
        }
    }

    /// Serializes the hub-level identities & active `utun` address summary to JSON.
    pub fn identities_json(&self) -> String {
        self.identities_snapshot()
            .to_json(&self.base_config.settings)
    }

    fn hub_snapshot_extras(&self, target_engine: &VpnEngine) -> HubSnapshotExtras {
        let hub_snap = self.identities_snapshot();
        let mut union_underlay_excluded_ips = hub_snap.all_underlay_excluded_ips;
        let mut seen: HashSet<String> = union_underlay_excluded_ips.iter().cloned().collect();
        if let Some(m) = target_engine.hub_identity_metrics() {
            for ip in m.underlay_excluded_ips {
                if seen.insert(ip.clone()) {
                    union_underlay_excluded_ips.push(ip);
                }
            }
        }
        HubSnapshotExtras {
            active_local_ipv6_addrs: hub_snap.active_local_ipv6_addrs,
            active_local_ipv4_addrs: hub_snap.active_local_ipv4_addrs,
            union_underlay_excluded_ips,
        }
    }

    /// Returns the full JSON snapshot for `"default"` with hub-aggregated `utun` addresses
    /// and unioned `underlay_excluded_ips`.
    pub fn snapshot_json(&self) -> String {
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        self.snapshot_json_for(default_id)
            .unwrap_or_else(|_| "{}".to_string())
    }

    /// Returns the full JSON snapshot for `id` with hub-aggregated `utun` addresses
    /// and unioned `underlay_excluded_ips`.
    pub fn snapshot_json_for(&self, id: &str) -> Result<String, VpnError> {
        let engine = self.slot_engine(id)?;
        let extras = self.hub_snapshot_extras(&engine);
        Ok(engine.snapshot_json_with_hub_extras(&extras))
    }

    /// Returns the redacted diagnostics bundle for `"default"`.
    pub fn diagnostics_text(&self) -> String {
        let default_id = self
            .base_config
            .settings
            .identity_keyring()
            .default_identity_id();
        self.diagnostics_text_for(default_id)
            .unwrap_or_else(|_| "ncmesh-vpn-core diagnostics unavailable".to_string())
    }

    /// Returns the redacted diagnostics bundle for `id`.
    pub fn diagnostics_text_for(&self, id: &str) -> Result<String, VpnError> {
        Ok(self.slot_engine(id)?.diagnostics_text())
    }

    /// Returns the local overlay identity snapshot for `id`.
    pub fn local_identity_for(&self, id: &str) -> Result<LocalIdentity, VpnError> {
        self.slot_engine(id)?
            .local_identity()
            .ok_or(VpnError::Internal("local identity unavailable"))
    }

    // ------------------------------------------------------------------------
    // Per-Identity Forwarding Operations
    // ------------------------------------------------------------------------

    pub fn share_uri_for_blocking(
        &self,
        id: &str,
        permanent_private: bool,
        include_relays: bool,
        include_direct: bool,
    ) -> Result<String, VpnError> {
        self.slot_engine(id)?
            .share_uri_blocking(permanent_private, include_relays, include_direct)
    }

    pub async fn share_uri_for_async(
        &self,
        id: &str,
        permanent_private: bool,
        include_relays: bool,
        include_direct: bool,
    ) -> Result<String, VpnError> {
        self.slot_engine(id)?
            .share_uri_async(permanent_private, include_relays, include_direct)
            .await
    }

    pub fn pair_uri_for_blocking(&self, id: &str, uri: &str) -> Result<NodeId, VpnError> {
        self.slot_engine(id)?.pair_uri_blocking(uri)
    }

    pub async fn pair_uri_for_async(&self, id: &str, uri: &str) -> Result<NodeId, VpnError> {
        self.slot_engine(id)?.pair_uri_async(uri).await
    }

    pub fn add_relay_for_blocking(
        &self,
        id: &str,
        endpoint: &str,
        is_tcp: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?.add_relay_blocking(endpoint, is_tcp)
    }

    pub async fn add_relay_for_async(
        &self,
        id: &str,
        endpoint: &str,
        is_tcp: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?
            .add_relay_async(endpoint, is_tcp)
            .await
    }

    pub fn remove_relay_for_blocking(
        &self,
        id: &str,
        endpoint: &str,
        is_tcp: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?
            .remove_relay_blocking(endpoint, is_tcp)
    }

    pub async fn remove_relay_for_async(
        &self,
        id: &str,
        endpoint: &str,
        is_tcp: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?
            .remove_relay_async(endpoint, is_tcp)
            .await
    }

    pub fn restore_default_relays_for_blocking(&self, id: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.restore_default_relays_blocking()
    }

    pub async fn restore_default_relays_for_async(&self, id: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.restore_default_relays_async().await
    }

    pub fn set_relay_only_for_blocking(&self, id: &str, relay_only: bool) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_relay_only_blocking(relay_only)
    }

    pub async fn set_relay_only_for_async(
        &self,
        id: &str,
        relay_only: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_relay_only_async(relay_only).await
    }

    pub fn set_community_relays_enabled_for_blocking(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?
            .set_community_relays_enabled_blocking(enabled)
    }

    pub async fn set_community_relays_enabled_for_async(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?
            .set_community_relays_enabled_async(enabled)
            .await
    }

    pub fn set_exit_node_for(&self, id: &str, ident: Option<&str>) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_exit_node(ident)
    }

    pub fn set_peer_exit_allowed_for(
        &self,
        id: &str,
        ident: &str,
        allowed: bool,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_peer_exit_allowed(ident, allowed)
    }

    pub fn set_split_dns_for(&self, id: &str, enabled: bool) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_split_dns(enabled)
    }

    pub fn set_cgnat_ipv4_for(&self, id: &str, enabled: bool) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_cgnat_ipv4(enabled)
    }

    pub fn set_inbound_pairing_allowed_for(&self, id: &str, allowed: bool) -> Result<(), VpnError> {
        self.slot_engine(id)?.set_inbound_pairing_allowed(allowed)
    }

    pub fn resolve_peer_id_for(&self, id: &str, ident: &str) -> Result<NodeId, VpnError> {
        self.slot_engine(id)?.resolve_peer_id(ident)
    }

    pub fn disconnect_peer_for_blocking(&self, id: &str, peer_id: NodeId) -> Result<(), VpnError> {
        self.slot_engine(id)?.disconnect_peer_blocking(peer_id)
    }

    pub async fn disconnect_peer_for_async(
        &self,
        id: &str,
        peer_id: NodeId,
    ) -> Result<(), VpnError> {
        self.slot_engine(id)?.disconnect_peer_async(peer_id).await
    }

    pub fn reprobe_peer_for_blocking(&self, id: &str, ident: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.reprobe_peer_blocking(ident)
    }

    pub async fn reprobe_peer_for_async(&self, id: &str, ident: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.reprobe_peer_async(ident).await
    }

    pub fn rename_peer_for(
        &self,
        id: &str,
        ident: &str,
        new_name: &str,
    ) -> Result<String, VpnError> {
        self.slot_engine(id)?.rename_peer(ident, new_name)
    }

    pub fn remove_peer_for_blocking(&self, id: &str, ident: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.remove_peer_blocking(ident)
    }

    pub async fn remove_peer_for_async(&self, id: &str, ident: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.remove_peer_async(ident).await
    }

    pub fn ping_peer_for_blocking(&self, id: &str, ident: &str) -> Result<u64, VpnError> {
        self.slot_engine(id)?.ping_peer_blocking(ident)
    }

    pub async fn ping_peer_for_async(&self, id: &str, ident: &str) -> Result<u64, VpnError> {
        self.slot_engine(id)?.ping_peer_async(ident).await
    }

    pub fn bind_dns_name_for(
        &self,
        id: &str,
        label: &str,
        peer_ident: &str,
    ) -> Result<DnsBinding, VpnError> {
        self.slot_engine(id)?.bind_dns_name(label, peer_ident)
    }

    pub fn unbind_dns_name_for(&self, id: &str, label: &str) -> Result<(), VpnError> {
        self.slot_engine(id)?.unbind_dns_name(label)
    }

    pub fn list_dns_bindings_for(&self, id: &str) -> Result<Vec<DnsBinding>, VpnError> {
        Ok(self.slot_engine(id)?.list_dns_bindings())
    }

    /// Notifies ALL active identities of OS wake or underlay interface change.
    pub fn notify_wake_blocking(&self) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.notify_wake_async())
    }

    /// Notifies ALL active identities asynchronously of OS wake or underlay interface change.
    pub async fn notify_wake_async(&self) -> Result<(), VpnError> {
        let engines: Vec<Arc<VpnEngine>> = {
            let slots = self
                .slots
                .read()
                .map_err(|_| VpnError::Internal("hub slots lock poisoned"))?;
            let running: Vec<Arc<VpnEngine>> = slots
                .values()
                .filter(|s| s.engine.is_running())
                .map(|s| Arc::clone(&s.engine))
                .collect();
            if running.is_empty() {
                let default_id = self
                    .base_config
                    .settings
                    .identity_keyring()
                    .default_identity_id();
                slots
                    .get(default_id)
                    .map(|s| vec![Arc::clone(&s.engine)])
                    .unwrap_or_default()
            } else {
                running
            }
        };

        for engine in engines {
            let _ = engine.notify_wake_async().await;
        }
        Ok(())
    }
}

impl Drop for MultiIdentityHub {
    fn drop(&mut self) {
        if let Ok(mut cb) = self.inbound_cb.lock() {
            *cb = None;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            if let Some(rt) = self.runtime.take() {
                rt.block_on(self.stop_all_locked());
                drop(rt);
            }
        } else {
            if let Ok(mut slots) = self.slots.write() {
                for slot in slots.values_mut() {
                    slot.engine.set_inbound_callback(None);
                }
                slots.clear();
            }
            if let Some(rt) = self.runtime.take() {
                rt.shutdown_background();
            }
        }
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn compute_shared_address_space(
    config: &VpnConfig,
    records: &[IdentityRecord],
) -> AddressSpacePlan {
    if let Some(plan) = config.address_space_override.clone() {
        return plan;
    }
    let mut ignore_v4 = Vec::new();
    let mut ignore_v6 = Vec::new();
    for rec in records {
        if rec.node_id != NodeId::ZERO {
            let (v4s, v6s) = candidate_local_ips(&rec.node_id, &config.settings);
            ignore_v4.extend(v4s);
            ignore_v6.extend(v6s);
        }
    }
    let mut occupied = probe_host_occupied_ranges(&ignore_v4, &ignore_v6, &config.settings);
    if let Some(ref raw_extra) = config.extra_occupied_cidrs {
        let extra = parse_occupied_cidrs(raw_extra, &config.settings);
        merge_occupied_ranges(&mut occupied, &extra, &ignore_v4, &ignore_v6);
    }
    select_address_space(&occupied, &config.settings)
}

fn build_slot_engine(
    base_config: &VpnConfig,
    record: &IdentityRecord,
    shared_address_space: &AddressSpacePlan,
    runtime_handle: tokio::runtime::Handle,
) -> Arc<VpnEngine> {
    let default_id = base_config
        .settings
        .identity_keyring()
        .default_identity_id();
    let is_default = record.id == default_id;

    let listen_addr = if is_default {
        base_config.listen_addr
    } else {
        // Non-default identities always bind an ephemeral UDP port on the same IP family so
        // simultaneous local identities never collide on a fixed port.
        SocketAddr::new(base_config.listen_addr.ip(), 0)
    };
    let node_name = if is_default {
        base_config.node_name.clone()
    } else {
        Some(record.id.clone())
    };
    let seed_dir = if is_default {
        base_config.seed_dir.clone()
    } else {
        Some(record.seed_dir.clone())
    };

    let mut cfg = VpnConfig::new(record.state_dir.clone(), listen_addr);
    cfg.seed_dir = seed_dir;
    cfg.node_name = node_name;
    cfg.use_default_relays = base_config.use_default_relays;
    cfg.relay_only = base_config.relay_only;
    cfg.community_relays_enabled = base_config.community_relays_enabled;
    cfg.exit_server = if is_default {
        base_config.exit_server
    } else {
        false
    };
    cfg.settings = base_config.settings.clone();
    cfg.address_space_override = Some(shared_address_space.clone());
    cfg.extra_occupied_cidrs = None;

    let known_nid = (record.node_id != NodeId::ZERO).then_some(record.node_id);
    Arc::new(VpnEngine::new_with_shared_runtime(
        cfg,
        runtime_handle,
        known_nid,
    ))
}

fn attach_hub_inbound_wrapper(
    identity_id: &str,
    engine: &Arc<VpnEngine>,
    hub_cb: Arc<Mutex<Option<InboundCallback>>>,
    nat_table: Arc<Mutex<HubNatTable>>,
    settings: VpnSettings,
) {
    let id_owned = identity_id.to_string();
    let engine_weak = Arc::downgrade(engine);

    let wrapper: InboundCallback = Arc::new(move |packet: &[u8], af: u8| {
        let mut rewritten: Option<Vec<u8>> = None;

        if let Ok(parsed) = parse_ip_packet(packet, &settings)
            && let Some(eng) = engine_weak.upgrade()
            && let Some(local) = eng.local_identity()
        {
            let matches_this_identity_dst = match parsed.dst_ip {
                IpAddr::V6(v6) => v6 == local.overlay_ipv6,
                IpAddr::V4(v4) => v4 == local.cgnat_ipv4,
            };
            if matches_this_identity_dst {
                let l4_id = extract_l4_local_id(packet, &parsed, false);
                let key = NatFlowKey {
                    identity_id: id_owned.clone(),
                    proto: parsed.protocol,
                    local_l4_id: l4_id,
                    remote_ip: parsed.src_ip,
                };
                let orig_src_opt = nat_table
                    .lock()
                    .ok()
                    .and_then(|mut nat| nat.lookup_and_refresh(&key, Instant::now()));
                if let Some(orig_src_ip) = orig_src_opt {
                    match (parsed.version, orig_src_ip) {
                        (IpVersion::V6, IpAddr::V6(orig_v6)) if orig_v6 != local.overlay_ipv6 => {
                            let mut buf = packet[..parsed.total_len].to_vec();
                            translate_ipv6_packet(&mut buf, &parsed, None, Some(orig_v6));
                            rewritten = Some(buf);
                        }
                        (IpVersion::V4, IpAddr::V4(orig_v4)) if orig_v4 != local.cgnat_ipv4 => {
                            let mut buf = packet[..parsed.total_len].to_vec();
                            translate_ipv4_packet(&mut buf, &parsed, None, Some(orig_v4));
                            rewritten = Some(buf);
                        }
                        _ => {}
                    }
                }
            }
        }

        let out_slice = rewritten.as_deref().unwrap_or(packet);
        if let Ok(guard) = hub_cb.lock()
            && let Some(cb) = guard.as_ref()
        {
            cb(out_slice, af);
        }
    });

    engine.set_inbound_callback(Some(wrapper));
}

fn is_any_active_local_ip(active: &[ActiveIdentityView], ip: IpAddr) -> bool {
    active.iter().any(|entry| match ip {
        IpAddr::V6(v6) => v6 == entry.metrics.local.overlay_ipv6,
        IpAddr::V4(v4) => entry.metrics.cgnat_ipv4_enabled && v4 == entry.metrics.local.cgnat_ipv4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_table_enforces_capacity_and_ttl_eviction() {
        let mut table = HubNatTable::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        let peer_a: IpAddr = "fd00::a".parse().unwrap();
        let peer_b: IpAddr = "fd00::b".parse().unwrap();
        let peer_c: IpAddr = "fd00::c".parse().unwrap();
        let def_v6: IpAddr = "fd00::1".parse().unwrap();

        let k1 = NatFlowKey {
            identity_id: "work".into(),
            proto: IP_PROTO_UDP,
            local_l4_id: 40001,
            remote_ip: peer_a,
        };
        let k2 = NatFlowKey {
            identity_id: "work".into(),
            proto: IP_PROTO_UDP,
            local_l4_id: 40002,
            remote_ip: peer_b,
        };
        let k3 = NatFlowKey {
            identity_id: "work".into(),
            proto: IP_PROTO_UDP,
            local_l4_id: 40003,
            remote_ip: peer_c,
        };

        table.record(k1.clone(), def_v6, t0);
        table.record(k2.clone(), def_v6, t0 + Duration::from_secs(1));
        assert_eq!(table.len(), 2);

        // Capacity bound evicts oldest (k1) when k3 arrives.
        table.record(k3.clone(), def_v6, t0 + Duration::from_secs(2));
        assert_eq!(table.len(), 2);
        assert_eq!(
            table.lookup_and_refresh(&k1, t0 + Duration::from_secs(3)),
            None
        );
        assert_eq!(
            table.lookup_and_refresh(&k2, t0 + Duration::from_secs(3)),
            Some(def_v6)
        );
        assert_eq!(
            table.lookup_and_refresh(&k3, t0 + Duration::from_secs(3)),
            Some(def_v6)
        );

        // TTL expiry removes stale entries on lookup.
        assert_eq!(
            table.lookup_and_refresh(&k2, t0 + Duration::from_secs(120)),
            None
        );
        assert_eq!(table.len(), 1);

        // Removing identity purges remaining flows for that identity.
        table.remove_identity("work");
        assert_eq!(table.len(), 0);
    }
}
