//! Async VPN engine wrapping `ncmesh::MeshService::start_observed`.
//!
//! - Datagram-only L3 packet transport via `MeshHandle::send_message` (never `MeshStream`).
//! - Bounded non-blocking drop-at-edge TX and RX queues.
//! - Strict inbound L3 anti-spoof enforcement (`src_ip` must match peer overlay IPv6 / CGNAT IPv4
//!   unless the peer is explicitly authorized and active as Exit Node).
//! - Local RFC 1035 UDP/53 `*.mesh` split-DNS interception.
//! - Real-time event ring buffer, JSON state snapshot, and redacted diagnostics bundle.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use log::{debug, warn};
use ncmesh::dns::Hosts;
use ncmesh::service::{MeshHandle, MeshService, MeshServiceConfig};
use ncmesh::store::DurableStore;
use ncmesh::{DEFAULT_RELAY_HOSTS, DEFAULT_TCP_RELAY_HOSTS, NodeId, random_bytes};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::addr_space::{
    AddressSpacePlan, Ipv4Cidr, Ipv6Cidr, candidate_local_ips, merge_occupied_ranges,
    parse_occupied_cidrs, probe_host_occupied_ranges, select_address_space,
};
use crate::diag_ping::encode_ping;
use crate::packet::{
    IpVersion, SplitDnsOutcome, maybe_answer_mesh_dns, parse_ip_packet, translate_ipv4_packet,
    translate_ipv6_packet,
};
use crate::persistence::{
    PersistedDesktopState, PersistedRelay, load_desktop_state, save_desktop_state,
};
use crate::relay_probe::{
    RelayEntry, is_default_relay, listener_reaches, normalize_relay_endpoint,
};
use crate::router::{DnsBinding, LocalIdentity, OutboundRoute, Router, parse_mesh_uri, redact_uri};
use crate::settings::VpnSettings;
use crate::snapshot::{
    HubSnapshotExtras, collect_underlay_excluded_ips, diagnostics_text, snapshot_json,
    snapshot_json_with_hub_extras,
};
use crate::workers::{
    ActiveQueues, HotCounters, VpnEventRecord, format_utc_hms, spawn_mesh_event_task,
    spawn_peer_event_task, spawn_relay_dns_task, spawn_rx_dispatch_task, spawn_status_poll_task,
    spawn_tx_task,
};

/// Callback invoked for every validated inbound L3 packet or synthetic DNS reply.
/// Arguments: `(raw_ip_packet, address_family_4_or_6)`.
pub type InboundCallback = Arc<dyn Fn(&[u8], u8) + Send + Sync + 'static>;

/// Typed snapshot of the active tunnel addressing, routing, DNS, and underlay
/// loop-guard state needed by OS tunnel daemons (e.g. Linux `ncmesh-vpnd`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub running: bool,
    pub mtu: u16,
    pub local_overlay_ipv6: Ipv6Addr,
    pub local_cgnat_ipv4: Ipv4Addr,
    pub overlay_ipv6_prefix: Ipv6Cidr,
    pub cgnat_ipv4_prefix: Option<Ipv4Cidr>,
    pub dns_server_ipv6: Ipv6Addr,
    pub dns_server_ipv4: Option<Ipv4Addr>,
    pub split_dns_enabled: bool,
    pub cgnat_ipv4_enabled: bool,
    pub exit_server: bool,
    pub exit_node_id: Option<String>,
    pub underlay_excluded_ips: Vec<String>,
    pub probe_source_summary: String,
    pub detected_conflicts: Vec<String>,
}

/// Configuration for creating a [`VpnEngine`].
#[derive(Debug, Clone)]
pub struct VpnConfig {
    pub state_dir: PathBuf,
    pub seed_dir: Option<PathBuf>,
    pub node_name: Option<String>,
    pub listen_addr: SocketAddr,
    pub use_default_relays: bool,
    pub relay_only: bool,
    /// Opt in to pure-mesh community/volunteer edge relay discovery (default: false).
    pub community_relays_enabled: bool,
    /// Enable server-side Exit Node packet forwarding for explicitly authorized peers.
    pub exit_server: bool,
    pub settings: VpnSettings,
    /// Optional deterministic override for the overlay address-space plan (useful in tests).
    pub address_space_override: Option<AddressSpacePlan>,
    /// Optional serialized host-route handoff (`"<iface>\t<cidr>\n"`) from an unsandboxed caller.
    pub extra_occupied_cidrs: Option<String>,
}

impl VpnConfig {
    pub fn new(state_dir: impl Into<PathBuf>, listen_addr: SocketAddr) -> Self {
        let settings = VpnSettings::default();
        let exit_server = settings.exit_server().default_enabled();
        Self {
            state_dir: state_dir.into(),
            seed_dir: None,
            node_name: None,
            listen_addr,
            use_default_relays: false,
            relay_only: false,
            community_relays_enabled: false,
            exit_server,
            settings,
            address_space_override: None,
            extra_occupied_cidrs: None,
        }
    }
}

/// Fallible errors returned by [`VpnEngine`] operations (never contain secrets).
#[derive(Debug)]
pub enum VpnError {
    InvalidArgument(&'static str),
    NotStarted,
    AlreadyStarted,
    Busy,
    NotFound,
    Io(io::Error),
    Internal(&'static str),
}

impl std::fmt::Display for VpnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::NotStarted => write!(f, "vpn engine is not started"),
            Self::AlreadyStarted => write!(f, "vpn engine is already started"),
            Self::Busy => write!(f, "vpn queue is full"),
            Self::NotFound => write!(f, "item not found"),
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for VpnError {}

/// Shared synchronous authorization policy evaluated by `ncmesh::MeshServiceConfig::connect_hook`.
#[derive(Debug, Clone)]
pub(crate) struct AccessPolicy {
    pub(crate) inbound_pairing_allowed: bool,
    pub(crate) paired_peers: HashSet<NodeId>,
    pub(crate) revoked_peers: HashSet<NodeId>,
}

impl AccessPolicy {
    pub(crate) fn from_engine_state(st: &EngineState) -> Self {
        let paired_peers = st.router.peers_ordered().map(|p| p.node_id).collect();
        Self {
            inbound_pairing_allowed: st.inbound_pairing_allowed,
            paired_peers,
            revoked_peers: st.revoked_peers.clone(),
        }
    }

    pub(crate) fn sync_from_state(&mut self, st: &EngineState) {
        self.inbound_pairing_allowed = st.inbound_pairing_allowed;
        self.paired_peers.clear();
        self.paired_peers
            .extend(st.router.peers_ordered().map(|p| p.node_id));
        self.revoked_peers.clear();
        self.revoked_peers.extend(st.revoked_peers.iter().copied());
    }

    pub(crate) fn is_allowed(&self, peer_id: NodeId) -> bool {
        !self.revoked_peers.contains(&peer_id)
            && (self.inbound_pairing_allowed || self.paired_peers.contains(&peer_id))
    }
}

pub(crate) struct EngineState {
    pub(crate) router: Router,
    pub(crate) running: bool,
    pub(crate) reconnecting: bool,
    pub(crate) relay_only: bool,
    pub(crate) community_relays_enabled: bool,
    pub(crate) split_dns_enabled: bool,
    pub(crate) cgnat_ipv4_enabled: bool,
    pub(crate) inbound_pairing_allowed: bool,
    pub(crate) revoked_peers: HashSet<NodeId>,
    pub(crate) revoked_order: VecDeque<NodeId>,
    pub(crate) started_at: Option<Instant>,
    pub(crate) next_dns_refresh_at: Option<Instant>,
    pub(crate) relays: Vec<RelayEntry>,
    pub(crate) removed_default_relays: Vec<PersistedRelay>,
    pub(crate) events: VecDeque<VpnEventRecord>,
    pub(crate) next_event_seq: u64,
    pub(crate) last_uri_redacted: Option<String>,
    pub(crate) total_rx_mbps: f64,
    pub(crate) total_tx_mbps: f64,
}

impl EngineState {
    pub(crate) fn new(config: &VpnConfig) -> Self {
        Self::new_with_known_node_id(config, None)
    }

    pub(crate) fn new_with_known_node_id(
        config: &VpnConfig,
        known_node_id: Option<NodeId>,
    ) -> Self {
        let existing_identity =
            DurableStore::read_only_identity(&config.state_dir, config.seed_dir.as_deref())
                .ok()
                .flatten();

        let address_space = match config.address_space_override.clone() {
            Some(plan) => plan,
            None => {
                let (ignore_v4, ignore_v6) = match &existing_identity {
                    Some(pk) => candidate_local_ips(&pk.node_id(), &config.settings),
                    None => match known_node_id.filter(|n| *n != NodeId::ZERO) {
                        Some(nid) => candidate_local_ips(&nid, &config.settings),
                        None => (Vec::new(), Vec::new()),
                    },
                };
                let mut occupied =
                    probe_host_occupied_ranges(&ignore_v4, &ignore_v6, &config.settings);
                if let Some(ref raw_extra) = config.extra_occupied_cidrs {
                    let extra = parse_occupied_cidrs(raw_extra, &config.settings);
                    merge_occupied_ranges(&mut occupied, &extra, &ignore_v4, &ignore_v6);
                }
                select_address_space(&occupied, &config.settings)
            }
        };

        let placeholder_name = config.node_name.as_deref().unwrap_or("local-node");
        let resolved_node_id = existing_identity
            .map(|pk| pk.node_id())
            .or_else(|| known_node_id.filter(|n| *n != NodeId::ZERO));
        let local = match resolved_node_id {
            Some(nid) => LocalIdentity::from_node_id_with_plan(
                nid,
                config.node_name.as_deref(),
                config.listen_addr,
                &address_space,
                &config.settings,
            ),
            None => LocalIdentity::placeholder_with_plan(
                placeholder_name,
                &config.listen_addr.to_string(),
                &address_space,
                &config.settings,
            ),
        };

        let persisted = match load_desktop_state(&config.state_dir, &config.settings) {
            Ok(opt) => opt,
            Err(err) => {
                warn!("ignoring unreadable persisted desktop VPN state: {err}");
                None
            }
        };

        let relay_only = persisted
            .as_ref()
            .and_then(|p| p.relay_only)
            .unwrap_or(config.relay_only);
        let community_relays_enabled = persisted
            .as_ref()
            .and_then(|p| p.community_relays_enabled)
            .unwrap_or(config.community_relays_enabled);
        let split_dns_enabled = persisted
            .as_ref()
            .and_then(|p| p.split_dns_enabled)
            .unwrap_or(true);
        let ipv4_available = address_space.ipv4_prefix.is_some();
        let cgnat_ipv4_enabled = ipv4_available
            && persisted
                .as_ref()
                .and_then(|p| p.cgnat_ipv4_enabled)
                .unwrap_or(true);
        let inbound_pairing_allowed = persisted
            .as_ref()
            .and_then(|p| p.inbound_pairing_allowed)
            .unwrap_or(true);
        let max_revoked = config.settings.limits().max_revoked_peers().max(1);
        let mut revoked_peers: HashSet<NodeId> = HashSet::new();
        let mut revoked_order: VecDeque<NodeId> = VecDeque::new();
        if let Some(ref p) = persisted {
            for &nid in p.revoked_peers.iter().take(max_revoked) {
                if nid != NodeId::ZERO && revoked_peers.insert(nid) {
                    revoked_order.push_back(nid);
                }
            }
        }
        // Retain only suppressions matching current default relays (ignores obsolete 0.1.3 relay1/relay2 entries).
        let removed_default_relays: Vec<PersistedRelay> = persisted
            .as_ref()
            .map(|p| {
                p.removed_default_relays
                    .iter()
                    .filter(|r| is_default_relay(&r.addr, r.is_tcp))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let max_relays = config.settings.limits().max_relays();
        let mut relays: Vec<RelayEntry> = Vec::new();

        if let Some(ref p) = persisted {
            for r in &p.custom_relays {
                if relays.len() >= max_relays {
                    break;
                }
                if !relays
                    .iter()
                    .any(|e| e.is_tcp == r.is_tcp && e.addr.eq_ignore_ascii_case(&r.addr))
                {
                    let literal = r.addr.parse::<SocketAddr>().ok();
                    relays.push(RelayEntry::from_endpoint(
                        r.addr.clone(),
                        r.is_tcp,
                        !is_default_relay(&r.addr, r.is_tcp),
                        literal,
                    ));
                }
            }
        }

        if config.use_default_relays {
            for &h in DEFAULT_RELAY_HOSTS {
                if relays.len() >= max_relays {
                    break;
                }
                let removed = removed_default_relays
                    .iter()
                    .any(|r| !r.is_tcp && r.addr.eq_ignore_ascii_case(h));
                let exists = relays
                    .iter()
                    .any(|e| !e.is_tcp && e.addr.eq_ignore_ascii_case(h));
                if !removed && !exists {
                    let literal = h.parse::<SocketAddr>().ok();
                    relays.push(RelayEntry::from_endpoint(
                        h.to_string(),
                        false,
                        false,
                        literal,
                    ));
                }
            }
            for &h in DEFAULT_TCP_RELAY_HOSTS {
                if relays.len() >= max_relays {
                    break;
                }
                let removed = removed_default_relays
                    .iter()
                    .any(|r| r.is_tcp && r.addr.eq_ignore_ascii_case(h));
                let exists = relays
                    .iter()
                    .any(|e| e.is_tcp && e.addr.eq_ignore_ascii_case(h));
                if !removed && !exists {
                    let literal = h.parse::<SocketAddr>().ok();
                    relays.push(RelayEntry::from_endpoint(
                        h.to_string(),
                        true,
                        false,
                        literal,
                    ));
                }
            }
        }

        let ipv4_unavailable_reason = if !ipv4_available {
            Some(address_space.ipv4_shift_reason.clone().unwrap_or_else(|| {
                "All IPv4 overlay candidates conflicted; IPv4 overlay disabled (IPv6-only)."
                    .to_string()
            }))
        } else {
            None
        };

        let mut router = Router::with_address_space(local, address_space, config.settings.clone());
        router.set_exit_server(config.exit_server);
        if let Some(ref p) = persisted {
            let non_revoked: Vec<_> = p
                .peers
                .iter()
                .filter(|peer| !revoked_peers.contains(&peer.node_id))
                .cloned()
                .collect();
            router.restore_persisted_peers(&non_revoked, relay_only);
        }
        hydrate_saved_peers(&config.state_dir, &mut router, relay_only, &revoked_peers);
        if let Some(ref p) = persisted {
            router.restore_persisted_dns_aliases(&p.dns_aliases);
        }

        let mut state = Self {
            router,
            running: false,
            reconnecting: false,
            relay_only,
            community_relays_enabled,
            split_dns_enabled,
            cgnat_ipv4_enabled,
            inbound_pairing_allowed,
            revoked_peers,
            revoked_order,
            started_at: None,
            next_dns_refresh_at: None,
            relays,
            removed_default_relays,
            events: VecDeque::with_capacity(config.settings.queues().event_ring_capacity()),
            next_event_seq: 1,
            last_uri_redacted: None,
            total_rx_mbps: 0.0,
            total_tx_mbps: 0.0,
        };
        if let Some(reason) = ipv4_unavailable_reason {
            state.push_event(
                "route",
                "warn",
                "IPv4 overlay disabled (IPv6-only)",
                reason,
                &config.settings,
            );
        }
        state
    }

    pub(crate) fn revoke_peer(&mut self, peer_id: NodeId, settings: &VpnSettings) {
        if peer_id == NodeId::ZERO || self.revoked_peers.contains(&peer_id) {
            return;
        }
        let cap = settings.limits().max_revoked_peers().max(1);
        while self.revoked_peers.len() >= cap {
            if let Some(oldest) = self.revoked_order.pop_front() {
                self.revoked_peers.remove(&oldest);
            } else {
                break;
            }
        }
        self.revoked_peers.insert(peer_id);
        self.revoked_order.push_back(peer_id);
    }

    pub(crate) fn unrevoke_peer(&mut self, peer_id: NodeId) -> bool {
        if self.revoked_peers.remove(&peer_id) {
            self.revoked_order.retain(|id| *id != peer_id);
            true
        } else {
            false
        }
    }

    pub(crate) fn is_peer_revoked(&self, peer_id: &NodeId) -> bool {
        self.revoked_peers.contains(peer_id)
    }

    pub(crate) fn to_persisted(&self) -> PersistedDesktopState {
        let custom_relays = self
            .relays
            .iter()
            .filter(|r| r.is_custom)
            .map(|r| PersistedRelay {
                addr: r.addr.clone(),
                is_tcp: r.is_tcp,
            })
            .collect();
        PersistedDesktopState {
            relay_only: Some(self.relay_only),
            community_relays_enabled: Some(self.community_relays_enabled),
            split_dns_enabled: Some(self.split_dns_enabled),
            cgnat_ipv4_enabled: Some(self.cgnat_ipv4_enabled),
            inbound_pairing_allowed: Some(self.inbound_pairing_allowed),
            custom_relays,
            removed_default_relays: self.removed_default_relays.clone(),
            peers: self.router.export_persisted_peers(),
            revoked_peers: self.revoked_order.iter().copied().collect(),
            dns_aliases: self.router.export_persisted_dns_aliases(),
        }
    }

    pub(crate) fn push_event(
        &mut self,
        kind: &'static str,
        tone: &'static str,
        title: impl Into<String>,
        detail: impl Into<String>,
        settings: &VpnSettings,
    ) {
        let cap = settings.queues().event_ring_capacity();
        while self.events.len() >= cap {
            self.events.pop_back();
        }
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push_front(VpnEventRecord {
            seq,
            ts: format_utc_hms(),
            kind,
            tone,
            title: title.into(),
            detail: detail.into(),
        });
    }
}

/// Hydrates saved peer names from `DurableStore::inspect_saved_peers` without
/// overriding custom user renames already restored from `vpn_desktop_state.tsv`
/// and without re-inserting revoked peers.
fn hydrate_saved_peers(
    state_dir: &Path,
    router: &mut Router,
    global_relay_only: bool,
    revoked_peers: &HashSet<NodeId>,
) {
    let Ok(saved_peers) = DurableStore::inspect_saved_peers(state_dir) else {
        return;
    };
    for saved in saved_peers {
        let pid = saved.public_key.node_id();
        if revoked_peers.contains(&pid) {
            continue;
        }
        let saved_name = saved.name.as_deref();
        match router.peer(&pid) {
            None => {
                if let Ok(entry) = router.upsert_peer(pid, saved_name, None) {
                    entry.relay_only = global_relay_only;
                }
            }
            Some(existing) => {
                let default_slug = format!("peer-{}", existing.short_id);
                if existing.name == default_slug
                    && let Some(name) = saved_name
                    && !name.trim().is_empty()
                {
                    let _ = router.upsert_peer(pid, Some(name), None);
                }
            }
        }
    }
}

/// Deletes ONLY `<state_dir>/peers/<node_id_hex>.contact` and `.meta`,
/// strictly preserving `.seq` and `.floor` anti-replay files.
fn remove_peer_contact_and_meta(state_dir: &Path, peer_id: &NodeId) -> io::Result<()> {
    let peers_dir = state_dir.join("peers");
    let pid_hex = peer_id.to_string();
    for ext in ["contact", "meta"] {
        let path = peers_dir.join(format!("{pid_hex}.{ext}"));
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    fs::remove_file(&path)?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct RunningSession {
    handle: MeshHandle,
    service_task: JoinHandle<()>,
    worker_tasks: Vec<JoinHandle<()>>,
}

/// Compact per-identity telemetry snapshot used by `MultiIdentityHub` when aggregating
/// single-`utun` addresses, underlay exclusions, and `identities_json()`.
#[derive(Debug, Clone)]
pub(crate) struct HubIdentityMetrics {
    pub(crate) running: bool,
    pub(crate) relay_only: bool,
    pub(crate) community_relays_enabled: bool,
    pub(crate) cgnat_ipv4_enabled: bool,
    pub(crate) split_dns_enabled: bool,
    pub(crate) inbound_pairing_allowed: bool,
    pub(crate) exit_server: bool,
    pub(crate) exit_node_id: Option<String>,
    pub(crate) exit_node_name: Option<String>,
    pub(crate) local: LocalIdentity,
    pub(crate) peers_online: u64,
    pub(crate) peers_total: u64,
    pub(crate) rx_mbps: f64,
    pub(crate) tx_mbps: f64,
    pub(crate) dns_bindings_count: u64,
    pub(crate) underlay_excluded_ips: Vec<String>,
}

/// Owned, thread-safe VPN engine encapsulating `ncmesh::MeshService` and L3 routing.
pub struct VpnEngine {
    config: VpnConfig,
    state: Arc<RwLock<EngineState>>,
    access_policy: Arc<RwLock<AccessPolicy>>,
    counters: Arc<HotCounters>,
    inbound_cb: Arc<Mutex<Option<InboundCallback>>>,
    active_queues: Arc<RwLock<Option<ActiveQueues>>>,
    dns_refresh_notify: Arc<Notify>,
    persist_lock: Arc<Mutex<()>>,
    lifecycle_lock: tokio::sync::Mutex<()>,
    session: Mutex<Option<RunningSession>>,
    runtime_handle: tokio::runtime::Handle,
    runtime: Option<tokio::runtime::Runtime>,
}

impl VpnEngine {
    /// Creates a new stopped [`VpnEngine`] with a dedicated Tokio runtime for blocking/FFI callers.
    pub fn new(config: VpnConfig) -> Result<Self, VpnError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(config.settings.queues().runtime_worker_threads())
            .thread_name("ncmesh-vpn-core")
            .enable_all()
            .build()
            .map_err(VpnError::Io)?;
        let runtime_handle = runtime.handle().clone();
        let state = EngineState::new(&config);
        let access_policy = AccessPolicy::from_engine_state(&state);
        Ok(Self {
            config,
            state: Arc::new(RwLock::new(state)),
            access_policy: Arc::new(RwLock::new(access_policy)),
            counters: Arc::new(HotCounters::default()),
            inbound_cb: Arc::new(Mutex::new(None)),
            active_queues: Arc::new(RwLock::new(None)),
            dns_refresh_notify: Arc::new(Notify::new()),
            persist_lock: Arc::new(Mutex::new(())),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            session: Mutex::new(None),
            runtime_handle,
            runtime: Some(runtime),
        })
    }

    /// Creates a new stopped [`VpnEngine`] sharing an external Tokio runtime (used by `MultiIdentityHub`
    /// so running multiple simultaneous identities spawns zero extra runtime thread pools).
    pub(crate) fn new_with_shared_runtime(
        config: VpnConfig,
        runtime_handle: tokio::runtime::Handle,
        known_node_id: Option<NodeId>,
    ) -> Self {
        let state = EngineState::new_with_known_node_id(&config, known_node_id);
        let access_policy = AccessPolicy::from_engine_state(&state);
        Self {
            config,
            state: Arc::new(RwLock::new(state)),
            access_policy: Arc::new(RwLock::new(access_policy)),
            counters: Arc::new(HotCounters::default()),
            inbound_cb: Arc::new(Mutex::new(None)),
            active_queues: Arc::new(RwLock::new(None)),
            dns_refresh_notify: Arc::new(Notify::new()),
            persist_lock: Arc::new(Mutex::new(())),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            session: Mutex::new(None),
            runtime_handle,
            runtime: None,
        }
    }

    /// Serializes and atomically persists non-secret desktop metadata (`0600` temp -> fsync -> rename).
    /// Must NEVER be called while holding `self.state` lock.
    fn persist_desktop_state_inner(
        persist_lock: &Mutex<()>,
        state: &RwLock<EngineState>,
        state_dir: &Path,
        settings: &VpnSettings,
    ) {
        let Ok(_persist_guard) = persist_lock.lock() else {
            return;
        };
        let snapshot = match state.read() {
            Ok(st) => st.to_persisted(),
            Err(_) => return,
        };
        if let Err(err) = save_desktop_state(state_dir, &snapshot, settings) {
            warn!("failed to persist desktop VPN metadata: {err}");
        }
    }

    fn persist_desktop_state(&self) {
        Self::persist_desktop_state_inner(
            &self.persist_lock,
            &self.state,
            &self.config.state_dir,
            &self.config.settings,
        );
    }

    async fn persist_desktop_state_async(&self) {
        let persist_lock = Arc::clone(&self.persist_lock);
        let state = Arc::clone(&self.state);
        let state_dir = self.config.state_dir.clone();
        let settings = self.config.settings.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Self::persist_desktop_state_inner(&persist_lock, &state, &state_dir, &settings);
        })
        .await;
    }

    pub fn settings(&self) -> &VpnSettings {
        &self.config.settings
    }

    /// Registers or clears the inbound L3 packet callback.
    ///
    /// Serialized against in-flight callback execution so returning after clearing (`None`)
    /// guarantees no worker thread is still executing the previous callback.
    pub fn set_inbound_callback(&self, cb: Option<InboundCallback>) {
        if let Ok(mut slot) = self.inbound_cb.lock() {
            *slot = cb;
        }
    }

    /// Synchronous wrapper for FFI / non-async callers.
    pub fn start_blocking(&self) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.start_async())
    }

    /// Starts the underlying `MeshService::start_observed` and bounded packet tasks.
    pub async fn start_async(&self) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        {
            let guard = self
                .session
                .lock()
                .map_err(|_| VpnError::Internal("session lock poisoned"))?;
            if guard.is_some() {
                return Err(VpnError::AlreadyStarted);
            }
        }
        self.start_service_internal(false).await
    }

    /// Synchronous wrapper for FFI / non-async callers.
    pub fn stop_blocking(&self) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.stop_async())
    }

    /// Gracefully stops the engine (idempotent) and awaits worker termination.
    pub async fn stop_async(&self) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_service_internal(true).await;
        Ok(())
    }

    async fn start_service_internal(&self, is_restart: bool) -> Result<(), VpnError> {
        let mesh_cfg = self.build_mesh_config()?;
        let (handle, mesh_events, peer_events, service_task) =
            MeshService::start_observed(mesh_cfg)
                .await
                .map_err(VpnError::Io)?;

        let local_id = handle.local_node_id();
        let local_addr = handle.local_addr();

        // Update local identity, hydrate saved peer names from DurableStore, and collect reconnect addrs.
        let reconnect_addrs = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let plan = st.router.address_space().clone();
            let local = LocalIdentity::from_node_id_with_plan(
                local_id,
                self.config.node_name.as_deref(),
                local_addr,
                &plan,
                &self.config.settings,
            );
            st.router.set_local(local);
            let relay_only = st.relay_only;
            let st_ref = &mut *st;
            hydrate_saved_peers(
                &self.config.state_dir,
                &mut st_ref.router,
                relay_only,
                &st_ref.revoked_peers,
            );
            if let Ok(mut policy) = self.access_policy.write() {
                policy.sync_from_state(&st);
            }
            st.running = true;
            st.reconnecting = false;
            if st.started_at.is_none() {
                st.started_at = Some(Instant::now());
            }
            st.next_dns_refresh_at =
                Some(Instant::now() + self.config.settings.timers().dns_refresh_interval());
            if !is_restart {
                let v4_summary = plan
                    .ipv4_prefix
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "IPv6-only".to_string());
                let probe_summary = if plan.probe_source_summary.is_empty() {
                    "static override"
                } else {
                    plan.probe_source_summary.as_str()
                };
                let route_detail = if plan.detected_conflicts.is_empty() {
                    format!("Probe: {probe_summary} · No host conflicts")
                } else {
                    format!(
                        "Probe: {probe_summary} · Skipped: {}",
                        plan.detected_conflicts.join(", ")
                    )
                };
                let route_tone = if plan.ipv4_prefix.is_none() || plan.ipv6_shifted {
                    "warn"
                } else if plan.ipv4_shifted {
                    "primary"
                } else {
                    "ok"
                };
                st.push_event(
                    "route",
                    route_tone,
                    format!("Address space: {} · {}", plan.ipv6_prefix, v4_summary),
                    route_detail,
                    &self.config.settings,
                );
                let cover_note = if st.relay_only {
                    "QUIC/UDP + TLS 1.3/TCP cover · relay-only (direct probes & hints suppressed)"
                } else {
                    "QUIC/UDP + TLS 1.3/TCP cover · encrypted ENDPOINT_HINTS"
                };
                let exit_note = if st.router.exit_server() {
                    " · exit-server forwarding active"
                } else {
                    ""
                };
                let detail = format!(
                    "ncmesh {} · Bound {local_addr} · {cover_note} · {} · MTU {} · strict src_ip filter{exit_note}.",
                    env!("CARGO_PKG_VERSION"),
                    plan.ipv6_prefix,
                    self.config.settings.tunnel().mtu()
                );
                st.push_event(
                    "security",
                    "ok",
                    "VPN engine online",
                    detail,
                    &self.config.settings,
                );
            }
            st.router
                .peers_ordered()
                .filter_map(|p| p.saved_address.clone())
                .collect::<Vec<_>>()
        };

        // Sync already-persisted peers from MeshService into Router (never resurrecting revoked peers).
        let initial_statuses = handle.all_statuses().await;
        {
            if let Ok(mut st) = self.state.write() {
                let relay_only = st.relay_only;
                for status in &initial_statuses {
                    if st.is_peer_revoked(&status.peer_id) {
                        continue;
                    }
                    if st.router.peer(&status.peer_id).is_none() && !st.inbound_pairing_allowed {
                        continue;
                    }
                    if let Ok(entry) = st.router.upsert_peer(status.peer_id, None, None) {
                        entry.apply_mesh_status(status, relay_only, &self.config.settings);
                    }
                }
                if let Ok(mut policy) = self.access_policy.write() {
                    policy.sync_from_state(&st);
                }
            }
        }

        // Re-submit any dynamically paired addresses across service restarts.
        for addr in reconnect_addrs {
            let _ = handle.connect_address(addr).await;
        }

        let (tx_tx, tx_rx) =
            mpsc::channel::<(NodeId, Vec<u8>)>(self.config.settings.queues().tx_capacity());
        let (rx_tx, rx_rx) =
            mpsc::channel::<(Vec<u8>, u8)>(self.config.settings.queues().rx_capacity());

        {
            let mut q = self
                .active_queues
                .write()
                .map_err(|_| VpnError::Internal("queue lock poisoned"))?;
            *q = Some(ActiveQueues {
                tx_tx: tx_tx.clone(),
                rx_tx: rx_tx.clone(),
            });
        }

        let worker_tasks = vec![
            spawn_rx_dispatch_task(Arc::clone(&self.inbound_cb), rx_rx),
            spawn_tx_task(
                Arc::clone(&self.state),
                Arc::clone(&self.counters),
                handle.clone(),
                tx_rx,
            ),
            spawn_mesh_event_task(
                Arc::clone(&self.state),
                Arc::clone(&self.access_policy),
                Arc::clone(&self.counters),
                self.config.settings.clone(),
                Some(handle.clone()),
                mesh_events,
                rx_tx,
            ),
            spawn_peer_event_task(
                Arc::clone(&self.state),
                Arc::clone(&self.access_policy),
                self.config.settings.clone(),
                handle.clone(),
                peer_events,
            ),
            spawn_status_poll_task(
                Arc::clone(&self.state),
                Arc::clone(&self.access_policy),
                self.config.settings.clone(),
                handle.clone(),
            ),
            spawn_relay_dns_task(
                Arc::clone(&self.state),
                Arc::clone(&self.counters),
                Arc::clone(&self.dns_refresh_notify),
                self.config.settings.clone(),
                handle.clone(),
                local_addr,
            ),
        ];

        {
            let mut guard = self
                .session
                .lock()
                .map_err(|_| VpnError::Internal("session lock poisoned"))?;
            *guard = Some(RunningSession {
                handle,
                service_task,
                worker_tasks,
            });
        }

        Ok(())
    }

    async fn stop_service_internal(&self, log_stop_event: bool) {
        if let Ok(mut q) = self.active_queues.write() {
            *q = None;
        }
        let running = { self.session.lock().ok().and_then(|mut guard| guard.take()) };
        if let Some(sess) = running {
            let drain = self.config.settings.timers().shutdown_drain_timeout();
            let deadline = tokio::time::Instant::now() + drain;
            for task in &sess.worker_tasks {
                task.abort();
            }
            for task in sess.worker_tasks {
                let _ = tokio::time::timeout_at(deadline, task).await;
            }
            let _ = tokio::time::timeout_at(deadline, sess.handle.shutdown()).await;
            sess.service_task.abort();
            let _ = tokio::time::timeout_at(deadline, sess.service_task).await;

            // Serialize against any in-flight synchronous C/Swift inbound callback before returning
            // so callers may safely free callback `context` once `ncmesh_vpn_stop` returns.
            let cb = Arc::clone(&self.inbound_cb);
            let _ = tokio::task::spawn_blocking(move || {
                let _guard = cb.lock();
            })
            .await;
        }
        if let Ok(mut st) = self.state.write() {
            let was_running = st.running;
            st.running = false;
            st.reconnecting = false;
            st.started_at = None;
            st.next_dns_refresh_at = None;
            st.total_rx_mbps = 0.0;
            st.total_tx_mbps = 0.0;
            for peer in st.router.peers_mut() {
                peer.connected = false;
                peer.reconnecting = false;
                peer.connected_since = None;
                peer.pending_ping = None;
                peer.rx_mbps = 0.0;
                peer.tx_mbps = 0.0;
            }
            if log_stop_event && was_running {
                st.push_event(
                    "security",
                    "warn",
                    "VPN engine offline",
                    "Sent RECORD_CLOSE to active peers and released tunnel queues.",
                    &self.config.settings,
                );
            }
        }
    }

    async fn restart_service_if_running_locked(&self, reason: &str) -> Result<(), VpnError> {
        let is_running = self.session.lock().map(|g| g.is_some()).unwrap_or(false);
        if !is_running {
            return Ok(());
        }
        self.stop_service_internal(false).await;
        match self.start_service_internal(true).await {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Ok(mut st) = self.state.write() {
                    st.push_event(
                        "security",
                        "err",
                        "Mesh service restart failed",
                        format!("Failed to restart mesh service after {reason}: {err}"),
                        &self.config.settings,
                    );
                }
                Err(err)
            }
        }
    }

    fn build_mesh_config(&self) -> Result<MeshServiceConfig, VpnError> {
        let (relay_only, community_relays_enabled, udp_specs, tcp_specs) = {
            let st = self
                .state
                .read()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let mut udp = Vec::new();
            let mut tcp = Vec::new();
            for r in &st.relays {
                if r.is_tcp {
                    tcp.push(r.addr.clone());
                } else {
                    udp.push(r.addr.clone());
                }
            }
            (st.relay_only, st.community_relays_enabled, udp, tcp)
        };

        let mut cfg = MeshServiceConfig::new(&self.config.state_dir, self.config.listen_addr);
        cfg.root_seed_dir = self.config.seed_dir.clone();
        cfg.node_name = self.config.node_name.clone();
        cfg.max_peers = self.config.settings.limits().max_peers();
        cfg.relay_only = relay_only;
        cfg.auto_upgrade_direct = !relay_only;
        cfg.enable_community_relays = community_relays_enabled;
        cfg.use_default_relays = false; // Explicitly controlled via `state.relays` so user can remove defaults.
        let policy = Arc::clone(&self.access_policy);
        cfg.connect_hook = Some(Arc::new(move |pid| {
            policy
                .read()
                .map(|p| p.is_allowed(pid))
                .unwrap_or(false)
                .into()
        }));

        if !udp_specs.is_empty() || !tcp_specs.is_empty() {
            cfg.set_relays(&udp_specs, &tcp_specs)
                .map_err(VpnError::Io)?;
        }
        Ok(cfg)
    }

    /// Non-blocking outbound L3 packet injection from OS TUN / `NEPacketTunnelFlow`.
    ///
    /// - Validates IPv4/IPv6 header bounds up front.
    /// - Answers `*.mesh` UDP/53 split-DNS queries directly via the inbound callback
    ///   (and returns `REFUSED` for non-`.mesh` queries sent to `fd00::53` / `100.64.0.53`).
    /// - Routes overlay IPv6, CGNAT IPv4, or Exit-Node packets into the bounded TX queue
    ///   (dropping at the edge with `VpnError::Busy` when full).
    pub fn inject_outbound_packet(&self, packet: &[u8]) -> Result<(), VpnError> {
        self.inject_outbound_packet_inner(packet, true)
    }

    /// Hub-internal outbound L3 injection with local split-DNS skipped (already handled
    /// centrally across all active identities by `MultiIdentityHub`).
    pub(crate) fn inject_outbound_packet_no_dns(&self, packet: &[u8]) -> Result<(), VpnError> {
        self.inject_outbound_packet_inner(packet, false)
    }

    /// Enqueues a hub-synthesized `*.mesh` split-DNS reply onto this engine's bounded RX
    /// dispatch queue and increments `dns_queries_answered`.
    pub(crate) fn enqueue_synthetic_dns_reply(
        &self,
        dns_reply: Vec<u8>,
        af: u8,
    ) -> Result<(), VpnError> {
        let rx_tx = {
            let q = self
                .active_queues
                .read()
                .map_err(|_| VpnError::Internal("queue lock poisoned"))?;
            let Some(active) = q.as_ref() else {
                return Err(VpnError::NotStarted);
            };
            active.rx_tx.clone()
        };
        self.counters
            .dns_queries_answered
            .fetch_add(1, Ordering::Relaxed);
        rx_tx.try_send((dns_reply, af)).map_err(|_| {
            self.counters
                .rx_queue_drops_total
                .fetch_add(1, Ordering::Relaxed);
            VpnError::Busy
        })
    }

    fn inject_outbound_packet_inner(
        &self,
        packet: &[u8],
        enable_split_dns: bool,
    ) -> Result<(), VpnError> {
        let parsed = parse_ip_packet(packet, &self.config.settings)
            .map_err(|_| VpnError::InvalidArgument("invalid IP packet"))?;

        let (tx_tx, rx_tx) = {
            let q = self
                .active_queues
                .read()
                .map_err(|_| VpnError::Internal("queue lock poisoned"))?;
            let Some(active) = q.as_ref() else {
                return Err(VpnError::NotStarted);
            };
            (active.tx_tx.clone(), active.rx_tx.clone())
        };

        enum OutboundTranslation {
            None,
            V4 {
                src: Option<Ipv4Addr>,
                dst: Option<Ipv4Addr>,
            },
            V6 {
                src: Option<Ipv6Addr>,
                dst: Option<Ipv6Addr>,
            },
        }

        let (route, translation) = {
            let st = self
                .state
                .read()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let plan = st.router.address_space();
            let local = st.router.local();
            let is_local_src = match parsed.src_ip {
                IpAddr::V6(v6) => v6 == local.overlay_ipv6,
                IpAddr::V4(v4) => st.cgnat_ipv4_enabled && v4 == local.cgnat_ipv4,
            };
            // Skip local *.mesh DNS interception for external return packets forwarded on an
            // exit server so remote replies destined for a client peer are never hijacked.
            let allow_split_dns = enable_split_dns
                && st.split_dns_enabled
                && (!st.router.exit_server() || is_local_src);
            if allow_split_dns
                && let SplitDnsOutcome::Reply {
                    packet: dns_reply,
                    af,
                } = maybe_answer_mesh_dns(
                    packet,
                    &parsed,
                    &st.router,
                    st.cgnat_ipv4_enabled,
                    plan.ipv6_dns_server,
                    plan.ipv4_dns_server,
                    &self.config.settings,
                )
            {
                self.counters
                    .dns_queries_answered
                    .fetch_add(1, Ordering::Relaxed);
                return rx_tx.try_send((dns_reply, af)).map_err(|_| {
                    self.counters
                        .rx_queue_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    VpnError::Busy
                });
            }
            let resolved = st.router.resolve_outbound_with_src(
                parsed.src_ip,
                parsed.dst_ip,
                st.cgnat_ipv4_enabled,
            );
            let translation = match resolved {
                OutboundRoute::Peer(peer_id) => match parsed.version {
                    IpVersion::V6 if !plan.is_canonical_ipv6() => {
                        let new_src = (parsed.src_ip == IpAddr::V6(local.overlay_ipv6))
                            .then_some(local.canonical_ipv6);
                        let new_dst = st.router.peer(&peer_id).map(|p| p.canonical_ipv6);
                        OutboundTranslation::V6 {
                            src: new_src,
                            dst: new_dst,
                        }
                    }
                    IpVersion::V4 if !plan.is_canonical_ipv4() => {
                        let new_src = (parsed.src_ip == IpAddr::V4(local.cgnat_ipv4))
                            .then_some(local.canonical_ipv4);
                        let new_dst = st.router.peer(&peer_id).map(|p| p.canonical_ipv4);
                        OutboundTranslation::V4 {
                            src: new_src,
                            dst: new_dst,
                        }
                    }
                    _ => OutboundTranslation::None,
                },
                OutboundRoute::ExitNode(_) => match parsed.version {
                    IpVersion::V6
                        if !plan.is_canonical_ipv6()
                            && parsed.src_ip == IpAddr::V6(local.overlay_ipv6) =>
                    {
                        OutboundTranslation::V6 {
                            src: Some(local.canonical_ipv6),
                            dst: None,
                        }
                    }
                    IpVersion::V4
                        if !plan.is_canonical_ipv4()
                            && parsed.src_ip == IpAddr::V4(local.cgnat_ipv4) =>
                    {
                        OutboundTranslation::V4 {
                            src: Some(local.canonical_ipv4),
                            dst: None,
                        }
                    }
                    _ => OutboundTranslation::None,
                },
                OutboundRoute::Local | OutboundRoute::Drop => OutboundTranslation::None,
            };
            (resolved, translation)
        };

        match route {
            OutboundRoute::Peer(peer_id) | OutboundRoute::ExitNode(peer_id) => {
                let mut framed = packet[..parsed.total_len].to_vec();
                match translation {
                    OutboundTranslation::None => {}
                    OutboundTranslation::V4 { src, dst } => {
                        translate_ipv4_packet(&mut framed, &parsed, src, dst);
                    }
                    OutboundTranslation::V6 { src, dst } => {
                        translate_ipv6_packet(&mut framed, &parsed, src, dst);
                    }
                }
                tx_tx.try_send((peer_id, framed)).map_err(|_| {
                    self.counters
                        .tx_queue_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut st) = self.state.try_write()
                        && let Some(peer) = st.router.peer_mut(&peer_id)
                    {
                        peer.tx_drops = peer.tx_drops.saturating_add(1);
                    }
                    VpnError::Busy
                })
            }
            OutboundRoute::Local | OutboundRoute::Drop => Ok(()),
        }
    }

    pub fn set_relay_only_blocking(&self, relay_only: bool) -> Result<(), VpnError> {
        self.runtime_handle
            .block_on(self.set_relay_only_async(relay_only))
    }

    pub async fn set_relay_only_async(&self, relay_only: bool) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let is_running = self.session.lock().map(|g| g.is_some()).unwrap_or(false);
        let changed = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let prev = st.relay_only;
            st.relay_only = relay_only;
            for peer in st.router.peers_mut() {
                peer.relay_only = relay_only;
            }
            if prev != relay_only {
                let (title, detail, tone) = if relay_only {
                    (
                        "Relay-only mode enabled",
                        if is_running {
                            "Restarted mesh service to suppress direct UDP probes and address hints."
                        } else {
                            "Direct UDP probes and local IP address hints suppressed."
                        },
                        "primary",
                    )
                } else {
                    (
                        "Direct UDP re-enabled",
                        if is_running {
                            "Restarted mesh service to resume direct path probing where lower cost."
                        } else {
                            "Resuming direct path probing where lower cost."
                        },
                        "ok",
                    )
                };
                st.push_event("security", tone, title, detail, &self.config.settings);
            }
            prev != relay_only
        };
        if changed {
            self.persist_desktop_state_async().await;
            self.restart_service_if_running_locked("relay-only mode change")
                .await?;
        }
        Ok(())
    }

    pub fn set_community_relays_enabled_blocking(&self, enabled: bool) -> Result<(), VpnError> {
        self.runtime_handle
            .block_on(self.set_community_relays_enabled_async(enabled))
    }

    pub async fn set_community_relays_enabled_async(&self, enabled: bool) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let is_running = self.session.lock().map(|g| g.is_some()).unwrap_or(false);
        let changed = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let prev = st.community_relays_enabled;
            st.community_relays_enabled = enabled;
            if prev != enabled {
                let (title, detail, tone) = if enabled {
                    (
                        "Community relays enabled",
                        if is_running {
                            "Restarted mesh service to discover and probe verified volunteer edge relays."
                        } else {
                            "Will discover and probe verified volunteer edge relays when started."
                        },
                        "ok",
                    )
                } else {
                    (
                        "Community relays disabled",
                        if is_running {
                            "Restarted mesh service to use only configured operator/custom relays."
                        } else {
                            "Restricted to configured operator/custom relays."
                        },
                        "primary",
                    )
                };
                st.push_event("route", tone, title, detail, &self.config.settings);
            }
            prev != enabled
        };
        if changed {
            self.persist_desktop_state_async().await;
            self.restart_service_if_running_locked("community relays toggle")
                .await?;
        }
        Ok(())
    }

    pub fn set_split_dns(&self, enabled: bool) -> Result<(), VpnError> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            st.split_dns_enabled = enabled;
            st.push_event(
                "route",
                "primary",
                if enabled {
                    "Split DNS (*.mesh) enabled"
                } else {
                    "Split DNS (*.mesh) disabled"
                },
                if enabled {
                    "Intercepting local UDP/53 queries for *.mesh."
                } else {
                    "Bypassed local *.mesh DNS interception."
                },
                &self.config.settings,
            );
        }
        self.persist_desktop_state();
        Ok(())
    }

    pub fn set_cgnat_ipv4(&self, enabled: bool) -> Result<(), VpnError> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let plan = st.router.address_space().clone();
            if enabled && plan.ipv4_prefix.is_none() {
                st.cgnat_ipv4_enabled = false;
                st.push_event(
                    "route",
                    "warn",
                    "IPv4 overlay unavailable",
                    plan.ipv4_shift_reason.unwrap_or_else(|| {
                        "All IPv4 overlay candidates conflicted; staying on IPv6-only overlay."
                            .to_string()
                    }),
                    &self.config.settings,
                );
            } else {
                st.cgnat_ipv4_enabled = enabled;
                let detail = if enabled {
                    let v4_prefix = plan.ipv4_prefix.map(|c| c.to_string()).unwrap_or_else(|| {
                        self.config
                            .settings
                            .tunnel()
                            .cgnat_ipv4_prefix()
                            .to_string()
                    });
                    format!("Deterministic {v4_prefix} overlay IPv4 routing active.")
                } else {
                    format!("Overlay restricted to {} IPv6.", plan.ipv6_prefix)
                };
                st.push_event(
                    "route",
                    "primary",
                    if enabled {
                        "IPv4 CGNAT map enabled"
                    } else {
                        "IPv4 CGNAT map disabled"
                    },
                    detail,
                    &self.config.settings,
                );
            }
        }
        self.persist_desktop_state();
        Ok(())
    }

    /// Enables or disables accepting new inbound peer enrollments (`connect_hook` gate).
    ///
    /// - When `true` (default): any non-revoked peer may enroll inbound (e.g. via shared permanent URI).
    /// - When `false` ("lock pairing" / paired-only): only already-paired, non-revoked peers may connect.
    ///
    /// Persisted atomically and takes effect immediately without restarting `MeshService`.
    pub fn set_inbound_pairing_allowed(&self, allowed: bool) -> Result<(), VpnError> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            st.inbound_pairing_allowed = allowed;
            if let Ok(mut policy) = self.access_policy.write() {
                policy.sync_from_state(&st);
            }
            st.push_event(
                "security",
                if allowed { "ok" } else { "primary" },
                if allowed {
                    "Inbound pairing unlocked"
                } else {
                    "Inbound pairing locked (paired-only)"
                },
                if allowed {
                    "Accepting inbound enrollments from non-revoked peers."
                } else {
                    "Rejecting unknown inbound peer enrollments via connect_hook."
                },
                &self.config.settings,
            );
        }
        self.persist_desktop_state();
        Ok(())
    }

    /// Resolves a peer identifier (hex/b64url `NodeId`, short_id, or peer name) to a non-zero `NodeId`.
    pub fn resolve_peer_id(&self, ident: &str) -> Result<NodeId, VpnError> {
        let trimmed = ident.trim();
        if trimmed.is_empty() {
            return Err(VpnError::InvalidArgument("peer identifier cannot be empty"));
        }
        if let Ok(nid) = NodeId::from_b64url_or_hex(trimmed) {
            if nid == NodeId::ZERO {
                return Err(VpnError::InvalidArgument("peer NodeId cannot be zero"));
            }
            return Ok(nid);
        }
        let st = self
            .state
            .read()
            .map_err(|_| VpnError::Internal("state lock poisoned"))?;
        st.router
            .find_peer_id(trimmed)
            .ok_or(VpnError::InvalidArgument(
                "invalid or unknown peer identifier",
            ))
    }

    pub fn disconnect_peer_blocking(&self, peer_id: NodeId) -> Result<(), VpnError> {
        self.runtime_handle
            .block_on(self.disconnect_peer_async(peer_id))
    }

    /// Immediately kicks/disconnects `peer_id` (breaking active session, mid-handshake, and
    /// pending enrollments and disabling automatic redialing) WITHOUT removing or revoking it.
    pub async fn disconnect_peer_async(&self, peer_id: NodeId) -> Result<(), VpnError> {
        if peer_id == NodeId::ZERO {
            return Err(VpnError::InvalidArgument("peer NodeId cannot be zero"));
        }
        let handle = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()))
            .ok_or(VpnError::NotStarted)?;

        handle
            .disconnect_peer(peer_id, 0)
            .await
            .map_err(|_| VpnError::Internal("mesh disconnect_peer failed"))?;

        if let Ok(mut st) = self.state.write()
            && let Some(peer) = st.router.peer_mut(&peer_id)
        {
            peer.connected = false;
            peer.reconnecting = false;
            peer.connected_since = None;
            peer.pending_ping = None;
            let fqdn = peer.fqdn(&self.config.settings);
            st.push_event(
                "route",
                "warn",
                format!("Disconnected peer {fqdn}"),
                "Closed active mesh session and disabled redial without removing or revoking peer.",
                &self.config.settings,
            );
        }

        Ok(())
    }

    pub fn set_peer_exit_allowed(&self, ident: &str, allowed: bool) -> Result<(), VpnError> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let Some(peer_id) = st.router.find_peer_id(ident) else {
                return Err(VpnError::NotFound);
            };
            st.router.set_peer_exit_allowed(peer_id, allowed);
            let fqdn = st
                .router
                .peer(&peer_id)
                .map(|p| p.fqdn(&self.config.settings))
                .unwrap_or_default();
            let exit_server = st.router.exit_server();
            st.push_event(
                "security",
                "primary",
                format!(
                    "Exit-node permission {} ({fqdn})",
                    if allowed { "granted" } else { "revoked" }
                ),
                if allowed && exit_server {
                    "Exit-server forwarding enabled for peer (strict src_ip anti-spoof still enforced)."
                } else if allowed {
                    "L3 filter permits non-overlay src_ip when selected as active Exit Node."
                } else {
                    "L3 filter enforces strict src_ip == peer overlay_ipv6()."
                },
                &self.config.settings,
            );
        }
        self.persist_desktop_state();
        Ok(())
    }

    pub fn set_exit_node(&self, ident: Option<&str>) -> Result<(), VpnError> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            match ident.map(str::trim).filter(|s| !s.is_empty()) {
                None => {
                    let _ = st.router.set_active_exit_node(None);
                    let v6_prefix = st.router.address_space().ipv6_prefix;
                    st.push_event(
                        "route",
                        "ok",
                        "Exit node disabled",
                        format!("Returned to mesh-only overlay ({v6_prefix})."),
                        &self.config.settings,
                    );
                }
                Some(target) => {
                    let Some(peer_id) = st.router.find_peer_id(target) else {
                        return Err(VpnError::NotFound);
                    };
                    st.router.set_active_exit_node(Some(peer_id)).map_err(|_| {
                        VpnError::InvalidArgument("peer not authorized as exit node")
                    })?;
                    let fqdn = st
                        .router
                        .peer(&peer_id)
                        .map(|p| p.fqdn(&self.config.settings))
                        .unwrap_or_default();
                    st.push_event(
                        "route",
                        "primary",
                        format!("Exit node: {fqdn}"),
                        "Full tunnel (0.0.0.0/0, ::/0) routed via authorized exit peer.",
                        &self.config.settings,
                    );
                }
            }
        }
        self.persist_desktop_state();
        Ok(())
    }

    /// Renames a peer in the routing table and persists desktop metadata without restarting.
    pub fn rename_peer(&self, ident: &str, new_name: &str) -> Result<String, VpnError> {
        let final_name = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let (_, old_name, target_name) = st.router.rename_peer(ident, new_name)?;
            let suffix = self.config.settings.dns().suffix();
            st.push_event(
                "route",
                "primary",
                format!("Renamed peer {old_name}.{suffix}"),
                format!("Updated DNS label to {target_name}.{suffix}."),
                &self.config.settings,
            );
            target_name
        };
        self.persist_desktop_state();
        Ok(final_name)
    }

    /// Binds a custom `*.mesh` DNS name (e.g. `api` or `db.staging`, optional `.mesh` suffix)
    /// to a paired peer immediately with zero restart and persists atomically.
    pub fn bind_dns_name(&self, label: &str, peer_ident: &str) -> Result<DnsBinding, VpnError> {
        let binding = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let binding = st.router.bind_dns_name(label, peer_ident)?;
            let peer_fqdn = st
                .router
                .peer(&binding.node_id)
                .map(|p| p.fqdn(&self.config.settings))
                .unwrap_or_else(|| binding.node_id.to_string());
            st.push_event(
                "route",
                "primary",
                format!("Bound DNS {}", binding.fqdn),
                format!(
                    "Mapped {} -> {} ({}).",
                    binding.fqdn, peer_fqdn, binding.overlay_ipv6
                ),
                &self.config.settings,
            );
            binding
        };
        self.persist_desktop_state();
        Ok(binding)
    }

    /// Removes a custom `*.mesh` DNS name binding immediately with zero restart and persists atomically.
    pub fn unbind_dns_name(&self, label: &str) -> Result<(), VpnError> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let clean = st.router.unbind_dns_name(label)?;
            let suffix = self.config.settings.dns().suffix();
            st.push_event(
                "route",
                "warn",
                format!("Unbound DNS {clean}.{suffix}"),
                format!("Removed custom split-DNS alias {clean}.{suffix}."),
                &self.config.settings,
            );
        }
        self.persist_desktop_state();
        Ok(())
    }

    /// Lists all active custom `*.mesh` DNS name bindings in deterministic label order.
    pub fn list_dns_bindings(&self) -> Vec<DnsBinding> {
        self.state
            .read()
            .map(|st| st.router.list_dns_bindings())
            .unwrap_or_default()
    }

    pub fn remove_peer_blocking(&self, ident: &str) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.remove_peer_async(ident))
    }

    /// Unpairs/removes a peer, adds it to the persisted revocation denylist (enforced live by
    /// `connect_hook`), immediately tears down active sessions/handshakes/enrolls via
    /// `handle.disconnect_peer(peer_id, 1)`, and deletes ONLY `<state_dir>/peers/<node_id>.contact`
    /// and `.meta` (preserving `.seq` and `.floor` for anti-replay safety).
    pub async fn remove_peer_async(&self, ident: &str) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let (peer_id, fqdn) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let pid = st.router.find_peer_id(ident).ok_or(VpnError::NotFound)?;
            let fqdn = st
                .router
                .peer(&pid)
                .map(|p| p.fqdn(&self.config.settings))
                .unwrap_or_default();
            st.revoke_peer(pid, &self.config.settings);
            let _ = st.router.remove_peer(&pid.to_string());
            if let Ok(mut policy) = self.access_policy.write() {
                policy.sync_from_state(&st);
            }
            (pid, fqdn)
        };

        let handle_opt = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()));
        let was_running = handle_opt.is_some();

        if let Some(handle) = handle_opt {
            let _ = handle.disconnect_peer(peer_id, 1).await;
        }

        if let Ok(mut st) = self.state.write() {
            st.push_event(
                "security",
                "warn",
                format!("Removed peer {fqdn}"),
                if was_running {
                    "Revoked peer via connect_hook, disconnected session/enrolls, and deleted peer contact/meta (preserved .seq/.floor)."
                } else {
                    "Revoked peer and deleted peer contact/meta (preserved .seq/.floor anti-replay state)."
                },
                &self.config.settings,
            );
        }

        self.persist_desktop_state_async().await;
        let state_dir = self.config.state_dir.clone();
        tokio::task::spawn_blocking(move || remove_peer_contact_and_meta(&state_dir, &peer_id))
            .await
            .map_err(|_| VpnError::Internal("peer file cleanup task failed"))
            .and_then(|res| res.map_err(VpnError::Io))?;

        Ok(())
    }

    pub fn ping_peer_blocking(&self, ident: &str) -> Result<u64, VpnError> {
        self.runtime_handle.block_on(self.ping_peer_async(ident))
    }

    /// Sends an authenticated diagnostic E2E ping frame to a connected peer and records
    /// the pending nonce + `Instant` so the matching pong updates `last_ping_rtt_ms`.
    pub async fn ping_peer_async(&self, ident: &str) -> Result<u64, VpnError> {
        let handle = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()))
            .ok_or(VpnError::NotStarted)?;

        let mut nonce_bytes = [0u8; 8];
        random_bytes(&mut nonce_bytes)
            .map_err(|_| VpnError::Internal("failed to generate diagnostic ping nonce"))?;
        let nonce = u64::from_be_bytes(nonce_bytes);
        let now = Instant::now();

        let (peer_id, fqdn, timestamp_ms) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let pid = st.router.find_peer_id(ident).ok_or(VpnError::NotFound)?;
            let ts_ms = st
                .started_at
                .map(|s| {
                    u64::try_from(now.saturating_duration_since(s).as_millis()).unwrap_or(u64::MAX)
                })
                .unwrap_or(0);
            let fqdn = {
                let peer = st.router.peer_mut(&pid).ok_or(VpnError::NotFound)?;
                peer.pending_ping = Some((nonce, now));
                peer.fqdn(&self.config.settings)
            };
            st.push_event(
                "route",
                "primary",
                format!("Ping sent → {fqdn}"),
                "Sent authenticated E2E diagnostic ping frame.",
                &self.config.settings,
            );
            (pid, fqdn, ts_ms)
        };

        let frame = encode_ping(nonce, timestamp_ms);
        if let Err(err) = handle.send_message(peer_id, frame).await {
            if let Ok(mut st) = self.state.write() {
                if let Some(peer) = st.router.peer_mut(&peer_id)
                    && peer.pending_ping.is_some_and(|(n, _)| n == nonce)
                {
                    peer.pending_ping = None;
                }
                st.push_event(
                    "route",
                    "warn",
                    format!("Ping failed ({fqdn})"),
                    format!("Could not transmit diagnostic ping: {err}"),
                    &self.config.settings,
                );
            }
            return Err(VpnError::Internal("peer not reachable for ping"));
        }

        Ok(nonce)
    }

    pub fn pair_uri_blocking(&self, uri: &str) -> Result<NodeId, VpnError> {
        self.runtime_handle.block_on(self.pair_uri_async(uri))
    }

    /// Pairs/connects to a peer using an `ncmesh://` URI (supports 0.1.5 permanent private shares).
    pub async fn pair_uri_async(&self, uri: &str) -> Result<NodeId, VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let addr = parse_mesh_uri(uri, &self.config.settings)
            .map_err(|_| VpnError::InvalidArgument("invalid ncmesh URI"))?;
        let redacted = redact_uri(uri, &self.config.settings);
        let peer_id = addr.node_id;

        if peer_id == NodeId::ZERO {
            return Err(VpnError::InvalidArgument("peer NodeId cannot be zero"));
        }

        let mut handle_opt = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()));

        // Validate peer_id != local_node_id BEFORE mutating Router, AccessPolicy, or disk.
        let local_node_id = handle_opt
            .as_ref()
            .map(MeshHandle::local_node_id)
            .or_else(|| self.state.read().ok().map(|s| s.router.local().node_id))
            .unwrap_or(NodeId::ZERO);
        if local_node_id != NodeId::ZERO && peer_id == local_node_id {
            return Err(VpnError::InvalidArgument("cannot pair with own NodeId"));
        }

        // If this peer was removed earlier in the SAME run, MeshService still retains its
        // `durable_committed == true` slot in memory while `.contact` was deleted on disk.
        // Without evicting that stale slot, `commit_peer_if_provisional` may skip re-saving
        // `.contact` on disk. Validate that a private invite is present and recycle the service
        // cleanly ONLY in that same-run re-pair case so `.contact` is durably persisted.
        if let Some(ref handle) = handle_opt {
            let contact_path = self
                .config
                .state_dir
                .join("peers")
                .join(format!("{peer_id}.contact"));
            let has_stale_mesh_slot =
                handle.peer_status(peer_id).await.is_some() && !contact_path.exists();
            if has_stale_mesh_slot {
                if addr.invite.is_none() {
                    return Err(VpnError::InvalidArgument(
                        "first pairing requires a private address",
                    ));
                }
                self.restart_service_if_running_locked("re-pairing previously removed peer")
                    .await?;
                handle_opt = self
                    .session
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|s| s.handle.clone()));
            }
        }

        // Snapshot prior state for atomic rollback if `connect_address` fails, then unrevoke
        // and pre-insert into Router + AccessPolicy BEFORE calling `connect_address`.
        let (prev_entry, was_revoked, fqdn, assigned_v6) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let prev_entry = st.router.peer(&peer_id).cloned();
            let was_revoked = st.unrevoke_peer(peer_id);
            let upsert_res =
                st.router
                    .upsert_peer(peer_id, addr.name.as_deref(), Some(addr.clone()));
            let (fqdn, assigned_v6) = match upsert_res {
                Ok(entry) => (entry.fqdn(&self.config.settings), entry.overlay_ipv6),
                Err(_) => {
                    if was_revoked {
                        st.revoke_peer(peer_id, &self.config.settings);
                    }
                    return Err(VpnError::Busy);
                }
            };
            if let Ok(mut policy) = self.access_policy.write() {
                policy.sync_from_state(&st);
            }
            (prev_entry, was_revoked, fqdn, assigned_v6)
        };

        if let Some(handle) = handle_opt
            && let Err(err) = handle.connect_address(addr).await
        {
            // Roll back Router and AccessPolicy cleanly without persisting anything.
            if let Ok(mut st) = self.state.write() {
                match prev_entry {
                    None => {
                        let _ = st.router.remove_peer(&peer_id.to_string());
                    }
                    Some(old) => {
                        let current_name = st.router.peer(&peer_id).map(|p| p.name.clone());
                        if let Some(p) = st.router.peer_mut(&peer_id) {
                            p.saved_address = old.saved_address;
                        }
                        if current_name.as_deref() != Some(old.name.as_str()) {
                            let _ = st.router.rename_peer(&peer_id.to_string(), &old.name);
                        }
                    }
                }
                if was_revoked {
                    st.revoke_peer(peer_id, &self.config.settings);
                }
                if let Ok(mut policy) = self.access_policy.write() {
                    policy.sync_from_state(&st);
                }
            }
            return Err(match err {
                ncmesh::MeshError::InvalidArgument(_) => {
                    VpnError::InvalidArgument("mesh connect_address rejected URI")
                }
                _ => VpnError::Internal("mesh connect_address failed"),
            });
        }

        if let Ok(mut st) = self.state.write() {
            st.last_uri_redacted = Some(redacted);
            st.push_event(
                "security",
                "ok",
                format!("Paired {fqdn}"),
                format!("Assigned {assigned_v6} · ML-DSA-65 identity queued for handshake."),
                &self.config.settings,
            );
        }
        self.persist_desktop_state_async().await;
        Ok(peer_id)
    }

    pub fn share_uri_blocking(
        &self,
        permanent_private: bool,
        include_relays: bool,
        include_direct: bool,
    ) -> Result<String, VpnError> {
        self.runtime_handle.block_on(self.share_uri_async(
            permanent_private,
            include_relays,
            include_direct,
        ))
    }

    pub async fn share_uri_async(
        &self,
        permanent_private: bool,
        include_relays: bool,
        include_direct: bool,
    ) -> Result<String, VpnError> {
        let handle = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()))
            .ok_or(VpnError::NotStarted)?;

        let relay_only = self.state.read().map(|s| s.relay_only).unwrap_or(false);

        let mut addr = if permanent_private {
            handle
                .private_address(include_relays)
                .await
                .map_err(|_| VpnError::Internal("failed to build private address"))?
        } else {
            handle
                .shareable_address(include_relays)
                .await
                .map_err(|_| VpnError::Internal("failed to build shareable address"))?
        };

        if relay_only || !include_direct {
            addr.direct_addrs.clear();
            addr.hosts.direct.clear();
        } else if addr.direct_addrs.is_empty() && !handle.local_addr().ip().is_unspecified() {
            addr = addr.with_direct_addrs([handle.local_addr()]);
        }

        Ok(addr.to_uri())
    }

    pub fn add_relay_blocking(&self, endpoint: &str, is_tcp: bool) -> Result<(), VpnError> {
        self.runtime_handle
            .block_on(self.add_relay_async(endpoint, is_tcp))
    }

    pub async fn add_relay_async(&self, endpoint: &str, is_tcp: bool) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let (normalized, effective_is_tcp) =
            normalize_relay_endpoint(endpoint, is_tcp, &self.config.settings)?;

        // Validate syntax via ncmesh's non-blocking endpoint parser.
        let (ips, hosts) = if effective_is_tcp {
            Hosts::parse(&[], &[normalized], &[])
        } else {
            Hosts::parse(&[normalized], &[], &[])
        }
        .map_err(|_| VpnError::InvalidArgument("malformed relay endpoint"))?;

        let canonical_str = if effective_is_tcp {
            ips.tcp
                .first()
                .map(SocketAddr::to_string)
                .or_else(|| hosts.tcp.first().cloned())
        } else {
            ips.udp
                .first()
                .map(SocketAddr::to_string)
                .or_else(|| hosts.udp.first().cloned())
        }
        .ok_or(VpnError::InvalidArgument("no relay endpoint parsed"))?;

        let literal_sock = if effective_is_tcp {
            ips.tcp.first().copied()
        } else {
            ips.udp.first().copied()
        };

        let effective_listen_addr = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.local_addr()))
            .unwrap_or(self.config.listen_addr);

        // Ensure address family compatibility for literal UDP relays.
        // Dual-stack listeners (`[::]`) accept both IPv4 and IPv6 literal UDP relays.
        if !effective_is_tcp
            && let Some(sock) = literal_sock
            && !listener_reaches(effective_listen_addr, sock)
        {
            return Err(VpnError::InvalidArgument(
                "UDP relay address family mismatches listener",
            ));
        }

        let already_exists = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let dup = st.relays.iter().any(|r| {
                r.addr.eq_ignore_ascii_case(&canonical_str) && r.is_tcp == effective_is_tcp
            });
            if !dup {
                if st.relays.len() >= self.config.settings.limits().max_relays() {
                    return Err(VpnError::Busy);
                }
                st.removed_default_relays.retain(|r| {
                    !(r.is_tcp == effective_is_tcp && r.addr.eq_ignore_ascii_case(&canonical_str))
                });
                let is_custom = !is_default_relay(&canonical_str, effective_is_tcp);
                st.relays.insert(
                    0,
                    RelayEntry::from_endpoint(
                        canonical_str.clone(),
                        effective_is_tcp,
                        is_custom,
                        literal_sock,
                    ),
                );
                let proto = if effective_is_tcp { "TCP" } else { "UDP" };
                st.push_event(
                    "route",
                    "ok",
                    format!("Added {proto} relay {canonical_str}"),
                    "Hot-registered relay and triggered DNS/probe watcher without service restart.",
                    &self.config.settings,
                );
            }
            dup
        };

        if already_exists {
            return Ok(());
        }

        self.persist_desktop_state_async().await;

        let handle_opt = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()));

        if let Some(handle) = handle_opt {
            if let Some(sock) = literal_sock {
                let _ = handle.add_relay(sock, effective_is_tcp).await;
            }
            // For hostnames, spawn_relay_dns_task resolves DNS and calls handle.add_relay live.
            self.dns_refresh_notify.notify_one();
        }
        Ok(())
    }

    pub fn remove_relay_blocking(&self, endpoint: &str, is_tcp: bool) -> Result<(), VpnError> {
        self.runtime_handle
            .block_on(self.remove_relay_async(endpoint, is_tcp))
    }

    pub async fn remove_relay_async(&self, endpoint: &str, is_tcp: bool) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let trimmed = endpoint.trim().to_ascii_lowercase();
        let is_running = self.session.lock().map(|g| g.is_some()).unwrap_or(false);
        let removed = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let pos = st
                .relays
                .iter()
                .position(|r| r.addr.to_ascii_lowercase() == trimmed && r.is_tcp == is_tcp);
            match pos {
                Some(idx) => {
                    let r = st.relays.remove(idx);
                    if is_default_relay(&r.addr, r.is_tcp)
                        && st.removed_default_relays.len()
                            < self.config.settings.limits().max_relays()
                        && !st
                            .removed_default_relays
                            .iter()
                            .any(|e| e.is_tcp == r.is_tcp && e.addr.eq_ignore_ascii_case(&r.addr))
                    {
                        st.removed_default_relays.push(PersistedRelay {
                            addr: r.addr.clone(),
                            is_tcp: r.is_tcp,
                        });
                    }
                    st.push_event(
                        "route",
                        "warn",
                        format!("Removed relay {}", r.addr),
                        if is_running {
                            "Restarted mesh service to retire relay circuit."
                        } else {
                            "Retired relay endpoint from configuration."
                        },
                        &self.config.settings,
                    );
                    true
                }
                None => false,
            }
        };
        if !removed {
            return Err(VpnError::NotFound);
        }
        self.persist_desktop_state_async().await;
        self.restart_service_if_running_locked("relay removal")
            .await?;
        Ok(())
    }

    pub fn restore_default_relays_blocking(&self) -> Result<(), VpnError> {
        self.runtime_handle
            .block_on(self.restore_default_relays_async())
    }

    /// Clears suppressed default-relay removals, re-adds `DEFAULT_RELAY_HOSTS` &
    /// `DEFAULT_TCP_RELAY_HOSTS`, persists desktop state, and hot-registers via DNS refresh
    /// without restarting `MeshService`.
    pub async fn restore_default_relays_async(&self) -> Result<(), VpnError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let literal_restored: Vec<(SocketAddr, bool)> = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            st.removed_default_relays.clear();
            let max_relays = self.config.settings.limits().max_relays();
            let mut added = 0usize;
            let mut literals = Vec::new();

            for &h in DEFAULT_RELAY_HOSTS {
                if st.relays.len() >= max_relays {
                    break;
                }
                let exists = st
                    .relays
                    .iter()
                    .any(|e| !e.is_tcp && e.addr.eq_ignore_ascii_case(h));
                if !exists {
                    let literal = h.parse::<SocketAddr>().ok();
                    if let Some(sock) = literal {
                        literals.push((sock, false));
                    }
                    st.relays.push(RelayEntry::from_endpoint(
                        h.to_string(),
                        false,
                        false,
                        literal,
                    ));
                    added += 1;
                }
            }
            for &h in DEFAULT_TCP_RELAY_HOSTS {
                if st.relays.len() >= max_relays {
                    break;
                }
                let exists = st
                    .relays
                    .iter()
                    .any(|e| e.is_tcp && e.addr.eq_ignore_ascii_case(h));
                if !exists {
                    let literal = h.parse::<SocketAddr>().ok();
                    if let Some(sock) = literal {
                        literals.push((sock, true));
                    }
                    st.relays.push(RelayEntry::from_endpoint(
                        h.to_string(),
                        true,
                        false,
                        literal,
                    ));
                    added += 1;
                }
            }

            st.push_event(
                "route",
                "ok",
                "Restored default relays",
                if added > 0 {
                    format!(
                        "Restored {added} default operator relay(s) and triggered live DNS hot-add."
                    )
                } else {
                    "All default operator relays are already configured; refreshed DNS pool."
                        .to_string()
                },
                &self.config.settings,
            );
            literals
        };

        self.persist_desktop_state_async().await;
        let handle_opt = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()));
        if let Some(handle) = handle_opt {
            let listen_addr = handle.local_addr();
            for (sock, is_tcp) in literal_restored {
                if is_tcp || listener_reaches(listen_addr, sock) {
                    let _ = handle.add_relay(sock, is_tcp).await;
                }
            }
            self.dns_refresh_notify.notify_one();
        }
        Ok(())
    }

    pub fn reprobe_peer_blocking(&self, ident: &str) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.reprobe_peer_async(ident))
    }

    pub async fn reprobe_peer_async(&self, ident: &str) -> Result<(), VpnError> {
        let (peer_id, target_addr, fqdn) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            let Some(pid) = st.router.find_peer_id(ident) else {
                return Err(VpnError::NotFound);
            };
            let peer = st.router.peer_mut(&pid).ok_or(VpnError::NotFound)?;
            if !peer.connected {
                peer.reconnecting = true;
            }
            let addr = peer
                .saved_address
                .clone()
                .unwrap_or_else(|| ncmesh::MeshAddress::new(pid));
            let fqdn = peer.fqdn(&self.config.settings);
            st.push_event(
                "route",
                "primary",
                format!("Manual PATH_CHALLENGE → {fqdn}"),
                "Probing direct UDP + all active relay circuits.",
                &self.config.settings,
            );
            (pid, addr, fqdn)
        };

        let handle_opt = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()));
        if let Some(handle) = handle_opt {
            let _ = handle.connect_address(target_addr).await;
            if let Some(status) = handle.peer_status(peer_id).await
                && let Ok(mut st) = self.state.write()
            {
                let relay_only = st.relay_only;
                if let Some(peer) = st.router.peer_mut(&peer_id) {
                    peer.apply_mesh_status(&status, relay_only, &self.config.settings);
                }
            }
        } else {
            debug!("reprobe requested while stopped for {fqdn}");
        }
        Ok(())
    }

    pub fn notify_wake_blocking(&self) -> Result<(), VpnError> {
        self.runtime_handle.block_on(self.notify_wake_async())
    }

    /// Handles host OS sleep/wake or network path change.
    pub async fn notify_wake_async(&self) -> Result<(), VpnError> {
        let handle_opt = self
            .session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.handle.clone()));

        let peer_addrs = {
            let mut st = self
                .state
                .write()
                .map_err(|_| VpnError::Internal("state lock poisoned"))?;
            if st.running {
                st.reconnecting = true;
            }
            let mut addrs = Vec::new();
            for peer in st.router.peers_mut() {
                if peer.connected {
                    peer.reconnecting = true;
                }
                addrs.push(
                    peer.saved_address
                        .clone()
                        .unwrap_or_else(|| ncmesh::MeshAddress::new(peer.node_id)),
                );
            }
            st.push_event(
                "route",
                "warn",
                "OS wake — re-probing active circuits",
                "Triggered MonotonicClock check, DNS refresh, and PATH_CHALLENGE probes.",
                &self.config.settings,
            );
            addrs
        };

        self.dns_refresh_notify.notify_one();

        if let Some(handle) = handle_opt {
            let _now_ms = handle.clock().now_ms();
            for addr in peer_addrs {
                let _ = handle.connect_address(addr).await;
            }
            let statuses = handle.all_statuses().await;
            if let Ok(mut st) = self.state.write() {
                let relay_only = st.relay_only;
                st.reconnecting = false;
                let mut seen_ids = HashSet::with_capacity(statuses.len());
                let mut newly_added = false;
                for status in &statuses {
                    if st.is_peer_revoked(&status.peer_id) {
                        continue;
                    }
                    let was_known = st.router.peer(&status.peer_id).is_some();
                    if !was_known && !st.inbound_pairing_allowed {
                        continue;
                    }
                    seen_ids.insert(status.peer_id);
                    if let Ok(entry) = st.router.upsert_peer(status.peer_id, None, None) {
                        if !was_known {
                            newly_added = true;
                        }
                        entry.apply_mesh_status(status, relay_only, &self.config.settings);
                    }
                }
                if newly_added && let Ok(mut policy) = self.access_policy.write() {
                    policy.sync_from_state(&st);
                }
                for peer in st.router.peers_mut() {
                    if !seen_ids.contains(&peer.node_id) {
                        peer.reconnecting = false;
                    }
                }
            }
        } else if let Ok(mut st) = self.state.write() {
            st.reconnecting = false;
            for peer in st.router.peers_mut() {
                peer.reconnecting = false;
            }
        }
        Ok(())
    }

    /// Returns whether this engine is configured for server-side Exit Node packet forwarding.
    pub fn is_exit_server(&self) -> bool {
        self.state
            .read()
            .ok()
            .is_some_and(|s| s.router.exit_server())
    }

    /// Returns the local overlay identity snapshot.
    pub fn local_identity(&self) -> Option<LocalIdentity> {
        self.state.read().ok().map(|s| s.router.local().clone())
    }

    /// Returns the active host-local overlay address-space plan.
    pub fn address_space(&self) -> Option<AddressSpacePlan> {
        self.state
            .read()
            .ok()
            .map(|s| s.router.address_space().clone())
    }

    /// Returns a typed snapshot of the active tunnel addressing, routing, DNS, and
    /// underlay loop-guard IPs for OS tunnel managers.
    pub fn route_snapshot(&self) -> Result<RouteSnapshot, VpnError> {
        let st = self
            .state
            .read()
            .map_err(|_| VpnError::Internal("state lock poisoned"))?;
        let local = st.router.local();
        let plan = st.router.address_space();
        let probe_source_summary = if plan.probe_source_summary.is_empty() {
            "static override".to_string()
        } else {
            plan.probe_source_summary.clone()
        };
        Ok(RouteSnapshot {
            running: st.running,
            mtu: self.config.settings.tunnel().mtu(),
            local_overlay_ipv6: local.overlay_ipv6,
            local_cgnat_ipv4: local.cgnat_ipv4,
            overlay_ipv6_prefix: plan.ipv6_prefix,
            cgnat_ipv4_prefix: plan.ipv4_prefix,
            dns_server_ipv6: plan.ipv6_dns_server,
            dns_server_ipv4: plan.ipv4_dns_server,
            split_dns_enabled: st.split_dns_enabled,
            cgnat_ipv4_enabled: st.cgnat_ipv4_enabled,
            exit_server: st.router.exit_server(),
            exit_node_id: st.router.active_exit_node().map(|n| n.to_string()),
            underlay_excluded_ips: collect_underlay_excluded_ips(&st),
            probe_source_summary,
            detected_conflicts: plan.detected_conflicts.clone(),
        })
    }

    /// Builds the full JSON snapshot string for Swift / UI consumption.
    pub fn snapshot_json(&self) -> String {
        let Ok(st) = self.state.read() else {
            return "{}".to_string();
        };
        snapshot_json(&st, &self.counters, &self.config.settings)
    }

    /// Builds the full JSON snapshot string with hub-level aggregated single-`utun` metadata.
    pub(crate) fn snapshot_json_with_hub_extras(&self, extras: &HubSnapshotExtras) -> String {
        let Ok(st) = self.state.read() else {
            return "{}".to_string();
        };
        snapshot_json_with_hub_extras(&st, &self.counters, &self.config.settings, Some(extras))
    }

    /// Returns whether this engine currently has an active running mesh session.
    pub(crate) fn is_running(&self) -> bool {
        self.state.read().ok().is_some_and(|s| s.running)
    }

    /// Returns a compact telemetry & addressing view for `MultiIdentityHub` aggregation.
    pub(crate) fn hub_identity_metrics(&self) -> Option<HubIdentityMetrics> {
        let st = self.state.read().ok()?;
        let peers_online = st.router.peers_ordered().filter(|p| p.connected).count() as u64;
        let peers_total = st.router.peer_count() as u64;
        let dns_bindings_count = st.router.dns_binding_count() as u64;
        let active_exit = st.router.active_exit_node();
        let exit_node_id = active_exit.map(|id| id.to_string());
        let exit_node_name = active_exit.and_then(|id| st.router.peer(&id).map(|p| p.name.clone()));
        Some(HubIdentityMetrics {
            running: st.running,
            relay_only: st.relay_only,
            community_relays_enabled: st.community_relays_enabled,
            cgnat_ipv4_enabled: st.cgnat_ipv4_enabled,
            split_dns_enabled: st.split_dns_enabled,
            inbound_pairing_allowed: st.inbound_pairing_allowed,
            exit_server: st.router.exit_server(),
            exit_node_id,
            exit_node_name,
            local: st.router.local().clone(),
            peers_online,
            peers_total,
            rx_mbps: st.total_rx_mbps,
            tx_mbps: st.total_tx_mbps,
            dns_bindings_count,
            underlay_excluded_ips: collect_underlay_excluded_ips(&st),
        })
    }

    /// Resolves outbound routing for `(src_ip, dst_ip)` against this identity's routing table.
    pub(crate) fn resolve_outbound_route(&self, src_ip: IpAddr, dst_ip: IpAddr) -> OutboundRoute {
        self.state
            .read()
            .ok()
            .map(|st| {
                st.router
                    .resolve_outbound_with_src(src_ip, dst_ip, st.cgnat_ipv4_enabled)
            })
            .unwrap_or(OutboundRoute::Drop)
    }

    /// Resolves an exact explicit custom `*.mesh` DNS binding inside this identity.
    pub(crate) fn lookup_dns_exact_alias(&self, label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
        self.state
            .read()
            .ok()
            .and_then(|st| st.router.resolve_dns_exact_alias(label))
    }

    /// Resolves a `*.mesh` hostname (custom alias, local node, peer name, or short_id)
    /// inside this identity.
    pub(crate) fn resolve_dns_in_identity(&self, host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
        self.state
            .read()
            .ok()
            .and_then(|st| st.router.resolve_dns(host_label))
    }

    /// Updates local identity from a newly generated master `NodeId` while stopped.
    pub(crate) fn refresh_local_node_id_if_stopped(&self, node_id: NodeId) {
        if node_id == NodeId::ZERO {
            return;
        }
        if let Ok(mut st) = self.state.write()
            && !st.running
            && st.router.local().node_id != node_id
        {
            let plan = st.router.address_space().clone();
            let local = LocalIdentity::from_node_id_with_plan(
                node_id,
                self.config.node_name.as_deref(),
                self.config.listen_addr,
                &plan,
                &self.config.settings,
            );
            st.router.set_local(local);
        }
    }

    /// Appends a hub-level security/routing event onto this identity's bounded event ring.
    pub(crate) fn push_hub_event(
        &self,
        kind: &'static str,
        tone: &'static str,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) {
        if let Ok(mut st) = self.state.write() {
            st.push_event(kind, tone, title, detail, &self.config.settings);
        }
    }

    /// Builds a redacted diagnostics text bundle safe for sharing in bug reports.
    ///
    /// Never includes `.crypto_seed`, private contact pins, or `?query` secrets.
    pub fn diagnostics_text(&self) -> String {
        let Ok(st) = self.state.read() else {
            return "ncmesh-vpn-core diagnostics unavailable".to_string();
        };
        diagnostics_text(&st, &self.counters, &self.config.settings)
    }
}

impl Drop for VpnEngine {
    fn drop(&mut self) {
        if let Ok(mut q) = self.active_queues.write() {
            *q = None;
        }
        if let Ok(mut slot) = self.inbound_cb.lock() {
            *slot = None;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            if let Some(rt) = self.runtime.take() {
                rt.block_on(self.stop_service_internal(false));
                drop(rt);
            } else {
                // Hub-managed engine dropped outside a Tokio runtime: abort any leftover tasks cleanly.
                if let Ok(mut guard) = self.session.lock()
                    && let Some(sess) = guard.take()
                {
                    for t in sess.worker_tasks {
                        t.abort();
                    }
                    sess.service_task.abort();
                }
            }
        } else {
            if let Ok(mut guard) = self.session.lock()
                && let Some(sess) = guard.take()
            {
                for t in sess.worker_tasks {
                    t.abort();
                }
                sess.service_task.abort();
            }
            if let Some(rt) = self.runtime.take() {
                rt.shutdown_background();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag_ping::encode_pong;
    use crate::packet::build_ipv6_udp_packet;
    use ncmesh::service::{MeshEvent, TransportKind};

    #[tokio::test]
    async fn mesh_event_task_tracks_migrations_reconnects_records_diag_pong_and_all_rx_counters() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.address_space_override = Some(AddressSpacePlan::canonical());
        let eng = VpnEngine::new(cfg).unwrap();

        let local_v6 = eng.local_identity().unwrap().overlay_ipv6;
        let peer_id = NodeId([0x7a; 48]);
        let peer_v6 = peer_id.overlay_ipv6();
        let direct_addr: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let relay_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let (ev_tx, ev_rx) = mpsc::channel::<MeshEvent>(16);
        let (rx_tx, mut rx_rx) = mpsc::channel::<(Vec<u8>, u8)>(16);
        let task = spawn_mesh_event_task(
            Arc::clone(&eng.state),
            Arc::clone(&eng.access_policy),
            Arc::clone(&eng.counters),
            eng.config.settings.clone(),
            None,
            ev_rx,
            rx_tx,
        );

        // 1. Connect
        ev_tx
            .send(MeshEvent::PeerConnected {
                peer_id,
                transport: TransportKind::Direct(direct_addr),
            })
            .await
            .unwrap();

        // 2. Migrate twice (Direct -> Relayed -> Direct)
        ev_tx
            .send(MeshEvent::PeerMigrated {
                peer_id,
                transport: TransportKind::Relayed {
                    relay: relay_addr,
                    circuit_id: ncmesh::CircuitId([1u8; 16]),
                },
            })
            .await
            .unwrap();
        ev_tx
            .send(MeshEvent::PeerMigrated {
                peer_id,
                transport: TransportKind::Direct(direct_addr),
            })
            .await
            .unwrap();

        // 3. Diagnostic ping & pong frames must NOT increment spoof_drops or non_ip_drops!
        {
            let mut st = eng.state.write().unwrap();
            let _ = st.router.upsert_peer(peer_id, None, None);
            if let Some(p) = st.router.peer_mut(&peer_id) {
                p.pending_ping = Some((0xdead_beef, Instant::now()));
            }
        }
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: encode_ping(0x1111, 100),
                record_order: Some((3, 8)),
            })
            .await
            .unwrap();
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: encode_pong(0xdead_beef, 100),
                record_order: Some((3, 9)),
            })
            .await
            .unwrap();

        // 4. Non-IP chat payload with record_order
        let chat = b"hello-browser".to_vec();
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: chat.clone(),
                record_order: Some((3, 10)),
            })
            .await
            .unwrap();

        // 5. Spoofed IPv6 packet with record_order
        let spoof = build_ipv6_udp_packet(
            "fd00:dead:beef::1".parse().unwrap(),
            local_v6,
            1000,
            2000,
            b"spoof",
        );
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: spoof.clone(),
                record_order: Some((3, 11)),
            })
            .await
            .unwrap();

        // 6. Valid L3 IPv6 packet with record_order
        let valid = build_ipv6_udp_packet(peer_v6, local_v6, 1001, 2001, b"valid-l3");
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: valid.clone(),
                record_order: Some((3, 12)),
            })
            .await
            .unwrap();

        // 7. Close and reconnect
        ev_tx
            .send(MeshEvent::PeerClosed { peer_id, reason: 0 })
            .await
            .unwrap();
        ev_tx
            .send(MeshEvent::PeerConnected {
                peer_id,
                transport: TransportKind::Direct(direct_addr),
            })
            .await
            .unwrap();

        drop(ev_tx);
        task.await.unwrap();

        // Only the single valid L3 packet reached rx_rx.
        let (got_pkt, got_af) = rx_rx.try_recv().expect("expected valid L3 packet");
        assert_eq!(got_af, 6);
        assert_eq!(got_pkt, valid);
        assert!(rx_rx.try_recv().is_err());

        let expected_raw_bytes = (chat.len() + spoof.len() + valid.len()) as u64;
        let snap = eng.snapshot_json();
        for expected in [
            "\"rx_messages\":3",
            "\"rx_packets\":1",
            &format!("\"rx_bytes\":{}", valid.len()),
            &format!("\"rx_raw_bytes\":{expected_raw_bytes}"),
            "\"non_ip_drops\":1",
            "\"spoof_drops\":1",
            "\"migrations_total\":2",
            "\"reconnects_total\":2",
            "\"last_record_seq\":3",
            "\"last_record_num\":12",
            "\"client_transport\":\"direct\"",
            "\"hop_count\":0",
            "\"rekey_in_sec\":null",
        ] {
            assert!(
                snap.contains(expected),
                "missing `{expected}` in snapshot:\n{snap}"
            );
        }
        assert!(
            !snap.contains("\"last_ping_rtt_ms\":null"),
            "matching diagnostic pong should populate last_ping_rtt_ms:\n{snap}"
        );

        let diag = eng.diagnostics_text();
        for expected in [
            "rx_pkts=1",
            "tx_pkts=0",
            "rx_msgs=3",
            "migrations=2",
            "rekeys=0",
            "spoof_drops=1",
            "non_ip_drops=1",
        ] {
            assert!(
                diag.contains(expected),
                "missing `{expected}` in diagnostics:\n{diag}"
            );
        }
    }

    #[tokio::test]
    async fn diag_pong_flood_is_bounded_by_semaphore() {
        use crate::workers::spawn_mesh_event_task_with_pong_sem;
        use tokio::sync::Semaphore;

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.settings = VpnSettings::default().with_max_in_flight_diag_pongs(2);
        let eng = VpnEngine::new(cfg).unwrap();
        eng.start_async().await.unwrap();

        let handle = eng
            .session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.handle.clone())
            .expect("started engine must have MeshHandle");

        let peer_id = NodeId([0x8b; 48]);
        let pong_sem = Arc::new(Semaphore::new(
            eng.config.settings.limits().max_in_flight_diag_pongs(),
        ));
        // Hold all permits to simulate saturated in-flight pong sends.
        let held_permits = pong_sem.clone().acquire_many_owned(2).await.unwrap();

        let (ev_tx, ev_rx) = mpsc::channel::<MeshEvent>(32);
        let (rx_tx, _rx_rx) = mpsc::channel::<(Vec<u8>, u8)>(8);
        let task = spawn_mesh_event_task_with_pong_sem(
            Arc::clone(&eng.state),
            Arc::clone(&eng.access_policy),
            Arc::clone(&eng.counters),
            eng.config.settings.clone(),
            Some(handle),
            ev_rx,
            rx_tx,
            Arc::clone(&pong_sem),
        );

        // Flood 20 diagnostic pings while the semaphore is exhausted -> all 20 dropped at edge.
        for i in 0..20u64 {
            ev_tx
                .send(MeshEvent::MessageReceived {
                    peer_id,
                    payload: encode_ping(1000 + i, i),
                    record_order: Some((1, i)),
                })
                .await
                .unwrap();
        }
        // Barrier: wait until the mesh event task processes all 20 pings.
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while eng.counters.diag_pong_drops_total.load(Ordering::Relaxed) < 20
            && Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            eng.counters.diag_pong_drops_total.load(Ordering::Relaxed),
            20,
            "all 20 flooded pings must drop when semaphore is full"
        );

        // Release permits; subsequent ping acquires a permit and is NOT dropped.
        drop(held_permits);
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: encode_ping(9999, 99),
                record_order: Some((1, 21)),
            })
            .await
            .unwrap();

        drop(ev_tx);
        task.await.unwrap();
        assert_eq!(
            eng.counters.diag_pong_drops_total.load(Ordering::Relaxed),
            20,
            "ping after permits released must not be dropped"
        );
        eng.stop_async().await.unwrap();
    }

    #[tokio::test]
    async fn exit_server_mesh_event_task_blocks_spoofed_src_and_forbidden_dst_over_wire() {
        use crate::packet::build_ipv4_udp_packet;

        let dir = tempfile::tempdir().unwrap();
        let shifted_plan = AddressSpacePlan::from_prefixes(
            Ipv6Cidr::parse_cidr("fd6e::/16").unwrap(),
            Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()),
            Some("test v6 shift".to_string()),
            Some("test v4 shift".to_string()),
        );
        let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.exit_server = true;
        cfg.address_space_override = Some(shifted_plan.clone());
        let eng = VpnEngine::new(cfg).unwrap();

        let peer_id = NodeId([0x9c; 48]);
        let other_peer_id = NodeId([0x9d; 48]);
        let (peer_canon_v6, peer_canon_v4, peer_host_v4, other_canon_v4) = {
            let mut st = eng.state.write().unwrap();
            let p = st.router.upsert_peer(peer_id, Some("alice"), None).unwrap();
            let p_c6 = p.canonical_ipv6;
            let p_c4 = p.canonical_ipv4;
            let p_h4 = p.cgnat_ipv4;
            let o = st
                .router
                .upsert_peer(other_peer_id, Some("bob"), None)
                .unwrap();
            let o_c4 = o.canonical_ipv4;
            st.router.set_peer_exit_allowed(peer_id, true);
            (p_c6, p_c4, p_h4, o_c4)
        };

        let (ev_tx, ev_rx) = mpsc::channel::<MeshEvent>(16);
        let (rx_tx, mut rx_rx) = mpsc::channel::<(Vec<u8>, u8)>(16);
        let task = spawn_mesh_event_task(
            Arc::clone(&eng.state),
            Arc::clone(&eng.access_policy),
            Arc::clone(&eng.counters),
            eng.config.settings.clone(),
            None,
            ev_rx,
            rx_tx,
        );

        // 1. Spoofed src_ip -> external dst: MUST drop.
        // 2. Authentic src_ip -> loopback (127.0.0.1): MUST drop.
        // 3. Authentic src_ip -> link-local IMDS (169.254.169.254): MUST drop.
        // 4. Authentic src_ip -> canonical split-DNS (100.64.0.53 / fd00::53): MUST drop.
        // 5. Authentic src_ip -> another peer's overlay IP (lateral): MUST drop.
        // 6. Unauthorized peer (bob) -> 1.1.1.1: MUST drop.
        // 7. Authentic authorized peer (alice) -> 1.1.1.1: MUST allow & translate src to shifted 198.18/15!
        let bad_packets: Vec<(NodeId, Vec<u8>)> = vec![
            (
                peer_id,
                build_ipv4_udp_packet(
                    Ipv4Addr::new(100, 64, 99, 99),
                    Ipv4Addr::new(1, 1, 1, 1),
                    40000,
                    443,
                    b"spoof-src",
                ),
            ),
            (
                peer_id,
                build_ipv4_udp_packet(peer_canon_v4, Ipv4Addr::LOCALHOST, 40001, 80, b"loopback"),
            ),
            (
                peer_id,
                build_ipv4_udp_packet(
                    peer_canon_v4,
                    Ipv4Addr::new(169, 254, 169, 254),
                    40002,
                    80,
                    b"imds",
                ),
            ),
            (
                peer_id,
                build_ipv4_udp_packet(
                    peer_canon_v4,
                    Ipv4Addr::new(100, 64, 0, 53),
                    40003,
                    53,
                    b"dns4",
                ),
            ),
            (
                peer_id,
                build_ipv6_udp_packet(
                    peer_canon_v6,
                    "fd00::53".parse().unwrap(),
                    40004,
                    53,
                    b"dns6",
                ),
            ),
            (
                peer_id,
                build_ipv4_udp_packet(peer_canon_v4, other_canon_v4, 40005, 80, b"lateral"),
            ),
            (
                other_peer_id,
                build_ipv4_udp_packet(
                    other_canon_v4,
                    Ipv4Addr::new(1, 1, 1, 1),
                    40006,
                    443,
                    b"unauth",
                ),
            ),
        ];

        for (i, (pid, pkt)) in bad_packets.into_iter().enumerate() {
            ev_tx
                .send(MeshEvent::MessageReceived {
                    peer_id: pid,
                    payload: pkt,
                    record_order: Some((1, i as u64)),
                })
                .await
                .unwrap();
        }

        let valid_egress = build_ipv4_udp_packet(
            peer_canon_v4,
            Ipv4Addr::new(1, 1, 1, 1),
            40007,
            443,
            b"allowed-egress",
        );
        ev_tx
            .send(MeshEvent::MessageReceived {
                peer_id,
                payload: valid_egress,
                record_order: Some((1, 99)),
            })
            .await
            .unwrap();

        drop(ev_tx);
        task.await.unwrap();

        let (got, af) = rx_rx.try_recv().expect("expected allowed egress packet");
        assert_eq!(af, 4);
        assert!(rx_rx.try_recv().is_err(), "no bad packets may reach TUN");
        let parsed = parse_ip_packet(&got, &eng.config.settings).unwrap();
        assert_eq!(parsed.src_ip, IpAddr::V4(peer_host_v4));
        assert_eq!(parsed.dst_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(&got[parsed.payload_offset + 8..], b"allowed-egress");
        assert_eq!(
            eng.counters.spoof_drops_total.load(Ordering::Relaxed),
            7,
            "all 7 malicious/unauthorized packets must increment spoof_drops_total"
        );
    }

    #[tokio::test]
    async fn duplicate_peer_event_and_community_relays_toggle_persist_and_surface() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        let eng = VpnEngine::new(cfg).unwrap();

        assert!(
            eng.snapshot_json()
                .contains("\"community_relays_enabled\":false")
        );
        eng.set_community_relays_enabled_async(true).await.unwrap();
        assert!(
            eng.snapshot_json()
                .contains("\"community_relays_enabled\":true")
        );

        // Reload from disk and verify community_relays_enabled persisted atomically.
        let reloaded =
            VpnEngine::new(VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap())).unwrap();
        assert!(
            reloaded
                .snapshot_json()
                .contains("\"community_relays_enabled\":true")
        );

        // Inject DuplicatePeerDetected and SESSION_REPLACED close into the mesh event worker.
        let peer_id = NodeId([0x66; 48]);
        let (ev_tx, ev_rx) = mpsc::channel::<MeshEvent>(8);
        let (rx_tx, _rx_rx) = mpsc::channel::<(Vec<u8>, u8)>(8);
        let task = spawn_mesh_event_task(
            Arc::clone(&eng.state),
            Arc::clone(&eng.access_policy),
            Arc::clone(&eng.counters),
            eng.config.settings.clone(),
            None,
            ev_rx,
            rx_tx,
        );
        ev_tx
            .send(MeshEvent::PeerConnected {
                peer_id,
                transport: TransportKind::Direct("198.51.100.10:47620".parse().unwrap()),
            })
            .await
            .unwrap();
        ev_tx
            .send(MeshEvent::DuplicatePeerDetected {
                peer_id,
                active_endpoint: "198.51.100.10:47620".parse().unwrap(),
                conflicting_endpoint: "203.0.113.20:47620".parse().unwrap(),
            })
            .await
            .unwrap();
        ev_tx
            .send(MeshEvent::PeerClosed {
                peer_id,
                reason: ncmesh::service::CLOSE_REASON_SESSION_REPLACED,
            })
            .await
            .unwrap();
        drop(ev_tx);
        task.await.unwrap();

        let snap = eng.snapshot_json();
        assert!(
            snap.contains("\"duplicate_peer_detections\":1"),
            "snapshot must count duplicate peer detections: {snap}"
        );
        assert!(
            snap.contains("Duplicate identity rejected"),
            "snapshot must record duplicate rejection live event: {snap}"
        );
        assert!(
            snap.contains("session replaced"),
            "snapshot must record SESSION_REPLACED close event: {snap}"
        );
    }
}
