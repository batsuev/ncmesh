//! Multi-identity mesh runtime pool (`IdentityPool`) managing `0..N` isolated local
//! `ncmesh` identities simultaneously, each backed by:
//! - Single-master-key [`IdentityRegistry`] (`ncmesh-vpn-core::identity_keyring`) so ONE
//!   32-byte master seed (`<root>/.crypto_seed`) derives all child identities and wraps
//!   imported `.ncmesh-id` backups at rest (zero extra Keychain entries).
//! - Real `MeshService::start_observed` + `MeshStreamMux` (PQ-encrypted TCP tunnels) +
//!   `ncmesh_vpn_core::Router` (peer routing, RFC 1035 `*.mesh` DNS bindings, URI redaction).
//! - Bounded authenticated agent messaging inbox ring buffer and `diag_ping` RTT probes.
//! - Optional Linux/BSD `ncmesh-vpnd` Unix IPC passthrough (`"vpnd"` target).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use log::warn;
use ncmesh::dns::Hosts;
use ncmesh::service::{
    CLOSE_REASON_SESSION_REPLACED, MeshEvent, MeshHandle, MeshService, MeshServiceConfig, PeerEvent,
};
use ncmesh::store::DurableStore;
use ncmesh::stream::MeshStreamMux;
use ncmesh::{MeshAddress, NodeId, random_bytes, sys};
use ncmesh_vpn_core::diag_ping::{DiagFrame, decode_frame, encode_ping, encode_pong};
use ncmesh_vpn_core::{
    DnsBinding, HydratedSeed, IdentityKind, IdentityRecord, IdentityRegistry, LocalIdentity,
    Router, VpnSettings, export_identity_backup, parse_mesh_uri, redact_uri, short_node_id,
    validate_identity_id,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, oneshot};
use tokio::task::JoinHandle;

use crate::allowlist::ExposeAllowlist;
use crate::mcp::{BoxFuture, McpBackend, ResourceContent, ResourceDescriptor};
use crate::settings::McpSettings;
use crate::tunnels::TunnelManager;
use crate::vpnd::VpndClient;

/// Configuration for opening an [`IdentityPool`].
#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub state_root: PathBuf,
    pub allowlist: ExposeAllowlist,
    pub vpnd_socket: Option<PathBuf>,
    pub settings: McpSettings,
}

fn identity_kind_str(kind: IdentityKind, ephemeral: bool) -> &'static str {
    if ephemeral {
        return "ephemeral";
    }
    match kind {
        IdentityKind::Default => "default",
        IdentityKind::Derived { .. } => "derived",
        IdentityKind::Imported => "imported",
    }
}

/// Passphrase buffer wiped via `mesh_crypto_wipe` on drop.
struct WipedSecret(Vec<u8>);

impl WipedSecret {
    fn from_env(var_name: &str, settings: &McpSettings) -> Result<Self, String> {
        validate_env_var_name(var_name, settings)?;
        let val = std::env::var(var_name)
            .map_err(|_| format!("environment variable '{var_name}' is not set"))?;
        if val.is_empty() {
            return Err(format!("environment variable '{var_name}' is empty"));
        }
        Ok(Self(val.into_bytes()))
    }

    fn as_str(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.0).map_err(|_| "passphrase must be valid UTF-8".to_string())
    }
}

impl Drop for WipedSecret {
    fn drop(&mut self) {
        if !self.0.is_empty()
            && let Ok(len) = u32::try_from(self.0.len())
        {
            unsafe {
                sys::mesh_crypto_wipe(self.0.as_mut_ptr(), len);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct InboxMessage {
    seq: u64,
    timestamp_ms: u64,
    from_node_id: String,
    from_name: String,
    text: String,
}

impl InboxMessage {
    fn to_json(&self) -> Value {
        json!({
            "seq": self.seq,
            "timestamp_ms": self.timestamp_ms,
            "from_node_id": self.from_node_id,
            "from_name": self.from_name,
            "text": self.text,
        })
    }
}

#[derive(Debug, Clone)]
struct IdentityEvent {
    seq: u64,
    timestamp_ms: u64,
    kind: &'static str,
    detail: String,
}

type PendingPings = Arc<Mutex<HashMap<(NodeId, u64), (Instant, oneshot::Sender<u64>)>>>;

/// Per-identity peer admission & revocation policy enforced by PR #70 `connect_hook`,
/// `peer_task`, and `event_task`.
#[derive(Debug, Clone)]
struct AccessPolicy {
    revoked_peers: HashSet<NodeId>,
    paired_peers: HashSet<NodeId>,
    inbound_pairing_allowed: bool,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        Self {
            revoked_peers: HashSet::new(),
            paired_peers: HashSet::new(),
            inbound_pairing_allowed: true,
        }
    }
}

impl AccessPolicy {
    fn allows_peer(&self, peer_id: NodeId) -> bool {
        if self.revoked_peers.contains(&peer_id) {
            return false;
        }
        if self.inbound_pairing_allowed {
            true
        } else {
            self.paired_peers.contains(&peer_id)
        }
    }
}

struct RunningMesh {
    /// Keeps transient `<seed_dir>/.crypto_seed` hydrated while running and securely
    /// zero-overwrites + deletes it on drop for all non-default identities.
    _hydrated_seed: HydratedSeed,
    handle: MeshHandle,
    mux: MeshStreamMux,
    tunnels: TunnelManager,
    pending_pings: PendingPings,
    service_task: JoinHandle<()>,
    event_task: JoinHandle<()>,
    peer_task: JoinHandle<()>,
    started_at: Instant,
}

struct IdentitySlot {
    record: IdentityRecord,
    relay_only: bool,
    community_relays_enabled: bool,
    use_default_relays: bool,
    udp_relays: Vec<String>,
    tcp_relays: Vec<String>,
    router: Arc<RwLock<Router>>,
    access_policy: Arc<RwLock<AccessPolicy>>,
    paired_peers: Arc<RwLock<HashSet<NodeId>>>,
    inbox: Arc<Mutex<VecDeque<InboxMessage>>>,
    next_msg_seq: Arc<AtomicU64>,
    events: Arc<Mutex<VecDeque<IdentityEvent>>>,
    next_event_seq: Arc<AtomicU64>,
    running: Option<RunningMesh>,
}

impl IdentitySlot {
    fn name(&self) -> &str {
        &self.record.id
    }

    fn state_dir(&self) -> &Path {
        &self.record.state_dir
    }

    fn seed_dir(&self) -> &Path {
        &self.record.seed_dir
    }

    fn push_event(&self, kind: &'static str, detail: String, settings: &McpSettings) {
        let cap = settings.pool().event_ring_capacity();
        let seq = self.next_event_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.events.lock() {
            while guard.len() >= cap {
                guard.pop_front();
            }
            guard.push_back(IdentityEvent {
                seq,
                timestamp_ms: unix_now_ms(),
                kind,
                detail,
            });
        }
    }

    fn sync_paired_peers(&self) {
        if let (Ok(router), Ok(mut policy), Ok(mut set)) = (
            self.router.read(),
            self.access_policy.write(),
            self.paired_peers.write(),
        ) {
            policy.paired_peers.clear();
            set.clear();
            for peer in router.peers_ordered() {
                if !policy.revoked_peers.contains(&peer.node_id) {
                    policy.paired_peers.insert(peer.node_id);
                    set.insert(peer.node_id);
                }
            }
        }
    }

    fn load_access_policy(&self, settings: &McpSettings) {
        let path = self
            .state_dir()
            .join(settings.pool().access_policy_filename());
        let Ok(bytes) = read_regular_file_bounded(&path, settings.daemon().max_ipc_request_bytes())
        else {
            return;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return;
        };
        if let Ok(mut policy) = self.access_policy.write() {
            for line in text.lines() {
                let mut parts = line.split('\t');
                match parts.next() {
                    Some("inbound_pairing_allowed") => {
                        if let Some(val) = parts.next() {
                            match val.trim() {
                                "true" => policy.inbound_pairing_allowed = true,
                                "false" => policy.inbound_pairing_allowed = false,
                                _ => {}
                            }
                        }
                    }
                    Some("revoked") => {
                        if let Some(nid_hex) = parts.next()
                            && let Ok(nid) = NodeId::from_hex(nid_hex.trim())
                        {
                            policy.revoked_peers.insert(nid);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn persist_access_policy(&self, settings: &McpSettings) -> Result<(), String> {
        let (inbound_pairing_allowed, mut revoked): (bool, Vec<NodeId>) = self
            .access_policy
            .read()
            .map(|p| {
                (
                    p.inbound_pairing_allowed,
                    p.revoked_peers.iter().copied().collect(),
                )
            })
            .map_err(|_| "access policy lock poisoned".to_string())?;
        revoked.sort();

        let mut body = String::new();
        let _ = writeln!(body, "inbound_pairing_allowed\t{inbound_pairing_allowed}");
        for pid in &revoked {
            let _ = writeln!(body, "revoked\t{pid}");
        }
        ensure_private_dir(self.state_dir(), settings.daemon().state_dir_mode())
            .map_err(|err| format!("failed to prepare state dir for access policy: {err}"))?;
        write_file_atomic_mode(
            &self
                .state_dir()
                .join(settings.pool().access_policy_filename()),
            body.as_bytes(),
            settings.daemon().file_mode(),
        )
        .map_err(|err| format!("failed to persist access policy: {err}"))
    }

    /// Removes `peer_id` from `revoked_peers` and pre-inserts it into `paired_peers`
    /// BEFORE calling `connect_address`, returning `(was_revoked, was_paired)` for rollback.
    fn pre_authorize_peer(&self, peer_id: NodeId) -> (bool, bool) {
        if let (Ok(mut policy), Ok(mut set)) =
            (self.access_policy.write(), self.paired_peers.write())
        {
            let was_revoked = policy.revoked_peers.remove(&peer_id);
            let was_paired = !policy.paired_peers.insert(peer_id);
            set.insert(peer_id);
            (was_revoked, was_paired)
        } else {
            (false, false)
        }
    }

    fn rollback_pre_authorize_peer(&self, peer_id: NodeId, was_revoked: bool, was_paired: bool) {
        if let (Ok(mut policy), Ok(mut set)) =
            (self.access_policy.write(), self.paired_peers.write())
        {
            if was_revoked {
                policy.revoked_peers.insert(peer_id);
            }
            if !was_paired {
                policy.paired_peers.remove(&peer_id);
                set.remove(&peer_id);
            }
        }
    }

    fn hydrate_saved_peers_and_dns(&self, settings: &McpSettings, vpn_settings: &VpnSettings) {
        let revoked_snapshot: HashSet<NodeId> = self
            .access_policy
            .read()
            .map(|p| p.revoked_peers.clone())
            .unwrap_or_default();
        if let Ok(saved) = DurableStore::inspect_saved_peers(self.state_dir())
            && let Ok(mut router) = self.router.write()
        {
            for p in saved {
                let pid = p.public_key.node_id();
                if revoked_snapshot.contains(&pid) {
                    continue;
                }
                if let Ok(entry) = router.upsert_peer(pid, p.name.as_deref(), None) {
                    entry.relay_only = self.relay_only;
                }
            }
        }
        self.sync_paired_peers();

        // Restore persisted DNS bindings from both mcp_dns_bindings.tsv and vpn_desktop_state.tsv.
        let mut restored = load_dns_aliases_tsv(
            &self
                .state_dir()
                .join(vpn_settings.persistence().state_filename()),
            vpn_settings.persistence().max_file_bytes(),
        );
        restored.extend(load_dns_aliases_tsv(
            &self
                .state_dir()
                .join(settings.pool().dns_bindings_filename()),
            settings.daemon().max_ipc_request_bytes(),
        ));
        if let Ok(mut router) = self.router.write() {
            for (label, peer_id) in restored {
                let _ = router.bind_dns_name(&label, &peer_id.to_string());
            }
        }
    }

    fn persist_dns_bindings(&self, settings: &McpSettings) -> Result<(), String> {
        let bindings = self
            .router
            .read()
            .map(|r| r.list_dns_bindings())
            .unwrap_or_default();
        let mut body = String::new();
        for b in &bindings {
            let _ = writeln!(body, "dns_alias\t{}\t{}", b.label, b.node_id);
        }
        ensure_private_dir(self.state_dir(), settings.daemon().state_dir_mode())
            .map_err(|err| format!("failed to prepare state dir for DNS bindings: {err}"))?;
        write_file_atomic_mode(
            &self
                .state_dir()
                .join(settings.pool().dns_bindings_filename()),
            body.as_bytes(),
            settings.daemon().file_mode(),
        )
        .map_err(|err| format!("failed to persist DNS bindings: {err}"))
    }

    fn summary_json(&self, vpn_settings: &VpnSettings) -> Value {
        let router = self.router.read().ok();
        let local = router.as_ref().map(|r| r.local().clone());
        let peer_count = router.as_ref().map(|r| r.peer_count()).unwrap_or(0);
        let dns_count = router
            .as_ref()
            .map(|r| r.list_dns_bindings().len())
            .unwrap_or(0);
        let tunnel_count = self.running.as_ref().map(|r| r.tunnels.len()).unwrap_or(0);
        json!({
            "name": self.record.id,
            "kind": identity_kind_str(self.record.kind, self.record.ephemeral),
            "ephemeral": self.record.ephemeral,
            "running": self.running.is_some(),
            "node_id": local.as_ref().map(|l| l.node_id.to_string()).unwrap_or_else(|| self.record.node_id.to_string()),
            "short_id": local.as_ref().map(|l| l.short_id.clone()).unwrap_or_else(|| self.record.short_id.clone()),
            "fqdn": local.as_ref().map(|l| l.fqdn(vpn_settings)).unwrap_or_default(),
            "overlay_ipv6": local.as_ref().map(|l| l.overlay_ipv6.to_string()).unwrap_or_default(),
            "cgnat_ipv4": local.as_ref().map(|l| l.cgnat_ipv4.to_string()).unwrap_or_default(),
            "listen_addr": self.running.as_ref().map(|r| r.handle.local_addr().to_string()),
            "relay_only": self.relay_only,
            "community_relays_enabled": self.community_relays_enabled,
            "peer_count": peer_count,
            "tunnel_count": tunnel_count,
            "dns_binding_count": dns_count,
        })
    }

    async fn start(
        &mut self,
        hydrated: HydratedSeed,
        settings: &McpSettings,
        vpn_settings: &VpnSettings,
    ) -> Result<(), String> {
        if self.running.is_some() {
            return Ok(());
        }
        ensure_private_dir(hydrated.state_dir(), settings.daemon().state_dir_mode())
            .map_err(|err| format!("failed to prepare state dir: {err}"))?;
        ensure_private_dir(hydrated.seed_dir(), settings.daemon().state_dir_mode())
            .map_err(|err| format!("failed to prepare seed dir: {err}"))?;

        let mut cfg =
            MeshServiceConfig::new(hydrated.state_dir(), settings.pool().default_listen_addr());
        cfg.root_seed_dir = Some(hydrated.seed_dir().to_path_buf());
        cfg.node_name = Some(self.record.id.clone());
        cfg.use_default_relays = self.use_default_relays;
        cfg.relay_only = self.relay_only;
        cfg.enable_community_relays = self.community_relays_enabled;
        cfg.max_peers = settings.pool().max_peers_per_identity();
        if !self.udp_relays.is_empty() || !self.tcp_relays.is_empty() {
            cfg.set_relays(&self.udp_relays, &self.tcp_relays)
                .map_err(|err| format!("invalid relay list: {err}"))?;
        }
        let policy_hook = Arc::clone(&self.access_policy);
        cfg.connect_hook = Some(Arc::new(move |peer_id| {
            policy_hook
                .read()
                .map(|p| p.allows_peer(peer_id))
                .unwrap_or(false)
                .into()
        }));

        let (handle, mesh_events, mut peer_events, service_task) =
            MeshService::start_observed(cfg).await.map_err(|err| {
                format!(
                    "failed to start MeshService for '{}': {err}",
                    self.record.id
                )
            })?;

        let local_id = handle.local_node_id();
        let local_addr = handle.local_addr();
        let local =
            LocalIdentity::from_node_id(local_id, Some(&self.record.id), local_addr, vpn_settings);
        if let Ok(mut router) = self.router.write() {
            router.set_local(local);
        }
        self.hydrate_saved_peers_and_dns(settings, vpn_settings);

        let (mux, mut passthrough_events) = MeshStreamMux::new(handle.clone(), mesh_events);
        let pending_pings: PendingPings = Arc::new(Mutex::new(HashMap::new()));

        let router_ev = Arc::clone(&self.router);
        let policy_ev = Arc::clone(&self.access_policy);
        let inbox_ev = Arc::clone(&self.inbox);
        let msg_seq_ev = Arc::clone(&self.next_msg_seq);
        let pings_ev = Arc::clone(&pending_pings);
        let handle_ev = handle.clone();
        let settings_ev = settings.clone();
        let vpn_settings_ev = vpn_settings.clone();
        let event_task = tokio::spawn(async move {
            let pong_sem = Arc::new(Semaphore::new(
                vpn_settings_ev.limits().max_in_flight_diag_pongs().max(1),
            ));
            let wire_prefix = settings_ev.messages().wire_prefix();
            let inbox_cap = settings_ev.messages().inbox_capacity();
            while let Some(ev) = passthrough_events.recv().await {
                if let MeshEvent::MessageReceived {
                    peer_id, payload, ..
                } = ev
                {
                    let allowed = policy_ev
                        .read()
                        .map(|p| p.allows_peer(peer_id))
                        .unwrap_or(false);
                    if !allowed {
                        continue;
                    }
                    if let Some(frame) = decode_frame(&payload, &vpn_settings_ev) {
                        match frame {
                            DiagFrame::Ping {
                                nonce,
                                timestamp_ms,
                            } => {
                                if let Ok(permit) = Arc::clone(&pong_sem).try_acquire_owned() {
                                    let h = handle_ev.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        let _ = h
                                            .send_message(peer_id, encode_pong(nonce, timestamp_ms))
                                            .await;
                                    });
                                }
                            }
                            DiagFrame::Pong { nonce, .. } => {
                                let waiter = pings_ev
                                    .lock()
                                    .ok()
                                    .and_then(|mut map| map.remove(&(peer_id, nonce)));
                                if let Some((sent_at, tx)) = waiter {
                                    let rtt_ms = sent_at.elapsed().as_millis() as u64;
                                    let _ = tx.send(rtt_ms);
                                }
                            }
                        }
                        continue;
                    }

                    if payload.starts_with(wire_prefix) {
                        let body = &payload[wire_prefix.len()..];
                        if body.len() > settings_ev.messages().max_message_bytes() {
                            continue;
                        }
                        if let Ok(text) = std::str::from_utf8(body) {
                            let from_name = router_ev
                                .read()
                                .ok()
                                .and_then(|r| r.peer(&peer_id).map(|p| p.name.clone()))
                                .unwrap_or_else(|| short_node_id(&peer_id, &vpn_settings_ev));
                            let seq = msg_seq_ev.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut inbox) = inbox_ev.lock() {
                                while inbox.len() >= inbox_cap {
                                    inbox.pop_front();
                                }
                                inbox.push_back(InboxMessage {
                                    seq,
                                    timestamp_ms: unix_now_ms(),
                                    from_node_id: peer_id.to_string(),
                                    from_name,
                                    text: text.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        });

        let router_peer = Arc::clone(&self.router);
        let policy_peer = Arc::clone(&self.access_policy);
        let paired_peer = Arc::clone(&self.paired_peers);
        let events_peer = Arc::clone(&self.events);
        let event_seq_peer = Arc::clone(&self.next_event_seq);
        let settings_peer = settings.clone();
        let vpn_settings_peer = vpn_settings.clone();
        let peer_relay_only = self.relay_only;
        let peer_task = tokio::spawn(async move {
            let event_cap = settings_peer.pool().event_ring_capacity();
            while let Some(ev) = peer_events.recv().await {
                match ev {
                    PeerEvent::Active(status) => {
                        let accepted = if let (Ok(mut router), Ok(mut policy), Ok(mut set)) = (
                            router_peer.write(),
                            policy_peer.write(),
                            paired_peer.write(),
                        ) {
                            if !policy.allows_peer(status.peer_id) {
                                false
                            } else {
                                if router.peer(&status.peer_id).is_none() {
                                    let _ = router.upsert_peer(status.peer_id, None, None);
                                }
                                if let Some(entry) = router.peer_mut(&status.peer_id) {
                                    entry.apply_mesh_status(
                                        &status,
                                        peer_relay_only,
                                        &vpn_settings_peer,
                                    );
                                }
                                policy.paired_peers.insert(status.peer_id);
                                set.insert(status.peer_id);
                                true
                            }
                        } else {
                            false
                        };
                        if !accepted {
                            continue;
                        }
                        let seq = event_seq_peer.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut log) = events_peer.lock() {
                            while log.len() >= event_cap {
                                log.pop_front();
                            }
                            log.push_back(IdentityEvent {
                                seq,
                                timestamp_ms: unix_now_ms(),
                                kind: "peer_active",
                                detail: format!(
                                    "peer {} active ({:?})",
                                    short_node_id(&status.peer_id, &vpn_settings_peer),
                                    status.transport
                                ),
                            });
                        }
                    }
                    PeerEvent::Closed { peer_id, peer_code } => {
                        if let Ok(mut router) = router_peer.write()
                            && let Some(entry) = router.peer_mut(&peer_id)
                        {
                            entry.connected = false;
                            entry.transport = None;
                        }
                        let seq = event_seq_peer.fetch_add(1, Ordering::Relaxed);
                        let detail = match peer_code {
                            Some(code) if code == CLOSE_REASON_SESSION_REPLACED => format!(
                                "peer {} session replaced by another endpoint (code={code})",
                                short_node_id(&peer_id, &vpn_settings_peer)
                            ),
                            Some(code) => format!(
                                "peer {} session closed (code={code})",
                                short_node_id(&peer_id, &vpn_settings_peer)
                            ),
                            None => format!(
                                "peer {} session closed",
                                short_node_id(&peer_id, &vpn_settings_peer)
                            ),
                        };
                        if let Ok(mut log) = events_peer.lock() {
                            while log.len() >= event_cap {
                                log.pop_front();
                            }
                            log.push_back(IdentityEvent {
                                seq,
                                timestamp_ms: unix_now_ms(),
                                kind: "peer_closed",
                                detail,
                            });
                        }
                    }
                    PeerEvent::DuplicateDetected {
                        peer_id,
                        active_endpoint,
                        conflicting_endpoint,
                    } => {
                        let seq = event_seq_peer.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut log) = events_peer.lock() {
                            while log.len() >= event_cap {
                                log.pop_front();
                            }
                            log.push_back(IdentityEvent {
                                seq,
                                timestamp_ms: unix_now_ms(),
                                kind: "duplicate_peer_detected",
                                detail: format!(
                                    "peer {} rejected duplicate M1 from {conflicting_endpoint} (live session on {active_endpoint})",
                                    short_node_id(&peer_id, &vpn_settings_peer)
                                ),
                            });
                        }
                    }
                    PeerEvent::WaitingAuth {
                        peer_id,
                        retry_after_ms,
                    } => {
                        let seq = event_seq_peer.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut log) = events_peer.lock() {
                            while log.len() >= event_cap {
                                log.pop_front();
                            }
                            log.push_back(IdentityEvent {
                                seq,
                                timestamp_ms: unix_now_ms(),
                                kind: "waiting_auth",
                                detail: format!(
                                    "peer {} waiting for authorization (retry in {retry_after_ms} ms)",
                                    short_node_id(&peer_id, &vpn_settings_peer)
                                ),
                            });
                        }
                    }
                }
            }
        });

        self.running = Some(RunningMesh {
            _hydrated_seed: hydrated,
            handle,
            mux,
            tunnels: TunnelManager::new(self.record.id.clone()),
            pending_pings,
            service_task,
            event_task,
            peer_task,
            started_at: Instant::now(),
        });
        self.push_event(
            "started",
            format!("started identity '{}' on {local_addr}", self.record.id),
            settings,
        );
        Ok(())
    }

    async fn stop(&mut self, settings: &McpSettings) {
        if let Some(mut run) = self.running.take() {
            run.tunnels.close_all(settings).await;
            let timeout = settings.pool().shutdown_timeout();
            let _ = tokio::time::timeout(timeout, run.mux.shutdown()).await;
            let _ = tokio::time::timeout(timeout, run.handle.shutdown()).await;
            run.event_task.abort();
            run.peer_task.abort();
            if tokio::time::timeout(timeout, &mut run.service_task)
                .await
                .is_err()
            {
                warn!(
                    "MeshService task for '{}' timed out on shutdown; aborting task",
                    self.record.id
                );
                run.service_task.abort();
            }
            // Dropping `run._hydrated_seed` here zero-overwrites and unlinks transient `.crypto_seed`.
            drop(run._hydrated_seed);
            if let Ok(mut router) = self.router.write() {
                for peer in router.peers_mut() {
                    peer.connected = false;
                    peer.transport = None;
                }
            }
            self.push_event(
                "stopped",
                format!("stopped identity '{}'", self.record.id),
                settings,
            );
        }
    }

    fn resolve_peer(&self, ident: &str) -> Result<(NodeId, String), String> {
        let trimmed = ident.trim();
        if trimmed.is_empty() {
            return Err("peer identifier must not be empty".to_string());
        }
        let router = self
            .router
            .read()
            .map_err(|_| "router lock poisoned".to_string())?;
        let pid = router.find_peer_id(trimmed).ok_or_else(|| {
            format!(
                "peer '{trimmed}' not found on identity '{}'",
                self.record.id
            )
        })?;
        let name = router
            .peer(&pid)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| trimmed.to_string());
        Ok((pid, name))
    }

    fn dns_bindings_json(&self) -> Vec<Value> {
        let router = self.router.read().ok();
        router
            .as_ref()
            .map(|r| {
                r.list_dns_bindings()
                    .into_iter()
                    .map(|b| dns_binding_to_json(&b, r))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn status_json(&self, vpn_settings: &VpnSettings) -> Value {
        let router = self.router.read().ok();
        let local = router.as_ref().map(|r| r.local().clone());
        let peers: Vec<Value> = router
            .as_ref()
            .map(|r| {
                r.peers_ordered()
                    .map(|p| {
                        json!({
                            "node_id": p.node_id.to_string(),
                            "short_id": p.short_id,
                            "name": p.name,
                            "fqdn": p.fqdn(vpn_settings),
                            "overlay_ipv6": p.overlay_ipv6.to_string(),
                            "cgnat_ipv4": p.cgnat_ipv4.to_string(),
                            "connected": p.connected,
                            "status": p.status_str(),
                            "transport": p.transport_kind_str(),
                            "rtt_ms": p.rtt_ms,
                            "loss_pct": p.loss_pct(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let tunnels: Vec<Value> = self
            .running
            .as_ref()
            .map(|r| r.tunnels.list().iter().map(|t| t.to_json()).collect())
            .unwrap_or_default();

        let dns_bindings = self.dns_bindings_json();
        let inbox_count = self.inbox.lock().map(|q| q.len()).unwrap_or(0);
        let (inbound_pairing_allowed, revoked_peer_count) = self
            .access_policy
            .read()
            .map(|p| (p.inbound_pairing_allowed, p.revoked_peers.len()))
            .unwrap_or((true, 0));
        let uptime_sec = self
            .running
            .as_ref()
            .map(|r| r.started_at.elapsed().as_secs())
            .unwrap_or(0);

        json!({
            "name": self.record.id,
            "kind": identity_kind_str(self.record.kind, self.record.ephemeral),
            "ephemeral": self.record.ephemeral,
            "running": self.running.is_some(),
            "uptime_sec": uptime_sec,
            "node_id": local.as_ref().map(|l| l.node_id.to_string()).unwrap_or_else(|| self.record.node_id.to_string()),
            "short_id": local.as_ref().map(|l| l.short_id.clone()).unwrap_or_else(|| self.record.short_id.clone()),
            "fqdn": local.as_ref().map(|l| l.fqdn(vpn_settings)).unwrap_or_default(),
            "overlay_ipv6": local.as_ref().map(|l| l.overlay_ipv6.to_string()).unwrap_or_default(),
            "cgnat_ipv4": local.as_ref().map(|l| l.cgnat_ipv4.to_string()).unwrap_or_default(),
            "listen_addr": self.running.as_ref().map(|r| r.handle.local_addr().to_string()),
            "relay_only": self.relay_only,
            "community_relays_enabled": self.community_relays_enabled,
            "inbound_pairing_allowed": inbound_pairing_allowed,
            "revoked_peer_count": revoked_peer_count,
            "use_default_relays": self.use_default_relays,
            "udp_relays": self.udp_relays,
            "tcp_relays": self.tcp_relays,
            "peers": peers,
            "tunnels": tunnels,
            "dns_bindings": dns_bindings,
            "inbox_count": inbox_count,
        })
    }

    fn diagnostics_text(
        &self,
        allowlist: &ExposeAllowlist,
        settings: &McpSettings,
        vpn_settings: &VpnSettings,
    ) -> String {
        let mut out = String::with_capacity(2048);
        let router = self.router.read().ok();
        let local = router.as_ref().map(|r| r.local().clone());
        let _ = writeln!(out, "ncmesh-mcp diagnostics (redacted)");
        let _ = writeln!(
            out,
            "identity: {} ({})",
            self.record.id,
            identity_kind_str(self.record.kind, self.record.ephemeral)
        );
        let _ = writeln!(out, "running: {}", self.running.is_some());
        if let Some(l) = &local {
            let _ = writeln!(out, "node_id: {}", l.node_id);
            let _ = writeln!(out, "short_id: {}", l.short_id);
            let _ = writeln!(out, "overlay_ipv6: {}", l.overlay_ipv6);
            let _ = writeln!(out, "cgnat_ipv4: {}", l.cgnat_ipv4);
        }
        let _ = writeln!(out, "relay_only: {}", self.relay_only);
        let _ = writeln!(
            out,
            "community_relays_enabled: {}",
            self.community_relays_enabled
        );
        if let Ok(policy) = self.access_policy.read() {
            let _ = writeln!(
                out,
                "inbound_pairing_allowed: {}",
                policy.inbound_pairing_allowed
            );
            let _ = writeln!(out, "revoked_peers: {}", policy.revoked_peers.len());
        }
        let _ = writeln!(out, "use_default_relays: {}", self.use_default_relays);
        let _ = writeln!(out, "udp_relays: {:?}", self.udp_relays);
        let _ = writeln!(out, "tcp_relays: {:?}", self.tcp_relays);
        let _ = writeln!(out, "expose_allowlist: {:?}", allowlist.describe_rules());
        if let Some(r) = &router {
            let _ = writeln!(out, "peers ({}):", r.peer_count());
            for p in r.peers_ordered() {
                let _ = writeln!(
                    out,
                    "  - {} ({}) status={} transport={} rtt_ms={:?}",
                    p.name,
                    p.short_id,
                    p.status_str(),
                    p.transport_kind_str(),
                    p.rtt_ms
                );
            }
            let bindings = r.list_dns_bindings();
            let _ = writeln!(out, "dns_bindings ({}):", bindings.len());
            for b in bindings {
                let _ = writeln!(
                    out,
                    "  - {} -> {}",
                    b.fqdn,
                    short_node_id(&b.node_id, vpn_settings)
                );
            }
        }
        if let Some(run) = &self.running {
            let tunnels = run.tunnels.list();
            let _ = writeln!(out, "tunnels ({}):", tunnels.len());
            for t in tunnels {
                let _ = writeln!(out, "  - {} {}", t.id, t.to_json());
            }
        }
        if let Ok(events) = self.events.lock() {
            let _ = writeln!(out, "recent_events ({}):", events.len());
            for ev in events.iter() {
                let _ = writeln!(
                    out,
                    "  - #{} [{}] {}: {}",
                    ev.seq, ev.timestamp_ms, ev.kind, ev.detail
                );
            }
        }
        let max_bytes = settings.mcp().max_diagnostics_bytes();
        if out.len() > max_bytes {
            let cut = out.floor_char_boundary(max_bytes);
            out.truncate(cut);
        }
        out
    }
}

fn dns_binding_to_json(b: &DnsBinding, router: &Router) -> Value {
    json!({
        "label": b.label,
        "fqdn": b.fqdn,
        "node_id": b.node_id.to_string(),
        "peer_name": router.peer(&b.node_id).map(|p| p.name.clone()),
        "overlay_ipv6": b.overlay_ipv6.to_string(),
        "cgnat_ipv4": b.cgnat_ipv4.to_string(),
    })
}

/// Multi-identity runtime pool backing `ncmesh-mcp` stdio, daemon, and ctl modes.
pub struct IdentityPool {
    state_root: PathBuf,
    allowlist: ExposeAllowlist,
    vpnd: VpndClient,
    settings: McpSettings,
    vpn_settings: VpnSettings,
    registry: AsyncMutex<IdentityRegistry>,
    identities: AsyncMutex<BTreeMap<String, Arc<AsyncMutex<IdentitySlot>>>>,
}

impl IdentityPool {
    /// Opens (or initializes) an isolated multi-identity pool at `config.state_root`,
    /// backed by a single-master-key [`IdentityRegistry`].
    pub fn open(config: PoolConfig) -> Result<Self, String> {
        ensure_private_dir(
            &config.state_root,
            config.settings.daemon().state_dir_mode(),
        )
        .map_err(|err| {
            format!(
                "failed to initialize state root {}: {err}",
                config.state_root.display()
            )
        })?;

        let vpn_settings = VpnSettings::default()
            .with_max_identities(config.settings.pool().max_identities())
            .with_max_peers(config.settings.pool().max_peers_per_identity())
            .with_max_dns_bindings(config.settings.pool().max_dns_bindings_per_identity());
        let mut registry = IdentityRegistry::open(&config.state_root, vpn_settings.clone())
            .map_err(|err| format!("failed to open identity registry: {err}"))?;
        registry
            .ensure_master_seed()
            .map_err(|err| format!("failed to initialize master seed: {err}"))?;

        let vpnd = VpndClient::new(config.vpnd_socket.clone(), config.settings.clone());

        let mut map = BTreeMap::new();
        for record in registry.list_identities() {
            let slot = build_slot(
                record.clone(),
                false,
                config.settings.pool().default_use_default_relays(),
                &config.settings,
                &vpn_settings,
            );
            map.insert(record.id, Arc::new(AsyncMutex::new(slot)));
        }

        Ok(Self {
            state_root: config.state_root,
            allowlist: config.allowlist,
            vpnd,
            settings: config.settings,
            vpn_settings,
            registry: AsyncMutex::new(registry),
            identities: AsyncMutex::new(map),
        })
    }

    pub fn settings(&self) -> &McpSettings {
        &self.settings
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// Gracefully stops all running identities (wiping transient and ephemeral seeds).
    pub async fn shutdown_all(&self) {
        let slots: Vec<Arc<AsyncMutex<IdentitySlot>>> = {
            let map = self.identities.lock().await;
            map.values().cloned().collect()
        };
        let mut ephemeral_ids = Vec::new();
        for slot in slots {
            let mut guard = slot.lock().await;
            if guard.record.ephemeral {
                ephemeral_ids.push(guard.record.id.clone());
            }
            guard.stop(&self.settings).await;
        }
        if !ephemeral_ids.is_empty() {
            let mut reg = self.registry.lock().await;
            let mut map = self.identities.lock().await;
            for id in ephemeral_ids {
                let _ = reg.delete_identity(&id);
                map.remove(&id);
            }
        }
    }

    async fn get_slot(&self, identity: &str) -> Result<Arc<AsyncMutex<IdentitySlot>>, String> {
        let map = self.identities.lock().await;
        map.get(identity)
            .cloned()
            .ok_or_else(|| format!("identity '{identity}' not found"))
    }

    /// Creates a new local identity derived from the single master seed (or ephemeral temp dir).
    pub async fn identity_create(
        &self,
        name: &str,
        ephemeral: bool,
        auto_start: bool,
        relay_only: bool,
        use_default_relays: Option<bool>,
    ) -> Result<Value, String> {
        validate_pool_identity_name(name, &self.settings, &self.vpn_settings)?;

        let mut map = self.identities.lock().await;
        if map.contains_key(name) {
            return Err(format!("identity '{name}' already exists"));
        }
        let cap = self.settings.pool().max_identities();
        if map.len() >= cap {
            return Err(format!(
                "maximum identity limit reached ({cap}); stop or delete an identity first"
            ));
        }

        let (record, hydrated_opt) = {
            let mut reg = self.registry.lock().await;
            let rec = reg
                .create_derived_identity(name, ephemeral)
                .map_err(|err| format!("failed to create identity '{name}': {err}"))?;
            let hydrated = if auto_start {
                match reg.hydrate_seed(name) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        let _ = reg.delete_identity(name);
                        return Err(format!("failed to hydrate seed for '{name}': {err}"));
                    }
                }
            } else {
                None
            };
            (rec, hydrated)
        };

        let use_relays =
            use_default_relays.unwrap_or(self.settings.pool().default_use_default_relays());
        let mut slot = build_slot(
            record,
            relay_only,
            use_relays,
            &self.settings,
            &self.vpn_settings,
        );
        if let Some(hydrated) = hydrated_opt
            && let Err(err) = slot
                .start(hydrated, &self.settings, &self.vpn_settings)
                .await
        {
            let mut reg = self.registry.lock().await;
            let _ = reg.delete_identity(name);
            return Err(err);
        }
        let summary = slot.summary_json(&self.vpn_settings);
        map.insert(name.to_string(), Arc::new(AsyncMutex::new(slot)));
        Ok(json!({
            "ok": true,
            "identity": summary
        }))
    }

    pub async fn identity_list(&self) -> Result<Value, String> {
        let slots: Vec<Arc<AsyncMutex<IdentitySlot>>> = {
            let map = self.identities.lock().await;
            map.values().cloned().collect()
        };
        let mut items = Vec::with_capacity(slots.len() + 1);
        for slot in slots {
            let guard = slot.lock().await;
            items.push(guard.summary_json(&self.vpn_settings));
        }
        if self.vpnd.is_configured() {
            items.push(json!({
                "name": self.settings.vpnd().target_name(),
                "kind": "vpnd_passthrough",
                "running": true,
                "socket": self.vpnd.socket_path().map(|p| p.display().to_string()),
            }));
        }
        Ok(json!({
            "ok": true,
            "identities": items
        }))
    }

    pub async fn identity_status(&self, identity: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.status().await;
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        Ok(guard.status_json(&self.vpn_settings))
    }

    pub async fn identity_start(&self, identity: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("cannot start external 'vpnd' daemon via MCP".to_string());
        }
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        if guard.running.is_none() {
            let hydrated = {
                let mut reg = self.registry.lock().await;
                reg.hydrate_seed(identity)
                    .map_err(|err| format!("failed to hydrate seed for '{identity}': {err}"))?
            };
            guard
                .start(hydrated, &self.settings, &self.vpn_settings)
                .await?;
        }
        Ok(json!({
            "ok": true,
            "identity": guard.summary_json(&self.vpn_settings)
        }))
    }

    pub async fn identity_stop(&self, identity: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("cannot stop external 'vpnd' daemon via MCP".to_string());
        }
        let slot = self.get_slot(identity).await?;
        let was_ephemeral = {
            let mut guard = slot.lock().await;
            let eph = guard.record.ephemeral;
            guard.stop(&self.settings).await;
            eph
        };
        if was_ephemeral {
            let mut reg = self.registry.lock().await;
            let _ = reg.delete_identity(identity);
            let mut map = self.identities.lock().await;
            map.remove(identity);
        }
        Ok(json!({
            "ok": true,
            "identity": identity,
            "wiped": was_ephemeral
        }))
    }

    pub async fn identity_delete(&self, identity: &str) -> Result<Value, String> {
        if identity == self.vpn_settings.identity_keyring().default_identity_id() {
            return Err("refusing to delete the primary 'default' identity".to_string());
        }
        if self.vpnd.is_vpnd_target(identity) {
            return Err("cannot delete external 'vpnd' target".to_string());
        }
        let slot = {
            let mut map = self.identities.lock().await;
            map.remove(identity)
                .ok_or_else(|| format!("identity '{identity}' not found"))?
        };
        {
            let mut guard = slot.lock().await;
            guard.stop(&self.settings).await;
        }
        let mut reg = self.registry.lock().await;
        reg.delete_identity(identity)
            .map_err(|err| format!("failed to delete identity '{identity}': {err}"))?;
        Ok(json!({
            "ok": true,
            "deleted": identity
        }))
    }

    /// Mutually pairs two local identities internally WITHOUT ever exposing private URIs!
    pub async fn mesh_pair_local(
        &self,
        a: &str,
        b: &str,
        wait_connected: bool,
    ) -> Result<Value, String> {
        if a == b {
            return Err("cannot pair an identity with itself".to_string());
        }
        let slot_a = self.get_slot(a).await?;
        let slot_b = self.get_slot(b).await?;

        // Deterministic lock order prevents AB-BA deadlocks across concurrent pair calls.
        let (first_arc, second_arc, swapped) = if a < b {
            (slot_a, slot_b, false)
        } else {
            (slot_b, slot_a, true)
        };
        let first = first_arc.lock().await;
        let second = second_arc.lock().await;
        let (ga, gb) = if swapped {
            (&*second, &*first)
        } else {
            (&*first, &*second)
        };

        let run_a = ga
            .running
            .as_ref()
            .ok_or_else(|| format!("identity '{a}' is not running (call identity_start first)"))?;
        let run_b = gb
            .running
            .as_ref()
            .ok_or_else(|| format!("identity '{b}' is not running (call identity_start first)"))?;

        let node_a = run_a.handle.local_node_id();
        let node_b = run_b.handle.local_node_id();

        let mut addr_a = run_a
            .handle
            .private_address(ga.relay_only)
            .await
            .map_err(|err| format!("failed to build internal contact for '{a}': {err}"))?;
        let mut addr_b = run_b
            .handle
            .private_address(gb.relay_only)
            .await
            .map_err(|err| format!("failed to build internal contact for '{b}': {err}"))?;

        if !ga.relay_only {
            addr_a = addr_a
                .with_direct_addrs([loopback_hint(run_a.handle.local_addr())])
                .with_name(ga.name());
        } else {
            addr_a = addr_a.with_name(ga.name());
        }
        if !gb.relay_only {
            addr_b = addr_b
                .with_direct_addrs([loopback_hint(run_b.handle.local_addr())])
                .with_name(gb.name());
        } else {
            addr_b = addr_b.with_name(gb.name());
        }

        // Pre-authorize both peers before connect_address so inbound_pairing_allowed = false
        // or prior revocation never blocks explicit local pairing; roll back on error.
        let (a_was_revoked, a_was_paired) = ga.pre_authorize_peer(node_b);
        let (b_was_revoked, b_was_paired) = gb.pre_authorize_peer(node_a);

        // Exchange private contacts strictly in memory; drop immediately without logging.
        if let Err(err) = run_a.handle.connect_address(addr_b).await {
            ga.rollback_pre_authorize_peer(node_b, a_was_revoked, a_was_paired);
            gb.rollback_pre_authorize_peer(node_a, b_was_revoked, b_was_paired);
            return Err(format!("failed to pair '{a}' -> '{b}': {err}"));
        }
        if let Err(err) = run_b.handle.connect_address(addr_a).await {
            if !a_was_paired {
                let _ = run_a.mux.disconnect_peer(node_b, 0).await;
            }
            ga.rollback_pre_authorize_peer(node_b, a_was_revoked, a_was_paired);
            gb.rollback_pre_authorize_peer(node_a, b_was_revoked, b_was_paired);
            return Err(format!("failed to pair '{b}' -> '{a}': {err}"));
        }

        if a_was_revoked {
            let _ = ga.persist_access_policy(&self.settings);
        }
        if b_was_revoked {
            let _ = gb.persist_access_policy(&self.settings);
        }

        if let Ok(mut ra) = ga.router.write()
            && let Ok(entry) = ra.upsert_peer(node_b, Some(gb.name()), None)
        {
            entry.relay_only = ga.relay_only;
        }
        ga.sync_paired_peers();

        if let Ok(mut rb) = gb.router.write()
            && let Ok(entry) = rb.upsert_peer(node_a, Some(ga.name()), None)
        {
            entry.relay_only = gb.relay_only;
        }
        gb.sync_paired_peers();

        let mux_a = run_a.mux.clone();
        let mux_b = run_b.mux.clone();
        let short_a = short_node_id(&node_a, &self.vpn_settings);
        let short_b = short_node_id(&node_b, &self.vpn_settings);
        ga.push_event(
            "pair_local",
            format!("paired locally with '{}' ({short_b})", gb.name()),
            &self.settings,
        );
        gb.push_event(
            "pair_local",
            format!("paired locally with '{}' ({short_a})", ga.name()),
            &self.settings,
        );

        drop(second);
        drop(first);

        let connected = if wait_connected {
            let timeout = self.settings.pool().connect_wait_timeout();
            let (ra, rb) = tokio::join!(
                mux_a.wait_peer_connected(node_b, timeout),
                mux_b.wait_peer_connected(node_a, timeout)
            );
            ra.is_ok() && rb.is_ok()
        } else {
            false
        };

        Ok(json!({
            "ok": true,
            "a": { "identity": a, "node_id": node_a.to_string(), "short_id": short_a },
            "b": { "identity": b, "node_id": node_b.to_string(), "short_id": short_b },
            "connected": connected,
        }))
    }

    pub async fn mesh_pair_uri(&self, identity: &str, uri: &str) -> Result<Value, String> {
        if uri.len() > self.settings.pool().max_uri_len() {
            return Err("URI exceeds maximum allowed byte length".to_string());
        }
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.pair_uri(uri).await;
        }
        let parsed = parse_mesh_uri(uri, &self.vpn_settings)
            .map_err(|err| format!("invalid ncmesh:// URI: {err}"))?;
        let target_peer_id = parsed.node_id;
        let peer_name_hint = parsed.name.clone();
        let redacted = redact_uri(uri, &self.vpn_settings);

        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        let run = guard
            .running
            .as_ref()
            .ok_or_else(|| format!("identity '{identity}' is not running"))?;

        // Pre-authorize target_peer_id before connect_address so inbound_pairing_allowed = false
        // or prior revocation never breaks explicit pairing; roll back on error.
        let (was_revoked, was_paired) = guard.pre_authorize_peer(target_peer_id);
        let peer_id = match run.handle.connect_address(parsed).await {
            Ok(pid) => pid,
            Err(err) => {
                guard.rollback_pre_authorize_peer(target_peer_id, was_revoked, was_paired);
                return Err(format!("failed to pair URI: {err}"));
            }
        };
        let extra_unrevoked = if peer_id != target_peer_id {
            guard.pre_authorize_peer(peer_id).0
        } else {
            false
        };
        if was_revoked || extra_unrevoked {
            let _ = guard.persist_access_policy(&self.settings);
        }

        if let Ok(mut router) = guard.router.write()
            && let Ok(entry) = router.upsert_peer(peer_id, peer_name_hint.as_deref(), None)
        {
            entry.relay_only = guard.relay_only;
        }
        guard.sync_paired_peers();
        guard.push_event(
            "pair_uri",
            format!("paired peer via {redacted}"),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "peer_id": peer_id.to_string(),
            "short_id": short_node_id(&peer_id, &self.vpn_settings),
            "redacted_uri": redacted,
        }))
    }

    pub async fn mesh_share_uri(
        &self,
        identity: &str,
        include_relays: bool,
        permanent: bool,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.share_uri(include_relays, permanent).await;
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        let run = guard
            .running
            .as_ref()
            .ok_or_else(|| format!("identity '{identity}' is not running"))?;
        let addr: MeshAddress = if permanent {
            run.handle
                .private_address(include_relays)
                .await
                .map_err(|err| format!("failed to generate private URI: {err}"))?
        } else {
            run.handle
                .shareable_address(include_relays)
                .await
                .map_err(|err| format!("failed to generate shareable URI: {err}"))?
        };
        let uri = addr.with_name(guard.name()).to_uri();
        let redacted = redact_uri(&uri, &self.vpn_settings);
        guard.push_event(
            "share_uri",
            format!("generated share URI ({redacted})"),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "permanent": permanent,
            "uri": uri,
            "redacted_uri": redacted,
        }))
    }

    pub async fn mesh_unpair(&self, identity: &str, peer: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.unpair(peer).await;
        }
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        let (peer_id, peer_name) = guard.resolve_peer(peer)?;

        // Atomically revoke peer and purge from router + paired_peers BEFORE disconnecting so
        // connect_hook, peer_task, event_task, and expose_tcp reject any reconnect/in-flight frame.
        if let (Ok(mut router), Ok(mut policy), Ok(mut set)) = (
            guard.router.write(),
            guard.access_policy.write(),
            guard.paired_peers.write(),
        ) {
            policy.revoked_peers.insert(peer_id);
            policy.paired_peers.remove(&peer_id);
            set.remove(&peer_id);
            // Router::remove_peer also cleans up all DNS aliases pointing to this peer.
            let _ = router.remove_peer(&peer_id.to_string());
        }
        guard.persist_access_policy(&self.settings)?;
        let _ = guard.persist_dns_bindings(&self.settings);

        let mut closed_tunnels = 0usize;
        if let Some(run) = guard.running.as_mut() {
            closed_tunnels = run.tunnels.close_for_peer(peer_id, &self.settings).await;
            let _ = run.mux.disconnect_peer(peer_id, 0).await;
        }
        // Preserve `.seq` and `.floor` anti-replay files; delete ONLY `.contact` and `.meta`.
        remove_peer_contact_and_meta(guard.state_dir(), &peer_id)
            .map_err(|err| format!("failed to remove peer contact files: {err}"))?;
        guard.sync_paired_peers();
        guard.push_event(
            "unpair",
            format!(
                "unpaired and revoked peer '{peer_name}' ({}, closed {closed_tunnels} forward tunnel(s))",
                short_node_id(&peer_id, &self.vpn_settings)
            ),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "removed_peer_id": peer_id.to_string(),
            "removed_peer_name": peer_name,
            "closed_tunnels": closed_tunnels,
        }))
    }

    pub async fn mesh_disconnect_peer(&self, identity: &str, peer: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("mesh_disconnect_peer is not supported on 'vpnd' passthrough".to_string());
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        let (peer_id, peer_name) = guard.resolve_peer(peer)?;
        let run = guard
            .running
            .as_ref()
            .ok_or_else(|| format!("identity '{identity}' is not running"))?;
        run.mux
            .disconnect_peer(peer_id, 0)
            .await
            .map_err(|err| format!("failed to disconnect peer '{peer_name}': {err}"))?;
        if let Ok(mut router) = guard.router.write()
            && let Some(entry) = router.peer_mut(&peer_id)
        {
            entry.connected = false;
            entry.transport = None;
        }
        guard.push_event(
            "disconnect_peer",
            format!(
                "disconnected peer '{peer_name}' ({}) without unpairing",
                short_node_id(&peer_id, &self.vpn_settings)
            ),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "peer_id": peer_id.to_string(),
            "peer_name": peer_name,
        }))
    }

    pub async fn mesh_set_inbound_pairing_allowed(
        &self,
        identity: &str,
        allowed: bool,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err(
                "mesh_set_inbound_pairing_allowed is not supported on 'vpnd' passthrough"
                    .to_string(),
            );
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        {
            let mut policy = guard
                .access_policy
                .write()
                .map_err(|_| "access policy lock poisoned".to_string())?;
            policy.inbound_pairing_allowed = allowed;
        }
        guard.persist_access_policy(&self.settings)?;
        guard.push_event(
            "access_policy",
            format!("inbound_pairing_allowed set to {allowed}"),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "inbound_pairing_allowed": allowed,
        }))
    }

    pub async fn mesh_ping(&self, identity: &str, peer: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.ping(peer).await;
        }
        let slot = self.get_slot(identity).await?;
        let (peer_id, peer_name, handle, pending_pings, router) = {
            let guard = slot.lock().await;
            let (pid, pname) = guard.resolve_peer(peer)?;
            let run = guard
                .running
                .as_ref()
                .ok_or_else(|| format!("identity '{identity}' is not running"))?;
            (
                pid,
                pname,
                run.handle.clone(),
                Arc::clone(&run.pending_pings),
                Arc::clone(&guard.router),
            )
        };

        let mut nonce_bytes = [0u8; 8];
        random_bytes(&mut nonce_bytes).map_err(|err| format!("CSPRNG failure: {err}"))?;
        let nonce = u64::from_be_bytes(nonce_bytes);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = pending_pings
                .lock()
                .map_err(|_| "ping map lock poisoned".to_string())?;
            map.insert((peer_id, nonce), (Instant::now(), tx));
        }

        let frame = encode_ping(nonce, handle.clock().now_ms());
        if let Err(err) = handle.send_message(peer_id, frame).await {
            if let Ok(mut map) = pending_pings.lock() {
                map.remove(&(peer_id, nonce));
            }
            return Err(format!("failed to send diagnostic ping: {err}"));
        }

        let timeout = self.settings.pool().ping_timeout();
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(rtt_ms)) => {
                if let Ok(mut r) = router.write()
                    && let Some(entry) = r.peer_mut(&peer_id)
                {
                    entry.record_rtt_sample(rtt_ms, &self.vpn_settings);
                }
                Ok(json!({
                    "ok": true,
                    "identity": identity,
                    "peer_id": peer_id.to_string(),
                    "peer_name": peer_name,
                    "rtt_ms": rtt_ms,
                }))
            }
            _ => {
                if let Ok(mut map) = pending_pings.lock() {
                    map.remove(&(peer_id, nonce));
                }
                Err(format!(
                    "diagnostic ping to '{peer_name}' timed out after {}ms",
                    timeout.as_millis()
                ))
            }
        }
    }

    pub async fn mesh_set_relays(
        &self,
        identity: &str,
        udp_relays: Option<Vec<String>>,
        tcp_relays: Option<Vec<String>>,
        use_default_relays: Option<bool>,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("mesh_set_relays is not supported on 'vpnd' passthrough".to_string());
        }
        let max_relays = self.settings.pool().max_relays_per_identity();
        let udp = udp_relays.unwrap_or_default();
        let tcp = tcp_relays.unwrap_or_default();
        if udp.len() + tcp.len() > max_relays {
            return Err(format!("relay count exceeds cap ({max_relays})"));
        }
        let (ips, _) = Hosts::parse(&udp, &tcp, &[])
            .map_err(|err| format!("invalid relay endpoint: {err}"))?;

        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        guard.udp_relays = udp;
        guard.tcp_relays = tcp;
        if let Some(def) = use_default_relays {
            guard.use_default_relays = def;
        }
        if let Some(run) = guard.running.as_ref() {
            for addr in &ips.udp {
                let _ = run.handle.add_relay(*addr, false).await;
            }
            for addr in &ips.tcp {
                let _ = run.handle.add_relay(*addr, true).await;
            }
        }
        Ok(json!({
            "ok": true,
            "identity": identity,
            "udp_relays": guard.udp_relays,
            "tcp_relays": guard.tcp_relays,
            "use_default_relays": guard.use_default_relays,
        }))
    }

    pub async fn mesh_set_relay_only(
        &self,
        identity: &str,
        relay_only: bool,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.set_relay_only(relay_only).await;
        }
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        let was_running = guard.running.is_some();
        let changed = guard.relay_only != relay_only;
        guard.relay_only = relay_only;
        if was_running && changed {
            guard.stop(&self.settings).await;
            let hydrated = {
                let mut reg = self.registry.lock().await;
                reg.hydrate_seed(identity)
                    .map_err(|err| format!("failed to hydrate seed for '{identity}': {err}"))?
            };
            guard
                .start(hydrated, &self.settings, &self.vpn_settings)
                .await?;
        }
        Ok(json!({
            "ok": true,
            "identity": identity,
            "relay_only": guard.relay_only,
            "restarted": was_running && changed,
        }))
    }

    pub async fn mesh_set_community_relays_enabled(
        &self,
        identity: &str,
        enabled: bool,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.set_community_relays_enabled(enabled).await;
        }
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        let was_running = guard.running.is_some();
        let changed = guard.community_relays_enabled != enabled;
        guard.community_relays_enabled = enabled;
        if was_running && changed {
            guard.stop(&self.settings).await;
            let hydrated = {
                let mut reg = self.registry.lock().await;
                reg.hydrate_seed(identity)
                    .map_err(|err| format!("failed to hydrate seed for '{identity}': {err}"))?
            };
            guard
                .start(hydrated, &self.settings, &self.vpn_settings)
                .await?;
        }
        guard.push_event(
            "community_relays",
            format!("community_relays_enabled set to {enabled}"),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "community_relays_enabled": guard.community_relays_enabled,
            "restarted": was_running && changed,
        }))
    }

    pub async fn tunnel_forward_tcp(
        &self,
        identity: &str,
        peer: &str,
        remote_port: u16,
        local_bind: Option<&str>,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("TCP stream tunnels are not supported on 'vpnd' passthrough".to_string());
        }
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        let (peer_id, peer_name) = guard.resolve_peer(peer)?;
        let run = guard
            .running
            .as_mut()
            .ok_or_else(|| format!("identity '{identity}' is not running"))?;
        let mux = run.mux.clone();
        let info = run
            .tunnels
            .forward_tcp(
                mux,
                peer_id,
                peer_name,
                remote_port,
                local_bind,
                &self.settings,
            )
            .await?;
        guard.push_event(
            "tunnel_forward",
            format!("opened {} -> port {remote_port}", info.id),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "tunnel": info.to_json()
        }))
    }

    pub async fn tunnel_expose_tcp(
        &self,
        identity: &str,
        mesh_port: u16,
        local_target: &str,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("TCP stream tunnels are not supported on 'vpnd' passthrough".to_string());
        }
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        let paired_peers = Arc::clone(&guard.paired_peers);
        let run = guard
            .running
            .as_mut()
            .ok_or_else(|| format!("identity '{identity}' is not running"))?;
        let mux = run.mux.clone();
        let info = run
            .tunnels
            .expose_tcp(
                mux,
                mesh_port,
                local_target,
                &self.allowlist,
                paired_peers,
                &self.settings,
            )
            .await?;
        guard.push_event(
            "tunnel_expose",
            format!("exposed mesh:{mesh_port} -> {local_target} ({})", info.id),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "tunnel": info.to_json()
        }))
    }

    pub async fn tunnel_list(&self, identity: Option<&str>) -> Result<Value, String> {
        let mut out = Vec::new();
        if let Some(name) = identity {
            let slot = self.get_slot(name).await?;
            let guard = slot.lock().await;
            if let Some(run) = guard.running.as_ref() {
                for t in run.tunnels.list() {
                    out.push(t.to_json());
                }
            }
        } else {
            let slots: Vec<Arc<AsyncMutex<IdentitySlot>>> = {
                let map = self.identities.lock().await;
                map.values().cloned().collect()
            };
            for slot in slots {
                let guard = slot.lock().await;
                if let Some(run) = guard.running.as_ref() {
                    for t in run.tunnels.list() {
                        out.push(t.to_json());
                    }
                }
            }
        }
        Ok(json!({
            "ok": true,
            "tunnels": out
        }))
    }

    pub async fn tunnel_close(&self, identity: &str, tunnel_id: &str) -> Result<Value, String> {
        let slot = self.get_slot(identity).await?;
        let mut guard = slot.lock().await;
        let run = guard
            .running
            .as_mut()
            .ok_or_else(|| format!("identity '{identity}' is not running"))?;
        run.tunnels.close(tunnel_id, &self.settings).await?;
        guard.push_event(
            "tunnel_close",
            format!("closed tunnel {tunnel_id}"),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "closed_tunnel_id": tunnel_id,
        }))
    }

    pub async fn mesh_send_message(
        &self,
        identity: &str,
        peer: &str,
        text: &str,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("mesh_send_message is not supported on 'vpnd' passthrough".to_string());
        }
        if text.is_empty() {
            return Err("message text must not be empty".to_string());
        }
        let max_bytes = self.settings.messages().max_message_bytes();
        if text.len() > max_bytes {
            return Err(format!(
                "message exceeds maximum byte length ({} > {max_bytes})",
                text.len()
            ));
        }

        let slot = self.get_slot(identity).await?;
        let (peer_id, peer_name, handle) = {
            let guard = slot.lock().await;
            let (pid, pname) = guard.resolve_peer(peer)?;
            let run = guard
                .running
                .as_ref()
                .ok_or_else(|| format!("identity '{identity}' is not running"))?;
            (pid, pname, run.handle.clone())
        };

        let prefix = self.settings.messages().wire_prefix();
        let mut payload = Vec::with_capacity(prefix.len() + text.len());
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(text.as_bytes());

        handle
            .send_message(peer_id, payload)
            .await
            .map_err(|err| format!("failed to send mesh message: {err}"))?;

        Ok(json!({
            "ok": true,
            "identity": identity,
            "to_peer_id": peer_id.to_string(),
            "to_peer_name": peer_name,
            "bytes": text.len(),
        }))
    }

    pub async fn mesh_read_messages(
        &self,
        identity: &str,
        limit: Option<usize>,
        clear: bool,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("mesh_read_messages is not supported on 'vpnd' passthrough".to_string());
        }
        let cap = self.settings.messages().max_read_limit();
        let take = limit
            .unwrap_or(self.settings.messages().default_read_limit())
            .clamp(1, cap);

        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        let mut inbox = guard
            .inbox
            .lock()
            .map_err(|_| "inbox lock poisoned".to_string())?;
        let total = inbox.len();
        let start = total.saturating_sub(take);
        let msgs: Vec<Value> = inbox
            .iter()
            .skip(start)
            .map(InboxMessage::to_json)
            .collect();
        if clear {
            inbox.clear();
        }
        Ok(json!({
            "ok": true,
            "identity": identity,
            "total_in_inbox": total,
            "messages": msgs,
        }))
    }

    pub async fn dns_bind(&self, identity: &str, label: &str, peer: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.dns_bind(label, peer).await;
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        let (binding, peer_name) = {
            let mut router = guard
                .router
                .write()
                .map_err(|_| "router lock poisoned".to_string())?;
            let b = router
                .bind_dns_name(label, peer)
                .map_err(|err| format!("failed to bind DNS name '{label}': {err}"))?;
            let pname = router
                .peer(&b.node_id)
                .map(|p| p.name.clone())
                .unwrap_or_default();
            (b, pname)
        };
        guard.persist_dns_bindings(&self.settings)?;
        guard.push_event(
            "dns_bind",
            format!("bound {} -> {peer_name}", binding.fqdn),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "label": binding.label,
            "fqdn": binding.fqdn,
            "peer_id": binding.node_id.to_string(),
            "peer_name": peer_name,
            "overlay_ipv6": binding.overlay_ipv6.to_string(),
            "cgnat_ipv4": binding.cgnat_ipv4.to_string(),
        }))
    }

    pub async fn dns_unbind(&self, identity: &str, label: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.dns_unbind(label).await;
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        let removed = {
            let mut router = guard
                .router
                .write()
                .map_err(|_| "router lock poisoned".to_string())?;
            router
                .unbind_dns_name(label)
                .map_err(|err| format!("failed to unbind DNS name '{label}': {err}"))?
        };
        guard.persist_dns_bindings(&self.settings)?;
        guard.push_event(
            "dns_unbind",
            format!("unbound {removed}.{}", self.vpn_settings.dns().suffix()),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "unbound": removed,
        }))
    }

    pub async fn dns_list(&self, identity: &str) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return self.vpnd.dns_list().await;
        }
        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        Ok(json!({
            "ok": true,
            "identity": identity,
            "dns_bindings": guard.dns_bindings_json(),
        }))
    }

    pub async fn identity_export_backup(
        &self,
        identity: &str,
        out_path: &str,
        passphrase_env: &str,
    ) -> Result<Value, String> {
        if self.vpnd.is_vpnd_target(identity) {
            return Err("cannot export backup from external 'vpnd' target".to_string());
        }
        let passphrase = WipedSecret::from_env(passphrase_env, &self.settings)?;
        let target_path = PathBuf::from(out_path);
        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && meta.file_type().is_symlink()
        {
            return Err("refusing to write backup through a symlink".to_string());
        }

        let slot = self.get_slot(identity).await?;
        let guard = slot.lock().await;
        // If stopped, transiently hydrate the seed for export and wipe it on drop.
        let _transient_hydrated = if guard.running.is_none() {
            let mut reg = self.registry.lock().await;
            Some(
                reg.hydrate_seed(identity)
                    .map_err(|err| format!("failed to hydrate seed for export: {err}"))?,
            )
        } else {
            None
        };
        let exported = export_identity_backup(
            guard.state_dir(),
            Some(guard.seed_dir()),
            passphrase.as_str()?,
            &self.vpn_settings,
        )
        .map_err(|err| format!("backup export failed: {err}"))?;
        drop(_transient_hydrated);

        write_file_atomic_mode(
            &target_path,
            exported.armored.as_bytes(),
            self.settings.backup().backup_file_mode(),
        )
        .map_err(|err| format!("failed to write backup file: {err}"))?;

        guard.push_event(
            "backup_export",
            format!("exported .ncmesh-id backup to {}", target_path.display()),
            &self.settings,
        );
        Ok(json!({
            "ok": true,
            "identity": identity,
            "node_id": exported.node_id.to_string(),
            "short_id": exported.short_id,
            "peer_files": exported.peer_files,
            "out_path": target_path.display().to_string(),
        }))
    }

    pub async fn identity_import_backup(
        &self,
        name: &str,
        in_path: &str,
        passphrase_env: &str,
        auto_start: bool,
    ) -> Result<Value, String> {
        validate_pool_identity_name(name, &self.settings, &self.vpn_settings)?;
        if name == self.vpn_settings.identity_keyring().default_identity_id() {
            return Err("refusing to overwrite 'default' via identity_import_backup".to_string());
        }
        let passphrase = WipedSecret::from_env(passphrase_env, &self.settings)?;
        let src_path = PathBuf::from(in_path);
        let armored =
            read_regular_file_bounded(&src_path, self.settings.backup().max_backup_bytes())
                .map_err(|err| format!("failed to read backup file: {err}"))?;
        let armored_str =
            String::from_utf8(armored).map_err(|_| "backup file is not valid UTF-8".to_string())?;

        let mut map = self.identities.lock().await;
        if map.contains_key(name) {
            return Err(format!("identity '{name}' already exists"));
        }
        let cap = self.settings.pool().max_identities();
        if map.len() >= cap {
            return Err(format!("maximum identity limit reached ({cap})"));
        }

        let (record, hydrated_opt) = {
            let mut reg = self.registry.lock().await;
            let rec = reg
                .import_identity(name, &armored_str, passphrase.as_str()?)
                .map_err(|err| format!("backup import failed: {err}"))?;
            let hydrated = if auto_start {
                match reg.hydrate_seed(name) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        let _ = reg.delete_identity(name);
                        return Err(format!("failed to hydrate imported identity: {err}"));
                    }
                }
            } else {
                None
            };
            (rec, hydrated)
        };

        let imported_node_id = record.node_id.to_string();
        let mut slot = build_slot(
            record,
            false,
            self.settings.pool().default_use_default_relays(),
            &self.settings,
            &self.vpn_settings,
        );
        if let Some(hydrated) = hydrated_opt
            && let Err(err) = slot
                .start(hydrated, &self.settings, &self.vpn_settings)
                .await
        {
            let mut reg = self.registry.lock().await;
            let _ = reg.delete_identity(name);
            return Err(err);
        }
        let summary = slot.summary_json(&self.vpn_settings);
        map.insert(name.to_string(), Arc::new(AsyncMutex::new(slot)));

        Ok(json!({
            "ok": true,
            "identity": summary,
            "imported_node_id": imported_node_id,
        }))
    }
}

impl McpBackend for IdentityPool {
    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            match name {
                "identity_create" => {
                    let id_name = req_str(&arguments, "name")?;
                    let ephemeral = opt_bool(&arguments, "ephemeral", false);
                    let auto_start = opt_bool(&arguments, "auto_start", true);
                    let relay_only = opt_bool(&arguments, "relay_only", false);
                    let community_relays = opt_bool(&arguments, "community_relays", false);
                    let use_default_relays =
                        arguments.get("use_default_relays").and_then(Value::as_bool);
                    let mut created = self
                        .identity_create(
                            id_name,
                            ephemeral,
                            auto_start,
                            relay_only,
                            use_default_relays,
                        )
                        .await?;
                    if community_relays {
                        self.mesh_set_community_relays_enabled(id_name, true)
                            .await?;
                        if let Some(obj) =
                            created.get_mut("identity").and_then(Value::as_object_mut)
                        {
                            obj.insert("community_relays_enabled".to_string(), json!(true));
                        }
                    }
                    Ok(created)
                }
                "identity_list" => self.identity_list().await,
                "identity_status" => {
                    let identity = req_str(&arguments, "identity")?;
                    self.identity_status(identity).await
                }
                "identity_start" => {
                    let identity = req_str(&arguments, "identity")?;
                    self.identity_start(identity).await
                }
                "identity_stop" => {
                    let identity = req_str(&arguments, "identity")?;
                    self.identity_stop(identity).await
                }
                "identity_delete" => {
                    let identity = req_str(&arguments, "identity")?;
                    self.identity_delete(identity).await
                }
                "mesh_pair_local" => {
                    let a = req_str(&arguments, "a")?;
                    let b = req_str(&arguments, "b")?;
                    let wait_connected = opt_bool(&arguments, "wait_connected", true);
                    self.mesh_pair_local(a, b, wait_connected).await
                }
                "mesh_pair_uri" => {
                    let identity = req_str(&arguments, "identity")?;
                    let uri = req_str(&arguments, "uri")?;
                    self.mesh_pair_uri(identity, uri).await
                }
                "mesh_share_uri" => {
                    let identity = req_str(&arguments, "identity")?;
                    let include_relays = opt_bool(&arguments, "include_relays", true);
                    let permanent = opt_bool(&arguments, "permanent", false);
                    self.mesh_share_uri(identity, include_relays, permanent)
                        .await
                }
                "mesh_unpair" => {
                    let identity = req_str(&arguments, "identity")?;
                    let peer = req_str(&arguments, "peer")?;
                    self.mesh_unpair(identity, peer).await
                }
                "mesh_disconnect_peer" => {
                    let identity = req_str(&arguments, "identity")?;
                    let peer = req_str(&arguments, "peer")?;
                    self.mesh_disconnect_peer(identity, peer).await
                }
                "mesh_set_inbound_pairing_allowed" => {
                    let identity = req_str(&arguments, "identity")?;
                    let allowed = req_bool(&arguments, "allowed")?;
                    self.mesh_set_inbound_pairing_allowed(identity, allowed)
                        .await
                }
                "mesh_ping" => {
                    let identity = req_str(&arguments, "identity")?;
                    let peer = req_str(&arguments, "peer")?;
                    self.mesh_ping(identity, peer).await
                }
                "mesh_set_relays" => {
                    let identity = req_str(&arguments, "identity")?;
                    let udp_relays = opt_str_vec(&arguments, "udp_relays")?;
                    let tcp_relays = opt_str_vec(&arguments, "tcp_relays")?;
                    let use_default_relays =
                        arguments.get("use_default_relays").and_then(Value::as_bool);
                    self.mesh_set_relays(identity, udp_relays, tcp_relays, use_default_relays)
                        .await
                }
                "mesh_set_relay_only" => {
                    let identity = req_str(&arguments, "identity")?;
                    let relay_only = req_bool(&arguments, "relay_only")?;
                    self.mesh_set_relay_only(identity, relay_only).await
                }
                "mesh_set_community_relays_enabled" => {
                    let identity = req_str(&arguments, "identity")?;
                    let enabled = req_bool(&arguments, "enabled")?;
                    self.mesh_set_community_relays_enabled(identity, enabled)
                        .await
                }
                "tunnel_forward_tcp" => {
                    let identity = req_str(&arguments, "identity")?;
                    let peer = req_str(&arguments, "peer")?;
                    let remote_port = req_u16(&arguments, "remote_port")?;
                    let local_bind = arguments.get("local_bind").and_then(Value::as_str);
                    self.tunnel_forward_tcp(identity, peer, remote_port, local_bind)
                        .await
                }
                "tunnel_expose_tcp" => {
                    let identity = req_str(&arguments, "identity")?;
                    let mesh_port = req_u16(&arguments, "mesh_port")?;
                    let local_target = req_str(&arguments, "local_target")?;
                    self.tunnel_expose_tcp(identity, mesh_port, local_target)
                        .await
                }
                "tunnel_list" => {
                    let identity = arguments.get("identity").and_then(Value::as_str);
                    self.tunnel_list(identity).await
                }
                "tunnel_close" => {
                    let identity = req_str(&arguments, "identity")?;
                    let tunnel_id = req_str(&arguments, "tunnel_id")?;
                    self.tunnel_close(identity, tunnel_id).await
                }
                "mesh_send_message" => {
                    let identity = req_str(&arguments, "identity")?;
                    let peer = req_str(&arguments, "peer")?;
                    let text = req_str(&arguments, "text")?;
                    self.mesh_send_message(identity, peer, text).await
                }
                "mesh_read_messages" => {
                    let identity = req_str(&arguments, "identity")?;
                    let limit = arguments
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok());
                    let clear = opt_bool(&arguments, "clear", false);
                    self.mesh_read_messages(identity, limit, clear).await
                }
                "dns_bind" => {
                    let identity = req_str(&arguments, "identity")?;
                    let label = req_str(&arguments, "label")?;
                    let peer = req_str(&arguments, "peer")?;
                    self.dns_bind(identity, label, peer).await
                }
                "dns_unbind" => {
                    let identity = req_str(&arguments, "identity")?;
                    let label = req_str(&arguments, "label")?;
                    self.dns_unbind(identity, label).await
                }
                "dns_list" => {
                    let identity = req_str(&arguments, "identity")?;
                    self.dns_list(identity).await
                }
                "identity_export_backup" => {
                    if arguments.get("passphrase").is_some() {
                        return Err(
                            "raw 'passphrase' argument is forbidden; supply 'passphrase_env' instead"
                                .to_string(),
                        );
                    }
                    let identity = req_str(&arguments, "identity")?;
                    let out_path = req_str(&arguments, "out_path")?;
                    let passphrase_env = req_str(&arguments, "passphrase_env")?;
                    self.identity_export_backup(identity, out_path, passphrase_env)
                        .await
                }
                "identity_import_backup" => {
                    if arguments.get("passphrase").is_some() {
                        return Err(
                            "raw 'passphrase' argument is forbidden; supply 'passphrase_env' instead"
                                .to_string(),
                        );
                    }
                    let id_name = req_str(&arguments, "name")?;
                    let in_path = req_str(&arguments, "in_path")?;
                    let passphrase_env = req_str(&arguments, "passphrase_env")?;
                    let auto_start = opt_bool(&arguments, "auto_start", false);
                    self.identity_import_backup(id_name, in_path, passphrase_env, auto_start)
                        .await
                }
                other => Err(format!("unknown MCP tool '{other}'")),
            }
        })
    }

    fn list_resources<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ResourceDescriptor>, String>> {
        Box::pin(async move {
            let mut out = vec![ResourceDescriptor {
                uri: "ncmesh://identities".to_string(),
                name: "identities".to_string(),
                description: "List of all managed ncmesh identities".to_string(),
                mime_type: "application/json".to_string(),
            }];
            let names: Vec<String> = {
                let map = self.identities.lock().await;
                map.keys().cloned().collect()
            };
            for name in names {
                out.push(ResourceDescriptor {
                    uri: format!("ncmesh://identities/{name}/status"),
                    name: format!("{name}/status"),
                    description: format!("Live status for identity '{name}'"),
                    mime_type: "application/json".to_string(),
                });
                out.push(ResourceDescriptor {
                    uri: format!("ncmesh://identities/{name}/diagnostics"),
                    name: format!("{name}/diagnostics"),
                    description: format!("Redacted diagnostics bundle for identity '{name}'"),
                    mime_type: "text/plain".to_string(),
                });
            }
            if self.vpnd.is_configured() {
                let target = self.settings.vpnd().target_name();
                out.push(ResourceDescriptor {
                    uri: format!("ncmesh://identities/{target}/status"),
                    name: format!("{target}/status"),
                    description: "Live status from connected ncmesh-vpnd".to_string(),
                    mime_type: "application/json".to_string(),
                });
                out.push(ResourceDescriptor {
                    uri: format!("ncmesh://identities/{target}/diagnostics"),
                    name: format!("{target}/diagnostics"),
                    description: "Redacted diagnostics from connected ncmesh-vpnd".to_string(),
                    mime_type: "text/plain".to_string(),
                });
            }
            Ok(out)
        })
    }

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourceContent, String>> {
        Box::pin(async move {
            if uri == "ncmesh://identities" {
                let val = self.identity_list().await?;
                let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                return Ok(ResourceContent {
                    uri: uri.to_string(),
                    mime_type: "application/json".to_string(),
                    text,
                });
            }
            if let Some(rest) = uri.strip_prefix("ncmesh://identities/") {
                if let Some(name) = rest.strip_suffix("/status") {
                    let val = self.identity_status(name).await?;
                    let text =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    return Ok(ResourceContent {
                        uri: uri.to_string(),
                        mime_type: "application/json".to_string(),
                        text,
                    });
                }
                if let Some(name) = rest.strip_suffix("/diagnostics") {
                    let text = if self.vpnd.is_vpnd_target(name) {
                        self.vpnd.diagnostics().await?
                    } else {
                        let slot = self.get_slot(name).await?;
                        let guard = slot.lock().await;
                        guard.diagnostics_text(&self.allowlist, &self.settings, &self.vpn_settings)
                    };
                    return Ok(ResourceContent {
                        uri: uri.to_string(),
                        mime_type: "text/plain".to_string(),
                        text,
                    });
                }
            }
            Err(format!("unknown resource URI '{uri}'"))
        })
    }
}

fn build_slot(
    record: IdentityRecord,
    relay_only: bool,
    use_default_relays: bool,
    settings: &McpSettings,
    vpn_settings: &VpnSettings,
) -> IdentitySlot {
    let local = LocalIdentity::from_node_id(
        record.node_id,
        Some(&record.id),
        settings.pool().default_listen_addr(),
        vpn_settings,
    );
    let router = Router::new(local, vpn_settings.clone());
    let slot = IdentitySlot {
        record,
        relay_only,
        community_relays_enabled: false,
        use_default_relays,
        udp_relays: Vec::new(),
        tcp_relays: Vec::new(),
        router: Arc::new(RwLock::new(router)),
        access_policy: Arc::new(RwLock::new(AccessPolicy::default())),
        paired_peers: Arc::new(RwLock::new(HashSet::new())),
        inbox: Arc::new(Mutex::new(VecDeque::with_capacity(
            settings.messages().inbox_capacity(),
        ))),
        next_msg_seq: Arc::new(AtomicU64::new(1)),
        events: Arc::new(Mutex::new(VecDeque::with_capacity(
            settings.pool().event_ring_capacity(),
        ))),
        next_event_seq: Arc::new(AtomicU64::new(1)),
        running: None,
    };
    slot.load_access_policy(settings);
    slot.hydrate_saved_peers_and_dns(settings, vpn_settings);
    slot
}

fn validate_pool_identity_name(
    name: &str,
    settings: &McpSettings,
    vpn_settings: &VpnSettings,
) -> Result<(), String> {
    if name.eq_ignore_ascii_case(settings.vpnd().target_name()) {
        return Err("identity name 'vpnd' is reserved for ncmesh-vpnd passthrough".to_string());
    }
    if name.len() > settings.pool().max_identity_name_len() {
        return Err(format!(
            "identity name exceeds max length ({})",
            settings.pool().max_identity_name_len()
        ));
    }
    validate_identity_id(name, vpn_settings).map_err(|err| err.to_string())
}

fn validate_env_var_name(name: &str, settings: &McpSettings) -> Result<(), String> {
    if name.is_empty() || name.len() > settings.backup().max_passphrase_env_len() {
        return Err("invalid passphrase_env variable name".to_string());
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("invalid passphrase_env variable name".to_string());
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "invalid environment variable name '{name}' (must match [A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    Ok(())
}

fn load_dns_aliases_tsv(path: &Path, max_bytes: usize) -> Vec<(String, NodeId)> {
    let Ok(bytes) = read_regular_file_bounded(path, max_bytes) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        if parts.next() == Some("dns_alias")
            && let (Some(label), Some(nid_hex)) = (parts.next(), parts.next())
            && let Ok(nid) = NodeId::from_hex(nid_hex.trim())
        {
            out.push((label.trim().to_string(), nid));
        }
    }
    out
}

fn loopback_hint(local_addr: SocketAddr) -> SocketAddr {
    match local_addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn ensure_private_dir(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink or non-directory at {}", dir.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn write_file_atomic_mode(target: &Path, bytes: &[u8], file_mode: u32) -> io::Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(meta) = fs::symlink_metadata(target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink or non-regular file",
        ));
    }

    let mut suffix = [0u8; 8];
    let _ = random_bytes(&mut suffix);
    let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = target.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let tmp = parent.join(format!(".{file_name}.{hex}.tmp"));

    let res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(file_mode);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(file_mode))?;
        }
        #[cfg(not(unix))]
        let _ = file_mode;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, target)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlink or non-regular file",
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds max byte limit",
        ));
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew beyond max byte limit",
        ));
    }
    Ok(buf)
}

fn remove_peer_contact_and_meta(state_dir: &Path, peer_id: &NodeId) -> io::Result<()> {
    let peers_dir = state_dir.join("peers");
    match fs::symlink_metadata(&peers_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing symlink or non-directory peers dir",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    }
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

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or empty string argument '{key}'"))
}

fn req_bool(args: &Value, key: &str) -> Result<bool, String> {
    args.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing boolean argument '{key}'"))
}

fn opt_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn req_u16(args: &Value, key: &str) -> Result<u16, String> {
    let raw = args
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing integer argument '{key}'"))?;
    u16::try_from(raw).map_err(|_| format!("argument '{key}' out of u16 range"))
}

fn opt_str_vec(args: &Value, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    let arr = val
        .as_array()
        .ok_or_else(|| format!("argument '{key}' must be an array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("argument '{key}' must contain only strings"))?;
        out.push(s.to_string());
    }
    Ok(Some(out))
}
