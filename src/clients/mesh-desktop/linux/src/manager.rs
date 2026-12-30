//! Multi-interface Linux kernel VPN tunnel manager mirroring macOS `PacketTunnelProvider`.
//!
//! Coordinates 1..N concurrent `/dev/net/tun` interfaces, each backed by its own
//! `ncmesh_vpn_core::VpnEngine`, with:
//! - Sequential startup so each subsequent interface sees prior interfaces' kernel routes
//!   via `vpn-core`'s Linux Netlink probe and automatically shifts prefixes without collision.
//! - Serialized per-interface Netlink route/address/DNS updates (installing underlay bypass
//!   routes before Exit Node `/1` split-default routes, and removing them in reverse order).
//! - Shared live `NetlinkPathMonitor` + periodic route-sync timer driving `notify_wake()`
//!   and gateway-change bypass reconciliation.
//! - Full IPC parity with macOS `PacketTunnelProvider.handleAppMessage` plus `list_tunnels`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use log::{debug, info, warn};
use ncmesh_vpn_core::{
    AddressSpacePlan, InboundCallback, Ipv4Cidr, Ipv6Cidr, VpnConfig, VpnEngine, VpnSettings,
};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::dns::{apply_split_dns, revert_split_dns};
use crate::ephemeral::EphemeralStateDir;
use crate::exit_nat::{ExitNatHandle, ExitNatSpec};
use crate::hwkey::{
    HardwareKeyDriver, HardwareKeyPresenceState, LinuxHardwareKeyDriver, hwkey_envelope_path,
    unlock_to_ram_seed_dir,
};
use crate::ipc::{
    IpcRequest, JsonValue, TunnelSummary, encode_dns_bindings_list, encode_error, encode_object,
    encode_ok, encode_tunnel_list,
};
use crate::netlink::{NetlinkClient, NetlinkPathMonitor};
use crate::netlink_wire::DefaultGateways;
use crate::route_plan::{
    LinuxRoutePlan, RouteDelta, build_route_plan, sanitize_dns_domain, validate_interface_name,
};
use crate::settings::LinuxVpnSettings;
use crate::tun::{TunDevice, TunReader, lookup_ifname};

/// Configuration for one Linux kernel TUN interface managed by [`DaemonManager`].
#[derive(Debug, Clone)]
pub struct TunnelSpec {
    pub interface: String,
    pub state_dir: PathBuf,
    pub seed_dir: Option<PathBuf>,
    pub node_name: Option<String>,
    pub listen_addr: SocketAddr,
    pub use_default_relays: bool,
    pub relay_only: bool,
    /// Opt in to pure-mesh community/volunteer edge relay discovery (default: false).
    pub community_relays_enabled: bool,
    pub split_dns: bool,
    pub cgnat_ipv4: bool,
    /// Reject unknown inbound peer enrollments (`inbound_pairing_allowed = false` on startup).
    pub paired_only: bool,
    /// Enable server-side Exit Node packet forwarding and OS NAT/masquerade.
    pub exit_server: bool,
    /// Generate a fresh RAM-only identity under `state_dir` (must reside on tmpfs/ramfs)
    /// and securely wipe + remove it on shutdown.
    pub ephemeral: bool,
    /// Require a hardware-key-sealed `.crypto_seed.hwkey` unlocked only in RAM (`tmpfs`/`ramfs`),
    /// with continuous physical presence monitoring (tears down tunnel & wipes RAM on unplug).
    /// Also enabled automatically when `<seed_dir>/.crypto_seed.hwkey` exists.
    pub hwkey: bool,
    /// Optional explicit WAN egress interface for `--exit-server` NAT (auto-detected if None).
    pub exit_wan_interface: Option<String>,
    pub exit_node_id: Option<String>,
    pub dns_domain: Option<String>,
    pub manage_dns: bool,
    pub address_space_override: Option<AddressSpacePlan>,
}

impl TunnelSpec {
    pub fn new(interface: impl Into<String>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            interface: interface.into(),
            state_dir: state_dir.into(),
            seed_dir: None,
            node_name: None,
            listen_addr: "[::]:0".parse().expect("valid dual-stack bind addr"),
            use_default_relays: true,
            relay_only: false,
            community_relays_enabled: false,
            split_dns: true,
            cgnat_ipv4: true,
            paired_only: false,
            exit_server: false,
            ephemeral: false,
            hwkey: false,
            exit_wan_interface: None,
            exit_node_id: None,
            dns_domain: None,
            manage_dns: true,
            address_space_override: None,
        }
    }
}

#[derive(Debug, Default)]
struct AppliedKernelState {
    plan: Option<LinuxRoutePlan>,
    applied_v4_addr: Option<(Ipv4Addr, u8)>,
    applied_v6_addr: Option<(Ipv6Addr, u8)>,
    applied_v4_bypasses: Vec<(Ipv4Cidr, Option<Ipv4Addr>, u32)>,
    applied_v6_bypasses: Vec<(Ipv6Cidr, Option<Ipv6Addr>, u32)>,
}

struct ManagedTunnel {
    spec: TunnelSpec,
    interface: String,
    ifindex: u32,
    active_state_dir: PathBuf,
    dns_domain: String,
    engine: Arc<VpnEngine>,
    stopping: Arc<AtomicBool>,
    applied: Mutex<AppliedKernelState>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    exit_nat: Mutex<Option<ExitNatHandle>>,
    ephemeral_dir: Mutex<Option<EphemeralStateDir>>,
    hwkey_ram_seed_dir: Mutex<Option<EphemeralStateDir>>,
    hwkey_presence: Mutex<Option<HardwareKeyPresenceState>>,
    hwkey_slot_label: Option<String>,
}

/// Multi-interface Linux VPN daemon manager.
pub struct DaemonManager {
    tunnels: Vec<Arc<ManagedTunnel>>,
    own_ifindexes: HashSet<u32>,
    netlink: Arc<NetlinkClient>,
    settings: LinuxVpnSettings,
    hwkey_driver: Arc<dyn HardwareKeyDriver>,
    shutdown_tx: watch::Sender<bool>,
    hwkey_detached_tx: watch::Sender<bool>,
    supervisor_task: Mutex<Option<JoinHandle<()>>>,
    is_shutdown: AtomicBool,
}

impl DaemonManager {
    /// Validates all tunnel specs, starts each interface sequentially (ensuring automatic
    /// conflict-free prefix shifting across concurrent interfaces), and spawns the shared
    /// Netlink underlay monitor and route-sync supervisor.
    pub async fn start_all(
        specs: Vec<TunnelSpec>,
        settings: LinuxVpnSettings,
    ) -> Result<Arc<Self>, String> {
        Self::start_all_with_hwkey_driver(specs, settings, Arc::new(LinuxHardwareKeyDriver)).await
    }

    /// Starts all configured tunnels using an explicit [`HardwareKeyDriver`] implementation
    /// (enables deterministic unit/integration testing without physical USB hardware).
    pub async fn start_all_with_hwkey_driver(
        specs: Vec<TunnelSpec>,
        settings: LinuxVpnSettings,
        hwkey_driver: Arc<dyn HardwareKeyDriver>,
    ) -> Result<Arc<Self>, String> {
        if specs.is_empty() {
            return Err("at least one tunnel interface must be configured".to_string());
        }
        let max_tunnels = settings.tunnel().max_concurrent_tunnels();
        if specs.len() > max_tunnels {
            return Err(format!(
                "configured {} tunnels, exceeding cap of {max_tunnels}",
                specs.len()
            ));
        }

        let mut seen_ifaces = HashSet::new();
        let mut seen_dirs = HashSet::new();
        let mut exit_server_count = 0usize;
        for spec in &specs {
            validate_interface_name(&spec.interface, &settings)?;
            if !seen_ifaces.insert(spec.interface.clone()) {
                return Err(format!("duplicate interface name '{}'", spec.interface));
            }
            if !spec.ephemeral && !seen_dirs.insert(spec.state_dir.clone()) {
                return Err(format!(
                    "duplicate state directory '{}'",
                    spec.state_dir.display()
                ));
            }
            if spec.ephemeral && spec.seed_dir.is_some() {
                return Err(format!(
                    "tunnel '{}': --ephemeral cannot be combined with --seed-dir",
                    spec.interface
                ));
            }
            if spec.ephemeral && spec.hwkey {
                return Err(format!(
                    "tunnel '{}': --ephemeral cannot be combined with --hwkey",
                    spec.interface
                ));
            }
            if spec.exit_server && spec.exit_node_id.is_some() {
                return Err(format!(
                    "tunnel '{}': --exit-server cannot be combined with --exit-node",
                    spec.interface
                ));
            }
            if let Some(ref wan) = spec.exit_wan_interface {
                validate_interface_name(wan, &settings)?;
                if wan == &spec.interface {
                    return Err(format!(
                        "tunnel '{}': --exit-wan-iface must differ from TUN interface",
                        spec.interface
                    ));
                }
            }
            if spec.exit_server {
                exit_server_count += 1;
                if exit_server_count > 1 {
                    return Err(
                        "at most one --exit-server tunnel is supported per ncmesh-vpnd instance"
                            .to_string(),
                    );
                }
            }
            if let Some(ref d) = spec.dns_domain {
                sanitize_dns_domain(d)?;
            }
        }

        let netlink = Arc::new(
            NetlinkClient::open(settings.clone())
                .map_err(|err| format!("failed to open Linux Netlink socket: {err}"))?,
        );

        let mut started: Vec<Arc<ManagedTunnel>> = Vec::with_capacity(specs.len());
        let mut own_ifindexes: HashSet<u32> = HashSet::with_capacity(specs.len());

        for spec in specs {
            match start_single_tunnel(spec, &netlink, &own_ifindexes, &settings, &hwkey_driver)
                .await
            {
                Ok(tunnel) => {
                    own_ifindexes.insert(tunnel.ifindex);
                    started.push(tunnel);
                }
                Err(err) => {
                    warn!(
                        "rolling back {} started tunnel(s) after error: {err}",
                        started.len()
                    );
                    for prev in started.into_iter().rev() {
                        teardown_single_tunnel(&prev, &netlink, &settings).await;
                    }
                    return Err(err);
                }
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (hwkey_detached_tx, _hwkey_detached_rx) = watch::channel(false);
        let mgr = Arc::new(Self {
            tunnels: started,
            own_ifindexes,
            netlink,
            settings,
            hwkey_driver,
            shutdown_tx,
            hwkey_detached_tx,
            supervisor_task: Mutex::new(None),
            is_shutdown: AtomicBool::new(false),
        });

        let sup_mgr = Arc::clone(&mgr);
        let sup_handle = tokio::spawn(async move {
            run_supervisor(sup_mgr, shutdown_rx).await;
        });
        *mgr.supervisor_task.lock().await = Some(sup_handle);

        Ok(mgr)
    }

    /// Subscribes to hardware-key-detach shutdown notifications (becomes `true` if all active
    /// tunnels were locked/stopped due to an enrolled hardware key being unplugged).
    pub fn subscribe_hwkey_detach(&self) -> watch::Receiver<bool> {
        self.hwkey_detached_tx.subscribe()
    }

    /// Returns a list of summaries for all managed interfaces.
    pub fn list_summaries(&self) -> Vec<TunnelSummary> {
        self.tunnels
            .iter()
            .map(|t| {
                let snap = t.engine.route_snapshot().ok();
                TunnelSummary {
                    interface: t.interface.clone(),
                    ifindex: t.ifindex,
                    state_dir: t.active_state_dir.display().to_string(),
                    running: snap.as_ref().is_some_and(|s| s.running),
                    local_overlay_ipv6: snap
                        .as_ref()
                        .map(|s| s.local_overlay_ipv6.to_string())
                        .unwrap_or_default(),
                    local_cgnat_ipv4: snap.as_ref().and_then(|s| {
                        if s.cgnat_ipv4_enabled && s.cgnat_ipv4_prefix.is_some() {
                            Some(s.local_cgnat_ipv4.to_string())
                        } else {
                            None
                        }
                    }),
                    overlay_ipv6_prefix: snap
                        .as_ref()
                        .map(|s| s.overlay_ipv6_prefix.to_string())
                        .unwrap_or_default(),
                    cgnat_ipv4_prefix: snap
                        .as_ref()
                        .and_then(|s| s.cgnat_ipv4_prefix.map(|c| c.to_string())),
                    split_dns_enabled: snap.as_ref().is_some_and(|s| s.split_dns_enabled),
                    split_dns_domain: t.dns_domain.clone(),
                    exit_server: t.spec.exit_server,
                    ephemeral: t.spec.ephemeral,
                    hwkey: t.hwkey_slot_label.is_some(),
                    hwkey_slot: t.hwkey_slot_label.clone(),
                    exit_node_id: snap.as_ref().and_then(|s| s.exit_node_id.clone()),
                    probe_source: snap
                        .map(|s| s.probe_source_summary)
                        .unwrap_or_else(|| "unknown".to_string()),
                }
            })
            .collect()
    }

    /// Dispatches a JSON IPC request with full macOS `handleAppMessage` parity plus
    /// multi-interface `list_tunnels` and optional `interface` targeting.
    pub async fn handle_ipc(&self, req: IpcRequest) -> String {
        if self.is_shutdown.load(Ordering::Acquire) {
            return encode_error("Tunnel daemon is shutting down");
        }
        if req.action == "list_tunnels" {
            return encode_tunnel_list(&self.list_summaries());
        }

        let tunnel = match self.resolve_tunnel(req.interface.as_deref()) {
            Ok(t) => t,
            Err(err) => return encode_error(&err),
        };

        let engine = &tunnel.engine;
        if tunnel.stopping.load(Ordering::Acquire)
            && !matches!(
                req.action.as_str(),
                "get_snapshot" | "get_diagnostics" | "get_tunnel_info" | "list_dns_bindings"
            )
        {
            return encode_error("Tunnel is stopped");
        }
        match req.action.as_str() {
            "get_snapshot" => {
                let _ = self.sync_tunnel_routes(&tunnel, false).await;
                engine.snapshot_json()
            }
            "get_diagnostics" => engine.diagnostics_text(),
            "get_tunnel_info" => {
                let snap = engine.route_snapshot().ok();
                let active_wan = tunnel
                    .exit_nat
                    .lock()
                    .await
                    .as_ref()
                    .map(|h| h.wan_iface().to_string());
                let mut fields = vec![
                    ("ok", JsonValue::Bool(true)),
                    (
                        "interface_name",
                        JsonValue::String(tunnel.interface.clone()),
                    ),
                    ("ifindex", JsonValue::Int(i64::from(tunnel.ifindex))),
                    (
                        "state_dir",
                        JsonValue::String(tunnel.active_state_dir.display().to_string()),
                    ),
                    (
                        "split_dns_domain",
                        JsonValue::String(tunnel.dns_domain.clone()),
                    ),
                    ("exit_server", JsonValue::Bool(tunnel.spec.exit_server)),
                    ("ephemeral", JsonValue::Bool(tunnel.spec.ephemeral)),
                    ("hwkey", JsonValue::Bool(tunnel.hwkey_slot_label.is_some())),
                ];
                if let Some(ref slot_label) = tunnel.hwkey_slot_label {
                    fields.push(("hwkey_slot", JsonValue::String(slot_label.clone())));
                }
                if let Some(wan) = active_wan {
                    fields.push(("exit_wan_interface", JsonValue::String(wan)));
                }
                if let Some(s) = snap {
                    fields.push((
                        "overlay_ipv6",
                        JsonValue::String(s.local_overlay_ipv6.to_string()),
                    ));
                    fields.push((
                        "overlay_ipv6_prefix",
                        JsonValue::String(s.overlay_ipv6_prefix.to_string()),
                    ));
                    if s.cgnat_ipv4_enabled
                        && let Some(v4) = s.cgnat_ipv4_prefix
                    {
                        fields.push((
                            "cgnat_ipv4",
                            JsonValue::String(s.local_cgnat_ipv4.to_string()),
                        ));
                        fields.push(("cgnat_ipv4_prefix", JsonValue::String(v4.to_string())));
                    }
                    fields.push(("split_dns_enabled", JsonValue::Bool(s.split_dns_enabled)));
                    fields.push(("probe_source", JsonValue::String(s.probe_source_summary)));
                }
                encode_object(&fields)
            }
            "set_relay_only" => {
                let enabled = req.get_bool("enabled").unwrap_or(false);
                match engine.set_relay_only_async(enabled).await {
                    Ok(()) => {
                        let _ = self.sync_tunnel_routes(&tunnel, false).await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_community_relays_enabled" => {
                let enabled = req.get_bool("enabled").unwrap_or(false);
                match engine.set_community_relays_enabled_async(enabled).await {
                    Ok(()) => {
                        let _ = self.sync_tunnel_routes(&tunnel, false).await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_exit_node" => {
                let peer_id = req.get_non_empty_str("peer_id");
                if tunnel.spec.exit_server && peer_id.is_some() {
                    return encode_error(
                        "Cannot activate a client Exit Node on an interface running in --exit-server mode",
                    );
                }
                if let Err(err) = engine.set_exit_node(peer_id) {
                    return encode_error(&err.to_string());
                }
                match self.sync_tunnel_routes(&tunnel, true).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err),
                }
            }
            "set_peer_exit_allowed" => {
                let peer_id = req.get_str("peer_id").unwrap_or("");
                let allowed = req.get_bool("allowed").unwrap_or(false);
                if let Err(err) = engine.set_peer_exit_allowed(peer_id, allowed) {
                    return encode_error(&err.to_string());
                }
                match self.sync_tunnel_routes(&tunnel, false).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err),
                }
            }
            "set_split_dns" => {
                let enabled = req.get_bool("enabled").unwrap_or(true);
                if let Err(err) = engine.set_split_dns(enabled) {
                    return encode_error(&err.to_string());
                }
                match self.sync_tunnel_routes(&tunnel, true).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err),
                }
            }
            "set_cgnat_ipv4" => {
                let enabled = req.get_bool("enabled").unwrap_or(true);
                if let Err(err) = engine.set_cgnat_ipv4(enabled) {
                    return encode_error(&err.to_string());
                }
                match self.sync_tunnel_routes(&tunnel, true).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err),
                }
            }
            "set_inbound_pairing_allowed" => {
                let allowed = req.get_bool("allowed").unwrap_or(true);
                match engine.set_inbound_pairing_allowed(allowed) {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "pair_uri" => {
                let uri = req.get_str("uri").unwrap_or("");
                match engine.pair_uri_async(uri).await {
                    Ok(_) => {
                        let _ = self.sync_tunnel_routes(&tunnel, false).await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "share_uri" => {
                let permanent_private = req.get_bool("permanent_private").unwrap_or(true);
                let include_relays = req.get_bool("include_relays").unwrap_or(true);
                let include_direct = req.get_bool("include_direct").unwrap_or(false);
                match engine
                    .share_uri_async(permanent_private, include_relays, include_direct)
                    .await
                {
                    Ok(uri) => encode_object(&[
                        ("ok", JsonValue::Bool(true)),
                        ("uri", JsonValue::String(uri)),
                    ]),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "add_relay" => {
                let addr = req.get_str("address").unwrap_or("");
                let is_tcp = req.get_bool("is_tcp").unwrap_or(false);
                match engine.add_relay_async(addr, is_tcp).await {
                    Ok(()) => {
                        let _ = self.sync_tunnel_routes(&tunnel, false).await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "remove_relay" => {
                let addr = req.get_str("address").unwrap_or("");
                let is_tcp = req.get_bool("is_tcp").unwrap_or(false);
                match engine.remove_relay_async(addr, is_tcp).await {
                    Ok(()) => {
                        let _ = self.sync_tunnel_routes(&tunnel, false).await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "restore_default_relays" => match engine.restore_default_relays_async().await {
                Ok(()) => {
                    let _ = self.sync_tunnel_routes(&tunnel, false).await;
                    encode_ok()
                }
                Err(err) => encode_error(&err.to_string()),
            },
            "reprobe_peer" => {
                let peer_id = req.get_str("peer_id").unwrap_or("");
                match engine.reprobe_peer_async(peer_id).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "rename_peer" => {
                let peer_id = req.get_str("peer_id").unwrap_or("");
                let new_name = req.get_str("new_name").unwrap_or("");
                match engine.rename_peer(peer_id, new_name) {
                    Ok(_) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "bind_dns_name" => {
                let label = req.get_str("label").unwrap_or("");
                let peer_id = req.get_str("peer_id").unwrap_or("");
                match engine.bind_dns_name(label, peer_id) {
                    Ok(binding) => encode_object(&[
                        ("ok", JsonValue::Bool(true)),
                        ("label", JsonValue::String(binding.label)),
                        ("fqdn", JsonValue::String(binding.fqdn)),
                        ("node_id", JsonValue::String(binding.node_id.to_string())),
                        (
                            "overlay_ipv6",
                            JsonValue::String(binding.overlay_ipv6.to_string()),
                        ),
                        (
                            "cgnat_ipv4",
                            JsonValue::String(binding.cgnat_ipv4.to_string()),
                        ),
                    ]),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "unbind_dns_name" => {
                let label = req.get_str("label").unwrap_or("");
                match engine.unbind_dns_name(label) {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "list_dns_bindings" => {
                let bindings = engine.list_dns_bindings();
                encode_dns_bindings_list(&bindings)
            }
            "disconnect_peer" => {
                let peer_id_raw = req.get_str("peer_id").unwrap_or("");
                let peer_id = match engine.resolve_peer_id(peer_id_raw) {
                    Ok(pid) => pid,
                    Err(err) => return encode_error(&err.to_string()),
                };
                match engine.disconnect_peer_async(peer_id).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "remove_peer" => {
                let peer_id = req.get_str("peer_id").unwrap_or("");
                match engine.remove_peer_async(peer_id).await {
                    Ok(()) => {
                        let _ = self.sync_tunnel_routes(&tunnel, false).await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "ping_peer" => {
                let peer_id = req.get_str("peer_id").unwrap_or("");
                match engine.ping_peer_async(peer_id).await {
                    Ok(_) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "notify_wake" => match engine.notify_wake_async().await {
                Ok(()) => {
                    let _ = self.sync_tunnel_routes(&tunnel, true).await;
                    encode_ok()
                }
                Err(err) => encode_error(&err.to_string()),
            },
            other => encode_error(&format!("Unknown IPC action: {other}")),
        }
    }

    /// Returns true when the last active tunnel locked during this poll.
    async fn apply_hwkey_presence(&self, attached: &[crate::hwkey::AttachedHardwareKey]) -> bool {
        let mut any_newly_locked = false;
        let mut active_remaining = 0usize;
        for tunnel in &self.tunnels {
            let mut guard_opt = tunnel.hwkey_presence.lock().await;
            if let Some(guard) = guard_opt.as_mut() {
                let newly_locked =
                    guard.record_poll(attached, self.settings.hwkey().presence_miss_threshold());
                let is_locked = guard.locked;
                drop(guard_opt);
                if newly_locked {
                    any_newly_locked = true;
                    warn!(
                        "Hardware key removed for interface '{}' — stopping tunnel and wiping RAM seed immediately",
                        tunnel.interface
                    );
                    teardown_single_tunnel(tunnel, &self.netlink, &self.settings).await;
                }
                if !is_locked {
                    active_remaining += 1;
                }
            } else if !tunnel.stopping.load(Ordering::Acquire) {
                active_remaining += 1;
            }
        }
        if any_newly_locked && active_remaining == 0 {
            // The daemon may subscribe after the supervisor has already stopped.
            self.hwkey_detached_tx.send_replace(true);
            return true;
        }
        false
    }

    /// Triggers `notify_wake()` and underlay route re-sync across all managed tunnels.
    pub async fn handle_underlay_change(&self) {
        if self.is_shutdown.load(Ordering::Acquire) {
            return;
        }
        info!("Underlay network/route change detected — notifying vpn-core and syncing routes");
        for tunnel in &self.tunnels {
            if tunnel.stopping.load(Ordering::Acquire) {
                continue;
            }
            if let Err(err) = tunnel.engine.notify_wake_async().await {
                debug!("notify_wake on {} failed: {err}", tunnel.interface);
            }
            if let Err(err) = self.sync_tunnel_routes(tunnel, true).await {
                warn!("route re-sync on {} failed: {err}", tunnel.interface);
            }
            if tunnel.spec.exit_server
                && tunnel.spec.exit_wan_interface.is_none()
                && let Ok(snap) = tunnel.engine.route_snapshot()
                && let Ok(new_wan) =
                    detect_wan_interface(&self.netlink, &self.own_ifindexes, &tunnel.interface)
            {
                let mut nat_guard = tunnel.exit_nat.lock().await;
                if tunnel.stopping.load(Ordering::Acquire) {
                    continue;
                }
                let changed = nat_guard
                    .as_ref()
                    .is_none_or(|h| h.wan_iface() != new_wan.as_str());
                if changed {
                    let nat_spec = ExitNatSpec {
                        tun_iface: tunnel.interface.clone(),
                        wan_iface: new_wan.clone(),
                        overlay_v6_cidr: snap.overlay_ipv6_prefix,
                        overlay_v4_cidr: snap
                            .cgnat_ipv4_enabled
                            .then_some(snap.cgnat_ipv4_prefix)
                            .flatten(),
                    };
                    match ExitNatHandle::activate(&nat_spec, &self.settings).await {
                        Ok(new_handle) => {
                            *nat_guard = Some(new_handle);
                            info!(
                                "Re-scoped exit-server NAT on {} to new WAN interface '{}'",
                                tunnel.interface, new_wan
                            );
                        }
                        Err(err) => {
                            warn!(
                                "failed to re-scope exit-server NAT on {} to '{}': {err}",
                                tunnel.interface, new_wan
                            );
                        }
                    }
                }
            }
        }
    }

    /// Re-syncs kernel routes, addresses, and split DNS for one tunnel if its plan or
    /// underlay default gateway changed.
    async fn sync_tunnel_routes(
        &self,
        tunnel: &Arc<ManagedTunnel>,
        force_gateway_check: bool,
    ) -> Result<(), String> {
        let snap = tunnel
            .engine
            .route_snapshot()
            .map_err(|err| err.to_string())?;
        let desired = build_route_plan(&snap, Some(&tunnel.dns_domain), &self.settings);

        let mut state = tunnel.applied.lock().await;
        // A snapshot or underlay event can race detach while waiting for this lock.
        if tunnel.stopping.load(Ordering::Acquire) {
            return Err("Tunnel is stopped".to_string());
        }
        if state.plan.as_ref() == Some(&desired) && !(force_gateway_check && desired.exit_active) {
            return Ok(());
        }

        apply_plan_to_kernel(
            tunnel,
            &mut state,
            desired,
            &self.netlink,
            &self.own_ifindexes,
            &self.settings,
        )
        .await
    }

    fn resolve_tunnel(&self, requested: Option<&str>) -> Result<Arc<ManagedTunnel>, String> {
        match requested {
            Some(name) => self
                .tunnels
                .iter()
                .find(|t| t.interface == name)
                .cloned()
                .ok_or_else(|| format!("unknown interface '{name}'")),
            None => self
                .tunnels
                .first()
                .cloned()
                .ok_or_else(|| "no active tunnel interfaces".to_string()),
        }
    }

    /// Gracefully stops the supervisor and tears down every TUN interface, route, and DNS
    /// configuration cleanly (idempotent).
    pub async fn shutdown(&self) {
        if self.is_shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.supervisor_task.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }
        for tunnel in self.tunnels.iter().rev() {
            teardown_single_tunnel(tunnel, &self.netlink, &self.settings).await;
        }
    }
}

async fn start_single_tunnel(
    spec: TunnelSpec,
    netlink: &Arc<NetlinkClient>,
    existing_ifindexes: &HashSet<u32>,
    settings: &LinuxVpnSettings,
    hwkey_driver: &Arc<dyn HardwareKeyDriver>,
) -> Result<Arc<ManagedTunnel>, String> {
    let (active_state_dir, mut ephemeral_dir) = if spec.ephemeral {
        let eph = EphemeralStateDir::create(&spec.state_dir, &spec.interface, settings)?;
        let path = eph.path().to_path_buf();
        (path, Some(eph))
    } else {
        ensure_state_dir(&spec.state_dir, settings)?;
        (spec.state_dir.clone(), None)
    };

    let use_hwkey = !spec.ephemeral
        && (spec.hwkey
            || hwkey_envelope_path(&active_state_dir, spec.seed_dir.as_deref(), settings).exists());

    let (mut hwkey_ram_seed_dir, hwkey_presence, hwkey_slot_label, effective_seed_dir) =
        if use_hwkey {
            let hk_state_dir = active_state_dir.clone();
            let hk_seed_dir = spec.seed_dir.clone();
            let hk_iface = spec.interface.clone();
            let hk_driver = Arc::clone(hwkey_driver);
            let hk_settings = settings.clone();
            let session = tokio::task::spawn_blocking(move || {
                unlock_to_ram_seed_dir(
                    &hk_state_dir,
                    hk_seed_dir.as_deref(),
                    &hk_iface,
                    hk_driver.as_ref(),
                    &hk_settings,
                )
            })
            .await
            .map_err(|err| format!("hardware key unlock task failed: {err}"))??;

            let presence = HardwareKeyPresenceState::from_session(&session);
            let slot_label = format!("{} ({})", session.label, session.mode);
            let ram_seed_path = session.seed_dir_path().to_path_buf();
            info!(
                "Hardware key unlocked identity {} for '{}' via slot '{}' ({}) into RAM-only seed dir",
                session.node_id, spec.interface, session.slot_id, session.label
            );
            (
                Some(session.ram_seed_dir),
                Some(presence),
                Some(slot_label),
                Some(ram_seed_path),
            )
        } else {
            let sdir = if spec.ephemeral {
                None
            } else {
                spec.seed_dir.clone()
            };
            (None, None, None, sdir)
        };

    let dns_domain = match &spec.dns_domain {
        Some(raw) => sanitize_dns_domain(raw)?,
        None => settings.tunnel().default_split_dns_domain().to_string(),
    };

    let mut cfg = VpnConfig::new(&active_state_dir, spec.listen_addr);
    cfg.seed_dir = effective_seed_dir;
    cfg.node_name = spec.node_name.clone();
    cfg.use_default_relays = spec.use_default_relays;
    cfg.relay_only = spec.relay_only;
    cfg.community_relays_enabled = spec.community_relays_enabled;
    cfg.exit_server = spec.exit_server;
    cfg.settings = VpnSettings::default();
    cfg.address_space_override = spec.address_space_override.clone();

    let cleanup_dirs = |eph_opt: &mut Option<EphemeralStateDir>,
                        hk_opt: &mut Option<EphemeralStateDir>| {
        if let Some(mut eph) = eph_opt.take() {
            eph.cleanup();
        }
        if let Some(mut hk) = hk_opt.take() {
            hk.cleanup();
        }
    };

    let engine = match VpnEngine::new(cfg) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
            return Err(format!(
                "failed to create VpnEngine for '{}': {err}",
                spec.interface
            ));
        }
    };
    let _ = engine.set_split_dns(spec.split_dns);
    let _ = engine.set_cgnat_ipv4(spec.cgnat_ipv4);
    if spec.paired_only
        && let Err(err) = engine.set_inbound_pairing_allowed(false)
    {
        cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
        return Err(format!(
            "failed to apply --paired-only on '{}': {err}",
            spec.interface
        ));
    }
    if !spec.exit_server
        && let Some(ref exit_id) = spec.exit_node_id
        && let Err(err) = engine.set_exit_node(Some(exit_id))
    {
        cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
        return Err(format!(
            "failed to activate --exit-node '{exit_id}' on '{}': {err}",
            spec.interface
        ));
    }

    let tun_dev = match TunDevice::open(&spec.interface) {
        Ok(d) => d,
        Err(err) => {
            cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
            return Err(format!(
                "failed to open /dev/net/tun '{}': {err}",
                spec.interface
            ));
        }
    };
    let actual_iface = tun_dev.name().to_string();
    let ifindex = tun_dev.ifindex();
    let (reader, writer, stopping) = match tun_dev.into_parts() {
        Ok(parts) => parts,
        Err(err) => {
            cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
            return Err(format!(
                "failed to initialize async TUN '{actual_iface}': {err}"
            ));
        }
    };

    let cb: InboundCallback = Arc::new(move |packet: &[u8], _af: u8| {
        writer.write_packet(packet);
    });
    engine.set_inbound_callback(Some(cb));

    if let Err(err) = engine.start_async().await {
        engine.set_inbound_callback(None);
        cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
        return Err(format!(
            "failed to start VpnEngine on '{actual_iface}': {err}"
        ));
    }

    let snap = match engine.route_snapshot() {
        Ok(s) => s,
        Err(err) => {
            engine.set_inbound_callback(None);
            let _ = engine.stop_async().await;
            cleanup_dirs(&mut ephemeral_dir, &mut hwkey_ram_seed_dir);
            return Err(format!(
                "failed to read RouteSnapshot on '{actual_iface}': {err}"
            ));
        }
    };

    let initial_plan = build_route_plan(&snap, Some(&dns_domain), settings);
    let mut own_set = existing_ifindexes.clone();
    own_set.insert(ifindex);

    let tunnel = Arc::new(ManagedTunnel {
        spec,
        interface: actual_iface.clone(),
        ifindex,
        active_state_dir,
        dns_domain,
        engine,
        stopping: Arc::clone(&stopping),
        applied: Mutex::new(AppliedKernelState::default()),
        reader_task: Mutex::new(None),
        exit_nat: Mutex::new(None),
        ephemeral_dir: Mutex::new(ephemeral_dir),
        hwkey_ram_seed_dir: Mutex::new(hwkey_ram_seed_dir),
        hwkey_presence: Mutex::new(hwkey_presence),
        hwkey_slot_label,
    });

    if let Err(err) = netlink.set_link_up_and_mtu(ifindex, initial_plan.mtu_bytes) {
        teardown_single_tunnel(&tunnel, netlink, settings).await;
        return Err(format!(
            "failed to bring TUN '{actual_iface}' UP (MTU {}): {err}",
            initial_plan.mtu_bytes
        ));
    }

    {
        let mut state = tunnel.applied.lock().await;
        if let Err(err) = apply_plan_to_kernel(
            &tunnel,
            &mut state,
            initial_plan,
            netlink,
            &own_set,
            settings,
        )
        .await
        {
            drop(state);
            teardown_single_tunnel(&tunnel, netlink, settings).await;
            return Err(err);
        }
    }

    if tunnel.spec.exit_server {
        let wan_iface = match tunnel.spec.exit_wan_interface.clone() {
            Some(wan) => wan,
            None => match detect_wan_interface(netlink, &own_set, &actual_iface) {
                Ok(wan) => wan,
                Err(err) => {
                    teardown_single_tunnel(&tunnel, netlink, settings).await;
                    return Err(err);
                }
            },
        };
        let nat_spec = ExitNatSpec {
            tun_iface: actual_iface.clone(),
            wan_iface,
            overlay_v6_cidr: snap.overlay_ipv6_prefix,
            overlay_v4_cidr: snap
                .cgnat_ipv4_enabled
                .then_some(snap.cgnat_ipv4_prefix)
                .flatten(),
        };
        match ExitNatHandle::activate(&nat_spec, settings).await {
            Ok(handle) => {
                *tunnel.exit_nat.lock().await = Some(handle);
            }
            Err(err) => {
                teardown_single_tunnel(&tunnel, netlink, settings).await;
                return Err(format!(
                    "failed to activate exit-server OS NAT/forwarding on '{actual_iface}': {err}"
                ));
            }
        }
    }

    let pkt_buf_len = settings.tunnel().tun_packet_buf_len();
    let reader_engine = Arc::clone(&tunnel.engine);
    let reader_iface = actual_iface.clone();
    let reader_handle = tokio::spawn(async move {
        run_outbound_tun_loop(reader, reader_engine, reader_iface, pkt_buf_len).await;
    });
    *tunnel.reader_task.lock().await = Some(reader_handle);

    let conflicts = if snap.detected_conflicts.is_empty() {
        "none".to_string()
    } else {
        snap.detected_conflicts.join("; ")
    };
    info!(
        "ncmesh Linux TUN online: iface={actual_iface} ifindex={ifindex} ipv6={} v6Prefix={} v4Prefix={} exitServer={} ephemeral={} probeSource={} conflicts={} mtu={}",
        snap.local_overlay_ipv6,
        snap.overlay_ipv6_prefix,
        snap.cgnat_ipv4_prefix
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unavailable".to_string()),
        tunnel.spec.exit_server,
        tunnel.spec.ephemeral,
        snap.probe_source_summary,
        conflicts,
        snap.mtu
    );

    Ok(tunnel)
}

fn detect_wan_interface(
    netlink: &NetlinkClient,
    own_ifindexes: &HashSet<u32>,
    tun_iface: &str,
) -> Result<String, String> {
    let gws = netlink
        .query_default_gateways(own_ifindexes)
        .map_err(|err| format!("failed to query default gateway for exit-server WAN: {err}"))?;
    let oif = gws
        .v4
        .map(|g| g.oif)
        .or_else(|| gws.v6.map(|g| g.oif))
        .ok_or_else(|| {
            "could not auto-detect WAN egress interface (no default route found; pass --exit-wan-iface <iface>)"
                .to_string()
        })?;
    let wan = lookup_ifname(oif).ok_or_else(|| {
        format!(
            "failed to resolve WAN interface name for ifindex {oif}; pass --exit-wan-iface <iface>"
        )
    })?;
    if wan == tun_iface {
        return Err(format!(
            "auto-detected default route points to TUN '{tun_iface}'; pass --exit-wan-iface <iface>"
        ));
    }
    Ok(wan)
}

async fn run_outbound_tun_loop(
    reader: TunReader,
    engine: Arc<VpnEngine>,
    iface: String,
    buf_len: usize,
) {
    let mut buf = vec![0u8; buf_len];
    loop {
        match reader.read_packet(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                // Drop-at-edge backpressure inside vpn-core; never block outbound reads.
                let _ = engine.inject_outbound_packet(&buf[..n]);
            }
            Err(err) => {
                warn!("TUN read error on {iface}: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
    }
}

async fn apply_plan_to_kernel(
    tunnel: &ManagedTunnel,
    state: &mut AppliedKernelState,
    desired: LinuxRoutePlan,
    netlink: &NetlinkClient,
    own_ifindexes: &HashSet<u32>,
    settings: &LinuxVpnSettings,
) -> Result<(), String> {
    let ifindex = tunnel.ifindex;
    let bypass_metric = settings.tunnel().underlay_bypass_metric();

    // 1. Ensure IPv6 and IPv4 interface addresses are present before installing device routes.
    let want_v6 = (desired.local_ipv6, desired.local_ipv6_prefix_len);
    if state.applied_v6_addr != Some(want_v6) {
        if let Some((old_ip, old_len)) = state.applied_v6_addr {
            let _ = netlink.del_addr(ifindex, IpAddr::V6(old_ip), old_len);
        }
        netlink
            .replace_addr(ifindex, IpAddr::V6(want_v6.0), want_v6.1)
            .map_err(|err| {
                format!(
                    "failed to assign IPv6 {}/{} on {}: {err}",
                    want_v6.0, want_v6.1, tunnel.interface
                )
            })?;
        state.applied_v6_addr = Some(want_v6);
    }

    if state.applied_v4_addr != desired.local_ipv4 {
        if let Some((old_ip, old_len)) = state.applied_v4_addr.take() {
            let _ = netlink.del_addr(ifindex, IpAddr::V4(old_ip), old_len);
        }
        if let Some((new_ip, new_len)) = desired.local_ipv4 {
            netlink
                .replace_addr(ifindex, IpAddr::V4(new_ip), new_len)
                .map_err(|err| {
                    format!(
                        "failed to assign IPv4 {new_ip}/{new_len} on {}: {err}",
                        tunnel.interface
                    )
                })?;
            state.applied_v4_addr = Some((new_ip, new_len));
        }
    }

    let delta = RouteDelta::diff(state.plan.as_ref(), &desired, settings);

    // 2. If Exit Node is active, resolve physical default gateways and install underlay bypass
    //    routes BEFORE adding /1 split-default routes so underlay sockets never loop.
    let gateways = if desired.exit_active {
        netlink
            .query_default_gateways(own_ifindexes)
            .unwrap_or_else(|err| {
                warn!("failed to query underlay default gateways: {err}");
                DefaultGateways::default()
            })
    } else {
        DefaultGateways::default()
    };

    let mut desired_v4_bypasses: Vec<(Ipv4Cidr, Option<Ipv4Addr>, u32)> = Vec::new();
    let mut desired_v6_bypasses: Vec<(Ipv6Cidr, Option<Ipv6Addr>, u32)> = Vec::new();
    if desired.exit_active {
        if let Some(gw4) = gateways.v4 {
            for &cidr in &desired.bypass_v4_routes {
                desired_v4_bypasses.push((cidr, gw4.gateway, gw4.oif));
            }
        }
        if let Some(gw6) = gateways.v6 {
            for &cidr in &desired.bypass_v6_routes {
                desired_v6_bypasses.push((cidr, gw6.gateway, gw6.oif));
            }
        }
    }

    for &(cidr, gw, oif) in &desired_v4_bypasses {
        if !state.applied_v4_bypasses.contains(&(cidr, gw, oif))
            && let Err(err) = netlink.replace_gateway_route(
                IpAddr::V4(cidr.network),
                cidr.prefix_len,
                gw.map(IpAddr::V4),
                oif,
                bypass_metric,
            )
        {
            debug!("failed to install IPv4 bypass {cidr} via oif={oif}: {err}");
        }
    }
    for &(cidr, gw, oif) in &desired_v6_bypasses {
        if !state.applied_v6_bypasses.contains(&(cidr, gw, oif))
            && let Err(err) = netlink.replace_gateway_route(
                IpAddr::V6(cidr.network),
                cidr.prefix_len,
                gw.map(IpAddr::V6),
                oif,
                bypass_metric,
            )
        {
            debug!("failed to install IPv6 bypass {cidr} via oif={oif}: {err}");
        }
    }

    // 3. Apply overlay and Exit Node device route deltas.
    for &(cidr, metric) in &delta.v6_dev_add {
        netlink
            .replace_device_route(ifindex, IpAddr::V6(cidr.network), cidr.prefix_len, metric)
            .map_err(|err| {
                format!(
                    "failed to add IPv6 route {cidr} on {}: {err}",
                    tunnel.interface
                )
            })?;
    }
    for &(cidr, metric) in &delta.v4_dev_add {
        netlink
            .replace_device_route(ifindex, IpAddr::V4(cidr.network), cidr.prefix_len, metric)
            .map_err(|err| {
                format!(
                    "failed to add IPv4 route {cidr} on {}: {err}",
                    tunnel.interface
                )
            })?;
    }
    for &(cidr, metric) in &delta.v6_dev_del {
        let _ =
            netlink.del_device_route(ifindex, IpAddr::V6(cidr.network), cidr.prefix_len, metric);
    }
    for &(cidr, metric) in &delta.v4_dev_del {
        let _ =
            netlink.del_device_route(ifindex, IpAddr::V4(cidr.network), cidr.prefix_len, metric);
    }

    // 4. Remove stale underlay bypass routes (after Exit Node /1 routes were deleted if turning off).
    for &(cidr, gw, oif) in &state.applied_v4_bypasses {
        if !desired_v4_bypasses.contains(&(cidr, gw, oif)) {
            let _ = netlink.del_gateway_route(
                IpAddr::V4(cidr.network),
                cidr.prefix_len,
                gw.map(IpAddr::V4),
                oif,
                bypass_metric,
            );
        }
    }
    for &(cidr, gw, oif) in &state.applied_v6_bypasses {
        if !desired_v6_bypasses.contains(&(cidr, gw, oif)) {
            let _ = netlink.del_gateway_route(
                IpAddr::V6(cidr.network),
                cidr.prefix_len,
                gw.map(IpAddr::V6),
                oif,
                bypass_metric,
            );
        }
    }
    state.applied_v4_bypasses = desired_v4_bypasses;
    state.applied_v6_bypasses = desired_v6_bypasses;

    // 5. Update per-interface systemd-resolved split DNS if changed.
    let dns_changed = state.plan.as_ref().map(|p| &p.dns) != Some(&desired.dns);
    if tunnel.spec.manage_dns && dns_changed {
        let _ = apply_split_dns(&tunnel.interface, desired.dns.as_ref(), settings).await;
    }

    state.plan = Some(desired);
    Ok(())
}

async fn teardown_single_tunnel(
    tunnel: &ManagedTunnel,
    netlink: &NetlinkClient,
    settings: &LinuxVpnSettings,
) {
    tunnel.stopping.store(true, Ordering::Release);
    tunnel.engine.set_inbound_callback(None);

    if let Some(handle) = tunnel.reader_task.lock().await.take() {
        handle.abort();
        let _ = handle.await;
    }

    if let Some(mut nat) = tunnel.exit_nat.lock().await.take() {
        nat.teardown().await;
    }

    {
        let mut state = tunnel.applied.lock().await;
        if tunnel.spec.manage_dns {
            let _ = revert_split_dns(&tunnel.interface, settings).await;
        }
        let overlay_metric = settings.tunnel().overlay_route_metric();
        let exit_metric = settings.tunnel().exit_route_metric();
        let bypass_metric = settings.tunnel().underlay_bypass_metric();

        if let Some(plan) = state.plan.take() {
            for cidr in plan.exit_v6_routes {
                let _ = netlink.del_device_route(
                    tunnel.ifindex,
                    IpAddr::V6(cidr.network),
                    cidr.prefix_len,
                    exit_metric,
                );
            }
            for cidr in plan.exit_v4_routes {
                let _ = netlink.del_device_route(
                    tunnel.ifindex,
                    IpAddr::V4(cidr.network),
                    cidr.prefix_len,
                    exit_metric,
                );
            }
            for cidr in plan.overlay_v6_routes {
                let _ = netlink.del_device_route(
                    tunnel.ifindex,
                    IpAddr::V6(cidr.network),
                    cidr.prefix_len,
                    overlay_metric,
                );
            }
            for cidr in plan.overlay_v4_routes {
                let _ = netlink.del_device_route(
                    tunnel.ifindex,
                    IpAddr::V4(cidr.network),
                    cidr.prefix_len,
                    overlay_metric,
                );
            }
        }
        for (cidr, gw, oif) in state.applied_v4_bypasses.drain(..) {
            let _ = netlink.del_gateway_route(
                IpAddr::V4(cidr.network),
                cidr.prefix_len,
                gw.map(IpAddr::V4),
                oif,
                bypass_metric,
            );
        }
        for (cidr, gw, oif) in state.applied_v6_bypasses.drain(..) {
            let _ = netlink.del_gateway_route(
                IpAddr::V6(cidr.network),
                cidr.prefix_len,
                gw.map(IpAddr::V6),
                oif,
                bypass_metric,
            );
        }
    }

    let _ = tunnel.engine.stop_async().await;
    if let Some(mut eph) = tunnel.ephemeral_dir.lock().await.take() {
        eph.cleanup();
    }
    if let Some(mut hk_ram) = tunnel.hwkey_ram_seed_dir.lock().await.take() {
        hk_ram.cleanup();
    }
    info!("ncmesh Linux TUN stopped: iface={}", tunnel.interface);
}

async fn run_supervisor(mgr: Arc<DaemonManager>, mut shutdown_rx: watch::Receiver<bool>) {
    let sync_interval = mgr.settings.timers().route_sync_interval();
    let debounce = mgr.settings.timers().path_change_debounce();
    let backoff = mgr.settings.timers().netlink_monitor_backoff();
    let has_hwkey = mgr.tunnels.iter().any(|t| t.hwkey_slot_label.is_some());
    let hk_poll_interval = mgr.settings.hwkey().presence_poll_interval();

    let mut monitor = match NetlinkPathMonitor::open(&mgr.settings) {
        Ok(m) => Some(m),
        Err(err) => {
            warn!("Netlink path monitor unavailable ({err}); relying on periodic route sync");
            None
        }
    };
    let mut sync_tick = tokio::time::interval(sync_interval);
    sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut hk_tick = tokio::time::interval(hk_poll_interval);
    hk_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume immediate tick so the first presence check happens after one interval.
    hk_tick.tick().await;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = async {
                if has_hwkey {
                    hk_tick.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let driver = Arc::clone(&mgr.hwkey_driver);
                let settings_clone = mgr.settings.clone();
                let attached = tokio::task::spawn_blocking(move || {
                    driver.detect_attached(&settings_clone)
                })
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();

                if mgr.apply_hwkey_presence(&attached).await {
                    break;
                }
            }
            _ = sync_tick.tick() => {
                for tunnel in &mgr.tunnels {
                    if tunnel.stopping.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Err(err) = mgr.sync_tunnel_routes(tunnel, false).await {
                        debug!("periodic route sync on {} failed: {err}", tunnel.interface);
                    }
                }
            }
            res = async {
                if let Some(m) = monitor.as_mut() {
                    m.wait_external_change(&mgr.own_ifindexes).await
                } else {
                    std::future::pending().await
                }
            } => {
                match res {
                    Ok(()) => {
                        tokio::time::sleep(debounce).await;
                        mgr.handle_underlay_change().await;
                    }
                    Err(err) => {
                        warn!("Netlink path monitor error ({err}); restarting after backoff");
                        let _ = monitor.take();
                        tokio::time::sleep(backoff).await;
                        monitor = NetlinkPathMonitor::open(&mgr.settings).ok();
                    }
                }
            }
        }
    }
}

fn ensure_state_dir(dir: &PathBuf, settings: &LinuxVpnSettings) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|err| format!("failed to create state dir '{}': {err}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(settings.ipc().state_dir_mode());
        std::fs::set_permissions(dir, perms)
            .map_err(|err| format!("failed to chmod state dir '{}': {err}", dir.display()))?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::hwkey::{AttachedHardwareKey, HardwareKeyMode};

    // Supply a stopped engine and no kernel state, so teardown requires no TUN or privileges.
    #[tokio::test]
    async fn detached_tunnel_rejects_commands_and_remembers_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let settings = LinuxVpnSettings::default();
        let mut spec = TunnelSpec::new("ncm0", dir.path().to_path_buf());
        spec.manage_dns = false;
        spec.hwkey = true;
        let engine = VpnEngine::new(VpnConfig::new(dir.path(), spec.listen_addr)).unwrap();
        let guard = HardwareKeyPresenceState {
            slot_id: "key-1".into(),
            label: "primary".into(),
            mode: HardwareKeyMode::Fido2HmacSecret,
            attached_key: AttachedHardwareKey {
                usb_devpath: "1-1".into(),
                vendor_id: "1050".into(),
                product_id: "0406".into(),
                serial: None,
                product: None,
                fido2_device: None,
            },
            consecutive_misses: 0,
            locked: false,
        };
        let tunnel = Arc::new(ManagedTunnel {
            interface: spec.interface.clone(),
            active_state_dir: spec.state_dir.clone(),
            spec,
            ifindex: 0,
            dns_domain: settings.tunnel().default_split_dns_domain().into(),
            engine: Arc::new(engine),
            stopping: Arc::default(),
            applied: Mutex::default(),
            reader_task: Mutex::default(),
            exit_nat: Mutex::default(),
            ephemeral_dir: Mutex::default(),
            hwkey_ram_seed_dir: Mutex::default(),
            hwkey_slot_label: Some(guard.label.clone()),
            hwkey_presence: Mutex::new(Some(guard)),
        });
        let mgr = DaemonManager {
            tunnels: vec![tunnel.clone()],
            own_ifindexes: HashSet::new(),
            netlink: Arc::new(NetlinkClient::open(settings.clone()).unwrap()),
            settings,
            hwkey_driver: Arc::new(LinuxHardwareKeyDriver),
            shutdown_tx: watch::channel(false).0,
            hwkey_detached_tx: watch::channel(false).0,
            supervisor_task: Mutex::default(),
            is_shutdown: AtomicBool::new(false),
        };
        for _ in 1..mgr.settings.hwkey().presence_miss_threshold() {
            assert!(!mgr.apply_hwkey_presence(&[]).await);
        }
        assert!(mgr.apply_hwkey_presence(&[]).await);
        assert!(tunnel.stopping.load(Ordering::Acquire));
        let req = IpcRequest::parse(r#"{"action":"set_inbound_pairing_allowed","allowed":false}"#)
            .unwrap();
        let reply = mgr.handle_ipc(req).await;
        assert!(reply.contains(r#""ok":false"#), "{reply}");
        let info = IpcRequest::parse(r#"{"action":"get_tunnel_info"}"#).unwrap();
        assert!(mgr.handle_ipc(info).await.contains(r#""ok":true"#));
        assert!(*mgr.subscribe_hwkey_detach().borrow());
        assert_eq!(
            mgr.sync_tunnel_routes(&tunnel, true).await.unwrap_err(),
            "Tunnel is stopped"
        );
        mgr.handle_underlay_change().await;
        assert!(tunnel.applied.lock().await.plan.is_none());
    }
}
