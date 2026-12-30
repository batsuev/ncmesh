//! Windows VPN daemon manager coordinating a multi-identity `ncmesh_vpn_core::VpnHub`
//! over a single Wintun L3 adapter, Win32 IP Helper routing/addresses, NRPT Split DNS,
//! live route-change monitoring, and JSON Named Pipe IPC.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use log::{debug, info, warn};
use ncmesh_vpn_core::{
    InboundCallback, Ipv4Cidr, Ipv6Cidr, MultiIdentityHub, VpnConfig, VpnSettings,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::dns::{apply_split_dns, revert_split_dns};
use crate::dpapi::{DpapiSeedVault, PreparedServiceSeed, SeedCustodyPosture};
use crate::ipc::{
    IpcRequest, TunnelSummary, encode_dns_bindings_list, encode_error, encode_ok,
    encode_tunnel_list,
};
use crate::iphelper::{
    RouteChangeMonitor, add_route_v4, add_route_v6, add_unicast_ipv4, add_unicast_ipv6,
    delete_route_v4, delete_route_v6, delete_unicast_ipv4, delete_unicast_ipv6,
    detect_default_gateways, set_interface_mtu,
};
use crate::route_plan::{
    DefaultGateways, WindowsRoutePlan, build_route_plan, diff_route_plans, sanitize_dns_domain,
    validate_adapter_name,
};
use crate::settings::WindowsVpnSettings;
use crate::wintun::{WintunAdapter, WintunLib, WintunSession};

/// Launch configuration for the Windows VPN daemon (`ncmesh-vpnd-win`).
#[derive(Debug, Clone)]
pub struct WindowsTunnelSpec {
    pub adapter_name: String,
    pub state_dir: PathBuf,
    pub seed_dir: Option<PathBuf>,
    pub node_name: Option<String>,
    pub listen_addr: SocketAddr,
    pub wintun_dll: PathBuf,
    pub use_default_relays: bool,
    pub relay_only: bool,
    pub community_relays_enabled: bool,
    pub split_dns: bool,
    pub cgnat_ipv4: bool,
    pub paired_only: bool,
    pub exit_node_id: Option<String>,
    pub dns_domain: Option<String>,
    pub manage_dns: bool,
}

impl WindowsTunnelSpec {
    pub fn new(adapter_name: impl Into<String>, state_dir: impl Into<PathBuf>) -> Self {
        let defaults = WindowsVpnSettings::default();
        Self {
            adapter_name: adapter_name.into(),
            state_dir: state_dir.into(),
            seed_dir: None,
            node_name: None,
            listen_addr: "[::]:0".parse().expect("valid dual-stack listen addr"),
            wintun_dll: PathBuf::from(defaults.tunnel().default_wintun_dll()),
            use_default_relays: true,
            relay_only: false,
            community_relays_enabled: false,
            split_dns: true,
            cgnat_ipv4: true,
            paired_only: false,
            exit_node_id: None,
            dns_domain: None,
            manage_dns: true,
        }
    }
}

#[derive(Debug, Default)]
struct AppliedWindowsState {
    plan: Option<WindowsRoutePlan>,
    gateways: DefaultGateways,
    applied_v4_bypasses: Vec<(Ipv4Cidr, Ipv4Addr, u64)>,
    applied_v6_bypasses: Vec<(Ipv6Cidr, Ipv6Addr, u64)>,
    dns_applied: bool,
}

/// Manages one Wintun adapter + multi-identity `VpnHub` and dispatches Named Pipe IPC actions.
pub struct WindowsDaemonManager {
    spec: WindowsTunnelSpec,
    adapter_name: String,
    dns_domain: String,
    interface_luid: u64,
    hub: Arc<MultiIdentityHub>,
    _adapter: Option<Arc<WintunAdapter>>,
    session: Option<Arc<WintunSession>>,
    _route_monitor: Option<RouteChangeMonitor>,
    applied: Mutex<AppliedWindowsState>,
    settings: WindowsVpnSettings,
    seed_vault: DpapiSeedVault,
    prepared_seed: Mutex<Option<PreparedServiceSeed>>,
    seed_custody_label: Mutex<String>,
    shutdown_tx: watch::Sender<bool>,
    reader_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    supervisor_task: Mutex<Option<JoinHandle<()>>>,
    is_shutdown: AtomicBool,
}

impl WindowsDaemonManager {
    /// Starts the full Windows kernel tunnel (Wintun adapter + `VpnHub` + IP Helper routes +
    /// NRPT split DNS + `NotifyRouteChange2` monitor).
    pub async fn start(
        spec: WindowsTunnelSpec,
        settings: WindowsVpnSettings,
        wake_rx: Option<mpsc::Receiver<()>>,
    ) -> Result<Arc<Self>, String> {
        validate_adapter_name(&spec.adapter_name, &settings)?;
        let dns_domain = match &spec.dns_domain {
            Some(raw) => sanitize_dns_domain(raw, &settings)?,
            None => settings.dns().default_domain().to_string(),
        };

        std::fs::create_dir_all(&spec.state_dir).map_err(|err| {
            format!(
                "failed to create state dir '{}': {err}",
                spec.state_dir.display()
            )
        })?;

        let wintun = WintunLib::load(&spec.wintun_dll)?;
        let adapter =
            Arc::new(wintun.open_or_create_adapter(
                &spec.adapter_name,
                settings.tunnel().default_tunnel_type(),
            )?);
        let interface_luid = adapter.luid();
        info!(
            "Wintun adapter '{}' ready (luid=0x{interface_luid:016x}, driver=0x{:x})",
            adapter.name(),
            wintun.running_driver_version()
        );

        set_interface_mtu(
            interface_luid,
            settings.tunnel().mtu(),
            settings.tunnel().overlay_route_metric(),
        )?;

        let session = adapter.start_session(settings.tunnel().wintun_ring_capacity())?;
        let seed_vault = DpapiSeedVault::new(settings.clone());
        let (effective_spec, prepared_opt, initial_posture) =
            Self::prepare_spec_seed(&spec, &seed_vault);
        let hub = Arc::new(Self::build_hub(&effective_spec)?);

        // Wire inbound L3 packets from VpnHub -> Wintun ring buffer.
        let session_tx = Arc::clone(&session);
        let inbound_cb: InboundCallback = Arc::new(move |packet: &[u8], _af: u8| {
            if let Err(err) = session_tx.send_packet(packet) {
                debug!("Wintun send dropped frame ({} B): {err}", packet.len());
            }
        });
        hub.set_inbound_callback(Some(inbound_cb));
        hub.start_async()
            .await
            .map_err(|err| format!("failed to start VpnHub: {err}"))?;

        let custody_posture = match &prepared_opt {
            Some(prep) if prep.managed_transient_dir => {
                seed_vault.seal_master_seed_from_runtime(&spec.state_dir, &prep.seed_dir)
            }
            _ => initial_posture,
        };
        let custody_label = custody_posture.display_label();
        info!("Windows VPN master seed custody: {custody_label}");

        let (route_monitor, route_rx) = match RouteChangeMonitor::start() {
            Ok((mon, rx)) => (Some(mon), Some(rx)),
            Err(err) => {
                warn!("NotifyRouteChange2 unavailable (falling back to periodic sync): {err}");
                (None, None)
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Spawn dedicated blocking reader thread draining Wintun -> VpnHub.
        let reader_session = Arc::clone(&session);
        let reader_hub = Arc::clone(&hub);
        let poll_ms = settings.tunnel().wintun_stop_poll_ms();
        let adapter_label = spec.adapter_name.clone();
        let reader_thread = std::thread::Builder::new()
            .name(format!("ncmesh-wintun-rx-{adapter_label}"))
            .spawn(move || {
                loop {
                    match reader_session.receive_blocking(poll_ms) {
                        Ok(Some(packet)) => {
                            let _ = reader_hub.inject_outbound_packet(&packet);
                        }
                        Ok(None) => break,
                        Err(err) => {
                            warn!("Wintun reader exiting on '{adapter_label}': {err}");
                            break;
                        }
                    }
                }
            })
            .map_err(|err| format!("failed to spawn Wintun reader thread: {err}"))?;

        let manager = Arc::new(Self {
            adapter_name: spec.adapter_name.clone(),
            spec,
            dns_domain,
            interface_luid,
            hub,
            _adapter: Some(adapter),
            session: Some(session),
            _route_monitor: route_monitor,
            applied: Mutex::new(AppliedWindowsState::default()),
            settings,
            seed_vault,
            prepared_seed: Mutex::new(prepared_opt),
            seed_custody_label: Mutex::new(custody_label),
            shutdown_tx,
            reader_thread: Mutex::new(Some(reader_thread)),
            supervisor_task: Mutex::new(None),
            is_shutdown: AtomicBool::new(false),
        });

        // Initial kernel route/address/NRPT reconciliation.
        manager.reconcile_kernel_state().await?;

        // Background supervisor: periodic route/DNS reconciliation + live NotifyRouteChange2 + wake.
        let sup_mgr = Arc::clone(&manager);
        let sup_task = tokio::spawn(async move {
            sup_mgr.run_supervisor(shutdown_rx, route_rx, wake_rx).await;
        });
        *manager.supervisor_task.lock().await = Some(sup_task);

        Ok(manager)
    }

    /// Creates an in-process manager backed by a real `VpnHub` without opening a Wintun adapter.
    /// Used by cross-platform IPC and multi-identity hub tests on Linux/macOS/Windows.
    pub async fn start_headless_for_test(
        spec: WindowsTunnelSpec,
        settings: WindowsVpnSettings,
    ) -> Result<Arc<Self>, String> {
        validate_adapter_name(&spec.adapter_name, &settings)?;
        let dns_domain = match &spec.dns_domain {
            Some(raw) => sanitize_dns_domain(raw, &settings)?,
            None => settings.dns().default_domain().to_string(),
        };
        std::fs::create_dir_all(&spec.state_dir)
            .map_err(|err| format!("failed to create state dir: {err}"))?;
        let seed_vault = DpapiSeedVault::new(settings.clone());
        let (effective_spec, prepared_opt, initial_posture) =
            Self::prepare_spec_seed(&spec, &seed_vault);
        let hub = Arc::new(Self::build_hub(&effective_spec)?);
        hub.start_async()
            .await
            .map_err(|err| format!("failed to start headless VpnHub: {err}"))?;
        let custody_posture = match &prepared_opt {
            Some(prep) if prep.managed_transient_dir => {
                seed_vault.seal_master_seed_from_runtime(&spec.state_dir, &prep.seed_dir)
            }
            _ => initial_posture,
        };

        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(Self {
            adapter_name: spec.adapter_name.clone(),
            spec,
            dns_domain,
            interface_luid: 0,
            hub,
            _adapter: None,
            session: None,
            _route_monitor: None,
            applied: Mutex::new(AppliedWindowsState::default()),
            settings,
            seed_vault,
            prepared_seed: Mutex::new(prepared_opt),
            seed_custody_label: Mutex::new(custody_posture.display_label()),
            shutdown_tx,
            reader_thread: Mutex::new(None),
            supervisor_task: Mutex::new(None),
            is_shutdown: AtomicBool::new(false),
        }))
    }

    fn prepare_spec_seed(
        spec: &WindowsTunnelSpec,
        seed_vault: &DpapiSeedVault,
    ) -> (
        WindowsTunnelSpec,
        Option<PreparedServiceSeed>,
        SeedCustodyPosture,
    ) {
        if spec.seed_dir.is_some() {
            return (spec.clone(), None, SeedCustodyPosture::ExternalSeedDir);
        }
        let prepared = seed_vault.prepare_runtime_seed_dir(&spec.state_dir);
        let posture = prepared.posture.clone();
        let mut effective = spec.clone();
        effective.seed_dir = Some(prepared.seed_dir.clone());
        (effective, Some(prepared), posture)
    }

    fn build_hub(spec: &WindowsTunnelSpec) -> Result<MultiIdentityHub, String> {
        let mut cfg = VpnConfig::new(&spec.state_dir, spec.listen_addr);
        cfg.seed_dir = spec.seed_dir.clone();
        cfg.node_name = spec.node_name.clone();
        cfg.use_default_relays = spec.use_default_relays;
        cfg.relay_only = spec.relay_only;
        cfg.community_relays_enabled = spec.community_relays_enabled;
        cfg.settings = VpnSettings::default();
        let hub = MultiIdentityHub::new(cfg)
            .map_err(|err| format!("MultiIdentityHub::new failed: {err}"))?;
        let _ = hub.set_split_dns_for("default", spec.split_dns);
        let _ = hub.set_cgnat_ipv4_for("default", spec.cgnat_ipv4);
        if spec.paired_only {
            let _ = hub.set_inbound_pairing_allowed_for("default", false);
        }
        if let Some(ref exit_id) = spec.exit_node_id {
            hub.set_exit_node_for("default", Some(exit_id))
                .map_err(|err| format!("failed to apply initial exit node '{exit_id}': {err}"))?;
        }
        Ok(hub)
    }

    async fn run_supervisor(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
        mut route_rx: Option<mpsc::Receiver<()>>,
        mut wake_rx: Option<mpsc::Receiver<()>>,
    ) {
        let mut ticker = tokio::time::interval(self.settings.timing().route_sync_interval());
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if let Err(err) = self.reconcile_kernel_state().await {
                        debug!("periodic kernel route reconcile skipped/failed: {err}");
                    }
                }
                Some(()) = async {
                    match route_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    tokio::time::sleep(self.settings.timing().wake_debounce_interval()).await;
                    let _ = self.hub.notify_wake_async().await;
                    let _ = self.reconcile_kernel_state().await;
                }
                Some(()) = async {
                    match wake_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    info!("Windows power resume received; waking mesh sessions");
                    let _ = self.hub.notify_wake_async().await;
                    let _ = self.reconcile_kernel_state().await;
                }
            }
        }
    }

    /// Reconciles Wintun unicast addresses, overlay routes, underlay bypass routes,
    /// Exit Node `/1` routes, and NRPT Split DNS with the live `VpnHub` snapshot.
    pub async fn reconcile_kernel_state(&self) -> Result<(), String> {
        if self.interface_luid == 0 {
            return Ok(());
        }

        let snap = self.hub.identities_snapshot();
        let active_v6: Vec<Ipv6Addr> = snap
            .active_local_ipv6_addrs
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let active_v4: Vec<Ipv4Addr> = snap
            .active_local_ipv4_addrs
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let underlay: Vec<IpAddr> = snap
            .all_underlay_excluded_ips
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();

        let default_rec = snap.identities.iter().find(|i| i.id == "default");
        let exit_active = default_rec.and_then(|r| r.exit_node_id.as_ref()).is_some();
        let split_dns = default_rec.map(|r| r.split_dns_enabled).unwrap_or(true);
        let cgnat_v4 = !active_v4.is_empty();

        let desired = build_route_plan(
            self.hub.address_space(),
            &active_v6,
            &active_v4,
            &underlay,
            exit_active,
            split_dns,
            cgnat_v4,
            &self.settings,
        );

        let mut own_luids = HashSet::new();
        own_luids.insert(self.interface_luid);
        let gateways = detect_default_gateways(&own_luids);

        let mut applied = self.applied.lock().await;
        let gateways_changed = applied.gateways != gateways;
        let delta = diff_route_plans(applied.plan.as_ref(), &desired);

        // 1. Add new local unicast addresses before adding routes.
        for &(ip6, plen) in &delta.add_v6_addrs {
            add_unicast_ipv6(self.interface_luid, ip6, plen)?;
        }
        for &(ip4, plen) in &delta.add_v4_addrs {
            add_unicast_ipv4(self.interface_luid, ip4, plen)?;
        }

        // 2. Overlay routes.
        let overlay_metric = self.settings.tunnel().overlay_route_metric();
        for &cidr in &delta.add_overlay_v6 {
            add_route_v6(self.interface_luid, cidr, None, overlay_metric)?;
        }
        for &cidr in &delta.add_overlay_v4 {
            add_route_v4(self.interface_luid, cidr, None, overlay_metric)?;
        }

        // 3. Anti-loop invariant: remove Exit Node `/1` routes BEFORE removing old bypasses.
        for &cidr in &delta.remove_exit_v4 {
            delete_route_v4(self.interface_luid, cidr, None);
        }
        for &cidr in &delta.remove_exit_v6 {
            delete_route_v6(self.interface_luid, cidr, None);
        }

        // 4. Reconcile underlay bypass `/32` & `/128` host routes via physical gateways.
        let bypass_metric = self.settings.tunnel().bypass_route_metric();
        if gateways_changed {
            for (cidr, gw, luid) in applied.applied_v4_bypasses.drain(..) {
                delete_route_v4(luid, cidr, Some(gw));
            }
            for (cidr, gw, luid) in applied.applied_v6_bypasses.drain(..) {
                delete_route_v6(luid, cidr, Some(gw));
            }
            if let Some((gw4, gw_luid)) = gateways.ipv4 {
                for &cidr in &desired.bypass_v4_routes {
                    if add_route_v4(gw_luid, cidr, Some(gw4), bypass_metric).is_ok() {
                        applied.applied_v4_bypasses.push((cidr, gw4, gw_luid));
                    }
                }
            }
            if let Some((gw6, gw_luid)) = gateways.ipv6 {
                for &cidr in &desired.bypass_v6_routes {
                    if add_route_v6(gw_luid, cidr, Some(gw6), bypass_metric).is_ok() {
                        applied.applied_v6_bypasses.push((cidr, gw6, gw_luid));
                    }
                }
            }
            applied.gateways = gateways;
        } else {
            for &cidr in &delta.remove_bypass_v4 {
                applied.applied_v4_bypasses.retain(|&(c, gw, luid)| {
                    if c == cidr {
                        delete_route_v4(luid, c, Some(gw));
                        false
                    } else {
                        true
                    }
                });
            }
            for &cidr in &delta.remove_bypass_v6 {
                applied.applied_v6_bypasses.retain(|&(c, gw, luid)| {
                    if c == cidr {
                        delete_route_v6(luid, c, Some(gw));
                        false
                    } else {
                        true
                    }
                });
            }
            if let Some((gw4, gw_luid)) = applied.gateways.ipv4 {
                for &cidr in &delta.add_bypass_v4 {
                    if add_route_v4(gw_luid, cidr, Some(gw4), bypass_metric).is_ok() {
                        applied.applied_v4_bypasses.push((cidr, gw4, gw_luid));
                    }
                }
            }
            if let Some((gw6, gw_luid)) = applied.gateways.ipv6 {
                for &cidr in &delta.add_bypass_v6 {
                    if add_route_v6(gw_luid, cidr, Some(gw6), bypass_metric).is_ok() {
                        applied.applied_v6_bypasses.push((cidr, gw6, gw_luid));
                    }
                }
            }
        }

        // 5. Install Exit Node `/1` routes AFTER underlay bypass routes are in place.
        let exit_metric = self.settings.tunnel().exit_route_metric();
        for &cidr in &delta.add_exit_v4 {
            add_route_v4(self.interface_luid, cidr, None, exit_metric)?;
        }
        for &cidr in &delta.add_exit_v6 {
            add_route_v6(self.interface_luid, cidr, None, exit_metric)?;
        }

        // 6. Remove obsolete overlay routes and unicast addresses.
        for &cidr in &delta.remove_overlay_v4 {
            delete_route_v4(self.interface_luid, cidr, None);
        }
        for &cidr in &delta.remove_overlay_v6 {
            delete_route_v6(self.interface_luid, cidr, None);
        }
        for &(ip4, plen) in &delta.remove_v4_addrs {
            delete_unicast_ipv4(self.interface_luid, ip4, plen);
        }
        for &(ip6, plen) in &delta.remove_v6_addrs {
            delete_unicast_ipv6(self.interface_luid, ip6, plen);
        }

        // 7. Reconcile NRPT Split DNS policy when DNS settings change.
        if self.spec.manage_dns {
            let dns_changed = !applied.dns_applied
                || applied
                    .plan
                    .as_ref()
                    .map(|p| (&p.dns_servers, p.exit_node_active))
                    != Some((&desired.dns_servers, desired.exit_node_active));
            if dns_changed {
                if let Err(err) = apply_split_dns(
                    &self.adapter_name,
                    self.interface_luid,
                    &self.dns_domain,
                    &desired.dns_servers,
                    desired.exit_node_active,
                    &self.settings,
                ) {
                    warn!("NRPT split-DNS update failed: {err}");
                } else {
                    applied.dns_applied = true;
                }
            }
        }

        applied.plan = Some(desired);
        Ok(())
    }

    /// Gracefully stops the supervisor, Wintun reader, `VpnHub`, routes, and NRPT DNS rules.
    pub async fn shutdown(&self) {
        if self.is_shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(ref session) = self.session {
            session.signal_stop();
        }
        self.hub.set_inbound_callback(None);
        if let Some(task) = self.supervisor_task.lock().await.take() {
            let _ =
                tokio::time::timeout(self.settings.timing().shutdown_join_timeout(), task).await;
        }
        if let Some(handle) = self.reader_thread.lock().await.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }

        // Tear down Exit routes before bypass routes, then overlay routes & NRPT DNS.
        if self.interface_luid != 0 {
            let mut applied = self.applied.lock().await;
            if let Some(plan) = applied.plan.take() {
                for &cidr in &plan.exit_v4_routes {
                    delete_route_v4(self.interface_luid, cidr, None);
                }
                for &cidr in &plan.exit_v6_routes {
                    delete_route_v6(self.interface_luid, cidr, None);
                }
                for (cidr, gw, luid) in applied.applied_v4_bypasses.drain(..) {
                    delete_route_v4(luid, cidr, Some(gw));
                }
                for (cidr, gw, luid) in applied.applied_v6_bypasses.drain(..) {
                    delete_route_v6(luid, cidr, Some(gw));
                }
                for &cidr in &plan.overlay_v4_routes {
                    delete_route_v4(self.interface_luid, cidr, None);
                }
                for &cidr in &plan.overlay_v6_routes {
                    delete_route_v6(self.interface_luid, cidr, None);
                }
                for &(ip4, plen) in &plan.ipv4_addrs {
                    delete_unicast_ipv4(self.interface_luid, ip4, plen);
                }
                for &(ip6, plen) in &plan.ipv6_addrs {
                    delete_unicast_ipv6(self.interface_luid, ip6, plen);
                }
            }
            if self.spec.manage_dns && applied.dns_applied {
                let _ = revert_split_dns(&self.adapter_name, self.interface_luid, &self.settings);
                applied.dns_applied = false;
            }
        }

        let _ = self.hub.stop_all_async().await;
        if let Some(prep) = self.prepared_seed.lock().await.take() {
            self.seed_vault.wipe_runtime_seed(
                &self.spec.state_dir,
                &prep.seed_dir,
                prep.managed_transient_dir,
            );
        }
    }

    /// Handles one parsed IPC request and returns a JSON response string.
    pub async fn handle_ipc_request(&self, req: IpcRequest) -> String {
        if let Some(ref target_iface) = req.interface
            && target_iface != &self.adapter_name
        {
            return encode_error(&format!(
                "unknown adapter '{target_iface}' (active adapter is '{}')",
                self.adapter_name
            ));
        }
        let id = req.identity_id.as_deref().unwrap_or("default");

        match req.action.as_str() {
            "list_tunnels" => {
                let snap = self.hub.identities_snapshot();
                let default_rec = snap.identities.iter().find(|i| i.id == "default");
                let space = self.hub.address_space();
                let summary = TunnelSummary {
                    interface: self.adapter_name.clone(),
                    interface_luid: self.interface_luid,
                    state_dir: self.spec.state_dir.display().to_string(),
                    running: default_rec.map(|r| r.running).unwrap_or(false),
                    local_overlay_ipv6: default_rec
                        .map(|r| r.overlay_ipv6.clone())
                        .unwrap_or_default(),
                    local_cgnat_ipv4: default_rec.and_then(|r| {
                        if r.cgnat_ipv4.is_empty() {
                            None
                        } else {
                            Some(r.cgnat_ipv4.clone())
                        }
                    }),
                    overlay_ipv6_prefix: space.ipv6_prefix.to_string(),
                    cgnat_ipv4_prefix: space.ipv4_prefix.map(|p| p.to_string()),
                    split_dns_enabled: default_rec.map(|r| r.split_dns_enabled).unwrap_or(true),
                    split_dns_domain: self.dns_domain.clone(),
                    exit_node_id: default_rec.and_then(|r| r.exit_node_id.clone()),
                    probe_source: space.probe_source_summary.clone(),
                    seed_custody: self.seed_custody_label.lock().await.clone(),
                };
                encode_tunnel_list(&[summary])
            }
            "get_tunnel_info" => json!({
                "ok": true,
                "interface": self.adapter_name,
                "interface_luid": self.interface_luid,
                "split_dns_domain": self.dns_domain,
                "seed_custody": self.seed_custody_label.lock().await.clone(),
                "platform": "windows",
            })
            .to_string(),
            "get_snapshot" => match self.hub.snapshot_json_for(id) {
                Ok(raw) => raw,
                Err(err) => encode_error(&err.to_string()),
            },
            "get_diagnostics" => match self.hub.diagnostics_text_for(id) {
                Ok(text) => text,
                Err(err) => encode_error(&err.to_string()),
            },
            "list_identities" => self.hub.identities_json(),
            "identity_create" => {
                let Some(new_id) = req.get_non_empty_str("id").or(req.identity_id.as_deref())
                else {
                    return encode_error("missing 'id' for identity_create");
                };
                let ephemeral = req.get_bool("ephemeral").unwrap_or(false);
                let auto_start = req.get_bool("auto_start").unwrap_or(true);
                match self
                    .hub
                    .create_identity_async(new_id, ephemeral, auto_start)
                    .await
                {
                    Ok(_) => {
                        let _ = self.reconcile_kernel_state().await;
                        self.hub.identities_json()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "identity_start" => {
                let target = req.get_non_empty_str("id").unwrap_or(id);
                match self.hub.start_identity_async(target).await {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        self.hub.identities_json()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "identity_stop" => {
                let target = req.get_non_empty_str("id").unwrap_or(id);
                match self.hub.stop_identity_async(target).await {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        self.hub.identities_json()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "identity_delete" => {
                let target = req.get_non_empty_str("id").unwrap_or(id);
                match self.hub.delete_identity_async(target).await {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        self.hub.identities_json()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "identity_export_backup" => {
                let Some(passphrase) = req.get_non_empty_str("passphrase") else {
                    return encode_error("missing 'passphrase'");
                };
                let target = req.get_non_empty_str("id").unwrap_or(id);
                match self.hub.export_identity_backup(target, passphrase) {
                    Ok(exp) => json!({
                        "ok": true,
                        "node_id": exp.node_id.to_string(),
                        "short_id": exp.short_id,
                        "peer_files": exp.peer_files,
                        "has_desktop_state": exp.has_desktop_state,
                        "armored": exp.armored,
                        "error": Value::Null,
                    })
                    .to_string(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "identity_import_backup" => {
                let Some(armored) = req.get_non_empty_str("armored") else {
                    return encode_error("missing 'armored'");
                };
                let Some(passphrase) = req.get_non_empty_str("passphrase") else {
                    return encode_error("missing 'passphrase'");
                };
                let target = req.get_non_empty_str("id").unwrap_or(id);
                match self
                    .hub
                    .import_identity_backup_async(target, armored, passphrase)
                    .await
                {
                    Ok(imp) => {
                        if target == "default"
                            && let Some(prep) = self.prepared_seed.lock().await.as_ref()
                            && prep.managed_transient_dir
                        {
                            let posture = self.seed_vault.seal_master_seed_from_runtime(
                                &self.spec.state_dir,
                                &prep.seed_dir,
                            );
                            *self.seed_custody_label.lock().await = posture.display_label();
                        }
                        let _ = self.reconcile_kernel_state().await;
                        json!({
                            "ok": true,
                            "node_id": imp.node_id.to_string(),
                            "short_id": imp.short_id,
                            "peer_files": imp.peer_files,
                            "restored_desktop_state": imp.restored_desktop_state,
                            "same_identity": imp.same_identity,
                            "error": Value::Null,
                        })
                        .to_string()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_relay_only" => {
                let Some(enabled) = req.get_bool("enabled") else {
                    return encode_error("missing boolean 'enabled'");
                };
                match self.hub.set_relay_only_for_async(id, enabled).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_community_relays_enabled" => {
                let Some(enabled) = req.get_bool("enabled") else {
                    return encode_error("missing boolean 'enabled'");
                };
                match self
                    .hub
                    .set_community_relays_enabled_for_async(id, enabled)
                    .await
                {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_split_dns" => {
                let Some(enabled) = req.get_bool("enabled") else {
                    return encode_error("missing boolean 'enabled'");
                };
                match self.hub.set_split_dns_for(id, enabled) {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_cgnat_ipv4" => {
                let Some(enabled) = req.get_bool("enabled") else {
                    return encode_error("missing boolean 'enabled'");
                };
                match self.hub.set_cgnat_ipv4_for(id, enabled) {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_inbound_pairing_allowed" => {
                let Some(allowed) = req.get_bool("allowed") else {
                    return encode_error("missing boolean 'allowed'");
                };
                match self.hub.set_inbound_pairing_allowed_for(id, allowed) {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_exit_node" => {
                let peer = req.get_non_empty_str("peer_id");
                match self.hub.set_exit_node_for(id, peer) {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "set_peer_exit_allowed" => {
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                let Some(allowed) = req.get_bool("allowed") else {
                    return encode_error("missing boolean 'allowed'");
                };
                match self.hub.set_peer_exit_allowed_for(id, peer, allowed) {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "pair_uri" => {
                let Some(uri) = req.get_non_empty_str("uri") else {
                    return encode_error("missing 'uri'");
                };
                match self.hub.pair_uri_for_async(id, uri).await {
                    Ok(peer_id) => {
                        let _ = self.reconcile_kernel_state().await;
                        json!({ "ok": true, "peer_id": peer_id.to_string() }).to_string()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "share_uri" => {
                let permanent = req.get_bool("permanent_private").unwrap_or(true);
                let include_relays = req.get_bool("include_relays").unwrap_or(true);
                let include_direct = req.get_bool("include_direct").unwrap_or(false);
                match self
                    .hub
                    .share_uri_for_async(id, permanent, include_relays, include_direct)
                    .await
                {
                    Ok(uri) => json!({ "ok": true, "uri": uri }).to_string(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "add_relay" => {
                let Some(endpoint) = req.get_non_empty_str("endpoint") else {
                    return encode_error("missing 'endpoint'");
                };
                let is_tcp = req.get_bool("is_tcp").unwrap_or(false);
                match self.hub.add_relay_for_async(id, endpoint, is_tcp).await {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "remove_relay" => {
                let Some(endpoint) = req.get_non_empty_str("endpoint") else {
                    return encode_error("missing 'endpoint'");
                };
                let is_tcp = req.get_bool("is_tcp").unwrap_or(false);
                match self.hub.remove_relay_for_async(id, endpoint, is_tcp).await {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "restore_default_relays" => match self.hub.restore_default_relays_for_async(id).await {
                Ok(()) => {
                    let _ = self.reconcile_kernel_state().await;
                    encode_ok()
                }
                Err(err) => encode_error(&err.to_string()),
            },
            "reprobe_peer" => {
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                match self.hub.reprobe_peer_for_async(id, peer).await {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "rename_peer" => {
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                let Some(new_name) = req.get_non_empty_str("new_name") else {
                    return encode_error("missing 'new_name'");
                };
                match self.hub.rename_peer_for(id, peer, new_name) {
                    Ok(name) => json!({ "ok": true, "name": name }).to_string(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "disconnect_peer" => {
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                match self.hub.resolve_peer_id_for(id, peer) {
                    Ok(node_id) => match self.hub.disconnect_peer_for_async(id, node_id).await {
                        Ok(()) => encode_ok(),
                        Err(err) => encode_error(&err.to_string()),
                    },
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "remove_peer" => {
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                match self.hub.remove_peer_for_async(id, peer).await {
                    Ok(()) => {
                        let _ = self.reconcile_kernel_state().await;
                        encode_ok()
                    }
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "ping_peer" => {
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                match self.hub.ping_peer_for_async(id, peer).await {
                    Ok(rtt_ms) => json!({ "ok": true, "rtt_ms": rtt_ms }).to_string(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "bind_dns_name" => {
                let Some(label) = req.get_non_empty_str("label") else {
                    return encode_error("missing 'label'");
                };
                let Some(peer) = req.get_non_empty_str("peer_id") else {
                    return encode_error("missing 'peer_id'");
                };
                match self.hub.bind_dns_name_for(id, label, peer) {
                    Ok(binding) => json!({
                        "ok": true,
                        "label": binding.label,
                        "fqdn": binding.fqdn,
                    })
                    .to_string(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "unbind_dns_name" => {
                let Some(label) = req.get_non_empty_str("label") else {
                    return encode_error("missing 'label'");
                };
                match self.hub.unbind_dns_name_for(id, label) {
                    Ok(()) => encode_ok(),
                    Err(err) => encode_error(&err.to_string()),
                }
            }
            "list_dns_bindings" => match self.hub.list_dns_bindings_for(id) {
                Ok(list) => encode_dns_bindings_list(&list),
                Err(err) => encode_error(&err.to_string()),
            },
            "notify_wake" => match self.hub.notify_wake_async().await {
                Ok(()) => {
                    let _ = self.reconcile_kernel_state().await;
                    encode_ok()
                }
                Err(err) => encode_error(&err.to_string()),
            },
            other => encode_error(&format!("unsupported IPC action '{other}'")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn headless_manager_handles_tunnels_identities_and_settings_ipc() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = WindowsTunnelSpec::new("ncmesh0", dir.path());
        spec.use_default_relays = false;
        spec.manage_dns = false;

        let mgr =
            WindowsDaemonManager::start_headless_for_test(spec, WindowsVpnSettings::default())
                .await
                .unwrap();

        let tunnels: Value = serde_json::from_str(
            &mgr.handle_ipc_request(IpcRequest::parse(r#"{"action":"list_tunnels"}"#).unwrap())
                .await,
        )
        .unwrap();
        assert_eq!(tunnels["ok"], true);
        assert_eq!(tunnels["tunnels"][0]["interface"], "ncmesh0");
        assert_eq!(tunnels["tunnels"][0]["running"], true);

        let snap: Value = serde_json::from_str(
            &mgr.handle_ipc_request(IpcRequest::parse(r#"{"action":"get_snapshot"}"#).unwrap())
                .await,
        )
        .unwrap();
        assert_eq!(snap["running"], true);

        let created: Value = serde_json::from_str(
            &mgr.handle_ipc_request(
                IpcRequest::parse(
                    r#"{"action":"identity_create","id":"work","ephemeral":false,"auto_start":true}"#,
                )
                .unwrap(),
            )
            .await,
        )
        .unwrap();
        assert_eq!(created["identities"].as_array().unwrap().len(), 2);

        let toggle: Value = serde_json::from_str(
            &mgr.handle_ipc_request(
                IpcRequest::parse(
                    r#"{"action":"set_relay_only","identity_id":"work","enabled":true}"#,
                )
                .unwrap(),
            )
            .await,
        )
        .unwrap();
        assert_eq!(toggle["ok"], true);

        let bad_iface: Value = serde_json::from_str(
            &mgr.handle_ipc_request(
                IpcRequest::parse(r#"{"action":"get_snapshot","interface":"other0"}"#).unwrap(),
            )
            .await,
        )
        .unwrap();
        assert_eq!(bad_iface["ok"], false);

        mgr.shutdown().await;
    }
}
