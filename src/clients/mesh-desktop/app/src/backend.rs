//! Asynchronous background controller bridging the `eframe` UI thread to either:
//! - Linux `ncmesh-vpnd` over its Unix domain socket (supporting multiple TUN interfaces), or
//! - In-process `ncmesh-vpn-core` (`Live Mesh`, zero root required, cross-platform).
//!
//! All network, IPC, and engine lifecycle operations execute off the UI thread so rendering
//! stays responsive at 60 FPS with bounded channels and zero blocking locks.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use log::{debug, warn};
use ncmesh_vpn_core::{VpnConfig, VpnEngine, VpnSettings};
use ncmesh_vpn_linux::LinuxVpnSettings;
use ncmesh_vpn_linux::ipc::{JsonValue, encode_object};
use tokio::sync::mpsc;

use crate::model::{
    BackendState, DaemonTunnelListReply, GenericIpcReply, RuntimeMode, SemanticTone, ToastMessage,
    VpnSnapshot,
};
use crate::settings::DesktopUiSettings;

/// Launch options passed from CLI flags to the background controller.
#[derive(Debug, Clone)]
pub struct BackendLaunchConfig {
    pub socket_path: PathBuf,
    pub preferred_interface: Option<String>,
    pub state_dir: PathBuf,
    pub node_name: Option<String>,
    pub listen_addr: SocketAddr,
    pub force_mode: Option<RuntimeMode>,
}

/// Commands dispatched from UI controls to the background async worker.
#[derive(Debug, Clone)]
pub enum BackendCommand {
    SwitchMode(RuntimeMode),
    SelectInterface(String),
    Connect,
    Disconnect,
    RefreshNow,
    SetRelayOnly(bool),
    SetCommunityRelaysEnabled(bool),
    SetSplitDns(bool),
    SetCgnatIpv4(bool),
    SetExitNode(Option<String>),
    SetPeerExitAllowed {
        peer_id: String,
        allowed: bool,
    },
    PairUri(String),
    RefreshShareUri {
        permanent_private: bool,
        include_relays: bool,
        include_direct: bool,
    },
    AddRelay {
        address: String,
        is_tcp: bool,
    },
    RemoveRelay {
        address: String,
        is_tcp: bool,
    },
    RestoreDefaultRelays,
    ReprobePeer(String),
    RenamePeer {
        peer_id: String,
        new_name: String,
    },
    RemovePeer(String),
    PingPeer(String),
    NotifyWake,
    RefreshDiagnostics,
    Shutdown,
}

/// Non-blocking handle owned by the `eframe::App`.
pub struct BackendHandle {
    state: Arc<RwLock<BackendState>>,
    cmd_tx: mpsc::Sender<BackendCommand>,
    repaint_cb: Arc<RwLock<Option<eframe::egui::Context>>>,
    _worker_thread: Option<std::thread::JoinHandle<()>>,
}

impl BackendHandle {
    pub fn start(launch: BackendLaunchConfig, ui_settings: DesktopUiSettings) -> Self {
        let initial = BackendState {
            daemon_socket_path: launch.socket_path.display().to_string(),
            selected_interface: launch.preferred_interface.clone(),
            ..BackendState::default()
        };
        let state = Arc::new(RwLock::new(initial));
        let repaint_cb: Arc<RwLock<Option<eframe::egui::Context>>> = Arc::new(RwLock::new(None));
        let (cmd_tx, cmd_rx) = mpsc::channel(ui_settings.runtime().command_channel_cap());

        let worker_state = Arc::clone(&state);
        let worker_repaint = Arc::clone(&repaint_cb);
        let worker_thread = std::thread::Builder::new()
            .name("ncmesh-desktop-backend".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("failed to build desktop backend Tokio runtime");
                rt.block_on(run_backend_loop(
                    launch,
                    ui_settings,
                    worker_state,
                    worker_repaint,
                    cmd_rx,
                ));
            })
            .expect("failed to spawn backend thread");

        Self {
            state,
            cmd_tx,
            repaint_cb,
            _worker_thread: Some(worker_thread),
        }
    }

    pub fn attach_egui_context(&self, ctx: eframe::egui::Context) {
        if let Ok(mut guard) = self.repaint_cb.write() {
            *guard = Some(ctx);
        }
    }

    pub fn snapshot_state(&self) -> BackendState {
        self.state.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn send(&self, cmd: BackendCommand) {
        if let Err(err) = self.cmd_tx.try_send(cmd) {
            warn!("dropping UI backend command (queue full or closed): {err}");
        }
    }
}

impl Drop for BackendHandle {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(BackendCommand::Shutdown);
        if let Some(handle) = self._worker_thread.take() {
            let _ = handle.join();
        }
    }
}

struct SharePrefs {
    permanent_private: bool,
    include_relays: bool,
    include_direct: bool,
}

impl Default for SharePrefs {
    fn default() -> Self {
        Self {
            permanent_private: true,
            include_relays: true,
            include_direct: false,
        }
    }
}

fn trigger_repaint(repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>) {
    if let Ok(guard) = repaint_cb.read()
        && let Some(ctx) = guard.as_ref()
    {
        ctx.request_repaint();
    }
}

fn set_toast(
    state: &Arc<RwLock<BackendState>>,
    repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>,
    text: impl Into<String>,
    tone: SemanticTone,
) {
    if let Ok(mut g) = state.write() {
        g.toast = Some(ToastMessage {
            text: text.into(),
            tone,
            created_at: Instant::now(),
        });
    }
    trigger_repaint(repaint_cb);
}

#[cfg(unix)]
fn format_daemon_ipc_error(socket_path: &std::path::Path, err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => format!(
            "Local ncmesh-vpnd service is stopped ({} unavailable)",
            socket_path.display()
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "Permission denied on {} (check daemon socket group)",
            socket_path.display()
        ),
        std::io::ErrorKind::TimedOut => {
            "Local ncmesh-vpnd service did not respond in time".to_string()
        }
        _ => format!("Daemon IPC error ({}): {err}", socket_path.display()),
    }
}

#[cfg(unix)]
async fn daemon_ipc(
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
    req_json: &str,
) -> Result<String, String> {
    ncmesh_vpn_linux::ipc::unix_socket::send_ipc_request(
        &launch.socket_path,
        req_json,
        linux_settings,
    )
    .await
    .map_err(|err| format_daemon_ipc_error(&launch.socket_path, &err))
}

#[cfg(not(unix))]
async fn daemon_ipc(
    _launch: &BackendLaunchConfig,
    _linux_settings: &LinuxVpnSettings,
    _req_json: &str,
) -> Result<String, String> {
    Err("Linux kernel daemon IPC requires Unix domain sockets".to_string())
}

async fn probe_daemon_tunnels(
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
) -> Result<Vec<crate::model::DaemonTunnelItem>, String> {
    let req = encode_object(&[("action", JsonValue::String("list_tunnels".into()))]);
    let raw = daemon_ipc(launch, linux_settings, &req).await?;
    let reply: DaemonTunnelListReply =
        serde_json::from_str(&raw).map_err(|err| format!("invalid list_tunnels JSON: {err}"))?;
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "daemon rejected list_tunnels".to_string()));
    }
    Ok(reply.tunnels)
}

fn build_daemon_request(
    action: &str,
    interface: Option<&str>,
    extra: &[(&str, JsonValue)],
) -> String {
    let mut fields: Vec<(&str, JsonValue)> = Vec::with_capacity(extra.len() + 2);
    fields.push(("action", JsonValue::String(action.to_string())));
    if let Some(iface) = interface {
        fields.push(("interface", JsonValue::String(iface.to_string())));
    }
    fields.extend_from_slice(extra);
    encode_object(&fields)
}

async fn create_live_engine(launch: &BackendLaunchConfig) -> Result<VpnEngine, String> {
    std::fs::create_dir_all(&launch.state_dir)
        .map_err(|err| format!("failed to create state dir: {err}"))?;
    let mut cfg = VpnConfig::new(&launch.state_dir, launch.listen_addr);
    cfg.node_name = launch.node_name.clone();
    cfg.use_default_relays = true;
    cfg.settings = VpnSettings::default();
    let engine = VpnEngine::new(cfg).map_err(|err| format!("failed to create VpnEngine: {err}"))?;
    engine
        .start_async()
        .await
        .map_err(|err| format!("failed to start Live Mesh: {err}"))?;
    Ok(engine)
}

async fn run_backend_loop(
    launch: BackendLaunchConfig,
    ui_settings: DesktopUiSettings,
    state: Arc<RwLock<BackendState>>,
    repaint_cb: Arc<RwLock<Option<eframe::egui::Context>>>,
    mut cmd_rx: mpsc::Receiver<BackendCommand>,
) {
    let linux_settings = LinuxVpnSettings::default();
    let mut share_prefs = SharePrefs::default();
    let mut live_engine: Option<VpnEngine> = None;

    // Auto-detect Linux `ncmesh-vpnd` daemon on startup unless forced to LiveLocal.
    let daemon_tunnels = probe_daemon_tunnels(&launch, &linux_settings).await.ok();
    let initial_mode = match launch.force_mode {
        Some(m) => m,
        None => {
            if daemon_tunnels.as_ref().is_some_and(|t| !t.is_empty()) {
                RuntimeMode::Daemon
            } else {
                RuntimeMode::LiveLocal
            }
        }
    };

    let mut active_mode = initial_mode;
    let mut selected_interface = launch.preferred_interface.clone();
    if let Some(ref tunnels) = daemon_tunnels
        && (selected_interface.is_none()
            || !tunnels
                .iter()
                .any(|t| Some(t.interface.as_str()) == selected_interface.as_deref()))
    {
        selected_interface = tunnels.first().map(|t| t.interface.clone());
    }

    if let Ok(mut g) = state.write() {
        g.mode = active_mode;
        g.daemon_available = daemon_tunnels.is_some();
        g.daemon_tunnels = daemon_tunnels.unwrap_or_default();
        g.selected_interface = selected_interface.clone();
    }

    if active_mode == RuntimeMode::LiveLocal {
        match create_live_engine(&launch).await {
            Ok(eng) => {
                live_engine = Some(eng);
            }
            Err(err) => {
                if let Ok(mut g) = state.write() {
                    g.last_error = Some(err.clone());
                }
                set_toast(&state, &repaint_cb, err, SemanticTone::Error);
            }
        }
    }

    refresh_all(
        active_mode,
        selected_interface.as_deref(),
        live_engine.as_ref(),
        &launch,
        &linux_settings,
        &share_prefs,
        &state,
        &repaint_cb,
    )
    .await;

    let mut poll_tick = tokio::time::interval(ui_settings.runtime().poll_interval());
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = poll_tick.tick() => {
                refresh_snapshot_only(
                    active_mode,
                    selected_interface.as_deref(),
                    live_engine.as_ref(),
                    &launch,
                    &linux_settings,
                    &state,
                    &repaint_cb,
                ).await;
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    BackendCommand::Shutdown => break,
                    BackendCommand::SwitchMode(new_mode) => {
                        if new_mode == active_mode {
                            continue;
                        }
                        match new_mode {
                            RuntimeMode::Daemon => {
                                match probe_daemon_tunnels(&launch, &linux_settings).await {
                                    Ok(tunnels) => {
                                        if let Some(eng) = live_engine.take() {
                                            let _ = eng.stop_async().await;
                                        }
                                        active_mode = RuntimeMode::Daemon;
                                        if selected_interface.is_none()
                                            || !tunnels.iter().any(|t| Some(t.interface.as_str()) == selected_interface.as_deref())
                                        {
                                            selected_interface = tunnels.first().map(|t| t.interface.clone());
                                        }
                                        if let Ok(mut g) = state.write() {
                                            g.mode = active_mode;
                                            g.daemon_available = true;
                                            g.daemon_tunnels = tunnels;
                                            g.selected_interface = selected_interface.clone();
                                            g.last_error = None;
                                        }
                                        set_toast(&state, &repaint_cb, "Attached to ncmesh-vpnd kernel daemon", SemanticTone::Ok);
                                    }
                                    Err(err) => {
                                        set_toast(
                                            &state,
                                            &repaint_cb,
                                            format!("Daemon unavailable at {}: {err}", launch.socket_path.display()),
                                            SemanticTone::Warn,
                                        );
                                        continue;
                                    }
                                }
                            }
                            RuntimeMode::LiveLocal => {
                                active_mode = RuntimeMode::LiveLocal;
                                if live_engine.is_none() {
                                    match create_live_engine(&launch).await {
                                        Ok(eng) => live_engine = Some(eng),
                                        Err(err) => {
                                            set_toast(&state, &repaint_cb, err, SemanticTone::Error);
                                            continue;
                                        }
                                    }
                                }
                                if let Ok(mut g) = state.write() {
                                    g.mode = active_mode;
                                    g.last_error = None;
                                }
                                set_toast(&state, &repaint_cb, "Switched to in-process Live Mesh", SemanticTone::Primary);
                            }
                        }
                        refresh_all(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &share_prefs,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    BackendCommand::SelectInterface(iface) => {
                        selected_interface = Some(iface.clone());
                        if let Ok(mut g) = state.write() {
                            g.selected_interface = Some(iface.clone());
                        }
                        set_toast(&state, &repaint_cb, format!("Switched active interface to {iface}"), SemanticTone::Primary);
                        refresh_all(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &share_prefs,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    BackendCommand::Connect => {
                        if active_mode == RuntimeMode::LiveLocal {
                            if let Some(ref eng) = live_engine {
                                match eng.start_async().await {
                                    Ok(()) => set_toast(&state, &repaint_cb, "Live Mesh connected", SemanticTone::Ok),
                                    Err(err) => set_toast(&state, &repaint_cb, err.to_string(), SemanticTone::Error),
                                }
                            } else {
                                match create_live_engine(&launch).await {
                                    Ok(eng) => {
                                        live_engine = Some(eng);
                                        set_toast(&state, &repaint_cb, "Live Mesh connected", SemanticTone::Ok);
                                    }
                                    Err(err) => set_toast(&state, &repaint_cb, err, SemanticTone::Error),
                                }
                            }
                        } else {
                            set_toast(&state, &repaint_cb, "Kernel tunnel lifecycle is managed by ncmesh-vpnd / systemd", SemanticTone::Primary);
                        }
                        refresh_all(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &share_prefs,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    BackendCommand::Disconnect => {
                        if active_mode == RuntimeMode::LiveLocal {
                            if let Some(ref eng) = live_engine {
                                let _ = eng.stop_async().await;
                                set_toast(&state, &repaint_cb, "Live Mesh disconnected", SemanticTone::Neutral);
                            }
                        } else {
                            set_toast(&state, &repaint_cb, "Stop the kernel tunnel via `systemctl stop ncmesh-vpnd`", SemanticTone::Warn);
                        }
                        refresh_snapshot_only(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    BackendCommand::RefreshNow => {
                        refresh_all(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &share_prefs,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    BackendCommand::RefreshShareUri {
                        permanent_private,
                        include_relays,
                        include_direct,
                    } => {
                        share_prefs = SharePrefs {
                            permanent_private,
                            include_relays,
                            include_direct,
                        };
                        refresh_share_uri(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &share_prefs,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    BackendCommand::RefreshDiagnostics => {
                        refresh_diagnostics(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                    other => {
                        handle_mutation(
                            other,
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &state,
                            &repaint_cb,
                        ).await;
                        refresh_snapshot_only(
                            active_mode,
                            selected_interface.as_deref(),
                            live_engine.as_ref(),
                            &launch,
                            &linux_settings,
                            &state,
                            &repaint_cb,
                        ).await;
                    }
                }
            }
        }
    }

    if let Some(eng) = live_engine.take() {
        let _ = eng.stop_async().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mutation(
    cmd: BackendCommand,
    mode: RuntimeMode,
    iface: Option<&str>,
    live_engine: Option<&VpnEngine>,
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
    state: &Arc<RwLock<BackendState>>,
    repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>,
) {
    let outcome: Result<&'static str, String> = match mode {
        RuntimeMode::Daemon => {
            let (req, ok_msg) = match cmd {
                BackendCommand::SetRelayOnly(enabled) => (
                    build_daemon_request(
                        "set_relay_only",
                        iface,
                        &[("enabled", JsonValue::Bool(enabled))],
                    ),
                    if enabled {
                        "Relay-only privacy mode enabled"
                    } else {
                        "Direct UDP path upgrades enabled"
                    },
                ),
                BackendCommand::SetCommunityRelaysEnabled(enabled) => (
                    build_daemon_request(
                        "set_community_relays_enabled",
                        iface,
                        &[("enabled", JsonValue::Bool(enabled))],
                    ),
                    if enabled {
                        "Community relays enabled"
                    } else {
                        "Community relays disabled"
                    },
                ),
                BackendCommand::SetSplitDns(enabled) => (
                    build_daemon_request(
                        "set_split_dns",
                        iface,
                        &[("enabled", JsonValue::Bool(enabled))],
                    ),
                    if enabled {
                        "Split DNS enabled"
                    } else {
                        "Split DNS disabled"
                    },
                ),
                BackendCommand::SetCgnatIpv4(enabled) => (
                    build_daemon_request(
                        "set_cgnat_ipv4",
                        iface,
                        &[("enabled", JsonValue::Bool(enabled))],
                    ),
                    if enabled {
                        "IPv4 overlay enabled"
                    } else {
                        "IPv4 overlay disabled (IPv6-only)"
                    },
                ),
                BackendCommand::SetExitNode(peer_id) => (
                    build_daemon_request(
                        "set_exit_node",
                        iface,
                        &[(
                            "peer_id",
                            match peer_id {
                                Some(p) => JsonValue::String(p),
                                None => JsonValue::Null,
                            },
                        )],
                    ),
                    "Updated Exit Node routing",
                ),
                BackendCommand::SetPeerExitAllowed { peer_id, allowed } => (
                    build_daemon_request(
                        "set_peer_exit_allowed",
                        iface,
                        &[
                            ("peer_id", JsonValue::String(peer_id)),
                            ("allowed", JsonValue::Bool(allowed)),
                        ],
                    ),
                    "Updated peer Exit Node authorization",
                ),
                BackendCommand::PairUri(uri) => (
                    build_daemon_request("pair_uri", iface, &[("uri", JsonValue::String(uri))]),
                    "Paired peer URI",
                ),
                BackendCommand::AddRelay { address, is_tcp } => (
                    build_daemon_request(
                        "add_relay",
                        iface,
                        &[
                            ("address", JsonValue::String(address)),
                            ("is_tcp", JsonValue::Bool(is_tcp)),
                        ],
                    ),
                    "Added relay endpoint",
                ),
                BackendCommand::RemoveRelay { address, is_tcp } => (
                    build_daemon_request(
                        "remove_relay",
                        iface,
                        &[
                            ("address", JsonValue::String(address)),
                            ("is_tcp", JsonValue::Bool(is_tcp)),
                        ],
                    ),
                    "Removed relay endpoint",
                ),
                BackendCommand::RestoreDefaultRelays => (
                    build_daemon_request("restore_default_relays", iface, &[]),
                    "Restored default operator relays",
                ),
                BackendCommand::ReprobePeer(peer_id) => (
                    build_daemon_request(
                        "reprobe_peer",
                        iface,
                        &[("peer_id", JsonValue::String(peer_id))],
                    ),
                    "Triggered path re-probe",
                ),
                BackendCommand::RenamePeer { peer_id, new_name } => (
                    build_daemon_request(
                        "rename_peer",
                        iface,
                        &[
                            ("peer_id", JsonValue::String(peer_id)),
                            ("new_name", JsonValue::String(new_name)),
                        ],
                    ),
                    "Renamed peer",
                ),
                BackendCommand::RemovePeer(peer_id) => (
                    build_daemon_request(
                        "remove_peer",
                        iface,
                        &[("peer_id", JsonValue::String(peer_id))],
                    ),
                    "Removed peer (anti-replay floors preserved)",
                ),
                BackendCommand::PingPeer(peer_id) => (
                    build_daemon_request(
                        "ping_peer",
                        iface,
                        &[("peer_id", JsonValue::String(peer_id))],
                    ),
                    "Sent E2E diagnostic ping",
                ),
                BackendCommand::NotifyWake => (
                    build_daemon_request("notify_wake", iface, &[]),
                    "Triggered wake & circuit re-probe",
                ),
                _ => return,
            };

            match daemon_ipc(launch, linux_settings, &req).await {
                Ok(raw) => match serde_json::from_str::<GenericIpcReply>(&raw) {
                    Ok(reply) if reply.ok => Ok(ok_msg),
                    Ok(reply) => Err(reply
                        .error
                        .unwrap_or_else(|| "daemon command failed".into())),
                    Err(err) => Err(format!("invalid daemon reply: {err}")),
                },
                Err(err) => Err(err),
            }
        }
        RuntimeMode::LiveLocal => {
            let Some(eng) = live_engine else {
                set_toast(
                    state,
                    repaint_cb,
                    "Live Mesh engine is offline",
                    SemanticTone::Warn,
                );
                return;
            };
            match cmd {
                BackendCommand::SetRelayOnly(enabled) => eng
                    .set_relay_only_async(enabled)
                    .await
                    .map(|_| {
                        if enabled {
                            "Relay-only mode enabled"
                        } else {
                            "Direct UDP enabled"
                        }
                    })
                    .map_err(|e| e.to_string()),
                BackendCommand::SetCommunityRelaysEnabled(enabled) => eng
                    .set_community_relays_enabled_async(enabled)
                    .await
                    .map(|_| {
                        if enabled {
                            "Community relays enabled"
                        } else {
                            "Community relays disabled"
                        }
                    })
                    .map_err(|e| e.to_string()),
                BackendCommand::SetSplitDns(enabled) => eng
                    .set_split_dns(enabled)
                    .map(|_| {
                        if enabled {
                            "Split DNS enabled"
                        } else {
                            "Split DNS disabled"
                        }
                    })
                    .map_err(|e| e.to_string()),
                BackendCommand::SetCgnatIpv4(enabled) => eng
                    .set_cgnat_ipv4(enabled)
                    .map(|_| {
                        if enabled {
                            "IPv4 overlay enabled"
                        } else {
                            "IPv4 overlay disabled"
                        }
                    })
                    .map_err(|e| e.to_string()),
                BackendCommand::SetExitNode(peer_id) => eng
                    .set_exit_node(peer_id.as_deref())
                    .map(|_| "Updated Exit Node")
                    .map_err(|e| e.to_string()),
                BackendCommand::SetPeerExitAllowed { peer_id, allowed } => eng
                    .set_peer_exit_allowed(&peer_id, allowed)
                    .map(|_| "Updated Exit Node authorization")
                    .map_err(|e| e.to_string()),
                BackendCommand::PairUri(uri) => eng
                    .pair_uri_async(&uri)
                    .await
                    .map(|_| "Paired peer URI")
                    .map_err(|e| e.to_string()),
                BackendCommand::AddRelay { address, is_tcp } => eng
                    .add_relay_async(&address, is_tcp)
                    .await
                    .map(|_| "Added relay endpoint")
                    .map_err(|e| e.to_string()),
                BackendCommand::RemoveRelay { address, is_tcp } => eng
                    .remove_relay_async(&address, is_tcp)
                    .await
                    .map(|_| "Removed relay endpoint")
                    .map_err(|e| e.to_string()),
                BackendCommand::RestoreDefaultRelays => eng
                    .restore_default_relays_async()
                    .await
                    .map(|_| "Restored default relays")
                    .map_err(|e| e.to_string()),
                BackendCommand::ReprobePeer(peer_id) => eng
                    .reprobe_peer_async(&peer_id)
                    .await
                    .map(|_| "Triggered path re-probe")
                    .map_err(|e| e.to_string()),
                BackendCommand::RenamePeer { peer_id, new_name } => eng
                    .rename_peer(&peer_id, &new_name)
                    .map(|_| "Renamed peer")
                    .map_err(|e| e.to_string()),
                BackendCommand::RemovePeer(peer_id) => eng
                    .remove_peer_async(&peer_id)
                    .await
                    .map(|_| "Removed peer")
                    .map_err(|e| e.to_string()),
                BackendCommand::PingPeer(peer_id) => eng
                    .ping_peer_async(&peer_id)
                    .await
                    .map(|_| "Diagnostic ping replied")
                    .map_err(|e| e.to_string()),
                BackendCommand::NotifyWake => eng
                    .notify_wake_async()
                    .await
                    .map(|_| "Triggered wake & circuit re-probe")
                    .map_err(|e| e.to_string()),
                _ => return,
            }
        }
    };

    match outcome {
        Ok(msg) => set_toast(state, repaint_cb, msg, SemanticTone::Ok),
        Err(err) => set_toast(state, repaint_cb, err, SemanticTone::Error),
    }
}

#[allow(clippy::too_many_arguments)]
async fn refresh_all(
    mode: RuntimeMode,
    iface: Option<&str>,
    live_engine: Option<&VpnEngine>,
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
    share_prefs: &SharePrefs,
    state: &Arc<RwLock<BackendState>>,
    repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>,
) {
    refresh_snapshot_only(
        mode,
        iface,
        live_engine,
        launch,
        linux_settings,
        state,
        repaint_cb,
    )
    .await;
    refresh_share_uri(
        mode,
        iface,
        live_engine,
        launch,
        linux_settings,
        share_prefs,
        state,
        repaint_cb,
    )
    .await;
    refresh_diagnostics(
        mode,
        iface,
        live_engine,
        launch,
        linux_settings,
        state,
        repaint_cb,
    )
    .await;
}

async fn refresh_snapshot_only(
    mode: RuntimeMode,
    iface: Option<&str>,
    live_engine: Option<&VpnEngine>,
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
    state: &Arc<RwLock<BackendState>>,
    repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>,
) {
    // Periodically refresh daemon availability & tunnel list so the switcher stays honest.
    let tunnels_probe = probe_daemon_tunnels(launch, linux_settings).await.ok();

    let snap_res: Result<VpnSnapshot, String> = match mode {
        RuntimeMode::Daemon => {
            let req = build_daemon_request("get_snapshot", iface, &[]);
            match daemon_ipc(launch, linux_settings, &req).await {
                Ok(raw) => serde_json::from_str(&raw)
                    .map_err(|err| format!("failed to parse daemon snapshot: {err}")),
                Err(err) => Err(err),
            }
        }
        RuntimeMode::LiveLocal => match live_engine {
            Some(eng) => serde_json::from_str(&eng.snapshot_json())
                .map_err(|err| format!("failed to parse Live Mesh snapshot: {err}")),
            None => Ok(VpnSnapshot::default()),
        },
    };

    if let Ok(mut g) = state.write() {
        g.daemon_available = tunnels_probe.is_some();
        if let Some(tunnels) = tunnels_probe {
            g.daemon_tunnels = tunnels;
        } else {
            g.daemon_tunnels.clear();
        }
        match snap_res {
            Ok(snap) => {
                g.snapshot = snap;
                g.last_error = None;
            }
            Err(err) => {
                debug!("snapshot refresh error: {err}");
                if mode == RuntimeMode::Daemon && !g.daemon_available {
                    // Clear stale Connected snapshot/peers when the local daemon stops.
                    g.snapshot = VpnSnapshot::default();
                    g.share_uri = None;
                }
                g.last_error = Some(err);
            }
        }
    }
    trigger_repaint(repaint_cb);
}

#[allow(clippy::too_many_arguments)]
async fn refresh_share_uri(
    mode: RuntimeMode,
    iface: Option<&str>,
    live_engine: Option<&VpnEngine>,
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
    prefs: &SharePrefs,
    state: &Arc<RwLock<BackendState>>,
    repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>,
) {
    let uri_opt = match mode {
        RuntimeMode::Daemon => {
            let req = build_daemon_request(
                "share_uri",
                iface,
                &[
                    (
                        "permanent_private",
                        JsonValue::Bool(prefs.permanent_private),
                    ),
                    ("include_relays", JsonValue::Bool(prefs.include_relays)),
                    ("include_direct", JsonValue::Bool(prefs.include_direct)),
                ],
            );
            daemon_ipc(launch, linux_settings, &req)
                .await
                .ok()
                .and_then(|raw| serde_json::from_str::<GenericIpcReply>(&raw).ok())
                .and_then(|r| if r.ok { r.uri } else { None })
        }
        RuntimeMode::LiveLocal => match live_engine {
            Some(eng) => eng
                .share_uri_async(
                    prefs.permanent_private,
                    prefs.include_relays,
                    prefs.include_direct,
                )
                .await
                .ok(),
            None => None,
        },
    };

    if let Ok(mut g) = state.write() {
        g.share_uri = uri_opt;
    }
    trigger_repaint(repaint_cb);
}

async fn refresh_diagnostics(
    mode: RuntimeMode,
    iface: Option<&str>,
    live_engine: Option<&VpnEngine>,
    launch: &BackendLaunchConfig,
    linux_settings: &LinuxVpnSettings,
    state: &Arc<RwLock<BackendState>>,
    repaint_cb: &Arc<RwLock<Option<eframe::egui::Context>>>,
) {
    let text = match mode {
        RuntimeMode::Daemon => {
            let req = build_daemon_request("get_diagnostics", iface, &[]);
            daemon_ipc(launch, linux_settings, &req)
                .await
                .unwrap_or_else(|err| format!("Diagnostics unavailable: {err}"))
        }
        RuntimeMode::LiveLocal => live_engine
            .map(VpnEngine::diagnostics_text)
            .unwrap_or_else(|| "Live Mesh engine is offline.".to_string()),
    };

    if let Ok(mut g) = state.write() {
        g.diagnostics_text = text;
    }
    trigger_repaint(repaint_cb);
}
