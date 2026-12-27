//! Headless integration tests for `ncmesh-desktop`:
//! - Verifies `BackendHandle` boots in `LiveLocal` mode off the UI thread, produces a valid
//!   `VpnSnapshot`, share URI, and redacted diagnostics, and shuts down cleanly.
//! - Verifies `BackendHandle` auto-attaches in `Daemon` mode to a Unix IPC server hosting
//!   multiple interfaces (`ncmesh0`, `ncmesh1`) and switches active interface cleanly.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ncmesh_desktop::{
    BackendCommand, BackendHandle, BackendLaunchConfig, DesktopUiSettings, RuntimeMode,
};
use tempfile::TempDir;

#[test]
fn backend_live_local_mode_starts_generates_snapshot_and_share_uri() {
    let tmp = TempDir::new().expect("tempdir");
    let launch = BackendLaunchConfig {
        socket_path: tmp.path().join("nonexistent.sock"),
        preferred_interface: None,
        state_dir: tmp.path().join("live-state"),
        node_name: Some("desktop-test".to_string()),
        listen_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        force_mode: Some(RuntimeMode::LiveLocal),
    };
    let settings = DesktopUiSettings::default();
    let backend = BackendHandle::start(launch, settings);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        let st = backend.snapshot_state();
        if st.snapshot.running
            && !st.snapshot.local.node_id.is_empty()
            && st
                .share_uri
                .as_deref()
                .is_some_and(|u| u.starts_with("ncmesh://"))
            && !st.diagnostics_text.is_empty()
        {
            assert_eq!(st.mode, RuntimeMode::LiveLocal);
            assert_eq!(st.snapshot.local.name, "desktop-test");
            assert_eq!(st.snapshot.mtu, 1280);
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "LiveLocal backend did not become ready in time");

    backend.send(BackendCommand::SetRelayOnly(true));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut toggled = false;
    while Instant::now() < deadline {
        if backend.snapshot_state().snapshot.relay_only {
            toggled = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(toggled, "expected relay_only toggle to propagate");
    drop(backend);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backend_auto_attaches_to_multi_interface_daemon_ipc() {
    use std::sync::Arc;

    use ncmesh_vpn_linux::LinuxVpnSettings;
    use ncmesh_vpn_linux::ipc::unix_socket::UnixIpcServer;
    use ncmesh_vpn_linux::ipc::{
        IpcRequest, JsonValue, TunnelSummary, encode_object, encode_tunnel_list,
    };

    let tmp = TempDir::new().expect("tempdir");
    let sock = tmp.path().join("vpnd.sock");
    let linux_settings = LinuxVpnSettings::default();
    let server = UnixIpcServer::bind(sock.clone(), linux_settings).expect("bind mock daemon");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handler = Arc::new(|req: IpcRequest| async move {
        match req.action.as_str() {
            "list_tunnels" => encode_tunnel_list(&[
                TunnelSummary {
                    interface: "ncmesh0".into(),
                    ifindex: 5,
                    state_dir: "/var/lib/ncmesh/ncmesh0".into(),
                    running: true,
                    local_overlay_ipv6: "fd00::1".into(),
                    local_cgnat_ipv4: Some("100.64.0.2".into()),
                    overlay_ipv6_prefix: "fd00::/16".into(),
                    cgnat_ipv4_prefix: Some("100.64.0.0/10".into()),
                    split_dns_enabled: true,
                    split_dns_domain: "mesh".into(),
                    exit_server: false,
                    ephemeral: false,
                    hwkey: false,
                    hwkey_slot: None,
                    exit_node_id: None,
                    probe_source: "getifaddrs + netlink(RTM_GETROUTE)".into(),
                },
                TunnelSummary {
                    interface: "ncmesh1".into(),
                    ifindex: 6,
                    state_dir: "/var/lib/ncmesh/ncmesh1".into(),
                    running: true,
                    local_overlay_ipv6: "fd6e::1".into(),
                    local_cgnat_ipv4: Some("198.18.0.2".into()),
                    overlay_ipv6_prefix: "fd6e::/16".into(),
                    cgnat_ipv4_prefix: Some("198.18.0.0/15".into()),
                    split_dns_enabled: true,
                    split_dns_domain: "work.mesh".into(),
                    exit_server: false,
                    ephemeral: false,
                    hwkey: false,
                    hwkey_slot: None,
                    exit_node_id: None,
                    probe_source: "getifaddrs + netlink(RTM_GETROUTE)".into(),
                },
            ]),
            "get_snapshot" => {
                let iface = req.interface.as_deref().unwrap_or("ncmesh0");
                let (prefix, ip6) = if iface == "ncmesh1" {
                    ("fd6e::/16", "fd6e::1")
                } else {
                    ("fd00::/16", "fd00::1")
                };
                format!(
                    r#"{{"version":"0.3.1","running":true,"status":"connected","mtu":1280,"overlay_ipv6_prefix":"{prefix}","cgnat_ipv4_prefix":"100.64.0.0/10","overlay_ipv6_dns":"fd00::53","address_space_probe_source":"getifaddrs + netlink(RTM_GETROUTE)","local":{{"name":"{iface}","fqdn":"{iface}.mesh","overlay_ipv6":"{ip6}","cgnat_ipv4":"100.64.0.2","listen_addr":"[::]:51820"}}}}"#
                )
            }
            "share_uri" => encode_object(&[
                ("ok", JsonValue::Bool(true)),
                ("uri", JsonValue::String("ncmesh://daemon-share".into())),
            ]),
            "get_diagnostics" => "mock diagnostics ok".to_string(),
            _ => r#"{"ok":true}"#.to_string(),
        }
    });

    let srv_task = tokio::spawn(async move { server.serve(handler, shutdown_rx).await });

    let launch = BackendLaunchConfig {
        socket_path: sock,
        preferred_interface: None,
        state_dir: tmp.path().join("unused"),
        node_name: None,
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        force_mode: None,
    };
    let backend = BackendHandle::start(launch, DesktopUiSettings::default());

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut attached = false;
    while Instant::now() < deadline {
        let st = backend.snapshot_state();
        if st.mode == RuntimeMode::Daemon
            && st.daemon_tunnels.len() == 2
            && st.selected_interface.as_deref() == Some("ncmesh0")
            && st.snapshot.overlay_ipv6_prefix == "fd00::/16"
        {
            attached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(attached, "backend should auto-attach to running daemon");

    // Switch interface to ncmesh1 and verify snapshot updates to fd6e::/16.
    backend.send(BackendCommand::SelectInterface("ncmesh1".to_string()));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut switched = false;
    while Instant::now() < deadline {
        let st = backend.snapshot_state();
        if st.selected_interface.as_deref() == Some("ncmesh1")
            && st.snapshot.overlay_ipv6_prefix == "fd6e::/16"
        {
            switched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        switched,
        "switching interface must refresh snapshot for ncmesh1"
    );

    // Stop the local daemon (which removes vpnd.sock) and verify the desktop app
    // resets stale Connected state and reports a clean service-stopped message
    // instead of raw "No such file or directory".
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
    backend.send(BackendCommand::RefreshNow);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stopped_cleanly = false;
    while Instant::now() < deadline {
        let st = backend.snapshot_state();
        if !st.daemon_available
            && !st.snapshot.running
            && st.daemon_tunnels.is_empty()
            && st.share_uri.is_none()
            && st
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("Local ncmesh-vpnd service is stopped"))
        {
            assert!(
                !st.last_error
                    .as_deref()
                    .unwrap_or("")
                    .contains("No such file or directory"),
                "must not leak raw ENOENT OS error string"
            );
            stopped_cleanly = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        stopped_cleanly,
        "stopping local daemon must clear stale Connected state cleanly"
    );

    drop(backend);
}
