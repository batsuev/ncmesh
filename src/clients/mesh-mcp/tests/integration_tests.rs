use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ncmesh_mcp::allowlist::ExposeAllowlist;
use ncmesh_mcp::bridge::{resolve_bridge_endpoint, serve_bridge};
use ncmesh_mcp::http::HttpServer;
use ncmesh_mcp::mcp::McpBackend;
#[cfg(unix)]
use ncmesh_mcp::mcp::serve_stdio;
use ncmesh_mcp::pool::{IdentityPool, PoolConfig};
use ncmesh_mcp::settings::McpSettings;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn test_settings() -> McpSettings {
    McpSettings::default()
        .with_default_use_default_relays(false)
        .with_default_listen_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
}

fn make_pool(dir: &TempDir, allow_rules: &[String]) -> Arc<IdentityPool> {
    let settings = test_settings();
    let allowlist = ExposeAllowlist::from_raw_rules(allow_rules, &settings).unwrap();
    Arc::new(
        IdentityPool::open(PoolConfig {
            state_root: dir.path().to_path_buf(),
            allowlist,
            vpnd_socket: None,
            settings,
        })
        .unwrap(),
    )
}

#[tokio::test]
async fn two_identities_pair_local_ping_message_and_never_leak_private_uri() {
    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);

    pool.identity_create("alice", false, true, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("bob", false, true, false, Some(false))
        .await
        .unwrap();

    let pair_res = pool.mesh_pair_local("alice", "bob", true).await.unwrap();
    assert_eq!(pair_res["ok"], true);
    assert_eq!(pair_res["connected"], true);

    // Security invariant: mesh_pair_local must NEVER expose private ncmesh:// URIs.
    let pair_str = pair_res.to_string();
    assert!(!pair_str.contains("ncmesh://"), "leaked URI: {pair_str}");
    assert!(!pair_str.contains("priv_"), "leaked priv token: {pair_str}");
    assert!(
        pair_str.len() < 1024,
        "unexpectedly large response (possible contact key leak): {} bytes",
        pair_str.len()
    );

    // Authenticated diagnostic ping over PQ session.
    let ping_res = pool.mesh_ping("alice", "bob").await.unwrap();
    assert_eq!(ping_res["ok"], true);
    assert!(ping_res["rtt_ms"].as_u64().is_some());

    // Authenticated agent messaging round-trip.
    let send_res = pool
        .mesh_send_message("alice", "bob", "hello from alice over pq mesh")
        .await
        .unwrap();
    assert_eq!(send_res["ok"], true);

    let mut received = Vec::new();
    for _ in 0..40 {
        let read_res = pool
            .mesh_read_messages("bob", Some(10), false)
            .await
            .unwrap();
        let msgs = read_res["messages"].as_array().unwrap();
        if !msgs.is_empty() {
            received = msgs.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(received.len(), 1);
    assert_eq!(received[0]["text"], "hello from alice over pq mesh");
    assert_eq!(received[0]["from_name"], "alice");

    // Clear inbox drains messages.
    let drained = pool
        .mesh_read_messages("bob", Some(10), true)
        .await
        .unwrap();
    assert_eq!(drained["messages"].as_array().unwrap().len(), 1);
    let empty = pool
        .mesh_read_messages("bob", Some(10), false)
        .await
        .unwrap();
    assert!(empty["messages"].as_array().unwrap().is_empty());

    // Diagnostics resource is redacted (no private URI / seed leaks).
    let diag = pool
        .read_resource("ncmesh://identities/alice/diagnostics")
        .await
        .unwrap();
    assert!(diag.text.contains("identity: alice"));
    assert!(!diag.text.contains("ncmesh://"));

    pool.shutdown_all().await;
}

#[tokio::test]
async fn tunnel_expose_deny_by_default_and_allowlisted_tcp_echo_round_trip() {
    // Spawn local loopback TCP echo server.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 1. Default pool (empty allowlist) MUST deny tunnel_expose_tcp and non-loopback bind.
    let deny_dir = TempDir::new().unwrap();
    let deny_pool = make_pool(&deny_dir, &[]);
    deny_pool
        .identity_create("client", false, true, false, Some(false))
        .await
        .unwrap();
    deny_pool
        .identity_create("server", false, true, false, Some(false))
        .await
        .unwrap();
    let paired = deny_pool
        .mesh_pair_local("client", "server", true)
        .await
        .unwrap();
    assert_eq!(paired["connected"], true);

    let expose_denied = deny_pool
        .tunnel_expose_tcp("server", 7000, &echo_addr.to_string())
        .await
        .unwrap_err();
    assert!(
        expose_denied.contains("denied by default"),
        "unexpected error: {expose_denied}"
    );

    let bind_denied = deny_pool
        .tunnel_forward_tcp("client", "server", 7000, Some("0.0.0.0:0"))
        .await
        .unwrap_err();
    assert!(
        bind_denied.contains("non-loopback"),
        "unexpected error: {bind_denied}"
    );
    deny_pool.shutdown_all().await;

    // 2. Allowlisted pool permits exact target and completes real PQ-encrypted TCP echo.
    let allow_dir = TempDir::new().unwrap();
    let allow_pool = make_pool(&allow_dir, &[echo_addr.to_string()]);
    allow_pool
        .identity_create("client", false, true, false, Some(false))
        .await
        .unwrap();
    allow_pool
        .identity_create("server", false, true, false, Some(false))
        .await
        .unwrap();
    let paired = allow_pool
        .mesh_pair_local("client", "server", true)
        .await
        .unwrap();
    assert_eq!(paired["connected"], true);

    // Other port on same host is still denied.
    let other_port = if echo_addr.port() == 65535 {
        echo_addr.port() - 1
    } else {
        echo_addr.port() + 1
    };
    assert!(
        allow_pool
            .tunnel_expose_tcp("server", 7001, &format!("127.0.0.1:{other_port}"))
            .await
            .is_err()
    );

    let exp = allow_pool
        .tunnel_expose_tcp("server", 7000, &echo_addr.to_string())
        .await
        .unwrap();
    let exp_id = exp["tunnel"]["tunnel_id"].as_str().unwrap().to_string();

    let fwd = allow_pool
        .tunnel_forward_tcp("client", "server", 7000, None)
        .await
        .unwrap();
    let fwd_id = fwd["tunnel"]["tunnel_id"].as_str().unwrap().to_string();
    let fwd_bind = fwd["tunnel"]["local_bind"].as_str().unwrap().to_string();
    assert!(fwd_bind.starts_with("127.0.0.1:"));

    // Connect TCP client to forwarded loopback port and round-trip bytes over MeshStreamMux!
    let mut tcp = tokio::net::TcpStream::connect(&fwd_bind).await.unwrap();
    let msg = b"post-quantum-mesh-stream-echo-12345";
    tcp.write_all(msg).await.unwrap();
    let mut reply = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut reply))
        .await
        .expect("echo timed out")
        .expect("echo read failed");
    assert_eq!(&reply, msg);
    drop(tcp);

    let all_tunnels = allow_pool.tunnel_list(None).await.unwrap();
    assert_eq!(all_tunnels["tunnels"].as_array().unwrap().len(), 2);

    allow_pool.tunnel_close("client", &fwd_id).await.unwrap();
    allow_pool.tunnel_close("server", &exp_id).await.unwrap();

    let after_close = allow_pool.tunnel_list(None).await.unwrap();
    assert!(after_close["tunnels"].as_array().unwrap().is_empty());

    allow_pool.shutdown_all().await;
    echo_task.abort();
}

#[tokio::test]
async fn dns_bind_unbind_and_cleanup_on_unpair() {
    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);
    pool.identity_create("alice", false, true, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("bob", false, true, false, Some(false))
        .await
        .unwrap();
    pool.mesh_pair_local("alice", "bob", true).await.unwrap();

    let b1 = pool.dns_bind("alice", "api", "bob").await.unwrap();
    assert_eq!(b1["fqdn"], "api.mesh");
    let b2 = pool
        .dns_bind("alice", "db.staging.mesh", "bob")
        .await
        .unwrap();
    assert_eq!(b2["label"], "db.staging");
    assert_eq!(b2["fqdn"], "db.staging.mesh");

    // Invalid DNS label rejected.
    assert!(pool.dns_bind("alice", "-bad..label", "bob").await.is_err());

    let listed = pool.dns_list("alice").await.unwrap();
    assert_eq!(listed["dns_bindings"].as_array().unwrap().len(), 2);

    pool.dns_unbind("alice", "api").await.unwrap();
    let after_unbind = pool.dns_list("alice").await.unwrap();
    assert_eq!(after_unbind["dns_bindings"].as_array().unwrap().len(), 1);

    // Unpairing bob automatically removes bob's remaining DNS bindings.
    pool.mesh_unpair("alice", "bob").await.unwrap();
    let after_unpair = pool.dns_list("alice").await.unwrap();
    assert!(after_unpair["dns_bindings"].as_array().unwrap().is_empty());

    pool.shutdown_all().await;
}

#[tokio::test]
async fn backup_export_import_round_trip_and_raw_passphrase_rejection() {
    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);
    let created = pool
        .identity_create("alice", false, true, false, Some(false))
        .await
        .unwrap();
    let orig_node_id = created["identity"]["node_id"].as_str().unwrap().to_string();

    // Raw passphrase argument MUST be rejected on both export and import.
    let err_exp = pool
        .call_tool(
            "identity_export_backup",
            json!({
                "identity": "alice",
                "out_path": dir.path().join("bad.ncmesh-id").display().to_string(),
                "passphrase": "raw-secret-not-allowed",
                "passphrase_env": "NCMESH_MCP_TEST_UNUSED"
            }),
        )
        .await
        .unwrap_err();
    assert!(err_exp.contains("forbidden"));

    let err_imp = pool
        .call_tool(
            "identity_import_backup",
            json!({
                "name": "bob",
                "in_path": dir.path().join("bad.ncmesh-id").display().to_string(),
                "passphrase": "raw-secret-not-allowed",
                "passphrase_env": "NCMESH_MCP_TEST_UNUSED"
            }),
        )
        .await
        .unwrap_err();
    assert!(err_imp.contains("forbidden"));

    let env_name = "NCMESH_MCP_ITEST_BACKUP_PW";
    // SAFETY: unique test-only env variable used strictly inside this test.
    unsafe {
        std::env::set_var(env_name, "correct-horse-battery-staple-99");
    }

    let backup_path = dir.path().join("alice.ncmesh-id");
    let exp = pool
        .identity_export_backup("alice", &backup_path.display().to_string(), env_name)
        .await
        .unwrap();
    assert_eq!(exp["node_id"], orig_node_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "exported backup must be 0600");
    }

    let imp = pool
        .identity_import_backup(
            "alice-restored",
            &backup_path.display().to_string(),
            env_name,
            false,
        )
        .await
        .unwrap();
    assert_eq!(imp["imported_node_id"], orig_node_id);
    assert_eq!(imp["identity"]["node_id"], orig_node_id);

    unsafe {
        std::env::remove_var(env_name);
    }
    pool.shutdown_all().await;
}

#[tokio::test]
async fn ephemeral_wiped_on_stop_cannot_delete_default_and_enforces_cap() {
    let dir = TempDir::new().unwrap();
    let settings = test_settings().with_max_identities(3);
    let pool = Arc::new(
        IdentityPool::open(PoolConfig {
            state_root: dir.path().to_path_buf(),
            allowlist: ExposeAllowlist::deny_all(),
            vpnd_socket: None,
            settings,
        })
        .unwrap(),
    );

    // Cannot delete primary default identity.
    assert!(pool.identity_delete("default").await.is_err());

    // Create 1 derived + 1 ephemeral (hits cap of 3: default + worker-1 + eph-1).
    pool.identity_create("worker-1", false, false, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("eph-1", true, true, false, Some(false))
        .await
        .unwrap();
    // 4th identity exceeds max_identities(3).
    assert!(
        pool.identity_create("overflow", false, false, false, Some(false))
            .await
            .is_err()
    );

    // Stopping ephemeral identity wipes it and removes it from pool.
    let stop_res = pool.identity_stop("eph-1").await.unwrap();
    assert_eq!(stop_res["wiped"], true);
    assert!(pool.identity_status("eph-1").await.is_err());

    // Now a new slot is available again.
    pool.identity_create("worker-2", false, false, false, Some(false))
        .await
        .unwrap();
    pool.identity_delete("worker-2").await.unwrap();
    assert!(pool.identity_status("worker-2").await.is_err());

    pool.shutdown_all().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_stdio_jsonrpc_and_0600_daemon_socket_round_trip() {
    use ncmesh_mcp::daemon::{DaemonClient, DaemonServer};
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);
    let sock_path = dir.path().join("ncmesh-mcp.sock");

    let server = DaemonServer::bind(&sock_path, test_settings()).unwrap();
    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "daemon socket must be 0600");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let pool_bg = Arc::clone(&pool);
    let server_task = tokio::spawn(async move {
        let _ = server
            .run(pool_bg, async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let client = Arc::new(DaemonClient::new(&sock_path, test_settings()));
    let script = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"identity_create","arguments":{"name":"alpha","auto_start":false}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ncmesh://identities/alpha/status"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"ncmesh://identities/alpha/diagnostics"}}"#,
        "\n"
    );

    let mut out = Vec::new();
    serve_stdio(
        tokio::io::BufReader::new(script.as_bytes()),
        &mut out,
        client,
        test_settings(),
    )
    .await
    .unwrap();

    let text = String::from_utf8(out).unwrap();
    let responses: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), 6);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[2]["result"]["isError"], false);

    let resources = responses[3]["result"]["resources"].as_array().unwrap();
    assert!(
        resources
            .iter()
            .any(|r| r["uri"] == "ncmesh://identities/alpha/status")
    );
    assert!(
        resources
            .iter()
            .any(|r| r["uri"] == "ncmesh://identities/alpha/diagnostics")
    );
    let alpha_status: Value = serde_json::from_str(
        responses[4]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(alpha_status["name"], "alpha");
    assert!(
        responses[5]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("identity: alpha")
    );

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    pool.shutdown_all().await;
}

#[cfg(unix)]
#[tokio::test]
async fn vpnd_passthrough_forwards_dns_status_and_diagnostics() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::UnixListener;

    let dir = TempDir::new().unwrap();
    let vpnd_sock = dir.path().join("vpnd.sock");
    let listener = UnixListener::bind(&vpnd_sock).unwrap();

    let mock_vpnd = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let resp = match req["action"].as_str().unwrap_or("") {
                "get_snapshot" => json!({ "ok": true, "node_name": "vpnd-host" }).to_string(),
                "get_diagnostics" => {
                    // Multi-byte UTF-8 payload to verify char-boundary-safe truncation.
                    format!("vpnd diagnostics {}", "🔒".repeat(20_000))
                }
                "share_uri" => {
                    assert_eq!(req["permanent_private"], json!(false));
                    assert_eq!(req["include_relays"], json!(true));
                    json!({ "ok": true, "uri": "ncmesh://public-test" }).to_string()
                }
                "ping_peer" => {
                    assert_eq!(req["peer_id"], json!("deadbeef"));
                    json!({ "ok": true }).to_string()
                }
                "remove_peer" => {
                    assert_eq!(req["peer_id"], json!("deadbeef"));
                    json!({ "ok": true }).to_string()
                }
                "bind_dns_name" => json!({
                    "ok": true,
                    "label": req["label"],
                    "peer_id": req["peer_id"]
                })
                .to_string(),
                "list_dns_bindings" => json!({
                    "ok": true,
                    "dns_bindings": [{ "label": "api", "fqdn": "api.mesh" }]
                })
                .to_string(),
                "unbind_dns_name" => json!({ "ok": true }).to_string(),
                _ => json!({ "ok": false, "error": "unsupported" }).to_string(),
            };
            let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
            let _ = w.shutdown().await;
        }
    });

    let pool = Arc::new(
        IdentityPool::open(PoolConfig {
            state_root: dir.path().join("pool"),
            allowlist: ExposeAllowlist::deny_all(),
            vpnd_socket: Some(vpnd_sock),
            settings: test_settings(),
        })
        .unwrap(),
    );

    let list = pool.identity_list().await.unwrap();
    assert!(
        list["identities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["name"] == "vpnd")
    );

    let st = pool.identity_status("vpnd").await.unwrap();
    assert_eq!(st["node_name"], "vpnd-host");

    let diag = pool
        .read_resource("ncmesh://identities/vpnd/diagnostics")
        .await
        .unwrap();
    assert!(diag.text.starts_with("vpnd diagnostics "));
    assert!(diag.text.len() <= test_settings().mcp().max_diagnostics_bytes());

    let shared = pool.mesh_share_uri("vpnd", true, false).await.unwrap();
    assert_eq!(shared["uri"], "ncmesh://public-test");

    let pinged = pool.mesh_ping("vpnd", "deadbeef").await.unwrap();
    assert_eq!(pinged["ok"], true);

    let unpaired = pool.mesh_unpair("vpnd", "deadbeef").await.unwrap();
    assert_eq!(unpaired["ok"], true);

    let bind = pool.dns_bind("vpnd", "api", "deadbeef").await.unwrap();
    assert_eq!(bind["label"], "api");

    let dns_list = pool.dns_list("vpnd").await.unwrap();
    assert_eq!(dns_list["dns_bindings"][0]["fqdn"], "api.mesh");

    let unbind = pool.dns_unbind("vpnd", "api").await.unwrap();
    assert_eq!(unbind["ok"], true);

    let _ = mock_vpnd.await;
    pool.shutdown_all().await;
}

#[tokio::test]
async fn share_uri_pair_uri_relays_and_relay_only_round_trip() {
    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);
    pool.identity_create("alpha", false, true, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("beta", false, true, false, Some(false))
        .await
        .unwrap();

    // Update relay settings and toggle relay_only cleanly.
    let relays = pool
        .mesh_set_relays(
            "alpha",
            Some(vec!["127.0.0.1:4433".to_string()]),
            Some(vec!["127.0.0.1:4434".to_string()]),
            Some(false),
        )
        .await
        .unwrap();
    assert_eq!(relays["udp_relays"][0], "127.0.0.1:4433");
    assert_eq!(relays["tcp_relays"][0], "127.0.0.1:4434");

    let ro = pool.mesh_set_relay_only("alpha", true).await.unwrap();
    assert_eq!(ro["relay_only"], true);
    assert_eq!(ro["restarted"], true);
    let ro_off = pool.mesh_set_relay_only("alpha", false).await.unwrap();
    assert_eq!(ro_off["relay_only"], false);

    // Permanent share URI + pair_uri + redacted diagnostics check.
    let shared = pool.mesh_share_uri("beta", false, true).await.unwrap();
    let perm_uri = shared["uri"].as_str().unwrap();
    assert!(perm_uri.starts_with("ncmesh://"));
    let redacted = shared["redacted_uri"].as_str().unwrap();
    assert!(redacted.contains("priv_"));
    assert_ne!(redacted, perm_uri);

    let paired = pool.mesh_pair_uri("alpha", perm_uri).await.unwrap();
    assert_eq!(paired["ok"], true);
    assert_eq!(paired["redacted_uri"], redacted);

    // Diagnostics MUST NOT contain the raw permanent URI.
    let diag = pool
        .read_resource("ncmesh://identities/alpha/diagnostics")
        .await
        .unwrap();
    assert!(!diag.text.contains(perm_uri));

    pool.shutdown_all().await;
}

#[tokio::test]
async fn single_master_key_registry_persistence_wrapped_import_and_dns_reload() {
    let dir = TempDir::new().unwrap();
    let pool1 = make_pool(&dir, &[]);

    let created_a = pool1
        .identity_create("svc-a", false, true, false, Some(false))
        .await
        .unwrap();
    let node_a = created_a["identity"]["node_id"]
        .as_str()
        .unwrap()
        .to_string();

    let created_b = pool1
        .identity_create("svc-b", false, true, false, Some(false))
        .await
        .unwrap();
    let node_b = created_b["identity"]["node_id"]
        .as_str()
        .unwrap()
        .to_string();

    pool1.mesh_pair_local("svc-a", "svc-b", true).await.unwrap();
    pool1.dns_bind("svc-a", "backend", "svc-b").await.unwrap();

    // Export svc-b and import into a master-key-wrapped slot 'svc-b-copy' (stopped).
    let env_name = "NCMESH_MCP_ITEST_RELOAD_PW";
    unsafe {
        std::env::set_var(env_name, "single-master-key-test-passphrase");
    }
    let backup_path = dir.path().join("svc-b.ncmesh-id");
    pool1
        .identity_export_backup("svc-b", &backup_path.display().to_string(), env_name)
        .await
        .unwrap();
    let imported = pool1
        .identity_import_backup(
            "svc-b-copy",
            &backup_path.display().to_string(),
            env_name,
            false,
        )
        .await
        .unwrap();
    assert_eq!(imported["imported_node_id"], node_b);
    unsafe {
        std::env::remove_var(env_name);
    }

    // Stop all identities in pool1: child/imported plaintext .crypto_seed files MUST be wiped!
    pool1.shutdown_all().await;
    drop(pool1);

    // Master seed & identities.tsv exist; wrapped seed exists for imported slot; NO plaintext child seeds!
    assert!(dir.path().join(".crypto_seed").is_file());
    assert!(dir.path().join("identities.tsv").is_file());
    assert!(
        dir.path()
            .join("identities/svc-b-copy/.wrapped_seed")
            .is_file()
    );
    assert!(
        !dir.path()
            .join("identities/svc-a/seed/.crypto_seed")
            .exists(),
        "stopped derived identity must not leave plaintext .crypto_seed on disk"
    );
    assert!(
        !dir.path()
            .join("identities/svc-b-copy/seed/.crypto_seed")
            .exists(),
        "stopped imported identity must not leave plaintext .crypto_seed on disk"
    );

    // Reopen pool from the same state_root: deterministic NodeIds & persisted DNS bindings survive!
    let pool2 = make_pool(&dir, &[]);
    let st_a = pool2.identity_status("svc-a").await.unwrap();
    assert_eq!(st_a["node_id"], node_a);
    let dns_a = pool2.dns_list("svc-a").await.unwrap();
    let bindings = dns_a["dns_bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["fqdn"], "backend.mesh");
    assert_eq!(bindings[0]["node_id"], node_b);

    // Starting the wrapped imported identity unwraps seamlessly with the same master seed and matches NodeId!
    let started_copy = pool2.identity_start("svc-b-copy").await.unwrap();
    assert_eq!(started_copy["identity"]["node_id"], node_b);
    assert_eq!(started_copy["identity"]["running"], true);

    pool2.shutdown_all().await;
}

async fn share_direct_permanent_uri(pool: &IdentityPool, identity: &str) -> String {
    let status = pool.identity_status(identity).await.unwrap();
    let listen_addr: SocketAddr = status["listen_addr"]
        .as_str()
        .expect("identity must be running with listen_addr")
        .parse()
        .unwrap();
    let raw = pool.mesh_share_uri(identity, false, true).await.unwrap()["uri"]
        .as_str()
        .unwrap()
        .to_string();
    ncmesh::MeshAddress::parse(&raw)
        .unwrap()
        .with_direct_addrs([listen_addr])
        .to_uri()
}

async fn wait_peer_connected_in_status(
    pool: &IdentityPool,
    identity: &str,
    peer_name: &str,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(st) = pool.identity_status(identity).await
            && let Some(peers) = st["peers"].as_array()
            && peers
                .iter()
                .any(|p| p["name"] == peer_name && p["connected"] == true)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

async fn wait_peer_disconnected_in_status(
    pool: &IdentityPool,
    identity: &str,
    peer_name: &str,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(st) = pool.identity_status(identity).await
            && let Some(peers) = st["peers"].as_array()
            && peers
                .iter()
                .all(|p| p["name"] != peer_name || p["connected"] == false)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

#[tokio::test]
async fn unpair_tears_down_forward_tunnel_and_session_blocks_reconnect_and_allows_repair() {
    // Spawn local loopback TCP echo server.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[echo_addr.to_string()]);
    pool.identity_create("alice", false, true, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("bob", false, true, false, Some(false))
        .await
        .unwrap();
    let paired = pool.mesh_pair_local("alice", "bob", true).await.unwrap();
    assert_eq!(paired["connected"], true);

    // Expose echo on bob and open a forward_tcp tunnel on alice -> bob.
    pool.tunnel_expose_tcp("bob", 7100, &echo_addr.to_string())
        .await
        .unwrap();
    let fwd = pool
        .tunnel_forward_tcp("alice", "bob", 7100, None)
        .await
        .unwrap();
    let fwd_bind = fwd["tunnel"]["local_bind"].as_str().unwrap().to_string();

    // Open a live TCP connection through the forward tunnel and verify echo works.
    let mut live_tcp = tokio::net::TcpStream::connect(&fwd_bind).await.unwrap();
    let probe = b"revocation-live-stream-check";
    live_tcp.write_all(probe).await.unwrap();
    let mut reply = vec![0u8; probe.len()];
    tokio::time::timeout(Duration::from_secs(5), live_tcp.read_exact(&mut reply))
        .await
        .expect("initial echo timed out")
        .expect("initial echo read failed");
    assert_eq!(&reply, probe);

    // Capture alice's direct loopback permanent URI before unpair so bob can actively try to reconnect.
    let alice_uri = share_direct_permanent_uri(&pool, "alice").await;

    // Unpair bob from alice: must close forward tunnel, disconnect session/streams, and revoke bob.
    let unpair_res = pool.mesh_unpair("alice", "bob").await.unwrap();
    assert_eq!(unpair_res["ok"], true);
    assert_eq!(unpair_res["closed_tunnels"], 1);

    // Forward tunnel listener must be closed and removed from alice's tunnel list.
    let alice_tunnels = pool.tunnel_list(Some("alice")).await.unwrap();
    assert!(alice_tunnels["tunnels"].as_array().unwrap().is_empty());
    assert!(
        tokio::net::TcpStream::connect(&fwd_bind).await.is_err(),
        "forward_tcp listener should be closed after mesh_unpair"
    );

    // The already-open TCP stream must terminate promptly due to mux.disconnect_peer.
    let mut eof_buf = [0u8; 16];
    let stream_closed = tokio::time::timeout(Duration::from_secs(3), live_tcp.read(&mut eof_buf))
        .await
        .expect("active proxied stream did not close after mesh_unpair");
    assert!(
        matches!(stream_closed, Ok(0) | Err(_)),
        "expected EOF or error on torn-down stream, got {stream_closed:?}"
    );
    drop(live_tcp);

    // Revoked peer bob attempts to reconnect via URI and send a message -> MUST be blocked!
    let _ = pool.mesh_pair_uri("bob", &alice_uri).await;
    let _ = pool
        .mesh_send_message("bob", "alice", "blocked-after-revocation")
        .await;
    tokio::time::sleep(Duration::from_millis(450)).await;

    let alice_status = pool.identity_status("alice").await.unwrap();
    assert!(
        alice_status["peers"].as_array().unwrap().is_empty(),
        "revoked peer must never be re-inserted into alice's router"
    );
    assert_eq!(alice_status["revoked_peer_count"], 1);
    let alice_inbox = pool
        .mesh_read_messages("alice", Some(10), false)
        .await
        .unwrap();
    assert!(
        alice_inbox["messages"].as_array().unwrap().is_empty(),
        "revoked peer must never deliver messages to alice"
    );

    // Explicit re-pair via mesh_pair_local clears revocation and restores connectivity.
    let repaired_local = pool.mesh_pair_local("alice", "bob", true).await.unwrap();
    assert_eq!(repaired_local["connected"], true);
    let alice_status_after = pool.identity_status("alice").await.unwrap();
    assert_eq!(alice_status_after["revoked_peer_count"], 0);
    let ping_after_local = pool.mesh_ping("alice", "bob").await.unwrap();
    assert_eq!(ping_after_local["ok"], true);

    // Unpair again, then explicitly re-pair via mesh_pair_uri (removing bob from revoked_peers).
    pool.mesh_unpair("alice", "bob").await.unwrap();
    assert_eq!(
        pool.identity_status("alice").await.unwrap()["revoked_peer_count"],
        1
    );
    // Wait for bob to process RECORD_CLOSE so the fresh handshake does not race the closing session.
    assert!(
        wait_peer_disconnected_in_status(&pool, "bob", "alice", Duration::from_secs(5)).await,
        "bob should observe disconnect after alice unpairs"
    );
    let bob_uri = share_direct_permanent_uri(&pool, "bob").await;
    let repaired_uri = pool.mesh_pair_uri("alice", &bob_uri).await.unwrap();
    assert_eq!(repaired_uri["ok"], true);
    assert_eq!(
        pool.identity_status("alice").await.unwrap()["revoked_peer_count"],
        0
    );

    // Wait for PQ handshake to re-establish via URI and verify ping succeeds.
    assert!(
        wait_peer_connected_in_status(&pool, "alice", "bob", Duration::from_secs(5)).await,
        "explicit re-pair via mesh_pair_uri should reconnect"
    );
    assert_eq!(pool.mesh_ping("alice", "bob").await.unwrap()["ok"], true);

    pool.shutdown_all().await;
    echo_task.abort();
}

#[tokio::test]
async fn inbound_pairing_lock_blocks_unknown_peers_permits_paired_and_persists() {
    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);
    pool.identity_create("alice", false, true, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("bob", false, true, false, Some(false))
        .await
        .unwrap();
    pool.identity_create("charlie", false, true, false, Some(false))
        .await
        .unwrap();

    // Pair alice & bob first.
    let paired = pool.mesh_pair_local("alice", "bob", true).await.unwrap();
    assert_eq!(paired["connected"], true);
    assert_eq!(pool.mesh_ping("alice", "bob").await.unwrap()["ok"], true);

    // Enable Lock Pairing (inbound_pairing_allowed = false) via MCP tool dispatch.
    let locked = pool
        .call_tool(
            "mesh_set_inbound_pairing_allowed",
            json!({ "identity": "alice", "allowed": false }),
        )
        .await
        .unwrap();
    assert_eq!(locked["inbound_pairing_allowed"], false);
    assert_eq!(
        pool.identity_status("alice").await.unwrap()["inbound_pairing_allowed"],
        false
    );

    // Unknown peer charlie attempts inbound pairing via alice's direct loopback URI -> MUST be blocked.
    let alice_uri = share_direct_permanent_uri(&pool, "alice").await;
    let _ = pool.mesh_pair_uri("charlie", &alice_uri).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let alice_status = pool.identity_status("alice").await.unwrap();
    let alice_peers = alice_status["peers"].as_array().unwrap();
    assert_eq!(
        alice_peers.len(),
        1,
        "unknown peer charlie must be blocked when inbound_pairing_allowed is false"
    );
    assert_eq!(alice_peers[0]["name"], "bob");

    let charlie_status = pool.identity_status("charlie").await.unwrap();
    assert!(
        charlie_status["peers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["connected"] == false),
        "charlie must not achieve an active session with locked alice"
    );

    // Kick paired peer bob via mesh_disconnect_peer (without revoking) -> bob remains paired
    // and can reconnect even while alice has inbound_pairing_allowed = false.
    let kicked = pool
        .call_tool(
            "mesh_disconnect_peer",
            json!({ "identity": "alice", "peer": "bob" }),
        )
        .await
        .unwrap();
    assert_eq!(kicked["ok"], true);
    assert_eq!(
        pool.identity_status("alice").await.unwrap()["revoked_peer_count"],
        0
    );

    // Wait for bob to process alice's RECORD_CLOSE before reconnecting; otherwise bob's
    // connect_address can observe the still-open local session as a no-op right before
    // RECORD_CLOSE tears it down.
    assert!(
        wait_peer_disconnected_in_status(&pool, "bob", "alice", Duration::from_secs(5)).await,
        "bob should observe disconnect after alice calls mesh_disconnect_peer"
    );

    // Bob reconnects to locked alice (allowed because bob is already in paired_peers).
    pool.mesh_pair_uri("bob", &alice_uri).await.unwrap();
    assert!(
        wait_peer_connected_in_status(&pool, "bob", "alice", Duration::from_secs(5)).await,
        "paired peer bob must remain permitted when inbound_pairing_allowed is false"
    );
    assert_eq!(pool.mesh_ping("bob", "alice").await.unwrap()["ok"], true);

    // Explicit local pairing by alice with charlie while locked must still succeed
    // because mesh_pair_local pre-inserts peer_id into paired_peers before connect_address.
    let explicit_pair = pool
        .mesh_pair_local("alice", "charlie", true)
        .await
        .unwrap();
    assert_eq!(explicit_pair["connected"], true);
    assert_eq!(
        pool.mesh_ping("alice", "charlie").await.unwrap()["ok"],
        true
    );

    // Verify AccessPolicy persists across pool reload.
    pool.shutdown_all().await;
    drop(pool);
    let pool2 = make_pool(&dir, &[]);
    assert_eq!(
        pool2.identity_status("alice").await.unwrap()["inbound_pairing_allowed"],
        false
    );
    pool2.shutdown_all().await;
}

#[tokio::test]
async fn bridge_stdio_to_http_server_end_to_end_round_trip() {
    let dir = TempDir::new().unwrap();
    let pool = make_pool(&dir, &[]);
    let settings = test_settings();

    let server = HttpServer::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        settings.clone(),
    )
    .await
    .unwrap();
    let endpoint_url = server.endpoint_url();

    // Write local-mcp.json endpoint file and resolve via resolve_bridge_endpoint.
    let endpoint_file = dir.path().join("local-mcp.json");
    std::fs::write(
        &endpoint_file,
        serde_json::to_string(&json!({ "url": endpoint_url })).unwrap(),
    )
    .unwrap();
    let endpoint = resolve_bridge_endpoint(None, Some(&endpoint_file)).unwrap();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let backend: Arc<dyn McpBackend> = Arc::clone(&pool) as Arc<dyn McpBackend>;
    let server_task = tokio::spawn(async move {
        server
            .run(backend, async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let script = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"identity_create","arguments":{"name":"bridged-agent","auto_start":false}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"identity_list","arguments":{}}}"#,
        "\n"
    );

    let mut out = Vec::new();
    serve_bridge(
        tokio::io::BufReader::new(script.as_bytes()),
        &mut out,
        &endpoint,
        &settings,
    )
    .await
    .unwrap();

    let text = String::from_utf8(out).unwrap();
    let responses: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    // 4 requests + 1 silent 202 notification -> exactly 4 JSON-RPC response lines.
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "ncmesh-mcp");

    assert_eq!(responses[1]["id"], 2);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    assert!(
        tools.iter().any(|t| t["name"] == "mesh_disconnect_peer"),
        "tools/list must include mesh_disconnect_peer"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"] == "mesh_set_inbound_pairing_allowed"),
        "tools/list must include mesh_set_inbound_pairing_allowed"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"] == "mesh_set_community_relays_enabled"),
        "tools/list must include mesh_set_community_relays_enabled"
    );

    let toggled = pool
        .call_tool(
            "mesh_set_community_relays_enabled",
            json!({ "identity": "bridged-agent", "enabled": true }),
        )
        .await
        .unwrap();
    assert_eq!(toggled["community_relays_enabled"], true);
    assert_eq!(
        pool.identity_status("bridged-agent").await.unwrap()["community_relays_enabled"],
        true
    );

    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"]["isError"], false);

    assert_eq!(responses[3]["id"], 4);
    assert_eq!(responses[3]["result"]["isError"], false);
    let list_text = responses[3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(list_text.contains("bridged-agent"));

    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
    pool.shutdown_all().await;
}
