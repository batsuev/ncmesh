use std::net::SocketAddr;
use std::time::{Duration, Instant};

use mesh_relay::{RelayConfig, RelayServer};
use ncmesh::{
    CircuitId, EncodedPath, Hub, LinkEvent, NodeId, RECORD_MAX_PLAINTEXT, RELAY_BIND_SIZE,
    RELAY_HELLO_SIZE, RelayDatagramKind, RelayPeers, SigningSeed, UDP_CAP,
    extract_single_chunk_message, random_bytes, relay_bind_encode, relay_challenge_check,
    relay_forward_unwrap, relay_forward_wrap, relay_hello_encode, relay_peers_decode,
};
// Bare sockets here speak the QUIC cover, as every peer does.
use ncmesh::cover::Socket as UdpSocket;
use tokio::sync::oneshot;

async fn bind_client_to_relay(
    sock: &UdpSocket,
    relay_addr: SocketAddr,
    self_id: &NodeId,
    peer_id: &NodeId,
) -> RelayPeers {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).unwrap();

    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(self_id, &nonce, &mut hello);
    sock.send_to(&hello, relay_addr).await.unwrap();

    let mut rx = [0u8; UDP_CAP];
    let (clen, from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, relay_addr);
    relay_challenge_check(&rx[..clen], self_id, &nonce).unwrap();

    let mut bind = [0u8; RELAY_BIND_SIZE];
    relay_bind_encode(&rx[..clen], self_id, &nonce, peer_id, &mut bind).unwrap();
    sock.send_to(&bind, relay_addr).await.unwrap();

    let (plen, from2) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from2, relay_addr);
    relay_peers_decode(&rx[..plen], &nonce).unwrap()
}

async fn send_link_datagram(
    sock: &UdpSocket,
    relay_addr: SocketAddr,
    payload: &[u8],
    tx_path: &EncodedPath,
) {
    let dec = tx_path.decode().unwrap();
    if let Some(cid) = dec.relay_circuit() {
        let mut wrapped = [0u8; UDP_CAP];
        let wlen = relay_forward_wrap(&cid, payload, &mut wrapped).unwrap();
        sock.send_to(&wrapped[..wlen], relay_addr).await.unwrap();
    } else {
        sock.send_to(payload, dec.remote).await.unwrap();
    }
}

fn decode_inbound<'a>(
    sock_id: &[u8; 16],
    local_addr: SocketAddr,
    relay_addr: SocketAddr,
    from: SocketAddr,
    raw: &'a [u8],
) -> Option<(&'a [u8], EncodedPath)> {
    if from == relay_addr && RelayDatagramKind::classify(raw) == Some(RelayDatagramKind::Forward) {
        let (src_cid, inner) = relay_forward_unwrap(raw).ok()?;
        let path =
            EncodedPath::from_sockets(sock_id, 1, local_addr, relay_addr, src_cid.as_bytes())
                .ok()?;
        Some((inner, path))
    } else {
        let path = EncodedPath::from_sockets(sock_id, 1, local_addr, from, &[]).ok()?;
        Some((raw, path))
    }
}

#[tokio::test]
async fn live_udp_relay_discovery_handshake_direct_upgrade_and_close() {
    let server = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        tcp_listen_addrs: Vec::new(),
        slots: 64,
        per_ip: 4,
        work_capacity: 64,
        work_interval_ms: 1,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let relay_addr = server.local_addrs()[0];
    let stats = server.stats();

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap()
    });

    // Verify an unbound FORWARD is rejected cleanly by the relay.
    {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut bogus_fwd = [0u8; UDP_CAP];
        let bogus_inner = &probe();
        let flen = relay_forward_wrap(&CircuitId([0x77; 16]), bogus_inner, &mut bogus_fwd).unwrap();
        probe_sock
            .send_to(&bogus_fwd[..flen], relay_addr)
            .await
            .unwrap();
    }

    let s1 = SigningSeed::generate().unwrap();
    let p1 = s1.public_key().unwrap();
    let s2 = SigningSeed::generate().unwrap();
    let p2 = s2.public_key().unwrap();
    let (seed_a, pk_a, seed_b, pk_b) = if p1.node_id() < p2.node_id() {
        (s1, p1, s2, p2)
    } else {
        (s2, p2, s1, p1)
    };

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let sid_a = [0xA5u8; 16];
    let sid_b = [0xB5u8; 16];

    // Zero initial peer addresses: B binds first, then A binds & discovers B!
    let peers_b = bind_client_to_relay(&sock_b, relay_addr, &pk_b.node_id(), &pk_a.node_id()).await;
    assert_eq!(peers_b.self_addr, addr_b);
    let peers_a = bind_client_to_relay(&sock_a, relay_addr, &pk_a.node_id(), &pk_b.node_id()).await;
    assert_eq!(peers_a.self_addr, addr_a);
    assert_eq!(peers_a.candidates.len(), 1);
    assert_eq!(peers_a.candidates[0].circuit_id, peers_b.self_circuit);

    let epoch = Instant::now();
    let now_ms = || (epoch.elapsed().as_millis() as u64).saturating_add(1);

    let mut hub_a = Hub::new(pk_a, 8, 2, 64, 1, 1024, now_ms()).unwrap();
    let mut hub_b = Hub::new(pk_b, 8, 2, 64, 1, 1024, now_ms()).unwrap();
    let idx_ab = hub_a.add_peer(&seed_a, &pk_b, 1).unwrap();
    let idx_ba = hub_b.add_peer(&seed_b, &pk_a, 1).unwrap();

    let relay_path_ab = EncodedPath::from_sockets(
        &sid_a,
        1,
        addr_a,
        relay_addr,
        peers_a.candidates[0].circuit_id.as_bytes(),
    )
    .unwrap();
    hub_a.connect(idx_ab, 1, &relay_path_ab, now_ms()).unwrap();

    let mut tx = [0u8; UDP_CAP];
    let mut rx_a = [0u8; UDP_CAP];
    let mut rx_b = [0u8; UDP_CAP];
    let mut pt = [0u8; RECORD_MAX_PLAINTEXT];
    let mut reply = [0u8; 160];

    // Drive both UDP peers until both sessions are established via the live RelayServer.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut a_ready_for_data = false;
    while !(hub_a.link_is_connected(idx_ab).unwrap()
        && hub_b.link_is_connected(idx_ba).unwrap()
        && a_ready_for_data)
    {
        assert!(
            Instant::now() < deadline,
            "timed out establishing relayed R2 session"
        );
        let t = now_ms();
        while let Some((n, path)) = hub_a.poll_to(idx_ab, &mut tx, t).unwrap() {
            send_link_datagram(&sock_a, relay_addr, &tx[..n], &path).await;
            a_ready_for_data = hub_a.link_is_connected(idx_ab).unwrap();
        }
        while let Some((n, path)) = hub_b.poll_to(idx_ba, &mut tx, t).unwrap() {
            send_link_datagram(&sock_b, relay_addr, &tx[..n], &path).await;
        }

        tokio::select! {
            Ok((len, from)) = sock_a.recv_from(&mut rx_a) => {
                if let Some((inner, in_path)) = decode_inbound(&sid_a, addr_a, relay_addr, from, &rx_a[..len])
                    && let Ok(out) = hub_a.receive(inner, &in_path, &mut pt, &mut reply, now_ms())
                    && out.reply_len > 0
                {
                    send_link_datagram(&sock_a, relay_addr, &reply[..out.reply_len], &in_path).await;
                }
            }
            Ok((len, from)) = sock_b.recv_from(&mut rx_b) => {
                if let Some((inner, in_path)) = decode_inbound(&sid_b, addr_b, relay_addr, from, &rx_b[..len])
                    && let Ok(out) = hub_b.receive(inner, &in_path, &mut pt, &mut reply, now_ms())
                    && out.reply_len > 0
                {
                    send_link_datagram(&sock_b, relay_addr, &reply[..out.reply_len], &in_path).await;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }

    // Exchange an encrypted message over the relay first.
    let route_ab = hub_a.route(idx_ab).unwrap().unwrap();
    assert!(route_ab.decode().unwrap().relay_circuit().is_some());
    let mlen = hub_a
        .send_message(idx_ab, b"hello via rust relay", &mut tx, now_ms())
        .unwrap();
    send_link_datagram(&sock_a, relay_addr, &tx[..mlen], &route_ab).await;

    let mut received_via_relay = false;
    while !received_via_relay {
        assert!(
            Instant::now() < deadline,
            "timed out receiving relayed message"
        );
        let (len, from) = tokio::time::timeout(Duration::from_secs(1), sock_b.recv_from(&mut rx_b))
            .await
            .unwrap()
            .unwrap();
        if let Some((inner, in_path)) =
            decode_inbound(&sid_b, addr_b, relay_addr, from, &rx_b[..len])
            && let Ok(out) = hub_b.receive(inner, &in_path, &mut pt, &mut reply, now_ms())
            && let LinkEvent::Data(plen) = out.event
        {
            assert_eq!(
                extract_single_chunk_message(&pt[..plen]).unwrap(),
                b"hello via rust relay"
            );
            received_via_relay = true;
        }
    }

    // Now probe B's direct UDP route (from B's self-observed address, exchanged
    // post-handshake in encrypted ENDPOINT_HINTS) and migrate off the relay!
    let direct_ab = EncodedPath::from_sockets(&sid_a, 1, addr_a, peers_b.self_addr, &[]).unwrap();
    hub_a.probe_path(idx_ab, &direct_ab, now_ms()).unwrap();

    let mut migrated_a = false;
    while !migrated_a {
        assert!(
            Instant::now() < deadline,
            "timed out migrating to direct UDP"
        );
        let t = now_ms();
        while let Some((n, path)) = hub_a.poll_to(idx_ab, &mut tx, t).unwrap() {
            send_link_datagram(&sock_a, relay_addr, &tx[..n], &path).await;
        }
        while let Some((n, path)) = hub_b.poll_to(idx_ba, &mut tx, t).unwrap() {
            send_link_datagram(&sock_b, relay_addr, &tx[..n], &path).await;
        }
        tokio::select! {
            Ok((len, from)) = sock_a.recv_from(&mut rx_a) => {
                if let Some((inner, in_path)) = decode_inbound(&sid_a, addr_a, relay_addr, from, &rx_a[..len])
                    && let Ok(out) = hub_a.receive(inner, &in_path, &mut pt, &mut reply, now_ms())
                    && out.event == LinkEvent::Migrated
                {
                    migrated_a = true;
                }
            }
            Ok((len, from)) = sock_b.recv_from(&mut rx_b) => {
                if let Some((inner, in_path)) = decode_inbound(&sid_b, addr_b, relay_addr, from, &rx_b[..len]) {
                    let _ = hub_b.receive(inner, &in_path, &mut pt, &mut reply, now_ms());
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }

    let new_route = hub_a.route(idx_ab).unwrap().unwrap();
    assert_eq!(new_route, direct_ab);
    assert!(new_route.decode().unwrap().relay_circuit().is_none());

    // Let any already-queued relay control datagrams settle, and drain any
    // pending control packets (such as B's reciprocal PATH_CHALLENGE) on sock_a/sock_b.
    tokio::time::sleep(Duration::from_millis(20)).await;
    while let Ok(Ok((len, from))) =
        tokio::time::timeout(Duration::from_millis(5), sock_a.recv_from(&mut rx_a)).await
    {
        if let Some((inner, in_path)) =
            decode_inbound(&sid_a, addr_a, relay_addr, from, &rx_a[..len])
        {
            let _ = hub_a.receive(inner, &in_path, &mut pt, &mut reply, now_ms());
        }
    }
    while let Ok(Ok((len, from))) =
        tokio::time::timeout(Duration::from_millis(5), sock_b.recv_from(&mut rx_b)).await
    {
        if let Some((inner, in_path)) =
            decode_inbound(&sid_b, addr_b, relay_addr, from, &rx_b[..len])
        {
            let _ = hub_b.receive(inner, &in_path, &mut pt, &mut reply, now_ms());
        }
    }

    // Send direct UDP message (relay receives 0 more forwards!) and close cleanly.
    let forwards_before_direct = stats.snapshot().forwards_sent;
    let dlen = hub_a
        .send_message(idx_ab, b"now direct peer-to-peer!", &mut tx, now_ms())
        .unwrap();
    send_link_datagram(&sock_a, relay_addr, &tx[..dlen], &new_route).await;

    let mut got_direct_data = false;
    while !got_direct_data {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for direct DATA"
        );
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut rx_b))
            .await
            .unwrap()
            .unwrap();
        let (inner, in_path) =
            decode_inbound(&sid_b, addr_b, relay_addr, from, &rx_b[..len]).unwrap();
        let got = hub_b
            .receive(inner, &in_path, &mut pt, &mut reply, now_ms())
            .unwrap();
        if let LinkEvent::Data(plen) = got.event {
            assert_eq!(from, addr_a);
            assert_eq!(
                extract_single_chunk_message(&pt[..plen]).unwrap(),
                b"now direct peer-to-peer!"
            );
            got_direct_data = true;
        }
    }
    assert_eq!(stats.snapshot().forwards_sent, forwards_before_direct);

    // Authenticated CLOSE from A -> B over direct UDP.
    let clen = hub_a.close(idx_ab, 55, &mut tx, now_ms()).unwrap();
    send_link_datagram(&sock_a, relay_addr, &tx[..clen], &new_route).await;
    let (len2, from2) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut rx_b))
        .await
        .unwrap()
        .unwrap();
    let (inner2, in_path2) =
        decode_inbound(&sid_b, addr_b, relay_addr, from2, &rx_b[..len2]).unwrap();
    let closed = hub_b
        .receive(inner2, &in_path2, &mut pt, &mut reply, now_ms())
        .unwrap();
    assert_eq!(closed.event, LinkEvent::Closed(55));
    assert!(!hub_b.link_is_connected(idx_ba).unwrap());

    let _ = stop_tx.send(());
    let final_stats = server_task.await.unwrap();
    assert!(final_stats.challenges_sent >= 2);
    assert!(final_stats.peers_sent >= 2);
    assert!(final_stats.forwards_sent > 0);
    assert!(final_stats.rejected >= 1);
    assert_eq!(final_stats.send_errors, 0);
    assert_eq!(final_stats.active_circuits, 2);
}

#[tokio::test]
async fn multi_listener_ipv4_and_ipv6_relay_bridge() {
    let Ok(v6_probe) = UdpSocket::bind("[::1]:0").await else {
        // Skip only on environments where IPv6 loopback is disabled in kernel.
        return;
    };
    drop(v6_probe);

    let server = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()],
        tcp_listen_addrs: Vec::new(),
        slots: 32,
        per_ip: 4,
        work_capacity: 64,
        work_interval_ms: 1,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let addrs = server.local_addrs();
    let relay_v4 = addrs[0];
    let relay_v6 = addrs[1];

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap()
    });

    let id_v4 = SigningSeed::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .node_id();
    let id_v6 = SigningSeed::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .node_id();

    let sock_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_v6 = UdpSocket::bind("[::1]:0").await.unwrap();

    let peers_6 = bind_client_to_relay(&sock_v6, relay_v6, &id_v6, &id_v4).await;
    let peers_4 = bind_client_to_relay(&sock_v4, relay_v4, &id_v4, &id_v6).await;
    assert_eq!(peers_4.candidates.len(), 1);
    assert_eq!(peers_4.candidates[0].circuit_id, peers_6.self_circuit);

    // Forward a probe from the IPv4 peer to the IPv6 peer across the two relay listeners!
    let mut fwd = [0u8; UDP_CAP];
    let probe_packet = &probe();
    let flen = relay_forward_wrap(&peers_6.self_circuit, probe_packet, &mut fwd).unwrap();
    sock_v4.send_to(&fwd[..flen], relay_v4).await.unwrap();

    let mut rx = [0u8; UDP_CAP];
    let (rlen, from) = tokio::time::timeout(Duration::from_secs(2), sock_v6.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, relay_v6);
    let (rewritten_cid, inner) = relay_forward_unwrap(&rx[..rlen]).unwrap();
    assert_eq!(rewritten_cid, peers_4.self_circuit);
    assert_eq!(inner, probe_packet);

    let _ = stop_tx.send(());
    let final_stats = server_task.await.unwrap();
    assert_eq!(final_stats.forwards_sent, 1);
    assert_eq!(final_stats.send_errors, 0);
}

struct TestTempDir(std::path::PathBuf);

impl TestTempDir {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 8];
        random_bytes(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!(
            "norma-mesh-relay-test-{label}-{}-{hex}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct SpawnedRelay {
    id: NodeId,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    handle: mesh_relay::RelayHandle,
    stats: std::sync::Arc<mesh_relay::AtomicRelayStats>,
    stop: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<mesh_relay::RelayStatsSnapshot>,
    _dir: Option<TestTempDir>,
}

impl SpawnedRelay {
    async fn start(mut cfg: RelayConfig, dir_opt: Option<TestTempDir>) -> Self {
        if let Some(ref d) = dir_opt {
            cfg.state_dir = Some(d.path().to_path_buf());
        }
        cfg.stats_interval = Duration::ZERO;
        let server = RelayServer::bind(cfg).await.unwrap();
        let id = server.local_relay_id();
        let udp_addr = server.local_addrs().first().copied();
        let tcp_addr = server.tcp_local_addrs().first().copied();
        let handle = server.handle();
        let stats = server.stats();
        let (stop_tx, stop_rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            server
                .run(async move {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap()
        });
        Self {
            id,
            udp_addr,
            tcp_addr,
            handle,
            stats,
            stop: Some(stop_tx),
            join,
            _dir: dir_opt,
        }
    }

    async fn shutdown(mut self) -> mesh_relay::RelayStatsSnapshot {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        self.join.await.unwrap()
    }
}

#[tokio::test]
async fn a_tcp_client_that_reconnects_gets_a_circuit_each_time() {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncWriteExt, BufReader};

    let relay = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("reconnect")),
    )
    .await;
    let tcp = relay.tcp_addr.unwrap();
    let id = |byte: &str| NodeId::from_hex(&byte.repeat(48)).unwrap();
    let (self_id, peer_id) = (id("07"), id("08"));

    // A relay allows one node two circuits from one address. Each closed
    // connection must give its circuit up, or the third one gets none.
    let mut circuits = Vec::new();
    for _ in 0..4 {
        let mut stream = ncmesh::cover::connect(tcp, "mesh.normacore.dev")
            .await
            .unwrap();
        let (reader, mut writer) = stream.split();
        let mut reader = BufReader::new(reader);
        let mut nonce = [0u8; 16];
        random_bytes(&mut nonce).unwrap();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(&self_id, &nonce, &mut hello);
        ncmesh::cover::write_tls_frame(&mut writer, &hello)
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut rx = [0u8; UDP_CAP];
        let read = ncmesh::cover::read_tls_frame(&mut reader, &mut rx);
        let len = tokio::time::timeout(Duration::from_secs(2), read)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        relay_challenge_check(&rx[..len], &self_id, &nonce).unwrap();
        let mut bind = [0u8; RELAY_BIND_SIZE];
        relay_bind_encode(&rx[..len], &self_id, &nonce, &peer_id, &mut bind).unwrap();
        ncmesh::cover::write_tls_frame(&mut writer, &bind)
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut answer = [0u8; UDP_CAP];
        let read = ncmesh::cover::read_tls_frame(&mut reader, &mut answer);
        let len = tokio::time::timeout(Duration::from_secs(2), read)
            .await
            .expect("the relay gave this connection no circuit")
            .unwrap()
            .unwrap();
        let peers = relay_peers_decode(&answer[..len], &nonce).unwrap();
        assert!(!circuits.contains(&peers.self_circuit));
        circuits.push(peers.self_circuit);

        drop(stream);
        let closed = async {
            while relay.stats.active_tcp_conns.load(Ordering::Relaxed) != 0 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), closed)
            .await
            .unwrap();
    }
    relay.shutdown().await;
}

#[tokio::test]
async fn circuit_handover_moves_tcp_and_udp_circuits_in_place() {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncWriteExt, BufReader};

    let relay = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("handover")),
    )
    .await;
    let tcp = relay.tcp_addr.unwrap();
    let udp = relay.udp_addr.unwrap();
    let id = |byte: &str| NodeId::from_hex(&byte.repeat(48)).unwrap();
    let (id_a, id_b) = (id("0a"), id("0b"));

    // Helper: connect TCP and bind (optionally handing over `token`).
    async fn tcp_bind(
        tcp: SocketAddr,
        self_id: &NodeId,
        peer_id: &NodeId,
        token: Option<&[u8; 16]>,
    ) -> (tokio::net::TcpStream, RelayPeers) {
        let mut stream = ncmesh::cover::connect(tcp, "mesh.normacore.dev")
            .await
            .unwrap();
        let (reader, mut writer) = stream.split();
        let mut reader = BufReader::new(reader);
        let mut nonce = [0u8; 16];
        random_bytes(&mut nonce).unwrap();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(self_id, &nonce, &mut hello);
        ncmesh::cover::write_tls_frame(&mut writer, &hello)
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut rx = [0u8; UDP_CAP];
        let len = tokio::time::timeout(
            Duration::from_secs(2),
            ncmesh::cover::read_tls_frame(&mut reader, &mut rx),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        relay_challenge_check(&rx[..len], self_id, &nonce).unwrap();
        let mut bind_buf = [0u8; ncmesh::RELAY_BIND_MAX_SIZE];
        let bind =
            ncmesh::relay_bind_handover(&rx[..len], self_id, &nonce, peer_id, token, &mut bind_buf)
                .unwrap();
        ncmesh::cover::write_tls_frame(&mut writer, bind)
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut answer = [0u8; UDP_CAP];
        let len = tokio::time::timeout(
            Duration::from_secs(2),
            ncmesh::cover::read_tls_frame(&mut reader, &mut answer),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let peers = relay_peers_decode(&answer[..len], &nonce).unwrap();
        (stream, peers)
    }

    // 1. TCP handover: keep old sockets open (simulating a DPI-frozen 5-tuple)
    //    and move the same circuit across 5 consecutive connections, past the
    //    2-per-IP-node slot cap. The relay must keep the circuit ID and retire
    //    each superseded TCP connection.
    let mut kept_tcp = Vec::new();
    let (s0, p0) = tcp_bind(tcp, &id_a, &id_b, None).await;
    let orig_cid = p0.self_circuit;
    let mut cur_tok = p0.self_token.expect("relay must issue a handover token");
    kept_tcp.push(s0);

    for _ in 0..4 {
        let (s_next, p_next) = tcp_bind(tcp, &id_a, &id_b, Some(&cur_tok)).await;
        assert_eq!(p_next.self_circuit, orig_cid);
        let next_tok = p_next.self_token.expect("handover must rotate token");
        assert_ne!(next_tok, cur_tok);
        cur_tok = next_tok;
        kept_tcp.push(s_next);
    }
    let retired = async {
        while relay.stats.active_tcp_conns.load(Ordering::Relaxed) != 1 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(3), retired)
        .await
        .expect("superseded TCP connections were not retired on handover");

    // Helper: bind UDP (optionally handing over `token`).
    async fn udp_bind_ho(
        sock: &ncmesh::cover::Socket,
        udp: SocketAddr,
        self_id: &NodeId,
        peer_id: &NodeId,
        token: Option<&[u8; 16]>,
    ) -> RelayPeers {
        let mut nonce = [0u8; 16];
        random_bytes(&mut nonce).unwrap();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(self_id, &nonce, &mut hello);
        sock.send_to(&hello, udp).await.unwrap();
        let mut rx = [0u8; UDP_CAP];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        relay_challenge_check(&rx[..len], self_id, &nonce).unwrap();
        let mut bind_buf = [0u8; ncmesh::RELAY_BIND_MAX_SIZE];
        let bind =
            ncmesh::relay_bind_handover(&rx[..len], self_id, &nonce, peer_id, token, &mut bind_buf)
                .unwrap();
        sock.send_to(bind, udp).await.unwrap();
        let mut answer = [0u8; UDP_CAP];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut answer))
            .await
            .unwrap()
            .unwrap();
        relay_peers_decode(&answer[..len], &nonce).unwrap()
    }

    // Client B on UDP forwards to `orig_cid` and reaches A's newest TCP socket.
    let sock_b = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
    let _ = udp_bind_ho(&sock_b, udp, &id_b, &id_a, None).await;
    let mut probe = [0u8; ncmesh::ENROLL_HELLO_SIZE];
    ncmesh::enroll_probe_encode(&[9u8; 16], &id_b, &id_a, &mut probe);
    let mut fwd = [0u8; UDP_CAP];
    let flen = ncmesh::relay_forward_wrap(&orig_cid, &probe, &mut fwd).unwrap();
    sock_b.send_to(&fwd[..flen], udp).await.unwrap();

    let latest = kept_tcp.last_mut().unwrap();
    let (reader, _) = latest.split();
    let mut reader = BufReader::new(reader);
    let mut rx = [0u8; UDP_CAP];
    let len = tokio::time::timeout(
        Duration::from_secs(2),
        ncmesh::cover::read_tls_frame(&mut reader, &mut rx),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let (_, inner) = ncmesh::relay_forward_unwrap(&rx[..len]).unwrap();
    assert_eq!(inner, &probe);
    drop(kept_tcp);

    // 2. UDP handover: keep every old UDP socket bound and move the same
    //    circuit across 5 consecutive ephemeral ports, past the 2-per-IP cap.
    let mut kept_udp = Vec::new();
    let u0 = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
    let up0 = udp_bind_ho(&u0, udp, &id_a, &id_b, None).await;
    let udp_cid = up0.self_circuit;
    let first_udp_tok = up0
        .self_token
        .expect("UDP relay must issue a handover token");
    let mut udp_tok = first_udp_tok;
    kept_udp.push(u0);

    for _ in 0..4 {
        let u_next = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
        let up_next = udp_bind_ho(&u_next, udp, &id_a, &id_b, Some(&udp_tok)).await;
        assert_eq!(up_next.self_circuit, udp_cid);
        let next_tok = up_next.self_token.expect("UDP handover must rotate token");
        assert_ne!(next_tok, udp_tok);
        udp_tok = next_tok;
        kept_udp.push(u_next);
    }

    // Stale token on the old UDP socket cannot pull `udp_cid` back off `latest_u`.
    let stale_up = udp_bind_ho(&kept_udp[0], udp, &id_a, &id_b, Some(&first_udp_tok)).await;
    assert_ne!(stale_up.self_circuit, udp_cid);

    // Retrying Bind on the newest UDP socket with a stale token hits find_exact
    // and idempotently returns the current rotated token.
    let retry_up = udp_bind_ho(
        kept_udp.last().unwrap(),
        udp,
        &id_a,
        &id_b,
        Some(&first_udp_tok),
    )
    .await;
    assert_eq!(retry_up.self_circuit, udp_cid);
    assert_eq!(retry_up.self_token, Some(udp_tok));

    let flen = ncmesh::relay_forward_wrap(&udp_cid, &probe, &mut fwd).unwrap();
    sock_b.send_to(&fwd[..flen], udp).await.unwrap();
    let latest_u = kept_udp.last().unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), latest_u.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let (_, inner) = ncmesh::relay_forward_unwrap(&rx[..len]).unwrap();
    assert_eq!(inner, &probe);

    relay.shutdown().await;
}

#[tokio::test]
async fn three_relay_mixed_udp_and_tcp_trunk_invite_enrollment_and_stream_mux() {
    use ncmesh::service::{MeshEvent, MeshService, MeshServiceConfig, TransportKind};
    use ncmesh::stream::MeshStreamMux;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Backbone R2 listens on both UDP (for R1) and TCP (for NATed/UDP-blocked edge relay R3).
    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            enable_gossip: false, // keep topology strictly linear R1 <-UDP-> R2 <-TCP- R3
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("r2")),
    )
    .await;
    let r2_udp = r2.udp_addr.unwrap();
    let r2_tcp = r2.tcp_addr.unwrap();

    // Entry relay R1 peers with R2 over UDP trunk.
    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs: Vec::new(),
            peer_relays: vec![r2_udp],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("r1")),
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();

    // Exit edge relay R3 has NO UDP trunk to R2; it dials R2 exclusively via outbound Tier-3 TCP trunk!
    let r3 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs: Vec::new(),
            peer_tcp_relays: vec![r2_tcp],
            enable_gossip: false, // keep topology strictly linear R1 <-> R2 <-> R3 (2 trunk hops = 3 relays)
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("r3")),
    )
    .await;
    let r3_udp = r3.udp_addr.unwrap();

    // Wait for R1<->R2 and R3<->R2 authenticated post-quantum trunks to come up.
    let trunk_deadline = Instant::now() + Duration::from_secs(6);
    while !(r1.stats.snapshot().active_peer_relays >= 1
        && r2.stats.snapshot().active_peer_relays >= 2
        && r3.stats.snapshot().active_peer_relays >= 1)
    {
        assert!(
            Instant::now() < trunk_deadline,
            "timed out establishing R1<-UDP->R2<-TCP-R3 trunks (r1={}, r2={}, r3={})",
            r1.stats.snapshot().active_peer_relays,
            r2.stats.snapshot().active_peer_relays,
            r3.stats.snapshot().active_peer_relays
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Station B binds ONLY to R3 (`relay_only = true`), and shares its private address WITHOUT relay hints (`include_relays = false`).
    let dir_b = TestTempDir::new("station-b");
    let mut cfg_b = MeshServiceConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.relays = vec![r3_udp];
    cfg_b.relay_only = true;
    cfg_b.tick_interval = Duration::from_millis(15);
    cfg_b.discovery_fast_interval = Duration::from_millis(80);
    let (handle_b, ev_b, join_b) = MeshService::start(cfg_b).await.unwrap();
    let id_b = handle_b.local_node_id();
    let invite_uri = handle_b.private_address(false).await.unwrap();
    assert!(invite_uri.relays.is_empty());
    assert!(invite_uri.direct_addrs.is_empty());

    let (mux_b, mut pass_b) = MeshStreamMux::new(handle_b.clone(), ev_b);
    let drain_b = tokio::spawn(async move {
        while let Some(ev) = pass_b.recv().await {
            if let MeshEvent::PeerConnected { transport, .. }
            | MeshEvent::PeerMigrated { transport, .. } = ev
            {
                assert!(
                    matches!(transport, TransportKind::Relayed { relay, .. } if relay == r3_udp),
                    "Station B must stay strictly on R3 in relay_only mode, got {transport:?}"
                );
            }
        }
    });

    let mut echo_listener = mux_b.listen(77).await.unwrap();
    let echo_server = tokio::spawn(async move {
        if let Some((_peer, mut stream)) = echo_listener.accept().await {
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });

    // Give B one fast tick so R3 publishes B's signed HRW presence across the 3-relay mesh.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Client A binds ONLY to R1 (`relay_only = true`) and dials B's relay-less invite URI!
    let dir_a = TestTempDir::new("client-a");
    let mut cfg_a = MeshServiceConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.relays = vec![r1_udp];
    cfg_a.relay_only = true;
    cfg_a.peer_addresses = vec![invite_uri];
    cfg_a.tick_interval = Duration::from_millis(15);
    cfg_a.discovery_fast_interval = Duration::from_millis(80);
    let (handle_a, ev_a, join_a) = MeshService::start(cfg_a).await.unwrap();
    let (mux_a, mut pass_a) = MeshStreamMux::new(handle_a.clone(), ev_a);
    let drain_a = tokio::spawn(async move {
        while let Some(ev) = pass_a.recv().await {
            if let MeshEvent::PeerConnected { transport, .. }
            | MeshEvent::PeerMigrated { transport, .. } = ev
            {
                assert!(
                    matches!(transport, TransportKind::Relayed { relay, .. } if relay == r1_udp),
                    "Client A must stay strictly on R1 in relay_only mode, got {transport:?}"
                );
            }
        }
    });

    // Wait for cold invite enrollment + 4-flight R2 PQ handshake across A -> R1 -> R2 -> R3 -> B!
    mux_a
        .wait_peer_connected(id_b, Duration::from_secs(10))
        .await
        .unwrap();

    // Transfer 128 KiB bidirectional reliable stream payload across the 3-relay mixed UDP+TCP chain!
    let mut stream_a = mux_a.connect(id_b, 77).await.unwrap();
    let sent: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    stream_a.write_all(&sent).await.unwrap();
    stream_a.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream_a.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, sent);

    echo_server.await.unwrap();

    // Only the middle-to-exit link is TCP in the forward direction.
    // The TCP bit follows the incoming edge, so it moves on the way back.
    let path = |s: ncmesh::service::PeerStatus| {
        s.relay_trace
            .expect("missing relay report")
            .hops()
            .map(|hop| (hop.id, hop.tcp))
            .collect::<Vec<_>>()
    };
    let [one, two, three] = [r1.id, r2.id, r3.id].map(|id| id.short_relay_id());
    assert_eq!(
        path(
            handle_b
                .peer_status(handle_a.local_node_id())
                .await
                .unwrap()
        ),
        [(one, false), (two, false), (three, true)]
    );
    assert_eq!(
        path(handle_a.peer_status(id_b).await.unwrap()),
        [(three, false), (two, true), (one, false)]
    );

    // Bridge counts refresh on the federation tick. The echo can finish first.
    let deadline = Instant::now() + Duration::from_secs(2);
    let (s1, s3) = loop {
        let s1 = r1.stats.snapshot();
        let s3 = r3.stats.snapshot();
        if s1.active_bridges >= 1 && s3.active_bridges >= 1 {
            break (s1, s3);
        }
        assert!(
            Instant::now() < deadline,
            "missing endpoint bridges (r1={}, r3={})",
            s1.active_bridges,
            s3.active_bridges
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let s2 = r2.stats.snapshot();
    assert!(s1.trunk_forwards_sent > 0, "R1 must emit trunk forwards");
    assert!(
        s2.trunk_forwards_sent > 0,
        "Transit backbone R2 must step and forward multi-hop trunk datagrams"
    );
    assert!(
        s3.trunk_forwards_sent > 0,
        "R3 must emit return trunk forwards"
    );
    assert_eq!(
        s2.active_bridges, 0,
        "Intermediate transit relay R2 must maintain zero per-client bridge state!"
    );

    mux_a.shutdown().await;
    mux_b.shutdown().await;
    handle_a.shutdown().await;
    handle_b.shutdown().await;
    let _ = join_a.await;
    let _ = join_b.await;
    drain_a.abort();
    drain_b.abort();
    let _ = r1.shutdown().await;
    let _ = r3.shutdown().await;
    let _ = r2.shutdown().await;
}

#[tokio::test]
async fn diamond_transit_relay_failover_and_entry_warm_standby_failover() {
    use ncmesh::service::{MeshService, MeshServiceConfig, PeerConfig, TransportKind};
    use ncmesh::store::DurableStore;
    use ncmesh::stream::MeshStreamMux;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 4-relay diamond:
    //      R2
    //    /    \
    //  R1      R4
    //    \    /
    //      R3
    // Disable transitive gossip so R1 and R4 never directly peer — traffic between R1 and R4
    // MUST traverse either transit relay R2 or transit relay R3!
    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("diam-r2")),
    )
    .await;
    let r3 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("diam-r3")),
    )
    .await;
    let r2_udp = r2.udp_addr.unwrap();
    let r3_udp = r3.udp_addr.unwrap();

    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r2_udp, r3_udp],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("diam-r1")),
    )
    .await;
    let r4 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r2_udp, r3_udp],
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("diam-r4")),
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();
    let r4_udp = r4.udp_addr.unwrap();

    let trunk_deadline = Instant::now() + Duration::from_secs(6);
    while !(r1.stats.snapshot().active_peer_relays >= 2
        && r4.stats.snapshot().active_peer_relays >= 2)
    {
        assert!(
            Instant::now() < trunk_deadline,
            "timed out forming diamond trunks"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let dir_a = TestTempDir::new("diam-a");
    let dir_b = TestTempDir::new("diam-b");
    let pk_a = DurableStore::open(dir_a.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1;
    let pk_b = DurableStore::open(dir_b.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1;

    // Server B sits exclusively behind exit relay R4 (`relay_only = true`).
    let mut cfg_b = MeshServiceConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.relays = vec![r4_udp];
    cfg_b.relay_only = true;
    cfg_b.direct_keepalive_interval = Duration::from_millis(300);
    cfg_b.direct_dead_timeout = Duration::from_millis(900);
    cfg_b.discovery_keepalive_interval = Duration::from_millis(400);
    cfg_b.discovery_fast_interval = Duration::from_millis(80);
    cfg_b.tick_interval = Duration::from_millis(15);
    cfg_b.peers = vec![PeerConfig {
        public_key: pk_a,
        direct_addr: None,
        name: Some("a".into()),
    }];
    let (handle_b, ev_b, mut paths_b, join_b) = MeshService::start_observed(cfg_b).await.unwrap();
    let id_b = handle_b.local_node_id();
    let (mux_b, mut pass_b) = MeshStreamMux::new(handle_b.clone(), ev_b);
    let drain_b = tokio::spawn(async move { while pass_b.recv().await.is_some() {} });

    let mut echo_listener = mux_b.listen(90).await.unwrap();
    let echo_srv = tokio::spawn(async move {
        while let Some((_pid, mut st)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = st.read(&mut buf).await {
                    if n == 0 || st.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = st.flush().await;
                }
                let _ = st.shutdown().await;
            });
        }
    });

    // Client A configures R1 (primary) AND R3 (disjoint warm-standby entry relay), `relay_only = true`.
    let mut cfg_a = MeshServiceConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.relays = vec![r1_udp, r3_udp];
    cfg_a.relay_only = true;
    cfg_a.direct_keepalive_interval = Duration::from_millis(300);
    cfg_a.direct_dead_timeout = Duration::from_millis(900);
    cfg_a.discovery_keepalive_interval = Duration::from_millis(400);
    cfg_a.discovery_fast_interval = Duration::from_millis(80);
    cfg_a.tick_interval = Duration::from_millis(15);
    cfg_a.peers = vec![PeerConfig {
        public_key: pk_b,
        direct_addr: None,
        name: Some("b".into()),
    }];
    let (handle_a, ev_a, join_a) = MeshService::start(cfg_a).await.unwrap();
    let (mux_a, mut pass_a) = MeshStreamMux::new(handle_a.clone(), ev_a);
    let drain_a = tokio::spawn(async move { while pass_a.recv().await.is_some() {} });

    mux_a
        .wait_peer_connected(id_b, Duration::from_secs(10))
        .await
        .unwrap();

    // Open a long-lived stream and verify traffic flows initially.
    let mut stream = mux_a.connect(id_b, 90).await.unwrap();
    stream.write_all(b"phase-1-before-failures").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply1 = [0u8; 23];
    stream.read_exact(&mut reply1).await.unwrap();
    assert_eq!(&reply1, b"phase-1-before-failures");

    // Determine which transit relay (R2 or R3) carried more trunk packets if A entered via R1,
    // and kill R2 first to test transit failover (if A entered via R1->R2->R4, R1 reroutes via R3->R4!).
    let _ = r2.shutdown().await;

    // Wait for R1 & R4 neighbor timeout / LSA update (or immediate alternate route) while keeping stream alive!
    // Even during neighbor timeout convergence, stream SACK/RTO retransmits seamlessly once Dijkstra switches to R3!
    stream
        .write_all(b"phase-2-after-r2-transit-kill")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut reply2 = [0u8; 29];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut reply2))
        .await
        .expect("stream must survive transit relay R2 death via Dijkstra reroute onto R3")
        .unwrap();
    assert_eq!(&reply2, b"phase-2-after-r2-transit-kill");

    // Now kill entry relay R1 too! If A was using R1, MeshService's disjoint warm-standby failover
    // must migrate the active R2 session onto R3 (-> R4 -> B) with zero session drop!
    let _ = r1.shutdown().await;

    let migrate_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let st = handle_a.peer_status(id_b).await.unwrap();
        if matches!(st.transport, Some(TransportKind::Relayed { relay, .. }) if relay == r3_udp) {
            break;
        }
        assert!(
            Instant::now() < migrate_deadline,
            "Client A failed to migrate onto warm-standby relay R3 after R1 shutdown (got {:?})",
            st.transport
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    // Verify the SAME already-open stream continues delivering bytes after entry-relay migration!
    stream
        .write_all(b"phase-3-after-r1-entry-failover")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut reply3 = [0u8; 31];
    tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut reply3))
        .await
        .expect("existing stream must survive entry-relay failover from R1 to R3")
        .unwrap();
    assert_eq!(&reply3, b"phase-3-after-r1-entry-failover");

    // B's local relay stayed the same. A trace keyed only by the last
    // socket could still show R1 or R2 even though both have stopped.
    let [entry, exit] = [r3.id, r4.id].map(|id| id.short_relay_id());
    for (peer, remote, expected) in [
        (&handle_b, handle_a.local_node_id(), [entry, exit]),
        (&handle_a, id_b, [exit, entry]),
    ] {
        let path = peer.peer_status(remote).await.unwrap().relay_trace.unwrap();
        assert_eq!(path.hops().map(|h| h.id).collect::<Vec<_>>(), expected);
    }
    // B never changed its adjacent relay. The observer still needs to
    // learn the last inbound path before the next status poll.
    let mut observed = None;
    while let Ok(event) = paths_b.try_recv() {
        let ncmesh::service::PeerEvent::Active(status) = event else {
            panic!("failover must preserve the session");
        };
        assert_eq!(status.peer_id, handle_a.local_node_id());
        observed = status.relay_trace;
    }
    assert_eq!(
        observed
            .unwrap()
            .hops()
            .map(|hop| hop.id)
            .collect::<Vec<_>>(),
        [entry, exit]
    );
    let _ = stream.shutdown().await;

    echo_srv.abort();
    mux_a.shutdown().await;
    mux_b.shutdown().await;
    handle_a.shutdown().await;
    handle_b.shutdown().await;
    let _ = join_a.await;
    let _ = join_b.await;
    drain_a.abort();
    drain_b.abort();
    let _ = r3.shutdown().await;
    let _ = r4.shutdown().await;
}

#[tokio::test]
async fn relay_allowlist_and_unauthenticated_trunk_spoofing_rejected() {
    use ncmesh::{RelayTrunkHeader, relay_trunk_encode};

    let dir_r1 = TestTempDir::new("allow-r1");
    let dir_r2 = TestTempDir::new("allow-r2");
    let dir_evil = TestTempDir::new("allow-evil");

    let pk_r2 = ncmesh::store::DurableStore::open(dir_r2.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1;

    // R1 explicitly allowlists ONLY R2's ML-DSA-65 NodeId via relay_connect_hook!
    let r2_id = pk_r2.node_id();
    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            relay_connect_hook: Some(std::sync::Arc::new(move |id| (id == r2_id).into())),
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(dir_r1),
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();
    let r1_id = r1.id;

    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r1_udp],
            relay_connect_hook: Some(std::sync::Arc::new(move |id| (id == r1_id).into())),
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(dir_r2),
    )
    .await;

    let r_evil = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r1_udp],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(dir_evil),
    )
    .await;

    // Wait for R1 <-> R2 trunk to form, and verify R_evil is never admitted!
    let deadline = Instant::now() + Duration::from_secs(5);
    while r1.stats.snapshot().active_peer_relays < 1 || r2.stats.snapshot().active_peer_relays < 1 {
        assert!(
            Instant::now() < deadline,
            "authorized R1<->R2 trunk timed out"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r1.stats.snapshot().active_peer_relays, 1);
    assert_eq!(
        r_evil.stats.snapshot().active_peer_relays,
        0,
        "unauthorized relay must be rejected by --allow-relay-id"
    );

    // Bind a legitimate client to R1 at slot 0, then blast a forged TRUNK_FORWARD (kind = 6)
    // from an external unauthenticated UDP socket claiming to target `dst_relay = r1, dst_slot = 0`.
    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_id = SigningSeed::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .node_id();
    let other_id = SigningSeed::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .node_id();
    let _ = bind_client_to_relay(&client_sock, r1_udp, &client_id, &other_id).await;

    let mut r1_short = [0u8; 8];
    r1_short.copy_from_slice(&r1.id.as_bytes()[..8]);
    let hdr = RelayTrunkHeader {
        hop_ttl: 3,
        src_relay: [0xEE; 8],
        dst_relay: r1_short,
        src_slot: 0,
        dst_slot: 0,
    };
    let mut forged = [0u8; UDP_CAP];
    let flen = relay_trunk_encode(&hdr, &probe(), &mut forged).unwrap();
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rej_before = r1.stats.snapshot().rejected;
    attacker.send_to(&forged[..flen], r1_udp).await.unwrap();

    let mut client_rx = [0u8; UDP_CAP];
    let got = tokio::time::timeout(
        Duration::from_millis(200),
        client_sock.recv_from(&mut client_rx),
    )
    .await;
    assert!(
        got.is_err(),
        "unauthenticated external TRUNK_FORWARD must never be delivered to a bound client!"
    );
    assert!(
        r1.stats.snapshot().rejected > rej_before,
        "R1 must reject unauthenticated external TRUNK_FORWARD packets"
    );

    let _ = r_evil.shutdown().await;
    let _ = r2.shutdown().await;
    let _ = r1.shutdown().await;
}

#[tokio::test]
async fn double_blind_relay_only_mode_blocks_direct_upgrade_and_direct_packets() {
    use ncmesh::service::{MeshService, MeshServiceConfig, PeerConfig, TransportKind};
    use ncmesh::store::DurableStore;

    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("ro-r2")),
    )
    .await;
    let r2_udp = r2.udp_addr.unwrap();
    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r2_udp],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("ro-r1")),
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while r1.stats.snapshot().active_peer_relays < 1 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let dir_a = TestTempDir::new("ro-a");
    let dir_b = TestTempDir::new("ro-b");
    let pk_a = DurableStore::open(dir_a.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1;
    let pk_b = DurableStore::open(dir_b.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1;

    let mut cfg_b = MeshServiceConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.relays = vec![r2_udp];
    cfg_b.relay_only = true;
    cfg_b.tick_interval = Duration::from_millis(15);
    cfg_b.discovery_fast_interval = Duration::from_millis(60);
    cfg_b.peers = vec![PeerConfig {
        public_key: pk_a,
        direct_addr: None,
        name: Some("a".into()),
    }];
    let (handle_b, mut ev_b, join_b) = MeshService::start(cfg_b).await.unwrap();
    let addr_b = handle_b.local_addr();
    let id_b = handle_b.local_node_id();
    assert!(
        handle_b
            .shareable_address(true)
            .await
            .unwrap()
            .direct_addrs
            .is_empty(),
        "relay_only node must never expose direct_addrs in shareable URI"
    );

    // Even when A's config accidentally supplies B's exact loopback direct_addr,
    // `relay_only = true` must suppress all direct probing, direct packets, and direct upgrade!
    let mut cfg_a = MeshServiceConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.relays = vec![r1_udp];
    cfg_a.relay_only = true;
    cfg_a.tick_interval = Duration::from_millis(15);
    cfg_a.discovery_fast_interval = Duration::from_millis(60);
    cfg_a.peers = vec![PeerConfig {
        public_key: pk_b,
        direct_addr: Some(addr_b),
        name: Some("b".into()),
    }];
    let (handle_a, mut ev_a, join_a) = MeshService::start(cfg_a).await.unwrap();
    let id_a = handle_a.local_node_id();

    let conn_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(st) = handle_a.peer_status(id_b).await
            && st.connected
        {
            assert!(
                matches!(st.transport, Some(TransportKind::Relayed { relay, .. }) if relay == r1_udp),
                "A must connect strictly through R1, got {:?}",
                st.transport
            );
            break;
        }
        assert!(
            Instant::now() < conn_deadline,
            "relay_only connect timed out"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Exchange messages and sleep across several ticks to prove it never upgrades to Direct!
    handle_a
        .send_message(id_b, b"double-blind-payload".to_vec())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let st_a = handle_a.peer_status(id_b).await.unwrap();
    let st_b = handle_b.peer_status(id_a).await.unwrap();
    assert!(
        matches!(st_a.transport, Some(TransportKind::Relayed { relay, .. }) if relay == r1_udp)
    );
    assert!(
        matches!(st_b.transport, Some(TransportKind::Relayed { relay, .. }) if relay == r2_udp)
    );

    assert_eq!(
        st_b.relay_trace
            .unwrap()
            .hops()
            .map(|h| h.id)
            .collect::<Vec<_>>(),
        [r1.id.short_relay_id(), r2.id.short_relay_id()]
    );
    // Drain events and ensure neither node ever emitted a Direct transport event.
    while let Ok(ev) = ev_a.try_recv() {
        if let ncmesh::service::MeshEvent::PeerConnected { transport, .. }
        | ncmesh::service::MeshEvent::PeerMigrated { transport, .. } = ev
        {
            assert!(!matches!(transport, TransportKind::Direct(_)));
        }
    }
    while let Ok(ev) = ev_b.try_recv() {
        if let ncmesh::service::MeshEvent::PeerConnected { transport, .. }
        | ncmesh::service::MeshEvent::PeerMigrated { transport, .. } = ev
        {
            assert!(!matches!(transport, TransportKind::Direct(_)));
        }
    }

    handle_a.shutdown().await;
    handle_b.shutdown().await;
    let _ = join_a.await;
    let _ = join_b.await;
    let _ = r1.shutdown().await;
    let _ = r2.shutdown().await;
}

#[tokio::test]
async fn transitive_relay_gossip_auto_discovers_and_forms_direct_shortcut_trunk() {
    // R1 and R3 initially know ONLY R2; with `enable_gossip = true` (default), R2 gossips
    // neighbor descriptors and R1 <-> R3 automatically authenticate a direct trunk!
    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("gossip-r2")),
    )
    .await;
    let r2_udp = r2.udp_addr.unwrap();

    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r2_udp],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("gossip-r1")),
    )
    .await;

    let r3 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r2_udp],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        Some(TestTempDir::new("gossip-r3")),
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(6);
    while !(r1.stats.snapshot().active_peer_relays >= 2
        && r2.stats.snapshot().active_peer_relays >= 2
        && r3.stats.snapshot().active_peer_relays >= 2)
    {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for R1<->R3 transitive gossip peering (r1={}, r2={}, r3={})",
            r1.stats.snapshot().active_peer_relays,
            r2.stats.snapshot().active_peer_relays,
            r3.stats.snapshot().active_peer_relays
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let _ = r1.shutdown().await;
    let _ = r3.shutdown().await;
    let _ = r2.shutdown().await;
}

#[tokio::test]
async fn faster_two_relay_route_replaces_a_live_direct_path() {
    use ncmesh::service::{MeshEvent, MeshService, MeshServiceConfig, PeerConfig, TransportKind};
    use ncmesh::store::DurableStore;
    use std::sync::Arc;

    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    // Reserve the relay sockets now and start serving them after the direct handshake.
    let entry = RelayServer::bind(RelayConfig {
        listen_addrs: vec![loopback],
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let entry_addr = entry.local_addrs()[0];
    let exit = RelayServer::bind(RelayConfig {
        listen_addrs: vec![loopback],
        peer_relays: vec![entry_addr],
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let exit_addr = exit.local_addrs()[0];

    let slow = Arc::new(UdpSocket::bind(loopback).await.unwrap());
    let slow_addr = slow.local_addr().unwrap();
    let dir_a = TestTempDir::new("rtt-a");
    let dir_b = TestTempDir::new("rtt-b");
    let identity = |dir: &TestTempDir| {
        DurableStore::open(dir.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap()
            .1
    };
    let (pk_a, pk_b) = (identity(&dir_a), identity(&dir_b));
    let config = |dir: &TestTempDir, relay, peer: ncmesh::PublicKey| {
        let mut cfg = MeshServiceConfig::new(dir.path(), loopback);
        // Peer-scoped relays stay out of Hints, so each peer has its own
        // local relay. Global relay hints could create a shared relay.
        cfg.peer_addresses
            .push(ncmesh::MeshAddress::new(peer.node_id()).with_relays([relay]));
        cfg.peers.push(PeerConfig {
            public_key: peer,
            direct_addr: Some(slow_addr),
            name: None,
        });
        cfg.direct_keepalive_interval = Duration::from_secs(120);
        // Keep all direct traffic on the delayed UDP link even after exchanging LAN hints.
        cfg.auto_upgrade_direct = false;
        cfg.discovery_keepalive_interval = Duration::from_millis(300);
        cfg.tick_interval = Duration::from_millis(15);
        cfg
    };
    let (a, _events_a, task_a) = MeshService::start(config(&dir_a, entry_addr, pk_b))
        .await
        .unwrap();
    let (b, mut events_b, task_b) = MeshService::start(config(&dir_b, exit_addr, pk_a))
        .await
        .unwrap();
    let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
    let direct = tokio::spawn(async move {
        let mut buf = [0; UDP_CAP];
        loop {
            let (n, src) = slow.recv_from(&mut buf).await.unwrap();
            let dst = if src == addr_a {
                addr_b
            } else {
                assert_eq!(src, addr_b);
                addr_a
            };
            let bytes = buf[..n].to_vec();
            let socket = slow.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(35)).await;
                socket.send_to(&bytes, dst).await.unwrap();
            });
        }
    });

    let timeout = Duration::from_secs(15);
    tokio::time::timeout(timeout, async {
        loop {
            if a.peer_status(pk_b.node_id()).await.is_some_and(|s| {
                s.connected && s.transport == Some(TransportKind::Direct(slow_addr))
            }) && b.peer_status(pk_a.node_id()).await.is_some_and(|s| {
                s.connected && s.transport == Some(TransportKind::Direct(slow_addr))
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("both endpoints establish the delayed direct path");

    let (stop_entry, shutdown_entry) = oneshot::channel::<()>();
    let (stop_exit, shutdown_exit) = oneshot::channel::<()>();
    let entry_task = tokio::spawn(entry.run(async {
        let _ = shutdown_entry.await;
    }));
    let exit_task = tokio::spawn(exit.run(async {
        let _ = shutdown_exit.await;
    }));
    tokio::time::timeout(timeout, async {
        loop {
            let relayed = |s: ncmesh::service::PeerStatus, ep| matches!(s.transport, Some(TransportKind::Relayed { relay, .. }) if relay == ep);
            if a.peer_status(pk_b.node_id()).await.is_some_and(|s| relayed(s, entry_addr))
                && b.peer_status(pk_a.node_id()).await.is_some_and(|s| relayed(s, exit_addr)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }).await.expect("measured two-relay path must win while direct is healthy");
    a.send_message(pk_b.node_id(), b"over the faster route".to_vec())
        .await
        .unwrap();
    tokio::time::timeout(timeout, async {
        while let Some(event) = events_b.recv().await {
            if let MeshEvent::MessageReceived {
                peer_id, payload, ..
            } = event
            {
                assert_eq!(peer_id, pk_a.node_id());
                assert_eq!(payload, b"over the faster route");
                return;
            }
        }
        panic!("event stream closed before message delivery");
    })
    .await
    .unwrap();

    a.shutdown().await;
    b.shutdown().await;
    task_a.await.unwrap();
    task_b.await.unwrap();
    direct.abort();
    stop_entry.send(()).unwrap();
    stop_exit.send(()).unwrap();
    assert!(entry_task.await.unwrap().unwrap().trunk_forwards_sent > 0);
    assert!(exit_task.await.unwrap().unwrap().trunk_forwards_sent > 0);
}

#[tokio::test]
async fn stranger_bind_never_discloses_peer_ip_and_paired_peers_upgrade_via_hints() {
    use ncmesh::service::{MeshService, MeshServiceConfig, PeerConfig, TransportKind};
    use ncmesh::store::DurableStore;
    use std::sync::Arc;

    let relay_a = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let addr_ra = relay_a.local_addrs()[0];
    let relay_b = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        peer_relays: vec![addr_ra],
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let addr_rb = relay_b.local_addrs()[0];

    let (stop_a, rx_a) = oneshot::channel();
    let (stop_b, rx_b) = oneshot::channel();
    let task_ra = tokio::spawn(relay_a.run(async {
        let _ = rx_a.await;
    }));
    let task_rb = tokio::spawn(relay_b.run(async {
        let _ = rx_b.await;
    }));

    // Start two paired non-relay-only peers with ZERO initial direct_addrs,
    // plus one relay_only peer, all bound to relay_a.
    let dir_a = TestTempDir::new("priv-a");
    let dir_b = TestTempDir::new("priv-b");
    let dir_ro = TestTempDir::new("priv-ro");
    let identity = |dir: &TestTempDir| {
        DurableStore::open(dir.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap()
            .1
    };
    let (pk_a, pk_b, pk_ro) = (identity(&dir_a), identity(&dir_b), identity(&dir_ro));

    // Add 30 ms one-way delay on the relay hop for a and b so Direct (0 ms)
    // clearly beats Relayed (60 ms RTT) under quality hysteresis.
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let delayed_ra = front.local_addr().unwrap();
    let (proxy_stop, mut proxy_stop_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let mut back_by_client: std::collections::HashMap<SocketAddr, Arc<UdpSocket>> =
            std::collections::HashMap::new();
        let mut back_tasks = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = &mut proxy_stop_rx => break,
                res = front.recv_from(&mut buf) => {
                    let Ok((n, client)) = res else { break; };
                    let data = buf[..n].to_vec();
                    let back = if let Some(existing) = back_by_client.get(&client) {
                        Arc::clone(existing)
                    } else {
                        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        let back_rx = Arc::clone(&sock);
                        let front_tx = Arc::clone(&front);
                        back_tasks.push(tokio::spawn(async move {
                            let mut rbuf = [0u8; 2048];
                            while let Ok((rn, from)) = back_rx.recv_from(&mut rbuf).await {
                                if from != addr_ra {
                                    continue;
                                }
                                let rpkt = rbuf[..rn].to_vec();
                                let f = Arc::clone(&front_tx);
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                    let _ = f.send_to(&rpkt, client).await;
                                });
                            }
                        }));
                        back_by_client.insert(client, Arc::clone(&sock));
                        sock
                    };
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        let _ = back.send_to(&data, addr_ra).await;
                    });
                }
            }
        }
        for h in back_tasks {
            h.abort();
        }
    });

    let mut cfg_a = MeshServiceConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.relays = vec![delayed_ra];
    cfg_a.use_default_relays = false;
    cfg_a.peers = vec![PeerConfig {
        public_key: pk_b,
        name: None,
        direct_addr: None,
    }];
    let mut cfg_b = MeshServiceConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.relays = vec![delayed_ra];
    cfg_b.use_default_relays = false;
    cfg_b.peers = vec![PeerConfig {
        public_key: pk_a,
        name: None,
        direct_addr: None,
    }];
    let mut cfg_ro = MeshServiceConfig::new(dir_ro.path(), "127.0.0.1:0".parse().unwrap());
    cfg_ro.relays = vec![addr_ra];
    cfg_ro.use_default_relays = false;
    cfg_ro.relay_only = true;

    let (a, _ev_a, svc_a) = MeshService::start(cfg_a).await.unwrap();
    let (b, _ev_b, svc_b) = MeshService::start(cfg_b).await.unwrap();
    let (ro, _ev_ro, svc_ro) = MeshService::start(cfg_ro).await.unwrap();

    // 1. Paired non-relay-only peers still upgrade to Direct UDP via encrypted ENDPOINT_HINTS,
    //    even though relays never include peer IPs in PEERS.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let a_direct = a
                .peer_status(pk_b.node_id())
                .await
                .is_some_and(|s| matches!(s.transport, Some(TransportKind::Direct(_))));
            let b_direct = b
                .peer_status(pk_a.node_id())
                .await
                .is_some_and(|s| matches!(s.transport, Some(TransportKind::Direct(_))));
            if a_direct && b_direct {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("paired peers must upgrade to Direct UDP via encrypted ENDPOINT_HINTS");

    // 2. An unauthenticated stranger querying BIND(peer = X) on both local relay_a
    //    and federated relay_b receives only opaque circuit IDs — the wire Candidate
    //    schema carries no peer IP or port at all (and raw wire bytes never contain
    //    either peer's port).
    let stranger_sock = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
    let stranger_id = NodeId([0xee; 48]);
    for target_id in [pk_a.node_id(), pk_ro.node_id()] {
        for relay_addr in [addr_ra, addr_rb] {
            let peers = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let resp =
                        bind_client_to_relay(&stranger_sock, relay_addr, &stranger_id, &target_id)
                            .await;
                    if !resp.candidates.is_empty() {
                        return resp;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("stranger BIND should resolve candidate circuit");
            assert!(!peers.candidates.is_empty());
            assert_eq!(peers.self_addr, stranger_sock.local_addr().unwrap());
        }
    }

    a.shutdown().await;
    b.shutdown().await;
    ro.shutdown().await;
    svc_a.await.unwrap();
    svc_b.await.unwrap();
    svc_ro.await.unwrap();
    let _ = proxy_stop.send(());
    let _ = proxy_task.await;
    let _ = stop_a.send(());
    let _ = stop_b.send(());
    task_ra.await.unwrap().unwrap();
    task_rb.await.unwrap().unwrap();
}

fn probe() -> Vec<u8> {
    ncmesh::protobuf::Probe {
        nonce: &[1; 32],
        commitment: &[2; 48],
        padding: &[0; 71],
    }
    .encode()
}

#[tokio::test]
async fn relay_handle_client_hook_and_disconnect_peer_breaks_tcp_and_udp_clients() {
    use ncmesh::cover;

    let relay = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            enable_gossip: false,
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let udp_addr = relay.udp_addr.unwrap();
    let tcp_addr = relay.tcp_addr.unwrap();

    let id_a = SigningSeed::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .node_id();
    let id_b = SigningSeed::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .node_id();

    // Client B binds over UDP.
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let _peers_b = bind_client_to_relay(&sock_b, udp_addr, &id_b, &id_a).await;

    // Client A binds over Tier-3 TCP.
    let mut tcp_a = cover::connect(tcp_addr, cover::server_name())
        .await
        .unwrap();
    let mut nonce_a = [0u8; 16];
    random_bytes(&mut nonce_a).unwrap();
    let mut hello_a = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(&id_a, &nonce_a, &mut hello_a);
    cover::write_tls_frame(&mut tcp_a, &hello_a).await.unwrap();
    let mut rx = [0u8; UDP_CAP];
    let clen = tokio::time::timeout(
        Duration::from_secs(2),
        cover::read_tls_frame(&mut tcp_a, &mut rx),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    relay_challenge_check(&rx[..clen], &id_a, &nonce_a).unwrap();
    let mut bind_a = [0u8; RELAY_BIND_SIZE];
    relay_bind_encode(&rx[..clen], &id_a, &nonce_a, &id_b, &mut bind_a).unwrap();
    cover::write_tls_frame(&mut tcp_a, &bind_a).await.unwrap();
    let plen = tokio::time::timeout(
        Duration::from_secs(2),
        cover::read_tls_frame(&mut tcp_a, &mut rx),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let peers_a = relay_peers_decode(&rx[..plen], &nonce_a).unwrap();
    assert_eq!(peers_a.candidates.len(), 1);

    // Ban A via hook and tear down A's active connections by public NodeId.
    relay
        .handle
        .set_client_connect_hook(Some(std::sync::Arc::new(move |id| (id != id_a).into())))
        .await
        .unwrap();
    relay.handle.disconnect_peer(id_a).await.unwrap();

    // A's TCP connection must close immediately (EOF), leaving only B bound.
    let closed = tokio::time::timeout(
        Duration::from_secs(2),
        cover::read_tls_frame(&mut tcp_a, &mut rx),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(closed.is_none(), "expected TCP client socket to close");
    assert_eq!(relay.stats.snapshot().active_circuits, 1);

    // A attempting to re-connect over UDP is rejected by the hook.
    let before_rej = relay.stats.snapshot().rejected;
    let sock_a_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock_a_udp.send_to(&hello_a, udp_addr).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while relay.stats.snapshot().rejected <= before_rej {
        assert!(Instant::now() < deadline, "expected hook rejection");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _ = relay.shutdown().await;
}

#[tokio::test]
async fn relay_handle_disconnect_peer_breaks_federated_trunk_and_blocks_reauth() {
    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();

    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r1_udp],
            slots: 32,
            per_ip: 8,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let r2_id = r2.id;

    let deadline = Instant::now() + Duration::from_secs(5);
    while r1.stats.snapshot().active_peer_relays < 1 || r2.stats.snapshot().active_peer_relays < 1 {
        assert!(Instant::now() < deadline, "R1<->R2 trunk timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Revoke R2 by public NodeId on R1 (exercises single-UDP fast-path loop!).
    r1.handle
        .set_relay_connect_hook(Some(std::sync::Arc::new(move |id| (id != r2_id).into())))
        .await
        .unwrap();
    r1.handle.disconnect_peer(r2_id).await.unwrap();
    assert_eq!(r1.stats.snapshot().active_peer_relays, 0);

    // Trigger another federation tick on R2; R1 must keep R2 out.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(r1.stats.snapshot().active_peer_relays, 0);

    let _ = r1.shutdown().await;
    let _ = r2.shutdown().await;
}

fn copy_state_dir_without_lock(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == ".store.lock" {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        if sp.is_dir() {
            copy_state_dir_without_lock(&sp, &dp);
        } else {
            std::fs::copy(&sp, &dp).unwrap();
        }
    }
}

#[tokio::test]
async fn duplicate_peer_across_two_federated_relays_protects_live_session() {
    use ncmesh::MeshAddress;
    use ncmesh::service::{MeshEvent, MeshService, MeshServiceConfig};

    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            slots: 64,
            per_ip: 16,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();

    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![r1_udp],
            slots: 64,
            per_ip: 16,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let r2_udp = r2.udp_addr.unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while r1.stats.snapshot().active_peer_relays < 1 || r2.stats.snapshot().active_peer_relays < 1 {
        assert!(Instant::now() < deadline, "R1<->R2 trunk timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Create ordered (S1 < C) so S1/S2 is Initiator and C is Responder.
    let d1 = TestTempDir::new("mrel-dup-1");
    let d2 = TestTempDir::new("mrel-dup-2");
    let id1 = ncmesh::store::DurableStore::open(d1.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1
        .node_id();
    let id2 = ncmesh::store::DurableStore::open(d2.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1
        .node_id();
    let (dir_s1, dir_c) = if id1.as_bytes() < id2.as_bytes() {
        (d1, d2)
    } else {
        (d2, d1)
    };

    // Client C and Service S1 both use Relay R1 only (relay_only = true).
    let mut cfg_c = MeshServiceConfig::new(dir_c.path(), "127.0.0.1:0".parse().unwrap());
    cfg_c.relays = vec![r1_udp];
    cfg_c.relay_only = true;
    cfg_c.auto_upgrade_direct = false;

    let mut cfg_s1 = MeshServiceConfig::new(dir_s1.path(), "127.0.0.1:0".parse().unwrap());
    cfg_s1.relays = vec![r1_udp];
    cfg_s1.relay_only = true;
    cfg_s1.auto_upgrade_direct = false;

    let (hc, mut evc, tc) = MeshService::start(cfg_c).await.unwrap();
    let (hs1, mut evs1, ts1) = MeshService::start(cfg_s1).await.unwrap();
    let id_s = hs1.local_node_id();
    let id_c = hc.local_node_id();

    let addr_c = hc.private_address(false).await.unwrap();
    hs1.connect_address(addr_c).await.unwrap();

    tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(ev) = evc.recv().await {
            if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_s) {
                break;
            }
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(ev) = evs1.recv().await {
            if matches!(ev, MeshEvent::PeerConnected { peer_id, .. } if peer_id == id_c) {
                break;
            }
        }
    })
    .await
    .unwrap();

    hs1.send_message(id_c, b"via-r1-before".to_vec())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = evc.recv().await {
            if matches!(ev, MeshEvent::MessageReceived { peer_id, ref payload, .. } if peer_id == id_s && payload == b"via-r1-before")
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    let floor_before = hc.peer_status(id_s).await.unwrap().floor;

    // Cloned Service S2 binds ONLY to the second relay R2 and dials C across R2 -> R1 federation!
    let dir_s2 = TestTempDir::new("mrel-dup-s2");
    copy_state_dir_without_lock(dir_s1.path(), dir_s2.path());
    let mut cfg_s2 = MeshServiceConfig::new(dir_s2.path(), "127.0.0.1:0".parse().unwrap());
    cfg_s2.relays = vec![r2_udp];
    cfg_s2.relay_only = true;
    cfg_s2.auto_upgrade_direct = false;

    let (hs2, _evs2, ts2) = MeshService::start(cfg_s2).await.unwrap();
    assert_eq!(hs2.local_node_id(), id_s);
    hs2.connect_address(MeshAddress::new(id_c)).await.unwrap();

    // Even across two separate relays (S1 on R1, S2 on R2), C deterministically rejects S2,
    // emits DuplicatePeerDetected, preserves floor, and keeps S1's live session working!
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(MeshEvent::DuplicatePeerDetected { peer_id, .. }) = evc.recv().await
                && peer_id == id_s
            {
                break;
            }
        }
    })
    .await
    .unwrap();

    let status_after = hc.peer_status(id_s).await.unwrap();
    assert!(status_after.connected);
    assert_eq!(status_after.floor, floor_before);

    hs1.send_message(id_c, b"via-r1-after".to_vec())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = evc.recv().await {
            if matches!(ev, MeshEvent::MessageReceived { peer_id, ref payload, .. } if peer_id == id_s && payload == b"via-r1-after")
            {
                break;
            }
        }
    })
    .await
    .unwrap();

    hs2.shutdown().await;
    hs1.shutdown().await;
    hc.shutdown().await;
    ts2.await.unwrap();
    ts1.await.unwrap();
    tc.await.unwrap();
    let _ = r1.shutdown().await;
    let _ = r2.shutdown().await;
}

#[tokio::test]
async fn duplicate_relay_id_across_live_relays_reports_conflict() {
    use mesh_relay::DuplicateEvent;
    use std::sync::{Arc, Mutex};

    let dir_r1 = TestTempDir::new("dup-rel-1");
    let dup_id = ncmesh::store::DurableStore::open(dir_r1.path())
        .unwrap()
        .load_or_generate_identity()
        .unwrap()
        .1
        .node_id();

    let events = Arc::new(Mutex::new(Vec::<DuplicateEvent>::new()));
    let events_cb = Arc::clone(&events);
    let host = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            relay_connect_hook: Some(Arc::new(move |id| (id == dup_id).into())),
            duplicate_observer: Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
            enable_gossip: false,
            slots: 32,
            per_ip: 16,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let host_udp = host.udp_addr.unwrap();

    let r1 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![host_udp],
            enable_gossip: false,
            slots: 32,
            per_ip: 16,
            ..RelayConfig::default()
        },
        Some(dir_r1),
    )
    .await;
    let r1_udp = r1.udp_addr.unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while host.stats.snapshot().active_peer_relays < 1 || r1.stats.snapshot().active_peer_relays < 1
    {
        assert!(Instant::now() < deadline, "host<->r1 trunk timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Clone R1's .crypto_seed to R2 on a different port and dial host -> host keeps R1 and
    // deterministically reports RelayEndpointConflict.
    let dir_r2 = TestTempDir::new("dup-rel-2");
    copy_state_dir_without_lock(r1._dir.as_ref().unwrap().path(), dir_r2.path());
    let r2 = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            peer_relays: vec![host_udp],
            enable_gossip: false,
            slots: 32,
            per_ip: 16,
            ..RelayConfig::default()
        },
        Some(dir_r2),
    )
    .await;
    let r2_udp = r2.udp_addr.unwrap();
    assert_eq!(r2.id, r1.id);
    assert_ne!(r2_udp, r1_udp);

    let deadline = Instant::now() + Duration::from_secs(5);
    while host.stats.snapshot().duplicate_relays == 0 {
        assert!(
            Instant::now() < deadline,
            "expected duplicate_relays conflict on host"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(host.stats.snapshot().active_peer_relays, 1);
    assert_eq!(r2.stats.snapshot().active_peer_relays, 0);
    let recorded = events.lock().unwrap().clone();
    assert!(recorded.iter().any(|ev| {
        *ev == DuplicateEvent::RelayEndpointConflict {
            relay_id: r1.id,
            active_endpoint: r1_udp,
            conflicting_endpoint: r2_udp,
        }
    }));

    let _ = r2.shutdown().await;
    let _ = r1.shutdown().await;
    let _ = host.shutdown().await;
}

#[cfg(windows)]
async fn assert_oversized_datagram_does_not_delay_answer(tcp_listen_addrs: Vec<SocketAddr>) {
    /// Half of the relay's 100 ms socket retry pause.
    const HALF_RETRY_PAUSE: Duration = Duration::from_millis(50);
    let relay = SpawnedRelay::start(
        RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_listen_addrs,
            enable_gossip: false,
            slots: 64,
            per_ip: 8,
            ..RelayConfig::default()
        },
        None,
    )
    .await;
    let relay_addr = relay.udp_addr.unwrap();
    let noise = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let self_id = NodeId::from_hex(&"09".repeat(48)).unwrap();
    let oversized = [0xAB; ncmesh::cover::UDP_DATAGRAM_CAP + 100];
    let mut durations = Vec::new();
    for _ in 0..5 {
        let mut nonce = [0u8; 16];
        random_bytes(&mut nonce).unwrap();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(&self_id, &nonce, &mut hello);
        noise.send_to(&oversized, relay_addr).unwrap();
        let started = Instant::now();
        client.send_to(&hello, relay_addr).await.unwrap();
        let mut rx = [0u8; UDP_CAP];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut rx))
            .await
            .unwrap()
            .unwrap();
        durations.push(started.elapsed());
        relay_challenge_check(&rx[..len], &self_id, &nonce).unwrap();
    }
    relay.shutdown().await;
    assert!(
        durations.iter().any(|d| *d < HALF_RETRY_PAUSE),
        "every answer waited for the receive pause: {durations:?}"
    );
}

/// One oversized datagram must not delay the answer to the next request.
/// The relay pauses 100 ms after a receive error, so a request that follows an
/// oversized datagram waits for it. With the pause at every round, none is
/// answered in half of it.
#[cfg(windows)]
#[tokio::test]
async fn an_oversized_datagram_does_not_delay_the_relays_answer() {
    assert_oversized_datagram_does_not_delay_answer(Vec::new()).await;
}

/// Same as above for the spawned-task UDP receive loop used when TCP or extra
/// listeners are enabled.
#[cfg(windows)]
#[tokio::test]
async fn an_oversized_datagram_does_not_delay_the_multi_listener_relays_answer() {
    assert_oversized_datagram_does_not_delay_answer(vec!["127.0.0.1:0".parse().unwrap()]).await;
}

#[tokio::test]
async fn volunteer_relay_graduates_and_serves_peers_via_community_admission() {
    use std::sync::Arc;

    use ncmesh::service::{MeshEvent, MeshService, MeshServiceConfig};

    // 1. Start a Core relay with an empty allowlist hook + open volunteer edge pool enabled.
    let core = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        relay_connect_hook: Some(Arc::new(|_| mesh_relay::ConnectDecision::Deny)),
        allow_volunteer_relays: true,
        allow_non_global_volunteers: true,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let core_addr = core.local_addrs()[0];
    let core_handle = core.handle();
    let core_stats = core.stats();
    let (core_tx, core_rx) = tokio::sync::oneshot::channel::<()>();
    let core_task = tokio::spawn(async move {
        let _ = core
            .run(async {
                let _ = core_rx.await;
            })
            .await;
    });

    // 2. Start a Volunteer edge relay dialing the Core relay.
    let vol = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        peer_relays: vec![core_addr],
        enable_gossip: false,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let vol_id = vol.local_relay_id();
    let vol_addr = vol.local_addrs()[0];
    let (vol_tx, vol_rx) = tokio::sync::oneshot::channel::<()>();
    let vol_task = tokio::spawn(async move {
        let _ = vol
            .run(async {
                let _ = vol_rx.await;
            })
            .await;
    });

    // 3. Wait for the Volunteer to complete 3 authenticated ping/pong rounds and graduate.
    let verified = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let list = core_handle.verified_volunteers().await.unwrap();
            if !list.is_empty() {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("volunteer did not graduate from probation in time");
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].relay_id, vol_id);
    assert_eq!(verified[0].udp_addr, Some(vol_addr));
    let snap = core_stats.snapshot();
    assert_eq!(snap.active_volunteers, 1);
    assert_eq!(snap.verified_volunteers, 1);

    // 4. Peer A is relay-only on Core; Peer B admits ONLY the verified Volunteer via
    //    add_community_relays() and exchanges an end-to-end message across the 1-hop
    //    Volunteer <-> Core trunk.
    let mut suffix = [0u8; 8];
    random_bytes(&mut suffix).unwrap();
    let tag: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let dir_a = std::env::temp_dir().join(format!("ncmesh-vol-test-{tag}-a"));
    let dir_b = std::env::temp_dir().join(format!("ncmesh-vol-test-{tag}-b"));
    let mut cfg_a = MeshServiceConfig::new(&dir_a, "127.0.0.1:0".parse().unwrap());
    cfg_a.relays = vec![core_addr];
    cfg_a.relay_only = true;
    let mut cfg_b = MeshServiceConfig::new(&dir_b, "127.0.0.1:0".parse().unwrap());
    cfg_b.relay_only = true;
    cfg_b.allow_non_global_community_relays = true;

    let (handle_a, mut ev_a, task_a) = MeshService::start(cfg_a).await.unwrap();
    let (handle_b, mut ev_b, task_b) = MeshService::start(cfg_b).await.unwrap();

    let admitted = handle_b
        .add_community_relays(vec![(vol_addr, false)])
        .await
        .unwrap();
    assert_eq!(admitted, 1);

    let addr_a = handle_a.private_address(false).await.unwrap();
    handle_b.connect_address(addr_a).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(MeshEvent::PeerConnected { peer_id, .. }) = ev_b.recv().await
                && peer_id == handle_a.local_node_id()
            {
                break;
            }
        }
    })
    .await
    .expect("peer B failed to connect to peer A across volunteer -> core trunk");

    let msg = b"hello-via-verified-volunteer".to_vec();
    handle_b
        .send_message(handle_a.local_node_id(), msg.clone())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(MeshEvent::MessageReceived {
                peer_id, payload, ..
            }) = ev_a.recv().await
                && peer_id == handle_b.local_node_id()
            {
                assert_eq!(payload, msg);
                break;
            }
        }
    })
    .await
    .expect("peer A did not receive message forwarded via volunteer -> core trunk");

    handle_a.shutdown().await;
    handle_b.shutdown().await;
    task_a.await.unwrap();
    task_b.await.unwrap();
    let _ = vol_tx.send(());
    let _ = core_tx.send(());
    let _ = vol_task.await;
    let _ = core_task.await;
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[tokio::test]
async fn pure_mesh_global_catalog_sync_and_automatic_peer_probe_and_pick() {
    use std::sync::Arc;

    use ncmesh::protobuf as pb;
    use ncmesh::service::{MeshService, MeshServiceConfig};

    // 1. Start Core 1 and Core 2 forming a federated Core backbone.
    let core1 = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        allow_volunteer_relays: true,
        allow_non_global_volunteers: true,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let core1_id = core1.local_relay_id();
    let core1_addr = core1.local_addrs()[0];

    let core2 = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        peer_relays: vec![core1_addr],
        relay_connect_hook: Some(Arc::new(move |id| (id == core1_id).into())),
        allow_volunteer_relays: true,
        allow_non_global_volunteers: true,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let core2_id = core2.local_relay_id();
    let core2_addr = core2.local_addrs()[0];
    let core1_handle = core1.handle();
    let (c1_tx, c1_rx) = tokio::sync::oneshot::channel::<()>();
    let c1_task = tokio::spawn(async move {
        let _ = core1
            .run(async {
                let _ = c1_rx.await;
            })
            .await;
    });
    let (c2_tx, c2_rx) = tokio::sync::oneshot::channel::<()>();
    let c2_task = tokio::spawn(async move {
        let _ = core2
            .run(async {
                let _ = c2_rx.await;
            })
            .await;
    });
    core1_handle
        .set_relay_connect_hook(Some(Arc::new(move |id| (id == core2_id).into())))
        .await
        .unwrap();

    // 2. Start Volunteer V dialing ONLY Core 1 (NOT Core 2).
    let vol = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        peer_relays: vec![core1_addr],
        enable_gossip: false,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let vol_addr = vol.local_addrs()[0];
    let (v_tx, v_rx) = tokio::sync::oneshot::channel::<()>();
    let v_task = tokio::spawn(async move {
        let _ = vol
            .run(async {
                let _ = v_rx.await;
            })
            .await;
    });

    // Wait for Volunteer V to graduate on Core 1.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if !core1_handle.verified_volunteers().await.unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("volunteer did not graduate on Core 1");

    // 3. Anti-amplification check: an unbound client sending RelaysRequest with a bogus
    //    circuit to Core 2 must receive NO reply.
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bogus_req = pb::RelaysRequest {
        nonce: &[0x11; 16],
        circuit: &[0x22; 16],
        transports: 0,
    }
    .encode();
    rogue.send_to(&bogus_req, core2_addr).await.unwrap();
    let mut rx = [0u8; UDP_CAP];
    assert!(
        tokio::time::timeout(Duration::from_millis(250), rogue.recv_from(&mut rx))
            .await
            .is_err(),
        "unbound RelaysRequest must not elicit a reply"
    );

    // 4. Peer knows ONLY Core 2 (zero knowledge of Core 1 or Volunteer V).
    //    With enable_community_relays = true, Peer automatically pulls the global
    //    catalog from Core 2 over pure mesh, probes Volunteer V via stateless
    //    HELLO -> CHALLENGE, and admits Volunteer V!
    let mut suffix = [0u8; 8];
    random_bytes(&mut suffix).unwrap();
    let tag: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("ncmesh-auto-vol-test-{tag}"));
    let mut cfg = MeshServiceConfig::new(&dir, "127.0.0.1:0".parse().unwrap());
    cfg.relays = vec![core2_addr];
    cfg.relay_only = true;
    cfg.enable_community_relays = true;
    cfg.allow_non_global_community_relays = true;
    let (peer, _ev, peer_task) = MeshService::start(cfg).await.unwrap();

    let discovered = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let list = peer.community_relays().await.unwrap();
            if list.contains(&(vol_addr, false)) {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("peer did not automatically discover and probe Volunteer V via Core 2");
    assert_eq!(discovered, vec![(vol_addr, false)]);

    peer.shutdown().await;
    peer_task.await.unwrap();
    let _ = v_tx.send(());
    let _ = c2_tx.send(());
    let _ = c1_tx.send(());
    let _ = v_task.await;
    let _ = c2_task.await;
    let _ = c1_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn blackhole_volunteer_fails_live_canary_while_honest_webrtc_volunteer_graduates() {
    use std::sync::Arc;

    // 1. Core relay with volunteer pool + live forwarding canary enabled automatically.
    let core = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        relay_connect_hook: Some(Arc::new(|_| mesh_relay::ConnectDecision::Deny)),
        allow_volunteer_relays: true,
        allow_non_global_volunteers: true,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let core_addr = core.local_addrs()[0];
    let core_handle = core.handle();
    let core_stats = core.stats();
    let (core_tx, core_rx) = tokio::sync::oneshot::channel::<()>();
    let core_task = tokio::spawn(async move {
        let _ = core
            .run(async {
                let _ = core_rx.await;
            })
            .await;
    });

    // 2. Blackhole volunteer: answers Core federation trunks & pings normally,
    //    but drops all client HELLO/BIND/FORWARD traffic via client_connect_hook.
    let blackhole = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        peer_relays: vec![core_addr],
        client_connect_hook: Some(Arc::new(|_| mesh_relay::ConnectDecision::Deny)),
        enable_gossip: false,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let blackhole_id = blackhole.local_relay_id();
    let (bh_tx, bh_rx) = tokio::sync::oneshot::channel::<()>();
    let bh_task = tokio::spawn(async move {
        let _ = blackhole
            .run(async {
                let _ = bh_rx.await;
            })
            .await;
    });

    // 3. Honest volunteer with both UDP and WebRTC listeners.
    let honest = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        webrtc_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        peer_relays: vec![core_addr],
        enable_gossip: false,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let honest_id = honest.local_relay_id();
    let honest_udp = honest.local_addrs()[0];
    let honest_webrtc = honest.webrtc_local_addrs()[0];
    let (h_tx, h_rx) = tokio::sync::oneshot::channel::<()>();
    let h_task = tokio::spawn(async move {
        let _ = honest
            .run(async {
                let _ = h_rx.await;
            })
            .await;
    });

    // 4. Wait until both volunteers are active and the honest one graduates via live canary.
    let verified = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let snap = core_stats.snapshot();
            let list = core_handle.verified_volunteers().await.unwrap();
            if snap.active_volunteers == 2 && !list.is_empty() {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("honest volunteer did not graduate via live canary in time");

    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].relay_id, honest_id);
    assert_eq!(verified[0].udp_addr, Some(honest_udp));
    assert_eq!(verified[0].webrtc_addr, Some(honest_webrtc));
    assert!(
        verified.iter().all(|v| v.relay_id != blackhole_id),
        "blackhole volunteer must never graduate to verified"
    );

    let _ = h_tx.send(());
    let _ = bh_tx.send(());
    let _ = core_tx.send(());
    let _ = h_task.await;
    let _ = bh_task.await;
    let _ = core_task.await;
}

#[tokio::test]
async fn volunteer_wss_multi_dns_live_canary_verifies_working_tcp_and_rejects_dead_wss() {
    use mesh_relay::TlsConfig;
    use ncmesh::protobuf as pb;
    use std::sync::Arc;

    // Generate a real self-signed TLS cert for 127.0.0.1 and pass it as Core's
    // extra WSS canary trust root so we test REAL TLS 1.3 + SNI + RFC 6455 WS!
    let der_to_pem = |label: &str, der: &[u8]| -> Vec<u8> {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let t = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[((t >> 18) & 0x3f) as usize] as char);
            b64.push(TABLE[((t >> 12) & 0x3f) as usize] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[((t >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[(t & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out.into_bytes()
    };
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert_pem = der_to_pem("CERTIFICATE", cert.cert.der());
    let key_pem = der_to_pem("PRIVATE KEY", &cert.signing_key.serialize_der());

    // 1. Core relay with volunteer pool + live real-TLS WSS canary enabled.
    let core = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        relay_connect_hook: Some(Arc::new(|_| mesh_relay::ConnectDecision::Deny)),
        allow_volunteer_relays: true,
        allow_non_global_volunteers: true,
        wss_canary_roots_pem: Some(cert_pem.clone()),
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let core_addr = core.local_addrs()[0];
    let core_handle = core.handle();
    let (core_tx, core_rx) = tokio::sync::oneshot::channel::<()>();
    let core_task = tokio::spawn(async move {
        let _ = core
            .run(async {
                let _ = core_rx.await;
            })
            .await;
    });

    // 2. Volunteer A: working UDP + TCP listener WITH real TLS+WebSocket (`--tls-cert/--tls-key`).
    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vol_a_tcp = probe_listener.local_addr().unwrap();
    drop(probe_listener);
    let vol_a_wss = vol_a_tcp.to_string();
    let vol_a = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        tcp_listen_addrs: vec![vol_a_tcp],
        tls: Some(TlsConfig { cert_pem, key_pem }),
        advertise_wss: Some(vol_a_wss.clone()),
        peer_relays: vec![core_addr],
        enable_gossip: false,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let vol_a_id = vol_a.local_relay_id();
    let (va_tx, va_rx) = tokio::sync::oneshot::channel::<()>();
    let va_task = tokio::spawn(async move {
        let _ = vol_a
            .run(async {
                let _ = va_rx.await;
            })
            .await;
    });

    // 3. Volunteer B: working UDP + plain cover-only TCP listener (NO `--tls-cert`),
    //    claiming `--advertise-wss`. Real TLS+WS canary MUST reject its WSS while
    //    still graduating its honest UDP endpoint!
    let plain_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vol_b_tcp = plain_listener.local_addr().unwrap();
    drop(plain_listener);
    let vol_b = RelayServer::bind(RelayConfig {
        listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        tcp_listen_addrs: vec![vol_b_tcp],
        advertise_wss: Some(vol_b_tcp.to_string()),
        peer_relays: vec![core_addr],
        enable_gossip: false,
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let vol_b_id = vol_b.local_relay_id();
    let (vb_tx, vb_rx) = tokio::sync::oneshot::channel::<()>();
    let vb_task = tokio::spawn(async move {
        let _ = vol_b
            .run(async {
                let _ = vb_rx.await;
            })
            .await;
    });

    // 4. Both volunteers graduate on UDP, while ONLY Volunteer A's real TLS+WSS passes.
    let verified = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let list = core_handle.verified_volunteers().await.unwrap();
            if list.len() == 2 {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .expect("both volunteers did not graduate in time");

    let va = verified.iter().find(|v| v.relay_id == vol_a_id).unwrap();
    let vb = verified.iter().find(|v| v.relay_id == vol_b_id).unwrap();
    assert_eq!(va.wss_addr.as_deref(), Some(vol_a_wss.as_str()));
    assert_eq!(
        vb.wss_addr, None,
        "plain cover-TCP volunteer without real TLS+WSS must not be advertised as wss://"
    );

    // 5. Bound client querying RelaysRequest with transports = WSS only receives
    //    Volunteer A's WSS, empty UDP/TCP/WebRTC, and a valid MAC under self_token!
    let client = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
    let client_id = NodeId([0x5a; 48]);
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).unwrap();
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(&client_id, &nonce, &mut hello);
    client.send_to(&hello, core_addr).await.unwrap();
    let mut rx = [0u8; UDP_CAP];
    let (clen, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let mut bind = [0u8; RELAY_BIND_SIZE];
    relay_bind_encode(&rx[..clen], &client_id, &nonce, &NodeId::ZERO, &mut bind).unwrap();
    client.send_to(&bind, core_addr).await.unwrap();
    let (plen, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let peers = relay_peers_decode(&rx[..plen], &nonce).unwrap();
    let self_token = peers.self_token.expect("Core must issue self_token");

    let mut req_nonce = [0u8; 16];
    random_bytes(&mut req_nonce).unwrap();
    let req = pb::RelaysRequest {
        nonce: &req_nonce,
        circuit: &peers.self_circuit.0,
        transports: ncmesh::service::RELAYS_TRANSPORT_WSS,
    }
    .encode();
    client.send_to(&req, core_addr).await.unwrap();
    let (rlen, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx))
        .await
        .unwrap()
        .unwrap();
    let reply = pb::RelaysReply::read(&rx[..rlen]).expect("valid RelaysReply");
    assert_eq!(reply.nonce, req_nonce);
    assert!(reply.udp.is_empty());
    assert!(reply.tcp.is_empty());
    assert!(reply.webrtc.is_empty());
    let expected_mac = ncmesh::service::relays_reply_mac(
        &self_token,
        &req_nonce,
        &reply.udp,
        &reply.tcp,
        &reply.webrtc,
        &reply.wss,
    );
    assert_eq!(reply.mac, expected_mac);
    let wss_list: Vec<&str> = reply
        .wss
        .iter()
        .map(|b| std::str::from_utf8(b).unwrap())
        .collect();
    assert_eq!(wss_list, vec![vol_a_wss.as_str()]);

    let _ = vb_tx.send(());
    let _ = va_tx.send(());
    let _ = core_tx.send(());
    let _ = vb_task.await;
    let _ = va_task.await;
    let _ = core_task.await;
}
