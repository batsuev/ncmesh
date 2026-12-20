use std::net::UdpSocket;
use std::time::Duration;

use ncmesh::MeshAddress;
use ncmesh::service::{MeshService, MeshServiceConfig, PeerEvent, TransportKind};
use ncmesh::store::DurableStore;
use ncmesh::stream::MeshStreamMux;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn fresh_direct_hint_reconnects_saved_peers_in_either_handshake_role() {
    let a = tempdir().unwrap();
    let b = tempdir().unwrap();
    let bind = "127.0.0.1:0".parse().unwrap();
    let stale_a = UdpSocket::bind(bind).unwrap();
    let stale_b = UdpSocket::bind(bind).unwrap();
    let (a_id, b_id) = {
        let sa = DurableStore::open(a.path()).unwrap();
        let sb = DurableStore::open(b.path()).unwrap();
        let pa = sa.load_or_generate_identity().unwrap().1;
        let pb = sb.load_or_generate_identity().unwrap().1;
        sa.save_peer(&pb, None, &[], &[], &[stale_b.local_addr().unwrap()])
            .unwrap();
        sb.save_peer(&pa, None, &[], &[], &[stale_a.local_addr().unwrap()])
            .unwrap();
        (pa.node_id(), pb.node_id())
    };
    for (client_dir, host_dir, id) in [(&a, &b, b_id), (&b, &a, a_id)] {
        let cfg = MeshServiceConfig::new(host_dir.path(), bind);
        let (host, events, serving) = MeshService::start(cfg).await.unwrap();
        let (server, _) = MeshStreamMux::new(host.clone(), events);
        let mut listener = server.listen(1).await.unwrap();
        let cfg = MeshServiceConfig::new(client_dir.path(), bind);
        let (client, events, dialing) = MeshService::start(cfg).await.unwrap();
        let (dialer, _) = MeshStreamMux::new(client.clone(), events);
        let target = MeshAddress::new(id).with_direct_addrs([host.local_addr()]);
        client.connect_address(target).await.unwrap();
        tokio::time::timeout(Duration::from_secs(12), async {
            let mut stream = dialer.connect(id, 1).await.unwrap();
            let (peer, mut inbound) = listener.accept().await.unwrap();
            assert_eq!(peer, client.local_node_id());
            stream.write_u8(42).await.unwrap();
            assert_eq!(inbound.read_u8().await.unwrap(), 42);
            assert_eq!(
                client.peer_status(id).await.unwrap().transport,
                Some(TransportKind::Direct(host.local_addr()))
            );
        })
        .await
        .expect("fresh address must take precedence over a stale port");
        dialer.shutdown().await;
        server.shutdown().await;
        client.shutdown().await;
        host.shutdown().await;
        dialing.await.unwrap();
        serving.await.unwrap();
        for (dir, expected) in [
            (client_dir, host.local_addr()),
            (host_dir, client.local_addr()),
        ] {
            let store = DurableStore::open(dir.path()).unwrap();
            let saved = store.load_saved_peers().unwrap();
            assert_eq!(saved[0].direct_addrs.first(), Some(&expected));
        }
    }
}

#[tokio::test]
async fn closing_responder_can_restart_on_a_new_port_while_the_initiator_stays_up() {
    // The lower ID initiates the handshake. Exercise the side which has
    // no direct hint for the new port until the responder re-enrolls.
    let mut peers = [tempdir().unwrap(), tempdir().unwrap()].map(|dir| {
        let id = DurableStore::open(dir.path())
            .unwrap()
            .load_or_generate_identity()
            .unwrap()
            .1
            .node_id();
        (id, dir)
    });
    peers.sort_by_key(|(id, _)| *id.as_bytes());
    let [(target, host_dir), (source, peer_dir)] = peers;
    let bind = "127.0.0.1:0".parse().unwrap();
    let config = MeshServiceConfig::new(host_dir.path(), bind);
    let (host, rx, mut changes, worker) = MeshService::start_observed(config).await.unwrap();
    let (mux, _) = MeshStreamMux::new(host.clone(), rx);
    let destination = host
        .private_address(false)
        .await
        .unwrap()
        .with_direct_addrs([host.local_addr()]);

    let mut retired = None;
    for code in [0, 17] {
        let config = MeshServiceConfig::new(peer_dir.path(), bind);
        let (peer, rx, task) = MeshService::start(config).await.unwrap();
        let addr = peer.local_addr();
        let (client, _) = MeshStreamMux::new(peer.clone(), rx);
        let address = if retired.is_none() {
            destination.clone()
        } else {
            destination.without_invite()
        };
        peer.connect_address(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let Some(PeerEvent::Active(status)) = changes.recv().await else {
                panic!("expected an authenticated connection");
            };
            assert_eq!(status.peer_id, source);
            assert!(status.is_initiator);
            assert_eq!(status.transport, Some(TransportKind::Direct(addr)));
            client
                .wait_peer_connected(target, Duration::from_secs(4))
                .await
                .unwrap();
            peer.close_peer(target, code).await.unwrap();
            assert_eq!(
                changes.recv().await,
                Some(PeerEvent::Closed {
                    peer_id: source,
                    peer_code: Some(code)
                })
            );
        })
        .await
        .expect("a new enrollment must not wait for the retired socket's handshake timeout");
        client.shutdown().await;
        peer.shutdown().await;
        task.await.unwrap();
        if retired.is_none() {
            // Reserve the first port to make reuse impossible on restart.
            retired = Some(UdpSocket::bind(addr).unwrap());
        }
    }

    mux.shutdown().await;
    host.shutdown().await;
    worker.await.unwrap();
}

// Keep the peer, mux, identity and advertised relay endpoint unchanged.
// The relay observes a new client address and port on each handover.
#[tokio::test]
async fn live_tcp_stream_survives_network_changes() -> anyhow::Result<()> {
    tcp_handover(None).await
}

#[tokio::test]
async fn live_tcp_stream_survives_network_changes_short_keepalive() -> anyhow::Result<()> {
    tcp_handover(Some(Duration::from_millis(500))).await
}

async fn tcp_handover(keepalive: Option<Duration>) -> anyhow::Result<()> {
    use mesh_relay::{RelayConfig, RelayServer};
    use ncmesh::service::PeerConfig;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};
    let bind = "127.0.0.1:0".parse()?;
    let relay = RelayServer::bind(RelayConfig {
        listen_addrs: vec![bind],
        tcp_listen_addrs: vec![bind, "[::1]:0".parse()?],
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await?;
    let udp = relay.local_addrs()[0];
    let addrs = relay.tcp_local_addrs();
    assert_ne!(addrs[0].is_ipv4(), addrs[1].is_ipv4());
    let (stop, done) = oneshot::channel();
    let relay_task = tokio::spawn(relay.run(async move {
        let _ = done.await;
    }));

    let proxy = TcpListener::bind(bind).await?;
    let endpoint = proxy.local_addr()?;
    let (change, mut changes) = mpsc::channel::<bool>(1);
    let (offline, mut disconnected) = mpsc::channel(1);
    let (online, mut connected) = mpsc::channel(1);
    let network = tokio::spawn(async move {
        let mut retired = Vec::new();
        for index in 0..3 {
            let (mut client, _) = proxy.accept().await.unwrap();
            let mut upstream = TcpStream::connect(addrs[index % 2]).await.unwrap();
            online.send(index).await.unwrap();
            tokio::select! {
                silent = changes.recv() => match silent {
                    // Simulate the old network disappearing without FIN or RST.
                    Some(true) => retired.push((client, upstream)),
                    Some(false) => {},
                    None => break,
                },
                _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => break,
            }
            offline.send(index).await.unwrap();
        }
    });
    let a = tempdir()?;
    let b = tempdir()?;
    let pa = DurableStore::open(a.path())?.load_or_generate_identity()?.1;
    let pb = DurableStore::open(b.path())?.load_or_generate_identity()?.1;
    let mut ca = MeshServiceConfig::new(a.path(), "[::1]:0".parse()?);
    ca.tcp_relays.push(endpoint);
    let mut cb = MeshServiceConfig::new(b.path(), bind);
    cb.relays.push(udp);
    for (cfg, public_key) in [(&mut ca, pb), (&mut cb, pa)] {
        cfg.peers.push(PeerConfig {
            public_key,
            direct_addr: None,
            name: None,
        });
        cfg.relay_only = true;
        cfg.auto_upgrade_direct = false;
        if let Some(interval) = keepalive {
            cfg.discovery_keepalive_interval = interval;
        }
    }
    let (client, rx, mut client_events, worker) = MeshService::start_observed(ca).await?;
    let (dialer, _) = MeshStreamMux::new(client.clone(), rx);
    let (host, rx, mut host_events, server_task) = MeshService::start_observed(cb).await?;
    let (server, _) = MeshStreamMux::new(host.clone(), rx);
    let mut listener = server.listen(7).await?;
    let target = host.local_node_id();
    let mut tx = tokio::time::timeout(Duration::from_secs(8), dialer.connect(target, 7)).await??;
    let (id, mut rx) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await?
        .unwrap();
    assert_eq!(id, client.local_node_id());
    let mut last_client: Option<ncmesh::service::PeerStatus> = None;
    let mut last_host: Option<ncmesh::service::PeerStatus> = None;
    for (i, silent) in [None, Some(false), Some(true)].into_iter().enumerate() {
        let start = std::time::Instant::now();
        if let Some(silent) = silent {
            change.send(silent).await?;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), disconnected.recv()).await?,
                Some(i - 1)
            );
        }
        // Queue data after losing the old path, before waiting for a redial.
        let message = vec![i as u8; 8192];
        tokio::time::timeout(Duration::from_secs(2), tx.write_all(&message)).await??;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(6), connected.recv())
                .await
                .unwrap_or_else(|_| panic!("no TCP reconnect after network change {i}")),
            Some(i)
        );
        let connected_time = start.elapsed();
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut copy = vec![0; message.len()];
            rx.read_exact(&mut copy).await.unwrap();
            assert_eq!(copy, message);
            rx.write_u8(40 + i as u8).await.unwrap();
            assert_eq!(tx.read_u8().await.unwrap(), 40 + i as u8);
        })
        .await
        .unwrap_or_else(|_| panic!("no bidirectional stream progress on network {i}"));
        if i > 0 {
            eprintln!(
                "discovery {keepalive:?}, handover {i} reconnected in {connected_time:?}, two-way progress in {:?}",
                start.elapsed()
            );
        }
        for (peer, remote, changes, previous, tcp) in [
            (&client, target, &mut client_events, &mut last_client, true),
            (&host, id, &mut host_events, &mut last_host, false),
        ] {
            let current = peer.peer_status(remote).await.unwrap();
            let prev_transport = previous.as_ref().and_then(|s| s.transport.clone());
            let mut active = 0;
            while let Ok(event) = changes.try_recv() {
                let PeerEvent::Active(status) = event else {
                    panic!("handover must keep the same session");
                };
                assert!(status.connected && status.peer_id == remote);
                match status.transport {
                    Some(TransportKind::RelayedTcp { relay, .. }) if tcp => {
                        assert!(relay == endpoint)
                    }
                    Some(TransportKind::Relayed { relay, .. }) if !tcp => assert!(relay == udp),
                    _ => panic!("unexpected handover transport"),
                }
                active += 1;
                *previous = Some(status);
            }
            if tcp || i == 0 {
                assert!(
                    active > 0,
                    "missing path confirmation at handover {i}, TCP side {tcp}"
                );
            } else if silent == Some(true) {
                // Silent TCP handover moves the live relay slot in-place via its
                // token, so the remote peer keeps the same circuit without migrating.
                assert_eq!(
                    active, 0,
                    "silent TCP handover should keep the remote circuit at handover {i}"
                );
                assert_eq!(current.transport, prev_transport);
            } else if current.transport != prev_transport {
                assert!(
                    active > 0,
                    "missing path confirmation after circuit change at handover {i}"
                );
            }
            let last = previous.as_ref().expect("missing initial connection event");
            assert!(current.connected && current.floor == last.floor);
            assert!(current.transport == last.transport && current.relay_trace == last.relay_trace);
        }
    }
    drop(change);
    network.await?;
    dialer.shutdown().await;
    server.shutdown().await;
    client.shutdown().await;
    host.shutdown().await;
    worker.await?;
    server_task.await?;
    let _ = stop.send(());
    relay_task.await??;
    Ok(())
}

#[tokio::test]
async fn silent_direct_peer_is_closed() -> anyhow::Result<()> {
    silent_peer(false).await
}

#[tokio::test]
async fn silent_relayed_peer_is_closed() -> anyhow::Result<()> {
    silent_peer(true).await
}

/// Default timers. A stream survives a suspend and a short outage. If the
/// outage lasts, both ends close the session and wake their idle readers.
async fn silent_peer(relayed: bool) -> anyhow::Result<()> {
    use mesh_relay::{RelayConfig, RelayServer};
    use ncmesh::service::PeerConfig;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;

    let bind = "127.0.0.1:0".parse()?;
    let relay = RelayServer::bind(RelayConfig {
        listen_addrs: vec![bind],
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await?;
    let relay_addr = relay.local_addrs()[0];
    let (stop, done) = oneshot::channel();
    let relay_task = tokio::spawn(relay.run(async move {
        let _ = done.await;
    }));

    let (a, b) = (tempdir()?, tempdir()?);
    let pa = DurableStore::open(a.path())?.load_or_generate_identity()?.1;
    let pb = DurableStore::open(b.path())?.load_or_generate_identity()?.1;
    let mut cb = MeshServiceConfig::new(b.path(), bind);
    // The host must know the client's address to dial it in the A role.
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let client_addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let host_addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    cb.listen_addr = host_addr;
    let mut ca = MeshServiceConfig::new(a.path(), client_addr);
    let blocked = Arc::new(AtomicBool::new(false));
    // One proxy carries all traffic between the peers, in both directions.
    // Each source gets its own upstream socket, so a relay sees two clients.
    let proxy = {
        let (front, blocked) = (Arc::clone(&front), Arc::clone(&blocked));
        tokio::spawn(async move {
            let mut upstream = HashMap::new();
            let mut buf = [0; 2048];
            loop {
                let (n, from) = front.recv_from(&mut buf).await.unwrap();
                if blocked.load(Ordering::Relaxed) {
                    continue;
                }
                if !relayed {
                    let to = if from == host_addr {
                        client_addr
                    } else {
                        host_addr
                    };
                    let _ = front.send_to(&buf[..n], to).await;
                    continue;
                }
                let socket: &Arc<UdpSocket> = match upstream.entry(from) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        let (front, back) = (Arc::clone(&front), Arc::clone(&socket));
                        let blocked = Arc::clone(&blocked);
                        tokio::spawn(async move {
                            let mut buf = [0; 2048];
                            while let Ok((n, _)) = back.recv_from(&mut buf).await {
                                if !blocked.load(Ordering::Relaxed) {
                                    let _ = front.send_to(&buf[..n], from).await;
                                }
                            }
                        });
                        e.insert(socket)
                    }
                };
                let _ = socket.send_to(&buf[..n], relay_addr).await;
            }
        })
    };
    let through = front.local_addr()?;
    for (cfg, public_key) in [(&mut ca, pb), (&mut cb, pa)] {
        cfg.peers.push(PeerConfig {
            public_key,
            direct_addr: (!relayed).then_some(through),
            name: None,
        });
        cfg.auto_upgrade_direct = false;
        if relayed {
            cfg.relay_only = true;
            cfg.relays.push(through);
        }
    }
    let (client, rx, mut client_events, client_task) = MeshService::start_observed(ca).await?;
    let (dialer, _raw_a) = MeshStreamMux::new(client.clone(), rx);
    let (host, rx, mut host_events, host_task) = MeshService::start_observed(cb).await?;
    let (server, _raw_b) = MeshStreamMux::new(host.clone(), rx);
    let mut listener = server.listen(7).await?;
    let target = host.local_node_id();
    let mut tx = tokio::time::timeout(Duration::from_secs(8), dialer.connect(target, 7)).await??;
    let (id, mut rx) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await?
        .unwrap();

    let floor = host.peer_status(id).await.unwrap().floor;
    for step in 0..3 {
        match step {
            // Idle for longer than the timeout. Pings must keep it open.
            0 => tokio::time::sleep(Duration::from_secs(12)).await,
            // A suspend makes the peer look silent for a minute.
            1 => {
                client.clock().advance_by_ms(60_000);
                host.clock().advance_by_ms(60_000);
            }
            _ => {
                blocked.store(true, Ordering::Relaxed);
                // Long enough for keepalive pings and failover, shorter than
                // redial (2s keepalive + 4s) so the session stays on this floor.
                tokio::time::sleep(Duration::from_secs(5)).await;
                blocked.store(false, Ordering::Relaxed);
            }
        }
        // Two-way exchange so both peers record inbound activity and clear
        // unanswered-ping state before the next clock jump or outage.
        tx.write_u8(step).await?;
        let got = tokio::time::timeout(Duration::from_secs(3), rx.read_u8()).await??;
        assert_eq!(got, step);
        rx.write_u8(step).await?;
        let echoed = tokio::time::timeout(Duration::from_secs(3), tx.read_u8()).await??;
        assert_eq!(echoed, step);
    }
    assert_eq!(host.peer_status(id).await.unwrap().floor, floor);

    blocked.store(true, Ordering::Relaxed);
    let start = std::time::Instant::now();
    let limit = Duration::from_secs(13);
    let (left, right) = tokio::join!(
        tokio::time::timeout(limit, tx.read_u8()),
        tokio::time::timeout(limit, rx.read_u8())
    );
    for result in [left?, right?] {
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }
    assert!(start.elapsed() >= Duration::from_secs(9));
    for (peer, events) in [(target, &mut client_events), (id, &mut host_events)] {
        let closed = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let PeerEvent::Closed { peer_id, peer_code } = events.recv().await.unwrap() {
                    break (peer_id, peer_code);
                }
            }
        })
        .await?;
        assert_eq!(closed, (peer, None));
    }

    // The peers redial on their own once the network returns.
    blocked.store(false, Ordering::Relaxed);
    let mut tx = tokio::time::timeout(Duration::from_secs(15), dialer.connect(target, 7)).await??;
    let (_, mut rx) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await?
        .unwrap();
    tx.write_u8(9).await?;
    assert_eq!(rx.read_u8().await?, 9);

    dialer.shutdown().await;
    server.shutdown().await;
    client.shutdown().await;
    host.shutdown().await;
    client_task.await?;
    host_task.await?;
    proxy.abort();
    let _ = stop.send(());
    relay_task.await??;
    Ok(())
}

#[tokio::test]
async fn blocked_udp_relays_fail_over_to_tcp_within_the_session() -> anyhow::Result<()> {
    blocked_udp(false).await
}

#[tokio::test]
async fn blocked_direct_path_fails_over_to_tcp_within_the_session() -> anyhow::Result<()> {
    blocked_udp(true).await
}

/// All UDP stops, so most known relay paths are dead and only one still works:
/// TCP at both ends. A stream must move there before the session times out.
async fn blocked_udp(direct: bool) -> anyhow::Result<()> {
    use mesh_relay::{RelayConfig, RelayServer};
    use ncmesh::service::PeerConfig;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::net::UdpSocket;
    use tokio::sync::{oneshot, watch};

    /// Carries datagrams between `near` and `far` until blocked. Destination
    /// addresses arrive over `watch` channels once the peers bind `127.0.0.1:0`,
    /// avoiding a probe-and-rebind port race across concurrent tests.
    async fn udp_proxy(
        near: watch::Receiver<Option<SocketAddr>>,
        far: watch::Receiver<Option<SocketAddr>>,
        blocked: &Arc<AtomicBool>,
        tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    ) -> anyhow::Result<SocketAddr> {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let addr = front.local_addr()?;
        for (from, to, mut dst_rx) in [(&front, &back, far), (&back, &front, near)] {
            let (from, to, blocked) = (Arc::clone(from), Arc::clone(to), Arc::clone(blocked));
            tasks.push(tokio::spawn(async move {
                let mut buf = [0; 2048];
                while let Ok((n, _)) = from.recv_from(&mut buf).await {
                    if blocked.load(Ordering::Relaxed) {
                        continue;
                    }
                    let known = *dst_rx.borrow();
                    let dst = match known {
                        Some(addr) => addr,
                        None => match dst_rx.wait_for(Option::is_some).await {
                            Ok(guard) => match *guard {
                                Some(addr) => addr,
                                None => continue,
                            },
                            Err(_) => break,
                        },
                    };
                    if !blocked.load(Ordering::Relaxed) {
                        let _ = to.send_to(&buf[..n], dst).await;
                    }
                }
            }));
        }
        Ok(addr)
    }

    let bind: SocketAddr = "127.0.0.1:0".parse()?;
    // Two relays with UDP. The first also has TCP.
    let (mut udp, mut tcp, mut relays) = (Vec::new(), Vec::new(), Vec::new());
    for tcp_listen_addrs in [vec![bind], vec![]] {
        let relay = RelayServer::bind(RelayConfig {
            listen_addrs: vec![bind],
            tcp_listen_addrs,
            stats_interval: Duration::ZERO,
            ..RelayConfig::default()
        })
        .await?;
        udp.extend(relay.local_addrs());
        tcp.extend(relay.tcp_local_addrs());
        let (stop, done) = oneshot::channel();
        let task = tokio::spawn(relay.run(async move {
            let _ = done.await;
        }));
        relays.push((stop, task));
    }
    let tcp = tcp[0];

    let blocked = Arc::new(AtomicBool::new(false));
    let (a, b) = (tempdir()?, tempdir()?);
    let pa = DurableStore::open(a.path())?.load_or_generate_identity()?.1;
    let pb = DurableStore::open(b.path())?.load_or_generate_identity()?.1;
    let (tx_a, rx_a) = watch::channel(None);
    let (tx_b, rx_b) = watch::channel(None);
    let mut proxy_tasks = Vec::new();
    let mut ca = MeshServiceConfig::new(a.path(), bind);
    let mut cb = MeshServiceConfig::new(b.path(), bind);
    for (cfg, public_key, own_rx, peer_rx) in [
        (&mut ca, pb, rx_a.clone(), rx_b.clone()),
        (&mut cb, pa, rx_b.clone(), rx_a.clone()),
    ] {
        for &relay in &udp {
            let (_tx, relay_rx) = watch::channel(Some(relay));
            cfg.relays
                .push(udp_proxy(own_rx.clone(), relay_rx, &blocked, &mut proxy_tasks).await?);
        }
        cfg.discovery_keepalive_interval = Duration::from_millis(500);
        cfg.auto_upgrade_direct = false;
        cfg.relay_only = !direct;
        cfg.peers.push(PeerConfig {
            public_key,
            direct_addr: if direct {
                Some(udp_proxy(own_rx, peer_rx, &blocked, &mut proxy_tasks).await?)
            } else {
                None
            },
            name: None,
        });
    }
    let (client, rx, mut client_events, client_task) = MeshService::start_observed(ca).await?;
    let (dialer, _raw_a) = MeshStreamMux::new(client.clone(), rx);
    let (host, rx, mut host_events, host_task) = MeshService::start_observed(cb).await?;
    let (server, _raw_b) = MeshStreamMux::new(host.clone(), rx);
    let _ = tx_a.send(Some(client.local_addr()));
    let _ = tx_b.send(Some(host.local_addr()));
    let mut listener = server.listen(7).await?;
    let target = host.local_node_id();
    let mut tx = tokio::time::timeout(Duration::from_secs(8), dialer.connect(target, 7)).await??;
    let (id, mut rx) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await?
        .unwrap();

    // Add TCP late so that the peers start on UDP. Then let them discover it.
    host.add_relay(tcp, true).await?;
    client.add_relay(tcp, true).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    blocked.store(true, Ordering::Relaxed);
    let start = std::time::Instant::now();
    tx.write_u8(1).await?;
    let got = tokio::time::timeout(Duration::from_secs(6), rx.read_u8()).await??;
    assert_eq!(got, 1);
    rx.write_u8(2).await?;
    let got = tokio::time::timeout(Duration::from_secs(6), tx.read_u8()).await??;
    assert_eq!(got, 2);
    eprintln!("direct={direct}: moved to TCP in {:?}", start.elapsed());

    for (handle, peer, events) in [
        (&client, target, &mut client_events),
        (&host, id, &mut host_events),
    ] {
        let status = handle.peer_status(peer).await.unwrap();
        assert!(matches!(
            status.transport,
            Some(TransportKind::RelayedTcp { .. })
        ));
        let mut first = None;
        while let Ok(event) = events.try_recv() {
            let PeerEvent::Active(status) = event else {
                panic!("failover must keep the same session");
            };
            first = first.or(status.transport);
        }
        match first {
            Some(TransportKind::Direct(_)) => assert!(direct),
            Some(TransportKind::Relayed { .. }) => assert!(!direct),
            _ => panic!("started on {first:?}"),
        }
    }
    dialer.shutdown().await;
    server.shutdown().await;
    client.shutdown().await;
    host.shutdown().await;
    client_task.await?;
    host_task.await?;
    for task in proxy_tasks {
        task.abort();
    }
    for (stop, task) in relays {
        let _ = stop.send(());
        task.await??;
    }
    Ok(())
}
