//! What two peers and a relay put on the wire, as a filter on the path sees it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mesh_relay::{RelayConfig, RelayServer};
use ncmesh::cover::{BASE_DATAGRAM, Datagram, GREETING_LEN, UDP_DATAGRAM_CAP, classify};
use ncmesh::service::{MeshService, MeshServiceConfig, PeerConfig, TransportKind};
use ncmesh::store::DurableStore;
use ncmesh::stream::MeshStreamMux;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

/// Datagrams seen in one direction.
#[derive(Default, Debug)]
struct Seen {
    greetings: usize,
    covered: usize,
    plain: usize,
    /// Covered datagrams larger than the base size.
    full: usize,
    /// Datagrams the path was too narrow for.
    dropped: usize,
}

impl Seen {
    fn add(&mut self, datagram: &[u8]) {
        match classify(datagram) {
            Datagram::Greeting => {
                assert_eq!(datagram.len(), GREETING_LEN);
                self.greetings += 1;
            }
            Datagram::Inner(_) => {
                self.covered += 1;
                self.full += usize::from(datagram.len() > BASE_DATAGRAM);
            }
            Datagram::Plain(_) | Datagram::Invalid => self.plain += 1,
        }
    }
}

/// The bytes one TCP connection carried to the relay and back.
type Captured = (Vec<u8>, Vec<u8>);

/// Splits a TCP byte stream into TLS records and returns their types.
/// Panics when the bytes are not whole records.
fn tls_record_types(mut bytes: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while !bytes.is_empty() {
        assert!(bytes.len() >= 5, "a record header is cut short");
        assert_eq!(bytes[1], 3, "not a TLS record");
        let len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        assert!(bytes.len() >= 5 + len, "a record is cut short");
        types.push(bytes[0]);
        bytes = &bytes[5 + len..];
    }
    types
}

async fn relayed_pair(tcp: bool) -> anyhow::Result<()> {
    let bind: SocketAddr = "127.0.0.1:0".parse()?;
    let relay = RelayServer::bind(RelayConfig {
        listen_addrs: vec![bind],
        tcp_listen_addrs: vec![bind],
        stats_interval: Duration::ZERO,
        ..RelayConfig::default()
    })
    .await?;
    let relay_udp = relay.local_addrs()[0];
    let relay_tcp = relay.tcp_local_addrs()[0];
    let (stop, done) = oneshot::channel();
    let relay_task = tokio::spawn(relay.run(async move {
        let _ = done.await;
    }));

    // Everything between the peers and the relay crosses one of these.
    let to_relay = Arc::new(Mutex::new(Seen::default()));
    let from_relay = Arc::new(Mutex::new(Seen::default()));
    let front = Arc::new(UdpSocket::bind(bind).await?);
    let udp_proxy = {
        let (front, up, down) = (
            Arc::clone(&front),
            Arc::clone(&to_relay),
            Arc::clone(&from_relay),
        );
        tokio::spawn(async move {
            let mut upstream: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = [0; 2048];
            loop {
                let (n, from) = front.recv_from(&mut buf).await.unwrap();
                up.lock().unwrap().add(&buf[..n]);
                if let std::collections::hash_map::Entry::Vacant(slot) = upstream.entry(from) {
                    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    let (front, back, down) =
                        (Arc::clone(&front), Arc::clone(&socket), Arc::clone(&down));
                    tokio::spawn(async move {
                        let mut buf = [0; 2048];
                        while let Ok((n, _)) = back.recv_from(&mut buf).await {
                            down.lock().unwrap().add(&buf[..n]);
                            let _ = front.send_to(&buf[..n], from).await;
                        }
                    });
                    slot.insert(socket);
                }
                let _ = upstream[&from].send_to(&buf[..n], relay_udp).await;
            }
        })
    };
    let streams: Arc<Mutex<Vec<Captured>>> = Arc::default();
    let tcp_front = TcpListener::bind(bind).await?;
    let through_tcp = tcp_front.local_addr()?;
    let tcp_proxy = {
        let streams = Arc::clone(&streams);
        tokio::spawn(async move {
            loop {
                let (mut client, _) = tcp_front.accept().await.unwrap();
                let mut server = TcpStream::connect(relay_tcp).await.unwrap();
                let slot = {
                    let mut all = streams.lock().unwrap();
                    all.push((Vec::new(), Vec::new()));
                    all.len() - 1
                };
                let streams = Arc::clone(&streams);
                tokio::spawn(async move {
                    let (mut a, mut b) = ([0; 4096], [0; 4096]);
                    loop {
                        tokio::select! {
                            n = client.read(&mut a) => {
                                let Ok(n @ 1..) = n else { break };
                                streams.lock().unwrap()[slot].0.extend_from_slice(&a[..n]);
                                if server.write_all(&a[..n]).await.is_err() { break }
                            }
                            n = server.read(&mut b) => {
                                let Ok(n @ 1..) = n else { break };
                                streams.lock().unwrap()[slot].1.extend_from_slice(&b[..n]);
                                if client.write_all(&b[..n]).await.is_err() { break }
                            }
                        }
                    }
                });
            }
        })
    };

    let (a, b) = (tempdir()?, tempdir()?);
    let pa = DurableStore::open(a.path())?.load_or_generate_identity()?.1;
    let pb = DurableStore::open(b.path())?.load_or_generate_identity()?.1;
    let mut ca = MeshServiceConfig::new(a.path(), bind);
    let mut cb = MeshServiceConfig::new(b.path(), bind);
    for (cfg, public_key) in [(&mut ca, pb), (&mut cb, pa)] {
        cfg.peers.push(PeerConfig {
            public_key,
            direct_addr: None,
            name: None,
        });
        cfg.relay_only = true;
        if tcp {
            cfg.tcp_relays.push(through_tcp);
        } else {
            cfg.relays.push(front.local_addr()?);
        }
    }
    let (client, rx, client_task) = MeshService::start(ca).await?;
    let (dialer, _raw_a) = MeshStreamMux::new(client.clone(), rx);
    let (host, rx, host_task) = MeshService::start(cb).await?;
    let (server, _raw_b) = MeshStreamMux::new(host.clone(), rx);
    let mut listener = server.listen(7).await?;
    let target = host.local_node_id();
    let mut tx = tokio::time::timeout(Duration::from_secs(8), dialer.connect(target, 7)).await??;
    let (id, mut rx) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await?
        .unwrap();

    // Full-size records in both directions.
    let payload = vec![0x5a; 64 * 1024];
    tx.write_all(&payload).await?;
    let mut got = vec![0; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), rx.read_exact(&mut got)).await??;
    assert_eq!(got, payload);
    let transport = host.peer_status(id).await.unwrap().transport;
    if tcp {
        assert!(matches!(transport, Some(TransportKind::RelayedTcp { .. })));
    } else {
        assert!(matches!(transport, Some(TransportKind::Relayed { .. })));
    }

    client.shutdown().await;
    host.shutdown().await;
    let _ = (client_task.await, host_task.await);
    let _ = stop.send(());
    let _ = relay_task.await;
    udp_proxy.abort();
    tcp_proxy.abort();

    let (up, down) = (to_relay.lock().unwrap(), from_relay.lock().unwrap());
    if tcp {
        let streams = streams.lock().unwrap();
        assert!(streams.len() >= 2, "each peer opens a connection");
        for (sent, received) in streams.iter() {
            // ClientHello in a TLS 1.0 record, as browsers send it.
            assert_eq!(sent[..3], [0x16, 3, 1]);
            let sent = tls_record_types(sent);
            assert_eq!(sent[..3], [0x16, 0x14, 0x17]);
            assert!(sent[3..].iter().all(|&kind| kind == 0x17));
            let received = tls_record_types(received);
            assert_eq!(received[..3], [0x16, 0x14, 0x17]);
            assert!(received[3..].iter().all(|&kind| kind == 0x17));
            assert!(sent.len() > 3 && received.len() > 3, "no mesh frames");
        }
        assert_eq!((up.covered, up.plain), (0, 0), "UDP used: {up:?}");
    } else {
        // Each peer opens its flow with a greeting and the relay answers it.
        assert!(up.greetings >= 2 && down.greetings >= 2, "{up:?} {down:?}");
        assert!(up.covered > 50 && down.covered > 50, "{up:?} {down:?}");
        assert_eq!((up.plain, down.plain), (0, 0), "{up:?} {down:?}");
    }
    Ok(())
}

#[tokio::test]
async fn udp_between_peers_and_a_relay_is_all_quic_shaped() -> anyhow::Result<()> {
    relayed_pair(false).await
}

#[tokio::test]
async fn tcp_between_peers_and_a_relay_is_all_tls_records() -> anyhow::Result<()> {
    relayed_pair(true).await
}

/// Two peers on a direct path, with no relay.
/// Two peers exchange a stream through a hop that drops every datagram
/// larger than `limit`, without a report. Returns what the hop saw.
async fn direct_pair(limit: usize) -> anyhow::Result<Seen> {
    let bind: SocketAddr = "127.0.0.1:0".parse()?;
    let client_addr = std::net::UdpSocket::bind(bind)?.local_addr()?;
    let host_addr = std::net::UdpSocket::bind(bind)?.local_addr()?;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let front = Arc::new(UdpSocket::bind(bind).await?);
    let through = front.local_addr()?;
    let proxy = {
        let (front, seen) = (Arc::clone(&front), Arc::clone(&seen));
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            loop {
                let (n, from) = front.recv_from(&mut buf).await.unwrap();
                if n > limit {
                    seen.lock().unwrap().dropped += 1;
                    continue;
                }
                seen.lock().unwrap().add(&buf[..n]);
                let to = if from == host_addr {
                    client_addr
                } else {
                    host_addr
                };
                let _ = front.send_to(&buf[..n], to).await;
            }
        })
    };

    let (a, b) = (tempdir()?, tempdir()?);
    let pa = DurableStore::open(a.path())?.load_or_generate_identity()?.1;
    let pb = DurableStore::open(b.path())?.load_or_generate_identity()?.1;
    let mut ca = MeshServiceConfig::new(a.path(), client_addr);
    let mut cb = MeshServiceConfig::new(b.path(), host_addr);
    for (cfg, public_key) in [(&mut ca, pb), (&mut cb, pa)] {
        cfg.peers.push(PeerConfig {
            public_key,
            direct_addr: Some(through),
            name: None,
        });
        cfg.auto_upgrade_direct = false;
    }
    let (client, rx, client_task) = MeshService::start(ca).await?;
    let (dialer, _raw_a) = MeshStreamMux::new(client.clone(), rx);
    let (host, rx, host_task) = MeshService::start(cb).await?;
    let (server, _raw_b) = MeshStreamMux::new(host.clone(), rx);
    let mut listener = server.listen(7).await?;
    let target = host.local_node_id();
    let mut tx = tokio::time::timeout(Duration::from_secs(8), dialer.connect(target, 7)).await??;
    let (_, mut rx) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await?
        .unwrap();
    let payload = vec![0x5a; 64 * 1024];
    tx.write_all(&payload).await?;
    let mut got = vec![0; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), rx.read_exact(&mut got)).await??;
    assert_eq!(got, payload);

    client.shutdown().await;
    host.shutdown().await;
    let _ = (client_task.await, host_task.await);
    proxy.abort();
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    Ok(seen)
}

#[tokio::test]
async fn udp_between_two_peers_is_all_quic_shaped() -> anyhow::Result<()> {
    let seen = direct_pair(UDP_DATAGRAM_CAP).await?;
    // One peer opens the flow with a greeting and the other answers it.
    assert!(seen.greetings >= 2, "{seen:?}");
    assert!(seen.covered > 50, "{seen:?}");
    assert_eq!(seen.plain, 0, "{seen:?}");
    // Packets travel whole.
    assert_eq!(seen.dropped, 0, "{seen:?}");
    assert!(seen.full > 50, "{seen:?}");
    Ok(())
}

#[tokio::test]
async fn a_path_too_narrow_for_a_full_datagram_still_carries_a_stream() -> anyhow::Result<()> {
    // The smallest path that works, and the 1,100-byte hop of the lab, less
    // the IP and UDP headers.
    for limit in [BASE_DATAGRAM, 1100 - 28] {
        let seen = direct_pair(limit).await?;
        // Greetings and probes were lost, and what did not fit went in parts.
        assert!(seen.dropped >= 2, "{limit}: {seen:?}");
        assert_eq!(seen.greetings, 0, "{limit}: {seen:?}");
        if limit == BASE_DATAGRAM {
            assert_eq!(seen.full, 0, "{limit}: {seen:?}");
        }
        assert!(seen.covered > 100, "{limit}: {seen:?}");
        assert_eq!(seen.plain, 0, "{limit}: {seen:?}");
        // Probes back off, so they stay few.
        assert!(seen.dropped < 16, "{limit}: {seen:?}");
    }
    Ok(())
}
