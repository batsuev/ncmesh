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
    let mut config = MeshServiceConfig::new(host_dir.path(), bind);
    config.allowed_peer_ids.push(source);
    let (host, rx, mut changes, worker) = MeshService::start_observed(config).await.unwrap();
    let (mux, _) = MeshStreamMux::new(host.clone(), rx);
    let destination = MeshAddress::new(target).with_direct_addrs([host.local_addr()]);

    let mut retired = None;
    for code in [0, 17] {
        let config = MeshServiceConfig::new(peer_dir.path(), bind);
        let (peer, rx, task) = MeshService::start(config).await.unwrap();
        let addr = peer.local_addr();
        let (client, _) = MeshStreamMux::new(peer.clone(), rx);
        peer.connect_address(destination.clone()).await.unwrap();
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
