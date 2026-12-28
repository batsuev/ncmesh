use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mesh_relay::{RelayConfig, RelayServer};
use ncmesh_voice_core::engine::{VoiceEngine, VoiceEngineConfig};
use ncmesh_voice_core::protocol::CODEC_ULAW_16K;
use ncmesh_voice_core::settings::VoiceCoreSettings;
use tempfile::TempDir;

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    cond()
}

fn spawn_local_relay() -> (tokio::runtime::Runtime, SocketAddr) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let addr = rt.block_on(async {
        let cfg = RelayConfig {
            listen_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            ..Default::default()
        };
        let server = RelayServer::bind(cfg).await.unwrap();
        let addr = server.local_addrs()[0];
        tokio::spawn(async move {
            let _ = server.run(std::future::pending::<()>()).await;
        });
        addr
    });
    (rt, addr)
}

fn make_relayed_engine(name: &str, relay_addr: SocketAddr) -> (TempDir, VoiceEngine) {
    let dir = TempDir::new().unwrap();
    let settings = VoiceCoreSettings {
        connect_timeout: Duration::from_secs(10),
        ring_timeout: Duration::from_secs(10),
        ..Default::default()
    };
    let eng = VoiceEngine::new(VoiceEngineConfig {
        state_dir: dir.path().to_path_buf(),
        seed_dir: None,
        display_name: name.to_string(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        relays: vec![format!("webrtc://{relay_addr}")],
        use_default_relays: false,
        settings,
    })
    .unwrap();
    eng.start().unwrap();
    (dir, eng)
}

#[test]
fn end_to_end_ring_accept_audio_exchange_and_decline_over_local_relay() {
    let (_relay_rt, relay_addr) = spawn_local_relay();
    let (_dir_a, alice) = make_relayed_engine("Alice", relay_addr);
    let (_dir_b, bob) = make_relayed_engine("Bob", relay_addr);

    let bob_rx = Arc::new(Mutex::new(Vec::<(String, u8, Vec<u8>)>::new()));
    let alice_rx = Arc::new(Mutex::new(Vec::<(String, u8, Vec<u8>)>::new()));

    let bob_rx_c = Arc::clone(&bob_rx);
    bob.set_audio_callback(Some(Arc::new(
        move |peer, codec, _flags, _seq, _lvl, payload| {
            bob_rx_c
                .lock()
                .unwrap()
                .push((peer.to_string(), codec, payload.to_vec()));
        },
    )));

    let alice_rx_c = Arc::clone(&alice_rx);
    alice.set_audio_callback(Some(Arc::new(
        move |peer, codec, _flags, _seq, _lvl, payload| {
            alice_rx_c
                .lock()
                .unwrap()
                .push((peer.to_string(), codec, payload.to_vec()));
        },
    )));

    // 1. Alice places a 1-to-1 call directly to Bob's call card
    let bob_card = bob.status_snapshot().call_card;
    assert!(bob_card.starts_with("ncmesh-call:?"));
    let call_id = alice.place_call(&bob_card, Some("Sync Call")).unwrap();
    assert!(!call_id.is_empty());

    // 2. Bob receives the incoming ring with callerName "Alice"
    assert!(
        wait_until(Duration::from_secs(10), || {
            bob.status_snapshot().incoming_ring.is_some()
        }),
        "Bob did not receive incoming ring"
    );
    let incoming = bob.status_snapshot().incoming_ring.unwrap();
    assert_eq!(incoming.call_id, call_id);
    assert_eq!(incoming.caller_name, "Alice");
    assert_eq!(incoming.room_name, "Sync Call");

    // 3. Bob accepts -> automatically replies `accept` on port 7401 and joins Alice's room on port 7400
    bob.accept_incoming_call(&incoming.call_id).unwrap();

    assert!(
        wait_until(Duration::from_secs(10), || {
            alice.status_snapshot().participants.len() == 2
                && bob.status_snapshot().participants.len() == 2
        }),
        "Both participants must appear in the active voice room"
    );

    // 4. Bidirectional G.711 u-law 16kHz voice frames (320 bytes = 20ms)
    let alice_frame = vec![0x55u8; 320];
    let bob_frame = vec![0xaau8; 320];
    assert!(alice.send_audio_frame(CODEC_ULAW_16K, true, false, 140, &alice_frame));
    assert!(bob.send_audio_frame(CODEC_ULAW_16K, true, false, 160, &bob_frame));

    assert!(
        wait_until(Duration::from_secs(5), || {
            !bob_rx.lock().unwrap().is_empty() && !alice_rx.lock().unwrap().is_empty()
        }),
        "Bidirectional voice frames must be delivered"
    );
    assert_eq!(bob_rx.lock().unwrap()[0].1, CODEC_ULAW_16K);
    assert_eq!(bob_rx.lock().unwrap()[0].2, alice_frame);
    assert_eq!(alice_rx.lock().unwrap()[0].1, CODEC_ULAW_16K);
    assert_eq!(alice_rx.lock().unwrap()[0].2, bob_frame);

    // 5. Hang up cleanly
    bob.leave_call().unwrap();
    alice.leave_call().unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        alice.status_snapshot().state == "ready" && bob.status_snapshot().state == "ready"
    }));

    // 6. Second call -> Bob declines cleanly
    let call_id_2 = alice.place_call(&bob_card, None).unwrap();
    assert!(wait_until(Duration::from_secs(10), || {
        bob.status_snapshot().incoming_ring.is_some()
    }));
    assert!(bob.decline_incoming_call(&call_id_2, "busy"));
    assert!(wait_until(Duration::from_secs(5), || {
        alice.status_snapshot().outgoing_ring_status == "declined"
    }));

    alice.stop();
    bob.stop();
}

#[test]
fn end_to_end_pinned_short_link_rendezvous_and_room_locking_over_local_relay() {
    let (_relay_rt, relay_addr) = spawn_local_relay();
    let (_dir_a, alice) = make_relayed_engine("Alice", relay_addr);
    let (_dir_b, bob) = make_relayed_engine("Bob", relay_addr);
    let (_dir_c, charlie) = make_relayed_engine("Charlie", relay_addr);

    // 1. Alice creates a room -> automatically starts QUIC-covered UDP short-link rendezvous.
    let full_invite = alice.create_room("MyMesh Sync").unwrap();
    assert!(full_invite.starts_with("ncmesh-voice:?"));
    let snap = alice.status_snapshot();
    assert!(
        snap.short_call_url.starts_with("https://mymesh.dev/#call="),
        "expected mymesh.dev short URL, got: {}",
        snap.short_call_url
    );
    assert!(!snap.locked);
    let first_short_url = snap.short_call_url.clone();

    // 2. Bob joins directly via the short https://mymesh.dev/#call=... URL (resolving + pin-verifying over local mesh-relay!).
    bob.join_room(&first_short_url).unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || {
            alice.status_snapshot().participants.len() == 2
                && bob.status_snapshot().participants.len() == 2
        }),
        "Bob must join Alice's room via short rendezvous link"
    );

    // 3. Alice locks the room -> short link disabled, full key joins rejected with "room is locked".
    alice.set_room_locked(true).unwrap();
    let locked_snap = alice.status_snapshot();
    assert!(locked_snap.locked);
    assert!(locked_snap.short_call_url.is_empty());

    let err = charlie.join_room(&full_invite).unwrap_err();
    assert!(
        err.to_lowercase().contains("locked"),
        "expected room locked error, got: {err}"
    );

    // 4. Alice unlocks -> mints a brand-new short URL and Charlie can join with it!
    alice.set_room_locked(false).unwrap();
    let unlocked_snap = alice.status_snapshot();
    assert!(!unlocked_snap.locked);
    assert!(
        unlocked_snap
            .short_call_url
            .starts_with("https://mymesh.dev/#call=")
    );
    assert_ne!(unlocked_snap.short_call_url, first_short_url);

    charlie.join_room(&unlocked_snap.short_call_url).unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || {
            alice.status_snapshot().participants.len() == 3
                && charlie.status_snapshot().participants.len() == 3
        }),
        "Charlie must join after room unlock using fresh short URL"
    );

    charlie.stop();
    bob.stop();
    alice.stop();
}
