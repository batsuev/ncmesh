//! WebRTC data channels against a live relay, using the same steps as the
//! browser client: the client writes the relay's side of the negotiation.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use mesh_relay::{
    AtomicRelayStats, RelayConfig, RelayServer, RelayStatsSnapshot, WEBRTC_CERT_SHA256,
};
use ncmesh::{
    CircuitId, NodeId, RELAY_BIND_REPORT_SIZE, RELAY_HELLO_SIZE, RelayPeers, RelayTrace,
    RelayTransport, UDP_CAP, random_bytes, relay_bind_request_reports, relay_challenge_check,
    relay_forward_unwrap, relay_forward_wrap, relay_hello_encode, relay_peers_decode,
};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::config::Fingerprint;
use str0m::ice::IceCreds;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
// A native peer speaks the QUIC cover on the mesh UDP port.
use ncmesh::cover::Socket as Native;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

struct Relay {
    udp: SocketAddr,
    webrtc: SocketAddr,
    stats: Arc<AtomicRelayStats>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<RelayStatsSnapshot>,
}

impl Relay {
    async fn start(config: RelayConfig) -> Self {
        let server = RelayServer::bind(RelayConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            webrtc_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            slots: 64,
            stats_interval: Duration::ZERO,
            ..config
        })
        .await
        .unwrap();
        let (stop, stopped) = oneshot::channel();
        Self {
            udp: server.local_addrs()[0],
            webrtc: server.webrtc_local_addrs()[0],
            stats: server.stats(),
            stop,
            task: tokio::spawn(async move {
                server
                    .run(async {
                        let _ = stopped.await;
                    })
                    .await
                    .unwrap()
            }),
        }
    }

    async fn stop(self) -> RelayStatsSnapshot {
        self.stop.send(()).unwrap();
        timeout(WAIT, self.task).await.unwrap().unwrap()
    }
}

struct Client {
    socket: UdpSocket,
    relay: SocketAddr,
    rtc: Rtc,
    channel: ChannelId,
}

#[derive(Debug)]
enum Happened {
    Open,
    Data(Vec<u8>),
    Closed,
}

impl Client {
    async fn new(relay: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rtc = RtcConfig::new().clear_codecs().build(Instant::now());
        let local = Candidate::host(socket.local_addr().unwrap(), "udp").unwrap();
        rtc.add_local_candidate(local).unwrap();
        rtc.add_remote_candidate(Candidate::host(relay, "udp").unwrap());
        let mut random = [0u8; 16];
        random_bytes(&mut random).unwrap();
        let secret: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let mut api = rtc.direct_api();
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: WEBRTC_CERT_SHA256.to_vec(),
        });
        api.set_remote_ice_credentials(IceCreds {
            ufrag: secret.clone(),
            pass: secret,
        });
        api.set_ice_controlling(true);
        api.start_dtls(true).unwrap();
        api.start_sctp(true);
        let channel = api.create_data_channel(ChannelConfig {
            ordered: false,
            reliability: Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: Some(0),
            ..ChannelConfig::default()
        });
        Self {
            socket,
            relay,
            rtc,
            channel,
        }
    }

    async fn open(relay: &Relay) -> Self {
        let mut client = Self::new(relay.webrtc).await;
        assert!(matches!(client.next().await, Happened::Open));
        client
    }

    /// Run the connection until something visible to the application happens.
    async fn next(&mut self) -> Happened {
        timeout(WAIT, async {
            let mut buf = [0u8; 2048];
            loop {
                let deadline = match self.rtc.poll_output() {
                    Err(_) => return Happened::Closed,
                    Ok(Output::Timeout(at)) => at,
                    Ok(Output::Transmit(packet)) => {
                        let _ = self.socket.send_to(&packet.contents, self.relay).await;
                        continue;
                    }
                    Ok(Output::Event(event)) => match event {
                        Event::ChannelOpen(id, _) if id == self.channel => return Happened::Open,
                        Event::ChannelData(data) => return Happened::Data(data.data),
                        Event::ChannelClose(_)
                        | Event::Closed
                        | Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                            return Happened::Closed;
                        }
                        _ => continue,
                    },
                };
                let input = tokio::select! {
                    received = self.socket.recv_from(&mut buf) => {
                        let (len, source) = received.unwrap();
                        Input::Receive(Instant::now(), Receive {
                            proto: Protocol::Udp,
                            source,
                            destination: self.socket.local_addr().unwrap(),
                            contents: buf[..len].try_into().unwrap(),
                        })
                    }
                    _ = tokio::time::sleep_until(deadline.into()) => {
                        Input::Timeout(Instant::now())
                    }
                };
                if self.rtc.handle_input(input).is_err() {
                    return Happened::Closed;
                }
            }
        })
        .await
        .expect("the connection stalled")
    }

    fn send(&mut self, payload: &[u8]) {
        let mut channel = self.rtc.channel(self.channel).unwrap();
        assert!(channel.write(true, payload).unwrap());
        self.rtc
            .handle_input(Input::Timeout(Instant::now()))
            .unwrap();
    }

    async fn receive(&mut self) -> Vec<u8> {
        match self.next().await {
            Happened::Data(data) => data,
            other => panic!("expected a datagram, got {other:?}"),
        }
    }

    async fn bind(&mut self, me: &NodeId, peer: &NodeId) -> RelayPeers {
        let nonce = nonce();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(me, &nonce, &mut hello);
        self.send(&hello);
        let challenge = self.receive().await;
        relay_challenge_check(&challenge, me, &nonce).unwrap();
        let mut buf = [0u8; RELAY_BIND_REPORT_SIZE];
        let bind = relay_bind_request_reports(&challenge, me, &nonce, peer, &mut buf).unwrap();
        self.send(bind);
        relay_peers_decode(&self.receive().await, &nonce).unwrap()
    }
}

fn nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).unwrap();
    nonce
}

async fn udp_receive(socket: &Native) -> Vec<u8> {
    let mut buf = [0u8; UDP_CAP];
    let (len, _) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf[..len].to_vec()
}

async fn udp_bind(socket: &Native, relay: SocketAddr, me: &NodeId, peer: &NodeId) -> RelayPeers {
    let nonce = nonce();
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(me, &nonce, &mut hello);
    socket.send_to(&hello, relay).await.unwrap();
    let challenge = udp_receive(socket).await;
    let mut buf = [0u8; RELAY_BIND_REPORT_SIZE];
    let bind = relay_bind_request_reports(&challenge, me, &nonce, peer, &mut buf).unwrap();
    socket.send_to(bind, relay).await.unwrap();
    relay_peers_decode(&udp_receive(socket).await, &nonce).unwrap()
}

/// Packet limits in mesh.h for one relay and for a path between relays.
const FORWARD_MAX_INNER: usize = 1174;
const TRUNK_MAX_INNER: usize = 1163;

/// The largest session record within `max` bytes.
fn largest_record(max: usize, number: u64) -> Vec<u8> {
    (64..max)
        .rev()
        .find_map(|len| {
            let record = ncmesh::protobuf::Record {
                record_type: 3,
                sender: 1,
                session: &[8; 48],
                number,
                sealed: &vec![number as u8; len],
            }
            .encode();
            (record.len() <= max).then_some(record)
        })
        .expect("some record size must fit")
}

/// Check the return circuit and inner bytes independently of path reporting.
async fn exchange(
    browser: &mut Client,
    native: &Native,
    native_relay: SocketAddr,
    to_native: CircuitId,
    to_browser: CircuitId,
    record: &[u8],
) -> [Vec<u8>; 2] {
    let mut wrapped = [0u8; UDP_CAP];
    let len = relay_forward_wrap(&to_native, record, &mut wrapped).unwrap();
    browser.send(&wrapped[..len]);
    let received = tokio::select! {
        received = udp_receive(native) => received,
        other = browser.next() => panic!("unexpected {other:?}"),
    };
    let (source, inner) = relay_forward_unwrap(&received).unwrap();
    assert_eq!((source, inner), (to_browser, record));
    let at_native = received;

    let len = relay_forward_wrap(&to_browser, record, &mut wrapped).unwrap();
    native.send_to(&wrapped[..len], native_relay).await.unwrap();
    let received = browser.receive().await;
    let (source, inner) = relay_forward_unwrap(&received).unwrap();
    assert_eq!((source, inner), (to_native, record));
    [at_native, received]
}

async fn check_client_transports(
    browser: &mut Client,
    native: &Native,
    native_relay: SocketAddr,
    to_native: CircuitId,
    to_browser: CircuitId,
    hops: usize,
) {
    use ncmesh::protobuf::{RECORD_READY, Record};
    let ready = Record {
        record_type: RECORD_READY,
        sender: 1,
        session: &[8; 48],
        number: 0,
        sealed: &[7; 16],
    }
    .encode();
    let [at_native, at_browser] =
        exchange(browser, native, native_relay, to_native, to_browser, &ready).await;
    for (packet, expected) in [
        (at_native, RelayTransport::WebRtc),
        (at_browser, RelayTransport::Udp),
    ] {
        let path = RelayTrace::from_forward(&packet).unwrap();
        assert_eq!(path.client_transport(), expected);
        let mut links = path.links();
        assert_eq!(links.len(), hops);
        assert_eq!(links.next().unwrap().incoming, expected);
        assert!(links.all(|link| link.incoming == RelayTransport::Udp));
    }
}

fn assert_no_report(packets: [Vec<u8>; 2]) {
    for packet in packets {
        let f = ncmesh::protobuf::Forward::read(&packet).unwrap();
        assert!(f.via.is_empty());
        assert_eq!(f.tcp_mask, 0);
        assert_eq!(f.client_transport, 0);
    }
}

#[tokio::test]
async fn data_channel_and_udp_clients_exchange_full_size_packets() {
    let relay = Relay::start(RelayConfig::default()).await;
    let (browser_id, native_id) = (NodeId([1; 48]), NodeId([2; 48]));
    let mut browser = Client::open(&relay).await;
    let native = Native::bind("127.0.0.1:0").await.unwrap();

    let first = browser.bind(&browser_id, &native_id).await;
    assert_eq!(first.self_addr, browser.socket.local_addr().unwrap());
    assert!(first.candidates.is_empty());
    let found = udp_bind(&native, relay.udp, &native_id, &browser_id).await;
    let to_browser = found.candidates[0].circuit_id;
    let found = browser.bind(&browser_id, &native_id).await;
    let to_native = found.candidates[0].circuit_id;

    check_client_transports(&mut browser, &native, relay.udp, to_native, to_browser, 1).await;
    for number in 1..=20 {
        assert_no_report(
            exchange(
                &mut browser,
                &native,
                relay.udp,
                to_native,
                to_browser,
                &largest_record(FORWARD_MAX_INNER, number),
            )
            .await,
        );
    }
    assert_eq!(relay.stats.active_webrtc_conns.load(Ordering::Relaxed), 1);
    let stats = relay.stop().await;
    assert_eq!(stats.forwards_sent, 42);
    assert_eq!(stats.active_webrtc_conns, 0);
    // A stopping relay says so. Clients need not wait for an ICE timeout.
    assert!(matches!(browser.next().await, Happened::Closed));
}

#[tokio::test]
async fn data_channel_clients_reach_peers_on_a_federated_relay() {
    let entry = Relay::start(RelayConfig::default()).await;
    let exit = Relay::start(RelayConfig {
        peer_relays: vec![entry.udp],
        ..RelayConfig::default()
    })
    .await;
    let (browser_id, native_id) = (NodeId([1; 48]), NodeId([2; 48]));
    let mut browser = Client::open(&entry).await;
    let native = Native::bind("127.0.0.1:0").await.unwrap();

    // Presence spreads between the relays, so keep asking as a peer does.
    let (to_native, to_browser) = timeout(WAIT, async {
        loop {
            let near = browser.bind(&browser_id, &native_id).await;
            let far = udp_bind(&native, exit.udp, &native_id, &browser_id).await;
            if let (Some(near), Some(far)) = (near.candidates.first(), far.candidates.first()) {
                // A data channel address cannot accept direct packets.
                assert!(far.direct_addr.ip().is_unspecified());
                assert!(!near.direct_addr.ip().is_unspecified());
                return (near.circuit_id, far.circuit_id);
            }
        }
    })
    .await
    .expect("the relays never found both clients");
    check_client_transports(&mut browser, &native, exit.udp, to_native, to_browser, 2).await;
    assert_no_report(
        exchange(
            &mut browser,
            &native,
            exit.udp,
            to_native,
            to_browser,
            &largest_record(TRUNK_MAX_INNER, 1),
        )
        .await,
    );
    entry.stop().await;
    exit.stop().await;
}

#[tokio::test]
async fn open_channels_count_against_the_per_ip_limit() {
    let relay = Relay::start(RelayConfig {
        per_ip: 1,
        ..RelayConfig::default()
    })
    .await;
    let mut first = Client::open(&relay).await;
    let mut second = Client::new(relay.webrtc).await;
    // SCTP may finish on the client before the relay turns it away.
    let mut outcome = second.next().await;
    if matches!(outcome, Happened::Open) {
        outcome = second.next().await;
    }
    assert!(matches!(outcome, Happened::Closed));
    let peers = first.bind(&NodeId([1; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, first.socket.local_addr().unwrap());
    relay.stop().await;
}

#[tokio::test]
async fn data_channels_reject_junk_and_relay_to_relay_traffic() {
    let relay = Relay::start(RelayConfig::default()).await;
    let mut client = Client::open(&relay).await;
    let before = relay.stats.rejected.load(Ordering::Relaxed);
    client.send(&[1, 2, 3]);
    let hello = ncmesh::protobuf::NeighborHello {
        node: &[1; 48],
        nonce: &[2; 16],
        padding: &[0; 57],
    }
    .encode();
    assert!(mesh_relay::federation::is_federation_packet(&hello));
    client.send(&hello);
    // The next reply must be the challenge, not a neighbor cookie.
    client.bind(&NodeId([1; 48]), &NodeId::ZERO).await;
    assert!(relay.stats.rejected.load(Ordering::Relaxed) >= before + 2);
    relay.stop().await;
}

#[tokio::test]
async fn an_open_channel_keeps_its_address() {
    let relay = Relay::start(RelayConfig::default()).await;
    let mut client = Client::open(&relay).await;
    let mut intruder = Client::new(relay.webrtc).await;
    let check = loop {
        match intruder.rtc.poll_output().unwrap() {
            Output::Transmit(packet) => break packet.contents,
            Output::Timeout(at) => intruder.rtc.handle_input(Input::Timeout(at)).unwrap(),
            Output::Event(_) => {}
        }
    };
    // Valid credentials for a new connection, sent from the client's address.
    client.socket.send_to(&check, relay.webrtc).await.unwrap();
    let peers = client.bind(&NodeId([1; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, client.socket.local_addr().unwrap());
    assert_eq!(relay.stats.rejected.load(Ordering::Relaxed), 1);
    // The same packet from its own address is welcome.
    assert!(matches!(intruder.next().await, Happened::Open));
    relay.stop().await;
}

#[tokio::test]
async fn unauthenticated_packets_get_no_reply() {
    let relay = Relay::start(RelayConfig::default()).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Binding request without credentials, DTLS without ICE, then noise.
    let mut stun = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    stun.extend_from_slice(&[9; 12]);
    for packet in [&stun[..], &[22, 254, 253, 0, 0], &[200; 40], &[]] {
        socket.send_to(packet, relay.webrtc).await.unwrap();
    }
    // A full handshake on the same listener orders this after the junk.
    let _client = Client::open(&relay).await;
    let mut buf = [0u8; 64];
    assert!(socket.try_recv_from(&mut buf).is_err());
    assert_eq!(relay.stop().await.rejected, 4);
}
