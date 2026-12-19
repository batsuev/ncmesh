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
    RelayTransport, UDP_CAP, random_bytes, read_relay_tcp_frame, relay_bind_request_reports,
    relay_challenge_check, relay_forward_unwrap, relay_forward_wrap, relay_hello_encode,
    relay_peers_decode, write_relay_tcp_frame,
};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::config::Fingerprint;
use str0m::ice::{IceCreds, StunMessage};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

struct Relay {
    udp: SocketAddr,
    tcp: Option<SocketAddr>,
    webrtc: SocketAddr,
    stats: Arc<AtomicRelayStats>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<RelayStatsSnapshot>,
}

impl Relay {
    async fn start(config: RelayConfig) -> Self {
        Self::start_on(
            vec!["127.0.0.1:0".parse().unwrap()],
            vec!["127.0.0.1:0".parse().unwrap()],
            config,
        )
        .await
    }

    async fn start_on(
        listen_addrs: Vec<SocketAddr>,
        webrtc_listen_addrs: Vec<SocketAddr>,
        config: RelayConfig,
    ) -> Self {
        let server = RelayServer::bind(RelayConfig {
            listen_addrs,
            webrtc_listen_addrs,
            slots: 64,
            stats_interval: Duration::ZERO,
            ..config
        })
        .await
        .unwrap();
        let (stop, stopped) = oneshot::channel();
        Self {
            udp: server.local_addrs()[0],
            tcp: server.tcp_local_addrs().first().copied(),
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
        let bind = if relay.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let socket = UdpSocket::bind(bind).await.unwrap();
        Self::from_socket(socket, relay)
    }

    fn from_socket(socket: UdpSocket, relay: SocketAddr) -> Self {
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

    async fn open_with_socket(socket: UdpSocket, relay: SocketAddr) -> Self {
        let mut client = Self::from_socket(socket, relay);
        assert!(matches!(client.next().await, Happened::Open));
        client
    }

    async fn close_gracefully(&mut self) {
        let _ = self.rtc.close();
        for _ in 0..32 {
            match self.rtc.poll_output() {
                Ok(Output::Transmit(packet)) => {
                    let _ = self.socket.send_to(&packet.contents, self.relay).await;
                }
                Ok(Output::Event(_)) => {}
                Ok(Output::Timeout(_)) | Err(_) => break,
            }
        }
    }

    async fn flush(&mut self) {
        for _ in 0..64 {
            match self.rtc.poll_output() {
                Ok(Output::Transmit(packet)) => {
                    let _ = self.socket.send_to(&packet.contents, self.relay).await;
                }
                Ok(Output::Event(_)) => {}
                Ok(Output::Timeout(_)) | Err(_) => break,
            }
        }
    }

    fn next_transmit(&mut self) -> Vec<u8> {
        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Transmit(packet) => return packet.contents.to_vec(),
                Output::Timeout(at) => self.rtc.handle_input(Input::Timeout(at)).unwrap(),
                Output::Event(_) => {}
            }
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

async fn udp_receive(socket: &UdpSocket) -> Vec<u8> {
    let mut buf = [0u8; UDP_CAP];
    let (len, _) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf[..len].to_vec()
}

async fn udp_bind(socket: &UdpSocket, relay: SocketAddr, me: &NodeId, peer: &NodeId) -> RelayPeers {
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
    native: &UdpSocket,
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
    native: &UdpSocket,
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
    let native = UdpSocket::bind("127.0.0.1:0").await.unwrap();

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
    let native = UdpSocket::bind("127.0.0.1:0").await.unwrap();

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

fn build_stun_packet(msg_type: u16, username: &str, key: &[u8], corrupt_hmac: bool) -> Vec<u8> {
    let mut attrs = Vec::new();
    attrs.extend_from_slice(&0x0006u16.to_be_bytes()); // USERNAME
    attrs.extend_from_slice(&(username.len() as u16).to_be_bytes());
    attrs.extend_from_slice(username.as_bytes());
    while attrs.len() % 4 != 0 {
        attrs.push(0);
    }
    if msg_type == 0x0001 {
        attrs.extend_from_slice(&0x0024u16.to_be_bytes()); // PRIORITY
        attrs.extend_from_slice(&4u16.to_be_bytes());
        attrs.extend_from_slice(&1_853_824_767u32.to_be_bytes());
        attrs.extend_from_slice(&0x802au16.to_be_bytes()); // ICE-CONTROLLING
        attrs.extend_from_slice(&8u16.to_be_bytes());
        attrs.extend_from_slice(&1u64.to_be_bytes());
    } else if msg_type == 0x0101 {
        attrs.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
        attrs.extend_from_slice(&8u16.to_be_bytes());
        attrs.extend_from_slice(&[0x00, 0x01]); // IPv4
        attrs.extend_from_slice(&(12345u16 ^ 0x2112).to_be_bytes());
        attrs.extend_from_slice(&(u32::from_be_bytes([127, 0, 0, 1]) ^ 0x2112_a442).to_be_bytes());
    }

    let len_with_mi = (attrs.len() + 24) as u16;
    let mut pkt = Vec::with_capacity(20 + len_with_mi as usize);
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    pkt.extend_from_slice(&len_with_mi.to_be_bytes());
    pkt.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    let mut tx_id = [0u8; 12];
    random_bytes(&mut tx_id).unwrap();
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&attrs);

    let crypto = str0m::crypto::from_feature_flags();
    let mut hmac = crypto.sha1_hmac_provider.sha1_hmac(key, &[&pkt]);
    if corrupt_hmac {
        hmac[0] ^= 0xff;
    }
    pkt.extend_from_slice(&0x0008u16.to_be_bytes()); // MESSAGE-INTEGRITY
    pkt.extend_from_slice(&20u16.to_be_bytes());
    pkt.extend_from_slice(&hmac);

    StunMessage::parse(&pkt).expect("test helper built unparseable STUN packet");
    pkt
}

async fn tcp_receive(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = [0u8; UDP_CAP];
    let len = timeout(WAIT, read_relay_tcp_frame(stream, &mut buf))
        .await
        .unwrap()
        .unwrap()
        .expect("TCP relay connection closed unexpectedly");
    buf[..len].to_vec()
}

async fn tcp_bind(stream: &mut TcpStream, me: &NodeId, peer: &NodeId) -> RelayPeers {
    let nonce = nonce();
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(me, &nonce, &mut hello);
    write_relay_tcp_frame(stream, &hello).await.unwrap();
    let challenge = tcp_receive(stream).await;
    let mut buf = [0u8; RELAY_BIND_REPORT_SIZE];
    let bind = relay_bind_request_reports(&challenge, me, &nonce, peer, &mut buf).unwrap();
    write_relay_tcp_frame(stream, bind).await.unwrap();
    let peers_frame = tcp_receive(stream).await;
    relay_peers_decode(&peers_frame, &nonce).unwrap()
}

#[tokio::test]
async fn handshake_timeout_expires_stalled_handshake_and_frees_address() {
    let relay = Relay::start(RelayConfig::default()).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = socket.local_addr().unwrap();

    // Send one valid STUN Binding Request, then go silent so the handshake stalls.
    let ufrag = "a".repeat(32);
    let check = build_stun_packet(0x0001, &format!("{ufrag}:peer1"), ufrag.as_bytes(), false);
    socket.send_to(&check, relay.webrtc).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n >= 20, "expected STUN Binding Response");
    assert_eq!(relay.stats.active_webrtc_conns.load(Ordering::Relaxed), 0);

    // While the stalled handshake holds the address, another username from it is rejected.
    let other_ufrag = "b".repeat(32);
    let competing = build_stun_packet(
        0x0001,
        &format!("{other_ufrag}:peer2"),
        other_ufrag.as_bytes(),
        false,
    );
    socket.send_to(&competing, relay.webrtc).await.unwrap();
    let _barrier = Client::open(&relay).await;
    assert_eq!(relay.stats.rejected.load(Ordering::Relaxed), 1);

    // After the 8 s handshake timeout expires, the same address can open a real channel.
    tokio::time::sleep(Duration::from_millis(8_400)).await;
    let mut recovered = Client::open_with_socket(socket, relay.webrtc).await;
    let peers = recovered.bind(&NodeId([3; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, stalled_addr);
    relay.stop().await;
}

#[tokio::test]
async fn unproven_client_stays_within_three_times_amplification_limit() {
    let relay = Relay::start(RelayConfig::default()).await;
    let mut client = Client::new(relay.webrtc).await;

    let mut total_sent = 0usize;
    let mut total_received = 0usize;
    let mut collected = Vec::new();
    let mut buf = [0u8; 2048];

    // Send only the initial STUN check, collect reply, then send the first DTLS flight.
    let stun_req = client.next_transmit();
    assert!(matches!(stun_req.first(), Some(0..=3)));
    client
        .socket
        .send_to(&stun_req, relay.webrtc)
        .await
        .unwrap();
    total_sent += stun_req.len();

    let (len, source) = timeout(WAIT, client.socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    total_received += len;
    assert!(total_received <= total_sent * 3);
    client
        .rtc
        .handle_input(Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination: client.socket.local_addr().unwrap(),
                contents: buf[..len].try_into().unwrap(),
            },
        ))
        .unwrap();

    // Advance until str0m emits the first DTLS ClientHello packet, send it, then stop sending.
    let dtls_hello = loop {
        let pkt = client.next_transmit();
        if matches!(pkt.first(), Some(20..=63)) {
            break pkt;
        }
        client.socket.send_to(&pkt, relay.webrtc).await.unwrap();
        total_sent += pkt.len();
    };
    client
        .socket
        .send_to(&dtls_hello, relay.webrtc)
        .await
        .unwrap();
    total_sent += dtls_hello.len();

    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while let Ok(Ok((len, source))) =
        tokio::time::timeout_at(deadline, client.socket.recv_from(&mut buf)).await
    {
        total_received += len;
        collected.push((source, buf[..len].to_vec()));
    }
    assert!(
        total_received <= total_sent * 3,
        "relay sent {total_received} B for {total_sent} B received (> 3x)"
    );

    // Feed collected packets back and confirm the handshake completes cleanly once client resumes.
    for (source, pkt) in collected {
        client
            .rtc
            .handle_input(Input::Receive(
                Instant::now(),
                Receive {
                    proto: Protocol::Udp,
                    source,
                    destination: client.socket.local_addr().unwrap(),
                    contents: pkt.as_slice().try_into().unwrap(),
                },
            ))
            .unwrap();
    }
    assert!(matches!(client.next().await, Happened::Open));
    let peers = client.bind(&NodeId([4; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, client.socket.local_addr().unwrap());
    relay.stop().await;
}

#[tokio::test]
async fn malformed_stun_credentials_and_non_requests_are_rejected() {
    let relay = Relay::start(RelayConfig::default()).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let ok_local = "a".repeat(24);
    let short_local = "a".repeat(21);
    let long_local = "a".repeat(65);
    let bad_chars_local = format!("{}_bad", "a".repeat(20));
    let long_remote = "r".repeat(257);

    let bad_packets = [
        // local.len() < 22
        build_stun_packet(
            0x0001,
            &format!("{short_local}:peer"),
            short_local.as_bytes(),
            false,
        ),
        // local.len() > 64
        build_stun_packet(
            0x0001,
            &format!("{long_local}:peer"),
            long_local.as_bytes(),
            false,
        ),
        // non-alphanumeric local
        build_stun_packet(
            0x0001,
            &format!("{bad_chars_local}:peer"),
            bad_chars_local.as_bytes(),
            false,
        ),
        // remote.len() < 4
        build_stun_packet(
            0x0001,
            &format!("{ok_local}:abc"),
            ok_local.as_bytes(),
            false,
        ),
        // remote.len() > 256
        build_stun_packet(
            0x0001,
            &format!("{ok_local}:{long_remote}"),
            ok_local.as_bytes(),
            false,
        ),
        // valid lengths, wrong HMAC
        build_stun_packet(
            0x0001,
            &format!("{ok_local}:peer"),
            ok_local.as_bytes(),
            true,
        ),
        // STUN Binding Indication (not a Binding Request)
        build_stun_packet(
            0x0011,
            &format!("{ok_local}:peer"),
            ok_local.as_bytes(),
            false,
        ),
        // STUN Binding Success Response (not a Binding Request)
        build_stun_packet(
            0x0101,
            &format!("{ok_local}:peer"),
            ok_local.as_bytes(),
            false,
        ),
    ];

    for pkt in &bad_packets {
        socket.send_to(pkt, relay.webrtc).await.unwrap();
    }

    // Synchronization barrier on the same listener.
    let _client = Client::open(&relay).await;
    let mut buf = [0u8; 64];
    assert!(socket.try_recv_from(&mut buf).is_err());
    assert_eq!(relay.stop().await.rejected, bad_packets.len() as u64);
}

#[tokio::test]
async fn handshake_admission_limit_protects_open_channels_and_recovers() {
    let relay = Relay::start(RelayConfig::default()).await;
    let mut established = Client::open(&relay).await;

    // Exceed the 64/s handshake burst from distinct addresses and usernames.
    let mut sockets = Vec::with_capacity(96);
    for i in 0..96u32 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ufrag = format!("ufrag{i:020}");
        let req = build_stun_packet(0x0001, &format!("{ufrag}:peer"), ufrag.as_bytes(), false);
        sock.send_to(&req, relay.webrtc).await.unwrap();
        sockets.push(sock);
    }

    // Existing open session stays responsive through the burst.
    let peers = established.bind(&NodeId([5; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, established.socket.local_addr().unwrap());

    let rejected = relay.stats.rejected.load(Ordering::Relaxed);
    assert!(
        rejected >= 20,
        "expected admission limit to reject excess handshakes, got {rejected}"
    );

    // Wait for token bucket refill (64/s => ~6 tokens in 100 ms) and confirm recovery.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut newcomer = Client::open(&relay).await;
    let peers = newcomer.bind(&NodeId([6; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, newcomer.socket.local_addr().unwrap());
    drop(sockets);
    relay.stop().await;
}

#[tokio::test]
async fn multipath_probing_caps_paths_and_releases_non_pinned_addresses() {
    let relay = Relay::start(RelayConfig::default()).await;
    let mut sockets = Vec::with_capacity(9);
    for _ in 0..9 {
        sockets.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let primary = sockets.remove(0);
    let mut client = Client::from_socket(primary, relay.webrtc);
    let check = client.next_transmit();
    assert!(matches!(check.first(), Some(0..=3)));

    // Primary + 7 alternate sockets = 8 paths (WebRtc::max_paths()).
    client.socket.send_to(&check, relay.webrtc).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, source) = timeout(WAIT, client.socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n >= 20);
    let primary_stun_resp = buf[..n].to_vec();

    for sock in &sockets[..7] {
        sock.send_to(&check, relay.webrtc).await.unwrap();
        let (n, _) = timeout(WAIT, sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n >= 20, "expected STUN response on allowed alternate path");
    }

    // 9th path exceeds max_paths() and must be rejected.
    let overflow_sock = &sockets[7];
    overflow_sock.send_to(&check, relay.webrtc).await.unwrap();

    // Complete the handshake on the primary socket so the relay pins it and evicts alternates.
    client
        .rtc
        .handle_input(Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination: client.socket.local_addr().unwrap(),
                contents: primary_stun_resp.as_slice().try_into().unwrap(),
            },
        ))
        .unwrap();
    assert!(matches!(client.next().await, Happened::Open));
    assert!(overflow_sock.try_recv_from(&mut buf).is_err());
    assert!(relay.stats.rejected.load(Ordering::Relaxed) >= 1);

    // An evicted alternate socket is now free for a brand-new connection.
    let reused_sock = sockets.remove(0);
    let reused_addr = reused_sock.local_addr().unwrap();
    let mut second = Client::open_with_socket(reused_sock, relay.webrtc).await;
    assert_eq!(
        second.bind(&NodeId([7; 48]), &NodeId::ZERO).await.self_addr,
        reused_addr
    );

    // Another evicted alternate socket sending DTLS noise is rejected without hurting `client`.
    let before_reject = relay.stats.rejected.load(Ordering::Relaxed);
    sockets[0]
        .send_to(&[23, 254, 253, 0, 1, 2, 3, 4], relay.webrtc)
        .await
        .unwrap();
    assert_eq!(
        client.bind(&NodeId([8; 48]), &NodeId::ZERO).await.self_addr,
        client.socket.local_addr().unwrap()
    );
    assert!(relay.stats.rejected.load(Ordering::Relaxed) > before_reject);
    relay.stop().await;
}

#[tokio::test]
async fn channel_rejects_text_and_out_of_range_frames_without_closing() {
    let relay = Relay::start(RelayConfig::default()).await;
    let mut client = Client::open(&relay).await;
    let before = relay.stats.rejected.load(Ordering::Relaxed);

    // Text (non-binary) frame of valid length, plus 1 B and 4 B (< MIN_FRAME = 5) binary frames.
    {
        let mut ch = client.rtc.channel(client.channel).unwrap();
        assert!(ch.write(false, b"hello world").unwrap());
        assert!(ch.write(true, &[1]).unwrap());
        assert!(ch.write(true, &[1, 2, 3, 4]).unwrap());
    }
    client
        .rtc
        .handle_input(Input::Timeout(Instant::now()))
        .unwrap();
    client.flush().await;

    // The channel stays open and still handles a valid relay bind afterwards.
    let peers = client.bind(&NodeId([9; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, client.socket.local_addr().unwrap());
    let after = relay.stats.rejected.load(Ordering::Relaxed);
    assert!(
        after >= before + 3,
        "expected at least 3 rejected frames, got {}",
        after - before
    );
    relay.stop().await;
}

#[tokio::test]
async fn client_close_releases_per_ip_permit_and_active_count() {
    let relay = Relay::start(RelayConfig {
        per_ip: 1,
        ..RelayConfig::default()
    })
    .await;
    let mut first = Client::open(&relay).await;
    assert_eq!(relay.stats.active_webrtc_conns.load(Ordering::Relaxed), 1);

    first.close_gracefully().await;
    timeout(Duration::from_secs(3), async {
        while relay.stats.active_webrtc_conns.load(Ordering::Relaxed) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("relay did not observe client WebRTC close");

    let mut second = Client::open(&relay).await;
    let peers = second.bind(&NodeId([10; 48]), &NodeId::ZERO).await;
    assert_eq!(peers.self_addr, second.socket.local_addr().unwrap());
    assert_eq!(relay.stats.active_webrtc_conns.load(Ordering::Relaxed), 1);
    relay.stop().await;
}

#[tokio::test]
async fn webrtc_to_webrtc_and_webrtc_to_tcp_forwarding() {
    let relay = Relay::start(RelayConfig {
        tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        ..RelayConfig::default()
    })
    .await;
    let tcp_addr = relay.tcp.unwrap();

    // 1. WebRTC <-> WebRTC
    let (a_id, b_id) = (NodeId([11; 48]), NodeId([12; 48]));
    let mut a = Client::open(&relay).await;
    let mut b = Client::open(&relay).await;
    a.bind(&a_id, &b_id).await;
    let to_a = b.bind(&b_id, &a_id).await.candidates[0].circuit_id;
    let to_b = a.bind(&a_id, &b_id).await.candidates[0].circuit_id;

    let ready = ncmesh::protobuf::Record {
        record_type: ncmesh::protobuf::RECORD_READY,
        sender: 1,
        session: &[8; 48],
        number: 0,
        sealed: &[7; 16],
    }
    .encode();
    let mut wrapped = [0u8; UDP_CAP];
    let len = relay_forward_wrap(&to_b, &ready, &mut wrapped).unwrap();
    a.send(&wrapped[..len]);
    a.flush().await;
    let at_b = b.receive().await;
    assert_eq!(
        relay_forward_unwrap(&at_b).unwrap(),
        (to_a, ready.as_slice())
    );
    assert_eq!(
        RelayTrace::from_forward(&at_b).unwrap().client_transport(),
        RelayTransport::WebRtc
    );

    let full = largest_record(FORWARD_MAX_INNER, 1);
    let len = relay_forward_wrap(&to_a, &full, &mut wrapped).unwrap();
    b.send(&wrapped[..len]);
    b.flush().await;
    let at_a = a.receive().await;
    assert_eq!(
        relay_forward_unwrap(&at_a).unwrap(),
        (to_b, full.as_slice())
    );

    // 2. WebRTC <-> TCP
    let tcp_id = NodeId([13; 48]);
    let mut tcp = TcpStream::connect(tcp_addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    a.bind(&a_id, &tcp_id).await;
    let to_a_from_tcp = tcp_bind(&mut tcp, &tcp_id, &a_id).await.candidates[0].circuit_id;
    let to_tcp_from_a = a.bind(&a_id, &tcp_id).await.candidates[0].circuit_id;

    let len = relay_forward_wrap(&to_tcp_from_a, &ready, &mut wrapped).unwrap();
    a.send(&wrapped[..len]);
    a.flush().await;
    let at_tcp = tcp_receive(&mut tcp).await;
    assert_eq!(
        relay_forward_unwrap(&at_tcp).unwrap(),
        (to_a_from_tcp, ready.as_slice())
    );
    assert_eq!(
        RelayTrace::from_forward(&at_tcp)
            .unwrap()
            .client_transport(),
        RelayTransport::WebRtc
    );

    let len = relay_forward_wrap(&to_a_from_tcp, &ready, &mut wrapped).unwrap();
    write_relay_tcp_frame(&mut tcp, &wrapped[..len])
        .await
        .unwrap();
    let at_webrtc = a.receive().await;
    assert_eq!(
        relay_forward_unwrap(&at_webrtc).unwrap(),
        (to_tcp_from_a, ready.as_slice())
    );
    assert_eq!(
        RelayTrace::from_forward(&at_webrtc)
            .unwrap()
            .client_transport(),
        RelayTransport::Tcp
    );

    relay.stop().await;
}

#[tokio::test]
async fn slow_webrtc_client_drops_excess_without_blocking_other_clients() {
    let relay = Relay::start(RelayConfig::default()).await;
    let (slow_id, fast_id, udp_id) = (NodeId([14; 48]), NodeId([15; 48]), NodeId([16; 48]));
    let mut slow = Client::open(&relay).await;
    let mut fast = Client::open(&relay).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    slow.bind(&slow_id, &udp_id).await;
    fast.bind(&fast_id, &udp_id).await;
    let to_slow = udp_bind(&udp, relay.udp, &udp_id, &slow_id)
        .await
        .candidates[0]
        .circuit_id;
    let to_fast = udp_bind(&udp, relay.udp, &udp_id, &fast_id)
        .await
        .candidates[0]
        .circuit_id;
    let to_udp = fast.bind(&fast_id, &udp_id).await.candidates[0].circuit_id;

    // Stop polling `slow` and flood well past WebRtc::send_buffer() (64 KiB).
    let mut wrapped = [0u8; UDP_CAP];
    for n in 1..=300u64 {
        let rec = largest_record(FORWARD_MAX_INNER, n);
        let len = relay_forward_wrap(&to_slow, &rec, &mut wrapped).unwrap();
        udp.send_to(&wrapped[..len], relay.udp).await.unwrap();
    }

    // `fast` still exchanges packets promptly despite `slow` overflowing its send buffer.
    exchange(
        &mut fast,
        &udp,
        relay.udp,
        to_udp,
        to_fast,
        &largest_record(FORWARD_MAX_INNER, 1),
    )
    .await;

    let send_errors = relay.stats.send_errors.load(Ordering::Relaxed);
    assert!(
        send_errors > 0,
        "expected slow WebRTC client overflow to count send_errors, got 0"
    );
    drop(slow);
    relay.stop().await;
}

#[tokio::test]
async fn ipv6_webrtc_listener_forwards_full_size_packets() {
    if UdpSocket::bind("[::1]:0").await.is_err() {
        return;
    }
    let relay = Relay::start_on(
        vec!["[::1]:0".parse().unwrap()],
        vec!["[::1]:0".parse().unwrap()],
        RelayConfig::default(),
    )
    .await;
    let (browser_id, native_id) = (NodeId([17; 48]), NodeId([18; 48]));
    let mut browser = Client::open(&relay).await;
    let native = UdpSocket::bind("[::1]:0").await.unwrap();

    browser.bind(&browser_id, &native_id).await;
    let to_browser = udp_bind(&native, relay.udp, &native_id, &browser_id)
        .await
        .candidates[0]
        .circuit_id;
    let to_native = browser.bind(&browser_id, &native_id).await.candidates[0].circuit_id;

    check_client_transports(&mut browser, &native, relay.udp, to_native, to_browser, 1).await;
    assert_no_report(
        exchange(
            &mut browser,
            &native,
            relay.udp,
            to_native,
            to_browser,
            &largest_record(FORWARD_MAX_INNER, 1),
        )
        .await,
    );
    relay.stop().await;
}
