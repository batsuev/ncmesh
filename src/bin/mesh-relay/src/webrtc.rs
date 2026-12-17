//! WebRTC data channels for browser clients, one mesh datagram per message.
//!
//! There is no signaling server. A client picks a random ICE user name, uses
//! it as the relay's ICE password too, and writes the relay's SDP answer from
//! the address and certificate fingerprint in `webrtc://host:port/<sha256>`.
//!
//! The client chooses that password, so a valid STUN request does not prove its
//! source address. Until the SCTP handshake echoes a cookie sent to the client,
//! send at most three bytes for each byte received, as QUIC does.
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use log::{debug, warn};
use ncmesh::store::DurableStore;
use ncmesh::{UDP_CAP, canonicalize_socket_addr};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::config::{CryptoProvider, DtlsCert, Fingerprint};
use str0m::ice::{IceCreds, StunMessage};
use str0m::net::{DatagramSend, Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::settings::{self, WebRtc};
use crate::{AtomicRelayStats, BoundUdpSocket, InboundEvent, TcpIpPermit, TcpPerIpLimiter};

const CERT_FILE: &str = ".webrtc_cert";
const MIN_FRAME: usize = 5;

/// The certificate clients pin. It must survive restarts with the relay ID.
#[derive(Clone)]
pub(crate) struct Identity {
    crypto: Arc<CryptoProvider>,
    cert: DtlsCert,
    fingerprint: [u8; 32],
}

impl Identity {
    pub(crate) fn open(store: Option<&DurableStore>) -> Result<Self> {
        let crypto = Arc::new(str0m::crypto::from_feature_flags());
        let generate = || {
            crypto
                .dtls_provider
                .generate_certificate()
                .map(|cert| encode_cert(&cert))
                .ok_or_else(|| io::Error::other("failed to generate a WebRTC certificate"))
        };
        let bytes = match store {
            Some(store) => store.load_or_create_secret(CERT_FILE, generate),
            None => generate(),
        }
        .context("failed to load the WebRTC certificate")?;
        let cert = decode_cert(&bytes).ok_or_else(|| anyhow!("{CERT_FILE} is damaged"))?;
        let fingerprint = crypto.sha256_provider.sha256(&cert.certificate);
        Ok(Self {
            crypto,
            cert,
            fingerprint,
        })
    }

    fn fingerprint_hex(&self) -> String {
        self.fingerprint
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

// Four-byte big-endian certificate length, certificate DER, private key DER.
fn encode_cert(cert: &DtlsCert) -> Vec<u8> {
    let mut out = (cert.certificate.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&cert.certificate);
    out.extend_from_slice(&cert.private_key);
    out
}

fn decode_cert(bytes: &[u8]) -> Option<DtlsCert> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    let (certificate, key) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    (!certificate.is_empty() && !key.is_empty()).then(|| DtlsCert {
        certificate: certificate.to_vec(),
        private_key: key.to_vec(),
    })
}

/// A datagram for the client with this connection ID.
pub(crate) type Outbound = (u64, Box<[u8]>);

pub(crate) struct BoundWebRtcListener {
    pub(crate) udp: BoundUdpSocket,
    pub(crate) tx: mpsc::Sender<Outbound>,
    rx: Option<mpsc::Receiver<Outbound>>,
    identity: Identity,
}

impl BoundWebRtcListener {
    pub(crate) async fn bind(
        addr: SocketAddr,
        socket_id: [u8; 16],
        identity: Identity,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("failed to bind WebRTC relay socket on {addr}"))?;
        let local_addr = socket
            .local_addr()
            .context("failed to query bound WebRTC socket local address")?;
        let (tx, rx) = mpsc::channel(WebRtc::outbound_queue());
        Ok(Self {
            udp: BoundUdpSocket {
                socket: Arc::new(socket),
                local_addr,
                socket_id,
            },
            tx,
            rx: Some(rx),
            identity,
        })
    }

    /// What a client needs to connect. Replace a wildcard IP before sharing it.
    pub(crate) fn url(&self) -> String {
        format!(
            "webrtc://{}/{}",
            self.udp.local_addr,
            self.identity.fingerprint_hex()
        )
    }

    /// Returns the worker once. It stops when the event receiver closes.
    pub(crate) fn worker(
        &mut self,
        idx: usize,
        events: mpsc::Sender<InboundEvent>,
        limiter: Arc<TcpPerIpLimiter>,
        stats: Arc<AtomicRelayStats>,
    ) -> Option<impl Future<Output = ()> + Send + use<>> {
        let outbound = self.rx.take()?;
        let worker = Worker {
            idx,
            udp: self.udp.clone(),
            identity: self.identity.clone(),
            events,
            limiter,
            stats,
            conns: HashMap::new(),
            by_user: HashMap::new(),
            by_addr: HashMap::new(),
            timers: BTreeSet::new(),
            admission: Admission::new(Instant::now()),
            next_id: 1,
            open: 0,
        };
        Some(worker.run(outbound))
    }
}

/// Token bucket for work caused by unverified sources.
struct Admission {
    tokens: u32,
    refilled: Instant,
}

impl Admission {
    fn new(now: Instant) -> Self {
        Self {
            tokens: WebRtc::handshakes_per_second(),
            refilled: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let rate = WebRtc::handshakes_per_second();
        let interval = std::time::Duration::from_secs(1) / rate;
        let elapsed = now.saturating_duration_since(self.refilled);
        let earned = (elapsed.as_nanos() / interval.as_nanos()).min(u128::from(rate)) as u32;
        if earned == rate {
            self.refilled = now;
        } else {
            self.refilled += interval * earned;
        }
        self.tokens = (self.tokens + earned).min(rate);
        let admitted = self.tokens > 0;
        self.tokens -= u32::from(admitted);
        admitted
    }
}

/// Bytes an unproven address may still receive.
#[derive(Default)]
struct Allowance {
    bytes: usize,
    held: VecDeque<(SocketAddr, DatagramSend)>,
}

impl Allowance {
    fn received(&mut self, len: usize) {
        let earned = len.saturating_mul(WebRtc::unverified_send_factor());
        self.bytes = self.bytes.saturating_add(earned);
    }

    /// Keep packet order. DTLS retransmits anything dropped from a full queue.
    fn hold(&mut self, to: SocketAddr, data: DatagramSend) {
        if self.held.len() < WebRtc::max_held() {
            self.held.push_back((to, data));
        }
    }

    fn next(&mut self) -> Option<(SocketAddr, DatagramSend)> {
        let len = self.held.front()?.1.len();
        self.bytes = self.bytes.checked_sub(len)?;
        self.held.pop_front()
    }
}

enum Stage {
    Handshake,
    /// DTLS finished. The first packet sent after that fixes the client
    /// address, before SCTP sends the cookie that proves it.
    Connected,
    Open {
        addr: SocketAddr,
        _permit: TcpIpPermit,
    },
}

struct Conn {
    rtc: Rtc,
    channel: ChannelId,
    user: String,
    stage: Stage,
    pinned: Option<SocketAddr>,
    paths: Vec<SocketAddr>,
    allowance: Allowance,
    deadline: Instant,
    timer: Instant,
}

impl Conn {
    fn is_open(&self) -> bool {
        matches!(self.stage, Stage::Open { .. })
    }
}

#[derive(PartialEq, Eq)]
enum Next {
    Keep,
    Close,
}

struct Worker {
    idx: usize,
    udp: BoundUdpSocket,
    identity: Identity,
    events: mpsc::Sender<InboundEvent>,
    limiter: Arc<TcpPerIpLimiter>,
    stats: Arc<AtomicRelayStats>,
    conns: HashMap<u64, Box<Conn>>,
    by_user: HashMap<String, u64>,
    /// Every path of every connection. An address never changes owner while
    /// its connection lives, so one client cannot take over another's circuit.
    by_addr: HashMap<SocketAddr, u64>,
    timers: BTreeSet<(Instant, u64)>,
    admission: Admission,
    next_id: u64,
    open: usize,
}

impl Worker {
    async fn run(mut self, mut outbound: mpsc::Receiver<Outbound>) {
        let events = self.events.clone();
        let socket = Arc::clone(&self.udp.socket);
        let mut buf = [0u8; WebRtc::receive_buffer()];
        let mut retry: Option<tokio::time::Instant> = None;
        loop {
            let timer = self.timers.first().map(|(at, _)| (*at).into());
            tokio::select! {
                _ = events.closed() => break,
                received = socket.recv_from(&mut buf), if retry.is_none() => match received {
                    Ok((len, from)) => {
                        self.receive(from, &buf[..len]).await;
                        for _ in 1..WebRtc::batch() {
                            let Ok((len, from)) = socket.try_recv_from(&mut buf) else { break };
                            self.receive(from, &buf[..len]).await;
                        }
                    }
                    Err(err) => {
                        warn!("WebRTC recv_from error on listener {}: {err}", self.idx);
                        retry = Some(tokio::time::Instant::now() + settings::socket_retry_delay());
                    }
                },
                _ = async { tokio::time::sleep_until(retry.unwrap()).await }, if retry.is_some() => {
                    retry = None;
                }
                Some(first) = outbound.recv() => {
                    self.send(first).await;
                    for _ in 1..WebRtc::batch() {
                        let Ok(more) = outbound.try_recv() else { break };
                        self.send(more).await;
                    }
                }
                _ = async { tokio::time::sleep_until(timer.unwrap()).await }, if timer.is_some() => {
                    self.expire_timers().await;
                }
            }
        }
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            if let Some(conn) = self.take(id) {
                self.close(id, conn).await;
            }
        }
    }

    fn take(&mut self, id: u64) -> Option<Box<Conn>> {
        let conn = self.conns.remove(&id)?;
        self.timers.remove(&(conn.timer, id));
        Some(conn)
    }

    fn reject(&self) {
        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
    }

    async fn receive(&mut self, from: SocketAddr, datagram: &[u8]) {
        let from = canonicalize_socket_addr(from);
        let now = Instant::now();
        // RFC 7983 first byte: 0..=3 STUN, 20..=63 DTLS. No media here.
        let id = match datagram.first() {
            Some(0..=3) => self.route_stun(from, datagram, now),
            Some(20..=63) => self.by_addr.get(&from).copied(),
            _ => None,
        };
        let Some(id) = id else {
            self.reject();
            return;
        };
        let Some(mut conn) = self.take(id) else {
            return;
        };
        if conn.pinned.is_none_or(|addr| addr == from) {
            if !conn.is_open() {
                conn.allowance.received(datagram.len());
            }
            let input = datagram.try_into().map(|contents| {
                Input::Receive(
                    now,
                    Receive {
                        proto: Protocol::Udp,
                        source: from,
                        destination: self.local_for(from),
                        contents,
                    },
                )
            });
            if let Ok(input) = input
                && let Err(err) = conn.rtc.handle_input(input)
            {
                debug!("closing WebRTC client {from}: {err}");
                self.close(id, conn).await;
                return;
            }
        }
        self.drive(id, conn).await;
    }

    /// Find or admit the connection for a STUN request. Check the request
    /// before recording its address or creating any state.
    fn route_stun(&mut self, from: SocketAddr, datagram: &[u8], now: Instant) -> Option<u64> {
        let message = StunMessage::parse(datagram).ok()?;
        if !message.is_binding_request() {
            return None;
        }
        let user = message.username()?;
        let known = self.by_user.get(user).copied();
        let owner = self.by_addr.get(&from).copied();
        if known.is_some() && known == owner {
            return known;
        }
        // Another connection owns this address until it closes.
        if owner.is_some() {
            return None;
        }
        let (local, remote) = message.split_username()?;
        if !(22..=64).contains(&local.len())
            || !(4..=256).contains(&remote.len())
            || !local.bytes().all(|b| b.is_ascii_alphanumeric())
            || !message.verify(local.as_bytes(), |key, parts| {
                self.identity
                    .crypto
                    .sha1_hmac_provider
                    .sha1_hmac(key, parts)
            })
        {
            return None;
        }
        let id = match known {
            Some(id) => {
                let conn = self.conns.get_mut(&id)?;
                if conn.pinned.is_some() || conn.paths.len() >= WebRtc::max_paths() {
                    return None;
                }
                conn.paths.push(from);
                id
            }
            None => {
                if self.open >= WebRtc::max_connections() || !self.admission.take(now) {
                    debug!("dropping WebRTC client {from}: handshake limit reached");
                    return None;
                }
                self.admit(from, user, local, remote, now)
                    .inspect_err(|err| warn!("cannot start a WebRTC connection: {err}"))
                    .ok()?
            }
        };
        self.by_addr.insert(from, id);
        Some(id)
    }

    fn admit(
        &mut self,
        from: SocketAddr,
        user: &str,
        local: &str,
        remote: &str,
        now: Instant,
    ) -> Result<u64, str0m::RtcError> {
        let creds = |ufrag: &str, pass: &str| IceCreds {
            ufrag: ufrag.into(),
            pass: pass.into(),
        };
        // Circuits belong to whoever completes the relay's own HELLO and BIND,
        // as on UDP. The client certificate adds nothing to that.
        let mut rtc = RtcConfig::new()
            .set_crypto_provider(Arc::clone(&self.identity.crypto))
            .set_dtls_cert(self.identity.cert.clone())
            .set_fingerprint_verification(false)
            .set_local_ice_credentials(creds(local, local))
            .set_ice_lite(true)
            .clear_codecs()
            .set_sctp_max_buffered_amount(WebRtc::send_buffer())
            .set_sctp_max_message_size(UDP_CAP as u32)
            .build(now);
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let local = self.local_for(SocketAddr::new(ip, 0));
            if let Ok(candidate) = Candidate::host(local, "udp") {
                rtc.add_local_candidate(candidate);
            }
        }
        let mut api = rtc.direct_api();
        // An ICE-lite agent sends no checks, so it never needs this password.
        api.set_remote_ice_credentials(creds(remote, ""));
        // Required by str0m even with verification off.
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: vec![0; 32],
        });
        api.set_ice_controlling(false);
        api.start_dtls(false)?;
        api.start_sctp(false);
        let channel = api.create_data_channel(ChannelConfig {
            label: "ncmesh".into(),
            ordered: false,
            reliability: Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: Some(0),
            protocol: String::new(),
        });
        let id = self.next_id;
        self.next_id += 1;
        self.by_user.insert(user.into(), id);
        let deadline = now + WebRtc::handshake_timeout();
        self.timers.insert((deadline, id));
        self.conns.insert(
            id,
            Box::new(Conn {
                rtc,
                channel,
                user: user.into(),
                stage: Stage::Handshake,
                pinned: None,
                paths: vec![from],
                allowance: Allowance::default(),
                deadline,
                timer: deadline,
            }),
        );
        Ok(id)
    }

    /// The local candidate for a client. ICE only needs a stable address of
    /// the same family, because every packet leaves through one socket.
    fn local_for(&self, client: SocketAddr) -> SocketAddr {
        let local = canonicalize_socket_addr(self.udp.local_addr);
        if local.is_ipv4() == client.is_ipv4() && !local.ip().is_unspecified() {
            return local;
        }
        let ip = if client.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        SocketAddr::new(ip, local.port())
    }

    async fn send(&mut self, (id, payload): Outbound) {
        let Some(mut conn) = self.take(id) else {
            self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let channel = conn.channel;
        let sent = conn
            .rtc
            .channel(channel)
            .is_some_and(|mut channel| matches!(channel.write(true, &payload), Ok(true)));
        if !sent {
            // The client reads too slowly. Drop the datagram, as UDP would.
            self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
        }
        if conn
            .rtc
            .handle_input(Input::Timeout(Instant::now()))
            .is_err()
        {
            self.close(id, conn).await;
            return;
        }
        self.drive(id, conn).await;
    }

    async fn expire_timers(&mut self) {
        let now = Instant::now();
        for _ in 0..WebRtc::batch() {
            let Some(&(at, id)) = self.timers.first() else {
                return;
            };
            if at > now {
                return;
            }
            let Some(mut conn) = self.take(id) else {
                self.timers.remove(&(at, id));
                continue;
            };
            let expired = !conn.is_open() && now >= conn.deadline;
            if expired || conn.rtc.handle_input(Input::Timeout(now)).is_err() {
                self.close(id, conn).await;
            } else {
                self.drive(id, conn).await;
            }
        }
    }

    /// Send what the connection produced, then put it back or close it.
    async fn drive(&mut self, id: u64, mut conn: Box<Conn>) {
        let next = self.poll(id, &mut conn).await;
        if next == Next::Close || !conn.rtc.is_alive() {
            self.close(id, conn).await;
            return;
        }
        self.timers.insert((conn.timer, id));
        self.conns.insert(id, conn);
    }

    async fn poll(&mut self, id: u64, conn: &mut Conn) -> Next {
        loop {
            self.flush_held(conn).await;
            match conn.rtc.poll_output() {
                Ok(Output::Timeout(at)) => {
                    conn.timer = if conn.is_open() {
                        at
                    } else {
                        at.min(conn.deadline)
                    };
                    return Next::Keep;
                }
                Ok(Output::Transmit(packet)) => {
                    self.transmit(conn, packet.destination, packet.contents)
                        .await;
                }
                Ok(Output::Event(event)) => {
                    if self.on_event(id, conn, event).await == Next::Close {
                        return Next::Close;
                    }
                }
                Err(err) => {
                    debug!("WebRTC connection {id} failed: {err}");
                    return Next::Close;
                }
            }
        }
    }

    async fn on_event(&mut self, id: u64, conn: &mut Conn, event: Event) -> Next {
        match event {
            Event::Connected if matches!(conn.stage, Stage::Handshake) => {
                conn.stage = Stage::Connected;
            }
            Event::ChannelOpen(channel, _) if channel == conn.channel && !conn.is_open() => {
                return self.open_channel(id, conn).await;
            }
            Event::ChannelData(message) if message.id == conn.channel => {
                let Stage::Open { addr, .. } = conn.stage else {
                    return Next::Keep;
                };
                let len = message.data.len();
                if !message.binary || !(MIN_FRAME..=UDP_CAP).contains(&len) {
                    self.reject();
                    return Next::Keep;
                }
                let mut buf = [0u8; UDP_CAP];
                buf[..len].copy_from_slice(&message.data);
                let event = InboundEvent::WebRtcPacket {
                    idx: self.idx,
                    peer_addr: addr,
                    len,
                    buf,
                };
                let _ = self.events.send(event).await;
            }
            Event::ChannelClose(channel) if channel == conn.channel => return Next::Close,
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) | Event::Closed => {
                return Next::Close;
            }
            _ => {}
        }
        Next::Keep
    }

    /// SCTP is up, so the client echoed the cookie sent to its pinned address.
    async fn open_channel(&mut self, id: u64, conn: &mut Conn) -> Next {
        let Some(addr) = conn.pinned else {
            return Next::Close;
        };
        if self.open >= WebRtc::max_connections() {
            self.reject();
            debug!("dropping WebRTC client {addr}: max connections reached");
            return Next::Close;
        }
        let Some(permit) = self.limiter.try_acquire(addr) else {
            self.reject();
            debug!("dropping WebRTC client {addr}: per-IP/prefix cap reached");
            return Next::Close;
        };
        conn.stage = Stage::Open {
            addr,
            _permit: permit,
        };
        self.open += 1;
        let event = InboundEvent::WebRtcConnected {
            idx: self.idx,
            peer_addr: addr,
            conn_id: id,
        };
        let _ = self.events.send(event).await;
        Next::Keep
    }

    async fn transmit(&mut self, conn: &mut Conn, to: SocketAddr, data: DatagramSend) {
        let is_dtls = data.first().is_some_and(|b| *b >= 20);
        if is_dtls && conn.pinned.is_none() && matches!(conn.stage, Stage::Connected) {
            conn.pinned = Some(to);
            for path in conn.paths.extract_if(.., |path| *path != to) {
                self.by_addr.remove(&path);
            }
        }
        if conn.pinned.is_some_and(|addr| addr != to) {
            return;
        }
        if conn.is_open() && conn.allowance.held.is_empty() {
            self.write(to, &data).await;
        } else {
            conn.allowance.hold(to, data);
        }
    }

    async fn flush_held(&self, conn: &mut Conn) {
        if conn.is_open() {
            for (to, data) in std::mem::take(&mut conn.allowance.held) {
                self.write(to, &data).await;
            }
        }
        while let Some((to, data)) = conn.allowance.next() {
            if conn.pinned.is_none_or(|addr| addr == to) {
                self.write(to, &data).await;
            }
        }
    }

    async fn write(&self, to: SocketAddr, data: &[u8]) {
        if let Err(err) = self.udp.send_to_peer(data, to).await {
            self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
            debug!("WebRTC send_to {to} failed: {err}");
        }
    }

    /// Forget the connection, telling the client if its address is proven.
    async fn close(&mut self, id: u64, mut conn: Box<Conn>) {
        self.by_user.remove(&conn.user);
        for path in &conn.paths {
            self.by_addr.remove(path);
        }
        if let Some(to) = conn.pinned
            && conn.rtc.close().is_ok()
        {
            for _ in 0..WebRtc::batch() {
                match conn.rtc.poll_output() {
                    Ok(Output::Transmit(packet)) if packet.destination == to => {
                        self.write(to, &packet.contents).await;
                    }
                    Ok(Output::Transmit(_) | Output::Event(_)) => {}
                    Ok(Output::Timeout(_)) | Err(_) => break,
                }
            }
        }
        if let Stage::Open { addr, .. } = conn.stage {
            self.open -= 1;
            let event = InboundEvent::WebRtcDisconnected {
                idx: self.idx,
                peer_addr: addr,
                conn_id: id,
            };
            let _ = self.events.send(event).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn addr() -> SocketAddr {
        "192.0.2.1:9".parse().unwrap()
    }

    #[test]
    fn unproven_addresses_draw_at_most_three_times_what_they_sent() {
        let mut allowance = Allowance::default();
        allowance.hold(addr(), vec![0; 301].into());
        allowance.hold(addr(), vec![0; 10].into());
        allowance.received(100);
        // Nothing overtakes the packet that does not fit yet.
        assert!(allowance.next().is_none());
        assert_eq!(allowance.bytes, 300);
        allowance.received(1);
        assert_eq!(allowance.next().unwrap().1.len(), 301);
        assert!(allowance.next().is_none());
        for _ in 0..WebRtc::max_held() * 2 {
            allowance.hold(addr(), vec![0; 10].into());
        }
        assert_eq!(allowance.held.len(), WebRtc::max_held());
    }

    #[test]
    fn admission_refills_at_a_fixed_rate_without_exceeding_the_burst() {
        let rate = WebRtc::handshakes_per_second();
        let mut now = Instant::now();
        let mut admission = Admission::new(now);
        let drain = |admission: &mut Admission, now| {
            (0..rate * 2).filter(|_| admission.take(now)).count() as u32
        };
        assert_eq!(drain(&mut admission, now), rate);
        now += Duration::from_millis(500);
        assert_eq!(drain(&mut admission, now), rate / 2);
        now += Duration::from_secs(3600);
        assert_eq!(drain(&mut admission, now), rate);
    }

    #[test]
    fn certificate_survives_a_restart_and_rejects_damage() {
        let dir = tempfile::tempdir().unwrap();
        let first = {
            let store = DurableStore::open(dir.path()).unwrap();
            Identity::open(Some(&store)).unwrap().fingerprint
        };
        let store = DurableStore::open(dir.path()).unwrap();
        assert_eq!(Identity::open(Some(&store)).unwrap().fingerprint, first);
        assert_ne!(Identity::open(None).unwrap().fingerprint, first);
        std::fs::write(dir.path().join(CERT_FILE), [0, 0, 1, 0, 7]).unwrap();
        assert!(Identity::open(Some(&store)).is_err());
    }
}
