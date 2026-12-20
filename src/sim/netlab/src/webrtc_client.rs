//! In-namespace WebRTC data-channel client (matching `webrtc-relay.mjs`) plus
//! UDP/TCP relay client helpers for `mesh-netlab` network, NAT, MTU, and DPI tests.
#![cfg(target_os = "linux")]

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use ncmesh::cover::{Socket as CoverUdpSocket, read_tls_frame, tls_connect, write_tls_frame};
use ncmesh::protobuf::{RECORD_READY, Record};
use ncmesh::{
    CircuitId, NodeId, RELAY_BIND_REPORT_SIZE, RELAY_HELLO_SIZE, RelayPeers, UDP_CAP, random_bytes,
    relay_bind_request_reports, relay_challenge_check, relay_forward_unwrap, relay_forward_wrap,
    relay_hello_encode, relay_peers_decode,
};
use patchbay::Device;
use sha2::{Digest, Sha256};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::config::Fingerprint;
use str0m::ice::IceCreds;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const RELAY_CERT_DER: &[u8] = include_bytes!("../../../bin/mesh-relay/src/webrtc_cert.der");

fn relay_cert_sha256() -> Vec<u8> {
    Sha256::digest(RELAY_CERT_DER).to_vec()
}

pub fn random_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).expect("random_bytes failed");
    nonce
}

/// Bind a non-blocking UDP socket inside `dev`'s Linux network namespace on its interface IP.
pub fn bind_udp_in_device(dev: &Device, v6: bool) -> Result<UdpSocket> {
    let bind_addr = if v6 {
        let ip = dev
            .ip6()
            .ok_or_else(|| anyhow!("device {} has no IPv6 address", dev.name()))?;
        SocketAddr::new(IpAddr::V6(ip), 0)
    } else {
        let ip = dev
            .ip()
            .ok_or_else(|| anyhow!("device {} has no IPv4 address", dev.name()))?;
        SocketAddr::new(IpAddr::V4(ip), 0)
    };
    let std_sock = dev.run_sync(move || {
        let sock = std::net::UdpSocket::bind(bind_addr)?;
        sock.set_nonblocking(true)?;
        Ok(sock)
    })?;
    Ok(UdpSocket::from_std(std_sock)?)
}

/// Bind a covered UDP socket inside `dev`'s Linux network namespace for talking to `mesh-relay`.
pub fn bind_cover_udp_in_device(dev: &Device, v6: bool) -> Result<CoverUdpSocket> {
    Ok(CoverUdpSocket::from_udp(bind_udp_in_device(dev, v6)?))
}

/// Connect a TLS-covered TCP stream inside `dev`'s Linux network namespace.
pub async fn connect_tcp_in_device(
    dev: &Device,
    remote: SocketAddr,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    let std_stream = dev.run_sync(move || {
        let stream = std::net::TcpStream::connect_timeout(&remote, connect_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_nonblocking(true)?;
        Ok(stream)
    })?;
    let mut stream = TcpStream::from_std(std_stream)?;
    timeout(connect_timeout, tls_connect(&mut stream, ""))
        .await
        .map_err(|_| anyhow!("TCP cover handshake timed out"))??;
    Ok(stream)
}

#[derive(Debug)]
pub enum Happened {
    Open,
    Data(Vec<u8>),
    Closed(String),
}

pub struct WebRtcClient {
    socket: UdpSocket,
    local_addr: SocketAddr,
    relay: SocketAddr,
    rtc: Rtc,
    channel: ChannelId,
    pending_data: VecDeque<Vec<u8>>,
}

impl WebRtcClient {
    pub async fn connect(dev: &Device, relay: SocketAddr, wait: Duration) -> Result<Self> {
        let socket = bind_udp_in_device(dev, relay.is_ipv6())?;
        let local_addr = socket.local_addr()?;
        let mut rtc = RtcConfig::new().clear_codecs().build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local_addr, "udp")?)
            .context("add local ICE candidate")?;
        rtc.add_remote_candidate(Candidate::host(relay, "udp")?);

        let mut random = [0u8; 16];
        random_bytes(&mut random).map_err(|e| anyhow!("random_bytes: {e}"))?;
        let secret: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let mut api = rtc.direct_api();
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: relay_cert_sha256(),
        });
        api.set_remote_ice_credentials(IceCreds {
            ufrag: secret.clone(),
            pass: secret,
        });
        api.set_ice_controlling(true);
        api.start_dtls(true).context("start DTLS")?;
        api.start_sctp(true);
        let channel = api.create_data_channel(ChannelConfig {
            label: "ncmesh".into(),
            ordered: false,
            reliability: Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: Some(0),
            protocol: String::new(),
        });

        let mut client = Self {
            socket,
            local_addr,
            relay,
            rtc,
            channel,
            pending_data: VecDeque::new(),
        };
        match client.next_event(wait).await? {
            Happened::Open => Ok(client),
            other => bail!("expected WebRTC channel open to {relay}, got {other:?}"),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn next_event(&mut self, wait: Duration) -> Result<Happened> {
        if let Some(data) = self.pending_data.pop_front() {
            return Ok(Happened::Data(data));
        }
        timeout(wait, async {
            let mut buf = [0u8; 2048];
            loop {
                let deadline = match self.rtc.poll_output() {
                    Err(err) => return Ok(Happened::Closed(format!("poll_output error: {err}"))),
                    Ok(Output::Timeout(at)) => at,
                    Ok(Output::Transmit(packet)) => {
                        self.socket
                            .send_to(&packet.contents, self.relay)
                            .await
                            .with_context(|| {
                                format!(
                                    "WebRTC send_to {} ({} B) failed",
                                    self.relay,
                                    packet.contents.len()
                                )
                            })?;
                        continue;
                    }
                    Ok(Output::Event(event)) => match event {
                        Event::ChannelOpen(id, _) if id == self.channel => {
                            return Ok(Happened::Open);
                        }
                        Event::ChannelData(data) if data.id == self.channel => {
                            return Ok(Happened::Data(data.data));
                        }
                        Event::ChannelClose(id) => {
                            return Ok(Happened::Closed(format!("Event::ChannelClose({id:?})")));
                        }
                        Event::Closed => {
                            return Ok(Happened::Closed("Event::Closed".into()));
                        }
                        Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                            return Ok(Happened::Closed(
                                "Event::IceConnectionStateChange(Disconnected)".into(),
                            ));
                        }
                        _ => continue,
                    },
                };
                let input = tokio::select! {
                    received = self.socket.recv_from(&mut buf) => {
                        let (len, source) = received?;
                        let Ok(contents) = buf[..len].try_into() else {
                            continue;
                        };
                        Input::Receive(Instant::now(), Receive {
                            proto: Protocol::Udp,
                            source,
                            destination: self.local_addr,
                            contents,
                        })
                    }
                    _ = tokio::time::sleep_until(deadline.into()) => {
                        Input::Timeout(Instant::now())
                    }
                };
                if let Err(err) = self.rtc.handle_input(input) {
                    return Ok(Happened::Closed(format!("handle_input error: {err}")));
                }
            }
        })
        .await
        .map_err(|_| anyhow!("WebRTC client timed out after {wait:?}"))?
    }

    pub async fn send_raw(&mut self, payload: &[u8]) -> Result<()> {
        let mut channel = self
            .rtc
            .channel(self.channel)
            .ok_or_else(|| anyhow!("WebRTC data channel is not open"))?;
        if !channel.write(true, payload)? {
            bail!("WebRTC data channel write buffer full");
        }
        self.rtc.handle_input(Input::Timeout(Instant::now()))?;
        self.flush().await?;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        for _ in 0..64 {
            match self.rtc.poll_output() {
                Ok(Output::Transmit(packet)) => {
                    self.socket
                        .send_to(&packet.contents, self.relay)
                        .await
                        .with_context(|| {
                            format!(
                                "WebRTC flush send_to {} ({} B) failed",
                                self.relay,
                                packet.contents.len()
                            )
                        })?;
                }
                Ok(Output::Event(Event::ChannelData(data))) if data.id == self.channel => {
                    self.pending_data.push_back(data.data);
                }
                Ok(Output::Event(_)) => {}
                Ok(Output::Timeout(_)) => break,
                Err(err) => bail!("WebRTC flush poll_output failed: {err}"),
            }
        }
        Ok(())
    }

    /// Perform HELLO -> CHALLENGE -> BIND -> PEERS over the WebRTC data channel,
    /// retrying on packet loss until `wait` expires.
    pub async fn bind(&mut self, me: &NodeId, peer: &NodeId, wait: Duration) -> Result<RelayPeers> {
        let deadline = Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("WebRTC relay bind timed out after {wait:?}");
            }
            let nonce = random_nonce();
            let mut hello = [0u8; RELAY_HELLO_SIZE];
            relay_hello_encode(me, &nonce, &mut hello);
            self.send_raw(&hello).await?;

            let step_wait = remaining.min(Duration::from_millis(600));
            let challenge = match self.next_event(step_wait).await {
                Ok(Happened::Data(d)) if relay_challenge_check(&d, me, &nonce).is_ok() => d,
                Ok(Happened::Closed(why)) => bail!("WebRTC channel closed during HELLO: {why}"),
                _ => continue,
            };

            let mut buf = [0u8; RELAY_BIND_REPORT_SIZE];
            let bind = relay_bind_request_reports(&challenge, me, &nonce, peer, &mut buf)
                .map_err(|e| anyhow!("relay_bind_request_reports: {e}"))?;
            self.send_raw(bind).await?;

            let remaining = deadline.saturating_duration_since(Instant::now());
            let step_wait = remaining.min(Duration::from_millis(600));
            match self.next_event(step_wait).await {
                Ok(Happened::Data(d)) => {
                    if let Ok(peers) = relay_peers_decode(&d, &nonce) {
                        return Ok(peers);
                    }
                }
                Ok(Happened::Closed(why)) => bail!("WebRTC channel closed during BIND: {why}"),
                _ => {}
            }
        }
    }

    pub async fn send_forward(&mut self, circuit: &CircuitId, record: &[u8]) -> Result<()> {
        let mut wrapped = [0u8; UDP_CAP];
        let len = relay_forward_wrap(circuit, record, &mut wrapped)
            .map_err(|e| anyhow!("relay_forward_wrap: {e}"))?;
        self.send_raw(&wrapped[..len]).await
    }

    /// Wait for the next forwarded datagram, returning `(source_circuit, inner_record, raw_forward)`.
    pub async fn recv_forward(&mut self, wait: Duration) -> Result<(CircuitId, Vec<u8>, Vec<u8>)> {
        let deadline = Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("timed out waiting for forwarded datagram on WebRTC channel");
            }
            match self.next_event(remaining).await? {
                Happened::Data(raw) => {
                    if let Ok((src, inner)) = relay_forward_unwrap(&raw) {
                        return Ok((src, inner.to_vec(), raw));
                    }
                }
                Happened::Closed(why) => {
                    bail!("WebRTC channel closed while awaiting forward: {why}")
                }
                Happened::Open => {}
            }
        }
    }

    /// Drive DTLS/SCTP/ICE I/O and timers for `wait`, buffering any received data-channel
    /// frames in `pending_data` so subsequent `recv_forward` calls see them.
    pub async fn drive(&mut self, wait: Duration) -> Result<()> {
        let deadline = Instant::now() + wait;
        let mut buf = [0u8; 2048];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(());
            }
            let rtc_deadline = match self.rtc.poll_output() {
                Err(err) => bail!("WebRTC drive poll_output error: {err}"),
                Ok(Output::Timeout(at)) => at,
                Ok(Output::Transmit(packet)) => {
                    self.socket
                        .send_to(&packet.contents, self.relay)
                        .await
                        .with_context(|| {
                            format!(
                                "WebRTC drive send_to {} ({} B) failed",
                                self.relay,
                                packet.contents.len()
                            )
                        })?;
                    continue;
                }
                Ok(Output::Event(event)) => match event {
                    Event::ChannelData(data) if data.id == self.channel => {
                        self.pending_data.push_back(data.data);
                        continue;
                    }
                    Event::ChannelClose(id) => bail!("WebRTC channel closed during drive: {id:?}"),
                    Event::Closed => bail!("WebRTC closed during drive"),
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        bail!("WebRTC ICE disconnected during drive");
                    }
                    _ => continue,
                },
            };
            let wake = rtc_deadline.min(deadline);
            let input = tokio::select! {
                received = self.socket.recv_from(&mut buf) => {
                    let (len, source) = received?;
                    let Ok(contents) = buf[..len].try_into() else {
                        continue;
                    };
                    Input::Receive(Instant::now(), Receive {
                        proto: Protocol::Udp,
                        source,
                        destination: self.local_addr,
                        contents,
                    })
                }
                _ = tokio::time::sleep_until(wake.into()) => {
                    if Instant::now() >= deadline {
                        return Ok(());
                    }
                    Input::Timeout(Instant::now())
                }
            };
            if let Err(err) = self.rtc.handle_input(input) {
                bail!("WebRTC drive handle_input error: {err}");
            }
        }
    }

    pub async fn close_gracefully(&mut self) {
        let _ = self.rtc.close();
        let _ = self.flush().await;
    }
}

/// Bind a covered UDP client to `relay`, retrying on loss until `wait` expires.
pub async fn udp_bind(
    socket: &CoverUdpSocket,
    relay: SocketAddr,
    me: &NodeId,
    peer: &NodeId,
    wait: Duration,
) -> Result<RelayPeers> {
    let deadline = Instant::now() + wait;
    let mut recv_buf = [0u8; UDP_CAP];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("UDP relay bind timed out after {wait:?}");
        }
        let nonce = random_nonce();
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(me, &nonce, &mut hello);
        socket.send_to(&hello, relay).await?;

        let step = remaining.min(Duration::from_millis(600));
        let Ok(Ok((n, _))) = timeout(step, socket.recv_from(&mut recv_buf)).await else {
            continue;
        };
        if relay_challenge_check(&recv_buf[..n], me, &nonce).is_err() {
            continue;
        }
        let mut bind_buf = [0u8; RELAY_BIND_REPORT_SIZE];
        let bind = relay_bind_request_reports(&recv_buf[..n], me, &nonce, peer, &mut bind_buf)
            .map_err(|e| anyhow!("relay_bind_request_reports: {e}"))?;
        socket.send_to(bind, relay).await?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = remaining.min(Duration::from_millis(600));
        if let Ok(Ok((n, _))) = timeout(step, socket.recv_from(&mut recv_buf)).await
            && let Ok(peers) = relay_peers_decode(&recv_buf[..n], &nonce)
        {
            return Ok(peers);
        }
    }
}

pub async fn udp_send_forward(
    socket: &CoverUdpSocket,
    relay: SocketAddr,
    circuit: &CircuitId,
    record: &[u8],
) -> Result<()> {
    let mut wrapped = [0u8; UDP_CAP];
    let len = relay_forward_wrap(circuit, record, &mut wrapped)
        .map_err(|e| anyhow!("relay_forward_wrap: {e}"))?;
    socket.send_to(&wrapped[..len], relay).await?;
    Ok(())
}

pub async fn udp_recv_forward(
    socket: &CoverUdpSocket,
    wait: Duration,
) -> Result<(CircuitId, Vec<u8>, Vec<u8>)> {
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; UDP_CAP];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("timed out waiting for forwarded datagram on UDP socket");
        }
        let (n, _) = timeout(remaining, socket.recv_from(&mut buf))
            .await
            .map_err(|_| anyhow!("UDP recv_forward timed out"))??;
        if let Ok((src, inner)) = relay_forward_unwrap(&buf[..n]) {
            return Ok((src, inner.to_vec(), buf[..n].to_vec()));
        }
    }
}

pub async fn tcp_bind(
    stream: &mut TcpStream,
    me: &NodeId,
    peer: &NodeId,
    wait: Duration,
) -> Result<RelayPeers> {
    let nonce = random_nonce();
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(me, &nonce, &mut hello);
    write_tls_frame(stream, &hello).await?;
    let mut buf = [0u8; UDP_CAP];
    let n = timeout(wait, read_tls_frame(stream, &mut buf))
        .await
        .map_err(|_| anyhow!("TCP relay challenge timed out"))??
        .ok_or_else(|| anyhow!("TCP relay closed before challenge"))?;
    let mut bind_buf = [0u8; RELAY_BIND_REPORT_SIZE];
    let bind = relay_bind_request_reports(&buf[..n], me, &nonce, peer, &mut bind_buf)
        .map_err(|e| anyhow!("relay_bind_request_reports: {e}"))?;
    write_tls_frame(stream, bind).await?;
    let n = timeout(wait, read_tls_frame(stream, &mut buf))
        .await
        .map_err(|_| anyhow!("TCP relay peers timed out"))??
        .ok_or_else(|| anyhow!("TCP relay closed before peers"))?;
    relay_peers_decode(&buf[..n], &nonce).map_err(|e| anyhow!("relay_peers_decode: {e}"))
}

pub async fn tcp_send_forward(
    stream: &mut TcpStream,
    circuit: &CircuitId,
    record: &[u8],
) -> Result<()> {
    let mut wrapped = [0u8; UDP_CAP];
    let len = relay_forward_wrap(circuit, record, &mut wrapped)
        .map_err(|e| anyhow!("relay_forward_wrap: {e}"))?;
    write_tls_frame(stream, &wrapped[..len]).await?;
    Ok(())
}

pub async fn tcp_recv_forward(
    stream: &mut TcpStream,
    wait: Duration,
) -> Result<(CircuitId, Vec<u8>, Vec<u8>)> {
    let mut buf = [0u8; UDP_CAP];
    let n = timeout(wait, read_tls_frame(stream, &mut buf))
        .await
        .map_err(|_| anyhow!("TCP recv_forward timed out"))??
        .ok_or_else(|| anyhow!("TCP relay closed"))?;
    let (src, inner) =
        relay_forward_unwrap(&buf[..n]).map_err(|e| anyhow!("relay_forward_unwrap: {e}"))?;
    Ok((src, inner.to_vec(), buf[..n].to_vec()))
}

pub fn make_ready_record() -> Vec<u8> {
    Record {
        record_type: RECORD_READY,
        sender: 1,
        session: &[8; 48],
        number: 0,
        sealed: &[7; 16],
    }
    .encode()
}

pub fn make_sized_record(exact_len: usize, number: u64) -> Vec<u8> {
    let record = (16..exact_len)
        .rev()
        .find_map(|len| {
            let record = Record {
                record_type: 3,
                sender: 1,
                session: &[8; 48],
                number,
                sealed: &vec![number as u8; len],
            }
            .encode();
            (record.len() <= exact_len).then_some(record)
        })
        .expect("record size must fit");
    assert_eq!(
        record.len(),
        exact_len,
        "make_sized_record could not construct an exact {exact_len}-byte record"
    );
    record
}
