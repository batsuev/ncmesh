//! Learned per-flow budget replacement and circuit hand-over helpers for
//! TCP and UDP relays.
//!
//! Some networks silently drop a TCP or UDP 5-tuple once it crosses a fixed
//! byte or packet cap. A peer cannot know that cap before meeting it once.
//! When one flow stalls and a fresh flow to the same relay immediately works,
//! `FlowBudget` records the last observed counter of the stalled flow and
//! starts make-before-break replacement before later flows reach that cap.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncWriteExt, BufReader, BufWriter};
use tokio::net::UdpSocket;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::cover::{self, Cover};
use crate::rt;
use crate::settings::{Cover as CoverSettings, TcpRelay, UdpRelay};
use crate::{
    CircuitId, NodeId, RELAY_BIND_MAX_SIZE, RELAY_HELLO_SIZE, RELAY_TOKEN_SIZE, RelayDatagramKind,
    UDP_CAP, canonicalize_socket_addr, random_bytes, relay_bind_handover, relay_challenge_check,
    relay_hello_encode, relay_peers_decode,
};

/// Active relay circuit and its secret hand-over token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HandoverSlot {
    pub(super) circuit: CircuitId,
    pub(super) token: [u8; RELAY_TOKEN_SIZE],
}

/// Learns a per-flow cap (estimated server->client bytes for TCP, or total
/// wire datagrams for UDP) after a flow stalls and a fresh flow succeeds.
#[derive(Clone, Copy, Debug)]
pub(super) struct FlowBudget {
    learned: Option<u64>,
    min_learn: u64,
    min_replace: u64,
    ratio_num: u64,
    ratio_den: u64,
}

impl FlowBudget {
    pub(super) const fn for_tcp() -> Self {
        Self {
            learned: None,
            min_learn: TcpRelay::budget_min_learn_bytes(),
            min_replace: TcpRelay::budget_min_replace_bytes(),
            ratio_num: TcpRelay::budget_replace_num(),
            ratio_den: TcpRelay::budget_replace_den(),
        }
    }

    pub(super) const fn for_udp() -> Self {
        Self {
            learned: None,
            min_learn: UdpRelay::budget_min_learn_packets(),
            min_replace: UdpRelay::budget_min_replace_packets(),
            ratio_num: UdpRelay::budget_replace_num(),
            ratio_den: UdpRelay::budget_replace_den(),
        }
    }

    /// Records the observed count at a confirmed per-flow stall. Returns the
    /// active replacement threshold if the cap was learned or tightened.
    pub(super) fn learn(&mut self, observed: u64) -> Option<u64> {
        if observed < self.min_learn {
            return None;
        }
        let next = match self.learned {
            Some(prev) => prev.min(observed),
            None => observed,
        };
        let changed = self.learned != Some(next);
        self.learned = Some(next);
        changed.then(|| self.threshold()).flatten()
    }

    /// The count at which proactive make-before-break replacement should start.
    pub(super) fn threshold(&self) -> Option<u64> {
        let cap = self.learned?;
        let scaled = cap
            .saturating_mul(self.ratio_num)
            .checked_div(self.ratio_den)
            .unwrap_or(0);
        Some(scaled.max(self.min_replace))
    }

    pub(super) fn should_replace(&self, current: u64) -> bool {
        self.threshold().is_some_and(|t| current >= t)
    }
}

/// Estimates server->client IP bytes on one TCP relay connection so learned
/// budgets track IP-layer byte caps across variable TLS handshake sizes.
pub(super) struct TcpFlowCounter {
    rx_tls_bytes: AtomicU64,
    rx_frames: AtomicU64,
    tx_frames: AtomicU64,
    tx_frames_at_last_rx: AtomicU64,
}

impl TcpFlowCounter {
    pub(super) fn new(rx_tls_bytes: u64, rx_frames: u64, tx_frames: u64) -> Self {
        Self {
            rx_tls_bytes: AtomicU64::new(rx_tls_bytes),
            rx_frames: AtomicU64::new(rx_frames),
            tx_frames: AtomicU64::new(tx_frames),
            tx_frames_at_last_rx: AtomicU64::new(tx_frames),
        }
    }

    /// TLS record bytes for a single mesh relay frame (`5 B` TLS header + 1-or-2 B varint + body).
    pub(super) fn frame_tls_bytes(frame_len: usize) -> u64 {
        let prefix = if frame_len >= 128 { 2 } else { 1 };
        (5 + prefix + frame_len) as u64
    }

    pub(super) fn on_rx(&self, frame_len: usize) -> u64 {
        self.rx_tls_bytes
            .fetch_add(Self::frame_tls_bytes(frame_len), Ordering::Relaxed);
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        let tx = self.tx_frames.load(Ordering::Relaxed);
        self.tx_frames_at_last_rx.store(tx, Ordering::Relaxed);
        self.rx_est()
    }

    pub(super) fn on_tx(&self) {
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn rx_frames(&self) -> u64 {
        self.rx_frames.load(Ordering::Relaxed)
    }

    /// Estimated IP bytes received from the relay up to the last received frame.
    /// Post-freeze local writes do not inflate this value.
    pub(super) fn rx_est(&self) -> u64 {
        let tls = self.rx_tls_bytes.load(Ordering::Relaxed);
        let rx_f = self.rx_frames.load(Ordering::Relaxed);
        let tx_f = self.tx_frames_at_last_rx.load(Ordering::Relaxed);
        TcpRelay::handshake_ip_overhead()
            .saturating_add(tls)
            .saturating_add(
                rx_f.saturating_add(tx_f)
                    .saturating_mul(TcpRelay::ip_overhead_per_frame()),
            )
    }
}

/// A freshly connected TCP relay stream, optionally already handed over.
pub(super) struct ReadyTcp {
    pub(super) reader: BufReader<OwnedReadHalf>,
    pub(super) writer: BufWriter<OwnedWriteHalf>,
    pub(super) local_ip: Option<IpAddr>,
    pub(super) rx_tls_bytes: u64,
    pub(super) rx_frames: u64,
    pub(super) tx_frames: u64,
    /// `true` when the relay kept the exact same circuit ID on this new socket.
    pub(super) kept_circuit: bool,
    /// Any `Forward` frames that arrived right after `Bind` while waiting for `Peers`.
    pub(super) buffered_frames: Vec<([u8; UDP_CAP], usize)>,
}

/// Opens a new TLS-shaped TCP connection to `relay_addr` and, when `slot` holds
/// a live circuit and hand-over token, performs `Hello -> Challenge -> Bind(token) -> Peers`
/// before returning the split buffered halves.
pub(super) async fn connect_and_handover_tcp(
    relay_addr: SocketAddr,
    local_id: NodeId,
    slot: &Arc<Mutex<Option<HandoverSlot>>>,
) -> io::Result<ReadyTcp> {
    let (stream, handshake_rx) = rt::timeout(
        TcpRelay::connect_timeout(),
        cover::connect_counted(relay_addr, CoverSettings::server_name()),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP relay connect timed out"))??;

    let _ = stream.set_nodelay(true);
    let local_ip = stream
        .local_addr()
        .ok()
        .map(|addr| canonicalize_socket_addr(addr).ip());
    let (raw_reader, raw_writer) = stream.into_split();
    let mut reader = BufReader::with_capacity(TcpRelay::buffer_size(), raw_reader);
    let mut writer = BufWriter::with_capacity(TcpRelay::buffer_size(), raw_writer);
    let mut rx_tls_bytes = handshake_rx as u64;
    let mut rx_frames = 0u64;
    let mut tx_frames = 0u64;
    let mut buffered_frames = Vec::new();

    let prev = *slot.lock().unwrap_or_else(|e| e.into_inner());
    let Some(prev_slot) = prev else {
        return Ok(ReadyTcp {
            reader,
            writer,
            local_ip,
            rx_tls_bytes,
            rx_frames,
            tx_frames,
            kept_circuit: false,
            buffered_frames,
        });
    };

    let handover = async {
        let mut nonce = [0u8; 16];
        random_bytes(&mut nonce).map_err(|_| io::Error::other("random bytes unavailable"))?;
        let mut hello = [0u8; RELAY_HELLO_SIZE];
        relay_hello_encode(&local_id, &nonce, &mut hello);
        cover::write_tls_frame(&mut writer, &hello).await?;
        writer.flush().await?;
        tx_frames += 1;

        let mut buf = [0u8; UDP_CAP];
        let challenge_len = loop {
            let Some(len) = cover::read_tls_frame(&mut reader, &mut buf).await? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TCP relay closed before Challenge",
                ));
            };
            rx_tls_bytes += TcpFlowCounter::frame_tls_bytes(len);
            rx_frames += 1;
            if relay_challenge_check(&buf[..len], &local_id, &nonce).is_ok() {
                break len;
            }
        };

        let mut bind_buf = [0u8; RELAY_BIND_MAX_SIZE];
        let bind = relay_bind_handover(
            &buf[..challenge_len],
            &local_id,
            &nonce,
            &NodeId::ZERO,
            Some(&prev_slot.token),
            &mut bind_buf,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Challenge"))?;
        cover::write_tls_frame(&mut writer, bind).await?;
        writer.flush().await?;
        tx_frames += 1;

        let peers = loop {
            let Some(len) = cover::read_tls_frame(&mut reader, &mut buf).await? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TCP relay closed before Peers",
                ));
            };
            rx_tls_bytes += TcpFlowCounter::frame_tls_bytes(len);
            rx_frames += 1;
            if let Ok(peers) = relay_peers_decode(&buf[..len], &nonce) {
                break peers;
            }
            if RelayDatagramKind::classify(&buf[..len]) == Some(RelayDatagramKind::Forward)
                && buffered_frames.len() < 16
            {
                buffered_frames.push((buf, len));
            }
        };

        if let Some(new_token) = peers.self_token {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(HandoverSlot {
                circuit: peers.self_circuit,
                token: new_token,
            });
        }
        Ok::<bool, io::Error>(peers.self_circuit == prev_slot.circuit)
    };

    let kept_circuit = rt::timeout(TcpRelay::connect_timeout(), handover)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP relay hand-over timed out"))??;

    Ok(ReadyTcp {
        reader,
        writer,
        local_ip,
        rx_tls_bytes,
        rx_frames,
        tx_frames,
        kept_circuit,
        buffered_frames,
    })
}

/// Completed background UDP socket hand-over ready to replace a stalled or
/// near-budget UDP relay socket.
pub(super) struct ReadyUdp {
    pub(super) socket: Arc<UdpSocket>,
    pub(super) cover: Arc<Mutex<Cover>>,
    pub(super) slot: Option<HandoverSlot>,
    pub(super) kept_circuit: bool,
    pub(super) wire_tx: u64,
    pub(super) wire_rx: u64,
    pub(super) buffered_frames: Vec<([u8; UDP_CAP], usize)>,
}

/// Opens a fresh ephemeral UDP socket and hands over `prev_slot` to it via
/// `Hello -> Challenge -> Bind(token) -> Peers`. Returns `None` on timeout or
/// I/O error without disturbing the caller's existing socket.
pub(super) async fn open_and_handover_udp(
    relay_addr: SocketAddr,
    local_id: NodeId,
    prev_slot: Option<HandoverSlot>,
    clock: Arc<crate::MonotonicClock>,
) -> Option<ReadyUdp> {
    let bind_addr = match canonicalize_socket_addr(relay_addr) {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = super::bind_udp(bind_addr).ok()?;
    let target = canonicalize_socket_addr(relay_addr);
    let mut cover = Cover::new(4);
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).ok()?;
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(&local_id, &nonce, &mut hello);

    let mut wire_tx = 0u64;
    let mut wire_rx = 0u64;
    let send_covered = |cover: &mut Cover, pkt: &[u8], now: u64| {
        let mut wire = [0u8; cover::OUT_CAP];
        let out = cover.outgoing(target, pkt, now, &mut wire);
        let mut frames: Vec<Vec<u8>> = Vec::with_capacity(4);
        for d in out.datagrams(&wire) {
            frames.push(d.to_vec());
        }
        frames
    };

    let mut bind_packet: Option<Vec<u8>> = None;
    let mut buffered_frames = Vec::new();
    let deadline = rt::TimerInstant::now() + UdpRelay::handover_timeout();
    let mut next_retry = rt::TimerInstant::now();
    let mut rx_buf = [0u8; cover::UDP_DATAGRAM_CAP + 1];

    loop {
        let now_inst = rt::TimerInstant::now();
        if now_inst >= deadline {
            return None;
        }
        if now_inst >= next_retry {
            let pkt = bind_packet.as_deref().unwrap_or(&hello);
            let now_ms = clock.now_ms();
            for datagram in send_covered(&mut cover, pkt, now_ms) {
                if socket.send_to(&datagram, target).await.is_ok() {
                    wire_tx += 1;
                }
            }
            next_retry = now_inst + UdpRelay::handover_step_retry();
        }
        let wait_until = next_retry.min(deadline);
        let Ok(res) = rt::timeout(
            wait_until.saturating_duration_since(rt::TimerInstant::now()),
            socket.recv_from(&mut rx_buf),
        )
        .await
        else {
            continue;
        };
        let (len, from) = match res {
            Ok(got) => got,
            Err(err) if crate::stream::udp_datagram_error(&err) => continue,
            Err(_) => return None,
        };
        if canonicalize_socket_addr(from) != target {
            continue;
        }
        wire_rx += 1;
        let now_ms = clock.now_ms();
        let incoming = cover.incoming(target, &rx_buf[..len], now_ms);
        let pkt = match incoming {
            cover::Incoming::Packet(pkt) => pkt,
            cover::Incoming::Reply(reply) => {
                if socket.try_send_to(&reply[..], target).is_ok() {
                    wire_tx += 1;
                }
                continue;
            }
            cover::Incoming::Ignore => continue,
        };
        if pkt.len() > UDP_CAP {
            continue;
        }
        match RelayDatagramKind::classify(&pkt) {
            Some(RelayDatagramKind::Challenge)
                if bind_packet.is_none()
                    && relay_challenge_check(&pkt, &local_id, &nonce).is_ok() =>
            {
                let mut bind_buf = [0u8; RELAY_BIND_MAX_SIZE];
                let token = prev_slot.as_ref().map(|s| &s.token);
                let Ok(bind) = relay_bind_handover(
                    &pkt,
                    &local_id,
                    &nonce,
                    &NodeId::ZERO,
                    token,
                    &mut bind_buf,
                ) else {
                    continue;
                };
                bind_packet = Some(bind.to_vec());
                for datagram in send_covered(&mut cover, bind, now_ms) {
                    if socket.send_to(&datagram, target).await.is_ok() {
                        wire_tx += 1;
                    }
                }
                next_retry = rt::TimerInstant::now() + UdpRelay::handover_step_retry();
            }
            Some(RelayDatagramKind::Peers) => {
                if let Ok(peers) = relay_peers_decode(&pkt, &nonce) {
                    let kept_circuit =
                        prev_slot.is_some_and(|prev| prev.circuit == peers.self_circuit);
                    let new_slot = peers.self_token.map(|token| HandoverSlot {
                        circuit: peers.self_circuit,
                        token,
                    });
                    return Some(ReadyUdp {
                        socket: Arc::new(socket),
                        cover: Arc::new(Mutex::new(cover)),
                        slot: new_slot,
                        kept_circuit,
                        wire_tx,
                        wire_rx,
                        buffered_frames,
                    });
                }
            }
            Some(RelayDatagramKind::Forward) if buffered_frames.len() < 16 => {
                let mut frame = [0u8; UDP_CAP];
                frame[..pkt.len()].copy_from_slice(&pkt);
                buffered_frames.push((frame, pkt.len()));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_budget_learns_tightens_and_respects_floor() {
        let mut tcp = FlowBudget::for_tcp();
        assert_eq!(tcp.threshold(), None);
        assert!(!tcp.should_replace(100_000));
        // Below min_learn is ignored (e.g. unborn/blocked connection).
        assert_eq!(tcp.learn(TcpRelay::budget_min_learn_bytes() - 1), None);
        assert_eq!(tcp.threshold(), None);
        // Learning 16 KB schedules proactive replacement at 10 KB (5/8).
        assert_eq!(tcp.learn(16_000), Some(10_000));
        assert!(!tcp.should_replace(9_999));
        assert!(tcp.should_replace(10_000));
        // A larger stall never loosens the learned cap; a tighter stall does.
        assert_eq!(tcp.learn(20_000), None);
        assert_eq!(tcp.threshold(), Some(10_000));
        assert_eq!(tcp.learn(12_000), Some(7_500));
        // Floor prevents replacing below min_replace.
        assert_eq!(
            tcp.learn(TcpRelay::budget_min_learn_bytes()),
            Some(TcpRelay::budget_min_replace_bytes())
        );

        let mut udp = FlowBudget::for_udp();
        assert_eq!(udp.learn(145), Some(90));
        assert_eq!(udp.learn(25), Some(15));
        assert!(!udp.should_replace(14));
        assert!(udp.should_replace(15));
    }

    #[test]
    fn tcp_flow_counter_ignores_post_freeze_writes() {
        let c = TcpFlowCounter::new(3_000, 0, 0);
        let initial = c.rx_est();
        c.on_tx();
        c.on_tx();
        // Local writes before any further reply do not inflate rx_est.
        assert_eq!(c.rx_est(), initial);
        // Once a reply arrives, prior tx frames are accounted for as pure ACKs.
        let after_rx = c.on_rx(200);
        assert!(after_rx > initial + 200);
        // Subsequent writes after a silent freeze do not change rx_est.
        for _ in 0..20 {
            c.on_tx();
        }
        assert_eq!(c.rx_est(), after_rx);
    }
}
