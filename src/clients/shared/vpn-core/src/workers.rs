//! Background async worker tasks, lock-free hot counters, and event records for [`VpnEngine`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use log::debug;
use ncmesh::service::{
    CLOSE_REASON_SESSION_REPLACED, MeshEvent, MeshHandle, PeerEvent, TransportKind,
};
use ncmesh::{CircuitId, NodeId, RelayTrace, RelayTransport};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::diag_ping::{DiagFrame, decode_frame, encode_pong};
use crate::engine::{AccessPolicy, EngineState, InboundCallback};
use crate::packet::{
    AntiSpoofVerdict, IpVersion, parse_ip_packet, translate_ipv4_packet, translate_ipv6_packet,
    validate_inbound_destination, validate_inbound_source,
};
use crate::relay_probe::{listener_reaches, refresh_relays_once};
use crate::settings::VpnSettings;

#[derive(Debug, Clone)]
pub(crate) struct VpnEventRecord {
    pub(crate) seq: u64,
    pub(crate) ts: String,
    pub(crate) kind: &'static str,
    pub(crate) tone: &'static str,
    pub(crate) title: String,
    pub(crate) detail: String,
}

#[derive(Default)]
pub(crate) struct HotCounters {
    pub(crate) rx_bytes_total: AtomicU64,
    pub(crate) tx_bytes_total: AtomicU64,
    pub(crate) rx_packets_total: AtomicU64,
    pub(crate) tx_packets_total: AtomicU64,
    pub(crate) spoof_drops_total: AtomicU64,
    pub(crate) non_ip_drops_total: AtomicU64,
    pub(crate) tx_queue_drops_total: AtomicU64,
    pub(crate) rx_queue_drops_total: AtomicU64,
    pub(crate) dns_queries_answered: AtomicU64,
    pub(crate) in_flight_dns_queries: AtomicU64,
    pub(crate) diag_pong_drops_total: AtomicU64,
    pub(crate) duplicate_peer_detections: AtomicU64,
}

pub(crate) struct ActiveQueues {
    pub(crate) tx_tx: mpsc::Sender<(NodeId, Vec<u8>)>,
    pub(crate) rx_tx: mpsc::Sender<(Vec<u8>, u8)>,
}

pub(crate) fn format_utc_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day_secs = secs % 86_400;
    let h = day_secs / 3_600;
    let m = (day_secs % 3_600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn short_circuit_hex(cid: &CircuitId) -> String {
    let b = cid.as_bytes();
    format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

fn format_transport_concrete(transport: &TransportKind) -> String {
    match transport {
        TransportKind::Direct(addr) => format!("Direct UDP (QUIC cover, {addr})"),
        TransportKind::Relayed { relay, circuit_id } => format!(
            "Relayed UDP (QUIC cover, {relay}, cid {})",
            short_circuit_hex(circuit_id)
        ),
        TransportKind::RelayedTcp { relay, circuit_id } => format!(
            "Relayed TCP/443 (TLS 1.3 cover, {relay}, cid {})",
            short_circuit_hex(circuit_id)
        ),
    }
}

pub(crate) fn describe_transport(fqdn: &str, transport: &TransportKind) -> (&'static str, String) {
    let tone = match transport {
        TransportKind::Direct(_) => "ok",
        TransportKind::Relayed { .. } => "primary",
        TransportKind::RelayedTcp { .. } => "warn",
    };
    (
        tone,
        format!("{fqdn} via {}.", format_transport_concrete(transport)),
    )
}

fn describe_migration(
    fqdn: &str,
    prev: Option<&TransportKind>,
    next: &TransportKind,
) -> (&'static str, String, String) {
    let (tone, title) = match (prev, next) {
        (Some(TransportKind::Direct(_)), TransportKind::Direct(_)) => {
            ("ok", format!("Direct UDP endpoint updated ({fqdn})"))
        }
        (_, TransportKind::Direct(_)) => ("ok", format!("Upgraded to Direct UDP ({fqdn})")),
        (_, TransportKind::RelayedTcp { .. }) => {
            ("warn", format!("Switched to TCP/443 cover ({fqdn})"))
        }
        (Some(TransportKind::Relayed { .. }), TransportKind::Relayed { .. })
        | (Some(TransportKind::RelayedTcp { .. }), TransportKind::Relayed { .. }) => {
            ("primary", format!("Relay circuit switched ({fqdn})"))
        }
        (_, TransportKind::Relayed { .. }) => {
            ("primary", format!("Path migrated to Relayed UDP ({fqdn})"))
        }
    };
    let detail = match prev {
        Some(old) => format!(
            "{} -> {}.",
            format_transport_concrete(old),
            format_transport_concrete(next)
        ),
        None => format!("Active path: {}.", format_transport_concrete(next)),
    };
    (tone, title, detail)
}

fn format_relay_trace_detail(trace: &RelayTrace, transport: Option<&TransportKind>) -> String {
    let hops = trace.links().len();
    let ingress = match trace.client_transport() {
        RelayTransport::WebRtc => "WebRTC",
        RelayTransport::Tcp => "TCP/TLS",
        RelayTransport::Udp => "UDP/QUIC",
        RelayTransport::Unknown => "Relay",
    };
    let mut links: Vec<String> = Vec::with_capacity(hops);
    for (idx, link) in trace.links().enumerate() {
        let short = &link.id_hex()[..8.min(link.id_hex().len())];
        let kind = if idx == 0 {
            ingress
        } else {
            match link.incoming {
                RelayTransport::Tcp => "Trunk TCP",
                RelayTransport::Udp => "Trunk UDP",
                RelayTransport::WebRtc => "WebRTC",
                RelayTransport::Unknown => "Trunk",
            }
        };
        links.push(format!("r-{short}({kind})"));
    }
    let egress = transport
        .map(format_transport_concrete)
        .unwrap_or_else(|| "Relayed".to_string());
    format!(
        "{hops}-hop {} · remote ingress {ingress} · [{}] -> {egress}.",
        if hops > 1 { "federated trunk" } else { "relay" },
        links.join(" -> ")
    )
}

pub(crate) fn spawn_rx_dispatch_task(
    inbound_cb: Arc<Mutex<Option<InboundCallback>>>,
    mut rx_rx: mpsc::Receiver<(Vec<u8>, u8)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some((packet, af)) = rx_rx.recv().await {
            let guard = inbound_cb.lock();
            if let Ok(slot) = guard
                && let Some(callback) = slot.as_ref()
            {
                callback(&packet, af);
            }
        }
    })
}

pub(crate) fn spawn_tx_task(
    state: Arc<RwLock<EngineState>>,
    counters: Arc<HotCounters>,
    handle: MeshHandle,
    mut tx_rx: mpsc::Receiver<(NodeId, Vec<u8>)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some((peer_id, packet)) = tx_rx.recv().await {
            let len = packet.len() as u64;
            // Strictly datagram-only L3 transport (NEVER MeshStream).
            match handle.send_message(peer_id, packet).await {
                Ok(()) => {
                    counters.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
                    counters.tx_packets_total.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut st) = state.write()
                        && let Some(peer) = st.router.peer_mut(&peer_id)
                    {
                        peer.tx_bytes = peer.tx_bytes.saturating_add(len);
                        peer.tx_packets = peer.tx_packets.saturating_add(1);
                        peer.last_tx_at = Some(Instant::now());
                    }
                }
                Err(err) => {
                    counters
                        .tx_queue_drops_total
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut st) = state.write()
                        && let Some(peer) = st.router.peer_mut(&peer_id)
                    {
                        peer.tx_drops = peer.tx_drops.saturating_add(1);
                    }
                    debug!("tx datagram drop for peer {}: {err}", peer_id);
                }
            }
        }
    })
}

pub(crate) fn spawn_mesh_event_task(
    state: Arc<RwLock<EngineState>>,
    access_policy: Arc<RwLock<AccessPolicy>>,
    counters: Arc<HotCounters>,
    settings: VpnSettings,
    handle: Option<MeshHandle>,
    mesh_events: mpsc::Receiver<MeshEvent>,
    rx_tx: mpsc::Sender<(Vec<u8>, u8)>,
) -> JoinHandle<()> {
    let pong_sem = Arc::new(Semaphore::new(
        settings.limits().max_in_flight_diag_pongs().max(1),
    ));
    spawn_mesh_event_task_with_pong_sem(
        state,
        access_policy,
        counters,
        settings,
        handle,
        mesh_events,
        rx_tx,
        pong_sem,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_mesh_event_task_with_pong_sem(
    state: Arc<RwLock<EngineState>>,
    access_policy: Arc<RwLock<AccessPolicy>>,
    counters: Arc<HotCounters>,
    settings: VpnSettings,
    handle: Option<MeshHandle>,
    mut mesh_events: mpsc::Receiver<MeshEvent>,
    rx_tx: mpsc::Sender<(Vec<u8>, u8)>,
    pong_sem: Arc<Semaphore>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(event) = mesh_events.recv().await {
            match event {
                MeshEvent::MessageReceived {
                    peer_id,
                    payload,
                    record_order,
                } => {
                    let raw_len = payload.len() as u64;
                    let now = Instant::now();

                    // Intercept authenticated diagnostic ping/pong frames before L3 parsing so
                    // they never increment spoof_drops or non_ip_drops and never enter TUN.
                    if let Some(diag_frame) = decode_frame(&payload, &settings) {
                        match diag_frame {
                            DiagFrame::Ping {
                                nonce,
                                timestamp_ms,
                            } => {
                                let allowed = if let Ok(mut st) = state.write() {
                                    if st.is_peer_revoked(&peer_id) {
                                        false
                                    } else {
                                        let was_known = st.router.peer(&peer_id).is_some();
                                        if !was_known {
                                            if !st.inbound_pairing_allowed {
                                                false
                                            } else {
                                                let inserted = st
                                                    .router
                                                    .upsert_peer(peer_id, None, None)
                                                    .is_ok();
                                                if inserted
                                                    && let Ok(mut policy) = access_policy.write()
                                                {
                                                    policy.paired_peers.insert(peer_id);
                                                }
                                                if let Some(p_mut) = st.router.peer_mut(&peer_id) {
                                                    p_mut.last_rx_at = Some(now);
                                                    if let Some((seq, num)) = record_order {
                                                        p_mut.last_record_seq = Some(seq);
                                                        p_mut.last_record_num = Some(num);
                                                    }
                                                }
                                                inserted
                                            }
                                        } else {
                                            if let Some(p_mut) = st.router.peer_mut(&peer_id) {
                                                p_mut.last_rx_at = Some(now);
                                                if let Some((seq, num)) = record_order {
                                                    p_mut.last_record_seq = Some(seq);
                                                    p_mut.last_record_num = Some(num);
                                                }
                                            }
                                            true
                                        }
                                    }
                                } else {
                                    false
                                };
                                if !allowed {
                                    continue;
                                }
                                if let Some(ref h) = handle {
                                    match Arc::clone(&pong_sem).try_acquire_owned() {
                                        Ok(permit) => {
                                            let h_clone = h.clone();
                                            let pong = encode_pong(nonce, timestamp_ms);
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                let _ = h_clone.send_message(peer_id, pong).await;
                                            });
                                        }
                                        Err(_) => {
                                            counters
                                                .diag_pong_drops_total
                                                .fetch_add(1, Ordering::Relaxed);
                                            debug!(
                                                "dropped excess diagnostic ping reply for peer {} (in-flight limit reached)",
                                                peer_id
                                            );
                                        }
                                    }
                                }
                            }
                            DiagFrame::Pong { nonce, .. } => {
                                if let Ok(mut st) = state.write()
                                    && !st.is_peer_revoked(&peer_id)
                                    && let Some(p_mut) = st.router.peer_mut(&peer_id)
                                {
                                    p_mut.last_rx_at = Some(now);
                                    if let Some((seq, num)) = record_order {
                                        p_mut.last_record_seq = Some(seq);
                                        p_mut.last_record_num = Some(num);
                                    }
                                    if let Some((expected_nonce, sent_at)) = p_mut.pending_ping
                                        && expected_nonce == nonce
                                    {
                                        p_mut.pending_ping = None;
                                        let elapsed = now.saturating_duration_since(sent_at);
                                        if elapsed <= settings.diag_ping().timeout() {
                                            let rtt_ms = u64::try_from(elapsed.as_millis())
                                                .unwrap_or(u64::MAX)
                                                .max(1);
                                            p_mut.last_ping_rtt_ms = Some(rtt_ms);
                                            let fqdn = p_mut.fqdn(&settings);
                                            st.push_event(
                                                "route",
                                                "ok",
                                                format!("Ping reply ({fqdn})"),
                                                format!("Authenticated E2E ping RTT: {rtt_ms} ms."),
                                                &settings,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    let parse_res = parse_ip_packet(&payload, &settings);

                    enum InboundTranslation {
                        None,
                        V4 {
                            src: Option<Ipv4Addr>,
                            dst: Option<Ipv4Addr>,
                        },
                        V6 {
                            src: Option<Ipv6Addr>,
                            dst: Option<Ipv6Addr>,
                        },
                    }

                    let validated_packet = {
                        let Ok(mut st) = state.write() else {
                            continue;
                        };
                        if st.is_peer_revoked(&peer_id) {
                            continue;
                        }
                        if st.router.peer(&peer_id).is_none() {
                            if !st.inbound_pairing_allowed {
                                continue;
                            }
                            if st.router.upsert_peer(peer_id, None, None).is_ok()
                                && let Ok(mut policy) = access_policy.write()
                            {
                                policy.paired_peers.insert(peer_id);
                            }
                        }
                        if let Some(p_mut) = st.router.peer_mut(&peer_id) {
                            p_mut.rx_messages = p_mut.rx_messages.saturating_add(1);
                            p_mut.rx_raw_bytes = p_mut.rx_raw_bytes.saturating_add(raw_len);
                            p_mut.last_rx_at = Some(now);
                            if let Some((seq, num)) = record_order {
                                p_mut.last_record_seq = Some(seq);
                                p_mut.last_record_num = Some(num);
                            }
                        }

                        match parse_res {
                            Err(err) => {
                                // Non-IP application payloads (e.g., browser WebRTC peer chat "hello")
                                // are safely dropped before the L3 tunnel without counting as L3 src_ip spoofing.
                                counters.non_ip_drops_total.fetch_add(1, Ordering::Relaxed);
                                debug!(
                                    "dropped non-IP application datagram ({} B, {err:?}) from peer {}",
                                    payload.len(),
                                    peer_id
                                );
                                if let Some(p_mut) = st.router.peer_mut(&peer_id) {
                                    let is_first = p_mut.non_ip_drops == 0;
                                    p_mut.non_ip_drops = p_mut.non_ip_drops.saturating_add(1);
                                    if is_first {
                                        let peer_fqdn = p_mut.fqdn(&settings);
                                        st.push_event(
                                            "route",
                                            "primary",
                                            format!("Ignored non-IP datagram ({peer_fqdn})"),
                                            format!(
                                                "Dropped {} B non-L3 application payload before tunnel (not an IP src_ip spoof).",
                                                payload.len()
                                            ),
                                            &settings,
                                        );
                                    }
                                }
                                None
                            }
                            Ok(parsed) => {
                                let cgnat_enabled = st.cgnat_ipv4_enabled;
                                let is_active_exit = st.router.is_authorized_active_exit(&peer_id);
                                let exit_server_enabled = st.router.exit_server();
                                let peer_exit_authorized =
                                    st.router.is_authorized_exit_client(&peer_id);
                                let local_canon_v6 = st.router.local().canonical_ipv6;
                                let local_canon_v4 =
                                    cgnat_enabled.then_some(st.router.local().canonical_ipv4);
                                let Some(peer) = st.router.peer(&peer_id) else {
                                    continue;
                                };
                                // Strictly validate anti-spoof against canonical wire addresses
                                // and reject overlay/split-DNS ranges on Exit Node traffic.
                                let peer_canon_v6 = peer.canonical_ipv6;
                                let peer_canon_v4 = peer.canonical_ipv4;
                                let peer_host_v6 = peer.overlay_ipv6;
                                let peer_host_v4 = peer.cgnat_ipv4;
                                let peer_v4 = cgnat_enabled.then_some(peer_canon_v4);
                                let plan = st.router.address_space();
                                let src_verdict = validate_inbound_source(
                                    &parsed,
                                    peer_canon_v6,
                                    peer_v4,
                                    is_active_exit,
                                    plan,
                                    &settings,
                                );
                                let dst_verdict = if src_verdict == AntiSpoofVerdict::Allow {
                                    validate_inbound_destination(
                                        &parsed,
                                        local_canon_v6,
                                        local_canon_v4,
                                        is_active_exit,
                                        exit_server_enabled,
                                        peer_exit_authorized,
                                        plan,
                                        &settings,
                                    )
                                } else {
                                    AntiSpoofVerdict::DropSpoofed
                                };
                                if src_verdict == AntiSpoofVerdict::DropSpoofed
                                    || dst_verdict == AntiSpoofVerdict::DropSpoofed
                                {
                                    let peer_fqdn = peer.fqdn(&settings);
                                    if let Some(p_mut) = st.router.peer_mut(&peer_id) {
                                        p_mut.spoof_drops = p_mut.spoof_drops.saturating_add(1);
                                    }
                                    let reason_detail = if src_verdict
                                        == AntiSpoofVerdict::DropSpoofed
                                    {
                                        format!(
                                            "Dropped unauthorized inbound src_ip={} from peer {}",
                                            parsed.src_ip, peer_fqdn
                                        )
                                    } else {
                                        format!(
                                            "Dropped unauthorized inbound dst_ip={} (src_ip={}) from peer {}",
                                            parsed.dst_ip, parsed.src_ip, peer_fqdn
                                        )
                                    };
                                    st.push_event(
                                        "security",
                                        "err",
                                        format!("L3 anti-spoof drop ({peer_fqdn})"),
                                        reason_detail,
                                        &settings,
                                    );
                                    counters.spoof_drops_total.fetch_add(1, Ordering::Relaxed);
                                    None
                                } else {
                                    let plan = st.router.address_space();
                                    let local = st.router.local();
                                    let translation = match parsed.version {
                                        IpVersion::V6 if !plan.is_canonical_ipv6() => {
                                            let new_src = (parsed.src_ip
                                                == IpAddr::V6(peer_canon_v6))
                                            .then_some(peer_host_v6);
                                            let new_dst = (parsed.dst_ip
                                                == IpAddr::V6(local.canonical_ipv6))
                                            .then_some(local.overlay_ipv6);
                                            InboundTranslation::V6 {
                                                src: new_src,
                                                dst: new_dst,
                                            }
                                        }
                                        IpVersion::V4 if !plan.is_canonical_ipv4() => {
                                            let new_src = (parsed.src_ip
                                                == IpAddr::V4(peer_canon_v4))
                                            .then_some(peer_host_v4);
                                            let new_dst = (parsed.dst_ip
                                                == IpAddr::V4(local.canonical_ipv4))
                                            .then_some(local.cgnat_ipv4);
                                            InboundTranslation::V4 {
                                                src: new_src,
                                                dst: new_dst,
                                            }
                                        }
                                        _ => InboundTranslation::None,
                                    };
                                    if let Some(p_mut) = st.router.peer_mut(&peer_id) {
                                        p_mut.rx_bytes =
                                            p_mut.rx_bytes.saturating_add(parsed.total_len as u64);
                                        p_mut.rx_packets = p_mut.rx_packets.saturating_add(1);
                                    }
                                    Some((parsed, translation))
                                }
                            }
                        }
                    };

                    let Some((parsed, translation)) = validated_packet else {
                        continue;
                    };

                    let mut trimmed = payload[..parsed.total_len].to_vec();
                    match translation {
                        InboundTranslation::None => {}
                        InboundTranslation::V4 { src, dst } => {
                            translate_ipv4_packet(&mut trimmed, &parsed, src, dst);
                        }
                        InboundTranslation::V6 { src, dst } => {
                            translate_ipv6_packet(&mut trimmed, &parsed, src, dst);
                        }
                    }
                    counters
                        .rx_bytes_total
                        .fetch_add(trimmed.len() as u64, Ordering::Relaxed);
                    counters.rx_packets_total.fetch_add(1, Ordering::Relaxed);
                    if rx_tx.try_send((trimmed, parsed.version.af_code())).is_err() {
                        counters
                            .rx_queue_drops_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                MeshEvent::PeerConnected { peer_id, transport } => {
                    if let Ok(mut st) = state.write() {
                        if st.is_peer_revoked(&peer_id) {
                            continue;
                        }
                        let was_known = st.router.peer(&peer_id).is_some();
                        if !was_known && !st.inbound_pairing_allowed {
                            continue;
                        }
                        let relay_only = st.relay_only;
                        if let Ok(entry) = st.router.upsert_peer(peer_id, None, None) {
                            if !was_known && let Ok(mut policy) = access_policy.write() {
                                policy.paired_peers.insert(peer_id);
                            }
                            entry.connected = true;
                            entry.reconnecting = false;
                            entry.relay_only = relay_only;
                            entry.transport = Some(transport.clone());
                            if entry.connected_since.is_none() {
                                entry.connected_since = Some(Instant::now());
                            }
                            entry.reconnects_total = entry.reconnects_total.saturating_add(1);
                            let fqdn = entry.fqdn(&settings);
                            let (tone, detail) = describe_transport(&fqdn, &transport);
                            st.push_event(
                                "route",
                                tone,
                                format!("{fqdn} connected"),
                                detail,
                                &settings,
                            );
                        }
                    }
                }
                MeshEvent::PeerMigrated { peer_id, transport } => {
                    if let Ok(mut st) = state.write() {
                        if st.is_peer_revoked(&peer_id) {
                            continue;
                        }
                        let was_known = st.router.peer(&peer_id).is_some();
                        if !was_known && !st.inbound_pairing_allowed {
                            continue;
                        }
                        if let Ok(entry) = st.router.upsert_peer(peer_id, None, None) {
                            if !was_known && let Ok(mut policy) = access_policy.write() {
                                policy.paired_peers.insert(peer_id);
                            }
                            let prev_transport = entry.transport.clone();
                            entry.connected = true;
                            entry.reconnecting = false;
                            entry.transport = Some(transport.clone());
                            if entry.connected_since.is_none() {
                                entry.connected_since = Some(Instant::now());
                            }
                            entry.migrations_total = entry.migrations_total.saturating_add(1);
                            let fqdn = entry.fqdn(&settings);
                            let (tone, title, detail) =
                                describe_migration(&fqdn, prev_transport.as_ref(), &transport);
                            st.push_event("route", tone, title, detail, &settings);
                        }
                    }
                }
                MeshEvent::PeerClosed { peer_id, reason } => {
                    if let Ok(mut st) = state.write()
                        && let Some(entry) = st.router.peer_mut(&peer_id)
                    {
                        let was_connected = entry.connected;
                        entry.connected = false;
                        entry.reconnecting = false;
                        entry.connected_since = None;
                        if was_connected && reason != 0 {
                            let fqdn = entry.fqdn(&settings);
                            if reason == CLOSE_REASON_SESSION_REPLACED {
                                st.push_event(
                                    "security",
                                    "warn",
                                    format!("{fqdn} session replaced"),
                                    format!(
                                        "Remote peer replaced this session from another endpoint (code={reason})."
                                    ),
                                    &settings,
                                );
                            } else {
                                st.push_event(
                                    "route",
                                    "warn",
                                    format!("{fqdn} offline"),
                                    format!("Stream namespace closed (code={reason})."),
                                    &settings,
                                );
                            }
                        }
                    }
                }
                MeshEvent::DuplicatePeerDetected {
                    peer_id,
                    active_endpoint,
                    conflicting_endpoint,
                } => {
                    counters
                        .duplicate_peer_detections
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut st) = state.write() {
                        let fqdn = st
                            .router
                            .peer(&peer_id)
                            .map(|p| p.fqdn(&settings))
                            .unwrap_or_else(|| {
                                format!(
                                    "{}.{}",
                                    crate::router::short_node_id(&peer_id, &settings),
                                    settings.dns().suffix()
                                )
                            });
                        st.push_event(
                            "security",
                            "warn",
                            format!("Duplicate identity rejected ({fqdn})"),
                            format!(
                                "Rejected conflicting M1 from {conflicting_endpoint}; live session remains active on {active_endpoint}."
                            ),
                            &settings,
                        );
                    }
                }
                MeshEvent::PeerWaitingAuth {
                    peer_id,
                    retry_after_ms,
                } => {
                    if let Ok(mut st) = state.write() {
                        let fqdn = st
                            .router
                            .peer(&peer_id)
                            .map(|p| p.fqdn(&settings))
                            .unwrap_or_else(|| {
                                format!(
                                    "{}.{}",
                                    crate::router::short_node_id(&peer_id, &settings),
                                    settings.dns().suffix()
                                )
                            });
                        st.push_event(
                            "security",
                            "warn",
                            format!("Waiting for authorization ({fqdn})"),
                            format!(
                                "Peer or relay deferred admission (WAITING_AUTH); next retry in {retry_after_ms} ms."
                            ),
                            &settings,
                        );
                    }
                }
            }
        }
    })
}

pub(crate) fn spawn_peer_event_task(
    state: Arc<RwLock<EngineState>>,
    access_policy: Arc<RwLock<AccessPolicy>>,
    settings: VpnSettings,
    handle: MeshHandle,
    mut peer_events: mpsc::Receiver<PeerEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ev) = peer_events.recv().await {
            match ev {
                PeerEvent::Active(status) => {
                    if let Ok(mut st) = state.write() {
                        if st.is_peer_revoked(&status.peer_id) {
                            continue;
                        }
                        let was_known = st.router.peer(&status.peer_id).is_some();
                        if !was_known && !st.inbound_pairing_allowed {
                            continue;
                        }
                        let relay_only = st.relay_only;
                        if let Ok(entry) = st.router.upsert_peer(status.peer_id, None, None) {
                            if !was_known && let Ok(mut policy) = access_policy.write() {
                                policy.paired_peers.insert(status.peer_id);
                            }
                            let was_connected = entry.connected;
                            let prev_transport = entry.transport.clone();
                            let prev_trace = entry.relay_trace;
                            let rekeyed = entry.apply_mesh_status(&status, relay_only, &settings);
                            let fqdn = entry.fqdn(&settings);
                            let role = if status.is_initiator {
                                "initiator"
                            } else {
                                "responder"
                            };
                            let mut pending_events: Vec<(
                                &'static str,
                                &'static str,
                                String,
                                String,
                            )> = Vec::new();
                            if rekeyed {
                                pending_events.push((
                                    "security",
                                    "ok",
                                    format!("PQ session rekey ({fqdn})"),
                                    format!(
                                        "ML-KEM-768 + ML-DSA-65 + SHA-384 · durable floor #{} ({role}).",
                                        status.floor
                                    ),
                                ));
                            }
                            if status.relay_trace != prev_trace
                                && let Some(ref trace) = status.relay_trace
                                && trace.links().len() > 0
                            {
                                pending_events.push((
                                    "route",
                                    "primary",
                                    format!("Relay hops updated ({fqdn})"),
                                    format_relay_trace_detail(trace, status.transport.as_ref()),
                                ));
                            }
                            // Detect confirmed TCP/443 trunk reconnect / token handover where
                            // relay address stayed the same on an already-connected peer.
                            if was_connected
                                && !rekeyed
                                && status.relay_trace == prev_trace
                                && let (
                                    Some(TransportKind::RelayedTcp {
                                        relay: prev_r,
                                        circuit_id: prev_cid,
                                    }),
                                    Some(TransportKind::RelayedTcp {
                                        relay: cur_r,
                                        circuit_id: cur_cid,
                                    }),
                                ) = (prev_transport.as_ref(), status.transport.as_ref())
                                && prev_r == cur_r
                            {
                                let detail = if prev_cid != cur_cid {
                                    format!(
                                        "TLS 1.3 TCP/443 circuit handover via {cur_r} (cid {} -> {}).",
                                        short_circuit_hex(prev_cid),
                                        short_circuit_hex(cur_cid)
                                    )
                                } else {
                                    format!(
                                        "Confirmed TLS 1.3 TCP/443 reconnect via {cur_r} (cid {}).",
                                        short_circuit_hex(cur_cid)
                                    )
                                };
                                pending_events.push((
                                    "route",
                                    "warn",
                                    format!("TCP/443 trunk renewed ({fqdn})"),
                                    detail,
                                ));
                            }
                            for (kind, tone, title, detail) in pending_events {
                                st.push_event(kind, tone, title, detail, &settings);
                            }
                        }
                    }
                }
                PeerEvent::Closed { peer_id, peer_code } => {
                    if let Ok(mut st) = state.write()
                        && let Some(entry) = st.router.peer_mut(&peer_id)
                    {
                        entry.connected = false;
                        entry.reconnecting = false;
                        entry.connected_since = None;
                        let fqdn = entry.fqdn(&settings);
                        let (kind, title, detail) = match peer_code {
                            Some(code) if code == CLOSE_REASON_SESSION_REPLACED => (
                                "security",
                                format!("Session replaced ({fqdn})"),
                                format!(
                                    "Peer sent authenticated RECORD_CLOSE (code={code}, SESSION_REPLACED)."
                                ),
                            ),
                            Some(code) => (
                                "route",
                                format!("Authenticated CLOSE ({fqdn})"),
                                format!("Peer sent authenticated RECORD_CLOSE (code={code})."),
                            ),
                            None => (
                                "route",
                                format!("Session closed ({fqdn})"),
                                "Peer stopped answering, hit hard session expiry, or closed locally."
                                    .to_string(),
                            ),
                        };
                        st.push_event(kind, "warn", title, detail, &settings);
                    }
                }
                PeerEvent::DuplicateDetected { .. } | PeerEvent::WaitingAuth { .. } => {
                    // Recorded with details via MeshEvent in spawn_mesh_event_task.
                }
            }
        }
        // Observer feed closed (e.g. lag overflow); resynchronize via all_statuses.
        let statuses = handle.all_statuses().await;
        if let Ok(mut st) = state.write() {
            let relay_only = st.relay_only;
            let mut newly_added = false;
            for status in &statuses {
                if st.is_peer_revoked(&status.peer_id) {
                    continue;
                }
                let was_known = st.router.peer(&status.peer_id).is_some();
                if !was_known && !st.inbound_pairing_allowed {
                    continue;
                }
                if let Ok(entry) = st.router.upsert_peer(status.peer_id, None, None) {
                    if !was_known {
                        newly_added = true;
                    }
                    entry.apply_mesh_status(status, relay_only, &settings);
                }
            }
            if newly_added && let Ok(mut policy) = access_policy.write() {
                policy.sync_from_state(&st);
            }
        }
    })
}

pub(crate) fn spawn_status_poll_task(
    state: Arc<RwLock<EngineState>>,
    access_policy: Arc<RwLock<AccessPolicy>>,
    settings: VpnSettings,
    handle: MeshHandle,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let interval_dur = settings.timers().status_poll_interval();
        let mut ticker = tokio::time::interval(interval_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_tick = Instant::now();

        loop {
            ticker.tick().await;
            let now = Instant::now();
            let dt = now.duration_since(last_tick).as_secs_f64();
            last_tick = now;

            let statuses = handle.all_statuses().await;
            if let Ok(mut st) = state.write() {
                let relay_only = st.relay_only;
                let mut rekey_notices: Vec<(String, u64)> = Vec::new();
                let mut newly_added = false;
                for status in &statuses {
                    if st.is_peer_revoked(&status.peer_id) {
                        continue;
                    }
                    let was_known = st.router.peer(&status.peer_id).is_some();
                    if !was_known && !st.inbound_pairing_allowed {
                        continue;
                    }
                    if let Ok(entry) = st.router.upsert_peer(status.peer_id, None, None) {
                        if !was_known {
                            newly_added = true;
                        }
                        if entry.apply_mesh_status(status, relay_only, &settings) {
                            rekey_notices.push((entry.fqdn(&settings), status.floor));
                        }
                    }
                }
                if newly_added && let Ok(mut policy) = access_policy.write() {
                    policy.sync_from_state(&st);
                }
                for (fqdn, floor) in rekey_notices {
                    st.push_event(
                        "security",
                        "ok",
                        format!("PQ session rekey ({fqdn})"),
                        format!("ML-KEM-768 + ML-DSA-65 + SHA-384 · durable floor #{floor}."),
                        &settings,
                    );
                }
                let mut sum_rx = 0.0;
                let mut sum_tx = 0.0;
                for peer in st.router.peers_mut() {
                    peer.sample_telemetry(dt, &settings);
                    sum_rx += peer.rx_mbps;
                    sum_tx += peer.tx_mbps;
                }
                st.total_rx_mbps = sum_rx;
                st.total_tx_mbps = sum_tx;
            }
        }
    })
}

pub(crate) fn spawn_relay_dns_task(
    state: Arc<RwLock<EngineState>>,
    counters: Arc<HotCounters>,
    notify: Arc<Notify>,
    settings: VpnSettings,
    handle: MeshHandle,
    listen_addr: SocketAddr,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let refresh_interval = settings.timers().dns_refresh_interval();
        loop {
            let newly_resolved =
                refresh_relays_once(&state, &counters, &settings, listen_addr).await;
            for (sock, is_tcp) in newly_resolved {
                if is_tcp || listener_reaches(listen_addr, sock) {
                    let _ = handle.add_relay(sock, is_tcp).await;
                }
            }
            if let Ok(mut st) = state.write() {
                st.next_dns_refresh_at = Some(Instant::now() + refresh_interval);
            }
            tokio::select! {
                _ = tokio::time::sleep(refresh_interval) => {}
                _ = notify.notified() => {}
            }
        }
    })
}
