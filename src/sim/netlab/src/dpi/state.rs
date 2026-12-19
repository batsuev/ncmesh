use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::dpi::packet::{
    L4Proto, ParsedPacket, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, build_tcp_rst, parse_ipv4,
};
use crate::dpi::policy::{DpiPolicy, IpBanMode, ip_in_subnet};
use crate::dpi::quic::{QuicInitialResult, decrypt_quic_v1_initial};
use crate::dpi::signatures::{MeshOpener, classify_tcp_opener, classify_udp_opener};
use crate::dpi::tls::{TlsParseStatus, parse_tls_client_hello};
use crate::settings::{
    DPI_FLOW_IDLE_TTL, DPI_MAX_FLOWS, DPI_MAX_PENALTIES, DPI_TCP_REASSEMBLY_CAP,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Accept,
    Drop,
    /// Drop the packet and inject these raw IPv4 TCP RST packets (typically both directions).
    DropAndReset(Vec<[u8; 40]>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: L4Proto,
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerdictState {
    Undecided,
    Allowed,
    Blocked {
        until: Option<Instant>,
        sliding: Option<Duration>,
        reset: bool,
    },
}

/// Bounded TCP stream reassembler for the first `DPI_TCP_REASSEMBLY_CAP` client bytes.
#[derive(Debug, Default)]
struct TcpStreamBuf {
    base_seq: Option<u32>,
    contiguous: Vec<u8>,
    pending: BTreeMap<usize, Vec<u8>>,
}

impl TcpStreamBuf {
    fn note_syn(&mut self, seq: u32) {
        self.base_seq = Some(seq.wrapping_add(1));
    }

    fn push(&mut self, seq: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let base = *self.base_seq.get_or_insert(seq);
        let rel = seq.wrapping_sub(base) as usize;
        if rel >= DPI_TCP_REASSEMBLY_CAP {
            return;
        }
        let take = data.len().min(DPI_TCP_REASSEMBLY_CAP - rel);
        let slice = &data[..take];
        if rel <= self.contiguous.len() {
            let end = rel + slice.len();
            if end > self.contiguous.len() {
                let new_start = self.contiguous.len() - rel;
                self.contiguous.extend_from_slice(&slice[new_start..]);
            }
            self.drain_pending();
        } else {
            self.pending
                .entry(rel)
                .and_modify(|existing| {
                    if slice.len() > existing.len() {
                        *existing = slice.to_vec();
                    }
                })
                .or_insert_with(|| slice.to_vec());
        }
    }

    fn drain_pending(&mut self) {
        while let Some((&off, _)) = self.pending.first_key_value() {
            if off > self.contiguous.len() {
                break;
            }
            let chunk = self.pending.remove(&off).unwrap();
            let end = off + chunk.len();
            if end > self.contiguous.len() {
                let new_start = self.contiguous.len() - off;
                self.contiguous.extend_from_slice(&chunk[new_start..]);
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.contiguous
    }
}

#[derive(Debug)]
struct FlowState {
    created_epoch: u64,
    last_seen: Instant,
    origin_local: bool,
    verdict: VerdictState,
    orig_packets: u64,
    reply_packets: u64,
    orig_bytes: u64,
    reply_bytes: u64,
    from_target_bytes: u64,
    sni: Option<String>,
    tls_checked: bool,
    quic_checked: bool,
    quic_valid: bool,
    tcp_buf: TcpStreamBuf,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DpiStats {
    pub packets_seen: u64,
    pub packets_accepted: u64,
    pub packets_dropped: u64,
    pub packets_reset: u64,
    pub tls_valid: u64,
    pub tls_rejected: u64,
    pub quic_valid: u64,
    pub quic_rejected: u64,
    pub sni_blocked: u64,
    pub budget_blocked: u64,
    pub penalty_triggered: u64,
    pub opener_blocked: u64,
}

/// Pure-Rust stateful + cryptographic border DPI engine.
pub struct DpiEngine {
    policy: DpiPolicy,
    policy_epoch: u64,
    flows: HashMap<FlowKey, FlowState>,
    penalties: HashMap<(Ipv4Addr, Ipv4Addr), Instant>,
    rng_state: u64,
    stats: DpiStats,
}

impl DpiEngine {
    pub fn new(policy: DpiPolicy) -> Self {
        Self {
            policy,
            policy_epoch: 1,
            flows: HashMap::new(),
            penalties: HashMap::new(),
            rng_state: 0x9e37_79b9_7f4a_7c15,
            stats: DpiStats::default(),
        }
    }

    /// Atomically replaces the active policy without losing tracked flows, so
    /// mid-session ban onset, fail-open, and `NewFlowsOnly` bans work accurately.
    pub fn set_policy(&mut self, policy: DpiPolicy) {
        self.policy = policy;
        self.policy_epoch = self.policy_epoch.saturating_add(1);
        for flow in self.flows.values_mut() {
            flow.verdict = VerdictState::Undecided;
        }
        self.penalties.clear();
    }

    pub fn stats(&self) -> DpiStats {
        self.stats
    }

    fn next_pct(&mut self) -> u8 {
        // Deterministic xorshift64* for reproducible packet-drop tests.
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        ((x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8) % 100
    }

    fn in_target_scope(&self, pkt: &ParsedPacket<'_>) -> bool {
        match self.policy.target_net {
            Some(net) => ip_in_subnet(pkt.src, net) || ip_in_subnet(pkt.dst, net),
            None => true,
        }
    }

    fn is_outbound_to_target(&self, pkt: &ParsedPacket<'_>) -> bool {
        match self.policy.target_net {
            Some(net) => !ip_in_subnet(pkt.src, net) && ip_in_subnet(pkt.dst, net),
            None => true,
        }
    }

    fn evict_if_full(&mut self, now: Instant) {
        if self.flows.len() < DPI_MAX_FLOWS {
            return;
        }
        self.flows
            .retain(|_, f| now.saturating_duration_since(f.last_seen) < DPI_FLOW_IDLE_TTL);
        if self.flows.len() >= DPI_MAX_FLOWS
            && let Some(oldest) = self
                .flows
                .iter()
                .min_by_key(|(_, f)| f.last_seen)
                .map(|(k, _)| *k)
        {
            self.flows.remove(&oldest);
        }
    }

    fn evict_penalties_if_full(&mut self, now: Instant) {
        if self.penalties.len() < DPI_MAX_PENALTIES {
            return;
        }
        self.penalties.retain(|_, &mut exp| exp > now);
        if self.penalties.len() >= DPI_MAX_PENALTIES
            && let Some(oldest) = self
                .penalties
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| *k)
        {
            self.penalties.remove(&oldest);
        }
    }

    fn lookup_or_create_flow(
        &mut self,
        pkt: &ParsedPacket<'_>,
        now: Instant,
    ) -> (FlowKey, Direction) {
        let forward = FlowKey {
            proto: pkt.proto,
            client_ip: pkt.src,
            client_port: pkt.src_port,
            server_ip: pkt.dst,
            server_port: pkt.dst_port,
        };
        if self.flows.contains_key(&forward) {
            return (forward, Direction::ClientToServer);
        }
        let reverse = FlowKey {
            proto: pkt.proto,
            client_ip: pkt.dst,
            client_port: pkt.dst_port,
            server_ip: pkt.src,
            server_port: pkt.src_port,
        };
        if self.flows.contains_key(&reverse) {
            return (reverse, Direction::ServerToClient);
        }
        self.evict_if_full(now);
        let origin_local = self.is_outbound_to_target(pkt);
        self.flows.insert(
            forward,
            FlowState {
                created_epoch: self.policy_epoch,
                last_seen: now,
                origin_local,
                verdict: VerdictState::Undecided,
                orig_packets: 0,
                reply_packets: 0,
                orig_bytes: 0,
                reply_bytes: 0,
                from_target_bytes: 0,
                sni: None,
                tls_checked: false,
                quic_checked: false,
                quic_valid: false,
                tcp_buf: TcpStreamBuf::default(),
            },
        );
        (forward, Direction::ClientToServer)
    }

    fn make_reset(pkt: &ParsedPacket<'_>) -> Action {
        if pkt.proto != L4Proto::Tcp {
            return Action::Drop;
        }
        let mut rsts = Vec::with_capacity(2);
        // Reset toward client (pretending to be server)
        rsts.push(build_tcp_rst(
            pkt.dst,
            pkt.dst_port,
            pkt.src,
            pkt.src_port,
            pkt.tcp_ack,
        ));
        // Reset toward server (pretending to be client)
        let next_seq = pkt.tcp_seq.wrapping_add(pkt.payload.len() as u32);
        rsts.push(build_tcp_rst(
            pkt.src,
            pkt.src_port,
            pkt.dst,
            pkt.dst_port,
            next_seq,
        ));
        Action::DropAndReset(rsts)
    }

    fn finish(&mut self, action: Action) -> Action {
        match &action {
            Action::Accept => self.stats.packets_accepted += 1,
            Action::Drop => self.stats.packets_dropped += 1,
            Action::DropAndReset(_) => {
                self.stats.packets_dropped += 1;
                self.stats.packets_reset += 1;
            }
        }
        action
    }

    /// Inspects a raw IPv4 packet and returns the DPI verdict.
    pub fn inspect(&mut self, now: Instant, raw_ip: &[u8]) -> Action {
        let Some(pkt) = parse_ipv4(raw_ip) else {
            return Action::Accept;
        };
        if !self.in_target_scope(&pkt) {
            return Action::Accept;
        }
        self.stats.packets_seen += 1;

        // 1. Address-pair UDP penalty (applies across all protocols, UDP + TCP).
        if let Some(penalty) = self.policy.udp_penalty.clone() {
            let outbound = self.is_outbound_to_target(&pkt);
            let pair = if outbound {
                (pkt.src, pkt.dst)
            } else {
                (pkt.dst, pkt.src)
            };
            if let Some(exp) = self.penalties.get_mut(&pair) {
                if *exp > now {
                    if penalty.sliding && outbound && pkt.proto == L4Proto::Udp {
                        *exp = now + penalty.timeout;
                    }
                    return self.finish(Action::Drop);
                }
                self.penalties.remove(&pair);
            }
            if outbound && pkt.proto == L4Proto::Udp {
                self.evict_penalties_if_full(now);
                self.penalties.insert(pair, now + penalty.timeout);
                self.stats.penalty_triggered += 1;
                return self.finish(Action::Drop);
            }
        }

        // 2. UDP starvation (random drop on outbound+inbound UDP except optional port 53).
        if let Some(starv) = self.policy.udp_starvation.clone()
            && pkt.proto == L4Proto::Udp
            && !(starv.allow_port_53 && (pkt.dst_port == 53 || pkt.src_port == 53))
            && self.next_pct() < starv.drop_pct
        {
            return self.finish(Action::Drop);
        }

        // 3. Track flow state and counters.
        let (key, dir) = self.lookup_or_create_flow(&pkt, now);
        let policy_epoch = self.policy_epoch;

        // 4. Directional IP ban.
        if let Some(ban) = self.policy.ip_ban.clone()
            && ip_in_subnet(pkt.dst, ban.target)
            && !ip_in_subnet(pkt.src, ban.target)
        {
            let created_epoch = self.flows[&key].created_epoch;
            let drop_it = match ban.mode {
                IpBanMode::All => true,
                IpBanMode::TcpOnly => pkt.proto == L4Proto::Tcp,
                IpBanMode::NewFlowsOnly => {
                    created_epoch >= policy_epoch
                        || (pkt.proto == L4Proto::Tcp
                            && (pkt.tcp_flags & TCP_SYN) != 0
                            && (pkt.tcp_flags & TCP_ACK) == 0)
                }
            };
            if drop_it {
                return self.finish(Action::Drop);
            }
        }

        // Update flow timestamps, counters, and TCP reassembly buffer.
        let from_target = self
            .policy
            .target_net
            .is_some_and(|net| ip_in_subnet(pkt.src, net) && !ip_in_subnet(pkt.dst, net));
        let flow = self.flows.get_mut(&key).expect("flow inserted");
        flow.last_seen = now;
        if from_target {
            flow.from_target_bytes += pkt.ip_len as u64;
        }
        match dir {
            Direction::ClientToServer => {
                flow.orig_packets += 1;
                flow.orig_bytes += pkt.ip_len as u64;
                if pkt.proto == L4Proto::Tcp {
                    if (pkt.tcp_flags & TCP_SYN) != 0 && (pkt.tcp_flags & TCP_ACK) == 0 {
                        flow.tcp_buf.note_syn(pkt.tcp_seq);
                    } else if (pkt.tcp_flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0 {
                        flow.tcp_buf.push(pkt.tcp_seq, pkt.payload);
                    }
                }
            }
            Direction::ServerToClient => {
                flow.reply_packets += 1;
                flow.reply_bytes += pkt.ip_len as u64;
            }
        }

        // Check existing flow verdict (handling sliding block expiry).
        if let VerdictState::Blocked {
            until,
            sliding,
            reset,
        } = flow.verdict
        {
            let expired = until.is_some_and(|u| now >= u);
            if !expired {
                if let Some(dur) = sliding
                    && dir == Direction::ClientToServer
                {
                    flow.verdict = VerdictState::Blocked {
                        until: Some(now + dur),
                        sliding: Some(dur),
                        reset,
                    };
                }
                let action = if reset {
                    Self::make_reset(&pkt)
                } else {
                    Action::Drop
                };
                return self.finish(action);
            }
            flow.verdict = VerdictState::Undecided;
        }

        // 5. TCP accept-then-drop: SYN/SYN-ACK pass, first client data drops silently.
        // Match by destination port rather than flow direction so mid-session installs
        // work even if the first observed packet on an existing TCP stream is server->client.
        if let Some(w2) = self.policy.tcp_accept_then_drop.clone()
            && pkt.proto == L4Proto::Tcp
            && pkt.dst_port == w2.port
            && (pkt.tcp_flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0
            && !pkt.payload.is_empty()
        {
            flow.verdict = VerdictState::Blocked {
                until: None,
                sliding: None,
                reset: false,
            };
            return self.finish(Action::Drop);
        }

        // 6. Real TLS ClientHello inspection on TCP (for NonTls443 and/or SNI-exempt budgets).
        let need_tls = self
            .policy
            .non_tls_443
            .as_ref()
            .is_some_and(|p| pkt.proto == L4Proto::Tcp && key.server_port == p.port)
            || self
                .policy
                .flow_budget
                .as_ref()
                .is_some_and(|b| b.apply_tcp && !b.exempt_sni.is_empty());
        if need_tls
            && pkt.proto == L4Proto::Tcp
            && dir == Direction::ClientToServer
            && !flow.tls_checked
            && !flow.tcp_buf.bytes().is_empty()
        {
            match parse_tls_client_hello(flow.tcp_buf.bytes()) {
                TlsParseStatus::NeedMore => {
                    if flow.tcp_buf.bytes().len() >= DPI_TCP_REASSEMBLY_CAP {
                        flow.tls_checked = true;
                        self.stats.tls_rejected += 1;
                        if let Some(non_tls) = self.policy.non_tls_443.clone()
                            && key.server_port == non_tls.port
                        {
                            flow.verdict = VerdictState::Blocked {
                                until: None,
                                sliding: None,
                                reset: non_tls.reset_on_block,
                            };
                            let action = if non_tls.reset_on_block {
                                Self::make_reset(&pkt)
                            } else {
                                Action::Drop
                            };
                            return self.finish(action);
                        }
                    }
                }
                TlsParseStatus::Valid(ch) => {
                    flow.tls_checked = true;
                    flow.sni = ch.sni;
                    self.stats.tls_valid += 1;
                    if let Some(non_tls) = self.policy.non_tls_443.clone()
                        && key.server_port == non_tls.port
                    {
                        let sni_blocked = flow
                            .sni
                            .as_ref()
                            .is_some_and(|s| non_tls.blocked_sni.iter().any(|b| b == s));
                        if sni_blocked {
                            self.stats.sni_blocked += 1;
                            flow.verdict = VerdictState::Blocked {
                                until: None,
                                sliding: None,
                                reset: non_tls.reset_on_block,
                            };
                            let action = if non_tls.reset_on_block {
                                Self::make_reset(&pkt)
                            } else {
                                Action::Drop
                            };
                            return self.finish(action);
                        }
                        flow.verdict = VerdictState::Allowed;
                    }
                }
                TlsParseStatus::NotTls => {
                    flow.tls_checked = true;
                    self.stats.tls_rejected += 1;
                    if let Some(non_tls) = self.policy.non_tls_443.clone()
                        && key.server_port == non_tls.port
                    {
                        flow.verdict = VerdictState::Blocked {
                            until: None,
                            sliding: None,
                            reset: non_tls.reset_on_block,
                        };
                        let action = if non_tls.reset_on_block {
                            Self::make_reset(&pkt)
                        } else {
                            Action::Drop
                        };
                        return self.finish(action);
                    }
                }
            }
        }

        // 7. Real RFC 9001 QUIC v1 Initial decryption on UDP 443.
        if let Some(quic_pol) = self.policy.quic_only_443.clone()
            && pkt.proto == L4Proto::Udp
            && key.server_port == quic_pol.port
        {
            if dir == Direction::ClientToServer && !flow.quic_checked {
                flow.quic_checked = true;
                match decrypt_quic_v1_initial(pkt.payload) {
                    QuicInitialResult::Valid(init) => {
                        self.stats.quic_valid += 1;
                        flow.sni = init.client_hello.sni;
                        let sni_blocked = flow
                            .sni
                            .as_ref()
                            .is_some_and(|s| quic_pol.blocked_sni.iter().any(|b| b == s));
                        if sni_blocked {
                            self.stats.sni_blocked += 1;
                            flow.verdict = VerdictState::Blocked {
                                until: None,
                                sliding: None,
                                reset: false,
                            };
                            return self.finish(Action::Drop);
                        }
                        flow.quic_valid = true;
                        flow.verdict = VerdictState::Allowed;
                    }
                    QuicInitialResult::NotQuic => {
                        self.stats.quic_rejected += 1;
                        flow.quic_valid = false;
                    }
                }
            }
            if !flow.quic_valid
                && dir == Direction::ClientToServer
                && flow.orig_packets > quic_pol.grace_packets
            {
                flow.verdict = VerdictState::Blocked {
                    until: None,
                    sliding: None,
                    reset: false,
                };
                return self.finish(Action::Drop);
            }
        }

        // 8. Protocol opener signatures (Probe / EnrollProbe / Hello / TCP Hello).
        if let Some(sig) = self.policy.opener_filter.clone()
            && (!sig.outbound_only || (flow.origin_local && dir == Direction::ClientToServer))
        {
            let matched = match pkt.proto {
                L4Proto::Udp => match classify_udp_opener(pkt.payload) {
                    Some(MeshOpener::RelayHello) => sig.drop_udp_hello,
                    Some(MeshOpener::DirectProbe | MeshOpener::EnrollProbe) => {
                        sig.drop_direct_probe
                    }
                    _ => false,
                },
                L4Proto::Tcp => {
                    dir == Direction::ClientToServer
                        && sig.drop_tcp_hello
                        && matches!(
                            classify_tcp_opener(flow.tcp_buf.bytes()),
                            Some(MeshOpener::TcpRelayHello)
                        )
                }
            };
            if matched {
                self.stats.opener_blocked += 1;
                flow.verdict = VerdictState::Blocked {
                    until: sig.sliding_timeout.map(|d| now + d),
                    sliding: sig.sliding_timeout,
                    reset: false,
                };
                return self.finish(Action::Drop);
            }
        }

        // 9. Per-flow byte/packet budget (with optional SNI exemption).
        if let Some(budget) = self.policy.flow_budget.clone() {
            let applies = match pkt.proto {
                L4Proto::Tcp => budget.apply_tcp,
                L4Proto::Udp => budget.apply_udp,
            };
            let exempt = flow
                .sni
                .as_ref()
                .is_some_and(|s| budget.exempt_sni.iter().any(|e| e == s));
            if applies && !exempt {
                let server_bytes = if self.policy.target_net.is_some() {
                    flow.from_target_bytes
                } else {
                    flow.reply_bytes
                };
                let over_bytes = budget
                    .max_reply_bytes
                    .is_some_and(|limit| server_bytes > limit);
                let over_pkts = budget
                    .max_total_packets
                    .is_some_and(|limit| flow.orig_packets + flow.reply_packets > limit);
                if over_bytes || over_pkts {
                    self.stats.budget_blocked += 1;
                    flow.verdict = VerdictState::Blocked {
                        until: None,
                        sliding: None,
                        reset: false,
                    };
                    return self.finish(Action::Drop);
                }
            }
        }

        self.finish(Action::Accept)
    }
}
