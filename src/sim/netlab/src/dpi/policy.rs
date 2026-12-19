use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpBanMode {
    /// Drop all outbound TCP and UDP packets to the target subnet (inbound replies untouched).
    All,
    /// Drop only outbound TCP packets to the target subnet (UDP untouched).
    TcpOnly,
    /// Drop only new flows initiated after this policy took effect (existing flows continue).
    NewFlowsOnly,
}

#[derive(Debug, Clone)]
pub struct IpBanPolicy {
    pub target: (Ipv4Addr, u8),
    pub mode: IpBanMode,
}

#[derive(Debug, Clone)]
pub struct FlowBudgetPolicy {
    /// Drop both directions once server->client bytes exceed this limit (e.g. 16_384).
    pub max_reply_bytes: Option<u64>,
    /// Drop both directions once combined packets exceed this limit (e.g. 25 or 8).
    pub max_total_packets: Option<u64>,
    /// Apply to TCP flows.
    pub apply_tcp: bool,
    /// Apply to UDP flows.
    pub apply_udp: bool,
    /// Optional TLS/QUIC SNI hostnames exempt from this flow budget.
    pub exempt_sni: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UdpStarvationPolicy {
    /// Percentage (0..=100) of UDP packets dropped deterministically via LCG/hash.
    pub drop_pct: u8,
    /// Allow UDP port 53 (DNS) through unfiltered.
    pub allow_port_53: bool,
}

#[derive(Debug, Clone)]
pub struct UdpPenaltyPolicy {
    /// Duration for which any UDP packet to a target IP blocks ALL protocols
    /// (UDP and TCP) between that (client_ip, target_ip) pair.
    pub timeout: Duration,
    /// Refresh the penalty timer whenever another packet arrives while blocked.
    pub sliding: bool,
}

#[derive(Debug, Clone)]
pub struct OpenerFilterPolicy {
    pub drop_udp_hello: bool,
    pub drop_direct_probe: bool,
    pub drop_tcp_hello: bool,
    /// Only inspect flows initiated from the local (non-target) side.
    pub outbound_only: bool,
    /// Optional sliding flow-kill duration once an opener matches.
    pub sliding_timeout: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct NonTls443Policy {
    /// TCP destination port to enforce real TLS ClientHello on (typically 443).
    pub port: u16,
    /// Optional lowercase SNI hostnames to block even when TLS is valid.
    pub blocked_sni: Vec<String>,
    /// Inject bidirectional TCP RSTs instead of silent drop when blocking.
    pub reset_on_block: bool,
}

#[derive(Debug, Clone)]
pub struct QuicOnly443Policy {
    /// UDP destination port requiring AEAD-verified RFC 9001 QUIC v1 Initial (typically 443).
    pub port: u16,
    /// Non-QUIC packets allowed before the flow is killed (e.g. 3).
    pub grace_packets: u64,
    /// Optional lowercase SNI hostnames to block after decrypting QUIC Initial CRYPTO frames.
    pub blocked_sni: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TcpAcceptThenDropPolicy {
    /// TCP destination port where SYN/SYN-ACK succeed and the first client payload is silently dropped.
    pub port: u16,
}

/// Composable border DPI policy evaluated by [`crate::dpi::DpiEngine`].
#[derive(Debug, Clone, Default)]
pub struct DpiPolicy {
    /// Subnet considered remote/filtered (packets with neither endpoint in this subnet pass).
    pub target_net: Option<(Ipv4Addr, u8)>,
    pub ip_ban: Option<IpBanPolicy>,
    pub flow_budget: Option<FlowBudgetPolicy>,
    pub tcp_accept_then_drop: Option<TcpAcceptThenDropPolicy>,
    pub udp_starvation: Option<UdpStarvationPolicy>,
    pub udp_penalty: Option<UdpPenaltyPolicy>,
    pub opener_filter: Option<OpenerFilterPolicy>,
    pub non_tls_443: Option<NonTls443Policy>,
    pub quic_only_443: Option<QuicOnly443Policy>,
}

impl DpiPolicy {
    pub fn for_subnet(net: Ipv4Addr, prefix: u8) -> Self {
        Self {
            target_net: Some((net, prefix)),
            ..Default::default()
        }
    }

    pub fn for_host(ip: Ipv4Addr) -> Self {
        Self::for_subnet(ip, 32)
    }

    pub fn with_ip_ban(mut self, target: (Ipv4Addr, u8), mode: IpBanMode) -> Self {
        self.ip_ban = Some(IpBanPolicy { target, mode });
        self
    }

    pub fn with_flow_budget(mut self, budget: FlowBudgetPolicy) -> Self {
        self.flow_budget = Some(budget);
        self
    }

    pub fn with_tcp_accept_then_drop(mut self, port: u16) -> Self {
        self.tcp_accept_then_drop = Some(TcpAcceptThenDropPolicy { port });
        self
    }

    pub fn with_udp_starvation(mut self, drop_pct: u8, allow_port_53: bool) -> Self {
        self.udp_starvation = Some(UdpStarvationPolicy {
            drop_pct,
            allow_port_53,
        });
        self
    }

    pub fn with_udp_penalty(mut self, timeout: Duration, sliding: bool) -> Self {
        self.udp_penalty = Some(UdpPenaltyPolicy { timeout, sliding });
        self
    }

    pub fn with_opener_filter(mut self, filter: OpenerFilterPolicy) -> Self {
        self.opener_filter = Some(filter);
        self
    }

    pub fn with_non_tls_443(mut self, blocked_sni: Vec<String>, reset_on_block: bool) -> Self {
        self.non_tls_443 = Some(NonTls443Policy {
            port: 443,
            blocked_sni: blocked_sni
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            reset_on_block,
        });
        self
    }

    pub fn with_quic_only_443(mut self, grace_packets: u64, blocked_sni: Vec<String>) -> Self {
        self.quic_only_443 = Some(QuicOnly443Policy {
            port: 443,
            grace_packets,
            blocked_sni: blocked_sni
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
        });
        self
    }
}

pub fn ip_in_subnet(ip: Ipv4Addr, (net, prefix): (Ipv4Addr, u8)) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}
