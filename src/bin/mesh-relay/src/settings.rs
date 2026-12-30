//! Resource and retry policies for relay sockets and federation.
use std::time::Duration;

pub(crate) const fn socket_retry_delay() -> Duration {
    Duration::from_millis(100)
}

pub(crate) const fn command_queue() -> usize {
    64
}

pub(crate) struct Federation;

impl Federation {
    // At 100 ms per tick, 8192 records refresh within 25.6 s of a 35 s lifetime.
    pub(crate) const fn presence_batch() -> usize {
        32
    }
    pub(crate) const fn bind_reserve() -> usize {
        4
    }
    pub(crate) const fn query_batch() -> usize {
        4
    }
    pub(crate) const fn queries_per_neighbor() -> usize {
        Self::query_batch() / 2
    }
    pub(crate) const fn outbox_capacity() -> usize {
        2048
    }
    pub(crate) const fn bulk_limit() -> usize {
        Self::outbox_capacity() - 64
    }
    pub(crate) const fn replay_width() -> u64 {
        256
    }
    pub(crate) const fn target_cooldown_ms() -> u64 {
        60_000
    }
    pub(crate) const fn max_failed_dials() -> u8 {
        8
    }
    pub(crate) const fn max_cooldowns(target_limit: usize) -> usize {
        target_limit * 16
    }
    pub(crate) const fn per_neighbor_share(limit: usize) -> usize {
        limit / 4
    }
    pub(crate) const fn pending_per_source() -> usize {
        4
    }
    // At 24 verified handshakes per second from strangers and 24 from known
    // addresses, the oldest entry survives over 5 s.
    pub(crate) const fn pending_neighbors() -> usize {
        256
    }
    pub(crate) const fn auth_per_source() -> usize {
        4
    }
    pub(crate) const fn pongs_per_neighbor() -> usize {
        8
    }
    pub(crate) const fn queries_per_second() -> usize {
        32
    }
    pub(crate) const fn ping_interval_ms() -> u64 {
        2_000
    }
    pub(crate) const fn neighbor_timeout_ms(tcp: bool) -> u64 {
        // TCP needs a fresh connection after losing the route. UDP can
        // resume on the same socket, so retain its longer grace period.
        if tcp {
            3 * Self::ping_interval_ms()
        } else {
            18_000
        }
    }

    pub(crate) const fn tick_interval() -> Duration {
        Duration::from_millis(100)
    }

    pub(crate) const fn pending_bind_lookup_timeout_ms() -> u64 {
        90
    }

    pub(crate) const fn max_pending_bind_lookups() -> usize {
        128
    }

    pub(crate) const fn cookie_bucket_ms() -> u64 {
        15_000
    }

    pub(crate) const fn handshake_ttl_ms() -> u64 {
        10_000
    }

    pub(crate) const fn lsa_ttl_ms() -> u64 {
        45_000
    }

    pub(crate) const fn presence_ttl_ms() -> u64 {
        35_000
    }

    pub(crate) const fn bridge_ttl_ms() -> u64 {
        45_000
    }

    pub(crate) const fn reassembly_ttl_ms() -> u64 {
        10_000
    }

    pub(crate) const fn gossip_interval_ms() -> u64 {
        5_000
    }

    pub(crate) const fn lsa_refresh_interval_ms() -> u64 {
        12_000
    }

    pub(crate) const fn dial_retry_interval_ms() -> u64 {
        1_500
    }

    pub(crate) const fn presence_republish_ms() -> u64 {
        8_000
    }

    pub(crate) const fn max_pending_handshakes() -> usize {
        24
    }

    pub(crate) const fn max_auto_gossip_peers() -> usize {
        20
    }

    pub(crate) const fn max_graph_relays() -> usize {
        128
    }

    pub(crate) const fn max_reassemblies() -> usize {
        128
    }

    pub(crate) const fn max_presence_records() -> usize {
        8192
    }

    pub(crate) const fn max_bridges() -> usize {
        8192
    }

    pub(crate) const fn hrw_replicas() -> usize {
        3
    }

    pub(crate) const fn max_directory_hops() -> u8 {
        (Self::max_graph_relays() - 1) as u8
    }

    /// Maximum inter-relay hops (<= 3 inter-relay hops == <= 4 relays total).
    pub(crate) const fn max_trunk_hops() -> u8 {
        3
    }

    /// Maximum queued duplicate-identity diagnostic events before flush.
    pub(crate) const fn max_duplicate_events() -> usize {
        64
    }
}

/// Open volunteer edge-relay admission, probation, and directory policies.
pub(crate) struct Volunteer;

impl Volunteer {
    /// Maximum concurrent authenticated volunteer edge relays per Core relay.
    /// Isolated from `Federation::max_graph_relays()` so volunteers never evict
    /// Core relays or bloat the global LSA graph.
    pub(crate) const fn max_volunteers() -> usize {
        512
    }

    /// Valid authenticated ping/pong rounds required before a volunteer
    /// graduates from `Probation` to `Verified`.
    pub(crate) const fn probation_pongs() -> u32 {
        3
    }

    /// Maximum smoothed probe loss (in basis points, `0..=10_000`) for a
    /// volunteer to be considered `Verified` (`500` = 5.0%).
    pub(crate) const fn max_loss_bp() -> u32 {
        500
    }

    /// Maximum smoothed RTT in milliseconds for a volunteer to be `Verified`.
    pub(crate) const fn max_rtt_ms() -> u32 {
        1_500
    }

    /// Maximum verified volunteers returned in a single directory query.
    pub(crate) const fn max_directory_results() -> usize {
        32
    }

    /// Maximum cached `SignedPresence` records attributable to one volunteer,
    /// preventing a single untrusted volunteer from filling the global table.
    pub(crate) const fn max_presence_per_volunteer() -> usize {
        128
    }

    /// Global ceiling on cached `SignedPresence` records across ALL volunteers
    /// combined (25% of `Federation::max_presence_records()`), preventing colluding
    /// volunteers from starving Core relay presence records.
    pub(crate) const fn max_total_volunteer_presence() -> usize {
        Federation::max_presence_records() / 4
    }

    /// Maximum volunteer `SignedPresence` records retained per target client ID
    /// (never allowed to evict a Core relay presence record).
    pub(crate) const fn max_volunteer_presence_per_client() -> usize {
        2
    }

    /// Interval between Core-to-Core verified volunteer catalog sync frames.
    pub(crate) const fn catalog_sync_interval_ms() -> u64 {
        15_000
    }

    /// Lifetime of verified volunteer entries learned from another Core relay.
    pub(crate) const fn remote_catalog_ttl_ms() -> u64 {
        60_000
    }

    /// Maximum UDP or TCP volunteer addresses accepted from a single Core neighbor.
    pub(crate) const fn max_remote_volunteers_per_core() -> usize {
        24
    }

    /// Minimum interval between `RelaysReply` responses for one bound client circuit.
    pub(crate) const fn client_directory_interval_ms() -> u64 {
        2_000
    }

    /// Maximum UDP or TCP endpoints returned in a single `RelaysReply` packet
    /// (matches Gremlin's 24-span repeated field bound).
    pub(crate) const fn max_reply_entries() -> usize {
        24
    }

    /// Maximum direct non-LSA upstream Core relays queried or published to by a
    /// community/volunteer leaf relay per lookup or presence update.
    pub(crate) const fn max_upstream_fanout() -> usize {
        Federation::max_graph_relays()
    }

    /// Interval between active end-to-end forwarding canary probes per volunteer.
    pub(crate) const fn canary_interval_ms() -> u64 {
        60_000
    }

    /// Retry interval after a failed forwarding canary probe.
    pub(crate) const fn canary_retry_ms() -> u64 {
        10_000
    }

    /// Maximum age of a passing forwarding canary before re-verification is required.
    pub(crate) const fn canary_ttl_ms() -> u64 {
        180_000
    }

    /// End-to-end timeout for a single volunteer forwarding canary probe.
    pub(crate) const fn canary_timeout() -> Duration {
        Duration::from_secs(3)
    }

    /// Maximum concurrent background canary tasks per Core relay.
    pub(crate) const fn max_concurrent_canaries() -> usize {
        8
    }

    /// Maximum distinct `A`/`AAAA` records accepted when verifying a volunteer's
    /// advertised `wss://` hostname (caps multi-DNS canary fan-out).
    pub(crate) const fn max_wss_dns_addrs() -> usize {
        8
    }
}

/// Open-relay default FORWARD rate limits (`0` = unlimited).
pub struct RateLimits;

impl RateLimits {
    /// Default per-circuit FORWARD bandwidth limit in Mbps.
    pub const fn default_circuit_mbps() -> u32 {
        64
    }

    /// Default total FORWARD bandwidth limit across all circuits in Mbps.
    pub const fn default_total_mbps() -> u32 {
        500
    }

    /// Default packet-rate multiplier (pps per Mbps) when `--max-*-pps` is omitted.
    /// At 936 B stream payload (~1,120 B wire), 1 Mbps is ~133.5 full-size packets/s;
    /// 160 pps/Mbps adds ~20% headroom for ACKs and control/small packets.
    pub const fn pps_per_mbps() -> u32 {
        160
    }

    /// Resolves an optional `--max-*-pps` CLI flag against the paired Mbps limit.
    /// An explicit value wins (`0` = unlimited); when omitted, `0` Mbps implies
    /// unlimited PPS (`0`), otherwise `mbps * pps_per_mbps()`.
    pub const fn resolve_pps(explicit_pps: Option<u32>, mbps: u32) -> u32 {
        match explicit_pps {
            Some(pps) => pps,
            None => mbps.saturating_mul(Self::pps_per_mbps()),
        }
    }
}

/// TCP listener and outbound federation trunk socket settings.
pub(crate) struct TcpServer;

impl TcpServer {
    pub(crate) const fn max_connections() -> usize {
        1024
    }

    pub(crate) const fn client_tx_queue() -> usize {
        128
    }

    pub(crate) const fn write_timeout() -> Duration {
        Duration::from_secs(5)
    }

    pub(crate) const fn trunk_connect_timeout() -> Duration {
        Duration::from_secs(4)
    }

    pub(crate) const fn trunk_reconnect_delay() -> Duration {
        Duration::from_millis(800)
    }
}

pub(crate) struct WebRtc;

impl WebRtc {
    /// New handshakes per second, also the burst size. Their source may be
    /// forged, so this is the only limit applied before a client is verified.
    pub(crate) const fn handshakes_per_second() -> u32 {
        64
    }
    /// With the admission rate, this bounds unfinished handshakes at 576.
    pub(crate) const fn handshake_timeout() -> Duration {
        Duration::from_secs(8)
    }
    pub(crate) const fn max_connections() -> usize {
        1024
    }
    /// Bytes a client may draw per byte received before its address is proven.
    pub(crate) const fn unverified_send_factor() -> usize {
        3
    }
    /// Datagrams waiting for that allowance.
    pub(crate) const fn max_held() -> usize {
        16
    }
    /// Source addresses one client may probe from during the handshake.
    pub(crate) const fn max_paths() -> usize {
        8
    }
    pub(crate) const fn outbound_queue() -> usize {
        2048
    }
    pub(crate) const fn send_buffer() -> usize {
        64 * 1024
    }
    pub(crate) const fn receive_buffer() -> usize {
        2048
    }
    /// Datagrams handled from one source of work before polling the others.
    pub(crate) const fn batch() -> usize {
        32
    }
    pub(crate) const fn shutdown_timeout() -> Duration {
        Duration::from_secs(1)
    }
}

/// The QUIC and TLS shape of relay traffic (`ncmesh::cover`).
pub(crate) struct Cover;

impl Cover {
    /// Addresses a UDP socket remembers the last form and activity of.
    /// Forgetting one costs at most a greeting.
    pub(crate) const fn flows() -> usize {
        65_536
    }

    /// Time a TCP client has to finish its TLS handshake.
    pub(crate) const fn handshake_timeout() -> Duration {
        Duration::from_secs(5)
    }
}

/// Real TLS 1.3 + RFC 6455 WebSocket multiplexing on `--tcp-listen`.
pub(crate) struct WebSocket;

impl WebSocket {
    /// Fixed HTTP request path accepted for WebSocket upgrades on `--tcp-listen`.
    pub(crate) const fn path() -> &'static str {
        "/"
    }

    /// Maximum bytes read for an HTTP/1.1 WebSocket upgrade header block.
    pub(crate) const fn max_http_header_bytes() -> usize {
        4096
    }

    /// RFC 6455 control frame payload limit (Ping, Pong, Close).
    pub(crate) const fn max_control_payload() -> usize {
        125
    }

    /// Bounded queue of outbound Pong replies per WebSocket connection.
    pub(crate) const fn pong_queue() -> usize {
        8
    }

    /// Maximum outbound relay frames batched before flushing one TLS write.
    pub(crate) const fn write_batch() -> usize {
        32
    }

    /// Outbound TLS write buffer size per WebSocket connection.
    pub(crate) const fn write_buffer_bytes() -> usize {
        32 * 1024
    }

    /// Maximum RFC 6455 continuation frames allowed for a single <= 1200 B message.
    pub(crate) const fn max_fragments() -> usize {
        16
    }
}

/// Asynchronous access-control deferral (`WAITING_AUTH`) defaults and bounds.
pub(crate) struct AuthWait;

impl AuthWait {
    pub(crate) const fn default_retry_ms() -> u32 {
        2_000
    }

    pub(crate) const fn default_retry() -> Duration {
        Duration::from_millis(Self::default_retry_ms() as u64)
    }

    pub(crate) const fn min_retry_ms() -> u32 {
        200
    }

    pub(crate) const fn max_retry_ms() -> u32 {
        60_000
    }

    pub(crate) const fn max_tracked_peers() -> usize {
        1_024
    }

    pub(crate) const fn reply_cooldown_ms() -> u64 {
        200
    }

    pub(crate) const fn clamp_retry_ms(ms: u32, fallback_ms: u32) -> u32 {
        let base = if ms == 0 { fallback_ms } else { ms };
        if base < Self::min_retry_ms() {
            Self::min_retry_ms()
        } else if base > Self::max_retry_ms() {
            Self::max_retry_ms()
        } else {
            base
        }
    }
}
