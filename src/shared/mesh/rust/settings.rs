//! Transport and storage settings.
use std::time::Duration;

// The optional observer has one channel and one equally bounded overflow queue.
pub(crate) const fn peer_event_capacity() -> usize {
    512
}

#[cfg(not(target_family = "wasm"))]
pub(crate) struct SeedStore;

#[cfg(not(target_family = "wasm"))]
impl SeedStore {
    /// With `lock_retry`, how long a creator waits for another one.
    #[cfg(unix)]
    pub(crate) const fn lock_attempts() -> u32 {
        200
    }

    #[cfg(unix)]
    pub(crate) const fn lock_retry() -> Duration {
        Duration::from_millis(10)
    }

    /// Windows cannot lock a directory. Clean up only clearly abandoned files.
    #[cfg(not(unix))]
    pub(crate) const fn stale_age() -> Duration {
        Duration::from_secs(60)
    }
}

/// Holding back UDP to an address whose TCP relay cannot be reached.
#[cfg(not(target_family = "wasm"))]
pub(crate) struct UdpHold;

#[cfg(not(target_family = "wasm"))]
impl UdpHold {
    /// Addresses with a TCP relay that are watched.
    pub(crate) const fn capacity() -> usize {
        64
    }

    /// An address that leaves a UDP request unanswered for this long counts as silent.
    pub(crate) const fn silence_ms() -> u64 {
        3_000
    }

    /// The first hold. It must outlast a block of several seconds and leave
    /// the TCP relay time for a new dial.
    pub(crate) const fn first_ms() -> u64 {
        15_000
    }

    pub(crate) const fn longest_ms() -> u64 {
        300_000
    }
}

/// Peer pings on direct and relayed paths. Keep in step with Go's `Timers`.
pub(crate) struct Liveness;

impl Liveness {
    pub(crate) const fn keepalive() -> Duration {
        Duration::from_secs(2)
    }

    pub(crate) const fn failover() -> Duration {
        Duration::from_secs(1)
    }

    /// Replacing a silently lost TCP relay connection takes 4 to 5 seconds
    /// when a mobile peer changes networks. Leave room for a slow recovery.
    pub(crate) const fn peer_timeout() -> Duration {
        Duration::from_secs(10)
    }

    /// How long pings go unanswered before a silent peer is offered a new
    /// handshake. Longer than a failover, short offline gap, or single TCP
    /// relay stall recovery takes; shorter than the timeout.
    pub(crate) const fn redial() -> Duration {
        Duration::from_secs(5)
    }

    /// Retry quickly so that ordinary packet loss cannot end a session.
    pub(crate) const fn retry_ms() -> u64 {
        250
    }

    /// A new path probe replaces the previous one, so let each finish.
    pub(crate) const fn failover_retry_ms() -> u64 {
        1_000
    }

    /// Paths pinged at once when the active one goes silent.
    pub(crate) const fn failover_paths() -> usize {
        24
    }

    pub(crate) const fn min_pings() -> u32 {
        3
    }

    /// Time a probing handshake waits before rotating to another candidate path.
    pub(crate) const fn probing_failover_ms() -> u64 {
        1_200
    }

    /// Wait after a session closes so the closing peer can retire its socket
    /// before a fresh handshake flight starts.
    pub(crate) const fn close_redial_ms() -> u64 {
        600
    }

    /// Freshness window protecting a live session from being displaced by a
    /// fresh `M1` handshake arriving from a different path (e.g. a cloned
    /// container or duplicate seed). Slightly longer than `keepalive()` (2 s)
    /// so an idle healthy session stays continuously protected.
    pub(crate) const fn duplicate_guard() -> Duration {
        Duration::from_millis(2_500)
    }

    /// Timeout for an active/alternate RTT path sample round.
    pub(crate) const fn path_sample_timeout_ms() -> u64 {
        2_000
    }

    /// Interval between steady-state path RTT measurement rounds.
    pub(crate) const fn path_sample_interval_ms() -> u64 {
        3_000
    }

    /// Spacing between confirmation probes when evaluating a path switch.
    pub(crate) const fn path_confirm_interval_ms() -> u64 {
        250
    }
}

/// Relay discovery retry pacing and candidate caps.
pub(crate) struct Discovery;

impl Discovery {
    /// Backoff ceiling factor (applied to `discovery_fast_interval`) while
    /// reconnecting to a disconnected peer.
    pub(crate) const fn retry_backoff_factor() -> u64 {
        4
    }

    /// Backoff ceiling factor (applied to `discovery_fast_interval`) while a
    /// connected peer is silent so a roaming peer re-binds its UDP relay
    /// circuit before `Liveness::redial()` replaces the session.
    pub(crate) const fn silent_backoff_factor() -> u64 {
        1
    }

    pub(crate) const fn max_discovered_candidates() -> usize {
        16
    }

    pub(crate) const fn candidate_stale_ms() -> u64 {
        35_000
    }

    pub(crate) const fn max_pending_queries() -> usize {
        4096
    }

    pub(crate) const fn query_ttl_ms() -> u64 {
        5_000
    }

    pub(crate) const fn max_peer_extra_udp_relays() -> usize {
        4
    }

    pub(crate) const fn max_peer_extra_tcp_relays() -> usize {
        2
    }

    /// Maximum untrusted community/volunteer UDP relays admitted alongside
    /// pinned seed relays via `MeshHandle::add_community_relays`.
    pub(crate) const fn max_community_udp_relays() -> usize {
        4
    }

    /// Maximum untrusted community/volunteer TCP relays admitted alongside
    /// pinned seed relays via `MeshHandle::add_community_relays`.
    pub(crate) const fn max_community_tcp_relays() -> usize {
        2
    }

    /// Maximum active community relays per transport advertised to paired peers
    /// inside encrypted `ENDPOINT_HINTS` (leaving room for pinned seed relays).
    pub(crate) const fn max_hint_community_relays() -> usize {
        2
    }

    /// Maximum community relay candidates retained in the local Explore/Exploit catalog.
    pub(crate) const fn max_community_catalog() -> usize {
        128
    }

    /// Lifetime of a catalog entry without being re-seen in a Core `RelaysReply`.
    pub(crate) const fn community_catalog_ttl_ms() -> u64 {
        300_000
    }

    /// Steady-state interval between pure-mesh `RelaysRequest` polls to a Core relay.
    pub(crate) const fn community_directory_poll_ms() -> u64 {
        60_000
    }

    /// Faster retry interval while the peer has not yet admitted any community relay.
    pub(crate) const fn community_directory_retry_ms() -> u64 {
        3_000
    }

    /// Interval between periodic stateless `HELLO -> CHALLENGE` explore probe rounds.
    pub(crate) const fn community_explore_interval_ms() -> u64 {
        30_000
    }

    /// Maximum stateless UDP `HELLO` probes launched in one explore round.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) const fn community_probe_batch() -> usize {
        16
    }

    /// Timeout before an unanswered stateless community relay probe counts as failed.
    pub(crate) const fn community_probe_timeout_ms() -> u64 {
        2_000
    }

    pub(crate) const fn max_dynamic_tcp_connectors() -> usize {
        16
    }
}

/// Sealed introduction / enrollment staging caps and timers.
pub(crate) struct Enroll;

impl Enroll {
    pub(crate) const fn max_pending_inbound() -> usize {
        16
    }

    pub(crate) const fn retry_ms() -> u64 {
        600
    }

    pub(crate) const fn entry_ttl_ms() -> u64 {
        10_000
    }

    pub(crate) const fn provisional_peer_ttl_ms() -> u64 {
        15_000
    }
}

/// Stream retransmit, congestion, rate-limit, and buffer settings.
pub(crate) struct Stream;

impl Stream {
    /// Minimum retransmissions before an unacknowledged segment can time out
    /// the stream. After a suspend the clock can jump past the stall timeout
    /// while an ACK is still in flight, so the peer gets retries first.
    pub(crate) const fn min_stall_retransmits() -> u32 {
        3
    }

    pub(crate) const fn max_streams_per_peer() -> usize {
        32
    }

    pub(crate) const fn max_tombstones_per_peer() -> usize {
        64
    }

    /// Outbound DATA segment payload cap (fits in one 1,120 B inter-relay trunk
    /// frame without splitting across multi-hop relay trunks).
    pub(crate) const fn send_payload_cap() -> usize {
        crate::sys::MESH_STREAM_TRUNK_PAYLOAD
    }

    pub(crate) const fn initial_cwnd_segs() -> u32 {
        16
    }

    pub(crate) const fn min_cwnd_segs() -> u32 {
        4
    }

    pub(crate) const fn max_burst_per_flush() -> usize {
        32
    }

    /// Per-peer inbound `SYN` burst cap (paired with `syn_refill_interval_ms`).
    pub(crate) const fn max_syn_burst_per_peer() -> u32 {
        32
    }

    /// Refill interval per inbound `SYN` token (`1 SYN / 50 ms = 20 SYNs/s`).
    pub(crate) const fn syn_refill_interval_ms() -> u64 {
        50
    }

    pub(crate) const fn rx_buf_cap() -> usize {
        128 * 1024
    }

    pub(crate) const fn tx_buf_cap() -> usize {
        128 * 1024
    }

    pub(crate) const fn max_total_rx_bytes() -> usize {
        Self::rx_buf_cap()
            + (crate::sys::MESH_STREAM_MAX_WINDOW as usize * crate::sys::MESH_STREAM_MAX_PAYLOAD)
    }

    pub(crate) const fn mux_tick_ms() -> u64 {
        15
    }

    pub(crate) const fn initial_rto_ms() -> u64 {
        120
    }

    pub(crate) const fn min_rto_ms() -> u64 {
        35
    }

    pub(crate) const fn max_rto_ms() -> u64 {
        2_000
    }

    pub(crate) const fn win_probe_interval_ms() -> u64 {
        200
    }

    pub(crate) const fn max_unacked_stall_ms() -> u64 {
        30_000
    }

    pub(crate) const fn tombstone_ttl_ms() -> u64 {
        15_000
    }

    pub(crate) const fn default_connect_timeout() -> Duration {
        Duration::from_secs(15)
    }
}

pub(crate) struct TcpRelay;

/// Only for the TCP socket itself.
#[cfg(not(target_family = "wasm"))]
impl TcpRelay {
    pub(crate) const fn buffer_size() -> usize {
        32 * 1024
    }

    pub(crate) const fn write_batch() -> usize {
        32
    }

    pub(crate) const fn connect_timeout() -> Duration {
        Duration::from_secs(2)
    }

    pub(crate) const fn reconnect_delay() -> Duration {
        Duration::from_millis(200)
    }

    pub(crate) const fn write_timeout() -> Duration {
        Duration::from_secs(5)
    }

    /// Smallest estimated server->client byte count at a stall that we treat as
    /// a per-flow cap rather than a dead or blocked connection.
    pub(crate) const fn budget_min_learn_bytes() -> u64 {
        4_096
    }

    /// Minimum byte threshold for proactive replacement (must exceed the
    /// largest TLS server handshake flight plus framing).
    pub(crate) const fn budget_min_replace_bytes() -> u64 {
        5_120
    }

    /// Proactive replacement starts at `ratio_num / ratio_den` of the learned cap.
    pub(crate) const fn budget_replace_num() -> u64 {
        5
    }

    pub(crate) const fn budget_replace_den() -> u64 {
        8
    }

    /// Estimated IP+TCP header bytes per relay frame / pure ACK from the relay.
    pub(crate) const fn ip_overhead_per_frame() -> u64 {
        52
    }

    /// Estimated IP+TCP header bytes for SYN-ACK and the server's TLS flight.
    pub(crate) const fn handshake_ip_overhead() -> u64 {
        216
    }

    /// Backoff before retrying a failed proactive replacement attempt.
    pub(crate) const fn proactive_retry_delay() -> Duration {
        Duration::from_millis(500)
    }

    /// How long an old TCP reader drains in-flight frames after a proactive swap.
    pub(crate) const fn drain_timeout() -> Duration {
        Duration::from_millis(250)
    }

    /// Maximum concurrent draining old TCP readers per connector.
    pub(crate) const fn max_draining() -> usize {
        4
    }
}

/// UDP relay socket rebinding and learned packet-budget replacement.
#[cfg(not(target_family = "wasm"))]
pub(crate) struct UdpRelay;

#[cfg(not(target_family = "wasm"))]
impl UdpRelay {
    /// Maximum UDP relays whose flow counters / rebound sockets are tracked.
    pub(crate) const fn max_tracked() -> usize {
        64
    }

    /// Smallest observed wire packet count at a confirmed 5-tuple stall to learn.
    pub(crate) const fn budget_min_learn_packets() -> u64 {
        10
    }

    /// Minimum wire packet count before starting a proactive UDP socket swap
    /// (must leave headroom above the 6-datagram greeting + Hello/Bind handover).
    pub(crate) const fn budget_min_replace_packets() -> u64 {
        12
    }

    pub(crate) const fn budget_replace_num() -> u64 {
        5
    }

    pub(crate) const fn budget_replace_den() -> u64 {
        8
    }

    /// Silence on the active UDP relay before sending a Hello liveness probe.
    pub(crate) const fn stall_probe_idle_ms() -> u64 {
        500
    }

    /// Spacing between Hello probes on a suspect UDP relay 5-tuple.
    pub(crate) const fn stall_probe_interval_ms() -> u64 {
        300
    }

    /// Unanswered Hello probes on the current UDP 5-tuple before rebinding.
    pub(crate) const fn stall_probes() -> u8 {
        2
    }

    /// Overall timeout for a new UDP socket to complete Hello/Challenge/Bind/Peers.
    pub(crate) const fn handover_timeout() -> Duration {
        Duration::from_millis(1_500)
    }

    /// Retry spacing for Hello/Bind inside a UDP handover attempt.
    pub(crate) const fn handover_step_retry() -> Duration {
        Duration::from_millis(300)
    }

    /// Backoff after a failed UDP rebind attempt.
    pub(crate) const fn handover_retry_ms() -> u64 {
        1_500
    }

    /// How long a superseded UDP relay socket stays alive to drain in-flight datagrams.
    pub(crate) const fn drain_timeout_ms() -> u64 {
        250
    }

    /// Bounded channel capacity for inbound frames from rebound UDP relay sockets.
    pub(crate) const fn inbound_capacity() -> usize {
        512
    }
}

impl TcpRelay {
    /// How long a dial over a TCP relay waits for the UDP relays to answer
    /// about the same peer. An answer takes two round trips to the relay.
    pub(crate) fn dial_grace() -> Duration {
        Duration::from_secs(1)
    }

    pub(crate) const fn queue_capacity() -> usize {
        64
    }

    /// How long a TCP relay whose connection stalled is a last resort only.
    /// Each further stall within as long again doubles it, up to the longest.
    pub(crate) const fn standby_first_ms() -> u64 {
        30_000
    }

    pub(crate) const fn standby_longest_ms() -> u64 {
        600_000
    }

    pub(crate) fn read_timeout(keepalive: Duration) -> Duration {
        keepalive
            .saturating_add(Duration::from_secs(3))
            .min(crate::RELAY_TCP_IDLE_TIMEOUT)
    }

    pub(crate) const fn health_interval() -> Duration {
        Duration::from_millis(750)
    }

    pub(crate) const fn health_probes() -> u8 {
        2
    }
}

/// Encrypted post-handshake `ENDPOINT_HINTS` limits and pacing.
pub(crate) struct Hints;

impl Hints {
    /// Maximum endpoints carried in `Hints.direct` (wire cap).
    pub(crate) const fn max_direct() -> usize {
        8
    }

    /// Maximum distinct relay-observed reflexive WAN addresses prioritized in `Hints.direct`.
    pub(crate) const fn max_wan_direct() -> usize {
        4
    }

    /// Maximum distinct UDP relays tracked in `observed_udp_addrs`.
    pub(crate) const fn max_observed_udp_relays() -> usize {
        64
    }

    /// Minimum spacing between relay-hint updates and durable disk writes
    /// triggered by inbound `ENDPOINT_HINTS`.
    pub(crate) const fn min_inbound_save_ms() -> u64 {
        5_000
    }

    pub(crate) const fn max_peer_lan_hints() -> usize {
        8
    }

    pub(crate) const fn refresh_ms() -> u64 {
        30_000
    }

    pub(crate) const fn min_inbound_pong_ms() -> u64 {
        100
    }
}

/// Relay names that the app looks up for a page.
#[cfg(target_family = "wasm")]
pub(crate) struct Lookup;

#[cfg(target_family = "wasm")]
impl Lookup {
    pub(crate) const fn refresh() -> Duration {
        Duration::from_secs(60)
    }

    /// While a name has no address at all.
    pub(crate) const fn retry() -> Duration {
        Duration::from_secs(5)
    }

    pub(crate) const fn timeout() -> Duration {
        Duration::from_secs(5)
    }

    /// Per name. Each address gets its own WebRTC connection.
    pub(crate) const fn max_addresses() -> usize {
        8
    }
}

/// Queue size, health checks and timeouts otherwise follow [`TcpRelay`].
#[cfg(target_family = "wasm")]
pub(crate) struct WebRtcRelay;

#[cfg(target_family = "wasm")]
impl WebRtcRelay {
    /// Datagrams waiting for the service. More are dropped.
    pub(crate) const fn inbound_capacity() -> usize {
        256
    }

    pub(crate) const fn reconnect_min() -> Duration {
        Duration::from_millis(250)
    }

    pub(crate) const fn reconnect_max() -> Duration {
        Duration::from_secs(10)
    }
}

pub(crate) const fn udp_retry_delay() -> Duration {
    Duration::from_millis(100)
}

/// Windows reports these on a UDP receive for one datagram, not for the socket:
/// `WSAEMSGSIZE` (datagram larger than the buffer), `WSAENETRESET` and
/// `WSAECONNRESET` (ICMP unreachable for an earlier send).
#[cfg(windows)]
pub(crate) const UDP_DATAGRAM_ERRORS: [i32; 3] = [10040, 10052, 10054];

pub(crate) fn accept_retry_delay(previous: Duration) -> Duration {
    (previous * 2).clamp(Duration::from_millis(50), Duration::from_secs(1))
}

/// The QUIC and TLS shape given to mesh traffic. Keep in step with Go's `cover.go`.
#[cfg(not(target_family = "wasm"))]
pub(crate) struct Cover;

#[cfg(not(target_family = "wasm"))]
impl Cover {
    /// The server name in a ClientHello.
    pub(crate) const fn server_name() -> &'static str {
        "mesh.normacore.dev"
    }

    /// A flow that carried nothing for this long opens with a new greeting.
    /// Filters and NATs forget an idle UDP flow after about 30 seconds.
    pub(crate) const fn flow_idle() -> Duration {
        Duration::from_secs(25)
    }

    /// Addresses a peer remembers the last form and activity of.
    pub(crate) const fn peer_flows() -> usize {
        1024
    }

    /// Greetings built in one second, 1,200 bytes each. Replies to
    /// greetings have a budget of their own of the same size, so that a
    /// flood of greetings from outside cannot keep this side from opening
    /// its own flows.
    pub(crate) const fn greetings_per_second() -> u32 {
        256
    }

    /// How long a greeting waits for anything from the address before it
    /// goes again. Twice as long each time, up to `flow_idle`.
    pub(crate) const fn greeting_retry() -> Duration {
        Duration::from_secs(1)
    }

    /// Addresses that sent something before this side sent them anything.
    /// They are not authenticated, so their flows are kept apart from the
    /// ones this side opened and cannot push those out.
    pub(crate) const fn strangers(flows: usize) -> usize {
        let wanted = flows / 4;
        if wanted < 64 { 64 } else { wanted }
    }

    /// How long a pair of probes waits for any answer.
    pub(crate) const fn probe_wait() -> Duration {
        Duration::from_secs(1)
    }

    /// The longest wait between pairs to an address that answers neither probe.
    pub(crate) const fn probe_wait_max() -> Duration {
        Duration::from_secs(15)
    }

    /// How often a path that carries full datagrams is probed again while
    /// large packets go over it. A path can become narrower.
    pub(crate) const fn probe_again() -> Duration {
        Duration::from_secs(5)
    }

    /// The wait before the next pair when a pair was answered only as short.
    pub(crate) const fn probe_retry() -> Duration {
        Duration::from_millis(250)
    }

    /// Pairs in a row answered only as short that make a path narrow.
    pub(crate) const fn narrow_pairs() -> u32 {
        2
    }

    /// How long a large datagram from an address shows that its path to
    /// here carries them.
    pub(crate) const fn large_seen() -> Duration {
        Duration::from_secs(3)
    }

    /// How long the first part of a packet waits for the second.
    pub(crate) const fn part_wait() -> Duration {
        Duration::from_secs(5)
    }

    /// First parts kept for a table of `flows` addresses, 600 bytes each.
    pub(crate) const fn halves(flows: usize) -> usize {
        let wanted = flows / 16;
        if wanted < 16 {
            16
        } else if wanted > 4096 {
            4096
        } else {
            wanted
        }
    }

    /// The largest ClientHello or ServerHello record read for the cover handshake.
    pub(crate) const fn tls_hello_max() -> usize {
        2048
    }

    /// Maximum TLSPlaintext fragment size (RFC 8446) accepted when peeking a
    /// ClientHello before routing real TLS connections (e.g., PQ browser handshakes).
    pub(crate) const fn tls_record_max() -> usize {
        16_384
    }

    /// Bounds for the record that stands for a server's encrypted flight.
    pub(crate) const fn tls_flight_min() -> usize {
        2400
    }

    pub(crate) const fn tls_flight_max() -> usize {
        4096
    }
}

/// Asynchronous access-control deferral (`WAITING_AUTH`) defaults and bounds.
pub(crate) struct AuthWait;

impl AuthWait {
    /// Default retry interval advertised when a connect hook defers admission
    /// without specifying a custom retry duration.
    pub(crate) const fn default_retry_ms() -> u32 {
        2_000
    }

    pub(crate) const fn default_retry() -> Duration {
        Duration::from_millis(Self::default_retry_ms() as u64)
    }

    /// Lower bound applied when clamping wire or hook retry intervals so
    /// deferred peers cannot spin-loop.
    pub(crate) const fn min_retry_ms() -> u32 {
        200
    }

    /// Upper bound applied when clamping wire or hook retry intervals so a
    /// spoofed or misconfigured value cannot wedge reconnection indefinitely.
    pub(crate) const fn max_retry_ms() -> u32 {
        60_000
    }

    /// Maximum peers simultaneously tracked in the `WAITING_AUTH` table.
    pub(crate) const fn max_tracked_peers() -> usize {
        1_024
    }

    /// Minimum spacing between wire `WaitingAuth` replies sent for the same peer.
    pub(crate) const fn reply_cooldown_ms() -> u64 {
        200
    }

    /// Clamp a requested retry delay in milliseconds into `[min_retry_ms, max_retry_ms]`,
    /// substituting `fallback_ms` when `ms == 0`.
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
