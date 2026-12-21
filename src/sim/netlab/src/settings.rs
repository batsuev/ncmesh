use std::time::Duration;

pub const RELAY_UDP: u16 = 47620;
pub const RELAY_WEBRTC: u16 = 47621;
pub const RELAY_TCP: u16 = 443;
/// Production default UDP port (shared with TCP 443, exposed to QUIC-only-443 DPI).
pub const RELAY_UDP_443: u16 = 443;
/// Alternate non-443 TCP relay port for port-diversity fallback tests.
pub const RELAY_TCP_ALT: u16 = 8443;

/// Handshake timeout for WebRTC data-channel clients over normal links.
pub const WEBRTC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
/// Handshake timeout for WebRTC data-channel clients over 5% bidirectional loss + jitter links.
pub const WEBRTC_LOSSY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
/// Per-operation timeout for WebRTC bind/forward exchanges.
pub const WEBRTC_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Short timeout for WebRTC negative/blocked tests.
pub const WEBRTC_BLOCKED_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum inner record size for a single-hop relay forward (`UDP_CAP` = 1200 B).
pub const WEBRTC_FORWARD_MAX_INNER: usize = 1174;

/// Bounded capacity of the stateful DPI flow table per border router.
pub const DPI_MAX_FLOWS: usize = 4096;
/// Bounded capacity of the DPI address-pair penalty table (`udp_penalty`).
pub const DPI_MAX_PENALTIES: usize = 1024;
/// Maximum client TCP stream bytes reassembled per flow for TLS ClientHello inspection.
pub const DPI_TCP_REASSEMBLY_CAP: usize = 8192;
/// Maximum QUIC CRYPTO frame bytes reassembled per Initial packet for TLS ClientHello inspection.
pub const DPI_QUIC_CRYPTO_CAP: usize = 4096;
/// Bytes of QUIC short header that a mesh peer puts in front of each mesh packet.
pub const DPI_MESH_SHORT_HEADER: usize = 9;
/// Bytes of TLS record header in front of each run of mesh frames on TCP.
pub const DPI_TLS_RECORD_HEADER: usize = 5;
/// Idle flow eviction TTL inside the stateful DPI engine.
pub const DPI_FLOW_IDLE_TTL: Duration = Duration::from_secs(180);
/// Default NFQUEUE queue number used by the border DPI thread.
pub const DPI_NFQUEUE_NUM: u16 = 5;
/// Polling sleep when the non-blocking NFQUEUE socket returns `WouldBlock`.
pub const DPI_QUEUE_POLL_SLEEP: Duration = Duration::from_millis(1);
/// Short connect deadline for expected-failure filtering acceptance tests.
pub const DPI_CONNECT_FAIL_LIMIT: Duration = Duration::from_secs(15);

pub const EXPECT_TIMEOUT: Duration = Duration::from_secs(45);
pub const SETTLE_WINDOW: Duration = Duration::from_secs(10);
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const WATCH_INTERVAL: Duration = Duration::from_millis(250);

pub const SECOND: Duration = Duration::from_secs(1);
pub const RECOVERY_FAST: Duration = Duration::from_secs(5);
/// Must stay below `Liveness::peer_timeout()` (10 s) so a failover test cannot
/// pass by letting the session time out and reconnect.
pub const RECOVERY_DEFAULT: Duration = Duration::from_secs(8);
/// One-relay return to direct after an outage: the peer's WAN address is
/// sampled every 6 s (`PathMeasurements`), and two timed-out samples need ~11
/// clean samples (~66 s) for smoothed loss to decay below the relay's RTT.
pub const DIRECT_RETURN: Duration = Duration::from_secs(90);
/// Two-relay return to direct (e.g. UDP + TCP relays): WAN gets a turn every
/// 12 s, so 2-3 timed-out samples while UDP is blocked need ~130-160 s.
pub const DIRECT_RETURN_TWO_RELAYS: Duration = Duration::from_secs(180);
/// Return to a faster relay after a ban on it is lifted: its probes timed out
/// during the ban, and like `DIRECT_RETURN` the smoothed loss has to decay
/// before it wins again over the slower relay the pair moved to.
pub const RELAY_RETURN: Duration = Duration::from_secs(90);
pub const LOSS_MOVE: Duration = Duration::from_secs(60);
/// Heavy-loss return to direct: smoothed loss leaves the 30% drop phase at
/// 25-60% and needs ~22-35 clean samples at 6 s each (132-210 s) to fall below
/// ~6% so direct wins over the 40 ms relay.
pub const LOSS_RETURN: Duration = Duration::from_secs(240);
/// Handshake + first message budget over a 10% egress-loss relay: leaves
/// room for one `MESH_ATTEMPT_MS` (10 s) or `discovery_keepalive_interval` (10 s)
/// retry across a 14-fragment PQ handshake.
pub const LOSSY_HANDSHAKE_LIMIT: Duration = Duration::from_secs(25);
/// Outage soak on relay while direct is cut: WAN is sampled every 6 s, so 20 s
/// guarantees >= 3 timed-out direct probes (+88 ms `ProbeLoss` penalty).
pub const STALE_LOSS_SOAK: Duration = Duration::from_secs(20);
/// Must stay below `Liveness::peer_timeout()` (10 s) so an ungraceful restart
/// test cannot pass by letting the surviving peer time out and reconnect.
pub const RESUME_LIMIT: Duration = Duration::from_secs(8);
/// Minimum age before a same-transport `CONNECTED` without an intervening
/// `CLOSED` counts as a scheduled rekey (`MESH_SESSION_SOFT_MS = 120 s`).
pub const REKEY_MIN_INTERVAL: Duration = Duration::from_secs(110);

pub const DEFAULT_SEND_INTERVAL_MS: u64 = 250;
pub const FAST_DIRECT_KEEPALIVE_MS: u64 = 500;
pub const FAST_DIRECT_DEAD_MS: u64 = 1200;
pub const FAST_DISCOVERY_KEEPALIVE_MS: u64 = 700;

pub const STEADY_MIN_RATIO: f64 = 0.9;
pub const TAIL_LINES: usize = 40;
pub const MAX_STORED_LINES: usize = 512;

/// MTU of every lab link that no site option narrows.
pub const LAB_LINK_MTU: u32 = 1500;
pub const RELAY_DELAY_MS: u32 = 20;
pub const REGION_DELAY_MS: [u32; 3] = [8, 32, 88];
pub const PUBLIC_BLOCKS: u8 = 8;
pub const STATE_FS_KIB: u32 = 256;

pub const VM_BOOT_TIMEOUT: Duration = Duration::from_secs(15);
pub const VM_GUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const VM_MEMORY_MIB: u32 = 256;
pub const VM_DISK_MIB: u32 = 16;

pub fn min_messages(window: Duration, interval: Duration, min_ratio: f64) -> usize {
    let expected = window.as_secs_f64() / interval.as_secs_f64();
    (expected * min_ratio).floor().max(0.0) as usize
}
