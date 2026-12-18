use std::time::Duration;

pub const RELAY_UDP: u16 = 47620;
pub const RELAY_TCP: u16 = 443;

pub const EXPECT_TIMEOUT: Duration = Duration::from_secs(45);
pub const SETTLE_WINDOW: Duration = Duration::from_secs(10);
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const WATCH_INTERVAL: Duration = Duration::from_millis(250);

pub const SECOND: Duration = Duration::from_secs(1);
pub const RECOVERY_FAST: Duration = Duration::from_secs(5);
pub const RECOVERY_DEFAULT: Duration = Duration::from_secs(23);
pub const DIRECT_RETURN: Duration = Duration::from_secs(45);
pub const LOSS_MOVE: Duration = Duration::from_secs(60);
pub const LOSS_RETURN: Duration = Duration::from_secs(150);
pub const RESUME_LIMIT: Duration = Duration::from_secs(10);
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

pub const RELAY_DELAY_MS: u32 = 20;
pub const REGION_DELAY_MS: [u32; 3] = [8, 32, 88];
pub const PUBLIC_BLOCKS: u8 = 8;

pub fn min_messages(window: Duration, interval: Duration, min_ratio: f64) -> usize {
    let expected = window.as_secs_f64() / interval.as_secs_f64();
    (expected * min_ratio).floor().max(0.0) as usize
}
