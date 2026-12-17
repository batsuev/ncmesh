//! Transport and storage settings.
use std::time::Duration;

// The optional observer has one channel and one equally bounded overflow queue.
pub(crate) const fn peer_event_capacity() -> usize {
    512
}

pub(crate) struct SeedStore;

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

    /// Retry quickly so that ordinary packet loss cannot end a session.
    pub(crate) const fn retry_ms() -> u64 {
        250
    }

    /// A new path probe replaces the previous one, so let each finish.
    pub(crate) const fn failover_retry_ms() -> u64 {
        1_000
    }

    pub(crate) const fn min_pings() -> u32 {
        3
    }
}

pub(crate) struct TcpRelay;

impl TcpRelay {
    pub(crate) const fn queue_capacity() -> usize {
        64
    }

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

pub(crate) const fn udp_retry_delay() -> Duration {
    Duration::from_millis(100)
}

pub(crate) fn accept_retry_delay(previous: Duration) -> Duration {
    (previous * 2).clamp(Duration::from_millis(50), Duration::from_secs(1))
}
