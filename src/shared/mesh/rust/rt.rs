//! Tasks, timers and sockets. Native builds use tokio. A page has no tokio
//! runtime, so its tasks run on the JS event loop and its timers are the page's.

#[cfg(not(target_family = "wasm"))]
mod imp {
    pub use std::time::Instant;
    use std::time::{SystemTime, UNIX_EPOCH};
    pub use tokio::net::UdpSocket;
    pub use tokio::spawn;
    pub use tokio::task::JoinHandle;
    pub use tokio::time::{
        Instant as TimerInstant, MissedTickBehavior, interval, sleep, sleep_until, timeout,
    };

    pub fn unix_now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }
}

#[cfg(target_family = "wasm")]
#[path = "browser/rt.rs"]
mod imp;

pub use imp::*;
