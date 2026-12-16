use std::time::Duration;

pub(crate) const fn local_relay_retry_delay() -> Duration {
    Duration::from_millis(100)
}
