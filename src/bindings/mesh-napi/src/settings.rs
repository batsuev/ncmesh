use std::time::Duration;

pub(crate) const fn local_relay_retry_delay() -> Duration {
    Duration::from_millis(100)
}

/// Addresses the local relay remembers the last form and activity of.
pub(crate) const fn local_relay_flows() -> usize {
    4096
}
