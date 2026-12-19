//! Holding back UDP to a relay address that seems to punish it.
//!
//! Some networks answer UDP to an address by dropping everything to that
//! address for a while, TCP included, and start the time again with each
//! further datagram. A peer that keeps asking the UDP relay then never
//! reaches the TCP relay on the same address. So while the TCP relay cannot
//! be reached and UDP from the address is silent, the peer sends it no UDP
//! for a time that doubles with each new failure.

use std::net::IpAddr;

use crate::settings::UdpHold as Settings;

#[derive(Default)]
struct Entry {
    /// When a datagram last arrived from the address.
    heard_ms: Option<u64>,
    /// No UDP goes to the address before this time.
    until_ms: u64,
    /// The length of the last hold, zero when there was none.
    delay_ms: u64,
}

/// One entry for each address that has a TCP relay.
#[derive(Default)]
pub(super) struct UdpHold {
    entries: Vec<(IpAddr, Entry)>,
}

impl UdpHold {
    fn entry(&mut self, ip: IpAddr) -> Option<&mut Entry> {
        self.entries
            .iter_mut()
            .find(|(known, _)| *known == ip)
            .map(|(_, entry)| entry)
    }

    /// A datagram arrived from `ip`: UDP works there, so nothing is held.
    pub(super) fn heard(&mut self, ip: IpAddr, now: u64) {
        if let Some(entry) = self.entry(ip) {
            *entry = Entry {
                heard_ms: Some(now),
                ..Entry::default()
            };
        }
    }

    /// Whether UDP to `ip` is held back now.
    pub(super) fn holds(&self, ip: IpAddr, now: u64) -> bool {
        self.entries
            .iter()
            .any(|(known, entry)| *known == ip && now < entry.until_ms)
    }

    /// Records whether the TCP relay at `ip` can be reached, and returns
    /// the length of a hold that starts now.
    pub(super) fn observe(&mut self, ip: IpAddr, tcp_failing: bool, now: u64) -> Option<u64> {
        if self.entry(ip).is_none() {
            if self.entries.len() >= Settings::capacity() {
                return None;
            }
            self.entries.push((ip, Entry::default()));
        }
        let entry = self.entry(ip)?;
        let silent = entry
            .heard_ms
            .is_none_or(|heard| now.saturating_sub(heard) >= Settings::silence_ms());
        if now < entry.until_ms || !tcp_failing || !silent {
            return None;
        }
        entry.delay_ms = match entry.delay_ms {
            0 => Settings::first_ms(),
            last => last.saturating_mul(2).min(Settings::longest_ms()),
        };
        entry.until_ms = now.saturating_add(entry.delay_ms);
        Some(entry.delay_ms)
    }

    /// Forgets every address that `keep` does not name.
    pub(super) fn retain(&mut self, keep: impl Fn(IpAddr) -> bool) {
        self.entries.retain(|(ip, _)| keep(*ip));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn udp_is_held_back_while_tcp_fails_and_udp_is_silent() {
        let ip = IpAddr::from(Ipv4Addr::new(192, 0, 2, 2));
        let other = IpAddr::from(Ipv4Addr::new(192, 0, 2, 3));
        let (first, longest) = (Settings::first_ms(), Settings::longest_ms());
        let mut hold = UdpHold::default();

        // A TCP relay that connects holds nothing back, however silent UDP is.
        assert_eq!(hold.observe(ip, false, 0), None);
        assert!(!hold.holds(ip, 0));

        // It cannot be reached and UDP never answered: hold UDP back.
        assert_eq!(hold.observe(ip, true, 2_000), Some(first));
        assert!(hold.holds(ip, 2_000) && hold.holds(ip, 2_000 + first - 1));
        assert!(!hold.holds(other, 2_000));
        // The hold runs its time whatever TCP does meanwhile.
        assert_eq!(hold.observe(ip, true, 3_000), None);
        assert_eq!(hold.observe(ip, false, 4_000), None);
        assert!(!hold.holds(ip, 2_000 + first));

        // TCP fails again once UDP is sent again: each hold is twice the
        // last, up to the longest.
        let mut now = 2_000 + first;
        let mut expected = first;
        for _ in 0..12 {
            expected = (expected * 2).min(longest);
            assert_eq!(hold.observe(ip, true, now), Some(expected));
            now += expected;
        }
        assert_eq!(expected, longest);

        // An answer over UDP ends it and the count starts again.
        assert_eq!(hold.observe(ip, true, now), Some(longest));
        hold.heard(ip, now + 1);
        assert!(!hold.holds(ip, now + 1));
        // UDP that answers is never held back, even when TCP fails.
        assert_eq!(hold.observe(ip, true, now + 2), None);
        let later = now + 1 + Settings::silence_ms();
        assert_eq!(hold.observe(ip, true, later - 1), None);
        assert_eq!(hold.observe(ip, true, later), Some(first));

        // An address without a TCP relay is not tracked, and the table is bounded.
        hold.heard(other, later);
        assert_eq!(hold.entries.len(), 1);
        hold.retain(|known| known != ip);
        assert!(hold.entries.is_empty() && !hold.holds(ip, later));
        for n in 0..Settings::capacity() as u32 + 8 {
            hold.observe(IpAddr::from(Ipv4Addr::from(n)), true, 0);
        }
        assert_eq!(hold.entries.len(), Settings::capacity());
    }
}
