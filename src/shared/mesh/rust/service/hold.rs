//! Holding back UDP to a relay address that seems to punish it.
//!
//! Some networks answer UDP to an address by dropping everything to that
//! address for a while, TCP included, and start the time again with each
//! further datagram. A peer that keeps asking the UDP relay then never
//! reaches the TCP relay on the same address. So while the TCP relay cannot
//! be reached and the address leaves the peer's UDP unanswered, the peer
//! sends it no UDP for a time that doubles with each new failure. After a
//! hold the peer asks over UDP again and waits for the answer before it
//! holds anything back anew, so UDP that works is never held for long.

use std::net::IpAddr;

use crate::settings::UdpHold as Settings;

#[derive(Default)]
struct Entry {
    /// When the peer first asked the address over UDP without an answer
    /// since. Cleared by an answer and by a hold.
    asked_ms: Option<u64>,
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
    pub(super) fn heard(&mut self, ip: IpAddr) {
        if let Some(entry) = self.entry(ip) {
            *entry = Entry::default();
        }
    }

    /// The peer asks `ip` something over UDP that it answers when it can.
    pub(super) fn asked(&mut self, ip: IpAddr, now: u64) {
        if let Some(entry) = self.entry(ip)
            && now >= entry.until_ms
        {
            entry.asked_ms.get_or_insert(now);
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
            .asked_ms
            .is_some_and(|asked| now.saturating_sub(asked) >= Settings::silence_ms());
        if now < entry.until_ms || !tcp_failing || !silent {
            return None;
        }
        // After the hold the peer asks again and waits for the answer.
        entry.asked_ms = None;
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
    fn udp_is_held_back_while_tcp_fails_and_udp_is_unanswered() {
        let ip = IpAddr::from(Ipv4Addr::new(192, 0, 2, 2));
        let other = IpAddr::from(Ipv4Addr::new(192, 0, 2, 3));
        let (first, longest) = (Settings::first_ms(), Settings::longest_ms());
        let silence = Settings::silence_ms();
        let mut hold = UdpHold::default();

        // A TCP relay that connects holds nothing back, whatever UDP does.
        assert_eq!(hold.observe(ip, false, 0), None);
        hold.asked(ip, 0);
        assert_eq!(hold.observe(ip, false, silence), None);
        // It cannot be reached, and the address has left UDP unanswered
        // for long enough: hold UDP back.
        assert_eq!(hold.observe(ip, true, silence - 1), None);
        assert_eq!(hold.observe(ip, true, silence), Some(first));
        let mut now = silence;
        assert!(hold.holds(ip, now) && hold.holds(ip, now + first - 1));
        assert!(!hold.holds(other, now));
        // The hold runs its time whatever TCP does meanwhile.
        assert_eq!(hold.observe(ip, true, now + 1), None);
        assert_eq!(hold.observe(ip, false, now + 2), None);
        now += first;
        assert!(!hold.holds(ip, now));

        // No new hold starts before the peer has asked again and waited:
        // UDP that works gets its chance to answer.
        assert_eq!(hold.observe(ip, true, now), None);
        assert_eq!(hold.observe(ip, true, now + 10 * silence), None);
        // Unanswered again, with TCP failing again: twice as long each
        // time, up to the longest.
        let mut expected = first;
        for _ in 0..12 {
            hold.asked(ip, now);
            hold.asked(ip, now + 1);
            assert_eq!(hold.observe(ip, true, now + silence - 1), None);
            expected = (expected * 2).min(longest);
            assert_eq!(hold.observe(ip, true, now + silence), Some(expected));
            // Asking during a hold does not count.
            hold.asked(ip, now + silence + 1);
            now += silence + expected;
            assert_eq!(hold.observe(ip, true, now + silence), None);
        }
        assert_eq!(expected, longest);

        // An answer over UDP ends a hold, and the count starts again.
        hold.asked(ip, now);
        assert_eq!(hold.observe(ip, true, now + silence), Some(longest));
        hold.heard(ip);
        assert!(!hold.holds(ip, now + silence));
        // UDP that answers is never held back, even when TCP fails and
        // the peer asks only now and then.
        for round in 1..20 {
            let at = now + round * 10 * silence;
            hold.asked(ip, at);
            assert_eq!(hold.observe(ip, true, at + silence - 1), None);
            hold.heard(ip);
            assert_eq!(hold.observe(ip, true, at + 5 * silence), None);
        }
        hold.asked(ip, now);
        assert_eq!(hold.observe(ip, true, now + silence), Some(first));

        // An address without a TCP relay is not tracked, and the table is bounded.
        hold.heard(other);
        hold.asked(other, 0);
        assert_eq!(hold.entries.len(), 1);
        hold.retain(|known| known != ip);
        assert!(hold.entries.is_empty() && !hold.holds(ip, now));
        for n in 0..Settings::capacity() as u32 + 8 {
            hold.observe(IpAddr::from(Ipv4Addr::from(n)), true, 0);
        }
        assert_eq!(hold.entries.len(), Settings::capacity());
    }
}
