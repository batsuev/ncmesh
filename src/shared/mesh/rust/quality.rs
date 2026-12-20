//! Shared price of a missed round trip for endpoint and federation routing.
//! A timeout measures probe delivery in both directions. It does not identify
//! the direction of a loss or estimate retransmissions hidden by TCP.

#[derive(Clone, Copy, Default, Debug)]
pub struct ProbeLoss {
    basis_points: u32,
}

impl ProbeLoss {
    /// Each completed probe contributes 1/16 of the new loss estimate.
    pub fn observe(&mut self, received: bool) {
        // SAFETY: the C functions accept every value of their scalar arguments.
        self.basis_points =
            unsafe { crate::sys::mesh_path_loss_update(self.basis_points, u8::from(received)) };
    }

    /// The loss that `score_ms` prices at `ms` above the round trip.
    pub fn priced(ms: u32) -> Self {
        Self {
            basis_points: ms.saturating_mul(20).min(10_000),
        }
    }

    pub fn basis_points(self) -> u32 {
        self.basis_points
    }

    /// RTT plus five milliseconds per percentage point of smoothed probe loss.
    pub fn score_ms(self, rtt_ms: u32) -> u32 {
        unsafe { crate::sys::mesh_path_score_ms(rtt_ms, self.basis_points) }
    }
}

/// A challenger needs to save at least 8 ms and 15 percent.
pub(crate) fn wins(active_ms: u32, alternate_ms: u32) -> bool {
    unsafe { crate::sys::mesh_path_wins(active_ms, alternate_ms) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_price_decays_when_delivery_recovers() {
        let mut loss = ProbeLoss::default();
        for (echo, expected) in [(true, 0), (false, 31), (false, 61), (true, 57), (true, 53)] {
            loss.observe(echo);
            assert_eq!(loss.score_ms(0), expected);
        }
        for _ in 0..128 {
            loss.observe(true);
        }
        assert_eq!(loss.score_ms(0), 0);
        for ms in [0, 8, 40, 137, 500] {
            assert_eq!(ProbeLoss::priced(ms).score_ms(3), ms + 3);
        }
        assert_eq!(ProbeLoss::priced(501).basis_points(), 10_000);
    }
}
