//! Raw EGFX only. Keep all real frame IDs tracked until the client acknowledges
//! them. A single additional changed frame can release a client batching its ACKs.
use std::time::{Duration, Instant};
use tracing::{info, warn};

#[derive(Default)]
pub(crate) struct RawFlow {
    suppressed_at: Option<Instant>,
    blocked_at: Option<Instant>,
    last_ack: u64,
    reported: bool,
    probed: bool,
    recovering_until: Option<Instant>,
}

impl RawFlow {
    pub fn poll(
        &mut self,
        now: Instant,
        ack: u64,
        pending: u32,
        blocked: bool,
        suppressed: bool,
        queue: u32,
    ) -> bool {
        // Some clients suppress during setup. Deliver the initial frame and
        // debounce transient pulses before treating this as a minimized window.
        if suppressed && ack > 0 {
            let since = *self.suppressed_at.get_or_insert(now);
            if now.duration_since(since) >= Duration::from_secs(1) {
                return false;
            }
        } else if self.suppressed_at.take().is_some() {
            self.recovering_until = Some(now + Duration::from_secs(1));
        }
        if ack != self.last_ack || !blocked {
            if let Some(start) = self.blocked_at.take() {
                let elapsed = now.duration_since(start);
                if elapsed >= Duration::from_millis(750) {
                    info!(wait_ms = ?elapsed.as_millis(), pending, ack, probed = self.probed, "Raw EGFX window resumed");
                    self.recovering_until = Some(now + Duration::from_secs(1));
                }
            }
            self.last_ack = ack;
            self.reported = false;
            self.probed = false;
        }
        if !blocked {
            return true;
        }
        let since = *self.blocked_at.get_or_insert(now);
        if now.duration_since(since) < Duration::from_millis(750) {
            return false;
        }
        if !self.reported {
            warn!(
                pending,
                ack, queue, suppressed, "Raw EGFX window waiting for frame ACK"
            );
            self.reported = true;
        }
        !self.probed && !suppressed && ack > 0 && pending < 16
    }

    pub fn probe_sent(&mut self) {
        self.probed = true;
        info!("Raw EGFX sent one recovery frame while waiting for ACK");
    }

    pub fn cap(&self, now: Instant, latency_us: u32) -> u32 {
        let target = ((u64::from(latency_us) * 60 / 1_000_000) as u32 + 2).clamp(3, 16);
        if self.recovering_until.is_some_and(|until| now < until) {
            target.min(4)
        } else {
            target
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_probe_then_wait_for_real_ack_and_limit_burst() {
        let mut f = RawFlow::default();
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        assert!(!f.poll(t, 100, 4, true, false, 0));
        assert!(!f.poll(at(749), 100, 4, true, false, 0));
        assert!(f.poll(at(750), 100, 4, true, false, 0));
        f.probe_sent();
        assert!(!f.poll(at(13000), 100, 5, true, false, 0));
        assert!(f.poll(at(13001), 105, 0, false, false, 0));
        assert_eq!(f.cap(at(13002), 5_665_988), 4);
        assert_eq!(f.cap(at(14100), 40_000), 4);
        assert_eq!(f.cap(at(14100), 300_000), 16);
    }

    #[test]
    fn no_probe_during_suppression_handshake_or_hard_limit() {
        let t = Instant::now();
        for (ack, pending, suppressed) in [(0, 3, false), (9, 16, false), (9, 4, true)] {
            let mut f = RawFlow::default();
            assert!(!f.poll(t, ack, pending, true, suppressed, 0));
            assert!(!f.poll(
                t + Duration::from_secs(3),
                ack,
                pending,
                true,
                suppressed,
                0
            ));
        }
        let mut f = RawFlow::default();
        assert!(f.poll(t, 1, 0, false, true, 0));
        assert!(!f.poll(t + Duration::from_secs(2), 1, 0, false, true, 0));
        assert!(f.poll(t + Duration::from_secs(3), 1, 0, false, false, 0));
    }
}
