//! Sender response to CE (draft-ietf-bpm-stamp-cos-ecn-00 §3.4) and loss.

use super::*;

/// A flight covers all probes sent through the instant feedback arrived.
/// Use monotonic timestamps already recorded for RTT, independent of wire
/// sequence wrap, T1 corrections and eviction from measurement history.
#[derive(Default)]
struct ClassicWindow {
    /// Probes sent at or before this point have already backed off.
    last_backoff: Option<Instant>,
    /// Recovery needs feedback from a probe sent after the last rate decision.
    last_change: Option<Instant>,
    timeout: Duration,
}

impl ClassicWindow {
    /// CE and loss share one boundary. A clean reply cannot consume the
    /// backoff for its flight, and repeated signals cannot extend it.
    fn admit_backoff(&mut self, sent: Instant, now: Instant) -> bool {
        if self.last_backoff.is_some_and(|at| sent <= at) {
            return false;
        }
        // Even at the cap, older clean replies must not undo this decision.
        self.last_backoff = Some(now);
        self.last_change = Some(now);
        true
    }
}

/// Active with `--cos` and ECT0/ECT1.
pub(super) struct CongestionState {
    pub(super) controller: AimdController,
    classic: Option<ClassicWindow>,
}

impl CongestionState {
    pub(super) fn new(params: AimdParams) -> Self {
        Self {
            controller: AimdController::new(params),
            classic: None,
        }
    }

    pub(super) fn classic(params: AimdParams, timeout: Duration) -> Self {
        Self {
            classic: Some(ClassicWindow {
                timeout,
                ..ClassicWindow::default()
            }),
            ..Self::new(params)
        }
    }

    pub(super) fn on_ce(&mut self, sent: Instant, received: Instant) {
        let Some(window) = &mut self.classic else {
            self.controller.on_ce_observed();
            return;
        };
        let admitted = window.admit_backoff(sent, received);
        self.controller.count_ce();
        self.classic_backoff("ce", sent, received, admitted);
    }

    pub(super) fn on_timeout(&mut self, newest_sent: Instant, now: Instant) {
        let Some(window) = &mut self.classic else {
            return;
        };
        let admitted = window.admit_backoff(newest_sent, now);
        let deadline = newest_sent + window.timeout;
        self.classic_backoff("timeout", newest_sent, deadline, admitted);
        if admitted {
            log::info!(
                "Classic ECN reply timeout, current send interval {:?}",
                self.controller.current_interval()
            );
        }
    }

    fn classic_backoff(&mut self, signal: &str, sent: Instant, at: Instant, admitted: bool) {
        let before = self.controller.current_interval();
        if admitted {
            self.controller.back_off();
        }
        // Keep the extra clock read inside the opt-in event. Measure from
        // socket receipt or the newest expired deadline to the rate decision.
        tracing::debug!(
            target: "stamp_suite::congestion",
            signal,
            admitted,
            decision_ns = at.elapsed().as_nanos() as u64,
            probe_age_ns = at.duration_since(sent).as_nanos() as u64,
            before_ns = before.as_nanos() as u64,
            after_ns = self.controller.current_interval().as_nanos() as u64,
            "classic_backoff"
        );
    }

    pub(super) fn on_clean(&mut self, sent: Instant, received: Instant, pending: bool) {
        if let Some(window) = &mut self.classic {
            // Only a timely first reply can earn recovery. Check the deadline
            // here as well because the timeout sweep may not have run yet.
            if !pending
                || !self.controller.is_backed_off()
                || window.last_change.is_some_and(|at| sent <= at)
                || (!window.timeout.is_zero() && received.duration_since(sent) >= window.timeout)
            {
                return;
            }
            window.last_change = Some(received);
        }
        self.controller.on_clean_reply();
    }

    /// Builds the [`CongestionSummary`] for [`StatsSnapshot::with_congestion`].
    pub(super) fn summary(&self) -> CongestionSummary {
        let AimdStats {
            ce_observations,
            backoffs_applied,
            current_interval,
            peak_interval,
            base_interval,
        } = self.controller.stats();
        CongestionSummary {
            ce_replies: ce_observations,
            backoffs_applied,
            current_interval_ms: current_interval.as_secs_f64() * 1000.0,
            max_interval_reached_ms: peak_interval.as_secs_f64() * 1000.0,
            base_interval_ms: base_interval.as_secs_f64() * 1000.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classic(max_ms: u64) -> CongestionState {
        CongestionState::classic(
            AimdParams {
                base_interval: Duration::from_millis(100),
                backoff_factor: 2.0,
                max_interval: Duration::from_millis(max_ms),
                recovery_step: Duration::from_millis(10),
            },
            Duration::from_millis(100),
        )
    }

    #[test]
    fn classic_groups_outstanding_probes_without_extending_the_flight() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut state = classic(800);
        state.on_ce(at(5), at(10));
        state.on_clean(at(4), at(12), true);
        state.on_ce(at(1), at(14)); // delayed first reply for an older probe
        state.on_ce(at(10), at(15)); // tied send and feedback timestamps
        assert_eq!(state.summary().current_interval_ms, 200.0);
        // Sent after the first CE, before the two delayed marks.
        state.on_ce(at(11), at(20));
        assert_eq!(state.summary().current_interval_ms, 400.0);
        assert_eq!(state.summary().ce_replies, 4);
        assert_eq!(state.summary().backoffs_applied, 2);
    }

    #[test]
    fn classic_recovery_needs_fresh_timely_feedback_and_cannot_mask_ce() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut state = classic(800);
        state.on_ce(at(0), at(10));
        state.on_clean(at(11), at(12), false); // retired or additional copy
        state.on_clean(at(13), at(113), true); // timeout sweep pending
        assert_eq!(state.summary().current_interval_ms, 200.0);
        state.on_clean(at(114), at(120), true);
        state.on_clean(at(115), at(121), true);
        assert_eq!(state.summary().current_interval_ms, 190.0);
        // Congestion after a clean observation still requires a response.
        state.on_ce(at(116), at(122));
        assert_eq!(state.summary().current_interval_ms, 380.0);
        state.on_clean(at(121), at(125), true);
        assert_eq!(state.summary().current_interval_ms, 380.0);
        state.on_clean(at(123), at(126), true);
        assert_eq!(state.summary().current_interval_ms, 370.0);
    }

    #[test]
    fn classic_mark_at_cap_still_blocks_stale_recovery() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut state = classic(200);
        state.on_ce(at(0), at(10));
        state.on_ce(at(11), at(20));
        state.on_clean(at(12), at(21), true);
        assert_eq!(state.summary().current_interval_ms, 200.0);
        state.on_clean(at(22), at(23), true);
        state.on_ce(at(11), at(24)); // old CE copy after recovery
        assert_eq!(state.summary().current_interval_ms, 190.0);
        assert_eq!(state.summary().ce_replies, 3);
        assert_eq!(state.summary().backoffs_applied, 1);
    }
}
