//! Sender response to CE (draft-ietf-bpm-stamp-cos-ecn-00 §3.4) and loss.

use super::*;

/// Last 64 completed probes in observation order. One bit per outcome,
/// newest at the low end. A set bit means the first reply timed out.
#[derive(Default)]
struct PathEstimate {
    timeouts: u64,
    samples: u32,
    srtt_ns: u64,
}

impl PathEstimate {
    fn answered(&mut self, rtt: Duration) {
        self.timeouts <<= 1;
        self.samples = (self.samples + 1).min(u64::BITS);
        // Only samples below the configured timeout (at most 255 s)
        // enter this filter. Use 1/8 weight and round to nearest ns.
        // Reserve zero for no estimate, even on a coarse local clock.
        let sample = (rtt.as_nanos() as u64).max(1);
        self.srtt_ns = if self.srtt_ns == 0 {
            sample
        } else {
            (7 * self.srtt_ns + sample + 4) / 8
        };
    }

    fn expired(&mut self, count: u32) {
        // A sweep can retire more than the entire window at once.
        if count >= u64::BITS {
            self.timeouts = u64::MAX;
            self.samples = u64::BITS;
        } else {
            self.timeouts = (self.timeouts << count) | ((1u64 << count) - 1);
            self.samples = (self.samples + count).min(u64::BITS);
        }
    }

    /// A local pacing heuristic, in seconds per probe. With a timeout
    /// fraction p, target at most 1/sqrt(p) probes per smoothed RTT.
    /// No square root on clean traffic or before the first RTT sample.
    fn interval_floor(&self) -> Duration {
        if self.timeouts == 0 || self.srtt_ns == 0 {
            return Duration::ZERO;
        }
        let fraction = f64::from(self.timeouts.count_ones()) / f64::from(self.samples);
        Duration::from_nanos((self.srtt_ns as f64 * fraction.sqrt()).ceil() as u64)
    }
}

enum Signal {
    Ce,
    Timeout,
}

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
    path: PathEstimate,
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

    fn back_off(
        &mut self,
        controller: &mut AimdController,
        signal: Signal,
        sent: Instant,
        now: Instant,
    ) {
        let admitted = self.admit_backoff(sent, now);
        let before = controller.current_interval();
        if admitted {
            controller.back_off(self.path.interval_floor());
        }
        let (name, at) = match signal {
            Signal::Ce => ("ce", now),
            Signal::Timeout => ("timeout", sent + self.timeout),
        };
        // Keep the extra clock read inside the opt-in event. Measure from
        // socket receipt or the newest expired deadline to the rate decision.
        tracing::debug!(
            target: "stamp_suite::congestion",
            signal = name,
            admitted,
            decision_ns = at.elapsed().as_nanos() as u64,
            probe_age_ns = at.duration_since(sent).as_nanos() as u64,
            srtt_ns = self.path.srtt_ns,
            recent_probes = self.path.samples,
            recent_timeouts = self.path.timeouts.count_ones(),
            before_ns = before.as_nanos() as u64,
            after_ns = controller.current_interval().as_nanos() as u64,
            "classic_backoff"
        );
        if admitted && matches!(signal, Signal::Timeout) {
            log::info!(
                "Classic ECN reply timeout, current send interval {:?}",
                controller.current_interval()
            );
        }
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

    pub(super) fn on_first_reply(&mut self, sent: Instant, received: Instant) {
        let Some(window) = &mut self.classic else {
            return;
        };
        if let Some(rtt) = received
            .checked_duration_since(sent)
            .filter(|rtt| *rtt < window.timeout)
        {
            window.path.answered(rtt);
        }
    }

    pub(super) fn on_ce(&mut self, sent: Instant, received: Instant) {
        let Some(window) = &mut self.classic else {
            self.controller.on_ce_observed();
            return;
        };
        self.controller.count_ce();
        window.back_off(&mut self.controller, Signal::Ce, sent, received);
    }

    pub(super) fn on_timeout(&mut self, expired: pending::Expired, now: Instant) {
        if let Some(window) = &mut self.classic {
            // Group rate decisions by flight, but count every real expiry.
            window.path.expired(expired.count);
            window.back_off(
                &mut self.controller,
                Signal::Timeout,
                expired.newest_sent,
                now,
            );
        }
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
    fn recent_timeouts_roll_out_and_large_sweeps_saturate() {
        let mut path = PathEstimate::default();
        path.expired(1);
        assert_eq!(path.interval_floor(), Duration::ZERO); // No RTT yet.
        for _ in 0..3 {
            path.answered(Duration::from_millis(80));
        }
        assert_eq!(path.interval_floor(), Duration::from_millis(40));
        path.expired(u32::MAX);
        assert_eq!(path.interval_floor(), Duration::from_millis(80));
        path.expired(64);
        for _ in 0..63 {
            path.answered(Duration::from_millis(80));
        }
        assert_eq!(path.interval_floor(), Duration::from_millis(10));
        path.answered(Duration::from_millis(80));
        assert_eq!(path.interval_floor(), Duration::ZERO);
    }

    #[test]
    fn measured_backoff_counts_grouped_losses_and_caps_a_single_change() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut state = CongestionState::classic(
            AimdParams {
                base_interval: Duration::from_millis(1),
                backoff_factor: 2.0,
                max_interval: Duration::from_millis(60),
                recovery_step: Duration::from_millis(1),
            },
            Duration::from_secs(1),
        );
        // One 64 ms sample, then 128 ms twice yields 79 ms.
        state.on_first_reply(at(0), at(64));
        state.on_first_reply(at(1), at(129));
        state.on_first_reply(at(2), at(130));
        state.on_first_reply(at(5), at(4)); // invalid local timing
        state.on_first_reply(at(6), at(1006)); // exactly at expiry
        let expired = |ms, count| pending::Expired {
            newest_sent: at(ms),
            count,
        };
        state.on_timeout(expired(3, 1), at(1003));
        assert_eq!(
            state.controller.current_interval(),
            Duration::from_micros(39_500)
        );
        state.on_timeout(expired(5, 2), at(1005));
        let path = &state.classic.as_ref().unwrap().path;
        assert_eq!((path.timeouts.count_ones(), path.samples), (3, 6));
        assert_eq!(
            state.controller.current_interval(),
            Duration::from_micros(39_500)
        );
        state.on_ce(at(1006), at(1007));
        assert_eq!(state.summary().current_interval_ms, 60.0);
        assert_eq!(state.summary().max_interval_reached_ms, 60.0);
        assert_eq!(state.summary().backoffs_applied, 2);
    }

    #[test]
    fn classic_ce_uses_current_rtt_and_recent_timeouts_without_weakening_aimd() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for (rtt, expected_ms) in [(80, 400.0), (800, 600.0)] {
            let mut state = classic(600);
            state.classic.as_mut().unwrap().timeout = Duration::from_secs(1);
            state.on_timeout(
                pending::Expired {
                    newest_sent: start,
                    count: 3,
                },
                at(1000),
            );
            // With no RTT yet, only the configured multiplication applies.
            assert_eq!(state.summary().current_interval_ms, 200.0);
            state.on_first_reply(at(1001), at(1001 + rtt));
            state.on_ce(at(1001), at(1001 + rtt));
            // Short RTT leaves AIMD in charge. The longer RTT takes
            // the interval above the doubled 400 ms and up to the cap.
            assert_eq!(state.summary().current_interval_ms, expected_ms);
            assert_eq!(state.summary().backoffs_applied, 2);
        }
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
