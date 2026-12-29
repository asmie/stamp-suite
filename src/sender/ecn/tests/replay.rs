//! Offline, equal-size probes with one expected reply. The candidate
//! controller never selects a codepoint or an interval for a live socket.

use super::{decode, CosObservation, Ect1FeedbackSummary};
use crate::{rate_control::AimdParams, sender::CongestionState};
use std::time::{Duration, Instant};

mod closed_loop;

const TIMEOUT: Duration = Duration::from_secs(1);

// Input is in send order. Admission and duplicate suppression have already
// selected the first reply. Its CoS field can still be unusable.
#[derive(Clone, Copy)]
struct Probe {
    sent: Duration,
    local: Option<u8>,
    first: Option<(Duration, Option<CosObservation>)>,
}

struct Window {
    end: Duration,
    closed: Duration,
    sent: u64,
    feedback: Ect1FeedbackSummary,
    min_rtt: Duration,
    longest_marked: [Duration; 2],
}

impl Window {
    fn new(sent: Duration, rtt: Duration) -> Self {
        let index = u32::try_from(sent.as_nanos() / rtt.as_nanos()).unwrap();
        let end = rtt * (index + 1);
        Self {
            end,
            closed: end,
            sent: 0,
            min_rtt: Duration::MAX,
            longest_marked: [Duration::ZERO; 2],
            feedback: Ect1FeedbackSummary {
                timeout_secs: TIMEOUT.as_secs() as u8,
                ..Default::default()
            },
        }
    }

    fn record(&mut self, probe: Probe) {
        assert!(probe.sent < self.end);
        self.sent += 1;
        let deadline = probe.sent + TIMEOUT;
        if let Some((at, cos)) = probe.first {
            self.closed = self.closed.max(at.min(deadline));
            let rtt = at - probe.sent;
            let before = self.feedback.ce_marked;
            self.feedback.record(rtt, probe.local, cos);
            self.min_rtt = self.min_rtt.min(rtt);
            if self.feedback.ce_marked > before {
                let [longest, second] = self.longest_marked;
                self.longest_marked = [longest.max(rtt), second.max(longest.min(rtt))];
            }
        } else {
            self.closed = self.closed.max(deadline);
        }
        self.feedback.snapshot_missing(self.sent);
    }

    fn fraction(&self) -> Option<f64> {
        let f = &self.feedback;
        let eligible = f.unchanged + f.ce_marked;
        if eligible == 0 || f.missing + f.unavailable + f.bleaching + f.remarked != 0 {
            return None;
        }
        Some(f.ce_marked as f64 / eligible as f64)
    }
}

/// Half-open send windows anchored at trace time zero. Skip idle periods
/// and retire in send order even when a later group finishes first.
fn windows(probes: &[Probe], rtt: Duration) -> impl Iterator<Item = Window> + '_ {
    assert!(!rtt.is_zero());
    assert!(probes.is_sorted_by_key(|p| p.sent));
    let mut probes = probes.iter().copied().peekable();
    let mut previous = Duration::ZERO;
    std::iter::from_fn(move || {
        let mut window = Window::new(probes.peek()?.sent, rtt);
        while let Some(p) = probes.next_if(|p| p.sent < window.end) {
            window.record(p);
        }
        window.closed = window.closed.max(previous);
        previous = window.closed;
        Some(window)
    })
}

enum Mode {
    Scalable { alpha: f64, gap: Duration },
    Classic(CongestionState),
}

struct Model {
    rtt: Duration,
    params: AimdParams,
    mode: Mode,
}

// Model one additional probe per reference RTT.
fn additive_rate_gap(rtt: Duration, gap: Duration) -> Duration {
    let rate = rtt.as_secs_f64() / gap.as_secs_f64();
    rtt.div_f64(rate + 1.0)
}

impl Model {
    fn new(rtt: Duration, probes_per_rtt: u32) -> Self {
        let gap = rtt / probes_per_rtt;
        let params = AimdParams {
            base_interval: gap,
            backoff_factor: 2.0,
            max_interval: TIMEOUT,
            recovery_step: Duration::from_millis(1),
        };
        Self {
            rtt,
            params,
            mode: Mode::Scalable { alpha: 1.0, gap },
        }
    }

    fn next_probe(&self) -> (u8, Duration) {
        match &self.mode {
            Mode::Scalable { gap, .. } => (1, *gap),
            Mode::Classic(state) => (2, state.controller.current_interval()),
        }
    }

    fn observe(&mut self, w: &Window) {
        let Mode::Scalable { alpha, gap } = &mut self.mode else {
            return; // Windows still in flight at replacement cannot undo it.
        };
        let Some(fraction) = w.fraction() else {
            self.replace();
            return;
        };
        // RFC 8257 §§3.3–3.4, applied to a rate at fixed RTT. A reduction
        // in rate requires dividing the interval by the retained fraction.
        *alpha += (fraction - *alpha) / 16.0;
        *gap = if fraction > 0.0 {
            gap.div_f64(1.0 - *alpha / 2.0)
                .max(*gap + Duration::from_nanos(1))
                .min(self.params.max_interval)
        } else {
            additive_rate_gap(self.rtt, *gap).max(self.params.base_interval)
        };
    }

    // Both administrative replacement and incomplete feedback take one
    // conservative step from the current interval. Never restart at base.
    fn replace(&mut self) {
        self.replace_with_floor(Duration::ZERO);
    }

    fn replace_with_floor(&mut self, floor: Duration) {
        if let Mode::Scalable { gap, .. } = self.mode {
            let mut classic = CongestionState::classic(self.params, TIMEOUT);
            classic
                .controller
                .back_off(gap.mul_f64(self.params.backoff_factor).max(floor));
            self.mode = Mode::Classic(classic);
        }
    }
}

fn probe(sent: Duration, delay: Duration, ec2: u8) -> Probe {
    let cos = decode(&[0, 4, 0, 4, 0, ec2 << 2, 0x70, 0], None).unwrap();
    Probe {
        sent,
        local: Some(1),
        first: Some((sent + delay, Some(cos))),
    }
}

fn sample(rtt: Duration, count: u32, marks: u32) -> Window {
    let probes: Vec<_> = (0..count)
        .map(|i| probe(rtt * i / count, rtt, if i < marks { 3 } else { 1 }))
        .collect();
    let mut groups = windows(&probes, rtt);
    let window = groups.next().unwrap();
    assert!(groups.next().is_none());
    window
}

#[test]
fn send_windows_preserve_order_and_skip_idle_time() {
    let ms = Duration::from_millis;
    let probes = [
        probe(ms(0), ms(50), 3),
        probe(ms(9), ms(3), 1),
        probe(ms(10), ms(1), 1),
        probe(ms(100), ms(1), 3),
    ];
    let trace: Vec<_> = windows(&probes, ms(10))
        .map(|w| (w.closed, w.fraction()))
        .collect();
    assert_eq!(
        trace,
        [
            (ms(50), Some(0.5)),
            (ms(50), Some(0.0)),
            (ms(110), Some(1.0))
        ]
    );
    assert!(windows(&[], ms(10)).next().is_none());
}

#[test]
fn proportional_backoff_and_recovery_follow_complete_windows() {
    for rtt in [Duration::from_millis(16), Duration::from_millis(64)] {
        for count in [8, 64] {
            let clean = sample(rtt, count, 0);
            let sparse = sample(rtt, count, 1);
            let marked = sample(rtt, count, count);
            assert_eq!(sparse.fraction(), Some(1.0 / f64::from(count)));
            let mut model = Model::new(rtt, count);
            let base = rtt / count;
            // Compare against the closed form after a clean warm-up.
            for _ in 0..128 {
                model.observe(&clean);
            }
            assert_eq!(model.next_probe(), (1, base));
            model.observe(&sparse);
            let alpha = (15.0_f64 / 16.0).powi(129) + 1.0 / (16.0 * f64::from(count));
            let reduced = base.div_f64(1.0 - alpha / 2.0);
            assert_eq!(model.next_probe(), (1, reduced));
            assert!(reduced > base);
            model.observe(&clean);
            assert_eq!(model.next_probe(), (1, base));

            model.observe(&marked);
            assert!(model.next_probe().1 > reduced);
            for _ in 0..32 {
                let gap = model.next_probe().1;
                model.observe(&marked);
                assert!(model.next_probe().1 >= gap);
            }
            assert_eq!(model.next_probe(), (1, TIMEOUT));
        }
    }
}

#[test]
fn cold_start_recovery_depends_on_rate() {
    // Fixed input trace. Measure elapsed time from the first marked
    // decision until the proposed interval returns to its starting value.
    let rtt = Duration::from_millis(16);
    for (count, recovery_rounds) in [(8, 4), (64, 31)] {
        let mut model = Model::new(rtt, count);
        let start = model.next_probe();
        let probes: Vec<_> = (0..count * 33)
            .map(|i| probe(start.1 * i, rtt, if i == 0 { 3 } else { 1 }))
            .collect();
        let mut groups = windows(&probes, rtt);
        let marked = groups.next().unwrap();
        model.observe(&marked);
        assert!(model.next_probe().1 > start.1);
        let recovered = groups
            .find(|window| {
                model.observe(window);
                model.next_probe() == start
            })
            .unwrap();
        assert_eq!(recovered.closed - marked.closed, rtt * recovery_rounds);
    }
}

#[test]
fn one_lost_probe_blocks_recovery_from_a_later_complete_window() {
    let rtt = Duration::from_millis(40);
    let probes = [
        Probe {
            sent: Duration::ZERO,
            local: Some(1),
            first: None,
        },
        probe(rtt, rtt, 1),
    ];
    let mut model = Model::new(rtt, 1);
    for w in windows(&probes, rtt) {
        assert_eq!(w.closed, TIMEOUT);
        model.observe(&w);
        assert_eq!(model.next_probe(), (2, rtt * 2));
    }
}

#[test]
fn incomplete_feedback_replaces_scalable_control_without_restarting_at_base() {
    let rtt = Duration::from_millis(40);
    let first = probe(Duration::ZERO, rtt, 3);
    let clean = probe(rtt / 2, rtt, 1);
    for invalid in [
        Probe {
            first: None,
            ..clean
        },
        probe(clean.sent, TIMEOUT, 1),
        probe(clean.sent, TIMEOUT + rtt, 3),
        Probe {
            first: Some((clean.sent + rtt, None)),
            ..clean
        },
        Probe {
            local: None,
            ..clean
        },
        probe(clean.sent, rtt, 0),
        probe(clean.sent, rtt, 2),
    ] {
        let mut model = Model::new(rtt, 2);
        model.observe(&sample(rtt, 2, 2));
        assert_eq!(model.next_probe(), (1, rtt));
        let w = windows(&[first, invalid], rtt).next().unwrap();
        assert_eq!(w.fraction(), None);
        assert_eq!(
            w.closed,
            clean.sent + if w.feedback.missing > 0 { TIMEOUT } else { rtt }
        );
        model.observe(&w);
        assert_eq!(model.next_probe(), (2, rtt * 2));
        model.observe(&sample(rtt, 2, 0));
        assert_eq!(model.next_probe(), (2, rtt * 2));
    }
}

#[test]
fn administrative_replacement_preserves_classic_flight_grouping() {
    let rtt = Duration::from_millis(40);
    let mut model = Model::new(rtt, 4);
    model.replace();
    model.replace();
    assert_eq!(model.next_probe(), (2, rtt / 2));
    let Mode::Classic(state) = &mut model.mode else {
        unreachable!()
    };
    let sent = Instant::now();
    state.on_ce(sent, sent + rtt);
    state.on_ce(sent + rtt / 2, sent + rtt * 2);
    assert_eq!(state.summary().ce_replies, 2);
    assert_eq!(model.next_probe(), (2, rtt));
}
