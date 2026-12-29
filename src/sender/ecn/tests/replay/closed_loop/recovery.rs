//! Compare Classic recovery laws without changing the live sender.

use super::{fifo, observations, Duration, Flow, Instant, Policy, Sample, PERIOD, TIMEOUT};

const OFFSETS_US: [u64; 6] = [0, 125, 250, 375, 500, 1000];

// Track controller state at feedback time. A one-second send gap can
// outlast the decision that scheduled it, even across a period boundary.
#[derive(Default)]
pub(super) struct CapTime {
    since: Option<Duration>,
    pub(super) elapsed: [Duration; 2],
}

impl CapTime {
    pub(super) fn update(&mut self, at: Duration, capped: bool) {
        if capped {
            self.since.get_or_insert(at);
        } else if let Some(start) = self.since.take() {
            for (elapsed, left) in self.elapsed.iter_mut().zip([PERIOD, PERIOD * 2]) {
                *elapsed += at.min(left + PERIOD).saturating_sub(start.max(left));
            }
        }
    }
}

#[test]
fn cap_time_clips_warmup_and_splits_spans_at_period_boundaries() {
    let mut cap = CapTime::default();
    let second = Duration::from_secs(1);
    cap.update(PERIOD - second, true);
    cap.update(PERIOD + second, true);
    cap.update(PERIOD + second * 2, false);
    cap.update(PERIOD * 2 - second, true);
    cap.update(PERIOD * 2 + second, false);
    cap.update(PERIOD * 3 - second, true);
    cap.update(PERIOD * 3, false);
    assert_eq!(cap.elapsed, [second * 3, second * 2]);
}

#[test]
fn additive_rate_recovery_needs_a_fresh_clean_flight() {
    let origin = Instant::now();
    let cos = observations();
    let ms = Duration::from_millis(1);
    let rtt = ms * 6;
    let mut flow = Flow::new(rtt, 6, Policy::ClassicRate);
    // CE doubles the gap to 2 ms (three probes per RTT). All five
    // clean replies still in flight at that decision must be ignored.
    for i in 0..6 {
        flow.send(Some((rtt, i == 0)), &cos);
    }
    flow.advance(rtt, origin);
    assert_eq!(flow.due, ms * 7);
    for _ in 0..3 {
        flow.advance(flow.due, origin);
        assert_eq!(flow.model.next_probe(), (2, ms * 2));
        flow.send(Some((rtt, false)), &cos);
    }
    // Replies at 13, 15 and 17 ms together earn just one more probe
    // per RTT. They cannot shorten an already scheduled wait.
    flow.advance(ms * 17, origin);
    assert_eq!(flow.model.next_probe(), (2, rtt / 4));
    assert_eq!(flow.due, ms * 13);
}

fn check_interval_overload(sample: &Sample, offset: u64) {
    let [a, b] = sample.delivered;
    if matches!(offset, 0 | 1000) {
        assert!(a.abs_diff(b) <= 1);
        assert!(sample.peak_gap.iter().all(|&gap| gap < TIMEOUT));
        assert_eq!(sample.at_cap, [Duration::ZERO; 2]);
    } else {
        // A whole 500 µs send interval flips which flow reaches
        // the cap compared with a fractional offset.
        let slow = usize::from(offset == 500);
        assert_eq!(sample.peak_gap[slow], TIMEOUT);
        assert!(sample.delivered[slow] * 100 < sample.delivered[1 - slow]);
        assert!((Duration::from_secs(1)..=PERIOD).contains(&sample.at_cap[slow]));
        assert_eq!(sample.at_cap[1 - slow], Duration::ZERO);
    }
}

#[test]
fn compare_classic_recovery_across_start_offsets() {
    for ms in [16u32, 64] {
        let rtt = Duration::from_millis(u64::from(ms));
        for count in [ms / 4, ms, ms * 2] {
            for offset in OFFSETS_US {
                let run =
                    |policy| fifo(rtt, count, [policy; 2], 0, Duration::from_micros(offset)).0;
                let interval = run(Policy::Classic);
                let rate = run(Policy::ClassicRate);
                eprintln!(
                    "ms={ms} count={count} offset_us={offset} interval={interval:?} rate={rate:?}"
                );
                for (control, trial) in interval.iter().zip(&rate) {
                    assert_eq!(trial.at_cap, [Duration::ZERO; 2]);
                    if count < ms {
                        assert_eq!(control, trial);
                        assert_eq!(trial.delivered, [1250; 2]);
                        assert_eq!(trial.marked, [0; 2]);
                        continue;
                    }
                    if count > ms {
                        check_interval_overload(control, offset);
                    }
                    // Guard both shares and total delivery. An idle
                    // queue alone would also give low peak waits.
                    let [a, b] = trial.delivered;
                    assert!((3200..=5000).contains(&(a + b)));
                    assert!(a.min(b) * 3 > a + b);
                    assert!(trial.peak_wait < Duration::from_millis(7));
                    assert!(trial.peak_wait * 2 < control.peak_wait);
                    assert!(trial.marked.iter().sum::<u32>() > 0);
                }
            }
        }
    }
}

#[test]
fn mixed_classic_recovery_can_still_starve_either_sender() {
    for ms in [16u32, 64] {
        let rtt = Duration::from_millis(u64::from(ms));
        for offset in OFFSETS_US {
            for first in [0, 1] {
                let (samples, _) = fifo(
                    rtt,
                    ms * 2,
                    [Policy::Classic, Policy::ClassicRate],
                    first,
                    Duration::from_micros(offset),
                );
                eprintln!("ms={ms} offset_us={offset} first={first} mixed={samples:?}");
                for sample in samples {
                    let [interval, rate] = sample.delivered;
                    if ms == 64 {
                        assert!(rate * 20 < interval);
                    } else if matches!(offset, 0 | 500 | 1000)
                        || (matches!(offset, 250 | 375) && first == 0)
                    {
                        assert!(interval * 100 < rate);
                    } else {
                        assert!(interval > rate);
                    }
                }
            }
        }
    }
}
