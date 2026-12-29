//! Virtual time, equal-size probes and a single FIFO. Feedback is available
//! only after the simulated return trip, including forward queuing delay.

use super::{
    decode, CongestionState, CosObservation, Duration, Instant, Mode, Model, Probe, Window, TIMEOUT,
};
use std::collections::VecDeque;

mod detection;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    Classic,
    Candidate,
    Guarded,
    GuardedSparse,
}

#[derive(Default)]
struct QueueDetector {
    last_suspect_end: Option<Duration>,
    floor: Duration,
}

impl QueueDetector {
    fn detected(&mut self, w: &Window, rtt: Duration) -> bool {
        // Compare within a window so a fixed increase in propagation
        // delay cannot keep an old minimum alive. Require two delayed
        // marks per window, then confirmation in the adjacent window.
        let suspect = w.fraction().is_some()
            && w.longest_marked[1].saturating_sub(w.min_rtt) >= Duration::from_millis(4);
        let confirmed = suspect && self.last_suspect_end == Some(w.end - rtt);
        self.last_suspect_end = suspect.then_some(w.end);
        confirmed
    }
}

struct Receipt {
    sent: Duration,
    at: Duration,
    marked: bool,
}

struct Flow {
    model: Model,
    detector: Option<QueueDetector>,
    first_classic_send: Option<Duration>,
    last: Duration,
    due: Duration,
    windows: VecDeque<Window>,
    receipts: VecDeque<Receipt>,
}

impl Flow {
    fn new(rtt: Duration, count: u32, policy: Policy) -> Self {
        let mut model = Model::new(rtt, count);
        if policy == Policy::Classic {
            // Start the control flow at the same rate, without a fallback penalty.
            model.mode = Mode::Classic(CongestionState::classic(model.params, TIMEOUT));
        }
        Self {
            model,
            detector: match policy {
                Policy::Classic | Policy::Candidate => None,
                Policy::Guarded => Some(QueueDetector::default()),
                Policy::GuardedSparse => Some(QueueDetector {
                    floor: rtt,
                    ..Default::default()
                }),
            },
            first_classic_send: None,
            last: Duration::ZERO,
            due: Duration::ZERO,
            windows: VecDeque::new(),
            receipts: VecDeque::new(),
        }
    }

    fn send(&mut self, reply: Option<(Duration, bool)>, cos: &[CosObservation; 2]) {
        let sent = self.due;
        self.last = sent;
        self.due += self.model.next_probe().1;
        match self.model.mode {
            Mode::Scalable { .. } => {
                if self.windows.back().is_none_or(|w| sent >= w.end) {
                    self.windows.push_back(Window::new(sent, self.model.rtt));
                }
                self.windows.back_mut().unwrap().record(Probe {
                    sent,
                    local: Some(1),
                    first: reply
                        .map(|(delay, marked)| (sent + delay, Some(cos[usize::from(marked)]))),
                });
            }
            Mode::Classic(_) => {
                self.first_classic_send.get_or_insert(sent);
                let (delay, marked) = reply.expect("Classic FIFO cases deliver every packet");
                assert!(delay < TIMEOUT);
                self.receipts.push_back(Receipt {
                    sent,
                    at: sent + delay,
                    marked,
                });
            }
        }
    }

    // Nothing changes the queue between sends. Process feedback lazily
    // up to the next send event, including feedback tied with its deadline.
    fn advance(&mut self, now: Duration, origin: Instant) {
        while self.windows.front().is_some_and(|w| w.closed <= now) {
            let w = self.windows.pop_front().unwrap();
            let fallback = self
                .detector
                .as_mut()
                .and_then(|d| d.detected(&w, self.model.rtt).then_some(d.floor));
            if let Some(floor) = fallback {
                self.model.replace_with_floor(floor);
            } else {
                self.model.observe(&w);
            }
            if matches!(self.model.mode, Mode::Classic(_)) {
                // Pre-switch feedback must never earn Classic recovery.
                self.windows.clear();
            }
            self.extend_wait();
        }
        while self.receipts.front().is_some_and(|r| r.at <= now) {
            let r = self.receipts.pop_front().unwrap();
            let Mode::Classic(classic) = &mut self.model.mode else {
                unreachable!()
            };
            let (sent, received) = (origin + r.sent, origin + r.at);
            classic.on_first_reply(sent, received);
            if r.marked {
                classic.on_ce(sent, received);
            } else {
                classic.on_clean(sent, received, true);
            }
            self.extend_wait();
        }
    }

    fn extend_wait(&mut self) {
        // As in the sender, backoff can extend the current gap. Recovery
        // changes only the next gap, even if several replies became ready.
        self.due = self.due.max(self.last + self.model.next_probe().1);
    }
}

fn observations() -> [CosObservation; 2] {
    [1, 3].map(|ec2| decode(&[0, 4, 0, 4, 0, ec2 << 2, 0x70, 0], None).unwrap())
}

#[test]
fn closed_loop_recovery_uses_actual_send_gaps() {
    let cos = observations();
    let origin = Instant::now();
    for rtt in [Duration::from_millis(16), Duration::from_millis(64)] {
        for count in [8, 64] {
            for warmup in [0, 128] {
                let mut flow = Flow::new(rtt, count, Policy::Candidate);
                let base = rtt / count;
                let mark_at = rtt * warmup;
                let mut slowed = None;
                let mut recovered = None;
                while flow.due < mark_at + rtt * 40 {
                    let now = flow.due;
                    flow.advance(now, origin);
                    if flow.due != now {
                        continue;
                    }
                    let gap = now - flow.last;
                    if now > Duration::ZERO {
                        assert!(gap >= base);
                    }
                    if gap > base {
                        // The last reply from the marked group ties with
                        // the next send. Only that send can move.
                        if slowed.is_none() {
                            assert_eq!(flow.last, mark_at + rtt * 2 - base * 2);
                            slowed = Some(now);
                        }
                    } else if let Some(start) = slowed {
                        recovered = Some(now - start);
                        break;
                    }
                    flow.send(Some((rtt, now == mark_at)), &cos);
                }
                let elapsed = recovered.unwrap();
                eprintln!("rtt={rtt:?} count={count} warmup={warmup} recovered={elapsed:?}");
                let rounds = match (warmup, count) {
                    (0, 8) => 4,
                    (0, 64) => 31,
                    _ => 1,
                };
                assert!((rtt * rounds..rtt * (rounds + 1)).contains(&elapsed));
            }
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Sample {
    delivered: [u32; 2],
    marked: [u32; 2],
    peak_wait: Duration,
    peak_gap: [Duration; 2],
}

fn compete(
    rtt: Duration,
    count: u32,
    policy: Policy,
    first: usize,
) -> ([Sample; 2], Option<Duration>) {
    fifo(rtt, count, policy, first, rtt / count / 2)
}

// Each packet takes one millisecond to transmit. Mark on admission
// when at least two service times are already queued.
fn fifo(
    rtt: Duration,
    count: u32,
    policy: Policy,
    first: usize,
    offset: Duration,
) -> ([Sample; 2], Option<Duration>) {
    let service = Duration::from_millis(1);
    let period = Duration::from_secs(5);
    let origin = Instant::now();
    let cos = observations();
    let mut flows = [
        Flow::new(rtt, count, policy),
        Flow::new(rtt, count, Policy::Classic),
    ];
    flows[1 - first].due = offset;
    let mut samples = [Sample::default(), Sample::default()];
    let mut free = Duration::ZERO;
    loop {
        let now = flows[0].due.min(flows[1].due);
        if now >= period * 3 {
            break;
        }
        for i in [first, 1 - first] {
            let flow = &mut flows[i];
            flow.advance(now, origin);
            if flow.due != now {
                continue;
            }
            let wait = free.saturating_sub(now);
            let marked = wait >= service * 2;
            free = now + wait + service;
            let gap = now - flow.last;
            flow.send(Some((rtt + wait, marked)), &cos);
            // Count departures, excluding warm-up and queued tail packets.
            if (period..period * 3).contains(&free) {
                let s = &mut samples[usize::from(free >= period * 2)];
                s.delivered[i] += 1;
                s.marked[i] += u32::from(marked);
                s.peak_wait = s.peak_wait.max(wait);
                s.peak_gap[i] = s.peak_gap[i].max(gap);
            }
        }
    }
    (samples, flows[0].first_classic_send)
}

#[test]
fn classic_overload_with_different_offsets() {
    for ms in [16u32, 64] {
        let rtt = Duration::from_millis(u64::from(ms));
        for offset in [0, 125, 250, 375, 500, 1000] {
            let (samples, _) = fifo(
                rtt,
                ms * 2,
                Policy::Classic,
                0,
                Duration::from_micros(offset),
            );
            eprintln!("ms={ms} offset={offset} {samples:?}");
            for sample in samples {
                let [a, b] = sample.delivered;
                if matches!(offset, 0 | 1000) {
                    assert!(a.abs_diff(b) <= 1);
                    assert!(sample.peak_gap.iter().all(|&gap| gap < TIMEOUT));
                } else {
                    // A whole 500 µs send interval flips which flow
                    // reaches the cap compared with a fractional offset.
                    let slow = usize::from(offset == 500);
                    assert_eq!(sample.peak_gap[slow], TIMEOUT);
                    assert!(sample.delivered[slow] * 100 < sample.delivered[1 - slow]);
                }
            }
        }
    }
}

#[test]
fn shared_queue_compares_candidate_and_classic_at_multiple_loads() {
    for ms in [16u32, 64] {
        let rtt = Duration::from_millis(u64::from(ms));
        for count in [ms / 4, ms, ms * 2] {
            for first in [0, 1] {
                let (baseline, _) = compete(rtt, count, Policy::Classic, first);
                let (mixed, _) = compete(rtt, count, Policy::Candidate, first);
                eprintln!(
                    "rtt={ms} count={count} first={first} baseline={baseline:?} mixed={mixed:?}"
                );
                for sample in baseline.iter().chain(&mixed) {
                    assert!(sample.delivered.iter().all(|&n| n > 0));
                    assert!(sample.delivered.iter().sum::<u32>() <= 5000);
                    if count < ms {
                        assert_eq!(sample.delivered, [1250; 2]);
                        assert_eq!(sample.peak_wait, Duration::ZERO);
                        assert_eq!(sample.marked, [0; 2]);
                    } else {
                        assert!(sample.marked.iter().sum::<u32>() > 0);
                    }
                }
                // Characterize this candidate's counterexamples. Review
                // these bounds when changing the model or the queue.
                if count == ms {
                    for (control, trial) in baseline.iter().zip(&mixed) {
                        let [a, b] = control.delivered;
                        assert!(a.abs_diff(b) * 10 < a);
                        let [candidate, classic] = trial.delivered;
                        if ms == 16 {
                            // Classic delivers under 5% of its baseline.
                            assert!(classic * 20 < b);
                        } else {
                            assert!(classic > candidate * 3);
                        }
                    }
                } else if count > ms {
                    // Severe overload can starve even one of two Classic
                    // flows. Track instability across consecutive periods.
                    for s in &baseline {
                        assert!(s.delivered[first] * 100 < s.delivered[1 - first]);
                    }
                    if ms == 16 {
                        assert!(mixed[1].delivered[1] * 10 < mixed[0].delivered[1]);
                    }
                }
            }
        }
    }
}
