//! Counterexamples and controls for the offline shared-queue heuristic.

use super::super::probe;
use super::{
    compete, observations, Duration, Flow, Instant, Policy, QueueDetector, Window, TIMEOUT,
};

const RTT: Duration = Duration::from_millis(16);

fn marked_window(index: u32, extra: Duration) -> Window {
    let start = RTT * index;
    let mut w = Window::new(start, RTT);
    w.record(probe(start, RTT, 1));
    w.record(probe(start + RTT / 4, RTT + extra, 3));
    w.record(probe(start + RTT / 2, RTT + Duration::from_millis(8), 3));
    w
}

#[test]
fn two_delayed_marks_require_confirmation_in_the_next_window() {
    let threshold = Duration::from_millis(4);
    let mut detector = QueueDetector::default();
    assert!(!detector.detected(&marked_window(0, threshold), RTT));
    // A single outlier, even with another CE just below threshold.
    let below = threshold - Duration::from_nanos(1);
    assert!(!detector.detected(&marked_window(1, below), RTT));
    assert!(!detector.detected(&marked_window(2, threshold), RTT));
    // Missing window 3 breaks the streak.
    assert!(!detector.detected(&marked_window(4, threshold), RTT));
    assert!(detector.detected(&marked_window(5, threshold), RTT));
}

#[test]
fn unmarked_delay_and_constant_path_changes_do_not_trigger_replacement() {
    let cos = observations();
    let origin = Instant::now();
    for marked in [false, true] {
        let mut flow = Flow::new(RTT, 16, Policy::Guarded);
        for i in 0..96 {
            loop {
                let now = flow.due;
                flow.advance(now, origin);
                if now == flow.due {
                    break;
                }
            }
            let delay = if marked {
                // A step inside one window followed by a fixed longer RTT.
                if i < 10 {
                    RTT
                } else {
                    RTT * 2
                }
            } else {
                // Large recurring delay variations with no forward CE.
                RTT + Duration::from_millis(i % 12)
            };
            flow.send(Some((delay, marked)), &cos);
        }
        flow.advance(flow.last + RTT * 2, origin);
        assert_eq!(flow.model.next_probe().0, 1);
        assert_eq!(flow.first_classic_send, None);
    }
}

#[test]
fn repeated_reverse_delay_can_mimic_a_shared_queue() {
    let mut flow = Flow::new(RTT, 16, Policy::GuardedSparse);
    let cos = observations();
    let origin = Instant::now();
    // Forward CE without any forward queue delay. Two replies per
    // group independently incur 5 ms extra delay on the return path.
    let extra = Duration::from_millis(5);
    let last_reply = RTT * 3 - RTT / 16 + extra;
    while flow.due < last_reply {
        let now = flow.due;
        flow.advance(now, origin);
        assert_eq!(flow.model.next_probe().0, 1);
        if now == flow.due {
            let delayed = matches!(now.as_millis() % 16, 14 | 15);
            flow.send(Some((if delayed { RTT + extra } else { RTT }, true)), &cos);
        }
    }
    flow.advance(last_reply, origin);
    assert_eq!(flow.model.next_probe(), (2, RTT));
}

#[test]
fn a_lost_probe_triggers_one_backoff_at_expiry_without_queue_evidence() {
    let mut flow = Flow::new(RTT, 4, Policy::GuardedSparse);
    let cos = observations();
    let origin = Instant::now();
    flow.send(None, &cos);
    while flow.due < TIMEOUT {
        flow.advance(flow.due, origin);
        assert_eq!(flow.model.next_probe(), (1, RTT / 4));
        flow.send(Some((RTT, false)), &cos);
    }
    assert_eq!(flow.due, TIMEOUT);
    flow.advance(TIMEOUT, origin);
    assert!(flow.windows.is_empty());
    assert_eq!(flow.model.next_probe(), (2, RTT / 2));
    assert_eq!(flow.due, TIMEOUT + RTT / 4);
    flow.send(Some((RTT, false)), &cos);
    flow.advance(flow.due, origin);
    assert_eq!(flow.model.next_probe(), (2, RTT / 2));
    flow.send(Some((RTT, false)), &cos);
    flow.advance(flow.due, origin);
    assert_eq!(
        flow.model.next_probe(),
        (2, RTT / 2 - Duration::from_millis(1))
    );
}

#[test]
fn compare_replacement_intervals_under_identical_offered_load() {
    for ms in [16u32, 64] {
        let rtt = Duration::from_millis(u64::from(ms));
        for count in [ms / 4, ms, ms * 2] {
            for first in [0, 1] {
                let (normal, switch) = compete(rtt, count, Policy::Guarded, first);
                let (sparse, slow_switch) = compete(rtt, count, Policy::GuardedSparse, first);
                eprintln!("ms={ms} count={count} first={first} switch={switch:?} sparse_switch={slow_switch:?} normal={normal:?} sparse={sparse:?}");
                if count < ms {
                    assert_eq!((switch, slow_switch), (None, None));
                    assert_eq!(normal, sparse);
                    assert!(normal.iter().all(|s| s.delivered == [1250; 2]));
                    continue;
                }
                // Measure the first actual ECT(0) send, including any
                // extension of the pending wait by the new controller.
                assert!(switch.unwrap() >= rtt * 2);
                assert!(slow_switch.unwrap() > switch.unwrap());
                assert!(slow_switch.unwrap() < rtt * 10);
                for (a, b) in normal.iter().zip(&sparse) {
                    let [candidate, peer] = a.delivered;
                    let [sparse_candidate, sparse_peer] = b.delivered;
                    assert!(sparse_peer > sparse_candidate * 10);
                    if count == ms {
                        assert!(sparse_peer > peer);
                        if ms == 16 {
                            assert!(candidate > peer * 10);
                        } else {
                            assert!(candidate.abs_diff(peer) * 10 < peer);
                        }
                    }
                }
            }
        }
    }
}
