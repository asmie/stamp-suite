//! Reordered reply bursts on an uncongested forward path.

use super::{observations, CosObservation, Duration, Flow, Instant, Mode, Policy, ReplyCopy};

const MS: Duration = Duration::from_millis(1);
const SLOTS: u32 = 16;

fn reply(delay: Duration, reverse_ce: bool) -> ReplyCopy {
    ReplyCopy { delay, reverse_ce }
}

#[test]
fn classic_handles_overtaking_replies_and_tied_marks_in_arrival_order() {
    let origin = Instant::now();
    let cos = observations();
    let mut flow = Flow::new(MS * 16, 4, Policy::Classic);
    flow.send_burst(false, &[reply(MS * 28, true), reply(MS * 18, false)], &cos);
    // Sent at 4 ms. Both copies overtake the original probe's late
    // reverse CE. The second reports CE in both directions.
    flow.send_burst(true, &[reply(MS * 16, false), reply(MS * 16, true)], &cos);
    let order: Vec<_> = flow.receipts.iter().map(|r| (r.at, r.first)).collect();
    assert_eq!(
        order,
        [
            (MS * 18, true),
            (MS * 20, true),
            (MS * 20, false),
            (MS * 28, false)
        ]
    );
    for (at, marks) in [(18, 0), (20, 2), (28, 3)] {
        flow.advance(MS * at, origin);
        let Mode::Classic(state) = &flow.model.mode else {
            unreachable!()
        };
        let summary = state.summary();
        assert_eq!(summary.ce_replies, marks);
        assert_eq!(summary.backoffs_applied, u64::from(marks != 0));
    }
    assert_eq!(flow.model.next_probe(), (2, MS * 8));
    assert!(flow.receipts.is_empty());
}

#[test]
fn classic_backs_off_on_reverse_ce_after_a_clean_first_copy() {
    let origin = Instant::now();
    let mut flow = Flow::new(MS * 16, 1, Policy::Classic);
    flow.send_burst(
        false,
        &[
            reply(MS * 18, true),
            reply(MS * 16, false),
            reply(MS * 19, true),
        ],
        &observations(),
    );
    flow.advance(MS * 16, origin);
    assert_eq!(flow.model.next_probe(), (2, MS * 16));
    flow.advance(MS * 19, origin);
    assert_eq!(flow.model.next_probe(), (2, MS * 32));
}

#[test]
fn reordered_bursts_contribute_one_forward_outcome_per_probe() {
    let origin = Instant::now();
    let cos = observations();
    let mut flow = Flow::new(MS * 16, 2, Policy::Guarded);
    flow.send_burst(true, &[reply(MS * 80, false), reply(MS * 56, true)], &cos);
    for _ in 0..4 {
        flow.send_burst(false, &[reply(MS * 16, true)], &cos);
    }
    // The second window has all its replies at 40 ms. Its clean
    // feedback must wait for the first window's last outcome at 56 ms.
    assert_eq!(flow.due, MS * 40);
    flow.advance(flow.due, origin);
    assert_eq!(flow.windows.len(), 3);
    assert_eq!(flow.windows[0].fraction(), Some(0.5));
    assert_eq!(flow.windows[1].fraction(), Some(0.0));
    for window in flow.windows.iter().take(2) {
        assert_eq!(window.sent, 2);
        assert_eq!(window.closed, MS * 56);
    }
    assert_eq!(flow.model.next_probe(), (1, MS * 8));
    for _ in 0..2 {
        flow.send_burst(false, &[reply(MS * 16, true)], &cos);
        flow.advance(flow.due, origin);
    }
    assert_eq!(flow.windows.len(), 1);
    assert_eq!(flow.windows[0].end, MS * 64);
    assert_eq!(flow.model.next_probe(), (1, MS * 8));
    // The marked window extended the pending send before recovery.
    assert!(flow.due > MS * 56);
}

#[derive(Clone, Copy, Debug)]
enum Delay {
    WholeBurst,
    FirstTwo,
}

// One slot is the initial probe interval. In the first two windows
// forward CE occupies slots 0 and 1, with no forward queue delay.
// Sweep four consecutive slots of return delay across this pattern.
fn trial(
    cos: &[CosObservation; 2],
    rtt: Duration,
    phase: u32,
    extra: Duration,
    delay: Delay,
    forward_ce: bool,
    reverse_ce: bool,
) -> Option<Duration> {
    let origin = Instant::now();
    let mut flow = Flow::new(rtt, SLOTS, Policy::Guarded);
    while flow.due < rtt * 8 {
        let now = flow.due;
        flow.advance(now, origin);
        if flow.due != now {
            continue;
        }
        let slot = (now.as_nanos() / (rtt / SLOTS).as_nanos()) as u32 % SLOTS;
        let active = now < rtt * 2;
        let marked = active && forward_ce && slot < 2;
        let delayed = active && (slot + SLOTS - phase) % SLOTS < 4;
        let copies = [0, 1, 2].map(|i| {
            let affected = delayed && (i < 2 || matches!(delay, Delay::WholeBurst));
            let wait = if affected { extra } else { Duration::ZERO };
            reply(rtt + MS * i + wait, reverse_ce && delayed)
        });
        flow.send_burst(marked, &copies, cos);
        if flow.first_classic_send.is_some() {
            break;
        }
    }
    if !forward_ce {
        assert_eq!(flow.model.next_probe(), (1, rtt / SLOTS));
        assert_eq!(flow.due, rtt * 8);
    }
    flow.first_classic_send
}

#[test]
fn measure_false_classic_switches_across_reverse_burst_phases() {
    let cos = observations();
    for rtt in [MS * 16, MS * 64] {
        for delay in [Delay::WholeBurst, Delay::FirstTwo] {
            for extra in [Duration::ZERO, MS * 3, MS * 4, MS * 8] {
                let mut switches = Vec::new();
                for phase in 0..SLOTS {
                    let run =
                        |forward, reverse| trial(&cos, rtt, phase, extra, delay, forward, reverse);
                    assert_eq!(run(false, true), None);
                    let switch = run(true, false);
                    assert_eq!(run(true, true), switch);
                    // Only three phases cover both forward marks.
                    // When copy three overtakes, it adds just 2 ms.
                    let expected = matches!(delay, Delay::WholeBurst)
                        && extra >= MS * 4
                        && matches!(phase, 0 | 14 | 15);
                    assert_eq!(
                        switch.is_some(),
                        expected,
                        "{rtt:?} {delay:?} {extra:?} phase={phase}"
                    );
                    if let Some(at) = switch {
                        assert!((rtt * 3..rtt * 4).contains(&at));
                        switches.push((phase, at));
                    }
                }
                eprintln!("rtt={rtt:?} delay={delay:?} extra={extra:?} switches={switches:?}");
            }
        }
    }
}
