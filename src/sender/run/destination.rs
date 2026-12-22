//! Per-IP packet budgets and Type 12 completion waits within a sender group.

use super::SenderRun;
use std::{
    collections::HashMap,
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{watch, Mutex, OwnedMutexGuard};

/// Charge one outbound datagram and all requested copies. Rounding the
/// whole exchange up once avoids undercharging fractional nanoseconds.
/// At most 65,536 packets fit comfortably in a u64 after scaling.
pub(super) fn packet_gap(pps: NonZeroU32, replies: u16) -> Duration {
    let packets = 1 + u64::from(replies);
    Duration::from_nanos((packets * 1_000_000_000).div_ceil(u64::from(pps.get())))
}

type Completion = watch::Receiver<Option<Instant>>;
type Queue = Arc<Mutex<Option<Completion>>>;
pub(super) type Turn = OwnedMutexGuard<Option<Completion>>;

/// One reusable channel per member. Only the head of the FIFO watches
/// the last successful sender, even for a large inventory.
pub(super) struct Destination {
    queue: Queue,
    completion: watch::Sender<Option<Instant>>,
    turn: Option<Turn>,
}

impl Destination {
    fn new(queue: Queue) -> Self {
        Self {
            queue,
            completion: watch::Sender::new(None),
            turn: None,
        }
    }

    pub(super) fn group(runs: &mut [SenderRun]) {
        let mut first = HashMap::new();
        for run in runs {
            let waits_for_copies = run.conf.reflected_control_count != 0
                && (run.measurements.burst.is_some() || run.conf.reflected_control_no_ext_hdr);
            if run.conf.destination_pps == 0 && !waits_for_copies {
                continue;
            }
            // All members of a group use the same configured scope.
            let ip = run.conf.remote_ip().to_canonical();
            match first.entry(ip) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(run);
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let peer = slot
                        .get_mut()
                        .destination
                        .get_or_insert_with(|| Self::new(Queue::default()));
                    run.destination = Some(Self::new(peer.queue.clone()));
                }
            }
        }
    }

    pub(super) fn acquire(&self) -> impl std::future::Future<Output = Turn> + use<> {
        let queue = self.queue.clone();
        async move {
            let mut turn = queue.lock_owned().await;
            if let Some(last) = turn.as_mut() {
                loop {
                    let Some(end) = *last.borrow_and_update() else {
                        break;
                    };
                    if end <= Instant::now() {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep_until(end.into()) => {},
                        result = last.changed() => {
                            if result.is_err() {
                                // A finished member can leave a burst in flight.
                                tokio::time::sleep_until(end.into()).await;
                                break;
                            }
                        }
                    }
                }
            }
            turn
        }
    }

    pub(super) fn reserve(&mut self, turn: Turn) {
        self.turn = Some(turn);
    }

    pub(super) fn cancel(&mut self) {
        self.turn = None;
    }

    pub(super) fn finish(&mut self, sent: bool, deadline: Option<Instant>) {
        let mut turn = self.turn.take().expect("grouped send requires a turn");
        if sent {
            self.completion.send_replace(deadline);
            *turn = Some(self.completion.subscribe());
        }
    }

    pub(super) fn update(&self, deadline: Option<Instant>) {
        self.completion.send_if_modified(|previous| {
            if *previous == deadline {
                return false;
            }
            *previous = deadline;
            true
        });
    }
}

#[test]
fn destination_budget_rounds_up_once_and_handles_both_extremes() {
    let gap = |pps, replies| packet_gap(NonZeroU32::new(pps).unwrap(), replies);
    assert_eq!(gap(3, 0), Duration::from_nanos(333_333_334));
    assert_eq!(gap(3, 1), Duration::from_nanos(666_666_667));
    assert_eq!(gap(3, 2), Duration::from_secs(1));
    assert_eq!(gap(1, u16::MAX), Duration::from_secs(65_536));
    assert_eq!(gap(u32::MAX, 0), Duration::from_nanos(1));
}
