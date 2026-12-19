//! High-resolution wait for the earliest queued burst on Linux.
//! The queue owns the deadlines. This timer only wakes the dispatch loop.

use std::{
    io,
    os::fd::{AsFd, AsRawFd, RawFd},
    time::Instant,
};

use nix::sys::timerfd::{ClockId, Expiration, TimerFd, TimerFlags, TimerSetTimeFlags};
use tokio::io::{unix::AsyncFd, Interest};

struct Alarm(TimerFd);
impl AsRawFd for Alarm {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

#[derive(Default)]
pub(super) struct DeadlineTimer {
    // Open lazily. Ordinary traffic never needs an extra descriptor.
    alarm: Option<AsyncFd<Alarm>>,
    armed: Option<Instant>,
    fallback: bool,
}

impl DeadlineTimer {
    pub(super) async fn wait_until(&mut self, at: Instant) {
        if at <= Instant::now() {
            return;
        }
        if !self.fallback {
            match self.wait_alarm(at).await {
                Ok(()) => return,
                Err(err) => {
                    log::warn!("Burst timerfd unavailable ({err}), using Tokio timers");
                    self.alarm = None;
                    self.fallback = true;
                }
            }
        }
        tokio::time::sleep_until(at.into()).await;
    }

    async fn wait_alarm(&mut self, at: Instant) -> io::Result<()> {
        if self.alarm.is_none() {
            let fd = TimerFd::new(
                ClockId::CLOCK_MONOTONIC,
                TimerFlags::TFD_NONBLOCK | TimerFlags::TFD_CLOEXEC,
            )?;
            // SAFETY: Alarm owns the TimerFd. It exposes the same open fd
            // until AsyncFd drops it and never closes or replaces it.
            self.alarm =
                Some(unsafe { AsyncFd::register_with_interest(Alarm(fd), Interest::READABLE)? });
        }
        let alarm = self.alarm.as_ref().expect("opened above");
        // A readable socket can win select! repeatedly. Keep its competing
        // alarm armed until a different request becomes the earliest.
        if self.armed != Some(at) {
            let left = at.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            alarm
                .get_ref()
                .0
                .set(Expiration::OneShot(left.into()), TimerSetTimeFlags::empty())?;
            self.armed = Some(at);
        }
        alarm
            .async_io(Interest::READABLE, |fd| fd.0.wait().map_err(Into::into))
            .await?;
        self.armed = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn cancelled_wait_can_be_preempted_and_rearmed() {
        let mut timer = DeadlineTimer::default();
        let later = Instant::now() + Duration::from_secs(30);
        tokio::select! {
            biased;
            _ = timer.wait_until(later) => panic!("late deadline fired early"),
            _ = tokio::task::yield_now() => {}
        }
        assert_eq!(timer.armed, Some(later));
        for _ in 0..2 {
            let at = Instant::now() + Duration::from_millis(2);
            tokio::time::timeout(Duration::from_secs(2), timer.wait_until(at))
                .await
                .unwrap();
            assert!(Instant::now() >= at);
            assert!(!timer.fallback);
        }
        timer.fallback = true;
        let at = Instant::now() + Duration::from_millis(1);
        timer.wait_until(at).await;
        assert!(Instant::now() >= at);
    }
}
