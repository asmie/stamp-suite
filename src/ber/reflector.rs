//! Forward observations at the reflector, independent of reply transmission.
use super::{DirectionSummary, Sample, BER_HISTORY_LIMIT};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Clone, Default, serde::Serialize)]
pub struct ReflectorInterval {
    pub index: u64,
    pub complete: bool,
    pub requests_received: u64,
    pub forward: DirectionSummary,
}

#[derive(Clone, serde::Serialize)]
pub struct ReflectorBerSummary {
    pub measurement_point: &'static str,
    pub interval_ms: f64,
    /// Dedicated BER reflectors count admitted requests missing Type 15 too.
    pub expect_ber: bool,
    pub requests_received: u64,
    pub forward: DirectionSummary,
    pub intervals: VecDeque<ReflectorInterval>,
    pub intervals_omitted: u64,
}

pub(crate) struct ReflectorCollector {
    start: Instant,
    interval: Duration,
    current: ReflectorInterval,
    summary: ReflectorBerSummary,
}

impl ReflectorCollector {
    pub(crate) fn new(start: Instant, interval: Duration, expect_ber: bool) -> Self {
        assert!(!interval.is_zero());
        Self {
            start,
            interval,
            current: ReflectorInterval::default(),
            summary: ReflectorBerSummary {
                measurement_point: "session_reflector",
                interval_ms: interval.as_secs_f64() * 1000.0,
                expect_ber,
                requests_received: 0,
                forward: DirectionSummary::default(),
                intervals: VecDeque::new(),
                intervals_omitted: 0,
            },
        }
    }

    fn advance(&mut self, now: Instant) {
        let index = (now.duration_since(self.start).as_nanos() / self.interval.as_nanos()) as u64;
        if index <= self.current.index {
            return;
        }
        if self.current.requests_received != 0 {
            self.current.complete = true;
            if self.summary.intervals.len() == BER_HISTORY_LIMIT {
                self.summary.intervals.pop_front();
                self.summary.intervals_omitted += 1;
            }
            self.summary
                .intervals
                .push_back(std::mem::take(&mut self.current));
        }
        self.current.index = index;
    }

    pub(crate) fn record(&mut self, sample: Option<Sample>, now: Instant) {
        self.advance(now);
        self.current.requests_received += 1;
        self.summary.requests_received += 1;
        self.current.forward.record(sample);
        self.summary.forward.record(sample);
    }

    pub(crate) fn snapshot(&mut self, now: Instant) -> Option<ReflectorBerSummary> {
        if self.summary.requests_received == 0 && !self.summary.expect_ber {
            return None;
        }
        self.advance(now);
        let mut summary = self.summary.clone();
        if self.current.requests_received != 0 {
            summary.intervals.push_back(self.current.clone());
        }
        Some(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflector_intervals_keep_exclusions_and_valid_denominators() {
        let start = Instant::now();
        let interval = Duration::from_micros(250);
        let mut c = ReflectorCollector::new(start, interval, false);
        assert!(c.snapshot(start).is_none());
        c.record(None, start);
        let first = c.snapshot(start).unwrap();
        assert_eq!(first.interval_ms, 0.25);
        assert_eq!(first.intervals.len(), 1);
        assert!(!first.intervals[0].complete);
        assert_eq!(first.forward.excluded_samples, 1);
        assert_eq!(first.forward.packet_error_ratio, None);
        assert_eq!(first.forward.bit_error_ratio, None);
        c.record(Some(Sample::measured(4, 4, 4)), start + interval * 3);
        c.record(Some(Sample::measured(8, 0, 0)), start + interval * 3);
        let summary = c.snapshot(start + interval * 4).unwrap();
        assert_eq!(summary.measurement_point, "session_reflector");
        assert_eq!(summary.requests_received, 3);
        assert_eq!(summary.forward.valid_samples, 2);
        assert_eq!(summary.forward.excluded_samples, 1);
        assert_eq!(summary.forward.packet_error_ratio, Some(0.5));
        assert_eq!(summary.forward.bit_error_ratio, Some(4.0 / 96.0));
        assert_eq!(summary.forward.average_max_burst_bits, Some(2.0));
        assert_eq!(summary.intervals.len(), 2);
        assert!(summary.intervals.iter().all(|w| w.complete));
        assert_eq!(summary.intervals[0].requests_received, 1);
        assert_eq!(summary.intervals[0].forward.valid_samples, 0);
        assert_eq!(summary.intervals[1].index, 3);
        assert_eq!(summary.intervals[1].requests_received, 2);
    }

    #[test]
    fn reflector_history_is_bounded_and_snapshots_do_not_consume_it() {
        let start = Instant::now();
        let mut c = ReflectorCollector::new(start, Duration::from_secs(1), true);
        assert_eq!(c.snapshot(start).unwrap().requests_received, 0);
        let last = BER_HISTORY_LIMIT as u64 + 2;
        for i in 0..=last {
            c.record(None, start + Duration::from_secs(i));
        }
        for _ in 0..2 {
            let snapshot = c.snapshot(start + Duration::from_secs(last)).unwrap();
            assert_eq!(snapshot.intervals.len(), BER_HISTORY_LIMIT + 1);
            assert_eq!(snapshot.intervals_omitted, 2);
            assert_eq!(snapshot.intervals[0].index, 2);
            assert!(!snapshot.intervals.back().unwrap().complete);
            assert_eq!(snapshot.forward.excluded_samples, last + 1);
        }
    }
}
