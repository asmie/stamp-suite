//! RFC 10052 §5. A target earns one more copy at a time. Only a complete
//! matching set of unique replies can increase the requested count.

use super::*;
use std::collections::VecDeque;

struct Flight {
    ordinal: u32,
    sent: Instant,
    copies: u16,
    remaining: u16,
    // Echo must match the specific send, including the then-current AIMD
    // gap and optional child. Both supported layouts have a 12-byte value.
    expected: [u8; crate::tlv::REFLECTED_CONTROL_TLV_MIN_VALUE_SIZE],
}

impl Flight {
    fn span(&self) -> Duration {
        let interval = u32::from_be_bytes(self.expected[4..8].try_into().unwrap());
        Duration::from_nanos(u64::from(self.copies - 1) * u64::from(interval))
    }

    fn matches(&self, list: &TlvList) -> bool {
        let mut controls = list
            .non_hmac_tlvs()
            .iter()
            .filter(|t| t.tlv_type == TlvType::ReflectedControl);
        let Some(control) = controls.next() else {
            return false;
        };
        controls.next().is_none()
            && control.is_processable()
            && !control.flags.conformant_reflected
            && control.value == self.expected
    }
}

/// Estimate first dispatch from a local monotonic round trip. Using the full
/// turnaround includes reverse transit but needs no synchronized peer clock.
#[derive(Default)]
struct Pacing {
    // Send ordinal and first-copy RTT. Two sends can share a clock tick.
    sample: Option<(u32, Duration)>,
    end: Option<Instant>,
}

impl Pacing {
    fn sent(&mut self, flight: &Flight, accepted: impl FnOnce() -> Instant) {
        self.end = None;
        if flight.copies > 1 {
            let wait = flight.span() + self.sample.map_or(Duration::ZERO, |(_, rtt)| rtt);
            if !wait.is_zero() {
                self.end = Some(accepted() + wait);
            }
        }
    }

    fn first_reply(&mut self, flight: &Flight, arrival: Instant, latest: bool) {
        // The flight history is much shorter than half the ordinal space.
        // Clearing the sample on reset keeps this comparison valid at wrap.
        if self
            .sample
            .is_some_and(|(ordinal, _)| flight.ordinal.wrapping_sub(ordinal) as i32 <= 0)
        {
            return;
        }
        let Some(rtt) = arrival.checked_duration_since(flight.sent) else {
            return;
        };
        self.sample = Some((flight.ordinal, rtt));
        if latest && flight.copies > 1 {
            // A slower first copy can extend the active wait. Never shorten
            // it, or let a late response defer a different request.
            let end = arrival + flight.span();
            self.end = Some(self.end.map_or(end, |old| old.max(end)));
        }
    }
}

pub(super) struct Burst {
    ceiling: u16,
    copies: u16,
    length: u16,
    interval: u32,
    timeout: Duration,
    // Successful sends have consecutive ordinals, including Access Report
    // retries. Keep completed entries behind holes so lookup stays O(1).
    flights: VecDeque<Flight>,
    // Reuse the fixed-size control TLV, including its child, across sends.
    request: RawTlv,
    pacing: Pacing,
}

impl Burst {
    pub(super) fn new(conf: &Configuration, timeout: Duration) -> Option<Self> {
        let ceiling = conf.reflected_control_count;
        if ceiling <= 1 {
            return None;
        }
        let mut request =
            build_reflected_control_tlv(0, ceiling, 0, conf.reflected_control_no_ext_hdr)?.to_raw();
        request.value[2..4].copy_from_slice(&1u16.to_be_bytes());
        Some(Self {
            ceiling,
            copies: 1,
            length: conf.reflected_control_length,
            interval: conf.reflected_control_interval_ns,
            timeout,
            flights: VecDeque::new(),
            request,
            pacing: Pacing::default(),
        })
    }

    pub(super) fn request(&self) -> &RawTlv {
        &self.request
    }

    pub(super) fn prepare(&mut self, now: Instant, congestion: Option<&CongestionState>) {
        self.expire(now);
        let (length, interval) = if self.copies == 1 {
            (0, 0)
        } else {
            let interval = congestion.map_or(self.interval, |c| {
                scaled_interval(
                    self.interval,
                    c.controller.scale_factor(),
                    c.controller.is_backed_off(),
                )
            });
            (self.length, interval)
        };
        let value = &mut self.request.value;
        value[..2].copy_from_slice(&length.to_be_bytes());
        value[2..4].copy_from_slice(&self.copies.to_be_bytes());
        value[4..8].copy_from_slice(&interval.to_be_bytes());
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.pacing.end
    }

    pub(super) fn sent(
        &mut self,
        ordinal: u32,
        sent: Instant,
        accepted: impl FnOnce() -> Instant,
    ) -> u16 {
        let copies = self.copies;
        let flight = Flight {
            ordinal,
            sent,
            copies,
            remaining: copies,
            expected: self
                .request
                .value
                .as_slice()
                .try_into()
                .expect("fixed Type 12 request layout"),
        };
        // T1 can precede a socket writability wait. Anchor at acceptance,
        // including a successful request that triggers history eviction.
        self.pacing.sent(&flight, accepted);
        if self.flights.len() == measurements::HISTORY_LIMIT {
            self.reset();
            return copies;
        }
        self.flights.push_back(flight);
        copies
    }

    pub(super) fn reset(&mut self) {
        self.copies = 1;
        // Warm up again without releasing the hold on the previous send.
        self.pacing.sample = None;
        // A late clean reply from before the reduction cannot undo it.
        self.flights.clear();
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if !self.timeout.is_zero()
            && self
                .flights
                .front()
                .is_some_and(|f| now.saturating_duration_since(f.sent) >= self.timeout)
        {
            self.reset();
        }
    }

    /// Called only after identity, session admission and duplicate filtering.
    pub(super) fn reply(
        &mut self,
        ordinal: u32,
        now: Instant,
        tlvs: Option<&TlvList>,
        telemetry: Option<&TlvTelemetry>,
        reverse_ce: bool,
    ) {
        self.expire(now);
        let Some(first) = self.flights.front() else {
            return;
        };
        let index = ordinal.wrapping_sub(first.ordinal) as usize;
        let latest = index == self.flights.len() - 1;
        let Some(flight) = self.flights.get_mut(index) else {
            return;
        };
        if flight.remaining == 0 {
            return;
        }
        let Some(info) = telemetry.filter(|t| {
            t.hmac.permits_measurements() && t.flags.malformed == 0 && t.flags.integrity_failed == 0
        }) else {
            self.reset();
            return;
        };
        if !tlvs.is_some_and(|list| flight.matches(list)) {
            self.reset();
            return;
        }
        if flight.remaining == flight.copies {
            self.pacing.first_reply(flight, now, latest);
        }
        if reverse_ce || info.forward_ce || info.cos.is_some_and(|cos| cos.value.ecn2 == 3) {
            self.reset();
            return;
        }
        flight.remaining -= 1;
        // Multiple probes may have left at the same level. Their responses
        // can justify only one step, even when they arrive out of order.
        if flight.remaining == 0 && flight.copies == self.copies && self.copies < self.ceiling {
            self.copies += 1;
        }
        while self.flights.front().is_some_and(|f| f.remaining == 0) {
            self.flights.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn burst() -> Burst {
        let conf = Configuration::parse_from([
            "test",
            "--reflected-control-count",
            "3",
            "--reflected-control-length",
            "1024",
            "--reflected-control-interval-ns",
            "100000",
        ]);
        Burst::new(&conf, Duration::from_secs(1)).unwrap()
    }

    fn send(b: &mut Burst, now: Instant, ordinal: u32, copies: u16) -> TlvList {
        b.prepare(now, None);
        let mut control = b.request().clone();
        let fields = ReflectedControlTlv::from_raw(&control).unwrap();
        assert_eq!(fields.number_of_reflected_packets, copies);
        assert_eq!(
            fields.length_of_reflected_packet,
            if copies == 1 { 0 } else { 1024 }
        );
        assert_eq!(
            fields.interval_nanoseconds,
            if copies == 1 { 0 } else { 100000 }
        );
        assert_eq!(b.sent(ordinal, now, || now), copies);
        control.flags = Default::default();
        let mut list = TlvList::new();
        list.push(control).unwrap();
        list
    }

    fn clean(b: &mut Burst, now: Instant, ordinal: u32, echo: &TlvList) {
        b.reply(
            ordinal,
            now,
            Some(echo),
            Some(&TlvTelemetry::default()),
            false,
        );
    }

    #[test]
    fn first_copy_turnaround_extends_only_the_current_burst() {
        let mut b = burst();
        let start = Instant::now();
        let ms = Duration::from_millis;
        let first = send(&mut b, start, 1, 1);
        assert_eq!(b.deadline(), None);
        clean(&mut b, start + ms(12), 1, &first);
        let sent = start + ms(30);
        let two = send(&mut b, sent, 2, 2);
        let gap = Duration::from_micros(100);
        assert_eq!(b.deadline(), Some(sent + ms(12) + gap));

        // A slower first reply moves the deadline. The second copy's
        // additional spacing must not be learned as path latency.
        clean(&mut b, sent + ms(20), 2, &two);
        assert_eq!(b.deadline(), Some(sent + ms(20) + gap));
        clean(&mut b, sent + ms(29), 2, &two);
        let sent = sent + ms(50);
        let three = send(&mut b, sent, 3, 3);
        let expected = sent + ms(20) + 2 * gap;
        assert_eq!(b.deadline(), Some(expected));
        clean(&mut b, sent + ms(4), 3, &three);
        assert_eq!(
            b.deadline(),
            Some(expected),
            "early copy shortened the hold"
        );
        b.expire(sent + b.timeout);
        assert_eq!(b.deadline(), Some(expected), "loss erased the hold");
    }

    #[test]
    fn zero_spacing_keeps_turnaround_and_ce_preserves_the_active_deadline() {
        let mut b = burst();
        let start = Instant::now();
        let ms = Duration::from_millis;
        let first = send(&mut b, start, u32::MAX, 1);
        clean(&mut b, start + ms(10), u32::MAX, &first);
        b.interval = 0;
        let sent = start + ms(20);
        b.prepare(sent, None);
        let mut echo = b.request().clone();
        echo.flags = Default::default();
        let mut list = TlvList::new();
        list.push(echo).unwrap();
        let accepted = sent + ms(3);
        assert_eq!(b.sent(0, sent, || accepted), 2);
        assert_eq!(b.deadline(), Some(accepted + ms(10)));
        let arrival = sent + ms(30);
        b.reply(
            0,
            arrival,
            Some(&list),
            Some(&TlvTelemetry::default()),
            true,
        );
        assert_eq!(b.copies, 1);
        assert_eq!(b.deadline(), Some(arrival));
        assert!(b.pacing.sample.is_none());
    }

    #[test]
    fn old_or_invalid_echo_cannot_retime_a_newer_burst() {
        let mut b = burst();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let old = send(&mut b, start, u32::MAX, 1);
        let first = send(&mut b, start, 0, 1);
        clean(&mut b, at(7), 0, &first);
        let two = send(&mut b, at(10), 1, 2);
        let end = b.deadline();
        clean(&mut b, at(30), u32::MAX, &old);
        assert_eq!(b.deadline(), end);
        assert_eq!(b.pacing.sample, Some((0, Duration::from_millis(7))));
        let invalid = TlvTelemetry {
            hmac: HmacStatus::Missing,
            ..Default::default()
        };
        b.reply(1, at(40), Some(&two), Some(&invalid), false);
        assert_eq!(b.deadline(), end);
        assert_eq!(b.copies, 1);
    }

    #[test]
    fn complete_feedback_grows_once_per_level_across_reordering_and_wrap() {
        let now = Instant::now();
        let mut b = burst();
        let first = send(&mut b, now, u32::MAX, 1);
        let retry = send(&mut b, now, 0, 1);
        clean(&mut b, now, 0, &retry);
        clean(&mut b, now, u32::MAX, &first);
        let two = send(&mut b, now, 1, 2);
        clean(&mut b, now, 1, &two);
        assert_eq!(b.copies, 2);
        clean(&mut b, now, 1, &two);
        let three = send(&mut b, now, 2, 3);
        for _ in 0..3 {
            clean(&mut b, now, 2, &three);
        }
        assert_eq!(b.copies, 3);
        assert!(b.flights.is_empty());
    }

    #[test]
    fn partial_burst_timeout_resets_and_late_copies_cannot_restore_it() {
        let start = Instant::now();
        let mut b = burst();
        let first = send(&mut b, start, 1, 1);
        clean(&mut b, start, 1, &first);
        let two = send(&mut b, start, 2, 2);
        let deadline = start + Duration::from_secs(1);
        clean(&mut b, deadline - Duration::from_nanos(1), 2, &two);
        assert_eq!(b.copies, 2);
        clean(&mut b, deadline, 2, &two);
        let retry = send(&mut b, deadline, 3, 1);
        clean(&mut b, deadline, 2, &two);
        assert_eq!(b.copies, 1);
        clean(&mut b, deadline, 3, &retry);
        send(&mut b, deadline, 4, 2);
        send(&mut b, deadline + Duration::from_secs(1), 5, 1);
    }

    #[test]
    fn negative_or_ambiguous_feedback_requires_a_fresh_clean_probe() {
        let now = Instant::now();
        for case in [
            "c",
            "u",
            "m",
            "i",
            "forward",
            "reverse",
            "missing",
            "duplicate",
            "mismatch",
            "hmac",
        ] {
            let mut b = burst();
            let first = send(&mut b, now, 1, 1);
            clean(&mut b, now, 1, &first);
            let echo = send(&mut b, now, 2, 2);
            let stale = send(&mut b, now, 3, 2);
            let mut raw = echo.non_hmac_tlvs()[0].clone();
            let mut info = TlvTelemetry::default();
            let mut list = TlvList::new();
            match case {
                "c" => raw.flags.conformant_reflected = true,
                "u" => raw.flags.unrecognized = true,
                "m" => raw.flags.malformed = true,
                "i" => raw.flags.integrity_failed = true,
                "forward" => info.forward_ce = true,
                "duplicate" => list.push(raw.clone()).unwrap(),
                "mismatch" => raw.value[7] ^= 1,
                "hmac" => info.hmac = HmacStatus::Missing,
                "reverse" | "missing" => (),
                _ => unreachable!(),
            }
            if case != "missing" {
                list.push(raw).unwrap();
            }
            b.reply(2, now, Some(&list), Some(&info), case == "reverse");
            clean(&mut b, now, 3, &stale);
            clean(&mut b, now, 3, &stale);
            assert_eq!(b.copies, 1, "{case}");
            let retry = send(&mut b, now, 4, 1);
            clean(&mut b, now, 4, &retry);
            assert_eq!(b.copies, 2, "{case}");
        }
    }

    #[test]
    fn feedback_history_is_bounded_even_without_timeouts() {
        let now = Instant::now();
        let mut b = burst();
        b.timeout = Duration::ZERO;
        let first = send(&mut b, now, 1, 1);
        clean(&mut b, now, 1, &first);
        b.prepare(now, None);
        let buffer = b.request().value.as_ptr();
        for ordinal in 2..=measurements::HISTORY_LIMIT as u32 + 2 {
            b.prepare(now, None);
            assert_eq!(b.sent(ordinal, now, || now), 2);
            assert_eq!(b.request().value.as_ptr(), buffer);
        }
        assert!(b.flights.is_empty());
        assert_eq!(b.copies, 1);
    }
}
