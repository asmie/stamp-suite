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
    /// Nominal first-to-last copy spacing of the prepared wire request.
    pub(super) span: Duration,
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
            span: Duration::ZERO,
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
        self.span = Duration::from_nanos(u64::from(self.copies - 1) * u64::from(interval));
    }

    pub(super) fn sent(&mut self, ordinal: u32, sent: Instant) -> u16 {
        let copies = self.copies;
        if self.flights.len() == measurements::HISTORY_LIMIT {
            // We cannot validate every copy once its history is evicted.
            self.reset();
            return copies;
        }
        self.flights.push_back(Flight {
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
        });
        copies
    }

    pub(super) fn reset(&mut self) {
        self.copies = 1;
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
        let Some(flight) = self.flights.get_mut(index) else {
            return;
        };
        if flight.remaining == 0 {
            return;
        }
        let clean = telemetry.is_some_and(|t| {
            t.hmac.permits_measurements()
                && t.flags.malformed == 0
                && t.flags.integrity_failed == 0
                && !t.forward_ce
                && !t.cos.is_some_and(|cos| cos.value.ecn2 == 3)
        });
        if reverse_ce || !clean || !tlvs.is_some_and(|list| flight.matches(list)) {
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
        assert_eq!(b.sent(ordinal, now), copies);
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
            assert_eq!(b.sent(ordinal, now), 2);
            assert_eq!(b.request().value.as_ptr(), buffer);
        }
        assert!(b.flights.is_empty());
        assert_eq!(b.copies, 1);
    }
}
