//! Residual BER (draft-ietf-bpm-stamp-ber-02).
//! Type 12 replies can have different forward and reverse denominators.
//! Intervals use monotonic receive time and a fixed multiple of the
//! configured transmit interval.
mod diagnostics;
mod reflector;
pub use diagnostics::{BerConformanceErrors, BerConformanceReason};
pub(crate) use reflector::ReflectorCollector;
pub use reflector::{ReflectorBerSummary, ReflectorInterval};

use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

/// Maximum retained completed intervals and alarms, independently. Lifetime
/// direction totals and live alarm logging are unaffected by history eviction.
pub(crate) const BER_HISTORY_LIMIT: usize = 1024;

use crate::tlv::{
    RawTlv, ResidualBerValue, TlvFlags, TlvList, TlvType, RESIDUAL_BER_DEFAULT_PATTERN,
    RESIDUAL_BER_PATTERN_SUBTLV_TYPE,
};

pub(crate) fn is_ber(kind: TlvType) -> bool {
    kind == TlvType::ResidualBer
}

pub(crate) fn parse_pattern(hex_pattern: &str) -> Result<Vec<u8>, String> {
    let text = hex_pattern.strip_prefix("0x").unwrap_or(hex_pattern);
    if text.is_empty() {
        return Err("empty pattern".into());
    }
    hex::decode(text).map_err(|e| e.to_string())
}

/// Keep the effective bytes distinct from the decision to send sub-TLV 13.
/// A configured pattern can be shared by all sessions of a reflector.
#[derive(Clone, Debug, Default)]
pub(crate) enum Pattern {
    #[default]
    Default,
    Explicit(Arc<[u8]>),
    Provisioned(Arc<[u8]>),
}

impl Pattern {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Default => &RESIDUAL_BER_DEFAULT_PATTERN,
            Self::Explicit(bytes) | Self::Provisioned(bytes) => bytes,
        }
    }

    pub(crate) fn wire(&self) -> Option<&[u8]> {
        match self {
            Self::Explicit(bytes) => Some(bytes),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sample {
    bits: u64,
    errors: u32,
    burst: Option<u32>,
}

impl Sample {
    pub(crate) fn measured(padding_bytes: usize, errors: u32, burst: u32) -> Self {
        Self {
            bits: padding_bytes as u64 * 8,
            errors,
            burst: Some(burst),
        }
    }
}

/// Each direction can contribute independently for a Type 12 reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    Unsupported,
    Sample {
        forward: Option<Sample>,
        reverse: Option<Sample>,
    },
}

/// Extracts a BER sample from a reply's TLVs, or `None` when it is unusable.
///
/// `integrity_ok` is the sender's verdict on the reply's TLV HMAC: true only
/// when the HMAC verified or no key is configured and none was sent.
///
/// U on BER, a BER sub-TLV or Extra Padding disables BER (§5.1). Only
/// consider flags in the processed prefix. After M, the reflector can echo
/// the sender's U on every remaining TLV.
pub(crate) fn observation(
    tlvs: &TlvList,
    integrity_ok: bool,
    expected: &Pattern,
    sent_padding: usize,
    control_requested: bool,
) -> Option<Observation> {
    if !integrity_ok || tlvs.iter().any(|t| t.is_integrity_failed()) {
        return None;
    }
    let mut padding = None;
    let mut metadata = None;
    let mut unusable = false;
    let mut unsupported = false;
    let mut control = None;
    'extensions: for tlv in tlvs.non_hmac_tlvs() {
        if tlv.is_malformed() {
            unusable |= is_ber(tlv.tlv_type)
                || tlv.tlv_type == TlvType::ExtraPadding
                || (control_requested && tlv.tlv_type == TlvType::ReflectedControl);
            break;
        }
        if is_ber(tlv.tlv_type) {
            if tlv.is_unrecognized() {
                unsupported = true;
                continue;
            }
            // Even a parent with C can carry a child with M. Check it before
            // accepting U on later padding, and let I override any earlier U.
            let Ok(value) = ResidualBerValue::decode_value(&tlv.value) else {
                unusable = true;
                break;
            };
            for sub in &value.sub_tlvs {
                if sub.flags & TlvFlags::I != 0 {
                    return None;
                }
                if sub.flags & TlvFlags::M != 0 {
                    unusable = true;
                    break 'extensions;
                }
                unsupported |= sub.flags & TlvFlags::U != 0;
                unusable |=
                    sub.flags & TlvFlags::C != 0 || sub.kind != RESIDUAL_BER_PATTERN_SUBTLV_TYPE;
            }
            unusable |= tlv.flags.conformant_reflected || metadata.is_some();
            metadata = Some(value);
        } else if tlv.tlv_type == TlvType::ExtraPadding {
            unsupported |= tlv.is_unrecognized();
            unusable |= tlv.flags.conformant_reflected || padding.is_some();
            padding = Some(tlv.value.as_slice());
        } else if control_requested && tlv.tlv_type == TlvType::ReflectedControl {
            // An unsupported control can still yield a normal symmetric reply.
            // A Type 12 C must also invalidate BER (§5.3.4).
            unusable |= control.is_some() || tlv.flags.conformant_reflected;
            control = Some(!tlv.is_unrecognized());
        }
    }
    if unsupported {
        return Some(Observation::Unsupported);
    }
    if unusable {
        return None;
    }
    let value = metadata?;
    // Explicit FF00FF00 still requires a matching sub-TLV in the reply.
    let pattern = expected.bytes();
    match value
        .explicit_pattern(RESIDUAL_BER_PATTERN_SUBTLV_TYPE)
        .ok()?
    {
        Some(actual) if actual != pattern => return None,
        None if expected.wire().is_some() => return None,
        _ => {}
    }
    if sent_padding == 0 || !sent_padding.is_multiple_of(pattern.len()) {
        return None;
    }
    let asymmetric = control == Some(true);
    let padding = padding.unwrap_or_default();
    if (!asymmetric && padding.len() != sent_padding)
        || !padding.len().is_multiple_of(pattern.len())
    {
        return None;
    }

    // The reflector counted errors before resizing the reply. A nonzero
    // count with zero burst means the burst measurement was unavailable.
    let bits = sent_padding as u64 * 8;
    let forward =
        (u64::from(value.count) <= bits && value.max_burst <= value.count).then_some(Sample {
            bits,
            errors: value.count,
            burst: (value.count == 0 || value.max_burst != 0).then_some(value.max_burst),
        });
    // A bad forward count or burst does not invalidate usable reverse
    // padding, even for symmetric replies (BER-02 §§5.1, 6.2).
    if forward.is_none() && padding.is_empty() {
        return None;
    }
    // A missing or empty Type 12 padding value carries no reverse sample.
    let reverse = (!padding.is_empty()).then(|| {
        let (errors, burst) = xor_popcount_and_max_burst(padding, pattern);
        Sample::measured(padding.len(), errors, burst)
    });
    Some(Observation::Sample { forward, reverse })
}

#[derive(Clone, Default, serde::Serialize)]
pub struct DirectionSummary {
    /// Legacy name for valid_samples. Sender receipts are counted on the
    /// enclosing summary because one reply can supply either or both samples.
    pub packets_received: u64,
    pub valid_samples: u64,
    pub excluded_samples: u64,
    pub packets_with_errors: u64,
    pub padding_bits: u64,
    pub bit_errors: u64,
    pub bit_error_ratio: Option<f64>,
    pub bit_errors_per_million: Option<f64>,
    pub packet_error_ratio: Option<f64>,
    pub packets_with_errors_per_million: Option<f64>,
    pub burst_samples: u64,
    pub max_burst_bits: Option<u32>,
    pub average_max_burst_bits: Option<f64>,
    #[serde(skip)]
    burst_sum: u64,
}
impl DirectionSummary {
    fn record(&mut self, sample: Option<Sample>) {
        let Some(sample) = sample else {
            self.excluded_samples += 1;
            return;
        };
        let Sample {
            bits,
            errors,
            burst,
        } = sample;
        self.valid_samples += 1;
        self.packets_received = self.valid_samples;
        self.packets_with_errors += u64::from(errors != 0);
        self.padding_bits += bits;
        self.bit_errors += u64::from(errors);
        if let Some(burst) = burst {
            self.burst_samples += 1;
            self.burst_sum += u64::from(burst);
            self.max_burst_bits = Some(self.max_burst_bits.unwrap_or(0).max(burst));
            self.average_max_burst_bits = Some(self.burst_sum as f64 / self.burst_samples as f64);
        }
        self.bit_error_ratio = std::num::NonZeroU64::new(self.padding_bits)
            .map(|bits| self.bit_errors as f64 / bits.get() as f64);
        self.bit_errors_per_million = self.bit_error_ratio.map(|v| v * 1_000_000.0);
        self.packet_error_ratio = Some(self.packets_with_errors as f64 / self.valid_samples as f64);
        self.packets_with_errors_per_million = self.packet_error_ratio.map(|v| v * 1_000_000.0);
    }
}

#[derive(Clone, Default, serde::Serialize)]
pub struct IntervalSummary {
    pub index: u64,
    pub complete: bool,
    pub replies_received: u64,
    pub forward: DirectionSummary,
    pub reverse: DirectionSummary,
}
#[derive(Clone, serde::Serialize)]
pub struct Alarm {
    pub interval: u64,
    pub direction: &'static str,
    pub metric: &'static str,
    pub value_per_million: f64,
    pub threshold_per_million: f64,
}
#[derive(Clone, serde::Serialize)]
pub struct BerSummary {
    /// Forward results here are reported by the peer. The sender cannot
    /// infer how many requests actually reached the reflector.
    pub measurement_point: &'static str,
    /// Unique admitted replies to probes sent with BER enabled.
    pub replies_received: u64,
    pub disabled_by_peer: bool,
    pub interval_ms: u64,
    /// Padding in the latest successfully sent BER probe, or the startup fit.
    pub padding_bytes: usize,
    pub forward: DirectionSummary,
    pub reverse: DirectionSummary,
    pub intervals: VecDeque<IntervalSummary>,
    pub alarms: VecDeque<Alarm>,
    pub intervals_omitted: u64,
    pub alarms_omitted: u64,
}

pub(crate) struct BerCollector {
    pub pattern: Pattern,
    pub control_requested: bool,
    pub summary: BerSummary,
    start: Instant,
    interval: Duration,
    current: IntervalSummary,
    /// Alarm thresholds per million: `[bit_errors, packets_with_errors]`.
    thresholds: [Option<f64>; 2],
    /// Whether each (direction, metric) was above its threshold in the last
    /// interval, indexed `direction * 2 + metric`.
    above: [bool; 4],
}
impl BerCollector {
    pub fn new(
        pattern: Pattern,
        control_requested: bool,
        padding: usize,
        interval: Duration,
        start: Instant,
        thresholds: [Option<f64>; 2],
    ) -> Self {
        Self {
            pattern,
            control_requested,
            start,
            interval,
            thresholds,
            above: [false; 4],
            current: IntervalSummary::default(),
            summary: BerSummary {
                measurement_point: "session_sender",
                replies_received: 0,
                disabled_by_peer: false,
                interval_ms: interval.as_millis() as u64,
                padding_bytes: padding,
                forward: DirectionSummary::default(),
                reverse: DirectionSummary::default(),
                intervals: VecDeque::new(),
                alarms: VecDeque::new(),
                intervals_omitted: 0,
                alarms_omitted: 0,
            },
        }
    }
    pub fn advance(&mut self, now: Instant) {
        let index = (now.duration_since(self.start).as_nanos() / self.interval.as_nanos()) as u64;
        if index <= self.current.index {
            return;
        }
        self.current.complete = true;
        if self.current.replies_received != 0 {
            self.check_alarms();
            if self.summary.intervals.len() == BER_HISTORY_LIMIT {
                self.summary.intervals.pop_front();
                self.summary.intervals_omitted += 1;
            }
            self.summary.intervals.push_back(self.current.clone());
        }
        // Empty intervals are omitted and carry no usable BER observation.
        self.current = IntervalSummary {
            index,
            ..Default::default()
        };
    }
    fn check_alarms(&mut self) {
        for (d, (name, stats)) in [
            ("forward", &self.current.forward),
            ("reverse", &self.current.reverse),
        ]
        .into_iter()
        .enumerate()
        {
            for (m, (metric, value)) in [
                ("bit_errors", stats.bit_errors_per_million),
                ("packets_with_errors", stats.packets_with_errors_per_million),
            ]
            .into_iter()
            .enumerate()
            {
                let Some((value, threshold)) = value.zip(self.thresholds[m]) else {
                    continue;
                };
                let above = value > threshold;
                if above && !self.above[d * 2 + m] {
                    let alarm = Alarm {
                        interval: self.current.index,
                        direction: name,
                        metric,
                        value_per_million: value,
                        threshold_per_million: threshold,
                    };
                    log::warn!(
                        "BER threshold crossing: {}",
                        serde_json::to_string(&alarm).unwrap_or_default()
                    );
                    if self.summary.alarms.len() == BER_HISTORY_LIMIT {
                        self.summary.alarms.pop_front();
                        self.summary.alarms_omitted += 1;
                    }
                    self.summary.alarms.push_back(alarm);
                }
                self.above[d * 2 + m] = above;
            }
        }
    }
    /// Count admission before checking BER eligibility, integrity or TLVs.
    pub fn received(&mut self, now: Instant) {
        self.advance(now);
        self.current.replies_received += 1;
        self.summary.replies_received += 1;
    }

    /// A missing result is an exclusion only while the direction is still
    /// eligible. A later Type 12 copy can supply the first valid result.
    pub fn record_samples(
        &mut self,
        observation: Option<Observation>,
        forward_recorded: &mut bool,
        reverse_recorded: &mut bool,
    ) {
        if self.summary.disabled_by_peer {
            return;
        }
        let (forward, reverse) = match observation {
            Some(Observation::Unsupported) => {
                self.summary.disabled_by_peer = true;
                log::warn!("Peer reports BER unsupported; disabling BER and continuing STAMP");
                (None, None)
            }
            Some(Observation::Sample { forward, reverse }) => (forward, reverse),
            None => (None, None),
        };
        if !*forward_recorded {
            self.current.forward.record(forward);
            self.summary.forward.record(forward);
            *forward_recorded = forward.is_some();
        }
        if !*reverse_recorded {
            self.current.reverse.record(reverse);
            self.summary.reverse.record(reverse);
            *reverse_recorded = reverse.is_some();
        }
    }
    pub fn snapshot(&mut self, now: Instant) -> BerSummary {
        self.advance(now);
        let mut result = self.summary.clone();
        if self.current.replies_received != 0 {
            result.intervals.push_back(self.current.clone());
        }
        result
    }
    pub fn filter_requests(&self, tlvs: &mut Vec<RawTlv>) {
        if self.summary.disabled_by_peer {
            tlvs.retain(|t| !is_ber(t.tlv_type));
        }
    }
}
const fn longest_run(mut byte: u8) -> u8 {
    let mut run = 0;
    while byte != 0 {
        byte &= byte << 1;
        run += 1;
    }
    run
}

/// Longest run of `1` bits inside each byte value.
const LONGEST_RUN: [u8; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = longest_run(i as u8);
        i += 1;
    }
    table
};

/// XORs `padding` against `pattern` repeated, counts total error bits and the
/// longest consecutive run of `1` bits spanning byte boundaries. Bits are read
/// MSB first, and the whole padding is treated as one bit stream.
///
/// Returns `(error_count, max_consecutive_error_bits)`.
pub(crate) fn xor_popcount_and_max_burst(padding: &[u8], pattern: &[u8]) -> (u32, u32) {
    // A u32 overflows only past ~536 MB of padding, far above any datagram.
    let mut count: u32 = 0;
    let mut current_burst: u32 = 0;
    let mut max_burst: u32 = 0;
    for (&byte, &expected) in padding.iter().zip(pattern.iter().cycle()) {
        let err = byte ^ expected;
        match err {
            0 => current_burst = 0,
            0xff => {
                count += 8;
                current_burst += 8;
                max_burst = max_burst.max(current_burst);
            }
            _ => {
                count += err.count_ones();
                // The leading ones extend the run from the previous byte;
                // the trailing ones start the next one.
                max_burst = max_burst
                    .max(current_burst + err.leading_ones())
                    .max(u32::from(LONGEST_RUN[usize::from(err)]));
                current_burst = err.trailing_ones();
            }
        }
    }
    (count, max_burst)
}

/// Shrinks the padding in whole pattern repetitions so the packet fits `cap`.
/// Returns whether it was resized. Metadata and at least one full pattern
/// must fit; otherwise returns an `InvalidInput` error.
pub(crate) fn fit_padding(
    tlvs: &mut [RawTlv],
    cap: usize,
    overhead: usize,
    fallback: &Pattern,
) -> std::io::Result<bool> {
    let fail = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "BER metadata and one pattern exceed the MTU",
        )
    };
    let total = crate::sizing::tlv_bytes(tlvs)
        .and_then(|wire| overhead.checked_add(wire))
        .ok_or_else(fail)?;
    if total <= cap {
        return Ok(false);
    }
    let mut metadata = tlvs.iter().filter(|t| is_ber(t.tlv_type));
    let raw = metadata.next().ok_or_else(fail)?;
    if metadata.next().is_some() {
        return Err(fail());
    }
    let value = ResidualBerValue::decode_value(&raw.value).map_err(|_| fail())?;
    let pattern_len = value
        .explicit_pattern(RESIDUAL_BER_PATTERN_SUBTLV_TYPE)
        .map_err(|_| fail())?
        .unwrap_or_else(|| fallback.bytes())
        .len();
    let padding = tlvs
        .iter_mut()
        .find(|t| t.tlv_type == TlvType::ExtraPadding)
        .ok_or_else(fail)?;
    let fixed = total - padding.value.len();
    let available = cap.checked_sub(fixed).ok_or_else(fail)?;
    let length = crate::sizing::whole_patterns(available, pattern_len).ok_or_else(fail)?;
    if length == 0 {
        return Err(fail());
    }
    padding.value.truncate(length);
    Ok(true)
}

#[cfg(test)]
mod tests {
    impl BerCollector {
        fn record(&mut self, observation: Observation, now: Instant) {
            self.received(now);
            self.record_samples(Some(observation), &mut false, &mut false);
        }
    }

    fn both(
        bits: u64,
        errors: u32,
        burst: Option<u32>,
        reverse_errors: u32,
        reverse_burst: u32,
    ) -> Observation {
        Observation::Sample {
            forward: Some(Sample {
                bits,
                errors,
                burst,
            }),
            reverse: Some(Sample {
                bits,
                errors: reverse_errors,
                burst: Some(reverse_burst),
            }),
        }
    }

    #[test]
    fn long_run_bounds_history_and_preserves_totals_and_alarm_transitions() {
        let start = Instant::now();
        let mut collector = BerCollector::new(
            Pattern::Default,
            false,
            1,
            Duration::from_millis(1),
            start,
            [Some(0.0); 2],
        );
        let intervals = (BER_HISTORY_LIMIT * 2 + 20) as u64;
        for index in 0..intervals {
            let errors = if index % 2 == 0 { 1 } else { 0 };
            collector.record(
                both(8, errors, Some(errors), errors, errors),
                start + Duration::from_millis(index),
            );
        }
        let snapshot = collector.snapshot(start + Duration::from_millis(intervals));
        assert_eq!(snapshot.forward.packets_received, intervals);
        assert_eq!(snapshot.reverse.bit_errors, intervals / 2);
        assert_eq!(snapshot.intervals.len(), BER_HISTORY_LIMIT);
        assert_eq!(
            snapshot.intervals_omitted,
            intervals - BER_HISTORY_LIMIT as u64
        );
        assert_eq!(snapshot.intervals[0].index, snapshot.intervals_omitted);
        assert_eq!(snapshot.alarms.len(), BER_HISTORY_LIMIT);
        assert_eq!(
            snapshot.alarms_omitted,
            intervals * 2 - BER_HISTORY_LIMIT as u64
        );
        assert!(snapshot.alarms.iter().all(|alarm| alarm.interval % 2 == 0));
        collector.record(
            both(8, 0, Some(0), 0, 0),
            start + Duration::from_millis(intervals),
        );
        let partial = collector.snapshot(start + Duration::from_millis(intervals));
        assert_eq!(partial.intervals.len(), BER_HISTORY_LIMIT + 1);
        assert!(!partial.intervals.back().unwrap().complete);
        assert_eq!(partial.intervals_omitted, snapshot.intervals_omitted);
        assert_eq!(collector.summary.intervals.len(), BER_HISTORY_LIMIT);
        let json = serde_json::to_value(partial).unwrap();
        assert_eq!(json["intervals_omitted"], snapshot.intervals_omitted);
        assert!(json["intervals"].is_array());
    }

    use super::*;
    use crate::tlv::{ExtraPaddingTlv, TypedTlv};

    fn reply(flags: u8, count: u32, burst: u32, padding: Vec<u8>) -> TlvList {
        let mut list = TlvList::new();
        let mut metadata = ResidualBerValue::request(
            RESIDUAL_BER_PATTERN_SUBTLV_TYPE,
            Some(&RESIDUAL_BER_DEFAULT_PATTERN),
        )
        .unwrap();
        metadata.count = count;
        metadata.max_burst = burst;
        metadata.sub_tlvs[0].flags = 0;
        for mut t in [
            metadata.to_raw().unwrap(),
            ExtraPaddingTlv { padding }.to_raw(),
        ] {
            t.flags = TlvFlags::from_byte(flags);
            list.push(t).unwrap();
        }
        list
    }
    #[test]
    fn directional_intervals_ratios_and_threshold_crossings() {
        let start = Instant::now();
        let mut c = BerCollector::new(
            Pattern::Default,
            false,
            2,
            Duration::from_secs(1),
            start,
            [Some(100.0), Some(100.0)],
        );
        let sample = || both(16, 4, Some(3), 1, 1);
        c.record(sample(), start);
        c.record(both(16, 0, Some(0), 0, 0), start);
        let s = c.snapshot(start + Duration::from_secs(1));
        assert_eq!(s.forward.padding_bits, 32);
        assert_eq!(s.forward.bit_error_ratio, Some(0.125));
        assert_eq!(s.forward.average_max_burst_bits, Some(1.5));
        assert_eq!(s.reverse.bit_errors, 1);
        assert_eq!(s.intervals.len(), 1);
        assert!(s.intervals[0].complete);
        assert_eq!(s.alarms.len(), 4);
        c.record(sample(), start + Duration::from_secs(1));
        assert_eq!(
            c.snapshot(start + Duration::from_secs(2)).alarms.len(),
            4,
            "remaining above a threshold must not repeat its alarm"
        );
        c.record(both(16, 0, None, 0, 0), start + Duration::from_secs(2));
        c.advance(start + Duration::from_secs(3));
        c.record(sample(), start + Duration::from_secs(3));
        assert_eq!(c.snapshot(start + Duration::from_secs(4)).alarms.len(), 8);
    }
    #[test]
    fn exclusions_keep_intervals_without_diluting_rates_or_resetting_alarms() {
        let start = Instant::now();
        let mut c = BerCollector::new(
            Pattern::Default,
            false,
            4,
            Duration::from_secs(1),
            start,
            [Some(0.0); 2],
        );
        let sample = || both(32, 1, Some(1), 0, 0);
        c.record(sample(), start);
        c.received(start + Duration::from_secs(1));
        c.record_samples(None, &mut false, &mut false);
        let partial = c.snapshot(start + Duration::from_secs(1));
        assert_eq!(partial.intervals.len(), 2);
        assert!(!partial.intervals[1].complete);
        c.record(sample(), start + Duration::from_secs(2));
        let summary = c.snapshot(start + Duration::from_secs(3));
        assert_eq!(summary.replies_received, 3);
        assert_eq!(summary.intervals.len(), 3);
        let excluded = &summary.intervals[1];
        assert!(excluded.complete);
        assert_eq!(excluded.replies_received, 1);
        for direction in [&excluded.forward, &excluded.reverse] {
            assert_eq!(direction.valid_samples, 0);
            assert_eq!(direction.excluded_samples, 1);
            assert_eq!(direction.burst_samples, 0);
            assert!(direction.packet_error_ratio.is_none());
            assert!(direction.bit_error_ratio.is_none());
            assert!(direction.packets_with_errors_per_million.is_none());
            assert!(direction.bit_errors_per_million.is_none());
        }
        assert_eq!(summary.forward.valid_samples, 2);
        assert_eq!(summary.forward.excluded_samples, 1);
        assert_eq!(summary.forward.packet_error_ratio, Some(1.0));
        assert_eq!(
            summary.forward.packets_with_errors_per_million,
            Some(1_000_000.0)
        );
        assert_eq!(summary.forward.bit_error_ratio, Some(1.0 / 32.0));
        assert_eq!(summary.reverse.packet_error_ratio, Some(0.0));
        assert_eq!(summary.alarms.len(), 2);
        assert!(summary.alarms.iter().all(|alarm| alarm.interval == 0));
    }

    #[test]
    fn incomplete_and_empty_windows_and_omitted_burst_are_honest() {
        let start = Instant::now();
        let mut c = BerCollector::new(
            Pattern::Default,
            false,
            2,
            Duration::from_secs(1),
            start,
            [None; 2],
        );
        assert!(c.snapshot(start).forward.bit_error_ratio.is_none());
        c.record(both(16, 1, None, 0, 0), start + Duration::from_secs(20));
        let s = c.snapshot(start + Duration::from_millis(20_500));
        assert_eq!(s.intervals.len(), 1);
        assert_eq!(s.intervals[0].index, 20);
        assert!(!s.intervals[0].complete);
        assert_eq!(s.forward.burst_samples, 0);
        assert!(s.forward.max_burst_bits.is_none());
        assert!(s.forward.average_max_burst_bits.is_none());
    }
    #[test]
    fn invalid_metadata_never_becomes_a_zero_error_sample() {
        for (flags, count, burst, pad) in [
            (0x10, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec()),
            (0x20, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec()),
            (0x40, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec()),
            (0, 0, 0, vec![0xff]),
        ] {
            assert!(observation(
                &reply(flags, count, burst, pad),
                true,
                &Pattern::Default,
                4,
                false
            )
            .is_none());
        }
        let sample = observation(
            &reply(0, 4, 2, vec![0xfe, 0, 0xff, 0]),
            true,
            &Pattern::Default,
            4,
            false,
        )
        .unwrap();
        assert!(matches!(
            sample,
            Observation::Sample {
                forward: Some(Sample { errors: 4, .. }),
                reverse: Some(Sample { errors: 1, .. }),
                ..
            }
        ));
        let mut duplicate = reply(0, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec());
        let mut t = ResidualBerValue::default().to_raw().unwrap();
        t.flags = TlvFlags::default();
        duplicate.push(t).unwrap();
        assert!(observation(&duplicate, true, &Pattern::Default, 4, false).is_none());
    }

    #[test]
    fn symmetric_reply_with_impossible_forward_fields_keeps_reverse_sample() {
        for (count, burst) in [(33, 1), (1, 2), (0, 1)] {
            let tlvs = reply(0, count, burst, vec![0xfc, 0, 0xff, 0]);
            assert_eq!(
                observation(&tlvs, true, &Pattern::Default, 4, false),
                Some(Observation::Sample {
                    forward: None,
                    reverse: Some(Sample::measured(4, 2, 2)),
                })
            );
        }
    }

    #[test]
    fn unsupported_and_integrity_gate() {
        let list = reply(0x80, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec());
        assert!(matches!(
            observation(&list, true, &Pattern::Default, 4, false),
            Some(Observation::Unsupported)
        ));
        assert!(observation(&list, false, &Pattern::Default, 4, false).is_none());
        let mut flagged = reply(0, 4, 2, vec![0xfe, 0, 0xff, 0]);
        assert!(observation(&flagged, true, &Pattern::Default, 4, false).is_some());
        flagged.mark_all_integrity_failed();
        assert!(observation(&flagged, true, &Pattern::Default, 4, false).is_none());
    }

    /// Builds a reply from `(flags, raw)` entries in wire order.
    fn ordered(entries: Vec<(u8, RawTlv)>) -> TlvList {
        let mut list = TlvList::new();
        for (flags, mut raw) in entries {
            raw.flags = TlvFlags::from_byte(flags);
            list.push(raw).unwrap();
        }
        list
    }

    fn controlled_reply(count: u32, padding: Option<Vec<u8>>, flags: u8) -> TlvList {
        let control = crate::tlv::ReflectedControlTlv::new(80, 3, 1_000_000).to_raw();
        let ber = ResidualBerValue {
            count,
            max_burst: count,
            ..Default::default()
        };
        let mut entries = vec![(flags, control), (0, ber.to_raw().unwrap())];
        if let Some(padding) = padding {
            entries.push((0, ExtraPaddingTlv { padding }.to_raw()));
        }
        ordered(entries)
    }

    #[test]
    fn type12_checks_each_direction_against_its_own_padding() {
        let sent = 8;
        let check = |count, padding, flags| {
            observation(
                &controlled_reply(count, padding, flags),
                true,
                &Pattern::Default,
                sent,
                true,
            )
        };
        let forward = Some(Sample {
            bits: 64,
            errors: 40,
            burst: Some(40),
        });
        for padding in [None, Some(vec![])] {
            assert_eq!(
                check(40, padding, 0),
                Some(Observation::Sample {
                    forward,
                    reverse: None
                })
            );
        }
        // Forty errors fit the request but exceed the shortened reply.
        assert_eq!(
            check(40, Some(vec![0xfc, 0, 0xff, 0]), 0),
            Some(Observation::Sample {
                forward,
                reverse: Some(Sample {
                    bits: 32,
                    errors: 2,
                    burst: Some(2)
                }),
            })
        );
        // A longer reply cannot make an impossible forward count valid.
        assert_eq!(
            check(65, Some(RESIDUAL_BER_DEFAULT_PATTERN.repeat(3)), 0),
            Some(Observation::Sample {
                forward: None,
                reverse: Some(Sample {
                    bits: 96,
                    errors: 0,
                    burst: Some(0)
                }),
            })
        );
        assert!(check(65, None, 0).is_none());
        assert!(check(0, Some(vec![0; 7]), 0).is_none());
        for flags in [TlvFlags::U, TlvFlags::C, TlvFlags::M, TlvFlags::I] {
            assert!(check(0, Some(vec![0; 4]), flags).is_none());
        }
        // Neither an unsolicited control nor a missing acknowledgement can
        // relax the symmetric length check.
        let unsolicited = controlled_reply(0, None, 0);
        assert!(observation(&unsolicited, true, &Pattern::Default, sent, false).is_none());
        assert!(observation(
            &reply(0, 0, 0, vec![0; 4]),
            true,
            &Pattern::Default,
            sent,
            true
        )
        .is_none());
    }

    #[test]
    fn reverse_only_intervals_are_retained_and_raise_alarms() {
        let start = Instant::now();
        let mut ber = BerCollector::new(
            Pattern::Default,
            true,
            8,
            Duration::from_secs(1),
            start,
            [Some(1.0); 2],
        );
        let result = Observation::Sample {
            forward: None,
            reverse: Some(Sample {
                bits: 32,
                errors: 1,
                burst: Some(1),
            }),
        };
        ber.record(result, start);
        assert_eq!(ber.snapshot(start).intervals.len(), 1);
        let summary = ber.snapshot(start + Duration::from_secs(1));
        assert_eq!(summary.forward.packets_received, 0);
        assert_eq!(summary.forward.excluded_samples, 1);
        assert_eq!(summary.reverse.excluded_samples, 0);
        assert_eq!(summary.reverse.padding_bits, 32);
        assert_eq!(summary.intervals.len(), 1);
        assert!(summary.intervals[0].complete);
        assert_eq!(summary.intervals[0].reverse.bit_errors, 1);
        assert_eq!(summary.alarms.len(), 2);
        assert!(summary
            .alarms
            .iter()
            .all(|alarm| alarm.direction == "reverse"));
    }

    #[test]
    fn required_tlv_u_disables_ber_in_either_order() {
        let (ber, pad) = {
            let entries: Vec<_> = reply(0, 4, 2, vec![0xfe, 0, 0xff, 0])
                .iter()
                .cloned()
                .collect();
            (entries[0].clone(), entries[1].clone())
        };
        let nested_u = {
            let mut raw = ber.clone();
            raw.value[8] = TlvFlags::U;
            raw
        };
        let other = RawTlv::new(TlvType::Location, vec![0; 4]);
        let run = |entries: Vec<(u8, RawTlv)>, integrity_ok: bool| {
            observation(&ordered(entries), integrity_ok, &Pattern::Default, 4, false)
        };
        let (u, c, m) = (TlvFlags::U, TlvFlags::C, TlvFlags::M);
        for padding_first in [false, true] {
            let order = |b: (u8, RawTlv), p: (u8, RawTlv)| {
                if padding_first {
                    vec![p, b]
                } else {
                    vec![b, p]
                }
            };
            // A TLV-unaware reflector echoes the sender's U on every TLV.
            for padding_flags in [u, 0, c, u | c] {
                assert!(
                    matches!(
                        run(order((u, ber.clone()), (padding_flags, pad.clone())), true),
                        Some(Observation::Unsupported)
                    ),
                    "padding_first={padding_first} padding_flags={padding_flags:#x}"
                );
            }
            // Nested U is the same signal even when the padding is unusable.
            for padding_flags in [0, u, c] {
                assert!(matches!(
                    run(
                        order((0, nested_u.clone()), (padding_flags, pad.clone())),
                        true
                    ),
                    Some(Observation::Unsupported)
                ));
            }
            for ber_flags in [0, c] {
                assert!(matches!(
                    run(order((ber_flags, ber.clone()), (u, pad.clone())), true),
                    Some(Observation::Unsupported)
                ));
            }
            // C alone drops this sample. U on an unrelated TLV is irrelevant.
            assert!(run(order((0, ber.clone()), (c, pad.clone())), true).is_none());
            let mut with_other = order((0, ber.clone()), (0, pad.clone()));
            with_other.insert(usize::from(padding_first), (u, other.clone()));
            assert!(matches!(
                run(with_other, true),
                Some(Observation::Sample {
                    forward: Some(Sample { errors: 4, .. }),
                    ..
                })
            ));
            // Integrity failures and an earlier M still hide the U.
            assert!(run(order((u, ber.clone()), (u, pad.clone())), false).is_none());
            assert!(run(order((0, ber.clone()), (u, pad.clone())), false).is_none());
            let mut nested_i = ber.clone();
            nested_i.value[8] = TlvFlags::I;
            assert!(run(order((0, nested_i), (u, pad.clone())), true).is_none());
            assert!(run(
                order((u | TlvFlags::I, ber.clone()), (u, pad.clone())),
                true
            )
            .is_none());
            let mut after_m = order((u, ber.clone()), (u, pad.clone()));
            after_m.insert(0, (m, other.clone()));
            assert!(run(after_m, true).is_none());
            // C invalidates the sample but does not hide a processed U.
            assert!(matches!(
                run(order((c, nested_u.clone()), (0, pad.clone())), true),
                Some(Observation::Unsupported)
            ));
            let mut duplicate = order((c, ber.clone()), (0, pad.clone()));
            duplicate.push((u, ber.clone()));
            assert!(matches!(
                run(duplicate, true),
                Some(Observation::Unsupported)
            ));
        }
    }

    #[test]
    fn malformed_ber_hides_unprocessed_padding_u() {
        let pad = ExtraPaddingTlv {
            padding: RESIDUAL_BER_DEFAULT_PATTERN.to_vec(),
        }
        .to_raw();
        let mut ber = ResidualBerValue::request(
            RESIDUAL_BER_PATTERN_SUBTLV_TYPE,
            Some(&RESIDUAL_BER_DEFAULT_PATTERN),
        )
        .unwrap()
        .to_raw()
        .unwrap();
        ber.value[8] = TlvFlags::M;
        for flags in [TlvFlags::M, TlvFlags::C, 0] {
            let list = ordered(vec![(flags, ber.clone()), (TlvFlags::U, pad.clone())]);
            assert!(observation(&list, true, &Pattern::Default, 4, false).is_none());
        }
        ber.value.pop();
        let truncated = ordered(vec![(TlvFlags::C, ber), (TlvFlags::U, pad)]);
        assert!(observation(&truncated, true, &Pattern::Default, 4, false).is_none());

        for (first, second, unsupported) in [
            (TlvFlags::M, TlvFlags::U, false),
            (TlvFlags::U, TlvFlags::M, true),
        ] {
            let list = edited_reply(|v| {
                v[8] = first;
                v.extend_from_slice(&[second, 245, 0, 0]);
            });
            let result = observation(&list, true, &Pattern::Default, 4, false);
            if unsupported {
                assert!(matches!(result, Some(Observation::Unsupported)));
            } else {
                assert!(result.is_none());
            }
        }
    }

    #[test]
    fn explicit_pattern_requires_an_exact_echo_even_for_the_default() {
        let omitted = edited_reply(|v| v.truncate(crate::tlv::RESIDUAL_BER_FIXED_VALUE_SIZE));
        let default = edited_reply(|_| {});
        let other = edited_reply(|v| v[12..].copy_from_slice(&[1, 2, 3, 4]));
        for sent in [
            Pattern::Default,
            Pattern::Explicit(RESIDUAL_BER_DEFAULT_PATTERN.into()),
            Pattern::Explicit([1, 2, 3, 4].into()),
            Pattern::Provisioned([1, 2, 3, 4].into()),
        ] {
            let accepts = |list| {
                matches!(
                    observation(list, true, &sent, 4, false),
                    Some(Observation::Sample { .. })
                )
            };
            assert_eq!(accepts(&omitted), sent.wire().is_none());
            assert_eq!(
                accepts(&default),
                sent.bytes() == RESIDUAL_BER_DEFAULT_PATTERN
            );
            assert_eq!(accepts(&other), sent.bytes() == [1, 2, 3, 4]);
        }
        assert!(observation(&reply(0, 0, 0, vec![]), true, &Pattern::Default, 0, false).is_none());
    }

    #[test]
    fn unsupported_is_recorded_once_and_stops_ber_requests() {
        let start = Instant::now();
        let mut c = BerCollector::new(
            Pattern::Default,
            false,
            2,
            Duration::from_secs(1),
            start,
            [None; 2],
        );
        c.record(Observation::Unsupported, start);
        c.record(Observation::Unsupported, start);
        c.record(both(16, 1, Some(1), 0, 0), start);
        let s = c.snapshot(start);
        assert!(s.disabled_by_peer);
        assert_eq!(s.forward.packets_received, 0);
        assert_eq!(s.replies_received, 3);
        assert_eq!(s.forward.excluded_samples, 1);
        assert_eq!(s.reverse.excluded_samples, 1);
        let mut tlvs = reply(0, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec())
            .iter()
            .cloned()
            .collect();
        c.filter_requests(&mut tlvs);
        assert!(tlvs.iter().all(|t| !is_ber(t.tlv_type)));
        assert_eq!(tlvs.len(), 1);
    }
    #[test]
    fn padding_budget_preserves_whole_pattern_and_mandatory_fields() {
        let bytes = [1, 2, 3, 4, 5];
        for pattern in [
            Pattern::Explicit(bytes.into()),
            Pattern::Provisioned(bytes.into()),
        ] {
            let mut tlvs = vec![
                ResidualBerValue::request(RESIDUAL_BER_PATTERN_SUBTLV_TYPE, pattern.wire())
                    .unwrap()
                    .to_raw()
                    .unwrap(),
                ExtraPaddingTlv {
                    padding: bytes.repeat(10),
                }
                .to_raw(),
            ];
            let fixed = 44 + tlvs[0].wire_size() + crate::tlv::TLV_HEADER_SIZE;
            assert!(fit_padding(&mut tlvs, usize::MAX, usize::MAX, &pattern).is_err());
            let buffer = tlvs[1].value.as_ptr();
            assert!(fit_padding(&mut tlvs, fixed + 12, 44, &pattern).unwrap());
            assert_eq!(tlvs[1].value.as_ptr(), buffer);
            assert_eq!(tlvs[1].value, bytes.repeat(2));
            assert!(fit_padding(&mut tlvs, fixed + 4, 44, &pattern).is_err());
        }
    }

    #[test]
    fn popcount_and_burst_match_bit_by_bit_reference() {
        fn reference(padding: &[u8], pattern: &[u8]) -> (u32, u32) {
            let (mut count, mut run, mut max) = (0, 0, 0);
            for (i, &byte) in padding.iter().enumerate() {
                for bit in (0..8).rev() {
                    if ((byte ^ pattern[i % pattern.len()]) >> bit) & 1 == 1 {
                        count += 1;
                        run += 1;
                        max = u32::max(max, run);
                    } else {
                        run = 0;
                    }
                }
            }
            (count, max)
        }
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                for c in [0, 0x0f, 0xf0, 0xff] {
                    let padding = [a, b, c];
                    for pattern in [&[0][..], &[0xa5, 0x5a]] {
                        assert_eq!(
                            super::xor_popcount_and_max_burst(&padding, pattern),
                            reference(&padding, pattern),
                            "{padding:?} against {pattern:?}"
                        );
                    }
                }
            }
        }
        assert_eq!(super::xor_popcount_and_max_burst(&[1, 2], &[]), (0, 0));
    }
    #[test]
    fn unavailable_burst_keeps_count_without_inventing_a_clean_burst() {
        let list = reply(0, 2, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec());
        assert!(matches!(
            observation(&list, true, &Pattern::Default, 4, false),
            Some(Observation::Sample {
                forward: Some(Sample {
                    errors: 2,
                    burst: None,
                    ..
                }),
                ..
            })
        ));
        let list = reply(0, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec());
        assert!(matches!(
            observation(&list, true, &Pattern::Default, 4, false),
            Some(Observation::Sample {
                forward: Some(Sample {
                    errors: 0,
                    burst: Some(0),
                    ..
                }),
                ..
            })
        ));
    }

    #[test]
    fn nested_flags_and_duplicate_patterns_gate_sender_observations() {
        for flags in [
            TlvFlags::U,
            TlvFlags::M,
            TlvFlags::I,
            TlvFlags::C,
            TlvFlags::U | TlvFlags::I,
        ] {
            let list = edited_reply(|value| value[8] = flags);
            let result = observation(&list, true, &Pattern::Default, 4, false);
            if flags == TlvFlags::U {
                assert!(matches!(result, Some(Observation::Unsupported)));
            } else {
                assert!(result.is_none());
            }
        }
        let list = edited_reply(|value| value.extend_from_slice(&[0, 13, 0, 4, 255, 0, 255, 0]));
        assert!(observation(&list, true, &Pattern::Default, 4, false).is_none());
        for flags in [0, TlvFlags::U] {
            let list = edited_reply(|value| value.extend_from_slice(&[flags, 245, 0, 0]));
            let result = observation(&list, true, &Pattern::Default, 4, false);
            if flags == TlvFlags::U {
                assert!(matches!(result, Some(Observation::Unsupported)));
            } else {
                assert!(result.is_none());
            }
        }
    }
    fn edited_reply(edit: impl FnOnce(&mut Vec<u8>)) -> TlvList {
        let mut entries: Vec<_> = reply(0, 0, 0, RESIDUAL_BER_DEFAULT_PATTERN.to_vec())
            .iter()
            .cloned()
            .collect();
        edit(&mut entries[0].value);
        let mut list = TlvList::new();
        for raw in entries {
            list.push(raw).unwrap();
        }
        list
    }
}
