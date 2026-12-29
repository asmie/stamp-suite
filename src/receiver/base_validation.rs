//! Optional base-field admission checks, before runtime session mutation.
//! RFC 8762 §4.2.1 selects NTP/PTP via Error Estimate Z. RFC 4656 §4.1.2
//! forbids a zero multiplier; RFC 8877 §4.3 bounds truncated PTP nanoseconds.

use crate::{
    clock_format::ClockFormat, error_estimate::ErrorEstimate, time::timestamp_to_unix_nanos,
};
use std::num::NonZeroU32;

pub(super) fn validate(
    timestamp: u64,
    estimate: u16,
    received: u64,
    local_format: ClockFormat,
    max_skew_ms: Option<NonZeroU32>,
) -> Result<(), &'static str> {
    if estimate & 0xff == 0 {
        return Err("zero Error Estimate multiplier");
    }
    let remote_format = ErrorEstimate::from_wire(estimate).clock_format();
    if remote_format == ClockFormat::PTP && timestamp as u32 >= 1_000_000_000 {
        return Err("PTP nanoseconds outside 0..1000000000");
    }
    if let Some(limit) = max_skew_ms {
        // Both wire formats wrap every 2^32 seconds. Unfold around the
        // same pivot and take the shorter distance across the boundary.
        // Reuse T2 so scheduling delays cannot age a queued request.
        const ERA_NS: u128 = (1u128 << 32) * 1_000_000_000;
        let t1 = timestamp_to_unix_nanos(timestamp, remote_format, 0)
            .ok_or("invalid transmit timestamp")?;
        let t2 = timestamp_to_unix_nanos(received, local_format, 0)
            .ok_or("invalid receive timestamp")?;
        let delta = t1.abs_diff(t2);
        if delta.min(ERA_NS - delta) > u128::from(limit.get()) * 1_000_000 {
            return Err("timestamp outside configured skew limit");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
