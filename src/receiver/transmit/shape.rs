//! Fitting a reply to its payload budget, send-time telemetry and signing.

use super::*;

/// Inspect the shaped output rather than classifying an opaque incoming C flag.
pub(super) fn has_control_c(data: &[u8], base: usize) -> bool {
    let mut pos = base;
    while let Some(tlv) = TlvSpan::at(data, pos) {
        if tlv.tlv_type == TlvType::ReflectedControl
            && tlv.flags.processed()
            && tlv.flags.conformant_reflected
        {
            return true;
        }
        pos = tlv.end();
    }
    false
}

pub(super) fn is_reflected_header(tlv: &TlvSpan) -> bool {
    crate::sizing::is_header(tlv.tlv_type)
}

/// True when the reply is a complete, well-formed TLV chain that includes a
/// processed Type 13/14 TLV.
pub(super) fn has_reflected_headers(data: &[u8], base: usize) -> bool {
    let mut pos = base;
    let mut found = false;
    while let Some(tlv) = TlvSpan::at(data, pos) {
        if tlv.flags.malformed {
            return false;
        }
        found |= is_reflected_header(&tlv) && tlv.flags.processed();
        pos = tlv.end();
    }
    found && pos == data.len()
}

/// True when the reply is a complete TLV chain, without M or I flags, that
/// carries a processed BER TLV.
pub(super) fn has_ber(data: &[u8], base: usize) -> bool {
    let mut pos = base;
    let mut found = false;
    while let Some(tlv) = TlvSpan::at(data, pos) {
        if tlv.flags.malformed || tlv.flags.integrity_failed {
            return false;
        }
        found |= crate::ber::is_ber(tlv.tlv_type) && !tlv.flags.unrecognized;
        pos = tlv.end();
    }
    found && pos == data.len()
}

#[cfg(test)]
pub(super) fn fit_reply_for_test(
    data: &mut Vec<u8>,
    base: usize,
    cap: usize,
    controlled: bool,
) -> io::Result<bool> {
    fit_reply(
        data,
        base,
        cap,
        controlled,
        &mut Default::default(),
        &crate::ber::Pattern::Default,
    )
}

/// Preserve complete mandatory TLVs and the final HMAC. Only padding and
/// reflected header TLVs may be removed. Return true to terminate a burst.
pub(super) fn fit_reply(
    data: &mut Vec<u8>,
    base: usize,
    cap: usize,
    controlled: bool,
    reasons: &mut crate::ber::BerConformanceErrors,
    fallback: &crate::ber::Pattern,
) -> io::Result<bool> {
    if data.len() <= cap {
        return Ok(false);
    }
    let cannot_fit = || reply_too_large("mandatory reply fields exceed payload budget");
    if base > cap {
        return Err(cannot_fit());
    }
    // Header-reflection packets follow ext-hdr-26 §7.2: remove complete
    // reflected-header TLVs before considering any other resizing policy.
    let ber = has_ber(data, base);
    if ber && !has_reflected_headers(data, base) {
        return fit_ber_reply(data, base, cap, controlled, reasons, fallback);
    }
    // Validate the entire chain before moving bytes. Reserve all mandatory
    // spans, including the final HMAC. Controlled padding is regenerated.
    let replace_padding =
        |tlv: &TlvSpan| controlled && !ber && tlv.tlv_type == TlvType::ExtraPadding;
    let optional = |tlv: &TlvSpan| is_reflected_header(tlv) && tlv.flags.processed();
    let mut mandatory = base;
    let mut pos = base;
    while pos < data.len() {
        let tlv = TlvSpan::at(data, pos).ok_or_else(cannot_fit)?;
        if tlv.flags.malformed {
            return Err(cannot_fit());
        }
        if !replace_padding(&tlv) && !optional(&tlv) {
            mandatory += tlv.end() - pos; // disjoint spans bounded by data.len()
        }
        pos = tlv.end();
    }
    if mandatory > cap && !ber {
        return Err(cannot_fit());
    }

    // Keep the longest prefix of optional headers that fits, exactly as if
    // removing headers from the end. The write cursor never passes the read
    // cursor, so even overlapping moves leave the next span intact.
    let mut remaining = cap.saturating_sub(mandatory);
    let mut write = base;
    let mut hmac_at = None;
    let mut control_at = None;
    pos = base;
    while pos < data.len() {
        let tlv = TlvSpan::at(data, pos).ok_or_else(cannot_fit)?;
        let end = tlv.end();
        let len = end - pos;
        let keep = if optional(&tlv) {
            let fits = len <= remaining;
            remaining = remaining.saturating_sub(len);
            fits
        } else {
            !replace_padding(&tlv)
        };
        if keep {
            if tlv.tlv_type.is_hmac() {
                hmac_at.get_or_insert(write);
            }
            if tlv.tlv_type == TlvType::ReflectedControl && tlv.flags.processed() {
                control_at.get_or_insert(write);
            }
            if write != pos {
                data.copy_within(pos..end, write);
            }
            write += len;
        }
        pos = end;
    }
    data.truncate(write);
    if ber && (controlled || write > cap) {
        return fit_ber_reply(data, base, cap, controlled, reasons, fallback);
    }
    if controlled {
        // RFC 10052 §3: a reply clamped to the MTU carries C. Leave a
        // 1..3-byte remainder unused when a whole TLV cannot fit.
        if let Some(at) = control_at {
            data[at] |= TlvFlags::C;
        }
        let gap = cap - write;
        if gap >= TLV_HEADER_SIZE {
            let len = crate::sizing::padding_value_len(gap).ok_or_else(cannot_fit)?;
            let insert = hmac_at.unwrap_or(write);
            data.resize(cap, 0);
            data.copy_within(insert..write, insert + gap);
            data[insert..insert + gap].fill(0);
            data[insert + 1] = TlvType::ExtraPadding.to_byte();
            data[insert + 2..insert + TLV_HEADER_SIZE].copy_from_slice(&len.to_be_bytes());
        }
    }
    Ok(controlled)
}

pub(super) fn fit_ber_reply(
    data: &mut Vec<u8>,
    base: usize,
    cap: usize,
    controlled: bool,
    reasons: &mut crate::ber::BerConformanceErrors,
    fallback: &crate::ber::Pattern,
) -> io::Result<bool> {
    let cannot_fit = || reply_too_large("BER fields exceed payload budget");
    let mut list = crate::tlv::TlvList::parse(&data[base..]).map_err(|_| cannot_fit())?;
    if controlled {
        use crate::ber::BerConformanceReason::{PaddingResized, Type12Nonconformant};
        let old_size = list.wire_size();
        list.remove_extra_padding_tlvs();
        let budget = cap
            .checked_sub(base)
            .and_then(|n| n.checked_sub(list.wire_size()))
            .ok_or_else(cannot_fit)?;
        // A 1..3 byte remainder cannot hold a header. An omitted or empty
        // padding TLV is legal in a controlled reply (§5.3.4).
        list.add_reply_padding(budget);
        if budget >= TLV_HEADER_SIZE
            && reasons
                .iter()
                .all(|r| matches!(r, PaddingResized | Type12Nonconformant))
        {
            // Invalid BER requests retain opaque zero padding even on retry.
            list.repair_reflected_padding(fallback)
                .ok_or_else(cannot_fit)?;
        }
        if list.wire_size() != old_size {
            reasons.insert(PaddingResized);
        }
        // Every route/admin clamp sets C, even if removing optional
        // headers alone brought the packet down to the requested budget.
        list.mark_control_nonconformant(reasons);
    } else {
        let mut tlvs: Vec<_> = list.iter().cloned().collect();
        let resized =
            crate::ber::fit_padding(&mut tlvs, cap, base, fallback).map_err(|_| cannot_fit())?;
        list = crate::tlv::TlvList::new();
        for mut tlv in tlvs {
            if resized && crate::ber::is_ber(tlv.tlv_type) {
                tlv.set_conformant_reflected();
                reasons.insert(crate::ber::BerConformanceReason::PaddingResized);
            }
            list.push(tlv).map_err(|_| cannot_fit())?;
        }
    }
    data.truncate(base);
    list.write_to(data);
    Ok(controlled)
}

/// Refreshes send-time Direct Measurement counters and Follow-Up Telemetry
/// in TLVs the reflector processed. Processing stopped at the first malformed
/// TLV (RFC 8972 §4), so the walk stops there too.
pub(super) fn refresh_telemetry(data: &mut [u8], base: usize, session: &Session, stateful: bool) {
    let mut pos = base;
    while let Some(tlv) = TlvSpan::at(data, pos) {
        if tlv.flags.malformed {
            break;
        }
        if tlv.flags.processed() {
            let value = &mut data[tlv.value()];
            match (tlv.tlv_type, tlv.len) {
                (TlvType::DirectMeasurement, DIRECT_MEASUREMENT_TLV_VALUE_SIZE) => {
                    value[4..8].copy_from_slice(&session.get_received_count().to_be_bytes());
                    value[8..12].copy_from_slice(&session.get_transmitted_count().to_be_bytes());
                }
                (TlvType::FollowUpTelemetry, FOLLOW_UP_TELEMETRY_TLV_VALUE_SIZE) if stateful => {
                    let (seq, ts, method) = session.get_last_reflection_with_method();
                    value[..4].copy_from_slice(&seq.to_be_bytes());
                    value[4..12].copy_from_slice(&ts.to_be_bytes());
                    value[12] = method.to_byte();
                }
                (TlvType::FollowUpTelemetry, FOLLOW_UP_TELEMETRY_TLV_VALUE_SIZE) => {
                    value[..12].fill(0)
                }
                _ => {}
            }
        }
        pos = tlv.end();
    }
}

/// Re-signs the TLV HMAC that assembly generated. Assembly puts it after all
/// TLVs, possibly followed by symmetric zero padding. Callers check
/// `StampResponse::tlv_hmac_generated`; echoed HMACs must stay unchanged.
pub(super) fn sign_tlvs(data: &mut [u8], base: usize, key: &HmacKey) {
    const HMAC_TLV_SIZE: usize = TLV_HEADER_SIZE + HMAC_TLV_VALUE_SIZE;
    if data.len() < base + HMAC_TLV_SIZE {
        return;
    }
    // RFC 8972 §4.8: the HMAC covers the base Sequence Number and every
    // TLV before the HMAC TLV.
    let sign = |data: &mut [u8], hmac_at: usize| {
        let digest = key.compute_parts([&data[..4], &data[base..hmac_at]]);
        data[hmac_at + TLV_HEADER_SIZE..hmac_at + HMAC_TLV_SIZE].copy_from_slice(&digest);
    };
    // BER replies may carry nonzero Extra Padding after the HMAC. Walk
    // structural frames even past semantic M: assembly owns this generated
    // HMAC, and a well-framed error TLV still belongs in its signed prefix.
    let mut pos = base;
    while let Some(tlv) = TlvSpan::at(data, pos) {
        if tlv.tlv_type.is_hmac() && tlv.len == HMAC_TLV_VALUE_SIZE {
            sign(data, tlv.start);
            return;
        }
        pos = tlv.end();
    }
    // Otherwise the HMAC is the last TLV, followed only by zero padding. Match
    // its header after the flags byte: type, then the u16 length 16.
    let hmac_type = TlvType::Hmac.to_byte();
    let header_tail = [hmac_type, 0, HMAC_TLV_VALUE_SIZE as u8];
    for pos in (base..=data.len() - HMAC_TLV_SIZE).rev() {
        if data[pos + 1..pos + TLV_HEADER_SIZE] == header_tail
            && data[pos + HMAC_TLV_SIZE..].iter().all(|b| *b == 0)
        {
            sign(data, pos);
            return;
        }
    }
}
