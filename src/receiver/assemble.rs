//! Reflected packet assembly (RFC 8762 §4.3) with TLV handling (RFC 8972).

use super::*;

/// Assembles an unauthenticated reflected packet from a received test packet.
///
/// `rcvt` is the receive timestamp, `ttl` the request's TTL/Hop Limit and
/// `reflector_error_estimate` the reflector's own estimate in wire format.
/// `reflector_seq` replaces the echoed Sequence Number in stateful mode
/// (RFC 8762 §4.3.1).
pub fn assemble_unauth_answer(
    packet: &PacketUnauthenticated,
    cs: ClockFormat,
    rcvt: u64,
    ttl: u8,
    reflector_error_estimate: u16,
    reflector_seq: Option<u32>,
) -> ReflectedPacketUnauthenticated {
    // RFC 8972 §3 Figure 2: the reflected packet carries the Session-Sender
    // Identifier once, in the two octets after the reflector's own Error
    // Estimate. The run after the Session-Sender Error Estimate stays MBZ.
    ReflectedPacketUnauthenticated {
        sess_sender_timestamp: packet.timestamp,
        sess_sender_err_estimate: packet.error_estimate,
        sess_sender_seq_number: packet.sequence_number,
        mbz2: [0; 2],
        sess_sender_ttl: ttl,
        sequence_number: reflector_seq.unwrap_or(packet.sequence_number),
        error_estimate: reflector_error_estimate,
        timestamp: generate_timestamp(cs),
        receive_timestamp: rcvt,
        ssid: packet.ssid,
        mbz3: [0; 3],
    }
}

/// Assembles an unauthenticated reflected packet with symmetric size (RFC 8762 §4.3).
///
/// The 44-byte base is followed by a copy of `original_data` beyond its first
/// 44 bytes, so the reply matches the request's length.
pub(crate) fn assemble_unauth_answer_symmetric(
    packet: &PacketUnauthenticated,
    original_data: &[u8],
    cs: ClockFormat,
    rcvt: u64,
    ttl: u8,
    reflector_error_estimate: u16,
    reflector_seq: Option<u32>,
) -> Vec<u8> {
    let base = assemble_unauth_answer(
        packet,
        cs,
        rcvt,
        ttl,
        reflector_error_estimate,
        reflector_seq,
    );
    let mut response = base.to_bytes().to_vec();

    // Copy any content beyond the base packet (RFC 8762 §4.3).
    if let Some(tail) = original_data.get(UNAUTH_BASE_SIZE..) {
        response.extend_from_slice(tail);
    }

    response
}

/// Assembles an authenticated reflected packet from a received test packet.
///
/// Parameters match [`assemble_unauth_answer`]; `hmac_key`, when present,
/// signs the base packet (RFC 8762 §4.4).
pub fn assemble_auth_answer(
    packet: &PacketAuthenticated,
    cs: ClockFormat,
    rcvt: u64,
    ttl: u8,
    reflector_error_estimate: u16,
    hmac_key: Option<&HmacKey>,
    reflector_seq: Option<u32>,
) -> ReflectedPacketAuthenticated {
    let mut response = ReflectedPacketAuthenticated {
        sess_sender_timestamp: packet.timestamp,
        sess_sender_err_estimate: packet.error_estimate,
        sess_sender_seq_number: packet.sequence_number,
        sess_sender_ttl: ttl,
        sequence_number: reflector_seq.unwrap_or(packet.sequence_number),
        error_estimate: reflector_error_estimate,
        timestamp: generate_timestamp(cs),
        receive_timestamp: rcvt,
        ssid: packet.ssid,
        mbz0: [0u8; 12],
        mbz1: [0u8; 4],
        mbz2: [0u8; 8],
        mbz3: [0u8; 12],
        mbz4: [0u8; 6],
        mbz5: [0u8; 15],
        hmac: [0u8; 16],
    };

    if let Some(key) = hmac_key {
        let bytes = response.to_bytes();
        response.hmac = compute_packet_hmac(key, &bytes, AUTH_HMAC_OFFSET);
    }

    response
}

/// Assembles an authenticated reflected packet with symmetric size (RFC 8762 §4.3).
///
/// The 112-byte base is followed by a copy of `original_data` beyond its
/// first 112 bytes, outside the base HMAC's coverage.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_auth_answer_symmetric(
    packet: &PacketAuthenticated,
    original_data: &[u8],
    cs: ClockFormat,
    rcvt: u64,
    ttl: u8,
    reflector_error_estimate: u16,
    hmac_key: Option<&HmacKey>,
    reflector_seq: Option<u32>,
) -> Vec<u8> {
    let base = assemble_auth_answer(
        packet,
        cs,
        rcvt,
        ttl,
        reflector_error_estimate,
        hmac_key,
        reflector_seq,
    );
    let mut response = base.to_bytes().to_vec();

    // Copy any content beyond the base packet (RFC 8762 §4.3).
    if let Some(tail) = original_data.get(AUTH_BASE_SIZE..) {
        response.extend_from_slice(tail);
    }

    response
}

/// Session policy for a BER request. Standalone processing can use a
/// provisioned session without contributing to live counters.
#[derive(Clone, Copy)]
pub(crate) struct BerContext<'a> {
    pub pattern: &'a crate::ber::Pattern,
    pub counters: Option<&'a ReflectorCounters>,
}

/// Assembles an unauthenticated reflected packet with TLV handling (RFC 8972).
///
/// Per RFC 8972 §4.8, on HMAC verification failure, TLVs are echoed with I-flag
/// set on ALL TLVs rather than dropping the packet. Return the selected
/// signing key alongside the reply for final per-transmission signing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_unauth_answer_with_tlvs<'a>(
    packet: &PacketUnauthenticated,
    original_data: &[u8],
    cs: ClockFormat,
    rcvt: u64,
    ttl: u8,
    reflector_error_estimate: u16,
    reflector_seq: Option<u32>,
    tlv_mode: impl Into<RequestTlvs<'a>>,
    keys: Option<KeyCandidates<'a>>,
    verify_incoming_hmac: bool,
    ctx: &ProcessingContext,
    ber: Option<BerContext<'_>>,
) -> (StampResponse, Option<&'a HmacKey>) {
    let base = assemble_unauth_answer(
        packet,
        cs,
        rcvt,
        ttl,
        reflector_error_estimate,
        reflector_seq,
    );
    assemble_tlv_reply(
        &base.to_bytes(),
        original_data,
        tlv_mode.into(),
        TlvVerification {
            keys,
            verify: verify_incoming_hmac,
            require_hmac_tlv: false,
        },
        ctx,
        ber,
    )
}

/// Assembles an authenticated reflected packet with TLV handling (RFC 8972).
///
/// Per RFC 8972 §4.8, on HMAC verification failure, TLVs are echoed with I-flag
/// set on ALL TLVs rather than dropping the packet. With verification on,
/// authenticated mode also requires an HMAC TLV unless the request carries
/// only Extra Padding.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_auth_answer_with_tlvs<'a>(
    packet: &PacketAuthenticated,
    original_data: &[u8],
    cs: ClockFormat,
    rcvt: u64,
    ttl: u8,
    reflector_error_estimate: u16,
    hmac_key: Option<&'a HmacKey>,
    reflector_seq: Option<u32>,
    tlv_mode: impl Into<RequestTlvs<'a>>,
    verify_incoming_hmac: bool,
    ctx: &ProcessingContext,
    ber: Option<BerContext<'_>>,
) -> StampResponse {
    let base = assemble_auth_answer(
        packet,
        cs,
        rcvt,
        ttl,
        reflector_error_estimate,
        hmac_key,
        reflector_seq,
    );
    assemble_tlv_reply(
        &base.to_bytes(),
        original_data,
        tlv_mode.into(),
        TlvVerification {
            // A valid base fixes the only eligible extension key.
            keys: hmac_key.map(KeyCandidates::from),
            verify: verify_incoming_hmac,
            require_hmac_tlv: verify_incoming_hmac,
        },
        ctx,
        ber,
    )
    .0
}

/// Strict admission measures on the private parsed copy. Keep even a
/// deliberately excluded sample distinct from a request awaiting measurement.
pub(crate) enum BerAdmission {
    Pending,
    Measured(Option<crate::ber::Sample>),
}

/// Inventory and strict listeners reuse the verified request and matching
/// key. Ordinary requests retain the RFC 8972 error echo path.
pub(crate) enum RequestTlvs<'a> {
    Unchecked(TlvHandlingMode),
    Admitted(TlvList, Option<&'a HmacKey>, BerAdmission),
}

impl From<TlvHandlingMode> for RequestTlvs<'_> {
    fn from(mode: TlvHandlingMode) -> Self {
        Self::Unchecked(mode)
    }
}

impl<'a> RequestTlvs<'a> {
    /// Strict admission has already validated the control and its signature.
    /// Ignore mode discards the parsed list and never handles Type 12.
    pub(super) fn handles_control(&self) -> bool {
        matches!(self, Self::Admitted(tlvs, ..) if tlvs.non_hmac_tlvs().iter().any(|tlv|
            tlv.tlv_type == TlvType::ReflectedControl && tlv.is_processable()))
    }

    pub(super) fn admit(
        data: &[u8],
        base: usize,
        keys: Option<KeyCandidates<'a>>,
        ctx: &ProcessingContext,
        require_member: bool,
        pattern: &crate::ber::Pattern,
    ) -> Option<Self> {
        let bytes = data.get(base..)?;
        let (mut tlvs, malformed) = TlvList::parse_lenient(bytes);
        if malformed || tlvs.wire_size() != bytes.len() {
            return None;
        }
        let matched = tlvs
            .verify_reflector_tlvs(keys, &data[..4], bytes, base == AUTH_BASE_SIZE)
            .ok()?;
        if !tlvs.allows_processing() {
            return None;
        }
        let mut member_seen = false;
        for tlv in tlvs.non_hmac_tlvs() {
            if ctx.strict_tlv_admission && tlv.is_malformed() {
                return None;
            }
            match tlv.tlv_type {
                TlvType::MicroSessionId => {
                    if member_seen || !tlv.is_processable() {
                        return None;
                    }
                    let value = crate::tlv::MicroSessionIdTlv::from_raw(tlv).ok()?;
                    if value.sender_micro_session_id == 0
                        || ctx.reflector_member_link_id.is_some_and(|id| {
                            value.reflector_micro_session_id != 0
                                && value.reflector_micro_session_id != id
                        })
                    {
                        return None;
                    }
                    member_seen = true;
                }
                TlvType::ReflectedControl if ctx.strict_tlv_admission => {
                    admit_control_children(&tlv.value, ctx)?;
                }
                _ => {}
            }
        }
        if require_member && !member_seen {
            return None;
        }
        let ber = if ctx.strict_tlv_admission && tlvs.has_ber() {
            // Validate cardinality, child values and pattern alignment
            // without treating errors in the padding itself as corruption
            // of the request. Publish counters only after session admission.
            let (errors, sample) = tlvs.measure_ber(pattern);
            if !errors.is_empty() {
                return None;
            }
            BerAdmission::Measured(sample)
        } else {
            BerAdmission::Pending
        };
        if ctx.tlv_mode == TlvHandlingMode::Ignore {
            return Some(Self::Unchecked(TlvHandlingMode::Ignore));
        }
        Some(Self::Admitted(tlvs, matched, ber))
    }
}

/// How the request's TLV HMAC is checked (RFC 8972 §4.8).
struct TlvVerification<'a> {
    /// Verifies the request's TLVs when `verify` is set, and signs the
    /// reply's TLVs when `assemble_tlv_reply` decides the reply is signed.
    keys: Option<KeyCandidates<'a>>,
    verify: bool,
    /// Treat a missing HMAC TLV as an integrity failure.
    require_hmac_tlv: bool,
}

/// Appends the request's TLVs to an assembled base packet and processes them.
/// The base HMAC, when present, covers only the base, so the TLVs and any
/// copied tail never affect it.
fn assemble_tlv_reply<'a>(
    base_bytes: &[u8],
    original_data: &[u8],
    input: RequestTlvs<'a>,
    verification: TlvVerification<'a>,
    ctx: &ProcessingContext,
    ber: Option<BerContext<'_>>,
) -> (StampResponse, Option<&'a HmacKey>) {
    let base_size = base_bytes.len();
    // Each queued response owns its output buffer; reserve the incoming size
    // and a possible generated TLV HMAC before appending the chain.
    let capacity =
        original_data
            .len()
            .max(base_size)
            .saturating_add(if verification.keys.is_some() {
                TLV_HEADER_SIZE + HMAC_TLV_VALUE_SIZE
            } else {
                0
            });
    let mut response = Vec::with_capacity(capacity);
    response.extend_from_slice(base_bytes);
    let Some(tlv_data) = original_data.get(base_size..).filter(|d| !d.is_empty()) else {
        return (StampResponse::new(response), None);
    };
    let (mut tlvs, verified, measurement) = match input {
        RequestTlvs::Unchecked(TlvHandlingMode::Ignore) => {
            response.extend_from_slice(tlv_data);
            return (StampResponse::new(response), None);
        }
        RequestTlvs::Unchecked(TlvHandlingMode::Echo) => {
            let (mut tlvs, _) = TlvList::parse_lenient(tlv_data);
            let verified = tlvs.verify_reflector_tlvs(
                verification.keys.filter(|_| verification.verify),
                &original_data[..4],
                tlv_data,
                verification.require_hmac_tlv,
            );
            (tlvs, verified, BerAdmission::Pending)
        }
        RequestTlvs::Admitted(tlvs, matched, measurement) => (tlvs, Ok(matched), measurement),
    };
    // RFC 8972 §4.8: authenticated packets carrying TLVs MUST include an HMAC
    // TLV. In open mode the HMAC TLV is optional and the sender enables it, so
    // the reply carries one only when the request did, unless the reflector
    // is set to sign every reply with TLVs (`--tlv-hmac on`). Adding one
    // unasked would also break the default symmetrical size (RFC 8762 §4).
    // A tail without TLVs, such as TWAMP Light padding, has nothing to sign,
    // and §4.8 exempts an authenticated packet whose only TLV is Extra Padding.
    let sign_reply = !tlvs.is_empty()
        && (tlvs.hmac_tlv().is_some()
            || ctx.always_sign_tlv_replies
            || (base_size == AUTH_BASE_SIZE && !tlvs.contains_only_extra_padding()));
    // Bytes the parser left alone: an all-zero tail or 1-3 octets too short
    // for a TLV header.
    let unparsed_tail = &tlv_data[tlvs.wire_size().min(tlv_data.len())..];

    let process = verified.is_ok() && tlvs.allows_processing();
    // Unsigned open requests have no key identity. If policy requires a
    // generated HMAC, use the active key. Never sign a failed integrity echo.
    let signing_key = match verified {
        Ok(matched) if sign_reply => matched.or_else(|| verification.keys.map(|keys| keys.active)),
        _ => None,
    };
    let mut response_info = StampResponse::new(Vec::new());
    // A malformed BER child stops processing of later containers. Resolve
    // that boundary before rewriting any other child or counting outer flags.
    let pattern = ber.map_or(&crate::ber::Pattern::Default, |b| b.pattern);
    let has_ber = tlvs.has_ber();
    let mut sample = None;
    if process {
        match measurement {
            BerAdmission::Pending => {
                (response_info.ber_conformance, sample) = tlvs.measure_ber(pattern)
            }
            BerAdmission::Measured(result) => sample = result,
        }
        tlvs.mark_malformed_child();
    }
    // This C is generated by local length validation before HMAC admission.
    // Preserve its cause even when verification sets I.
    response_info
        .ber_conformance
        .merge(tlvs.short_ber_conformance_errors());

    #[cfg(feature = "metrics")]
    if ctx.metrics_enabled {
        let (u_count, m_count, i_count) = tlvs.count_error_flags();
        crate::metrics::reflector_metrics::record_tlv_errors(u_count, m_count, i_count);
    }

    // On HMAC failure only echo, with I set (RFC 8972 §4.8). With a malformed
    // TLV, process the TLVs before it; the flags already mark it M and the
    // rest U (RFC 8972 §4).
    let result = if process {
        apply_semantic_tlv_processing(&mut tlvs, ctx, signing_key, base_bytes, pattern)
    } else {
        None
    };
    if let Some(counters) = ber.and_then(|b| b.counters) {
        // Type 12 can flag BER after measuring the original padding. Keep
        // receive accounting independent of routing, send retries and bursts.
        if result
            .as_ref()
            .is_some_and(|r| !r.ber_conformance.is_empty())
        {
            sample = None;
        }
        counters.record_ber_request(has_ber, sample);
    }
    if process {
        let Some(result) = result else {
            return (
                StampResponse {
                    return_path_action: ReturnPathAction::SuppressReply,
                    ..StampResponse::new(response)
                },
                None,
            );
        };
        response_info.cos_request = result.cos_request;
        response_info.cos_reply_policy = result.cos_reply_policy;
        response_info.return_path_action = result.return_path_action;
        response_info.reflected_control = result.reflected_control;
        response_info.reply_source = result.reply_source;
        response_info.tlv_hmac_generated = result.tlv_hmac_generated;
        response_info.tlv_processed = true;
        response_info.ber_conformance.merge(result.ber_conformance);
        response_info.tlv_conformance.merge(result.tlv_conformance);
    } else {
        // Observe only bounded child headers in known container layouts; this
        // neither validates nor mutates opaque values.
        response_info
            .tlv_conformance
            .merge(tlvs.preserved_peer_c_errors(false));
    }

    tlvs.write_to(&mut response);

    // Preserve only the received unparsed tail (RFC 8762 §4.3/§4.6). Do not
    // refill removed header TLVs with raw zeros: after an HMAC those would be
    // unframed non-padding TLVs. The header size limit intentionally permits a
    // shorter reply. Skip when Type 12 controls the reply length (RFC 10052
    // §3). The tail lies outside both HMACs.
    if response_info.reflected_control.is_none() && response.len() < original_data.len() {
        let take = unparsed_tail
            .len()
            .min(original_data.len() - response.len());
        if tlvs.hmac_tlv().is_none() {
            response.extend_from_slice(&unparsed_tail[..take]);
        } else if take >= TLV_HEADER_SIZE {
            // Only Extra Padding may follow the HMAC TLV (RFC 8972 §4.8), so
            // the zero tail is framed as one to keep the reply symmetrical.
            // A tail shorter than a TLV header is dropped.
            let mut padding =
                crate::tlv::ExtraPaddingTlv::new_zeros(take - TLV_HEADER_SIZE).to_raw();
            padding.clear_reflector_flags();
            response.extend_from_slice(&padding.wire_header());
            response.extend_from_slice(&padding.value);
        }
    }
    response_info.data = response;
    let signing_key = signing_key.filter(|_| response_info.tlv_hmac_generated);
    (response_info, signing_key)
}
