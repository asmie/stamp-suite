//! Finalize every datagram at its actual send attempt, including burst copies.

mod datagram;
mod errors;
mod queue;
#[cfg(target_os = "linux")]
mod reply_headers;
mod shape;
#[cfg(target_os = "windows")]
mod windows;

// The test modules below reach every helper through `use super::*`.
pub(super) use datagram::DatagramSender;
#[cfg(test)]
use datagram::*;
#[cfg(any(not(target_os = "linux"), test))]
pub(super) use errors::cos_apply_error;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(super) use errors::local_send_error;
use errors::*;
pub(super) use queue::{QueuedTransmission, ReplyBudget, ReplyQueue, ShutdownDrain};
use shape::*;

use super::{
    cos::{MarkingSupport, ReplyMarking},
    RateLimiter, ReflectorCounters, StampResponse, AUTH_BASE_SIZE, AUTH_HMAC_OFFSET,
    UNAUTH_BASE_SIZE,
};
use crate::{
    clock_format::ClockFormat,
    crypto::HmacKey,
    session::Session,
    tlv::{
        ReturnPathAction, TlvFlags, TlvSpan, TlvType, DIRECT_MEASUREMENT_TLV_VALUE_SIZE,
        FOLLOW_UP_TELEMETRY_TLV_VALUE_SIZE, HMAC_TLV_VALUE_SIZE, TLV_HEADER_SIZE,
    },
};
use std::{
    cmp::Ordering as CmpOrdering,
    collections::BinaryHeap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub(super) struct SendOptions {
    pub tos: u8,
    /// False when marking is unavailable (CoS RPE=01), or not requested on Windows.
    pub apply_tos: bool,
    pub source: Option<IpAddr>,
    /// Egress interface for RFC 9503 same-link replies (Linux only).
    pub egress_ifindex: Option<u32>,
    pub srh: Option<Arc<[u8]>>,
    pub mpls: Option<crate::mpls::MplsPath>,
    #[cfg(target_os = "linux")]
    pub lag_mark: Option<u32>,
    #[cfg(target_os = "linux")]
    pub reply_headers: Option<reply_headers::ReplyHeaders>,
    pub dont_fragment: bool,
}

impl SendOptions {
    /// Marked sends always validate the route and include the label overhead.
    fn requires_mtu(&self) -> bool {
        self.dont_fragment || self.mpls.is_some()
    }
}

/// Request-owned transport policy, prepared only when the first copy is eligible.
/// Attempts clone these options; fallbacks never alter later copies' policy.
struct TransportPlan {
    target: SocketAddr,
    options: SendOptions,
    unsupported_srh: bool,
}

impl TransportPlan {
    fn new(response: &StampResponse, source: SocketAddr, base: usize, srv6: bool) -> Self {
        let mut target = response
            .return_path_action
            .alternate_destination()
            .unwrap_or(source);
        if let (SocketAddr::V6(peer), SocketAddr::V6(sender)) = (&mut target, source) {
            if peer.ip().is_unicast_link_local() && peer.scope_id() == 0 {
                peer.set_scope_id(sender.scope_id());
            }
        }
        let mut options = SendOptions {
            apply_tos: !cfg!(windows) || response.cos_request.is_some(),
            tos: response
                .cos_request
                .map_or(0, |(d, e)| crate::tos::Tos::new(d, e).0),
            source: response
                .reply_source
                .filter(|s| crate::reply_source::supported() && s.is_ipv4() == target.is_ipv4()),
            egress_ifindex: match response.return_path_action {
                ReturnPathAction::SameLink(index) => Some(index),
                _ => None,
            },
            srh: None,
            #[cfg(target_os = "linux")]
            lag_mark: None,
            #[cfg(target_os = "linux")]
            reply_headers: None,
            mpls: match &response.return_path_action {
                ReturnPathAction::MplsForward { path, .. } => Some(path.clone()),
                _ => None,
            },
            dont_fragment: response.reflected_control.is_some()
                || has_reflected_headers(&response.data, base)
                || (has_ber(&response.data, base) && ber_route_mtu_supported(target.ip())),
        };
        let mut unsupported_srh = false;
        if let ReturnPathAction::Srv6Forward { sids, .. } = &response.return_path_action {
            if let (true, IpAddr::V6(destination)) = (srv6, target.ip()) {
                options.srh = crate::srv6::build_reply_srh(sids, destination).map(Arc::from);
            }
            unsupported_srh = options.srh.is_none();
        }
        Self {
            target,
            options,
            unsupported_srh,
        }
    }
}

pub(super) struct Transmission {
    response: StampResponse,
    plan: Option<TransportPlan>,
    pub session: Arc<Session>,
    source: SocketAddr,
    clock: ClockFormat,
    auth: bool,
    stateful: bool,
    key: Option<HmacKey>,
    received_dscp: u8,
    srv6: bool,
    pub remaining: u16,
    /// Target for the next copy. The first successful attempt anchors it.
    deadline: Option<Instant>,
    min_gap_ns: u32,
    #[cfg(all(
        feature = "hwtstamp",
        target_os = "linux",
        any(feature = "ttl-nix", not(feature = "ttl-pnet"))
    ))]
    trace_burst: Option<u32>,
    first: bool,
    /// A target an earlier copy could not mark (option-setting failed for
    /// both the request and the Not-ECT fallback). Later copies to it start
    /// in that final state instead of failing the same attempts again.
    marking_unavailable_for: Option<SocketAddr>,
}

impl Transmission {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        response: StampResponse,
        session: Arc<Session>,
        source: SocketAddr,
        clock: ClockFormat,
        auth: bool,
        stateful: bool,
        key: Option<HmacKey>,
        received_dscp: u8,
        srv6: bool,
    ) -> Self {
        let extra = response.reflected_control.map_or(0, |b| b.extra_copies);
        Self {
            response,
            plan: None,
            session,
            source,
            clock,
            auth,
            stateful,
            key,
            received_dscp,
            srv6,
            remaining: extra.saturating_add(1),
            deadline: None,
            min_gap_ns: 0,
            #[cfg(all(
                feature = "hwtstamp",
                target_os = "linux",
                any(feature = "ttl-nix", not(feature = "ttl-pnet"))
            ))]
            trace_burst: None,
            first: true,
            marking_unavailable_for: None,
        }
    }

    /// A queued burst keeps the arrival member for its entire lifetime.
    /// No redirect or route fallback may replace this local binding.
    #[cfg(all(
        target_os = "linux",
        any(feature = "ttl-nix", not(feature = "ttl-pnet"))
    ))]
    pub(super) fn pin_member(
        mut self,
        member: crate::lag::reflector::Member,
        bond: Option<u32>,
    ) -> Self {
        let base = if self.auth {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        let compatible = matches!(
            self.response.return_path_action,
            ReturnPathAction::Normal
                | ReturnPathAction::SameLink(_)
                | ReturnPathAction::UnsupportedSr
        );
        if !compatible || !self.response.tlv_processed || bond.is_none() {
            self.response.return_path_action = ReturnPathAction::SuppressReply;
            return self;
        }
        let mut plan = TransportPlan::new(&self.response, self.source, base, self.srv6);
        plan.options.lag_mark = Some(member.mark);
        plan.options.egress_ifindex = bond;
        self.plan = Some(plan);
        self
    }

    /// One reflector socket per trace. OPT_ID identifies each successful
    /// send, including interleaved bursts and stateless sequence reuse.
    #[cfg(all(
        feature = "hwtstamp",
        target_os = "linux",
        any(feature = "ttl-nix", not(feature = "ttl-pnet"))
    ))]
    pub fn trace_paced_send(&mut self, id: u32, before: u16) -> bool {
        if before == 1 && self.trace_burst.is_none() {
            return false;
        }
        if !tracing::enabled!(target: "stamp_suite::pacing", tracing::Level::DEBUG) {
            return false;
        }
        let Some(control) = self.response.reflected_control else {
            return false;
        };
        let burst = *self.trace_burst.get_or_insert(id);
        let count = control.extra_copies + 1;
        tracing::debug!(target: "stamp_suite::pacing", id, burst, count,
            copy = count - before, interval_ns = control.interval_ns, "type12_send");
        true
    }

    /// Keep a late wakeup from compressing the next gap past either
    /// configured limit. An admitted burst already fits both ceilings.
    pub fn with_pacing_limits(mut self, min_interval_ns: u32, max_rate: u64) -> Self {
        if self.remaining > 1 {
            // Admitted payloads fit the u16 administrative cap. Round up
            // rather than losing a fractional nanosecond to division.
            let bytes = self.response.data.len() as u64;
            let rate_gap = (bytes * 1_000_000_000).div_ceil(max_rate.max(1));
            self.min_gap_ns = min_interval_ns.max(rate_gap.try_into().unwrap_or(u32::MAX));
        }
        self
    }

    #[cfg(test)]
    pub fn send_next(
        &mut self,
        counters: &ReflectorCounters,
        limiter: &RateLimiter,
        send: impl FnMut(&[u8], SocketAddr, &SendOptions) -> io::Result<usize>,
    ) -> Option<u32> {
        self.send_next_with_mtu(counters, limiter, |_, _, _| Ok(usize::MAX), send)
    }

    /// Tests with a simulated full traffic-class backend.
    #[cfg(test)]
    fn send_next_with_mtu(
        &mut self,
        counters: &ReflectorCounters,
        limiter: &RateLimiter,
        payload_cap: impl FnMut(SocketAddr, &SendOptions, bool) -> io::Result<usize>,
        send: impl FnMut(&[u8], SocketAddr, &SendOptions) -> io::Result<usize>,
    ) -> Option<u32> {
        self.send_next_with_marking(
            MarkingSupport::TrafficClass,
            counters,
            limiter,
            payload_cap,
            send,
        )
    }

    /// Check policy and the destination budget for every copy and routing
    /// fallback, then shape, timestamp and sign before the actual send.
    pub fn send_next_with_marking(
        &mut self,
        backend: impl ReplyMarking,
        counters: &ReflectorCounters,
        limiter: &RateLimiter,
        payload_cap: impl FnMut(SocketAddr, &SendOptions, bool) -> io::Result<usize>,
        send: impl FnMut(&[u8], SocketAddr, &SendOptions) -> io::Result<usize>,
    ) -> Option<u32> {
        match self.try_send_next_with_mtu(backend, counters, limiter, payload_cap, send) {
            Ok(sequence) => Some(sequence),
            Err(reason) => {
                counters.record_drop(reason);
                self.remaining = 0;
                None
            }
        }
    }

    /// Sends the next copy, or returns the drop reason label: `session_expired`,
    /// `suppressed`, `rate_limited`, `cos_policy` (a DSCP requirement that
    /// the backend cannot enforce), `mtu_exceeded` (the mandatory fields do not fit the route MTU)
    /// or `send_failed`.
    fn try_send_next_with_mtu(
        &mut self,
        mut backend: impl ReplyMarking,
        counters: &ReflectorCounters,
        limiter: &RateLimiter,
        mut payload_cap: impl FnMut(SocketAddr, &SendOptions, bool) -> io::Result<usize>,
        mut send: impl FnMut(&[u8], SocketAddr, &SendOptions) -> io::Result<usize>,
    ) -> Result<u32, &'static str> {
        let Some(_active) = self.session.transmission_guard() else {
            return Err("session_expired");
        };
        if matches!(
            self.response.return_path_action,
            ReturnPathAction::SuppressReply
        ) {
            return Err("suppressed");
        }
        if !self.first && !limiter.allow(self.source.ip()) {
            counters
                .packets_rate_limited
                .fetch_add(1, Ordering::Relaxed);
            return Err("rate_limited");
        }
        self.first = false;
        let base = if self.auth {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        // Derive the policy while the response still owns its TLVs. Taking
        // the only copy first would hide header/BER MTU requirements.
        let plan = self.plan.get_or_insert_with(|| {
            TransportPlan::new(&self.response, self.source, base, self.srv6)
        });
        // The last copy can take the buffer; earlier copies need it again.
        let mut data = if self.remaining <= 1 {
            std::mem::take(&mut self.response.data)
        } else {
            self.response.data.clone()
        };
        let sequence = if self.stateful {
            self.session.peek_sequence_number()
        } else {
            u32::from_be_bytes(data[..4].try_into().expect("validated response base"))
        };
        data[..4].copy_from_slice(&sequence.to_be_bytes());
        // Echoes keep the values assembly left in them. Refreshing an echo
        // would change bytes covered by its copied HMAC.
        if self.response.tlv_processed {
            refresh_telemetry(&mut data, base, &self.session, self.stateful);
        }
        if plan.unsupported_srh {
            super::set_return_path_u_flag_in_response(&mut data, base);
        }
        let support = backend.support();
        let mut attempt = Attempt::new(plan);
        let reason = loop {
            if attempt.marking != Marking::Unavailable
                && self.marking_unavailable_for == Some(attempt.target)
            {
                // An earlier copy found this target cannot be marked. Start
                // where that fallback ended, so this copy is shaped,
                // timestamped and signed once, not three times.
                attempt.give_up_marking(&mut data, base, self.response.cos_request.is_some());
            }
            attempt.options.apply_tos = attempt.marking != Marking::Unavailable;
            let mut third_dscp = false;
            let mut marking_reported = attempt.marking_reported;
            if let Some(policy) = &self.response.cos_reply_policy {
                let to_source = attempt.target == self.source;
                let fallback = attempt.marking != Marking::Requested;
                let selection = policy.prepare(
                    &mut backend,
                    attempt.target,
                    to_source,
                    self.received_dscp,
                    fallback,
                    attempt.options.apply_tos,
                )?;
                let (ecn, rpe) = policy.ecn(support, fallback, attempt.marking_reported);
                attempt.options.tos = crate::tos::Tos::new(selection.value, ecn).0;
                policy.apply(&mut data, base, selection, rpe);
                third_dscp = selection.third_value;
                marking_reported = rpe == 1;
            } else if support == MarkingSupport::EcnOnly {
                if self.response.cos_request.is_some() {
                    // A missing policy cannot authorize an OS-selected DSCP.
                    break "cos_policy";
                }
                // An ordinary reply must never inherit the last CoS flow.
                backend
                    .prepare_dscp(attempt.target, None)
                    .map_err(|_| "send_failed")?;
            }
            let mut clamped = false;
            let mut ber_conformance = self.response.ber_conformance;
            let mut tlv_conformance = self.response.tlv_conformance;
            if third_dscp {
                tlv_conformance.insert(crate::tlv::TlvConformanceReason::CosDscpFallback);
            }
            if marking_reported {
                tlv_conformance.insert(crate::tlv::TlvConformanceReason::CosMarkingUnavailable);
            }
            let (target, options) = (attempt.target, &attempt.options);
            let budget = if options.requires_mtu() {
                payload_cap(target, options, attempt.mtu_refreshed)
            } else if cfg!(target_os = "linux")
                && target.is_ipv6()
                && options.egress_ifindex.is_some()
            {
                // IPV6_PKTINFO alone can silently use another interface.
                // Reuse the route check but preserve normal fragmentation.
                payload_cap(target, options, false).map(|_| usize::MAX)
            } else {
                Ok(usize::MAX)
            };
            let admin_cap = self
                .response
                .reflected_control
                .map_or(usize::MAX, |b| usize::from(b.max_size));
            // The route budget already accounts for independent routing
            // overhead. Prefer the complete STAMP reply over optional IP
            // headers. This also keeps the saved child offset valid.
            #[cfg(target_os = "linux")]
            let budget = budget.map(|cap| {
                if let Some(headers) = attempt.options.reply_headers {
                    if data.len() <= admin_cap && data.len() + headers.overhead() <= cap {
                        data[headers.control] &= !TlvFlags::C;
                        tlv_conformance.reply_headers_attached();
                        return cap - headers.overhead();
                    }
                    attempt.options.reply_headers = None;
                }
                cap
            });
            #[cfg(target_os = "linux")]
            let options = &attempt.options;
            #[cfg(target_os = "linux")]
            let attached = budget.as_ref().ok().and(options.reply_headers);
            let result = budget.and_then(|route_cap| {
                let cap = route_cap.min(admin_cap);
                // Shaping needs a copy: another route may allow the untrimmed
                // reply and must not inherit this attempt's C flag/padding.
                // Otherwise reuse data; T3 and generated HMACs are overwritten
                // on every attempt, including after an untrimmed send fails.
                let mut shaped;
                let attempt = if data.len() > cap {
                    shaped = data.clone();
                    &mut shaped
                } else {
                    &mut data
                };
                clamped = fit_reply(
                    attempt,
                    base,
                    cap,
                    self.response.reflected_control.is_some(),
                    &mut ber_conformance,
                    &self.session.ber_pattern,
                )?;
                if tlv_conformance.has_header_reasons() {
                    let mut pos = base;
                    let mut retained = 0;
                    while let Some(tlv) = TlvSpan::at(attempt, pos) {
                        retained += usize::from(is_reflected_header(&tlv) && tlv.flags.processed());
                        pos = tlv.end();
                    }
                    tlv_conformance.retain_headers(retained);
                }
                if let Some(control) = self.response.reflected_control {
                    use crate::tlv::TlvConformanceReason as Reason;

                    // An earlier cap or BER rounding may already have reduced
                    // the payload below this route's budget. Check the original
                    // calculation so tied limits survive even without a refit.
                    if control.calculated_size > cap && has_control_c(attempt, base) {
                        if route_cap <= admin_cap {
                            tlv_conformance.insert(Reason::Type12RouteMtu);
                        }
                        if admin_cap <= route_cap {
                            tlv_conformance.insert(Reason::Type12SizeLimit);
                        }
                        if attempt.len() < cap {
                            tlv_conformance.insert(Reason::Type12PaddingUnencodable);
                        }
                    }
                }
                let timestamp = crate::time::generate_timestamp(self.clock);
                // Reflector Timestamp offset: after the 4-byte Sequence Number,
                // plus 12 MBZ bytes in authenticated mode (RFC 8762 §4.3.2).
                let offset = crate::packets::reflected_timestamp_offset(self.auth);
                attempt[offset..offset + 8].copy_from_slice(&timestamp.to_be_bytes());
                if let Some(key) = &self.key {
                    if self.auth {
                        // The base-packet HMAC covers the octets before it
                        // and ends the base (RFC 8762 §4.3.2).
                        let hmac =
                            crate::crypto::compute_packet_hmac(key, attempt, AUTH_HMAC_OFFSET);
                        attempt[AUTH_HMAC_OFFSET..AUTH_BASE_SIZE].copy_from_slice(&hmac);
                    }
                    if self.response.tlv_hmac_generated {
                        sign_tlvs(attempt, base, key);
                    }
                }
                // Sample only paced copies, immediately before the syscall.
                // A failed attempt cannot anchor the burst or move its phase.
                let dispatch = (self.remaining > 1 && !clamped).then(Instant::now);
                send(attempt, target, options).and_then(|sent| {
                    if sent == attempt.len() {
                        if let Some(control) = self.response.reflected_control {
                            counters.record_type12_size(control.calculated_size, route_cap, sent);
                        }
                        Ok((timestamp, dispatch))
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "incomplete UDP datagram send",
                        ))
                    }
                })
            });
            #[cfg(target_os = "linux")]
            if let (Err(error), Some(headers)) = (&result, attached) {
                // A failed attempt consumed no sequence number. Restore the
                // fallback before any retry, including an MTU recheck.
                data[headers.control] |= TlvFlags::C;
                use nix::libc;
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EPERM
                            | libc::EACCES
                            | libc::EINVAL
                            | libc::ENOPROTOOPT
                            | libc::EOPNOTSUPP
                            | libc::EMSGSIZE
                    )
                ) {
                    attempt.mtu_refreshed |= is_message_too_large(error);
                    attempt.options.reply_headers = None;
                    continue;
                }
            }
            match result {
                Ok((timestamp, dispatch)) => {
                    if let (Some(at), Some(control)) = (dispatch, self.response.reflected_control) {
                        self.deadline = Some(queue::next_deadline(
                            self.deadline,
                            at,
                            control.interval_ns,
                            self.min_gap_ns,
                        ));
                    }
                    if clamped {
                        self.remaining = 1;
                    }
                    if self.stateful {
                        self.session.generate_sequence_number();
                    }
                    self.session.record_transmitted();
                    self.session.record_reflection(sequence, timestamp);
                    counters.record_reflected();
                    counters.record_ber_conformance(ber_conformance);
                    counters.record_tlv_conformance(tlv_conformance);
                    self.remaining -= 1;
                    return Ok(sequence);
                }
                Err(e) if options.requires_mtu() && is_message_too_large(&e) => {
                    // MTU races must not strip SRH, source pinning or CoS. A
                    // fresh route query and re-shape gets one bounded retry.
                    if attempt.mtu_refreshed {
                        break "mtu_exceeded";
                    }
                    attempt.mtu_refreshed = true;
                }
                Err(e) if is_cos_apply_error(&e) && attempt.options.apply_tos => {
                    // Only a marking capability error justifies a downgrade.
                    // Ordinary datagram and routing errors take separate paths.
                    let fallback_dscp = if support == MarkingSupport::EcnOnly {
                        crate::tos::Tos(attempt.options.tos).dscp()
                    } else if let Some(policy) = &self.response.cos_reply_policy {
                        let to_source = attempt.target == self.source;
                        policy.select(to_source, self.received_dscp, true).value
                    } else {
                        self.received_dscp
                    };
                    let not_ect = super::cos_unable_fallback_tos(fallback_dscp);
                    let cos_requested = self.response.cos_request.is_some();
                    if cos_requested
                        && attempt.marking == Marking::Requested
                        && attempt.options.tos != not_ect
                    {
                        super::set_cos_policy_rejected(&mut data, base);
                        attempt.marking = Marking::NotEct;
                        attempt.options.tos = not_ect;
                    } else {
                        // Neither EC1 nor the Not-ECT fallback can be applied
                        // (draft-ietf-bpm-stamp-cos-ecn-00 §3.2). Preserve
                        // routing and sign RPE=01.
                        attempt.give_up_marking(&mut data, base, cos_requested);
                        self.marking_unavailable_for = Some(attempt.target);
                    }
                }
                Err(e) if is_reply_too_large(&e) => {
                    log::debug!("reply cannot fit the route MTU: {e}");
                    break "mtu_exceeded";
                }
                Err(e) if is_local_send_error(&e) => {
                    // The socket, not the reply's route, failed. Changing the
                    // return path would wrongly report it as unusable.
                    log::debug!("reflector cannot send to {}: {e}", attempt.target);
                    break "send_failed";
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::WriteZero
                    ) =>
                {
                    // UDP queue pressure is a failed transmission, never a
                    // reason to downgrade requested routing/CoS metadata.
                    log::debug!("reflector datagram was not sent: {e}");
                    break "send_failed";
                }
                Err(e) => {
                    if !attempt.fall_back_route(
                        &mut data,
                        base,
                        self.source,
                        self.response.reply_source,
                        self.response.cos_reply_policy.is_some(),
                    ) {
                        log::debug!("reflector send to {} failed: {e}", attempt.target);
                        break "send_failed";
                    }
                }
            }
        };
        Err(reason)
    }
}

/// How far the CoS marking fallback has gone for the current target
/// (draft-ietf-bpm-stamp-cos-ecn-00 §3.2). Each option-setting failure moves
/// one step down; it never moves back for the same target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Marking {
    /// Apply the admitted DSCP and the requested ECN.
    Requested,
    /// The requested marking could not be set: retry with Not-ECT.
    NotEct,
    /// No marking can be set: send with the OS default and report RPE=01.
    Unavailable,
}

/// Where one copy's send attempts stand. Every retry moves exactly one of
/// these forward (a marking step, the single MTU refresh, or one route
/// fallback), which is what bounds the send loop.
struct Attempt {
    target: SocketAddr,
    options: SendOptions,
    marking: Marking,
    /// RPE=01 has been written into a processed CoS TLV of this copy.
    marking_reported: bool,
    /// The route MTU has been queried afresh after EMSGSIZE on this route.
    mtu_refreshed: bool,
}

impl Attempt {
    fn new(plan: &TransportPlan) -> Self {
        Self {
            target: plan.target,
            options: plan.options.clone(),
            marking: if plan.options.apply_tos {
                Marking::Requested
            } else {
                Marking::Unavailable
            },
            marking_reported: false,
            mtu_refreshed: false,
        }
    }

    /// Stop marking this copy. A CoS reply reports the refused request and
    /// RPE=01 in its processed CoS TLVs.
    fn give_up_marking(&mut self, data: &mut [u8], base: usize, cos_requested: bool) {
        if cos_requested {
            super::set_cos_policy_rejected(data, base);
            self.marking_reported |= super::reply_bytes::set_cos_marking_unavailable(data, base);
        }
        self.marking = Marking::Unavailable;
    }

    /// Drop the next routing request the failed send depended on, in RFC 9503
    /// §4 order: the arrival-link pin, the segment list, source pinning, and finally
    /// the alternate destination in favour of the sender. Returns false when
    /// nothing is left to drop.
    fn fall_back_route(
        &mut self,
        data: &mut [u8],
        base: usize,
        source: SocketAddr,
        reply_source: Option<IpAddr>,
        cos_policy: bool,
    ) -> bool {
        #[cfg(target_os = "linux")]
        if self.options.lag_mark.is_some() {
            return false;
        }
        self.mtu_refreshed = false;
        if self.options.egress_ifindex.take().is_some()
            || self.options.srh.take().is_some()
            || self.options.mpls.take().is_some()
        {
            // The arrival link or segment list cannot carry the reply.
            super::set_return_path_u_flag_in_response(data, base);
        } else if self.options.source.take().is_some() {
            // RFC 9503 source pinning is best-effort.
        } else if self.target != source {
            self.target = source;
            if cos_policy {
                // The sender's own destination policy applies afresh.
                self.marking = Marking::Requested;
                self.marking_reported = false;
            }
            self.options.source = reply_source
                .filter(|s| crate::reply_source::supported() && s.is_ipv4() == source.is_ipv4());
            super::set_return_path_u_flag_in_response(data, base);
        } else {
            return false;
        }
        true
    }
}

/// Whether this platform's route-MTU lookup covers a standalone BER reply to
/// `target`, so the reply can be sized and sent with fragmentation disabled.
fn ber_route_mtu_supported(target: IpAddr) -> bool {
    #[cfg(target_os = "macos")]
    {
        crate::net_policy::macos_mtu::native_unicast(target)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = target;
        cfg!(any(target_os = "linux", target_os = "windows"))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ber_tests;

#[cfg(test)]
mod diagnostics_tests;

#[cfg(test)]
mod benchmarks;

#[cfg(test)]
mod type12_diagnostics_tests;

#[cfg(test)]
mod header_diagnostics_tests;

#[cfg(test)]
mod cos_control_diagnostics_tests;

#[cfg(test)]
mod peer_c_diagnostics_tests;

#[cfg(test)]
mod dscp_tests;

#[cfg(any(target_os = "macos", test))]
mod send_buffer;
