mod access_report;
mod burst;
mod congestion;
pub(crate) mod ecn;
pub(crate) mod ext_control;
pub(crate) mod measurements;
mod observer;
mod packet;
mod pending;
pub(crate) mod reply_headers;
mod run;
mod schedule;
pub(crate) mod session_state;
mod socket;
pub(crate) mod telemetry;
#[cfg(target_os = "windows")]
mod timer;
mod validate;

pub(crate) use access_report::*;
use congestion::*;
pub use observer::{SenderObserver, SenderObservers};
pub use packet::*;
pub use run::{check_imix, run_micro_sessions};
use socket::*;
use validate::*;

use measurements::{Measurements, ReplyKey, ReplyObservation};

use telemetry::{FlagCounts, HmacStatus, TlvTelemetry};

// Kernel TX-timestamp bookkeeping in `run` and its tests key by OPT_ID.
#[cfg(all(feature = "hwtstamp", target_os = "linux"))]
use std::collections::HashMap;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use tokio::net::UdpSocket;

use crate::{
    ber::BerCollector,
    clock_format::ClockFormat,
    configuration::{
        decode_selector, is_auth, Configuration, MalformedMode, TlvHmacMode, ZeroSsidAction,
    },
    crypto::{compute_packet_hmac, verify_packet_hmac, HmacKey},
    error_estimate::ErrorEstimate,
    packets::{
        ExtendedReflectedPacketAuthenticated, ExtendedReflectedPacketUnauthenticated,
        PacketAuthenticated, PacketUnauthenticated, ReflectedPacketAuthenticated,
        ReflectedPacketUnauthenticated, AUTH_BASE_SIZE, AUTH_HMAC_OFFSET, MAX_UDP_PAYLOAD,
        UNAUTH_BASE_SIZE,
    },
    rate_control::{AimdController, AimdParams, AimdStats},
    session::Session,
    stats::{
        AccessReportOutcome, AccessReportSummary, CongestionSummary, OwdCollector, OwdSample,
        RttCollector, RttSample, StatsSnapshot,
    },
    time::{generate_timestamp, timestamp_to_unix_nanos},
    tlv::{
        AccessReportTlv, ClassOfServiceTlv, DestinationNodeAddressTlv, DirectMeasurementTlv,
        ExtraPaddingTlv, FollowUpTelemetryTlv, LocationTlv, MicroSessionIdTlv, RawTlv,
        ReflectedControlTlv, ReflectedFixedHdrTlv, ReflectedIpv6ExtHdrTlv, ResidualBerValue,
        ReturnPathTlv, TimestampInfoTlv, TlvList, TlvType, TypedTlv, ACCESS_REPORT_TLV_VALUE_SIZE,
        DIRECT_MEASUREMENT_TLV_VALUE_SIZE, IPV4_FIXED_HEADER_SIZE, IPV6_FIXED_HEADER_SIZE,
        RESIDUAL_BER_PATTERN_SUBTLV_TYPE, TLV_HEADER_SIZE,
    },
};

/// Internal structure to track packets awaiting responses.
#[derive(Clone)]
struct PendingPacket {
    /// Only reloadable senders retain a key handle per probe. It follows
    /// the probe into bounded history for late replies and burst copies.
    reply_key: Option<HmacKey>,
    /// Monotonic time when the packet was sent.
    send_time: Instant,
    /// T1 used for forward OWD, corrected by kernel TX timestamps when available.
    send_timestamp: u64,
    /// Immutable timestamp serialized into the probe. Kernel TX corrections
    /// update `send_timestamp` for OWD, never the echoed identity.
    wire_timestamp: u64,
    /// Actual copies on the wire, retained even after reply history eviction.
    requested: u16,
    /// Expected BER padding, bounded by the TLV length field.
    ber_padding: Option<u16>,
    /// Actual originating UDP payload size. A reply can have a different size.
    imix_payload: Option<std::num::NonZeroU16>,
}

/// Errors a connected UDP socket reports for ICMP feedback on an earlier
/// datagram. The socket stays usable, so the run continues on its schedule.
fn is_icmp_feedback(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
    )
}

/// Mutable context for processing received responses.
struct SenderRecvContext<'a> {
    local_error_estimate: Option<ErrorEstimate>,
    measurements: Option<&'a mut Measurements>,
    ber: Option<&'a mut BerCollector>,
    /// Configured remote timescale offset in seconds, removed after decoding.
    reflector_utc_offset: i32,
    pending: &'a mut pending::PendingTable,
    rtt_collector: &'a mut RttCollector,
    owd_collector: &'a mut OwdCollector,
    packets_received: &'a mut u64,
    print_stats: bool,
    output: Option<&'a crate::stats::StatsOutput>,
    output_format: crate::stats::OutputFormat,
    hmac_key: Option<&'a HmacKey>,
    /// Whether a reply's TLVs must carry an HMAC TLV when a key is held.
    /// False for an open-mode sender that sends TLVs unsigned
    /// (`--tlv-hmac off`), since a reflector signs only when asked.
    reply_tlv_hmac_expected: bool,
    /// Expected echoed sender Micro-session ID (RFC 9534 §3.2).
    /// None means it was not requested.
    expected_sender_msid: Option<u16>,
    /// Configured reflector Micro-session ID (RFC 9534 §3.2).
    /// Reject mismatches; None means the ID is not known yet.
    expected_reflector_msid: Option<u16>,
    /// Reflector Micro-session ID learned from the first accepted reply when
    /// no expected ID is configured (RFC 9534 §3.2). Later mismatches are
    /// rejected. Retained for the sender session.
    latched_reflector_msid: &'a mut Option<u16>,
    /// Access Report retries, enabled by --access-report.
    /// A usable echo disarms the timer (RFC 8972 §4.6).
    access_report_state: Option<&'a mut AccessReportRetransmitState>,
    /// AIMD state for requested ECN measurement (draft-ietf-bpm-stamp-cos-ecn-00 §3.4).
    /// Feedback uses validated forward EC2 or reverse IP ECN.
    congestion: Option<&'a mut CongestionState>,
    /// The non-zero SSID this sender put on the wire, when it set one. RFC 8972
    /// §3 identifies sessions with this value; zero replies use the configured
    /// compatibility policy. `None` means no SSID was assigned.
    expected_ssid: Option<u16>,
    /// What to do about a reflected packet whose SSID field came back zeroed
    /// (RFC 8972 §3: "An implementation of a Session-Sender MUST support
    /// control of its behavior in such a scenario").
    on_zero_ssid: ZeroSsidAction,
    /// Latch a zero-SSID reply: Stop ends sending and retries; Continue warns
    /// only on the first occurrence.
    zero_ssid_seen: &'a mut bool,
    observers: &'a SenderObservers,
}

/// Runs one STAMP sender session and returns its final statistics.
///
/// Probes the first `--remote-addr` (use [`run_senders`] for several targets)
/// and waits for reflected responses. The returned snapshot covers RTT,
/// one-way delay and packet loss. For a continuous CSV stream including the
/// final snapshot, use [`run_sender_with_output`] with a shared
/// [`crate::stats::StatsOutput`].
pub async fn run_sender(conf: &Configuration) -> Result<StatsSnapshot, crate::StartupError> {
    let output = crate::stats::StatsOutput::new(conf.output_format)
        .map_err(|e| crate::StartupError::io("Cannot start measurement output", e))?;
    run_sender_with_output(
        conf,
        &output,
        SenderObservers::default(),
        crate::shutdown::CancellationToken::new(),
    )
    .await
}

/// Run with shared output and live observers. Print the returned snapshot
/// with [`print_final`](crate::stats::StatsOutput::print_final) on the same
/// output to avoid duplicate CSV headers. Interim reports are queued first.
/// Cancellation returns current statistics; pending probes count as lost.
pub async fn run_sender_with_output(
    conf: &Configuration,
    output: &crate::stats::StatsOutput,
    observers: SenderObservers,
    shutdown: crate::shutdown::CancellationToken,
) -> Result<StatsSnapshot, crate::StartupError> {
    run::SenderRun::open(std::sync::Arc::new(conf.clone()), observers, shutdown)
        .await?
        .run(output)
        .await
}

/// Runs one session per `--remote-addr` at the same time and returns their
/// final snapshots in address order. With `lag_members`, runs the selected
/// inventory session in ascending sender ID order on one Linux bond.
/// Sessions to the same IP share the optional `destination_pps` budget
/// and wait for expected Type 12 completion across the group.
/// With several targets each report names
/// its target. Every session is opened before any probe is sent, so a
/// startup error in one stops them all.
pub async fn run_senders(
    conf: &Configuration,
    output: &crate::stats::StatsOutput,
    observers: SenderObservers,
    shutdown: crate::shutdown::CancellationToken,
) -> Result<Vec<StatsSnapshot>, crate::StartupError> {
    run_senders_with_key_updates(conf, output, observers, shutdown, None).await
}

/// Runs all targets with an optional shared stream of validated file keys.
/// Each target adopts updates only between probes. The initial watch value
/// supplies the startup key when a stream is present.
pub async fn run_senders_with_key_updates(
    conf: &Configuration,
    output: &crate::stats::StatsOutput,
    observers: SenderObservers,
    shutdown: crate::shutdown::CancellationToken,
    updates: Option<tokio::sync::watch::Receiver<HmacKey>>,
) -> Result<Vec<StatsSnapshot>, crate::StartupError> {
    if let Some(path) = conf.lag_members.as_deref() {
        conf.validate().map_err(crate::StartupError::config)?;
        #[cfg(target_os = "linux")]
        return run::run_lag(conf, path, output, observers, shutdown, updates).await;
        #[cfg(not(target_os = "linux"))]
        return Err(crate::StartupError::config(format!(
            "Linux required for {}",
            path.display()
        )));
    }
    let targets = conf.per_target();
    let labelled = targets.len() > 1;
    let mut runs = Vec::with_capacity(targets.len());
    for target in targets {
        let label = target.remote_ip().to_string();
        let mut run = run::SenderRun::open_with_updates(
            std::sync::Arc::new(target),
            observers.clone(),
            shutdown.clone(),
            updates.clone(),
        )
        .await?;
        if labelled {
            run.set_label(label);
        }
        runs.push(run);
    }
    run_group(runs, output).await
}

async fn run_group(
    mut runs: Vec<run::SenderRun>,
    output: &crate::stats::StatsOutput,
) -> Result<Vec<StatsSnapshot>, crate::StartupError> {
    run::SenderRun::group_destinations(&mut runs);
    let mut tasks = tokio::task::JoinSet::new();
    for (index, run) in runs.into_iter().enumerate() {
        let output = output.clone();
        tasks.spawn(async move { (index, run.run(&output).await) });
    }
    let mut results: Vec<Option<StatsSnapshot>> = Vec::new();
    results.resize_with(tasks.len(), || None);
    while let Some(joined) = tasks.join_next().await {
        let (index, result) =
            joined.map_err(|e| crate::StartupError::config(format!("sender task failed: {e}")))?;
        results[index] = Some(result?);
    }
    Ok(results.into_iter().flatten().collect())
}

/// Fuzz reply processing with four pending probes, measurements, BER,
/// Access Report and congestion tracking. expect_msid requires an ID.
/// Not a stable API.
#[doc(hidden)]
pub fn fuzz_reply(
    data: &[u8],
    use_auth: bool,
    use_tlvs: bool,
    key: Option<&HmacKey>,
    expect_msid: bool,
) {
    let now = Instant::now();
    let mut pending = pending::PendingTable::new(0);
    let mut measurements = Measurements::new();
    // Seed a matching echo so fuzzing can reach measurement/control paths;
    // real admission (including mismatches/reuse) is covered by regressions.
    let echo = crate::packets::reflected_sender_timestamp_offset(use_auth);
    let wire_timestamp = data
        .get(echo..echo + 8)
        .map_or(0, |bytes| u64::from_be_bytes(bytes.try_into().unwrap()));
    for seq in 0..4u32 {
        let timestamp = generate_timestamp(ClockFormat::NTP);
        let probe = PendingPacket {
            reply_key: None,
            requested: 3,
            ber_padding: Some(64),
            imix_payload: None,
            send_time: now,
            send_timestamp: timestamp,
            wire_timestamp,
        };
        pending.insert(seq, probe.clone(), u64::from(seq), Duration::ZERO);
        measurements.sent(seq, probe, seq + 1);
    }
    let mut ber = BerCollector::new(
        crate::ber::Pattern::Default,
        true,
        64,
        Duration::from_secs(1),
        now,
        [Some(1.0), Some(1.0)],
    );
    let mut access_report =
        AccessReportRetransmitState::new(Duration::from_secs(1), 3, AccessReportTlv::new(1, 1));
    access_report.record_sent(now);
    let mut congestion = CongestionState::new(AimdParams {
        base_interval: Duration::from_millis(10),
        backoff_factor: 2.0,
        max_interval: Duration::from_secs(1),
        recovery_step: Duration::from_millis(1),
    });
    let mut rtt_collector = RttCollector::new();
    let mut owd_collector = OwdCollector::default();
    let mut packets_received = 0;
    let mut latched_reflector_msid = None;
    let mut zero_ssid_seen = false;
    let observers = SenderObservers::new();
    let mut ctx = SenderRecvContext {
        local_error_estimate: None,
        measurements: Some(&mut measurements),
        ber: Some(&mut ber),
        reflector_utc_offset: 0,
        pending: &mut pending,
        rtt_collector: &mut rtt_collector,
        owd_collector: &mut owd_collector,
        packets_received: &mut packets_received,
        print_stats: false,
        output: None,
        output_format: crate::stats::OutputFormat::Json,
        hmac_key: key,
        reply_tlv_hmac_expected: true,
        expected_sender_msid: expect_msid.then_some(1),
        expected_reflector_msid: None,
        latched_reflector_msid: &mut latched_reflector_msid,
        access_report_state: Some(&mut access_report),
        congestion: Some(&mut congestion),
        expected_ssid: None,
        on_zero_ssid: ZeroSsidAction::Continue,
        zero_ssid_seen: &mut zero_ssid_seen,
        observers: &observers,
    };
    process_response(
        data,
        use_auth,
        use_tlvs,
        ClockFormat::NTP,
        None,
        Some(0),
        &mut ctx,
    );
}

/// Capture both clocks at socket read time, before any dispatch or queueing.
struct Arrival {
    at: Instant,
    t4: u64,
    ecn: Option<u8>,
    headers: reply_headers::Capture,
}

impl Arrival {
    fn new(clock: ClockFormat, kernel_t4: Option<u64>, ecn: Option<u8>) -> Self {
        Self {
            at: Instant::now(),
            t4: kernel_t4.unwrap_or_else(|| generate_timestamp(clock)),
            ecn,
            headers: None,
        }
    }
}

fn process_response(
    data: &[u8],
    use_auth: bool,
    use_tlvs: bool,
    clock_source: ClockFormat,
    kernel_t4: Option<u64>,
    // Reply packet's on-wire ECN codepoint (reverse-path detection,
    // draft-ietf-bpm-stamp-cos-ecn-00 §3.4), from `recv_datagram`'s
    // `reply_ecn_from_cmsg`. `None` when not requested/available.
    reply_ecn: Option<u8>,
    ctx: &mut SenderRecvContext,
) {
    process_response_at(
        data,
        use_auth,
        use_tlvs,
        clock_source,
        Arrival::new(clock_source, kernel_t4, reply_ecn),
        ctx,
    );
}

fn process_response_at(
    data: &[u8],
    use_auth: bool,
    use_tlvs: bool,
    clock_source: ClockFormat,
    arrival: Arrival,
    ctx: &mut SenderRecvContext,
) {
    let want_msid = ctx.expected_sender_msid.is_some()
        || ctx.expected_reflector_msid.is_some()
        || ctx.latched_reflector_msid.is_some();
    let base_size = if use_auth {
        AUTH_BASE_SIZE
    } else {
        UNAUTH_BASE_SIZE
    };
    let use_tlvs = use_tlvs || want_msid || data.len() > base_size;
    // Learning is committed only when the entire reply is accepted for a pending probe.
    let mut next_reflector_msid = *ctx.latched_reflector_msid;
    let Arrival {
        at: recv_time,
        t4: sender_recv_ts,
        ecn: reply_ecn,
        headers,
    } = arrival;

    // The echoed sequence selects one verification key, never a set of
    // alternatives. The full wire T1 and session checks still gate admission.
    let probe_for = |seq| {
        let probe = ctx
            .pending
            .get(&seq)
            .or_else(|| ctx.measurements.as_ref().and_then(|m| m.probe(seq)));
        (
            probe.map(|p| (p.wire_timestamp, p.send_time)),
            probe.and_then(|p| p.reply_key.as_ref()).or(ctx.hmac_key),
        )
    };
    let probe_times;
    let mut reply_tlvs = None;

    // Parse the reply and, in extension mode, validate its TLVs. Lenient
    // parsing permits missing trailing fields, but admission still requires
    // the complete echoed sequence and timestamp (also present in TWAMP Light).
    let (
        seq_num,
        reflector_recv_ts,
        reflector_send_ts,
        sender_ttl,
        telemetry,
        reflected_ssid,
        reflector_error,
        reflector_seq,
    ) = if use_auth {
        if use_tlvs {
            // Parse as extended packet with TLVs (lenient, returns canonical buffer)
            let (mut ext_packet, canonical_buf) =
                ExtendedReflectedPacketAuthenticated::from_bytes_lenient(data);
            let base = &ext_packet.base;
            let seq_num = base.sess_sender_seq_number;
            let reply_key;
            (probe_times, reply_key) = probe_for(seq_num);
            let recv_ts = base.receive_timestamp;
            let send_ts = base.timestamp;
            let ttl = base.sess_sender_ttl;
            let hmac = base.hmac;

            // Verify the base packet HMAC over the canonical buffer before any
            // field is used (RFC 8762 §4.4).
            if let Some(key) = reply_key {
                if !verify_packet_hmac(key, &canonical_buf, AUTH_HMAC_OFFSET, &hmac) {
                    crate::warn_throttled!(
                        "HMAC verification failed for reflected packet seq={}",
                        seq_num
                    );
                    ctx.observers.hmac_failed();
                    return;
                }
            }

            // Derive malformed markers for every known type, including values
            // this run does not consume. HMAC still covers original wire bytes.
            ext_packet.tlvs.validate_known_tlv_lengths();
            // Validate TLVs if present
            let telemetry = if ext_packet.has_tlvs() || want_msid {
                match validate_reflected_tlvs(
                    &ext_packet.tlvs,
                    data,
                    AUTH_BASE_SIZE,
                    reply_key,
                    ctx.reply_tlv_hmac_expected,
                    ctx.expected_sender_msid,
                    ctx.expected_reflector_msid,
                    &mut next_reflector_msid,
                    ctx.access_report_state.is_some(),
                    ctx.congestion.is_some(),
                ) {
                    Ok(info) => {
                        if let Some(measurements) = ctx.measurements.as_mut() {
                            measurements.record_tlv_validation(&ext_packet.tlvs, &info, false);
                        }
                        ctx.observers.tlv_flags(&info.flags);
                        Some(info)
                    }
                    Err(reason) => {
                        crate::warn_throttled!(
                            "Discarding reflected packet seq={}: {}",
                            seq_num,
                            reason
                        );
                        let info = reflected_tlv_telemetry(
                            &ext_packet.tlvs,
                            data,
                            AUTH_BASE_SIZE,
                            reply_key,
                            ctx.reply_tlv_hmac_expected,
                        );
                        if let Some(measurements) = ctx.measurements.as_mut() {
                            measurements.record_tlv_validation(&ext_packet.tlvs, &info, true);
                        }
                        ctx.observers.reply_rejected();
                        return;
                    }
                }
            } else {
                None
            };

            reply_tlvs = Some(ext_packet.tlvs);

            (
                seq_num,
                recv_ts,
                send_ts,
                ttl,
                telemetry,
                base.ssid,
                base.error_estimate,
                base.sequence_number,
            )
        } else {
            // Parse base packet only (lenient, returns canonical buffer)
            let (packet, canonical_buf) =
                ReflectedPacketAuthenticated::from_bytes_lenient_with_canonical(data);
            let seq_num = packet.sess_sender_seq_number;
            let reply_key;
            (probe_times, reply_key) = probe_for(seq_num);
            let recv_ts = packet.receive_timestamp;
            let send_ts = packet.timestamp;
            let ttl = packet.sess_sender_ttl;
            let hmac = packet.hmac;

            // Verify the base packet HMAC over the canonical buffer when a key
            // is present (RFC 8762 §4.4).
            if let Some(key) = reply_key {
                if !verify_packet_hmac(key, &canonical_buf, AUTH_HMAC_OFFSET, &hmac) {
                    crate::warn_throttled!(
                        "HMAC verification failed for reflected packet seq={}",
                        seq_num
                    );
                    ctx.observers.hmac_failed();
                    return;
                }
            }
            (
                seq_num,
                recv_ts,
                send_ts,
                ttl,
                None,
                packet.ssid,
                packet.error_estimate,
                packet.sequence_number,
            )
        }
    } else if use_tlvs {
        // Parse as extended packet with TLVs (unauthenticated, lenient)
        let (mut ext_packet, _) = ExtendedReflectedPacketUnauthenticated::from_bytes_lenient(data);
        ext_packet.tlvs.validate_known_tlv_lengths();
        let base = &ext_packet.base;
        let reply_key;
        (probe_times, reply_key) = probe_for(base.sess_sender_seq_number);

        // Validate TLVs if present
        let telemetry = if ext_packet.has_tlvs() || want_msid {
            match validate_reflected_tlvs(
                &ext_packet.tlvs,
                data,
                UNAUTH_BASE_SIZE,
                reply_key,
                ctx.reply_tlv_hmac_expected,
                ctx.expected_sender_msid,
                ctx.expected_reflector_msid,
                &mut next_reflector_msid,
                ctx.access_report_state.is_some(),
                ctx.congestion.is_some(),
            ) {
                Ok(info) => {
                    if let Some(measurements) = ctx.measurements.as_mut() {
                        measurements.record_tlv_validation(&ext_packet.tlvs, &info, false);
                    }
                    ctx.observers.tlv_flags(&info.flags);
                    Some(info)
                }
                Err(reason) => {
                    crate::warn_throttled!(
                        "Discarding reflected packet seq={}: {}",
                        base.sess_sender_seq_number,
                        reason
                    );
                    let info = reflected_tlv_telemetry(
                        &ext_packet.tlvs,
                        data,
                        UNAUTH_BASE_SIZE,
                        reply_key,
                        ctx.reply_tlv_hmac_expected,
                    );
                    if let Some(measurements) = ctx.measurements.as_mut() {
                        measurements.record_tlv_validation(&ext_packet.tlvs, &info, true);
                    }
                    ctx.observers.reply_rejected();
                    return;
                }
            }
        } else {
            None
        };

        reply_tlvs = Some(ext_packet.tlvs);

        (
            base.sess_sender_seq_number,
            base.receive_timestamp,
            base.timestamp,
            base.sess_sender_ttl,
            telemetry,
            base.ssid,
            base.error_estimate,
            base.sequence_number,
        )
    } else {
        // Parse base packet only (lenient)
        let packet = ReflectedPacketUnauthenticated::from_bytes_lenient(data);
        probe_times = probe_for(packet.sess_sender_seq_number).0;
        (
            packet.sess_sender_seq_number,
            packet.receive_timestamp,
            packet.timestamp,
            packet.sess_sender_ttl,
            None,
            packet.ssid,
            packet.error_estimate,
            packet.sequence_number,
        )
    };

    // Match the original wire T1 before deduplication, SSID policy, learning or
    // control feedback. A sequence number alone can name a newer probe after
    // wrap/reuse. Retained history permits valid late replies and burst copies.
    let Some((wire_timestamp, sent)) = probe_times else {
        if let Some(m) = ctx.measurements.as_mut() {
            m.unknown_reply();
        }
        ctx.observers.reply_rejected();
        return;
    };
    let echo = crate::packets::reflected_sender_timestamp_offset(use_auth);
    if data.get(echo..echo + 8) != Some(wire_timestamp.to_be_bytes().as_slice()) {
        log::debug!("Discarding reflected packet seq={seq_num}: missing or mismatched echoed sender timestamp");
        if let Some(m) = ctx.measurements.as_mut() {
            m.mismatched_reply();
        }
        ctx.observers.reply_rejected();
        return;
    }
    if want_msid
        && !ctx.pending.contains_key(&seq_num)
        && !ctx
            .measurements
            .as_ref()
            .is_some_and(|m| m.answered(seq_num))
    {
        log::debug!("Discarding micro-session reply for unaccepted sequence {seq_num}");
        return;
    }

    // Check nonzero SSID before updating measurement or control state
    // (RFC 8972 §3). Zero uses the configured legacy-peer policy.
    if let Some(expected) = ctx.expected_ssid {
        if reflected_ssid != 0 && reflected_ssid != expected {
            log::debug!(
                "Discarding reflected packet seq={seq_num}: SSID {reflected_ssid} differs from {expected}"
            );
            return;
        }
        if reflected_ssid == 0 {
            let first_time = !*ctx.zero_ssid_seen;
            *ctx.zero_ssid_seen = true;
            if first_time {
                match ctx.on_zero_ssid {
                    ZeroSsidAction::Continue => log::warn!(
                        "Reflector returned a zeroed SSID (sent {expected}, \
                         got 0) — it is not demultiplexing sessions on SSID. \
                         Continuing per --on-zero-ssid=continue (RFC 8972 §3)."
                    ),
                    ZeroSsidAction::Stop => log::warn!(
                        "Reflector returned a zeroed SSID (sent {expected}, got 0); \
                         stopping the session per --on-zero-ssid=stop (RFC 8972 §3)."
                    ),
                }
            }
            if ctx.on_zero_ssid == ZeroSsidAction::Stop {
                // Do not account this reply: the session is over, and the
                // measurement it belongs to is the one being abandoned.
                return;
            }
        }
    }

    // Unix seconds used to resolve the NTP era of every timestamp in this reply.
    let reference = crate::time::unix_now().0;
    let remote_error = ErrorEstimate::from_wire(reflector_error);

    let pending = ctx.pending.get(&seq_num);
    if let Some(measurements) = ctx.measurements.as_mut() {
        let key = ReplyKey {
            sender: seq_num,
            t1: wire_timestamp,
            reflector: reflector_seq,
            t3: reflector_send_ts,
        };
        let Some((probe, ordinal)) = measurements.accept(key, pending) else {
            return; // duplicate or outside retained sent-probe history
        };
        let send_time = probe.send_time;
        let ber_padding = probe.ber_padding.map(usize::from);
        if let (Some(burst), Some(ordinal)) = (&mut measurements.burst, ordinal) {
            burst.reply(
                ordinal,
                recv_time,
                reply_tlvs.as_ref(),
                telemetry.as_ref(),
                reply_ecn == Some(3),
            );
        }
        let rtt = recv_time.checked_duration_since(send_time);
        measurements.record_ecn(
            telemetry.as_ref().and_then(|t| t.cos),
            reply_ecn,
            pending.and(rtt),
        );
        measurements.record_ipv6_reply(reply_tlvs.as_ref(), telemetry.as_ref(), headers);
        let t4_ns = timestamp_to_unix_nanos(sender_recv_ts, clock_source, reference);
        measurements.observe(ReplyObservation {
            key,
            rtt_ns: rtt.unwrap_or_default().as_nanos() as u64,
            t4_ns,
            format: remote_error.clock_format(),
            reference,
            offset: ctx.reflector_utc_offset,
            ordinal,
            dm: telemetry.as_ref().and_then(|t| t.direct_measurement),
            follow: telemetry.as_ref().and_then(|t| t.follow_up),
            quality: ctx.local_error_estimate.map(|e| (e, remote_error)),
        });
        if let (Some(ber), Some(sent_padding)) = (ctx.ber.as_mut(), ber_padding) {
            ber.received(recv_time);
            if ber.control_requested || pending.is_some() {
                let integrity_ok = telemetry
                    .as_ref()
                    .is_some_and(|t| t.hmac.permits_measurements());
                measurements.record_ber(key, ber, reply_tlvs.as_ref(), integrity_ok, sent_padding);
            }
        }
    }

    // Disarm Access Report retries on a usable echo (RFC 8972 §4.6).
    // Identity and TLV integrity were checked above.
    if let Some(state) = ctx.access_report_state.as_mut() {
        if let Some(report) = telemetry.as_ref().and_then(|info| info.access_report) {
            state.acknowledge(report);
        }
    }

    // Apply CE feedback from validated forward EC2 or the reply's IP ECN
    // (draft-ietf-bpm-stamp-cos-ecn-00 §3.4). Reverse ECN is mutable IP metadata outside TLV integrity.
    // Congestion feedback does not require a pending RTT sample.
    if let Some(state) = ctx.congestion.as_mut() {
        // Count the first admitted base reply even when CoS cannot
        // earn recovery. Late and additional copies can still report CE.
        if pending.is_some() {
            state.on_first_reply(sent, recv_time);
        }
        let forward_ce = telemetry.as_ref().is_some_and(|info| info.forward_ce);
        let reverse_ce = reply_ecn == Some(0b11);
        if forward_ce || reverse_ce {
            state.on_ce(sent, recv_time);
            log::info!(
                "ECN congestion response: CE observed on seq={} (forward={} reverse={}); \
                 current send interval {:?} (draft-ietf-bpm-stamp-cos-ecn-00 §3.4)",
                seq_num,
                forward_ce,
                reverse_ce,
                state.controller.current_interval()
            );
        } else if telemetry
            .as_ref()
            .and_then(|info| info.cos)
            .is_some_and(|cos| cos.value.ecn2 != 0b11)
        {
            // Absence of usable forward feedback is not a clean observation.
            // Recovery needs one unambiguous CoS report, including verified
            // TLV integrity when keyed. CE from either direction still wins.
            state.on_clean(sent, recv_time, pending.is_some());
        }
    }

    if let Some(pending_packet) = ctx.pending.remove(&seq_num) {
        if let Some(bytes) = pending_packet.imix_payload {
            if let Some(imix) = ctx.measurements.as_mut().and_then(|m| m.imix_mut()) {
                imix.answered(bytes);
            }
        }
        *ctx.latched_reflector_msid = next_reflector_msid;
        let rtt_ns = recv_time
            .duration_since(pending_packet.send_time)
            .as_nanos() as u64;

        *ctx.packets_received += 1;
        ctx.rtt_collector.record(RttSample {
            seq: seq_num,
            rtt_ns,
            ttl: sender_ttl,
        });

        // One-way delays from the four STAMP timestamps (signed: an
        // unsynchronised clock offset shifts the split between directions).
        //   forward = T2 − T1 (sender → reflector)
        //   reverse = T4 − T3 (reflector → sender)
        let remote_format = remote_error.clock_format();
        let remote_reference = reference + i64::from(ctx.reflector_utc_offset);
        let remote_offset_ns = i128::from(ctx.reflector_utc_offset) * 1_000_000_000;
        let decoded = (
            timestamp_to_unix_nanos(pending_packet.send_timestamp, clock_source, reference),
            timestamp_to_unix_nanos(reflector_recv_ts, remote_format, remote_reference),
            timestamp_to_unix_nanos(reflector_send_ts, remote_format, remote_reference),
            timestamp_to_unix_nanos(sender_recv_ts, clock_source, reference),
        );
        if let (Some(t1), Some(t2), Some(t3), Some(t4)) = decoded {
            ctx.owd_collector.record_with_quality(
                OwdSample {
                    seq: seq_num,
                    forward_ns: (t2 - remote_offset_ns - t1) as i64,
                    reverse_ns: (t4 - (t3 - remote_offset_ns)) as i64,
                },
                ctx.local_error_estimate.map(|e| (e, remote_error)),
            );
        } else {
            log::debug!("Invalid PTP nanoseconds on seq={seq_num}; omitting one-way delay");
        }

        ctx.observers.reply_received(rtt_ns);

        if ctx.print_stats {
            let tlv_status = telemetry
                .as_ref()
                .map_or(String::new(), |info| format!(" tlv=[{}]", info));
            let detail = format!(
                "seq={} rtt={:.3}ms ttl={} reflector_recv_ts={} reflector_send_ts={}{}",
                seq_num,
                rtt_ns as f64 / 1_000_000.0,
                sender_ttl,
                reflector_recv_ts,
                reflector_send_ts,
                tlv_status
            );
            if ctx.output_format == crate::stats::OutputFormat::Text {
                if let Some(output) = ctx.output {
                    let _ = output.print_detail(detail);
                }
            } else {
                // Explicit -R output stays visible even when RUST_LOG=off.
                eprintln!("{detail}");
            }
        }
    } else if ctx.measurements.is_none() {
        crate::warn_throttled!("Received response for unknown sequence number: {}", seq_num);
    }
}

#[cfg(test)]
mod tests;
