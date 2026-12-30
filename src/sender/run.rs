//! One sender run: setup, the probe schedule, the final reply drain, and
//! Access Report retransmissions (RFC 8972 §4.6).

use std::sync::Arc;

mod destination;
mod mix;
mod multiplex;
#[path = "run/setup.rs"]
mod setup;
pub use mix::check_imix;
#[cfg(target_os = "linux")]
pub(super) use multiplex::run_lag;
pub use multiplex::run_micro_sessions;

use super::schedule::{Schedule, SendTimeline};
use super::*;
use crate::shutdown::CancellationToken;

/// Keep the signing and verification key together. A reload changes the
/// key between probes without changing the configured authentication mode.
#[derive(Clone)]
enum SendMode {
    Auth {
        key: HmacKey,
    },
    Open {
        key: Option<HmacKey>,
        sign_tlvs: bool,
    },
}

impl SendMode {
    fn key(&self) -> Option<&HmacKey> {
        match self {
            Self::Auth { key } => Some(key),
            Self::Open { key, .. } => key.as_ref(),
        }
    }

    fn tlv_key(&self) -> Option<&HmacKey> {
        match self {
            Self::Open {
                sign_tlvs: false, ..
            } => None,
            _ => self.key(),
        }
    }

    fn replace(&mut self, next: HmacKey) {
        match self {
            Self::Auth { key } => *key = next,
            Self::Open { key, .. } => *key = Some(next),
        }
    }
}

/// What a receive wait ends on, besides its deadline.
enum Wait<'a> {
    /// Backoff can extend this already drawn gap while receiving replies.
    NextSend {
        timeline: &'a mut SendTimeline,
        gap: Duration,
        interval: Duration,
    },
    /// Every probe has a reply (or its burst copies are in), or time is up.
    Drain,
    /// Finish report delivery, including retries, until ack or exhaustion.
    AccessReport,
}

enum PacingAction {
    Wait,
    Recheck,
    Finish,
    Scheduled,
    Retry,
}

/// Socket options belong to the port pair. Configure them once, even
/// when several independent schedules use the same connected socket.
#[derive(Clone)]
struct Transport {
    // Drop the last flow reference before its socket on normal shutdown.
    #[cfg(windows)]
    dscp_flow: Option<Arc<qwave::DscpFlow>>,
    socket: Arc<UdpSocket>,
    configured_egress_ecn: Option<u8>,
    receive: ReceiveOptions,
    #[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
    kernel_ts: crate::hwtstamp::EnabledTimestamping,
}

impl Transport {
    async fn open(conf: &Configuration, shared: bool) -> Result<Self, crate::StartupError> {
        let (socket, configured_egress_ecn) =
            setup::open_socket(conf, conf.local_socket_addr(), conf.remote_socket_addr()).await?;
        // OPT_ID is socket-wide. Never apply another member's TX correction.
        #[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
        let kernel_ts = setup::kernel_timestamping(conf, &socket, !shared);
        let _ = shared;
        #[cfg(target_os = "linux")]
        let headers = wants_ipv6_headers(conf) && crate::ipv6_ext::enable_capture(&socket);
        #[cfg(not(target_os = "linux"))]
        let headers = false;
        #[cfg(target_os = "windows")]
        let reply_ecn = if conf.cos {
            match ReplyEcn::enable(&socket, conf.remote_ip()) {
                Ok(receiver) => Some(receiver),
                Err(e) => {
                    log::warn!(
                        "Reverse-path ECN observations unavailable: {e}. Reflected CoS EC2 remains usable"
                    );
                    None
                }
            }
        } else {
            None
        };
        let socket = Arc::new(socket);
        #[cfg(windows)]
        let dscp_flow = if conf.cos && conf.dscp != 0 {
            qwave::probe_flow(Arc::clone(&socket), conf.dscp).await
        } else {
            None
        };
        Ok(Self {
            #[cfg(windows)]
            dscp_flow,
            socket,
            configured_egress_ecn,
            receive: ReceiveOptions {
                #[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
                kernel_rx: kernel_ts.rx_kernel,
                #[cfg(not(all(
                    feature = "hwtstamp",
                    any(target_os = "linux", target_os = "macos")
                )))]
                kernel_rx: false,
                want_reply_ecn: conf.cos,
                #[cfg(target_os = "windows")]
                reply_ecn,
                want_mark: false,
                headers,
            },
            #[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
            kernel_ts,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct ReceiveOptions {
    kernel_rx: bool,
    want_reply_ecn: bool,
    #[cfg(target_os = "windows")]
    reply_ecn: Option<ReplyEcn>,
    want_mark: bool,
    headers: bool,
}

fn wants_ipv6_headers(conf: &Configuration) -> bool {
    cfg!(target_os = "linux")
        && conf.reflected_control_no_ext_hdr
        && conf.remote_ip().to_canonical().is_ipv6()
}

fn control_buffer(conf: &Configuration) -> Vec<u8> {
    // Winsock uses an aligned, single-record control buffer on the stack.
    if cfg!(target_os = "windows") {
        return Vec::new();
    }
    // Even a partially successful setsockopt sequence can produce records.
    // Leave space for ECN, SO_MARK and timestamping alongside them.
    let extra = if wants_ipv6_headers(conf) {
        crate::ipv6_ext::CMSG_SPACE
    } else {
        0
    };
    vec![0; 256 + extra]
}

struct ProbeStamp {
    at: Instant,
    t1: u64,
}

/// A one-copy Type 12 request completes with the admitted base reply.
/// The deadline also bounds the wait when the peer is silent.
struct SingleReplyWait {
    seq: u32,
    until: Instant,
}

/// State of one sender run.
pub(super) struct SenderRun {
    conf: Arc<Configuration>,
    /// Labels reports when several targets run at once.
    label: Option<String>,
    /// Retain the shared QoS flow through the last probe and retransmission.
    #[cfg(windows)]
    _dscp_flow: Option<Arc<qwave::DscpFlow>>,
    socket: Arc<UdpSocket>,
    #[cfg(target_os = "linux")]
    egress: Option<crate::lag::Egress>,
    #[cfg(target_os = "windows")]
    probe_ecn: Option<ProbeEcn>,
    inbox: Option<tokio::sync::mpsc::Receiver<multiplex::Reply>>,
    /// The connected peer, kept to refresh the route (see `refresh_route`).
    #[cfg(target_os = "linux")]
    remote_addr: SocketAddr,
    consecutive_send_errors: u8,
    use_auth: bool,
    use_tlvs: bool,
    send_mode: SendMode,
    receive: ReceiveOptions,
    #[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
    // Read only by the Linux TX-timestamp path.
    #[cfg_attr(not(all(feature = "hwtstamp", target_os = "linux")), allow(dead_code))]
    kernel_ts: crate::hwtstamp::EnabledTimestamping,
    /// Mirrors the kernel's per-send OPT_ID counter; `send_probe` is the
    /// only send site.
    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
    tx_counter: u32,
    /// OPT_ID to (sequence, monotonic send time, wire T1) for TX reports still
    /// to arrive. Reused sequences must not inherit an older send's correction.
    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
    tx_id_to_seq: HashMap<u32, (u32, Instant, u64)>,
    error_estimate: ErrorEstimate,
    error_estimate_wire: u16,
    key_updates: Option<tokio::sync::watch::Receiver<HmacKey>>,
    sess: Session,
    pending: super::pending::PendingTable,
    pending_evictions: u64,
    measurements: Measurements,
    rtt_collector: RttCollector,
    owd_collector: OwdCollector,
    packets_sent: u64,
    packets_received: u64,
    packets_lost: u64,
    latched_reflector_msid: Option<u16>,
    recv_buf: Vec<u8>,
    /// Ancillary data for `recvmsg`, reused across replies.
    cmsg_buf: Vec<u8>,
    timeout: Duration,
    expected_ssid: Option<u16>,
    zero_ssid_seen: bool,
    congestion: Option<CongestionState>,
    respond_to_loss: bool,
    access_report_state: Option<AccessReportRetransmitState>,
    /// Reply window of the last successfully sent report retry. A delivery
    /// acknowledgement must not discard that probe's later burst copies.
    access_report_reply_deadline: Option<Instant>,
    single_reply: Option<SingleReplyWait>,
    /// Earliest next send allowed by the last successful exchange.
    budget_until: Option<Instant>,
    destination: Option<destination::Destination>,
    /// TLVs sent with every probe; per-probe TLVs are added at build time.
    extra_tlvs: Vec<RawTlv>,
    /// Original TLVs for header reflection or BER on a known route; each
    /// probe fits this template to the current MTU, including after growth.
    probe_template: Option<Vec<RawTlv>>,
    probe_size: setup::ProbeSize,
    imix: Option<Box<mix::Live>>,
    /// Reuse automatic padding only after confirming the current route MTU
    /// and whether the probe carries an Access Report.
    last_fill: Option<(u32, bool)>,
    header_trimmed: usize,
    ber: Option<BerCollector>,
    report_timer: Option<tokio::time::Interval>,
    observers: SenderObservers,
    shutdown: CancellationToken,
    schedule: Schedule,
}

impl SenderRun {
    /// Opens and configures the socket and builds the static probe TLVs.
    pub(super) async fn open(
        shared_conf: Arc<Configuration>,
        observers: SenderObservers,
        shutdown: CancellationToken,
    ) -> Result<Self, crate::StartupError> {
        Self::open_with_updates(shared_conf, observers, shutdown, None).await
    }

    pub(super) async fn open_with_updates(
        shared_conf: Arc<Configuration>,
        observers: SenderObservers,
        shutdown: CancellationToken,
        mut key_updates: Option<tokio::sync::watch::Receiver<HmacKey>>,
    ) -> Result<Self, crate::StartupError> {
        let conf = &*shared_conf;
        if conf.lag_members.is_some() {
            return Err(crate::StartupError::config(
                "use run_senders for a LAG inventory",
            ));
        }
        if conf.zero_udp_checksum {
            // Direct library callers must get the same restrictions as CLI
            // and TOML users, before key loading or network side effects.
            conf.validate().map_err(crate::StartupError::config)?;
        }
        let send_mode = setup::send_mode(conf, key_updates.as_mut())?;
        let transport = Transport::open(conf, false).await?;
        Self::from_transport(
            shared_conf,
            observers,
            shutdown,
            key_updates,
            send_mode,
            transport,
            None,
        )
    }

    fn from_transport(
        shared_conf: Arc<Configuration>,
        observers: SenderObservers,
        shutdown: CancellationToken,
        key_updates: Option<tokio::sync::watch::Receiver<HmacKey>>,
        send_mode: SendMode,
        transport: Transport,
        inbox: Option<tokio::sync::mpsc::Receiver<multiplex::Reply>>,
    ) -> Result<Self, crate::StartupError> {
        let conf = &*shared_conf;
        let use_auth = matches!(send_mode, SendMode::Auth { .. });
        let ecn_response_active = conf.cos && matches!(conf.ecn, 1 | 2);
        let socket = transport.socket;
        // OPT_ID correlation state: counter mirrors the kernel's per-send
        // counter (the sender uses exactly one send site), map pairs it with
        // the STAMP sequence number.
        #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
        let sender_tx_counter: u32 = 0;
        #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
        let tx_id_to_seq = HashMap::new();

        // Build error estimate from configuration with Z flag set based on clock source
        let error_estimate = ErrorEstimate::with_clock_format(
            conf.clock_synchronized,
            conf.clock_source,
            conf.error_scale,
            conf.error_multiplier,
        )
        .map_err(crate::StartupError::config)?;
        let error_estimate_wire = error_estimate.to_wire();

        if let Some(mode) = conf.malformed {
            log::warn!(
                "Diagnostic mode: appending a deliberately malformed TLV ({mode:?}) \
                 to every packet — for reflector conformance testing only"
            );
        }

        let sess = Session::new(0);
        let mut measurements = Measurements::new();
        if conf.cos {
            #[cfg(windows)]
            let dscp = transport.dscp_flow.as_ref().map(|_| conf.dscp);
            // Unix verifies the entire traffic class in a single readback.
            #[cfg(not(windows))]
            let dscp = transport.configured_egress_ecn.map(|_| conf.dscp);
            measurements.enable_ecn(conf, dscp, transport.configured_egress_ecn);
        }
        if conf.reflected_control_no_ext_hdr {
            measurements.enable_ipv6_ext_control();
        }
        measurements.monitor = Some(session_state::Monitor::new(
            conf.session_loss_threshold,
            Duration::from_secs(u64::from(conf.timeout)),
        ));
        let rtt_collector = RttCollector::new();
        let owd_collector = OwdCollector::new();
        let packets_sent: u64 = 0;
        let packets_received: u64 = 0;
        let packets_lost: u64 = 0;
        // Zero-config latch for the Reflector Micro-session ID (RFC 9534
        // §3.2): populated from the first validly-received reply when
        // `--reflector-member-link-id` was not given; persists for the whole
        // session so later replies are checked for self-consistency.
        let latched_reflector_msid: Option<u16> = None;
        // Multiplexed runs receive owned datagrams from a single reader.
        let recv_buf = if inbox.is_none() {
            vec![0; MAX_UDP_PAYLOAD]
        } else {
            Vec::new()
        };
        let timeout = Duration::from_secs(conf.timeout as u64);

        let reflected_control_requested =
            conf.reflected_control_count != 1 || conf.reflected_control_no_ext_hdr;
        measurements.burst = burst::Burst::new(conf, timeout);
        let dynamic_control = measurements.burst.is_some();

        // Warn when burst pacing can lower the configured probe rate.
        if let Some(warning) = conf.reflected_burst_pacing_warning() {
            log::warn!("{warning}");
        }

        // RFC 8972 §3 session identification and zeroed-SSID control. Zero means
        // no SSID was assigned, so only nonzero configured IDs require a match.
        let expected_ssid = conf.ssid.filter(|s| *s != 0);
        let zero_ssid_seen = false;

        let congestion = setup::congestion_controller(conf, ecn_response_active, dynamic_control);
        // Intentional silence (RFC 9503 CC=0 or Type 12 count=0) cannot
        // signal congestion. Resolve this once per target, outside the loop.
        let respond_to_loss = ecn_response_active
            && conf.ecn == 2
            && !timeout.is_zero()
            && conf.return_path_cc != Some(0)
            && conf.reflected_control_count != 0;

        let access_report_state = setup::access_report_state(conf);
        let (mut extra_tlvs, ber_pattern) = setup::static_tlvs(conf, dynamic_control)?;

        // Fit BER padding and Types 13/14 to the egress MTU using the
        // worst-case packet size (ext-hdr-26 §§4.2, 6.2).
        let header_requests = !conf.attach_ext_hdr.is_empty()
            || !conf.reflected_fixed_hdr.is_empty()
            || !conf.reflected_ipv6_ext_hdr.is_empty();
        let probe_size = setup::probe_size(
            conf,
            use_auth,
            send_mode.tlv_key().is_some(),
            access_report_state.is_some(),
            dynamic_control,
        )?;
        let initial = setup::fit_to_route(
            conf,
            &socket,
            &mut extra_tlvs,
            probe_size,
            header_requests,
            &ber_pattern,
        )?;

        let imix = if let Some(input) = &conf.imix {
            measurements.enable_imix(input);
            let mtu = initial.tracked_mtu.ok_or_else(|| {
                crate::StartupError::config("IMIX requires a known egress route MTU")
            })?;
            Some(Box::new(mix::Live::new(
                conf,
                input,
                mtu as usize,
                &extra_tlvs,
                dynamic_control,
                send_mode.tlv_key().is_some(),
            )?))
        } else {
            None
        };
        let ber = conf.ber.then(|| {
            BerCollector::new(
                ber_pattern,
                reflected_control_requested,
                extra_tlvs
                    .iter()
                    .find(|t| t.tlv_type == TlvType::ExtraPadding)
                    .map_or(0, |t| t.value.len()),
                conf.send_delay.duration() * conf.ber_interval,
                Instant::now(),
                [conf.ber_bit_threshold, conf.ber_packet_threshold],
            )
        });

        // Check if we need to include TLV extensions.
        // SSID lives in the base header per RFC 8972 §3, so it alone does not force TLV mode.
        // Header requests can return after a route increase even when the
        // initial budget removed every static TLV.
        let use_tlvs = !extra_tlvs.is_empty()
            || imix.is_some()
            || header_requests
            || conf.direct_measurement
            || access_report_state.is_some()
            || dynamic_control;
        if let Some(ssid) = conf.ssid {
            log::info!("SSID enabled: {}", ssid);
        }

        let report_timer = (conf.report_interval > 0).then(|| {
            let period = Duration::from_secs(conf.report_interval as u64);
            // The first tick would fire immediately.
            tokio::time::interval_at(tokio::time::Instant::now() + period, period)
        });

        let run = Self {
            conf: Arc::clone(&shared_conf),
            label: None,
            #[cfg(windows)]
            _dscp_flow: transport.dscp_flow,
            socket,
            #[cfg(target_os = "linux")]
            egress: None,
            #[cfg(target_os = "windows")]
            probe_ecn: if conf.cos {
                ProbeEcn::new(conf.remote_ip(), conf.ecn)
            } else {
                None
            },
            cmsg_buf: if inbox.is_some() {
                Vec::new()
            } else {
                control_buffer(conf)
            },
            inbox,
            #[cfg(target_os = "linux")]
            remote_addr: conf.remote_socket_addr(),
            consecutive_send_errors: 0,
            use_auth,
            use_tlvs,
            send_mode,
            receive: transport.receive,
            #[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
            kernel_ts: transport.kernel_ts,
            #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
            tx_counter: sender_tx_counter,
            #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
            tx_id_to_seq,
            error_estimate,
            error_estimate_wire,
            key_updates,
            sess,
            pending: super::pending::PendingTable::new(conf.max_pending_probes),
            pending_evictions: 0,
            measurements,
            rtt_collector,
            owd_collector,
            packets_sent,
            packets_received,
            packets_lost,
            latched_reflector_msid,
            recv_buf,
            timeout,
            expected_ssid,
            zero_ssid_seen,
            congestion,
            respond_to_loss,
            access_report_state,
            access_report_reply_deadline: None,
            single_reply: None,
            budget_until: None,
            destination: None,
            extra_tlvs,
            probe_template: initial.template,
            probe_size,
            imix,
            last_fill: initial
                .tracked_mtu
                .filter(|_| conf.ber_fill_mtu)
                .map(|mtu| (mtu, conf.access_report.is_some())),
            header_trimmed: initial.header_trimmed,
            ber,
            report_timer,
            observers,
            shutdown,
            schedule: Schedule::new(conf.send_schedule),
        };
        // At startup a probe that cannot fit the route is a configuration
        // error; during the run the same checks only skip probes.
        // IMIX has already validated every size and both report layouts.
        if run.imix.is_none() {
            run.validate_probe_size(
                run.build_probe(0, true, None).len(),
                initial.tracked_mtu.map(|mtu| mtu as usize),
            )??;
        }
        Ok(run)
    }

    pub(super) fn group_destinations(runs: &mut [Self]) {
        if runs.len() > 1 {
            destination::Destination::group(runs);
        }
    }

    /// Sends probes on schedule until `--count` is reached (`0` means no
    /// limit), `--duration` elapses or shutdown is requested. Then waits for
    /// outstanding replies and finishes any Access Report exchange.
    pub(super) async fn run(
        mut self,
        output: &crate::stats::StatsOutput,
    ) -> Result<StatsSnapshot, crate::StartupError> {
        #[cfg(target_os = "windows")]
        let _timer_resolution = super::timer::TimerResolution::request();
        // Each probe is due one gap after the previous due time, so the time
        // spent building and sending does not stretch the gap. Timer wakeups
        // can land a tick late; up to 2 ms behind, the next probe follows
        // at once so the rate holds. Further behind, the schedule restarts
        // from now instead of sending a burst.
        let start = tokio::time::Instant::now();
        let mut timeline = SendTimeline::new(start, self.conf.count, self.conf.duration);
        // Timer-driven report retries are additional traffic. They must not
        // consume the quota of successfully sent scheduled measurement probes.
        let mut scheduled_sent = self.packets_sent;
        if self.destination.is_some() {
            // The first request also competes for the destination.
            self.receive_until(
                start,
                Wait::NextSend {
                    timeline: &mut timeline,
                    gap: Duration::ZERO,
                    interval: self.send_interval(),
                },
                output,
            )
            .await?;
        }
        while !self.stopping() && timeline.can_send(scheduled_sent, tokio::time::Instant::now) {
            let attach_access_report = self
                .access_report_state
                .as_mut()
                .is_some_and(|state| state.due(Instant::now()));
            let sent_before = self.packets_sent;
            self.send_probe(attach_access_report).await?;
            scheduled_sent += self.packets_sent - sent_before;
            // After the last probe the reply drain below waits up to
            // `--timeout`; waiting out another gap first would only delay it.
            if !timeline.can_send(scheduled_sent, tokio::time::Instant::now) {
                break;
            }
            let interval = self.send_interval();
            let gap = self.schedule.next_gap(interval);
            let wait = timeline.after_probe(gap, tokio::time::Instant::now);
            self.receive_until(
                wait.deadline,
                Wait::NextSend {
                    timeline: &mut timeline,
                    gap,
                    interval,
                },
                output,
            )
            .await?;
        }
        // Duration or shutdown can win between admission and the send.
        if let Some(destination) = &mut self.destination {
            destination.cancel();
        }
        if self.shutdown.is_cancelled() {
            log::info!("Interrupted; stopping after {} probes", self.packets_sent);
        }
        if let Some(m) = self.measurements.monitor.as_mut() {
            m.idle();
        }

        let drain_until = tokio::time::Instant::now() + self.timeout;
        self.receive_until(drain_until, Wait::Drain, output).await?;

        // Finish an Access Report exchange still pending after the reply drain
        // (RFC 8972 §4.6), including `--count 1` runs. The drain also drives
        // report deadlines; each retry carries identical report bytes.
        if let Some(deadline) = self.report_deadline() {
            self.receive_until(deadline.into(), Wait::AccessReport, output)
                .await?;
        }

        // Delivery completion and measurement completion are separate: the
        // first reflected copy can acknowledge the report before its remaining
        // burst arrives. Keep only the remainder of the last successful retry's
        // reply window, including retries sent near the initial drain deadline.
        // Never restart an exchange after a receive error or reset this window
        // from an acknowledgement or from budget exhaustion.
        if self
            .access_report_state
            .as_ref()
            .is_some_and(|state| state.is_terminal())
        {
            if let Some(deadline) = self
                .access_report_reply_deadline
                .filter(|deadline| *deadline > Instant::now())
            {
                self.receive_until(deadline.into(), Wait::Drain, output)
                    .await?;
            }
        }

        // Probes still unanswered are lost.
        let remaining_lost = self.pending.len() as u32;
        self.packets_lost += u64::from(remaining_lost);
        if let Some(imix) = self.measurements.imix_mut() {
            imix.finish();
        }
        self.observers.probes_lost(remaining_lost);
        if let Some(m) = self.measurements.monitor.as_mut() {
            m.idle();
        }
        // Interim reports are written before the caller prints the final one.
        output.flush().await.map_err(output_error)?;
        Ok(self.snapshot())
    }

    /// Current probe interval: the AIMD interval when congestion response is
    /// active (draft-ietf-bpm-stamp-cos-ecn-00 §3.4), otherwise `--send-delay`.
    fn send_interval(&self) -> Duration {
        self.congestion
            .as_ref()
            .map(|c| c.controller.current_interval())
            .unwrap_or_else(|| self.conf.send_delay.duration())
    }

    /// RFC 8972 §3: `--on-zero-ssid=stop` ends the run at the first reply
    /// with a zeroed SSID.
    fn stopped_on_zero_ssid(&self) -> bool {
        self.zero_ssid_seen && self.conf.on_zero_ssid == ZeroSsidAction::Stop
    }

    /// A zero-SSID stop or a shutdown request ends the run early.
    fn stopping(&self) -> bool {
        self.stopped_on_zero_ssid() || self.shutdown.is_cancelled()
    }

    fn wait_over(&self, wait: &Wait<'_>) -> bool {
        if self.stopping() {
            return true;
        }
        match wait {
            Wait::NextSend { .. } => false,
            Wait::Drain => self.pending.is_empty() && !self.measurements.needs_burst_wait(),
            Wait::AccessReport => self
                .access_report_state
                .as_ref()
                .is_none_or(|state| state.armed_deadline().is_none()),
        }
    }

    /// A timeout can coincide with the send deadline. Give the timeline a
    /// chance to extend the existing draw before releasing the next probe.
    /// Drains and Access Report timers keep their original deadlines.
    fn finish_wait(&mut self, wait: &Wait<'_>) -> bool {
        if let Wait::NextSend { interval, .. } = wait {
            self.expire_at(Instant::now());
            return self.send_interval() <= *interval;
        }
        if self.respond_to_loss {
            self.expire_at(Instant::now());
        }
        true
    }

    /// A due scheduled probe carries any pending report. Duration and
    /// drain limits win over both sends, even after waiting for a turn.
    fn pacing_action(
        &mut self,
        wait: &Wait<'_>,
        now: tokio::time::Instant,
        deadline: tokio::time::Instant,
        report_due: Option<tokio::time::Instant>,
    ) -> PacingAction {
        if now >= deadline {
            if !self.finish_wait(wait) {
                return PacingAction::Recheck;
            }
            match wait {
                Wait::Drain => return PacingAction::Finish,
                Wait::NextSend { timeline, .. } => {
                    return if timeline.stop_at().is_some_and(|end| now >= end) {
                        PacingAction::Finish
                    } else {
                        PacingAction::Scheduled
                    };
                }
                Wait::AccessReport => {}
            }
        }
        // Check exhaustion before queueing. It never needs a turn.
        if report_due.is_some_and(|at| now >= at) {
            if self
                .access_report_state
                .as_mut()
                .is_some_and(|state| state.due(now.into_std()))
            {
                return PacingAction::Retry;
            }
            return PacingAction::Recheck;
        }
        PacingAction::Wait
    }

    /// Receives and processes replies until `deadline` or until `wait` is
    /// satisfied. Returns false when a receive error ended the wait early.
    async fn receive_until(
        &mut self,
        mut deadline: tokio::time::Instant,
        mut wait: Wait<'_>,
        output: &crate::stats::StatsOutput,
    ) -> Result<bool, crate::StartupError> {
        enum Event {
            Routed(Option<multiplex::Reply>),
            Datagram(std::io::Result<Datagram>),
            MonitorDue,
            Timer,
            Turn(destination::Turn),
            Report,
            Shutdown,
        }
        // A persistent receive failure must not spin, but it must not turn
        // pacing into an uninterruptible sleep either. Resume socket reads
        // on the next wait; keep all other events active in this one.
        let mut receive_enabled = true;
        // Keep our FIFO position across incoming replies and interim reports.
        let mut queued = std::pin::pin!(None);
        let mut granted = None;
        let mut timer_fired = matches!(wait, Wait::AccessReport);
        // A gap shorter than the timer resolution is spun through, yielding
        // between receive polls, so sub-millisecond spacing stays exact.
        loop {
            let spin = if let Wait::NextSend {
                timeline,
                gap,
                interval,
            } = &mut wait
            {
                // A retry can start a burst mid-wait, and a late first
                // copy can extend its expected completion.
                if let Some(end) = self.pacing_deadline() {
                    timeline.hold_until(end.into());
                }
                let updated = timeline.back_off(gap, interval, self.send_interval());
                deadline = updated.deadline;
                updated.spin
            } else {
                false
            };
            output.check().map_err(output_error)?;
            if self.wait_over(&wait) {
                return Ok(true);
            }
            let monitor_due = self
                .measurements
                .monitor
                .as_ref()
                .and_then(|m| m.deadline());
            // Recompute after each reply. A single copy can release the
            // wait, while late dispatch of a burst can extend it.
            let mut report_due = self.report_deadline().map(tokio::time::Instant::from_std);
            if let (Wait::AccessReport, Some(at)) = (&wait, report_due) {
                deadline = at;
            }
            let mut wake = Some(deadline);
            // Fast path for ordinary waits needs no extra clock read per reply.
            if spin || timer_fired || queued.is_some() || granted.is_some() {
                timer_fired = false;
                let now = tokio::time::Instant::now();
                let action = self.pacing_action(&wait, now, deadline, report_due);
                match action {
                    PacingAction::Recheck => continue,
                    PacingAction::Finish => return Ok(true),
                    PacingAction::Wait => {
                        // An acknowledgement or backoff can remove the need
                        // for a send while the member is waiting in line.
                        if queued.is_some() {
                            queued.set(None);
                        }
                        drop(granted.take());
                    }
                    PacingAction::Scheduled | PacingAction::Retry => {
                        let scheduled = matches!(action, PacingAction::Scheduled);
                        if let Some(destination) = &mut self.destination {
                            if let Some(turn) = granted.take() {
                                destination.reserve(turn);
                            } else if queued.is_none() {
                                queued.set(Some(destination.acquire()));
                            }
                        }
                        if queued.is_some() {
                            // Only the enclosing limit or scheduled probe
                            // can preempt this wait. Replies remain active.
                            report_due = None;
                            wake = match &wait {
                                Wait::NextSend { timeline, .. } if scheduled => timeline.stop_at(),
                                Wait::AccessReport => None,
                                _ => Some(deadline),
                            };
                        } else if scheduled {
                            if let (Some(_), Wait::NextSend { timeline, .. }) =
                                (&self.destination, &mut wait)
                            {
                                // Avoid catching up time spent behind another member.
                                timeline.hold_until(now);
                            }
                            return Ok(true);
                        } else {
                            if self.respond_to_loss {
                                self.expire_at(Instant::now());
                            }
                            self.send_probe(true).await?;
                            continue;
                        }
                    }
                }
            }
            let report_timer = &mut self.report_timer;
            // Unbiased: under a steady stream of replies a biased select
            // would starve the send deadline.
            let event = tokio::select! {
                event = async {
                    match &mut self.inbox {
                        Some(rx) => Event::Routed(rx.recv().await),
                        None => Event::Datagram(recv_datagram(
                            &self.socket,
                            &mut self.recv_buf,
                            &mut self.cmsg_buf,
                            self.receive,
                            self.conf.clock_source,
                        ).await),
                    }
                }, if receive_enabled => event,
                _ = async {
                    match monitor_due {
                        Some(at) => tokio::time::sleep_until(at.into()).await,
                        None => std::future::pending().await,
                    }
                } => Event::MonitorDue,
                turn = async {
                    queued.as_mut().as_pin_mut().unwrap().await
                }, if queued.is_some() => Event::Turn(turn),
                _ = async {
                    if spin && wake == Some(deadline) {
                        tokio::task::yield_now().await;
                    } else if let Some(at) = wake.into_iter().chain(report_due).min() {
                        tokio::time::sleep_until(at).await;
                    } else {
                        std::future::pending().await
                    }
                } => Event::Timer,
                _ = async {
                    match report_timer {
                        Some(timer) => {
                            timer.tick().await;
                        }
                        None => std::future::pending().await,
                    }
                } => Event::Report,
                _ = self.shutdown.cancelled() => Event::Shutdown,
            };
            match event {
                Event::Routed(None) => {
                    return Err(crate::StartupError::config(
                        "micro-session reader stopped before sender completion",
                    ))
                }
                Event::Routed(Some(reply)) => {
                    self.recv_buf = reply.data;
                    self.on_reply_at(output, self.recv_buf.len(), reply.arrival);
                }
                Event::Datagram(Ok(mut packet)) => {
                    // Apply kernel TX timestamps first so a corrected T1 is
                    // in place before one-way delay is computed.
                    self.apply_tx_timestamps();
                    self.on_reply_at(output, packet.len, packet.arrival(self.conf.clock_source));
                }
                Event::Datagram(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // A spurious wake, typically an error-queue event; drain
                    // it so readiness clears.
                    self.apply_tx_timestamps();
                }
                Event::Datagram(Err(e)) => {
                    let during = match wait {
                        Wait::NextSend { .. } => "",
                        Wait::Drain => " during final wait",
                        Wait::AccessReport => " while awaiting Access Report ack",
                    };
                    crate::warn_throttled!("Receive error{during}: {e}");
                    if !is_icmp_feedback(&e) {
                        if matches!(wait, Wait::NextSend { .. }) {
                            receive_enabled = false;
                        } else {
                            return Ok(false);
                        }
                    }
                }
                Event::MonitorDue => {
                    let now = Instant::now();
                    if let Some(m) = self.measurements.monitor.as_mut() {
                        m.advance(now);
                    }
                    if self.respond_to_loss {
                        self.expire_at(now);
                    }
                }
                Event::Turn(turn) => {
                    queued.set(None);
                    granted = Some(turn);
                }
                Event::Timer => timer_fired = true,
                Event::Report => {
                    output
                        .print_interim_with(|| self.snapshot())
                        .map_err(output_error)?;
                }
                Event::Shutdown => return Ok(false),
            }
        }
    }

    /// Checks the probe against the UDP payload limit (fatal: the
    /// configuration can never fit) and against the current route MTU
    /// (returned as `Ok(Err(..))`: the route can change during a run).
    fn validate_probe_size(
        &self,
        size: usize,
        route_mtu: Option<usize>,
    ) -> Result<Result<(), crate::StartupError>, crate::StartupError> {
        let layout = self.probe_size.layout;
        validate_datagram_size(size, layout.payload_limit)?;
        if let Some(mtu) = route_mtu {
            if size > layout.payload_cap(mtu) {
                let full_size = layout
                    .ip_len(size)
                    .ok_or_else(|| crate::StartupError::config("Probe length overflow"))?;
                return Ok(Err(crate::StartupError::config(format!(
                    "Probe is {full_size} bytes including IP/UDP headers; route MTU is {mtu} bytes after removing optional header TLVs"
                ))));
            }
        }
        Ok(Ok(()))
    }

    /// Builds and sends one probe. Transient errors, including a route MTU
    /// that is unreadable or too small, share a bounded retry budget.
    async fn send_probe(&mut self, attach_access_report: bool) -> Result<(), crate::StartupError> {
        let before = self.packets_sent;
        let result = self.try_send_probe(attach_access_report).await;
        if let Some(mut destination) = self.destination.take() {
            destination.finish(self.packets_sent != before, self.pacing_deadline());
            self.destination = Some(destination);
        }
        result
    }

    /// Resolve and count one logical attempt. Socket capability fallback
    /// reuses the resulting packet and does not select a second size.
    fn select_imix_step(
        &mut self,
        attach_access_report: bool,
        route_mtu: Option<usize>,
    ) -> Result<Option<crate::imix::Step>, crate::StartupError> {
        let Some(mix) = &self.imix else {
            return Ok(None);
        };
        let summary = self
            .measurements
            .imix_mut()
            .expect("IMIX accounting enabled at startup");
        mix.step(self.packets_sent, attach_access_report, route_mtu, summary)
            .map(Some)
    }

    async fn try_send_probe(
        &mut self,
        attach_access_report: bool,
    ) -> Result<(), crate::StartupError> {
        let route_mtu = match self.prepare_probe_tlvs(attach_access_report).await {
            Ok(mtu) => mtu,
            Err(refusal) => return self.refuse_probe(refusal, attach_access_report),
        };
        let step = match self.select_imix_step(attach_access_report, route_mtu) {
            Ok(step) => step,
            Err(refusal) => return self.refuse_probe(refusal, attach_access_report),
        };
        if let Some(ber) = self.ber.as_mut() {
            ber.advance(Instant::now());
            ber.filter_requests(&mut self.extra_tlvs);
        }
        // One watch version check per reloadable probe. No lock or file
        // access on the steady path, and no switch between TLV and base signing.
        if let Some(rx) = &mut self.key_updates {
            if rx.has_changed().unwrap_or(true) {
                // A closed channel may still contain one unseen update.
                let next = rx.borrow_and_update();
                if next.has_changed() {
                    self.send_mode.replace(next.clone());
                }
            }
        }
        let seq = self.sess.generate_sequence_number();
        if let Some(burst) = self.measurements.burst.as_mut() {
            burst.prepare(Instant::now(), self.congestion.as_ref());
        }
        let mut packet = self.build_probe(seq, attach_access_report, step);
        if step.is_some_and(|s| usize::from(s.payload_bytes) != packet.len()) {
            return Err(crate::StartupError::config(
                "Encoded IMIX probe differs from its planned UDP payload length",
            ));
        }
        if let Err(refusal) = self.validate_probe_size(packet.len(), route_mtu)? {
            return self.refuse_probe(refusal, attach_access_report);
        }
        let result = self.transmit_probe(seq, &mut packet).await;
        #[cfg(target_os = "windows")]
        let result = match result {
            // Only a definite capability rejection before any successful send
            // permits switching to ordinary UDP. Never mix baselines in one run.
            Err(e) if self.fallback_probe_ecn(&e) => self.transmit_probe(seq, &mut packet).await,
            other => other,
        };
        self.finish_probe_send(seq, packet.len(), attach_access_report, result)
    }

    #[cfg(target_os = "windows")]
    fn fallback_probe_ecn(&mut self, error: &std::io::Error) -> bool {
        if self.packets_sent != 0 || self.probe_ecn.is_none() || !ProbeEcn::unsupported(error) {
            return false;
        }
        log::warn!("Winsock rejected ECN marking: {error}. Using system ECN policy for this run");
        self.probe_ecn = None;
        true
    }

    async fn transmit_probe(
        &self,
        seq: u32,
        packet: &mut [u8],
    ) -> std::io::Result<(usize, ProbeStamp)> {
        // Exclude TLV construction and member checks from RTT. For a marked
        // send, refresh T1 and the base signature on each writable attempt.
        let stamp = |bytes: &mut [u8]| {
            let at = Instant::now();
            let t1 = generate_timestamp(self.conf.clock_source);
            self.stamp_probe(bytes, seq, t1);
            ProbeStamp { at, t1 }
        };
        #[cfg(target_os = "linux")]
        if let Some(member) = &self.egress {
            return member.send(&self.socket, packet, stamp).await;
        }
        #[cfg(target_os = "windows")]
        if let Some(mark) = self.probe_ecn {
            return self
                .socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    let time = stamp(packet);
                    mark.send(&*self.socket, packet).map(|n| (n, time))
                })
                .await;
        }
        let time = stamp(packet);
        self.socket.send(packet).await.map(|n| (n, time))
    }

    /// Commit probe accounting and report delivery state only for complete sends.
    fn finish_probe_send(
        &mut self,
        seq: u32,
        packet_len: usize,
        attach_access_report: bool,
        result: std::io::Result<(usize, ProbeStamp)>,
    ) -> Result<(), crate::StartupError> {
        if !matches!(&result, Ok((n, _)) if *n == packet_len) {
            if let Some(imix) = self.measurements.imix_mut() {
                imix.send_failures += 1;
            }
        }
        match result {
            Err(e) => {
                self.note_send_failure(attach_access_report);
                if !retry_send_error(&e, self.consecutive_send_errors) {
                    return Err(crate::StartupError::io(
                        format!("Cannot send probe {seq}"),
                        e,
                    ));
                }
                crate::warn_throttled!("Failed to send packet {seq}: {e}");
            }
            Ok((n, stamp)) if n == packet_len => {
                #[cfg(target_os = "windows")]
                if self.packets_sent == 0 && self.probe_ecn.is_some() {
                    self.measurements.confirm_probe_ecn();
                }
                self.consecutive_send_errors = 0;
                let mut report_deadline = None;
                if attach_access_report {
                    if let Some(state) = self.access_report_state.as_mut() {
                        state.record_sent(Instant::now());
                        report_deadline = state.armed_deadline();
                    }
                }
                self.record_sent(seq, stamp.at, stamp.t1, report_deadline, packet_len);
                if attach_access_report
                    && self
                        .access_report_state
                        .as_ref()
                        .is_some_and(|state| state.retransmissions() > 0)
                {
                    self.access_report_reply_deadline = Some(stamp.at + self.timeout);
                }
            }
            Ok(_) => {
                return Err(crate::StartupError::io(
                    "Cannot send probe",
                    std::io::Error::from(std::io::ErrorKind::WriteZero),
                ))
            }
        }
        Ok(())
    }

    /// Counts a probe that was not sent as a failure: the shared budget,
    /// and a later Access Report retry when this probe carried one.
    fn note_send_failure(&mut self, attach_access_report: bool) {
        self.consecutive_send_errors = self.consecutive_send_errors.saturating_add(1);
        if attach_access_report {
            if let Some(state) = self.access_report_state.as_mut() {
                state.defer(Instant::now());
            }
        }
    }

    /// Skips a probe refused before sending because the route MTU is
    /// unreadable or too small. A route change can cause either, so the run
    /// continues until the send-failure budget is spent, then returns `error`.
    fn refuse_probe(
        &mut self,
        error: crate::StartupError,
        attach_access_report: bool,
    ) -> Result<(), crate::StartupError> {
        if let Some(imix) = self.measurements.imix_mut() {
            imix.mtu_refusals += 1;
        }
        self.note_send_failure(attach_access_report);
        if self.consecutive_send_errors >= MAX_CONSECUTIVE_SEND_FAILURES {
            return Err(error);
        }
        crate::warn_throttled!("Probe not sent: {error}");
        Ok(())
    }

    /// Reconnects the socket to the same peer so Linux looks up and caches
    /// the route again. After a failed route lookup during a send, Linux
    /// keeps no cached route, and `IP_MTU`/`IPV6_MTU` fail with `ENOTCONN`
    /// until the next send or connect. Refused probes never send, so without
    /// this the MTU would stay unreadable after the route returns.
    #[cfg(target_os = "linux")]
    async fn refresh_route(&self) {
        if let Err(e) = self.socket.connect(self.remote_addr).await {
            log::debug!("Cannot refresh the route to {}: {e}", self.remote_addr);
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn refresh_route(&self) {}

    /// Serializes one probe with a zeroed base packet for `stamp_probe` to
    /// fill. Direct Measurement, an Access Report and an AIMD-scaled
    /// Reflected Test Packet Control TLV (draft-ietf-bpm-stamp-cos-ecn-00 §3.4) change per probe;
    /// IMIX padding is generated directly in the packet before signing.
    fn build_probe(
        &self,
        seq: u32,
        attach_access_report: bool,
        step: Option<crate::imix::Step>,
    ) -> Vec<u8> {
        let conf = &*self.conf;
        let mut per_probe: Vec<RawTlv> = Vec::new();
        if conf.direct_measurement {
            // The wire counter is 32 bits and wraps (RFC 8972 §4.5).
            per_probe.push(DirectMeasurementTlv::new((self.packets_sent + 1) as u32).to_raw());
        }
        if let Some(access_id) = conf.access_report.filter(|_| attach_access_report) {
            per_probe.push(AccessReportTlv::new(access_id, conf.access_return_code).to_raw());
        }
        let control = self
            .measurements
            .burst
            .as_ref()
            .map_or(&[][..], |b| std::slice::from_ref(b.request()));
        let base_size = if self.use_auth {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        let tlv_bytes: usize = self
            .extra_tlvs
            .iter()
            .chain(&per_probe)
            .chain(control)
            .map(RawTlv::wire_size)
            .sum();
        // Room for the TLV HMAC and a `--malformed` TLV as well.
        let capacity = step.map_or(base_size + tlv_bytes + 64, |s| usize::from(s.payload_bytes));
        let mut packet = Vec::with_capacity(capacity);
        packet.resize(base_size, 0);
        let padding = step.and_then(|s| s.padding_bytes);
        // A base-only IMIX step has no extension chain to sign, even if
        // another step in the same run requires a signed padding TLV.
        if self.use_tlvs && (step.is_none() || tlv_bytes != 0 || padding.is_some()) {
            write_probe_tlvs(
                &mut packet,
                seq,
                &[&self.extra_tlvs, &per_probe, control],
                self.send_mode.tlv_key(),
                padding,
            );
        }
        // `--malformed` appends one deliberately malformed TLV after
        // everything else, including the HMAC TLV, to exercise a reflector.
        if let Some(mode) = conf.malformed {
            packet.extend_from_slice(&malformed_tlv_bytes(mode));
        }
        packet
    }

    /// Writes the base packet with its final timestamp (and, in authenticated
    /// mode, its HMAC) into the prefix reserved by `build_probe`.
    fn stamp_probe(&self, packet: &mut [u8], seq: u32, timestamp: u64) {
        let ssid = self.conf.ssid.unwrap_or(0);
        match &self.send_mode {
            SendMode::Auth { key } => {
                let mut base = assemble_auth_packet(self.error_estimate_wire);
                base.sequence_number = seq;
                base.timestamp = timestamp;
                base.ssid = ssid;
                let bytes = &mut packet[..AUTH_BASE_SIZE];
                bytes.copy_from_slice(&base.to_bytes());
                let hmac = compute_packet_hmac(key, bytes, AUTH_HMAC_OFFSET);
                bytes[AUTH_HMAC_OFFSET..].copy_from_slice(&hmac);
            }
            SendMode::Open { .. } => {
                let mut base = assemble_unauth_packet(self.error_estimate_wire);
                base.sequence_number = seq;
                base.timestamp = timestamp;
                base.ssid = ssid;
                packet[..UNAUTH_BASE_SIZE].copy_from_slice(&base.to_bytes());
            }
        }
    }

    fn record_sent(
        &mut self,
        seq: u32,
        send_time: Instant,
        send_timestamp: u64,
        report_deadline: Option<Instant>,
        packet_len: usize,
    ) {
        self.packets_sent += 1;
        // The ordinal follows the 32-bit Direct Measurement counter.
        let ordinal = self.packets_sent as u32;
        let requested = self
            .measurements
            .burst
            .as_mut()
            .map_or(self.conf.reflected_control_count, |b| {
                b.sent(ordinal, send_time, Instant::now)
            });
        if let Some(pps) = std::num::NonZeroU32::new(self.conf.destination_pps) {
            // Use the count sent on the wire, before any later feedback
            // changes the next request. Intentional silence costs one probe.
            let replies = if self.conf.return_path_cc == Some(0) {
                0
            } else {
                requested
            };
            self.budget_until = Some(Instant::now() + destination::packet_gap(pps, replies));
        }
        self.observers.probe_sent();
        let imix_payload = self.measurements.imix_mut().map(|imix| {
            let bytes = u16::try_from(packet_len)
                .ok()
                .and_then(std::num::NonZeroU16::new)
                .expect("validated STAMP payload fits UDP");
            imix.sent(bytes, self.conf.reflected_control_count != 0);
            bytes
        });
        // An explicit Type 12 count of zero has no expected reply or loss timer.
        if self.conf.reflected_control_count == 0 {
            return;
        }
        let ber_padding = self.ber.as_mut().and_then(|ber| {
            if self
                .extra_tlvs
                .iter()
                .any(|tlv| crate::ber::is_ber(tlv.tlv_type))
            {
                let size = self
                    .extra_tlvs
                    .iter()
                    .find(|tlv| tlv.tlv_type == TlvType::ExtraPadding)?
                    .value
                    .len();
                ber.summary.padding_bytes = size;
                Some(u16::try_from(size).expect("sent padding fits UDP"))
            } else {
                None
            }
        });
        if self.measurements.burst.is_some() || self.conf.reflected_control_no_ext_hdr {
            self.single_reply = (requested == 1).then(|| {
                // With timed loss disabled, use the sparse no-feedback gap
                // from RFC 8085 §3.1.3 without expiring the pending probe.
                let wait = if self.timeout.is_zero() {
                    Duration::from_secs(3)
                } else {
                    self.timeout
                };
                let end = Instant::now() + wait;
                SingleReplyWait {
                    seq,
                    until: report_deadline.map_or(end, |at| at.min(end)),
                }
            });
        }
        let probe = PendingPacket {
            requested,
            reply_key: self.key_updates.as_ref().and(self.send_mode.key()).cloned(),
            ber_padding,
            imix_payload,
            send_time,
            send_timestamp,
            wire_timestamp: send_timestamp,
        };
        // Displaced probes are reported as lost even with an unlimited cap,
        // never silently dropped from final loss accounting.
        let displaced = self
            .pending
            .insert(seq, probe.clone(), self.packets_sent, self.timeout);
        self.measurements.sent(seq, probe, ordinal);
        if let Some(bytes) = displaced.imix_payload {
            self.measurements
                .imix_mut()
                .expect("IMIX probe")
                .lost(bytes);
        }
        if displaced.sequence_reused {
            self.retire_pending("sequence reused");
        }
        if displaced.limit_reached {
            self.retire_pending("limit reached");
        }
        // Pair this send's kernel OPT_ID with the sequence number so a later
        // TX timestamp can correct the stored T1.
        #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
        if self.kernel_ts.tx_kernel {
            self.tx_id_to_seq
                .insert(self.tx_counter, (seq, send_time, send_timestamp));
            self.tx_counter = self.tx_counter.wrapping_add(1);
            if self.tx_id_to_seq.len() > 4096 {
                // TX timestamps stopped arriving; do not grow without bound.
                self.tx_id_to_seq.clear();
            }
        }
    }

    fn retire_pending(&mut self, reason: &str) {
        if let Some(burst) = self.measurements.burst.as_mut() {
            burst.reset();
        }
        self.pending_evictions += 1;
        self.packets_lost += 1;
        self.observers.probes_lost(1);
        if self.pending_evictions == 1 {
            log::warn!(
                "Pending probe retired as lost for {} ({reason}; limit {}, 0 means unlimited). \
                 See measurements.pending_evictions; send timing is unchanged.",
                self.conf.remote_socket_addr(),
                self.conf.max_pending_probes
            );
        }
    }

    /// Replaces stored T1 values with kernel TX timestamps from the error queue.
    fn apply_tx_timestamps(&mut self) {
        #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
        if self.kernel_ts.tx_kernel {
            use std::os::fd::AsRawFd;
            let reports = crate::hwtstamp::drain_tx_timestamps(
                self.socket.as_raw_fd(),
                self.conf.clock_source,
            );
            apply_tx_corrections(&reports, &mut self.tx_id_to_seq, &mut self.pending);
        }
    }

    #[cfg(test)]
    fn on_reply(
        &mut self,
        output: &crate::stats::StatsOutput,
        len: usize,
        kernel_t4: Option<u64>,
        reply_ecn: Option<u8>,
    ) {
        self.on_reply_at(
            output,
            len,
            Arrival::new(self.conf.clock_source, kernel_t4, reply_ecn),
        );
    }

    fn on_reply_at(&mut self, output: &crate::stats::StatsOutput, len: usize, arrival: Arrival) {
        // The socket may win the select at the deadline. Use its captured
        // arrival time so a late reply cannot erase an outstanding timeout.
        if self.respond_to_loss {
            self.expire_at(arrival.at);
        }
        let conf = &self.conf;
        let previous_peer = self.latched_reflector_msid;
        let previous_received = self.packets_received;
        let mut ctx = SenderRecvContext {
            local_error_estimate: Some(self.error_estimate),
            measurements: Some(&mut self.measurements),
            ber: self.ber.as_mut(),
            reflector_utc_offset: conf.reflector_utc_offset,
            pending: &mut self.pending,
            rtt_collector: &mut self.rtt_collector,
            owd_collector: &mut self.owd_collector,
            packets_received: &mut self.packets_received,
            print_stats: conf.print_stats,
            output: Some(output),
            output_format: conf.output_format,
            hmac_key: self.send_mode.key(),
            reply_tlv_hmac_expected: !self.use_tlvs || self.send_mode.tlv_key().is_some(),
            expected_sender_msid: conf.micro_session_id,
            expected_reflector_msid: conf.reflector_member_link_id,
            latched_reflector_msid: &mut self.latched_reflector_msid,
            access_report_state: self.access_report_state.as_mut(),
            congestion: self.congestion.as_mut(),
            expected_ssid: self.expected_ssid,
            on_zero_ssid: conf.on_zero_ssid,
            zero_ssid_seen: &mut self.zero_ssid_seen,
            observers: &self.observers,
        };
        let received = arrival.at;
        process_response_at(
            &self.recv_buf[..len],
            self.use_auth,
            self.use_tlvs,
            conf.clock_source,
            arrival,
            &mut ctx,
        );
        // Commit learning only after normal admission. Keep both copies
        // consistent so route MTU changes cannot restore the unknown ID.
        if let (None, Some(peer), Some(id)) = (
            previous_peer,
            self.latched_reflector_msid,
            conf.micro_session_id,
        ) {
            for tlv in self
                .extra_tlvs
                .iter_mut()
                .chain(self.probe_template.iter_mut().flatten())
            {
                if tlv.tlv_type == TlvType::MicroSessionId {
                    *tlv = micro_session_request_tlv(id, Some(peer));
                }
            }
        }
        if let Some(wait) = &mut self.single_reply {
            // Expiry and extra burst copies do not advance packets_received.
            // In the usual single-probe case the table is now empty.
            if self.packets_received != previous_received
                && received < wait.until
                && (self.pending.is_empty() || !self.pending.contains_key(&wait.seq))
            {
                wait.until = received;
            }
        }
        if self.packets_received != previous_received
            && (self.single_reply.is_some() || self.measurements.burst.is_some())
        {
            if let Some(destination) = &self.destination {
                destination.update(self.pacing_deadline());
            }
        }
    }

    /// Early replies can release a Type 12 hold, never the packet charge.
    fn pacing_deadline(&self) -> Option<Instant> {
        self.single_reply
            .as_ref()
            .map(|wait| wait.until)
            .or_else(|| self.measurements.burst.as_ref()?.deadline())
            .max(self.budget_until)
    }

    fn report_deadline(&self) -> Option<Instant> {
        self.access_report_state
            .as_ref()?
            .paced_deadline(self.pacing_deadline())
    }

    /// Only actual reply deadlines signal loss. Local eviction, sequence
    /// reuse and early shutdown still count separately in packet statistics.
    fn expire_at(&mut self, now: Instant) {
        if let Some(burst) = self.measurements.burst.as_mut() {
            burst.expire(now);
        }
        let measurements = &mut self.measurements;
        if let Some(expired) = self.pending.expire(now, self.timeout, |probe| {
            if let Some(bytes) = probe.imix_payload {
                measurements.imix_mut().expect("IMIX probe").lost(bytes);
            }
        }) {
            self.packets_lost += u64::from(expired.count);
            self.observers.probes_lost(expired.count);
            if let Some(state) = self.congestion.as_mut().filter(|_| self.respond_to_loss) {
                state.on_timeout(expired, now);
            }
        }
    }

    /// Fits BER padding and Type 13/14 requests to the current route MTU.
    /// Refit from the original TLVs when the budget changes so padding and
    /// header requests can return after a temporary decrease.
    /// A failed lookup refuses the probe; a stale budget cannot authorize it.
    async fn prepare_probe_tlvs(
        &mut self,
        attach_access_report: bool,
    ) -> Result<Option<usize>, crate::StartupError> {
        if self.probe_template.is_none() && self.imix.is_none() {
            return Ok(None);
        }
        let mtu = match egress_mtu(&self.socket) {
            Some(mtu) => Some(mtu),
            None => {
                self.refresh_route().await;
                egress_mtu(&self.socket)
            }
        };
        let Some(template) = &self.probe_template else {
            // IMIX checks the selected size against this lookup, including
            // refusing a missing MTU, without trimming any requested TLVs.
            return Ok(mtu.map(|n| n as usize));
        };
        match mtu {
            Some(mtu) => {
                let fill = self
                    .conf
                    .ber_fill_mtu
                    .then_some((mtu, attach_access_report));
                if fill.is_some() && self.last_fill == fill {
                    return Ok(Some(mtu as usize));
                }
                // A failed refit must not leave the previous budget cached
                // against a partially rebuilt TLV list.
                self.last_fill = None;
                self.extra_tlvs.clone_from(template);
                let removed = self.probe_size.fit(
                    &mut self.extra_tlvs,
                    mtu as usize,
                    self.ber.as_ref().map(|ber| &ber.pattern),
                    attach_access_report,
                )?;
                self.last_fill = fill;
                if removed != self.header_trimmed {
                    log_header_trim(removed, mtu as usize);
                    self.header_trimmed = removed;
                }
                Ok(Some(mtu as usize))
            }
            None => Err(crate::StartupError::config(
                "Cannot read the route MTU for probe TLVs",
            )),
        }
    }

    fn snapshot(&mut self) -> StatsSnapshot {
        let mut measurements = self.measurements.snapshot();
        measurements.pending_limit = self.conf.max_pending_probes;
        measurements.pending_probes = self.pending.len();
        measurements.pending_high_watermark = self.pending.high_watermark();
        measurements.pending_evictions = self.pending_evictions;
        if let Some(feedback) = measurements
            .ecn
            .as_mut()
            .and_then(|e| e.ect1_feedback.as_mut())
        {
            feedback.snapshot_missing(self.packets_sent);
        }
        self.rtt_collector
            .snapshot(self.packets_sent, self.packets_lost)
            .with_measurements(measurements)
            .with_ber(self.ber.as_mut().map(|b| b.snapshot(Instant::now())))
            .with_owd(&self.owd_collector)
            .with_access_report(
                self.access_report_state
                    .as_ref()
                    .map(|state| state.summary()),
            )
            .with_congestion(self.congestion.as_ref().map(|state| state.summary()))
            .with_target(self.label.clone())
    }

    /// Labels this run's reports with its target.
    pub(super) fn set_label(&mut self, label: String) {
        self.label = Some(label);
    }
}

/// Replaces the stored T1 of each probe with its kernel TX timestamp, matched
/// by OPT_ID. Returns how many probes were corrected.
#[cfg(all(feature = "hwtstamp", target_os = "linux"))]
pub(super) fn apply_tx_corrections(
    reports: &[crate::hwtstamp::TxTimestampReport],
    tx_id_to_seq: &mut HashMap<u32, (u32, Instant, u64)>,
    pending: &mut super::pending::PendingTable,
) -> usize {
    let mut applied = 0;
    for report in reports {
        if let Some((seq, sent, wire_t1)) = tx_id_to_seq.remove(&report.opt_id) {
            if let Some(probe) = pending.get_mut(&seq) {
                if probe.send_time == sent && probe.wire_timestamp == wire_t1 {
                    probe.send_timestamp = report.timestamp;
                    applied += 1;
                }
            }
        }
    }
    applied
}

/// Test adapter for the timestamp and ECN readiness probes.
#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "windows"
    )
))]
pub(super) async fn recv_packet(
    socket: &UdpSocket,
    buf: &mut [u8],
    cmsg_buf: &mut Vec<u8>,
    kernel_rx: bool,
    want_reply_ecn: bool,
    cs: ClockFormat,
) -> std::io::Result<(usize, Option<u64>, Option<u8>)> {
    let options = ReceiveOptions {
        kernel_rx,
        want_reply_ecn,
        ..Default::default()
    };
    let packet = recv_datagram(socket, buf, cmsg_buf, options, cs).await?;
    Ok((packet.len, packet.t4, packet.ecn))
}

#[derive(Default)]
struct Datagram {
    len: usize,
    t4: Option<u64>,
    ecn: Option<u8>,
    headers: reply_headers::Capture,
    #[cfg(target_os = "linux")]
    mark: crate::lag::ReceiveMark,
}

impl Datagram {
    fn arrival(&mut self, clock: ClockFormat) -> Arrival {
        let mut arrival = Arrival::new(clock, self.t4, self.ecn);
        arrival.headers = self.headers.take();
        arrival
    }
}

/// Read all ancillary data in one pass. In particular, nix allocates an
/// UnknownCmsg payload each time it decodes SO_MARK. Never reuse metadata
/// from a previous packet when the kernel truncates control messages.
async fn recv_datagram(
    socket: &UdpSocket,
    buf: &mut [u8],
    cmsg_buf: &mut Vec<u8>,
    options: ReceiveOptions,
    cs: ClockFormat,
) -> std::io::Result<Datagram> {
    let ReceiveOptions {
        kernel_rx,
        want_reply_ecn,
        #[cfg(target_os = "windows")]
        reply_ecn,
        want_mark,
        headers,
    } = options;
    #[cfg(target_os = "windows")]
    if let Some(receiver) = reply_ecn.filter(|_| want_reply_ecn) {
        socket.readable().await?;
        return socket.try_io(tokio::io::Interest::READABLE, || {
            let (len, ecn) = receiver.recv(socket, buf)?;
            Ok(Datagram {
                len,
                ecn,
                ..Default::default()
            })
        });
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    if kernel_rx || want_reply_ecn || want_mark || headers {
        use std::os::fd::AsRawFd;
        socket.readable().await?;
        let mut iov = [std::io::IoSliceMut::new(buf)];
        return socket.try_io(tokio::io::Interest::READABLE, || {
            let msg = nix::sys::socket::recvmsg::<nix::sys::socket::SockaddrStorage>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut *cmsg_buf),
                nix::sys::socket::MsgFlags::MSG_DONTWAIT,
            )
            .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
            let mut packet = Datagram {
                len: msg.bytes,
                ..Default::default()
            };
            if let Ok(cmsgs) = msg.cmsgs() {
                #[cfg(target_os = "linux")]
                if headers {
                    packet.headers = Some(Vec::new());
                }
                for cmsg in cmsgs {
                    #[cfg(target_os = "linux")]
                    let mut cmsg = cmsg;
                    #[cfg(target_os = "linux")]
                    if let (Some(records), nix::sys::socket::ControlMessageOwned::Unknown(raw)) =
                        (&mut packet.headers, &mut cmsg)
                    {
                        if let Some(kind) = crate::ipv6_ext::ancillary_kind(raw) {
                            records.push((kind, std::mem::take(&mut raw.data_bytes)));
                            continue;
                        }
                    }
                    if want_reply_ecn && packet.ecn.is_none() {
                        packet.ecn = reply_ecn_from_cmsg(&cmsg);
                    }
                    #[cfg(target_os = "linux")]
                    if want_mark {
                        packet.mark.observe(&cmsg);
                    }
                    #[cfg(all(
                        feature = "hwtstamp",
                        any(target_os = "linux", target_os = "macos")
                    ))]
                    if kernel_rx && packet.t4.is_none() {
                        packet.t4 =
                            crate::hwtstamp::extract_kernel_rx_timestamp(std::iter::once(cmsg))
                                .map(|k| crate::time::timestamp_from_parts(k.secs, k.nanos, cs));
                    }
                }
            }
            Ok(packet)
        });
    }
    let _ = (cs, kernel_rx, want_reply_ecn, cmsg_buf, want_mark, headers);
    Ok(Datagram {
        len: socket.recv(buf).await?,
        ..Default::default()
    })
}

fn validate_datagram_size(size: usize, limit: usize) -> Result<(), crate::StartupError> {
    if size > limit {
        return Err(crate::StartupError::config(format!(
            "Probe payload is {size} bytes; UDP payload limit is {limit} bytes including all selected TLVs"
        )));
    }
    Ok(())
}

/// Consecutive probe failures (send errors or refused probes) that end a run.
const MAX_CONSECUTIVE_SEND_FAILURES: u8 = 8;

fn retry_send_error(error: &std::io::Error, failures: u8) -> bool {
    // Invalid buffers/options and permission failures will not improve on retry.
    // Other failures (including ICMP errors and queue pressure) get eight tries.
    failures < MAX_CONSECUTIVE_SEND_FAILURES
        && !matches!(
            error.kind(),
            std::io::ErrorKind::InvalidInput
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::Unsupported
                | std::io::ErrorKind::WriteZero
        )
}

fn output_error(error: std::io::Error) -> crate::StartupError {
    crate::StartupError::io("Cannot write measurement output", error)
}

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[test]
    fn datagram_size_boundaries_and_send_retry_budget() {
        for limit in [65_507, 65_527, 65_527 - 16] {
            assert!(validate_datagram_size(limit, limit).is_ok());
            assert!(validate_datagram_size(limit + 1, limit).is_err());
        }
        for kind in [
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::ConnectionRefused,
        ] {
            assert!(retry_send_error(&kind.into(), 1));
            assert!(!retry_send_error(&kind.into(), 8));
        }
        assert!(!retry_send_error(
            &std::io::ErrorKind::InvalidInput.into(),
            1
        ));
    }
}

#[cfg(test)]
#[path = "run/pending_tests.rs"]
mod pending_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "run/mtu_tests.rs"]
mod mtu_tests;

#[cfg(all(test, target_os = "windows"))]
#[path = "run/windows_mtu_tests.rs"]
mod windows_mtu_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "run/macos_mtu_tests.rs"]
mod macos_mtu_tests;

#[cfg(all(test, target_os = "windows"))]
#[path = "run/windows_receive_error_tests.rs"]
mod windows_receive_error_tests;

#[cfg(test)]
#[path = "run/admission_tests.rs"]
mod admission_tests;

#[cfg(test)]
#[path = "run/congestion_tests.rs"]
mod congestion_tests;

#[cfg(test)]
#[path = "run/access_report_tests.rs"]
mod access_report_tests;
