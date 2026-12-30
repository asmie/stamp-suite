//! Statistics collection, computation, and formatted output.
//!
//! Sender RTT percentiles, jitter and standard deviation, reflector shutdown
//! summaries, and text, JSON and CSV reports.

pub use crate::imix::{ImixPayload, ImixSummary, ImixUnit};
pub use crate::sender::ecn::{
    EcnDirectionSummary, EcnSummary, EcnUnknownSummary, Ect1FeedbackSummary,
};
pub use crate::sender::ext_control::Ipv6ExtControlSummary;
pub use crate::sender::measurements::{
    CounterPoint, DelaySummary, DirectSummary, FollowUpSummary, MeasurementSummary,
};
pub use crate::sender::reply_headers::{ReplyIpv6Header, ReplyIpv6HeadersSummary};
pub use crate::sender::telemetry::{
    TlvFlagSummary, TlvHmacSummary, TlvTypeSummary, TlvValidationSummary,
};

use std::io::{self, Write};

mod clock_quality;
pub use clock_quality::{ClockEstimate, ClockQuality};

mod quantiles;
use quantiles::Quantiles;

#[cfg(test)]
use std::net::SocketAddr;

/// Output format for statistics reporting.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Human-readable text output.
    #[default]
    Text,
    /// JSON output for machine consumption.
    Json,
    /// CSV output for spreadsheet import.
    Csv,
}

/// Shared, bounded sender output. Interim reports and packet details are
/// best-effort under pressure; final reports wait for space and completion.
#[derive(Clone)]
pub struct StatsOutput {
    queue: tokio::sync::mpsc::Sender<Queued>,
    failure: std::sync::Arc<std::sync::Mutex<Option<(io::ErrorKind, String)>>>,
    timeout: std::time::Duration,
}

const REPORT_QUEUE_CAPACITY: usize = 8;
const OUTPUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

enum Queued {
    Report {
        stats: Box<StatsSnapshot>,
        interim: bool,
    },
    Detail(String),
    Flush(tokio::sync::oneshot::Sender<()>),
}

impl StatsOutput {
    /// Starts a writer using a separate stdout descriptor, so blocked output
    /// cannot hold the process's global stdout lock during shutdown.
    pub fn new(format: OutputFormat) -> io::Result<Self> {
        #[cfg(unix)]
        let writer = {
            use std::os::fd::AsFd;
            std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?)
        };
        #[cfg(windows)]
        let writer = {
            use std::os::windows::io::AsHandle;
            std::fs::File::from(std::io::stdout().as_handle().try_clone_to_owned()?)
        };
        Self::with_writer(format, writer, OUTPUT_TIMEOUT)
    }

    fn with_writer(
        format: OutputFormat,
        writer: impl Write + Send + 'static,
        timeout: std::time::Duration,
    ) -> io::Result<Self> {
        let mut writer = io::BufWriter::with_capacity(64 * 1024, writer);
        let (queue, mut reports) = tokio::sync::mpsc::channel(REPORT_QUEUE_CAPACITY);
        let failure = std::sync::Arc::new(std::sync::Mutex::new(None));
        let failed = failure.clone();
        std::thread::Builder::new()
            .name("stats-output".into())
            .spawn(move || {
                let mut header_printed = false;
                while let Some(queued) = reports.blocking_recv() {
                    let result = match queued {
                        Queued::Report { stats, interim } => {
                            let result =
                                stats.write_report(&mut writer, format, interim, !header_printed);
                            header_printed = true;
                            result.and_then(|()| writer.flush())
                        }
                        Queued::Detail(line) => {
                            writeln!(writer, "{line}").and_then(|()| writer.flush())
                        }
                        Queued::Flush(done) => writer.flush().map(|()| {
                            let _ = done.send(());
                        }),
                    };
                    if let Err(error) = result {
                        *failed.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((error.kind(), error.to_string()));
                        break;
                    }
                }
            })?;
        Ok(Self {
            queue,
            failure,
            timeout,
        })
    }

    fn error(&self) -> io::Error {
        let failure = self.failure.lock().unwrap_or_else(|e| e.into_inner());
        match failure.as_ref() {
            Some((kind, message)) => io::Error::new(*kind, message.clone()),
            None => io::Error::new(io::ErrorKind::BrokenPipe, "measurement output stopped"),
        }
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.queue.is_closed()
            || self
                .failure
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
        {
            return Err(self.error());
        }
        Ok(())
    }

    fn try_queue(&self, report: impl FnOnce() -> Queued) -> io::Result<()> {
        self.check()?;
        match self.queue.try_reserve() {
            Ok(permit) => {
                permit.send(report());
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                crate::warn_throttled!(
                    "Measurement output is slow; skipping an interim report or packet detail"
                );
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(self.error()),
        }
    }

    /// Drops this interim snapshot when the queue is full. Final summaries
    /// retain cumulative totals, subject to the collector's history bounds.
    pub fn print_interim(&self, stats: StatsSnapshot) -> io::Result<()> {
        self.print_interim_with(|| stats)
    }

    pub(crate) fn print_interim_with(
        &self,
        snapshot: impl FnOnce() -> StatsSnapshot,
    ) -> io::Result<()> {
        self.try_queue(|| Queued::Report {
            stats: Box::new(snapshot()),
            interim: true,
        })
    }

    pub(crate) fn print_detail(&self, line: String) -> io::Result<()> {
        self.try_queue(|| Queued::Detail(line))
    }

    /// A final report must be queued and flushed within five seconds.
    pub async fn print_final(&self, stats: StatsSnapshot) -> io::Result<()> {
        self.complete(Some(Queued::Report {
            stats: Box::new(stats),
            interim: false,
        }))
        .await
    }

    pub async fn flush(&self) -> io::Result<()> {
        self.complete(None).await
    }

    async fn complete(&self, report: Option<Queued>) -> io::Result<()> {
        self.check()?;
        let result = tokio::time::timeout(self.timeout, async {
            if let Some(report) = report {
                self.queue.send(report).await.map_err(|_| self.error())?;
            }
            let (done, written) = tokio::sync::oneshot::channel();
            self.queue
                .send(Queued::Flush(done))
                .await
                .map_err(|_| self.error())?;
            written.await.map_err(|_| self.error())
        })
        .await;
        match result {
            Ok(result) => result,
            Err(_) => {
                let message = "measurement output did not drain before its deadline";
                *self.failure.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((io::ErrorKind::TimedOut, message.into()));
                Err(io::Error::new(io::ErrorKind::TimedOut, message))
            }
        }
    }
}

/// A single RTT measurement sample.
pub struct RttSample {
    /// Packet sequence number.
    pub seq: u32,
    /// Round-trip time in nanoseconds.
    pub rtt_ns: u64,
    /// TTL from reflected packet.
    pub ttl: u8,
}

/// Collects RTT samples and computes derived statistics.
pub struct RttCollector {
    quantiles: Quantiles<u64>,
    min_ns: Option<u64>,
    max_ns: Option<u64>,
    sum_ns: u128,
    variance_origin: Option<u64>,
    centered_mean_ns: f64,
    m2_ns: f64,
    jitter_sum_ns: u128,
    jitter_count: u64,
    last_rtt_ns: Option<u64>,
}

impl RttCollector {
    /// Creates a new empty collector.
    pub fn new() -> Self {
        RttCollector {
            quantiles: Quantiles::default(),
            min_ns: None,
            max_ns: None,
            sum_ns: 0,
            variance_origin: None,
            centered_mean_ns: 0.0,
            m2_ns: 0.0,
            jitter_sum_ns: 0,
            jitter_count: 0,
            last_rtt_ns: None,
        }
    }

    /// Records a new RTT sample. Collection stops at u64::MAX observations.
    pub fn record(&mut self, sample: RttSample) {
        let rtt = sample.rtt_ns;
        if !self.quantiles.record(rtt) {
            return;
        }

        self.min_ns = Some(self.min_ns.map_or(rtt, |m| m.min(rtt)));
        self.max_ns = Some(self.max_ns.map_or(rtt, |m| m.max(rtt)));
        self.sum_ns += rtt as u128;
        // Welford population variance, centered on the first integer sample before
        // conversion to f64. This preserves small spreads on a large baseline.
        // Algorithm: B. P. Welford (1962), "Note on a Method for
        // Calculating Corrected Sums of Squares and Products",
        // https://doi.org/10.1080/00401706.1962.10490022.
        let origin = *self.variance_origin.get_or_insert(rtt);
        let centered = (i128::from(rtt) - i128::from(origin)) as f64;
        let delta = centered - self.centered_mean_ns;
        self.centered_mean_ns += delta / self.quantiles.count() as f64;
        self.m2_ns += delta * (centered - self.centered_mean_ns);

        // Mean absolute successive RTT difference, in receive order.
        if let Some(prev) = self.last_rtt_ns {
            let delta = rtt.abs_diff(prev);
            self.jitter_sum_ns += delta as u128;
            self.jitter_count += 1;
        }
        self.last_rtt_ns = Some(rtt);
    }

    /// Returns the p-th percentile RTT in nanoseconds. Exact through 4096
    /// samples, then <0.78125% magnitude error; all observations contribute.
    pub fn percentile_ns(&self, p: f64) -> Option<u64> {
        self.quantiles.percentiles([p])[0]
    }

    /// Returns mean absolute successive RTT difference in nanoseconds.
    pub fn jitter_ns(&self) -> Option<u64> {
        if self.jitter_count == 0 {
            return None;
        }
        Some((self.jitter_sum_ns / self.jitter_count as u128) as u64)
    }

    /// Returns population standard deviation of RTT in nanoseconds.
    pub fn std_dev_ns(&self) -> Option<f64> {
        let n = self.quantiles.count();
        (n >= 2).then(|| (self.m2_ns / n as f64).max(0.0).sqrt())
    }

    /// Builds a snapshot of current statistics.
    pub fn snapshot(&self, packets_sent: u64, packets_lost: u64) -> StatsSnapshot {
        let packets_received = self.quantiles.count();
        let [median, p95, p99] = self.quantiles.percentiles([50.0, 95.0, 99.0]);
        let total = packets_sent.max(1) as f64;

        StatsSnapshot {
            target: None,
            quantile_precision: QuantilePrecision::default(),
            measurements: None,
            packets_sent,
            packets_received,
            packets_lost,
            loss_percent: (packets_lost as f64 / total) * 100.0,
            min_rtt_ms: self.min_ns.map(ns_to_ms),
            max_rtt_ms: self.max_ns.map(ns_to_ms),
            avg_rtt_ms: if packets_received > 0 {
                Some(self.sum_ns as f64 / packets_received as f64 / 1_000_000.0)
            } else {
                None
            },
            median_rtt_ms: median.map(ns_to_ms),
            p95_rtt_ms: p95.map(ns_to_ms),
            p99_rtt_ms: p99.map(ns_to_ms),
            jitter_ms: self.jitter_ns().map(ns_to_ms),
            std_dev_ms: self.std_dev_ns().map(|ns| ns / 1_000_000.0),
            owd: None,
            access_report: None,
            congestion: None,
            ber: None,
        }
    }
}

impl Default for RttCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn ns_to_ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}

fn ns_i64_to_ms(ns: i64) -> f64 {
    ns as f64 / 1_000_000.0
}

/// Signed one-way delays derived from the four STAMP timestamps.
/// Clock offset adds to one direction and subtracts from the other;
/// negative values are preserved to expose unsynchronized clocks.
pub struct OwdSample {
    /// Sequence number of the measured packet.
    pub seq: u32,
    /// Forward one-way delay `T2 − T1` (sender → reflector), nanoseconds.
    pub forward_ns: i64,
    /// Reverse one-way delay `T4 − T3` (reflector → sender), nanoseconds.
    pub reverse_ns: i64,
}

/// Accumulates the samples for one OWD direction and derives min/max/mean/median.
#[derive(Default)]
struct OwdDirection {
    quantiles: Quantiles<i64>,
    min_ns: Option<i64>,
    max_ns: Option<i64>,
    sum_ns: i128,
}

impl OwdDirection {
    fn record(&mut self, v: i64) {
        if !self.quantiles.record(v) {
            return;
        }
        self.min_ns = Some(self.min_ns.map_or(v, |m| m.min(v)));
        self.max_ns = Some(self.max_ns.map_or(v, |m| m.max(v)));
        self.sum_ns += i128::from(v);
    }

    fn mean_ns(&self) -> Option<f64> {
        let n = std::num::NonZeroU64::new(self.quantiles.count())?;
        Some(self.sum_ns as f64 / n.get() as f64)
    }

    /// Median uses the same rounded zero-based rank as [`RttCollector::percentile_ns`].
    fn median_ns(&self) -> Option<i64> {
        self.quantiles.percentiles([50.0])[0]
    }
}

/// Collects per-packet one-way-delay samples (both directions) and produces an
/// [`OwdSummary`]. Fed from the sender's response path, where all four STAMP
/// timestamps (T1..T4) are available.
#[derive(Default)]
pub struct OwdCollector {
    quality: ClockQuality,
    forward: OwdDirection,
    reverse: OwdDirection,
}

impl OwdCollector {
    /// Creates a new empty collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one packet's forward and reverse one-way delays.
    /// Collection stops at u64::MAX observations.
    pub fn record(&mut self, sample: OwdSample) {
        self.record_with_quality(sample, None);
    }

    /// Record delay with locally configured and reflected base Error Estimates.
    pub fn record_with_quality(
        &mut self,
        sample: OwdSample,
        estimates: Option<(
            crate::error_estimate::ErrorEstimate,
            crate::error_estimate::ErrorEstimate,
        )>,
    ) {
        if self.forward.quantiles.count() == u64::MAX {
            return;
        }
        self.quality.record(estimates);
        self.forward.record(sample.forward_ns);
        self.reverse.record(sample.reverse_ns);
    }

    /// Summarises the collected samples, or `None` if none were recorded.
    #[must_use]
    pub fn summary(&self) -> Option<OwdSummary> {
        Some(OwdSummary {
            clock_quality: self.quality.clone(),
            quantile_precision: QuantilePrecision::default(),
            samples: self.forward.quantiles.count(),
            forward_min_ms: ns_i64_to_ms(self.forward.min_ns?),
            forward_avg_ms: self.forward.mean_ns()? / 1_000_000.0,
            forward_max_ms: ns_i64_to_ms(self.forward.max_ns?),
            forward_median_ms: ns_i64_to_ms(self.forward.median_ns()?),
            reverse_min_ms: ns_i64_to_ms(self.reverse.min_ns?),
            reverse_avg_ms: self.reverse.mean_ns()? / 1_000_000.0,
            reverse_max_ms: ns_i64_to_ms(self.reverse.max_ns?),
            reverse_median_ms: ns_i64_to_ms(self.reverse.median_ns()?),
        })
    }
}

/// Aggregated one-way-delay statistics (milliseconds), both directions.
///
/// Values assume the sender and reflector clocks are synchronised (e.g. via
/// NTP/PTP); without synchronisation the forward/reverse split reflects the
/// clock offset rather than true path delay. Their sum excludes reflector
/// residence time.
/// `clock_quality` discloses declarations and unknown/invalid estimates.
#[derive(serde::Serialize)]
pub struct OwdSummary {
    pub clock_quality: ClockQuality,
    pub quantile_precision: QuantilePrecision,
    pub samples: u64,
    pub forward_min_ms: f64,
    pub forward_avg_ms: f64,
    pub forward_max_ms: f64,
    pub forward_median_ms: f64,
    pub reverse_min_ms: f64,
    pub reverse_avg_ms: f64,
    pub reverse_max_ms: f64,
    pub reverse_median_ms: f64,
}

/// Delivery outcome of the Access Report TLV retransmission procedure
/// (RFC 8972 §4.6). Reported once per sender run, since the CLI carries a
/// single Access ID / Return Code for the run's duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessReportOutcome {
    /// The reflector echoed the Access Report TLV (disarming the
    /// retransmission timer) before the retry budget was exhausted.
    Acknowledged,
    /// The run ended before Access Report acknowledgment or retry exhaustion.
    Pending,
    /// Access Report retries exhausted (RFC 8972 §4.6); measurement continues.
    Aborted,
}

impl AccessReportOutcome {
    /// Short machine-friendly label (matches the JSON `snake_case` value),
    /// used for CSV output where a parenthetical note would be noise.
    fn as_str(&self) -> &'static str {
        match self {
            Self::Acknowledged => "acknowledged",
            Self::Pending => "pending",
            Self::Aborted => "aborted",
        }
    }
}

impl std::fmt::Display for AccessReportOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acknowledged | Self::Pending => write!(f, "{}", self.as_str()),
            Self::Aborted => write!(f, "aborted (retries exhausted)"),
        }
    }
}

/// Access Report TLV delivery summary (RFC 8972 §4.6), present in
/// [`StatsSnapshot`] only when `--access-report` was set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct AccessReportSummary {
    pub outcome: AccessReportOutcome,
    /// Number of retransmissions actually performed (0 means the original
    /// send was acknowledged, or the run ended/aborted before any
    /// retransmission was needed).
    pub retransmissions: u32,
}

/// AIMD statistics (draft-ietf-bpm-stamp-cos-ecn-00 §3.4), present when --cos requests ECT0/ECT1.
/// Built from rate_control::AimdStats.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct CongestionSummary {
    /// CE-marked replies observed (forward-path EC2 in the reflected CoS
    /// TLV, or reverse-path wire ECN on the reply itself). A reply flagged
    /// by both counts once.
    pub ce_replies: u64,
    /// Interval increases from CE or Classic ECN reply timeouts. Signals
    /// in an already covered flight or at the cap do not increase it.
    pub backoffs_applied: u64,
    /// The send interval in effect when the run ended, milliseconds.
    pub current_interval_ms: f64,
    /// Highest send interval reached at any point during the run,
    /// milliseconds.
    pub max_interval_reached_ms: f64,
    /// The configured base interval (`--send-delay`), milliseconds, for
    /// reference.
    pub base_interval_ms: f64,
}

/// Full-run quantization error relative to the exact order statistic's
/// magnitude. Zero and extrema stay exact. Clock error and statistical
/// uncertainty are separate.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct QuantilePrecision {
    pub exact_sample_limit: usize,
    pub relative_error_bound: f64,
}
impl Default for QuantilePrecision {
    fn default() -> Self {
        Self {
            exact_sample_limit: quantiles::EXACT_LIMIT,
            relative_error_bound: quantiles::RELATIVE_ERROR,
        }
    }
}

/// Serializable sender statistics snapshot.
#[derive(serde::Serialize)]
pub struct StatsSnapshot {
    /// The reflector this report is for, when one sender runs several.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurements: Option<MeasurementSummary>,
    /// Quantile accuracy policy for RTT and both OWD directions.
    pub quantile_precision: QuantilePrecision,
    /// Residual BER totals and computation intervals, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ber: Option<crate::ber::BerSummary>,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub packets_lost: u64,
    pub loss_percent: f64,
    pub min_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub median_rtt_ms: Option<f64>,
    pub p95_rtt_ms: Option<f64>,
    pub p99_rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub std_dev_ms: Option<f64>,
    /// One-way-delay summary, present once at least one response with usable
    /// timestamps has been measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owd: Option<OwdSummary>,
    /// Access Report TLV delivery outcome (RFC 8972 §4.6), present only when
    /// `--access-report` was set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_report: Option<AccessReportSummary>,
    /// AIMD congestion-response summary (draft-ietf-bpm-stamp-cos-ecn-00
    /// §3.4), present only when the controller was active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion: Option<CongestionSummary>,
}

impl StatsSnapshot {
    pub fn with_measurements(mut self, summary: MeasurementSummary) -> Self {
        self.measurements = Some(summary);
        self
    }
    #[must_use]
    pub fn with_ber(mut self, summary: Option<crate::ber::BerSummary>) -> Self {
        self.ber = summary;
        self
    }

    /// Attaches one-way-delay statistics from `owd` to this snapshot. A no-op
    /// (leaves `owd` as `None`) when the collector has no samples.
    #[must_use]
    pub fn with_owd(mut self, owd: &OwdCollector) -> Self {
        self.owd = owd.summary();
        self
    }

    /// Attaches the Access Report TLV delivery outcome (RFC 8972 §4.6) to
    /// this snapshot. Pass `None` when `--access-report` was not set.
    #[must_use]
    pub fn with_access_report(mut self, summary: Option<AccessReportSummary>) -> Self {
        self.access_report = summary;
        self
    }

    /// Attaches the AIMD congestion-response summary
    /// (draft-ietf-bpm-stamp-cos-ecn-00 §3.4) to this snapshot. Pass
    /// `None` when the controller was never active this run.
    #[must_use]
    pub fn with_congestion(mut self, summary: Option<CongestionSummary>) -> Self {
        self.congestion = summary;
        self
    }

    pub fn with_target(mut self, target: Option<String>) -> Self {
        self.target = target;
        self
    }

    /// Renders one sender report to a caller-owned writer.
    pub fn write_report(
        &self,
        out: &mut impl Write,
        format: OutputFormat,
        interim: bool,
        header: bool,
    ) -> io::Result<()> {
        match format {
            OutputFormat::Text => self.write_text(out, if interim { "[INTERIM] " } else { "" }),
            OutputFormat::Json => self.write_json(out, interim),
            OutputFormat::Csv => self.write_csv(out, header),
        }
    }

    fn write_text(&self, out: &mut impl Write, prefix: &str) -> io::Result<()> {
        writeln!(out, "\n{}--- STAMP Statistics ---", prefix)?;
        if let Some(target) = &self.target {
            writeln!(out, "{prefix}Target: {target}")?;
        }
        writeln!(out, "{}Packets sent: {}", prefix, self.packets_sent)?;
        writeln!(out, "{}Packets received: {}", prefix, self.packets_received)?;
        writeln!(
            out,
            "{}Packets lost: {} ({:.1}%)",
            prefix, self.packets_lost, self.loss_percent
        )?;
        writeln!(
            out,
            "{}Quantiles: exact through {} samples per series; otherwise <{:.5}% magnitude error",
            prefix,
            self.quantile_precision.exact_sample_limit,
            self.quantile_precision.relative_error_bound * 100.0,
        )?;
        if let Some(m) = &self.measurements {
            if let Some(imix) = &m.imix {
                let unit = match imix.requested_unit {
                    ImixUnit::UdpPayload => "UDP payload",
                    ImixUnit::EthernetFrame => "Ethernet frame",
                };
                writeln!(out, "{prefix}IMIX  MTU refusals={}  send failures={}  requests with unknown size={}",
                    imix.mtu_refusals, imix.send_failures, imix.unresolved_requests)?;
                for (bytes, attempts) in &imix.requested {
                    writeln!(
                        out,
                        "{prefix}  Requested {unit} {bytes} bytes  attempts={attempts}"
                    )?;
                }
                for (bytes, row) in &imix.payloads {
                    writeln!(out, "{prefix}  UDP payload {bytes} bytes  sent={}  received={}  lost={}  pending={}",
                        row.sent, row.received, row.lost, row.pending)?;
                }
            }
            if let Some(c) = &m.ipv6_ext_control {
                writeln!(out, "{prefix}IPv6 extension header control flags for {} replies, {} clear, {} cannot add, {} unrecognized, {} missing, {} unusable",
                    c.replies, c.clear, c.cannot_add, c.unrecognized, c.missing, c.unusable)?;
            }
            if let Some(h) = &m.reply_ipv6_headers {
                writeln!(out, "{prefix}IPv6 replies with visible headers {}, empty {}, unavailable {}. Hop-by-Hop {}, Destination Options {}, Routing {}",
                    h.with_headers, h.empty, h.unavailable, h.hop_by_hop, h.destination_options, h.routing)?;
                if let Some(last) = &h.last {
                    for header in last {
                        write!(
                            out,
                            "{prefix}Latest IPv6 reply header kind={} length={} next={}",
                            header.kind, header.length, header.next_header
                        )?;
                        if let Some(kind) = header.routing_type {
                            writeln!(out, " routing_type={kind}")?;
                        } else {
                            writeln!(out, " options={:?}", header.option_types)?;
                        }
                    }
                }
            }
            if let Some(e) = &m.ecn {
                if e.cos_profile == crate::cos_policy::CosProfile::Rfc8972 {
                    writeln!(out, "{prefix}RFC 8972 CoS reserves EC1/RPE. Reverse ECN comparisons are unavailable.")?;
                }
                writeln!(
                    out,
                    "{prefix}DSCP requested {}, configured egress {} (local readback)",
                    e.requested_dscp,
                    e.configured_egress_dscp
                        .map_or_else(|| "unknown".into(), |v| v.to_string())
                )?;
                writeln!(out, "{prefix}ECN observations: {} replies, {} usable CoS, {} unavailable; requested {}, configured egress {} (socket setting)",
                    e.replies, e.usable_cos, e.unavailable_cos, e.requested_ecn,
                    e.configured_egress_ecn.map_or_else(|| "unknown".into(), |v| v.to_string()))?;
                writeln!(out, "{prefix}ECN codepoint counts [Not-ECT, ECT(1), ECT(0), CE]: EC2 {:?}, echoed EC1 {:?}, reply IP {:?} ({} unavailable)",
                    e.received_ec2, e.echoed_ec1, e.reply_ip_ecn, e.unavailable_reply_ip_ecn)?;
                writeln!(out, "{prefix}ECN reflector reports: RPE [legacy/unknown, marking unavailable, Not-ECT fallback, applied] {:?}, RPD [00, 01, 10, 11] {:?}, C {}; reverse comparable {}, unknown {}",
                    e.rpe, e.rpd, e.conformant_reflected, e.reverse_comparable, e.reverse_unknown)?;
                if let Some(f) = &e.ect1_feedback {
                    writeln!(out, "{prefix}ECT(1) forward feedback per probe (timeout {} s): {} unchanged, {} CE, {} bleached, {} ECT(0), {} unavailable, {} missing",
                        f.timeout_secs, f.unchanged, f.ce_marked, f.bleaching, f.remarked, f.unavailable, f.missing)?;
                }
                for (direction, d) in [("forward", &e.forward), ("reverse", &e.reverse)] {
                    writeln!(out, "{prefix}ECN {direction}: {} comparable, {} unknown; {} unchanged, {} bleaching, {} ECT-to-CE, {} other remarking; {} observed CE (endpoint comparisons)",
                        d.comparable, d.unknown, d.unchanged, d.bleaching, d.ce_marked, d.remarked, d.ce_observed)?;
                    if d.unknown != 0 {
                        let r = &d.unknown_reasons;
                        writeln!(out, "{prefix}ECN {direction} unknown reasons: CoS unavailable {}, local marking unavailable {}, C {}, EC1 mismatch {}, legacy/unconfirmed {}, reflector marking unavailable {}, reflector unable {}, IP metadata unavailable {}",
                            r.cos_unavailable, r.local_marking_unavailable, r.conformant_reflected, r.request_mismatch,
                            r.legacy_or_unconfirmed, r.reflector_marking_unavailable, r.reflector_unable, r.reply_ip_unavailable)?;
                    }
                }
            }
            if m.pending_limit != 0 || m.pending_evictions != 0 {
                writeln!(out, "{prefix}Pending probes: {} retained, limit {}, peak {}; {} retired as lost (not timed expiry)",
                    m.pending_probes, m.pending_limit, m.pending_high_watermark, m.pending_evictions)?;
            }
            writeln!(out,"{prefix}Replies: {} unique, {} additional, {} late, {} duplicates, {} reordered, {} unknown, {} mismatched echoes",
                m.unique_replies, m.additional_replies, m.late_replies, m.duplicate_replies, m.reordered_replies, m.unknown_replies, m.mismatched_replies)?;
            writeln!(out,"{prefix}Requested replies unobserved: {} (includes policy caps); history evictions: {} probes, {} replies",
                m.unobserved_requested_replies, m.probes_evicted, m.replies_evicted)?;
            writeln!(
                out,
                "{prefix}Reply RTT: {} samples, avg {}",
                m.reply_rtt.samples,
                fmt_ms_text(m.reply_rtt.avg_ms)
            )?;
            writeln!(out,"{prefix}Direct Measurement window: forward missing {}, reverse missing {}; unavailable {}, discontinuities {}",
                m.direct_measurement.forward_missing.map_or_else(|| "unavailable".into(), |n| n.to_string()), m.direct_measurement.reverse_missing.map_or_else(|| "unavailable".into(), |n| n.to_string()), m.direct_measurement.unavailable, m.direct_measurement.discontinuities)?;
            writeln!(out,"{prefix}Follow-Up: {} matched, {} repeated, {} unmatched, {} ambiguous, {} unavailable; reverse delay avg {}",
                m.follow_up.matched, m.follow_up.repeated, m.follow_up.unmatched, m.follow_up.ambiguous, m.follow_up.unavailable, fmt_ms_text(m.follow_up.reverse_delay.avg_ms))?;
        }
        if let Some(v) = self.min_rtt_ms {
            writeln!(out, "{}Min RTT: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.max_rtt_ms {
            writeln!(out, "{}Max RTT: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.avg_rtt_ms {
            writeln!(out, "{}Avg RTT: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.median_rtt_ms {
            writeln!(out, "{}Median RTT: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.p95_rtt_ms {
            writeln!(out, "{}P95 RTT: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.p99_rtt_ms {
            writeln!(out, "{}P99 RTT: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.jitter_ms {
            writeln!(out, "{}Jitter: {:.3} ms", prefix, v)?;
        }
        if let Some(v) = self.std_dev_ms {
            writeln!(out, "{}Std Dev: {:.3} ms", prefix, v)?;
        }
        if let Some(owd) = &self.owd {
            writeln!(out,"{prefix}OWD clock declarations: {} both synchronized, {} unsynchronized, {} invalid, {} unknown; max advertised combined error {} ms (not verified accuracy)",
                owd.clock_quality.both_synchronized, owd.clock_quality.unsynchronized,
                owd.clock_quality.invalid_estimate, owd.clock_quality.unknown,
                fmt_opt(owd.clock_quality.max_combined_error_ms))?;
            writeln!(
                out,
                "{}One-way delay (assumes synchronized clocks, n={}):",
                prefix, owd.samples
            )?;
            writeln!(
                out,
                "{}  Forward (sender→reflector): min {:.3} / avg {:.3} / med {:.3} / max {:.3} ms",
                prefix,
                owd.forward_min_ms,
                owd.forward_avg_ms,
                owd.forward_median_ms,
                owd.forward_max_ms
            )?;
            writeln!(
                out,
                "{}  Reverse (reflector→sender): min {:.3} / avg {:.3} / med {:.3} / max {:.3} ms",
                prefix,
                owd.reverse_min_ms,
                owd.reverse_avg_ms,
                owd.reverse_median_ms,
                owd.reverse_max_ms
            )?;
        }
        if let Some(ber) = &self.ber {
            writeln!(
                out,
                "{prefix}BER: interval={}ms padding={} bytes disabled_by_peer={} \
                 measurement_point={} replies_received={}",
                ber.interval_ms,
                ber.padding_bytes,
                ber.disabled_by_peer,
                ber.measurement_point,
                ber.replies_received
            )?;
            if ber.intervals_omitted != 0 || ber.alarms_omitted != 0 {
                writeln!(
                    out,
                    "{prefix}  Older BER history omitted: intervals={} alarms={}",
                    ber.intervals_omitted, ber.alarms_omitted
                )?;
            }
            write_ber_direction(out, prefix, "Forward", &ber.forward)?;
            write_ber_direction(out, prefix, "Reverse", &ber.reverse)?;
            for interval in &ber.intervals {
                writeln!(
                    out,
                    "{prefix}  BER interval: {}",
                    serde_json::to_string(interval).unwrap_or_default()
                )?;
            }
            for alarm in &ber.alarms {
                writeln!(
                    out,
                    "{prefix}  BER alarm: {}",
                    serde_json::to_string(alarm).unwrap_or_default()
                )?;
            }
        }
        if let Some(ar) = &self.access_report {
            writeln!(
                out,
                "{}Access Report (RFC 8972 §4.6): {} (retransmissions={})",
                prefix, ar.outcome, ar.retransmissions
            )?;
        }
        if let Some(c) = &self.congestion {
            writeln!(
                out,
                "{}Congestion response (draft-ietf-bpm-stamp-cos-ecn-00 §3.4): \
                 ce_replies={} backoffs_applied={} interval={:.1}ms \
                 (base={:.1}ms, peak={:.1}ms)",
                prefix,
                c.ce_replies,
                c.backoffs_applied,
                c.current_interval_ms,
                c.base_interval_ms,
                c.max_interval_reached_ms
            )?;
        }
        Ok(())
    }

    fn write_json(&self, out: &mut impl Write, interim: bool) -> io::Result<()> {
        #[derive(serde::Serialize)]
        struct JsonOutput<'a> {
            #[serde(rename = "type")]
            report_type: &'a str,
            #[serde(flatten)]
            stats: &'a StatsSnapshot,
        }
        let output = JsonOutput {
            report_type: if interim { "interim" } else { "summary" },
            stats: self,
        };
        serde_json::to_writer(&mut *out, &output)
            .map_err(|e| io::Error::new(e.io_error_kind().unwrap_or(io::ErrorKind::Other), e))?;
        writeln!(out)?;
        Ok(())
    }

    fn write_csv(&self, out: &mut impl Write, header: bool) -> io::Result<()> {
        // Optional header + data row. OWD, Access Report, and Congestion columns
        // are always present but left empty when no samples were
        // collected / the feature was not enabled.
        // The target column appears only when one sender runs several.
        let target = self.target.as_deref().map(|t| format!("{t},"));
        if header {
            writeln!(out,
                "{}packets_sent,packets_received,packets_lost,loss_percent,\
             min_rtt_ms,max_rtt_ms,avg_rtt_ms,median_rtt_ms,\
             p95_rtt_ms,p99_rtt_ms,jitter_ms,std_dev_ms,\
             owd_fwd_min_ms,owd_fwd_avg_ms,owd_fwd_max_ms,\
             owd_rev_min_ms,owd_rev_avg_ms,owd_rev_max_ms,\
             access_report_outcome,access_report_retransmissions,\
             congestion_ce_replies,congestion_backoffs_applied,\
             congestion_current_interval_ms,congestion_max_interval_reached_ms,quantile_exact_sample_limit,quantile_relative_error_bound,ber,measurements,owd_clock_quality",
                if target.is_some() { "target," } else { "" }
            )?;
        }
        writeln!(out,
            "{}{},{},{},{:.2},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            target.unwrap_or_default(),
            self.packets_sent,
            self.packets_received,
            self.packets_lost,
            self.loss_percent,
            fmt_opt(self.min_rtt_ms),
            fmt_opt(self.max_rtt_ms),
            fmt_opt(self.avg_rtt_ms),
            fmt_opt(self.median_rtt_ms),
            fmt_opt(self.p95_rtt_ms),
            fmt_opt(self.p99_rtt_ms),
            fmt_opt(self.jitter_ms),
            fmt_opt(self.std_dev_ms),
            fmt_opt(self.owd.as_ref().map(|o| o.forward_min_ms)),
            fmt_opt(self.owd.as_ref().map(|o| o.forward_avg_ms)),
            fmt_opt(self.owd.as_ref().map(|o| o.forward_max_ms)),
            fmt_opt(self.owd.as_ref().map(|o| o.reverse_min_ms)),
            fmt_opt(self.owd.as_ref().map(|o| o.reverse_avg_ms)),
            fmt_opt(self.owd.as_ref().map(|o| o.reverse_max_ms)),
            self.access_report.map_or("", |ar| ar.outcome.as_str()),
            self.access_report
                .map_or_else(String::new, |ar| ar.retransmissions.to_string()),
            self.congestion
                .map_or_else(String::new, |c| c.ce_replies.to_string()),
            self.congestion
                .map_or_else(String::new, |c| c.backoffs_applied.to_string()),
            fmt_opt(self.congestion.map(|c| c.current_interval_ms)),
            fmt_opt(self.congestion.map(|c| c.max_interval_reached_ms)),
            self.quantile_precision.exact_sample_limit,
            self.quantile_precision.relative_error_bound,
            self.ber.as_ref().map_or_else(String::new, |ber| format!(
                "\"{}\"",
                serde_json::to_string(ber)
                    .unwrap_or_default()
                    .replace('"', "\"\"")
            )),
            self.measurements.as_ref().map_or_else(String::new, |m| format!("\"{}\"", serde_json::to_string(m).unwrap_or_default().replace('"', "\"\""))),
            self.owd.as_ref().map_or_else(String::new, |o| format!("\"{}\"", serde_json::to_string(&o.clock_quality).unwrap_or_default().replace('"', "\"\""))),
        )?;
        Ok(())
    }
}

fn write_ber_direction(
    out: &mut impl Write,
    prefix: &str,
    name: &str,
    stats: &crate::ber::DirectionSummary,
) -> io::Result<()> {
    let ratio = |value: Option<f64>| value.map_or_else(|| "n/a".into(), |v| format!("{v:.6e}"));
    writeln!(
        out,
        "{prefix}  {name}: packets={} valid_samples={} excluded_samples={} \
         errored={} bits={} errors={} BER={} packet_error_ratio={} \
         burst max={} avg={} samples={}",
        stats.packets_received,
        stats.valid_samples,
        stats.excluded_samples,
        stats.packets_with_errors,
        stats.padding_bits,
        stats.bit_errors,
        ratio(stats.bit_error_ratio),
        ratio(stats.packet_error_ratio),
        stats
            .max_burst_bits
            .map_or_else(|| "n/a".into(), |v| v.to_string()),
        fmt_opt(stats.average_max_burst_bits),
        stats.burst_samples
    )
}

fn fmt_opt(v: Option<f64>) -> String {
    v.map_or_else(String::new, |x| format!("{:.3}", x))
}

/// Text-report form of an optional millisecond value.
fn fmt_ms_text(v: Option<f64>) -> String {
    v.map_or_else(|| "n/a".to_string(), |x| format!("{x:.3} ms"))
}

/// Per-client session statistics for reflector reporting.
#[derive(serde::Serialize)]
pub struct ClientSessionStats {
    pub client: String,
    pub local: String,
    pub ssid: u16,
    pub sender_micro_session_id: Option<u16>,
    pub packets_received: u32,
    pub packets_transmitted: u32,
}

/// Serializable reflector statistics summary.
#[derive(serde::Serialize)]
pub struct ReflectorStats {
    pub total_packets_received: u64,
    pub total_packets_reflected: u64,
    pub total_packets_dropped: u64,
    pub reply_queue_rejected: u64,
    pub queued_replies_cancelled: u64,
    pub active_sessions: usize,
    pub uptime_seconds: f64,
    pub sessions: Vec<ClientSessionStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ber: Option<crate::ber::ReflectorBerSummary>,
}

impl ReflectorStats {
    /// Renders a reflector summary to a caller-owned writer.
    pub fn write_report(&self, out: &mut impl Write, format: OutputFormat) -> io::Result<()> {
        match format {
            OutputFormat::Text => self.write_text(out),
            OutputFormat::Json => self.write_json(out),
            OutputFormat::Csv => self.write_csv(out),
        }
    }

    fn write_text(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "\n--- STAMP Reflector Statistics ---")?;
        writeln!(out, "Uptime: {:.1} seconds", self.uptime_seconds)?;
        writeln!(
            out,
            "Total packets received: {}",
            self.total_packets_received
        )?;
        writeln!(
            out,
            "Total packets reflected: {}",
            self.total_packets_reflected
        )?;
        writeln!(out, "Total packets dropped: {}", self.total_packets_dropped)?;
        writeln!(out, "Reply queue rejections: {}", self.reply_queue_rejected)?;
        writeln!(
            out,
            "Queued replies cancelled: {}",
            self.queued_replies_cancelled
        )?;
        writeln!(out, "Active sessions: {}", self.active_sessions)?;
        if let Some(ber) = &self.ber {
            writeln!(
                out,
                "BER: measurement_point={} interval={}ms expect_ber={} requests_received={} intervals_omitted={}",
                ber.measurement_point, ber.interval_ms, ber.expect_ber, ber.requests_received, ber.intervals_omitted
            )?;
            write_ber_direction(out, "", "Forward", &ber.forward)?;
            for interval in &ber.intervals {
                write!(out, "  BER interval: ")?;
                serde_json::to_writer(&mut *out, interval)?;
                writeln!(out)?;
            }
        }
        if !self.sessions.is_empty() {
            writeln!(out, "Sessions:")?;
            for s in &self.sessions {
                writeln!(
                    out,
                    "  {} -> {} SSID={} micro={:?} - rx: {}, tx: {}",
                    s.client,
                    s.local,
                    s.ssid,
                    s.sender_micro_session_id,
                    s.packets_received,
                    s.packets_transmitted
                )?;
            }
        }
        Ok(())
    }

    fn write_json(&self, out: &mut impl Write) -> io::Result<()> {
        serde_json::to_writer(&mut *out, self)
            .map_err(|e| io::Error::new(e.io_error_kind().unwrap_or(io::ErrorKind::Other), e))?;
        writeln!(out)?;
        Ok(())
    }

    fn write_csv(&self, out: &mut impl Write) -> io::Result<()> {
        let suffix = if self.ber.is_some() { ",ber" } else { "" };
        writeln!(out,"total_received,total_reflected,total_dropped,active_sessions,uptime_seconds,reply_queue_rejected,queued_replies_cancelled{suffix}")?;
        write!(
            out,
            "{},{},{},{},{:.1},{},{}",
            self.total_packets_received,
            self.total_packets_reflected,
            self.total_packets_dropped,
            self.active_sessions,
            self.uptime_seconds,
            self.reply_queue_rejected,
            self.queued_replies_cancelled,
        )?;
        if let Some(ber) = &self.ber {
            write!(
                out,
                ",\"{}\"",
                serde_json::to_string(ber)?.replace('"', "\"\"")
            )?;
        }
        writeln!(out)
    }
}

/// Builds a ReflectorStats from counters and session manager state.
pub(crate) fn build_reflector_stats(
    packets_received: u64,
    packets_reflected: u64,
    packets_dropped: u64,
    session_summaries: Vec<(crate::session::SessionKey, u32, u32)>,
    active_sessions: usize,
    uptime_seconds: f64,
) -> ReflectorStats {
    let sessions = session_summaries
        .into_iter()
        .map(|(addr, rx, tx)| ClientSessionStats {
            client: addr.client.to_string(),
            local: addr.local.to_string(),
            ssid: addr.ssid,
            sender_micro_session_id: addr.sender_micro_session_id,
            packets_received: rx,
            packets_transmitted: tx,
        })
        .collect();
    ReflectorStats {
        total_packets_received: packets_received,
        total_packets_reflected: packets_reflected,
        total_packets_dropped: packets_dropped,
        reply_queue_rejected: 0,
        queued_replies_cancelled: 0,
        active_sessions,
        uptime_seconds,
        sessions,
        ber: None,
    }
}

#[cfg(test)]
mod tests;
