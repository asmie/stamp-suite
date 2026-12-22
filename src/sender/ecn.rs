//! Bounded ECN observations from admitted, distinct reply copies.

use super::telemetry::CosObservation;
use crate::cos_policy::CosProfile;

/// ECN observations; array indexes are the two-bit wire codepoints.
/// Raw histograms remain separate from the paired directional diagnostics.
#[derive(Clone, Debug, serde::Serialize)]
pub struct EcnSummary {
    pub cos_profile: CosProfile,
    pub requested_dscp: u8,
    /// DSCP confirmed by local socket or QoS flow readback at setup.
    pub configured_egress_dscp: Option<u8>,
    pub requested_ecn: u8,
    /// Socket marking accepted by the OS, not proof of actual wire marking.
    pub configured_egress_ecn: Option<u8>,
    pub replies: u64,
    pub usable_cos: u64,
    pub unavailable_cos: u64,
    pub received_ec2: [u64; 4],
    pub echoed_ec1: [u64; 4],
    pub rpe: [u64; 4],
    pub rpd: [u64; 4],
    pub conformant_reflected: u64,
    pub reply_ip_ecn: [u64; 4],
    pub unavailable_reply_ip_ecn: u64,
    /// Both integrity-usable CoS and IP metadata exist, EC1 matches the request,
    /// RPE=11 and C=0. This is eligibility, not a claim of an unchanged path.
    pub reverse_comparable: u64,
    pub reverse_unknown: u64,
    /// Local socket marking compared with validated reflector ingress EC2.
    pub forward: EcnDirectionSummary,
    /// Validated, applied EC1 compared with this reply's own IP ECN.
    pub reverse: EcnDirectionSummary,
    /// Forward feedback per sent probe, independent of reflected copy count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ect1_feedback: Option<Ect1FeedbackSummary>,
}

/// Forward ECT(1) observations from the first admitted reply only.
/// The six outcome counters partition packets_sent at each snapshot.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Ect1FeedbackSummary {
    /// A zero timeout leaves the observation window unbounded.
    pub timeout_secs: u8,
    pub unchanged: u64,
    pub ce_marked: u64,
    pub bleaching: u64,
    /// ECT(1) changed to ECT(0).
    pub remarked: u64,
    /// First reply lacked a confirmed local ECT(1) baseline or usable EC2.
    pub unavailable: u64,
    /// No qualifying first reply yet, including probes sent without a reply request.
    pub missing: u64,
}

impl Ect1FeedbackSummary {
    pub(super) fn record(
        &mut self,
        rtt: std::time::Duration,
        local: Option<u8>,
        cos: Option<CosObservation>,
    ) {
        // A receive can win the timer race. Check the original arrival
        // even when the expired probe is still in the pending table.
        if self.timeout_secs != 0 && rtt.as_secs() >= u64::from(self.timeout_secs) {
            return;
        }
        let count = match (local, cos.map(|c| c.value.ecn2)) {
            (Some(1), Some(1)) => &mut self.unchanged,
            (Some(1), Some(3)) => &mut self.ce_marked,
            (Some(1), Some(0)) => &mut self.bleaching,
            (Some(1), Some(2)) => &mut self.remarked,
            _ => &mut self.unavailable,
        };
        *count += 1;
    }

    pub(super) fn snapshot_missing(&mut self, sent: u64) {
        // Derive coverage from successful sends, including retries, without
        // tracking extra per-probe state or scanning retained history.
        let answered =
            self.unchanged + self.ce_marked + self.bleaching + self.remarked + self.unavailable;
        self.missing = sent - answered;
    }
}

/// Mutually exclusive diagnostic outcomes for one direction. Comparisons
/// describe endpoint evidence and cannot locate or prove a network fault.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct EcnDirectionSummary {
    pub comparable: u64,
    pub unknown: u64,
    pub unchanged: u64,
    /// Nonzero ECN changed to Not-ECT, including CE erasure to Not-ECT.
    pub bleaching: u64,
    /// ECT(1) or ECT(0) changed to CE. A request already using CE is excluded.
    pub ce_marked: u64,
    /// All remaining unequal pairs, including Not-ECT to CE and ECT swaps.
    pub remarked: u64,
    /// Comparable observations ending in CE; overlaps outcome categories.
    pub ce_observed: u64,
    /// Rows are baseline codepoints, columns are observed codepoints (0..3).
    pub transitions: [[u64; 4]; 4],
    pub unknown_reasons: EcnUnknownSummary,
}

/// One primary reason per unknown comparison, in the documented priority order.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct EcnUnknownSummary {
    pub cos_unavailable: u64,
    pub local_marking_unavailable: u64,
    pub conformant_reflected: u64,
    pub request_mismatch: u64,
    pub legacy_or_unconfirmed: u64,
    /// RPE=1: the reflector could apply neither EC1 nor Not-ECT (draft-ietf-bpm-stamp-cos-ecn-00).
    pub reflector_marking_unavailable: u64,
    /// RPE=2 cannot distinguish policy refusal from platform limitations.
    pub reflector_unable: u64,
    pub reply_ip_unavailable: u64,
}

enum UnknownReason {
    CosUnavailable,
    LocalMarkingUnavailable,
    ConformantReflected,
    RequestMismatch,
    LegacyOrUnconfirmed,
    ReflectorMarkingUnavailable,
    ReflectorUnable,
    ReplyIpUnavailable,
}

impl EcnDirectionSummary {
    fn record(&mut self, pair: Result<(u8, u8), UnknownReason>) {
        let (baseline, observed) = match pair {
            Ok(pair) => pair,
            Err(reason) => {
                self.unknown += 1;
                let reasons = &mut self.unknown_reasons;
                let count = match reason {
                    UnknownReason::CosUnavailable => &mut reasons.cos_unavailable,
                    UnknownReason::LocalMarkingUnavailable => {
                        &mut reasons.local_marking_unavailable
                    }
                    UnknownReason::ConformantReflected => &mut reasons.conformant_reflected,
                    UnknownReason::RequestMismatch => &mut reasons.request_mismatch,
                    UnknownReason::LegacyOrUnconfirmed => &mut reasons.legacy_or_unconfirmed,
                    UnknownReason::ReflectorMarkingUnavailable => {
                        &mut reasons.reflector_marking_unavailable
                    }
                    UnknownReason::ReflectorUnable => &mut reasons.reflector_unable,
                    UnknownReason::ReplyIpUnavailable => &mut reasons.reply_ip_unavailable,
                };
                *count += 1;
                return;
            }
        };
        self.comparable += 1;
        self.transitions[usize::from(baseline)][usize::from(observed)] += 1;
        self.ce_observed += u64::from(observed == 3);
        if baseline == observed {
            self.unchanged += 1;
        } else if observed == 0 {
            self.bleaching += 1;
        } else if matches!(baseline, 1 | 2) && observed == 3 {
            self.ce_marked += 1;
        } else {
            self.remarked += 1;
        }
    }
}

impl EcnSummary {
    pub(crate) fn new(requested_ecn: u8, configured_egress_ecn: Option<u8>) -> Self {
        Self {
            cos_profile: CosProfile::default(),
            requested_dscp: 0,
            configured_egress_dscp: None,
            requested_ecn,
            configured_egress_ecn,
            replies: 0,
            usable_cos: 0,
            unavailable_cos: 0,
            received_ec2: [0; 4],
            echoed_ec1: [0; 4],
            rpe: [0; 4],
            rpd: [0; 4],
            conformant_reflected: 0,
            reply_ip_ecn: [0; 4],
            unavailable_reply_ip_ecn: 0,
            reverse_comparable: 0,
            reverse_unknown: 0,
            forward: EcnDirectionSummary::default(),
            reverse: EcnDirectionSummary::default(),
            ect1_feedback: None,
        }
    }

    pub(super) fn record(&mut self, cos: Option<CosObservation>, reply_ecn: Option<u8>) {
        self.replies += 1;
        let reply_ecn = reply_ecn.filter(|&v| v < 4);
        if let Some(ecn) = reply_ecn {
            self.reply_ip_ecn[usize::from(ecn)] += 1;
        } else {
            self.unavailable_reply_ip_ecn += 1;
        }
        let mut forward = Err(UnknownReason::CosUnavailable);
        let mut reverse = Err(UnknownReason::CosUnavailable);
        if let Some(observation) = cos {
            let cos = observation.value;
            self.usable_cos += 1;
            self.received_ec2[usize::from(cos.ecn2)] += 1;
            if self.cos_profile == CosProfile::Draft {
                self.echoed_ec1[usize::from(cos.ecn1)] += 1;
                self.rpe[usize::from(cos.rpe)] += 1;
            }
            self.rpd[usize::from(cos.rpd)] += 1;
            self.conformant_reflected += u64::from(observation.conformant_reflected);
            // C/RPE describe reverse marking, not the reflector's ingress EC2.
            forward = self
                .configured_egress_ecn
                .filter(|&v| v < 4)
                .map(|baseline| (baseline, cos.ecn2))
                .ok_or(UnknownReason::LocalMarkingUnavailable);
            // RFC 8972 reserves all sixteen bits, even when a draft peer
            // populated them with an apparently usable reverse baseline.
            reverse = if self.cos_profile == CosProfile::Rfc8972 {
                Err(UnknownReason::LegacyOrUnconfirmed)
            } else if observation.conformant_reflected {
                Err(UnknownReason::ConformantReflected)
            } else {
                match cos.rpe {
                    0 => Err(UnknownReason::LegacyOrUnconfirmed),
                    1 => Err(UnknownReason::ReflectorMarkingUnavailable),
                    2 => Err(UnknownReason::ReflectorUnable),
                    _ if cos.ecn1 != self.requested_ecn => Err(UnknownReason::RequestMismatch),
                    _ => reply_ecn
                        .map(|observed| (cos.ecn1, observed))
                        .ok_or(UnknownReason::ReplyIpUnavailable),
                }
            };
        } else {
            self.unavailable_cos += 1;
        }
        self.forward.record(forward);
        self.reverse.record(reverse);
        self.reverse_comparable = self.reverse.comparable;
        self.reverse_unknown = self.reverse.unknown;
    }
}

#[cfg(test)]
mod tests;
