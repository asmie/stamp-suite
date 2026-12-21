//! Destination policy retained across reply routing and marking retries.
use crate::{
    cos_policy::{CosProfile, DscpSelection, DscpSet},
    tlv::{TlvFlags, TlvSpan, TlvType, COS_TLV_VALUE_SIZE},
};

use std::{io, net::SocketAddr};

/// Bits controlled by the datagram send itself. On Windows, DSCP is
/// established separately on a destination-specific flow before signing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MarkingSupport {
    TrafficClass,
    EcnOnly,
}

pub(super) trait ReplyMarking {
    fn support(&self) -> MarkingSupport;

    /// A verified DSCP returns true. False leaves system policy in force.
    /// An error means the previous flow could not be safely detached.
    fn prepare_dscp(&mut self, target: SocketAddr, dscp: Option<u8>) -> io::Result<bool>;
}

impl ReplyMarking for MarkingSupport {
    fn support(&self) -> MarkingSupport {
        *self
    }

    fn prepare_dscp(&mut self, _: SocketAddr, _: Option<u8>) -> io::Result<bool> {
        Ok(false)
    }
}

impl<F: FnMut(SocketAddr, Option<u8>) -> io::Result<bool>> ReplyMarking for F {
    fn support(&self) -> MarkingSupport {
        MarkingSupport::EcnOnly
    }

    fn prepare_dscp(&mut self, target: SocketAddr, dscp: Option<u8>) -> io::Result<bool> {
        self(target, dscp)
    }
}

/// Immutable CoS policy snapshot for this request's two possible destinations.
#[derive(Debug)]
pub struct CosReplyPolicy {
    profile: CosProfile,
    requested: u8,
    ecn: u8,
    ecn_permitted: bool,
    primary: DscpSet,
    source: DscpSet,
}

impl CosReplyPolicy {
    pub(super) fn new(
        profile: CosProfile,
        requested: u8,
        primary: DscpSet,
        source: DscpSet,
        ecn: u8,
        ecn_permitted: bool,
    ) -> Self {
        Self {
            profile,
            requested,
            ecn,
            ecn_permitted,
            primary,
            source,
        }
    }

    /// RFC 8972 requires a known reply DSCP even with no admission restrictions.
    fn allows_system_dscp(&self, to_source: bool) -> bool {
        self.profile == CosProfile::Draft && self.allowed(to_source) == DscpSet::all()
    }

    fn allowed(&self, to_source: bool) -> DscpSet {
        if to_source {
            self.source
        } else {
            self.primary
        }
    }

    pub(super) fn prepare(
        &self,
        backend: &mut impl ReplyMarking,
        target: SocketAddr,
        to_source: bool,
        received: u8,
        marking_failed: bool,
        apply_tos: bool,
    ) -> Result<DscpSelection, &'static str> {
        if backend.support() == MarkingSupport::TrafficClass {
            if !apply_tos && !self.allows_system_dscp(to_source) {
                return Err("cos_policy");
            }
            return Ok(self.select(to_source, received, marking_failed));
        }

        // A Winsock ECN retry is independent of the qWAVE DSCP decision.
        // Reconfirm the flow even when sending without an ECN control message.
        let mut verify = |value| {
            backend.prepare_dscp(target, Some(value)).map_err(|error| {
                log::debug!("Cannot detach reply flow for {target}: {error}");
                "send_failed"
            })
        };
        let primary = self.select(to_source, received, false);
        if verify(primary.value)? {
            return Ok(primary);
        }
        let fallback = self.select(to_source, received, true);
        if fallback.value != primary.value && verify(fallback.value)? {
            return Ok(fallback);
        }
        if !self.allows_system_dscp(to_source) {
            return Err("cos_policy");
        }
        // Only unrestricted draft replies may report an unknown DSCP.
        Ok(DscpSelection {
            value: 0,
            rejected: true,
            third_value: false,
        })
    }

    pub(super) fn select(
        &self,
        to_source: bool,
        received: u8,
        marking_failed: bool,
    ) -> DscpSelection {
        let allowed = self.allowed(to_source);
        if self.profile == CosProfile::Rfc8972 {
            // RFC 8972 §4.4 checks only DSCP1. RP=1 authorizes an exact
            // copy of the ingress DSCP, including after a marking failure.
            let rejected = marking_failed || !allowed.contains(self.requested);
            return DscpSelection {
                value: if rejected { received } else { self.requested },
                rejected,
                third_value: false,
            };
        }
        // Prefer the received marking on a capability retry only if admitted.
        // Otherwise retain an admitted DSCP1, or the policy's third value.
        let requested = if marking_failed && allowed.contains(received) {
            None
        } else {
            Some(self.requested)
        };
        allowed.select(requested, received)
    }

    pub(super) fn ecn(
        &self,
        support: MarkingSupport,
        marking_failed: bool,
        unavailable: bool,
    ) -> (u8, u8) {
        if self.profile == CosProfile::Rfc8972 {
            return (0, 0); // Not-ECT, no EC1 or RPE field.
        }
        // Winsock rejects an application-sent CE. Select Not-ECT before
        // timestamping and signing, without a failed send on each copy.
        let cannot_originate = support == MarkingSupport::EcnOnly && self.ecn == 3;
        if unavailable {
            (0, 1)
        } else if marking_failed || !self.ecn_permitted || cannot_originate {
            (0, 2)
        } else {
            (self.ecn, 3)
        }
    }

    /// Writes RPD, RPE and C for the selected DSCP into every processed CoS
    /// TLV. Incoming-flag normalization cleared any C the peer sent, so C
    /// here means only a local third-value fallback, and a route retry that
    /// selects the requested DSCP again clears it.
    pub(super) fn apply(&self, data: &mut [u8], base: usize, selection: DscpSelection, rpe: u8) {
        let mut pos = base;
        while let Some(tlv) = TlvSpan::at(data, pos) {
            if tlv.flags.malformed {
                break;
            }
            if tlv.tlv_type == TlvType::ClassOfService
                && tlv.len == COS_TLV_VALUE_SIZE
                && tlv.flags.processed()
            {
                let value = tlv.value_start();
                data[value + 1] = (data[value + 1] & 0xfc) | u8::from(selection.rejected);
                data[value + 2] = (data[value + 2] & 0xcf) | (rpe << 4);
                let c = if selection.third_value {
                    TlvFlags::C
                } else {
                    0
                };
                data[tlv.start] = (data[tlv.start] & !TlvFlags::C) | c;
            }
            pos = tlv.end();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dscp_edits_skip_opaque_values_and_set_c_only_for_a_third_value() {
        for opaque in [TlvFlags::U, TlvFlags::I, TlvFlags::M] {
            let mut data = vec![opaque, 4, 0, 4, 184, 0xac, 0xb0, 0];
            data.extend([0, 4, 0, 4, 184, 0xac, 0xb0, 0]);
            data.extend([0, 4, 0, 4, 184, 0xac, 0xb0, 0]);
            let original = data.clone();
            let policy = CosReplyPolicy::new(
                CosProfile::Draft,
                46,
                DscpSet::all(),
                DscpSet::all(),
                2,
                true,
            );
            let third = DscpSet::parse("34").unwrap().select(Some(46), 10);
            policy.apply(&mut data, 0, third, 2);
            assert_eq!(&data[..8], &original[..8], "opaque TLV changed");
            if opaque == TlvFlags::M {
                // Processing stops at a malformed TLV.
                assert_eq!(data, original);
                continue;
            }
            for start in [8, 16] {
                assert_eq!(data[start], TlvFlags::C);
                assert_eq!(data[start + 5], 0xad, "RPD=01");
                assert_eq!(data[start + 6], 0xa0, "RPE=10");
            }
            let requested = DscpSet::all().select(Some(46), 10);
            policy.apply(&mut data, 0, requested, 3);
            assert_eq!(data[8], 0, "a route retry clears the local C");
            assert_eq!(data[16], 0);
        }
    }
}
