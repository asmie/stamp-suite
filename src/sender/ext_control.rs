//! Feedback for draft-ietf-ippm-stamp-ext-hdr-26 §5.1. The Type 12 parent
//! reports packet shaping. Only its IPv6 control child reports cannot-add.

use super::TlvTelemetry;
use crate::tlv::{
    TlvFrames, TlvList, TlvType, REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL,
    REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE, REFLECTED_CONTROL_TLV_MIN_VALUE_SIZE,
};

/// Mutually exclusive control outcomes for admitted, distinct reply copies.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Ipv6ExtControlSummary {
    pub replies: u64,
    /// The child C flag was clear. This alone cannot establish header delivery.
    pub clear: u64,
    /// The reflector set C on the IPv6 control child.
    pub cannot_add: u64,
    /// U on the parent or the requested child.
    pub unrecognized: u64,
    /// No control parent or no IPv6 control child.
    pub missing: u64,
    /// Untrusted, malformed or ambiguous feedback.
    pub unusable: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Clear,
    CannotAdd,
    Unrecognized,
    Missing,
    Unusable,
}

impl Ipv6ExtControlSummary {
    pub(super) fn record(&mut self, tlvs: Option<&TlvList>, info: Option<&TlvTelemetry>) {
        self.replies += 1;
        match outcome(tlvs, info) {
            Outcome::Clear => self.clear += 1,
            Outcome::CannotAdd => self.cannot_add += 1,
            Outcome::Unrecognized => self.unrecognized += 1,
            Outcome::Missing => self.missing += 1,
            Outcome::Unusable => self.unusable += 1,
        }
    }
}

fn outcome(tlvs: Option<&TlvList>, info: Option<&TlvTelemetry>) -> Outcome {
    let Some(list) = tlvs.filter(|list| !list.is_empty()) else {
        return Outcome::Missing;
    };
    if !info.is_some_and(|t| t.hmac.permits_measurements() && t.flags.integrity_failed == 0) {
        return Outcome::Unusable;
    }

    // M stops interpretation. Still check uniqueness across the whole list,
    // including U-marked copies. Never allocate a decoded child chain.
    let mut parent = None;
    for raw in list.non_hmac_tlvs() {
        if parent.is_none() && raw.is_malformed() {
            return Outcome::Unusable;
        }
        if raw.tlv_type == TlvType::ReflectedControl && parent.replace(raw).is_some() {
            return Outcome::Unusable;
        }
    }
    let Some(parent) = parent else {
        return Outcome::Missing;
    };
    if parent.is_unrecognized() {
        return Outcome::Unrecognized;
    }
    if parent.value.len() < REFLECTED_CONTROL_TLV_MIN_VALUE_SIZE {
        return Outcome::Unusable;
    }

    let mut control = None;
    for frame in TlvFrames::new(&parent.value, REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE) {
        let Ok(child) = frame else {
            return Outcome::Unusable;
        };
        if child.flags.integrity_failed || child.flags.malformed {
            return Outcome::Unusable;
        }
        if child.tlv_type.to_byte() == REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL
            && (child.len != 0 || control.replace(child.flags).is_some())
        {
            return Outcome::Unusable;
        }
    }
    match control {
        None => Outcome::Missing,
        Some(flags) if flags.unrecognized => Outcome::Unrecognized,
        Some(flags) if flags.conformant_reflected => Outcome::CannotAdd,
        Some(_) => Outcome::Clear,
    }
}

#[cfg(test)]
mod tests {
    use super::{outcome, Outcome::*};
    use super::{TlvList, TlvTelemetry};
    use crate::{sender::HmacStatus, tlv::TlvFlags};

    fn parent(flags: u8, children: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            flags,
            12,
            0,
            (8 + children.len()) as u8,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
        ];
        bytes.extend_from_slice(children);
        bytes
    }

    fn feedback(bytes: &[u8], hmac: HmacStatus) -> super::Outcome {
        let (mut list, _) = TlvList::parse_lenient(bytes);
        list.validate_known_tlv_lengths();
        let mut info = TlvTelemetry {
            hmac,
            ..Default::default()
        };
        info.flags.integrity_failed = list.count_error_flags().2;
        outcome(Some(&list), Some(&info))
    }

    #[test]
    fn ipv6_ext_control_distinguishes_child_flags_from_shaping() {
        for parent_flags in [0, TlvFlags::C] {
            for flags in 0..=u8::MAX {
                let bytes = parent(parent_flags, &[flags, 12, 0, 0]);
                let expected = if flags & 0x60 != 0 {
                    Unusable
                } else if flags & 0x80 != 0 {
                    Unrecognized
                } else if flags & 0x10 != 0 {
                    CannotAdd
                } else {
                    Clear
                };
                assert_eq!(
                    feedback(&bytes, HmacStatus::Verified),
                    expected,
                    "{flags:#04x}"
                );
            }
        }
        let clear = [0, 12, 0, 0];
        for (flags, expected) in [(0x80, Unrecognized), (0x40, Unusable), (0x20, Unusable)] {
            assert_eq!(
                feedback(&parent(flags, &clear), HmacStatus::NotRequested),
                expected
            );
        }
    }

    #[test]
    fn ipv6_ext_control_rejects_ambiguous_malformed_or_untrusted_feedback() {
        let read = |bytes: &[u8]| feedback(bytes, HmacStatus::NotRequested);
        let control = parent(0, &[0x10, 12, 0, 0]);
        assert_eq!(read(&[]), Missing);
        assert_eq!(read(&parent(0, &[0, 0, 0, 0])), Missing);
        assert_eq!(read(&parent(0, &[0x80, 99, 0, 0, 0, 12, 0, 0])), Clear);
        for children in [
            &[0, 12, 0, 1, 0][..],
            &[0, 12, 0, 1],
            &[0, 12, 0, 0, 0],
            &[0, 12, 0, 0, 0x80, 12, 0, 0],
            &[0x40, 99, 0, 0, 0, 12, 0, 0],
        ] {
            assert_eq!(read(&parent(0, children)), Unusable, "{children:?}");
        }
        for other in [parent(0x80, &[0, 12, 0, 0]), vec![0x20, 1, 0, 0]] {
            assert_eq!(read(&[control.as_slice(), &other].concat()), Unusable);
        }
        let malformed = [0, 4, 0, 1, 0];
        assert_eq!(read(&[&malformed[..], &control].concat()), Unusable);
        assert_eq!(read(&[control.as_slice(), &malformed].concat()), CannotAdd);
        for status in [
            HmacStatus::Missing,
            HmacStatus::Failed,
            HmacStatus::Unverified,
        ] {
            assert_eq!(feedback(&control, status), Unusable);
        }
    }
}
