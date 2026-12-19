//! Return Path TLV (Type 10) per RFC 9503 §4.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::tlv::core::{RawTlv, TlvError, TlvType, RETURN_PATH_CONTROL_CODE_SIZE, TLV_HEADER_SIZE};
use crate::tlv::traits::TypedTlv;
use crate::tlv::{TlvFlags, TlvFrames, TlvFramingErrorKind, TlvSpan};

#[derive(Default)]
struct SelectedChildren {
    control: Option<TlvSpan>,
    address: Option<TlvSpan>,
    segments: Option<TlvSpan>,
}

impl SelectedChildren {
    fn selected(&self, offset: usize) -> bool {
        if let Some(control) = self.control {
            control.start == offset
        } else {
            self.address.is_some_and(|span| span.start == offset)
                || self.segments.is_some_and(|span| span.start == offset)
        }
    }
}

#[derive(Default)]
struct Inspection {
    selected: SelectedChildren,
    malformed: Option<usize>,
    integrity_failed: bool,
}

pub(in crate::tlv) enum RequestedSegments<'a> {
    Mpls(&'a [u8]),
    Srv6(&'a [u8]),
}

/// Only validated parameters reach policy. Borrow the segment bytes until
/// redirection is authorized, so denied and ignored paths need no allocation.
pub(in crate::tlv) enum ReturnPathRequest<'a> {
    NoReply,
    SameLink,
    Route {
        address: Option<IpAddr>,
        segments: Option<RequestedSegments<'a>>,
    },
}

impl ReturnPathRequest<'_> {
    pub(in crate::tlv) fn decide(
        self,
        sender_port: u16,
        allow_alternate: bool,
        ingress_ifindex: Option<u32>,
        source: Option<IpAddr>,
        policy: Option<&crate::mpls::MplsPolicy>,
    ) -> ReturnPathAction {
        use ReturnPathAction as Action;
        match self {
            Self::NoReply => Action::SuppressReply,
            Self::SameLink => ingress_ifindex
                .filter(|&index| index != 0)
                .map_or(Action::Normal, Action::SameLink),
            Self::Route { address, segments } => {
                if address.is_some() && !allow_alternate {
                    return Action::Normal;
                }
                let destination = address.map(|ip| SocketAddr::new(ip, sender_port));
                match segments {
                    Some(RequestedSegments::Srv6(bytes)) => Action::Srv6Forward {
                        sids: decode_sids(bytes),
                        destination,
                    },
                    Some(RequestedSegments::Mpls(bytes)) => {
                        let path =
                            policy.and_then(|rules| rules.select(address.or(source)?, bytes));
                        path.map_or(Action::UnsupportedSr, |path| Action::MplsForward {
                            path,
                            destination,
                        })
                    }
                    None => destination.map_or(Action::Normal, Action::AlternateAddress),
                }
            }
        }
    }
}

fn decode_address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).ok()?,
        ))),
        _ => None,
    }
}

fn decode_sids(bytes: &[u8]) -> Vec<Ipv6Addr> {
    bytes
        .chunks_exact(16)
        .map(|sid| {
            let octets: [u8; 16] = sid.try_into().expect("exact 16-byte chunk");
            Ipv6Addr::from(octets)
        })
        .collect()
}

/// Return Path sub-TLV type identifiers per RFC 9503 §4.
///
/// Sub-TLVs use the standard 4-byte STAMP TLV header format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnPathSubType {
    /// Control Code sub-TLV (1).
    ControlCode,
    /// Return Address sub-TLV (2).
    ReturnAddress,
    /// SR-MPLS Label Stack sub-TLV (3).
    SrMplsLabelStack,
    /// SRv6 Segment List sub-TLV (4).
    Srv6SegmentList,
    /// Unknown sub-type.
    Unknown(u8),
}

impl ReturnPathSubType {
    /// Creates a ReturnPathSubType from a byte value.
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::ControlCode,
            2 => Self::ReturnAddress,
            3 => Self::SrMplsLabelStack,
            4 => Self::Srv6SegmentList,
            n => Self::Unknown(n),
        }
    }

    fn valid_length(self, len: usize) -> bool {
        match self {
            Self::ControlCode => len == RETURN_PATH_CONTROL_CODE_SIZE,
            Self::ReturnAddress => matches!(len, 4 | 16),
            Self::SrMplsLabelStack => len != 0 && len.is_multiple_of(4),
            Self::Srv6SegmentList => len != 0 && len.is_multiple_of(16),
            Self::Unknown(_) => true,
        }
    }

    /// Converts the sub-type to a byte value.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        match self {
            Self::ControlCode => 1,
            Self::ReturnAddress => 2,
            Self::SrMplsLabelStack => 3,
            Self::Srv6SegmentList => 4,
            Self::Unknown(n) => n,
        }
    }
}

/// Return Path TLV (Type 10) per RFC 9503 §4.
///
/// Contains sub-TLVs that specify how the reflector should route its reply.
/// Sub-TLVs use the standard 4-byte STAMP TLV header (Flags | Type | Length x 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnPathTlv {
    /// Sub-TLVs within this Return Path TLV.
    pub sub_tlvs: Vec<RawTlv>,
}

impl ReturnPathTlv {
    // Validate framing even for ignored children. Parameter lengths only
    // matter for the first owner of each field, after Control Code precedence.
    fn inspect(value: &[u8], reply: bool) -> Inspection {
        let mut result = Inspection::default();
        if value.is_empty() {
            result.malformed = Some(0);
        }
        let selected = &mut result.selected;
        for frame in TlvFrames::new(value, 0) {
            let span = match frame {
                Ok(span) => span,
                Err(error) => {
                    // A complete header still carries I even if its value is
                    // truncated. Never interpret a partial header as flags.
                    if reply && matches!(error.kind, TlvFramingErrorKind::IncompleteValue { .. }) {
                        result.integrity_failed |= value[error.offset] & TlvFlags::I != 0;
                    }
                    result.malformed.get_or_insert(error.offset);
                    break;
                }
            };
            if reply {
                result.integrity_failed |= span.flags.integrity_failed;
                if span.flags.malformed {
                    result.malformed.get_or_insert(span.start);
                }
            }
            match value[span.start + 1] {
                1 if selected.control.is_none() => selected.control = Some(span),
                2 if selected.address.is_none() => selected.address = Some(span),
                3 | 4 if selected.segments.is_none() => selected.segments = Some(span),
                _ => {}
            }
        }
        for span in [selected.control, selected.address, selected.segments]
            .into_iter()
            .flatten()
        {
            if !selected.selected(span.start) || (reply && span.flags.unrecognized) {
                continue;
            }
            let kind = ReturnPathSubType::from_byte(value[span.start + 1]);
            if !kind.valid_length(span.len) {
                result.malformed = Some(
                    result
                        .malformed
                        .map_or(span.start, |old| old.min(span.start)),
                );
            }
        }
        result
    }

    pub(in crate::tlv) fn malformed_sub_tlv_offset(value: &[u8]) -> Option<usize> {
        Self::inspect(value, false).malformed
    }

    /// Sender-side diagnostics only. Never edit the received HMAC input.
    pub(in crate::tlv) fn validate_reply(raw: &mut RawTlv) {
        let result = Self::inspect(&raw.value, true);
        raw.flags.malformed |= result.malformed.is_some();
        raw.flags.integrity_failed |= result.integrity_failed;
    }

    /// Normalize a verified first owner only after validating the whole
    /// container. The selected fields remain distinct from policy and egress.
    pub(in crate::tlv) fn reflect_child_flags(
        value: &mut [u8],
    ) -> Result<ReturnPathRequest<'_>, usize> {
        let result = Self::inspect(value, false);
        if let Some(offset) = result.malformed {
            return Err(offset);
        }
        let selected = result.selected;
        let mut offset = 0;
        while let Some(span) = TlvSpan::at(value, offset) {
            value[offset] = if selected.selected(offset) {
                0
            } else {
                TlvFlags::U
            };
            offset = span.end();
        }
        if let Some(control) = selected.control {
            // RFC 9503 §4.1.1 uses only the low bit of the Control Code.
            let reply = value[control.end() - 1] & 1;
            value[control.value()].copy_from_slice(&[0, 0, 0, reply]);
            return Ok(if reply == 0 {
                ReturnPathRequest::NoReply
            } else {
                ReturnPathRequest::SameLink
            });
        }
        Ok(ReturnPathRequest::Route {
            address: selected
                .address
                .and_then(|span| decode_address(&value[span.value()])),
            segments: selected.segments.map(|span| {
                if value[span.start + 1] == ReturnPathSubType::SrMplsLabelStack.to_byte() {
                    RequestedSegments::Mpls(&value[span.value()])
                } else {
                    RequestedSegments::Srv6(&value[span.value()])
                }
            }),
        })
    }

    /// Creates an empty Return Path TLV.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sub_tlvs: Vec::new(),
        }
    }

    /// Creates a Return Path TLV with a Control Code sub-TLV.
    #[must_use]
    pub fn with_control_code(code: u32) -> Self {
        let value = code.to_be_bytes().to_vec();
        let sub = RawTlv::new(
            TlvType::Unknown(ReturnPathSubType::ControlCode.to_byte()),
            value,
        );
        Self {
            sub_tlvs: vec![sub],
        }
    }

    /// Creates a Return Path TLV with a Return Address sub-TLV.
    #[must_use]
    pub fn with_return_address(addr: IpAddr) -> Self {
        let value = match addr {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        let sub = RawTlv::new(
            TlvType::Unknown(ReturnPathSubType::ReturnAddress.to_byte()),
            value,
        );
        Self {
            sub_tlvs: vec![sub],
        }
    }

    /// Creates a Return Path TLV with an SR-MPLS Label Stack sub-TLV.
    ///
    /// Each label is a 20-bit MPLS label value, encoded as a proper 4-byte
    /// MPLS Label Stack Entry (LSE): Label(20) | TC(3) | S(1) | TTL(8).
    /// TC is set to 0, TTL to 255, and the S-bit (bottom-of-stack) is set
    /// on the last entry only.
    #[must_use]
    pub fn with_sr_mpls_labels(labels: &[u32]) -> Self {
        let value = crate::mpls::encode_stack(labels);
        let sub = RawTlv::new(
            TlvType::Unknown(ReturnPathSubType::SrMplsLabelStack.to_byte()),
            value,
        );
        Self {
            sub_tlvs: vec![sub],
        }
    }

    /// Creates a Return Path TLV with an SRv6 Segment List sub-TLV.
    ///
    /// Each SID is encoded as a 16-byte IPv6 address.
    #[must_use]
    pub fn with_srv6_sids(sids: &[Ipv6Addr]) -> Self {
        let mut value = Vec::with_capacity(sids.len() * 16);
        for sid in sids {
            value.extend_from_slice(&sid.octets());
        }
        let sub = RawTlv::new(
            TlvType::Unknown(ReturnPathSubType::Srv6SegmentList.to_byte()),
            value,
        );
        Self {
            sub_tlvs: vec![sub],
        }
    }

    /// Adds a Return Address sub-TLV to this Return Path TLV.
    pub fn add_return_address(&mut self, addr: IpAddr) {
        let value = match addr {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        self.sub_tlvs.push(RawTlv::new(
            TlvType::Unknown(ReturnPathSubType::ReturnAddress.to_byte()),
            value,
        ));
    }

    /// Return the first Control Code if valid. Never promote a later duplicate.
    #[must_use]
    pub fn get_control_code(&self) -> Option<u32> {
        let sub = self
            .sub_tlvs
            .iter()
            .find(|sub| sub.tlv_type.to_byte() == ReturnPathSubType::ControlCode.to_byte())?;
        Some(u32::from_be_bytes(sub.value.as_slice().try_into().ok()?))
    }

    /// Return the first address if valid. Never promote a later duplicate.
    #[must_use]
    pub fn get_return_address(&self) -> Option<IpAddr> {
        let sub = self
            .sub_tlvs
            .iter()
            .find(|sub| sub.tlv_type.to_byte() == ReturnPathSubType::ReturnAddress.to_byte())?;
        decode_address(&sub.value)
    }

    /// The first segment-list sub-TLV in wire order. RFC 9503 §4.1.3: only
    /// the first Return Path Segment List sub-TLV is processed.
    #[must_use]
    pub fn first_segment_list(&self) -> Option<SegmentList> {
        let sub = self.sub_tlvs.iter().find(|s| {
            let kind = s.tlv_type.to_byte();
            kind == ReturnPathSubType::Srv6SegmentList.to_byte()
                || kind == ReturnPathSubType::SrMplsLabelStack.to_byte()
        })?;
        let kind = ReturnPathSubType::from_byte(sub.tlv_type.to_byte());
        if !kind.valid_length(sub.value.len()) {
            return Some(SegmentList::Invalid);
        }
        if kind == ReturnPathSubType::SrMplsLabelStack {
            return Some(SegmentList::SrMpls);
        }
        Some(SegmentList::Srv6(decode_sids(&sub.value)))
    }
}

/// A Return Path segment list (RFC 9503 §4.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentList {
    /// SRv6 SIDs in wire order (first hop first).
    Srv6(Vec<Ipv6Addr>),
    /// An SR-MPLS label stack. Forwarding requires a provisioned route.
    SrMpls,
    /// An empty list or a partial SR-MPLS entry or SRv6 SID.
    Invalid,
}

impl TypedTlv for ReturnPathTlv {
    const TYPE: TlvType = TlvType::ReturnPath;

    /// Parses the value as sub-TLVs with the standard 4-byte header, in wire
    /// order. Sub-TLV types are their own registry (RFC 9503 §7), so they
    /// are kept as raw numbers and get none of the top-level TLV rules.
    fn decode_value(value: &[u8]) -> Result<Self, TlvError> {
        if value.len() < TLV_HEADER_SIZE {
            return Err(TlvError::InvalidLength {
                kind: TlvType::ReturnPath,
                length: value.len(),
            });
        }
        let mut sub_tlvs = Vec::new();
        let mut offset = 0;
        while offset < value.len() {
            let (mut sub, consumed) = RawTlv::parse(&value[offset..])?;
            sub.tlv_type = TlvType::Unknown(sub.tlv_type.to_byte());
            sub_tlvs.push(sub);
            offset += consumed;
        }
        Ok(Self { sub_tlvs })
    }

    fn encode_value(&self, out: &mut Vec<u8>) {
        for sub in &self.sub_tlvs {
            sub.write_to(out);
        }
    }
}

impl Default for ReturnPathTlv {
    fn default() -> Self {
        Self::new()
    }
}

/// Action determined by processing a Return Path TLV (RFC 9503 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnPathAction {
    /// Normal reply.
    Normal,
    /// Control Code 0x1: reply over the interface with this index, the one
    /// the request arrived on (RFC 9503 §4.1.1).
    SameLink(u32),
    /// Suppress reply entirely (Control Code 0x0).
    SuppressReply,
    /// Reply to an alternate address (Return Address sub-TLV).
    AlternateAddress(SocketAddr),
    /// SRv6 return path (RFC 9503 §4) with the segment list in path order,
    /// optionally ending at a Return Address. The send path attempts SRH
    /// forwarding when enabled and supported; otherwise it replies normally
    /// with the Return Path U flag set.
    Srv6Forward {
        sids: Vec<Ipv6Addr>,
        destination: Option<SocketAddr>,
    },
    /// Exact provisioned SR-MPLS path. The kernel route is checked at send time.
    MplsForward {
        path: crate::mpls::MplsPath,
        destination: Option<SocketAddr>,
    },
    /// SR forwarding requested but unsupported: echo with the
    /// U-flag set and reply normally.
    UnsupportedSr,
}

impl ReturnPathAction {
    /// Share the policy-selected UDP destination between CoS admission
    /// and the transport plan. A SID is never the UDP destination by itself.
    pub(crate) fn alternate_destination(&self) -> Option<SocketAddr> {
        match self {
            Self::AlternateAddress(addr) => Some(*addr),
            Self::MplsForward { destination, .. } | Self::Srv6Forward { destination, .. } => {
                *destination
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_path_framing_and_selected_lengths_are_bounded() {
        for value in [
            vec![],
            vec![0x80],
            vec![0x80, 1, 0, 4, 0],
            vec![0x80, 1, 0, 4, 0, 0, 0, 1, 0],
        ] {
            assert!(ReturnPathTlv::decode_value(&value).is_err(), "{value:?}");
        }
        for (kind, lengths) in [
            (1, vec![0, 3, 5]),
            (2, vec![0, 3, 5, 15, 17]),
            (3, vec![0, 1, 3, 5]),
            (4, vec![0, 1, 15, 17]),
        ] {
            for len in lengths {
                let mut value = vec![0x80, kind, 0, len];
                value.extend(std::iter::repeat_n(0, len as usize));
                assert_eq!(ReturnPathTlv::malformed_sub_tlv_offset(&value), Some(0));
            }
        }
        let value = [0, 1, 0, 4, 0, 0, 0, 1, 0x80, 4, 0, 0];
        assert_eq!(
            ReturnPathTlv::malformed_sub_tlv_offset(&value),
            None,
            "Control Code ignores a well-framed unusable parameter"
        );
        assert_eq!(
            ReturnPathTlv::malformed_sub_tlv_offset(&[value.as_slice(), &[0]].concat()),
            Some(12),
            "Control Code does not exempt a broken container from framing validation"
        );
    }

    #[test]
    fn test_from_raw_roundtrip_is_equal() {
        let mut rp = ReturnPathTlv::with_control_code(0);
        rp.add_return_address("192.0.2.1".parse().unwrap());
        assert_eq!(ReturnPathTlv::from_raw(&rp.to_raw()).unwrap(), rp);
    }

    #[test]
    fn test_sub_tlvs_keep_wire_order_and_raw_types() {
        // Sub-types 8 and 1 are not the top-level HMAC and Extra Padding
        // TLVs; they must not be reordered or reinterpreted.
        let mut value = vec![0, 8, 0, 4, 1, 2, 3, 4];
        value.extend_from_slice(&[0, 1, 0, 4, 0, 0, 0, 0]);
        let rp = ReturnPathTlv::decode_value(&value).unwrap();
        let types: Vec<u8> = rp.sub_tlvs.iter().map(|t| t.tlv_type.to_byte()).collect();
        assert_eq!(types, [8, 1]);
        assert_eq!(rp.get_control_code(), Some(0));
    }

    #[test]
    fn test_sub_type_roundtrip() {
        let types = [
            ReturnPathSubType::ControlCode,
            ReturnPathSubType::ReturnAddress,
            ReturnPathSubType::SrMplsLabelStack,
            ReturnPathSubType::Srv6SegmentList,
            ReturnPathSubType::Unknown(42),
        ];
        for t in &types {
            let byte = t.to_byte();
            let parsed = ReturnPathSubType::from_byte(byte);
            assert_eq!(*t, parsed);
        }
    }

    #[test]
    fn invalid_first_parameters_are_never_replaced_by_duplicates() {
        let path = ReturnPathTlv::decode_value(&[
            0x80, 1, 0, 0, 0x80, 1, 0, 4, 0, 0, 0, 1, 0x80, 2, 0, 1, 0xaa, 0x80, 2, 0, 4, 127, 0,
            0, 1, 0x80, 3, 0, 3, 1, 2, 3, 0x80, 3, 0, 4, 0, 0, 1, 255,
        ])
        .unwrap();
        assert_eq!(path.get_control_code(), None);
        assert_eq!(path.get_return_address(), None);
        assert_eq!(path.first_segment_list(), Some(SegmentList::Invalid));
    }

    #[test]
    fn test_control_code_roundtrip() {
        let rp = ReturnPathTlv::with_control_code(0x0000_0001);
        let raw = rp.to_raw();
        let parsed = ReturnPathTlv::from_raw(&raw).unwrap();
        assert_eq!(parsed.get_control_code(), Some(0x0000_0001));
    }

    #[test]
    fn test_return_address_ipv4_roundtrip() {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let rp = ReturnPathTlv::with_return_address(addr);
        let raw = rp.to_raw();
        let parsed = ReturnPathTlv::from_raw(&raw).unwrap();
        assert_eq!(parsed.get_return_address(), Some(addr));
    }

    #[test]
    fn test_return_address_ipv6_roundtrip() {
        let addr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
        let rp = ReturnPathTlv::with_return_address(addr);
        let raw = rp.to_raw();
        let parsed = ReturnPathTlv::from_raw(&raw).unwrap();
        assert_eq!(parsed.get_return_address(), Some(addr));
    }

    #[test]
    fn test_sr_mpls_roundtrip() {
        let labels = [100, 200, 300];
        let rp = ReturnPathTlv::with_sr_mpls_labels(&labels);
        let raw = rp.to_raw();
        let parsed = ReturnPathTlv::from_raw(&raw).unwrap();
        assert_eq!(parsed.first_segment_list(), Some(SegmentList::SrMpls));

        // Verify LSE encoding: label(20) | TC(3)=0 | S(1) | TTL(8)=255
        let sub = &parsed.sub_tlvs[0];
        assert_eq!(
            sub.tlv_type.to_byte(),
            ReturnPathSubType::SrMplsLabelStack.to_byte()
        );
        // 3 labels * 4 bytes each
        assert_eq!(sub.value.len(), 12);

        // First label: 100, S=0, TTL=255
        let lse0 = u32::from_be_bytes([sub.value[0], sub.value[1], sub.value[2], sub.value[3]]);
        assert_eq!(lse0 >> 12, 100); // label
        assert_eq!((lse0 >> 8) & 0x1, 0); // S-bit = 0
        assert_eq!(lse0 & 0xFF, 255); // TTL

        // Second label: 200, S=0, TTL=255
        let lse1 = u32::from_be_bytes([sub.value[4], sub.value[5], sub.value[6], sub.value[7]]);
        assert_eq!(lse1 >> 12, 200);
        assert_eq!((lse1 >> 8) & 0x1, 0);
        assert_eq!(lse1 & 0xFF, 255);

        // Third label (last): 300, S=1, TTL=255
        let lse2 = u32::from_be_bytes([sub.value[8], sub.value[9], sub.value[10], sub.value[11]]);
        assert_eq!(lse2 >> 12, 300);
        assert_eq!((lse2 >> 8) & 0x1, 1); // S-bit = 1 (bottom of stack)
        assert_eq!(lse2 & 0xFF, 255);
    }

    #[test]
    fn test_srv6_roundtrip() {
        let sids = [
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        ];
        let rp = ReturnPathTlv::with_srv6_sids(&sids);
        let raw = rp.to_raw();
        let parsed = ReturnPathTlv::from_raw(&raw).unwrap();
        assert!(matches!(
            parsed.first_segment_list(),
            Some(SegmentList::Srv6(_))
        ));

        let sub = &parsed.sub_tlvs[0];
        assert_eq!(
            sub.tlv_type.to_byte(),
            ReturnPathSubType::Srv6SegmentList.to_byte()
        );
        // 2 SIDs * 16 bytes each
        assert_eq!(sub.value.len(), 32);
    }

    #[test]
    fn test_first_segment_list_parses_srv6() {
        let sids = [
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        ];
        let parsed =
            ReturnPathTlv::from_raw(&ReturnPathTlv::with_srv6_sids(&sids).to_raw()).unwrap();
        assert_eq!(
            parsed.first_segment_list(),
            Some(SegmentList::Srv6(vec![sids[0], sids[1]]))
        );
    }

    #[test]
    fn test_first_segment_list_none_when_absent() {
        let parsed =
            ReturnPathTlv::from_raw(&ReturnPathTlv::with_control_code(1).to_raw()).unwrap();
        assert_eq!(parsed.first_segment_list(), None);
    }

    #[test]
    fn test_first_segment_list_rejects_non_multiple_of_16() {
        // A 20-byte value is not a clean list of 16-byte SIDs.
        let rp = ReturnPathTlv {
            sub_tlvs: vec![RawTlv::new(
                TlvType::Unknown(ReturnPathSubType::Srv6SegmentList.to_byte()),
                vec![0u8; 20],
            )],
        };
        let parsed = ReturnPathTlv::from_raw(&rp.to_raw()).unwrap();
        assert_eq!(parsed.first_segment_list(), Some(SegmentList::Invalid));
    }

    #[test]
    fn test_first_segment_list_follows_wire_order() {
        // RFC 9503 §4.1.3: only the first segment list counts.
        let mut rp = ReturnPathTlv::with_sr_mpls_labels(&[100]);
        rp.sub_tlvs
            .extend(ReturnPathTlv::with_srv6_sids(&[Ipv6Addr::LOCALHOST]).sub_tlvs);
        assert_eq!(rp.first_segment_list(), Some(SegmentList::SrMpls));
    }

    #[test]
    fn test_return_path_empty_value_error() {
        let raw = RawTlv::new(TlvType::ReturnPath, vec![]);
        let result = ReturnPathTlv::from_raw(&raw);
        assert!(matches!(
            result,
            Err(TlvError::InvalidLength {
                kind: TlvType::ReturnPath,
                length: 0
            })
        ));
    }

    #[test]
    fn test_add_return_address() {
        let mut rp = ReturnPathTlv::with_control_code(1);
        let addr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        rp.add_return_address(addr);
        assert_eq!(rp.sub_tlvs.len(), 2);

        let raw = rp.to_raw();
        let parsed = ReturnPathTlv::from_raw(&raw).unwrap();
        assert_eq!(parsed.get_control_code(), Some(1));
        assert_eq!(parsed.get_return_address(), Some(addr));
    }
}
