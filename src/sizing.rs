//! Size accounting for STAMP probes and replies. An IP MTU excludes link
//! framing. Only the resulting UDP payload budget is comparable with Type 12.

use crate::{
    packets::{MAX_UDP_PAYLOAD_IPV4, MAX_UDP_PAYLOAD_IPV6, UDP_HEADER_SIZE},
    tlv::{
        RawTlv, TlvType, HMAC_TLV_VALUE_SIZE, IPV4_FIXED_HEADER_SIZE, IPV6_FIXED_HEADER_SIZE,
        TLV_HEADER_SIZE,
    },
};

/// A tunnel device already reports its inner IP MTU. Only subtract additional
/// encapsulation applied by the route, and only from the interface limit.
/// A smaller known path ceiling already applies to the inner packet.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn effective_ip_mtu(interface: u32, encap: u32, path: Option<u32>) -> Option<u32> {
    let inner = interface.checked_sub(encap)?;
    let mtu = inner.min(path.unwrap_or(inner));
    (mtu != 0).then_some(mtu)
}

/// Header lengths are fixed for a sender target or one reply attempt.
/// Options include all IPv4 options or IPv6 extension headers, including
/// a per-packet SRH. They count against both the MTU and the protocol limit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UdpLayout {
    pub(crate) ip_and_udp: usize,
    pub(crate) payload_limit: usize,
}

impl UdpLayout {
    pub(crate) fn new(ipv6: bool, options: usize) -> Option<Self> {
        let (ip, limit) = if ipv6 {
            (IPV6_FIXED_HEADER_SIZE, MAX_UDP_PAYLOAD_IPV6)
        } else {
            (IPV4_FIXED_HEADER_SIZE, MAX_UDP_PAYLOAD_IPV4)
        };
        Some(Self {
            ip_and_udp: (ip + UDP_HEADER_SIZE).checked_add(options)?,
            payload_limit: limit.checked_sub(options)?,
        })
    }

    /// Too small for the headers means no space for STAMP, never a base-size floor.
    pub(crate) fn payload_cap(self, ip_mtu: usize) -> usize {
        ip_mtu
            .saturating_sub(self.ip_and_udp)
            .min(self.payload_limit)
    }

    pub(crate) fn ip_len(self, payload: usize) -> Option<usize> {
        self.ip_and_udp.checked_add(payload)
    }
}

/// The authenticated base already includes its own HMAC. Reserve the TLV
/// HMAC only if the caller will add it to the supplied TLVs.
pub(crate) fn stamp_len(base: usize, tlvs: usize, add_hmac: bool) -> Option<usize> {
    let reserve = if add_hmac {
        TLV_HEADER_SIZE + HMAC_TLV_VALUE_SIZE
    } else {
        0
    };
    base.checked_add(tlvs)?.checked_add(reserve)
}

pub(crate) fn tlv_bytes(tlvs: &[RawTlv]) -> Option<usize> {
    tlvs.iter()
        .try_fold(0usize, |n, t| n.checked_add(t.wire_size()))
}

/// Align in a wider type than the 16-bit request field. 65535 rounds to
/// 65536, which must still be compared with the applicable limits.
pub(crate) fn aligned_request(request: u16) -> usize {
    usize::from(request).next_multiple_of(4)
}

pub(crate) fn whole_patterns(available: usize, pattern: usize) -> Option<usize> {
    Some(available - available.checked_rem(pattern)?)
}

/// A gap smaller than the header cannot encode a TLV. Exactly four bytes
/// can encode an empty one.
pub(crate) fn padding_value_len(gap: usize) -> Option<u16> {
    gap.checked_sub(TLV_HEADER_SIZE)?.try_into().ok()
}

pub(crate) fn is_header(kind: TlvType) -> bool {
    matches!(
        kind,
        TlvType::ReflectedFixedHdr | TlvType::ReflectedIpv6ExtHdr
    )
}

/// Select a suffix of the optional headers to remove, preserving interleaved
/// mandatory TLVs. The caller can compact once, without an index bitmap.
pub(crate) fn header_cutoff(tlvs: &[RawTlv], mut excess: usize) -> Option<usize> {
    let mut cutoff = None;
    for (index, tlv) in tlvs.iter().enumerate().rev() {
        if excess == 0 {
            break;
        }
        if is_header(tlv.tlv_type) {
            cutoff = Some(index);
            excess = excess.saturating_sub(tlv.wire_size());
        }
    }
    cutoff
}

pub(crate) fn keep_headers_before(cutoff: usize) -> impl FnMut(&RawTlv) -> bool {
    let mut index = 0;
    move |tlv| {
        let keep = index < cutoff || !is_header(tlv.tlv_type);
        index += 1;
        keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_ceiling_is_already_an_inner_ip_length() {
        assert_eq!(effective_ip_mtu(1500, 60, None), Some(1440));
        assert_eq!(effective_ip_mtu(1500, 60, Some(1450)), Some(1440));
        assert_eq!(effective_ip_mtu(1500, 60, Some(1400)), Some(1400));
        assert_eq!(effective_ip_mtu(1500, 0, Some(0)), None);
        assert_eq!(effective_ip_mtu(0, 0, Some(1500)), None);
        assert_eq!(effective_ip_mtu(60, 60, None), None);
        assert_eq!(effective_ip_mtu(59, 60, None), None);
    }

    #[test]
    fn ip_headers_count_against_both_route_and_protocol_limits() {
        for (ipv6, options, headers, max) in [
            (false, 0, 28, 65507),
            (false, 12, 40, 65495),
            (true, 0, 48, 65527),
            (true, 40, 88, 65487),
        ] {
            let layout = UdpLayout::new(ipv6, options).unwrap();
            assert_eq!(layout.payload_cap(headers - 1), 0);
            assert_eq!(layout.payload_cap(headers + 43), 43);
            for mtu in [1500, 1280, 9000] {
                assert_eq!(layout.payload_cap(mtu), mtu - headers);
                assert_eq!(layout.ip_len(layout.payload_cap(mtu)), Some(mtu));
            }
            assert_eq!(layout.payload_cap(usize::MAX), max);
            assert_eq!(layout.ip_len(usize::MAX), None);
            assert!(UdpLayout::new(ipv6, usize::MAX).is_none());
            assert!(UdpLayout::new(ipv6, 65528).is_none());
        }
    }

    #[test]
    fn reserve_only_a_missing_tlv_hmac() {
        assert_eq!(stamp_len(44, 16, false), Some(60));
        assert_eq!(stamp_len(112, 16, true), Some(148));
        assert_eq!(stamp_len(112, 36, false), Some(148));
        assert_eq!(stamp_len(usize::MAX, 1, false), None);
        assert_eq!(stamp_len(112, usize::MAX - 112, true), None);
    }

    #[test]
    fn alignment_and_padding_boundaries() {
        assert_eq!(aligned_request(0), 0);
        assert_eq!(aligned_request(148), 148);
        assert_eq!(aligned_request(149), 152);
        assert_eq!(aligned_request(u16::MAX), 65536);
        assert_eq!(padding_value_len(3), None);
        assert_eq!(padding_value_len(4), Some(0));
        assert_eq!(padding_value_len(65539), Some(u16::MAX));
        assert_eq!(padding_value_len(65540), None);
        assert_eq!(whole_patterns(4, 5), Some(0));
        assert_eq!(whole_patterns(14, 5), Some(10));
        assert_eq!(whole_patterns(usize::MAX, 0), None);
    }
}
