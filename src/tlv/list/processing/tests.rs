#[test]
fn canonical_mutation_visits_each_wire_tlv_once() {
    let (mut list, malformed) = TlvList::parse_lenient(&[0, 4, 0, 4, 0, 0, 0, 0, 0, 1, 0, 8, 42]);
    assert!(malformed);
    list.clear_reflector_flags();
    let mut visits = 0;
    list.for_each_matching_tlv(|_| true, |_| visits += 1);
    assert_eq!(visits, list.non_hmac_tlvs().len());
}

use super::*;
use crate::tlv::core::RawTlv;
use crate::tlv::{
    AccessReportTlv, DirectMeasurementTlv, ExtraPaddingTlv, FollowUpTelemetryTlv, LocationTlv,
    ReflectedControlTlv, ResidualBerValue, TimestampInfoTlv, RESIDUAL_BER_DEFAULT_PATTERN,
};

#[test]
fn processed_return_path_children_rederive_flags_and_ignore_other_parameters() {
    let value = vec![
        0xff, 1, 0, 4, 0xff, 0xff, 0xff, 0xff, // Used Control Code: bit 0 only.
        0xff, 2, 0, 1, 0xaa, // Ignored address has an invalid parameter length.
        0xff, 200, 0, 2, 0x12, 0x34, // Unknown child, no top-level rules.
    ];
    let mut list = list_with_cleared(RawTlv::new(TlvType::ReturnPath, value));
    assert_eq!(
        list.process_return_path(862, false, Some(7)),
        ReturnPathAction::SameLink(7)
    );
    assert_eq!(
        list.non_hmac_tlvs()[0].value,
        [0, 1, 0, 4, 0, 0, 0, 1, 0x80, 2, 0, 1, 0xaa, 0x80, 200, 0, 2, 0x12, 0x34,]
    );
}

#[test]
fn malformed_return_path_stops_later_values_before_early_child_mutation() {
    let original = vec![0xff, 1, 0, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 16, 0xaa];
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::ReturnPath, original.clone()))
        .unwrap();
    list.push(RawTlv::new(
        TlvType::ClassOfService,
        vec![46, 1, 0xaa, 0xbb],
    ))
    .unwrap();
    let bytes = list.to_bytes();
    assert!(list.apply_reflector_flags(None, &[0; 4], &bytes));
    let first = &list.non_hmac_tlvs()[0];
    assert!(first.is_malformed() && first.is_unrecognized());
    assert_eq!(&first.value[..8], &original[..8]);
    assert_eq!(first.value[8], 0x40);
    assert_eq!(&first.value[9..], &original[9..]);
    assert!(list.non_hmac_tlvs()[1].is_unrecognized());
    assert_eq!(
        list.process_return_path(862, false, Some(7)),
        ReturnPathAction::Normal
    );
    assert_eq!(list.get_cos_request(), None);
}

#[test]
fn return_path_integrity_and_skipped_copies_keep_all_child_bytes() {
    let original = vec![0xff, 1, 0, 4, 0xff, 0xff, 0xff, 0xff];
    let key = crate::crypto::HmacKey::new(vec![0xab; 16]).unwrap();
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::ReturnPath, original.clone()))
        .unwrap();
    list.set_hmac(&key, &[0; 4]);
    let mut bytes = list.to_bytes();
    *bytes.last_mut().unwrap() ^= 1;
    let (mut list, _) = TlvList::parse_lenient(&bytes);
    assert!(!list.apply_reflector_flags(Some(&key), &[0; 4], &bytes));
    assert_eq!(list.non_hmac_tlvs()[0].value, original);
    assert_eq!(
        list.process_return_path(862, true, Some(7)),
        ReturnPathAction::Normal
    );
    assert_eq!(list.non_hmac_tlvs()[0].value, original);
    assert_eq!(&list.hmac_tlv().unwrap().value, &bytes[bytes.len() - 16..]);

    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::ClassOfService, vec![0]))
        .unwrap();
    list.push(RawTlv::new(TlvType::ReturnPath, original.clone()))
        .unwrap();
    let bytes = list.to_bytes();
    assert!(list.apply_reflector_flags(None, &[0; 4], &bytes));
    assert_eq!(
        list.process_return_path(862, true, Some(7)),
        ReturnPathAction::Normal
    );
    assert_eq!(list.non_hmac_tlvs()[1].value, original);

    // A parser-marked outer error after another malformed TLV is still a
    // skipped copy; it must not trigger a nested-header rewrite.
    let bytes = [0x80, 4, 0, 1, 0xff, 0x80, 10, 0, 16, 0xff, 1, 0, 4, 0xff];
    let (mut list, _) = TlvList::parse_lenient(&bytes);
    let original = list.non_hmac_tlvs()[1].value.clone();
    assert!(list.apply_reflector_flags(None, &[0; 4], &bytes));
    assert_eq!(list.non_hmac_tlvs()[1].value, original);
}

#[test]
fn return_path_first_segment_owner_includes_empty_and_unsupported_lists() {
    let mut valid = vec![0x80, 4, 0, 16];
    valid.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    let forward = ReturnPathAction::Srv6Forward {
        sids: vec![std::net::Ipv6Addr::LOCALHOST],
        destination: None,
    };
    for (value, expected, unrecognized) in [
        (
            [vec![0x80, 4, 0, 0], valid.clone()].concat(),
            ReturnPathAction::Normal,
            true,
        ),
        (
            [vec![0x80, 3, 0, 0], valid.clone()].concat(),
            ReturnPathAction::Normal,
            true,
        ),
        (
            [valid.clone(), vec![0x80, 4, 0, 0]].concat(),
            forward.clone(),
            false,
        ),
        ([valid, vec![0x80, 3, 0, 0]].concat(), forward, false),
    ] {
        let mut list = list_with_cleared(RawTlv::new(TlvType::ReturnPath, value));
        assert_eq!(list.process_return_path(862, false, None), expected);
        assert_eq!(list.non_hmac_tlvs()[0].is_unrecognized(), unrecognized);
    }
}

/// Builds a single-TLV list and runs the reflector clear pass on it,
/// mimicking the production pipeline state at the point each
/// `process_*` function would normally run.
fn list_with_cleared(tlv: RawTlv) -> TlvList {
    let mut list = TlvList::new();
    list.push(tlv).unwrap();
    list.clear_reflector_flags();
    list
}

#[test]
fn test_update_timestamp_info_tlvs() {
    let mut list = TlvList::new();
    let sender_tlv = TimestampInfoTlv::new(SyncSource::Ntp, TimestampMethod::SwLocal);
    list.push(sender_tlv.to_raw()).unwrap();

    list.clear_reflector_flags();
    list.update_timestamp_info_tlvs(
        SyncSource::Ptp,
        TimestampMethod::SwLocal,
        TimestampMethod::HwAssist,
    );

    let raw = &list.non_hmac_tlvs()[0];
    let parsed = TimestampInfoTlv::from_raw(raw).unwrap();
    // RFC 8972 §4.3: all four octets describe the *reflector*, and the
    // sender zeroes them, so the reflector fills every
    // one, including the In pair, which characterizes its own ingress
    // (T2) rather than anything the sender put there.
    assert_eq!(parsed.sync_src_in, SyncSource::Ptp);
    assert_eq!(parsed.timestamp_in, TimestampMethod::SwLocal);
    assert_eq!(parsed.sync_src_out, SyncSource::Ptp);
    assert_eq!(parsed.timestamp_out, TimestampMethod::HwAssist);
}

/// RFC 8972 §4.3: the ingress ("In") pair must report the reflector's
/// own T2 clock, so a stale value a non-conformant sender left there is
/// overwritten rather than echoed back.
#[test]
fn test_update_timestamp_info_overwrites_sender_supplied_in_fields() {
    let mut list = TlvList::new();
    // A non-conformant sender that filled the In fields itself.
    let stale = TimestampInfoTlv::new(SyncSource::Ntp, TimestampMethod::HwAssist);
    list.push(stale.to_raw()).unwrap();

    list.clear_reflector_flags();
    list.update_timestamp_info_tlvs(
        SyncSource::Ptp,
        TimestampMethod::SwLocal,
        TimestampMethod::SwLocal,
    );

    let parsed = TimestampInfoTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(
        parsed.sync_src_in,
        SyncSource::Ptp,
        "Sync Src In must be the reflector's clock, not the sender's"
    );
    assert_eq!(
        parsed.timestamp_in,
        TimestampMethod::SwLocal,
        "Timestamp In must be the reflector's real T2 method"
    );
}

#[test]
fn test_update_timestamp_info_skips_wrong_size() {
    let mut list = TlvList::new();
    // Push a TimestampInfo with wrong size (3 bytes instead of 4)
    list.push(RawTlv::new(TlvType::TimestampInfo, vec![1, 2, 3]))
        .unwrap();

    list.update_timestamp_info_tlvs(
        SyncSource::Ptp,
        TimestampMethod::SwLocal,
        TimestampMethod::HwAssist,
    );

    // Value should be unchanged since size didn't match
    assert_eq!(list.non_hmac_tlvs()[0].value, vec![1, 2, 3]);
}

#[test]
fn test_update_direct_measurement_tlvs() {
    let mut list = TlvList::new();
    let sender_tlv = DirectMeasurementTlv::new(100);
    list.push(sender_tlv.to_raw()).unwrap();

    list.clear_reflector_flags();
    list.update_direct_measurement_tlvs(50, 49);

    let raw = &list.non_hmac_tlvs()[0];
    let parsed = DirectMeasurementTlv::from_raw(raw).unwrap();
    // Sender tx count preserved
    assert_eq!(parsed.sender_tx_count, 100);
    // Reflector counts filled
    assert_eq!(parsed.reflector_rx_count, 50);
    assert_eq!(parsed.reflector_tx_count, 49);
}

#[test]
fn test_update_direct_measurement_skips_wrong_size() {
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::DirectMeasurement, vec![0; 8]))
        .unwrap();

    list.update_direct_measurement_tlvs(50, 49);

    // Value should be unchanged
    assert_eq!(list.non_hmac_tlvs()[0].value, vec![0; 8]);
}

#[test]
fn test_reflector_answers_generic_source_ip_request_ipv4() {
    use std::net::{IpAddr, Ipv4Addr};
    // Sender request per RFC 8972 §4.2/§4.2.1: ports(4 zero octets) +
    // one generic Source IP Address sub-TLV (Type 7) with the standard
    // 4-octet STAMP TLV header and a 16-octet zeroed value:
    //   [flags=0x80][type=7][length=0x0010][16 MBZ octets]
    let mut req = vec![0u8; 4];
    req.extend_from_slice(&[0x80, 7, 0x00, 0x10]);
    req.extend_from_slice(&[0u8; 16]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req.clone()))
        .unwrap();
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());
    let v = &list.non_hmac_tlvs()[0].value;
    assert_eq!(v.len(), req.len(), "Location TLV Length preserved (§4.2.2)");
    assert_eq!(&v[0..2], &862u16.to_be_bytes(), "dest port");
    assert_eq!(&v[2..4], &50000u16.to_be_bytes(), "src port");
    // Generic Source IP (7) answered as Source IPv4 (8) in place, U=0.
    assert_eq!(v[4], 0x00, "answered sub-TLV flags cleared (U=0)");
    assert_eq!(v[5], 8, "Source IP (7) answered as Source IPv4 (8)");
    assert_eq!(&v[6..8], &16u16.to_be_bytes(), "sub-TLV Length 16");
    assert_eq!(&v[8..12], &[10, 0, 0, 1], "source IPv4 copied");
    assert_eq!(&v[12..24], &[0u8; 12], "MBZ tail");
}

/// RFC 8972 §4.2.2: "Based on the local policy, the Session-Reflector MAY
/// leave some fields unreported by filling them with zeroes. An
/// implementation of the stateful Session-Reflector MUST provide control
/// for managing such policies." A withheld field is answered as zeroes,
/// keeping the reply's length and structure identical.
#[test]
fn test_location_disclosure_policy_withholds_fields_as_zeroes() {
    use std::net::{IpAddr, Ipv4Addr};
    let mut req = vec![0u8; 4];
    req.extend_from_slice(&[0x80, 7, 0x00, 0x10]); // generic Source IP
    req.extend_from_slice(&[0u8; 16]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req.clone()))
        .unwrap();
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };

    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::none());
    let v = &list.non_hmac_tlvs()[0].value;

    assert_eq!(v.len(), req.len(), "Length is preserved when withholding");
    assert_eq!(&v[0..2], &[0, 0], "withheld destination port reads as zero");
    assert_eq!(&v[2..4], &[0, 0], "withheld source port reads as zero");
    assert_eq!(
        v[4], 0x00,
        "the sub-TLV is still Answered, not flagged unrecognized"
    );
    assert_eq!(
        v[5], 7,
        "type stays the generic request: rewriting it to IPv4/IPv6 would \
             itself disclose the observed address family"
    );
    assert_eq!(&v[8..24], &[0u8; 16], "withheld address reads as zero");
}

/// A partial policy discloses only what it names.
#[test]
fn test_location_disclosure_policy_partial_discloses_only_named_fields() {
    use std::net::{IpAddr, Ipv4Addr};
    let mut req = vec![0u8; 4];
    req.extend_from_slice(&[0x80, 7, 0x00, 0x10]); // generic Source IP
    req.extend_from_slice(&[0u8; 16]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req)).unwrap();
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };

    // Ports allowed, addresses withheld.
    let policy = LocationDisclosure {
        src_port: true,
        dst_port: true,
        src_ip: false,
        dst_ip: false,
        src_mac: false,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, policy);
    let v = &list.non_hmac_tlvs()[0].value;
    assert_eq!(&v[0..2], &862u16.to_be_bytes(), "dst port disclosed");
    assert_eq!(&v[2..4], &50000u16.to_be_bytes(), "src port disclosed");
    assert_eq!(&v[8..24], &[0u8; 16], "source address still withheld");
}

#[test]
fn test_update_location_tlvs_ipv4() {
    use std::net::{IpAddr, Ipv4Addr};

    let mut list = TlvList::new();
    // RFC 8972 §4.2 request: ports + generic Source IP (7) and
    // Destination IP (4) sub-TLVs, each a 4-octet header + 16-octet MBZ
    // value.
    list.push(LocationTlv::request().to_raw()).unwrap();
    let original_len = list.non_hmac_tlvs()[0].value.len();

    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());

    let raw = &list.non_hmac_tlvs()[0];
    assert_eq!(
        raw.value.len(),
        original_len,
        "Location TLV Length must be preserved (§4.2.2)"
    );
    let parsed = LocationTlv::from_raw(raw).unwrap();
    assert_eq!(parsed.dest_port, 862);
    assert_eq!(parsed.src_port, 50000);
    assert_eq!(parsed.sub_tlvs.len(), 2);
    // Source IP (7) → Source IPv4 (8): 4-octet address + 12-octet MBZ.
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::SourceIpv4);
    assert!(
        !parsed.sub_tlvs[0].flags.unrecognized,
        "answered sub-TLV must clear U"
    );
    assert_eq!(&parsed.sub_tlvs[0].value[..4], &[10, 0, 0, 1]);
    assert_eq!(&parsed.sub_tlvs[0].value[4..], &[0u8; 12]);
    // Destination IP (4) → Destination IPv4 (5).
    assert_eq!(
        parsed.sub_tlvs[1].sub_type,
        LocationSubType::DestinationIpv4
    );
    assert_eq!(&parsed.sub_tlvs[1].value[..4], &[10, 0, 0, 2]);
    assert_eq!(&parsed.sub_tlvs[1].value[4..], &[0u8; 12]);
}

#[test]
fn test_update_location_tlvs_ipv6() {
    use std::net::{IpAddr, Ipv6Addr};

    let mut list = TlvList::new();
    list.push(LocationTlv::request().to_raw()).unwrap();
    let original_len = list.non_hmac_tlvs()[0].value.len();

    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let info = PacketAddressInfo {
        src_addr: IpAddr::V6(src),
        src_port: 50000,
        dst_addr: IpAddr::V6(dst),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());

    let raw = &list.non_hmac_tlvs()[0];
    assert_eq!(
        raw.value.len(),
        original_len,
        "Location TLV Length must be preserved (§4.2.2)"
    );
    let parsed = LocationTlv::from_raw(raw).unwrap();
    assert_eq!(parsed.dest_port, 862);
    assert_eq!(parsed.src_port, 50000);
    assert_eq!(parsed.sub_tlvs.len(), 2);
    // Source IP (7) → Source IPv6 (9): full 16-octet address.
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::SourceIpv6);
    assert_eq!(parsed.sub_tlvs[0].value, src.octets().to_vec());
    // Destination IP (4) → Destination IPv6 (6).
    assert_eq!(
        parsed.sub_tlvs[1].sub_type,
        LocationSubType::DestinationIpv6
    );
    assert_eq!(parsed.sub_tlvs[1].value, dst.octets().to_vec());
}

#[test]
fn test_update_location_source_mac_answered_as_eui64_zeroed() {
    // RFC 8972 §4.2.2: with no observed source MAC (UDP-socket
    // reflectors), a generic Source MAC (1) request MUST be answered with
    // Source EUI-64 (3) and the EUI-64 field zeroed.
    use std::net::{IpAddr, Ipv4Addr};
    let mut req = vec![0u8; 4];
    // Generic Source MAC: flags U=1, type 1, length 8, 8 MBZ octets.
    req.extend_from_slice(&[0x80, 1, 0x00, 0x08]);
    req.extend_from_slice(&[0u8; 8]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req.clone()))
        .unwrap();
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());
    let parsed = LocationTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(parsed.sub_tlvs.len(), 1);
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::SourceEui64);
    assert_eq!(parsed.sub_tlvs[0].value, vec![0u8; 8]);
    assert!(!parsed.sub_tlvs[0].flags.unrecognized);
}

#[test]
fn test_update_location_source_mac_answered_as_eui48() {
    // RFC 8972 §4.2.2: an observed EUI-48 source MAC is copied into a
    // Source EUI-48 (2) answer with the two MBZ octets zeroed.
    use std::net::{IpAddr, Ipv4Addr};
    let mut req = vec![0u8; 4];
    req.extend_from_slice(&[0x80, 1, 0x00, 0x08]);
    req.extend_from_slice(&[0xFF; 8]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req)).unwrap();
    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: Some(mac),
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());
    let parsed = LocationTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::SourceEui48);
    assert_eq!(&parsed.sub_tlvs[0].value[..6], &mac);
    assert_eq!(&parsed.sub_tlvs[0].value[6..], &[0, 0]);

    // Withheld: the generic request stays, zeroed.
    let mut req = vec![0u8; 4];
    req.extend_from_slice(&[0x80, 1, 0x00, 0x08]);
    req.extend_from_slice(&[0u8; 8]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req)).unwrap();
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::none());
    let parsed = LocationTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::SourceMac);
    assert_eq!(parsed.sub_tlvs[0].value, vec![0u8; 8]);
}

#[test]
fn test_update_location_unrecognized_sub_tlv_gets_u_flag() {
    // RFC 8972 §4: a sub-TLV whose type the reflector cannot act on is
    // copied verbatim with the U flag set.
    use std::net::{IpAddr, Ipv4Addr};
    let mut req = vec![0u8; 4];
    // Unknown sub-type 200 with a 4-octet value the reflector must not
    // touch.
    req.extend_from_slice(&[0x80, 200, 0x00, 0x04]);
    req.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req.clone()))
        .unwrap();
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.update_location_tlvs(&info, LocationDisclosure::all());
    let raw = &list.non_hmac_tlvs()[0];
    assert_eq!(raw.value.len(), req.len(), "Length preserved");
    let parsed = LocationTlv::from_raw(raw).unwrap();
    assert_eq!(parsed.sub_tlvs.len(), 1);
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::Unknown(200));
    assert!(
        parsed.sub_tlvs[0].flags.unrecognized,
        "unrecognized sub-TLV must set U"
    );
    // Value copied verbatim.
    assert_eq!(parsed.sub_tlvs[0].value, vec![0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn test_update_location_malformed_sub_tlv_sets_m_and_stops() {
    // RFC 8972 §4: a recognized type carrying an invalid Length is
    // malformed: set M and stop processing further sub-TLVs.
    use std::net::{IpAddr, Ipv4Addr};
    let mut req = vec![0u8; 4];
    // Source IP (7) with a wrong Length of 4 (must be 16) → malformed.
    req.extend_from_slice(&[0x80, 7, 0x00, 0x04]);
    req.extend_from_slice(&[0u8; 4]);
    // A second, well-formed generic Source IP request that MUST NOT be
    // processed because processing stops at the malformed one.
    req.extend_from_slice(&[0x80, 7, 0x00, 0x10]);
    req.extend_from_slice(&[0u8; 16]);
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req.clone()))
        .unwrap();
    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());
    let raw = &list.non_hmac_tlvs()[0];
    assert_eq!(raw.value.len(), req.len(), "Length preserved");
    // First sub-TLV (offset 4): M flag set.
    assert_eq!(raw.value[4], 0x40, "malformed sub-TLV → M flag");
    // Second sub-TLV (offset 12) left untouched (still the sender's U=1,
    // type 7 request, not answered).
    assert_eq!(
        raw.value[12], 0x80,
        "processing stopped: second sub-TLV untouched"
    );
    assert_eq!(raw.value[13], 7);
}

#[test]
fn test_update_location_tlvs_ports_only_no_sub_tlvs() {
    // A sender that allocates only the ports (the minimum valid Location
    // TLV value, per LOCATION_TLV_MIN_VALUE_SIZE) makes no sub-TLV
    // request; the reflector fills the ports and answers nothing, without
    // growing the TLV (RFC 8972 §4.2.2).
    use std::net::{IpAddr, Ipv4Addr};

    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, vec![0u8; 4]))
        .unwrap();

    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());

    let raw = &list.non_hmac_tlvs()[0];
    assert_eq!(raw.value.len(), 4, "Location TLV Length must be preserved");
    let parsed = LocationTlv::from_raw(raw).unwrap();
    assert_eq!(parsed.dest_port, 862);
    assert_eq!(parsed.src_port, 50000);
    assert!(parsed.sub_tlvs.is_empty());
}

#[test]
fn test_update_location_tlvs_preserves_sender_length_no_shrink() {
    // Location replies must retain the request length (RFC 8972 §4.2.2).
    // Ports (4) + Source IP request (20) + Source MAC request (12) = 36 bytes,
    // even after generic requests become specific responses.
    use std::net::{IpAddr, Ipv4Addr};

    let mut req = vec![0u8; 4];
    req.extend_from_slice(&[0x80, 7, 0x00, 0x10]);
    req.extend_from_slice(&[0u8; 16]);
    req.extend_from_slice(&[0x80, 1, 0x00, 0x08]);
    req.extend_from_slice(&[0u8; 8]);
    assert_eq!(req.len(), 36);

    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::Location, req)).unwrap();

    let info = PacketAddressInfo {
        src_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 862,
        src_mac: None,
    };
    list.clear_reflector_flags();
    list.update_location_tlvs(&info, LocationDisclosure::all());

    let raw = &list.non_hmac_tlvs()[0];
    assert_eq!(
        raw.value.len(),
        36,
        "reflector must not change the Location TLV Length (RFC 8972 §4.2.2)"
    );
    assert_eq!(&raw.value[0..2], &862u16.to_be_bytes());
    assert_eq!(&raw.value[2..4], &50000u16.to_be_bytes());
    // Both requests answered: Source IPv4 (8) then Source EUI-64 (3).
    let parsed = LocationTlv::from_raw(raw).unwrap();
    assert_eq!(parsed.sub_tlvs.len(), 2);
    assert_eq!(parsed.sub_tlvs[0].sub_type, LocationSubType::SourceIpv4);
    assert_eq!(parsed.sub_tlvs[1].sub_type, LocationSubType::SourceEui64);
}

#[test]
fn test_update_follow_up_telemetry_tlvs() {
    let mut list = TlvList::new();
    let sender_tlv = FollowUpTelemetryTlv::new();
    list.push(sender_tlv.to_raw()).unwrap();

    // Stateful mode: report the previous reflection's seq/timestamp.
    list.clear_reflector_flags();
    list.update_follow_up_telemetry_tlvs(Some((42, 0xDEADBEEFCAFEBABE)), TimestampMethod::SwLocal);

    let raw = &list.non_hmac_tlvs()[0];
    let parsed = FollowUpTelemetryTlv::from_raw(raw).unwrap();
    assert_eq!(parsed.sequence_number, 42);
    assert_eq!(parsed.follow_up_timestamp, 0xDEADBEEFCAFEBABE);
    assert_eq!(parsed.timestamp_mode, TimestampMethod::SwLocal);
}

#[test]
fn test_update_follow_up_telemetry_stateless_zeroes_seq_and_timestamp() {
    // RFC 8972 §4.7: "If the Session-Reflector is in the stateless mode
    // ..., it MUST zero the Sequence Number and Follow-Up Timestamp
    // fields." A `None` reflection argument represents stateless mode.
    let mut list = TlvList::new();
    list.push(FollowUpTelemetryTlv::new().to_raw()).unwrap();

    // First populate as if stateful, then apply the stateless path.
    list.clear_reflector_flags();
    list.update_follow_up_telemetry_tlvs(Some((42, 0xDEADBEEF)), TimestampMethod::SwLocal);
    let populated = FollowUpTelemetryTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(populated.sequence_number, 42);
    assert_eq!(populated.follow_up_timestamp, 0xDEADBEEF);
    list.non_hmac_tlvs_mut()[0].value[13..16].fill(0xa5);
    list.update_follow_up_telemetry_tlvs(None, TimestampMethod::SwLocal);

    let parsed = FollowUpTelemetryTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(
        parsed.sequence_number, 0,
        "seq must be zeroed in stateless mode"
    );
    assert_eq!(
        parsed.follow_up_timestamp, 0,
        "timestamp must be zeroed in stateless mode"
    );
    assert_eq!(&list.non_hmac_tlvs()[0].value[13..16], &[0; 3]);
}

#[test]
fn test_access_report_reserved_fields_normalized_only_for_valid_ids() {
    for id in [1, 2, 3] {
        let value = vec![(id << 4) | 0x0f, 0xa6, 0xbe, 0xef];
        let mut list = list_with_cleared(RawTlv::new(TlvType::AccessReport, value.clone()));
        list.discard_invalid_access_report_tlvs();
        let raw = &list.non_hmac_tlvs()[0];
        if id == 3 {
            assert!(raw.is_unrecognized());
            assert_eq!(raw.value, value);
        } else {
            assert!(!raw.is_unrecognized());
            assert_eq!(raw.value, [id << 4, 0xa6, 0, 0]);
        }
    }
}

#[test]
fn test_update_follow_up_telemetry_invalid_length_zeroed() {
    // RFC 8972 §4.7 (with erratum 8339 scope): "If the value of the
    // Length field is invalid, the Session-Reflector MUST zero the Sequence
    // Number and Follow-Up Timestamp fields ...". An 8-octet value is an
    // invalid length (must be 16); the present seq/timestamp octets MUST be
    // zeroed rather than left as received.
    let mut list = TlvList::new();
    list.push(RawTlv::new(TlvType::FollowUpTelemetry, vec![0xFF; 8]))
        .unwrap();

    list.clear_reflector_flags();
    list.update_follow_up_telemetry_tlvs(Some((42, 100)), TimestampMethod::SwLocal);

    assert_eq!(
        list.non_hmac_tlvs()[0].value,
        vec![0u8; 8],
        "invalid-length FUT value must be zeroed"
    );
}

#[test]
fn test_access_report_valid_ids_not_flagged() {
    // RFC 8972 §4.6: Access ID values 1 (3GPP) and 2 (Non-3GPP) are valid.
    for id in [1u8, 2u8] {
        let mut list = list_with_cleared(AccessReportTlv::new(id, 1).to_raw());
        list.discard_invalid_access_report_tlvs();
        assert!(
            !list.non_hmac_tlvs()[0].is_unrecognized(),
            "Access ID {} is valid and must not be flagged",
            id
        );
    }
}

#[test]
fn test_access_report_invalid_ids_discarded_with_u_flag() {
    // RFC 8972 §4.6: "a TLV that contains values other than '1' or '2' MUST
    // be discarded." The reflector discards the invalid Access Report TLV
    // by marking it unrecognized (U flag), so the sender skips
    // processing it (§4), while preserving symmetric packet size.
    for id in [0u8, 3u8, 15u8] {
        let mut list = list_with_cleared(AccessReportTlv::new(id, 1).to_raw());
        list.discard_invalid_access_report_tlvs();
        assert!(
            list.non_hmac_tlvs()[0].is_unrecognized(),
            "Access ID {} is invalid and must be discarded (U flag)",
            id
        );
    }
}

#[test]
fn test_process_destination_node_address_match() {
    let addr: std::net::IpAddr = "192.168.1.1".parse().unwrap();
    let mut list = list_with_cleared(DestinationNodeAddressTlv::new(addr).to_raw());

    let local_addrs = vec![addr];
    let outcome = list.process_destination_node_address(&local_addrs);
    assert!(outcome.matched_or_absent());
    assert_eq!(
        outcome.pinned_source(),
        Some(addr),
        "a matched address must be handed to the send path for RFC 9503 §3 pinning"
    );
    assert!(!list.non_hmac_tlvs()[0].is_unrecognized());
}

#[test]
fn test_process_destination_node_address_mismatch() {
    let addr: std::net::IpAddr = "192.168.1.1".parse().unwrap();
    let tlv = DestinationNodeAddressTlv::new(addr);
    let mut list = TlvList::new();
    list.push(tlv.to_raw()).unwrap();

    let local_addrs = vec!["10.0.0.1".parse().unwrap()];
    list.clear_reflector_flags();
    let outcome = list.process_destination_node_address(&local_addrs);
    assert!(!outcome.matched_or_absent());
    assert_eq!(
        outcome.pinned_source(),
        None,
        "an unmatched address must not be pinned as the reply source"
    );
    assert!(list.non_hmac_tlvs()[0].is_unrecognized());
}

#[test]
fn test_process_return_path_suppress() {
    let rp = ReturnPathTlv::with_control_code(0x0);
    let mut list = TlvList::new();
    list.push(rp.to_raw()).unwrap();

    list.clear_reflector_flags();
    let action = list.process_return_path(1234, false, None);
    assert_eq!(action, ReturnPathAction::SuppressReply);
}

#[test]
fn test_process_return_path_same_link_pins_ingress_interface() {
    // RFC 9503 §4.1.1: reply over the link the request arrived on.
    let mut list = list_with_cleared(ReturnPathTlv::with_control_code(0x1).to_raw());
    let action = list.process_return_path(1234, false, Some(7));
    assert_eq!(action, ReturnPathAction::SameLink(7));
    assert!(!list.non_hmac_tlvs()[0].is_unrecognized());
}

#[test]
fn test_process_return_path_same_link_without_interface_sets_u() {
    // RFC 9503 §4: U when the reflector cannot use the requested path.
    for index in [None, Some(0)] {
        let mut list = list_with_cleared(ReturnPathTlv::with_control_code(0x1).to_raw());
        assert_eq!(
            list.process_return_path(1234, false, index),
            ReturnPathAction::Normal
        );
        let path = &list.non_hmac_tlvs()[0];
        assert!(path.is_unrecognized());
        assert_eq!(path.value[0], 0, "Control Code was understood");
    }
}

#[test]
fn test_process_return_path_cc_reserved_bits_suppress() {
    // RFC 9503: only bit 0 matters; reserved bits are ignored.
    // 0xFE has bit 0 clear → suppress.
    let rp = ReturnPathTlv::with_control_code(0xFE);
    let mut list = TlvList::new();
    list.push(rp.to_raw()).unwrap();

    list.clear_reflector_flags();
    let action = list.process_return_path(1234, false, None);
    assert_eq!(action, ReturnPathAction::SuppressReply);
}

#[test]
fn test_process_return_path_cc_reserved_bits_normal() {
    // RFC 9503: only bit 0 matters; reserved bits are ignored.
    // 0xFF has bit 0 set, so it is a same-link request.
    let mut list = list_with_cleared(ReturnPathTlv::with_control_code(0xFF).to_raw());
    let action = list.process_return_path(1234, false, Some(3));
    assert_eq!(action, ReturnPathAction::SameLink(3));
}

#[test]
fn test_process_return_path_address_and_srv6_combined() {
    // RFC 9503 §4.1: Return Address and a segment list may be combined.
    let sid: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut rp = ReturnPathTlv::with_srv6_sids(&[sid]);
    rp.add_return_address("2001:db8::9".parse().unwrap());
    let mut list = list_with_cleared(rp.to_raw());
    assert_eq!(
        list.process_return_path(862, true, None),
        ReturnPathAction::Srv6Forward {
            sids: vec![sid],
            destination: Some("[2001:db8::9]:862".parse().unwrap()),
        }
    );
}

#[cfg(target_os = "linux")]
#[test]
fn mpls_policy_matches_only_the_effective_destination_and_exact_stack() {
    let policy = crate::mpls::MplsPolicy::parse(&["192.0.2.1=77:100/200".into()]).unwrap();
    let allowed = "192.0.2.1".parse().unwrap();
    let other = "192.0.2.2".parse().unwrap();
    let check = |source, alternate, opt_in, stack: &[u32], flip: Option<(usize, u8)>| {
        let mut rp = ReturnPathTlv::with_sr_mpls_labels(stack);
        if let Some((i, mask)) = flip {
            rp.sub_tlvs[0].value[i] ^= mask;
        }
        if let Some(ip) = alternate {
            rp.add_return_address(ip);
        }
        let mut list = list_with_cleared(rp.to_raw());
        let action = list.process_return_path_with_policy(862, opt_in, None, source, Some(&policy));
        let forwarded = matches!(action, ReturnPathAction::MplsForward { .. });
        assert_eq!(list.non_hmac_tlvs()[0].is_unrecognized(), !forwarded);
        forwarded
    };
    let stack = &[100, 200];
    assert!(check(Some(allowed), None, false, stack, None));
    assert!(check(Some(other), Some(allowed), true, stack, None));
    assert!(!check(Some(other), Some(allowed), false, stack, None));
    assert!(!check(Some(allowed), Some(other), true, stack, None));
    assert!(!check(None, None, true, stack, None));
    assert!(!check(Some(allowed), None, false, &[200, 100], None));
    assert!(!check(Some(allowed), None, false, &[100; 9], None));
    for bit in [(2, 1), (6, 1), (2, 2), (7, 1)] {
        // early/missing S, TC, TTL
        assert!(!check(Some(allowed), None, false, stack, Some(bit)));
    }
}

#[test]
fn test_process_return_path_first_segment_list_wins() {
    // RFC 9503 §4.1.3: SR-MPLS first means the SRv6 list is ignored.
    let mut rp = ReturnPathTlv::with_sr_mpls_labels(&[100]);
    rp.sub_tlvs
        .extend(ReturnPathTlv::with_srv6_sids(&["::1".parse().unwrap()]).sub_tlvs);
    let mut list = list_with_cleared(rp.to_raw());
    assert_eq!(
        list.process_return_path(862, true, None),
        ReturnPathAction::UnsupportedSr
    );
    assert!(list.non_hmac_tlvs()[0].is_unrecognized());
}

#[test]
fn test_process_return_path_alternate_addr() {
    let addr: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let rp = ReturnPathTlv::with_return_address(addr);
    let mut list = TlvList::new();
    list.push(rp.to_raw()).unwrap();

    // allow_alternate = true: the operator opted in, so the reply is
    // directed to the requested address.
    list.clear_reflector_flags();
    let action = list.process_return_path(862, true, None);
    assert_eq!(
        action,
        ReturnPathAction::AlternateAddress(std::net::SocketAddr::new(addr, 862))
    );
}

#[test]
fn test_process_return_path_alternate_addr_denied_by_default() {
    // allow_alternate = false (the default): a Return Address sub-TLV must
    // NOT redirect the reply. The reflector echoes the TLV with the U-flag
    // and replies normally to the packet source. This blocks open-reflector
    // traffic-redirection / reflection aimed at arbitrary third parties.
    let addr: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let mut list = list_with_cleared(ReturnPathTlv::with_return_address(addr).to_raw());

    let action = list.process_return_path(862, false, None);
    assert_eq!(action, ReturnPathAction::Normal);

    let echoed = list
        .non_hmac_tlvs()
        .iter()
        .find(|t| t.tlv_type == TlvType::ReturnPath)
        .expect("return path TLV kept in response");
    assert!(
        echoed.is_unrecognized(),
        "denied alternate address must set the U-flag on the echoed TLV"
    );
}

#[test]
fn test_process_return_path_sr_unsupported() {
    let rp = ReturnPathTlv::with_sr_mpls_labels(&[100, 200]);
    let mut list = TlvList::new();
    list.push(rp.to_raw()).unwrap();

    list.clear_reflector_flags();
    let action = list.process_return_path(862, false, None);
    assert_eq!(action, ReturnPathAction::UnsupportedSr);
    assert!(list.non_hmac_tlvs()[0].is_unrecognized());
}

#[test]
fn test_process_return_path_srv6_returns_segment_list_without_premature_u_flag() {
    let sids = [
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
    ];
    let rp = ReturnPathTlv::with_srv6_sids(&sids);
    let mut list = TlvList::new();
    list.push(rp.to_raw()).unwrap();
    // Simulate the reflector pipeline, which clears the sender's U-flag
    // before semantic TLV processing runs.
    list.clear_reflector_flags();

    let action = list.process_return_path(862, false, None);
    assert_eq!(
        action,
        ReturnPathAction::Srv6Forward {
            sids: vec![sids[0], sids[1]],
            destination: None,
        },
        "SRv6 return path must surface the segment list for the send path"
    );
    // The U-flag decision is deferred to the send path (it depends on
    // kernel capability + the opt-in), so it must NOT be set here.
    assert!(
        !list.non_hmac_tlvs()[0].is_unrecognized(),
        "SRv6 must not be pre-flagged unrecognized during TLV processing"
    );
}

#[test]
fn test_update_micro_session_id_tlvs_sets_reflector_id() {
    let msid = MicroSessionIdTlv::new(42, 0);
    let mut list = TlvList::new();
    list.push(msid.to_raw()).unwrap();

    list.clear_reflector_flags();
    let ok = list.update_micro_session_id_tlvs(99);
    assert!(ok);

    let parsed = MicroSessionIdTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(parsed.sender_micro_session_id, 42);
    assert_eq!(parsed.reflector_micro_session_id, 99);
}

#[test]
fn test_clear_micro_session_reflector_ids_reports_zero() {
    // RFC 9534 §3.2: without a member link ID the reflector has no
    // identifier to report, so it writes zero instead of echoing the
    // sender's requested reflector ID; the sender ID is echoed unchanged.
    for requested in [0, 50] {
        let mut list = TlvList::new();
        list.push(MicroSessionIdTlv::new(42, requested).to_raw())
            .unwrap();
        list.clear_reflector_flags();
        assert!(list.clear_micro_session_reflector_ids());
        let raw = &list.non_hmac_tlvs()[0];
        assert!(!raw.is_unrecognized());
        let parsed = MicroSessionIdTlv::from_raw(raw).unwrap();
        assert_eq!(parsed.sender_micro_session_id, 42);
        assert_eq!(parsed.reflector_micro_session_id, 0);
    }

    let mut list = TlvList::new();
    list.push(crate::tlv::ExtraPaddingTlv::new_zeros(4).to_raw())
        .unwrap();
    list.clear_reflector_flags();
    assert!(!list.clear_micro_session_reflector_ids());
}

#[test]
fn test_update_micro_session_id_tlvs_echoes_sender_id() {
    let msid = MicroSessionIdTlv::new(1234, 0);
    let mut list = TlvList::new();
    list.push(msid.to_raw()).unwrap();

    list.update_micro_session_id_tlvs(5678);

    let parsed = MicroSessionIdTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(parsed.sender_micro_session_id, 1234);
}

#[test]
fn test_update_micro_session_id_tlvs_validates_reflector_id() {
    // Non-zero reflector ID that does NOT match → should return false
    let msid = MicroSessionIdTlv::new(42, 50);
    let mut list = TlvList::new();
    list.push(msid.to_raw()).unwrap();

    list.clear_reflector_flags();
    let ok = list.update_micro_session_id_tlvs(99);
    assert!(!ok);
}

#[test]
fn test_update_micro_session_id_tlvs_zero_reflector_id_accepted() {
    // Reflector ID 0 (unknown) should always pass
    let msid = MicroSessionIdTlv::new(42, 0);
    let mut list = TlvList::new();
    list.push(msid.to_raw()).unwrap();

    let ok = list.update_micro_session_id_tlvs(99);
    assert!(ok);
}

#[test]
fn test_update_micro_session_id_tlvs_matching_reflector_id_accepted() {
    // Non-zero reflector ID that matches → should pass
    let msid = MicroSessionIdTlv::new(42, 99);
    let mut list = TlvList::new();
    list.push(msid.to_raw()).unwrap();

    let ok = list.update_micro_session_id_tlvs(99);
    assert!(ok);

    let parsed = MicroSessionIdTlv::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!(parsed.reflector_micro_session_id, 99);
}

// --- BER (draft-ietf-bpm-stamp-ber-02) tests ---

#[test]
fn test_ber_xor_helper_no_errors() {
    // Padding exactly equals the repeated pattern → 0 errors.
    let padding = vec![0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00];
    let pattern = vec![0xFF, 0x00];
    let (count, burst) = xor_popcount_and_max_burst(&padding, &pattern);
    assert_eq!(count, 0);
    assert_eq!(burst, 0);
}

#[test]
fn test_ber_xor_helper_all_ones_against_zeros() {
    // Padding all 1s, pattern all 0s → every bit an error.
    let padding = vec![0xFF, 0xFF];
    let pattern = vec![0x00];
    let (count, burst) = xor_popcount_and_max_burst(&padding, &pattern);
    assert_eq!(count, 16);
    assert_eq!(burst, 16); // all 16 bits form a single run
}

#[test]
fn test_ber_xor_helper_burst_across_bytes() {
    // Errors spanning the byte boundary: 0x0F ^ 0x00 = 0x0F (4 errors at LSBs),
    // then 0xF0 ^ 0x00 = 0xF0 (4 errors at MSBs). Together they form an 8-bit run.
    let padding = vec![0x0F, 0xF0];
    let pattern = vec![0x00];
    let (count, burst) = xor_popcount_and_max_burst(&padding, &pattern);
    assert_eq!(count, 8);
    assert_eq!(burst, 8);
}

#[test]
fn test_ber_xor_helper_isolated_bits() {
    // Padding: 0x55 (01010101), pattern 0x00 → 4 isolated error bits, max burst = 1.
    let padding = vec![0x55];
    let pattern = vec![0x00];
    let (count, burst) = xor_popcount_and_max_burst(&padding, &pattern);
    assert_eq!(count, 4);
    assert_eq!(burst, 1);
}

fn successor_list(pattern: Option<&[u8]>, padding: &[u8]) -> TlvList {
    let mut list = TlvList::new();
    list.push(
        ResidualBerValue::request(RESIDUAL_BER_PATTERN_SUBTLV_TYPE, pattern)
            .unwrap()
            .to_raw()
            .unwrap(),
    )
    .unwrap();
    list.push(
        ExtraPaddingTlv {
            padding: padding.to_vec(),
        }
        .to_raw(),
    )
    .unwrap();
    list.clear_reflector_flags();
    list
}

#[test]
fn test_process_ber_happy_path() {
    let mut list = successor_list(Some(&[0xaa, 0x55, 0xaa, 0x55]), &[0xaa, 0x55, 0xaa, 0x55]);
    list.process_ber();
    let value = ResidualBerValue::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!((value.count, value.max_burst), (0, 0));
    assert_eq!(value.sub_tlvs[0].flags, 0);
}

#[test]
fn test_process_ber_computes_count_and_burst() {
    let mut list = successor_list(Some(&[0; 4]), &[0xff, 0, 0, 0]);
    list.process_ber();
    let value = ResidualBerValue::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!((value.count, value.max_burst), (8, 8));
    assert_eq!(list.non_hmac_tlvs()[1].value, [0; 4]);
}

#[test]
fn test_process_ber_uses_default_pattern_when_empty() {
    let mut list = successor_list(None, &[0; 4]);
    list.process_ber();
    let value = ResidualBerValue::from_raw(&list.non_hmac_tlvs()[0]).unwrap();
    assert_eq!((value.count, value.max_burst), (16, 8));
    assert_eq!(list.non_hmac_tlvs()[1].value, RESIDUAL_BER_DEFAULT_PATTERN);
}

#[test]
fn test_process_ber_missing_extra_padding_flags_c() {
    let mut list = list_with_cleared(ResidualBerValue::default().to_raw().unwrap());
    list.process_ber();
    assert!(list.non_hmac_tlvs()[0].flags.conformant_reflected);
}

#[test]
fn test_process_ber_duplicate_count_tlvs_flag_c() {
    let mut list = successor_list(None, &RESIDUAL_BER_DEFAULT_PATTERN);
    let mut duplicate = ResidualBerValue::default().to_raw().unwrap();
    duplicate.clear_reflector_flags();
    list.push(duplicate).unwrap();
    list.process_ber();
    assert!(list
        .non_hmac_tlvs()
        .iter()
        .filter(|t| t.tlv_type == TlvType::ResidualBer)
        .all(|t| t.flags.conformant_reflected));
}

#[test]
fn test_process_ber_no_ber_tlvs_noop() {
    let mut list = list_with_cleared(ExtraPaddingTlv::new_zeros(8).to_raw());
    let before = list.clone();
    list.process_ber();
    assert_eq!(list, before);
}

// --- Reflected Test Packet Control (RFC 10052) tests ---

#[test]
fn test_get_reflected_control_request_returns_parsed_tlv() {
    let mut list = TlvList::new();
    list.push(ReflectedControlTlv::new(1500, 4, 1_000_000).to_raw())
        .unwrap();

    list.clear_reflector_flags();
    let req = list.get_reflected_control_request().unwrap();
    assert_eq!(req.length_of_reflected_packet, 1500);
    assert_eq!(req.number_of_reflected_packets, 4);
    assert_eq!(req.interval_nanoseconds, 1_000_000);
}

#[test]
fn test_get_reflected_control_request_none_when_absent() {
    let mut list = TlvList::new();
    list.push(ExtraPaddingTlv::new_zeros(4).to_raw()).unwrap();

    assert!(list.get_reflected_control_request().is_none());
}

// --- Reflected Fixed/IPv6 Ext Header Data (draft-ietf-ippm-stamp-ext-hdr-26) tests ---

/// draft-ietf-ippm-stamp-ext-hdr-26 §7.2 reflector MTU rule: reflected
/// header TLVs are removed (13 before 14) until the reply fits the size
/// limit; only Types 13/14 are removed, other TLVs stay.
#[test]
fn test_trim_reflected_headers_to_size_removes_13_before_14() {
    use crate::tlv::{ReflectedFixedHdrTlv, ReflectedIpv6ExtHdrTlv};
    let mut list = TlvList::new();
    // §7.1 order: 14 first, then 13.
    list.push(ReflectedFixedHdrTlv::request_with_capacity(40).to_raw())
        .unwrap();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(40).to_raw())
        .unwrap();
    list.push(ExtraPaddingTlv::new_zeros(4).to_raw()).unwrap();
    list.clear_reflector_flags();

    // Each header TLV is 44 bytes on the wire; padding is 8. base=44.
    // Cap at 100 forces removal until 44 + wire_size <= 100.
    let removed = list.trim_reflected_headers_to_size(44, 100);
    assert!(removed >= 1, "at least one header TLV removed");
    // The Type-13 (ext) TLV is removed before the Type-14 (fixed) one.
    assert!(
        !list
            .non_hmac_tlvs()
            .iter()
            .any(|t| t.tlv_type == TlvType::ReflectedIpv6ExtHdr),
        "13 removed first"
    );
    assert!(
        list.non_hmac_tlvs()
            .iter()
            .any(|t| t.tlv_type == TlvType::ExtraPadding),
        "non-header TLVs are preserved"
    );
    assert!(44 + list.wire_size() <= 100, "reply now fits the limit");
}

/// Trimming picks and removes header TLVs in one pass each. It must remove
/// exactly what dropping the last header TLV and re-measuring would, on
/// mixed parsed lists whose wire order is preserved.
#[test]
fn trim_reflected_headers_matches_removing_the_last_header_repeatedly() {
    fn reference(list: &mut TlvList, base_len: usize, max: usize) -> usize {
        let mut removed = 0;
        while base_len + list.wire_size() > max {
            let Some(index) = list.non_hmac_tlvs().iter().rposition(|t| {
                matches!(
                    t.tlv_type,
                    TlvType::ReflectedFixedHdr | TlvType::ReflectedIpv6ExtHdr
                )
            }) else {
                break;
            };
            let mut seen = 0;
            list.retain_non_hmac(|_| {
                seen += 1;
                seen - 1 != index
            });
            removed += 1;
        }
        removed
    }

    // Header TLVs of several sizes, interleaved with padding and CoS.
    let mut bytes = Vec::new();
    for i in 0..60u8 {
        let (kind, len) = match i % 5 {
            0 => (14, 20 + 4 * usize::from(i % 3)),
            1 => (13, 8 * usize::from(1 + i % 4)),
            2 => (1, 4),
            3 => (4, 4),
            _ => (13, 16),
        };
        bytes.extend_from_slice(&[0x80, kind]);
        bytes.extend_from_slice(&(len as u16).to_be_bytes());
        bytes.extend(std::iter::repeat_n(i, len));
    }
    let (parsed, malformed) = TlvList::parse_lenient(&bytes);
    assert!(!malformed);
    // A zero limit disables trimming; `..._zero_disables` covers it.
    for max in (44..44 + bytes.len() + 8).step_by(7).chain([45, 60]) {
        let mut fast = parsed.clone();
        let mut slow = parsed.clone();
        let removed = fast.trim_reflected_headers_to_size(44, max);
        assert_eq!(removed, reference(&mut slow, 44, max), "max {max}");
        assert_eq!(fast.to_bytes(), slow.to_bytes(), "max {max}");
    }
}

/// A single datagram can carry thousands of header TLVs; trimming all of
/// them must stay linear (it took about 100 ms for 4000 in a debug build).
#[test]
fn trim_reflected_headers_handles_thousands_of_tlvs() {
    let mut bytes = Vec::new();
    for _ in 0..16_000 {
        bytes.extend_from_slice(&[0x80, 13, 0, 0]);
    }
    let (mut list, _) = TlvList::parse_lenient(&bytes);
    let start = std::time::Instant::now();
    assert_eq!(list.trim_reflected_headers_to_size(44, 48), 16_000 - 1);
    assert_eq!(list.non_hmac_tlvs().len(), 1);
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn test_trim_reflected_headers_to_size_zero_disables() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(40).to_raw());
    assert_eq!(list.trim_reflected_headers_to_size(44, 0), 0, "0 disables");
    assert_eq!(list.non_hmac_tlvs().len(), 1);
}

/// draft-ietf-ippm-stamp-ext-hdr-26 §6.2 rule 3: with an IP-in-IP tunnel's
/// two captured fixed headers (outer→inner), two same-length Type-14 TLVs
/// pair positionally (1st↔outer, 2nd↔inner) via first-fit-with-consumption.
#[test]
fn test_multi_fixed_hdr_positional_pairing() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = TlvList::new();
    list.push(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw())
        .unwrap();
    list.push(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    let outer: Vec<u8> = (10u8..30).collect();
    let inner: Vec<u8> = (40u8..60).collect();
    let captured = vec![outer.clone(), inner.clone()];
    list.process_reflected_headers_multi(Some(&captured), Some(&[]));

    let tlvs = list.non_hmac_tlvs();
    assert_eq!(&tlvs[0].value[4..], &outer[4..], "1st TLV ↔ outer header");
    assert_eq!(&tlvs[1].value[4..], &inner[4..], "2nd TLV ↔ inner header");
    assert!(!tlvs[0].flags.conformant_reflected);
    assert!(!tlvs[1].flags.conformant_reflected);
}

/// A non-zero Requested selector picks a specific captured fixed header even
/// among same-length candidates (§6.2 rule 1), independent of positional order.
#[test]
fn test_multi_fixed_hdr_selector_picks_specific() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut outer = vec![0x45u8; 20];
    outer[..4].copy_from_slice(&[0x45, 0x00, 0xAA, 0xAA]);
    let mut inner = vec![0x45u8; 20];
    inner[..4].copy_from_slice(&[0x45, 0x00, 0xBB, 0xBB]);

    // Single Type-14 TLV whose selector matches the INNER header's first 4.
    let mut list = list_with_cleared(
        ReflectedFixedHdrTlv::request_with_selector(&[0x45, 0x00, 0xBB, 0xBB], 20).to_raw(),
    );
    let captured = vec![outer, inner.clone()];
    list.process_reflected_headers_multi(Some(&captured), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(
        !tlv.flags.conformant_reflected,
        "selector matched inner header"
    );
    assert_eq!(
        &tlv.value[4..],
        &inner[4..],
        "reflected the selected header"
    );
}

/// Mixed-family tunnel (IPv6 outer, IPv4 inner): a Length-40 TLV pairs with
/// the 40-byte outer, a Length-20 TLV with the 20-byte inner, by length.
#[test]
fn test_multi_fixed_hdr_mixed_family_lengths() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = TlvList::new();
    list.push(ReflectedFixedHdrTlv::request_with_capacity(40).to_raw())
        .unwrap();
    list.push(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    let outer_v6: Vec<u8> = (0u8..40).collect();
    let inner_v4: Vec<u8> = (100u8..120).collect();
    let captured = vec![outer_v6.clone(), inner_v4.clone()];
    list.process_reflected_headers_multi(Some(&captured), Some(&[]));

    let tlvs = list.non_hmac_tlvs();
    assert_eq!(tlvs[0].value.len(), 40);
    assert_eq!(
        &tlvs[0].value[4..],
        &outer_v6[4..],
        "40-byte TLV ↔ IPv6 outer"
    );
    assert_eq!(tlvs[1].value.len(), 20);
    assert_eq!(
        &tlvs[1].value[4..],
        &inner_v4[4..],
        "20-byte TLV ↔ IPv4 inner"
    );
}

#[test]
fn test_reflected_fixed_hdr_populated_when_captured() {
    // ext-hdr-26 §6.2 rule 1: a zero Requested gets the header's first 4
    // octets; Reflected = captured[4..].
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw());

    let captured: Vec<u8> = (10u8..30).collect(); // 20 distinct bytes
    list.process_reflected_headers(Some(&captured), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.tlv_type, TlvType::ReflectedFixedHdr);
    assert_eq!(&tlv.value[..4], &captured[..4], "zero Requested filled in");
    assert_eq!(&tlv.value[4..], &captured[4..], "Reflected = captured[4..]");
    assert!(!tlv.flags.conformant_reflected);
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_reflected_fixed_hdr_c_flag_when_backend_cant_capture() {
    // ext-hdr-26 §6.1 case (b): backend cannot observe IP layer → C flag, not U.
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw());

    // None = backend cannot observe IP layer (nix UDP-socket backend).
    list.process_reflected_headers(None, None);

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 20, "sender-advertised length is preserved");
    assert!(tlv.value.iter().all(|&b| b == 0), "value left as received");
    assert!(tlv.flags.conformant_reflected, "C flag set");
    assert!(!tlv.is_unrecognized(), "U flag must NOT be set");
}

#[test]
fn test_reflected_fixed_hdr_length_mismatch_sets_c_flag() {
    // ext-hdr-26 §6.1 case (a): the sender-advertised Length does not match the
    // captured header size (20-byte request but the packet is IPv6 with a
    // 40-byte fixed header) → C flag, value left as received.
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw());

    let ipv6_header = vec![0x60u8; 40];
    list.process_reflected_headers(Some(&ipv6_header), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 20, "sender-advertised length preserved");
    assert!(tlv.value.iter().all(|&b| b == 0), "value left as received");
    assert!(tlv.flags.conformant_reflected, "C flag on length mismatch");
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_reflected_fixed_hdr_ipv6_request_with_ipv6_capture_populated() {
    // 40-byte request + 40-byte captured header → Reflected = captured[4..].
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(40).to_raw());

    let captured: Vec<u8> = (0u8..40).collect();
    list.process_reflected_headers(Some(&captured), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(&tlv.value[..4], &captured[..4], "zero Requested filled in");
    assert_eq!(&tlv.value[4..], &captured[4..]);
    assert!(!tlv.flags.conformant_reflected);
}

#[test]
fn test_reflected_fixed_hdr_selector_match_populates() {
    // ext-hdr-26 §6.1: a non-zero Requested field that matches the captured IP
    // header's first 4 octets → copy Reflected = captured[4..]. Here the
    // selector equals captured[..4], so the whole header is conveyed.
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut captured: Vec<u8> = (0u8..40).collect();
    captured[..4].copy_from_slice(&[0x60, 0x01, 0x02, 0x03]);

    let mut list = list_with_cleared(
        ReflectedFixedHdrTlv::request_with_selector(&[0x60, 0x01, 0x02, 0x03], 40).to_raw(),
    );
    list.process_reflected_headers(Some(&captured), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(
        &tlv.value[..4],
        &[0x60, 0x01, 0x02, 0x03],
        "Requested preserved"
    );
    assert_eq!(&tlv.value[4..], &captured[4..]);
    assert_eq!(
        tlv.value, captured,
        "selector == header[..4] → whole header"
    );
    assert!(!tlv.flags.conformant_reflected);
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_reflected_fixed_hdr_selector_mismatch_sets_c_flag() {
    // ext-hdr-26 §6.1 case (c): length matches but the Requested field does NOT
    // match the captured header → C flag, value (incl. Requested) preserved.
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut captured = vec![0u8; 40];
    captured[..4].copy_from_slice(&[0x60, 0x01, 0x02, 0x03]);

    let mut list = list_with_cleared(
        ReflectedFixedHdrTlv::request_with_selector(&[0x60, 0xFF, 0xFF, 0xFF], 40).to_raw(),
    );
    list.process_reflected_headers(Some(&captured), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 40, "advertised length preserved");
    assert_eq!(
        &tlv.value[..4],
        &[0x60, 0xFF, 0xFF, 0xFF],
        "Requested preserved on failure"
    );
    assert!(
        tlv.value[4..].iter().all(|&b| b == 0),
        "Reflected unchanged"
    );
    assert!(
        tlv.flags.conformant_reflected,
        "Requested mismatch → C flag"
    );
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_reflected_headers_out_of_order_sets_c_flag_no_copy() {
    // draft-ietf-ippm-stamp-ext-hdr-26 §7.1: Reflected Fixed Header Data
    // (14) TLVs MUST precede Reflected IPv6 Extension Header Data (13)
    // TLVs. "If ... TLVs are not received in this order, the Session-
    // Reflector MUST return these TLVs with the Conformant Reflected Packet
    // STAMP TLV flag set to 1 ... but without copying any data."
    use crate::tlv::{ReflectedFixedHdrTlv, ReflectedIpv6ExtHdrTlv};

    // Reversed order: 13 (ext hdr) BEFORE 14 (fixed hdr).
    let mut list = TlvList::new();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.push(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    // Data that WOULD match if the TLVs were processed normally.
    let ext_blob = [0x00u8, 0x00, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25];
    let fixed: Vec<u8> = (10u8..30).collect();
    list.process_reflected_headers(Some(&fixed), Some(&ext_blob));

    for tlv in list.non_hmac_tlvs() {
        assert!(
            tlv.flags.conformant_reflected,
            "out-of-order header TLV must get the C flag"
        );
        assert!(
            tlv.value.iter().all(|&b| b == 0),
            "out-of-order header TLV must not have data copied in"
        );
    }
}

#[test]
fn test_reflected_headers_in_order_processed_normally() {
    // The complement of the §6.3 check: with 14 correctly before 13,
    // both TLVs are processed and copied normally (no false C flag).
    use crate::tlv::{ReflectedFixedHdrTlv, ReflectedIpv6ExtHdrTlv};

    let mut list = TlvList::new();
    list.push(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw())
        .unwrap();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    let ext_blob = [0x00u8, 0x00, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25];
    let fixed: Vec<u8> = (10u8..30).collect();
    list.process_reflected_headers(Some(&fixed), Some(&ext_blob));

    let tlvs = list.non_hmac_tlvs();
    assert!(!tlvs[0].flags.conformant_reflected, "in-order 14 processed");
    assert!(!tlvs[1].flags.conformant_reflected, "in-order 13 processed");
    assert_eq!(&tlvs[0].value[4..], &fixed[4..], "14 reflected");
    assert_eq!(&tlvs[1].value[8..], &ext_blob[8..], "13 reflected");
}

#[test]
fn test_reflected_ipv6_ext_hdr_populated_when_captured() {
    // ext-hdr-26 §4.2 rule 1: a zero Requested gets the header's first 8
    // octets; Reflected = captured[8..].
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());

    // Destination Options header: NextHeader=60, HdrExtLen=0, 6 body bytes.
    let captured_ext = vec![60u8, 0u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    list.process_reflected_headers(Some(&[]), Some(&captured_ext));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(
        &tlv.value[..8],
        &captured_ext[..8],
        "zero Requested filled in"
    );
    assert_eq!(
        &tlv.value[8..],
        &captured_ext[8..],
        "Reflected = header[8..]"
    );
    assert!(!tlv.flags.conformant_reflected);
}

#[test]
fn test_reflected_ipv6_ext_hdr_empty_capture_sets_c_flag() {
    // ext-hdr-26 §4.1: IPv4 path or IPv6 without ext headers has no header to
    // reflect, so the reflector "cannot use it to reflect any received IPv6
    // extension header" → C flag.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());

    list.process_reflected_headers(Some(&[0x45]), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 8, "advertised capacity preserved");
    assert!(tlv.flags.conformant_reflected, "no ext headers → C flag");
    assert!(!tlv.is_unrecognized(), "U flag must NOT be set");
}

#[test]
fn test_reflected_ipv6_ext_hdr_c_flag_when_backend_cant_capture() {
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());

    list.process_reflected_headers(None, None);

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 8, "advertised capacity preserved");
    assert!(tlv.flags.conformant_reflected, "None capture → C flag");
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_reflected_ipv6_ext_hdr_incomplete_capture_sets_c_flag() {
    // A blob shorter than one valid ext-header record (HdrExtLen=0 →
    // 8 octets, but only 4 present) yields no parseable record → C flag.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());

    let captured = vec![60u8, 0u8, 0xAA, 0xBB]; // 4 bytes < 8-byte record
    list.process_reflected_headers(Some(&[]), Some(&captured));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 8, "capacity preserved");
    assert!(tlv.flags.conformant_reflected, "no valid record → C flag");
    assert!(!tlv.is_unrecognized());
}

#[test]
fn nested_atomic_fragments_preserve_reserved_octets_and_record_boundaries() {
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let fixed = |next| {
        let mut bytes = vec![0; 40];
        bytes[0] = 0x60;
        bytes[6] = next;
        bytes
    };
    // Outer Fragment -> IPv6 -> Destination Options -> Fragment -> UDP.
    // The reserved byte covers every possible apparent Hdr Ext Len.
    let layers = [fixed(44), fixed(60)];
    for reserved in 0..=u8::MAX {
        let records = [
            [41, reserved, 0, 0, 1, 2, 3, 4],
            [44, 0, 1, 4, 0, 0, 0, 0],
            [17, reserved, 0, 0, 5, 6, 7, 8],
        ];
        let mut list = TlvList::new();
        for _ in &records {
            list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
                .unwrap();
        }
        list.clear_reflector_flags();
        // Fixed header disclosure is independent of parsing the chain.
        list.process_reflected_headers_with_policy(
            Some(&layers),
            Some(&records.concat()),
            false,
            true,
        );
        for (tlv, record) in list.non_hmac_tlvs().iter().zip(records) {
            assert!(!tlv.flags.conformant_reflected, "reserved={reserved}");
            assert_eq!(tlv.value, record);
        }
    }
}

#[test]
fn incomplete_extension_chain_never_exposes_a_valid_prefix() {
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut fixed = vec![0; 40];
    fixed[0] = 0x60;
    fixed[6] = 60;
    let layers = [fixed];
    let request = ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw();
    let chain = [44, 0, 1, 4, 0, 0, 0, 0, 17, 0, 0, 0, 1, 2, 3, 4];
    for end in 8..chain.len() {
        for fixed in [Some(layers.as_slice()), None] {
            // Ancillary capture omits Fragment headers. Without the fixed
            // layer we can only detect a partial record if some bytes remain.
            if fixed.is_none() && end == 8 {
                continue;
            }
            let mut list = list_with_cleared(request.clone());
            list.process_reflected_headers_multi(fixed, Some(&chain[..end]));
            let tlv = &list.non_hmac_tlvs()[0];
            assert!(tlv.flags.conformant_reflected, "end={end}");
            assert_eq!(tlv.value, request.value);
        }
    }
}

#[test]
fn raw_capture_rejects_unmatched_layers_and_unusable_fragment_chains() {
    let mut fixed = vec![0; 40];
    fixed[0] = 0x60;
    fixed[6] = 44;
    for invalid in [
        [17, 0, 0, 1, 0, 0, 0, 0], // More fragments.
        [17, 0, 0, 8, 0, 0, 0, 0], // Nonzero offset.
        [41, 0, 0, 0, 0, 0, 0, 0], // Missing inner IPv6 layer.
        [51, 0, 0, 0, 0, 0, 0, 0], // Unsupported AH.
    ] {
        assert!(parse_ext_header_records(std::slice::from_ref(&fixed), &invalid).is_none());
    }
    let fragment = [17, 0, 0, 6, 0, 0, 0, 0]; // Only reserved bits set.
    assert_eq!(
        parse_ext_header_records(std::slice::from_ref(&fixed), &fragment),
        Some(vec![fragment.as_slice()])
    );
    assert!(
        parse_ext_header_records(std::slice::from_ref(&fixed), &[fragment, fragment].concat())
            .is_none()
    );
    assert!(
        parse_ext_header_records(&[fixed.clone(), fixed], &[fragment, fragment].concat()).is_none()
    );
}

#[test]
fn test_reflected_ipv6_ext_hdr_length_smaller_than_record_sets_c_flag() {
    // A request Length (4) smaller than the minimum ext-header record
    // (8 octets) can never length-match → C flag. (Values are never truncated.)
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(4).to_raw());

    let captured = vec![60u8, 0u8, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    list.process_reflected_headers(Some(&[]), Some(&captured));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 4);
    assert!(tlv.flags.conformant_reflected, "length mismatch → C flag");
}

#[test]
fn test_reflected_ipv6_ext_hdr_selector_matches_specific_header() {
    // ext-hdr-26 §4.1 disambiguation: two extension headers of the SAME length
    // (both 8 bytes), differing only in body. A non-zero Requested field
    // must pick the matching one. Here the selector equals rec_b's first 8
    // on-wire octets, so the whole rec_b (Requested + Reflected) is conveyed.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let rec_a = [0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let rec_b = [0x3Cu8, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec_a);
    blob.extend_from_slice(&rec_b);

    // Selector = rec_b's first 8 on-wire bytes.
    let mut list = list_with_cleared(
        ReflectedIpv6ExtHdrTlv::request_with_selector(
            &[0x3C, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6],
            8,
        )
        .to_raw(),
    );
    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(
        &tlv.value[..8],
        &[0x3C, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6],
        "Requested preserved"
    );
    assert_eq!(
        &tlv.value[8..],
        &rec_b[8..],
        "Reflected = matched header[8..]"
    );
    assert_eq!(
        tlv.value,
        rec_b.to_vec(),
        "selector == rec_b[..8] → whole rec_b"
    );
    assert!(!tlv.flags.conformant_reflected);
}

#[test]
fn test_reflected_ipv6_ext_hdr_selector_no_match_sets_c_flag() {
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let blob = [0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];

    let mut list = list_with_cleared(
        ReflectedIpv6ExtHdrTlv::request_with_selector(&[0x3C, 0x00, 0xFF, 0xFF], 8).to_raw(),
    );
    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(tlv.value.len(), 8, "advertised capacity preserved");
    assert_eq!(
        &tlv.value[..8],
        &[0x3C, 0x00, 0xFF, 0xFF, 0, 0, 0, 0],
        "Requested preserved on failure"
    );
    assert!(
        tlv.flags.conformant_reflected,
        "no Requested match → C flag"
    );
    assert!(!tlv.is_unrecognized(), "U flag must NOT be set");
}

#[test]
fn test_reflected_ipv6_ext_hdr_selector_no_match_on_empty_capture_sets_c_flag() {
    // Non-zero Requested but no captured ext headers (IPv4 / no options):
    // the requested header isn't present → C flag.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(
        ReflectedIpv6ExtHdrTlv::request_with_selector(&[0x3C, 0x00, 0x01, 0x02], 8).to_raw(),
    );
    list.process_reflected_headers(Some(&[0x45]), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(tlv.flags.conformant_reflected);
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_reflected_ipv6_ext_hdr_zero_selector_does_not_concatenate() {
    // Captured headers are matched one at a time, never concatenated. A
    // 16-byte request against two 8-byte headers cannot length-match
    // (the positionally-paired first header is 8 bytes) → C flag.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let rec_a = [0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let rec_b = [0x00u8, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec_a);
    blob.extend_from_slice(&rec_b);

    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(16).to_raw());
    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(
        tlv.flags.conformant_reflected,
        "16-byte request vs 8-byte header → length mismatch → C flag"
    );
}

#[test]
fn test_reflected_headers_noop_when_no_tlvs() {
    // Packet with only Extra Padding: should not flag anything.
    let mut list = list_with_cleared(ExtraPaddingTlv::new_zeros(4).to_raw());

    list.process_reflected_headers(None, None);

    assert!(!list.non_hmac_tlvs()[0].is_unrecognized());
}

// --- draft-ietf-ippm-stamp-ext-hdr-26 semantics ---
// Type 13 has Requested(8); Type 14 has Requested(4). A matched header is
// copied whole: a nonzero selector already equals its first octets, and a
// zero one is filled with them (§4.2 and §6.2 rule 1). Failure is signalled
// with the C flag (Conformance), NOT the U flag, and the value is left as
// received.

#[test]
fn test_v13_fixed_hdr_zero_requested_filled_reflected_is_offset_4() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw());

    // Bytes 0,1,2,...,19 so we can see exactly which land where.
    let captured: Vec<u8> = (0u8..20).collect();
    list.process_reflected_headers(Some(&captured), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(
        &tlv.value[..4],
        &captured[..4],
        "zero Requested field (value[..4]) filled with the header's first 4 octets"
    );
    assert_eq!(
        &tlv.value[4..],
        &captured[4..],
        "Reflected field = header[4..]"
    );
    assert!(!tlv.flags.conformant_reflected, "success → no C flag");
    assert!(!tlv.is_unrecognized(), "success → no U flag");
}

#[test]
fn test_v13_fixed_hdr_none_capture_sets_c_flag_not_u() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw());

    list.process_reflected_headers(None, None);

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(tlv.flags.conformant_reflected, "None capture → C flag");
    assert!(!tlv.is_unrecognized(), "must NOT set the U flag");
    assert!(tlv.value.iter().all(|&b| b == 0), "value left as received");
}

#[test]
fn test_v13_fixed_hdr_length_mismatch_sets_c_flag_not_u() {
    use crate::tlv::ReflectedFixedHdrTlv;
    let mut list = list_with_cleared(ReflectedFixedHdrTlv::request_with_capacity(20).to_raw());

    let ipv6_header = vec![0x60u8; 40];
    list.process_reflected_headers(Some(&ipv6_header), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(tlv.flags.conformant_reflected, "length mismatch → C flag");
    assert!(!tlv.is_unrecognized());
    assert_eq!(tlv.value.len(), 20, "advertised length preserved");
    assert!(tlv.value.iter().all(|&b| b == 0), "value left as received");
}

#[test]
fn test_v13_ext_hdr_zero_selector_picks_first_length_match() {
    // Two extension headers of the SAME length (8 bytes). A zero Requested
    // field must pick the FIRST (positional) header, copy only its [8..].
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let rec_a = [0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let rec_b = [0x00u8, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec_a);
    blob.extend_from_slice(&rec_b);

    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());
    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(&tlv.value[..8], &rec_a[..8], "zero Requested filled in");
    assert_eq!(&tlv.value[8..], &rec_a[8..], "first header's [8..] copied");
    assert!(!tlv.flags.conformant_reflected);
}

#[test]
fn test_v13_ext_hdr_positional_pairing_two_tlvs_two_headers() {
    // 2 TLVs (both zero Requested, Length 8) ↔ 2 headers (8 bytes each),
    // paired in wire order: TLV[0] ↔ header[0], TLV[1] ↔ header[1].
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let rec0 = [0x3Cu8, 0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15];
    let rec1 = [0x00u8, 0x00, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec0);
    blob.extend_from_slice(&rec1);

    let mut list = TlvList::new();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlvs = list.non_hmac_tlvs();
    assert_eq!(&tlvs[0].value[8..], &rec0[8..], "1st TLV ↔ 1st header");
    assert_eq!(&tlvs[1].value[8..], &rec1[8..], "2nd TLV ↔ 2nd header");
    assert!(!tlvs[0].flags.conformant_reflected);
    assert!(!tlvs[1].flags.conformant_reflected);
}

#[test]
fn test_v13_ext_hdr_no_selector_match_sets_c_flag_not_u() {
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let blob = [0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let mut list = list_with_cleared(
        ReflectedIpv6ExtHdrTlv::request_with_selector(&[0x3C, 0x00, 0xFF, 0xFF], 8).to_raw(),
    );
    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(
        tlv.flags.conformant_reflected,
        "no Requested match → C flag"
    );
    assert!(!tlv.is_unrecognized(), "must NOT set U flag");
    assert_eq!(
        &tlv.value[..8],
        &[0x3C, 0x00, 0xFF, 0xFF, 0, 0, 0, 0],
        "Requested preserved on failure"
    );
}

#[test]
fn test_v13_ext_hdr_none_capture_sets_c_flag_not_u() {
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());

    list.process_reflected_headers(None, None);

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(tlv.flags.conformant_reflected, "None capture → C flag");
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_v13_ext_hdr_empty_capture_sets_c_flag() {
    // A Reflected IPv6 Ext Hdr TLV but no ext headers received (IPv4 path or
    // IPv6 without options): the reflector "cannot use it to reflect any
    // received IPv6 extension header" → C flag (ext-hdr-26 §4.1).
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());

    list.process_reflected_headers(Some(&[0x45]), Some(&[]));

    let tlv = &list.non_hmac_tlvs()[0];
    assert!(tlv.flags.conformant_reflected, "no ext headers → C flag");
    assert!(!tlv.is_unrecognized());
}

#[test]
fn test_v13_ext_hdr_zero_selector_first_fit_skips_length_mismatch() {
    // An 8-byte request must match the second captured header in
    // [16-byte HBH, 8-byte DestOpts] (ext-hdr-26 §4.2 rule 1).
    // Selection uses matching length, not the TLV's position alone.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    // 16-byte HBH record: NextHeader=0x3C, HdrExtLen=1 → (1+1)*8 = 16 bytes.
    let mut rec16 = vec![0x3Cu8, 0x01];
    rec16.resize(16, 0xAA);
    // 8-byte DestOpts record: NextHeader=0x3C, HdrExtLen=0 → 8 bytes.
    let rec8 = [0x3Cu8, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec16);
    blob.extend_from_slice(&rec8);

    let mut list = list_with_cleared(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw());
    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlv = &list.non_hmac_tlvs()[0];
    assert_eq!(&tlv.value[..8], &rec8[..8], "zero Requested filled in");
    assert_eq!(
        &tlv.value[8..],
        &rec8[8..],
        "8-byte header reflected via first-fit-by-length (not the 16-byte first header)"
    );
    assert!(
        !tlv.flags.conformant_reflected,
        "first-fit by length matched → no C flag"
    );
}

#[test]
fn test_v13_ext_hdr_zero_selector_first_fit_two_tlvs_reorder() {
    // Requests of lengths 8 then 16 match captured headers of lengths
    // 16 then 8 in reverse order, consuming each match once.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let mut rec16 = vec![0x3Cu8, 0x01];
    rec16.resize(16, 0xCC);
    let rec8 = [0x3Cu8, 0x00, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec16);
    blob.extend_from_slice(&rec8);

    let mut list = TlvList::new();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(16).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlvs = list.non_hmac_tlvs();
    assert_eq!(
        &tlvs[0].value[8..],
        &rec8[8..],
        "Length-8 TLV ↔ 8-byte header (first-fit by length)"
    );
    assert_eq!(
        &tlvs[1].value[8..],
        &rec16[8..],
        "Length-16 TLV ↔ 16-byte header (first-fit by length)"
    );
    assert!(
        !tlvs[0].flags.conformant_reflected,
        "8-byte match → no C flag"
    );
    assert!(
        !tlvs[1].flags.conformant_reflected,
        "16-byte match → no C flag"
    );
}

#[test]
fn test_v13_ext_hdr_zero_selector_same_length_pairs_in_order() {
    // ext-hdr-26 §4.2 rule 3: two same-length (8-byte) zero-selector
    // TLVs against two same-length but DISTINGUISHABLE headers must pair in
    // wire order (1st↔1st, 2nd↔2nd). First-fit-with-consumption preserves
    // this: TLV[0] consumes header index 0, TLV[1] then finds index 1.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let rec0 = [0x3Cu8, 0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15];
    let rec1 = [0x00u8, 0x00, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec0);
    blob.extend_from_slice(&rec1);

    let mut list = TlvList::new();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_capacity(8).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlvs = list.non_hmac_tlvs();
    assert_eq!(&tlvs[0].value[8..], &rec0[8..], "1st TLV ↔ 1st header");
    assert_eq!(&tlvs[1].value[8..], &rec1[8..], "2nd TLV ↔ 2nd header");
    assert!(!tlvs[0].flags.conformant_reflected);
    assert!(!tlvs[1].flags.conformant_reflected);
}

#[test]
fn test_v25_ext_hdr_ambiguous_selector_sets_c_without_consuming() {
    // A selective request matching two headers is rejected without copying either.
    use crate::tlv::ReflectedIpv6ExtHdrTlv;
    let sel = [0x3Cu8, 0x01, 0xAA, 0xBB, 0, 0, 0, 0];
    let rec0 = [
        0x3Cu8, 0x01, 0xAA, 0xBB, 0, 0, 0, 0, 0x10, 0x11, 0x12, 0x13, 1, 2, 3, 4,
    ];
    let rec1 = [
        0x3Cu8, 0x01, 0xAA, 0xBB, 0, 0, 0, 0, 0x20, 0x21, 0x22, 0x23, 5, 6, 7, 8,
    ];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec0);
    blob.extend_from_slice(&rec1);

    let mut list = TlvList::new();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_selector(&sel, 16).to_raw())
        .unwrap();
    list.push(ReflectedIpv6ExtHdrTlv::request_with_selector(&sel, 16).to_raw())
        .unwrap();
    list.clear_reflector_flags();

    list.process_reflected_headers(Some(&[]), Some(&blob));

    let tlvs = list.non_hmac_tlvs();
    for tlv in tlvs {
        assert_eq!(&tlv.value[..8], &sel);
        assert_eq!(&tlv.value[8..], &[0; 8]);
        assert!(tlv.flags.conformant_reflected);
    }
}

#[test]
fn test_set_reflected_control_c_flag() {
    let mut list = TlvList::new();
    list.push(ReflectedControlTlv::new(0, 2, 1_000).to_raw())
        .unwrap();

    assert!(!list.non_hmac_tlvs()[0].flags.conformant_reflected);

    list.set_reflected_control_c_flag();

    assert!(list.non_hmac_tlvs()[0].flags.conformant_reflected);
}
