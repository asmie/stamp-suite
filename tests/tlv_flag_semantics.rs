//! TLV flag tests through `process_stamp_packet` (RFC 8972, RFC 10052).
//! - U (0x80): unknown type, echoed unchanged.
//! - M (0x40): bad length or parser-detected structural error; field range
//!   violations do not necessarily require M.
//! - I (0x20): failed TLV HMAC; set on every TLV and echo the packet.
//! - C (0x10): Type 12 parameters could not be honored. ext-hdr-26 also
//!   uses C for Type 13 and Extension Header Control sub-TLVs.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[path = "common/context.rs"]
mod context;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;
#[path = "common/wire_mode.rs"]
mod wire_mode;
use wire_mode::{Mode, KEY};

use stamp_suite::crypto::HmacKey;
use stamp_suite::packets::PacketUnauthenticated;
use stamp_suite::receiver::{
    process_stamp_packet, CapturedHeaders, ProcessingContext, UNAUTH_BASE_SIZE,
};
use stamp_suite::tlv::{
    ClassOfServiceTlv, ExtraPaddingTlv, RawTlv, ReflectedIpv6ExtHdrTlv, ReturnPathAction,
    ReturnPathTlv, TlvFlags, TlvList, TlvType, TypedTlv, TLV_HEADER_SIZE,
};

// ---------------------------------------------------------------------------
// Helpers

fn src() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 12345)
}

fn make_ctx<'a>(hmac_key: Option<&'a HmacKey>) -> ProcessingContext<'a> {
    ProcessingContext {
        hmac_key,
        verify_tlv_hmac: hmac_key.is_some(),
        ..context::reflector_context()
    }
}

/// Builds an unauth STAMP packet (seq=1) with the supplied raw TLV chain.
fn build_unauth_packet(tlv_bytes: &[u8]) -> Vec<u8> {
    let base = PacketUnauthenticated {
        sequence_number: 1,
        timestamp: 0,
        error_estimate: 0,
        ssid: 0,
        mbz: [0; 28],
    };
    let mut data = base.to_bytes().to_vec();
    data.extend_from_slice(tlv_bytes);
    data
}

/// Reflects an unauth packet end-to-end and returns the parsed echoed TLV
/// list from the response.
fn reflect_unauth(packet: &[u8], ctx: &ProcessingContext) -> TlvList {
    let response = process_stamp_packet(packet, src(), 64, false, ctx)
        .expect("reflector should produce a response");
    TlvList::parse(&response.data[UNAUTH_BASE_SIZE..])
        .expect("response TLV chain must be parseable")
}

/// Build a single TLV chain (header + value), with optional sender-side flag
/// byte. RFC 8972 §4 says senders set U=1, M=0, I=0; that's what the
/// `RawTlv::new`-constructed bytes already do.
fn tlv_to_chain(tlv: &RawTlv) -> Vec<u8> {
    tlv.to_bytes()
}

// ---------------------------------------------------------------------------
// TlvFlags wire-format unit tests: pin the bit positions.

#[test]
fn tlv_flags_wire_bit_positions() {
    // RFC 8972 §4 + RFC 10052 §6.2.
    // U=bit0=0x80, M=bit1=0x40, I=bit2=0x20, C=bit3=0x10.
    assert_eq!(
        TlvFlags {
            unrecognized: true,
            ..Default::default()
        }
        .to_byte(),
        0x80,
        "U flag must serialise to 0x80"
    );
    assert_eq!(
        TlvFlags {
            malformed: true,
            ..Default::default()
        }
        .to_byte(),
        0x40,
        "M flag must serialise to 0x40"
    );
    assert_eq!(
        TlvFlags {
            integrity_failed: true,
            ..Default::default()
        }
        .to_byte(),
        0x20,
        "I flag must serialise to 0x20"
    );
    assert_eq!(
        TlvFlags {
            conformant_reflected: true,
            ..Default::default()
        }
        .to_byte(),
        0x10,
        "C flag must serialise to 0x10"
    );
}

#[test]
fn tlv_flags_round_trip_each_bit_set() {
    for byte in [0x00, 0x80, 0x40, 0x20, 0x10, 0xF0] {
        let flags = TlvFlags::from_byte(byte);
        assert_eq!(
            flags.to_byte(),
            byte,
            "round-trip mismatch for 0x{byte:02x}"
        );
    }
}

// ---------------------------------------------------------------------------
// U-flag: unknown TLV types are echoed with U set.

#[test]
fn u_flag_set_on_unknown_tlv_type() {
    // Type 100 is not assigned in our TlvType enum → parsed as Unknown(100).
    let raw = RawTlv::new(TlvType::Unknown(100), vec![0, 0, 0, 0]);
    let chain = tlv_to_chain(&raw);

    let packet = build_unauth_packet(&chain);
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::Unknown(100)))
        .expect("echoed unknown TLV must survive round-trip");
    assert!(
        echoed.is_unrecognized(),
        "unknown TLV type must come back with U-flag set"
    );
    assert!(!echoed.is_malformed(), "valid-length unknown ≠ malformed");
    assert!(!echoed.is_integrity_failed(), "no HMAC → I must be clear");
}

#[test]
fn u_flag_set_on_reserved_type_zero() {
    // Type 0 is "Reserved", so also unknown to a conformant receiver.
    let raw = RawTlv::new(TlvType::Reserved, vec![0, 0, 0, 0]);
    let chain = tlv_to_chain(&raw);

    let packet = build_unauth_packet(&chain);
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = &parsed.non_hmac_tlvs()[0];
    assert!(
        echoed.is_unrecognized(),
        "reserved Type 0 must come back with U-flag set"
    );
}

// ---------------------------------------------------------------------------
// M-flag: length mismatches and parser-detected structural errors.

#[test]
fn m_flag_set_on_cos_wrong_length() {
    // CoS is a fixed 4-byte Value; sending 2 bytes is malformed.
    let raw = RawTlv::new(TlvType::ClassOfService, vec![0, 0]);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ClassOfService))
        .expect("CoS TLV must be echoed even when malformed");
    assert!(echoed.is_malformed(), "wrong-length CoS must have M set");
}

#[test]
fn m_flag_set_on_truncated_tlv() {
    // Append a TLV header that claims 16 bytes of Value but only supplies 4.
    // The reflector echoes the (still-malformed) TLV byte-exactly with M=1
    // per RFC 8972 §4; parsing the response requires the lenient parser
    // since the wire is, by construction, still malformed.
    let mut chain = Vec::new();
    chain.push(0); // flags
    chain.push(TlvType::ExtraPadding.to_byte()); // type
    chain.extend_from_slice(&16u16.to_be_bytes()); // claimed length
    chain.extend_from_slice(&[0xAA; 4]); // truncated value

    let packet = build_unauth_packet(&chain);
    let ctx = make_ctx(None);
    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("reflector must still echo a malformed TLV (RFC 8972 §4.8)");
    let (parsed, any_malformed) = TlvList::parse_lenient(&response.data[UNAUTH_BASE_SIZE..]);

    let (_u, m, _i) = parsed.count_error_flags();
    assert!(
        m >= 1 || any_malformed,
        "truncated TLV must produce an M-flagged echo or be flagged as malformed by the parser"
    );
}

#[test]
fn m_flag_set_on_wrong_length_micro_session_id() {
    // Micro-session ID is a fixed 4-byte Value; 8 bytes is malformed.
    let raw = RawTlv::new(TlvType::MicroSessionId, vec![0; 8]);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::MicroSessionId))
        .expect("Micro-session ID TLV must be echoed");
    assert!(
        echoed.is_malformed(),
        "wrong-length Micro-session ID must have M set"
    );
}

#[test]
fn valid_cos_does_not_set_m_flag() {
    // Negative control: a well-formed CoS TLV must come back with M clear.
    let cos = ClassOfServiceTlv {
        dscp1: 46,
        ecn1: 2,
        dscp2: 0,
        ecn2: 0,
        rpd: 0,
        rpe: 0,
    };
    let raw = cos.to_raw();
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ClassOfService))
        .expect("valid CoS must be present in response");
    assert!(
        !echoed.is_malformed(),
        "well-formed CoS must NOT have M set"
    );
}

#[test]
fn cos_tlv_reflector_fills_ec2_rpd_rpe_at_draft_positions() {
    // Byte-exact pin of draft-ietf-bpm-stamp-cos-ecn-00 §3.2 reflector
    // behaviour on the RFC 8972 §4.4 wire layout: DSCP2/EC2 copied from the
    // received IP header, RPD=0b00 (no policy rejection), RPE=0b11 (reply
    // ECN set to EC1). Sender requests DSCP1=46, EC1=2; the reflector
    // ingress sees DSCP=10, ECN=1:
    //   byte0 = 46<<2 | (10 >> 4)        = 0xB8
    //   byte1 = (10 & 0xF)<<4 | 1<<2 | 0 = 0xA4
    //   byte2 = 2<<6 | 0b11<<4           = 0xB0
    let cos = ClassOfServiceTlv::new(46, 2);
    let packet = build_unauth_packet(&cos.to_raw().to_bytes());
    let mut ctx = make_ctx(None);
    ctx.received_dscp = 10;
    ctx.received_ecn = 1;

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("CoS packet must be reflected");
    let value_start = UNAUTH_BASE_SIZE + TLV_HEADER_SIZE;
    let value = &response.data[value_start..value_start + 4];
    assert_eq!(
        value,
        &[0xB8, 0xA4, 0xB0, 0x00],
        "echoed CoS value must follow the RFC 8972 + draft-ietf-bpm-stamp-cos-ecn-00 bit layout"
    );
}

/// RFC8972-4.4-8 / RFC8972-6-3 / cos-ecn-3.2-3: a DSCP1 the admission policy
/// refuses must be reported as a policy rejection (RPD=0b01) rather than
/// applied. Same wire layout as the permitted case above, so the byte-exact
/// comparison isolates the RPD field.
#[test]
fn cos_tlv_refused_dscp_reports_policy_rejection() {
    use stamp_suite::cos_policy::{CosAdmissionPolicy, DscpSet, EcnSet};

    // Policy permits 0 and 34, but the sender asks for 46.
    let policy =
        CosAdmissionPolicy::new(DscpSet::parse("0,34").unwrap(), EcnSet::all(), Vec::new());
    let cos = ClassOfServiceTlv::new(46, 2);
    let packet = build_unauth_packet(&cos.to_raw().to_bytes());
    let mut ctx = make_ctx(None);
    ctx.received_dscp = 10;
    ctx.received_ecn = 1;
    ctx.cos_policy = &policy;

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("a refused CoS request is still reflected");
    let value_start = UNAUTH_BASE_SIZE + TLV_HEADER_SIZE;
    let value = &response.data[value_start..value_start + 4];

    // byte0/byte1 are unchanged from the permitted case (DSCP1 is echoed as
    // received, DSCP2/EC2 report the ingress); only RPD moves 0b00 → 0b01.
    //   byte1 = (10 & 0xF)<<4 | 1<<2 | 0b01 = 0xA5
    assert_eq!(
        value,
        &[0xB8, 0xA5, 0xB0, 0x00],
        "a refused DSCP1 must set RPD=0b01 and change nothing else"
    );

    assert_ne!(response.data[UNAUTH_BASE_SIZE] & 0x10, 0);
    // And the reflector must not ask the backend to apply the refused value:
    // neither candidate is permitted, so choose the lowest allowed DSCP.
    assert_eq!(
        response.cos_request,
        Some((0, 2)),
        "the reply must use a permitted third DSCP"
    );
}

/// cos-ecn-3.2-6: a refused EC1 must force the reply's ECN to Not-ECT and
/// report RPE=0b10 ("unable to set the reply's ECN to EC1").
#[test]
fn cos_tlv_refused_ecn_forces_not_ect() {
    use stamp_suite::cos_policy::{CosAdmissionPolicy, DscpSet, EcnSet};

    // ECT(0)=2 is refused; DSCP is unrestricted.
    let policy = CosAdmissionPolicy::new(DscpSet::all(), EcnSet::parse("0,1").unwrap(), Vec::new());
    let cos = ClassOfServiceTlv::new(46, 2);
    let packet = build_unauth_packet(&cos.to_raw().to_bytes());
    let mut ctx = make_ctx(None);
    ctx.received_dscp = 10;
    ctx.received_ecn = 1;
    ctx.cos_policy = &policy;

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("a refused CoS request is still reflected");
    let value_start = UNAUTH_BASE_SIZE + TLV_HEADER_SIZE;
    let value = &response.data[value_start..value_start + 4];

    //   byte2 = 2<<6 | 0b10<<4 = 0xA0  (RPE 0b11 → 0b10)
    assert_eq!(
        value,
        &[0xB8, 0xA4, 0xA0, 0x00],
        "a refused EC1 must set RPE=0b10 and leave RPD alone"
    );
    assert_eq!(
        response.cos_request,
        Some((46, 0)),
        "the refused EC1 must be replaced by Not-ECT for the wire"
    );
}

/// The destination-scoped form: the same request is permitted or refused
/// depending on where the reply is going (draft-ietf-bpm-stamp-cos-ecn-00 §3.2's "policy ...
/// configured for specific destination addresses or networks").
#[test]
fn cos_tlv_destination_scoped_policy_decides_per_peer() {
    use stamp_suite::cos_policy::{parse_destination_rule, CosAdmissionPolicy, DscpSet, EcnSet};

    // Globally nothing is permitted; 127.0.0.0/8 may use 46.
    let rule = parse_destination_rule("127.0.0.0/8=46").unwrap();
    let policy = CosAdmissionPolicy::new(DscpSet::none(), EcnSet::all(), vec![rule]);

    let cos = ClassOfServiceTlv::new(46, 2);
    let packet = build_unauth_packet(&cos.to_raw().to_bytes());
    let value_start = UNAUTH_BASE_SIZE + TLV_HEADER_SIZE;

    // The reply destination is `packet_addr_info.src_addr`, so build a
    // context whose observed source is the peer being tested.
    let permitted_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 5)), 12345);
    let mut ctx = make_ctx(None);
    ctx.received_dscp = 10;
    ctx.received_ecn = 1;
    ctx.cos_policy = &policy;
    ctx.packet_addr_info = Some(stamp_suite::tlv::PacketAddressInfo {
        src_addr: permitted_peer.ip(),
        src_port: permitted_peer.port(),
        dst_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        dst_port: 862,
        src_mac: None,
    });
    let response =
        process_stamp_packet(&packet, permitted_peer, 64, false, &ctx).expect("reflected");
    assert_eq!(
        response.data[value_start + 1] & 0b11,
        0b00,
        "inside the permitted prefix, RPD must stay 0b00"
    );

    // A peer outside the rule falls back to the (empty) global set.
    let refused_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), 12345);
    ctx.packet_addr_info = Some(stamp_suite::tlv::PacketAddressInfo {
        src_addr: refused_peer.ip(),
        src_port: refused_peer.port(),
        dst_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        dst_port: 862,
        src_mac: None,
    });
    let response = process_stamp_packet(&packet, refused_peer, 64, false, &ctx).expect("reflected");
    // An empty set still answers, on the Default PHB with RPD=0b01 and C.
    assert_ne!(
        response.return_path_action,
        stamp_suite::tlv::ReturnPathAction::SuppressReply
    );
    assert_eq!(response.data[value_start + 1] & 0b11, 0b01);
    assert_ne!(response.data[UNAUTH_BASE_SIZE] & TlvFlags::C, 0);
    assert_eq!(response.cos_request, Some((0, 2)));
}

// ---------------------------------------------------------------------------
// Kernel timestamp seams: T2 override and per-direction method reporting.

#[test]
fn kernel_rx_timestamp_overrides_t2() {
    // When the backend supplies a kernel receive timestamp, the reflected
    // packet's Receive Timestamp field (bytes 16..24, RFC 8762 §4.3.1) must
    // carry it verbatim instead of a fresh userspace timestamp.
    let packet = build_unauth_packet(&[]);
    let mut ctx = make_ctx(None);
    ctx.rx_timestamp = Some(0x1122_3344_5566_7788);

    let response =
        process_stamp_packet(&packet, src(), 64, false, &ctx).expect("packet must be reflected");
    let t2 = u64::from_be_bytes(response.data[16..24].try_into().unwrap());
    assert_eq!(t2, 0x1122_3344_5566_7788);
}

#[test]
fn timestamp_info_current_t3_is_software_even_after_hardware_follow_up() {
    use stamp_suite::tlv::{SyncSource, TimestampInfoTlv, TimestampMethod};

    let tlv = TimestampInfoTlv::new(SyncSource::Ntp, TimestampMethod::SwLocal).to_raw();

    // The ingress and egress methods describe different timestamps.
    let mut ctx = make_ctx(None);
    ctx.rx_method = TimestampMethod::HwAssist;
    ctx.last_reflection_method = TimestampMethod::SwLocal;
    let parsed = reflect_unauth(&build_unauth_packet(&tlv.to_bytes()), &ctx);
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::TimestampInfo))
        .expect("Timestamp Info echoed");
    assert_eq!(
        echoed.value[3],
        TimestampMethod::SwLocal.to_byte(),
        "current T3 is generated in software"
    );

    // A hardware timestamp for the previous reply does not change current T3.
    let mut ctx = make_ctx(None);
    ctx.rx_method = TimestampMethod::HwAssist;
    ctx.last_reflection_method = TimestampMethod::HwAssist;
    let parsed = reflect_unauth(&build_unauth_packet(&tlv.to_bytes()), &ctx);
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::TimestampInfo))
        .expect("Timestamp Info echoed");
    assert_eq!(echoed.value[1], TimestampMethod::HwAssist.to_byte());
    assert_eq!(echoed.value[3], TimestampMethod::SwLocal.to_byte());
}

#[test]
fn follow_up_telemetry_reports_tx_method() {
    use stamp_suite::tlv::{FollowUpTelemetryTlv, TimestampMethod, TypedTlv as _};

    let tlv = FollowUpTelemetryTlv::new().to_raw();
    let mut ctx = make_ctx(None);
    ctx.last_reflection = Some((7, 999));
    ctx.last_reflection_method = TimestampMethod::HwAssist;

    let parsed = reflect_unauth(&build_unauth_packet(&tlv.to_bytes()), &ctx);
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::FollowUpTelemetry))
        .expect("FUT echoed");
    assert_eq!(
        echoed.value[12],
        TimestampMethod::HwAssist.to_byte(),
        "FUT mode byte must report the reflector's TX timestamp method"
    );
}

// ---------------------------------------------------------------------------
// I-flag: HMAC TLV verification failure marks all TLVs.

#[test]
fn i_flag_set_on_corrupted_tlv_hmac() {
    // CoS + deliberately-wrong HMAC TLV. RFC 8972 §4.8 says the packet is
    // still echoed; all TLVs come back with I set.
    let key = HmacKey::new(vec![0x42; 32]).expect("test key");

    let cos = ClassOfServiceTlv {
        dscp1: 0,
        ecn1: 0,
        dscp2: 0,
        ecn2: 0,
        rpd: 0,
        rpe: 0,
    }
    .to_raw();

    let mut tlvs = Vec::new();
    tlvs.extend_from_slice(&cos.to_bytes());
    let bogus_hmac = RawTlv::new(TlvType::Hmac, vec![0xFF; 16]);
    tlvs.extend_from_slice(&bogus_hmac.to_bytes());

    let packet = build_unauth_packet(&tlvs);
    let ctx = make_ctx(Some(&key));
    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("packet must still be echoed even on HMAC failure (RFC 8972 §4.8)");
    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).expect("response must parse");

    // Every TLV (including the HMAC TLV) must carry I=1.
    let (_u, _m, i) = parsed.count_error_flags();
    assert!(
        i >= 2,
        "all echoed TLVs must have I-flag set on HMAC failure; got {i}"
    );
}

#[test]
fn i_flag_not_set_on_valid_tlv_hmac() {
    // Negative control: with a correct HMAC over the TLV chain, I stays
    // clear on every echoed TLV. HMAC input format per RFC 8972 §4.8 is
    // sequence_number_bytes (4) || preceding (non-HMAC) TLV bytes.
    let key = HmacKey::new(vec![0x11; 32]).expect("test key");

    let cos = ClassOfServiceTlv {
        dscp1: 0,
        ecn1: 0,
        dscp2: 0,
        ecn2: 0,
        rpd: 0,
        rpe: 0,
    }
    .to_raw();
    let cos_bytes = cos.to_bytes();

    let seq_bytes = 1u32.to_be_bytes();
    let mut hmac_input = Vec::new();
    hmac_input.extend_from_slice(&seq_bytes);
    hmac_input.extend_from_slice(&cos_bytes);
    let digest = key.compute(&hmac_input);
    let hmac_tlv = RawTlv::new(TlvType::Hmac, digest.to_vec());

    let mut tlvs = Vec::new();
    tlvs.extend_from_slice(&cos_bytes);
    tlvs.extend_from_slice(&hmac_tlv.to_bytes());

    let packet = build_unauth_packet(&tlvs);
    let ctx = make_ctx(Some(&key));
    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("valid HMAC packet must be reflected");
    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).expect("response must parse");

    let (_u, _m, i) = parsed.count_error_flags();
    assert_eq!(i, 0, "valid HMAC must leave I clear on every echoed TLV");
}

// ---------------------------------------------------------------------------
// C-flag: Reflected Test Packet Control non-conformance signal.

#[test]
fn c_flag_set_when_reflected_control_request_exceeds_local_caps() {
    // Type 12 wire format (RFC 10052 §3, minimum 12 octets):
    //   length_of_reflected_packet (u16) | number_of_reflected_packets (u16)
    //   | interval_nanoseconds (u32) | one placeholder sub-TLV header (4 zero
    //   octets) so the value field reaches the mandatory 12-octet floor.
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&0u16.to_be_bytes()); // length: don't request padding
    value.extend_from_slice(&1000u16.to_be_bytes()); // count: well above cap
    value.extend_from_slice(&1_000_000u32.to_be_bytes()); // interval: 1 ms
    value.extend_from_slice(&[0u8; 4]); // 4-byte sub-TLV placeholder (flags=0, type=0, length=0)

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Reflected Control TLV must be echoed");
    let flags_byte = echoed.flags.to_byte();
    assert_eq!(
        flags_byte & 0x10,
        0x10,
        "C flag (0x10) must be set when the requested count is clamped; flags=0x{flags_byte:02x}"
    );
}

#[test]
fn c_flag_clear_when_reflected_control_request_within_caps() {
    // Request 2 packets, 1 ms apart: within the context's cap of 16. The
    // 12-byte minimum is honoured by the placeholder sub-TLV header below.
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&0u16.to_be_bytes()); // length
    value.extend_from_slice(&2u16.to_be_bytes()); // count: 2
    value.extend_from_slice(&1_000_000u32.to_be_bytes()); // interval
    value.extend_from_slice(&[0u8; 4]); // sub-TLV placeholder

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Reflected Control TLV must be echoed");
    let flags_byte = echoed.flags.to_byte();
    assert_eq!(
        flags_byte & 0x10,
        0x00,
        "C flag must be clear for a conformant request; flags=0x{flags_byte:02x}"
    );
}

#[test]
fn reflected_control_disabled_by_default_emits_no_extra_copies() {
    // With reflected_control_max_count = 0 (the production default), a Type 12
    // request must not amplify: zero extra copies, and the TLV is echoed with
    // U set, as by a reflector without Type 12 support.
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&0u16.to_be_bytes()); // length
    value.extend_from_slice(&8u16.to_be_bytes()); // count: 8 reply packets
    value.extend_from_slice(&1_000_000u32.to_be_bytes()); // interval
    value.extend_from_slice(&[0u8; 4]); // sub-TLV placeholder

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let mut ctx = make_ctx(None);
    ctx.reflected_control_max_count = 0; // disabled (production default)

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("reflector should still produce the single normal reply");

    // No amplification: either no behavior recorded, or zero extra copies.
    let extra = response.reflected_control.map_or(0, |b| b.extra_copies);
    assert_eq!(
        extra, 0,
        "disabled reflector must emit no extra reply packets"
    );

    // A disabled reflector acts as one without Type 12 support: U, not C.
    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..])
        .expect("response TLV chain must be parseable");
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Reflected Control TLV must be echoed");
    assert_eq!(
        echoed.flags.to_byte() & 0x90,
        0x80,
        "disabled Type 12 must be flagged U, not C"
    );
}

// ---------------------------------------------------------------------------
// RFC 10052 §3 processing rules.

/// Builds the 12-octet Type 12 value: length | count | interval plus the
/// 4-byte placeholder sub-TLV header that pads to the mandatory 12-octet
/// floor.
fn reflected_control_value(length: u16, count: u16, interval_ns: u32) -> Vec<u8> {
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&length.to_be_bytes());
    value.extend_from_slice(&count.to_be_bytes());
    value.extend_from_slice(&interval_ns.to_be_bytes());
    value.extend_from_slice(&[0u8; 4]);
    value
}

/// Builds a Type 12 value with `n` IPv6 Extension Header Control sub-TLVs
/// (draft-ietf-ippm-stamp-ext-hdr-26 §5.1) appended after the fixed fields:
/// each is flags=0, type=12, length=0.
fn reflected_control_value_with_ext_hdr_controls(
    length: u16,
    count: u16,
    interval_ns: u32,
    n: usize,
) -> Vec<u8> {
    let mut value = Vec::with_capacity(8 + 4 * n);
    value.extend_from_slice(&length.to_be_bytes());
    value.extend_from_slice(&count.to_be_bytes());
    value.extend_from_slice(&interval_ns.to_be_bytes());
    for _ in 0..n {
        value.extend_from_slice(&[0x00, 12, 0x00, 0x00]);
    }
    value
}

/// Returns the echoed Type 12 TLV's value from a reflected response.
fn echoed_reflected_control_value(response_data: &[u8]) -> Vec<u8> {
    let parsed = TlvList::parse(&response_data[UNAUTH_BASE_SIZE..]).expect("parse");
    parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 echoed")
        .value
        .clone()
}

#[test]
fn reflected_control_single_ext_hdr_control_sets_c_on_subtlv() {
    // draft-ietf-ippm-stamp-ext-hdr-26 §5.1 rule 4: a single IPv6 Extension
    // Header Control sub-TLV asks the reflector to ADD matching IPv6 extension
    // headers to its OWN reply. Neither backend can, so the C flag MUST be set
    // in the sub-TLV's Sub-TLV Flags (not on the parent Type 12 TLV flags).
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value_with_ext_hdr_controls(0, 2, 1_000_000, 1),
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("request with ext-hdr-control sub-TLV must be reflected");
    let behavior = response
        .reflected_control
        .expect("behavior must be recorded");
    assert!(
        behavior.suppress_reply_ext_headers,
        "single sub-TLV presence recorded"
    );
    assert_eq!(behavior.extra_copies, 1, "count must still be honoured");

    let value = echoed_reflected_control_value(&response.data);
    // Sub-TLV Flags byte is the first octet after the 8-byte fixed fields.
    assert_eq!(
        value[8] & 0x10,
        0x10,
        "C flag MUST be set in the sub-TLV Flags (rule 4)"
    );

    // The C flag lives in the Sub-TLV Flags, NOT the parent Type 12 TLV flags.
    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).expect("parse");
    let flags = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 echoed")
        .flags
        .to_byte();
    assert_eq!(
        flags & 0x90,
        0x00,
        "parent Type 12 TLV flags: U and C must both be clear"
    );
}

#[test]
fn reflected_control_duplicate_ext_hdr_control_sets_c_on_all_copies() {
    // draft-ietf-ippm-stamp-ext-hdr-26 §5.1 cardinality rule: more than one
    // IPv6 Extension Header Control sub-TLV is a violation; the C flag MUST be
    // set in the Sub-TLV Flags of EVERY offending copy.
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value_with_ext_hdr_controls(0, 2, 1_000_000, 2),
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("packet with duplicate sub-TLVs must still be reflected");

    let value = echoed_reflected_control_value(&response.data);
    // Two sub-TLVs at offsets 8 and 12; both Flags bytes must carry C.
    assert_eq!(value[8] & 0x10, 0x10, "1st offending copy → C flag");
    assert_eq!(value[12] & 0x10, 0x10, "2nd offending copy → C flag");

    // Cardinality violation is not treated as an actionable one-way request.
    let behavior = response
        .reflected_control
        .expect("behavior must be recorded");
    assert!(
        !behavior.suppress_reply_ext_headers,
        "duplicate sub-TLVs are not actionable"
    );
}

#[test]
fn reflected_control_one_way_mode_defaults_off() {
    // Without the sub-TLV no Extension Header Control request is recorded
    // (the default unidirectional type, draft-ietf-ippm-stamp-ext-hdr-26 §5.2).
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(0, 2, 1_000_000),
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("plain request must be reflected");
    let behavior = response
        .reflected_control
        .expect("behavior must be recorded");
    assert!(
        !behavior.suppress_reply_ext_headers,
        "one-way mode must be off when the sub-TLV is absent"
    );
}

#[test]
fn reflected_control_count_zero_suppresses_reply() {
    // RFC 10052 §3: "If the Number of Reflected Packets field is set to zero,
    // the Session-Reflector MUST NOT send any reflected packets", and SHOULD
    // discard the received test packet.
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(0, 0, 1_000_000),
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("processing still yields a (suppressed) response object");
    assert_eq!(
        response.return_path_action,
        ReturnPathAction::SuppressReply,
        "count=0 must suppress the reply entirely"
    );
}

#[test]
fn reflected_control_count_above_cap_collapses_to_single_reply() {
    // RFC 10052 §3: a request that would exceed the reflector's volume limit
    // gets C=1 and "a single reflected packet", not a clamped burst.
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(0, 1000, 1_000_000),
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None); // cap = 16

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("over-limit request still produces the single reply");
    let extra = response.reflected_control.map_or(0, |b| b.extra_copies);
    assert_eq!(extra, 0, "volume violation must collapse to a single reply");
}

#[test]
fn reflected_control_interval_below_floor_collapses_to_single_reply() {
    // RFC 10052 §3: exceeding the configured *rate* limit (interval floor)
    // also means C=1 plus a single reflected packet.
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(0, 2, 10), // 10 ns << 1 µs floor
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("rate-violating request still produces the single reply");
    let extra = response.reflected_control.map_or(0, |b| b.extra_copies);
    assert_eq!(extra, 0, "rate violation must collapse to a single reply");

    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).expect("parse");
    let flags = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 echoed")
        .flags
        .to_byte();
    assert_eq!(
        flags & 0x10,
        0x10,
        "C flag must accompany the rate violation"
    );
}

#[test]
fn reflected_control_strips_echoed_extra_padding() {
    // RFC 10052 §3 rule (a): the reflected length is computed "excluding any
    // Extra Padding TLVs" so a sender can request replies SHORTER than its
    // test packet. The echoed chain must not contain the sender's padding.
    let padding = ExtraPaddingTlv::new_zeros(100).to_raw();
    let control = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(0, 2, 1_000_000),
    );
    let mut chain = Vec::new();
    chain.extend_from_slice(&padding.to_bytes());
    chain.extend_from_slice(&control.to_bytes());

    let packet = build_unauth_packet(&chain);
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("conformant request must be reflected");
    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).expect("parse");
    assert!(
        !parsed
            .non_hmac_tlvs()
            .iter()
            .any(|t| matches!(t.tlv_type, TlvType::ExtraPadding)),
        "echoed Extra Padding must be stripped when Type 12 is processed"
    );
    assert_eq!(
        response.data.len(),
        UNAUTH_BASE_SIZE + TLV_HEADER_SIZE + 12,
        "reply must shrink to base + Type 12 once padding is stripped"
    );
}

#[test]
fn reflected_control_pads_to_four_octet_aligned_length() {
    // RFC 10052 §3 rule (b): the requested length is taken "aligned at a
    // four-octet boundary", so 101 must round up to 104.
    let raw = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(101, 1, 0),
    );
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("padding request must be reflected");
    assert_eq!(
        response.data.len(),
        104,
        "requested length 101 must be honoured as the aligned 104 octets"
    );
}

#[test]
fn incoming_c_flag_on_request_is_ignored() {
    // RFC 10052 §3: "the Session-Reflector MUST ignore its value on the
    // receipt", so a sender-set C must not leak into a conformant echo.
    let raw = RawTlv::with_flags(
        TlvFlags::from_byte(0x90), // U (sender-mandated) + bogus C
        TlvType::ReflectedControl,
        reflected_control_value(0, 2, 1_000_000),
    );
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let flags = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 echoed")
        .flags
        .to_byte();
    assert_eq!(
        flags & 0x10,
        0x00,
        "reflector must derive C itself; the incoming value is ignored"
    );
}

#[test]
fn return_path_no_reply_conflict_sets_u_on_both_tlvs() {
    // RFC 10052 §4.3: Return Path "no reply requested" combined with a
    // non-zero Reflected Test Packet Control TLV is a sender error; the
    // reflector "MUST set the U flag to 1 in Return Path and Reflected Test
    // Packet Control TLVs in the reflected STAMP packet", so a reply IS
    // sent, and no asymmetric behaviour happens.
    let rp = ReturnPathTlv::with_control_code(0x0).to_raw(); // no reply requested
    let control = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(0, 2, 1_000_000),
    );
    let mut chain = Vec::new();
    chain.extend_from_slice(&rp.to_bytes());
    chain.extend_from_slice(&control.to_bytes());

    let packet = build_unauth_packet(&chain);
    let ctx = make_ctx(None);

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("conflicting packet must still be reflected");
    assert_eq!(
        response.return_path_action,
        ReturnPathAction::Normal,
        "the no-reply request must not be honoured in the conflict case"
    );
    let extra = response.reflected_control.map_or(0, |b| b.extra_copies);
    assert_eq!(extra, 0, "no asymmetric behaviour in the conflict case");

    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).expect("parse");
    for wanted in [TlvType::ReturnPath, TlvType::ReflectedControl] {
        let flags = parsed
            .non_hmac_tlvs()
            .iter()
            .find(|t| t.tlv_type == wanted)
            .unwrap_or_else(|| panic!("{wanted:?} must be echoed"))
            .flags
            .to_byte();
        assert_eq!(
            flags & 0x80,
            0x80,
            "{wanted:?} must carry U=1 in the conflict case"
        );
    }
}

#[test]
fn reflected_control_padding_uses_real_base_size_with_tlv_hmac() {
    // The padding target must be computed from the actual reflected base
    // packet size (44 octets unauth), not inferred from the presence of a
    // TLV-HMAC key. Request 200 octets; the reply must be exactly 200.
    let key = HmacKey::new(vec![0x11; 32]).expect("test key");

    let control = RawTlv::new(
        TlvType::ReflectedControl,
        reflected_control_value(200, 2, 1_000_000),
    );
    let control_bytes = control.to_bytes();

    let seq_bytes = 1u32.to_be_bytes();
    let mut hmac_input = Vec::new();
    hmac_input.extend_from_slice(&seq_bytes);
    hmac_input.extend_from_slice(&control_bytes);
    let digest = key.compute(&hmac_input);
    let hmac_tlv = RawTlv::new(TlvType::Hmac, digest.to_vec());

    let mut chain = Vec::new();
    chain.extend_from_slice(&control_bytes);
    chain.extend_from_slice(&hmac_tlv.to_bytes());

    let packet = build_unauth_packet(&chain);
    let ctx = make_ctx(Some(&key));

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("valid HMAC packet must be reflected");
    assert_eq!(
        response.data.len(),
        200,
        "unauth reply must be padded to exactly the requested 200 octets"
    );
}

#[test]
fn reflected_control_length_padding_disabled_by_default() {
    // With reflected_control_max_count=0 the padding request is refused and the
    // TLV is flagged U. Disabled asymmetric reflection must not amplify small
    // requests.
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&1500u16.to_be_bytes()); // length: pad to 1500
    value.extend_from_slice(&1u16.to_be_bytes()); // count: 1 (single reply)
    value.extend_from_slice(&1_000_000u32.to_be_bytes()); // interval
    value.extend_from_slice(&[0u8; 4]); // sub-TLV placeholder

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let mut ctx = make_ctx(None);
    ctx.reflected_control_max_count = 0; // disabled (production default)

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("reflector should still produce the single normal reply");

    // Not amplified: the reply must be far smaller than the requested 1500.
    assert!(
        response.data.len() < 200,
        "reply must not be padded to the requested length when amplification \
         is disabled (got {} bytes)",
        response.data.len()
    );

    // A disabled reflector acts as one without Type 12 support: U, not C.
    let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..])
        .expect("response TLV chain must be parseable");
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Reflected Control TLV must be echoed");
    assert_eq!(
        echoed.flags.to_byte() & 0x90,
        0x80,
        "disabled Type 12 must be flagged U, not C"
    );
}

#[test]
fn reflected_control_length_padding_honoured_when_enabled() {
    // The counterpart to the above: when the operator opts in
    // (reflected_control_max_count > 0) the length request is honoured and the
    // reply is padded up to the requested size (bounded by max_size).
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&512u16.to_be_bytes()); // length: pad to 512
    value.extend_from_slice(&1u16.to_be_bytes()); // count: 1
    value.extend_from_slice(&1_000_000u32.to_be_bytes()); // interval
    value.extend_from_slice(&[0u8; 4]); // sub-TLV placeholder

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let mut ctx = make_ctx(None);
    ctx.reflected_control_max_count = 16; // opted in
    ctx.reflected_control_max_size = 1500;

    let response = process_stamp_packet(&packet, src(), 64, false, &ctx)
        .expect("reflector should produce a padded reply");

    assert_eq!(
        response.data.len(),
        512,
        "reply must be padded up to the requested length when enabled"
    );
}

/// RFC 10052 §3: a request whose bytes per second or total bytes exceed the
/// reflector's limits gets one reply, padded as requested, with C set.
#[test]
fn reflected_control_rate_and_volume_limits_set_c() {
    let request = |count: u16, interval_ns: u32| {
        let mut value = Vec::with_capacity(12);
        value.extend_from_slice(&500u16.to_be_bytes());
        value.extend_from_slice(&count.to_be_bytes());
        value.extend_from_slice(&interval_ns.to_be_bytes());
        value.extend_from_slice(&[0u8; 4]);
        build_unauth_packet(&tlv_to_chain(&RawTlv::new(
            TlvType::ReflectedControl,
            value,
        )))
    };
    let c_flag = |response: &stamp_suite::receiver::StampResponse| {
        let parsed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).unwrap();
        let echoed = parsed
            .non_hmac_tlvs()
            .iter()
            .find(|t| t.tlv_type == TlvType::ReflectedControl)
            .unwrap();
        echoed.flags.to_byte() & 0x10 != 0
    };
    let mut ctx = make_ctx(None);
    ctx.reflected_control_max_count = 16;
    ctx.reflected_control_max_rate = 1_000_000; // 1 MB/s
    ctx.reflected_control_max_volume = 4_000; // 8 replies of 500 bytes

    // 4 x 500 bytes every 1 ms: 500 kB/s and 2000 bytes, within both limits.
    let ok = process_stamp_packet(&request(4, 1_000_000), src(), 64, false, &ctx).unwrap();
    assert!(!c_flag(&ok));
    assert_eq!(ok.reflected_control.unwrap().extra_copies, 3);

    // Every 100 µs: 5 MB/s exceeds the rate limit.
    let fast = process_stamp_packet(&request(4, 100_000), src(), 64, false, &ctx).unwrap();
    assert!(c_flag(&fast));
    assert_eq!(fast.reflected_control.unwrap().extra_copies, 0);
    assert_eq!(
        fast.data.len(),
        500,
        "the single reply keeps the requested length"
    );

    // 9 x 500 bytes exceeds the volume limit.
    let big = process_stamp_packet(&request(9, 1_000_000), src(), 64, false, &ctx).unwrap();
    assert!(c_flag(&big));
    assert_eq!(big.reflected_control.unwrap().extra_copies, 0);
}

#[test]
fn reflected_control_rate_boundary_does_not_round_down_excess_traffic() {
    let key = HmacKey::new(vec![0xab; 16]).unwrap();
    for (auth, keyed) in [(false, false), (false, true), (true, true)] {
        for (interval, excessive) in [
            (100_000_001u32, false),
            (100_000_000, false),
            (99_999_999, true),
        ] {
            let mut value = Vec::from(500u16.to_be_bytes());
            value.extend_from_slice(&2u16.to_be_bytes());
            value.extend_from_slice(&interval.to_be_bytes());
            value.extend_from_slice(&[0; 4]);
            let tlvs = [RawTlv::new(TlvType::ReflectedControl, value)];
            let data = if auth {
                stamp_suite::sender::build_auth_packet_with_tlvs(
                    1,
                    0,
                    1,
                    &key,
                    None,
                    &tlvs,
                    Some(&key),
                )
            } else {
                stamp_suite::sender::build_unauth_packet_with_tlvs(
                    1,
                    0,
                    1,
                    None,
                    &tlvs,
                    keyed.then_some(&key),
                )
            };
            let mut ctx = make_ctx(keyed.then_some(&key));
            ctx.reflected_control_max_rate = 5_000;
            ctx.reflected_control_max_volume = 1_000;
            let result = process_stamp_packet(&data, src(), 255, auth, &ctx).unwrap();
            let base = if auth {
                stamp_suite::packets::AUTH_BASE_SIZE
            } else {
                UNAUTH_BASE_SIZE
            };
            assert_eq!(result.data.len(), 500);
            assert_eq!(
                result.data[base] & 0x10 != 0,
                excessive,
                "auth={auth} keyed={keyed} interval={interval}"
            );
            assert_eq!(
                result.reflected_control.unwrap().extra_copies,
                u16::from(!excessive)
            );
            // Compare products in a wide type; a maximum u64 ceiling must not overflow.
            ctx.reflected_control_max_rate = u64::MAX;
            let result = process_stamp_packet(&data, src(), 255, auth, &ctx).unwrap();
            assert_eq!(result.data[base] & 0x10, 0);
            assert_eq!(result.reflected_control.unwrap().extra_copies, 1);
        }
    }
}

/// RFC 10052 §5: a burst that would last longer than the duration limit,
/// (count - 1) x interval, gets one C-flagged reply. Equality is admitted, and
/// the largest count and interval do not overflow the comparison.
#[test]
fn reflected_control_duration_limit_sets_c() {
    let request = |count: u16, interval_ns: u32| {
        let mut value = Vec::with_capacity(12);
        value.extend_from_slice(&0u16.to_be_bytes());
        value.extend_from_slice(&count.to_be_bytes());
        value.extend_from_slice(&interval_ns.to_be_bytes());
        value.extend_from_slice(&[0u8; 4]);
        build_unauth_packet(&tlv_to_chain(&RawTlv::new(
            TlvType::ReflectedControl,
            value,
        )))
    };
    let mut ctx = make_ctx(None);
    ctx.reflected_control_max_count = u16::MAX;
    ctx.reflected_control_max_rate = u64::MAX;
    ctx.reflected_control_max_volume = u32::MAX;
    assert_eq!(ctx.reflected_control_max_duration_ms, 1_000, "default");
    for (count, interval, limit_ms, excessive) in [
        (16u16, 1_000_000u32, 1_000u32, false), // ordinary request: 15 ms
        (2, 1_000_000_000, 1_000, false),       // exactly 1 s
        (3, 500_000_000, 1_000, false),         // exactly 1 s
        (2, 1_000_000_001, 1_000, true),        // 1 ns over
        (16, u32::MAX, 1_000, true),            // about 64 s
        (1, u32::MAX, 1, false),                // one reply has no duration
        (u16::MAX, u32::MAX, 281_466_386, true), // largest product, over
        (u16::MAX, u32::MAX, 281_466_387, false), // largest product, under
    ] {
        ctx.reflected_control_max_duration_ms = limit_ms;
        let response =
            process_stamp_packet(&request(count, interval), src(), 64, false, &ctx).unwrap();
        let echoed = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).unwrap();
        let control = echoed
            .non_hmac_tlvs()
            .iter()
            .find(|t| t.tlv_type == TlvType::ReflectedControl)
            .unwrap();
        let case = format!("count={count} interval={interval} limit={limit_ms}");
        assert_eq!(control.flags.to_byte() & 0x10 != 0, excessive, "{case}");
        assert_eq!(
            response
                .tlv_conformance
                .contains(stamp_suite::tlv::TlvConformanceReason::Type12DurationLimit),
            excessive,
            "{case}"
        );
        assert_eq!(
            response.reflected_control.unwrap().extra_copies,
            if excessive { 0 } else { count - 1 },
            "{case}"
        );
    }
}

#[test]
fn reflected_control_malformed_l3_lengths_do_not_filter_or_hide_later_groups() {
    // Each invalid shape contains a nonmatching prefix if misinterpreted.
    // A later valid group must still decide whether this reflector responds.
    for length in [0u16, 4, 7, 9, 12, 16, 19, 21, 24] {
        for suffix in [None, Some(true), Some(false)] {
            let mut value = vec![0, 0, 0, 1, 0, 0, 0, 0];
            value.extend_from_slice(&[0, 11]);
            value.extend_from_slice(&length.to_be_bytes());
            value.extend(std::iter::repeat_n(0xff, usize::from(length)));
            if let Some(matches) = suffix {
                value.extend_from_slice(&[0, 11, 0, 8, 32, 0, 0, 0]);
                value.extend_from_slice(if matches {
                    &[127, 0, 0, 1]
                } else {
                    &[192, 0, 2, 1]
                });
            }
            let raw = RawTlv::new(TlvType::ReflectedControl, value.clone());
            let mut ctx = make_ctx(None);
            let locals = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
            ctx.local_addresses = &locals;
            let data = build_unauth_packet(&raw.to_bytes());
            let response = process_stamp_packet(&data, src(), 255, false, &ctx).unwrap();
            assert_eq!(
                response.return_path_action,
                if suffix == Some(false) {
                    ReturnPathAction::SuppressReply
                } else {
                    ReturnPathAction::Normal
                },
                "length={length} later-group={suffix:?}"
            );
            if suffix != Some(false) {
                let tlvs = TlvList::parse(&response.data[UNAUTH_BASE_SIZE..]).unwrap();
                assert_eq!(tlvs.non_hmac_tlvs()[0].value, value);
                assert_eq!(response.reflected_control.unwrap().extra_copies, 0);
            }
        }
    }
}

#[test]
fn repeated_address_groups_cannot_overwrite_an_earlier_mismatch() {
    let mac = [0, 1, 2, 3, 4, 5];
    let locals = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let l2_good = l2_group_sub_tlv([0xff; 6], mac).to_vec();
    let l2_bad = l2_group_sub_tlv([0xff; 6], [0; 6]).to_vec();
    let l3_good = vec![0, 11, 0, 8, 32, 0, 0, 0, 127, 0, 0, 1];
    let l3_bad = vec![0, 11, 0, 8, 32, 0, 0, 0, 0, 0, 0, 0];
    for (good, bad) in [(l2_good, l2_bad), (l3_good, l3_bad)] {
        for (groups, accepted) in [
            ([bad.clone(), good.clone()].concat(), false),
            ([good.clone(), bad].concat(), false),
            ([good.clone(), good].concat(), true),
        ] {
            let value = reflected_control_value_with_sub_tlv(&groups);
            let data =
                build_unauth_packet(&RawTlv::new(TlvType::ReflectedControl, value).to_bytes());
            let mut ctx = make_ctx(None);
            let macs = [mac];
            ctx.local_addresses = &locals;
            ctx.local_macs = &macs;
            let response = process_stamp_packet(&data, src(), 255, false, &ctx).unwrap();
            assert_eq!(
                response.return_path_action,
                if accepted {
                    ReturnPathAction::Normal
                } else {
                    ReturnPathAction::SuppressReply
                }
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Independence: U/M/I bits must not bleed into each other.

#[test]
fn unknown_tlv_does_not_set_m_or_i() {
    let raw = RawTlv::new(TlvType::Unknown(123), vec![0; 8]);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = &parsed.non_hmac_tlvs()[0];
    assert!(echoed.is_unrecognized());
    assert!(
        !echoed.is_malformed(),
        "well-formed unknown TLV must not have M set"
    );
    assert!(
        !echoed.is_integrity_failed(),
        "no HMAC verification → I must be clear"
    );
}

#[test]
fn malformed_tlv_does_not_set_u_or_i() {
    // Recognised type with wrong length: M set, U clear, I clear.
    let raw = RawTlv::new(TlvType::ClassOfService, vec![0, 0]);
    let packet = build_unauth_packet(&tlv_to_chain(&raw));
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ClassOfService))
        .expect("CoS TLV must be echoed");
    assert!(echoed.is_malformed());
    assert!(
        !echoed.is_unrecognized(),
        "recognised type must not have U set"
    );
    assert!(!echoed.is_integrity_failed());
}

// ---------------------------------------------------------------------------
// Header invariants.

#[test]
fn tlv_header_size_is_four_octets() {
    assert_eq!(
        TLV_HEADER_SIZE, 4,
        "RFC 8972 §4: flags(1) + type(1) + length(2) = 4 octets"
    );
}

// ---------------------------------------------------------------------------
// Reflected Test Packet Control (RFC 10052 §3): length, padding and Address
// Group filtering.

/// An 8-byte Type 12 value is below the 12-octet minimum of RFC 10052 §3 and
/// must be flagged malformed.
#[test]
fn a1_reflected_control_min_length_12_pre_14_rejected() {
    let mut value = Vec::with_capacity(8);
    value.extend_from_slice(&0u16.to_be_bytes()); // length
    value.extend_from_slice(&1u16.to_be_bytes()); // count
    value.extend_from_slice(&0u32.to_be_bytes()); // interval

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 must be echoed");
    assert!(
        echoed.is_malformed(),
        "8-byte Type 12 value must be rejected with M-flag per RFC 10052 §3 \
         (MUST NOT be smaller than 12 octets)"
    );
}

/// Requested reply length within cap → response is padded to at least that
/// size via an Extra Padding TLV, and C flag is clear.
#[test]
fn a1_reflected_control_length_padding_within_cap() {
    let target_length = 200u16;
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&target_length.to_be_bytes()); // length: pad to 200 bytes
    value.extend_from_slice(&1u16.to_be_bytes()); // count: 1
    value.extend_from_slice(&0u32.to_be_bytes()); // interval
    value.extend_from_slice(&[0u8; 4]); // sub-TLV placeholder

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None);

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("must reflect");

    assert!(
        response.data.len() >= target_length as usize,
        "padded response must be at least {} bytes; got {}",
        target_length,
        response.data.len()
    );

    let parsed =
        TlvList::parse(&response.data[stamp_suite::receiver::UNAUTH_BASE_SIZE..]).expect("parse");
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 must be echoed");
    assert_eq!(
        echoed.flags.to_byte() & 0x10,
        0x00,
        "C flag must be clear when length is honourable within the cap"
    );

    // An Extra Padding TLV must have been inserted to reach the target.
    let pad = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ExtraPadding));
    assert!(
        pad.is_some(),
        "Extra Padding TLV must be present in response"
    );
}

/// Reserve 20 bytes for the reflector's HMAC TLV when sizing padding
/// (RFC 10052 §3, RFC 8972 §4.8). In open mode a reflector adds one to an
/// unsigned request only with `--tlv-hmac on`; either way the reply is
/// exactly the requested length.
#[test]
fn a1_reflected_control_length_target_accounts_for_reflector_added_hmac() {
    let key = HmacKey::new(vec![0x5A; 32]).expect("key");
    let target_length = 200u16;
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&target_length.to_be_bytes());
    value.extend_from_slice(&1u16.to_be_bytes()); // count: 1
    value.extend_from_slice(&0u32.to_be_bytes()); // interval
    value.extend_from_slice(&[0u8; 4]); // sub-TLV placeholder

    // The request carries NO HMAC TLV of its own.
    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    for always_sign in [false, true] {
        let mut ctx = make_ctx(Some(&key));
        ctx.always_sign_tlv_replies = always_sign;

        let response = stamp_suite::receiver::process_stamp_packet(
            &packet,
            std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                12345,
            ),
            64,
            false,
            &ctx,
        )
        .expect("must reflect");

        let parsed = TlvList::parse(&response.data[stamp_suite::receiver::UNAUTH_BASE_SIZE..])
            .expect("parse");
        assert_eq!(
            parsed.hmac_tlv().is_some(),
            always_sign,
            "a keyed open reflector adds its own HMAC TLV only with --tlv-hmac on"
        );
        assert_eq!(
            response.data.len(),
            target_length as usize,
            "always_sign={always_sign}: reply must be exactly the requested length"
        );
    }
}

/// Requested reply length exceeds the cap → C flag is set; we still pad up
/// to the cap (best-effort).
#[test]
fn a1_reflected_control_length_request_exceeds_cap_sets_c_flag() {
    let target_length = 9000u16; // larger than the context's cap (1500)
    let mut value = Vec::with_capacity(12);
    value.extend_from_slice(&target_length.to_be_bytes());
    value.extend_from_slice(&1u16.to_be_bytes());
    value.extend_from_slice(&0u32.to_be_bytes());
    value.extend_from_slice(&[0u8; 4]);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 must be echoed");
    assert_eq!(
        echoed.flags.to_byte() & 0x10,
        0x10,
        "C flag must be set when requested length exceeds local cap"
    );
}

/// L3 Address Group sub-TLV present but no local address matches → packet
/// processing stops per RFC 10052 §3.1.2 ("MUST stop processing the received
/// packet"). The backend observes `ReturnPathAction::SuppressReply` and
/// does not transmit a reply.
#[test]
fn a1_reflected_control_l3_mismatch_suppresses_reply() {
    use stamp_suite::tlv::ReturnPathAction;

    // Build a Type 12 with an L3 sub-TLV requiring a specific IPv4 prefix.
    // The reflector's local_addresses is empty in make_ctx (no match
    // possible), so it must suppress.
    let mut value = Vec::with_capacity(20);
    value.extend_from_slice(&0u16.to_be_bytes()); // length
    value.extend_from_slice(&1u16.to_be_bytes()); // count
    value.extend_from_slice(&0u32.to_be_bytes()); // interval

    // L3 Address Group sub-TLV: flags=0, type=11, length=8, prefix_len=24,
    // reserved=0x000000, prefix=192.0.2.0.
    let sub_tlv = [
        0u8, 11, 0x00, 0x08, // header
        24, 0x00, 0x00, 0x00, // prefix_len + reserved
        192, 0, 2, 0, // prefix
    ];
    value.extend_from_slice(&sub_tlv);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None); // local_addresses is empty

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet still parsed, only reply is suppressed");

    assert!(
        matches!(response.return_path_action, ReturnPathAction::SuppressReply),
        "L3 sub-TLV mismatch must cause the reflector to suppress the reply \
         per RFC 10052 §3"
    );
}

/// Builds an L2 Address Group sub-TLV (type 10) with a 12-octet value
/// (6-byte mask + 6-byte group, the only length that can match a 6-byte
/// EUI-48 local MAC).
fn l2_group_sub_tlv(mask: [u8; 6], group: [u8; 6]) -> [u8; 16] {
    let mut sub_tlv = [0u8; 16];
    sub_tlv[0] = 0; // flags
    sub_tlv[1] = 10; // sub-TLV type: L2 Address Group
    sub_tlv[2..4].copy_from_slice(&12u16.to_be_bytes()); // length
    sub_tlv[4..10].copy_from_slice(&mask);
    sub_tlv[10..16].copy_from_slice(&group);
    sub_tlv
}

fn reflected_control_value_with_sub_tlv(sub_tlv: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(8 + sub_tlv.len());
    value.extend_from_slice(&0u16.to_be_bytes()); // length
    value.extend_from_slice(&1u16.to_be_bytes()); // count
    value.extend_from_slice(&0u32.to_be_bytes()); // interval
    value.extend_from_slice(sub_tlv);
    value
}

/// L2 Address Group sub-TLV present but no local MAC matches → packet
/// processing stops per RFC 10052 §3.1.1 ("MUST
/// stop processing the received packet"). `make_ctx`'s `local_macs` is
/// empty, so no match is possible.
#[test]
fn a1_reflected_control_l2_mismatch_suppresses_reply() {
    use stamp_suite::tlv::ReturnPathAction;

    let sub_tlv = l2_group_sub_tlv([0xFF; 6], [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let value = reflected_control_value_with_sub_tlv(&sub_tlv);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None); // local_macs is empty

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet still parsed, only reply is suppressed");

    assert!(
        matches!(response.return_path_action, ReturnPathAction::SuppressReply),
        "L2 sub-TLV mismatch must cause the reflector to suppress the reply \
         per RFC 10052 §3.1.1"
    );
}

/// L2 Address Group sub-TLV present and the mask/group matches one of the
/// reflector's local MAC addresses → the packet is reflected normally, and
/// the echoed Type 12 TLV must NOT carry the U-flag.
#[test]
fn a1_reflected_control_l2_match_replies_normally() {
    use stamp_suite::tlv::ReturnPathAction;

    let local_mac: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sub_tlv = l2_group_sub_tlv([0xFF; 6], local_mac);
    let value = reflected_control_value_with_sub_tlv(&sub_tlv);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let local_macs = [local_mac];
    let mut ctx = make_ctx(None);
    ctx.local_macs = &local_macs;

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet must be reflected");

    assert_eq!(
        response.return_path_action,
        ReturnPathAction::Normal,
        "matching L2 sub-TLV must not suppress the reply"
    );

    let parsed =
        TlvList::parse(&response.data[stamp_suite::receiver::UNAUTH_BASE_SIZE..]).expect("parse");
    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| matches!(t.tlv_type, TlvType::ReflectedControl))
        .expect("Type 12 must be echoed");
    assert_eq!(
        echoed.flags.to_byte() & 0x80,
        0x00,
        "U-flag must NOT be set once the L2 filter is actually evaluated and passes"
    );
}

/// A malformed L2 Address Group sub-TLV (Sub-TLV Length not 4/12/16) is
/// skipped rather than gating the packet. As with a malformed L3 sub-TLV, it
/// does not participate in matching, so the packet is reflected normally with
/// no drop and no flag set for it.
#[test]
fn a1_reflected_control_l2_malformed_length_does_not_drop() {
    use stamp_suite::tlv::ReturnPathAction;

    // Sub-TLV Length = 10 (not 4/12/16) → malformed, must be ignored.
    let mut sub_tlv = [0u8; 14];
    sub_tlv[1] = 10; // sub-TLV type: L2 Address Group
    sub_tlv[2..4].copy_from_slice(&10u16.to_be_bytes());
    let value = reflected_control_value_with_sub_tlv(&sub_tlv);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let ctx = make_ctx(None); // local_macs empty; irrelevant since the sub-TLV is ignored

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet must be reflected");

    assert_eq!(
        response.return_path_action,
        ReturnPathAction::Normal,
        "a malformed L2 sub-TLV length must not suppress the reply"
    );
}

/// L2 and L3 Address Group sub-TLVs may appear on the same Type 12 TLV; each
/// gates independently (RFC 10052 §3.1.1, §3.1.2), so both must match for the
/// packet to be reflected.
#[test]
fn a1_reflected_control_l2_and_l3_both_match_replies_normally() {
    use stamp_suite::tlv::ReturnPathAction;

    let local_mac: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let local_ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();

    let l2 = l2_group_sub_tlv([0xFF; 6], local_mac);
    let l3 = [
        0u8, 11, 0x00, 0x08, // header: flags, type=11, length=8
        24, 0x00, 0x00, 0x00, // prefix_len + reserved
        192, 0, 2, 0, // prefix 192.0.2.0/24, matches 192.0.2.1
    ];
    let mut sub_tlvs = Vec::new();
    sub_tlvs.extend_from_slice(&l2);
    sub_tlvs.extend_from_slice(&l3);
    let value = reflected_control_value_with_sub_tlv(&sub_tlvs);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let local_macs = [local_mac];
    let local_addrs = [local_ip];
    let mut ctx = make_ctx(None);
    ctx.local_macs = &local_macs;
    ctx.local_addresses = &local_addrs;

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet must be reflected");

    assert_eq!(
        response.return_path_action,
        ReturnPathAction::Normal,
        "both L2 and L3 matching must reflect normally"
    );
}

/// When L2 and L3 Address Group sub-TLVs are both present and only the L2
/// one fails to match, the packet must still be dropped (each sub-TLV gates
/// independently; an L3 match does not override an L2 mismatch).
#[test]
fn a1_reflected_control_l2_fails_l3_matches_still_suppresses() {
    use stamp_suite::tlv::ReturnPathAction;

    let local_ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();

    // L2 group requires a MAC the reflector does not have (local_macs empty).
    let l2 = l2_group_sub_tlv([0xFF; 6], [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let l3 = [
        0u8, 11, 0x00, 0x08, 24, 0x00, 0x00, 0x00, 192, 0, 2, 0, // 192.0.2.0/24
    ];
    let mut sub_tlvs = Vec::new();
    sub_tlvs.extend_from_slice(&l2);
    sub_tlvs.extend_from_slice(&l3);
    let value = reflected_control_value_with_sub_tlv(&sub_tlvs);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let local_addrs = [local_ip];
    let mut ctx = make_ctx(None); // local_macs empty
    ctx.local_addresses = &local_addrs;

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet still parsed, only reply is suppressed");

    assert!(
        matches!(response.return_path_action, ReturnPathAction::SuppressReply),
        "an L2 mismatch must suppress the reply even when the L3 sub-TLV matches"
    );
}

/// The mirror of the case above: L2 matches, L3 does not. Independent gating
/// (RFC 10052 §3.1.1, §3.1.2) means the L3 mismatch still drops the packet;
/// an L2 match must not override it.
#[test]
fn a1_reflected_control_l2_matches_l3_fails_still_suppresses() {
    use stamp_suite::tlv::ReturnPathAction;

    let local_mac: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    // The reflector's only address is outside the requested L3 prefix.
    let local_ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();

    let l2 = l2_group_sub_tlv([0xFF; 6], local_mac);
    let l3 = [
        0u8, 11, 0x00, 0x08, 24, 0x00, 0x00, 0x00, 192, 0, 2, 0, // 192.0.2.0/24
    ];
    let mut sub_tlvs = Vec::new();
    sub_tlvs.extend_from_slice(&l2);
    sub_tlvs.extend_from_slice(&l3);
    let value = reflected_control_value_with_sub_tlv(&sub_tlvs);

    let raw = RawTlv::new(TlvType::ReflectedControl, value);
    let packet = build_unauth_packet(&raw.to_bytes());
    let local_macs = [local_mac];
    let local_addrs = [local_ip];
    let mut ctx = make_ctx(None);
    ctx.local_macs = &local_macs;
    ctx.local_addresses = &local_addrs;

    let response = stamp_suite::receiver::process_stamp_packet(
        &packet,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            12345,
        ),
        64,
        false,
        &ctx,
    )
    .expect("packet still parsed, only reply is suppressed");

    assert!(
        matches!(response.return_path_action, ReturnPathAction::SuppressReply),
        "an L3 mismatch must suppress the reply even when the L2 sub-TLV matches"
    );
}

// ---------------------------------------------------------------------------
// draft-ietf-ippm-stamp-ext-hdr-26 §4.1 Requested-field selector, end to end
// (sender-built request TLV → reflector match against captured headers).

#[test]
fn reflected_ipv6_ext_hdr_selector_matches_specific_header_end_to_end() {
    // Two extension-header records of the SAME length (both 8 bytes), differing
    // only in body: the §4.1 disambiguation case. The sender's non-zero
    // Requested field must pull back only the matching header. Since the
    // selector equals rec_b's first 8 on-wire octets, the reflected value is
    // Requested(rec_b[..8]) + Reflected(rec_b[8..]) == rec_b.
    let rec_a = [0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let rec_b = [0x3Cu8, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let mut blob = Vec::new();
    blob.extend_from_slice(&rec_a);
    blob.extend_from_slice(&rec_b);
    let captured = CapturedHeaders {
        fixed_headers: Vec::new(),
        ipv6_ext_headers: blob,
    };

    // Sender request carrying rec_b's first 8 on-wire bytes as the Requested field.
    let request = ReflectedIpv6ExtHdrTlv::request_with_selector(
        &[0x3C, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6],
        8,
    );
    let packet = build_unauth_packet(&tlv_to_chain(&request.to_raw()));

    let mut ctx = make_ctx(None);
    ctx.captured_headers = Some(&captured);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| t.tlv_type == TlvType::ReflectedIpv6ExtHdr)
        .expect("Type 13 must be echoed");
    assert_eq!(
        &echoed.value[..8],
        &[0x3C, 0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6],
        "Requested field preserved exactly as received"
    );
    assert_eq!(
        &echoed.value[8..],
        &rec_b[8..],
        "Reflected field = matched header[8..]"
    );
    assert_eq!(
        echoed.flags.to_byte() & 0x90,
        0x00,
        "selector match → neither U nor C flag"
    );
}

#[test]
fn reflected_ipv6_ext_hdr_selector_no_match_sets_c_flag_end_to_end() {
    let captured = CapturedHeaders {
        fixed_headers: Vec::new(),
        ipv6_ext_headers: vec![0x3Cu8, 0x00, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6],
    };

    let request = ReflectedIpv6ExtHdrTlv::request_with_selector(&[0x3C, 0x00, 0xFF, 0xFF], 8);
    let packet = build_unauth_packet(&tlv_to_chain(&request.to_raw()));

    let mut ctx = make_ctx(None);
    ctx.captured_headers = Some(&captured);
    let parsed = reflect_unauth(&packet, &ctx);

    let echoed = parsed
        .non_hmac_tlvs()
        .iter()
        .find(|t| t.tlv_type == TlvType::ReflectedIpv6ExtHdr)
        .expect("Type 13 must be echoed");
    assert_eq!(
        echoed.flags.to_byte() & 0x10,
        0x10,
        "Requested field matching no captured header → C flag per ext-hdr-26 §4.1"
    );
    assert_eq!(
        echoed.flags.to_byte() & 0x80,
        0x00,
        "must set C, not U, per ext-hdr-26 §4.1"
    );
    assert_eq!(
        &echoed.value[..8],
        &[0x3C, 0x00, 0xFF, 0xFF, 0, 0, 0, 0],
        "Requested field preserved on failure"
    );
}

#[test]
fn revision13_selector_uses_all_eight_octets_and_zero_selector_is_filled() {
    // Independent raw Type-13 encoder. Headers share their first four octets,
    // so a selector that compared only four octets would pick the wrong one.
    let first = [17, 1, 1, 12, 1, 2, 3, 4, 10, 11, 12, 13, 14, 15, 16, 17];
    let second = [17, 1, 1, 12, 5, 6, 7, 8, 20, 21, 22, 23, 24, 25, 26, 27];
    let captured = CapturedHeaders {
        fixed_headers: vec![],
        ipv6_ext_headers: [first, second].concat(),
    };
    for selector in [second[..8].to_vec(), vec![0; 8]] {
        let mut chain = vec![0x80, 13, 0, 16];
        chain.extend_from_slice(&selector);
        chain.extend_from_slice(&[0; 8]);
        let mut ctx = make_ctx(None);
        ctx.captured_headers = Some(&captured);
        let reply = reflect_unauth(&build_unauth_packet(&chain), &ctx);
        let tlv = &reply.non_hmac_tlvs()[0];
        assert_eq!(tlv.flags.to_byte(), 0);
        // A zero selector matches the first header and is filled with its
        // first eight octets (ext-hdr-26 §4.2 rule 1).
        let expected = if selector.iter().all(|b| *b == 0) {
            &first
        } else {
            &second
        };
        assert_eq!(&tlv.value[..], &expected[..]);
    }
}

#[test]
fn revision13_rejects_requests_shorter_than_eight_octets() {
    let captured = CapturedHeaders {
        fixed_headers: vec![],
        ipv6_ext_headers: vec![17, 0, 1, 4, 0, 0, 0, 0],
    };
    for len in 0..8 {
        let mut chain = vec![0x80, 13, 0, len];
        chain.extend(vec![0; usize::from(len)]);
        let mut ctx = make_ctx(None);
        ctx.captured_headers = Some(&captured);
        let reply = reflect_unauth(&build_unauth_packet(&chain), &ctx);
        let tlv = &reply.non_hmac_tlvs()[0];
        assert!(tlv.flags.conformant_reflected || tlv.is_malformed());
    }
}

// Independent wire requests for revision 25: wildcard matching, ambiguity,
// policy refusal, ordered consumption and preservation of Requested.
#[test]
fn revision25_wildcards_ambiguity_and_policy() {
    for (kind, width, first, second) in [
        (
            14,
            4,
            [vec![0x45, 3, 0, 60], vec![0x11; 16]].concat(),
            [vec![0x45, 2, 0, 60], vec![0x22; 16]].concat(),
        ),
        (
            13,
            8,
            vec![17, 1, 4, 2, 1, 2, 3, 4, 11, 12, 13, 14, 15, 16, 17, 18],
            vec![17, 1, 4, 0, 1, 2, 3, 4, 21, 22, 23, 24, 25, 26, 27, 28],
        ),
    ] {
        let captured = CapturedHeaders {
            fixed_headers: if kind == 14 {
                vec![first.clone(), second.clone()]
            } else {
                vec![]
            },
            ipv6_ext_headers: if kind == 13 {
                [first.clone(), second.clone()].concat()
            } else {
                vec![]
            },
        };
        let mut ctx = make_ctx(None);
        ctx.captured_headers = Some(&captured);
        let request = |selector: &[u8]| {
            let mut chain = vec![0x80, kind, 0, first.len() as u8];
            chain.extend_from_slice(selector);
            chain.resize(first.len() + 4, 0);
            chain
        };
        let mut selector = first[..width].to_vec();
        // Mask the changed DSCP/ECN or Segments Left octet.
        selector[if kind == 14 { 1 } else { 3 }] = 0;
        let selective = request(&selector);
        let all_zero = request(&vec![0; width]);
        let reply = reflect_unauth(
            &build_unauth_packet(&[selective.clone(), all_zero.clone()].concat()),
            &ctx,
        );
        assert_eq!(
            reply.non_hmac_tlvs()[0].flags.to_byte(),
            0x10,
            "ambiguous match must return C"
        );
        assert_eq!(
            reply.non_hmac_tlvs()[0].value,
            selective[4..],
            "no header bytes may leak"
        );
        assert_eq!(
            reply.non_hmac_tlvs()[1].value,
            first,
            "failed selection must not consume a header"
        );
        // Once the first header was consumed, the wildcard selector is unique.
        let reply = reflect_unauth(
            &build_unauth_packet(&[all_zero.clone(), selective].concat()),
            &ctx,
        );
        let matched = &reply.non_hmac_tlvs()[1];
        assert_eq!(matched.flags.to_byte(), 0);
        assert_eq!(
            &matched.value[..width],
            &selector,
            "preserve nonzero Requested including wildcards"
        );
        assert_eq!(&matched.value[width..], &second[width..]);
        ctx.reflect_fixed_header = false;
        ctx.reflect_ipv6_ext_header = false;
        let reply = reflect_unauth(&build_unauth_packet(&all_zero), &ctx);
        assert_eq!(reply.non_hmac_tlvs()[0].flags.to_byte(), 0x10);
        assert_eq!(reply.non_hmac_tlvs()[0].value, all_zero[4..]);
    }
}

#[test]
fn revision26_identical_headers_use_strict_unmatched_selection() {
    let key = HmacKey::new(vec![0xAB; 16]).unwrap();
    for (kind, width, prefix, length) in [
        (14, 4, vec![0x45, 0, 0, 60], 20),
        (13, 8, vec![17, 1, 4, 2, 1, 2, 0, 0], 16),
    ] {
        let mut first = prefix.clone();
        first.resize(length, 0x11);
        let mut second = prefix.clone();
        second.resize(length, 0x22);
        let captured = CapturedHeaders {
            fixed_headers: if kind == 14 {
                vec![first.clone(), second.clone()]
            } else {
                vec![]
            },
            ipv6_ext_headers: if kind == 13 {
                [first.clone(), second.clone()].concat()
            } else {
                vec![]
            },
        };
        let request = |selector: &[u8]| {
            let mut value = selector.to_vec();
            value.resize(length, 0);
            let mut raw = vec![0x80, kind, 0, length as u8];
            raw.extend_from_slice(&value);
            raw
        };
        let nonzero = request(&prefix);
        let zero = request(&vec![0; width]);
        for auth in [false, true] {
            for all_zero in [false, true] {
                let chain = if all_zero {
                    [zero.clone(), zero.clone(), zero.clone()].concat()
                } else {
                    // Repeating a nonzero selector cannot disambiguate two
                    // identical prefixes under revision 26's explicit rule 1.
                    [
                        nonzero.clone(),
                        nonzero.clone(),
                        zero.clone(),
                        nonzero.clone(),
                        zero.clone(),
                    ]
                    .concat()
                };
                let base = if auth { 112 } else { 44 };
                let mut packet = vec![0; base];
                packet[..4].copy_from_slice(&1u32.to_be_bytes());
                if auth {
                    let mac = key.compute(&packet[..96]);
                    packet[96..112].copy_from_slice(&mac);
                }
                packet.extend_from_slice(&chain);
                if auth {
                    let mut covered = packet[..4].to_vec();
                    covered.extend_from_slice(&chain);
                    packet.extend_from_slice(&[0x80, 8, 0, 16]);
                    packet.extend_from_slice(&key.compute(&covered));
                }
                let mut ctx = make_ctx(auth.then_some(&key));
                ctx.captured_headers = Some(&captured);
                let response = process_stamp_packet(&packet, src(), 64, auth, &ctx).unwrap();
                let tlvs = TlvList::parse(&response.data[base..]).unwrap();
                let returned = tlvs.non_hmac_tlvs();
                let start = if all_zero { 0 } else { 2 };
                if !all_zero {
                    for tlv in &returned[..2] {
                        assert_eq!(tlv.flags.to_byte(), 0x10);
                        assert_eq!(
                            tlv.value,
                            nonzero[4..],
                            "ambiguous requests preserve data and consume nothing"
                        );
                    }
                }
                assert_eq!(returned[start].flags.to_byte(), 0);
                assert_eq!(returned[start].value, first);
                assert_eq!(returned[start + 1].flags.to_byte(), 0);
                assert_eq!(
                    returned[start + 1].value,
                    second,
                    "only the unmatched header remains eligible"
                );
                assert_eq!(returned[start + 2].flags.to_byte(), 0x10);
                assert_eq!(
                    returned[start + 2].value,
                    zero[4..],
                    "each capture is consumed once"
                );
                if auth {
                    assert_eq!(&response.data[96..112], &key.compute(&response.data[..96]));
                    let hmac_at = response.data.len() - 20;
                    assert_eq!(&response.data[hmac_at..hmac_at + 4], &[0, 8, 0, 16]);
                    let mut covered = response.data[..4].to_vec();
                    covered.extend_from_slice(&response.data[base..hmac_at]);
                    assert_eq!(&response.data[hmac_at + 4..], &key.compute(&covered));
                }
            }
        }
    }
}

#[test]
fn revision25_control_sub_tlv_nonzero_length_is_malformed() {
    // Type 12 fixed fields: length=0, count=1, interval=0, then an invalid
    // Type 12 control sub-TLV with one data octet.
    let chain = [0x80, 12, 0, 13, 0, 0, 0, 1, 0, 0, 0, 0, 0, 12, 0, 1, 42];
    let reply = reflect_unauth(&build_unauth_packet(&chain), &make_ctx(None));
    assert_eq!(reply.non_hmac_tlvs()[0].value[8], 0x40);
    assert_eq!(&reply.non_hmac_tlvs()[0].value[9..], &[12, 0, 1, 42]);
}

fn header_frame(flags: u8, kind: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![flags, kind];
    bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}

fn check_header_response(
    mode: Mode,
    strict: bool,
    captured: &CapturedHeaders,
    chain: &[u8],
    padding: &[u8],
    expected: &[u8],
) {
    let key = HmacKey::new(KEY.to_vec()).unwrap();
    let base = mode.base();
    let mut request = mode.request(1);
    request.extend_from_slice(chain);
    mode.append_hmac_tlv(&mut request);
    mode.seal(&mut request);
    // Extra Padding follows the HMAC and is outside its coverage.
    if !padding.is_empty() {
        request.extend(header_frame(0x80, 1, padding));
    }
    let mut ctx = make_ctx(mode.keyed().then_some(&key));
    ctx.captured_headers = Some(captured);
    ctx.strict_packets = strict;
    ctx.validate_tlv_framing = strict;
    let response = process_stamp_packet(&request, src(), 64, mode.authenticated(), &ctx).unwrap();
    let label = format!("{mode:?}, strict={strict}");
    let hmac_tlv = if mode.keyed() { 20 } else { 0 };
    assert_eq!(
        response.data.len(),
        base + expected.len() + hmac_tlv,
        "{label}"
    );
    assert_eq!(
        &response.data[base..base + expected.len()],
        expected,
        "{label}"
    );
    mode.assert_hmac_tlv(&response.data);
    mode.assert_sealed(&response.data);
}

#[test]
fn assigned_header_numbers_are_scoped_to_their_registry() {
    // Type 12 contains child 12. Outer 13 requests an extension header,
    // while child 13 under BER describes the independently checked padding.
    let mut ipv6 = vec![0x60; 40];
    ipv6[6] = 60; // Destination Options
    let captured = CapturedHeaders {
        fixed_headers: vec![ipv6],
        ipv6_ext_headers: vec![17, 0, 1, 4, 0, 0, 0, 0],
    };
    let control = [0, 0, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0];
    let ber = [0, 0, 0, 0, 0, 0, 0, 0, 0x80, 13, 0, 4, 1, 2, 3, 4];
    let chain = [
        header_frame(0x80, 14, &[0; 40]),
        header_frame(0x80, 13, &[0; 8]),
        header_frame(0x80, 12, &control),
        header_frame(0x80, 15, &ber),
    ]
    .concat();
    let mut control_reply = control;
    control_reply[8] = 0x10; // C on the unsupported reverse-header request.
    let mut ber_reply = ber;
    ber_reply[3] = 1; // One damaged bit in the padding.
    ber_reply[7] = 1;
    ber_reply[8] = 0;
    let expected = [
        header_frame(0, 14, &captured.fixed_headers[0]),
        header_frame(0, 13, &captured.ipv6_ext_headers),
        header_frame(0, 12, &control_reply),
        header_frame(0, 15, &ber_reply),
    ]
    .concat();
    for mode in Mode::ALL {
        // Type 12 requests the minimum reply size, removing the damaged padding.
        check_header_response(mode, true, &captured, &chain, &[1, 2, 3, 5], &expected);
    }
}

#[test]
fn retired_header_numbers_do_not_request_header_data_or_reverse_attachment() {
    let captured = CapturedHeaders {
        fixed_headers: vec![vec![0x45; 20]],
        ipv6_ext_headers: vec![17, 0, 1, 4, 0, 0, 0, 0],
    };
    let control = [0, 0, 0, 1, 0, 0, 0, 0, 0, 240, 0, 0];
    let chain = [
        header_frame(0, 247, &[0; 20]),
        header_frame(0, 246, &[0; 8]),
        header_frame(0x80, 12, &control),
    ]
    .concat();
    let expected = [
        header_frame(0x80, 247, &[0; 20]),
        header_frame(0x80, 246, &[0; 8]),
        header_frame(0, 12, &control),
    ]
    .concat();
    for mode in Mode::ALL {
        check_header_response(mode, true, &captured, &chain, &[], &expected);
    }
}

#[test]
fn fixed_header_reflection_fills_requested_and_copies_received_in_capture_order() {
    for (length, first_prefix, second_prefix, selector) in [
        (20, [0x45, 0, 0, 60], [0x45, 0, 0, 61], [0x45, 0, 0, 61]),
        (40, [0x60, 0, 1, 2], [0x60, 0, 2, 3], [0, 0, 2, 3]),
    ] {
        let mut first = first_prefix.to_vec();
        first.resize(length, 0x11);
        let mut second = second_prefix.to_vec();
        second.resize(length, 0x22);
        let captured = CapturedHeaders {
            fixed_headers: vec![first.clone(), second.clone()],
            ipv6_ext_headers: vec![],
        };
        let zero = vec![0; length];
        for selective in [false, true] {
            let mut selected = zero.clone();
            if selective {
                selected[..4].copy_from_slice(&selector);
            }
            let chain = [
                header_frame(0x80, 14, &selected),
                header_frame(0x80, 14, &zero),
                header_frame(0x80, 14, &zero),
            ]
            .concat();
            let mut selected_reply = if selective {
                second.clone()
            } else {
                first.clone()
            };
            if selective {
                selected_reply[..4].copy_from_slice(&selector);
            }
            let expected = [
                header_frame(0, 14, &selected_reply),
                header_frame(0, 14, if selective { &first } else { &second }),
                header_frame(0x10, 14, &zero),
            ]
            .concat();
            for mode in Mode::ALL {
                for strict in [false, true] {
                    check_header_response(mode, strict, &captured, &chain, &[], &expected);
                }
            }
        }
    }
}

#[test]
fn global_header_order_refusal_preserves_all_requests_before_copying() {
    for length in [20, 40] {
        let fixed = vec![0x11; length];
        let ext = vec![17, 1, 0x1e, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let captured = CapturedHeaders {
            fixed_headers: vec![fixed],
            ipv6_ext_headers: ext,
        };
        let mut fixed_request = vec![0xa5; length];
        fixed_request[..4].fill(0);
        let mut ext_request = vec![0x5a; 16];
        ext_request[..8].fill(0);
        let chain = [
            header_frame(0x80, 13, &ext_request),
            header_frame(0x80, 14, &fixed_request),
            header_frame(0x80, 13, &ext_request),
        ]
        .concat();
        let expected = [
            header_frame(0x10, 13, &ext_request),
            header_frame(0x10, 14, &fixed_request),
            header_frame(0x10, 13, &ext_request),
        ]
        .concat();
        for mode in Mode::ALL {
            for strict in [false, true] {
                check_header_response(mode, strict, &captured, &chain, &[], &expected);
            }
        }
    }
}
