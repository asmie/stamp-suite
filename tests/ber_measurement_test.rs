//! End-to-end BER measurement (draft-ietf-bpm-stamp-ber-02): padding repair and
//! peer compatibility.
#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
#[path = "common/child.rs"]
mod child;
#[path = "common/context.rs"]
mod context;
#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
#[path = "common/reflector.rs"]
mod reflector;

use clap::Parser;
use stamp_suite::{
    configuration::Configuration,
    crypto::HmacKey,
    receiver::{process_stamp_packet, ProcessingContext},
    sender::run_sender,
    stats::OutputFormat,
    tlv::{TlvList, TlvType},
};
use std::time::Duration;
use tokio::net::UdpSocket;

fn make_ctx<'a>() -> ProcessingContext<'a> {
    context::reflector_context()
}

fn offset(data: &[u8], base: usize, kind: u8) -> usize {
    let mut p = base;
    while p + 4 <= data.len() {
        if data[p + 1] == kind {
            return p;
        }
        p += 4 + usize::from(u16::from_be_bytes([data[p + 2], data[p + 3]]));
    }
    panic!("missing TLV {kind}");
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FirstReply {
    Valid,
    BerU,
    PaddingU,
    MissingPattern,
    BaseOnly,
}

async fn measurement(ip: &str, auth: bool, first: FirstReply) {
    let unsupported = matches!(first, FirstReply::BerU | FirstReply::PaddingU);
    let peer = UdpSocket::bind((ip, 0)).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let mut args = vec![
        "test".to_string(),
        "--local-addr".into(),
        ip.into(),
        "--local-port".into(),
        "0".into(),
        "--remote-addr".into(),
        ip.into(),
        "--remote-port".into(),
        port.to_string(),
        "--ber".into(),
        "--ber-padding-size".into(),
        "16".into(),
        "--ber-interval".into(),
        "1".into(),
        "--send-delay".into(),
        "30".into(),
        "--count".into(),
        "3".into(),
        "--timeout".into(),
        "1".into(),
    ];
    if auth {
        args.extend(
            [
                "--auth-mode",
                "A",
                "--hmac-key",
                "abababababababababababababababab",
            ]
            .map(str::to_string),
        );
    }
    if first == FirstReply::MissingPattern {
        args.extend(["--ber-pattern".into(), "ff00ff00".into()]);
    }
    let conf = Configuration::try_parse_from(args).unwrap();
    let task = tokio::spawn(async move {
        let key = HmacKey::new(vec![0xab; 16]).unwrap();
        for i in 0..3 {
            let mut buf = [0; 4096];
            let (len, src) = peer.recv_from(&mut buf).await.unwrap();
            let mut data = buf[..len].to_vec();
            let base = if auth { 112 } else { 44 };
            let list = TlvList::parse(&data[base..]).unwrap();
            let has_count = list
                .non_hmac_tlvs()
                .iter()
                .any(|t| t.tlv_type == TlvType::ResidualBer);
            assert_eq!(has_count, !unsupported || i == 0);
            let padding = offset(&data, base, 1);
            if !unsupported {
                // Four consecutive forward errors cross the byte boundary.
                data[padding + 4] ^= 0x03;
                data[padding + 5] ^= 0xc0;
            }
            let mut ctx = make_ctx();
            ctx.hmac_key = auth.then_some(&key);
            ctx.require_hmac = auth;
            ctx.verify_tlv_hmac = auth;
            let mut reflected = process_stamp_packet(&data, src, 64, auth, &ctx)
                .unwrap()
                .data;
            if !unsupported {
                let padding = offset(&reflected, base, 1);
                assert_eq!(&reflected[padding + 4..padding + 20], &[0xff, 0].repeat(8));
                let count = offset(&reflected, base, 15);
                assert_eq!(reflected[count], 0);
                assert_eq!(&reflected[count + 4..count + 8], &4u32.to_be_bytes());
                // One independent reverse error; HMAC must remain valid.
                reflected[padding + 4] ^= 0x80;
            }
            if i == 0 {
                match first {
                    FirstReply::Valid => {}
                    FirstReply::BaseOnly => reflected.truncate(base),
                    FirstReply::BerU | FirstReply::PaddingU => {
                        let kind = if first == FirstReply::BerU { 15 } else { 1 };
                        let flag = offset(&reflected, base, kind);
                        reflected[flag] |= 0x80;
                    }
                    FirstReply::MissingPattern => {
                        // Strip only the explicit default pattern from an open reply.
                        let ber = offset(&reflected, base, 15);
                        assert_eq!(
                            &reflected[ber + 12..ber + 20],
                            &[0, 13, 0, 4, 255, 0, 255, 0]
                        );
                        reflected[ber + 2..ber + 4].copy_from_slice(&8u16.to_be_bytes());
                        reflected.drain(ber + 12..ber + 20);
                    }
                }
            }
            peer.send_to(&reflected, src).await.unwrap();
            // A duplicate reflected datagram must not double BER totals.
            if !unsupported {
                peer.send_to(&reflected, src).await.unwrap();
            }
        }
    });
    let stats = tokio::time::timeout(Duration::from_secs(5), run_sender(&conf))
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap();
    assert_eq!(stats.packets_received, 3);
    let ber = stats.ber.as_ref().unwrap();
    assert_eq!(ber.disabled_by_peer, unsupported);
    let samples = match first {
        FirstReply::Valid => 3,
        FirstReply::MissingPattern | FirstReply::BaseOnly => 2,
        FirstReply::BerU | FirstReply::PaddingU => 0,
    };
    let received = if unsupported { 1 } else { 3 };
    assert_eq!(ber.measurement_point, "session_sender");
    assert_eq!(ber.replies_received, received);
    assert_eq!(
        ber.intervals
            .iter()
            .map(|i| i.replies_received)
            .sum::<u64>(),
        received
    );
    for direction in [&ber.forward, &ber.reverse] {
        assert_eq!(direction.packets_received, samples);
        assert_eq!(direction.valid_samples, samples);
        assert_eq!(direction.excluded_samples, received - samples);
        assert_eq!(direction.packet_error_ratio, (!unsupported).then_some(1.0));
    }
    if unsupported {
        let render = |format| {
            let mut out = Vec::new();
            stats.write_report(&mut out, format, false, false).unwrap();
            String::from_utf8(out).unwrap()
        };
        let text = render(OutputFormat::Text);
        assert!(text.contains("measurement_point=session_sender replies_received=1"));
        assert_eq!(
            text.matches("valid_samples=0 excluded_samples=1").count(),
            2
        );
        assert_eq!(text.matches("BER=n/a packet_error_ratio=n/a").count(), 2);
        let json: serde_json::Value = serde_json::from_str(&render(OutputFormat::Json)).unwrap();
        assert_eq!(
            json["ber"]["intervals"][0]["reverse"]["excluded_samples"],
            1
        );
        let csv = render(OutputFormat::Csv);
        assert!(csv.contains(&serde_json::to_string(ber).unwrap().replace('"', "\"\"")));
    }
    if !unsupported {
        assert_eq!(ber.forward.padding_bits, samples * 128);
        assert_eq!(ber.forward.bit_errors, samples * 4);
        assert_eq!(ber.forward.max_burst_bits, Some(4));
        assert_eq!(ber.forward.average_max_burst_bits, Some(4.0));
        assert_eq!(ber.reverse.bit_errors, samples);
        assert_eq!(ber.reverse.max_burst_bits, Some(1));
        assert_eq!(ber.forward.bit_error_ratio, Some(4.0 / 128.0));
        assert_eq!(
            ber.intervals
                .iter()
                .map(|i| i.forward.packets_received)
                .sum::<u64>(),
            samples
        );
    }
}
#[tokio::test]
async fn ipv4_open_measurement() {
    measurement("127.0.0.1", false, FirstReply::Valid).await;
}
#[tokio::test]
async fn ipv6_open_measurement() {
    measurement("::1", false, FirstReply::Valid).await;
}
#[tokio::test]
async fn ipv4_auth_measurement() {
    measurement("127.0.0.1", true, FirstReply::Valid).await;
}
#[tokio::test]
async fn ipv6_auth_measurement() {
    measurement("::1", true, FirstReply::Valid).await;
}
#[tokio::test]
async fn unsupported_peer_disables_ber_only() {
    measurement("127.0.0.1", false, FirstReply::BerU).await;
}
#[tokio::test]
async fn padding_u_disables_ber_only() {
    measurement("127.0.0.1", false, FirstReply::PaddingU).await;
    measurement("::1", true, FirstReply::PaddingU).await;
}
#[tokio::test]
async fn missing_explicit_default_drops_only_one_ber_sample() {
    measurement("127.0.0.1", false, FirstReply::MissingPattern).await;
}

#[tokio::test]
async fn base_only_reply_is_received_but_excluded_from_both_ber_directions() {
    measurement("127.0.0.1", false, FirstReply::BaseOnly).await;
    measurement("::1", true, FirstReply::BaseOnly).await;
}

/// A reflector without TLV support (`--tlv-mode ignore`) returns every TLV
/// with the sender's U flag, Extra Padding included. The sender must take U on
/// the BER TLV as "unsupported" (draft-ietf-bpm-stamp-ber-02 §5.1) whatever
/// the TLV order, warn once and keep measuring delay and loss.
#[test]
#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
fn tlv_unaware_reflector_disables_ber_with_one_warning() {
    use std::process::Command;
    for ip in ["127.0.0.1", "::1"] {
        let mut command = reflector::Reflector::command(ip);
        command.args(["--tlv-mode", "ignore", "--hwtstamp", "off"]);
        let reflector = reflector::Reflector::spawn(command).unwrap();
        let output = child::ChildProcess::spawn(
            Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
                .args([
                    "--remote-addr",
                    ip,
                    "--remote-port",
                    &reflector.address.port().to_string(),
                    "--local-addr",
                    ip,
                    "--local-port",
                    "0",
                    "--ber",
                    "--ber-padding-size",
                    "16",
                    "--count",
                    "4",
                    "--send-delay",
                    "20",
                    "--timeout",
                    "1",
                    "--hwtstamp",
                    "off",
                    "--output-format",
                    "json",
                ])
                .env("RUST_LOG", "info")
                .env("TOKIO_WORKER_THREADS", "2")
                .env_remove("STAMP_HMAC_KEY"),
        )
        .finish(Duration::from_secs(15));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{ip}: {stderr}");
        assert_eq!(
            stderr
                .matches("Peer reports BER unsupported; disabling BER and continuing STAMP")
                .count(),
            1,
            "{ip}: {stderr}\nreflector:\n{}",
            reflector.diagnostics()
        );
        let stats: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(stats["packets_received"], 4, "{ip}: {stats}");
        let ber = &stats["ber"];
        assert_eq!(ber["disabled_by_peer"], true, "{ip}: {stats}");
        assert_eq!(ber["forward"]["packets_received"], 0, "{ip}: {stats}");
        assert_eq!(ber["reverse"]["packets_received"], 0, "{ip}: {stats}");
    }
}

#[test]
fn reflector_reports_conformance_errors_and_repairs_both_serializations() {
    // Missing/duplicate padding, duplicate combined BER, duplicate patterns,
    // and a nonintegral number of repetitions require C on the outer TLV.
    for (pads, bers, patterns, size) in [
        (0, 1, 1, 4),
        (2, 1, 1, 4),
        (1, 2, 1, 4),
        (1, 1, 2, 4),
        (1, 1, 1, 3),
    ] {
        let mut value = vec![0; 8];
        for _ in 0..patterns {
            value.extend_from_slice(&[0x80, 13, 0, 4, 255, 0, 255, 0]);
        }
        let mut fields = vec![(15, value); bers];
        for _ in 0..pads {
            fields.push((1, vec![0; size]));
        }
        let reply = reflect_fields(&fields);
        for tlv in reply.iter().filter(|t| t.tlv_type == TlvType::ResidualBer) {
            assert!(!tlv.is_unrecognized());
            assert!(tlv.flags.conformant_reflected);
        }
    }
    let reply = reflect_fields(&[(15, vec![0; 8]), (1, vec![0; 4])]);
    assert_eq!(
        reply
            .iter()
            .find(|t| t.tlv_type == TlvType::ExtraPadding)
            .unwrap()
            .value,
        [255, 0, 255, 0]
    );
}

fn reflect_fields(fields: &[(u8, Vec<u8>)]) -> TlvList {
    let mut packet = vec![0; 44];
    for (kind, value) in fields {
        packet.extend_from_slice(&[0x80, *kind]);
        packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
        packet.extend_from_slice(value);
    }
    let response = process_stamp_packet(
        &packet,
        "127.0.0.1:12345".parse().unwrap(),
        64,
        false,
        &make_ctx(),
    )
    .unwrap();
    TlvList::parse(&response.data[44..]).unwrap()
}

#[test]
fn nested_unknown_and_short_patterns_preserve_values_and_stop_at_m() {
    let mut value = vec![0; 8];
    value.extend_from_slice(&[0xf0, 245, 0, 3, 1, 2, 3, 0x80, 13, 0, 4, 255, 0, 255, 0]);
    let reply = reflect_fields(&[(15, value), (1, vec![255, 0, 255, 0])]);
    let value = &reply.non_hmac_tlvs()[0].value;
    assert_eq!(&value[8..15], &[0x80, 245, 0, 3, 1, 2, 3]);
    assert_eq!(value[15], 0);
    let mut short = vec![0; 8];
    short.extend_from_slice(&[0x80, 13, 0, 3, 1, 2, 3, 0xb7, 245, 0, 0]);
    let reply = reflect_fields(&[(15, short), (1, vec![7; 4])]);
    assert_eq!(reply.non_hmac_tlvs()[0].value[8], 0x40);
    assert_eq!(
        reply.non_hmac_tlvs()[0].value[15],
        0xb7,
        "opaque remainder after nested M"
    );
    assert_eq!(reply.non_hmac_tlvs()[1].value, [7; 4]);
}

#[test]
fn short_pattern_stops_later_extensions_in_either_padding_order() {
    // A later malformed Return Path would normally have its own child marked M.
    // Once the pattern fails, its entire value must instead stay opaque.
    let path = vec![0x80, 2, 0, 16, 0xaa];
    let padding = (1, vec![7; 4]);
    for size in 0..4 {
        let mut value = vec![0; 8];
        value.extend_from_slice(&[0x90, 13, 0, size]);
        value.extend_from_slice(&[1, 2, 3][..usize::from(size)]);
        for padding_first in [false, true] {
            let mut fields = vec![
                (15, value.clone()),
                (4, vec![184, 0, 0, 0]),
                (10, path.clone()),
            ];
            let pad_index = if padding_first { 0 } else { fields.len() };
            fields.insert(pad_index, padding.clone());
            let reply = reflect_fields(&fields);
            let tlvs = reply.non_hmac_tlvs();
            let index = usize::from(padding_first);
            let ber = &tlvs[index];
            assert_eq!(ber.flags.to_byte(), 0x10, "C on the parent only");
            assert_eq!(&ber.value[..8], &[0; 8]);
            assert_eq!(ber.value[8], 0x40, "M on the child only");
            assert_eq!(&ber.value[9..], &value[9..]);
            assert_eq!(tlvs[pad_index].value, padding.1);
            assert_eq!(tlvs[pad_index].is_unrecognized(), !padding_first);
            for (tlv, (_, original)) in tlvs[index + 1..].iter().zip(&fields[index + 1..]) {
                assert_eq!(tlv.flags.to_byte(), 0x80);
                assert_eq!(&tlv.value, original);
            }
        }
    }
}

#[test]
fn truncated_short_pattern_reports_both_framing_and_length_errors() {
    let mut value = vec![0; 8];
    value.extend_from_slice(&[0x80, 13, 0, 3, 1]);
    let reply = reflect_fields(&[(15, value), (1, vec![7; 4])]);
    let fields = reply.non_hmac_tlvs();
    assert_eq!(fields[0].flags.to_byte(), 0x50);
    assert_eq!(fields[0].value[8], 0x40);
    assert!(fields[1].is_unrecognized());
    assert_eq!(fields[1].value, [7; 4]);
}

#[test]
fn empty_request_padding_sets_c_without_stopping_later_tlvs() {
    for pattern in [None, Some([1, 2, 3, 4, 5])] {
        let mut value = vec![0; 8];
        if let Some(bytes) = pattern {
            value.extend_from_slice(&[0x80, 13, 0, 5]);
            value.extend_from_slice(&bytes);
        }
        let reply = reflect_fields(&[(15, value), (1, vec![]), (4, vec![184, 0, 0, 0])]);
        let tlvs = reply.non_hmac_tlvs();
        assert_eq!(tlvs[0].flags.to_byte(), 0x10);
        assert_eq!(&tlvs[0].value[..8], &[0; 8]);
        assert!(tlvs[1].value.is_empty());
        assert!(tlvs[2].is_processable());
    }
}

#[test]
fn malformed_outer_and_nested_framing_preserve_the_outer_stop_boundary() {
    let reply = reflect_fields(&[(15, vec![0; 7]), (4, vec![184, 0, 0, 0])]);
    assert!(reply.non_hmac_tlvs()[0].is_malformed());
    assert!(reply.non_hmac_tlvs()[0].flags.conformant_reflected);
    assert!(reply.non_hmac_tlvs()[1].is_unrecognized());
    let mut truncated = vec![0; 8];
    truncated.extend_from_slice(&[0x80, 13, 0, 4, 1, 2]);
    let reply = reflect_fields(&[(15, truncated), (4, vec![184, 0, 0, 0]), (1, vec![0; 4])]);
    assert!(reply.non_hmac_tlvs()[0].is_malformed());
    assert_eq!(reply.non_hmac_tlvs()[0].value[8], 0x40);
    assert!(reply.non_hmac_tlvs()[1].is_unrecognized());
    assert_eq!(reply.non_hmac_tlvs()[1].value, [184, 0, 0, 0]);
}

#[test]
fn retired_legacy_types_are_unknown_and_do_not_repair_padding() {
    let reply = reflect_fields(&[
        (240, vec![255, 0]),
        (241, vec![0; 4]),
        (242, vec![0; 4]),
        // Revision 01 used the same fixed fields with a nested Type 241.
        (
            243,
            vec![0, 0, 0, 0, 0, 0, 0, 0, 0x80, 241, 0, 4, 1, 2, 3, 4],
        ),
        (1, vec![7; 4]),
    ]);
    for tlv in reply.iter().filter(|t| t.tlv_type != TlvType::ExtraPadding) {
        assert!(tlv.is_unrecognized());
        assert!(!tlv.flags.conformant_reflected);
    }
    assert_eq!(reply.non_hmac_tlvs()[4].value, [7; 4]);
}

#[test]
fn retired_pattern_in_type_15_is_unrecognized_and_preserved() {
    let mut value = vec![0; 8];
    value.extend_from_slice(&[0x80, 241, 0, 4, 1, 2, 3, 4]);
    let reply = reflect_fields(&[(15, value.clone()), (1, vec![255, 0, 255, 0])]);
    let ber = &reply.non_hmac_tlvs()[0];
    assert_eq!(ber.tlv_type, TlvType::ResidualBer);
    assert!(!ber.is_unrecognized());
    // The old pattern stays opaque with U set. The default matches the padding.
    assert_eq!(ber.value, value);
}

#[test]
fn invalid_hmac_does_not_rewrite_nested_flags_or_padding() {
    let mut value = vec![0; 8];
    value.extend_from_slice(&[0xf0, 13, 0, 4, 255, 0, 255, 0]);
    let mut packet = vec![0; 44];
    packet.extend_from_slice(&[0x80, 15, 0, 16]);
    packet.extend_from_slice(&value);
    packet.extend_from_slice(&[0x80, 1, 0, 4, 1, 2, 3, 4, 0x80, 8, 0, 16]);
    packet.extend_from_slice(&[0; 16]);
    let key = HmacKey::new(vec![0xab; 16]).unwrap();
    let mut ctx = make_ctx();
    ctx.hmac_key = Some(&key);
    ctx.verify_tlv_hmac = true;
    let reply =
        process_stamp_packet(&packet, "127.0.0.1:12345".parse().unwrap(), 64, false, &ctx).unwrap();
    let list = TlvList::parse(&reply.data[44..]).unwrap();
    assert!(list.non_hmac_tlvs()[0].is_integrity_failed());
    assert_eq!(list.non_hmac_tlvs()[0].value, value);
    assert_eq!(list.non_hmac_tlvs()[1].value, [1, 2, 3, 4]);
}

/// Exercise the shared final send path: it must regenerate the metadata HMAC
/// before the trailing corrected padding on both IPv4 and IPv6.
#[test]
#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
fn real_reflector_signs_repaired_ber_padding() {
    use stamp_suite::{
        sender::{build_auth_packet_with_tlvs, build_unauth_packet_with_tlvs},
        tlv::{ExtraPaddingTlv, ResidualBerValue, TypedTlv, RESIDUAL_BER_PATTERN_SUBTLV_TYPE},
    };
    use std::net::UdpSocket;
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let mut command = reflector::Reflector::command(ip);
            command.args([
                // The explicit four-byte pattern below takes precedence.
                "--ber-provisioned-pattern",
                "0102030405",
                "--hwtstamp",
                "off",
                "--hmac-key",
                "abababababababababababababababab",
            ]);
            if auth {
                command.args(["--auth-mode", "A"]);
            }
            let child = reflector::Reflector::spawn(command).unwrap();
            let addr = child.address;
            let sock = UdpSocket::bind((ip, 0)).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let key = HmacKey::new(vec![0xab; 16]).unwrap();
            let tlvs = [
                ResidualBerValue::request(
                    RESIDUAL_BER_PATTERN_SUBTLV_TYPE,
                    Some(&[255, 0, 255, 0]),
                )
                .unwrap()
                .to_raw()
                .unwrap(),
                ExtraPaddingTlv {
                    padding: [0xff, 0].repeat(8),
                }
                .to_raw(),
            ];
            let base = if auth { 112 } else { 44 };
            let mut request = if auth {
                build_auth_packet_with_tlvs(1, 0, 0, &key, None, &tlvs, Some(&key))
            } else {
                build_unauth_packet_with_tlvs(1, 0, 0, None, &tlvs, Some(&key))
            };
            let pad = offset(&request, base, 1);
            request[pad + 4] ^= 0x03;
            let mut buf = [0; 4096];
            sock.send_to(&request, addr).unwrap();
            let (len, _) = sock.recv_from(&mut buf).unwrap();
            let list = TlvList::parse(&buf[base..len]).unwrap();
            assert!(list.verify_hmac(&key, &buf[..4], &buf[base..len]).is_ok());
            assert!(list.iter().all(|t| !t.is_integrity_failed()));
            let count = offset(&buf[..len], base, 15);
            assert_eq!(&buf[count + 4..count + 8], &2u32.to_be_bytes());
            let pad = offset(&buf[..len], base, 1);
            assert_eq!(&buf[pad + 4..len], &[0xff, 0].repeat(8));
            assert!(offset(&buf[..len], base, 8) < pad);
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
#[tokio::test]
async fn stateful_type12_burst_measures_resized_ber_in_both_directions() {
    type12_burst(false).await;
    type12_burst(true).await;
}

#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
async fn type12_burst(provisioned: bool) {
    for (ip, auth) in [("127.0.0.1", false), ("::1", true)] {
        let mut command = reflector::Reflector::command(ip);
        command.args([
            "--hwtstamp",
            "off",
            "--stateful-reflector",
            "--reflected-control-max-count",
            "3",
        ]);
        let key = [
            "--auth-mode",
            "A",
            "--hmac-key",
            "abababababababababababababababab",
        ];
        if auth {
            command.args(key);
        }
        let local_pattern = ["--ber-provisioned-pattern", "0123456789"];
        if provisioned {
            command.args(local_pattern);
        }
        let peer = reflector::Reflector::spawn(command).unwrap();
        let port = peer.address.port().to_string();
        // A provisioned five-byte pattern must fill the 20-byte reply
        // padding without adding a Type 13 sub-TLV to the size budget.
        let (sent, returned) = if provisioned { (40u64, 20u64) } else { (16, 4) };
        let request_padding = sent.to_string();
        let reply_length = (if auth { 164 } else { 76 } + returned).to_string();
        let mut args = vec![
            "test",
            "--local-addr",
            ip,
            "--local-port",
            "0",
            "--remote-addr",
            ip,
            "--remote-port",
            &port,
            "--hwtstamp",
            "off",
            "--count",
            "3",
            "--send-delay",
            "100ms",
            "--timeout",
            "2",
            "--ber",
            "--ber-padding-size",
            &request_padding,
            "--reflected-control-count",
            "3",
            "--reflected-control-length",
            &reply_length,
        ];
        if provisioned {
            args.extend(local_pattern);
        }
        if auth {
            args.extend(key);
        }
        let conf = Configuration::try_parse_from(args).unwrap();
        let stats = tokio::time::timeout(Duration::from_secs(5), run_sender(&conf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stats.packets_received, 3, "{}", peer.diagnostics());
        let ber = stats.ber.unwrap();
        // The first reply has no padding. The next two probes request
        // two and three padded replies respectively.
        assert_eq!(ber.replies_received, 6);
        assert_eq!(ber.forward.excluded_samples, 0);
        assert_eq!(ber.reverse.excluded_samples, 1);
        assert_eq!(ber.forward.packets_received, 3);
        assert_eq!(ber.forward.padding_bits, 3 * sent * 8);
        assert_eq!(ber.reverse.packets_received, 5, "{}", peer.diagnostics());
        assert_eq!(ber.reverse.padding_bits, 5 * returned * 8);
        assert_eq!(ber.forward.bit_errors + ber.reverse.bit_errors, 0);
    }
}

#[test]
fn successor_fixed_counters_and_nested_pattern_are_processed() {
    // Independent wire bytes: outer Type 15, eight fixed bytes, then
    // pattern sub-TLV Type 13 with a four-byte FF00FF00 value. Set C
    // throughout the request to verify that the reflector ignores it.
    let mut packet = vec![0; 44];
    packet.extend_from_slice(&[
        0x90, 15, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 13, 0, 4, 255, 0, 255, 0,
    ]);
    packet.extend_from_slice(&[0x90, 1, 0, 4, 0xfc, 0xc0, 255, 0]);
    let reply = process_stamp_packet(
        &packet,
        "127.0.0.1:12345".parse().unwrap(),
        64,
        false,
        &make_ctx(),
    )
    .unwrap();
    let at = offset(&reply.data, 44, 15);
    assert_eq!(
        reply.data[at], 0,
        "successor BER must be recognized and conformant"
    );
    assert_eq!(&reply.data[at + 4..at + 12], &[0, 0, 0, 4, 0, 0, 0, 4]);
    assert_eq!(reply.data[at + 12], 0, "known pattern must be acknowledged");
    let pad = offset(&reply.data, 44, 1);
    assert_eq!(reply.data[pad], 0);
    assert_eq!(&reply.data[pad + 4..pad + 8], &[255, 0, 255, 0]);
}

#[test]
fn nested_framing_keeps_the_acknowledged_prefix_and_opaque_remainder() {
    let mut value = vec![0; 8];
    value.extend_from_slice(&[0x80, 13, 0, 4, 255, 0, 255, 0, 0x80, 245, 0, 5, 1]);
    let reply = reflect_fields(&[(15, value), (1, vec![0; 4])]);
    let raw = &reply.non_hmac_tlvs()[0];
    assert!(raw.is_malformed());
    assert_eq!(
        raw.value[8], 0,
        "valid prefix acknowledged before truncation"
    );
    assert_eq!(raw.value[16], 0xc0, "unknown truncated child gets U+M");
    let mut value = vec![0; 8];
    value.extend_from_slice(&[0x80, 13, 0, 3, 1, 2, 3, 0xb7, 245, 0, 5, 1]);
    let reply = reflect_fields(&[(15, value), (1, vec![7; 4])]);
    let raw = &reply.non_hmac_tlvs()[0];
    assert!(
        !raw.is_malformed(),
        "nested semantic M stops before the opaque remainder"
    );
    assert_eq!(raw.value[8], 0x40);
    assert_eq!(raw.value[15], 0xb7);
}

#[tokio::test]
async fn provisioned_pattern_omits_type13_and_measures_reverse_errors() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let conf = Configuration::try_parse_from([
        "test",
        "--local-addr",
        "127.0.0.1",
        "--local-port",
        "0",
        "--remote-addr",
        "127.0.0.1",
        "--remote-port",
        &peer.local_addr().unwrap().port().to_string(),
        "--ber",
        "--ber-provisioned-pattern",
        "123456789a",
        "--ber-padding-size",
        "15",
        "--count",
        "1",
        "--timeout",
        "1",
        "--hwtstamp",
        "off",
    ])
    .unwrap();
    let pattern = [0x12, 0x34, 0x56, 0x78, 0x9a];
    let task = tokio::spawn(async move {
        let mut buf = [0; 256];
        let (size, source) = peer.recv_from(&mut buf).await.unwrap();
        let request = &buf[..size];
        let at = offset(request, 44, 15);
        assert_eq!(
            &request[at..at + 12],
            &[128, 15, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let pad = offset(request, 44, 1);
        assert_eq!(&request[pad + 4..pad + 19], pattern.repeat(3));

        // Independent reply with no Type 13, two reported forward errors
        // and one reverse error in the last repetition.
        let mut reply = vec![0; 44];
        reply[0..4].copy_from_slice(&request[0..4]);
        reply[4..16].copy_from_slice(&request[4..16]);
        reply[16..24].copy_from_slice(&request[4..12]);
        reply[24..38].copy_from_slice(&request[..14]);
        reply.extend([0, 15, 0, 8, 0, 0, 0, 2, 0, 0, 0, 1]);
        reply.extend([0, 1, 0, 15]);
        reply.extend(pattern.repeat(3));
        *reply.last_mut().unwrap() ^= 1;
        peer.send_to(&reply, source).await.unwrap();
    });
    let stats = tokio::time::timeout(Duration::from_secs(5), run_sender(&conf))
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap();
    let ber = stats.ber.unwrap();
    assert_eq!(ber.forward.padding_bits, 120);
    assert_eq!(ber.reverse.padding_bits, 120);
    assert_eq!(ber.forward.bit_errors, 2);
    assert_eq!(ber.reverse.bit_errors, 1);
}
