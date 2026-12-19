//! Independent RFC 9503 sender bytes and reflector first-owner routing.
#[path = "common/case.rs"]
mod case;
#[cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]
#[path = "common/reflector.rs"]
mod reflector;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;
#[path = "common/wire_mode.rs"]
mod wire_mode;

use clap::Parser;
use stamp_suite::{
    configuration::Configuration, sender, shutdown::CancellationToken, stats::StatsOutput,
};
use std::time::Duration;

use case::Case;
use wire_mode::Mode;

fn frame(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x80, kind];
    bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}

fn fields(bytes: &[u8]) -> Vec<(usize, u8, &[u8])> {
    let mut result = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        assert!(bytes.len() - pos >= 4, "partial TLV header");
        let end = pos + 4 + usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
        assert!(end <= bytes.len(), "truncated TLV value");
        result.push((pos, bytes[pos + 1], &bytes[pos + 4..end]));
        pos = end;
    }
    result
}

fn verify_signatures(bytes: &[u8], mode: Mode) {
    let base = mode.base();
    mode.assert_sealed(bytes);
    if mode.keyed() {
        let (pos, kind, digest) = *fields(&bytes[base..]).last().unwrap();
        assert_eq!(kind, 8);
        assert_eq!(digest, &mode.tlv_digest(&bytes[..base + pos]));
    }
}

#[tokio::test]
async fn sender_emits_one_return_path_with_unique_network_order_children() {
    let srv6 = frame(
        4,
        &[
            0x20, 1, 0x0d, 0xb8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0x20, 1, 0x0d, 0xb8, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xab, 0xcd,
            0xef, 1,
        ],
    );
    let mpls = frame(3, &[0x12, 0x34, 0x50, 0xff, 0xab, 0xcd, 0xe1, 0xff]);
    let sid_text = "2001:db8:1122:3344:5566:7788:99aa:bbcc,2001:db8:fedc:ba98:7654:3210:abcd:ef01";
    for ip in ["127.0.0.1", "::1"] {
        let address = if ip == "::1" {
            frame(2, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        } else {
            frame(2, &[127, 0, 0, 1])
        };
        let profiles = [
            (vec!["--return-path-cc", "0"], frame(1, &[0, 0, 0, 0])),
            (vec!["--return-path-cc", "1"], frame(1, &[0, 0, 0, 1])),
            (vec!["--return-address", ip], address.clone()),
            (vec!["--return-srv6-sids", sid_text], srv6.clone()),
            (
                vec!["--return-sr-mpls-labels", "74565,703710"],
                mpls.clone(),
            ),
            (
                vec!["--return-srv6-sids", sid_text, "--return-address", ip],
                [srv6.clone(), address.clone()].concat(),
            ),
            (
                vec![
                    "--return-sr-mpls-labels",
                    "74565,703710",
                    "--return-address",
                    ip,
                ],
                [mpls.clone(), address.clone()].concat(),
            ),
        ];
        for mode in Mode::ALL {
            for (options, expected) in &profiles {
                let _case = Case::new(format!("{ip} {mode:?} options={options:?}"));
                let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                let port = peer.local_addr().unwrap().port().to_string();
                let mut args = vec![
                    "stamp-suite",
                    "--local-addr",
                    ip,
                    "--remote-addr",
                    ip,
                    "--local-port",
                    "0",
                    "--remote-port",
                    &port,
                    "--count",
                    "1",
                    "--hwtstamp",
                    "off",
                ];
                args.extend(options.iter().copied());
                args.extend(mode.key_args());
                let conf = Configuration::parse_from(args);
                conf.validate().unwrap();
                let shutdown = CancellationToken::new();
                let output = StatsOutput::new(conf.output_format).unwrap();
                let check = async {
                    let mut request = [0; 512];
                    let (len, source) = peer.recv_from(&mut request).await.unwrap();
                    let bytes = &request[..len];
                    let base = mode.base();
                    let top = fields(&bytes[base..]);
                    let paths: Vec<_> = top.iter().filter(|(_, kind, _)| *kind == 10).collect();
                    assert_eq!(paths.len(), 1, "{ip}, mode={mode:?}, {options:?}");
                    assert_eq!(paths[0].2, expected);
                    let mut counts = [0; 5];
                    for (_, kind, value) in fields(paths[0].2) {
                        counts[usize::from(kind)] += 1;
                        assert!(!value.is_empty());
                    }
                    assert!(counts[1] <= 1 && counts[2] <= 1 && counts[3] + counts[4] <= 1);
                    assert!(counts[1] == 0 || counts[2] + counts[3] + counts[4] == 0);
                    verify_signatures(bytes, mode);
                    assert_ne!(source.port(), peer.local_addr().unwrap().port());
                    shutdown.cancel();
                };
                let (stats, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(
                        async {
                            sender::run_sender_with_output(
                                &conf,
                                &output,
                                sender::SenderObservers::default(),
                                shutdown.clone(),
                            )
                            .await
                            .expect("sender startup/run")
                        },
                        check
                    )
                })
                .await
                .expect("sender did not originate the return path");
                assert_eq!(stats.packets_sent, 1);
                assert_eq!(stats.packets_received, 0);
            }
        }
    }
}

#[cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]
fn packet(mode: Mode, seq: u32, tlvs: &[u8]) -> Vec<u8> {
    let mut bytes = mode.request(seq);
    bytes.extend_from_slice(tlvs);
    mode.append_hmac_tlv(&mut bytes);
    mode.seal(&mut bytes);
    bytes
}

#[cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]
#[test]
fn reflector_first_return_path_owns_routing_even_when_unusable() {
    use reflector::Reflector;
    use std::net::UdpSocket;
    let same_link = frame(10, &frame(1, &[0, 0, 0, 1]));
    let suppress = frame(10, &frame(1, &[0, 0, 0, 0]));
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let _case = Case::new(format!("{ip} {mode:?}"));
            let mut command = Reflector::command(ip);
            command.args(["--hwtstamp", "off"]);
            command.args(mode.key_args());
            if mode.keyed() {
                command.arg("--verify-tlv-hmac");
            }
            let child = Reflector::spawn(command).unwrap();
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.connect(child.address).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let base = mode.base();
            for (index, (first, expected_flags)) in [
                (
                    same_link.clone(),
                    if cfg!(target_os = "linux") { 0 } else { 0x80 },
                ),
                (frame(10, &frame(4, &[])), 0xc0),
                (frame(10, &frame(3, &[])), 0xc0),
                (frame(10, &[0xde, 0xad]), 0xc0),
            ]
            .into_iter()
            .enumerate()
            {
                let extra = [first.clone(), suppress.clone()].concat();
                let request = packet(mode, index as u32, &extra);
                peer.send(&request).unwrap();
                let mut data = [0; 512];
                let len = peer.recv(&mut data).unwrap();
                let reply = &data[..len];
                assert_eq!(len, request.len());
                assert_eq!(&reply[..4], &(index as u32).to_be_bytes());
                assert_eq!(reply[base] & 0xc0, expected_flags);
                assert_eq!(&reply[base + 1..base + 4], &first[1..4]);
                if first.len() >= 8 {
                    // Compare values separately from newly derived flags.
                    let actual = fields(&reply[base + 4..base + first.len()]);
                    let expected = fields(&first[4..]);
                    assert_eq!(actual, expected);
                } else {
                    assert_eq!(&reply[base + 4..base + first.len()], &first[4..]);
                }
                assert_eq!(
                    &reply[base + first.len() + 1..base + extra.len()],
                    &suppress[1..]
                );
                verify_signatures(reply, mode);
            }
            // A later same-link command must not override the first no-reply.
            let request = packet(mode, 40, &[suppress.clone(), same_link.clone()].concat());
            peer.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            peer.send(&request).unwrap();
            let error = peer.recv(&mut [0; 512]).unwrap_err();
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            // Prove the receiver is live after suppression, with no retry.
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let request = packet(mode, 41, &same_link);
            peer.send(&request).unwrap();
            let mut data = [0; 512];
            let len = peer.recv(&mut data).unwrap();
            assert_eq!(&data[..4], &41u32.to_be_bytes());
            verify_signatures(&data[..len], mode);
        }
    }
}

#[cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]
#[test]
fn reflector_normalizes_return_path_children_and_preserves_failure_values() {
    use reflector::Reflector;
    use std::net::UdpSocket;
    let mut control = frame(1, &u32::MAX.to_be_bytes());
    control[0] = 0xff;
    let mut ignored_address = frame(2, &[0xaa]);
    ignored_address[0] = 0xff;
    let mut unknown = frame(8, &[0x12, 0x34]); // Child registry, not top-level HMAC.
    unknown[0] = 0xff;
    let valid = [control.clone(), ignored_address, unknown].concat();
    let expected = vec![
        0, 1, 0, 4, 0, 0, 0, 1, 0x80, 2, 0, 1, 0xaa, 0x80, 8, 0, 2, 0x12, 0x34,
    ];
    let mut malformed_tail = control.clone();
    malformed_tail.extend_from_slice(&[0xff, 2, 0, 16, 0xaa]);
    let mut short_tail = control.clone();
    short_tail.push(0xff);
    let cases = [
        (valid.clone(), expected, None),
        // Only the first Control Code owns the decision. Normalize the
        // ignored child's flags, preserving even its reserved value bits.
        (
            vec![0xff, 1, 0, 4, 0, 0, 0, 1, 0x7f, 1, 0, 4, 1, 2, 3, 0],
            vec![0, 1, 0, 4, 0, 0, 0, 1, 0x80, 1, 0, 4, 1, 2, 3, 0],
            None,
        ),
        // A later Control Code overrides earlier well-framed parameters.
        (
            vec![0x7f, 4, 0, 0, 0xff, 1, 0, 4, 1, 2, 3, 1],
            vec![0x80, 4, 0, 0, 0, 1, 0, 4, 0, 0, 0, 1],
            None,
        ),
        // A malformed first code cannot be replaced by a valid duplicate.
        (
            vec![0xff, 1, 0, 1, 0, 0xff, 1, 0, 4, 0, 0, 0, 0],
            vec![0xff, 1, 0, 1, 0, 0xff, 1, 0, 4, 0, 0, 0, 0],
            Some(0),
        ),
        (malformed_tail.clone(), malformed_tail, Some(8)),
        (short_tail.clone(), short_tail, Some(8)),
        (frame(2, &[0xaa]), frame(2, &[0xaa]), Some(0)),
        (frame(4, &[]), frame(4, &[]), Some(0)),
        (frame(3, &[]), frame(3, &[]), Some(0)),
        (
            [control.clone(), frame(4, &[])].concat(),
            [vec![0, 1, 0, 4, 0, 0, 0, 1], frame(4, &[])].concat(),
            None,
        ),
    ];
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for strict in [false, true] {
                let _case = Case::new(format!("{ip} {mode:?} strict={strict}"));
                let mut command = Reflector::command(ip);
                command.args(["--hwtstamp", "off"]);
                command.args(mode.key_args());
                if mode.keyed() {
                    command.arg("--verify-tlv-hmac");
                }
                if strict {
                    command.arg("--strict-packets");
                }
                let child = Reflector::spawn(command).unwrap();
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.connect(child.address).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let base = mode.base();
                for (index, (value, expected, malformed)) in cases.iter().enumerate() {
                    let access = frame(6, &[0x1f, 1, 0xa5, 0x5a]);
                    let path = frame(10, value);
                    let request =
                        packet(mode, index as u32, &[path.clone(), access.clone()].concat());
                    peer.send(&request).unwrap();
                    let mut data = [0; 512];
                    let len = peer.recv(&mut data).unwrap();
                    let reply = &data[..len];
                    assert_eq!(len, request.len());
                    let mut expected = expected.clone();
                    if let Some(offset) = malformed {
                        if expected.len() - offset >= 4 {
                            expected[*offset] = 0x40;
                        }
                        assert_eq!(reply[base] & 0xe0, 0xc0);
                        assert_eq!(
                            &reply[base + path.len()..base + path.len() + access.len()],
                            &access
                        );
                    } else {
                        assert_eq!(
                            reply[base] & 0xe0,
                            if cfg!(target_os = "linux") { 0 } else { 0x80 }
                        );
                        assert_eq!(
                            &reply[base + path.len()..base + path.len() + access.len()],
                            &[0, 6, 0, 4, 0x10, 1, 0, 0]
                        );
                    }
                    assert_eq!(
                        &reply[base + 4..base + path.len()],
                        &expected,
                        "{ip}, mode={mode:?}, strict={strict}, case={index}"
                    );
                    verify_signatures(reply, mode);
                }
                if mode.keyed() {
                    for value in [
                        &valid,
                        &frame(1, &[0xff, 0xff, 0xff, 0xfe]),
                        &vec![0xff, 2, 0, 16, 0xaa],
                    ] {
                        let path = frame(10, value);
                        let mut request = packet(mode, 99, &path);
                        let last = request.len() - 1;
                        request[last] ^= 1; // Extension digest, outside base coverage.
                        peer.send(&request).unwrap();
                        let mut data = [0; 512];
                        let len = peer.recv(&mut data).unwrap();
                        let reply = &data[..len];
                        assert_ne!(reply[base] & 0x20, 0);
                        assert_eq!(reply[len - 20], 0x20, "failed HMAC also carries I");
                        assert_eq!(&reply[base + 1..base + path.len()], &path[1..]);
                        assert_eq!(&reply[len - 16..], &request[request.len() - 16..]);
                        mode.assert_sealed(reply);
                    }
                }
                // Ignore the unusable but well-framed list under Control Code 0.
                let suppressed = [frame(1, &[0xff, 0xff, 0xff, 0xfe]), frame(4, &[])].concat();
                peer.set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                peer.send(&packet(mode, 100, &frame(10, &suppressed)))
                    .unwrap();
                let error = peer.recv(&mut [0; 512]).unwrap_err();
                assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ));
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                peer.send(&packet(mode, 101, &frame(10, &control))).unwrap();
                let mut data = [0; 512];
                let len = peer.recv(&mut data).unwrap();
                assert_eq!(&data[..4], &101u32.to_be_bytes());
                assert_eq!(&data[base + 4..base + 12], &[0, 1, 0, 4, 0, 0, 0, 1]);
                verify_signatures(&data[..len], mode);
            }
        }
    }
}

/// Use literal TLV bytes for both sides. The following Access Report
/// distinguishes a skipped Return Path from an extension processing stop.
#[cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]
#[test]
fn return_path_duplicate_and_skipped_values_stay_opaque_on_wire() {
    use std::net::UdpSocket;
    let address = [0x80, 10, 0, 8, 0xff, 2, 0, 4, 192, 0, 2, 1];
    // Default redirection policy refuses the parent, but the selected
    // address is understood. Neither duplicate can own routing.
    let denied = [0x80, 10, 0, 8, 0, 2, 0, 4, 192, 0, 2, 1];
    let suppress = [0x80, 10, 0, 8, 0xff, 1, 0, 4, 0xff, 0xff, 0xff, 0xfe];
    let access = [0x80, 6, 0, 4, 0x1f, 1, 0xa5, 0x5a];
    let processed = [0, 6, 0, 4, 0x10, 1, 0, 0];
    let malformed = [0x80, 4, 0, 1, 0xaa];
    let cases = [
        (
            [&address[..], &[0x80, 10, 0, 0], &suppress, &access].concat(),
            [&denied[..], &[0x80, 10, 0, 0], &suppress, &processed].concat(),
        ),
        (
            [&address[..], &[0x80, 10, 0, 5, 0xff, 2, 0, 16, 3], &access].concat(),
            [
                &denied[..],
                &[0x80, 10, 0, 5, 0xff, 2, 0, 16, 3],
                &processed,
            ]
            .concat(),
        ),
        (
            [&malformed[..], &suppress, &access].concat(),
            [&[0x40, 4, 0, 1, 0xaa][..], &suppress, &access].concat(),
        ),
    ];
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let mut command = reflector::Reflector::command(ip);
            command.args(mode.key_args());
            if mode.keyed() {
                command.arg("--verify-tlv-hmac");
            }
            let server = reflector::Reflector::spawn(command).unwrap();
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.connect(server.address).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let base = mode.base();
            let mut buf = [0; 512];
            for (seq, (input, expected)) in cases.iter().enumerate() {
                let request = packet(mode, seq as u32, input);
                peer.send(&request).unwrap();
                let size = peer.recv(&mut buf).unwrap();
                assert_eq!(size, request.len());
                assert_eq!(
                    &buf[base..base + expected.len()],
                    expected,
                    "{ip} {mode:?} case {seq}"
                );
                verify_signatures(&buf[..size], mode);
            }
            if mode.keyed() {
                // A truncated padding TLV outside the covered prefix makes
                // the list echo-only. No suppression or digest replacement.
                let mut request = packet(mode, 42, &suppress);
                let digest_at = request.len() - 16;
                request.extend([0x80, 1, 0, 8, 0xab]);
                peer.send(&request).unwrap();
                let size = peer.recv(&mut buf).unwrap();
                assert_eq!(size, request.len());
                assert_eq!(&buf[base + 4..base + suppress.len()], &suppress[4..]);
                assert_eq!(
                    &buf[digest_at..digest_at + 16],
                    &request[digest_at..digest_at + 16]
                );
                mode.assert_sealed(&buf[..size]);
            }
        }
    }
}
