//! Independent sender bytes for the frozen ext-hdr-26 originated profile.
#[path = "common/case.rs"]
mod case;
#[cfg(target_os = "linux")]
#[path = "common/ipv6_headers.rs"]
mod ipv6_headers;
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

fn fields(bytes: &[u8]) -> Vec<(u8, &[u8])> {
    let mut result = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        assert!(bytes.len() - offset >= 4, "partial TLV header");
        assert_eq!(bytes[offset], 0x80, "sender U set, other flags clear");
        let end =
            offset + 4 + usize::from(u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]));
        assert!(end <= bytes.len(), "truncated TLV");
        result.push((bytes[offset + 1], &bytes[offset + 4..end]));
        offset = end;
    }
    result
}

fn check(bytes: &[u8], mode: Mode, expected: &[(u8, Vec<u8>)]) {
    let base = mode.base();
    assert_eq!(&bytes[..4], &[0; 4]);
    mode.assert_sealed(bytes);
    let actual = fields(&bytes[base..]);
    let mut expected: Vec<_> = expected
        .iter()
        .map(|(kind, value)| (*kind, value.as_slice()))
        .collect();
    let digest;
    if mode.keyed() && !expected.is_empty() {
        assert_eq!(actual.last().unwrap().0, 8);
        let last = bytes.len() - 20;
        digest = mode.tlv_digest(&bytes[..last]);
        expected.push((8, &digest));
    }
    assert_eq!(actual, expected);
}

fn configuration(peer: &tokio::net::UdpSocket, mode: Mode, extra: &[&str]) -> Configuration {
    let address = peer.local_addr().unwrap();
    let ip = address.ip().to_string();
    let port = address.port().to_string();
    let mut args = vec![
        "test",
        "--remote-addr",
        &ip,
        "--local-addr",
        &ip,
        "--local-port",
        "0",
        "--remote-port",
        &port,
        "--count",
        "1",
        "--hwtstamp",
        "off",
    ];
    args.extend_from_slice(extra);
    args.extend(mode.key_args());
    let conf = Configuration::try_parse_from(args).expect("sender arguments");
    conf.validate().unwrap();
    conf
}

async fn run(
    conf: &Configuration,
    observed: impl std::future::Future<Output = ()>,
    stop: CancellationToken,
) {
    let output = StatsOutput::new(conf.output_format).unwrap();
    let (stats, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            sender::run_sender_with_output(conf, &output, sender::SenderObservers::default(), stop),
            observed,
        )
    })
    .await
    .expect("sender did not originate the requested profile");
    let stats = stats.expect("validated sender startup/run");
    assert_eq!(stats.packets_sent, 1);
    assert_eq!(stats.packets_received, 0);
}

#[tokio::test]
async fn sender_control_request_is_unique_zero_length_and_opt_in() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for profile in 0..3 {
                let _case = Case::new(format!("{ip} {mode:?} profile={profile}"));
                let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                let extra: &[&str] = match profile {
                    0 => &[],
                    1 => &["--reflected-control-no-ext-hdr"],
                    _ => &[
                        "--reflected-control-no-ext-hdr",
                        "--reflected-control-count",
                        "3",
                        "--reflected-control-length",
                        "256",
                        "--reflected-control-interval-ns",
                        "1000000",
                    ],
                };
                let conf = configuration(&peer, mode, extra);
                let expected = match profile {
                    0 => vec![],
                    _ => vec![(12, vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0])],
                };
                let stop = CancellationToken::new();
                let observed = async {
                    let mut bytes = [0; 512];
                    let (len, source) = peer.recv_from(&mut bytes).await.unwrap();
                    assert_ne!(source.port(), peer.local_addr().unwrap().port());
                    check(&bytes[..len], mode, &expected);
                    stop.cancel();
                };
                run(&conf, observed, stop.clone()).await;
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[tokio::test]
async fn sender_fixed_header_requests_have_family_length_selector_and_zero_received() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for selector in [false, true] {
                let _case = Case::new(format!("{ip} {mode:?} selector={selector}"));
                let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                let extra = if selector {
                    vec![
                        "--reflected-fixed-hdr",
                        if ip == "::1" { "00000123" } else { "45000054" },
                    ]
                } else {
                    vec!["--reflected-fixed-hdr"]
                };
                let conf = configuration(&peer, mode, &extra);
                let mut value = vec![0; if ip == "::1" { 40 } else { 20 }];
                if selector {
                    value[..4].copy_from_slice(if ip == "::1" {
                        &[0, 0, 1, 0x23]
                    } else {
                        &[0x45, 0, 0, 0x54]
                    });
                }
                let stop = CancellationToken::new();
                let observed = async {
                    let mut bytes = [0; 512];
                    let len = peer.recv(&mut bytes).await.unwrap();
                    check(&bytes[..len], mode, &[(14, value)]);
                    stop.cancel();
                };
                run(&conf, observed, stop.clone()).await;
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use ipv6_headers::{enable_capture, receive, Values};

    #[tokio::test]
    #[ignore = "requires STAMP_HEADER_NETNS_TESTS=1 inside unshare -Urn"]
    async fn sender_header_requests_follow_actual_attached_order_and_select_subsets() {
        assert_eq!(
            std::env::var("STAMP_HEADER_NETNS_TESTS").as_deref(),
            Ok("1")
        );
        // SAFETY: geteuid takes no arguments and writes no caller memory.
        assert_eq!(unsafe { libc::geteuid() }, 0, "run inside unshare -Urn");
        assert!(std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success());
        for mode in Mode::ALL {
            for profile in 0..7 {
                let _case = Case::new(format!("{mode:?} profile={profile}"));
                let peer = tokio::net::UdpSocket::bind(("::1", 0)).await.unwrap();
                enable_capture(&peer);
                let (extra, expected, attached): (Vec<&str>, Values, Values) = match profile {
                    0..=2 => {
                        let mut hbh = vec![60, 1, 0x1e, 12];
                        hbh.extend(0x10..0x1c);
                        let mut dest = vec![17, 2, 0x1e, 20];
                        dest.extend(0x20..0x34);
                        let mut args = vec![
                            "--attach-ext-hdr",
                            "hbh:00011e0c101112131415161718191a1b",
                            "--attach-ext-hdr",
                            "dest:00021e14202122232425262728292a2b2c2d2e2f30313233",
                        ];
                        let expected = if profile == 0 {
                            args.push("--reflected-fixed-hdr");
                            vec![(14, vec![0; 40]), (13, vec![0; 16]), (13, vec![0; 24])]
                        } else if profile == 1 {
                            args.extend([
                                "--reflected-ipv6-ext-hdr",
                                "16:3c011e0c10111213",
                                "--reflected-ipv6-ext-hdr",
                                "24:11021e1420212223",
                                "--reflected-fixed-hdr",
                                "00000123",
                            ]);
                            let mut fixed = vec![0; 40];
                            fixed[..4].copy_from_slice(&[0, 0, 1, 0x23]);
                            let mut first = vec![0; 16];
                            first[..8].copy_from_slice(&hbh[..8]);
                            let mut second = vec![0; 24];
                            second[..8].copy_from_slice(&dest[..8]);
                            vec![(14, fixed), (13, first), (13, second)]
                        } else {
                            args.extend(["--reflected-ipv6-ext-hdr", "24"]);
                            vec![(13, vec![0; 24])]
                        };
                        (args, expected, vec![(0, hbh), (60, dest)])
                    }
                    3 | 4 | 6 => {
                        let mut args = vec!["--attach-ext-hdr", "hbh", "--attach-ext-hdr", "dest"];
                        let expected = if profile == 3 {
                            vec![(13, vec![0; 8]), (13, vec![0; 8])]
                        } else {
                            let (selector, next_header) = if profile == 4 {
                                ("8:11000104", 17)
                            } else {
                                ("8:3c000104", 60)
                            };
                            args.extend(["--reflected-ipv6-ext-hdr", selector]);
                            vec![(13, vec![next_header, 0, 1, 4, 0, 0, 0, 0])]
                        };
                        (
                            args,
                            expected,
                            vec![
                                (0, vec![60, 0, 1, 4, 0, 0, 0, 0]),
                                (60, vec![17, 0, 1, 4, 0, 0, 0, 0]),
                            ],
                        )
                    }
                    _ => (
                        vec![
                            "--attach-ext-hdr",
                            "dest:00013e0caabbccddeeff102030405060",
                            "--reflected-ipv6-ext-hdr",
                            "16:11013e0c00000000",
                        ],
                        vec![(
                            13,
                            vec![17, 1, 0x3e, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        )],
                        vec![(
                            60,
                            vec![
                                17, 1, 0x3e, 12, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20,
                                0x30, 0x40, 0x50, 0x60,
                            ],
                        )],
                    ),
                };
                let conf = configuration(&peer, mode, &extra);
                let stop = CancellationToken::new();
                let observed = async {
                    let (bytes, headers) = peer
                        .async_io(tokio::io::Interest::READABLE, || receive(&peer))
                        .await
                        .unwrap();
                    assert_eq!(headers, attached, "mode={mode:?}, profile={profile}");
                    check(&bytes, mode, &expected);
                    stop.cancel();
                };
                run(&conf, observed, stop.clone()).await;
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod reverse {
    use super::*;
    use stamp_suite::tlv::MicroSessionIdTlv;
    use std::os::fd::AsRawFd;
    use tokio::net::UdpSocket;

    fn set_reply_headers(peer: &UdpSocket, enabled: bool) {
        // More than the previous 256-byte ancillary buffer, including a
        // variable-length experimental option followed by PadN.
        let mut hop = vec![0u8, 32, 0x1e, 254];
        hop.resize(258, 0xab);
        hop.extend_from_slice(&[1, 4, 0, 0, 0, 0]);
        for (option, header) in [
            (libc::IPV6_HOPOPTS, hop.as_slice()),
            (libc::IPV6_DSTOPTS, &[0, 0, 0x3e, 4, 1, 2, 3, 4]),
        ] {
            // A zero length clears the sticky option if member 8 went first.
            let header = if enabled { header } else { &[] };
            // SAFETY: the live UDP socket and header outlive setsockopt.
            let rc = unsafe {
                libc::setsockopt(
                    peer.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    option,
                    header.as_ptr().cast(),
                    header.len() as _,
                )
            };
            assert_eq!(
                rc,
                0,
                "set reply headers: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    async fn respond(peer: &UdpSocket, mode: Mode, shared: bool) {
        // Type 12 warm-up is shared, so answer each member before
        // waiting for another probe. Either member can arrive first.
        for _ in 0..if shared { 2 } else { 1 } {
            let mut probe = [0; 512];
            let (len, from) = peer.recv_from(&mut probe).await.unwrap();
            let tlvs = fields(&probe[mode.base()..len]);
            let id = tlvs.iter().find(|f| f.0 == 11).map(|f| f.1[1]);
            assert_eq!(id.is_some(), shared);
            assert!(tlvs.iter().any(|f| f.0 == 12 && f.1[8..] == [0, 12, 0, 0]));
            let mut reply = vec![0; mode.base()];
            reply[mode.sender_sequence()..][..4].copy_from_slice(&probe[..4]);
            reply[mode.sender_timestamp()..][..8].copy_from_slice(&probe[mode.timestamp()..][..8]);
            if let Some(id) = id {
                reply.extend_from_slice(&[0, 11, 0, 4, 0, id, 0, id + 10]);
            }
            // Child C cannot hide headers the peer attaches independently.
            reply.extend_from_slice(&[0, 12, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0x10, 12, 0, 0]);
            if mode.keyed() {
                let digest = mode.tlv_digest(&reply);
                reply.extend_from_slice(&[0, 8, 0, 16]);
                reply.extend_from_slice(&digest);
            }
            mode.seal(&mut reply);
            if id != Some(7) {
                let mut stale = reply.clone();
                stale[mode.sender_timestamp()] ^= 1;
                mode.seal(&mut stale);
                peer.send_to(&stale, from).await.unwrap();
            }
            set_reply_headers(peer, id != Some(7));
            peer.send_to(&reply, from).await.unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "requires STAMP_HEADER_NETNS_TESTS=1 inside unshare -Urn"]
    async fn sender_observes_reply_ipv6_headers_after_admission_on_both_socket_paths() {
        assert_eq!(
            std::env::var("STAMP_HEADER_NETNS_TESTS").as_deref(),
            Ok("1")
        );
        assert!(std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .unwrap()
            .success());
        for mode in Mode::ALL {
            for shared in [false, true] {
                let _case = Case::new(format!("{mode:?} shared={shared}"));
                let peer = UdpSocket::bind("[::1]:0").await.unwrap();
                let mut args = vec!["--request-reply-ext-hdr"];
                if shared {
                    args.push("--cos");
                }
                let conf = configuration(&peer, mode, &args);
                let output = StatsOutput::new(conf.output_format).unwrap();
                let send = async {
                    let observers = sender::SenderObservers::default();
                    let stop = CancellationToken::new();
                    if shared {
                        let members =
                            [MicroSessionIdTlv::new(8, 18), MicroSessionIdTlv::new(7, 17)];
                        sender::run_micro_sessions(&conf, &members, &output, observers, stop)
                            .await
                            .unwrap()
                    } else {
                        vec![
                            sender::run_sender_with_output(&conf, &output, observers, stop)
                                .await
                                .unwrap(),
                        ]
                    }
                };
                let (reports, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(send, respond(&peer, mode, shared))
                })
                .await
                .unwrap();
                for (i, report) in reports.into_iter().enumerate() {
                    let m = report.measurements.unwrap();
                    assert_eq!(m.ipv6_ext_control.unwrap().cannot_add, 1);
                    if shared {
                        assert_eq!(m.ecn.unwrap().reply_ip_ecn, [1, 0, 0, 0]);
                    }
                    let h = m.reply_ipv6_headers.unwrap();
                    assert_eq!(h.unavailable, 0);
                    if i == 0 {
                        assert_eq!(m.mismatched_replies, 1);
                        assert_eq!((h.with_headers, h.empty), (1, 0));
                        assert_eq!(
                            serde_json::to_value(h.last).unwrap(),
                            serde_json::json!([
                                {"kind": 0, "length": 264, "next_header": 60, "option_types": [30]},
                                {"kind": 60, "length": 8, "next_header": 17, "option_types": [62]}
                            ])
                        );
                    } else {
                        assert_eq!((h.with_headers, h.empty), (0, 1));
                        assert_eq!(h.last.unwrap().len(), 0);
                    }
                }
            }
        }
    }
}
