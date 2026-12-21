//! Linux ingest/policy/control evidence on UDP ancillary and raw capture backends.
#![cfg(target_os = "linux")]
#[path = "common/case.rs"]
mod case;
#[path = "common/ipv6_headers.rs"]
mod ipv6_headers;
#[path = "common/reflector.rs"]
mod reflector;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;
#[path = "common/wire_mode.rs"]
mod wire_mode;

use std::{os::fd::AsRawFd, time::Duration};
use tokio::net::UdpSocket;

use case::Case;
use wire_mode::{Mode, KEY};
const DEFAULT_PNET: bool = cfg!(all(feature = "ttl-pnet", not(feature = "ttl-nix")));

async fn send(
    inject_raw: bool,
    peer: &UdpSocket,
    destination: std::net::SocketAddr,
    payload: &[u8],
    first_kind: u8,
    header: &[u8],
) -> Vec<u8> {
    if !inject_raw {
        peer.send(payload).await.unwrap();
        return vec![];
    }
    // Loopback exposes incomplete TX checksums to raw capture. Inject a full
    // independent IPv6/UDP wire packet rather than relaxing checksum validation.
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&peer.local_addr().unwrap().port().to_be_bytes());
    udp.extend_from_slice(&destination.port().to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0; 2]);
    udp.extend_from_slice(payload);
    let address = std::net::Ipv6Addr::LOCALHOST.octets();
    let mut pseudo = [
        address.as_slice(),
        address.as_slice(),
        &u32::from(udp_len).to_be_bytes(),
        &[0, 0, 0, 17],
        &udp,
    ]
    .concat();
    if pseudo.len() % 2 != 0 {
        pseudo.push(0);
    }
    let mut sum: u32 = pseudo
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    udp[6..8].copy_from_slice(&if checksum == 0 { u16::MAX } else { checksum }.to_be_bytes());
    let mut fixed = vec![0; 40];
    fixed[0] = 0x60;
    fixed[4..6].copy_from_slice(&((header.len() + udp.len()) as u16).to_be_bytes());
    fixed[6] = first_kind;
    fixed[7] = 255;
    fixed[8..24].copy_from_slice(&address);
    fixed[24..40].copy_from_slice(&address);
    let wire = [fixed.as_slice(), header, &udp].concat();
    // SAFETY: socket returns a fresh fd, transferred once to OwnedFd on success.
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    assert!(fd >= 0, "raw socket: {}", std::io::Error::last_os_error());
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: fd is newly created, nonnegative and uniquely owned.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: an all-zero sockaddr_in6 is valid before its family/address are set.
    let mut target: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    target.sin6_family = libc::AF_INET6 as _;
    target.sin6_addr.s6_addr = address;
    // SAFETY: the socket, wire buffer and sockaddr remain live for this call;
    // the supplied lengths match their allocations.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            wire.as_ptr().cast(),
            wire.len(),
            0,
            std::ptr::addr_of!(target).cast(),
            std::mem::size_of_val(&target) as _,
        )
    };
    assert_eq!(
        sent,
        wire.len() as isize,
        "raw send: {}",
        std::io::Error::last_os_error()
    );
    fixed
}

async fn receive_reply(peer: &UdpSocket) -> (Vec<u8>, ipv6_headers::Values) {
    tokio::time::timeout(
        Duration::from_secs(3),
        peer.async_io(tokio::io::Interest::READABLE, || {
            ipv6_headers::receive(peer)
        }),
    )
    .await
    .unwrap()
    .unwrap()
}

fn frame(flags: u8, kind: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![flags, kind];
    bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}

fn packet(mode: Mode, seq: u32, chain: &[u8]) -> Vec<u8> {
    let mut bytes = mode.request(seq);
    mode.seal(&mut bytes);
    bytes.extend_from_slice(chain);
    mode.append_hmac_tlv(&mut bytes);
    bytes
}

fn check_reply(bytes: &[u8], mode: Mode, seq: u32, expected: &[u8]) {
    let base = mode.base();
    let sender_seq = mode.sender_sequence();
    assert_eq!(&bytes[sender_seq..sender_seq + 4], &seq.to_be_bytes());
    let mut expected = expected.to_vec();
    if mode.keyed() {
        let covered = [&bytes[..4], &expected].concat();
        expected.extend(frame(0, 8, &wire_hmac::digest(&KEY, &covered)));
    }
    assert_eq!(&bytes[base..], expected);
    mode.assert_sealed(bytes);
}

fn check_capture(
    child: &reflector::Reflector,
    pnet: bool,
    fixed_policy: bool,
    extension_policy: bool,
) {
    let diagnostics = child.diagnostics();
    let reports: Vec<_> = diagnostics
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|row| row["fields"]["message"] == "header_capture")
        .collect();
    assert_eq!(reports.len(), 1, "{diagnostics}");
    let fields = &reports[0]["fields"];
    assert_eq!(fields["local"], child.address.to_string());
    assert_eq!(fields["backend"], if pnet { "pnet" } else { "nix" });
    for name in ["fixed_ipv4", "fixed_ipv6", "atomic_fragment"] {
        assert_eq!(fields[name], pnet, "{name}");
    }
    assert_eq!(fields["max_tunnel_depth"], if pnet { 4 } else { 0 });
    for name in ["hop_by_hop", "destination_options", "routing"] {
        assert_eq!(fields[name], pnet || child.address.is_ipv6(), "{name}");
    }
    assert_eq!(
        fields["fragments"],
        if pnet { "drop" } else { "kernel_reassembly" }
    );
    assert_eq!(fields["fixed_policy"], fixed_policy);
    assert_eq!(fields["extension_policy"], extension_policy);
}

#[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
#[test]
fn udp_capture_capabilities_follow_the_socket_family_with_default_deny() {
    for ip in ["127.0.0.1", "::1"] {
        let child = reflector::Reflector::spawn(reflector::Reflector::command(ip)).unwrap();
        check_capture(&child, false, false, false);
    }
}

#[tokio::test]
#[ignore = "requires STAMP_HEADER_NETNS_TESTS=1 inside unshare -Urn"]
async fn reflector_disclosure_order_and_control_use_actual_headers_without_reverse_attachment() {
    prepare_loopback();
    check_backend(DEFAULT_PNET).await;
    #[cfg(all(feature = "ttl-pnet", feature = "ttl-nix"))]
    check_backend(true).await;
}

fn prepare_loopback() {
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
}

async fn check_backend(pnet: bool) {
    for policy in 0..5 {
        for mode in Mode::ALL {
            for strict in [false, true] {
                let _case = Case::new(format!(
                    "pnet={pnet} policy={policy} {mode:?} strict={strict}"
                ));
                let mut command = reflector_command(pnet, mode);
                match policy {
                    0 => {} // Default deny.
                    1 => {
                        command.args(["--reflect-ipv6-ext-header-from", "2001:db8::1"]);
                    }
                    2 => {
                        command.args(["--reflect-fixed-header-from", "::1"]);
                    }
                    3 => {
                        command.args(["--reflect-ipv6-ext-header-from", "::1"]);
                    }
                    _ => {
                        command.args([
                            "--reflect-fixed-header-from",
                            "::1",
                            "--reflect-ipv6-ext-header-from",
                            "::1",
                        ]);
                    }
                }
                if strict {
                    command.arg("--strict-packets");
                }
                let child = reflector::Reflector::spawn(command).unwrap();
                check_capture(
                    &child,
                    pnet,
                    matches!(policy, 2 | 4),
                    matches!(policy, 1 | 3 | 4),
                );
                let peer = UdpSocket::bind(("::1", 0)).await.unwrap();
                peer.connect(child.address).await.unwrap();
                ipv6_headers::enable_capture(&peer);
                // A skip-on-unknown experimental option with distinctive data.
                let header = [
                    17u8, 1, 0x1e, 12, 1, 2, 3, 4, 11, 12, 13, 14, 15, 16, 17, 18,
                ];
                // SAFETY: the live socket/header outlive the call, with exact buffer size.
                assert_eq!(
                    unsafe {
                        libc::setsockopt(
                            peer.as_raw_fd(),
                            libc::IPPROTO_IPV6,
                            libc::IPV6_DSTOPTS,
                            header.as_ptr().cast(),
                            header.len() as _,
                        )
                    },
                    0,
                    "attach: {}",
                    std::io::Error::last_os_error()
                );
                for controls in 0..3 {
                    for reversed in [false, true] {
                        let _case = Case::new(format!("controls={controls} reversed={reversed}"));
                        let mut ext = vec![0; 16];
                        ext[8..].fill(0xa5);
                        let mut fixed = vec![0; 40];
                        fixed[4..].fill(0x5a);
                        let chain = if reversed {
                            [frame(0x80, 13, &ext), frame(0x80, 14, &fixed)].concat()
                        } else {
                            [frame(0x80, 14, &fixed), frame(0x80, 13, &ext)].concat()
                        };
                        let mut control = vec![0, 0, 0, 1, 0, 0, 0, 0];
                        for _ in 0..controls {
                            control.extend([0, 12, 0, 0]);
                        }
                        let request_chain = if controls != 0 {
                            [chain, frame(0x80, 12, &control)].concat()
                        } else {
                            chain
                        };
                        let seq = (controls * 2 + usize::from(reversed)) as u32;
                        let captured_fixed = send(
                            pnet,
                            &peer,
                            child.address,
                            &packet(mode, seq, &request_chain),
                            60,
                            &header,
                        )
                        .await;
                        let (bytes, reply_headers) = receive_reply(&peer).await;
                        assert!(
                            reply_headers.is_empty(),
                            "matching reverse headers must not be attached"
                        );
                        let ext_reply = if !reversed && policy >= 3 {
                            frame(0, 13, &header)
                        } else {
                            frame(0x10, 13, &ext)
                        };
                        let fixed_reply = if pnet && !reversed && matches!(policy, 2 | 4) {
                            frame(0, 14, &captured_fixed)
                        } else {
                            frame(0x10, 14, &fixed)
                        }; // UDP ancillary capture cannot supply fixed headers.
                        let mut expected = if reversed {
                            [ext_reply, fixed_reply].concat()
                        } else {
                            [fixed_reply, ext_reply].concat()
                        };
                        if controls != 0 {
                            for offset in (8..control.len()).step_by(4) {
                                control[offset] = 0x10;
                            }
                            expected.extend(frame(0, 12, &control));
                        }
                        check_reply(&bytes, mode, seq, &expected);
                    }
                }
                if mode.keyed() {
                    let value = vec![0; 16];
                    let chain = frame(0x80, 13, &value);
                    let mut request = packet(mode, 99, &chain);
                    *request.last_mut().unwrap() ^= 1;
                    send(pnet, &peer, child.address, &request, 60, &header).await;
                    let (bytes, headers) = receive_reply(&peer).await;
                    assert!(headers.is_empty());
                    let base = mode.base();
                    let expected = [
                        frame(0x20, 13, &value),
                        frame(0x20, 8, &request[request.len() - 16..]),
                    ]
                    .concat();
                    assert_eq!(
                        &bytes[base..],
                        expected,
                        "failed integrity must not expose captured headers"
                    );
                    mode.assert_sealed(&bytes);
                }
            }
        }
    }
}

fn reflector_command(pnet: bool, mode: Mode) -> std::process::Command {
    let mut command = reflector::Reflector::command("::1");
    if pnet {
        command.args(["--interface", "lo"]);
        if !DEFAULT_PNET {
            command.args(["--reflector-backend", "pnet"]);
        }
    }
    command.args(["--hwtstamp", "off", "--reflected-control-max-count", "1"]);
    command.args(mode.key_args());
    if mode.keyed() {
        command.arg("--verify-tlv-hmac");
    }
    command
}

#[tokio::test]
#[ignore = "requires STAMP_HEADER_NETNS_TESTS=1 inside unshare -Urn"]
async fn reverse_headers_require_matching_policy_control_and_supported_options() {
    prepare_loopback();
    check_reverse(DEFAULT_PNET).await;
    #[cfg(all(feature = "ttl-pnet", feature = "ttl-nix"))]
    check_reverse(true).await;
}

async fn check_reverse(pnet: bool) {
    const DEST: [u8; 8] = [17, 0, 1, 4, 0, 0, 0, 0];
    const HOP: [u8; 8] = [60, 0, 1, 4, 0, 0, 0, 0];
    const OTHER: [u8; 8] = [17, 0, 30, 4, 1, 2, 3, 4];
    let both = [HOP, DEST].concat();
    for (allow, disclose) in [
        (None, true),
        (Some("2001:db8::1"), false),
        (Some("::1"), false),
        (Some("::1"), true),
    ] {
        for mode in Mode::ALL {
            let _case = Case::new(format!(
                "pnet={pnet} allow={allow:?} disclose={disclose} {mode:?}"
            ));
            let mut command = reflector_command(pnet, mode);
            if let Some(ip) = allow {
                command.args(["--reply-ext-hdr-to", ip]);
            }
            if disclose {
                command.args(["--reflect-ipv6-ext-header-from", "::1"]);
            }
            let child = reflector::Reflector::spawn(command).unwrap();
            let peer = UdpSocket::bind(("::1", 0)).await.unwrap();
            peer.connect(child.address).await.unwrap();
            ipv6_headers::enable_capture(&peer);
            // Alternate successful and denied requests on the same socket.
            for (seq, (kind, headers, controls)) in [
                (0, both.as_slice(), 1),
                (60, &DEST, 0),
                (60, &DEST, 1),
                (60, &DEST, 2),
                (0, &DEST, 1),
                (60, &OTHER, 1),
                (17, &[], 1),
            ]
            .into_iter()
            .enumerate()
            {
                let seq = seq as u32 + 1;
                let _case = Case::new(format!("seq={seq}"));
                let mut control = vec![0, 0, 0, 1, 0, 0, 0, 0];
                let mut chain = Vec::new();
                let mut expected = Vec::new();
                if kind == 60 {
                    chain.extend(frame(0x80, 13, &[0; 8]));
                    expected.extend(if disclose {
                        frame(0, 13, headers)
                    } else {
                        frame(0x10, 13, &[0; 8])
                    });
                }
                let attach = allow == Some("::1")
                    && controls == 1
                    && !headers.is_empty()
                    && headers != OTHER;
                if controls > 0 {
                    for _ in 0..controls {
                        control.extend([0, 12, 0, 0]);
                    }
                    chain.extend(frame(0x80, 12, &control));
                    if !attach {
                        for i in (8..control.len()).step_by(4) {
                            control[i] = 0x10;
                        }
                    }
                    expected.extend(frame(0, 12, &control));
                }
                send(
                    true,
                    &peer,
                    child.address,
                    &packet(mode, seq, &chain),
                    kind,
                    headers,
                )
                .await;
                let (bytes, actual) = receive_reply(&peer).await;
                check_reply(&bytes, mode, seq, &expected);
                let wanted = match (attach, headers.len()) {
                    (true, 16) => vec![(0, HOP.to_vec()), (60, DEST.to_vec())],
                    (true, _) => vec![(kind, DEST.to_vec())],
                    _ => vec![],
                };
                assert_eq!(actual, wanted);
            }
            if mode.keyed() {
                let control = [0, 0, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0];
                let mut request = packet(mode, 99, &frame(0x80, 12, &control));
                *request.last_mut().unwrap() ^= 1;
                send(true, &peer, child.address, &request, 0, &both).await;
                let (bytes, actual) = receive_reply(&peer).await;
                assert!(actual.is_empty());
                let expected = [
                    frame(0x20, 12, &control),
                    frame(0x20, 8, &request[request.len() - 16..]),
                ]
                .concat();
                assert_eq!(&bytes[mode.base()..], expected);
                mode.assert_sealed(&bytes);
            }
        }
    }
}
