//! Independent wire peer verifies sender summaries and final burst draining.
#[path = "common/child.rs"]
mod child;
#[path = "common/cos_lab.rs"]
mod cos_lab;
#[path = "sender_measurement_test/lab.rs"]
mod lab;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;
#[path = "common/wire_mode.rs"]
mod wire_mode;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[path = "common/wire_tos.rs"]
mod wire_tos;
use child::ChildProcess;
use std::{
    net::{SocketAddr, UdpSocket},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wire_mode::Mode;

struct Sender(ChildProcess);
impl Sender {
    fn start(peer: &UdpSocket, auth: bool, count: u32, copies: u16) -> Self {
        Self::start_profile(peer, auth, count, copies, true, &[])
    }
    fn start_profile(
        peer: &UdpSocket,
        auth: bool,
        count: u32,
        copies: u16,
        extensions: bool,
        extra: &[&str],
    ) -> Self {
        let target = peer.local_addr().unwrap();
        Self::start_between(
            SocketAddr::new(target.ip(), 0),
            target,
            auth,
            count,
            copies,
            extensions,
            extra,
        )
    }

    fn start_between(
        local: SocketAddr,
        target: SocketAddr,
        auth: bool,
        count: u32,
        copies: u16,
        extensions: bool,
        extra: &[&str],
    ) -> Self {
        let ip = target.ip().to_string();
        let mut command = Command::new(env!("CARGO_BIN_EXE_stamp-suite"));
        command
            .args([
                "--remote-addr",
                &ip,
                "--remote-port",
                &target.port().to_string(),
                "--local-addr",
                &local.ip().to_string(),
                "--local-port",
                &local.port().to_string(),
                "--count",
                &count.to_string(),
                "--hwtstamp",
                "off",
                "--output-format",
                "json",
                "--reflected-control-count",
                &copies.to_string(),
            ])
            .env_remove("STAMP_HMAC_KEY")
            .env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "2");
        if !extra.contains(&"--timeout") {
            command.args(["--timeout", "1"]);
        }
        if !extra.contains(&"--send-delay") {
            command.args(["--send-delay", "20"]);
        }
        if extensions {
            command.args(["--direct-measurement", "--follow-up-telemetry"]);
        }
        command.args(extra);
        if auth {
            command.args([
                "--auth-mode",
                "A",
                "--hmac-key",
                "ABABABABABABABABABABABABABABABAB",
            ]);
        }
        Self(ChildProcess::spawn(&mut command))
    }
    fn finish(self) -> serde_json::Value {
        let output = self.0.finish(Duration::from_secs(5));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}
fn ptp_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    (now.as_secs() << 32) | u64::from(now.subsec_nanos())
}
fn sign(parts: &[&[u8]]) -> [u8; 16] {
    wire_hmac::digest(&[0xAB; 16], &parts.concat())
}
fn reply(
    request: &[u8],
    auth: bool,
    reflected: u32,
    dm: [u32; 3],
    previous: Option<(u32, u64)>,
) -> (Vec<u8>, u64) {
    build_reply(request, auth, reflected, |bytes| {
        bytes.extend_from_slice(&[0, 5, 0, 12]);
        for n in dm {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
        bytes.extend_from_slice(&[0, 7, 0, 16]);
        let (previous_seq, previous_ts) = previous.unwrap_or((0, 0));
        bytes.extend_from_slice(&previous_seq.to_be_bytes());
        bytes.extend_from_slice(&previous_ts.to_be_bytes());
        bytes.extend_from_slice(&[2, 0, 0, 0]);
    })
}

fn build_reply(
    request: &[u8],
    auth: bool,
    reflected: u32,
    extensions: impl FnOnce(&mut Vec<u8>),
) -> (Vec<u8>, u64) {
    let base = if auth { 112 } else { 44 };
    let (ts, err, rx, seq, echo, echo_err, ttl) = if auth {
        (16, 24, 32, 48, 64, 72, 80)
    } else {
        (4, 12, 16, 24, 28, 36, 40)
    };
    let t3 = ptp_now();
    let mut bytes = vec![0; base];
    bytes[..4].copy_from_slice(&reflected.to_be_bytes());
    bytes[ts..ts + 8].copy_from_slice(&t3.to_be_bytes());
    bytes[err..err + 2].copy_from_slice(&0x4001u16.to_be_bytes());
    bytes[err + 2..err + 4].copy_from_slice(&request[err + 2..err + 4]);
    bytes[rx..rx + 8].copy_from_slice(&t3.to_be_bytes());
    bytes[seq..seq + 4].copy_from_slice(&request[..4]);
    bytes[echo..echo + 8].copy_from_slice(&request[ts..ts + 8]);
    bytes[echo_err..echo_err + 2].copy_from_slice(&request[err..err + 2]);
    bytes[ttl] = 64;
    extensions(&mut bytes);
    if auth {
        let digest = sign(&[&bytes[..4], &bytes[base..]]);
        bytes.extend_from_slice(&[0, 8, 0, 16]);
        bytes.extend_from_slice(&digest);
        let digest = sign(&[&bytes[..96]]);
        bytes[96..112].copy_from_slice(&digest);
    }
    (bytes, t3)
}

fn reply_with_extensions(request: &[u8], auth: bool, tail: &[u8]) -> Vec<u8> {
    build_reply(request, auth, 10, |bytes| bytes.extend_from_slice(tail)).0
}

#[test]
fn base_only_sender_validates_returned_extensions() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let sender = Sender::start_profile(&peer, auth, 1, 1, false, &[]);
            let mut request = [0; 2048];
            let (len, source) = peer.recv_from(&mut request).unwrap();
            assert_eq!(
                len,
                if auth { 112 } else { 44 },
                "request must really be base-only"
            );
            let reply = reply_with_extensions(&request[..len], auth, &[0, 1, 0, 4, 1, 2, 3, 4]);
            peer.send_to(&reply, source).unwrap();
            let stats = sender.finish();
            assert_eq!(stats["packets_received"], 1);
            let validation = &stats["measurements"]["tlv_validation"];
            assert_eq!(
                validation["evaluated_replies"], 1,
                "{ip} auth={auth}: {stats}"
            );
            assert_eq!(validation["by_type"]["1"]["observed"], 1);
            if auth {
                assert_eq!(validation["hmac"]["verified"], 1);
            }
        }
    }
}

#[test]
fn sender_validates_unused_tlv_lengths_before_later_measurements() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for extensions in [true, false] {
                for (kind, value_len, flags) in
                    [(4, 8usize, 0u8), (4, 4, 0x40), (3, 5, 0), (3, 9, 0)]
                {
                    let peer = UdpSocket::bind((ip, 0)).unwrap();
                    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let sender = Sender::start_profile(&peer, auth, 1, 1, extensions, &[]);
                    let mut request = [0; 2048];
                    let (len, source) = peer.recv_from(&mut request).unwrap();
                    // Unused CoS/Timestamp Info still validate their lengths.
                    // Invalid length/child framing or peer M must stop later DM;
                    // signatures cover the original bytes in either case.
                    let mut tail = vec![flags, kind, 0, value_len as u8];
                    tail.extend(std::iter::repeat_n(0, value_len));
                    tail.extend_from_slice(&[0, 5, 0, 12]);
                    for value in [1u32, 2, 3] {
                        tail.extend_from_slice(&value.to_be_bytes());
                    }
                    peer.send_to(&reply_with_extensions(&request[..len], auth, &tail), source)
                        .unwrap();
                    let stats = sender.finish();
                    assert_eq!(
                        stats["packets_received"], 1,
                        "base RTT is independently usable"
                    );
                    assert_eq!(
                        stats["measurements"]["direct_measurement"]["observations"], 0,
                        "{ip} auth={auth} ext={extensions}: {stats}"
                    );
                    let validation = &stats["measurements"]["tlv_validation"];
                    assert_eq!(validation["flags"]["malformed"], 1);
                    assert_eq!(
                        validation["by_type"][kind.to_string()]["flags"]["malformed"],
                        1
                    );
                    if auth {
                        assert_eq!(
                            validation["hmac"]["verified"], 1,
                            "verify original wire bytes"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn sender_stops_at_malformed_location_children_but_ignores_child_i() {
    let cases = [
        (vec![0, 0, 0, 0, 0x80], 0),                   // incomplete child header
        (vec![0, 0, 0, 0, 0, 7, 0, 4, 1, 2, 3, 4], 0), // known wrong length
        ([vec![0, 0, 0, 0, 0x40, 7, 0, 16], vec![0; 16]].concat(), 0),
        ([vec![0, 0, 0, 0, 0x20, 7, 0, 16], vec![0; 16]].concat(), 1),
    ];
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for (location, observations) in &cases {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let sender = Sender::start_profile(&peer, auth, 1, 1, true, &[]);
                let mut request = [0; 2048];
                let (len, source) = peer.recv_from(&mut request).unwrap();
                let mut tail = vec![0, 2];
                tail.extend_from_slice(&(location.len() as u16).to_be_bytes());
                tail.extend_from_slice(location);
                tail.extend_from_slice(&[0, 5, 0, 12]);
                for value in [1u32, 2, 3] {
                    tail.extend_from_slice(&value.to_be_bytes());
                }
                peer.send_to(&reply_with_extensions(&request[..len], auth, &tail), source)
                    .unwrap();
                let stats = sender.finish();
                assert_eq!(stats["packets_received"], 1);
                assert_eq!(
                    stats["measurements"]["direct_measurement"]["observations"], *observations,
                    "{ip} auth={auth} location={location:?}"
                );
                let validation = &stats["measurements"]["tlv_validation"];
                assert_eq!(
                    validation["flags"]["malformed"],
                    u64::from(*observations == 0)
                );
                if auth {
                    assert_eq!(validation["hmac"]["verified"], 1);
                }
            }
        }
    }
}

#[test]
fn sender_validates_return_path_children_before_consuming_extension_values() {
    let cases = [
        (0, vec![0x80], 1, 0, 1, 0),
        (0, vec![0, 2, 0, 1, 0xaa], 1, 0, 1, 0),
        (0, vec![0x40, 1, 0, 4, 0, 0, 0, 1], 1, 0, 1, 0),
        (0, vec![0x20, 1, 0, 4, 0, 0, 0, 1], 0, 1, 0, 0),
        (0x80, vec![0x20, 1, 0, 4, 0, 0, 0, 1], 0, 0, 1, 1),
        // A U parent is opaque even if its child header claims I and
        // declares a value beyond the parent. U children still need framing.
        (0x80, vec![0x20, 2, 0, 16, 1], 0, 0, 1, 1),
        (0, vec![0x80, 2, 0, 1, 1], 0, 0, 1, 1),
        (0, vec![0x80, 2, 0, 16, 1], 1, 0, 1, 0),
        // I on a complete header is independent of malformed length.
        (0, vec![0x20, 2, 0, 16, 1], 1, 1, 0, 0),
        (0, vec![0x20, 2, 0], 1, 0, 1, 0),
        (0, vec![0, 1, 0, 4, 0, 0, 0, 1, 0xa0, 1, 0, 0], 0, 1, 0, 0),
        (0, vec![0, 1, 0, 4, 0, 0, 0, 1, 0x40, 8, 0, 0], 1, 0, 1, 0),
        (0, vec![0, 1, 0, 4, 0, 0, 0, 1, 0x80, 4, 0, 0], 0, 0, 1, 1),
    ];
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for (flags, value, malformed, integrity, before, after) in &cases {
                for dm_first in [false, true] {
                    let peer = UdpSocket::bind((ip, 0)).unwrap();
                    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let sender = Sender::start_profile(&peer, auth, 1, 1, true, &[]);
                    let mut request = [0; 2048];
                    let (len, source) = peer.recv_from(&mut request).unwrap();
                    let mut dm = vec![0, 5, 0, 12];
                    for n in [1u32, 2, 3] {
                        dm.extend_from_slice(&n.to_be_bytes());
                    }
                    let mut path = vec![*flags, 10, 0, value.len() as u8];
                    path.extend_from_slice(value);
                    let tail = if dm_first {
                        [dm, path].concat()
                    } else {
                        [path, dm].concat()
                    };
                    peer.send_to(&reply_with_extensions(&request[..len], auth, &tail), source)
                        .unwrap();
                    let stats = sender.finish();
                    assert_eq!(stats["packets_received"], 1, "base RTT remains usable");
                    assert_eq!(
                        stats["measurements"]["direct_measurement"]["observations"],
                        if dm_first { *before } else { *after },
                        "{ip} auth={auth} value={value:?}: {stats}"
                    );
                    let validation = &stats["measurements"]["tlv_validation"];
                    assert_eq!(validation["flags"]["malformed"], *malformed);
                    assert_eq!(validation["flags"]["integrity_failed"], *integrity);
                    if auth {
                        assert_eq!(validation["hmac"]["verified"], 1);
                    }
                }
            }
        }
    }
}

#[test]
fn sender_origins_rfc8972_tlvs_with_u_set_and_m_i_clear() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let auth = mode.authenticated();
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut extra = vec![
                "--extra-padding",
                "260",
                "--location",
                "--timestamp-info",
                "--cos",
                "--direct-measurement",
                "--access-report",
                "1",
                "--follow-up-telemetry",
            ];
            if mode == Mode::Keyed {
                extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
            }
            let sender = Sender::start_profile(&peer, auth, 1, 1, false, &extra);
            let mut request = [0; 2048];
            let (length, source) = peer.recv_from(&mut request).unwrap();
            let request = &request[..length];
            let base = if auth { 112 } else { 44 };
            if auth {
                assert_eq!(&request[96..112], &sign(&[&request[..96]]));
            }
            let mut pos = base;
            let mut kinds = vec![];
            let mut echo = vec![];
            while pos < request.len() {
                assert!(pos + 4 <= request.len());
                let size = u16::from_be_bytes([request[pos + 2], request[pos + 3]]) as usize;
                assert!(pos + 4 + size <= request.len());
                assert_eq!(request[pos], 0x80, "all sender U/M/I and reserved bits");
                let kind = request[pos + 1];
                kinds.push(kind);
                if kind == 1 {
                    assert_eq!(&request[pos + 2..pos + 4], &[1, 4], "260-byte value length");
                    // The sender fills padding from its own pseudorandom
                    // generator (RFC 8972 §4.1), never leaving it zeroed.
                    let padding = &request[pos + 4..pos + 4 + size];
                    assert!(padding.iter().any(|&b| b != 0), "padding is not generated");
                }
                if kind == 2 {
                    let mut expected = vec![0; 4];
                    expected.extend_from_slice(&[0x80, 7, 0, 16]);
                    expected.extend_from_slice(&[0; 16]);
                    expected.extend_from_slice(&[0x80, 4, 0, 16]);
                    expected.extend_from_slice(&[0; 16]);
                    assert_eq!(size, 44);
                    assert_eq!(&request[pos + 4..pos + 4 + size], expected);
                }
                if kind == 5 {
                    assert_eq!(size, 12);
                    assert_eq!(
                        &request[pos + 4..pos + 4 + size],
                        &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
                    );
                }
                if kind == 3 {
                    assert_eq!(&request[pos + 4..pos + 4 + size], &[0; 4]);
                }
                if kind == 6 {
                    assert_eq!(&request[pos + 4..pos + 4 + size], &[0x10, 1, 0, 0]);
                }
                if kind == 7 {
                    assert_eq!(&request[pos + 4..pos + 4 + size], &[0; 16]);
                }
                if kind == 8 {
                    assert_eq!(size, 16);
                    assert_eq!(pos + 4 + size, request.len());
                    assert_eq!(
                        &request[pos + 4..],
                        &sign(&[&request[..4], &request[base..pos]])
                    );
                } else {
                    echo.push(0); // recognized response TLV, clear U/M/I
                    echo.extend_from_slice(&request[pos + 1..pos + 4 + size]);
                }
                pos += 4 + size;
            }
            kinds.sort_unstable();
            assert_eq!(
                kinds,
                if mode == Mode::Open {
                    (1..=7).collect::<Vec<_>>()
                } else {
                    (1..=8).collect()
                }
            );
            let mut response = reply_with_extensions(request, auth, &echo);
            if mode == Mode::Keyed {
                let digest = sign(&[&response[..4], &response[base..]]);
                response.extend_from_slice(&[0, 8, 0, 16]);
                response.extend_from_slice(&digest);
            }
            peer.send_to(&response, source).unwrap();
            let stats = sender.finish();
            assert_eq!(stats["packets_received"], 1);
            assert_eq!(stats["access_report"]["outcome"], "acknowledged");
        }
    }
}

#[test]
fn sender_direct_measurement_counts_actual_probes_and_zeroes_peer_fields() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let auth = mode.authenticated();
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut extra = vec!["--timestamp-info"];
            if mode == Mode::Keyed {
                extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
            }
            let sender = Sender::start_profile(&peer, auth, 3, 1, true, &extra);
            for probe in 1..=3u32 {
                let mut request = [0; 2048];
                let (length, source) = peer.recv_from(&mut request).unwrap();
                let request = &request[..length];
                let base = if auth { 112 } else { 44 };
                if auth {
                    assert_eq!(&request[96..112], &sign(&[&request[..96]]));
                }
                let mut pos = base;
                let mut found_dm = false;
                while pos < request.len() {
                    assert!(pos + 4 <= request.len());
                    let size = u16::from_be_bytes([request[pos + 2], request[pos + 3]]) as usize;
                    assert!(pos + 4 + size <= request.len());
                    let value = &request[pos + 4..pos + 4 + size];
                    match request[pos + 1] {
                        3 => assert_eq!(value, &[0; 4]),
                        5 => {
                            found_dm = true;
                            assert_eq!(size, 12);
                            assert_eq!(&value[..4], &probe.to_be_bytes());
                            assert_eq!(&value[4..], &[0; 8]);
                        }
                        7 => assert_eq!(value, &[0; 16]),
                        8 => {
                            assert_eq!(pos + 20, request.len());
                            assert_eq!(value, sign(&[&request[..4], &request[base..pos]]));
                        }
                        _ => (),
                    }
                    pos += 4 + size;
                }
                assert!(found_dm);
                peer.send_to(
                    &reply_with_extensions(request, auth, &[0, 1, 0, 4, 1, 2, 3, 4]),
                    source,
                )
                .unwrap();
            }
            assert_eq!(sender.finish()["packets_received"], 3);
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[test]
fn sender_cos_marks_probes_and_observes_reverse_ecn_on_the_wire() {
    for ip in [
        "127.0.0.1",
        "::1",
        #[cfg(target_os = "linux")]
        "::ffff:127.0.0.1",
    ] {
        let target = ip.parse::<std::net::IpAddr>().unwrap();
        // Keep the peer native even when the sender uses a dual-stack socket.
        let wire = target.to_canonical();
        let peer = UdpSocket::bind((wire, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let socket = socket2::SockRef::from(&peer);
        if wire.is_ipv6() {
            socket.set_recv_tclass_v6(true).unwrap();
        } else {
            socket.set_recv_tos_v4(true).unwrap();
        }
        let endpoint = std::net::SocketAddr::new(target, peer.local_addr().unwrap().port());
        for auth in [false, true] {
            for (forward, reverse) in [(2u8, 3u8), (3, 2), (2, 0), (0, 2)] {
                let reply_tos = u32::from((46 << 2) | reverse);
                if wire.is_ipv6() {
                    socket.set_tclass_v6(reply_tos).unwrap();
                } else {
                    socket.set_tos_v4(reply_tos).unwrap();
                }
                let sender = Sender::start_between(
                    SocketAddr::new(target, 0),
                    endpoint,
                    auth,
                    1,
                    1,
                    false,
                    &["--cos", "--dscp", "46", "--ecn", "2"],
                );
                let (request, tos, source) = wire_tos::receive_from(&peer);
                assert_eq!(tos, (46 << 2) | 2, "outgoing probe for {ip}");
                // DSCP1 = DSCP2 = 46, EC1 = ECT(0), RPE = 3. Simulate forward
                // remarking via EC2 independently of the reply's IP header.
                let tail = [0, 4, 0, 4, 0xba, 0xe0 | (forward << 2), 0xb0, 0];
                peer.send_to(&reply_with_extensions(&request, auth, &tail), source)
                    .unwrap();
                let stats = sender.finish();
                let ecn = &stats["measurements"]["ecn"];
                assert_eq!(ecn["requested_dscp"], 46);
                assert_eq!(ecn["configured_egress_dscp"], 46, "{ip}: {ecn}");
                assert_eq!(ecn["configured_egress_ecn"], 2, "{ip}: {ecn}");
                assert_eq!(ecn["reply_ip_ecn"][usize::from(reverse)], 1, "{ip}: {ecn}");
                assert_eq!(ecn["forward"]["transitions"][2][usize::from(forward)], 1);
                assert_eq!(ecn["reverse"]["transitions"][2][usize::from(reverse)], 1);
                assert_eq!(ecn["forward"]["bleaching"], u64::from(forward == 0));
                assert_eq!(ecn["reverse"]["bleaching"], u64::from(reverse == 0));
                let ce = u64::from(forward == 3 || reverse == 3);
                assert_eq!(stats["congestion"]["ce_replies"], ce);
                assert_eq!(stats["congestion"]["backoffs_applied"], ce);
            }
        }
    }
}

#[test]
fn sender_cos_fields_and_automatic_ect_response_reach_the_wire() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for (include_cos, ecn, rfc) in [
                (false, 0u8, false),
                (true, 0, false),
                (true, 1, false),
                (true, 2, false),
                (true, 3, false),
                (true, 2, true),
            ] {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let ecn_text = ecn.to_string();
                let mut extra = vec!["--dscp", "46", "--ecn", &ecn_text];
                if include_cos {
                    extra.push("--cos");
                }
                if rfc {
                    extra.extend(["--cos-profile", "rfc8972"]);
                }
                if mode == Mode::Keyed {
                    extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
                }
                let auth = mode.authenticated();
                let sender = Sender::start_profile(&peer, auth, 1, 1, false, &extra);
                let mut request = [0; 2048];
                let (length, source) = peer.recv_from(&mut request).unwrap();
                let request = &request[..length];
                let base = if auth { 112 } else { 44 };
                if auth {
                    assert_eq!(&request[96..112], &sign(&[&request[..96]]));
                }
                let mut pos = base;
                let mut found = false;
                while pos < request.len() {
                    assert!(pos + 4 <= request.len());
                    let size = u16::from_be_bytes([request[pos + 2], request[pos + 3]]) as usize;
                    assert!(pos + 4 + size <= request.len());
                    if request[pos + 1] == 4 {
                        assert!(!found, "one originated CoS TLV");
                        found = true;
                        assert_eq!(&request[pos..pos + 4], &[0x80, 4, 0, 4]);
                        let ec1 = if rfc { 0 } else { ecn };
                        assert_eq!(&request[pos + 4..pos + 4 + size], &[184, 0, ec1 << 6, 0]);
                    }
                    if request[pos + 1] == 8 {
                        assert_eq!(pos + 20, request.len());
                        assert_eq!(
                            &request[pos + 4..],
                            &sign(&[&request[..4], &request[base..pos]])
                        );
                    }
                    pos += 4 + size;
                }
                assert_eq!(found, include_cos);
                // A valid independently signed forward-path CE report.
                let mut response = reply_with_extensions(
                    request,
                    auth,
                    &[0, 4, 0, 4, 184, 12, (ecn << 6) | 0x30, 0],
                );
                if mode == Mode::Keyed {
                    let digest = sign(&[&response[..4], &response[base..]]);
                    response.extend_from_slice(&[0, 8, 0, 16]);
                    response.extend_from_slice(&digest);
                }
                peer.send_to(&response, source).unwrap();
                let stats = sender.finish();
                assert_eq!(stats["packets_received"], 1);
                #[cfg(target_os = "windows")]
                if include_cos {
                    let report = &stats["measurements"]["ecn"];
                    assert_eq!(report["requested_dscp"], 46);
                    let dscp = report.get("configured_egress_dscp").unwrap();
                    // A provider can refuse qWAVE for loopback. ECN is independent.
                    assert!(dscp.is_null() || dscp == 46);
                    if ecn == 3 {
                        // EC1 still requests CE, but Winsock forbids originating CE.
                        assert!(report["configured_egress_ecn"].is_null());
                        assert_eq!(
                            report["forward"]["unknown_reasons"]["local_marking_unavailable"],
                            1
                        );
                    } else {
                        assert_eq!(report["configured_egress_ecn"], ecn);
                        assert_eq!(report["forward"]["transitions"][usize::from(ecn)][3], 1);
                    }
                }
                if rfc {
                    // A draft peer set EC1 and RPE=11. Ignore those bits
                    // while retaining forward CE and the probe IP marking.
                    let report = &stats["measurements"]["ecn"];
                    assert_eq!(report["cos_profile"], "rfc8972");
                    assert_eq!(report["received_ec2"][3], 1);
                    assert_eq!(report["echoed_ec1"], serde_json::json!([0, 0, 0, 0]));
                    assert_eq!(report["rpe"], serde_json::json!([0, 0, 0, 0]));
                    assert_eq!(report["reverse_comparable"], 0);
                    assert_eq!(
                        report["reverse"]["unknown_reasons"]["legacy_or_unconfirmed"],
                        1
                    );
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
                    assert_eq!(report["configured_egress_ecn"], 2);
                }
                let active = include_cos && matches!(ecn, 1 | 2);
                assert_eq!(stats["congestion"].is_object(), active);
                if active {
                    assert_eq!(stats["congestion"]["ce_replies"], 1);
                    assert_eq!(stats["congestion"]["backoffs_applied"], 1);
                    assert!(
                        stats["congestion"]["current_interval_ms"].as_f64().unwrap()
                            > stats["congestion"]["base_interval_ms"].as_f64().unwrap()
                    );
                }
            }
        }
    }
}

fn peer(auth: bool) -> UdpSocket {
    let socket = UdpSocket::bind((if auth { "::1" } else { "127.0.0.1" }, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
}
// Acknowledge the first two levels without acknowledging any Access Report.
// Echo the actual Type 12 fields and give each reply an independent sequence.
fn warm_up_burst(peer: &UdpSocket, mode: Mode) {
    warm_up_with_gap(peer, mode, 1_000_000, Duration::ZERO);
}

fn warm_up_with_gap(
    peer: &UdpSocket,
    mode: Mode,
    gap_ns: u32,
    dispatch_delay: Duration,
) -> Instant {
    let mut received = Instant::now();
    for expected in [1u16, 2] {
        let mut request = [0; 2048];
        let (size, source) = peer.recv_from(&mut request).unwrap();
        received = Instant::now();
        let request = &request[..size];
        mode.assert_sealed(request);
        let mut offset = mode.base();
        while request[offset + 1] != 12 {
            offset += 4 + usize::from(u16::from_be_bytes([
                request[offset + 2],
                request[offset + 3],
            ]));
        }
        let mut control = request[offset..offset + 16].to_vec();
        assert_eq!(&control[..6], &[0x80, 12, 0, 12, 0, 0]);
        assert_eq!(&control[6..8], &expected.to_be_bytes());
        let gap = if expected == 1 { 0 } else { gap_ns };
        assert_eq!(&control[8..12], &gap.to_be_bytes());
        if expected == 2 && !dispatch_delay.is_zero() {
            std::thread::sleep(dispatch_delay);
        }
        control[0] = 0;
        for copy in 0..expected {
            let mut response = reply_with_extensions(request, mode.authenticated(), &control);
            response.truncate(mode.base() + control.len());
            response[..4].copy_from_slice(&u32::from(expected * 2 + copy).to_be_bytes());
            if mode.keyed() {
                let digest = mode.tlv_digest(&response);
                response.extend_from_slice(&[0, 8, 0, 16]);
                response.extend_from_slice(&digest);
            }
            mode.seal(&mut response);
            peer.send_to(&response, source).unwrap();
        }
    }
    received
}

#[test]
fn type12_single_copy_waits_for_the_matching_reply_before_sending_again() {
    // Both dynamic warm-up and the fixed IPv6 header request carry Type 12.
    // Return C twice to keep the next requests at one copy.
    for (mode, copies) in [(Mode::Open, 3), (Mode::Authenticated, 1)] {
        let auth = mode.authenticated();
        let peer = peer(auth);
        let mut args = vec!["--send-delay", "0", "--timeout", "3"];
        if copies == 1 {
            args.push("--request-reply-ext-hdr");
        }
        let sender = Sender::start_profile(&peer, auth, 3, copies, false, &args);
        let mut buf = [0; 512];
        let mut previous = None;
        for index in 0..3 {
            let (len, source) = peer.recv_from(&mut buf).unwrap();
            let request = &buf[..len];
            mode.assert_sealed(request);
            let mut control = request[mode.base()..mode.base() + 16].to_vec();
            assert_eq!(&control[..8], &[0x80, 12, 0, 12, 0, 0, 0, 1]);
            control[0] = if index < 2 { 0x10 } else { 0 };
            if index < 2 {
                let stale = previous.take().unwrap_or_else(|| {
                    let mut wrong = request.to_vec();
                    wrong[mode.timestamp()] ^= 1;
                    reply_with_extensions(&wrong, auth, &control)
                });
                peer.send_to(&stale, source).unwrap();
                peer.set_read_timeout(Some(Duration::from_millis(120)))
                    .unwrap();
                let error = peer.recv(&mut [0; 512]).expect_err("early Type 12 probe");
                assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ));
                peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            }
            let response = reply_with_extensions(request, auth, &control);
            peer.send_to(&response, source).unwrap();
            previous = Some(response);
        }
        let stats = sender.finish();
        assert_eq!(stats["packets_received"], 3);
        assert_eq!(stats["measurements"]["mismatched_replies"], 1);
        assert_eq!(stats["measurements"]["duplicate_replies"], 1);
    }
}

#[test]
fn type12_single_copy_releases_an_overdue_retry_after_the_probe_loop() {
    let peer = peer(false);
    // No timed expiry or final drain. The second probe carries no report,
    // so the original delivery timer expires while its reply is outstanding.
    let sender = Sender::start_profile(
        &peer,
        false,
        2,
        3,
        false,
        &[
            "--send-delay",
            "50ms",
            "--timeout",
            "0",
            "--access-report",
            "1",
            "--access-report-timeout",
            "1",
            "--access-report-retries",
            "1",
        ],
    );
    let mut buffer = [0; 512];
    let mut control = [0u8; 16];
    control[..8].copy_from_slice(&[0x10, 12, 0, 12, 0, 0, 0, 1]);
    let (size, source) = peer.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[44..48], &[0x80, 6, 0, 4]);
    peer.send_to(
        &reply_with_extensions(&buffer[..size], false, &control),
        source,
    )
    .unwrap();
    let (size, _) = peer.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[44..52], &[0x80, 12, 0, 12, 0, 0, 0, 1]);
    peer.set_read_timeout(Some(Duration::from_millis(1250)))
        .unwrap();
    let error = peer
        .recv(&mut [0; 512])
        .expect_err("retry bypassed one-copy wait");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    peer.send_to(
        &reply_with_extensions(&buffer[..size], false, &control),
        source,
    )
    .unwrap();
    let (size, _) = peer.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[44..52], &[0x80, 6, 0, 4, 0x10, 1, 0, 0]);
    let ack = reply_with_extensions(&buffer[..size], false, &[0, 6, 0, 4, 0x10, 1, 0, 0]);
    peer.send_to(&ack, source).unwrap();
    let stats = sender.finish();
    assert_eq!(stats["packets_sent"], 3);
    assert_eq!(stats["packets_received"], 3);
    assert_eq!(stats["access_report"]["outcome"], "acknowledged");
    assert_eq!(stats["access_report"]["retransmissions"], 1);
}

#[test]
fn type12_span_holds_scheduled_probes_and_access_report_retries() {
    // The second request starts a burst. Exercise both orders of a retry
    // and a scheduled probe as well as a session without retries.
    for (retry_at, delay, gap_ns) in [
        (None, "100ms", 350_000_000u32),
        (Some(3), "100ms", 1_400_000_000),
        (Some(2), "1300ms", 700_000_000),
    ] {
        let peer = peer(false);
        let interval = gap_ns.to_string();
        let mut args = vec![
            "--send-delay",
            delay,
            "--timeout",
            "2",
            "--reflected-control-interval-ns",
            &interval,
        ];
        let has_report = retry_at.is_some();
        if has_report {
            args.extend([
                "--access-report",
                "1",
                "--access-report-timeout",
                "1",
                "--access-report-retries",
                "1",
            ]);
        }
        let sender = Sender::start_profile(
            &peer,
            false,
            if has_report { 2 } else { 3 },
            3,
            false,
            &args,
        );
        // Delay first dispatch, then return both copies immediately. The
        // full requested span must still follow that first observation.
        let dispatch_delay = Duration::from_millis(180);
        let second = warm_up_with_gap(&peer, Mode::Open, gap_ns, dispatch_delay);
        let mut request = [0; 2048];
        let (size, source) = peer.recv_from(&mut request).unwrap();
        let elapsed = second.elapsed();
        assert!(
            elapsed + Duration::from_millis(50)
                >= dispatch_delay + Duration::from_nanos(u64::from(gap_ns)),
            "early Type 12 request after {elapsed:?}, args={args:?}"
        );
        let mut tail = request[44..size].to_vec();
        let control = if retry_at == Some(3) {
            assert_eq!(&tail[..8], &[0x80, 6, 0, 4, 0x10, 1, 0, 0]);
            tail[0] = 0;
            8
        } else {
            0
        };
        assert_eq!(&tail[control..control + 8], &[0x80, 12, 0, 12, 0, 0, 0, 3]);
        tail[control] = 0;
        for copy in 0u32..3 {
            let mut response = reply_with_extensions(&request[..size], false, &tail);
            response[..4].copy_from_slice(&(10 + copy).to_be_bytes());
            peer.send_to(&response, source).unwrap();
        }
        let stats = sender.finish();
        assert_eq!(stats["packets_sent"], 3);
        assert_eq!(stats["measurements"]["unique_replies"], 6);
        if has_report {
            let outcome = if retry_at == Some(3) {
                "acknowledged"
            } else {
                "aborted"
            };
            assert_eq!(stats["access_report"]["outcome"], outcome);
            assert_eq!(stats["access_report"]["retransmissions"], 1);
        }
    }
}

fn burst(auth: bool) {
    let peer = peer(auth);
    let sender = Sender::start_profile(&peer, auth, 3, 3, true, &["--send-delay", "100ms"]);
    warm_up_burst(
        &peer,
        if auth {
            Mode::Authenticated
        } else {
            Mode::Open
        },
    );
    let mut request = [0; 2048];
    let (len, source) = peer.recv_from(&mut request).unwrap();
    let mut previous = None;
    for n in 0..3 {
        let (bytes, timestamp) = reply(&request[..len], auth, 10 + n, [3, 3, n], previous);
        peer.send_to(&bytes, source).unwrap();
        if n == 0 {
            peer.send_to(&bytes, source).unwrap();
        }
        previous = Some((10 + n, timestamp));
        // Copies arrive after the main send loop and the first response.
        std::thread::sleep(Duration::from_millis(60));
    }
    let stats = sender.finish();
    assert_eq!(stats["packets_received"], 3, "{stats}");
    let m = &stats["measurements"];
    for (name, value) in [
        ("requested_replies", 6),
        ("unique_replies", 6),
        ("additional_replies", 3),
        ("duplicate_replies", 1),
        ("unobserved_requested_replies", 0),
    ] {
        assert_eq!(m[name], value, "{stats}");
    }
    assert_eq!(m["reply_rtt"]["samples"], 6);
    assert_eq!(m["direct_measurement"]["forward_missing"], 0);
    assert_eq!(m["direct_measurement"]["reverse_missing"], 0);
    assert_eq!(m["follow_up"]["matched"], 2, "{stats}");
    assert!(
        m["follow_up"]["reverse_delay"]["avg_ms"]
            .as_f64()
            .unwrap()
            .abs()
            < 1000.0
    );
}
fn loss(auth: bool) {
    let peer = peer(auth);
    let sender = Sender::start(&peer, auth, 4, 1);
    let mut request = [0; 2048];
    let mut previous = None;
    for n in 0..4 {
        let (len, source) = peer.recv_from(&mut request).unwrap();
        assert_eq!(u32::from_be_bytes(request[..4].try_into().unwrap()), n);
        if n == 1 {
            continue;
        } // Model one request absent from reflector's in-profile count.
        let tx = if n == 0 { 0 } else { n - 1 + u32::from(n == 3) };
        let rx = if n == 0 { 1 } else { n };
        let (bytes, timestamp) = reply(&request[..len], auth, 10 + tx, [n + 1, rx, tx], previous);
        peer.send_to(&bytes, source).unwrap();
        previous = Some((10 + tx, timestamp));
    }
    let stats = sender.finish();
    assert_eq!(stats["packets_received"], 3, "{stats}");
    assert_eq!(stats["packets_lost"], 1);
    let m = &stats["measurements"]["direct_measurement"];
    assert_eq!(m["sender_packets"], 3, "{stats}");
    assert_eq!(m["reflector_received"], 2);
    assert_eq!(m["forward_missing"], 1);
    assert_eq!(m["reflector_transmitted"], 3);
    assert_eq!(m["replies_received"], 2);
    assert_eq!(m["reverse_missing"], 1);
}
#[test]
fn ipv4_open_burst_and_duplicate() {
    burst(false);
}

#[test]
fn sender_matches_every_echoed_timestamp_octet_before_consuming_a_probe() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for extensions in [false, true] {
                for clock in ["NTP", "PTP"] {
                    let peer = UdpSocket::bind((ip, 0)).unwrap();
                    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let sender = Sender::start_profile(
                        &peer,
                        auth,
                        1,
                        1,
                        extensions,
                        &[
                            "--clock-source",
                            clock,
                            "--ssid",
                            "42",
                            "--on-zero-ssid",
                            "stop",
                        ],
                    );
                    let mut request = [0; 2048];
                    let (size, source) = peer.recv_from(&mut request).unwrap();
                    let request = &request[..size];
                    let (timestamp, ssid, base) = if auth { (16, 26, 112) } else { (4, 14, 44) };
                    assert!(request.len() >= base);
                    let transmit = |input: &[u8]| {
                        let (mut packet, _) = reply(input, auth, 10, [1, 1, 1], None);
                        if !extensions {
                            packet.truncate(base);
                        }
                        peer.send_to(&packet, source).unwrap();
                    };
                    let mut unknown = request.to_vec();
                    unknown[..4].copy_from_slice(&99u32.to_be_bytes());
                    unknown[ssid..ssid + 2].fill(0);
                    transmit(&unknown);
                    for byte in 0..8 {
                        let mut wrong = request.to_vec();
                        wrong[timestamp + byte] ^= 1;
                        // If the stale echo gets past identity validation,
                        // zero-SSID stop would end the run before the good one.
                        wrong[ssid..ssid + 2].fill(0);
                        transmit(&wrong);
                    }
                    transmit(request);
                    let stats = sender.finish();
                    assert_eq!(
                        stats["packets_received"], 1,
                        "{ip} auth={auth} ext={extensions} {clock}: {stats}"
                    );
                    assert_eq!(stats["packets_lost"], 0);
                    assert_eq!(stats["measurements"]["mismatched_replies"], 8);
                    assert_eq!(stats["measurements"]["unknown_replies"], 1);
                    assert_eq!(stats["measurements"]["unique_replies"], 1);
                }
            }
        }
    }
}
#[test]
fn ipv6_authenticated_burst_and_duplicate() {
    burst(true);
}
#[test]
fn ipv4_open_directional_counter_window() {
    loss(false);
}
#[test]
fn ipv6_authenticated_directional_counter_window() {
    loss(true);
}

#[test]
fn sender_holds_ecn_backoff_until_usable_non_ce_feedback_returns() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for case in ["clean", "missing", "bad_hmac", "duplicate"] {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut extra = vec!["--cos", "--ecn", "2", "--ecn-recovery-step", "10"];
                if mode == Mode::Keyed {
                    extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
                }
                let auth = mode.authenticated();
                let sender = Sender::start_profile(&peer, auth, 3, 1, false, &extra);
                for index in 0..3 {
                    let mut request = [0; 2048];
                    let (length, source) = peer.recv_from(&mut request).unwrap();
                    // Independent CoS bytes: CE first, then test feedback, then
                    // usable non-CE. Each response matches an actual sent probe.
                    let mut tail = vec![0, 4, 0, 4, 0, if index == 0 { 12 } else { 8 }, 0xb0, 0];
                    if index == 1 {
                        if case == "missing" {
                            tail.clear();
                        }
                        if case == "duplicate" {
                            tail.extend_from_within(..);
                        }
                    }
                    let mut response = reply_with_extensions(&request[..length], auth, &tail);
                    let base = if auth { 112 } else { 44 };
                    if !auth && (mode == Mode::Keyed || (index == 1 && case == "bad_hmac")) {
                        let digest = sign(&[&response[..4], &response[base..]]);
                        response.extend_from_slice(&[0, 8, 0, 16]);
                        response.extend_from_slice(&digest);
                    }
                    if index == 1 && case == "bad_hmac" {
                        *response.last_mut().unwrap() ^= 1;
                    }
                    peer.send_to(&response, source).unwrap();
                }
                let stats = sender.finish();
                assert_eq!(
                    stats["packets_received"], 3,
                    "{ip} mode={mode:?} case={case}"
                );
                assert_eq!(stats["congestion"]["ce_replies"], 1);
                assert_eq!(stats["congestion"]["backoffs_applied"], 1);
                assert_eq!(
                    stats["congestion"]["current_interval_ms"].as_f64().unwrap(),
                    if case == "clean" { 20.0 } else { 30.0 },
                    "{ip} mode={mode:?} case={case}"
                );
            }
        }
    }
}

#[test]
fn near_unity_ce_factors_do_not_stall_sender_backoff() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for (delay, factor, base_ms) in [
                ("1us", "1.0001", 0.001),
                ("100", "1.0000000000000002", 100.0),
            ] {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut extra = vec![
                    "--cos",
                    "--ecn",
                    "2",
                    "--send-delay",
                    delay,
                    "--ecn-backoff-factor",
                    factor,
                ];
                if mode == Mode::Keyed {
                    extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
                }
                let auth = mode.authenticated();
                let sender = Sender::start_profile(&peer, auth, 1, 1, false, &extra);
                let mut request = [0; 2048];
                let (length, source) = peer.recv_from(&mut request).unwrap();
                let mut response =
                    reply_with_extensions(&request[..length], auth, &[0, 4, 0, 4, 0, 12, 0xb0, 0]);
                if mode == Mode::Keyed {
                    let digest = sign(&[&response[..4], &response[44..]]);
                    response.extend_from_slice(&[0, 8, 0, 16]);
                    response.extend_from_slice(&digest);
                }
                peer.send_to(&response, source).unwrap();
                let stats = sender.finish();
                assert_eq!(stats["packets_received"], 1);
                assert_eq!(stats["congestion"]["ce_replies"], 1);
                assert_eq!(stats["congestion"]["backoffs_applied"], 1);
                let interval = stats["congestion"]["current_interval_ms"].as_f64().unwrap();
                assert!(
                    (interval - base_ms - 0.000001).abs() < 1e-12,
                    "{ip} mode={mode:?} factor={factor}: {interval}"
                );
            }
        }
    }
}

#[test]
fn incomplete_retry_bursts_keep_the_send_based_timeout_after_ack_or_abort() {
    // The reply window is --timeout (3 s) from the retry's send. A window
    // restarted by the late ACK (1.5 s) or by exhaustion (the 2 s report
    // timer) would end at 4.5 s or later. Bounds of [2.8 s, 3.9 s) leave 900 ms
    // for process scheduling and exit under CI load and still catch a restart.
    const WINDOW: Duration = Duration::from_secs(3);
    for acknowledge in [true, false] {
        let peer = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let sender = Sender::start_profile(
            &peer,
            false,
            2,
            3,
            false,
            &[
                "--send-delay",
                "100ms",
                "--timeout",
                "3",
                "--access-report",
                "1",
                "--access-report-timeout",
                "2",
                "--access-report-retries",
                "1",
            ],
        );
        warm_up_burst(&peer, Mode::Open);
        let mut request = [0; 2048];
        let (length, source) = peer.recv_from(&mut request).unwrap();
        let retry_received = Instant::now();
        let tail = if acknowledge {
            // A later ACK, before the report timer expires, must not start a
            // fresh reply window.
            std::thread::sleep(Duration::from_millis(1500));
            &[0, 6, 0, 4, 0x10, 1, 0, 0][..]
        } else {
            // Delivery has exhausted its two-second timer, but a valid base
            // reply can still arrive within the retry's reply window.
            std::thread::sleep(Duration::from_millis(2300));
            &[][..]
        };
        peer.send_to(
            &reply_with_extensions(&request[..length], false, tail),
            source,
        )
        .unwrap();
        let stats = sender.finish();
        let elapsed = retry_received.elapsed();
        assert!(
            elapsed >= WINDOW - Duration::from_millis(200),
            "reply window ended early: {elapsed:?}"
        );
        assert!(
            elapsed < WINDOW + Duration::from_millis(900),
            "reply window was restarted: {elapsed:?}"
        );
        assert_eq!(stats["packets_sent"], 3);
        assert_eq!(stats["packets_received"], 3);
        assert_eq!(stats["packets_lost"], 0);
        assert_eq!(
            stats["access_report"]["outcome"],
            if acknowledge {
                "acknowledged"
            } else {
                "aborted"
            }
        );
        assert_eq!(stats["access_report"]["retransmissions"], 1);
        assert_eq!(stats["measurements"]["unique_replies"], 4);
        assert_eq!(stats["measurements"]["unobserved_requested_replies"], 2);
    }
}

#[test]
fn access_report_acknowledgement_keeps_later_retry_burst_copies() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            for retry_during_drain in [false, true] {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                // The report timer equals --timeout, so the retry is sent as the
                // original drain window ends. Two seconds leave the late copies
                // below ample time to arrive within the retry's reply window.
                let mut extra = vec![
                    "--send-delay",
                    "100ms",
                    "--timeout",
                    "2",
                    "--access-report",
                    "2",
                    "--access-return-code",
                    "255",
                    "--access-report-timeout",
                    "2",
                    "--access-report-retries",
                    "1",
                ];
                if mode == Mode::Keyed {
                    extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
                }
                let auth = mode.authenticated();
                let sender = Sender::start_profile(&peer, auth, 3, 3, false, &extra);
                warm_up_burst(&peer, mode);
                let encode = |request: &[u8], tail: &[u8]| {
                    let mut response = reply_with_extensions(request, auth, tail);
                    if mode == Mode::Keyed && !tail.is_empty() {
                        let digest = sign(&[&response[..4], &response[44..]]);
                        response.extend_from_slice(&[0, 8, 0, 16]);
                        response.extend_from_slice(&digest);
                    }
                    response
                };
                let mut buffer = [0; 2048];
                let (length, source) = peer.recv_from(&mut buffer).unwrap();
                let original = buffer[..length].to_vec();
                // Complete the initial burst to enter report completion early,
                // or hold one copy so the retry occurs near the drain deadline.
                let control = [0, 12, 0, 12, 0, 0, 0, 3, 0, 15, 66, 64, 0, 0, 0, 0];
                for _ in 0..if retry_during_drain { 2 } else { 3 } {
                    peer.send_to(&encode(&original, &control), source).unwrap();
                }
                let (length, _) = peer.recv_from(&mut buffer).unwrap();
                let retry = buffer[..length].to_vec();
                let base = if auth { 112 } else { 44 };
                let mut offset = base;
                let mut copies = None;
                let mut reports = 0;
                while offset < length {
                    let size =
                        usize::from(u16::from_be_bytes([retry[offset + 2], retry[offset + 3]]));
                    let end = offset + 4 + size;
                    assert!(end <= length);
                    match retry[offset + 1] {
                        6 => {
                            reports += 1;
                            assert_eq!(&retry[offset + 4..end], &[0x20, 255, 0, 0]);
                        }
                        12 => {
                            copies = Some(u32::from_be_bytes(
                                retry[offset + 4..offset + 8].try_into().unwrap(),
                            ))
                        }
                        _ => (),
                    }
                    offset = end;
                }
                assert_eq!(reports, 1);
                assert_eq!(copies, Some(3));
                let acknowledgement = encode(&retry, &[0, 6, 0, 4, 0x20, 255, 0, 0]);
                peer.send_to(&acknowledgement, source).unwrap();
                peer.send_to(&acknowledgement, source).unwrap(); // exact duplicate

                // The sender must remain alive for later distinct burst copies,
                // after both the acknowledgement and the original drain window.
                std::thread::sleep(Duration::from_millis(150));
                if retry_during_drain {
                    peer.send_to(&encode(&original, &[]), source).unwrap();
                }
                for _ in 0..2 {
                    peer.send_to(&encode(&retry, &[]), source).unwrap();
                }
                let stats = sender.finish();
                assert_eq!(stats["packets_sent"], 4);
                assert_eq!(stats["packets_received"], 4);
                assert_eq!(stats["packets_lost"], 0);
                assert_eq!(stats["access_report"]["outcome"], "acknowledged");
                assert_eq!(stats["access_report"]["retransmissions"], 1);
                let measurements = &stats["measurements"];
                assert_eq!(
                    measurements["unique_replies"], 9,
                    "{ip} mode={mode:?} drain={retry_during_drain}: {stats}"
                );
                assert_eq!(measurements["additional_replies"], 5);
                assert_eq!(measurements["duplicate_replies"], 1);
                assert_eq!(measurements["unobserved_requested_replies"], 0);
                assert_eq!(measurements["reply_rtt"]["samples"], 9);
            }
        }
    }
}

#[test]
fn access_report_retries_during_pacing_preserve_scheduled_count_and_duration() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut extra = vec![
                "--send-delay",
                "4000",
                "--duration",
                "5",
                "--access-report",
                "2",
                "--access-return-code",
                "255",
                "--access-report-timeout",
                "1",
                "--access-report-retries",
                "2",
            ];
            if mode == Mode::Keyed {
                extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
            }
            let auth = mode.authenticated();
            let sender = Sender::start_profile(&peer, auth, 2, 1, false, &extra);
            let mut buffer = [0; 2048];
            let (length, source) = peer.recv_from(&mut buffer).unwrap();
            let started = Instant::now();
            let base = if auth { 112 } else { 44 };
            let report = [0x80, 6, 0, 4, 0x20, 255, 0, 0];
            assert_eq!(&buffer[base..base + 8], &report);
            let send = |request: &[u8], tail: &[u8]| {
                let mut response = reply_with_extensions(request, auth, tail);
                if mode == Mode::Keyed && !tail.is_empty() {
                    let digest = sign(&[&response[..4], &response[44..]]);
                    response.extend_from_slice(&[0, 8, 0, 16]);
                    response.extend_from_slice(&digest);
                }
                peer.send_to(&response, source).unwrap();
            };
            // Accept the original RTT without acknowledging report delivery.
            send(&buffer[..length], &[]);
            let first_seq = buffer[..4].to_vec();
            let (length, retry_source) = peer
                .recv_from(&mut buffer)
                .expect("report retry must precede the four-second probe deadline");
            assert_eq!(retry_source, source);
            assert!(started.elapsed() >= Duration::from_millis(800));
            assert_ne!(&buffer[..4], &first_seq);
            assert_eq!(&buffer[base..base + 8], &report);
            send(&buffer[..length], &[0, 6, 0, 4, 0x20, 255, 0, 0]);
            let retry_seq = buffer[..4].to_vec();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (length, _) = peer
                .recv_from(&mut buffer)
                .expect("a timer retry must not consume the second scheduled probe");
            assert!(started.elapsed() >= Duration::from_millis(3800));
            assert_ne!(&buffer[..4], &retry_seq);
            let mut offset = base;
            while offset < length {
                let size =
                    usize::from(u16::from_be_bytes([buffer[offset + 2], buffer[offset + 3]]));
                assert_ne!(
                    buffer[offset + 1],
                    6,
                    "acknowledged report must not be resent"
                );
                offset += 4 + size;
            }
            assert_eq!(offset, length);
            send(&buffer[..length], &[]);
            let stats = sender.finish();
            // The duration caps the final scheduled wait (otherwise 8 seconds).
            assert!(started.elapsed() < Duration::from_secs(7));
            assert_eq!(stats["packets_sent"], 3, "{ip} mode={mode:?}");
            assert_eq!(stats["packets_received"], 3);
            assert_eq!(stats["packets_lost"], 0);
            assert_eq!(stats["access_report"]["outcome"], "acknowledged");
            assert_eq!(stats["access_report"]["retransmissions"], 1);
        }
    }
}

#[test]
fn access_report_retries_during_final_reply_drain() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut extra = vec![
                "--timeout",
                "10",
                "--access-report",
                "2",
                "--access-return-code",
                "255",
                "--access-report-timeout",
                "1",
                "--access-report-retries",
                "2",
            ];
            if mode == Mode::Keyed {
                extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
            }
            let auth = mode.authenticated();
            let sender = Sender::start_profile(&peer, auth, 1, 1, false, &extra);
            let mut buffer = [0; 2048];
            let (length, source) = peer.recv_from(&mut buffer).unwrap();
            let first = buffer[..length].to_vec();
            let base = if auth { 112 } else { 44 };
            let report = [0x80, 6, 0, 4, 0x20, 255, 0, 0];
            assert_eq!(&first[base..base + 8], &report);
            let started = Instant::now();
            let (length, retry_source) = peer
                .recv_from(&mut buffer)
                .expect("Access Report retry must not wait for the ten-second reply drain");
            assert_eq!(retry_source, source);
            assert!(started.elapsed() >= Duration::from_millis(800));
            assert_eq!(&buffer[base..base + 8], &report);
            assert_ne!(&first[..4], &buffer[..4], "retry needs a fresh sequence");
            let send = |request: &[u8], tail: &[u8]| {
                let mut response = reply_with_extensions(request, auth, tail);
                if mode == Mode::Keyed && !tail.is_empty() {
                    let digest = sign(&[&response[..4], &response[44..]]);
                    response.extend_from_slice(&[0, 8, 0, 16]);
                    response.extend_from_slice(&digest);
                }
                peer.send_to(&response, source).unwrap();
            };
            send(&buffer[..length], &[0, 6, 0, 4, 0x20, 255, 0, 0]);
            // Keep the original probe pending beyond the next retry deadline.
            // Acknowledging the retry must disarm its timer during the drain.
            peer.set_read_timeout(Some(Duration::from_millis(1500)))
                .unwrap();
            let error = peer.recv_from(&mut buffer).unwrap_err();
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            send(&first, &[]);
            let stats = sender.finish();
            assert_eq!(stats["packets_sent"], 2, "{ip} mode={mode:?}");
            assert_eq!(stats["packets_received"], 2);
            assert_eq!(stats["packets_lost"], 0);
            assert_eq!(stats["access_report"]["outcome"], "acknowledged");
            assert_eq!(stats["access_report"]["retransmissions"], 1);
        }
    }
}

#[test]
fn access_report_retries_until_one_matching_unambiguous_echo() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let (id, code) = match mode {
                Mode::Open => (1u8, 1u8),
                Mode::Keyed => (2, 255),
                Mode::Authenticated => (2, 0),
            };
            let (id_text, code_text) = (id.to_string(), code.to_string());
            let mut extra = vec![
                "--access-report",
                &id_text,
                "--access-return-code",
                &code_text,
                "--access-report-timeout",
                "1",
                "--access-report-retries",
                "1",
            ];
            if mode == Mode::Keyed {
                extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
            }
            let auth = mode.authenticated();
            let sender = Sender::start_profile(&peer, auth, 1, 1, false, &extra);
            let mut request = [0; 2048];
            let (length, source) = peer.recv_from(&mut request).unwrap();
            let base = if auth { 112 } else { 44 };
            let originated = [0x80, 6, 0, 4, id << 4, code, 0, 0];
            assert_eq!(&request[base..base + 8], &originated);
            let send = |request: &[u8], tail: &[u8]| {
                let mut response = reply_with_extensions(request, auth, tail);
                if mode == Mode::Keyed {
                    let digest = sign(&[&response[..4], &response[44..]]);
                    response.extend_from_slice(&[0, 8, 0, 16]);
                    response.extend_from_slice(&digest);
                }
                peer.send_to(&response, source).unwrap();
            };
            // All base replies and signatures are valid. None confirms the
            // single report sent by this session.
            for value in [
                [(3 - id) << 4, code, 0, 0],
                [id << 4, code ^ 1, 0, 0],
                [0, code, 0, 0],
                [0xf0, code, 0, 0],
            ] {
                let mut tail = vec![0, 6, 0, 4];
                tail.extend_from_slice(&value);
                send(&request[..length], &tail);
            }
            // A matching first report must not hide a conflicting duplicate,
            // including a second instance carrying the U flag.
            for flags in [0, 0x80] {
                send(
                    &request[..length],
                    &[
                        0,
                        6,
                        0,
                        4,
                        id << 4,
                        code,
                        0,
                        0,
                        flags,
                        6,
                        0,
                        4,
                        (3 - id) << 4,
                        code,
                        0,
                        0,
                    ],
                );
            }
            let (length, _) = peer
                .recv_from(&mut request)
                .expect("a mismatched report must not cancel the retry");
            assert_eq!(&request[base..base + 8], &originated);
            // Reserved bits and bytes must still be ignored on a matching echo.
            send(
                &request[..length],
                &[0, 6, 0, 4, (id << 4) | 0x0f, code, 0xff, 0xff],
            );
            let stats = sender.finish();
            assert_eq!(stats["packets_sent"], 2, "{ip} mode={mode:?}");
            assert_eq!(stats["packets_received"], 2);
            assert_eq!(stats["packets_lost"], 0);
            assert_eq!(stats["access_report"]["outcome"], "acknowledged");
            assert_eq!(stats["access_report"]["retransmissions"], 1);
        }
    }
}

#[test]
fn sender_applies_ce_backoff_to_the_already_scheduled_probe() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            // The CE reply must be processed before the already scheduled
            // second probe is due (400 ms), which leaves ample time on loaded
            // CI hosts. Backoff then moves that probe to 2 s after the first.
            let mut extra = vec![
                "--cos",
                "--ecn",
                "2",
                "--send-delay",
                "400",
                "--ecn-backoff-factor",
                "5",
            ];
            if mode == Mode::Keyed {
                extra.extend(["--hmac-key", "ABABABABABABABABABABABABABABABAB"]);
            }
            let auth = mode.authenticated();
            let sender = Sender::start_profile(&peer, auth, 2, 1, false, &extra);
            let mut request = [0; 2048];
            let (length, source) = peer.recv_from(&mut request).unwrap();
            let first = Instant::now();
            let mut response =
                reply_with_extensions(&request[..length], auth, &[0, 4, 0, 4, 0, 12, 0xb0, 0]);
            if mode == Mode::Keyed {
                let digest = sign(&[&response[..4], &response[44..]]);
                response.extend_from_slice(&[0, 8, 0, 16]);
                response.extend_from_slice(&digest);
            }
            peer.send_to(&response, source).unwrap();
            let (length, source) = peer.recv_from(&mut request).unwrap();
            let gap = first.elapsed();
            // Wide margin for process/socket scheduling, but well beyond the
            // stale 400 ms deadline. Exact timing is covered by timeline tests.
            assert!(
                gap >= Duration::from_millis(1500),
                "{ip} mode={mode:?}: {gap:?}"
            );
            peer.send_to(
                &reply_with_extensions(&request[..length], auth, &[]),
                source,
            )
            .unwrap();
            let stats = sender.finish();
            assert_eq!(stats["packets_received"], 2);
            assert_eq!(stats["congestion"]["ce_replies"], 1);
            assert_eq!(stats["congestion"]["current_interval_ms"], 2000.0);
        }
    }
}

#[test]
fn zero_ssid_stop_interrupts_a_long_probe_wait_after_identity_validation() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for extensions in [false, true] {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut extra = vec![
                    "--send-delay",
                    "10s",
                    "--ssid",
                    "42",
                    "--on-zero-ssid",
                    "stop",
                ];
                if extensions {
                    extra.extend(["--access-report", "1"]);
                }
                let sender = Sender::start_profile(&peer, auth, 10, 1, extensions, &extra);
                let mut request = [0; 2048];
                let (length, source) = peer.recv_from(&mut request).unwrap();
                let mut zero_ssid = request[..length].to_vec();
                let (timestamp, ssid) = if auth { (16, 26) } else { (4, 14) };
                zero_ssid[ssid..ssid + 2].fill(0);
                let transmit = |input: &[u8]| {
                    peer.send_to(&reply_with_extensions(input, auth, &[]), source)
                        .unwrap();
                };
                // Neither an unknown sequence nor a stale timestamp may stop
                // the run, even when the reply has a valid base HMAC.
                let mut unknown = zero_ssid.clone();
                unknown[..4].copy_from_slice(&99u32.to_be_bytes());
                transmit(&unknown);
                let mut stale = zero_ssid.clone();
                stale[timestamp] ^= 1;
                transmit(&stale);
                let started = Instant::now();
                transmit(&zero_ssid);
                let stats = sender.finish();
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "{ip} auth={auth} ext={extensions}"
                );
                assert_eq!(stats["packets_sent"], 1);
                assert_eq!(stats["packets_received"], 0);
                assert_eq!(stats["packets_lost"], 1);
                assert_eq!(stats["measurements"]["unknown_replies"], 1);
                assert_eq!(stats["measurements"]["mismatched_replies"], 1);
                if extensions {
                    assert_eq!(stats["access_report"]["retransmissions"], 0);
                    assert_eq!(stats["access_report"]["outcome"], "pending");
                }
            }
        }
    }
}

#[test]
fn zero_ssid_continue_keeps_sending_and_accepts_the_next_matching_reply() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for extensions in [false, true] {
                let peer = UdpSocket::bind((ip, 0)).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let sender = Sender::start_profile(
                    &peer,
                    auth,
                    2,
                    1,
                    extensions,
                    &[
                        "--send-delay",
                        "100",
                        "--ssid",
                        "42",
                        "--on-zero-ssid",
                        "continue",
                    ],
                );
                for index in 0..2 {
                    let mut request = [0; 2048];
                    let (length, source) = peer.recv_from(&mut request).unwrap();
                    let ssid = if auth { 26 } else { 14 };
                    assert_eq!(&request[ssid..ssid + 2], &42u16.to_be_bytes());
                    if index == 0 {
                        request[ssid..ssid + 2].fill(0);
                    }
                    peer.send_to(
                        &reply_with_extensions(&request[..length], auth, &[]),
                        source,
                    )
                    .unwrap();
                }
                let stats = sender.finish();
                assert_eq!(stats["packets_sent"], 2);
                assert_eq!(stats["packets_received"], 2);
                assert_eq!(stats["packets_lost"], 0);
            }
        }
    }
}

#[test]
fn explicit_zero_count_never_requests_a_reply_or_records_loss() {
    let peer = peer(false);
    let sender = Sender::start_profile(&peer, false, 2, 0, false, &["--timeout", "10"]);
    for _ in 0..2 {
        let mut request = [0; 128];
        let (size, _) = peer.recv_from(&mut request).unwrap();
        assert_eq!(
            &request[44..size],
            &[0x80, 12, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }
    // finish() has a five-second timeout, shorter than the reply window.
    let stats = sender.finish();
    assert_eq!(stats["packets_sent"], 2);
    assert_eq!(stats["packets_lost"], 0);
    assert_eq!(stats["measurements"]["requested_replies"], 0);
    assert_eq!(stats["measurements"]["pending_probes"], 0);
}

#[test]
fn sender_reports_ipv6_ext_control_only_for_admitted_unique_replies() {
    for mode in Mode::ALL {
        let auth = mode.authenticated();
        let peer = UdpSocket::bind(("::1", 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut extra = vec!["--request-reply-ext-hdr"];
        if mode == Mode::Keyed {
            extra.extend(mode.key_args());
        }
        let sender = Sender::start_profile(&peer, auth, 6, 1, false, &extra);
        let mut request = [0; 512];
        for index in 0..6 {
            let (len, source) = peer.recv_from(&mut request).unwrap();
            let request = &request[..len];
            let mut control = request[mode.base()..mode.base() + 16].to_vec();
            assert_eq!(
                control,
                [0x80, 12, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 12, 0, 0]
            );
            control[0] = 0;
            match index {
                0 => control[0] = 0x10,  // shaping C, child clear
                1 => control[12] = 0x10, // child C
                2 => control[0] = 0x80,  // unsupported Type 12
                3 => control.clear(),
                4 => control[12] = 0x40,
                _ if !mode.keyed() => control[12] = 0x20,
                _ => {}
            }
            let encode = |request: &[u8]| {
                let mut bytes = reply_with_extensions(request, auth, &control);
                if mode == Mode::Keyed && !control.is_empty() {
                    let digest = mode.tlv_digest(&bytes);
                    bytes.extend_from_slice(&[0, 8, 0, 16]);
                    bytes.extend_from_slice(&digest);
                }
                bytes
            };
            if index == 0 {
                let mut stale = request.to_vec();
                stale[mode.timestamp()] ^= 1;
                peer.send_to(&encode(&stale), source).unwrap();
            }
            let mut bytes = encode(request);
            if index == 5 && mode.keyed() {
                *bytes.last_mut().unwrap() ^= 1;
            }
            peer.send_to(&bytes, source).unwrap();
            if index == 0 {
                peer.send_to(&bytes, source).unwrap();
            }
        }
        let stats = sender.finish();
        let m = &stats["measurements"];
        assert_eq!(m["duplicate_replies"], 1, "{mode:?} {stats}");
        assert_eq!(m["mismatched_replies"], 1);
        let headers = &m["reply_ipv6_headers"];
        assert_eq!(headers["with_headers"], 0);
        if cfg!(target_os = "linux") {
            assert_eq!(headers["empty"], 6);
            assert_eq!(headers["last"], serde_json::json!([]));
        } else {
            assert_eq!(headers["unavailable"], 6);
            assert!(headers["last"].is_null());
        }
        assert_eq!(
            m["ipv6_ext_control"],
            serde_json::json!({
                "replies": 6, "clear": 1, "cannot_add": 1,
                "unrecognized": 1, "missing": 1, "unusable": 2
            }),
            "{mode:?} {stats}"
        );
    }
}

#[test]
fn classic_backoff_uses_first_reply_rtt_and_expired_probe_fraction() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let sender = Sender::start_profile(
        &peer,
        true,
        2,
        1,
        false,
        &[
            "--cos",
            "--ecn",
            "2",
            "--timeout",
            "1",
            "--send-delay",
            "10",
        ],
    );
    let mut request = [0; 512];
    let (len, from) = peer.recv_from(&mut request).unwrap();
    // A valid base reply without CoS still answers the probe. Send a
    // duplicate and a distinct later copy, then let probe two expire.
    let first = reply_with_extensions(&request[..len], true, &[]);
    let later = build_reply(&request[..len], true, 11, |_| {}).0;
    peer.recv_from(&mut request).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    peer.send_to(&first, from).unwrap();
    peer.send_to(&first, from).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    peer.send_to(&later, from).unwrap();
    let stats = sender.finish();
    assert_eq!(stats["packets_received"], 1);
    assert_eq!(stats["packets_lost"], 1);
    assert_eq!(stats["measurements"]["duplicate_replies"], 1);
    assert_eq!(stats["measurements"]["additional_replies"], 1);
    let rtt = stats["median_rtt_ms"].as_f64().unwrap();
    let congestion = &stats["congestion"];
    assert_eq!(congestion["backoffs_applied"], 1);
    let actual = congestion["current_interval_ms"].as_f64().unwrap();
    // One of two probes timed out. The measured floor exceeds 2 x 10 ms.
    assert!(actual > 20.0);
    assert!((actual - rtt / 2f64.sqrt()).abs() < 0.000002, "{stats}");
}

#[test]
fn classic_timeout_delays_the_next_probe_and_counts_only_actual_losses() {
    for (ip, answer_second) in [("127.0.0.1", true), ("::1", false)] {
        let peer = UdpSocket::bind((ip, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let sender = Sender::start_profile(
            &peer,
            true,
            2,
            1,
            false,
            &[
                "--cos",
                "--ecn",
                "2",
                "--timeout",
                "1",
                "--send-delay",
                "1100",
                "--ecn-recovery-step",
                "10",
            ],
        );
        let mut request = [0; 512];
        peer.recv_from(&mut request).unwrap();
        let first = Instant::now();
        // Drop the first request. Its deadline precedes the original 1.1 s
        // gap. Allow generous scheduling jitter around the new 2.2 s gap.
        let (len, source) = peer.recv_from(&mut request).unwrap();
        let gap = first.elapsed();
        assert!(gap >= Duration::from_millis(1700), "{ip}: {gap:?}");
        if answer_second {
            let reply = reply_with_extensions(&request[..len], true, &[0, 4, 0, 4, 0, 8, 0xb0, 0]);
            peer.send_to(&reply, source).unwrap();
        }
        let stats = sender.finish();
        let losses = if answer_second { 1 } else { 2 };
        assert_eq!(stats["packets_lost"], losses);
        assert_eq!(stats["packets_received"], 2 - losses);
        let c = &stats["congestion"];
        assert_eq!(c["ce_replies"], 0);
        assert_eq!(c["backoffs_applied"], losses);
        // A timely reply earns one recovery step. An unanswered final
        // probe must expire during drain, even without another send.
        assert_eq!(
            c["current_interval_ms"],
            if answer_second { 2190.0 } else { 4400.0 }
        );
    }
}

#[test]
fn classic_ecn_counts_signed_burst_marks_but_backs_off_once() {
    for ip in ["127.0.0.1", "::1"] {
        for ecn in ["2", "1"] {
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let sender = Sender::start_profile(
                &peer,
                true,
                3,
                3,
                false,
                &[
                    "--cos",
                    "--ecn",
                    ecn,
                    "--send-delay",
                    "150",
                    "--ecn-recovery-step",
                    "10",
                ],
            );
            warm_up_burst(&peer, Mode::Authenticated);
            let mut probe = [0; 512];
            let (len, source) = peer.recv_from(&mut probe).unwrap();
            let request = &probe[..len];
            Mode::Authenticated.assert_sealed(request);
            assert_eq!(&request[120..128], &[0x80, 12, 0, 12, 0, 0, 0, 3]);
            // Two marked copies separated by a clean one. Replay the first
            // verbatim to exercise deduplication before either rate policy.
            for (index, ec2) in [3, 2, 3].into_iter().enumerate() {
                let (response, _) = build_reply(request, true, 10 + index as u32, |bytes| {
                    bytes.extend_from_slice(&[0, 4, 0, 4, 0, ec2 << 2, request[118] | 0x30, 0]);
                    bytes.push(0);
                    bytes.extend_from_slice(&request[121..136]);
                });
                peer.send_to(&response, source).unwrap();
                if index == 0 {
                    peer.send_to(&response, source).unwrap();
                }
            }
            let stats = sender.finish();
            let m = &stats["measurements"];
            assert_eq!(m["unique_replies"], 6);
            assert_eq!(m["duplicate_replies"], 1);
            assert_eq!(m["ecn"]["received_ec2"][3], 2);
            let c = &stats["congestion"];
            assert_eq!(c["ce_replies"], 2);
            if ecn == "2" {
                assert!(m["ecn"].get("ect1_feedback").is_none());
                assert_eq!(c["backoffs_applied"], 1);
                assert_eq!(c["current_interval_ms"], 300.0);
            } else {
                // Both warm-up probes lacked CoS. Only the first marked
                // copy of probe three supplies forward feedback.
                let f = &m["ecn"]["ect1_feedback"];
                let confirmed = u64::from(m["ecn"]["configured_egress_ecn"] == 1);
                assert_eq!(f["ce_marked"], confirmed);
                assert_eq!(f["unavailable"], 3 - confirmed);
                assert_eq!(f["missing"], 0);
                assert_eq!(f["remarked"], 0);
                assert_eq!(c["backoffs_applied"], 2);
                assert_eq!(c["current_interval_ms"], 580.0);
            }
        }
    }
}
