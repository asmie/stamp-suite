//! Linux observation peer for a dedicated native reflector. The same
//! exchange runs against a local child in CI, without requiring capture.
use super::{request, socket_option, verify_cos_reply, wire_tos, Mode, Reflector};
use serde_json::json;
use std::{
    env,
    fs::File,
    io::Write,
    net::{SocketAddr, UdpSocket},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MODE: Mode = Mode::Authenticated;

#[derive(Clone, Copy)]
struct Path {
    rfc: bool,
    forward: u8,
    reverse: u8,
}

impl Path {
    // All CoS probes leave with DSCP 51 and ECT(0). For draft replies
    // EC1 also requests ECT(0). Only an external device changes these bits.
    fn new(profile: &str, path: &str) -> Self {
        let (forward, reverse) = match (profile, path) {
            ("rfc8972", "clean") => (2, 0),
            ("draft", "clean") => (2, 2),
            ("draft", "forward-ce") => (3, 2),
            ("draft", "reverse-ce") => (2, 3),
            ("draft", "forward-bleach") => (0, 2),
            ("draft", "reverse-bleach") => (2, 0),
            _ => panic!("unsupported reflector profile/path: {profile}/{path}"),
        };
        Self {
            rfc: profile == "rfc8972",
            forward,
            reverse,
        }
    }

    fn verify(self, bytes: &[u8], tos: u8, dscp: u8) {
        // The reflector admits 0,10,46. DSCP1=34 forces the two profiles
        // to diverge: draft chooses 0 with C, RFC 8972 copies ingress 51.
        let refused = dscp == 34;
        let reply = match (refused, self.rfc) {
            (false, _) => dscp,
            (true, false) => 0,
            (true, true) => 51,
        };
        assert_eq!(tos, (reply << 2) | self.reverse, "reply IP traffic class");
        let value = [
            (dscp << 2) | 3,
            0x30 | (self.forward << 2) | u8::from(refused),
            if self.rfc { 0 } else { 0xb0 }, // EC1=2, RPE=11.
            0,
        ];
        verify_cos_reply(bytes, MODE, value, refused && !self.rfc);
    }
}

fn peer(target: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind(if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .unwrap();
    socket.connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket_option(&socket, target.is_ipv6(), true, 1);
    socket
}

fn exercise(target: SocketAddr, path: Path, mut evidence: impl Write) {
    let peers = [peer(target), peer(target)];
    let addresses = peers.each_ref().map(|p| p.local_addr().unwrap());
    assert_eq!(addresses[0].ip(), addresses[1].ip());
    assert_ne!(addresses[0].port(), addresses[1].port());
    let mut baseline = [None; 2];
    let mut replies = 0;
    // Exercise same-flow changes, a port switch without a DSCP change,
    // removal on the same port, and policy fallback on the original port.
    for (index, (port, dscp)) in [
        (0, None),
        (1, None),
        (0, Some(46)),
        (0, Some(10)),
        (1, Some(10)),
        (1, Some(0)),
        (1, Some(46)),
        (1, None),
        (0, Some(34)),
        (0, Some(46)),
        (0, None),
    ]
    .into_iter()
    .enumerate()
    {
        let socket = &peers[port];
        let seq = 100 + index as u32;
        let cos = dscp.map(|d| [d << 2, 0, if path.rfc { 0 } else { 0x80 }, 0]);
        let mut probe = request(MODE, seq, cos);
        // Bind replies to this run, even if the OS reuses a previous port.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let ntp = ((now.as_secs() + 2_208_988_800) << 32)
            | ((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000);
        probe[16..24].copy_from_slice(&ntp.to_be_bytes());
        MODE.seal(&mut probe);
        let sent_tos = if dscp.is_some() { 0xce } else { 0 };
        socket_option(socket, target.is_ipv6(), false, sent_tos);
        writeln!(
            evidence,
            "{}",
            json!({
                "event": "probe", "local": addresses[port], "sequence": seq,
                "configured_tos": sent_tos, "payload": hex::encode(&probe)
            })
        )
        .unwrap();
        assert_eq!(socket.send(&probe).unwrap(), probe.len());
        let mut previous: Option<u32> = None;
        let copies = if dscp.is_some() { 3 } else { 1 };
        for _ in 0..copies {
            let (bytes, tos, source) = wire_tos::receive_from(socket);
            writeln!(
                evidence,
                "{}",
                json!({
                    "event": "reply", "local": addresses[port], "source": source,
                    "tos": tos, "payload": hex::encode(&bytes)
                })
            )
            .unwrap();
            assert_eq!(source, target);
            assert!(bytes.len() >= MODE.base(), "short authenticated reply");
            assert_eq!(&bytes[48..52], &probe[..4], "echoed sender sequence");
            assert_eq!(&bytes[64..74], &probe[16..26], "echoed T1/error estimate");
            assert_eq!(&bytes[26..28], &probe[26..28], "SSID");
            let sequence = u32::from_be_bytes(bytes[..4].try_into().unwrap());
            if let Some(last) = previous {
                assert_eq!(sequence, last.wrapping_add(1), "stateful burst copy");
            }
            previous = Some(sequence);
            if let Some(dscp) = dscp {
                path.verify(&bytes, tos, dscp);
                assert_eq!(&bytes[124..136], &probe[124..136], "Type 12 parameters");
            } else {
                assert_eq!(bytes.len(), MODE.base());
                MODE.assert_sealed(&bytes);
                assert_eq!(tos, *baseline[port].get_or_insert(tos), "leaked marking");
            }
            replies += 1;
        }
    }
    // Detect extras already queued on either port, including the port
    // whose final ordinary reply preceded the last two bursts.
    for socket in peers {
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.peek(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "unexpected reply after the final copy"
        );
    }
    writeln!(evidence, "{}", json!({"event": "pass", "replies": replies})).unwrap();
}

#[test]
fn native_reflector_peer_loopback_control() {
    for ip in ["127.0.0.1", "::1"] {
        for profile in ["draft", "rfc8972"] {
            let mut command = Reflector::command(ip);
            command.args(MODE.key_args()).args([
                "--hwtstamp",
                "off",
                "--stateful-reflector",
                "--verify-tlv-hmac",
                "--allowed-dscp",
                "0,10,46",
                "--reflected-control-max-count",
                "3",
                "--cos-profile",
                profile,
            ]);
            let reflector = Reflector::spawn(command).unwrap();
            let mut evidence = Vec::new();
            exercise(
                reflector.address,
                Path::new(profile, "clean"),
                &mut evidence,
            );
            let records: Vec<serde_json::Value> = std::str::from_utf8(&evidence)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records.len(), 11 + 25 + 1);
            assert_eq!(
                records.last().unwrap(),
                &json!({"event":"pass","replies":25})
            );
        }
    }
}

#[test]
#[ignore = "requires a dedicated stateful reflector, see doc/releasing.md"]
fn native_reflector_wire() {
    let required = |key| {
        env::var(key)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| panic!("set {key} for the lab run"))
    };
    let target: SocketAddr = required("STAMP_COS_REFLECTOR").parse().unwrap();
    assert!(target.port() != 0 && !target.ip().is_unspecified() && !target.ip().is_multicast());
    let profile = required("STAMP_COS_PROFILE");
    let scenario = required("STAMP_COS_PATH");
    let path = Path::new(&profile, &scenario);
    let header = json!({
        "schema_version": 1, "event": "start", "role": "reflector",
        "target": target, "family": if target.is_ipv6() { 6 } else { 4 },
        "platform": required("STAMP_COS_PLATFORM"), "backend": required("STAMP_COS_BACKEND"),
        "revision": required("STAMP_COS_REVISION"), "profile": profile, "path": scenario
    });
    let mut report = File::create_new(required("STAMP_COS_REPORT")).unwrap();
    writeln!(report, "{header}").unwrap();
    // Keep the mismatch and the original test failure, even if a write fails.
    if let Err(failure) = std::panic::catch_unwind(|| exercise(target, path, &report)) {
        let _ = writeln!(report, "{}", json!({"event": "fail"}));
        std::panic::resume_unwind(failure);
    }
}
