//! Linux observation peer for a dedicated native reflector. The same
//! exchange runs against a local child in CI, without requiring capture.
use super::cos_lab::{self, CosPath};
use super::{request, socket_option, verify_cos_reply, wire_tos, Mode, Reflector};
use serde_json::json;
use std::{
    io::Write,
    net::{SocketAddr, UdpSocket},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MODE: Mode = Mode::Authenticated;

impl CosPath {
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

fn exercise(target: SocketAddr, path: CosPath, mut evidence: impl Write) {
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
                CosPath::new(profile, "clean"),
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
    cos_lab::run("reflector", None, |target, path, report| {
        exercise(target, path, report)
    });
}
