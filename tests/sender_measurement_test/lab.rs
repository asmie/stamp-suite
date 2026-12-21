//! Two-host qualification of the native sender. The Linux peer checks
//! real probe markings and Type 12 requests independently of the sender.
use super::{
    cos_lab::{self, CosPath},
    Sender,
};
use serde_json::{json, Value};
use std::{io::Write, net::SocketAddr};

impl CosPath {
    fn ce(self) -> bool {
        self.forward == 3 || self.reverse == 3
    }

    fn verify_report(self, stats: &Value) {
        for field in ["packets_sent", "packets_received"] {
            assert_eq!(stats[field], 2, "{field}");
        }
        assert_eq!(stats["packets_lost"], 0);
        // CE keeps the second probe at one copy. Otherwise clean Type 12
        // feedback earns a second copy, even on an ECN-bleached path.
        let replies = if self.ce() { 2 } else { 3 };
        let measurements = &stats["measurements"];
        for field in ["requested_replies", "unique_replies"] {
            assert_eq!(measurements[field], replies, "{field}");
        }
        assert_eq!(measurements["duplicate_replies"], 0);
        let ecn = &measurements["ecn"];
        assert_eq!(
            ecn["cos_profile"],
            if self.rfc { "rfc8972" } else { "draft" }
        );
        assert_eq!(ecn["configured_egress_dscp"], 46, "local DSCP readback");
        assert_eq!(ecn["configured_egress_ecn"], 2);
        assert_eq!(ecn["usable_cos"], replies);
        assert_eq!(ecn["unavailable_reply_ip_ecn"], 0);
        assert_eq!(ecn["received_ec2"][usize::from(self.forward)], replies);
        assert_eq!(ecn["reply_ip_ecn"][usize::from(self.reverse)], replies);
        assert_eq!(ecn["rpe"][3], if self.rfc { 0 } else { replies });
        for (name, observed) in [("forward", self.forward), ("reverse", self.reverse)] {
            let direction = &ecn[name];
            if self.rfc && name == "reverse" {
                assert_eq!(
                    direction["unknown_reasons"]["legacy_or_unconfirmed"],
                    replies
                );
                assert_eq!(direction["comparable"], 0);
                continue;
            }
            assert_eq!(direction["transitions"][2][usize::from(observed)], replies);
            assert_eq!(
                direction["bleaching"],
                if observed == 0 { replies } else { 0 }
            );
            assert_eq!(
                direction["ce_marked"],
                if observed == 3 { replies } else { 0 }
            );
        }
        let congestion = &stats["congestion"];
        let marks = if self.ce() { 2 } else { 0 };
        assert_eq!(congestion["ce_replies"], marks);
        assert_eq!(congestion["backoffs_applied"], marks);
        assert_eq!(
            congestion["current_interval_ms"],
            if self.ce() { 1200.0 } else { 300.0 }
        );
    }
}

fn start(local: SocketAddr, target: SocketAddr, path: CosPath) -> Sender {
    Sender::start_between(
        local,
        target,
        true,
        2,
        2,
        false,
        &[
            "--ssid",
            "42",
            "--send-delay",
            "300",
            "--timeout",
            "2",
            "--cos",
            "--cos-profile",
            if path.rfc { "rfc8972" } else { "draft" },
            "--dscp",
            "46",
            "--ecn",
            "2",
        ],
    )
}

#[test]
#[ignore = "requires the Linux observation peer, see doc/releasing.md"]
fn native_sender_wire() {
    let local = cos_lab::endpoint("STAMP_COS_SENDER");
    cos_lab::run("sender", Some(local), |target, path, mut evidence| {
        let stats = start(local, target, path).finish();
        writeln!(evidence, "{}", json!({"event": "summary", "report": stats})).unwrap();
        path.verify_report(&stats);
        writeln!(evidence, "{}", json!({"event":"pass","probes":2})).unwrap();
    });
}

#[cfg(target_os = "linux")]
mod peer {
    use super::super::{build_reply, wire_tos, Mode};
    use super::*;
    use std::{net::UdpSocket, time::Duration};

    fn bind(addr: SocketAddr, reply_ecn: u8) -> UdpSocket {
        let peer = UdpSocket::bind(addr).unwrap();
        let socket = socket2::SockRef::from(&peer);
        let tos = u32::from((46 << 2) | reply_ecn);
        if addr.is_ipv6() {
            socket.set_recv_tclass_v6(true).unwrap();
            socket.set_tclass_v6(tos).unwrap();
            assert_eq!(socket.tclass_v6().unwrap(), tos);
        } else {
            socket.set_recv_tos_v4(true).unwrap();
            socket.set_tos_v4(tos).unwrap();
            assert_eq!(socket.tos_v4().unwrap(), tos);
        }
        peer
    }

    fn exchange(peer: &UdpSocket, path: CosPath, mut evidence: impl Write) {
        let mut sequence = 0u32;
        for ordinal in 0..2u32 {
            let (request, tos, source) = wire_tos::receive_from(peer);
            writeln!(
                evidence,
                "{}",
                json!({
                    "event": "probe", "source": source, "tos": tos, "payload": hex::encode(&request)
                })
            )
            .unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            assert_eq!(
                tos,
                (46 << 2) | path.forward,
                "received probe traffic class"
            );
            assert_eq!(request.len(), 112 + 8 + 16 + 20);
            assert_eq!(&request[..4], &ordinal.to_be_bytes());
            assert_eq!(&request[26..28], &[0, 42]);
            Mode::Authenticated.assert_sealed(&request);
            assert_eq!(&request[136..140], &[0x80, 8, 0, 16]);
            assert_eq!(
                &request[140..],
                &Mode::Authenticated.tlv_digest(&request[..136])
            );
            let ec1 = if path.rfc { 0 } else { 0x80 };
            assert_eq!(&request[112..120], &[0x80, 4, 0, 4, 184, 0, ec1, 0]);
            let copies = if ordinal == 0 || path.ce() { 1 } else { 2 };
            let gap = if copies == 1 { 0u32 } else { 1_000_000 };
            assert_eq!(&request[120..128], &[0x80, 12, 0, 12, 0, 0, 0, copies]);
            assert_eq!(&request[128..132], &gap.to_be_bytes());
            assert_eq!(&request[132..136], &[0; 4]);

            // Echo the authenticated control and encode EC2 from recvmsg.
            // In the lab the peer always sends ECT(0) for draft replies.
            let mut tail = request[112..136].to_vec();
            tail[0] = 0;
            tail[4] |= tos >> 6;
            tail[5] = tos << 2;
            if !path.rfc {
                tail[6] |= 0x30;
            }
            tail[8] = 0;
            for copy in 0..copies {
                if copy > 0 {
                    std::thread::sleep(Duration::from_nanos(u64::from(gap)));
                }
                let (reply, _) = build_reply(&request, true, sequence, |bytes| {
                    bytes.extend_from_slice(&tail)
                });
                assert_eq!(peer.send_to(&reply, source).unwrap(), reply.len());
                writeln!(
                    evidence,
                    "{}",
                    json!({"event":"reply","payload":hex::encode(reply)})
                )
                .unwrap();
                sequence += 1;
            }
        }
        writeln!(evidence, "{}", json!({"event":"pass","replies":sequence})).unwrap();
    }

    #[test]
    #[ignore = "requires the native sender, see doc/releasing.md"]
    fn native_sender_peer() {
        let sender = cos_lab::endpoint("STAMP_COS_SENDER");
        cos_lab::run("sender-peer", Some(sender), |target, path, mut evidence| {
            let ecn = if path.rfc { 0 } else { 2 };
            let peer = bind(target, ecn);
            peer.connect(sender).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            writeln!(
                evidence,
                "{}",
                json!({"event":"ready","configured_tos":(46 << 2) | ecn})
            )
            .unwrap();
            eprintln!("Ready for {sender} on {target}");
            exchange(&peer, path, evidence);
        });
    }

    #[test]
    fn native_sender_loopback_control() {
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            for (profile, scenario) in [
                ("draft", "clean"),
                ("rfc8972", "clean"),
                ("draft", "reverse-ce"),
                ("draft", "reverse-bleach"),
            ] {
                let path = CosPath::new(profile, scenario);
                // Only this loopback control originates the final reverse mark.
                let local = ip.parse().unwrap();
                let peer = bind(local, path.reverse);
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let sender = start(local, peer.local_addr().unwrap(), path);
                exchange(&peer, path, std::io::sink());
                path.verify_report(&sender.finish());
            }
        }
    }
}
