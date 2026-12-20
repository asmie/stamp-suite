//! Capture both ends of each cable. Keep the clean run, crossed replies and
//! each outage separate so an intentionally bad packet cannot mask a loss.
use super::*;
use crate::netns::{Capture, CapturedPacket};
use std::{fs, path::PathBuf};

pub(super) fn directory(
    profile: &str,
    local: SocketAddr,
    remote: SocketAddr,
    mode: Mode,
) -> Option<PathBuf> {
    let root = std::env::var_os("STAMP_NETNS_CAPTURE_DIR")?;
    let family = if local.is_ipv4() { "v4" } else { "v6" };
    let dir = PathBuf::from(root).join(format!("{profile}-{family}"));
    fs::create_dir_all(&dir).unwrap();
    let run = serde_json::json!({
        "sender": local, "reflector": remote, "ssid": 7, "count": 2,
        "mode": if mode.authenticated() { "authenticated" } else { "open" },
        "links": [
            {"sender": SENDER[0], "sender_id": 42, "reflector": REFLECTOR[0], "reflector_id": 501},
            {"sender": SENDER[1], "sender_id": 7, "reflector": REFLECTOR[1], "reflector_id": 502}
        ]
    });
    fs::write(dir.join("run.json"), run.to_string()).unwrap();
    Some(dir)
}

pub(super) struct Trace<'a> {
    fx: &'a NetnsFixture,
    dir: Option<PathBuf>,
    captures: [[Capture; 2]; 2],
}

impl<'a> Trace<'a> {
    pub(super) fn start(fx: &'a NetnsFixture, dir: Option<PathBuf>) -> Self {
        if let Some(dir) = &dir {
            fs::create_dir_all(dir).unwrap();
        }
        let captures = [0, 1].map(|i| {
            [
                fx.capture_on(&fx.ns_send, SENDER[i]).unwrap(),
                fx.capture_on(&fx.ns_refl, REFLECTOR[i]).unwrap(),
            ]
        });
        let trace = Self { fx, dir, captures };
        trace.snapshot("before");
        trace
    }

    pub(super) fn snapshot(&self, phase: &str) {
        let Some(dir) = &self.dir else { return };
        for (role, ns) in [
            ("sender", &self.fx.ns_send),
            ("reflector", &self.fx.ns_refl),
        ] {
            let output = Command::new("ip")
                .args(["-n", ns, "-j", "-s", "link", "show", "master", BOND])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            fs::write(dir.join(format!("{role}-{phase}.json")), output.stdout).unwrap();
        }
    }

    // Save both ends of both links before checking any pair. A comparison
    // failure must leave enough evidence to reconstruct the other member.
    fn stop(self, summary: Option<&[u8]>) -> [[Vec<CapturedPacket>; 2]; 2] {
        self.snapshot("after");
        if let (Some(dir), Some(bytes)) = (&self.dir, summary) {
            fs::write(dir.join("sender.json"), bytes).unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
        let mut captures = self.captures.into_iter();
        [0, 1].map(|i| {
            let [sender, reflector] = captures.next().unwrap();
            let path = |role: &str, dev: &str| {
                self.dir
                    .as_ref()
                    .map(|dir| dir.join(format!("{role}-{dev}.pcap")))
            };
            [
                sender.stop_to(path("sender", SENDER[i])),
                reflector.stop_to(path("reflector", REFLECTOR[i])),
            ]
        })
    }

    #[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
    pub(super) fn finish(self, summary: Option<&[u8]>) -> [Vec<CapturedPacket>; 2] {
        let mut pairs = self.stop(summary).into_iter();
        [0, 1].map(|i| {
            let [sent, frames] = pairs.next().unwrap();
            assert_eq!(sent.len(), frames.len(), "member {i} endpoint counts");
            for (pos, (a, b)) in sent.iter().zip(&frames).enumerate() {
                assert_eq!(a.payload, b.payload, "member {i} packet {pos}");
            }
            frames
        })
    }

    pub(super) fn finish_crossed(self, summary: &[u8], local: SocketAddr, remote: SocketAddr) {
        for (i, [sender, reflector]) in self.stop(Some(summary)).into_iter().enumerate() {
            let streams = |side, packets| {
                crossed_streams(packets, local, remote)
                    .unwrap_or_else(|reason| panic!("member {i} {side}: {reason}"))
            };
            assert_eq!(
                streams("sender", &sender),
                streams("reflector", &reflector),
                "member {i} datagrams differ within a direction"
            );
        }
    }
}

/// A probe and a crossed reply can pass each other on a full-duplex link.
/// Preserve order within each direction and compare the complete UDP payloads.
fn crossed_streams(
    packets: &[CapturedPacket],
    local: SocketAddr,
    remote: SocketAddr,
) -> Result<[Vec<&[u8]>; 2], &'static str> {
    if packets.len() != 5 {
        return Err("expected five packets");
    }
    let mut probes = Vec::with_capacity(2);
    let mut replies = Vec::with_capacity(3);
    for packet in packets {
        let src = SocketAddr::new(packet.source, packet.src_port);
        let dst = SocketAddr::new(packet.destination, packet.dst_port);
        if (src, dst) == (local, remote) {
            probes.push(packet.payload.as_slice());
        } else if (src, dst) == (remote, local) {
            replies.push(packet.payload.as_slice());
        } else {
            return Err("unexpected UDP endpoints");
        }
    }
    if probes.len() != 2 || replies.len() != 3 {
        return Err("expected two probes and three replies");
    }
    Ok([probes, replies])
}

#[test]
fn crossed_captures_allow_only_opposite_directions_to_interleave() {
    let local = "192.0.2.1:49152".parse().unwrap();
    let remote = "192.0.2.2:862".parse().unwrap();
    let packet = |src: SocketAddr, dst: SocketAddr, payload| CapturedPacket {
        ts_ns: 0,
        is_v6: false,
        tos: 0,
        ttl: 255,
        src_port: src.port(),
        dst_port: dst.port(),
        labels: vec![],
        source: src.ip(),
        destination: dst.ip(),
        ext_headers: vec![],
        payload: vec![payload],
    };
    let sender = [
        packet(local, remote, 0),
        packet(remote, local, 1),
        packet(remote, local, 2),
        packet(local, remote, 3),
        packet(remote, local, 4),
    ];
    let expected = crossed_streams(&sender, local, remote).unwrap();
    let mut reflector = sender.clone();
    reflector.swap(3, 4);
    assert_eq!(
        crossed_streams(&reflector, local, remote).unwrap(),
        expected
    );
    reflector.swap(1, 2);
    assert_ne!(
        crossed_streams(&reflector, local, remote).unwrap(),
        expected
    );
    reflector[1] = reflector[2].clone();
    assert_ne!(
        crossed_streams(&reflector, local, remote).unwrap(),
        expected
    );
    assert!(crossed_streams(&sender[..4], local, remote).is_err());
    reflector[1] = sender[0].clone();
    assert!(crossed_streams(&reflector, local, remote).is_err());
    reflector[1] = sender[1].clone();
    reflector[1].dst_port += 1;
    assert!(crossed_streams(&reflector, local, remote).is_err());
}
