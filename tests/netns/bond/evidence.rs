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

    pub(super) fn finish(self, summary: Option<&[u8]>) -> [Vec<CapturedPacket>; 2] {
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
            let sent = sender.stop_to(path("sender", SENDER[i]));
            let frames = reflector.stop_to(path("reflector", REFLECTOR[i]));
            assert_eq!(sent.len(), frames.len(), "member {i} endpoint counts");
            for (pos, (a, b)) in sent.iter().zip(&frames).enumerate() {
                assert_eq!(a.payload, b.payload, "member {i} packet {pos}");
            }
            frames
        })
    }
}
