//! Shared path expectations and evidence for the two native CoS lab tests.
use serde_json::json;
use std::{env, fs::File, io::Write, net::SocketAddr, panic::UnwindSafe};

#[derive(Clone, Copy)]
pub struct CosPath {
    pub rfc: bool,
    pub forward: u8,
    pub reverse: u8,
}

impl CosPath {
    // All CoS probes leave with ECT(0). For draft replies
    // EC1 also requests ECT(0). Only an external device changes these bits.
    pub fn new(profile: &str, path: &str) -> Self {
        let (forward, reverse) = match (profile, path) {
            ("rfc8972", "clean") => (2, 0),
            ("draft", "clean") => (2, 2),
            ("draft", "forward-ce") => (3, 2),
            ("draft", "reverse-ce") => (2, 3),
            ("draft", "forward-bleach") => (0, 2),
            ("draft", "reverse-bleach") => (2, 0),
            _ => panic!("unsupported CoS profile/path: {profile}/{path}"),
        };
        Self {
            rfc: profile == "rfc8972",
            forward,
            reverse,
        }
    }
}

fn required(key: &str) -> String {
    env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| panic!("set {key} for the lab run"))
}

pub fn endpoint(key: &str) -> SocketAddr {
    let addr: SocketAddr = required(key).parse().unwrap();
    assert!(addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast());
    addr
}

pub fn run(
    role: &str,
    sender: Option<SocketAddr>,
    exercise: impl FnOnce(SocketAddr, CosPath, &File) + UnwindSafe,
) {
    let target = endpoint("STAMP_COS_REFLECTOR");
    if let Some(local) = sender {
        assert_eq!(local.is_ipv6(), target.is_ipv6());
        assert_ne!(local, target);
    }
    let profile = required("STAMP_COS_PROFILE");
    let scenario = required("STAMP_COS_PATH");
    let path = CosPath::new(&profile, &scenario);
    let mut header = json!({
        "schema_version": 1, "event": "start", "role": role,
        "target": target, "family": if target.is_ipv6() { 6 } else { 4 },
        "platform": required("STAMP_COS_PLATFORM"), "backend": required("STAMP_COS_BACKEND"),
        "revision": required("STAMP_COS_REVISION"), "profile": profile, "path": scenario
    });
    if let Some(addr) = sender {
        header["sender"] = json!(addr);
    }
    let mut report = File::create_new(required("STAMP_COS_REPORT")).unwrap();
    writeln!(report, "{header}").unwrap();
    // Preserve the evidence and propagate the original assertion on failure.
    if let Err(failure) = std::panic::catch_unwind(|| exercise(target, path, &report)) {
        let _ = writeln!(report, "{}", json!({"event": "fail"}));
        std::panic::resume_unwind(failure);
    }
}
