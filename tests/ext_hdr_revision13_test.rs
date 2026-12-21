//! Independent loopback peer for draft-ietf-ippm-stamp-ext-hdr-26 rules: source
//! ports, TTL/Hop Limit 255 and session state notifications.
#![cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "common/case.rs"]
mod case;
#[path = "common/child.rs"]
mod child;
#[path = "common/hops.rs"]
mod hops;
#[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
#[path = "common/reflector.rs"]
mod reflector;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;
#[path = "common/wire_mode.rs"]
mod wire_mode;
use case::Case;
use child::ChildProcess;
use hops::{receive, socket};
use std::{
    process::{Command, Stdio},
    time::Duration,
};
use wire_mode::Mode;

/// Long enough for the slowest sender here: four Access Report attempts with
/// a one-second timer, plus the final reply wait.
const EXIT_TIMEOUT: Duration = Duration::from_secs(15);
fn reflected(request: &[u8]) -> Vec<u8> {
    let mut reply = vec![0; 44];
    reply[..16].copy_from_slice(&request[..16]);
    reply[16..24].copy_from_slice(&request[4..12]);
    reply[24..38].copy_from_slice(&request[..14]);
    reply[40] = 254;
    reply
}

fn check_port_policy(stderr: &[u8], inventory: &str, entries: usize) {
    let events: Vec<_> = String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|row| row["fields"]["message"] == "sender_port_policy")
        .collect();
    assert_eq!(events.len(), 1, "{}", String::from_utf8_lossy(stderr));
    assert_eq!(events[0]["fields"]["local_reflector_inventory"], inventory);
    assert_eq!(events[0]["fields"]["entries"], entries);
}

// Linux routes all of 127/8 to loopback without installing an alias.
#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
#[test]
fn sender_excludes_a_live_local_reflector_port_on_another_bind_address() {
    let mut local =
        reflector::Reflector::spawn(reflector::Reflector::command("127.0.0.1")).unwrap();
    let port = local.address.port();
    let peer = socket("127.0.0.1");
    let remote = peer.local_addr().unwrap().port();
    assert_ne!(port, remote);
    let start = |source: u16| {
        ChildProcess::spawn(
            Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
                .args([
                    "--remote-addr",
                    "127.0.0.1",
                    "--remote-port",
                    &remote.to_string(),
                    "--local-addr",
                    "127.0.0.2",
                    "--local-port",
                    &source.to_string(),
                    "--local-reflector-port",
                    "862",
                    "--local-reflector-port",
                    &port.to_string(),
                    "--count",
                    "1",
                    "--timeout",
                    "1",
                    "--hwtstamp",
                    "off",
                    "--log-format",
                    "json",
                    "--output-format",
                    "json",
                ])
                .env_remove("STAMP_HMAC_KEY")
                .env("RUST_LOG", "info")
                .env("TOKIO_WORKER_THREADS", "2"),
        )
    };
    let rejected = start(port).finish(EXIT_TIMEOUT);
    assert!(!rejected.status.success());
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        error.contains("--local-reflector-port") && error.contains(&port.to_string()),
        "{error}"
    );
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.peek_from(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    peer.set_nonblocking(false).unwrap();

    let sender = start(0);
    let (request, source, _) = receive(&peer);
    assert_eq!(source.ip(), std::net::Ipv4Addr::new(127, 0, 0, 2));
    assert!((49152..=65535).contains(&source.port()));
    assert!(![remote, port].contains(&source.port()));
    peer.send_to(&reflected(&request), source).unwrap();
    let output = sender.finish(EXIT_TIMEOUT);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    check_port_policy(&output.stderr, "configured", 2);
    assert!(local.child.try_wait().unwrap().is_none());
}

#[test]
fn sender_hops_and_held_local_endpoint_separation_cover_both_families_and_keys() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let _case = Case::new(format!("{ip} {mode:?}"));
            let peer = socket(ip);
            let local_reflector = socket(ip); // Held throughout both attempts.
            let command = |port: u16| {
                let mut command = Command::new(env!("CARGO_BIN_EXE_stamp-suite"));
                command
                    .args([
                        "--remote-addr",
                        ip,
                        "--local-addr",
                        ip,
                        "--remote-port",
                        &peer.local_addr().unwrap().port().to_string(),
                        "--local-port",
                        &port.to_string(),
                        "--count",
                        "1",
                        "--timeout",
                        "1",
                        "--hwtstamp",
                        "off",
                        "--output-format",
                        "json",
                    ])
                    .args(["--log-format", "json"])
                    .env_remove("STAMP_HMAC_KEY")
                    .env("RUST_LOG", "info")
                    .env("TOKIO_WORKER_THREADS", "2")
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                command.args(mode.key_args());
                command
            };
            let output =
                ChildProcess::spawn(&mut command(local_reflector.local_addr().unwrap().port()))
                    .finish(EXIT_TIMEOUT);
            assert!(!output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("bind"),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            peer.set_read_timeout(Some(Duration::from_millis(30)))
                .unwrap();
            assert!(matches!(
                peer.peek_from(&mut [0; 1]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let process = ChildProcess::spawn(&mut command(0));
            let (request, source, hops) = receive(&peer);
            assert_eq!(hops, 255);
            assert_ne!(source.port(), local_reflector.local_addr().unwrap().port());
            assert_ne!(source.port(), peer.local_addr().unwrap().port());
            mode.assert_sealed(&request);
            let output = process.finish(EXIT_TIMEOUT);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            check_port_policy(&output.stderr, "unspecified", 0);
            let stats: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(stats["packets_sent"], 1);
        }
    }
}
#[test]
fn sender_random_ports_hops_and_state_notifications_over_both_families() {
    for ip in ["127.0.0.1", "::1"] {
        let peer = socket(ip);
        let child = ChildProcess::spawn(
            Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
                .args([
                    "--remote-addr",
                    ip,
                    "--local-addr",
                    ip,
                    "--remote-port",
                    &peer.local_addr().unwrap().port().to_string(),
                    "--count",
                    "12",
                    "--send-delay",
                    "250",
                    "--timeout",
                    "1",
                    "--session-loss-threshold",
                    "2",
                    "--ssid",
                    "77",
                    "--output-format",
                    "json",
                ])
                .env("RUST_LOG", "info")
                .env("TOKIO_WORKER_THREADS", "2")
                .env_remove("STAMP_HMAC_KEY"),
        );
        for ordinal in 0..12 {
            let (request, source, hops) = receive(&peer);
            assert_eq!(hops, 255);
            assert!((49152..=65535).contains(&source.port()));
            assert_ne!(source.port(), peer.local_addr().unwrap().port());
            if ordinal == 0 || ordinal >= 8 {
                peer.send_to(&reflected(&request), source).unwrap();
            } else {
                // A well-framed reply from the right endpoint with the wrong
                // session must not reset the consecutive-loss notification.
                let mut wrong = reflected(&request);
                wrong[15] = 78;
                peer.send_to(&wrong, source).unwrap();
            }
        }
        let output = child.finish(EXIT_TIMEOUT);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let state = &summary["measurements"]["session_state"];
        assert_eq!(state["state"], "idle");
        assert_eq!(state["active_notifications"], 2);
        assert_eq!(state["failed_notifications"], 1);
        assert_eq!(state["idle_notifications"], 1);
        let logs = String::from_utf8_lossy(&output.stderr);
        assert!(logs.contains("STAMP session state changed"));
    }
}
#[test]
#[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
fn reflector_transmits_255_and_accepts_lower_received_hops() {
    for ip in ["127.0.0.1", "::1"] {
        for mode in Mode::ALL {
            let _case = Case::new(format!("{ip} {mode:?}"));
            let peer = socket(ip);
            let mut command = reflector::Reflector::command(ip);
            command.args(["--hwtstamp", "off"]);
            command.args(mode.key_args());
            let child = reflector::Reflector::spawn(command).unwrap();
            let sock = socket2::SockRef::from(&peer);
            if ip.contains(':') {
                sock.set_unicast_hops_v6(37).unwrap();
            } else {
                sock.set_ttl_v4(37).unwrap();
            }
            let mut request = mode.request(42);
            mode.seal(&mut request);
            peer.send_to(&request, child.address).unwrap();
            let (reply, source, hops) = receive(&peer);
            assert_eq!(source, child.address);
            assert_eq!(hops, 255);
            assert_eq!(reply[mode.sender_ttl()], 37);
            mode.assert_sealed(&reply);
        }
    }
}

#[test]
fn access_report_retry_phase_drives_state_deadlines() {
    let peer = socket("127.0.0.1");
    let child = ChildProcess::spawn(
        Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
            .args([
                "--remote-addr",
                "127.0.0.1",
                "--local-addr",
                "127.0.0.1",
                "--remote-port",
                &peer.local_addr().unwrap().port().to_string(),
                "--count",
                "1",
                "--send-delay",
                "100",
                "--timeout",
                "1",
                "--session-loss-threshold",
                "1",
                "--access-report",
                "1",
                "--access-report-timeout",
                "1",
                "--access-report-retries",
                "3",
                "--output-format",
                "json",
            ])
            .env("TOKIO_WORKER_THREADS", "2")
            .env_remove("STAMP_HMAC_KEY"),
    );
    for n in 0..4 {
        let (request, source, _) = receive(&peer);
        // Reply without acknowledging the Access Report, then lose two retries.
        if n < 2 {
            peer.send_to(&reflected(&request), source).unwrap();
        }
    }
    let output = child.finish(EXIT_TIMEOUT);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        summary["measurements"]["session_state"]["failed_notifications"],
        1
    );
    assert_eq!(summary["measurements"]["session_state"]["state"], "idle");
}

#[test]
fn mapped_ipv4_sender_transmits_ttl_255() {
    let peer = socket("127.0.0.1");
    let child = ChildProcess::spawn(
        Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
            .args([
                "--local-addr",
                "::",
                "--remote-addr",
                "::ffff:127.0.0.1",
                "--remote-port",
                &peer.local_addr().unwrap().port().to_string(),
                "--count",
                "1",
                "--send-delay",
                "50",
                "--timeout",
                "1",
                "--output-format",
                "json",
            ])
            .env_remove("STAMP_HMAC_KEY"),
    );
    let (request, source, ttl) = receive(&peer);
    assert_eq!(ttl, 255, "mapped IPv4 traffic must use the draft's TTL");
    peer.send_to(&reflected(&request), source).unwrap();
    let output = child.finish(EXIT_TIMEOUT);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["packets_received"], 1);
}
