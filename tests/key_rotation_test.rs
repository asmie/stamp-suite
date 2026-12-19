//! Roll a file key across two live senders. UDP relays observe each
//! generation independently and deliberately hold a reply across reload.
#![cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]

#[path = "common/child.rs"]
mod child;
#[path = "common/reflector.rs"]
mod reflector;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;

use child::ChildProcess;
use reflector::Reflector;
use std::{
    fs,
    net::UdpSocket,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const OLD: [u8; 16] = [0xAB; 16];
const NEW: [u8; 16] = [0xCD; 16];
const COUNT: usize = 120;

fn replace(path: &Path, key: &[u8]) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, hex::encode(key)).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o400)).unwrap();
    fs::rename(tmp, path).unwrap();
}

fn hup(pid: u32) {
    assert!(Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .unwrap()
        .success());
}

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
}

fn start_sender(port: u16, path: &Path) -> ChildProcess {
    replace(path, &OLD);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stamp-suite"));
    cmd.args([
        "--local-addr",
        "127.0.0.1",
        "--local-port",
        "0",
        "--remote-addr",
        "127.0.0.1",
        "--remote-port",
        &port.to_string(),
        "--hwtstamp",
        "off",
        "--count",
        &COUNT.to_string(),
        "--send-delay",
        "6ms",
        "--timeout",
        "3",
        "--output-format",
        "json",
        "--direct-measurement",
        "--auth-mode",
        "A",
        "--hmac-key-file",
    ])
    .arg(path)
    .env_remove("STAMP_HMAC_KEY")
    .env("RUST_LOG", "info")
    .env("TOKIO_WORKER_THREADS", "2");
    ChildProcess::spawn(&mut cmd)
}

fn check_logs(logs: &str) {
    assert!(!logs.contains(&hex::encode(OLD)) && !logs.contains(&hex::encode(NEW)));
    assert!(!logs.contains("HMAC verification failed"));
}

struct Relay {
    switch: usize,
    file: PathBuf,
    sender: ChildProcess,
    downstream: UdpSocket,
    upstream: UdpSocket,
    held: Option<Vec<u8>>,
    changed: bool,
}

#[test]
fn staggered_senders_keep_inflight_replies_across_sighup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reflector.key");
    replace(&path, &OLD);
    let mut command = Reflector::command("127.0.0.1");
    command
        .args([
            "--auth-mode",
            "A",
            "--hwtstamp",
            "off",
            "--hmac-key-overlap-secs",
            "60",
            "--hmac-key-file",
        ])
        .arg(&path);
    let reflector = Reflector::spawn(command).unwrap();
    let mut relays = [15, 60].map(|switch| {
        let downstream = socket();
        let upstream = socket();
        upstream.connect(reflector.address).unwrap();
        let file = dir.path().join(format!("sender-{switch}.key"));
        let sender = start_sender(downstream.local_addr().unwrap().port(), &file);
        Relay {
            switch,
            file,
            sender,
            downstream,
            upstream,
            held: None,
            changed: false,
        }
    });
    let mut overlap_observed = false;
    for i in 0..COUNT {
        if i == 5 {
            replace(&path, &NEW);
            hup(reflector.child.id());
            let deadline = Instant::now() + Duration::from_secs(3);
            while !reflector
                .diagnostics()
                .contains("SIGHUP: reloaded HMAC keys")
            {
                assert!(Instant::now() < deadline, "{}", reflector.diagnostics());
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        for Relay {
            switch,
            file,
            sender,
            downstream,
            upstream,
            held,
            changed,
        } in &mut relays
        {
            let mut buf = [0; 2048];
            let (len, source) = downstream.recv_from(&mut buf).unwrap();
            let new = buf[96..112] == wire_hmac::digest(&NEW, &buf[..96]);
            assert!(!*changed || new);
            assert!(new || buf[96..112] == wire_hmac::digest(&OLD, &buf[..96]));
            *changed = new;
            upstream.send(&buf[..len]).unwrap();
            let len = upstream.recv(&mut buf).unwrap();
            let key = if new { &NEW } else { &OLD };
            assert_eq!(buf[96..112], wire_hmac::digest(key, &buf[..96]));
            if i == *switch {
                assert!(!new);
                *held = Some(buf[..len].to_vec());
                replace(file, &NEW);
                hup(sender.id());
            } else {
                downstream.send_to(&buf[..len], source).unwrap();
                if new {
                    if let Some(reply) = held.take() {
                        downstream.send_to(&reply, source).unwrap();
                    }
                }
            }
        }
        overlap_observed |= relays[0].changed && !relays[1].changed;
    }
    assert!(overlap_observed);
    for Relay {
        sender,
        held,
        changed,
        ..
    } in relays
    {
        assert!(changed && held.is_none());
        let output = sender.finish(Duration::from_secs(5));
        let logs = String::from_utf8_lossy(&output.stderr);
        check_logs(&logs);
        assert!(
            output.status.success() && logs.contains("reloaded sender HMAC key"),
            "{logs}"
        );
        let stats: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(stats["packets_received"], COUNT, "{stats}");
        let hmac = &stats["measurements"]["tlv_validation"]["hmac"];
        assert_eq!(hmac["verified"], COUNT, "{stats}");
        assert_eq!(hmac["failed"], 0);
    }
    check_logs(&reflector.diagnostics());
}

#[test]
fn failed_sender_reload_preserves_the_working_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sender.key");
    let server = socket();
    let sender = start_sender(server.local_addr().unwrap().port(), &path);
    let mut buf = [0; 2048];
    for i in 0..COUNT {
        let (len, _) = server.recv_from(&mut buf).unwrap();
        assert!(len >= 112);
        assert_eq!(buf[96..112], wire_hmac::digest(&OLD, &buf[..96]));
        if i == 0 {
            replace(&path, &[1, 2]);
            hup(sender.id());
        }
    }
    let output = sender.finish(Duration::from_secs(6));
    let logs = String::from_utf8_lossy(&output.stderr);
    check_logs(&logs);
    assert!(
        logs.contains("keeping the current sender HMAC key"),
        "{logs}"
    );
    assert!(output.status.success());
}
