//! Exercise the real sender in the two-member fixture. Check the wire
//! independently of the sender's counters and kernel rule discovery.
use super::*;
use crate::netns::BIN;
use std::process::Stdio;

fn command(
    fx: &NetnsFixture,
    local: SocketAddr,
    remote: SocketAddr,
    mode: Mode,
) -> (Command, tempfile::NamedTempFile) {
    let path = tempfile::NamedTempFile::new().unwrap();
    // ID order differs from both link order and the marks. A second SSID
    // uses the opposite mapping on exactly the same endpoint pair.
    std::fs::write(
        path.path(),
        format!(
            r#"
bond = "lag0"
[[session]]
key = "8,{local},{remote}"
members = [{{id = 7, interface = "tx0"}}, {{id = 42, interface = "tx1"}}]
[[session]]
key = "7,{local},{remote}"
members = [{{id = 42, interface = "tx0"}}, {{id = 7, interface = "tx1"}}]
"#
        ),
    )
    .unwrap();
    let mut cmd = Command::new("ip");
    cmd.args([
        "netns",
        "exec",
        &fx.ns_send,
        BIN,
        "--local-addr",
        &local.ip().to_string(),
        "--local-port",
        &local.port().to_string(),
        "--remote-addr",
        &remote.ip().to_string(),
        "--remote-port",
        &remote.port().to_string(),
        "--output-format",
        "json",
        "--timeout",
        "0",
        "--count",
        "2",
        "--ssid",
        "7",
        "--lag-members",
    ])
    .arg(path.path())
    .args(mode.key_args());
    (cmd, path)
}

fn exercise(fx: &NetnsFixture, local: SocketAddr, remote: SocketAddr, mode: Mode) {
    let _peer = endpoint(&fx.ns_refl, remote, local);
    let captures = [
        fx.capture_on(&fx.ns_send, SENDER[0]).unwrap(),
        fx.capture_on(&fx.ns_send, SENDER[1]).unwrap(),
        fx.capture_on(&fx.ns_refl, REFLECTOR[0]).unwrap(),
        fx.capture_on(&fx.ns_refl, REFLECTOR[1]).unwrap(),
    ];
    eprintln!(
        "[netns] LAG sender {mode:?} {local} -> {remote} {:?}",
        captures.each_ref().map(|c| c.path.file_name().unwrap())
    );
    let (mut cmd, _file) = command(fx, local, remote, mode);
    let out = cmd.args(["--send-delay", "25"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let rows = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2, "{out:?}");
    for (row, id) in rows.iter().zip([7, 42]) {
        assert_eq!(row["target"], format!("{}#{id}", remote.ip()));
        assert_eq!(row["packets_sent"], 2);
    }
    std::thread::sleep(Duration::from_millis(100));
    for (i, packets) in captures
        .map(crate::netns::Capture::stop)
        .into_iter()
        .enumerate()
    {
        assert_eq!(packets.len(), 2, "capture {i}");
        for (seq, frame) in packets.iter().enumerate() {
            assert_eq!((frame.source, frame.src_port), (local.ip(), local.port()));
            assert_eq!(
                (frame.destination, frame.dst_port),
                (remote.ip(), remote.port())
            );
            let wire = &frame.payload;
            assert_eq!(&wire[..4], &(seq as u32).to_be_bytes());
            assert_eq!(&wire[mode.ssid()..mode.ssid() + 2], &[0, 7]);
            let id = [42, 7][i % 2];
            assert_eq!(
                &wire[mode.base()..mode.base() + 8],
                &[0x80, 11, 0, 4, 0, id, 0, 0]
            );
            mode.assert_sealed(wire);
            if mode.keyed() {
                let pos = mode.base() + 8;
                assert_eq!(&wire[pos + 4..], &mode.tlv_digest(&wire[..pos]));
            }
        }
    }
}

fn remove_rule(fx: &NetnsFixture, local: SocketAddr, remote: SocketAddr) {
    let peer = endpoint(&fx.ns_refl, remote, local);
    let (mut cmd, _file) = command(fx, local, remote, Mode::Open);
    let child = cmd
        .args(["--send-delay", "1000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..2 {
        peer.recv(&mut [0; 256]).unwrap();
    }
    let status = Command::new("tc")
        .args([
            "-n",
            &fx.ns_send,
            "filter",
            "del",
            "dev",
            BOND,
            "egress",
            "protocol",
            "all",
            "pref",
            "1",
            "handle",
            "102",
            "fw",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "{out:?}");
    // Either member may report the invalidation to the join set first.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("traffic control changed")
            || stderr.contains("link monitor lost synchronization"),
        "{out:?}"
    );
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("missing fw egress redirect"),
        "{out:?}"
    );
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.recv(&mut [0; 256]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "requires Linux bonding, traffic control and STAMP_NETNS_TESTS=1"]
fn scenario_11_lag_sender_steering() {
    let scen = "11_lag_sender_steering";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    let fx = NetnsFixture::endpoints().unwrap();
    if let Err(e) = setup(&fx) {
        return emit_skip(scen, &e);
    }
    let port = fx.port();
    let local = (fx.send_v4, port + 1).into();
    let remote = (fx.refl_v4, port).into();
    exercise(&fx, local, remote, Mode::Open);
    exercise(
        &fx,
        (fx.send_v6, port + 1).into(),
        (fx.refl_v6, port).into(),
        Mode::Authenticated,
    );
    remove_rule(&fx, local, remote);
    emit_pass(
        scen,
        "shared socket, per-member IPv4/IPv6 capture, missing and removed rules",
    );
}
