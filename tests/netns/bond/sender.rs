//! Exercise the real sender in the two-member fixture. Check the wire
//! independently of the sender's counters and kernel rule discovery.
use super::*;
use crate::netns::BIN;
use std::process::Stdio;

pub(super) fn command(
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
    let out = cmd
        .args(["--count", "2", "--timeout", "0", "--send-delay", "25"])
        .output()
        .unwrap();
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
        .args(["--count", "2", "--timeout", "0", "--send-delay", "1000"])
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

// Build the reply independently. Both members share the same sequence and
// SSID. Only the sender ID and actual ingress can identify a valid return.
fn reply(mode: Mode, probe: &[u8], peer_id: u16) -> Vec<u8> {
    let mut data = vec![0; mode.base()];
    data[..4].copy_from_slice(&probe[..4]);
    let time = mode.timestamp();
    let received = if mode.authenticated() { 32 } else { 16 };
    data[time..time + 10].copy_from_slice(&probe[time..time + 10]);
    data[received..received + 8].copy_from_slice(&probe[time..time + 8]);
    data[mode.sender_ttl()] = 255;
    data[mode.ssid()..mode.ssid() + 2].copy_from_slice(&[0, 7]);
    data[mode.sender_sequence()..mode.sender_sequence() + 4].copy_from_slice(&probe[..4]);
    data[mode.sender_timestamp()..mode.sender_timestamp() + 10]
        .copy_from_slice(&probe[mode.timestamp()..mode.timestamp() + 10]);
    data.extend_from_slice(&[0, 11, 0, 4]);
    data.extend_from_slice(&probe[mode.base() + 4..mode.base() + 6]);
    data.extend_from_slice(&peer_id.to_be_bytes());
    if mode.keyed() {
        let digest = mode.tlv_digest(&data);
        data.extend_from_slice(&[0, 8, 0, 16]);
        data.extend_from_slice(&digest);
    }
    mode.seal(&mut data);
    data
}

fn check_replies(fx: &NetnsFixture, local: SocketAddr, remote: SocketAddr, mode: Mode) {
    let peer = endpoint(&fx.ns_refl, remote, local);
    let trace = evidence::Trace::start(fx, evidence::directory("crossed", local, remote, mode));
    let (mut cmd, _file) = command(fx, local, remote, mode);
    let child = cmd
        .args(["--count", "2", "--timeout", "1", "--send-delay", "500"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut next = [0u32; 2];
    for _ in 0..4 {
        let mut buf = [0; 256];
        let len = peer.recv(&mut buf).unwrap();
        let probe = &buf[..len];
        mode.assert_sealed(probe);
        let ids = &probe[mode.base() + 4..mode.base() + 8];
        let i = match &ids[..2] {
            [0, 42] => 0,
            [0, 7] => 1,
            other => panic!("unexpected sender ID {other:?}"),
        };
        let learned: u16 = [501, 502][i];
        assert_eq!(&probe[..4], &next[i].to_be_bytes());
        if next[i] == 0 {
            assert_eq!(&ids[2..], &[0, 0]);
            // A correctly signed response on the opposite link must leave
            // this probe pending and the peer ID unknown.
            send(&peer, &reply(mode, probe, [502, 501][i]), TX[1 - i]);
            std::thread::sleep(Duration::from_millis(25));
            send(&peer, &reply(mode, probe, learned), TX[i]);
        } else {
            assert_eq!(&ids[2..], &learned.to_be_bytes());
            // Even the correct learned ID cannot override a wrong link.
            send(&peer, &reply(mode, probe, learned), TX[1 - i]);
        }
        next[i] += 1;
    }
    assert_eq!(next, [2, 2]);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    for frames in trace.finish(Some(&out.stdout)) {
        // Two probes, one valid reply and two crossed replies from the peer.
        assert_eq!(frames.len(), 5);
    }
    let rows = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2, "{out:?}");
    for row in rows {
        assert_eq!(row["packets_received"], 1, "{row}");
        assert_eq!(row["packets_lost"], 1, "{row}");
    }
}

fn check_ingress_rule_changes(fx: &NetnsFixture, local: SocketAddr, remote: SocketAddr) {
    let peer = endpoint(&fx.ns_refl, remote, local);
    let (mut cmd, _file) = command(fx, local, remote, Mode::Open);
    let child = cmd
        .args(["--count", "1", "--timeout", "3"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut probe = [0; 256];
    for _ in 0..2 {
        peer.recv(&mut probe).unwrap();
    }
    // Both final sends completed. Only the receive side can detect this
    // change before a valid-looking reply on the other member is accepted.
    let i = if probe[49] == 42 { 0 } else { 1 };
    let dev = SENDER[1 - i];
    let tc = |args: &[&str]| {
        let out = Command::new("tc")
            .args(["-n", &fx.ns_send, "filter"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    tc(&["del", "dev", dev, "ingress"]);
    send(&peer, &reply(Mode::Open, &probe, 501), TX[i]);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("traffic control changed"),
        "{out:?}"
    );

    let refused = |cmd: &mut Command, reason: &str| {
        let out = cmd.output().unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
    };
    refused(&mut cmd, "missing matchall ingress mark");
    // Omit the other interface entirely. It can still deliver a reply
    // to the bond and must never be allowed to reuse a selected mark.
    let (mut subset, file) = command(fx, local, remote, Mode::Open);
    std::fs::write(
        file.path(),
        format!(
        "bond='lag0'\n[[session]]\nkey='7,{local},{remote}'\nmembers=[{{id=11,interface='{}'}}]",
        SENDER[i]
    ),
    )
    .unwrap();
    subset.args(["--count", "1", "--timeout", "0"]);
    for mark in [RX[i], TX[i]] {
        tc(&[
            "add",
            "dev",
            dev,
            "ingress",
            "protocol",
            "all",
            "pref",
            "1",
            "matchall",
            "skip_hw",
            "action",
            "skbedit",
            "mark",
            &mark.to_string(),
        ]);
        refused(&mut cmd, "conflicting ingress mark");
        refused(&mut subset, "conflicting ingress mark");
        tc(&["del", "dev", dev, "ingress"]);
    }
    tc(&[
        "add",
        "dev",
        dev,
        "ingress",
        "protocol",
        "all",
        "pref",
        "1",
        "matchall",
        "skip_hw",
        "action",
        "skbedit",
        "mark",
        &RX[1 - i].to_string(),
    ]);
    let out = subset.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    tc(&[
        "add",
        "dev",
        BOND,
        "ingress",
        "protocol",
        "all",
        "pref",
        "1",
        "matchall",
        "skip_hw",
        "action",
        "skbedit",
        "mark",
        &RX[i].to_string(),
    ]);
    refused(&mut subset, "expected empty bond ingress chain");
}

#[test]
#[ignore = "requires Linux bonding, traffic control and STAMP_NETNS_TESTS=1"]
fn scenario_12_lag_sender_ingress() {
    let scen = "12_lag_sender_ingress";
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
    check_replies(&fx, local, remote, Mode::Open);
    check_replies(
        &fx,
        (fx.send_v6, port + 1).into(),
        (fx.refl_v6, port).into(),
        Mode::Authenticated,
    );
    check_ingress_rule_changes(&fx, local, remote);
    emit_pass(
        scen,
        "wrong-member replies before and after learning, ingress rule changes and mark conflicts",
    );
}
