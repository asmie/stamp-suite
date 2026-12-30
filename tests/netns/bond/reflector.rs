//! Exercise both binaries and independently inject requests on each link.
use super::*;
use crate::netns::BIN;
use std::path::Path;

pub(super) fn start(
    fx: &NetnsFixture,
    local: SocketAddr,
    remote: SocketAddr,
    mode: Mode,
) -> crate::netns::Reflector {
    let path = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        path.path(),
        format!(
            r#"
bond = "lag0"
[[session]]
key = "7,{local},{remote}"
members = [{{id = 501, interface = "rx0"}}, {{id = 502, interface = "rx1"}}]
[[session]]
key = "8,{local},{remote}"
members = [{{id = 803, interface = "rx1"}}]
"#
        ),
    )
    .unwrap();
    let mut args = vec![
        "--lag-members",
        path.path().to_str().unwrap(),
        "--drop-replayed",
        "--stateful-reflector",
        "--return-path-allow-alternate",
        "--reflected-control-max-count",
        "3",
    ];
    args.extend(mode.key_args());
    let reflector = fx.spawn_reflector(remote.ip(), &args, BIN).unwrap();
    // The listener binds before it reads the file. Keep the file alive until
    // we see a successful response on the same socket.
    let peer = endpoint(&fx.ns_send, local, remote);
    let warmup = request(mode, 8, 1, 0, &[]);
    peer.set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    // An early datagram may arrive before ancillary reception is enabled.
    // Reuse the same sequence so replay suppression prevents duplicate replies.
    for _ in 0..20 {
        send(&peer, &warmup, TX[1]);
        if peer.peek(&mut [0; 1]).is_ok() {
            break;
        }
    }
    expect(&peer, mode, 1, 803);
    reflector
}

fn request(mode: Mode, ssid: u16, seq: u32, member: u16, tail: &[u8]) -> Vec<u8> {
    probe(mode, ssid, seq, 91, member, tail)
}

fn probe(mode: Mode, ssid: u16, seq: u32, sender: u16, member: u16, tail: &[u8]) -> Vec<u8> {
    let mut wire = mode.request(seq);
    // A distinct test timestamp lets the offline checker match each echo.
    wire[mode.timestamp()..mode.timestamp() + 4].copy_from_slice(&seq.to_be_bytes());
    wire[mode.ssid()..mode.ssid() + 2].copy_from_slice(&ssid.to_be_bytes());
    wire.extend([0x80, 11, 0, 4]);
    wire.extend(sender.to_be_bytes());
    wire.extend(member.to_be_bytes());
    wire.extend(tail);
    mode.append_hmac_tlv(&mut wire);
    mode.seal(&mut wire);
    wire
}

fn expect(socket: &UdpSocket, mode: Mode, seq: u32, id: u16) {
    expect_ids(socket, mode, seq, 91, id);
}

fn expect_ids(socket: &UdpSocket, mode: Mode, seq: u32, sender: u16, id: u16) {
    let mut buf = [0; 1024];
    let len = socket
        .recv(&mut buf)
        .unwrap_or_else(|e| panic!("waiting for {mode:?} reply {seq} id {id}: {e}"));
    let wire = &buf[..len];
    mode.assert_sealed(wire);
    mode.assert_hmac_tlv(wire);
    assert_eq!(
        &wire[mode.sender_sequence()..mode.sender_sequence() + 4],
        &seq.to_be_bytes()
    );
    assert_eq!(&wire[mode.base()..mode.base() + 4], &[0, 11, 0, 4]);
    assert_eq!(
        &wire[mode.base() + 4..mode.base() + 6],
        &sender.to_be_bytes()
    );
    assert_eq!(&wire[mode.base() + 6..mode.base() + 8], &id.to_be_bytes());
}

// Keep the clean run separate from deliberately crossed and damaged requests.
// The offline checker uses the same files on real NICs.
fn capture_baseline(
    fx: &NetnsFixture,
    local: SocketAddr,
    remote: SocketAddr,
    mode: Mode,
    dir: Option<&Path>,
) {
    let trace = evidence::Trace::start(fx, dir.map(Path::to_owned));
    let (mut cmd, _file) = sender::command(fx, local, remote, mode);
    let out = cmd
        .args(["--count", "2", "--send-delay", "500", "--timeout", "1"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let rows = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["packets_received"], 2, "{row}");
    }
    for (i, frames) in trace.finish(Some(&out.stdout)).into_iter().enumerate() {
        assert_eq!(frames.len(), 4, "member {i}");
        for (pos, frame) in frames.iter().enumerate() {
            let reply = pos % 2 == 1;
            let (src, dst) = if reply {
                (remote, local)
            } else {
                (local, remote)
            };
            assert_eq!((frame.source, frame.src_port), (src.ip(), src.port()));
            assert_eq!((frame.destination, frame.dst_port), (dst.ip(), dst.port()));
            let wire = &frame.payload;
            mode.assert_sealed(wire);
            if reply {
                mode.assert_hmac_tlv(wire);
            }
            let ids = &wire[mode.base()..mode.base() + 8];
            assert_eq!(
                &ids[..6],
                &[if reply { 0 } else { 0x80 }, 11, 0, 4, 0, [42, 7][i]]
            );
            let expected = if pos == 0 { 0 } else { 501 + i as u16 };
            assert_eq!(&ids[6..], &expected.to_be_bytes());
        }
    }
}

fn burst(mode: Mode) -> Vec<u8> {
    // Exactly the request length, so no additional padding TLV is needed.
    let length = mode.base() + 8 + 16 + if mode.keyed() { 20 } else { 0 };
    let mut control = vec![0x80, 12, 0, 12];
    control.extend((length as u16).to_be_bytes());
    control.extend(2u16.to_be_bytes());
    control.extend(400_000_000u32.to_be_bytes());
    control.extend([0; 4]);
    control
}

fn expect_silence(peer: &UdpSocket, duration: Duration) {
    peer.set_read_timeout(Some(duration)).unwrap();
    assert_eq!(
        peer.recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
}

fn outage(fx: &NetnsFixture, peer: &UdpSocket, mode: Mode, dir: Option<&Path>, failed: usize) {
    let trace = evidence::Trace::start(fx, dir.map(|d| d.join(format!("outage-{failed}"))));
    let other = 1 - failed;
    let base = 10 * (failed as u32 + 1);
    let ids = [(42, 501), (7, 502)];
    let probe_on = |i: usize, offset, tail: &[u8]| {
        let (sender, member) = ids[i];
        probe(mode, 7, base + offset, sender, member, tail)
    };
    let expect_on = |i: usize, offset| {
        let (sender, member) = ids[i];
        expect_ids(peer, mode, base + offset, sender, member);
    };
    // Only the correctly routed copy may consume the sequence number.
    let crossed = probe_on(failed, 0, &[]);
    send(peer, &crossed, TX[other]);
    expect_silence(peer, Duration::from_millis(50));
    send(peer, &crossed, TX[failed]);
    expect_on(failed, 0);

    // Check normal burst delivery first. Cut carrier between the next two
    // copies and bracket the missed deadline with successful survivor probes.
    let control = burst(mode);
    send(peer, &probe_on(failed, 1, &control), TX[failed]);
    expect_on(failed, 1);
    expect_on(failed, 1);
    send(peer, &probe_on(failed, 2, &control), TX[failed]);
    expect_on(failed, 2);
    let set_link = |state| {
        ip(&["-n", &fx.ns_send, "link", "set", SENDER[failed], state]).unwrap();
    };
    set_link("down");
    trace.snapshot("down");
    send(peer, &probe_on(other, 3, &[]), TX[other]);
    expect_on(other, 3);
    expect_silence(peer, Duration::from_millis(650));
    send(peer, &probe_on(other, 4, &[]), TX[other]);
    expect_on(other, 4);
    trace.snapshot("held");
    set_link("up");
    send(peer, &probe_on(failed, 5, &[]), TX[failed]);
    expect_on(failed, 5);
    let frames = trace.finish(None);
    assert_eq!(frames[failed].len(), 9);
    assert_eq!(frames[other].len(), 5);
}

fn exercise(fx: &NetnsFixture, local: SocketAddr, remote: SocketAddr, mode: Mode) {
    let mut reflector = start(fx, local, remote, mode);
    let dir = evidence::directory("lag", local, remote, mode);
    capture_baseline(fx, local, remote, mode, dir.as_deref());
    let peer = endpoint(&fx.ns_send, local, remote);
    // Unknown SSID, unprovisioned member, duplicate ID and wrong nonzero
    // reflector ID. Reusing the sequence on the correct member also checks
    // these requests did not advance replay state.
    send(&peer, &request(mode, 9, 2, 0, &[]), TX[0]);
    send(&peer, &request(mode, 8, 2, 0, &[]), TX[0]);
    send(
        &peer,
        &request(mode, 7, 3, 0, &[0x80, 11, 0, 4, 0, 91, 0, 0]),
        TX[0],
    );
    send(&peer, &request(mode, 7, 3, 501, &[]), TX[1]);
    if mode.keyed() {
        let mut bad = request(mode, 7, 3, 501, &[]);
        *bad.last_mut().unwrap() ^= 1;
        send(&peer, &bad, TX[0]);
    }
    let same_link = [0x80, 10, 0, 8, 0x80, 1, 0, 4, 0, 0, 0, 1];
    send(&peer, &request(mode, 7, 3, 501, &same_link), TX[0]);
    expect(&peer, mode, 3, 501);
    send(&peer, &request(mode, 8, 2, 803, &[]), TX[1]);
    expect(&peer, mode, 2, 803);
    // A permitted Return Address, even one equal to the original source,
    // cannot supersede the verified member. No Reply stays suppressed.
    let address = match local.ip() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let mut alternate = vec![
        0x80,
        10,
        0,
        4 + address.len() as u8,
        0x80,
        2,
        0,
        address.len() as u8,
    ];
    alternate.extend(address);
    send(&peer, &request(mode, 7, 4, 501, &alternate), TX[0]);
    send(
        &peer,
        &request(
            mode,
            7,
            5,
            501,
            &[0x80, 10, 0, 8, 0x80, 1, 0, 4, 0, 0, 0, 0],
        ),
        TX[0],
    );
    send(&peer, &request(mode, 7, 6, 501, &[]), TX[0]);
    expect(&peer, mode, 6, 501);

    for failed in [0, 1] {
        outage(fx, &peer, mode, dir.as_deref(), failed);
    }

    if mode.authenticated() {
        // Only a queued send remains. Removing its redirect must invalidate
        // the listener without sending a second copy through ordinary hashing.
        send(&peer, &request(mode, 7, 10, 501, &burst(mode)), TX[0]);
        expect(&peer, mode, 10, 501);
        let status = Command::new("tc")
            .args([
                "-n",
                &fx.ns_refl,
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
                "101",
                "fw",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = reflector.child.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "reflector retained stale redirect"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
#[ignore = "requires Linux bonding, traffic control and STAMP_NETNS_TESTS=1"]
fn scenario_13_lag_reflector() {
    let scen = "13_lag_reflector";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    let fx = NetnsFixture::endpoints().unwrap();
    if let Err(e) = setup(&fx) {
        return emit_skip(scen, &e);
    }
    let port = fx.port();
    exercise(
        &fx,
        (fx.send_v4, port + 1).into(),
        (fx.refl_v4, port).into(),
        Mode::Open,
    );
    exercise(
        &fx,
        (fx.send_v6, port + 1).into(),
        (fx.refl_v6, port).into(),
        Mode::Authenticated,
    );
    emit_pass(
        scen,
        "bidirectional member captures, identity, replay and return-path conflicts",
    );
}
