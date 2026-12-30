//! Linux RFC 9534 tests with controlled UDP peers and live stamp-suite
//! endpoints. The fixture provisions the bond and traffic control rules.
use super::{emit_pass, emit_skip, ip, require_env, NetnsFixture, NsGuard};
use crate::wire_mode::Mode;
use serde_json::Value;
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    process::Command,
    time::Duration,
};

#[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
mod ber;
mod evidence;
mod inventory;
#[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
mod reflector;
mod sender;

const BOND: &str = "lag0";
const SENDER: [&str; 2] = ["tx0", "tx1"];
const REFLECTOR: [&str; 2] = ["rx0", "rx1"];
// Distinct values for transmit requests and local receive evidence.
// In particular, never infer ingress from a mark supplied by the peer.
const TX: [u32; 2] = [101, 102];
const RX: [u32; 2] = [201, 202];

fn link(ns: &str, dev: &str) -> Result<Value, String> {
    let output = Command::new("ip")
        .args(["-n", ns, "-j", "-d", "link", "show", "dev", dev])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "{ns}/{dev}: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let [link]: [Value; 1] = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    Ok(link)
}

// Restrict this experiment to the driver and mode actually exercised. In
// particular, redirecting a frame does not check LACP distributing state.
fn check_profile(bond: &Value, members: &[Value; 2]) -> Result<(), String> {
    let driver = &bond["linkinfo"]["info_kind"];
    let mode = &bond["linkinfo"]["info_data"]["mode"];
    let hash = &bond["linkinfo"]["info_data"]["xmit_hash_policy"];
    if driver != "bond" || mode != "balance-xor" || hash != "layer3+4" {
        return Err(format!(
            "unsupported driver {driver}, mode {mode} or hash {hash}, require bond balance-xor layer3+4"
        ));
    }
    for member in members {
        let kind = &member["linkinfo"]["info_kind"];
        if kind != "veth"
            || member["master"] != BOND
            || member["linkinfo"]["info_slave_kind"] != "bond"
        {
            return Err(format!(
                "unsupported lower driver or membership for {}: {kind}, require veth on {BOND}",
                member["ifname"]
            ));
        }
    }
    Ok(())
}

#[test]
fn rejects_unverified_bond_modes_and_drivers() {
    use serde_json::json;
    let profile = |driver: &str, mode: &str| {
        json!({"linkinfo": {
            "info_kind": driver, "info_data": {"mode": mode, "xmit_hash_policy": "layer3+4"}
        }})
    };
    let bond = profile("bond", "balance-xor");
    let mut members = SENDER.map(|name| {
        json!({
            "ifname": name, "master": BOND,
            "linkinfo": {"info_kind": "veth", "info_slave_kind": "bond"}
        })
    });
    check_profile(&bond, &members).unwrap();
    for other in [
        profile("team", "balance-xor"),
        profile("bond", "802.3ad"),
        profile("bond", "active-backup"),
        Value::Null,
    ] {
        assert!(check_profile(&other, &members).is_err());
    }
    members[1]["master"] = json!("another-bond");
    assert!(check_profile(&bond, &members).is_err());
    members[1]["master"] = json!(BOND);
    members[0]["linkinfo"]["info_kind"] = json!("dummy");
    assert!(check_profile(&bond, &members).is_err());
}

fn setup(fx: &NetnsFixture) -> Result<(), String> {
    for ns in [&fx.ns_send, &fx.ns_refl] {
        ip(&[
            "-n",
            ns,
            "link",
            "add",
            BOND,
            "type",
            "bond",
            "mode",
            "balance-xor",
            "xmit_hash_policy",
            "layer3+4",
        ])?;
    }
    for (a, b) in SENDER.into_iter().zip(REFLECTOR) {
        ip(&[
            "-n",
            &fx.ns_send,
            "link",
            "add",
            a,
            "type",
            "veth",
            "peer",
            "name",
            b,
            "netns",
            &fx.ns_refl,
        ])?;
        for (ns, dev) in [(&fx.ns_send, a), (&fx.ns_refl, b)] {
            ip(&["-n", ns, "link", "set", dev, "master", BOND])?;
            ip(&["-n", ns, "link", "set", dev, "up"])?;
        }
    }
    fx.addr_setup(&fx.ns_send, BOND, fx.send_v4, fx.send_v6)?;
    fx.addr_setup(&fx.ns_refl, BOND, fx.refl_v4, fx.refl_v6)?;
    for (ns, members) in [(&fx.ns_send, SENDER), (&fx.ns_refl, REFLECTOR)] {
        check_profile(
            &link(ns, BOND)?,
            &[link(ns, members[0])?, link(ns, members[1])?],
        )?;
        let tc = |args: &[&str]| {
            let output = Command::new("tc")
                .args(["-n", ns])
                .args(args)
                .output()
                .map_err(|e| format!("tc unavailable: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "tc {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            Ok(())
        };
        tc(&["qdisc", "add", "dev", BOND, "clsact"])?;
        for (i, dev) in members.into_iter().enumerate() {
            tc(&[
                "filter",
                "add",
                "dev",
                BOND,
                "egress",
                "protocol",
                "all",
                "pref",
                "1",
                "handle",
                &TX[i].to_string(),
                "fw",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                dev,
            ])?;
            tc(&["qdisc", "add", "dev", dev, "clsact"])?;
            tc(&[
                "filter",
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
                &RX[i].to_string(),
            ])?;
        }
    }
    Ok(())
}

fn endpoint(ns: &str, local: SocketAddr, peer: SocketAddr) -> UdpSocket {
    let _guard = NsGuard::enter(ns).unwrap();
    let socket = UdpSocket::bind(local).unwrap();
    socket.connect(peer).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let on = 1i32;
    // SAFETY: socket and the aligned int are live for the duration of the call.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVMARK,
            std::ptr::addr_of!(on).cast(),
            size_of_val(&on) as _,
        )
    };
    assert_eq!(
        rc,
        0,
        "SO_RCVMARK unavailable: {}",
        io::Error::last_os_error()
    );
    socket
}

fn send(socket: &UdpSocket, payload: &[u8], mark: u32) {
    if mark == 0 {
        assert_eq!(socket.send(payload).unwrap(), payload.len());
        return;
    }
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0usize; 8];
    // SAFETY: msghdr is zero-initializable. The connected socket needs no
    // address. The aligned buffer fits one u32 control message. sendmsg
    // reads the payload and control data synchronously.
    let sent = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        assert!(msg.msg_controllen <= size_of_val(&control) as _);
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SO_MARK;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(header).cast::<u32>().write_unaligned(mark);
        libc::sendmsg(socket.as_raw_fd(), &msg, 0)
    };
    assert_eq!(
        sent,
        payload.len() as isize,
        "SO_MARK {mark}: {}",
        io::Error::last_os_error()
    );
}

fn receive(socket: &UdpSocket, expected: &[u8]) -> usize {
    let mut buf = [0u8; 256];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0usize; 8];
    // SAFETY: msghdr accepts zero initialization. All writable buffers
    // remain live and have their actual sizes for recvmsg. Only SO_RCVMARK
    // is enabled, and we check the returned type and size before reading.
    let (len, mark) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let len = libc::recvmsg(socket.as_raw_fd(), &mut msg, 0);
        assert!(len >= 0, "recvmsg: {}", io::Error::last_os_error());
        assert_eq!(msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC), 0);
        let header = libc::CMSG_FIRSTHDR(&msg);
        assert!(!header.is_null(), "missing ingress mark");
        assert_eq!((*header).cmsg_level, libc::SOL_SOCKET);
        assert_eq!((*header).cmsg_type, libc::SO_MARK);
        assert_eq!(
            u32::try_from((*header).cmsg_len).unwrap(),
            libc::CMSG_LEN(4)
        );
        (
            len as usize,
            libc::CMSG_DATA(header).cast::<u32>().read_unaligned(),
        )
    };
    assert_eq!(&buf[..len], expected);
    RX.iter()
        .position(|&id| id == mark)
        .unwrap_or_else(|| panic!("unknown ingress mark {mark}"))
}

fn exercise(fx: &NetnsFixture, sender: SocketAddr, reflector: SocketAddr) {
    let a = endpoint(&fx.ns_send, sender, reflector);
    let b = endpoint(&fx.ns_refl, reflector, sender);
    let captures = [
        fx.capture_on(&fx.ns_send, SENDER[0]).unwrap(),
        fx.capture_on(&fx.ns_send, SENDER[1]).unwrap(),
        fx.capture_on(&fx.ns_refl, REFLECTOR[0]).unwrap(),
        fx.capture_on(&fx.ns_refl, REFLECTOR[1]).unwrap(),
    ];
    eprintln!(
        "[netns] bond {sender} <-> {reflector} tx0 tx1 rx0 rx1 {:?}",
        captures.each_ref().map(|c| c.path.file_name().unwrap())
    );

    // The unmarked flow must stay on the same hashed link before and after
    // steering. Cross the return links too, so no peer can infer ingress
    // from its previous send. Each pair repeats identical bytes on both links.
    let mut expected = [Vec::new(), Vec::new()];
    let mut baseline = None;
    for (seq, selection) in [
        (0, None),
        (1, Some((0, 0))),
        (1, Some((1, 1))),
        (2, None),
        (3, Some((1, 0))),
        (3, Some((0, 1))),
        (4, None),
    ] {
        let (out, back) = selection.map_or((0, 0), |(a, b)| (TX[a], TX[b]));
        let mut request = Mode::Open.request(seq);
        request.extend([0x80, 11, 0, 4, 0, 7, 0, 0]);
        let mut reply = Mode::Open.request(seq);
        reply[24..38].copy_from_slice(&request[..14]);
        reply[40] = 64;
        reply.extend([0, 11, 0, 4, 0, 7, 0, 9]);
        send(&a, &request, out);
        let forward = receive(&b, &request);
        send(&b, &reply, back);
        let reverse = receive(&a, &reply);
        let observed = (forward, reverse);
        let wanted = selection.unwrap_or_else(|| *baseline.get_or_insert(observed));
        assert_eq!(observed, wanted, "sequence {seq}, marks {out}/{back}");
        expected[forward].push((sender, reflector, request));
        expected[reverse].push((reflector, sender, reply));
    }
    eprintln!(
        "[netns] bond unmarked links (forward, reverse) = {:?}",
        baseline.unwrap()
    );
    std::thread::sleep(Duration::from_millis(100));
    for (i, packets) in captures.map(super::Capture::stop).into_iter().enumerate() {
        let want = &expected[i % 2];
        assert_eq!(packets.len(), want.len(), "capture {i}");
        for (frame, (src, dst, data)) in packets.iter().zip(want) {
            assert_eq!((frame.source, frame.src_port), (src.ip(), src.port()));
            assert_eq!((frame.destination, frame.dst_port), (dst.ip(), dst.port()));
            assert_eq!(&frame.payload, data, "capture {i}");
        }
    }
}

#[test]
#[ignore = "requires Linux bonding, traffic control and STAMP_NETNS_TESTS=1"]
fn scenario_9_bond_member_control() {
    let scen = "9_bond_member_control";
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
    );
    exercise(
        &fx,
        (fx.send_v6, port + 1).into(),
        (fx.refl_v6, port).into(),
    );
    emit_pass(
        scen,
        "balance-xor/veth, both directions, identical IPv4 and IPv6 tuples",
    );
}
