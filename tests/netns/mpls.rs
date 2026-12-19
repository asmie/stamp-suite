//! RFC 9503 §4.1.3.1. The endpoint fixture provides the ordinary IP link.
//! A second fixture's two namespaces pop one label each on a separate path.
use super::{emit_pass, emit_skip, ip, require_env, NetnsFixture, NsGuard, BIN};
use crate::{replies, requests, wire_mode::Mode};
use std::net::{IpAddr, UdpSocket};
use std::time::Duration;

fn connect(fx: &NetnsFixture, endpoint: &str, router: &str, subnet: u8) {
    ip(&[
        "-n", endpoint, "link", "add", "edge", "type", "veth", "peer", "name", "access", "netns",
        router,
    ])
    .unwrap();
    for (ns, dev, host) in [(endpoint, "edge", 2), (router, "access", 1)] {
        fx.addr_setup(
            ns,
            dev,
            [172, 16, subnet, host].into(),
            format!("fd15:{subnet}::{host}").parse().unwrap(),
        )
        .unwrap();
    }
}

fn setup(fx: &NetnsFixture, hops: &NetnsFixture) {
    connect(fx, &fx.ns_refl, &hops.ns_refl, 1);
    connect(fx, &fx.ns_send, &hops.ns_send, 2);
    for (ns, dev) in [
        (&hops.ns_refl, "access"),
        (&hops.ns_send, hops.veth_send.as_str()),
    ] {
        ip(&[
            "netns",
            "exec",
            ns,
            "sysctl",
            "-qw",
            "net.mpls.platform_labels=512",
            &format!("net.mpls.conf.{dev}.input=1"),
        ])
        .unwrap();
    }
    ip(&[
        "netns",
        "exec",
        &fx.ns_send,
        "sysctl",
        "-qw",
        "net.ipv4.conf.all.rp_filter=0",
        "net.ipv4.conf.edge.rp_filter=0",
    ])
    .unwrap();
    ip(&[
        "-n",
        &hops.ns_refl,
        "-f",
        "mpls",
        "route",
        "add",
        "100",
        "via",
        "inet",
        &hops.send_v4.to_string(),
        "dev",
        &hops.veth_refl,
    ])
    .unwrap();
    for (label, family, via) in [("200", "inet", "172.16.2.2"), ("201", "inet6", "fd15:2::2")] {
        ip(&[
            "-n",
            &hops.ns_send,
            "-f",
            "mpls",
            "route",
            "add",
            label,
            "via",
            family,
            via,
            "dev",
            "access",
        ])
        .unwrap();
    }
}

fn marked_route(fx: &NetnsFixture, ip6: bool, dest: IpAddr, labels: &str) {
    let via = if ip6 { "fd15:1::1" } else { "172.16.1.1" };
    ip(&[
        "-n",
        &fx.ns_refl,
        "route",
        "replace",
        &dest.to_string(),
        "encap",
        "mpls",
        labels,
        "ttl",
        "255",
        "via",
        via,
        "dev",
        "edge",
        "table",
        "101",
    ])
    .unwrap();
}

fn run(fx: &NetnsFixture, hops: &NetnsFixture, ipv6: bool, mode: Mode, bin: &str) {
    let (sender, reflector, alt, last): (IpAddr, IpAddr, IpAddr, u32) = if ipv6 {
        (
            fx.send_v6.into(),
            fx.refl_v6.into(),
            "fd15:2::2".parse().unwrap(),
            201,
        )
    } else {
        (
            fx.send_v4.into(),
            fx.refl_v4.into(),
            "172.16.2.2".parse().unwrap(),
            200,
        )
    };
    let stack = format!("100/{last}");
    for target in [sender, alt] {
        marked_route(fx, ipv6, target, &stack);
    }
    let sender_rule = format!("{sender}=77:{stack}");
    let alt_rule = format!("{alt}=77:{stack}");
    let mut args = mode.key_args().to_vec();
    args.extend([
        "--sr-mpls-route",
        &sender_rule,
        "--sr-mpls-route",
        &alt_rule,
        "--return-path-allow-alternate",
        "--reflected-control-max-count",
        "1",
        "--reflected-control-max-size",
        "2048",
    ]);
    let _reflector = fx.spawn_reflector(reflector, &args, bin).unwrap();
    let port = fx.port();
    let (peer, alternate) = {
        let _guard = NsGuard::enter(&fx.ns_send).unwrap();
        let bind = |addr| {
            let socket = UdpSocket::bind((addr, port + 1)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
        };
        (bind(sender), bind(alt))
    };
    let captures = [
        fx.start_capture().unwrap(),
        fx.capture_on(&fx.ns_refl, "edge").unwrap(),
        hops.start_capture().unwrap(),
        fx.capture_on(&fx.ns_send, "edge").unwrap(),
    ];
    eprintln!(
        "[netns] MPLS {mode:?} bin={bin} sender={sender} captures={:?}",
        captures.each_ref().map(|c| c.path.file_name().unwrap())
    );

    // Sequence 2 must bypass the marked path even on the same socket.
    // 4–6 request unprovisioned, malformed and stale routes respectively.
    let mut probes = Vec::new();
    let mut received = Vec::new();
    for seq in 1..=10 {
        if seq == 10 {
            // The main table still has an ordinary IP route. It cannot
            // satisfy the request after the marked route is withdrawn.
            ip(&[
                "-n",
                &fx.ns_refl,
                "route",
                "del",
                &sender.to_string(),
                "table",
                "101",
            ])
            .unwrap();
        }
        if seq == 6 {
            marked_route(fx, ipv6, sender, "200/100");
        }
        if seq == 7 {
            marked_route(fx, ipv6, sender, &stack);
            ip(&["-n", &fx.ns_refl, "link", "set", "edge", "mtu", "1280"]).unwrap();
        }
        let mut bytes = mode.request(seq);
        if seq != 2 {
            let mut child = vec![0x80, 3, 0, 8, 0, 6, 0x40, 0xff];
            child.extend(((last << 12) | 0x1ff).to_be_bytes());
            if seq == 4 {
                child[6] = 0x50;
            }
            if seq == 5 {
                child[3] = 7;
                child.pop();
            }
            if seq == 3 {
                child.extend([0x80, 2, 0, if ipv6 { 16 } else { 4 }]);
                match alt {
                    IpAddr::V4(v) => child.extend(v.octets()),
                    IpAddr::V6(v) => child.extend(v.octets()),
                }
            }
            bytes.extend([0x80, 10, 0, child.len() as u8]);
            bytes.extend(child);
            if seq == 7 {
                bytes.extend([0x80, 12, 0, 12, 0x05, 0xdc, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
            }
            if seq == 8 {
                // A mandatory opaque TLV cannot be trimmed to the marked MTU.
                bytes.extend([0x80, 252, 0x04, 0xe2]);
                bytes.resize(bytes.len() + 1250, 0);
            }
            mode.append_hmac_tlv(&mut bytes);
        }
        mode.seal(&mut bytes);
        peer.send_to(&bytes, (reflector, port)).unwrap();
        probes.push(bytes);
        if seq == 8 {
            // Sequence 9 is the delivery barrier. Check all four captures
            // below for the absence of a reply on either path.
            received.push(Vec::new());
            continue;
        }
        let socket = if seq == 3 { &alternate } else { &peer };
        let mut buf = [0; 2048];
        let len = socket
            .recv(&mut buf)
            .unwrap_or_else(|e| panic!("seq {seq}: {e}"));
        received.push(buf[..len].to_vec());
    }
    ip(&["-n", &fx.ns_refl, "link", "set", "edge", "mtu", "1500"]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let [direct, first, middle, final_hop] = captures.map(super::Capture::stop);
    let incoming = requests(&direct, port);
    assert_eq!(incoming.len(), 10);
    for (request, probe) in incoming.iter().zip(&probes) {
        assert_eq!(&request.payload, probe);
    }
    let forwarded = &[1, 3, 7, 9][..];
    for (frames, sequences, labels) in [
        (&direct, &[2, 4, 5, 6, 10][..], vec![]),
        (&first, forwarded, vec![0x640ff, (last << 12) | 0x1ff]),
        (&middle, forwarded, vec![(last << 12) | 0x1ff]),
        (&final_hop, forwarded, vec![]),
    ] {
        let packets = replies(frames, port);
        assert_eq!(
            packets.len(),
            sequences.len(),
            "expected labels {labels:x?}"
        );
        for (frame, &seq) in packets.into_iter().zip(sequences) {
            assert_eq!(frame.labels, labels, "sequence {seq}");
            assert_eq!(frame.source, reflector);
            assert_eq!(frame.destination, if seq == 3 { alt } else { sender });
            assert_eq!(frame.dst_port, port + 1);
            let bytes = &frame.payload;
            assert_eq!(bytes, &received[seq - 1]);
            assert_eq!(&bytes[mode.sender_sequence()..][..4], &probes[seq - 1][..4]);
            mode.assert_sealed(bytes);
            if seq == 2 {
                assert_eq!(bytes.len(), mode.base());
                continue;
            }
            let pos = mode.base();
            let flags = match seq {
                4 | 6 | 10 => 0x80,
                5 => 0xc0,
                _ => 0,
            };
            assert_eq!(&bytes[pos..pos + 2], &[flags, 10], "sequence {seq}");
            assert_eq!(bytes[pos + 4], if seq == 5 { 0x40 } else { 0 });
            if seq == 7 {
                assert_eq!(bytes[pos + 16], 0x10);
                assert_eq!(bytes.len() + 8 + if ipv6 { 48 } else { 28 }, 1280);
            }
            mode.assert_hmac_tlv(bytes);
        }
    }
}

#[test]
#[ignore = "requires Linux MPLS routing and STAMP_NETNS_TESTS=1"]
fn scenario_3d_mpls_return_path() {
    let scen = "3d_mpls_return_path";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    if !std::path::Path::new("/proc/sys/net/mpls/platform_labels").exists() {
        return emit_skip(scen, "load mpls_router and mpls_iptunnel first");
    }
    let fx = NetnsFixture::new().unwrap();
    let hops = NetnsFixture::new().unwrap();
    setup(&fx, &hops);
    let pnet = std::env::var(super::PNET_BIN_ENV)
        .ok()
        .filter(|s| !s.is_empty());
    for ipv6 in [false, true] {
        ip(&[
            "-n",
            &fx.ns_refl,
            if ipv6 { "-6" } else { "-4" },
            "rule",
            "add",
            "fwmark",
            "77",
            "table",
            "101",
        ])
        .unwrap();
        for bin in std::iter::once(BIN).chain(pnet.as_deref()) {
            for mode in [Mode::Open, Mode::Authenticated] {
                run(&fx, &hops, ipv6, mode, bin);
            }
        }
    }
    emit_pass(
        scen,
        "IPv4/IPv6 label imposition, two pops, delivery, MTU and U fallback",
    );
}
