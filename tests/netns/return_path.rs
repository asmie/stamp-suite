//! RFC 9503 §§3–4. Requests always arrive on the direct link. More-specific
//! host routes send ordinary replies through the router, so Same Link must
//! override a real routing decision to pass.
use super::{emit_pass, emit_skip, ip, require_env, CapturedPacket, NetnsFixture, NsGuard, BIN};
use crate::{replies, requests, wire_mode::Mode};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

const EGRESS: &str = "to-router";
const DELIVERY: &str = "from-router";

struct Route {
    sender: IpAddr,
    reflector: IpAddr,
    egress: IpAddr,
    gateway: IpAddr,
    alternate: IpAddr,
}

impl Route {
    fn alternate_route(&self, fx: &NetnsFixture, op: &str) -> Result<(), String> {
        ip(&[
            "-n",
            &fx.ns_refl,
            "route",
            op,
            &self.alternate.to_string(),
            "via",
            &self.gateway.to_string(),
        ])
    }
}

fn topology(fx: &NetnsFixture, srv6: bool) -> Result<[Route; 2], String> {
    let router = &fx.ns_transit;
    ip(&["netns", "add", router])?;
    // The extra links and addresses exist only inside fixture namespaces.
    for (ns, dev, peer, subnet, prefix) in [
        (&fx.ns_refl, EGRESS, "from-reflector", 2, "fd02"),
        (&fx.ns_send, DELIVERY, "to-sender", 3, "fd03"),
    ] {
        ip(&[
            "-n", ns, "link", "add", dev, "type", "veth", "peer", "name", peer, "netns", router,
        ])?;
        for (ns, dev, host) in [(ns, dev, 2), (router, peer, 1)] {
            fx.addr_setup(
                ns,
                dev,
                Ipv4Addr::new(192, 0, subnet, host),
                format!("{prefix}::{host}").parse().unwrap(),
            )?;
        }
    }
    for (ns, dev) in [
        (&fx.ns_refl, fx.veth_refl.as_str()),
        (&fx.ns_send, DELIVERY),
    ] {
        // The request and ordinary reply deliberately take different links.
        ip(&[
            "netns",
            "exec",
            ns,
            "sysctl",
            "-qw",
            "net.ipv4.conf.all.rp_filter=0",
            &format!("net.ipv4.conf.{dev}.rp_filter=0"),
        ])?;
    }
    ip(&[
        "netns",
        "exec",
        router,
        "sysctl",
        "-qw",
        "net.ipv4.ip_forward=1",
        "net.ipv6.conf.all.forwarding=1",
    ])?;
    if srv6 {
        // Global IPv6 destinations can follow the more-specific route
        // despite IPV6_PKTINFO. Give only a pinned send a direct route.
        ip(&[
            "-n",
            &fx.ns_refl,
            "-6",
            "rule",
            "add",
            "pref",
            "100",
            "oif",
            &fx.veth_refl,
            "lookup",
            "101",
        ])?;
        ip(&[
            "-n",
            &fx.ns_refl,
            "-6",
            "route",
            "add",
            &fx.send_v6.to_string(),
            "dev",
            &fx.veth_refl,
            "table",
            "101",
        ])?;
        for (ns, dev) in [(router, "from-reflector"), (&fx.ns_send, DELIVERY)] {
            ip(&[
                "netns",
                "exec",
                ns,
                "sysctl",
                "-qw",
                "net.ipv6.conf.all.seg6_enabled=1",
                &format!("net.ipv6.conf.{dev}.seg6_enabled=1"),
            ])?;
        }
    }
    let routes = [
        Route {
            sender: fx.send_v4.into(),
            reflector: fx.refl_v4.into(),
            egress: "192.0.2.2".parse().unwrap(),
            gateway: "192.0.2.1".parse().unwrap(),
            alternate: "192.0.3.2".parse().unwrap(),
        },
        Route {
            sender: fx.send_v6.into(),
            reflector: fx.refl_v6.into(),
            egress: "fd02::2".parse().unwrap(),
            gateway: "fd02::1".parse().unwrap(),
            alternate: "fd03::2".parse().unwrap(),
        },
    ];
    for route in &routes {
        let sender = route.sender.to_string();
        ip(&[
            "-n",
            &fx.ns_refl,
            "route",
            "add",
            &sender,
            "via",
            &route.gateway.to_string(),
            "src",
            &route.egress.to_string(),
        ])?;
        // A reverse route to the pinned source also lets the router use
        // strict IPv4 reverse-path filtering.
        for (addr, next) in [
            (route.sender, route.alternate),
            (route.reflector, route.egress),
        ] {
            let host = addr.to_string();
            let via = next.to_string();
            ip(&["-n", router, "route", "add", &host, "via", &via])?;
        }
        route.alternate_route(fx, "add")?;
    }
    Ok(routes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Ordinary,
    Pinned,
    SameLink,
    NoReply,
    Alternate,
    WithdrawnAlternate,
    Srv6,
}

// Construct requests independently of the product's TLV codecs. Type 9
// selects the ingress address even on the wildcard reflector's other link.
fn address(kind: u8, ip: IpAddr) -> Vec<u8> {
    let mut field = vec![0x80, kind, 0, if ip.is_ipv4() { 4 } else { 16 }];
    match ip {
        IpAddr::V4(v4) => field.extend(v4.octets()),
        IpAddr::V6(v6) => field.extend(v6.octets()),
    }
    field
}

fn probe(route: &Route, mode: Mode, seq: u32, path: Path) -> Vec<u8> {
    let mut bytes = mode.request(seq);
    bytes[mode.ssid()..mode.ssid() + 2].copy_from_slice(&42u16.to_be_bytes());
    if path != Path::Ordinary {
        bytes.extend(address(9, route.reflector));
    }
    let mut children = Vec::new();
    match path {
        Path::Ordinary | Path::Pinned => {}
        Path::SameLink | Path::NoReply => {
            children.extend([0x80, 1, 0, 4, 0, 0, 0, u8::from(path == Path::SameLink)]);
        }
        Path::Alternate | Path::WithdrawnAlternate | Path::Srv6 => {
            if path == Path::Srv6 {
                children.extend(address(4, route.gateway));
            }
            children.extend(address(2, route.alternate));
        }
    }
    if !children.is_empty() {
        bytes.extend([0x80, 10, 0, children.len() as u8]);
        bytes.extend(children);
    }
    if matches!(
        path,
        Path::Alternate | Path::WithdrawnAlternate | Path::Srv6
    ) {
        // One 1500-byte reply. The route MTU must bind, including SRH cost.
        bytes.extend([0x80, 12, 0, 12, 0x05, 0xdc, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    if bytes.len() > mode.base() {
        mode.append_hmac_tlv(&mut bytes);
    }
    mode.seal(&mut bytes);
    bytes
}

// Express the expected delivery independently of the requested path. A U
// fallback can still honor an alternate address when only the SRH failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    Sender,
    Direct,
    Suppressed,
    Alternate,
    Segmented,
    FallbackSender,
    FallbackAlternate,
}

fn check_reply(
    route: &Route,
    mode: Mode,
    request: &[u8],
    reply: &[u8],
    delivery: Delivery,
    mtu: usize,
) {
    assert_eq!(&reply[mode.sender_sequence()..][..4], &request[..4]);
    mode.assert_sealed(reply);
    let mut pos = mode.base();
    if request.len() == pos {
        assert_eq!(reply.len(), pos);
        return;
    }
    mode.assert_hmac_tlv(reply);
    let fallback = matches!(
        delivery,
        Delivery::FallbackSender | Delivery::FallbackAlternate
    );
    let end = request.len() - if mode.keyed() { 20 } else { 0 };
    while pos < end {
        let kind = request[pos + 1];
        let next = pos + 4 + usize::from(request[pos + 3]);
        let flags = match kind {
            10 if fallback => 0x80,
            9 | 10 => 0,
            12 => 0x10,
            _ => unreachable!(),
        };
        assert_eq!(reply[pos], flags, "Type {kind}, {delivery:?}");
        assert_eq!(&reply[pos + 1..pos + 4], &request[pos + 1..pos + 4]);
        if kind == 10 {
            let mut child = pos + 4;
            while child < next {
                let after = child + 4 + usize::from(request[child + 3]);
                assert_eq!(reply[child], 0);
                assert_eq!(&reply[child + 1..after], &request[child + 1..after]);
                child = after;
            }
        } else {
            assert_eq!(&reply[pos + 4..next], &request[pos + 4..next]);
        }
        if kind == 12 {
            let overhead = if route.sender.is_ipv4() { 28 } else { 48 };
            let srh = 40 * usize::from(delivery == Delivery::Segmented);
            assert_eq!(reply.len() + overhead + srh, mtu, "{delivery:?}");
            let pad_end = reply.len() - if mode.keyed() { 20 } else { 0 };
            assert_eq!(&reply[next..next + 2], &[0, 1]);
            assert_eq!(
                &reply[next + 2..next + 4],
                &((pad_end - next - 4) as u16).to_be_bytes()
            );
            return;
        }
        pos = next;
    }
    assert_eq!(reply.len(), request.len());
}

fn check_frame(
    frame: &CapturedPacket,
    source: IpAddr,
    destination: IpAddr,
    port: u16,
    hops: u8,
    payload: &[u8],
) {
    assert_eq!((frame.source, frame.destination), (source, destination));
    assert_eq!((frame.src_port, frame.dst_port), (port, port + 1));
    assert_eq!(frame.ttl, hops);
    assert_eq!(frame.payload, payload);
}

fn check_transit(
    route: &Route,
    source: IpAddr,
    port: u16,
    expected: Delivery,
    bytes: &[u8],
    first: &CapturedPacket,
    last: &CapturedPacket,
) {
    let destination = if matches!(expected, Delivery::Sender | Delivery::FallbackSender) {
        route.sender
    } else {
        route.alternate
    };
    for (frame, left, hops) in [(first, 1, 255), (last, 0, 254)] {
        let mut target = destination;
        if expected == Delivery::Segmented {
            let mut srh = vec![17, 4, 4, left, 1, 0, 0, 0];
            for addr in [destination, route.gateway] {
                let IpAddr::V6(ip) = addr else { unreachable!() };
                srh.extend(ip.octets());
            }
            assert_eq!(frame.ext_headers, [(43, srh)]);
            if left == 1 {
                target = route.gateway;
            }
        } else {
            assert!(frame.ext_headers.is_empty(), "unexpected SRH or fragment");
        }
        check_frame(frame, source, target, port, hops, bytes);
    }
}

// Capture both reflector links and the far side of the router continuously.
// Comparing the entire ordered trace also catches extra replies and leaks onto
// the wrong interface, including a late reply to the suppression control.
fn exercise(
    fx: &NetnsFixture,
    route: &Route,
    mode: Mode,
    policy: &[&str],
    cases: &[(Path, Delivery, usize)],
) {
    let mut args = mode.key_args().to_vec();
    args.extend([
        "--reflected-control-max-count",
        "1",
        "--reflected-control-max-size",
        "2048",
    ]);
    args.extend_from_slice(policy);
    let bind = if route.sender.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let _reflector = fx.spawn_reflector(bind, &args, BIN).unwrap();
    let port = fx.port();
    let (sender, alternate) = {
        let _guard = NsGuard::enter(&fx.ns_send).unwrap();
        let bind = |addr| {
            let socket = UdpSocket::bind(SocketAddr::new(addr, port + 1)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
        };
        (bind(route.sender), bind(route.alternate))
    };
    let ingress = fx.start_capture().unwrap();
    let egress = fx.capture_on(&fx.ns_refl, EGRESS).unwrap();
    let delivery = fx.capture_on(&fx.ns_send, DELIVERY).unwrap();
    if std::env::var_os("STAMP_NETNS_CAPTURE_DIR").is_some() {
        eprintln!(
            "[netns] {mode:?} sender={} policy={policy:?} captures={:?}",
            route.sender,
            [&ingress, &egress, &delivery].map(|cap| cap.path.file_name().unwrap())
        );
    }
    let mut observations = Vec::with_capacity(cases.len());
    let mut current_mtu = 1500;
    for (index, &(path, expected, mtu)) in cases.iter().enumerate() {
        if mtu != current_mtu {
            ip(&[
                "-n",
                &fx.ns_refl,
                "link",
                "set",
                EGRESS,
                "mtu",
                &mtu.to_string(),
            ])
            .unwrap();
            current_mtu = mtu;
        }
        let missing = path == Path::WithdrawnAlternate;
        if missing {
            route.alternate_route(fx, "del").unwrap();
        }
        let request = probe(route, mode, index as u32 + 1, path);
        sender.send_to(&request, (route.reflector, port)).unwrap();
        if expected == Delivery::Suppressed {
            observations.push((request, None));
            continue;
        }
        let socket = match expected {
            Delivery::Alternate | Delivery::Segmented | Delivery::FallbackAlternate => &alternate,
            _ => &sender,
        };
        let mut buf = [0; 2048];
        let len = match socket.recv(&mut buf) {
            Ok(len) => len,
            Err(e) => {
                // Retain every link's evidence even on a delivery timeout.
                ingress.stop();
                egress.stop();
                delivery.stop();
                panic!(
                    "{mode:?} {} {path:?} {expected:?} MTU={mtu}: {e}",
                    route.sender
                )
            }
        };
        observations.push((request, Some(buf[..len].to_vec())));
        if missing {
            route.alternate_route(fx, "add").unwrap();
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    let ingress = ingress.stop();
    let egress = egress.stop();
    let delivery = delivery.stop();
    let incoming = requests(&ingress, port);
    assert_eq!(incoming.len(), cases.len());
    let mut direct = replies(&ingress, port).into_iter();
    let mut first = replies(&egress, port).into_iter();
    let mut last = replies(&delivery, port).into_iter();
    for ((&(path, expected, mtu), (probe, received)), request) in
        cases.iter().zip(&observations).zip(incoming)
    {
        assert_eq!(request.source, route.sender);
        assert_eq!(request.destination, route.reflector);
        assert_eq!(request.src_port, port + 1);
        assert_eq!(&request.payload, probe);
        let Some(bytes) = received else { continue };
        check_reply(route, mode, probe, bytes, expected, mtu);
        if expected == Delivery::Direct {
            let same = direct.next().expect("missing same-link reply");
            check_frame(same, route.reflector, route.sender, port, 255, bytes);
            assert!(same.ext_headers.is_empty());
            continue;
        }
        let source = if path == Path::Ordinary {
            route.egress
        } else {
            route.reflector
        };
        check_transit(
            route,
            source,
            port,
            expected,
            bytes,
            first.next().expect("missing reflector egress"),
            last.next().expect("missing sender delivery"),
        );
    }
    assert!(
        direct.next().is_none() && first.next().is_none() && last.next().is_none(),
        "unexpected extra reply"
    );
}

#[test]
#[ignore = "privileged netns tier: STAMP_NETNS_TESTS=1 + root"]
fn scenario_3b_routed_return_path() {
    let scen = "3b_routed_return_path";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    if !super::seg6_enabled() {
        return emit_skip(scen, "SRv6 disabled");
    }
    let fx = match NetnsFixture::new() {
        Ok(fx) => fx,
        Err(e) => return emit_skip(scen, &e),
    };
    for route in topology(&fx, true).unwrap() {
        let mut cases = vec![
            (Path::Ordinary, Delivery::Sender, 1500),
            (Path::SameLink, Delivery::Direct, 1500),
            (Path::NoReply, Delivery::Suppressed, 1500),
            (Path::Pinned, Delivery::Sender, 1500),
        ];
        for mtu in [1500, 1280, 1500] {
            cases.push((Path::Alternate, Delivery::Alternate, mtu));
            if route.sender.is_ipv6() {
                cases.push((Path::Srv6, Delivery::Segmented, mtu));
            }
        }
        cases.push((Path::Ordinary, Delivery::Sender, 1500));
        let mut policy = vec!["--return-path-allow-alternate"];
        if route.sender.is_ipv6() {
            policy.push("--srv6-return-forwarding");
        }
        for mode in [Mode::Open, Mode::Authenticated] {
            exercise(&fx, &route, mode, &policy, &cases);
        }
    }
    emit_pass(scen, "IPv4/IPv6 source and link selection, suppression, alternate and SRv6 delivery, MTU 1500/1280/1500");
}

#[test]
#[ignore = "privileged netns tier: STAMP_NETNS_TESTS=1 + root"]
fn scenario_3c_return_path_fallback() {
    let scen = "3c_return_path_fallback";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    let fx = match NetnsFixture::new() {
        Ok(fx) => fx,
        Err(e) => return emit_skip(scen, &e),
    };
    for route in topology(&fx, false).unwrap() {
        let mut cases = vec![
            (Path::Alternate, Delivery::Alternate, 1500),
            (Path::WithdrawnAlternate, Delivery::FallbackSender, 1500),
            (Path::Alternate, Delivery::Alternate, 1500),
        ];
        if route.sender.is_ipv6() {
            cases.push((Path::SameLink, Delivery::FallbackSender, 1500));
            cases.push((Path::Srv6, Delivery::FallbackAlternate, 1500));
        }
        for mode in [Mode::Open, Mode::Authenticated] {
            exercise(
                &fx,
                &route,
                mode,
                &[],
                &[(Path::Alternate, Delivery::FallbackSender, 1500)],
            );
            exercise(
                &fx,
                &route,
                mode,
                &["--return-path-allow-alternate"],
                &cases,
            );
        }
    }
    emit_pass(
        scen,
        "U on refusal, route removal, IPv6 egress mismatch and disabled SRv6. Route restored",
    );
}
