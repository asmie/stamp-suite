//! Run in an isolated user/network namespace; no host route or MTU is changed.
//! STAMP_MTU_NETNS_TESTS=1 unshare -Urn cargo test --test route_mtu_test -- --ignored --nocapture
#![cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
use clap::Parser;
#[path = "common/wire_hmac.rs"]
mod wire_hmac;
use stamp_suite::{
    configuration::Configuration,
    sender::{self, SenderObserver, SenderObservers},
    shutdown::CancellationToken,
    stats::{OutputFormat, StatsOutput},
    tlv::{ReturnPathTlv, TypedTlv},
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// The HMAC key every keyed fixture in this file uses.
const KEY: [u8; 16] = [0xAB; 16];

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Link {
    name: String,
}
impl Drop for Link {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .output();
    }
}
fn run(command: &mut Command) {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}
fn packet(auth: bool, seq: u32, size: u16, alternate: Option<IpAddr>) -> Vec<u8> {
    let base = if auth { 112 } else { 44 };
    let mut data = vec![0; base];
    data[..4].copy_from_slice(&seq.to_be_bytes());
    let error = if auth { 24 } else { 12 };
    data[error + 1] = 1;
    data[error + 2..error + 4].copy_from_slice(&42u16.to_be_bytes());
    if size != 0 {
        data.extend_from_slice(&[0x80, 12, 0, 12]);
        data.extend_from_slice(&size.to_be_bytes());
        data.extend_from_slice(&[0, 3]);
        data.extend_from_slice(&1_000_000u32.to_be_bytes());
        data.extend_from_slice(&[0; 4]);
        if let Some(ip) = alternate {
            data.extend(ReturnPathTlv::with_return_address(ip).to_raw().to_bytes());
        }
        if auth {
            let mut input = data[..4].to_vec();
            input.extend_from_slice(&data[base..]);
            data.extend_from_slice(&[0x80, 8, 0, 16]);
            data.extend_from_slice(&wire_hmac::digest(&KEY, &input));
        }
    }
    if auth {
        let mac = wire_hmac::digest(&KEY, &data[..96]);
        data[96..112].copy_from_slice(&mac);
    }
    data
}
fn exchange(
    socket: &UdpSocket,
    receiver: &UdpSocket,
    destination: SocketAddr,
    request: &[u8],
    auth: bool,
    length: usize,
) {
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.send_to(request, destination).unwrap();
    let mut bytes = [0; 2048];
    let (len, _) = receiver.recv_from(&mut bytes).unwrap();
    let bytes = &bytes[..len];
    assert_eq!(len, length);
    let base = if auth { 112 } else { 44 };
    assert_eq!(bytes[base] & 0xf0, 0x10, "Type 12 must have only C set");
    let mut pos = base;
    while pos < len {
        let size = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        assert!(pos + 4 + size <= len);
        if bytes[pos + 1] == 10 {
            assert_eq!(bytes[pos] & 0xe0, 0, "alternate route must succeed");
        }
        if bytes[pos + 1] == 8 {
            let mut input = bytes[..4].to_vec();
            input.extend_from_slice(&bytes[base..pos]);
            assert_eq!(&bytes[pos + 4..pos + 20], &wire_hmac::digest(&KEY, &input));
        }
        pos += 4 + size;
    }
    if auth {
        assert_eq!(&bytes[96..112], &wire_hmac::digest(&KEY, &bytes[..96]));
    }
    receiver
        .set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    let err = receiver.recv_from(&mut [0; 2048]).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{err}"
    );
}

fn single_reply_packet(auth: bool, seq: u32, tlvs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut data = packet(auth, seq, 0, None);
    let base = data.len();
    for (kind, value) in tlvs {
        data.extend_from_slice(&[0x80, *kind]);
        data.extend_from_slice(&(value.len() as u16).to_be_bytes());
        data.extend_from_slice(value);
    }
    if auth {
        let mut input = data[..4].to_vec();
        input.extend_from_slice(&data[base..]);
        data.extend_from_slice(&[0x80, 8, 0, 16]);
        data.extend_from_slice(&wire_hmac::digest(&KEY, &input));
    }
    data
}

fn exchange_single_reply(
    socket: &UdpSocket,
    destination: SocketAddr,
    request: &[u8],
    auth: bool,
    cap: usize,
) -> Vec<(u8, u8, Vec<u8>)> {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.send_to(request, destination).unwrap();
    let mut bytes = [0; 2048];
    let (len, source) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(source, destination);
    assert!(
        len <= cap,
        "single reply length {len} exceeds route budget {cap}"
    );
    let bytes = &bytes[..len];
    let base = if auth { 112 } else { 44 };
    if auth {
        assert_eq!(&bytes[96..112], &wire_hmac::digest(&KEY, &bytes[..96]));
    }
    let mut tlvs = Vec::new();
    let mut hmac_seen = false;
    let mut pos = base;
    while pos < len {
        assert!(pos + 4 <= len);
        let size = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        assert!(pos + 4 + size <= len);
        let kind = bytes[pos + 1];
        if kind == 8 {
            assert!(auth && !hmac_seen);
            assert_eq!(size, 16);
            let mut input = bytes[..4].to_vec();
            input.extend_from_slice(&bytes[base..pos]);
            assert_eq!(
                &bytes[pos + 4..pos + 4 + size],
                &wire_hmac::digest(&KEY, &input)
            );
            hmac_seen = true;
        }
        tlvs.push((kind, bytes[pos], bytes[pos + 4..pos + 4 + size].to_vec()));
        pos += 4 + size;
    }
    assert_eq!(hmac_seen, auth);
    socket
        .set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    let error = socket
        .recv_from(&mut [0; 2048])
        .expect_err("extra single reply");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    tlvs
}

#[test]
#[ignore = "requires STAMP_MTU_NETNS_TESTS=1 inside unshare -Urn"]
fn live_route_mtu_changes_and_alternate_destinations() {
    assert_eq!(std::env::var("STAMP_MTU_NETNS_TESTS").as_deref(), Ok("1"));
    // SAFETY: geteuid(2) takes no arguments, always succeeds and touches no
    // caller memory.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run inside unshare -Urn");
    let holder = Process(
        Command::new("unshare")
            .args(["--net", "sleep", "120"])
            .spawn()
            .unwrap(),
    );
    let ns = format!("/proc/{}/ns/net", holder.0.id());
    let original = std::fs::read_link("/proc/self/ns/net").unwrap();
    let start = Instant::now();
    while std::fs::read_link(&ns).unwrap() == original {
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    }
    let local = format!("mtus{}", std::process::id());
    let remote = format!("mtur{}", std::process::id());
    run(Command::new("ip").args([
        "link", "add", &local, "type", "veth", "peer", "name", &remote,
    ]));
    let _link = Link {
        name: local.clone(),
    };
    run(Command::new("ip").args(["link", "set", &remote, "netns", &holder.0.id().to_string()]));
    let in_ns = |args: &[&str]| {
        run(Command::new("nsenter")
            .arg(format!("--net={ns}"))
            .arg("ip")
            .args(args));
    };
    in_ns(&["link", "set", "lo", "up"]);
    in_ns(&["link", "set", &remote, "up"]);
    run(Command::new("ip").args(["link", "set", &local, "up"]));
    for address in [
        "192.0.2.1/24",
        "192.0.2.3/24",
        "2001:db8::1/64",
        "2001:db8::3/64",
    ] {
        run(Command::new("ip").args(["addr", "add", address, "dev", &local, "nodad"]));
    }
    for address in ["192.0.2.2/24", "2001:db8::2/64"] {
        in_ns(&["addr", "add", address, "dev", &remote, "nodad"]);
    }
    for ipv6 in [false, true] {
        let peer: IpAddr = if ipv6 { "2001:db8::2" } else { "192.0.2.2" }
            .parse()
            .unwrap();
        let sender = if ipv6 {
            "2001:db8::1/128"
        } else {
            "192.0.2.1/32"
        };
        let alternate = if ipv6 { "2001:db8::3" } else { "192.0.2.3" };
        let wildcard: IpAddr = if ipv6 { "::" } else { "0.0.0.0" }.parse().unwrap();
        // IP header plus 8-byte UDP header.
        let overhead = if ipv6 { 48 } else { 28 };
        for auth in [false, true] {
            for bound in [false, true] {
                in_ns(&["link", "set", &remote, "mtu", "1500"]);
                let mut command = Command::new("nsenter");
                command
                    .arg(format!("--net={ns}"))
                    .arg(env!("CARGO_BIN_EXE_stamp-suite"))
                    .args([
                        "--is-reflector",
                        "--hwtstamp",
                        "off",
                        "--local-addr",
                        &if bound { peer } else { wildcard }.to_string(),
                        "--local-port",
                        "4862",
                        "--reflected-control-max-count",
                        "16",
                        "--return-path-allow-alternate",
                    ]);
                if auth {
                    command.args([
                        "--auth-mode",
                        "A",
                        "--hmac-key",
                        "abababababababababababababababab",
                    ]);
                }
                let mut reflector = Process(
                    command
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap(),
                );
                let destination = SocketAddr::new(peer, 4862);
                let sender_ip = sender.split('/').next().unwrap().parse().unwrap();
                let socket = UdpSocket::bind(SocketAddr::new(sender_ip, 0)).unwrap();
                let alternate_socket = UdpSocket::bind(SocketAddr::new(
                    alternate.parse().unwrap(),
                    socket.local_addr().unwrap().port(),
                ))
                .unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_millis(40)))
                    .unwrap();
                let started = Instant::now();
                loop {
                    assert!(reflector.0.try_wait().unwrap().is_none());
                    socket
                        .send_to(&packet(auth, 0, 0, None), destination)
                        .unwrap();
                    if socket.recv_from(&mut [0; 256]).is_ok() {
                        break;
                    }
                    assert!(
                        started.elapsed() < Duration::from_secs(5),
                        "reflector did not start"
                    );
                }
                exchange(
                    &socket,
                    &socket,
                    destination,
                    &packet(auth, 1, 1500, None),
                    auth,
                    1500 - overhead,
                );
                in_ns(&["link", "set", &remote, "mtu", "1280"]);
                exchange(
                    &socket,
                    &socket,
                    destination,
                    &packet(auth, 2, 1500, None),
                    auth,
                    1280 - overhead,
                );
                in_ns(&["link", "set", &remote, "mtu", "1500"]);
                std::thread::sleep(Duration::from_millis(270));
                exchange(
                    &socket,
                    &socket,
                    destination,
                    &packet(auth, 3, 1500, None),
                    auth,
                    1500 - overhead,
                );
                in_ns(&["route", "replace", sender, "dev", &remote, "mtu", "1400"]);
                exchange(
                    &socket,
                    &socket,
                    destination,
                    &packet(auth, 4, 1500, None),
                    auth,
                    1400 - overhead,
                );
                in_ns(&["route", "replace", alternate, "dev", &remote, "mtu", "1280"]);
                exchange(
                    &socket,
                    &alternate_socket,
                    destination,
                    &packet(auth, 5, 1500, Some(alternate.parse().unwrap())),
                    auth,
                    1280 - overhead,
                );
                // Requests fit the 1500-byte forward link, while the reflector's
                // route back to this sender is still limited to 1400 bytes.
                // Neither request carries Type 12: each must size its only reply.
                let cap = 1400 - overhead;
                let base = if auth { 112 } else { 44 };
                let hmac_size = if auth { 20 } else { 0 };
                let padding_size = (cap + 40 - base - hmac_size - 24) / 4 * 4;
                let ber_request = single_reply_packet(
                    auth,
                    6,
                    &[
                        (
                            15,
                            vec![0, 0, 0, 0, 0, 0, 0, 0, 0x80, 13, 0, 4, 255, 0, 255, 0],
                        ),
                        (1, [0xFF, 0, 0xFF, 0].repeat(padding_size / 4)),
                    ],
                );
                let ber = exchange_single_reply(&socket, destination, &ber_request, auth, cap);
                let kinds: Vec<_> = ber.iter().map(|(kind, _, _)| *kind).collect();
                assert_eq!(
                    kinds
                        .iter()
                        .filter(|&&kind| kind != 8)
                        .copied()
                        .collect::<Vec<_>>(),
                    [15, 1]
                );
                for (kind, flags, value) in &ber {
                    match kind {
                        15 => assert_eq!(*flags, 0x10, "trimmed BER metadata needs C"),
                        1 => {
                            assert!(
                                !value.is_empty()
                                    && value.len() < padding_size
                                    && value.len().is_multiple_of(4)
                            );
                            assert_eq!(value, &[0xFF, 0].repeat(value.len() / 2));
                        }
                        _ => {}
                    }
                }
                let padding = vec![0x5A; cap - base - hmac_size - 12];
                let header_request = single_reply_packet(
                    auth,
                    7,
                    &[
                        (3, vec![0; 4]),
                        (1, padding.clone()),
                        (14, vec![0; 20]),
                        (13, vec![0; 8]),
                    ],
                );
                let headers =
                    exchange_single_reply(&socket, destination, &header_request, auth, cap);
                assert_eq!(
                    headers
                        .iter()
                        .map(|(kind, _, _)| *kind)
                        .filter(|&kind| kind != 8)
                        .collect::<Vec<_>>(),
                    [3, 1]
                );
                assert_eq!(headers[1].2, padding, "mandatory padding stays intact");
                // Type 12 first rebuilds BER padding for its requested size;
                // route-MTU fitting must keep the largest whole pattern count.
                for explicit in [false, true] {
                    let pattern: &[u8] = if explicit {
                        &[1, 2, 3, 4, 5]
                    } else {
                        &[0xff, 0, 0xff, 0]
                    };
                    let mut metadata = vec![0; 8];
                    if explicit {
                        metadata.extend_from_slice(&[0x80, 13, 0, 5, 1, 2, 3, 4, 5]);
                    }
                    let mut control = vec![0x05, 0xdc, 0, 3]; // 1500 bytes, 3 copies
                    control.extend_from_slice(&1_000_000u32.to_be_bytes());
                    control.extend_from_slice(&[0; 4]);
                    let fixed = base + hmac_size + 4 + metadata.len() + 16 + 4;
                    let repetitions = (cap + 40 - fixed) / pattern.len();
                    let request = single_reply_packet(
                        auth,
                        10 + u32::from(explicit),
                        &[
                            (15, metadata),
                            (12, control),
                            (1, pattern.repeat(repetitions)),
                        ],
                    );
                    let reply = exchange_single_reply(&socket, destination, &request, auth, cap);
                    assert_eq!(
                        base + reply.iter().map(|(_, _, v)| 4 + v.len()).sum::<usize>(),
                        fixed + (cap - fixed) / pattern.len() * pattern.len()
                    );
                    for (kind, flags, value) in reply {
                        match kind {
                            15 => {
                                assert_eq!(flags, 0x10, "resized BER needs C");
                                assert_eq!(&value[..8], &[0; 8], "preserve measured counters");
                            }
                            12 => assert_eq!(flags, 0x10, "MTU-clamped control needs C"),
                            1 => {
                                assert_eq!(flags, 0);
                                assert!(!value.is_empty());
                                assert!(value.len().is_multiple_of(pattern.len()));
                                assert!(value
                                    .iter()
                                    .zip(pattern.iter().cycle())
                                    .all(|(a, b)| a == b));
                            }
                            _ => {}
                        }
                    }
                }
                in_ns(&["route", "del", sender, "dev", &remote]);
                in_ns(&["route", "del", alternate, "dev", &remote]);
                eprintln!("PASS ipv6={ipv6} auth={auth} bound={bound}: link decrease/increase, route metric, alternate destination, single C response, single BER/header reply fitting, controlled BER patterns and signatures");
            }
        }
    }
}

// The observer changes the real interface budget synchronously after a
// successful send. This orders each MTU change before the next probe without
// relying on a race between a timer and a receiving test task.
struct SenderMtuSteps {
    next: Vec<usize>,
    sent: AtomicUsize,
}
impl SenderObserver for SenderMtuSteps {
    fn probe_sent(&self) {
        let index = self.sent.fetch_add(1, Ordering::SeqCst);
        if let Some(mtu) = self.next.get(index) {
            loopback_mtu(*mtu);
        }
    }
}

fn loopback_mtu(mtu: usize) {
    run(Command::new("ip").args(["link", "set", "lo", "mtu", &mtu.to_string(), "up"]));
}

fn sender_mtu_conf(address: SocketAddr, mode: u8, padding: usize, count: u32) -> Configuration {
    let mut conf = Configuration::parse_from([
        "test",
        "--hwtstamp",
        "off",
        "--send-delay",
        "2ms",
        "--timeout",
        "0",
    ]);
    conf.remote_addr = vec![address.ip()];
    conf.remote_port = address.port();
    conf.local_addr = address.ip();
    conf.local_port = 0;
    conf.count = count;
    conf.reflected_fixed_hdr = vec![String::new()];
    if address.is_ipv6() {
        // The actual Hop-by-Hop header remains on the packet even when its
        // reflection request has been removed. Use the default PadN header.
        conf.attach_ext_hdr = vec!["hbh".into()];
    }
    conf.extra_padding = Some(padding);
    conf.direct_measurement = true;
    conf.cos = true;
    conf.ecn = 2;
    conf.reflected_control_count = 2; // AIMD rebuilds Type 12 per probe.
    conf.reflected_control_interval_ns = 1_000_000;
    if mode != 0 {
        conf.hmac_key = Some("abababababababababababababababab".parse().unwrap());
    }
    if mode == 2 {
        conf.tlv_hmac = stamp_suite::configuration::TlvHmacMode::Off;
    }
    if mode == 3 {
        conf.auth_mode = stamp_suite::configuration::AuthMode::Authenticated;
    }
    conf.validate().unwrap();
    conf
}

fn independent_mac(input: &[u8]) -> [u8; 16] {
    wire_hmac::digest(&KEY, input)
}

fn sender_wire_tlvs(bytes: &[u8], mode: u8, seq: u32) -> Vec<(u8, Vec<u8>)> {
    assert_eq!(&bytes[..4], &seq.to_be_bytes());
    let base = if mode == 3 { 112 } else { 44 };
    if mode == 3 {
        assert_eq!(&bytes[96..112], independent_mac(&bytes[..96]));
    }
    let mut pos = base;
    let mut tlvs = Vec::new();
    while pos < bytes.len() {
        assert!(pos + 4 <= bytes.len());
        let size = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        assert!(pos + 4 + size <= bytes.len());
        assert_eq!(bytes[pos], 0x80, "sender flags must be U only");
        let kind = bytes[pos + 1];
        let value = &bytes[pos + 4..pos + 4 + size];
        if kind == 8 {
            assert!(mode == 1 || mode == 3);
            // BER leaves repairable padding outside HMAC coverage.
            if pos + 4 + size != bytes.len() {
                assert!(tlvs.iter().any(|(kind, _)| *kind == 15));
                let tail = &bytes[pos + 4 + size..];
                assert_eq!(&tail[..2], &[0x80, 1]);
                assert_eq!(
                    tail.len(),
                    4 + u16::from_be_bytes([tail[2], tail[3]]) as usize
                );
            }
            let mut covered = bytes[..4].to_vec();
            covered.extend_from_slice(&bytes[base..pos]);
            assert_eq!(value, independent_mac(&covered));
        }
        tlvs.push((kind, value.to_vec()));
        pos += 4 + size;
    }
    assert_eq!(
        tlvs.iter().filter(|t| t.0 == 8).count(),
        usize::from(mode == 1 || mode == 3)
    );
    tlvs
}

// Deliberately construct replies independently of the reflector/packet codecs.
fn sender_base_reply(request: &[u8], mode: u8) -> Vec<u8> {
    let (base, ts, err, rx, seq, echo, echo_err, ttl) = if mode == 3 {
        (112, 16, 24, 32, 48, 64, 72, 80)
    } else {
        (44, 4, 12, 16, 24, 28, 36, 40)
    };
    let mut reply = vec![0; base];
    reply[..4].copy_from_slice(&request[..4]);
    for offset in [ts, rx, echo] {
        reply[offset..offset + 8].copy_from_slice(&request[ts..ts + 8]);
    }
    reply[err..err + 4].copy_from_slice(&request[err..err + 4]);
    reply[seq..seq + 4].copy_from_slice(&request[..4]);
    reply[echo_err..echo_err + 2].copy_from_slice(&request[err..err + 2]);
    reply[ttl] = 64;
    if mode == 3 {
        let mac = independent_mac(&reply[..96]);
        reply[96..112].copy_from_slice(&mac);
    }
    reply
}

fn ber_reply(request: &[u8], mode: u8, tlvs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut reply = sender_base_reply(request, mode);
    let base = reply.len();
    let mut metadata = tlvs.iter().find(|t| t.0 == 15).unwrap().1.clone();
    metadata[8] = 0; // Recognize the explicit pattern sub-TLV.
    reply.extend_from_slice(&[0, 15]);
    reply.extend_from_slice(&(metadata.len() as u16).to_be_bytes());
    reply.extend_from_slice(&metadata);
    if mode != 0 {
        let mut covered = reply[..4].to_vec();
        covered.extend_from_slice(&reply[base..]);
        reply.extend_from_slice(&[0, 8, 0, 16]);
        reply.extend_from_slice(&independent_mac(&covered));
    }
    let padding = &tlvs.iter().find(|t| t.0 == 1).unwrap().1;
    reply.extend_from_slice(&[0, 1]);
    reply.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    reply.extend_from_slice(padding);
    reply
}

async fn sender_ber_tracks_route_mtu(output: &StatsOutput, fill: bool) {
    for ip in ["127.0.0.1", "::1"] {
        for mode in 0..4 {
            for headers in [false, true] {
                let budgets = [1280, 1500, 1280, 1500];
                loopback_mtu(budgets[0]);
                let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                let address = peer.local_addr().unwrap();
                let mut conf = sender_mtu_conf(address, mode, 0, budgets.len() as u32);
                conf.extra_padding = None;
                conf.ber = true;
                conf.ber_pattern = Some("123456789a".into());
                if fill {
                    conf.ber_fill_mtu = true;
                } else {
                    conf.ber_padding_size = 2000;
                }
                conf.timeout = 1;
                // This case needs four outstanding probes for reordering.
                // Type 12 warm-up waits for the preceding base reply.
                conf.reflected_control_count = 1;
                if !headers {
                    conf.reflected_fixed_hdr.clear();
                    conf.attach_ext_hdr.clear();
                }
                conf.validate().unwrap();
                let overhead = if address.is_ipv6() {
                    48 + usize::from(headers) * 8
                } else {
                    28
                };
                let changes = Arc::new(SenderMtuSteps {
                    next: budgets[1..].to_vec(),
                    sent: AtomicUsize::new(0),
                });
                let mut observers = SenderObservers::new();
                observers.push(changes.clone());
                let out = output.clone();
                let task = tokio::spawn(async move {
                    sender::run_sender_with_output(&conf, &out, observers, CancellationToken::new())
                        .await
                });
                let mut replies = Vec::new();
                let mut lengths = Vec::new();
                for (seq, budget) in budgets.into_iter().enumerate() {
                    let mut bytes = [0; 2048];
                    let (size, source) =
                        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes))
                            .await
                            .unwrap()
                            .unwrap();
                    assert!(
                        size + overhead <= budget,
                        "ip={ip} mode={mode} headers={headers} seq={seq}: exceeded MTU"
                    );
                    assert!(
                        budget - size - overhead < 5,
                        "BER did not use current route budget"
                    );
                    let tlvs = sender_wire_tlvs(&bytes[..size], mode, seq as u32);
                    let padding = &tlvs.iter().find(|t| t.0 == 1).unwrap().1;
                    assert_eq!(padding.len() % 5, 0);
                    assert!(padding
                        .chunks_exact(5)
                        .all(|p| p == [0x12, 0x34, 0x56, 0x78, 0x9a]));
                    lengths.push(padding.len());
                    replies.push((ber_reply(&bytes[..size], mode, &tlvs), source));
                }
                assert!(lengths[1] > lengths[0]);
                assert_eq!(lengths[0], lengths[2]);
                assert_eq!(lengths[1], lengths[3]);
                // All probes are pending at the largest budget. Reorder and
                // duplicate replies to exercise each original denominator.
                for index in [2, 0, 3, 1, 2] {
                    peer.send_to(&replies[index].0, replies[index].1)
                        .await
                        .unwrap();
                }
                let stats = tokio::time::timeout(Duration::from_secs(3), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(stats.packets_sent, 4);
                assert_eq!(stats.packets_received, 4);
                assert_eq!(changes.sent.load(Ordering::SeqCst), 4);
                let ber = stats.ber.unwrap();
                assert_eq!(ber.padding_bytes, lengths[3]);
                for direction in [ber.forward, ber.reverse] {
                    assert_eq!(direction.packets_received, 4);
                    assert_eq!(
                        direction.padding_bits,
                        lengths.iter().sum::<usize>() as u64 * 8
                    );
                    assert_eq!(direction.bit_errors, 0);
                }
                eprintln!("PASS sender BER ip={ip} mode={mode} headers={headers} fill={fill}: grow/shrink/restore, signatures, reordered denominators");
            }

            // A full pattern and its metadata fit at 1500 but not at 1280.
            // Refuse the probe before notifying observers or sending bytes.
            for shrink in [false, true] {
                loopback_mtu(if shrink { 1500 } else { 1280 });
                let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
                let mut conf = sender_mtu_conf(peer.local_addr().unwrap(), mode, 0, 2);
                conf.extra_padding = None;
                conf.reflected_fixed_hdr.clear();
                conf.attach_ext_hdr.clear();
                conf.direct_measurement = false;
                conf.cos = false;
                conf.reflected_control_count = 1;
                conf.ber = true;
                conf.ber_pattern = Some("12".repeat(600));
                if fill {
                    conf.ber_fill_mtu = true;
                } else {
                    conf.ber_padding_size = 1200;
                }
                conf.validate().unwrap();
                let changes = Arc::new(SenderMtuSteps {
                    next: vec![1280],
                    sent: AtomicUsize::new(0),
                });
                let mut observers = SenderObservers::new();
                observers.push(changes.clone());
                let error = sender::run_sender_with_output(
                    &conf,
                    output,
                    observers,
                    CancellationToken::new(),
                )
                .await
                .err()
                .expect("impossible BER budget accepted");
                assert!(
                    error.to_string().contains("Cannot fit the BER padding"),
                    "{error}"
                );
                assert_eq!(changes.sent.load(Ordering::SeqCst), usize::from(shrink));
                if shrink {
                    peer.recv_from(&mut [0; 2048]).await.unwrap();
                }
                assert!(tokio::time::timeout(
                    Duration::from_millis(20),
                    peer.recv_from(&mut [0; 2048])
                )
                .await
                .is_err());
            }
        }
    }
}

async fn sender_ber_drops_headers_before_refusing_the_last_pattern(output: &StatsOutput) {
    // IPv6 + HBH + UDP (56), authenticated base and TLV HMAC (132),
    // CoS + DM + Type 12 (40), BER and padding headers (20), then one
    // 516-byte pattern in both the metadata and the padding = 1280 bytes.
    // The real HBH header stays on the probe at every MTU.
    let budgets = [1280, 1324, 1336, 1280];
    loopback_mtu(budgets[0]);
    let peer = tokio::net::UdpSocket::bind(("::1", 0)).await.unwrap();
    let mut conf = sender_mtu_conf(peer.local_addr().unwrap(), 3, 0, budgets.len() as u32);
    conf.extra_padding = None;
    conf.ber = true;
    conf.ber_pattern = Some("12".repeat(516));
    conf.ber_padding_size = 1032;
    conf.validate().unwrap();
    let mut observers = SenderObservers::new();
    observers.push(Arc::new(SenderMtuSteps {
        next: budgets[1..].to_vec(),
        sent: AtomicUsize::new(0),
    }));
    let out = output.clone();
    let task = tokio::spawn(async move {
        sender::run_sender_with_output(&conf, &out, observers, CancellationToken::new()).await
    });
    for (seq, budget) in budgets.into_iter().enumerate() {
        let mut bytes = [0; 1500];
        let (size, source) =
            tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(size + 56, budget);
        let tlvs = sender_wire_tlvs(&bytes[..size], 3, seq as u32);
        assert_eq!(tlvs.iter().any(|t| t.0 == 14), budget >= 1324);
        assert_eq!(tlvs.iter().any(|t| t.0 == 13), budget >= 1336);
        assert_eq!(tlvs.iter().find(|t| t.0 == 1).unwrap().1, [0x12; 516]);
        if seq + 1 < budgets.len() {
            peer.send_to(&sender_base_reply(&bytes[..size], 3), source)
                .await
                .unwrap();
        }
    }
    let stats = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stats.packets_sent, 4);
    assert_eq!(stats.packets_received, 3);
}

#[tokio::test]
#[ignore = "requires STAMP_MTU_NETNS_TESTS=1 inside unshare -Urn"]
async fn live_sender_trims_restores_and_refuses_oversized_probes() {
    assert_eq!(std::env::var("STAMP_MTU_NETNS_TESTS").as_deref(), Ok("1"));
    // SAFETY: geteuid takes no arguments and writes no caller memory.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run inside unshare -Urn");
    loopback_mtu(1500);
    let output = StatsOutput::new(OutputFormat::Json).unwrap();
    for fill in [false, true] {
        sender_ber_tracks_route_mtu(&output, fill).await;
    }
    sender_ber_drops_headers_before_refusing_the_last_pattern(&output).await;
    for ip in ["127.0.0.1", "::1"] {
        for mode in 0..4 {
            let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
            let address = peer.local_addr().unwrap();
            let ipv6 = address.is_ipv6();
            let base = if mode == 3 { 112 } else { 44 };
            let hmac = if mode == 1 || mode == 3 { 20 } else { 0 };
            let ip_udp_ext = if ipv6 { 40 + 8 + 8 } else { 20 + 8 };
            // Non-header TLVs: CoS(8), padding header(4), DM(16), control(16).
            let padding = 1280 - ip_udp_ext - base - hmac - 8 - 4 - 16 - 16;
            let first_header = if ipv6 { 44 } else { 24 };
            let budgets = [1280, 1500, 1280 + first_header, 1280, 1500];
            loopback_mtu(budgets[0]);
            let conf = sender_mtu_conf(address, mode, padding, budgets.len() as u32);
            let changes = Arc::new(SenderMtuSteps {
                next: budgets[1..].to_vec(),
                sent: AtomicUsize::new(0),
            });
            let mut observers = SenderObservers::new();
            observers.push(changes.clone());
            let out = output.clone();
            let task = tokio::spawn(async move {
                sender::run_sender_with_output(&conf, &out, observers, CancellationToken::new())
                    .await
            });
            let mut original_padding = None;
            for (seq, budget) in budgets.into_iter().enumerate() {
                let mut bytes = [0; 2048];
                let (size, source) =
                    tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes))
                        .await
                        .unwrap()
                        .unwrap();
                assert!(
                    size + ip_udp_ext <= budget,
                    "sender exceeded {budget}-byte budget"
                );
                let tlvs = sender_wire_tlvs(&bytes[..size], mode, seq as u32);
                let mut expected = vec![4, 1];
                if budget > 1280 {
                    expected.push(14);
                    if ipv6 && budget == 1500 {
                        expected.push(13);
                    }
                }
                expected.extend([5, 12]);
                if hmac != 0 {
                    expected.push(8);
                }
                assert_eq!(
                    tlvs.iter().map(|t| t.0).collect::<Vec<_>>(),
                    expected,
                    "ip={ip} mode={mode} probe={seq}"
                );
                let padding_value = &tlvs.iter().find(|t| t.0 == 1).unwrap().1;
                assert_eq!(padding_value.len(), padding);
                if let Some(original) = &original_padding {
                    assert_eq!(padding_value, original);
                } else {
                    original_padding = Some(padding_value.clone());
                }
                for (_, value) in tlvs.iter().filter(|t| t.0 == 13 || t.0 == 14) {
                    assert!(value.iter().all(|&b| b == 0));
                }
                let dm = &tlvs.iter().find(|t| t.0 == 5).unwrap().1;
                assert_eq!(&dm[..4], &(seq as u32 + 1).to_be_bytes());
                // Release the single-copy wait without earning burst growth.
                // Timeout zero ends the run immediately after the final send.
                if seq + 1 < budgets.len() {
                    peer.send_to(&sender_base_reply(&bytes[..size], mode), source)
                        .await
                        .unwrap();
                }
            }
            let stats = tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(stats.packets_sent, 5);
            assert_eq!(stats.packets_received, 4);
            assert_eq!(changes.sent.load(Ordering::SeqCst), 5);

            // One mandatory octet over budget fails at startup. After a
            // successful probe on a larger route, the shrunken route only skips
            // probes, and the run fails once the send-failure budget is spent.
            for shrink in [false, true] {
                loopback_mtu(if shrink { 1500 } else { 1280 });
                let conf = sender_mtu_conf(address, mode, padding + 1, 2);
                let changes = Arc::new(SenderMtuSteps {
                    next: vec![1280],
                    sent: AtomicUsize::new(0),
                });
                let mut observers = SenderObservers::new();
                observers.push(changes.clone());
                let out = output.clone();
                let task = tokio::spawn(async move {
                    sender::run_sender_with_output(&conf, &out, observers, CancellationToken::new())
                        .await
                });
                if shrink {
                    let mut bytes = [0; 2048];
                    let (size, source) =
                        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes))
                            .await
                            .unwrap()
                            .unwrap();
                    assert!(size + ip_udp_ext <= 1500);
                    sender_wire_tlvs(&bytes[..size], mode, 0);
                    peer.send_to(&sender_base_reply(&bytes[..size], mode), source)
                        .await
                        .unwrap();
                }
                let error = tokio::time::timeout(Duration::from_secs(3), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .err()
                    .expect("oversized mandatory packet accepted");
                assert!(error.to_string().contains("route MTU"), "{error}");
                assert_eq!(changes.sent.load(Ordering::SeqCst), usize::from(shrink));
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), peer.recv_from(&mut [0; 2048]))
                        .await
                        .is_err(),
                    "an oversized probe was transmitted"
                );
            }
            eprintln!("PASS sender ip={ip} mode={mode}: trim/restore, order, signatures, mandatory oversize at startup and route decrease");
        }
    }
    // With only header requests, startup trimming can leave no static TLVs.
    // Keep the TLV send mode so those requests can return on a larger route.
    // IPv4 allows a small enough interface MTU to remove the only request.
    for mode in 0..4 {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let mut conf = sender_mtu_conf(address, mode, 0, 2);
        conf.extra_padding = None;
        conf.direct_measurement = false;
        conf.cos = false;
        conf.reflected_control_count = 1;
        conf.validate().unwrap();
        let hmac = if mode == 1 || mode == 3 { 20 } else { 0 };
        loopback_mtu(28 + if mode == 3 { 112 } else { 44 } + hmac);
        let changes = Arc::new(SenderMtuSteps {
            next: vec![1500],
            sent: AtomicUsize::new(0),
        });
        let mut observers = SenderObservers::new();
        observers.push(changes);
        let out = output.clone();
        let task = tokio::spawn(async move {
            sender::run_sender_with_output(&conf, &out, observers, CancellationToken::new()).await
        });
        for seq in 0..2 {
            let mut bytes = [0; 256];
            let (size, _) =
                tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            let tlvs = sender_wire_tlvs(&bytes[..size], mode, seq);
            let mut kinds = if seq == 0 { vec![] } else { vec![14] };
            if hmac != 0 {
                kinds.push(8);
            }
            assert_eq!(tlvs.iter().map(|t| t.0).collect::<Vec<_>>(), kinds);
        }
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        eprintln!(
            "PASS sender minimal mode={mode}: restore requests after startup removed all headers"
        );
    }
    loopback_mtu(65_536);
}
