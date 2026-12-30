//! Inject errors on one lower interface at a time, outside the two STAMP
//! processes. The bond's mark and redirect rules stay in force throughout.
use super::*;
use crate::netns::CapturedPacket;

const SENDER_IDS: [u16; 2] = [42, 7];
const REFLECTOR_IDS: [u16; 2] = [501, 502];

// Open packets carry padding after the member ID. Signed packets move it
// past the BER metadata and HMAC so that only padding can change in transit.
fn padding_start(mode: Mode) -> usize {
    let signed_metadata = if mode.keyed() { 12 + 20 } else { 0 };
    mode.base() + 8 + signed_metadata + 4
}

fn inject(
    ns: &str,
    dev: &str,
    source: SocketAddr,
    dest: SocketAddr,
    mode: Mode,
    reverse: bool,
) -> Result<(), String> {
    // Both families use plain IP headers in this fixture. Match the UDP
    // port pair and SSID so the reflector readiness probe (SSID 8) passes.
    let (protocol, ip, next_header) = if source.is_ipv4() {
        ("ip", 20, "9")
    } else {
        ("ipv6", 40, "6")
    };
    let ports = format!("0x{:04x}{:04x}", source.port(), dest.port());
    let stamp = ip + 8;
    let filter = |sequence: &str, action: &[&str]| {
        let out = Command::new("tc")
            .args(["-n", ns, "filter", "add", "dev", dev, "egress"])
            .args(["protocol", protocol, "pref", "1", "u32"])
            .args(["match", "u8", "17", "0xff", "at", next_header])
            .args(["match", "u32", &ports, "0xffffffff", "at", &ip.to_string()])
            .args([
                "match",
                "u16",
                "7",
                "0xffff",
                "at",
                &(stamp + mode.ssid()).to_string(),
            ])
            .args([
                "match",
                "u32",
                sequence,
                "0xffffffff",
                "at",
                &stamp.to_string(),
                "action",
            ])
            .args(action)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "tc {ns}/{dev}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    };
    // XOR against ff00ff00 yields four consecutive forward errors and
    // seven reverse errors. A different word on return checks padding repair.
    let (word, value) = if reverse {
        (4, "0xf8f0ff00")
    } else {
        (0, "0xfcc0ff00")
    };
    let offset = stamp + padding_start(mode) + word;
    filter(
        "0",
        &[
            "pedit",
            "munge",
            "offset",
            &offset.to_string(),
            "u32",
            "set",
            value,
            "pipe",
            "action",
            "csum",
            "udp",
        ],
    )?;
    if !reverse {
        filter("1", &["drop"])?;
    }
    Ok(())
}

fn check_frames(
    frames: &[CapturedPacket],
    local: SocketAddr,
    remote: SocketAddr,
    mode: Mode,
    member: usize,
    damaged: bool,
) {
    // The drop happens before capture on the sender's lower interface.
    assert_eq!(frames.len(), if damaged { 2 } else { 4 }, "member {member}");
    for (pos, frame) in frames.iter().enumerate() {
        let reply = pos % 2 == 1;
        let (src, dst) = if reply {
            (remote, local)
        } else {
            (local, remote)
        };
        assert_eq!((frame.source, frame.src_port), (src.ip(), src.port()));
        assert_eq!((frame.destination, frame.dst_port), (dst.ip(), dst.port()));
        let data = &frame.payload;
        let seq = ((pos / 2) as u32).to_be_bytes();
        mode.assert_sealed(data);
        assert_eq!(&data[..4], &seq);
        assert_eq!(&data[mode.ssid()..mode.ssid() + 2], &[0, 7]);
        if reply {
            assert_eq!(
                &data[mode.sender_sequence()..mode.sender_sequence() + 4],
                &seq
            );
        }
        let flags = if reply { 0 } else { 0x80 };
        let ids = &data[mode.base()..mode.base() + 8];
        assert_eq!(&ids[..4], &[flags, 11, 0, 4]);
        assert_eq!(&ids[4..6], &SENDER_IDS[member].to_be_bytes());
        let learned = if pos == 0 { 0 } else { REFLECTOR_IDS[member] };
        assert_eq!(&ids[6..], &learned.to_be_bytes());

        let pad = padding_start(mode);
        let ber = if mode.keyed() {
            let mac = mode.base() + 8 + 12;
            assert_eq!(&data[mac..mac + 4], &[flags, 8, 0, 16]);
            assert_eq!(&data[mac + 4..pad - 4], &mode.tlv_digest(&data[..mac]));
            assert_eq!(data.len(), pad + 16);
            mode.base() + 8
        } else {
            assert_eq!(data.len(), pad + 16 + 12);
            pad + 16
        };
        let errors = if reply && damaged { 4u32 } else { 0 };
        assert_eq!(&data[ber..ber + 4], &[flags, 15, 0, 8]);
        assert_eq!(&data[ber + 4..ber + 8], &errors.to_be_bytes());
        assert_eq!(&data[ber + 8..ber + 12], &errors.to_be_bytes());
        assert_eq!(&data[pad - 4..pad], &[flags, 1, 0, 16]);
        let mut pattern = [0xff, 0].repeat(8);
        if damaged {
            let (at, low, high) = if reply { (4, 7, 0xf0) } else { (0, 3, 0xc0) };
            pattern[at] ^= low;
            pattern[at + 1] ^= high;
        }
        assert_eq!(&data[pad..pad + 16], pattern, "member {member} frame {pos}");
    }
}

fn check_summary(row: &Value, damaged: bool) {
    let lost = u64::from(damaged);
    let samples = 2 - lost;
    assert_eq!(row["packets_sent"], 2);
    assert_eq!(row["packets_lost"], lost);
    assert_eq!(row["packets_received"], samples);
    let ber = &row["ber"];
    assert_eq!(ber["replies_received"], samples);
    assert_eq!(ber["disabled_by_peer"], false);
    for (direction, burst) in [("forward", 4), ("reverse", 7)] {
        let stats = &ber[direction];
        let errors = if damaged { burst } else { 0 };
        assert_eq!(stats["valid_samples"], samples);
        assert_eq!(stats["excluded_samples"], 0);
        assert_eq!(stats["padding_bits"], samples * 128);
        assert_eq!(stats["packets_with_errors"], u64::from(damaged));
        assert_eq!(stats["bit_errors"], errors);
        assert_eq!(stats["max_burst_bits"], errors);
        assert_eq!(stats["burst_samples"], samples);
        assert_eq!(
            stats["bit_error_ratio"],
            f64::from(errors) / (samples * 128) as f64
        );
        for field in [
            "valid_samples",
            "excluded_samples",
            "padding_bits",
            "bit_errors",
        ] {
            let sum = ber["intervals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| w[direction][field].as_u64().unwrap())
                .sum::<u64>();
            assert_eq!(stats[field], sum, "{direction} interval {field}");
        }
    }
}

fn exercise(mode: Mode, damaged: usize) -> Result<(), String> {
    let fx = NetnsFixture::endpoints().unwrap();
    setup(&fx)?;
    let port = fx.port();
    let (local, remote) = if mode.authenticated() {
        (
            SocketAddr::from((fx.send_v6, port + 1)),
            SocketAddr::from((fx.refl_v6, port)),
        )
    } else {
        (
            SocketAddr::from((fx.send_v4, port + 1)),
            SocketAddr::from((fx.refl_v4, port)),
        )
    };
    inject(&fx.ns_send, SENDER[damaged], local, remote, mode, false)?;
    inject(&fx.ns_refl, REFLECTOR[damaged], remote, local, mode, true)?;
    let _reflector = reflector::start(&fx, local, remote, mode);
    let dir = evidence::directory(&format!("ber-tx{damaged}"), local, remote, mode);
    let trace = evidence::Trace::start(&fx, dir);
    let (mut cmd, _file) = sender::command(&fx, local, remote, mode);
    let out = cmd
        .args([
            "--count",
            "2",
            "--send-delay",
            "500",
            "--timeout",
            "1",
            "--ber",
            "--ber-padding-size",
            "16",
            "--ber-interval",
            "1",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let frames = trace.finish(Some(&out.stdout));
    let rows = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2, "{out:?}");
    for (i, packets) in frames.iter().enumerate() {
        let target = format!("{}#{}", remote.ip(), SENDER_IDS[i]);
        let row = rows
            .iter()
            .find(|r| r["target"] == target)
            .unwrap_or_else(|| panic!("missing summary for {target}: {rows:?}"));
        check_frames(packets, local, remote, mode, i, i == damaged);
        check_summary(row, i == damaged);
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux bonding, traffic control and STAMP_NETNS_TESTS=1"]
fn scenario_15_lag_ber_isolation() {
    let scen = "15_lag_ber_isolation";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    for mode in [Mode::Open, Mode::Authenticated] {
        for damaged in 0..2 {
            if let Err(e) = exercise(mode, damaged) {
                return emit_skip(scen, &e);
            }
        }
    }
    emit_pass(
        scen,
        "member-specific forward and reverse errors and probe loss",
    );
}
