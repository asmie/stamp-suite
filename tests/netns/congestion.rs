//! Two STAMP sessions and a bulk TCP flow share a single shaped veth queue.
//! The TCP-only reference uses the same link, direction and sampling window.

use super::{emit_pass, emit_skip, ip, require_env, CapturedPacket, NetnsFixture, NsGuard, BIN};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "../common/child.rs"]
mod child;
use child::ChildProcess;

const PORTS: [u16; 2] = [41001, 41002];
const BASE_NS: u64 = 8_000_000;
const CAP_NS: u64 = 64_000_000;

struct Link<'a> {
    tx: &'a str,
    dev: &'a str,
    rx: &'a str,
}

impl Link<'_> {
    fn configure(&self, action: &str, discipline: &[&str]) -> Result<(), String> {
        let mut args = vec![
            "netns", "exec", self.tx, "tc", "qdisc", action, "dev", self.dev,
        ];
        args.extend_from_slice(discipline);
        ip(&args)
    }

    fn shape(&self) -> Result<(), String> {
        // Keep TCP non-ECT. Only STAMP can contribute CE to this queue.
        ip(&[
            "netns",
            "exec",
            self.tx,
            "sysctl",
            "-qw",
            "net.ipv4.tcp_ecn=0",
        ])?;
        ip(&[
            "netns", "exec", self.tx, "ethtool", "-K", self.dev, "tso", "off", "gso", "off",
        ])?;
        self.configure(
            "add",
            &[
                "root", "handle", "1:", "tbf", "rate", "4mbit", "burst", "6kb", "latency", "100ms",
            ],
        )?;
        self.configure(
            "add",
            &[
                "parent",
                "1:1",
                "handle",
                "10:",
                "codel",
                "target",
                "5ms",
                "interval",
                "100ms",
                "ecn",
                "ce_threshold",
                "18ms",
            ],
        )
    }

    fn drop_all(&self) {
        self.configure(
            "replace",
            &["root", "handle", "20:", "netem", "loss", "100%"],
        )
        .unwrap();
    }

    fn queues(&self) -> Vec<Value> {
        let out = Command::new("tc")
            .args(["-n", self.tx, "-s", "-j", "qdisc", "show", "dev", self.dev])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn counters(&self) -> Value {
        let queues = self.queues();
        let shaper = queues.iter().find(|q| q["kind"] == "tbf").unwrap();
        assert_eq!(shaper["options"]["rate"], 500_000);
        let q = queues.iter().find(|q| q["kind"] == "codel").unwrap();
        assert_eq!(q["parent"], "1:1");
        assert_eq!(q["options"]["ecn"], true);
        json!({"shaper": shaper, "codel": q})
    }

    // Sockets keep their network namespaces after the calling thread returns.
    fn tcp(&self, destination: std::net::Ipv4Addr) -> (TcpStream, TcpStream) {
        let listener = {
            let _guard = NsGuard::enter(self.rx).unwrap();
            TcpListener::bind((destination, 0)).unwrap()
        };
        let tx = {
            let _guard = NsGuard::enter(self.tx).unwrap();
            TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(3))
                .unwrap()
        };
        let rx = listener.accept().unwrap().0;
        tx.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (tx, rx)
    }
}

fn wall_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .try_into()
        .unwrap()
}

#[derive(serde::Serialize)]
struct Window {
    start_ns: u64,
    end_ns: u64,
    seconds: f64,
    tcp_bytes: u64,
    tcp_bytes_per_second: f64,
    queue_before: Value,
    queue_after: Value,
}

fn sample(link: &Link<'_>, rx: &mut TcpStream) -> Window {
    let mut buffer = [0; 32 * 1024];
    let mut read = || {
        let n = rx.read(&mut buffer).unwrap();
        assert_ne!(n, 0, "bulk TCP ended early");
        n as u64
    };
    // Exclude startup and any receiver backlog accumulated during setup.
    let warmup = Instant::now();
    while warmup.elapsed() < Duration::from_millis(750) {
        read();
    }
    // TCP keeps arriving while tc runs. Include that time in the window
    // since the first read also counts the bytes queued during the snapshot.
    let start_ns = wall_ns();
    let start = Instant::now();
    let queue_before = link.counters();
    let mut tcp_bytes = 0;
    while start.elapsed() < Duration::from_secs(2) {
        tcp_bytes += read();
    }
    let seconds = start.elapsed().as_secs_f64();
    let end_ns = wall_ns();
    let queue_after = link.counters();
    let overlimits = |stats: &Value| stats["shaper"]["overlimits"].as_u64().unwrap();
    assert!(
        overlimits(&queue_after) > overlimits(&queue_before),
        "link never throttled"
    );
    assert!(
        ((end_ns - start_ns) as f64 / 1e9 - seconds).abs() < 0.05,
        "capture clock stepped"
    );
    Window {
        start_ns,
        end_ns,
        seconds,
        tcp_bytes,
        tcp_bytes_per_second: tcp_bytes as f64 / seconds,
        queue_before,
        queue_after,
    }
}

fn sender(fx: &NetnsFixture, port: u16) -> ChildProcess {
    let mut cmd = Command::new("ip");
    cmd.env("RUST_LOG", "stamp_suite::congestion=debug")
        .args(["netns", "exec", &fx.ns_send, BIN])
        .args([
            "--remote-addr",
            &fx.reflector_v4().to_string(),
            "--remote-port",
            &fx.port().to_string(),
        ])
        .args([
            "--local-addr",
            &fx.sender_v4().to_string(),
            "--local-port",
            &port.to_string(),
        ])
        .args(["--output-format", "json", "--log-format", "json"])
        .args(["--hwtstamp", "off"])
        .args(["--count", "0", "--duration", "7", "--timeout", "1"])
        .args(["--cos", "--ecn", "2", "--send-delay", "8"])
        .args(["--ecn-max-delay", "64", "--ecn-recovery-step", "8"])
        .args(["--extra-padding", "512", "--reflected-control-count", "3"])
        .args(["--reflected-control-length", "1000"])
        .args(["--reflected-control-interval-ns", "1000000"]);
    ChildProcess::spawn(&mut cmd)
}

fn delivered(packets: &[CapturedPacket], window: &Window, from: u16, to: u16) -> Value {
    let mut sizes = BTreeMap::<usize, u64>::new();
    let mut marked = 0;
    let mut bytes = 0;
    for p in packets.iter().filter(|p| {
        p.src_port == from
            && p.dst_port == to
            && (u128::from(window.start_ns)..u128::from(window.end_ns)).contains(&p.ts_ns)
    }) {
        *sizes.entry(p.payload.len()).or_default() += 1;
        bytes += p.payload.len();
        marked += usize::from(p.ecn() == 3);
    }
    assert!(
        bytes > 0,
        "missing STAMP flow in the TCP window: {from} -> {to}"
    );
    let rate = bytes as f64 / window.seconds;
    json!({"payload_sizes": sizes, "ce": marked, "bytes_per_second": rate})
}

fn flow(
    output: std::process::Output,
    port: u16,
    fx: &NetnsFixture,
    packets: &[CapturedPacket],
    window: &Window,
) -> Value {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    let stats: Value = serde_json::from_slice(&output.stdout).unwrap();
    let median_ns = stats["median_rtt_ms"].as_f64().unwrap() * 1e6;
    assert!(median_ns > 0.0);
    let mut decisions = Vec::new();
    for line in stderr.lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        if event["target"] != "stamp_suite::congestion" {
            continue;
        }
        let mut fields = event["fields"].clone();
        let age = fields["probe_age_ns"].as_u64().unwrap();
        let delay = fields["decision_ns"].as_u64().unwrap();
        if fields["signal"] == "ce" && age != 0 {
            fields["delay_in_probe_rtts"] = json!(delay as f64 / age as f64);
        }
        fields["time"] = event["timestamp"].clone();
        fields["delay_in_median_rtts"] = json!(delay as f64 / median_ns);
        decisions.push(fields);
    }
    json!({"port":port, "summary":stats, "decisions":decisions,
        "forward":delivered(packets, window, port, fx.port()),
        "reverse":delivered(packets, window, fx.port(), port)})
}

fn verify(flow: &Value, direction: &str, opposite: &str) {
    let stats = &flow["summary"];
    let congestion = &stats["congestion"];
    let ecn = &stats["measurements"]["ecn"];
    let events = flow["decisions"].as_array().unwrap();
    let mut ce = 0;
    let mut ce_changes = 0;
    let mut loss_changes = 0;
    for event in events {
        let before = event["before_ns"].as_u64().unwrap();
        let after = event["after_ns"].as_u64().unwrap();
        assert!((BASE_NS..=CAP_NS).contains(&before));
        let probes = event["recent_probes"].as_u64().unwrap();
        let timeouts = event["recent_timeouts"].as_u64().unwrap();
        let srtt = event["srtt_ns"].as_u64().unwrap();
        assert!((1..=64).contains(&probes) && timeouts <= probes);
        assert!(srtt < 1_000_000_000);
        let floor = (srtt as f64 * (timeouts as f64 / probes as f64).sqrt()).ceil() as u64;
        let expected = if event["admitted"].as_bool().unwrap() {
            (2 * before).max(floor).min(CAP_NS)
        } else {
            before
        };
        assert_eq!(after, expected);
        match event["signal"].as_str().unwrap() {
            "ce" => {
                ce += 1;
                ce_changes += u64::from(after > before);
            }
            "timeout" => {
                assert!(timeouts > 0);
                assert_eq!(event["probe_age_ns"], 1_000_000_000);
                loss_changes += u64::from(after > before);
            }
            other => panic!("unexpected signal {other}"),
        }
    }
    assert!(ce_changes > 0, "no CE backoff for {direction}");
    assert!(
        loss_changes >= 2,
        "insufficient timeout response for {direction}"
    );
    assert!(stats["packets_lost"].as_u64().unwrap() >= loss_changes);
    assert!(
        stats["measurements"]["additional_replies"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(congestion["backoffs_applied"], ce_changes + loss_changes);
    assert_eq!(congestion["ce_replies"], ce);
    assert_eq!(ecn[direction]["ce_marked"], ce);
    assert_eq!(ecn[opposite]["ce_observed"], 0);
    assert!(
        flow[direction]["ce"].as_u64().unwrap() > 0,
        "no captured CE during competition"
    );
    assert_eq!(flow[opposite]["ce"], 0);
}

#[test]
#[ignore = "privileged netns tier: STAMP_NETNS_TESTS=1 + root"]
fn scenario_14_classic_ecn_bottleneck() {
    const NAME: &str = "14_classic_ecn_bottleneck";
    if let Err(e) = require_env() {
        return emit_skip(NAME, &e);
    }
    for (direction, opposite) in [("forward", "reverse"), ("reverse", "forward")] {
        let fx = match NetnsFixture::new() {
            Ok(fx) => fx,
            Err(e) => return emit_skip(NAME, &e),
        };
        let (link, destination) = if direction == "forward" {
            (
                Link {
                    tx: &fx.ns_send,
                    dev: &fx.veth_send,
                    rx: &fx.ns_refl,
                },
                fx.reflector_v4(),
            )
        } else {
            (
                Link {
                    tx: &fx.ns_refl,
                    dev: &fx.veth_refl,
                    rx: &fx.ns_send,
                },
                fx.sender_v4(),
            )
        };
        if let Err(e) = link.shape() {
            return emit_skip(NAME, &e);
        }
        let _reflector = fx
            .spawn_reflector(
                fx.reflector_v4().into(),
                &[
                    "--hwtstamp",
                    "off",
                    "--tlv-mode",
                    "echo",
                    "--reflected-control-max-count",
                    "3",
                ],
                BIN,
            )
            .unwrap();
        let (mut tx, mut rx) = link.tcp(destination);
        // Discard any queued bulk data when the measured transfer ends.
        // Otherwise TCP can keep the bottleneck busy well into the loss phase.
        socket2::SockRef::from(&tx)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        let capture = fx.start_sender_capture().unwrap();
        let stop = tx.try_clone().unwrap();
        let (baseline, shared, children) = thread::scope(|scope| {
            scope.spawn(move || {
                let payload = [0; 32 * 1024];
                while tx.write_all(&payload).is_ok() {}
            });
            let baseline = sample(&link, &mut rx);
            let children = PORTS.map(|port| sender(&fx, port));
            let shared = sample(&link, &mut rx);
            stop.shutdown(Shutdown::Both).unwrap();
            (baseline, shared, children)
        });
        drop(stop);
        drop(rx);
        // End contention and let clean exchanges restore the base interval
        // before isolating loss. No forced drops enter the TCP comparison.
        thread::sleep(Duration::from_millis(750));
        link.drop_all();
        let loss_start_ns = wall_ns();
        let results = children.map(|child| child.finish(Duration::from_secs(8)));
        let loss_queue = link
            .queues()
            .into_iter()
            .find(|q| q["kind"] == "netem")
            .unwrap();
        let dir = std::env::var_os("STAMP_NETNS_CAPTURE_DIR").map(PathBuf::from);
        let packets = capture.stop_to(dir.as_ref().map(|d| {
            std::fs::create_dir_all(d).unwrap();
            d.join(format!("classic-{direction}.pcap"))
        }));
        let flows = results
            .into_iter()
            .zip(PORTS)
            .map(|(output, port)| flow(output, port, &fx, &packets, &shared))
            .collect::<Vec<_>>();
        let ratio = shared.tcp_bytes_per_second / baseline.tcp_bytes_per_second;
        let stamp_rate: f64 = flows
            .iter()
            .map(|f| f[direction]["bytes_per_second"].as_f64().unwrap())
            .sum();
        let stamp_to_tcp = stamp_rate / shared.tcp_bytes_per_second;
        if let Some(dir) = dir {
            let evidence = json!({
                "direction": direction,
                "baseline": baseline,
                "shared": shared,
                "tcp_retained_fraction": ratio,
                "aggregate_stamp_to_tcp": stamp_to_tcp,
                "sessions": flows,
                "loss_start_ns": loss_start_ns,
                "loss_queue": loss_queue,
            });
            let path = dir.join(format!("classic-{direction}.json"));
            std::fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
        }
        eprintln!(
            "{direction} TCP baseline {:.0} B/s, shared {:.0} B/s, retained {ratio:.3}, STAMP/TCP {stamp_to_tcp:.3}",
            baseline.tcp_bytes_per_second, shared.tcp_bytes_per_second
        );
        assert!(loss_queue["drops"].as_u64().unwrap() > 0);
        for f in &flows {
            verify(f, direction, opposite);
        }
    }
    emit_pass(
        NAME,
        "both directions with competing TCP and two STAMP sessions",
    );
}
