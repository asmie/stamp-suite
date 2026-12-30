//! Exercise IMIX sizing and live packet selection through the binary, including JSON and exits.

#[path = "common/child.rs"]
mod child;
#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
#[path = "common/reflector.rs"]
mod reflector;

use child::ChildProcess;
use serde_json::{json, Value};
use std::{
    process::{Command, Output},
    time::Duration,
};

fn run(args: &[&str]) -> Output {
    ChildProcess::spawn(
        Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
            .args(args)
            .env("TOKIO_WORKER_THREADS", "2")
            .env_remove("STAMP_HMAC_KEY"),
    )
    .finish(Duration::from_secs(10))
}

fn report(args: &[&str]) -> Value {
    let output = run(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn genome_accounts_for_tags_and_groups_only_equivalent_targets() {
    let result = report(&[
        "--check-imix",
        "1500",
        "--imix",
        "IMIX-bz",
        "--imix-vlan-tags",
        "1",
        "--remote-addr",
        "192.0.2.1,2001:db8::1,192.0.2.2",
    ]);
    assert_eq!(result["ip_mtu"], 1500);
    assert_eq!(result["vlan_tags"], 1);
    let layouts = result["layouts"].as_array().unwrap();
    assert_eq!(layouts.len(), 2);
    assert_eq!(layouts[0]["targets"], json!(["192.0.2.1", "192.0.2.2"]));
    assert_eq!(layouts[1]["targets"], json!(["2001:db8::1"]));
    for (layout, overhead) in layouts.iter().zip([28, 48]) {
        let steps = &layout["steps"];
        assert_eq!(steps[0]["payload_bytes"], 128 - 22 - overhead);
        assert_eq!(steps[0]["padding_bytes"], 128 - 22 - overhead - 44 - 4);
        assert_eq!(steps[1]["requested_bytes"], 1522);
        assert_eq!(steps[1]["payload_bytes"], 1500 - overhead);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn ipv6_attached_header_and_reflection_reserve_separate_space() {
    let result = report(&[
        "--check-imix",
        "1500",
        "--imix",
        "IMIX-z",
        "--remote-addr",
        "2001:db8::1",
        "--attach-ext-hdr",
        "hbh",
        "--reflected-fixed-hdr",
    ]);
    let step = &result["layouts"][0]["steps"][0];
    assert_eq!(step["payload_bytes"], 1500 - 40 - 8 - 8);
    // STAMP base, Type 14, automatic Type 13 and the padding header.
    assert_eq!(step["padding_bytes"], 1444 - 44 - (4 + 40) - (4 + 8) - 4);
}

#[test]
fn weighted_toml_checks_signed_dynamic_fields_without_reading_key_or_sending() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("mix.toml");
    std::fs::write(
        &file,
        "imix = '256:7,512:3'\nimix_seed = 0\nauth_mode = 'A'\nhmac_key_file = 'missing.key'",
    )
    .unwrap();
    let result = report(&[
        "--check-imix",
        "1500",
        "--config",
        file.to_str().unwrap(),
        "--access-report",
        "1",
        "--direct-measurement",
        "--micro-session-id",
        "3",
        "--reflected-control-count",
        "2",
        "--reflected-control-length",
        "1024",
    ]);
    let layouts = result["layouts"].as_array().unwrap();
    assert_eq!(layouts.len(), 2);
    for (layout, access_report) in layouts.iter().zip([false, true]) {
        assert_eq!(layout["access_report"], access_report);
        assert_eq!(layout["seed"], 0);
        let steps = &layout["steps"];
        assert_eq!(steps.as_array().unwrap().len(), 2);
        // Base, signature, padding header, Direct Measurement, Type 12, MSID.
        let fixed = 112 + 20 + 4 + 16 + 16 + 8 + if access_report { 8 } else { 0 };
        assert_eq!(steps[0]["weight"], 7);
        assert_eq!(steps[0]["padding_bytes"], 256 - fixed);
        assert_eq!(steps[1]["weight"], 3);
        assert_eq!(steps[1]["padding_bytes"], 512 - fixed);
    }
}

#[test]
fn ordered_sizes_preserve_base_only_and_empty_padding_with_signing_disabled() {
    let result = report(&[
        "--check-imix",
        "1500",
        "--imix",
        "44,48,44",
        "--hmac-key-file",
        "missing.key",
        "--tlv-hmac",
        "off",
    ]);
    let steps = &result["layouts"][0]["steps"];
    assert_eq!(steps.as_array().unwrap().len(), 3);
    assert!(steps[0]["padding_bytes"].is_null());
    assert_eq!(steps[1]["padding_bytes"], 0);
    assert_eq!(steps[2], steps[0]);
}

#[test]
fn any_invalid_layout_fails_without_partial_output() {
    for (args, reason) in [
        (
            &["--check-imix", "1500", "--imix", "IMIX-ba"][..],
            "minimum is 90",
        ),
        (
            &[
                "--check-imix",
                "1500",
                "--imix",
                "1472",
                "-r",
                "192.0.2.1,2001:db8::1",
            ],
            "2001:db8::1",
        ),
        (
            &[
                "--check-imix",
                "1500",
                "--imix",
                "48",
                "--access-report",
                "1",
            ],
            "with Access Report",
        ),
        (
            &[
                "--check-imix",
                "1500",
                "--imix",
                "48",
                "--hmac-key-file",
                "missing.key",
            ],
            "at least 68",
        ),
    ] {
        let output = run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(output.stdout.is_empty());
        assert!(stderr.contains(reason), "{stderr}");
    }
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use std::net::UdpSocket;

    fn receiver() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    }

    fn send(socket: &UdpSocket, count: usize, extra: &[&str]) -> Output {
        let port = socket.local_addr().unwrap().port().to_string();
        let count = count.to_string();
        let mut args = vec![
            "--remote-addr",
            "127.0.0.1",
            "--remote-port",
            &port,
            "--count",
            &count,
            "--timeout",
            "0",
            "--send-delay",
            "1ms",
            "--hwtstamp",
            "off",
        ];
        args.extend_from_slice(extra);
        run(&args)
    }

    fn capture(socket: &UdpSocket, count: usize, extra: &[&str]) -> Vec<usize> {
        let output = send(socket, count, extra);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut wire = [0; 2048];
        (0..count)
            .map(|seq| {
                let (len, _) = socket.recv_from(&mut wire).unwrap();
                assert_eq!(wire[..4], (seq as u32).to_be_bytes());
                len
            })
            .collect()
    }

    #[test]
    fn ordered_and_tagged_genomes_repeat_at_exact_wire_lengths() {
        let socket = receiver();
        assert_eq!(
            capture(
                &socket,
                7,
                &["--imix", "44,48,513", "--destination-pps", "1000"]
            ),
            [44, 48, 513, 44, 48, 513, 44]
        );
        assert_eq!(
            capture(&socket, 4, &["--imix", "IMIX-bc", "--imix-vlan-tags", "1"]),
            [78, 206, 78, 206]
        );
    }

    #[test]
    fn genome_reports_requested_frames_and_final_udp_losses() {
        let output = send(
            &receiver(),
            5,
            &[
                "--imix",
                "IMIX-bcb",
                "--imix-vlan-tags",
                "1",
                "--max-pending-probes",
                "2",
                "--output-format",
                "json",
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        let imix = &summary["measurements"]["imix"];
        assert_eq!(imix["requested_unit"], "ethernet_frame");
        assert_eq!(imix["requested"], json!({"128": 3, "256": 2}));
        assert_eq!(
            imix["payloads"],
            json!({
                "78": {"sent": 3, "received": 0, "lost": 3, "pending": 0},
                "206": {"sent": 2, "received": 0, "lost": 2, "pending": 0}
            })
        );
        assert_eq!(summary["measurements"]["pending_evictions"], 3);
        assert_eq!(summary["packets_lost"], 5);
        assert_eq!(imix["mtu_refusals"], 0);
        assert_eq!(imix["send_failures"], 0);
    }

    #[test]
    fn zero_copy_requests_count_sends_without_losses() {
        let output = send(
            &receiver(),
            3,
            &[
                "--imix",
                "128,256",
                "--reflected-control-count",
                "0",
                "--output-format",
                "json",
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["packets_lost"], 0);
        assert_eq!(
            summary["measurements"]["imix"]["payloads"],
            json!({
                "128": {"sent": 2, "received": 0, "lost": 0, "pending": 0},
                "256": {"sent": 1, "received": 0, "lost": 0, "pending": 0}
            })
        );
    }

    #[test]
    fn weighted_toml_replays_across_schedules_and_ephemeral_ports() {
        let socket = receiver();
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("mix.toml");
        std::fs::write(&config, "imix = '128:1,256:2,512:1'\nimix_seed = 42").unwrap();
        let sequence = |schedule| {
            capture(
                &socket,
                40,
                &[
                    "--config",
                    config.to_str().unwrap(),
                    "--send-schedule",
                    schedule,
                ],
            )
        };
        let first = sequence("periodic");
        assert!(first.iter().all(|n| [128, 256, 512].contains(n)));
        assert!(first.windows(2).any(|w| w[0] != w[1]));
        assert_eq!(first, sequence("poisson"));
    }

    #[test]
    #[cfg(any(feature = "ttl-nix", not(feature = "ttl-pnet")))]
    fn authenticated_echo_accepts_base_empty_padding_and_full_padding() {
        let auth = ["-A", "A", "--hmac-key", "abababababababababababababababab"];
        let mut command = reflector::Reflector::command("127.0.0.1");
        command.args(auth).args(["--tlv-mode", "echo"]);
        let peer = reflector::Reflector::spawn(command).unwrap();
        let port = peer.address.port().to_string();
        let mut args = auth.to_vec();
        args.extend([
            "--remote-addr",
            "127.0.0.1",
            "--remote-port",
            &port,
            "--imix",
            "112,136,333",
            "--count",
            "6",
            "--send-delay",
            "10ms",
            "--timeout",
            "1",
            "--hwtstamp",
            "off",
            "--output-format",
            "json",
        ]);
        let output = run(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let summary = stdout
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|row| row["type"] == "summary")
            .unwrap();
        assert_eq!(summary["packets_sent"], 6);
        assert_eq!(summary["packets_received"], 6, "{summary}");
        let imix = &summary["measurements"]["imix"];
        assert_eq!(imix["requested_unit"], "udp_payload");
        for size in ["112", "136", "333"] {
            assert_eq!(imix["requested"][size], 2);
            assert_eq!(
                imix["payloads"][size],
                json!({
                    "sent": 2, "received": 2, "lost": 0, "pending": 0
                })
            );
        }
    }

    #[test]
    fn access_report_retry_uses_the_next_size_and_preserves_report_bytes() {
        let socket = receiver();
        let output = send(
            &socket,
            2,
            &[
                "--imix",
                "128,144,160",
                "--access-report",
                "1",
                "--access-report-timeout",
                "1",
                "--access-report-retries",
                "1",
                "--output-format",
                "json",
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        let imix = &summary["measurements"]["imix"];
        assert_eq!(imix["requested"], json!({"128": 1, "144": 1, "160": 1}));
        assert_eq!(imix["payloads"]["160"]["sent"], 1);
        let mut wire = [0; 512];
        let mut report = [0; 8];
        for expected in [128, 144, 160] {
            let (len, _) = socket.recv_from(&mut wire).unwrap();
            assert_eq!(len, expected);
            match len {
                128 => {
                    assert_eq!(wire[45], 6);
                    report.copy_from_slice(&wire[44..52]);
                }
                144 => assert_eq!(wire[45], 1),
                _ => assert_eq!(wire[44..52], report),
            }
        }
    }

    #[test]
    fn invalid_later_size_aborts_before_first_send() {
        let socket = receiver();
        let output = send(&socket, 1, &["--imix", "128,45"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("IMIX entry 2"));
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
