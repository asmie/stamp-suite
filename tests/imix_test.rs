//! Exercise the offline IMIX check through the binary, including JSON and exits.

#[path = "common/child.rs"]
mod child;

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
fn any_invalid_layout_fails_without_partial_output_or_live_fallback() {
    for (args, reason) in [
        (&["--imix", "128"][..], "--check-imix"),
        (
            &["--check-imix", "1500", "--imix", "IMIX-ba"],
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
