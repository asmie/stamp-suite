//! Offline capacity report, exit codes and CLI isolation.
#[path = "common/child.rs"]
mod child;

use child::ChildProcess;
use serde_json::{json, Value};
use std::{
    process::{Command, Output},
    time::Duration,
};

const EXAMPLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/capacity.toml"
));

fn run(input: &str, extra: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("deployment.toml");
    std::fs::write(&path, input).unwrap();
    ChildProcess::spawn(
        Command::new(env!("CARGO_BIN_EXE_stamp-suite"))
            .arg("--check-capacity")
            .arg(path)
            .args(extra)
            .env("TOKIO_WORKER_THREADS", "2")
            .env_remove("STAMP_HMAC_KEY"),
    )
    .finish(Duration::from_secs(10))
}

fn report(input: &str, code: i32) -> Value {
    let output = run(input, &[]);
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn capacity_example_fits_exactly_in_both_directions() {
    let result = report(EXAMPLE, 0);
    assert_eq!(result["status"], "fits");
    assert_eq!(result["exceeded"], json!([]));
    assert_eq!(result["incomplete"], json!([]));
    let edge = &result["receivers"]["edge"];
    assert_eq!(
        edge["demand"],
        json!({
            "packets_per_second": 250, "bytes_per_second": 33600,
            "burst_packets": 6, "burst_bytes": 832,
        })
    );
    assert_eq!(
        edge["per_source"]["192.0.2.10"],
        json!({
            "tokens_per_second": 650, "burst_tokens": 14,
        })
    );
    assert_eq!(
        result["receivers"]["agent_a"]["demand"],
        json!({
            "packets_per_second": 600, "bytes_per_second": 153600,
            "burst_packets": 12, "burst_bytes": 3072,
        })
    );
}

#[test]
fn capacity_exit_codes_distinguish_excess_missing_and_invalid_input() {
    let result = report(
        &EXAMPLE.replace("burst_bytes = 320", "burst_bytes = 319"),
        1,
    );
    assert_eq!(result["status"], "exceeded");
    assert_eq!(
        result["exceeded"],
        json!([{
            "receiver": "agent_b", "metric": "burst_bytes", "required": 320, "limit": 319
        }])
    );
    let result = report(&EXAMPLE.replace("max_pps = 650", ""), 3);
    assert_eq!(result["status"], "incomplete");
    assert_eq!(
        result["incomplete"],
        json!(["missing receivers.edge.max_pps"])
    );
    for output in [run("unknown = 1", &[]), run(EXAMPLE, &["--is-reflector"])] {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}
