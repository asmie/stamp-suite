use super::*;

const EXAMPLE: &str = include_str!("../../examples/capacity.toml");

#[test]
fn aggregate_budgets_and_shared_reflector_bucket_are_checked_independently() {
    // Decrease every limit by one. Both processes fit individually.
    let input = EXAMPLE
        .replace("packets_per_second = 250", "packets_per_second = 249")
        .replace("bytes_per_second = 33600", "bytes_per_second = 33599")
        .replace("burst_packets = 6", "burst_packets = 5")
        .replace("burst_bytes = 832", "burst_bytes = 831")
        .replace("max_pps = 650", "max_pps = 649")
        .replace("reflector_rate_burst = 14", "reflector_rate_burst = 13")
        .replacen("192.0.2.10", "::ffff:192.0.2.10", 1);
    let report = check(&input).unwrap();
    assert_eq!(report.status, Status::Exceeded);
    assert_eq!(report.exceeded.len(), 6);
    for failure in report.exceeded {
        assert_eq!(failure.receiver, "edge");
        assert_eq!(failure.required, failure.limit + 1);
        assert_eq!(
            failure.source_ip.is_some(),
            matches!(failure.metric, "max_pps" | "reflector_rate_burst")
        );
    }

    // Different source addresses have separate token buckets but the same
    // receive budget. Splitting the source leaves all four aggregate failures.
    let split = check(&input.replace("::ffff:192.0.2.10", "2001:db8::1")).unwrap();
    assert_eq!(split.exceeded.len(), 4);
    assert!(split.exceeded.iter().all(|e| e.source_ip.is_none()));
}

#[test]
fn replies_from_multiple_flows_share_the_sender_receive_budget() {
    let report = check(&EXAMPLE.replace("sender = \"agent_b\"", "sender = \"agent_a\"")).unwrap();
    let demand = &report.receivers["agent_a"].demand;
    assert_eq!(demand.packets_per_second, 650);
    assert_eq!(demand.bytes_per_second, 161600);
    assert_eq!(demand.burst_packets, 14);
    assert_eq!(demand.burst_bytes, 3392);
    assert_eq!(report.exceeded.len(), 4);
    assert!(report.exceeded.iter().all(|e| e.receiver == "agent_a"));
}

#[test]
fn no_reply_still_costs_admission_and_zero_burst_uses_the_runtime_default() {
    let input = r#"
complete = true
[receivers.edge]
packets_per_second = 1
bytes_per_second = 92
burst_packets = 2
burst_bytes = 184
max_pps = 1
[[flow]]
sender = "one_way"
reflector = "edge"
source_ip = "2001:db8::2"
sessions = 1
probes_per_second = 1
burst_probes = 2
request_bytes = 92
replies_per_probe = 0
"#;
    let report = check(input).unwrap();
    assert_eq!(report.receivers.len(), 1);
    assert_eq!(report.exceeded.len(), 1);
    let failure = &report.exceeded[0];
    assert_eq!(failure.metric, "reflector_rate_burst");
    assert_eq!(failure.required, 2);
    assert_eq!(failure.limit, 1);
    let unlimited = input.replace("max_pps = 1", "max_pps = 0");
    assert_eq!(check(&unlimited).unwrap().status, Status::Fits);
    assert_eq!(
        check(&unlimited.replace("burst_bytes = 184", "burst_bytes = 0"))
            .unwrap()
            .status,
        Status::Exceeded
    );
    assert!(check(&input.replace("request_bytes = 92", "request_bytes = 91")).is_err());
}

#[test]
fn incomplete_inputs_cannot_produce_a_pass_or_hide_an_excess() {
    for input in [
        String::new(),
        "complete = true".to_owned(),
        EXAMPLE.replace("complete = true", ""),
        EXAMPLE.replace("max_pps = 650", ""),
        EXAMPLE.replace("burst_bytes = 320", ""),
        EXAMPLE.replace("sender = \"agent_b\"", "sender = \"missing\""),
    ] {
        let report = check(&input).unwrap();
        assert_eq!(report.status, Status::Incomplete);
        assert!(!report.incomplete.is_empty());
    }
    let input = EXAMPLE
        .replace("complete = true", "complete = false")
        .replace("max_pps = 650", "max_pps = 1");
    let report = check(&input).unwrap();
    assert_eq!(report.status, Status::Exceeded);
    assert!(!report.incomplete.is_empty());
    assert_eq!(report.exceeded.len(), 1);
}

#[test]
fn invalid_inputs_and_overflow_never_return_partial_totals() {
    for (from, to) in [
        ("burst_probes = 2", "burst_probes = 0"),
        ("sessions = 2", "sessions = 0"),
        ("probes_per_second = 100", "probes_per_second = 0"),
        ("192.0.2.10", "::"),
        ("request_bytes", "request_bits"),
        ("replies_per_probe = 3", "replies_per_probe = 0"),
        ("reply_bytes = 256", ""),
    ] {
        assert!(check(&EXAMPLE.replace(from, to)).is_err(), "{from}");
    }
    let input = EXAMPLE
        .replace("sessions = 2", "sessions = 4294967295")
        .replace("probes_per_second = 100", "probes_per_second = 4294967295");
    assert!(check(&input).err().unwrap().contains("overflow"));
    let mut total = Demand::default();
    total.add(u64::MAX, 1, 1).unwrap();
    assert!(total.add(1, 1, 1).is_none());
}

#[test]
fn shared_overflow_bucket_prevents_a_false_pass_at_high_source_counts() {
    let mut report = check(EXAMPLE).unwrap();
    let mut edge = report.receivers.remove("edge").unwrap();
    edge.per_source = (1..=RateLimiter::MAX_SOURCES)
        .map(|n| {
            (
                IpAddr::V6(std::net::Ipv6Addr::from(n as u128)),
                Tokens::default(),
            )
        })
        .collect();
    let mut exceeded = Vec::new();
    let mut incomplete = Vec::new();
    edge.compare("edge", &mut exceeded, &mut incomplete);
    assert!(incomplete.is_empty());
    edge.per_source
        .insert("192.0.2.1".parse().unwrap(), Tokens::default());
    edge.compare("edge", &mut exceeded, &mut incomplete);
    assert_eq!(incomplete.len(), 1);
    assert!(incomplete[0].contains("overflow bucket"));
    assert!(exceeded.is_empty());
}
