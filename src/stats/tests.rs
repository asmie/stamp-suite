#[test]
fn long_run_keeps_cumulative_moments_and_signed_owd() {
    let mut rtt = RttCollector::new();
    let mut owd = OwdCollector::new();
    for seq in 0..100_000 {
        rtt.record(RttSample {
            seq,
            rtt_ns: 1_000_000_000_000 + 2 * u64::from(seq % 2),
            ttl: 64,
        });
        owd.record(OwdSample {
            seq,
            forward_ns: if seq % 2 == 0 { i64::MIN } else { i64::MAX },
            reverse_ns: -7_777_777,
        });
    }
    let snapshot = rtt.snapshot(100_000, 0).with_owd(&owd);
    assert_eq!(snapshot.packets_received, 100_000);
    assert!((snapshot.avg_rtt_ms.unwrap() - 1_000_000.000_001).abs() < 1e-9);
    assert_eq!(rtt.jitter_ns(), Some(2));
    assert!((rtt.std_dev_ns().unwrap() - 1.0).abs() < 1e-12);
    let summary = snapshot.owd.as_ref().unwrap();
    assert_eq!(summary.samples, 100_000);
    assert_eq!(summary.forward_avg_ms, -0.000_000_5);
    assert_eq!(summary.reverse_avg_ms, -7.777_777);
    assert_eq!(summary.reverse_median_ms, -7.777_777);
    assert_eq!(
        serde_json::to_value(&snapshot).unwrap()["quantile_precision"]["exact_sample_limit"],
        4096
    );
}

#[test]
fn variance_preserves_small_spread_on_a_large_baseline() {
    let mut collector = RttCollector::new();
    for rtt_ns in [1_000_000_000_000, 1_000_000_000_002] {
        collector.record(RttSample {
            seq: 0,
            rtt_ns,
            ttl: 64,
        });
    }
    assert_eq!(collector.std_dev_ns(), Some(1.0));
}

#[test]
fn full_range_rtt_does_not_overflow_variance() {
    let mut collector = RttCollector::new();
    for rtt_ns in [u64::MAX, u64::MAX - 2] {
        collector.record(RttSample {
            seq: 0,
            rtt_ns,
            ttl: 64,
        });
    }
    assert_eq!(collector.std_dev_ns(), Some(1.0));
    assert_eq!(collector.jitter_ns(), Some(2));
}

use super::*;

#[test]
fn test_empty_collector() {
    let c = RttCollector::new();
    assert!(c.percentile_ns(50.0).is_none());
    assert!(c.jitter_ns().is_none());
    assert!(c.std_dev_ns().is_none());

    let snap = c.snapshot(0, 0);
    assert_eq!(snap.packets_sent, 0);
    assert_eq!(snap.packets_received, 0);
    assert!(snap.min_rtt_ms.is_none());
}

#[test]
fn test_single_sample() {
    let mut c = RttCollector::new();
    c.record(RttSample {
        seq: 0,
        rtt_ns: 1_000_000,
        ttl: 64,
    });

    assert_eq!(c.min_ns, Some(1_000_000));
    assert_eq!(c.max_ns, Some(1_000_000));
    assert!(c.jitter_ns().is_none()); // need at least 2 samples
    assert!(c.std_dev_ns().is_none()); // need at least 2 samples
    assert_eq!(c.percentile_ns(50.0), Some(1_000_000));

    let snap = c.snapshot(1, 0);
    assert_eq!(snap.packets_received, 1);
    assert!((snap.min_rtt_ms.unwrap() - 1.0).abs() < 0.001);
}

#[test]
fn test_multi_samples() {
    let mut c = RttCollector::new();
    // 1ms, 2ms, 3ms, 4ms, 5ms
    for i in 1..=5 {
        c.record(RttSample {
            seq: i,
            rtt_ns: i as u64 * 1_000_000,
            ttl: 64,
        });
    }

    assert_eq!(c.min_ns, Some(1_000_000));
    assert_eq!(c.max_ns, Some(5_000_000));

    // Jitter: mean of |2-1|, |3-2|, |4-3|, |5-4| = mean of 1,1,1,1 = 1ms
    assert_eq!(c.jitter_ns(), Some(1_000_000));

    // Median of [1,2,3,4,5] = 3
    assert_eq!(c.percentile_ns(50.0), Some(3_000_000));

    // Std dev
    let sd = c.std_dev_ns().unwrap();
    assert!(sd > 0.0);

    let snap = c.snapshot(5, 0);
    assert_eq!(snap.packets_sent, 5);
    assert_eq!(snap.packets_received, 5);
    assert_eq!(snap.packets_lost, 0);
    assert!((snap.loss_percent - 0.0).abs() < 0.01);
    assert!((snap.avg_rtt_ms.unwrap() - 3.0).abs() < 0.001);
}

#[test]
fn test_percentiles() {
    let mut c = RttCollector::new();
    for i in 1..=100 {
        c.record(RttSample {
            seq: i,
            rtt_ns: i as u64 * 1000,
            ttl: 64,
        });
    }
    // P0 = 1000, P50 ~= 50500, P95 ~= 95000, P99 ~= 99000, P100 = 100000
    assert_eq!(c.percentile_ns(0.0), Some(1000));
    assert_eq!(c.percentile_ns(100.0), Some(100_000));
}

#[test]
fn test_snapshot_loss_percent() {
    let c = RttCollector::new();
    let snap = c.snapshot(10, 3);
    assert!((snap.loss_percent - 30.0).abs() < 0.01);
}

#[test]
fn test_stats_text_format() {
    let snap = StatsSnapshot {
        target: None,
        quantile_precision: QuantilePrecision::default(),
        measurements: None,
        packets_sent: 10,
        packets_received: 8,
        packets_lost: 2,
        loss_percent: 20.0,
        min_rtt_ms: Some(1.0),
        max_rtt_ms: Some(5.0),
        avg_rtt_ms: Some(3.0),
        median_rtt_ms: Some(3.0),
        p95_rtt_ms: Some(4.5),
        p99_rtt_ms: Some(4.9),
        jitter_ms: Some(0.5),
        std_dev_ms: Some(1.2),
        owd: None,
        access_report: None,
        congestion: None,
        ber: None,
    };
    check_sender_render(&snap, OutputFormat::Text);
}

#[test]
fn test_stats_json_format() {
    let snap = StatsSnapshot {
        target: None,
        quantile_precision: QuantilePrecision::default(),
        measurements: None,
        packets_sent: 10,
        packets_received: 8,
        packets_lost: 2,
        loss_percent: 20.0,
        min_rtt_ms: Some(1.0),
        max_rtt_ms: Some(5.0),
        avg_rtt_ms: Some(3.0),
        median_rtt_ms: Some(3.0),
        p95_rtt_ms: Some(4.5),
        p99_rtt_ms: Some(4.9),
        jitter_ms: Some(0.5),
        std_dev_ms: Some(1.2),
        owd: None,
        access_report: None,
        congestion: None,
        ber: None,
    };
    check_sender_render(&snap, OutputFormat::Json);
}

#[test]
fn test_stats_csv_format() {
    let snap = StatsSnapshot {
        target: None,
        quantile_precision: QuantilePrecision::default(),
        measurements: None,
        packets_sent: 10,
        packets_received: 8,
        packets_lost: 2,
        loss_percent: 20.0,
        min_rtt_ms: Some(1.0),
        max_rtt_ms: Some(5.0),
        avg_rtt_ms: Some(3.0),
        median_rtt_ms: Some(3.0),
        p95_rtt_ms: Some(4.5),
        p99_rtt_ms: Some(4.9),
        jitter_ms: Some(0.5),
        std_dev_ms: Some(1.2),
        owd: None,
        access_report: None,
        congestion: None,
        ber: None,
    };
    check_sender_render(&snap, OutputFormat::Csv);
}

fn base_snapshot() -> StatsSnapshot {
    StatsSnapshot {
        target: None,
        quantile_precision: QuantilePrecision::default(),
        measurements: None,
        packets_sent: 10,
        packets_received: 8,
        packets_lost: 2,
        loss_percent: 20.0,
        min_rtt_ms: Some(1.0),
        max_rtt_ms: Some(5.0),
        avg_rtt_ms: Some(3.0),
        median_rtt_ms: Some(3.0),
        p95_rtt_ms: Some(4.5),
        p99_rtt_ms: Some(4.9),
        jitter_ms: Some(0.5),
        std_dev_ms: Some(1.2),
        owd: None,
        access_report: None,
        congestion: None,
        ber: None,
    }
}

#[test]
fn test_access_report_outcome_display() {
    assert_eq!(
        AccessReportOutcome::Acknowledged.to_string(),
        "acknowledged"
    );
    assert_eq!(AccessReportOutcome::Pending.to_string(), "pending");
    assert_eq!(
        AccessReportOutcome::Aborted.to_string(),
        "aborted (retries exhausted)"
    );
}

#[test]
fn test_with_access_report_attaches_summary() {
    let snap = base_snapshot().with_access_report(Some(AccessReportSummary {
        outcome: AccessReportOutcome::Acknowledged,
        retransmissions: 0,
    }));
    let ar = snap.access_report.expect("summary attached");
    assert_eq!(ar.outcome, AccessReportOutcome::Acknowledged);
    assert_eq!(ar.retransmissions, 0);
}

#[test]
fn test_with_access_report_none_is_noop() {
    let snap = base_snapshot().with_access_report(None);
    assert!(snap.access_report.is_none());
}

#[test]
fn test_stats_text_format_includes_access_report() {
    for (outcome, retransmissions) in [
        (AccessReportOutcome::Acknowledged, 0),
        (AccessReportOutcome::Acknowledged, 2),
        (AccessReportOutcome::Pending, 1),
        (AccessReportOutcome::Aborted, 4),
    ] {
        let snap = base_snapshot().with_access_report(Some(AccessReportSummary {
            outcome,
            retransmissions,
        }));
        check_sender_render(&snap, OutputFormat::Text);
        check_sender_render(&snap, OutputFormat::Json);
        check_sender_render(&snap, OutputFormat::Csv);
    }
}

#[test]
fn test_stats_json_serializes_access_report_fields() {
    let snap = base_snapshot().with_access_report(Some(AccessReportSummary {
        outcome: AccessReportOutcome::Aborted,
        retransmissions: 4,
    }));
    let json = serde_json::to_string(&snap).unwrap();
    assert!(json.contains("\"access_report\""));
    assert!(json.contains("\"aborted\""));
    assert!(json.contains("\"retransmissions\":4"));
}

#[test]
fn test_stats_json_omits_access_report_when_none() {
    let snap = base_snapshot();
    let json = serde_json::to_string(&snap).unwrap();
    assert!(!json.contains("access_report"));
}

#[test]
fn test_stats_csv_includes_access_report_columns() {
    let snap = base_snapshot().with_access_report(Some(AccessReportSummary {
        outcome: AccessReportOutcome::Pending,
        retransmissions: 1,
    }));
    check_sender_render(&snap, OutputFormat::Csv);
}

// ===== Congestion response (draft-ietf-bpm-stamp-cos-ecn-00 §3.4) =====

fn sample_congestion() -> CongestionSummary {
    CongestionSummary {
        ce_replies: 3,
        backoffs_applied: 2,
        current_interval_ms: 200.0,
        max_interval_reached_ms: 400.0,
        base_interval_ms: 100.0,
    }
}

#[test]
fn test_with_congestion_attaches_summary() {
    let snap = base_snapshot().with_congestion(Some(sample_congestion()));
    let c = snap.congestion.expect("summary attached");
    assert_eq!(c.ce_replies, 3);
    assert_eq!(c.backoffs_applied, 2);
    assert!((c.current_interval_ms - 200.0).abs() < f64::EPSILON);
}

#[test]
fn test_with_congestion_none_is_noop() {
    let snap = base_snapshot().with_congestion(None);
    assert!(snap.congestion.is_none());
}

#[test]
fn test_stats_text_format_includes_congestion() {
    let snap = base_snapshot().with_congestion(Some(sample_congestion()));
    check_sender_render(&snap, OutputFormat::Text);
    check_sender_render(&snap, OutputFormat::Json);
    check_sender_render(&snap, OutputFormat::Csv);
}

#[test]
fn test_stats_json_serializes_congestion_fields() {
    let snap = base_snapshot().with_congestion(Some(sample_congestion()));
    let json = serde_json::to_string(&snap).unwrap();
    assert!(json.contains("\"congestion\""));
    assert!(json.contains("\"ce_replies\":3"));
    assert!(json.contains("\"backoffs_applied\":2"));
}

#[test]
fn test_stats_json_omits_congestion_when_none() {
    let snap = base_snapshot();
    let json = serde_json::to_string(&snap).unwrap();
    assert!(!json.contains("congestion"));
}

#[test]
fn test_stats_csv_includes_congestion_columns() {
    let snap = base_snapshot().with_congestion(Some(sample_congestion()));
    check_sender_render(&snap, OutputFormat::Csv);
}

#[test]
fn test_stats_json_none_fields() {
    let snap = StatsSnapshot {
        target: None,
        quantile_precision: QuantilePrecision::default(),
        measurements: None,
        packets_sent: 5,
        packets_received: 0,
        packets_lost: 5,
        loss_percent: 100.0,
        min_rtt_ms: None,
        max_rtt_ms: None,
        avg_rtt_ms: None,
        median_rtt_ms: None,
        p95_rtt_ms: None,
        p99_rtt_ms: None,
        jitter_ms: None,
        std_dev_ms: None,
        owd: None,
        access_report: None,
        congestion: None,
        ber: None,
    };
    check_sender_render(&snap, OutputFormat::Json);
}

#[test]
fn test_reflector_stats_text() {
    let stats = ReflectorStats {
        ber: None,
        total_packets_received: 100,
        total_packets_reflected: 98,
        total_packets_dropped: 2,
        reply_queue_rejected: 0,
        queued_replies_cancelled: 0,
        active_sessions: 1,
        uptime_seconds: 60.0,
        sessions: vec![ClientSessionStats {
            client: "127.0.0.1:12345".to_string(),
            local: "127.0.0.1:862".to_string(),
            ssid: 42,
            sender_micro_session_id: None,
            packets_received: 100,
            packets_transmitted: 98,
        }],
    };
    check_reflector_render(&stats, OutputFormat::Text);
}

#[test]
fn test_reflector_stats_json() {
    let stats = ReflectorStats {
        ber: None,
        total_packets_received: 100,
        total_packets_reflected: 98,
        total_packets_dropped: 2,
        reply_queue_rejected: 0,
        queued_replies_cancelled: 0,
        active_sessions: 1,
        uptime_seconds: 60.0,
        sessions: vec![],
    };
    check_reflector_render(&stats, OutputFormat::Json);
}

#[test]
fn test_reflector_stats_csv() {
    let stats = ReflectorStats {
        ber: None,
        total_packets_received: 100,
        total_packets_reflected: 98,
        total_packets_dropped: 2,
        reply_queue_rejected: 0,
        queued_replies_cancelled: 0,
        active_sessions: 1,
        uptime_seconds: 60.0,
        sessions: vec![],
    };
    check_reflector_render(&stats, OutputFormat::Csv);
}

#[test]
fn reflector_ber_shutdown_reports_include_exclusion_only_intervals() {
    let counters = crate::receiver::ReflectorCounters::new();
    counters.record_ber_request(true, None);
    let mut stats = build_reflector_stats(1, 0, 0, vec![], 0, 0.1);
    stats.ber = counters.ber_summary();
    let render = |format| {
        let mut bytes = vec![];
        stats.write_report(&mut bytes, format).unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let text = render(OutputFormat::Text);
    assert!(text.contains("measurement_point=session_reflector"));
    assert!(text.contains("valid_samples=0 excluded_samples=1"));
    assert!(text.contains("BER=n/a packet_error_ratio=n/a"));
    assert!(!text.contains("Reverse"));
    let json: serde_json::Value = serde_json::from_str(&render(OutputFormat::Json)).unwrap();
    let csv = csv_report(&render(OutputFormat::Csv));
    let ber: serde_json::Value = serde_json::from_str(&csv["ber"]).unwrap();
    assert_eq!(ber, json["ber"]);
    assert_eq!(ber["requests_received"], 1);
    assert_eq!(ber["intervals"][0]["forward"]["excluded_samples"], 1);
    assert!(ber["forward"]["bit_error_ratio"].is_null());
}

#[test]
fn test_build_reflector_stats() {
    let summaries = vec![
        (
            "127.0.0.1:1001".parse::<SocketAddr>().unwrap().into(),
            50u32,
            48u32,
        ),
        (
            "127.0.0.1:1002".parse::<SocketAddr>().unwrap().into(),
            30u32,
            30u32,
        ),
    ];
    let stats = build_reflector_stats(80, 78, 2, summaries, 2, 120.5);
    assert_eq!(stats.total_packets_received, 80);
    assert_eq!(stats.total_packets_reflected, 78);
    assert_eq!(stats.total_packets_dropped, 2);
    assert_eq!(stats.active_sessions, 2);
    assert_eq!(stats.sessions.len(), 2);
}

// -----------------------------------------------------------------------
// Successive RTT variation and percentile edge cases.

/// Empty collector: percentile_ns over any p must return None, never
/// panic with a sort-empty / index-out-of-bounds.
#[test]
fn test_percentile_empty_set_returns_none_for_any_p() {
    let c = RttCollector::new();
    for p in [0.0, 50.0, 99.0, 100.0, -10.0, 200.0, f64::NAN] {
        assert!(
            c.percentile_ns(p).is_none(),
            "percentile_ns({p}) on empty collector must be None"
        );
    }
}

/// Single sample: successive variation and std_dev need two samples. Our
/// implementation returns None for both rather than 0 or NaN.
#[test]
fn test_single_sample_jitter_and_stddev_undefined() {
    let mut c = RttCollector::new();
    c.record(RttSample {
        seq: 0,
        rtt_ns: 5_000_000,
        ttl: 64,
    });
    assert_eq!(
        c.jitter_ns(),
        None,
        "successive RTT variation requires ≥ 2 samples"
    );
    assert_eq!(
        c.std_dev_ns(),
        None,
        "std dev requires ≥ 2 samples for the n-1 (or n) denominator"
    );
}

/// Zero-jitter sequence: 10 identical RTTs produce jitter = 0 and
/// std_dev = 0 exactly (no floating-point drift).
#[test]
fn test_zero_jitter_constant_rtts() {
    let mut c = RttCollector::new();
    for i in 0..10 {
        c.record(RttSample {
            seq: i,
            rtt_ns: 5_000_000,
            ttl: 64,
        });
    }
    assert_eq!(c.jitter_ns(), Some(0));
    let sd = c.std_dev_ns().expect("std dev defined for ≥ 2 samples");
    assert!(
        sd.abs() < 1e-3,
        "constant RTTs must produce std_dev = 0 (got {sd})"
    );
}

/// Negative-skew sequence: RTTs that decrease across the window. Mean
/// successive RTT variation uses |Δ| so the result must be positive and equal to
/// the abs-difference mean.
#[test]
fn test_negative_skew_jitter_uses_abs_diff() {
    let mut c = RttCollector::new();
    // RTTs: 5, 4, 3, 2, 1 ms. |Δ| sequence: 1,1,1,1 → jitter = 1 ms.
    for i in (1..=5).rev() {
        c.record(RttSample {
            seq: 6 - i,
            rtt_ns: i as u64 * 1_000_000,
            ttl: 64,
        });
    }
    assert_eq!(c.jitter_ns(), Some(1_000_000));
    assert_eq!(c.min_ns, Some(1_000_000));
    assert_eq!(c.max_ns, Some(5_000_000));
}

/// Percentile at p=0 and p=100 must be min and max respectively.
/// Percentile at fractional p (e.g. 37.5) must not panic.
#[test]
fn test_percentile_boundary_values() {
    let mut c = RttCollector::new();
    for i in 1..=10 {
        c.record(RttSample {
            seq: i,
            rtt_ns: i as u64 * 1000,
            ttl: 64,
        });
    }
    assert_eq!(c.percentile_ns(0.0), Some(1000));
    assert_eq!(c.percentile_ns(100.0), Some(10_000));
    // Out-of-range p: implementation clamps to last index, must not
    // panic.
    let _ = c.percentile_ns(150.0);
    let _ = c.percentile_ns(-25.0);
    // Fractional p: rounds to nearest index.
    let p375 = c
        .percentile_ns(37.5)
        .expect("must be defined for 10 samples");
    assert!((1000..=10_000).contains(&p375));
}

/// Alternating high/low RTTs produce mean |Δ| = (h - l). The classic
/// "telecoms jitter" testcase.
#[test]
fn test_alternating_jitter() {
    let mut c = RttCollector::new();
    let pattern = [10_000_000u64, 1_000_000, 10_000_000, 1_000_000];
    for (i, &rtt) in pattern.iter().enumerate() {
        c.record(RttSample {
            seq: i as u32,
            rtt_ns: rtt,
            ttl: 64,
        });
    }
    // |Δ| sequence: 9_000_000, 9_000_000, 9_000_000 → mean 9 ms.
    assert_eq!(c.jitter_ns(), Some(9_000_000));
}

/// Two-sample std dev must be defined (boundary case for the n ≥ 2
/// check) and equal half the absolute difference (population formula).
#[test]
fn test_two_sample_std_dev_defined() {
    let mut c = RttCollector::new();
    c.record(RttSample {
        seq: 0,
        rtt_ns: 1_000_000,
        ttl: 64,
    });
    c.record(RttSample {
        seq: 1,
        rtt_ns: 3_000_000,
        ttl: 64,
    });
    // Population variance of {1e6, 3e6} = ((1e6-2e6)^2 + (3e6-2e6)^2)/2 = 1e12
    // → std_dev = 1e6.
    let sd = c.std_dev_ns().expect("defined for 2 samples");
    assert!(
        (sd - 1_000_000.0).abs() < 1.0,
        "expected ~1e6 ns std dev, got {sd}"
    );
}

/// Large RTT samples (seconds, so billions of ns) must not overflow the
/// u128 accumulators. Pins numerical stability.
#[test]
fn test_large_rtt_no_overflow() {
    let mut c = RttCollector::new();
    // 1000 samples of 3 seconds each, accumulated as u128 ns.
    for i in 0..1000 {
        c.record(RttSample {
            seq: i,
            rtt_ns: 3_000_000_000,
            ttl: 64,
        });
    }
    assert_eq!(c.jitter_ns(), Some(0));
    assert_eq!(c.std_dev_ns(), Some(0.0));
    let snap = c.snapshot(1000, 0);
    assert!(
        (snap.avg_rtt_ms.unwrap() - 3000.0).abs() < 0.001,
        "expected ~3000ms avg, got {:?}",
        snap.avg_rtt_ms
    );
}

/// Percentile on a single-sample collector must return that sample for
/// every valid p (no off-by-one in the index calculation).
#[test]
fn test_single_sample_percentile_returns_that_sample() {
    let mut c = RttCollector::new();
    c.record(RttSample {
        seq: 0,
        rtt_ns: 7_777_777,
        ttl: 64,
    });
    for p in [0.0, 25.0, 50.0, 95.0, 99.0, 100.0] {
        assert_eq!(c.percentile_ns(p), Some(7_777_777));
    }
}

/// Loss percent edge case: zero packets sent → no division-by-zero,
/// no NaN in the loss_percent field. The snapshot uses `packets_sent.max(1)`
/// internally; verify it produces 0.0.
#[test]
fn test_snapshot_zero_sent_zero_loss() {
    let c = RttCollector::new();
    let snap = c.snapshot(0, 0);
    assert!(snap.loss_percent.is_finite());
    assert!((snap.loss_percent - 0.0).abs() < 0.01);
}

// -----------------------------------------------------------------------
// One-way delay aggregation.

#[test]
fn owd_empty_summary_is_none() {
    assert!(OwdCollector::new().summary().is_none());
}

#[test]
fn owd_records_forward_and_reverse() {
    let mut c = OwdCollector::new();
    // forward: 1,2,3 ms; reverse: 4,5,6 ms
    for i in 0..3 {
        c.record(OwdSample {
            seq: i,
            forward_ns: (i as i64 + 1) * 1_000_000,
            reverse_ns: (i as i64 + 4) * 1_000_000,
        });
    }
    let s = c.summary().expect("summary present");
    assert_eq!(s.samples, 3);
    assert!((s.forward_min_ms - 1.0).abs() < 1e-9);
    assert!((s.forward_avg_ms - 2.0).abs() < 1e-9);
    assert!((s.forward_max_ms - 3.0).abs() < 1e-9);
    assert!((s.forward_median_ms - 2.0).abs() < 1e-9);
    assert!((s.reverse_min_ms - 4.0).abs() < 1e-9);
    assert!((s.reverse_avg_ms - 5.0).abs() < 1e-9);
    assert!((s.reverse_max_ms - 6.0).abs() < 1e-9);
    assert!((s.reverse_median_ms - 5.0).abs() < 1e-9);
}

#[test]
fn owd_preserves_negative_offset() {
    // Unsynchronised clocks can yield a negative one-way delay; it must be
    // preserved (not clamped to zero) so the directional asymmetry shows.
    let mut c = OwdCollector::new();
    c.record(OwdSample {
        seq: 0,
        forward_ns: -2_000_000,
        reverse_ns: 8_000_000,
    });
    let s = c.summary().unwrap();
    assert!((s.forward_min_ms - (-2.0)).abs() < 1e-9);
    assert!((s.forward_avg_ms - (-2.0)).abs() < 1e-9);
}

#[test]
fn owd_summary_attaches_to_snapshot() {
    let mut owd = OwdCollector::new();
    owd.record(OwdSample {
        seq: 0,
        forward_ns: 1_000_000,
        reverse_ns: 2_000_000,
    });
    let snap = RttCollector::new().snapshot(1, 0).with_owd(&owd);
    assert!(snap.owd.is_some());
    // Without samples, with_owd leaves it None (does not attach).
    let empty = RttCollector::new()
        .snapshot(0, 0)
        .with_owd(&OwdCollector::new());
    assert!(empty.owd.is_none());
}

// Parse quoted CSV fields independently of the renderer, including JSON cells.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = vec![];
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut field)),
            _ => field.push(c),
        }
    }
    assert!(!quoted, "unterminated CSV quote");
    fields.push(field);
    fields
}

fn csv_report(text: &str) -> std::collections::HashMap<String, String> {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let keys = csv_fields(lines[0]);
    let values = csv_fields(lines[1]);
    assert_eq!(keys.len(), values.len());
    keys.into_iter().zip(values).collect()
}

fn check_sender_render(snap: &StatsSnapshot, format: OutputFormat) {
    let mut bytes = Vec::new();
    snap.write_report(&mut bytes, format, false, true).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    match format {
        OutputFormat::Text => {
            assert!(text.contains(&format!("Packets sent: {}\n", snap.packets_sent)));
            assert!(text.contains(&format!("Packets received: {}\n", snap.packets_received)));
            if let Some(ar) = snap.access_report {
                assert!(text.contains(&format!(
                    "{} (retransmissions={})",
                    ar.outcome, ar.retransmissions
                )));
            } else {
                assert!(!text.contains("Access Report"));
            }
            if let Some(c) = snap.congestion {
                assert!(text.contains(&format!(
                    "ce_replies={} backoffs_applied={}",
                    c.ce_replies, c.backoffs_applied
                )));
            } else {
                assert!(!text.contains("Congestion response"));
            }
        }
        OutputFormat::Json => {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["type"], "summary");
            assert_eq!(value["packets_sent"], snap.packets_sent);
            assert_eq!(value["packets_received"], snap.packets_received);
            assert_eq!(value["packets_lost"], snap.packets_lost);
            if let Some(ar) = snap.access_report {
                assert_eq!(value["access_report"]["outcome"], ar.outcome.as_str());
                assert_eq!(
                    value["access_report"]["retransmissions"],
                    ar.retransmissions
                );
            } else {
                assert!(value.get("access_report").is_none());
            }
            if let Some(c) = snap.congestion {
                assert_eq!(value["congestion"]["ce_replies"], c.ce_replies);
                assert_eq!(value["congestion"]["backoffs_applied"], c.backoffs_applied);
            } else {
                assert!(value.get("congestion").is_none());
            }
            if snap.min_rtt_ms.is_none() {
                assert!(value["min_rtt_ms"].is_null());
            }
        }
        OutputFormat::Csv => {
            let cells = csv_report(&text);
            assert_eq!(cells["packets_sent"], snap.packets_sent.to_string());
            assert_eq!(cells["packets_lost"], snap.packets_lost.to_string());
            if let Some(ar) = snap.access_report {
                assert_eq!(cells["access_report_outcome"], ar.outcome.as_str());
                assert_eq!(
                    cells["access_report_retransmissions"],
                    ar.retransmissions.to_string()
                );
            } else {
                assert!(cells["access_report_outcome"].is_empty());
            }
            if let Some(c) = snap.congestion {
                assert_eq!(cells["congestion_ce_replies"], c.ce_replies.to_string());
                assert_eq!(
                    cells["congestion_backoffs_applied"],
                    c.backoffs_applied.to_string()
                );
            } else {
                assert!(cells["congestion_ce_replies"].is_empty());
            }
        }
    }
}

fn check_reflector_render(stats: &ReflectorStats, format: OutputFormat) {
    let mut bytes = Vec::new();
    stats.write_report(&mut bytes, format).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    match format {
        OutputFormat::Text => {
            assert!(text.contains(&format!(
                "Total packets received: {}\n",
                stats.total_packets_received
            )));
            assert!(text.contains(&format!(
                "Total packets reflected: {}\n",
                stats.total_packets_reflected
            )));
            assert!(text.contains(&format!("Active sessions: {}\n", stats.active_sessions)));
        }
        OutputFormat::Json => {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(
                value["total_packets_received"],
                stats.total_packets_received
            );
            assert_eq!(
                value["total_packets_reflected"],
                stats.total_packets_reflected
            );
            assert_eq!(value["active_sessions"], stats.active_sessions);
            assert_eq!(
                value["sessions"].as_array().unwrap().len(),
                stats.sessions.len()
            );
        }
        OutputFormat::Csv => {
            let cells = csv_report(&text);
            assert_eq!(cells.contains_key("ber"), stats.ber.is_some());
            assert_eq!(
                cells["total_received"],
                stats.total_packets_received.to_string()
            );
            assert_eq!(
                cells["total_reflected"],
                stats.total_packets_reflected.to_string()
            );
            assert_eq!(cells["active_sessions"], stats.active_sessions.to_string());
        }
    }
}

#[tokio::test]
async fn output_pressure_is_bounded_and_flush_has_a_deadline() {
    struct GatedWriter {
        started: Option<std::sync::mpsc::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl std::io::Write for GatedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(started) = self.started.take() {
                started.send(()).unwrap();
                self.release.recv().unwrap();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (started, waiting) = std::sync::mpsc::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let output = StatsOutput::with_writer(
        OutputFormat::Json,
        GatedWriter {
            started: Some(started),
            release: gate,
        },
        std::time::Duration::from_millis(30),
    )
    .unwrap();
    output.print_interim(base_snapshot()).unwrap();
    waiting
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    for _ in 0..100 {
        output.print_interim(base_snapshot()).unwrap();
    }
    assert_eq!(output.queue.capacity(), 0);
    assert_eq!(output.queue.max_capacity(), 8);
    output
        .print_interim_with(|| panic!("a full queue must not construct a snapshot"))
        .unwrap();
    let result = output.print_final(base_snapshot()).await;
    release.send(()).unwrap();
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(output.print_interim(base_snapshot()).is_err());
}

#[tokio::test]
async fn output_failure_is_returned_without_panicking() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let output = StatsOutput::with_writer(OutputFormat::Text, Closed, OUTPUT_TIMEOUT).unwrap();
    assert_eq!(
        output
            .print_final(base_snapshot())
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert!(output.flush().await.is_err());
}

#[tokio::test]
async fn shared_output_preserves_final_order_and_one_csv_header() {
    #[derive(Clone)]
    struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = Buffer(Default::default());
    let output =
        StatsOutput::with_writer(OutputFormat::Csv, buffer.clone(), OUTPUT_TIMEOUT).unwrap();
    let second = output.clone();
    output
        .print_interim(base_snapshot().with_target(Some("first".into())))
        .unwrap();
    second
        .print_interim(base_snapshot().with_target(Some("second".into())))
        .unwrap();
    output
        .print_final(base_snapshot().with_target(Some("first-final".into())))
        .await
        .unwrap();
    second
        .print_final(base_snapshot().with_target(Some("second-final".into())))
        .await
        .unwrap();
    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 5);
    assert!(lines[0].starts_with("target,packets_sent,"));
    for (line, target) in lines[1..]
        .iter()
        .zip(["first", "second", "first-final", "second-final"])
    {
        assert_eq!(csv_fields(line)[0], target);
    }
}

#[test]
fn ect1_feedback_uses_existing_report_containers() {
    let mut ecn = EcnSummary::new(1, Some(1));
    ecn.ect1_feedback = Some(Ect1FeedbackSummary {
        timeout_secs: 5,
        unchanged: 4,
        ce_marked: 2,
        bleaching: 1,
        remarked: 3,
        unavailable: 6,
        missing: 7,
    });
    let snap = RttCollector::new()
        .snapshot(23, 0)
        .with_measurements(MeasurementSummary {
            ecn: Some(ecn),
            ..MeasurementSummary::default()
        });
    let report = |format| {
        let mut bytes = Vec::new();
        snap.write_report(&mut bytes, format, false, true).unwrap();
        String::from_utf8(bytes).unwrap()
    };
    assert!(report(OutputFormat::Text).contains(
        "ECT(1) forward feedback per probe (timeout 5 s): 4 unchanged, 2 CE, 1 bleached, 3 ECT(0), 6 unavailable, 7 missing"
    ));
    let json: serde_json::Value = serde_json::from_str(&report(OutputFormat::Json)).unwrap();
    let csv = report(OutputFormat::Csv);
    let cells = csv_report(&csv);
    let measurements: serde_json::Value = serde_json::from_str(&cells["measurements"]).unwrap();
    let f = &measurements["ecn"]["ect1_feedback"];
    assert_eq!(f, &json["measurements"]["ecn"]["ect1_feedback"]);
    assert_eq!(f["ce_marked"], 2);
    assert_eq!(f["missing"], 7);
}

#[test]
fn ecn_observations_use_existing_report_containers() {
    let mut ecn = EcnSummary::new(2, None);
    ecn.requested_dscp = 46;
    ecn.replies = 2;
    ecn.unavailable_cos = 2;
    ecn.reply_ip_ecn = [0, 0, 0, 1];
    ecn.unavailable_reply_ip_ecn = 1;
    ecn.reverse_unknown = 2;
    for direction in [&mut ecn.forward, &mut ecn.reverse] {
        direction.unknown = 2;
        direction.unknown_reasons.cos_unavailable = 2;
    }
    ecn.reverse.unknown_reasons.cos_unavailable = 1;
    ecn.reverse.unknown_reasons.reflector_marking_unavailable = 1;
    let snap = RttCollector::new()
        .snapshot(2, 0)
        .with_measurements(MeasurementSummary {
            ecn: Some(ecn),
            ..MeasurementSummary::default()
        });
    let mut text = Vec::new();
    snap.write_report(&mut text, OutputFormat::Text, false, true)
        .unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("DSCP requested 46, configured egress unknown"));
    assert!(text.contains("requested 2, configured egress unknown"));
    assert!(text.contains("reverse comparable 0, unknown 2"));
    assert!(text.contains("ECN forward: 0 comparable, 2 unknown"));
    assert!(text.contains("ECN reverse unknown reasons: CoS unavailable 1"));
    assert!(text.contains("reflector marking unavailable 1"));
    assert!(text.contains("RPE [legacy/unknown, marking unavailable, Not-ECT fallback, applied]"));
    let mut json = Vec::new();
    snap.write_report(&mut json, OutputFormat::Json, false, true)
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let mut csv = Vec::new();
    snap.write_report(&mut csv, OutputFormat::Csv, false, true)
        .unwrap();
    let csv = String::from_utf8(csv).unwrap();
    let cells = csv_report(&csv);
    let measurements: serde_json::Value = serde_json::from_str(&cells["measurements"]).unwrap();
    assert_eq!(measurements["ecn"], json["measurements"]["ecn"]);
    assert_eq!(measurements["ecn"]["requested_dscp"], 46);
    assert_eq!(
        measurements["ecn"]["configured_egress_dscp"],
        serde_json::Value::Null
    );
    assert_eq!(measurements["ecn"]["reverse_unknown"], 2);
    assert_eq!(
        measurements["ecn"]["forward"]["unknown_reasons"]["cos_unavailable"],
        2
    );
    assert_eq!(measurements["ecn"]["reverse"]["unknown"], 2);
    assert_eq!(
        measurements["ecn"]["reverse"]["unknown_reasons"]["reflector_marking_unavailable"],
        1
    );
    let absent = serde_json::to_value(MeasurementSummary::default()).unwrap();
    assert!(absent.get("ecn").is_none());
}

#[test]
fn ecn_directional_report_preserves_transition_matrix_and_outcome_labels() {
    let mut ecn = EcnSummary::new(2, Some(2));
    ecn.requested_dscp = 46;
    ecn.configured_egress_dscp = Some(46);
    ecn.replies = 4;
    ecn.usable_cos = 4;
    ecn.received_ec2 = [1; 4];
    ecn.reply_ip_ecn = [1; 4];
    ecn.echoed_ec1 = [0, 0, 4, 0];
    ecn.rpe = [0, 0, 0, 4];
    ecn.rpd = [4, 0, 0, 0];
    ecn.reverse_comparable = 4;
    ecn.forward = EcnDirectionSummary {
        comparable: 4,
        unchanged: 1,
        bleaching: 1,
        ce_marked: 1,
        remarked: 1,
        ce_observed: 1,
        transitions: [[0; 4], [0; 4], [1; 4], [0; 4]],
        ..EcnDirectionSummary::default()
    };
    ecn.reverse = ecn.forward.clone();
    let snap = RttCollector::new()
        .snapshot(4, 0)
        .with_measurements(MeasurementSummary {
            ecn: Some(ecn),
            ..MeasurementSummary::default()
        });
    let mut text = Vec::new();
    snap.write_report(&mut text, OutputFormat::Text, false, true)
        .unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("DSCP requested 46, configured egress 46"));
    for direction in ["forward", "reverse"] {
        assert!(text.contains(&format!("ECN {direction}: 4 comparable, 0 unknown; 1 unchanged, 1 bleaching, 1 ECT-to-CE, 1 other remarking; 1 observed CE")));
    }
    let mut json = Vec::new();
    snap.write_report(&mut json, OutputFormat::Json, false, true)
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let mut csv = Vec::new();
    snap.write_report(&mut csv, OutputFormat::Csv, false, true)
        .unwrap();
    let cells = csv_report(&String::from_utf8(csv).unwrap());
    let measurements: serde_json::Value = serde_json::from_str(&cells["measurements"]).unwrap();
    assert_eq!(measurements["ecn"], json["measurements"]["ecn"]);
    assert_eq!(
        measurements["ecn"]["reverse"]["transitions"][2],
        serde_json::json!([1, 1, 1, 1])
    );
    assert_eq!(measurements["ecn"]["configured_egress_dscp"], 46);
    assert_eq!(measurements["ecn"]["forward"]["bleaching"], 1);
    assert_eq!(measurements["ecn"]["forward"]["ce_marked"], 1);
}

#[test]
fn ipv6_ext_control_uses_existing_report_containers_only_when_requested() {
    let absent = serde_json::to_value(MeasurementSummary::default()).unwrap();
    assert!(absent.get("ipv6_ext_control").is_none());
    assert!(absent.get("reply_ipv6_headers").is_none());
    let snap = RttCollector::new()
        .snapshot(5, 0)
        .with_measurements(MeasurementSummary {
            reply_ipv6_headers: Some(ReplyIpv6HeadersSummary {
                with_headers: 1,
                empty: 3,
                unavailable: 1,
                destination_options: 1,
                last: Some(vec![ReplyIpv6Header {
                    kind: 60,
                    next_header: 17,
                    length: 8,
                    option_types: vec![30],
                    routing_type: None,
                }]),
                ..Default::default()
            }),
            ipv6_ext_control: Some(Ipv6ExtControlSummary {
                replies: 5,
                clear: 1,
                cannot_add: 2,
                unrecognized: 0,
                missing: 1,
                unusable: 1,
            }),
            ..Default::default()
        });
    let render = |format| {
        let mut out = Vec::new();
        snap.write_report(&mut out, format, false, true).unwrap();
        String::from_utf8(out).unwrap()
    };
    assert!(render(OutputFormat::Text)
        .contains("1 clear, 2 cannot add, 0 unrecognized, 1 missing, 1 unusable"));
    let json: serde_json::Value = serde_json::from_str(&render(OutputFormat::Json)).unwrap();
    let csv = render(OutputFormat::Csv);
    let measurements: serde_json::Value =
        serde_json::from_str(&csv_report(&csv)["measurements"]).unwrap();
    assert_eq!(
        measurements["ipv6_ext_control"],
        json["measurements"]["ipv6_ext_control"]
    );
    assert_eq!(measurements["ipv6_ext_control"]["cannot_add"], 2);
    assert_eq!(
        measurements["reply_ipv6_headers"],
        json["measurements"]["reply_ipv6_headers"]
    );
    assert_eq!(measurements["reply_ipv6_headers"]["last"][0]["kind"], 60);
    assert!(render(OutputFormat::Text).contains("kind=60 length=8 next=17 options=[30]"));
}

#[test]
fn imix_report_formats_agree_and_ordinary_runs_omit_the_field() {
    let ordinary = base_snapshot().with_measurements(MeasurementSummary::default());
    let json = serde_json::to_value(&ordinary).unwrap();
    assert!(json["measurements"].get("imix").is_none());

    let mut imix = ImixSummary::new(&"IMIX-b".parse().unwrap());
    let payload = std::num::NonZeroU16::new(82).unwrap();
    imix.request(Some(128));
    imix.sent(payload, true);
    imix.lost(payload);
    imix.request(Some(128));
    imix.send_failures = 1;
    let snapshot = base_snapshot().with_measurements(MeasurementSummary {
        imix: Some(Box::new(imix)),
        ..Default::default()
    });
    let render = |format| {
        let mut bytes = vec![];
        snapshot
            .write_report(&mut bytes, format, true, true)
            .unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let json: serde_json::Value = serde_json::from_str(&render(OutputFormat::Json)).unwrap();
    let csv = csv_report(&render(OutputFormat::Csv));
    let measurements: serde_json::Value = serde_json::from_str(&csv["measurements"]).unwrap();
    assert_eq!(measurements["imix"], json["measurements"]["imix"]);
    assert_eq!(measurements["imix"]["requested"]["128"], 2);
    assert_eq!(measurements["imix"]["payloads"]["82"]["lost"], 1);
    assert_eq!(measurements["imix"]["send_failures"], 1);
    let text = render(OutputFormat::Text);
    assert!(text.contains("Requested Ethernet frame 128 bytes  attempts=2"));
    assert!(text.contains("UDP payload 82 bytes  sent=1  received=0  lost=1  pending=0"));
}
