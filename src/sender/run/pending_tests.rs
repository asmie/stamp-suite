use super::*;
use clap::Parser;

async fn run(limit: u32, timeout: u8) -> (SenderRun, UdpSocket) {
    run_with(limit, timeout, &[]).await
}

async fn run_with(limit: u32, timeout: u8, extra: &[&str]) -> (SenderRun, UdpSocket) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let args = [
        "test",
        "--local-addr",
        "127.0.0.1",
        "--local-port",
        "0",
        "--remote-addr",
        "127.0.0.1",
        "--remote-port",
        &peer.local_addr().unwrap().port().to_string(),
        "--max-pending-probes",
        &limit.to_string(),
        "--timeout",
        &timeout.to_string(),
        "--hwtstamp",
        "off",
        "--count",
        "1",
    ];
    let conf = Configuration::parse_from(args.into_iter().chain(extra.iter().copied()));
    conf.validate().unwrap();
    (
        SenderRun::open(
            Arc::new(conf),
            SenderObservers::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap(),
        peer,
    )
}

fn record(run: &mut SenderRun, seq: u32, time: Instant) {
    run.record_sent(
        seq,
        time,
        generate_timestamp(ClockFormat::NTP),
        None,
        UNAUTH_BASE_SIZE,
    );
}

#[tokio::test]
async fn type12_single_copy_timeout_bounds_pacing_without_changing_loss_policy() {
    for (timeout, args, wait_secs) in [
        (0, &["--reflected-control-count", "3"][..], Some(3)),
        (2, &["--reflected-control-count", "3"], Some(2)),
        (2, &["--reflected-control-count", "0"], None),
        (2, &[], None),
    ] {
        let (mut sender, _peer) = run_with(1, timeout, args).await;
        let before = Instant::now();
        record(&mut sender, 1, before);
        let Some(seconds) = wait_secs else {
            assert!(sender.pacing_deadline().is_none());
            continue;
        };
        let gap = Duration::from_secs(seconds);
        let deadline = sender.pacing_deadline().unwrap();
        assert!((before + gap..=Instant::now() + gap).contains(&deadline));
        sender.expire_at(deadline);
        assert_eq!(sender.pending.contains_key(&1), timeout == 0);
        assert_eq!(sender.packets_lost, u64::from(timeout != 0));
    }
}

#[tokio::test]
async fn type12_single_copy_rejects_an_older_answer_and_shutdown_interrupts_the_wait() {
    let (mut sender, _peer) = run_with(2, 0, &["--reflected-control-count", "3"]).await;
    let now = Instant::now();
    // With no timed expiry, a probe can still be pending after its
    // three-second pacing limit. Its first valid reply belongs to it alone.
    record(&mut sender, 1, now - Duration::from_secs(4));
    record(&mut sender, 2, now);
    let end = sender.pacing_deadline().unwrap();
    reply(&mut sender, 1, true);
    assert_eq!(sender.packets_received, 1);
    assert_eq!(sender.pacing_deadline(), Some(end));

    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    let mut timeline = SendTimeline::new(now.into(), 0, None);
    let gap = Duration::ZERO;
    let wait = timeline.after_probe(gap, tokio::time::Instant::now);
    let stop = sender.shutdown.clone();
    let receive = sender.receive_until(
        wait.deadline,
        Wait::NextSend {
            timeline: &mut timeline,
            gap,
            interval: sender.send_interval(),
        },
        &output,
    );
    tokio::pin!(receive);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut receive)
            .await
            .is_err()
    );
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(1), receive)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn classic_timeouts_share_the_ce_window_across_sweeps_and_sequence_wrap() {
    for limit in [0, 8] {
        let (mut sender, _peer) =
            run_with(limit, 1, &["--cos", "--ecn", "2", "--send-delay", "100"]).await;
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        record(&mut sender, u32::MAX, at(0));
        record(&mut sender, 0, at(1));
        sender.congestion.as_mut().unwrap().on_ce(at(0), at(2));
        record(&mut sender, 1, at(3));
        record(&mut sender, 2, at(4));
        sender.expire_at(at(1000)); // covered by CE
        assert_eq!(sender.send_interval(), Duration::from_millis(200));
        sender.expire_at(at(1003)); // both covered and fresh expirations
        assert_eq!(sender.packets_lost, 3);
        assert_eq!(sender.send_interval(), Duration::from_millis(400));
        sender.expire_at(at(1004)); // covered by the previous timeout
        assert_eq!(sender.packets_lost, 4);
        let state = sender.congestion.as_mut().unwrap();
        state.on_ce(at(4), at(1005));
        state.on_clean(at(900), at(1006), true);
        assert_eq!(state.summary().ce_replies, 2);
        assert_eq!(state.summary().backoffs_applied, 2);
        assert_eq!(state.summary().current_interval_ms, 400.0);
    }
}

#[tokio::test]
async fn classic_loss_requires_an_expected_reply_and_a_real_deadline() {
    for (timeout, args) in [
        (0, &["--cos", "--ecn", "2"][..]),
        (1, &["--cos", "--ecn", "1"]),
        (1, &["--cos", "--ecn", "2", "--return-path-cc", "0"]),
        (
            1,
            &["--cos", "--ecn", "2", "--reflected-control-count", "0"],
        ),
    ] {
        let (mut sender, _peer) = run_with(1, timeout, args).await;
        let start = Instant::now();
        record(&mut sender, 0, start);
        sender.expire_at(start + Duration::from_secs(2));
        let state = sender.congestion.as_ref().unwrap().summary();
        assert_eq!(state.backoffs_applied, 0, "{args:?}");
        assert_eq!(state.ce_replies, 0);
    }
    let (mut sender, _peer) = run_with(1, 1, &["--cos", "--ecn", "2", "--send-delay", "1"]).await;
    let start = Instant::now();
    let state = sender.congestion.as_mut().unwrap();
    for _ in 0..3 {
        state.on_first_reply(start - Duration::from_millis(80), start);
    }
    record(&mut sender, 0, start);
    record(&mut sender, 0, start); // sequence reuse
    record(&mut sender, 1, start); // local cap
    sender.expire_at(start + Duration::from_millis(999));
    assert_eq!(sender.packets_lost, 2);
    assert_eq!(sender.pending_evictions, 2);
    assert_eq!(sender.snapshot().congestion.unwrap().backoffs_applied, 0);
    sender.expire_at(start + Duration::from_secs(1));
    assert_eq!(sender.packets_lost, 3);
    assert_eq!(sender.snapshot().congestion.unwrap().backoffs_applied, 1);
    // Only the real expiry enters the rate estimate (80 ms × sqrt(1/4)).
    assert_eq!(sender.send_interval(), Duration::from_millis(40));
}

#[tokio::test]
async fn timeout_at_send_deadline_extends_the_draw_even_without_a_monitor_wakeup() {
    let (mut sender, _peer) = run_with(0, 1, &["--cos", "--ecn", "2", "--send-delay", "100"]).await;
    record(&mut sender, 0, Instant::now() - Duration::from_secs(1));
    let start = tokio::time::Instant::now();
    let mut timeline = SendTimeline::new(start, 0, None);
    let gap = Duration::from_millis(37);
    let interval = sender.send_interval();
    timeline.after_probe(gap, || start);
    let mut wait = Wait::NextSend {
        timeline: &mut timeline,
        gap,
        interval,
    };
    assert!(!sender.finish_wait(&wait));
    if let Wait::NextSend {
        timeline,
        gap,
        interval,
    } = &mut wait
    {
        let updated = timeline.back_off(gap, interval, sender.send_interval());
        assert_eq!(updated.deadline, start + Duration::from_millis(74));
    }
    assert!(sender.finish_wait(&wait));
    assert_eq!(sender.packets_lost, 1);
}

fn reply(run: &mut SenderRun, seq: u32, valid_ssid: bool) {
    let now = generate_timestamp(ClockFormat::NTP);
    let mut bytes = [0; 44];
    bytes[..4].copy_from_slice(&seq.to_be_bytes());
    bytes[4..12].copy_from_slice(&now.to_be_bytes());
    bytes[13] = 1;
    bytes[14..16].copy_from_slice(&(if valid_ssid { 42u16 } else { 43 }).to_be_bytes());
    bytes[16..24].copy_from_slice(&now.to_be_bytes());
    bytes[24..28].copy_from_slice(&seq.to_be_bytes());
    bytes[37] = 1;
    if let Some(packet) = run
        .pending
        .get(&seq)
        .or_else(|| run.measurements.probe(seq))
    {
        bytes[28..36].copy_from_slice(&packet.wire_timestamp.to_be_bytes());
    }
    run.recv_buf[..44].copy_from_slice(&bytes);
    let out = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    run.on_reply(&out, 44, None, None);
}

#[tokio::test]
async fn sustained_loss_bounds_both_pending_structures_without_timed_expiry() {
    let (mut sender, _peer) = run(7, 0).await;
    #[derive(Default)]
    struct Losses(std::sync::atomic::AtomicU64);
    impl SenderObserver for Losses {
        fn probes_lost(&self, count: u32) {
            self.0
                .fetch_add(u64::from(count), std::sync::atomic::Ordering::Relaxed);
        }
    }
    let losses = Arc::new(Losses::default());
    sender.observers.push(losses.clone());
    let start = Instant::now();
    for seq in 0..100_000 {
        record(
            &mut sender,
            seq,
            start + Duration::from_nanos(u64::from(seq)),
        );
        assert!(sender.pending.len() <= 7);
        assert_eq!(sender.pending.index_lens().0, sender.pending.len());
        assert_eq!(sender.pending.index_lens().1, sender.pending.len());
    }
    sender.expire_at(start + Duration::from_secs(1_000_000));
    assert_eq!(sender.pending.len(), 7);
    assert!((sender.pending.deadline_len() == 0));
    assert_eq!(sender.pending_evictions, 99_993);
    assert_eq!(sender.packets_lost, 99_993);
    let stats = sender
        .run(&crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap())
        .await
        .unwrap();
    assert_eq!(stats.packets_sent, 100_000);
    assert_eq!(stats.packets_lost, 100_000);
    assert_eq!(losses.0.load(std::sync::atomic::Ordering::Relaxed), 100_000);
    assert_eq!(
        stats.measurements.as_ref().unwrap().pending_high_watermark,
        7
    );
    assert_eq!(stats.measurements.as_ref().unwrap().pending_probes, 7);
}

#[tokio::test]
async fn replies_release_slots_but_invalid_and_late_or_duplicate_replies_do_not() {
    let (mut sender, _peer) = run(2, 0).await;
    sender.expected_ssid = Some(42);
    let start = Instant::now();
    for seq in 1..=3 {
        record(&mut sender, seq, start);
    }
    reply(&mut sender, 3, false);
    assert_eq!(sender.pending.len(), 2);
    assert_eq!(sender.pending.index_lens().0, 2);
    reply(&mut sender, 1, true); // retained measurement history, retired pending context
    let out = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    sender.on_reply(&out, 44, None, None); // exact duplicate bytes
    assert_eq!(sender.packets_received, 0);
    assert_eq!(sender.pending.index_lens().0, 2);
    reply(&mut sender, 2, true);
    assert_eq!(sender.packets_received, 1);
    assert_eq!(sender.pending.index_lens().0, 1);
    record(&mut sender, 4, Instant::now());
    assert_eq!(sender.pending_evictions, 1);
    assert!(sender.pending.contains_key(&3) && sender.pending.contains_key(&4));
    let stats = sender.snapshot();
    let measurements = stats.measurements.unwrap();
    assert_eq!(measurements.late_replies, 1);
    assert_eq!(measurements.duplicate_replies, 1);
    assert_eq!(measurements.pending_probes, 2);
    assert_eq!(measurements.pending_evictions, 1);
    assert_eq!(stats.packets_lost, 1);
}

#[tokio::test]
async fn short_reply_cannot_consume_pending_state_or_read_previous_buffer_bytes() {
    let (mut sender, _peer) = run(2, 0).await;
    record(&mut sender, 0, Instant::now());
    record(&mut sender, 99, Instant::now());
    sender.recv_buf[24..28].copy_from_slice(&99u32.to_be_bytes());
    let out = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    sender.on_reply(&out, 0, None, None);
    assert!(sender.pending.contains_key(&0) && sender.pending.contains_key(&99));
    assert_eq!(sender.pending.index_lens().0, 2);
    assert_eq!(sender.measurements.snapshot().mismatched_replies, 1);
    reply(&mut sender, 0, true);
    assert!(!sender.pending.contains_key(&0));
    assert_eq!(sender.pending.index_lens().0, 1);
    assert_eq!(sender.pending.oldest_seq().unwrap(), 99);
}

#[tokio::test]
async fn wrap_and_reused_sequences_keep_the_order_and_loss_accounting_consistent() {
    let (mut sender, _peer) = run(2, 0).await;
    let start = Instant::now();
    record(&mut sender, u32::MAX - 1, start);
    record(&mut sender, u32::MAX, start);
    record(&mut sender, 0, start);
    assert!(!sender.pending.contains_key(&(u32::MAX - 1)));
    assert!(sender.pending.contains_key(&u32::MAX) && sender.pending.contains_key(&0));
    record(&mut sender, 1, start);
    assert!(sender.pending.contains_key(&0) && sender.pending.contains_key(&1));
    assert!(!sender.pending.contains_key(&u32::MAX));
    record(&mut sender, 1, start);
    assert_eq!(sender.pending.index_lens().0, 2);
    assert_eq!(sender.pending_evictions, 3);
    assert_eq!(sender.packets_lost, 3);
    assert_eq!(sender.pending.newest_ordinal().unwrap(), 5);
    assert_eq!(sender.pending.index_lens().1, 2);
}

#[tokio::test]
async fn bounded_expiry_only_expires_retained_generations_at_their_actual_deadline() {
    let (mut sender, _peer) = run(2, 1).await;
    let start = Instant::now();
    record(&mut sender, 5, start);
    record(&mut sender, 6, start + Duration::from_millis(1));
    record(&mut sender, 7, start + Duration::from_millis(2));
    sender.expire_at(start + Duration::from_secs(1));
    assert_eq!(sender.pending.len(), 2);
    sender.expire_at(start + Duration::from_millis(1001));
    assert_eq!(sender.pending.len(), 1);
    assert!(sender.pending.contains_key(&7));
    sender.expire_at(start + Duration::from_millis(1002));
    assert!(sender.pending.is_empty() && (sender.pending.index_lens().0 == 0));
    assert!((sender.pending.index_lens().1 == 0));
    assert!((sender.pending.deadline_len() == 0));
    assert_eq!(sender.packets_lost, 3);
    assert_eq!(sender.pending_evictions, 1);
}

#[tokio::test]
async fn default_retention_stays_unlimited_and_stale_expiry_cannot_remove_a_reused_sequence() {
    let (mut sender, _peer) = run(0, 0).await;
    for seq in 0..5000 {
        record(&mut sender, seq, Instant::now());
    }
    assert_eq!(sender.pending.len(), 5000);
    assert!((sender.pending.index_lens().0 == 0) && (sender.pending.deadline_len() == 0));
    assert_eq!(sender.pending_evictions, 0);
    let (mut sender, _peer) = run(0, 1).await;
    let start = Instant::now();
    record(&mut sender, 5, start);
    record(&mut sender, 5, start + Duration::from_millis(500));
    sender.expire_at(start + Duration::from_secs(1));
    assert!(sender.pending.contains_key(&5));
    sender.expire_at(start + Duration::from_millis(1500));
    assert!(sender.pending.is_empty());
    assert_eq!(sender.packets_lost, 2);
    assert_eq!(sender.pending_evictions, 1);
}

#[tokio::test]
async fn retention_pressure_is_visible_in_text_json_and_existing_csv_measurements_column() {
    let (mut sender, _peer) = run(1, 0).await;
    record(&mut sender, 1, Instant::now());
    record(&mut sender, 2, Instant::now());
    let stats = sender.snapshot();
    for format in [
        crate::stats::OutputFormat::Text,
        crate::stats::OutputFormat::Json,
        crate::stats::OutputFormat::Csv,
    ] {
        let mut bytes = Vec::new();
        stats.write_report(&mut bytes, format, false, true).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        match format {
            crate::stats::OutputFormat::Text => {
                assert!(text.contains("1 retired as lost (not timed expiry)"))
            }
            crate::stats::OutputFormat::Json => {
                let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(json["measurements"]["pending_limit"], 1);
                assert_eq!(json["measurements"]["pending_evictions"], 1);
            }
            crate::stats::OutputFormat::Csv => {
                assert!(text.contains("\"\"pending_evictions\"\":1"))
            }
        }
    }
}

#[tokio::test]
async fn destination_pacing_groups_only_matching_ips_and_obeys_duration() {
    let args = ["--reflected-control-count", "2"];
    let (a, _a) = run_with(1, 3, &args).await;
    let (mut b, _b) = run_with(1, 3, &args).await;
    let (mut c, _c) = run_with(1, 3, &args).await;
    let (d, _d) = run_with(1, 3, &[]).await;
    let (e, _e) = run_with(1, 3, &["--reflected-control-count", "0"]).await;
    // Only the group key needs a mapped address. Keep the fixture sockets IPv4.
    Arc::make_mut(&mut b.conf).remote_addr = vec!["::ffff:127.0.0.1".parse().unwrap()];
    Arc::make_mut(&mut c.conf).remote_addr = vec!["127.0.0.2".parse().unwrap()];
    let mut runs = [a, b, c, d, e];
    SenderRun::group_destinations(&mut runs);
    let [mut a, mut b, c, d, e] = runs;
    assert!(c.destination.is_none() && d.destination.is_none() && e.destination.is_none());
    let owner = a.destination.as_mut().unwrap();
    owner.reserve(owner.acquire().await);
    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    let start = tokio::time::Instant::now() - Duration::from_millis(950);
    let mut timeline = SendTimeline::new(start, 0, Some(1));
    let interval = b.send_interval();
    tokio::time::timeout(
        Duration::from_secs(1),
        b.receive_until(
            start,
            Wait::NextSend {
                timeline: &mut timeline,
                gap: Duration::ZERO,
                interval,
            },
            &output,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!timeline.can_send(0, tokio::time::Instant::now));
    assert_eq!(b.packets_sent, 0);
    owner.cancel();
}

#[tokio::test]
async fn destination_budget_charges_requested_traffic_only_on_success() {
    for (extra, packets) in [
        (&["--destination-pps", "10"][..], 2),
        (&["--destination-pps", "10", "--return-path-cc", "0"], 1),
        (
            &["--destination-pps", "10", "--reflected-control-count", "0"],
            1,
        ),
    ] {
        let (mut run, _peer) = run_with(1, 0, extra).await;
        let before = Instant::now();
        run.send_probe(false).await.unwrap();
        let gap = Duration::from_millis(100 * packets);
        let end = run.pacing_deadline().unwrap();
        assert!((before + gap..=Instant::now() + gap).contains(&end));
        run.finish_probe_send(1, 44, false, Err(std::io::ErrorKind::WouldBlock.into()))
            .unwrap();
        assert_eq!(run.pacing_deadline(), Some(end));
        assert_eq!(run.packets_sent, 1);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn imix_attributes_first_replies_and_expirations_to_the_original_probe() {
    for limit in [0, 8] {
        let (mut run, _peer) = run_with(limit, 3, &["--imix", "128,256,512", "--ssid", "42"]).await;
        for _ in 0..3 {
            run.send_probe(false).await.unwrap();
        }
        // The helper returns a 44-byte reply. Neither a rejected SSID nor
        // a second copy should move the first-reply totals.
        reply(&mut run, 0, false);
        reply(&mut run, 1, true);
        reply(&mut run, 1, true);
        let interim = run.snapshot().measurements.unwrap().imix.unwrap();
        assert_eq!(interim.payloads[&128].pending, 1);
        assert_eq!(interim.payloads[&128].lost, 0);
        assert_eq!(interim.payloads[&256].received, 1);
        assert_eq!(interim.payloads[&256].pending, 0);
        assert_eq!(interim.payloads[&512].pending, 1);
        run.expire_at(Instant::now() + Duration::from_secs(4));
        reply(&mut run, 0, true);
        let snap = run.snapshot();
        assert_eq!((snap.packets_received, snap.packets_lost), (1, 2));
        let imix = snap.measurements.unwrap().imix.unwrap();
        assert_eq!(imix.payloads[&128].lost, 1);
        assert_eq!(imix.payloads[&256].lost, 0);
        assert_eq!(imix.payloads[&512].lost, 1);
        assert!(imix.payloads.values().all(|row| row.pending == 0));
        assert_eq!(imix.payloads.len(), 3);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn imix_sequence_reuse_retires_the_displaced_size() {
    let (mut run, _peer) = run_with(1, 0, &["--imix", "128,256"]).await;
    run.send_probe(false).await.unwrap();
    run.sess = Session::new(0);
    run.send_probe(false).await.unwrap();
    reply(&mut run, 0, true);
    let snap = run.snapshot();
    assert_eq!((snap.packets_received, snap.packets_lost), (1, 1));
    let imix = snap.measurements.unwrap().imix.unwrap();
    assert_eq!(imix.payloads[&128].lost, 1);
    assert_eq!(imix.payloads[&256].received, 1);
}
