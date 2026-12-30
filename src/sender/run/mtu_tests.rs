use super::*;
use clap::Parser;

async fn header_request_run(ip: &str, auth: bool) -> (SenderRun, UdpSocket) {
    let peer = UdpSocket::bind((ip, 0)).await.unwrap();
    let mut args = vec![
        "test".to_owned(),
        "--local-addr".into(),
        ip.into(),
        "--local-port".into(),
        "0".into(),
        "--remote-addr".into(),
        ip.into(),
        "--remote-port".into(),
        peer.local_addr().unwrap().port().to_string(),
        "--hwtstamp".into(),
        "off".into(),
        "--reflected-fixed-hdr".into(),
    ];
    if auth {
        args.extend(
            ["-A", "A", "--hmac-key", "abababababababababababababababab"].map(String::from),
        );
    }
    let conf = Configuration::parse_from(args);
    conf.validate().unwrap();
    let sender = SenderRun::open(
        Arc::new(conf),
        SenderObservers::new(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    (sender, peer)
}

/// Drops the kernel's cached route the way a failed route lookup does:
/// Linux makes IP_MTU/IPV6_MTU unavailable on a disconnected UDP socket.
fn drop_cached_route(sender: &SenderRun) {
    use std::os::fd::AsRawFd;

    let address = libc::sockaddr {
        sa_family: libc::AF_UNSPEC as _,
        sa_data: [0; 14],
    };
    // SAFETY: the socket fd and correctly sized sockaddr remain live
    // throughout connect; AF_UNSPEC disconnects without a peer address.
    let rc = unsafe {
        libc::connect(
            sender.socket.as_raw_fd(),
            &address,
            std::mem::size_of_val(&address) as _,
        )
    };
    assert_eq!(rc, 0);
    assert!(egress_mtu(&sender.socket).is_none());
}

#[tokio::test]
async fn unreadable_route_mtu_is_refreshed_before_the_probe_is_sent() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let (mut sender, peer) = header_request_run(ip, auth).await;
            drop_cached_route(&sender);
            sender.send_probe(false).await.unwrap();
            assert!(egress_mtu(&sender.socket).is_some(), "route not refreshed");
            assert_eq!(sender.packets_sent, 1);
            assert_eq!(sender.consecutive_send_errors, 0);
            let mut bytes = [0; 2048];
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(from, sender.socket.local_addr().unwrap());
            assert!(len >= if auth { 112 } else { 44 });
            assert_eq!(&bytes[..4], &0u32.to_be_bytes());
        }
    }
}

#[tokio::test]
async fn refused_probes_share_the_send_failure_budget_without_pending_state() {
    let (mut sender, peer) = header_request_run("127.0.0.1", false).await;
    for attempt in 1..=MAX_CONSECUTIVE_SEND_FAILURES {
        let refusal = crate::StartupError::config("route MTU too small");
        let result = sender.refuse_probe(refusal, false);
        assert_eq!(
            result.is_err(),
            attempt == MAX_CONSECUTIVE_SEND_FAILURES,
            "attempt {attempt}"
        );
        assert_eq!(sender.consecutive_send_errors, attempt);
    }
    assert_eq!(sender.packets_sent, 0);
    assert!(sender.pending.is_empty());
    assert!((sender.pending.index_lens().0 == 0));
    assert!((sender.pending.index_lens().1 == 0));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), peer.recv_from(&mut [0; 256]))
            .await
            .is_err()
    );

    // A successful send resets the budget.
    sender.send_probe(false).await.unwrap();
    assert_eq!(sender.consecutive_send_errors, 0);
}

#[tokio::test]
async fn ber_fill_mtu_refits_for_access_reports_and_reuses_stable_padding() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let conf = Configuration::parse_from([
        "test",
        "--local-addr",
        "127.0.0.1",
        "--local-port",
        "0",
        "--remote-addr",
        "127.0.0.1",
        "--remote-port",
        &peer.local_addr().unwrap().port().to_string(),
        "--hwtstamp",
        "off",
        "--ber",
        "--ber-fill-mtu",
        "--ber-provisioned-pattern",
        "0102030405",
        "--access-report",
        "1",
    ]);
    let mut run = SenderRun::open(
        Arc::new(conf),
        SenderObservers::default(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let padding = |run: &SenderRun| {
        let value = &run
            .extra_tlvs
            .iter()
            .find(|t| t.tlv_type == TlvType::ExtraPadding)
            .unwrap()
            .value;
        (value.as_ptr(), value.len())
    };
    let mut previous = None;
    for report in [true, false, false, true] {
        let mtu = run.prepare_probe_tlvs(report).await.unwrap().unwrap();
        let cap = (mtu - 28).min(65_507);
        // Open base, BER without a sub-TLV, Extra Padding header and
        // the optional eight-octet Access Report.
        let overhead = 44 + 12 + 4 + usize::from(report) * 8;
        let expected = (cap - overhead) / 5 * 5;
        let (buffer, len) = padding(&run);
        assert_eq!(len, expected);
        let packet = run.build_probe(0, report, None);
        assert_eq!(packet.len(), overhead + expected);
        assert_eq!(&packet[48..48 + len], [1, 2, 3, 4, 5].repeat(len / 5));
        if let Some((false, old_buffer)) = previous {
            if !report {
                assert_eq!(buffer, old_buffer);
            }
        }
        previous = Some((report, buffer));
    }
}

#[tokio::test]
async fn imix_signs_exact_sizes_and_keeps_failed_sends_on_the_same_step() {
    for ip in ["127.0.0.1", "::1"] {
        let peer = UdpSocket::bind((ip, 0)).await.unwrap();
        let conf = Configuration::parse_from([
            "test",
            "--local-addr",
            ip,
            "--local-port",
            "0",
            "--remote-addr",
            ip,
            "--remote-port",
            &peer.local_addr().unwrap().port().to_string(),
            "--hwtstamp",
            "off",
            "-A",
            "A",
            "--hmac-key",
            "abababababababababababababababab",
            "--imix",
            "112,136,333",
        ]);
        let mut run = SenderRun::open(
            Arc::new(conf),
            SenderObservers::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let mut bytes = [0; 512];
        for (i, expected) in [112, 136, 333, 112].into_iter().enumerate() {
            if i == 2 {
                let refusal = run.select_imix_step(false, Some(250)).unwrap_err();
                run.refuse_probe(refusal, false).unwrap();
                let step = run.select_imix_step(false, Some(1500)).unwrap().unwrap();
                assert_eq!(usize::from(step.payload_bytes), expected);
                let seq = run.sess.generate_sequence_number();
                run.finish_probe_send(
                    seq,
                    expected,
                    false,
                    Err(std::io::ErrorKind::WouldBlock.into()),
                )
                .unwrap();
                assert_eq!(run.packets_sent, 2);
                drop_cached_route(&run);
            }
            run.send_probe(false).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, expected);
            let key = run.send_mode.key().unwrap();
            assert!(verify_packet_hmac(
                key,
                &bytes[..AUTH_BASE_SIZE],
                AUTH_HMAC_OFFSET,
                bytes[AUTH_HMAC_OFFSET..AUTH_BASE_SIZE].try_into().unwrap()
            ));
            if n > AUTH_BASE_SIZE {
                let extensions = &bytes[AUTH_BASE_SIZE..n];
                let tlvs = TlvList::parse(extensions).unwrap();
                assert_eq!(
                    tlvs.iter().map(|t| t.tlv_type).collect::<Vec<_>>(),
                    [TlvType::ExtraPadding, TlvType::Hmac]
                );
                assert_eq!(tlvs.non_hmac_tlvs()[0].value.len(), n - 136);
                tlvs.verify_hmac(key, &bytes[..4], extensions).unwrap();
            }
        }
        assert_eq!(run.packets_sent, 4);
        let imix = run.snapshot().measurements.unwrap().imix.unwrap();
        assert_eq!(imix.requested[&333], 3);
        assert_eq!(imix.mtu_refusals, 1);
        assert_eq!(imix.send_failures, 1);
        assert_eq!(imix.payloads[&333].sent, 1);
        assert_eq!(imix.payloads[&333].pending, 1);
        assert_eq!(imix.payloads[&333].lost, 0);
    }
}
