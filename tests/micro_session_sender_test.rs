//! Exercise independent sender state with one UDP peer and overlapping sequences.
#[path = "common/wire_hmac.rs"]
mod wire_hmac;

use clap::Parser;
use stamp_suite::{
    configuration::Configuration,
    sender::{run_micro_sessions, SenderObservers},
    shutdown::CancellationToken,
    stats::StatsOutput,
    tlv::MicroSessionIdTlv,
};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;

const KEY: [u8; 16] = [0xab; 16];

fn configuration(addr: SocketAddr, auth: bool) -> Configuration {
    let mut args = vec![
        "test".to_string(),
        "--remote-addr".into(),
        addr.ip().to_string(),
        "--local-addr".into(),
        addr.ip().to_string(),
        "--local-port".into(),
        "0".into(),
        "--remote-port".into(),
        addr.port().to_string(),
    ];
    args.extend(
        [
            "--count",
            "2",
            "--send-delay",
            "20",
            "--timeout",
            "1",
            "--ssid",
            "42",
        ]
        .map(String::from),
    );
    if auth {
        args.extend(
            ["-A", "A", "--hmac-key", "abababababababababababababababab"].map(String::from),
        );
    }
    Configuration::parse_from(args)
}

// Independent wire encoder. Both micro-sessions use the same SSID and
// reflector sequence space, so neither field can select the right member.
fn reply(request: &[u8], peer_id: u16, auth: bool) -> Vec<u8> {
    let (base, ssid, seq, t1, echo) = if auth {
        (112, 26, 48, 16, 64)
    } else {
        (44, 14, 24, 4, 28)
    };
    let mut data = vec![0; base];
    data[..4].copy_from_slice(&request[..4]);
    data[ssid..ssid + 2].copy_from_slice(&42u16.to_be_bytes());
    data[seq..seq + 4].copy_from_slice(&request[..4]);
    data[echo..echo + 8].copy_from_slice(&request[t1..t1 + 8]);
    data.extend_from_slice(&[0, 11, 0, 4]);
    data.extend_from_slice(&request[base + 4..base + 6]);
    data.extend_from_slice(&peer_id.to_be_bytes());
    if auth {
        let covered = [&data[..4], &data[base..]].concat();
        data.extend_from_slice(&[0, 8, 0, 16]);
        data.extend_from_slice(&wire_hmac::digest(&KEY, &covered));
        let mac = wire_hmac::digest(&KEY, &data[..96]);
        data[96..112].copy_from_slice(&mac);
    }
    data
}

async fn peer(socket: UdpSocket, auth: bool) {
    let mut source = None;
    let mut probes = HashMap::new();
    let base = if auth { 112 } else { 44 };
    // Hold both probes from both members before sending any reply.
    for _ in 0..4 {
        let mut buf = [0; 256];
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(*source.get_or_insert(from), from);
        let wire = &buf[..len];
        let ssid = if auth { 26 } else { 14 };
        assert_eq!(&wire[ssid..ssid + 2], &[0, 42]);
        assert_eq!(&wire[base + 1..base + 4], &[11, 0, 4]);
        let id = u16::from_be_bytes(wire[base + 4..base + 6].try_into().unwrap());
        assert_eq!(&wire[base + 6..base + 8], &[0, 0]);
        let seq = u32::from_be_bytes(wire[..4].try_into().unwrap());
        assert!(probes.insert((id, seq), wire.to_vec()).is_none());
    }
    let from = source.unwrap();
    // A forged first response must never seed the latch.
    let mut bad = reply(&probes[&(7, 1)], 99, auth);
    if auth {
        *bad.last_mut().unwrap() ^= 1;
    } else {
        bad[28] ^= 1; // stale wire T1
    }
    socket.send_to(&bad, from).await.unwrap();
    for (id, seq, peer_id) in [
        (7, 1, 17),
        (8, 1, 18),
        (7, 1, 17), // duplicate on 7
        (8, 0, 17), // wrong learned ID, leave this probe unanswered
        (7, 0, 17), // reordered
    ] {
        socket
            .send_to(&reply(&probes[&(id, seq)], peer_id, auth), from)
            .await
            .unwrap();
    }
}

async fn check(ip: &str, auth: bool) {
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    let conf = configuration(socket.local_addr().unwrap(), auth);
    let output = StatsOutput::new(conf.output_format).unwrap();
    let members = [MicroSessionIdTlv::new(8, 0), MicroSessionIdTlv::new(7, 0)];
    let sender = run_micro_sessions(
        &conf,
        &members,
        &output,
        SenderObservers::new(),
        CancellationToken::new(),
    );
    let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(sender, peer(socket, auth))
    })
    .await
    .unwrap();
    let results = result.unwrap();
    assert_eq!(results.len(), 2);
    for (snapshot, id, received, lost, duplicates, reordered) in
        [(&results[0], 8, 1, 1, 0, 0), (&results[1], 7, 2, 0, 1, 1)]
    {
        assert_eq!(snapshot.target, Some(format!("{ip}#{id}")));
        assert_eq!(
            (
                snapshot.packets_sent,
                snapshot.packets_received,
                snapshot.packets_lost
            ),
            (2, received, lost)
        );
        let stats = snapshot.measurements.as_ref().unwrap();
        assert_eq!(stats.pending_high_watermark, 2);
        assert_eq!(stats.duplicate_replies, duplicates);
        assert_eq!(stats.reordered_replies, reordered);
    }
}

#[tokio::test]
async fn shared_port_open_ipv4() {
    check("127.0.0.1", false).await;
}

#[tokio::test]
async fn shared_port_authenticated_ipv6() {
    check("::1", true).await;
}

#[tokio::test]
async fn invalid_members_fail_before_transmission() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let conf = configuration(socket.local_addr().unwrap(), false);
    let output = StatsOutput::new(conf.output_format).unwrap();
    for members in [
        vec![],
        vec![MicroSessionIdTlv::new(0, 42)],
        vec![MicroSessionIdTlv::new(7, 42), MicroSessionIdTlv::new(7, 43)],
    ] {
        assert!(run_micro_sessions(
            &conf,
            &members,
            &output,
            SenderObservers::new(),
            CancellationToken::new()
        )
        .await
        .is_err());
    }
    assert_eq!(
        socket.try_recv_from(&mut [0; 256]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn shutdown_interrupts_the_shared_drain_and_releases_the_port() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut conf = configuration(peer.local_addr().unwrap(), false);
    conf.count = 1;
    conf.timeout = 60;
    let members = [MicroSessionIdTlv::new(7, 17), MicroSessionIdTlv::new(8, 18)];
    let shutdown = CancellationToken::new();
    let output = StatsOutput::new(conf.output_format).unwrap();
    let sender = run_micro_sessions(
        &conf,
        &members,
        &output,
        SenderObservers::new(),
        shutdown.clone(),
    );
    let observe = async {
        let mut ids = Vec::new();
        let mut source = None;
        for _ in 0..2 {
            let mut buf = [0; 256];
            let (len, from) = peer.recv_from(&mut buf).await.unwrap();
            assert!(len >= 52);
            assert_eq!(*source.get_or_insert(from), from);
            ids.push([buf[48], buf[49], buf[50], buf[51]]);
        }
        ids.sort_unstable();
        assert_eq!(ids, [[0, 7, 0, 17], [0, 8, 0, 18]]);
        shutdown.cancel();
        source.unwrap()
    };
    let (result, addr) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(sender, observe)
    })
    .await
    .unwrap();
    let snapshots = result.unwrap();
    assert_eq!(snapshots.len(), 2);
    assert!(snapshots
        .iter()
        .all(|s| s.packets_sent == 1 && s.packets_lost == 1));
    UdpSocket::bind(addr)
        .await
        .expect("reader still owns sender port");
}

#[tokio::test]
async fn type12_members_share_warmup_and_final_burst_deadlines() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut conf = configuration(socket.local_addr().unwrap(), false);
    conf.reflected_control_count = 2;
    conf.reflected_control_interval_ns = 120_000_000;
    conf.timeout = 3;
    let output = StatsOutput::new(conf.output_format).unwrap();
    let members = [MicroSessionIdTlv::new(8, 18), MicroSessionIdTlv::new(7, 17)];
    let sender = run_micro_sessions(
        &conf,
        &members,
        &output,
        SenderObservers::new(),
        CancellationToken::new(),
    );
    let peer = async {
        let mut wire = [0; 256];
        let mut next = HashMap::new();
        let mut earliest = None;
        for _ in 0..4 {
            let (len, from) = socket.recv_from(&mut wire).await.unwrap();
            if let Some(at) = earliest.take() {
                assert!(
                    std::time::Instant::now() >= at,
                    "overlapping Type 12 requests"
                );
            }
            let request = &wire[..len];
            assert_eq!(&request[44..48], &[0x80, 11, 0, 4]);
            let id = u16::from_be_bytes(request[48..50].try_into().unwrap());
            assert_eq!(&request[52..56], &[0x80, 12, 0, 12]);
            let copies = u16::from_be_bytes(request[58..60].try_into().unwrap());
            let expected = next.entry(id).or_insert(1);
            assert_eq!(copies, *expected);
            *expected += 1;
            let mut answer = reply(request, id + 10, false);
            answer.extend_from_slice(&request[52..68]);
            answer[52] = 0;
            if copies == 1 {
                // A stale T1 must not let another member start.
                let mut stale = answer.clone();
                stale[28] ^= 1;
                socket.send_to(&stale, from).await.unwrap();
                assert!(tokio::time::timeout(
                    Duration::from_millis(40),
                    socket.recv_from(&mut wire)
                )
                .await
                .is_err());
            } else {
                // A late first copy extends the estimate. Return both
                // immediately so this member exits before that estimate.
                tokio::time::sleep(Duration::from_millis(70)).await;
                earliest = Some(std::time::Instant::now() + Duration::from_millis(120));
            }
            for n in 0..copies {
                answer[..4].copy_from_slice(&(u32::from(copies) * 2 + u32::from(n)).to_be_bytes());
                socket.send_to(&answer, from).await.unwrap();
            }
        }
        assert_eq!(next.len(), 2);
    };
    let (result, ()) =
        tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(sender, peer) })
            .await
            .unwrap();
    for snapshot in result.unwrap() {
        assert_eq!((snapshot.packets_sent, snapshot.packets_received), (2, 2));
        assert_eq!(snapshot.measurements.unwrap().unique_replies, 3);
    }
}

#[tokio::test]
async fn destination_budget_spans_members_even_without_type12_replies() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut conf = configuration(sink.local_addr().unwrap(), false);
    conf.timeout = 0;
    conf.send_delay = "0".parse().unwrap();
    conf.destination_pps = 25;
    let members = [MicroSessionIdTlv::new(7, 17), MicroSessionIdTlv::new(8, 18)];
    let output = StatsOutput::new(conf.output_format).unwrap();
    for replies in [1u16, 0] {
        conf.reflected_control_count = replies;
        let start = std::time::Instant::now();
        let stats = tokio::time::timeout(
            Duration::from_secs(2),
            run_micro_sessions(
                &conf,
                &members,
                &output,
                SenderObservers::new(),
                CancellationToken::new(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        // Four sends share three gaps. The last gap before a member
        // exits must still constrain the other member's final send.
        let gap = Duration::from_millis(40 * (1 + u64::from(replies)));
        assert!(
            start.elapsed() >= 3 * gap,
            "separate budgets for {replies} replies"
        );
        assert_eq!(stats.len(), 2);
        assert!(stats.iter().all(|member| member.packets_sent == 2));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn imix_replays_per_member_under_a_shared_destination_budget() {
    use stamp_suite::sender::SenderObserver;
    use std::{
        sync::{
            atomic::{AtomicU32, Ordering},
            Arc,
        },
        time::Instant,
    };

    // Check every prefix of the combined stream. Measuring on the send
    // path avoids charging for scheduling delays in the receiving test.
    struct Budget {
        start: Instant,
        gap: Duration,
        sends: AtomicU32,
    }
    impl SenderObserver for Budget {
        fn probe_sent(&self) {
            let previous = self.sends.fetch_add(1, Ordering::Relaxed);
            let elapsed = self.start.elapsed();
            let minimum = self.gap * previous;
            assert!(
                elapsed >= minimum,
                "after {previous} sends: {elapsed:?} < {minimum:?}"
            );
        }
    }

    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let mut conf = configuration(sink.local_addr().unwrap(), false);
    conf.timeout = 0;
    conf.count = 16;
    conf.send_delay = "0".parse().unwrap();
    conf.imix = Some("128:1,256:2,512:3,1024:4".parse().unwrap());
    conf.imix_seed = Some(42);
    let output = StatsOutput::new(conf.output_format).unwrap();
    let mut members = [MicroSessionIdTlv::new(7, 17), MicroSessionIdTlv::new(8, 18)];
    let mut baseline = None;
    // At 200 pps each probe costs 5 ms plus 5 ms per requested reply.
    // Reversing the member order must not reseed either stream.
    for (pps, replies, gap_ms) in [(0, 1, 0), (200, 1, 10), (200, 0, 5)] {
        conf.destination_pps = pps;
        conf.reflected_control_count = replies;
        let budget = Arc::new(Budget {
            start: Instant::now(),
            gap: Duration::from_millis(gap_ms),
            sends: AtomicU32::new(0),
        });
        let mut observers = SenderObservers::new();
        observers.push(budget.clone());
        let stats = tokio::time::timeout(
            Duration::from_secs(5),
            run_micro_sessions(
                &conf,
                &members,
                &output,
                observers,
                CancellationToken::new(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(budget.sends.load(Ordering::Relaxed), 2 * conf.count);

        let mut streams = HashMap::<u16, Vec<u16>>::new();
        let mut wire = [0; 2048];
        for _ in 0..2 * conf.count {
            let (len, _) = sink.recv_from(&mut wire).unwrap();
            assert!(matches!(len, 128 | 256 | 512 | 1024));
            assert_eq!(wire[44..48], [0x80, 11, 0, 4]);
            let id = u16::from_be_bytes(wire[48..50].try_into().unwrap());
            let stream = streams.entry(id).or_default();
            assert_eq!(wire[..4], (stream.len() as u32).to_be_bytes());
            stream.push(len as u16);
        }
        assert_eq!(
            sink.recv_from(&mut wire).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(stats.len(), members.len());
        for (member, snapshot) in members.iter().zip(&stats) {
            let id = member.sender_micro_session_id;
            let sizes = &streams[&id];
            assert_eq!(sizes.len(), conf.count as usize);
            let imix = snapshot
                .measurements
                .as_ref()
                .unwrap()
                .imix
                .as_ref()
                .unwrap();
            for (&bytes, row) in &imix.payloads {
                let sent = sizes.iter().filter(|&&n| n == bytes).count() as u64;
                assert_eq!(imix.requested[&usize::from(bytes)], sent);
                assert_eq!(row.sent, sent);
                assert_eq!(row.lost, sent * u64::from(replies));
            }
            assert_eq!(
                imix.payloads.values().map(|row| row.sent).sum::<u64>(),
                u64::from(conf.count)
            );
        }
        if let Some(expected) = &baseline {
            assert_eq!(&streams, expected);
        } else {
            baseline = Some(streams);
        }
        members.reverse();
    }
}
