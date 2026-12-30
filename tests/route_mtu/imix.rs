//! Exercise the real connected route lookup between successful IMIX probes.
use super::*;
use std::collections::BTreeMap;

const LINK: usize = 14 + 4 + 4; // Ethernet, one VLAN tag and FCS

fn configuration(peer: &UdpSocket, mode: u8, genome: &str, count: u32) -> Configuration {
    let mut conf = sender_mtu_conf(peer.local_addr().unwrap(), mode, 0, count);
    conf.extra_padding = None;
    conf.imix = Some(genome.parse().unwrap());
    conf.imix_vlan_tags = Some(1);
    conf.reflected_control_count = 1;
    conf.validate().unwrap();
    conf
}

async fn send(
    conf: &Configuration,
    output: &StatsOutput,
    next: &[usize],
) -> Result<stamp_suite::stats::StatsSnapshot, stamp_suite::StartupError> {
    let mut observers = SenderObservers::new();
    observers.push(Arc::new(SenderMtuSteps {
        next: next.to_vec(),
        sent: AtomicUsize::new(0),
    }));
    tokio::time::timeout(
        Duration::from_secs(3),
        sender::run_sender_with_output(conf, output, observers, CancellationToken::new()),
    )
    .await
    .expect("IMIX sender did not finish")
}

fn check_probe(peer: &UdpSocket, mode: u8, seq: u32, frame: usize) -> u16 {
    let ipv6 = peer.local_addr().unwrap().is_ipv6();
    // IPv6 carries a real eight-byte Hop-by-Hop header in this fixture.
    let overhead = if ipv6 { 40 + 8 + 8 } else { 20 + 8 };
    let mut wire = [0; 2048];
    let (len, _) = peer.recv_from(&mut wire).unwrap();
    assert_eq!(LINK + overhead + len, frame, "probe {seq}");
    let tlvs = sender_wire_tlvs(&wire[..len], mode, seq);
    let mut kinds = vec![4, 14];
    if ipv6 {
        kinds.push(13);
    }
    kinds.extend([5, 1]);
    if matches!(mode, 1 | 3) {
        kinds.push(8);
    }
    assert_eq!(tlvs.iter().map(|t| t.0).collect::<Vec<_>>(), kinds);
    let dm = &tlvs.iter().find(|t| t.0 == 5).unwrap().1;
    assert_eq!(dm[..4], (seq + 1).to_be_bytes());
    len as u16
}

fn assert_drained(peer: &UdpSocket) {
    let error = peer
        .recv_from(&mut [0; 2048])
        .expect_err("unexpected IMIX datagram");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}

#[tokio::test]
#[ignore = "requires STAMP_MTU_NETNS_TESTS=1 inside unshare -Urn"]
async fn live_imix_tracks_mtu_and_refuses_oversized_fixed_frames() {
    require_mtu_namespace();
    let output = StatsOutput::new(OutputFormat::Json).unwrap();
    for ip in ["127.0.0.1", "::1"] {
        for mode in 0..4 {
            loopback_mtu(1500);
            let peer = UdpSocket::bind((ip, 0)).unwrap();
            // The peer never replies. Inspect the small, ordered loopback
            // queue after the sender has finished, without timer races.
            peer.set_nonblocking(true).unwrap();
            let conf = configuration(&peer, mode, "IMIX-zdzz", 4);
            let stats = send(&conf, &output, &[1280, 1280, 1500]).await.unwrap();
            let frames = [1500 + LINK, 512, 1280 + LINK, 1500 + LINK];
            let mut observed = BTreeMap::new();
            for (seq, frame) in frames.into_iter().enumerate() {
                let payload = check_probe(&peer, mode, seq as u32, frame);
                *observed.entry(payload).or_insert(0u64) += 1;
            }
            assert_drained(&peer);
            let imix = stats.measurements.unwrap().imix.unwrap();
            assert_eq!(
                imix.requested,
                BTreeMap::from([(512, 1), (1302, 1), (1522, 2)])
            );
            assert_eq!(imix.payloads.len(), observed.len());
            for (bytes, count) in observed {
                let row = &imix.payloads[&bytes];
                assert_eq!((row.sent, row.lost, row.pending), (count, count, 0));
            }
            assert_eq!((imix.mtu_refusals, imix.send_failures), (0, 0));

            // g fits the original route. Once it no longer fits, retry the
            // same entry until the failure budget is exhausted. Never shrink
            // g or advance to the smaller e, even though e would fit.
            let conf = configuration(&peer, mode, "IMIX-dge", 3);
            let err = send(&conf, &output, &[1280])
                .await
                .err()
                .expect("fixed frame accepted");
            let reason = err.to_string();
            assert!(
                reason.contains("IMIX entry 2") && reason.contains("maximum is 1302"),
                "{reason}"
            );
            check_probe(&peer, mode, 0, 512);
            assert_drained(&peer);
            eprintln!(
                "PASS IMIX {ip} mode={mode} MTU shrink, recovery, fixed refusal and size counters"
            );
        }
    }
    loopback_mtu(65_536);
}
