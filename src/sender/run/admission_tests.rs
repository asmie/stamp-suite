use super::*;
use clap::Parser;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "windows"
))]
#[path = "reply_ecn_tests.rs"]
mod reply_ecn_tests;

async fn open(ip: &str, auth: bool, limit: u32, clock: ClockFormat) -> (SenderRun, UdpSocket) {
    open_profile(ip, auth, limit, clock, 2, false).await
}

async fn open_profile(
    ip: &str,
    auth: bool,
    limit: u32,
    clock: ClockFormat,
    ecn: u8,
    ber: bool,
) -> (SenderRun, UdpSocket) {
    let peer = UdpSocket::bind((ip, 0)).await.unwrap();
    let mut conf = Configuration::parse_from([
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
        "--timeout",
        "1",
        "--micro-session-id",
        "7",
        "--access-report",
        "1",
        "--cos",
        "--ecn",
        &ecn.to_string(),
        "--direct-measurement",
        "--reflected-control-count",
        "3",
        "--ssid",
        "42",
        "--hmac-key",
        "abababababababababababababababab",
    ]);
    conf.max_pending_probes = limit;
    if ber {
        conf.ber = true;
        conf.ber_padding_size = 16;
        conf.reflected_control_length = if auth { 208 } else { 140 };
    }
    conf.clock_source = clock;
    if auth {
        conf.auth_mode = crate::configuration::AuthMode::Authenticated;
    }
    conf.validate().unwrap();
    let run = SenderRun::open(
        Arc::new(conf),
        SenderObservers::new(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    (run, peer)
}

fn sign(input: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[0xab; 16]).unwrap();
    mac.update(input);
    mac.finalize().into_bytes()[..16].to_vec()
}

// Independent wire encoder, including valid base/TLV signatures for the stale
// reply. Rejection must come from probe identity, not an unrelated HMAC error.
fn reflected(request: &[u8], auth: bool, count: u32) -> Vec<u8> {
    signed_reply(reply_fields(request, auth, count), auth)
}

fn reply_fields(request: &[u8], auth: bool, count: u32) -> Vec<u8> {
    let base = if auth { 112 } else { 44 };
    let mut bytes = vec![0; base];
    let (t3, error, t2, seq, t1, ttl) = if auth {
        (16, 24, 32, 48, 64, 80)
    } else {
        (4, 12, 16, 24, 28, 40)
    };
    bytes[..4].copy_from_slice(&99u32.to_be_bytes());
    bytes[t3..t3 + 8].copy_from_slice(&(10u64 << 32).to_be_bytes());
    bytes[t2..t2 + 8].copy_from_slice(&(9u64 << 32).to_be_bytes());
    bytes[error..error + 4].copy_from_slice(&request[error..error + 4]);
    bytes[seq..seq + 4].copy_from_slice(&request[..4]);
    bytes[t1..t1 + 10].copy_from_slice(&request[t3..t3 + 10]);
    bytes[ttl] = 255;
    bytes.extend_from_slice(&[0, 11, 0, 4, 0, 7, 0, 9]);
    bytes.extend_from_slice(&[0, 6, 0, 4, 0x10, 1, 0, 0]);
    bytes.extend_from_slice(&[0, 4, 0, 4, 0, 12, 0, 0]); // forward CE
    bytes.extend_from_slice(&[0, 5, 0, 12]);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes
}

fn signed_reply(mut bytes: Vec<u8>, auth: bool) -> Vec<u8> {
    let base = if auth { 112 } else { 44 };
    let mut covered = bytes[..4].to_vec();
    covered.extend_from_slice(&bytes[base..]);
    bytes.extend_from_slice(&[0, 8, 0, 16]);
    bytes.extend_from_slice(&sign(&covered));
    if auth {
        let mac = sign(&bytes[..96]);
        bytes[96..112].copy_from_slice(&mac);
    }
    bytes
}

async fn probe(sender: &mut SenderRun, peer: &UdpSocket) -> Vec<u8> {
    sender.sess = Session::new(0); // force wire sequence 0 reuse without 2^32 sends
    next_probe(sender, peer).await
}

async fn next_probe(sender: &mut SenderRun, peer: &UdpSocket) -> Vec<u8> {
    sender.send_probe(true).await.unwrap();
    let mut bytes = [0; 2048];
    let (size, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes[..size].to_vec()
}

fn receive(sender: &mut SenderRun, bytes: &[u8]) {
    sender.recv_buf[..bytes.len()].copy_from_slice(bytes);
    sender.on_reply(
        &crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap(),
        bytes.len(),
        None,
        Some(3),
    );
}

#[tokio::test]
async fn reused_sequence_rejects_old_signed_echo_before_measurement_or_control_state() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for limit in [0, 2] {
                for clock in [ClockFormat::NTP, ClockFormat::PTP] {
                    let (mut sender, peer) = open(ip, auth, limit, clock).await;
                    let old = probe(&mut sender, &peer).await;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    let new = probe(&mut sender, &peer).await;
                    let offset = if auth { 16 } else { 4 };
                    assert_ne!(&old[offset..offset + 8], &new[offset..offset + 8]);
                    receive(&mut sender, &reflected(&old, auth, 1));
                    assert_eq!(sender.packets_received, 0, "stale echo consumed a newer probe: {ip} auth={auth} limit={limit} clock={clock:?}");
                    assert!(sender.pending.contains_key(&0));
                    assert_eq!(sender.pending.index_lens().0, usize::from(limit != 0));
                    assert_eq!(sender.latched_reflector_msid, None);
                    assert_eq!(
                        sender.access_report_state.as_ref().unwrap().outcome(),
                        crate::stats::AccessReportOutcome::Pending
                    );
                    assert!(sender.rtt_collector.percentile_ns(50.0).is_none());
                    assert!(sender.owd_collector.summary().is_none());
                    let summary = sender.measurements.snapshot();
                    assert_eq!(summary.unique_replies, 0);
                    assert_eq!(summary.answered_probes, 0);
                    assert_eq!(summary.mismatched_replies, 1);
                    assert_eq!(summary.direct_measurement.observations, 0);
                    assert_eq!(sender.congestion.as_ref().unwrap().summary().ce_replies, 0);
                    assert_eq!(summary.session_state.state, session_state::State::Idle);
                    receive(&mut sender, &reflected(&new, auth, 2));
                    assert_eq!(sender.packets_received, 1);
                    assert!(sender.pending.is_empty());
                    assert!(
                        (sender.pending.index_lens().0 == 0)
                            && (sender.pending.index_lens().1 == 0)
                    );
                    assert_eq!(sender.latched_reflector_msid, Some(9));
                    assert_eq!(
                        sender.access_report_state.as_ref().unwrap().outcome(),
                        crate::stats::AccessReportOutcome::Acknowledged
                    );
                    assert_eq!(sender.congestion.as_ref().unwrap().summary().ce_replies, 1);
                    // A stale replay after the valid reply must not be treated
                    // as an additional burst copy or apply CE again.
                    receive(&mut sender, &reflected(&old, auth, 1));
                    assert_eq!(sender.measurements.snapshot().unique_replies, 1);
                    assert_eq!(sender.congestion.as_ref().unwrap().summary().ce_replies, 1);
                    // Reuse again after an answered probe. A peer may reuse its
                    // own sequence/T3; the echoed T1 distinguishes the new copy.
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    let newest = probe(&mut sender, &peer).await;
                    receive(&mut sender, &reflected(&newest, auth, 3));
                    assert_eq!(sender.packets_received, 2);
                    assert_eq!(sender.measurements.snapshot().unique_replies, 2);
                    assert_eq!(sender.packets_lost, 1);
                }
            }
        }
    }
}

#[tokio::test]
async fn ect1_feedback_requires_a_pending_probe_before_its_deadline() {
    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    let (mut sender, peer) = open_profile("127.0.0.1", true, 2, ClockFormat::NTP, 1, false).await;
    Arc::make_mut(&mut sender.conf).micro_session_id = None;
    let feedback = |sender: &mut SenderRun| {
        sender
            .snapshot()
            .measurements
            .unwrap()
            .ecn
            .unwrap()
            .ect1_feedback
            .unwrap()
    };
    for (offset, sweep, before, after) in [(1, false, 1, 0), (0, false, 1, 1), (0, true, 2, 2)] {
        let request = next_probe(&mut sender, &peer).await;
        let seq = u32::from_be_bytes(request[..4].try_into().unwrap());
        let deadline = sender.pending[&seq].send_time + sender.timeout;
        let reply = reflected(&request, true, 1);
        sender.recv_buf[..reply.len()].copy_from_slice(&reply);
        let mut arrival = Arrival::new(ClockFormat::NTP, None, None);
        arrival.at = deadline - Duration::from_nanos(offset);
        assert_eq!(feedback(&mut sender).missing, before);
        if sweep {
            sender.expire_at(deadline); // retained late reply after the sweep
        }
        sender.on_reply_at(&output, reply.len(), arrival);
        assert_eq!(feedback(&mut sender).missing, after);
    }
    let ecn = sender.snapshot().measurements.unwrap().ecn.unwrap();
    assert_eq!(ecn.received_ec2[3], 3);
    let f = ecn.ect1_feedback.unwrap();
    assert_eq!(f.ce_marked + f.unavailable, 1);
    assert_eq!(f.ce_marked, u64::from(ecn.configured_egress_ecn == Some(1)));
}

#[tokio::test]
async fn ect1_feedback_ignores_reverse_ce_and_later_forward_marks() {
    let (mut sender, peer) = open_profile("127.0.0.1", true, 2, ClockFormat::NTP, 1, false).await;
    let request = probe(&mut sender, &peer).await;
    let mut first = reply_fields(&request, true, 1);
    first[112 + 8 + 8 + 5] = 4; // EC2 = ECT(1)
    receive(&mut sender, &signed_reply(first, true)); // IP CE on return
    let mut later = reply_fields(&request, true, 2);
    later[..4].copy_from_slice(&100u32.to_be_bytes());
    receive(&mut sender, &signed_reply(later, true)); // EC2 = CE

    let ecn = sender.snapshot().measurements.unwrap().ecn.unwrap();
    assert_eq!(ecn.received_ec2, [0, 1, 0, 1]);
    assert_eq!(ecn.reply_ip_ecn[3], 2);
    let f = ecn.ect1_feedback.unwrap();
    assert_eq!(f.ce_marked, 0);
    assert_eq!(f.missing, 0);
    assert_eq!(f.unchanged, u64::from(ecn.configured_egress_ecn == Some(1)));
    assert_eq!(f.unchanged + f.unavailable, 1);
}

#[tokio::test]
async fn classic_reply_at_deadline_cannot_beat_the_timeout_sweep() {
    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    for limit in [0, 2] {
        for late in [false, true] {
            let (mut sender, peer) = open("127.0.0.1", true, limit, ClockFormat::NTP).await;
            // Ordinary sessions retain late first replies. Micro-sessions
            // require a pending probe to admit the first reply.
            Arc::make_mut(&mut sender.conf).micro_session_id = None;
            let request = probe(&mut sender, &peer).await;
            let mut fields = reply_fields(&request, true, 1);
            fields[112 + 8 + 8 + 5] = 8; // ECT(0), no CE
            let reply = signed_reply(fields, true);
            sender.recv_buf[..reply.len()].copy_from_slice(&reply);
            let deadline = sender.pending[&0].send_time + sender.timeout;
            let mut arrival = Arrival::new(ClockFormat::NTP, None, None);
            arrival.at = if late {
                deadline
            } else {
                deadline - Duration::from_nanos(1)
            };
            sender.on_reply_at(&output, reply.len(), arrival);
            sender.expire_at(deadline);
            assert_eq!(sender.packets_lost, u64::from(late));
            assert_eq!(sender.packets_received, u64::from(!late));
            assert_eq!(sender.measurements.snapshot().late_replies, u64::from(late));
            let congestion = sender.congestion.as_ref().unwrap().summary();
            assert_eq!(congestion.ce_replies, 0);
            assert_eq!(congestion.backoffs_applied, u64::from(late));
        }
    }
}

#[tokio::test]
async fn retained_late_and_additional_copies_require_the_original_echo() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let (mut sender, peer) = open(ip, auth, 2, ClockFormat::NTP).await;
            Arc::make_mut(&mut sender.conf).micro_session_id = None;
            let request = probe(&mut sender, &peer).await;
            sender.expire_at(Instant::now() + Duration::from_secs(2));
            assert!(sender.pending.is_empty() && (sender.pending.index_lens().0 == 0));
            let congestion = sender.congestion.as_ref().unwrap().summary();
            assert_eq!(congestion.ce_replies, 0);
            assert_eq!(congestion.backoffs_applied, 1);
            let valid = reflected(&request, auth, 1);
            receive(&mut sender, &valid);
            let summary = sender.measurements.snapshot();
            assert_eq!(summary.late_replies, 1);
            assert_eq!(summary.unique_replies, 1);
            assert_eq!(sender.packets_received, 0);
            assert_eq!(sender.packets_lost, 1);
            receive(&mut sender, &valid);
            assert_eq!(sender.measurements.snapshot().duplicate_replies, 1);
            let mut other = request.clone();
            let ts = if auth { 16 } else { 4 };
            other[ts + 7] ^= 1;
            receive(&mut sender, &reflected(&other, auth, 1));
            assert_eq!(sender.measurements.snapshot().mismatched_replies, 1);
            let mut copy = valid;
            copy[..4].copy_from_slice(&100u32.to_be_bytes());
            // Re-sign the changed independent reflector sequence.
            let base = if auth { 112 } else { 44 };
            let mac_offset = copy.len() - 16;
            let mut covered = copy[..4].to_vec();
            covered.extend_from_slice(&copy[base..mac_offset - 4]);
            copy[mac_offset..].copy_from_slice(&sign(&covered));
            if auth {
                let mac = sign(&copy[..96]);
                copy[96..112].copy_from_slice(&mac);
            }
            receive(&mut sender, &copy);
            assert_eq!(sender.measurements.snapshot().additional_replies, 1);
            assert_eq!(sender.measurements.snapshot().unique_replies, 2);
            // Both late marks count, but the timeout already backed off
            // for this flight. The replay contributes nothing.
            let congestion = sender.congestion.as_ref().unwrap().summary();
            assert_eq!(congestion.ce_replies, 2);
            assert_eq!(congestion.backoffs_applied, 1);
        }
    }
}

// Type 12 and BER metadata are signed. Only the returned padding follows
// the TLV HMAC. The forward count exceeds the size of the short reply.
fn ber_copy(request: &[u8], auth: bool, seq: u32, t3: u8, padding: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = reply_fields(request, auth, 1);
    bytes[..4].copy_from_slice(&seq.to_be_bytes());
    bytes[if auth { 23 } else { 11 }] = t3;
    let length = if auth { 208 } else { 140 };
    bytes.extend_from_slice(&[0, 12, 0, 12, 0, length, 0, 3, 0, 15, 66, 64, 0, 0, 0, 0]);
    bytes.extend_from_slice(&[0, 15, 0, 8, 0, 0, 0, 72, 0, 0, 0, 4]);
    let mut bytes = signed_reply(bytes, auth);
    if let Some(pad) = padding {
        bytes.extend_from_slice(&[0, 1, 0, pad.len() as u8]);
        bytes.extend_from_slice(pad);
    }
    bytes
}

#[tokio::test]
async fn type12_ber_counts_one_forward_and_unique_reverse_sequences() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let (mut sender, peer) = open_profile(ip, auth, 2, ClockFormat::NTP, 2, true).await;
            let request = probe(&mut sender, &peer).await;
            let first = ber_copy(&request, auth, 100, 1, Some(&[0xfe, 0, 0xff, 0]));
            receive(&mut sender, &first);
            receive(&mut sender, &first); // exact duplicate

            // A different T3 is a distinct delay observation but the same BER copy.
            receive(
                &mut sender,
                &ber_copy(&request, auth, 100, 2, Some(&[0; 4])),
            );
            // A reordered copy with a different reflector sequence counts.
            let pad = [0xff, 0, 0xff, 0, 0xff, 0, 0xff, 3];
            receive(&mut sender, &ber_copy(&request, auth, 99, 3, Some(&pad)));

            let stats = &sender.ber.as_ref().unwrap().summary;
            assert_eq!(stats.replies_received, 3);
            assert_eq!(stats.forward.excluded_samples, 0);
            assert_eq!(stats.reverse.excluded_samples, 0);
            assert_eq!(stats.forward.packets_received, 1);
            assert_eq!(stats.forward.padding_bits, 128);
            assert_eq!(stats.forward.bit_errors, 72);
            assert_eq!(stats.reverse.packets_received, 2);
            assert_eq!(stats.reverse.padding_bits, 96);
            assert_eq!(stats.reverse.bit_errors, 3);
            assert_eq!(stats.reverse.max_burst_bits, Some(2));
            assert_eq!(stats.reverse.bit_error_ratio, Some(3.0 / 96.0));
            assert_eq!(sender.packets_received, 1);
            let delay = sender.measurements.snapshot();
            assert_eq!(delay.unique_replies, 3);
            assert_eq!(delay.duplicate_replies, 1);
        }
    }
}

#[tokio::test]
async fn type12_ber_reused_sender_sequence_requires_the_new_wire_timestamp() {
    let (mut sender, peer) = open_profile("127.0.0.1", true, 2, ClockFormat::NTP, 2, true).await;
    let pad = [0xff, 0, 0xff, 0];
    let old = probe(&mut sender, &peer).await;
    receive(&mut sender, &ber_copy(&old, true, 99, 1, Some(&pad)));
    tokio::time::sleep(Duration::from_millis(2)).await;
    let new = probe(&mut sender, &peer).await;
    assert_eq!(old[..4], new[..4]);
    assert_ne!(old[16..24], new[16..24]);

    // A delayed copy of the old probe must not consume either new sample.
    receive(&mut sender, &ber_copy(&old, true, 100, 2, Some(&[0; 4])));
    assert_eq!(sender.measurements.snapshot().mismatched_replies, 1);
    receive(&mut sender, &ber_copy(&new, true, 100, 3, Some(&pad)));
    let stats = &sender.ber.as_ref().unwrap().summary;
    assert_eq!(stats.replies_received, 2);
    assert_eq!(stats.forward.packets_received, 2);
    assert_eq!(stats.reverse.packets_received, 2);
    assert_eq!(stats.reverse.bit_errors, 0);
}

#[tokio::test]
async fn type12_ber_retains_original_size_after_an_unusable_first_copy() {
    for auth in [false, true] {
        let (mut sender, peer) =
            open_profile("127.0.0.1", auth, 2, ClockFormat::NTP, 2, true).await;
        // Without required MSID, failed TLV integrity excludes BER but
        // still admits the authenticated base for delay measurements.
        Arc::make_mut(&mut sender.conf).micro_session_id = None;
        let request = probe(&mut sender, &peer).await;
        if auth {
            let mut rejected = ber_copy(&request, auth, 98, 1, None);
            rejected[96] ^= 1; // corrupt the base HMAC
            receive(&mut sender, &rejected);
            let stats = &sender.ber.as_ref().unwrap().summary;
            assert_eq!(stats.replies_received, 0);
            assert_eq!(stats.forward.excluded_samples, 0);
            assert_eq!(stats.reverse.excluded_samples, 0);
        }
        let mut bad = ber_copy(&request, auth, 99, 1, None);
        *bad.last_mut().unwrap() ^= 1; // corrupt the TLV HMAC
        receive(&mut sender, &bad);
        assert!(sender.pending.is_empty());
        let stats = &sender.ber.as_ref().unwrap().summary;
        assert_eq!(stats.replies_received, 1);
        assert_eq!(stats.forward.excluded_samples, 1);
        assert_eq!(stats.reverse.excluded_samples, 1);
        assert_eq!(stats.forward.packets_received, 0);
        assert_eq!(stats.reverse.packets_received, 0);

        // A later probe's smaller MTU budget must not invalidate 72/128.
        sender.ber.as_mut().unwrap().summary.padding_bytes = 4;
        receive(&mut sender, &ber_copy(&request, auth, 100, 2, None));
        let stats = &sender.ber.as_ref().unwrap().summary;
        assert_eq!(stats.forward.padding_bits, 128);
        assert_eq!(stats.reverse.packets_received, 0);

        receive(
            &mut sender,
            &ber_copy(&request, auth, 101, 3, Some(&[0xff, 0, 0xff, 0])),
        );
        let stats = &sender.ber.as_ref().unwrap().summary;
        assert_eq!(stats.replies_received, 3);
        assert_eq!(stats.forward.excluded_samples, 1);
        assert_eq!(stats.reverse.excluded_samples, 2);
        assert_eq!(stats.forward.packets_received, 1);
        assert_eq!(stats.reverse.packets_received, 1);
        assert_eq!(stats.reverse.padding_bits, 32);
        assert_eq!(sender.packets_received, 1);
    }
}

#[tokio::test]
async fn short_replies_need_full_echo_but_may_omit_trailing_fields() {
    for ip in ["127.0.0.1", "::1"] {
        let (mut sender, peer) = open(ip, false, 2, ClockFormat::NTP).await;
        Arc::make_mut(&mut sender.conf).micro_session_id = None;
        let request = probe(&mut sender, &peer).await;
        let valid = reflected(&request, false, 1);
        for len in [0, 24, 27, 28, 32, 35] {
            receive(&mut sender, &valid[..len]);
            assert_eq!(sender.packets_received, 0);
            assert_eq!(sender.pending.len(), 1);
        }
        // TWAMP Light's 41-byte reflected base includes the complete echoed T1.
        // Also admit 36 bytes: the unused tail can still be zero-filled.
        receive(&mut sender, &valid[..36]);
        assert_eq!(sender.packets_received, 1);
        assert_eq!(sender.measurements.snapshot().mismatched_replies, 6);
        let next = probe(&mut sender, &peer).await;
        receive(&mut sender, &reflected(&next, false, 2)[..41]);
        assert_eq!(sender.packets_received, 2);
    }
}

#[tokio::test]
async fn ecn_reporting_counts_only_admitted_distinct_copies() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            let (mut sender, peer) = open(ip, auth, 2, ClockFormat::NTP).await;
            let request = probe(&mut sender, &peer).await;
            let bytes = reflected(&request, auth, 1);
            let base = if auth { 112 } else { 44 };
            let mut wrong_ssid = bytes.clone();
            let ssid = if auth { 26 } else { 14 };
            wrong_ssid[ssid..ssid + 2].copy_from_slice(&43u16.to_be_bytes());
            if auth {
                let mac = sign(&wrong_ssid[..96]);
                wrong_ssid[96..112].copy_from_slice(&mac);
            }
            receive(&mut sender, &wrong_ssid);
            let mut wrong_echo = bytes.clone();
            wrong_echo[if auth { 64 } else { 28 }] ^= 1;
            if auth {
                let mac = sign(&wrong_echo[..96]);
                wrong_echo[96..112].copy_from_slice(&mac);
            }
            receive(&mut sender, &wrong_echo);
            assert_eq!(sender.measurements.snapshot().ecn.unwrap().replies, 0);
            receive(&mut sender, &bytes);
            receive(&mut sender, &bytes); // exact duplicate
            let ecn = sender.measurements.snapshot().ecn.unwrap();
            assert_eq!(ecn.replies, 1);
            assert_eq!(ecn.usable_cos, 1);
            assert_eq!(ecn.received_ec2, [0, 0, 0, 1]);
            assert_eq!(ecn.rpe, [1, 0, 0, 0]); // legacy must not imply support
            assert_eq!(ecn.reverse_unknown, 1);
            assert_eq!(ecn.reply_ip_ecn, [0, 0, 0, 1]);
            // An independently sequenced burst copy is counted, with a signed
            // applied EC1 response and preserved C provenance.
            let mut additional = bytes;
            additional[..4].copy_from_slice(&100u32.to_be_bytes());
            additional[base + 16] = 0x10;
            additional[base + 22] = 0xb0; // EC1=2, RPE=3
            let end = additional.len() - 20;
            let mut covered = additional[..4].to_vec();
            covered.extend_from_slice(&additional[base..end]);
            additional[end + 4..].copy_from_slice(&sign(&covered));
            if auth {
                let mac = sign(&additional[..96]);
                additional[96..112].copy_from_slice(&mac);
            }
            receive(&mut sender, &additional);
            let summary = sender.measurements.snapshot();
            let ecn = summary.ecn.unwrap();
            assert_eq!(summary.additional_replies, 1);
            assert_eq!(ecn.replies, 2);
            assert_eq!(ecn.rpe, [1, 0, 0, 1]);
            assert_eq!(ecn.conformant_reflected, 1);
            assert_eq!(ecn.reverse_comparable, 0);
            assert_eq!(ecn.reverse_unknown, 2);

            // draft-ietf-bpm-stamp-cos-ecn-00 assigns RPE=01 to unavailable reflector marking. A
            // signed additional copy remains a valid base measurement, but
            // must not manufacture reverse bleaching or a CE transition.
            additional[..4].copy_from_slice(&101u32.to_be_bytes());
            additional[base + 16] = 0;
            additional[base + 22] = 0x90; // EC1=2, RPE=1.
            let mut covered = additional[..4].to_vec();
            covered.extend_from_slice(&additional[base..end]);
            additional[end + 4..].copy_from_slice(&sign(&covered));
            if auth {
                let mac = sign(&additional[..96]);
                additional[96..112].copy_from_slice(&mac);
            }
            receive(&mut sender, &additional);
            receive(&mut sender, &additional); // exact duplicate is not counted
            let summary = sender.measurements.snapshot();
            let ecn = summary.ecn.unwrap();
            assert_eq!(summary.additional_replies, 2);
            assert_eq!(ecn.replies, 3);
            assert_eq!(ecn.rpe, [1, 1, 0, 1]);
            assert_eq!(ecn.reverse.comparable, 0);
            assert_eq!(ecn.reverse.bleaching, 0);
            assert_eq!(ecn.reverse.ce_marked, 0);
            assert_eq!(ecn.reverse.unknown_reasons.reflector_marking_unavailable, 1);
            let json = serde_json::to_value(&ecn).unwrap();
            assert_eq!(
                json["reverse"]["unknown_reasons"]["reflector_marking_unavailable"],
                1
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[tokio::test]
async fn ecn_reporting_receives_ip_metadata_for_all_requested_codepoints() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for ecn in 0..4 {
                let (mut sender, peer) =
                    open_profile(ip, auth, 2, ClockFormat::NTP, ecn, false).await;
                assert_eq!(sender.congestion.is_some(), matches!(ecn, 1 | 2));
                assert_eq!(
                    sender
                        .measurements
                        .snapshot()
                        .ecn
                        .unwrap()
                        .configured_egress_ecn,
                    Some(ecn)
                );
                let request = probe(&mut sender, &peer).await;
                set_egress_tos(&peer, ip == "::1", ecn).unwrap();
                peer.send_to(
                    &reflected(&request, auth, 1),
                    sender.socket.local_addr().unwrap(),
                )
                .await
                .unwrap();
                let (len, ts, reply_ecn) = tokio::time::timeout(
                    Duration::from_secs(2),
                    recv_packet(
                        &sender.socket,
                        &mut sender.recv_buf,
                        &mut sender.cmsg_buf,
                        false,
                        sender.conf.cos,
                        ClockFormat::NTP,
                    ),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(reply_ecn, Some(ecn), "{ip} auth={auth}");
                sender.on_reply(
                    &crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap(),
                    len,
                    ts,
                    reply_ecn,
                );
                let summary = sender.measurements.snapshot().ecn.unwrap();
                assert_eq!(summary.replies, 1);
                assert_eq!(summary.reply_ip_ecn[usize::from(ecn)], 1);
                assert_eq!(summary.unavailable_reply_ip_ecn, 0);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[tokio::test]
async fn ecn_directional_reports_pair_signed_cos_with_received_ip_markings() {
    for ip in ["127.0.0.1", "::1"] {
        for auth in [false, true] {
            for requested in 0..4u8 {
                for observed in 0..4u8 {
                    let (mut sender, peer) =
                        open_profile(ip, auth, 2, ClockFormat::NTP, requested, false).await;
                    let request = probe(&mut sender, &peer).await;
                    let mut bytes = reflected(&request, auth, 1);
                    let base = if auth { 112 } else { 44 };
                    // Independent peer fabricates ingress EC2 and RPE=3;
                    // reverse IP metadata comes from a real marked datagram.
                    bytes[base + 21] = observed << 2;
                    bytes[base + 22] = (requested << 6) | 0x30;
                    let end = bytes.len() - 20;
                    let mut covered = bytes[..4].to_vec();
                    covered.extend_from_slice(&bytes[base..end]);
                    bytes[end + 4..].copy_from_slice(&sign(&covered));
                    set_egress_tos(&peer, ip == "::1", 3 - observed).unwrap();
                    peer.send_to(&bytes, sender.socket.local_addr().unwrap())
                        .await
                        .unwrap();
                    let (len, ts, reply_ecn) = tokio::time::timeout(
                        Duration::from_secs(2),
                        recv_packet(
                            &sender.socket,
                            &mut sender.recv_buf,
                            &mut sender.cmsg_buf,
                            false,
                            sender.conf.cos,
                            ClockFormat::NTP,
                        ),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert_eq!(reply_ecn, Some(3 - observed));
                    let output =
                        crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
                    sender.on_reply(&output, len, ts, reply_ecn);
                    sender.on_reply(&output, len, ts, reply_ecn); // no second diagnostic sample
                    let summary = sender.snapshot().measurements.unwrap().ecn.unwrap();
                    assert_eq!(summary.replies, 1);
                    assert_eq!(summary.forward.comparable, 1);
                    assert_eq!(summary.reverse.comparable, 1);
                    assert_eq!(
                        summary.forward.transitions[usize::from(requested)][usize::from(observed)],
                        1
                    );
                    assert_eq!(
                        summary.reverse.transitions[usize::from(requested)]
                            [usize::from(3 - observed)],
                        1
                    );
                    assert_eq!(summary.forward.unknown, 0);
                    assert_eq!(summary.reverse.unknown, 0);
                }
            }
        }
    }
}

#[tokio::test]
async fn rotation_verifies_the_probe_key_after_replacement_and_first_reply() {
    for auth in [false, true] {
        let (mut sender, peer) = open("127.0.0.1", auth, 4, ClockFormat::NTP).await;
        let old = sender.send_mode.key().unwrap().clone();
        let new = HmacKey::new(vec![0xcd; 16]).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(old.clone());
        sender.key_updates = Some(rx);
        let first = probe(&mut sender, &peer).await;
        tx.send(new.clone()).unwrap();
        sender.send_probe(true).await.unwrap();
        let mut buf = [0; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let second = &buf[..n];
        let reply = |request: &[u8], seq: u32, key: &HmacKey| {
            let mut bytes = reply_fields(request, auth, seq);
            bytes[..4].copy_from_slice(&seq.to_be_bytes());
            let base = if auth { 112 } else { 44 };
            let tag = key.compute_parts([&bytes[..4], &bytes[base..]]);
            bytes.extend_from_slice(&[0, 8, 0, 16]);
            bytes.extend_from_slice(&tag);
            if auth {
                let tag = key.compute(&bytes[..96]);
                bytes[96..112].copy_from_slice(&tag);
            }
            bytes
        };
        // Valid signatures with the wrong generation must not acknowledge
        // a report, learn an MSID or consume a pending probe.
        receive(&mut sender, &reply(&first, 1, &new));
        receive(&mut sender, &reply(second, 2, &old));
        assert_eq!(sender.pending.len(), 2);
        assert_eq!(sender.latched_reflector_msid, None);
        assert_eq!(
            sender.access_report_state.as_ref().unwrap().outcome(),
            crate::stats::AccessReportOutcome::Pending
        );
        receive(&mut sender, &reply(second, 2, &new));
        receive(&mut sender, &reply(&first, 1, &old));
        assert_eq!(sender.packets_received, 2);
        assert!(sender.pending.is_empty());
        receive(&mut sender, &reply(&first, 3, &new));
        assert_eq!(sender.measurements.snapshot().additional_replies, 0);
        receive(&mut sender, &reply(&first, 3, &old));
        assert_eq!(sender.measurements.snapshot().additional_replies, 1);
    }
}

// Read the Type 12 request independently of the sender's TLV codec.
fn authenticated_control(request: &[u8]) -> [u8; 16] {
    let mut offset = 112;
    while request[offset + 1] != 12 {
        offset += 4 + usize::from(u16::from_be_bytes([
            request[offset + 2],
            request[offset + 3],
        ]));
    }
    request[offset..offset + 16].try_into().unwrap()
}

#[tokio::test]
async fn classic_type12_distinguishes_missing_copies_from_an_unanswered_probe() {
    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    for (received, before, after, losses) in [(0u16, 2u16, 1u16, 1u64), (1, 2, 1, 0), (2, 3, 3, 0)]
    {
        let (mut run, peer) = open("127.0.0.1", true, 16, ClockFormat::NTP).await;
        // Earn a two-copy burst, then vary only the number of replies to it.
        for (requested, replies) in [(1u16, 1), (2, received)] {
            let request = next_probe(&mut run, &peer).await;
            let seq = u32::from_be_bytes(request[..4].try_into().unwrap());
            let sent = run.pending[&seq].send_time;
            let mut control = authenticated_control(&request);
            assert_eq!(control[6..8], requested.to_be_bytes());
            control[0] = 0;
            for copy in 0..replies {
                let mut fields = reply_fields(&request, true, 1);
                fields.truncate(112 + 8); // retain the micro-session binding
                fields[..4].copy_from_slice(&u32::from(copy).to_be_bytes());
                fields.extend_from_slice(&[0, 4, 0, 4, 0, 8, 0xb0, 0]); // clean ECT(0)
                fields.extend_from_slice(&control);
                let reply = signed_reply(fields, true);
                run.recv_buf[..reply.len()].copy_from_slice(&reply);
                let mut arrival = Arrival::new(ClockFormat::NTP, None, Some(2));
                arrival.at = sent + Duration::from_millis(1 + u64::from(copy));
                run.on_reply_at(&output, reply.len(), arrival);
            }
            if requested == 2 {
                let deadline = sent + run.timeout;
                for (at, count) in [
                    (deadline - Duration::from_nanos(1), before),
                    (deadline, after),
                ] {
                    run.expire_at(at);
                    let burst = run.measurements.burst.as_mut().unwrap();
                    burst.prepare(at, run.congestion.as_ref());
                    assert_eq!(
                        burst.request().value[2..4],
                        count.to_be_bytes(),
                        "received={received}"
                    );
                }
            }
        }
        let summary = run.measurements.snapshot();
        assert_eq!(
            summary.unobserved_requested_replies,
            2 - u64::from(received)
        );
        assert_eq!(run.packets_lost, losses);
        let congestion = run.congestion.as_ref().unwrap().summary();
        assert_eq!(congestion.ce_replies, 0);
        assert_eq!(congestion.backoffs_applied, losses);
    }
}

#[tokio::test]
async fn type12_growth_requires_distinct_signed_copies_and_restarts_after_c_or_ce() {
    let (mut run, peer) = open("::1", true, 16, ClockFormat::NTP).await;
    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    let mut buffer = [0; 2048];
    // Two copies with identical sequence and T3 count once. Missing the
    // other copy cannot increase the next probe to three.
    for (index, expected) in [1u16, 2, 2, 1, 2, 1, 1, 2].into_iter().enumerate() {
        run.send_probe(false).await.unwrap();
        let size = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let request = &buffer[..size];
        let mut control = authenticated_control(request);
        assert_eq!(&control[6..8], &expected.to_be_bytes(), "step {index}");
        control[0] = if index == 2 { 0x10 } else { 0 };
        let mut response = reply_fields(request, true, index as u32 + 1);
        // Keep only the validated micro-session binding before Type 12.
        response.truncate(112 + 8);
        response.extend_from_slice(&control);
        let mut response = signed_reply(response, true);
        if index == 5 {
            *response.last_mut().unwrap() ^= 1;
        }
        let ecn = if index == 4 { 3 } else { 0 };
        for _ in 0..if index == 1 { 2 } else { 1 } {
            run.recv_buf[..response.len()].copy_from_slice(&response);
            run.on_reply(&output, response.len(), None, Some(ecn));
        }
    }
    let summary = run.measurements.snapshot();
    assert_eq!(summary.duplicate_replies, 1);
    assert_eq!(summary.requested_replies, 12);
}

#[tokio::test]
async fn learned_peer_is_carried_by_subsequent_signed_probes_after_mtu_refit() {
    for auth in [false, true] {
        let (mut sender, peer) =
            open_profile("127.0.0.1", auth, 2, ClockFormat::NTP, 2, true).await;
        #[cfg(target_os = "linux")]
        assert!(sender.probe_template.is_some());
        let base = if auth {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        let request_id = |wire: &[u8]| {
            let tlvs = TlvList::parse(&wire[base..]).unwrap();
            let id = tlvs
                .non_hmac_tlvs()
                .iter()
                .find(|raw| raw.tlv_type == TlvType::MicroSessionId)
                .unwrap();
            MicroSessionIdTlv::from_raw(id).unwrap()
        };
        let first = probe(&mut sender, &peer).await;
        assert_eq!(request_id(&first), MicroSessionIdTlv::new(7, 0));
        receive(&mut sender, &reflected(&first, auth, 1));
        let next = probe(&mut sender, &peer).await;
        assert_eq!(request_id(&next), MicroSessionIdTlv::new(7, 9));
        // BER places the extra padding after the signature.
        let mut span = crate::tlv::TlvSpan::at(&next, base).unwrap();
        while span.tlv_type != TlvType::Hmac {
            span = crate::tlv::TlvSpan::at(&next, span.end()).unwrap();
        }
        let mut covered = next[..4].to_vec();
        covered.extend_from_slice(&next[base..span.start]);
        assert_eq!(sign(&covered), &next[span.value()]);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reply_ipv6_headers_distinguish_empty_from_truncated_ancillary_data() {
    let receiver = UdpSocket::bind("[::1]:0").await.unwrap();
    let peer = UdpSocket::bind("[::1]:0").await.unwrap();
    assert!(crate::ipv6_ext::enable_capture(&receiver));
    enable_reply_tos_reception(&receiver, true).unwrap();
    let options = ReceiveOptions {
        headers: true,
        want_reply_ecn: true,
        ..Default::default()
    };
    let mut buffer = [0; 128];
    for size in [256, 1, 256] {
        peer.send_to(&[1], receiver.local_addr().unwrap())
            .await
            .unwrap();
        let packet = recv_datagram(
            &receiver,
            &mut buffer,
            &mut vec![0; size],
            options,
            ClockFormat::NTP,
        )
        .await
        .unwrap();
        assert_eq!(packet.headers, (size == 256).then(Vec::new));
        assert_eq!(packet.ecn, (size == 256).then_some(0));
    }
}

#[tokio::test]
async fn destination_budget_tracks_the_signed_request_through_growth_and_reset() {
    let (mut run, peer) = open("127.0.0.1", true, 16, ClockFormat::NTP).await;
    let output = crate::stats::StatsOutput::new(crate::stats::OutputFormat::Json).unwrap();
    Arc::make_mut(&mut run.conf).destination_pps = 10;
    for copies in [1u16, 2, 1] {
        let before = Instant::now();
        let request = next_probe(&mut run, &peer).await;
        let mut control = authenticated_control(&request);
        assert_eq!(control[6..8], copies.to_be_bytes());
        let cost = Duration::from_millis(100 * (1 + u64::from(copies)));
        let charged = run.budget_until.unwrap();
        assert!((before + cost..=Instant::now() + cost).contains(&charged));
        if copies == 1 {
            assert!(run.pacing_deadline().unwrap() > charged);
        }
        // Acknowledge warm-up, then reject the two-copy request. Neither
        // growth nor fallback changes the previous exchange's cost.
        control[0] = if copies == 2 { 0x10 } else { 0 };
        let mut fields = reply_fields(&request, true, 1);
        fields.truncate(112 + 8);
        fields.extend_from_slice(&control);
        let response = signed_reply(fields, true);
        run.recv_buf[..response.len()].copy_from_slice(&response);
        let seq = u32::from_be_bytes(request[..4].try_into().unwrap());
        let mut arrival = Arrival::new(ClockFormat::NTP, None, Some(2));
        arrival.at = run.pending[&seq].send_time + Duration::from_millis(1);
        run.on_reply_at(&output, response.len(), arrival);
        assert_eq!(run.budget_until, Some(charged));
        assert_eq!(run.pacing_deadline(), Some(charged));
    }
}
