use super::*;

#[cfg(target_os = "windows")]
#[path = "windows_tests.rs"]
mod windows_tests;

#[cfg(target_os = "macos")]
#[path = "macos_tests.rs"]
mod macos_tests;

#[test]
fn burst_deadlines_preserve_phase_respect_limits_and_discard_backlog() {
    use queue::next_deadline;
    let start = Instant::now();
    let at = |ns| start + Duration::from_nanos(ns);
    let first = next_deadline(None, start, 100, 25);
    assert_eq!(first, at(100));
    // Dispatch overhead and modest wakeup delays do not accumulate.
    let second = next_deadline(Some(first), at(108), 100, 25);
    assert_eq!(second, at(200));
    assert_eq!(next_deadline(Some(second), at(215), 100, 25), at(300));
    // Never recover phase at the expense of an admitted pacing floor.
    assert_eq!(next_deadline(Some(second), at(290), 100, 25), at(315));
    for ns in [300, 301, 1_000_000] {
        assert_eq!(next_deadline(Some(second), at(ns), 100, 25), at(ns + 100));
    }
    let tx = sample(false, ReturnPathAction::Normal);
    let bytes = tx.response.data.len() as u64;
    let tx = tx.with_pacing_limits(0, 3_000_000_000);
    assert_eq!(u64::from(tx.min_gap_ns), bytes.div_ceil(3));
    assert_eq!(tx.with_pacing_limits(100, u64::MAX).min_gap_ns, 100);
}

#[test]
fn concurrent_burst_deadlines_hold_slots_until_cancelled_or_expired() {
    let counters = Arc::new(ReflectorCounters::new());
    let budget = ReplyBudget::new(2, Arc::clone(&counters));
    let limiter = RateLimiter::new(0);
    let mut queue = ReplyQueue::default();
    let due = Instant::now() + Duration::from_secs(1);
    let manager = crate::session::SessionManager::new(None, None);
    let mut sessions = Vec::new();
    for port in [4011, 4012] {
        let mut tx = sample(false, ReturnPathAction::Normal);
        tx.source.set_port(port);
        tx.session = manager.get_or_create_session(tx.source).unwrap();
        sessions.push(Arc::clone(&tx.session));
        tx.send_next(&counters, &limiter, |bytes, _, _| Ok(bytes.len()))
            .unwrap();
        // Coincident absolute deadlines must preserve FIFO order.
        tx.deadline = Some(due);
        queue.schedule_next(budget.reserve().unwrap().attach(tx));
    }
    assert!(budget.reserve().is_none());
    assert!(queue.pop_due_at(due - Duration::from_nanos(1)).is_none());
    let mut first = queue.pop_due_at(due).unwrap();
    assert!(Arc::ptr_eq(&first.transmission.session, &sessions[0]));
    manager
        .expire_matching(first.transmission.source, None)
        .unwrap();
    assert!(first
        .transmission
        .send_next(&counters, &limiter, |_, _, _| panic!(
            "expired session sent a copy"
        ))
        .is_none());
    queue.schedule_next(first);
    let available = budget.reserve().unwrap();
    assert!(budget.reserve().is_none());
    drop(available);
    let second = queue.pop_due_at(due).unwrap();
    assert!(Arc::ptr_eq(&second.transmission.session, &sessions[1]));
    queue.schedule_next(second);
    drop(queue);
    assert!(budget.is_empty());
    assert_eq!(counters.queued_replies_cancelled.load(Ordering::Relaxed), 2);
    assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 2);
}

#[test]
fn reply_budget_covers_handoff_active_send_and_rescheduled_copies() {
    let counters = Arc::new(ReflectorCounters::new());
    let budget = ReplyBudget::new(2, Arc::clone(&counters));
    let (sender, receiver) = std::sync::mpsc::sync_channel(2);
    let first = budget
        .reserve()
        .unwrap()
        .attach(sample(false, ReturnPathAction::Normal));
    assert!(sender.send(first).is_ok());
    let second = budget.reserve().unwrap(); // Packet still being authenticated.
    assert!(budget.reserve().is_none());
    let mut queue = ReplyQueue::default();
    queue.push_at(receiver.recv().unwrap(), Instant::now());
    let mut active = queue.pop_due().unwrap();
    assert!(
        budget.reserve().is_none(),
        "popping must not release the slot"
    );
    active
        .transmission
        .send_next(&counters, &RateLimiter::new(0), |bytes, _, _| {
            Ok(bytes.len())
        })
        .unwrap();
    queue.schedule_next(active);
    assert!(
        budget.reserve().is_none(),
        "remaining copies keep their slot"
    );
    drop(second); // Authentication failure returns the reservation.
    assert!(budget.reserve().is_some());
    drop(queue);
    assert!(budget.is_empty());
    assert_eq!(counters.reply_queue_rejected.load(Ordering::Relaxed), 3);
    assert_eq!(counters.queued_replies_cancelled.load(Ordering::Relaxed), 2);
    assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 1);
    assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 4);
}

#[test]
fn reply_budget_is_shared_by_concurrent_producers_and_closed_handoffs() {
    let counters = Arc::new(ReflectorCounters::new());
    let budget = ReplyBudget::new(4, Arc::clone(&counters));
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let budget = &budget;
            let barrier = &barrier;
            scope.spawn(move || {
                let reservation = budget.reserve();
                barrier.wait();
                assert_eq!(budget.used.load(Ordering::Acquire), 4);
                barrier.wait();
                drop(reservation);
            });
        }
    });
    assert!(budget.is_empty());
    assert_eq!(counters.reply_queue_rejected.load(Ordering::Relaxed), 12);
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    drop(receiver);
    let work = budget
        .reserve()
        .unwrap()
        .attach(sample(true, ReturnPathAction::Normal));
    drop(sender.try_send(work));
    assert!(budget.is_empty());
    assert_eq!(counters.queued_replies_cancelled.load(Ordering::Relaxed), 3);
}

#[test]
fn shutdown_drain_finishes_early_or_at_an_immutable_deadline() {
    let now = Instant::now();
    let mut drain = ShutdownDrain::default();
    assert!(!drain.finished(now, true));
    drain.begin(now, Duration::from_millis(50));
    drain.begin(now + Duration::from_millis(40), Duration::from_secs(60));
    assert!(!drain.finished(now + Duration::from_millis(49), false));
    assert!(drain.finished(now + Duration::from_millis(50), false));
    assert!(drain.finished(now, true));
    let mut immediate = ShutdownDrain::default();
    immediate.begin(now, Duration::ZERO);
    assert!(immediate.finished(now, false));
}

fn sample(auth: bool, action: ReturnPathAction) -> Transmission {
    let mut data = vec![0; if auth { 112 } else { 44 }];
    data.extend_from_slice(&[0, 4, 0, 4, 184, 0, 0, 0]);
    data.extend_from_slice(&[0, 10, 0, 4, 0, 0, 0, 0]);
    if auth {
        data.extend_from_slice(&[0, 8, 0, 16]);
        data.extend_from_slice(&[0; 16]);
        data.extend_from_slice(&[0; 9]);
    }
    let response = StampResponse {
        cos_request: Some((46, 0)),
        return_path_action: action,
        reflected_control: Some(super::super::ReflectedControlBehavior {
            calculated_size: data.len(),
            max_size: 1500,
            extra_copies: 2,
            interval_ns: 1,
            suppress_reply_ext_headers: false,
        }),
        reply_source: Some("127.0.0.2".parse().unwrap()),
        tlv_hmac_generated: auth,
        tlv_processed: true,
        ..StampResponse::new(data)
    };
    Transmission::new(
        response,
        Arc::new(Session::new(0)),
        "127.0.0.1:4000".parse().unwrap(),
        ClockFormat::NTP,
        auth,
        true,
        auth.then(|| HmacKey::new(vec![0xCD; 16]).unwrap()),
        0,
        true,
    )
}

#[cfg(all(
    target_os = "linux",
    any(feature = "ttl-nix", not(feature = "ttl-pnet"))
))]
#[test]
fn lag_mark_survives_cos_retry_and_route_failure_cannot_unpin_it() {
    let member = crate::lag::reflector::Member { id: 501, mark: 101 };
    let mut tx = sample(true, ReturnPathAction::SameLink(7)).pin_member(member, Some(7));
    let counters = ReflectorCounters::new();
    let mut calls = 0;
    let sent = tx.send_next(&counters, &RateLimiter::new(0), |data, _, opts| {
        calls += 1;
        assert_eq!(opts.egress_ifindex, Some(7));
        assert_eq!(opts.lag_mark, Some(101));
        verify_signatures(data);
        if calls == 1 {
            Err(cos_apply_error(io::Error::other("tos unavailable")))
        } else {
            Err(io::Error::other("no route"))
        }
    });
    assert!(sent.is_none());
    assert_eq!(calls, 2);
    assert_eq!(tx.remaining, 0);
    assert_eq!(tx.session.get_transmitted_count(), 0);
}

fn verify_signatures(data: &[u8]) {
    let key = HmacKey::new(vec![0xCD; 16]).unwrap();
    assert_eq!(
        &data[96..112],
        &crate::crypto::compute_packet_hmac(&key, data, 96)
    );
    let pos = 128; // CoS + Return Path, then HMAC, then symmetric zero padding.
    let mut input = data[..4].to_vec();
    input.extend_from_slice(&data[112..pos]);
    assert_eq!(&data[pos + 4..pos + 20], &key.compute(&input));
}

#[test]
fn cached_socket_options_skip_repeats_and_retry_failed_changes() {
    let mut cached = None;
    let mut sets = 0;
    for _ in 0..32 {
        update_socket_option(&mut cached, 2, || {
            sets += 1;
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(sets, 1, "one setting for an unchanged 32-copy burst");
    assert!(update_socket_option(&mut cached, 1, || {
        sets += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    })
    .is_err());
    assert_eq!(cached, Some(2), "failed option must not become cached");
    update_socket_option(&mut cached, 1, || {
        sets += 1;
        Ok(())
    })
    .unwrap();
    update_socket_option(&mut cached, 1, || panic!("redundant option syscall")).unwrap();
    update_socket_option(&mut cached, 2, || {
        sets += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(sets, 4);
}

#[test]
fn echoed_tlv_hmac_is_sent_unchanged() {
    let mut transmission = sample(true, ReturnPathAction::Normal);
    transmission.response.tlv_hmac_generated = false;
    let digest_at = 128 + 4;
    transmission.response.data[digest_at..digest_at + 16].copy_from_slice(&[0x5A; 16]);
    let counters = ReflectorCounters::new();
    let mut sent = Vec::new();
    transmission.send_next(&counters, &RateLimiter::new(0), |bytes, _, _| {
        sent = bytes.to_vec();
        Ok(bytes.len())
    });
    assert_eq!(&sent[digest_at..digest_at + 16], &[0x5A; 16]);
    // The base HMAC still covers the fresh T3.
    let key = HmacKey::new(vec![0xCD; 16]).unwrap();
    assert_eq!(
        &sent[96..112],
        &crate::crypto::compute_packet_hmac(&key, &sent, 96)
    );
}

#[test]
fn generated_tlv_hmac_is_resigned_at_send_time() {
    let mut transmission = sample(true, ReturnPathAction::Normal);
    let counters = ReflectorCounters::new();
    let mut sent = Vec::new();
    transmission.send_next(&counters, &RateLimiter::new(0), |bytes, _, _| {
        sent = bytes.to_vec();
        Ok(bytes.len())
    });
    verify_signatures(&sent);
}

#[test]
fn incomplete_datagram_does_not_count_or_try_fallbacks() {
    let mut transmission = sample(true, ReturnPathAction::Normal);
    let counters = ReflectorCounters::new();
    let mut attempts = 0;
    assert_eq!(
        transmission.send_next(&counters, &RateLimiter::new(0), |bytes, _, _| {
            attempts += 1;
            Ok(bytes.len() - 1)
        }),
        None
    );
    assert_eq!(attempts, 1);
    assert_eq!(transmission.remaining, 0);
    assert_eq!(transmission.session.get_transmitted_count(), 0);
    assert_eq!(
        transmission.session.peek_sequence_number(),
        0,
        "a failed send must not consume a stateful sequence number"
    );
    assert_eq!(transmission.session.get_last_reflection(), (0, 0));
    assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 0);
    assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn socket_owner_keeps_interleaved_metadata_and_pmtu_policy_isolated() {
    use nix::{
        libc,
        sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrStorage},
    };
    use std::{io::IoSliceMut, os::fd::AsRawFd};
    for ipv6 in [false, true] {
        let ip = if ipv6 { "::1" } else { "127.0.0.1" };
        let peer = std::net::UdpSocket::bind((ip, 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let tx = std::net::UdpSocket::bind((if ipv6 { "::" } else { "0.0.0.0" }, 0)).unwrap();
        let enable: libc::c_int = 1;
        let level = if ipv6 {
            libc::IPPROTO_IPV6
        } else {
            libc::IPPROTO_IP
        };
        let receive_tos = if ipv6 {
            libc::IPV6_RECVTCLASS
        } else {
            libc::IP_RECVTOS
        };
        // SAFETY: `peer` owns the open fd for the call; the pointer and length
        // describe the live `enable` c_int.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    peer.as_raw_fd(),
                    level,
                    receive_tos,
                    std::ptr::addr_of!(enable).cast(),
                    std::mem::size_of_val(&enable) as _,
                )
            },
            0
        );
        let mut sender = DatagramSender::new(&tx);
        // Repeated and alternating requests on one socket must not inherit
        // source, DSCP/ECN or fragmentation policy from their predecessor.
        for (index, (tos, controlled, pinned, apply_tos)) in [
            (185, true, true, true),
            (0, false, false, true),
            (43, true, false, true),
            (43, true, true, true),
            // The unavailable-marking fallback omits only marking: source and DF stay set.
            (185, true, true, false),
            (43, false, false, false),
            (0, false, false, true),
            (185, true, true, true),
        ]
        .into_iter()
        .enumerate()
        {
            let source = if pinned {
                Some(if ipv6 { "::1" } else { "127.0.0.2" }.parse().unwrap())
            } else {
                None
            };
            let options = SendOptions {
                apply_tos,
                tos,
                source,
                egress_ifindex: None,
                mpls: None,
                #[cfg(target_os = "linux")]
                lag_mark: None,
                #[cfg(target_os = "linux")]
                reply_headers: None,
                srh: None,
                dont_fragment: controlled,
            };
            sender
                .send(&[index as u8], peer.local_addr().unwrap(), &options)
                .unwrap();
            let mut bytes = [0; 8];
            let mut iov = [IoSliceMut::new(&mut bytes)];
            let mut control = nix::cmsg_space!(libc::c_int);
            let message = recvmsg::<SockaddrStorage>(
                peer.as_raw_fd(),
                &mut iov,
                Some(&mut control),
                MsgFlags::empty(),
            )
            .unwrap();
            assert_eq!(message.bytes, 1);
            let mut actual_tos = None;
            for cmsg in message.cmsgs().unwrap() {
                match cmsg {
                    ControlMessageOwned::Ipv4Tos(value) => actual_tos = Some(value),
                    ControlMessageOwned::Ipv6TClass(value) => actual_tos = Some(value as u8),
                    _ => {}
                }
            }
            assert_eq!(actual_tos, Some(if apply_tos { tos } else { 0 }));
            let address = message.address.unwrap();
            if !ipv6 {
                assert_eq!(
                    address.as_sockaddr_in().unwrap().ip(),
                    if pinned { "127.0.0.2" } else { "127.0.0.1" }
                        .parse::<std::net::Ipv4Addr>()
                        .unwrap()
                );
            }
            assert_eq!(bytes[0], index as u8);
            let mut discover: libc::c_int = -1;
            let mut length = std::mem::size_of_val(&discover) as libc::socklen_t;
            let option = if ipv6 {
                libc::IPV6_MTU_DISCOVER
            } else {
                libc::IP_MTU_DISCOVER
            };
            // SAFETY: `tx` owns the open fd for the call; `discover` is a live,
            // writable c_int and `length` holds its exact size.
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        tx.as_raw_fd(),
                        level,
                        option,
                        std::ptr::addr_of_mut!(discover).cast(),
                        &mut length,
                    )
                },
                0
            );
            assert_eq!(
                discover,
                if controlled {
                    libc::IP_PMTUDISC_DO
                } else {
                    libc::IP_PMTUDISC_WANT
                }
            );
        }
    }
}

#[test]
fn expiry_cancels_old_burst_before_session_identity_restarts() {
    for cleanup in [false, true] {
        let manager = crate::session::SessionManager::new(Some(Duration::ZERO), Some(1));
        let client: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let mut old = sample(true, ReturnPathAction::Normal);
        old.session = manager.get_or_create_session(client).unwrap();
        let counters = ReflectorCounters::new();
        let limiter = RateLimiter::new(0);
        let send = |data: &[u8], _: SocketAddr, _: &SendOptions| {
            verify_signatures(data);
            Ok(data.len())
        };
        assert_eq!(old.send_next(&counters, &limiter, send), Some(0));
        if cleanup {
            assert_eq!(manager.cleanup_stale_sessions(), 1);
        } else {
            assert!(manager.expire_session(client));
        }
        let mut fresh = sample(true, ReturnPathAction::Normal);
        fresh.session = manager.get_or_create_session(client).unwrap();
        assert_ne!(fresh.session.get_id(), old.session.get_id());
        assert_eq!(fresh.send_next(&counters, &limiter, send), Some(0));
        assert_eq!(
            old.send_next(&counters, &limiter, |_, _, _| panic!("expired burst sent")),
            None
        );
        assert_eq!(old.remaining, 0);
        assert_eq!(old.session.get_transmitted_count(), 1);
        assert_eq!(fresh.send_next(&counters, &limiter, send), Some(1));
    }
}

#[test]
fn every_copy_retries_alternate_with_source_cos_and_valid_signatures() {
    let mut transmission = sample(
        true,
        ReturnPathAction::AlternateAddress("[::1]:4000".parse().unwrap()),
    );
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    let mut attempts = 0;
    for seq in 0..3 {
        assert_eq!(
            transmission.send_next(&counters, &limiter, |data, target, options| {
                attempts += 1;
                if target.is_ipv6() {
                    return Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "injected alternate failure",
                    ));
                }
                assert_eq!(target, "127.0.0.1:4000".parse::<SocketAddr>().unwrap());
                if crate::reply_source::supported() {
                    assert_eq!(options.source, Some("127.0.0.2".parse().unwrap()));
                }
                assert_eq!(options.tos, 184);
                assert_ne!(data[120] & 0x80, 0);
                verify_signatures(data);
                Ok(data.len())
            }),
            Some(seq)
        );
    }
    assert_eq!(attempts, 6);
    assert_eq!(transmission.session.get_transmitted_count(), 3);
    assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 3);
}

#[test]
fn srv6_failure_keeps_cos_and_marks_every_copy() {
    let mut transmission = sample(
        true,
        ReturnPathAction::Srv6Forward {
            sids: vec!["::1".parse().unwrap()],
            destination: None,
        },
    );
    transmission.source = "[::1]:4000".parse().unwrap();
    transmission.response.reply_source = Some("::1".parse().unwrap());
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    let mut shared_header: Option<Arc<[u8]>> = None;
    for seq in 0..3 {
        let mut attempts = 0;
        assert_eq!(
            transmission.send_next(&counters, &limiter, |data, _, options| {
                attempts += 1;
                assert_eq!(options.tos, 184);
                if crate::reply_source::supported() {
                    assert_eq!(options.source, Some("::1".parse().unwrap()));
                }
                if attempts == 1 {
                    let header = options.srh.as_ref().unwrap();
                    if let Some(previous) = &shared_header {
                        assert!(
                            Arc::ptr_eq(previous, header),
                            "SRH storage is reused across copies"
                        );
                    } else {
                        shared_header = Some(Arc::clone(header));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "injected SRH failure",
                    ));
                }
                assert!(options.srh.is_none());
                assert_ne!(data[120] & 0x80, 0);
                verify_signatures(data);
                Ok(data.len())
            }),
            Some(seq)
        );
        assert_eq!(attempts, 2);
    }
}

#[test]
fn cos_failure_uses_zero_ecn_fallback_and_resigns() {
    let mut transmission = sample(true, ReturnPathAction::Normal);
    transmission.response.reply_source = None;
    transmission.received_dscp = 10;
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    let mut attempts = 0;
    assert!(transmission
        .send_next(&counters, &limiter, |data, _, options| {
            attempts += 1;
            if attempts == 1 {
                return Err(cos_apply_error(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "injected CoS failure",
                )));
            }
            assert_eq!(options.tos, 40);
            assert_eq!(data[117] & 3, 1);
            assert_eq!((data[118] >> 4) & 3, 2);
            verify_signatures(data);
            Ok(data.len())
        })
        .is_some());
    assert_eq!(attempts, 2);
}

#[test]
fn unsuccessful_sends_do_not_advance_transmit_or_follow_up_counts() {
    let mut transmission = sample(false, ReturnPathAction::Normal);
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    assert!(transmission
        .send_next(&counters, &limiter, |_, _, _| Err(
            io::ErrorKind::WouldBlock.into()
        ))
        .is_none());
    assert_eq!(transmission.session.get_transmitted_count(), 0);
    assert_eq!(transmission.session.get_last_reflection(), (0, 0));
    assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 1);
    assert_eq!(transmission.remaining, 0);
}

#[test]
fn malformed_tail_stays_opaque_while_prefix_and_hmac_are_refreshed() {
    let key = HmacKey::new(vec![0xAB; 16]).unwrap();
    let mut data = vec![0; 44];
    data[3] = 42;
    data.extend_from_slice(&[0, 5, 0, 12]);
    data.extend_from_slice(&[99; 12]);
    let malformed_offset = data.len();
    data.extend_from_slice(&[0x40, 1, 255, 255, 7]);
    let hmac_offset = data.len();
    data.extend_from_slice(&[0, 8, 0, 16]);
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(&[0; 13]);
    let before = data.clone();
    refresh_telemetry(&mut data, 44, &Session::new(0), true);
    // The processed Direct Measurement TLV before the malformed one gets
    // fresh counters (RFC 8972 §4); S_TxC and everything after stay as sent.
    assert_eq!(&data[48..52], &[99; 4]);
    assert_eq!(&data[52..60], &[0; 8]);
    assert_eq!(&data[malformed_offset..], &before[malformed_offset..]);
    sign_tlvs(&mut data, 44, &key);
    let mut input = data[..4].to_vec();
    input.extend_from_slice(&data[44..hmac_offset]);
    assert_eq!(
        &data[hmac_offset + 4..hmac_offset + 20],
        &key.compute(&input)
    );
}

/// Send-time refresh follows the assembly decision, not the TLV flags alone:
/// an unprocessed reply (TLV-ignore mode, or an echo) keeps a sender's U=0
/// Direct Measurement TLV exactly as received.
#[test]
fn send_time_refresh_updates_only_processed_replies() {
    for processed in [true, false] {
        let mut t = sample(false, ReturnPathAction::Normal);
        t.response.data.truncate(44);
        t.response.data.extend_from_slice(&[0, 5, 0, 12]);
        t.response.data.extend_from_slice(&[99; 12]);
        t.response.tlv_hmac_generated = false;
        t.response.tlv_processed = processed;
        let counters = ReflectorCounters::new();
        let limiter = RateLimiter::new(0);
        for copy in 0u32..3 {
            assert!(t
                .send_next(&counters, &limiter, |data, _, _| {
                    // S_TxC (value[0..4]) is the sender's and never changes.
                    assert_eq!(&data[48..52], &[99; 4]);
                    let r_txc = if processed {
                        copy.to_be_bytes()
                    } else {
                        [99; 4]
                    };
                    assert_eq!(&data[56..60], &r_txc, "copy {copy} processed={processed}");
                    Ok(data.len())
                })
                .is_some());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ipv6_same_link_checks_egress_without_imposing_a_size_limit() {
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    for (action, ipv6, mismatch, queries) in [
        (ReturnPathAction::Normal, true, false, 0),
        (ReturnPathAction::SameLink(7), false, false, 0),
        (ReturnPathAction::SameLink(7), true, false, 1),
        (ReturnPathAction::SameLink(7), true, true, 1),
    ] {
        let expected = matches!(action, ReturnPathAction::SameLink(_)) && !mismatch;
        let mut tx = sample(true, action);
        tx.response.reflected_control = None;
        tx.remaining = 1;
        if ipv6 {
            tx.source = "[2001:db8::1]:4000".parse().unwrap();
            tx.response.reply_source = Some("2001:db8::2".parse().unwrap());
        }
        let source = tx.response.reply_source;
        let mut lookups = 0;
        let sent = tx.send_next_with_mtu(
            &counters,
            &limiter,
            |_, options, _| {
                lookups += 1;
                assert_eq!(options.egress_ifindex, Some(7));
                if mismatch {
                    Err(io::Error::from(io::ErrorKind::NetworkUnreachable))
                } else {
                    Ok(1) // The reply may fragment. Only egress matters.
                }
            },
            |data, _, options| {
                assert!(!options.dont_fragment);
                assert_eq!(options.egress_ifindex, expected.then_some(7));
                assert_eq!(options.source, source);
                assert_eq!(data[120], if mismatch { TlvFlags::U } else { 0 });
                verify_signatures(data);
                Ok(data.len())
            },
        );
        assert_eq!(sent, Some(0));
        assert_eq!(lookups, queries);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn every_copy_pins_source_on_the_actual_socket() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let sender = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let mut sender = DatagramSender::new(&sender);
    let mut transmission = sample(false, ReturnPathAction::Normal);
    transmission.source = receiver.local_addr().unwrap();
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    for seq in 0..3 {
        assert_eq!(
            transmission.send_next(&counters, &limiter, |data, target, options| sender
                .send(data, target, options)),
            Some(seq)
        );
        let mut bytes = [0; 256];
        let (_, from) = receiver.recv_from(&mut bytes).unwrap();
        assert_eq!(from.ip(), "127.0.0.2".parse::<IpAddr>().unwrap());
    }
}
fn sized_sample(auth: bool, size: usize) -> Transmission {
    let mut t = sample(auth, ReturnPathAction::Normal);
    let base = if auth { 112 } else { 44 };
    t.response.data.truncate(base);
    t.response
        .data
        .extend_from_slice(&[0, 12, 0, 12, 5, 220, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0]);
    let padding = size - base - 16 - if auth { 20 } else { 0 };
    t.response.data.extend_from_slice(&[0, 1]);
    t.response
        .data
        .extend_from_slice(&((padding - 4) as u16).to_be_bytes());
    t.response.data.resize(size - if auth { 20 } else { 0 }, 0);
    if auth {
        t.response.data.extend_from_slice(&[0, 8, 0, 16]);
        t.response.data.extend_from_slice(&[0; 16]);
    }
    t.response.reply_source = None;
    t.response.cos_request = None;
    t
}

fn check_sized_signature(data: &[u8], auth: bool) {
    if auth {
        let key = HmacKey::new(vec![0xCD; 16]).unwrap();
        assert_eq!(
            &data[96..112],
            &crate::crypto::compute_packet_hmac(&key, data, 96)
        );
        let pos = data.len() - 20;
        assert_eq!(&data[pos..pos + 4], &[0, 8, 0, 16]);
        let mut input = data[..4].to_vec();
        input.extend_from_slice(&data[112..pos]);
        assert_eq!(&data[pos + 4..], &key.compute(&input));
    }
}

fn single_header_sample(auth: bool, ipv6: bool, kind: u8) -> Transmission {
    let mut t = sample(auth, ReturnPathAction::Normal);
    let base = if auth {
        AUTH_BASE_SIZE
    } else {
        UNAUTH_BASE_SIZE
    };
    t.response.data.truncate(base);
    // Mandatory CoS and Timestamp Information surround the optional header.
    let header_len = if kind == 13 {
        16
    } else if ipv6 {
        40
    } else {
        20
    };
    for (tlv_type, len) in [(4, 4), (kind, header_len), (3, 4)] {
        t.response.data.extend_from_slice(&[0, tlv_type, 0, len]);
        t.response.data.extend(vec![0; usize::from(len)]);
    }
    if auth {
        t.response.data.extend_from_slice(&[0, 8, 0, 16]);
        t.response.data.extend_from_slice(&[0; 16]);
    }
    t.response.reflected_control = None;
    t.response.reply_source = None;
    t.response.cos_request = None;
    t.source = if ipv6 { "[::1]:4000" } else { "127.0.0.1:4000" }
        .parse()
        .unwrap();
    t.remaining = 1;
    t
}

#[test]
fn single_header_reply_checks_mtu_trims_and_resigns() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            for kind in [13, 14] {
                let mut t = single_header_sample(auth, ipv6, kind);
                let base = if auth {
                    AUTH_BASE_SIZE
                } else {
                    UNAUTH_BASE_SIZE
                };
                let cap = base + 16 + if auth { 20 } else { 0 };
                let counters = ReflectorCounters::new();
                let mut queries = 0;
                assert_eq!(
                    t.send_next_with_mtu(
                        &counters,
                        &RateLimiter::new(0),
                        |target, options, refresh| {
                            assert_eq!(target.is_ipv6(), ipv6);
                            assert!(options.dont_fragment);
                            assert!(!refresh);
                            queries += 1;
                            Ok(cap)
                        },
                        |data, _, options| {
                            assert!(options.dont_fragment);
                            assert_eq!(data.len(), cap);
                            assert_eq!(&data[base..base + 8], &[0, 4, 0, 4, 0, 0, 0, 0]);
                            assert_eq!(&data[base + 8..base + 16], &[0, 3, 0, 4, 0, 0, 0, 0]);
                            check_sized_signature(data, auth);
                            Ok(data.len())
                        },
                    ),
                    Some(0)
                );
                assert_eq!(queries, 1, "Type {kind}, auth={auth}, ipv6={ipv6}");
                assert_eq!(t.remaining, 0);
                assert_eq!(t.session.get_transmitted_count(), 1);
                assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 1);
            }
        }
    }
}

#[test]
fn single_header_reply_refuses_missing_mtu_or_oversized_mandatory_fields() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            for kind in [13, 14] {
                for unavailable in [false, true] {
                    let mut t = single_header_sample(auth, ipv6, kind);
                    let base = if auth {
                        AUTH_BASE_SIZE
                    } else {
                        UNAUTH_BASE_SIZE
                    };
                    let cap = base + 15 + if auth { 20 } else { 0 };
                    let counters = ReflectorCounters::new();
                    assert_eq!(
                        t.send_next_with_mtu(
                            &counters,
                            &RateLimiter::new(0),
                            |_, _, _| {
                                if unavailable {
                                    Err(io::Error::new(io::ErrorKind::Unsupported, "no route MTU"))
                                } else {
                                    Ok(cap)
                                }
                            },
                            |_, _, _| panic!("single header reply bypassed its MTU budget"),
                        ),
                        None
                    );
                    assert_eq!(t.remaining, 0);
                    assert_eq!(t.session.get_transmitted_count(), 0);
                    assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 1);
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn single_header_reply_refreshes_mtu_and_resigns_after_emsgsize() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            let mut t = single_header_sample(auth, ipv6, 13);
            let original_len = t.response.data.len();
            let mut queries = Vec::new();
            let mut sends = 0;
            assert_eq!(
                t.send_next_with_mtu(
                    &ReflectorCounters::new(),
                    &RateLimiter::new(0),
                    |_, options, refresh| {
                        assert!(options.dont_fragment);
                        queries.push(refresh);
                        Ok(if refresh {
                            original_len - 20
                        } else {
                            original_len
                        })
                    },
                    |data, _, options| {
                        assert!(options.dont_fragment);
                        check_sized_signature(data, auth);
                        sends += 1;
                        if sends == 1 {
                            assert_eq!(data.len(), original_len);
                            Err(io::Error::from_raw_os_error(nix::libc::EMSGSIZE))
                        } else {
                            assert_eq!(data.len(), original_len - 20);
                            Ok(data.len())
                        }
                    },
                ),
                Some(0)
            );
            assert_eq!(queries, [false, true]);
            assert_eq!(sends, 2);
            assert_eq!(t.session.get_transmitted_count(), 1);
        }
    }
}

#[test]
fn mtu_clamps_ipv4_ipv6_bursts_and_resigns_final_packet() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            let mut t = sized_sample(auth, 1500);
            if ipv6 {
                t.source = "[::1]:4000".parse().unwrap();
            }
            let cap = super::super::mtu_payload_cap(1500, ipv6) as usize;
            let counters = ReflectorCounters::new();
            assert_eq!(
                t.send_next_with_mtu(
                    &counters,
                    &RateLimiter::new(0),
                    |_, _, _| Ok(cap),
                    |data, target, options| {
                        assert_eq!(target.is_ipv6(), ipv6);
                        assert!(options.dont_fragment);
                        assert_eq!(data.len(), cap);
                        assert_eq!(data[if auth { 112 } else { 44 }] & 0x10, 0x10);
                        check_sized_signature(data, auth);
                        Ok(data.len())
                    }
                ),
                Some(0)
            );
            assert_eq!(t.remaining, 0);
            assert_eq!(t.session.get_transmitted_count(), 1);
        }
    }
}

/// Local socket failures drop the reply. They say nothing about the return
/// path, so the reply is not retargeted to the sender with U (RFC 9503 §4). The error kind alone no longer decides this: an
/// unmarked `InvalidData` from the route is an ordinary path failure.
#[test]
fn local_send_errors_drop_without_blaming_the_return_path() {
    let alternate: SocketAddr = "127.0.0.2:4001".parse().unwrap();
    let local = || {
        local_send_error(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "setsockopt",
        ))
    };
    for (cap_fails, local_failure, expected_calls) in
        [(false, true, 1), (true, true, 0), (false, false, 2)]
    {
        let mut t = sized_sample(false, 1500);
        t.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
        let counters = ReflectorCounters::new();
        let mut targets = Vec::new();
        let result = t.send_next_with_mtu(
            &counters,
            &RateLimiter::new(0),
            |target, _, _| {
                if cap_fails && target == alternate {
                    Err(local())
                } else {
                    Ok(2000)
                }
            },
            |data, target, _| {
                targets.push(target);
                if target != alternate {
                    return Ok(data.len());
                }
                Err(if local_failure {
                    local()
                } else {
                    io::Error::new(io::ErrorKind::InvalidData, "route rejected reply")
                })
            },
        );
        let label = format!("cap_fails={cap_fails} local={local_failure}");
        assert_eq!(targets.len(), expected_calls, "{label}");
        if local_failure {
            assert_eq!(result, None, "{label}");
            assert!(targets.iter().all(|t| *t == alternate), "{label}");
            assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 1);
        } else {
            assert_eq!(result, Some(0), "{label}");
            assert_eq!(targets.last(), Some(&t.source));
        }
    }
}

/// Each way a reply is not sent has its own drop reason, so operators can
/// tell an MTU problem or a socket failure apart in the metrics.
#[test]
fn unsent_replies_report_specific_drop_reasons() {
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    // The route cannot carry the mandatory fields.
    let mut t = sized_sample(false, 1500);
    assert_eq!(
        t.try_send_next_with_mtu(
            &counters,
            &limiter,
            |_, _, _| Ok(20),
            |_, _, _| { panic!("an oversized reply must not reach the socket") }
        ),
        Err("mtu_exceeded")
    );
    // EMSGSIZE persists after a fresh route lookup.
    let mut t = sized_sample(false, 1500);
    let mut attempts = 0;
    assert_eq!(
        t.try_send_next_with_mtu(
            &counters,
            &limiter,
            |_, _, _| Ok(2000),
            |_, _, _| {
                attempts += 1;
                Err(message_too_large_error())
            }
        ),
        Err("mtu_exceeded")
    );
    assert_eq!(attempts, 2, "one refreshed retry");
    // The socket is out of buffer space.
    let mut t = sample(false, ReturnPathAction::Normal);
    assert_eq!(
        t.try_send_next_with_mtu(
            &counters,
            &limiter,
            |_, _, _| Ok(2000),
            |_, _, _| { Err(io::ErrorKind::WouldBlock.into()) }
        ),
        Err("send_failed")
    );
    // The public wrapper ends the burst and counts the drop.
    let mut t = sized_sample(false, 1500);
    assert_eq!(
        t.send_next_with_mtu(
            &counters,
            &limiter,
            |_, _, _| Ok(20),
            |_, _, _| unreachable!()
        ),
        None
    );
    assert_eq!(t.remaining, 0);
    assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 1);
}

/// Each route fallback drops one routing request in RFC 9503 §4 order and the
/// sequence ends, so the send loop cannot retry forever. Retargeting resets
/// the marking only when a destination CoS policy must be applied afresh.
#[test]
fn attempt_route_fallbacks_are_ordered_and_finite() {
    let source: SocketAddr = "127.0.0.1:4000".parse().unwrap();
    let alternate: SocketAddr = "127.0.0.2:4001".parse().unwrap();
    for cos_policy in [false, true] {
        let mut attempt = Attempt {
            target: alternate,
            options: SendOptions {
                tos: 0,
                apply_tos: false,
                source: Some("127.0.0.3".parse().unwrap()),
                egress_ifindex: Some(7),
                mpls: None,
                #[cfg(target_os = "linux")]
                lag_mark: None,
                #[cfg(target_os = "linux")]
                reply_headers: None,
                srh: Some(Arc::from([0u8; 24])),
                dont_fragment: true,
            },
            marking: Marking::Unavailable,
            marking_reported: true,
            mtu_refreshed: true,
        };
        let mut data = vec![0; 44];
        let mut steps = 0;
        while attempt.fall_back_route(&mut data, 44, source, None, cos_policy) {
            steps += 1;
            assert!(
                !attempt.mtu_refreshed,
                "each route gets its own MTU refresh"
            );
            match steps {
                1 => assert!(
                    attempt.options.egress_ifindex.is_none() && attempt.options.srh.is_some()
                ),
                2 => assert!(attempt.options.srh.is_none() && attempt.options.source.is_some()),
                3 => assert!(attempt.options.source.is_none() && attempt.target == alternate),
                4 => assert_eq!(attempt.target, source),
                _ => panic!("route fallback did not end"),
            }
        }
        assert_eq!(steps, 4);
        let expected = if cos_policy {
            Marking::Requested
        } else {
            Marking::Unavailable
        };
        assert_eq!(attempt.marking, expected, "cos_policy={cos_policy}");
        assert_eq!(attempt.marking_reported, !cos_policy);
    }
}

#[test]
fn reply_too_large_is_recognized_by_marker_not_kind() {
    let mut data = vec![0; 44];
    data.extend_from_slice(&[0, 1, 0, 8]);
    data.extend_from_slice(&[0; 8]);
    let error = fit_reply_for_test(&mut data, 44, 43, false).unwrap_err();
    assert!(is_reply_too_large(&error));
    assert!(!is_local_send_error(&error));
    assert!(!is_reply_too_large(&io::Error::new(
        io::ErrorKind::InvalidData,
        "other"
    )));
    let local = local_send_error(io::ErrorKind::PermissionDenied.into());
    assert!(is_local_send_error(&local));
    assert_eq!(local.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn fallback_route_restores_original_length_and_c_flag() {
    for auth in [false, true] {
        let mut t = sized_sample(auth, 1500);
        let alternate: SocketAddr = "127.0.0.2:4001".parse().unwrap();
        t.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
        let mut calls = 0;
        assert_eq!(
            t.send_next_with_mtu(
                &ReflectorCounters::new(),
                &RateLimiter::new(0),
                |target, _, _| Ok(if target == alternate { 1000 } else { 2000 }),
                |data, target, _| {
                    calls += 1;
                    check_sized_signature(data, auth);
                    if target == alternate {
                        assert_eq!(data.len(), 1000);
                        assert_eq!(data[if auth { 112 } else { 44 }] & 0x10, 0x10);
                        Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "alternate failed",
                        ))
                    } else {
                        assert_eq!(data.len(), 1500);
                        assert_eq!(data[if auth { 112 } else { 44 }] & 0x10, 0);
                        Ok(data.len())
                    }
                }
            ),
            Some(0)
        );
        assert_eq!(calls, 2);
        assert_eq!(t.remaining, 2);
    }
}

#[test]
fn full_attempt_then_trimmed_mtu_retry_restores_larger_fallback_and_burst_template() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            for copies in [1, 3] {
                let mut t = sized_sample(auth, 1500);
                t.remaining = copies;
                t.source = if ipv6 { "[::1]:4000" } else { "127.0.0.1:4000" }
                    .parse()
                    .unwrap();
                let alternate: SocketAddr = if ipv6 { "[::2]:4001" } else { "127.0.0.2:4001" }
                    .parse()
                    .unwrap();
                t.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
                let template = t.response.data.clone();
                let mut calls = 0;
                let mut queries = Vec::new();
                let counters = ReflectorCounters::new();
                assert_eq!(
                    t.send_next_with_mtu(
                        &counters,
                        &RateLimiter::new(0),
                        |target, _, refresh| {
                            queries.push((target, refresh));
                            Ok(if target == alternate && refresh {
                                1000
                            } else {
                                2000
                            })
                        },
                        |bytes, target, _| {
                            calls += 1;
                            check_sized_signature(bytes, auth);
                            assert_eq!(u32::from_be_bytes(bytes[..4].try_into().unwrap()), 0);
                            let base = if auth {
                                AUTH_BASE_SIZE
                            } else {
                                UNAUTH_BASE_SIZE
                            };
                            assert_eq!(bytes.len(), if calls == 2 { 1000 } else { 1500 });
                            assert_eq!(
                                bytes[base] & TlvFlags::C,
                                if calls == 2 { TlvFlags::C } else { 0 }
                            );
                            match calls {
                                1 => {
                                    assert_eq!(target, alternate);
                                    Err(message_too_large_error())
                                }
                                2 => {
                                    assert_eq!(target, alternate);
                                    Err(io::ErrorKind::AddrNotAvailable.into())
                                }
                                3 => {
                                    assert_ne!(target, alternate);
                                    Ok(bytes.len())
                                }
                                _ => panic!("unbounded fallback attempts"),
                            }
                        }
                    ),
                    Some(0)
                );
                assert_eq!(calls, 3);
                assert_eq!(
                    queries,
                    [(alternate, false), (alternate, true), (t.source, false)]
                );
                assert_eq!(t.remaining, copies - 1);
                assert_eq!(t.session.peek_sequence_number(), 1);
                assert_eq!(t.session.get_transmitted_count(), 1);
                assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 1);
                assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 0);
                if copies > 1 {
                    assert_eq!(t.response.data, template);
                } else {
                    assert!(t.response.data.is_empty());
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn mtu_race_refreshes_budget_without_routing_downgrade() {
    let mut t = sized_sample(true, 1500);
    t.source = "[::1]:4000".parse().unwrap();
    t.response.return_path_action = ReturnPathAction::Srv6Forward {
        sids: vec!["::1".parse().unwrap()],
        destination: None,
    };
    t.response.reply_source = Some("::1".parse().unwrap());
    t.response.cos_request = Some((46, 0));
    // Our macOS backend does not implement source pinning. Preserve its
    // supported policy across the MTU retry rather than requiring Linux's.
    let expected_source = crate::reply_source::supported().then(|| "::1".parse().unwrap());
    let mut attempts = 0;
    let mut queries = Vec::new();
    assert_eq!(
        t.send_next_with_mtu(
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |_, _, refresh| {
                queries.push(refresh);
                Ok(if refresh { 1200 } else { 1500 })
            },
            |data, _, options| {
                attempts += 1;
                assert!(options.srh.is_some());
                assert_eq!(options.source, expected_source);
                assert_eq!(options.tos, 184);
                check_sized_signature(data, true);
                if attempts == 1 {
                    Err(io::Error::from_raw_os_error(nix::libc::EMSGSIZE))
                } else {
                    assert_eq!(data.len(), 1200);
                    Ok(data.len())
                }
            }
        ),
        Some(0)
    );
    assert_eq!(queries, [false, true]);
    assert_eq!(t.remaining, 0);
}

#[test]
fn mandatory_fields_and_unavailable_routes_fail_closed() {
    for auth in [false, true] {
        let mut t = sized_sample(auth, 1500);
        let counters = ReflectorCounters::new();
        assert_eq!(
            t.send_next_with_mtu(
                &counters,
                &RateLimiter::new(0),
                |_, _, _| Ok(50),
                |_, _, _| panic!("oversize send")
            ),
            None
        );
        assert_eq!(t.remaining, 0);
        assert_eq!(t.session.get_transmitted_count(), 0);
        assert_eq!(counters.packets_dropped.load(Ordering::Relaxed), 1);
        let mut t = sized_sample(auth, 1500);
        assert_eq!(
            t.send_next_with_mtu(
                &counters,
                &RateLimiter::new(0),
                |_, _, _| Err(io::Error::new(io::ErrorKind::Unsupported, "no route MTU")),
                |_, _, _| panic!("unchecked send")
            ),
            None
        );
    }
}

#[test]
fn small_remainders_and_header_trimming_keep_valid_tlvs() {
    for auth in [false, true] {
        let base = if auth { 112 } else { 44 };
        for gap in 0..4 {
            let mut t = sized_sample(auth, 1500);
            let mandatory = base + 16 + if auth { 20 } else { 0 };
            assert!(fit_reply_for_test(&mut t.response.data, base, mandatory + gap, true).unwrap());
            assert_eq!(t.response.data.len(), mandatory);
            if auth {
                sign_tlvs(&mut t.response.data, base, t.key.as_ref().unwrap());
            }
        }
        let mut data = vec![0; base];
        data.extend_from_slice(&[0, 14, 0, 20]);
        data.extend_from_slice(&[0; 20]);
        data.extend_from_slice(&[0, 13, 0, 8]);
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&[0, 8, 0, 16]);
        data.extend_from_slice(&[0; 16]);
        assert!(!fit_reply_for_test(&mut data, base, base + 44, false).unwrap());
        assert_eq!(data.len(), base + 44);
        assert_eq!(data[base + 1], 14);
        assert_eq!(data[base + 25], 8);
        assert!(!fit_reply_for_test(&mut data, base, base + 20, false).unwrap());
        assert_eq!(data[base + 1], 8);
    }
}

#[test]
fn clamp_keeps_header_prefix_and_compacts_before_hmac() {
    let base = 112;
    let mut data = vec![0; base];
    // Two padding TLVs surround interleaved headers and mandatory fields.
    // The final small header would fit on its own, but follows a dropped one.
    for (kind, len) in [
        (1, 4),
        (13, 8),
        (14, 20),
        (12, 12),
        (13, 8),
        (1, 20),
        (8, 16),
    ] {
        data.extend_from_slice(&[0, kind, 0, len]);
        data.extend(vec![kind; usize::from(len)]);
    }
    let buffer = data.as_ptr();
    let cap = base + 12 + 16 + 12 + 20;
    assert!(fit_reply_for_test(&mut data, base, cap, true).unwrap());
    assert_eq!(data.as_ptr(), buffer);
    assert_eq!(data.len(), cap);
    let list = crate::tlv::TlvList::parse(&data[base..]).unwrap();
    let kinds: Vec<_> = list.iter().map(|t| t.tlv_type.to_byte()).collect();
    assert_eq!(kinds, [13, 12, 1, 8]);
    let fields = list.non_hmac_tlvs();
    assert_eq!(fields[0].value, [13; 8]);
    assert!(fields[1].flags.conformant_reflected);
    assert_eq!(fields[1].value, [12; 12]);
    assert_eq!(fields[2].value, [0; 8]);
    assert_eq!(list.hmac_tlv().unwrap().value, [8; 16]);
}

#[test]
fn queued_burst_checks_new_mtu_before_each_copy() {
    let mut t = sized_sample(false, 1500);
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    assert_eq!(
        t.send_next_with_mtu(
            &counters,
            &limiter,
            |_, _, _| Ok(1500),
            |data, _, _| Ok(data.len())
        ),
        Some(0)
    );
    assert_eq!(t.remaining, 2);
    assert_eq!(
        t.send_next_with_mtu(
            &counters,
            &limiter,
            |_, _, _| Ok(1200),
            |data, _, _| {
                assert_eq!(data.len(), 1200);
                Ok(data.len())
            }
        ),
        Some(1)
    );
    assert_eq!(t.remaining, 0);
}
#[test]
fn each_follow_up_copy_reports_its_stored_timestamp_method_and_signature() {
    let mut t = sample(true, ReturnPathAction::Normal);
    // Replace the sample's TLVs with Type 3, Follow-Up and final HMAC.
    t.response.data.truncate(112);
    t.response.data.extend_from_slice(&[0, 3, 0, 4, 4, 2, 4, 2]);
    t.response.data.extend_from_slice(&[0, 7, 0, 16]);
    t.response.data.extend_from_slice(&[0; 16]);
    t.response.data.extend_from_slice(&[0, 8, 0, 16]);
    t.response.data.extend_from_slice(&[0; 16]);
    t.session.record_reflection(42, 100);
    let counters = ReflectorCounters::new();
    let limiter = RateLimiter::new(0);
    for (expected_seq, expected_ts, method) in [
        (42, 110, crate::tlv::TimestampMethod::HwAssist),
        (0, 200, crate::tlv::TimestampMethod::SwLocal),
        (1, 300, crate::tlv::TimestampMethod::HwAssist),
    ] {
        assert!(t.session.correct_reflection_timestamp_with_method(
            expected_seq,
            expected_ts,
            method
        ));
        assert!(t
            .send_next(&counters, &limiter, |data, _, _| {
                assert_eq!(&data[116..120], &[4, 2, 4, 2]);
                assert_eq!(&data[124..128], &expected_seq.to_be_bytes());
                assert_eq!(&data[128..136], &expected_ts.to_be_bytes());
                assert_eq!(data[136], method.to_byte());
                check_sized_signature(data, true);
                Ok(data.len())
            })
            .is_some());
    }
}

#[test]
fn reflected_headers_are_trimmed_before_ber_padding() {
    let base = 44;
    let mut data = vec![0; base];
    // BER Count, Extra Padding, Fixed Header, Extension Header, HMAC.
    for (kind, len) in [(241, 4), (1, 128), (14, 20), (13, 8), (8, 16)] {
        data.extend_from_slice(&[0, kind, 0, len]);
        data.extend(vec![0; usize::from(len)]);
    }
    let cap = data.len() - 12;
    assert!(!fit_reply_for_test(&mut data, base, cap, false).unwrap());
    assert_eq!(data.len(), cap);
    let list = crate::tlv::TlvList::parse(&data[base..]).unwrap();
    let kinds: Vec<_> = list.iter().map(|t| t.tlv_type.to_byte()).collect();
    assert_eq!(kinds, [241, 1, 14, 8]);
    assert_eq!(list.non_hmac_tlvs()[1].value.len(), 128);
    // All optional header TLVs gone, but mandatory fields still do not fit:
    // refuse the packet instead of shrinking its BER padding.
    assert!(fit_reply_for_test(&mut data, base, base + 8 + 132 + 20 - 1, false).is_err());
}

#[test]
fn ignored_tos_setter_invalidates_cache_before_not_ect_retry() {
    let mut cached = Some(40);
    let error = apply_verified_tos(&mut cached, 185, || Ok(()), || Ok(40)).unwrap_err();
    assert!(is_cos_apply_error(&error));
    assert_eq!(cached, None);
    let mut retried = false;
    apply_verified_tos(
        &mut cached,
        40,
        || {
            retried = true;
            Ok(())
        },
        || Ok(40),
    )
    .unwrap();
    assert!(retried);
    assert_eq!(cached, Some(40));
    apply_verified_tos(
        &mut cached,
        40,
        || panic!("cached setter"),
        || panic!("cached getter"),
    )
    .unwrap();
}

#[test]
fn failed_tos_setter_and_readback_are_option_errors_and_never_cached() {
    for setter_fails in [false, true] {
        let mut cached = Some(40);
        let error = apply_verified_tos(
            &mut cached,
            185,
            || {
                if setter_fails {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(())
                }
            },
            || Err(io::ErrorKind::InvalidData.into()),
        )
        .unwrap_err();
        assert!(is_cos_apply_error(&error));
        assert_eq!(cached, None);
        assert_eq!(
            error.kind(),
            if setter_fails {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::InvalidData
            }
        );
    }
}

#[test]
fn unavailable_ecn_sets_rpe01_on_every_copy_and_preserves_routing_and_signatures() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            let mut transmission = sample(auth, ReturnPathAction::Normal);
            if ipv6 {
                transmission.source = "[::1]:4000".parse().unwrap();
                transmission.response.reply_source = Some("::1".parse().unwrap());
            }
            transmission.response.cos_request = Some((46, 1));
            transmission.received_dscp = 10;
            let base = if auth { 112 } else { 44 };
            transmission.response.data[base + 6] = 0x70; // EC1=1, RPE=11.
            let source = transmission.source;
            let pinned = transmission.response.reply_source;
            assert!(pinned.is_some(), "exercise a requested source address");
            // Per-datagram source pinning is a Linux capability. Windows and
            // macOS retain kernel source selection while preserving routing.
            let expected_source = if cfg!(target_os = "linux") {
                pinned
            } else {
                None
            };
            let counters = ReflectorCounters::new();
            let mut attempts = 0;
            for seq in 0..3 {
                assert_eq!(
                    transmission.send_next(
                        &counters,
                        &RateLimiter::new(0),
                        |data, dst, options| {
                            attempts += 1;
                            assert_eq!(dst, source);
                            assert_eq!(options.source, expected_source);
                            assert!(options.dont_fragment);
                            if options.apply_tos {
                                assert_eq!(options.tos, if attempts % 3 == 1 { 185 } else { 40 });
                                return Err(cos_apply_error(
                                    io::ErrorKind::PermissionDenied.into(),
                                ));
                            }
                            assert_eq!(data[base] & TlvFlags::C, 0);
                            assert_eq!(data[base + 5] & 3, 1); // RPD=01.
                            assert_eq!((data[base + 6] >> 4) & 3, 1); // RPE=01.
                            assert_eq!(data[base + 6] >> 6, 1); // EC1 preserved.
                            assert_eq!(data[base + 8] & TlvFlags::U, 0); // Return path preserved.
                            if auth {
                                verify_signatures(data);
                            }
                            Ok(data.len())
                        }
                    ),
                    Some(seq)
                );
            }
            // The first copy tries the request, then Not-ECT, then sends
            // unmarked. Later copies to the same target send unmarked at once.
            assert_eq!(attempts, 3 + 1 + 1);
            assert_eq!(counters.packets_reflected.load(Ordering::Relaxed), 3);
            assert_eq!(
                counters
                    .tlv_conformance_count(crate::tlv::TlvConformanceReason::CosMarkingUnavailable),
                3
            );
        }
    }
}

#[test]
fn unavailable_ecn_preserves_independent_c_in_signed_bursts() {
    let mut transmission = sample(true, ReturnPathAction::Normal);
    transmission.response.data[112] |= TlvFlags::C;
    let counters = ReflectorCounters::new();
    for sequence in 0..3 {
        assert_eq!(
            transmission.send_next(&counters, &RateLimiter::new(0), |data, _, options| {
                if options.apply_tos {
                    return Err(cos_apply_error(io::ErrorKind::Unsupported.into()));
                }
                assert_ne!(data[112] & TlvFlags::C, 0);
                assert_eq!((data[118] >> 4) & 3, 1);
                verify_signatures(data);
                Ok(data.len())
            }),
            Some(sequence)
        );
    }
}

#[test]
fn failed_not_ect_request_needs_no_identical_marking_retry() {
    let mut transmission = sample(false, ReturnPathAction::Normal);
    transmission.response.reply_source = None;
    transmission.response.cos_request = Some((0, 0));
    let mut attempts = 0;
    assert!(transmission
        .send_next(
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |data, _, options| {
                attempts += 1;
                if options.apply_tos {
                    return Err(cos_apply_error(io::ErrorKind::Unsupported.into()));
                }
                assert_eq!(data[44] & TlvFlags::C, 0);
                assert_eq!((data[50] >> 4) & 3, 1);
                Ok(data.len())
            }
        )
        .is_some());
    assert_eq!(attempts, 2);
}

#[test]
fn datagram_errors_do_not_trigger_cos_marking_fallback() {
    for kind in [
        io::ErrorKind::Unsupported,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::WouldBlock,
    ] {
        let mut transmission = sample(true, ReturnPathAction::Normal);
        transmission.response.reply_source = None;
        let mut attempts = 0;
        assert!(transmission
            .send_next(
                &ReflectorCounters::new(),
                &RateLimiter::new(0),
                |data, _, options| {
                    attempts += 1;
                    assert_eq!(options.tos, 184);
                    assert!(options.apply_tos);
                    assert_eq!(data[112] & TlvFlags::C, 0);
                    verify_signatures(data);
                    Err(kind.into())
                }
            )
            .is_none());
        assert_eq!(attempts, 1);
    }
}

#[test]
fn cos_unavailable_preserves_opaque_echoes_and_received_fields() {
    for flags in [
        0,
        TlvFlags::C,
        TlvFlags::U,
        TlvFlags::M,
        TlvFlags::I,
        TlvFlags::C | TlvFlags::U,
        TlvFlags::C | TlvFlags::M,
        TlvFlags::C | TlvFlags::I,
    ] {
        let mut data = vec![flags, 4, 0, 4, 185, 0xA3, 0x70, 0];
        let before = data.clone();
        super::super::set_cos_policy_rejected(&mut data, 0);
        super::super::reply_bytes::set_cos_marking_unavailable(&mut data, 0);
        if flags & (TlvFlags::U | TlvFlags::M | TlvFlags::I) == 0 {
            assert_eq!(data, [flags, 4, 0, 4, 185, 0xA1, 0x50, 0]);
        } else {
            assert_eq!(data, before);
        }
    }
}

#[cfg(windows)]
#[test]
fn windows_sender_sends_cos_unavailable_and_ordinary_replies() {
    use std::net::UdpSocket;
    for ip in ["127.0.0.1", "::1"] {
        let receive = UdpSocket::bind((ip, 0)).unwrap();
        receive
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let socket = UdpSocket::bind((ip, 0)).unwrap();
        let mut sender = DatagramSender::new(&socket);
        let destination = receive.local_addr().unwrap();
        for auth in [false, true] {
            let mut transmission = sample(auth, ReturnPathAction::Normal);
            transmission.source = destination;
            transmission.response.reply_source = None;
            assert!(transmission
                .send_next(
                    &ReflectorCounters::new(),
                    &RateLimiter::new(0),
                    |data, dst, options| sender.send(data, dst, options)
                )
                .is_some());
            let mut data = [0; 512];
            let (size, _) = receive.recv_from(&mut data).unwrap();
            let base = if auth { 112 } else { 44 };
            assert_eq!(data[base] & TlvFlags::C, 0);
            assert_eq!((data[base + 6] >> 4) & 3, 1);
            if auth {
                verify_signatures(&data[..size]);
            }
        }
        let mut transmission = sample(false, ReturnPathAction::Normal);
        transmission.source = destination;
        transmission.response.reply_source = None;
        transmission.response.cos_request = None;
        transmission.response.data.truncate(44);
        assert!(transmission
            .send_next(
                &ReflectorCounters::new(),
                &RateLimiter::new(0),
                |data, dst, options| sender.send(data, dst, options)
            )
            .is_some());
        assert_eq!(receive.recv_from(&mut [0; 512]).unwrap().0, 44);
    }
}
