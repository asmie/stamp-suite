use super::cos_control_diagnostics_tests::verified;
use super::diagnostics_tests::{reflect_configured, tlv};
use super::*;
use crate::cos_policy::{CosAdmissionPolicy, CosProfile, DscpSet, EcnSet};
use crate::tlv::{PacketAddressInfo, TlvConformanceReason as Reason};

fn reflect(policy: CosAdmissionPolicy, auth: bool, ipv6: bool, peer_c: bool) -> Transmission {
    reflect_ecn(policy, auth, ipv6, peer_c, 2)
}

fn reflect_ecn(
    policy: CosAdmissionPolicy,
    auth: bool,
    ipv6: bool,
    peer_c: bool,
    ec1: u8,
) -> Transmission {
    let policy = Box::leak(Box::new(policy));
    let mut cos = tlv(4, &[184, 0, ec1 << 6, 0]); // DSCP1=46.
    if peer_c {
        cos[0] |= TlvFlags::C;
    }
    // Three copies spaced 1 ms apart. A C flag the peer sent is cleared by incoming-flag
    // normalization, so only a local third-value fallback sets it.
    cos.extend(tlv(12, &[0, 0, 0, 3, 0, 15, 66, 64, 0, 0, 0, 0]));
    let mut tx = reflect_configured(&cos, auth, ipv6, false, false, |ctx| {
        ctx.cos_policy = policy;
        ctx.received_dscp = 10;
        ctx.received_ecn = 3;
        ctx.reflected_control_min_interval_ns = 0;
        ctx.reflected_control_max_size = 4096;
        ctx.reflected_control_max_rate = u64::MAX;
        ctx.reflected_control_max_volume = u32::MAX;
        let ip = if ipv6 { "::1" } else { "127.0.0.1" }.parse().unwrap();
        ctx.packet_addr_info = Some(PacketAddressInfo {
            src_addr: ip,
            src_port: 4000,
            dst_addr: ip,
            dst_port: 862,
            src_mac: None,
        });
    })
    .unwrap();
    tx.received_dscp = 10;
    tx
}

fn policy(values: &str) -> CosAdmissionPolicy {
    CosAdmissionPolicy::new(DscpSet::parse(values).unwrap(), EcnSet::all(), vec![])
}

fn check(bytes: &[u8], auth: bool, rpd: u8, rpe: u8, c: bool) {
    check_ecn(bytes, auth, rpd, rpe, c, 2);
}

fn check_ecn(bytes: &[u8], auth: bool, rpd: u8, rpe: u8, c: bool, ec1: u8) {
    let list = verified(bytes, auth);
    let cos = list
        .iter()
        .find(|t| t.tlv_type == TlvType::ClassOfService)
        .unwrap();
    assert_eq!(cos.flags.conformant_reflected, c);
    // Ingress DSCP2/EC2 and requested DSCP1/EC1 remain observations/requests.
    assert_eq!(cos.value, [184, 0xac | rpd, (ec1 << 6) | (rpe << 4), 0]);
}

#[test]
fn dscp_admission_marks_signed_bursts_and_counts_only_successful_third_values() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            for peer_c in [false, true] {
                for (values, dscp, rpd, third) in [
                    ("all", 46, 0, false),
                    ("10,34", 10, 1, false),
                    ("0,34", 0, 1, true),
                    ("34", 34, 1, true),
                    ("none", 0, 1, true),
                ] {
                    let mut tx = reflect(policy(values), auth, ipv6, peer_c);
                    let counters = ReflectorCounters::new();
                    for copy in 1..=3 {
                        assert!(tx
                            .send_next(&counters, &RateLimiter::new(0), |bytes, _, options| {
                                assert_eq!(options.tos, (dscp << 2) | 2);
                                check(bytes, auth, rpd, 3, third);
                                Ok(bytes.len())
                            })
                            .is_some());
                        assert_eq!(
                            counters.tlv_conformance_count(Reason::CosDscpFallback),
                            if third { copy } else { 0 }
                        );
                    }
                }
                let mut tx = reflect(policy("34"), auth, ipv6, peer_c);
                let counters = ReflectorCounters::new();
                assert!(tx
                    .send_next(&counters, &RateLimiter::new(0), |b, _, _| Ok(b.len() - 1))
                    .is_none());
                assert_eq!(counters.tlv_conformance_count(Reason::CosDscpFallback), 0);
            }
        }
    }
}

#[test]
fn dscp_marking_retry_never_uses_forbidden_received_value_or_unmarked_restricted_send() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            for (values, first, fallback, rpd, third) in [
                ("all", 46, 10, 1, false),
                ("46", 46, 46, 0, false),
                ("34", 34, 34, 1, true),
                ("10", 10, 10, 1, false),
                ("none", 0, 0, 1, true),
            ] {
                for fails_twice in [false, true] {
                    let mut tx = reflect(policy(values), auth, ipv6, false);
                    let counters = ReflectorCounters::new();
                    let mut attempts = 0;
                    let sent =
                        tx.send_next(&counters, &RateLimiter::new(0), |bytes, _, options| {
                            attempts += 1;
                            if attempts == 1 {
                                assert_eq!(options.tos, (first << 2) | 2);
                                return Err(cos_apply_error(io::ErrorKind::Unsupported.into()));
                            }
                            assert_eq!(options.tos, fallback << 2);
                            check(bytes, auth, rpd, if attempts == 2 { 2 } else { 1 }, third);
                            if fails_twice && attempts == 2 {
                                return Err(cos_apply_error(io::ErrorKind::Unsupported.into()));
                            }
                            assert_eq!(options.apply_tos, attempts == 2);
                            Ok(bytes.len())
                        });
                    assert_eq!(sent.is_some(), !fails_twice || values == "all");
                    assert_eq!(attempts, if fails_twice && values == "all" { 3 } else { 2 });
                    assert_eq!(
                        counters.tlv_conformance_count(Reason::CosDscpFallback),
                        u64::from(third && !fails_twice)
                    );
                }
            }
        }
    }
}

#[test]
fn dscp_route_retry_reselects_policy_and_sets_c_only_for_a_third_value() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            for peer_c in [false, true] {
                for (primary, fallback, first_dscp, final_dscp, first_c, final_c) in [
                    ("34", "46", 34, 46, true, false),
                    ("46", "34", 46, 34, false, true),
                    ("34", "none", 34, 0, true, true),
                ] {
                    let mut tx = reflect(policy(primary), auth, ipv6, peer_c);
                    // Install the same immutable snapshot that semantic processing
                    // builds for alternate/SRv6 destinations.
                    tx.response.cos_reply_policy = Some(super::super::CosReplyPolicy::new(
                        CosProfile::Draft,
                        46,
                        DscpSet::parse(primary).unwrap(),
                        DscpSet::parse(fallback).unwrap(),
                        2,
                        true,
                    ));
                    let alternate = if ipv6 { "[::2]:4000" } else { "127.0.0.2:4000" }
                        .parse()
                        .unwrap();
                    tx.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
                    let counters = ReflectorCounters::new();
                    for _ in 0..3 {
                        let mut attempts = 0;
                        let source = tx.source;
                        let sent = tx.send_next(
                            &counters,
                            &RateLimiter::new(0),
                            |bytes, target, options| {
                                attempts += 1;
                                if target == alternate {
                                    assert_eq!(options.tos, (first_dscp << 2) | 2);
                                    check(bytes, auth, u8::from(first_c), 3, first_c);
                                    return Err(io::ErrorKind::NetworkUnreachable.into());
                                }
                                assert_eq!(target, source);
                                assert_eq!(options.tos, (final_dscp << 2) | 2);
                                check(bytes, auth, u8::from(final_c), 3, final_c);
                                Ok(bytes.len())
                            },
                        );
                        assert!(sent.is_some());
                        assert_eq!(attempts, 2);
                    }
                    assert_eq!(
                        counters.tlv_conformance_count(Reason::CosDscpFallback),
                        if final_c { 3 } else { 0 }
                    );
                }
            }
        }
    }
}

/// `--allowed-dscp none --allowed-ecn none` still answers a CoS request
/// (RFC 8972 §4.4): Default PHB, Not-ECT, RPD=01, RPE=10 and C on every
/// signed copy (draft-ietf-bpm-stamp-cos-ecn-00 §3.2).
#[test]
fn empty_dscp_and_ecn_policy_answers_cos_on_default_marking() {
    for auth in [false, true] {
        for ipv6 in [false, true] {
            let mut tx = reflect(
                CosAdmissionPolicy::new(DscpSet::none(), EcnSet::none(), vec![]),
                auth,
                ipv6,
                false,
            );
            assert_ne!(
                tx.response.return_path_action,
                ReturnPathAction::SuppressReply
            );
            let counters = ReflectorCounters::new();
            for copy in 1..=3 {
                assert!(tx
                    .send_next(&counters, &RateLimiter::new(0), |bytes, _, options| {
                        assert!(options.apply_tos);
                        assert_eq!(options.tos, 0);
                        check(bytes, auth, 1, 2, true);
                        Ok(bytes.len())
                    })
                    .is_some());
                assert_eq!(
                    counters.tlv_conformance_count(Reason::CosDscpFallback),
                    copy
                );
            }
        }
    }
}

#[test]
fn ecn_only_backend_separates_dscp_refusal_from_ecn_and_signs_every_copy() {
    for ipv6 in [false, true] {
        for auth in [false, true] {
            for requested in 0..=3 {
                for allowed in [true, false] {
                    let admitted = if allowed {
                        EcnSet::all()
                    } else {
                        EcnSet::none()
                    };
                    let policy = CosAdmissionPolicy::new(DscpSet::all(), admitted, vec![]);
                    let mut tx = reflect_ecn(policy, auth, ipv6, true, requested);
                    let accepted = allowed && requested != 3;
                    let mark = if accepted { requested } else { 0 };
                    let counters = ReflectorCounters::new();
                    for _ in 0..3 {
                        let sent = tx.send_next_with_marking(
                            MarkingSupport::EcnOnly,
                            &counters,
                            &RateLimiter::new(0),
                            |_, _, _| Ok(1500),
                            |bytes, _, options| {
                                assert!(options.apply_tos);
                                assert_eq!(options.tos, mark);
                                check_ecn(
                                    bytes,
                                    auth,
                                    1,
                                    if accepted { 3 } else { 2 },
                                    false,
                                    requested,
                                );
                                Ok(bytes.len())
                            },
                        );
                        assert!(sent.is_some());
                    }
                    assert_eq!(
                        counters.tlv_conformance_count(Reason::CosMarkingUnavailable),
                        0
                    );
                    assert_eq!(counters.tlv_conformance_count(Reason::CosDscpFallback), 0);
                }
            }
        }
    }
}

#[test]
fn ecn_only_backend_retries_not_ect_once_and_caches_unavailable_per_burst() {
    for (request, failures, expected) in [
        (2, 1, vec![(true, 2, 3), (true, 0, 2)]),
        (2, 2, vec![(true, 2, 3), (true, 0, 2), (false, 0, 1)]),
        (3, 1, vec![(true, 0, 2), (false, 0, 1)]),
        (0, 1, vec![(true, 0, 3), (false, 0, 1)]),
    ] {
        let mut tx = reflect_ecn(policy("all"), true, false, false, request);
        let counters = ReflectorCounters::new();
        let unavailable = !expected.last().unwrap().0;
        for copy in 1..=3 {
            let mut attempts = 0;
            let states = if unavailable && copy > 1 {
                &expected[expected.len() - 1..]
            } else {
                &expected[..]
            };
            let sent = tx.send_next_with_marking(
                MarkingSupport::EcnOnly,
                &counters,
                &RateLimiter::new(0),
                |_, _, _| Ok(1500),
                |bytes, _, options| {
                    let (apply, ecn, rpe) = states[attempts];
                    assert_eq!((options.apply_tos, options.tos), (apply, ecn));
                    check_ecn(bytes, true, 1, rpe, false, request);
                    attempts += 1;
                    if apply && attempts <= failures {
                        return Err(cos_apply_error(io::ErrorKind::Unsupported.into()));
                    }
                    Ok(bytes.len())
                },
            );
            assert!(sent.is_some());
            assert_eq!(attempts, states.len());
            assert_eq!(
                counters.tlv_conformance_count(Reason::CosMarkingUnavailable),
                if unavailable { copy } else { 0 }
            );
        }
    }
}

#[test]
fn ecn_only_backend_checks_restrictions_before_sending_and_after_route_changes() {
    for restricted in ["none", "0", "46", "10,34"] {
        for alternate in [false, true] {
            let mut tx = reflect(policy(restricted), true, false, false);
            let other = "127.0.0.2:4000".parse().unwrap();
            if alternate {
                tx.response.return_path_action = ReturnPathAction::AlternateAddress(other);
                tx.response.cos_reply_policy = Some(super::super::CosReplyPolicy::new(
                    CosProfile::Draft,
                    46,
                    DscpSet::all(),
                    DscpSet::parse(restricted).unwrap(),
                    2,
                    true,
                ));
            }
            let mut attempts = 0;
            let result = tx.try_send_next_with_mtu(
                MarkingSupport::EcnOnly,
                &ReflectorCounters::new(),
                &RateLimiter::new(0),
                |_, _, _| Ok(1500),
                |bytes, target, _| {
                    assert_eq!(target, other);
                    check(bytes, true, 1, 3, false);
                    attempts += 1;
                    Err(io::ErrorKind::NetworkUnreachable.into())
                },
            );
            assert_eq!(result, Err("cos_policy"));
            assert_eq!(attempts, usize::from(alternate));
        }
    }
}

#[cfg(windows)]
#[test]
fn windows_reflector_marks_permitted_ecn_and_suppresses_restricted_dscp() {
    use crate::net_policy::winsock_ecn::ReplyEcn;
    use std::net::UdpSocket;
    for ipv6 in [false, true] {
        let ip = if ipv6 { "::1" } else { "127.0.0.1" };
        let receive = UdpSocket::bind((ip, 0)).unwrap();
        receive
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let socket = UdpSocket::bind((ip, 0)).unwrap();
        let target = receive.local_addr().unwrap();
        receive.connect(socket.local_addr().unwrap()).unwrap();
        let receiver = ReplyEcn::enable(&receive, target.ip()).unwrap();
        let mut sender = DatagramSender::new(&socket);
        let mut data = [0; 512];
        for auth in [false, true] {
            for request in [2, 3, 1, 0] {
                let mut tx = reflect_ecn(policy("all"), auth, ipv6, false, request);
                tx.source = target;
                for _ in 0..3 {
                    assert!(tx
                        .send_next_with_marking(
                            DatagramSender::MARKING,
                            &ReflectorCounters::new(),
                            &RateLimiter::new(0),
                            |_, _, _| Ok(1500),
                            |b, dst, opt| sender.send(b, dst, opt),
                        )
                        .is_some());
                    let (len, observed) = receiver.recv(&receive, &mut data).unwrap();
                    assert_eq!(observed, Some(if request == 3 { 0 } else { request }));
                    check_ecn(
                        &data[..len],
                        auth,
                        1,
                        if request == 3 { 2 } else { 3 },
                        false,
                        request,
                    );
                }
            }
            let mut tx = reflect(policy("34"), auth, ipv6, false);
            tx.source = target;
            assert!(tx
                .send_next_with_marking(
                    DatagramSender::MARKING,
                    &ReflectorCounters::new(),
                    &RateLimiter::new(0),
                    |_, _, _| Ok(1500),
                    |b, dst, opt| sender.send(b, dst, opt),
                )
                .is_none());
            receive.set_nonblocking(true).unwrap();
            assert_eq!(
                receive.recv(&mut data).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            receive.set_nonblocking(false).unwrap();
        }
    }
}

/// A restricted set the backend cannot enforce is a policy drop, not a
/// failed send, also after a route fallback to an empty-policy source.
#[test]
fn unenforceable_dscp_after_route_fallback_is_a_cos_policy_drop() {
    for ipv6 in [false, true] {
        let mut tx = reflect(policy("34"), false, ipv6, false);
        tx.response.cos_reply_policy = Some(super::super::CosReplyPolicy::new(
            CosProfile::Draft,
            46,
            DscpSet::parse("34").unwrap(),
            DscpSet::parse("none").unwrap(),
            2,
            true,
        ));
        let alternate = if ipv6 { "[::2]:4000" } else { "127.0.0.2:4000" }
            .parse()
            .unwrap();
        tx.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
        let mut attempts = 0;
        let reason = tx.try_send_next_with_mtu(
            MarkingSupport::TrafficClass,
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |_, _, _| Ok(usize::MAX),
            |_, target, options| {
                attempts += 1;
                if target == alternate {
                    return Err(io::ErrorKind::NetworkUnreachable.into());
                }
                // The source admits nothing, so the Default PHB is selected;
                // the marking operation itself then fails twice.
                assert_eq!(options.tos >> 2, 0);
                Err(cos_apply_error(io::ErrorKind::Unsupported.into()))
            },
        );
        assert_eq!(reason, Err("cos_policy"));
        assert_eq!(attempts, 3);
    }
}

#[test]
fn rfc8972_rechecks_dscp1_on_reroute_and_signs_zero_reserved_bits_on_retry() {
    for ipv6 in [false, true] {
        let mut tx = reflect(
            policy("none").with_profile(CosProfile::Rfc8972),
            true,
            ipv6,
            true,
        );
        let alternate = if ipv6 { "[::2]:4000" } else { "127.0.0.2:4000" }
            .parse()
            .unwrap();
        let source = tx.source;
        tx.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
        tx.response.cos_reply_policy = Some(super::super::CosReplyPolicy::new(
            CosProfile::Rfc8972,
            46,
            DscpSet::none(),
            DscpSet::all(),
            2,
            true,
        ));
        let counters = ReflectorCounters::new();
        for _ in 0..3 {
            let mut attempts = 0;
            let sent = tx.send_next(&counters, &RateLimiter::new(0), |bytes, target, options| {
                attempts += 1;
                assert!(options.apply_tos);
                match attempts {
                    1 => {
                        assert_eq!(target, alternate);
                        assert_eq!(options.tos, 10 << 2);
                        check_ecn(bytes, true, 1, 0, false, 0);
                        Err(io::ErrorKind::NetworkUnreachable.into())
                    }
                    2 => {
                        assert_eq!(target, source);
                        assert_eq!(options.tos, 46 << 2);
                        check_ecn(bytes, true, 0, 0, false, 0);
                        Err(cos_apply_error(io::ErrorKind::Unsupported.into()))
                    }
                    3 => {
                        assert_eq!(target, source);
                        assert_eq!(options.tos, 10 << 2);
                        check_ecn(bytes, true, 1, 0, false, 0);
                        Ok(bytes.len())
                    }
                    _ => panic!("unexpected send attempt"),
                }
            });
            assert!(sent.is_some());
            assert_eq!(attempts, 3);
        }
        assert_eq!(counters.tlv_conformance_count(Reason::CosDscpFallback), 0);
    }
}

#[test]
fn rfc8972_never_substitutes_an_unknown_system_dscp() {
    for (support, expected) in [
        (MarkingSupport::EcnOnly, 0),
        (MarkingSupport::TrafficClass, 2),
    ] {
        let mut tx = reflect(
            policy("all").with_profile(CosProfile::Rfc8972),
            true,
            false,
            false,
        );
        let mut attempts = 0;
        let result = tx.try_send_next_with_mtu(
            support,
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |_, _, _| Ok(1500),
            |bytes, _, options| {
                assert!(options.apply_tos);
                check_ecn(bytes, true, attempts, 0, false, 0);
                attempts += 1;
                Err(cos_apply_error(io::ErrorKind::Unsupported.into()))
            },
        );
        assert_eq!(result, Err("cos_policy"));
        assert_eq!(attempts, expected);
    }
}

#[test]
fn qwave_reply_signs_only_verified_selections_and_rechecks_route_policy() {
    for ipv6 in [false, true] {
        let mut tx = reflect(policy("46"), true, ipv6, false);
        let alternate = if ipv6 { "[::2]:4000" } else { "127.0.0.2:4000" }
            .parse()
            .unwrap();
        let source = tx.source;
        tx.response.return_path_action = ReturnPathAction::AlternateAddress(alternate);
        tx.response.cos_reply_policy = Some(super::super::CosReplyPolicy::new(
            CosProfile::Draft,
            46,
            DscpSet::parse("34").unwrap(),
            DscpSet::all(),
            2,
            true,
        ));
        let mut prepared = Vec::new();
        let sent = tx.send_next_with_marking(
            |target, dscp| {
                prepared.push((target, dscp));
                Ok(dscp != Some(46))
            },
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |_, _, _| Ok(1500),
            |bytes, target, options| {
                check(bytes, true, 1, 3, target == alternate);
                if target == alternate {
                    assert_eq!(options.tos, (34 << 2) | 2);
                    return Err(io::ErrorKind::NetworkUnreachable.into());
                }
                assert_eq!(target, source);
                assert_eq!(options.tos, (10 << 2) | 2);
                Ok(bytes.len())
            },
        );
        assert!(sent.is_some());
        assert_eq!(
            prepared,
            [
                (alternate, Some(34)),
                (source, Some(46)),
                (source, Some(10))
            ]
        );
    }
}

#[test]
fn qwave_reply_keeps_verified_dscp_through_winsock_ecn_failures() {
    for profile in [CosProfile::Draft, CosProfile::Rfc8972] {
        let draft = profile == CosProfile::Draft;
        let mut tx = reflect(policy("46").with_profile(profile), true, false, false);
        let counters = ReflectorCounters::new();
        let mut sends = 0;
        let mut checks = 0;
        for _ in 0..3 {
            let sent = tx.send_next_with_marking(
                |_, dscp| {
                    checks += 1;
                    assert_eq!(dscp, Some(46));
                    Ok(true)
                },
                &counters,
                &RateLimiter::new(0),
                |_, _, _| Ok(1500),
                |bytes, _, options| {
                    let ect = draft && sends == 0;
                    sends += 1;
                    assert_eq!(options.tos, (46 << 2) | if ect { 2 } else { 0 });
                    if draft {
                        let rpe = if ect {
                            3
                        } else if options.apply_tos {
                            2
                        } else {
                            1
                        };
                        check(bytes, true, 0, rpe, false);
                    } else {
                        check_ecn(bytes, true, 0, 0, false, 0);
                    }
                    if options.apply_tos {
                        return Err(cos_apply_error(io::ErrorKind::Unsupported.into()));
                    }
                    Ok(bytes.len())
                },
            );
            assert!(sent.is_some());
        }
        assert_eq!(checks, sends);
        assert_eq!(sends, if draft { 5 } else { 4 });
        assert_eq!(
            counters.tlv_conformance_count(Reason::CosMarkingUnavailable),
            if draft { 3 } else { 0 }
        );
    }
}

#[test]
fn qwave_reply_requires_verified_rfc8972_ingress_copy() {
    for verified in [false, true] {
        let mut tx = reflect(
            policy("46").with_profile(CosProfile::Rfc8972),
            true,
            true,
            false,
        );
        let mut attempts = vec![];
        let sent = tx.try_send_next_with_mtu(
            |_, dscp| {
                attempts.push(dscp);
                Ok(verified && dscp == Some(10))
            },
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |_, _, _| Ok(1500),
            |bytes, _, options| {
                assert!(verified);
                assert_eq!(options.tos, 10 << 2);
                check_ecn(bytes, true, 1, 0, false, 0);
                Ok(bytes.len())
            },
        );
        assert_eq!(attempts, [Some(46), Some(10)]);
        assert_eq!(
            sent.map(|_| ()),
            if verified { Ok(()) } else { Err("cos_policy") }
        );
    }
}

#[test]
fn qwave_cleanup_failure_blocks_ordinary_and_unrestricted_replies() {
    for ordinary in [true, false] {
        let mut tx = if ordinary {
            reflect_configured(&[], false, false, false, false, |_| {}).unwrap()
        } else {
            reflect(policy("all"), false, false, false)
        };
        let source = tx.source;
        let sent = tx.try_send_next_with_mtu(
            |target, dscp| {
                assert_eq!(target, source);
                assert_eq!(dscp, if ordinary { None } else { Some(46) });
                Err(io::ErrorKind::PermissionDenied.into())
            },
            &ReflectorCounters::new(),
            &RateLimiter::new(0),
            |_, _, _| Ok(1500),
            |_, _, _| panic!("uncertain previous flow"),
        );
        assert_eq!(sent, Err("send_failed"));
    }
}
