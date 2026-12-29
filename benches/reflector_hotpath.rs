//! Reflector hot-path benchmarks through `process_stamp_packet`.
//! Measures parsing, HMAC, TLV processing, and assembly without UDP/socket costs.
//! Covers authenticated and unauthenticated packets with no TLVs, one CoS TLV,
//! or a full measurement chain.
//!
//! ```text
//! cargo bench --bench reflector_hotpath
//! cargo bench --bench reflector_hotpath -- unauth_full_chain
//! ```
//!
//! Reports: `target/criterion/`. For live UDP measurements, see
//! `examples/live_udp_bench.rs` and `doc/benchmarks.md`.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use criterion::{criterion_group, criterion_main, Criterion};

use stamp_suite::configuration::{ClockFormat, TlvHandlingMode};
use stamp_suite::crypto::{HmacKey, HmacKeySet, HmacKeyStore};
use stamp_suite::packets::{PacketAuthenticated, PacketUnauthenticated};
use stamp_suite::receiver::{process_stamp_packet, ProcessingContext};
use stamp_suite::tlv::{
    AccessReportTlv, ClassOfServiceTlv, DirectMeasurementTlv, FollowUpTelemetryTlv, LocationSubTlv,
    LocationSubType, LocationTlv, PacketAddressInfo, TimestampInfoTlv, TimestampMethod, TlvList,
    TypedTlv,
};

#[path = "reflector_hotpath/ber.rs"]
mod ber;

#[path = "reflector_hotpath/headers.rs"]
mod headers;

fn src() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 12345)
}

fn make_ctx<'a>(hmac_key: Option<&'a HmacKey>) -> ProcessingContext<'a> {
    ProcessingContext {
        ingress_ifindex: None,
        packet_local_addr: None,
        replay_verdict: stamp_suite::session::ReplayVerdict::New,
        clock_source: ClockFormat::NTP,
        clock_sync_source: stamp_suite::tlv::SyncSource::Local,
        hardware_clock_sync_source: stamp_suite::tlv::SyncSource::Local,
        error_estimate_wire: 0,
        hmac_key,
        hmac_key_set: None,
        require_hmac: false,
        session_manager: None,
        stateful_reflector: true,
        tlv_mode: TlvHandlingMode::Echo,
        verify_tlv_hmac: hmac_key.is_some(),
        always_sign_tlv_replies: false,
        strict_packets: false,
        validate_base_fields: false,
        max_timestamp_skew_ms: None,
        validate_tlv_framing: false,
        strict_tlv_admission: false,
        #[cfg(feature = "metrics")]
        metrics_enabled: false,
        received_dscp: 0,
        received_ecn: 0,
        reflector_rx_count: Some(100),
        reflector_tx_count: Some(99),
        packet_addr_info: Some(PacketAddressInfo {
            src_addr: src().ip(),
            src_port: src().port(),
            dst_addr: Ipv4Addr::new(127, 0, 0, 2).into(),
            dst_port: 862,
            src_mac: Some([2, 0, 0, 0, 0, 1]),
        }),
        last_reflection: None,
        location_disclosure: Default::default(),
        cos_policy: stamp_suite::cos_policy::permissive(),
        local_addresses: &[],
        local_macs: &[],
        sender_port: 12345,
        return_path_allow_alternate: false,
        mpls_policy: None,
        reflector_member_link_id: None,
        reflect_fixed_header: true,
        reflect_ipv6_ext_header: true,
        captured_headers: None,
        reflected_control_max_count: 16,
        reflected_control_max_size: 1500,
        reflected_control_min_interval_ns: 1_000,
        reflected_control_max_rate: stamp_suite::receiver::REFLECTED_CONTROL_MAX_RATE,
        reflected_control_max_volume: stamp_suite::receiver::REFLECTED_CONTROL_MAX_VOLUME,
        reflected_control_max_duration_ms: stamp_suite::receiver::REFLECTED_CONTROL_MAX_DURATION_MS,
        rx_timestamp: None,
        rx_method: stamp_suite::tlv::TimestampMethod::SwLocal,
        last_reflection_method: stamp_suite::tlv::TimestampMethod::SwLocal,
    }
}

fn build_unauth_base() -> Vec<u8> {
    PacketUnauthenticated {
        sequence_number: 1,
        timestamp: 0,
        error_estimate: 0,
        ssid: 0,
        mbz: [0; 28],
    }
    .to_bytes()
    .to_vec()
}

fn build_auth_base() -> Vec<u8> {
    PacketAuthenticated {
        sequence_number: 1,
        mbz0: [0; 12],
        timestamp: 0,
        error_estimate: 0,
        ssid: 0,
        mbz1: [0; 68],
        hmac: [0; 16],
    }
    .to_bytes()
    .to_vec()
}

/// A "typical" sender TLV chain: CoS + Location + Direct Measurement +
/// Follow-Up Telemetry + Timestamp Info + Access Report.
fn typical_tlv_chain() -> Vec<u8> {
    use stamp_suite::tlv::SyncSource;
    let mut chain = Vec::new();
    chain.extend(ClassOfServiceTlv::new(46, 2).to_raw().to_bytes());
    let mut location = LocationTlv::new();
    location
        .sub_tlvs
        .push(LocationSubTlv::generic_request(LocationSubType::SourceIp));
    location.sub_tlvs.push(LocationSubTlv::generic_request(
        LocationSubType::DestinationIp,
    ));
    chain.extend(location.to_raw().to_bytes());
    chain.extend(DirectMeasurementTlv::new(0).to_raw().to_bytes());
    chain.extend(FollowUpTelemetryTlv::new().to_raw().to_bytes());
    chain.extend(
        TimestampInfoTlv::new(SyncSource::Ntp, TimestampMethod::SwLocal)
            .to_raw()
            .to_bytes(),
    );
    chain.extend(AccessReportTlv::default().to_raw().to_bytes());
    chain
}

fn bench_unauth_no_tlvs(c: &mut Criterion) {
    let packet = build_unauth_base();
    let ctx = make_ctx(None);
    c.bench_function("unauth_no_tlvs", |b| {
        b.iter(|| {
            let _ = process_stamp_packet(
                black_box(&packet),
                black_box(src()),
                black_box(64),
                black_box(false),
                black_box(&ctx),
            );
        });
    });
}

fn bench_timestamp_skew(c: &mut Criterion) {
    let t1 = 0xeed0_0000_8000_0000u64;
    let mut packet = build_unauth_base();
    packet[4..12].copy_from_slice(&t1.to_be_bytes());
    packet[13] = 1;
    let mut ctx = make_ctx(None);
    ctx.rx_timestamp = Some(t1 + (1 << 29)); // 125 ms later, in NTP
    ctx.validate_base_fields = true;
    let mut group = c.benchmark_group("timestamp_skew");
    for (name, limit) in [
        ("base_only", None),
        ("bounded", std::num::NonZeroU32::new(500)),
    ] {
        ctx.max_timestamp_skew_ms = limit;
        assert!(process_stamp_packet(&packet, src(), 64, false, &ctx).is_some());
        group.bench_function(name, |b| {
            b.iter(|| process_stamp_packet(black_box(&packet), src(), 64, false, black_box(&ctx)));
        });
    }
    group.finish();
}

fn bench_unauth_one_tlv(c: &mut Criterion) {
    let mut packet = build_unauth_base();
    packet.extend(ClassOfServiceTlv::new(46, 2).to_raw().to_bytes());
    let ctx = make_ctx(None);
    c.bench_function("unauth_one_tlv", |b| {
        b.iter(|| {
            let _ = process_stamp_packet(
                black_box(&packet),
                black_box(src()),
                black_box(64),
                black_box(false),
                black_box(&ctx),
            );
        });
    });
}

// Include parsing and reply assembly, but exclude netlink and sendmsg.
fn bench_mpls(c: &mut Criterion) {
    if !cfg!(target_os = "linux") {
        return;
    }
    use stamp_suite::mpls::MplsPolicy;
    use stamp_suite::tlv::{ReturnPathAction, ReturnPathTlv};

    let peer = SocketAddr::from(([192, 0, 2, 1], 12345));
    let policy = MplsPolicy::parse(&["192.0.2.1=77:100/200".into()]).unwrap();
    let mut ctx = make_ctx(None);
    ctx.packet_addr_info.as_mut().unwrap().src_addr = peer.ip();
    ctx.mpls_policy = Some(&policy);
    for (name, labels, accepted) in [
        ("mpls/accepted", [100, 200], true),
        ("mpls/reversed", [200, 100], false),
    ] {
        let mut packet = build_unauth_base();
        packet.extend(
            ReturnPathTlv::with_sr_mpls_labels(&labels)
                .to_raw()
                .to_bytes(),
        );
        let reply = process_stamp_packet(&packet, peer, 64, false, &ctx).unwrap();
        assert_eq!(
            matches!(
                reply.return_path_action,
                ReturnPathAction::MplsForward { .. }
            ),
            accepted
        );
        c.bench_function(name, |b| {
            b.iter(|| process_stamp_packet(black_box(&packet), peer, 64, false, black_box(&ctx)));
        });
    }
}

fn bench_unauth_full_chain(c: &mut Criterion) {
    let mut packet = build_unauth_base();
    packet.extend(typical_tlv_chain());
    let ctx = make_ctx(None);
    c.bench_function("unauth_full_chain", |b| {
        b.iter(|| {
            let _ = process_stamp_packet(
                black_box(&packet),
                black_box(src()),
                black_box(64),
                black_box(false),
                black_box(&ctx),
            );
        });
    });
}

fn bench_key_lookup(c: &mut Criterion) {
    let mut keys = HmacKeySet::with_default(HmacKey::new(vec![1; 32]).unwrap());
    for ssid in 0..1024 {
        keys.insert(ssid, HmacKey::new(vec![2; 32]).unwrap());
    }
    let store = HmacKeyStore::new(Some(keys));
    for (name, ssid) in [("default", 1024), ("dedicated", 42), ("overlap", 42)] {
        if name == "overlap" {
            store
                .set(
                    Some(ssid),
                    HmacKey::new(vec![3; 32]).unwrap(),
                    std::time::Duration::from_secs(3600),
                )
                .unwrap();
        }
        c.bench_function(&format!("key_lookup/{name}"), |b| {
            b.iter(|| {
                let keys = store.snapshot();
                black_box(keys.as_deref().unwrap().candidates(black_box(ssid)));
            });
        });
    }
}

fn bench_rotation(c: &mut Criterion) {
    let active = HmacKey::new(vec![1; 32]).unwrap();
    let previous = HmacKey::new(vec![2; 32]).unwrap();
    let store = HmacKeyStore::new(Some(HmacKeySet::with_default(previous.clone())));
    store
        .set(None, active.clone(), std::time::Duration::from_secs(3600))
        .unwrap();
    let snapshot = store.snapshot();
    let mut ctx = make_ctx(None);
    ctx.hmac_key_set = snapshot.as_deref();
    for (mode, auth) in [("auth", true), ("open", false)] {
        for (generation, key) in [("active", &active), ("previous", &previous)] {
            let mut packet = if auth {
                build_auth_base()
            } else {
                build_unauth_base()
            };
            if auth {
                let tag = key.compute(&packet[..96]);
                packet[96..112].copy_from_slice(&tag);
            }
            let base = packet.len();
            let mut chain = TlvList::parse(&typical_tlv_chain()).unwrap();
            chain.set_hmac(key, &packet[..4]);
            packet.extend(chain.to_bytes());
            let reply = process_stamp_packet(&packet, src(), 64, auth, &ctx).unwrap();
            assert!(reply.tlv_processed && reply.tlv_hmac_generated);
            if auth {
                assert_eq!(&reply.data[96..112], &key.compute(&reply.data[..96]));
            }
            let tail = &reply.data[base..];
            TlvList::parse(tail)
                .unwrap()
                .verify_hmac(key, &reply.data[..4], tail)
                .unwrap();
            c.bench_function(&format!("rotation/{mode}/{generation}"), |b| {
                b.iter(|| {
                    process_stamp_packet(black_box(&packet), src(), 64, auth, black_box(&ctx))
                });
            });
        }
    }
}

fn bench_auth_no_tlvs(c: &mut Criterion) {
    let key = HmacKey::new(vec![0xAA; 16]).unwrap();
    // Sign the packet so verification succeeds: this measures the success
    // path, not the early reject path.
    let mut packet = build_auth_base();
    let hmac = stamp_suite::crypto::compute_packet_hmac(&key, &packet, 96);
    packet[96..112].copy_from_slice(&hmac);
    let ctx = make_ctx(Some(&key));
    c.bench_function("auth_no_tlvs", |b| {
        b.iter(|| {
            let _ = process_stamp_packet(
                black_box(&packet),
                black_box(src()),
                black_box(64),
                black_box(true),
                black_box(&ctx),
            );
        });
    });
}

fn bench_auth_full_chain(c: &mut Criterion) {
    let key = HmacKey::new(vec![0xBB; 16]).unwrap();
    let mut base = build_auth_base();
    let hmac = stamp_suite::crypto::compute_packet_hmac(&key, &base, 96);
    base[96..112].copy_from_slice(&hmac);
    let ctx = make_ctx(Some(&key));
    for (name, signed) in [
        ("auth_full_chain", true),
        ("auth_chain_missing_tlv_hmac", false),
    ] {
        let mut packet = base.clone();
        let mut chain = TlvList::parse(&typical_tlv_chain()).unwrap();
        if signed {
            chain.set_hmac(&key, &packet[..4]);
        }
        packet.extend(chain.to_bytes());
        let reply = process_stamp_packet(&packet, src(), 64, true, &ctx)
            .expect("benchmark fixture rejected");
        let returned = TlvList::parse(&reply.data[112..]).unwrap();
        assert!(!returned.non_hmac_tlvs().is_empty());
        assert!(returned
            .non_hmac_tlvs()
            .iter()
            .all(|tlv| tlv.is_integrity_failed() != signed));
        if signed {
            returned
                .verify_hmac(&key, &reply.data[..4], &reply.data[112..])
                .unwrap();
        }
        c.bench_function(name, |b| {
            b.iter(|| {
                process_stamp_packet(
                    black_box(&packet),
                    black_box(src()),
                    black_box(64),
                    black_box(true),
                    black_box(&ctx),
                )
            });
        });
    }
}

/// Measure stateful session lookup/admission with a populated table.
/// Live-backend receive counters and replay classification are excluded.
fn bench_unauth_stateful_sessions(c: &mut Criterion) {
    let manager = std::sync::Arc::new(stamp_suite::session::SessionManager::new(None, None));
    for port in 0..1000u16 {
        let client = SocketAddr::new(src().ip(), 10_000 + port);
        manager.get_or_create_session(client);
    }
    let mut packet = build_unauth_base();
    packet.extend(typical_tlv_chain());
    let mut ctx = make_ctx(None);
    ctx.session_manager = Some(&manager);
    ctx.stateful_reflector = true;
    c.bench_function("unauth_stateful_sessions", |b| {
        b.iter(|| {
            let _ = process_stamp_packet(
                black_box(&packet),
                black_box(src()),
                black_box(64),
                black_box(false),
                black_box(&ctx),
            );
        });
    });
}

criterion_group!(
    benches,
    bench_unauth_no_tlvs,
    bench_timestamp_skew,
    bench_unauth_one_tlv,
    bench_unauth_full_chain,
    bench_mpls,
    bench_key_lookup,
    bench_rotation,
    bench_auth_no_tlvs,
    bench_auth_full_chain,
    bench_unauth_stateful_sessions,
    ber::bench,
    headers::bench,
);
criterion_main!(benches);
