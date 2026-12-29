//! Exercise the same admission, verification and replay path as both backends.
use super::*;
use crate::crypto::{HmacKeySet, HmacKeyStore, PACKET_HMAC_VERIFICATIONS};

const OVERLAP: Duration = Duration::from_secs(60);

fn key(value: u8) -> HmacKey {
    HmacKey::new(vec![value; 16]).unwrap()
}

fn rotating() -> HmacKeyStore {
    let mut keys = HmacKeySet::with_default(key(3));
    keys.insert(42, key(1));
    let store = HmacKeyStore::new(Some(keys));
    store.set(Some(42), key(2), OVERLAP).unwrap();
    store.set(None, key(4), OVERLAP).unwrap();
    store
}

#[test]
fn base_verification_is_bounded_and_never_tries_the_default_after_a_miss() {
    let store = rotating();
    let manager = Arc::new(SessionManager::new(None, None));
    let counters = ReflectorCounters::new();
    for (seq, signer, attempts, accepted) in [
        (1, 3, 2, false), // previous default
        (1, 4, 2, false), // active default
        (1, 5, 2, false), // unknown key
        (1, 2, 1, true),
        (2, 1, 2, true),
        (3, 1, 1, false), // revoked
    ] {
        if seq == 3 {
            assert!(store.revoke_previous(Some(42)));
        }
        let snapshot = store.snapshot();
        let ctx = ProcessingContext {
            hmac_key_set: snapshot.as_deref(),
            session_manager: Some(&manager),
            ..test_ctx(0, 0)
        };
        let signer = key(signer);
        let data = replay_control_packet(seq, true, Some(&signer), false);
        let before = PACKET_HMAC_VERIFICATIONS.with(|n| n.get());
        let reply =
            process_session_packet_isolated(&data, loopback_src(), 64, true, &ctx, &counters, true);
        assert_eq!(
            PACKET_HMAC_VERIFICATIONS.with(|n| n.get()) - before,
            attempts
        );
        assert_eq!(reply.is_some(), accepted);
        if let Some((response, session, selected)) = reply {
            assert_eq!(session.get_received_count(), seq);
            assert_eq!(
                &response.data[96..112],
                &signer.compute(&response.data[..96])
            );
            assert_eq!(selected.unwrap().compute(b"test"), signer.compute(b"test"));
        } else if seq == 1 {
            assert_eq!(manager.session_count(), 0);
        }
    }
    assert_eq!(manager.acquisitions.load(Ordering::Relaxed), 2);
}

#[test]
fn mixed_generations_echo_failed_tlvs_without_executing_burst() {
    let store = rotating();
    let snapshot = store.snapshot();
    let manager = Arc::new(SessionManager::new(None, None));
    let ctx = ProcessingContext {
        hmac_key_set: snapshot.as_deref(),
        session_manager: Some(&manager),
        ..test_ctx(0, 0)
    };
    let counters = ReflectorCounters::new();
    for (base, extension) in [(1, 2), (2, 1)] {
        let signer = key(base);
        let mut data = replay_control_packet(base.into(), true, Some(&key(extension)), true);
        let mac = signer.compute(&data[..96]);
        data[96..112].copy_from_slice(&mac);
        let (reply, _, selected) = process_session_packet_isolated(
            &data,
            loopback_src(),
            64,
            true,
            &ctx,
            &counters,
            false,
        )
        .unwrap();
        assert_eq!(selected.unwrap().compute(b"base"), signer.compute(b"base"));
        assert_eq!(&reply.data[96..112], &signer.compute(&reply.data[..96]));
        assert!(!reply.tlv_processed && !reply.tlv_hmac_generated);
        assert!(reply.reflected_control.is_none());
        // Type 12 and Type 8 each carry I. Both values, including the
        // rejected digest, must survive verbatim.
        data[112] = 0x20;
        data[128] = 0x20;
        assert_eq!(&reply.data[112..], &data[112..]);
    }
}

#[test]
fn keyed_open_rejects_unrelated_or_revoked_tags_and_signs_unsigned_with_active() {
    let store = rotating();
    let snapshot = store.snapshot();
    let ctx = ProcessingContext {
        hmac_key_set: snapshot.as_deref(),
        always_sign_tlv_replies: true,
        ..test_ctx(0, 0)
    };
    let mut data = replay_control_packet(2, false, None, false);
    data.extend_from_slice(&[0x80, 3, 0, 4, 0, 0, 0, 0]);
    let reply = process_stamp_packet(&data, loopback_src(), 64, false, &ctx).unwrap();
    assert!(reply.tlv_hmac_generated);
    let list = TlvList::parse(&reply.data[44..]).unwrap();
    list.verify_hmac(&key(2), &reply.data[..4], &reply.data[44..])
        .unwrap();

    for signer in [3, 4, 5, 1] {
        if signer == 1 {
            assert!(store.revoke_previous(Some(42)));
        }
        let snapshot = store.snapshot();
        let ctx = ProcessingContext {
            hmac_key_set: snapshot.as_deref(),
            always_sign_tlv_replies: true,
            ..test_ctx(0, 0)
        };
        let data = replay_control_packet(1, false, Some(&key(signer)), true);
        let reply = process_stamp_packet(&data, loopback_src(), 64, false, &ctx).unwrap();
        assert!(reply.reflected_control.is_none());
        assert!(!reply.tlv_processed && !reply.tlv_hmac_generated);
        assert_eq!(reply.data[44], 0x20);
        assert_eq!(reply.data[60], 0x20);
        assert_eq!(&reply.data[64..], &data[64..]);
    }
}

#[test]
fn replay_history_is_shared_across_rotation_and_revocation() {
    for auth in [false, true] {
        let store = HmacKeyStore::new(Some(HmacKeySet::with_default(key(1))));
        let manager = Arc::new(SessionManager::new(None, None));
        let counters = ReflectorCounters::new();
        let send = |seq, signer| {
            let signer = key(signer);
            let mut data = replay_control_packet(seq, auth, Some(&signer), false);
            let base = data.len();
            data.extend_from_slice(&[0x80, 3, 0, 4, 0, 0, 0, 0]);
            let tag = signer.compute_parts([&data[..4], &data[base..]]);
            data.extend_from_slice(&[0x80, 8, 0, 16]);
            data.extend_from_slice(&tag);
            let snapshot = store.snapshot();
            let ctx = ProcessingContext {
                hmac_key_set: snapshot.as_deref(),
                session_manager: Some(&manager),
                ..test_ctx(0, 0)
            };
            process_session_packet_isolated(&data, loopback_src(), 64, auth, &ctx, &counters, true)
                .map(|(reply, session, _)| {
                    assert!(reply.tlv_processed && reply.tlv_hmac_generated);
                    session
                })
        };
        let session = send(10, 1).unwrap();
        store.set(None, key(2), OVERLAP).unwrap();
        assert!(send(10, 2).is_none());
        assert!(Arc::ptr_eq(&session, &send(11, 2).unwrap()));
        assert!(send(11, 1).is_none());
        assert!(Arc::ptr_eq(&session, &send(12, 1).unwrap()));
        assert!(store.revoke_previous(None));
        assert!(send(12, 2).is_none());
        assert!(Arc::ptr_eq(&session, &send(13, 2).unwrap()));
        assert_eq!(counters.packets_replayed.load(Ordering::Relaxed), 3);
    }
}

#[test]
fn strict_tlv_admission_keeps_the_matched_key_and_drops_mixed_generations() {
    let store = rotating();
    let snapshot = store.snapshot();
    let manager = Arc::new(SessionManager::new(None, None));
    let ctx = ProcessingContext {
        strict_tlv_admission: true,
        hmac_key_set: snapshot.as_deref(),
        session_manager: Some(&manager),
        ..test_ctx(0, 0)
    };
    let counters = ReflectorCounters::new();
    let process = |bytes: &[u8], auth| {
        process_session_packet_isolated(bytes, loopback_src(), 64, auth, &ctx, &counters, true)
    };
    for (base, extension) in [(1, 2), (2, 1)] {
        let mut bytes = replay_control_packet(1, true, Some(&key(extension)), true);
        let mac = key(base).compute(&bytes[..96]);
        bytes[96..112].copy_from_slice(&mac);
        assert!(process(&bytes, true).is_none());
    }
    assert_eq!(manager.session_count(), 0);
    for (seq, auth) in [(1, false), (2, true)] {
        let previous = key(1);
        let bytes = replay_control_packet(seq, auth, Some(&previous), true);
        let (reply, _, signer) = process(&bytes, auth).unwrap();
        assert_eq!(signer.unwrap().compute(b"test"), previous.compute(b"test"));
        assert!(reply.tlv_hmac_generated);
        let offset = if auth {
            AUTH_BASE_SIZE
        } else {
            UNAUTH_BASE_SIZE
        };
        let tail = &reply.data[offset..];
        TlvList::parse(tail)
            .unwrap()
            .verify_hmac(&previous, &reply.data[..4], tail)
            .unwrap();
        // Preserve Type 12's one-reply ordering error path.
        let (duplicate, _, _) = process(&bytes, auth).unwrap();
        assert!(duplicate.reflected_control.is_none());
        assert_ne!(duplicate.data[offset] & 0x80, 0);
    }
}
