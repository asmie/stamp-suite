use super::*;

const GRACE: Duration = Duration::from_secs(60);

fn key(byte: u8) -> HmacKey {
    HmacKey::new(vec![byte; 32]).unwrap()
}

fn keys(default: u8, dedicated: u8) -> HmacKeySet {
    let mut keys = HmacKeySet::with_default(key(default));
    keys.insert(42, key(dedicated));
    keys
}

fn assert_pair(set: &HmacKeySet, ssid: u16, active: u8, previous: Option<u8>) {
    let pair = set.candidates(ssid).unwrap();
    assert!(pair.active.same_key(&key(active)));
    assert!(set.for_ssid(ssid).unwrap().same_key(pair.active));
    assert_eq!(
        pair.previous.map(|k| k.compute(b"test")),
        previous.map(|byte| key(byte).compute(b"test")),
    );
}

#[test]
fn dedicated_keys_never_inherit_default_generations() {
    let store = HmacKeyStore::new(Some(keys(1, 2)));
    let mut next = keys(3, 4);
    next.insert(0, key(5));
    store.replace(next, GRACE).unwrap();
    let snapshot = store.snapshot();
    let set = snapshot.as_deref().unwrap();
    assert_pair(set, 0, 5, None);
    assert_pair(set, 42, 4, Some(2));
    assert_pair(set, u16::MAX, 3, Some(1));

    // Removing a scope restores the configured fallback only for new readers.
    assert!(store.remove(Some(42)));
    assert_pair(store.snapshot().as_deref().unwrap(), 42, 3, Some(1));
    assert_pair(set, 42, 4, Some(2));
    store
        .replace(HmacKeySet::with_default(key(6)), GRACE)
        .unwrap();
    assert_pair(store.snapshot().as_deref().unwrap(), 0, 6, Some(3));
}

#[test]
fn expiry_is_exclusive_and_reclamation_waits_for_last_owner() {
    let first = key(1);
    let weak = Arc::downgrade(&first.0);
    let store = HmacKeyStore::new(Some(HmacKeySet::with_default(first)));
    store.set(None, key(2), GRACE).unwrap();
    let snapshot = store.snapshot();
    let set = snapshot.as_deref().unwrap();
    let deadline = set.previous[&None].expires_at;
    for (time, valid) in [
        (deadline - Duration::from_nanos(1), true),
        (deadline, false),
        (deadline + Duration::from_nanos(1), false),
    ] {
        let pair = set.candidates_with_clock(1, || time).unwrap();
        assert_eq!(pair.previous.is_some(), valid);
        assert!(pair.active.same_key(&key(2)));
    }
    store.prune_at(deadline);
    assert_pair(store.snapshot().as_deref().unwrap(), 1, 2, None);
    assert!(weak.upgrade().is_some());
    drop(snapshot);
    assert!(weak.upgrade().is_none());
}

#[test]
fn repeated_rotations_keep_only_the_predecessor_and_do_not_renew_it() {
    let store = HmacKeyStore::new(Some(keys(1, 2)));
    store.set(Some(42), key(3), GRACE).unwrap();
    let deadline = store.snapshot().as_deref().unwrap().previous[&Some(42)].expires_at;
    // The same material in a different allocation must keep the original deadline.
    store.replace(keys(1, 3), GRACE * 2).unwrap();
    store.set(Some(42), key(3), GRACE * 3).unwrap();
    let snapshot = store.snapshot();
    let set = snapshot.as_deref().unwrap();
    assert_eq!(set.previous[&Some(42)].expires_at, deadline);
    assert_pair(set, 42, 3, Some(2));
    assert_pair(set, 43, 1, None);
    store.set(Some(42), key(4), GRACE).unwrap();
    assert_pair(store.snapshot().as_deref().unwrap(), 42, 4, Some(3));
    store.replace(keys(5, 6), GRACE).unwrap();
    assert_pair(store.snapshot().as_deref().unwrap(), 42, 6, Some(4));
    assert!(store.revoke_previous(Some(42)));
    assert!(!store.revoke_previous(Some(42)));
    assert_pair(store.snapshot().as_deref().unwrap(), 42, 6, None);
    assert_pair(store.snapshot().as_deref().unwrap(), 43, 5, Some(1));
}

#[test]
fn immediate_replacement_and_removal_revoke_both_generations() {
    let store = HmacKeyStore::default();
    assert!(!store.remove(None));
    assert!(store.snapshot().is_none());
    store.replace(keys(1, 2), Duration::ZERO).unwrap();
    store.replace(keys(3, 4), GRACE).unwrap();
    store.set(None, key(3), Duration::ZERO).unwrap();
    assert_pair(store.snapshot().as_deref().unwrap(), 0, 3, None);
    assert_pair(store.snapshot().as_deref().unwrap(), 42, 4, Some(2));
    assert!(store.remove(Some(42)));
    assert!(store.remove(None));
    let snapshot = store.snapshot();
    let empty = snapshot.as_deref().unwrap();
    assert!(empty.is_empty());
    assert!(empty.previous.is_empty());
    assert!(empty.candidates(42).is_none());
}

#[test]
fn invalid_overlap_is_atomic_and_immediate_reload_discards_history() {
    let store = HmacKeyStore::new(Some(keys(1, 2)));
    store.replace(keys(3, 4), GRACE).unwrap();
    let before = store.snapshot();
    assert!(store.set(None, key(5), Duration::MAX).is_err());
    assert!(store.replace(keys(5, 6), Duration::MAX).is_err());
    assert!(Arc::ptr_eq(
        before.as_ref().unwrap(),
        store.snapshot().as_ref().unwrap()
    ));
    store.replace(keys(5, 6), Duration::ZERO).unwrap();
    let next = store.snapshot();
    let set = next.as_deref().unwrap();
    assert_pair(set, 42, 6, None);
    assert_pair(set, 0, 5, None);
    assert!(set
        .candidates_with_clock(42, || panic!("unexpected clock read"))
        .is_some());
}

#[test]
fn concurrent_edits_preserve_unrelated_ssids() {
    let store = HmacKeyStore::default();
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for ssid in 0..8u8 {
            let (store, start) = (&store, &start);
            scope.spawn(move || {
                start.wait();
                store.set(Some(ssid.into()), key(ssid), GRACE).unwrap();
                store.set(Some(ssid.into()), key(ssid + 1), GRACE).unwrap();
            });
        }
    });
    let snapshot = store.snapshot();
    let set = snapshot.as_deref().unwrap();
    assert_eq!(set.ssid_count(), 8);
    for ssid in 0..8u8 {
        assert_pair(set, ssid.into(), ssid + 1, Some(ssid));
    }
}
