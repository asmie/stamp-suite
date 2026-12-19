//! Reloading the reflector's HMAC keys from a key directory (SIGHUP).
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration};

use clap::Parser;
use stamp_suite::{configuration::Configuration, crypto::HmacKey, receiver};

fn write_key(dir: &Path, ssid: u16, byte: u8) {
    let path = dir.join(format!("{ssid:04x}.key"));
    fs::write(&path, hex::encode([byte; 16])).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
}

fn ssids(shared: &receiver::ReceiverSharedState) -> Vec<u16> {
    let guard = shared.hmac_keys.snapshot();
    let mut ssids = guard.as_ref().map(|set| set.ssids()).unwrap_or_default();
    ssids.sort_unstable();
    ssids
}

#[test]
fn reload_picks_up_new_keys_and_keeps_old_ones_on_error() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    write_key(dir.path(), 1, 0x11);
    let conf = Configuration::parse_from([
        "stamp-suite",
        "--is-reflector",
        "--hmac-key-dir",
        dir.path().to_str().unwrap(),
    ]);
    let shared = receiver::create_shared_state(&conf).unwrap();
    assert_eq!(ssids(&shared), [1]);

    write_key(dir.path(), 2, 0x22);
    assert_eq!(receiver::reload_keys(&conf, &shared).unwrap(), 2);
    assert_eq!(ssids(&shared), [1, 2]);

    // An emptied directory is an error; the loaded keys stay in use.
    for entry in fs::read_dir(dir.path()).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    assert!(receiver::reload_keys(&conf, &shared).is_err());
    assert_eq!(ssids(&shared), [1, 2]);
}

#[test]
fn invalid_directory_entry_rolls_back_the_entire_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), 42, 0x11);
    let fallback = dir.path().join("default.key");
    fs::write(&fallback, hex::encode([0xaa; 16])).unwrap();
    fs::set_permissions(&fallback, fs::Permissions::from_mode(0o400)).unwrap();
    let conf = Configuration::parse_from([
        "stamp-suite",
        "--is-reflector",
        "--hmac-key-dir",
        dir.path().to_str().unwrap(),
    ]);
    let shared = receiver::create_shared_state(&conf).unwrap();
    shared
        .hmac_keys
        .set(
            Some(42),
            HmacKey::new(vec![0x22; 16]).unwrap(),
            Duration::from_secs(60),
        )
        .unwrap();
    let before = shared.hmac_keys.snapshot();
    let original = before.as_ref().unwrap();
    let rejected = || {
        assert!(receiver::reload_keys(&conf, &shared).is_err());
        assert!(Arc::ptr_eq(
            original,
            shared.hmac_keys.snapshot().as_ref().unwrap()
        ));
        assert!(original.candidates(42).unwrap().previous.is_some());
    };

    // Neither a new scope nor a valid default should be published on partial failure.
    write_key(dir.path(), 7, 0x33);
    let path = dir.path().join("002a.key");
    fs::remove_file(&path).unwrap();
    fs::write(&path, "short").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    rejected();
    write_key(dir.path(), 42, 0x44);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    rejected();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    let alias = dir.path().join("2A.bin");
    fs::copy(&path, &alias).unwrap();
    rejected();
    fs::remove_file(&alias).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("missing.key", &path).unwrap();
    rejected();

    // Actual removal is intentional. Unrecognized names are still ignored.
    fs::remove_file(&path).unwrap();
    fs::write(dir.path().join("notes.txt"), "not a key").unwrap();
    assert_eq!(receiver::reload_keys(&conf, &shared).unwrap(), 1);
    assert_eq!(ssids(&shared), [7]);
    let snapshot = shared.hmac_keys.snapshot();
    let fallback = snapshot.as_ref().unwrap().candidates(42).unwrap();
    assert!(fallback.previous.is_none());
    assert_eq!(
        fallback.active.compute(b"x"),
        HmacKey::new(vec![0xaa; 16]).unwrap().compute(b"x")
    );
}

#[test]
fn reload_without_a_key_source_is_an_error() {
    let conf = Configuration::parse_from(["stamp-suite", "--is-reflector"]);
    let shared = receiver::create_shared_state(&conf).unwrap();
    assert!(receiver::reload_keys(&conf, &shared).is_err());
}

#[test]
fn file_reload_rotates_changed_scopes_and_removes_absent_ones() {
    let dir = tempfile::tempdir().unwrap();
    write_key(dir.path(), 42, 0x11);
    write_key(dir.path(), 43, 0x33);
    let mut conf = Configuration::parse_from([
        "stamp-suite",
        "--is-reflector",
        "--hmac-key-dir",
        dir.path().to_str().unwrap(),
        "--hmac-key-overlap-secs",
        "120",
    ]);
    let shared = receiver::create_shared_state(&conf).unwrap();
    fs::remove_file(dir.path().join("002a.key")).unwrap();
    fs::remove_file(dir.path().join("002b.key")).unwrap();
    write_key(dir.path(), 42, 0x22);
    for _ in 0..2 {
        assert_eq!(receiver::reload_keys(&conf, &shared).unwrap(), 1);
        let snap = shared.hmac_keys.snapshot();
        let keys = snap.as_ref().unwrap();
        assert!(keys.candidates(43).is_none());
        let pair = keys.candidates(42).unwrap();
        for (key, byte) in [(pair.active, 0x22), (pair.previous.unwrap(), 0x11)] {
            assert_eq!(
                key.compute(b"x"),
                HmacKey::new(vec![byte; 16]).unwrap().compute(b"x")
            );
        }
    }
    conf.hmac_key_overlap_secs = 0;
    receiver::reload_keys(&conf, &shared).unwrap();
    assert!(shared
        .hmac_keys
        .snapshot()
        .as_ref()
        .unwrap()
        .candidates(42)
        .unwrap()
        .previous
        .is_none());
}
