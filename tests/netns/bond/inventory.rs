//! Exercise the actual inventory and CLI in the same topology as scenario 9.
use super::{emit_pass, emit_skip, ip, link, require_env, setup, NetnsFixture, NsGuard, BOND};
use stamp_suite::{lag::Inventory, session_identity::SessionKey};
use std::process::Command;

fn config(key: SessionKey, prefix: &str, id: u16) -> String {
    format!(
        r#"
bond = "{BOND}"
[[session]]
key = "{key}"
members = [{{id = {id}, interface = "{prefix}0"}}, {{id = 42, interface = "{prefix}1"}}]
[[session]]
key = "8,{client},{local}"
members = [{{id = {id}, interface = "{prefix}1"}}]
"#,
        client = key.client,
        local = key.local
    )
}

fn bind(ns: &str, text: &str) -> Inventory {
    let _guard = NsGuard::enter(ns).unwrap();
    Inventory::bind(text).unwrap()
}

fn check_cli(ns: &str, text: &str, ok: bool) {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), text).unwrap();
    let result = Command::new("ip")
        .args([
            "netns",
            "exec",
            ns,
            crate::netns::BIN,
            "--check-lag-members",
        ])
        .arg(file.path())
        .output()
        .unwrap();
    assert_eq!(result.status.success(), ok, "{result:?}");
    if ok {
        let report = bind(ns, text).report().unwrap();
        assert_eq!(String::from_utf8(result.stdout).unwrap().trim(), report);
    } else {
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("down"),
            "{result:?}"
        );
    }
}

#[test]
#[ignore = "requires Linux bonding and STAMP_NETNS_TESTS=1"]
fn scenario_10_lag_member_inventory() {
    let scen = "10_lag_member_inventory";
    if let Err(e) = require_env() {
        return emit_skip(scen, &e);
    }
    let fx = NetnsFixture::endpoints().unwrap();
    if let Err(e) = setup(&fx) {
        return emit_skip(scen, &e);
    }
    let key = SessionKey {
        client: (fx.send_v4, fx.port() + 1).into(),
        local: (fx.refl_v4, fx.port()).into(),
        ssid: 7,
        sender_micro_session_id: None,
    };
    let other = SessionKey { ssid: 8, ..key };
    let packet = SessionKey {
        sender_micro_session_id: Some(11),
        ..key
    };
    let ns = &fx.ns_send;
    let peer = &fx.ns_refl;
    let tx = config(key, "tx", 11);
    let rx = config(key, "rx", 22);
    let mut sender = bind(ns, &tx);
    let mut reflector = bind(peer, &rx);
    check_cli(ns, &tx, true);
    check_cli(peer, &rx, true);
    let index = |ns, name| link(ns, name).unwrap()["ifindex"].as_u64().unwrap() as u32;
    let a = index(ns, "tx0");
    let b = index(ns, "tx1");
    let c = index(peer, "rx0");
    let d = index(peer, "rx1");
    assert_eq!(sender.member_index(key, 11), Ok(a));
    assert_eq!(sender.member_index(other, 11), Ok(b));
    assert_eq!(sender.local_id(key, b).unwrap().get(), 42);
    assert_eq!(reflector.local_id(packet, c).unwrap().get(), 22);
    assert_eq!(reflector.local_id(other, d).unwrap().get(), 22);
    assert_eq!(reflector.member_index(packet, 42), Ok(d));
    assert!(sender.local_id(other, a).is_err());
    assert!(sender.member_index(key, 0).is_err());
    assert!(reflector.member_index(packet, 11).is_err());

    // Administrative loss on one end also removes carrier on the other.
    ip(&["-n", ns, "link", "set", "tx1", "down"]).unwrap();
    assert!(sender.member_index(key, 42).unwrap_err().contains("down"));
    assert!(reflector.local_id(packet, d).unwrap_err().contains("down"));
    assert_eq!(sender.member_index(key, 11), Ok(a));
    check_cli(ns, &tx, false);
    ip(&["-n", ns, "link", "set", "tx1", "up"]).unwrap();
    assert_eq!(sender.member_index(key, 42), Ok(b));
    assert_eq!(reflector.local_id(packet, d).unwrap().get(), 42);

    // Reuse even the same ifindex before the next lookup. Only a
    // notification subscriber can distinguish this from a healthy link.
    ip(&["-n", ns, "link", "del", "tx1"]).unwrap();
    ip(&[
        "-n",
        ns,
        "link",
        "add",
        "name",
        "tx1",
        "index",
        &b.to_string(),
        "type",
        "veth",
        "peer",
        "name",
        "rx1",
        "netns",
        peer,
    ])
    .unwrap();
    for (side, dev) in [(ns, "tx1"), (peer, "rx1")] {
        ip(&["-n", side, "link", "set", dev, "master", BOND]).unwrap();
        ip(&["-n", side, "link", "set", dev, "up"]).unwrap();
    }
    assert_eq!(index(ns, "tx1"), b);
    assert!(sender.member_index(key, 42).unwrap_err().contains("stale"));
    assert!(sender.local_id(other, b).is_err());
    assert!(reflector.member_index(key, 42).is_err());
    assert_eq!(sender.member_index(key, 11), Ok(a));
    assert_eq!(bind(ns, &tx).member_index(key, 42), Ok(b));

    ip(&["-n", ns, "link", "set", "tx0", "nomaster"]).unwrap();
    {
        let _guard = NsGuard::enter(ns).unwrap();
        assert!(Inventory::bind(&tx).is_err());
    }
    // A detach and reattach between lookups also invalidates the old binding.
    ip(&["-n", ns, "link", "set", "tx0", "master", BOND]).unwrap();
    ip(&["-n", ns, "link", "set", "tx0", "up"]).unwrap();
    assert!(sender.member_index(key, 11).unwrap_err().contains("stale"));
    assert_eq!(bind(ns, &tx).member_index(key, 11), Ok(a));
    emit_pass(
        scen,
        "session-scoped local IDs, carrier loss, recovery, same-index replacement and detachment",
    );
}
