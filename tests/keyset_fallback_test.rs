//! Per-SSID signing survives final fallback mutations and in-flight key rotation.
#![cfg(all(unix, any(feature = "ttl-nix", not(feature = "ttl-pnet"))))]
#[path = "common/receiver.rs"]
mod receiver_fixture;

#[path = "common/wire_hmac.rs"]
mod wire_hmac;
use clap::Parser;
use stamp_suite::{configuration::Configuration, crypto::HmacKey, receiver};
use std::{
    net::SocketAddr,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

fn key(value: u8) -> HmacKey {
    HmacKey::new(vec![value; 16]).unwrap()
}
fn request(auth: bool, ssid: u16, value: u8, seq: u32, fallback: bool, burst: bool) -> Vec<u8> {
    let base = if auth { 112 } else { 44 };
    let mut data = vec![0; base];
    data[..4].copy_from_slice(&seq.to_be_bytes());
    let error = if auth { 24 } else { 12 };
    data[if auth { 23 } else { 11 }] = 1;
    data[error + 1] = 1;
    data[error + 2..error + 4].copy_from_slice(&ssid.to_be_bytes());
    if fallback {
        // Return Path / SRv6 segment list; forwarding is disabled, so U is set
        // during final transmission on either address family.
        data.extend_from_slice(&[0x80, 10, 0, 20, 0x80, 4, 0, 16]);
        data.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    } else {
        data.extend_from_slice(&[0x80, 3, 0, 4, 0, 0, 0, 0]);
    }
    if burst {
        data.extend_from_slice(&[0x80, 12, 0, 12, 0, 0, 0, 3]);
        data.extend_from_slice(&100_000_000u32.to_be_bytes());
        data.extend_from_slice(&[0; 4]);
    }
    let key = [value; 16];
    let mut covered = data[..4].to_vec();
    covered.extend_from_slice(&data[base..]);
    data.extend_from_slice(&[0x80, 8, 0, 16]);
    data.extend_from_slice(&wire_hmac::digest(&key, &covered));
    // Symmetric padding exercises signing with bytes after the HMAC too.
    if !burst {
        data.extend_from_slice(&[0; 9]);
    }
    if auth {
        let mac = wire_hmac::digest(&key, &data[..96]);
        data[96..112].copy_from_slice(&mac);
    }
    data
}
fn verify(data: &[u8], auth: bool, value: u8, fallback: bool) {
    let key = [value; 16];
    if auth {
        assert_eq!(&data[96..112], &wire_hmac::digest(&key, &data[..96]));
    }
    let base = if auth { 112 } else { 44 };
    let mut pos = base;
    let mut found = false;
    let mut found_return_path = false;
    while pos + 4 <= data.len() {
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        assert!(pos + 4 + len <= data.len());
        if data[pos + 1] == 10 {
            found_return_path = true;
            assert!(fallback);
            assert_eq!(data[pos] & 0xE0, 0x80, "only U set for unsupported SRv6");
        }
        if data[pos + 1] == 8 {
            assert_eq!(data[pos] & 0xE0, 0);
            let mut covered = data[..4].to_vec();
            covered.extend_from_slice(&data[base..pos]);
            assert_eq!(
                &data[pos + 4..pos + 4 + len],
                &wire_hmac::digest(&key, &covered)
            );
            found = true;
            break;
        }
        pos += len + 4;
    }
    assert!(found, "missing response HMAC TLV");
    assert_eq!(
        found_return_path, fallback,
        "Return Path TLV must be echoed"
    );
}
struct Reflector {
    shared: Arc<receiver::ReceiverSharedState>,
    target: SocketAddr,
    server: receiver_fixture::Receiver,
    _keys: tempfile::TempDir,
}
impl Reflector {
    async fn start(ip: &str, auth: bool) -> Self {
        let keys = tempfile::tempdir().unwrap();
        for (file, value) in [
            ("002a.key", 0xAB),
            ("002b.key", 0xCD),
            ("default.key", 0xEF),
        ] {
            let path = keys.path().join(file);
            std::fs::write(&path, format!("{value:02x}").repeat(16)).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let server =
            receiver_fixture::Receiver::start(SocketAddr::new(ip.parse().unwrap(), 0), |target| {
                Configuration::parse_from([
                    "stamp-suite",
                    "--is-reflector",
                    "--local-addr",
                    ip,
                    "--local-port",
                    &target.port().to_string(),
                    "--auth-mode",
                    if auth { "A" } else { "O" },
                    "--hmac-key-dir",
                    keys.path().to_str().unwrap(),
                    "--stateful-reflector",
                    "--reflected-control-max-count",
                    "3",
                    "--hwtstamp",
                    "off",
                ])
            });
        let target = server.address;
        let reflector = Self {
            shared: Arc::clone(&server.shared),
            target,
            server,
            _keys: keys,
        };
        let warmup = UdpSocket::bind((ip, 0)).await.unwrap();
        warmup
            .send_to(&request(auth, 42, 0xAB, 0, false, false), target)
            .await
            .unwrap();
        let mut data = [0; 1024];
        let ready = timeout(Duration::from_secs(3), warmup.recv_from(&mut data)).await;
        reflector.server.assert_running();
        ready.unwrap().unwrap();
        reflector
    }
    async fn recv(&self, socket: &UdpSocket) -> Vec<u8> {
        let mut data = vec![0; 2048];
        let (len, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut data))
            .await
            .unwrap()
            .unwrap();
        data.truncate(len);
        data
    }
}
async fn check(auth: bool) {
    for ip in ["127.0.0.1", "::1"] {
        let reflector = Reflector::start(ip, auth).await;
        let controlled_replies =
            cfg!(target_os = "linux") || (cfg!(target_os = "macos") && ip == "::1");
        let socket = UdpSocket::bind((ip, 0)).await.unwrap();
        for (ssid, value) in [(42, 0xAB), (43, 0xCD), (99, 0xEF)] {
            for fallback in [false, true] {
                socket
                    .send_to(
                        &request(auth, ssid, value, 1, fallback, false),
                        reflector.target,
                    )
                    .await
                    .unwrap();
                verify(&reflector.recv(&socket).await, auth, value, fallback);
            }
        }
        // Both the default and SSID 42 rotate. Alternate generations on
        // the same socket, including a Return Path rewrite at send time.
        let keys = &reflector.shared.hmac_keys;
        let overlap = Duration::from_secs(60);
        keys.set(Some(42), key(0x56), overlap).unwrap();
        keys.set(None, key(0x78), overlap).unwrap();
        for (ssid, value, seq) in [(42, 0x56, 2), (99, 0xEF, 2), (99, 0x78, 3)] {
            socket
                .send_to(
                    &request(auth, ssid, value, seq, true, false),
                    reflector.target,
                )
                .await
                .unwrap();
            verify(&reflector.recv(&socket).await, auth, value, true);
        }
        let drops_before = reflector
            .shared
            .counters
            .packets_dropped
            .load(Ordering::Relaxed);
        socket
            .send_to(&request(auth, 42, 0xAB, 3, true, true), reflector.target)
            .await
            .unwrap();
        if controlled_replies {
            verify(&reflector.recv(&socket).await, auth, 0xAB, true);
        } else {
            // Size-controlled replies require a known route MTU. macOS
            // supports native IPv6, but still fails closed for IPv4.
            assert!(
                timeout(Duration::from_millis(200), socket.recv_from(&mut [0; 2048]))
                    .await
                    .is_err()
            );
            assert_eq!(
                reflector
                    .shared
                    .counters
                    .packets_dropped
                    .load(Ordering::Relaxed),
                drops_before + 1
            );
        }
        // The burst matched the previous key. Revoke both generations
        // while the remaining copies are queued.
        keys.set(Some(42), key(0x12), Duration::ZERO).unwrap();
        if controlled_replies {
            for _ in 0..2 {
                verify(&reflector.recv(&socket).await, auth, 0xAB, true);
            }
        }
        socket
            .send_to(&request(auth, 42, 0x12, 4, true, false), reflector.target)
            .await
            .unwrap();
        verify(&reflector.recv(&socket).await, auth, 0x12, true);
        // Revocation without a default leaves no matching key for new auth traffic.
        assert!(reflector.shared.hmac_keys.remove(Some(42)));
        assert!(reflector.shared.hmac_keys.remove(None));
        if auth {
            socket
                .send_to(&request(true, 42, 0x12, 5, true, false), reflector.target)
                .await
                .unwrap();
            assert!(
                timeout(Duration::from_millis(80), socket.recv_from(&mut [0; 2048]))
                    .await
                    .is_err()
            );
        }
        socket
            .send_to(&request(auth, 43, 0xCD, 4, true, false), reflector.target)
            .await
            .unwrap();
        verify(&reflector.recv(&socket).await, auth, 0xCD, true);
    }
}
#[tokio::test]
async fn authenticated_keyset_fallback_and_rotation() {
    tokio::task::LocalSet::new().run_until(check(true)).await;
}
#[tokio::test]
async fn open_tlv_keyset_fallback_and_rotation() {
    tokio::task::LocalSet::new().run_until(check(false)).await;
}
