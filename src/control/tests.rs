use super::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::util::ServiceExt;

fn test_state() -> ControlState {
    ControlState {
        counters: Arc::new(crate::receiver::ReflectorCounters::new()),
        session_manager: Arc::new(crate::session::SessionManager::new(None, None)),
        start_time: std::time::Instant::now(),
        rate_limiter: Arc::new(crate::receiver::RateLimiter::with_burst(0, 0)),
        hmac_keys: Arc::default(),
        caps: Arc::new(crate::receiver::RuntimeCaps::from_defaults()),
        shutdown: crate::shutdown::CancellationToken::new(),
        token: None,
    }
}

async fn get_json(app: &axum::Router, path: &str) -> serde_json::Value {
    let res = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "GET {path}");
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

// TLS transport tests using real sockets and handshakes.

/// Generates `(ca_cert, leaf_cert, leaf_key)` with `openssl`.
///
/// Use a separate leaf because rustls rejects CA certificates as server leaves.
/// Generate per run to avoid committed keys and expired fixtures.
/// Returns `None` when `openssl` is unavailable.
fn generate_test_chain(
    dir: &std::path::Path,
) -> Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    let run = |args: Vec<std::ffi::OsString>| -> bool {
        std::process::Command::new("openssl")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let osv = |s: &str| std::ffi::OsString::from(s);
    let osp = |p: &std::path::Path| p.as_os_str().to_os_string();

    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.pem");
    let leaf_key = dir.join("leaf.key");
    let leaf_csr = dir.join("leaf.csr");
    let leaf_cert = dir.join("leaf.pem");
    let ext_file = dir.join("leaf.ext");

    std::fs::write(
            &ext_file,
            b"basicConstraints=critical,CA:FALSE\n              keyUsage=critical,digitalSignature,keyEncipherment\n              extendedKeyUsage=serverAuth\n              subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .ok()?;

    // Self-signed CA.
    if !run(vec![
        osv("req"),
        osv("-x509"),
        osv("-newkey"),
        osv("rsa:2048"),
        osv("-nodes"),
        osv("-keyout"),
        osp(&ca_key),
        osv("-out"),
        osp(&ca_cert),
        osv("-days"),
        osv("3650"),
        osv("-subj"),
        osv("/CN=stamp-suite-test-ca"),
        osv("-addext"),
        osv("basicConstraints=critical,CA:TRUE"),
    ]) {
        return None;
    }
    // Leaf key + CSR.
    if !run(vec![
        osv("req"),
        osv("-newkey"),
        osv("rsa:2048"),
        osv("-nodes"),
        osv("-keyout"),
        osp(&leaf_key),
        osv("-out"),
        osp(&leaf_csr),
        osv("-subj"),
        osv("/CN=localhost"),
    ]) {
        return None;
    }
    // Sign the leaf with the CA, adding the SAN the client will check.
    if !run(vec![
        osv("x509"),
        osv("-req"),
        osv("-in"),
        osp(&leaf_csr),
        osv("-CA"),
        osp(&ca_cert),
        osv("-CAkey"),
        osp(&ca_key),
        osv("-out"),
        osp(&leaf_cert),
        osv("-days"),
        osv("3650"),
        osv("-extfile"),
        osp(&ext_file),
    ]) {
        return None;
    }
    (leaf_cert.exists() && leaf_key.exists() && ca_cert.exists())
        .then_some((ca_cert, leaf_cert, leaf_key))
}

#[test]
fn tls_load_reports_which_file_is_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.pem");
    let err = ControlTls::load(&missing, &missing).expect_err("missing cert must fail");
    assert!(
        err.to_string().contains("--control-tls-cert"),
        "the error must name the flag: {err}"
    );

    // A readable file that holds no certificate.
    let junk = dir.path().join("junk.pem");
    std::fs::write(&junk, b"not a pem file\n").unwrap();
    let err = ControlTls::load(&junk, &junk).expect_err("a non-PEM cert must fail");
    assert!(
        err.to_string().contains("no CERTIFICATE block"),
        "the error must say what was missing: {err}"
    );
}

#[test]
fn tls_load_rejects_a_cert_without_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let Some((_ca, cert, _key)) = generate_test_chain(dir.path()) else {
        eprintln!("skipping: openssl unavailable");
        return;
    };
    // Point the key argument at the certificate: valid PEM, wrong block.
    let err = ControlTls::load(&cert, &cert).expect_err("a cert is not a key");
    assert!(
        err.to_string().contains("--control-tls-key"),
        "the error must name the key flag: {err}"
    );
}

#[test]
fn tls_debug_does_not_leak_key_material() {
    let dir = tempfile::tempdir().unwrap();
    let Some((_ca, cert, key)) = generate_test_chain(dir.path()) else {
        eprintln!("skipping: openssl unavailable");
        return;
    };
    let tls = ControlTls::load(&cert, &key).expect("generated material must load");
    let rendered = format!("{tls:?}");
    assert!(rendered.contains("certificates"), "got: {rendered}");
    assert!(
        !rendered.to_ascii_lowercase().contains("key"),
        "Debug must not mention key material: {rendered}"
    );
}

#[tokio::test]
async fn tls_serves_https_and_enforces_the_token() {
    let dir = tempfile::tempdir().unwrap();
    let Some((ca_path, cert_path, key_path)) = generate_test_chain(dir.path()) else {
        eprintln!("skipping: openssl unavailable");
        return;
    };
    let tls = ControlTls::load(&cert_path, &key_path).expect("material must load");

    let mut state = test_state();
    state.token = Some("s3cret".to_string());
    let server = init("127.0.0.1:0".parse().unwrap(), state, Some(tls))
        .await
        .expect("TLS control plane must bind");
    let addr = server.local_addr();

    // Trust the CA that signed the leaf the server presents.
    let cert_pem = std::fs::read(&ca_path).unwrap();
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem) {
        roots.add(cert.unwrap()).unwrap();
    }

    // A blocking rustls client on a worker thread: this exercises the real
    // handshake rather than the router in isolation.
    let request = |token: Option<&'static str>| {
        let roots = roots.clone();
        tokio::task::spawn_blocking(move || {
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut conn =
                rustls::ClientConnection::new(std::sync::Arc::new(config), server_name).unwrap();
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            let mut tls_stream = rustls::Stream::new(&mut conn, &mut sock);

            use std::io::{Read, Write};
            let auth = token
                .map(|t| format!("Authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "GET /v1/status HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n"
            );
            tls_stream.write_all(req.as_bytes()).unwrap();
            let mut response = Vec::new();
            // A clean close arrives as CloseNotify or an abrupt EOF
            // depending on timing; either is fine once we have the status.
            let _ = tls_stream.read_to_end(&mut response);
            String::from_utf8_lossy(&response).to_string()
        })
    };

    let authorized = request(Some("s3cret")).await.unwrap();
    assert!(
        authorized.starts_with("HTTP/1.1 200"),
        "an authorized HTTPS request must succeed, got: {}",
        authorized.lines().next().unwrap_or_default()
    );
    assert!(
        authorized.contains("\"uptime_seconds\""),
        "the response body must be the status JSON"
    );

    let unauthorized = request(None).await.unwrap();
    assert!(
        unauthorized.starts_with("HTTP/1.1 401"),
        "TLS must not weaken the bearer-token check, got: {}",
        unauthorized.lines().next().unwrap_or_default()
    );

    server.shutdown();
}

#[tokio::test]
async fn status_reports_uptime_and_counters() {
    let app = router(test_state()).unwrap();
    let v = get_json(&app, "/v1/status").await;
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["draining"], false);
    assert!(v["uptime_seconds"].is_number());
    assert_eq!(v["counters"]["packets_received"], 0);
    assert_eq!(v["counters"]["packets_rate_limited"], 0);
    // Replay-detection counters are part of the status surface so the
    // RFC 10052 §5 detection is observable without a log-level change.
    assert_eq!(v["counters"]["packets_replayed"], 0);
    assert_eq!(v["counters"]["packets_reordered"], 0);
    assert_eq!(v["counters"]["type12_size_reduction_bytes"], 0);
    assert_eq!(v["counters"]["type12_shortfall_bytes"], 0);
    let tlv = v["counters"]["tlv_conformance"].as_object().unwrap();
    assert_eq!(tlv.len(), crate::tlv::TlvConformanceReason::ALL.len());
    for reason in crate::tlv::TlvConformanceReason::ALL {
        assert_eq!(tlv[reason.label()], 0);
    }
    let ber = v["counters"]["ber_conformance"].as_object().unwrap();
    assert_eq!(ber.len(), crate::ber::BerConformanceReason::ALL.len());
    for reason in crate::ber::BerConformanceReason::ALL {
        assert_eq!(ber[reason.label()], 0);
    }
}

#[tokio::test]
async fn status_distinguishes_forward_requests_from_successful_replies() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    assert!(get_json(&app, "/v1/status").await["ber"].is_null());
    state
        .counters
        .record_ber_request(true, Some(crate::ber::Sample::measured(8, 2, 1)));
    state.counters.record_ber_request(true, None);
    state.counters.record_ber_request(false, None);
    let status = get_json(&app, "/v1/status").await;
    let ber = &status["ber"];
    assert_eq!(ber["measurement_point"], "session_reflector");
    assert_eq!(ber["requests_received"], 2);
    assert_eq!(ber["forward"]["valid_samples"], 1);
    assert_eq!(ber["forward"]["excluded_samples"], 1);
    assert_eq!(ber["forward"]["padding_bits"], 64);
    assert_eq!(ber["forward"]["bit_error_ratio"], 2.0 / 64.0);
    assert_eq!(status["counters"]["packets_reflected"], 0);
}

#[tokio::test]
async fn sessions_lists_and_expires() {
    let state = test_state();
    let addr: std::net::SocketAddr = "10.0.0.1:5000".parse().unwrap();
    state.session_manager.get_or_create_session(addr).unwrap();
    let app = router(state.clone()).unwrap();

    let v = get_json(&app, "/v1/sessions").await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["client"], "10.0.0.1:5000");
    assert!(v[0]["idle_seconds"].is_number());

    let res = app
        .clone()
        .oneshot(
            Request::post("/v1/sessions/expire")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"client":"10.0.0.1:5000"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(state.session_manager.session_count(), 0);

    // Second expire: gone → 404.
    let res = app
        .oneshot(
            Request::post("/v1/sessions/expire")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"client":"10.0.0.1:5000"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sessions_page_defaults_limits_and_legacy_response() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    for id in 0..502 {
        let key: crate::session::SessionKey = format!("{id},[::1]:4000,[::1]:862").parse().unwrap();
        state.session_manager.get_or_create_session(key).unwrap();
    }
    let legacy = get_json(&app, "/v1/sessions").await;
    assert_eq!(legacy.as_array().unwrap().len(), 502);
    let default = get_json(&app, "/v1/sessions/page").await;
    assert_eq!(default["items"].as_array().unwrap().len(), 100);
    assert!(default["next_cursor"].is_string());
    let first = get_json(&app, "/v1/sessions/page?limit=500").await;
    let rows = first["items"].as_array().unwrap();
    assert_eq!(rows.len(), 500);
    assert_eq!(rows[0]["client"], "[::1]:4000");
    assert_eq!(rows[0]["local"], "[::1]:862");
    assert_eq!(rows[0]["ssid"], 0);
    assert!(rows[0]["idle_seconds"].is_number());
    // Every legacy field remains available in the bounded representation.
    assert_eq!(
        rows[0].as_object().unwrap().keys().collect::<Vec<_>>(),
        legacy[0].as_object().unwrap().keys().collect::<Vec<_>>()
    );
    let next = first["next_cursor"].as_str().unwrap();
    let last = get_json(&app, &format!("/v1/sessions/page?limit=500&cursor={next}")).await;
    assert_eq!(last["items"].as_array().unwrap().len(), 2);
    assert!(last["next_cursor"].is_null());

    let restarted = router(test_state()).unwrap();
    let response = restarted
        .oneshot(
            Request::get(format!("/v1/sessions/page?cursor={next}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::GONE);
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"].is_string());
}

#[tokio::test]
async fn sessions_page_empty_and_query_errors_are_json() {
    let app = router(test_state()).unwrap();
    assert_eq!(
        get_json(&app, "/v1/sessions/page").await,
        serde_json::json!({"items":[],"next_cursor":null})
    );
    for query in [
        "limit=0",
        "limit=501",
        "limit=-1",
        "limit=abc",
        "limit=18446744073709551616",
        "limit=1&limit=2",
        "cursor=",
        "cursor=%C3%A9",
        "cursor=bad",
        "offset=1",
        "cursor=bad&cursor=bad",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/v1/sessions/page?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"].is_string(),
            "{query}"
        );
    }
}

#[tokio::test]
async fn sessions_page_requires_the_configured_bearer_token() {
    let mut state = test_state();
    state.token = Some("secret".into());
    let app = router(state).unwrap();
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("wrong"), StatusCode::UNAUTHORIZED),
        (Some("secret"), StatusCode::OK),
    ] {
        let mut request = Request::get("/v1/sessions/page?limit=1");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        assert_eq!(
            app.clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status(),
            expected
        );
    }
}

#[tokio::test]
async fn sessions_expiry_requires_disambiguation_for_shared_source() {
    let state = test_state();
    let key: crate::session::SessionKey = "42,127.0.0.1:4000,127.0.0.1:862,7".parse().unwrap();
    let first = state.session_manager.get_or_create_session(key).unwrap();
    state
        .session_manager
        .get_or_create_session(crate::session::SessionKey { ssid: 43, ..key })
        .unwrap();
    let app = router(state.clone()).unwrap();
    let entries = get_json(&app, "/v1/sessions").await;
    assert_eq!(entries.as_array().unwrap().len(), 2);
    for entry in entries.as_array().unwrap() {
        assert_eq!(entry["local"], "127.0.0.1:862");
        assert_eq!(entry["sender_micro_session_id"], 7);
        assert!(entry["ssid"] == 42 || entry["ssid"] == 43);
    }
    for (body, expected) in [
        (
            serde_json::json!({"client": key.client}),
            StatusCode::CONFLICT,
        ),
        (
            serde_json::json!({"client": key.client, "session_id": first.get_id()}),
            StatusCode::OK,
        ),
        (
            serde_json::json!({"client": key.client, "session_id": first.get_id()}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/sessions/expire")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    assert_eq!(state.session_manager.session_count(), 1);
}

#[tokio::test]
async fn key_lifecycle() {
    let state = test_state();
    let app = router(state.clone()).unwrap();

    // Empty start.
    let v = get_json(&app, "/v1/keys").await;
    assert_eq!(v["default"], false);
    assert_eq!(v["ssids"].as_array().unwrap().len(), 0);

    // Add SSID 42.
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/keys/42")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"key_hex":"{}"}}"#,
                    "ab".repeat(32)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    {
        let keys = state.hmac_keys.snapshot();
        assert!(
            keys.as_ref().unwrap().for_ssid(42).is_some(),
            "key must be visible to the packet path"
        );
    }

    // Default key.
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/keys/default")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"key_hex":"{}"}}"#,
                    "cd".repeat(32)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let v = get_json(&app, "/v1/keys").await;
    assert_eq!(v["default"], true);
    assert_eq!(v["ssids"], serde_json::json!([42]));

    // Bad hex → 400, state unchanged.
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/keys/7")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"key_hex":"zz"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Unknown body field → 400 (strict validation).
    let res = app
        .clone()
        .oneshot(
            Request::put("/v1/keys/7")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"key_hex":"ab","keyhex_typo":"x"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Delete.
    let res = app
        .clone()
        .oneshot(Request::delete("/v1/keys/42").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = app
        .clone()
        .oneshot(Request::delete("/v1/keys/42").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = app
        .oneshot(
            Request::delete("/v1/keys/default")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caps_concurrent_partial_rate_updates_preserve_both_fields() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    for round in 0..2000 {
        state.rate_limiter.set_rate(1, 1);
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let mut tasks = Vec::new();
        for body in [r#"{"max_pps":2}"#, r#"{"rate_burst":3}"#] {
            let app = app.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                let request = Request::patch("/v1/caps")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap();
                barrier.wait().await;
                app.oneshot(request).await.unwrap().status()
            }));
        }
        barrier.wait().await;
        for task in tasks {
            assert_eq!(task.await.unwrap(), StatusCode::OK);
        }
        assert_eq!(
            (state.rate_limiter.rate(), state.rate_limiter.burst()),
            (2, 3),
            "partial PATCH lost an unrelated field in round {round}"
        );
    }
}

#[test]
fn caps_rate_snapshot_never_mixes_configurations() {
    let state = test_state();
    state.rate_limiter.set_rate(1, 10);
    let barrier = std::sync::Barrier::new(2);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mismatch = std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            for _ in 0..1_000_000 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                state.rate_limiter.set_rate(2, 20);
                state.rate_limiter.set_rate(3, 30);
            }
        });
        barrier.wait();
        let mismatch = (0..10_000).find_map(|_| {
            let caps = caps_json(&state);
            let rate = caps["max_pps"].as_u64().unwrap();
            let burst = caps["rate_burst"].as_u64().unwrap();
            (burst != rate * 10).then_some((rate, burst))
        });
        stop.store(true, Ordering::Relaxed);
        mismatch
    });
    assert_eq!(mismatch, None, "GET combined fields from different updates");
}

#[tokio::test]
async fn caps_partial_rate_updates_keep_zero_and_omitted_field_semantics() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    for (patch, expected) in [
        (serde_json::json!({}), (0, 0)),
        (serde_json::json!({"max_pps":100}), (100, 100)),
        (serde_json::json!({"max_pps":200}), (200, 100)),
        (serde_json::json!({"rate_burst":0}), (200, 200)),
        (serde_json::json!({"max_pps":0}), (0, 200)),
        (serde_json::json!({"max_pps":10}), (10, 200)),
        (serde_json::json!({"rate_burst":3}), (10, 3)),
        (serde_json::json!({"max_pps":25,"rate_burst":0}), (25, 25)),
        (
            serde_json::json!({"max_pps":u32::MAX,"rate_burst":u32::MAX}),
            (u32::MAX, u32::MAX),
        ),
        (serde_json::json!({"max_pps":0,"rate_burst":0}), (0, 0)),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::patch("/v1/caps")
                    .header("content-type", "application/json")
                    .body(Body::from(patch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let reported: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reported["max_pps"], expected.0);
        assert_eq!(reported["rate_burst"], expected.1);
        assert_eq!(state.rate_limiter.rate_and_burst(), expected);
        let current = get_json(&app, "/v1/caps").await;
        assert_eq!(current["max_pps"], expected.0);
        assert_eq!(current["rate_burst"], expected.1);
    }
}

#[tokio::test]
async fn caps_patch_round_trip() {
    let state = test_state();
    let app = router(state.clone()).unwrap();

    let v = get_json(&app, "/v1/caps").await;
    assert_eq!(v["max_pps"], 0);
    assert_eq!(v["reflected_control_max_size"], 1500);

    let res = app
        .clone()
        .oneshot(
            Request::patch("/v1/caps")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"max_pps":500,"reflected_control_max_count":8,"max_sessions":100}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(state.rate_limiter.rate(), 500);
    assert_eq!(state.session_manager.max_sessions(), 100);
    assert_eq!(
        state
            .caps
            .reflected_control_max_count
            .load(Ordering::Relaxed),
        8
    );

    let v = get_json(&app, "/v1/caps").await;
    assert_eq!(v["max_pps"], 500);
    assert_eq!(v["reflected_control_max_count"], 8);
    assert_eq!(v["max_sessions"], 100);
    // Untouched field preserved.
    assert_eq!(v["reflected_control_max_size"], 1500);
}

/// Zero Type 12 rate or volume ceilings are rejected, as on the CLI, and a
/// rejected request changes no cap, including fields that were valid.
#[tokio::test]
async fn caps_patch_rejects_zero_type12_limits_without_partial_updates() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    let before = get_json(&app, "/v1/caps").await;
    for body in [
        r#"{"max_pps":500,"reflected_control_max_rate":0}"#,
        r#"{"reflected_control_max_count":8,"reflected_control_max_volume":0}"#,
        r#"{"reflected_control_max_rate":7,"reflected_control_max_duration_ms":0}"#,
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::patch("/v1/caps")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(get_json(&app, "/v1/caps").await, before, "{body}");
    }
}

/// The Type 12 burst-duration limit is reported and changed like the others.
#[tokio::test]
async fn caps_patch_updates_type12_duration_limit() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    assert_eq!(
        get_json(&app, "/v1/caps").await["reflected_control_max_duration_ms"],
        1000
    );
    let res = app
        .clone()
        .oneshot(
            Request::patch("/v1/caps")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reflected_control_max_duration_ms":250}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        state
            .caps
            .reflected_control_max_duration_ms
            .load(Ordering::Relaxed),
        250
    );
    assert_eq!(
        get_json(&app, "/v1/caps").await["reflected_control_max_duration_ms"],
        250
    );
}

/// PATCH stores the administrative cap; the send path enforces route MTU.
#[tokio::test]
async fn caps_patch_updates_administrative_size_limit() {
    let state = test_state();
    let app = router(state.clone()).unwrap();

    let res = app
        .clone()
        .oneshot(
            Request::patch("/v1/caps")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reflected_control_max_size":65535}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["reflected_control_max_size"], 65535,
        "PATCH reports the administrative cap, independent of reply routes"
    );
    assert_eq!(
        state
            .caps
            .reflected_control_max_size
            .load(Ordering::Relaxed),
        65535
    );

    // Lowering the administrative cap works verbatim.
    let res = app
        .clone()
        .oneshot(
            Request::patch("/v1/caps")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reflected_control_max_size":576}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        state
            .caps
            .reflected_control_max_size
            .load(Ordering::Relaxed),
        576
    );
}

#[tokio::test]
async fn drain_and_shutdown() {
    let state = test_state();
    let app = router(state.clone()).unwrap();

    let res = app
        .clone()
        .oneshot(
            Request::post("/v1/drain")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"draining":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(state.session_manager.is_draining());

    let res = app
        .oneshot(Request::post("/v1/shutdown").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert!(state.shutdown.is_cancelled());
}

#[tokio::test]
async fn token_enforced_when_configured() {
    let mut state = test_state();
    state.token = Some("s3cret".to_string());
    let app = router(state).unwrap();

    let res = app
        .clone()
        .oneshot(Request::get("/v1/status").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = app
        .clone()
        .oneshot(
            Request::get("/v1/status")
                .header("authorization", "Bearer wr0ng")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = app
        .oneshot(
            Request::get("/v1/status")
                .header("authorization", "Bearer s3cret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn rotation_requests_are_scoped_atomic_and_secret_free() {
    let state = test_state();
    let app = router(state.clone()).unwrap();
    let put = |scope: &str, body: String| {
        app.clone().oneshot(
            Request::put(format!("/v1/keys/{scope}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
    };
    let body = |byte: u8| {
        serde_json::json!({"key_hex": hex::encode([byte;16]), "overlap_secs": 60}).to_string()
    };
    for byte in [1, 2] {
        let (default, dedicated) =
            tokio::join!(put("default", body(byte)), put("42", body(byte + 10)));
        assert_eq!(default.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(dedicated.unwrap().status(), StatusCode::NO_CONTENT);
    }
    let before = state.hmac_keys.snapshot();
    let set = before.as_ref().unwrap();
    for (ssid, byte) in [(0, 1), (42, 11)] {
        let pair = set.candidates(ssid).unwrap();
        assert_eq!(
            pair.previous.unwrap().compute(b"x"),
            HmacKey::new(vec![byte; 16]).unwrap().compute(b"x")
        );
        assert_eq!(
            pair.active.compute(b"x"),
            HmacKey::new(vec![byte + 1; 16]).unwrap().compute(b"x")
        );
    }
    let secret = "deadbeef".repeat(4);
    for invalid in [
        serde_json::json!({"key_hex": &secret, "overlap_secs": -1}),
        serde_json::json!({"key_hex": &secret, "overlap_secs": &secret}),
        serde_json::json!({"key_hex": &secret, &secret: true}),
        serde_json::json!({"key_hex": format!("{secret}XX")}),
    ] {
        let res = put("42", invalid.to_string()).await.unwrap();
        assert!(res.status().is_client_error());
        let bytes = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&secret));
        assert!(Arc::ptr_eq(
            set,
            state.hmac_keys.snapshot().as_ref().unwrap()
        ));
    }
    for scope in ["42", "default"] {
        for status in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
            let res = app
                .clone()
                .oneshot(
                    Request::delete(format!("/v1/keys/{scope}/previous"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), status);
        }
        let guard = state.hmac_keys.snapshot();
        let keys = guard.as_ref().unwrap();
        assert!(keys.candidates(42).unwrap().previous.is_none());
        assert_eq!(
            keys.candidates(0).unwrap().previous.is_some(),
            scope == "42"
        );
    }
    assert_eq!(
        get_json(&app, "/v1/keys").await,
        serde_json::json!({"default":true,"ssids":[42]})
    );
}
