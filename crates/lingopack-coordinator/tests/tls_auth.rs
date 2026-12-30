//! Integration test: bearer authentication over a self-signed HTTPS listener.

use std::net::TcpListener;
use std::sync::Arc;

use lingopack_coordinator::auth::{client_claims, sign_token, worker_claims};
use lingopack_coordinator::client::{build_agent, get_json, post_json};
use lingopack_coordinator::quota::RateLimitConfig;
use lingopack_coordinator::tls::server_config_from_pem;
use lingopack_coordinator::{serve, Coordinator, ServerOptions, WorkerCapabilities};
use serde_json::json;

const SECRET: &[u8] = b"tls-integration-test-secret-0123456789";

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn caps() -> WorkerCapabilities {
    WorkerCapabilities {
        architecture: "arm64".into(),
        cpu_millis: 8000,
        memory_mib: 8192,
        disk_mib: 16384,
        max_concurrency: 2,
        cache_projects: Vec::new(),
    }
}

#[test]
fn auth_over_self_signed_tls_round_trip() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let coordinator = Arc::new(Coordinator::new());
    let options = ServerOptions::with_auth(SECRET)
        .with_rate_limit(RateLimitConfig {
            max_requests: 0,
            window_seconds: 0,
        })
        .with_tls(tls);
    std::thread::spawn(move || {
        let _ = serve(listener, coordinator, options);
    });

    let directory = tempfile::tempdir().unwrap();
    let ca_path = directory.path().join("ca.pem");
    std::fs::write(&ca_path, cert_pem.as_bytes()).unwrap();
    let agent = build_agent(Some(&ca_path)).unwrap();
    let base = format!("https://127.0.0.1:{}", address.port());

    // An unauthenticated request over TLS is rejected; health remains public.
    let error = get_json(&agent, &format!("{base}/jobs/missing"), None).unwrap_err();
    assert_eq!(error.status, Some(401));
    let health = get_json(&agent, &format!("{base}/healthz"), None).unwrap();
    assert_eq!(health["status"], "ok");

    let now = now_secs();
    let client_token = sign_token(
        SECRET,
        &client_claims(
            "tls-client",
            "acme",
            now,
            3600,
            "tls-client-jti".into(),
            false,
        ),
    )
    .unwrap();
    let worker_token = sign_token(
        SECRET,
        &worker_claims(
            "tls-worker",
            vec!["acme".into()],
            now,
            3600,
            "tls-worker-jti".into(),
            false,
        ),
    )
    .unwrap();
    let other_tenant_token = sign_token(
        SECRET,
        &client_claims("other", "beta", now, 3600, "tls-other-jti".into(), false),
    )
    .unwrap();

    let anonymous = post_json(
        &agent,
        &format!("{base}/jobs"),
        None,
        &json!({
            "execution_id": "tls-anon",
            "idempotency_key": "tls-anon",
            "project_path": "/tmp/project"
        }),
    )
    .unwrap_err();
    assert_eq!(anonymous.status, Some(401));

    let registered = post_json(
        &agent,
        &format!("{base}/workers/register"),
        Some(&worker_token),
        &json!({"worker_id": "tls-worker", "capabilities": caps()}),
    )
    .unwrap();
    assert_eq!(registered["worker_id"], "tls-worker");

    let submitted = post_json(
        &agent,
        &format!("{base}/jobs"),
        Some(&client_token),
        &json!({
            "execution_id": "tls-job",
            "idempotency_key": "tls-key",
            "project_path": "/tmp/project",
            "max_attempts": 1
        }),
    )
    .unwrap();
    assert_eq!(submitted["request"]["tenant_id"], "acme");

    let grant = post_json(
        &agent,
        &format!("{base}/workers/tls-worker/lease"),
        Some(&worker_token),
        &json!({"lease_ms": 60000}),
    )
    .unwrap();
    assert_eq!(grant["lease"]["lease_generation"], 1);
    let attempt = grant["lease"]["attempt"].as_u64().unwrap();
    let generation = grant["lease"]["lease_generation"].as_u64().unwrap();

    let completion = json!({
        "worker_id": "tls-worker",
        "attempt": attempt,
        "lease_generation": generation,
        "result": {"result_digest": "sha256:tls", "artifact_digest": "sha256:artifact"}
    });
    let stale = json!({
        "worker_id": "tls-worker",
        "attempt": attempt,
        "lease_generation": generation + 1,
        "result": {"result_digest": "sha256:tls"}
    });
    let stale_error = post_json(
        &agent,
        &format!("{base}/jobs/tls-job/complete"),
        Some(&worker_token),
        &stale,
    )
    .unwrap_err();
    assert_eq!(stale_error.status, Some(409));
    let completed = post_json(
        &agent,
        &format!("{base}/jobs/tls-job/complete"),
        Some(&worker_token),
        &completion,
    )
    .unwrap();
    assert_eq!(completed["status"], "succeeded");
    let fetched = get_json(&agent, &format!("{base}/jobs/tls-job"), Some(&client_token)).unwrap();
    assert_eq!(fetched["status"], "succeeded");

    // Tenant authorization still applies over TLS.
    let denied = get_json(
        &agent,
        &format!("{base}/jobs/tls-job"),
        Some(&other_tenant_token),
    )
    .unwrap_err();
    assert_eq!(denied.status, Some(403));

    // Without the test CA the self-signed certificate is rejected: verification
    // is never disabled implicitly.
    let untrusting = build_agent(None).unwrap();
    let tls_error = get_json(&untrusting, &format!("{base}/healthz"), None).unwrap_err();
    assert!(tls_error.status.is_none());
}
