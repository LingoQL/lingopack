mod common;

use std::sync::Arc;

use common::*;
use lingopack_signing::{
    build_sign_request, issue_token, Action, FileKeyProvider, HttpRequest, KeyProvider, KeyRecord,
    KeyStatus, RotateOptions, ServiceConfig, SigningClient, SigningService,
};
use serde_json::{json, Value};

struct Fixture {
    dir: tempfile::TempDir,
    provider: Arc<dyn KeyProvider>,
    service: Arc<SigningService>,
    base: String,
    key: KeyRecord,
    secret: Vec<u8>,
}

fn setup_with(rate_limit_requests: u32, rate_limit_window_secs: u64) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
    let key = provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret = b"service-test-token-secret-0123456789abcdef-64-bytes-long".to_vec();
    let config = ServiceConfig {
        rate_limit_requests,
        rate_limit_window_secs,
        access_log: false,
        ..ServiceConfig::default()
    };
    let service = Arc::new(SigningService::new(provider.clone(), &secret, config).unwrap());
    let base = start_server(service.clone());
    Fixture {
        dir,
        provider,
        service,
        base,
        key,
        secret,
    }
}

fn setup() -> Fixture {
    setup_with(1000, 60)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn token(fixture: &Fixture, subject: &str, actions: &[Action]) -> String {
    issue_token(
        &fixture.secret,
        subject,
        &["acme".to_string()],
        actions,
        600,
        unix_now(),
    )
    .unwrap()
    .0
}

fn read_secret_hex(fixture: &Fixture, key_id: &str) -> String {
    std::fs::read_to_string(
        fixture
            .dir
            .path()
            .join("keyring/secrets")
            .join(format!("{key_id}.key")),
    )
    .unwrap()
    .trim()
    .to_string()
}

#[test]
fn http_sign_verify_rotate_revoke_flow() {
    let fixture = setup();
    let base = fixture.base.clone();
    let sign_token = token(&fixture, "worker:build-01", &[Action::Sign]);
    let read_token = token(&fixture, "operator:reader", &[Action::ReadKeys]);
    let rotate_token = token(&fixture, "operator:rotator", &[Action::Rotate]);
    let revoke_token = token(&fixture, "operator:revoker", &[Action::Revoke]);
    let verify_token = token(&fixture, "verifier:ci", &[Action::Verify]);

    // Public health endpoint.
    let health = http_json("GET", &format!("{base}/v1/health"), None, None);
    assert_eq!(health.status, 200);
    assert_eq!(health.body["status"], "ok");
    assert_eq!(health.body["provider"], "file");
    assert_eq!(health.body["signing_algorithm"], "ed25519");

    // Rotate via HTTP; default retire_previous leaves the previous key retired.
    let rotated = http_json(
        "POST",
        &format!("{base}/v1/keys/rotate"),
        Some(&rotate_token),
        Some(&json!({"tenant": "acme", "ttl_days": 30})),
    );
    assert_eq!(rotated.status, 200, "{}", rotated.body);
    let new_key_id = rotated.body["key"]["key_id"].as_str().unwrap().to_string();
    assert_ne!(new_key_id, fixture.key.key_id);
    assert_eq!(rotated.body["key"]["status"], "active");

    let listed = http_json(
        "GET",
        &format!("{base}/v1/keys?tenant=acme"),
        Some(&read_token),
        None,
    );
    assert_eq!(listed.status, 200);
    let keys = listed.body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(
        listed.body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|key| key["status"] == "retired")
            .count(),
        1
    );

    // The sign token can read the active public key, and gets the rotated key.
    let active = http_json(
        "GET",
        &format!("{base}/v1/keys/active?tenant=acme"),
        Some(&sign_token),
        None,
    );
    assert_eq!(active.status, 200);
    assert_eq!(active.body["key"]["key_id"], json!(new_key_id));
    assert_eq!(active.body["key"]["status"], "active");

    // Sign an artifact statement with the rotated key.
    let input = service_sign_input();
    let request = build_sign_request(
        Some("acme".into()),
        input.claims.clone(),
        &input.checksums,
        &input.provenance,
    )
    .unwrap();
    let sign_client = SigningClient::new(&base, &sign_token).unwrap();
    assert_eq!(
        sign_client.active_key(Some("acme")).unwrap().key_id,
        new_key_id
    );
    let response = sign_client.sign_artifact(&request).unwrap();
    assert_eq!(response.key_id, new_key_id);
    assert_eq!(response.attestation.statement.tenant, "acme");
    assert_eq!(
        response.attestation.statement.builder_identity,
        "worker:build-01"
    );
    assert_eq!(
        response.attestation.statement.artifact_digest,
        input.claims.artifact_digest
    );
    assert_eq!(
        response.attestation.statement.source_revision,
        input.claims.source_revision
    );
    response.attestation.verify_signature().unwrap();
    assert_eq!(response.file_signatures.len(), 2);

    // No private key material appears in API responses.
    let secret_hex = read_secret_hex(&fixture, &new_key_id);
    let serialized = serde_json::to_string(&response).unwrap();
    assert!(!serialized.contains(&secret_hex));
    assert!(!serde_json::to_string(&listed.body)
        .unwrap()
        .contains(&secret_hex));

    // /v1/verify accepts the attestation while the key is active.
    let verify_client = SigningClient::new(&base, &verify_token).unwrap();
    let verified = verify_client
        .verify_attestation(&response.attestation, Some("acme"))
        .unwrap();
    assert_eq!(verified["valid"], json!(true), "{verified}");

    // Tampering with the signed artifact digest invalidates the attestation.
    let mut tampered = response.attestation.clone();
    tampered.statement.artifact_digest = "11".repeat(32);
    let tampered_result = verify_client
        .verify_attestation(&tampered, Some("acme"))
        .unwrap();
    assert_eq!(tampered_result["valid"], json!(false));
    assert!(tampered_result["errors"].to_string().contains("invalid"));

    // Revoke the active key, then verification must reject the attestation and
    // signing must fail with no active key.
    let revoked = http_json(
        "POST",
        &format!("{base}/v1/keys/{new_key_id}/revoke"),
        Some(&revoke_token),
        Some(&json!({"tenant": "acme", "reason": "test compromise"})),
    );
    assert_eq!(revoked.status, 200, "{}", revoked.body);
    assert_eq!(revoked.body["key"]["status"], "revoked");
    assert_eq!(revoked.body["key"]["revocation_reason"], "test compromise");

    let after_revoke = verify_client
        .verify_attestation(&response.attestation, Some("acme"))
        .unwrap();
    assert_eq!(after_revoke["valid"], json!(false));
    assert!(after_revoke["errors"].to_string().contains("revoked"));

    let sign_error = sign_client.sign_artifact(&request).unwrap_err();
    assert!(
        sign_error.to_string().contains("no_active_key"),
        "{sign_error}"
    );
    let active_error = sign_client.active_key(Some("acme")).unwrap_err();
    assert!(
        active_error.to_string().contains("no_active_key"),
        "{active_error}"
    );

    // Retire is also exposed over HTTP and requires the rotate action.
    let third = http_json(
        "POST",
        &format!("{base}/v1/keys/rotate"),
        Some(&rotate_token),
        Some(&json!({"tenant": "acme"})),
    );
    assert_eq!(third.status, 200);
    let third_id = third.body["key"]["key_id"].as_str().unwrap().to_string();
    let retired = http_json(
        "POST",
        &format!("{base}/v1/keys/{third_id}/retire"),
        Some(&rotate_token),
        Some(&json!({"tenant": "acme"})),
    );
    assert_eq!(retired.status, 200);
    assert_eq!(retired.body["key"]["status"], "retired");
}

#[test]
fn rejects_missing_expired_tampered_and_underprivileged_tokens() {
    let fixture = setup();
    let base = fixture.base.clone();
    let sign_token = token(&fixture, "worker:build-01", &[Action::Sign]);
    let read_token = token(&fixture, "operator:reader", &[Action::ReadKeys]);
    let verify_token = token(&fixture, "verifier:ci", &[Action::Verify]);

    // No token and malformed schemes.
    let no_auth = http_json("GET", &format!("{base}/v1/keys"), None, None);
    assert_eq!(no_auth.status, 401);
    assert_eq!(no_auth.body["code"], "unauthorized");
    let bad_scheme = http_json("GET", &format!("{base}/v1/keys"), Some("Basic abc"), None);
    assert_eq!(bad_scheme.status, 401);

    // Expired token.
    let (expired_token, _) = issue_token(
        &fixture.secret,
        "worker:build-01",
        &["acme".to_string()],
        &[Action::Sign],
        60,
        unix_now() - 120,
    )
    .unwrap();
    let expired = http_json(
        "GET",
        &format!("{base}/v1/keys/active"),
        Some(&expired_token),
        None,
    );
    assert_eq!(expired.status, 401);
    assert_eq!(expired.body["code"], "token_expired");

    // Tampered token.
    let mut tampered = sign_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let tampered = http_json(
        "GET",
        &format!("{base}/v1/keys/active"),
        Some(&tampered),
        None,
    );
    assert_eq!(tampered.status, 401);
    assert_eq!(tampered.body["code"], "invalid_token");

    // Sign token cannot list keys, rotate, or revoke.
    let list_denied = http_json("GET", &format!("{base}/v1/keys"), Some(&sign_token), None);
    assert_eq!(list_denied.status, 403);
    let rotate_denied = http_json(
        "POST",
        &format!("{base}/v1/keys/rotate"),
        Some(&sign_token),
        Some(&json!({"tenant": "acme"})),
    );
    assert_eq!(rotate_denied.status, 403);
    let revoke_denied = http_json(
        "POST",
        &format!("{base}/v1/keys/{}/revoke", fixture.key.key_id),
        Some(&sign_token),
        Some(&json!({"tenant": "acme"})),
    );
    assert_eq!(revoke_denied.status, 403);

    // Read token cannot sign or verify.
    let sign_denied = http_json(
        "POST",
        &format!("{base}/v1/sign"),
        Some(&read_token),
        Some(&json!({})),
    );
    assert_eq!(sign_denied.status, 403);
    let verify_denied = http_json(
        "POST",
        &format!("{base}/v1/verify"),
        Some(&read_token),
        Some(&json!({})),
    );
    assert_eq!(verify_denied.status, 403);

    // Verify token cannot rotate or read all keys; verify-only token cannot
    // fetch the active signing key either.
    let active_denied = http_json(
        "GET",
        &format!("{base}/v1/keys/active"),
        Some(&verify_token),
        None,
    );
    assert_eq!(active_denied.status, 403);

    // A token bound to a different tenant cannot use acme.
    let other_tenant = issue_token(
        &fixture.secret,
        "operator:other",
        &["other".to_string()],
        &[Action::ReadKeys],
        600,
        unix_now(),
    )
    .unwrap()
    .0;
    let cross_tenant = http_json(
        "GET",
        &format!("{base}/v1/keys?tenant=acme"),
        Some(&other_tenant),
        None,
    );
    assert_eq!(cross_tenant.status, 403);

    // Unknown route.
    let missing = http_json("GET", &format!("{base}/v1/nope"), Some(&read_token), None);
    assert_eq!(missing.status, 404);
}

#[test]
fn rate_limits_requests_and_keeps_health_public() {
    // A very long window keeps the test independent of wall-clock minute edges.
    let fixture = setup_with(2, 100_000_000_000);
    let base = fixture.base.clone();
    let read_token = token(&fixture, "operator:reader", &[Action::ReadKeys]);
    let url = format!("{base}/v1/keys?tenant=acme");

    let first = http_json("GET", &url, Some(&read_token), None);
    let second = http_json("GET", &url, Some(&read_token), None);
    let third = http_json("GET", &url, Some(&read_token), None);
    assert_eq!(first.status, 200);
    assert_eq!(second.status, 200);
    assert_eq!(third.status, 429, "{}", third.body);
    assert_eq!(third.body["code"], "rate_limited");
    assert!(third.retry_after.is_some());
    // Health is unauthenticated and not rate limited.
    for _ in 0..5 {
        assert_eq!(
            http_json("GET", &format!("{base}/v1/health"), None, None).status,
            200
        );
    }

    // Unauthenticated requests are limited per peer address separately.
    let unauth_first = http_json("GET", &url, None, None);
    let unauth_second = http_json("GET", &url, None, None);
    let unauth_third = http_json("GET", &url, None, None);
    assert_eq!(unauth_first.status, 401);
    assert_eq!(unauth_second.status, 401);
    assert_eq!(unauth_third.status, 429);
}

#[test]
fn rejects_malformed_or_inconsistent_sign_requests() {
    let fixture = setup();
    let base = fixture.base.clone();
    let sign_token = token(&fixture, "worker:build-01", &[Action::Sign]);
    let sign_client = SigningClient::new(&base, &sign_token).unwrap();
    let input = service_sign_input();
    let request = build_sign_request(
        Some("acme".into()),
        input.claims.clone(),
        &input.checksums,
        &input.provenance,
    )
    .unwrap();

    // Builder identity assertion that does not match the authenticated subject.
    let mut request_bad_builder = request.clone();
    request_bad_builder.builder_identity = Some("worker:imposter".into());
    let error = sign_client.sign_artifact(&request_bad_builder).unwrap_err();
    assert!(error.to_string().contains("403"), "{error}");

    // Claim that disagrees with the provenance subject.
    let mut request_bad_claim = request.clone();
    request_bad_claim.claims.artifact_digest = "22".repeat(32);
    let error = sign_client.sign_artifact(&request_bad_claim).unwrap_err();
    assert!(error.to_string().contains("400"), "{error}");

    // Tampered checksums file content.
    let mut request_bad_file = request.clone();
    request_bad_file.files[0].content_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"tampered");
    let error = sign_client.sign_artifact(&request_bad_file).unwrap_err();
    assert!(error.to_string().contains("400"), "{error}");

    // Missing provenance file payload.
    let mut request_missing = request.clone();
    request_missing
        .files
        .retain(|file| file.name != "metadata/provenance.json");
    let error = sign_client.sign_artifact(&request_missing).unwrap_err();
    assert!(error.to_string().contains("400"), "{error}");

    // Malformed JSON body.
    let malformed = http_json(
        "POST",
        &format!("{base}/v1/sign"),
        Some(&sign_token),
        Some(&json!({"not": "a sign request"})),
    );
    assert_eq!(malformed.status, 400);

    // Oversized bodies are rejected before any parsing.
    let service = fixture.service.clone();
    let big = HttpRequest::test("POST", "/v1/sign", vec![b' '; 9 * 1024 * 1024])
        .with_header("authorization", &format!("Bearer {sign_token}"));
    let response = service.handle(&big);
    assert_eq!(response.status, 413);
    assert_eq!(response.json_value()["code"], "payload_too_large");

    // A valid request still succeeds after the rejected attempts.
    assert!(sign_client.sign_artifact(&request).is_ok());
}

#[test]
fn rotate_and_revoke_require_allowed_tenant_and_valid_ttl() {
    let fixture = setup();
    let base = fixture.base.clone();
    let rotate_token = token(&fixture, "operator:rotator", &[Action::Rotate]);

    let too_long = http_json(
        "POST",
        &format!("{base}/v1/keys/rotate"),
        Some(&rotate_token),
        Some(&json!({"tenant": "acme", "ttl_days": 99999})),
    );
    assert_eq!(too_long.status, 400, "{}", too_long.body);

    let bad_tenant = http_json(
        "POST",
        &format!("{base}/v1/keys/rotate"),
        Some(&rotate_token),
        Some(&json!({"tenant": "other"})),
    );
    assert_eq!(bad_tenant.status, 403);

    // An admin token bound to the tenant can rotate.
    let ok = http_json(
        "POST",
        &format!("{base}/v1/keys/rotate"),
        Some(&rotate_token),
        Some(&json!({"tenant": "acme", "ttl_days": 7})),
    );
    assert_eq!(ok.status, 200, "{}", ok.body);
    let key = ok.body["key"].clone();
    assert_eq!(key["tenant"], "acme");
    assert_eq!(key["status"], "active");
    let key_id = key["key_id"].as_str().unwrap();

    // Revoke requires the revoke action; a rotate token is not enough.
    let denied = http_json(
        "POST",
        &format!("{base}/v1/keys/{key_id}/revoke"),
        Some(&rotate_token),
        Some(&json!({"tenant": "acme"})),
    );
    assert_eq!(denied.status, 403);

    let revoke_token = token(&fixture, "operator:revoker", &[Action::Revoke]);
    let revoked = http_json(
        "POST",
        &format!("{base}/v1/keys/{key_id}/revoke"),
        Some(&revoke_token),
        Some(&json!({"tenant": "acme", "reason": "rotation"})),
    );
    assert_eq!(revoked.status, 200);
    assert_eq!(revoked.body["key"]["status"], "revoked");
    assert!(fixture
        .provider
        .get_key("acme", key_id)
        .map(|record| record.status == KeyStatus::Revoked)
        .unwrap_or(false));
}

#[test]
fn service_config_defaults_are_conservative() {
    let config = ServiceConfig::default();
    assert_eq!(config.rate_limit_requests, 120);
    assert_eq!(config.rate_limit_window_secs, 60);
    assert_eq!(config.max_token_ttl_secs, 3600);
    assert!(config.default_tenant.is_none());
    assert!(config.max_body_bytes <= 8 * 1024 * 1024);
}

#[test]
fn verify_endpoint_rejects_unknown_key_and_wrong_tenant() {
    let fixture = setup();
    let base = fixture.base.clone();
    let verify_token = token(&fixture, "verifier:ci", &[Action::Verify]);
    let verify_client = SigningClient::new(&base, &verify_token).unwrap();
    let sign_token = token(&fixture, "worker:build-01", &[Action::Sign]);
    let input = service_sign_input();
    let request = build_sign_request(
        Some("acme".into()),
        input.claims,
        &input.checksums,
        &input.provenance,
    )
    .unwrap();
    let response = SigningClient::new(&base, &sign_token)
        .unwrap()
        .sign_artifact(&request)
        .unwrap();

    let mut unknown_key = response.attestation.clone();
    unknown_key.key_id = "0000000000000000".into();
    // Signature verification also fails because key id is signed, but the key
    // lookup reports the unknown key as well.
    let result = verify_client
        .verify_attestation(&unknown_key, Some("acme"))
        .unwrap();
    assert_eq!(result["valid"], json!(false));
    assert!(
        result["errors"].to_string().contains("not known"),
        "{result}"
    );

    // Tenant mismatch is forbidden before verification.
    let other = issue_token(
        &fixture.secret,
        "verifier:other",
        &["other".to_string()],
        &[Action::Verify],
        600,
        unix_now(),
    )
    .unwrap()
    .0;
    let other_client = SigningClient::new(&base, &other).unwrap();
    let error = other_client
        .verify_attestation(&response.attestation, Some("acme"))
        .unwrap_err();
    assert!(error.to_string().contains("403"), "{error}");
}

fn _unused(_: Value) {}

#[test]
fn audit_file_records_mutations_and_fails_closed_when_unwritable() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
    provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret = b"audit-test-token-secret-0123456789abcdef-64-bytes-long".to_vec();
    let audit_file = dir.path().join("signing-audit.jsonl");
    let config = ServiceConfig {
        rate_limit_requests: 1000,
        access_log: false,
        audit_file: Some(audit_file.clone()),
        audit_fail_closed: true,
        ..ServiceConfig::default()
    };
    let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
    let base = start_server(service.clone());
    let sign_token = issue_token(
        &secret,
        "worker:audit-test",
        &["acme".to_string()],
        &[Action::Sign],
        600,
        unix_now(),
    )
    .unwrap()
    .0;
    let client = SigningClient::new(&base, &sign_token).unwrap();
    let input = service_sign_input();
    let request = build_sign_request(
        Some("acme".into()),
        input.claims.clone(),
        &input.checksums,
        &input.provenance,
    )
    .unwrap();
    let response = client.sign_artifact(&request).unwrap();
    assert_eq!(response.key_id, response.attestation.key_id);
    let audit = std::fs::read_to_string(&audit_file).unwrap();
    assert!(audit.contains("/v1/sign"), "{audit}");
    assert!(audit.contains("worker:audit-test"), "{audit}");

    // Make the audit target unwritable (replace with a directory) so the
    // next write fails; fail-closed must turn subsequent mutations into 503.
    std::fs::remove_file(&audit_file).unwrap();
    std::fs::create_dir(&audit_file).unwrap();
    // The first mutation after the audit file becomes unwritable may already
    // be served (the trip happens after the response is produced), but the
    // next mutation must fail closed with 503.
    let _second = client.sign_artifact(&request);
    let third = client.sign_artifact(&request);
    let message = format!("{third:?}");
    assert!(third.is_err(), "{message}");
    assert!(
        message.contains("503") || message.contains("audit"),
        "{message}"
    );
}
