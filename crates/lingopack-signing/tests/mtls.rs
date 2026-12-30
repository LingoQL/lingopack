//! Mutual TLS end-to-end: an mTLS-enabled signing service accepts a client
//! certificate signed by the configured client CA, rejects missing client
//! certificates and certificates from another CA, and the signing client
//! authenticates with its configured identity.

mod common;

use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use lingopack_signing::tls::load_server_config_with_client_ca;
use lingopack_signing::{
    build_sign_request, issue_token, Action, FileKeyProvider, KeyProvider, RemoteSigningConfig,
    RotateOptions, ServiceConfig, SigningClient, SigningService,
};

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Start a signing service that requires a client certificate signed by the
/// test CA. Returns (https base URL, bearer token).
fn start_mtls_service(dir: &Path, files: &MutualTlsFiles) -> (String, String) {
    let keyring = dir.join("signing-keyring");
    let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
    provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret = b"mtls-test-token-secret-0123456789abcdef-64-bytes-long".to_vec();
    let tls = load_server_config_with_client_ca(
        &files.server_cert,
        &files.server_key,
        Some(&files.ca_cert),
    )
    .unwrap();
    let config = ServiceConfig {
        access_log: false,
        tls: Some(tls),
        ..ServiceConfig::default()
    };
    let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = service.serve(listener);
    });
    let base = format!("https://{address}");
    wait_mtls_ready(&base, files);
    let (token, _) = issue_token(
        &secret,
        "worker:mtls-test",
        &["acme".to_string()],
        &[Action::Sign, Action::ReadKeys],
        600,
        unix_now(),
    )
    .unwrap();
    (base, token)
}

fn wait_mtls_ready(base: &str, files: &MutualTlsFiles) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(client) = SigningClient::new_with_tls(
            base,
            "probe",
            Some(&files.ca_cert),
            Some(&files.client_cert),
            Some(&files.client_key),
        ) {
            if let Ok(health) = client.health() {
                if health["status"] == "ok" {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("mTLS signing service did not become ready at {base}");
}

fn mtls_client(base: &str, token: &str, files: &MutualTlsFiles) -> SigningClient {
    SigningClient::new_with_tls(
        base,
        token,
        Some(&files.ca_cert),
        Some(&files.client_cert),
        Some(&files.client_key),
    )
    .unwrap()
}

#[test]
fn mtls_server_accepts_a_client_with_a_valid_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let (base, token) = start_mtls_service(dir.path(), &files);
    let input = service_sign_input();
    let request = build_sign_request(
        Some("acme".into()),
        input.claims.clone(),
        &input.checksums,
        &input.provenance,
    )
    .unwrap();

    let client = mtls_client(&base, &token, &files);
    let health = client.health().unwrap();
    assert_eq!(health["status"], "ok");
    let active = client.active_key(Some("acme")).unwrap();
    let response = client.sign_artifact(&request).unwrap();
    assert_eq!(response.key_id, active.key_id);
    response.attestation.verify_signature().unwrap();
    assert_eq!(
        response.attestation.statement.builder_identity,
        "worker:mtls-test"
    );
}

#[test]
fn mtls_server_rejects_a_client_without_a_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let (base, token) = start_mtls_service(dir.path(), &files);

    // The CA is trusted, but this client presents no certificate at all.
    let anonymous = SigningClient::new_with_ca(&base, &token, Some(&files.ca_cert)).unwrap();
    let error = anonymous.health().unwrap_err();
    assert!(
        !error.to_string().is_empty(),
        "missing client certificate must fail the handshake"
    );
    assert!(anonymous.active_key(Some("acme")).is_err());
}

#[test]
fn mtls_server_rejects_a_client_certificate_from_another_ca() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let (base, token) = start_mtls_service(dir.path(), &files);

    // This client certificate is valid, but signed by an unrelated CA.
    let other = SigningClient::new_with_tls(
        &base,
        &token,
        Some(&files.ca_cert),
        Some(&files.other_client_cert),
        Some(&files.other_client_key),
    )
    .unwrap();
    let error = other.health().unwrap_err();
    assert!(
        !error.to_string().is_empty(),
        "client certificate from another CA must be rejected"
    );
    assert!(other.active_key(Some("acme")).is_err());
}

#[test]
fn client_with_identity_succeeds_while_one_without_fails() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let (base, token) = start_mtls_service(dir.path(), &files);

    let with_identity = mtls_client(&base, &token, &files);
    assert_eq!(with_identity.health().unwrap()["status"], "ok");

    let without_identity = SigningClient::new_with_ca(&base, &token, Some(&files.ca_cert)).unwrap();
    assert!(without_identity.health().is_err());
}

#[test]
fn combined_client_pem_is_accepted_without_a_separate_key() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let (base, token) = start_mtls_service(dir.path(), &files);

    let client = SigningClient::new_with_tls(
        &base,
        &token,
        Some(&files.ca_cert),
        Some(&files.combined_client_pem),
        None,
    )
    .unwrap();
    assert_eq!(client.health().unwrap()["status"], "ok");
    assert_eq!(client.active_key(Some("acme")).unwrap().tenant, "acme");
}

#[test]
fn remote_signing_config_uses_the_configured_client_identity() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let (base, token) = start_mtls_service(dir.path(), &files);

    let remote = RemoteSigningConfig {
        service_url: base.clone(),
        token: token.clone(),
        tenant: Some("acme".into()),
        ca_cert: Some(files.ca_cert.clone()),
        client_cert: Some(files.client_cert.clone()),
        client_key: Some(files.client_key.clone()),
    };
    let client = remote.client().unwrap();
    assert_eq!(client.health().unwrap()["status"], "ok");
    assert_eq!(client.active_key(Some("acme")).unwrap().tenant, "acme");

    // Without the client identity the same configuration fails the handshake.
    let mut without_identity = remote.clone();
    without_identity.client_cert = None;
    without_identity.client_key = None;
    assert!(without_identity.client().unwrap().health().is_err());
}

#[test]
fn client_identity_configuration_errors_are_reported_before_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let files = write_mutual_tls_files(dir.path());
    let base = "https://127.0.0.1:8787";

    // A key without a certificate is a configuration error.
    let error = SigningClient::new_with_tls(
        base,
        "token",
        Some(&files.ca_cert),
        None,
        Some(&files.client_key),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("without a client certificate"),
        "{error}"
    );

    // A certificate file with no embedded key needs a separate key file.
    let error = SigningClient::new_with_tls(
        base,
        "token",
        Some(&files.ca_cert),
        Some(&files.client_cert),
        None,
    )
    .unwrap_err();
    assert!(error.to_string().contains("no private key"), "{error}");

    // A key that does not match the certificate is rejected by rustls.
    let error = SigningClient::new_with_tls(
        base,
        "token",
        Some(&files.ca_cert),
        Some(&files.client_cert),
        Some(&files.other_client_key),
    )
    .unwrap_err();
    assert!(error.to_string().contains("rejected"), "{error}");

    let error = SigningClient::new_with_tls(
        base,
        "token",
        Some(&files.ca_cert),
        Some(Path::new("/nonexistent/client.crt")),
        None,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot read TLS client certificate"),
        "{error}"
    );

    let error = SigningClient::new_with_tls(
        base,
        "token",
        Some(&files.ca_cert),
        Some(&files.client_cert),
        Some(Path::new("/nonexistent/client.key")),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("cannot read TLS client key"),
        "{error}"
    );
}
