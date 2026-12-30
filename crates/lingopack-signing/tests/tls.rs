//! Built-in TLS end-to-end: a self-signed certificate served by the signing
//! service, a client that trusts the CA, and a client that does not.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use lingopack_signing::tls::load_server_config;
use lingopack_signing::{
    build_sign_request, issue_token, Action, FileKeyProvider, KeyProvider, RotateOptions,
    ServiceConfig, SigningClient, SigningService,
};

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Start the signing service with built-in TLS on an ephemeral loopback port
/// and return (https base URL, bearer token, CA certificate path).
fn start_tls_service(dir: &Path) -> (String, String, String) {
    let (cert_path, key_path, ca_path) = write_self_signed_tls_files(dir);
    let keyring = dir.join("signing-keyring");
    let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
    provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret = b"tls-test-token-secret-0123456789abcdef-64-bytes-long".to_vec();
    let tls = load_server_config(&cert_path, &key_path).unwrap();
    let config = ServiceConfig {
        access_log: false,
        tls: Some(tls),
        ..ServiceConfig::default()
    };
    let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = service.serve(listener);
    });
    let base = format!("https://{address}");
    wait_https_ready(&base, &ca_path);
    let (token, _) = issue_token(
        &secret,
        "worker:tls-test",
        &["acme".to_string()],
        &[Action::Sign, Action::ReadKeys],
        600,
        unix_now(),
    )
    .unwrap();
    (base, token, ca_path.to_str().unwrap().to_string())
}

#[test]
fn signing_request_succeeds_over_https_with_the_ca_and_fails_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let (base, token, ca_path) = start_tls_service(dir.path());
    let input = service_sign_input();
    let request = build_sign_request(
        Some("acme".into()),
        input.claims.clone(),
        &input.checksums,
        &input.provenance,
    )
    .unwrap();

    // A client that trusts the self-signed CA completes the signing request
    // over HTTPS and the attestation verifies against the returned key.
    let client = SigningClient::new_with_ca(&base, &token, Some(Path::new(&ca_path))).unwrap();
    assert_eq!(client.base_url(), base);
    let active = client.active_key(Some("acme")).unwrap();
    let response = client.sign_artifact(&request).unwrap();
    assert_eq!(response.key_id, active.key_id);
    assert_eq!(
        response.attestation.statement.builder_identity,
        "worker:tls-test"
    );
    response.attestation.verify_signature().unwrap();

    // The same request without the CA fails certificate verification and
    // must not produce a signature.
    let untrusting = SigningClient::new(&base, &token).unwrap();
    let error = untrusting.sign_artifact(&request).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("certificate") || message.contains("UnknownIssuer"),
        "expected a certificate verification error, got: {message}"
    );
}

#[test]
fn plain_http_is_rejected_by_the_tls_listener() {
    let dir = tempfile::tempdir().unwrap();
    let (base, _, _) = start_tls_service(dir.path());
    let address = base.trim_start_matches("https://");
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    // The server closes the connection (possibly after a TLS alert) without
    // an HTTP response because the bytes are not a TLS handshake.
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => break,
        }
    }
    assert!(
        !buffer
            .windows(b"HTTP/1.1".len())
            .any(|window| window == b"HTTP/1.1"),
        "TLS listener answered plain HTTP"
    );
}

#[test]
fn client_rejects_a_ca_file_without_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty-ca.pem");
    std::fs::write(&empty, b"not a certificate").unwrap();
    let error =
        SigningClient::new_with_ca("https://127.0.0.1:8787", "token", Some(&empty)).unwrap_err();
    assert!(error.to_string().contains("no certificates"), "{error}");
}

#[test]
fn missing_ca_file_is_rejected() {
    let error = SigningClient::new_with_ca(
        "https://127.0.0.1:8787",
        "token",
        Some(Path::new("/nonexistent/ca.pem")),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("cannot read CA certificate"),
        "{error}"
    );
}

#[test]
fn health_probe_waits_for_the_tls_listener() {
    // wait_https_ready panics if the probe cannot complete; reaching here
    // proves a TLS health probe succeeded. Kept as an explicit test so a
    // handshake regression fails loudly instead of timing out.
    let dir = tempfile::tempdir().unwrap();
    let (base, _, ca_path) = start_tls_service(dir.path());
    let client = SigningClient::new_with_ca(&base, "probe", Some(Path::new(&ca_path))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut healthy = false;
    while Instant::now() < deadline {
        if client.health().is_ok() {
            healthy = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(healthy, "health probe never succeeded over TLS at {base}");
}

#[test]
fn dual_listener_serves_plain_http_and_https_simultaneously() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, ca_path) = write_self_signed_tls_files(dir.path());
    let keyring = dir.path().join("signing-keyring");
    let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
    provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret = b"dual-tls-test-token-secret-0123456789abcdef-64-bytes".to_vec();
    let tls = load_server_config(&cert_path, &key_path).unwrap();
    let config = ServiceConfig {
        access_log: false,
        tls: Some(tls),
        ..ServiceConfig::default()
    };
    let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let https_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_address = http_listener.local_addr().unwrap();
    let https_address = https_listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = service.serve_dual(http_listener, https_listener);
    });
    let http_base = format!("http://{http_address}");
    let https_base = format!("https://{https_address}");
    wait_http_ready(&http_base);
    wait_https_ready(&https_base, &ca_path);

    let response = ureq::get(&format!("{http_base}/v1/health")).call().unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let client =
        SigningClient::new_with_ca(&https_base, "probe", Some(Path::new(&ca_path))).unwrap();
    assert_eq!(client.health().unwrap()["status"], "ok");

    // The dual-mode HTTPS listener still refuses plain HTTP bytes.
    let mut stream = TcpStream::connect(https_address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => break,
        }
    }
    assert!(
        !buffer
            .windows(b"HTTP/1.1".len())
            .any(|window| window == b"HTTP/1.1"),
        "dual-mode HTTPS listener answered plain HTTP"
    );
}
