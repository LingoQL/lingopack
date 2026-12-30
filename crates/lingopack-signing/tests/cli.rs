mod common;

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use lingopack_signing::TokenVerifier;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_lingopack-signing-service");
const SCRUB_ENV: [&str; 14] = [
    "LINGOPACK_SIGNING_KEYRING_DIR",
    "LINGOPACK_SIGNING_KMS_COMMAND",
    "LINGOPACK_SIGNING_TOKEN_SECRET_FILE",
    "LINGOPACK_SIGNING_TOKEN_SECRET",
    "LINGOPACK_SIGNING_TENANT",
    "LINGOPACK_SIGNING_BIND",
    "LINGOPACK_SIGNING_SERVICE_URL",
    "LINGOPACK_SIGNING_TLS_CERT",
    "LINGOPACK_SIGNING_TLS_KEY",
    "LINGOPACK_SIGNING_TLS_CLIENT_CA",
    "LINGOPACK_SIGNING_TLS_CLIENT_CERT",
    "LINGOPACK_SIGNING_TLS_CLIENT_KEY",
    "LINGOPACK_SIGNING_TLS_BIND",
    "LINGOPACK_SIGNING_CA_CERT",
];

fn command(args: &[&str]) -> std::process::Output {
    let mut command = Command::new(BIN);
    for key in SCRUB_ENV {
        command.env_remove(key);
    }
    command.args(args).output().unwrap()
}

fn run_json(args: &[&str]) -> Value {
    let output = command(args);
    assert!(
        output.status.success(),
        "command {:?} failed: {}\nstdout: {}\nstderr: {}",
        args,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "command {:?} produced invalid JSON ({error}): {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn cli_manages_keys_and_tokens_and_verifies_attestations() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let keyring_str = keyring.to_str().unwrap();
    let secret_file = dir.path().join("token.secret");
    let secret_value = "cli-test-token-secret-0123456789abcdef-64-bytes-long";
    std::fs::write(&secret_file, format!("{secret_value}\n")).unwrap();
    let secret_str = secret_file.to_str().unwrap();

    // key rotate
    let rotated = run_json(&[
        "--keyring",
        keyring_str,
        "key",
        "rotate",
        "--tenant",
        "acme",
        "--ttl-days",
        "30",
        "--json",
    ]);
    let key_id = rotated["key"]["key_id"].as_str().unwrap().to_string();
    let public_key = rotated["key"]["public_key"].as_str().unwrap().to_string();
    assert_eq!(rotated["key"]["status"], "active");
    assert_eq!(rotated["key"]["tenant"], "acme");
    assert_eq!(public_key.len(), 64);
    assert!(keyring.join("keyring.json").is_file());
    let keyring_text = std::fs::read_to_string(keyring.join("keyring.json")).unwrap();
    // Private material lives only in secrets/, never in keyring.json.
    let secret_hex =
        std::fs::read_to_string(keyring.join("secrets").join(format!("{key_id}.key"))).unwrap();
    assert!(!keyring_text.contains(secret_hex.trim()));

    // key list
    let listed = run_json(&[
        "--keyring",
        keyring_str,
        "key",
        "list",
        "--tenant",
        "acme",
        "--json",
    ]);
    assert_eq!(listed["keys"].as_array().unwrap().len(), 1);
    assert_eq!(listed["keys"][0]["key_id"], key_id.as_str());

    // key active
    let active = run_json(&[
        "--keyring",
        keyring_str,
        "key",
        "active",
        "--tenant",
        "acme",
        "--json",
    ]);
    assert_eq!(active["key"]["key_id"], key_id.as_str());

    // token issue
    let issued = run_json(&[
        "token",
        "issue",
        "--token-secret-file",
        secret_str,
        "--subject",
        "worker:cli",
        "--tenant",
        "acme",
        "--action",
        "sign",
        "--action",
        "verify",
        "--ttl-secs",
        "120",
        "--json",
    ]);
    let token = issued["token"].as_str().unwrap().to_string();
    let verifier = TokenVerifier::new(secret_value.as_bytes().to_vec(), 3600, 60).unwrap();
    let claims = verifier.verify_now(&token).unwrap();
    assert_eq!(claims.sub, "worker:cli");
    assert_eq!(claims.tenants, vec!["acme".to_string()]);
    assert_eq!(claims.actions.len(), 2);
    assert!(claims.exp - claims.iat == 120);

    // key revoke
    let revoked = run_json(&[
        "--keyring",
        keyring_str,
        "key",
        "revoke",
        &key_id,
        "--tenant",
        "acme",
        "--reason",
        "cli test",
        "--json",
    ]);
    assert_eq!(revoked["key"]["status"], "revoked");
    assert_eq!(revoked["key"]["revocation_reason"], "cli test");

    // CLI trust-policy verification: standalone attestation, then tampered.
    let key = TestKey::new(3);
    let claims = sample_claims();
    let envelope = make_envelope(&key, &claims, "acme", "worker:cli", now());
    let envelope_path = dir.path().join("attestation.json");
    std::fs::write(
        &envelope_path,
        serde_json::to_vec_pretty(&envelope).unwrap(),
    )
    .unwrap();
    let policy = policy_for(&key, "worker:cli");
    let policy_path = dir.path().join("trust-policy.json");
    std::fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    let verified = run_json(&[
        "verify",
        "--trust-policy",
        policy_path.to_str().unwrap(),
        "--attestation",
        envelope_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["attestation"]["builder_identity"], "worker:cli");
    assert_eq!(verified["attestation"]["key_id"], key.key_id.as_str());

    let mut tampered = envelope.clone();
    tampered.statement.artifact_digest = "11".repeat(32);
    let tampered_path = dir.path().join("tampered.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let output = command(&[
        "verify",
        "--trust-policy",
        policy_path.to_str().unwrap(),
        "--attestation",
        tampered_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["valid"], false);
    assert!(body["error"].to_string().contains("signature"), "{body}");

    // --artifact-dir compares the signed digest against the real tree.
    let artifact_dir = dir.path().join("artifact");
    std::fs::create_dir_all(&artifact_dir).unwrap();
    std::fs::write(artifact_dir.join("index.html"), "<h1>hi</h1>").unwrap();
    let output = command(&[
        "verify",
        "--trust-policy",
        policy_path.to_str().unwrap(),
        "--attestation",
        envelope_path.to_str().unwrap(),
        "--artifact-dir",
        artifact_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["valid"], false);
    assert!(
        body["error"].to_string().contains("artifact digest"),
        "{body}"
    );
}

#[test]
fn cli_serve_refuses_insecure_bind_and_incomplete_tls_config() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let secret_file = dir.path().join("token.secret");
    std::fs::write(
        &secret_file,
        "cli-test-token-secret-0123456789abcdef-64-bytes-long",
    )
    .unwrap();

    let output = command(&[
        "--keyring",
        keyring.to_str().unwrap(),
        "serve",
        "--bind",
        "0.0.0.0:0",
        "--token-secret-file",
        secret_file.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("non-loopback"));

    // One TLS file without the other is refused.
    let output = command(&[
        "--keyring",
        keyring.to_str().unwrap(),
        "serve",
        "--tls-cert",
        "/tmp/cert.pem",
        "--token-secret-file",
        secret_file.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("requires both --tls-cert and --tls-key"),
        "{stderr}"
    );

    // Both set but unreadable fails at certificate load time.
    let output = command(&[
        "--keyring",
        keyring.to_str().unwrap(),
        "serve",
        "--tls-cert",
        "/tmp/missing-cert.pem",
        "--tls-key",
        "/tmp/missing-key.pem",
        "--token-secret-file",
        secret_file.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot read TLS certificate"));
}

#[test]
fn cli_serve_serves_the_http_api_on_an_ephemeral_loopback_port() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let secret_file = dir.path().join("token.secret");
    let secret_value = "cli-test-token-secret-0123456789abcdef-64-bytes-long";
    std::fs::write(&secret_file, secret_value).unwrap();

    // Seed a key so the service is ready to sign.
    let output = command(&[
        "--keyring",
        keyring.to_str().unwrap(),
        "key",
        "rotate",
        "--tenant",
        "acme",
        "--json",
    ]);
    assert!(output.status.success());

    let mut child = Command::new(BIN)
        .env_remove("LINGOPACK_SIGNING_KEYRING_DIR")
        .env_remove("LINGOPACK_SIGNING_TENANT")
        .args([
            "--keyring",
            keyring.to_str().unwrap(),
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--tenant",
            "acme",
            "--token-secret-file",
            secret_file.to_str().unwrap(),
            "--quiet",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut base = None;
    for line in reader.by_ref().lines() {
        let line = line.unwrap();
        if let Some(index) = line.find("http://") {
            let url = line[index..].split_whitespace().next().unwrap();
            base = Some(url.trim_end_matches(')').to_string());
            break;
        }
    }
    let base = base.expect("serve did not print its listen URL");

    // Windows ARM runners can take substantially longer to start a freshly
    // built test executable; keep the readiness wait generous while still
    // bounded.
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut healthy = false;
    while Instant::now() < deadline {
        if let Ok(response) = ureq::get(&format!("{base}/v1/health")).call() {
            if response.status().as_u16() == 200 {
                healthy = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(healthy, "serve did not answer /v1/health at {base}");
}

#[test]
fn cli_serve_serves_https_with_builtin_tls_and_a_custom_ca_client() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let secret_file = dir.path().join("token.secret");
    let secret_value = "cli-test-token-secret-0123456789abcdef-64-bytes-long";
    std::fs::write(&secret_file, secret_value).unwrap();
    let (cert, key, ca) = write_self_signed_tls_files(dir.path());

    let mut child = Command::new(BIN)
        .env_remove("LINGOPACK_SIGNING_TLS_CERT")
        .env_remove("LINGOPACK_SIGNING_TLS_KEY")
        .env_remove("LINGOPACK_SIGNING_TLS_CLIENT_CA")
        .env_remove("LINGOPACK_SIGNING_TLS_BIND")
        .args([
            "--keyring",
            keyring.to_str().unwrap(),
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--tls-cert",
            cert.to_str().unwrap(),
            "--tls-key",
            key.to_str().unwrap(),
            "--token-secret-file",
            secret_file.to_str().unwrap(),
            "--quiet",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut base = None;
    for line in reader.by_ref().lines() {
        let line = line.unwrap();
        if let Some(index) = line.find("https://") {
            let url = line[index..].split_whitespace().next().unwrap();
            base = Some(url.trim_end_matches(')').to_string());
            break;
        }
    }
    let base = base.expect("serve did not print its HTTPS listen URL");
    assert!(base.starts_with("https://"), "{base}");

    let client = lingopack_signing::SigningClient::new_with_ca(&base, "probe", Some(&ca)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut healthy = false;
    while Instant::now() < deadline {
        if client.health().is_ok() {
            healthy = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        healthy,
        "serve did not answer /v1/health over HTTPS at {base}"
    );
}

fn scrub_command() -> Command {
    let mut command = Command::new(BIN);
    for key in SCRUB_ENV {
        command.env_remove(key);
    }
    command
}

fn extract_url(line: &str, scheme: &str) -> Option<String> {
    let index = line.find(scheme)?;
    let rest = &line[index..];
    let end = rest
        .find(|character: char| character.is_whitespace() || character == ')' || character == ';')
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn wait_for_signing_client(client: &lingopack_signing::SigningClient) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        if let Ok(health) = client.health() {
            if health["status"] == "ok" {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "signing service did not answer /v1/health at {}",
        client.base_url()
    );
}

#[test]
fn cli_serve_enforces_mtls_and_probe_presents_client_identity() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let secret_file = dir.path().join("token.secret");
    let secret_value = "cli-mtls-test-token-secret-0123456789abcdef-64-bytes";
    std::fs::write(&secret_file, secret_value).unwrap();
    let rotated = run_json(&[
        "--keyring",
        keyring.to_str().unwrap(),
        "key",
        "rotate",
        "--tenant",
        "acme",
        "--ttl-days",
        "30",
        "--json",
    ]);
    let key_id = rotated["key"]["key_id"].as_str().unwrap().to_string();
    let files = write_mutual_tls_files(dir.path());

    let mut child = scrub_command();
    child
        .args([
            "--keyring",
            keyring.to_str().unwrap(),
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--tenant",
            "acme",
            "--tls-cert",
            files.server_cert.to_str().unwrap(),
            "--tls-key",
            files.server_key.to_str().unwrap(),
            "--tls-client-ca",
            files.ca_cert.to_str().unwrap(),
            "--token-secret-file",
            secret_file.to_str().unwrap(),
            "--quiet",
        ])
        .stderr(Stdio::piped());
    let mut child = child.spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut base = None;
    for line in reader.by_ref().lines() {
        let line = line.unwrap();
        if let Some(url) = extract_url(&line, "https://") {
            base = Some(url);
            break;
        }
    }
    let base = base.expect("serve did not print its HTTPS listen URL");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (token, _) = lingopack_signing::issue_token(
        secret_value.as_bytes(),
        "worker:cli-mtls",
        &["acme".to_string()],
        &[
            lingopack_signing::Action::Sign,
            lingopack_signing::Action::ReadKeys,
        ],
        600,
        now,
    )
    .unwrap();

    // A client without identity must not reach the health endpoint.
    let anonymous =
        lingopack_signing::SigningClient::new_with_ca(&base, "probe", Some(&files.ca_cert))
            .unwrap();
    assert!(anonymous.health().is_err());

    let identity_client = lingopack_signing::SigningClient::new_with_tls(
        &base,
        "probe",
        Some(&files.ca_cert),
        Some(&files.client_cert),
        Some(&files.client_key),
    )
    .unwrap();
    wait_for_signing_client(&identity_client);

    // Probe configured entirely through the documented environment variables.
    let probe = scrub_command()
        .env("LINGOPACK_SIGNING_SERVICE_URL", &base)
        .env("LINGOPACK_SIGNING_TOKEN", &token)
        .env("LINGOPACK_SIGNING_TENANT", "acme")
        .env("LINGOPACK_SIGNING_CA_CERT", &files.ca_cert)
        .env("LINGOPACK_SIGNING_TLS_CLIENT_CERT", &files.client_cert)
        .env("LINGOPACK_SIGNING_TLS_CLIENT_KEY", &files.client_key)
        .args(["probe", "--json"])
        .output()
        .unwrap();
    assert!(
        probe.status.success(),
        "probe failed: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let value: Value = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(value["health"]["status"], "ok");
    assert_eq!(value["active_key"]["key_id"], key_id.as_str());

    // The same probe with a combined certificate+key PEM passed as flags.
    let probe = scrub_command()
        .args([
            "probe",
            "--service-url",
            &base,
            "--token",
            &token,
            "--tenant",
            "acme",
            "--ca-cert",
            files.ca_cert.to_str().unwrap(),
            "--tls-client-cert",
            files.combined_client_pem.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        probe.status.success(),
        "combined-PEM probe failed: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let value: Value = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(value["active_key"]["key_id"], key_id.as_str());

    // And without any client identity the probe must fail rather than bypass mTLS.
    let probe = scrub_command()
        .env("LINGOPACK_SIGNING_SERVICE_URL", &base)
        .env("LINGOPACK_SIGNING_TOKEN", &token)
        .env("LINGOPACK_SIGNING_TENANT", "acme")
        .env("LINGOPACK_SIGNING_CA_CERT", &files.ca_cert)
        .args(["probe", "--json"])
        .output()
        .unwrap();
    assert!(
        !probe.status.success(),
        "probe without a client identity unexpectedly succeeded"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cli_serve_dual_listener_serves_http_and_https_together() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring");
    let secret_file = dir.path().join("token.secret");
    let secret_value = "cli-dual-test-token-secret-0123456789abcdef-64-bytes";
    std::fs::write(&secret_file, secret_value).unwrap();
    run_json(&[
        "--keyring",
        keyring.to_str().unwrap(),
        "key",
        "rotate",
        "--tenant",
        "acme",
        "--ttl-days",
        "30",
        "--json",
    ]);
    let (cert, key, ca) = write_self_signed_tls_files(dir.path());

    let mut child = scrub_command();
    child
        .args([
            "--keyring",
            keyring.to_str().unwrap(),
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--tls-bind",
            "127.0.0.1:0",
            "--tls-cert",
            cert.to_str().unwrap(),
            "--tls-key",
            key.to_str().unwrap(),
            "--token-secret-file",
            secret_file.to_str().unwrap(),
            "--quiet",
        ])
        .stderr(Stdio::piped());
    let mut child = child.spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let (mut http_base, mut https_base) = (None, None);
    for line in reader.by_ref().lines() {
        let line = line.unwrap();
        if http_base.is_none() {
            http_base = extract_url(&line, "http://");
        }
        if https_base.is_none() {
            https_base = extract_url(&line, "https://");
        }
        if http_base.is_some() && https_base.is_some() {
            break;
        }
    }
    let http_base = http_base.expect("serve did not print its HTTP listen URL");
    let https_base = https_base.expect("serve did not print its HTTPS listen URL");
    assert!(http_base.starts_with("http://"), "{http_base}");
    assert!(https_base.starts_with("https://"), "{https_base}");

    wait_http_ready(&http_base);
    wait_https_ready(&https_base, &ca);
    let https_client =
        lingopack_signing::SigningClient::new_with_ca(&https_base, "probe", Some(&ca)).unwrap();
    assert_eq!(https_client.health().unwrap()["status"], "ok");

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cli_rejects_mtls_client_ca_and_tls_bind_without_builtin_tls() {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, b"not a certificate").unwrap();

    let output = command(&[
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--tls-client-ca",
        ca.to_str().unwrap(),
        "--token-secret-file",
        "/nonexistent/token.secret",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--tls-client-ca requires built-in TLS"),
        "{stderr}"
    );

    let output = command(&[
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--tls-bind",
        "127.0.0.1:0",
        "--token-secret-file",
        "/nonexistent/token.secret",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--tls-bind requires built-in TLS"),
        "{stderr}"
    );
}
