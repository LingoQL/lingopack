#![allow(dead_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use lingopack_core::digest::Digest;
use lingopack_signing::{
    attestation_signing_payload, sbom_bundle_digest, sha256_hex, ArtifactClaims, BuildAttestation,
    ServiceConfig, SignedAttestation, SigningService, TrustPolicy, TrustedKey,
    ATTESTATION_MEDIA_TYPE, ATTESTATION_SCHEMA_VERSION, SIGNING_ALGORITHM,
};
use serde_json::{json, Value};

pub fn ts(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn now() -> DateTime<Utc> {
    Utc::now()
}

pub struct TestKey {
    pub signing: SigningKey,
    pub public_key: String,
    pub key_id: String,
    pub not_before: String,
    pub expires_at: String,
}

impl TestKey {
    pub fn new(seed: u8) -> Self {
        let mut secret = [0u8; 32];
        for (index, byte) in secret.iter_mut().enumerate() {
            *byte = seed
                .wrapping_add(index as u8)
                .wrapping_mul(31)
                .wrapping_add(7);
        }
        let signing = SigningKey::from_bytes(&secret);
        let public_bytes = signing.verifying_key().to_bytes();
        let public_key = hex::encode(public_bytes);
        let key_id = Digest::sha256(public_bytes).short();
        let start = now();
        Self {
            signing,
            public_key,
            key_id,
            not_before: ts(start - chrono::Duration::hours(1)),
            expires_at: ts(start + chrono::Duration::days(30)),
        }
    }

    pub fn with_window(mut self, not_before: DateTime<Utc>, expires_at: DateTime<Utc>) -> Self {
        self.not_before = ts(not_before);
        self.expires_at = ts(expires_at);
        self
    }
}

pub fn sample_claims() -> ArtifactClaims {
    let spdx = sha256_hex(b"spdx-sbom");
    let cdx = sha256_hex(b"cyclonedx-sbom");
    ArtifactClaims {
        build_id: "build-test-0001".into(),
        source_revision: Some("0123456789abcdef0123456789abcdef01234567".into()),
        source_digest: sha256_hex(b"source-tree"),
        plan_digest: sha256_hex(b"build-plan"),
        toolchain_fingerprint: sha256_hex(b"toolchains"),
        policy_version: sha256_hex(b"security-policy"),
        artifact_digest: sha256_hex(b"artifact-tree"),
        sbom_digest: sbom_bundle_digest(&spdx, &cdx).unwrap(),
        sbom_spdx_digest: spdx,
        sbom_cyclonedx_digest: cdx,
        checksums_sha256: sha256_hex(b"checksums"),
        provenance_sha256: sha256_hex(b"provenance"),
    }
}

pub fn make_envelope(
    key: &TestKey,
    claims: &ArtifactClaims,
    tenant: &str,
    builder: &str,
    timestamp: DateTime<Utc>,
) -> SignedAttestation {
    let statement =
        BuildAttestation::from_claims(claims.clone(), tenant.into(), builder.into(), ts(timestamp));
    let mut envelope = SignedAttestation {
        media_type: ATTESTATION_MEDIA_TYPE.into(),
        schema_version: ATTESTATION_SCHEMA_VERSION,
        statement,
        algorithm: SIGNING_ALGORITHM.into(),
        key_id: key.key_id.clone(),
        public_key: key.public_key.clone(),
        signature: String::new(),
        key_not_before: key.not_before.clone(),
        key_expires_at: key.expires_at.clone(),
        key_status: "active".into(),
    };
    let payload = attestation_signing_payload(&envelope).unwrap();
    envelope.signature = hex::encode(key.signing.sign(&payload).to_bytes());
    envelope
}

pub fn policy_for(key: &TestKey, builder: &str) -> TrustPolicy {
    let mut trusted = TrustedKey::new(key.public_key.clone());
    trusted.key_id = Some(key.key_id.clone());
    trusted.not_before = Some(key.not_before.clone());
    trusted.expires_at = Some(key.expires_at.clone());
    TrustPolicy {
        allowed_builders: vec![builder.to_string()],
        allowed_keys: vec![trusted],
        ..TrustPolicy::default()
    }
}

pub struct ServiceSignInput {
    pub claims: ArtifactClaims,
    pub checksums: Vec<u8>,
    pub provenance: Vec<u8>,
}

/// Build a claims + checksums + provenance fixture that passes the service
/// validation rules (the provenance commits to every claimed digest).
pub fn service_sign_input() -> ServiceSignInput {
    let spdx = sha256_hex(b"exported-spdx");
    let cdx = sha256_hex(b"exported-cyclonedx");
    let artifact = sha256_hex(b"exported-artifact");
    let source = sha256_hex(b"exported-source");
    let plan = sha256_hex(b"exported-plan");
    let toolchain = sha256_hex(b"exported-toolchain");
    let policy = sha256_hex(b"exported-policy");
    let build_id = "build-service-0001";
    let revision = "0123456789abcdef0123456789abcdef01234567";
    let provenance_value = json!({
        "subject": [{"name": "fixture-artifact", "digest": {"sha256": artifact}}],
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "source": {"tree_digest": format!("sha256:{source}"), "revision": revision},
                    "plan_digest": format!("sha256:{plan}"),
                    "toolchain_fingerprint": format!("sha256:{toolchain}"),
                },
                "internalParameters": {"policy_version": format!("sha256:{policy}")},
            },
            "runDetails": {
                "metadata": {"invocationId": build_id},
                "byproducts": [
                    {"uri": "sbom.spdx.json", "digest": {"sha256": spdx}},
                    {"uri": "sbom.cyclonedx.json", "digest": {"sha256": cdx}},
                ],
            },
        },
    });
    let provenance = serde_json::to_vec_pretty(&provenance_value).unwrap();
    let provenance_sha = sha256_hex(&provenance);
    let checksums = format!("{provenance_sha}  metadata/provenance.json\n").into_bytes();
    let checksums_sha = sha256_hex(&checksums);
    let claims = ArtifactClaims {
        build_id: build_id.into(),
        source_revision: Some(revision.into()),
        source_digest: source,
        plan_digest: plan,
        toolchain_fingerprint: toolchain,
        policy_version: policy,
        artifact_digest: artifact,
        sbom_digest: sbom_bundle_digest(&spdx, &cdx).unwrap(),
        sbom_spdx_digest: spdx,
        sbom_cyclonedx_digest: cdx,
        checksums_sha256: checksums_sha,
        provenance_sha256: provenance_sha,
    };
    ServiceSignInput {
        claims,
        checksums,
        provenance,
    }
}

/// Start a blocking signing service on an ephemeral loopback port and return
/// its base URL.
pub fn start_server(service: Arc<SigningService>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = service.serve(listener);
    });
    let base = format!("http://{address}");
    wait_http_ready(&base);
    base
}

/// Wait until the signing service answers an unauthenticated health probe at
/// a plain HTTP `base` URL.
pub fn wait_http_ready(base: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(response) = ureq::get(&format!("{base}/v1/health")).call() {
            if response.status().as_u16() == 200 {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("signing service did not become ready at {base}");
}

pub fn default_test_config() -> ServiceConfig {
    ServiceConfig {
        access_log: false,
        ..ServiceConfig::default()
    }
}

pub struct HttpResult {
    pub status: u16,
    pub body: Value,
    pub retry_after: Option<String>,
}

fn finish_response(mut response: ureq::http::Response<ureq::Body>) -> HttpResult {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body: Value = response.body_mut().read_json().unwrap_or(Value::Null);
    HttpResult {
        status,
        body,
        retry_after,
    }
}

/// Generate a self-signed TLS certificate for 127.0.0.1 with rcgen and write
/// certificate, private key, and CA bundle PEM files into `dir`. Returns the
/// three file paths. The self-signed certificate is its own CA.
pub fn write_self_signed_tls_files(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    use std::net::{IpAddr, Ipv4Addr};
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key_pair).unwrap();
    let cert_pem = certificate.pem();
    let key_pem = key_pair.serialize_pem();
    let cert_path = dir.join("tls-cert.pem");
    let key_path = dir.join("tls-key.pem");
    let ca_path = dir.join("tls-ca.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();
    std::fs::write(&ca_path, &cert_pem).unwrap();
    (cert_path, key_path, ca_path)
}

/// PEM files for an mTLS test PKI: one CA, a server certificate for
/// 127.0.0.1, a client certificate signed by that CA, a combined
/// certificate+key client PEM, and a client certificate signed by a second,
/// untrusted CA.
pub struct MutualTlsFiles {
    pub ca_cert: std::path::PathBuf,
    pub server_cert: std::path::PathBuf,
    pub server_key: std::path::PathBuf,
    pub client_cert: std::path::PathBuf,
    pub client_key: std::path::PathBuf,
    pub combined_client_pem: std::path::PathBuf,
    pub other_ca_cert: std::path::PathBuf,
    pub other_client_cert: std::path::PathBuf,
    pub other_client_key: std::path::PathBuf,
}

fn write_test_ca(
    dir: &std::path::Path,
    file_stem: &str,
    common_name: &str,
) -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::CertifiedIssuer::self_signed(params, key).unwrap();
    std::fs::write(dir.join(format!("{file_stem}.pem")), issuer.pem()).unwrap();
    issuer
}

fn write_test_leaf(
    dir: &std::path::Path,
    file_stem: &str,
    common_name: &str,
    issuer: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>,
    client: bool,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    if !client {
        params.subject_alt_names = vec![rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))];
    }
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![if client {
        rcgen::ExtendedKeyUsagePurpose::ClientAuth
    } else {
        rcgen::ExtendedKeyUsagePurpose::ServerAuth
    }];
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = params.signed_by(&key, &**issuer).unwrap();
    let cert_path = dir.join(format!("{file_stem}.pem"));
    let key_path = dir.join(format!("{file_stem}.key"));
    std::fs::write(&cert_path, certificate.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

pub fn write_mutual_tls_files(dir: &std::path::Path) -> MutualTlsFiles {
    let ca = write_test_ca(dir, "mtls-ca", "LingoPack test CA");
    let other_ca = write_test_ca(dir, "mtls-other-ca", "LingoPack other CA");
    let (server_cert, server_key) = write_test_leaf(dir, "mtls-server", "localhost", &ca, false);
    let (client_cert, client_key) = write_test_leaf(dir, "mtls-client", "worker-test", &ca, true);
    let (other_client_cert, other_client_key) =
        write_test_leaf(dir, "mtls-other-client", "other-worker", &other_ca, true);
    let mut combined = std::fs::read_to_string(&client_cert).unwrap();
    combined.push_str(&std::fs::read_to_string(&client_key).unwrap());
    let combined_client_pem = dir.join("mtls-client-combined.pem");
    std::fs::write(&combined_client_pem, combined).unwrap();
    MutualTlsFiles {
        ca_cert: dir.join("mtls-ca.pem"),
        server_cert,
        server_key,
        client_cert,
        client_key,
        combined_client_pem,
        other_ca_cert: dir.join("mtls-other-ca.pem"),
        other_client_cert,
        other_client_key,
    }
}

/// Wait until the signing service answers an unauthenticated health probe at
/// `base` using a client that trusts the given CA certificate.
pub fn wait_https_ready(base: &str, ca: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(client) = lingopack_signing::SigningClient::new_with_ca(base, "probe", Some(ca)) {
            if let Ok(health) = client.health() {
                if health["status"] == "ok" {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("signing service did not become ready over TLS at {base}");
}

/// Minimal blocking HTTP helper for the test suite.
pub fn http_json(method: &str, url: &str, token: Option<&str>, body: Option<&Value>) -> HttpResult {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .build()
        .new_agent();
    match method {
        "GET" => {
            let mut request = agent.get(url);
            if let Some(token) = token {
                request = request.header("Authorization", &format!("Bearer {token}"));
            }
            finish_response(request.call().unwrap())
        }
        "POST" => {
            let mut request = agent.post(url);
            if let Some(token) = token {
                request = request.header("Authorization", &format!("Bearer {token}"));
            }
            finish_response(request.send_json(body.unwrap_or(&json!({}))).unwrap())
        }
        other => panic!("unsupported method {other}"),
    }
}
