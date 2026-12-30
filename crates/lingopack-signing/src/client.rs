//! Blocking HTTP client for the signing service, used by artifact export.
//!
//! HTTPS always verifies the server certificate. A custom PEM CA bundle can
//! be supplied (e.g. for a self-signed or private-CA signing service); it
//! replaces the default trust roots, and verification can never be disabled.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use lingopack_core::{LingoPackError, Result};
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use serde_json::Value;

use crate::attestation::{
    validate_sign_response, SignArtifactRequest, SignArtifactResponse, SignedAttestation,
};
use crate::keys::{validate_key_record, KeyRecord};

pub const ENV_SERVICE_URL: &str = "LINGOPACK_SIGNING_SERVICE_URL";
pub const ENV_TOKEN: &str = "LINGOPACK_SIGNING_TOKEN";
pub const ENV_TENANT: &str = "LINGOPACK_SIGNING_TENANT";
pub const ENV_CA_CERT: &str = "LINGOPACK_SIGNING_CA_CERT";
/// PEM CA bundle used to require and verify client certificates on the server.
pub use crate::tls::ENV_TLS_CLIENT_CA;
/// PEM client certificate chain (or combined certificate and key PEM).
pub use crate::tls::ENV_TLS_CLIENT_CERT;
/// PEM client private key (optional when the certificate file is combined).
pub use crate::tls::ENV_TLS_CLIENT_KEY;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Remote signing configuration: where the service is, the short-lived bearer
/// token, and an optional tenant override. A PEM CA bundle can pin the
/// service TLS certificate when it is signed by a private CA; a client
/// certificate/key pair (or a combined PEM file) can authenticate the worker
/// to an mTLS-enabled signing service.
#[derive(Clone)]
pub struct RemoteSigningConfig {
    pub service_url: String,
    pub token: String,
    pub tenant: Option<String>,
    /// PEM CA certificate bundle used to verify the service TLS certificate.
    /// HTTPS verification is never disabled.
    pub ca_cert: Option<PathBuf>,
    /// PEM client certificate chain, or a combined certificate+key PEM, used
    /// to authenticate to an mTLS-enabled signing service.
    pub client_cert: Option<PathBuf>,
    /// PEM client private key. Optional when `client_cert` is a combined PEM.
    pub client_key: Option<PathBuf>,
}

impl fmt::Debug for RemoteSigningConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteSigningConfig")
            .field("service_url", &self.service_url)
            .field("token", &"[REDACTED]")
            .field("tenant", &self.tenant)
            .field("ca_cert", &self.ca_cert)
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
            .finish()
    }
}

impl RemoteSigningConfig {
    /// Read remote signing configuration from the environment.
    ///
    /// Returns Ok(None) when neither variable is set (caller should use the
    /// local signing key). Setting exactly one of the two is an error so a
    /// misconfigured worker cannot silently fall back to a local long-lived
    /// key file.
    pub fn from_env() -> Result<Option<Self>> {
        let url = std::env::var(ENV_SERVICE_URL)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let token = std::env::var(ENV_TOKEN)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let tenant = std::env::var(ENV_TENANT)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let ca_cert = std::env::var_os(ENV_CA_CERT).map(PathBuf::from);
        let client_cert = std::env::var_os(ENV_TLS_CLIENT_CERT).map(PathBuf::from);
        let client_key = std::env::var_os(ENV_TLS_CLIENT_KEY).map(PathBuf::from);
        match (url, token) {
            (None, None) => Ok(None),
            (Some(service_url), Some(token)) => {
                if client_key.is_some() && client_cert.is_none() {
                    return Err(LingoPackError::InvalidInput(format!(
                        "{ENV_TLS_CLIENT_KEY} is set but {ENV_TLS_CLIENT_CERT} is missing; provide the client certificate chain (or a combined certificate+key PEM) with {ENV_TLS_CLIENT_CERT}"
                    )));
                }
                Ok(Some(Self {
                    service_url: normalize_service_url(&service_url)?,
                    token,
                    tenant,
                    ca_cert,
                    client_cert,
                    client_key,
                }))
            }
            (Some(_), None) => Err(LingoPackError::InvalidInput(format!(
                "{ENV_SERVICE_URL} is set but {ENV_TOKEN} is missing; set both to use remote signing or unset both to use the local signing key"
            ))),
            (None, Some(_)) => Err(LingoPackError::InvalidInput(format!(
                "{ENV_TOKEN} is set but {ENV_SERVICE_URL} is missing; set both to use remote signing or unset both to use the local signing key"
            ))),
        }
    }

    pub fn client(&self) -> Result<SigningClient> {
        SigningClient::new_with_tls(
            &self.service_url,
            &self.token,
            self.ca_cert.as_deref(),
            self.client_cert.as_deref(),
            self.client_key.as_deref(),
        )
    }
}

/// Blocking client for the signing service REST API.
#[derive(Clone)]
pub struct SigningClient {
    base_url: String,
    token: String,
    agent: ureq::Agent,
}

impl fmt::Debug for SigningClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningClient")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl SigningClient {
    pub fn new(service_url: &str, token: &str) -> Result<Self> {
        Self::new_with_tls(service_url, token, None, None, None)
    }

    /// Build a client that verifies the service TLS certificate against the
    /// given PEM CA bundle (replacing the default trust roots). Verification
    /// is never disabled.
    pub fn new_with_ca(service_url: &str, token: &str, ca_cert: Option<&Path>) -> Result<Self> {
        Self::new_with_tls(service_url, token, ca_cert, None, None)
    }

    /// Build a client with optional server CA pinning and an optional TLS
    /// client identity for mTLS-enabled signing services.
    ///
    /// `client_cert` is a PEM certificate chain or a combined certificate+key
    /// PEM. Pass a separate `client_key` PEM when the key lives in its own
    /// file; when it is `None` the private key is read from `client_cert`.
    /// Certificate verification is never disabled, and a missing or mismatched
    /// client key is rejected before any connection is attempted.
    pub fn new_with_tls(
        service_url: &str,
        token: &str,
        ca_cert: Option<&Path>,
        client_cert: Option<&Path>,
        client_key: Option<&Path>,
    ) -> Result<Self> {
        if token.trim().is_empty() {
            return Err(LingoPackError::InvalidInput(
                "signing bearer token must not be empty".into(),
            ));
        }
        let base_url = normalize_service_url(service_url)?;
        let mut tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(crate::tls::ring_crypto_provider());
        if let Some(path) = ca_cert {
            let pem = std::fs::read(path).map_err(|error| {
                LingoPackError::InvalidInput(format!(
                    "cannot read CA certificate {}: {error}",
                    path.display()
                ))
            })?;
            let mut certificates: Vec<ureq::tls::Certificate> = Vec::new();
            for item in ureq::tls::parse_pem(&pem) {
                match item {
                    Ok(ureq::tls::PemItem::Certificate(certificate)) => {
                        certificates.push(certificate)
                    }
                    Ok(_) => {}
                    Err(error) => {
                        return Err(LingoPackError::InvalidInput(format!(
                            "cannot parse CA certificate {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
            if certificates.is_empty() {
                return Err(LingoPackError::InvalidInput(format!(
                    "CA certificate {} contains no certificates",
                    path.display()
                )));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&certificates));
        }
        let identity = match (client_cert, client_key) {
            (None, None) => None,
            (None, Some(_)) => {
                return Err(LingoPackError::InvalidInput(
                    "TLS client key configured without a client certificate; pass the certificate chain with the key (a combined PEM is accepted)".into(),
                ));
            }
            (Some(cert_path), key_path) => Some(load_client_identity(cert_path, key_path)?),
        };
        if let Some(identity) = identity {
            tls = tls.client_cert(Some(ureq::tls::ClientCert::new_with_certs(
                &identity.certificates,
                identity.key,
            )));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .http_status_as_error(false)
            .tls_config(tls.build())
            .build()
            .new_agent();
        Ok(Self {
            base_url,
            token: token.trim().to_string(),
            agent,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetch the active public signing key for the tenant. Requires the token
    /// to allow either the sign or read-keys action.
    pub fn active_key(&self, tenant: Option<&str>) -> Result<KeyRecord> {
        let path = with_tenant("/v1/keys/active", tenant);
        let value = self.request("GET", &path, None::<&Value>)?;
        let key_value = value.get("key").cloned().ok_or_else(|| {
            LingoPackError::Integration("signing service returned no active key".into())
        })?;
        let record: KeyRecord = serde_json::from_value(key_value).map_err(|error| {
            LingoPackError::Integration(format!(
                "signing service returned an invalid active key record: {error}"
            ))
        })?;
        validate_key_record(&record).map_err(|error| {
            LingoPackError::Integration(format!(
                "signing service returned an invalid active key record: {error}"
            ))
        })?;
        Ok(record)
    }

    /// List public key metadata for a tenant. Requires read-keys.
    pub fn list_keys(&self, tenant: Option<&str>) -> Result<Vec<KeyRecord>> {
        let path = with_tenant("/v1/keys", tenant);
        let value = self.request("GET", &path, None::<&Value>)?;
        let keys = value.get("keys").cloned().ok_or_else(|| {
            LingoPackError::Integration("signing service returned no key list".into())
        })?;
        let records: Vec<KeyRecord> = serde_json::from_value(keys).map_err(|error| {
            LingoPackError::Integration(format!(
                "signing service returned an invalid key list: {error}"
            ))
        })?;
        for record in &records {
            validate_key_record(record).map_err(|error| {
                LingoPackError::Integration(format!(
                    "signing service returned an invalid key record: {error}"
                ))
            })?;
        }
        Ok(records)
    }

    /// Request an attestation and file signatures for an artifact.
    pub fn sign_artifact(&self, request: &SignArtifactRequest) -> Result<SignArtifactResponse> {
        let value = self.request("POST", "/v1/sign", Some(request))?;
        let response: SignArtifactResponse = serde_json::from_value(value).map_err(|error| {
            LingoPackError::Integration(format!(
                "signing service returned an invalid sign response: {error}"
            ))
        })?;
        validate_sign_response(request, &response).map_err(|error| {
            LingoPackError::Integration(format!(
                "signing service sign response failed validation: {error}"
            ))
        })?;
        Ok(response)
    }

    /// Ask the service to verify an attestation against its key ring and
    /// revocation state (the verify bearer action).
    pub fn verify_attestation(
        &self,
        attestation: &SignedAttestation,
        tenant: Option<&str>,
    ) -> Result<Value> {
        let body = serde_json::json!({
            "tenant": tenant,
            "attestation": attestation,
        });
        self.request("POST", "/v1/verify", Some(&body))
    }

    /// Unauthenticated health probe.
    pub fn health(&self) -> Result<Value> {
        self.send("GET", "/v1/health", None::<&Value>, false)
    }

    fn request<T: Serialize>(&self, method: &str, path: &str, body: Option<T>) -> Result<Value> {
        self.send(method, path, body, true)
    }

    fn send<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        body: Option<T>,
        authenticated: bool,
    ) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let mut response = match (method, body) {
            ("GET", None) => {
                let mut request = self.agent.get(&url);
                if authenticated {
                    request = request.header("Authorization", &format!("Bearer {}", self.token));
                }
                request
                    .header("Accept", "application/json")
                    .call()
                    .map_err(|error| transport_error(method, &url, error))?
            }
            ("POST", Some(body)) => {
                let mut request = self.agent.post(&url);
                if authenticated {
                    request = request.header("Authorization", &format!("Bearer {}", self.token));
                }
                request
                    .header("Accept", "application/json")
                    .send_json(&body)
                    .map_err(|error| transport_error(method, &url, error))?
            }
            _ => {
                return Err(LingoPackError::InvalidInput(format!(
                    "unsupported signing client request {method} {path}"
                )))
            }
        };
        let status = response.status().as_u16();
        let body_text = response.body_mut().read_to_string().map_err(|error| {
            LingoPackError::Integration(format!(
                "cannot read signing service response from {url}: {error}"
            ))
        })?;
        if !(200..300).contains(&status) {
            let (code, message) = parse_error_body(&body_text);
            return Err(LingoPackError::Integration(format!(
                "signing service {method} {path} returned HTTP {status}{}{}",
                code.map(|c| format!(" [{c}]")).unwrap_or_default(),
                message.map(|m| format!(": {m}")).unwrap_or_default()
            )));
        }
        serde_json::from_str(&body_text).map_err(|error| {
            LingoPackError::Integration(format!("signing service returned invalid JSON: {error}"))
        })
    }
}

struct ClientIdentity {
    certificates: Vec<ureq::tls::Certificate<'static>>,
    key: ureq::tls::PrivateKey<'static>,
}

/// Parse the client certificate chain and private key used for mTLS.
///
/// The certificate file may hold only the chain (with a separate key file) or
/// a combined certificate+key PEM. The key/certificate pair is validated with
/// rustls before use so a mismatched key fails as a configuration error rather
/// than panicking inside the TLS stack.
fn load_client_identity(cert_path: &Path, key_path: Option<&Path>) -> Result<ClientIdentity> {
    let cert_pem = std::fs::read(cert_path).map_err(|error| {
        LingoPackError::InvalidInput(format!(
            "cannot read TLS client certificate {}: {error}",
            cert_path.display()
        ))
    })?;
    let mut certificates = Vec::new();
    let mut embedded_key = None;
    for item in ureq::tls::parse_pem(&cert_pem) {
        match item {
            Ok(ureq::tls::PemItem::Certificate(certificate)) => certificates.push(certificate),
            Ok(ureq::tls::PemItem::PrivateKey(key)) => {
                if embedded_key.is_none() {
                    embedded_key = Some(key);
                }
            }
            Ok(_) => {}
            Err(error) => {
                return Err(LingoPackError::InvalidInput(format!(
                    "cannot parse TLS client certificate {}: {error}",
                    cert_path.display()
                )));
            }
        }
    }
    if certificates.is_empty() {
        return Err(LingoPackError::InvalidInput(format!(
            "TLS client certificate {} contains no certificates",
            cert_path.display()
        )));
    }
    let (key, key_pem_bytes) = match key_path {
        Some(path) => {
            let key_pem = std::fs::read(path).map_err(|error| {
                LingoPackError::InvalidInput(format!(
                    "cannot read TLS client key {}: {error}",
                    path.display()
                ))
            })?;
            let mut parsed_key = None;
            for item in ureq::tls::parse_pem(&key_pem) {
                match item {
                    Ok(ureq::tls::PemItem::PrivateKey(key)) => {
                        parsed_key = Some(key);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        return Err(LingoPackError::InvalidInput(format!(
                            "cannot parse TLS client key {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
            let parsed_key = parsed_key.ok_or_else(|| {
                LingoPackError::InvalidInput(format!(
                    "TLS client key {} contains no private key",
                    path.display()
                ))
            })?;
            (parsed_key, key_pem)
        }
        None => {
            let embedded_key = embedded_key.ok_or_else(|| {
                LingoPackError::InvalidInput(format!(
                    "TLS client certificate {} contains no private key; pass a separate key file or a combined certificate+key PEM",
                    cert_path.display()
                ))
            })?;
            (embedded_key, cert_pem)
        }
    };
    validate_client_identity(&certificates, &key_pem_bytes)?;
    Ok(ClientIdentity { certificates, key })
}

fn validate_client_identity(
    certificates: &[ureq::tls::Certificate<'static>],
    key_pem: &[u8],
) -> Result<()> {
    let chain: Vec<CertificateDer<'static>> = certificates
        .iter()
        .map(|certificate| CertificateDer::from(certificate.der().to_vec()))
        .collect();
    let key_der = rustls_pemfile::private_key(&mut std::io::Cursor::new(key_pem))
        .map_err(|error| {
            LingoPackError::InvalidInput(format!("cannot parse TLS client key PEM: {error}"))
        })?
        .ok_or_else(|| {
            LingoPackError::InvalidInput("TLS client key contains no private key".into())
        })?;
    rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| {
            LingoPackError::InvalidInput(format!("TLS client configuration failed: {error}"))
        })?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(chain, key_der)
        .map_err(|error| {
            LingoPackError::InvalidInput(format!("TLS client certificate or key rejected: {error}"))
        })?;
    Ok(())
}

fn transport_error(method: &str, url: &str, error: ureq::Error) -> LingoPackError {
    LingoPackError::Integration(format!(
        "cannot reach signing service at {url} for {method}: {error}"
    ))
}

fn parse_error_body(body: &str) -> (Option<String>, Option<String>) {
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        let code = value
            .get("code")
            .and_then(Value::as_str)
            .map(str::to_string);
        let message = value
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_string);
        (code, message)
    } else if body.trim().is_empty() {
        (None, None)
    } else {
        (None, Some(body.trim().chars().take(300).collect()))
    }
}

/// Validate and normalize a signing service base URL.
pub fn normalize_service_url(service_url: &str) -> Result<String> {
    let trimmed = service_url.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(LingoPackError::InvalidInput(format!(
            "signing service URL '{trimmed}' must start with http:// or https://"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(LingoPackError::InvalidInput(
            "signing service URL must not contain whitespace".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn with_tenant(path: &str, tenant: Option<&str>) -> String {
    match tenant.map(str::trim).filter(|value| !value.is_empty()) {
        Some(tenant) => format!("{path}?tenant={}", encode_query_value(tenant)),
        None => path.to_string(),
    }
}

fn encode_query_value(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}
