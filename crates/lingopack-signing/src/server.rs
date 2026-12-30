//! HTTP signing service: authentication, authorization, rate limiting, and
//! the /v1 REST API.
//!
//! The server is a small blocking HTTP/1.1 implementation (one std thread per
//! connection, bounded request size and read timeout) so it has no dependency
//! on a heavyweight async web framework. It must be bound to loopback by
//! default. Built-in TLS (rustls) can be enabled with a PEM certificate and
//! key; a non-loopback bind requires built-in TLS or an explicit opt-in to a
//! TLS-terminating reverse proxy. See the crate README for the deployment
//! contract.

macro_rules! log_stderr {
    ($($arg:tt)*) => {{
        {{
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), $($arg)*);
        }}
    }};
}

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use lingopack_core::{LingoPackError, Result};
use rustls::ServerConfig;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::attestation::{
    attestation_signing_payload, sha256_hex, validate_sign_request, BuildAttestation,
    SignArtifactRequest, SignArtifactResponse, SignedAttestation, SignedFileDigest,
    VerifyAttestationRequest, ATTESTATION_MEDIA_TYPE, ATTESTATION_SCHEMA_VERSION, REMOTE_SIGNER_ID,
    SIGNING_ALGORITHM,
};
use crate::keys::{KeyError, KeyProvider, KeyStatus, RotateOptions};
use crate::token::{Action, TokenClaims, TokenError, TokenVerifier};
use crate::{SERVICE_NAME, SERVICE_VERSION};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const READ_TIMEOUT_SECS: u64 = 15;
const WRITE_TIMEOUT_SECS: u64 = 15;
const MAX_RATE_LIMIT_KEYS: usize = 8192;

/// Tunables for the signing service.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Default tenant used when a request omits a tenant and the token allows it.
    pub default_tenant: Option<String>,
    pub max_token_ttl_secs: u64,
    pub clock_skew_secs: u64,
    /// Maximum requests per subject (or unauthenticated peer) per window.
    pub rate_limit_requests: u32,
    pub rate_limit_window_secs: u64,
    pub max_body_bytes: usize,
    pub access_log: bool,
    /// Optional JSONL audit file for sign/rotate/revoke/retire decisions.
    pub audit_file: Option<PathBuf>,
    /// When true, a failed audit write trips the service and mutating
    /// signing/administration requests start failing closed with 503.
    pub audit_fail_closed: bool,
    /// Built-in TLS configuration. When set, every accepted connection is
    /// served as HTTPS; when unset, connections are plain HTTP. In dual
    /// listener mode ([`SigningService::serve_dual`]) this configuration
    /// applies only to the HTTPS listener.
    pub tls: Option<Arc<ServerConfig>>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            default_tenant: None,
            max_token_ttl_secs: 3600,
            clock_skew_secs: 60,
            rate_limit_requests: 120,
            rate_limit_window_secs: 60,
            max_body_bytes: 8 * 1024 * 1024,
            access_log: true,
            audit_file: None,
            audit_fail_closed: false,
            tls: None,
        }
    }
}

#[derive(Clone, Debug)]
struct RateWindow {
    window_start: u64,
    count: u32,
}

struct RateLimiter {
    limit: u32,
    window_secs: u64,
    state: Mutex<HashMap<String, RateWindow>>,
}

impl RateLimiter {
    fn new(limit: u32, window_secs: u64) -> Self {
        Self {
            limit,
            window_secs,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Check and consume one request. Returns Err(retry_after_secs) when the
    /// caller is over the limit; a limit of 0 disables rate limiting.
    fn check_at(&self, key: &str, now_unix: u64) -> std::result::Result<(), u64> {
        if self.limit == 0 || self.window_secs == 0 {
            return Ok(());
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if state.len() > MAX_RATE_LIMIT_KEYS {
            let window = self.window_secs;
            state.retain(|_, entry| now_unix.saturating_sub(entry.window_start) < window);
        }
        let window_start = now_unix - (now_unix % self.window_secs);
        let entry = state.entry(key.to_string()).or_insert(RateWindow {
            window_start,
            count: 0,
        });
        if entry.window_start != window_start {
            entry.window_start = window_start;
            entry.count = 0;
        }
        if entry.count >= self.limit {
            let retry_after = window_start + self.window_secs - now_unix;
            return Err(retry_after.max(1));
        }
        entry.count += 1;
        Ok(())
    }
}

/// A parsed HTTP request handed to the service router.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub peer: String,
}

impl HttpRequest {
    /// Build a request for in-process tests or embedding without a socket.
    pub fn test(method: &str, target: &str, body: Vec<u8>) -> Self {
        let (path, query) = split_target(target);
        Self {
            method: method.to_ascii_uppercase(),
            path,
            query,
            headers: BTreeMap::new(),
            body,
            peer: "127.0.0.1".into(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .insert(name.to_ascii_lowercase(), value.to_string());
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// HTTP response returned by the service router.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, value: Value) -> Self {
        let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            headers: Vec::new(),
            body,
        }
    }

    pub fn json_value(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug)]
struct HttpError {
    status: u16,
    code: &'static str,
    message: String,
    headers: Vec<(String, String)>,
}

impl HttpError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            headers: Vec::new(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }

    fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(401, code, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "forbidden", message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "not_found", message)
    }

    fn into_response(self) -> HttpResponse {
        let mut response = HttpResponse::json(
            self.status,
            json!({"error": self.message, "code": self.code}),
        );
        if self.status == 401 {
            response
                .headers
                .push(("WWW-Authenticate".into(), "Bearer".into()));
        }
        response.headers.extend(self.headers);
        response
    }
}

/// Signing service state and router.
pub struct SigningService {
    provider: Arc<dyn KeyProvider>,
    verifier: TokenVerifier,
    config: ServiceConfig,
    rate_limiter: RateLimiter,
    audit_failed: AtomicBool,
}

impl SigningService {
    /// Build a service from a key provider and the HMAC token secret.
    pub fn new(
        provider: Arc<dyn KeyProvider>,
        token_secret: impl AsRef<[u8]>,
        config: ServiceConfig,
    ) -> Result<Self> {
        let verifier = TokenVerifier::new(
            token_secret.as_ref().to_vec(),
            config.max_token_ttl_secs,
            config.clock_skew_secs,
        )?;
        Ok(Self {
            provider,
            verifier,
            rate_limiter: RateLimiter::new(
                config.rate_limit_requests,
                config.rate_limit_window_secs,
            ),
            audit_failed: AtomicBool::new(false),
            config,
        })
    }

    pub fn provider_kind(&self) -> &'static str {
        self.provider.kind()
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Append one JSONL audit record. Returns false when the write failed.
    fn audit_event(&self, record: Value) -> bool {
        let Some(path) = self.config.audit_file.clone() else {
            return true;
        };
        let mut line = serde_json::to_string(&record).unwrap_or_else(|_| "{}".into());
        line.push('\n');
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(mut file) => {
                use std::io::Write;
                if file.write_all(line.as_bytes()).is_err() {
                    return false;
                }
                file.sync_data().is_ok()
            }
            Err(_) => false,
        }
    }

    fn audit_mutation(&self, request: &HttpRequest, claims: &TokenClaims, response: &HttpResponse) {
        let path = request.path.as_str();
        let revoke_or_retire = request.method == "POST"
            && path.starts_with("/v1/keys/")
            && (path.ends_with("/revoke") || path.ends_with("/retire"));
        let mutating = response.status < 300
            && request.method == "POST"
            && (path == "/v1/sign" || path == "/v1/keys/rotate" || revoke_or_retire);
        if !mutating {
            return;
        }
        let record = json!({
            "timestamp": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            "service": SERVICE_NAME,
            "subject": claims.sub,
            "tenant": claims.tenants.first(),
            "method": request.method,
            "path": request.path,
            "status": response.status,
        });
        if !self.audit_event(record) && self.config.audit_fail_closed {
            self.audit_failed.store(true, Ordering::SeqCst);
        }
    }

    /// Route one request. Pure with respect to the network, so tests can call
    /// it directly without a socket.
    pub fn handle(&self, request: &HttpRequest) -> HttpResponse {
        if request.method == "GET" && request.path == "/v1/health" {
            return self.handle_health();
        }
        if self.audit_failed.load(Ordering::SeqCst) && request.method != "GET" {
            return HttpError::new(
                503,
                "audit_unavailable",
                "signing audit log is not writable; mutating requests are failing closed",
            )
            .into_response();
        }
        if request.body.len() > self.config.max_body_bytes {
            return HttpError::new(
                413,
                "payload_too_large",
                "request body exceeds the configured limit",
            )
            .into_response();
        }
        let now = unix_now();
        let claims = match self.authenticate(request) {
            Ok(claims) => claims,
            Err(error) => {
                let key = format!("unauth:{}", request.peer);
                if let Err(retry_after) = self.rate_limiter.check_at(&key, now) {
                    return rate_limited_response(retry_after);
                }
                return error.into_response();
            }
        };
        let key = format!("subject:{}", claims.sub);
        if let Err(retry_after) = self.rate_limiter.check_at(&key, now) {
            return rate_limited_response(retry_after);
        }
        match self.route(request, &claims) {
            Ok(response) => {
                self.audit_mutation(request, &claims, &response);
                response
            }
            Err(error) => error.into_response(),
        }
    }

    fn handle_health(&self) -> HttpResponse {
        HttpResponse::json(
            200,
            json!({
                "status": "ok",
                "service": SERVICE_NAME,
                "version": SERVICE_VERSION,
                "provider": self.provider.kind(),
                "signing_algorithm": SIGNING_ALGORITHM,
            }),
        )
    }

    fn authenticate(&self, request: &HttpRequest) -> std::result::Result<TokenClaims, HttpError> {
        let header = request
            .header("authorization")
            .ok_or_else(|| HttpError::unauthorized("unauthorized", "missing bearer token"))?;
        let mut parts = header.splitn(2, char::is_whitespace);
        let scheme = parts.next().unwrap_or("");
        let token = parts.next().unwrap_or("").trim();
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(HttpError::unauthorized(
                "unauthorized",
                "authorization header must use the Bearer scheme",
            ));
        }
        self.verifier
            .verify_now(token)
            .map_err(|error| match error {
                TokenError::Expired => {
                    HttpError::unauthorized("token_expired", "bearer token is expired")
                }
                TokenError::NotYetValid => {
                    HttpError::unauthorized("token_not_yet_valid", "bearer token is not valid yet")
                }
                TokenError::TtlTooLong => HttpError::unauthorized(
                    "token_ttl_too_long",
                    "bearer token lifetime exceeds the configured maximum",
                ),
                _ => HttpError::unauthorized("invalid_token", error.to_string()),
            })
    }

    fn route(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
    ) -> std::result::Result<HttpResponse, HttpError> {
        let segments: Vec<&str> = request
            .path
            .trim_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        match (request.method.as_str(), segments.as_slice()) {
            ("GET", ["v1", "keys"]) => self.handle_list_keys(request, claims),
            ("GET", ["v1", "keys", "active"]) => self.handle_active_key(request, claims),
            ("GET", ["v1", "keys", key_id]) => self.handle_get_key(request, claims, key_id),
            ("POST", ["v1", "keys", "rotate"]) => self.handle_rotate(request, claims),
            ("POST", ["v1", "keys", key_id, "revoke"]) => {
                self.handle_revoke(request, claims, key_id)
            }
            ("POST", ["v1", "keys", key_id, "retire"]) => {
                self.handle_retire(request, claims, key_id)
            }
            ("POST", ["v1", "sign"]) => self.handle_sign(request, claims),
            ("POST", ["v1", "verify"]) => self.handle_verify(request, claims),
            _ => Err(HttpError::not_found(format!(
                "no signing service route for {} {}",
                request.method, request.path
            ))),
        }
    }

    fn resolve_tenant(
        &self,
        requested: Option<&str>,
        claims: &TokenClaims,
    ) -> std::result::Result<String, HttpError> {
        let requested = requested.map(str::trim).filter(|value| !value.is_empty());
        let tenant = match requested {
            Some(tenant) => tenant.to_string(),
            None => self
                .config
                .default_tenant
                .clone()
                .filter(|tenant| claims.allows_tenant(tenant))
                .or_else(|| {
                    if claims.tenants.len() == 1 {
                        Some(claims.tenants[0].clone())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    HttpError::bad_request(
                        "tenant is required when the bearer token binds multiple tenants",
                    )
                })?,
        };
        if !claims.allows_tenant(&tenant) {
            return Err(HttpError::forbidden(format!(
                "bearer token is not authorized for tenant '{tenant}'"
            )));
        }
        Ok(tenant)
    }

    fn require_action(
        &self,
        claims: &TokenClaims,
        action: Action,
    ) -> std::result::Result<(), HttpError> {
        if claims.has_action(action) {
            Ok(())
        } else {
            Err(HttpError::forbidden(format!(
                "bearer token is not authorized for action '{}'",
                action.as_str()
            )))
        }
    }

    fn handle_list_keys(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::ReadKeys)?;
        let tenant = self.resolve_tenant(query_value(request, "tenant"), claims)?;
        let keys = self
            .provider
            .list_keys(&tenant)
            .map_err(key_error_to_http)?;
        Ok(HttpResponse::json(
            200,
            json!({"tenant": tenant, "keys": keys}),
        ))
    }

    fn handle_active_key(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
    ) -> std::result::Result<HttpResponse, HttpError> {
        if !claims.has_action(Action::Sign) && !claims.has_action(Action::ReadKeys) {
            return Err(HttpError::forbidden(
                "bearer token is not authorized to read the active signing key",
            ));
        }
        let tenant = self.resolve_tenant(query_value(request, "tenant"), claims)?;
        let key = self
            .provider
            .active_key(&tenant)
            .map_err(key_error_to_http)?;
        Ok(HttpResponse::json(
            200,
            json!({"tenant": tenant, "key": key}),
        ))
    }

    fn handle_get_key(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
        key_id: &str,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::ReadKeys)?;
        let tenant = self.resolve_tenant(query_value(request, "tenant"), claims)?;
        let key = self
            .provider
            .get_key(&tenant, key_id)
            .map_err(key_error_to_http)?;
        Ok(HttpResponse::json(
            200,
            json!({"tenant": tenant, "key": key}),
        ))
    }

    fn handle_rotate(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::Rotate)?;
        #[derive(Debug, Default, Deserialize)]
        struct RotateKeyRequest {
            #[serde(default)]
            tenant: Option<String>,
            #[serde(default)]
            ttl_days: Option<u32>,
            #[serde(default)]
            not_before: Option<String>,
            #[serde(default)]
            expires_at: Option<String>,
            #[serde(default)]
            retire_previous: Option<bool>,
        }
        let body: RotateKeyRequest = parse_optional_json(&request.body)?;
        let tenant = self.resolve_tenant(
            body.tenant
                .as_deref()
                .or_else(|| query_value(request, "tenant")),
            claims,
        )?;
        let mut options = RotateOptions::new(tenant);
        if let Some(ttl_days) = body.ttl_days {
            options.ttl_days = ttl_days;
        }
        if let Some(not_before) = body.not_before.as_deref() {
            options.not_before = Some(parse_request_time(not_before, "not_before")?);
        }
        if let Some(expires_at) = body.expires_at.as_deref() {
            options.expires_at = Some(parse_request_time(expires_at, "expires_at")?);
        }
        if let Some(retire_previous) = body.retire_previous {
            options.retire_previous = retire_previous;
        }
        let key = self.provider.rotate(&options).map_err(key_error_to_http)?;
        Ok(HttpResponse::json(200, json!({"key": key})))
    }

    fn handle_revoke(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
        key_id: &str,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::Revoke)?;
        #[derive(Debug, Default, Deserialize)]
        struct RevokeKeyRequest {
            #[serde(default)]
            tenant: Option<String>,
            #[serde(default)]
            reason: Option<String>,
        }
        let body: RevokeKeyRequest = parse_optional_json(&request.body)?;
        let tenant = self.resolve_tenant(
            body.tenant
                .as_deref()
                .or_else(|| query_value(request, "tenant")),
            claims,
        )?;
        let reason = body
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(reason) = reason {
            if reason.chars().count() > 500 {
                return Err(HttpError::bad_request("revocation reason is too long"));
            }
        }
        let key = self
            .provider
            .revoke(&tenant, key_id, reason)
            .map_err(key_error_to_http)?;
        Ok(HttpResponse::json(200, json!({"key": key})))
    }

    fn handle_retire(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
        key_id: &str,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::Rotate)?;
        #[derive(Debug, Default, Deserialize)]
        struct RetireKeyRequest {
            #[serde(default)]
            tenant: Option<String>,
        }
        let body: RetireKeyRequest = parse_optional_json(&request.body)?;
        let tenant = self.resolve_tenant(
            body.tenant
                .as_deref()
                .or_else(|| query_value(request, "tenant")),
            claims,
        )?;
        let key = self
            .provider
            .retire(&tenant, key_id)
            .map_err(key_error_to_http)?;
        Ok(HttpResponse::json(200, json!({"key": key})))
    }

    fn handle_sign(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::Sign)?;
        let sign_request: SignArtifactRequest = parse_required_json(&request.body)?;
        let tenant = self.resolve_tenant(
            sign_request
                .tenant
                .as_deref()
                .or_else(|| query_value(request, "tenant")),
            claims,
        )?;
        if let Some(asserted) = &sign_request.builder_identity {
            if asserted != &claims.sub {
                return Err(HttpError::forbidden(
                    "builder_identity must match the authenticated token subject",
                ));
            }
        }
        let (normalized, files) = validate_sign_request(&sign_request)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;
        let key = self
            .provider
            .active_key(&tenant)
            .map_err(key_error_to_http)?;
        let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let statement = BuildAttestation::from_claims(
            normalized,
            tenant.clone(),
            claims.sub.clone(),
            timestamp,
        );
        let mut attestation = SignedAttestation {
            media_type: ATTESTATION_MEDIA_TYPE.into(),
            schema_version: ATTESTATION_SCHEMA_VERSION,
            statement,
            algorithm: SIGNING_ALGORITHM.into(),
            key_id: key.key_id.clone(),
            public_key: key.public_key.clone(),
            signature: String::new(),
            key_not_before: key.not_before.clone(),
            key_expires_at: key.expires_at.clone(),
            key_status: key.status.as_str().into(),
        };
        let signing_payload = attestation_signing_payload(&attestation).map_err(|error| {
            HttpError::new(
                500,
                "internal_error",
                format!("cannot encode attestation: {error}"),
            )
        })?;
        attestation.signature = self
            .provider
            .sign(&tenant, &key.key_id, &signing_payload)
            .map_err(key_error_to_http)?;
        let mut file_signatures = Vec::with_capacity(files.len());
        for (name, bytes) in &files {
            let file_signature = self
                .provider
                .sign(&tenant, &key.key_id, bytes)
                .map_err(key_error_to_http)?;
            file_signatures.push(SignedFileDigest {
                name: name.clone(),
                sha256: sha256_hex(bytes),
                signature: file_signature,
            });
        }
        let response = SignArtifactResponse {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            signer: REMOTE_SIGNER_ID.into(),
            key_id: key.key_id,
            public_key: key.public_key,
            algorithm: SIGNING_ALGORITHM.into(),
            attestation,
            file_signatures,
        };
        let value = serde_json::to_value(response).map_err(|error| {
            HttpError::new(
                500,
                "internal_error",
                format!("cannot encode sign response: {error}"),
            )
        })?;
        Ok(HttpResponse::json(200, value))
    }

    fn handle_verify(
        &self,
        request: &HttpRequest,
        claims: &TokenClaims,
    ) -> std::result::Result<HttpResponse, HttpError> {
        self.require_action(claims, Action::Verify)?;
        let verify_request: VerifyAttestationRequest = parse_required_json(&request.body)?;
        let envelope = verify_request.attestation;
        let tenant = self.resolve_tenant(
            verify_request
                .tenant
                .as_deref()
                .or(Some(envelope.statement.tenant.as_str())),
            claims,
        )?;
        let mut errors: Vec<String> = Vec::new();
        if envelope.statement.tenant != tenant {
            errors.push("attestation tenant does not match the requested tenant".into());
        }
        if let Err(error) = envelope.verify_signature() {
            errors.push(error.to_string());
        }
        let key = match self.provider.get_key(&tenant, &envelope.key_id) {
            Ok(key) => Some(key),
            Err(KeyError::NotFound { .. }) => {
                errors.push(format!(
                    "signing key '{}' is not known to the keyring",
                    envelope.key_id
                ));
                None
            }
            Err(error) => return Err(key_error_to_http(error)),
        };
        if let Some(key) = &key {
            if key.public_key != envelope.public_key {
                errors.push("attestation public key does not match the keyring record".into());
            }
            match key.status {
                KeyStatus::Revoked => {
                    errors.push(format!("signing key '{}' is revoked", key.key_id))
                }
                KeyStatus::Retired => {
                    let signed_at = parse_rfc3339_utc(&envelope.statement.timestamp);
                    let retired_at = key
                        .retired_at
                        .as_deref()
                        .map(parse_rfc3339_utc)
                        .transpose()
                        .ok()
                        .flatten();
                    if let (Ok(signed_at), Some(retired_at)) = (signed_at, retired_at) {
                        if signed_at > retired_at {
                            errors.push(format!(
                                "signing key '{}' was retired before this attestation was signed",
                                key.key_id
                            ));
                        }
                    }
                }
                KeyStatus::Active => {
                    let now = Utc::now();
                    let not_before = parse_rfc3339_utc(&key.not_before);
                    let expires_at = parse_rfc3339_utc(&key.expires_at);
                    match (not_before, expires_at) {
                        (Ok(not_before), Ok(expires_at)) => {
                            if now >= expires_at {
                                errors.push(format!("signing key '{}' has expired", key.key_id));
                            }
                            if let Ok(signed_at) = parse_rfc3339_utc(&envelope.statement.timestamp)
                            {
                                if signed_at < not_before || signed_at >= expires_at {
                                    errors.push(
                                        "attestation timestamp is outside the key validity window"
                                            .into(),
                                    );
                                }
                            }
                        }
                        _ => errors.push("keyring record has invalid validity timestamps".into()),
                    }
                }
            }
        }
        let valid = errors.is_empty();
        Ok(HttpResponse::json(
            200,
            json!({
                "valid": valid,
                "errors": errors,
                "key_id": envelope.key_id,
                "tenant": tenant,
                "builder_identity": envelope.statement.builder_identity,
                "timestamp": envelope.statement.timestamp,
            }),
        ))
    }

    /// Accept connections on a blocking std listener until the process exits.
    /// One thread per connection; each connection handles a single request.
    /// When ServiceConfig.tls is configured, accepted TCP streams are wrapped
    /// in a rustls StreamOwned and served as HTTPS; otherwise they are served
    /// as plain HTTP.
    pub fn serve(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let tls = self.config.tls.clone();
        self.serve_listener(listener, tls)
    }

    /// Serve plain HTTP on `http_listener` and HTTPS on `https_listener`
    /// simultaneously. The TLS configuration is taken from
    /// [`ServiceConfig::tls`] and applies only to `https_listener`; the
    /// primary listener stays plain HTTP, so a loopback HTTP front door can
    /// coexist with an mTLS-protected HTTPS listener.
    pub fn serve_dual(
        self: Arc<Self>,
        http_listener: TcpListener,
        https_listener: TcpListener,
    ) -> Result<()> {
        let tls = self.config.tls.clone().ok_or_else(|| {
            LingoPackError::InvalidInput(
                "dual HTTP/HTTPS listeners require built-in TLS configuration".into(),
            )
        })?;
        let https_service = Arc::clone(&self);
        std::thread::Builder::new()
            .name("lingopack-signing-https".into())
            .spawn(move || {
                if let Err(error) = https_service.serve_listener(https_listener, Some(tls)) {
                    log_stderr!("{SERVICE_NAME}: HTTPS listener stopped: {error}");
                }
            })
            .map_err(|error| {
                LingoPackError::Io(std::io::Error::new(
                    error.kind(),
                    format!("cannot start HTTPS listener thread: {error}"),
                ))
            })?;
        self.serve_listener(http_listener, None)
    }

    fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Option<Arc<ServerConfig>>,
    ) -> Result<()> {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let service = Arc::clone(&self);
                    let tls = tls.clone();
                    std::thread::spawn(move || {
                        let result = match tls.as_ref() {
                            Some(tls) => handle_tls_connection(stream, tls, &service),
                            None => handle_connection(stream, &service),
                        };
                        if let Err(error) = result {
                            if service.config.access_log {
                                log_stderr!("{SERVICE_NAME}: connection error: {error}");
                            }
                        }
                    });
                }
                Err(error) => {
                    if self.config.access_log {
                        log_stderr!("{SERVICE_NAME}: accept error: {error}");
                    }
                }
            }
        }
        Ok(())
    }
}

fn rate_limited_response(retry_after: u64) -> HttpResponse {
    let mut response = HttpResponse::json(
        429,
        json!({
            "error": "request rate limit exceeded",
            "code": "rate_limited",
            "retry_after_secs": retry_after,
        }),
    );
    response
        .headers
        .push(("Retry-After".into(), retry_after.to_string()));
    response
}

fn key_error_to_http(error: KeyError) -> HttpError {
    match error {
        KeyError::NotFound { .. } => HttpError::not_found(error.to_string()),
        KeyError::NoActiveKey { .. } => HttpError::new(503, "no_active_key", error.to_string()),
        KeyError::Expired { .. } => HttpError::new(503, "key_expired", error.to_string()),
        KeyError::NotYetValid { .. } => HttpError::new(503, "key_not_yet_valid", error.to_string()),
        KeyError::NotUsable { .. } => HttpError::new(409, "key_not_usable", error.to_string()),
        KeyError::Invalid(message) => HttpError::bad_request(message),
        KeyError::External(message) => HttpError::new(502, "kms_error", message),
        KeyError::Corrupt(message) => {
            log_stderr!("{SERVICE_NAME}: keyring corrupt: {message}");
            HttpError::new(500, "internal_error", "signing keyring is not usable")
        }
        KeyError::Io(error) => {
            log_stderr!("{SERVICE_NAME}: keyring I/O error: {error}");
            HttpError::new(500, "internal_error", "signing keyring is not usable")
        }
        KeyError::Json(error) => {
            log_stderr!("{SERVICE_NAME}: keyring JSON error: {error}");
            HttpError::new(500, "internal_error", "signing keyring is not usable")
        }
    }
}

fn parse_required_json<T: for<'de> Deserialize<'de>>(
    body: &[u8],
) -> std::result::Result<T, HttpError> {
    if body.is_empty() {
        return Err(HttpError::bad_request("request body is required"));
    }
    serde_json::from_slice(body).map_err(|error| {
        HttpError::new(
            400,
            "invalid_json",
            format!("invalid JSON request body: {error}"),
        )
    })
}

fn parse_optional_json<T: for<'de> Deserialize<'de> + Default>(
    body: &[u8],
) -> std::result::Result<T, HttpError> {
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    parse_required_json(body)
}

fn parse_request_time(value: &str, field: &str) -> std::result::Result<DateTime<Utc>, HttpError> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|_| HttpError::bad_request(format!("{field} is not a valid RFC 3339 timestamp")))
}

fn parse_rfc3339_utc(value: &str) -> std::result::Result<DateTime<Utc>, ()> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|_| ())
}

fn query_value<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request.query.get(name).map(String::as_str)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn split_target(target: &str) -> (String, BTreeMap<String, String>) {
    let (path, query_text) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let mut query = BTreeMap::new();
    if let Some(query_text) = query_text {
        for pair in query_text.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = match pair.split_once('=') {
                Some((key, value)) => (key, value),
                None => (pair, ""),
            };
            query.insert(percent_decode(key), percent_decode(value));
        }
    }
    (path.to_string(), query)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push((high * 16 + low) as u8);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

/// Serve one plain HTTP connection: apply socket timeouts, capture the peer
/// IP, then run the request/response cycle over the raw stream.
fn handle_connection(
    mut stream: TcpStream,
    service: &SigningService,
) -> std::result::Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(READ_TIMEOUT_SECS)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(WRITE_TIMEOUT_SECS)))
        .ok();
    let peer = stream
        .peer_addr()
        .ok()
        .map(|address| address.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    handle_stream(&mut stream, service, &peer, "http")
}

/// Serve one HTTPS connection: apply socket timeouts, capture the peer IP,
/// wrap the stream in a rustls StreamOwned, complete the handshake, then run
/// the request/response cycle over the TLS stream.
fn handle_tls_connection(
    stream: TcpStream,
    tls: &Arc<ServerConfig>,
    service: &SigningService,
) -> std::result::Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(READ_TIMEOUT_SECS)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(WRITE_TIMEOUT_SECS)))
        .ok();
    let peer = stream
        .peer_addr()
        .ok()
        .map(|address| address.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    let connection = rustls::ServerConnection::new(Arc::clone(tls))
        .map_err(|error| format!("TLS setup failed: {error}"))?;
    let mut tls_stream = rustls::StreamOwned::new(connection, stream);
    // Drive the handshake to completion up front so handshake failures
    // (protocol mismatch, timeouts) surface as connection errors instead of
    // confusing request parse failures.
    while tls_stream.conn.is_handshaking() {
        tls_stream
            .conn
            .complete_io(&mut tls_stream.sock)
            .map_err(|error| format!("TLS handshake failed: {error}"))?;
    }
    handle_stream(&mut tls_stream, service, &peer, "https")
}

/// Run one HTTP/1.1 request/response cycle over a generic stream.
fn handle_stream<S: Read + Write>(
    mut stream: &mut S,
    service: &SigningService,
    peer: &str,
    scheme: &str,
) -> std::result::Result<(), String> {
    let request = match read_request(&mut stream, service, peer) {
        Ok(request) => request,
        Err(error) => {
            let response = error.into_response();
            let _ = write_response(&mut stream, &response);
            return Ok(());
        }
    };
    let response = service.handle(&request);
    if service.config.access_log {
        log_stderr!(
            "{SERVICE_NAME}: {scheme} {} {} -> {}",
            request.method,
            request.path,
            response.status
        );
    }
    write_response(&mut stream, &response).map_err(|error| error.to_string())
}

fn read_request<S: Read>(
    stream: &mut S,
    service: &SigningService,
    peer: &str,
) -> std::result::Result<HttpRequest, HttpError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        if let Some(position) = find_header_end(&buffer) {
            header_end = position;
            break;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(HttpError::new(
                431,
                "headers_too_large",
                "HTTP request headers are too large",
            ));
        }
        let read = stream.read(&mut chunk).map_err(|error| {
            HttpError::bad_request(format!("cannot read HTTP request: {error}"))
        })?;
        if read == 0 {
            return Err(HttpError::bad_request(
                "connection closed before HTTP headers completed",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next().unwrap_or("").to_ascii_uppercase();
    let target = request_parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() || !target.starts_with('/') {
        return Err(HttpError::bad_request("malformed HTTP request line"));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::bad_request("malformed HTTP header"));
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(HttpError::bad_request("malformed HTTP header name"));
        }
        headers.insert(name, value.trim().to_string());
    }
    if headers.contains_key("transfer-encoding") {
        return Err(HttpError::bad_request(
            "chunked/transfer-encoded request bodies are not supported",
        ));
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .trim()
            .parse::<usize>()
            .map_err(|_| HttpError::bad_request("invalid Content-Length header"))?,
        None => 0,
    };
    if content_length > service.config.max_body_bytes {
        return Err(HttpError::new(
            413,
            "payload_too_large",
            "request body exceeds the configured limit",
        ));
    }
    while buffer.len() < header_end + content_length {
        let read = stream.read(&mut chunk).map_err(|error| {
            HttpError::bad_request(format!("cannot read HTTP request body: {error}"))
        })?;
        if read == 0 {
            return Err(HttpError::bad_request("HTTP request body is incomplete"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer[header_end..header_end + content_length].to_vec();
    let (path, query) = split_target(&target);
    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        peer: peer.to_string(),
    })
}

fn write_response<S: Write>(stream: &mut S, response: &HttpResponse) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason_phrase(response.status)
    );
    for (name, value) in &response.headers {
        let safe_name = name.replace(['\r', '\n'], "");
        let safe_value = value.replace(['\r', '\n'], "");
        head.push_str(&format!("{safe_name}: {safe_value}\r\n"));
    }
    head.push_str("Content-Type: application/json; charset=utf-8\r\n");
    head.push_str("Cache-Control: no-store\r\n");
    head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    }
}

/// Parse a listen address, refusing non-loopback binds unless built-in TLS is
/// enabled or the bind is explicitly allowed. Operators exposing the service
/// remotely must serve TLS directly (built-in TLS) or terminate TLS at a
/// reverse proxy and set allow_non_loopback.
pub fn bind_listener(
    bind: &str,
    allow_non_loopback: bool,
    tls_enabled: bool,
) -> Result<TcpListener> {
    let address: std::net::SocketAddr = bind.parse().map_err(|_| {
        LingoPackError::InvalidInput(format!(
            "invalid signing service bind address '{bind}' (expected host:port)"
        ))
    })?;
    if !address.ip().is_loopback() && !allow_non_loopback && !tls_enabled {
        return Err(LingoPackError::InvalidInput(format!(
            "refusing to bind non-loopback address {address} without built-in TLS or --allow-non-loopback; pass --tls-cert/--tls-key or terminate TLS at a reverse proxy and opt in explicitly"
        )));
    }
    TcpListener::bind(address).map_err(|error| {
        LingoPackError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot bind signing service to {address}: {error}"),
        ))
    })
}

/// Extract the peer IP from a request for logging/tests (helper).
pub fn request_peer_ip(request: &HttpRequest) -> Option<IpAddr> {
    request.peer.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{bind_listener, RateLimiter};

    #[test]
    fn rate_limiter_counts_per_key_in_fixed_windows() {
        let limiter = RateLimiter::new(2, 60);
        assert!(limiter.check_at("subject:a", 1000).is_ok());
        assert!(limiter.check_at("subject:a", 1005).is_ok());
        assert_eq!(limiter.check_at("subject:a", 1010), Err(10));
        assert!(limiter.check_at("subject:b", 1010).is_ok());
        // The next fixed window starts at 1020 for this clock.
        assert!(limiter.check_at("subject:a", 1020).is_ok());
        assert!(limiter.check_at("subject:a", 1021).is_ok());
        assert!(limiter.check_at("subject:a", 1022).is_err());
    }

    #[test]
    fn zero_rate_limit_disables_limiting() {
        let limiter = RateLimiter::new(0, 60);
        for _ in 0..100 {
            assert!(limiter.check_at("subject:a", 1000).is_ok());
        }
    }

    #[test]
    fn non_loopback_bind_requires_tls_or_opt_in() {
        let error = bind_listener("0.0.0.0:0", false, false).unwrap_err();
        assert!(error.to_string().contains("non-loopback"), "{error}");
        assert!(bind_listener("0.0.0.0:0", true, false).is_ok());
        assert!(bind_listener("0.0.0.0:0", false, true).is_ok());
        assert!(bind_listener("127.0.0.1:0", false, false).is_ok());
    }
}
