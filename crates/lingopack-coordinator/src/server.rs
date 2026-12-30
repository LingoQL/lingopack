//! JSON/HTTP(S) coordinator server and request authentication middleware.
//!
//! Every route except `GET /healthz` requires a valid bearer token when the
//! server was not started with `--insecure-dev`. Authorization is tenant
//! scoped: client tokens may only act on their own tenant, worker tokens on
//! their bound worker id and allowed tenants, and admin tokens on anything.
//! Errors map to 400/401/403/404/409/413/429/500 JSON responses.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_token, verify_token_ed25519, TokenClaims, TokenRole};
use crate::quota::RateLimitConfig;
use crate::{
    now_ms, Coordinator, CoordinatorError, JobRecord, JobRequest, JobResult, WorkerCapabilities,
    DEFAULT_TENANT,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum accepted request body size.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Bearer-token verifier: either the shared HMAC secret or a pinned Ed25519
/// public key. The Ed25519 mode separates the issuer (who holds the private
/// key and mints tokens) from the verifier (who only holds the public key).
#[derive(Clone)]
pub struct AuthConfig {
    verifier: TokenVerifier,
}

#[derive(Clone)]
enum TokenVerifier {
    Hmac(Vec<u8>),
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl AuthConfig {
    pub fn new(secret: impl AsRef<[u8]>) -> Self {
        Self {
            verifier: TokenVerifier::Hmac(secret.as_ref().to_vec()),
        }
    }

    pub fn from_ed25519_public_hex(hex_key: &str) -> Result<Self, String> {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|_| "Ed25519 auth public key is not hex".to_string())?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
            "Ed25519 auth public key must be 32 bytes (64 hex characters)".to_string()
        })?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| "Ed25519 auth public key is invalid".to_string())?;
        Ok(Self {
            verifier: TokenVerifier::Ed25519(key),
        })
    }

    pub fn is_ed25519(&self) -> bool {
        matches!(self.verifier, TokenVerifier::Ed25519(_))
    }

    pub fn verify(&self, token: &str, now_unix_secs: u64) -> crate::Result<TokenClaims> {
        match &self.verifier {
            TokenVerifier::Hmac(secret) => verify_token(secret, token, now_unix_secs),
            TokenVerifier::Ed25519(public_key) => {
                verify_token_ed25519(public_key, token, now_unix_secs)
            }
        }
    }
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(if self.is_ed25519() {
            "AuthConfig { verifier: <ed25519 public key> }"
        } else {
            "AuthConfig { verifier: <hmac secret redacted> }"
        })
    }
}

/// Authentication policy for the server.
#[derive(Clone, Debug)]
pub enum AuthMode {
    /// Explicit local-development mode: no bearer token is required.
    InsecureDev,
    /// Every request except `GET /healthz` must present a valid bearer token.
    Required(Arc<AuthConfig>),
}

/// Runtime options for [`serve`].
#[derive(Clone)]
pub struct ServerOptions {
    pub auth: AuthMode,
    pub rate_limit: RateLimitConfig,
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

impl ServerOptions {
    /// Explicitly insecure local development options (no authentication, no TLS).
    pub fn insecure_dev() -> Self {
        Self {
            auth: AuthMode::InsecureDev,
            rate_limit: RateLimitConfig::default(),
            tls: None,
        }
    }

    /// Options that require bearer tokens signed with `secret`.
    pub fn with_auth(secret: impl AsRef<[u8]>) -> Self {
        Self {
            auth: AuthMode::Required(Arc::new(AuthConfig::new(secret))),
            rate_limit: RateLimitConfig::default(),
            tls: None,
        }
    }

    pub fn with_rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit = config;
        self
    }

    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self
    }
}

struct ServerState {
    coordinator: Arc<Coordinator>,
    options: ServerOptions,
}

struct HttpResponse {
    status: u16,
    payload: Value,
    headers: Vec<(String, String)>,
}

impl HttpResponse {
    fn ok(payload: Value) -> Self {
        Self {
            status: 200,
            payload,
            headers: Vec::new(),
        }
    }

    fn from_error(error: &CoordinatorError) -> Self {
        if let CoordinatorError::Internal(detail) = error {
            eprintln!("coordinator internal error: {detail}");
        }
        let message = match error {
            CoordinatorError::Internal(_) => "internal coordinator error".to_string(),
            other => other.to_string(),
        };
        let mut response = Self {
            status: error.status(),
            payload: json!({"error": message, "code": error.code()}),
            headers: Vec::new(),
        };
        if let CoordinatorError::RateLimited {
            retry_after_seconds,
        } = error
        {
            response
                .headers
                .push(("Retry-After".to_string(), retry_after_seconds.to_string()));
        }
        response
    }
}

/// Serve the coordinator HTTP(S) API until the listener is closed.
pub fn serve(
    listener: TcpListener,
    coordinator: Arc<Coordinator>,
    options: ServerOptions,
) -> crate::Result<()> {
    let state = Arc::new(ServerState {
        coordinator,
        options,
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            handle_connection(stream, state);
        });
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);
    let result = if let Some(tls) = state.options.tls.clone() {
        match rustls::ServerConnection::new(tls) {
            Ok(connection) => {
                let mut tls_stream = rustls::StreamOwned::new(connection, stream);
                handle_http(&mut tls_stream, &state)
            }
            Err(error) => {
                eprintln!("coordinator: TLS connection setup failed: {error}");
                return;
            }
        }
    } else {
        handle_http(&mut stream, &state)
    };
    if let Err(error) = result {
        if !matches!(
            error.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::InvalidData
        ) {
            eprintln!("coordinator: HTTP connection error: {error}");
        }
    }
}

fn handle_http<S: Read + Write>(stream: &mut S, state: &ServerState) -> std::io::Result<()> {
    let mut buffer: Vec<u8> = Vec::with_capacity(8192);
    let mut temp = [0u8; 8192];
    let header_end;
    loop {
        let read = stream.read(&mut temp)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&temp[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = position + 4;
            break;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            let response = HttpResponse::from_error(&CoordinatorError::InvalidInput(
                "HTTP header too large".into(),
            ));
            return write_response(stream, &response);
        }
    }

    let header_text = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || !target.starts_with('/') {
        let response = HttpResponse::from_error(&CoordinatorError::InvalidInput(
            "malformed HTTP request line".into(),
        ));
        return write_response(stream, &response);
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            let response = HttpResponse::from_error(&CoordinatorError::InvalidInput(
                "malformed HTTP header".into(),
            ));
            return write_response(stream, &response);
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "content-length" {
            match value.parse::<usize>() {
                Ok(length) => content_length = Some(length),
                Err(_) => {
                    let response = HttpResponse::from_error(&CoordinatorError::InvalidInput(
                        "invalid Content-Length header".into(),
                    ));
                    return write_response(stream, &response);
                }
            }
        }
        headers.insert(name, value);
    }
    if headers.contains_key("transfer-encoding") {
        let response = HttpResponse::from_error(&CoordinatorError::InvalidInput(
            "chunked request bodies are not supported".into(),
        ));
        return write_response(stream, &response);
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        let response = HttpResponse::from_error(&CoordinatorError::PayloadTooLarge(format!(
            "request body exceeds the {MAX_BODY_BYTES} byte limit"
        )));
        return write_response(stream, &response);
    }
    let total = header_end + content_length;
    while buffer.len() < total {
        let read = stream.read(&mut temp)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&temp[..read]);
    }
    if buffer.len() < total {
        let response = HttpResponse::from_error(&CoordinatorError::InvalidInput(
            "incomplete HTTP request body".into(),
        ));
        return write_response(stream, &response);
    }
    let body = &buffer[header_end..total];
    let response = handle_request(state, &method, &target, &headers, body);
    write_response(stream, &response)
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

fn write_response<W: Write>(stream: &mut W, response: &HttpResponse) -> std::io::Result<()> {
    let body = serde_json::to_vec(&response.payload).unwrap_or_else(|_| {
        b"{\"error\":\"serialization failed\",\"code\":\"internal_error\"}".to_vec()
    });
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        reason_phrase(response.status),
        body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

#[derive(Clone, Debug)]
struct Principal {
    claims: TokenClaims,
}

impl Principal {
    fn worker_id(&self) -> Option<&str> {
        self.claims.worker_id.as_deref()
    }

    fn tenant_id(&self) -> Option<&str> {
        self.claims.tenant_id.as_deref()
    }

    fn can_access_tenant(&self, tenant: &str) -> bool {
        match self.claims.role {
            TokenRole::Admin => true,
            TokenRole::Client => self.claims.tenant_id.as_deref() == Some(tenant),
            TokenRole::Worker => self
                .claims
                .allowed_tenants
                .iter()
                .any(|allowed| allowed == tenant),
        }
    }
}

fn insecure_claims() -> TokenClaims {
    TokenClaims {
        role: TokenRole::Admin,
        sub: "insecure-dev".into(),
        worker_id: None,
        tenant_id: None,
        allowed_tenants: Vec::new(),
        iat: 0,
        exp: u64::MAX,
        jti: "insecure-dev".into(),
        single_use: false,
    }
}

fn bearer_token(headers: &HashMap<String, String>) -> Option<String> {
    let value = headers.get("authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn authenticate(
    state: &ServerState,
    headers: &HashMap<String, String>,
) -> crate::Result<Principal> {
    match &state.options.auth {
        AuthMode::InsecureDev => Ok(Principal {
            claims: insecure_claims(),
        }),
        AuthMode::Required(config) => {
            let token = bearer_token(headers).ok_or_else(|| {
                CoordinatorError::Unauthorized("missing or malformed bearer token".into())
            })?;
            let now_unix_secs = now_ms() / 1000;
            let claims = config.verify(&token, now_unix_secs)?;
            Ok(Principal { claims })
        }
    }
}

fn rate_limit_keys(principal: &Principal) -> Vec<String> {
    let mut keys = vec![format!("token:{}", principal.claims.jti)];
    match principal.claims.role {
        TokenRole::Client => {
            if let Some(tenant) = &principal.claims.tenant_id {
                keys.push(format!("tenant:{tenant}"));
            }
        }
        TokenRole::Worker => {
            if let Some(worker_id) = &principal.claims.worker_id {
                keys.push(format!("worker:{worker_id}"));
            }
        }
        TokenRole::Admin => {}
    }
    keys
}

fn handle_request(
    state: &ServerState,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> HttpResponse {
    let path = target.split('?').next().unwrap_or(target);
    let segments: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if method == "GET" && segments == ["healthz"] {
        return HttpResponse::ok(json!({"status": "ok", "service": "lingopack-coordinator"}));
    }
    let principal = match authenticate(state, headers) {
        Ok(principal) => principal,
        Err(error) => return HttpResponse::from_error(&error),
    };
    if !matches!(&state.options.auth, AuthMode::InsecureDev) {
        let keys = rate_limit_keys(&principal);
        let limit = state.coordinator.rate_limit_check(
            &keys,
            state.options.rate_limit.max_requests,
            state.options.rate_limit.window_seconds,
            now_ms(),
        );
        match limit {
            Ok(Some(retry_after_seconds)) => {
                return HttpResponse::from_error(&CoordinatorError::RateLimited {
                    retry_after_seconds,
                });
            }
            Ok(None) => {}
            Err(error) => return HttpResponse::from_error(&error),
        }
    }
    if principal.claims.single_use {
        match state
            .coordinator
            .consume_jti(&principal.claims.jti, principal.claims.exp, now_ms())
        {
            Ok(true) => {}
            Ok(false) => {
                return HttpResponse::from_error(&CoordinatorError::Unauthorized(
                    "single-use bearer token has already been used".into(),
                ));
            }
            Err(error) => return HttpResponse::from_error(&error),
        }
    }
    match route(state, method, &segments, body, &principal) {
        Ok(payload) => HttpResponse::ok(payload),
        Err(error) => HttpResponse::from_error(&error),
    }
}

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> crate::Result<T> {
    serde_json::from_slice(body).map_err(|error| {
        CoordinatorError::InvalidInput(format!("invalid JSON request body: {error}"))
    })
}

fn to_value<T: serde::Serialize>(value: T) -> crate::Result<Value> {
    serde_json::to_value(value).map_err(|error| {
        CoordinatorError::Internal(format!("response serialization failed: {error}"))
    })
}

fn authorize_worker_identity(principal: &Principal, worker_id: &str) -> crate::Result<()> {
    match principal.claims.role {
        TokenRole::Admin => Ok(()),
        TokenRole::Worker => {
            if principal.worker_id() == Some(worker_id) {
                Ok(())
            } else {
                Err(CoordinatorError::Forbidden(
                    "worker token is bound to a different worker_id".into(),
                ))
            }
        }
        TokenRole::Client => Err(CoordinatorError::Forbidden(
            "client tokens may not perform worker operations".into(),
        )),
    }
}

fn authorize_job_access(principal: &Principal, job: &JobRecord) -> crate::Result<()> {
    if principal.can_access_tenant(&job.request.tenant_id) {
        Ok(())
    } else {
        Err(CoordinatorError::Forbidden(
            "token is not authorized for this tenant".into(),
        ))
    }
}

fn authorize_worker_job_tenant(principal: &Principal, job: &JobRecord) -> crate::Result<()> {
    match principal.claims.role {
        TokenRole::Admin => Ok(()),
        TokenRole::Worker => {
            if principal.can_access_tenant(&job.request.tenant_id) {
                Ok(())
            } else {
                Err(CoordinatorError::Forbidden(
                    "worker token is not authorized for this tenant".into(),
                ))
            }
        }
        TokenRole::Client => Err(CoordinatorError::Forbidden(
            "client tokens may not perform worker operations".into(),
        )),
    }
}

fn route(
    state: &ServerState,
    method: &str,
    segments: &[&str],
    body: &[u8],
    principal: &Principal,
) -> crate::Result<Value> {
    match (method, segments) {
        ("GET", ["workers"]) => {
            let workers = state.coordinator.list_workers()?;
            let visible: Vec<_> = match principal.claims.role {
                TokenRole::Admin => workers,
                TokenRole::Worker => workers
                    .into_iter()
                    .filter(|worker| {
                        worker
                            .allowed_tenants
                            .iter()
                            .any(|tenant| principal.can_access_tenant(tenant))
                    })
                    .collect(),
                TokenRole::Client => {
                    return Err(CoordinatorError::Forbidden(
                        "client tokens may not list workers".into(),
                    ));
                }
            };
            to_value(visible)
        }
        ("POST", ["workers", "register"]) => {
            #[derive(Deserialize)]
            struct RegisterRequest {
                worker_id: String,
                capabilities: WorkerCapabilities,
                #[serde(default)]
                tenants: Vec<String>,
            }
            let request: RegisterRequest = parse_json(body)?;
            let allowed_tenants = match principal.claims.role {
                TokenRole::Worker => {
                    if principal.worker_id() != Some(request.worker_id.as_str()) {
                        return Err(CoordinatorError::Forbidden(
                            "worker token is bound to a different worker_id".into(),
                        ));
                    }
                    principal.claims.allowed_tenants.clone()
                }
                TokenRole::Admin => {
                    if request.tenants.is_empty() {
                        vec![DEFAULT_TENANT.to_string()]
                    } else {
                        request.tenants.clone()
                    }
                }
                TokenRole::Client => {
                    return Err(CoordinatorError::Forbidden(
                        "client tokens may not register workers".into(),
                    ));
                }
            };
            let record = state.coordinator.register_worker_with_tenants(
                &request.worker_id,
                request.capabilities,
                allowed_tenants,
                None,
            )?;
            to_value(record)
        }
        ("POST", ["workers", worker_id, "heartbeat"]) => {
            authorize_worker_identity(principal, worker_id)?;
            to_value(state.coordinator.heartbeat(worker_id, None)?)
        }
        ("POST", ["workers", worker_id, "lease"]) => {
            authorize_worker_identity(principal, worker_id)?;
            #[derive(Deserialize)]
            struct LeaseRequest {
                #[serde(default = "default_lease_ms")]
                lease_ms: u64,
            }
            fn default_lease_ms() -> u64 {
                30_000
            }
            let request: LeaseRequest = if body.is_empty() {
                LeaseRequest { lease_ms: 30_000 }
            } else {
                parse_json(body)?
            };
            let lease = if principal.claims.role == TokenRole::Worker {
                state.coordinator.lease_next_for_tenants(
                    worker_id,
                    request.lease_ms,
                    &principal.claims.allowed_tenants,
                    None,
                )?
            } else {
                state
                    .coordinator
                    .lease_next(worker_id, request.lease_ms, None)?
            };
            Ok(json!({ "lease": lease }))
        }
        ("POST", ["jobs"]) => {
            let mut request: JobRequest = parse_json(body)?;
            match principal.claims.role {
                TokenRole::Client => {
                    let tenant = principal.tenant_id().unwrap_or(DEFAULT_TENANT);
                    if request.tenant_id.trim().is_empty() || request.tenant_id == DEFAULT_TENANT {
                        request.tenant_id = tenant.to_string();
                    } else if request.tenant_id != tenant {
                        return Err(CoordinatorError::Forbidden(
                            "client token may only submit jobs for its tenant".into(),
                        ));
                    }
                }
                TokenRole::Admin => {
                    if request.tenant_id.trim().is_empty() {
                        request.tenant_id = DEFAULT_TENANT.to_string();
                    }
                }
                TokenRole::Worker => {
                    return Err(CoordinatorError::Forbidden(
                        "worker tokens may not submit jobs".into(),
                    ));
                }
            }
            to_value(state.coordinator.submit_job(request, None)?)
        }
        ("GET", ["jobs", execution_id]) => {
            state.coordinator.expire_leases(None)?;
            let job = state
                .coordinator
                .get_job(execution_id)?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            authorize_job_access(principal, &job)?;
            to_value(job)
        }
        ("POST", ["jobs", execution_id, "cancel"]) => {
            state.coordinator.expire_leases(None)?;
            let job = state
                .coordinator
                .get_job(execution_id)?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            authorize_job_access(principal, &job)?;
            if principal.claims.role == TokenRole::Worker {
                return Err(CoordinatorError::Forbidden(
                    "worker tokens may not cancel jobs".into(),
                ));
            }
            to_value(state.coordinator.cancel_job(execution_id, None)?)
        }
        ("POST", ["jobs", execution_id, "renew"]) => {
            #[derive(Deserialize)]
            struct RenewRequest {
                worker_id: String,
                attempt: u32,
                lease_generation: u64,
                lease_ms: u64,
            }
            let request: RenewRequest = parse_json(body)?;
            authorize_worker_identity(principal, &request.worker_id)?;
            state.coordinator.expire_leases(None)?;
            let job = state
                .coordinator
                .get_job(execution_id)?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            authorize_worker_job_tenant(principal, &job)?;
            let expires = state.coordinator.renew_lease(
                &request.worker_id,
                execution_id,
                request.attempt,
                request.lease_generation,
                request.lease_ms,
                None,
            )?;
            Ok(json!({ "lease_expires_at_ms": expires }))
        }
        ("POST", ["jobs", execution_id, "complete"]) => {
            #[derive(Deserialize)]
            struct CompleteRequest {
                worker_id: String,
                attempt: u32,
                lease_generation: u64,
                result: JobResult,
            }
            let request: CompleteRequest = parse_json(body)?;
            authorize_worker_identity(principal, &request.worker_id)?;
            state.coordinator.expire_leases(None)?;
            let job = state
                .coordinator
                .get_job(execution_id)?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            authorize_worker_job_tenant(principal, &job)?;
            to_value(state.coordinator.complete_job(
                &request.worker_id,
                execution_id,
                request.attempt,
                request.lease_generation,
                request.result,
                None,
            )?)
        }
        ("POST", ["jobs", execution_id, "fail"]) => {
            #[derive(Deserialize)]
            struct FailRequest {
                worker_id: String,
                attempt: u32,
                lease_generation: u64,
                retryable: bool,
                error: String,
            }
            let request: FailRequest = parse_json(body)?;
            authorize_worker_identity(principal, &request.worker_id)?;
            state.coordinator.expire_leases(None)?;
            let job = state
                .coordinator
                .get_job(execution_id)?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            authorize_worker_job_tenant(principal, &job)?;
            to_value(state.coordinator.fail_job(
                &request.worker_id,
                execution_id,
                request.attempt,
                request.lease_generation,
                request.retryable,
                &request.error,
                None,
            )?)
        }
        _ => Err(CoordinatorError::NotFound(format!(
            "unknown route {method} {}",
            segments.join("/")
        ))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{admin_claims, client_claims, sign_token, worker_claims};
    use crate::client::{self, ClientError};
    use crate::quota::{QuotaConfig, RateLimitConfig, TenantQuota};
    use crate::{Coordinator, WorkerCapabilities};

    const SECRET: &[u8] = b"coordinator-http-test-secret-0123456789";

    fn start(coordinator: Arc<Coordinator>, options: ServerOptions) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _ = serve(listener, coordinator, options);
        });
        format!("http://{address}")
    }

    fn auth_options() -> ServerOptions {
        ServerOptions::with_auth(SECRET).with_rate_limit(RateLimitConfig {
            max_requests: 0,
            window_seconds: 0,
        })
    }

    fn caps() -> WorkerCapabilities {
        WorkerCapabilities {
            architecture: "arm64".into(),
            cpu_millis: 8000,
            memory_mib: 8192,
            disk_mib: 16384,
            max_concurrency: 4,
            cache_projects: Vec::new(),
        }
    }

    fn client_token(tenant: &str) -> String {
        let now = now_ms() / 1000;
        sign_token(
            SECRET,
            &client_claims(
                "test-client",
                tenant,
                now,
                3600,
                format!("jti-{}", uuid::Uuid::new_v4()),
                false,
            ),
        )
        .unwrap()
    }

    fn worker_token(worker_id: &str, tenants: &[&str]) -> String {
        let now = now_ms() / 1000;
        sign_token(
            SECRET,
            &worker_claims(
                worker_id,
                tenants.iter().map(|tenant| tenant.to_string()).collect(),
                now,
                3600,
                format!("jti-{}", uuid::Uuid::new_v4()),
                false,
            ),
        )
        .unwrap()
    }

    fn admin_token() -> String {
        let now = now_ms() / 1000;
        sign_token(
            SECRET,
            &admin_claims(
                "test-admin",
                now,
                3600,
                format!("jti-{}", uuid::Uuid::new_v4()),
                false,
            ),
        )
        .unwrap()
    }

    fn get(agent: &ureq::Agent, url: &str, token: Option<&str>) -> Result<Value, ClientError> {
        client::get_json(agent, url, token)
    }

    fn post(
        agent: &ureq::Agent,
        url: &str,
        token: Option<&str>,
        body: &Value,
    ) -> Result<Value, ClientError> {
        client::post_json(agent, url, token, body)
    }

    fn job_body(id: &str, tenant: Option<&str>) -> Value {
        let mut body = json!({
            "execution_id": id,
            "idempotency_key": format!("key-{id}"),
            "project_path": "/tmp/project",
            "cpu_millis": 1000,
            "memory_mib": 512,
            "disk_mib": 1024,
            "max_attempts": 2
        });
        if let Some(tenant) = tenant {
            body["tenant_id"] = json!(tenant);
        }
        body
    }

    #[test]
    fn http_rejects_anonymous_requests_and_bad_tokens() {
        let coordinator = Arc::new(Coordinator::new());
        let base = start(coordinator, auth_options());
        let agent = client::build_agent(None).unwrap();

        let health = get(&agent, &format!("{base}/healthz"), None).unwrap();
        assert_eq!(health["status"], "ok");

        let anon_requests = vec![
            (
                "POST",
                "/workers/register",
                json!({"worker_id": "w-anon", "capabilities": caps()}),
            ),
            ("POST", "/workers/w-anon/heartbeat", json!({})),
            ("POST", "/workers/w-anon/lease", json!({"lease_ms": 1000})),
            ("POST", "/jobs", job_body("e-anon", None)),
            ("GET", "/jobs/e-anon", Value::Null),
            ("POST", "/jobs/e-anon/cancel", json!({})),
            (
                "POST",
                "/jobs/e-anon/renew",
                json!({"worker_id": "w-anon", "attempt": 1, "lease_generation": 1, "lease_ms": 1000}),
            ),
            (
                "POST",
                "/jobs/e-anon/complete",
                json!({"worker_id": "w-anon", "attempt": 1, "lease_generation": 1, "result": {"result_digest": "x"}}),
            ),
            (
                "POST",
                "/jobs/e-anon/fail",
                json!({"worker_id": "w-anon", "attempt": 1, "lease_generation": 1, "retryable": false, "error": "x"}),
            ),
        ];
        for (method, path, body) in anon_requests {
            let result = if method == "GET" {
                get(&agent, &format!("{base}{path}"), None)
            } else {
                post(&agent, &format!("{base}{path}"), None, &body)
            };
            let error = result.unwrap_err();
            assert_eq!(
                error.status,
                Some(401),
                "{method} {path} should require auth"
            );
        }

        let now = now_ms() / 1000;
        let expired = sign_token(
            SECRET,
            &client_claims(
                "expired",
                "acme",
                now - 120,
                60,
                "jti-expired".into(),
                false,
            ),
        )
        .unwrap();
        let forged = sign_token(
            b"a-different-secret-value-0123456789",
            &client_claims("forged", "acme", now, 3600, "jti-forged".into(), false),
        )
        .unwrap();
        let valid = client_token("acme");
        let mut tampered = valid.clone().into_bytes();
        let index = tampered.len() - 5;
        tampered[index] = if tampered[index] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        for token in [
            expired.as_str(),
            forged.as_str(),
            tampered.as_str(),
            "not-a-token",
            "",
        ] {
            let error = get(&agent, &format!("{base}/jobs/missing"), Some(token)).unwrap_err();
            assert_eq!(error.status, Some(401), "token should be rejected");
        }
        // The Bearer scheme is required.
        let response = agent
            .get(&format!("{base}/jobs/missing"))
            .header("Authorization", format!("Basic {valid}"))
            .call()
            .unwrap();
        assert_eq!(response.status().as_u16(), 401);
        let error = get(&agent, &format!("{base}/jobs/missing"), Some(&valid)).unwrap_err();
        assert_eq!(error.status, Some(404));
    }

    #[test]
    fn http_cross_tenant_access_and_worker_identity_are_enforced() {
        let coordinator = Arc::new(Coordinator::new());
        let base = start(coordinator, auth_options());
        let agent = client::build_agent(None).unwrap();
        let acme = client_token("acme");
        let beta = client_token("beta");
        let worker_acme = worker_token("w-acme", &["acme"]);
        let worker_beta = worker_token("w-beta", &["beta"]);
        let admin = admin_token();

        let registered = post(
            &agent,
            &format!("{base}/workers/register"),
            Some(&worker_acme),
            &json!({"worker_id": "w-acme", "capabilities": caps()}),
        )
        .unwrap();
        assert_eq!(registered["worker_id"], "w-acme");
        assert_eq!(registered["allowed_tenants"], json!(["acme"]));
        post(
            &agent,
            &format!("{base}/workers/register"),
            Some(&worker_beta),
            &json!({"worker_id": "w-beta", "capabilities": caps()}),
        )
        .unwrap();

        // A worker token is bound to its worker_id.
        for path in [
            "/workers/register",
            "/workers/w-beta/heartbeat",
            "/workers/w-beta/lease",
        ] {
            let body = if path.ends_with("register") {
                json!({"worker_id": "w-beta", "capabilities": caps()})
            } else if path.ends_with("lease") {
                json!({"lease_ms": 1000})
            } else {
                json!({})
            };
            let error =
                post(&agent, &format!("{base}{path}"), Some(&worker_acme), &body).unwrap_err();
            assert_eq!(error.status, Some(403), "{path}");
        }
        assert_eq!(
            post(
                &agent,
                &format!("{base}/workers/register"),
                Some(&acme),
                &json!({"worker_id": "w-x", "capabilities": caps()})
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        assert_eq!(
            post(
                &agent,
                &format!("{base}/workers/w-acme/lease"),
                Some(&acme),
                &json!({"lease_ms": 1000})
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs"),
                Some(&worker_acme),
                &job_body("e-w", None)
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        assert_eq!(
            get(&agent, &format!("{base}/workers"), Some(&acme))
                .unwrap_err()
                .status,
            Some(403)
        );

        // Tenant scoping on submit.
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs"),
                Some(&acme),
                &job_body("e-beta", Some("beta"))
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        let e_acme = job_body("e-acme", None);
        let submitted = post(&agent, &format!("{base}/jobs"), Some(&acme), &e_acme).unwrap();
        assert_eq!(submitted["request"]["tenant_id"], "acme");
        post(&agent, &format!("{base}/jobs"), Some(&acme), &e_acme).unwrap();
        post(
            &agent,
            &format!("{base}/jobs"),
            Some(&acme),
            &job_body("e-acme2", Some("acme")),
        )
        .unwrap();
        post(
            &agent,
            &format!("{base}/jobs"),
            Some(&beta),
            &job_body("e-beta", Some("beta")),
        )
        .unwrap();
        let mut conflicting = e_acme.clone();
        conflicting["arguments"] = json!(["--reproducible"]);
        assert_eq!(
            post(&agent, &format!("{base}/jobs"), Some(&acme), &conflicting)
                .unwrap_err()
                .status,
            Some(409)
        );

        // Cross-tenant reads and cancels are denied; unknown ids are 404.
        assert_eq!(
            get(&agent, &format!("{base}/jobs/e-beta"), Some(&acme))
                .unwrap_err()
                .status,
            Some(403)
        );
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs/e-beta/cancel"),
                Some(&acme),
                &json!({})
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        assert_eq!(
            get(&agent, &format!("{base}/jobs/e-acme"), Some(&beta))
                .unwrap_err()
                .status,
            Some(403)
        );
        assert_eq!(
            get(&agent, &format!("{base}/jobs/does-not-exist"), Some(&acme))
                .unwrap_err()
                .status,
            Some(404)
        );
        assert_eq!(
            get(&agent, &format!("{base}/jobs/e-beta"), Some(&admin)).unwrap()["request"]
                ["tenant_id"],
            "beta"
        );
        assert_eq!(
            get(&agent, &format!("{base}/jobs/does-not-exist"), Some(&admin))
                .unwrap_err()
                .status,
            Some(404)
        );

        // Worker listing is tenant filtered for workers, complete for admins.
        let listed = get(&agent, &format!("{base}/workers"), Some(&worker_acme)).unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["worker_id"], "w-acme");
        let all = get(&agent, &format!("{base}/workers"), Some(&admin)).unwrap();
        assert_eq!(all.as_array().unwrap().len(), 2);

        // Worker only leases jobs in its allowed tenants.
        let grant = post(
            &agent,
            &format!("{base}/workers/w-acme/lease"),
            Some(&worker_acme),
            &json!({"lease_ms": 60000}),
        )
        .unwrap();
        assert_eq!(grant["lease"]["job"]["request"]["tenant_id"], "acme");
        assert_eq!(grant["lease"]["lease_generation"], 1);
        let grant2 = post(
            &agent,
            &format!("{base}/workers/w-acme/lease"),
            Some(&worker_acme),
            &json!({"lease_ms": 60000}),
        )
        .unwrap();
        assert_eq!(grant2["lease"]["job"]["request"]["execution_id"], "e-acme2");
        let grant3 = post(
            &agent,
            &format!("{base}/workers/w-acme/lease"),
            Some(&worker_acme),
            &json!({"lease_ms": 60000}),
        )
        .unwrap();
        assert!(grant3["lease"].is_null());
        let attempt = grant["lease"]["attempt"].as_u64().unwrap();
        let generation = grant["lease"]["lease_generation"].as_u64().unwrap();
        let completion = |generation: u64| {
            json!({
                "worker_id": "w-acme",
                "attempt": attempt,
                "lease_generation": generation,
                "result": {"result_digest": "sha256:http"}
            })
        };

        // Cross-tenant completion is forbidden; stale generation is a conflict.
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs/e-beta/complete"),
                Some(&worker_acme),
                &completion(1)
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs/e-acme/complete"),
                Some(&worker_acme),
                &completion(generation + 1)
            )
            .unwrap_err()
            .status,
            Some(409)
        );
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs/e-acme/complete"),
                Some(&acme),
                &completion(generation)
            )
            .unwrap_err()
            .status,
            Some(403)
        );
        let done = post(
            &agent,
            &format!("{base}/jobs/e-acme/complete"),
            Some(&worker_acme),
            &completion(generation),
        )
        .unwrap();
        assert_eq!(done["status"], "succeeded");
        let again = post(
            &agent,
            &format!("{base}/jobs/e-acme/complete"),
            Some(&worker_acme),
            &completion(generation),
        )
        .unwrap();
        assert_eq!(again["status"], "succeeded");
        assert_eq!(
            post(
                &agent,
                &format!("{base}/jobs/e-acme/complete"),
                Some(&worker_acme),
                &completion(generation + 1)
            )
            .unwrap_err()
            .status,
            Some(409)
        );
        assert_eq!(
            get(&agent, &format!("{base}/jobs/e-acme"), Some(&acme)).unwrap()["status"],
            "succeeded"
        );
        assert_eq!(
            post(
                &agent,
                &format!("{base}/workers/ghost/heartbeat"),
                Some(&admin),
                &json!({})
            )
            .unwrap_err()
            .status,
            Some(404)
        );
    }

    #[test]
    fn http_rate_limit_is_per_token_and_per_tenant() {
        let coordinator = Arc::new(Coordinator::new());
        let options = ServerOptions::with_auth(SECRET).with_rate_limit(RateLimitConfig {
            max_requests: 2,
            window_seconds: 60,
        });
        let base = start(coordinator, options);
        let agent = client::build_agent(None).unwrap();
        let acme_a = client_token("acme");
        let acme_b = client_token("acme");
        let beta = client_token("beta");
        let url = format!("{base}/jobs/missing");
        assert_eq!(
            get(&agent, &url, Some(&acme_a)).unwrap_err().status,
            Some(404)
        );
        assert_eq!(
            get(&agent, &url, Some(&acme_a)).unwrap_err().status,
            Some(404)
        );
        let response = agent
            .get(&url)
            .header("Authorization", format!("Bearer {acme_a}"))
            .call()
            .unwrap();
        assert_eq!(response.status().as_u16(), 429);
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        assert!(retry_after >= 1);
        assert_eq!(
            get(&agent, &url, Some(&acme_b)).unwrap_err().status,
            Some(429)
        );
        assert_eq!(
            get(&agent, &url, Some(&beta)).unwrap_err().status,
            Some(404)
        );
        assert_eq!(
            get(&agent, &format!("{base}/healthz"), None).unwrap()["status"],
            "ok"
        );
    }

    #[test]
    fn http_quota_exceeded_is_429_and_single_use_tokens_reject_replay() {
        let mut config = QuotaConfig::default();
        config.tenants.insert(
            "small".into(),
            TenantQuota {
                max_queue_depth: 1,
                ..TenantQuota::default()
            },
        );
        let coordinator = Arc::new(Coordinator::with_quota_config(config));
        let base = start(coordinator, auth_options());
        let agent = client::build_agent(None).unwrap();
        let small = client_token("small");
        post(
            &agent,
            &format!("{base}/jobs"),
            Some(&small),
            &job_body("e-small-1", Some("small")),
        )
        .unwrap();
        let error = post(
            &agent,
            &format!("{base}/jobs"),
            Some(&small),
            &job_body("e-small-2", Some("small")),
        )
        .unwrap_err();
        assert_eq!(error.status, Some(429));

        let now = now_ms() / 1000;
        let single = sign_token(
            SECRET,
            &client_claims(
                "single",
                "acme",
                now,
                3600,
                format!("single-{}", uuid::Uuid::new_v4()),
                true,
            ),
        )
        .unwrap();
        let body = job_body("e-single", Some("acme"));
        post(&agent, &format!("{base}/jobs"), Some(&single), &body).unwrap();
        let error = post(&agent, &format!("{base}/jobs"), Some(&single), &body).unwrap_err();
        assert_eq!(error.status, Some(401));
        let single_two = sign_token(
            SECRET,
            &client_claims(
                "single",
                "acme",
                now,
                3600,
                format!("single-{}", uuid::Uuid::new_v4()),
                true,
            ),
        )
        .unwrap();
        post(
            &agent,
            &format!("{base}/jobs"),
            Some(&single_two),
            &job_body("e-single-2", Some("acme")),
        )
        .unwrap();
    }
    #[test]
    fn http_lease_is_scoped_to_token_allowed_tenants() {
        let coordinator = Arc::new(Coordinator::new());
        let base = start(coordinator, auth_options());
        let agent = client::build_agent(None).unwrap();
        let beta = client_token("beta");
        let shared_all = worker_token("w-shared", &["acme", "beta"]);
        let shared_acme = worker_token("w-shared", &["acme"]);
        let shared_beta = worker_token("w-shared", &["beta"]);

        post(
            &agent,
            &format!("{base}/workers/register"),
            Some(&shared_all),
            &json!({"worker_id": "w-shared", "capabilities": caps()}),
        )
        .unwrap();
        post(
            &agent,
            &format!("{base}/jobs"),
            Some(&beta),
            &job_body("e-beta-lease", Some("beta")),
        )
        .unwrap();

        // The worker record allows acme and beta, but this token only allows
        // acme: it must not lease the beta job.
        let lease = post(
            &agent,
            &format!("{base}/workers/w-shared/lease"),
            Some(&shared_acme),
            &json!({"lease_ms": 60000}),
        )
        .unwrap();
        assert!(
            lease["lease"].is_null(),
            "token tenant scope must constrain leasing"
        );
        let lease = post(
            &agent,
            &format!("{base}/workers/w-shared/lease"),
            Some(&shared_beta),
            &json!({"lease_ms": 60000}),
        )
        .unwrap();
        assert_eq!(
            lease["lease"]["job"]["request"]["execution_id"],
            "e-beta-lease"
        );
        assert_eq!(lease["lease"]["job"]["request"]["tenant_id"], "beta");
    }
}
