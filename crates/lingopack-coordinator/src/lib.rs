//! Lease-based distributed build coordinator.
//!
//! The coordinator owns tenant-scoped job queues, worker registrations, lease
//! expiry, cache-aware placement, cancellation, idempotent result publication
//! and per-tenant quotas. State lives either in memory (tests and local
//! development) or in PostgreSQL (multi-coordinator deployments); select the
//! backend with `LINGOPACK_COORDINATOR_DATABASE_URL`.
//!
//! The binary in this crate exposes a small JSON/HTTP(S) protocol. HTTP
//! authentication uses short-lived HMAC-SHA256 bearer tokens from
//! [`auth`], and TLS termination uses rustls ([`tls`]).
//!
//! Lease fencing: every lease grant increments `JobRecord::lease_generation`.
//! Renew, complete and fail requests must carry the generation from the grant
//! (as well as the worker id and attempt); stale generations are rejected with
//! a conflict even after the job has been requeued or leased to another worker.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub mod auth;
pub mod cli;
pub mod client;
pub mod quota;
pub mod server;
pub mod tls;

mod memory;
mod postgres;

pub use quota::{QuotaConfig, RateLimitConfig, TenantQuota};
pub use server::{serve, AuthConfig, AuthMode, ServerOptions};

/// How long a worker may go without a heartbeat before it becomes ineligible.
pub const WORKER_HEARTBEAT_TIMEOUT_MS: u64 = 30_000;

/// Tenant used when a caller does not specify one explicitly.
pub const DEFAULT_TENANT: &str = "default";

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Error type for coordinator operations, mapped to HTTP status codes by [`server`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorError {
    /// 400: malformed request, missing field or invalid value.
    InvalidInput(String),
    /// 401: missing, malformed, expired or replayed bearer token.
    Unauthorized(String),
    /// 403: authenticated principal may not perform the action or see the tenant.
    Forbidden(String),
    /// 404: unknown job, worker or route.
    NotFound(String),
    /// 409: stale lease generation/attempt/worker, idempotency conflict or bad job state.
    Conflict(String),
    /// 429: a tenant quota would be exceeded.
    QuotaExceeded(String),
    /// 429: request rate limit exceeded.
    RateLimited { retry_after_seconds: u64 },
    /// 413: request body exceeds the server limit.
    PayloadTooLarge(String),
    /// 500: backend or internal failure.
    Internal(String),
}

impl CoordinatorError {
    /// HTTP status code for this error.
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::QuotaExceeded(_) | Self::RateLimited { .. } => 429,
            Self::PayloadTooLarge(_) => 413,
            Self::Internal(_) => 500,
        }
    }

    /// Stable machine-readable error code for JSON responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_request",
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::QuotaExceeded(_) => "quota_exceeded",
            Self::RateLimited { .. } => "rate_limited",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::Internal(_) => "internal_error",
        }
    }
}

impl std::fmt::Display for CoordinatorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(message)
            | Self::Unauthorized(message)
            | Self::Forbidden(message)
            | Self::NotFound(message)
            | Self::Conflict(message)
            | Self::QuotaExceeded(message)
            | Self::PayloadTooLarge(message)
            | Self::Internal(message) => formatter.write_str(message),
            Self::RateLimited { .. } => {
                formatter.write_str("request rate limit exceeded; retry later")
            }
        }
    }
}

impl std::error::Error for CoordinatorError {}

/// Convenience result type for coordinator operations.
pub type Result<T> = std::result::Result<T, CoordinatorError>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkerCapabilities {
    pub architecture: String,
    pub cpu_millis: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
    pub max_concurrency: u32,
    #[serde(default)]
    pub cache_projects: Vec<String>,
}

fn default_allowed_tenants() -> Vec<String> {
    vec![DEFAULT_TENANT.to_string()]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerRecord {
    pub worker_id: String,
    pub capabilities: WorkerCapabilities,
    pub last_heartbeat_ms: u64,
    /// Tenants this worker is authorized to lease jobs for. Bound by the
    /// worker token at registration; the registration body cannot widen it.
    #[serde(default = "default_allowed_tenants")]
    pub allowed_tenants: Vec<String>,
}

fn default_tenant() -> String {
    DEFAULT_TENANT.to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobRequest {
    pub execution_id: String,
    pub idempotency_key: String,
    pub project_path: String,
    /// Tenant that owns the job. Defaults to "default" when omitted.
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default)]
    pub architecture: Option<String>,
    #[serde(default = "default_cpu")]
    pub cpu_millis: u32,
    #[serde(default = "default_memory")]
    pub memory_mib: u64,
    #[serde(default = "default_disk")]
    pub disk_mib: u64,
    #[serde(default)]
    pub cache_project: Option<String>,
    /// Optional placement pin used by deterministic verification runs that
    /// must execute the same build on specific workers.
    #[serde(default)]
    pub target_worker: Option<String>,
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
}

fn default_cpu() -> u32 {
    1000
}
fn default_memory() -> u64 {
    512
}
fn default_disk() -> u64 {
    1024
}
fn default_attempts() -> u32 {
    3
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Leased,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobResult {
    pub result_digest: String,
    #[serde(default)]
    pub artifact_digest: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

/// Active lease details. `lease_generation` is the fencing token: it is
/// incremented on every lease grant and must be echoed on renew/complete/fail.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub worker_id: String,
    pub attempt: u32,
    pub lease_generation: u64,
    pub expires_at_ms: u64,
    /// When this lease was granted (used by the max_execution_ms quota).
    #[serde(default)]
    pub granted_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRecord {
    pub request: JobRequest,
    pub status: JobStatus,
    pub attempts: u32,
    /// Monotonically increasing lease generation; incremented on every grant
    /// and never reset (including across requeue and terminal states).
    #[serde(default)]
    pub lease_generation: u64,
    pub lease: Option<Lease>,
    /// Most recent lease granted for this job, retained after the lease ends so
    /// idempotent terminal retries can be validated against the fencing token.
    #[serde(default)]
    pub last_lease: Option<Lease>,
    pub result: Option<JobResult>,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseGrant {
    pub job: JobRecord,
    pub worker_id: String,
    pub attempt: u32,
    pub lease_generation: u64,
    pub lease_expires_at_ms: u64,
}

/// Validate the registration of a worker (used by both backends).
pub(crate) fn validate_worker_registration(
    worker_id: &str,
    capabilities: &WorkerCapabilities,
    allowed_tenants: &[String],
) -> Result<()> {
    if worker_id.trim().is_empty() || capabilities.architecture.trim().is_empty() {
        return Err(CoordinatorError::InvalidInput(
            "worker id and architecture are required".into(),
        ));
    }
    if capabilities.cpu_millis == 0
        || capabilities.memory_mib == 0
        || capabilities.max_concurrency == 0
    {
        return Err(CoordinatorError::InvalidInput(
            "worker capabilities must be positive".into(),
        ));
    }
    if allowed_tenants.is_empty()
        || allowed_tenants
            .iter()
            .any(|tenant| tenant.trim().is_empty())
    {
        return Err(CoordinatorError::InvalidInput(
            "worker must be authorized for at least one non-empty tenant".into(),
        ));
    }
    Ok(())
}

/// Validate a job request (used by both backends).
pub(crate) fn validate_job_request(request: &JobRequest) -> Result<()> {
    if request.execution_id.trim().is_empty()
        || request.idempotency_key.trim().is_empty()
        || request.project_path.trim().is_empty()
        || request.tenant_id.trim().is_empty()
    {
        return Err(CoordinatorError::InvalidInput(
            "execution_id, idempotency_key, project_path and tenant_id are required".into(),
        ));
    }
    if request.cpu_millis == 0
        || request.memory_mib == 0
        || request.disk_mib == 0
        || request.max_attempts == 0
    {
        return Err(CoordinatorError::InvalidInput(
            "job resources and max_attempts must be positive".into(),
        ));
    }
    Ok(())
}

/// Number of currently leased jobs for a worker.
pub(crate) fn active_worker_jobs(jobs: &[&JobRecord], worker_id: &str) -> u32 {
    jobs.iter()
        .filter(|job| {
            job.status == JobStatus::Leased
                && job
                    .lease
                    .as_ref()
                    .is_some_and(|lease| lease.worker_id == worker_id)
        })
        .count() as u32
}

/// Whether a worker is eligible to lease the given request right now.
pub(crate) fn worker_eligible(
    worker: &WorkerRecord,
    request: &JobRequest,
    now: u64,
    jobs: &[&JobRecord],
) -> bool {
    let capabilities = &worker.capabilities;
    if !worker
        .allowed_tenants
        .iter()
        .any(|tenant| tenant == &request.tenant_id)
    {
        return false;
    }
    if now.saturating_sub(worker.last_heartbeat_ms) > WORKER_HEARTBEAT_TIMEOUT_MS {
        return false;
    }
    if let Some(architecture) = &request.architecture {
        if !architecture.eq_ignore_ascii_case(&capabilities.architecture)
            && !architecture.eq_ignore_ascii_case("any")
        {
            return false;
        }
    }
    if request.cpu_millis > capabilities.cpu_millis
        || request.memory_mib > capabilities.memory_mib
        || request.disk_mib > capabilities.disk_mib
    {
        return false;
    }
    if let Some(target) = &request.target_worker {
        if target != &worker.worker_id {
            return false;
        }
    }
    active_worker_jobs(jobs, &worker.worker_id) < capabilities.max_concurrency
}

/// Placement score used to prefer warm caches and less loaded workers.
pub(crate) fn placement_score(
    worker: &WorkerRecord,
    request: &JobRequest,
    jobs: &[&JobRecord],
) -> i64 {
    let mut score = 0i64;
    if let Some(project) = &request.cache_project {
        if worker
            .capabilities
            .cache_projects
            .iter()
            .any(|candidate| candidate == project)
        {
            score += 100;
        }
    }
    let active = i64::from(active_worker_jobs(jobs, &worker.worker_id));
    let free = i64::from(worker.capabilities.max_concurrency) - active;
    score += free * 5;
    score - active
}

/// Pick the next job this worker should lease, applying tenant quotas and the
/// cache-aware "best worker" rule shared by both backends.
pub(crate) fn choose_lease_candidate<'a>(
    worker: &WorkerRecord,
    workers: &[&'a WorkerRecord],
    jobs: &[&'a JobRecord],
    now: u64,
    quota: &QuotaConfig,
) -> Option<&'a JobRecord> {
    for job in jobs {
        if job.status != JobStatus::Queued {
            continue;
        }
        if !worker_eligible(worker, &job.request, now, jobs) {
            continue;
        }
        let tenant_quota = quota.for_tenant(&job.request.tenant_id);
        if !quota::tenant_can_lease(job, jobs, &tenant_quota) {
            continue;
        }
        let best = workers
            .iter()
            .filter(|candidate| worker_eligible(candidate, &job.request, now, jobs))
            .map(|candidate| placement_score(candidate, &job.request, jobs))
            .max();
        let own = placement_score(worker, &job.request, jobs);
        if best.is_none_or(|best| own >= best) {
            return Some(job);
        }
    }
    None
}

/// Expire the active lease of a job if it is due. Returns true when mutated.
pub(crate) fn expire_job_if_due(job: &mut JobRecord, now: u64) -> bool {
    if job.status != JobStatus::Leased {
        return false;
    }
    let expires = match job.lease.as_ref() {
        Some(lease) => lease.expires_at_ms,
        None => return false,
    };
    if expires > now {
        return false;
    }
    job.lease = None;
    job.updated_at_ms = now;
    if job.attempts < job.request.max_attempts {
        job.status = JobStatus::Queued;
        job.last_error = Some("lease expired".into());
    } else {
        job.status = JobStatus::Failed;
        job.last_error = Some("lease expired after maximum attempts".into());
    }
    true
}

/// Grant a new lease, bumping attempts and the fencing generation.
pub(crate) fn grant_lease(
    job: &mut JobRecord,
    worker_id: &str,
    lease_ms: u64,
    now: u64,
) -> LeaseGrant {
    job.attempts = job.attempts.saturating_add(1);
    job.lease_generation = job.lease_generation.saturating_add(1);
    let lease = Lease {
        worker_id: worker_id.to_string(),
        attempt: job.attempts,
        lease_generation: job.lease_generation,
        expires_at_ms: now.saturating_add(lease_ms),
        granted_at_ms: now,
    };
    job.status = JobStatus::Leased;
    job.lease = Some(lease.clone());
    job.last_lease = Some(lease.clone());
    job.updated_at_ms = now;
    LeaseGrant {
        job: job.clone(),
        worker_id: worker_id.to_string(),
        attempt: job.attempts,
        lease_generation: job.lease_generation,
        lease_expires_at_ms: lease.expires_at_ms,
    }
}

/// Shared renew state machine. Mutates the job on success or quota failure.
pub(crate) fn apply_renew(
    job: &mut JobRecord,
    worker_id: &str,
    attempt: u32,
    lease_generation: u64,
    lease_ms: u64,
    now: u64,
    quota: &TenantQuota,
) -> Result<u64> {
    if lease_ms == 0 {
        return Err(CoordinatorError::InvalidInput(
            "lease_ms must be positive".into(),
        ));
    }
    let lease = match job.status {
        JobStatus::Leased => job.lease.clone(),
        _ => None,
    };
    let Some(lease) = lease else {
        return Err(CoordinatorError::Conflict("job has no active lease".into()));
    };
    if lease.worker_id != worker_id
        || lease.attempt != attempt
        || lease.lease_generation != lease_generation
        || job.lease_generation != lease_generation
    {
        return Err(CoordinatorError::Conflict(
            "stale lease generation, attempt, or worker".into(),
        ));
    }
    if quota.max_execution_ms > 0
        && now.saturating_sub(lease.granted_at_ms) > quota.max_execution_ms
    {
        job.status = JobStatus::Failed;
        job.lease = None;
        job.last_error = Some(format!(
            "tenant max_execution_ms quota exceeded ({} ms)",
            quota.max_execution_ms
        ));
        job.updated_at_ms = now;
        return Err(CoordinatorError::QuotaExceeded(format!(
            "tenant max_execution_ms quota exceeded ({} ms)",
            quota.max_execution_ms
        )));
    }
    let expires_at_ms = now.saturating_add(lease_ms);
    let mut renewed = lease;
    renewed.expires_at_ms = expires_at_ms;
    job.last_lease = Some(renewed.clone());
    job.lease = Some(renewed);
    job.updated_at_ms = now;
    Ok(expires_at_ms)
}

/// Shared complete state machine. Mutates the job on success or quota failure.
pub(crate) fn apply_complete(
    job: &mut JobRecord,
    worker_id: &str,
    attempt: u32,
    lease_generation: u64,
    result: JobResult,
    now: u64,
    quota: &TenantQuota,
) -> Result<()> {
    match job.status {
        JobStatus::Succeeded => {
            let matches_completion = job.last_lease.as_ref().is_some_and(|lease| {
                lease.worker_id == worker_id
                    && lease.attempt == attempt
                    && lease.lease_generation == lease_generation
            }) && job.lease_generation == lease_generation;
            if !matches_completion {
                return Err(CoordinatorError::Conflict(
                    "stale lease generation, attempt, or worker".into(),
                ));
            }
            if job.result.as_ref() == Some(&result) {
                return Ok(());
            }
            return Err(CoordinatorError::Conflict(
                "job already succeeded with a different immutable result".into(),
            ));
        }
        JobStatus::Cancelled => {
            return Err(CoordinatorError::Conflict("job was cancelled".into()));
        }
        JobStatus::Leased => {}
        JobStatus::Queued | JobStatus::Failed => {
            return Err(CoordinatorError::Conflict("job has no active lease".into()));
        }
    }
    let Some(lease) = job.lease.clone() else {
        return Err(CoordinatorError::Conflict("job has no active lease".into()));
    };
    if lease.worker_id != worker_id
        || lease.attempt != attempt
        || lease.lease_generation != lease_generation
        || job.lease_generation != lease_generation
    {
        return Err(CoordinatorError::Conflict(
            "stale lease generation, attempt, or worker".into(),
        ));
    }
    if quota.max_execution_ms > 0
        && now.saturating_sub(lease.granted_at_ms) > quota.max_execution_ms
    {
        job.status = JobStatus::Failed;
        job.lease = None;
        job.last_error = Some(format!(
            "tenant max_execution_ms quota exceeded ({} ms)",
            quota.max_execution_ms
        ));
        job.updated_at_ms = now;
        return Err(CoordinatorError::QuotaExceeded(format!(
            "tenant max_execution_ms quota exceeded ({} ms)",
            quota.max_execution_ms
        )));
    }
    job.status = JobStatus::Succeeded;
    job.result = Some(result);
    job.lease = None;
    job.last_lease = Some(lease);
    job.last_error = None;
    job.updated_at_ms = now;
    Ok(())
}

/// Shared fail state machine. Idempotent for a matching terminal failure or
/// success; rejects stale generations after requeue or replacement.
pub(crate) fn apply_fail(
    job: &mut JobRecord,
    worker_id: &str,
    attempt: u32,
    lease_generation: u64,
    retryable: bool,
    error: &str,
    now: u64,
) -> Result<()> {
    let matches_last = |job: &JobRecord| {
        job.last_lease.as_ref().is_some_and(|lease| {
            lease.worker_id == worker_id
                && lease.attempt == attempt
                && lease.lease_generation == lease_generation
        }) && job.lease_generation == lease_generation
    };
    match job.status {
        JobStatus::Succeeded | JobStatus::Failed => {
            if matches_last(job) {
                return Ok(());
            }
            return Err(CoordinatorError::Conflict(
                "stale lease generation, attempt, or worker".into(),
            ));
        }
        JobStatus::Cancelled => {
            return Err(CoordinatorError::Conflict("job was cancelled".into()));
        }
        JobStatus::Queued => {
            return Err(CoordinatorError::Conflict("job has no active lease".into()));
        }
        JobStatus::Leased => {}
    }
    let Some(lease) = job.lease.clone() else {
        return Err(CoordinatorError::Conflict("job has no active lease".into()));
    };
    if lease.worker_id != worker_id
        || lease.attempt != attempt
        || lease.lease_generation != lease_generation
        || job.lease_generation != lease_generation
    {
        return Err(CoordinatorError::Conflict(
            "stale lease generation, attempt, or worker".into(),
        ));
    }
    job.last_error = Some(error.to_string());
    job.lease = None;
    job.updated_at_ms = now;
    if retryable && job.attempts < job.request.max_attempts {
        job.status = JobStatus::Queued;
    } else {
        job.status = JobStatus::Failed;
    }
    Ok(())
}

/// Cancel a job unless it is already terminal. Returns true when mutated.
pub(crate) fn apply_cancel(job: &mut JobRecord, now: u64) -> bool {
    if matches!(
        job.status,
        JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
    ) {
        return false;
    }
    job.status = JobStatus::Cancelled;
    job.lease = None;
    job.updated_at_ms = now;
    true
}

/// Storage backend abstraction implemented by the in-memory and PostgreSQL
/// coordinators. All methods take an explicit millisecond timestamp so tests
/// can inject a deterministic clock.
pub(crate) trait Backend: Send + Sync {
    fn register_worker(
        &self,
        worker_id: &str,
        capabilities: WorkerCapabilities,
        allowed_tenants: Vec<String>,
        now: u64,
    ) -> Result<WorkerRecord>;
    fn heartbeat(&self, worker_id: &str, now: u64) -> Result<WorkerRecord>;
    fn submit_job(&self, request: JobRequest, now: u64) -> Result<JobRecord>;
    fn get_job(&self, execution_id: &str) -> Result<Option<JobRecord>>;
    fn list_workers(&self) -> Result<Vec<WorkerRecord>>;
    fn cancel_job(&self, execution_id: &str, now: u64) -> Result<JobRecord>;
    fn expire_leases(&self, now: u64) -> Result<()>;
    fn lease_next(
        &self,
        worker_id: &str,
        lease_ms: u64,
        allowed_tenants: Option<&[String]>,
        now: u64,
    ) -> Result<Option<LeaseGrant>>;
    fn renew_lease(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        lease_ms: u64,
        now: u64,
    ) -> Result<u64>;
    fn complete_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        result: JobResult,
        now: u64,
    ) -> Result<JobRecord>;
    #[allow(clippy::too_many_arguments)]
    fn fail_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        retryable: bool,
        error: &str,
        now: u64,
    ) -> Result<JobRecord>;
    /// Record a single-use token jti. Returns true when this is its first use.
    fn consume_jti(&self, jti: &str, expires_at_secs: u64, now_ms: u64) -> Result<bool>;
    /// Record one request for every rate-limit key and report the shortest
    /// backoff when any key is exhausted. `Ok(None)` allows the request;
    /// `Ok(Some(seconds))` means the caller must reject it. The PostgreSQL
    /// backend keeps the buckets in a shared table so every coordinator
    /// instance enforces the same limits; the memory backend keeps them
    /// in-process.
    fn rate_limit_check(
        &self,
        keys: &[String],
        max_requests: u32,
        window_seconds: u64,
        now_ms: u64,
    ) -> Result<Option<u64>>;
    fn quota_config(&self) -> &QuotaConfig;
}

/// Coordinator facade over the configured storage backend.
pub struct Coordinator {
    backend: Arc<dyn Backend>,
}

impl Default for Coordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl Coordinator {
    /// New in-memory coordinator with the built-in default quotas.
    pub fn new() -> Self {
        Self::with_quota_config(QuotaConfig::default())
    }

    /// New in-memory coordinator with an explicit quota configuration.
    pub fn with_quota_config(quota: QuotaConfig) -> Self {
        Self {
            backend: Arc::new(memory::MemoryBackend::new(quota)),
        }
    }

    /// Connect to PostgreSQL, auto-apply the schema and use it as the backend.
    pub fn connect_postgres(database_url: &str, quota: QuotaConfig) -> Result<Self> {
        Ok(Self {
            backend: Arc::new(postgres::PostgresBackend::connect(database_url, quota)?),
        })
    }

    /// Connect to PostgreSQL with an optional extra CA certificate bundle
    /// trusted in addition to the system roots for `sslmode=require`,
    /// `verify-ca` and `verify-full` connections.
    pub fn connect_postgres_with_ca(
        database_url: &str,
        quota: QuotaConfig,
        ca_cert: Option<&std::path::Path>,
    ) -> Result<Self> {
        Ok(Self {
            backend: Arc::new(postgres::PostgresBackend::connect_with_ca(
                database_url,
                quota,
                ca_cert,
            )?),
        })
    }

    /// Open the backend selected by an optional database URL.
    pub fn open(database_url: Option<&str>, quota: QuotaConfig) -> Result<Self> {
        match database_url.map(str::trim).filter(|url| !url.is_empty()) {
            Some(url) => Self::connect_postgres(url, quota),
            None => Ok(Self::with_quota_config(quota)),
        }
    }

    /// Effective quota configuration.
    pub fn quota_config(&self) -> &QuotaConfig {
        self.backend.quota_config()
    }

    fn resolve_now(now: Option<u64>) -> u64 {
        now.unwrap_or_else(now_ms)
    }

    /// Register (or refresh) a worker with the default tenant only.
    pub fn register_worker(
        &self,
        worker_id: &str,
        capabilities: WorkerCapabilities,
        now: Option<u64>,
    ) -> Result<WorkerRecord> {
        self.register_worker_with_tenants(
            worker_id,
            capabilities,
            vec![DEFAULT_TENANT.to_string()],
            now,
        )
    }

    /// Register (or refresh) a worker and bind the tenants it may serve.
    pub fn register_worker_with_tenants(
        &self,
        worker_id: &str,
        capabilities: WorkerCapabilities,
        allowed_tenants: Vec<String>,
        now: Option<u64>,
    ) -> Result<WorkerRecord> {
        self.backend.register_worker(
            worker_id,
            capabilities,
            allowed_tenants,
            Self::resolve_now(now),
        )
    }

    pub fn heartbeat(&self, worker_id: &str, now: Option<u64>) -> Result<WorkerRecord> {
        self.backend.heartbeat(worker_id, Self::resolve_now(now))
    }

    pub fn submit_job(&self, request: JobRequest, now: Option<u64>) -> Result<JobRecord> {
        self.backend.submit_job(request, Self::resolve_now(now))
    }

    pub fn get_job(&self, execution_id: &str) -> Result<Option<JobRecord>> {
        self.backend.get_job(execution_id)
    }

    pub fn list_workers(&self) -> Result<Vec<WorkerRecord>> {
        self.backend.list_workers()
    }

    pub fn cancel_job(&self, execution_id: &str, now: Option<u64>) -> Result<JobRecord> {
        self.backend
            .cancel_job(execution_id, Self::resolve_now(now))
    }

    pub fn expire_leases(&self, now: Option<u64>) -> Result<()> {
        self.backend.expire_leases(Self::resolve_now(now))
    }

    pub fn lease_next(
        &self,
        worker_id: &str,
        lease_ms: u64,
        now: Option<u64>,
    ) -> Result<Option<LeaseGrant>> {
        self.backend
            .lease_next(worker_id, lease_ms, None, Self::resolve_now(now))
    }

    /// Lease the next job, restricting candidate tenants to a caller-supplied
    /// allow-list (for example the allowed tenants embedded in a worker token).
    /// The effective scope is the intersection of the worker record and this
    /// filter. HTTP lease requests pass the token's allowed tenants so a token
    /// never leases a job for a tenant its claims do not cover.
    pub fn lease_next_for_tenants(
        &self,
        worker_id: &str,
        lease_ms: u64,
        allowed_tenants: &[String],
        now: Option<u64>,
    ) -> Result<Option<LeaseGrant>> {
        self.backend.lease_next(
            worker_id,
            lease_ms,
            Some(allowed_tenants),
            Self::resolve_now(now),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn renew_lease(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        lease_ms: u64,
        now: Option<u64>,
    ) -> Result<u64> {
        self.backend.renew_lease(
            worker_id,
            execution_id,
            attempt,
            lease_generation,
            lease_ms,
            Self::resolve_now(now),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        result: JobResult,
        now: Option<u64>,
    ) -> Result<JobRecord> {
        self.backend.complete_job(
            worker_id,
            execution_id,
            attempt,
            lease_generation,
            result,
            Self::resolve_now(now),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fail_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        retryable: bool,
        error: &str,
        now: Option<u64>,
    ) -> Result<JobRecord> {
        self.backend.fail_job(
            worker_id,
            execution_id,
            attempt,
            lease_generation,
            retryable,
            error,
            Self::resolve_now(now),
        )
    }

    /// Record a single-use token jti; returns true when it was first use.
    pub fn consume_jti(&self, jti: &str, expires_at_secs: u64, now_ms: u64) -> Result<bool> {
        self.backend.consume_jti(jti, expires_at_secs, now_ms)
    }

    /// Backend rate limiting: shared across coordinator instances with the
    /// PostgreSQL backend, in-process with the memory backend. `None`
    /// allows the request; `Some(seconds)` is the retry-after backoff.
    pub fn rate_limit_check(
        &self,
        keys: &[String],
        max_requests: u32,
        window_seconds: u64,
        now_ms: u64,
    ) -> Result<Option<u64>> {
        self.backend
            .rate_limit_check(keys, max_requests, window_seconds, now_ms)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::quota::{RateLimitConfig, RateLimiter};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn caps(arch: &str, cache: &[&str]) -> WorkerCapabilities {
        WorkerCapabilities {
            architecture: arch.into(),
            cpu_millis: 8000,
            memory_mib: 8192,
            disk_mib: 16384,
            max_concurrency: 1,
            cache_projects: cache.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn job(id: &str, arch: Option<&str>, cache: Option<&str>) -> JobRequest {
        JobRequest {
            execution_id: id.into(),
            idempotency_key: format!("key-{id}"),
            project_path: "/tmp/project".into(),
            tenant_id: DEFAULT_TENANT.into(),
            arguments: vec![],
            architecture: arch.map(str::to_string),
            cpu_millis: 1000,
            memory_mib: 512,
            disk_mib: 1024,
            cache_project: cache.map(str::to_string),
            target_worker: None,
            max_attempts: 2,
        }
    }

    fn tenant_job(id: &str, tenant: &str) -> JobRequest {
        let mut request = job(id, None, None);
        request.tenant_id = tenant.into();
        request.max_attempts = 2;
        request
    }

    fn result(digest: &str) -> JobResult {
        JobResult {
            result_digest: digest.into(),
            artifact_digest: Some("sha256:artifact".into()),
            metadata: None,
        }
    }

    fn conflict<T: std::fmt::Debug>(outcome: Result<T>) -> bool {
        matches!(outcome, Err(CoordinatorError::Conflict(_)))
    }

    fn quota_exceeded<T: std::fmt::Debug>(outcome: Result<T>) -> bool {
        matches!(outcome, Err(CoordinatorError::QuotaExceeded(_)))
    }

    fn config_with_quota(quota: TenantQuota) -> QuotaConfig {
        QuotaConfig {
            default: quota,
            tenants: BTreeMap::new(),
            rate_limit: None,
        }
    }

    #[test]
    fn lease_expiry_requeues_and_tracks_attempts() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let grant = c.lease_next("w1", 500, Some(1000)).unwrap().unwrap();
        assert_eq!(grant.attempt, 1);
        assert_eq!(grant.lease_generation, 1);
        assert_eq!(grant.job.lease_generation, 1);
        assert_eq!(grant.job.lease.as_ref().unwrap().lease_generation, 1);
        c.expire_leases(Some(1600)).unwrap();
        let record = c.get_job("e1").unwrap().unwrap();
        assert_eq!(record.status, JobStatus::Queued);
        assert_eq!(record.attempts, 1);
        assert_eq!(record.lease_generation, 1);
        let grant = c.lease_next("w1", 500, Some(1600)).unwrap().unwrap();
        assert_eq!(grant.attempt, 2);
        assert_eq!(grant.lease_generation, 2);
        c.expire_leases(Some(2200)).unwrap();
        let record = c.get_job("e1").unwrap().unwrap();
        assert_eq!(record.status, JobStatus::Failed);
        assert_eq!(record.lease_generation, 2);
    }

    #[test]
    fn completion_is_idempotent_and_rejects_stale_attempts() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let grant = c.lease_next("w1", 500, Some(1000)).unwrap().unwrap();
        let first = c
            .complete_job(
                "w1",
                "e1",
                grant.attempt,
                grant.lease_generation,
                result("sha256:abc"),
                Some(1100),
            )
            .unwrap();
        assert_eq!(first.status, JobStatus::Succeeded);
        let second = c
            .complete_job(
                "w1",
                "e1",
                grant.attempt,
                grant.lease_generation,
                result("sha256:abc"),
                Some(1200),
            )
            .unwrap();
        assert_eq!(second.result.unwrap().result_digest, "sha256:abc");
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            grant.attempt,
            grant.lease_generation,
            result("sha256:other"),
            Some(1300),
        )));
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            grant.attempt,
            grant.lease_generation + 1,
            result("sha256:abc"),
            Some(1400),
        )));
    }

    #[test]
    fn cache_aware_placement_prefers_warm_worker() {
        let c = Coordinator::new();
        c.register_worker("cold", caps("x86_64", &[]), Some(1000))
            .unwrap();
        c.register_worker("warm", caps("x86_64", &["proj"]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", Some("x86_64"), Some("proj")), Some(1000))
            .unwrap();
        assert!(c.lease_next("cold", 500, Some(1000)).unwrap().is_none());
        let grant = c.lease_next("warm", 500, Some(1000)).unwrap().unwrap();
        assert_eq!(grant.worker_id, "warm");
    }

    #[test]
    fn cancel_prevents_lease_and_completion() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let grant = c.lease_next("w1", 500, Some(1000)).unwrap().unwrap();
        c.cancel_job("e1", Some(1100)).unwrap();
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            grant.attempt,
            grant.lease_generation,
            result("x"),
            Some(1200),
        )));
        assert!(c.lease_next("w1", 500, Some(1300)).unwrap().is_none());
        // Cancelling an already terminal job stays idempotent.
        let cancelled = c.cancel_job("e1", Some(1400)).unwrap();
        assert_eq!(cancelled.status, JobStatus::Cancelled);
    }

    #[test]
    fn target_worker_pin_restricts_placement() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.register_worker("w2", caps("arm64", &[]), Some(1000))
            .unwrap();
        let mut request = job("e-pinned", None, None);
        request.target_worker = Some("w2".into());
        c.submit_job(request, Some(1000)).unwrap();
        assert!(c.lease_next("w1", 500, Some(1000)).unwrap().is_none());
        let grant = c.lease_next("w2", 500, Some(1000)).unwrap().unwrap();
        assert_eq!(grant.worker_id, "w2");
    }

    #[test]
    fn expired_worker_replaced_and_old_generation_is_fenced() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.register_worker("w2", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let first = c.lease_next("w1", 500, Some(1000)).unwrap().unwrap();
        assert_eq!((first.attempt, first.lease_generation), (1, 1));
        assert_eq!(first.job.lease_generation, 1);
        assert_eq!(first.job.lease.as_ref().unwrap().lease_generation, 1);

        // Lease expires; a replacement worker gets generation 2.
        c.expire_leases(Some(1600)).unwrap();
        let second = c.lease_next("w2", 500, Some(1600)).unwrap().unwrap();
        assert_eq!(second.worker_id, "w2");
        assert_eq!((second.attempt, second.lease_generation), (2, 2));

        // Old generation cannot renew, complete or fail after replacement.
        assert!(conflict(c.renew_lease(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            500,
            Some(1700),
        )));
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            result("sha256:stable"),
            Some(1700),
        )));
        assert!(conflict(c.fail_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            true,
            "stale worker",
            Some(1700),
        )));

        // Current generation can renew and complete.
        let expires = c
            .renew_lease(
                "w2",
                "e1",
                second.attempt,
                second.lease_generation,
                500,
                Some(1700),
            )
            .unwrap();
        assert_eq!(expires, 2200);
        let done = c
            .complete_job(
                "w2",
                "e1",
                second.attempt,
                second.lease_generation,
                result("sha256:stable"),
                Some(1800),
            )
            .unwrap();
        assert_eq!(done.status, JobStatus::Succeeded);
        assert_eq!(done.lease_generation, 2);

        // Old generation still rejected after the new generation succeeded.
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            result("sha256:stable"),
            Some(1900),
        )));
        assert!(conflict(c.fail_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            true,
            "late",
            Some(1900),
        )));

        // Idempotent completion for the winning generation stays safe.
        let again = c
            .complete_job(
                "w2",
                "e1",
                second.attempt,
                second.lease_generation,
                result("sha256:stable"),
                Some(2000),
            )
            .unwrap();
        assert_eq!(again.status, JobStatus::Succeeded);
        assert_eq!(again.result, Some(result("sha256:stable")));

        // Same generation but wrong worker, wrong attempt or different result.
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            second.attempt,
            second.lease_generation,
            result("sha256:stable"),
            Some(2000),
        )));
        assert!(conflict(c.complete_job(
            "w2",
            "e1",
            second.attempt + 1,
            second.lease_generation,
            result("sha256:stable"),
            Some(2000),
        )));
        assert!(conflict(c.complete_job(
            "w2",
            "e1",
            second.attempt,
            second.lease_generation,
            result("sha256:different"),
            Some(2000),
        )));
        // A late fail from the winning generation is a harmless no-op.
        let noop = c
            .fail_job(
                "w2",
                "e1",
                second.attempt,
                second.lease_generation,
                true,
                "late",
                Some(2100),
            )
            .unwrap();
        assert_eq!(noop.status, JobStatus::Succeeded);
    }

    #[test]
    fn fail_requeues_with_new_generation_and_terminal_idempotency() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let first = c.lease_next("w1", 5000, Some(1000)).unwrap().unwrap();
        let after_fail = c
            .fail_job(
                "w1",
                "e1",
                first.attempt,
                first.lease_generation,
                true,
                "transient",
                Some(1100),
            )
            .unwrap();
        assert_eq!(after_fail.status, JobStatus::Queued);
        // The old generation cannot retry once the job is queued again.
        assert!(conflict(c.fail_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            true,
            "stale",
            Some(1200),
        )));
        let second = c.lease_next("w1", 5000, Some(1200)).unwrap().unwrap();
        assert_eq!((second.attempt, second.lease_generation), (2, 2));
        assert!(conflict(c.complete_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            result("x"),
            Some(1300),
        )));
        assert!(conflict(c.fail_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            true,
            "stale",
            Some(1300),
        )));
        // Exhausting attempts marks the job failed and repeat fail is idempotent.
        let failed = c
            .fail_job(
                "w1",
                "e1",
                second.attempt,
                second.lease_generation,
                false,
                "terminal",
                Some(1400),
            )
            .unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        let repeated = c
            .fail_job(
                "w1",
                "e1",
                second.attempt,
                second.lease_generation,
                false,
                "terminal",
                Some(1500),
            )
            .unwrap();
        assert_eq!(repeated.status, JobStatus::Failed);
        assert!(conflict(c.fail_job(
            "w1",
            "e1",
            first.attempt,
            first.lease_generation,
            false,
            "stale",
            Some(1500),
        )));
    }

    #[test]
    fn stale_worker_heartbeat_blocks_leasing() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let stale_now = 1000 + WORKER_HEARTBEAT_TIMEOUT_MS + 1;
        let error = c.lease_next("w1", 500, Some(stale_now)).unwrap_err();
        assert!(matches!(error, CoordinatorError::Conflict(_)));
        c.heartbeat("w1", Some(stale_now)).unwrap();
        let grant = c.lease_next("w1", 500, Some(stale_now)).unwrap().unwrap();
        assert_eq!(grant.lease_generation, 1);
        // Unknown workers are reported as not found.
        assert!(matches!(
            c.lease_next("ghost", 500, Some(stale_now)),
            Err(CoordinatorError::NotFound(_))
        ));
    }

    #[test]
    fn quota_submit_enforces_queue_depth_and_per_job_resources() {
        let quota = TenantQuota {
            max_queue_depth: 2,
            max_concurrent_jobs: 1,
            max_cpu_millis: 4000,
            max_memory_mib: 2048,
            max_disk_mib: 4096,
            max_execution_ms: 60_000,
        };
        let c = Coordinator::with_quota_config(config_with_quota(quota));
        c.register_worker_with_tenants("w1", caps("arm64", &[]), vec!["acme".into()], Some(1000))
            .unwrap();

        let mut big_cpu = tenant_job("big-cpu", "acme");
        big_cpu.cpu_millis = 5000;
        assert!(quota_exceeded(c.submit_job(big_cpu, Some(1000))));
        let mut big_memory = tenant_job("big-memory", "acme");
        big_memory.memory_mib = 4096;
        assert!(quota_exceeded(c.submit_job(big_memory, Some(1000))));
        let mut big_disk = tenant_job("big-disk", "acme");
        big_disk.disk_mib = 8192;
        assert!(quota_exceeded(c.submit_job(big_disk, Some(1000))));

        c.submit_job(tenant_job("e1", "acme"), Some(1000)).unwrap();
        c.submit_job(tenant_job("e2", "acme"), Some(1000)).unwrap();
        assert!(quota_exceeded(
            c.submit_job(tenant_job("e3", "acme"), Some(1000))
        ));

        let grant = c.lease_next("w1", 60_000, Some(1000)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "e1");
        c.complete_job(
            "w1",
            "e1",
            grant.attempt,
            grant.lease_generation,
            result("done"),
            Some(1100),
        )
        .unwrap();
        // A completed job frees queue capacity.
        c.submit_job(tenant_job("e3", "acme"), Some(1200)).unwrap();
        assert!(quota_exceeded(
            c.submit_job(tenant_job("e4", "acme"), Some(1200))
        ));
    }

    #[test]
    fn quota_lease_enforces_concurrency_and_aggregate_resources() {
        let mut config = QuotaConfig::default();
        config.tenants.insert(
            "cpu-tenant".into(),
            TenantQuota {
                max_cpu_millis: 2000,
                ..TenantQuota::default()
            },
        );
        config.tenants.insert(
            "mem-tenant".into(),
            TenantQuota {
                max_memory_mib: 2048,
                ..TenantQuota::default()
            },
        );
        config.tenants.insert(
            "disk-tenant".into(),
            TenantQuota {
                max_disk_mib: 4096,
                ..TenantQuota::default()
            },
        );
        config.tenants.insert(
            "conc-tenant".into(),
            TenantQuota {
                max_concurrent_jobs: 1,
                ..TenantQuota::default()
            },
        );
        let c = Coordinator::with_quota_config(config);
        let mut worker_caps = caps("arm64", &[]);
        worker_caps.cpu_millis = 16000;
        worker_caps.memory_mib = 16384;
        worker_caps.disk_mib = 32768;
        worker_caps.max_concurrency = 10;
        c.register_worker_with_tenants(
            "w1",
            worker_caps,
            vec![
                "cpu-tenant".into(),
                "mem-tenant".into(),
                "disk-tenant".into(),
                "conc-tenant".into(),
            ],
            Some(1000),
        )
        .unwrap();

        // Aggregate CPU: 1500 leased blocks a second 1000 request.
        let mut cpu_one = tenant_job("cpu-1", "cpu-tenant");
        cpu_one.cpu_millis = 1500;
        let mut cpu_two = tenant_job("cpu-2", "cpu-tenant");
        cpu_two.cpu_millis = 1000;
        c.submit_job(cpu_one, Some(1000)).unwrap();
        c.submit_job(cpu_two, Some(1000)).unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1000)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "cpu-1");
        assert!(c.lease_next("w1", 60_000, Some(1000)).unwrap().is_none());
        c.complete_job(
            "w1",
            "cpu-1",
            grant.attempt,
            grant.lease_generation,
            result("cpu-1"),
            Some(1100),
        )
        .unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1100)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "cpu-2");
        c.complete_job(
            "w1",
            "cpu-2",
            grant.attempt,
            grant.lease_generation,
            result("cpu-2"),
            Some(1200),
        )
        .unwrap();

        // Aggregate memory.
        let mut mem_one = tenant_job("mem-1", "mem-tenant");
        mem_one.memory_mib = 1024;
        let mut mem_two = tenant_job("mem-2", "mem-tenant");
        mem_two.memory_mib = 1536;
        c.submit_job(mem_one, Some(1200)).unwrap();
        c.submit_job(mem_two, Some(1200)).unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1200)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "mem-1");
        assert!(c.lease_next("w1", 60_000, Some(1200)).unwrap().is_none());
        c.complete_job(
            "w1",
            "mem-1",
            grant.attempt,
            grant.lease_generation,
            result("mem-1"),
            Some(1300),
        )
        .unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1300)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "mem-2");
        c.complete_job(
            "w1",
            "mem-2",
            grant.attempt,
            grant.lease_generation,
            result("mem-2"),
            Some(1400),
        )
        .unwrap();

        // Aggregate disk.
        let mut disk_one = tenant_job("disk-1", "disk-tenant");
        disk_one.disk_mib = 3072;
        let mut disk_two = tenant_job("disk-2", "disk-tenant");
        disk_two.disk_mib = 2048;
        c.submit_job(disk_one, Some(1400)).unwrap();
        c.submit_job(disk_two, Some(1400)).unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1400)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "disk-1");
        assert!(c.lease_next("w1", 60_000, Some(1400)).unwrap().is_none());
        c.complete_job(
            "w1",
            "disk-1",
            grant.attempt,
            grant.lease_generation,
            result("disk-1"),
            Some(1500),
        )
        .unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1500)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "disk-2");
        c.complete_job(
            "w1",
            "disk-2",
            grant.attempt,
            grant.lease_generation,
            result("disk-2"),
            Some(1600),
        )
        .unwrap();

        // Concurrency cap.
        c.submit_job(tenant_job("conc-1", "conc-tenant"), Some(1600))
            .unwrap();
        c.submit_job(tenant_job("conc-2", "conc-tenant"), Some(1600))
            .unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1600)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "conc-1");
        assert!(c.lease_next("w1", 60_000, Some(1600)).unwrap().is_none());
        c.complete_job(
            "w1",
            "conc-1",
            grant.attempt,
            grant.lease_generation,
            result("conc-1"),
            Some(1700),
        )
        .unwrap();
        let grant = c.lease_next("w1", 60_000, Some(1700)).unwrap().unwrap();
        assert_eq!(grant.job.request.execution_id, "conc-2");
    }

    #[test]
    fn quota_execution_time_enforced_on_renew_and_completion() {
        let quota = TenantQuota {
            max_queue_depth: 10,
            max_concurrent_jobs: 5,
            max_cpu_millis: 10_000,
            max_memory_mib: 10_000,
            max_disk_mib: 10_000,
            max_execution_ms: 1000,
        };
        let c = Coordinator::with_quota_config(config_with_quota(quota));
        let mut worker_caps = caps("arm64", &[]);
        worker_caps.max_concurrency = 4;
        c.register_worker_with_tenants("w1", worker_caps, vec!["acme".into()], Some(10_000))
            .unwrap();
        for id in ["e1", "e2", "e3"] {
            c.submit_job(tenant_job(id, "acme"), Some(10_000)).unwrap();
        }
        let g1 = c.lease_next("w1", 5000, Some(10_000)).unwrap().unwrap();
        let g2 = c.lease_next("w1", 5000, Some(10_000)).unwrap().unwrap();
        let g3 = c.lease_next("w1", 5000, Some(10_000)).unwrap().unwrap();
        assert_eq!(g1.job.request.execution_id, "e1");
        assert_eq!(g2.job.request.execution_id, "e2");
        assert_eq!(g3.job.request.execution_id, "e3");

        // Exactly at the limit is accepted for completion.
        let done = c
            .complete_job(
                "w1",
                "e3",
                g3.attempt,
                g3.lease_generation,
                result("e3"),
                Some(11_000),
            )
            .unwrap();
        assert_eq!(done.status, JobStatus::Succeeded);
        // Exactly at the limit is accepted for renew.
        assert!(c
            .renew_lease(
                "w1",
                "e1",
                g1.attempt,
                g1.lease_generation,
                5000,
                Some(11_000),
            )
            .is_ok());
        // Renewing past the limit fails the job and returns a quota error.
        assert!(quota_exceeded(c.renew_lease(
            "w1",
            "e1",
            g1.attempt,
            g1.lease_generation,
            5000,
            Some(11_001),
        )));
        let e1 = c.get_job("e1").unwrap().unwrap();
        assert_eq!(e1.status, JobStatus::Failed);
        assert!(e1.lease.is_none());
        assert!(e1
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("max_execution_ms")));
        assert!(conflict(c.renew_lease(
            "w1",
            "e1",
            g1.attempt,
            g1.lease_generation,
            5000,
            Some(11_002),
        )));
        // Completing past the limit also fails the job.
        assert!(quota_exceeded(c.complete_job(
            "w1",
            "e2",
            g2.attempt,
            g2.lease_generation,
            result("e2"),
            Some(11_001),
        )));
        let e2 = c.get_job("e2").unwrap().unwrap();
        assert_eq!(e2.status, JobStatus::Failed);
        assert!(e2
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("max_execution_ms")));
    }

    #[test]
    fn quota_config_parses_defaults_and_tenant_overrides() {
        let config: QuotaConfig = serde_json::from_str(
            r#"{
                "default": {"max_queue_depth": 3},
                "tenants": {"acme": {"max_concurrent_jobs": 2, "max_execution_ms": 500}},
                "rate_limit": {"max_requests": 5, "window_seconds": 10}
            }"#,
        )
        .unwrap();
        let other = config.for_tenant("other");
        assert_eq!(other.max_queue_depth, 3);
        assert_eq!(
            other.max_concurrent_jobs,
            TenantQuota::default().max_concurrent_jobs
        );
        assert_eq!(
            other.max_execution_ms,
            TenantQuota::default().max_execution_ms
        );
        let acme = config.for_tenant("acme");
        assert_eq!(acme.max_concurrent_jobs, 2);
        assert_eq!(acme.max_execution_ms, 500);
        assert_eq!(acme.max_queue_depth, TenantQuota::default().max_queue_depth);
        let rate = config.rate_limit.unwrap();
        assert_eq!(rate.max_requests, 5);
        assert_eq!(rate.window_seconds, 10);
    }

    #[test]
    fn rate_limiter_enforces_token_and_tenant_buckets() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            max_requests: 2,
            window_seconds: 10,
        };
        let keys = vec!["token:a".to_string(), "tenant:t".to_string()];
        assert!(limiter.check(&keys, 0, &config).is_ok());
        assert!(limiter.check(&keys, 1000, &config).is_ok());
        assert_eq!(limiter.check(&keys, 2000, &config).unwrap_err(), 8);
        // The window resets after ten seconds.
        assert!(limiter.check(&keys, 10_000, &config).is_ok());
        // Another token for the same tenant shares the tenant bucket.
        let other = vec!["token:b".to_string(), "tenant:t".to_string()];
        assert!(limiter.check(&other, 10_001, &config).is_ok());
        assert!(limiter.check(&other, 10_002, &config).is_err());
        // Disabled rate limiting accepts everything.
        let disabled = RateLimitConfig {
            max_requests: 0,
            window_seconds: 60,
        };
        assert!(limiter.check(&keys, 10_003, &disabled).is_ok());
    }

    #[test]
    fn http_protocol_registers_executes_and_publishes_once() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let coordinator = Arc::new(Coordinator::new());
        std::thread::spawn(move || {
            let _ = crate::serve(listener, coordinator, ServerOptions::insecure_dev());
        });
        let base = format!("http://{address}");
        let agent = crate::client::build_agent(None).unwrap();
        let registered = crate::client::post_json(
            &agent,
            &format!("{base}/workers/register"),
            None,
            &json!({"worker_id":"w-http","capabilities":caps("arm64", &["proj"])}),
        )
        .unwrap();
        assert_eq!(registered["worker_id"], "w-http");
        let mut request = job("e-http", None, Some("proj"));
        request.target_worker = Some("w-http".into());
        crate::client::post_json(
            &agent,
            &format!("{base}/jobs"),
            None,
            &serde_json::to_value(&request).unwrap(),
        )
        .unwrap();
        let grant = crate::client::post_json(
            &agent,
            &format!("{base}/workers/w-http/lease"),
            None,
            &json!({"lease_ms": 5000}),
        )
        .unwrap();
        assert_eq!(grant["lease"]["attempt"], 1);
        let lease_generation = grant["lease"]["lease_generation"].as_u64().unwrap();
        assert_eq!(lease_generation, 1);
        let body = json!({
            "worker_id": "w-http",
            "attempt": 1,
            "lease_generation": lease_generation,
            "result": {"result_digest": "sha256:stable", "artifact_digest": "sha256:artifact"}
        });
        crate::client::post_json(&agent, &format!("{base}/jobs/e-http/complete"), None, &body)
            .unwrap();
        crate::client::post_json(&agent, &format!("{base}/jobs/e-http/complete"), None, &body)
            .unwrap();
        let job = crate::client::get_json(&agent, &format!("{base}/jobs/e-http"), None).unwrap();
        assert_eq!(job["status"], "succeeded");
        assert_eq!(job["result"]["result_digest"], "sha256:stable");
        assert_eq!(job["lease_generation"], 1);
        let stale = json!({
            "worker_id": "w-http",
            "attempt": 1,
            "lease_generation": lease_generation + 1,
            "result": {"result_digest": "sha256:stable"}
        });
        let error = crate::client::post_json(
            &agent,
            &format!("{base}/jobs/e-http/complete"),
            None,
            &stale,
        )
        .unwrap_err();
        assert_eq!(error.status, Some(409));
    }
}
