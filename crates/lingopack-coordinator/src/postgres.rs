//! PostgreSQL coordinator backend.
//!
//! All scheduling decisions run in transactions that take a per-tenant
//! PostgreSQL advisory lock first, then row locks (`FOR UPDATE` / `FOR UPDATE
//! SKIP LOCKED` where scanning). Multiple coordinator processes can share one
//! database: lease grants increment `lease_generation` atomically and only
//! the current generation can renew, complete or fail a job.
//!
//! The schema is applied automatically on connect (`CREATE TABLE IF NOT
//! EXISTS` plus a schema version row), guarded by a session advisory lock so
//! concurrent coordinator startups do not race.
//!
//! Database links: the PostgreSQL URL may carry libpq's `sslmode` parameter.
//! `sslmode=require`, `verify-ca` and `verify-full` connect through a
//! native-tls connector with system trust roots, certificate validation and
//! hostname verification (verification failures close the connection). An
//! optional operator-supplied CA bundle is added to the system roots so private
//! CAs work without weakening verification.
//! `sslmode=disable` or no `sslmode` uses the plaintext NoTls client,
//! which the CLI guards with a fail-closed loopback/host check. `prefer`
//! and `allow` are rejected outright because they may silently downgrade
//! to plaintext.

use std::path::Path;
use std::sync::Mutex;

use native_tls::{Certificate, TlsConnector};
use postgres::{Client, NoTls, Row, Transaction};
use postgres_native_tls::MakeTlsConnector;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::quota::QuotaConfig;
use crate::{
    active_worker_jobs, apply_cancel, apply_complete, apply_fail, apply_renew,
    choose_lease_candidate, expire_job_if_due, grant_lease, validate_job_request,
    validate_worker_registration, Backend, CoordinatorError, JobRecord, JobRequest, JobResult,
    JobStatus, LeaseGrant, Result, WorkerCapabilities, WorkerRecord, WORKER_HEARTBEAT_TIMEOUT_MS,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS lingopack_workers (
    worker_id TEXT PRIMARY KEY,
    capabilities JSONB NOT NULL,
    allowed_tenants TEXT[] NOT NULL,
    last_heartbeat_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS lingopack_jobs (
    execution_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL,
    lease_generation BIGINT NOT NULL DEFAULT 0,
    lease_worker_id TEXT,
    lease_expires_at_ms BIGINT,
    job_json JSONB NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS lingopack_jobs_tenant_status_idx
    ON lingopack_jobs (tenant_id, status);
CREATE INDEX IF NOT EXISTS lingopack_jobs_lease_expiry_idx
    ON lingopack_jobs (status, lease_expires_at_ms);

CREATE TABLE IF NOT EXISTS lingopack_used_jtis (
    jti TEXT PRIMARY KEY,
    expires_at_secs BIGINT NOT NULL,
    used_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS lingopack_used_jtis_expiry_idx
    ON lingopack_used_jtis (expires_at_secs);

CREATE TABLE IF NOT EXISTS lingopack_rate_limits (
    key TEXT PRIMARY KEY,
    window_start BIGINT NOT NULL,
    count BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS lingopack_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at_ms BIGINT NOT NULL
);

INSERT INTO lingopack_schema_migrations (version, name, applied_at_ms)
VALUES (1, 'initial coordinator schema', 0)
ON CONFLICT (version) DO NOTHING;

INSERT INTO lingopack_schema_migrations (version, name, applied_at_ms)
VALUES (2, 'shared rate limits', 0)
ON CONFLICT (version) DO NOTHING;
"#;

/// TLS modes understood by the coordinator PostgreSQL client, mirroring the
/// libpq `sslmode` vocabulary. `verify-ca` and `verify-full` both verify
/// the certificate chain against the system trust store and additionally
/// verify the server hostname (the coordinator always verifies hostnames, so
/// the two modes behave identically here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PostgresSslMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl PostgresSslMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Allow => "allow",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }

    fn uses_tls(self) -> bool {
        matches!(self, Self::Require | Self::VerifyCa | Self::VerifyFull)
    }
}

/// Extract the `sslmode` query parameter from a PostgreSQL URL,
/// case-insensitively. Fails on unknown values so operators get a startup
/// error instead of a silent plaintext fallback.
pub(crate) fn postgres_sslmode(url: &str) -> std::result::Result<Option<PostgresSslMode>, String> {
    let Some(query) = url.split_once('?').map(|(_, query)| query) else {
        return Ok(None);
    };
    for parameter in query.split('&') {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("sslmode") {
            continue;
        }
        return match value.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Some(PostgresSslMode::Disable)),
            "allow" => Ok(Some(PostgresSslMode::Allow)),
            "prefer" => Ok(Some(PostgresSslMode::Prefer)),
            "require" => Ok(Some(PostgresSslMode::Require)),
            "verify-ca" => Ok(Some(PostgresSslMode::VerifyCa)),
            "verify-full" => Ok(Some(PostgresSslMode::VerifyFull)),
            other => Err(format!(
                "unsupported sslmode '{other}' in PostgreSQL URL: use require, verify-ca, verify-full or disable"
            )),
        };
    }
    Ok(None)
}

/// Rewrite a PostgreSQL URL for the `postgres` crate, which only accepts
/// the `disable`, `prefer` and `require` sslmode values. `verify-ca`
/// and `verify-full` are rewritten to `require` so the crate still
/// enforces that the server supports TLS while the native-tls connector
/// performs certificate and hostname verification.
pub(crate) fn normalize_sslmode_url(url: &str, sslmode: PostgresSslMode) -> String {
    let value = if sslmode.uses_tls() && sslmode != PostgresSslMode::Require {
        "require"
    } else {
        sslmode.as_str()
    };
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let parameters: Vec<String> = query
        .split('&')
        .map(|parameter| match parameter.split_once('=') {
            Some((name, _)) if name.eq_ignore_ascii_case("sslmode") => {
                format!("sslmode={value}")
            }
            _ => parameter.to_string(),
        })
        .collect();
    format!("{base}?{}", parameters.join("&"))
}

/// How long shared rate-limit rows are kept before the reaper prunes them;
/// windows are epoch-anchored, so a row older than this is stale no matter
/// how large the configured window is.
const RATE_LIMIT_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;

pub(crate) struct PostgresBackend {
    url: String,
    quota: QuotaConfig,
    pool: Mutex<Vec<Client>>,
    tls: Option<MakeTlsConnector>,
}

fn internal(context: &str, error: impl std::fmt::Display) -> CoordinatorError {
    CoordinatorError::Internal(format!("postgres {context}: {error}"))
}

fn decode<T: DeserializeOwned>(value: Value, context: &str) -> Result<T> {
    serde_json::from_value(value).map_err(|error| internal(&format!("decode {context}"), error))
}

fn advisory_key(label: &str) -> i64 {
    let digest = Sha256::digest(label.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    i64::from_le_bytes(bytes)
}

fn lock_tenant(tx: &mut Transaction<'_>, tenant: &str) -> Result<()> {
    let key = advisory_key(&format!("lingopack:tenant:{tenant}"));
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&key])
        .map_err(|error| internal("lock tenant", error))?;
    Ok(())
}

fn lock_tenants(tx: &mut Transaction<'_>, tenants: &[String]) -> Result<()> {
    let mut keys: Vec<String> = tenants.to_vec();
    keys.sort();
    keys.dedup();
    for tenant in keys {
        lock_tenant(tx, &tenant)?;
    }
    Ok(())
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn from_i64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn status_name(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Queued => "queued",
        JobStatus::Leased => "leased",
        JobStatus::Succeeded => "succeeded",
        JobStatus::Failed => "failed",
        JobStatus::Cancelled => "cancelled",
    }
}

fn row_job(row: &Row) -> Result<JobRecord> {
    let value: Value = row.get(0);
    decode(value, "job record")
}

fn row_worker(row: &Row) -> Result<WorkerRecord> {
    let worker_id: String = row.get(0);
    let capabilities_value: Value = row.get(1);
    let capabilities: WorkerCapabilities = decode(capabilities_value, "worker capabilities")?;
    let allowed_tenants: Vec<String> = row.get(2);
    let last_heartbeat_ms: i64 = row.get(3);
    Ok(WorkerRecord {
        worker_id,
        capabilities,
        last_heartbeat_ms: from_i64(last_heartbeat_ms),
        allowed_tenants,
    })
}

fn update_job(tx: &mut Transaction<'_>, job: &JobRecord) -> Result<()> {
    let job_json = serde_json::to_value(job).map_err(|error| internal("encode job", error))?;
    let lease_worker_id = job.lease.as_ref().map(|lease| lease.worker_id.clone());
    let lease_expires_at_ms = job.lease.as_ref().map(|lease| to_i64(lease.expires_at_ms));
    let updated = tx
        .execute(
            "UPDATE lingopack_jobs SET job_json = $2, status = $3, lease_generation = $4, lease_worker_id = $5, lease_expires_at_ms = $6, updated_at_ms = $7 WHERE execution_id = $1",
            &[
                &job.request.execution_id,
                &job_json,
                &status_name(job.status),
                &to_i64(job.lease_generation),
                &lease_worker_id,
                &lease_expires_at_ms,
                &to_i64(job.updated_at_ms),
            ],
        )
        .map_err(|error| internal("update job", error))?;
    if updated == 0 {
        return Err(CoordinatorError::Internal(
            "postgres update job: row disappeared".into(),
        ));
    }
    Ok(())
}

fn bootstrap(client: &mut Client) -> Result<()> {
    let key = advisory_key("lingopack:coordinator:bootstrap");
    client
        .execute("SELECT pg_advisory_lock($1)", &[&key])
        .map_err(|error| internal("bootstrap lock", error))?;
    let result = client
        .batch_execute(SCHEMA_SQL)
        .map_err(|error| internal("bootstrap schema", error));
    let _ = client.execute("SELECT pg_advisory_unlock($1)", &[&key]);
    result
}

impl PostgresBackend {
    /// Build the native-tls connector shared by every PostgreSQL connection.
    ///
    /// The system trust store is always used. When `ca_cert` is provided its
    /// PEM certificates are added on top of the system roots; certificate and
    /// hostname verification remain enabled for `require`, `verify-ca` and
    /// `verify-full`.
    fn tls_connector(ca_cert: Option<&Path>) -> Result<TlsConnector> {
        let mut builder = TlsConnector::builder();
        builder
            .danger_accept_invalid_certs(false)
            .danger_accept_invalid_hostnames(false);
        if let Some(path) = ca_cert {
            let pem = std::fs::read(path).map_err(|error| {
                CoordinatorError::InvalidInput(format!(
                    "cannot read PostgreSQL CA certificate {}: {error}",
                    path.display()
                ))
            })?;
            let certificates = Certificate::stack_from_pem(&pem).map_err(|error| {
                CoordinatorError::InvalidInput(format!(
                    "cannot parse PostgreSQL CA certificate {}: {error}",
                    path.display()
                ))
            })?;
            if certificates.is_empty() {
                return Err(CoordinatorError::InvalidInput(format!(
                    "PostgreSQL CA certificate {} contains no certificates",
                    path.display()
                )));
            }
            for certificate in certificates {
                builder.add_root_certificate(certificate);
            }
        }
        builder
            .build()
            .map_err(|error| internal("build PostgreSQL TLS connector", error))
    }

    pub(crate) fn connect(database_url: &str, quota: QuotaConfig) -> Result<Self> {
        Self::connect_with_ca(database_url, quota, None)
    }

    /// Connect with an optional extra CA certificate bundle for PostgreSQL TLS.
    pub(crate) fn connect_with_ca(
        database_url: &str,
        quota: QuotaConfig,
        ca_cert: Option<&Path>,
    ) -> Result<Self> {
        let sslmode = postgres_sslmode(database_url).map_err(CoordinatorError::InvalidInput)?;
        let tls = match sslmode {
            Some(PostgresSslMode::Prefer) | Some(PostgresSslMode::Allow) => {
                return Err(CoordinatorError::InvalidInput(format!(
                    "sslmode={} is not supported by the coordinator PostgreSQL client: use sslmode=require or sslmode=verify-full (TLS with certificate and hostname verification) or sslmode=disable (plaintext)",
                    sslmode.expect("matched above").as_str()
                )));
            }
            Some(
                PostgresSslMode::Require | PostgresSslMode::VerifyCa | PostgresSslMode::VerifyFull,
            ) => {
                let connector = Self::tls_connector(ca_cert)?;
                Some(MakeTlsConnector::new(connector))
            }
            Some(PostgresSslMode::Disable) | None => None,
        };
        if ca_cert.is_some() && tls.is_none() {
            return Err(CoordinatorError::InvalidInput(
                "a PostgreSQL CA certificate was provided but the URL does not enable TLS: use sslmode=require, verify-ca or verify-full".into(),
            ));
        }
        let url = match sslmode {
            Some(mode) => normalize_sslmode_url(database_url, mode),
            None => database_url.to_string(),
        };
        let mut client = match &tls {
            Some(make_tls) => Client::connect(&url, make_tls.clone())
                .map_err(|error| internal("connect with TLS", error))?,
            None => Client::connect(&url, NoTls).map_err(|error| internal("connect", error))?,
        };
        bootstrap(&mut client)?;
        Ok(Self {
            url,
            quota,
            pool: Mutex::new(vec![client]),
            tls,
        })
    }

    fn connect_pooled(&self) -> Result<Client> {
        match &self.tls {
            Some(make_tls) => Client::connect(&self.url, make_tls.clone())
                .map_err(|error| internal("connect with TLS", error)),
            None => Client::connect(&self.url, NoTls).map_err(|error| internal("connect", error)),
        }
    }

    fn with_client<T>(&self, operation: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        let pooled = self
            .pool
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        let mut client = match pooled {
            Some(client) => client,
            None => self.connect_pooled()?,
        };
        match operation(&mut client) {
            Ok(value) => {
                if !client.is_closed() {
                    self.pool
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(client);
                }
                Ok(value)
            }
            Err(error) => Err(error),
        }
    }

    fn with_tx<T>(&self, operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
        self.with_transaction(|tx| Ok((true, operation(tx)?)))
    }

    /// Run `operation` inside a transaction and commit only when it reports
    /// success. Used where a rejected request must not persist partial writes
    /// (shared rate limiting rolls back its own increments on rejection).
    fn with_transaction<T>(
        &self,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<(bool, T)>,
    ) -> Result<T> {
        self.with_client(|client| {
            let mut transaction = client
                .transaction()
                .map_err(|error| internal("begin transaction", error))?;
            let (commit, value) = operation(&mut transaction)?;
            if commit {
                transaction
                    .commit()
                    .map_err(|error| internal("commit transaction", error))?;
            } else {
                transaction
                    .rollback()
                    .map_err(|error| internal("rollback transaction", error))?;
            }
            Ok(value)
        })
    }
}

impl Backend for PostgresBackend {
    fn register_worker(
        &self,
        worker_id: &str,
        capabilities: WorkerCapabilities,
        allowed_tenants: Vec<String>,
        now: u64,
    ) -> Result<WorkerRecord> {
        validate_worker_registration(worker_id, &capabilities, &allowed_tenants)?;
        let capabilities_json = serde_json::to_value(&capabilities)
            .map_err(|error| internal("encode capabilities", error))?;
        let now_i = to_i64(now);
        self.with_client(|client| {
            client
                .execute(
                    "INSERT INTO lingopack_workers (worker_id, capabilities, allowed_tenants, last_heartbeat_ms, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, $4, $4) ON CONFLICT (worker_id) DO UPDATE SET capabilities = EXCLUDED.capabilities, allowed_tenants = EXCLUDED.allowed_tenants, last_heartbeat_ms = EXCLUDED.last_heartbeat_ms, updated_at_ms = EXCLUDED.updated_at_ms",
                    &[&worker_id, &capabilities_json, &allowed_tenants, &now_i],
                )
                .map_err(|error| internal("register worker", error))?;
            Ok(WorkerRecord {
                worker_id: worker_id.to_string(),
                capabilities: capabilities.clone(),
                last_heartbeat_ms: now,
                allowed_tenants: allowed_tenants.clone(),
            })
        })
    }

    fn heartbeat(&self, worker_id: &str, now: u64) -> Result<WorkerRecord> {
        let now_i = to_i64(now);
        self.with_client(|client| {
            let row = client
                .query_opt(
                    "UPDATE lingopack_workers SET last_heartbeat_ms = $2, updated_at_ms = $2 WHERE worker_id = $1 RETURNING worker_id, capabilities, allowed_tenants, last_heartbeat_ms",
                    &[&worker_id, &now_i],
                )
                .map_err(|error| internal("heartbeat worker", error))?;
            match row {
                Some(row) => row_worker(&row),
                None => Err(CoordinatorError::NotFound(format!(
                    "unknown worker '{worker_id}'"
                ))),
            }
        })
    }

    fn submit_job(&self, request: JobRequest, now: u64) -> Result<JobRecord> {
        validate_job_request(&request)?;
        self.expire_leases(now)?;
        let now_i = to_i64(now);
        self.with_tx(|tx| {
            lock_tenant(tx, &request.tenant_id)?;
            let existing = tx
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                    &[&request.execution_id],
                )
                .map_err(|error| internal("submit lookup", error))?;
            if let Some(row) = existing {
                let existing: JobRecord = row_job(&row)?;
                if existing.request == request {
                    return Ok(existing);
                }
                return Err(CoordinatorError::Conflict(
                    "execution_id already exists with a different request".into(),
                ));
            }
            let bound = tx
                .query_opt(
                    "SELECT execution_id FROM lingopack_jobs WHERE tenant_id = $1 AND idempotency_key = $2",
                    &[&request.tenant_id, &request.idempotency_key],
                )
                .map_err(|error| internal("submit idempotency lookup", error))?;
            if let Some(row) = bound {
                let existing_id: String = row.get(0);
                if existing_id != request.execution_id {
                    return Err(CoordinatorError::Conflict(
                        "idempotency_key is already bound to another execution_id".into(),
                    ));
                }
            }
            let active: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM lingopack_jobs WHERE tenant_id = $1 AND status IN ('queued', 'leased')",
                    &[&request.tenant_id],
                )
                .map_err(|error| internal("submit quota count", error))?
                .get(0);
            let tenant_quota = self.quota.for_tenant(&request.tenant_id);
            if tenant_quota.max_queue_depth > 0
                && active >= i64::from(tenant_quota.max_queue_depth)
            {
                return Err(CoordinatorError::QuotaExceeded(format!(
                    "tenant max_queue_depth quota exceeded ({})",
                    tenant_quota.max_queue_depth
                )));
            }
            crate::quota::validate_job_quota(&request, &tenant_quota)?;
            let record = JobRecord {
                request: request.clone(),
                status: JobStatus::Queued,
                attempts: 0,
                lease_generation: 0,
                lease: None,
                last_lease: None,
                result: None,
                last_error: None,
                created_at_ms: now,
                updated_at_ms: now,
            };
            let job_json =
                serde_json::to_value(&record).map_err(|error| internal("encode job", error))?;
            let inserted = tx
                .execute(
                    "INSERT INTO lingopack_jobs (execution_id, tenant_id, idempotency_key, status, lease_generation, lease_worker_id, lease_expires_at_ms, job_json, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'queued', 0, NULL, NULL, $4, $5, $5) ON CONFLICT (execution_id) DO NOTHING",
                    &[
                        &request.execution_id,
                        &request.tenant_id,
                        &request.idempotency_key,
                        &job_json,
                        &now_i,
                    ],
                )
                .map_err(|error| internal("insert job", error))?;
            if inserted == 0 {
                let row = tx
                    .query_opt(
                        "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                        &[&request.execution_id],
                    )
                    .map_err(|error| internal("submit conflict lookup", error))?;
                let Some(row) = row else {
                    return Err(CoordinatorError::Conflict(
                        "job conflicts with an existing idempotency key".into(),
                    ));
                };
                let existing: JobRecord = row_job(&row)?;
                if existing.request == request {
                    return Ok(existing);
                }
                return Err(CoordinatorError::Conflict(
                    "execution_id already exists with a different request".into(),
                ));
            }
            Ok(record)
        })
    }

    fn get_job(&self, execution_id: &str) -> Result<Option<JobRecord>> {
        self.with_client(|client| {
            let row = client
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                    &[&execution_id],
                )
                .map_err(|error| internal("get job", error))?;
            match row {
                Some(row) => Ok(Some(row_job(&row)?)),
                None => Ok(None),
            }
        })
    }

    fn list_workers(&self) -> Result<Vec<WorkerRecord>> {
        self.with_client(|client| {
            let rows = client
                .query(
                    "SELECT worker_id, capabilities, allowed_tenants, last_heartbeat_ms FROM lingopack_workers ORDER BY worker_id",
                    &[],
                )
                .map_err(|error| internal("list workers", error))?;
            rows.iter().map(row_worker).collect()
        })
    }

    fn cancel_job(&self, execution_id: &str, now: u64) -> Result<JobRecord> {
        self.expire_leases(now)?;
        self.with_tx(|tx| {
            let Some(row) = tx
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                    &[&execution_id],
                )
                .map_err(|error| internal("cancel lookup", error))?
            else {
                return Err(CoordinatorError::NotFound("job not found".into()));
            };
            let peek: JobRecord = row_job(&row)?;
            lock_tenant(tx, &peek.request.tenant_id)?;
            let row = tx
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1 FOR UPDATE",
                    &[&execution_id],
                )
                .map_err(|error| internal("cancel lock", error))?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            let mut job: JobRecord = row_job(&row)?;
            if apply_cancel(&mut job, now) {
                update_job(tx, &job)?;
            }
            Ok(job)
        })
    }

    fn expire_leases(&self, now: u64) -> Result<()> {
        let now_i = to_i64(now);
        self.with_tx(|tx| {
            let rows = tx
                .query(
                    "SELECT DISTINCT tenant_id FROM lingopack_jobs WHERE status = 'leased' AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms <= $1",
                    &[&now_i],
                )
                .map_err(|error| internal("expire scan", error))?;
            let mut tenants: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
            tenants.sort();
            tenants.dedup();
            lock_tenants(tx, &tenants)?;
            for tenant in &tenants {
                let rows = tx
                    .query(
                        "SELECT job_json FROM lingopack_jobs WHERE tenant_id = $1 AND status = 'leased' AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms <= $2 FOR UPDATE",
                        &[tenant, &now_i],
                    )
                    .map_err(|error| internal("expire lock", error))?;
                for row in rows {
                    let mut job: JobRecord = row_job(&row)?;
                    if expire_job_if_due(&mut job, now) {
                        update_job(tx, &job)?;
                    }
                }
            }
            let now_secs = to_i64(now / 1000);
            tx.execute(
                "DELETE FROM lingopack_used_jtis WHERE expires_at_secs < $1",
                &[&now_secs],
            )
            .map_err(|error| internal("expire jtis", error))?;
            let prune_before = to_i64(now.saturating_sub(RATE_LIMIT_RETENTION_MS));
            tx.execute(
                "DELETE FROM lingopack_rate_limits WHERE window_start < $1",
                &[&prune_before],
            )
            .map_err(|error| internal("prune rate limits", error))?;
            Ok(())
        })
    }

    fn lease_next(
        &self,
        worker_id: &str,
        lease_ms: u64,
        allowed_tenants: Option<&[String]>,
        now: u64,
    ) -> Result<Option<LeaseGrant>> {
        if lease_ms == 0 {
            return Err(CoordinatorError::InvalidInput(
                "lease_ms must be positive".into(),
            ));
        }
        self.expire_leases(now)?;
        let pre_worker = self.with_client(|client| {
            let row = client
                .query_opt(
                    "SELECT worker_id, capabilities, allowed_tenants, last_heartbeat_ms FROM lingopack_workers WHERE worker_id = $1",
                    &[&worker_id],
                )
                .map_err(|error| internal("load worker", error))?;
            match row {
                Some(row) => row_worker(&row),
                None => Err(CoordinatorError::NotFound(format!(
                    "unknown worker '{worker_id}'"
                ))),
            }
        })?;
        if now.saturating_sub(pre_worker.last_heartbeat_ms) > WORKER_HEARTBEAT_TIMEOUT_MS {
            return Err(CoordinatorError::Conflict(
                "worker heartbeat is stale".into(),
            ));
        }
        let mut locked_tenants = pre_worker.allowed_tenants.clone();
        locked_tenants.sort();
        locked_tenants.dedup();
        self.with_tx(|tx| {
            for tenant in &locked_tenants {
                lock_tenant(tx, tenant)?;
            }
            let row = tx
                .query_opt(
                    "SELECT worker_id, capabilities, allowed_tenants, last_heartbeat_ms FROM lingopack_workers WHERE worker_id = $1",
                    &[&worker_id],
                )
                .map_err(|error| internal("reload worker", error))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let mut worker = row_worker(&row)?;
            if now.saturating_sub(worker.last_heartbeat_ms) > WORKER_HEARTBEAT_TIMEOUT_MS {
                return Err(CoordinatorError::Conflict(
                    "worker heartbeat is stale".into(),
                ));
            }
            if let Some(filter) = allowed_tenants {
                worker
                    .allowed_tenants
                    .retain(|tenant| filter.iter().any(|allowed| allowed == tenant));
            }
            if worker.allowed_tenants.is_empty() {
                return Ok(None);
            }
            for tenant in &worker.allowed_tenants {
                if !locked_tenants.iter().any(|locked| locked == tenant) {
                    lock_tenant(tx, tenant)?;
                }
            }
            let job_rows = tx
                .query(
                    "SELECT job_json FROM lingopack_jobs WHERE status IN ('queued', 'leased') ORDER BY execution_id",
                    &[],
                )
                .map_err(|error| internal("lease scan", error))?;
            let jobs: Vec<JobRecord> = job_rows
                .iter()
                .map(row_job)
                .collect::<Result<Vec<JobRecord>>>()?;
            let job_refs: Vec<&JobRecord> = jobs.iter().collect();
            if active_worker_jobs(&job_refs, worker_id) >= worker.capabilities.max_concurrency {
                return Ok(None);
            }
            let worker_rows = tx
                .query(
                    "SELECT worker_id, capabilities, allowed_tenants, last_heartbeat_ms FROM lingopack_workers",
                    &[],
                )
                .map_err(|error| internal("lease workers", error))?;
            let workers: Vec<WorkerRecord> = worker_rows
                .iter()
                .map(row_worker)
                .collect::<Result<Vec<WorkerRecord>>>()?;
            let worker_refs: Vec<&WorkerRecord> = workers.iter().collect();
            let chosen_id = choose_lease_candidate(
                &worker,
                &worker_refs,
                &job_refs,
                now,
                &self.quota,
            )
            .map(|job| job.request.execution_id.clone());
            let Some(execution_id) = chosen_id else {
                return Ok(None);
            };
            let row = tx
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1 FOR UPDATE",
                    &[&execution_id],
                )
                .map_err(|error| internal("lease lock", error))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let mut job: JobRecord = row_job(&row)?;
            if job.status != JobStatus::Queued {
                return Ok(None);
            }
            let grant = grant_lease(&mut job, worker_id, lease_ms, now);
            update_job(tx, &job)?;
            Ok(Some(grant))
        })
    }

    fn renew_lease(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        lease_ms: u64,
        now: u64,
    ) -> Result<u64> {
        if lease_ms == 0 {
            return Err(CoordinatorError::InvalidInput(
                "lease_ms must be positive".into(),
            ));
        }
        self.expire_leases(now)?;
        let outcome = self.with_tx(|tx| -> Result<std::result::Result<u64, CoordinatorError>> {
            let Some(row) = tx
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                    &[&execution_id],
                )
                .map_err(|error| internal("renew lookup", error))?
            else {
                return Ok(Err(CoordinatorError::NotFound("job not found".into())));
            };
            let peek: JobRecord = row_job(&row)?;
            lock_tenant(tx, &peek.request.tenant_id)?;
            let worker_row = tx
                .query_opt(
                    "SELECT 1 FROM lingopack_workers WHERE worker_id = $1",
                    &[&worker_id],
                )
                .map_err(|error| internal("renew worker lookup", error))?;
            if worker_row.is_none() {
                return Ok(Err(CoordinatorError::NotFound(format!(
                    "unknown worker '{worker_id}'"
                ))));
            }
            let row = tx
                .query_opt(
                    "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1 FOR UPDATE",
                    &[&execution_id],
                )
                .map_err(|error| internal("renew lock", error))?
                .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
            let mut job: JobRecord = row_job(&row)?;
            let tenant_quota = self.quota.for_tenant(&job.request.tenant_id);
            let result = apply_renew(
                &mut job,
                worker_id,
                attempt,
                lease_generation,
                lease_ms,
                now,
                &tenant_quota,
            );
            match &result {
                Ok(_) | Err(CoordinatorError::QuotaExceeded(_)) => update_job(tx, &job)?,
                _ => {}
            }
            if result.is_ok() {
                tx.execute(
                    "UPDATE lingopack_workers SET last_heartbeat_ms = $2, updated_at_ms = $2 WHERE worker_id = $1",
                    &[&worker_id, &to_i64(now)],
                )
                .map_err(|error| internal("renew heartbeat", error))?;
            }
            Ok(result)
        })?;
        outcome
    }

    fn complete_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_generation: u64,
        result: JobResult,
        now: u64,
    ) -> Result<JobRecord> {
        self.expire_leases(now)?;
        self.with_tx(
            |tx| -> Result<std::result::Result<JobRecord, CoordinatorError>> {
                let Some(row) = tx
                    .query_opt(
                        "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                        &[&execution_id],
                    )
                    .map_err(|error| internal("complete lookup", error))?
                else {
                    return Ok(Err(CoordinatorError::NotFound("job not found".into())));
                };
                let peek: JobRecord = row_job(&row)?;
                lock_tenant(tx, &peek.request.tenant_id)?;
                let row = tx
                    .query_opt(
                        "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1 FOR UPDATE",
                        &[&execution_id],
                    )
                    .map_err(|error| internal("complete lock", error))?
                    .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
                let mut job: JobRecord = row_job(&row)?;
                let tenant_quota = self.quota.for_tenant(&job.request.tenant_id);
                let outcome = apply_complete(
                    &mut job,
                    worker_id,
                    attempt,
                    lease_generation,
                    result,
                    now,
                    &tenant_quota,
                );
                match &outcome {
                    Ok(()) | Err(CoordinatorError::QuotaExceeded(_)) => update_job(tx, &job)?,
                    _ => {}
                }
                match outcome {
                    Ok(()) => Ok(Ok(job)),
                    Err(error) => Ok(Err(error)),
                }
            },
        )?
    }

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
    ) -> Result<JobRecord> {
        self.expire_leases(now)?;
        self.with_tx(
            |tx| -> Result<std::result::Result<JobRecord, CoordinatorError>> {
                let Some(row) = tx
                    .query_opt(
                        "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1",
                        &[&execution_id],
                    )
                    .map_err(|error| internal("fail lookup", error))?
                else {
                    return Ok(Err(CoordinatorError::NotFound("job not found".into())));
                };
                let peek: JobRecord = row_job(&row)?;
                lock_tenant(tx, &peek.request.tenant_id)?;
                let row = tx
                    .query_opt(
                        "SELECT job_json FROM lingopack_jobs WHERE execution_id = $1 FOR UPDATE",
                        &[&execution_id],
                    )
                    .map_err(|error| internal("fail lock", error))?
                    .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
                let mut job: JobRecord = row_job(&row)?;
                let outcome = apply_fail(
                    &mut job,
                    worker_id,
                    attempt,
                    lease_generation,
                    retryable,
                    error,
                    now,
                );
                if outcome.is_ok() {
                    update_job(tx, &job)?;
                }
                match outcome {
                    Ok(()) => Ok(Ok(job)),
                    Err(error) => Ok(Err(error)),
                }
            },
        )?
    }

    fn consume_jti(&self, jti: &str, expires_at_secs: u64, now_ms: u64) -> Result<bool> {
        let now_secs = to_i64(now_ms / 1000);
        self.with_client(|client| {
            client
                .execute(
                    "DELETE FROM lingopack_used_jtis WHERE expires_at_secs < $1",
                    &[&now_secs],
                )
                .map_err(|error| internal("prune jtis", error))?;
            let inserted = client
                .execute(
                    "INSERT INTO lingopack_used_jtis (jti, expires_at_secs, used_at_ms) VALUES ($1, $2, $3) ON CONFLICT (jti) DO NOTHING",
                    &[&jti, &to_i64(expires_at_secs), &to_i64(now_ms)],
                )
                .map_err(|error| internal("record jti", error))?;
            Ok(inserted == 1)
        })
    }

    fn rate_limit_check(
        &self,
        keys: &[String],
        max_requests: u32,
        window_seconds: u64,
        now_ms: u64,
    ) -> Result<Option<u64>> {
        if max_requests == 0 || window_seconds == 0 || keys.is_empty() {
            return Ok(None);
        }
        let window_ms = window_seconds.saturating_mul(1000);
        // Epoch-anchored windows so every coordinator instance agrees on the
        // bucket boundaries without coordination.
        let window_start = (now_ms / window_ms) * window_ms;
        let window_start_i = to_i64(window_start);
        self.with_transaction(|tx| {
            let mut retry_after_secs: Option<u64> = None;
            for key in keys {
                let row = tx
                    .query_one(
                        "INSERT INTO lingopack_rate_limits (key, window_start, count) \
                         VALUES ($1, $2, 1) \
                         ON CONFLICT (key) DO UPDATE SET \
                           count = CASE WHEN lingopack_rate_limits.window_start = $2 \
                                        THEN lingopack_rate_limits.count + 1 ELSE 1 END, \
                           window_start = $2 \
                         RETURNING count",
                        &[key, &window_start_i],
                    )
                    .map_err(|error| internal("rate limit upsert", error))?;
                let count: i64 = row.get(0);
                if count > i64::from(max_requests) {
                    let wait_ms = window_start
                        .saturating_add(window_ms)
                        .saturating_sub(now_ms)
                        .max(1);
                    let wait_secs = wait_ms.div_ceil(1000).max(1);
                    retry_after_secs =
                        Some(retry_after_secs.map_or(wait_secs, |current| current.min(wait_secs)));
                }
            }
            // All keys were within their limits: keep the increments.
            // Otherwise roll the rejected request's increments back so
            // rejected traffic cannot exhaust other buckets.
            Ok((retry_after_secs.is_none(), retry_after_secs))
        })
    }

    fn quota_config(&self) -> &QuotaConfig {
        &self.quota
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sslmode_parsing_is_case_insensitive_and_exact() {
        assert_eq!(postgres_sslmode("postgres://host/db").unwrap(), None);
        assert_eq!(
            postgres_sslmode("postgres://host/db?sslmode=disable").unwrap(),
            Some(PostgresSslMode::Disable)
        );
        assert_eq!(
            postgres_sslmode("postgres://host/db?connect_timeout=5&sslmode=Require").unwrap(),
            Some(PostgresSslMode::Require)
        );
        assert_eq!(
            postgres_sslmode("postgres://host/db?sslmode=verify-ca").unwrap(),
            Some(PostgresSslMode::VerifyCa)
        );
        assert_eq!(
            postgres_sslmode("postgres://host/db?sslmode=verify-full").unwrap(),
            Some(PostgresSslMode::VerifyFull)
        );
        assert_eq!(
            postgres_sslmode("postgres://host/db?sslmode=prefer").unwrap(),
            Some(PostgresSslMode::Prefer)
        );
        assert_eq!(
            postgres_sslmode("postgres://host/db?sslmode=allow").unwrap(),
            Some(PostgresSslMode::Allow)
        );
        assert!(
            postgres_sslmode("postgres://host/db?sslmode=invented").is_err(),
            "unknown sslmode values must fail closed"
        );
        // The sslmode key must win over similarly named parameters.
        assert_eq!(
            postgres_sslmode("postgres://host/db?require_ssl=true&sslmode=verify-full").unwrap(),
            Some(PostgresSslMode::VerifyFull)
        );
    }

    #[test]
    fn sslmode_url_rewrite_keeps_other_parameters() {
        let url =
            "postgres://user@db.internal:5432/lingopack?sslmode=verify-full&connect_timeout=5";
        let rewritten = normalize_sslmode_url(url, PostgresSslMode::VerifyFull);
        assert_eq!(
            rewritten,
            "postgres://user@db.internal:5432/lingopack?sslmode=require&connect_timeout=5"
        );
        assert_eq!(
            normalize_sslmode_url(
                "postgres://db/lingopack?sslmode=require",
                PostgresSslMode::Require
            ),
            "postgres://db/lingopack?sslmode=require"
        );
        assert_eq!(
            normalize_sslmode_url(
                "postgres://db/lingopack?sslmode=disable",
                PostgresSslMode::Disable
            ),
            "postgres://db/lingopack?sslmode=disable"
        );
        assert_eq!(
            normalize_sslmode_url("postgres://db/lingopack", PostgresSslMode::Disable),
            "postgres://db/lingopack"
        );
    }
}
