//! Lease-based distributed build coordinator.
//!
//! The coordinator owns job queues, worker registrations, lease expiry,
//! cache-aware placement, cancellation, and idempotent result publication.
//! It is deliberately transport-agnostic in its core state machine; the
//! binary exposes a small JSON/HTTP protocol.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};

pub mod cli;

pub const WORKER_HEARTBEAT_TIMEOUT_MS: u64 = 30_000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerRecord {
    pub worker_id: String,
    pub capabilities: WorkerCapabilities,
    pub last_heartbeat_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobRequest {
    pub execution_id: String,
    pub idempotency_key: String,
    pub project_path: String,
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub worker_id: String,
    pub attempt: u32,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRecord {
    pub request: JobRequest,
    pub status: JobStatus,
    pub attempts: u32,
    pub lease: Option<Lease>,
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
    pub lease_expires_at_ms: u64,
}

#[derive(Default)]
struct State {
    workers: BTreeMap<String, WorkerRecord>,
    jobs: BTreeMap<String, JobRecord>,
    idempotency: BTreeMap<String, String>,
}

pub struct Coordinator {
    state: Mutex<State>,
}

impl Default for Coordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl Coordinator {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn register_worker(
        &self,
        worker_id: &str,
        capabilities: WorkerCapabilities,
        now: Option<u64>,
    ) -> Result<WorkerRecord> {
        if worker_id.trim().is_empty() || capabilities.architecture.trim().is_empty() {
            return Err(LingoPackError::InvalidInput(
                "worker id and architecture are required".into(),
            ));
        }
        if capabilities.cpu_millis == 0
            || capabilities.memory_mib == 0
            || capabilities.max_concurrency == 0
        {
            return Err(LingoPackError::InvalidInput(
                "worker capabilities must be positive".into(),
            ));
        }
        let record = WorkerRecord {
            worker_id: worker_id.to_string(),
            capabilities,
            last_heartbeat_ms: now.unwrap_or_else(now_ms),
        };
        self.lock()
            .workers
            .insert(worker_id.to_string(), record.clone());
        Ok(record)
    }

    pub fn heartbeat(&self, worker_id: &str, now: Option<u64>) -> Result<WorkerRecord> {
        let mut state = self.lock();
        let worker = state
            .workers
            .get_mut(worker_id)
            .ok_or_else(|| LingoPackError::InvalidInput(format!("unknown worker '{worker_id}'")))?;
        worker.last_heartbeat_ms = now.unwrap_or_else(now_ms);
        Ok(worker.clone())
    }

    pub fn submit_job(&self, request: JobRequest, now: Option<u64>) -> Result<JobRecord> {
        if request.execution_id.trim().is_empty()
            || request.idempotency_key.trim().is_empty()
            || request.project_path.trim().is_empty()
        {
            return Err(LingoPackError::InvalidInput(
                "execution_id, idempotency_key and project_path are required".into(),
            ));
        }
        if request.cpu_millis == 0 || request.memory_mib == 0 || request.max_attempts == 0 {
            return Err(LingoPackError::InvalidInput(
                "job resources and max_attempts must be positive".into(),
            ));
        }
        let mut state = self.lock();
        let now = now.unwrap_or_else(now_ms);
        Self::expire_locked(&mut state, now);
        if let Some(existing) = state.jobs.get(&request.execution_id) {
            if existing.request.idempotency_key == request.idempotency_key
                && existing.request.project_path == request.project_path
                && existing.request.arguments == request.arguments
            {
                return Ok(existing.clone());
            }
            return Err(LingoPackError::InvalidInput(
                "execution_id already exists with different request".into(),
            ));
        }
        if let Some(existing_id) = state.idempotency.get(&request.idempotency_key) {
            if existing_id != &request.execution_id {
                return Err(LingoPackError::InvalidInput(
                    "idempotency_key is already bound to another execution_id".into(),
                ));
            }
        }
        let record = JobRecord {
            request: request.clone(),
            status: JobStatus::Queued,
            attempts: 0,
            lease: None,
            result: None,
            last_error: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        state.idempotency.insert(
            request.idempotency_key.clone(),
            request.execution_id.clone(),
        );
        state
            .jobs
            .insert(request.execution_id.clone(), record.clone());
        Ok(record)
    }

    pub fn get_job(&self, execution_id: &str) -> Option<JobRecord> {
        self.lock().jobs.get(execution_id).cloned()
    }

    pub fn list_workers(&self) -> Vec<WorkerRecord> {
        self.lock().workers.values().cloned().collect()
    }

    pub fn cancel_job(&self, execution_id: &str, now: Option<u64>) -> Result<JobRecord> {
        let mut state = self.lock();
        let now = now.unwrap_or_else(now_ms);
        Self::expire_locked(&mut state, now);
        let job = state
            .jobs
            .get_mut(execution_id)
            .ok_or_else(|| LingoPackError::InvalidInput("job not found".into()))?;
        if matches!(
            job.status,
            JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
        ) {
            return Ok(job.clone());
        }
        job.status = JobStatus::Cancelled;
        job.lease = None;
        job.updated_at_ms = now;
        Ok(job.clone())
    }

    fn expire_locked(state: &mut State, now: u64) {
        for job in state.jobs.values_mut() {
            if job.status == JobStatus::Leased {
                if let Some(lease) = &job.lease {
                    if lease.expires_at_ms <= now {
                        job.lease = None;
                        job.updated_at_ms = now;
                        if job.attempts < job.request.max_attempts {
                            job.status = JobStatus::Queued;
                            job.last_error = Some("lease expired".into());
                        } else {
                            job.status = JobStatus::Failed;
                            job.last_error = Some("lease expired after maximum attempts".into());
                        }
                    }
                }
            }
        }
    }

    pub fn expire_leases(&self, now: Option<u64>) {
        let mut state = self.lock();
        Self::expire_locked(&mut state, now.unwrap_or_else(now_ms));
    }

    fn active_worker_jobs(state: &State, worker_id: &str) -> u32 {
        state
            .jobs
            .values()
            .filter(|job| {
                job.status == JobStatus::Leased
                    && job.lease.as_ref().is_some_and(|l| l.worker_id == worker_id)
            })
            .count() as u32
    }

    fn worker_eligible(
        worker: &WorkerRecord,
        request: &JobRequest,
        now: u64,
        state: &State,
    ) -> bool {
        let caps = &worker.capabilities;
        if now.saturating_sub(worker.last_heartbeat_ms) > WORKER_HEARTBEAT_TIMEOUT_MS {
            return false;
        }
        if let Some(arch) = &request.architecture {
            if !arch.eq_ignore_ascii_case(&caps.architecture) && !arch.eq_ignore_ascii_case("any") {
                return false;
            }
        }
        if request.cpu_millis > caps.cpu_millis
            || request.memory_mib > caps.memory_mib
            || request.disk_mib > caps.disk_mib
        {
            return false;
        }
        if let Some(target) = &request.target_worker {
            if target != &worker.worker_id {
                return false;
            }
        }
        Self::active_worker_jobs(state, &worker.worker_id) < caps.max_concurrency
    }

    fn placement_score(worker: &WorkerRecord, request: &JobRequest, state: &State) -> i64 {
        let mut score = 0i64;
        if let Some(project) = &request.cache_project {
            if worker
                .capabilities
                .cache_projects
                .iter()
                .any(|p| p == project)
            {
                score += 100;
            }
        }
        let free = worker
            .capabilities
            .max_concurrency
            .saturating_sub(Self::active_worker_jobs(state, &worker.worker_id))
            as i64;
        score += free * 5;
        score - Self::active_worker_jobs(state, &worker.worker_id) as i64
    }

    pub fn lease_next(
        &self,
        worker_id: &str,
        lease_ms: u64,
        now: Option<u64>,
    ) -> Result<Option<LeaseGrant>> {
        if lease_ms == 0 {
            return Err(LingoPackError::InvalidInput(
                "lease_ms must be positive".into(),
            ));
        }
        let mut state = self.lock();
        let now = now.unwrap_or_else(now_ms);
        Self::expire_locked(&mut state, now);
        let worker = state
            .workers
            .get(worker_id)
            .ok_or_else(|| LingoPackError::InvalidInput(format!("unknown worker '{worker_id}'")))?
            .clone();
        if now.saturating_sub(worker.last_heartbeat_ms) > WORKER_HEARTBEAT_TIMEOUT_MS {
            return Err(LingoPackError::InvalidInput(
                "worker heartbeat is stale".into(),
            ));
        }
        if Self::active_worker_jobs(&state, worker_id) >= worker.capabilities.max_concurrency {
            return Ok(None);
        }
        let mut chosen: Option<JobRequest> = None;
        for job in state.jobs.values() {
            if job.status != JobStatus::Queued {
                continue;
            }
            if !Self::worker_eligible(&worker, &job.request, now, &state) {
                continue;
            }
            let best = state
                .workers
                .values()
                .filter(|w| Self::worker_eligible(w, &job.request, now, &state))
                .map(|w| Self::placement_score(w, &job.request, &state))
                .max();
            let own = Self::placement_score(&worker, &job.request, &state);
            if best.is_none_or(|b| own >= b) {
                chosen = Some(job.request.clone());
                break;
            }
        }
        let Some(request) = chosen else {
            return Ok(None);
        };
        let expires_at_ms = now.saturating_add(lease_ms);
        let job = state
            .jobs
            .get_mut(&request.execution_id)
            .expect("checked above");
        job.attempts = job.attempts.saturating_add(1);
        job.status = JobStatus::Leased;
        job.lease = Some(Lease {
            worker_id: worker_id.to_string(),
            attempt: job.attempts,
            expires_at_ms,
        });
        job.updated_at_ms = now;
        Ok(Some(LeaseGrant {
            job: job.clone(),
            worker_id: worker_id.to_string(),
            attempt: job.attempts,
            lease_expires_at_ms: expires_at_ms,
        }))
    }

    pub fn renew_lease(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        lease_ms: u64,
        now: Option<u64>,
    ) -> Result<u64> {
        if lease_ms == 0 {
            return Err(LingoPackError::InvalidInput(
                "lease_ms must be positive".into(),
            ));
        }
        let mut state = self.lock();
        let now = now.unwrap_or_else(now_ms);
        Self::expire_locked(&mut state, now);
        if let Some(worker) = state.workers.get_mut(worker_id) {
            worker.last_heartbeat_ms = now;
        } else {
            return Err(LingoPackError::InvalidInput("unknown worker".into()));
        }
        let job = state
            .jobs
            .get_mut(execution_id)
            .ok_or_else(|| LingoPackError::InvalidInput("job not found".into()))?;
        if job.status == JobStatus::Cancelled {
            return Err(LingoPackError::InvalidInput("job was cancelled".into()));
        }
        let Some(lease) = &mut job.lease else {
            return Err(LingoPackError::InvalidInput(
                "job has no active lease".into(),
            ));
        };
        if lease.worker_id != worker_id
            || lease.attempt != attempt
            || job.status != JobStatus::Leased
        {
            return Err(LingoPackError::InvalidInput(
                "lease is not owned by this worker/attempt".into(),
            ));
        }
        lease.expires_at_ms = now.saturating_add(lease_ms);
        job.updated_at_ms = now;
        Ok(lease.expires_at_ms)
    }

    pub fn complete_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        result: JobResult,
        now: Option<u64>,
    ) -> Result<JobRecord> {
        if result.result_digest.trim().is_empty() {
            return Err(LingoPackError::InvalidInput(
                "result_digest is required".into(),
            ));
        }
        let mut state = self.lock();
        let now = now.unwrap_or_else(now_ms);
        Self::expire_locked(&mut state, now);
        let job = state
            .jobs
            .get_mut(execution_id)
            .ok_or_else(|| LingoPackError::InvalidInput("job not found".into()))?;
        if job.status == JobStatus::Succeeded {
            if job.result.as_ref().map(|r| &r.result_digest) == Some(&result.result_digest) {
                return Ok(job.clone());
            }
            return Err(LingoPackError::InvalidInput(
                "job already succeeded with a different immutable result".into(),
            ));
        }
        if job.status == JobStatus::Cancelled {
            return Err(LingoPackError::InvalidInput("job was cancelled".into()));
        }
        let Some(lease) = &job.lease else {
            return Err(LingoPackError::InvalidInput(
                "job has no active lease".into(),
            ));
        };
        if lease.worker_id != worker_id
            || lease.attempt != attempt
            || job.status != JobStatus::Leased
        {
            return Err(LingoPackError::InvalidInput(
                "stale or mismatched lease".into(),
            ));
        }
        job.status = JobStatus::Succeeded;
        job.result = Some(result);
        job.lease = None;
        job.last_error = None;
        job.updated_at_ms = now;
        Ok(job.clone())
    }

    pub fn fail_job(
        &self,
        worker_id: &str,
        execution_id: &str,
        attempt: u32,
        retryable: bool,
        error: &str,
        now: Option<u64>,
    ) -> Result<JobRecord> {
        let mut state = self.lock();
        let now = now.unwrap_or_else(now_ms);
        Self::expire_locked(&mut state, now);
        let job = state
            .jobs
            .get_mut(execution_id)
            .ok_or_else(|| LingoPackError::InvalidInput("job not found".into()))?;
        if matches!(job.status, JobStatus::Succeeded | JobStatus::Cancelled) {
            return Ok(job.clone());
        }
        let Some(lease) = &job.lease else {
            return Ok(job.clone());
        };
        if lease.worker_id != worker_id
            || lease.attempt != attempt
            || job.status != JobStatus::Leased
        {
            return Err(LingoPackError::InvalidInput(
                "stale or mismatched lease".into(),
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
        Ok(job.clone())
    }
}

/// Minimal JSON/HTTP server. Runs until the process exits.
pub fn serve(
    listener: std::net::TcpListener,
    coordinator: std::sync::Arc<Coordinator>,
) -> Result<()> {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let coordinator = coordinator.clone();
        std::thread::spawn(move || {
            let _ = handle_http(&mut stream, &coordinator);
        });
    }
    Ok(())
}

fn handle_http(stream: &mut std::net::TcpStream, coordinator: &Coordinator) -> Result<()> {
    use std::io::{Read, Write};
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let mut buffer = Vec::new();
    let mut temp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream
            .read(&mut temp)
            .map_err(|e| LingoPackError::Other(format!("http read failed: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&temp[..n]);
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buffer.len() > 1024 * 1024 {
            return Err(LingoPackError::InvalidInput("HTTP header too large".into()));
        }
    }
    let header = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = header.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while buffer.len() < header_end + content_length {
        let n = stream
            .read(&mut temp)
            .map_err(|e| LingoPackError::Other(format!("http body read failed: {e}")))?;
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&temp[..n]);
    }
    let body = &buffer[header_end..buffer.len().min(header_end + content_length)];
    let (status, payload) = route(&method, &path, body, coordinator);
    let body_text =
        serde_json::to_string(&payload).unwrap_or_else(|_| "{\"error\":\"serialization\"}".into());
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body_text.len(), body_text);
    stream.write_all(response.as_bytes()).ok();
    Ok(())
}

fn route(
    method: &str,
    path: &str,
    body: &[u8],
    coordinator: &Coordinator,
) -> (u16, serde_json::Value) {
    let path_only = path.split('?').next().unwrap_or(path);
    let segments: Vec<&str> = path_only.trim_matches('/').split('/').collect();
    let result: Result<serde_json::Value> = (|| match (method, segments.as_slice()) {
        ("GET", ["workers"]) => Ok(serde_json::to_value(coordinator.list_workers())?),
        ("POST", ["workers", "register"]) => {
            #[derive(Deserialize)]
            struct Req {
                worker_id: String,
                capabilities: WorkerCapabilities,
            }
            let req: Req = serde_json::from_slice(body)?;
            Ok(serde_json::to_value(coordinator.register_worker(
                &req.worker_id,
                req.capabilities,
                None,
            )?)?)
        }
        ("POST", ["workers", id, "heartbeat"]) => {
            Ok(serde_json::to_value(coordinator.heartbeat(id, None)?)?)
        }
        ("POST", ["workers", id, "lease"]) => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default = "lease_default")]
                lease_ms: u64,
            }
            fn lease_default() -> u64 {
                30_000
            }
            let req: Req = if body.is_empty() {
                Req { lease_ms: 30_000 }
            } else {
                serde_json::from_slice(body)?
            };
            Ok(serde_json::json!({ "lease": coordinator.lease_next(id, req.lease_ms, None)? }))
        }
        ("POST", ["jobs"]) => {
            let req: JobRequest = serde_json::from_slice(body)?;
            Ok(serde_json::to_value(coordinator.submit_job(req, None)?)?)
        }
        ("GET", ["jobs", id]) => coordinator
            .get_job(id)
            .map(|j| serde_json::to_value(j).unwrap())
            .ok_or_else(|| LingoPackError::InvalidInput("job not found".into())),
        ("POST", ["jobs", id, "cancel"]) => {
            Ok(serde_json::to_value(coordinator.cancel_job(id, None)?)?)
        }
        ("POST", ["jobs", id, "renew"]) => {
            #[derive(Deserialize)]
            struct Req {
                worker_id: String,
                attempt: u32,
                lease_ms: u64,
            }
            let req: Req = serde_json::from_slice(body)?;
            let expires =
                coordinator.renew_lease(&req.worker_id, id, req.attempt, req.lease_ms, None)?;
            Ok(serde_json::json!({"lease_expires_at_ms": expires}))
        }
        ("POST", ["jobs", id, "complete"]) => {
            #[derive(Deserialize)]
            struct Req {
                worker_id: String,
                attempt: u32,
                result: JobResult,
            }
            let req: Req = serde_json::from_slice(body)?;
            Ok(serde_json::to_value(coordinator.complete_job(
                &req.worker_id,
                id,
                req.attempt,
                req.result,
                None,
            )?)?)
        }
        ("POST", ["jobs", id, "fail"]) => {
            #[derive(Deserialize)]
            struct Req {
                worker_id: String,
                attempt: u32,
                retryable: bool,
                error: String,
            }
            let req: Req = serde_json::from_slice(body)?;
            Ok(serde_json::to_value(coordinator.fail_job(
                &req.worker_id,
                id,
                req.attempt,
                req.retryable,
                &req.error,
                None,
            )?)?)
        }
        _ => Err(LingoPackError::InvalidInput(format!(
            "unknown route {method} {path_only}"
        ))),
    })();
    match result {
        Ok(value) => (200, value),
        Err(error) => (400, serde_json::json!({"error": error.to_string()})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    #[test]
    fn lease_expiry_requeues_and_tracks_attempts() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let grant = c.lease_next("w1", 500, Some(1000)).unwrap().unwrap();
        assert_eq!(grant.attempt, 1);
        c.expire_leases(Some(1600));
        let record = c.get_job("e1").unwrap();
        assert_eq!(record.status, JobStatus::Queued);
        assert_eq!(record.attempts, 1);
        let grant = c.lease_next("w1", 500, Some(1600)).unwrap().unwrap();
        assert_eq!(grant.attempt, 2);
        c.expire_leases(Some(2200));
        assert_eq!(c.get_job("e1").unwrap().status, JobStatus::Failed);
    }
    #[test]
    fn completion_is_idempotent_and_rejects_stale_attempts() {
        let c = Coordinator::new();
        c.register_worker("w1", caps("arm64", &[]), Some(1000))
            .unwrap();
        c.submit_job(job("e1", None, None), Some(1000)).unwrap();
        let grant = c.lease_next("w1", 500, Some(1000)).unwrap().unwrap();
        let result = JobResult {
            result_digest: "sha256:abc".into(),
            artifact_digest: Some("sha256:def".into()),
            metadata: None,
        };
        let first = c
            .complete_job("w1", "e1", grant.attempt, result.clone(), Some(1100))
            .unwrap();
        assert_eq!(first.status, JobStatus::Succeeded);
        let second = c
            .complete_job("w1", "e1", grant.attempt, result.clone(), Some(1200))
            .unwrap();
        assert_eq!(second.result.unwrap().result_digest, "sha256:abc");
        let wrong = JobResult {
            result_digest: "sha256:other".into(),
            artifact_digest: None,
            metadata: None,
        };
        assert!(c
            .complete_job("w1", "e1", grant.attempt, wrong, Some(1300))
            .is_err());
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
        assert!(c
            .complete_job(
                "w1",
                "e1",
                grant.attempt,
                JobResult {
                    result_digest: "x".into(),
                    artifact_digest: None,
                    metadata: None
                },
                Some(1200)
            )
            .is_err());
        assert!(c.lease_next("w1", 500, Some(1300)).unwrap().is_none());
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
    fn http_protocol_registers_executes_and_publishes_once() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let coordinator = std::sync::Arc::new(Coordinator::new());
        std::thread::spawn(move || {
            let _ = serve(listener, coordinator);
        });
        let base = format!("http://{address}");
        let client = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(10)))
                .build(),
        );
        let registered = client
            .post(&format!("{base}/workers/register"))
            .send_json(
                serde_json::json!({"worker_id":"w-http","capabilities":caps("arm64", &["proj"])}),
            )
            .unwrap()
            .body_mut()
            .read_json::<serde_json::Value>()
            .unwrap();
        assert_eq!(registered["worker_id"], "w-http");
        let mut request = job("e-http", None, Some("proj"));
        request.target_worker = Some("w-http".into());
        client
            .post(&format!("{base}/jobs"))
            .send_json(&request)
            .unwrap();
        let grant = client
            .post(&format!("{base}/workers/w-http/lease"))
            .send_json(serde_json::json!({"lease_ms":5000}))
            .unwrap()
            .body_mut()
            .read_json::<serde_json::Value>()
            .unwrap();
        assert_eq!(grant["lease"]["attempt"], 1);
        let result = serde_json::json!({"worker_id":"w-http","attempt":1,"result":{"result_digest":"sha256:stable","artifact_digest":"sha256:artifact"}});
        client
            .post(&format!("{base}/jobs/e-http/complete"))
            .send_json(&result)
            .unwrap();
        client
            .post(&format!("{base}/jobs/e-http/complete"))
            .send_json(&result)
            .unwrap();
        let job = client
            .get(&format!("{base}/jobs/e-http"))
            .call()
            .unwrap()
            .body_mut()
            .read_json::<serde_json::Value>()
            .unwrap();
        assert_eq!(job["status"], "succeeded");
        assert_eq!(job["result"]["result_digest"], "sha256:stable");
    }
}
