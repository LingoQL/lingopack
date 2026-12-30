//! In-memory coordinator backend (tests and local development).

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::quota::{self, QuotaConfig, RateLimitConfig, RateLimiter};
use crate::{
    active_worker_jobs, apply_cancel, apply_complete, apply_fail, apply_renew,
    choose_lease_candidate, expire_job_if_due, grant_lease, validate_job_request,
    validate_worker_registration, Backend, CoordinatorError, JobRecord, JobRequest, JobResult,
    JobStatus, LeaseGrant, Result, WorkerCapabilities, WorkerRecord, WORKER_HEARTBEAT_TIMEOUT_MS,
};

#[derive(Default)]
struct MemoryState {
    workers: BTreeMap<String, WorkerRecord>,
    jobs: BTreeMap<String, JobRecord>,
    idempotency: BTreeMap<(String, String), String>,
    used_jtis: BTreeMap<String, u64>,
}

fn expire_locked(state: &mut MemoryState, now: u64) {
    for job in state.jobs.values_mut() {
        expire_job_if_due(job, now);
    }
}

pub(crate) struct MemoryBackend {
    state: Mutex<MemoryState>,
    quota: QuotaConfig,
    limiter: RateLimiter,
}

impl MemoryBackend {
    pub(crate) fn new(quota: QuotaConfig) -> Self {
        Self {
            state: Mutex::new(MemoryState::default()),
            quota,
            limiter: RateLimiter::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Backend for MemoryBackend {
    fn register_worker(
        &self,
        worker_id: &str,
        capabilities: WorkerCapabilities,
        allowed_tenants: Vec<String>,
        now: u64,
    ) -> Result<WorkerRecord> {
        validate_worker_registration(worker_id, &capabilities, &allowed_tenants)?;
        let record = WorkerRecord {
            worker_id: worker_id.to_string(),
            capabilities,
            last_heartbeat_ms: now,
            allowed_tenants,
        };
        self.lock()
            .workers
            .insert(worker_id.to_string(), record.clone());
        Ok(record)
    }

    fn heartbeat(&self, worker_id: &str, now: u64) -> Result<WorkerRecord> {
        let mut state = self.lock();
        let worker = state
            .workers
            .get_mut(worker_id)
            .ok_or_else(|| CoordinatorError::NotFound(format!("unknown worker '{worker_id}'")))?;
        worker.last_heartbeat_ms = now;
        Ok(worker.clone())
    }

    fn submit_job(&self, request: JobRequest, now: u64) -> Result<JobRecord> {
        validate_job_request(&request)?;
        let mut state = self.lock();
        expire_locked(&mut state, now);
        if let Some(existing) = state.jobs.get(&request.execution_id) {
            if existing.request == request {
                return Ok(existing.clone());
            }
            return Err(CoordinatorError::Conflict(
                "execution_id already exists with a different request".into(),
            ));
        }
        let idempotency_key = (request.tenant_id.clone(), request.idempotency_key.clone());
        if let Some(existing_id) = state.idempotency.get(&idempotency_key) {
            if existing_id != &request.execution_id {
                return Err(CoordinatorError::Conflict(
                    "idempotency_key is already bound to another execution_id".into(),
                ));
            }
        }
        let active = {
            let jobs: Vec<&JobRecord> = state.jobs.values().collect();
            quota::tenant_active_jobs(&jobs, &request.tenant_id)
        };
        let tenant_quota = self.quota.for_tenant(&request.tenant_id);
        if tenant_quota.max_queue_depth > 0 && active >= u64::from(tenant_quota.max_queue_depth) {
            return Err(CoordinatorError::QuotaExceeded(format!(
                "tenant max_queue_depth quota exceeded ({})",
                tenant_quota.max_queue_depth
            )));
        }
        quota::validate_job_quota(&request, &tenant_quota)?;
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
        state
            .idempotency
            .insert(idempotency_key, request.execution_id.clone());
        state
            .jobs
            .insert(request.execution_id.clone(), record.clone());
        Ok(record)
    }

    fn get_job(&self, execution_id: &str) -> Result<Option<JobRecord>> {
        Ok(self.lock().jobs.get(execution_id).cloned())
    }

    fn list_workers(&self) -> Result<Vec<WorkerRecord>> {
        Ok(self.lock().workers.values().cloned().collect())
    }

    fn cancel_job(&self, execution_id: &str, now: u64) -> Result<JobRecord> {
        let mut state = self.lock();
        expire_locked(&mut state, now);
        let MemoryState { jobs, .. } = &mut *state;
        let job = jobs
            .get_mut(execution_id)
            .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
        apply_cancel(job, now);
        Ok(job.clone())
    }

    fn expire_leases(&self, now: u64) -> Result<()> {
        let mut state = self.lock();
        expire_locked(&mut state, now);
        Ok(())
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
        let mut state = self.lock();
        expire_locked(&mut state, now);
        let mut worker =
            state.workers.get(worker_id).cloned().ok_or_else(|| {
                CoordinatorError::NotFound(format!("unknown worker '{worker_id}'"))
            })?;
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
        let chosen_id = {
            let jobs: Vec<&JobRecord> = state.jobs.values().collect();
            if active_worker_jobs(&jobs, worker_id) >= worker.capabilities.max_concurrency {
                return Ok(None);
            }
            let workers: Vec<&WorkerRecord> = state.workers.values().collect();
            choose_lease_candidate(&worker, &workers, &jobs, now, &self.quota)
                .map(|job| job.request.execution_id.clone())
        };
        let Some(execution_id) = chosen_id else {
            return Ok(None);
        };
        let job = state
            .jobs
            .get_mut(&execution_id)
            .expect("chosen job must exist in state");
        let grant = grant_lease(job, worker_id, lease_ms, now);
        Ok(Some(grant))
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
        let mut state = self.lock();
        expire_locked(&mut state, now);
        let MemoryState { workers, jobs, .. } = &mut *state;
        if !workers.contains_key(worker_id) {
            return Err(CoordinatorError::NotFound(format!(
                "unknown worker '{worker_id}'"
            )));
        }
        let job = jobs
            .get_mut(execution_id)
            .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
        let tenant_quota = self.quota.for_tenant(&job.request.tenant_id);
        let result = apply_renew(
            job,
            worker_id,
            attempt,
            lease_generation,
            lease_ms,
            now,
            &tenant_quota,
        );
        if result.is_ok() {
            if let Some(worker) = workers.get_mut(worker_id) {
                worker.last_heartbeat_ms = now;
            }
        }
        result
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
        let mut state = self.lock();
        expire_locked(&mut state, now);
        let MemoryState { jobs, .. } = &mut *state;
        let job = jobs
            .get_mut(execution_id)
            .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
        let tenant_quota = self.quota.for_tenant(&job.request.tenant_id);
        let outcome = apply_complete(
            job,
            worker_id,
            attempt,
            lease_generation,
            result,
            now,
            &tenant_quota,
        );
        match outcome {
            Ok(()) => Ok(job.clone()),
            Err(error) => Err(error),
        }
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
        let mut state = self.lock();
        expire_locked(&mut state, now);
        let MemoryState { jobs, .. } = &mut *state;
        let job = jobs
            .get_mut(execution_id)
            .ok_or_else(|| CoordinatorError::NotFound("job not found".into()))?;
        let outcome = apply_fail(
            job,
            worker_id,
            attempt,
            lease_generation,
            retryable,
            error,
            now,
        );
        match outcome {
            Ok(()) => Ok(job.clone()),
            Err(error) => Err(error),
        }
    }

    fn consume_jti(&self, jti: &str, expires_at_secs: u64, now_ms: u64) -> Result<bool> {
        let mut state = self.lock();
        let now_secs = now_ms / 1000;
        let MemoryState { used_jtis, .. } = &mut *state;
        used_jtis.retain(|_, expires| *expires >= now_secs);
        if used_jtis.contains_key(jti) {
            return Ok(false);
        }
        used_jtis.insert(jti.to_string(), expires_at_secs);
        Ok(true)
    }

    fn rate_limit_check(
        &self,
        keys: &[String],
        max_requests: u32,
        window_seconds: u64,
        now_ms: u64,
    ) -> Result<Option<u64>> {
        let config = RateLimitConfig {
            max_requests,
            window_seconds,
        };
        match self.limiter.check(keys, now_ms, &config) {
            Ok(()) => Ok(None),
            Err(retry_after_seconds) => Ok(Some(retry_after_seconds)),
        }
    }

    fn quota_config(&self) -> &QuotaConfig {
        &self.quota
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_backend_rate_limits_shared_keys() {
        let backend = MemoryBackend::new(QuotaConfig::default());
        let keys = vec!["k1".to_string(), "k2".to_string()];
        for _ in 0..2 {
            assert_eq!(backend.rate_limit_check(&keys, 2, 60, 1_000).unwrap(), None);
        }
        let wait = backend
            .rate_limit_check(&keys, 2, 60, 1_000)
            .unwrap()
            .unwrap();
        assert!((1..=60).contains(&wait), "retry_after={wait}");
        // A rejection records nothing, and unrelated keys stay independent.
        assert_eq!(
            backend
                .rate_limit_check(&["k3".to_string()], 2, 60, 1_000)
                .unwrap(),
            None
        );
        // After the window rolls over the buckets clear.
        assert_eq!(
            backend.rate_limit_check(&keys, 2, 60, 61_001).unwrap(),
            None
        );
        // Disabled limits never block.
        assert_eq!(
            backend.rate_limit_check(&keys, 0, 60, 61_001).unwrap(),
            None
        );
        assert_eq!(backend.rate_limit_check(&keys, 2, 0, 61_001).unwrap(), None);
        assert_eq!(backend.rate_limit_check(&[], 2, 60, 61_001).unwrap(), None);
    }
}
