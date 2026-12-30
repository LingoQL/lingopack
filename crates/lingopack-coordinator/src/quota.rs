//! Per-tenant resource quotas and request rate limiting.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::{CoordinatorError, JobRecord, JobRequest, JobStatus, Result};

/// Per-tenant resource quota. A value of zero disables the corresponding limit.
///
/// The CPU, memory and disk limits apply to the aggregate of all jobs that are
/// currently leased for the tenant; individual job requests that exceed a limit
/// are rejected at submit time. max_execution_ms limits the wall-clock duration
/// of a single lease (measured from the lease grant) and is checked on renew
/// and completion.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TenantQuota {
    /// Maximum number of non-terminal (queued + leased) jobs for the tenant.
    pub max_queue_depth: u32,
    /// Maximum number of concurrently leased jobs for the tenant.
    pub max_concurrent_jobs: u32,
    /// Maximum aggregate CPU millis of concurrently leased jobs.
    pub max_cpu_millis: u32,
    /// Maximum aggregate memory (MiB) of concurrently leased jobs.
    pub max_memory_mib: u64,
    /// Maximum aggregate disk (MiB) of concurrently leased jobs.
    pub max_disk_mib: u64,
    /// Maximum wall-clock execution time of one lease before it is failed.
    pub max_execution_ms: u64,
}

impl Default for TenantQuota {
    fn default() -> Self {
        Self {
            max_queue_depth: 1024,
            max_concurrent_jobs: 64,
            max_cpu_millis: 64_000,
            max_memory_mib: 1_048_576,
            max_disk_mib: 4_194_304,
            max_execution_ms: 86_400_000,
        }
    }
}

/// Request rate limit for authenticated principals (per token and per tenant or
/// worker identity). A max_requests value of zero disables rate limiting.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RateLimitConfig {
    pub max_requests: u32,
    pub window_seconds: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 600,
            window_seconds: 60,
        }
    }
}

/// Quota configuration file format:
///
/// ```json
/// {
///   "default": { "max_queue_depth": 1024, "max_concurrent_jobs": 64, ... },
///   "tenants": { "acme": { ... } },
///   "rate_limit": { "max_requests": 600, "window_seconds": 60 }
/// }
/// ```
///
/// Omitted fields fall back to the built-in [TenantQuota] defaults; tenants not
/// listed inherit the "default" entry.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QuotaConfig {
    pub default: TenantQuota,
    pub tenants: BTreeMap<String, TenantQuota>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
}

impl QuotaConfig {
    /// Load a quota configuration JSON file.
    pub fn from_path(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            CoordinatorError::InvalidInput(format!(
                "cannot read quota config {}: {error}",
                path.display()
            ))
        })?;
        serde_json::from_str(&text).map_err(|error| {
            CoordinatorError::InvalidInput(format!("invalid quota config: {error}"))
        })
    }

    /// Resolve the effective quota for a tenant.
    pub fn for_tenant(&self, tenant: &str) -> TenantQuota {
        self.tenants
            .get(tenant)
            .cloned()
            .unwrap_or_else(|| self.default.clone())
    }
}

/// Count non-terminal (queued + leased) jobs for a tenant.
pub(crate) fn tenant_active_jobs(jobs: &[&JobRecord], tenant: &str) -> u64 {
    jobs.iter()
        .filter(|job| {
            job.request.tenant_id == tenant
                && matches!(job.status, JobStatus::Queued | JobStatus::Leased)
        })
        .count() as u64
}

/// Validate a single job request against a tenant quota.
pub(crate) fn validate_job_quota(request: &JobRequest, quota: &TenantQuota) -> Result<()> {
    if quota.max_cpu_millis > 0 && request.cpu_millis > quota.max_cpu_millis {
        return Err(CoordinatorError::QuotaExceeded(format!(
            "job cpu_millis {} exceeds tenant max_cpu_millis {}",
            request.cpu_millis, quota.max_cpu_millis
        )));
    }
    if quota.max_memory_mib > 0 && request.memory_mib > quota.max_memory_mib {
        return Err(CoordinatorError::QuotaExceeded(format!(
            "job memory_mib {} exceeds tenant max_memory_mib {}",
            request.memory_mib, quota.max_memory_mib
        )));
    }
    if quota.max_disk_mib > 0 && request.disk_mib > quota.max_disk_mib {
        return Err(CoordinatorError::QuotaExceeded(format!(
            "job disk_mib {} exceeds tenant max_disk_mib {}",
            request.disk_mib, quota.max_disk_mib
        )));
    }
    Ok(())
}

/// Check whether the tenant of `job` has enough free quota to lease it now.
///
/// The caller must include every non-terminal job when computing usage.
pub(crate) fn tenant_can_lease(job: &JobRecord, jobs: &[&JobRecord], quota: &TenantQuota) -> bool {
    let tenant = job.request.tenant_id.as_str();
    let mut leased_jobs: u64 = 0;
    let mut cpu: u64 = 0;
    let mut memory: u64 = 0;
    let mut disk: u64 = 0;
    for candidate in jobs {
        if candidate.request.tenant_id == tenant && candidate.status == JobStatus::Leased {
            leased_jobs = leased_jobs.saturating_add(1);
            cpu = cpu.saturating_add(u64::from(candidate.request.cpu_millis));
            memory = memory.saturating_add(candidate.request.memory_mib);
            disk = disk.saturating_add(candidate.request.disk_mib);
        }
    }
    if quota.max_concurrent_jobs > 0 && leased_jobs >= u64::from(quota.max_concurrent_jobs) {
        return false;
    }
    if quota.max_cpu_millis > 0
        && cpu.saturating_add(u64::from(job.request.cpu_millis)) > u64::from(quota.max_cpu_millis)
    {
        return false;
    }
    if quota.max_memory_mib > 0
        && memory.saturating_add(job.request.memory_mib) > quota.max_memory_mib
    {
        return false;
    }
    if quota.max_disk_mib > 0 && disk.saturating_add(job.request.disk_mib) > quota.max_disk_mib {
        return false;
    }
    true
}

struct Window {
    start_ms: u64,
    count: u32,
}

/// Fixed-window, in-process rate limiter keyed by opaque bucket names.
///
/// The clock is always supplied by the caller so tests can inject timestamps.
#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<BTreeMap<String, Window>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check all buckets and record one request in each when allowed.
    ///
    /// Returns the number of seconds to wait when any bucket is exhausted
    /// (rounded up, at least one second).
    pub fn check(
        &self,
        keys: &[String],
        now_ms: u64,
        config: &RateLimitConfig,
    ) -> std::result::Result<(), u64> {
        if config.max_requests == 0 || config.window_seconds == 0 || keys.is_empty() {
            return Ok(());
        }
        let window_ms = config.window_seconds.saturating_mul(1000);
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if windows.len() > 4096 {
            windows.retain(|_, window| now_ms.saturating_sub(window.start_ms) < window_ms);
        }
        let mut retry_after_ms: Option<u64> = None;
        for key in keys {
            let state = windows.get(key);
            let expired =
                state.is_none_or(|window| now_ms.saturating_sub(window.start_ms) >= window_ms);
            let count = if expired {
                0
            } else {
                state.map_or(0, |window| window.count)
            };
            if count >= config.max_requests {
                let start = state.map_or(now_ms, |window| window.start_ms);
                let wait = window_ms
                    .saturating_sub(now_ms.saturating_sub(start))
                    .max(1);
                retry_after_ms = Some(retry_after_ms.map_or(wait, |current| current.min(wait)));
            }
        }
        if let Some(wait) = retry_after_ms {
            return Err(wait.div_ceil(1000).max(1));
        }
        for key in keys {
            let entry = windows.entry(key.clone()).or_insert(Window {
                start_ms: now_ms,
                count: 0,
            });
            if now_ms.saturating_sub(entry.start_ms) >= window_ms {
                entry.start_ms = now_ms;
                entry.count = 0;
            }
            entry.count = entry.count.saturating_add(1);
        }
        Ok(())
    }
}
