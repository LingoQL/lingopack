//! PostgreSQL integration tests, gated on LINGOPACK_TEST_POSTGRES_URL.
//!
//! Start a disposable database and run:
//!
//!   LINGOPACK_TEST_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:55432/postgres \
//!     cargo test -p lingopack-coordinator --test postgres_integration -- --nocapture
//!
//! The test truncates the coordinator tables, so point it at a disposable database.

use std::collections::BTreeMap;
use std::sync::Arc;

use lingopack_coordinator::quota::{QuotaConfig, TenantQuota};
use lingopack_coordinator::{
    Coordinator, CoordinatorError, JobRequest, JobResult, JobStatus, WorkerCapabilities,
};

fn test_url() -> Option<String> {
    std::env::var("LINGOPACK_TEST_POSTGRES_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
}

/// The integration tests share one disposable database and truncate its
/// tables, so run them one at a time.
static DB_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn db_lock() -> std::sync::MutexGuard<'static, ()> {
    DB_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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

fn job(id: &str, tenant: &str) -> JobRequest {
    JobRequest {
        execution_id: id.into(),
        idempotency_key: format!("key-{id}"),
        project_path: "/tmp/project".into(),
        tenant_id: tenant.into(),
        arguments: Vec::new(),
        architecture: None,
        cpu_millis: 1000,
        memory_mib: 512,
        disk_mib: 1024,
        cache_project: None,
        target_worker: None,
        max_attempts: 2,
    }
}

fn result(digest: &str) -> JobResult {
    JobResult {
        result_digest: digest.into(),
        artifact_digest: Some("sha256:artifact".into()),
        metadata: None,
    }
}

fn is_conflict<T: std::fmt::Debug>(outcome: std::result::Result<T, CoordinatorError>) -> bool {
    matches!(outcome, Err(CoordinatorError::Conflict(_)))
}

fn is_quota_exceeded<T: std::fmt::Debug>(
    outcome: std::result::Result<T, CoordinatorError>,
) -> bool {
    matches!(outcome, Err(CoordinatorError::QuotaExceeded(_)))
}

#[test]
fn postgres_restart_ha_fencing_and_quotas() {
    let Some(url) = test_url() else {
        eprintln!("skipping: LINGOPACK_TEST_POSTGRES_URL is not set");
        return;
    };
    let _guard = db_lock();

    let mut quota = QuotaConfig::default();
    quota.tenants.insert(
        "quota-pg".into(),
        TenantQuota {
            max_queue_depth: 2,
            max_concurrent_jobs: 1,
            max_cpu_millis: 2000,
            max_memory_mib: 2048,
            max_disk_mib: 4096,
            max_execution_ms: 1000,
        },
    );
    quota.tenants.insert(
        "quota-agg".into(),
        TenantQuota {
            max_cpu_millis: 2000,
            ..TenantQuota::default()
        },
    );
    let _: BTreeMap<String, TenantQuota> = quota.tenants.clone();

    // Bootstrap the schema and start from empty coordinator tables.
    let first = Coordinator::connect_postgres(&url, quota.clone()).expect("connect coordinator");
    let mut admin = postgres::Client::connect(&url, postgres::NoTls).expect("connect postgres");
    admin
        .batch_execute("TRUNCATE TABLE lingopack_jobs, lingopack_workers, lingopack_used_jtis")
        .expect("truncate coordinator tables");

    let base: u64 = 10_000_000;

    // ---- Restart persistence -------------------------------------------------
    first
        .register_worker_with_tenants("pg-w1", caps(), vec!["acme".into()], Some(base))
        .unwrap();
    first
        .submit_job(job("pg-restart-1", "acme"), Some(base))
        .unwrap();
    drop(first);

    let second = Coordinator::connect_postgres(&url, quota.clone()).unwrap();
    let restored = second.get_job("pg-restart-1").unwrap().unwrap();
    assert_eq!(restored.status, JobStatus::Queued);
    assert_eq!(restored.request.tenant_id, "acme");
    assert!(second
        .list_workers()
        .unwrap()
        .iter()
        .any(|worker| worker.worker_id == "pg-w1"));
    let grant = second
        .lease_next("pg-w1", 5000, Some(base + 100))
        .unwrap()
        .unwrap();
    assert_eq!(grant.lease_generation, 1);
    let done = second
        .complete_job(
            "pg-w1",
            "pg-restart-1",
            grant.attempt,
            grant.lease_generation,
            result("restart"),
            Some(base + 200),
        )
        .unwrap();
    assert_eq!(done.status, JobStatus::Succeeded);
    drop(second);

    let third = Coordinator::connect_postgres(&url, quota.clone()).unwrap();
    let persisted = third.get_job("pg-restart-1").unwrap().unwrap();
    assert_eq!(persisted.status, JobStatus::Succeeded);
    assert_eq!(persisted.result.unwrap().result_digest, "restart");
    assert_eq!(persisted.lease_generation, 1);
    assert_eq!(persisted.attempts, 1);

    // ---- Lease fencing across coordinators -----------------------------------
    let fence_start = base + 1000;
    third
        .register_worker_with_tenants(
            "pg-fence-1",
            caps(),
            vec!["fence".into()],
            Some(fence_start),
        )
        .unwrap();
    third
        .register_worker_with_tenants(
            "pg-fence-2",
            caps(),
            vec!["fence".into()],
            Some(fence_start),
        )
        .unwrap();
    third
        .submit_job(job("pg-fence-job", "fence"), Some(fence_start))
        .unwrap();
    let old = third
        .lease_next("pg-fence-1", 1000, Some(fence_start))
        .unwrap()
        .unwrap();
    assert_eq!(old.lease_generation, 1);

    let fourth = Coordinator::connect_postgres(&url, quota.clone()).unwrap();
    fourth.expire_leases(Some(fence_start + 1001)).unwrap();
    let replacement = fourth
        .lease_next("pg-fence-2", 1000, Some(fence_start + 1001))
        .unwrap()
        .unwrap();
    assert_eq!(replacement.worker_id, "pg-fence-2");
    assert_eq!((replacement.attempt, replacement.lease_generation), (2, 2));

    assert!(is_conflict(third.renew_lease(
        "pg-fence-1",
        "pg-fence-job",
        old.attempt,
        old.lease_generation,
        1000,
        Some(fence_start + 1100),
    )));
    assert!(is_conflict(third.complete_job(
        "pg-fence-1",
        "pg-fence-job",
        old.attempt,
        old.lease_generation,
        result("stale"),
        Some(fence_start + 1100),
    )));
    assert!(is_conflict(third.fail_job(
        "pg-fence-1",
        "pg-fence-job",
        old.attempt,
        old.lease_generation,
        true,
        "stale worker",
        Some(fence_start + 1100),
    )));
    assert!(fourth
        .renew_lease(
            "pg-fence-2",
            "pg-fence-job",
            replacement.attempt,
            replacement.lease_generation,
            1000,
            Some(fence_start + 1100),
        )
        .is_ok());
    let done = fourth
        .complete_job(
            "pg-fence-2",
            "pg-fence-job",
            replacement.attempt,
            replacement.lease_generation,
            result("fenced"),
            Some(fence_start + 1200),
        )
        .unwrap();
    assert_eq!(done.status, JobStatus::Succeeded);
    assert!(is_conflict(third.complete_job(
        "pg-fence-1",
        "pg-fence-job",
        old.attempt,
        old.lease_generation,
        result("fenced"),
        Some(fence_start + 1300),
    )));
    let idempotent = fourth
        .complete_job(
            "pg-fence-2",
            "pg-fence-job",
            replacement.attempt,
            replacement.lease_generation,
            result("fenced"),
            Some(fence_start + 1300),
        )
        .unwrap();
    assert_eq!(idempotent.status, JobStatus::Succeeded);
    assert!(is_conflict(fourth.complete_job(
        "pg-fence-2",
        "pg-fence-job",
        replacement.attempt,
        replacement.lease_generation,
        result("different"),
        Some(fence_start + 1300),
    )));

    // ---- Two coordinators share one database without duplicate leases --------
    let multi_a = Arc::new(Coordinator::connect_postgres(&url, quota.clone()).unwrap());
    let multi_b = Arc::new(Coordinator::connect_postgres(&url, quota.clone()).unwrap());
    let multi_time = base + 5000;
    for worker_id in ["pg-multi-a", "pg-multi-b"] {
        multi_a
            .register_worker_with_tenants(worker_id, caps(), vec!["multi".into()], Some(multi_time))
            .unwrap();
    }
    for index in 0..12 {
        multi_a
            .submit_job(
                job(&format!("pg-multi-{index:02}"), "multi"),
                Some(multi_time),
            )
            .unwrap();
    }
    let mut handles = Vec::new();
    for (worker_id, coordinator) in [
        ("pg-multi-a", Arc::clone(&multi_a)),
        ("pg-multi-b", Arc::clone(&multi_b)),
    ] {
        handles.push(std::thread::spawn(move || {
            let mut leased: Vec<(String, u64)> = Vec::new();
            while let Some(grant) = coordinator
                .lease_next(worker_id, 5000, Some(multi_time))
                .unwrap()
            {
                let execution_id = grant.job.request.execution_id.clone();
                leased.push((execution_id.clone(), grant.lease_generation));
                coordinator
                    .complete_job(
                        worker_id,
                        &execution_id,
                        grant.attempt,
                        grant.lease_generation,
                        result("multi"),
                        Some(multi_time),
                    )
                    .unwrap();
            }
            leased
        }));
    }
    let mut leased_ids: Vec<String> = Vec::new();
    let mut generations: Vec<u64> = Vec::new();
    for handle in handles {
        for (execution_id, generation) in handle.join().unwrap() {
            leased_ids.push(execution_id);
            generations.push(generation);
        }
    }
    leased_ids.sort();
    leased_ids.dedup();
    assert_eq!(leased_ids.len(), 12, "each job must be leased exactly once");
    assert!(
        generations.iter().all(|generation| *generation == 1),
        "no job may be granted twice: {generations:?}"
    );
    for index in 0..12 {
        let stored = multi_a
            .get_job(&format!("pg-multi-{index:02}"))
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, JobStatus::Succeeded);
        assert_eq!(stored.attempts, 1);
        assert_eq!(stored.lease_generation, 1);
    }

    // Concurrent idempotent submit of the same execution id succeeds for both callers.
    let concurrent = job("pg-concurrent-submit", "multi");
    let mut submit_handles = Vec::new();
    for coordinator in [Arc::clone(&multi_a), Arc::clone(&multi_b)] {
        let body = concurrent.clone();
        submit_handles.push(std::thread::spawn(move || {
            coordinator
                .submit_job(body, Some(multi_time + 100))
                .map(|record| record.request.execution_id)
        }));
    }
    for handle in submit_handles {
        assert_eq!(handle.join().unwrap().unwrap(), "pg-concurrent-submit");
    }
    assert_eq!(
        multi_a
            .get_job("pg-concurrent-submit")
            .unwrap()
            .unwrap()
            .status,
        JobStatus::Queued
    );

    // ---- Quotas in PostgreSQL: submit, lease, renew, completion --------------
    let quota_coordinator = Coordinator::connect_postgres(&url, quota.clone()).unwrap();
    let quota_time = base + 20_000;
    quota_coordinator
        .register_worker_with_tenants(
            "pg-quota-w",
            caps(),
            vec!["quota-pg".into(), "quota-agg".into()],
            Some(quota_time),
        )
        .unwrap();
    quota_coordinator
        .submit_job(job("pg-quota-1", "quota-pg"), Some(quota_time))
        .unwrap();
    quota_coordinator
        .submit_job(job("pg-quota-2", "quota-pg"), Some(quota_time))
        .unwrap();
    assert!(is_quota_exceeded(
        quota_coordinator.submit_job(job("pg-quota-3", "quota-pg"), Some(quota_time))
    ));
    let mut too_big = job("pg-quota-big", "quota-pg");
    too_big.cpu_millis = 3000;
    assert!(is_quota_exceeded(
        quota_coordinator.submit_job(too_big, Some(quota_time))
    ));

    let first_lease = quota_coordinator
        .lease_next("pg-quota-w", 60_000, Some(quota_time))
        .unwrap()
        .unwrap();
    assert_eq!(first_lease.job.request.execution_id, "pg-quota-1");
    assert!(
        quota_coordinator
            .lease_next("pg-quota-w", 60_000, Some(quota_time))
            .unwrap()
            .is_none(),
        "max_concurrent_jobs quota must block a second lease"
    );
    quota_coordinator
        .complete_job(
            "pg-quota-w",
            "pg-quota-1",
            first_lease.attempt,
            first_lease.lease_generation,
            result("quota-1"),
            Some(quota_time + 100),
        )
        .unwrap();
    let second_lease = quota_coordinator
        .lease_next("pg-quota-w", 60_000, Some(quota_time + 100))
        .unwrap()
        .unwrap();
    assert_eq!(second_lease.job.request.execution_id, "pg-quota-2");
    assert!(is_quota_exceeded(quota_coordinator.renew_lease(
        "pg-quota-w",
        "pg-quota-2",
        second_lease.attempt,
        second_lease.lease_generation,
        60_000,
        Some(quota_time + 1101),
    )));
    let failed = quota_coordinator.get_job("pg-quota-2").unwrap().unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert!(failed
        .last_error
        .as_deref()
        .is_some_and(|message| message.contains("max_execution_ms")));

    quota_coordinator
        .submit_job(job("pg-quota-4", "quota-pg"), Some(quota_time + 1200))
        .unwrap();
    let fourth_lease = quota_coordinator
        .lease_next("pg-quota-w", 60_000, Some(quota_time + 1200))
        .unwrap()
        .unwrap();
    assert!(is_quota_exceeded(quota_coordinator.complete_job(
        "pg-quota-w",
        "pg-quota-4",
        fourth_lease.attempt,
        fourth_lease.lease_generation,
        result("late"),
        Some(quota_time + 2201),
    )));
    assert_eq!(
        quota_coordinator
            .get_job("pg-quota-4")
            .unwrap()
            .unwrap()
            .status,
        JobStatus::Failed
    );

    // Aggregate CPU quota is enforced at lease time in PostgreSQL too.
    let aggregate_time = base + 50_000;
    quota_coordinator
        .heartbeat("pg-quota-w", Some(aggregate_time))
        .unwrap();
    let mut aggregate_one = job("pg-agg-1", "quota-agg");
    aggregate_one.cpu_millis = 1500;
    let mut aggregate_two = job("pg-agg-2", "quota-agg");
    aggregate_two.cpu_millis = 1000;
    quota_coordinator
        .submit_job(aggregate_one, Some(aggregate_time))
        .unwrap();
    quota_coordinator
        .submit_job(aggregate_two, Some(aggregate_time))
        .unwrap();
    let aggregate_lease = quota_coordinator
        .lease_next("pg-quota-w", 60_000, Some(aggregate_time))
        .unwrap()
        .unwrap();
    assert_eq!(aggregate_lease.job.request.execution_id, "pg-agg-1");
    assert!(
        quota_coordinator
            .lease_next("pg-quota-w", 60_000, Some(aggregate_time))
            .unwrap()
            .is_none(),
        "aggregate max_cpu_millis quota must block the second job"
    );
    quota_coordinator
        .complete_job(
            "pg-quota-w",
            "pg-agg-1",
            aggregate_lease.attempt,
            aggregate_lease.lease_generation,
            result("agg-1"),
            Some(aggregate_time + 50),
        )
        .unwrap();
    let aggregate_second = quota_coordinator
        .lease_next("pg-quota-w", 60_000, Some(aggregate_time + 100))
        .unwrap()
        .unwrap();
    assert_eq!(aggregate_second.job.request.execution_id, "pg-agg-2");

    // ---- Single-use jti replay registry is shared across coordinators -------
    assert!(fourth.consume_jti("pg-single-use", 100, 90_000).unwrap());
    assert!(!fourth.consume_jti("pg-single-use", 100, 90_001).unwrap());
    assert!(
        fourth.consume_jti("pg-single-use", 200, 101_000).unwrap(),
        "expired jti records are pruned"
    );
    assert!(!fourth.consume_jti("pg-single-use", 200, 101_001).unwrap());
}

#[test]
fn postgres_shared_rate_limits_span_instances() {
    let Some(url) = test_url() else {
        eprintln!("skipping: LINGOPACK_TEST_POSTGRES_URL is not set");
        return;
    };
    let _guard = db_lock();

    let quota = QuotaConfig::default();
    let first = Coordinator::connect_postgres(&url, quota.clone()).expect("connect first");
    let second = Coordinator::connect_postgres(&url, quota.clone()).expect("connect second");
    let mut admin = postgres::Client::connect(&url, postgres::NoTls).expect("connect postgres");
    admin
        .batch_execute("TRUNCATE TABLE lingopack_rate_limits")
        .expect("truncate rate limits");

    let keys = vec!["rl-shared".to_string()];
    for _ in 0..3 {
        assert_eq!(
            first.rate_limit_check(&keys, 3, 60, 1_000).unwrap(),
            None,
            "the first three requests must be allowed"
        );
    }
    // The fourth request crosses the shared limit even from another instance.
    let retry_after = second
        .rate_limit_check(&keys, 3, 60, 1_000)
        .unwrap()
        .expect("fourth request must be limited");
    assert!((1..=60).contains(&retry_after), "retry_after={retry_after}");

    // Rejected requests must not consume other buckets.
    let other = vec!["rl-other".to_string()];
    for _ in 0..3 {
        assert_eq!(first.rate_limit_check(&other, 3, 60, 1_000).unwrap(), None);
    }
    // After the window rolls over the shared bucket clears.
    assert_eq!(second.rate_limit_check(&keys, 3, 60, 61_000).unwrap(), None);
    // Disabled or empty configurations never block.
    assert_eq!(first.rate_limit_check(&keys, 0, 60, 61_000).unwrap(), None);
    assert_eq!(first.rate_limit_check(&keys, 3, 0, 61_000).unwrap(), None);
    assert_eq!(first.rate_limit_check(&[], 3, 60, 61_000).unwrap(), None);
}

#[test]
fn postgres_sslmode_fails_closed_and_disable_connects() {
    let Some(url) = test_url() else {
        eprintln!("skipping: LINGOPACK_TEST_POSTGRES_URL is not set");
        return;
    };
    let _guard = db_lock();

    // prefer/allow are rejected client-side before any network traffic.
    for mode in ["prefer", "allow"] {
        let error =
            Coordinator::connect_postgres(&format!("{url}?sslmode={mode}"), QuotaConfig::default())
                .err()
                .unwrap_or_else(|| panic!("sslmode={mode} must fail"));
        assert!(
            matches!(error, CoordinatorError::InvalidInput(_))
                && error.to_string().contains("sslmode"),
            "sslmode={mode}: {error}"
        );
    }
    // Unknown values fail closed too.
    let error =
        Coordinator::connect_postgres(&format!("{url}?sslmode=invented"), QuotaConfig::default())
            .err()
            .expect("unknown sslmode must fail");
    assert!(matches!(error, CoordinatorError::InvalidInput(_)));

    // sslmode=disable is an explicit plaintext connection and must work.
    let coordinator =
        Coordinator::connect_postgres(&format!("{url}?sslmode=disable"), QuotaConfig::default())
            .expect("sslmode=disable must connect");
    coordinator
        .submit_job(job("pg-ssl-disable", "tls"), Some(1_000))
        .unwrap();
    let stored = coordinator.get_job("pg-ssl-disable").unwrap().unwrap();
    assert_eq!(stored.status, JobStatus::Queued);
    assert_eq!(stored.request.tenant_id, "tls");
}
