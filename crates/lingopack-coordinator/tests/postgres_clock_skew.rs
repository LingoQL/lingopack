//! Controlled-clock lease skew integration test against PostgreSQL.
//!
//! Gated on `LINGOPACK_TEST_POSTGRES_URL` (same disposable database as
//! `postgres_integration.rs`). Uses two independent Coordinator connections and
//! explicit `now` values to model two hosts whose wall clocks disagree; no
//! system clock is changed. The fencing token must prevent duplicate active
//! leases and stale publications in both skew directions.

use lingopack_coordinator::quota::QuotaConfig;
use lingopack_coordinator::{
    Coordinator, CoordinatorError, JobRequest, JobResult, JobStatus, WorkerCapabilities,
};

fn test_url() -> Option<String> {
    std::env::var("LINGOPACK_TEST_POSTGRES_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
}

fn caps() -> WorkerCapabilities {
    WorkerCapabilities {
        architecture: "arm64".into(),
        cpu_millis: 8000,
        memory_mib: 8192,
        disk_mib: 16384,
        max_concurrency: 1,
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
        max_attempts: 3,
    }
}

fn result(digest: &str) -> JobResult {
    JobResult {
        result_digest: digest.into(),
        artifact_digest: Some(format!("sha256:{digest}")),
        metadata: None,
    }
}

fn is_conflict<T: std::fmt::Debug>(outcome: std::result::Result<T, CoordinatorError>) -> bool {
    matches!(outcome, Err(CoordinatorError::Conflict(_)))
}

#[test]
fn postgres_clock_skew_keeps_leases_fenced_in_both_directions() {
    let Some(url) = test_url() else {
        eprintln!("skipping: LINGOPACK_TEST_POSTGRES_URL is not set");
        return;
    };
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let leader = Coordinator::connect_postgres(&url, QuotaConfig::default()).unwrap();
    let follower = Coordinator::connect_postgres(&url, QuotaConfig::default()).unwrap();

    // ---- Direction 1: coordinator A clock is 10s ahead of coordinator B -----
    // A grants a 5s lease at its local time base+10_000 (expires base+15_000).
    // B, whose clock reads base+14_999, must still see the lease as active; at
    // B time base+15_001 it may expire and replace the lease. A's old
    // generation remains fenced even though A's own clock is before expiry.
    let tenant = format!("clock-skew-ahead-{suffix}");
    let worker_a = format!("clock-ahead-a-{suffix}");
    let worker_b = format!("clock-ahead-b-{suffix}");
    let lead_now = 5_000_000_000_000u64 + 10_000;
    let follow_now = 5_000_000_000_000u64;
    leader
        .register_worker_with_tenants(&worker_a, caps(), vec![tenant.clone()], Some(lead_now))
        .unwrap();
    follower
        .register_worker_with_tenants(&worker_b, caps(), vec![tenant.clone()], Some(follow_now))
        .unwrap();
    let execution_ahead = format!("clock-ahead-job-{suffix}");
    leader
        .submit_job(job(&execution_ahead, &tenant), Some(lead_now))
        .unwrap();
    let old_lease = leader
        .lease_next(&worker_a, 5_000, Some(lead_now))
        .unwrap()
        .expect("leader must grant the first lease");
    assert_eq!((old_lease.attempt, old_lease.lease_generation), (1, 1));
    assert!(
        follower
            .lease_next(&worker_b, 5_000, Some(follow_now + 14_999))
            .unwrap()
            .is_none(),
        "a follower whose clock is behind must not duplicate an unexpired lease"
    );
    let new_lease = follower
        .lease_next(&worker_b, 5_000, Some(follow_now + 15_001))
        .unwrap()
        .expect("follower grants a new generation after the lease expires on its clock");
    assert_eq!(new_lease.job.request.execution_id, execution_ahead);
    assert_eq!((new_lease.attempt, new_lease.lease_generation), (2, 2));
    assert_eq!(new_lease.worker_id, worker_b);

    // A still believes its local time is before the old expiry, yet the
    // shared generation fence rejects the stale renew/complete.
    assert!(is_conflict(leader.renew_lease(
        &worker_a,
        &execution_ahead,
        old_lease.attempt,
        old_lease.lease_generation,
        5_000,
        Some(lead_now + 1_000),
    )));
    assert!(is_conflict(leader.complete_job(
        &worker_a,
        &execution_ahead,
        old_lease.attempt,
        old_lease.lease_generation,
        result("stale-ahead"),
        Some(lead_now + 1_000),
    )));
    let completed = leader
        .complete_job(
            &worker_b,
            &execution_ahead,
            new_lease.attempt,
            new_lease.lease_generation,
            result("winner-ahead"),
            // Within the replacement lease's [granted, expiry) window on the
            // shared wall clock (granted at base+15_001, expires base+20_001).
            Some(follow_now + 18_000),
        )
        .unwrap();
    assert_eq!(completed.status, JobStatus::Succeeded);
    assert_eq!(
        follower
            .get_job(&execution_ahead)
            .unwrap()
            .unwrap()
            .result
            .unwrap()
            .result_digest,
        "winner-ahead"
    );

    // ---- Direction 2: coordinator A clock is 10s behind coordinator B -------
    // A grants at its local base, expiring at base+5000. B, already at
    // base+10_000, sees the lease as expired immediately and replaces it.
    // A's subsequent renew/complete at base+1000 must be fenced.
    let tenant = format!("clock-skew-behind-{suffix}");
    let worker_a = format!("clock-behind-a-{suffix}");
    let worker_b = format!("clock-behind-b-{suffix}");
    let base = 5_100_000_000_000u64;
    let behind_now = base;
    let ahead_now = base + 10_000;
    leader
        .register_worker_with_tenants(&worker_a, caps(), vec![tenant.clone()], Some(behind_now))
        .unwrap();
    follower
        .register_worker_with_tenants(&worker_b, caps(), vec![tenant.clone()], Some(ahead_now))
        .unwrap();
    let execution_behind = format!("clock-behind-job-{suffix}");
    leader
        .submit_job(job(&execution_behind, &tenant), Some(behind_now))
        .unwrap();
    let old_lease = leader
        .lease_next(&worker_a, 5_000, Some(behind_now))
        .unwrap()
        .expect("behind leader grants the first lease");
    assert_eq!((old_lease.attempt, old_lease.lease_generation), (1, 1));
    let replacement = follower
        .lease_next(&worker_b, 5_000, Some(ahead_now))
        .unwrap()
        .expect("ahead coordinator replaces the lease it sees as expired");
    assert_eq!(replacement.job.request.execution_id, execution_behind);
    assert_eq!((replacement.attempt, replacement.lease_generation), (2, 2));
    assert!(is_conflict(leader.renew_lease(
        &worker_a,
        &execution_behind,
        old_lease.attempt,
        old_lease.lease_generation,
        5_000,
        Some(behind_now + 1_000),
    )));
    assert!(is_conflict(leader.complete_job(
        &worker_a,
        &execution_behind,
        old_lease.attempt,
        old_lease.lease_generation,
        result("stale-behind"),
        Some(behind_now + 1_000),
    )));
    let done = follower
        .complete_job(
            &worker_b,
            &execution_behind,
            replacement.attempt,
            replacement.lease_generation,
            result("winner-behind"),
            Some(ahead_now + 1_000),
        )
        .unwrap();
    assert_eq!(done.status, JobStatus::Succeeded);
    assert_eq!(
        leader
            .get_job(&execution_behind)
            .unwrap()
            .unwrap()
            .result
            .unwrap()
            .result_digest,
        "winner-behind"
    );
}
