//! End-to-end test: a worker executes leased jobs concurrently up to its
//! advertised `--max-concurrency`, renews each lease while the jobs run, and
//! publishes both results. The fake `lingopack` binary uses a barrier that can
//! only be released when two jobs run at the same time, so a serialized worker
//! fails this test.
#![cfg(unix)]

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lingopack_coordinator::auth::{sign_token, worker_claims};
use lingopack_coordinator::quota::RateLimitConfig;
use lingopack_coordinator::{serve, Coordinator, JobRequest, JobStatus, ServerOptions};

const SECRET: &[u8] = b"worker-concurrency-test-secret-0123456789";

struct WorkerGuard(Option<Child>);

impl WorkerGuard {
    fn stop(mut self) -> String {
        let mut child = self.0.take().expect("worker child");
        let _ = child.kill();
        let output = child.wait_with_output().ok();
        output
            .map(|output| String::from_utf8_lossy(&output.stderr).to_string())
            .unwrap_or_default()
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn job(id: &str, project: &Path, tenant: &str) -> JobRequest {
    JobRequest {
        execution_id: id.into(),
        idempotency_key: format!("key-{id}"),
        project_path: project.to_string_lossy().into_owned(),
        tenant_id: tenant.into(),
        arguments: Vec::new(),
        architecture: None,
        cpu_millis: 1000,
        memory_mib: 512,
        disk_mib: 1024,
        cache_project: None,
        target_worker: None,
        max_attempts: 1,
    }
}

#[test]
fn worker_runs_up_to_max_concurrency_and_renews_leases() {
    let directory = tempfile::tempdir().unwrap();
    let barrier = directory.path().join("barrier");
    std::fs::create_dir_all(&barrier).unwrap();
    let project_a = directory.path().join("job-a");
    let project_b = directory.path().join("job-b");
    std::fs::create_dir_all(&project_a).unwrap();
    std::fs::create_dir_all(&project_b).unwrap();

    // Two jobs must be inside the fake build at the same time: each creates
    // its started marker and then waits for the other marker (10s timeout).
    let script = directory.path().join("fake-lingopack");
    let script_body = [
        "#!/bin/sh",
        "set -eu",
        "barrier=\"${LINGOPACK_WORKER_TEST_BARRIER:?}\"",
        "id=\"$(basename \"$2\")\"" ,
        ": > \"$barrier/started-$id\"",
        "if [ \"$id\" = \"job-a\" ] || [ \"$id\" = \"job-b\" ]; then",
        "  i=0",
        "  while [ ! -e \"$barrier/started-job-a\" ] || [ ! -e \"$barrier/started-job-b\" ]; do",
        "    i=$((i + 1))",
        "    if [ \"$i\" -ge 100 ]; then",
        "      printf '{\"success\":false}\n'",
        "      exit 1",
        "    fi",
        "    sleep 0.1",
        "  done",
        "  # Outlive the 1500ms lease so each job must renew at least once.",
        "  sleep 2.2",
        "fi",
        "printf '{\"success\":true,\"artifact_digest\":\"sha256:%s\",\"plan_digest\":\"plan-%s\"}\n' \"$id\" \"$id\"",
    ]
    .join("\n");
    std::fs::write(&script, script_body).unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let coordinator = Arc::new(Coordinator::new());
    let options = ServerOptions::with_auth(SECRET).with_rate_limit(RateLimitConfig {
        max_requests: 0,
        window_seconds: 0,
    });
    let server_coordinator = Arc::clone(&coordinator);
    std::thread::spawn(move || {
        let _ = serve(listener, server_coordinator, options);
    });
    let base = format!("http://{address}");

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("conc-tenant-{suffix}");
    let worker_id = format!("conc-worker-{suffix}");
    let exec_a = format!("conc-a-{suffix}");
    let exec_b = format!("conc-b-{suffix}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = sign_token(
        SECRET,
        &worker_claims(
            &worker_id,
            vec![tenant.clone()],
            now,
            3600,
            format!("conc-jti-{suffix}"),
            false,
        ),
    )
    .unwrap();
    coordinator
        .submit_job(job(&exec_a, &project_a, &tenant), None)
        .unwrap();
    coordinator
        .submit_job(job(&exec_b, &project_b, &tenant), None)
        .unwrap();

    let worker_binary = env!("CARGO_BIN_EXE_lingopack-coordinator");
    let work_dir = directory.path().join("worker-work");
    let child = Command::new(worker_binary)
        .arg("worker")
        .arg("--coordinator")
        .arg(&base)
        .arg("--token")
        .arg(&token)
        .arg("--lingopack")
        .arg(&script)
        .arg("--work-dir")
        .arg(&work_dir)
        .arg("--lease-ms")
        .arg("1500")
        .arg("--max-concurrency")
        .arg("2")
        .env("LINGOPACK_WORKER_TEST_BARRIER", &barrier)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coordinator worker");
    let mut worker = WorkerGuard(Some(child));

    let deadline = Instant::now() + Duration::from_secs(30);
    let (record_a, record_b) = loop {
        let record_a = coordinator.get_job(&exec_a).unwrap().unwrap();
        let record_b = coordinator.get_job(&exec_b).unwrap().unwrap();
        let terminal = |status| {
            matches!(
                status,
                JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
            )
        };
        if terminal(record_a.status) && terminal(record_b.status) {
            break (record_a, record_b);
        }
        if let Some(child) = worker.0.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                panic!("worker exited early with {status}");
            }
        }
        if Instant::now() >= deadline {
            let logs = worker.stop();
            panic!("timed out waiting for concurrent jobs; worker logs:\n{logs}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let logs = worker.stop();
    assert_eq!(
        record_a.status,
        JobStatus::Succeeded,
        "job-a failed; logs:\n{logs}"
    );
    assert_eq!(
        record_b.status,
        JobStatus::Succeeded,
        "job-b failed; logs:\n{logs}"
    );
    assert_eq!(record_a.attempts, 1, "job-a attempts");
    assert_eq!(record_b.attempts, 1, "job-b attempts");
    assert_eq!(record_a.lease_generation, 1, "job-a generation");
    assert_eq!(record_b.lease_generation, 1, "job-b generation");
    assert!(record_a
        .result
        .as_ref()
        .is_some_and(|result| result.artifact_digest.as_deref() == Some("sha256:job-a")));
    assert!(record_b
        .result
        .as_ref()
        .is_some_and(|result| result.artifact_digest.as_deref() == Some("sha256:job-b")));
    assert_eq!(record_a.attempts, 1);
    let worker_record = coordinator
        .list_workers()
        .unwrap()
        .into_iter()
        .find(|worker| worker.worker_id == worker_id)
        .expect("registered worker");
    assert_eq!(worker_record.capabilities.max_concurrency, 2);
    assert!(
        barrier.join("started-job-a").exists() && barrier.join("started-job-b").exists(),
        "both jobs must have started; logs:\n{logs}"
    );
}
