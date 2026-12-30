use std::io::Read;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{serve, Coordinator, WorkerCapabilities};

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn http_post(url: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .build(),
    );
    match agent.post(url).send_json(body.clone()) {
        Ok(mut response) => {
            let mut text = String::new();
            response
                .body_mut()
                .as_reader()
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())?;
            serde_json::from_str(&text).map_err(|e| format!("invalid response: {e}"))
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("HTTP {code}")),
        Err(error) => Err(error.to_string()),
    }
}

fn http_get(url: &str) -> Result<serde_json::Value, String> {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .build(),
    );
    match agent.get(url).call() {
        Ok(mut response) => {
            let mut text = String::new();
            response
                .body_mut()
                .as_reader()
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())?;
            serde_json::from_str(&text).map_err(|e| format!("invalid response: {e}"))
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("HTTP {code}")),
        Err(error) => Err(error.to_string()),
    }
}

fn run_worker(args: &[String]) -> Result<(), String> {
    let coordinator = arg(args, "--coordinator").ok_or("--coordinator URL is required")?;
    let coordinator = coordinator.trim_end_matches('/').to_string();
    let worker_id =
        arg(args, "--worker-id").unwrap_or_else(|| format!("worker-{}", std::process::id()));
    let architecture =
        arg(args, "--architecture").unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let cpu_millis: u32 = arg(args, "--cpu-millis")
        .and_then(|v| v.parse().ok())
        .unwrap_or(8000);
    let memory_mib: u64 = arg(args, "--memory-mib")
        .and_then(|v| v.parse().ok())
        .unwrap_or(8192);
    let disk_mib: u64 = arg(args, "--disk-mib")
        .and_then(|v| v.parse().ok())
        .unwrap_or(16384);
    let max_concurrency: u32 = arg(args, "--max-concurrency")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let cache_project = arg(args, "--cache-project");
    let lingopack = arg(args, "--lingopack").unwrap_or_else(|| "lingopack".into());
    let work_dir = arg(args, "--work-dir")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "lingopack-worker-{worker_id}-{}",
                std::process::id()
            ))
        });
    std::fs::create_dir_all(&work_dir)
        .map_err(|e| format!("cannot create worker directory: {e}"))?;
    let lease_ms: u64 = arg(args, "--lease-ms")
        .and_then(|v| v.parse().ok())
        .unwrap_or(60_000);
    let capabilities = WorkerCapabilities {
        architecture,
        cpu_millis,
        memory_mib,
        disk_mib,
        max_concurrency,
        cache_projects: cache_project.into_iter().collect(),
    };
    http_post(
        &format!("{coordinator}/workers/register"),
        &serde_json::json!({"worker_id": worker_id, "capabilities": capabilities}),
    )?;
    eprintln!("worker {worker_id} registered with {coordinator}");
    loop {
        let _ = http_post(
            &format!("{coordinator}/workers/{worker_id}/heartbeat"),
            &serde_json::json!({}),
        );
        let lease = match http_post(
            &format!("{coordinator}/workers/{worker_id}/lease"),
            &serde_json::json!({"lease_ms": lease_ms}),
        ) {
            Ok(value) => value
                .get("lease")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            Err(error) => {
                eprintln!("lease request failed: {error}");
                std::thread::sleep(Duration::from_millis(1000));
                continue;
            }
        };
        if lease.is_null() {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        let execution_id = lease
            .pointer("/job/request/execution_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let project = lease
            .pointer("/job/request/project_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let attempt = lease.get("attempt").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let arguments: Vec<String> = lease
            .pointer("/job/request/arguments")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        eprintln!("leasing {execution_id} attempt {attempt} for {project}");
        let mut command = Command::new(&lingopack);
        command
            .arg("build")
            .arg(&project)
            .args(&arguments)
            .arg("--json");
        command
            .current_dir(&work_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let _ = http_post(
                    &format!("{coordinator}/jobs/{execution_id}/fail"),
                    &serde_json::json!({"worker_id": worker_id, "attempt": attempt, "retryable": true, "error": format!("spawn failed: {error}")}),
                );
                continue;
            }
        };
        let started = Instant::now();
        let mut last_renew = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if last_renew.elapsed() >= Duration::from_millis((lease_ms / 3).max(100)) {
                        match http_post(
                            &format!("{coordinator}/jobs/{execution_id}/renew"),
                            &serde_json::json!({"worker_id": worker_id, "attempt": attempt, "lease_ms": lease_ms}),
                        ) {
                            Ok(_) => last_renew = Instant::now(),
                            Err(error) => {
                                eprintln!("lease renew failed for {execution_id}: {error}");
                                let _ = child.kill();
                                break None;
                            }
                        }
                    }
                    if started.elapsed() > Duration::from_secs(6 * 3600) {
                        let _ = child.kill();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(error) => {
                    eprintln!("wait failed: {error}");
                    let _ = child.kill();
                    break None;
                }
            }
        };
        let output = child.wait_with_output().ok();
        let stdout = output
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let parsed: Option<serde_json::Value> = serde_json::from_str(stdout.trim()).ok();
        let success = status.is_some_and(|s| s.success())
            && parsed
                .as_ref()
                .and_then(|p| p.get("success"))
                .and_then(|v| v.as_bool())
                != Some(false);
        if success {
            let result_digest = parsed
                .as_ref()
                .and_then(|p| {
                    p.get("artifact_digest")
                        .or_else(|| p.get("plan_digest"))
                        .or_else(|| p.get("build_id"))
                })
                .and_then(|v| v.as_str())
                .unwrap_or("completed")
                .to_string();
            let artifact_digest = parsed
                .as_ref()
                .and_then(|p| p.get("artifact_digest"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let _ = http_post(
                &format!("{coordinator}/jobs/{execution_id}/complete"),
                &serde_json::json!({"worker_id": worker_id, "attempt": attempt, "result": {"result_digest": result_digest, "artifact_digest": artifact_digest, "metadata": parsed}}),
            );
            eprintln!("published result for {execution_id}");
        } else {
            let code = status.and_then(|s| s.code()).unwrap_or(-1);
            let _ = http_post(
                &format!("{coordinator}/jobs/{execution_id}/fail"),
                &serde_json::json!({"worker_id": worker_id, "attempt": attempt, "retryable": false, "error": format!("build exited with {code}")}),
            );
            eprintln!("failed {execution_id}");
        }
    }
}

/// Run the coordinator or worker command line from an argument vector.
pub fn run_cli(args: Vec<String>) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("serve") => {
            let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:8787".into());
            TcpListener::bind(&listen)
                .map_err(|e| e.to_string())
                .and_then(|listener| {
                    eprintln!("lingopack coordinator listening on {listen}");
                    serve(listener, Arc::new(Coordinator::new())).map_err(|e| e.to_string())
                })
        }
        Some("worker") => run_worker(&args),
        Some("health") => {
            let coordinator =
                arg(&args, "--coordinator").unwrap_or_else(|| "http://127.0.0.1:8787".into());
            http_get(&format!("{}/workers", coordinator.trim_end_matches('/')))
                .map(|v| println!("{}", serde_json::to_string(&v).unwrap_or_default()))
                .map_err(|e| e.to_string())
        }
        _ => Err(
            "usage: coordinator serve --listen HOST:PORT | worker --coordinator URL [...options]"
                .into(),
        ),
    }
}
