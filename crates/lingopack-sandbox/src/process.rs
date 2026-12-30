use std::io::Write;
use std::process::Stdio;
use std::time::{Duration, Instant};

use lingopack_core::model::BackendKind;
use lingopack_core::{LingoPackError, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::StageOutput;

const CHUNK: usize = 16 * 1024;

fn stream_live(
    redactor: &lingopack_security::SecretRedactor,
    pending: &mut Vec<u8>,
    chunk: &[u8],
    finish: bool,
) {
    pending.extend_from_slice(chunk);
    while let Some(position) = pending
        .iter()
        .position(|byte| *byte == b'\n' || *byte == b'\r')
    {
        let line: Vec<u8> = pending.drain(..=position).collect();
        let text = redactor.redact(&String::from_utf8_lossy(&line));
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(text.as_bytes());
        let _ = stderr.flush();
    }
    if (finish || pending.len() > 64 * 1024) && !pending.is_empty() {
        let text = redactor.redact(&String::from_utf8_lossy(pending));
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(text.as_bytes());
        let _ = stderr.flush();
        pending.clear();
    }
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: u64,
    live: Option<lingopack_security::SecretRedactor>,
) -> (Vec<u8>, u64, bool) {
    let mut kept = Vec::new();
    let mut total = 0u64;
    let mut truncated = false;
    let mut buffer = vec![0u8; CHUNK];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => {
                if let Some(redactor) = &live {
                    stream_live(redactor, &mut pending, &[], true);
                }
                break;
            }
            Ok(read) => {
                if let Some(redactor) = &live {
                    stream_live(redactor, &mut pending, &buffer[..read], false);
                }
                total = total.saturating_add(read as u64);
                let room = limit.saturating_sub(kept.len() as u64) as usize;
                if room > 0 {
                    kept.extend_from_slice(&buffer[..read.min(room)]);
                }
                if (kept.len() as u64) < total {
                    truncated = true;
                }
                if total > limit.saturating_mul(8) {
                    // Stop retaining and stop counting precisely; keep draining would
                    // allow a log flood to run forever, so close the pipe. The child will
                    // receive EPIPE/SIGPIPE and be terminated by the caller if needed.
                    truncated = true;
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (kept, total, truncated)
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    // SAFETY: `pid` is the process-group id we assigned at spawn time with
    // `process_group(0)`. A negative pid targets only that group. Killing a
    // process group is inherently asynchronous; ESRCH (already exited) is benign.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: u32) {}

/// Kills the spawned process group if the execution future is cancelled or
/// dropped before normal completion. This closes the orphaned-child gap that
/// `kill_on_drop(true)` alone leaves for shell/process trees.
struct ProcessGroupGuard {
    pid: u32,
    armed: bool,
}

impl ProcessGroupGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if self.armed && self.pid != 0 {
            kill_process_group(self.pid);
        }
    }
}

/// Spawn a prepared command with bounded output capture, process-group cleanup,
/// and a hard timeout. The caller is responsible for building the command with
/// its desired environment and (for local backends) any pre_exec limits.
pub async fn run_command(
    mut command: Command,
    timeout: Duration,
    max_output: u64,
    backend: BackendKind,
) -> Result<StageOutput> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        command.process_group(0);
    }
    let started = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|e| LingoPackError::Backend(format!("failed to start stage process: {e}")))?;
    let pid = child.id().unwrap_or(0);
    let mut group_guard = ProcessGroupGuard { pid, armed: true };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| LingoPackError::Backend("stdout pipe missing".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| LingoPackError::Backend("stderr pipe missing".into()))?;
    let live = std::env::var("LINGOPACK_LIVE_OUTPUT").ok().as_deref() == Some("1");
    let redactor = if live {
        let mut redactor = lingopack_security::SecretRedactor::new();
        redactor.add_from_env_prefix("LINGOPACK_SECRET_");
        Some(redactor)
    } else {
        None
    };
    let out_task = tokio::spawn(read_bounded(stdout, max_output, redactor.clone()));
    let err_task = tokio::spawn(read_bounded(stderr, max_output, redactor));
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(result) => result.map_err(|e| {
            LingoPackError::Backend(format!("failed to wait for stage process: {e}"))
        })?,
        Err(_) => {
            if pid != 0 {
                kill_process_group(pid);
            }
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            let (stdout_partial, _, _) = out_task.await.unwrap_or_default();
            let (stderr_partial, _, _) = err_task.await.unwrap_or_default();
            let mut out = String::from("[stage timed out; process group killed]\n");
            out.push_str(&String::from_utf8_lossy(&stdout_partial));
            out.push_str(&String::from_utf8_lossy(&stderr_partial));
            return Ok(StageOutput {
                exit_code: None,
                stdio: out,
                timed_out: true,
                truncated: false,
                duration_ms: started.elapsed().as_millis() as u64,
                backend,
            });
        }
    };
    group_guard.disarm();
    let (stdout_bytes, _stdout_total, stdout_truncated) = out_task.await.unwrap_or_default();
    let (stderr_bytes, _stderr_total, stderr_truncated) = err_task.await.unwrap_or_default();
    let mut stdio = String::new();
    stdio.push_str(&String::from_utf8_lossy(&stdout_bytes));
    if !stderr_bytes.is_empty() {
        if !stdio.is_empty() && !stdio.ends_with('\n') {
            stdio.push('\n');
        }
        stdio.push_str(&String::from_utf8_lossy(&stderr_bytes));
    }
    Ok(StageOutput {
        exit_code: status.code(),
        stdio,
        timed_out: false,
        truncated: stdout_truncated || stderr_truncated,
        duration_ms: started.elapsed().as_millis() as u64,
        backend,
    })
}
