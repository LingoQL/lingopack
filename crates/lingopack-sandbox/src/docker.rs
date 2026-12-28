//! Docker container backend for Linux containers on Docker Desktop and Linux
//! hosts. Builds execute inside an isolated container with a read-only root
//! filesystem, dropped capabilities, resource limits and only the workspace
//! bind-mounted read-write.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lingopack_core::model::{BackendKind, NetworkPolicy};
use lingopack_core::{LingoPackError, Result};
use tokio::process::Command;

use crate::local::which;
use crate::process::run_command;
use crate::{BackendCapabilities, ExecutionBackend, SandboxSpec, StageOutput};

fn docker_program() -> Option<PathBuf> {
    which("docker").or_else(|| which("docker.exe"))
}

fn probe_output(program: &Path, args: &[&str]) -> Option<String> {
    let output = StdCommand::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}

fn security_options(program: &Path) -> String {
    probe_output(program, &["info", "--format", "{{json .SecurityOptions}}"])
        .unwrap_or_default()
        .to_ascii_lowercase()
}

pub fn capabilities() -> BackendCapabilities {
    let program = docker_program();
    let server = program
        .as_ref()
        .and_then(|p| probe_output(p, &["version", "--format", "{{.Server.Version}}"]));
    let available = program.is_some() && server.is_some();
    let rootless = program
        .as_ref()
        .map(|p| security_options(p).contains("rootless"))
        .unwrap_or(false);
    let desktop = cfg!(any(target_os = "macos", target_os = "windows"))
        || program
            .as_ref()
            .map(|p| {
                probe_output(p, &["info", "--format", "{{.OperatingSystem}}"])
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("docker desktop")
            })
            .unwrap_or(false);
    let reason = if available {
        None
    } else if program.is_none() {
        Some("Docker CLI was not found on PATH. Install Docker Desktop (https://docs.docker.com/get-docker/) or Docker Engine + CLI, then run 'docker info' and retry. On Windows/macOS Docker Desktop provides the Linux container VM used by LingoPack.".into())
    } else {
        Some("Docker CLI is installed but the Docker daemon is not reachable (run 'docker info' to diagnose; start Docker Desktop or the Docker service).".into())
    };
    BackendCapabilities {
        kind: BackendKind::Docker,
        name: "Docker Linux container (Docker Desktop / Engine)".into(),
        available,
        isolation: if available {
            if desktop && !rootless {
                "Docker Desktop Linux VM with a restricted non-root container: read-only rootfs, ALL capabilities dropped, no-new-privileges, pids/memory/CPU limits, workspace-only rw bind mount, no host Docker socket inside the container".into()
            } else {
                "Docker Linux container: read-only rootfs, ALL capabilities dropped, no-new-privileges, pids/memory/CPU limits, workspace-only rw bind mount, no host Docker socket inside the container".into()
            }
        } else {
            "unavailable".into()
        },
        rootless,
        separate_kernel: desktop,
        network_modes: vec!["deny".into(), "allow".into()],
        reason,
        residual_risks: vec![
            "Docker Engine on a Linux host shares the host kernel unless Docker is itself running in a VM; use rootless/bubblewrap or a VM worker for hostile multi-tenant workloads.".into(),
            "The Docker daemon is a privileged host service. LingoPack invokes the docker CLI but never mounts the Docker socket or Windows named pipe into build containers.".into(),
            "Container images are operator-controlled and must be pre-pulled. Pin an image by digest with --image for reproducible builds.".into(),
            "Workspace total disk usage relies on per-file limits and host project quotas, not a filesystem project quota.".into(),
        ],
    }
}

/// Upper bound on waiting for `docker rm -f` when a build is cancelled.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct DockerBackend;

fn container_name() -> String {
    format!(
        "lingopack-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    )
}

fn image_name(spec: &SandboxSpec) -> String {
    spec.image
        .clone()
        .or_else(|| std::env::var("LINGOPACK_CONTAINER_IMAGE").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "ubuntu:24.04".into())
}

/// Environment passed into the build container.
///
/// `PATH` and `RUSTUP_HOME` are deliberately not forwarded: the stage values
/// describe the host, while the image's own values locate its toolchains (for
/// example `/usr/local/go/bin`, `/usr/local/cargo/bin`, `/opt/java/openjdk/bin`).
fn container_environment(environment: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut container_env: Vec<(String, String)> = environment
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "PATH"
                    | "HOME"
                    | "RUSTUP_HOME"
                    | "TMPDIR"
                    | "TMP"
                    | "TEMP"
                    | "LANG"
                    | "LC_ALL"
                    | "TZ"
            )
        })
        .map(|(key, value)| {
            (
                key.clone(),
                value.replace(concat!("$", "{WORKSPACE}"), "/workspace"),
            )
        })
        .collect();
    for (key, value) in [
        ("HOME", "/workspace/.lingopack/home"),
        ("TMPDIR", "/workspace/.lingopack/tmp"),
        ("TMP", "/workspace/.lingopack/tmp"),
        ("TEMP", "/workspace/.lingopack/tmp"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
        ("TZ", "UTC"),
    ] {
        container_env.push((key.into(), value.into()));
    }
    container_env
}

/// Removes the build container if the stage future is dropped (Ctrl-C or a
/// failed sibling stage). Killing the docker CLI does not stop the container,
/// because it is owned by the daemon.
struct ContainerCleanupGuard {
    docker: PathBuf,
    name: String,
    armed: bool,
}

impl ContainerCleanupGuard {
    fn new(docker: PathBuf, name: String) -> Self {
        Self {
            docker,
            name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ContainerCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut command = StdCommand::new(&self.docker);
        command
            .args(["rm", "-f", &self.name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // A second Ctrl-C must not interrupt the cleanup itself.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let Ok(mut child) = command.spawn() else {
            return;
        };
        // Wait so the container stops writing before the workspace is deleted,
        // but never hang on an unresponsive daemon.
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                _ => return,
            }
        }
    }
}

#[async_trait]
impl ExecutionBackend for DockerBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Docker
    }

    fn capabilities(&self) -> BackendCapabilities {
        capabilities()
    }

    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "Docker backend unavailable".into()),
            ));
        }
        if matches!(spec.network, NetworkPolicy::Allowlist(_)) {
            return Err(LingoPackError::Unsupported(
                "network allowlists are not enforced by the Docker backend".into(),
            ));
        }
        let docker = docker_program().ok_or_else(|| {
            LingoPackError::Backend("docker CLI disappeared during preflight".into())
        })?;
        let workspace = lingopack_security::canonical_root(&spec.workspace)?;
        lingopack_core::path::validate_relative_path(&spec.working_directory, true)?;
        let image = image_name(spec);
        let inspect = StdCommand::new(&docker)
            .args(["image", "inspect", &image, "--format", "{{.Id}}"])
            .output()
            .map_err(|e| LingoPackError::Backend(format!("cannot run docker: {e}")))?;
        if !inspect.status.success() {
            return Err(LingoPackError::Backend(format!(
                "container image '{image}' is not present locally; run 'docker pull {image}' first or pass --image with a pre-pulled image containing the toolchains this project needs"
            )));
        }
        let _ = fs::create_dir_all(workspace.join(".lingopack/home"));
        let _ = fs::create_dir_all(workspace.join(".lingopack/tmp"));
        let name = container_name();
        let cpus = format!("{:.3}", spec.resources.cpu_millis as f64 / 1000.0);
        let memory = format!("{}m", spec.resources.memory_mib);
        let ulimit_fsize = spec.resources.max_file_size_mib.saturating_mul(1024 * 1024);
        let tmpfs_size = spec.resources.disk_mib.clamp(64, 1024);
        let mut args: Vec<String> = vec![
            "run".into(),
            "--rm".into(),
            "--pull=never".into(),
            "--name".into(),
            name.clone(),
            "--cap-drop".into(),
            "ALL".into(),
            "--security-opt".into(),
            "no-new-privileges:true".into(),
            "--read-only".into(),
            "--pids-limit".into(),
            spec.resources.pids_limit.to_string(),
            "--memory".into(),
            memory,
            "--memory-swap".into(),
            format!("{}m", spec.resources.memory_mib),
            "--cpus".into(),
            cpus,
            "--ulimit".into(),
            format!("nofile={}:{}", spec.resources.nofile, spec.resources.nofile),
            "--ulimit".into(),
            format!("fsize={ulimit_fsize}:{ulimit_fsize}"),
            "--tmpfs".into(),
            format!("/tmp:rw,nosuid,nodev,size={tmpfs_size}m"),
        ];
        #[cfg(unix)]
        {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            args.extend(["--user".into(), format!("{uid}:{gid}")]);
        }
        args.extend([
            "--network".into(),
            if spec.network == NetworkPolicy::Deny {
                "none".into()
            } else {
                "bridge".into()
            },
        ]);
        let mut cwd = "/workspace".to_string();
        if spec.working_directory != "." {
            cwd = format!(
                "/workspace/{}",
                spec.working_directory
                    .trim_start_matches("./")
                    .trim_end_matches('/')
            );
        }
        args.extend(["--workdir".into(), cwd]);
        args.extend([
            "--volume".into(),
            format!("{}:/workspace:rw", workspace.display()),
        ]);
        let container_env = container_environment(&spec.environment);
        for (key, _) in &container_env {
            args.extend(["-e".into(), key.clone()]);
        }
        args.push(image);
        args.extend(spec.command.clone());

        let mut command = Command::new(&docker);
        command.args(&args);
        command.env_clear();
        // Pass only Docker endpoint configuration to the docker CLI process,
        // never into the build container environment.
        for key in [
            "HOME",
            "USERPROFILE",
            "PATH",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "DOCKER_CONTEXT",
            "XDG_RUNTIME_DIR",
            "TMPDIR",
            "TEMP",
            "TMP",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        for (key, value) in &container_env {
            // HOME/TMPDIR etc. are container-side values and must not
            // overwrite the Docker CLI's own client environment.
            if matches!(
                key.as_str(),
                "HOME" | "TMPDIR" | "TMP" | "TEMP" | "LANG" | "LC_ALL" | "TZ"
            ) {
                continue;
            }
            command.env(key, value);
        }
        let mut cleanup = ContainerCleanupGuard::new(docker.clone(), name.clone());
        let output = run_command(
            command,
            spec.timeout,
            spec.resources.max_output_bytes,
            BackendKind::Docker,
        )
        .await;
        let _ = tokio::process::Command::new(&docker)
            .args(["rm", "-f", &name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
        cleanup.disarm();
        output
    }
}

/// Inspect the locally cached container image ID for cache identity. Returns a
/// stable placeholder when the image has not been pulled yet; execution will
/// report the actionable pull error.
pub fn image_identity(image: &str) -> String {
    if let Some(docker) = docker_program() {
        if let Some(id) = probe_output(&docker, &["image", "inspect", image, "--format", "{{.Id}}"])
        {
            let id = id.trim();
            if !id.is_empty() {
                return format!(
                    "docker-image:{image}:{}",
                    id.chars().take(32).collect::<String>()
                );
            }
        }
    }
    format!("docker-image:{image}:not-pulled")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_capability_reports_actionable_reason_or_isolation() {
        let caps = capabilities();
        if !caps.available {
            assert!(caps.reason.is_some());
        } else {
            assert!(caps.network_modes.contains(&"deny".into()));
            assert!(caps.network_modes.contains(&"allow".into()));
        }
    }

    #[test]
    fn container_environment_keeps_the_image_path() {
        let environment = BTreeMap::from([
            ("PATH".to_string(), "/home/user/bin".to_string()),
            ("RUSTUP_HOME".to_string(), "/home/user/.rustup".to_string()),
            (
                "CARGO_HOME".to_string(),
                ".lingopack/cargo-home".to_string(),
            ),
            (
                "GOCACHE".to_string(),
                concat!("$", "{WORKSPACE}/gocache").to_string(),
            ),
        ]);
        let env: BTreeMap<String, String> =
            container_environment(&environment).into_iter().collect();
        assert!(!env.contains_key("PATH"));
        assert!(!env.contains_key("RUSTUP_HOME"));
        assert_eq!(env["CARGO_HOME"], ".lingopack/cargo-home");
        assert_eq!(env["GOCACHE"], "/workspace/gocache");
        assert_eq!(env["HOME"], "/workspace/.lingopack/home");
    }

    #[cfg(unix)]
    #[test]
    fn dropped_stage_removes_its_container() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let docker = dir.path().join("docker");
        let log = dir.path().join("calls");
        fs::write(
            &docker,
            format!("#!/bin/sh\necho \"$@\" >> '{}'\n", log.display()),
        )
        .unwrap();
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();

        let mut finished = ContainerCleanupGuard::new(docker.clone(), "finished".into());
        finished.disarm();
        drop(finished);
        assert!(!log.exists());

        drop(ContainerCleanupGuard::new(docker, "cancelled".into()));
        assert_eq!(fs::read_to_string(&log).unwrap(), "rm -f cancelled\n");
    }

    #[test]
    fn image_identity_is_deterministic_for_missing_image() {
        let a = image_identity("lingopack-does-not-exist:0.0.1");
        let b = image_identity("lingopack-does-not-exist:0.0.1");
        assert_eq!(a, b);
        assert!(a.starts_with("docker-image:lingopack-does-not-exist:0.0.1:"));
    }
}
