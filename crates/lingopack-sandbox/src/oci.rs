use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use async_trait::async_trait;
use lingopack_core::model::{BackendKind, NetworkPolicy};
use lingopack_core::{LingoPackError, Result};
use tokio::process::Command;

use crate::local::which;
use crate::process::run_command;
use crate::{BackendCapabilities, ExecutionBackend, SandboxSpec, StageOutput};

fn probe_output(program: &Path, args: &[&str]) -> Option<String> {
    let output = StdCommand::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}

fn podman_rootless() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let podman = which("podman")?;
    let value = probe_output(
        &podman,
        &["info", "--format", "{{.Host.Security.Rootless}}"],
    )?;
    value.trim().eq_ignore_ascii_case("true").then_some(podman)
}

fn docker_rootless() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let docker = which("docker")?;
    let value = probe_output(&docker, &["info", "--format", "{{json .SecurityOptions}}"])?;
    value
        .to_ascii_lowercase()
        .contains("rootless")
        .then_some(docker)
}

pub fn capabilities() -> BackendCapabilities {
    let podman = podman_rootless();
    let docker = docker_rootless();
    let available = podman.is_some();
    let reason = if available {
        None
    } else if !cfg!(target_os = "linux") {
        Some("OCI builds require a rootless Linux runtime/image with the selected toolchains; this host has no such runtime configured. Use sandbox-exec on macOS or a Linux worker with rootless podman".into())
    } else if docker.is_some() {
        Some("rootful or rootless Docker cannot keep a non-root container UID write-compatible with host-owned workspace files in this release; install rootless podman or use bubblewrap".into())
    } else {
        Some("no rootless podman runtime detected on this Linux host".into())
    };
    BackendCapabilities {
        kind: BackendKind::Oci,
        name: "Rootless Podman OCI container".into(),
        available,
        isolation: if available { "unprivileged user namespace, mount/PID/IPC/UTS/network namespaces, non-root container UID, all capabilities dropped, no Docker socket, read-only root filesystem".into() } else { "unavailable".into() },
        rootless: true,
        separate_kernel: false,
        network_modes: vec!["deny".into(), "allow".into()],
        reason,
        residual_risks: vec![
            "Shares the host kernel; use the microVM backend for hostile multi-tenant workloads requiring kernel isolation".into(),
            "Workspace total disk usage relies on per-file limits and host project quotas; no filesystem project quota is enforced by this backend".into(),
            "The base image is referenced by tag by default; pin it by digest with LINGOPACK_OCI_IMAGE for reproducible builds".into(),
        ],
    }
}

pub struct OciBackend;

fn container_name() -> String {
    format!(
        "lingopack-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    )
}

fn image_name(spec: &SandboxSpec) -> String {
    spec.image
        .clone()
        .or_else(|| std::env::var("LINGOPACK_OCI_IMAGE").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("docker.io/library/{}", lingopack_core::images::UBUNTU_IMAGE))
}

fn docker_host_paths(spec: &SandboxSpec) -> Vec<(PathBuf, String)> {
    let mut mounts = Vec::new();
    for path in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/usr/local"] {
        let source = PathBuf::from(path);
        if source.exists() {
            mounts.push((source, path.to_string()));
        }
    }
    for path in &spec.allowed_read_paths {
        if let Ok(canonical) = fs::canonicalize(path) {
            let text = canonical.to_string_lossy().to_string();
            if canonical.is_absolute()
                && text != "/"
                && text != "/home"
                && text != "/Users"
                && !text.starts_with("/proc")
                && !text.starts_with("/sys")
            {
                mounts.push((canonical.clone(), text));
            }
        }
    }
    mounts
}

#[async_trait]
impl ExecutionBackend for OciBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Oci
    }
    fn capabilities(&self) -> BackendCapabilities {
        capabilities()
    }

    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "OCI backend unavailable".into()),
            ));
        }
        if matches!(spec.network, NetworkPolicy::Allowlist(_)) {
            return Err(LingoPackError::Unsupported(
                "network allowlists are not enforced by the OCI backend".into(),
            ));
        }
        let podman = podman_rootless().ok_or_else(|| {
            LingoPackError::Backend("rootless podman disappeared during preflight".into())
        })?;
        let workspace = lingopack_security::canonical_root(&spec.workspace)?;
        lingopack_core::path::validate_relative_path(&spec.working_directory, true)?;
        let image = image_name(spec);
        // Refuse to pull implicitly. The operator must pre-pull and, for
        // reproducible builds, pin the image by digest.
        let inspect = StdCommand::new(&podman)
            .args(["image", "inspect", &image, "--format", "{{.Id}}"])
            .output()
            .map_err(|e| LingoPackError::Backend(format!("cannot run podman: {e}")))?;
        if !inspect.status.success() {
            return Err(LingoPackError::Backend(format!("OCI image '{image}' is not present locally; pre-pull it explicitly and pin a digest with LINGOPACK_OCI_IMAGE")));
        }
        let name = container_name();
        let host_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(4)
            .max(1);
        let cpus = format!(
            "{:.3}",
            spec.resources.cpu_millis.min(host_cpus * 1000) as f64 / 1000.0
        );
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
            args.extend([
                "--user".into(),
                format!("{uid}:{gid}"),
                "--userns=keep-id".into(),
            ]);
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
        lingopack_core::path::validate_relative_path(&spec.working_directory, true)?;
        if spec.working_directory != "." {
            cwd = format!("/workspace/{}", spec.working_directory);
        }
        args.extend(["--workdir".into(), cwd]);
        args.extend([
            "--volume".into(),
            format!("{}:/workspace:rw", workspace.display()),
        ]);
        for (source, target) in docker_host_paths(spec) {
            args.extend([
                "--volume".into(),
                format!("{}:{}:ro", source.display(), target),
            ]);
        }
        // Environment values travel through the podman client environment, not argv.
        let mut container_env: Vec<(String, String)> = Vec::new();
        for (key, value) in &spec.environment {
            let rewritten = value.replace("${WORKSPACE}", "/workspace");
            container_env.push((key.clone(), rewritten));
        }
        container_env.push(("HOME".into(), "/workspace/.lingopack/home".into()));
        container_env.push(("TMPDIR".into(), "/workspace/.lingopack/tmp".into()));
        container_env.push(("TMP".into(), "/workspace/.lingopack/tmp".into()));
        container_env.push(("TEMP".into(), "/workspace/.lingopack/tmp".into()));
        container_env.push(("LANG".into(), "C.UTF-8".into()));
        container_env.push(("LC_ALL".into(), "C.UTF-8".into()));
        container_env.push(("TZ".into(), "UTC".into()));
        for (key, _) in &container_env {
            args.extend(["-e".into(), key.clone()]);
        }
        args.push(image);
        args.extend(spec.command.clone());

        let mut command = Command::new(&podman);
        command.args(&args);
        command.env_clear();
        for (key, value) in &container_env {
            command.env(key, value);
        }
        let output = run_command(
            command,
            spec.timeout,
            spec.resources.max_output_bytes,
            BackendKind::Oci,
        )
        .await;
        // Always attempt forced cleanup; --rm handles normal exits, this covers
        // timeouts, cancellation, and container-runtime wedges.
        let _ = tokio::process::Command::new(&podman)
            .args(["rm", "-f", &name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_backend_fails_closed_with_a_reason() {
        let caps = capabilities();
        if !caps.available {
            assert!(caps.reason.is_some());
            assert!(!caps.separate_kernel);
        } else {
            assert!(caps.rootless);
        }
    }

    #[test]
    fn default_image_is_explicit() {
        let spec = SandboxSpec {
            workspace: PathBuf::from("/tmp"),
            working_directory: ".".into(),
            command: vec!["true".into()],
            environment: Default::default(),
            network: NetworkPolicy::Deny,
            resources: lingopack_core::model::ResourceLimits::default(),
            timeout: std::time::Duration::from_secs(5),
            allowed_read_paths: vec![],
            image: None,
        };
        assert!(image_name(&spec).contains("ubuntu"));
    }
}
