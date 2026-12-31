//! Docker container backend for Linux containers on Docker Desktop and Linux
//! hosts. Builds execute inside an isolated container with a read-only root
//! filesystem, dropped capabilities, resource limits and only the workspace
//! bind-mounted read-write.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lingopack_core::model::{BackendKind, NetworkPolicy, ResourceLimits};
use lingopack_core::{LingoPackError, Result};
use tokio::process::Command;

use crate::local::which;
use crate::netgateway::{start_gateway, GatewaySetup};
use crate::process::run_command;
use crate::{BackendCapabilities, ExecutionBackend, SandboxSpec, StageOutput};

/// Synchronous cleanup guard so cancellation, timeout, and dropped futures
/// always remove the build container. `--rm` handles normal exits; this covers
/// the cancellation window where the async handler never resumes.
struct ContainerCleanup {
    docker: PathBuf,
    name: String,
}

impl Drop for ContainerCleanup {
    fn drop(&mut self) {
        // Never let a wedged Docker daemon hang cancellation/timeout cleanup:
        // wait at most LINGOPACK_DOCKER_CLEANUP_TIMEOUT_SECS (default 10s) and
        // kill the CLI child if it does not return in time.
        let _ = run_docker_bounded(
            &self.docker,
            &["rm", "-f", &self.name],
            docker_cleanup_timeout(),
        );
    }
}

/// Bounded cleanup timeout for `docker rm -f` / `docker network rm`.
pub(crate) fn docker_cleanup_timeout() -> Duration {
    let secs = std::env::var("LINGOPACK_DOCKER_CLEANUP_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(|value| value.clamp(0.2, 300.0))
        .unwrap_or(10.0);
    Duration::from_secs_f64(secs)
}

/// Run a Docker CLI command with a hard timeout, killing the child (and thus
/// closing the daemon request) when the deadline passes. Returns trimmed
/// stdout on success and None on spawn failure, non-zero exit, or timeout.
pub(crate) fn run_docker_capture_bounded(
    docker: &Path,
    args: &[&str],
    timeout: Duration,
) -> Option<String> {
    let mut child = StdCommand::new(docker)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    use std::io::Read as _;
                    let _ = stdout.read_to_string(&mut out);
                }
                return if status.success() {
                    Some(out.trim().to_string())
                } else {
                    None
                };
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

pub(crate) fn run_docker_bounded(docker: &Path, args: &[&str], timeout: Duration) -> bool {
    run_docker_capture_bounded(docker, args, timeout).is_some()
}

/// Startup sweep for resources left behind by a crashed/killed lingopack
/// process. Enabled by default; disable with `LINGOPACK_DOCKER_SWEEP_STALE=0`
/// (also false/no/off).
///
/// Safety rules, so a concurrently running build is never affected:
/// - only *managed* resources (labelled `lingopack.managed=true`) are considered;
/// - only exited/dead/created containers are candidates (never running ones);
/// - a container/network must be at least `LINGOPACK_DOCKER_SWEEP_GRACE_SECS`
///   old (default 600s; its last state change, or creation for never-started
///   containers and networks), and timestamps that cannot be parsed are skipped;
/// - a network is removed only when it has zero attached containers.
///
/// The sweep runs once per process (at the first Docker stage execution) so the
/// extra `docker ps/inspect` calls do not add latency to every stage.
pub(crate) fn maybe_sweep_stale_resources(docker: &Path) {
    static SWEEP_ONCE: std::sync::Once = std::sync::Once::new();
    let env_value = std::env::var("LINGOPACK_DOCKER_SWEEP_STALE").ok();
    if !sweep_enabled(env_value.as_deref()) {
        return;
    }
    SWEEP_ONCE.call_once(|| sweep_stale_resources(docker));
}

/// Sweep is on by default; explicit falsey values disable it.
fn sweep_enabled(value: Option<&str>) -> bool {
    !matches!(
        value
            .map(|value| value.trim().to_ascii_lowercase())
            .as_deref(),
        Some("0" | "false" | "no" | "off")
    )
}

/// Minimum age before a stale managed resource may be removed (default 600s,
/// clamped to 0..=86400s). The grace window avoids racing a build that has just
/// created a network/container but not yet attached it, or a parent process
/// that is collecting the result of a container that just exited.
fn sweep_grace() -> Duration {
    let secs = std::env::var("LINGOPACK_DOCKER_SWEEP_GRACE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|value| value.clamp(0, 86_400))
        .unwrap_or(600);
    Duration::from_secs(secs)
}

/// True when an RFC3339 Docker timestamp (state.FinishedAt / .Created) proves
/// the resource is at least `grace` old. Unparseable or zero timestamps return
/// false so we never sweep a resource whose age cannot be established.
fn timestamp_is_older_than(
    timestamp: &str,
    now: chrono::DateTime<chrono::Utc>,
    grace: Duration,
) -> bool {
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(timestamp.trim()) else {
        return false;
    };
    if parsed.timestamp() <= 0 {
        return false;
    }
    let age = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
    age.num_seconds() >= grace.as_secs() as i64
}

fn sweep_stale_resources(docker: &Path) {
    let timeout = docker_cleanup_timeout();
    let grace = sweep_grace();
    let now = chrono::Utc::now();
    let mut stale = Vec::new();
    for status in ["exited", "dead", "created"] {
        let filter = format!("status={status}");
        if let Some(out) = run_docker_capture_bounded(
            docker,
            &[
                "ps",
                "-aq",
                "--filter",
                "label=lingopack.managed=true",
                "--filter",
                &filter,
            ],
            timeout,
        ) {
            stale.extend(
                out.lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(str::to_string),
            );
        }
    }
    for id in stale {
        let Some(details) = run_docker_capture_bounded(
            docker,
            &[
                "inspect",
                "--format",
                "{{.State.Status}}|{{.State.FinishedAt}}|{{.Created}}",
                &id,
            ],
            timeout,
        ) else {
            continue;
        };
        let mut parts = details.trim().split('|');
        let status = parts.next().unwrap_or_default();
        let finished = parts.next().unwrap_or_default();
        let created = parts.next().unwrap_or_default();
        // For exited/dead containers the last state change is FinishedAt; for
        // never-started ("created") containers it is Created. Docker reports a
        // zero FinishedAt for the latter, so fall back to Created in that case.
        let finished_usable = chrono::DateTime::parse_from_rfc3339(finished.trim())
            .map(|parsed| parsed.timestamp() > 0)
            .unwrap_or(false);
        let stamp = if status == "created" || !finished_usable {
            created
        } else {
            finished
        };
        if timestamp_is_older_than(stamp, now, grace) {
            let _ = run_docker_bounded(docker, &["rm", "-f", &id], timeout);
        }
    }
    if let Some(out) = run_docker_capture_bounded(
        docker,
        &[
            "network",
            "ls",
            "-q",
            "--filter",
            "label=lingopack.managed=true",
        ],
        timeout,
    ) {
        for network in out.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let Some(details) = run_docker_capture_bounded(
                docker,
                &[
                    "network",
                    "inspect",
                    "--format",
                    "{{.Created}}|{{len .Containers}}",
                    network,
                ],
                timeout,
            ) else {
                continue;
            };
            let Some((created, attached)) = details.trim().split_once('|') else {
                continue;
            };
            if attached == "0" && timestamp_is_older_than(created, now, grace) {
                let _ = run_docker_bounded(docker, &["network", "rm", network], timeout);
            }
        }
    }
}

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

/// Preserve the image's own PATH (for example `/opt/java/openjdk/bin` in
/// eclipse-temurin or ghcup directories in Haskell images) instead of forcing
/// a host-independent fixed Debian path. Falls back to the conventional path
/// only for images that do not declare PATH.
fn image_default_path(program: &Path, image: &str) -> String {
    let configured = probe_output(
        program,
        &[
            "image",
            "inspect",
            image,
            "--format",
            "{{range .Config.Env}}{{println .}}{{end}}",
        ],
    )
    .and_then(|env| {
        env.lines()
            .find_map(|line| line.strip_prefix("PATH=").map(str::trim))
            .filter(|path| !path.is_empty())
            .map(str::to_string)
    });
    configured
        .unwrap_or_else(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into())
}

/// Writable workspace cache defaults for tools whose official images bake
/// read-only cache roots into their environment (for example
/// `CARGO_HOME=/usr/local/cargo` in rust, `GOPATH=/go` in golang or
/// `GEM_HOME=/usr/local/bundle` in ruby). Plan/stage values always win; this
/// is a defense-in-depth fallback so custom builds, build-system adapters and
/// provider edge cases cannot fail with "Read-only file system".
const WORKSPACE_CACHE_DEFAULTS: &[(&str, &str)] = &[
    ("CARGO_HOME", "/workspace/.lingopack/home/cargo"),
    ("GOPATH", "/workspace/.lingopack/home/go"),
    ("GOMODCACHE", "/workspace/.lingopack/home/go/pkg/mod"),
    ("GOCACHE", "/workspace/.lingopack/home/go-build"),
    ("PIP_CACHE_DIR", "/workspace/.lingopack/home/.cache/pip"),
    ("UV_CACHE_DIR", "/workspace/.lingopack/home/.cache/uv"),
    ("BUNDLE_PATH", "/workspace/.lingopack/home/bundle"),
    ("BUNDLE_USER_HOME", "/workspace/.lingopack/home/.bundle"),
    ("BUNDLE_APP_CONFIG", "/workspace/.lingopack/home/.bundle"),
    (
        "COMPOSER_CACHE_DIR",
        "/workspace/.lingopack/home/.cache/composer",
    ),
    ("COMPOSER_HOME", "/workspace/.lingopack/home/.composer"),
    ("GRADLE_USER_HOME", "/workspace/.lingopack/home/.gradle"),
    ("MIX_HOME", "/workspace/.lingopack/home/.mix"),
    ("HEX_HOME", "/workspace/.lingopack/home/.hex"),
    ("PUB_CACHE", "/workspace/.lingopack/home/.pub-cache"),
    ("DENO_DIR", "/workspace/.lingopack/home/.cache/deno"),
    ("GLEAM_CACHE", "/workspace/.lingopack/home/.cache/gleam"),
    ("HUGO_CACHEDIR", "/workspace/.lingopack/home/.cache/hugo"),
    ("XDG_CACHE_HOME", "/workspace/.lingopack/home/.cache"),
    ("npm_config_cache", "/workspace/.lingopack/home/.npm"),
    (
        "YARN_CACHE_FOLDER",
        "/workspace/.lingopack/home/.cache/yarn",
    ),
    (
        "NUGET_PACKAGES",
        "/workspace/.lingopack/home/.nuget/packages",
    ),
    ("DOTNET_CLI_HOME", "/workspace/.lingopack/home"),
];

/// Build the environment passed into a stage container from the planner/executor
/// spec environment and the base image's own PATH. Plan/stage variables
/// (CARGO_HOME, RUSTUP_HOME, GOPATH, GOCACHE, NUGET_PACKAGES, BUNDLE_PATH,
/// MIX_HOME, PUB_CACHE, ...) must survive so workspace-local caches and
/// image-provided toolchains work; only host-identity/sandbox variables are
/// replaced with container-side values.
fn docker_container_env(
    spec_environment: &BTreeMap<String, String>,
    image_path: &str,
) -> Vec<(String, String)> {
    let mut container_env: Vec<(String, String)> = Vec::new();
    let mut explicit_path: Option<String> = None;
    for (key, value) in spec_environment {
        if matches!(
            key.as_str(),
            "HOME" | "TMPDIR" | "TMP" | "TEMP" | "LANG" | "LC_ALL" | "TZ"
        ) {
            continue;
        }
        let translated = value.replace(concat!("$", "{WORKSPACE}"), "/workspace");
        if key == "PATH" {
            explicit_path = Some(translated);
            continue;
        }
        container_env.push((key.clone(), translated));
    }
    for (key, value) in WORKSPACE_CACHE_DEFAULTS {
        if !container_env.iter().any(|(existing, _)| existing == key) {
            container_env.push(((*key).to_string(), (*value).to_string()));
        }
    }
    let effective_path = match explicit_path.filter(|path| !path.trim().is_empty()) {
        Some(path) => format!("{path}:{image_path}"),
        None => image_path.to_string(),
    };
    container_env.push(("PATH".into(), effective_path));
    container_env.push(("HOME".into(), "/workspace/.lingopack/home".into()));
    container_env.push(("TMPDIR".into(), "/workspace/.lingopack/tmp".into()));
    container_env.push(("TMP".into(), "/workspace/.lingopack/tmp".into()));
    container_env.push(("TEMP".into(), "/workspace/.lingopack/tmp".into()));
    container_env.push(("LANG".into(), "C.UTF-8".into()));
    container_env.push(("LC_ALL".into(), "C.UTF-8".into()));
    container_env.push(("TZ".into(), "UTC".into()));
    container_env
}

fn security_options(program: &Path) -> String {
    probe_output(program, &["info", "--format", "{{json .SecurityOptions}}"])
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// True for host/plan environment keys that configure a proxy or proxy
/// exclusions. When the allowlist gateway is active every user-supplied
/// `*_PROXY` / `NO_PROXY` value is dropped before the gateway's own values
/// are injected, so `--env HTTP_PROXY=...` (or any other proxy variable)
/// cannot point a stage at a different proxy or bypass the gateway.
fn is_proxy_env_key(key: &str) -> bool {
    key.to_ascii_uppercase().ends_with("_PROXY")
}

/// Host environment variables that configure the `docker` CLI client itself.
/// Only the operator's own process environment is eligible; repository/stage
/// environment values are container-side data and must never be exported to
/// the privileged host Docker client (a project-supplied `DOCKER_HOST`,
/// `DOCKER_CONFIG` or `DOCKER_CONTEXT` could redirect or reconfigure it).
const DOCKER_CLIENT_ENV_KEYS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "PATH",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CONTEXT",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "DOCKER_API_VERSION",
    "DOCKER_DEFAULT_PLATFORM",
    "DOCKER_AUTH_CONFIG",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
    "TEMP",
    "TMP",
];

fn docker_cli_env(host_env: &[(String, std::ffi::OsString)]) -> Vec<(String, std::ffi::OsString)> {
    host_env
        .iter()
        .filter(|(key, _)| DOCKER_CLIENT_ENV_KEYS.iter().any(|allowed| allowed == key))
        .cloned()
        .collect()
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
            "Container images are operator-controlled. When an image is absent locally LingoPack pulls it from the configured registry; pin an image by digest with --image for reproducible builds.".into(),
            "Workspace total disk usage relies on per-file limits and host project quotas, not a filesystem project quota.".into(),
        ],
    }
}

pub struct DockerBackend;

/// Bounded per-container stdout/stderr log file in the host Docker data root.
/// Without this the json-file log driver grows without bound for the lifetime
/// of a chatty (or malicious) build container; `--rm` only deletes it after
/// the container exits. One rotated file caps it at 10 MiB per build.
const CONTAINER_LOG_MAX_SIZE: &str = "10m";
const CONTAINER_LOG_MAX_FILE: &str = "1";
/// Effective Docker `run` hardening flags for a build container.
///
/// Pure function so unit tests can pin the exact enforcement flags without a
/// Docker daemon: swap disabled (memory-swap == memory), pids/memory/CPU
/// limits, nofile/fsize/core ulimits, a bounded tmpfs with a finite inode
/// budget (so zero-byte file floods cannot exhaust kernel inode memory) and
/// json-file log rotation. Workspace disk is a host bind mount and is NOT
/// bounded by these flags (host project quota / monitoring is required).
fn container_hardening_args(resources: &ResourceLimits, host_cpus: u32) -> Vec<String> {
    let cpus = format!(
        "{:.3}",
        resources.cpu_millis.min(host_cpus * 1000) as f64 / 1000.0
    );
    let memory = format!("{}m", resources.memory_mib);
    let ulimit_fsize = resources.max_file_size_mib.saturating_mul(1024 * 1024);
    let tmpfs_size = resources.disk_mib.clamp(64, 1024);
    // Finite inode budget scaled to the tmpfs size; 1024 MiB -> 262144 inodes,
    // 64 MiB -> 16384 inodes. Bounds zero-byte-file floods without breaking
    // normal builds that use /tmp for scratch files.
    let tmpfs_inodes = tmpfs_size.saturating_mul(256).clamp(16_384, 262_144);
    vec![
        "--restart".into(),
        "no".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--read-only".into(),
        "--pids-limit".into(),
        resources.pids_limit.to_string(),
        "--memory".into(),
        memory.clone(),
        "--memory-swap".into(),
        memory,
        "--cpus".into(),
        cpus,
        "--ulimit".into(),
        format!("nofile={}:{}", resources.nofile, resources.nofile),
        "--ulimit".into(),
        format!("fsize={ulimit_fsize}:{ulimit_fsize}"),
        "--ulimit".into(),
        "core=0:0".into(),
        "--tmpfs".into(),
        format!("/tmp:rw,nosuid,nodev,size={tmpfs_size}m,nr_inodes={tmpfs_inodes},mode=1777"),
        "--log-driver".into(),
        "json-file".into(),
        "--log-opt".into(),
        format!("max-size={CONTAINER_LOG_MAX_SIZE}"),
        "--log-opt".into(),
        format!("max-file={CONTAINER_LOG_MAX_FILE}"),
    ]
}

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
        .unwrap_or_else(|| lingopack_core::images::UBUNTU_IMAGE.into())
}

/// How `ensure_image` treats a locally cached mutable tag. Mutable tags such
/// as `node:26-bookworm` move when security patches are published; `always`
/// refreshes them before the cache key is computed, while `missing` keeps
/// offline builds working with an already present image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImagePullPolicy {
    Always,
    Missing,
    Never,
}

impl ImagePullPolicy {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "always" => Ok(Self::Always),
            "missing" | "if-not-present" => Ok(Self::Missing),
            "never" => Ok(Self::Never),
            other => Err(LingoPackError::InvalidInput(format!(
                "invalid image pull policy '{other}' (expected missing, always, or never)"
            ))),
        }
    }

    pub fn from_env_or_request(request: Option<&str>) -> Result<Self> {
        if let Some(policy) = request.filter(|value| !value.trim().is_empty()) {
            return Self::parse(policy);
        }
        let from_env = std::env::var("LINGOPACK_IMAGE_PULL").unwrap_or_default();
        if from_env.trim().is_empty() {
            Ok(Self::Missing)
        } else {
            Self::parse(&from_env)
        }
    }
}

/// Ensure the selected image is available locally according to `policy` and
/// verify that it is visible to the Docker daemon.
pub fn ensure_image(image: &str, policy: ImagePullPolicy) -> Result<()> {
    let docker = docker_program()
        .ok_or_else(|| LingoPackError::Backend("Docker CLI disappeared during preflight".into()))?;
    let present = || {
        probe_output(&docker, &["image", "inspect", image, "--format", "{{.Id}}"])
            .is_some_and(|id| !id.trim().is_empty())
    };
    if present() && policy != ImagePullPolicy::Always {
        return Ok(());
    }
    if policy == ImagePullPolicy::Never {
        if present() {
            return Ok(());
        }
        return Err(LingoPackError::Backend(format!(
            "container image '{image}' is not present locally and image pull policy is 'never'; pre-pull it or use --image with a local image"
        )));
    }
    let attempts = std::env::var("LINGOPACK_IMAGE_PULL_ATTEMPTS")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(3)
        .clamp(1, 10);
    let delay_ms = std::env::var("LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(2_000)
        .min(60_000);
    let mut last_error = String::new();
    let mut pulled = false;
    for attempt in 1..=attempts {
        match StdCommand::new(&docker).args(["pull", image]).output() {
            Ok(pull) if pull.status.success() => {
                pulled = true;
                break;
            }
            Ok(pull) => {
                let stderr = String::from_utf8_lossy(&pull.stderr);
                last_error = stderr
                    .chars()
                    .rev()
                    .take(600)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
                    .trim()
                    .to_string();
            }
            Err(error) => {
                last_error = format!("cannot pull container image '{image}': {error}");
            }
        }
        if attempt < attempts {
            std::thread::sleep(Duration::from_millis(
                delay_ms.saturating_mul(attempt as u64),
            ));
        }
    }
    if !pulled {
        let policy_hint = if policy == ImagePullPolicy::Always {
            "use --image-pull missing or omit --pull to allow an already present local image"
        } else {
            "check registry access or pass --image with a pre-pulled image"
        };
        return Err(LingoPackError::Backend(format!(
            "container image '{image}' could not be pulled after {attempts} attempt(s) ({policy_hint}): {last_error}"
        )));
    }
    if !present() {
        return Err(LingoPackError::Backend(format!(
            "container image '{image}' was pulled but is still not visible to docker"
        )));
    }
    Ok(())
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
        let docker = docker_program().ok_or_else(|| {
            LingoPackError::Backend("docker CLI disappeared during preflight".into())
        })?;
        maybe_sweep_stale_resources(&docker);
        let workspace = lingopack_security::canonical_root(&spec.workspace)?;
        lingopack_core::path::validate_relative_path(&spec.working_directory, true)?;
        let image = image_name(spec);
        // Executor preflights with the configured policy before computing the
        // cache identity; this fallback handles direct backend callers.
        ensure_image(&image, ImagePullPolicy::Missing)?;
        let gateway: Option<GatewaySetup> = match &spec.network {
            NetworkPolicy::Allowlist(entries) => Some(start_gateway(&docker, &workspace, entries)?),
            _ => None,
        };
        let _ = fs::create_dir_all(workspace.join(".lingopack/home"));
        let _ = fs::create_dir_all(workspace.join(".lingopack/tmp"));
        let name = container_name();
        let _cleanup = ContainerCleanup {
            docker: docker.clone(),
            name: name.clone(),
        };
        let host_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(4)
            .max(1);
        let mut args: Vec<String> = vec![
            "run".into(),
            "--rm".into(),
            "--pull=never".into(),
            "--name".into(),
            name.clone(),
            "--label".into(),
            "lingopack.managed=true".into(),
            "--label".into(),
            "lingopack.kind=build".into(),
        ];
        args.extend(container_hardening_args(&spec.resources, host_cpus));
        #[cfg(unix)]
        {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            args.extend(["--user".into(), format!("{uid}:{gid}")]);
        }
        args.extend([
            "--network".into(),
            match &spec.network {
                NetworkPolicy::Deny => "none".into(),
                NetworkPolicy::Allow => "bridge".into(),
                NetworkPolicy::Allowlist(_) => gateway
                    .as_ref()
                    .map(|setup| setup.network.clone())
                    .unwrap_or_else(|| "none".into()),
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
        let image_path = image_default_path(&docker, &image);
        let mut container_env = docker_container_env(&spec.environment, &image_path);
        if let Some(setup) = &gateway {
            container_env.retain(|(key, _)| !is_proxy_env_key(key));
            container_env.extend(setup.proxy_env());
        }
        if let Some(setup) = &gateway {
            // DNS sinkhole mode: point the build container resolver at the
            // gateway (which refuses every query) and pin the gateway alias
            // in /etc/hosts so proxy URLs keep resolving.
            args.extend(setup.dns_args());
        }
        for (key, value) in &container_env {
            // Pass the container-side value explicitly. A bare `-e KEY` makes
            // Docker copy the CLI process value, which would leak host HOME and
            // other host settings into the build container.
            args.extend(["-e".into(), format!("{key}={value}")]);
        }
        args.push(image);
        args.extend(spec.command.clone());

        let mut command = Command::new(&docker);
        command.args(&args);
        command.env_clear();
        // Pass only operator-supplied Docker endpoint configuration to the
        // docker CLI process. Repository/stage environment values are already
        // handled through `-e` for the container and must never reach the host
        // Docker client (a project-controlled DOCKER_HOST/DOCKER_CONFIG would
        // redirect or reconfigure the privileged client invocation).
        let host_env: Vec<(String, std::ffi::OsString)> = std::env::vars_os()
            .map(|(key, value)| (key.to_string_lossy().into_owned(), value))
            .collect();
        for (key, value) in docker_cli_env(&host_env) {
            command.env(key, value);
        }
        let output = run_command(
            command,
            spec.timeout,
            spec.resources.max_output_bytes,
            BackendKind::Docker,
        )
        .await;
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
    fn image_identity_is_deterministic_for_missing_image() {
        let a = image_identity("lingopack-does-not-exist:0.0.1");
        let b = image_identity("lingopack-does-not-exist:0.0.1");
        assert_eq!(a, b);
        assert!(a.starts_with("docker-image:lingopack-does-not-exist:0.0.1:"));
    }

    #[test]
    fn image_pull_policy_parses_expected_values() {
        assert_eq!(
            ImagePullPolicy::parse("always").unwrap(),
            ImagePullPolicy::Always
        );
        assert_eq!(
            ImagePullPolicy::parse("if-not-present").unwrap(),
            ImagePullPolicy::Missing
        );
        assert_eq!(
            ImagePullPolicy::parse("never").unwrap(),
            ImagePullPolicy::Never
        );
        assert!(ImagePullPolicy::parse("sometimes").is_err());
    }

    #[test]
    fn container_env_preserves_plan_caches_and_image_path() {
        let spec = BTreeMap::from([
            ("CARGO_HOME".into(), ".lingopack/cargo-home".into()),
            ("RUSTUP_HOME".into(), "/workspace/.rustup".into()),
            (
                "NUGET_PACKAGES".into(),
                "${WORKSPACE}/.lingopack/nuget".into(),
            ),
            ("PATH".into(), "/custom/bin".into()),
            ("HOME".into(), "/host/home".into()),
        ]);
        let env: BTreeMap<String, String> = docker_container_env(
            &spec,
            "/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .into_iter()
        .collect();
        assert_eq!(
            env.get("CARGO_HOME").map(String::as_str),
            Some(".lingopack/cargo-home")
        );
        assert_eq!(
            env.get("RUSTUP_HOME").map(String::as_str),
            Some("/workspace/.rustup")
        );
        assert_eq!(
            env.get("NUGET_PACKAGES").map(String::as_str),
            Some("/workspace/.lingopack/nuget")
        );
        assert_eq!(env.get("PATH").map(String::as_str), Some("/custom/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"));
        assert_eq!(
            env.get("HOME").map(String::as_str),
            Some("/workspace/.lingopack/home")
        );
        assert_eq!(env.get("LANG").map(String::as_str), Some("C.UTF-8"));
    }

    #[test]
    fn container_env_adds_writable_workspace_cache_defaults() {
        let env: BTreeMap<String, String> =
            docker_container_env(&BTreeMap::new(), "/usr/local/bin:/usr/bin:/bin")
                .into_iter()
                .collect();
        for (key, expected) in [
            ("CARGO_HOME", "/workspace/.lingopack/home/cargo"),
            ("GOPATH", "/workspace/.lingopack/home/go"),
            ("GOMODCACHE", "/workspace/.lingopack/home/go/pkg/mod"),
            ("GOCACHE", "/workspace/.lingopack/home/go-build"),
            ("PIP_CACHE_DIR", "/workspace/.lingopack/home/.cache/pip"),
            ("UV_CACHE_DIR", "/workspace/.lingopack/home/.cache/uv"),
            ("BUNDLE_PATH", "/workspace/.lingopack/home/bundle"),
            ("BUNDLE_APP_CONFIG", "/workspace/.lingopack/home/.bundle"),
            (
                "COMPOSER_CACHE_DIR",
                "/workspace/.lingopack/home/.cache/composer",
            ),
            ("GRADLE_USER_HOME", "/workspace/.lingopack/home/.gradle"),
            ("npm_config_cache", "/workspace/.lingopack/home/.npm"),
            (
                "NUGET_PACKAGES",
                "/workspace/.lingopack/home/.nuget/packages",
            ),
            ("XDG_CACHE_HOME", "/workspace/.lingopack/home/.cache"),
        ] {
            assert_eq!(env.get(key).map(String::as_str), Some(expected), "{key}");
        }
        // Explicit plan/stage values override the backend defaults.
        let spec = BTreeMap::from([
            (
                "CARGO_HOME".into(),
                "${WORKSPACE}/.lingopack/cargo-home".into(),
            ),
            (
                "npm_config_cache".into(),
                "${WORKSPACE}/.lingopack/home/.npm".into(),
            ),
        ]);
        let custom: BTreeMap<String, String> = docker_container_env(&spec, "/usr/bin:/bin")
            .into_iter()
            .collect();
        assert_eq!(
            custom.get("CARGO_HOME").map(String::as_str),
            Some("/workspace/.lingopack/cargo-home")
        );
        assert_eq!(
            custom.get("npm_config_cache").map(String::as_str),
            Some("/workspace/.lingopack/home/.npm")
        );
        assert_eq!(
            custom.get("GOPATH").map(String::as_str),
            Some("/workspace/.lingopack/home/go")
        );
    }

    #[test]
    fn proxy_environment_keys_are_detected_case_insensitively() {
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
            "NPM_CONFIG_PROXY",
            "npm_config_https_proxy",
            "CARGO_HTTP_PROXY",
            "GRPC_PROXY",
            "RSYNC_PROXY",
            "FTP_PROXY",
        ] {
            assert!(is_proxy_env_key(key), "{key}");
        }
        for key in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "NODE_USE_ENV_PROXY_OPTION",
            "PROXY_MODE",
            "NO_PROXY_LIST",
        ] {
            assert!(!is_proxy_env_key(key), "{key}");
        }
    }

    #[test]
    fn docker_cli_env_is_limited_to_host_endpoint_configuration() {
        let host_env = vec![
            ("PATH".to_string(), std::ffi::OsString::from("/usr/bin")),
            (
                "DOCKER_HOST".to_string(),
                std::ffi::OsString::from("unix:///var/run/docker.sock"),
            ),
            (
                "DOCKER_CONFIG".to_string(),
                std::ffi::OsString::from("/home/operator/.docker"),
            ),
            (
                "AWS_SECRET_ACCESS_KEY".to_string(),
                std::ffi::OsString::from("host-secret"),
            ),
            (
                "HTTP_PROXY".to_string(),
                std::ffi::OsString::from("http://127.0.0.1:9"),
            ),
        ];
        let env: BTreeMap<String, std::ffi::OsString> =
            docker_cli_env(&host_env).into_iter().collect();
        assert_eq!(
            env.get("DOCKER_HOST").and_then(|value| value.to_str()),
            Some("unix:///var/run/docker.sock")
        );
        assert_eq!(
            env.get("DOCKER_CONFIG").and_then(|value| value.to_str()),
            Some("/home/operator/.docker")
        );
        assert!(env.contains_key("PATH"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!env.contains_key("HTTP_PROXY"));
    }

    fn flag_value(args: &[String], flag: &str) -> Option<String> {
        args.iter()
            .position(|arg| arg == flag)
            .and_then(|index| args.get(index + 1).cloned())
    }

    fn flag_values(args: &[String], flag: &str) -> Vec<String> {
        args.iter()
            .enumerate()
            .filter(|(_, arg)| arg.as_str() == flag)
            .filter_map(|(index, _)| args.get(index + 1).cloned())
            .collect()
    }

    #[test]
    fn container_hardening_args_pin_resource_and_dos_limits() {
        let resources = ResourceLimits {
            cpu_millis: 1_500,
            memory_mib: 256,
            pids_limit: 128,
            disk_mib: 128,
            timeout_secs: 60,
            max_output_bytes: 4096,
            max_file_size_mib: 32,
            nofile: 256,
        };
        let args = container_hardening_args(&resources, 8);
        assert_eq!(flag_value(&args, "--restart").as_deref(), Some("no"));
        assert_eq!(flag_value(&args, "--cap-drop").as_deref(), Some("ALL"));
        assert_eq!(
            flag_value(&args, "--security-opt").as_deref(),
            Some("no-new-privileges:true")
        );
        assert!(args.iter().any(|arg| arg == "--read-only"));
        assert_eq!(flag_value(&args, "--pids-limit").as_deref(), Some("128"));
        assert_eq!(flag_value(&args, "--memory").as_deref(), Some("256m"));
        // Swap is disabled: memory-swap equals memory.
        assert_eq!(flag_value(&args, "--memory-swap").as_deref(), Some("256m"));
        assert_eq!(flag_value(&args, "--cpus").as_deref(), Some("1.500"));
        let ulimits = flag_values(&args, "--ulimit");
        assert!(
            ulimits.contains(&"nofile=256:256".to_string()),
            "{ulimits:?}"
        );
        assert!(
            ulimits.contains(&"fsize=33554432:33554432".to_string()),
            "{ulimits:?}"
        );
        assert!(ulimits.contains(&"core=0:0".to_string()), "{ulimits:?}");
        let tmpfs = flag_value(&args, "--tmpfs").expect("tmpfs flag");
        assert_eq!(
            tmpfs,
            "/tmp:rw,nosuid,nodev,size=128m,nr_inodes=32768,mode=1777"
        );
        assert_eq!(
            flag_value(&args, "--log-driver").as_deref(),
            Some("json-file")
        );
        let log_opts = flag_values(&args, "--log-opt");
        assert!(
            log_opts.contains(&"max-size=10m".to_string()),
            "{log_opts:?}"
        );
        assert!(log_opts.contains(&"max-file=1".to_string()), "{log_opts:?}");
        // The workspace remains a host bind mount: no flag here can bound it.
        assert!(!args.iter().any(|arg| arg == "--volume"));
        assert!(!args.iter().any(|arg| arg == "--mount"));
    }

    #[test]
    fn container_hardening_args_always_disable_swap_and_bound_tmpfs() {
        for memory_mib in [64u64, 512, 8192] {
            for disk_mib in [1u64, 64, 512, 4096, 1_048_576] {
                let resources = ResourceLimits {
                    memory_mib,
                    disk_mib,
                    ..ResourceLimits::default()
                };
                let args = container_hardening_args(&resources, 4);
                let memory = flag_value(&args, "--memory").unwrap();
                let swap = flag_value(&args, "--memory-swap").unwrap();
                assert_eq!(memory, format!("{memory_mib}m"));
                assert_eq!(swap, memory, "swap must be disabled");
                let tmpfs = flag_value(&args, "--tmpfs").unwrap();
                let size = tmpfs
                    .split("size=")
                    .nth(1)
                    .and_then(|rest| rest.split(',').next())
                    .and_then(|raw| raw.strip_suffix('m'))
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap();
                assert!(
                    (64..=1024).contains(&size),
                    "tmpfs size must be bounded: {tmpfs}"
                );
                assert!(tmpfs.contains("nr_inodes="), "inode cap missing: {tmpfs}");
                assert!(tmpfs.contains("mode=1777"), "tmpfs mode missing: {tmpfs}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn bounded_cleanup_kills_child_on_timeout_and_returns_quickly() {
        let started = Instant::now();
        let ok = run_docker_bounded(
            Path::new("/bin/sh"),
            &["-c", "exec sleep 5"],
            Duration::from_millis(300),
        );
        assert!(!ok, "timed-out cleanup must report failure");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "cleanup blocked for {:?}",
            started.elapsed()
        );
        let got = run_docker_capture_bounded(
            Path::new("/bin/sh"),
            &["-c", "printf ok"],
            Duration::from_secs(2),
        );
        assert_eq!(got.as_deref(), Some("ok"));
    }

    #[test]
    fn stale_sweep_is_on_by_default_and_explicitly_disablable() {
        for disabled in ["0", "false", "FALSE", "no", "off", " 0 "] {
            assert!(!sweep_enabled(Some(disabled)), "{disabled:?}");
        }
        for enabled in [
            None,
            Some("1"),
            Some("true"),
            Some("yes"),
            Some("on"),
            Some(""),
        ] {
            assert!(sweep_enabled(enabled), "{enabled:?}");
        }
    }

    #[test]
    fn stale_sweep_requires_proven_age_beyond_grace() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let grace = Duration::from_secs(600);
        // Older than the 10 minute grace window -> safe to sweep.
        assert!(timestamp_is_older_than(
            "2026-01-01T11:49:59.123456789Z",
            now,
            grace
        ));
        // At the boundary (exactly grace old) -> stale; still inside -> keep.
        assert!(timestamp_is_older_than("2026-01-01T11:50:00Z", now, grace));
        assert!(!timestamp_is_older_than("2026-01-01T11:50:01Z", now, grace));
        assert!(!timestamp_is_older_than("2026-01-01T11:59:00Z", now, grace));
        // Docker's zero FinishedAt, malformed or empty timestamps -> never sweep.
        for bad in [
            "0001-01-01T00:00:00Z",
            "",
            "not-a-timestamp",
            "2026-01-01 11:00:00",
        ] {
            assert!(!timestamp_is_older_than(bad, now, grace), "{bad:?}");
        }
    }
}
