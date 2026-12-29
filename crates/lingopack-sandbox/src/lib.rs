//! Fail-closed execution backends. A backend never silently downgrades to a
//! weaker isolation mode; unavailable capabilities produce actionable errors.

pub mod docker;
pub mod local;
pub mod microvm;
pub mod oci;
pub mod process;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use lingopack_core::model::{BackendKind, NetworkPolicy, ResourceLimits, SecurityProfile};
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub kind: BackendKind,
    pub name: String,
    pub available: bool,
    /// Human-readable isolation description. Never a security certification.
    pub isolation: String,
    pub rootless: bool,
    pub separate_kernel: bool,
    pub network_modes: Vec<String>,
    pub reason: Option<String>,
    pub residual_risks: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SandboxSpec {
    pub workspace: PathBuf,
    pub working_directory: String,
    pub command: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub network: NetworkPolicy,
    pub resources: ResourceLimits,
    pub timeout: Duration,
    /// Additional read-only host paths needed for toolchains (for example
    /// `~/.rustup` or a verified toolchain store). Never includes a home dir.
    pub allowed_read_paths: Vec<PathBuf>,
    /// Optional OCI image override; only used by the OCI backend.
    pub image: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageOutput {
    pub exit_code: Option<i32>,
    pub stdio: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
    pub backend: BackendKind,
}

#[async_trait]
pub trait ExecutionBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    fn capabilities(&self) -> BackendCapabilities;
    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput>;
}

pub fn probe_capabilities() -> Vec<BackendCapabilities> {
    vec![
        docker::capabilities(),
        local::sandbox_exec_capabilities(),
        local::bubblewrap_capabilities(),
        oci::capabilities(),
        microvm::capabilities(),
        local::bare_metal_capabilities(),
    ]
}

pub fn capabilities_for(kind: BackendKind) -> Option<BackendCapabilities> {
    probe_capabilities()
        .into_iter()
        .find(|caps| caps.kind == kind)
}

/// Resolve a requested backend. `Auto` selects a secure backend appropriate to
/// the host and fails closed when none is available. It never selects bare metal
/// or a weaker backend automatically.
pub fn resolve_backend(requested: BackendKind, profile: SecurityProfile) -> Result<BackendKind> {
    if requested != BackendKind::Auto {
        return match requested {
            BackendKind::BareMetal => {
                local::validate_bare_metal_request(profile).map(|()| BackendKind::BareMetal)
            }
            other => {
                let caps = capabilities_for(other)
                    .ok_or_else(|| LingoPackError::Backend(format!("unknown backend '{other}'")))?;
                if !caps.available {
                    return Err(LingoPackError::Backend(caps.reason.unwrap_or_else(|| {
                        format!("backend '{}' is not available on this host", caps.name)
                    })));
                }
                Ok(other)
            }
        };
    }
    match profile {
        SecurityProfile::TrustedBareMetal => Err(LingoPackError::Policy("auto backend selection is never used for trusted bare metal; select --backend bare-metal explicitly".into())),
        SecurityProfile::Hardened | SecurityProfile::Networked => {
            // Default to the Docker container backend whenever a working
            // Docker daemon is reachable (Docker Desktop on macOS/Windows,
            // Docker Engine on Linux). Native sandboxes are used only when
            // Docker is unavailable on macOS/Linux.
            let docker_caps = docker::capabilities();
            if docker_caps.available {
                return Ok(BackendKind::Docker);
            }
            #[cfg(target_os = "macos")]
            {
                let caps = local::sandbox_exec_capabilities();
                if caps.available { return Ok(BackendKind::SandboxExec); }
                Err(LingoPackError::Backend(format!("no secure backend available: {}", caps.reason.unwrap_or_else(|| "sandbox-exec unavailable".into()))))
            }
            #[cfg(target_os = "linux")]
            {
                let bwrap = local::bubblewrap_capabilities();
                if bwrap.available { return Ok(BackendKind::Bubblewrap); }
                let oci = oci::capabilities();
                if oci.available { return Ok(BackendKind::Oci); }
                Err(LingoPackError::Backend(format!("no secure backend available: bubblewrap: {}; oci: {}", bwrap.reason.unwrap_or_default(), oci.reason.unwrap_or_default())))
            }
            #[cfg(target_os = "windows")]
            {
                Err(LingoPackError::Backend(format!(
                    "no container backend available on Windows: {}. Install/start Docker Desktop, then run 'lingopack doctor --security'.",
                    docker_caps.reason.unwrap_or_else(|| "Docker daemon unavailable".into())
                )))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                return Err(LingoPackError::Backend("no secure execution backend is implemented for this host platform; use --backend docker with a reachable Docker daemon".into()));
            }
        }
    }
}

pub fn backend_for(kind: BackendKind) -> Box<dyn ExecutionBackend> {
    match kind {
        BackendKind::SandboxExec => Box::new(local::SandboxExecBackend),
        BackendKind::Bubblewrap => Box::new(local::BubblewrapBackend),
        BackendKind::BareMetal => Box::new(local::BareMetalBackend),
        BackendKind::Docker => Box::new(docker::DockerBackend),
        BackendKind::Oci => Box::new(oci::OciBackend),
        BackendKind::MicroVm => Box::new(microvm::MicroVmBackend),
        BackendKind::Auto => Box::new(local::SandboxExecBackend),
    }
}

/// Execute a stage with policy checks. This is the entry point used by the executor.
pub async fn execute_stage(
    requested: BackendKind,
    profile: SecurityProfile,
    spec: &SandboxSpec,
) -> Result<StageOutput> {
    if let NetworkPolicy::Allowlist(_) = &spec.network {
        return Err(LingoPackError::Unsupported("network allowlist enforcement is not available; no backend is allowed to weaken it to full access".into()));
    }
    let kind = resolve_backend(requested, profile)?;
    if kind == BackendKind::BareMetal {
        if profile != SecurityProfile::TrustedBareMetal {
            return Err(LingoPackError::Policy(
                "bare-metal execution requires the trusted-bare-metal profile".into(),
            ));
        }
        if spec.network != NetworkPolicy::Deny {
            return Err(LingoPackError::Policy(
                "bare-metal execution requires network deny".into(),
            ));
        }
    }
    backend_for(kind).execute(spec).await
}
