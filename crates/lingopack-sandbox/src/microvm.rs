//! Hardware-isolated Firecracker microVM backend.
//!
//! The host creates a per-run ext4 workspace disk from the build workspace,
//! starts Firecracker without any network device, and talks to the shipped
//! guest init/agent over Firecracker's vsock Unix socket. Commands run inside
//! the guest with the workspace mounted at /workspace; after completion the
//! disk is extracted back into the workspace. Every VM has a synchronous
//! process-group cleanup guard so cancellation and timeout kill the guest.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lingopack_core::model::{BackendKind, NetworkPolicy, ResourceLimits};
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};

use crate::local::which;
use crate::{BackendCapabilities, ExecutionBackend, SandboxSpec, StageOutput};

pub const GUEST_PROTOCOL_VERSION: &str = "v1";
#[cfg(unix)]
const GUEST_VSOCK_PORT: u32 = 5000;
const MIN_WORKSPACE_DISK_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(unix)]
const MAX_GUEST_STREAM_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MicroVmProvision {
    pub firecracker_bin: PathBuf,
    pub kernel_image: PathBuf,
    pub rootfs_image: PathBuf,
    pub guest_agent_version: String,
    pub vcpu_count: u8,
    pub memory_mib: u64,
}

impl MicroVmProvision {
    pub fn from_env() -> Option<Self> {
        let firecracker_bin = std::env::var_os("LINGOPACK_FIRECRACKER_BIN")
            .map(PathBuf::from)
            .or_else(|| which("firecracker"))?;
        let kernel_image = PathBuf::from(std::env::var_os("LINGOPACK_MICROVM_KERNEL")?);
        let rootfs_image = PathBuf::from(std::env::var_os("LINGOPACK_MICROVM_ROOTFS")?);
        let guest_agent_version = std::env::var("LINGOPACK_MICROVM_GUEST_AGENT").ok()?;
        if !firecracker_bin.is_file() || !kernel_image.is_file() || !rootfs_image.is_file() {
            return None;
        }
        Some(Self {
            firecracker_bin,
            kernel_image,
            rootfs_image,
            guest_agent_version,
            vcpu_count: std::env::var("LINGOPACK_MICROVM_VCPUS")
                .ok()
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(2)
                .clamp(1, 32),
            memory_mib: std::env::var("LINGOPACK_MICROVM_MEMORY_MIB")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(2048)
                .clamp(128, 1024 * 1024),
        })
    }

    /// Render a deterministic Firecracker JSON configuration for a concrete
    /// run directory and per-run workspace block device.
    pub fn firecracker_config_for(&self, run_dir: &Path, workspace_disk: &Path) -> String {
        self.firecracker_config_with_resources(
            run_dir,
            workspace_disk,
            self.vcpu_count,
            self.memory_mib,
        )
    }

    /// Render the VM configuration while enforcing the stage resource envelope
    /// independently of guest cooperation. Firecracker's machine-config caps
    /// guest vCPU threads and RAM; the block-device image size caps workspace
    /// disk writes. The provision values are upper bounds configured by the
    /// operator; a stage request is clamped down to them.
    pub fn firecracker_config_for_resources(
        &self,
        run_dir: &Path,
        workspace_disk: &Path,
        resources: &ResourceLimits,
    ) -> String {
        let vcpus = ((resources.cpu_millis.saturating_add(999) / 1000)
            .clamp(1, u32::from(self.vcpu_count.max(1)))) as u8;
        let memory_mib = resources.memory_mib.clamp(128, self.memory_mib.max(128));
        self.firecracker_config_with_resources(run_dir, workspace_disk, vcpus, memory_mib)
    }

    fn firecracker_config_with_resources(
        &self,
        run_dir: &Path,
        workspace_disk: &Path,
        vcpu_count: u8,
        memory_mib: u64,
    ) -> String {
        let config = serde_json::json!({
            "boot-source": {
                "kernel_image_path": self.kernel_image,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/opt/lingopack/guest-init"
            },
            "drives": [
                {
                    "drive_id": "rootfs",
                    "path_on_host": self.rootfs_image,
                    "is_root_device": true,
                    "is_read_only": true
                },
                {
                    "drive_id": "workspace",
                    "path_on_host": workspace_disk,
                    "is_root_device": false,
                    "is_read_only": false
                }
            ],
            "machine-config": {
                "vcpu_count": vcpu_count,
                "mem_size_mib": memory_mib,
                "smt": false
            },
            "network-interfaces": [],
            "vsock": {
                "guest_cid": 3,
                "uds_path": run_dir.join("guest.sock")
            },
            "mmds-config": { "version": "V2", "network_interfaces": [] }
        });
        serde_json::to_string_pretty(&config).unwrap_or_else(|_| "{}".into())
    }

    /// Compatibility config using the conventional run directory layout.
    pub fn firecracker_config(&self, workspace_id: &str) -> String {
        let run_dir = Path::new("/run/lingopack-vm").join(workspace_id);
        self.firecracker_config_for(&run_dir, &run_dir.join("workspace.ext4"))
    }
}

fn host_tools_available() -> bool {
    cfg!(target_os = "linux") && which("mke2fs").is_some() && which("debugfs").is_some()
}

pub fn capabilities() -> BackendCapabilities {
    let provisioned = MicroVmProvision::from_env();
    let kvm_access = cfg!(target_os = "linux") && fs::metadata("/dev/kvm").is_ok();
    let version_ok = provisioned
        .as_ref()
        .is_some_and(|p| p.guest_agent_version == GUEST_PROTOCOL_VERSION);
    let tools_ok = host_tools_available();
    let available =
        cfg!(target_os = "linux") && provisioned.is_some() && version_ok && kvm_access && tools_ok;
    let reason = if available {
        None
    } else if !cfg!(target_os = "linux") {
        Some("microVMs require a Linux host with KVM (/dev/kvm); this host cannot provide hardware-isolated execution".into())
    } else if provisioned.is_none() {
        Some("microVM backend is not provisioned: set LINGOPACK_FIRECRACKER_BIN, LINGOPACK_MICROVM_KERNEL, LINGOPACK_MICROVM_ROOTFS, and LINGOPACK_MICROVM_GUEST_AGENT after verifying their digests".into())
    } else if !version_ok {
        Some(format!(
            "microVM guest agent protocol mismatch: set LINGOPACK_MICROVM_GUEST_AGENT to the shipped protocol '{GUEST_PROTOCOL_VERSION}' and install the matching /opt/lingopack/guest-init in the rootfs"
        ))
    } else if !kvm_access {
        Some("microVM host lacks usable KVM access (/dev/kvm)".into())
    } else if !tools_ok {
        Some("microVM backend needs mke2fs and debugfs from e2fsprogs on the host PATH".into())
    } else {
        Some("microVM backend unavailable".into())
    };
    BackendCapabilities {
        kind: BackendKind::MicroVm,
        name: "Firecracker microVM (hardware-isolated)".into(),
        available,
        isolation: "dedicated guest kernel, no network device, rootfs mounted read-only, per-run ext4 workspace disk, and vsock-only command channel".into(),
        rootless: true,
        separate_kernel: true,
        network_modes: vec!["deny".into()],
        reason,
        residual_risks: vec![
            "Guest kernel, rootfs, and installed agent integrity depend on operator provisioning; the host does not ship or verify a signed rootfs image".into(),
            "The host must have KVM access and e2fsprogs (mke2fs/debugfs); macOS and non-KVM hosts fail closed".into(),
            "Network is always disabled for microVMs; allowlist egress is only implemented by the Docker backend".into(),
        ],
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GuestRequest {
    command: Vec<String>,
    cwd: String,
    env: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GuestResponse {
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    error: Option<String>,
}

struct VmGuard {
    child: Option<tokio::process::Child>,
    pid: u32,
}

impl VmGuard {
    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if self.pid != 0 {
            #[cfg(unix)]
            unsafe {
                libc::kill(-(self.pid as i32), libc::SIGKILL);
            }
        }
        let _ = child.start_kill();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

impl Drop for VmGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn directory_usage(root: &Path) -> std::io::Result<(u64, u64)> {
    let mut bytes = 0u64;
    let mut entries = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        entries += 1;
        bytes = bytes.saturating_add(metadata.len());
        if metadata.is_dir() {
            for entry in fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        }
    }
    Ok((bytes, entries))
}

fn create_workspace_disk(workspace: &Path, image: &Path, disk_limit_mib: u64) -> Result<()> {
    let (bytes, entries) = directory_usage(workspace)
        .map_err(|e| LingoPackError::Backend(format!("cannot measure microVM workspace: {e}")))?;
    let required = bytes
        .saturating_add(entries.saturating_mul(4096))
        .saturating_add(16 * 1024 * 1024)
        .max(MIN_WORKSPACE_DISK_BYTES);
    let minimum_size = required.div_ceil(1024 * 1024) * 1024 * 1024;
    let limit_bytes = disk_limit_mib.max(1).saturating_mul(1024 * 1024);
    if minimum_size > limit_bytes {
        return Err(LingoPackError::Backend(format!(
            "microVM workspace needs at least {minimum_size} bytes but the stage disk limit is {limit_bytes} bytes"
        )));
    }
    // The sparse image exposes the full stage disk quota to the guest; the
    // block device cannot grow past this size regardless of guest behavior.
    let image_size = limit_bytes;
    let file = File::create(image)
        .map_err(|e| LingoPackError::Backend(format!("cannot create workspace disk: {e}")))?;
    file.set_len(image_size)
        .map_err(|e| LingoPackError::Backend(format!("cannot size workspace disk: {e}")))?;
    drop(file);
    let mke2fs = which("mke2fs").ok_or_else(|| {
        LingoPackError::Backend("mke2fs is required for the microVM backend".into())
    })?;
    let output = StdCommand::new(mke2fs)
        .args(["-q", "-t", "ext4", "-F", "-d"])
        .arg(workspace)
        .arg(image)
        .output()
        .map_err(|e| LingoPackError::Backend(format!("cannot run mke2fs: {e}")))?;
    if !output.status.success() {
        let _ = fs::remove_file(image);
        return Err(LingoPackError::Backend(format!(
            "mke2fs failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn extract_workspace_disk(debugfs: &Path, image: &Path, workspace: &Path) -> Result<()> {
    let parent = workspace
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| LingoPackError::Backend("workspace has no parent directory".into()))?;
    let extract = tempfile::Builder::new()
        .prefix(".lingopack-vm-extract-")
        .tempdir_in(parent)
        .map_err(|e| LingoPackError::Backend(format!("cannot create extraction directory: {e}")))?;
    let destination = extract.path().join("dumped");
    fs::create_dir_all(&destination).map_err(|e| {
        LingoPackError::Backend(format!("cannot prepare extraction directory: {e}"))
    })?;
    // mke2fs -d workspace populates the image root with workspace entries, so
    // the guest sees them under /workspace and the host extracts the root.
    let rdump = format!("rdump / {}", destination.display());
    let output = StdCommand::new(debugfs)
        .arg("-R")
        .arg(&rdump)
        .arg(image)
        .output()
        .map_err(|e| LingoPackError::Backend(format!("cannot run debugfs: {e}")))?;
    if !output.status.success() {
        return Err(LingoPackError::Backend(format!(
            "debugfs workspace extraction failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let lost_and_found = destination.join("lost+found");
    if lost_and_found.is_dir() {
        let _ = fs::remove_dir_all(&lost_and_found);
    }
    let source = destination;
    if !source.is_dir() {
        return Err(LingoPackError::Backend(
            "debugfs did not produce an extracted workspace directory".into(),
        ));
    }
    let backup = parent.join(format!(
        ".lingopack-vm-backup-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::rename(workspace, &backup).map_err(|e| {
        LingoPackError::Backend(format!("cannot replace workspace after microVM run: {e}"))
    })?;
    if let Err(error) = fs::rename(&source, workspace) {
        let _ = fs::rename(&backup, workspace);
        return Err(LingoPackError::Backend(format!(
            "cannot install extracted workspace: {error}"
        )));
    }
    let _ = fs::remove_dir_all(&backup);
    Ok(())
}

#[cfg(unix)]
async fn guest_rpc(uds: &Path, request: &GuestRequest) -> Result<GuestResponse> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let stream = tokio::net::UnixStream::connect(uds).await.map_err(|e| {
        LingoPackError::Backend(format!("cannot connect to guest vsock socket: {e}"))
    })?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take(MAX_GUEST_STREAM_BYTES as u64));
    write_half
        .write_all(format!("CONNECT {GUEST_VSOCK_PORT}\n").as_bytes())
        .await
        .map_err(|e| LingoPackError::Backend(format!("cannot send vsock handshake: {e}")))?;
    write_half
        .flush()
        .await
        .map_err(|e| LingoPackError::Backend(e.to_string()))?;
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|e| LingoPackError::Backend(format!("cannot read vsock handshake: {e}")))?;
    if read == 0 || !line.starts_with("OK ") {
        return Err(LingoPackError::Backend(format!(
            "guest agent rejected vsock connection: {}",
            line.trim()
        )));
    }
    let mut encoded = serde_json::to_vec(request)?;
    encoded.push(b'\n');
    write_half
        .write_all(&encoded)
        .await
        .map_err(|e| LingoPackError::Backend(format!("cannot send guest request: {e}")))?;
    write_half
        .flush()
        .await
        .map_err(|e| LingoPackError::Backend(e.to_string()))?;
    line.clear();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|e| LingoPackError::Backend(format!("cannot read guest response: {e}")))?;
    if read == 0 {
        return Err(LingoPackError::Backend(
            "guest closed the connection without a response".into(),
        ));
    }
    serde_json::from_str::<GuestResponse>(line.trim_end())
        .map_err(|e| LingoPackError::Backend(format!("invalid guest response: {e}")))
}

#[cfg(not(unix))]
async fn guest_rpc(_uds: &Path, _request: &GuestRequest) -> Result<GuestResponse> {
    Err(LingoPackError::Unsupported(
        "microVM vsock transport is only available on Unix hosts".into(),
    ))
}

pub struct MicroVmBackend;

#[async_trait]
impl ExecutionBackend for MicroVmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::MicroVm
    }
    fn capabilities(&self) -> BackendCapabilities {
        capabilities()
    }

    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "microVM backend unavailable".into()),
            ));
        }
        if spec.network != NetworkPolicy::Deny {
            return Err(LingoPackError::Unsupported(
                "microVM backend supports only network deny".into(),
            ));
        }
        if !spec.allowed_read_paths.is_empty() {
            return Err(LingoPackError::Unsupported(
                "microVM backend does not attach host read-only paths; bake toolchains into the guest rootfs or workspace disk".into(),
            ));
        }
        let provision = MicroVmProvision::from_env()
            .ok_or_else(|| LingoPackError::Backend("microVM provisioning disappeared".into()))?;
        let workspace = lingopack_security::canonical_root(&spec.workspace)?;
        if workspace == Path::new("/") {
            return Err(LingoPackError::Unsupported(
                "refusing to use the host root directory as a microVM workspace".into(),
            ));
        }
        lingopack_core::path::validate_relative_path(&spec.working_directory, true)?;
        let debugfs = which("debugfs").ok_or_else(|| {
            LingoPackError::Backend("debugfs is required for the microVM backend".into())
        })?;
        let started = Instant::now();
        let run_dir = tempfile::Builder::new()
            .prefix("lingopack-vm-")
            .tempdir()
            .map_err(|e| {
                LingoPackError::Backend(format!("cannot create microVM run directory: {e}"))
            })?;
        let image = run_dir.path().join("workspace.ext4");
        let workspace_for_disk = workspace.clone();
        let image_for_disk = image.clone();
        let disk_limit_mib = spec.resources.disk_mib;
        tokio::task::spawn_blocking(move || {
            create_workspace_disk(&workspace_for_disk, &image_for_disk, disk_limit_mib)
        })
        .await
        .map_err(|e| LingoPackError::Backend(format!("workspace disk task failed: {e}")))??;
        let config =
            provision.firecracker_config_for_resources(run_dir.path(), &image, &spec.resources);
        let config_path = run_dir.path().join("vm-config.json");
        fs::write(&config_path, config)
            .map_err(|e| LingoPackError::Backend(format!("cannot write microVM config: {e}")))?;
        let api_socket = run_dir.path().join("firecracker.sock");
        let guest_socket = run_dir.path().join("guest.sock");
        let log_file = File::create(run_dir.path().join("firecracker.log"))
            .map_err(|e| LingoPackError::Backend(format!("cannot create firecracker log: {e}")))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| LingoPackError::Backend(e.to_string()))?;
        let mut command = tokio::process::Command::new(&provision.firecracker_bin);
        command
            .arg("--api-sock")
            .arg(&api_socket)
            .arg("--config-file")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let child = command
            .spawn()
            .map_err(|e| LingoPackError::Backend(format!("cannot start firecracker: {e}")))?;
        let mut guard = VmGuard {
            child: Some(child),
            pid: 0,
        };
        guard.pid = guard.child.as_ref().and_then(|c| c.id()).unwrap_or(0);
        let boot_deadline = Instant::now() + Duration::from_secs(10).min(spec.timeout);
        while !guest_socket.exists() {
            if let Some(child) = guard.child.as_mut() {
                if let Some(status) = child
                    .try_wait()
                    .map_err(|e| LingoPackError::Backend(format!("cannot poll firecracker: {e}")))?
                {
                    return Err(LingoPackError::Backend(format!(
                        "firecracker exited during boot ({status}); see the microVM log for details"
                    )));
                }
            }
            if Instant::now() >= boot_deadline {
                return Err(LingoPackError::Backend(
                    "timed out waiting for the Firecracker guest agent socket".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut env = BTreeMap::new();
        for (key, value) in &spec.environment {
            env.insert(key.clone(), value.replace("${WORKSPACE}", "/workspace"));
        }
        env.insert("HOME".into(), "/workspace/.lingopack/home".into());
        env.insert("TMPDIR".into(), "/workspace/.lingopack/tmp".into());
        env.insert("TMP".into(), "/workspace/.lingopack/tmp".into());
        env.insert("TEMP".into(), "/workspace/.lingopack/tmp".into());
        env.insert("LANG".into(), "C.UTF-8".into());
        env.insert("LC_ALL".into(), "C.UTF-8".into());
        env.insert("TZ".into(), "UTC".into());
        let request = GuestRequest {
            command: spec.command.clone(),
            cwd: spec.working_directory.clone(),
            env,
        };
        let response =
            match tokio::time::timeout(spec.timeout, guest_rpc(&guest_socket, &request)).await {
                Ok(result) => result?,
                Err(_) => {
                    guard.stop();
                    return Ok(StageOutput {
                        exit_code: None,
                        stdio: "[stage timed out; microVM terminated]\n".into(),
                        timed_out: true,
                        truncated: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        backend: BackendKind::MicroVm,
                    });
                }
            };
        guard.stop();
        if let Some(error) = response.error {
            return Err(LingoPackError::Backend(format!(
                "guest agent error: {error}"
            )));
        }
        let image_for_extract = image.clone();
        let workspace_for_extract = workspace.clone();
        tokio::task::spawn_blocking(move || {
            extract_workspace_disk(&debugfs, &image_for_extract, &workspace_for_extract)
        })
        .await
        .map_err(|e| LingoPackError::Backend(format!("workspace extraction task failed: {e}")))??;
        let mut stdio = response.stdout;
        if !response.stderr.is_empty() {
            if !stdio.is_empty() && !stdio.ends_with('\n') {
                stdio.push('\n');
            }
            stdio.push_str(&response.stderr);
        }
        Ok(StageOutput {
            exit_code: response.exit_code,
            stdio,
            timed_out: false,
            truncated: response.truncated,
            duration_ms: started.elapsed().as_millis() as u64,
            backend: BackendKind::MicroVm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn provision() -> MicroVmProvision {
        MicroVmProvision {
            firecracker_bin: "/usr/bin/firecracker".into(),
            kernel_image: "/var/lib/lingopack/vmlinux".into(),
            rootfs_image: "/var/lib/lingopack/rootfs.ext4".into(),
            guest_agent_version: GUEST_PROTOCOL_VERSION.into(),
            vcpu_count: 2,
            memory_mib: 512,
        }
    }

    #[test]
    fn firecracker_config_is_deterministic_and_has_no_network_interfaces() {
        let provision = provision();
        let run = Path::new("/tmp/lingopack-vm-test");
        let image = run.join("workspace.ext4");
        let config = provision.firecracker_config_for(run, &image);
        assert_eq!(config, provision.firecracker_config_for(run, &image));
        let value: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert!(value["network-interfaces"].as_array().unwrap().is_empty());
        assert_eq!(value["machine-config"]["vcpu_count"], 2);
        assert!(config.contains("lingopack-vm-test"));
        assert!(config.contains("init=/opt/lingopack/guest-init"));
        let drives = value["drives"].as_array().unwrap();
        assert_eq!(drives.len(), 2);
        assert_eq!(drives[0]["is_read_only"], true);
        assert_eq!(drives[1]["is_read_only"], false);
        assert!(config.contains("guest.sock"));
    }

    #[test]
    fn firecracker_config_clamps_stage_resources_to_provisioned_caps() {
        let provision = MicroVmProvision {
            vcpu_count: 2,
            memory_mib: 2048,
            ..provision()
        };
        let run = Path::new("/tmp/lingopack-vm-test");
        let image = run.join("workspace.ext4");
        let mut resources = ResourceLimits {
            cpu_millis: 8_000,
            memory_mib: 16_384,
            ..ResourceLimits::default()
        };
        let value: serde_json::Value = serde_json::from_str(
            &provision.firecracker_config_for_resources(run, &image, &resources),
        )
        .unwrap();
        assert_eq!(value["machine-config"]["vcpu_count"], 2);
        assert_eq!(value["machine-config"]["mem_size_mib"], 2048);
        resources.cpu_millis = 1_500;
        resources.memory_mib = 1024;
        let value: serde_json::Value = serde_json::from_str(
            &provision.firecracker_config_for_resources(run, &image, &resources),
        )
        .unwrap();
        assert_eq!(value["machine-config"]["vcpu_count"], 2);
        assert_eq!(value["machine-config"]["mem_size_mib"], 1024);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guest_rpc_performs_vsock_handshake_and_round_trips_json() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("guest.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "CONNECT 5000\n");
            write_half.write_all(b"OK 12345\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let request: GuestRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(request.command, vec!["echo", "ok"]);
            let response = GuestResponse {
                exit_code: Some(0),
                stdout: "ok\n".into(),
                stderr: String::new(),
                truncated: false,
                error: None,
            };
            write_half
                .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                .await
                .unwrap();
            write_half.write_all(b"\n").await.unwrap();
        });
        let request = GuestRequest {
            command: vec!["echo".into(), "ok".into()],
            cwd: ".".into(),
            env: BTreeMap::new(),
        };
        let response = guest_rpc(&socket, &request).await.unwrap();
        assert_eq!(response.exit_code, Some(0));
        assert_eq!(response.stdout, "ok\n");
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guest_rpc_rejects_malformed_protocol_without_panicking() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("guest.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            write_half.write_all(b"OK 12345\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            write_half.write_all(b"{not-json}\n").await.unwrap();
        });
        let request = GuestRequest {
            command: vec!["true".into()],
            cwd: ".".into(),
            env: BTreeMap::new(),
        };
        let result = guest_rpc(&socket, &request).await;
        assert!(matches!(result, Err(LingoPackError::Backend(_))));
        server.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn workspace_disk_round_trips_files_when_e2fsprogs_is_present() {
        if which("mke2fs").is_none() || which("debugfs").is_none() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/main.txt"), "microvm-roundtrip").unwrap();
        let image = root.path().join("workspace.ext4");
        create_workspace_disk(&workspace, &image, 64).unwrap();
        std::fs::write(workspace.join("src/main.txt"), "changed-on-host").unwrap();
        extract_workspace_disk(&which("debugfs").unwrap(), &image, &workspace).unwrap();
        assert_eq!(
            std::fs::read_to_string(workspace.join("src/main.txt")).unwrap(),
            "microvm-roundtrip"
        );
    }

    #[tokio::test]
    async fn unavailable_microvm_fails_closed() {
        if capabilities().available {
            return;
        }
        let spec = SandboxSpec {
            workspace: tempfile::tempdir().unwrap().path().to_path_buf(),
            working_directory: ".".into(),
            command: vec!["true".into()],
            environment: Default::default(),
            network: lingopack_core::model::NetworkPolicy::Deny,
            resources: lingopack_core::model::ResourceLimits::default(),
            timeout: Duration::from_secs(5),
            allowed_read_paths: vec![],
            image: None,
        };
        assert!(matches!(
            MicroVmBackend.execute(&spec).await,
            Err(LingoPackError::Backend(_))
        ));
    }
}
