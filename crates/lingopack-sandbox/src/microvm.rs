//! Hardware-isolated microVM backend architecture.
//!
//! The preflight and Firecracker configuration model are implemented, and the
//! backend fails closed unless a separately provisioned guest image is present.
//! This release does not ship a guest agent/image, so execution is deliberately
//! unavailable rather than pretending isolation that has not been provisioned.

use std::fs;
use std::path::PathBuf;

use async_trait::async_trait;
use lingopack_core::model::BackendKind;
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};

use crate::local::which;
use crate::{BackendCapabilities, ExecutionBackend, SandboxSpec, StageOutput};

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
            vcpu_count: 2,
            memory_mib: 512,
        })
    }

    /// Render a deterministic Firecracker JSON configuration for a provisioned
    /// guest. The guest image is responsible for mounting the read-only source
    /// snapshot and returning artifacts over the agent channel.
    pub fn firecracker_config(&self, workspace_id: &str) -> String {
        let escaped = |p: &std::path::Path| {
            p.to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        format!(
            r#"{{
  "boot-source": {{
    "kernel_image_path": "{}",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off init=/opt/lingopack/guest-init"
  }},
  "drives": [{{
    "drive_id": "rootfs",
    "path_on_host": "{}",
    "is_root_device": true,
    "is_read_only": true
  }}],
  "machine-config": {{
    "vcpu_count": {},
    "mem_size_mib": {},
    "smt": false
  }},
  "network-interfaces": [],
  "vsock": {{
    "guest_cid": 3,
    "uds_path": "/run/lingopack-vm/{}/guest.sock"
  }},
  "mmds-config": {{ "version": "V2", "network_interfaces": [] }}
}}"#,
            escaped(&self.kernel_image),
            escaped(&self.rootfs_image),
            self.vcpu_count,
            self.memory_mib,
            workspace_id
        )
    }
}

pub fn capabilities() -> BackendCapabilities {
    let provisioned = MicroVmProvision::from_env();
    let kvm_access = cfg!(target_os = "linux") && fs::metadata("/dev/kvm").is_ok();
    let available = provisioned.is_some() && kvm_access;
    let reason = if available {
        None
    } else if !cfg!(target_os = "linux") {
        Some("microVMs require a Linux host with KVM (/dev/kvm); this host cannot provide hardware-isolated execution".into())
    } else if provisioned.is_none() {
        Some("microVM backend is not provisioned: set LINGOPACK_FIRECRACKER_BIN, LINGOPACK_MICROVM_KERNEL, LINGOPACK_MICROVM_ROOTFS, and LINGOPACK_MICROVM_GUEST_AGENT after verifying their digests".into())
    } else {
        Some("microVM host lacks usable KVM access (/dev/kvm)".into())
    };
    BackendCapabilities {
        kind: BackendKind::MicroVm,
        name: "Firecracker microVM (hardware-isolated)".into(),
        available,
        isolation: "dedicated guest kernel with restricted virtual devices and no host mounts; requires provisioned and digest-verified kernel/rootfs/guest-agent images".into(),
        rootless: true,
        separate_kernel: true,
        network_modes: vec!["deny".into()],
        reason,
        residual_risks: vec![
            "Guest kernel, rootfs, and agent integrity depend on operator provisioning and digest verification".into(),
            "The guest agent/image transfer protocol is not shipped or validated in this release; execution remains disabled".into(),
        ],
    }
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

    async fn execute(&self, _spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "microVM backend unavailable".into()),
            ));
        }
        // A provisioned host still needs the guest agent protocol for source
        // transfer and artifact retrieval. Failing closed is intentional: the
        // architecture is not allowed to fall back to a weaker backend.
        Err(LingoPackError::Unsupported(
            "microVM backend is provisioned but the LingoPack guest-agent transfer protocol is not operationally validated in this release; refusing to fall back to a weaker backend".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn firecracker_config_is_deterministic_and_has_no_network_interfaces() {
        let provision = MicroVmProvision {
            firecracker_bin: "/usr/bin/firecracker".into(),
            kernel_image: "/var/lib/lingopack/vmlinux".into(),
            rootfs_image: "/var/lib/lingopack/rootfs.ext4".into(),
            guest_agent_version: "1.0.0".into(),
            vcpu_count: 2,
            memory_mib: 512,
        };
        let config = provision.firecracker_config("build-123");
        assert_eq!(config, provision.firecracker_config("build-123"));
        let value: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert!(value["network-interfaces"].as_array().unwrap().is_empty());
        assert_eq!(value["machine-config"]["vcpu_count"], 2);
        assert!(config.contains("build-123"));
        assert!(config.contains("init=/opt/lingopack/guest-init"));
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
