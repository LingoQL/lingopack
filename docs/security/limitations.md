# Security limitations

See the residual-risk section in [the threat model](threat-model.md). Summary:

- Seatbelt is a process sandbox sharing the host kernel, not a VM.
- Firecracker microVM code paths (per-run ext4 workspace disk, vsock guest
  agent, timeout/cancellation cleanup) are implemented but require a Linux KVM
  host with `mke2fs`/`debugfs` and an operator-provisioned kernel/rootfs
  containing `/opt/lingopack/guest-init`; they are not runtime-validated on
  this macOS development host. Keyless signing and BuildKit-native image
  assembly are not implemented. Network allowlists are implemented for the
  Docker backend via a host-controlled gateway; other backends fail closed.
  The distributed coordinator is implemented in-process with an unauthenticated
  plain-HTTP protocol and must run on a trusted network or behind TLS/mutual
  authentication. Shared filesystem and signed HTTP/object-store L2 cache
  replication, project builder layers, the tenant-scoped shared package
  download store (enabled by default under the local cache root), and OCI
  cleanup guards are implemented; each still requires trusted operator-managed
  storage/keys or a Linux rootless runtime for execution validation.
- Bubblewrap was exercised by Linux GitHub Actions CI (workspace tests +
  adversarial harness); it is deny-only, so networked builds (including
  auto-networked registry install stages) fail closed. Rootless Podman OCI
  execution was not exercised on this macOS development host; Linux CI runs
  normal/timeout/cancellation lifecycle validation with rootless Podman 5.7
  and passes (CI run 52770909836).
- OCI cancellation cleanup now uses a synchronous drop guard (`podman rm -f`).
- Bare metal is not isolated.
- Local signing keys are not protected by an HSM/KMS.
- Linux seccomp/namespace behavior and macOS Seatbelt coverage require ongoing
  independent validation on your target hosts.
