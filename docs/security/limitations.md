# Security limitations

See the residual-risk section in [the threat model](threat-model.md). Summary:

- Seatbelt is a process sandbox sharing the host kernel, not a VM.
- Firecracker microVM execution, network allowlists, keyless signing,
  BuildKit-native image assembly, and the orchestration server are not
  implemented. Shared filesystem and signed HTTP/object-store L2 cache
  replication, project builder layers, and the tenant-scoped shared package
  download store are implemented; each still requires trusted operator-managed
  storage/keys.
- Bubblewrap was exercised by Linux GitHub Actions CI (workspace tests +
  adversarial harness); it is deny-only, so networked builds (including
  auto-networked registry install stages) fail closed. Rootless Podman OCI
  execution was not exercised in 0.0.1 evidence.
- OCI cancellation cleanup is best-effort.
- Bare metal is not isolated.
- Local signing keys are not protected by an HSM/KMS.
- Linux seccomp/namespace behavior and macOS Seatbelt coverage require ongoing
  independent validation on your target hosts.
