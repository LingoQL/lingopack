# Security limitations

See the residual-risk section in [the threat model](threat-model.md). Summary:

- Seatbelt is a process sandbox sharing the host kernel, not a VM.
- Firecracker microVM code paths (per-run ext4 workspace disk, vsock guest
  agent, timeout/cancellation cleanup) are implemented but require a Linux KVM
  host with `mke2fs`/`debugfs` and an operator-provisioned kernel/rootfs
  containing `/opt/lingopack/guest-init`; KVM boot/cleanup validation is
  deferred and has not been exercised on this macOS development host.
  BuildKit-native image assembly and built-in Sigstore keyless/transparency
  signing are not implemented; optional `--cosign` delegates to an
  operator-supplied CLI (stub-verified, live OIDC/Fulcio/Rekor not validated).
  Network allowlists are implemented for the Docker backend via a
  host-controlled gateway; other backends fail closed. The gateway validates
  the destination, plain-HTTP `Host`, and the TLS ClientHello SNI, including
  an opt-in strict mode that rejects missing SNI on IP-literal targets; the TLS
  payload itself remains end-to-end encrypted and is not inspected. The DNS
  sinkhole and fail-closed audit are opt-in, and the Docker daemon/shared host
  kernel remain outside the sandbox boundary.
- The distributed coordinator requires bearer authentication by default (HMAC
  `lp1` or asymmetric Ed25519 `lp2`, with previous-key rotation overlap) and
  refuses plain HTTP on non-loopback listeners. Built-in TLS authenticates the
  server only (no client-certificate mTLS); without `--database-url`, state
  and rate limits are in-process and non-persistent. PostgreSQL persistence/HA
  and cluster-wide rate limiting are supported, but workers need shared
  artifact storage because the coordinator does not transfer payloads.
  Multi-host network partitions and clock skew must be validated in your
  environment.
- Signing keys are local Ed25519 files by default. The signing service adds
  built-in TLS/mTLS, key-ring rotation/revocation metadata, opt-in fail-closed
  audit, and an external-command KMS bridge. The sample AWS KMS bridge is
  example-only and not live-tested against AWS, and revoking/retiring a local
  key-ring entry does not disable an external KMS key. No HSM or transparency
  log is built in. Verification without a pinned trusted public key proves
  internal consistency, not signer identity.
- Shared filesystem and signed HTTP/object-store L2 cache replication, project
  builder layers, the tenant-scoped shared package download store (enabled by
  default under the local cache root), and OCI cleanup guards are implemented;
  each still requires trusted operator-managed storage/keys or a Linux rootless
  runtime for execution validation.
- Bubblewrap was exercised by Linux GitHub Actions CI (workspace tests +
  adversarial harness); it is deny-only, so networked builds (including
  auto-networked registry install stages) fail closed. Rootless Podman OCI
  execution was not exercised on this macOS development host; Linux CI runs
  normal/timeout/cancellation lifecycle validation with rootless Podman 5.7
  and passes (CI run 52770909836).
- OCI cancellation cleanup now uses a synchronous drop guard (`podman rm -f`).
- Bare metal is not isolated.
- Local signing keys are not protected by an HSM/KMS.
- Docker workspace disk usage is bounded by a host-side polling monitor, not a
  kernel quota; the Docker daemon, image data-root growth and orphaned running
  containers remain operator responsibilities.
- Linux seccomp/namespace behavior and macOS Seatbelt coverage require ongoing
  independent validation on your target hosts.
