# Backend enforcement matrix and upgrade/rollback runbook (v0.0.1)

| Backend | Filesystem | Network | Process isolation | Residual risk | Tested evidence |
|---|---|---|---|---|---|
| Docker (`--backend docker`) | Workspace bind-mounted read-write; container rootfs read-only; cap-drop ALL; no-new-privileges | `--network none` by default; `bridge` only when policy permits; optional host-controlled allowlist gateway on an internal network (build container has no other route) | Linux namespaces inside Docker; Docker Desktop runs a Linux VM, Linux Engine shares host kernel | Docker daemon itself is privileged; shared kernel on Linux Engine; allowlist gateway validates CONNECT hostname, resolved public IP and TLS ClientHello SNI, while the TLS payload remains end-to-end encrypted and opaque | Docker smoke + optimized/standard archive builds, load and run on macOS arm64; allowlist gateway allow/deny/audit/cleanup smoke; CI Ubuntu Docker smoke |
| macOS Seatbelt (`sandbox-exec`) | Workspace-only writes (+/dev/null); read allowlist of system roots, toolchains, timezone data, Racket roots; Flutter SDK cache writable only when Flutter toolchain is used | `(deny network*)` by default; `(allow network*)` plus `com.apple.trustd.agent` lookup for networked builds | OS process sandbox, process-exec/fork allowed, signals restricted to self | Shares host kernel; not a VM; process-boundary isolation has documented gaps | E2E fixture matrix (macOS arm64) + adversarial suite 11/11 |
| Bubblewrap (`--backend bubblewrap`) | Rootless user + mount namespaces, workspace-only writes | Deny only; networked builds (including auto-networked installs) fail closed | User/PID/IPC/UTS/net namespaces | Shares host kernel; no outbound networking | Linux CI workspace + adversarial harness |
| Rootless Podman OCI (`--backend oci`) | Container rootfs read-only, cap-drop ALL, no-new-privileges, limits | none or bridge; allowlist fails closed | Container namespaces; synchronous `podman rm -f` cleanup drop guard | Validate on target Linux distribution/Podman version; not runnable on macOS evidence host | Config/fail-closed/cleanup-guard unit tests; Linux CI rootless Podman 5.7 normal/timeout/cancellation lifecycle passes (run 52770909836) |
| MicroVM (`--backend microvm`) | Read-only rootfs + per-run ext4 workspace disk; no host mounts; host lifecycle + shipped vsock guest-init | none (deny only; allowlist fails closed) | Hardware-virtualized with KVM, dedicated guest kernel | Requires KVM-capable Linux host, e2fsprogs, operator-provisioned kernel/rootfs with `/opt/lingopack/guest-init`; KVM boot not yet validated; rootfs integrity operator-managed | Config/protocol unit tests + workspace-disk round-trip on Linux CI; guest agent in `lingopack-microvm-agent`; fails closed without provisioning |
| Bare metal (`trusted-bare-metal`) | Dedicated workspace + rlimits only; no kernel isolation | Deny only | None | Trusted workloads only; explicit operator authorization + platform policy | Policy/rejection tests |

## Upgrade runbook

1. Download the new release archive and `SHA256SUMS.txt`; verify SHA-256.
2. Run `lingopack doctor --security --json` on the worker before switching traffic.
3. Keep the previous binary at a known path; replace atomically (`install -m 0755` / rename).
4. Run `lingopack verify` on a known-good artifact and a smoke build.
5. For cache format or policy changes, run `lingopack cache verify` and `lingopack cache repair` (or `cache gc`).

## Rollback runbook

1. Restore the previous binary (the config/schema remains backward compatible within v0.0.x).
2. Re-run `lingopack doctor --security` and verify an existing artifact.
3. Cache entries are content-addressed and signed; entries created by a newer
   version fail closed on identity mismatch and can be removed with
   `lingopack cache gc --max-size-mb <quota>` or `lingopack cache clean`.
4. Artifacts carry their plan/provenance so a rollback does not require
   rebuilding existing outputs; rebuild if the toolchain fingerprint changed.
