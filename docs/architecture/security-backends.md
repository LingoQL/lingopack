# Execution backends and isolation

| Backend | Host status | Isolation | Network | Verified locally in 0.1.0 |
|---------|-------------|-----------|---------|---------------------------|
| macOS Seatbelt (`sandbox-exec`) | Available on macOS | OS-enforced process sandbox; workspace-only writes; restricted reads; host kernel | Deny or explicit allow (no allowlist) | Yes — adversarial harness on macOS 26 arm64 |
| Bubblewrap | Linux only | Rootless user namespaces + mount namespace | Deny only; explicit Allow returns Unsupported (fails closed) | **Yes — GitHub Actions ubuntu-latest CI** ran workspace tests and the adversarial harness on Bubblewrap |
| Rootless Podman OCI | Linux + pre-pulled pinned image | Container namespaces, cap-drop ALL, no-new-privileges, read-only rootfs, resource limits | none or bridge | No (not available on macOS host); code compiles |
| MicroVM (Firecracker) | Not operational | Fail-closed preflight + deterministic config generator; execution returns Unsupported | none by config | No execution; unit tests for config/fail-closed |
| Bare metal (trusted) | Available only with explicit operator authorization | Unprivileged process, dedicated workspace, rlimits, scrubbed env; **no filesystem/network kernel boundary** | Deny only | No local E2E run; policy/authorization tests only |

## Default selection

```
Auto + hardened/networked:
  macOS  -> sandbox-exec (fail closed if unavailable)
  Linux  -> bubblewrap if available, else rootless Podman OCI if available, else fail closed
Auto + trusted-bare-metal -> explicit error
Bare metal request -> requires platform policy allow_bare_metal,
                      operator authorization env, and explicit trusted profile/backend
```

## Limits and residual risk

- Seatbelt shares the host kernel and is not a virtual-machine boundary. It is
  used with a deny-default profile, scrubbed environment, restricted reads,
  workspace-only writes, and no host sockets. Kernel vulnerabilities and
  side-channel attacks remain out of scope for a process sandbox.
- macOS `sandbox-exec` is deprecated by Apple but still functional on macOS 26;
  the profile is generated deterministically and fails closed if execution
  fails. Pin your OS and run the adversarial harness when upgrading.
- Bubblewrap and OCI backends are implemented but unverified on this host.
  OCI images must be pre-pulled; LingoPack refuses to pull automatically in a
  build. OCI cancellation cleanup is best-effort in 0.1.0 (see threat model).
- MicroVM is not operational. Bare metal provides no isolation from the host;
  use only for code you already trust.
