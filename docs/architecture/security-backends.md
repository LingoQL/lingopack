# Execution backends and isolation

| Backend | Host | Isolation | Network | Verified in 0.0.1 |
|---------|------|-----------|---------|-------------------|
| Docker (`docker`) | Any host with Docker CLI + daemon (Docker Desktop on macOS/Windows, Engine on Linux) | Read-only rootfs, cap-drop ALL, no-new-privileges, PID/memory/CPU/file limits, only workspace bind-mounted rw, no Docker socket in container. Docker Desktop uses a Linux VM; Linux Engine shares the host kernel. | Deny (`--network none`) or explicit Allow (`bridge`) | Yes: Docker smoke test on macOS arm64 (build, image export, `docker load`, run container). CI smoke test on Ubuntu. |
| macOS Seatbelt | macOS | OS process sandbox, workspace-only writes, read allowlist | Deny or explicit Allow | Yes: 12/12 adversarial + 18/18 E2E on macOS (used explicitly with `--backend sandbox-exec`) |
| Bubblewrap | Linux | Rootless user namespaces + mount namespace | Deny only; explicit Allow fails closed | Linux CI previously passed 12/12; re-run in current CI |
| Rootless Podman OCI | Linux + pre-pulled image | Container namespaces, cap-drop ALL, read-only rootfs, limits | none or bridge | Not executed; compile/config tests only |
| MicroVM (Firecracker, `--backend microvm`) | Opt-in, not operational | Fail-closed preflight + config generator; execution returns Unsupported | none | Unit tests only; never blocks default builds |
| Bare metal (trusted) | Unix only, explicit operator authorization | Dedicated workspace + rlimits; **no kernel filesystem/network isolation** | Deny only | Policy/rejection tests; no production path |

## Default selection

```
Auto + hardened/networked:
  Docker daemon reachable -> Docker container backend
  macOS without Docker   -> sandbox-exec
  Linux without Docker   -> bubblewrap, else rootless Podman OCI, else fail closed
  Windows without Docker -> actionable error with Docker Desktop instructions
Auto + trusted-bare-metal -> explicit error
Bare metal request -> platform policy allow_bare_metal + operator authorization
                      + explicit trusted profile/backend
```

Docker and OCI images must be pre-pulled. `--image` or
`LINGOPACK_CONTAINER_IMAGE` selects the image; otherwise a per-language
official image is chosen (`node:24-bookworm`, `python:3.15-bookworm`,
`rust:1-bookworm`, `golang:1-bookworm`, `eclipse-temurin:27-jdk`,
`gcc:15-bookworm`, `ruby:4-bookworm`, `ubuntu:27.04` fallback).

## Limits and residual risk

- Docker Engine on Linux shares the host kernel. Docker Desktop runs a Linux
  VM, but the Docker daemon itself is privileged; LingoPack does not mount the
  Docker socket into build containers.
- Seatbelt shares the host kernel and is not a VM. It remains available with
  `--backend sandbox-exec` and as a fallback when Docker is unavailable.
- Bubblewrap is deny-only; rootless Podman OCI execution was not exercised in
  0.0.1 evidence. OCI cancellation cleanup is best-effort.
- Firecracker is opt-in only and not operational in 0.0.1.
- Bare metal is not isolated and is not used by the default path.
