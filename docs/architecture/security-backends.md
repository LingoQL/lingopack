# Execution backends and isolation

| Backend | Host | Isolation | Network | Verified in 0.0.1 |
|---------|------|-----------|---------|-------------------|
| Docker (`docker`) | Any host with Docker CLI + daemon (Docker Desktop on macOS/Windows, Engine on Linux) | Read-only rootfs, cap-drop ALL, no-new-privileges, PID/memory/CPU/file limits, only workspace bind-mounted rw, no Docker socket in container. Docker Desktop uses a Linux VM; Linux Engine shares the host kernel. | Deny (`--network none`), explicit Allow (`bridge`), or host-controlled allowlist gateway on an internal network | Yes: Docker smoke test on macOS arm64 (build, image export, `docker load`, run container); allowlist smoke allowed an allowlisted domain, denied another, wrote audit records, and cleaned up gateway resources. CI smoke test on Ubuntu. |
| macOS Seatbelt | macOS | OS process sandbox, workspace-only writes, read allowlist | Deny or explicit Allow | Yes: 12/12 adversarial + 18/18 E2E on macOS (used explicitly with `--backend sandbox-exec`) |
| Bubblewrap | Linux | Rootless user namespaces + mount namespace | Deny only; explicit Allow fails closed | Linux CI previously passed 12/12; re-run in current CI |
| Rootless Podman OCI | Linux + pre-pulled image | Container namespaces, cap-drop ALL, no-new-privileges, read-only rootfs, limits, synchronous `podman rm -f` drop guard | none or bridge; allowlist fails closed | Compile/config/cleanup-guard unit tests; Linux GitHub Actions CI runs rootless Podman 5.7 normal/timeout/cancellation lifecycle validation and passes (run 52770909836); not executed on macOS development host |
| MicroVM (Firecracker, `--backend microvm`) | Linux + `/dev/kvm` + e2fsprogs + operator-provisioned kernel/rootfs with shipped `guest-init` | Dedicated guest kernel, read-only rootfs, per-run ext4 workspace disk sized to stage disk quota, no host mounts, vsock command channel, Firecracker machine-config CPU/RAM clamping, VM kill drop guard | none (deny only) | Host config/protocol/resource-clamp unit tests and workspace-disk round-trip on Linux CI; KVM boot/isolation suite in `tests/microvm/run_kvm_integration.py` gated on self-hosted KVM runners and not executed on this macOS host; guest agent ships in `lingopack-microvm-agent`; fails closed when unavailable |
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
official image is chosen (`node:26-bookworm`, `python:3.15-bookworm`,
`rust:1-bookworm`, `golang:1-bookworm`, `eclipse-temurin:27-jdk`,
`gcc:15-bookworm`, `ruby:4-bookworm`, `ubuntu:27.04` fallback).

## Limits and residual risk

- Docker Engine on Linux shares the host kernel. Docker Desktop runs a Linux
  VM, but the Docker daemon itself is privileged; LingoPack does not mount the
  Docker socket into build containers.
- Seatbelt shares the host kernel and is not a VM. It remains available with
  `--backend sandbox-exec` and as a fallback when Docker is unavailable.
- Bubblewrap is deny-only; rootless Podman OCI execution was not exercised on
  the macOS development host but normal/timeout/cancellation lifecycle passes
  in Linux CI. OCI cleanup is enforced by a synchronous drop guard that
  force-removes the named container.
- Firecracker is opt-in only and requires operator-provisioned Linux KVM
  infrastructure; the guest rootfs is not shipped or signature-verified, so
  provision it from trusted artifacts before use.
- Bare metal is not isolated and is not used by the default path.
