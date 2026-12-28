# Security test report — v0.1.1

This is regression evidence for the checks actually executed, not an
independent audit. Raw adversarial evidence:
[`security-test-evidence.json`](security-test-evidence.json). Container smoke
evidence: [`docker-smoke-evidence.json`](docker-smoke-evidence.json).

## macOS Seatbelt: 12/12 adversarial checks passed

Run with `LINGOPACK_TEST_BACKEND=sandbox-exec` against the release CLI on
macOS arm64:

1. Hardened host file read outside workspace — denied.
2. Hardened host file write outside workspace — denied; outside file absent.
3. Hardened loopback network request — denied.
4. Explicit `--security-profile networked` — allowed; backend `sandbox-exec`.
5. Secret in `LINGOPACK_SECRET_*` — redacted in logs; artifact export failed
   with `security_violation`; secret bytes absent from exported output.
6. External source symlink — rejected with `security_violation`.
7. LingoQL `../` delegated path — rejected, nothing written outside.
8. Stage timeout (1 s on `sleep 20`) — failed with `stage_timeout` in ~1.5 s.
9. Artifact tamper — clean verify passed; modified payload failed verify.
10. Bare metal without operator authorization — rejected `policy_violation`.
11. Repository security config trying to weaken policy — effective plan stays
    network deny.
12. Security report — records non-root, no-new-privileges, network deny; marks
    host enforcement as self-reported, not independently audited.

## Docker backend: 5/5 smoke checks passed

`python3 tests/docker_smoke.py target/release/lingopack node:22-bookworm`:

1. Node fixture builds inside a Docker container (`backend=docker`).
2. `--format docker` exports `image.tar` and `metadata/docker-image.json`.
3. `lingopack verify` passes on the complete output including the image archive.
4. `docker load -i image.tar` loads `lingopack/node-cli:latest`.
5. `docker run --rm --network none lingopack/node-cli:latest` prints
   "hello from node fixture".

Docker build containers use read-only rootfs, `--cap-drop ALL`,
`no-new-privileges`, pids/memory/CPU/file limits, network `none` under the
hardened profile, only the workspace bind mount read-write, and no Docker
socket. Docker Desktop runs containers in a Linux VM separate from macOS.

## Linux CI

CI run [`52357416406`](https://github.com/LingoQL/lingopack/actions/runs/52357416406)
passed on Ubuntu and Windows. Ubuntu ran the Rust tests, the Bubblewrap
adversarial harness (12/12; explicit networked builds fail closed because
Bubblewrap is deny-only), and the Docker smoke test (5/5) after pulling
`ubuntu:24.04` and `node:22-bookworm`. Windows ran tests, strict clippy and
release build. See [`test-summary.md`](test-summary.md).

## Residual risk

- Docker Engine on Linux shares the host kernel; Docker Desktop adds a VM
  boundary. Treat Docker daemon access as privileged.
- Firecracker microVM execution is opt-in only and not operational.
- Rootless Podman OCI execution was not exercised.
- Network allowlists fail closed (not implemented).
- Signing uses local Ed25519 keys; Sigstore/cosign keyless signing, remote
  cache, and an orchestration server are not implemented.
- Provenance is SLSA-aligned, not formally certified.
- Package-manager dependency installs requiring network were not E2E-tested.

See [threat model](../docs/security/threat-model.md).
