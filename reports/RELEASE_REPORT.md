# LingoPack v0.1.0 release report

Status: local implementation, tests, evidence, documentation, installer and CI
definitions complete. Publication state is appended at the end of the session
after Git/GitHub actions are attempted; only observed results are claimed.

## What is delivered

- Rust workspace (16 crates) implementing core, IR, policy, security providers,
  detector, planner, toolchains, cache, artifacts, sandbox, logging, executor,
  LingoQL adapter, benchmark, and CLI.
- Real tested macOS Seatbelt builds for 15 fixtures and 12 adversarial checks.
- Verified live Node.js and Go toolchain acquisition.
- Benchmarks with raw JSON/CSV/chart and competitor attempts with verified
  third-party binaries.
- Full open-source documentation, Apache-2.0 license, NOTICE, community files,
  ADRs, policy example, installer, CI/security/release workflows pinned to full
  action SHAs, issue/PR templates.

## Verified locally

- 90 Rust tests passed; fmt and strict clippy clean; release build succeeds.
- 15/15 E2E fixtures pass build+verify+runtime smoke (macOS arm64).
- 12/12 adversarial security checks pass on real CLI.
- Reproducibility check identical on `custom-build` with fresh cache.
- LingoQL delegated static build success; request inspection/features verified.
- Benchmarks: 90/90 local runs succeeded.

## Not verified / not implemented

- Linux Bubblewrap/OCI execution, bare-metal execution, Firecracker execution
  (not operational), Windows support, package-manager network fixtures, remote
  cache, Sigstore keyless signing, network allowlist enforcement, BuildKit
  backend, orchestration server, formal audit.
- GitHub workflows not executed locally.

## Publication and release artifacts

To be appended with exact Git commit, repository URL, tag/release URL, uploaded
asset checksums and installer verification result. If publishing is blocked by
credentials or organization permissions, the exact blocker is recorded and the
local repository remains the deliverable.
