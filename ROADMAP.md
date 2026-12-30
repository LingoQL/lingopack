# Roadmap

This roadmap separates what is implemented and verified from what remains future work. Version labels are targets, not guarantees.

## Current public release — v0.0.1

Implemented and documented in the public repository:

- Automatic language/framework detection, canonical BuildPlan IR, and universal custom builds.
- 81 provider catalog records with 97 fixture plans and 80 verified language records; CUDA remains unverified without a GPU host.
- Isolated execution backends: Docker (default when reachable), macOS Seatbelt, Linux Bubblewrap,
  rootless Podman OCI code, and fail-closed experimental microVM/bare-metal gates.
- Signed, tenant-isolated L1 cache; shared filesystem L2 cache; signed HTTP/object-store L2 cache;
  cross-project package download store; prebuilt builder layers; incremental caches across ecosystems.
- Corepack-free Node 26 package-manager provisioning; Rust fast release profile with targeted
  workspace binaries; build-time environment and resource controls; build confirmation mode.
- Signed artifacts, checksums, SPDX/CycloneDX SBOMs, SLSA-aligned provenance, reproducibility
  comparison, OSV advisory policy, and optional cosign signing.
- CLI/doctor/info/benchmark/upgrade tooling, installers, GitHub Actions CI (Linux and Windows),
  benchmark and language-matrix workflows, GitHub Pages documentation, and automated upgrade tooling.

The [changelog](CHANGELOG.md) and [feature matrix](FEATURE_MATRIX.md) record the detailed evidence and known limitations.

## Next — security and reliability hardening

- Add host-controlled network egress policy with domain/IP allowlists, private-network and cloud
  metadata blocking, DNS-rebinding/redirect protection, per-stage policies, and egress audit logs.
  Network allowlist enforcement is **not implemented**; builds remain fail-closed or constrained by
  the existing deny/allow profiles.
- Complete Linux execution validation for the rootless OCI backend: real lifecycle, resource limits,
  network policy, cancellation, deterministic cleanup, and concurrent execution tests.
- Expand the Linux adversarial suite across Docker, Bubblewrap, and OCI backends, verifying host safety
  and cleanup as well as build failure behavior.
- Broaden networked dependency-install integration tests (npm/pnpm/Yarn, pip/uv/Poetry, and others)
  and keep the Linux/Windows CI matrices current.
- Reconcile public status documents and release metadata as part of every release.

## Later — stronger isolation

- Make the Firecracker microVM backend operational with verified kernel/rootfs lifecycle, guest agent,
  resource enforcement, secure artifact transfer, cancellation/crash recovery, and escape testing.
  The current implementation is configuration/preflight only and fails closed.
- Evaluate optional BuildKit-compatible frontend/backend integration.

## Later — distributed execution and scale

- Add an authenticated coordinator/worker protocol with registration, heartbeats, resource
  advertisement, build leases and renewal, cancellation, idempotent result publication, and
  cache-aware placement. No distributed coordinator is shipped in the public CLI today.
- Add tenant concurrency/resource fairness, multi-architecture native workers, and multi-platform
  artifact/OCI manifests with architecture-aware cache keys.

## Later — reproducibility and supply-chain depth

- Verify reproducibility across independent workers, hosts, cache states, and execution backends;
  introduce explicit nondeterminism accounting and cross-machine reproduction workflows.
- Expand signed verified toolchain manifests beyond Node.js and Go, and deepen provenance/dependency
  attribution and external attestation verification.

## Research and advanced optimization

- Lazy cache restoration, persistent infrastructure workers, critical-path build analysis, build
  failure classification, build profiles, explainability commands, predictive prewarming, and
  realistic head-to-head benchmarks (Next.js, Rust/Python/Go APIs, monorepos, dependency-heavy apps).
- Artifact retention/reference-aware garbage collection, storage accounting, BuildKit evaluation,
  and further multi-architecture/cross-compilation support.

## How items move

An item is complete only when implementation, tests, documentation, and evidence agree. Benchmarks
are published only from measured runs with methodology and raw data available. Features are
distinguished as locally tested, CI-tested, or production-operated rather than treated as equivalent.
