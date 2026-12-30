# Roadmap

This roadmap separates what is implemented and verified from what remains future work. Version labels are targets, not guarantees.

## Current public release — v0.0.1

Implemented and documented in the public repository:

- Automatic language/framework detection, canonical BuildPlan IR, and universal custom builds.
- 81 provider catalog records with 97 fixture plans and 80 verified language records; CUDA remains unverified without a GPU host.
- Isolated execution backends: Docker (default when reachable), macOS Seatbelt, Linux Bubblewrap,
  rootless Podman OCI with deterministic cleanup guard, opt-in Firecracker microVM host/guest path
  (requires Linux KVM + provisioned kernel/rootfs), and trusted bare-metal gate.
- Signed, tenant-isolated L1 cache; shared filesystem L2 cache; signed HTTP/object-store L2 cache;
  cross-project package download store; prebuilt builder layers; incremental caches across ecosystems.
- Corepack-free Node 26 package-manager provisioning; Rust fast release profile with targeted
  workspace binaries; build-time environment and resource controls; build confirmation mode.
- Signed artifacts, checksums, SPDX/CycloneDX SBOMs, SLSA-aligned provenance, reproducibility
  comparison, OSV advisory policy, and optional cosign signing.
- CLI/doctor/info/benchmark/upgrade tooling, installers, GitHub Actions CI (Linux and Windows),
  benchmark and language-matrix workflows, GitHub Pages documentation, and automated upgrade tooling.

The [changelog](CHANGELOG.md) and [feature matrix](FEATURE_MATRIX.md) record the detailed evidence and known limitations.

- Host-controlled Docker network egress allowlists (domain/wildcard/IP/CIDR, private and metadata
  blocking, validate-once/resolved-IP connection to prevent DNS rebinding, proxy override, audit log)
  are implemented and Docker smoke-tested. Remaining: TLS SNI policy, HTTPS-level redirects beyond
  gateway enforcement, per-stage allowlist overrides, and allowlist enforcement on OCI/microVM backends.
- Rootless OCI cleanup has a synchronous `podman rm -f` drop guard and Linux CI validation of
  normal execution, timeout cleanup, and cancellation cleanup with rootless Podman 5.7 (CI run
  52770909836). Remaining: concurrent execution, resource-limit, and networked OCI validation on
  additional target Linux distributions.
- Expand the Linux adversarial suite across Docker, Bubblewrap, and OCI backends, verifying host safety
  and cleanup as well as build failure behavior.
- Broaden networked dependency-install integration tests (npm/pnpm/Yarn, pip/uv/Poetry, and others)
  and keep the Linux/Windows CI matrices current.
- Reconcile public status documents and release metadata as part of every release.

## Later — stronger isolation

- Firecracker microVM host lifecycle, per-run ext4 workspace disk, shipped vsock `guest-init` agent,
  and timeout/cancellation kill guard are implemented. Remaining before production use: run and harden
  the KVM lifecycle on Linux, enforce vCPU/memory limits inside the guest, ship/provision reproducible
  signed kernel/rootfs artifacts, crash recovery for orphaned VMs/disks, and escape testing. The
  backend fails closed when KVM, e2fsprogs, or provisioned images are absent.
- Evaluate optional BuildKit-compatible frontend/backend integration.

## Later — distributed execution and scale

- `lingopack coordinator serve|worker` implements registration, heartbeats, resource advertisement,
  leases/renewal/expiry, cancellation, idempotent publication, cache-aware placement, isolated worker
  work directories, and `verify-reproducibility --coordinator/--workers` cross-worker comparison.
  Remaining: authentication/TLS, durable coordinator state, artifact transfer, tenant fairness, and
  true multi-host CI operation.
- Add tenant concurrency/resource fairness, multi-architecture native workers, and multi-platform
  artifact/OCI manifests with architecture-aware cache keys.

## Later — reproducibility and supply-chain depth

- Cross-worker reproducibility comparison is implemented via coordinator-pinned builds; remaining:
  operation across independent hosts/networks and execution backends, explicit nondeterminism
  accounting, and mismatch artifact diffing.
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
