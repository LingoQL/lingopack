# Roadmap

This roadmap separates what is implemented and verified from what remains future work. Version labels are targets, not guarantees.

## Current public release — v0.0.1

Implemented and documented in the public repository:

- Automatic language/framework detection, canonical BuildPlan IR, universal custom builds, 81 provider catalog records, 97 fixture plans and 80 verified language records (CUDA remains unverified without a GPU host).
- Isolated execution backends: Docker (default when reachable), macOS Seatbelt, Linux Bubblewrap, rootless Podman OCI with synchronous cleanup guard and Linux CI lifecycle validation, opt-in Firecracker host/guest lifecycle (requires Linux KVM + provisioned kernel/rootfs; KVM integration suite defined, runtime not yet validated), and trusted bare-metal gate.
- Hardened, lease-fenced distributed coordinator/worker in `lingopack coordinator`: short-lived signed bearer credentials, tenant authorization, TLS, PostgreSQL persistence/HA, generation fencing, quotas, rate limits and cross-worker reproducibility verification.
- Remote artifact signing/trust service in `lingopack signing`: rotating/revocable key rings, external KMS bridge, short-lived scoped tokens, signed build attestations and consumer trust policies; local Ed25519 signing remains the default.
- Signed, tenant-isolated L1 cache; shared filesystem L2 cache; signed HTTP/object-store L2 cache; default tenant-scoped package download store; prebuilt builder layers; incremental caches across ecosystems; transactional archive/cache extraction with property/fuzz coverage.
- Corepack-free Node 26 package-manager provisioning; Rust fast release profile with targeted workspace binaries; build-time environment and resource controls; build confirmation fast path, manifest-aware source snapshot excludes and measured cold-build speedups.
- Signed artifacts, checksums, SPDX/CycloneDX SBOMs with semantic reproducibility comparison, SLSA-aligned provenance, OSV advisory policy, and optional external cosign CLI integration (stub flow verified; live OIDC not validated).
- Build observability and per-tenant accounting in build records/execution JSON with optional OTLP JSON trace/metric export.
- Docker host-controlled network egress allowlists (domain/wildcard/IP/CIDR, private/metadata and IPv6-transition blocking, resolve-once public IP connection, proxy env override, audit log) and a 66-check adversarial network suite.
- CLI/doctor/info/benchmark/upgrade tooling, installers, GitHub Actions CI (Linux and Windows), documentation site, real-world compatibility corpus harness with 21 pinned curated apps (bundled smoke executed; external corpus cases not yet run).

The [changelog](CHANGELOG.md) and [feature matrix](FEATURE_MATRIX.md) record detailed evidence and known limitations.

## Next — production hardening and validation

- Coordinator: add PostgreSQL link TLS (today NoTls is fail-closed guarded for non-local hosts/sslmode URLs), shared/distributed rate limiting and token key rotation/denylist, multi-host chaos/failure testing, and an artifact-transfer/publish workflow for multi-host deployments. Issuer/verifier separation is already available through asymmetric `lp2` Ed25519 tokens, and a default background lease reaper bounds dead-worker recovery.
- Firecracker: run and harden the KVM integration suite on dedicated KVM runners, enforce per-process/I/O limits inside the guest, ship/provision reproducible signed kernel/rootfs images, validate crash recovery for orphaned VMs/disks, and expand hostile-guest/escape testing. Keep the backend unavailable for hosted untrusted workloads until that evidence exists.
- Network: TLS SNI-aware policy or CONNECT handling for shared-CDN/virtual-host co-tenancy, per-stage allowlist overrides, IPv6 transport validation on hosts with IPv6 routing, and optional host-firewall provisioning guides beyond Docker internal-network enforcement. Per-entry port restrictions, bounded headers/byte budgets and fail-closed audit are already opt-in controls.
- Signing: built-in TLS/mTLS or a documented TLS terminator, distributed/durable key-ring/rate-limit/audit backends, a shipped cloud-KMS bridge example, live OIDC/Sigstore integration testing where credentials are available, and transparency/revocation distribution. Local JSONL audit with fail-closed mode is implemented.
- Observability: OpenTelemetry collector/HTTP export in addition to file export, actual CPU/RSS sampling to complement quota-based billing approximations, and long-term metric storage.
- Real-world corpus: execute the 21 pinned apps on provisioned runners/services, publish per-app evidence, then expand cases and cross-machine runs.

## Later — stronger isolation and scale

- Evaluate optional BuildKit-compatible frontend/backend integration.
- Tenant fairness and multi-architecture scheduling, multi-platform artifact/OCI manifests with architecture-aware cache keys, durable coordinator artifact storage and streaming logs.
- Cross-machine reproducibility across independent hosts/networks/backends, explicit nondeterminism accounting, and mismatch artifact diffing.
- Expand signed verified toolchain manifests beyond Node.js and Go, deepen provenance/dependency attribution and external attestation verification.

## Research and advanced optimization

- Lazy cache restoration, persistent infrastructure workers, critical-path build analysis, build failure classification, build profiles, explainability commands, predictive prewarming, and realistic head-to-head benchmarks.
- Artifact retention/reference-aware garbage collection, storage accounting, and further multi-architecture/cross-compilation support.

## How items move

An item is complete only when implementation, tests, documentation, and evidence agree. Benchmarks are published only from measured runs with methodology and raw data available. Features are distinguished as locally tested, CI-tested, or production-operated rather than treated as equivalent.
