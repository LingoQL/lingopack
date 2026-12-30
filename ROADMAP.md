# Roadmap

This roadmap is intentionally honest about what is complete and what is not.
Version numbers are targets, not guarantees.

## 0.1.0 — public source release (current)

Implemented, tested locally on macOS arm64 (Seatbelt): detection, planning,
universal custom builds, local tenant cache, signed artifacts/SBOM/provenance,
verified Node.js and Go toolchains, CLI, security harness,
benchmarks, docs, CI and install scripts.

Limitations are listed in the [changelog](CHANGELOG.md) and
[feature matrix](FEATURE_MATRIX.md).

## 0.2 — Linux execution hardening (next)

- Run the full test, security and fixture harness on Linux in CI.
- Validate rootless Bubblewrap backend and OCI backend against the adversarial
  suite on Linux runners (with rootless Podman preloaded images).
- Add integration tests on Linux/macOS for package-manager network installs
  (npm/pnpm/yarn, pip/uv/poetry) beyond zero-dependency fixtures.
- Harden cancellation cleanup for the OCI backend so container removal is
  guaranteed on drop/cancel.
- Expand real build-system adapter fixtures (CMake, Ninja, Meson, Bazel) where
  tools are available.

## 0.3 — Supply chain and cache evolution

- Sigstore/cosign keyless signing and transparency-log anchoring.
- Object-store/HTTP cache replication and trusted multi-writer signing keys
  beyond the shared-filesystem L2 (`LINGOPACK_SHARED_CACHE_DIR`).
- Signed, reproducible toolchain manifests for more ecosystems beyond
  Node.js and Go verified downloads.
- Network allowlist enforcement via host-controlled proxy/DNS policy (and
  continued fail-closed behavior until then).

## 0.4 — Isolated execution

- Operable Firecracker microVM backend with a verified guest agent, kernel
  and rootfs lifecycle; current code is a deterministic config/preflight model.
- Optional BuildKit-compatible frontend/backend integration.
- Authenticated worker/service orchestration protocol and queue for
  large-scale hosted build services (optional internal adapters exist).

## Research / evaluate

- Cross-compilation and multi-architecture artifacts.
- Additional provider-specific optimizations and richer SBOM attribution.
- Formal verification/audit of path and archive extraction invariants.

## How items move

An item is complete only when implementation, tests, documentation and
evidence agree. Benchmarks are published only from measured runs, with raw
data and methodology available.
