# Changelog

All notable changes to LingoPack are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions use [Semantic Versioning](https://semver.org/).

## [0.0.1] - 2026-12-29

Initial public v0.0.1 release. The project restarted its version line at 0.0.1.

### Highlights

- Automatic detection and planning for 42 providers / 80 language and framework
  labels plus universal custom builds, a canonical build-plan IR, isolated
  execution backends (Docker, macOS Seatbelt, Linux Bubblewrap, rootless OCI),
  and a fail-closed policy engine.
- Dependency-install and package-manager stages (pip/npm/cargo/go installs,
  pnpm/yarn through Corepack, custom `install_command`) automatically select
  the networked profile when policy permits; network-free builds keep the
  hardened, network-denied default. Explicit hardened/offline/deny overrides
  and policies that disable networked builds fail closed.
- Content-addressed stage cache with signed, tenant-isolated entries, LRU
  eviction and quotas (`lingopack cache gc`, `cache status --json`).
- Verifiable artifacts: checksums, Ed25519 signatures, SPDX + CycloneDX SBOMs,
  SLSA-aligned provenance, toolchain fingerprints in build records/provenance,
  SBOM digest verification, and reproducibility comparison of artifact trees,
  toolchains and SBOM hashes.
- Optional Sigstore/cosign keyless signing via `lingopack build --cosign`
  (writes `metadata/cosign.bundle` and `metadata/cosign.json`).
- Optional build-time dependency advisory policy (`--advisory-policy
  off|warn|fail`) backed by OSV queries against SBOM components; the report is
  written to `metadata/advisory-report.json`.
- `lingopack init` interactive project wizard, `lingopack build --watch`,
  `lingopack doctor --fix`, richer failure guidance, and documented exit codes.
- `--format docker` checks its content-addressed archive cache before
  invoking Docker, so unchanged repeat archives skip Dockerfile generation,
  base-image inspect/pull, `docker build`, `docker save` and re-hashing.
  Optimized and standard modes use distinct cache keys and can be switched
  freely. Atomic cache writes.
- E2E fixtures and runtime smoke for all locally available providers plus
  custom-build fixtures for generic ecosystems; evidence lives in
  `reports/e2e-evidence.json` and `tests/verified.json`.
- Installers (`install.sh`, `install.ps1`) with SHA-256 verification and
  `--version latest`; release assets for Linux x86_64/aarch64, macOS arm64 and
  Windows x64/arm64; packaging manifests for Homebrew, winget, nix, deb and rpm;
  language-matrix, benchmark, packaging and semantic-release workflows.

### Security

- Default hardened profile with workspace-only writes, read-only system paths,
  network deny unless a dependency stage requires registries and policy allows
  networked builds, secret redaction/exclusion, signed cache and artifacts.
- macOS Seatbelt profile allows read-only timezone data and Racket roots,
  self-owned POSIX semaphores, trustd certificate validation for networked TLS
  toolchains, and write access only to a Flutter SDK cache directory when the
  Flutter toolchain is explicitly used.

### Known limitations

- Firecracker microVM execution remains fail-closed/preflight and is not
  operational on this host/CI (requires a KVM-capable Linux runner plus a full
  VM lifecycle implementation).
- CUDA requires an NVIDIA GPU; live LingoQL deploy requires credentials/server;
  generic-only ecosystems whose compilers are unavailable on the host remain
  not-yet-tested; universal benchmark dominance is not claimed.
