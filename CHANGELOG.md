# Changelog

All notable changes to LingoPack are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions use [Semantic Versioning](https://semver.org/).

## [0.0.1] - 2026-12-29

Initial public v0.0.1 release.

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
- Build-stage environment and resource controls: repeatable `--env KEY=VALUE`
  for `build`/`plan`/`security check`, deploy `--env` mapped to `custom_envs`,
  and `--cpu`/`--memory`/`--pids-limit`/`--disk` request overrides clamped to
  the evaluated policy caps. `[build.environment]` is now applied to provider
  stages as well as custom builds, and `[resources]` remains the persisted
  project-level setting. Secrets stay in `LINGOPACK_SECRET_*` and are delivered
  ephemerally as the suffix name.
- Production build speed: host `node_modules`/`.next` are excluded from source
  snapshots (dependencies are installed in an explicit isolated stage), Node
  install/build stages use fast npm/pnpm retry defaults (`pnpm_config_*` and
  `npm_config_*`, 1–5 second retry window, concurrency 32), source/artifact file
  copying and hashing run in parallel with cached directory creation, per-file
  fsyncs were removed, artifact checksums reuse snapshot digests, SBOM discovery
  reads only lockfiles, large stage-cache entries use stored gzip blocks, and
  cache tar archives support pnpm symlink targets over 100 bytes via GNU long
  links. Temporary `.lingopack-tmp-*`/backup staging directories are excluded
  from source scans and never cause dangling-symlink failures in concurrent or
  interrupted exports.
- Next.js build stages no longer force `NEXT_TELEMETRY_DISABLED=1`; telemetry
  follows Next.js defaults and the user's environment. Set
  `NEXT_TELEMETRY_DISABLED=1` explicitly to opt out; supplied
  `NEXT_TELEMETRY_ENABLED=1` is passed through unchanged.
- Artifact collection excludes `.lingopack/home` (build HOME and tool VCS
  caches), `.lingopack/tmp`, nested `.git`/`.DS_Store` metadata, and temporary
  export staging directories; artifact checksums match the snapshot manifest
  and verification covers every delivered file.
- E2E coverage expanded to 92 fixtures / 78 catalog records on macOS arm64:
  Ada (GNAT), VHDL (GHDL LLVM JIT), Vyper, Lean 4, Move (Sui Move VM test),
  Lunatic, PureScript, Zig CC, Staticfile and SystemVerilog, plus build-system
  adapters CMake, Meson, Autotools, Ninja, Make, Bazel, Please, SCons, Task,
  Just, Turborepo, Nx, Lerna, Lage and custom `build.sh`. Orchestrator markers
  (`turbo.json`, `nx.json`, `lerna.json`, `rush.json`, `lage.config.js`,
  `build.sh`) now take precedence over generic language detection, Bazel
  detection requires a workspace marker, Autotools uses an absolute install
  prefix, and Bazel runs in `--batch` mode without the in-workspace repo cache.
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
  toolchains, narrow power-management/notification lookups and the
  `RootDomainUserClient` IOKit client required by Bazel's JVM inside the
  sandbox, and write access only to a Flutter SDK cache directory when the
  Flutter toolchain is explicitly used.

### Known limitations

- Firecracker microVM execution remains fail-closed/preflight and is not
  operational on this host/CI (requires a KVM-capable Linux runner plus a full
  VM lifecycle implementation).
- CUDA requires an NVIDIA GPU; build-system adapters Buck2, Pants, Nix, Rush
  and Earthly remain untested/unsupported (Earthly is rejected by design because
  it needs a container-runtime socket; Rush fails on sandboxed process
  introspection); language aliases TypeScript and Delphi are covered by their
  Node and Free Pascal providers but have no dedicated fixture; live LingoQL
  deploy requires credentials/server; universal benchmark dominance is not
  claimed.
