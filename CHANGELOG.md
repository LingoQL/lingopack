# Changelog

All notable changes to LingoPack are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions use [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- E2E fixtures for Assembly (arm64, syscall write) and Objective-C (plain C
  runtime). 22/22 fixtures now pass build + verify + runtime smoke; 21 catalog
  records are integration-tested. Assembly builds use the clang integrated
  assembler and no C dialect flag.

## [0.1.10] - 2026-12-28

### Added

- Installers accept `--version latest` / `--version @latest` (PowerShell:
  `-Version latest` / `-Version @latest`). They resolve the latest published
  release tag from the GitHub Releases API, then download and SHA-256 verify
  that release's asset as usual. Explicit tags remain supported.
- README install/upgrade examples and help text updated; tested live with both
  `latest` and `@latest`.

## [0.1.9] - 2026-12-28

### Added

- `--optimized` (alias `--optimzed`) Docker image optimization: uses a slim
  runtime base selected per provider (Node slim, Python slim, Ruby slim, JRE,
  Debian slim for compiled binaries; static nginx already minimal), sets
  production env defaults, copies app files owned by the non-root runtime user,
  and records `optimized` + `image_size_bytes` in `metadata/docker-image.json`.
  Measured: Node image 1.62 GB → 346 MB (-78.6%); Python 1.47 GB → 211 MB
  (-85.6%), both run and answer HTTP. Harness: `tests/docker_optimized.py`.
- README documents `--optimized` and slim base mapping; build flags table
  updated.

## [0.1.8] - 2026-12-28

### Added

- ASCII build-start banner: shows the LingoPack ASCII logo, version, app name,
  detected app type/framework and providers before every non-JSON build.
- ASCII logo now also prints for `lingopack --version` (and the `version`
  command); installers already print it after installation.

### Fixed

- Benchmark methodology: every cold run now uses its own fresh cache directory;
  warm runs use a separate cache warmed by one untimed build before the timed
  warm measurements. Previously all runs shared one cache, so "cold" runs after
  the first were actually warm and could make warm medians appear slower.
- Corrected cold/warm benchmark results regenerated for 20 fixtures and Docker
  Node fixture. Every cold run gets a fresh cache/state/output; warm runs use a
  separately warmed cache plus fresh state/output per run.
- No-output validation stages (syntax checks, no-op static build) now cache their
  successful result; the cache supports zero-path entries. Warm builds skip
  those checks (for example Perl/Tcl/Python/Shell/Ruby/bash/zsh). The Git-free
  Make fixture has no cacheable output path so its warm and cold times are
  effectively equal within measurement noise.
- Version 0.1.8.

## [0.1.7] - 2026-12-28

### Fixed

- Docker backend now passes container environment values explicitly
  (`-e KEY=VALUE`). Passing bare `-e KEY` inherited the CLI process's host
  `HOME` (e.g. `/Users/...`), which broke `npm` inside Docker (ENOENT
  `/Users`) and leaked the host home path into build containers.
- Caching behavior verified end-to-end: enabled by default (first build stores
  13,564 bytes / 2 misses; second build gets 2 hits / 5,842 bytes restored);
  `--no-cache` bypasses reuse/population (0 hits/misses). README now documents
  the default-on cache behavior, `--no-cache`/`--cache disabled`, and which
  stages actually declare cacheable paths.
- Version 0.1.7.

## [0.1.6] - 2026-12-28

### Fixed

- HTTPS requests now explicitly configure ureq's NativeTls provider. Previously
  ureq 3.6 defaulted to the Rustls provider but the binary was built with only
  the `native-tls` feature, so `lingopack upgrade check` (and other HTTPS
  commands) failed with `uri scheme is https, provider Rustls requires feature:
  rustls`.
- `lingopack upgrade check` now queries the GitHub Releases REST API
  (`https://api.github.com/repos/LingoQL/lingopack/releases/latest`) instead
  of the HTML releases page, so release metadata parses correctly.
- Version 0.1.6.

## [0.1.5] - 2026-12-28

### Fixed

- Node dependency artifacts now include `node_modules` for runnable apps, so
  `require()` of installed packages works at runtime. Verified with a real
  `npm ci` dependency (`picocolors@1.1.1`); Python dependency artifacts were
  verified with `pip install six==1.17.0`.
- Added real dependency workload fixtures and evidence under
  `tests/deps/` (`node-deps`, `python-deps`): 12/12 builds passed with
  runtime checks; cold/warm medians are documented in README.

### Changed

- README security comparison now evaluates Railpack/Nixpacks (no "Not
  evaluated here" cells) with probe evidence in
  `reports/competitor-security-evaluation.md`: build steps run as root
  (observed `uid=0`), network enabled during builds, no hardened per-step
  flags by default, no signed tenant cache, no built-in SBOM/signed
  provenance, no artifact verify command.
- Version 0.1.5.

## [0.1.4] - 2026-12-28

### Added

- **Zero-flag base images.** `lingopack build` auto-detects the base image
  from the project language and pulls it on demand if missing. `--image` is
  an optional override for pinning/private registries/offline hosts.
- **Zig and Haskell support tested end-to-end.** New fixtures `zig-cli` and
  `haskell-cli`; bare Haskell projects compile offline with GHC directly.
  Zig build output parent directories are created automatically.
- **Full public command reference in README Quick start** and a complete
  `build` flag table. Optional internal ecosystem adapters are not listed.
- **Fair Docker benchmark** comparing builders on a daemon-loaded image
  (`--format docker-daemon`). On the Node fixture LingoPack is fastest in
  both cold (1.35 s) and warm (1.31 s) runs versus Railpack (40.1 s / 3.98 s)
  and Nixpacks (654 s / 1.88 s). Portable archive export overhead is reported
  separately.
- Native benchmark expanded to 20 fixtures × 3 runs cold/warm.

### Fixed

- Zig `build-exe -femit-bin=.lingopack/out/app` failed when the output parent
  directory did not exist; the executor now creates declared output parents.
- Bare Haskell projects no longer require Cabal/network; GHC builds them
  offline.

## [0.1.3] - 2026-12-28

### Changed

- **Standalone public surface.** LingoPack's published CLI and public docs no
  longer expose any ecosystem-specific integration commands or naming.
  Optional integration adapters are feature-gated (`internal-adapters`),
  live under `integrations/`, are absent from the standalone binary, and are
  not documented in the public README or public docs.
- Static sites can be exported as an uploadable directory payload
  (`--format static-directory`, files under `out/artifact/`) for S3, R2, GCS
  or any object store. Static container images also place the raw built files
  at `/app` for `docker cp`-style extraction.
- Public test harnesses contain only standalone checks
  (`tests/docker_readiness.py` 12 checks; adversarial harness 11 checks on
  macOS Seatbelt). Internal adapter readiness checks live under
  `integrations/`.
- Version 0.1.3; installers default to v0.1.3.

## [0.1.2] - 2026-12-28

### Added

- `--docker-tag <ref>` sets the output image reference.
- `--format docker-daemon` builds and loads the image into the Docker daemon
  without writing a 300–400 MB `image.tar`.
- Static sites can export a runnable `nginx:1.27-alpine` image serving on port
  3000 with a read-only root filesystem and `/tmp` tmpfs.
- Container readiness harness covering Node CLI image archive, Node HTTP
  service, Python HTTP service, static nginx site, static file extraction and
  directory payload checks, including run and HTTP probes on port 3000.
- `tests/services/node-http` and `tests/services/python-http` service fixtures.

## [0.1.1] - 2026-12-28

### Added

- Docker container execution backend (`--backend docker`, default Auto when a
  Docker daemon is reachable; native Seatbelt/Bubblewrap fallback when Docker
  is unavailable on macOS/Linux). `--image` / `LINGOPACK_CONTAINER_IMAGE`
  selects the image; per-language official images are chosen by default.
- Runnable Docker image export: `--format docker` writes `image.tar` (load
  with `docker load -i image.tar`) plus `metadata/docker-image.json`.
- Windows x64 support: cross-compiles, native release build, `install.ps1`
  verified installer, PowerShell/Windows CI and release archive.
- ASCII welcome banner in CLI and installers.
- Sanitized benchmark output: host model, CPU brand, exact RAM and kernel are
  redacted; home/scratch paths are stripped from stored logs.
- Docker + native LingoPack, Railpack and Nixpacks benchmark comparisons and
  charts in the README.

### Changed

- Toolchain pinned to Rust `1.101.0` in `rust-toolchain.toml` and
  `rust-version = "1.101"`.
- Upgraded dependencies to latest releases: `toml` 1.2, `sha2` 0.11,
  `base64` 0.23, `walkdir` 3.1, `ureq` 3.6 (native-tls), `ed25519-dalek` 3.0
  (pulls patched `curve25519-dalek` 5.1.1), `getrandom` 0.4 for signing-key
  generation, freshly resolved lockfile.
- `lingopack plan` no longer fails on projects whose stages need network:
  the plan is shown with a network note, and execution still fails closed
  unless `--security-profile networked` is passed.
- Default local cache identity now includes the OS user ID and a hash of the
  canonical project path, preventing collisions between users or projects
  that share a cache directory or application name.
- Multi-binary Rust workspaces now keep their multi-service runtime plan.
- README rewritten in plain language with platform-specific installation,
  upgrade, uninstall, Docker build, and troubleshooting instructions.

### Fixed

- Windows compilation (permissions, symlinks, sandbox cfg, libc usage).
- Linux Bubblewrap clippy/portability issues.
- `toml` 1.2 parsing migration (providers and SBOM lockfile parsing).
- `ureq` 3 migration for toolchain downloads, advisories, upgrade checks.
- Docker CLI environment handling so Docker Desktop contexts work.
- C/C++/Swift output directory creation, Java JDK resolution under Seatbelt.

## [0.1.0] - 2026-12-28

### Added — first public source release

- **Planning engine**: automatic detection for the built-in provider catalog,
  versioned canonical BuildPlan IR, DAG validation, critical-path/layer
  analysis, and explicit host-target checks.
- **Universal custom builds**: `lingopack.toml` with custom build commands,
  artifact directories, start commands, resource limits, and verified custom
  toolchain bundles.
- **Providers**: native providers for Node.js/JavaScript/TypeScript, Bun, Deno,
  Python, Rust, Go, JVM (Java/Kotlin/Scala/Groovy), .NET, C/C++/Objective-C/
  Assembly, Swift, Zig, Dart/Flutter, Crystal, Ruby, PHP, Elixir, Gleam,
  Haskell, Shell, Static sites/Hugo/Jekyll, and a build-system adapter for
  CMake/Meson/Ninja/Make/Bazel/Buck2/Pants/Please/SCons/Nix/Task/Just/Turbo/Nx/
  Lerna/Rush/Lage/custom build scripts, plus extension-signal providers for
  additional languages. See the compatibility matrix for what was actually
  executed in this release.
- **Policy engine**: platform > organization > project restrictions, default
  `hardened` profile, deny-by-default network, tenant cache isolation,
  operator-only bare-metal authorization, and a fingerprinted effective policy.
- **Execution**: macOS Seatbelt sandbox backend; Linux rootless Bubblewrap
  model; Linux rootless Podman OCI model; trusted bare-metal backend with
  resource limits and residual-risk disclosure; fail-closed Firecracker config
  model (not operational); DAG scheduling with safe parallelism, timeouts,
  cancellation, redacted logs, and bounded output capture.
- **Cache**: content-addressed local cache with SHA-256 stage keys,
  Ed25519-signed per-tenant manifests, gzip tar payloads, per-entry locks and
  pins, secret scanning before publish, verify/repair/clean, and LRU/quota GC.
- **Artifacts**: sealed output directory, artifact payloads, deployment
  contract, SPDX 2.3 and CycloneDX 1.5 SBOMs, SLSA-aligned in-toto provenance,
  Ed25519 signatures, checksums, optional tar.gz bundle and OCI image layout,
  independent verification, and payload reproducibility checks.
- **Toolchains**: verified Node.js and Go downloads (HTTPS + published
  SHA-256), verified archive bundles, system resolution, content fingerprints,
  and non-sensitive evidence in build artifacts.
- **CLI**: `build`, `plan`, `inspect`, `detect`, `validate`, `verify`,
  `verify-reproducibility`, `security check/advisories`, `toolchain`,
  `cache`, `providers`, `benchmark`, `doctor`, `info`, `version`,
  `upgrade`, and `completions`. Optional internal integration adapters are
  not part of the standalone CLI.
- **Verification**: unit/integration tests, end-to-end fixture harness,
  adversarial sandbox harness, reproducibility checks, and benchmark harness.
- **Documentation and CI**: README, threat model, architecture decisions,
  compatibility matrix, release/test/security reports, GitHub Actions
  workflows (with third-party actions pinned to commit SHAs), install script,
  issue/PR templates, and community health files.

### Explicitly not implemented in 0.1.0

- Firecracker microVM execution (generator and fail-closed preflight only).
- Network allowlist enforcement (fails closed as Unsupported).
- Sigstore/cosign keyless signing and transparency-log anchoring.
- Remote/shared cache tiers and remote execution.