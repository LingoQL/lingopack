# Changelog

All notable changes to LingoPack are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions use [Semantic Versioning](https://semver.org/).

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
  `upgrade`, `completions`, and `lingoql` adapter commands.
- **LingoQL integration**: compatible RainbowBuildRequest/RainbowBuildResult
  wire structs, message-envelope decoding, safe file materialization, trusted
  cache identity claims, and authenticated/isolated legacy contexts.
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
- BuildKit compatibility backend / OCI image execution on macOS.
- Authenticated worker/service orchestration server (adapter library only).
- VM/container backends were not executed on this macOS host; only Seatbelt
  execution is locally verified in the 0.1.0 evidence. This is a source
  release with a locally built macOS arm64 binary; other platform binaries are
  produced only by real CI runs if configured and available.

### Known limitations

- Cross-compilation is not supported by the default provider plans; planning a
  target other than the host returns an explicit Unsupported error.
- TypeScript with third-party dependencies requires network access to install
  packages; hardened builds deny network by default and will fail closed.
- Package-manager installs are only verified for fixtures actually listed in
  `tests/verified.json`. Detection of a language is not a compatibility claim.
- Docker Desktop is not used as a LingoPack execution backend; OCI builds are
  rootless Linux Podman only.
