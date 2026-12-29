# Changelog

All notable changes to LingoPack are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions use [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- `--format docker` now checks its content-addressed archive cache before
  invoking Docker. Repeat builds with unchanged content and the same
  `--optimized`/base-image mode skip Dockerfile generation, base-image
  inspect/pull, `docker build`, `docker save` and re-hashing. Warm Node fixture:
  standard 1.8 s → 0.54 s, optimized 1.0 s → 0.34 s. Optimized and standard
  modes use distinct cache keys and switch cleanly across cold/warm builds;
  cache writes are atomic. Added a unit test asserting the cache key differs
  for `--optimized`, base image and artifact content changes.
- Dependency-install and package-manager stages (pip/npm/cargo/go installs,
  pnpm/yarn through Corepack, custom `install_command`) now select the
  `networked` profile automatically when platform/org/project policy permits,
  so builds no longer require `--security-profile networked`. Network-free
  builds keep the hardened, network-denied default; explicit hardened
  profiles, repository-pinned hardened config, `--offline`, `--network deny`,
  and policies that forbid networked builds still fail closed.
- `--format docker` is now content-addressed: image.tar and its digest are
  cached under `LINGOPACK_CACHE_DIR/docker-archives`, so rebuilding an
  unchanged image skips `docker save` and re-hashing entirely. Measured on the
  Node fixture: 9.34 s cold → 1.08 s on cache hit. Unix builds also hash while
  streaming `docker save` through `tee` instead of re-reading the archive.

### Fixed

- pnpm/yarn builds now run through Corepack in the build container, fixing
  `Cannot find module '/workspace/pnpm'` for projects with a `packageManager`
  field. pnpm/yarn stages require the registries network and set
  `COREPACK_ENABLE_DOWNLOAD_PROMPT=0`.
- Non-JSON builds now print each stage id and command before execution instead
  of a bare `Executing build...`.

### Added

- E2E fixtures for R, Julia, PowerShell, Racket, C#/.NET, F#, VB.NET and
  Jekyll. 55/55 fixtures now pass build + verify + runtime smoke; 55 catalog
  records are integration-tested. macOS Seatbelt allows reading Racket's
  application root (`collects`/`etc`) for installed Racket toolchains, and
  e2e evidence now records a repo-relative binary path instead of a local
  absolute path.
- E2E fixtures for Clojure, Pascal, OCaml, Solidity, Bun, Dart, Fish, Hugo,
  Gleam, Crystal, Scheme, COBOL, Fortran, Verilog, Kotlin, Scala, Groovy and
  Smalltalk. 47/47 fixtures now pass build + verify + runtime smoke; 46 catalog
  records are integration-tested. Table providers create `.lingopack/out`
  before compiling (fixes fpc, ocamlopt and solc); Clojure no longer requires
  `lein`; Hugo uses `HUGO_CACHEDIR`; Scala creates `.lingopack/classes` and
  runs through the Scala 3 `scala run --jar ... --main-class` entrypoint.
- macOS Seatbelt networked builds can resolve system trust via
  `com.apple.trustd.agent` (fixes rustls/TLS toolchains such as Gleam), read
  system timezone data (Crystal), and allocate self-owned POSIX semaphores.
- E2E fixtures for Assembly (arm64, syscall write), Objective-C, Lua, PHP, Nim,
  D (LDC2), Prolog (SWI-Prolog), Deno and Elixir. 29/29 fixtures now pass
  build + verify + runtime smoke; 28 catalog records are integration-tested.
  Assembly builds use the clang integrated assembler and no C dialect flag.
  Pascal, OCaml and Solidity fixtures were attempted but are not passing on
  this host yet and are intentionally not part of the passing suite.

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
