# Test summary — LingoPack v0.0.1

Evidence host: macOS arm64 (Apple Silicon, 8 logical CPUs, 16 GB RAM), Rust
1.101.0, Docker Desktop 29.9.2. Raw JSON evidence is in this directory.

## Rust workspace

`cargo test --workspace --all-targets` — **127 passed, 0 failed** (this includes
the optional internal adapter crate, which is not part of the standalone CLI
or published product surface).

| Crate / area | Passed |
|-------|-------:|
| lingopack-artifacts | 10 |
| lingopack-benchmark | 3 |
| lingopack-cache | 15 |
| lingopack-cli (unit) | 0 (covered by CLI smoke/harnesses) |
| lingopack-core | 15 |
| lingopack-detector | 2 |
| lingopack-executor | 7 |
| lingopack-ir | 8 |
| optional internal adapter (outside standalone CLI) | 4 |
| lingopack-logging | 0 |
| lingopack-planner | 15 |
| lingopack-policy | 8 |
| lingopack-providers | 6 |
| lingopack-sandbox | 13 |
| lingopack-security | 18 |
| lingopack-toolchains | 3 |
| **Total** | **127** |

- `cargo fmt --all -- --check`: pass
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: pass
- Default-feature standalone build has no internal integration subcommand and
  no adapter naming in `--help` or `version` output.
- `cargo build --workspace --release`: pass
- Cross-compile check for Windows target `x86_64-pc-windows-msvc`: pass

## Public harnesses (macOS)

- `python3 tests/run_e2e.py target/release/lingopack`: **97/97 passed**
  build in Seatbelt + `lingopack verify` + runtime smoke (see
  `language-compatibility.md` for the full fixture table). Raw:
  `e2e-evidence.json`.
- `python3 tests/security/adversarial.py target/release/lingopack`: **11/11
  passed** with pinned Seatbelt backend. Raw: `security-test-evidence.json`.
- `python3 tests/docker_smoke.py target/release/lingopack node:24-bookworm`:
  **5/5 passed** — build in Docker container, `--format docker` image export,
  artifact verify, `docker load`, run image and check output. Raw:
  `docker-smoke-evidence.json`.
- `python3 tests/docker_readiness.py target/release/lingopack`: **12/12 passed**
  — Node CLI archive; Node HTTP and Python HTTP daemon-only tagged images run
  and HTTP-probed; static nginx image read-only run and probed; static files
  extracted from `/app`; static directory artifact payload checked. Raw:
  `docker-readiness-evidence.json`.
  Re-run 2026-12-30 on the updated defaults: **12/12 passed** with
  `node:24-bookworm`, `python:3.15-bookworm`, and `nginx:stable-alpine`
  (fresh `reports/docker-readiness-evidence.json`).
- `lingopack doctor --security --json`: resolved default backend `docker`;
  Docker live probe passed (workspace write allowed, outside sentinel read
  denied); 0 failures, 4 warnings for optional unavailable backends
  (Bubblewrap/OCI/microVM/bare-metal on macOS).
- Benchmark harness refreshed 2026-12-30: 120/120 native runs across 20
  fixtures (3 cold + 3 warm each); Docker image-only matrix **112/112 samples
  succeeded** across 10 fixtures × standard/optimized × cold/warm (40
  summaries, including Next.js 16.4.6); Railpack/Nixpacks comparison runs are
  described in `benchmark-report.md`.
- `lingopack plan ./` on the LingoPack workspace exits 0 and prints the
  network note for the `install` stage.

## Optional internal adapter harness (outside standalone surface)

- Local run: **6/6 passed** — internal CLI feature build, Node HTTP adapter
  image with default tag, run/probe; static nginx image, raw files extracted
  from `/app`; static image run/probe; delegated path traversal rejected.
  Evidence lives with the internal integration folder, not in public reports.

## Toolchain downloads

- Node 22.24.0 installed via published SHA-256 (archive
  `3c50870c...`).
- Go 1.27.5 installed via published SHA-256 (archive `fc3e42ad...`).
- Go 1.22 request failed cleanly (not present in current go.dev index).

## Optimized image verification

- `python3 tests/docker_optimized.py target/release/lingopack`: **2/2 passed**.
  node-http standard 1,615,194,727 B → optimized 346,030,612 B (-78.6%),
  python-http 1,465,711,054 B → 210,828,638 B (-85.6%); both run and return
  HTTP 200 on port 3000. Raw: `docker-optimization-evidence.json`.
  Re-run 2026-12-30 with `node:24-bookworm-slim` / `python:3.15-slim-bookworm`:
  **2/2 passed**; node-http 1,621,365,113 B → 349,615,258 B (-78.4%),
  python-http 1,490,590,497 B → 212,794,898 B (-85.7%); both returned
  `hello from node http` / `hello from python http`.

## Cold/warm benchmark verification

- 2026-12-30 refresh: 120/120 native runs across 20 fixtures (3 runs
  cold/warm); warm median lower than cold on all 20 (e.g. node-cli 524 →
  309 ms, python-cli 474 → 223 ms). Docker image-only matrix: 112/112 samples
  across 10 fixtures; standard/optimized Node cold ~1.6–2.1 s, warm ~0.33–
  0.58 s; Next.js 16.4.6 cold 70.4 s → warm 0.98 s; all non-static warm runs
  used the fast path. ASCII banners verified on `--version`, `version`, and
  build start.

## Docker benchmark matrix (2026-12-30)

- Harness: `benchmarks/run_docker.py`; raw report:
  `benchmarks/results/lingopack-docker-matrix.json`; charts:
  `assets/benchmarks/docker-cold-ms.png`, `docker-warm-ms.png`,
  `docker-image-size-mb.png`; CSV regenerated.
- Fixtures: c-cli, go-cli, java-cli, next-mini, node-cli, php-cli,
  python-cli, ruby-cli, rust-cli, static-site; default images from
  `tools/upgrade-config.json` (latest stable tags).
- Image size examples: C 1,892 → 134 MB, Go 1,183 → 136 MB, Rust 1,965 →
  134 MB, Node 1,546 → 333 MB, Python 1,422 → 203 MB, Ruby 1,437 → 300 MB,
  Next.js 2,051 → 838 MB; PHP/static unchanged.
- Warm fast path medians: 321–579 ms for CLI fixtures and 982 ms for the
  realistic 2 GB Next.js image; static-site warm 872 ms (artifact tree kept).

## Container image-only and runtime verification

- `--format docker` / `--format docker-daemon` on non-static projects are
  image-only by default (no `lingopack-output` tree). Explicit `--output`
  keeps the artifact tree/metadata and, for `docker`, `image.tar`.
- Standard and `--optimized` pnpm images both run offline as UID 65532 with
  `docker run --network none`: `pnpm-mini runtime ok true`. Corepack cache is
  carried from the cached install stage, `HOME`/`COREPACK_HOME` are writable,
  app files are owned by 65532, and pnpm's verify-before-run install check is
  disabled.
- Re-running a warm image-only build reuses the Docker daemon image cache when
  every stage was a cache hit and the recorded image/base remain present; a
  changed/removed tag forces a rebuild.
- Next.js 16.4.6 (Turbopack) rainbow-ui memory probes: 4 GiB with 25% heap
  (1024 MiB) succeeds; 2 GiB fails even with Next worker caps
  (`CIRCLE_NODE_TOTAL=2`), Rayon/Turbopack parallelism 1, heap 384/512 MiB,
  and experimental split compile/generate (standalone `tsc --noEmit` with
  1024 MiB passes in 2 GiB, but the fresh compile phase is OOM-killed). 1 GiB
  is insufficient for this app; 4 GiB is the smallest verified budget.

## Warm image cache and incremental stage verification

- Node CLI image-only: cold run 2.54 s (build miss, image cache entry written),
  warm run 0.373 s with same image ID `sha256:309f9a8b7e6124e...` (build hit).
- pnpm fixture: editing only `index.js` gave install cache hit (254 ms) and
  build miss; total 3.36 s vs 10.91 s cold.
- Stable context benchmark (Docker CLI, 781 MB artifact context): random path
  transfer 24.6 s / build 74.9 s; same stable path after delete+recreate
  transfer 1.9 s / build 54.5 s. `COPY --link` variant measured 51.5 s.
- Docker image `lingopack/lp-stage-mini:latest` now exposes `3000/tcp` in
  `Config.ExposedPorts`.

## Environment keys, incremental Next.js cache, shared L2, and image refresh (2026-12-30)

- `--env MY_API_TOKEN=one` on the Node CLI fixture: build stage miss; the same
  value repeated: hit; changing it to `two`: miss. A variable name containing
  `TOKEN` is now a normal cache input. Explicit
  `LINGOPACK_SECRET_MY_API_TOKEN=secretA` then `secretB`: first miss, second
  hit, confirming the explicit secret channel is excluded from the key.
- Next.js 16.4.6 fixture (`benchmarks/fixtures/next-mini`, pnpm 11.22.0,
  Docker backend, Node 24): cold build 83.4 s total (install 60.4 s, build
  19.6 s; compile 4.1 s). After editing `app/page.tsx` with the same L1 cache:
  install hit, build stage miss with `.next/cache` restored from L1; build
  13.7 s (compile 1.6 s), and the compiled output was regenerated.
- Fresh local L1 with the populated shared L2 (`LINGOPACK_SHARED_CACHE_DIR`):
  install cache hit (L2), build stage miss with `.next/cache` restored from L2;
  build succeeded and promoted L2 entries into L1. Tamper/namespace/signature
  validation uses the existing cache tests.
- Benchmark harness (`benchmarks/run_incremental.py`, single sample per
  scenario, release binary, Docker backend, refreshed 2026-12-30): cold
  53,189 ms; warm 5,875 ms (install hit, build hit); source-edit L1 12,351 ms
  (install hit, build miss, incremental layer L1); source-edit fresh-L1
  shared-L2 16,789 ms (install L2
  hit, build miss, incremental layer L2). Raw: `benchmarks/results/next-mini-incremental.json` and
  `benchmarks/results/logs/next-mini/`.
- Base image policy: default Node build selected `node:24-bookworm`; Docker
  preflight runs before stage-key computation. `--image-pull never` fails
  closed with an actionable message for a missing image; `lingopack prewarm
  --image node:24-bookworm` pulls and reports ready. Current default tags were
  checked against the registries; Node 26 was rejected as the default because
  the official image has no Corepack (`NO_COREPACK`) while Node 24 does.
- `cargo test --workspace --all-targets`: 127 passed; `cargo fmt --all --
  --check` and `cargo clippy --workspace --all-targets --all-features -- -D
  warnings`: pass.

## Image-only fast path, upgrade tooling, and latest defaults (2026-12-30)

- Image-only warm build on Node CLI (`--format docker-daemon --optimized`,
  same cache): cold 4,828 ms (build miss) → warm 509 ms with 1 cache hit and
  zero cache bytes extracted. Log shows the all-stage manifest + live image/base
  ID preflight; image ID unchanged. Unit coverage for preflight validation in
  `lingopack-cache` rejects tampered manifests/missing archives.
- `python3 scripts/upgrade.py selftest` passed; `check`/`apply` queried Rust
  stable, Docker Hub, MCR, nodejs.org, and go.dev. Image defaults refreshed to
  Python 3.15, Java 27, .NET 11, Swift 6.4, PHP 8.6, Ubuntu 27.04; Node held at
  24 with visible blocked candidates 25/26 due Corepack removal.
- Docker readiness **12/12** with `node:24-bookworm` + `python:3.15-bookworm` +
  `nginx:stable-alpine`; optimized checks **2/2** with `python:3.15-slim-bookworm`;
  language-matrix fixture groups run in the automated upgrade workflow before
  any release is published.

## Docker language matrix (2026-12-30, after Docker env fixes)

- `python3 tests/docker_language_matrix.py --binary target/debug/lingopack`:
  **21/21 passed** — Node, Bun, Deno, Python, Rust (`rust-cli` + dependency
  fixture `rust-deps`), Go, Java, .NET, F#, VB.NET, Swift, Ruby, PHP, Elixir,
  Haskell, C, C++, Groovy, Perl, static/nginx. Every build succeeded;
  every CLI image ran offline (`docker run --rm --network none`) and printed
  its expected output. Evidence: `reports/docker-language-matrix-evidence.json`.
- Root cause fixed: Docker backend dropped `CARGO_HOME`/`RUSTUP_HOME` from
  plan/stage env and replaced `PATH` with a fixed Debian path, so Rust builds
  either missed `cargo` or tried to write `/usr/local/cargo` (read-only).
  Container env now preserves plan caches and image PATH; regression unit test
  in `lingopack-sandbox`; Rust dependency fixture verifies cargo fetch/cache.
- Also fixed Bun artifacts to include `node_modules`, added official Groovy
  (`groovy:6.0`) and Perl (`perl:5-bookworm`) images, and added the matrix to
  CI (core guard) and the automated upgrade workflow (all language groups).

## Cache verification (Docker backend, Node dependency workload)

- Default build 1: 2 misses, 13,564 bytes stored. Default build 2: 2 hits,
  5,842 bytes restored. `--no-cache`: 0 hits, 0 misses, 0 bytes. Docker env
  leak fixed (`-e KEY=VALUE`).

## HTTPS / upgrade check

- `lingopack upgrade check` and `--json` now succeed against the live GitHub
  Releases API with NativeTls configured explicitly; previously both the TLS
  provider and the API URL were wrong. `lingopack security advisories` also
  succeeds over HTTPS.

## Hosted CI

- **CI run [`52392033209`](https://github.com/LingoQL/lingopack/actions/runs/52392033209)**
  on v0.0.1 commit `1f0dfaa` passed Ubuntu and Windows.
- **Release workflow run
  [`52392618720`](https://github.com/LingoQL/lingopack/actions/runs/52392618720)**
  passed and published v0.0.1 Linux/Windows assets; macOS asset published with
  verified checksum.
- HTTPS bugfix verified live: `lingopack upgrade check` exit 0 and release JSON
  parsed; `lingopack security advisories --repository LingoQL/lingopack` exit 0;
  fresh-HOME `toolchain install node@22` downloaded and verified over HTTPS.
