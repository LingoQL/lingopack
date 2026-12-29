# Test summary — LingoPack v0.0.1

Evidence host: macOS arm64 (Apple Silicon, 8 logical CPUs, 16 GB RAM), Rust
1.101.0, Docker Desktop 29.9.2. Raw JSON evidence is in this directory.

## Rust workspace

`cargo test --workspace --all-targets` — **122 passed, 0 failed** (this includes
the optional internal adapter crate, which is not part of the standalone CLI
or published product surface).

| Crate / area | Passed |
|-------|-------:|
| lingopack-artifacts | 10 |
| lingopack-benchmark | 3 |
| lingopack-cache | 14 |
| lingopack-cli (unit) | 0 (covered by CLI smoke/harnesses) |
| lingopack-core | 15 |
| lingopack-detector | 2 |
| lingopack-executor | 5 |
| lingopack-ir | 8 |
| optional internal adapter (outside standalone CLI) | 4 |
| lingopack-logging | 0 |
| lingopack-planner | 15 |
| lingopack-policy | 8 |
| lingopack-providers | 6 |
| lingopack-sandbox | 11 |
| lingopack-security | 18 |
| lingopack-toolchains | 3 |
| **Total** | **122** |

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
- `python3 tests/docker_smoke.py target/release/lingopack node:22-bookworm`:
  **5/5 passed** — build in Docker container, `--format docker` image export,
  artifact verify, `docker load`, run image and check output. Raw:
  `docker-smoke-evidence.json`.
- `python3 tests/docker_readiness.py target/release/lingopack`: **12/12 passed**
  — Node CLI archive; Node HTTP and Python HTTP daemon-only tagged images run
  and HTTP-probed; static nginx image read-only run and probed; static files
  extracted from `/app`; static directory artifact payload checked. Raw:
  `docker-readiness-evidence.json`.
- `lingopack doctor --security --json`: resolved default backend `docker`;
  Docker live probe passed (workspace write allowed, outside sentinel read
  denied); 0 failures, 4 warnings for optional unavailable backends
  (Bubblewrap/OCI/microVM/bare-metal on macOS).
- Benchmark harness: 120/120 native runs succeeded across 20 fixtures (3
  runs cold/warm each); Docker Node daemon-image benchmark 6/6 succeeded; Railpack/Nixpacks runs described in `benchmark-report.md`.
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

## Cold/warm benchmark verification

- 120/120 native runs across 20 fixtures (3 runs cold/warm); warm median lower
  than cold on 19/20; cacheless `make-c` equal within noise. Docker Node daemon
  image: cold 1711 ms, warm 794 ms. ASCII banners verified on `--version`,
  `version`, and build start.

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
