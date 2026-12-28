# Test summary — LingoPack v0.1.6

Evidence host: macOS arm64 (Apple Silicon, 8 logical CPUs, 16 GB RAM), Rust
1.101.0, Docker Desktop 29.9.2. Raw JSON evidence is in this directory.

## Rust workspace

`cargo test --workspace --all-targets` — **92 passed, 0 failed** (this includes
the optional internal adapter crate, which is not part of the standalone CLI
or published product surface).

| Crate / area | Passed |
|-------|-------:|
| lingopack-artifacts | 7 |
| lingopack-benchmark | 3 |
| lingopack-cache | 7 |
| lingopack-cli (unit) | 0 (covered by CLI smoke/harnesses) |
| lingopack-core | 12 |
| lingopack-detector | 2 |
| lingopack-executor | 5 |
| lingopack-ir | 6 |
| optional internal adapter (outside standalone CLI) | 4 |
| lingopack-logging | 0 |
| lingopack-planner | 6 |
| lingopack-policy | 8 |
| lingopack-providers | 5 |
| lingopack-sandbox | 9 |
| lingopack-security | 15 |
| lingopack-toolchains | 3 |
| **Total** | **92** |

- `cargo fmt --all -- --check`: pass
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: pass
- Default-feature standalone build has no internal integration subcommand and
  no adapter naming in `--help` or `version` output.
- `cargo build --workspace --release`: pass
- Cross-compile check for Windows target `x86_64-pc-windows-msvc`: pass

## Public harnesses (macOS)

- `python3 tests/run_e2e.py target/release/lingopack`: **20/20 passed**
  build in Seatbelt + `lingopack verify` + runtime smoke. Rows: c, cpp,
  custom-build, go, java, make-c, multi-service, node, perl, python, ruby,
  rust, shell, static, swift, bash, zsh, tcl, zig, haskell. Raw:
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

## HTTPS / upgrade check

- `lingopack upgrade check` and `--json` now succeed against the live GitHub
  Releases API with NativeTls configured explicitly; previously both the TLS
  provider and the API URL were wrong. `lingopack security advisories` also
  succeeds over HTTPS.

## Hosted CI

- **CI run [`52389530693`](https://github.com/LingoQL/lingopack/actions/runs/52389530693)**
  on v0.1.5 commit `22fc5a4` passed both jobs (Ubuntu: format, clippy, 92
  tests, release build, Bubblewrap adversarial 11/11, Docker smoke 5/5, public
  Docker readiness 12/12; Windows: clippy, 92 tests, release build, installer
  validation and CLI smoke).
- **Release workflow run
  [`52390262804`](https://github.com/LingoQL/lingopack/actions/runs/52390262804)**
  passed and published v0.1.5 Linux/Windows assets; macOS asset published
  locally with verified checksum.
- Security workflow last passed on v0.1.4 commit
  [`52386610224`](https://github.com/LingoQL/lingopack/actions/runs/52386610224)
  (`cargo audit`, release build, Bubblewrap adversarial); v0.1.5 adds no new
  dependency and passed the same workspace tests/CI.