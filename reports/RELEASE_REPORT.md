# LingoPack v0.1.5 release report

## Focus: zero-flag images, verified Zig/Haskell support, and fair benchmarks

- **Image auto-detection and on-demand pull.** End users run
  `lingopack build .` without `--image`. LingoPack selects the official
  per-language base image and pulls it automatically if absent.
- **Fair Docker comparison.** Railpack, Nixpacks and LingoPack are compared on
  the same work product: a runnable Docker image loaded into the daemon.
  LingoPack uses `--format docker-daemon`; the optional portable archive export
  overhead is reported separately.
- **LingoPack fastest cold and warm on the measured Node fixture.**

| Builder | Cold median | Warm median |
|---------|------------:|------------:|
| LingoPack 0.1.4 native macOS sandbox | 501 ms | 486 ms |
| LingoPack 0.1.4 Docker (daemon image) | 1,470 ms | 1,315 ms |
| Railpack 0.46.2 | 40,082 ms | 3,976 ms |
| Nixpacks 1.41.0 | 654,000 ms | 1,875 ms |

- **Zig and Haskell tested end-to-end.** GHC 9.14.1 and Zig 0.17.1 installed on
  the evidence host. 20 fixtures pass build + verify + runtime smoke.
  Executor now creates declared output parent directories (fixes Zig
  `-femit-bin`); bare Haskell projects compile offline with GHC.
- **Public command reference.** README Quick start lists every public command
  and common build flags; internal adapter commands remain absent.
- **Static S3 export** unchanged from 0.1.3 and still verified: uploadable
  `out/artifact/` and `/app` files inside static images.

## v0.1.5 additions

- Node dependency artifacts now include `node_modules` for runnable apps;
  real Node (`npm ci picocolors`) and Python (`pip install six`) dependency
  workloads build, verify and run (12/12, runtime checked). Cold/warm medians
  documented in README.
- README security table now has evaluated Railpack/Nixpacks cells backed by
  [competitor-security-evaluation.md](competitor-security-evaluation.md).

## Verification

- 92 workspace tests pass; native and Windows strict clippy pass.
- E2E: 20/20 fixtures; adversarial: 11/11 on macOS Seatbelt; Docker smoke:
  5/5; Docker readiness: 12/12 (with explicit `--image` removed from tests to
  exercise automatic base image selection).
- Native benchmark: 120/120 runs (20 fixtures × 3 runs × cold/warm).
- Docker benchmark: 6/6 runs (node-cli, daemon image loaded).
- Optional internal adapter harness: 6/6 locally; not part of public surface.

## Publication and assets

- **Repository:** https://github.com/LingoQL/lingopack (Apache-2.0)
- **Tag:** `v0.1.4` → commit `85dc95c41ad9d6fd18295713bdab5b17d713e243`
- **Release:** https://github.com/LingoQL/lingopack/releases/tag/v0.1.4

| Asset | Built by | Size | SHA-256 |
|-------|----------|-----:|---------|
| `lingopack-v0.1.4-aarch64-apple-darwin.tar.gz` | Local macOS arm64 release build | 3,166,958 | `a8161f9ca63856db20db77efb1f99ddccd9d5824fc7d136a5c0719957774b72a` |
| `lingopack-v0.1.4-x86_64-pc-windows-msvc.zip` | GitHub Actions Windows release workflow | 3,565,945 | `0b0f9384bcdaff1a04d13efdf13d8368feb1d1d79c872affa8af403cff987197` |
| `lingopack-v0.1.4-x86_64-unknown-linux-gnu.tar.gz` | GitHub Actions Ubuntu release workflow | 3,551,971 | `74e9df35f969e7042a8d27fbf2ec041c0f5087f87031b62270c7f7313e0fac98` |

- **CI (commit 85dc95c):** run
  [`52385610748`](https://github.com/LingoQL/lingopack/actions/runs/52385610748)
  passed Ubuntu and Windows: formatting, strict clippy, tests, release build,
  Bubblewrap adversarial harness (11/11), Docker smoke (5/5), public Docker
  readiness (12/12) and Windows CLI/installer validation.
- **Release workflow:** run
  [`52386544171`](https://github.com/LingoQL/lingopack/actions/runs/52386544171)
  completed success on tag `v0.1.4`; Linux, Windows and macOS assets published
  with merged checksums.
- **Security workflow:** run
  [`52386610224`](https://github.com/LingoQL/lingopack/actions/runs/52386610224)
  passed: `cargo audit`, release build and Bubblewrap adversarial harness.
- **Installer:** default `sh install.sh` downloaded the mac asset, verified
  SHA-256 `a8161f9c...`, installed 0.1.4 (Rust 1.101.0, commit `85dc95c`),
  and public `--help` contains no internal integration naming.
- **Final docs commit:** reruns CI with the live Windows installer pointed at
  published v0.1.4.

## Honest gaps not completed in this release

- **Firecracker microVM execution** remains a fail-closed preflight/config
  model, not an operational runtime. This macOS arm64 host has no `/dev/kvm`
  and Docker Desktop exposes none, so Firecracker cannot be run or validated
  here. We did not claim a fake success.
- **Optional instant-deploy convenience command** is not implemented in this release.
- **Language coverage:** 19 of 81 catalog language records are
  integration-tested (20 fixtures including Zig and Haskell). The other 62
  records remain untested because their compilers/fixtures are not installed.
- Cross-tool benchmark head-to-head is only `node-cli`; LingoPack wins cold
  and warm there, but universal superiority for every project/language is not
  claimed without measurements.