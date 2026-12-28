# LingoPack v0.1.9 release report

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

## v0.1.9 changes

- Added `--optimized` (alias `--optimzed`) Docker image optimization: slim
  runtime base per provider, production env defaults, non-root-owned app files,
  metadata records `optimized` and `image_size_bytes`. Node 1.62 GB → 346 MB
  (-78.6%); Python 1.47 GB → 211 MB (-85.6%); both optimized containers ran
  and answered HTTP. Harness `tests/docker_optimized.py` 2/2 passed.

## v0.1.8 changes

- ASCII build-start banner (logo, version, app, detected type/framework,
  providers) and ASCII logo for `lingopack --version`/`version` command.
- Benchmark methodology fixed: fresh cache/state/output per cold run; separate
  warmed cache + untimed warm-up + fresh state/output for timed warm runs.
- No-output validation/no-op stages cache successful results (zero-path cache
  support): Perl, Tcl, Python compileall, Shell, Ruby, Elixir, Node plain JS.
- Final native benchmark: 120/120 runs; warm lower than cold on 19/20 fixtures,
  `make-c` (no cacheable stage) equal within noise; Docker node cold 1711 ms /
  warm 794 ms.

## v0.1.7 fix

- Docker backend now passes container env as explicit `-e KEY=VALUE`; bare `-e KEY`
  inherited host `HOME`, breaking npm in Docker and leaking host home path.
- Verified default-on caching on Docker: build 1 stores 13,564 bytes / 2 misses;
  build 2 gets 2 hits / 5,842 bytes restored; `--no-cache` gives 0 hits/misses.
- Release assets v0.1.7: mac `e3e29824...`, Windows `95d21af4...`, Linux
  `c144a608...`; CI run `52394516191` passed Ubuntu/Windows; release workflow
  `52395328984` passed.

## v0.1.6 fix

- Fixed HTTPS TLS provider configuration (NativeTls on every ureq agent) and
  the GitHub Releases API URL used by `lingopack upgrade check`. Live
  `upgrade check` now returns release metadata and exit code 0.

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

- **Tag:** `v0.1.6` → commit `1f0dfaac48c97a734f90480fb7a2bf56c1711849`
- **Release:** https://github.com/LingoQL/lingopack/releases/tag/v0.1.6
- Assets: mac `af2b924a...`, Windows `c5cd59b7...`, Linux `c4172071...`;
  `SHA256SUMS.txt` lists all three.
- **CI:** run [`52392033209`](https://github.com/LingoQL/lingopack/actions/runs/52392033209)
  passed Ubuntu and Windows.
- **Release workflow:** run
  [`52392618720`](https://github.com/LingoQL/lingopack/actions/runs/52392618720)
  success on v0.1.6.
- **HTTPS verification:** release binary `lingopack upgrade check` returned
  exit code 0 and parsed the live GitHub release metadata; fresh-HOME
  `toolchain install node@22` downloaded and verified over HTTPS; security
  advisories query succeeded.
- Final docs commit reruns CI with the live Windows installer pointed at v0.1.6.