# LingoPack v0.1.4 release report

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

## Verification

- 92 workspace tests pass; native and Windows strict clippy pass.
- E2E: 20/20 fixtures; adversarial: 11/11 on macOS Seatbelt; Docker smoke:
  5/5; Docker readiness: 12/12 (with explicit `--image` removed from tests to
  exercise automatic base image selection).
- Native benchmark: 120/120 runs (20 fixtures × 3 runs × cold/warm).
- Docker benchmark: 6/6 runs (node-cli, daemon image loaded).
- Optional internal adapter harness: 6/6 locally; not part of public surface.

## Publication and assets

See the GitHub release page for v0.1.4 assets, checksums and final run links.

## Honest gaps not completed in this release

- Firecracker microVM execution remains a fail-closed preflight model. The
  macOS arm64 evidence host has no `/dev/kvm` (Docker Desktop's Linux VM also
  exposes none), so a real Firecracker build/run could not be executed or
  validated here. It is not claimed operational.
- 19 of 81 catalog language records are integration-tested (20 fixtures);
  the remaining catalog languages/frameworks are listed as not yet run E2E in
  the README. Their compilers are not installed on this host.
- The optional instant-deploy-to-LingoQL convenience command is not included
  in this release.
