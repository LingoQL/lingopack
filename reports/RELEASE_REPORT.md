# LingoPack v0.1.1 release report

## Status

Local implementation, tests, benchmarks and documentation are complete.
GitHub publication, Windows CI and release assets are recorded in the final
section after they actually run.

## What changed in 0.1.1

- Rust pinned to **1.101.0**; direct dependencies upgraded (toml 1.2, sha2
  0.11, base64 0.23, walkdir 3.1, ureq 3.6 with native-tls); lockfile refreshed.
- **Docker backend** (`--backend docker`, default Auto when a Docker daemon is
  reachable). Build steps run in a restricted container; Docker image output via
  `--format docker` produces `image.tar` loadable with `docker load`.
- **Windows x64 support**: cross-compiles and passes strict clippy for
  `x86_64-pc-windows-msvc`; `install.ps1` verifies SHA-256 and installs to
  `%LOCALAPPDATA%\Programs\LingoPack`; CI and release pipelines include
  `windows-latest`.
- **`lingopack plan ./` fixed**: plans with network-requiring stages now
  succeed with an explicit network note; execution still fails closed unless
  `--security-profile networked` is used. Multi-binary Rust workspaces keep
  their multi-service runtime plan.
- **Cache isolation hardened**: local tenant includes OS user identity; project
  identity hashes canonical source path + app name.
- **Benchmark privacy**: machine model/CPU/RAM/kernel redacted, local paths
  removed from stored logs/reports.
- **Benchmarks**: Railpack 0.46.2 and Nixpacks 1.41.0 verified and measured on
  the Node fixture alongside LingoPack native and Docker; charts in README.
- **README rewritten** in plain language with macOS/Linux/Windows installation,
  upgrade, uninstall, Docker usage, limitations and LingoQL command explanation.
- ASCII art banner in CLI/installers; version bumped to 0.1.1.

## Local verification (macOS arm64)

- `cargo test --workspace --all-targets`: **92 passed, 0 failed**
- `cargo fmt --all -- --check`: pass
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: pass
  natively and for `x86_64-pc-windows-msvc`
- `cargo check --workspace --all-targets --target x86_64-pc-windows-msvc`: pass
- E2E fixtures: **18/18** passed build in Seatbelt + verify + runtime smoke
  (`reports/e2e-evidence.json`)
- Adversarial security checks on Seatbelt: **12/12** passed
  (`reports/security-test-evidence.json`)
- Docker smoke: **5/5** passed — container build, image export, artifact
  verify, `docker load`, run image and verify output
  (`reports/docker-smoke-evidence.json`)
- `lingopack doctor --security`: default backend resolved to Docker; live
  sandbox probe passed; 0 failures
- Native benchmark: 90/90 runs succeeded (15 fixtures × 3 runs × cold/warm)
- Docker Node benchmark: 6/6 runs succeeded
- `lingopack plan ./` on this repository exits 0 and shows the network note

## Benchmarks (Node fixture)

| Builder | Cold median | Warm median |
|---------|------------:|------------:|
| LingoPack native | 556 ms (3 runs) | 505 ms (3 runs) |
| LingoPack Docker + image export | 9,211 ms (3 runs) | 8,047 ms (3 runs) |
| Railpack 0.46.2 | 40,082 ms (1 run) | 3,976 ms (3 runs) |
| Nixpacks 1.41.0 | 654,000 ms (1 first-run) | 1,875 ms (3 runs) |

Warm steady state: Nixpacks and Railpack are faster than LingoPack Docker on
this zero-dependency Node fixture; LingoPack native is fastest. Cold Nixpacks
includes first-run downloads. Only Node was compared across tools. See
`reports/benchmark-report.md` and `benchmarks/results/`.

## Honest limitations

- **Not all 81 languages were run end-to-end.** 18 fixtures / 17 catalog records
  passed; 64 catalog records remain `not run` because their compilers are not
  installed on the evidence host. Claiming otherwise would be false.
- Firecracker microVM execution remains opt-in and not operational.
- Network allowlists (fail closed), Sigstore keyless signing, remote cache,
  BuildKit compatibility backend and orchestration server are not implemented.
- Rootless Podman OCI backend execution was not exercised.
- Docker Engine on Linux shares the host kernel; Docker Desktop uses a VM.
- Windows behaviour is verified by GitHub-hosted Windows CI, not on a local
  Windows machine; local checks were compile + clippy only.
- Package-manager installs requiring network were not E2E-tested.

## Publication and release assets

See the final main-branch commit / GitHub release for exact asset names,
SHA-256 values and CI run results.
