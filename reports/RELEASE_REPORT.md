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

- **Repository:** https://github.com/LingoQL/lingopack (public, Apache-2.0)
- **Tag:** `v0.1.1` → commit `309ca69dea262682f92c621d8b56a31960a334d7`
  (annotated tag `31bf5da`).
- **Release:** https://github.com/LingoQL/lingopack/releases/tag/v0.1.1
  (published, not draft/prerelease)

| Asset | Built by | Size | SHA-256 |
|-------|----------|-----:|---------|
| `lingopack-v0.1.1-aarch64-apple-darwin.tar.gz` | Local macOS arm64 release build (commit 309ca69) | 3,302,899 | `a8854fcaffa38d3b99d83278e620c1c83734f9a38b15ab1cb3d8aa1804b1f5c7` |
| `lingopack-v0.1.1-x86_64-pc-windows-msvc.zip` | GitHub Actions `windows-latest` release workflow | 3,741,506 | `56e57eacee32fde9911083313cccdca6658eac9f9dff910e54519fbd6b49b4bc` |
| `lingopack-v0.1.1-x86_64-unknown-linux-gnu.tar.gz` | GitHub Actions `ubuntu-latest` release workflow | 3,713,226 | `22162fe0ebc906a32d7b70172da5947904ab1e3b0443d00aa64eb885609ce89f` |

- **CI (commit 309ca69):** run
  [`52360532989`](https://github.com/LingoQL/lingopack/actions/runs/52360532989)
  passed both Ubuntu and Windows jobs. Windows ran strict clippy, 92 tests,
  release build, `install.ps1` syntax validation, CLI smoke, and the real
  Windows installer end-to-end (downloads published v0.1.1, verifies SHA-256,
  installs and runs `lingopack.exe`). Ubuntu ran formatting, strict clippy, 92
  tests, release build, Bubblewrap adversarial harness and Docker smoke test.
- **Security workflow (commit 309ca69):** run
  [`52360566615`](https://github.com/LingoQL/lingopack/actions/runs/52360566615)
  passed. `cargo audit` initially found one vulnerability:
  `curve25519-dalek` 4.1.4 (RUSTSEC-2026-0620, fixed in >=5.1.0) through
  `ed25519-dalek` 2.x. We upgraded to `ed25519-dalek` 3.0 with
  `curve25519-dalek` 5.1.1 and `getrandom` 0.4 for key generation. The rerun
  passed dependency audit, release build, and the Bubblewrap adversarial
  harness.
- **Release workflow:** run
  [`52361470407`](https://github.com/LingoQL/lingopack/actions/runs/52361470407)
  completed success on the refreshed tag: Linux and Windows builds passed and
  the publish job uploaded the refreshed archives and merged checksum file.
  An earlier publish lost the Linux checksum because both artifacts used the
  same filename; the workflow now uses per-runner checksum files, and the
  live `SHA256SUMS.txt` was verified to contain all three matching digests.
- **Risk:** the published mac/Linux/Windows archives include the
  `curve25519-dalek` 5.1.1 security fix. The macOS installer was re-tested
  after refresh: it verified SHA-256 `a8854fca...` and installed a binary
  reporting version `0.1.1`, build `v0.1.1`, Rust 1.101.0, git commit
  `309ca69...`.
- **Not completed:** full 81-language E2E coverage (18 fixtures / 17 records
  passed), package-manager network installs, OCI/rootless Podman execution,
  and Firecracker execution remain documented limitations.
