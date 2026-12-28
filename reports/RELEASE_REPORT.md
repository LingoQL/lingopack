# LingoPack v0.1.0 release report

Status: local implementation, tests, evidence, documentation, installer and CI
definitions complete. Publication state is appended at the end of the session
after Git/GitHub actions are attempted; only observed results are claimed.

## What is delivered

- Rust workspace (16 crates) implementing core, IR, policy, security providers,
  detector, planner, toolchains, cache, artifacts, sandbox, logging, executor,
  LingoQL adapter, benchmark, and CLI.
- Real tested macOS Seatbelt builds for 15 fixtures and 12 adversarial checks.
- Verified live Node.js and Go toolchain acquisition.
- Benchmarks with raw JSON/CSV/chart and competitor attempts with verified
  third-party binaries.
- Full open-source documentation, Apache-2.0 license, NOTICE, community files,
  ADRs, policy example, installer, CI/security/release workflows pinned to full
  action SHAs, issue/PR templates.

## Verified locally

- 90 Rust tests passed; fmt and strict clippy clean; release build succeeds.
- 15/15 E2E fixtures pass build+verify+runtime smoke (macOS arm64).
- 12/12 adversarial security checks pass on real CLI.
- Reproducibility check identical on `custom-build` with fresh cache.
- LingoQL delegated static build success; request inspection/features verified.
- Benchmarks: 90/90 local runs succeeded.

## Not verified / not implemented

- Linux Bubblewrap/OCI execution, bare-metal execution, Firecracker execution
  (not operational), Windows support, package-manager network fixtures, remote
  cache, Sigstore keyless signing, network allowlist enforcement, BuildKit
  backend, orchestration server, formal audit.
- GitHub workflows not executed locally.

## Publication and release artifacts

- **Repository (public):** https://github.com/LingoQL/lingopack (verified
  `visibility: PUBLIC`, default branch `main`).
- **Tag:** `v0.1.0` → `8ae5780` (final commit includes docs, CI, and test
  harness changes; the compiled Rust code is from `d418fbb`).
- **GitHub release:** https://github.com/LingoQL/lingopack/releases/tag/v0.1.0
  (published, non-draft, non-prerelease).
- **Local release binary:** `target/release/lingopack` built with
  `LINGOPACK_BUILD_VERSION=v0.1.0`, rustc 1.98.1, embedded verified evidence
  (14 catalog records `passed`) and git metadata from code commit
  `d418fbb0fe9ecda9b19ef499b2cc58cbd52e10a1` (subsequent commits only change
  tests/docs/benchmark evidence or CI workflow metadata; the Rust build logic
  is unchanged).
- **Uploaded macOS arm64 asset:**
  `lingopack-v0.1.0-aarch64-apple-darwin.tar.gz`, 3,844,070 bytes, SHA-256
  `6c956858f517dbfb6cc6cdacd2d02bd4d75b9c6999d6ff3141cfacf69de760f6`.
  `SHA256SUMS.txt` uploaded alongside and verified with GitHub asset digest.
- **Installer verification:** re-tested against the final uploaded asset:
  `sh install.sh --version v0.1.0 --install-dir /tmp/lingopack-install-final`
  exited 0 after downloading and verifying SHA-256
  `6c956858f517dbfb6cc6cdacd2d02bd4d75b9c6999d6ff3141cfacf69de760f6`, and the
  installed binary reported build version `v0.1.0` and git commit
  `d418fbb0fe9ecda9b19ef499b2cc58cbd52e10a1`. The installer rejects
  unverified downloads, never uses sudo, and defaults to `~/.local/bin`. No
  signed release checksum asset is published (keyless signing not
  implemented); checksum verification is mandatory.
- **CI / GitHub Actions:** see the repository Actions tab for actual run
  results. Local workflows are committed at the tag; any CI failure details are
  recorded in the final test summary rather than claimed as passing. Dependabot
  was enabled by the GitHub organization upon repository creation and opened
  dependency-update PRs; they are not part of the v0.1.0 code except where
  workflow metadata was fixed for hosted-runner availability.
- **Linux release asset (GitHub Actions built):**
  `lingopack-v0.1.0-x86_64-unknown-linux-gnu.tar.gz`, 4,275,079 bytes, SHA-256
  `5ee89038dcdfa7f348706351784af55a23919ff044dec7cf405d2221ed65e433`.
  Release workflow run [`52272838926`](https://github.com/LingoQL/lingopack/actions/runs/52272838926)
  completed **success**: Ubuntu build passed tests, strict release build with
  embedded evidence/metadata, packaged artifact, then the publish job merged
  checksums and uploaded the Linux archive. `SHA256SUMS.txt` on the release now
  contains both assets and its entries match the GitHub-reported asset digests.
  The Linux archive was built and tested by CI on GitHub-hosted x86_64 Ubuntu;
  it was not executed on this macOS host. No Windows binary is provided.
- **Installer re-verification after merge:** after the Linux asset and merged
  checksum file were published, `sh install.sh --version v0.1.0
  --install-dir /tmp/lingopack-install-final2` downloaded the macOS asset,
  printed `Verified SHA-256:
  6c956858f517dbfb6cc6cdacd2d02bd4d75b9c6999d6ff3141cfacf69de760f6`, installed,
  and the binary reported 0.1.0.
- **Linux CI:** workflow run [`52272257831`](https://github.com/LingoQL/lingopack/actions/runs/52272257831)
  on commit `f419e4b` passed completely (fmt, strict clippy, 90 tests, release
  build, Bubblewrap adversarial harness). Workflow run
  [`52272833993`](https://github.com/LingoQL/lingopack/actions/runs/52272833993)
  on final tag commit `8ae5780` also completed **success** (Ubuntu job, all
  steps green).
- **Hosted runner limitation:** GitHub-hosted `macos-latest` jobs stayed queued
  and never started for this repository during the session, so the macOS
  workflow branches were removed from default CI/release matrices. macOS
  evidence is the locally executed test/harness evidence in this repository
  and the locally built macOS asset uploaded to the release. CI/release
  workflows remain Ubuntu Linux until a macOS runner is available.

