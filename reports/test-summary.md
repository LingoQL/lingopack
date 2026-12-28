# Test summary — LingoPack v0.1.1

Evidence host: macOS arm64 (Apple M1 Pro, 8 logical CPUs, 16 GB RAM), Rust
1.101.0, Docker Desktop 29.9.2. Raw JSON evidence is in this directory.

## Rust workspace

`cargo test --workspace --all-targets` — **92 passed, 0 failed**.

| Crate | Passed |
|-------|-------:|
| lingopack-artifacts | 7 |
| lingopack-benchmark | 3 |
| lingopack-cache | 7 |
| lingopack-cli (unit) | 0 (covered by CLI smoke/harnesses) |
| lingopack-core | 12 |
| lingopack-detector | 2 |
| lingopack-executor | 5 |
| lingopack-ir | 6 |
| lingopack-lingoql | 4 |
| lingopack-logging | 0 |
| lingopack-planner | 6 |
| lingopack-policy | 8 |
| lingopack-providers | 5 |
| lingopack-sandbox | 9 (adds Docker capability/identity tests) |
| lingopack-security | 15 |
| lingopack-toolchains | 3 |
| **Total** | **92** |

- `cargo fmt --all -- --check`: pass
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: pass
  on native macOS and for Windows target `x86_64-pc-windows-msvc`
- `cargo build --workspace --release`: pass
- Cross-compile check `cargo check --workspace --all-targets --target x86_64-pc-windows-msvc`: pass

## Harnesses (macOS)

- `python3 tests/run_e2e.py target/release/lingopack`: **18/18 passed**
  build in Seatbelt + `lingopack verify` + runtime smoke. Rows: c, cpp,
  custom-build, go, java, make-c, multi-service, node, perl, python, ruby,
  rust, shell, static, swift, bash, zsh, tcl. Raw: `e2e-evidence.json`.
- `python3 tests/security/adversarial.py target/release/lingopack`: **12/12
  passed** with pinned Seatbelt backend. Raw: `security-test-evidence.json`.
- `python3 tests/docker_smoke.py target/release/lingopack node:22-bookworm`:
  **5/5 passed** — build in Docker container, `--format docker` image export,
  artifact verify, `docker load`, run image and check output. Raw:
  `docker-smoke-evidence.json`.
- `lingopack doctor --security --json`: resolved default backend `docker`;
  Docker live probe passed (workspace write allowed, outside sentinel read
  denied); 0 failures, 4 warnings for optional unavailable backends
  (Bubblewrap/OCI/microVM/bare-metal on macOS).
- Benchmark harness: 90/90 native runs succeeded; Docker Node benchmark 6/6
  succeeded; Railpack/Nixpacks runs described in `benchmark-report.md`.
- `lingopack plan ./` on the LingoPack workspace now exits 0 and prints the
  network note for the `install` stage.

## Toolchain downloads

- Node 22.24.0 installed via published SHA-256 (archive
  `3c50870c...`).
- Go 1.27.5 installed via published SHA-256 (archive `fc3e42ad...`).
- Go 1.22 request failed cleanly (not present in current go.dev index).

## Hosted CI

CI run [`52357416406`](https://github.com/LingoQL/lingopack/actions/runs/52357416406)
on commit `6ef9999` passed both jobs:

- **ubuntu-latest:** formatting, strict clippy, 92 workspace tests, release
  build, Bubblewrap adversarial harness, Docker smoke test (build in a
  container, export `image.tar`, `docker load`, run image).
- **windows-latest:** strict clippy, 92 workspace tests (Unix symlink-only tests
  skipped), release build, PowerShell parse validation of `install.ps1`,
  `lingopack.exe version`, doctor run.

Before green, Windows CI caught and we fixed real Windows issues: cache path
separators, atomic publish holding an open archive handle, toolchain `.exe`
lookup, and Unix-only symlink tests. None were claimed as passing before the
run actually succeeded.

## Not run / limitations

- 64 of 81 catalog records were not executed end-to-end; missing toolchains on
  the evidence host. See `language-compatibility.md`.
- Rootless Podman OCI execution was not exercised.
- Firecracker execution is opt-in and not operational.
- Package-manager installs requiring network were not E2E-tested.
- Windows tests run only on the GitHub runner; local Windows cross-checks were
  compile + clippy only.
- No formal security audit or penetration test was performed.
