# Test summary — 2026-12-28

Evidence host: Apple M1 Pro, 8 logical CPUs, 16 GB RAM, macOS 26.7.3 arm64
(`aarch64-apple-darwin`), Rust 1.98.1. Commands were run from the repository
root with full paths and isolated temporary cache/state/signing directories
for harness runs.

## Rust workspace

`cargo test --workspace --all-targets` — **90 passed, 0 failed** (completed
after the final code edits preceding documentation generation):

| Crate | Passed |
|-------|-------:|
| lingopack-artifacts | 7 |
| lingopack-benchmark | 3 |
| lingopack-cache | 7 |
| lingopack-cli (unit tests) | 0 (compiled; behavior exercised by harnesses) |
| lingopack-core | 12 |
| lingopack-detector | 2 |
| lingopack-executor | 5 (includes real sandbox E2E static, Python, zero-dependency Rust) |
| lingopack-ir | 6 |
| lingopack-lingoql | 4 |
| lingopack-logging | 0 (compiled; event assertions in cache/executor code) |
| lingopack-planner | 6 |
| lingopack-policy | 8 |
| lingopack-providers | 5 |
| lingopack-sandbox | 7 |
| lingopack-security | 15 |
| lingopack-toolchains | 3 |
| **Total** | **90** |

Quality gates:

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — pass.
- `cargo build --workspace --release` — pass (macOS arm64).

## End-to-end fixtures

`python3 tests/run_e2e.py target/release/lingopack` — **15/15 passed** build in
macOS Seatbelt + independent verify + runtime smoke check. Raw data:
[`e2e-evidence.json`](e2e-evidence.json). Details in
[`language-compatibility.md`](language-compatibility.md).

## Adversarial security harness

`python3 tests/security/adversarial.py target/debug/lingopack` — **12/12
passed** on real CLI builds. Raw data:
[`security-test-evidence.json`](security-test-evidence.json); summary in
[`security-test-report.md`](security-test-report.md).

## CLI smoke and integration

- `lingopack version`, `--help`, `doctor --json`, `security check --json` ran.
- Reproducibility: build with `--reproducible`, verify, then
  `verify-reproducibility <id>` using a fresh cache returned `identical: true`
  with both payload digests
  `sha256:7b9fe4af2255c32fc3c3207ec680c75a972061ecd1803b0138da62d856b0fc41`.
- Artifact verification on outputs returned checksum, signature, and
  provenance verified.
- LingoQL CLI: `inspect-request`, `features`, and `build-request` (static
  fixture) returned `success: true`, `status: completed`, job id echoed.
- Cache status/verify showed entries valid; cache clean/repair covered by Rust
  tests and CLI smoke.
- Toolchain live installs: Node 22.24.0 and Go 1.27.5 installed and listed;
  `go@1.22` failed cleanly as not present in current index.

## Hosted GitHub Actions CI — Linux

Workflow run [`52272257831`](https://github.com/LingoQL/lingopack/actions/runs/52272257831)
on commit `f419e4b332ba020cef58bd1271beb1e564008808` and rerun
[`52272833993`](https://github.com/LingoQL/lingopack/actions/runs/52272833993)
on final tag commit `8ae5780`, job `Test (ubuntu-latest)`: **success**
(completed 2026-12-28).
Steps: checkout, stable Rust toolchain, `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --all-features -- -D warnings`,
`cargo test --workspace --all-targets`, `cargo build --workspace --release`,
install bubblewrap/curl, and `python3 tests/security/adversarial.py
target/release/lingopack` (passed on the Bubblewrap backend; the
networked-profile check asserts fail-closed behavior on the deny-only
Bubblewrap backend, so 12/12 checks passed). Doctor ran informationally.

An earlier Linux CI failure revealed two macOS-only assumptions (libc rlimit
constant types and an unnecessary `return` under Linux cfg); both were fixed
and the full Linux job now passes. The GitHub-hosted macOS runner stayed
queued/unavailable for this repository during the session, so CI was limited
to Ubuntu; the macOS arm64 E2E and adversarial evidence above was produced
locally on the evidence host.

## Not run / limitations

- Linux Bubblewrap, rootless Podman OCI, bare-metal execution, Firecracker
  execution, Windows, package-manager installs requiring network, and remote
  cache were not executed in this evidence.
- GitHub Actions workflows were written but not executed in the local session.
- Benchmark competitor attempts are documented in
  [benchmark-report.md](benchmark-report.md) with whatever actually completed.

## Reproduce

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo build --workspace --release
python3 tests/run_e2e.py target/release/lingopack
python3 tests/security/adversarial.py target/release/lingopack
```
