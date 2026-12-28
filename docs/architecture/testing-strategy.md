# Testing strategy

- **Unit/integration tests** in every crate: `cargo test --workspace --all-targets`.
  Tests cover policy precedence, IR validation, path/archive security, cache
  tamper detection, artifact verification, LingoQL contracts, sandbox escapes,
  and executor end-to-end static/Python/Rust builds.
- **End-to-end fixture harness** (`tests/run_e2e.py`): builds each fixture with
  the real CLI in an isolated cache/state/signing key, runs `verify`, and
  executes representative artifacts. Updates `tests/verified.json` only from
  actual passes.
- **Adversarial security harness** (`tests/security/adversarial.py`): host
  read/write denial, network deny/allow, secret redaction/exclusion, external
  symlink rejection, LingoQL path traversal, timeout, artifact tamper,
  bare-metal authorization, repository policy weakening, and security report.
- **Reproducibility**: `lingopack verify-reproducibility` rebuilds from a saved
  record with a fresh cache and compares payload digests.
- **Benchmarks**: `lingopack benchmark run` measures real builds; competitor
  scripts run official Railpack/Nixpacks binaries where available. Failures
  are recorded, never converted into passes.
- **Static checks**: `cargo fmt --check`, strict `cargo clippy -D warnings`.
- **CI**: GitHub Actions run formatting, lint, tests, and harnesses on Ubuntu
  and macOS; workflows pin third-party actions to full commit SHAs.

Evidence generated in this release is under `reports/`. No result is copied
between hosts: tests not run on a host remain `not run`.
