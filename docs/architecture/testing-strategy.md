# Testing strategy

- **Unit/integration tests** in every crate: `cargo test --workspace --all-targets`.
  Tests cover policy precedence, IR validation, path/archive security, cache
  tamper detection, artifact verification, sandbox escapes,
  and executor end-to-end static/Python/Rust builds.
- **End-to-end fixture harness** (`tests/run_e2e.py`): builds each fixture with
  the real CLI in an isolated cache/state/signing key, runs `verify`, and
  executes representative artifacts. Updates `tests/verified.json` only from
  actual passes.
- **Adversarial security harness** (`tests/security/adversarial.py`): host
  read/write denial, network deny/allow, secret redaction/exclusion, external
  symlink rejection, timeout, artifact tamper,
  bare-metal authorization, repository policy weakening, and security report.
- **Reproducibility**: `lingopack verify-reproducibility` rebuilds from a saved
  record with a fresh cache and compares payload digests; the coordinator mode
  additionally runs pinned worker builds and compares published artifact/plan
  digests across workers.
- **Network boundary**: `tests/security/network_allowlist_adversarial.py`
  exercises the Docker allowlist gateway (allow/deny, direct egress bypass,
  DNS/metadata/host-service blocking, wildcard and proxy override edges,
  redirects, audit and cleanup).
- **Archive/cache properties**: proptest/adversarial cases cover arbitrary
  archive bytes, traversal/symlink/hardlink escapes, duplicate/unicode/long
  paths, bombs, special files and malformed cache manifests without panics or
  partial trusted output.
- **Firecracker KVM**: `tests/microvm/run_kvm_integration.py` is gated on real
  `/dev/kvm` plus provisioned kernel/rootfs/Firecracker and runs via the manual
  KVM workflow on a self-hosted Linux runner; macOS runs only unit tests.
- **Real-world corpus**: `tests/realworld/` contains pinned real OSS apps and a
  harness for cold/warm/edit/cross-worker/reproducibility/runtime checks.
- **Benchmarks**: `lingopack benchmark run` measures real builds; competitor
  scripts run official Railpack/Nixpacks binaries where available. Failures
  are recorded, never converted into passes.
- **Static checks**: `cargo fmt --check`, strict `cargo clippy -D warnings`.
- **CI**: GitHub Actions run formatting, lint, tests, and harnesses on Ubuntu
  and macOS; workflows pin third-party actions to full commit SHAs.

Evidence generated in this release is under `reports/`. No result is copied
between hosts: tests not run on a host remain `not run`.
