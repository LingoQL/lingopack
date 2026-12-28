# Contributing to LingoPack

Thank you for helping improve LingoPack. We want contributions that make the
build engine more correct, more transparent, and safer for untrusted code.

## Ground rules

- Be respectful; follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Do not fabricate test results, benchmark numbers, security findings, or
  compatibility claims. If something is unverified, say so and mark it
  `not run` in evidence files.
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
- By contributing you agree that your contributions are licensed under
  Apache-2.0 (see [LICENSE](LICENSE)).

## Development setup

Requirements: Rust stable (1.85+; developed with 1.98), Git, and on macOS
`/usr/bin/sandbox-exec`. On Linux install `bubblewrap` or rootless Podman for
sandboxed execution. Node.js, Python 3, a C compiler, and Java are optional for
language fixtures.

```bash
cargo build --workspace
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

Run end-to-end and security harnesses with a built binary:

```bash
python3 tests/run_e2e.py target/debug/lingopack
python3 tests/security/adversarial.py target/debug/lingopack
```

## Architecture expectations

- **Fail closed**: unknown or unimplemented isolation mechanisms return errors;
  never fall back to bare metal automatically.
- **Policy precedence**: repository configuration can restrict but never weaken
  platform/organization/project policy.
- **No secrets in plans/caches/artifacts**: never serialize environment values
  marked as secrets; redact logs.
- **Portable paths and symlink safety**: use the helpers in
  `lingopack-security`; never join untrusted relative paths naively.
- **Evidence honesty**: only executed checks may update `tests/verified.json`.
  Keep provider detection claims separate from integration-tested claims.
- **Interface changes**: update the BuildPlan IR version or schema when wire
  formats change; update LingoQL adapter structs together with the integration
  docs and tests.
- **Dependencies**: prefer minimal, well-maintained crates. Add new crates to
  the workspace manifest and regenerate `Cargo.lock`.

## Pull requests

1. Fork and create a feature branch.
2. Add tests for behavior changes (unit tests in the crate plus fixtures or
   harness checks for cross-cutting features).
3. Run the local quality gates above.
4. Include a short "What changed / Why / How verified / Limitations" section.
5. Keep pull requests focused. Do not mix unrelated refactors.
6. Update documentation and `CHANGELOG.md` for user-visible changes.

## Adding a language provider

1. Implement `lingopack_providers::Provider` (or add a spec to the table
   provider when no native logic is needed).
2. Add a catalog record with honest maturity and extension/alias information.
3. Add a minimal fixture under `tests/fixtures/`.
4. Add unit tests for detection and planning; run the fixture end-to-end with
   the real SDK/compiler before claiming `integration-tested`.
5. Document toolchain requirements, network behavior, and runtime command.

## Commit style

Use concise imperative subjects, e.g. `planner: reject cross-target builds`.
Reference issues when relevant.
