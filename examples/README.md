# Examples

The runnable fixtures under `tests/fixtures/` and `benchmarks/fixtures/` are
the canonical examples. Each is built in CI/harness and checked by
`tests/run_e2e.py`.

- `custom-build/` — `lingopack.toml` custom command, artifacts directory, start command.
- `static-site/` — auto-detected static HTML/CSS.
- `node-cli/`, `python-cli/`, `rust-cli/`, `go-cli/`, `java-cli/`, `ruby-cli/`,
  `swift-cli/`, `perl-cli/`, `shell-cli/`, `c-cli/`, `cpp-cli/` — zero-dependency
  language fixtures.
- `make-c/` — C project with Makefile.
- `multi-service/` — Python API and static web under `services/`.

Example custom configuration:

```toml
[application]
name = "custom-build-fixture"
version = "0.1.0"

[build]
command = "mkdir -p out && cp src/message.txt out/message.txt"

[artifacts]
directory = "out"

[start]
command = "out/run"
kind = "cli"
```

Verified toolchain install example:

```bash
lingopack toolchain install node@22
lingopack toolchain install go@latest
lingopack toolchain list
```

Platform policy example: `policies/default-platform.toml`.
