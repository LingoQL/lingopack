# CI & automation

LingoPack runs unattended in CI, release pipelines, and build workers. Every command returns stable exit codes, and `--json` produces machine-readable results for automation.

## Build confirmation gates

Use `lingopack build . --build-confirmation` when a pipeline only needs a build-success verdict. It runs all build stages, fails on compile or static-generation errors, and skips artifact assembly, output copying, signing, image export, and runtime base-image pulls. Stage caches are still updated so a subsequent real build can reuse the work.

## Choosing a build mode

| Pipeline goal | Mode | Why |
|---------------|------|-----|
| Compile/typecheck validation where no artifact is published | `--build-confirmation` | Saves static output copy, SBOM/signing, image build/save, and runtime base pulls |
| Publishing signed artifacts or releases | Normal build + `--format` + `lingopack verify` | Produces signed, verifiable deployable output |
| Publishing a container image | Normal build with `--format docker-daemon --optimized` or `--format docker` | Produces a runnable image with the deployment contract and metadata |
| Deploying an application to LingoQL | `lingopack deploy .` | Uses your LingoQL MCP API key to zip, upload, deploy, and watch the application |

## Environment, identity, and secrets

- `LINGOPACK_TENANT_ID` and `LINGOPACK_CACHE_PROJECT_ID` stabilize cache identity for shared or remote cache workers. `--cache-key` / `[cache] scope` labels a standalone cache scope.
- `LINGOPACK_SECRET_*` variables deliver secrets to build stages. Values are redacted from logs and metadata, omitted from plan JSON, and represented only by a keyed digest in cache keys.
- `LINGOPACK_CONTAINER_IMAGE` or `--image` overrides the base image; `LINGOPACK_IMAGE_PULL` controls mutable-tag refresh policy.
- `lingopack build . --advisory-policy warn|fail` queries OSV against the generated SBOM.

See [Environment variables](environment.html) for the complete reference.

## CI workflow patterns

```bash
# Build + verify + smoke in CI
lingopack build . --output out --json --stats
lingopack verify out --json

# Container publishing
lingopack build . --format docker-daemon --optimized --docker-tag registry.example/app:$TAG
docker run --rm registry.example/app:$TAG --version

# Build-only gate (no artifact export)
lingopack build . --build-confirmation --json

# Deploy to LingoQL using an MCP API key
export LINGOQL_API_KEY=lql_...
lingopack deploy . --workspace "My Workspace" --region weur --name my-app
```

The repository CI runs formatting, strict Clippy, workspace tests, Linux/Windows test matrices, Docker readiness/smoke/language checks, Node package-manager fixtures, all-language cache audits, and release embedding checks. See [Testing strategy](testing-strategy.html) for details.

## Automation and upgrades

`scripts/upgrade.py` with `tools/upgrade-config.json` refreshes base-image metadata and generated images. Release workflows build and publish cross-platform binaries and checksums. See `SUPPORT.md`, `SECURITY.md`, and `GOVERNANCE.md` in the repository for operational policy.
