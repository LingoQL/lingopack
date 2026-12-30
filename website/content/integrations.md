# LingoQL & CI integrations

## Delegated builds in LingoQL

LingoPack ships an internal adapter used by LingoQL deploy agents:

```bash
lingopack lingoql build request.json --output lingopack-output --agent deploy-agent --json
lingopack lingoql inspect request.json --json
lingopack lingoql features --json
```

A delegated build request is JSON (file or `-` for stdin) containing the job id, source directory/workspace, optional auth context file with authenticated tenant/project/application/service/trust-domain claims, and build options. The adapter decodes the request, validates capabilities, runs the normal planner/executor, and returns a structured `LingoQLBuildResult` with status, errors, logs, duration and timeout flags. Trusted cache identity claims cannot be populated from repository configuration; repository config can never weaken policy or cache isolation.

### Build confirmation in delegated builds

Add `--build-confirmation` to `lingopack lingoql build` (or set `ExecuteOptions.build_confirmation = true` in direct Rust API integrations) when a caller only needs a build-success verdict. No artifact directory is written and no image is exported; stage caches are still updated for the later real deploy build.

## When to use what across repositories

| Repository / flow | Mode | Why |
|-------------------|------|-----|
| **rainbow** delegated build check from the deploy agent | `--build-confirmation` | Validate the Rust workspace compiles on the deploy worker without spending extra time exporting an artifact/image that will not be deployed from this check |
| **rainbow** production deployment build | Normal build (`--format docker --optimized` or directory artifact) | Actual deploy needs the runnable binary/container image and verified metadata |
| **rainbow-ui** production deployment | Normal build with `--format docker --optimized` | Next.js server deployment needs the image/artifact; uses node:26-bookworm build then node:26-bookworm-slim runtime |
| **lingoql_server** / **lingoql_dashboard** production deployment | Normal build + export/verify | Server/dashboard deploys consume the artifact/image and its deployment contract |
| **LingoQL deploy agent preflight** | `--build-confirmation` | Confirm repository builds before scheduling a full deploy build; follow with real build when deploying |
| CI compile/typecheck validation where no artifact is published | `--build-confirmation` | Saves static output copy, SBOM/signing, image build/save, runtime base pulls |
| CI publishing artifacts/releases | Normal build + `--format` + `lingopack verify` | Needs signed deployable output |

For Rust in rainbow specifically, LingoPack now uses a fast release profile and targets only packages that own discovered binaries, defaulting to 8 CPUs, which reduces the ~16-minute cold release build; the delegated pre-deploy check can use `--build-confirmation` to also skip export time.

## Environment and identity

- Trusted identity: pass an authenticated auth-context JSON file via `--auth-context`; cache identity includes organization/tenant, project/application/service, trust domain, platform/architecture, toolchain fingerprint and policy version.
- Standalone identity: `LINGOPACK_CACHE_PROJECT_ID` stabilizes project identity across remote-only workers; `LINGOPACK_CACHE_SCOPE` / `--cache-key` labels scope.
- Secrets: pass `LINGOPACK_SECRET_*` environment variables; values are redacted from logs/metadata, omitted from plan JSON and represented only by a keyed digest in cache keys. `lingopack build --advisory-policy warn|fail` queries OSV against the generated SBOM.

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
```

Repository CI already runs formatting, strict Clippy, workspace tests, Linux/Windows test matrices, Docker readiness/smoke/language matrix, Node package-manager fixtures, all-language cache matrix audit, and release embedding checks. See `.github/workflows/` in the repository and [Testing strategy](testing-strategy.html).

## Automation and upgrades

`scripts/upgrade.py` with `tools/upgrade-config.json` regenerates `images.rs`/documentation for current base images and runs validation; `.github/workflows/upgrade.yml` validates Rust, Docker, language matrix, Node package managers and cache audit before publishing. Release workflows build and publish cross-platform binaries and checksums. See `SUPPORT.md`, `SECURITY.md` and `GOVERNANCE.md` in the repository for operational policy.
