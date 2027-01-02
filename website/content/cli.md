# CLI reference

`lingopack <command> --help` is the authoritative flag list; this page summarizes the commands and the most important build options.

## Global conventions

- Exit code **0** means success; failures return non-zero with a stable error code and actionable next steps.
- `--json` prints machine-readable output (build results include `build_id`, `plan_digest`, `stage_results`, `cache`, `export`, `security`, and `success`).
- `--verbose` emits structured log events on stderr; `--progress none` suppresses live stage output.
- Non-JSON `lingopack build` starts with the LingoPack banner and a plan overview (app, providers, stages, artifact includes).

## Commands

| Command | Description |
|---------|-------------|
| `lingopack build [PATH] [OPTIONS]` | Detect, plan, snapshot, execute stages in a sandbox, cache, sign and export. Defaults to current directory. |
| `lingopack plan [PATH] [--json] [--output FILE]` | Print the canonical BuildPlan JSON without executing. |
| `lingopack inspect [PATH] [--verbose]` | Source inventory, language signals, detections and evidence. |
| `lingopack detect [PATH]` | Automatic language/framework detections. |
| `lingopack validate [PATH]` | Validate configuration, policy and plan creation. |
| `lingopack verify <OUTPUT> [--json]` | Verify checksums, Ed25519 signature, provenance, SBOM and artifact tree. |
| `lingopack verify-reproducibility <BUILD_ID>` | Rebuild with a fresh cache and compare artifact payloads/toolchains/SBOMs. Add `--coordinator URL --workers w1,w2` to run the same recorded source on two coordinator workers and compare the published artifact and plan digests. |
| `lingopack coordinator <command>` | Run the authenticated, lease-fenced distributed build coordinator or worker agent (`serve`, `worker`, `health`, `token`); supports TLS, PostgreSQL persistence/HA, tenant quotas, rate limits and short-lived bearer tokens (HMAC `lp1` or asymmetric Ed25519 `lp2` with rotation overlap) (see [Distributed builds](distributed.html)). |
| `lingopack signing <command>` | Run the remote artifact signing/trust service, manage rotating/revocable keyrings (file or KMS bridge), mint scoped tokens, or verify attestations against a consumer trust policy (`serve`, `key`, `token`, `verify`; also available as the standalone `lingopack-signing-service` binary; see [Remote signing](signing.html)). |
| `lingopack init [PATH]` | Interactive project wizard creating `lingopack.toml` (use `--yes` for defaults). |
| `lingopack deploy [PATH]` | Zip project and deploy through the LingoQL MCP API, streaming deployment status. |
| `lingopack prewarm [PATH] [--all] [--layers] [--image REF]` | Pull builder base images ahead of time. `--layers` runs a Docker build and captures signed project builder-layer images for cacheable stages. |
| `lingopack security check [PATH]` | Plan, evaluate policy and preflight the selected backend. |
| `lingopack security advisories <pkg>` | Query GitHub security advisories for a dependency. |
| `lingopack toolchain list / install <name@version>` | List verified toolchain sources or install a verified built-in toolchain. |
| `lingopack cache status / gc / clean / verify / repair` | Inspect cache namespaces and quotas, evict LRU entries, remove unreferenced entries, verify or repair signatures/archives. |
| `lingopack providers list / info <id>` | List built-in providers and language compatibility records. |
| `lingopack benchmark run / compare` | Run local benchmark fixtures or compare saved reports. |
| `lingopack doctor [--security] [--fix]` | Diagnose Docker, sandboxes, toolchains, cache and policy; apply safe fixes. |
| `lingopack info [--json]` | System, security, providers, backends, cache and feature summary. |
| `lingopack version [--json]` / `upgrade info / check` | Version/build metadata and update checks. |
| `lingopack completions <shell>` | Generate shell completions. |

## Common `build` flags

| Flag | Meaning |
|------|---------|
| `--backend auto\|docker\|sandbox-exec\|bubblewrap\|oci\|microvm\|bare-metal` | Execution backend. `auto` picks Docker when reachable, otherwise native Seatbelt/Bubblewrap. |
| `--image <ref>` | Override the builder/runtime image (otherwise auto-selected per provider). |
| `--image-pull missing\|always\|never` | Pull policy for mutable tags (default `missing`). `always` refreshes image IDs before cache keys so updates invalidate stale stages. |
| `--docker-tag <ref>` | Output image reference (default `lingopack/<app>:<version>`). |
| `--optimized` | Use slim/JRE/optimized runtime base and production env defaults when exporting a container image. Build stages still use the full toolchain image. |
| `--format <format>` | `directory`, `static-directory`, `executable`, `bundle`, `oci`, `docker`, `docker-daemon`. Giving `--format` replaces the default `directory`; container formats are image-only unless `--output` is passed. |
| `--build-confirmation` | Run all build stages to prove the project builds, then skip artifact assembly, static copy, signing, container image creation and runtime base-image pulls. No output directory is created. |
| `--output <dir>` | Output artifact directory. For container formats, explicitly opts back into writing artifact tree/metadata/image archive. |
| `--security-profile hardened\|networked\|trusted-bare-metal` | Policy profile. Plans with registry install stages auto-select networked when policy permits. |
| `--network deny\|allow` | Explicit network override. |
| `--offline` | Disable network for stages/toolchains and cache uploads. |
| `--cache enabled\|disabled`, `--no-cache`, `--cache-key <key>` | Ensure cache use, disable reuse for this build, or set a standalone cache scope label. |
| `--timeout <secs>`, `--cpu <cores>`, `--memory <size>`, `--pids-limit <n>`, `--disk <size>` | Per-build limits; defaults use available CPUs (up to 8), 8 GiB memory, 4096 PIDs, 16 GiB disk, 30 min timeout, clamped to policy caps. |
| `--env KEY=VALUE` | Repeatable stage environment values, overriding provider defaults and `[build.environment]`. Use `LINGOPACK_SECRET_*` for secrets. See [Environment variables](environment.html). |
| `--reproducible`, `--advisory-policy off\|warn\|fail` | Repro metadata controls; OSV dependency advisory policy during build. |
| `--keep-workspace`, `--no-sign`, `--stats`, `--json`, `--verbose` | Diagnostics and signing controls. |
| `--watch` | Rebuild when source files change (local iteration). |

## Build confirmation

```bash
lingopack build . --build-confirmation
lingopack build . --format docker --optimized --build-confirmation
lingopack build . --build-confirmation --json
```

In confirmation mode the executor still writes/reuses stage caches, but skips all export work. When every stage has a valid signed cache entry it takes a scan-only fast path: no source workspace copy, no cache archive extraction, and stages are reported as hits (`build_confirmation_fast_path`). The JSON result includes `"build_confirmation": true` and `"security": {"artifact_verified": false, ...}`; the `export` object is empty. Any stage failure returns the normal non-zero exit code. See [Build confirmation](build-confirmation.html).

## JSON output shape

`lingopack build . --json` returns an object with:

- `success`, `build_id`, `plan_digest`, `backend`, `duration_ms`
- `application`, `security`, `cache`, `stage_results`
- `export` (artifact dirs, primary artifact, runtime command, image metadata)
- `artifact_digest` (absent in confirmation mode)
- `build_confirmation` (boolean)
- `events` (verbose logs; omitted in CLI JSON output unless requested)

## Examples

```bash
# Explore a repository without executing anything
lingopack plan . --json | jq '.stages[] | {id, inputs, cache}'

# Build and verify an artifact
lingopack build . --output out --json | jq '{success, stage_results, export}'
lingopack verify out --json

# Warm builder base images and project builder layers
lingopack prewarm . --layers

# Cache maintenance
lingopack cache status --json
lingopack cache gc --max-size-mb 8192
```
