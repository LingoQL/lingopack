# Build confirmation

`--build-confirmation` answers a narrow, important question: **does this project actually build successfully?** It runs every build stage (dependency install, compilation, static generation, etc.) and fails non-zero if any stage fails — but stops before any export work.

```bash
lingopack build . --build-confirmation
lingopack build . --format docker --optimized --build-confirmation
lingopack build . --build-confirmation --json
```

## What runs

- Source snapshot and plan validation
- Backend/toolchain resolution and builder base-image preparation
- All stages in DAG order, including compile/typecheck/static-generation
- Stage cache lookup/restore and cache writes/refresh, so a later real deploy build can reuse completed work

## Warm confirmation fast path

Confirmation mode first validates the plan against a scan-only source pass. If cache reuse is enabled and every stage key has a valid signed cache entry, LingoPack records all stages as cache hits and returns without copying the full source workspace or extracting any stage cache archives. This is safe for a build-success verdict because no artifact or image is being assembled; a normal export build still restores the declared outputs. The executor logs `build_confirmation_fast_path` for this path.

Cold confirmation builds still perform the real dependency installation, compilation and static generation — that work is the point of a confirmation check. On a measured Next.js project the cold confirmation took about 327 s (about 87 s dependency install, 120 s Next compile, 71 s TypeScript, 17 s static generation), while warm confirmation dropped from about 9 s of cache extraction to about 1 s with the fast path. See [Cold-build performance](performance.html#warm-confirmation-and-source-snapshot-costs).

## What is skipped

- Artifact assembly and copying (including static-site output copy)
- SBOM/provenance/security report metadata and artifact signing
- Container image build, save/archive, load/tag, and OCI export
- Runtime base-image pulls (for example `node:26-bookworm-slim` or `debian:trixie-slim`)
- Output directory creation (even if `--output` is passed)
- Cosign signing (rejected with an explicit error if requested together with confirmation)

The flag composes with `--format`, `--optimized`, `--output`, `--json`, resource/network flags and cache flags; requested export formats are simply not executed in confirmation mode.

## JSON and programmatic API

```json
{
  "success": true,
  "build_confirmation": true,
  "artifact_digest": null,
  "output_dir": null,
  "export": {
    "primary_artifact": null,
    "resolved_runtime_command": [],
    "signature_key_id": ""
  },
  "security": {
    "artifact_verified": false
  }
}
```

At the Rust API level set `ExecuteOptions.build_confirmation = true`; `BuildExecution.build_confirmation` records the mode.

## When to use it

| Scenario | Use confirmation mode? |
|----------|------------------------|
| CI validates a project before a later deploy build | **Yes** — proves the project compiles without producing an unused image/artifact |
| Building a real deploy for a multi-service web app, API server, frontend, or production CLI release | **No** — export the required artifact/image |
| CI compile check where static output must be published later | **Yes** for validation; real deploy build follows using stage caches |
| You want to inspect/verify signatures, SBOM or deployment contract | **No** — use normal artifact export + `lingopack verify` |

## Why it saves time

Exporting a container image includes artifact staging, metadata/signing/SBOM generation, Docker build, optional `docker save` and hashing; static sites copy their output tree into the artifact directory. Confirmation mode skips all of that plus runtime base-image pulls, while still doing the expensive build work and warming the stage cache. On warm builds, the full stage cache fast path can still skip stages; on cold builds, the build stages themselves are the remaining cost — see [Cold-build performance](performance.html).
