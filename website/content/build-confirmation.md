# Build confirmation

`--build-confirmation` answers a narrow, important question: **does this project actually build successfully?** It runs every build stage (dependency install, compilation, static generation, etc.) and fails non-zero if any stage fails — but stops before any export work.

```bash
lingopack build . --build-confirmation
lingopack build . --format docker --optimized --build-confirmation
lingopack lingoql build request.json --build-confirmation
```

## What runs

- Source snapshot and plan validation
- Backend/toolchain resolution and builder base-image preparation
- All stages in DAG order, including compile/typecheck/static-generation
- Stage cache lookup/restore and cache writes/refresh, so a later real deploy build can reuse completed work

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

At the Rust API level set `ExecuteOptions.build_confirmation = true`; `BuildExecution.build_confirmation` records the mode. In the delegated adapter use `lingopack lingoql build --build-confirmation`.

## When to use it

| Scenario | Use confirmation mode? |
|----------|------------------------|
| A deploy agent validates a delegated project (for example rainbow delegating its Rust build check) before a later real deploy | **Yes** — proves the project compiles without producing an unused image/artifact |
| Building a real deploy for `lingoql_dashboard`, `lingoql_server`, `rainbow-ui` or a production `rainbow` release | **No** — export the required artifact/image |
| CI compile check where static output must be published later | **Yes** for validation; real deploy build follows using stage caches |
| You want to inspect/verify signatures, SBOM or deployment contract | **No** — use normal artifact export + `lingopack verify` |

## Why it saves time

Exporting a container image includes artifact staging, metadata/signing/SBOM generation, Docker build, optional `docker save` and hashing; static sites copy their output tree into the artifact directory. Confirmation mode skips all of that plus runtime base-image pulls, while still doing the expensive build work and warming the stage cache. On warm builds, the full stage cache fast path can still skip stages; on cold builds, the build stages themselves are the remaining cost — see [Cold-build performance](performance.html).
