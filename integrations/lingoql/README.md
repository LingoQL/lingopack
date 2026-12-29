# LingoQL ecosystem integration (internal)

This folder is **not part of the public LingoPack product surface**. It holds
the files needed to integrate LingoPack into LingoQL ecosystem services
(LingoQL Deploy, LingoQL Server, LingoQL Dashboard, Rainbow, Rainbow UI) as a
buildpack. Standalone users can ignore this folder; the published LingoPack
CLI is built with default features and does **not** expose the `lingoql`
subcommand or any `rainbow` naming.

## Layout

- `adapter/` — Cargo crate `lingopack-lingoql`: request decoding,
  materialization, command/resource overrides, auth context, cache identity and
  `RainbowBuildRequest` / `RainbowBuildResult` wire types.
- `PROTOCOL.md` — wire contract and adapter behavior.
- `readiness.py` — internal Docker readiness checks (adapter image build, tag,
  run/probe, static export from `/app`, path traversal rejection).
- `evidence/` — generated readiness evidence.

## Building the internal binary

The adapter is feature-gated out of the standalone CLI:

```bash
# standalone/public binary (no integration subcommand)
cargo build --release -p lingopack-cli

# internal binary for LingoQL ecosystem integration
cargo build --release -p lingopack-cli --features internal-adapters \
  --target-dir target/internal-release
```

The internal binary is at `target/internal-release/release/lingopack` and
exposes `lingopack lingoql inspect-request|build-request|features`.

## Integrating with LingoQL Deploy / Server / Dashboard

For a delegated build that produces a runnable Docker image:

```bash
target/internal-release/release/lingopack lingoql build-request request.json \
  --output ./out --result result.json --docker --image node:22-bookworm
```

Behavior:

- Builds inside LingoPack's Docker backend and loads the resulting image into
  the Docker daemon without writing a large archive
  (`--format docker-daemon`).
- Tags the image `rainbow-build-<job_id>:latest` by default, matching LingoQL
  Deploy's Railpack flow. `--docker-tag <ref>` overrides it.
- `--image <base>` selects the base image; per-language defaults apply when
  omitted (Node `node:22-bookworm`, Python `python:3.12-bookworm`, static
  `nginx:1.27-alpine`, and so on).
- The client `cache_key` is still not used for cache authorization; LingoPack
  uses its own tenant/project-isolated cache and per-stage containers.
- Static requests (`is_static: true`) build a runnable nginx image serving on
  port 3000 with files at both `/app` and `/usr/share/nginx/html`. LingoQL
  Deploy's `export_static_site` can copy raw files from `/app` and upload them
  to S3, exactly as with Railpack/Nixpacks images. The directory artifact is
  also available at `out/artifact/`.
- Service images listen on `PORT` (defaults set per provider; LingoQL Deploy
  probes with `PORT=3000`). Applications should bind `HOST=0.0.0.0`; the probe
  sets it, and Node/Python stdlib fixtures default to it.

LingoQL Deploy's existing Railpack flow uses BuildKit host/cache arguments;
LingoPack uses its own cache and Docker daemon instead, so when switching the
adapter call should stop passing Railpack-only BuildKit flags and should ensure
the required base images are available on the worker.

## Readiness checks

```bash
python3 integrations/lingoql/readiness.py target/internal-release/release/lingopack
```

This exercises the adapter with `node:22-bookworm` and `nginx:1.27-alpine`
locally pulled and Docker reachable.

## Public-surface rules

- Do not document this folder, the `lingoql` subcommand, `RainbowBuild*`
  types, `rainbow-build-*` tags or LingoQL/Rainbow names in the public
  `README.md` or public docs.
- Keep ecosystem-specific defaults and protocol names inside this folder or
  behind the `internal-adapters` Cargo feature.
