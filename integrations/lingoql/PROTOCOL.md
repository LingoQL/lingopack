# LingoQL integration

LingoPack ships a compatibility adapter crate (`lingopack-lingoql`) and CLI
commands that mirror the existing LingoQL `RainbowBuildRequest` /
`RainbowBuildResult` contract defined in LingoQL Deploy
(`src/utils/message.rs`). The adapter is a library and worker-side command;
there is no authenticated queue/service protocol in this release.

## Wire request

```json
{
  "job_id": "job-123",
  "files": { "index.html": "<h1>hi</h1>" },
  "framework": "static",
  "cache_key": "client-supplied-ignored-for-isolation",
  "is_static": true,
  "build_command": null,
  "start_command": null,
  "memory_mb": 2048,
  "cpu_millis": 1000,
  "timeout_secs": 300
}
```

Either a bare request or the LingoQL envelope
`{"action":"RainbowBuild","rainbow_build":{...}}` is accepted. Unknown extra
fields are ignored by serde. `job_id` must be 1–96 characters of ASCII
alphanumerics, `-`, or `_`.

Mapping into `BuildRequest`:
- files are materialized into a fresh private source tree (max 5000 files,
  64 MiB total, UTF-8, no traversal/absolute/VCS paths);
- `build_command` / `start_command` / `is_static` / resources are merged into
  `lingopack.toml`; repository security settings are preserved and cannot be
  weakened (policy is evaluated afterwards);
- memory/cpu/timeout map to resource requests; timeout is clamped to 10–600s
  for delegated builds (default 300s);
- static requests add `directory` and `static-directory` artifact formats;
- the build remains hardened, network-denied, tenant cache-isolated.

## Trusted cache identity

`cache_key` from the client is **never** used for cache namespace or trust.
Namespace inputs come only from `LingoQLAuthContext` supplied by the trusted
caller: `organization_id`, `project_id`, `application_id`, `service_id`,
`trust_domain`. The fields must be supplied together from authenticated claims;
the CLI reads them from `--auth-context <json>` and validates via
`LingoQLAuthContext::authenticated`.

Without an auth context, legacy jobs use `LingoQLAuthContext::isolated_legacy`:
organization/trust domain `lingoql-legacy`, project/application/service derived
from the validated job id. Each job therefore gets an isolated non-reusable
namespace — no cross-job sharing.

## Result contract

```json
{
  "job_id": "job-123",
  "status": "completed",
  "success": true,
  "errors": [],
  "logs": "...redacted/truncated to 12000 chars...",
  "agent": "lingopack",
  "duration_ms": 42,
  "message": "delegated build succeeded",
  "timed_out": false
}
```

All fields are always serialized. On failure, `status` is `failed`, `success`
is false, `errors` contains `{file,line,code,message}`, and `timed_out` is
true only for stage timeouts. Logs include stage output and lifecycle events,
redacted by the executor before logging.

## CLI adapter commands

```bash
lingopack lingoql inspect-request request.json --json
lingopack lingoql build-request request.json --output ./out --result result.json
lingopack lingoql build-request request.json --auth-context auth.json --output ./out
lingopack lingoql features --json
```

The result JSON is printed to stdout and also written atomically to `--result`
when provided. Exit code is 0 on success and maps the LingoPack error otherwise.

For a Docker image (matching LingoQL Deploy's Railpack flow), add
`--docker --image <base-image>` (and optionally `--docker-tag <ref>`):

```bash
lingopack lingoql build-request request.json --output ./out --result result.json \
  --docker --image node:22-bookworm
```

This builds the image inside the Docker backend, tags it
`rainbow-build-<job_id>:latest` by default, loads it into the Docker daemon
without writing a large archive, and records it in
`out/metadata/docker-image.json`. Static requests export an nginx image on
port 3000. The adapter still ignores the client `cache_key` for cache access.
LingoQL Deploy itself is not modified by LingoPack 0.1.2.
Protocol version: `lingopack.lingoql/v1`. Supported feature names:
`files`, `build_command`, `start_command`, `is_static`, `resource_limits`,
`timeout`, `cache_identity_v1`.

## Integration path for LingoQL

1. Worker/control plane authenticates the job and prepares the file map.
2. Invoke the CLI (or link the adapter crate) with the envelope JSON and a
   trusted auth context derived from tenant/workspace/application/service
   identity.
3. Read the result JSON; publish logs/status through LingoQL's existing job
   model. Registry push/routing remains LingoQL's responsibility.
4. Cache namespaces are automatically derived from trusted identity +
   platform/architecture/toolchain/policy version; do not reuse client
   `cache_key` for authorization.

## Not provided

- No long-running worker protocol, authentication server, or queue in 0.1.0.
- No binary file base64 heuristic: request files are treated as UTF-8 text;
  non-text inputs are rejected or decoded lossy by JSON consumers, so extend
  the wire contract explicitly before sending binary files.
- No automatic LingoQL deployment/port exposure beyond the generated deployment
  contract and existing request overrides.
