# Distributed builds and verification

LingoPack ships a lease-based build coordinator and worker agent in the same `lingopack` binary. It is intended for trusted networks or behind an authenticating TLS reverse proxy: the built-in HTTP server has no authentication or TLS and binds `127.0.0.1` by default.

## Start a coordinator and workers

```bash
# Coordinator (in-memory state; restart clears queue and leases)
lingopack coordinator serve --listen 127.0.0.1:8787

# Worker on each build machine; the project path must exist on that worker
lingopack coordinator worker \
  --coordinator http://127.0.0.1:8787 \
  --worker-id builder-1 \
  --architecture x86_64 \
  --cpu-millis 8000 \
  --memory-mib 16384 \
  --disk-mib 65536 \
  --max-concurrency 1 \
  --cache-project my-app \
  --lingopack /usr/local/bin/lingopack
```

The worker registers its architecture, CPU/memory/disk budget, concurrency limit and warm cache projects, heartbeats its liveness, and requests leases. While a build subprocess runs, the worker renews its lease and kills the build when renewal fails (for example after cancellation). Each job runs in its own worker work directory so concurrent workers on one host do not share default output directories.

## Coordinator semantics

- Jobs are deduplicated by `execution_id` and `idempotency_key`; resubmitting the same request returns the existing record, while reusing an id with a different request is rejected.
- Placement filters stale-heartbeat workers, architecture, CPU/memory/disk budgets, concurrency and optional `target_worker`; it prefers workers whose `cache_projects` include the job's `cache_project`.
- Leases expire after the requested `lease_ms`; expired leases are requeued until `max_attempts`, then marked failed.
- Completion is idempotent for the same result digest, rejects a different result after success, and rejects stale attempts, expired leases and cancelled jobs.
- Cancellation immediately marks queued/leased jobs cancelled; a working worker discovers this on its next lease renewal and kills its build.

HTTP endpoints: `GET /workers`, `POST /workers/register`, `POST /workers/{id}/heartbeat`, `POST /workers/{id}/lease`, `POST /jobs`, `GET /jobs/{id}`, `POST /jobs/{id}/cancel`, `POST /jobs/{id}/renew`, `POST /jobs/{id}/complete`, `POST /jobs/{id}/fail`.

## Cross-machine reproducibility

`lingopack verify-reproducibility <build-id>` normally rebuilds locally with a fresh cache. Add a coordinator and two distinct workers to run the same recorded source and reproducible flag on both machines and compare the immutable publish records:

```bash
lingopack verify-reproducibility <build-id> \
  --coordinator http://coordinator:8787 \
  --workers builder-1,builder-2 \
  --remote-project /srv/builds/my-app \
  --timeout-seconds 900 --json
```

Each worker builds in its own cache/state context and publishes its artifact digest, plan digest and build metadata. The command exits 0 only when both jobs succeed, both report an artifact digest (use a build with file artifact output), the artifact digests are identical and the plan digests match. The recorded build supplies the source path default (override with `--remote-project` when worker paths differ) and passes `--reproducible` when the original request set it. Builds are pinned to specific workers and never deduplicated across them.

## Current protocol boundaries

- Coordinator state is in memory and single-process; there is no persistence, leader election or scheduler-side artifact storage.
- The coordinator HTTP API is unauthenticated plain HTTP; do not expose it to an untrusted network. Put it behind TLS/mutual authentication or a private overlay/VPN.
- Workers must have matching source content at the configured path (or shared storage) and compatible toolchains/container images. Artifact digest equality is evidence only for the exact source, toolchain, backend and configuration used.
- Jobs execute `lingopack build <project> --json` with the job arguments; jobs are not sandboxed further by the coordinator.
