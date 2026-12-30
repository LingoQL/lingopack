# Distributed builds and verification

LingoPack ships a hardened, lease-based build coordinator and worker agent in the same `lingopack` binary. Authentication is required by default, transport can be TLS, and state can be persisted in PostgreSQL for restart recovery and multi-coordinator scheduling.

## Coordinator setup

```bash
export LINGOPACK_COORDINATOR_AUTH_SECRET="$(openssl rand -hex 32)"

# Persistent HA mode with TLS; omit --database-url for in-memory dev mode.
lingopack coordinator serve \
  --listen 0.0.0.0:8787 \
  --database-url postgres://lingopack:secret@db.internal:5432/lingopack \
  --tls-cert /etc/lingopack/coordinator.crt \
  --tls-key /etc/lingopack/coordinator.key \
  --quota-config /etc/lingopack/quotas.json

# Mint short-lived bearer tokens (HMAC-SHA256).
export WORKER_TOKEN="$(lingopack coordinator token worker --worker-id builder-1 --tenant acme --ttl-seconds 3600)"
export CLIENT_TOKEN="$(lingopack coordinator token client --tenant acme --ttl-seconds 900)"

# Run a worker on each build machine. Project path must exist there.
lingopack coordinator worker \
  --coordinator https://coordinator.internal:8787 \
  --ca-cert /etc/lingopack/coordinator-ca.pem \
  --token "$WORKER_TOKEN" \
  --worker-id builder-1 \
  --architecture x86_64 --cpu-millis 8000 --memory-mib 16384 --disk-mib 65536 \
  --max-concurrency 1 --cache-project my-app --lingopack /usr/local/bin/lingopack
```

Tokens are `lp1.<base64url-claims>.<base64url-HMAC-SHA256>` and bind role (`worker`, `client`, `admin`), subject, worker id or tenant, allowed tenants, allowed actions, issue/expiry time and jti. The server rejects missing, malformed, expired, tampered, cross-tenant and under-privileged requests with `401`/`403`. Token TTL is 1–86400 seconds (default 3600); the shared secret must be at least 16 bytes. Use `--single-use` for one-shot tokens whose jti replay is rejected through the shared backend. Tokens are bearer credentials; keep TTLs short and rotate the secret to invalidate outstanding tokens.

`--insecure-dev` disables authentication and permits plain HTTP for local tests only. Without it, the coordinator refuses to start without a secret, and refuses plain HTTP on non-loopback addresses. TLS uses rustls with the ring provider; clients verify the server against webpki roots or `--ca-cert` / `LINGOPACK_COORDINATOR_CA_CERT` (never disabled). TLS is server-side only (no mTLS client certificates).

## Lease fencing and publication

- Jobs carry `execution_id`, `idempotency_key`, `project_path`, arguments, architecture/resource requirements, optional `cache_project`/`target_worker`, `tenant_id`, `max_attempts` and optional `max_execution_ms`.
- Every lease grant increments a monotonically increasing `lease_generation` on the job and returns it with `worker_id` and `attempt`. Renew, complete and fail must present the matching `worker_id`, `attempt` and `lease_generation`; stale generations, expired leases and cancelled jobs return `409`.
- Expiry requeues jobs until `max_attempts`, then marks them failed. Old workers cannot publish after a replacement has started because the generation never repeats.
- Completion is idempotent only for the winning worker/attempt/generation with an identical `result_digest`; a conflicting result or later generation is rejected. Failure reports support retryable/non-retryable handling.
- Placement filters stale heartbeats, architecture, CPU/memory/disk budgets, concurrency, target pin, tenant authorization and quotas; it prefers workers advertising the job's warm `cache_project`.
- Workers renew leases while a build runs and kill the build subprocess if renewal fails (including cancellation or execution deadline). Each worker uses an isolated working directory. Current workers process one job at a time even if `max_concurrency` advertises more.

## Persistent PostgreSQL and HA

Set `--database-url` or `LINGOPACK_COORDINATOR_DATABASE_URL` to select PostgreSQL; the default in-memory backend is for development and tests. On startup the coordinator bootstrap-creates `lingopack_workers`, `lingopack_jobs`, `lingopack_used_jtis`, `lingopack_schema_migrations` under a session advisory lock.

Submit, lease acquisition, expiry requeue, completion and idempotency claims run in transactions with row locks and per-tenant advisory locks, so several coordinator processes can share one database without duplicate active leases. Coordinator restarts retain workers, jobs, attempts, lease generations and immutable results. Lease expiry is evaluated lazily on API calls (there is no background reaper).

**Limitation:** the PostgreSQL client currently uses `NoTls` (no database link TLS). Run PostgreSQL on a trusted private link, local socket, or TLS tunnel/VPN until database transport TLS is added.

## Tenant quotas, abuse controls and rate limits

`--quota-config` / `LINGOPACK_COORDINATOR_QUOTA_CONFIG` accepts JSON:

```json
{
  "default": {
    "max_queue_depth": 1024,
    "max_concurrent_jobs": 64,
    "max_cpu_millis": 64000,
    "max_memory_mib": 1048576,
    "max_disk_mib": 4194304,
    "max_execution_ms": 86400000
  },
  "tenants": { "acme": { "max_concurrent_jobs": 8, "max_queue_depth": 64 } },
  "rate_limit": { "max_requests": 600, "window_seconds": 60 }
}
```

Zero disables an individual limit. Submission enforces queue depth and per-job resource caps; leasing enforces per-tenant concurrent job count and aggregate active CPU/memory/disk; renew/complete fail a job whose elapsed lease time exceeds `max_execution_ms` with `429`. Fixed-window request rate limiting applies per token/tenant or worker identity (`--rate-limit-max` / `LINGOPACK_COORDINATOR_RATE_LIMIT_MAX`, `--rate-limit-window-seconds` / `LINGOPACK_COORDINATOR_RATE_LIMIT_WINDOW_SECONDS`); `/healthz` is exempt and 429 responses include `Retry-After`.

Error responses are `{"error":"...","code":"..."}` with codes `invalid_request` (400), `unauthorized` (401), `forbidden` (403), `not_found` (404), `conflict` (409), `payload_too_large` (413), `quota_exceeded`/`rate_limited` (429) and `internal_error` (500).

## Cross-machine reproducibility

Local `lingopack verify-reproducibility <build-id>` rebuilds with a fresh local cache. Distributed mode uses coordinator-pinned jobs on two distinct workers:

```bash
lingopack verify-reproducibility <build-id> \
  --coordinator https://coordinator.internal:8787 \
  --ca-cert /etc/lingopack/coordinator-ca.pem \
  --token "$CLIENT_TOKEN" \
  --workers builder-1,builder-2 \
  --remote-project /srv/builds/my-app \
  --timeout-seconds 900 --json
```

Both jobs must succeed and publish matching artifact digests and plan digests; a missing artifact digest or a worker failure/timeout fails the check. Workers must have matching source at the configured path (or shared storage) and compatible toolchains/images. The recorded build supplies the source path default and forwards `--reproducible` when originally set.

## Current limits

- Coordinator state in memory is single-process; use PostgreSQL for HA and restart recovery.
- Postgres lease selection evaluates non-terminal jobs/workers in memory per decision after locking; adequate for small/medium queues, not a high-throughput scheduler yet.
- Rate limiting and worker heartbeat expiry are per coordinator instance; token HMAC uses one symmetric secret without key IDs/rotation overlap.
- No artifact transfer service: workers must share access to artifacts or publish them to your store; the coordinator stores result metadata/digests.
- The coordinator schedules builds; it is not a sandbox itself. Workers must still run LingoPack with an appropriate hardened backend.
