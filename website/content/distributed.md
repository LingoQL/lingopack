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

Tokens are either `lp1.<base64url-claims>.<base64url-HMAC-SHA256>` (shared symmetric secret) or asymmetric `lp2.<base64url-claims>.<base64url-Ed25519-signature>`. The `lp2` mode separates the issuer from verifiers: mint with `lingopack coordinator token ... --signing-key-hex <64-hex>` (or `LINGOPACK_COORDINATOR_AUTH_SIGNING_KEY`), and start coordinators with only `--auth-public-key` / `LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY`, so a compromised verifier cannot mint credentials. Both formats bind role (`worker`, `client`, `admin`), subject, worker id or tenant, allowed tenants, allowed actions, issue/expiry time and jti. The server rejects missing, malformed, expired, tampered, cross-tenant and under-privileged requests with `401`/`403`. For zero-downtime rotation, `--auth-secret-previous` / `--auth-public-key-previous` (repeatable or comma-separated, env equivalents) accept previous keys alongside the current one; remove them after outstanding tokens expire. Token TTL is 1–86400 seconds (default 3600). Use `--single-use` for one-shot tokens whose jti replay is rejected through the shared backend. Tokens are bearer credentials; keep TTLs short and rotate the HMAC secret (or the Ed25519 issuer key) to invalidate outstanding tokens.

`--insecure-dev` disables authentication and permits plain HTTP for local tests only. Without it, the coordinator refuses to start without a secret, and refuses plain HTTP on non-loopback addresses. TLS uses rustls with the ring provider; clients verify the server against webpki roots or `--ca-cert` / `LINGOPACK_COORDINATOR_CA_CERT` (never disabled). TLS is server-side only (no mTLS client certificates).

## Lease fencing and publication

- Jobs carry `execution_id`, `idempotency_key`, `project_path`, arguments, architecture/resource requirements, optional `cache_project`/`target_worker`, `tenant_id`, `max_attempts` and optional `max_execution_ms`.
- Every lease grant increments a monotonically increasing `lease_generation` on the job and returns it with `worker_id` and `attempt`. Renew, complete and fail must present the matching `worker_id`, `attempt` and `lease_generation`; stale generations, expired leases and cancelled jobs return `409`.
- Expiry requeues jobs until `max_attempts`, then marks them failed. Old workers cannot publish after a replacement has started because the generation never repeats.
- Completion is idempotent only for the winning worker/attempt/generation with an identical `result_digest`; a conflicting result or later generation is rejected. Failure reports support retryable/non-retryable handling.
- Placement filters stale heartbeats, architecture, CPU/memory/disk budgets, concurrency, target pin, tenant authorization and quotas; it prefers workers advertising the job's warm `cache_project`.
- Workers renew leases while a build runs and kill the build subprocess if renewal fails (including cancellation or execution deadline). Each worker uses an isolated per-job working directory and processes up to `--max-concurrency` leased jobs concurrently, each with its own lease renewal and generation fence.

## Persistent PostgreSQL and HA

Set `--database-url` or `LINGOPACK_COORDINATOR_DATABASE_URL` to select PostgreSQL; the default in-memory backend is for development and tests. On startup the coordinator bootstrap-creates `lingopack_workers`, `lingopack_jobs`, `lingopack_used_jtis`, `lingopack_schema_migrations` under a session advisory lock.

Submit, lease acquisition, expiry requeue, completion and idempotency claims run in transactions with row locks and per-tenant advisory locks, so several coordinator processes can share one database without duplicate active leases. Coordinator restarts retain workers, jobs, attempts, lease generations and immutable results. A background reaper expires leases every `--reaper-interval-ms` / `LINGOPACK_COORDINATOR_REAPER_INTERVAL_MS` (default 5000 ms; `0` disables), bounding dead-worker recovery in addition to lazy expiry on API calls.

**Database transport:** PostgreSQL URLs support `sslmode=require`, `verify-ca` and `verify-full` through a native-tls connector using system roots plus an optional `--database-ca-cert`/`LINGOPACK_COORDINATOR_DATABASE_CA_CERT` bundle, with hostname verification always enabled (`verify-ca` is intentionally stricter than libpq). `disable`/absent keeps the `NoTls` path, which fails closed for non-local hosts unless `--allow-insecure-database` / `LINGOPACK_COORDINATOR_ALLOW_INSECURE_DATABASE=1` is set; `prefer`/`allow` and unknown modes are rejected at startup. `tests/coordinator/chaos_smoke.sh` additionally kills a coordinator mid-lease and proves replacement leases, fencing and full-restart result persistence.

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

Zero disables an individual limit. Submission enforces queue depth and per-job resource caps; leasing enforces per-tenant concurrent job count and aggregate active CPU/memory/disk; renew/complete fail a job whose elapsed lease time exceeds `max_execution_ms` with `429`. Fixed-window request rate limiting applies per token/tenant or worker identity (`--rate-limit-max` / `LINGOPACK_COORDINATOR_RATE_LIMIT_MAX`, `--rate-limit-window-seconds` / `LINGOPACK_COORDINATOR_RATE_LIMIT_WINDOW_SECONDS`). With the PostgreSQL backend the limits are enforced cluster-wide through an atomic per-key window table; with the in-memory backend they are per instance. `/healthz` is exempt and 429 responses include `Retry-After`.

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
- Rate limiting is shared cluster-wide only in Postgres mode (in-memory mode remains per instance); use the `lp2` Ed25519 mode to separate minting from verification. Single-host chaos scripts cover kill-mid-lease fencing, SIGSTOP partitions, crafted token clock skew, rotation overlap and controlled-clock lease skew; real cross-host network partition and clock-skew testing still needs a multi-host environment.
- No artifact transfer service: workers must share access to artifacts or publish them to your store; the coordinator stores result metadata/digests.
- The coordinator schedules builds; it is not a sandbox itself. Workers must still run LingoPack with an appropriate hardened backend.
