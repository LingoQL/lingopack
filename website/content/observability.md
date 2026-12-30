# Build observability and tenant accounting

Every build execution and persisted build record now includes additive `telemetry` data with a stable schema version. Existing JSON without the field still deserializes with defaults.

## What is recorded

- Trace and span ids (deterministic per build id and plan digest), build start/finish timestamps and total duration.
- Measured timings for source snapshot, preparation, stage-key planning, stage execution, integrity checks, artifact export, cache preflight/lookup/restore/write, and per-stage wall time.
- Per-stage spans with stage id/kind/status/cache layer/cache key/backend, incremental-cache hit flag, and effective CPU/memory limits.
- Cache hit/miss counts, bytes restored/written, source snapshot bytes/files, artifact output bytes/files and container image size when available.
- Per-tenant accounting: `billed_cpu_millis_seconds`, `billed_memory_mib_seconds`, stage duration, disk usage, cache transfer, best-effort network egress allow/deny counts, and optional queue wait when the caller supplies `queued_at`.

CPU and memory billing is an explicitly documented approximation based on effective stage resource limits multiplied by measured stage duration, not per-process CPU/RSS sampling. Egress counts are derived from gateway audit file deltas where available; byte counts and non-allowlist networks are not fabricated.

## OpenTelemetry-compatible export

Set `LINGOPACK_OTEL_TRACES_FILE` and/or `LINGOPACK_OTEL_METRICS_FILE` to write OTLP JSON-compatible payloads (service name `lingopack`, root build span, snapshot/stage/export spans, and gauge metrics for durations, bytes, cache transfers, billing, queue wait and egress decisions). Export is disabled by default and best-effort: an I/O failure emits a warning event and never fails a build. Telemetry payloads exclude local paths, raw environment values, commands and secrets, and telemetry does not change cache keys or artifact outputs.
