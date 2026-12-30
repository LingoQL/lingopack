//! Build observability, per-tenant accounting, and optional OTLP JSON export.
//!
//! Everything in this module is best-effort: telemetry is additive metadata and
//! must never change cache keys, build outputs, or make a successful build fail.
//! No source/output paths, secret values, raw environment variables, or commands
//! are stored here; only hashes, counters, durations, and identifiers that are
//! explicitly part of the accounting contract are included.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use lingopack_artifacts::ExportResult;
use lingopack_core::model::{BackendKind, NetworkPolicy, StageKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Version of the `BuildTelemetry` schema. `0` means telemetry was absent
/// (for example a legacy `BuildRecord` deserialized without the field).
pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;

/// Enables OTLP JSON trace export to a file. Disabled when unset or empty.
pub const OTEL_TRACES_FILE_ENV: &str = "LINGOPACK_OTEL_TRACES_FILE";
/// Enables OTLP JSON metrics export to a file. Disabled when unset or empty.
pub const OTEL_METRICS_FILE_ENV: &str = "LINGOPACK_OTEL_METRICS_FILE";

pub const OTEL_SERVICE_NAME: &str = "lingopack";
pub const OTEL_SCOPE_NAME: &str = "lingopack.executor";

// ---------------------------------------------------------------------------
// Core telemetry structures
// ---------------------------------------------------------------------------

/// Per-build observability and accounting summary attached to `BuildExecution`
/// and persisted in `BuildRecord`.
///
/// All durations are measured with `Instant` around the existing executor
/// phases; `planning_duration_ms` is optional because planning happens before
/// the executor is invoked and is only reported when the caller supplies it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct BuildTelemetry {
    #[serde(default)]
    pub schema_version: u32,
    /// W3C trace-context compatible 128-bit trace id (32 lowercase hex chars).
    /// Deterministic for a given build id + plan digest so retried records of
    /// the same build correlate to the same trace.
    #[serde(default)]
    pub trace_id: String,
    /// Root build span id (16 lowercase hex chars).
    #[serde(default)]
    pub span_id: String,
    #[serde(default)]
    pub build_id: String,
    #[serde(default)]
    pub backend: BackendKind,
    #[serde(default)]
    pub build_confirmation: bool,
    #[serde(default)]
    pub plan_digest: String,
    #[serde(default)]
    pub source_digest: String,
    #[serde(default)]
    pub started_at_unix_ms: u64,
    #[serde(default)]
    pub finished_at_unix_ms: u64,
    /// Total measured executor wall time through artifact export.
    #[serde(default)]
    pub total_duration_ms: u64,
    /// `plan_build` + policy evaluation time, when supplied by the caller via
    /// `ExecuteOptions::planning_duration_ms`. Never estimated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planning_duration_ms: Option<u64>,
    /// Executor pre-stage preparation time excluding the source snapshot.
    #[serde(default)]
    pub preparation_duration_ms: u64,
    /// Time spent copying and/or scanning the source snapshot.
    #[serde(default)]
    pub snapshot_duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_start_offset_ms: Option<u64>,
    /// Time spent deriving stage cache keys from the plan and source manifest.
    #[serde(default)]
    pub stage_planning_duration_ms: u64,
    /// Wall time of the stage execution phase (0 when every stage was served
    /// by a fast path).
    #[serde(default)]
    pub stage_duration_ms: u64,
    #[serde(default)]
    pub stage_layers: u64,
    #[serde(default)]
    pub stage_max_concurrency: u64,
    /// Time spent re-verifying source inputs after stage execution.
    #[serde(default)]
    pub integrity_check_duration_ms: u64,
    /// Wall time of the artifact/container export phase.
    #[serde(default)]
    pub export_duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_start_offset_ms: Option<u64>,
    #[serde(default)]
    pub cache: CacheTelemetry,
    #[serde(default)]
    pub stages: Vec<StageSpan>,
    #[serde(default)]
    pub accounting: TenantAccounting,
}

/// Aggregate cache timing for a build. Timings come from `Instant` measured
/// around the existing cache lookup/write calls; cache behavior is unchanged.
///
/// A cache lookup and its restore are the same call in the cache crate, so for
/// a hit `restore_duration_ms` is the lookup time attributed to the restore and
/// is a subset of `lookup_duration_ms`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheTelemetry {
    #[serde(default)]
    pub lookup_duration_ms: u64,
    #[serde(default)]
    pub restore_duration_ms: u64,
    #[serde(default)]
    pub write_duration_ms: u64,
    /// Time spent in fast-path `has_valid_entry` preflight checks.
    #[serde(default)]
    pub preflight_duration_ms: u64,
    #[serde(default)]
    pub preflight_entries: u64,
    #[serde(default)]
    pub hits: u64,
    #[serde(default)]
    pub misses: u64,
}

/// One stage execution span. `duration_ms`, `status`, `cache` and `backend`
/// mirror the corresponding `StageResult`; `kind` is the plan stage kind.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StageSpan {
    #[serde(default)]
    pub span_id: String,
    #[serde(default)]
    pub stage_id: String,
    #[serde(default)]
    pub kind: StageKind,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub cache: String,
    /// Cache layer that served a full-stage hit: `l1`, `l2`, `remote`, or
    /// `builder`. Absent for misses, bypasses, and disabled caching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_layer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    /// Milliseconds between the build's `Instant` origin and this stage start.
    #[serde(default)]
    pub start_offset_ms: u64,
    /// Time spent in cache lookup calls for this stage (primary and
    /// incremental). For a hit this includes the restore.
    #[serde(default)]
    pub cache_lookup_ms: u64,
    /// Portion of `cache_lookup_ms` spent restoring a hit.
    #[serde(default)]
    pub cache_restore_ms: u64,
    /// Time spent writing cache entries (incremental and stage).
    #[serde(default)]
    pub cache_write_ms: u64,
    #[serde(default)]
    pub incremental_cache_hit: bool,
    /// Effective per-stage CPU/memory limits used for billing (after the
    /// per-layer concurrency division). 0 for spans synthesized by a fast path
    /// only if limits were not applied, otherwise the layer allocation.
    #[serde(default)]
    pub effective_cpu_millis: u32,
    #[serde(default)]
    pub effective_memory_mib: u64,
}

/// Billed usage derived from stage spans. The executor does not sample actual
/// process CPU or RSS; billing approximates usage as the effective quota
/// (`effective_cpu_millis` / `effective_memory_mib`) held for the full measured
/// stage wall-clock duration. Values are rounded up to whole units.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BilledUsage {
    pub cpu_millis_seconds: u64,
    pub memory_mib_seconds: u64,
    pub stage_duration_ms: u64,
}

/// Compute billed usage from stage spans.
///
/// - `cpu_millis_seconds = ceil(sum(duration_ms * effective_cpu_millis) / 1000)`
/// - `memory_mib_seconds = ceil(sum(duration_ms * effective_memory_mib) / 1000)`
///
/// These are millicore-seconds and MiB-seconds. Duration includes cache
/// lookup/restore/write for executed stages; fast-path hits are recorded with
/// `duration_ms = 0` by the existing executor and therefore bill 0.
pub fn billed_usage(stage_spans: &[StageSpan]) -> BilledUsage {
    let mut cpu_numerator: u128 = 0;
    let mut memory_numerator: u128 = 0;
    let mut stage_duration_ms: u64 = 0;
    for span in stage_spans {
        cpu_numerator += span.duration_ms as u128 * span.effective_cpu_millis as u128;
        memory_numerator += span.duration_ms as u128 * span.effective_memory_mib as u128;
        stage_duration_ms = stage_duration_ms.saturating_add(span.duration_ms);
    }
    let ceil_div_1000 = |numerator: u128| -> u64 {
        let value = numerator.saturating_add(999) / 1000;
        value.min(u64::MAX as u128) as u64
    };
    BilledUsage {
        cpu_millis_seconds: ceil_div_1000(cpu_numerator),
        memory_mib_seconds: ceil_div_1000(memory_numerator),
        stage_duration_ms,
    }
}

/// Per-tenant accounting summary. All values are derived from measured stage
/// durations, effective resource limits, and existing cache/export results.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantAccounting {
    #[serde(default)]
    pub tenant_id: String,
    /// Cache namespace (`ns-<hash>`) for the tenant identity, when a cache was
    /// opened for this build. This is a hash, never a filesystem path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Billed CPU: millicore-seconds, see [`billed_usage`] for the approximation.
    #[serde(default)]
    pub billed_cpu_millis_seconds: u64,
    /// Billed memory: MiB-seconds, see [`billed_usage`] for the approximation.
    #[serde(default)]
    pub billed_memory_mib_seconds: u64,
    #[serde(default)]
    pub billed_stage_duration_ms: u64,
    #[serde(default)]
    pub disk: DiskAccounting,
    #[serde(default)]
    pub cache: CacheAccounting,
    #[serde(default, skip_serializing_if = "NetworkAccounting::is_empty")]
    pub network: NetworkAccounting,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskAccounting {
    /// Bytes in the verified source snapshot manifest.
    #[serde(default)]
    pub source_snapshot_bytes: u64,
    #[serde(default)]
    pub source_snapshot_files: u64,
    /// True when the source snapshot was copied into the private workspace;
    /// false for a scan-only confirmation fast path.
    #[serde(default)]
    pub snapshot_materialized: bool,
    /// Artifact payload bytes, read from the exporter's own `build.json`
    /// (`artifact.total_bytes`) or, if unavailable, the primary artifact size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_output_files: Option<u64>,
    /// Container image size when the backend reports it (Docker image inspect).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image_bytes: Option<u64>,
}

/// Cache byte accounting from the existing `CacheSummary` fields
/// (`bytes_restored`, `bytes_stored`). Incremental-cache restores are not part
/// of that summary and are therefore not included here.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheAccounting {
    #[serde(default)]
    pub bytes_restored: u64,
    #[serde(default)]
    pub bytes_written: u64,
}

/// Best-effort gateway egress accounting. `None` means the value was not
/// observable (for example no gateway audit file was present, or the build did
/// not use the Docker allowlist gateway). The gateway audit records counts but
/// not byte totals, so byte fields stay `None`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkAccounting {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_allowed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_denied: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_allowed_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_denied_bytes: Option<u64>,
}

impl NetworkAccounting {
    pub fn is_empty(&self) -> bool {
        self.egress_allowed.is_none()
            && self.egress_denied.is_none()
            && self.egress_allowed_bytes.is_none()
            && self.egress_denied_bytes.is_none()
    }
}

// ---------------------------------------------------------------------------
// Deterministic trace context
// ---------------------------------------------------------------------------

/// Derive a deterministic trace id + root span id from the build id and plan
/// digest. Uses UUID v5 so an explicit build id retried with the same plan
/// yields the same trace, while the default random build id yields a fresh
/// trace per build. Both values are W3C/OTLP shaped.
pub fn build_trace_context(build_id: &str, plan_digest: &str) -> (String, String) {
    let trace = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("lingopack.build.trace.v1:{build_id}:{plan_digest}").as_bytes(),
    );
    let trace_id = trace.simple().to_string();
    let span_id = derive_span_id(&trace_id, "root");
    (trace_id, span_id)
}

/// Derive a 16-hex-character W3C span id scoped to a trace and span key.
pub fn derive_span_id(trace_id: &str, span_key: &str) -> String {
    let uuid = Uuid::new_v5(
        &Uuid::NAMESPACE_OID,
        format!("lingopack.build.span.v1:{trace_id}:{span_key}").as_bytes(),
    );
    uuid.simple().to_string()[..16].to_string()
}

// ---------------------------------------------------------------------------
// Optional OTLP JSON exporter
// ---------------------------------------------------------------------------

/// File destinations for the optional OTLP JSON exporter. Both are disabled by
/// default; they are populated only from `LINGOPACK_OTEL_TRACES_FILE` and
/// `LINGOPACK_OTEL_METRICS_FILE` (empty values are ignored).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtelExporterConfig {
    pub traces_file: Option<PathBuf>,
    pub metrics_file: Option<PathBuf>,
}

impl OtelExporterConfig {
    /// Read the exporter configuration from the process environment. The
    /// exporter is disabled unless at least one non-empty file variable is set.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Self {
        let path = |value: Option<String>| {
            value
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Self {
            traces_file: path(lookup(OTEL_TRACES_FILE_ENV)),
            metrics_file: path(lookup(OTEL_METRICS_FILE_ENV)),
        }
    }

    pub fn enabled(&self) -> bool {
        self.traces_file.is_some() || self.metrics_file.is_some()
    }
}

/// Result of a best-effort exporter attempt. Contains no paths so it is safe
/// to log or embed in events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtelExportOutcome {
    pub enabled: bool,
    pub traces_written: bool,
    pub metrics_written: bool,
    pub errors: u32,
}

/// Export OTLP/HTTP JSON-shaped trace + metric documents to the configured
/// files. Best-effort: never panics, never propagates I/O or serialization
/// errors, and only runs when `config.enabled()` is true. Returns the outcome
/// so the caller can log a warning without failing the build.
pub fn export_otel_telemetry(
    telemetry: &BuildTelemetry,
    config: &OtelExporterConfig,
) -> OtelExportOutcome {
    let mut outcome = OtelExportOutcome {
        enabled: config.enabled(),
        ..OtelExportOutcome::default()
    };
    if !outcome.enabled {
        return outcome;
    }
    if let Some(path) = &config.traces_file {
        match serde_json::to_vec(&otlp_trace_request(telemetry)) {
            Ok(bytes) => {
                if write_telemetry_file(path, &bytes) {
                    outcome.traces_written = true;
                } else {
                    outcome.errors += 1;
                }
            }
            Err(_) => outcome.errors += 1,
        }
    }
    if let Some(path) = &config.metrics_file {
        match serde_json::to_vec(&otlp_metrics_request(telemetry)) {
            Ok(bytes) => {
                if write_telemetry_file(path, &bytes) {
                    outcome.metrics_written = true;
                } else {
                    outcome.errors += 1;
                }
            }
            Err(_) => outcome.errors += 1,
        }
    }
    outcome
}

/// Read the env-controlled exporter config and export when enabled. Disabled
/// by default; safe to call unconditionally at the end of a build.
pub fn export_otel_telemetry_from_env(telemetry: &BuildTelemetry) -> OtelExportOutcome {
    let config = OtelExporterConfig::from_env();
    export_otel_telemetry(telemetry, &config)
}

fn write_telemetry_file(path: &Path, bytes: &[u8]) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if !parent.as_os_str().is_empty() && fs::create_dir_all(parent).is_err() {
        return false;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("telemetry.json");
    let tmp = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    if fs::write(&tmp, bytes).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        // On platforms where rename over an existing file is rejected, fall
        // back to a direct write. Still best-effort and non-fatal.
        return fs::write(path, bytes).is_ok();
    }
    true
}

fn otel_str(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

fn otel_bool(key: &str, value: bool) -> Value {
    json!({"key": key, "value": {"boolValue": value}})
}

fn otel_int(key: &str, value: u64) -> Value {
    json!({"key": key, "value": {"intValue": value.to_string()}})
}

fn stage_kind_str(kind: StageKind) -> &'static str {
    match kind {
        StageKind::Prepare => "prepare",
        StageKind::Install => "install",
        StageKind::Build => "build",
        StageKind::Finalize => "finalize",
    }
}

fn resource_attributes(telemetry: &BuildTelemetry) -> Vec<Value> {
    let mut attributes = vec![
        otel_str("service.name", OTEL_SERVICE_NAME),
        otel_str("service.version", env!("CARGO_PKG_VERSION")),
        otel_str("telemetry.sdk.name", "lingopack"),
        otel_str("telemetry.sdk.language", "rust"),
        otel_str("telemetry.sdk.version", env!("CARGO_PKG_VERSION")),
    ];
    if !telemetry.accounting.tenant_id.is_empty() {
        attributes.push(otel_str(
            "lingopack.tenant.id",
            &telemetry.accounting.tenant_id,
        ));
    }
    if let Some(namespace) = &telemetry.accounting.namespace {
        attributes.push(otel_str("lingopack.cache.namespace", namespace));
    }
    attributes
}

fn build_span_attributes(telemetry: &BuildTelemetry) -> Vec<Value> {
    let mut attributes = vec![
        otel_str("lingopack.build.id", &telemetry.build_id),
        otel_str("lingopack.backend", telemetry.backend.as_str()),
        otel_bool("lingopack.build.confirmation", telemetry.build_confirmation),
        otel_str("lingopack.plan.digest", &telemetry.plan_digest),
        otel_str("lingopack.source.digest", &telemetry.source_digest),
        otel_int("lingopack.stage.count", telemetry.stages.len() as u64),
        otel_int("lingopack.stage.layers", telemetry.stage_layers),
        otel_int(
            "lingopack.stage.max_concurrency",
            telemetry.stage_max_concurrency,
        ),
        otel_int("lingopack.duration_ms", telemetry.total_duration_ms),
        otel_int(
            "lingopack.snapshot.duration_ms",
            telemetry.snapshot_duration_ms,
        ),
        otel_int("lingopack.export.duration_ms", telemetry.export_duration_ms),
        otel_int(
            "lingopack.cache.lookup.duration_ms",
            telemetry.cache.lookup_duration_ms,
        ),
        otel_int(
            "lingopack.cache.restore.duration_ms",
            telemetry.cache.restore_duration_ms,
        ),
        otel_int(
            "lingopack.cache.write.duration_ms",
            telemetry.cache.write_duration_ms,
        ),
        otel_int(
            "lingopack.cache.preflight.duration_ms",
            telemetry.cache.preflight_duration_ms,
        ),
        otel_int("lingopack.cache.hits", telemetry.cache.hits),
        otel_int("lingopack.cache.misses", telemetry.cache.misses),
        otel_int(
            "lingopack.billing.cpu_millis_seconds",
            telemetry.accounting.billed_cpu_millis_seconds,
        ),
        otel_int(
            "lingopack.billing.memory_mib_seconds",
            telemetry.accounting.billed_memory_mib_seconds,
        ),
        otel_int(
            "lingopack.disk.source_snapshot_bytes",
            telemetry.accounting.disk.source_snapshot_bytes,
        ),
    ];
    if let Some(bytes) = telemetry.accounting.disk.artifact_output_bytes {
        attributes.push(otel_int("lingopack.disk.artifact_output_bytes", bytes));
    }
    if let Some(bytes) = telemetry.accounting.disk.container_image_bytes {
        attributes.push(otel_int("lingopack.disk.container_image_bytes", bytes));
    }
    if let Some(wait) = telemetry.accounting.queue_wait_ms {
        attributes.push(otel_int("lingopack.queue_wait_ms", wait));
    }
    attributes
}

fn stage_span_attributes(span: &StageSpan) -> Vec<Value> {
    let mut attributes = vec![
        otel_str("lingopack.stage.id", &span.stage_id),
        otel_str("lingopack.stage.kind", stage_kind_str(span.kind)),
        otel_str("lingopack.stage.status", &span.status),
        otel_str("lingopack.stage.cache", &span.cache),
        otel_int("lingopack.stage.duration_ms", span.duration_ms),
        otel_int("lingopack.stage.cache_lookup_ms", span.cache_lookup_ms),
        otel_int("lingopack.stage.cache_restore_ms", span.cache_restore_ms),
        otel_int("lingopack.stage.cache_write_ms", span.cache_write_ms),
        otel_int(
            "lingopack.stage.effective_cpu_millis",
            span.effective_cpu_millis as u64,
        ),
        otel_int(
            "lingopack.stage.effective_memory_mib",
            span.effective_memory_mib,
        ),
    ];
    if let Some(layer) = &span.cache_layer {
        attributes.push(otel_str("lingopack.stage.cache_layer", layer));
    }
    if let Some(backend) = span.backend {
        attributes.push(otel_str("lingopack.stage.backend", backend.as_str()));
    }
    if span.incremental_cache_hit {
        attributes.push(otel_bool("lingopack.stage.incremental_cache_hit", true));
    }
    attributes
}

#[allow(clippy::too_many_arguments)]
fn otel_span(
    trace_id: &str,
    span_id: &str,
    parent_span_id: Option<&str>,
    name: &str,
    start_unix_ms: u64,
    duration_ms: u64,
    attributes: Vec<Value>,
    ok: bool,
) -> Value {
    let start_nanos = start_unix_ms.saturating_mul(1_000_000);
    let end_nanos = start_nanos.saturating_add(duration_ms.saturating_mul(1_000_000));
    let mut span = json!({
        "traceId": trace_id,
        "spanId": span_id,
        "name": name,
        "kind": 1,
        "startTimeUnixNano": start_nanos.to_string(),
        "endTimeUnixNano": end_nanos.to_string(),
        "attributes": attributes,
        "status": {"code": if ok { 1 } else { 2 }},
    });
    if let Some(parent) = parent_span_id {
        span["parentSpanId"] = Value::String(parent.to_string());
    }
    span
}

/// Build an OTLP/HTTP JSON `ExportTraceServiceRequest` document.
///
/// The document is OTLP JSON-compatible (camelCase fields, `traceId`/`spanId`
/// hex, string-encoded 64-bit timestamps, `stringValue` attributes, status
/// codes) and contains only fields from `BuildTelemetry` — never paths,
/// commands, environment values, or secrets.
pub fn otlp_trace_request(telemetry: &BuildTelemetry) -> Value {
    let start = telemetry.started_at_unix_ms;
    let build_ok = telemetry
        .stages
        .iter()
        .all(|span| span.status == "succeeded");
    let mut spans = vec![otel_span(
        &telemetry.trace_id,
        &telemetry.span_id,
        None,
        "lingopack.build",
        start,
        telemetry.total_duration_ms,
        build_span_attributes(telemetry),
        build_ok,
    )];
    if telemetry.snapshot_duration_ms > 0 {
        spans.push(otel_span(
            &telemetry.trace_id,
            &derive_span_id(&telemetry.trace_id, "snapshot"),
            Some(&telemetry.span_id),
            "lingopack.snapshot",
            start.saturating_add(telemetry.snapshot_start_offset_ms.unwrap_or(0)),
            telemetry.snapshot_duration_ms,
            vec![
                otel_int(
                    "lingopack.disk.source_snapshot_bytes",
                    telemetry.accounting.disk.source_snapshot_bytes,
                ),
                otel_bool(
                    "lingopack.snapshot.materialized",
                    telemetry.accounting.disk.snapshot_materialized,
                ),
            ],
            true,
        ));
    }
    for stage in &telemetry.stages {
        let span_id = if stage.span_id.is_empty() {
            derive_span_id(&telemetry.trace_id, &format!("stage:{}", stage.stage_id))
        } else {
            stage.span_id.clone()
        };
        spans.push(otel_span(
            &telemetry.trace_id,
            &span_id,
            Some(&telemetry.span_id),
            "lingopack.stage",
            start.saturating_add(stage.start_offset_ms),
            stage.duration_ms,
            stage_span_attributes(stage),
            stage.status == "succeeded",
        ));
    }
    if telemetry.export_duration_ms > 0 {
        spans.push(otel_span(
            &telemetry.trace_id,
            &derive_span_id(&telemetry.trace_id, "export"),
            Some(&telemetry.span_id),
            "lingopack.export",
            start.saturating_add(telemetry.export_start_offset_ms.unwrap_or(0)),
            telemetry.export_duration_ms,
            vec![otel_int(
                "lingopack.export.duration_ms",
                telemetry.export_duration_ms,
            )],
            true,
        ));
    }
    json!({
        "resourceSpans": [{
            "resource": {"attributes": resource_attributes(telemetry)},
            "scopeSpans": [{
                "scope": {
                    "name": OTEL_SCOPE_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "spans": spans,
            }],
        }],
    })
}

fn gauge_metric(name: &str, description: &str, unit: &str, data_points: Vec<Value>) -> Value {
    json!({
        "name": name,
        "description": description,
        "unit": unit,
        "gauge": {"dataPoints": data_points},
    })
}

fn gauge_point(time_unix_nano: &str, value: f64, attributes: Vec<Value>) -> Value {
    json!({
        "timeUnixNano": time_unix_nano,
        "asDouble": value,
        "attributes": attributes,
    })
}

/// Build an OTLP/HTTP JSON `ExportMetricsServiceRequest` document with numeric
/// gauge data points for durations, counters, and tenant accounting.
pub fn otlp_metrics_request(telemetry: &BuildTelemetry) -> Value {
    let end_ms = telemetry
        .started_at_unix_ms
        .saturating_add(telemetry.total_duration_ms);
    let time_ns = end_ms.saturating_mul(1_000_000).to_string();
    let mut metrics: Vec<Value> = Vec::new();
    let mut push = |name: &str, description: &str, unit: &str, value: u64| {
        metrics.push(gauge_metric(
            name,
            description,
            unit,
            vec![gauge_point(&time_ns, value as f64, Vec::new())],
        ));
    };
    push(
        "lingopack.build.duration",
        "Total executor wall time through export.",
        "ms",
        telemetry.total_duration_ms,
    );
    push(
        "lingopack.build.stages",
        "Number of stage spans recorded.",
        "1",
        telemetry.stages.len() as u64,
    );
    push(
        "lingopack.build.snapshot.duration",
        "Source snapshot/scan duration.",
        "ms",
        telemetry.snapshot_duration_ms,
    );
    push(
        "lingopack.build.export.duration",
        "Artifact/container export duration.",
        "ms",
        telemetry.export_duration_ms,
    );
    push(
        "lingopack.build.cache.lookup.duration",
        "Aggregate stage cache lookup duration.",
        "ms",
        telemetry.cache.lookup_duration_ms,
    );
    push(
        "lingopack.build.cache.restore.duration",
        "Aggregate cache restore duration (subset of lookup).",
        "ms",
        telemetry.cache.restore_duration_ms,
    );
    push(
        "lingopack.build.cache.write.duration",
        "Aggregate cache write duration.",
        "ms",
        telemetry.cache.write_duration_ms,
    );
    push(
        "lingopack.build.cache.preflight.duration",
        "Fast-path cache preflight duration.",
        "ms",
        telemetry.cache.preflight_duration_ms,
    );
    push(
        "lingopack.build.cache.hits",
        "Cache hits reported by the existing cache summary.",
        "1",
        telemetry.cache.hits,
    );
    push(
        "lingopack.build.cache.misses",
        "Cache misses reported by the existing cache summary.",
        "1",
        telemetry.cache.misses,
    );
    push(
        "lingopack.billing.cpu_millis_seconds",
        "Billed millicore-seconds (effective CPU limit x stage wall time).",
        "mCPU.s",
        telemetry.accounting.billed_cpu_millis_seconds,
    );
    push(
        "lingopack.billing.memory_mib_seconds",
        "Billed MiB-seconds (effective memory limit x stage wall time).",
        "MiBy.s",
        telemetry.accounting.billed_memory_mib_seconds,
    );
    push(
        "lingopack.disk.source_snapshot_bytes",
        "Bytes in the verified source snapshot.",
        "By",
        telemetry.accounting.disk.source_snapshot_bytes,
    );
    push(
        "lingopack.cache.bytes_restored",
        "Cache bytes restored from the existing cache summary.",
        "By",
        telemetry.accounting.cache.bytes_restored,
    );
    push(
        "lingopack.cache.bytes_written",
        "Cache bytes written from the existing cache summary.",
        "By",
        telemetry.accounting.cache.bytes_written,
    );
    if let Some(bytes) = telemetry.accounting.disk.artifact_output_bytes {
        push(
            "lingopack.disk.artifact_output_bytes",
            "Exported artifact payload bytes.",
            "By",
            bytes,
        );
    }
    if let Some(wait) = telemetry.accounting.queue_wait_ms {
        push(
            "lingopack.queue.wait",
            "Measured queue wait before executor start.",
            "ms",
            wait,
        );
    }
    if let Some(allowed) = telemetry.accounting.network.egress_allowed {
        push(
            "lingopack.network.egress_allowed",
            "Egress requests allowed by the gateway audit (best effort).",
            "1",
            allowed,
        );
    }
    if let Some(denied) = telemetry.accounting.network.egress_denied {
        push(
            "lingopack.network.egress_denied",
            "Egress requests denied by the gateway audit (best effort).",
            "1",
            denied,
        );
    }

    push(
        "lingopack.build.preparation.duration",
        "Executor pre-stage preparation duration excluding the source snapshot.",
        "ms",
        telemetry.preparation_duration_ms,
    );
    push(
        "lingopack.build.stage.planning.duration",
        "Stage cache-key planning duration.",
        "ms",
        telemetry.stage_planning_duration_ms,
    );
    push(
        "lingopack.build.integrity_check.duration",
        "Post-stage source integrity check duration.",
        "ms",
        telemetry.integrity_check_duration_ms,
    );
    push(
        "lingopack.build.stage.layers",
        "Number of execution layers in the plan.",
        "1",
        telemetry.stage_layers,
    );
    push(
        "lingopack.build.stage.max_concurrency",
        "Highest stage concurrency used by the executor.",
        "1",
        telemetry.stage_max_concurrency,
    );
    if let Some(planning) = telemetry.planning_duration_ms {
        push(
            "lingopack.build.planning.duration",
            "Caller-reported build planning duration.",
            "ms",
            planning,
        );
    }

    let stage_points: Vec<Value> = telemetry
        .stages
        .iter()
        .map(|span| {
            let mut attributes = vec![
                otel_str("lingopack.stage.id", &span.stage_id),
                otel_str("lingopack.stage.kind", stage_kind_str(span.kind)),
                otel_str("lingopack.stage.status", &span.status),
                otel_str("lingopack.stage.cache", &span.cache),
            ];
            if let Some(backend) = span.backend {
                attributes.push(otel_str("lingopack.stage.backend", backend.as_str()));
            }
            gauge_point(&time_ns, span.duration_ms as f64, attributes)
        })
        .collect();
    metrics.push(gauge_metric(
        "lingopack.build.stage.duration",
        "Per-stage wall-clock duration.",
        "ms",
        stage_points,
    ));

    json!({
        "resourceMetrics": [{
            "resource": {"attributes": resource_attributes(telemetry)},
            "scopeMetrics": [{
                "scope": {
                    "name": OTEL_SCOPE_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "metrics": metrics,
            }],
        }],
    })
}

// ---------------------------------------------------------------------------
// Best-effort gateway egress observer
// ---------------------------------------------------------------------------

/// Tracks bytes appended to the state-dir egress gateway audit during one
/// build. Only counts `action: allow` / `deny` records; hosts, paths, and any
/// other fields are never copied into telemetry.
pub(crate) struct EgressAuditObserver {
    active: bool,
    path: Option<PathBuf>,
    start_len: Option<u64>,
}

impl EgressAuditObserver {
    pub(crate) fn disabled() -> Self {
        Self {
            active: false,
            path: None,
            start_len: None,
        }
    }

    pub(crate) fn new(state_dir: &Path, active: bool) -> Self {
        if !active {
            return Self::disabled();
        }
        let path = state_dir.join("egress-audit").join("egress-audit.jsonl");
        let start_len = fs::metadata(&path).ok().map(|meta| meta.len());
        Self {
            active: true,
            path: Some(path),
            start_len,
        }
    }

    /// Read only the audit records appended since the observer was created.
    pub(crate) fn finish(self) -> NetworkAccounting {
        if !self.active {
            return NetworkAccounting::default();
        }
        let Some(path) = self.path.as_deref() else {
            return NetworkAccounting::default();
        };
        let Some((allowed, denied)) = read_audit_delta(path, self.start_len) else {
            return NetworkAccounting::default();
        };
        NetworkAccounting {
            egress_allowed: Some(allowed),
            egress_denied: Some(denied),
            egress_allowed_bytes: None,
            egress_denied_bytes: None,
        }
    }
}

/// True only for the combination that creates the allowlist gateway: Docker
/// backend with an allowlist network policy. Other backends fail closed and
/// never write gateway audit records.
pub(crate) fn egress_audit_applicable(backend: BackendKind, network: &NetworkPolicy) -> bool {
    backend == BackendKind::Docker && matches!(network, NetworkPolicy::Allowlist(_))
}

fn read_audit_delta(path: &Path, start_len: Option<u64>) -> Option<(u64, u64)> {
    let metadata = fs::metadata(path).ok()?;
    let end_len = metadata.len();
    let start = match start_len {
        Some(start) if start <= end_len => start,
        _ => 0,
    };
    let bytes = fs::read(path).ok()?;
    let start = (start as usize).min(bytes.len());
    let text = String::from_utf8_lossy(&bytes[start..]);
    let mut allowed = 0u64;
    let mut denied = 0u64;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            // Ignore a partial line from a concurrent writer.
            continue;
        };
        match value.get("action").and_then(Value::as_str) {
            Some("allow") => allowed += 1,
            Some("deny") => denied += 1,
            _ => {}
        }
    }
    Some((allowed, denied))
}

// ---------------------------------------------------------------------------
// Export-derived disk accounting helpers
// ---------------------------------------------------------------------------

/// Extract artifact payload bytes/files and container image bytes from the
/// existing export result. Never fails; missing/unreadable metadata yields
/// `None` (never a fabricated number).
pub(crate) fn artifact_output_accounting(
    export: &ExportResult,
) -> (Option<u64>, Option<u64>, Option<u64>) {
    let mut bytes = None;
    let mut files = None;
    if let Some(metadata_dir) = &export.metadata_dir {
        if let Ok(raw) = fs::read(metadata_dir.join("build.json")) {
            if let Ok(document) = serde_json::from_slice::<Value>(&raw) {
                bytes = document
                    .get("artifact")
                    .and_then(|artifact| artifact.get("total_bytes"))
                    .and_then(Value::as_u64);
                files = document
                    .get("artifact")
                    .and_then(|artifact| artifact.get("file_count"))
                    .and_then(Value::as_u64);
            }
        }
    }
    if bytes.is_none() {
        bytes = export
            .primary_artifact
            .as_ref()
            .map(|artifact| artifact.size);
    }
    let image_bytes = export.image.as_ref().and_then(|image| image.size_bytes);
    (bytes, files, image_bytes)
}

// ---------------------------------------------------------------------------
// Executor-internal collectors
// ---------------------------------------------------------------------------

/// Shared per-build collector for stage spans written by `execute_one_stage`.
/// Locked only once per finished stage; poisoned locks are ignored.
#[derive(Default)]
pub(crate) struct TelemetryCollector {
    pub(crate) stage_spans: BTreeMap<String, StageSpan>,
}

/// Per-stage timing accumulated around the existing cache calls. Kept local to
/// one stage task and folded into a `StageSpan` when the stage finishes.
#[derive(Clone, Debug, Default)]
pub(crate) struct StageTelemetryTrace {
    pub(crate) cache_state: String,
    pub(crate) cache_layer: Option<String>,
    pub(crate) cache_lookup_ms: u64,
    pub(crate) cache_restore_ms: u64,
    pub(crate) cache_write_ms: u64,
    pub(crate) incremental_cache_hit: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(id: &str, duration_ms: u64, cpu: u32, memory: u64) -> StageSpan {
        StageSpan {
            span_id: derive_span_id("trace", id),
            stage_id: id.to_string(),
            kind: StageKind::Build,
            status: "succeeded".into(),
            duration_ms,
            cache: "miss".into(),
            backend: Some(BackendKind::SandboxExec),
            effective_cpu_millis: cpu,
            effective_memory_mib: memory,
            ..StageSpan::default()
        }
    }

    fn sample_telemetry() -> BuildTelemetry {
        let (trace_id, span_id) = build_trace_context("build-1", "plan-digest");
        let stages = vec![
            span("install", 2000, 2000, 1024),
            span("build", 500, 1000, 512),
        ];
        let usage = billed_usage(&stages);
        BuildTelemetry {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            trace_id,
            span_id,
            build_id: "build-1".into(),
            backend: BackendKind::SandboxExec,
            plan_digest: "plan-digest".into(),
            source_digest: "source-digest".into(),
            started_at_unix_ms: 1_700_000_000_000,
            finished_at_unix_ms: 1_700_000_002_500,
            total_duration_ms: 2500,
            planning_duration_ms: Some(12),
            snapshot_duration_ms: 40,
            snapshot_start_offset_ms: Some(5),
            export_duration_ms: 25,
            export_start_offset_ms: Some(2450),
            cache: CacheTelemetry {
                lookup_duration_ms: 2,
                restore_duration_ms: 1,
                write_duration_ms: 3,
                preflight_duration_ms: 1,
                preflight_entries: 2,
                hits: 0,
                misses: 2,
            },
            stages,
            accounting: TenantAccounting {
                tenant_id: "tenant-a".into(),
                namespace: Some("ns-example".into()),
                billed_cpu_millis_seconds: usage.cpu_millis_seconds,
                billed_memory_mib_seconds: usage.memory_mib_seconds,
                billed_stage_duration_ms: usage.stage_duration_ms,
                disk: DiskAccounting {
                    source_snapshot_bytes: 4096,
                    source_snapshot_files: 3,
                    snapshot_materialized: true,
                    artifact_output_bytes: Some(2048),
                    artifact_output_files: Some(2),
                    container_image_bytes: None,
                },
                cache: CacheAccounting {
                    bytes_restored: 0,
                    bytes_written: 100,
                },
                network: NetworkAccounting {
                    egress_allowed: Some(2),
                    egress_denied: Some(1),
                    ..NetworkAccounting::default()
                },
                queue_wait_ms: Some(7),
            },
            ..BuildTelemetry::default()
        }
    }

    #[test]
    fn trace_context_is_deterministic_and_w3c_shaped() {
        let (trace_a, span_a) = build_trace_context("build-1", "plan-a");
        let (trace_b, span_b) = build_trace_context("build-1", "plan-a");
        let (trace_c, _) = build_trace_context("build-2", "plan-a");
        let (trace_d, _) = build_trace_context("build-1", "plan-b");
        assert_eq!(trace_a, trace_b);
        assert_eq!(span_a, span_b);
        assert_eq!(trace_a.len(), 32);
        assert_eq!(span_a.len(), 16);
        assert!(trace_a.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(span_a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(trace_a, trace_c);
        assert_ne!(trace_a, trace_d);
        assert_ne!(
            derive_span_id(&trace_a, "stage:a"),
            derive_span_id(&trace_a, "stage:b")
        );
    }

    #[test]
    fn billing_arithmetic_uses_effective_limits_and_rounds_up() {
        let spans = vec![
            span("install", 1000, 2000, 1024),
            span("build", 500, 1000, 512),
        ];
        let usage = billed_usage(&spans);
        assert_eq!(usage.stage_duration_ms, 1500);
        // (1000*2000 + 500*1000)/1000 = 2500 millicore-seconds
        assert_eq!(usage.cpu_millis_seconds, 2500);
        // (1000*1024 + 500*512)/1000 = 1280 MiB-seconds
        assert_eq!(usage.memory_mib_seconds, 1280);

        // A sub-millisecond-equivalent fractional charge rounds up to one unit.
        let fractional = vec![span("tiny", 1, 1500, 1)];
        let fractional_usage = billed_usage(&fractional);
        assert_eq!(fractional_usage.cpu_millis_seconds, 2);
        assert_eq!(fractional_usage.memory_mib_seconds, 1);

        // Fast-path stage spans have zero duration and bill zero.
        let fast = vec![span("build", 0, 4000, 4096)];
        let fast_usage = billed_usage(&fast);
        assert_eq!(fast_usage.cpu_millis_seconds, 0);
        assert_eq!(fast_usage.memory_mib_seconds, 0);
        assert_eq!(fast_usage.stage_duration_ms, 0);
    }

    #[test]
    fn telemetry_round_trips_and_old_defaults_are_empty() {
        let telemetry = sample_telemetry();
        let json = serde_json::to_string(&telemetry).unwrap();
        let restored: BuildTelemetry = serde_json::from_str(&json).unwrap();
        assert_eq!(telemetry, restored);
        let legacy: BuildTelemetry = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy, BuildTelemetry::default());
        assert!(legacy.stages.is_empty());
        assert!(legacy.accounting.network.is_empty());
    }

    #[test]
    fn otel_traces_are_otlp_json_shaped() {
        let telemetry = sample_telemetry();
        let request = otlp_trace_request(&telemetry);
        let resource_spans = request["resourceSpans"].as_array().unwrap();
        assert_eq!(resource_spans.len(), 1);
        let attributes = resource_spans[0]["resource"]["attributes"]
            .as_array()
            .unwrap();
        let mut found_service_name = false;
        for attribute in attributes {
            if attribute["key"] == "service.name" {
                assert_eq!(attribute["value"]["stringValue"], "lingopack");
                found_service_name = true;
            }
        }
        assert!(found_service_name);
        let spans = resource_spans[0]["scopeSpans"][0]["spans"]
            .as_array()
            .unwrap();
        let root = &spans[0];
        assert_eq!(root["name"], "lingopack.build");
        assert_eq!(root["traceId"], telemetry.trace_id);
        assert_eq!(root["spanId"], telemetry.span_id);
        assert_eq!(root["status"]["code"], 1);
        assert_eq!(root["startTimeUnixNano"], "1700000000000000000");
        assert_eq!(root["endTimeUnixNano"], "1700000002500000000");
        assert_eq!(spans.len(), 1 + 1 + 2 + 1); // root + snapshot + stages + export
        let names: Vec<&str> = spans
            .iter()
            .filter_map(|span| span["name"].as_str())
            .collect();
        assert!(names.contains(&"lingopack.snapshot"));
        assert!(names.contains(&"lingopack.export"));
        assert_eq!(
            names
                .iter()
                .filter(|name| **name == "lingopack.stage")
                .count(),
            2
        );
        for stage_span in &spans[1..] {
            assert_eq!(stage_span["parentSpanId"], telemetry.span_id);
        }
    }

    #[test]
    fn otel_metrics_are_numeric_and_tenant_scoped() {
        let telemetry = sample_telemetry();
        let request = otlp_metrics_request(&telemetry);
        let resource_metrics = request["resourceMetrics"].as_array().unwrap();
        let attributes = resource_metrics[0]["resource"]["attributes"]
            .as_array()
            .unwrap();
        assert!(attributes.iter().any(|attribute| {
            attribute["key"] == "service.name" && attribute["value"]["stringValue"] == "lingopack"
        }));
        assert!(attributes.iter().any(|attribute| {
            attribute["key"] == "lingopack.tenant.id"
                && attribute["value"]["stringValue"] == "tenant-a"
        }));
        let metrics = resource_metrics[0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        let by_name = |name: &str| {
            metrics
                .iter()
                .find(|metric| metric["name"] == name)
                .unwrap_or_else(|| panic!("missing metric {name}"))
        };
        let duration = &by_name("lingopack.build.duration")["gauge"]["dataPoints"][0];
        assert!(duration["asDouble"].is_number());
        assert_eq!(duration["asDouble"], 2500.0);
        let billing = by_name("lingopack.billing.cpu_millis_seconds")["gauge"]["dataPoints"][0]
            ["asDouble"]
            .as_f64()
            .unwrap();
        assert_eq!(billing, 4500.0);
        let stage_metric = by_name("lingopack.build.stage.duration");
        assert_eq!(
            stage_metric["gauge"]["dataPoints"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            by_name("lingopack.queue.wait")["gauge"]["dataPoints"][0]["asDouble"],
            7.0
        );
    }

    #[test]
    fn exporter_is_disabled_by_default() {
        let config = OtelExporterConfig::default();
        assert!(!config.enabled());
        let from_empty = OtelExporterConfig::from_lookup(|_| None);
        assert!(!from_empty.enabled());
        let from_blank = OtelExporterConfig::from_lookup(|_| Some("   ".into()));
        assert!(!from_blank.enabled());
        let outcome = export_otel_telemetry(&sample_telemetry(), &config);
        assert!(!outcome.enabled);
        assert!(!outcome.traces_written);
        assert!(!outcome.metrics_written);
        assert_eq!(outcome.errors, 0);
    }

    #[test]
    fn exporter_reads_file_env_names_and_writes_otlp_files() {
        let from_lookup = OtelExporterConfig::from_lookup(|key| match key {
            OTEL_TRACES_FILE_ENV => Some(" /tmp/traces.json ".into()),
            OTEL_METRICS_FILE_ENV => Some("/tmp/metrics.json".into()),
            _ => None,
        });
        assert!(from_lookup.enabled());
        assert_eq!(
            from_lookup.traces_file.as_deref(),
            Some(Path::new("/tmp/traces.json"))
        );
        assert_eq!(
            from_lookup.metrics_file.as_deref(),
            Some(Path::new("/tmp/metrics.json"))
        );

        let dir = tempfile::tempdir().unwrap();
        let traces = dir.path().join("traces.json");
        let metrics = dir.path().join("metrics.json");
        let config = OtelExporterConfig {
            traces_file: Some(traces.clone()),
            metrics_file: Some(metrics.clone()),
        };
        let outcome = export_otel_telemetry(&sample_telemetry(), &config);
        assert!(outcome.enabled);
        assert!(outcome.traces_written);
        assert!(outcome.metrics_written);
        assert_eq!(outcome.errors, 0);
        let trace_json: Value = serde_json::from_slice(&fs::read(&traces).unwrap()).unwrap();
        assert!(trace_json["resourceSpans"].is_array());
        let metrics_json: Value = serde_json::from_slice(&fs::read(&metrics).unwrap()).unwrap();
        assert!(metrics_json["resourceMetrics"].is_array());
    }

    #[test]
    fn exporter_contains_no_local_paths_or_secret_values() {
        let telemetry = sample_telemetry();
        let traces = serde_json::to_string(&otlp_trace_request(&telemetry)).unwrap();
        let metrics = serde_json::to_string(&otlp_metrics_request(&telemetry)).unwrap();
        let direct = serde_json::to_string(&telemetry).unwrap();
        for payload in [&traces, &metrics, &direct] {
            assert!(!payload.contains("/Users/"), "absolute path leaked");
            assert!(!payload.contains("/tmp/"), "temp path leaked");
            assert!(!payload.contains("LINGOPACK_SECRET"), "secret name leaked");
            assert!(!payload.contains("super-secret-value"));
            assert!(!payload.contains("environment"));
            assert!(!payload.contains("source_dir"));
        }
    }

    #[test]
    fn egress_audit_delta_counts_only_new_allow_and_deny_records() {
        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("egress-audit");
        fs::create_dir_all(&audit_dir).unwrap();
        let audit = audit_dir.join("egress-audit.jsonl");
        fs::write(
            &audit,
            concat!(
                "{\"action\":\"allow\",\"host\":\"old.example\"}\n",
                "{\"action\":\"deny\",\"host\":\"old-blocked.example\"}\n"
            ),
        )
        .unwrap();
        let observer = EgressAuditObserver::new(dir.path(), true);
        use std::io::Write;
        let mut file = fs::OpenOptions::new().append(true).open(&audit).unwrap();
        writeln!(file, "{{\"action\":\"allow\",\"host\":\"a.example\"}}").unwrap();
        writeln!(file, "{{\"action\":\"deny\",\"host\":\"b.example\"}}").unwrap();
        writeln!(file, "{{\"action\":\"deny\",\"host\":\"c.example\"}}").unwrap();
        let accounting = observer.finish();
        assert_eq!(accounting.egress_allowed, Some(1));
        assert_eq!(accounting.egress_denied, Some(2));
        assert_eq!(accounting.egress_allowed_bytes, None);
        assert_eq!(accounting.egress_denied_bytes, None);
        let serialized = serde_json::to_string(&accounting).unwrap();
        assert!(!serialized.contains("a.example"));

        // Without an audit file the observer omits network accounting entirely.
        let empty = tempfile::tempdir().unwrap();
        let missing = EgressAuditObserver::new(empty.path(), true).finish();
        assert!(missing.is_empty());
        let serialized = serde_json::to_string(&missing).unwrap();
        assert_eq!(serialized, "{}");
    }

    #[test]
    fn network_accounting_is_omitted_when_absent() {
        let accounting = TenantAccounting::default();
        let value = serde_json::to_value(&accounting).unwrap();
        assert!(value.get("network").is_none());
        assert!(value.get("queue_wait_ms").is_none());
    }

    #[test]
    fn egress_audit_is_only_applicable_to_docker_allowlist() {
        assert!(egress_audit_applicable(
            BackendKind::Docker,
            &NetworkPolicy::Allowlist(vec!["example.com".into()])
        ));
        assert!(!egress_audit_applicable(
            BackendKind::SandboxExec,
            &NetworkPolicy::Allowlist(vec!["example.com".into()])
        ));
        assert!(!egress_audit_applicable(
            BackendKind::Docker,
            &NetworkPolicy::Allow
        ));
        assert!(!egress_audit_applicable(
            BackendKind::Docker,
            &NetworkPolicy::Deny
        ));
    }
}
