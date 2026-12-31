//! Build execution: verified source snapshot, DAG scheduler, cache, sandboxed
//! stages, artifact export, and build records for reproducibility checks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use lingopack_artifacts::{
    export_artifacts, export_container_image, CacheSummary, ExportOptions, ExportResult,
    StageSummary,
};
use lingopack_cache::{
    compute_stage_cache_key, CacheGetResult, CacheIdentity, CachePutResult, CacheStore,
    RemoteCache, RemoteCacheOptions, SharedPackageStore, StageFingerprint,
};
use lingopack_core::digest::{Digest, DigestWriter};
use lingopack_core::error::{classify_stage_failure, StageFailureContext};
use lingopack_core::model::{
    default_container_image, BackendKind, BuildRequest, NetworkPolicy, ResourceLimits, RuntimeKind,
};
use lingopack_core::{LingoPackError, Result};
use lingopack_ir::{execution_layers, BuildPlan, Stage};
use lingopack_logging::BuildLogger;
use lingopack_security::snapshot::{
    scan_source_tree, snapshot_source_tree, SnapshotEntry, SnapshotEntryKind, SourceManifest,
    SourceSnapshotOptions,
};
use lingopack_security::SecretRedactor;
use lingopack_toolchains::{resolve_toolchains, ToolchainResolution, ToolchainStore};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use walkdir::WalkDir;

pub mod telemetry;
pub use telemetry::*;

struct CancelInner {
    flag: AtomicBool,
    notify: Notify,
}

/// Cooperative cancellation token. Cancellation is checked before each stage,
/// command, and while a stage backend is executing; dropping the backend future
/// triggers its process-group cleanup guard.
#[derive(Clone)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self {
            inner: Arc::new(CancelInner {
                flag: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.inner.flag.store(true, Ordering::SeqCst);
        self.inner.notify.notify_waiters();
    }
    pub fn is_cancelled(&self) -> bool {
        self.inner.flag.load(Ordering::SeqCst)
    }
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.inner.notify.notified();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

impl std::fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct ExecuteOptions {
    pub build_id: String,
    pub output_dir: PathBuf,
    /// True when the caller explicitly asked for a file output directory.
    /// Container-only builds skip the output tree when this is false.
    pub output_requested: bool,
    pub cache_root: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub keep_workspace: bool,
    /// Run all build stages only; skip artifact assembly, static output copy,
    /// and container image creation. Used by build confirmation and
    /// pre-deploy validation paths.
    pub build_confirmation: bool,
    /// When true, prewarm also captures signed local Docker builder-layer
    /// images for completed install/prepare stages (used by prewarm --layers).
    pub prewarm_builder_layers: bool,
    pub cancel: CancelToken,
    /// Optional wall-clock time at which this request entered the build queue.
    /// When set, telemetry reports `accounting.queue_wait_ms`; when unset the
    /// wait time is omitted (never estimated).
    pub queued_at: Option<chrono::DateTime<Utc>>,
    /// Optional duration of the caller's planning phase (for example
    /// `plan_build` plus policy evaluation). Copied unchanged into
    /// `telemetry.planning_duration_ms`; `None` means it was not measured.
    pub planning_duration_ms: Option<u64>,
}

impl ExecuteOptions {
    pub fn new(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            build_id: uuid::Uuid::new_v4().to_string(),
            output_dir: output_dir.into(),
            output_requested: true,
            cache_root: None,
            state_dir: None,
            keep_workspace: false,
            build_confirmation: false,
            prewarm_builder_layers: false,
            cancel: CancelToken::new(),
            queued_at: None,
            planning_duration_ms: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageResult {
    pub id: String,
    pub status: String,
    pub duration_ms: u64,
    pub cache: String,
    pub exit_code: Option<i32>,
    pub cache_key: Option<String>,
    pub backend: Option<BackendKind>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildExecution {
    pub build_id: String,
    pub plan_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    pub export: ExportResult,
    pub stage_results: Vec<StageResult>,
    pub cache: CacheSummary,
    pub backend: BackendKind,
    #[serde(default)]
    pub build_confirmation: bool,
    pub duration_ms: u64,
    pub workspace_path: Option<PathBuf>,
    pub source_modified: Vec<String>,
    pub events: Vec<lingopack_logging::LogEvent>,
    /// Observability and per-tenant accounting summary. Additive: older JSON
    /// without this field deserializes to the default (empty) telemetry.
    #[serde(default)]
    pub telemetry: BuildTelemetry,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildRecord {
    pub schema_version: u32,
    pub build_id: String,
    pub created_at: String,
    pub request: BuildRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    pub plan_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<Digest>,
    pub source_digest: Digest,
    pub duration_ms: u64,
    pub backend: BackendKind,
    pub cache: CacheSummary,
    pub stages: Vec<StageResult>,
    #[serde(default)]
    pub toolchain_fingerprint: String,
    /// Observability and per-tenant accounting summary. Additive: older JSON
    /// without this field deserializes to the default (empty) telemetry.
    #[serde(default)]
    pub telemetry: BuildTelemetry,
}

pub fn state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("LINGOPACK_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("lingopack");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/state/lingopack");
    }
    std::env::temp_dir().join("lingopack-state")
}

pub fn save_build_record(record: &BuildRecord, directory: Option<&Path>) -> Result<PathBuf> {
    let dir = directory
        .map(PathBuf::from)
        .unwrap_or_else(state_dir)
        .join("builds");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.json", record.build_id));
    let tmp = dir.join(format!(".{}.{}.tmp", record.build_id, std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(record)?)?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

pub fn load_build_record(build_id: &str, directory: Option<&Path>) -> Result<BuildRecord> {
    if build_id.is_empty()
        || build_id
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
    {
        return Err(LingoPackError::InvalidInput("invalid build id".into()));
    }
    let dir = directory
        .map(PathBuf::from)
        .unwrap_or_else(state_dir)
        .join("builds");
    let bytes = fs::read(dir.join(format!("{build_id}.json"))).map_err(|e| {
        LingoPackError::InvalidInput(format!("build record '{build_id}' not found: {e}"))
    })?;
    Ok(serde_json::from_slice(&bytes)?)
}

struct StageContext {
    workspace: PathBuf,
    plan: Arc<BuildPlan>,
    cache: Option<CacheStore>,
    /// Optional shared/remote-mounted L2 cache. Entries keep the same tenant
    /// namespace and signed-manifest verification as the local L1 cache.
    shared_cache: Option<CacheStore>,
    /// Optional HTTP/object-store L2 cache. Entries are signed by a configured
    /// remote writer key and verified against configured trusted public keys.
    remote_cache: Option<RemoteCache>,
    /// Optional cross-project shared package-manager download store. Builds see
    /// only their workspace; the host executor seeds/syncs declared paths.
    package_store: Option<SharedPackageStore>,
    cache_reuse_allowed: bool,
    toolchains: ToolchainResolution,
    redactor: SecretRedactor,
    logger: BuildLogger,
    cancel: CancelToken,
    allowed_read_paths: Vec<PathBuf>,
    secret_vars: BTreeMap<String, String>,
    cache_summary: Arc<Mutex<CacheSummary>>,
    actual_backend: BackendKind,
    /// Selected image for the Docker backend (None for native backends).
    container_image: Option<String>,
    /// `Instant` at the start of the build, used to place span offsets.
    build_started: Instant,
    /// Deterministic trace id for this execution.
    trace_id: String,
    /// Per-stage span collector shared across concurrent stage tasks.
    telemetry: Arc<Mutex<telemetry::TelemetryCollector>>,
}

/// Apply the native backend's automatically injected runtime environment. The
/// same helper is used when building the cache fingerprint and when spawning a
/// stage, so an effective host `PATH` or auto-detected `RUSTUP_HOME` cannot
/// silently change the build without changing the cache key.
fn apply_native_runtime_environment(
    env: &mut BTreeMap<String, String>,
    toolchains: &ToolchainResolution,
) {
    if !env.contains_key("RUSTUP_HOME") {
        if let Some(home) = std::env::var_os("HOME") {
            let rustup = PathBuf::from(home).join(".rustup");
            if rustup.is_dir() {
                env.insert("RUSTUP_HOME".into(), rustup.to_string_lossy().to_string());
            }
        }
    }
    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let mut path_entries: Vec<PathBuf> = toolchains.path_prefix.clone();
    path_entries.extend(std::env::split_paths(&host_path));
    let path = std::env::join_paths(path_entries)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or(host_path);
    env.insert("PATH".into(), path);
}

/// Every environment variable visible to a stage is a build input. The map
/// covers arbitrary plan, toolchain, stage, and command keys plus the backend's
/// automatic runtime environment. Explicit `LINGOPACK_SECRET_*` values are
/// tracked separately as a keyed digest so a changed secret also invalidates
/// the stage without putting raw secret values in the plan or fingerprint.
fn stage_build_environment(
    plan: &BuildPlan,
    stage: &Stage,
    actual_backend: BackendKind,
    toolchains: &ToolchainResolution,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in &plan.environment {
        env.insert(key.clone(), value.clone());
    }
    for toolchain in &plan.toolchains {
        for (key, value) in &toolchain.environment {
            env.insert(key.clone(), value.clone());
        }
    }
    for (key, value) in &stage.environment {
        env.insert(key.clone(), value.clone());
    }
    for command in &stage.commands {
        for (key, value) in &command.env {
            env.insert(key.clone(), value.clone());
        }
    }
    env.entry("CI".into()).or_insert_with(|| "true".into());
    env.entry("TZ".into()).or_insert_with(|| "UTC".into());
    env.entry("LANG".into()).or_insert_with(|| "C.UTF-8".into());
    env.entry("LC_ALL".into())
        .or_insert_with(|| "C.UTF-8".into());
    if actual_backend != BackendKind::Docker {
        apply_native_runtime_environment(&mut env, toolchains);
    }
    if plan.reproducibility.enabled {
        env.entry("SOURCE_DATE_EPOCH".into())
            .or_insert_with(|| "0".into());
        env.entry("ZERO_AR_DATE".into())
            .or_insert_with(|| "1".into());
        env.entry("PYTHONHASHSEED".into())
            .or_insert_with(|| "0".into());
    }
    env
}

/// Collapse a stage's effective environment (ordinary values + keyed secret
/// digest) into one digest for auxiliary caches such as incremental compiler
/// caches that must be isolated whenever any environment input changes.
fn stage_environment_digest(
    plan: &BuildPlan,
    stage: &Stage,
    actual_backend: BackendKind,
    toolchains: &ToolchainResolution,
    secret_environment_digest: Option<&Digest>,
) -> Digest {
    let env = stage_build_environment(plan, stage, actual_backend, toolchains);
    let mut writer = DigestWriter::new("lingopack-stage-environment-v1");
    writer.field_u64(env.len() as u64);
    for (key, value) in &env {
        writer.field_str(key);
        writer.field_str(value);
    }
    match secret_environment_digest {
        Some(digest) => {
            writer.field(b"secret-env");
            writer.field(digest.as_bytes());
        }
        None => {
            writer.field(b"no-secret-env");
        }
    }
    writer.finish()
}

#[allow(clippy::too_many_arguments)]
fn make_stage_key(
    plan: &BuildPlan,
    plan_digest: &Digest,
    stage: &Stage,
    dependency_keys: &BTreeMap<String, Digest>,
    toolchains: &ToolchainResolution,
    actual_backend: BackendKind,
    secret_environment_digest: Option<Digest>,
    manifest: &SourceManifest,
) -> Result<Digest> {
    let stage_bytes = serde_json::to_vec(stage)?;
    let stage_digest = Digest::tagged("lingopack-stage-ir-v1", &[&stage_bytes]);
    let deps: Vec<(String, Digest)> = stage
        .depends_on
        .iter()
        .map(|dep| {
            dependency_keys
                .get(dep)
                .map(|k| (dep.clone(), *k))
                .ok_or_else(|| {
                    LingoPackError::InvalidPlan(format!(
                        "internal scheduler error: dependency '{dep}' has no cache key"
                    ))
                })
        })
        .collect::<Result<Vec<_>>>()?;
    let stage_inputs_digest = stage_inputs_digest(manifest, stage)?;
    let inputs_bytes = stage.inputs.join("\0");
    let relevant_inputs_digest = Digest::tagged(
        "lingopack-stage-relevant-inputs-v2",
        &[inputs_bytes.as_bytes(), stage_inputs_digest.as_bytes()],
    );
    let mut provider_versions: Vec<(String, String)> = plan
        .providers
        .iter()
        .map(|p| (p.id.clone(), p.version.clone()))
        .collect();
    provider_versions.sort();
    provider_versions.dedup();
    let fingerprint = StageFingerprint {
        source_tree_digest: stage_inputs_digest,
        plan_digest: *plan_digest,
        stage_id: stage.id.clone(),
        stage_digest,
        dependency_keys: deps,
        platform: plan.target.platform.clone(),
        architecture: plan.target.architecture.clone(),
        policy_version: plan.security.policy_version,
        toolchain_fingerprint: toolchains.fingerprint.clone(),
        relevant_inputs_digest,
        environment: stage_build_environment(plan, stage, actual_backend, toolchains),
        secret_environment_digest,
        provider_versions,
    };
    Ok(compute_stage_cache_key(&fingerprint))
}

/// Incremental compiler caches (for example Next.js `.next/cache`) are keyed
/// independently from the full stage key so they survive source edits while
/// remaining isolated by plan, stage, toolchain, effective environment
/// (including the keyed secret digest), and cache namespace. They never satisfy
/// a stage build on their own.
fn incremental_cache_key(
    stage_plan_digest: &Digest,
    stage: &Stage,
    toolchain_fingerprint: &str,
    environment_digest: &Digest,
    dependency_keys: &BTreeMap<String, Digest>,
) -> Result<Digest> {
    let paths = stage.cache.incremental_paths.join("\0");
    let mut writer = DigestWriter::new("lingopack-stage-incremental-cache-v3");
    writer.field(stage_plan_digest.as_bytes());
    writer.field(stage.id.as_bytes());
    writer.field(toolchain_fingerprint.as_bytes());
    writer.field(environment_digest.as_bytes());
    writer.field(paths.as_bytes());
    writer.field_u64(stage.depends_on.len() as u64);
    for dep in &stage.depends_on {
        let key = dependency_keys.get(dep).ok_or_else(|| {
            LingoPackError::InvalidPlan(format!(
                "internal scheduler error: dependency '{dep}' has no cache key"
            ))
        })?;
        writer.field_str(dep);
        writer.field(key.as_bytes());
    }
    Ok(writer.finish())
}

/// Key the local container-image reuse index by the complete set of stage keys
/// rather than only by the plan digest. Stage keys include environment and the
/// keyed secret digest; without this, toggling a secret A -> B -> A could reuse
/// the B image because the plan digest is unchanged. This identifier is only
/// used to name a cache path and never includes raw secret material.
fn container_image_reuse_key(stage_keys: &BTreeMap<String, Digest>) -> Digest {
    let mut writer = DigestWriter::new("lingopack-image-reuse-key-v1");
    writer.field_u64(stage_keys.len() as u64);
    for (stage, key) in stage_keys {
        writer.field_str(stage);
        writer.field(key.as_bytes());
    }
    writer.finish()
}

/// Stage outputs depend on the source, stages, policy and toolchains, not on
/// which artifact format the caller requests at export time. Excluding
/// `artifact.formats` lets switching between plain, `--format docker` and
/// `--format docker-daemon` reuse the same install/build cache entries instead
/// of rebuilding everything from scratch.
fn stage_cache_plan_digest(plan: &BuildPlan) -> Result<Digest> {
    let mut cache_plan = plan.clone();
    // Stage outputs do not depend on the requested artifact format. Normalise
    // it so plain / docker / docker-daemon / bundle share stage cache entries.
    cache_plan.artifact.formats = vec!["directory".into()];
    // The whole-tree digest is *content* identity, not a stage input. Each
    // stage fingerprints its own declared inputs below, so changing src/app.ts
    // does not invalidate the dependency-install stage. Normalise the
    // source-dependent fields out of this plan-level digest; provenance still
    // uses the full BuildPlan digest elsewhere.
    cache_plan.source.tree_digest = Digest::sha256(b"lingopack-stage-cache-source-normalized");
    cache_plan.source.revision = None;
    cache_plan.source.file_count = 0;
    cache_plan.source.total_bytes = 0;
    // Detection evidence often contains source-derived counts (for example
    // "12 Java source file(s)"). Adding or removing one source file must not
    // rotate every stage cache key; stage commands and declared inputs already
    // capture the executable plan.
    for detection in &mut cache_plan.detections {
        detection.evidence.clear();
    }
    cache_plan.plan_digest()
}

/// Digest the manifest entries a stage actually declares as inputs. An
/// explicit empty input list opts out of source inputs (used by package-manager
/// provisioning stages whose only inputs are their command/toolchain), while
/// `.` or a glob pattern stays conservative and uses the full source tree
/// digest. Explicit file/directory inputs only include matching files, so
/// dependency-install stages can survive application source edits.
fn stage_inputs_digest(manifest: &SourceManifest, stage: &Stage) -> Result<Digest> {
    if stage.inputs.is_empty() {
        return Ok(Digest::tagged("lingopack-stage-inputs-v1", &[b"[]"]));
    }
    let patterns: Vec<String> = stage
        .inputs
        .iter()
        .map(|input| {
            input
                .trim_start_matches("./")
                .trim_end_matches('/')
                .to_string()
        })
        .filter(|input| !input.is_empty())
        .collect();
    if patterns.is_empty()
        || patterns.iter().any(|input| {
            input == "." || input.contains('*') || input.contains('?') || input.contains('[')
        })
    {
        return Ok(manifest.tree_digest);
    }
    let mut entries: Vec<&SnapshotEntry> = manifest
        .entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.kind,
                SnapshotEntryKind::File | SnapshotEntryKind::Symlink
            ) && patterns.iter().any(|pattern| {
                entry.path == *pattern || entry.path.starts_with(&format!("{pattern}/"))
            })
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let bytes = serde_json::to_vec(&entries)?;
    Ok(Digest::tagged("lingopack-stage-inputs-v1", &[&bytes]))
}

fn directory_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

/// Default aggregate workspace cap (16 GiB) applied when
/// `LINGOPACK_WORKSPACE_MAX_MIB` is unset. `0` explicitly disables the cap so
/// operators can opt out; a huge monorepo can raise it. The cap covers every
/// byte under the build's private host workspace (the `/workspace` bind mount),
/// including caches and build outputs written by the container.
///
/// Environment knobs (code-level documentation; no CLI flags are added):
/// - `LINGOPACK_WORKSPACE_MAX_MIB`: non-negative integer MiB; unset = 16 GiB,
///   `0` = disabled, malformed input fails the build instead of silently
///   disabling the cap.
/// - `LINGOPACK_WORKSPACE_POLL_MS`: host-side monitor interval in ms, default
///   `500` (clamped 50..60000). The monitor additionally polls every
///   `min(interval, 100ms)` during the first 5 seconds of each command, where
///   most burst growth happens, then settles to the configured interval; the
///   pre- and post-command checks still catch anything written between polls.
///   This is a polling safety net, not a kernel quota: overshoot is bounded by
///   the bytes written during one poll interval.
/// - Container root filesystems are `--read-only` and all writable tool caches
///   are redirected under `/workspace/.lingopack/home` (see
///   `lingopack_sandbox::docker`): the only non-workspace writable area is the
///   `/tmp` tmpfs, bounded by size and inode limits, so there is no unbounded
///   container *writable layer* growth left to estimate separately. Docker
///   Engine data-root growth from image layers is outside this per-build cap.
const DEFAULT_WORKSPACE_MAX_MIB: u64 = 16 * 1024;
const DEFAULT_WORKSPACE_POLL_MS: u64 = 500;

/// Fast-start polling window / cap: the first seconds of a command get a
/// tighter interval so an early burst cannot overshoot the cap by a full
/// configured poll period.
const WORKSPACE_FAST_POLL_WINDOW: Duration = Duration::from_secs(5);
const WORKSPACE_FAST_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Sleep before the next workspace scan. Fast-start while a command is young,
/// then the configured interval; never slower than a faster configured value.
fn workspace_poll_sleep(elapsed: Duration, interval: Duration) -> Duration {
    if elapsed < WORKSPACE_FAST_POLL_WINDOW {
        interval.min(WORKSPACE_FAST_POLL_INTERVAL)
    } else {
        interval
    }
}

/// Parse `LINGOPACK_WORKSPACE_MAX_MIB`. Returns Ok(None) when disabled via 0,
/// Ok(Some(bytes)) for a valid MiB value, and Err for malformed input (never
/// silently disables the cap on a typo).
fn workspace_max_bytes_from_env() -> std::result::Result<Option<u64>, String> {
    let raw = match std::env::var("LINGOPACK_WORKSPACE_MAX_MIB") {
        Ok(value) => value,
        Err(_) => return Ok(Some(DEFAULT_WORKSPACE_MAX_MIB * 1024 * 1024)),
    };
    let trimmed = raw.trim();
    let mib: u64 = trimmed.parse().map_err(|_| {
        format!(
            "LINGOPACK_WORKSPACE_MAX_MIB must be a non-negative integer number of MiB, got '{raw}'"
        )
    })?;
    if mib == 0 {
        Ok(None)
    } else {
        Ok(Some(mib.saturating_mul(1024 * 1024)))
    }
}

fn workspace_poll_interval() -> Duration {
    let ms = std::env::var("LINGOPACK_WORKSPACE_POLL_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
        .map(|value| value.clamp(50, 60_000))
        .unwrap_or(DEFAULT_WORKSPACE_POLL_MS);
    Duration::from_millis(ms)
}

/// Walk the host workspace without following symlinks and stop as soon as the
/// aggregate logical byte size exceeds `limit`. Returns Some(size) on exceed.
/// Symlinks are not followed so a hostile build cannot make the host-side
/// monitor walk arbitrary host paths; only file bytes inside `/workspace`
/// count. Early exit keeps the per-poll cost proportional to the cap.
fn workspace_size_over_limit(path: &Path, limit: u64) -> Option<u64> {
    if limit == 0 {
        return None;
    }
    let mut total = 0u64;
    if path.is_file() {
        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        return (size > limit).then_some(size);
    }
    for entry in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|entry| entry.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Ok(metadata) = entry.metadata() {
            total = total.saturating_add(metadata.len());
            if total > limit {
                return Some(total);
            }
        }
    }
    None
}

fn workspace_limit_error(stage: &str, size: u64, limit: u64) -> LingoPackError {
    LingoPackError::Backend(format!(
        "resource_limit: workspace size for stage '{stage}' exceeded the configured limit ({size} > {limit} bytes; LINGOPACK_WORKSPACE_MAX_MIB={}); the stage was stopped and its container cleaned up. Raise the limit or set LINGOPACK_WORKSPACE_MAX_MIB=0 to disable it.",
        limit / (1024 * 1024)
    ))
}

async fn wait_for_workspace_limit(workspace: PathBuf, limit: u64, interval: Duration) -> u64 {
    let started = std::time::Instant::now();
    loop {
        tokio::time::sleep(workspace_poll_sleep(started.elapsed(), interval)).await;
        let root = workspace.clone();
        if let Ok(Some(size)) =
            tokio::task::spawn_blocking(move || workspace_size_over_limit(&root, limit)).await
        {
            return size;
        }
    }
}

fn update_cache_summary(summary: &Arc<Mutex<CacheSummary>>, f: impl FnOnce(&mut CacheSummary)) {
    if let Ok(mut guard) = summary.lock() {
        f(&mut guard);
    }
}

/// Stable per-user local tenant identity. On Unix this includes the numeric
/// UID (not spoofable through USER); on Windows it includes USERNAME and the
/// user profile path hash. This keeps two OS users from sharing cache entries
/// even if they point LINGOPACK_CACHE_DIR at the same shared directory.
pub(crate) fn current_local_tenant() -> String {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let user = std::env::var("USER").unwrap_or_else(|_| "user".into());
        format!("local-{uid}-{user}")
    }
    #[cfg(not(unix))]
    {
        let user = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "user".into());
        let home = std::env::var("USERPROFILE").unwrap_or_default();
        let hash = Digest::sha256(format!("{user}|{home}").as_bytes()).to_hex();
        format!("local-{user}-{}", &hash[..12])
    }
}

fn env_with_secrets_and_base(
    ctx: &StageContext,
    stage: &Stage,
    command_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = ctx.plan.environment.clone();
    for toolchain in &ctx.plan.toolchains {
        for (key, value) in &toolchain.environment {
            env.insert(key.clone(), value.clone());
        }
    }
    env.extend(stage.environment.clone());
    env.extend(command_env.clone());
    env.entry("CI".into()).or_insert_with(|| "true".into());
    env.entry("TZ".into()).or_insert_with(|| "UTC".into());
    env.entry("LANG".into()).or_insert_with(|| "C.UTF-8".into());
    env.entry("LC_ALL".into())
        .or_insert_with(|| "C.UTF-8".into());
    // Native sandboxes need the host's rustup directory and the verified
    // toolchain prefix followed by the operator's host PATH. Docker stages keep
    // the image's own PATH (or an explicit plan/stage PATH); overwriting it with
    // the host PATH breaks images whose toolchains live only in the container.
    if ctx.actual_backend != BackendKind::Docker {
        apply_native_runtime_environment(&mut env, &ctx.toolchains);
    }
    if ctx.plan.reproducibility.enabled {
        env.entry("SOURCE_DATE_EPOCH".into())
            .or_insert_with(|| "0".into());
        env.entry("ZERO_AR_DATE".into())
            .or_insert_with(|| "1".into());
        env.entry("PYTHONHASHSEED".into())
            .or_insert_with(|| "0".into());
    }
    // Ephemeral secret delivery: values are only placed in the child process environment.
    for (key, value) in &ctx.secret_vars {
        env.insert(key.clone(), value.clone());
    }
    env
}

/// Load optional HTTP/object-store L2 configuration from the environment. A
/// misconfiguration disables remote L2 with a warning instead of breaking an
/// otherwise valid local build, matching shared-filesystem L2 behavior.
fn remote_cache_from_env(logger: &BuildLogger) -> Option<RemoteCache> {
    let base_url = std::env::var("LINGOPACK_REMOTE_CACHE_URL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())?;
    let bearer_token = std::env::var("LINGOPACK_REMOTE_CACHE_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    let mut signing_key_hex = std::env::var("LINGOPACK_REMOTE_CACHE_SIGNING_KEY_HEX")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if signing_key_hex.is_none() {
        if let Ok(path) = std::env::var("LINGOPACK_REMOTE_CACHE_SIGNING_KEY_FILE") {
            let path = path.trim();
            if !path.is_empty() {
                match fs::read_to_string(path) {
                    Ok(contents) => signing_key_hex = Some(contents.trim().to_string()),
                    Err(error) => {
                        logger.warn(
                            "remote_cache_open_failed",
                            None,
                            &format!("cannot read remote cache signing key file: {error}"),
                        );
                        return None;
                    }
                }
            }
        }
    }
    let trusted_raw = std::env::var("LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS")
        .ok()
        .or_else(|| std::env::var("LINGOPACK_REMOTE_CACHE_PUBLIC_KEY").ok())
        .unwrap_or_default();
    let trusted_public_keys_hex: Vec<String> = trusted_raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect();
    let allow_insecure_http = std::env::var("LINGOPACK_REMOTE_CACHE_ALLOW_INSECURE_HTTP")
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false);
    match RemoteCache::new(RemoteCacheOptions {
        base_url,
        bearer_token,
        signing_key_hex,
        trusted_public_keys_hex,
        allow_insecure_http,
    }) {
        Ok(remote) => {
            logger.info(
                "remote_cache_opened",
                None,
                &format!(
                    "remote L2 cache {} ({})",
                    remote.base_url(),
                    if remote.writable() {
                        "read/write"
                    } else {
                        "read-only"
                    }
                ),
            );
            Some(remote)
        }
        Err(error) => {
            logger.warn(
                "remote_cache_open_failed",
                None,
                &format!("remote L2 cache disabled for this build: {error}"),
            );
            None
        }
    }
}

fn docker_image_full_id(image: &str) -> Option<String> {
    let output = std::process::Command::new("docker")
        .args(["image", "inspect", image, "--format", "{{.Id}}"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

/// Build a local Docker image containing a verified stage-cache entry and save
/// its signed host-side manifest. The image is never pulled during builds.
fn create_builder_layer_image(
    store: &CacheStore,
    application_name: &str,
    stage: &Stage,
    key: Digest,
    base_image: &str,
    base_image_id: &str,
) -> Result<Option<lingopack_cache::BuilderLayerManifest>> {
    use std::io::Write as _;
    use std::process::Stdio;
    let Some(files) = store.builder_layer_entry_files(&key)? else {
        return Ok(None);
    };
    let tag = format!(
        "lingopack-builder/{}:{}",
        lingopack_core::ids::sanitize_app_name(application_name),
        key.short()
    );
    let mut child = std::process::Command::new("docker")
        .args(["import", "-", &tag])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| LingoPackError::Backend(format!("cannot start docker import: {e}")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| LingoPackError::Backend("docker import stdin missing".into()))?;
    let gz = flate2::write::GzEncoder::new(stdin, flate2::Compression::fast());
    let mut builder = tar::Builder::new(gz);
    for (name, path) in [
        ("lingopack-builder/manifest.json", &files.manifest_path),
        ("lingopack-builder/manifest.sig", &files.signature_path),
        ("lingopack-builder/entry.tar.gz", &files.archive_path),
    ] {
        let metadata = fs::metadata(path)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(metadata.len());
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        let mut file = fs::File::open(path)?;
        builder
            .append_data(&mut header, name, &mut file)
            .map_err(|e| LingoPackError::Backend(format!("cannot archive builder layer: {e}")))?;
    }
    let gz = builder
        .into_inner()
        .map_err(|e| LingoPackError::Backend(format!("cannot finish builder tar: {e}")))?;
    let mut stdin = gz
        .finish()
        .map_err(|e| LingoPackError::Backend(format!("cannot finish builder compression: {e}")))?;
    stdin.flush().ok();
    drop(stdin);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(LingoPackError::Backend(format!(
            "docker import failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let mut image_id = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if !image_id.starts_with("sha256:") {
        image_id = docker_image_full_id(&tag).unwrap_or_default();
    }
    if image_id.is_empty() {
        return Err(LingoPackError::Backend(
            "docker import did not report an image ID".into(),
        ));
    }
    let manifest = lingopack_cache::BuilderLayerManifest {
        format_version: lingopack_cache::BUILDER_LAYER_FORMAT_VERSION,
        namespace: store.namespace().to_string(),
        stage_id: stage.id.clone(),
        stage_cache_key: key,
        base_image: base_image.to_string(),
        base_image_id: base_image_id.to_string(),
        image_ref: tag,
        image_id,
        paths: files.paths,
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    store.save_builder_layer_manifest(&manifest)?;
    Ok(Some(manifest))
}

/// Try to restore a prewarmed builder-layer image into the workspace. All
/// checks are fail-open: a missing/stale/tampered/incompatible layer returns
/// None and the normal L2/build path runs.
fn try_restore_builder_layer(
    ctx: &StageContext,
    local: &CacheStore,
    key: &Digest,
    stage_id: &str,
) -> Option<CacheGetResult> {
    if ctx.actual_backend != BackendKind::Docker {
        return None;
    }
    let manifest = match local.load_builder_layer_manifest(key) {
        Ok(Some(manifest)) => manifest,
        Ok(None) => return None,
        Err(error) => {
            ctx.logger.warn(
                "builder_layer_warning",
                Some(stage_id),
                &format!("prewarmed builder layer ignored: {error}"),
            );
            return None;
        }
    };
    let base_image = ctx.container_image.as_deref()?;
    if docker_image_full_id(base_image).as_deref() != Some(manifest.base_image_id.as_str()) {
        ctx.logger.warn(
            "builder_layer_warning",
            Some(stage_id),
            "prewarmed builder layer ignored because the base image ID no longer matches",
        );
        return None;
    }
    if docker_image_full_id(&manifest.image_id).as_deref() != Some(manifest.image_id.as_str()) {
        return None;
    }
    let temp = local.root().join(format!(
        ".builder-restore-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| -> Result<CacheGetResult> {
        fs::create_dir(&temp)?;
        let create = std::process::Command::new("docker")
            // The builder image is a data-only rootfs with no default CMD; we
            // only create (never start) it to extract /lingopack-builder.
            .args(["create", &manifest.image_id, "/bin/true"])
            .output()
            .map_err(|e| LingoPackError::Backend(format!("cannot start docker create: {e}")))?;
        if !create.status.success() {
            return Err(LingoPackError::Backend(format!(
                "docker create for builder layer failed: {}",
                String::from_utf8_lossy(&create.stderr).trim()
            )));
        }
        let container = String::from_utf8_lossy(&create.stdout).trim().to_string();
        let destination = temp.to_string_lossy().to_string();
        let copy = std::process::Command::new("docker")
            .args([
                "cp",
                &format!("{container}:/lingopack-builder/."),
                &destination,
            ])
            .output();
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &container])
            .output();
        let copy = copy
            .map_err(|e| LingoPackError::Backend(format!("cannot extract builder layer: {e}")))?;
        if !copy.status.success() {
            return Err(LingoPackError::Backend(format!(
                "docker cp for builder layer failed: {}",
                String::from_utf8_lossy(&copy.stderr).trim()
            )));
        }
        local.restore_entry_directory(key, &temp, &ctx.workspace)
    })();
    let _ = fs::remove_dir_all(&temp);
    match result {
        Ok(result) => Some(result),
        Err(error) => {
            ctx.logger.warn(
                "builder_layer_restore_warning",
                Some(stage_id),
                &format!("prewarmed builder layer could not be restored: {error}"),
            );
            None
        }
    }
}

/// Restore a verified entry from L1, shared-filesystem L2, or HTTP/object-store
/// L2 on an L1 miss. Any L2 hit is promoted into L1 by re-archiving the
/// restored paths under the local store's own signing key.
fn cache_lookup(
    ctx: &StageContext,
    key: &Digest,
    stage_id: &str,
) -> Result<Option<(u64, &'static str)>> {
    let Some(local) = &ctx.cache else {
        return Ok(None);
    };
    match local.get(key, &ctx.workspace)? {
        CacheGetResult::Hit { bytes, .. } => return Ok(Some((bytes, "l1"))),
        CacheGetResult::Rejected { reason } => ctx.logger.warn(
            "cache_rejected",
            Some(stage_id),
            &format!("local cache entry rejected and will not be used: {reason}"),
        ),
        CacheGetResult::Miss => {}
    }
    if let Some(restored) = try_restore_builder_layer(ctx, local, key, stage_id) {
        match restored {
            CacheGetResult::Hit { paths, bytes } => {
                match local.put(
                    key,
                    &ctx.workspace,
                    &paths,
                    &ctx.redactor,
                    &ctx.toolchains.fingerprint,
                ) {
                    Ok(CachePutResult::Stored | CachePutResult::AlreadyPresent) => {}
                    Ok(CachePutResult::SkippedMissing) => {}
                    Ok(CachePutResult::SkippedSecret) => ctx.logger.warn(
                        "cache_l1_fill_warning",
                        Some(stage_id),
                        "prewarmed builder layer was restored but not promoted to L1 because registered secret material was found",
                    ),
                    Err(error) => ctx.logger.warn(
                        "cache_l1_fill_warning",
                        Some(stage_id),
                        &format!("prewarmed builder layer was restored but could not be promoted to L1: {error}"),
                    ),
                }
                return Ok(Some((bytes, "builder")));
            }
            CacheGetResult::Rejected { reason } => ctx.logger.warn(
                "cache_rejected",
                Some(stage_id),
                &format!("prewarmed builder layer rejected and will not be used: {reason}"),
            ),
            CacheGetResult::Miss => {}
        }
    }
    if let Some(shared) = &ctx.shared_cache {
        match shared.get(key, &ctx.workspace) {
            Ok(CacheGetResult::Hit { paths, bytes }) => {
                match local.put(
                    key,
                    &ctx.workspace,
                    &paths,
                    &ctx.redactor,
                    &ctx.toolchains.fingerprint,
                ) {
                    Ok(CachePutResult::Stored | CachePutResult::AlreadyPresent) => {}
                    Ok(CachePutResult::SkippedMissing) => {}
                    Ok(CachePutResult::SkippedSecret) => ctx.logger.warn(
                        "cache_l1_fill_warning",
                        Some(stage_id),
                        "shared cache hit was restored but not promoted to L1 because registered secret material was found",
                    ),
                    Err(error) => ctx.logger.warn(
                        "cache_l1_fill_warning",
                        Some(stage_id),
                        &format!("shared cache hit was restored but could not be promoted to L1: {error}"),
                    ),
                }
                return Ok(Some((bytes, "l2")));
            }
            Ok(CacheGetResult::Rejected { reason }) => {
                ctx.logger.warn(
                    "cache_rejected",
                    Some(stage_id),
                    &format!("shared cache entry rejected and will not be used: {reason}"),
                );
            }
            Ok(CacheGetResult::Miss) => {}
            Err(error) => ctx.logger.warn(
                "shared_cache_lookup_warning",
                Some(stage_id),
                &format!("shared cache lookup failed and was skipped: {error}"),
            ),
        }
    }
    if let Some(remote) = &ctx.remote_cache {
        match remote.get_entry(local, key, &ctx.workspace) {
            Ok(CacheGetResult::Hit { paths, bytes }) => {
                match local.put(
                    key,
                    &ctx.workspace,
                    &paths,
                    &ctx.redactor,
                    &ctx.toolchains.fingerprint,
                ) {
                    Ok(CachePutResult::Stored | CachePutResult::AlreadyPresent) => {}
                    Ok(CachePutResult::SkippedMissing) => {}
                    Ok(CachePutResult::SkippedSecret) => ctx.logger.warn(
                        "cache_l1_fill_warning",
                        Some(stage_id),
                        "remote cache hit was restored but not promoted to L1 because registered secret material was found",
                    ),
                    Err(error) => ctx.logger.warn(
                        "cache_l1_fill_warning",
                        Some(stage_id),
                        &format!("remote cache hit was restored but could not be promoted to L1: {error}"),
                    ),
                }
                return Ok(Some((bytes, "remote")));
            }
            Ok(CacheGetResult::Rejected { reason }) => ctx.logger.warn(
                "cache_rejected",
                Some(stage_id),
                &format!("remote cache entry rejected and will not be used: {reason}"),
            ),
            Ok(CacheGetResult::Miss) => {}
            Err(error) => ctx.logger.warn(
                "remote_cache_lookup_warning",
                Some(stage_id),
                &format!("remote cache lookup failed and was skipped: {error}"),
            ),
        }
    }
    Ok(None)
}

/// Store a stage or incremental cache entry in L1 and, when configured, L2.
/// Local security failures remain fatal; shared-cache failures are warnings so
/// an unavailable shared mount cannot break an otherwise valid build.
fn cache_write(
    ctx: &StageContext,
    key: &Digest,
    paths: &[String],
    stage_id: &str,
    record_summary: bool,
) -> Result<u64> {
    let Some(local) = &ctx.cache else {
        return Ok(0);
    };
    let mut stored_bytes = 0u64;
    let mut local_entry_ready = false;
    match local.put(
        key,
        &ctx.workspace,
        paths,
        &ctx.redactor,
        &ctx.toolchains.fingerprint,
    ) {
        Ok(CachePutResult::Stored) => {
            local_entry_ready = true;
            if record_summary {
                stored_bytes = paths
                    .iter()
                    .map(|p| directory_size(&ctx.workspace.join(p.trim_start_matches("./"))))
                    .sum();
            }
        }
        Ok(CachePutResult::AlreadyPresent) => {
            local_entry_ready = true;
        }
        Ok(CachePutResult::SkippedMissing) => {}
        Ok(CachePutResult::SkippedSecret) => {
            if record_summary {
                update_cache_summary(&ctx.cache_summary, |s| s.skipped_secret += 1);
            }
            ctx.logger.warn(
                "cache_skipped",
                Some(stage_id),
                "stage outputs were not cached because registered secret material was found in declared cache paths",
            );
        }
        Err(e @ LingoPackError::Security(_)) => return Err(e),
        Err(e) => ctx.logger.warn(
            "cache_store_warning",
            Some(stage_id),
            &format!("stage outputs could not be cached: {e}"),
        ),
    }
    if let Some(shared) = &ctx.shared_cache {
        match shared.put(
            key,
            &ctx.workspace,
            paths,
            &ctx.redactor,
            &ctx.toolchains.fingerprint,
        ) {
            Ok(CachePutResult::SkippedSecret) => ctx.logger.warn(
                "cache_skipped",
                Some(stage_id),
                "shared cache entry was not stored because registered secret material was found in declared cache paths",
            ),
            Ok(_) => {}
            Err(error) => ctx.logger.warn(
                "shared_cache_store_warning",
                Some(stage_id),
                &format!("shared cache entry could not be stored: {error}"),
            ),
        }
    }
    if local_entry_ready {
        if let Some(remote) = &ctx.remote_cache {
            if remote.writable() {
                if let Err(error) = remote.put_entry(local, key) {
                    ctx.logger.warn(
                        "remote_cache_store_warning",
                        Some(stage_id),
                        &format!("remote cache entry could not be stored: {error}"),
                    );
                }
            }
        }
    }
    Ok(stored_bytes)
}

async fn execute_one_stage(
    ctx: Arc<StageContext>,
    stage: Stage,
    key: Digest,
    incremental_key: Option<Digest>,
    resources: ResourceLimits,
) -> Result<StageResult> {
    let started = Instant::now();
    let start_offset_ms = ctx.build_started.elapsed().as_millis() as u64;
    let stage_id = stage.id.clone();
    let stage_kind = stage.kind;
    let effective_cpu_millis = resources.cpu_millis;
    let effective_memory_mib = resources.memory_mib;
    let mut trace = telemetry::StageTelemetryTrace::default();
    let result = execute_one_stage_inner(
        ctx.clone(),
        stage,
        key,
        incremental_key,
        resources,
        started,
        &mut trace,
    )
    .await;
    let status = match &result {
        Ok(result) => result.status.clone(),
        Err(LingoPackError::Cancelled) => "cancelled".to_string(),
        Err(_) => "failed".to_string(),
    };
    let duration_ms = result
        .as_ref()
        .map(|result| result.duration_ms)
        .unwrap_or_else(|_| started.elapsed().as_millis() as u64);
    let cache = result
        .as_ref()
        .map(|result| result.cache.clone())
        .unwrap_or_else(|_| trace.cache_state.clone());
    let span = telemetry::StageSpan {
        span_id: telemetry::derive_span_id(&ctx.trace_id, &format!("stage:{stage_id}")),
        stage_id: stage_id.clone(),
        kind: stage_kind,
        status,
        duration_ms,
        cache,
        cache_layer: trace.cache_layer.clone(),
        cache_key: result
            .as_ref()
            .ok()
            .and_then(|result| result.cache_key.clone()),
        backend: Some(ctx.actual_backend),
        start_offset_ms,
        cache_lookup_ms: trace.cache_lookup_ms,
        cache_restore_ms: trace.cache_restore_ms,
        cache_write_ms: trace.cache_write_ms,
        incremental_cache_hit: trace.incremental_cache_hit,
        effective_cpu_millis,
        effective_memory_mib,
    };
    if let Ok(mut collector) = ctx.telemetry.lock() {
        collector.stage_spans.insert(stage_id, span);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn execute_one_stage_inner(
    ctx: Arc<StageContext>,
    stage: Stage,
    key: Digest,
    incremental_key: Option<Digest>,
    resources: ResourceLimits,
    started: Instant,
    trace: &mut telemetry::StageTelemetryTrace,
) -> Result<StageResult> {
    if ctx.cancel.is_cancelled() {
        return Err(LingoPackError::Cancelled);
    }
    // A stage with no output paths can still cache a successful result
    // (syntax checks, no-op build stages) so warm builds skip that work.
    let cacheable = stage.cache.enabled;
    let mut cache_state = "disabled".to_string();
    if cacheable && ctx.cache_reuse_allowed {
        if ctx.cache.is_some() {
            let lookup_started = Instant::now();
            let lookup = cache_lookup(&ctx, &key, &stage.id);
            let lookup_ms = lookup_started.elapsed().as_millis() as u64;
            trace.cache_lookup_ms = trace.cache_lookup_ms.saturating_add(lookup_ms);
            match lookup? {
                Some((bytes, layer)) => {
                    trace.cache_restore_ms = trace.cache_restore_ms.saturating_add(lookup_ms);
                    trace.cache_layer = Some(layer.to_string());
                    trace.cache_state = "hit".into();
                    update_cache_summary(&ctx.cache_summary, |s| {
                        s.hits += 1;
                        s.bytes_restored += bytes;
                    });
                    let mut fields = BTreeMap::new();
                    fields.insert(
                        "layer".to_string(),
                        serde_json::Value::String(layer.to_string()),
                    );
                    ctx.logger.emit(
                        "info",
                        "cache_hit",
                        Some(&stage.id),
                        &format!(
                            "cache hit ({layer}) restored {} cached path(s) ({} archive bytes)",
                            stage.cache.paths.len(),
                            bytes
                        ),
                        fields,
                    );
                    return Ok(StageResult {
                        id: stage.id.clone(),
                        status: "succeeded".into(),
                        duration_ms: started.elapsed().as_millis() as u64,
                        cache: "hit".into(),
                        exit_code: Some(0),
                        cache_key: Some(key.to_string()),
                        backend: Some(ctx.actual_backend),
                    });
                }
                None => {
                    update_cache_summary(&ctx.cache_summary, |s| s.misses += 1);
                    cache_state = "miss".into();
                    trace.cache_state = "miss".into();
                }
            }
        }
    } else if cacheable {
        cache_state = "bypass".into();
    }
    if !cacheable {
        cache_state = "disabled".into();
    }
    if trace.cache_state.is_empty() {
        trace.cache_state = cache_state.clone();
    }
    if stage.requires_network() && ctx.plan.security.network.denies() {
        return Err(LingoPackError::Policy(format!(
            "stage '{}' requires network access but the effective network policy is deny; dependency-install stages select the networked profile automatically when policy allows, but this build used an explicit hardened profile, --offline/--network deny, or a policy that forbids networked builds",
            stage.id
        )));
    }
    if cacheable && ctx.cache_reuse_allowed && cache_state != "hit" {
        if let Some(ikey) = &incremental_key {
            let lookup_started = Instant::now();
            let lookup = cache_lookup(&ctx, ikey, &stage.id);
            let lookup_ms = lookup_started.elapsed().as_millis() as u64;
            trace.cache_lookup_ms = trace.cache_lookup_ms.saturating_add(lookup_ms);
            if let Some((bytes, layer)) = lookup? {
                trace.cache_restore_ms = trace.cache_restore_ms.saturating_add(lookup_ms);
                trace.incremental_cache_hit = true;
                let mut fields = BTreeMap::new();
                fields.insert(
                    "layer".to_string(),
                    serde_json::Value::String(layer.to_string()),
                );
                ctx.logger.emit(
                    "info",
                    "incremental_cache_hit",
                    Some(&stage.id),
                    &format!(
                        "restored incremental cache paths {:?} ({layer}, {bytes} archive bytes); full stage key missed, so the build will still run",
                        stage.cache.incremental_paths
                    ),
                    fields,
                );
            }
        }
    }
    if let Some(package_store) = &ctx.package_store {
        for (scope, paths) in &stage.cache.package_store {
            match package_store.seed(scope, paths, &ctx.workspace) {
                Ok(report) if report.files_copied > 0 => ctx.logger.emit(
                    "debug",
                    "package_store_seeded",
                    Some(&stage.id),
                    &format!(
                        "seeded {} package-cache file(s) ({} bytes) for scope '{scope}' from the shared package store",
                        report.files_copied, report.bytes_copied
                    ),
                    BTreeMap::new(),
                ),
                Ok(_) => {}
                Err(error) => ctx.logger.warn(
                    "package_store_seed_warning",
                    Some(&stage.id),
                    &format!(
                        "shared package store could not seed scope '{scope}'; continuing with the workspace cache: {error}"
                    ),
                ),
            }
        }
    }
    // Ensure parent directories for declared outputs exist before the stage
    // runs. Some compilers (for example Zig with `-femit-bin`) refuse to create
    // missing output parent directories themselves.
    for output in &stage.outputs {
        let rel = output.trim_start_matches("./").trim_end_matches('/');
        if rel.is_empty() || rel == "." {
            continue;
        }
        if let Some(parent) = std::path::Path::new(rel).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(ctx.workspace.join(parent))?;
            }
        }
    }
    let stage_deadline = Duration::from_secs(stage.timeout_secs);
    // Aggregate host-side workspace budget. Checked before each command,
    // polled while the stage backend runs, and re-checked after it exits so a
    // burst between polls is still caught. On exceed the backend future is
    // dropped (killing the process group / container cleanup guard) and a
    // clear resource_limit error is returned.
    let workspace_limit = workspace_max_bytes_from_env().map_err(LingoPackError::InvalidInput)?;
    let workspace_poll = workspace_poll_interval();
    for (index, command) in stage.commands.iter().enumerate() {
        if ctx.cancel.is_cancelled() {
            return Err(LingoPackError::Cancelled);
        }
        if let Some(limit) = workspace_limit {
            let root = ctx.workspace.clone();
            if let Some(size) =
                tokio::task::spawn_blocking(move || workspace_size_over_limit(&root, limit))
                    .await
                    .unwrap_or(None)
            {
                return Err(workspace_limit_error(&stage.id, size, limit));
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= stage_deadline {
            return Err(LingoPackError::StageTimeout {
                stage: stage.id.clone(),
                seconds: stage.timeout_secs,
                category: classify_stage_failure(&StageFailureContext {
                    stage: &stage.id,
                    stage_kind: stage.kind,
                    timed_out: true,
                    ..StageFailureContext::default()
                }),
            });
        }
        let remaining = stage_deadline
            .saturating_sub(elapsed)
            .max(Duration::from_secs(1));
        let argv = command.effective_argv().ok_or_else(|| {
            LingoPackError::InvalidPlan(format!(
                "stage '{}' command {index} has no executable argv",
                stage.id
            ))
        })?;
        let env = env_with_secrets_and_base(&ctx, &stage, &command.env);
        let spec = lingopack_sandbox::SandboxSpec {
            workspace: ctx.workspace.clone(),
            working_directory: stage.working_directory.clone(),
            command: argv.clone(),
            environment: env,
            network: ctx.plan.security.network.clone(),
            resources: resources.clone(),
            timeout: remaining,
            allowed_read_paths: ctx.allowed_read_paths.clone(),
            image: ctx.container_image.clone(),
        };
        let output = match workspace_limit {
            Some(limit) => {
                let backend_future = lingopack_sandbox::execute_stage(
                    ctx.actual_backend,
                    ctx.plan.security.profile,
                    &spec,
                );
                tokio::pin!(backend_future);
                let monitor =
                    wait_for_workspace_limit(ctx.workspace.clone(), limit, workspace_poll);
                tokio::pin!(monitor);
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return Err(LingoPackError::Cancelled),
                    result = &mut backend_future => result?,
                    size = &mut monitor => {
                        // Dropping backend_future here runs its cleanup guard
                        // (kill process group / docker rm -f, bounded).
                        return Err(workspace_limit_error(&stage.id, size, limit));
                    }
                }
            }
            None => {
                let backend_future = lingopack_sandbox::execute_stage(
                    ctx.actual_backend,
                    ctx.plan.security.profile,
                    &spec,
                );
                tokio::pin!(backend_future);
                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return Err(LingoPackError::Cancelled),
                    result = &mut backend_future => result?,
                }
            }
        };
        if let Some(limit) = workspace_limit {
            let root = ctx.workspace.clone();
            if let Some(size) =
                tokio::task::spawn_blocking(move || workspace_size_over_limit(&root, limit))
                    .await
                    .unwrap_or(None)
            {
                return Err(workspace_limit_error(&stage.id, size, limit));
            }
        }
        let redacted = ctx.logger.redact(&output.stdio);
        let live_streamed = std::env::var("LINGOPACK_LIVE_OUTPUT").ok().as_deref() == Some("1");
        if !redacted.trim().is_empty() && !live_streamed {
            ctx.logger.emit(
                "info",
                "stage_output",
                Some(&stage.id),
                &redacted,
                BTreeMap::new(),
            );
        }
        if output.timed_out {
            let category = classify_stage_failure(&StageFailureContext {
                stage: &stage.id,
                stage_kind: stage.kind,
                program: argv.first().map(String::as_str),
                exit_code: output.exit_code,
                stdio: &output.stdio,
                timed_out: true,
            });
            return Err(LingoPackError::StageTimeout {
                stage: stage.id.clone(),
                seconds: stage.timeout_secs,
                category,
            });
        }
        if output.exit_code != Some(0) {
            let program = argv.first().cloned().unwrap_or_else(|| "command".into());
            let message = format!(
                "command {index} ('{program}') exited with {:?}",
                output.exit_code
            );
            let category = classify_stage_failure(&StageFailureContext {
                stage: &stage.id,
                stage_kind: stage.kind,
                program: Some(&program),
                exit_code: output.exit_code,
                stdio: &output.stdio,
                timed_out: false,
            });
            let mut fields = BTreeMap::new();
            fields.insert("category".into(), serde_json::json!(category.as_str()));
            fields.insert("program".into(), serde_json::json!(program));
            if let Some(code) = output.exit_code {
                fields.insert("exit_code".into(), serde_json::json!(code));
            }
            ctx.logger
                .emit("error", "stage_failed", Some(&stage.id), &message, fields);
            return Err(LingoPackError::StageFailed {
                stage: stage.id.clone(),
                message,
                category,
            });
        }
    }

    if let Some(package_store) = &ctx.package_store {
        for (scope, paths) in &stage.cache.package_store {
            match package_store.sync_back(scope, paths, &ctx.workspace, &ctx.redactor) {
                Ok(report)
                    if report.files_copied > 0 || report.files_skipped_secret > 0 =>
                {
                    ctx.logger.emit(
                        "info",
                        "package_store_synced",
                        Some(&stage.id),
                        &format!(
                            "shared package store scope '{scope}': {} new file(s), {} byte(s); {} file(s) skipped because they contained registered secret material",
                            report.files_copied,
                            report.bytes_copied,
                            report.files_skipped_secret
                        ),
                        BTreeMap::new(),
                    );
                }
                Ok(_) => {}
                Err(error) => ctx.logger.warn(
                    "package_store_sync_warning",
                    Some(&stage.id),
                    &format!(
                        "shared package store could not sync scope '{scope}' after the stage: {error}"
                    ),
                ),
            }
        }
    }

    if cacheable && ctx.cache_reuse_allowed {
        if let Some(ikey) = &incremental_key {
            let write_started = Instant::now();
            let write_result =
                cache_write(&ctx, ikey, &stage.cache.incremental_paths, &stage.id, false);
            trace.cache_write_ms = trace
                .cache_write_ms
                .saturating_add(write_started.elapsed().as_millis() as u64);
            if let Err(error) = write_result {
                ctx.logger.warn(
                    "incremental_cache_warning",
                    Some(&stage.id),
                    &format!("incremental cache paths could not be saved: {error}"),
                );
            }
        }
        if cache_state != "hit" {
            let write_started = Instant::now();
            let write_result = cache_write(&ctx, &key, &stage.cache.paths, &stage.id, true);
            trace.cache_write_ms = trace
                .cache_write_ms
                .saturating_add(write_started.elapsed().as_millis() as u64);
            let stored_bytes = write_result?;
            if stored_bytes > 0 {
                update_cache_summary(&ctx.cache_summary, |s| s.bytes_stored += stored_bytes);
            }
        }
    }
    Ok(StageResult {
        id: stage.id.clone(),
        status: "succeeded".into(),
        duration_ms: started.elapsed().as_millis() as u64,
        cache: cache_state,
        exit_code: Some(0),
        cache_key: Some(key.to_string()),
        backend: Some(ctx.actual_backend),
    })
}

fn path_overlap(a: &str, b: &str) -> bool {
    let a = a.trim_start_matches("./").trim_end_matches('/');
    let b = b.trim_start_matches("./").trim_end_matches('/');
    a == b
        || a == "."
        || b == "."
        || a.starts_with(&format!("{b}/"))
        || b.starts_with(&format!("{a}/"))
}

fn normalize_stage_path(path: &str) -> String {
    let normalized = path.trim_start_matches("./").trim_end_matches('/');
    if normalized.is_empty() {
        ".".into()
    } else {
        normalized.to_string()
    }
}

/// Declared persistent write set of a stage. Returns `None` when the stage has
/// non-empty commands but declares no write paths (unknown writes), or when it
/// declares the workspace root. Such stages only run concurrently under the
/// legacy disjoint-working-directory rule.
fn stage_declared_writes(stage: &Stage) -> Option<Vec<String>> {
    let mut writes: Vec<String> = stage
        .outputs
        .iter()
        .chain(stage.cache.paths.iter())
        .chain(stage.cache.incremental_paths.iter())
        .map(|p| normalize_stage_path(p))
        .collect();
    writes.sort();
    writes.dedup();
    if writes.iter().any(|p| p == ".") {
        return None;
    }
    if writes.is_empty() && !stage.commands.is_empty() {
        return None;
    }
    Some(writes)
}

/// Explicit (non-glob, non-root) read paths. Broad source inputs such as `.`
/// describe the immutable source snapshot; data dependencies on generated
/// outputs must be expressed through `depends_on` (which places stages in
/// different layers). Explicit read paths still conflict with a concurrent
/// stage that writes them.
fn stage_explicit_reads(stage: &Stage) -> Vec<String> {
    stage
        .inputs
        .iter()
        .map(|p| normalize_stage_path(p))
        .filter(|p| {
            p != "."
                && !p.contains('*')
                && !p.contains('?')
                && !p.contains('[')
                && !p.starts_with('!')
        })
        .collect()
}

/// Conservative write scope used for concurrency decisions. Declared write
/// sets are exact; when a stage has undeclared writes, assume it can write
/// anywhere under its working directory (the legacy rule), but still check
/// those assumptions against the other stage's declared writes and reads.
fn stage_write_scope(stage: &Stage) -> Vec<String> {
    match stage_declared_writes(stage) {
        Some(writes) => writes,
        None => vec![normalize_stage_path(&stage.working_directory)],
    }
}

fn layer_can_run_concurrently(stages: &[&Stage]) -> bool {
    for i in 0..stages.len() {
        for j in (i + 1)..stages.len() {
            let a = stages[i];
            let b = stages[j];
            let writes_a = stage_write_scope(a);
            let writes_b = stage_write_scope(b);
            if writes_a
                .iter()
                .any(|pa| writes_b.iter().any(|pb| path_overlap(pa, pb)))
            {
                return false;
            }
            let reads_a = stage_explicit_reads(a);
            let reads_b = stage_explicit_reads(b);
            if writes_a
                .iter()
                .any(|p| reads_b.iter().any(|r| path_overlap(p, r)))
                || writes_b
                    .iter()
                    .any(|p| reads_a.iter().any(|r| path_overlap(p, r)))
            {
                return false;
            }
        }
    }
    true
}

/// Runtime base image for an exported container. In optimized mode and when
/// the user has not pinned an explicit base, choose a slim runtime image
/// instead of the full compiler/toolchain build image.
pub(crate) fn optimized_runtime_image(plan: &BuildPlan, selected: &str) -> String {
    use lingopack_core::images::{
        DEBIAN_OPTIMIZED_IMAGE, JVM_OPTIMIZED_IMAGE, NODE_OPTIMIZED_IMAGE, PYTHON_310_IMAGE,
        PYTHON_310_OPTIMIZED_IMAGE, PYTHON_312_IMAGE, PYTHON_312_OPTIMIZED_IMAGE, PYTHON_IMAGE,
        PYTHON_OPTIMIZED_IMAGE, RUBY_OPTIMIZED_IMAGE,
    };
    if plan.runtime.kind == lingopack_core::model::RuntimeKind::StaticSite {
        return lingopack_core::images::STATIC_IMAGE.into();
    }
    for provider in &plan.providers {
        match provider.id.as_str() {
            "node" => return NODE_OPTIMIZED_IMAGE.into(),
            "python" => {
                // Keep the Python release chosen for the build (from the
                // project's constraints) when switching to the slim runtime.
                return match selected {
                    PYTHON_IMAGE => PYTHON_OPTIMIZED_IMAGE.into(),
                    PYTHON_312_IMAGE => PYTHON_312_OPTIMIZED_IMAGE.into(),
                    PYTHON_310_IMAGE => PYTHON_310_OPTIMIZED_IMAGE.into(),
                    other => other.into(),
                };
            }
            "ruby" => return RUBY_OPTIMIZED_IMAGE.into(),
            "jvm" => return JVM_OPTIMIZED_IMAGE.into(),
            "rust" | "go" | "c" | "zig" => return DEBIAN_OPTIMIZED_IMAGE.into(),
            _ => {}
        }
    }
    selected.to_string()
}

pub fn selected_container_image(plan: &BuildPlan, request: &BuildRequest) -> String {
    if let Some(image) = request
        .container_image
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return image.to_string();
    }
    if let Some(image) = std::env::var("LINGOPACK_CONTAINER_IMAGE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return image;
    }
    // A provider may request an image derived from the project's own
    // constraints (for example a compatible Python runtime). Explicit user
    // overrides above always win.
    if let Some(image) = plan.requested_container_image() {
        return image.to_string();
    }
    // Choose a builder image from the language provider rather than an
    // alphabetically earlier build-system orchestrator (lage/lerna/rush), and
    // prefer a provider that maps to a dedicated toolchain image.
    let mut chosen: Option<String> = None;
    for provider in &plan.providers {
        if provider.id == "build-system" {
            continue;
        }
        let image = default_container_image(&provider.language, &provider.id);
        if image != lingopack_core::images::UBUNTU_IMAGE {
            chosen = Some(image);
            break;
        }
    }
    if let Some(image) = chosen {
        return image;
    }
    if plan.runtime.kind == lingopack_core::model::RuntimeKind::StaticSite
        && plan.stages.iter().all(|stage| {
            stage.commands.iter().all(|command| {
                command.shell.is_none() && command.argv.len() == 1 && command.argv[0] == "true"
            })
        })
    {
        return lingopack_core::images::STATIC_IMAGE.into();
    }
    plan.providers
        .first()
        .map(|p| default_container_image(&p.language, &p.id))
        .unwrap_or_else(|| lingopack_core::images::UBUNTU_IMAGE.into())
}

/// Base image for the exported runtime image. Static-site builds use nginx for
/// runtime even when their build stages needed a toolchain image (for example
/// Flutter web); optimized non-static builds prefer slim runtime images.
pub fn selected_runtime_image(plan: &BuildPlan, request: &BuildRequest) -> String {
    // Static-site runtime images always use nginx even when the build stages
    // need a custom toolchain image (for example Flutter/Hugo/Jekyll). The
    // explicit --image override applies to the builder image for those
    // projects; exporting a toolchain image as the static runtime would ship
    // the wrong server.
    if plan.runtime.kind == lingopack_core::model::RuntimeKind::StaticSite {
        return lingopack_core::images::STATIC_IMAGE.into();
    }
    if let Some(image) = request
        .container_image
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return image.to_string();
    }
    if let Some(image) = std::env::var("LINGOPACK_CONTAINER_IMAGE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return image;
    }
    let build = selected_container_image(plan, request);
    if request.optimized {
        optimized_runtime_image(plan, &build)
    } else {
        build
    }
}

/// Docker builds use toolchains provided by the container image, so host
/// toolchain resolution is skipped and the image ID participates in the cache
/// key and artifact evidence.
fn docker_toolchains(plan: &BuildPlan, image: &str) -> ToolchainResolution {
    let image_id = lingopack_sandbox::docker::image_identity(image);
    let mut required: Vec<String> = plan
        .toolchains
        .iter()
        .map(|t| {
            if t.version.is_empty() {
                t.id.clone()
            } else {
                format!("{}@{}", t.id, t.version)
            }
        })
        .collect();
    required.sort();
    let fingerprint = format!("{image_id}|{}", required.join(","));
    let short: String = Digest::sha256(fingerprint.as_bytes())
        .to_hex()
        .chars()
        .take(16)
        .collect();
    let evidence = plan
        .toolchains
        .iter()
        .map(|t| lingopack_toolchains::ToolchainEvidence {
            id: t.id.clone(),
            version: if t.version.is_empty() {
                "container-image".into()
            } else {
                t.version.clone()
            },
            fingerprint: short.clone(),
            executables: t.executables.clone(),
        })
        .collect();
    ToolchainResolution {
        toolchains: Vec::new(),
        path_prefix: Vec::new(),
        fingerprint,
        evidence,
    }
}

fn compute_allowed_read_paths(
    store: &ToolchainStore,
    toolchains: &ToolchainResolution,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut push = |path: PathBuf| {
        if let Some(home) = &home {
            if path == *home {
                return;
            }
        }
        if path == Path::new("/") || path == Path::new("/Users") || path == Path::new("/home") {
            return;
        }
        if let Ok(canonical) = fs::canonicalize(&path) {
            if canonical.is_dir() && !paths.contains(&canonical) {
                paths.push(canonical);
            }
        }
    };
    push(store.root().to_path_buf());
    for dir in &toolchains.path_prefix {
        push(dir.clone());
    }
    for toolchain in &toolchains.toolchains {
        for dir in &toolchain.directories {
            push(dir.clone());
            // Some toolchains (notably Racket on macOS) install into an
            // application directory whose `bin` symlink is what appears on
            // PATH, while the runtime also needs sibling `collects`/`etc`
            // directories. Include that application root for those layouts.
            if let Ok(canonical) = fs::canonicalize(dir) {
                if canonical.file_name().is_some_and(|name| name == "bin") {
                    if let Some(root) = canonical.parent() {
                        if root
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with("Racket"))
                        {
                            push(root.to_path_buf());
                        }
                    }
                }
            }
        }
        for executable in &toolchain.executables {
            if let Some(parent) = executable.path.parent() {
                push(parent.to_path_buf());
                if parent.file_name().is_some_and(|name| name == "bin") {
                    if let Some(root) = parent.parent() {
                        if root
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with("Racket"))
                        {
                            push(root.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    if let Some(home) = &home {
        for relative in [
            ".cargo/bin",
            ".rustup",
            ".local/bin",
            ".bun/bin",
            ".deno/bin",
            ".local/share/lingopack/toolchains",
        ] {
            push(home.join(relative));
        }
    }
    paths
}

fn modified_source_inputs(
    initial: &SourceManifest,
    workspace: &Path,
    stages: &[Stage],
) -> Vec<String> {
    let mut ignored: Vec<String> = vec![".lingopack".into()];
    for stage in stages {
        for path in stage
            .outputs
            .iter()
            .chain(stage.cache.paths.iter())
            .chain(stage.cache.incremental_paths.iter())
        {
            if path != "." {
                ignored.push(
                    path.trim_start_matches("./")
                        .trim_end_matches('/')
                        .to_string(),
                );
            }
        }
    }
    let is_ignored = |path: &str| {
        ignored
            .iter()
            .any(|prefix| path == prefix || path.starts_with(&format!("{prefix}/")))
    };
    let mut modified = Vec::new();
    for entry in &initial.entries {
        if !matches!(
            entry.kind,
            SnapshotEntryKind::File | SnapshotEntryKind::Symlink
        ) {
            continue;
        }
        if is_ignored(&entry.path) {
            continue;
        }
        let path = workspace.join(&entry.path);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                modified.push(entry.path.clone());
                continue;
            }
        };
        if entry.kind == SnapshotEntryKind::Symlink {
            match fs::read_link(&path)
                .ok()
                .and_then(|t| t.to_str().map(|s| s.replace('\\', "/")))
            {
                Some(target) if Some(target.as_str()) == entry.symlink_target.as_deref() => {}
                _ => modified.push(entry.path.clone()),
            }
            continue;
        }
        if !metadata.is_file() {
            modified.push(entry.path.clone());
            continue;
        }
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(_) => {
                modified.push(entry.path.clone());
                continue;
            }
        };
        let mut hasher = sha2::Sha256::new();
        use sha2::Digest as _;
        let mut buffer = [0u8; 65536];
        let mut ok = true;
        loop {
            match std::io::Read::read(&mut file, &mut buffer) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buffer[..n]),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            modified.push(entry.path.clone());
            continue;
        }
        let out = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        let digest = Digest::from_bytes(bytes);
        if Some(digest) != entry.digest {
            modified.push(entry.path.clone());
        }
    }
    modified
}

async fn execute_inner(
    plan: BuildPlan,
    request: &BuildRequest,
    options: &ExecuteOptions,
    logger: BuildLogger,
    redactor: SecretRedactor,
) -> Result<BuildExecution> {
    let started_at = Utc::now();
    let start_instant = Instant::now();
    let mut snapshot_duration_ms: u64 = 0;
    let mut snapshot_start_offset_ms: Option<u64> = None;
    let mut snapshot_materialized = false;
    let mut cache_preflight_duration_ms: u64 = 0;
    let mut cache_preflight_entries: u64 = 0;
    let mut fast_export_duration_ms: u64 = 0;
    let mut fast_export_start_offset_ms: Option<u64> = None;
    let mut stage_max_concurrency: u64 = 0;
    let mut export_duration_ms: u64 = 0;
    let mut export_start_offset_ms: Option<u64> = None;
    plan.validate()?;
    let source_dir = fs::canonicalize(&request.source_dir).map_err(|e| {
        LingoPackError::InvalidInput(format!(
            "cannot resolve source directory {}: {e}",
            request.source_dir.display()
        ))
    })?;
    let temp = tempfile::Builder::new()
        .prefix("lingopack-build-")
        .tempdir()
        .map_err(|e| {
            LingoPackError::Backend(format!("cannot create private build workspace: {e}"))
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700));
    }
    let workspace = temp.path().join("workspace");
    let snapshot_options = SourceSnapshotOptions::for_source_tree_at(&source_dir);
    // In build-confirmation mode, first compute the source manifest without
    // copying or re-hashing the workspace. If every stage has a valid cache
    // entry the confirmation fast path returns without materializing a
    // multi-gigabyte workspace at all. Non-confirmation builds snapshot at
    // once as before; a confirmation cache miss copies the workspace below.
    let mut manifest_for_build = if options.build_confirmation {
        None
    } else {
        if snapshot_start_offset_ms.is_none() {
            snapshot_start_offset_ms = Some(start_instant.elapsed().as_millis() as u64);
        }
        let snapshot_started = Instant::now();
        let manifest = snapshot_source_tree(&source_dir, &workspace, &snapshot_options)?;
        snapshot_duration_ms =
            snapshot_duration_ms.saturating_add(snapshot_started.elapsed().as_millis() as u64);
        snapshot_materialized = true;
        if manifest.tree_digest != plan.source.tree_digest {
            return Err(LingoPackError::Security(format!("source tree changed since planning (plan {}, snapshot {}); refusing to build a stale plan", plan.source.tree_digest, manifest.tree_digest)));
        }
        logger.info(
            "source_snapshotted",
            None,
            &format!(
                "verified source snapshot {} ({} files)",
                manifest.tree_digest.short(),
                manifest.file_count
            ),
        );
        Some(manifest)
    };

    let store = ToolchainStore::open()?;
    let actual_backend =
        lingopack_sandbox::resolve_backend(plan.security.backend, plan.security.profile).map_err(
            |e| {
                logger.error("backend_unavailable", None, &format!("{e}"));
                e
            },
        )?;
    let egress_observer = telemetry::EgressAuditObserver::new(
        &state_dir(),
        telemetry::egress_audit_applicable(actual_backend, &plan.security.network),
    );
    let docker_image = selected_container_image(&plan, request);
    let toolchain_offline = request.offline || plan.security.network != NetworkPolicy::Allow;
    if actual_backend == BackendKind::Docker {
        let pull_policy = if request.offline {
            lingopack_sandbox::docker::ImagePullPolicy::Never
        } else {
            lingopack_sandbox::docker::ImagePullPolicy::from_env_or_request(
                request.image_pull_policy.as_deref(),
            )?
        };
        lingopack_sandbox::docker::ensure_image(&docker_image, pull_policy).map_err(|e| {
            logger.error("image_prepare_failed", None, &format!("{e}"));
            e
        })?;
    }
    if !options.build_confirmation
        && plan
            .artifact
            .formats
            .iter()
            .any(|format| matches!(format.as_str(), "docker" | "docker-daemon"))
    {
        // Prepare the runtime base image before spending minutes on build
        // stages. In particular `--optimized` needs a slim runtime image that
        // may not be present yet; failing early avoids wasting a full build on
        // a transient registry outage and leaves the image locally cached for
        // the export step.
        let runtime_image = selected_runtime_image(&plan, request);
        let pull_policy = if request.offline {
            lingopack_sandbox::docker::ImagePullPolicy::Never
        } else {
            lingopack_sandbox::docker::ImagePullPolicy::from_env_or_request(
                request.image_pull_policy.as_deref(),
            )?
        };
        lingopack_sandbox::docker::ensure_image(&runtime_image, pull_policy).map_err(|e| {
            logger.error(
                "runtime_image_prepare_failed",
                None,
                &format!("runtime base image '{runtime_image}': {e}"),
            );
            e
        })?;
    }
    let toolchains = if actual_backend == BackendKind::Docker {
        docker_toolchains(&plan, &docker_image)
    } else {
        resolve_toolchains(&store, &plan.toolchains, toolchain_offline).map_err(|e| {
            logger.error("toolchain_resolution_failed", None, &format!("{e}"));
            e
        })?
    };
    logger.info(
        "backend_selected",
        None,
        &format!(
            "execution backend: {actual_backend} (requested {}){}",
            plan.security.backend,
            if actual_backend == BackendKind::Docker {
                format!(" image {docker_image}")
            } else {
                String::new()
            }
        ),
    );

    let plan_digest = plan.plan_digest()?;
    let (trace_id, root_span_id) =
        telemetry::build_trace_context(&options.build_id, &plan_digest.to_hex());
    let effective_tenant_id = if let Some(claims) = &request.cache_identity {
        claims.organization_id.clone()
    } else {
        request
            .tenant_id
            .clone()
            .or_else(|| std::env::var("LINGOPACK_TENANT_ID").ok())
            .unwrap_or_else(current_local_tenant)
    };
    let stage_plan_digest = stage_cache_plan_digest(&plan)?;
    let cache_summary = Arc::new(Mutex::new(CacheSummary::default()));
    let (cache_store, shared_cache) = if plan.cache.enabled && plan.cache.reuse_allowed {
        let identity = if let Some(claims) = &request.cache_identity {
            CacheIdentity::new(
                &claims.organization_id,
                &claims.project_id,
                &claims.application_id,
                &claims.service_id,
                &claims.trust_domain,
                &plan.target.platform,
                &plan.target.architecture,
                &toolchains.fingerprint,
                plan.security.policy_version,
            )?
        } else {
            let tenant = effective_tenant_id.clone();
            let service_scope = plan.cache.scope.clone().unwrap_or_else(|| "default".into());
            // Include the canonical project path in the project identity so two
            // local projects with the same application name never share a
            // namespace, even when the same user builds both.
            let project_key = match std::env::var("LINGOPACK_CACHE_PROJECT_ID") {
                Ok(stable) if !stable.trim().is_empty() => {
                    format!("{}@{}", plan.application.name, stable.trim())
                }
                _ => format!("{}@{}", plan.application.name, source_dir.to_string_lossy()),
            };
            let project_id = Digest::sha256(project_key.as_bytes())
                .to_hex()
                .chars()
                .take(32)
                .collect::<String>();
            CacheIdentity::standalone(
                &tenant,
                &project_id,
                &service_scope,
                &plan.cache.trust_domain,
                &plan.target.platform,
                &plan.target.architecture,
                &toolchains.fingerprint,
                plan.security.policy_version,
            )?
        };
        let root = options
            .cache_root
            .clone()
            .unwrap_or_else(lingopack_cache::cache_root);
        let store =
            CacheStore::open(root, identity.clone(), plan.cache.max_size_mb).map_err(|e| {
                logger.error("cache_open_failed", None, &format!("{e}"));
                e
            })?;
        logger.debug(
            "cache_opened",
            None,
            &format!("tenant cache namespace {}", store.namespace()),
        );
        let shared = std::env::var("LINGOPACK_SHARED_CACHE_DIR")
            .ok()
            .map(|dir| dir.trim().to_string())
            .filter(|dir| !dir.is_empty())
            .and_then(|dir| {
                match CacheStore::open(PathBuf::from(dir), identity, plan.cache.max_size_mb) {
                    Ok(shared) if shared.root() != store.root() => {
                        logger.info(
                            "shared_cache_opened",
                            None,
                            &format!(
                                "shared L2 cache {} (tenant namespace {})",
                                shared.root().display(),
                                shared.namespace()
                            ),
                        );
                        Some(shared)
                    }
                    Ok(_) => {
                        logger.warn(
                            "shared_cache_ignored",
                            None,
                            "LINGOPACK_SHARED_CACHE_DIR points at the local L1 cache root; ignoring it",
                        );
                        None
                    }
                    Err(error) => {
                        logger.warn(
                            "shared_cache_open_failed",
                            None,
                            &format!("shared L2 cache disabled for this build: {error}"),
                        );
                        None
                    }
                }
            });
        (Some(store), shared)
    } else {
        (None, None)
    };
    let cache_namespace = cache_store
        .as_ref()
        .map(|store| store.namespace().to_string());
    let remote_cache = if plan.cache.enabled && plan.cache.reuse_allowed && !request.offline {
        remote_cache_from_env(&logger)
    } else {
        None
    };
    let package_store = if plan.cache.enabled && plan.cache.reuse_allowed {
        let configured = std::env::var("LINGOPACK_SHARED_PACKAGE_STORE_DIR").ok();
        let package_store_dir = match configured {
            // An explicit empty value opts out of package-store reuse.
            Some(value) if value.trim().is_empty() => None,
            Some(value) => Some(value.trim().to_string()),
            // Default to a tenant-scoped local store under the cache root so
            // package downloads survive stage-key invalidation and can be
            // shared across local projects without requiring opt-in setup.
            None => cache_store.as_ref().map(|store| {
                store
                    .root()
                    .join("package-store")
                    .to_string_lossy()
                    .to_string()
            }),
        };
        package_store_dir.and_then(|dir| match cache_store.as_ref() {
            Some(store) => match store.package_store(&dir) {
                Ok(package_store) => {
                    logger.info(
                        "package_store_opened",
                        None,
                        &format!(
                            "package download store {} (namespace {})",
                            package_store.root().display(),
                            package_store.namespace()
                        ),
                    );
                    Some(package_store)
                }
                Err(error) => {
                    logger.warn(
                        "package_store_open_failed",
                        None,
                        &format!("shared package store disabled for this build: {error}"),
                    );
                    None
                }
            },
            None => None,
        })
    } else {
        None
    };

    let mut secret_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut secret_keys: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("LINGOPACK_SECRET_"))
        .collect();
    secret_keys.sort();
    for key in secret_keys {
        if let Ok(value) = std::env::var(&key) {
            let short = key.trim_start_matches("LINGOPACK_SECRET_").to_string();
            if !short.is_empty() {
                secret_vars.insert(short, value);
            }
        }
    }
    // Every explicit secret name/value is a build input too. Only a keyed
    // digest enters stage, incremental, and container-image reuse keys; raw
    // values remain confined to the ephemeral child environment.
    let secret_environment_digest = if secret_vars.is_empty() {
        None
    } else {
        let explicit_key_hex = match std::env::var("LINGOPACK_SECRET_FINGERPRINT_KEY_HEX") {
            Ok(value) if !value.trim().is_empty() => Some(value),
            _ => match std::env::var("LINGOPACK_SECRET_FINGERPRINT_KEY_FILE") {
                Ok(path) if !path.trim().is_empty() => match fs::read_to_string(path.trim()) {
                    Ok(contents) if !contents.trim().is_empty() => Some(contents),
                    Ok(_) => None,
                    Err(error) => {
                        logger.warn(
                            "secret_fingerprint_key_warning",
                            None,
                            &format!("cannot read secret fingerprint key file: {error}; falling back to the cache signing key"),
                        );
                        None
                    }
                },
                _ => None,
            },
        };
        let explicit_digest = explicit_key_hex.as_deref().and_then(|key| {
            match lingopack_cache::secret_environment_digest_from_key_hex(key, &secret_vars) {
                Ok(digest) => Some(digest),
                Err(error) => {
                    logger.warn(
                        "secret_fingerprint_key_warning",
                        None,
                        &format!("invalid secret fingerprint key: {error}; falling back to the cache signing key"),
                    );
                    None
                }
            }
        });
        let shared_digest = if explicit_digest.is_some() {
            None
        } else {
            match shared_cache.as_ref() {
                Some(shared) => match shared.secret_environment_digest(&secret_vars) {
                    Ok(digest) => Some(digest),
                    Err(error) => {
                        logger.warn(
                        "shared_cache_key_warning",
                        None,
                        &format!(
                            "could not derive the shared-cache secret fingerprint key: {error}; using the local cache key"
                        ),
                    );
                        None
                    }
                },
                None => None,
            }
        };
        Some(match shared_digest {
            Some(digest) => digest,
            None => match explicit_digest {
                Some(digest) => digest,
                None => match cache_store.as_ref() {
                    Some(store) => store.secret_environment_digest(&secret_vars)?,
                    None => lingopack_cache::ephemeral_secret_environment_digest(&secret_vars)?,
                },
            },
        })
    };
    let allowed_read_paths = compute_allowed_read_paths(&store, &toolchains);

    if manifest_for_build.is_none() {
        if snapshot_start_offset_ms.is_none() {
            snapshot_start_offset_ms = Some(start_instant.elapsed().as_millis() as u64);
        }
        let snapshot_started = Instant::now();
        let scanned = scan_source_tree(&source_dir, &snapshot_options)?;
        snapshot_duration_ms =
            snapshot_duration_ms.saturating_add(snapshot_started.elapsed().as_millis() as u64);
        if scanned.tree_digest != plan.source.tree_digest {
            return Err(LingoPackError::Security(format!("source tree changed since planning (plan {}, snapshot {}); refusing to build a stale plan", plan.source.tree_digest, scanned.tree_digest)));
        }
        logger.info(
            "source_snapshotted",
            None,
            &format!(
                "verified source snapshot {} ({} files)",
                scanned.tree_digest.short(),
                scanned.file_count
            ),
        );
        manifest_for_build = Some(scanned);
    }

    let context = Arc::new(StageContext {
        workspace: workspace.clone(),
        plan: Arc::new(plan.clone()),
        cache: cache_store,
        shared_cache,
        remote_cache,
        package_store,
        cache_reuse_allowed: plan.cache.enabled && plan.cache.reuse_allowed,
        toolchains: toolchains.clone(),
        redactor: redactor.clone(),
        logger: logger.clone(),
        cancel: options.cancel.clone(),
        allowed_read_paths,
        secret_vars,
        cache_summary: cache_summary.clone(),
        actual_backend,
        container_image: if actual_backend == BackendKind::Docker {
            Some(docker_image.clone())
        } else {
            None
        },
        build_started: start_instant,
        trace_id: trace_id.clone(),
        telemetry: Arc::new(Mutex::new(telemetry::TelemetryCollector::default())),
    });
    let layers = execution_layers(&plan.stages)?;
    let stage_by_id: BTreeMap<&str, &Stage> =
        plan.stages.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut stage_order: BTreeMap<String, usize> = plan
        .stages
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.clone(), i))
        .collect();
    let mut all_results: Vec<StageResult> = Vec::new();
    // Stage keys depend only on the plan, source inputs, toolchain, and
    // dependency keys, so compute every key up front. This enables an
    // all-cache-hit image-only fast path that avoids extracting gigabytes of
    // stage caches only to reuse an identical Docker image.
    let mut stage_keys: BTreeMap<String, Digest> = BTreeMap::new();
    let mut stage_incremental_keys: BTreeMap<String, Digest> = BTreeMap::new();
    let stage_key_planning_started = Instant::now();
    {
        let mut dependency_keys: BTreeMap<String, Digest> = BTreeMap::new();
        for stage in &plan.stages {
            let key = make_stage_key(
                &plan,
                &stage_plan_digest,
                stage,
                &dependency_keys,
                &toolchains,
                actual_backend,
                secret_environment_digest,
                manifest_for_build
                    .as_ref()
                    .expect("manifest initialized above"),
            )?;
            if !stage.cache.incremental_paths.is_empty() {
                let environment_digest = stage_environment_digest(
                    &plan,
                    stage,
                    actual_backend,
                    &toolchains,
                    secret_environment_digest.as_ref(),
                );
                let incremental_key = incremental_cache_key(
                    &stage_plan_digest,
                    stage,
                    &toolchains.fingerprint,
                    &environment_digest,
                    &dependency_keys,
                )?;
                stage_incremental_keys.insert(stage.id.clone(), incremental_key);
            }
            dependency_keys.insert(stage.id.clone(), key);
            stage_keys.insert(stage.id.clone(), key);
        }
    }
    let stage_key_planning_duration_ms = stage_key_planning_started.elapsed().as_millis() as u64;
    let image_reuse_key = container_image_reuse_key(&stage_keys);
    let image_only = !options.build_confirmation
        && !options.output_requested
        && plan.runtime.kind != RuntimeKind::StaticSite
        && !plan.artifact.formats.is_empty()
        && plan
            .artifact
            .formats
            .iter()
            .all(|format| matches!(format.as_str(), "docker" | "docker-daemon"));
    let mut fast_image: Option<ExportResult> = None;
    if image_only
        && context.cache_reuse_allowed
        && !plan.stages.is_empty()
        && plan.stages.iter().all(|stage| stage.cache.enabled)
    {
        if let Some(store) = context.cache.as_ref() {
            let preflight_started = Instant::now();
            let mut all_entries_valid = true;
            for stage in &plan.stages {
                cache_preflight_entries = cache_preflight_entries.saturating_add(1);
                match store.has_valid_entry(&stage_keys[&stage.id]) {
                    Ok(true) => {}
                    Ok(false) => {
                        all_entries_valid = false;
                        break;
                    }
                    Err(error) => {
                        logger.warn(
                            "cache_preflight_warning",
                            Some(&stage.id),
                            &format!("could not preflight cached stage: {error}"),
                        );
                        all_entries_valid = false;
                        break;
                    }
                }
            }
            cache_preflight_duration_ms = cache_preflight_duration_ms
                .saturating_add(preflight_started.elapsed().as_millis() as u64);
            if all_entries_valid {
                let preflight = ExportOptions {
                    build_id: options.build_id.clone(),
                    output_dir: options.output_dir.clone(),
                    base_image: Some(selected_runtime_image(&plan, request)),
                    docker_tag: request.docker_tag.clone(),
                    optimized: request.optimized,
                    reuse_image_key: Some(image_reuse_key.to_hex()),
                    allow_image_reuse: true,
                    ..ExportOptions::default()
                };
                let reuse_start_offset_ms = start_instant.elapsed().as_millis() as u64;
                let reuse_started = Instant::now();
                let reused = lingopack_artifacts::try_reuse_container_image(&plan, &preflight);
                let reuse_ms = reuse_started.elapsed().as_millis() as u64;
                if let Some(export) = reused {
                    fast_export_duration_ms = fast_export_duration_ms.saturating_add(reuse_ms);
                    if fast_export_start_offset_ms.is_none() {
                        fast_export_start_offset_ms = Some(reuse_start_offset_ms);
                    }
                    for stage in &plan.stages {
                        all_results.push(StageResult {
                            id: stage.id.clone(),
                            status: "succeeded".into(),
                            duration_ms: 0,
                            cache: "hit".into(),
                            exit_code: Some(0),
                            cache_key: Some(stage_keys[&stage.id].to_string()),
                            backend: Some(actual_backend),
                        });
                    }
                    update_cache_summary(&cache_summary, |summary| {
                        summary.hits += plan.stages.len() as u64;
                    });
                    logger.info(
                        "image_cache_fast_path",
                        None,
                        &format!(
                            "all {} stage cache entries are valid and the cached container image matches; reused image without restoring stage caches or rerunning stages",
                            plan.stages.len()
                        ),
                    );
                    fast_image = Some(export);
                }
            }
        }
    }
    // Build confirmation only needs proof that every stage is up to date or
    // can execute successfully. When every stage has a valid signed L1 entry,
    // the cached outputs are not consumed by any downstream work (there is no
    // artifact or image export), so avoid extracting multi-gigabyte archives
    // just to confirm success. This mirrors the image-only reuse fast path and
    // keeps warm confirmation runs in the sub-second/low-second range instead
    // of spending tens of seconds restoring node_modules/target trees.
    let mut confirmation_fast_path = false;
    if options.build_confirmation
        && !plan.stages.is_empty()
        && context.cache_reuse_allowed
        && plan.stages.iter().all(|stage| stage.cache.enabled)
    {
        if let Some(store) = context.cache.as_ref() {
            let preflight_started = Instant::now();
            let mut all_entries_valid = true;
            for stage in &plan.stages {
                cache_preflight_entries = cache_preflight_entries.saturating_add(1);
                match store.has_valid_entry(&stage_keys[&stage.id]) {
                    Ok(true) => {}
                    Ok(false) => {
                        all_entries_valid = false;
                        break;
                    }
                    Err(error) => {
                        logger.warn(
                            "cache_preflight_warning",
                            Some(&stage.id),
                            &format!("could not preflight cached stage: {error}"),
                        );
                        all_entries_valid = false;
                        break;
                    }
                }
            }
            cache_preflight_duration_ms = cache_preflight_duration_ms
                .saturating_add(preflight_started.elapsed().as_millis() as u64);
            if all_entries_valid {
                for stage in &plan.stages {
                    all_results.push(StageResult {
                        id: stage.id.clone(),
                        status: "succeeded".into(),
                        duration_ms: 0,
                        cache: "hit".into(),
                        exit_code: Some(0),
                        cache_key: Some(stage_keys[&stage.id].to_string()),
                        backend: Some(actual_backend),
                    });
                }
                update_cache_summary(&cache_summary, |summary| {
                    summary.hits += plan.stages.len() as u64;
                });
                logger.info(
                    "build_confirmation_fast_path",
                    None,
                    &format!(
                        "all {} stage cache entries are valid; build confirmed without restoring stage outputs",
                        plan.stages.len()
                    ),
                );
                confirmation_fast_path = true;
            }
        }
    }
    if options.build_confirmation && !confirmation_fast_path {
        // Fast path missed: materialize and independently verify the private
        // workspace before executing any stage.
        let snapshot_started = Instant::now();
        let copied = snapshot_source_tree(&source_dir, &workspace, &snapshot_options)?;
        snapshot_duration_ms =
            snapshot_duration_ms.saturating_add(snapshot_started.elapsed().as_millis() as u64);
        snapshot_materialized = true;
        if copied.tree_digest != plan.source.tree_digest {
            return Err(LingoPackError::Security(format!("source tree changed since planning (plan {}, snapshot {}); refusing to build a stale plan", plan.source.tree_digest, copied.tree_digest)));
        }
        manifest_for_build = Some(copied);
    }
    let initial_manifest =
        manifest_for_build.expect("source manifest ready before executing stages");
    let max_parallel_host = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(4);
    let cpu_slots = ((plan.resources.cpu_millis / 1000).max(1)) as usize;
    let memory_slots = ((plan.resources.memory_mib / 128).max(1)) as usize;

    let pre_stage_elapsed_ms = start_instant.elapsed().as_millis() as u64;
    let stage_phase_started = Instant::now();
    if fast_image.is_none() && !confirmation_fast_path {
        for (layer_index, layer) in layers.iter().enumerate() {
            if options.cancel.is_cancelled() {
                return Err(LingoPackError::Cancelled);
            }
            let stages: Vec<&Stage> = layer
                .iter()
                .filter_map(|id| stage_by_id.get(id.as_str()).copied())
                .collect();
            let concurrency = if stages.len() > 1 && layer_can_run_concurrently(&stages) {
                stages
                    .len()
                    .min(max_parallel_host)
                    .min(cpu_slots)
                    .min(memory_slots)
                    .max(1)
            } else {
                1
            };
            let stage_resources = ResourceLimits {
                cpu_millis: (plan.resources.cpu_millis / concurrency as u32).max(250),
                memory_mib: (plan.resources.memory_mib / concurrency as u64).max(128),
                ..plan.resources.clone()
            };
            stage_max_concurrency = stage_max_concurrency.max(concurrency as u64);
            let mut layer_fields = BTreeMap::new();
            layer_fields.insert("layer_index".to_string(), serde_json::json!(layer_index));
            layer_fields.insert("stage_count".to_string(), serde_json::json!(stages.len()));
            layer_fields.insert("concurrency".to_string(), serde_json::json!(concurrency));
            layer_fields.insert(
                "cpu_millis".to_string(),
                serde_json::json!(stage_resources.cpu_millis),
            );
            layer_fields.insert(
                "memory_mib".to_string(),
                serde_json::json!(stage_resources.memory_mib),
            );
            logger.emit(
                "debug",
                "stage_layer_scheduled",
                None,
                &format!(
                    "executing stage layer {layer_index} with {} stage(s) at concurrency {concurrency}",
                    stages.len()
                ),
                layer_fields,
            );
            let mut layer_results: Vec<StageResult> = Vec::new();
            if concurrency <= 1 {
                for stage in &stages {
                    let key = stage_keys[&stage.id];
                    let result = execute_one_stage(
                        context.clone(),
                        (*stage).clone(),
                        key,
                        stage_incremental_keys.get(&stage.id).copied(),
                        stage_resources.clone(),
                    )
                    .await?;
                    layer_results.push(result);
                }
            } else {
                let mut join_set = tokio::task::JoinSet::new();
                for stage in &stages {
                    let ctx = context.clone();
                    let stage = (*stage).clone();
                    let key = stage_keys[&stage.id];
                    let incremental_key = stage_incremental_keys.get(&stage.id).copied();
                    let resources = stage_resources.clone();
                    join_set.spawn(async move {
                        let id = stage.id.clone();
                        let result =
                            execute_one_stage(ctx, stage, key, incremental_key, resources).await;
                        (id, result)
                    });
                }
                let mut failure: Option<LingoPackError> = None;
                while let Some(joined) = join_set.join_next().await {
                    match joined {
                        Ok((_, Ok(result))) => layer_results.push(result),
                        Ok((_, Err(error))) => {
                            failure = Some(error);
                            join_set.abort_all();
                            break;
                        }
                        Err(join_error) => {
                            failure = Some(LingoPackError::Other(format!(
                                "stage task failed: {join_error}"
                            )));
                            join_set.abort_all();
                            break;
                        }
                    }
                }
                if let Some(error) = failure {
                    return Err(error);
                }
                layer_results.sort_by_key(|result| {
                    stage_order.get(&result.id).copied().unwrap_or(usize::MAX)
                });
            }
            for result in &layer_results {
                logger.info(
                    "stage_finished",
                    Some(&result.id),
                    &format!(
                        "stage '{}' {} in {} ms (cache: {})",
                        result.id, result.status, result.duration_ms, result.cache
                    ),
                );
            }
            all_results.extend(layer_results);
        }
    }
    let stage_phase_duration_ms = if fast_image.is_some() || confirmation_fast_path {
        0
    } else {
        stage_phase_started.elapsed().as_millis() as u64
    };
    let network_accounting = egress_observer.finish();
    all_results.sort_by_key(|result| stage_order.get(&result.id).copied().unwrap_or(usize::MAX));
    let _ = &mut stage_order;
    if options.prewarm_builder_layers && actual_backend == BackendKind::Docker {
        if let Some(store) = context.cache.as_ref() {
            match docker_image_full_id(&docker_image) {
                Some(base_image_id) => {
                    for stage in &plan.stages {
                        if !stage.cache.enabled {
                            continue;
                        }
                        let Some(key) = stage_keys.get(&stage.id).copied() else {
                            continue;
                        };
                        match create_builder_layer_image(
                            store,
                            &plan.application.name,
                            stage,
                            key,
                            &docker_image,
                            &base_image_id,
                        ) {
                            Ok(Some(layer)) => logger.info(
                                "builder_layer_created",
                                Some(&stage.id),
                                &format!(
                                    "prewarmed builder layer {} ({}) for stage '{}'",
                                    layer.image_ref, layer.image_id, layer.stage_id
                                ),
                            ),
                            Ok(None) => {}
                            Err(error) => logger.warn(
                                "builder_layer_creation_warning",
                                Some(&stage.id),
                                &format!("could not create prewarmed builder layer: {error}"),
                            ),
                        }
                    }
                }
                None => logger.warn(
                    "builder_layer_creation_warning",
                    None,
                    "could not determine the full base image ID for prewarmed builder layers",
                ),
            }
        }
    }

    let integrity_check_started = Instant::now();
    let modified_source = if confirmation_fast_path
        || (!all_results.is_empty() && all_results.iter().all(|result| result.cache == "hit"))
    {
        // No stage executed in the workspace (all results came from verified
        // cache entries or the confirmation fast path), so no source input can
        // have been modified. Skip a full re-hash of large source trees.
        Vec::new()
    } else {
        modified_source_inputs(&initial_manifest, &workspace, &plan.stages)
    };
    let integrity_check_duration_ms = integrity_check_started.elapsed().as_millis() as u64;
    if !modified_source.is_empty() {
        if request.reproducible {
            return Err(LingoPackError::Security(format!(
                "reproducible build failed source-integrity check; modified source inputs: {}",
                modified_source.join(", ")
            )));
        }
        logger.warn(
            "source_modified",
            None,
            &format!(
                "build modified {} source input(s) outside declared outputs: {}",
                modified_source.len(),
                modified_source.join(", ")
            ),
        );
    }
    if options.cancel.is_cancelled() {
        return Err(LingoPackError::Cancelled);
    }

    let finished_at = Utc::now();
    let cache_summary_snapshot = cache_summary.lock().map(|s| s.clone()).unwrap_or_default();
    let toolchain_evidence: Vec<lingopack_artifacts::ToolchainEvidence> = toolchains
        .evidence
        .iter()
        .map(|e| lingopack_artifacts::ToolchainEvidence {
            id: e.id.clone(),
            version: e.version.clone(),
            fingerprint: e.fingerprint.clone(),
            executables: e.executables.clone(),
        })
        .collect();
    let stage_summaries: Vec<StageSummary> = all_results
        .iter()
        .map(|r| StageSummary {
            id: r.id.clone(),
            status: r.status.clone(),
            duration_ms: r.duration_ms,
            cache: r.cache.clone(),
            exit_code: r.exit_code,
        })
        .collect();
    let export_options = ExportOptions {
        build_id: options.build_id.clone(),
        output_dir: options.output_dir.clone(),
        started_at: started_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        finished_at: finished_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        duration_ms: start_instant.elapsed().as_millis() as u64,
        backend: actual_backend,
        cache: cache_summary_snapshot.clone(),
        stages: stage_summaries,
        toolchains: toolchain_evidence,
        source_manifest: Some(initial_manifest.clone()),
        signing_key_path: None,
        base_image: Some(selected_runtime_image(&plan, request)),
        docker_tag: request.docker_tag.clone(),
        optimized: request.optimized,
        allow_clone: true,
        secret_redactor: redactor.clone(),
        source_modified: modified_source.clone(),
        advisory_policy: request
            .advisory_policy
            .clone()
            .or_else(|| std::env::var("LINGOPACK_ADVISORY_POLICY").ok())
            .unwrap_or_else(|| "off".into())
            .trim()
            .to_ascii_lowercase(),
        // Always record the key so a cold build populates the daemon-image
        // cache; only an all-stage cache hit is allowed to reuse it.
        reuse_image_key: Some(image_reuse_key.to_hex()),
        allow_image_reuse: !all_results.is_empty()
            && all_results.iter().all(|result| result.cache == "hit"),
        container_context_key: Some({
            let seed = format!("{}@{}", plan.application.name, source_dir.to_string_lossy());
            Digest::sha256(seed.as_bytes())
                .to_hex()
                .chars()
                .take(32)
                .collect()
        }),
    };
    let export_block_start_offset_ms = start_instant.elapsed().as_millis() as u64;
    let export_started = Instant::now();
    let export = if options.build_confirmation {
        logger.info(
            "build_confirmation",
            None,
            "build confirmation mode: all stages succeeded; skipping artifact and container export",
        );
        lingopack_artifacts::ExportResult::default()
    } else if let Some(export) = fast_image {
        export
    } else if image_only {
        logger.info(
            "image_export",
            None,
            "building container image in the local Docker daemon (no output directory)",
        );
        export_container_image(&plan, &workspace, &export_options)?
    } else {
        logger.info(
            "artifact_export",
            None,
            "assembling artifacts, SBOMs, provenance, signatures, and deployment contract",
        );
        export_artifacts(&plan, &workspace, &export_options)?
    };
    if !options.build_confirmation {
        export_duration_ms = export_duration_ms
            .saturating_add(fast_export_duration_ms)
            .saturating_add(export_started.elapsed().as_millis() as u64);
        if export_start_offset_ms.is_none() {
            export_start_offset_ms =
                fast_export_start_offset_ms.or(Some(export_block_start_offset_ms));
        }
    }

    let observed_stage_spans = context
        .telemetry
        .lock()
        .map(|collector| collector.stage_spans.clone())
        .unwrap_or_default();
    let stage_spans: Vec<StageSpan> = all_results
        .iter()
        .map(|result| {
            if let Some(span) = observed_stage_spans.get(&result.id) {
                return span.clone();
            }
            // Fast paths add stage results without running execute_one_stage;
            // synthesize the equivalent span from the existing result.
            let stage = stage_by_id.get(result.id.as_str()).copied();
            StageSpan {
                span_id: telemetry::derive_span_id(&trace_id, &format!("stage:{}", result.id)),
                stage_id: result.id.clone(),
                kind: stage.map(|stage| stage.kind).unwrap_or_default(),
                status: result.status.clone(),
                duration_ms: result.duration_ms,
                cache: result.cache.clone(),
                cache_layer: Some("l1".to_string()),
                cache_key: result.cache_key.clone(),
                backend: result.backend.or(Some(actual_backend)),
                start_offset_ms: 0,
                cache_lookup_ms: 0,
                cache_restore_ms: 0,
                cache_write_ms: 0,
                incremental_cache_hit: false,
                effective_cpu_millis: plan.resources.cpu_millis,
                effective_memory_mib: plan.resources.memory_mib,
            }
        })
        .collect();
    let usage = telemetry::billed_usage(&stage_spans);
    let (artifact_output_bytes, artifact_output_files, container_image_bytes) =
        telemetry::artifact_output_accounting(&export);
    let queue_wait_ms = options.queued_at.as_ref().map(|queued_at| {
        let started_ms = started_at.timestamp_millis();
        let queued_ms = queued_at.timestamp_millis();
        started_ms.saturating_sub(queued_ms).max(0) as u64
    });
    let total_duration_ms = start_instant.elapsed().as_millis() as u64;
    let started_at_unix_ms = started_at.timestamp_millis().max(0) as u64;
    let finished_at_unix_ms = started_at_unix_ms.saturating_add(total_duration_ms);
    let build_telemetry = BuildTelemetry {
        schema_version: telemetry::TELEMETRY_SCHEMA_VERSION,
        trace_id: trace_id.clone(),
        span_id: root_span_id.clone(),
        build_id: options.build_id.clone(),
        backend: actual_backend,
        build_confirmation: options.build_confirmation,
        plan_digest: plan_digest.to_hex(),
        source_digest: plan.source.tree_digest.to_hex(),
        started_at_unix_ms,
        finished_at_unix_ms,
        total_duration_ms,
        planning_duration_ms: options.planning_duration_ms,
        preparation_duration_ms: pre_stage_elapsed_ms.saturating_sub(snapshot_duration_ms),
        snapshot_duration_ms,
        snapshot_start_offset_ms,
        stage_planning_duration_ms: stage_key_planning_duration_ms,
        stage_duration_ms: stage_phase_duration_ms,
        stage_layers: layers.len() as u64,
        stage_max_concurrency,
        integrity_check_duration_ms,
        export_duration_ms,
        export_start_offset_ms,
        cache: CacheTelemetry {
            lookup_duration_ms: stage_spans.iter().map(|span| span.cache_lookup_ms).sum(),
            restore_duration_ms: stage_spans.iter().map(|span| span.cache_restore_ms).sum(),
            write_duration_ms: stage_spans.iter().map(|span| span.cache_write_ms).sum(),
            preflight_duration_ms: cache_preflight_duration_ms,
            preflight_entries: cache_preflight_entries,
            hits: cache_summary_snapshot.hits,
            misses: cache_summary_snapshot.misses,
        },
        stages: stage_spans,
        accounting: TenantAccounting {
            tenant_id: effective_tenant_id.clone(),
            namespace: cache_namespace.clone(),
            billed_cpu_millis_seconds: usage.cpu_millis_seconds,
            billed_memory_mib_seconds: usage.memory_mib_seconds,
            billed_stage_duration_ms: usage.stage_duration_ms,
            disk: DiskAccounting {
                source_snapshot_bytes: initial_manifest.total_bytes,
                source_snapshot_files: initial_manifest.file_count,
                snapshot_materialized,
                artifact_output_bytes,
                artifact_output_files,
                container_image_bytes,
            },
            cache: CacheAccounting {
                bytes_restored: cache_summary_snapshot.bytes_restored,
                bytes_written: cache_summary_snapshot.bytes_stored,
            },
            network: network_accounting,
            queue_wait_ms,
        },
    };

    let mut record_request = request.clone();
    record_request.source_dir = source_dir.clone();
    record_request.output_dir = export.output_dir.clone();
    let record = BuildRecord {
        schema_version: 1,
        build_id: options.build_id.clone(),
        created_at: finished_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        request: record_request,
        output_dir: export.output_dir.clone(),
        plan_digest,
        artifact_digest: export.artifact_digest,
        source_digest: plan.source.tree_digest,
        duration_ms: total_duration_ms,
        backend: actual_backend,
        cache: cache_summary_snapshot.clone(),
        stages: all_results.clone(),
        toolchain_fingerprint: toolchains.fingerprint.clone(),
        telemetry: build_telemetry.clone(),
    };
    if let Err(error) = save_build_record(&record, options.state_dir.as_deref()) {
        logger.warn(
            "build_record_warning",
            None,
            &format!("could not save reproducibility build record: {error}"),
        );
    }

    let mut telemetry_fields = BTreeMap::new();
    telemetry_fields.insert(
        "trace_id".to_string(),
        serde_json::Value::String(build_telemetry.trace_id.clone()),
    );
    telemetry_fields.insert(
        "total_duration_ms".to_string(),
        serde_json::json!(build_telemetry.total_duration_ms),
    );
    telemetry_fields.insert(
        "snapshot_duration_ms".to_string(),
        serde_json::json!(build_telemetry.snapshot_duration_ms),
    );
    telemetry_fields.insert(
        "stage_duration_ms".to_string(),
        serde_json::json!(build_telemetry.stage_duration_ms),
    );
    telemetry_fields.insert(
        "export_duration_ms".to_string(),
        serde_json::json!(build_telemetry.export_duration_ms),
    );
    telemetry_fields.insert(
        "cache_lookup_duration_ms".to_string(),
        serde_json::json!(build_telemetry.cache.lookup_duration_ms),
    );
    telemetry_fields.insert(
        "cache_restore_duration_ms".to_string(),
        serde_json::json!(build_telemetry.cache.restore_duration_ms),
    );
    telemetry_fields.insert(
        "cache_write_duration_ms".to_string(),
        serde_json::json!(build_telemetry.cache.write_duration_ms),
    );
    telemetry_fields.insert(
        "stage_count".to_string(),
        serde_json::json!(build_telemetry.stages.len()),
    );
    telemetry_fields.insert(
        "billed_cpu_millis_seconds".to_string(),
        serde_json::json!(build_telemetry.accounting.billed_cpu_millis_seconds),
    );
    telemetry_fields.insert(
        "billed_memory_mib_seconds".to_string(),
        serde_json::json!(build_telemetry.accounting.billed_memory_mib_seconds),
    );
    logger.emit(
        "debug",
        "build_telemetry",
        None,
        "build telemetry and accounting recorded",
        telemetry_fields,
    );
    if let Some(wait) = queue_wait_ms {
        let mut queue_fields = BTreeMap::new();
        queue_fields.insert("queue_wait_ms".to_string(), serde_json::json!(wait));
        logger.emit(
            "debug",
            "queue_wait",
            None,
            &format!("request waited {wait} ms in the queue before execution"),
            queue_fields,
        );
    }
    let otel_outcome = telemetry::export_otel_telemetry_from_env(&build_telemetry);
    if otel_outcome.enabled {
        let mut otel_fields = BTreeMap::new();
        otel_fields.insert(
            "traces_written".to_string(),
            serde_json::json!(otel_outcome.traces_written),
        );
        otel_fields.insert(
            "metrics_written".to_string(),
            serde_json::json!(otel_outcome.metrics_written),
        );
        otel_fields.insert("errors".to_string(), serde_json::json!(otel_outcome.errors));
        if otel_outcome.errors > 0 {
            logger.emit(
                "warn",
                "otel_export_warning",
                None,
                "OpenTelemetry telemetry export failed; the build result is unaffected",
                otel_fields,
            );
        } else {
            logger.emit(
                "debug",
                "otel_export",
                None,
                "exported OpenTelemetry-compatible trace and metric telemetry",
                otel_fields,
            );
        }
    }

    let workspace_path = if options.keep_workspace {
        let kept = temp.keep();
        logger.info(
            "workspace_kept",
            None,
            &format!("workspace preserved at {}", kept.display()),
        );
        Some(kept)
    } else {
        None
    };
    let duration_ms = total_duration_ms;
    let summary = if options.build_confirmation {
        "build confirmation succeeded (no artifact or container image exported)".to_string()
    } else if let Some(image) = &export.image {
        format!("container image {} ({})", image.image_ref, image.image_id)
    } else {
        format!(
            "artifact digest {}",
            export
                .artifact_digest
                .map(|d| d.to_string())
                .unwrap_or_else(|| "unknown".into())
        )
    };
    logger.info(
        "build_succeeded",
        None,
        &format!(
            "build {} completed in {} ms; {}",
            options.build_id, duration_ms, summary
        ),
    );
    Ok(BuildExecution {
        build_id: options.build_id.clone(),
        plan_digest,
        artifact_digest: export.artifact_digest,
        output_dir: export.output_dir.clone(),
        export,
        stage_results: all_results,
        cache: cache_summary_snapshot,
        backend: actual_backend,
        build_confirmation: options.build_confirmation,
        duration_ms,
        workspace_path,
        source_modified: modified_source,
        events: logger.events(),
        telemetry: build_telemetry,
    })
}

/// Execute a validated build plan. The source directory is snapshotted into a
/// private workspace and verified against the plan's source digest before any
/// stage runs. Independent stages with non-overlapping working directories may
/// execute concurrently within the plan's CPU/memory envelope.
pub async fn execute_build_logged(
    plan: &BuildPlan,
    request: &BuildRequest,
    options: &ExecuteOptions,
) -> (Result<BuildExecution>, Vec<lingopack_logging::LogEvent>) {
    let mut canonical_plan = plan.clone();
    if let Err(error) = canonical_plan.validate() {
        return (Err(error), Vec::new());
    }
    if let Err(error) = canonical_plan.canonicalize() {
        return (Err(error), Vec::new());
    }
    let mut redactor = SecretRedactor::new();
    redactor.add_from_env_prefix("LINGOPACK_SECRET_");
    let logger = BuildLogger::new(
        options.build_id.clone(),
        redactor.clone(),
        request.json,
        request.verbose,
        false,
    );
    let result = execute_inner(canonical_plan, request, options, logger.clone(), redactor).await;
    if let Err(error) = &result {
        if !matches!(error, LingoPackError::Cancelled) {
            let category = error.category();
            let mut fields = BTreeMap::new();
            fields.insert("category".into(), serde_json::json!(category.as_str()));
            fields.insert("code".into(), serde_json::json!(error.code()));
            fields.insert("exit_code".into(), serde_json::json!(error.exit_code()));
            if let Some(stage) = error.stage() {
                fields.insert("stage".into(), serde_json::json!(stage));
            }
            logger.emit("error", "build_failed", None, &format!("{error}"), fields);
        } else {
            logger.warn("build_cancelled", None, "build cancelled");
        }
    }
    (result, logger.events())
}

pub async fn execute_build(
    plan: &BuildPlan,
    request: &BuildRequest,
    options: &ExecuteOptions,
) -> Result<BuildExecution> {
    execute_build_logged(plan, request, options).await.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::model::StageKind;

    #[test]
    fn incremental_cache_key_is_stable_and_scoped() {
        let stage = Stage {
            id: "build".into(),
            description: String::new(),
            kind: StageKind::Build,
            depends_on: vec![],
            working_directory: ".".into(),
            commands: vec![],
            environment: Default::default(),
            inputs: vec![".".into()],
            outputs: vec![".next".into()],
            cache: Default::default(),
            network: Default::default(),
            timeout_secs: 60,
        };
        let plan = Digest::sha256(b"plan");
        let env_a = Digest::sha256(b"env-a");
        let deps_a: BTreeMap<String, Digest> = BTreeMap::new();
        let mut deps_b = deps_a.clone();
        deps_b.insert("install".into(), Digest::sha256(b"install-key"));
        let a = incremental_cache_key(&plan, &stage, "toolchain-a", &env_a, &deps_a).unwrap();
        assert_eq!(
            a,
            incremental_cache_key(&plan, &stage, "toolchain-a", &env_a, &deps_a).unwrap()
        );
        assert_ne!(
            a,
            incremental_cache_key(
                &Digest::sha256(b"plan-2"),
                &stage,
                "toolchain-a",
                &env_a,
                &deps_a
            )
            .unwrap()
        );
        assert_ne!(
            a,
            incremental_cache_key(&plan, &stage, "toolchain-b", &env_a, &deps_a).unwrap()
        );
        assert_ne!(
            a,
            incremental_cache_key(
                &plan,
                &stage,
                "toolchain-a",
                &Digest::sha256(b"env-b"),
                &deps_a,
            )
            .unwrap()
        );
        let mut other = stage.clone();
        other.id = "build-2".into();
        assert_ne!(
            a,
            incremental_cache_key(&plan, &other, "toolchain-a", &env_a, &deps_a).unwrap()
        );
        let mut dependent = stage.clone();
        dependent.depends_on = vec!["install".into()];
        let deps_install_a = deps_b.clone();
        let mut deps_install_b = deps_install_a.clone();
        deps_install_b.insert("install".into(), Digest::sha256(b"install-key-2"));
        let before_dep_change =
            incremental_cache_key(&plan, &dependent, "toolchain-a", &env_a, &deps_install_a)
                .unwrap();
        assert_ne!(
            before_dep_change,
            incremental_cache_key(&plan, &dependent, "toolchain-a", &env_a, &deps_install_b)
                .unwrap()
        );
    }

    #[test]
    fn parallel_layers_use_declared_write_sets_and_read_conflicts() {
        let mk = |id: &str, wd: &str, out: &str| Stage {
            id: id.into(),
            description: String::new(),
            kind: StageKind::Build,
            depends_on: vec![],
            working_directory: wd.into(),
            commands: vec![],
            environment: Default::default(),
            inputs: vec![".".into()],
            outputs: vec![out.into()],
            cache: Default::default(),
            network: Default::default(),
            timeout_secs: 60,
        };
        let a = mk("a", "services/a", "services/a/dist");
        let b = mk("b", "services/b", "services/b/dist");
        assert!(layer_can_run_concurrently(&[&a, &b]));
        // Declared write sets make same-directory stages with disjoint outputs
        // safe to run concurrently.
        let c = mk("c", "services/a", "services/a/other");
        assert!(layer_can_run_concurrently(&[&a, &c]));
        // Overlapping declared writes still serialize.
        let overlap = mk("overlap", "services/a", "services/a/dist/file");
        assert!(!layer_can_run_concurrently(&[&a, &overlap]));
        // A stage with undeclared writes stays conservative when it shares a
        // working directory with another stage.
        let mut unknown = mk("unknown", "services/a", "");
        unknown.commands = vec![lingopack_ir::CommandSpec {
            argv: vec!["true".into()],
            shell: None,
            env: Default::default(),
        }];
        assert!(!layer_can_run_concurrently(&[&a, &unknown]));
        // Explicit read-after-write across stages in the same layer conflicts.
        let mut reader = mk("reader", "services/b", "services/b/out");
        reader.inputs = vec!["services/a/dist".into()];
        assert!(!layer_can_run_concurrently(&[&a, &reader]));
        // Incremental cache paths are writes and participate in conflict checks.
        let mut incremental = mk("incremental", "services/a", "services/a/other");
        incremental.cache.incremental_paths = vec!["services/a/dist".into()];
        assert!(!layer_can_run_concurrently(&[&a, &incremental]));
    }
}
#[cfg(all(test, unix))]
mod end_to_end_tests {
    use super::*;
    use lingopack_planner::plan_build;
    use std::fs;

    async fn run(project: &Path, label: &str) -> BuildExecution {
        let mut request = BuildRequest::new(project);
        // Pin the host OS sandbox; Auto would prefer Docker when a daemon is reachable.
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        let planned = plan_build(&request).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("lingopack-output");
        let mut options = ExecuteOptions::new(&output);
        options.build_id = format!("test-{label}");
        options.cache_root = Some(scratch.path().join("cache"));
        options.state_dir = Some(scratch.path().join("state"));
        let execution = execute_build(&planned.plan, &request, &options)
            .await
            .unwrap_or_else(|e| panic!("{label} build failed: {e}"));
        assert!(execution
            .output_dir
            .as_deref()
            .unwrap()
            .join("metadata/build.json")
            .is_file());
        assert!(execution
            .output_dir
            .as_deref()
            .unwrap()
            .join("metadata/deployment-contract.json")
            .is_file());
        assert!(lingopack_artifacts::verify_artifacts(
            execution.output_dir.as_deref().unwrap(),
            None
        )
        .is_ok());
        // Keep the output directory alive for the assertions below.
        std::mem::forget(scratch);
        execution
    }

    #[tokio::test]
    async fn builds_static_site_end_to_end() {
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("index.html"),
            "<h1>Hello LingoPack</h1>",
        )
        .unwrap();
        let execution = run(project.path(), "static").await;
        assert_eq!(
            fs::read_to_string(
                execution
                    .output_dir
                    .as_deref()
                    .unwrap()
                    .join("artifact/index.html")
            )
            .unwrap(),
            "<h1>Hello LingoPack</h1>"
        );
        let contract: serde_json::Value = serde_json::from_slice(
            &fs::read(
                execution
                    .output_dir
                    .as_deref()
                    .unwrap()
                    .join("metadata/deployment-contract.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(contract["runtime"]["kind"], "static-site");
        let _ = fs::remove_dir_all(execution.output_dir.as_deref().unwrap().parent().unwrap());
    }

    #[tokio::test]
    async fn build_confirmation_runs_stages_without_exporting_artifacts() {
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("index.html"),
            "<h1>Build confirmation only</h1>",
        )
        .unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        // Docker export is requested, but confirmation mode must skip both
        // artifact staging and runtime image export (including base pulls).
        request.artifact_formats = vec!["docker".into()];
        request.optimized = true;
        let planned = plan_build(&request).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("should-not-exist");
        let mut options = ExecuteOptions::new(&output);
        options.build_id = "test-build-confirmation".into();
        options.cache_root = Some(scratch.path().join("cache"));
        options.state_dir = Some(scratch.path().join("state"));
        options.build_confirmation = true;
        let execution = execute_build(&planned.plan, &request, &options)
            .await
            .expect("build confirmation should succeed");
        assert!(execution.build_confirmation);
        assert!(execution.output_dir.is_none());
        assert!(execution.artifact_digest.is_none());
        assert!(execution.export.output_dir.is_none());
        assert!(execution.export.artifact_dir.is_none());
        assert!(execution.export.image.is_none());
        assert!(!output.exists(), "confirmation mode must not write output");
        assert!(!execution.stage_results.is_empty());
    }

    #[tokio::test]
    async fn build_confirmation_uses_cache_fast_path_without_restoring_outputs() {
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("lingopack.toml"),
            "[build]\ncommand = \"mkdir -p dist && printf built > dist/out.txt\"\n\n[artifacts]\ndirectory = \"dist\"\n\n[start]\ncommand = \"./dist/out.txt\"\nkind = \"cli\"\n",
        )
        .unwrap();
        fs::write(project.path().join("main.sh"), "#!/bin/sh\necho hi\n").unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        let planned = plan_build(&request).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("out");
        let mut options = ExecuteOptions::new(&output);
        options.build_id = "confirmation-fast-1".into();
        options.cache_root = Some(scratch.path().join("cache"));
        options.state_dir = Some(scratch.path().join("state"));
        options.build_confirmation = true;
        let first = execute_build(&planned.plan, &request, &options)
            .await
            .expect("first confirmation build should succeed");
        assert!(first.stage_results.iter().any(|r| r.cache == "miss"));

        let mut second_options = options.clone();
        second_options.build_id = "confirmation-fast-2".into();
        second_options.keep_workspace = true;
        let second = execute_build(&planned.plan, &request, &second_options)
            .await
            .expect("second confirmation build should succeed");
        assert!(
            second.stage_results.iter().all(|r| r.cache == "hit"),
            "all stages should be cache hits"
        );
        assert!(
            second
                .events
                .iter()
                .any(|event| event.event == "build_confirmation_fast_path"),
            "confirmation fast path should be logged"
        );
        let fast_telemetry = &second.telemetry;
        assert!(fast_telemetry.build_confirmation);
        assert_eq!(fast_telemetry.stage_max_concurrency, 0);
        assert_eq!(fast_telemetry.stage_duration_ms, 0);
        assert_eq!(fast_telemetry.export_duration_ms, 0);
        assert!(fast_telemetry.snapshot_start_offset_ms.is_some());
        assert_eq!(fast_telemetry.stages.len(), second.stage_results.len());
        assert!(fast_telemetry.stages.iter().all(|span| {
            span.cache == "hit"
                && span.duration_ms == 0
                && span.cache_layer.as_deref() == Some("l1")
        }));
        assert!(fast_telemetry.cache.preflight_entries >= fast_telemetry.stages.len() as u64);
        assert_eq!(
            fast_telemetry.cache.hits,
            fast_telemetry.stages.len() as u64
        );
        assert_eq!(fast_telemetry.accounting.billed_cpu_millis_seconds, 0);
        assert_eq!(fast_telemetry.accounting.billed_memory_mib_seconds, 0);
        assert_eq!(fast_telemetry.accounting.billed_stage_duration_ms, 0);
        assert_eq!(fast_telemetry.accounting.cache.bytes_restored, 0);
        assert!(fast_telemetry
            .accounting
            .disk
            .artifact_output_bytes
            .is_none());
        assert!(fast_telemetry
            .accounting
            .disk
            .artifact_output_files
            .is_none());
        assert_eq!(
            fast_telemetry.accounting.disk.source_snapshot_bytes,
            first.telemetry.accounting.disk.source_snapshot_bytes
        );
        assert!(fast_telemetry
            .stages
            .iter()
            .all(|span| span.effective_cpu_millis == planned.plan.resources.cpu_millis));
        assert!(second
            .events
            .iter()
            .any(|event| event.event == "build_telemetry"));
        let kept = second.workspace_path.expect("workspace should be kept");
        assert!(
            !kept.join("workspace/dist/out.txt").exists(),
            "confirmation fast path must not restore stage outputs"
        );
        let _ = fs::remove_dir_all(kept);
    }

    #[tokio::test]
    async fn builds_python_cli_end_to_end_and_reuses_cache() {
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("main.py"),
            "print('hello from python')\n",
        )
        .unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        let planned = plan_build(&request).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("out");
        let mut options = ExecuteOptions::new(&output);
        options.build_id = "test-python".into();
        options.cache_root = Some(scratch.path().join("cache"));
        options.state_dir = Some(scratch.path().join("state"));
        let execution = execute_build(&planned.plan, &request, &options)
            .await
            .unwrap_or_else(|e| panic!("python build failed: {e}"));
        assert!(execution
            .output_dir
            .as_deref()
            .unwrap()
            .join("artifact/main.py")
            .is_file());
        let contract: serde_json::Value = serde_json::from_slice(
            &fs::read(
                execution
                    .output_dir
                    .as_deref()
                    .unwrap()
                    .join("metadata/deployment-contract.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            contract["runtime"]["command"],
            serde_json::json!(["python3", "main.py"])
        );
    }

    #[tokio::test]
    async fn builds_zero_dependency_rust_binary_end_to_end() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("src")).unwrap();
        fs::write(
            project.path().join("Cargo.toml"),
            "[package]\nname = \"rusty\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            project.path().join("src/main.rs"),
            "fn main() { println!(\"rust-ok\"); }\n",
        )
        .unwrap();
        let execution = run(project.path(), "rust").await;
        assert!(execution
            .output_dir
            .as_deref()
            .unwrap()
            .join("artifact/.lingopack/target/release/rusty")
            .is_file());
        let contract: serde_json::Value = serde_json::from_slice(
            &fs::read(
                execution
                    .output_dir
                    .as_deref()
                    .unwrap()
                    .join("metadata/deployment-contract.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            contract["runtime"]["command"],
            serde_json::json!(["./.lingopack/target/release/rusty"])
        );
        let _ = fs::remove_dir_all(execution.output_dir.as_deref().unwrap().parent().unwrap());
    }

    #[tokio::test]
    async fn incremental_paths_restore_across_source_edits() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("index.html"), "v1").unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        let script = "mkdir -p dist .cache-incremental; if [ -f .cache-incremental/marker ]; then printf warm > dist/state; else printf cold > dist/state; fi; printf stored > .cache-incremental/marker";
        let apply_stage = |plan: &mut BuildPlan| {
            let stage = plan
                .stages
                .iter_mut()
                .find(|stage| stage.id == "build")
                .unwrap();
            stage.commands = vec![lingopack_ir::CommandSpec {
                argv: vec!["sh".into(), "-c".into(), script.into()],
                shell: None,
                env: Default::default(),
            }];
            stage.outputs = vec!["dist".into()];
            stage.cache.paths = vec!["dist".into()];
            stage.cache.incremental_paths = vec![".cache-incremental".into()];
        };
        let scratch = tempfile::tempdir().unwrap();
        let cache_root = scratch.path().join("cache");
        let state_dir = scratch.path().join("state");
        let mut first_request = request.clone();
        first_request.source_dir = project.path().to_path_buf();
        let mut first_plan = plan_build(&first_request).unwrap().plan;
        apply_stage(&mut first_plan);
        let first_output = scratch.path().join("out1");
        let mut options = ExecuteOptions::new(&first_output);
        options.build_id = "test-incremental-1".into();
        options.cache_root = Some(cache_root.clone());
        options.state_dir = Some(state_dir.clone());
        let first = execute_build(&first_plan, &first_request, &options)
            .await
            .unwrap();
        assert_eq!(first.stage_results[0].cache, "miss");
        assert_eq!(
            fs::read_to_string(first_output.join("artifact/dist/state")).unwrap(),
            "cold"
        );

        // Source changes invalidate the full stage key but not the incremental
        // alias. Only the declared incremental path is restored before the
        // build runs; stale dist output is not reused as a stage hit.
        fs::write(project.path().join("index.html"), "v2").unwrap();
        let mut second_plan = plan_build(&request).unwrap().plan;
        apply_stage(&mut second_plan);
        let second_output = scratch.path().join("out2");
        let mut second_options = ExecuteOptions::new(&second_output);
        second_options.build_id = "test-incremental-2".into();
        second_options.cache_root = Some(cache_root);
        second_options.state_dir = Some(state_dir);
        let second = execute_build(&second_plan, &request, &second_options)
            .await
            .unwrap();
        assert_eq!(second.stage_results[0].cache, "miss");
        assert_eq!(
            fs::read_to_string(second_output.join("artifact/dist/state")).unwrap(),
            "warm"
        );
    }

    #[test]
    fn ordinary_environment_names_are_all_cache_inputs() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("index.html"), "x").unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        let planned = plan_build(&request).unwrap();
        let toolchains = ToolchainResolution {
            toolchains: vec![],
            path_prefix: vec![],
            fingerprint: "test-toolchains".into(),
            evidence: vec![],
        };
        let mut stage = planned.plan.stages[0].clone();
        stage.environment.insert("NPM_TOKEN".into(), "one".into());
        stage
            .environment
            .insert("database_password".into(), "a".into());
        let env_one = stage_build_environment(&planned.plan, &stage, request.backend, &toolchains);
        assert_eq!(env_one.get("NPM_TOKEN").map(String::as_str), Some("one"));
        assert_eq!(
            env_one.get("database_password").map(String::as_str),
            Some("a")
        );
        stage.environment.insert("NPM_TOKEN".into(), "two".into());
        let env_two = stage_build_environment(&planned.plan, &stage, request.backend, &toolchains);
        assert_ne!(env_one, env_two);
    }

    #[test]
    fn stage_keys_change_for_arbitrary_env_names_in_every_scope() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("index.html"), "x").unwrap();
        let request = BuildRequest::new(project.path());
        let planned = plan_build(&request).unwrap();
        let plan = planned.plan;
        let stage = plan.stages[0].clone();
        let snapshot_root = tempfile::tempdir().unwrap();
        let manifest = snapshot_source_tree(
            project.path(),
            &snapshot_root.path().join("workspace"),
            &SourceSnapshotOptions::for_source_tree(),
        )
        .unwrap();
        let toolchains = ToolchainResolution {
            toolchains: vec![],
            path_prefix: vec![],
            fingerprint: "test-toolchains".into(),
            evidence: vec![],
        };
        let key = |plan: &BuildPlan, stage: &Stage, secret: Option<Digest>| -> Digest {
            make_stage_key(
                plan,
                &Digest::sha256(b"fixed-plan-digest"),
                stage,
                &BTreeMap::new(),
                &toolchains,
                BackendKind::Docker,
                secret,
                &manifest,
            )
            .unwrap()
        };
        let base = key(&plan, &stage, None);

        // Arbitrary plan-level keys are inputs, independent of name patterns.
        let mut plan_changed = plan.clone();
        plan_changed
            .environment
            .insert("XQ7_RANDOM_PLAN_INPUT".into(), "one".into());
        let plan_key_one = key(&plan_changed, &stage, None);
        assert_ne!(base, plan_key_one);
        plan_changed
            .environment
            .insert("XQ7_RANDOM_PLAN_INPUT".into(), "two".into());
        assert_ne!(plan_key_one, key(&plan_changed, &stage, None));

        // Arbitrary toolchain-level keys are inputs.
        let mut toolchain_changed = plan.clone();
        toolchain_changed
            .toolchains
            .push(lingopack_ir::ToolchainRef {
                id: "synthetic-test-toolchain".into(),
                version: String::new(),
                kind: lingopack_core::model::ToolchainKind::Builtin,
                digest: None,
                executables: vec![],
                archive_url: None,
                archive_sha256: None,
                environment: BTreeMap::from([("QQ_OPAQUE_TOOLCHAIN_FLAG".into(), "one".into())]),
            });
        let toolchain_key_one = key(&toolchain_changed, &stage, None);
        assert_ne!(base, toolchain_key_one);
        toolchain_changed.toolchains[0]
            .environment
            .insert("QQ_OPAQUE_TOOLCHAIN_FLAG".into(), "two".into());
        assert_ne!(toolchain_key_one, key(&toolchain_changed, &stage, None));

        // Arbitrary stage-level keys are inputs.
        let mut stage_changed = stage.clone();
        stage_changed
            .environment
            .insert("STAGE_ONLY_ARBITRARY_NAME".into(), "one".into());
        let stage_key_one = key(&plan, &stage_changed, None);
        assert_ne!(base, stage_key_one);
        stage_changed
            .environment
            .insert("STAGE_ONLY_ARBITRARY_NAME".into(), "two".into());
        assert_ne!(stage_key_one, key(&plan, &stage_changed, None));

        // Per-command env is an input even when a later command shadows the
        // same arbitrary key name.
        let mut commands_changed = stage.clone();
        commands_changed.commands = vec![
            lingopack_ir::CommandSpec {
                argv: vec!["true".into()],
                shell: None,
                env: BTreeMap::from([("SHADOWED_COMMAND_ONLY_NAME".into(), "one".into())]),
            },
            lingopack_ir::CommandSpec {
                argv: vec!["true".into()],
                shell: None,
                env: BTreeMap::from([("SHADOWED_COMMAND_ONLY_NAME".into(), "two".into())]),
            },
        ];
        let commands_key_one = key(&plan, &commands_changed, None);
        commands_changed.commands[0].env.insert(
            "SHADOWED_COMMAND_ONLY_NAME".into(),
            "shadowed-value-changed".into(),
        );
        assert_ne!(commands_key_one, key(&plan, &commands_changed, None));

        // The keyed secret digest participates in the stage key: changing any
        // secret pair changes the key, while repeating the same digest hits.
        let secret_a = Digest::sha256(b"secret-a");
        let secret_b = Digest::sha256(b"secret-b");
        let secret_key_a = key(&plan, &stage, Some(secret_a));
        assert_ne!(base, secret_key_a);
        assert_eq!(secret_key_a, key(&plan, &stage, Some(secret_a)));
        assert_ne!(secret_key_a, key(&plan, &stage, Some(secret_b)));
        assert_ne!(secret_key_a, base);
    }

    #[test]
    fn empty_stage_inputs_opt_out_of_source_fingerprinting() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("index.html"), "x").unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        let planned = plan_build(&request).unwrap();
        let plan = planned.plan;
        let snapshot_root = tempfile::tempdir().unwrap();
        let manifest = snapshot_source_tree(
            project.path(),
            &snapshot_root.path().join("workspace"),
            &SourceSnapshotOptions::for_source_tree(),
        )
        .unwrap();
        let mut changed = manifest.clone();
        changed.tree_digest = Digest::sha256(b"different-source");
        changed.entries.clear();
        changed.file_count = 0;
        changed.total_bytes = 0;
        let toolchains = ToolchainResolution {
            toolchains: vec![],
            path_prefix: vec![],
            fingerprint: "test-toolchains".into(),
            evidence: vec![],
        };
        let key = |stage: &Stage, manifest: &SourceManifest| {
            make_stage_key(
                &plan,
                &Digest::sha256(b"fixed-plan-digest"),
                stage,
                &BTreeMap::new(),
                &toolchains,
                BackendKind::Docker,
                None,
                manifest,
            )
            .unwrap()
        };
        let mut provision = plan.stages[0].clone();
        provision.inputs.clear();
        assert_eq!(key(&provision, &manifest), key(&provision, &changed));
        let default_inputs = plan.stages[0].clone();
        assert_ne!(
            key(&default_inputs, &manifest),
            key(&default_inputs, &changed)
        );
    }

    #[test]
    fn image_reuse_key_tracks_every_stage_key_including_secrets() {
        let stage_a = BTreeMap::from([("build".to_string(), Digest::sha256(b"stage-a"))]);
        let stage_b = BTreeMap::from([("build".to_string(), Digest::sha256(b"stage-b"))]);
        let key_a = container_image_reuse_key(&stage_a);
        assert_eq!(key_a, container_image_reuse_key(&stage_a));
        assert_ne!(key_a, container_image_reuse_key(&stage_b));
        let mut two_stages = stage_a.clone();
        two_stages.insert("extra".into(), Digest::sha256(b"extra"));
        assert_ne!(key_a, container_image_reuse_key(&two_stages));
    }

    #[tokio::test]
    async fn build_telemetry_and_accounting_are_recorded_end_to_end() {
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("lingopack.toml"),
            "[build]\ncommand = \"mkdir -p dist && printf built > dist/out.txt\"\n\n[artifacts]\ndirectory = \"dist\"\n\n[start]\ncommand = \"./dist/out.txt\"\nkind = \"cli\"\n",
        )
        .unwrap();
        fs::write(project.path().join("main.sh"), "#!/bin/sh\necho hi\n").unwrap();
        let mut request = BuildRequest::new(project.path());
        request.backend = if cfg!(target_os = "macos") {
            BackendKind::SandboxExec
        } else {
            BackendKind::Bubblewrap
        };
        request.tenant_id = Some("tenant-telemetry".into());
        request
            .environment
            .insert("API_TOKEN".into(), "super-secret-telemetry-value".into());
        let planned = plan_build(&request).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let state_dir = scratch.path().join("state");
        let mut options = ExecuteOptions::new(scratch.path().join("out"));
        options.build_id = "telemetry-build-1".into();
        options.cache_root = Some(scratch.path().join("cache"));
        options.state_dir = Some(state_dir.clone());
        let first = execute_build(&planned.plan, &request, &options)
            .await
            .unwrap();

        let recorded = &first.telemetry;
        assert_eq!(
            recorded.schema_version,
            crate::telemetry::TELEMETRY_SCHEMA_VERSION
        );
        assert_eq!(recorded.build_id, options.build_id);
        assert!(!recorded.build_confirmation);
        assert_eq!(recorded.trace_id.len(), 32);
        assert_eq!(recorded.span_id.len(), 16);
        assert!(recorded
            .trace_id
            .chars()
            .all(|character| character.is_ascii_hexdigit()));
        assert_eq!(
            recorded.trace_id,
            crate::telemetry::build_trace_context(&options.build_id, &first.plan_digest.to_hex()).0
        );
        assert_eq!(recorded.total_duration_ms, first.duration_ms);
        assert!(recorded.total_duration_ms > 0);
        assert_eq!(recorded.stages.len(), first.stage_results.len());
        assert_eq!(recorded.stages.len(), planned.plan.stages.len());
        assert_eq!(recorded.stage_layers, 1);
        assert_eq!(recorded.stage_max_concurrency, 1);
        assert!(recorded.snapshot_start_offset_ms.is_some());
        assert!(recorded.snapshot_duration_ms <= recorded.total_duration_ms);
        assert!(recorded.stage_planning_duration_ms <= recorded.total_duration_ms);
        assert!(recorded.export_duration_ms <= recorded.total_duration_ms);
        assert!(recorded.export_start_offset_ms.is_some());
        assert!(recorded.preparation_duration_ms <= recorded.total_duration_ms);
        assert_eq!(recorded.planning_duration_ms, None);
        assert_eq!(recorded.accounting.queue_wait_ms, None);
        assert!(recorded.accounting.network.is_empty());
        assert_eq!(recorded.accounting.tenant_id, "tenant-telemetry");
        assert!(recorded
            .accounting
            .namespace
            .as_deref()
            .map(|namespace| namespace.starts_with("ns-"))
            .unwrap_or(false));
        assert_eq!(recorded.stages[0].stage_id, first.stage_results[0].id);
        for (span, result) in recorded.stages.iter().zip(first.stage_results.iter()) {
            assert_eq!(span.stage_id, result.id);
            assert_eq!(span.status, result.status);
            assert_eq!(span.duration_ms, result.duration_ms);
            assert_eq!(span.cache, result.cache);
            assert_eq!(span.backend, result.backend);
            let stage_kind = planned
                .plan
                .stages
                .iter()
                .find(|stage| stage.id == span.stage_id)
                .unwrap()
                .kind;
            assert_eq!(span.kind, stage_kind);
            assert_eq!(span.effective_cpu_millis, planned.plan.resources.cpu_millis);
            assert_eq!(span.effective_memory_mib, planned.plan.resources.memory_mib);
            assert!(span.start_offset_ms <= recorded.total_duration_ms);
        }
        assert!(first
            .stage_results
            .iter()
            .any(|result| result.cache == "miss"));
        let expected_billing = crate::telemetry::billed_usage(&recorded.stages);
        assert_eq!(
            recorded.accounting.billed_cpu_millis_seconds,
            expected_billing.cpu_millis_seconds
        );
        assert_eq!(
            recorded.accounting.billed_memory_mib_seconds,
            expected_billing.memory_mib_seconds
        );
        assert_eq!(
            recorded.accounting.billed_stage_duration_ms,
            expected_billing.stage_duration_ms
        );
        assert!(recorded.accounting.disk.source_snapshot_bytes > 0);
        assert!(recorded.accounting.disk.source_snapshot_files >= 2);
        assert!(recorded.accounting.disk.snapshot_materialized);
        assert!(recorded.accounting.disk.artifact_output_bytes.unwrap_or(0) > 0);
        assert!(recorded.accounting.disk.artifact_output_files.unwrap_or(0) > 0);
        assert_eq!(
            recorded.accounting.cache.bytes_restored,
            first.cache.bytes_restored
        );
        assert_eq!(
            recorded.accounting.cache.bytes_written,
            first.cache.bytes_stored
        );
        assert!(recorded.accounting.cache.bytes_written > 0);
        assert!(first
            .events
            .iter()
            .any(|event| event.event == "build_telemetry"));
        assert!(first
            .events
            .iter()
            .any(|event| event.event == "stage_layer_scheduled"));

        // The record on disk carries the same telemetry and still round-trips
        // after removing the new field, matching records written before it existed.
        let saved = load_build_record("telemetry-build-1", Some(&state_dir)).unwrap();
        assert_eq!(saved.telemetry, first.telemetry);
        assert_eq!(saved.duration_ms, first.duration_ms);
        let mut legacy_record: serde_json::Value = serde_json::from_slice(
            &fs::read(state_dir.join("builds/telemetry-build-1.json")).unwrap(),
        )
        .unwrap();
        assert!(legacy_record.get("telemetry").is_some());
        legacy_record.as_object_mut().unwrap().remove("telemetry");
        let restored: BuildRecord = serde_json::from_value(legacy_record).unwrap();
        assert_eq!(restored.telemetry, BuildTelemetry::default());
        assert_eq!(restored.build_id, "telemetry-build-1");
        let mut legacy_execution = serde_json::to_value(&first).unwrap();
        legacy_execution
            .as_object_mut()
            .unwrap()
            .remove("telemetry");
        let restored_execution: BuildExecution = serde_json::from_value(legacy_execution).unwrap();
        assert_eq!(restored_execution.telemetry, BuildTelemetry::default());
        assert_eq!(restored_execution.build_id, first.build_id);
        let telemetry_round_trip: BuildTelemetry =
            serde_json::from_str(&serde_json::to_string(recorded).unwrap()).unwrap();
        assert_eq!(&telemetry_round_trip, recorded);

        // Telemetry and exported OTLP JSON must not contain request env secrets
        // or local filesystem paths.
        let telemetry_json = serde_json::to_string(recorded).unwrap();
        let trace_json =
            serde_json::to_string(&crate::telemetry::otlp_trace_request(recorded)).unwrap();
        let metrics_json =
            serde_json::to_string(&crate::telemetry::otlp_metrics_request(recorded)).unwrap();
        for payload in [&telemetry_json, &trace_json, &metrics_json] {
            assert!(!payload.contains("super-secret-telemetry-value"));
            assert!(!payload.contains(&project.path().to_string_lossy().to_string()));
            assert!(!payload.contains(&scratch.path().to_string_lossy().to_string()));
            assert!(!payload.contains(&state_dir.to_string_lossy().to_string()));
            assert!(!payload.contains("API_TOKEN"));
        }
        let otel_dir = scratch.path().join("otel");
        let outcome = crate::telemetry::export_otel_telemetry(
            recorded,
            &crate::telemetry::OtelExporterConfig {
                traces_file: Some(otel_dir.join("traces.json")),
                metrics_file: Some(otel_dir.join("metrics.json")),
            },
        );
        assert!(outcome.enabled && outcome.traces_written && outcome.metrics_written);
        for file in ["traces.json", "metrics.json"] {
            let raw = fs::read_to_string(otel_dir.join(file)).unwrap();
            assert!(!raw.contains("super-secret-telemetry-value"));
            assert!(!raw.contains(&project.path().to_string_lossy().to_string()));
            let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert!(parsed.is_object());
        }

        // A second build with the same inputs reuses identical cache keys and
        // produces the same artifact digest; queue wait + caller planning time
        // are only reported when the caller supplies them.
        let mut second_options = options.clone();
        second_options.build_id = "telemetry-build-2".into();
        second_options.output_dir = scratch.path().join("out2");
        second_options.planning_duration_ms = Some(37);
        second_options.queued_at = Some(Utc::now() - chrono::Duration::milliseconds(250));
        let second = execute_build(&planned.plan, &request, &second_options)
            .await
            .unwrap();
        assert!(second
            .stage_results
            .iter()
            .all(|result| result.cache == "hit"));
        assert_eq!(
            second.stage_results[0].cache_key,
            first.stage_results[0].cache_key
        );
        assert_eq!(first.artifact_digest, second.artifact_digest);
        let second_telemetry = &second.telemetry;
        assert_eq!(second_telemetry.planning_duration_ms, Some(37));
        assert!(second_telemetry.accounting.queue_wait_ms.unwrap() >= 250);
        assert!(second
            .events
            .iter()
            .any(|event| event.event == "queue_wait"));
        assert_eq!(
            second_telemetry.cache.hits,
            second.stage_results.len() as u64
        );
        assert_eq!(
            second_telemetry.accounting.cache.bytes_restored,
            second.cache.bytes_restored
        );
        assert!(second_telemetry
            .stages
            .iter()
            .all(|span| span.cache == "hit" && span.cache_layer.as_deref() == Some("l1")));
        let second_billing = crate::telemetry::billed_usage(&second_telemetry.stages);
        assert_eq!(
            second_telemetry.accounting.billed_cpu_millis_seconds,
            second_billing.cpu_millis_seconds
        );
        assert_eq!(
            second_telemetry.accounting.billed_memory_mib_seconds,
            second_billing.memory_mib_seconds
        );
    }

    #[test]
    fn provider_requested_python_image_drives_builder_and_runtime() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("main.py"), "print('hi')\n").unwrap();
        fs::write(
            project.path().join("pyproject.toml"),
            "[project]\nname = \"app\"\nrequires-python = \"==3.12.*\"\ndependencies = [\"six\"]\n",
        )
        .unwrap();
        let request = BuildRequest::new(project.path());
        let planned = plan_build(&request).unwrap();
        assert_eq!(
            planned.plan.requested_container_image(),
            Some("python:3.12-bookworm")
        );
        assert_eq!(
            selected_container_image(&planned.plan, &request),
            "python:3.12-bookworm"
        );
        assert_eq!(
            selected_runtime_image(&planned.plan, &request),
            "python:3.12-bookworm"
        );
        let mut optimized = request.clone();
        optimized.optimized = true;
        assert_eq!(
            selected_runtime_image(&planned.plan, &optimized),
            "python:3.12-slim-bookworm"
        );
        // An explicit --image override still wins over the provider request.
        let mut pinned = request.clone();
        pinned.container_image = Some("python:3.15-bookworm".into());
        assert_eq!(
            selected_container_image(&planned.plan, &pinned),
            "python:3.15-bookworm"
        );
        assert_eq!(
            selected_runtime_image(&planned.plan, &pinned),
            "python:3.15-bookworm"
        );
        // Unknown/custom images are not silently swapped for another release.
        let mut custom = request.clone();
        custom.container_image = Some("registry.example/python:3.12".into());
        custom.optimized = true;
        assert_eq!(
            selected_runtime_image(&planned.plan, &custom),
            "registry.example/python:3.12"
        );
    }

    #[test]
    fn workspace_limit_detects_aggregate_growth_without_following_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("nested")).unwrap();
        fs::write(dir.path().join("nested/a.bin"), vec![0u8; 40]).unwrap();
        fs::write(dir.path().join("b.bin"), vec![0u8; 30]).unwrap();
        assert_eq!(workspace_size_over_limit(dir.path(), 1000), None);
        assert!(workspace_size_over_limit(dir.path(), 69).is_some());
        assert!(workspace_size_over_limit(dir.path(), 70).is_none());
        // A small cap is detected while walking (aggregate includes caches).
        fs::write(dir.path().join(".lingopack-cache.bin"), vec![0u8; 500]).unwrap();
        assert!(workspace_size_over_limit(dir.path(), 100).is_some());

        // Symlinks must not be followed: a hostile build cannot point the
        // host-side monitor at a large host directory.
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("big.bin"), vec![0u8; 4096]).unwrap();
            let workspace = tempfile::tempdir().unwrap();
            fs::write(workspace.path().join("small.bin"), vec![0u8; 10]).unwrap();
            std::os::unix::fs::symlink(outside.path(), workspace.path().join("link")).unwrap();
            assert_eq!(workspace_size_over_limit(workspace.path(), 100), None);
        }

        let error = workspace_limit_error("build", 4096, 1024 * 1024);
        let message = error.to_string();
        assert!(message.contains("resource_limit"), "{message}");
        assert!(
            message.contains("LINGOPACK_WORKSPACE_MAX_MIB=1"),
            "{message}"
        );
        assert_eq!(
            error.category(),
            lingopack_core::error::FailureCategory::ResourceLimit
        );
    }

    #[test]
    fn workspace_poll_fast_starts_then_settles_to_configured_interval() {
        let interval = Duration::from_millis(500);
        // First 5 seconds of a command: poll at min(interval, 100ms).
        assert_eq!(
            workspace_poll_sleep(Duration::from_millis(0), interval),
            Duration::from_millis(100)
        );
        assert_eq!(
            workspace_poll_sleep(Duration::from_millis(4_999), interval),
            Duration::from_millis(100)
        );
        // After the fast-start window, the configured interval applies.
        assert_eq!(
            workspace_poll_sleep(Duration::from_millis(5_000), interval),
            interval
        );
        assert_eq!(
            workspace_poll_sleep(Duration::from_secs(60), interval),
            interval
        );
        // A faster configured interval is never slowed down by the fast-start cap.
        let fast = Duration::from_millis(50);
        assert_eq!(workspace_poll_sleep(Duration::from_millis(0), fast), fast);
        assert_eq!(workspace_poll_sleep(Duration::from_secs(60), fast), fast);
    }
}
