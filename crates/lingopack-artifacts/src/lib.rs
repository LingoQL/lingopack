//! Artifact assembly, metadata, SBOMs, signed provenance, OCI layout export,
//! deployment contracts, and independent verification.

pub mod oci;
pub mod sbom;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::write::GzEncoder;
use flate2::Compression;
use fs2::FileExt;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use lingopack_core::digest::Digest;
use lingopack_core::model::{BackendKind, EnvRequirement, RuntimeKind};
use lingopack_core::path::validate_relative_path;
use lingopack_core::{LingoPackError, Result, ARTIFACT_METADATA_VERSION, VERSION};
use lingopack_ir::{BuildPlan, RuntimeComponentSpec, RuntimeSpec};
use lingopack_security::snapshot::{scan_source_tree, SourceManifest, SourceSnapshotOptions};
use lingopack_security::{
    canonical_root, ensure_safe_dir, is_within, safe_join_existing, SecretRedactor,
};
use lingopack_signing::{
    build_sign_request, sbom_bundle_digest, validate_attestation_against_metadata, ArtifactClaims,
    ArtifactMetadataInput, RemoteSigningConfig, SignedAttestation, SigningClient, TrustPolicy,
    VerifiedAttestation, ATTESTATION_FILE, LOCAL_SIGNER_ID, REMOTE_SIGNER_ID,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as Sha2Digest, Sha256};
use walkdir::WalkDir;

const OUTPUT_MARKER: &str = ".lingopack-output.json";
const SIGNATURE_MEDIA_TYPE: &str = "application/vnd.lingopack.signature.v1+json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CacheSummary {
    pub hits: u64,
    pub misses: u64,
    pub skipped_secret: u64,
    pub bytes_restored: u64,
    pub bytes_stored: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageSummary {
    pub id: String,
    pub status: String,
    pub duration_ms: u64,
    pub cache: String,
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolchainEvidence {
    pub id: String,
    pub version: String,
    pub fingerprint: String,
    pub executables: Vec<String>,
}

fn run_dependency_advisories(workspace: &Path, policy: &str) -> Result<Value> {
    let policy = policy.trim().to_ascii_lowercase();
    if policy.is_empty() || policy == "off" {
        return Ok(
            json!({"schema_version": 1, "policy": "off", "checked": false, "vulnerabilities": [], "queries": 0}),
        );
    }
    if !matches!(policy.as_str(), "warn" | "fail") {
        return Err(artifact_error(format!(
            "unsupported advisory policy '{policy}' (expected off, warn, or fail)"
        )));
    }
    let components = sbom::collect_components(workspace)?;
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .build(),
        )
        .build()
        .new_agent();
    let mut queries = 0u64;
    let mut vulnerabilities: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    for component in &components {
        let ecosystem = match component.source.as_str() {
            "npm" | "pnpm" | "yarn" | "bun" => "npm",
            "cargo" => "crates.io",
            "pypi" | "poetry" => "PyPI",
            "go" => "Go",
            "composer" => "Packagist",
            "gem" => "RubyGems",
            _ => continue,
        };
        queries += 1;
        let body = json!({
            "package": {"ecosystem": ecosystem, "name": component.name},
            "version": component.version
        });
        match agent
            .post("https://api.osv.dev/v1/query")
            .header("User-Agent", &format!("lingopack/{VERSION}"))
            .send_json(&body)
        {
            Ok(mut response) => {
                let value: Value = response
                    .body_mut()
                    .read_json()
                    .unwrap_or_else(|_| json!({}));
                if let Some(items) = value.get("vulns").and_then(|value| value.as_array()) {
                    for item in items {
                        vulnerabilities.push(json!({
                            "id": item.get("id"),
                            "summary": item.get("summary"),
                            "aliases": item.get("aliases").cloned().unwrap_or_else(|| json!([])),
                            "modified": item.get("modified"),
                            "package": component.name,
                            "version": component.version,
                            "ecosystem": ecosystem
                        }));
                    }
                }
            }
            Err(error) => errors.push(json!({
                "package": component.name,
                "version": component.version,
                "error": error.to_string()
            })),
        }
    }
    let report = json!({
        "schema_version": 1,
        "policy": policy,
        "checked": true,
        "source": "https://api.osv.dev/v1/query",
        "components": components.len(),
        "queries": queries,
        "vulnerabilities": vulnerabilities,
        "errors": errors
    });
    if policy == "fail" && !vulnerabilities.is_empty() {
        let ids: Vec<String> = vulnerabilities
            .iter()
            .filter_map(|item| item["id"].as_str().map(str::to_string))
            .collect();
        return Err(LingoPackError::Security(format!(
            "dependency advisory policy 'fail' found {} known vulnerabilit{}: {}",
            vulnerabilities.len(),
            if vulnerabilities.len() == 1 {
                "y"
            } else {
                "ies"
            },
            ids.join(", ")
        )));
    }
    if policy == "warn" && !vulnerabilities.is_empty() {
        eprintln!(
            "warning: dependency advisory policy 'warn' found {} known vulnerabilities (see metadata/advisory-report.json)",
            vulnerabilities.len()
        );
    }
    Ok(report)
}

#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub build_id: String,
    pub output_dir: PathBuf,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub backend: BackendKind,
    pub cache: CacheSummary,
    pub stages: Vec<StageSummary>,
    pub toolchains: Vec<ToolchainEvidence>,
    pub source_manifest: Option<SourceManifest>,
    pub signing_key_path: Option<PathBuf>,
    /// Base container image used for a `docker` archive export.
    pub base_image: Option<String>,
    /// Output image reference override (e.g. `lingopack-build-job:latest`).
    pub docker_tag: Option<String>,
    /// Optimize exported Docker images (slim runtime base, production env).
    pub optimized: bool,
    /// Adopt workspace files into the fresh output tree with hardlinks when the
    /// output is on the same filesystem. Disabled when the workspace is kept.
    pub allow_clone: bool,
    /// Registered secret values that must never appear in an exported artifact.
    pub secret_redactor: SecretRedactor,
    /// Source inputs detected as modified during the build.
    pub source_modified: Vec<String>,
    /// Dependency advisory policy at build time: off, warn, or fail.
    pub advisory_policy: String,
    /// Set when every build stage was restored from cache; permits reusing an
    /// already-built Docker image that matches this exact stage graph instead
    /// of copying the artifact tree and re-running `docker build`.
    pub reuse_image_key: Option<String>,
    /// True only when every build stage was a cache hit. The key above is still
    /// recorded on cold/miss builds so the next warm build can reuse the image.
    pub allow_image_reuse: bool,
    /// Stable per-project key for the Docker build context directory. Reusing
    /// the same path lets Docker Desktop's file sync reuse unchanged files
    /// (for example node_modules) instead of re-transferring the whole tree.
    pub container_context_key: Option<String>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        Self {
            build_id: uuid::Uuid::new_v4().to_string(),
            output_dir: PathBuf::from("lingopack-output"),
            started_at: now.clone(),
            finished_at: now,
            duration_ms: 0,
            backend: BackendKind::Auto,
            cache: CacheSummary::default(),
            stages: Vec::new(),
            toolchains: Vec::new(),
            source_manifest: None,
            signing_key_path: None,
            base_image: None,
            docker_tag: None,
            optimized: false,
            allow_clone: true,
            secret_redactor: SecretRedactor::new(),
            source_modified: Vec::new(),
            advisory_policy: "off".into(),
            reuse_image_key: None,
            allow_image_reuse: false,
            container_context_key: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrimaryArtifact {
    /// Path relative to the artifact root.
    pub path: String,
    /// Path relative to the runtime working directory (used for `${ARTIFACT}`).
    pub working_directory_relative: String,
    pub size: u64,
    pub sha256: Digest,
    pub executable: bool,
    pub selected_by: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExportResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<Digest>,
    pub primary_artifact: Option<PrimaryArtifact>,
    pub resolved_runtime_command: Vec<String>,
    pub oci_manifest_digest: Option<Digest>,
    pub dependency_count: usize,
    pub signature_key_id: String,
    /// Present when a Docker image was built into the local daemon
    /// (including the default image-only mode for container formats).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ContainerImageResult>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContainerImageResult {
    pub format: String,
    pub image_ref: String,
    pub image_id: String,
    pub base_image: String,
    pub base_image_id: String,
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_digest: Option<Digest>,
    pub run_command: String,
    pub optimized: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerificationReport {
    pub build_id: String,
    pub artifact_digest: Digest,
    pub checksums_verified: bool,
    pub signature_verified: bool,
    pub provenance_verified: bool,
    pub files_checked: usize,
    pub key_id: String,
    /// True when a service-issued build attestation was present and verified.
    #[serde(default)]
    pub attestation_verified: bool,
    pub warnings: Vec<String>,
}

/// Result of verifying an exported artifact against a consumer trust policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustVerificationReport {
    pub verification: VerificationReport,
    pub attestation: VerifiedAttestation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReproducibilityReport {
    pub identical: bool,
    pub digest_a: Digest,
    pub digest_b: Digest,
    pub differing_files: Vec<String>,
    pub toolchains_match: bool,
    pub toolchain_fingerprint_a: String,
    pub toolchain_fingerprint_b: String,
    pub sboms_match: bool,
    pub sbom_digest_a: Option<String>,
    pub sbom_digest_b: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignatureBundle {
    media_type: String,
    signer: String,
    key_id: String,
    public_key: String,
    signatures: Vec<FileSignature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileSignature {
    name: String,
    sha256: Digest,
    signature: String,
}

/// Signer used by the export finalisation pass: either the local long-lived
/// Ed25519 key (legacy default) or the remote signing service, which returns
/// an attestation plus a legacy-compatible signature bundle.
enum ExportSigner {
    Local(SigningKey),
    Remote {
        client: SigningClient,
        active_key: lingopack_signing::KeyRecord,
    },
}

/// Cross-platform executable-bit check. On Windows, executables are determined
/// by common executable extensions; archive headers still record 0755 for them.
pub(crate) fn metadata_is_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        // Windows has no Unix executable bit; callers that need precise
        // runtime selection resolve the runtime command from plan metadata.
        meta.is_file()
    }
}

fn set_artifact_executable(path: &Path, executable: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
        )?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, executable);
    }
    Ok(())
}

fn create_artifact_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symbolic links are not supported on this platform",
        ))
    }
}

fn artifact_error(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Artifact(message.into())
}

pub fn sha256_file(path: &Path) -> Result<Digest> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    Ok(Digest::from_bytes(bytes))
}

pub fn sha256_bytes(bytes: &[u8]) -> Digest {
    Digest::sha256(bytes)
}

fn normalize_rel(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        ".".into()
    } else {
        trimmed.to_string()
    }
}

fn relative_between(from_dir: &str, to_file: &str) -> String {
    let from: Vec<&str> = from_dir
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    let to: Vec<&str> = to_file
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    let mut common = 0;
    while common < from.len() && common < to.len() && from[common] == to[common] {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in common..from.len() {
        parts.push("..".into());
    }
    for part in &to[common..] {
        parts.push((*part).to_string());
    }
    if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

fn glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .literal_separator(true)
            .backslash_escape(false)
            .build()
            .map_err(|e| artifact_error(format!("invalid artifact glob '{pattern}': {e}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| artifact_error(format!("invalid artifact glob set: {e}")))
}

fn default_excludes() -> Vec<String> {
    vec![
        ".git".into(),
        ".git/**".into(),
        "lingopack-output".into(),
        "lingopack-output/**".into(),
        ".lingopack/cache".into(),
        ".lingopack/cache/**".into(),
        ".lingopack/toolchains".into(),
        ".lingopack/toolchains/**".into(),
        ".lingopack/home".into(),
        ".lingopack/home/**".into(),
        ".lingopack/tmp".into(),
        ".lingopack/tmp/**".into(),
        "**/.git".into(),
        "**/.git/**".into(),
        "**/.DS_Store".into(),
        "**/.*.lingopack-tmp-*".into(),
        "**/.*.lingopack-tmp-*/**".into(),
        "**/.*.lingopack-backup-*".into(),
        "**/.*.lingopack-backup-*/**".into(),
    ]
}

fn expand_exclude(pattern: &str) -> Vec<String> {
    let mut out = vec![pattern.to_string()];
    if !pattern.ends_with("/**") {
        out.push(format!("{pattern}/**"));
    }
    out
}

#[derive(Clone, Debug)]
enum ArtifactSourceKind {
    File,
    Symlink(String),
}
#[derive(Clone, Debug)]
struct ArtifactSource {
    source: PathBuf,
    rel: String,
    kind: ArtifactSourceKind,
    executable: bool,
}

fn add_file_source(ws: &Path, rel: &str, map: &mut BTreeMap<String, ArtifactSource>) -> Result<()> {
    validate_relative_path(rel, false)?;
    let source = ws.join(rel);
    let metadata = fs::symlink_metadata(&source)
        .map_err(|e| artifact_error(format!("cannot inspect artifact source '{rel}': {e}")))?;
    let executable = metadata_is_executable(&metadata);
    map.entry(rel.to_string()).or_insert(ArtifactSource {
        source,
        rel: rel.to_string(),
        kind: ArtifactSourceKind::File,
        executable,
    });
    Ok(())
}

fn add_symlink_source(
    ws: &Path,
    rel: &str,
    map: &mut BTreeMap<String, ArtifactSource>,
) -> Result<()> {
    validate_relative_path(rel, false)?;
    let source = ws.join(rel);
    let target = fs::read_link(&source)
        .map_err(|e| artifact_error(format!("cannot read symlink '{rel}': {e}")))?;
    if target.is_absolute() {
        return Err(artifact_error(format!(
            "artifact symlink '{rel}' has an absolute target"
        )));
    }
    let target_text = target
        .to_str()
        .ok_or_else(|| artifact_error(format!("artifact symlink '{rel}' target is not UTF-8")))?
        .replace('\\', "/");
    let canonical = fs::canonicalize(&source)
        .map_err(|e| artifact_error(format!("artifact symlink '{rel}' is broken: {e}")))?;
    let ws_canonical = canonical_root(ws)?;
    if !is_within(&ws_canonical, &canonical) {
        return Err(artifact_error(format!(
            "artifact symlink '{rel}' escapes the workspace"
        )));
    }
    let target_rel = canonical
        .strip_prefix(&ws_canonical)
        .map_err(|_| artifact_error("artifact symlink escaped workspace"))?
        .to_str()
        .ok_or_else(|| artifact_error("artifact symlink target is not UTF-8"))?
        .replace('\\', "/");
    let parent = rel.rsplit_once('/').map(|(p, _)| p).unwrap_or(".");
    let rewritten = relative_between(parent, &target_rel);
    let _ = target_text;
    map.entry(rel.to_string()).or_insert(ArtifactSource {
        source,
        rel: rel.to_string(),
        kind: ArtifactSourceKind::Symlink(rewritten),
        executable: false,
    });
    Ok(())
}

fn collect_dir(
    ws: &Path,
    root_rel: &str,
    excluded: &GlobSet,
    heavy_pruned: &GlobSet,
    map: &mut BTreeMap<String, ArtifactSource>,
) -> Result<()> {
    let base = ws.join(root_rel);
    let walker = WalkDir::new(&base)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Ok(rel_path) = entry.path().strip_prefix(ws) else {
                return false;
            };
            let Some(rel) = rel_path.to_str() else {
                return false;
            };
            let rel = rel.replace('\\', "/");
            if entry.file_type().is_dir()
                && (excluded.is_match(&rel) || heavy_pruned.is_match(&rel))
            {
                return false;
            }
            !excluded.is_match(&rel)
        });
    for entry in walker {
        let entry = entry.map_err(|e| artifact_error(format!("artifact walk failed: {e}")))?;
        if entry.depth() == 0 {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(ws)
            .map_err(|_| artifact_error("artifact walk escaped workspace"))?
            .to_str()
            .ok_or_else(|| artifact_error("artifact path is not UTF-8"))?
            .replace('\\', "/");
        if excluded.is_match(&rel) {
            continue;
        }
        let ft = entry.file_type();
        if ft.is_dir() {
            continue;
        }
        if ft.is_symlink() {
            add_symlink_source(ws, &rel, map)?;
        } else if ft.is_file() {
            add_file_source(ws, &rel, map)?;
        } else {
            return Err(artifact_error(format!(
                "artifact path '{rel}' is a special file"
            )));
        }
    }
    Ok(())
}

/// pnpm keeps some packages in its content-addressable store under the
/// workspace staging directory and links them into `node_modules` (notably the
/// `devEngines.runtime` Node distribution: `node_modules/node` and
/// `node_modules/.bin/node`). The staging tree is deliberately excluded from
/// artifacts, so those links would dangle after export. Materialize only the
/// referenced pnpm-store payloads reachable from included paths at the link
/// location, keeping the artifact self-contained without exporting the whole
/// download store.
const PNPM_STORE_STAGING_PREFIX: &str = ".lingopack/home/.cache/pnpm/store";

#[derive(Clone, Debug)]
struct MaterializedArtifactTarget {
    canonical: PathBuf,
    artifact_rel: String,
}

fn is_pnpm_store_target(ws: &Path, canonical: &Path) -> bool {
    let Ok(rel) = canonical.strip_prefix(ws) else {
        return false;
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    rel == PNPM_STORE_STAGING_PREFIX || rel.starts_with(&format!("{PNPM_STORE_STAGING_PREFIX}/"))
}

/// Resolve where a canonical workspace path lives in the staged artifact.
/// Materialized subtrees take precedence over their original (excluded)
/// workspace location; everything else keeps its workspace-relative path.
fn artifact_target_for_canonical(
    ws: &Path,
    canonical: &Path,
    materialized: &[MaterializedArtifactTarget],
) -> Option<String> {
    let mut best: Option<&MaterializedArtifactTarget> = None;
    for target in materialized {
        if canonical == target.canonical || canonical.starts_with(&target.canonical) {
            let length = target.canonical.as_os_str().len();
            if best.is_none_or(|current| length > current.canonical.as_os_str().len()) {
                best = Some(target);
            }
        }
    }
    if let Some(target) = best {
        let suffix = canonical
            .strip_prefix(&target.canonical)
            .ok()?
            .to_str()?
            .replace('\\', "/");
        return Some(if suffix.is_empty() {
            target.artifact_rel.clone()
        } else {
            format!("{}/{suffix}", target.artifact_rel)
        });
    }
    let rel = canonical
        .strip_prefix(ws)
        .ok()?
        .to_str()?
        .replace('\\', "/");
    if rel.is_empty() {
        None
    } else {
        Some(rel)
    }
}

/// True when every entry the symlink points at is already present in the
/// staged artifact. A directory link only resolves after export when the
/// artifact carries its complete subtree; a partial copy still dangles.
fn symlink_target_is_contained(
    ws: &Path,
    canonical: &Path,
    materialized: &[MaterializedArtifactTarget],
    map: &BTreeMap<String, ArtifactSource>,
) -> Result<bool> {
    if materialized
        .iter()
        .any(|target| canonical == target.canonical || canonical.starts_with(&target.canonical))
    {
        return Ok(true);
    }
    let Ok(rel) = canonical.strip_prefix(ws) else {
        return Ok(false);
    };
    let Some(rel) = rel.to_str() else {
        return Ok(false);
    };
    let rel = rel.replace('\\', "/");
    if map.contains_key(&rel) {
        return Ok(true);
    }
    let Ok(metadata) = fs::metadata(canonical) else {
        return Ok(false);
    };
    if !metadata.is_dir() {
        return Ok(false);
    }
    let mut has_entries = false;
    for entry in WalkDir::new(canonical).follow_links(false) {
        let entry = entry.map_err(|error| {
            artifact_error(format!("artifact symlink target walk failed: {error}"))
        })?;
        if entry.path() == canonical || entry.file_type().is_dir() {
            continue;
        }
        has_entries = true;
        let Ok(entry_rel) = entry.path().strip_prefix(ws) else {
            return Ok(false);
        };
        let Some(entry_rel) = entry_rel.to_str() else {
            return Ok(false);
        };
        if !map.contains_key(&entry_rel.replace('\\', "/")) {
            return Ok(false);
        }
    }
    Ok(has_entries)
}

/// Replace a symlink that reaches into the excluded pnpm store with a real
/// copy of the referenced payload at the link's location. Nested symlinks are
/// re-validated against the workspace and staged as links; their targets are
/// rewritten after all materialization rounds have produced their mappings.
fn materialize_symlink_target(
    ws: &Path,
    rel: &str,
    canonical: &Path,
    excluded: &GlobSet,
    map: &mut BTreeMap<String, ArtifactSource>,
    materialized: &mut Vec<MaterializedArtifactTarget>,
    added_symlinks: &mut Vec<String>,
) -> Result<()> {
    let metadata = fs::metadata(canonical).map_err(|error| {
        artifact_error(format!(
            "cannot inspect artifact symlink target for '{rel}': {error}"
        ))
    })?;
    if metadata.is_file() {
        map.remove(rel);
        map.insert(
            rel.to_string(),
            ArtifactSource {
                source: canonical.to_path_buf(),
                rel: rel.to_string(),
                kind: ArtifactSourceKind::File,
                executable: metadata_is_executable(&metadata),
            },
        );
        materialized.push(MaterializedArtifactTarget {
            canonical: canonical.to_path_buf(),
            artifact_rel: rel.to_string(),
        });
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(artifact_error(format!(
            "artifact symlink '{rel}' targets a special file"
        )));
    }
    // Expand the referenced directory at the link location. Pushing the root
    // first lets nested links resolve against the materialized subtree.
    map.remove(rel);
    materialized.push(MaterializedArtifactTarget {
        canonical: canonical.to_path_buf(),
        artifact_rel: rel.to_string(),
    });
    let walker = WalkDir::new(canonical)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.path() == canonical {
                return true;
            }
            let Ok(suffix) = entry.path().strip_prefix(canonical) else {
                return false;
            };
            let Some(suffix) = suffix.to_str() else {
                return false;
            };
            let virtual_rel = if suffix.is_empty() {
                rel.to_string()
            } else {
                format!("{rel}/{}", suffix.replace('\\', "/"))
            };
            if entry.file_type().is_dir() && excluded.is_match(&virtual_rel) {
                return false;
            }
            !excluded.is_match(&virtual_rel)
        });
    for entry in walker {
        let entry = entry.map_err(|error| {
            artifact_error(format!("artifact symlink target walk failed: {error}"))
        })?;
        if entry.path() == canonical {
            continue;
        }
        let suffix = entry
            .path()
            .strip_prefix(canonical)
            .map_err(|_| artifact_error("artifact symlink target escaped its directory"))?
            .to_str()
            .ok_or_else(|| artifact_error("artifact path is not UTF-8"))?
            .replace('\\', "/");
        let virtual_rel = format!("{rel}/{suffix}");
        validate_relative_path(&virtual_rel, false)?;
        let file_type = entry.file_type();
        if file_type.is_dir() {
            continue;
        }
        if file_type.is_symlink() {
            let canonical_target = fs::canonicalize(entry.path()).map_err(|error| {
                artifact_error(format!(
                    "artifact symlink '{virtual_rel}' is broken: {error}"
                ))
            })?;
            if !is_within(ws, &canonical_target) {
                return Err(artifact_error(format!(
                    "artifact symlink '{virtual_rel}' escapes the workspace"
                )));
            }
            map.insert(
                virtual_rel.clone(),
                ArtifactSource {
                    source: entry.path().to_path_buf(),
                    rel: virtual_rel.clone(),
                    kind: ArtifactSourceKind::Symlink(String::new()),
                    executable: false,
                },
            );
            added_symlinks.push(virtual_rel);
        } else if file_type.is_file() {
            let entry_metadata = fs::symlink_metadata(entry.path())?;
            map.insert(
                virtual_rel.clone(),
                ArtifactSource {
                    source: entry.path().to_path_buf(),
                    rel: virtual_rel,
                    kind: ArtifactSourceKind::File,
                    executable: metadata_is_executable(&entry_metadata),
                },
            );
        } else {
            return Err(artifact_error(format!(
                "artifact symlink target '{virtual_rel}' is a special file"
            )));
        }
    }
    Ok(())
}

fn rewrite_artifact_symlink_targets(
    ws: &Path,
    map: &mut BTreeMap<String, ArtifactSource>,
    materialized: &[MaterializedArtifactTarget],
) -> Result<()> {
    for source in map.values_mut() {
        let ArtifactSourceKind::Symlink(target) = &mut source.kind else {
            continue;
        };
        let canonical = fs::canonicalize(&source.source).map_err(|error| {
            artifact_error(format!(
                "artifact symlink '{}' is broken: {error}",
                source.rel
            ))
        })?;
        if !is_within(ws, &canonical) {
            return Err(artifact_error(format!(
                "artifact symlink '{}' escapes the workspace",
                source.rel
            )));
        }
        let target_rel =
            artifact_target_for_canonical(ws, &canonical, materialized).ok_or_else(|| {
                artifact_error(format!(
                    "artifact symlink '{}' target is not UTF-8",
                    source.rel
                ))
            })?;
        let parent = source
            .rel
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or(".");
        *target = relative_between(parent, &target_rel);
    }
    Ok(())
}

/// Make pnpm store links self-contained before copying the artifact tree.
/// Only links reachable from included artifact paths are visited; the store
/// itself stays excluded, and every resolved target must remain inside the
/// canonical workspace.
fn resolve_pnpm_store_symlinks(
    ws: &Path,
    excluded: &GlobSet,
    map: &mut BTreeMap<String, ArtifactSource>,
) -> Result<()> {
    let ws = canonical_root(ws)?;
    let mut materialized: Vec<MaterializedArtifactTarget> = Vec::new();
    let mut pending: Vec<String> = map
        .iter()
        .filter(|(_, source)| matches!(source.kind, ArtifactSourceKind::Symlink(_)))
        .map(|(rel, _)| rel.clone())
        .collect();
    let mut rounds = 0usize;
    loop {
        let mut candidates: Vec<(usize, String, PathBuf)> = Vec::new();
        for rel in pending.drain(..) {
            let Some(source) = map.get(&rel) else {
                continue;
            };
            if !matches!(source.kind, ArtifactSourceKind::Symlink(_)) {
                continue;
            }
            let canonical = fs::canonicalize(&source.source).map_err(|error| {
                artifact_error(format!("artifact symlink '{rel}' is broken: {error}"))
            })?;
            if !is_within(&ws, &canonical) {
                return Err(artifact_error(format!(
                    "artifact symlink '{rel}' escapes the workspace"
                )));
            }
            if symlink_target_is_contained(&ws, &canonical, &materialized, map)? {
                continue;
            }
            if !is_pnpm_store_target(&ws, &canonical) {
                continue;
            }
            candidates.push((canonical.as_os_str().len(), rel, canonical));
        }
        if candidates.is_empty() {
            break;
        }
        // Shortest canonical targets first: a linked directory is materialized
        // before file links nested inside it, so the payload is copied once.
        candidates.sort();
        let mut added = Vec::new();
        for (_, rel, canonical) in candidates {
            let Some(source) = map.get(&rel) else {
                continue;
            };
            if !matches!(source.kind, ArtifactSourceKind::Symlink(_)) {
                continue;
            }
            if symlink_target_is_contained(&ws, &canonical, &materialized, map)? {
                continue;
            }
            materialize_symlink_target(
                &ws,
                &rel,
                &canonical,
                excluded,
                map,
                &mut materialized,
                &mut added,
            )?;
        }
        pending = added;
        rounds += 1;
        if rounds > 32 {
            return Err(artifact_error(
                "artifact pnpm-store symlink materialization did not converge",
            ));
        }
    }
    rewrite_artifact_symlink_targets(&ws, map, &materialized)
}

fn collect_artifact_sources(
    ws: &Path,
    plan: &BuildPlan,
    source_manifest: Option<&SourceManifest>,
) -> Result<BTreeMap<String, ArtifactSource>> {
    let ws = canonical_root(ws)?;
    let mut excluded_patterns = default_excludes();
    for pattern in &plan.artifact.exclude {
        excluded_patterns.extend(expand_exclude(pattern));
    }
    let excluded = glob_set(&excluded_patterns)?;
    let mut heavy_patterns = vec![
        "node_modules".to_string(),
        "node_modules/**".to_string(),
        ".venv".to_string(),
        ".venv/**".to_string(),
        "vendor".to_string(),
        "vendor/**".to_string(),
        ".build".to_string(),
        ".build/**".to_string(),
    ];
    // If an include pattern explicitly references a heavy directory, do not prune it.
    let includes_any_heavy = plan.artifact.include.iter().any(|p| {
        p.contains("node_modules")
            || p.contains(".venv")
            || p.contains("vendor")
            || p.contains(".build")
    });
    if includes_any_heavy {
        heavy_patterns.clear();
    }
    let heavy = glob_set(&heavy_patterns)?;
    let mut map: BTreeMap<String, ArtifactSource> = BTreeMap::new();
    let mut glob_includes: Vec<&String> = Vec::new();
    let mut walked_root = false;
    for raw_include in &plan.artifact.include {
        let include = normalize_rel(raw_include);
        if include == "." {
            if !walked_root {
                collect_dir(&ws, ".", &excluded, &heavy, &mut map)?;
                walked_root = true;
            }
            continue;
        }
        if include.contains('*') || include.contains('?') || include.contains('[') {
            glob_includes.push(raw_include);
            continue;
        }
        validate_relative_path(&include, false)?;
        let path = ws.join(&include);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(artifact_error(format!(
                    "declared artifact path '{include}' was not produced by the build"
                )))
            }
            Err(e) => return Err(e.into()),
        };
        if metadata.file_type().is_symlink() {
            // Follow internal symlinked outputs by canonical target only when the target is a file; directory symlinks are rejected to avoid copying outside the declared tree.
            let canonical = fs::canonicalize(&path)?;
            if !is_within(&ws, &canonical) {
                return Err(artifact_error(format!(
                    "artifact include '{include}' is a symlink outside the workspace"
                )));
            }
            if canonical.is_file() {
                let rel_target = canonical
                    .strip_prefix(&ws)
                    .map_err(|_| artifact_error("artifact symlink escaped workspace"))?
                    .to_str()
                    .ok_or_else(|| artifact_error("artifact path is not UTF-8"))?
                    .replace('\\', "/");
                add_file_source(&ws, &rel_target, &mut map)?;
            } else {
                return Err(artifact_error(format!("artifact include '{include}' is a directory symlink; list its canonical target explicitly")));
            }
            continue;
        }
        if metadata.is_file() {
            add_file_source(&ws, &include, &mut map)?;
        } else if metadata.is_dir() {
            collect_dir(&ws, &include, &excluded, &heavy, &mut map)?;
        } else {
            return Err(artifact_error(format!(
                "artifact include '{include}' is a special file"
            )));
        }
    }
    if !glob_includes.is_empty() {
        let include_set = glob_set(
            &glob_includes
                .iter()
                .map(|s| (*s).clone())
                .collect::<Vec<_>>(),
        )?;
        let walker = WalkDir::new(&ws)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let Ok(rel_path) = entry.path().strip_prefix(&ws) else {
                    return false;
                };
                let Some(rel) = rel_path.to_str() else {
                    return false;
                };
                let rel = rel.replace('\\', "/");
                if entry.file_type().is_dir() && (excluded.is_match(&rel) || heavy.is_match(&rel)) {
                    return false;
                }
                !excluded.is_match(&rel)
            });
        for entry in walker {
            let entry =
                entry.map_err(|e| artifact_error(format!("artifact glob walk failed: {e}")))?;
            if entry.depth() == 0 || entry.file_type().is_dir() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&ws)
                .map_err(|_| artifact_error("artifact walk escaped workspace"))?
                .to_str()
                .ok_or_else(|| artifact_error("artifact path is not UTF-8"))?
                .replace('\\', "/");
            if excluded.is_match(&rel) || !include_set.is_match(&rel) {
                continue;
            }
            if entry.file_type().is_symlink() {
                add_symlink_source(&ws, &rel, &mut map)?;
            } else if entry.file_type().is_file() {
                add_file_source(&ws, &rel, &mut map)?;
            }
        }
    }
    if plan.artifact.auto_discover {
        let source_files: BTreeSet<String> = match source_manifest {
            Some(manifest) => manifest
                .entries
                .iter()
                .filter(|e| {
                    matches!(
                        e.kind,
                        lingopack_security::SnapshotEntryKind::File
                            | lingopack_security::SnapshotEntryKind::Symlink
                    )
                })
                .map(|e| e.path.clone())
                .collect(),
            None => {
                if map.is_empty() {
                    return Err(artifact_error("auto-discovery requires the pre-build source manifest; declare artifact include paths explicitly"));
                }
                BTreeSet::new()
            }
        };
        let walker = WalkDir::new(&ws)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let Ok(rel_path) = entry.path().strip_prefix(&ws) else {
                    return false;
                };
                let Some(rel) = rel_path.to_str() else {
                    return false;
                };
                let rel = rel.replace('\\', "/");
                if rel == "node_modules"
                    || rel.starts_with("node_modules/")
                    || rel == ".git"
                    || rel.starts_with(".git/")
                    || rel == "lingopack-output"
                    || rel.starts_with("lingopack-output/")
                {
                    return false;
                }
                if entry.file_type().is_dir() && (excluded.is_match(&rel) || heavy.is_match(&rel)) {
                    return false;
                }
                !excluded.is_match(&rel)
            });
        for entry in walker {
            let entry = entry
                .map_err(|e| artifact_error(format!("artifact auto-discovery walk failed: {e}")))?;
            if entry.depth() == 0 || !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&ws)
                .map_err(|_| artifact_error("artifact auto-discovery escaped workspace"))?
                .to_str()
                .ok_or_else(|| artifact_error("artifact path is not UTF-8"))?
                .replace('\\', "/");
            if excluded.is_match(&rel) || source_files.contains(&rel) {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if !metadata_is_executable(&metadata) {
                continue;
            }
            add_file_source(&ws, &rel, &mut map)?;
        }
    }
    if map.is_empty() {
        return Err(artifact_error("artifact collection produced no files; check artifact include/exclude patterns and build outputs"));
    }
    resolve_pnpm_store_symlinks(&ws, &excluded, &mut map)?;
    Ok(map)
}

fn copy_sources_to_artifact(
    sources: &BTreeMap<String, ArtifactSource>,
    artifact_dir: &Path,
    allow_clone: bool,
) -> Result<()> {
    let root = canonical_root(artifact_dir)?;
    let mut ensured: HashSet<String> = HashSet::new();
    // Create every directory once, copy regular files with no-follow opens and
    // create_new targets, then create symlinks last. Symlinks are validated
    // after all their targets exist, so a partially copied artifact is never
    // observable as a tree of dangling links by a concurrent verifier.
    for source in sources.values() {
        let parent = source.rel.rsplit_once('/').map(|(p, _)| p).unwrap_or(".");
        ensure_artifact_dir_cached(&root, parent, &mut ensured)?;
    }
    let file_sources: Vec<&ArtifactSource> = sources
        .values()
        .filter(|source| matches!(source.kind, ArtifactSourceKind::File))
        .collect();
    if !file_sources.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16)
            .min(file_sources.len());
        let chunk_size = file_sources.len().div_ceil(workers);
        let root_ref = &root;
        let errors: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = file_sources
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        let mut buffer = vec![0u8; 256 * 1024];
                        let mut errors = Vec::new();
                        for source in chunk {
                            let target = root_ref.join(&source.rel);
                            if let Err(error) = copy_artifact_file(
                                &source.source,
                                &target,
                                source.executable,
                                &mut buffer,
                                allow_clone,
                            ) {
                                errors.push(format!(
                                    "cannot copy artifact file '{}': {error}",
                                    source.rel
                                ));
                            }
                        }
                        errors
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().expect("artifact copy worker panicked"))
                .collect()
        });
        if let Some(error) = errors.into_iter().next() {
            return Err(artifact_error(error));
        }
    }
    for source in sources.values() {
        if let ArtifactSourceKind::Symlink(target) = &source.kind {
            let link_path = root.join(&source.rel);
            create_artifact_symlink(Path::new(target.as_str()), &link_path).map_err(|e| {
                artifact_error(format!(
                    "cannot create artifact symlink '{}': {e}",
                    source.rel
                ))
            })?;
        }
    }
    verify_artifact_symlinks(artifact_dir)
}

fn ensure_artifact_dir_cached(
    root: &Path,
    relative: &str,
    ensured: &mut HashSet<String>,
) -> Result<PathBuf> {
    if relative.is_empty() || relative == "." {
        return Ok(root.to_path_buf());
    }
    let mut current = root.to_path_buf();
    let mut current_rel = String::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." || component.contains('\\') || component.contains('\0') {
            return Err(artifact_error(format!(
                "unsafe artifact directory path '{relative}'"
            )));
        }
        if !current_rel.is_empty() {
            current_rel.push('/');
        }
        current_rel.push_str(component);
        current.push(component);
        if ensured.contains(&current_rel) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(artifact_error(format!(
                        "artifact destination path '{}' is not a safe directory",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        let metadata = fs::symlink_metadata(&current)?;
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            return Err(artifact_error(format!(
                                "artifact destination path '{}' is not a safe directory",
                                current.display()
                            )));
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
        ensured.insert(current_rel.clone());
    }
    Ok(current)
}

fn copy_artifact_file(
    source: &Path,
    destination: &Path,
    executable: bool,
    buffer: &mut [u8],
    allow_clone: bool,
) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut input = options.open(source)?;
    if !input.metadata()?.is_file() {
        return Err(artifact_error(format!(
            "artifact source '{}' is not a regular file",
            source.display()
        )));
    }
    #[cfg(target_os = "macos")]
    if allow_clone {
        // APFS clonefile creates an independent inode with copy-on-write data
        // blocks, so large node_modules/.next trees are adopted almost for
        // free without sharing mutations between the workspace and artifact.
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        if let Ok(destination_c) = CString::new(destination.as_os_str().as_bytes()) {
            let result = unsafe {
                libc::fclonefileat(input.as_raw_fd(), libc::AT_FDCWD, destination_c.as_ptr(), 0)
            };
            if result == 0 {
                return Ok(());
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = allow_clone;
    let mut create = OpenOptions::new();
    create.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.custom_flags(libc::O_NOFOLLOW);
    }
    let mut output = create.open(destination)?;
    loop {
        let read = input.read(buffer)?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
    }
    set_artifact_executable(destination, executable)?;
    Ok(())
}

fn verify_artifact_symlinks(artifact_dir: &Path) -> Result<()> {
    let root = canonical_root(artifact_dir)?;
    for entry in WalkDir::new(&root).follow_links(false).sort_by_file_name() {
        let entry =
            entry.map_err(|e| artifact_error(format!("artifact verification walk failed: {e}")))?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(&root)
            .map_err(|_| artifact_error("artifact symlink escaped root"))?
            .to_string_lossy()
            .to_string();
        let target = fs::read_link(entry.path())?;
        if target.is_absolute() {
            return Err(artifact_error(format!(
                "artifact symlink '{rel}' has an absolute target"
            )));
        }
        let canonical = fs::canonicalize(entry.path())
            .map_err(|e| artifact_error(format!("artifact symlink '{rel}' is dangling: {e}")))?;
        if !is_within(&root, &canonical) {
            return Err(artifact_error(format!(
                "artifact symlink '{rel}' escapes the artifact"
            )));
        }
    }
    Ok(())
}

fn list_artifact_files(artifact_dir: &Path) -> Result<Vec<(String, PathBuf, fs::Metadata)>> {
    let root = canonical_root(artifact_dir)?;
    let mut out = Vec::new();
    for entry in WalkDir::new(&root).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| artifact_error(format!("artifact walk failed: {e}")))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(&root)
            .map_err(|_| artifact_error("artifact path escaped root"))?
            .to_str()
            .ok_or_else(|| artifact_error("artifact path is not UTF-8"))?
            .replace('\\', "/");
        let metadata = fs::symlink_metadata(entry.path())?;
        out.push((rel, entry.path().to_path_buf(), metadata));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn choose_fallback_primary(
    files: &[(String, PathBuf, fs::Metadata)],
    runtime_kind: RuntimeKind,
    working_directory: &str,
) -> Option<String> {
    let relative_files: Vec<&String> = files.iter().map(|(rel, _, _)| rel).collect();
    if runtime_kind == RuntimeKind::StaticSite {
        let index_rel = if working_directory == "." {
            "index.html".to_string()
        } else {
            format!("{working_directory}/index.html")
        };
        if relative_files.contains(&&index_rel) {
            return Some(index_rel);
        }
        if let Some(found) = relative_files
            .iter()
            .find(|rel| rel.ends_with("/index.html") || rel.as_str() == "index.html")
        {
            return Some((*found).clone());
        }
    }
    let jars: Vec<&String> = relative_files
        .iter()
        .copied()
        .filter(|rel| {
            rel.ends_with(".jar")
                && !rel.contains("-sources.jar")
                && !rel.contains("-javadoc.jar")
                && !rel.contains("-plain.jar")
                && !rel.contains("/original-")
        })
        .collect();
    if let Some(jar) = jars.first() {
        return Some((*jar).clone());
    }
    let dlls: Vec<&String> = relative_files
        .iter()
        .copied()
        .filter(|rel| rel.ends_with(".dll") && !rel.ends_with(".resources.dll"))
        .collect();
    if let Some(dll) = dlls
        .iter()
        .find(|rel| {
            let candidate = format!("{}.runtimeconfig.json", rel.trim_end_matches(".dll"));
            relative_files.contains(&&candidate)
        })
        .or_else(|| dlls.first())
    {
        return Some((*dll).clone());
    }
    let executables: Vec<&String> = files
        .iter()
        .filter(|(_, _, meta)| metadata_is_executable(meta))
        .map(|(rel, _, _)| rel)
        .filter(|rel| !rel.starts_with("node_modules/"))
        .collect();
    if let Some(executable) = executables.first() {
        return Some((*executable).clone());
    }
    relative_files
        .iter()
        .find(|rel| !rel.starts_with("node_modules/"))
        .map(|rel| (*rel).clone())
        .or_else(|| relative_files.first().map(|rel| (*rel).clone()))
}

fn select_primary_artifact(
    artifact_dir: &Path,
    runtime: &RuntimeSpec,
) -> Result<Option<PrimaryArtifact>> {
    let files = list_artifact_files(artifact_dir)?;
    if files.is_empty() {
        return Ok(None);
    }
    let root = canonical_root(artifact_dir)?;
    let workdir = normalize_rel(&runtime.working_directory);
    let mut selected: Option<(String, String)> = None; // (artifact path, selected_by)
    for token in &runtime.command {
        if token.contains("${ARTIFACT}") {
            continue;
        }
        if token.starts_with('-') || token.contains('=') || token.is_empty() {
            continue;
        }
        let candidate = token.trim_start_matches("./");
        if candidate.is_empty() || candidate.starts_with('/') || candidate.contains("..") {
            continue;
        }
        let workspace_relative = if workdir == "." {
            candidate.to_string()
        } else {
            format!("{workdir}/{candidate}")
        };
        if validate_relative_path(&workspace_relative, false).is_err() {
            continue;
        }
        let path = root.join(&workspace_relative);
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if (metadata.is_file() || metadata.file_type().is_symlink())
                && fs::canonicalize(&path)
                    .ok()
                    .is_some_and(|c| is_within(&root, &c) && c.is_file())
            {
                selected = Some((workspace_relative, "literal-runtime-path".into()));
                break;
            }
        }
    }
    if selected.is_none() {
        if let Some(found) = choose_fallback_primary(&files, runtime.kind, &workdir) {
            let reason = if runtime.command.iter().any(|t| t.contains("${ARTIFACT}")) {
                "artifact-template"
            } else {
                "fallback"
            };
            selected = Some((found, reason.into()));
        }
    }
    let Some((path, selected_by)) = selected else {
        return Ok(None);
    };
    let absolute = root.join(&path);
    let canonical = fs::canonicalize(&absolute).map_err(|e| {
        artifact_error(format!("primary artifact '{path}' cannot be resolved: {e}"))
    })?;
    if !is_within(&root, &canonical) {
        return Err(artifact_error("primary artifact escapes the artifact root"));
    }
    let metadata = fs::metadata(&canonical)?;
    let relative = relative_between(&workdir, &path);
    Ok(Some(PrimaryArtifact {
        path,
        working_directory_relative: relative,
        size: metadata.len(),
        sha256: sha256_file(&canonical)?,
        executable: metadata_is_executable(&metadata),
        selected_by,
    }))
}

fn resolve_command(command: &[String], relative_artifact: Option<&str>) -> Vec<String> {
    command
        .iter()
        .map(|token| match relative_artifact {
            Some(relative) => token.replace("${ARTIFACT}", relative),
            None => token.clone(),
        })
        .collect()
}

fn runtime_contract(runtime: &RuntimeSpec, primary: Option<&PrimaryArtifact>) -> Value {
    let resolve_component = |component: &RuntimeComponentSpec| -> Value {
        let relative = primary
            .map(|p| relative_between(&normalize_rel(&component.working_directory), &p.path));
        json!({
            "name": component.name, "kind": component.kind, "command": resolve_command(&component.command, relative.as_deref()),
            "working_directory": component.working_directory, "port": component.port,
            "exposed_ports": component.port.into_iter().collect::<Vec<_>>(),
            "required_env": component.required_env.iter().map(env_contract).collect::<Vec<_>>(),
            "healthcheck": component.healthcheck,
        })
    };
    let relative =
        primary.map(|p| relative_between(&normalize_rel(&runtime.working_directory), &p.path));
    json!({
        "kind": runtime.kind,
        "command": resolve_command(&runtime.command, relative.as_deref()),
        "working_directory": runtime.working_directory,
        "port": runtime.port,
        "exposed_ports": runtime.port.into_iter().collect::<Vec<_>>(),
        "required_env": runtime.required_env.iter().map(env_contract).collect::<Vec<_>>(),
        "healthcheck": runtime.healthcheck,
        "architectures": runtime.architectures,
        "components": runtime.components.iter().map(resolve_component).collect::<Vec<_>>(),
        "startup_timeout_secs": runtime.startup_timeout_secs,
        "shutdown_grace_secs": runtime.shutdown_grace_secs,
    })
}

fn env_contract(env: &EnvRequirement) -> Value {
    let mut value = json!({"name": env.name, "description": env.description, "required": env.required, "secret": env.secret});
    if !env.secret {
        if let Some(default) = &env.default {
            value["default"] = json!(default);
        }
    }
    value
}

fn default_signing_key_path() -> PathBuf {
    if let Some(path) = std::env::var_os("LINGOPACK_SIGNING_KEY_FILE") {
        return PathBuf::from(path);
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("lingopack/signing.key");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config/lingopack/signing.key");
    }
    std::env::temp_dir().join("lingopack-signing.key")
}

fn load_or_create_signing_key(path: &Path) -> Result<SigningKey> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let lock_path = parent.join(format!(
        ".{}.lock",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("signing.key")
    ));
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    FileExt::lock_exclusive(&lock)
        .map_err(|e| artifact_error(format!("cannot lock signing key: {e}")))?;
    let key = if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(artifact_error("signing key path must be a regular file"));
        }
        let text = fs::read_to_string(path)?;
        let decoded =
            hex::decode(text.trim()).map_err(|_| artifact_error("signing key is corrupt"))?;
        if decoded.len() != 32 {
            return Err(artifact_error("signing key has invalid length"));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        SigningKey::from_bytes(&bytes)
    } else {
        let mut secret_bytes = [0u8; 32];
        getrandom::fill(&mut secret_bytes).map_err(|e| {
            artifact_error(format!("cannot obtain OS randomness for signing key: {e}"))
        })?;
        let key = SigningKey::from_bytes(&secret_bytes);
        zeroize::Zeroize::zeroize(&mut secret_bytes);
        let tmp = parent.join(format!(
            ".{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("signing.key"),
            uuid::Uuid::new_v4().simple()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(hex::encode(key.to_bytes()).as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        key
    };
    let _ = FileExt::unlock(&lock);
    Ok(key)
}

fn sign_bytes(key: &SigningKey, bytes: &[u8]) -> String {
    hex::encode(key.sign(bytes).to_bytes())
}

fn walk_output_files(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| !(entry.depth() == 1 && entry.file_name() == "artifact"))
    {
        let entry = entry.map_err(|e| artifact_error(format!("output walk failed: {e}")))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|_| artifact_error("output path escaped root"))?
            .to_str()
            .ok_or_else(|| artifact_error("output path is not UTF-8"))?
            .replace('\\', "/");
        out.push(rel);
    }
    out.sort();
    Ok(out)
}

pub fn write_tar_gz_from_dir(source_dir: &Path, destination: &Path, prefix: &str) -> Result<()> {
    let source_root = canonical_root(source_dir)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let gz = GzEncoder::new(file, Compression::default());
    let mut builder = tar::Builder::new(gz);
    let entries: Vec<_> = WalkDir::new(&source_root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .collect();
    for entry in entries {
        let entry = entry.map_err(|e| artifact_error(format!("bundle walk failed: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(&source_root)
            .map_err(|_| artifact_error("bundle path escaped root"))?
            .to_str()
            .ok_or_else(|| artifact_error("bundle path is not UTF-8"))?
            .replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        let name = if prefix.is_empty() {
            rel.clone()
        } else {
            format!("{}/{}", prefix.trim_end_matches('/'), rel)
        };
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(entry.path())?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name(target)?;
            header.set_cksum();
            builder.append_data(&mut header, name, io::empty())?;
        } else if meta.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, format!("{name}/"), io::empty())?;
        } else if meta.is_file() {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(meta.len());
            header.set_mode(if metadata_is_executable(&meta) {
                0o755
            } else {
                0o644
            });
            header.set_cksum();
            let mut source = File::open(entry.path())?;
            builder.append_data(&mut header, &name, &mut source)?;
        }
    }
    let gz = builder
        .into_inner()
        .map_err(|e| artifact_error(format!("cannot finalize bundle archive: {e}")))?;
    let file = gz
        .finish()
        .map_err(|e| artifact_error(format!("cannot finalize bundle compression: {e}")))?;
    file.sync_all()?;
    Ok(())
}

fn publish_output(staging: &Path, output: &Path) -> Result<()> {
    if output.exists() || fs::symlink_metadata(output).is_ok() {
        let metadata = fs::symlink_metadata(output)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(artifact_error(format!(
                "output path {} exists and is not a directory",
                output.display()
            )));
        }
        if !output.join(OUTPUT_MARKER).is_file() {
            return Err(artifact_error(format!("output directory {} is not empty and is not a LingoPack output; refusing to overwrite", output.display())));
        }
        let parent = output.parent().unwrap_or_else(|| Path::new("."));
        let backup = parent.join(format!(
            ".{}.lingopack-backup-{}",
            output
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("output"),
            uuid::Uuid::new_v4().simple()
        ));
        fs::rename(output, &backup)?;
        match fs::rename(staging, output) {
            Ok(()) => {
                let _ = fs::remove_dir_all(&backup);
                Ok(())
            }
            Err(e) => {
                let _ = fs::rename(&backup, output);
                Err(e.into())
            }
        }
    } else {
        fs::rename(staging, output)?;
        Ok(())
    }
}

/// Assemble artifacts, metadata, SBOMs, provenance, signatures, optional bundles,
/// OCI layout, and the deployment contract into a fresh output directory.
fn container_base_image(plan: &BuildPlan, options: &ExportOptions) -> String {
    options
        .base_image
        .clone()
        .or_else(|| std::env::var("LINGOPACK_CONTAINER_IMAGE").ok())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| plan.requested_container_image().map(str::to_string))
        .unwrap_or_else(|| {
            if plan.runtime.kind == RuntimeKind::StaticSite {
                lingopack_core::images::STATIC_IMAGE.to_string()
            } else {
                let (language, provider) = plan
                    .providers
                    .first()
                    .map(|p| (p.language.as_str(), p.id.as_str()))
                    .unwrap_or(("", ""));
                lingopack_core::model::default_container_image(language, provider)
            }
        })
}

fn copy_runtime_tree(source: &Path, target: &Path) -> Result<()> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let destination = target.join(entry.file_name());
        if file_type.is_dir() {
            copy_runtime_tree(&entry.path(), &destination)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &destination)?;
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(fs::read_link(entry.path())?, &destination)?;
            }
        }
    }
    Ok(())
}

/// Stage a writable HOME for the container runtime user and carry over the
/// package manager provisioned during the build (pnpm/Yarn installed from
/// npm without Corepack). This keeps non-root container starts offline-safe
/// and lets the generated image keep the selected manager on PATH.
fn prepare_container_runtime_home(workspace: &Path, staging: &Path) -> Result<()> {
    let home = staging.join(".lingopack-runtime/home");
    fs::create_dir_all(&home)?;
    fs::write(home.join(".keep"), b"")?;
    let source = workspace.join(".lingopack/home/node-pm");
    if source.is_dir() {
        copy_runtime_tree(&source, &home.join("node-pm"))?;
    }
    Ok(())
}

fn container_image_ref(plan: &BuildPlan, options: &ExportOptions) -> String {
    let env_tag = std::env::var("LINGOPACK_DOCKER_TAG").ok();
    let tag_override = options
        .docker_tag
        .as_deref()
        .or(env_tag.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(tag) = tag_override {
        return tag.to_string();
    }
    let version = plan
        .application
        .version
        .as_deref()
        .map(oci::sanitize_tag)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "latest".into());
    let app = lingopack_core::ids::sanitize_app_name(&plan.application.name);
    format!("lingopack/{app}:{version}")
}

fn docker_image_id(image: &str) -> Option<String> {
    std::process::Command::new("docker")
        .args(["image", "inspect", image, "--format", "{{.Id}}"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|id| !id.is_empty())
}

fn container_image_cache_path(
    plan: &BuildPlan,
    options: &ExportOptions,
    base: &str,
    image_ref: &str,
) -> Option<PathBuf> {
    let seed = options.reuse_image_key.as_ref()?;
    let mut hasher = Sha256::new();
    hasher.update(b"lingopack-container-image-v3");
    hasher.update(seed.as_bytes());
    hasher.update(base.as_bytes());
    hasher.update(image_ref.as_bytes());
    hasher.update(if options.optimized {
        &b"optimized"[..]
    } else {
        &b"standard"[..]
    });
    hasher.update(serde_json::to_vec(&plan.runtime).ok()?);
    let key: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    oci::docker_cache_root().map(|root| root.join("docker-images").join(format!("{key}.json")))
}

fn write_container_image_cache(path: &Path, result: &ExportResult) {
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(result) else {
        return;
    };
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

/// Return an already-built container image result when every stage was a cache
/// hit on a previous build, the recorded result belongs to this exact stage
/// graph/image settings, and both the image and base image are still present
/// in the Docker daemon. This never builds or modifies an image.
pub fn try_reuse_container_image(
    plan: &BuildPlan,
    options: &ExportOptions,
) -> Option<ExportResult> {
    if !options.allow_image_reuse {
        return None;
    }
    let base = container_base_image(plan, options);
    let image_ref = container_image_ref(plan, options);
    let path = container_image_cache_path(plan, options, &base, &image_ref)?;
    let cached: ExportResult = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    let image = cached.image.as_ref()?;
    if image.image_ref != image_ref
        || image.base_image != base
        || image.optimized != options.optimized
        || image.image_id.is_empty()
        || image.base_image_id.is_empty()
    {
        return None;
    }
    let image_present = docker_image_id(&image_ref).as_deref() == Some(image.image_id.as_str());
    let base_present = docker_image_id(&base).as_deref() == Some(image.base_image_id.as_str());
    if image_present && base_present {
        Some(cached)
    } else {
        None
    }
}

/// fast path for container-only builds: build/tag the Docker image without
/// creating a `lingopack-output` directory, artifact tarball, SBOM bundle or
/// checksum/signature pass. `--output DIR` opts back into the full file export.
pub fn export_container_image(
    plan: &BuildPlan,
    workspace: &Path,
    options: &ExportOptions,
) -> Result<ExportResult> {
    let workspace = canonical_root(workspace)?;
    let base = container_base_image(plan, options);
    let image_ref = container_image_ref(plan, options);
    let cache_path = container_image_cache_path(plan, options, &base, &image_ref);
    if let Some(cached) = try_reuse_container_image(plan, options) {
        return Ok(cached);
    }
    let stable_context = options.container_context_key.as_ref().and_then(|key| {
        oci::docker_cache_root().map(|root| root.join("container-context").join(key))
    });
    let mut _context_lock: Option<File> = None;
    let (scratch, temporary_context) = if let Some(dir) = stable_context {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&dir)?;
        let lock_path = dir.with_extension("lock");
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock.lock_exclusive()?;
        _context_lock = Some(lock);
        // Refresh only the artifact payload and runtime home; keep the context
        // root path stable so Docker Desktop can reuse unchanged files.
        let _ = fs::remove_dir_all(dir.join("artifact"));
        let _ = fs::remove_dir_all(dir.join(".lingopack-runtime"));
        let _ = fs::remove_file(dir.join(".lingopack.Dockerfile"));
        (dir, false)
    } else {
        let dir =
            std::env::temp_dir().join(format!("lingopack-image-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir)?;
        (dir, true)
    };
    let result = (|| -> Result<ExportResult> {
        let artifact_dir = scratch.join("artifact");
        fs::create_dir_all(&artifact_dir)?;
        let sources = collect_artifact_sources(&workspace, plan, None)?;
        copy_sources_to_artifact(&sources, &artifact_dir, options.allow_clone)?;
        scan_artifact_for_secrets(&artifact_dir, &options.secret_redactor)?;
        let primary = select_primary_artifact(&artifact_dir, &plan.runtime)?;
        let resolved_runtime_command = resolve_command(
            &plan.runtime.command,
            primary
                .as_ref()
                .map(|p| p.working_directory_relative.as_str()),
        );
        let resolved = runtime_contract(&plan.runtime, primary.as_ref());
        if plan.runtime.kind != RuntimeKind::StaticSite {
            prepare_container_runtime_home(&workspace, &scratch)?;
        }
        let (_, image_ref, ids) = oci::export_docker_image(
            &artifact_dir,
            &scratch,
            plan,
            &resolved,
            &base,
            Some(image_ref.as_str()),
            false,
            options.optimized,
            None,
            &options.finished_at,
            &options.build_id,
        )?;
        let (image_id, base_id) = ids.split_once('|').unwrap_or((ids.as_str(), "unknown"));
        let size_bytes = std::process::Command::new("docker")
            .args(["image", "inspect", &image_ref, "--format", "{{.Size}}"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u64>()
                    .ok()
            });
        Ok(ExportResult {
            output_dir: None,
            artifact_dir: None,
            metadata_dir: None,
            artifact_digest: None,
            primary_artifact: primary,
            resolved_runtime_command,
            oci_manifest_digest: None,
            dependency_count: 0,
            signature_key_id: String::new(),
            image: Some(ContainerImageResult {
                format: "docker-daemon".into(),
                image_ref: image_ref.clone(),
                image_id: image_id.to_string(),
                base_image: base,
                base_image_id: base_id.to_string(),
                size_bytes,
                archive_digest: None,
                run_command: format!("docker run --rm {image_ref}"),
                optimized: options.optimized,
            }),
        })
    })();
    if temporary_context {
        let _ = fs::remove_dir_all(&scratch);
    }
    if let (Ok(result), Some(path)) = (&result, &cache_path) {
        if result.image.is_some() {
            write_container_image_cache(path, result);
        }
    }
    result
}

/// Assemble artifacts, metadata, SBOMs, provenance, signatures, optional bundles,
/// OCI layout, and the deployment contract into a fresh output directory.
///
/// When `LINGOPACK_SIGNING_SERVICE_URL` and `LINGOPACK_SIGNING_TOKEN` are set,
/// the checksum bundle and build attestation are signed by that signing
/// service instead of loading the local long-lived signing key file. Unset both
/// to keep the existing local Ed25519 behaviour. Set `LINGOPACK_SIGNING_CA_CERT`
/// to a PEM CA bundle when the service certificate is signed by a private CA
/// (HTTPS verification is never disabled). For an mTLS-enabled service, set
/// `LINGOPACK_SIGNING_TLS_CLIENT_CERT` and (unless the certificate file is a
/// combined certificate+key PEM) `LINGOPACK_SIGNING_TLS_CLIENT_KEY`.
pub fn export_artifacts(
    plan: &BuildPlan,
    workspace: &Path,
    options: &ExportOptions,
) -> Result<ExportResult> {
    let remote_signing = RemoteSigningConfig::from_env()?;
    export_artifacts_impl(plan, workspace, options, remote_signing)
}

/// Like [`export_artifacts`], but uses the supplied signing service
/// configuration regardless of the environment (for embedding and tests).
pub fn export_artifacts_with_remote_signing(
    plan: &BuildPlan,
    workspace: &Path,
    options: &ExportOptions,
    remote_signing: &RemoteSigningConfig,
) -> Result<ExportResult> {
    export_artifacts_impl(plan, workspace, options, Some(remote_signing.clone()))
}

fn export_artifacts_impl(
    plan: &BuildPlan,
    workspace: &Path,
    options: &ExportOptions,
    remote_signing: Option<RemoteSigningConfig>,
) -> Result<ExportResult> {
    let workspace = canonical_root(workspace)?;
    let output = if options.output_dir.is_absolute() {
        options.output_dir.clone()
    } else {
        std::env::current_dir()?.join(&options.output_dir)
    };
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lingopack-output")
        .to_string();
    let staging = parent.join(format!(
        ".{file_name}.lingopack-tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir(&staging)?;
    let result = export_into_staging(
        plan,
        &workspace,
        options,
        &staging,
        &output,
        remote_signing.as_ref(),
    );
    match result {
        Ok(export) => {
            if let Err(e) = publish_output(&staging, &output) {
                let _ = fs::remove_dir_all(&staging);
                return Err(e);
            }
            Ok(ExportResult {
                output_dir: Some(output.clone()),
                artifact_dir: Some(output.join("artifact")),
                metadata_dir: Some(output.join("metadata")),
                artifact_digest: export.artifact_digest,
                primary_artifact: export.primary_artifact,
                resolved_runtime_command: export.resolved_runtime_command,
                oci_manifest_digest: export.oci_manifest_digest,
                dependency_count: export.dependency_count,
                signature_key_id: export.signature_key_id,
                image: export.image,
            })
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

fn export_into_staging(
    plan: &BuildPlan,
    workspace: &Path,
    options: &ExportOptions,
    staging: &Path,
    final_output: &Path,
    remote_signing: Option<&RemoteSigningConfig>,
) -> Result<ExportResult> {
    let _ = final_output;
    let artifact_dir = staging.join("artifact");
    let metadata_dir = staging.join("metadata");
    ensure_safe_dir(staging, "artifact")?;
    ensure_safe_dir(staging, "metadata")?;
    let sources = collect_artifact_sources(workspace, plan, options.source_manifest.as_ref())?;
    copy_sources_to_artifact(&sources, &artifact_dir, options.allow_clone)?;
    scan_artifact_for_secrets(&artifact_dir, &options.secret_redactor)?;
    let artifact_tree = scan_source_tree(&artifact_dir, &SourceSnapshotOptions::default())?;
    if artifact_tree.file_count == 0 {
        return Err(artifact_error("artifact payload contains no files"));
    }
    let artifact_digest = artifact_tree.tree_digest;
    let primary = select_primary_artifact(&artifact_dir, &plan.runtime)?;
    let resolved_runtime_command = resolve_command(
        &plan.runtime.command,
        primary
            .as_ref()
            .map(|p| p.working_directory_relative.as_str()),
    );
    let plan_digest = plan.plan_digest()?;
    let (spdx, cdx, dependency_count) = sbom::build_sboms(
        workspace,
        &plan.application.name,
        plan.application.version.as_deref(),
        &options.finished_at,
        &options.build_id,
    )?;
    let advisory_report = run_dependency_advisories(workspace, &options.advisory_policy)?;
    let toolchain_fingerprint = sha256_bytes(&serde_json::to_vec(&options.toolchains)?);

    let (public_key_hex, key_id, signer) = if let Some(remote) = remote_signing {
        let client = remote.client()?;
        let active_key = client
            .active_key(remote.tenant.as_deref())
            .map_err(|error| {
                artifact_error(format!(
                    "cannot obtain the active signing key from the signing service: {error}"
                ))
            })?;
        (
            active_key.public_key.clone(),
            active_key.key_id.clone(),
            ExportSigner::Remote { client, active_key },
        )
    } else {
        let key_path = options
            .signing_key_path
            .clone()
            .unwrap_or_else(default_signing_key_path);
        let signing_key = load_or_create_signing_key(&key_path)?;
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let key_id = Digest::sha256(hex::decode(&public_key_hex).unwrap_or_default()).short();
        (public_key_hex, key_id, ExportSigner::Local(signing_key))
    };

    let contract = json!({
        "schema_version": ARTIFACT_METADATA_VERSION,
        "application": {"name": plan.application.name, "version": plan.application.version, "kind": plan.runtime.kind, "framework": plan.application.framework},
        "artifact": {
            "identity": format!("{}@{}", plan.application.name, plan.application.version.as_deref().unwrap_or("latest")),
            "digest": artifact_digest, "format": "directory",
            "formats": plan.artifact.formats,
            "primary": primary,
            "file_count": artifact_tree.file_count, "total_bytes": artifact_tree.total_bytes,
        },
        "runtime": runtime_contract(&plan.runtime, primary.as_ref()),
        "security": {
            "profile": plan.security.profile, "network_policy": plan.security.network,
            "cache_isolation": plan.cache.isolation, "cache_trust_domain": plan.cache.trust_domain,
            "policy_version": plan.security.policy_version,
            "non_root_required": plan.security.non_root_required, "no_new_privileges": plan.security.no_new_privileges,
            "artifact_verification_required": plan.security.artifact_verification_required,
        },
        "provenance": {"builder": "lingopack", "builder_version": VERSION, "build_id": options.build_id, "plan_digest": plan_digest, "source_digest": plan.source.tree_digest, "source_revision": plan.source.revision, "toolchain_fingerprint": toolchain_fingerprint},
    });

    let build_json = json!({
        "schema_version": ARTIFACT_METADATA_VERSION,
        "build_id": options.build_id,
        "status": "succeeded",
        "generator": {"name": "lingopack", "version": VERSION},
        "started_at": options.started_at, "finished_at": options.finished_at, "duration_ms": options.duration_ms,
        "application": {"name": plan.application.name, "version": plan.application.version, "kind": plan.application.kind, "framework": plan.application.framework, "package_manager": plan.application.package_manager, "build_system": plan.application.build_system, "root": plan.application.root},
        "target": plan.target,
        "artifact": {"digest": artifact_digest, "file_count": artifact_tree.file_count, "total_bytes": artifact_tree.total_bytes, "formats": plan.artifact.formats, "primary": primary},
        "source": {"tree_digest": plan.source.tree_digest, "revision": plan.source.revision, "file_count": plan.source.file_count, "total_bytes": plan.source.total_bytes},
        "source_integrity": {"modified_inputs": options.source_modified, "clean": options.source_modified.is_empty()},
        "plan_digest": plan_digest,
        "execution": {"backend": options.backend, "profile": plan.security.profile, "network": plan.security.network, "policy_version": plan.security.policy_version, "stages": options.stages},
        "cache": {"enabled": plan.cache.enabled, "isolation": plan.cache.isolation, "strategy": plan.cache.strategy, "trust_domain": plan.cache.trust_domain, "reuse_allowed": plan.cache.reuse_allowed, "summary": options.cache},
        "dependency_count": dependency_count,
        "toolchain_fingerprint": toolchain_fingerprint,
        "toolchains": options.toolchains,
        "providers": plan.providers,
    });

    let security_report = json!({
        "schema_version": 1,
        "build_id": options.build_id,
        "policy_version": plan.security.policy_version,
        "configured": {
            "profile": plan.security.profile, "requested_backend": plan.security.backend, "execution_backend": options.backend,
            "network_policy": plan.security.network, "filesystem_restrictions": plan.security.filesystem_restrictions,
            "resources": plan.security.resources, "no_new_privileges": plan.security.no_new_privileges, "non_root_required": plan.security.non_root_required,
            "cache_isolation": {"enforced": plan.security.cache_isolation_enforced, "isolation": plan.cache.isolation, "strategy": plan.cache.strategy, "secret_exclusion": plan.security.secrets.cache_forbidden},
            "secrets": plan.security.secrets,
            "artifact_verification": {"required": plan.security.artifact_verification_required, "algorithm": "ed25519", "checksums": "sha256"},
        },
        "host_enforcement": {
            "status": "reported-by-executor-not-independently-audited",
            "note": "Isolation is enforced by the selected host backend (see lingopack doctor --security). This build-time report records configuration and does not constitute an independent security audit."
        },
        "independently_verified": {
            "status": "not-run-during-build",
            "command": format!("lingopack verify {}", final_output.display()),
            "note": "Run lingopack verify to check checksums, signatures, provenance, and artifact digest independently; adversarial backend tests live in the repository test suite."
        },
        "artifact_integrity": {"digest": artifact_digest, "checksums_file": "metadata/checksums.txt", "signature_file": "metadata/signature.bundle", "signing_key_id": key_id, "signature_algorithm": "ed25519"},
        "source_integrity": {"modified_inputs": options.source_modified, "clean": options.source_modified.is_empty()},
    });

    let spdx_bytes = serde_json::to_vec_pretty(&spdx)?;
    let cdx_bytes = serde_json::to_vec_pretty(&cdx)?;
    let sbom_spdx_digest = sha256_bytes(&spdx_bytes);
    let sbom_cdx_digest = sha256_bytes(&cdx_bytes);
    let _resolved_contract_runtime = contract["runtime"].clone();
    let provenance = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": format!("{}-artifact", plan.application.name), "digest": {"sha256": artifact_digest.to_hex()}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/LingoQL/lingopack/build/v1",
                "externalParameters": {"source": {"tree_digest": plan.source.tree_digest, "revision": plan.source.revision}, "plan_digest": plan_digest, "target": plan.target, "artifact_formats": plan.artifact.formats, "toolchain_fingerprint": toolchain_fingerprint},
                "internalParameters": {"profile": plan.security.profile, "network": plan.security.network, "backend": options.backend, "policy_version": plan.security.policy_version, "cache_isolation": plan.cache.isolation},
                "resolvedDependencies": [
                    {"uri": format!("git+{}", plan.source.revision.as_deref().unwrap_or("directory")), "digest": {"sha256": plan.source.tree_digest.to_hex()}},
                ],
            },
            "runDetails": {
                "builder": {"id": format!("https://github.com/LingoQL/lingopack/releases/tag/v{VERSION}"), "version": {"lingopack": VERSION}},
                "metadata": {"invocationId": options.build_id, "startedOn": options.started_at, "finishedOn": options.finished_at},
                "byproducts": [
                    {"uri": "sbom.spdx.json", "digest": {"sha256": sbom_spdx_digest.to_hex()}},
                    {"uri": "sbom.cyclonedx.json", "digest": {"sha256": sbom_cdx_digest.to_hex()}},
                    {"uri": "deployment-contract.json", "digest": {"sha256": sha256_bytes(&serde_json::to_vec_pretty(&contract)?).to_hex()}},
                ],
            },
        }
    });

    fs::write(
        metadata_dir.join("build.json"),
        serde_json::to_vec_pretty(&build_json)?,
    )?;
    fs::write(
        metadata_dir.join("build-plan.json"),
        plan.canonical_json_pretty()?,
    )?;
    fs::write(
        metadata_dir.join("deployment-contract.json"),
        serde_json::to_vec_pretty(&contract)?,
    )?;
    fs::write(metadata_dir.join("sbom.spdx.json"), &spdx_bytes)?;
    fs::write(metadata_dir.join("sbom.cyclonedx.json"), &cdx_bytes)?;
    fs::write(
        metadata_dir.join("advisory-report.json"),
        serde_json::to_vec_pretty(&advisory_report)?,
    )?;
    fs::write(
        metadata_dir.join("security-report.json"),
        serde_json::to_vec_pretty(&security_report)?,
    )?;
    fs::write(
        metadata_dir.join("provenance.json"),
        serde_json::to_vec_pretty(&provenance)?,
    )?;
    fs::write(
        metadata_dir.join("public-key.hex"),
        format!("{public_key_hex}\n"),
    )?;

    // Additional artifact formats.
    let mut oci_manifest_digest = None;
    for format in &plan.artifact.formats {
        match format.as_str() {
            "directory" | "static-directory" | "executable" => {}
            "bundle" => {
                write_tar_gz_from_dir(&artifact_dir, &staging.join("bundle.tar.gz"), "")?;
            }
            "docker" | "docker-daemon" => {
                let save_archive = format == "docker";
                let resolved = runtime_contract(&plan.runtime, primary.as_ref());
                let base = container_base_image(plan, options);
                let env_tag = std::env::var("LINGOPACK_DOCKER_TAG").ok();
                let tag_override = options
                    .docker_tag
                    .as_deref()
                    .or(env_tag.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if plan.runtime.kind != RuntimeKind::StaticSite {
                    prepare_container_runtime_home(workspace, staging)?;
                }
                let (archive_digest, image_ref, base_id) = oci::export_docker_image(
                    &artifact_dir,
                    staging,
                    plan,
                    &resolved,
                    &base,
                    tag_override,
                    save_archive,
                    options.optimized,
                    Some(&artifact_digest),
                    &options.finished_at,
                    &options.build_id,
                )?;
                // The runtime HOME is Docker build-context staging only; it must
                // not remain in the user-visible output tree (which also keeps
                // verify from rejecting provisioned-manager symlinks outside
                // the artifact payload).
                let _ = fs::remove_dir_all(staging.join(".lingopack-runtime"));
                let image_size_bytes: Option<u64> = std::process::Command::new("docker")
                    .args(["image", "inspect", &image_ref, "--format", "{{.Size}}"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .trim()
                            .parse::<u64>()
                            .ok()
                    });
                let mut docker_meta = json!({
                    "schema_version": 1,
                    "format": if save_archive { "docker-archive" } else { "docker-daemon" },
                    "image_ref": image_ref,
                    "base_image": base,
                    "base_image_id": base_id,
                    "image_size_bytes": image_size_bytes,
                    "optimized": options.optimized,
                    "run_command": format!("docker run --rm {image_ref}"),
                });
                if save_archive {
                    docker_meta["archive"] = json!("image.tar");
                    docker_meta["archive_sha256"] = json!(archive_digest);
                    docker_meta["load_command"] = json!(format!(
                        "docker load -i image.tar  # then: docker run --rm {image_ref}"
                    ));
                }
                fs::write(
                    metadata_dir.join("docker-image.json"),
                    serde_json::to_vec_pretty(&docker_meta)?,
                )?;
            }
            "oci" => {
                let resolved = runtime_contract(&plan.runtime, primary.as_ref());
                let (manifest_digest, index_digest, image_ref) = oci::export_oci_layout(
                    &artifact_dir,
                    staging,
                    plan,
                    &resolved,
                    &options.finished_at,
                    &options.build_id,
                )?;
                oci_manifest_digest = Some(manifest_digest);
                let oci_meta = json!({"schema_version": 1, "layout": "oci", "image_ref": image_ref, "manifest_digest": manifest_digest, "index_digest": index_digest, "media_type": "application/vnd.oci.image.index.v1+json"});
                fs::write(
                    metadata_dir.join("oci-image.json"),
                    serde_json::to_vec_pretty(&oci_meta)?,
                )?;
            }
            other => {
                return Err(artifact_error(format!(
                    "unsupported artifact format '{other}'"
                )))
            }
        }
    }

    // Checksums cover every regular file except the checksum/signature/marker control files.
    let mut checksummed: Vec<(String, Digest)> = Vec::new();
    // Artifact file digests were already computed by the snapshot pass above;
    // reuse them instead of re-reading potentially gigabytes of node_modules.
    for entry in &artifact_tree.entries {
        if let Some(digest) = entry.digest {
            checksummed.push((format!("artifact/{}", entry.path), digest));
        }
    }
    for rel in walk_output_files(staging)?.into_iter().filter(|rel| {
        rel != "metadata/checksums.txt"
            && rel != "metadata/signature.bundle"
            && rel != ATTESTATION_FILE
            && rel != OUTPUT_MARKER
    }) {
        let digest = sha256_file(&staging.join(&rel))?;
        checksummed.push((rel, digest));
    }
    checksummed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut checksums = String::new();
    for (rel, digest) in &checksummed {
        checksums.push_str(&format!("{}  {}\n", digest.to_hex(), rel));
    }
    fs::write(metadata_dir.join("checksums.txt"), &checksums)?;
    let checksums_bytes = checksums.as_bytes();
    let provenance_bytes = fs::read(metadata_dir.join("provenance.json"))?;
    let (bundle, attestation) = match &signer {
        ExportSigner::Local(signing_key) => {
            let sig_checksums = sign_bytes(signing_key, checksums_bytes);
            let sig_provenance = sign_bytes(signing_key, &provenance_bytes);
            let bundle = SignatureBundle {
                media_type: SIGNATURE_MEDIA_TYPE.into(),
                signer: LOCAL_SIGNER_ID.into(),
                key_id: key_id.clone(),
                public_key: public_key_hex.clone(),
                signatures: vec![
                    FileSignature {
                        name: "metadata/checksums.txt".into(),
                        sha256: sha256_bytes(checksums_bytes),
                        signature: sig_checksums,
                    },
                    FileSignature {
                        name: "metadata/provenance.json".into(),
                        sha256: sha256_bytes(&provenance_bytes),
                        signature: sig_provenance,
                    },
                ],
            };
            (bundle, None)
        }
        ExportSigner::Remote { client, active_key } => {
            let claims = ArtifactClaims {
                build_id: options.build_id.clone(),
                source_revision: plan.source.revision.clone(),
                source_digest: plan.source.tree_digest.to_hex(),
                plan_digest: plan_digest.to_hex(),
                toolchain_fingerprint: toolchain_fingerprint.to_hex(),
                policy_version: plan.security.policy_version.to_hex(),
                artifact_digest: artifact_digest.to_hex(),
                sbom_digest: sbom_bundle_digest(
                    &sbom_spdx_digest.to_hex(),
                    &sbom_cdx_digest.to_hex(),
                )?,
                sbom_spdx_digest: sbom_spdx_digest.to_hex(),
                sbom_cyclonedx_digest: sbom_cdx_digest.to_hex(),
                checksums_sha256: sha256_bytes(checksums_bytes).to_hex(),
                provenance_sha256: sha256_bytes(&provenance_bytes).to_hex(),
            };
            let request = build_sign_request(
                remote_signing.and_then(|config| config.tenant.clone()),
                claims,
                checksums_bytes,
                &provenance_bytes,
            )?;
            let response = client.sign_artifact(&request).map_err(|error| {
                artifact_error(format!("remote signing request failed: {error}"))
            })?;
            if response.key_id != active_key.key_id || response.public_key != active_key.public_key
            {
                return Err(artifact_error(
                    "the signing service active key changed during export; re-run the build to sign with the new key",
                ));
            }
            let mut signatures = Vec::with_capacity(response.file_signatures.len());
            for signature in &response.file_signatures {
                let sha256 = Digest::from_hex(&signature.sha256).map_err(|_| {
                    artifact_error("signing service returned an invalid file digest")
                })?;
                signatures.push(FileSignature {
                    name: signature.name.clone(),
                    sha256,
                    signature: signature.signature.clone(),
                });
            }
            let bundle = SignatureBundle {
                media_type: SIGNATURE_MEDIA_TYPE.into(),
                signer: REMOTE_SIGNER_ID.into(),
                key_id: response.key_id.clone(),
                public_key: response.public_key.clone(),
                signatures,
            };
            (bundle, Some(response.attestation))
        }
    };
    fs::write(
        metadata_dir.join("signature.bundle"),
        serde_json::to_vec_pretty(&bundle)?,
    )?;
    if let Some(attestation) = &attestation {
        fs::write(
            metadata_dir.join("attestation.json"),
            serde_json::to_vec_pretty(attestation)?,
        )?;
    }
    let marker = json!({"schema_version": 1, "format": "lingopack-output", "build_id": options.build_id, "artifact_digest": artifact_digest});
    fs::write(
        staging.join(OUTPUT_MARKER),
        serde_json::to_vec_pretty(&marker)?,
    )?;
    Ok(ExportResult {
        output_dir: Some(final_output.to_path_buf()),
        artifact_dir: Some(artifact_dir),
        metadata_dir: Some(metadata_dir),
        artifact_digest: Some(artifact_digest),
        primary_artifact: primary,
        resolved_runtime_command,
        oci_manifest_digest,
        dependency_count,
        signature_key_id: key_id,
        image: None,
    })
}

fn scan_artifact_for_secrets(artifact_dir: &Path, redactor: &SecretRedactor) -> Result<()> {
    if redactor.is_empty() {
        return Ok(());
    }
    let overlap = redactor.max_secret_len().max(8192);
    for (rel, path, _) in list_artifact_files(artifact_dir)? {
        let mut file = File::open(&path)?;
        let mut carry: Vec<u8> = Vec::new();
        let mut buffer = vec![0u8; 65536];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            let mut window = Vec::with_capacity(carry.len() + read);
            window.extend_from_slice(&carry);
            window.extend_from_slice(&buffer[..read]);
            if redactor.contains_secret(&window) {
                return Err(LingoPackError::Security(format!(
                    "artifact file '{rel}' contains registered secret material; export refused"
                )));
            }
            let keep = window.len().min(overlap);
            carry = window[window.len() - keep..].to_vec();
        }
    }
    Ok(())
}

pub fn artifact_tree_digest(artifact_dir: &Path) -> Result<Digest> {
    Ok(scan_source_tree(artifact_dir, &SourceSnapshotOptions::default())?.tree_digest)
}

/// Independent verification of an exported directory. Does not trust build.json:
/// it verifies signatures, checksums, provenance, and the artifact tree.
pub fn verify_artifacts(
    output_dir: &Path,
    trusted_public_key_hex: Option<&str>,
) -> Result<VerificationReport> {
    let output = canonical_root(output_dir)?;
    let metadata = output.join("metadata");
    let bundle_bytes = fs::read(metadata.join("signature.bundle"))
        .map_err(|e| artifact_error(format!("cannot read signature bundle: {e}")))?;
    let bundle: SignatureBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| artifact_error(format!("invalid signature bundle: {e}")))?;
    if bundle.media_type != SIGNATURE_MEDIA_TYPE
        || (bundle.signer != LOCAL_SIGNER_ID && bundle.signer != REMOTE_SIGNER_ID)
    {
        return Err(artifact_error("unsupported signature bundle type"));
    }
    let public_bytes = hex::decode(bundle.public_key.trim())
        .map_err(|_| artifact_error("signature bundle public key is invalid hex"))?;
    if public_bytes.len() != 32 {
        return Err(artifact_error(
            "signature bundle public key has invalid length",
        ));
    }
    let mut key_array = [0u8; 32];
    key_array.copy_from_slice(&public_bytes);
    let verifying = VerifyingKey::from_bytes(&key_array)
        .map_err(|_| artifact_error("signature bundle public key is invalid"))?;
    let recomputed_key_id = Digest::sha256(&public_bytes).short();
    if recomputed_key_id != bundle.key_id {
        return Err(artifact_error(
            "signature bundle key id does not match public key",
        ));
    }
    let metadata_key = fs::read_to_string(metadata.join("public-key.hex"))
        .map_err(|e| artifact_error(format!("missing public key metadata: {e}")))?;
    if metadata_key.trim() != bundle.public_key.trim() {
        return Err(artifact_error(
            "metadata public key does not match signature bundle",
        ));
    }
    if let Some(trusted) = trusted_public_key_hex {
        let trusted = trusted
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(trusted.trim());
        if !trusted.eq_ignore_ascii_case(bundle.public_key.trim()) {
            return Err(LingoPackError::Verification(
                "signing public key does not match the trusted key".into(),
            ));
        }
    }
    let attestation_path = metadata.join("attestation.json");
    let attestation: Option<SignedAttestation> = if attestation_path.exists() {
        let bytes = fs::read(&attestation_path)
            .map_err(|e| artifact_error(format!("cannot read attestation: {e}")))?;
        Some(
            serde_json::from_slice(&bytes)
                .map_err(|e| artifact_error(format!("invalid attestation envelope: {e}")))?,
        )
    } else {
        None
    };
    if bundle.signer == REMOTE_SIGNER_ID && attestation.is_none() {
        return Err(LingoPackError::Verification(
            "remote-signed artifact is missing metadata/attestation.json".into(),
        ));
    }
    if let Some(attestation) = &attestation {
        attestation.verify_signature()?;
        if attestation.key_id != bundle.key_id
            || !attestation
                .public_key
                .eq_ignore_ascii_case(bundle.public_key.trim())
        {
            return Err(LingoPackError::Verification(
                "attestation signing key does not match the signature bundle".into(),
            ));
        }
    }
    for sig in &bundle.signatures {
        validate_relative_path(&sig.name, false)?;
        let file_path = safe_join_existing(&output, &sig.name)?;
        let bytes = fs::read(&file_path)?;
        if sha256_bytes(&bytes) != sig.sha256 {
            return Err(LingoPackError::Verification(format!(
                "signed file '{}' digest mismatch",
                sig.name
            )));
        }
        let sig_bytes =
            hex::decode(&sig.signature).map_err(|_| artifact_error("signature is not hex"))?;
        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|_| artifact_error("signature has invalid length"))?;
        verifying.verify(&bytes, &signature).map_err(|_| {
            LingoPackError::Verification(format!("invalid signature for '{}'", sig.name))
        })?;
    }
    let has_checksums = bundle
        .signatures
        .iter()
        .any(|s| s.name == "metadata/checksums.txt");
    let has_provenance = bundle
        .signatures
        .iter()
        .any(|s| s.name == "metadata/provenance.json");
    if !has_checksums || !has_provenance {
        return Err(LingoPackError::Verification(
            "signature bundle must cover checksums.txt and provenance.json".into(),
        ));
    }
    let checksums_bytes = fs::read(metadata.join("checksums.txt"))?;
    let checksums = String::from_utf8(checksums_bytes.clone())
        .map_err(|_| artifact_error("metadata/checksums.txt is not valid UTF-8"))?;
    let mut listed = BTreeSet::new();
    let mut files_checked = 0usize;
    for line in checksums.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.len() < 67 {
            return Err(LingoPackError::Verification(
                "malformed checksum line".into(),
            ));
        }
        let (digest_hex, rest) = line.split_at(64);
        if !rest.starts_with("  ") {
            return Err(LingoPackError::Verification(
                "malformed checksum separator".into(),
            ));
        }
        let rel = &rest[2..];
        validate_relative_path(rel, false)?;
        if !listed.insert(rel.to_string()) {
            return Err(LingoPackError::Verification(format!(
                "duplicate checksum entry '{rel}'"
            )));
        }
        let expected = Digest::from_hex(digest_hex)?;
        let path = safe_join_existing(&output, rel)?;
        let actual = sha256_file(&path)?;
        if actual != expected {
            return Err(LingoPackError::Verification(format!(
                "checksum mismatch for '{rel}'"
            )));
        }
        files_checked += 1;
    }
    // Every regular file except control files must be listed; unlisted symlinks outside artifact are rejected.
    for entry in WalkDir::new(&output).follow_links(false) {
        let entry =
            entry.map_err(|e| artifact_error(format!("verification output walk failed: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(&output)
            .map_err(|_| artifact_error("output path escaped root"))?
            .to_str()
            .ok_or_else(|| artifact_error("output path is not UTF-8"))?
            .replace('\\', "/");
        if entry.file_type().is_file() {
            if rel == "metadata/checksums.txt"
                || rel == "metadata/signature.bundle"
                || rel == ATTESTATION_FILE
                || rel == "metadata/cosign.bundle"
                || rel == "metadata/cosign.json"
                || rel == OUTPUT_MARKER
            {
                continue;
            }
            if !listed.contains(&rel) {
                return Err(LingoPackError::Verification(format!(
                    "file '{rel}' is not covered by checksums.txt"
                )));
            }
        } else if entry.file_type().is_symlink() && !rel.starts_with("artifact/") {
            return Err(LingoPackError::Verification(format!(
                "unexpected symlink '{rel}' outside artifact"
            )));
        }
    }
    let build: Value = serde_json::from_slice(&fs::read(metadata.join("build.json"))?)?;
    let provenance_bytes = fs::read(metadata.join("provenance.json"))?;
    let provenance: Value = serde_json::from_slice(&provenance_bytes)?;
    let build_artifact_digest = build["artifact"]["digest"]
        .as_str()
        .ok_or_else(|| artifact_error("build.json is missing artifact.digest"))
        .and_then(|s| {
            Digest::from_hex(s).map_err(|_| artifact_error("invalid artifact digest in build.json"))
        })?;
    verify_artifact_symlinks(&output.join("artifact"))?;
    let actual_artifact_digest = artifact_tree_digest(&output.join("artifact"))?;
    if build_artifact_digest != actual_artifact_digest {
        return Err(LingoPackError::Verification(
            "artifact tree digest does not match build.json".into(),
        ));
    }
    let subject_digest = provenance["subject"][0]["digest"]["sha256"]
        .as_str()
        .ok_or_else(|| artifact_error("provenance subject digest missing"))?;
    if subject_digest != actual_artifact_digest.to_hex() {
        return Err(LingoPackError::Verification(
            "artifact digest does not match provenance subject".into(),
        ));
    }
    let build_id = build["build_id"].as_str().unwrap_or("").to_string();
    if build_id.is_empty()
        || provenance["predicate"]["runDetails"]["metadata"]["invocationId"].as_str()
            != Some(build_id.as_str())
    {
        return Err(LingoPackError::Verification(
            "provenance invocation id does not match build id".into(),
        ));
    }
    let plan_digest = build["plan_digest"]
        .as_str()
        .ok_or_else(|| artifact_error("build.json plan_digest missing"))?;
    if provenance["predicate"]["buildDefinition"]["externalParameters"]["plan_digest"].as_str()
        != Some(plan_digest)
    {
        return Err(LingoPackError::Verification(
            "provenance plan digest does not match build.json".into(),
        ));
    }
    // SBOM integrity: the provenance byproducts commit to the exact SBOM bytes.
    let mut sbom_bytes: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for name in ["sbom.spdx.json", "sbom.cyclonedx.json"] {
        let path = metadata.join(name);
        let bytes = fs::read(&path)?;
        let actual = sha256_bytes(&bytes);
        let expected = provenance["predicate"]["runDetails"]["byproducts"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["uri"].as_str() == Some(name)))
            .and_then(|item| item["digest"]["sha256"].as_str())
            .ok_or_else(|| {
                LingoPackError::Verification(format!(
                    "provenance is missing the {name} byproduct digest"
                ))
            })?;
        if expected != actual.to_hex() {
            return Err(LingoPackError::Verification(format!(
                "SBOM digest does not match provenance byproduct for {name}"
            )));
        }
        sbom_bytes.insert(name, bytes);
    }
    if let Some(attestation) = &attestation {
        let actual_hex = actual_artifact_digest.to_hex();
        let input = ArtifactMetadataInput {
            artifact_digest: &actual_hex,
            build_json: &build,
            provenance_json: &provenance,
            checksums: &checksums_bytes,
            provenance_bytes: &provenance_bytes,
            sbom_spdx: sbom_bytes
                .get("sbom.spdx.json")
                .map(Vec::as_slice)
                .unwrap_or(&[]),
            sbom_cyclonedx: sbom_bytes
                .get("sbom.cyclonedx.json")
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        };
        validate_attestation_against_metadata(&attestation.statement, &input).map_err(|error| {
            match error {
                LingoPackError::Verification(message) => LingoPackError::Verification(format!(
                    "attestation does not match artifact metadata: {message}"
                )),
                other => other,
            }
        })?;
    }
    let marker: Value = serde_json::from_slice(&fs::read(output.join(OUTPUT_MARKER))?)?;
    let marker_digest = marker["artifact_digest"].as_str().unwrap_or("");
    if marker_digest != actual_artifact_digest.to_string() {
        return Err(LingoPackError::Verification(
            "output marker artifact digest mismatch".into(),
        ));
    }
    Ok(VerificationReport {
        build_id,
        artifact_digest: actual_artifact_digest,
        checksums_verified: true,
        signature_verified: true,
        provenance_verified: true,
        files_checked,
        key_id: bundle.key_id,
        attestation_verified: attestation.is_some(),
        warnings: Vec::new(),
    })
}

/// Verify an exported artifact directory and enforce a consumer trust policy
/// against its signed build attestation.
///
/// This runs the full artifact verification (checksums, signature bundle,
/// provenance, artifact digest, attestation binding) and then verifies the
/// attestation against `policy` (allowed builders/keys, required claims,
/// revocation, expiry, freshness, tenant/policy-version allowlists).
pub fn verify_artifacts_with_trust_policy(
    output_dir: &Path,
    policy: &TrustPolicy,
) -> Result<TrustVerificationReport> {
    let verification = verify_artifacts(output_dir, None)?;
    let output = canonical_root(output_dir)?;
    let attestation_path = output.join(ATTESTATION_FILE);
    let bytes = fs::read(&attestation_path).map_err(|error| {
        LingoPackError::Verification(format!(
            "trust policy verification requires a signed build attestation at {}: {error}",
            attestation_path.display()
        ))
    })?;
    let envelope: SignedAttestation = serde_json::from_slice(&bytes)
        .map_err(|error| artifact_error(format!("invalid attestation envelope: {error}")))?;
    let attestation =
        lingopack_signing::verify_attestation(&envelope, policy).map_err(|error| match error {
            LingoPackError::Verification(message) => LingoPackError::Verification(format!(
                "trust policy rejected artifact attestation: {message}"
            )),
            other => other,
        })?;
    Ok(TrustVerificationReport {
        verification,
        attestation,
    })
}

/// Compare artifact payloads from two independent builds. Metadata timestamps and
/// signatures are intentionally excluded; only artifact/ trees are compared.
pub fn verify_reproducibility(output_a: &Path, output_b: &Path) -> Result<ReproducibilityReport> {
    let a = canonical_root(&output_a.join("artifact"))?;
    let b = canonical_root(&output_b.join("artifact"))?;
    let ma = scan_source_tree(&a, &SourceSnapshotOptions::default())?;
    let mb = scan_source_tree(&b, &SourceSnapshotOptions::default())?;
    let map_a: BTreeMap<String, &lingopack_security::SnapshotEntry> =
        ma.entries.iter().map(|e| (e.path.clone(), e)).collect();
    let map_b: BTreeMap<String, &lingopack_security::SnapshotEntry> =
        mb.entries.iter().map(|e| (e.path.clone(), e)).collect();
    let mut differing = BTreeSet::new();
    for (path, ea) in &map_a {
        match map_b.get(path) {
            Some(eb) if ea == eb => {}
            _ => {
                differing.insert(path.clone());
            }
        }
    }
    for path in map_b.keys() {
        if !map_a.contains_key(path) {
            differing.insert(path.clone());
        }
    }
    let build_a: Value = serde_json::from_slice(&fs::read(output_a.join("metadata/build.json"))?)?;
    let build_b: Value = serde_json::from_slice(&fs::read(output_b.join("metadata/build.json"))?)?;
    let toolchain_fingerprint_a = build_a["toolchain_fingerprint"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let toolchain_fingerprint_b = build_b["toolchain_fingerprint"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let toolchains_match = build_a["toolchains"] == build_b["toolchains"]
        && toolchain_fingerprint_a == toolchain_fingerprint_b;
    let sbom_a = fs::read(output_a.join("metadata/sbom.spdx.json")).ok();
    let sbom_b = fs::read(output_b.join("metadata/sbom.spdx.json")).ok();
    let sbom_digest_a = sbom_a.as_ref().map(|bytes| sha256_bytes(bytes).to_hex());
    let sbom_digest_b = sbom_b.as_ref().map(|bytes| sha256_bytes(bytes).to_hex());
    // Raw SBOM bytes intentionally embed the build id/namespace and creation
    // timestamp. Reproducibility compares the semantic dependency inventory
    // with those volatile envelope fields normalized away, so two independent
    // builds of the same lockfiles match while a changed component does not.
    let normalized_sbom = |bytes: Option<&Vec<u8>>| -> Option<Value> {
        let mut value: Value = serde_json::from_slice(bytes?).ok()?;
        if let Some(object) = value.as_object_mut() {
            object.remove("documentNamespace");
            object.remove("serialNumber");
            if let Some(creation) = object
                .get_mut("creationInfo")
                .and_then(Value::as_object_mut)
            {
                creation.remove("created");
            }
            if let Some(metadata) = object.get_mut("metadata").and_then(Value::as_object_mut) {
                metadata.remove("timestamp");
            }
        }
        Some(value)
    };
    let sboms_match = match (
        normalized_sbom(sbom_a.as_ref()),
        normalized_sbom(sbom_b.as_ref()),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    Ok(ReproducibilityReport {
        identical: ma.tree_digest == mb.tree_digest,
        digest_a: ma.tree_digest,
        digest_b: mb.tree_digest,
        differing_files: differing.into_iter().collect(),
        toolchains_match,
        toolchain_fingerprint_a,
        toolchain_fingerprint_b,
        sboms_match,
        sbom_digest_a,
        sbom_digest_b,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::digest::Digest;
    use lingopack_core::model::{
        BackendKind, NetworkPolicy, ResourceLimits, SecurityProfile, StageKind, StageNetwork,
    };
    use lingopack_ir::{
        ApplicationSpec, ArtifactSpec, CacheSpec, CommandSpec, DetectionRecord, GeneratorInfo,
        ProvenanceSpec, ReproducibilitySpec, SecretsSpec, SecuritySpec, SourceSnapshot, Stage,
        StageCacheSpec, TargetSpec,
    };
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn default_excludes_cover_build_home_nested_vcs_and_staging() {
        let set = glob_set(&default_excludes()).unwrap();
        for path in [
            ".git/config",
            "node_modules/pkg/.git/HEAD",
            ".lingopack/home/.move/git/repo/.git/hooks/sample",
            ".lingopack/tmp/scratch",
            ".lingopack-output.lingopack-tmp-abc/artifact/out/app",
            ".lingopack-output.lingopack-backup-abc/out/app",
        ] {
            assert!(set.is_match(path), "expected exclusion for {path}");
        }
        assert!(!set.is_match(".lingopack/out/app"));
        assert!(!set.is_match("out/app"));
    }

    #[cfg(unix)]
    #[test]
    fn artifact_symlinks_cannot_point_at_host_paths_or_outside_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let mut map = BTreeMap::new();
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("absolute-link")).unwrap();
        assert!(add_symlink_source(dir.path(), "absolute-link", &mut map).is_err());
        std::os::unix::fs::symlink("../outside-secret", dir.path().join("relative-link")).unwrap();
        assert!(add_symlink_source(dir.path(), "relative-link", &mut map).is_err());
        fs::write(dir.path().join("real.txt"), b"payload").unwrap();
        std::os::unix::fs::symlink("real.txt", dir.path().join("internal-link")).unwrap();
        add_symlink_source(dir.path(), "internal-link", &mut map).unwrap();
        assert!(matches!(
            map.get("internal-link").map(|entry| &entry.kind),
            Some(ArtifactSourceKind::Symlink(target)) if target == "real.txt"
        ));
    }

    #[cfg(unix)]
    fn pnpm_store_symlink_fixture(ws: &Path, node_payload: &[u8]) -> PathBuf {
        let node_dir = ws.join(
            ".lingopack/home/.cache/pnpm/store/v11/links/@/node/24.24.0/\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/node_modules/node",
        );
        fs::create_dir_all(node_dir.join("bin")).unwrap();
        fs::write(node_dir.join("bin/node"), node_payload).unwrap();
        fs::set_permissions(node_dir.join("bin/node"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            node_dir.join("package.json"),
            b"{\"name\":\"node\",\"version\":\"24.24.0\"}",
        )
        .unwrap();
        // An unreferenced store payload must stay excluded from the artifact.
        let unrelated = ws.join(".lingopack/home/.cache/pnpm/store/v11/files/ab/unrelated");
        fs::create_dir_all(unrelated.parent().unwrap()).unwrap();
        fs::write(&unrelated, b"not referenced").unwrap();
        fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
        fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
        fs::write(
            ws.join("node_modules/pkg/index.js"),
            b"module.exports = 1;\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../.lingopack/home/.cache/pnpm/store/v11/links/@/node/24.24.0/\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/node_modules/node",
            ws.join("node_modules/node"),
        )
        .unwrap();
        std::os::unix::fs::symlink("../node/bin/node", ws.join("node_modules/.bin/node")).unwrap();
        node_dir
    }

    #[cfg(unix)]
    #[test]
    fn pnpm_store_symlinks_are_materialized_for_export_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("project");
        fs::create_dir_all(&ws).unwrap();
        let payload = b"#!/bin/sh\necho node 24.24.0\n";
        pnpm_store_symlink_fixture(&ws, payload);
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let p = plan(
            &["directory"],
            &["./node_modules/pkg/index.js"],
            &["node_modules"],
            false,
        );
        let sources = collect_artifact_sources(&ws, &p, None).unwrap();
        assert!(!sources.contains_key("node_modules/node"));
        assert!(matches!(
            sources
                .get("node_modules/node/bin/node")
                .map(|entry| &entry.kind),
            Some(ArtifactSourceKind::File)
        ));
        assert!(matches!(
            sources.get("node_modules/.bin/node").map(|entry| &entry.kind),
            Some(ArtifactSourceKind::Symlink(target)) if target == "../node/bin/node"
        ));
        let out = dir.path().join("output");
        let options = ExportOptions {
            build_id: "build-pnpm-1".into(),
            output_dir: out.clone(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            backend: BackendKind::SandboxExec,
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing.key")),
            ..ExportOptions::default()
        };
        let exported = export_artifacts(&p, &ws, &options).unwrap();
        let artifact = out.join("artifact");
        let node = artifact.join("node_modules/node/bin/node");
        assert!(node.is_file());
        assert!(!fs::symlink_metadata(&node)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&node).unwrap(), payload);
        assert!(metadata_is_executable(
            &fs::symlink_metadata(&node).unwrap()
        ));
        assert!(artifact.join("node_modules/node/package.json").is_file());
        let bin = artifact.join("node_modules/.bin/node");
        assert!(fs::symlink_metadata(&bin).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&bin).unwrap(), Path::new("../node/bin/node"));
        assert_eq!(
            fs::canonicalize(&bin).unwrap(),
            fs::canonicalize(&node).unwrap()
        );
        assert!(is_within(
            &canonical_root(&artifact).unwrap(),
            &fs::canonicalize(&bin).unwrap()
        ));
        assert!(!artifact.join(".lingopack").exists());
        assert!(!artifact.join("node_modules/node/unrelated").exists());
        // The exported tree stays functional after the builder drops staging.
        fs::remove_dir_all(ws.join(".lingopack")).unwrap();
        assert_eq!(fs::read(fs::canonicalize(&bin).unwrap()).unwrap(), payload);
        let key_hex = fs::read_to_string(out.join("metadata/public-key.hex")).unwrap();
        let verified = verify_artifacts(&out, Some(key_hex.trim())).unwrap();
        assert_eq!(verified.artifact_digest, exported.artifact_digest.unwrap());
        assert!(
            verified.checksums_verified
                && verified.signature_verified
                && verified.provenance_verified
        );
        // A dangling link introduced after export must fail artifact verify.
        fs::remove_file(&bin).unwrap();
        std::os::unix::fs::symlink("../node/bin/missing", &bin).unwrap();
        let error = verify_artifacts(&out, None).unwrap_err().to_string();
        assert!(
            error.contains("dangling") || error.contains("broken") || error.contains("symlink"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pnpm_store_symlinks_still_reject_workspace_escapes() {
        // A nested link inside the referenced store payload escaping the
        // workspace is rejected during materialization.
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("project");
        let outside = dir.path().join("outside-secret.txt");
        fs::write(&outside, b"secret").unwrap();
        let node_dir =
            ws.join(".lingopack/home/.cache/pnpm/store/v11/links/@/node/1/node_modules/node");
        fs::create_dir_all(node_dir.join("bin")).unwrap();
        std::os::unix::fs::symlink(&outside, node_dir.join("bin/node")).unwrap();
        fs::create_dir_all(ws.join("node_modules")).unwrap();
        std::os::unix::fs::symlink(
            "../.lingopack/home/.cache/pnpm/store/v11/links/@/node/1/node_modules/node",
            ws.join("node_modules/node"),
        )
        .unwrap();
        let p = plan(
            &["directory"],
            &["./node_modules/node"],
            &["node_modules"],
            false,
        );
        let error = collect_artifact_sources(&ws, &p, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("escapes the workspace"), "{error}");
        assert!(!error.contains("outside-secret"));

        // A store link whose target directory itself escapes the workspace is
        // rejected by the existing symlink-escape check as well.
        let dir2 = tempfile::tempdir().unwrap();
        let ws2 = dir2.path().join("project");
        let outside_dir = dir2.path().join("outside-store");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("bin"), b"secret").unwrap();
        let store_node =
            ws2.join(".lingopack/home/.cache/pnpm/store/v11/links/@/node/1/node_modules/node");
        fs::create_dir_all(store_node.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside_dir, &store_node).unwrap();
        fs::create_dir_all(ws2.join("node_modules")).unwrap();
        std::os::unix::fs::symlink(
            "../.lingopack/home/.cache/pnpm/store/v11/links/@/node/1/node_modules/node",
            ws2.join("node_modules/node"),
        )
        .unwrap();
        let p2 = plan(
            &["directory"],
            &["./node_modules/node"],
            &["node_modules"],
            false,
        );
        let error = collect_artifact_sources(&ws2, &p2, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("escapes the workspace"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn artifact_symlink_verification_rejects_dangling_and_escaping_links() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("artifact");
        fs::create_dir_all(&artifact).unwrap();
        fs::write(artifact.join("real.txt"), b"payload").unwrap();
        std::os::unix::fs::symlink("real.txt", artifact.join("link")).unwrap();
        verify_artifact_symlinks(&artifact).unwrap();

        std::os::unix::fs::symlink("missing.txt", artifact.join("dangling")).unwrap();
        let error = verify_artifact_symlinks(&artifact).unwrap_err().to_string();
        assert!(error.contains("dangling"), "{error}");
        fs::remove_file(artifact.join("dangling")).unwrap();

        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink("../outside.txt", artifact.join("escape")).unwrap();
        let error = verify_artifact_symlinks(&artifact).unwrap_err().to_string();
        assert!(error.contains("escapes the artifact"), "{error}");
        fs::remove_file(artifact.join("escape")).unwrap();

        std::os::unix::fs::symlink(&outside, artifact.join("absolute")).unwrap();
        let error = verify_artifact_symlinks(&artifact).unwrap_err().to_string();
        assert!(error.contains("absolute target"), "{error}");
    }

    fn plan(
        formats: &[&str],
        command: &[&str],
        include: &[&str],
        auto_discover: bool,
    ) -> BuildPlan {
        let stage = Stage {
            id: "build".into(),
            description: String::new(),
            kind: StageKind::Build,
            depends_on: vec![],
            working_directory: ".".into(),
            commands: vec![CommandSpec {
                argv: vec!["true".into()],
                shell: None,
                env: Default::default(),
            }],
            environment: Default::default(),
            inputs: vec![".".into()],
            outputs: vec![],
            cache: StageCacheSpec {
                enabled: false,
                paths: vec![],
                incremental_paths: vec![],
                package_store: Default::default(),
            },
            network: StageNetwork::None,
            timeout_secs: 300,
        };
        BuildPlan {
            schema_version: BUILD_PLAN_VERSION,
            target: TargetSpec {
                platform: "macos".into(),
                architecture: "arm64".into(),
            },
            application: ApplicationSpec {
                name: "fixture".into(),
                version: Some("1.2.3".into()),
                kind: RuntimeKind::Cli,
                framework: None,
                package_manager: None,
                build_system: Some("test".into()),
                root: ".".into(),
            },
            source: SourceSnapshot {
                tree_digest: Digest::sha256(b"source"),
                revision: Some("0123456789abcdef0123456789abcdef01234567".into()),
                file_count: 1,
                total_bytes: 6,
                kind: "directory".into(),
            },
            detections: vec![DetectionRecord {
                provider_id: "test".into(),
                language: "Test".into(),
                ecosystem: "test".into(),
                framework: None,
                package_manager: None,
                build_system: None,
                confidence: 0.9,
                root: ".".into(),
                evidence: vec!["fixture".into()],
                toolchains: vec![],
            }],
            toolchains: vec![],
            providers: vec![],
            stages: vec![stage],
            artifact: ArtifactSpec {
                include: include.iter().map(|s| s.to_string()).collect(),
                exclude: vec![],
                auto_discover,
                formats: formats.iter().map(|s| s.to_string()).collect(),
            },
            runtime: RuntimeSpec {
                kind: RuntimeKind::Cli,
                command: command.iter().map(|s| s.to_string()).collect(),
                working_directory: ".".into(),
                port: None,
                required_env: vec![],
                healthcheck: None,
                architectures: vec!["arm64".into()],
                components: vec![],
                startup_timeout_secs: 60,
                shutdown_grace_secs: 10,
            },
            environment: Default::default(),
            resources: ResourceLimits::default(),
            cache: CacheSpec {
                enabled: true,
                isolation: "tenant".into(),
                strategy: "content-addressed".into(),
                reuse_allowed: true,
                max_size_mb: 128,
                scope: None,
                trust_domain: "test".into(),
            },
            security: SecuritySpec {
                profile: SecurityProfile::Hardened,
                backend: BackendKind::SandboxExec,
                network: NetworkPolicy::Deny,
                filesystem_restrictions: vec!["workspace-only".into()],
                resources: ResourceLimits::default(),
                secrets: SecretsSpec::default(),
                cache_isolation_enforced: true,
                artifact_verification_required: true,
                no_new_privileges: true,
                non_root_required: true,
                policy_version: Digest::sha256(b"policy"),
            },
            provenance: ProvenanceSpec {
                enabled: true,
                format: "in-toto-statement/v1".into(),
                sbom_formats: vec!["spdx-json".into(), "cyclonedx-json".into()],
                independent_verification: true,
                require_signature: true,
            },
            reproducibility: ReproducibilitySpec {
                enabled: false,
                normalized_timestamps: false,
                controlled_environment: false,
                locked_dependencies_required: false,
                limitations: vec![],
            },
            generator: GeneratorInfo::default(),
        }
    }
    use lingopack_core::BUILD_PLAN_VERSION;

    fn make_project() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("project");
        fs::create_dir_all(ws.join("dist")).unwrap();
        fs::write(ws.join("dist/index.html"), "<h1>hi</h1>").unwrap();
        fs::write(ws.join("dist/tool"), "#!/bin/sh\necho tool\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(ws.join("dist/tool"), fs::Permissions::from_mode(0o755)).unwrap();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("output");
        let _options = ExportOptions {
            output_dir: out.clone(),
            build_id: "test-build-1".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            backend: BackendKind::SandboxExec,
            signing_key_path: Some(dir.path().join("signing.key")),
            source_manifest: Some(manifest),
            ..ExportOptions::default()
        };
        (dir, ws)
    }

    #[test]
    fn exports_verifies_and_detects_tampering() {
        let (dir, ws) = make_project();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("output");
        let options = ExportOptions {
            build_id: "build-export-1".into(),
            output_dir: out.clone(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            backend: BackendKind::SandboxExec,
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing.key")),
            ..ExportOptions::default()
        };
        let exported = export_artifacts(
            &plan(&["directory"], &["./dist/tool"], &["dist"], false),
            &ws,
            &options,
        )
        .unwrap();
        let metadata_dir = exported.metadata_dir.as_ref().unwrap();
        assert!(metadata_dir.join("build.json").is_file());
        assert!(metadata_dir.join("sbom.spdx.json").is_file());
        assert!(metadata_dir.join("sbom.cyclonedx.json").is_file());
        assert!(metadata_dir.join("provenance.json").is_file());
        assert!(metadata_dir.join("signature.bundle").is_file());
        assert_eq!(
            exported.primary_artifact.as_ref().unwrap().path,
            "dist/tool"
        );
        let contract: Value = serde_json::from_slice(
            &fs::read(metadata_dir.join("deployment-contract.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(contract["runtime"]["command"][0], "./dist/tool");
        assert_eq!(contract["runtime"]["exposed_ports"], json!([]));
        let key_hex = fs::read_to_string(metadata_dir.join("public-key.hex")).unwrap();
        let verified = verify_artifacts(&out, Some(key_hex.trim())).unwrap();
        assert!(
            verified.signature_verified
                && verified.checksums_verified
                && verified.provenance_verified
        );
        assert_eq!(verified.artifact_digest, exported.artifact_digest.unwrap());
        // Tamper with an artifact file -> checksum/artifact verification fails.
        fs::write(out.join("artifact/dist/index.html"), "evil").unwrap();
        assert!(verify_artifacts(&out, None).is_err());
        fs::write(out.join("artifact/dist/index.html"), "<h1>hi</h1>").unwrap();
        assert!(verify_artifacts(&out, None).is_ok());
        // Wrong trusted key fails.
        assert!(verify_artifacts(&out, Some(&"00".repeat(32))).is_err());
        // Tamper with checksums -> signature fails.
        let checksums_path = metadata_dir.join("checksums.txt");
        let mut text = fs::read_to_string(&checksums_path).unwrap();
        text.push_str("# tamper\n");
        fs::write(&checksums_path, text).unwrap();
        assert!(verify_artifacts(&out, None).is_err());
    }

    #[test]
    fn exports_bundle_and_valid_oci_layout() {
        let (dir, ws) = make_project();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("output");
        let options = ExportOptions {
            build_id: "build-oci-1".into(),
            output_dir: out.clone(),
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing.key")),
            ..ExportOptions::default()
        };
        let exported = export_artifacts(
            &plan(
                &["directory", "bundle", "oci"],
                &["./dist/tool"],
                &["dist"],
                false,
            ),
            &ws,
            &options,
        )
        .unwrap();
        assert!(out.join("bundle.tar.gz").is_file());
        assert!(out.join("oci/oci-layout").is_file());
        assert!(exported.oci_manifest_digest.is_some());
        let index: Value =
            serde_json::from_slice(&fs::read(out.join("oci/index.json")).unwrap()).unwrap();
        let manifest_desc = &index["manifests"][0];
        let manifest_digest = Digest::from_hex(manifest_desc["digest"].as_str().unwrap()).unwrap();
        assert_eq!(manifest_desc["platform"]["architecture"], "arm64");
        let manifest_bytes =
            fs::read(out.join(format!("oci/blobs/sha256/{}", manifest_digest.to_hex()))).unwrap();
        assert_eq!(sha256_bytes(&manifest_bytes), manifest_digest);
        let oci_manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
        let config_digest =
            Digest::from_hex(oci_manifest["config"]["digest"].as_str().unwrap()).unwrap();
        let config_bytes =
            fs::read(out.join(format!("oci/blobs/sha256/{}", config_digest.to_hex()))).unwrap();
        assert_eq!(sha256_bytes(&config_bytes), config_digest);
        let config: Value = serde_json::from_slice(&config_bytes).unwrap();
        assert_eq!(config["config"]["Cmd"], json!(["./dist/tool"]));
        assert_eq!(config["config"]["User"], "65532:65532");
        let layer_digest =
            Digest::from_hex(oci_manifest["layers"][0]["digest"].as_str().unwrap()).unwrap();
        let layer_path = out.join(format!("oci/blobs/sha256/{}", layer_digest.to_hex()));
        assert_eq!(sha256_file(&layer_path).unwrap(), layer_digest);
        let extract_dir = tempfile::tempdir().unwrap();
        lingopack_security::extract_tar_gz(
            &layer_path,
            extract_dir.path(),
            &lingopack_security::ExtractionLimits::default(),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(extract_dir.path().join("app/dist/index.html")).unwrap(),
            "<h1>hi</h1>"
        );
        let diff_id = config["rootfs"]["diff_ids"][0].as_str().unwrap();
        // The uncompressed layer digest must equal the config diff_id.
        let mut decoder = flate2::read::GzDecoder::new(File::open(&layer_path).unwrap());
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = decoder.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        assert_eq!(
            format!("sha256:{}", hex::encode(hasher.finalize())),
            diff_id
        );
        let key_hex = fs::read_to_string(
            exported
                .metadata_dir
                .as_ref()
                .unwrap()
                .join("public-key.hex"),
        )
        .unwrap();
        assert!(verify_artifacts(&out, Some(key_hex.trim())).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn auto_discovery_only_collects_new_executables_and_resolves_artifact_template() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("project");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("old.sh"), "#!/bin/sh\necho old\n").unwrap();
        fs::set_permissions(ws.join("old.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        fs::write(ws.join("newtool"), "#!/bin/sh\necho new\n").unwrap();
        fs::set_permissions(ws.join("newtool"), fs::Permissions::from_mode(0o755)).unwrap();
        let out = dir.path().join("output");
        let options = ExportOptions {
            build_id: "build-auto-1".into(),
            output_dir: out.clone(),
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing.key")),
            ..ExportOptions::default()
        };
        let exported = export_artifacts(
            &plan(&["directory"], &["./${ARTIFACT}"], &[], true),
            &ws,
            &options,
        )
        .unwrap();
        assert!(out.join("artifact/newtool").is_file());
        assert!(!out.join("artifact/old.sh").exists());
        assert_eq!(exported.primary_artifact.as_ref().unwrap().path, "newtool");
        assert_eq!(
            exported.resolved_runtime_command,
            vec!["./newtool".to_string()]
        );
    }

    #[test]
    fn secret_material_in_artifact_blocks_export() {
        let (dir, ws) = make_project();
        fs::write(ws.join("dist/leak.txt"), "token=sk-super-secret-value-123").unwrap();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("output");
        let mut redactor = SecretRedactor::new();
        redactor.add_secret("sk-super-secret-value-123");
        let options = ExportOptions {
            build_id: "build-secret".into(),
            output_dir: out.clone(),
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing.key")),
            secret_redactor: redactor,
            ..ExportOptions::default()
        };
        let result = export_artifacts(
            &plan(&["directory"], &["./dist/tool"], &["dist"], false),
            &ws,
            &options,
        );
        assert!(matches!(result, Err(LingoPackError::Security(_))));
        assert!(!out.exists());
    }

    #[test]
    fn reproducibility_comparison_ignores_metadata_timestamps() {
        let (dir, ws) = make_project();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let p = plan(&["directory"], &["./dist/tool"], &["dist"], false);
        let out_a = dir.path().join("out-a");
        let out_b = dir.path().join("out-b");
        let opts_a = ExportOptions {
            build_id: "rep-a".into(),
            output_dir: out_a.clone(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            source_manifest: Some(manifest.clone()),
            signing_key_path: Some(dir.path().join("signing-a.key")),
            ..ExportOptions::default()
        };
        let opts_b = ExportOptions {
            build_id: "rep-b".into(),
            output_dir: out_b.clone(),
            started_at: "2026-02-02T00:00:00Z".into(),
            finished_at: "2026-02-02T00:00:05Z".into(),
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing-b.key")),
            ..ExportOptions::default()
        };
        export_artifacts(&p, &ws, &opts_a).unwrap();
        export_artifacts(&p, &ws, &opts_b).unwrap();
        let report = verify_reproducibility(&out_a, &out_b).unwrap();
        assert!(report.identical, "differing: {:?}", report.differing_files);
        assert!(report.toolchains_match);
        assert!(
            report.sboms_match,
            "volatile SBOM envelope fields should normalize"
        );
        // A semantic dependency change must still be detected even though the
        // volatile timestamp/build-id fields are ignored.
        let sbom_path = out_b.join("metadata/sbom.spdx.json");
        let original_sbom_bytes = fs::read(&sbom_path).unwrap();
        let mut sbom: Value = serde_json::from_slice(&original_sbom_bytes).unwrap();
        sbom["packages"][0]["versionInfo"] = serde_json::json!("9.9.9");
        fs::write(&sbom_path, serde_json::to_vec(&sbom).unwrap()).unwrap();
        let report = verify_reproducibility(&out_a, &out_b).unwrap();
        assert!(!report.sboms_match);
        // Restore the matching semantic SBOM before the artifact-tree check.
        fs::write(&sbom_path, &original_sbom_bytes).unwrap();
        fs::write(out_b.join("artifact/dist/index.html"), "changed").unwrap();
        let report = verify_reproducibility(&out_a, &out_b).unwrap();
        assert!(!report.identical);
        assert!(report
            .differing_files
            .contains(&"dist/index.html".to_string()));
    }

    fn start_remote_signer(dir: &Path) -> (lingopack_signing::RemoteSigningConfig, String, String) {
        use lingopack_signing::{
            issue_token, Action, FileKeyProvider, KeyProvider, RotateOptions, ServiceConfig,
            SigningService,
        };
        use std::sync::Arc;
        let keyring = dir.join("signing-keyring");
        let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
        let key = provider.rotate(&RotateOptions::new("acme")).unwrap();
        let secret = b"artifacts-remote-test-token-secret-0123456789abcdef-64-bytes".to_vec();
        let config = ServiceConfig {
            access_log: false,
            ..ServiceConfig::default()
        };
        let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _ = service.serve(listener);
        });
        let service_url = format!("http://{address}");
        let mut ready = false;
        for _ in 0..250 {
            if let Ok(response) = ureq::get(&format!("{service_url}/v1/health")).call() {
                if response.status().as_u16() == 200 {
                    ready = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready, "local signing service did not become ready");
        let (token, _) = issue_token(
            &secret,
            "worker:artifact-test",
            &["acme".to_string()],
            &[Action::Sign],
            600,
            lingopack_signing::token::unix_now(),
        )
        .unwrap();
        let remote = lingopack_signing::RemoteSigningConfig {
            service_url,
            token,
            tenant: Some("acme".into()),
            ca_cert: None,
            client_cert: None,
            client_key: None,
        };
        (remote, key.key_id, key.public_key)
    }

    struct ArtifactMtlsFiles {
        ca_cert: PathBuf,
        server_cert: PathBuf,
        server_key: PathBuf,
        client_cert: PathBuf,
        client_key: PathBuf,
    }

    fn write_artifact_mtls_files(dir: &Path) -> ArtifactMtlsFiles {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_cert = dir.join("artifact-mtls-ca.pem");
        fs::write(&ca_cert, ca.pem()).unwrap();

        let mut server_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        server_params.subject_alt_names = vec![rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))];
        server_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server_key_pair = rcgen::KeyPair::generate().unwrap();
        let server_certificate = server_params.signed_by(&server_key_pair, &*ca).unwrap();
        let server_cert = dir.join("artifact-mtls-server.pem");
        let server_key = dir.join("artifact-mtls-server.key");
        fs::write(&server_cert, server_certificate.pem()).unwrap();
        fs::write(&server_key, server_key_pair.serialize_pem()).unwrap();

        let mut client_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        client_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_key_pair = rcgen::KeyPair::generate().unwrap();
        let client_certificate = client_params.signed_by(&client_key_pair, &*ca).unwrap();
        let client_cert = dir.join("artifact-mtls-client.pem");
        let client_key = dir.join("artifact-mtls-client.key");
        fs::write(&client_cert, client_certificate.pem()).unwrap();
        fs::write(&client_key, client_key_pair.serialize_pem()).unwrap();

        ArtifactMtlsFiles {
            ca_cert,
            server_cert,
            server_key,
            client_cert,
            client_key,
        }
    }

    fn start_mtls_remote_signer(
        dir: &Path,
        files: &ArtifactMtlsFiles,
    ) -> (lingopack_signing::RemoteSigningConfig, String, String) {
        use lingopack_signing::{
            issue_token, Action, FileKeyProvider, KeyProvider, RotateOptions, ServiceConfig,
            SigningService,
        };
        use std::sync::Arc;
        let keyring = dir.join("mtls-signing-keyring");
        let provider: Arc<dyn KeyProvider> = Arc::new(FileKeyProvider::open(&keyring).unwrap());
        let key = provider.rotate(&RotateOptions::new("acme")).unwrap();
        let secret = b"artifacts-mtls-test-token-secret-0123456789abcdef-64-bytes".to_vec();
        let tls = lingopack_signing::tls::load_server_config_with_client_ca(
            &files.server_cert,
            &files.server_key,
            Some(&files.ca_cert),
        )
        .unwrap();
        let config = ServiceConfig {
            access_log: false,
            tls: Some(tls),
            ..ServiceConfig::default()
        };
        let service = Arc::new(SigningService::new(provider, &secret, config).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _ = service.serve(listener);
        });
        let service_url = format!("https://{address}");
        let (token, _) = issue_token(
            &secret,
            "worker:artifact-test",
            &["acme".to_string()],
            &[Action::Sign],
            600,
            lingopack_signing::token::unix_now(),
        )
        .unwrap();
        let remote = lingopack_signing::RemoteSigningConfig {
            service_url,
            token,
            tenant: Some("acme".into()),
            ca_cert: Some(files.ca_cert.clone()),
            client_cert: Some(files.client_cert.clone()),
            client_key: Some(files.client_key.clone()),
        };
        let mut ready = false;
        for _ in 0..250 {
            if let Ok(client) = remote.client() {
                if let Ok(health) = client.health() {
                    if health["status"] == "ok" {
                        ready = true;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready, "mTLS local signing service did not become ready");
        (remote, key.key_id, key.public_key)
    }

    fn remote_trust_policy(key_id: &str, public_key: &str) -> lingopack_signing::TrustPolicy {
        let mut trusted = lingopack_signing::TrustedKey::new(public_key.to_string());
        trusted.key_id = Some(key_id.to_string());
        lingopack_signing::TrustPolicy {
            allowed_builders: vec!["worker:artifact-test".into()],
            allowed_keys: vec![trusted],
            allowed_tenants: vec!["acme".into()],
            max_attestation_age_secs: Some(3600),
            ..lingopack_signing::TrustPolicy::default()
        }
    }

    #[test]
    fn remote_signing_service_signs_artifact_and_trust_policy_verifies_it() {
        let (dir, ws) = make_project();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("remote-output");
        let local_key_path = dir.path().join("unused-local-signing.key");
        let options = ExportOptions {
            build_id: "build-remote-1".into(),
            output_dir: out.clone(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            backend: BackendKind::SandboxExec,
            source_manifest: Some(manifest),
            signing_key_path: Some(local_key_path.clone()),
            ..ExportOptions::default()
        };
        let (remote, key_id, public_key) = start_remote_signer(dir.path());
        let exported = export_artifacts_with_remote_signing(
            &plan(&["directory"], &["./dist/tool"], &["dist"], false),
            &ws,
            &options,
            &remote,
        )
        .unwrap();

        // Remote signing must not touch the local long-lived key file.
        assert!(!local_key_path.exists());
        let metadata = exported.metadata_dir.clone().unwrap();
        assert!(metadata.join("attestation.json").is_file());
        let bundle: Value =
            serde_json::from_slice(&fs::read(metadata.join("signature.bundle")).unwrap()).unwrap();
        assert_eq!(bundle["signer"], "lingopack-signing-service");
        assert_eq!(bundle["key_id"], key_id.as_str());
        assert_eq!(exported.signature_key_id, key_id);
        let attestation: Value =
            serde_json::from_slice(&fs::read(metadata.join("attestation.json")).unwrap()).unwrap();
        assert_eq!(
            attestation["statement"]["builder_identity"],
            "worker:artifact-test"
        );
        assert_eq!(attestation["statement"]["tenant"], "acme");
        assert_eq!(
            attestation["statement"]["artifact_digest"]
                .as_str()
                .unwrap(),
            exported.artifact_digest.unwrap().to_hex()
        );
        assert_eq!(attestation["statement"]["build_id"], "build-remote-1");

        // The existing verifier accepts the service-signed bundle and the
        // attestation binding, and still supports key pinning.
        let verified = verify_artifacts(&out, Some(&public_key)).unwrap();
        assert!(verified.signature_verified);
        assert!(verified.checksums_verified);
        assert!(verified.provenance_verified);
        assert!(verified.attestation_verified);
        assert_eq!(verified.key_id, key_id);
        assert!(verify_artifacts(&out, None).is_ok());
        assert!(verify_artifacts(&out, Some(&"00".repeat(32))).is_err());

        // Consumer trust policy accepts the output through both APIs.
        let policy = remote_trust_policy(&key_id, &public_key);
        let report = verify_artifacts_with_trust_policy(&out, &policy).unwrap();
        assert_eq!(report.attestation.builder_identity, "worker:artifact-test");
        assert_eq!(report.attestation.tenant, "acme");
        assert_eq!(report.attestation.key_id, key_id);
        assert_eq!(
            report.attestation.statement.source_revision.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert!(report.verification.attestation_verified);
        let output_verified =
            lingopack_signing::verify_attestation_for_output(&out, &policy).unwrap();
        assert_eq!(output_verified.key_id, key_id);
        assert_eq!(
            output_verified.statement.source_revision.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );

        // Unknown builder.
        let mut unknown_builder = policy.clone();
        unknown_builder.allowed_builders = vec!["worker:someone-else".into()];
        let error = verify_artifacts_with_trust_policy(&out, &unknown_builder).unwrap_err();
        assert!(error.to_string().contains("builder identity"), "{error}");

        // Revoked key.
        let mut revoked = policy.clone();
        revoked.revoked_key_ids = vec![key_id.clone()];
        let error = verify_artifacts_with_trust_policy(&out, &revoked).unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");

        // Expired key window pinned by the policy.
        let mut expired = policy.clone();
        expired.allowed_keys[0].expires_at = Some("2020-01-01T00:00:00Z".into());
        let error = verify_artifacts_with_trust_policy(&out, &expired).unwrap_err();
        assert!(error.to_string().contains("expired"), "{error}");

        // Unknown key.
        let mut wrong_key = policy.clone();
        wrong_key.allowed_keys[0].public_key = "00".repeat(32);
        wrong_key.allowed_keys[0].key_id = None;
        let error = verify_artifacts_with_trust_policy(&out, &wrong_key).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not allowed by the trust policy"),
            "{error}"
        );

        // Tampered artifact payload.
        let index_path = out.join("artifact/dist/index.html");
        let original_index = fs::read(&index_path).unwrap();
        fs::write(&index_path, "evil").unwrap();
        assert!(verify_artifacts(&out, None).is_err());
        assert!(verify_artifacts_with_trust_policy(&out, &policy).is_err());
        fs::write(&index_path, &original_index).unwrap();
        assert!(verify_artifacts(&out, None).is_ok());

        // Tampered artifact digest inside the signed attestation.
        let attestation_path = metadata.join("attestation.json");
        let attestation_bytes = fs::read(&attestation_path).unwrap();
        let mut tampered: Value = serde_json::from_slice(&attestation_bytes).unwrap();
        tampered["statement"]["artifact_digest"] = json!("11".repeat(32));
        fs::write(
            &attestation_path,
            serde_json::to_vec_pretty(&tampered).unwrap(),
        )
        .unwrap();
        let error = verify_artifacts(&out, None).unwrap_err();
        assert!(error.to_string().contains("signature"), "{error}");
        fs::write(&attestation_path, &attestation_bytes).unwrap();
        assert!(verify_artifacts(&out, None).is_ok());

        // A remote-signed artifact without its attestation must not verify.
        fs::remove_file(&attestation_path).unwrap();
        let error = verify_artifacts(&out, None).unwrap_err();
        assert!(error.to_string().contains("attestation"), "{error}");
        fs::write(&attestation_path, &attestation_bytes).unwrap();
        assert!(verify_artifacts_with_trust_policy(&out, &policy).is_ok());
    }

    #[test]
    fn remote_signing_over_mtls_uses_the_configured_client_identity() {
        let (dir, ws) = make_project();
        let files = write_artifact_mtls_files(dir.path());
        let (remote, key_id, public_key) = start_mtls_remote_signer(dir.path(), &files);
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("remote-mtls-output");
        let local_key_path = dir.path().join("unused-mtls-signing.key");
        let options = ExportOptions {
            build_id: "build-remote-mtls".into(),
            output_dir: out.clone(),
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            backend: BackendKind::SandboxExec,
            source_manifest: Some(manifest),
            signing_key_path: Some(local_key_path.clone()),
            ..ExportOptions::default()
        };
        let exported = export_artifacts_with_remote_signing(
            &plan(&["directory"], &["./dist/tool"], &["dist"], false),
            &ws,
            &options,
            &remote,
        )
        .unwrap();
        assert!(!local_key_path.exists());
        assert_eq!(exported.signature_key_id, key_id);
        let metadata = exported.metadata_dir.clone().unwrap();
        let bundle: Value =
            serde_json::from_slice(&fs::read(metadata.join("signature.bundle")).unwrap()).unwrap();
        assert_eq!(bundle["signer"], "lingopack-signing-service");
        assert_eq!(bundle["key_id"], key_id.as_str());
        let verified = verify_artifacts(&out, Some(&public_key)).unwrap();
        assert!(verified.signature_verified);
        assert!(verified.attestation_verified);
        let policy = remote_trust_policy(&key_id, &public_key);
        assert!(verify_artifacts_with_trust_policy(&out, &policy).is_ok());

        // Without the client identity the same export must fail and clean up.
        let mut anonymous = remote.clone();
        anonymous.client_cert = None;
        anonymous.client_key = None;
        let anonymous_out = dir.path().join("remote-mtls-anonymous-output");
        let anonymous_options = ExportOptions {
            output_dir: anonymous_out.clone(),
            ..options
        };
        let error = export_artifacts_with_remote_signing(
            &plan(&["directory"], &["./dist/tool"], &["dist"], false),
            &ws,
            &anonymous_options,
            &anonymous,
        )
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        assert!(
            !anonymous_out.exists(),
            "a failed mTLS export must not leave an output directory"
        );
    }

    #[test]
    fn remote_signing_trust_policy_rejects_missing_source_claim() {
        let (dir, ws) = make_project();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("remote-nosource");
        let options = ExportOptions {
            build_id: "build-remote-nosource".into(),
            output_dir: out.clone(),
            source_manifest: Some(manifest),
            ..ExportOptions::default()
        };
        let (remote, key_id, public_key) = start_remote_signer(dir.path());
        let mut p = plan(&["directory"], &["./dist/tool"], &["dist"], false);
        p.source.revision = None;
        let exported = export_artifacts_with_remote_signing(&p, &ws, &options, &remote).unwrap();
        assert!(exported
            .metadata_dir
            .unwrap()
            .join("attestation.json")
            .is_file());
        assert!(
            verify_artifacts(&out, Some(&public_key))
                .unwrap()
                .attestation_verified
        );

        // The default policy requires source_revision; the attestation omits it.
        let policy = remote_trust_policy(&key_id, &public_key);
        let error = verify_artifacts_with_trust_policy(&out, &policy).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("required claim 'source_revision'"),
            "{error}"
        );
        // Relaxing required_claims accepts the same correctly-signed output.
        let mut relaxed = policy.clone();
        relaxed
            .required_claims
            .retain(|claim| claim != "source_revision");
        assert!(verify_artifacts_with_trust_policy(&out, &relaxed).is_ok());
    }

    #[test]
    fn local_signing_path_stays_attestation_free_and_default() {
        let (dir, ws) = make_project();
        let manifest = scan_source_tree(&ws, &SourceSnapshotOptions::default()).unwrap();
        let out = dir.path().join("local-output");
        let options = ExportOptions {
            build_id: "build-local-default".into(),
            output_dir: out.clone(),
            source_manifest: Some(manifest),
            signing_key_path: Some(dir.path().join("signing.key")),
            ..ExportOptions::default()
        };
        export_artifacts(
            &plan(&["directory"], &["./dist/tool"], &["dist"], false),
            &ws,
            &options,
        )
        .unwrap();
        let metadata = out.join("metadata");
        assert!(!metadata.join("attestation.json").exists());
        let bundle: Value =
            serde_json::from_slice(&fs::read(metadata.join("signature.bundle")).unwrap()).unwrap();
        assert_eq!(bundle["signer"], "local-ed25519");
        let report = verify_artifacts(&out, None).unwrap();
        assert!(!report.attestation_verified);
    }
}
