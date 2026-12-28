//! Versioned LingoQL build-request adapter and compatibility protocol.
//!
//! This crate mirrors the existing RainbowBuildRequest/RainbowBuildResult wire
//! contract from LingoQL Deploy while translating into the independent
//! LingoPack engine. The core engine never imports LingoQL types.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lingopack_cache::CacheIdentity;
use lingopack_core::digest::Digest;
use lingopack_core::ids::sanitize_app_name;
use lingopack_core::model::{BuildRequest, CacheIdentityInput};
use lingopack_core::path::validate_relative_path;
use lingopack_core::{LingoPackError, Result, INTERNAL_ADAPTER_PROTOCOL_VERSION};
use lingopack_security::{canonical_root, ensure_safe_dir, safe_open_for_write};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: &str = INTERNAL_ADAPTER_PROTOCOL_VERSION;
pub const SUPPORTED_FEATURES: &[&str] = &[
    "files",
    "build_command",
    "start_command",
    "is_static",
    "resource_limits",
    "timeout",
    "cache_identity_v1",
];
const MAX_FILES: usize = 5_000;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_LOG_CHARS: usize = 12_000;

/// Mirrors `RainbowBuildRequest` in LingoQL Deploy wire format.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LingoQLBuildRequest {
    pub job_id: String,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub framework: String,
    #[serde(default)]
    pub cache_key: Option<String>,
    #[serde(default)]
    pub is_static: bool,
    #[serde(default)]
    pub build_command: Option<String>,
    #[serde(default)]
    pub start_command: Option<String>,
    #[serde(default)]
    pub memory_mb: u32,
    #[serde(default)]
    pub cpu_millis: u32,
    #[serde(default)]
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LingoQLBuildError {
    pub file: Option<String>,
    pub line: Option<u32>,
    pub code: Option<String>,
    pub message: String,
}

/// Mirrors `RainbowBuildResult`; fields are always present in serialized output
/// for compatibility with the existing LingoQL control plane.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LingoQLBuildResult {
    pub job_id: String,
    pub status: String,
    pub success: bool,
    pub errors: Vec<LingoQLBuildError>,
    pub logs: String,
    pub agent: String,
    pub duration_ms: u64,
    pub message: String,
    pub timed_out: bool,
}

/// Trusted identity supplied by the LingoQL worker/control plane. Populate only
/// from authenticated tenant/workspace/application/service claims. This struct
/// is intentionally separate from the wire request: `cache_key` from a client
/// must never become an authorization or isolation boundary.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LingoQLAuthContext {
    pub organization_id: String,
    pub project_id: String,
    pub application_id: String,
    pub service_id: String,
    pub trust_domain: String,
}

impl LingoQLAuthContext {
    pub fn authenticated(
        organization_id: &str,
        project_id: &str,
        application_id: &str,
        service_id: &str,
        trust_domain: &str,
    ) -> Result<Self> {
        let context = Self {
            organization_id: organization_id.into(),
            project_id: project_id.into(),
            application_id: application_id.into(),
            service_id: service_id.into(),
            trust_domain: trust_domain.into(),
        };
        for (name, value) in [
            ("organization_id", &context.organization_id),
            ("project_id", &context.project_id),
            ("application_id", &context.application_id),
            ("service_id", &context.service_id),
            ("trust_domain", &context.trust_domain),
        ] {
            if value.is_empty()
                || value.len() > 256
                || value.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
            {
                return Err(LingoPackError::Integration(format!(
                    "LingoQL auth context field '{name}' is invalid"
                )));
            }
        }
        Ok(context)
    }

    /// Backward-compatible fallback for legacy RainbowBuild requests that carry
    /// no authenticated claims. Each job gets an isolated, non-reusable cache
    /// namespace (no cross-job sharing, no trust in client `cache_key`).
    pub fn isolated_legacy(job_id: &str) -> Result<Self> {
        validate_job_id(job_id)?;
        Self::authenticated(
            "lingoql-legacy",
            job_id,
            job_id,
            "rainbow",
            "lingoql-legacy-isolated",
        )
    }

    pub fn cache_identity_input(&self) -> CacheIdentityInput {
        CacheIdentityInput {
            organization_id: self.organization_id.clone(),
            project_id: self.project_id.clone(),
            application_id: self.application_id.clone(),
            service_id: self.service_id.clone(),
            trust_domain: self.trust_domain.clone(),
        }
    }

    pub fn cache_identity(
        &self,
        platform: &str,
        architecture: &str,
        toolchain_identity: &str,
        policy_version: Digest,
    ) -> Result<CacheIdentity> {
        CacheIdentity::new(
            &self.organization_id,
            &self.project_id,
            &self.application_id,
            &self.service_id,
            &self.trust_domain,
            platform,
            architecture,
            toolchain_identity,
            policy_version,
        )
    }
}

pub fn validate_job_id(job_id: &str) -> Result<()> {
    if job_id.is_empty()
        || job_id.len() > 96
        || !job_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(LingoPackError::InvalidInput(
            "invalid delegated build id".into(),
        ));
    }
    Ok(())
}

/// Decode either a bare RainbowBuildRequest or the LingoQL message envelope.
pub fn decode_build_request(input: &str) -> Result<LingoQLBuildRequest> {
    let value: Value = serde_json::from_str(input)?;
    let request_value = value.get("rainbow_build").cloned().unwrap_or(value);
    let request: LingoQLBuildRequest = serde_json::from_value(request_value)?;
    validate_job_id(&request.job_id)?;
    Ok(request)
}

/// Write the request's relative file map into a fresh, private source tree.
/// Path traversal, absolute paths, symlinks, VCS metadata and oversized inputs
/// are rejected before writing.
pub fn materialize_files(root: &Path, files: &BTreeMap<String, String>) -> Result<()> {
    if files.len() > MAX_FILES {
        return Err(LingoPackError::InvalidInput(format!(
            "delegated build exceeds the {MAX_FILES}-file limit"
        )));
    }
    fs::create_dir_all(root)?;
    let canonical = canonical_root(root)?;
    let mut total = 0usize;
    for (path, content) in files {
        validate_relative_path(path, false).map_err(|e| {
            LingoPackError::Security(format!("invalid delegated source path '{path}': {e}"))
        })?;
        if path == ".git" || path.starts_with(".git/") || path.split('/').any(|c| c == ".git") {
            return Err(LingoPackError::Security(format!(
                "delegated source may not write VCS metadata: '{path}'"
            )));
        }
        if path == "lingopack.toml" || path.ends_with("/lingopack.toml") {
            // User configuration is preserved and merged with LingoQL overrides afterwards.
        }
        total = total
            .checked_add(content.len())
            .ok_or_else(|| LingoPackError::InvalidInput("delegated source size overflow".into()))?;
        if total > MAX_TOTAL_BYTES {
            return Err(LingoPackError::InvalidInput(format!(
                "delegated source exceeds the {MAX_TOTAL_BYTES}-byte limit"
            )));
        }
        let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or(".");
        ensure_safe_dir(&canonical, parent)?;
        let (_target, mut file) = safe_open_for_write(&canonical, path, true)?;
        use std::io::Write;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    Ok(())
}

fn table_mut<'a>(root: &'a mut toml::Table, key: &str) -> Result<&'a mut toml::Table> {
    let value = root
        .entry(key.to_string())
        .or_insert_with(|| toml::Value::Table(Default::default()));
    value.as_table_mut().ok_or_else(|| {
        LingoPackError::Config(format!("lingopack.toml field '{key}' must be a table"))
    })
}

/// Apply LingoQL-provided build/start overrides to a generated lingopack.toml.
/// Security fields from repository configuration are preserved and can never be
/// weakened; platform policy is evaluated later by the planner.
pub fn apply_request_overrides(root: &Path, request: &LingoQLBuildRequest) -> Result<()> {
    let config_path = root.join("lingopack.toml");
    let mut root_table: toml::Table = if config_path.is_file() {
        let text = fs::read_to_string(&config_path)?;
        match toml::from_str::<toml::Value>(&text)? {
            toml::Value::Table(table) => table,
            _ => {
                return Err(LingoPackError::Config(
                    "lingopack.toml root must be a table".into(),
                ))
            }
        }
    } else {
        toml::Table::new()
    };
    if let Some(command) = request
        .build_command
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        table_mut(&mut root_table, "build")?
            .insert("command".into(), toml::Value::String(command.into()));
    }
    if let Some(command) = request
        .start_command
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        table_mut(&mut root_table, "start")?
            .insert("command".into(), toml::Value::String(command.into()));
    }
    if request.is_static {
        table_mut(&mut root_table, "start")?
            .insert("kind".into(), toml::Value::String("static-site".into()));
    }
    if request.memory_mb > 0 || request.cpu_millis > 0 || request.timeout_secs > 0 {
        let resources = table_mut(&mut root_table, "resources")?;
        if request.memory_mb > 0 {
            resources.insert(
                "memory".into(),
                toml::Value::String(format!("{}MiB", request.memory_mb)),
            );
        }
        if request.cpu_millis > 0 {
            resources.insert(
                "cpu".into(),
                toml::Value::Float((request.cpu_millis as f64 / 1000.0).max(0.1)),
            );
        }
        if request.timeout_secs > 0 {
            resources.insert(
                "timeout".into(),
                toml::Value::Integer(request.timeout_secs.min(86_400) as i64),
            );
        }
    }
    let rendered = toml::to_string_pretty(&toml::Value::Table(root_table))
        .map_err(|e| LingoPackError::Config(format!("cannot serialize lingopack.toml: {e}")))?;
    let parsed: lingopack_core::config::RepoConfig = toml::from_str(&rendered)?;
    parsed.validate()?;
    let canonical = canonical_root(root)?;
    let (_target, mut file) = safe_open_for_write(&canonical, "lingopack.toml", false)?;
    use std::io::Write;
    file.write_all(rendered.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Translate a LingoQL request into an independent LingoPack build request.
pub fn build_request(
    request: &LingoQLBuildRequest,
    source_dir: &Path,
    output_dir: &Path,
    auth: &LingoQLAuthContext,
) -> Result<BuildRequest> {
    validate_job_id(&request.job_id)?;
    let mut build = BuildRequest::new(source_dir);
    build.output_dir = Some(output_dir.to_path_buf());
    build.timeout_secs = Some(if request.timeout_secs == 0 {
        300
    } else {
        request.timeout_secs.clamp(10, 600)
    });
    build.cache_identity = Some(auth.cache_identity_input());
    build.artifact_formats = if request.is_static {
        vec!["directory".into(), "static-directory".into()]
    } else {
        vec!["directory".into()]
    };
    // `request.cache_key` is deliberately ignored: it is client-controlled and
    // must never authorize cross-tenant cache access or namespace selection.
    let _ = &request.cache_key;
    Ok(build)
}

pub fn format_logs(execution: &lingopack_executor::BuildExecution) -> String {
    let mut out = String::new();
    for event in &execution.events {
        if event.event == "stage_output" {
            out.push_str(&event.message);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        } else if event.level == "error"
            || event.event == "stage_finished"
            || event.event == "cache_hit"
            || event.event == "cache_rejected"
        {
            out.push_str(&format!("{} {}\n", event.level, event.message));
        }
    }
    truncate_log(&out)
}

pub fn truncate_log(logs: &str) -> String {
    if logs.chars().count() <= MAX_LOG_CHARS {
        return logs.to_string();
    }
    let tail: String = logs
        .chars()
        .rev()
        .take(MAX_LOG_CHARS)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("...(truncated)...\n{tail}")
}

pub fn success_result(
    job_id: &str,
    agent: &str,
    execution: &lingopack_executor::BuildExecution,
) -> LingoQLBuildResult {
    LingoQLBuildResult {
        job_id: job_id.into(),
        status: "completed".into(),
        success: true,
        errors: Vec::new(),
        logs: format_logs(execution),
        agent: agent.into(),
        duration_ms: execution.duration_ms,
        message: "delegated build succeeded".into(),
        timed_out: false,
    }
}

pub fn failure_result(
    job_id: &str,
    agent: &str,
    error: &LingoPackError,
    duration_ms: u64,
    logs: &str,
) -> LingoQLBuildResult {
    let timed_out = matches!(error, LingoPackError::StageTimeout { .. });
    let message = error.to_string();
    LingoQLBuildResult {
        job_id: job_id.into(),
        status: "failed".into(),
        success: false,
        errors: vec![LingoQLBuildError {
            file: None,
            line: None,
            code: Some(error.code().into()),
            message: message.clone(),
        }],
        logs: truncate_log(logs),
        agent: agent.into(),
        duration_ms,
        message,
        timed_out,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeatureNegotiation {
    pub protocol_version: String,
    pub features: Vec<String>,
    pub engine_version: String,
}

pub fn negotiate_features(client_features: &[String]) -> FeatureNegotiation {
    let features = client_features
        .iter()
        .filter(|f| SUPPORTED_FEATURES.contains(&f.as_str()))
        .cloned()
        .chain(
            SUPPORTED_FEATURES
                .iter()
                .filter(|f| !client_features.iter().any(|c| c == **f))
                .map(|f| (*f).to_string()),
        )
        .collect();
    FeatureNegotiation {
        protocol_version: PROTOCOL_VERSION.into(),
        features,
        engine_version: lingopack_core::VERSION.into(),
    }
}

/// Suggested application name for a LingoQL job (safe for artifact metadata).
pub fn suggested_name(request: &LingoQLBuildRequest) -> String {
    if !request.framework.trim().is_empty() {
        sanitize_app_name(&format!("{}-{}", request.framework, request.job_id))
    } else {
        sanitize_app_name(&request.job_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> LingoQLBuildRequest {
        LingoQLBuildRequest {
            job_id: "job-123".into(),
            files: BTreeMap::from([("index.html".into(), "<html></html>".into())]),
            framework: "static".into(),
            cache_key: Some("project-123".into()),
            is_static: true,
            build_command: None,
            start_command: None,
            memory_mb: 2048,
            cpu_millis: 1000,
            timeout_secs: 300,
        }
    }

    #[test]
    fn decodes_existing_lingoql_envelope_and_reserializes_result_contract() {
        let raw = r#"{"action":"RainbowBuild","rainbow_build":{"job_id":"job-123","files":{"index.html":"<html></html>"},"framework":"static","cache_key":"project-123","is_static":true,"build_command":null,"start_command":null,"memory_mb":2048,"cpu_millis":1000,"timeout_secs":300}}"#;
        let request = decode_build_request(raw).unwrap();
        assert_eq!(request.job_id, "job-123");
        assert_eq!(request.cache_key.as_deref(), Some("project-123"));
        let result = LingoQLBuildResult {
            job_id: "job-123".into(),
            status: "completed".into(),
            success: true,
            errors: vec![],
            logs: "built".into(),
            agent: "agent-1".into(),
            duration_ms: 15,
            message: "delegated build succeeded".into(),
            timed_out: false,
        };
        let value = serde_json::to_value(&result).unwrap();
        for key in [
            "job_id",
            "status",
            "success",
            "errors",
            "logs",
            "agent",
            "duration_ms",
            "message",
            "timed_out",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn client_cache_key_is_ignored_for_tenant_identity() {
        let auth = LingoQLAuthContext::authenticated(
            "org-1",
            "project-1",
            "app-1",
            "service-1",
            "lingoql-prod",
        )
        .unwrap();
        let mut a = sample_request();
        let mut b = sample_request();
        b.cache_key = Some("attacker-chosen-scope".into());
        a.cache_key = None;
        let req_a = build_request(&a, Path::new("/tmp/a"), Path::new("/tmp/out"), &auth).unwrap();
        let req_b = build_request(&b, Path::new("/tmp/b"), Path::new("/tmp/out"), &auth).unwrap();
        assert_eq!(req_a.cache_identity, req_b.cache_identity);
        let identity_a = auth
            .cache_identity("macos", "arm64", "toolchain-1", Digest::sha256(b"policy"))
            .unwrap();
        let other = LingoQLAuthContext::authenticated(
            "org-1",
            "project-2",
            "app-1",
            "service-1",
            "lingoql-prod",
        )
        .unwrap();
        let identity_b = other
            .cache_identity("macos", "arm64", "toolchain-1", Digest::sha256(b"policy"))
            .unwrap();
        assert_ne!(identity_a.namespace(), identity_b.namespace());
    }

    #[test]
    fn materialization_blocks_traversal_and_vcs_metadata() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "../escape.txt",
            "/etc/passwd",
            "a/../../escape",
            "a\\b",
            ".git/config",
        ] {
            let files = BTreeMap::from([(bad.to_string(), "x".into())]);
            assert!(materialize_files(dir.path(), &files).is_err(), "{bad}");
        }
        let files = BTreeMap::from([("src/index.html".to_string(), "<h1>ok</h1>".into())]);
        materialize_files(dir.path(), &files).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("src/index.html")).unwrap(),
            "<h1>ok</h1>"
        );
    }

    #[test]
    fn overrides_preserve_security_and_plan_as_hardened() {
        let dir = tempfile::tempdir().unwrap();
        let files = BTreeMap::from([
            ("index.html".to_string(), "<h1>ok</h1>".into()),
            (
                "lingopack.toml".to_string(),
                "[security]\nprofile = \"hardened\"\nnetwork = \"deny\"\n".into(),
            ),
        ]);
        materialize_files(dir.path(), &files).unwrap();
        let mut request = sample_request();
        request.build_command = Some("echo building".into());
        request.start_command = Some("echo serving".into());
        apply_request_overrides(dir.path(), &request).unwrap();
        let auth =
            LingoQLAuthContext::authenticated("org", "project", "app", "svc", "lingoql").unwrap();
        let build = build_request(&request, dir.path(), &dir.path().join("out"), &auth).unwrap();
        let planned = lingopack_planner::plan_build(&build).unwrap();
        assert_eq!(
            planned.plan.application.name,
            sanitize_app_name(dir.path().file_name().unwrap().to_str().unwrap())
        );
        assert_eq!(
            planned.plan.security.profile,
            lingopack_core::model::SecurityProfile::Hardened
        );
        assert!(planned.plan.stages.iter().any(|s| s
            .commands
            .iter()
            .any(|c| c.shell.as_deref() == Some("echo building"))));
        assert!(planned
            .plan
            .runtime
            .command
            .iter()
            .any(|t| t.contains("echo serving")));
    }
}
