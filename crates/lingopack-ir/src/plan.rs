use std::collections::BTreeMap;

use lingopack_core::digest::Digest;
use lingopack_core::model::{
    BackendKind, HealthCheckDraft, NetworkPolicy, ResourceLimits, RuntimeKind, SecurityProfile,
    StageKind, StageNetwork, ToolchainKind,
};
use lingopack_core::{LingoPackError, Result, BUILD_PLAN_VERSION, PROVIDER_API_VERSION, VERSION};
use serde::{Deserialize, Serialize};

fn default_plan_version() -> u32 {
    BUILD_PLAN_VERSION
}
fn default_tenant_isolation() -> String {
    "tenant".into()
}
fn default_cache_strategy() -> String {
    "content-addressed".into()
}
fn default_sbom_formats() -> Vec<String> {
    vec!["spdx-json".into(), "cyclonedx-json".into()]
}
fn default_provenance_format() -> String {
    "in-toto-statement/v1".into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BuildPlan {
    #[serde(default = "default_plan_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub target: TargetSpec,
    pub application: ApplicationSpec,
    pub source: SourceSnapshot,
    #[serde(default)]
    pub detections: Vec<DetectionRecord>,
    #[serde(default)]
    pub toolchains: Vec<ToolchainRef>,
    #[serde(default)]
    pub providers: Vec<ProviderRef>,
    pub stages: Vec<Stage>,
    pub artifact: ArtifactSpec,
    pub runtime: RuntimeSpec,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    pub resources: ResourceLimits,
    pub cache: CacheSpec,
    pub security: SecuritySpec,
    pub provenance: ProvenanceSpec,
    pub reproducibility: ReproducibilitySpec,
    pub generator: GeneratorInfo,
}

/// Target platform/architecture the plan was produced for. The current release
/// builds natively; cross-target planning is explicit and never claimed as emulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TargetSpec {
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub architecture: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub kind: RuntimeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_system: Option<String>,
    #[serde(default = "crate::plan::default_root")]
    pub root: String,
}

pub(crate) fn default_root() -> String {
    ".".into()
}

/// Digest of the immutable source snapshot that was inspected and planned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    pub tree_digest: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub file_count: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default = "default_snapshot_kind")]
    pub kind: String,
}

fn default_snapshot_kind() -> String {
    "directory".into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DetectionRecord {
    pub provider_id: String,
    pub language: String,
    #[serde(default)]
    pub ecosystem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_system: Option<String>,
    pub confidence: f32,
    #[serde(default = "crate::plan::default_root")]
    pub root: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub toolchains: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainRef {
    pub id: String,
    #[serde(default)]
    pub version: String,
    pub kind: ToolchainKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
    #[serde(default)]
    pub executables: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<Digest>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRef {
    pub id: String,
    pub api_version: u32,
    pub version: String,
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    /// Builder/runtime container image requested by the provider from the
    /// project's constraints. User image overrides still take precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
}

impl ProviderRef {
    pub fn new(id: &str, language: &str, framework: Option<&str>) -> Self {
        Self {
            id: id.into(),
            api_version: PROVIDER_API_VERSION,
            version: VERSION.into(),
            language: language.into(),
            framework: framework.map(Into::into),
            container_image: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl CommandSpec {
    pub fn argv(&self) -> Option<&[String]> {
        if self.shell.is_none() && !self.argv.is_empty() {
            Some(&self.argv)
        } else {
            None
        }
    }
    pub fn effective_argv(&self) -> Option<Vec<String>> {
        if let Some(script) = &self.shell {
            Some(vec!["/bin/sh".into(), "-c".into(), script.clone()])
        } else if !self.argv.is_empty() {
            Some(self.argv.clone())
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageCacheSpec {
    #[serde(default = "crate::plan::default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    /// Paths that hold an incremental compiler cache (for example Next.js
    /// `.next/cache`). They are restored before a cache-missed build stage and
    /// refreshed after a successful build, but are never treated as stage
    /// outputs or as a full stage cache hit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incremental_paths: Vec<String>,
    /// Workspace-relative package-manager download caches keyed by ecosystem
    /// scope. They are mirrored to a tenant-scoped shared package store when
    /// one is configured; they are never exported as artifacts.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub package_store: BTreeMap<String, Vec<String>>,
}

pub(crate) fn default_true() -> bool {
    true
}

impl Default for StageCacheSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: Vec::new(),
            incremental_paths: Vec::new(),
            package_store: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub kind: StageKind,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "crate::plan::default_root")]
    pub working_directory: String,
    pub commands: Vec<CommandSpec>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub cache: StageCacheSpec,
    #[serde(default)]
    pub network: StageNetwork,
    #[serde(default)]
    pub timeout_secs: u64,
}

impl Stage {
    pub fn requires_network(&self) -> bool {
        self.network.requires_network()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSpec {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub auto_discover: bool,
    #[serde(default = "default_formats")]
    pub formats: Vec<String>,
}

fn default_formats() -> Vec<String> {
    vec!["directory".into()]
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSpec {
    pub kind: RuntimeKind,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "crate::plan::default_root")]
    pub working_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub required_env: Vec<lingopack_core::model::EnvRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthCheckDraft>,
    #[serde(default)]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub components: Vec<RuntimeComponentSpec>,
    #[serde(default = "default_startup_timeout")]
    pub startup_timeout_secs: u32,
    #[serde(default = "default_shutdown_grace")]
    pub shutdown_grace_secs: u32,
}

fn default_startup_timeout() -> u32 {
    60
}
fn default_shutdown_grace() -> u32 {
    10
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeComponentSpec {
    pub name: String,
    pub kind: RuntimeKind,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "crate::plan::default_root")]
    pub working_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub required_env: Vec<lingopack_core::model::EnvRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthCheckDraft>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSpec {
    #[serde(default = "crate::plan::default_true")]
    pub enabled: bool,
    #[serde(default = "default_tenant_isolation")]
    pub isolation: String,
    #[serde(default = "default_cache_strategy")]
    pub strategy: String,
    #[serde(default = "crate::plan::default_true")]
    pub reuse_allowed: bool,
    #[serde(default)]
    pub max_size_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default)]
    pub trust_domain: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySpec {
    pub profile: SecurityProfile,
    pub backend: BackendKind,
    pub network: NetworkPolicy,
    #[serde(default)]
    pub filesystem_restrictions: Vec<String>,
    pub resources: ResourceLimits,
    pub secrets: SecretsSpec,
    #[serde(default = "crate::plan::default_true")]
    pub cache_isolation_enforced: bool,
    #[serde(default = "crate::plan::default_true")]
    pub artifact_verification_required: bool,
    #[serde(default = "crate::plan::default_true")]
    pub no_new_privileges: bool,
    #[serde(default = "crate::plan::default_true")]
    pub non_root_required: bool,
    pub policy_version: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretsSpec {
    #[serde(default = "default_secret_delivery")]
    pub delivery: String,
    #[serde(default = "crate::plan::default_true")]
    pub log_redaction: bool,
    #[serde(default = "crate::plan::default_true")]
    pub cache_forbidden: bool,
    #[serde(default = "crate::plan::default_true")]
    pub artifact_forbidden: bool,
}

fn default_secret_delivery() -> String {
    "ephemeral-fd-or-env".into()
}

impl Default for SecretsSpec {
    fn default() -> Self {
        Self {
            delivery: default_secret_delivery(),
            log_redaction: true,
            cache_forbidden: true,
            artifact_forbidden: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceSpec {
    #[serde(default = "crate::plan::default_true")]
    pub enabled: bool,
    #[serde(default = "default_provenance_format")]
    pub format: String,
    #[serde(default = "default_sbom_formats")]
    pub sbom_formats: Vec<String>,
    #[serde(default = "crate::plan::default_true")]
    pub independent_verification: bool,
    #[serde(default = "crate::plan::default_true")]
    pub require_signature: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilitySpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub normalized_timestamps: bool,
    #[serde(default)]
    pub controlled_environment: bool,
    #[serde(default)]
    pub locked_dependencies_required: bool,
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratorInfo {
    pub name: String,
    pub version: String,
}

impl Default for GeneratorInfo {
    fn default() -> Self {
        Self {
            name: "lingopack".into(),
            version: VERSION.into(),
        }
    }
}

impl BuildPlan {
    /// Builder image explicitly requested by a non-orchestrator provider from
    /// the project's own constraints, if any.
    pub fn requested_container_image(&self) -> Option<&str> {
        self.providers
            .iter()
            .filter(|provider| provider.id != "build-system")
            .filter_map(|provider| provider.container_image.as_deref())
            .map(str::trim)
            .find(|image| !image.is_empty())
    }

    /// Deterministic JSON serialization. Call `canonicalize` before hashing.
    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(LingoPackError::from)
    }

    pub fn canonical_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(LingoPackError::from)
    }

    /// Stable hash over the canonical plan. Changing any field changes the hash.
    pub fn plan_digest(&self) -> Result<Digest> {
        let bytes = self.canonical_json()?;
        Ok(Digest::tagged("lingopack-build-plan-v1", &[&bytes]))
    }

    /// Put every collection into a deterministic, canonical order.
    pub fn canonicalize(&mut self) -> Result<()> {
        self.stages = crate::dag::topological_order(&self.stages)?;
        for stage in &mut self.stages {
            stage.depends_on.sort();
            stage.depends_on.dedup();
            stage.inputs.sort();
            stage.inputs.dedup();
            stage.outputs.sort();
            stage.outputs.dedup();
            stage.cache.paths.sort();
            stage.cache.paths.dedup();
            stage.cache.incremental_paths.sort();
            stage.cache.incremental_paths.dedup();
            for paths in stage.cache.package_store.values_mut() {
                paths.sort();
                paths.dedup();
            }
        }
        self.artifact.include.sort();
        self.artifact.include.dedup();
        self.artifact.exclude.sort();
        self.artifact.exclude.dedup();
        self.artifact.formats.sort();
        self.artifact.formats.dedup();
        self.detections.sort_by(|a, b| {
            (a.root.as_str(), a.language.as_str(), a.provider_id.as_str()).cmp(&(
                b.root.as_str(),
                b.language.as_str(),
                b.provider_id.as_str(),
            ))
        });
        self.toolchains.sort_by(|a, b| a.id.cmp(&b.id));
        self.toolchains.dedup_by(|a, b| a.id == b.id);
        self.providers.sort_by(|a, b| {
            (a.id.as_str(), a.language.as_str()).cmp(&(b.id.as_str(), b.language.as_str()))
        });
        self.runtime
            .required_env
            .sort_by(|a, b| a.name.cmp(&b.name));
        self.runtime.architectures.sort();
        self.runtime.architectures.dedup();
        for component in &mut self.runtime.components {
            component.required_env.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(())
    }
}
