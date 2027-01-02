//! Deterministic BuildPlan construction from detection, repository configuration,
//! and the evaluated security policy. The planner never executes commands.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use lingopack_core::config::{
    parse_size_mib, ArtifactsConfig, BuildConfig, RepoConfig, StartConfig,
};
use lingopack_core::digest::Digest;
use lingopack_core::ids::sanitize_app_name;
use lingopack_core::model::{
    validate_build_request, validate_provider_plan, ArtifactDraft, BackendKind, BuildRequest,
    CommandDraft, Detection, EnvRequirement, ProviderPlan, RuntimeKind, SecurityProfile,
    StageDraft, StageKind, StageNetwork, ToolchainKind, ToolchainRequirement,
};
use lingopack_core::{LingoPackError, Result, BUILD_PLAN_VERSION, PROVIDER_API_VERSION};
use lingopack_detector::{inspect_source, supporting_detections, Inspection};
use lingopack_ir::{
    ApplicationSpec, ArtifactSpec, BuildPlan, CacheSpec, CommandSpec, DetectionRecord,
    GeneratorInfo, ProvenanceSpec, ProviderRef, ReproducibilitySpec, RuntimeComponentSpec,
    RuntimeSpec, SecretsSpec, SecuritySpec, SourceSnapshot, Stage, StageCacheSpec, TargetSpec,
    ToolchainRef,
};
use lingopack_policy::{EffectivePolicy, PolicyRequest, PolicySet};
use lingopack_providers::{provider_by_id, RepoContext};

/// Result of planning plus the evidence and effective policy used to produce it.
#[derive(Clone, Debug)]
pub struct PlannedBuild {
    pub plan: BuildPlan,
    pub policy: EffectivePolicy,
    pub repo_config: Option<RepoConfig>,
    pub inspection: Inspection,
}

fn normalize_os(os: &str) -> String {
    match os {
        "macos" => "macos".into(),
        "linux" => "linux".into(),
        "windows" => "windows".into(),
        other => other.to_ascii_lowercase(),
    }
}

fn normalize_arch(arch: &str) -> String {
    match arch {
        "aarch64" | "arm64" => "arm64".into(),
        "x86_64" | "amd64" => "x86_64".into(),
        "x86" | "i386" | "i686" => "x86".into(),
        other => other.to_ascii_lowercase(),
    }
}

fn host_platform() -> String {
    normalize_os(std::env::consts::OS)
}
fn host_architecture() -> String {
    normalize_arch(std::env::consts::ARCH)
}

fn read_git_revision(root: &Path) -> Option<String> {
    let dotgit = root.join(".git");
    let metadata = fs::symlink_metadata(&dotgit).ok()?;
    if metadata.file_type().is_symlink() {
        return None;
    }
    let gitdir = if metadata.is_dir() {
        dotgit
    } else if metadata.is_file() {
        let text = fs::read_to_string(&dotgit).ok()?;
        let dir = text.trim().strip_prefix("gitdir:")?.trim();
        let path = Path::new(dir);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        }
    } else {
        return None;
    };
    let head_path = gitdir.join("HEAD");
    if fs::symlink_metadata(&head_path)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    let head = fs::read_to_string(&head_path).ok()?.trim().to_string();
    let is_commit =
        |s: &str| (s.len() == 40 || s.len() == 64) && s.chars().all(|c| c.is_ascii_hexdigit());
    if is_commit(&head) {
        return Some(head);
    }
    let refname = head.strip_prefix("ref:")?.trim();
    let ref_path = gitdir.join(refname);
    if let Ok(meta) = fs::symlink_metadata(&ref_path) {
        if !meta.file_type().is_symlink() {
            if let Ok(value) = fs::read_to_string(&ref_path) {
                let value = value.trim().to_string();
                if is_commit(&value) {
                    return Some(value);
                }
            }
        }
    }
    let packed = fs::read_to_string(gitdir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(commit), Some(name)) = (parts.next(), parts.next()) {
            if name == refname && is_commit(commit) {
                return Some(commit.to_string());
            }
        }
    }
    None
}

fn normalize_relative(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        ".".into()
    } else {
        trimmed.replace('\\', "/")
    }
}

fn apply_artifacts_config(artifact: &mut ArtifactDraft, config: &ArtifactsConfig) {
    if let Some(directory) = &config.directory {
        artifact.include = vec![normalize_relative(directory)];
    }
    if let Some(include) = &config.include {
        artifact.include = include.iter().map(|p| normalize_relative(p)).collect();
    }
    if let Some(exclude) = &config.exclude {
        artifact.exclude = exclude.iter().map(|p| normalize_relative(p)).collect();
    }
    if let Some(auto) = config.auto_discover {
        artifact.auto_discover = auto;
    }
}

fn artifact_after_config(
    base: &ArtifactDraft,
    config: Option<&RepoConfig>,
    root: &str,
) -> ArtifactDraft {
    let mut artifact = base.clone();
    if let Some(artifacts) = config.and_then(|c| c.artifacts.as_ref()) {
        apply_artifacts_config(&mut artifact, artifacts);
    } else if let Some(directory) = config
        .and_then(|c| c.build.as_ref())
        .and_then(|b| b.output_directory.as_ref())
    {
        artifact.include = vec![normalize_relative(directory)];
        artifact.auto_discover = false;
    }
    // A relative path from repository configuration is relative to the project root.
    // Provider artifacts from a nested service already carry their root prefix.
    let _ = root;
    artifact.include.sort();
    artifact.include.dedup();
    artifact.exclude.sort();
    artifact.exclude.dedup();
    artifact
}

fn cacheable_artifact_paths(artifact: &ArtifactDraft) -> Vec<String> {
    artifact
        .include
        .iter()
        .filter(|path| {
            let path = path.as_str();
            path != "."
                && path != ".git"
                && !path.starts_with(".git/")
                && !path.contains('*')
                && !path.contains('?')
                && !path.contains('[')
                && !path.ends_with('/')
        })
        .cloned()
        .collect()
}

fn config_stage(
    id: &str,
    kind: StageKind,
    command: &str,
    build: &BuildConfig,
    root: &str,
    inputs_root: &str,
    artifact: Option<&ArtifactDraft>,
) -> StageDraft {
    let mut stage = StageDraft::new(id, kind, vec![CommandDraft::shell(command)]);
    stage.working_directory = build
        .working_directory
        .as_deref()
        .map(normalize_relative)
        .unwrap_or_else(|| root.to_string());
    stage.inputs = vec![inputs_root.to_string()];
    if let Some(artifact) = artifact {
        let paths = cacheable_artifact_paths(artifact);
        if !paths.is_empty() && kind == StageKind::Build {
            stage.outputs = paths.clone();
            stage.cache.paths = paths;
            stage.cache.enabled = true;
        } else {
            stage.cache.enabled = false;
        }
    } else {
        stage.cache.enabled = false;
    }
    if kind == StageKind::Install {
        stage.network = StageNetwork::Registries;
    }
    stage.environment.extend(build.environment.clone());
    stage
}

/// Apply repository build overrides to one provider plan before IR conversion.
fn apply_build_config(plan: &mut ProviderPlan, config: &RepoConfig, root: &str, global_root: &str) {
    let Some(build) = config.build.as_ref() else {
        if let Some(start) = &config.start {
            let _ = start;
        }
        return;
    };
    for stage in &mut plan.stages {
        stage.environment.extend(build.environment.clone());
    }
    if let Some(command) = &build.command {
        let artifact = artifact_after_config(&plan.artifact, Some(config), root);
        let mut stages = Vec::new();
        if let Some(install) = &build.install_command {
            let mut install_stage = config_stage(
                "install",
                StageKind::Install,
                install,
                build,
                root,
                global_root,
                None,
            );
            // Install commands frequently need package registries. The planner
            // records the requirement; the policy evaluation below decides whether
            // it can be satisfied (auto-networked) or must fail closed.
            install_stage.network = StageNetwork::Registries;
            stages.push(install_stage);
        }
        let mut build_stage = config_stage(
            "build",
            StageKind::Build,
            command,
            build,
            root,
            global_root,
            Some(&artifact),
        );
        if stages.iter().any(|s: &StageDraft| s.id == "install") {
            build_stage.depends_on.push("install".into());
        }
        stages.push(build_stage);
        plan.stages = stages;
        plan.artifact = artifact;
        plan.cache_paths = plan
            .stages
            .iter()
            .flat_map(|s| s.cache.paths.clone())
            .collect();
        plan.output_directory = plan.artifact.include.first().cloned();
        return;
    }
    if let Some(install) = &build.install_command {
        let root_stage = plan
            .stages
            .iter_mut()
            .find(|s| s.kind == StageKind::Install);
        if let Some(stage) = root_stage {
            stage.commands = vec![CommandDraft::shell(install)];
            stage.working_directory = build
                .working_directory
                .as_deref()
                .map(normalize_relative)
                .unwrap_or_else(|| root.to_string());
            stage.environment.extend(build.environment.clone());
            stage.network = StageNetwork::Registries;
        } else if !plan.stages.iter().any(|s| s.id == "install") {
            let stage = config_stage(
                "install",
                StageKind::Install,
                install,
                build,
                root,
                global_root,
                None,
            );
            plan.stages.push(stage);
            for existing in &mut plan.stages {
                if existing.kind == StageKind::Build
                    && !existing.depends_on.iter().any(|d| d == "install")
                {
                    existing.depends_on.push("install".into());
                }
            }
        }
    }
    if let Some(working_directory) = &build.working_directory {
        let normalized = normalize_relative(working_directory);
        for stage in &mut plan.stages {
            if matches!(stage.kind, StageKind::Build | StageKind::Finalize) {
                stage.working_directory = normalized.clone();
            }
        }
    }
    if let Some(output_directory) = &build.output_directory {
        if config.artifacts.is_none() {
            let artifact = artifact_after_config(&plan.artifact, Some(config), root);
            plan.artifact = artifact;
            let paths = cacheable_artifact_paths(&plan.artifact);
            if let Some(stage) = plan
                .stages
                .iter_mut()
                .rev()
                .find(|s| matches!(s.kind, StageKind::Build | StageKind::Finalize))
            {
                add_draft_outputs(stage, &paths);
            }
            plan.output_directory = Some(normalize_relative(output_directory));
        }
    }
}

fn sanitize_stage_slug(value: &str) -> String {
    let mut out: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_matches('-');
    let truncated: String = out.chars().take(32).collect();
    if truncated.is_empty() {
        "svc".into()
    } else {
        truncated.trim_end_matches('-').to_string()
    }
}

fn prefixed_stage_id(prefix: &str, id: &str) -> String {
    let candidate = format!("{prefix}-{id}");
    if candidate.len() <= 80 {
        candidate
    } else {
        format!(
            "{prefix}-{}",
            Digest::sha256(format!("{prefix}/{id}")).short()
        )
    }
}

/// Derive a safe V8 old-space limit from the memory budget available to the
/// stage. A quarter of the budget leaves headroom for native allocations in
/// the Next.js parent process, Turbopack/SWC compilers and TypeScript child
/// processes, which all inherit NODE_OPTIONS and can each grow their heap to
/// this ceiling. Measured on a large Next.js 16.4.6 + Turbopack application (Next.js 16.4.6 + Turbopack): a 4 GiB
/// container is OOM-killed at 3072 MiB (75%) and still at 2048 MiB (50%) heap;
/// 1024 MiB (25%) completes compilation and the TypeScript check.
fn node_heap_limit_mib(memory_mib: u64) -> u64 {
    (memory_mib / 4).max(128)
}

fn apply_node_heap_default(stage: &mut Stage, memory_mib: u64, cpu_millis: u32) {
    let heap = node_heap_limit_mib(memory_mib);
    let flag = format!("--max-old-space-size={heap}");
    match stage.environment.get("NODE_OPTIONS") {
        Some(existing)
            if existing.contains("--max-old-space-size")
                || existing.contains("--max_old_space_size") => {}
        Some(existing) if !existing.trim().is_empty() => {
            let combined = format!("{} {flag}", existing.trim());
            stage.environment.insert("NODE_OPTIONS".into(), combined);
        }
        _ => {
            stage.environment.insert("NODE_OPTIONS".into(), flag);
        }
    }
    // Next.js derives its static-generation worker count from
    // CIRCLE_NODE_TOTAL - 1, falling back to the host CPU count. Inside a
    // CPU-limited container that sees every host core this spawns N workers
    // (e.g. 8 on an 8-core host even with --cpu 2), multiplying memory use.
    // Align the worker count with the effective build CPU budget unless the
    // user already set CIRCLE_NODE_TOTAL explicitly.
    if !stage.environment.contains_key("CIRCLE_NODE_TOTAL") {
        // Under a tight <=2 GiB budget force a single Next.js static/export
        // worker; otherwise follow the effective CPU budget.
        let cpus = if memory_mib <= 2048 {
            2
        } else {
            cpu_millis.div_ceil(1000).max(1)
        };
        stage
            .environment
            .insert("CIRCLE_NODE_TOTAL".into(), cpus.to_string());
    }
    if memory_mib <= 2048 {
        for key in ["RAYON_NUM_THREADS", "TURBO_TASKS_AVAILABLE_PARALLELISM"] {
            stage
                .environment
                .entry(key.into())
                .or_insert_with(|| "1".into());
        }
    }
}

fn to_ir_stage(
    stage: &StageDraft,
    prefix: Option<&str>,
    timeout_cap: u64,
    timeout_default: u64,
) -> Stage {
    let map_id = |id: &str| match prefix {
        Some(p) => prefixed_stage_id(p, id),
        None => id.to_string(),
    };
    Stage {
        id: map_id(&stage.id),
        description: stage.description.clone(),
        kind: stage.kind,
        depends_on: stage.depends_on.iter().map(|dep| map_id(dep)).collect(),
        working_directory: normalize_relative(&stage.working_directory),
        commands: stage
            .commands
            .iter()
            .map(|command| CommandSpec {
                argv: command.argv.clone(),
                shell: command.shell.clone(),
                env: command.env.clone(),
            })
            .collect(),
        environment: stage.environment.clone(),
        inputs: stage.inputs.clone(),
        outputs: stage.outputs.clone(),
        cache: StageCacheSpec {
            enabled: stage.cache.enabled,
            paths: stage.cache.paths.clone(),
            incremental_paths: stage.cache.incremental_paths.clone(),
            package_store: stage.cache.package_store.clone(),
        },
        network: stage.network,
        timeout_secs: stage
            .timeout_secs
            .unwrap_or(timeout_default)
            .min(timeout_cap)
            .max(1),
    }
}

fn detection_record(detection: &Detection) -> DetectionRecord {
    DetectionRecord {
        provider_id: detection.provider_id.clone(),
        language: detection.language.clone(),
        ecosystem: detection.ecosystem.clone(),
        framework: detection.framework.clone(),
        package_manager: detection.package_manager.clone(),
        build_system: detection.build_system.clone(),
        confidence: detection.confidence,
        root: detection.root.clone(),
        evidence: detection.evidence.clone(),
        toolchains: detection.toolchains.clone(),
    }
}

type ToolchainSource = (String, String, Option<String>, ToolchainKind, Vec<String>);

struct BuiltPlan {
    detection: Detection,
    provider_id: String,
    provider_version: String,
    plan: ProviderPlan,
}

fn add_toolchain_requirement(
    map: &mut BTreeMap<String, ToolchainRef>,
    requirement: &ToolchainRequirement,
) -> Result<()> {
    let entry = map
        .entry(requirement.id.clone())
        .or_insert_with(|| ToolchainRef {
            id: requirement.id.clone(),
            version: requirement.version.clone().unwrap_or_default(),
            kind: requirement.kind,
            digest: None,
            executables: Vec::new(),
            archive_url: None,
            archive_sha256: None,
            environment: BTreeMap::new(),
        });
    if entry.kind != requirement.kind {
        return Err(LingoPackError::InvalidPlan(format!(
            "toolchain '{}' is required with conflicting kinds",
            requirement.id
        )));
    }
    if entry.version.is_empty() {
        entry.version = requirement.version.clone().unwrap_or_default();
    }
    for executable in &requirement.executables {
        if !entry.executables.contains(executable) {
            entry.executables.push(executable.clone());
        }
    }
    Ok(())
}

fn apply_start_config(
    runtime: &mut RuntimeSpec,
    start: &StartConfig,
    app_kind: Option<RuntimeKind>,
) {
    let kind_override = start.kind.or(app_kind);
    let target_component = if runtime.components.is_empty() {
        None
    } else {
        Some(0usize)
    };
    if let Some(index) = target_component {
        {
            let component = &mut runtime.components[index];
            if let Some(command) = &start.command {
                component.command = vec!["/bin/sh".into(), "-c".into(), command.clone()];
            }
            if let Some(dir) = &start.working_directory {
                component.working_directory = normalize_relative(dir);
            }
            if let Some(port) = start.port {
                component.port = Some(port);
                upsert_port_env(&mut component.required_env, port);
            }
            if let Some(kind) = kind_override {
                component.kind = kind;
                if kind == RuntimeKind::StaticSite && start.command.is_none() {
                    component.command.clear();
                }
            }
            if let Some(health) = &start.healthcheck {
                component.healthcheck = Some(health.clone());
            }
        }
        // Multi-binary providers expose each binary as a component and keep the
        // top-level command empty. An explicit [start] override selects the
        // primary component; mirror its entrypoint to the top level as well so
        // container image export and single-process runtimes can launch it.
        if runtime.kind == RuntimeKind::MultiService {
            let (command, working_directory, port, required_env, healthcheck) = {
                let component = &runtime.components[index];
                (
                    component.command.clone(),
                    component.working_directory.clone(),
                    component.port,
                    component.required_env.clone(),
                    component.healthcheck.clone(),
                )
            };
            runtime.command = command;
            runtime.working_directory = working_directory;
            runtime.port = port;
            runtime.required_env = required_env;
            runtime.healthcheck = healthcheck;
        }
        return;
    }
    if let Some(command) = &start.command {
        runtime.command = vec!["/bin/sh".into(), "-c".into(), command.clone()];
    }
    if let Some(dir) = &start.working_directory {
        runtime.working_directory = normalize_relative(dir);
    }
    if let Some(port) = start.port {
        runtime.port = Some(port);
        upsert_port_env(&mut runtime.required_env, port);
    }
    if let Some(kind) = kind_override {
        runtime.kind = kind;
        if matches!(kind, RuntimeKind::StaticSite | RuntimeKind::Library) && start.command.is_none()
        {
            runtime.command.clear();
        }
    }
    if let Some(health) = &start.healthcheck {
        runtime.healthcheck = Some(health.clone());
    }
}

fn upsert_port_env(required: &mut Vec<EnvRequirement>, port: u16) {
    if let Some(existing) = required.iter_mut().find(|env| env.name == "PORT") {
        existing.default = Some(port.to_string());
    } else {
        required.push(EnvRequirement::optional(
            "PORT",
            Some(&port.to_string()),
            "TCP port the application should listen on",
        ));
    }
}

fn ensure_artifact_outputs(plan: &mut BuildPlan, source_files: &[String]) {
    let mut needed: Vec<String> = cacheable_artifact_paths(&ArtifactDraft {
        include: plan.artifact.include.clone(),
        exclude: plan.artifact.exclude.clone(),
        auto_discover: plan.artifact.auto_discover,
    })
    .into_iter()
    .filter(|path| path != ".")
    // Paths already present in the source snapshot are inputs baked into the
    // artifact, not outputs produced by a stage. Declaring them as outputs
    // would corrupt write-set concurrency and hide source modifications.
    .filter(|path| {
        !source_files
            .iter()
            .any(|file| file == path || file.starts_with(&format!("{path}/")))
    })
    .collect();
    needed.retain(|path| {
        !plan.stages.iter().any(|stage| {
            stage.outputs.iter().any(|out| {
                path == out
                    || path.starts_with(&format!("{out}/"))
                    || out.starts_with(&format!("{path}/"))
            })
        })
    });
    if needed.is_empty() {
        return;
    }
    // Attribute each generated artifact path to the build/finalize stage whose
    // working directory owns it (deepest matching root), instead of dumping
    // every multi-service path onto the last stage.
    for path in needed {
        let best_index = plan
            .stages
            .iter()
            .enumerate()
            .filter(|(_, stage)| matches!(stage.kind, StageKind::Build | StageKind::Finalize))
            .filter(|(_, stage)| {
                let wd = stage
                    .working_directory
                    .trim_start_matches("./")
                    .trim_end_matches('/');
                wd == "."
                    || path == wd
                    || path.starts_with(&format!("{wd}/"))
                    || wd.starts_with(&format!("{path}/"))
            })
            .max_by_key(|(index, stage)| {
                let depth = if stage.working_directory == "." {
                    0
                } else {
                    stage.working_directory.matches('/').count() + 1
                };
                (depth, *index)
            })
            .map(|(index, _)| index)
            .or_else(|| {
                plan.stages
                    .iter()
                    .rposition(|stage| matches!(stage.kind, StageKind::Build | StageKind::Finalize))
            });
        if let Some(index) = best_index {
            add_stage_outputs(&mut plan.stages[index], &[path]);
        }
    }
}

fn add_draft_outputs(stage: &mut StageDraft, paths: &[String]) {
    for path in paths {
        if !stage.outputs.contains(path) {
            stage.outputs.push(path.clone());
        }
        if !stage.cache.paths.contains(path) {
            stage.cache.paths.push(path.clone());
        }
    }
}

fn add_stage_outputs(stage: &mut Stage, paths: &[String]) {
    for path in paths {
        if !stage.outputs.contains(path) {
            stage.outputs.push(path.clone());
        }
        if !stage.cache.paths.contains(path) {
            stage.cache.paths.push(path.clone());
        }
    }
}

/// Plan a build without executing anything.
fn auto_networked_policy(
    policy_set: &PolicySet,
    config: Option<&RepoConfig>,
    request: &BuildRequest,
    effective: &EffectivePolicy,
) -> Result<Option<EffectivePolicy>> {
    if request.security_profile.is_some()
        || request.offline
        || request
            .network_override
            .as_ref()
            .is_some_and(|network| network.denies())
        || !effective.allow_networked_builds
        || !effective
            .allowed_profiles
            .contains(&SecurityProfile::Networked)
    {
        return Ok(None);
    }
    let repo_pins_hardened = config
        .and_then(|config| config.security.as_ref())
        .and_then(|security| security.profile)
        == Some(SecurityProfile::Hardened);
    if repo_pins_hardened {
        return Ok(None);
    }
    let mut networked_request = PolicyRequest::from(request);
    networked_request.cli_profile = Some(SecurityProfile::Networked);
    let networked = policy_set.evaluate(config, &networked_request)?;
    if networked.network.denies() {
        return Ok(None);
    }
    Ok(Some(networked))
}

/// Plan a build without executing anything.
pub fn plan_build(request: &BuildRequest) -> Result<PlannedBuild> {
    validate_build_request(request)?;
    let source_dir = fs::canonicalize(&request.source_dir).map_err(|e| {
        LingoPackError::InvalidInput(format!(
            "cannot resolve source directory {}: {e}",
            request.source_dir.display()
        ))
    })?;
    let metadata = fs::metadata(&source_dir)?;
    if !metadata.is_dir() {
        return Err(LingoPackError::InvalidInput(format!(
            "{} is not a directory",
            source_dir.display()
        )));
    }
    let config = RepoConfig::load_from_dir(&source_dir)?;
    let mut policy_set = PolicySet::load(
        request.platform_policy_path.as_deref(),
        request.organization_policy_path.as_deref(),
        request.project_policy_path.as_deref(),
    )?;
    if request.operator_bare_metal_authorized {
        policy_set = policy_set.with_operator_bare_metal_authorization();
    }
    let policy_request = PolicyRequest::from(request);
    let effective = policy_set.evaluate(config.as_ref(), &policy_request)?;

    let host_os = host_platform();
    let host_arch = host_architecture();
    let target_os = request
        .platform
        .clone()
        .map(|p| normalize_os(&p))
        .unwrap_or_else(|| host_os.clone());
    let target_arch = request
        .architecture
        .clone()
        .map(|a| normalize_arch(&a))
        .unwrap_or_else(|| host_arch.clone());
    if target_os != host_os || target_arch != host_arch {
        return Err(LingoPackError::Unsupported(format!(
            "cross-target execution for {target_os}/{target_arch} on {host_os}/{host_arch} is not available in this release; use a native worker or matching emulation/cross-toolchain capability"
        )));
    }

    let inspection = inspect_source(&source_dir)?;
    let ctx = RepoContext {
        root: &source_dir,
        files: &inspection.files,
    };
    let app_name = if let Some(name) = &request.name {
        name.clone()
    } else if let Some(name) = config.as_ref().and_then(|c| c.application.name.clone()) {
        name
    } else {
        sanitize_app_name(
            source_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app"),
        )
    };
    lingopack_core::ids::validate_app_name(&app_name)?;

    let configured_toolchain = config.as_ref().and_then(|c| c.toolchain.as_ref());
    let custom_toolchain_id = configured_toolchain.and_then(|t| t.id.clone());
    let configured_provider = configured_toolchain.and_then(|t| t.provider.clone());
    let configured_build_command = config
        .as_ref()
        .and_then(|c| c.build.as_ref())
        .and_then(|b| b.command.clone());

    let mut used_detections: Vec<Detection> = if custom_toolchain_id.is_some() {
        Vec::new()
    } else {
        inspection.detections.clone()
    };
    if let Some(provider) = &configured_provider {
        used_detections.retain(|d| d.provider_id == *provider);
        if used_detections.is_empty() {
            return Err(LingoPackError::Config(format!("toolchain.provider '{provider}' was configured, but automatic detection found no matching project at the repository root")));
        }
    }
    let custom_build_command = custom_toolchain_id.is_some()
        || (configured_build_command.is_some() && used_detections.is_empty());
    if used_detections.is_empty() && !custom_build_command {
        return Err(LingoPackError::Unsupported(
            "no supported application was detected. Add a lingopack.toml with [build] command for a custom build, or commit a recognised project manifest".into(),
        ));
    }
    if let Some(toolchain) = configured_toolchain {
        if toolchain.provider.is_some()
            && (toolchain.archive_url.is_some() || toolchain.archive_sha256.is_some())
        {
            return Err(LingoPackError::Config("toolchain.provider cannot be combined with archive_url/archive_sha256; use toolchain.id for verified bundles".into()));
        }
    }

    let global_root_for = |root: &str| ctx.global(root, ".");
    let mut built: Vec<BuiltPlan> = Vec::new();
    let mut detections: Vec<DetectionRecord> = Vec::new();
    let mut providers: Vec<ProviderRef> = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();
    let mut artifact = ArtifactDraft::default();
    let mut toolchain_sources: Vec<ToolchainSource> = Vec::new();

    let mut synthetic_custom = false;
    if !custom_build_command {
        for detection in &used_detections {
            let Some(provider) = provider_by_id(&detection.provider_id) else {
                return Err(LingoPackError::InvalidPlan(format!(
                    "detection references unknown provider '{}'",
                    detection.provider_id
                )));
            };
            let mut pp = provider.plan(&ctx, detection).map_err(|e| {
                LingoPackError::InvalidPlan(format!(
                    "provider '{}' failed to plan: {e}",
                    detection.provider_id
                ))
            })?;
            pp.provider_id = detection.provider_id.clone();
            pp.language = detection.language.clone();
            pp.framework = detection.framework.clone();
            pp.runtime_kind = detection.kind;
            if pp.runtime_kind == RuntimeKind::Unknown {
                pp.runtime_kind = pp.runtime.kind;
            }
            if pp.runtime_kind == RuntimeKind::Unknown {
                pp.runtime_kind = RuntimeKind::Cli;
                pp.runtime.kind = RuntimeKind::Cli;
            }
            let is_primary = built.is_empty();
            if is_primary {
                if let Some(cfg) = config.as_ref() {
                    apply_build_config(
                        &mut pp,
                        cfg,
                        &detection.root,
                        &global_root_for(&detection.root),
                    );
                }
            }
            if let Some(restriction) = config.as_ref().and_then(|c| c.start.as_ref()) {
                let _ = restriction;
            }
            validate_provider_plan(&pp).map_err(|e| {
                LingoPackError::InvalidPlan(format!(
                    "provider '{}' produced an invalid plan: {e}",
                    detection.provider_id
                ))
            })?;
            built.push(BuiltPlan {
                detection: detection.clone(),
                provider_id: detection.provider_id.clone(),
                provider_version: provider.version().to_string(),
                plan: pp,
            });
        }
    } else {
        synthetic_custom = true;
        // Custom toolchain/custom build: stages come from repository configuration.
        let toolchain = configured_toolchain;
        let root = ".";
        let global_root = ".";
        let base_artifact = ArtifactDraft {
            include: Vec::new(),
            exclude: Vec::new(),
            auto_discover: true,
        };
        let mut artifact_override = base_artifact;
        if let Some(artifacts) = config.as_ref().and_then(|c| c.artifacts.as_ref()) {
            apply_artifacts_config(&mut artifact_override, artifacts);
        }
        if artifacts_unset(&artifact_override) {
            if let Some(dir) = config
                .as_ref()
                .and_then(|c| c.build.as_ref())
                .and_then(|b| b.output_directory.as_ref())
            {
                artifact_override.include = vec![normalize_relative(dir)];
                artifact_override.auto_discover = false;
            }
        }
        let build = config.as_ref().and_then(|c| c.build.as_ref());
        let install_cmd = build.and_then(|b| b.install_command.clone());
        let build_cmd = configured_build_command.clone().ok_or_else(|| {
            LingoPackError::Config(
                "custom toolchain/build requires [build] command in lingopack.toml".into(),
            )
        })?;
        let mut custom_plan = ProviderPlan {
            provider_id: "custom".into(),
            language: "Custom".into(),
            framework: None,
            runtime_kind: RuntimeKind::Cli,
            stages: Vec::new(),
            artifact: artifact_override,
            runtime: lingopack_core::model::RuntimeDraft::default(),
            toolchains: Vec::new(),
            package_manager: None,
            build_system: Some("custom".into()),
            environment: BTreeMap::new(),
            output_directory: None,
            cache_paths: Vec::new(),
            container_image: None,
        };
        let mut custom_deps = Vec::new();
        if let Some(install) = &install_cmd {
            let mut stage = StageDraft::new(
                "install",
                StageKind::Install,
                vec![CommandDraft::shell(install)],
            );
            stage.working_directory = build
                .and_then(|b| b.working_directory.as_deref())
                .map(normalize_relative)
                .unwrap_or_else(|| root.into());
            stage.inputs = vec![global_root.into()];
            stage
                .environment
                .extend(build.map(|b| b.environment.clone()).unwrap_or_default());
            if let Some(tc) = toolchain {
                stage
                    .environment
                    .extend(tc.environment.clone().unwrap_or_default());
            }
            stage.network = StageNetwork::Registries;
            stage.cache.enabled = false;
            custom_plan.stages.push(stage);
            custom_deps.push("install".into());
        }
        let mut build_stage = StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::shell(&build_cmd)],
        );
        build_stage.working_directory = build
            .and_then(|b| b.working_directory.as_deref())
            .map(normalize_relative)
            .unwrap_or_else(|| root.into());
        build_stage.inputs = vec![global_root.into()];
        build_stage.depends_on = custom_deps;
        build_stage
            .environment
            .extend(build.map(|b| b.environment.clone()).unwrap_or_default());
        if let Some(tc) = toolchain {
            build_stage
                .environment
                .extend(tc.environment.clone().unwrap_or_default());
        }
        let cache_paths = cacheable_artifact_paths(&custom_plan.artifact);
        if !cache_paths.is_empty() {
            build_stage.outputs = cache_paths.clone();
            build_stage.cache.paths = cache_paths;
            build_stage.cache.enabled = true;
        } else {
            build_stage.cache.enabled = false;
        }
        custom_plan.stages.push(build_stage);
        custom_plan.cache_paths = custom_plan
            .stages
            .iter()
            .flat_map(|s| s.cache.paths.clone())
            .collect();
        // Runtime contract.
        let start = config.as_ref().and_then(|c| c.start.as_ref());
        let app_kind = config.as_ref().and_then(|c| c.application.kind);
        let kind = start
            .and_then(|s| s.kind)
            .or(app_kind)
            .unwrap_or(RuntimeKind::Cli);
        let mut runtime = lingopack_core::model::RuntimeDraft {
            kind,
            command: Vec::new(),
            working_directory: start
                .and_then(|s| s.working_directory.clone())
                .map(|d| normalize_relative(&d))
                .unwrap_or_else(|| ".".into()),
            port: start.and_then(|s| s.port),
            required_env: Vec::new(),
            healthcheck: start.and_then(|s| s.healthcheck.clone()),
            architectures: Vec::new(),
            components: Vec::new(),
        };
        if let Some(command) = start.and_then(|s| s.command.clone()) {
            runtime.command = vec!["/bin/sh".into(), "-c".into(), command];
        } else if !matches!(kind, RuntimeKind::StaticSite | RuntimeKind::Library) {
            runtime.command = vec!["./${ARTIFACT}".into()];
        }
        if let Some(port) = runtime.port {
            runtime.required_env.push(EnvRequirement::optional(
                "PORT",
                Some(&port.to_string()),
                "TCP port the application should listen on",
            ));
        }
        custom_plan.runtime = runtime;
        custom_plan.runtime_kind = kind;
        custom_plan.output_directory = custom_plan.artifact.include.first().cloned();
        let synthetic_detection = Detection {
            provider_id: if toolchain.and_then(|t| t.id.as_ref()).is_some() {
                "custom-toolchain".into()
            } else {
                "custom-build".into()
            },
            language: if toolchain.and_then(|t| t.id.as_ref()).is_some() {
                "Custom toolchain".into()
            } else {
                "Custom build".into()
            },
            ecosystem: "configuration".into(),
            framework: None,
            package_manager: None,
            build_system: Some("custom".into()),
            kind,
            confidence: 0.99,
            root: ".".into(),
            evidence: vec!["lingopack.toml defines an explicit [build] command".into()],
            toolchains: Vec::new(),
            metadata: BTreeMap::new(),
        };
        validate_provider_plan(&custom_plan)?;
        built.push(BuiltPlan {
            detection: synthetic_detection.clone(),
            provider_id: synthetic_detection.provider_id.clone(),
            provider_version: "1.0.0".into(),
            plan: custom_plan,
        });
        // Keep repository detections as supporting evidence for custom builds.
        for detection in &inspection.detections {
            if !detections.iter().any(|d| {
                d.provider_id == detection.provider_id
                    && d.language == detection.language
                    && d.root == detection.root
            }) {
                detections.push(detection_record(detection));
            }
        }
        detections.push(detection_record(&synthetic_detection));
        providers.push(ProviderRef {
            id: synthetic_detection.provider_id.clone(),
            api_version: PROVIDER_API_VERSION,
            version: "1.0.0".into(),
            language: synthetic_detection.language.clone(),
            framework: None,
            container_image: None,
        });
    }

    // Dependency install and package-manager stages legitimately need registry
    // access (pip, npm, cargo, go, pnpm/yarn package-manager provisioning, ...). When the plan
    // requires network and the operator did not explicitly pin a profile, apply
    // the networked profile transparently if policy permits it. Explicit
    // --security-profile hardened, repository-pinned hardened, --offline,
    // --network deny and policies that forbid networked builds still fail closed.
    let requires_network = built
        .iter()
        .flat_map(|item| item.plan.stages.iter())
        .any(|stage| stage.network.requires_network());
    let mut effective = if requires_network && effective.network.denies() {
        match auto_networked_policy(&policy_set, config.as_ref(), request, &effective)? {
            Some(networked) => networked,
            None => effective,
        }
    } else {
        effective
    };
    // Request-level resource overrides may raise limits up to the evaluated
    // policy caps, or lower them, but never bypass platform/org caps. Apply
    // them after any auto-networked policy re-evaluation so CLI flags survive.
    if let Some(cpu) = request.resource_cpu {
        let millis = (cpu * 1000.0).round() as u32;
        effective.resources.cpu_millis = millis.min(effective.caps.cpu_millis);
    }
    if let Some(memory) = &request.resource_memory {
        effective.resources.memory_mib = parse_size_mib(memory)?.min(effective.caps.memory_mib);
    }
    if let Some(pids) = request.resource_pids_limit {
        effective.resources.pids_limit = pids.min(effective.caps.pids_limit);
    }
    if let Some(disk) = &request.resource_disk {
        effective.resources.disk_mib = parse_size_mib(disk)?.min(effective.caps.disk_mib);
    }
    effective.resources = effective.resources.tighten(&effective.caps);
    effective.resources.validate()?;

    let multiple = built.len() > 1;
    let unique_roots: BTreeSet<String> = built.iter().map(|b| b.detection.root.clone()).collect();
    let multi_service = multiple && unique_roots.len() > 1;
    let single_root = if unique_roots.len() == 1 {
        unique_roots
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| ".".into())
    } else {
        ".".into()
    };

    if !synthetic_custom {
        for detection in &used_detections {
            if !detections.iter().any(|d| {
                d.provider_id == detection.provider_id
                    && d.language == detection.language
                    && d.root == detection.root
            }) {
                detections.push(detection_record(detection));
            }
        }
        for detection in supporting_detections(&inspection) {
            if !detections
                .iter()
                .any(|d| d.language.eq_ignore_ascii_case(&detection.language))
                && detection.root == "."
            {
                detections.push(detection_record(&detection));
            }
        }
    } else {
        for detection in supporting_detections(&inspection) {
            if !detections
                .iter()
                .any(|d| d.language.eq_ignore_ascii_case(&detection.language))
            {
                detections.push(detection_record(&detection));
            }
        }
    }

    // Namespace stage IDs when more than one provider plan is merged.
    let mut used_prefixes: BTreeSet<String> = BTreeSet::new();
    for (index, item) in built.iter().enumerate() {
        if !synthetic_custom {
            providers.push(ProviderRef {
                id: item.provider_id.clone(),
                api_version: PROVIDER_API_VERSION,
                version: item.provider_version.clone(),
                language: item.plan.language.clone(),
                framework: item.plan.framework.clone(),
                container_image: item.plan.container_image.clone(),
            });
        }
        let prefix = if multiple {
            let mut base = sanitize_stage_slug(&format!(
                "{}-{}",
                item.provider_id,
                if item.detection.root == "." {
                    "root".into()
                } else {
                    item.detection.root.replace('/', "-")
                }
            ));
            while used_prefixes.contains(&base) {
                base = format!("{base}-{index}");
            }
            used_prefixes.insert(base.clone());
            Some(base)
        } else {
            None
        };
        for stage_draft in &item.plan.stages {
            let mut stage = to_ir_stage(
                stage_draft,
                prefix.as_deref(),
                effective.resources.timeout_secs,
                effective.resources.timeout_secs,
            );
            if item.provider_id == "node" {
                apply_node_heap_default(
                    &mut stage,
                    effective.resources.memory_mib,
                    effective.resources.cpu_millis,
                );
            }
            stages.push(stage);
        }
        if multiple {
            artifact
                .include
                .extend(item.plan.artifact.include.iter().cloned());
            artifact
                .exclude
                .extend(item.plan.artifact.exclude.iter().cloned());
            artifact.auto_discover |= item.plan.artifact.auto_discover;
        } else {
            artifact = item.plan.artifact.clone();
        }
        toolchain_sources.extend(item.plan.toolchains.iter().map(|req| {
            (
                req.id.clone(),
                req.version.clone().unwrap_or_default(),
                None,
                req.kind,
                req.executables.clone(),
            )
        }));
    }
    // Request-level `--env` values take precedence over provider defaults and
    // `[build.environment]` so operators can override retry/concurrency knobs
    // without editing the repository configuration.
    for stage in &mut stages {
        for (key, value) in &request.environment {
            stage.environment.insert(key.clone(), value.clone());
        }
    }
    if !synthetic_custom {
        artifact = artifact_after_config(&artifact, config.as_ref(), &single_root);
    }

    // Toolchain refs.
    let mut toolchain_map: BTreeMap<String, ToolchainRef> = BTreeMap::new();
    for item in &built {
        for requirement in &item.plan.toolchains {
            add_toolchain_requirement(&mut toolchain_map, requirement)?;
        }
    }
    if let Some(toolchain) = configured_toolchain {
        if let Some(id) = &toolchain.id {
            let version = toolchain.version.clone().unwrap_or_else(|| "custom".into());
            let bundle = toolchain.archive_url.is_some();
            let digest = match &toolchain.archive_sha256 {
                Some(sha) => Some(Digest::from_hex(sha).map_err(|_| {
                    LingoPackError::Config("invalid toolchain.archive_sha256".into())
                })?),
                None => None,
            };
            let executables = toolchain
                .executables
                .clone()
                .filter(|e| !e.is_empty())
                .or_else(|| {
                    toolchain
                        .compiler
                        .as_ref()
                        .and_then(|c| c.command.clone())
                        .map(|c| vec![c])
                })
                .unwrap_or_default();
            toolchain_map.insert(
                id.clone(),
                ToolchainRef {
                    id: id.clone(),
                    version,
                    kind: if bundle {
                        ToolchainKind::VerifiedBundle
                    } else {
                        ToolchainKind::CustomLocal
                    },
                    digest: None,
                    executables,
                    archive_url: toolchain.archive_url.clone(),
                    archive_sha256: digest,
                    environment: toolchain.environment.clone().unwrap_or_default(),
                },
            );
        } else if let Some(provider) = &toolchain.provider {
            if let Some(version) = &toolchain.version {
                let matching: Vec<String> = toolchain_map
                    .keys()
                    .filter(|id| *id == provider || id.starts_with(&format!("{provider}-")))
                    .cloned()
                    .collect();
                if matching.is_empty() {
                    return Err(LingoPackError::Config(format!("toolchain.version was configured for provider '{provider}', but the selected plan has no matching toolchain requirement")));
                }
                for id in matching {
                    if let Some(entry) = toolchain_map.get_mut(&id) {
                        entry.version = version.clone();
                    }
                }
            }
            if let Some(environment) = &toolchain.environment {
                for entry in toolchain_map.values_mut() {
                    for (k, v) in environment {
                        entry.environment.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }
    let _ = toolchain_sources;
    let toolchains: Vec<ToolchainRef> = toolchain_map.into_values().collect();

    // Runtime: single application or multi-service components.
    let mut runtime: RuntimeSpec;
    if multi_service {
        let mut components = Vec::new();
        let mut names = BTreeSet::new();
        for item in &built {
            let r = &item.plan.runtime;
            let kind = if r.kind == RuntimeKind::Unknown {
                item.plan.runtime_kind
            } else {
                r.kind
            };
            if kind == RuntimeKind::Library || kind == RuntimeKind::Unknown {
                continue;
            }
            let base_name = if item.detection.root == "." {
                app_name.clone()
            } else {
                sanitize_app_name(item.detection.root.rsplit('/').next().unwrap_or("service"))
            };
            let mut name = base_name.clone();
            let mut suffix = 2;
            while !names.insert(name.clone()) {
                name = format!("{base_name}-{suffix}");
                suffix += 1;
            }
            components.push(RuntimeComponentSpec {
                name,
                kind,
                command: r.command.clone(),
                working_directory: normalize_relative(&r.working_directory),
                port: r.port,
                required_env: r.required_env.clone(),
                healthcheck: r.healthcheck.clone(),
            });
        }
        if components.is_empty() {
            runtime = RuntimeSpec {
                kind: RuntimeKind::Library,
                command: Vec::new(),
                working_directory: ".".into(),
                port: None,
                required_env: Vec::new(),
                healthcheck: None,
                architectures: Vec::new(),
                components: Vec::new(),
                startup_timeout_secs: 60,
                shutdown_grace_secs: 10,
            };
        } else {
            runtime = RuntimeSpec {
                kind: RuntimeKind::MultiService,
                command: Vec::new(),
                working_directory: ".".into(),
                port: None,
                required_env: Vec::new(),
                healthcheck: None,
                architectures: Vec::new(),
                components,
                startup_timeout_secs: 60,
                shutdown_grace_secs: 10,
            };
        }
    } else {
        let primary = &built[0].plan.runtime;
        let components: Vec<lingopack_ir::RuntimeComponentSpec> = primary
            .components
            .iter()
            .map(|c| lingopack_ir::RuntimeComponentSpec {
                name: c.name.clone(),
                kind: c.kind,
                command: c.command.clone(),
                working_directory: normalize_relative(&c.working_directory),
                port: c.port,
                required_env: c.required_env.clone(),
                healthcheck: c.healthcheck.clone(),
            })
            .collect();
        let multi_binaries =
            built[0].plan.runtime_kind == RuntimeKind::MultiService || !components.is_empty();
        runtime = RuntimeSpec {
            kind: if multi_binaries {
                RuntimeKind::MultiService
            } else {
                built[0].plan.runtime_kind
            },
            command: primary.command.clone(),
            working_directory: normalize_relative(&primary.working_directory),
            port: primary.port,
            required_env: primary.required_env.clone(),
            healthcheck: primary.healthcheck.clone(),
            architectures: Vec::new(),
            components,
            startup_timeout_secs: 60,
            shutdown_grace_secs: 10,
        };
        if runtime.kind == RuntimeKind::Unknown {
            runtime.kind = primary.kind;
        }
    }

    if let Some(start) = config.as_ref().and_then(|c| c.start.as_ref()) {
        let app_kind = config.as_ref().and_then(|c| c.application.kind);
        apply_start_config(&mut runtime, start, app_kind);
    } else if !multi_service {
        if let Some(kind) = config.as_ref().and_then(|c| c.application.kind) {
            runtime.kind = kind;
        }
    }
    runtime.architectures = vec![target_arch.clone()];
    for component in &mut runtime.components {
        if component.working_directory.is_empty() {
            component.working_directory = ".".into();
        }
    }
    if runtime.kind == RuntimeKind::Unknown {
        runtime.kind = RuntimeKind::Cli;
    }
    if runtime.working_directory.is_empty() {
        runtime.working_directory = ".".into();
    }

    // Artifacts and formats.
    artifact.include.sort();
    artifact.include.dedup();
    artifact.exclude.sort();
    artifact.exclude.dedup();
    if artifact.include.is_empty() && !artifact.auto_discover {
        artifact.auto_discover = true;
    }
    let formats = config
        .as_ref()
        .and_then(|c| c.artifacts.as_ref())
        .and_then(|a| a.formats.clone())
        .filter(|f| !f.is_empty())
        .unwrap_or_else(|| {
            if request.artifact_formats.is_empty() {
                vec!["directory".into()]
            } else {
                request.artifact_formats.clone()
            }
        });
    let artifact_spec = ArtifactSpec {
        include: artifact.include.clone(),
        exclude: artifact.exclude.clone(),
        auto_discover: artifact.auto_discover,
        formats,
    };

    let kind = if multi_service && runtime.components.is_empty() {
        RuntimeKind::Library
    } else if multi_service {
        RuntimeKind::MultiService
    } else {
        runtime.kind
    };
    let primary_detection = built.first().map(|b| &b.detection);
    let application = ApplicationSpec {
        name: app_name.clone(),
        version: config.as_ref().and_then(|c| c.application.version.clone()),
        kind,
        framework: primary_detection.and_then(|d| d.framework.clone()),
        package_manager: primary_detection.and_then(|d| d.package_manager.clone()),
        build_system: primary_detection.and_then(|d| d.build_system.clone()),
        root: if multi_service {
            ".".into()
        } else {
            single_root.clone()
        },
    };

    let filesystem_restrictions = match effective.backend {
        BackendKind::BareMetal => vec![
            "dedicated unprivileged workspace",
            "no root or ambient capabilities",
            "network denied",
            "rlimits enforced",
        ],
        _ => vec![
            "workspace-only writable filesystem",
            "read-only system libraries",
            "no host PID/device namespace",
            "no container runtime socket",
            "private temporary directory",
            "non-root user",
            "no-new-privileges",
        ],
    }
    .into_iter()
    .map(str::to_string)
    .collect();

    let mut plan = BuildPlan {
        schema_version: BUILD_PLAN_VERSION,
        target: TargetSpec {
            platform: target_os,
            architecture: target_arch,
        },
        application,
        source: SourceSnapshot {
            tree_digest: inspection.source.tree_digest,
            revision: read_git_revision(&source_dir),
            file_count: inspection.source.file_count,
            total_bytes: inspection.source.total_bytes,
            kind: "directory".into(),
        },
        detections,
        toolchains,
        providers,
        stages,
        artifact: artifact_spec,
        runtime,
        environment: {
            let mut env = BTreeMap::new();
            for item in &built {
                env.extend(item.plan.environment.clone());
            }
            for (key, value) in &request.environment {
                env.insert(key.clone(), value.clone());
            }
            env.insert("LINGOPACK_APP_NAME".into(), app_name.clone());
            env
        },
        resources: effective.resources.clone(),
        cache: CacheSpec {
            enabled: true,
            isolation: "tenant".into(),
            strategy: "content-addressed".into(),
            reuse_allowed: effective.cache_reuse_allowed,
            max_size_mb: effective.cache_max_size_mb,
            scope: effective.cache_scope.clone(),
            trust_domain: effective.trust_domain.clone(),
        },
        security: SecuritySpec {
            profile: effective.profile,
            backend: effective.backend,
            network: effective.network.clone(),
            filesystem_restrictions,
            resources: effective.resources.clone(),
            secrets: SecretsSpec::default(),
            cache_isolation_enforced: true,
            artifact_verification_required: true,
            no_new_privileges: true,
            non_root_required: true,
            policy_version: effective.policy_version,
        },
        provenance: ProvenanceSpec {
            enabled: true,
            format: "in-toto-statement/v1".into(),
            sbom_formats: vec!["spdx-json".into(), "cyclonedx-json".into()],
            independent_verification: true,
            require_signature: effective.require_signatures,
        },
        reproducibility: ReproducibilitySpec {
            enabled: request.reproducible,
            normalized_timestamps: request.reproducible,
            controlled_environment: request.reproducible,
            locked_dependencies_required: request.reproducible,
            limitations: if request.reproducible {
                vec!["reproducibility depends on identical host/toolchain binaries and pinned dependency content; compiler and filesystem differences are reported by verify-reproducibility".into()]
            } else {
                Vec::new()
            },
        },
        generator: GeneratorInfo::default(),
    };
    ensure_artifact_outputs(&mut plan, &inspection.files);
    // Validate before canonicalization so the error points at the offending stage.
    plan.validate()?;
    plan.canonicalize()?;
    plan.validate_for_workspace(&source_dir)?;
    Ok(PlannedBuild {
        plan,
        policy: effective,
        repo_config: config,
        inspection,
    })
}

fn artifacts_unset(artifact: &ArtifactDraft) -> bool {
    artifact.include.is_empty() && artifact.auto_discover
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::model::NetworkPolicy;
    use std::fs;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[test]
    fn plans_static_site_without_configuration() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "index.html", "<h1>Hello</h1>");
        write(dir.path(), "style.css", "h1{color:blue}");
        let request = BuildRequest::new(dir.path());
        let planned = plan_build(&request).unwrap();
        assert_eq!(planned.plan.runtime.kind, RuntimeKind::StaticSite);
        assert!(planned
            .plan
            .stages
            .iter()
            .any(|s| s.kind == StageKind::Build));
        assert_eq!(
            planned.plan.application.name,
            sanitize_app_name(dir.path().file_name().unwrap().to_str().unwrap())
        );
        assert!(planned.plan.validate().is_ok());
        assert_eq!(
            planned.plan.source.tree_digest,
            planned.inspection.source.tree_digest
        );
    }

    #[test]
    fn plans_python_cli_and_respects_hardened_network() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.py", "print('hello')\n");
        let request = BuildRequest::new(dir.path());
        let planned = plan_build(&request).unwrap();
        assert_eq!(planned.plan.runtime.kind, RuntimeKind::Cli);
        assert_eq!(
            planned.plan.security.profile,
            lingopack_core::model::SecurityProfile::Hardened
        );
        assert_eq!(planned.plan.security.network, NetworkPolicy::Deny);
        assert!(planned.plan.cache.isolation == "tenant");
        assert!(planned.plan.validate().is_ok());
    }

    #[test]
    fn dependency_install_auto_selects_networked_profile() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "requirements.txt", "six==1.17.0\n");
        write(dir.path(), "main.py", "print('hello')\n");
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        assert_eq!(
            planned.plan.security.profile,
            lingopack_core::model::SecurityProfile::Networked
        );
        assert_eq!(planned.plan.security.network, NetworkPolicy::Allow);
        assert!(planned
            .plan
            .stages
            .iter()
            .any(|stage| stage.requires_network()));
    }

    #[test]
    fn explicit_hardened_profile_keeps_network_stages_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "requirements.txt", "six==1.17.0\n");
        write(dir.path(), "main.py", "print('hello')\n");
        let mut request = BuildRequest::new(dir.path());
        request.security_profile = Some(lingopack_core::model::SecurityProfile::Hardened);
        let planned = plan_build(&request).unwrap();
        assert_eq!(
            planned.plan.security.profile,
            lingopack_core::model::SecurityProfile::Hardened
        );
        assert_eq!(planned.plan.security.network, NetworkPolicy::Deny);
        assert!(planned
            .plan
            .stages
            .iter()
            .any(|stage| stage.requires_network()));
    }

    #[test]
    fn repository_pinned_hardened_profile_blocks_auto_networked() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "requirements.txt", "six==1.17.0\n");
        write(dir.path(), "main.py", "print('hello')\n");
        write(
            dir.path(),
            "lingopack.toml",
            "[security]\nprofile = \"hardened\"\n",
        );
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        assert_eq!(
            planned.plan.security.profile,
            lingopack_core::model::SecurityProfile::Hardened
        );
        assert_eq!(planned.plan.security.network, NetworkPolicy::Deny);
    }

    #[test]
    fn offline_mode_blocks_auto_networked() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "requirements.txt", "six==1.17.0\n");
        write(dir.path(), "main.py", "print('hello')\n");
        let mut request = BuildRequest::new(dir.path());
        request.offline = true;
        let planned = plan_build(&request).unwrap();
        assert_eq!(planned.plan.security.network, NetworkPolicy::Deny);
    }

    #[test]
    fn repository_network_request_cannot_weaken_platform_policy() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.py", "print('hello')\n");
        write(
            dir.path(),
            "lingopack.toml",
            "[security]\nprofile = \"networked\"\nnetwork = \"allow\"\n",
        );
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        assert_eq!(
            planned.plan.security.profile,
            lingopack_core::model::SecurityProfile::Hardened
        );
        assert_eq!(planned.plan.security.network, NetworkPolicy::Deny);
    }

    #[test]
    fn start_config_selects_primary_entrypoint_for_multi_binary_runtime() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(
            dir.path(),
            "src/main.rs",
            "fn main() { println!(\"server\"); }\n",
        );
        write(
            dir.path(),
            "src/bin/helper.rs",
            "fn main() { println!(\"helper\"); }\n",
        );
        write(
            dir.path(),
            "lingopack.toml",
            "[application]\nname = \"demo\"\n[build]\ncommand = \"cargo build --release\"\n[start]\ncommand = \"./.lingopack/target/release/demo\"\nkind = \"server\"\nport = 8080\n",
        );
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        assert_eq!(planned.plan.runtime.kind, RuntimeKind::MultiService);
        assert_eq!(planned.plan.runtime.components.len(), 2);
        assert_eq!(
            planned.plan.runtime.command,
            vec!["/bin/sh", "-c", "./.lingopack/target/release/demo"]
        );
        assert_eq!(planned.plan.runtime.port, Some(8080));
        assert_eq!(
            planned.plan.runtime.components[0].command,
            vec!["/bin/sh", "-c", "./.lingopack/target/release/demo"]
        );
        assert_eq!(planned.plan.runtime.components[0].kind, RuntimeKind::Server);
        assert!(planned.plan.validate().is_ok());
    }

    #[test]
    fn custom_build_configuration_produces_valid_plan() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "hello.txt", "hello");
        write(dir.path(), "lingopack.toml", "[application]\nname = \"custom-app\"\n[build]\ncommand = \"mkdir -p out && printf '#!/bin/sh\\necho ok' > out/run && chmod +x out/run\"\n[artifacts]\ndirectory = \"out\"\n[start]\ncommand = \"out/run\"\nkind = \"cli\"\n");
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        assert_eq!(planned.plan.application.name, "custom-app");
        assert_eq!(planned.plan.stages.len(), 1);
        assert!(planned.plan.stages[0].commands[0].shell.is_some());
        assert!(planned.plan.artifact.include.contains(&"out".to_string()));
        assert_eq!(planned.plan.runtime.kind, RuntimeKind::Cli);
    }

    #[test]
    fn request_environment_and_resource_overrides_are_applied_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "lingopack.toml",
            "[application]\nname = \"env-resource-app\"\n[build]\ncommand = \"mkdir -p out && printf '%s' \\\"$GREETING\\\" > out/app\"\n[artifacts]\ndirectory = \"out\"\n[start]\ncommand = \"out/app\"\nkind = \"cli\"\n",
        );
        let mut request = BuildRequest::new(dir.path());
        request
            .environment
            .insert("GREETING".into(), "hello from env".into());
        request.resource_cpu = Some(2.0);
        request.resource_memory = Some("4GiB".into());
        request.resource_pids_limit = Some(1024);
        request.resource_disk = Some("24GiB".into());
        let planned = plan_build(&request).unwrap();
        assert_eq!(
            planned.plan.environment.get("GREETING").map(String::as_str),
            Some("hello from env")
        );
        assert_eq!(planned.plan.resources.cpu_millis, 2_000);
        assert_eq!(planned.plan.resources.memory_mib, 4_096);
        assert_eq!(planned.plan.resources.pids_limit, 1_024);
        assert_eq!(planned.plan.resources.disk_mib, 24_576);

        // Values above the platform caps are clamped to the cap, never rejected
        // or allowed through above policy.
        let mut capped = BuildRequest::new(dir.path());
        capped.resource_cpu = Some(999.0);
        capped.resource_memory = Some("1024GiB".into());
        capped.resource_pids_limit = Some(1_000_000);
        capped.resource_disk = Some("1024GiB".into());
        let planned = plan_build(&capped).unwrap();
        assert_eq!(planned.plan.resources.cpu_millis, 8_000);
        assert_eq!(planned.plan.resources.memory_mib, 16_384);
        assert_eq!(planned.plan.resources.pids_limit, 4_096);
        assert_eq!(planned.plan.resources.disk_mib, 32_768);
    }

    #[test]
    fn node_dependencies_install_into_isolated_workspace_without_host_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"isolated-node\",\"version\":\"1.0.0\",\"dependencies\":{\"left-pad\":\"1.3.0\"},\"scripts\":{\"build\":\"true\"}}\n",
        );
        write(dir.path(), "index.js", "console.log('hi');\n");
        write(
            dir.path(),
            "node_modules/stale/index.js",
            "stale host tree\n",
        );
        write(dir.path(), ".next/cache/stale", "stale host build\n");
        let mut request = BuildRequest::new(dir.path());
        // Slow defaults must be present and operator --env overrides must win.
        request
            .environment
            .insert("npm_config_fetch_retries".into(), "7".into());
        let planned = plan_build(&request).unwrap();
        let install = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "install")
            .expect("dependency install stage must be planned");
        assert!(install.outputs.iter().any(|path| path == "node_modules"));
        let build = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .expect("build stage must be planned");
        assert!(!build.outputs.iter().any(|path| path == "node_modules"));
        assert!(!build.cache.paths.iter().any(|path| path == "node_modules"));
        assert_eq!(
            build
                .environment
                .get("npm_config_fetch_retry_mintimeout")
                .map(String::as_str),
            Some("1000")
        );
        assert_eq!(
            build
                .environment
                .get("npm_config_fetch_retries")
                .map(String::as_str),
            Some("7")
        );
        assert_eq!(
            build
                .environment
                .get("pnpm_config_fetch_retry_mintimeout")
                .map(String::as_str),
            Some("1000")
        );
        // Host dependency/build directories are not part of the source digest.
        assert_eq!(planned.plan.source.file_count, 2);
        assert!(!planned
            .inspection
            .source
            .entries
            .iter()
            .any(
                |entry| entry.path.starts_with("node_modules/") || entry.path.starts_with(".next/")
            ));
    }

    #[test]
    fn next_telemetry_is_left_to_project_or_user_environment() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"next-telemetry-test\",\"dependencies\":{\"next\":\"16.4.6\"},\"scripts\":{\"build\":\"next build\"}}\n",
        );
        write(
            dir.path(),
            "app/page.tsx",
            "export default function Page() { return null; }\n",
        );
        write(dir.path(), "tsconfig.json", "{}\n");
        let mut request = BuildRequest::new(dir.path());
        request
            .environment
            .insert("NEXT_TELEMETRY_ENABLED".into(), "1".into());
        let planned = plan_build(&request).unwrap();
        assert_eq!(
            planned.plan.application.framework.as_deref(),
            Some("Next.js")
        );
        let build = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .expect("build stage must be planned");
        assert!(!build.environment.contains_key("NEXT_TELEMETRY_DISABLED"));
        assert_eq!(
            build
                .environment
                .get("NEXT_TELEMETRY_ENABLED")
                .map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn node_heap_default_tracks_memory_budget_and_preserves_custom_heap() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            "{\"name\":\"heap-test\",\"dependencies\":{\"next\":\"16.4.6\"},\"scripts\":{\"build\":\"next build\"}}\n",
        );
        write(
            dir.path(),
            "app/page.tsx",
            "export default function Page() { return null; }\n",
        );
        let mut request = BuildRequest::new(dir.path());
        request.resource_memory = Some("2GiB".into());
        request.resource_cpu = Some(2.0);
        let planned = plan_build(&request).unwrap();
        for stage_id in ["install", "build"] {
            let stage = planned
                .plan
                .stages
                .iter()
                .find(|stage| stage.id == stage_id)
                .unwrap();
            assert_eq!(
                stage.environment.get("NODE_OPTIONS").map(String::as_str),
                Some("--max-old-space-size=512"),
                "stage {stage_id}"
            );
            assert_eq!(
                stage
                    .environment
                    .get("CIRCLE_NODE_TOTAL")
                    .map(String::as_str),
                Some("2"),
                "Next.js worker count must follow the effective CPU budget for stage {stage_id}"
            );
        }
        write(
            dir.path(),
            "lingopack.toml",
            "[build.environment]\nNODE_OPTIONS = \"--trace-warnings\"\n",
        );
        request.resource_memory = Some("4GiB".into());
        let planned = plan_build(&request).unwrap();
        let build = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .unwrap();
        assert_eq!(
            build.environment.get("NODE_OPTIONS").map(String::as_str),
            Some("--trace-warnings --max-old-space-size=1024")
        );
        write(
            dir.path(),
            "lingopack.toml",
            "[build.environment]\nNODE_OPTIONS = \"--max-old-space-size=640\"\n",
        );
        let planned = plan_build(&request).unwrap();
        let build = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .unwrap();
        assert_eq!(
            build.environment.get("NODE_OPTIONS").map(String::as_str),
            Some("--max-old-space-size=640")
        );

        request
            .environment
            .insert("NODE_OPTIONS".into(), "--max-old-space-size=2048".into());
        let planned = plan_build(&request).unwrap();
        let build = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .unwrap();
        assert_eq!(
            build.environment.get("NODE_OPTIONS").map(String::as_str),
            Some("--max-old-space-size=2048")
        );
        request
            .environment
            .insert("CIRCLE_NODE_TOTAL".into(), "8".into());
        let planned = plan_build(&request).unwrap();
        let build = planned
            .plan
            .stages
            .iter()
            .find(|stage| stage.id == "build")
            .unwrap();
        assert_eq!(
            build
                .environment
                .get("CIRCLE_NODE_TOTAL")
                .map(String::as_str),
            Some("8"),
            "explicit CIRCLE_NODE_TOTAL overrides the derived worker cap"
        );
    }

    #[test]
    fn custom_toolchain_is_typed_into_verified_bundle() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.example", "example");
        write(dir.path(), "lingopack.toml", "[toolchain]\nid = \"example-language\"\nversion = \"1.0.0\"\narchive_url = \"https://example.invalid/toolchain.tar.gz\"\narchive_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[toolchain.compiler]\ncommand = \"examplec\"\narguments = [\"-O\", \"release\"]\n[build]\ncommand = \"examplec src/main.example -o out/app\"\n[artifacts]\ndirectory = \"out\"\n[start]\ncommand = \"out/app\"\n");
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        let tc = planned
            .plan
            .toolchains
            .iter()
            .find(|t| t.id == "example-language")
            .unwrap();
        assert_eq!(tc.kind, ToolchainKind::VerifiedBundle);
        assert!(tc.archive_sha256.is_some());
        assert_eq!(planned.plan.artifact.include, vec!["out".to_string()]);
    }

    #[test]
    fn remaining_build_system_adapters_plan_or_fail_closed() {
        for (marker, command, expected) in [
            (".buckconfig", "buck2", "buck2"),
            ("pants.toml", "pants", "pants"),
            ("flake.nix", "nix", "nix"),
            ("rush.json", "rush", "rush"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), marker, "{}\n");
            let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
            assert_eq!(
                planned.plan.application.build_system.as_deref(),
                Some(expected)
            );
            let build = planned.plan.stages.last().unwrap();
            assert_eq!(build.commands[0].argv[0], command);
        }
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "Earthfile", "VERSION 0.8\n");
        let error = plan_build(&BuildRequest::new(dir.path())).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Earthly requires access to a container runtime socket"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn maker_only_project_is_orchestrated_as_custom_build_system() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "Makefile", "all:\n\t@mkdir -p out && printf '#!/bin/sh\\necho built' > out/tool && chmod +x out/tool\n.PHONY: all\n");
        let planned = plan_build(&BuildRequest::new(dir.path())).unwrap();
        assert_eq!(
            planned.plan.application.build_system.as_deref(),
            Some("make")
        );
        assert!(planned
            .plan
            .stages
            .iter()
            .any(
                |s| s
                    .commands
                    .iter()
                    .any(|c| c.argv.first().map(String::as_str) == Some("make")
                        || c.shell
                            .as_deref()
                            .is_some_and(|shell| shell.contains("make -j")))
            ));
    }
}
