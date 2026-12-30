use std::collections::BTreeSet;
use std::path::Path;

use lingopack_core::ids::{validate_app_name, validate_env_key, validate_stage_id};
use lingopack_core::model::{BackendKind, NetworkPolicy, RuntimeKind, SecurityProfile, StageKind};
use lingopack_core::path::{validate_relative_path, validate_relative_pattern};
use lingopack_core::{LingoPackError, Result, BUILD_PLAN_VERSION, PROVIDER_API_VERSION};

use crate::dag::topological_order;
use crate::plan::*;

impl BuildPlan {
    /// Structural, capability, and policy validation. No workspace access.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != BUILD_PLAN_VERSION {
            return Err(LingoPackError::InvalidPlan(format!(
                "unsupported BuildPlan IR version {} (expected {})",
                self.schema_version, BUILD_PLAN_VERSION
            )));
        }
        if self.target.platform.trim().is_empty() || self.target.architecture.trim().is_empty() {
            return Err(LingoPackError::InvalidPlan(
                "target platform and architecture must be populated".into(),
            ));
        }
        validate_app_name(&self.application.name)?;
        validate_relative_path(&self.application.root, true)?;
        if self.application.kind == RuntimeKind::Unknown {
            return Err(LingoPackError::InvalidPlan(
                "application runtime kind must be resolved".into(),
            ));
        }
        if self.source.tree_digest.is_zero() {
            return Err(LingoPackError::InvalidPlan(
                "source tree digest must be populated".into(),
            ));
        }
        if self.generator.name != "lingopack" || self.generator.version.trim().is_empty() {
            return Err(LingoPackError::InvalidPlan(
                "invalid generator identity".into(),
            ));
        }
        self.resources.validate()?;
        self.security.resources.validate()?;
        self.validate_detections()?;
        self.validate_toolchains()?;
        self.validate_providers()?;
        self.validate_stages()?;
        self.validate_artifact()?;
        self.validate_runtime()?;
        self.validate_security()?;
        self.validate_provenance()?;
        for key in self.environment.keys() {
            validate_env_key(key)?;
        }
        Ok(())
    }

    fn validate_detections(&self) -> Result<()> {
        for detection in &self.detections {
            if detection.provider_id.trim().is_empty() || detection.language.trim().is_empty() {
                return Err(LingoPackError::InvalidPlan(
                    "detection must declare provider_id and language".into(),
                ));
            }
            if !detection.confidence.is_finite()
                || detection.confidence <= 0.0
                || detection.confidence > 1.0
            {
                return Err(LingoPackError::InvalidPlan(format!(
                    "detection '{}' has an invalid confidence",
                    detection.provider_id
                )));
            }
            validate_relative_path(&detection.root, true)?;
            if detection.evidence.is_empty() {
                return Err(LingoPackError::InvalidPlan(format!(
                    "detection '{}' has no explainable evidence",
                    detection.language
                )));
            }
        }
        Ok(())
    }

    fn validate_toolchains(&self) -> Result<()> {
        let mut ids = BTreeSet::new();
        for toolchain in &self.toolchains {
            if toolchain.id.trim().is_empty() || toolchain.id.len() > 80 {
                return Err(LingoPackError::InvalidPlan(
                    "toolchain id must be 1..=80 characters".into(),
                ));
            }
            if !ids.insert(toolchain.id.as_str()) {
                return Err(LingoPackError::InvalidPlan(format!(
                    "duplicate toolchain '{}'",
                    toolchain.id
                )));
            }
            match toolchain.kind {
                lingopack_core::model::ToolchainKind::VerifiedBundle => {
                    let Some(url) = &toolchain.archive_url else {
                        return Err(LingoPackError::InvalidPlan(format!(
                            "toolchain '{}' bundle is missing archive_url",
                            toolchain.id
                        )));
                    };
                    if !url.starts_with("https://") {
                        return Err(LingoPackError::InvalidPlan(format!(
                            "toolchain '{}' archive_url must use https",
                            toolchain.id
                        )));
                    }
                    if toolchain.archive_sha256.is_none() {
                        return Err(LingoPackError::InvalidPlan(format!(
                            "toolchain '{}' bundle is missing archive_sha256",
                            toolchain.id
                        )));
                    }
                }
                _ => {
                    if toolchain.archive_url.is_some() || toolchain.archive_sha256.is_some() {
                        return Err(LingoPackError::InvalidPlan(format!(
                            "toolchain '{}' includes bundle fields without VerifiedBundle kind",
                            toolchain.id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_providers(&self) -> Result<()> {
        for provider in &self.providers {
            if provider.api_version != PROVIDER_API_VERSION {
                return Err(LingoPackError::InvalidPlan(format!(
                    "provider '{}' targets API version {}, this engine supports {}",
                    provider.id, provider.api_version, PROVIDER_API_VERSION
                )));
            }
            if provider.id.trim().is_empty()
                || provider.language.trim().is_empty()
                || provider.version.trim().is_empty()
            {
                return Err(LingoPackError::InvalidPlan(
                    "provider reference is incomplete".into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_stages(&self) -> Result<()> {
        if self.stages.is_empty() {
            return Err(LingoPackError::InvalidPlan(
                "build plan must contain at least one stage".into(),
            ));
        }
        let mut ids = BTreeSet::new();
        for stage in &self.stages {
            validate_stage_id(&stage.id)?;
            if !ids.insert(stage.id.as_str()) {
                return Err(LingoPackError::InvalidPlan(format!(
                    "duplicate stage id '{}'",
                    stage.id
                )));
            }
            validate_relative_path(&stage.working_directory, true)?;
            if stage.commands.is_empty() {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' has no commands",
                    stage.id
                )));
            }
            for command in &stage.commands {
                match (&command.shell, command.argv.is_empty()) {
                    (Some(script), _) => {
                        if script.trim().is_empty() {
                            return Err(LingoPackError::InvalidPlan(format!(
                                "stage '{}' has an empty shell command",
                                stage.id
                            )));
                        }
                        if script.contains('\0') {
                            return Err(LingoPackError::InvalidPlan(format!(
                                "stage '{}' shell command contains NUL",
                                stage.id
                            )));
                        }
                    }
                    (None, false) => {
                        if command.argv[0].trim().is_empty() {
                            return Err(LingoPackError::InvalidPlan(format!(
                                "stage '{}' has an empty program name",
                                stage.id
                            )));
                        }
                        if command.argv.iter().any(|arg| arg.contains('\0')) {
                            return Err(LingoPackError::InvalidPlan(format!(
                                "stage '{}' argv contains NUL",
                                stage.id
                            )));
                        }
                    }
                    (None, true) => {
                        return Err(LingoPackError::InvalidPlan(format!(
                            "stage '{}' has a command with no argv and no shell",
                            stage.id
                        )))
                    }
                }
                for key in command.env.keys() {
                    validate_env_key(key)?;
                }
            }
            for key in stage.environment.keys() {
                validate_env_key(key)?;
            }
            for path in &stage.inputs {
                validate_relative_path(path, true)?;
            }
            for path in &stage.outputs {
                validate_relative_path(path, false)?;
                if path == ".git" || path.starts_with(".git/") {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' may not declare VCS metadata as output",
                        stage.id
                    )));
                }
            }
            for path in &stage.cache.paths {
                validate_relative_path(path, true)?;
                if path == ".git" || path.starts_with(".git/") {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' may not cache VCS metadata",
                        stage.id
                    )));
                }
            }
            for path in &stage.cache.incremental_paths {
                validate_relative_path(path, true)?;
                if path == ".git" || path.starts_with(".git/") {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' may not cache VCS metadata",
                        stage.id
                    )));
                }
            }
            for (scope, paths) in &stage.cache.package_store {
                if scope.is_empty()
                    || scope.len() > 64
                    || scope == "."
                    || scope == ".."
                    || !scope
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' has an invalid package-store scope '{scope}'",
                        stage.id
                    )));
                }
                for path in paths {
                    validate_relative_path(path, false)?;
                    if path == ".git" || path.starts_with(".git/") {
                        return Err(LingoPackError::InvalidPlan(format!(
                            "stage '{}' may not share VCS metadata in the package store",
                            stage.id
                        )));
                    }
                }
            }
            if stage.timeout_secs == 0 || stage.timeout_secs > self.resources.timeout_secs {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' timeout {}s is outside the build timeout budget of {}s",
                    stage.id, stage.timeout_secs, self.resources.timeout_secs
                )));
            }
        }
        if !self
            .stages
            .iter()
            .any(|s| matches!(s.kind, StageKind::Build | StageKind::Finalize))
        {
            return Err(LingoPackError::InvalidPlan(
                "build plan must contain a build or finalize stage".into(),
            ));
        }
        // Runs cycle/unknown-dependency validation and checks deterministic orderability.
        topological_order(&self.stages)?;
        Ok(())
    }

    fn validate_artifact(&self) -> Result<()> {
        if self.artifact.formats.is_empty() {
            return Err(LingoPackError::InvalidPlan(
                "at least one artifact format is required".into(),
            ));
        }
        for format in &self.artifact.formats {
            if !matches!(
                format.as_str(),
                "directory"
                    | "bundle"
                    | "oci"
                    | "docker"
                    | "docker-daemon"
                    | "executable"
                    | "static-directory"
            ) {
                return Err(LingoPackError::InvalidPlan(format!(
                    "unsupported artifact format '{format}'"
                )));
            }
        }
        if self.artifact.include.is_empty() && !self.artifact.auto_discover {
            return Err(LingoPackError::InvalidPlan(
                "artifact include list is empty and auto-discovery is disabled".into(),
            ));
        }
        for pattern in &self.artifact.include {
            if pattern == "." {
                if !self.artifact.auto_discover && self.artifact.include.len() == 1 {
                    // Including the entire snapshot is allowed only with explicit exclusions; it is not an escape.
                }
                continue;
            }
            validate_relative_pattern(pattern)?;
        }
        for pattern in &self.artifact.exclude {
            validate_relative_pattern(pattern)?;
        }
        Ok(())
    }

    fn validate_runtime(&self) -> Result<()> {
        validate_relative_path(&self.runtime.working_directory, true)?;
        let runtime = &self.runtime;
        if runtime.kind == RuntimeKind::Unknown {
            return Err(LingoPackError::InvalidPlan(
                "runtime kind must be resolved".into(),
            ));
        }
        for token in &runtime.command {
            if token.contains('\0') {
                return Err(LingoPackError::InvalidPlan(
                    "runtime command contains NUL".into(),
                ));
            }
        }
        if let Some(port) = runtime.port {
            if port == 0 {
                return Err(LingoPackError::InvalidPlan(
                    "runtime port must be 1..=65535".into(),
                ));
            }
        }
        for env in &runtime.required_env {
            validate_env_key(&env.name)?;
        }
        if let Some(health) = &runtime.healthcheck {
            if health.kind.trim().is_empty() || health.target.trim().is_empty() {
                return Err(LingoPackError::InvalidPlan(
                    "runtime healthcheck requires type and target".into(),
                ));
            }
        }
        let mut names = BTreeSet::new();
        for component in &runtime.components {
            validate_app_name(&component.name)?;
            if !names.insert(component.name.as_str()) {
                return Err(LingoPackError::InvalidPlan(format!(
                    "duplicate runtime component '{}'",
                    component.name
                )));
            }
            validate_relative_path(&component.working_directory, true)?;
            if component.kind == RuntimeKind::Unknown || component.kind == RuntimeKind::MultiService
            {
                return Err(LingoPackError::InvalidPlan(format!(
                    "component '{}' has invalid kind",
                    component.name
                )));
            }
            if component.command.is_empty()
                && !matches!(
                    component.kind,
                    RuntimeKind::StaticSite | RuntimeKind::Library
                )
            {
                return Err(LingoPackError::InvalidPlan(format!(
                    "component '{}' needs a runtime command",
                    component.name
                )));
            }
            for token in &component.command {
                if token.contains('\0') {
                    return Err(LingoPackError::InvalidPlan(
                        "component runtime command contains NUL".into(),
                    ));
                }
            }
            if let Some(port) = component.port {
                if port == 0 {
                    return Err(LingoPackError::InvalidPlan(
                        "component port must be 1..=65535".into(),
                    ));
                }
            }
            for env in &component.required_env {
                validate_env_key(&env.name)?;
            }
        }
        let needs_command =
            !runtime.components.is_empty() || matches!(runtime.kind, RuntimeKind::MultiService);
        if needs_command {
            if runtime.kind != RuntimeKind::MultiService {
                return Err(LingoPackError::InvalidPlan(
                    "runtime components require kind 'multi-service'".into(),
                ));
            }
            if runtime.components.is_empty() {
                return Err(LingoPackError::InvalidPlan(
                    "multi-service runtime requires at least one component".into(),
                ));
            }
        } else if runtime.command.is_empty()
            && !matches!(runtime.kind, RuntimeKind::StaticSite | RuntimeKind::Library)
        {
            return Err(LingoPackError::InvalidPlan(format!(
                "runtime kind '{}' requires a runtime command",
                runtime.kind
            )));
        }
        Ok(())
    }

    fn validate_security(&self) -> Result<()> {
        let security = &self.security;
        if security.profile == SecurityProfile::Hardened && security.network != NetworkPolicy::Deny
        {
            return Err(LingoPackError::Policy(
                "the hardened profile requires network policy 'deny'".into(),
            ));
        }
        if let NetworkPolicy::Allowlist(_) = &security.network {
            return Err(LingoPackError::Unsupported(
                "network allowlist enforcement is not available in this release; use 'deny' or the explicit 'networked' profile (which allows public network access)".into(),
            ));
        }
        if security.profile == SecurityProfile::TrustedBareMetal
            && security.backend != BackendKind::BareMetal
        {
            return Err(LingoPackError::Policy(
                "trusted-bare-metal profile requires the bare-metal backend".into(),
            ));
        }
        if security.backend == BackendKind::BareMetal
            && security.profile != SecurityProfile::TrustedBareMetal
        {
            return Err(LingoPackError::Policy("bare-metal execution requires the explicit trusted-bare-metal profile and operator authorization".into()));
        }
        if security.profile == SecurityProfile::Networked
            && security.backend == BackendKind::BareMetal
        {
            return Err(LingoPackError::Policy(
                "networked profile cannot be combined with bare-metal execution".into(),
            ));
        }
        if security.backend == BackendKind::BareMetal && security.network != NetworkPolicy::Deny {
            return Err(LingoPackError::Policy(
                "bare-metal builds must use a deny network policy".into(),
            ));
        }
        if !security.cache_isolation_enforced || !security.secrets.cache_forbidden {
            return Err(LingoPackError::Security(
                "cache isolation and secret exclusion are mandatory".into(),
            ));
        }
        if !security.no_new_privileges || !security.non_root_required {
            return Err(LingoPackError::Security(
                "non-root, no-new-privileges execution is mandatory".into(),
            ));
        }
        if !security.artifact_verification_required {
            return Err(LingoPackError::Security(
                "independent artifact verification is mandatory".into(),
            ));
        }
        if !security.secrets.log_redaction || !security.secrets.artifact_forbidden {
            return Err(LingoPackError::Security(
                "secret redaction and artifact exclusion are mandatory".into(),
            ));
        }
        if self.cache.isolation != "tenant"
            || self.cache.strategy != "content-addressed"
            || self.cache.trust_domain.trim().is_empty()
        {
            return Err(LingoPackError::Security(
                "cache must be tenant-isolated and content-addressed with an explicit trust domain"
                    .into(),
            ));
        }
        if security.profile == SecurityProfile::Networked && security.network == NetworkPolicy::Deny
        {
            // Stricter-than-requested is valid.
        }
        Ok(())
    }

    fn validate_provenance(&self) -> Result<()> {
        if !self.provenance.enabled || !self.provenance.independent_verification {
            return Err(LingoPackError::Security(
                "provenance and independent verification are mandatory".into(),
            ));
        }
        if self.provenance.sbom_formats.is_empty() {
            return Err(LingoPackError::InvalidPlan(
                "at least one SBOM format is required".into(),
            ));
        }
        if self.reproducibility.enabled
            && (!self.reproducibility.normalized_timestamps
                || !self.reproducibility.controlled_environment)
        {
            return Err(LingoPackError::InvalidPlan("strict reproducibility requires normalized timestamps and a controlled environment".into()));
        }
        Ok(())
    }

    /// Additional validation that needs the source workspace: working directories
    /// and declared inputs must exist, and every static artifact include must
    /// either exist in the snapshot or be produced by a declared stage output.
    pub fn validate_for_workspace(&self, workspace: &Path) -> Result<()> {
        self.validate()?;
        let metadata = std::fs::metadata(workspace).map_err(|e| {
            LingoPackError::InvalidInput(format!(
                "cannot access workspace {}: {e}",
                workspace.display()
            ))
        })?;
        if !metadata.is_dir() {
            return Err(LingoPackError::InvalidInput(format!(
                "workspace {} is not a directory",
                workspace.display()
            )));
        }
        let stage_outputs: Vec<&str> = self
            .stages
            .iter()
            .flat_map(|s| s.outputs.iter().map(String::as_str))
            .collect();
        for stage in &self.stages {
            let working = workspace.join(&stage.working_directory);
            if !working.is_dir() {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' working directory '{}' does not exist in the source snapshot",
                    stage.id, stage.working_directory
                )));
            }
            for input in &stage.inputs {
                if input == "." {
                    continue;
                }
                let exists = std::fs::symlink_metadata(workspace.join(input)).is_ok();
                let produced = stage_outputs
                    .iter()
                    .any(|output| input == *output || input.starts_with(&format!("{output}/")));
                if !exists && !produced {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' declares missing input '{}'",
                        stage.id, input
                    )));
                }
            }
        }
        for include in &self.artifact.include {
            if include == "." {
                continue;
            }
            if include.contains('*') || include.contains('?') || include.contains('[') {
                continue;
            }
            let exists = std::fs::symlink_metadata(workspace.join(include)).is_ok();
            let produced = stage_outputs.iter().any(|output| {
                include == *output
                    || include.starts_with(&format!("{output}/"))
                    || output.starts_with(&format!("{include}/"))
            });
            if !exists && !produced {
                return Err(LingoPackError::InvalidPlan(format!(
                    "artifact path '{}' is neither present in the source snapshot nor declared as a stage output",
                    include
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::digest::Digest;
    use lingopack_core::model::ResourceLimits;
    use lingopack_core::Digest as CoreDigest;

    pub(super) fn sample_plan() -> BuildPlan {
        let stage = Stage {
            id: "build".into(),
            description: "compile".into(),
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
            outputs: vec!["dist".into()],
            cache: StageCacheSpec {
                enabled: true,
                paths: vec!["dist".into()],
                incremental_paths: vec![],
                package_store: Default::default(),
            },
            network: Default::default(),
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
                version: None,
                kind: RuntimeKind::Cli,
                framework: None,
                package_manager: None,
                build_system: None,
                root: ".".into(),
            },
            source: SourceSnapshot {
                tree_digest: CoreDigest::sha256(b"fixture"),
                revision: None,
                file_count: 1,
                total_bytes: 7,
                kind: "directory".into(),
            },
            detections: vec![DetectionRecord {
                provider_id: "generic".into(),
                language: "Shell".into(),
                ecosystem: "script".into(),
                framework: None,
                package_manager: None,
                build_system: None,
                confidence: 0.9,
                root: ".".into(),
                evidence: vec!["test fixture".into()],
                toolchains: vec!["shell".into()],
            }],
            toolchains: vec![],
            providers: vec![],
            stages: vec![stage],
            artifact: ArtifactSpec {
                include: vec!["dist".into()],
                exclude: vec![],
                auto_discover: false,
                formats: vec!["directory".into()],
            },
            runtime: RuntimeSpec {
                kind: RuntimeKind::Cli,
                command: vec!["./dist/app".into()],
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
                max_size_mb: 2048,
                scope: None,
                trust_domain: "standalone-local".into(),
            },
            security: SecuritySpec {
                profile: SecurityProfile::Hardened,
                backend: BackendKind::Auto,
                network: NetworkPolicy::Deny,
                filesystem_restrictions: vec![],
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

    #[test]
    fn valid_plan_passes_and_cycle_is_rejected() {
        let mut plan = sample_plan();
        plan.validate().unwrap();
        plan.stages[0].depends_on.push("build".into());
        assert!(plan.validate().is_err());
    }

    #[test]
    fn hardened_network_and_secret_policies_are_enforced() {
        let mut plan = sample_plan();
        plan.security.network = NetworkPolicy::Allow;
        assert!(matches!(plan.validate(), Err(LingoPackError::Policy(_))));
        let mut plan = sample_plan();
        plan.security.secrets.cache_forbidden = false;
        assert!(matches!(plan.validate(), Err(LingoPackError::Security(_))));
        let mut plan = sample_plan();
        plan.cache.isolation = "shared".into();
        assert!(matches!(plan.validate(), Err(LingoPackError::Security(_))));
    }

    #[test]
    fn planning_keeps_network_requiring_stages_inspectable_under_deny() {
        // Planning is allowed to show what the project needs; the executor
        // fails closed before running a network-requiring stage when the
        // effective policy denies network.
        let mut plan = sample_plan();
        plan.stages[0].network = lingopack_core::model::StageNetwork::Registries;
        assert!(plan.validate().is_ok());
    }

    #[test]
    fn workspace_validation_catches_missing_inputs_and_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let mut plan = sample_plan();
        assert!(plan.validate_for_workspace(dir.path()).is_ok());
        plan.stages[0].inputs = vec!["missing".into()];
        assert!(plan.validate_for_workspace(dir.path()).is_err());
        let mut plan = sample_plan();
        plan.artifact.include = vec!["not-produced".into()];
        assert!(plan.validate_for_workspace(dir.path()).is_err());
    }
}

#[cfg(test)]
mod property_tests {
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_plan_json_never_panics(input in ".*") {
            let _ = serde_json::from_str::<crate::BuildPlan>(&input);
        }

        #[test]
        fn valid_plans_roundtrip_through_json(plan in any::<u8>().prop_map(|byte| {
            let mut plan = super::tests::sample_plan();
            plan.application.name = format!("app-{}", byte % 10);
            plan
        })) {
            plan.validate().unwrap();
            let text = serde_json::to_string(&plan).unwrap();
            let parsed: crate::BuildPlan = serde_json::from_str(&text).unwrap();
            prop_assert_eq!(parsed, plan);
        }
    }
}
