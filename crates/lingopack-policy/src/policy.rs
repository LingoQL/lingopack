use std::path::Path;

use lingopack_core::config::{parse_size_mib, RepoConfig, ResourceConfig};
use lingopack_core::digest::{Digest, DigestWriter};
use lingopack_core::model::{
    BackendKind, BuildRequest, NetworkPolicy, ResourceLimits, SecurityProfile,
};
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};

pub const POLICY_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    POLICY_SCHEMA_VERSION
}
fn default_true() -> bool {
    true
}
fn default_trust_domain() -> String {
    "standalone-local".into()
}
fn default_allowed_profiles() -> Vec<SecurityProfile> {
    vec![SecurityProfile::Hardened, SecurityProfile::Networked]
}
fn default_allowed_backends() -> Vec<BackendKind> {
    vec![
        BackendKind::Auto,
        BackendKind::Docker,
        BackendKind::SandboxExec,
        BackendKind::Bubblewrap,
        BackendKind::Oci,
        BackendKind::MicroVm,
    ]
}

/// Administrator-controlled platform policy. These values are hard caps: lower
/// layers can only make them stricter.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformPolicy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub default_profile: SecurityProfile,
    #[serde(default = "default_allowed_profiles")]
    pub allowed_profiles: Vec<SecurityProfile>,
    #[serde(default = "default_true")]
    pub allow_networked_builds: bool,
    /// Must be explicitly enabled by the platform administrator before any
    /// trusted bare-metal build can be selected.
    #[serde(default)]
    pub allow_bare_metal: bool,
    #[serde(default)]
    pub default_backend: BackendKind,
    #[serde(default = "default_allowed_backends")]
    pub allowed_backends: Vec<BackendKind>,
    /// Maximum resources a build may request.
    #[serde(default = "platform_caps")]
    pub limits: ResourceLimits,
    #[serde(default = "default_true")]
    pub require_signatures: bool,
    #[serde(default = "default_true")]
    pub require_sboms: bool,
    #[serde(default = "default_true")]
    pub cache_isolation_required: bool,
    #[serde(default = "default_cache_size")]
    pub max_cache_size_mb: u64,
    #[serde(default = "default_trust_domain")]
    pub trust_domain: String,
}

fn default_cache_size() -> u64 {
    10_240
}

/// Maximum resource envelope for the standalone default policy.
pub fn platform_caps() -> ResourceLimits {
    ResourceLimits {
        cpu_millis: 8_000,
        memory_mib: 16_384,
        pids_limit: 4096,
        disk_mib: 32_768,
        timeout_secs: 3_600,
        max_output_bytes: 64 * 1024 * 1024,
        max_file_size_mib: 2_048,
        nofile: 4096,
    }
}

impl Default for PlatformPolicy {
    fn default() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            default_profile: SecurityProfile::Hardened,
            allowed_profiles: default_allowed_profiles(),
            allow_networked_builds: true,
            allow_bare_metal: false,
            default_backend: BackendKind::Auto,
            allowed_backends: default_allowed_backends(),
            limits: platform_caps(),
            require_signatures: true,
            require_sboms: true,
            cache_isolation_required: true,
            max_cache_size_mb: default_cache_size(),
            trust_domain: default_trust_domain(),
        }
    }
}

impl PlatformPolicy {
    pub fn from_toml(text: &str) -> Result<Self> {
        let policy: Self = toml::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let metadata = std::fs::metadata(path).map_err(|e| {
            LingoPackError::Policy(format!(
                "cannot read platform policy {}: {e}",
                path.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(LingoPackError::Policy(
                "platform policy path is not a regular file".into(),
            ));
        }
        if metadata.len() > 1024 * 1024 {
            return Err(LingoPackError::Policy(
                "platform policy exceeds 1 MiB".into(),
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| {
            LingoPackError::Policy(format!(
                "cannot read platform policy {}: {e}",
                path.display()
            ))
        })?;
        Self::from_toml(&text)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(LingoPackError::Policy(format!(
                "unsupported platform policy schema_version {}",
                self.schema_version
            )));
        }
        if self.allowed_profiles.is_empty() {
            return Err(LingoPackError::Policy(
                "allowed_profiles must not be empty".into(),
            ));
        }
        if !self.allowed_profiles.contains(&self.default_profile) {
            return Err(LingoPackError::Policy(
                "default_profile must be listed in allowed_profiles".into(),
            ));
        }
        if self.allowed_backends.is_empty() {
            return Err(LingoPackError::Policy(
                "allowed_backends must not be empty".into(),
            ));
        }
        if !self.allowed_backends.contains(&self.default_backend) {
            return Err(LingoPackError::Policy(
                "default_backend must be listed in allowed_backends".into(),
            ));
        }
        if self.allow_bare_metal && !self.allowed_backends.contains(&BackendKind::BareMetal) {
            return Err(LingoPackError::Policy(
                "allow_bare_metal requires BareMetal in allowed_backends".into(),
            ));
        }
        if self.default_profile == SecurityProfile::TrustedBareMetal && !self.allow_bare_metal {
            return Err(LingoPackError::Policy(
                "default_profile trusted-bare-metal requires allow_bare_metal".into(),
            ));
        }
        if self.limits.validate().is_err()
            || self.max_cache_size_mb == 0
            || self.trust_domain.trim().is_empty()
        {
            return Err(LingoPackError::Policy(
                "platform policy limits/cache/trust domain are invalid".into(),
            ));
        }
        if !self.cache_isolation_required {
            return Err(LingoPackError::Policy(
                "platform policy cannot disable mandatory cache isolation".into(),
            ));
        }
        if !self.require_signatures || !self.require_sboms {
            return Err(LingoPackError::Policy(
                "platform policy cannot disable provenance signatures or SBOMs".into(),
            ));
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Digest> {
        let bytes = serde_json::to_vec(self)?;
        Ok(Digest::tagged("lingopack-platform-policy-v1", &[&bytes]))
    }
}

/// Organization or project policy. Every field is a restriction (or a stricter
/// requirement); none can relax platform policy.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestrictionPolicy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_profiles: Option<Vec<SecurityProfile>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_networked_builds: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_bare_metal: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_backends: Option<Vec<BackendKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_resources: Option<ResourceLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_size_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_signatures: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_sboms: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
}

impl RestrictionPolicy {
    pub fn from_toml(text: &str) -> Result<Self> {
        let policy: Self = toml::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let metadata = std::fs::metadata(path).map_err(|e| {
            LingoPackError::Policy(format!("cannot read policy {}: {e}", path.display()))
        })?;
        if !metadata.is_file() {
            return Err(LingoPackError::Policy(
                "policy path is not a regular file".into(),
            ));
        }
        if metadata.len() > 1024 * 1024 {
            return Err(LingoPackError::Policy("policy file exceeds 1 MiB".into()));
        }
        let text = std::fs::read_to_string(path)?;
        Self::from_toml(&text)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(LingoPackError::Policy(format!(
                "unsupported restriction policy schema_version {}",
                self.schema_version
            )));
        }
        if let Some(profiles) = &self.allowed_profiles {
            if profiles.is_empty() {
                return Err(LingoPackError::Policy(
                    "allowed_profiles restriction must not be empty".into(),
                ));
            }
        }
        if let Some(backends) = &self.allowed_backends {
            if backends.is_empty() {
                return Err(LingoPackError::Policy(
                    "allowed_backends restriction must not be empty".into(),
                ));
            }
        }
        if let Some(limits) = &self.max_resources {
            limits.validate()?;
        }
        if let Some(size) = self.max_cache_size_mb {
            if size == 0 {
                return Err(LingoPackError::Policy(
                    "max_cache_size_mb must be positive".into(),
                ));
            }
        }
        if let Some(domain) = &self.trust_domain {
            if domain.trim().is_empty() {
                return Err(LingoPackError::Policy(
                    "trust_domain must not be empty".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Loaded policy stack. Only trusted operators control these files.
#[derive(Clone, Debug, Default)]
pub struct PolicySet {
    pub platform: PlatformPolicy,
    pub organization: Option<RestrictionPolicy>,
    pub project: Option<RestrictionPolicy>,
}

impl PolicySet {
    pub fn load(
        platform_path: Option<&Path>,
        organization_path: Option<&Path>,
        project_path: Option<&Path>,
    ) -> Result<Self> {
        let platform = match platform_path {
            Some(path) => PlatformPolicy::from_file(path)?,
            None => PlatformPolicy::default(),
        };
        let organization = match organization_path {
            Some(path) => Some(RestrictionPolicy::from_file(path)?),
            None => None,
        };
        let project = match project_path {
            Some(path) => Some(RestrictionPolicy::from_file(path)?),
            None => None,
        };
        Ok(Self {
            platform,
            organization,
            project,
        })
    }

    /// Explicit operator authorization for trusted bare-metal builds. Repository
    /// files can never call this; the CLI invokes it only when the operator sets
    /// `LINGOPACK_BARE_METAL_AUTHORIZED=1`.
    pub fn with_operator_bare_metal_authorization(mut self) -> Self {
        self.platform.allow_bare_metal = true;
        if !self
            .platform
            .allowed_backends
            .contains(&BackendKind::BareMetal)
        {
            self.platform.allowed_backends.push(BackendKind::BareMetal);
        }
        if !self
            .platform
            .allowed_profiles
            .contains(&SecurityProfile::TrustedBareMetal)
        {
            self.platform
                .allowed_profiles
                .push(SecurityProfile::TrustedBareMetal);
        }
        self
    }

    pub fn evaluate(
        &self,
        repo: Option<&RepoConfig>,
        request: &PolicyRequest,
    ) -> Result<EffectivePolicy> {
        self.platform.validate()?;
        if let Some(org) = &self.organization {
            org.validate()?;
        }
        if let Some(project) = &self.project {
            project.validate()?;
        }

        // ---- Merge allowed sets (intersection = stricter) ----
        let mut allowed_profiles = self.platform.allowed_profiles.clone();
        let mut allowed_backends = self.platform.allowed_backends.clone();
        let mut allow_networked = self.platform.allow_networked_builds;
        let mut allow_bare_metal = self.platform.allow_bare_metal;
        let mut caps = self.platform.limits.clone();
        let mut require_signatures = self.platform.require_signatures;
        let mut require_sboms = self.platform.require_sboms;
        let mut trust_domain = self.platform.trust_domain.clone();
        let mut max_cache_size_mb = self.platform.max_cache_size_mb;
        for restriction in [self.organization.as_ref(), self.project.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(profiles) = &restriction.allowed_profiles {
                allowed_profiles.retain(|p| profiles.contains(p));
            }
            if let Some(backends) = &restriction.allowed_backends {
                allowed_backends.retain(|b| backends.contains(b));
            }
            if let Some(value) = restriction.allow_networked_builds {
                allow_networked &= value;
            }
            if let Some(value) = restriction.allow_bare_metal {
                allow_bare_metal &= value;
            }
            if let Some(limits) = &restriction.max_resources {
                caps = caps.tighten(limits);
            }
            if let Some(value) = restriction.require_signatures {
                require_signatures |= value;
            }
            if let Some(value) = restriction.require_sboms {
                require_sboms |= value;
            }
            if let Some(domain) = &restriction.trust_domain {
                trust_domain = domain.clone();
            }
            if let Some(size) = restriction.max_cache_size_mb {
                max_cache_size_mb = max_cache_size_mb.min(size);
            }
        }
        if !allow_networked {
            allowed_profiles.retain(|p| *p != SecurityProfile::Networked);
        }
        if !allow_bare_metal {
            allowed_backends.retain(|b| *b != BackendKind::BareMetal);
        }
        if allowed_profiles.is_empty() {
            return Err(LingoPackError::Policy(
                "policy stack permits no security profile".into(),
            ));
        }
        if allowed_backends.is_empty() {
            return Err(LingoPackError::Policy(
                "policy stack permits no execution backend".into(),
            ));
        }

        // ---- Repository-controlled requests (lowest precedence) ----
        let repo_security = repo.and_then(|config| config.security.as_ref());
        let repo_profile = repo_security.and_then(|security| security.profile);
        let profile = if let Some(cli_profile) = request.cli_profile {
            cli_profile
        } else {
            match repo_profile {
                Some(SecurityProfile::TrustedBareMetal) => {
                    return Err(LingoPackError::Policy(
                        "repository configuration cannot select trusted-bare-metal execution"
                            .into(),
                    ))
                }
                Some(requested)
                    if profile_rank(requested) >= profile_rank(self.platform.default_profile) =>
                {
                    requested
                }
                _ => self.platform.default_profile,
            }
        };
        if !allowed_profiles.contains(&profile) {
            return Err(LingoPackError::Policy(format!(
                "security profile '{profile}' is not permitted by policy"
            )));
        }
        if profile == SecurityProfile::Networked && !allow_networked {
            return Err(LingoPackError::Policy(
                "networked builds are disabled by policy".into(),
            ));
        }
        if profile == SecurityProfile::TrustedBareMetal && !allow_bare_metal {
            return Err(LingoPackError::Policy(
                "trusted bare-metal execution requires explicit platform/operator authorization"
                    .into(),
            ));
        }

        // ---- Backend selection and consistency ----
        let repo_backend = repo_security.and_then(|security| security.execution_backend);
        let mut backend = if let Some(cli_backend) = request.cli_backend {
            cli_backend
        } else if let Some(requested) = repo_backend {
            if requested == BackendKind::BareMetal {
                return Err(LingoPackError::Policy(
                    "repository configuration cannot select the bare-metal backend".into(),
                ));
            }
            requested
        } else {
            self.platform.default_backend
        };
        if profile == SecurityProfile::TrustedBareMetal {
            match backend {
                BackendKind::Auto => backend = BackendKind::BareMetal,
                BackendKind::BareMetal => {}
                other => {
                    return Err(LingoPackError::Policy(format!(
                        "trusted-bare-metal profile cannot use backend '{other}'"
                    )))
                }
            }
        } else if backend == BackendKind::BareMetal {
            return Err(LingoPackError::Policy(
                "bare-metal execution requires the trusted-bare-metal security profile".into(),
            ));
        }
        if backend != BackendKind::Auto && !allowed_backends.contains(&backend) {
            return Err(LingoPackError::Policy(format!(
                "execution backend '{backend}' is not permitted by policy"
            )));
        }
        if backend == BackendKind::Auto && !allowed_backends.contains(&BackendKind::Auto) {
            return Err(LingoPackError::Policy(
                "automatic backend selection is disabled by policy; select an allowed backend explicitly".into(),
            ));
        }

        // ---- Network policy ----
        let repo_network = repo_security.and_then(|security| security.network.clone());
        let mut network = match profile {
            SecurityProfile::Hardened | SecurityProfile::TrustedBareMetal => {
                if request.cli_network.as_ref().is_some_and(|n| !n.denies()) {
                    return Err(LingoPackError::Policy(format!(
                        "security profile '{profile}' forbids enabling network access"
                    )));
                }
                NetworkPolicy::Deny
            }
            SecurityProfile::Networked => {
                if let Some(cli_network) = &request.cli_network {
                    cli_network.clone()
                } else {
                    match repo_network.as_ref() {
                        Some(NetworkPolicy::Deny) => NetworkPolicy::Deny,
                        Some(other @ NetworkPolicy::Allowlist(_)) => other.clone(),
                        _ => NetworkPolicy::Allow,
                    }
                }
            }
        };
        if request.offline {
            if request.cli_network.as_ref().is_some_and(|n| !n.denies()) {
                return Err(LingoPackError::Policy(
                    "--offline conflicts with an explicit network allow policy".into(),
                ));
            }
            network = NetworkPolicy::Deny;
        }

        // ---- Resource request merged with caps ----
        let mut requested = ResourceLimits::default();
        if let Some(resources) = repo.and_then(|config| config.resources.as_ref()) {
            apply_resource_config(&mut requested, resources)?;
        }
        if let Some(timeout) = request.timeout_secs {
            if timeout == 0 || timeout > 86_400 {
                return Err(LingoPackError::Policy(
                    "timeout must be between 1 and 86400 seconds".into(),
                ));
            }
            requested.timeout_secs = requested.timeout_secs.min(timeout);
        }
        let resources = requested.tighten(&caps);
        resources.validate()?;

        // ---- Cache policy: isolation is mandatory; reuse can be disabled ----
        let repo_cache = repo.and_then(|config| config.cache.as_ref());
        let reuse_allowed = request.cache_enabled
            && !request.disable_cache_reuse
            && repo_cache.and_then(|c| c.enabled).unwrap_or(true);
        let mut max_cache = max_cache_size_mb;
        if let Some(size) = repo_cache.and_then(|c| c.max_size_mb) {
            max_cache = max_cache.min(size);
        }
        let scope = request
            .cache_scope
            .clone()
            .or_else(|| repo_cache.and_then(|c| c.scope.clone()));

        let mut effective = EffectivePolicy {
            profile,
            backend,
            network,
            resources,
            caps,
            allowed_backends,
            allowed_profiles,
            allow_bare_metal,
            allow_networked_builds: allow_networked,
            require_signatures,
            require_sboms,
            cache_isolation_required: true,
            cache_reuse_allowed: reuse_allowed,
            cache_max_size_mb: max_cache,
            offline: request.offline,
            trust_domain,
            policy_version: Digest::ZERO,
            source_policy_digests: Vec::new(),
            cache_scope: scope,
        };
        let mut digests = Vec::new();
        digests.push(("platform".to_string(), self.platform.digest()?));
        if let Some(org) = &self.organization {
            digests.push((
                "organization".to_string(),
                Digest::sha256(serde_json::to_vec(org)?),
            ));
        }
        if let Some(project) = &self.project {
            digests.push((
                "project".to_string(),
                Digest::sha256(serde_json::to_vec(project)?),
            ));
        }
        digests.sort_by(|a, b| a.0.cmp(&b.0));
        effective.source_policy_digests = digests;
        effective.policy_version = effective.compute_version()?;
        Ok(effective)
    }
}

fn profile_rank(profile: SecurityProfile) -> u8 {
    match profile {
        SecurityProfile::Hardened => 2,
        SecurityProfile::Networked => 1,
        SecurityProfile::TrustedBareMetal => 0,
    }
}

fn apply_resource_config(target: &mut ResourceLimits, config: &ResourceConfig) -> Result<()> {
    if let Some(cpu) = config.cpu {
        let millis = (cpu * 1000.0).round();
        if !millis.is_finite() || millis < 1.0 || millis > 1_048_576.0 {
            return Err(LingoPackError::Config(
                "resources.cpu is out of range".into(),
            ));
        }
        target.cpu_millis = millis as u32;
    }
    if let Some(memory) = &config.memory {
        target.memory_mib = parse_size_mib(memory)?;
    }
    if let Some(disk) = &config.disk {
        target.disk_mib = parse_size_mib(disk)?;
    }
    if let Some(timeout) = config.timeout {
        target.timeout_secs = timeout;
    }
    if let Some(pids) = config.pids_limit {
        target.pids_limit = pids;
    }
    if let Some(max_output) = &config.max_output {
        target.max_output_bytes = parse_size_mib(max_output)? * 1024 * 1024;
    }
    Ok(())
}

/// Request-level knobs (CLI flags and authenticated integration identity). They
/// are untrusted inputs to policy evaluation; platform/org/project policy decides.
#[derive(Clone, Debug)]
pub struct PolicyRequest {
    pub cli_profile: Option<SecurityProfile>,
    pub cli_backend: Option<BackendKind>,
    pub cli_network: Option<NetworkPolicy>,
    pub timeout_secs: Option<u64>,
    pub cache_enabled: bool,
    pub disable_cache_reuse: bool,
    pub offline: bool,
    pub tenant_id: Option<String>,
    pub cache_scope: Option<String>,
}

impl Default for PolicyRequest {
    fn default() -> Self {
        Self {
            cli_profile: None,
            cli_backend: None,
            cli_network: None,
            timeout_secs: None,
            cache_enabled: true,
            disable_cache_reuse: false,
            offline: false,
            tenant_id: None,
            cache_scope: None,
        }
    }
}

impl From<&BuildRequest> for PolicyRequest {
    fn from(request: &BuildRequest) -> Self {
        Self {
            cli_profile: request.security_profile,
            cli_backend: if request.backend == BackendKind::Auto {
                None
            } else {
                Some(request.backend)
            },
            cli_network: request.network_override.clone(),
            timeout_secs: request.timeout_secs,
            cache_enabled: request.cache_enabled,
            disable_cache_reuse: request.disable_cache_reuse,
            offline: request.offline,
            tenant_id: request.tenant_id.clone(),
            cache_scope: request.cache_scope.clone(),
        }
    }
}

/// Fully evaluated build security and resource policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub profile: SecurityProfile,
    pub backend: BackendKind,
    pub network: NetworkPolicy,
    pub resources: ResourceLimits,
    pub caps: ResourceLimits,
    pub allowed_backends: Vec<BackendKind>,
    pub allowed_profiles: Vec<SecurityProfile>,
    pub allow_bare_metal: bool,
    pub allow_networked_builds: bool,
    pub require_signatures: bool,
    pub require_sboms: bool,
    pub cache_isolation_required: bool,
    pub cache_reuse_allowed: bool,
    pub cache_max_size_mb: u64,
    pub offline: bool,
    pub trust_domain: String,
    #[serde(default)]
    pub cache_scope: Option<String>,
    #[serde(default)]
    pub policy_version: Digest,
    #[serde(default)]
    pub source_policy_digests: Vec<(String, Digest)>,
}

impl EffectivePolicy {
    fn compute_version(&self) -> Result<Digest> {
        let mut copy = self.clone();
        copy.policy_version = Digest::ZERO;
        let bytes = serde_json::to_vec(&copy)?;
        let mut writer = DigestWriter::new("lingopack-effective-policy-v1");
        writer.field(&bytes);
        Ok(writer.finish())
    }

    pub fn security_fingerprint(&self) -> String {
        format!(
            "profile={} backend={} network={} policy={}",
            self.profile,
            self.backend,
            self.network,
            self.policy_version.short()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::config::RepoConfig;

    fn req_networked() -> PolicyRequest {
        PolicyRequest {
            cli_profile: Some(SecurityProfile::Networked),
            ..PolicyRequest::default()
        }
    }

    #[test]
    fn default_policy_is_hardened_and_denies_network() {
        let effective = PolicySet::default()
            .evaluate(None, &PolicyRequest::default())
            .unwrap();
        assert_eq!(effective.profile, SecurityProfile::Hardened);
        assert_eq!(effective.network, NetworkPolicy::Deny);
        assert!(effective.cache_isolation_required);
        assert!(!effective.allow_bare_metal);
    }

    #[test]
    fn repository_cannot_weaken_policy() {
        let repo: RepoConfig = toml::from_str("[security]\nprofile = \"networked\"\nnetwork = \"allow\"\n[resources]\ncpu = 1024\nmemory = \"32GiB\"\n").unwrap();
        let effective = PolicySet::default()
            .evaluate(Some(&repo), &PolicyRequest::default())
            .unwrap();
        assert_eq!(effective.profile, SecurityProfile::Hardened);
        assert_eq!(effective.network, NetworkPolicy::Deny);
        assert_eq!(effective.resources.cpu_millis, 8000);
        assert_eq!(effective.resources.memory_mib, 16_384);
        let repo: RepoConfig =
            toml::from_str("[security]\nexecution_backend = \"bare-metal\"\n").unwrap();
        assert!(PolicySet::default()
            .evaluate(Some(&repo), &PolicyRequest::default())
            .is_err());
    }

    #[test]
    fn explicit_operator_profile_networked_works_but_org_can_disable_it() {
        let effective = PolicySet::default()
            .evaluate(None, &req_networked())
            .unwrap();
        assert_eq!(effective.profile, SecurityProfile::Networked);
        assert_eq!(effective.network, NetworkPolicy::Allow);
        let org: RestrictionPolicy = toml::from_str("allow_networked_builds = false").unwrap();
        let set = PolicySet {
            organization: Some(org),
            ..PolicySet::default()
        };
        assert!(set.evaluate(None, &req_networked()).is_err());
    }

    #[test]
    fn offline_forces_deny_and_conflicting_override_fails() {
        let mut req = req_networked();
        req.offline = true;
        let effective = PolicySet::default().evaluate(None, &req).unwrap();
        assert_eq!(effective.network, NetworkPolicy::Deny);
        let mut req = req_networked();
        req.offline = true;
        req.cli_network = Some(NetworkPolicy::Allow);
        assert!(PolicySet::default().evaluate(None, &req).is_err());
    }

    #[test]
    fn bare_metal_requires_platform_and_explicit_operator_selection() {
        let mut req = req_networked();
        req.cli_profile = Some(SecurityProfile::TrustedBareMetal);
        assert!(PolicySet::default().evaluate(None, &req).is_err());
        let set = PolicySet::default().with_operator_bare_metal_authorization();
        let effective = set.evaluate(None, &req).unwrap();
        assert_eq!(effective.backend, BackendKind::BareMetal);
        assert_eq!(effective.network, NetworkPolicy::Deny);
        let req2 = PolicyRequest {
            cli_profile: Some(SecurityProfile::TrustedBareMetal),
            cli_backend: Some(BackendKind::Auto),
            ..PolicyRequest::default()
        };
        let effective = set.evaluate(None, &req2).unwrap();
        assert_eq!(effective.backend, BackendKind::BareMetal);
    }

    #[test]
    fn resource_requests_lower_than_caps_are_honored() {
        let repo: RepoConfig =
            toml::from_str("[resources]\ncpu = 4\nmemory = \"4GiB\"\ntimeout = 1800\n").unwrap();
        let effective = PolicySet::default()
            .evaluate(Some(&repo), &PolicyRequest::default())
            .unwrap();
        assert_eq!(effective.resources.cpu_millis, 4000);
        assert_eq!(effective.resources.memory_mib, 4096);
        assert_eq!(effective.resources.timeout_secs, 1800);
    }

    #[test]
    fn policy_version_is_stable_and_changes_with_restrictions() {
        let a = PolicySet::default()
            .evaluate(None, &PolicyRequest::default())
            .unwrap();
        let b = PolicySet::default()
            .evaluate(None, &PolicyRequest::default())
            .unwrap();
        assert_eq!(a.policy_version, b.policy_version);
        let org: RestrictionPolicy = toml::from_str("max_resources = { cpu_millis = 1000, memory_mib = 512, pids_limit = 64, disk_mib = 512, timeout_secs = 60, max_output_bytes = 1048576, max_file_size_mib = 64, nofile = 256 }").unwrap();
        let set = PolicySet {
            organization: Some(org),
            ..PolicySet::default()
        };
        let c = set.evaluate(None, &PolicyRequest::default()).unwrap();
        assert_ne!(a.policy_version, c.policy_version);
        assert_eq!(c.resources.cpu_millis, 1000);
    }

    #[test]
    fn no_cache_disables_reuse_not_isolation() {
        let req = PolicyRequest {
            disable_cache_reuse: true,
            ..PolicyRequest::default()
        };
        let effective = PolicySet::default().evaluate(None, &req).unwrap();
        assert!(!effective.cache_reuse_allowed);
        assert!(effective.cache_isolation_required);
    }
}
