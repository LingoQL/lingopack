use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{LingoPackError, Result};
use crate::ids::{validate_app_name, validate_env_key, validate_stage_id};
use crate::path::validate_relative_path;

/// Execution backend selected for a build. `Auto` is resolved by the sandbox
/// crate from host capabilities; it never silently downgrades to a weaker mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    #[default]
    Auto,
    SandboxExec,
    Bubblewrap,
    Docker,
    Oci,
    MicroVm,
    BareMetal,
}

impl BackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SandboxExec => "sandbox-exec",
            Self::Bubblewrap => "bubblewrap",
            Self::Docker => "docker",
            Self::Oci => "oci",
            Self::MicroVm => "microvm",
            Self::BareMetal => "bare-metal",
        }
    }

    pub fn is_bare_metal(self) -> bool {
        self == Self::BareMetal
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackendKind {
    type Err = LingoPackError;
    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sandbox-exec" | "seatbelt" | "macos-sandbox" => Ok(Self::SandboxExec),
            "bubblewrap" | "bwrap" => Ok(Self::Bubblewrap),
            "docker" | "container" | "docker-desktop" => Ok(Self::Docker),
            "oci" | "podman" | "rootless-oci" | "rootless-container" => Ok(Self::Oci),
            "microvm" | "micro-vm" | "firecracker" => Ok(Self::MicroVm),
            "bare-metal" | "baremetal" | "trusted-bare-metal" => Ok(Self::BareMetal),
            other => Err(LingoPackError::InvalidInput(format!(
                "unknown execution backend '{other}' (expected auto, docker, sandbox-exec, bubblewrap, oci, microvm, or bare-metal)"
            ))),
        }
    }
}

/// Security posture requested for a build. Lower-precedence configuration may
/// never relax the effective posture selected by platform/organization/project
/// policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityProfile {
    #[default]
    Hardened,
    Networked,
    TrustedBareMetal,
}

impl SecurityProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hardened => "hardened",
            Self::Networked => "networked",
            Self::TrustedBareMetal => "trusted-bare-metal",
        }
    }
}

impl fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecurityProfile {
    type Err = LingoPackError;
    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "hardened" | "hardened-rootless" => Ok(Self::Hardened),
            "networked" | "standard" | "standard-network" => Ok(Self::Networked),
            "trusted-bare-metal" | "trusted" | "bare-metal" => Ok(Self::TrustedBareMetal),
            other => Err(LingoPackError::InvalidInput(format!(
                "unknown security profile '{other}' (expected hardened, networked, or trusted-bare-metal)"
            ))),
        }
    }
}

/// Network policy enforced outside the build process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NetworkPolicy {
    #[default]
    Deny,
    Allow,
    Allowlist(Vec<String>),
}

impl NetworkPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
            Self::Allowlist(_) => "allowlist",
        }
    }

    pub fn denies(&self) -> bool {
        matches!(self, Self::Deny)
    }

    /// Strictest-wins merge: Deny < Allowlist < Allow.
    pub fn restrict_with(&self, other: &Self) -> Self {
        fn rank(p: &NetworkPolicy) -> u8 {
            match p {
                NetworkPolicy::Deny => 0,
                NetworkPolicy::Allowlist(_) => 1,
                NetworkPolicy::Allow => 2,
            }
        }
        if rank(self) <= rank(other) {
            self.clone()
        } else {
            other.clone()
        }
    }

    pub fn allows_stage_network(&self, requirement: StageNetwork) -> bool {
        match requirement {
            StageNetwork::None => true,
            StageNetwork::Registries | StageNetwork::Any => {
                matches!(self, Self::Allow | Self::Allowlist(_))
            }
        }
    }
}

/// Validate one host allowlist entry. Domains are exact names or a leading
/// `*.` wildcard; IP literals and IP/CIDR networks are accepted for public
/// destinations (private/reserved destinations are always rejected by the
/// egress gateway at runtime).
pub fn validate_network_allowlist_entry(entry: &str) -> Result<()> {
    let value = entry.trim();
    if value.is_empty()
        || value == "*"
        || value.contains(char::is_whitespace)
        || value.contains("://")
        || value.contains('@')
    {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid allowlist host '{entry}'"
        )));
    }
    let (host_without_port, has_port) = if value.starts_with('[') {
        let Some(end) = value.find(']') else {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid allowlist host '{entry}'"
            )));
        };
        let host = &value[1..end];
        let rest = &value[end + 1..];
        if rest.is_empty() {
            (host.to_string(), false)
        } else if let Some(raw_port) = rest.strip_prefix(':') {
            let port: u16 = raw_port.parse().map_err(|_| {
                LingoPackError::InvalidInput(format!("invalid allowlist port '{entry}'"))
            })?;
            if port == 0 {
                return Err(LingoPackError::InvalidInput(format!(
                    "invalid allowlist port '{entry}'"
                )));
            }
            (host.to_string(), true)
        } else {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid allowlist host '{entry}'"
            )));
        }
    } else if !value.contains('/') && value.matches(':').count() == 1 {
        match value.rsplit_once(':') {
            Some((host, raw_port))
                if !raw_port.is_empty() && raw_port.chars().all(|c| c.is_ascii_digit()) =>
            {
                let port: u16 = raw_port.parse().map_err(|_| {
                    LingoPackError::InvalidInput(format!("invalid allowlist port '{entry}'"))
                })?;
                if port == 0 {
                    return Err(LingoPackError::InvalidInput(format!(
                        "invalid allowlist port '{entry}'"
                    )));
                }
                (host.to_string(), true)
            }
            _ => (value.to_string(), false),
        }
    } else {
        (value.to_string(), false)
    };
    let value = host_without_port.as_str();
    if has_port && value.contains('/') {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid allowlist network '{entry}'"
        )));
    }
    if value.contains('/') {
        let mut parts = value.split('/');
        let (Some(addr), Some(prefix), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid allowlist network '{entry}'"
            )));
        };
        let ip: std::net::IpAddr = addr.parse().map_err(|_| {
            LingoPackError::InvalidInput(format!("invalid allowlist network '{entry}'"))
        })?;
        let prefix: u8 = prefix.parse().map_err(|_| {
            LingoPackError::InvalidInput(format!("invalid allowlist network '{entry}'"))
        })?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid allowlist network '{entry}'"
            )));
        }
        return Ok(());
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let host = value.strip_prefix("*.").unwrap_or(value);
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid allowlist host '{entry}'"
        )));
    }
    if host.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || label.starts_with('-')
            || label.ends_with('-')
    }) {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid allowlist host '{entry}'"
        )));
    }
    Ok(())
}

impl fmt::Display for NetworkPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowlist(domains) => write!(f, "allowlist({})", domains.join(",")),
            other => f.write_str(other.as_str()),
        }
    }
}

impl FromStr for NetworkPolicy {
    type Err = LingoPackError;
    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "deny" | "none" | "offline" => Ok(Self::Deny),
            "allow" | "public" | "unrestricted" => Ok(Self::Allow),
            other => Err(LingoPackError::InvalidInput(format!(
                "unknown network policy '{other}' (expected deny, allow, or a table with allowlist)"
            ))),
        }
    }
}

impl Serialize for NetworkPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Deny => serializer.serialize_str("deny"),
            Self::Allow => serializer.serialize_str("allow"),
            Self::Allowlist(domains) => {
                use serde::ser::SerializeStruct;
                let mut state = serializer.serialize_struct("NetworkPolicy", 1)?;
                state.serialize_field("allowlist", domains)?;
                state.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for NetworkPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Name(String),
            List { allowlist: Vec<String> },
        }
        match Repr::deserialize(deserializer)? {
            Repr::Name(name) => Self::from_str(&name).map_err(serde::de::Error::custom),
            Repr::List { allowlist } => {
                if allowlist.is_empty() {
                    return Err(serde::de::Error::custom(
                        "network allowlist must not be empty",
                    ));
                }
                for host in &allowlist {
                    validate_network_allowlist_entry(host).map_err(serde::de::Error::custom)?;
                }
                Ok(Self::Allowlist(allowlist.clone()))
            }
        }
    }
}

/// What an application build produces and how a deployment platform should run it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeKind {
    StaticSite,
    Server,
    Api,
    Worker,
    ScheduledJob,
    OneOffJob,
    Cli,
    Library,
    WebSocket,
    MultiService,
    #[default]
    Unknown,
}

impl RuntimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StaticSite => "static-site",
            Self::Server => "server",
            Self::Api => "api",
            Self::Worker => "worker",
            Self::ScheduledJob => "scheduled-job",
            Self::OneOffJob => "one-off-job",
            Self::Cli => "cli",
            Self::Library => "library",
            Self::WebSocket => "websocket",
            Self::MultiService => "multi-service",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuntimeKind {
    type Err = LingoPackError;
    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "static" | "static-site" => Ok(Self::StaticSite),
            "server" | "service" => Ok(Self::Server),
            "api" => Ok(Self::Api),
            "worker" | "background-worker" => Ok(Self::Worker),
            "scheduled-job" | "cron" => Ok(Self::ScheduledJob),
            "one-off-job" | "job" => Ok(Self::OneOffJob),
            "cli" | "command" => Ok(Self::Cli),
            "library" => Ok(Self::Library),
            "websocket" | "web-socket" => Ok(Self::WebSocket),
            "multi-service" | "multiservice" => Ok(Self::MultiService),
            "unknown" => Ok(Self::Unknown),
            other => Err(LingoPackError::InvalidInput(format!(
                "unknown runtime kind '{other}'"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StageKind {
    Prepare,
    Install,
    #[default]
    Build,
    Finalize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StageNetwork {
    #[default]
    None,
    Registries,
    Any,
}

impl StageNetwork {
    pub fn requires_network(self) -> bool {
        !matches!(self, Self::None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRequirement {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub secret: bool,
}

impl EnvRequirement {
    pub fn required(name: &str, description: &str) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            required: true,
            default: None,
            secret: false,
        }
    }
    pub fn optional(name: &str, default: Option<&str>, description: &str) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            required: false,
            default: default.map(Into::into),
            secret: false,
        }
    }
    pub fn secret(name: &str, description: &str) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            required: true,
            default: None,
            secret: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckDraft {
    #[serde(rename = "type")]
    pub kind: String,
    pub target: String,
    #[serde(default = "default_health_interval")]
    pub interval_secs: u32,
    #[serde(default = "default_health_timeout")]
    pub timeout_secs: u32,
    #[serde(default = "default_health_delay")]
    pub initial_delay_secs: u32,
}
fn default_health_interval() -> u32 {
    30
}
fn default_health_timeout() -> u32 {
    5
}
fn default_health_delay() -> u32 {
    5
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeComponentDraft {
    pub name: String,
    pub kind: RuntimeKind,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "default_working_directory")]
    pub working_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub required_env: Vec<EnvRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthCheckDraft>,
}

fn default_working_directory() -> String {
    ".".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDraft {
    #[serde(default)]
    pub kind: RuntimeKind,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "default_working_directory")]
    pub working_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub required_env: Vec<EnvRequirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthCheckDraft>,
    #[serde(default)]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub components: Vec<RuntimeComponentDraft>,
}

impl Default for RuntimeDraft {
    fn default() -> Self {
        Self {
            kind: RuntimeKind::Unknown,
            command: Vec::new(),
            working_directory: ".".into(),
            port: None,
            required_env: Vec::new(),
            healthcheck: None,
            architectures: Vec::new(),
            components: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDraft {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub auto_discover: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageCacheDraft {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incremental_paths: Vec<String>,
    /// Workspace-relative package-manager download cache directories grouped
    /// by ecosystem scope. The executor mirrors these paths to a separately
    /// configured, tenant-scoped shared package store when enabled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub package_store: BTreeMap<String, Vec<String>>,
}
fn default_true() -> bool {
    true
}

impl Default for StageCacheDraft {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: Vec::new(),
            incremental_paths: Vec::new(),
            package_store: BTreeMap::new(),
        }
    }
}

/// A command to run inside the sandbox. `argv` is preferred; `shell` is only for
/// explicit custom build commands and still executes inside the sandbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandDraft {
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl CommandDraft {
    pub fn argv<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            argv: args.into_iter().map(Into::into).collect(),
            shell: None,
            env: BTreeMap::new(),
        }
    }
    pub fn shell(script: impl Into<String>) -> Self {
        Self {
            argv: Vec::new(),
            shell: Some(script.into()),
            env: BTreeMap::new(),
        }
    }
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageDraft {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_working_directory")]
    pub working_directory: String,
    #[serde(default)]
    pub commands: Vec<CommandDraft>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub cache: StageCacheDraft,
    #[serde(default)]
    pub network: StageNetwork,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default = "default_stage_kind")]
    pub kind: StageKind,
}

fn default_stage_kind() -> StageKind {
    StageKind::Build
}

impl StageDraft {
    pub fn new(id: &str, kind: StageKind, commands: Vec<CommandDraft>) -> Self {
        Self {
            id: id.into(),
            description: String::new(),
            depends_on: Vec::new(),
            working_directory: ".".into(),
            commands,
            environment: BTreeMap::new(),
            inputs: vec![".".into()],
            outputs: Vec::new(),
            cache: StageCacheDraft::default(),
            network: StageNetwork::None,
            timeout_secs: None,
            kind,
        }
    }
    pub fn with_desc(mut self, desc: &str) -> Self {
        self.description = desc.into();
        self
    }
    pub fn after(mut self, dep: &str) -> Self {
        self.depends_on.push(dep.into());
        self
    }
    pub fn in_dir(mut self, dir: &str) -> Self {
        self.working_directory = dir.into();
        self
    }
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.environment.insert(key.into(), value.into());
        self
    }
    pub fn outputs(mut self, outputs: &[&str]) -> Self {
        self.outputs = outputs.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn cache_paths(mut self, paths: &[&str]) -> Self {
        self.cache.paths = paths.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn incremental_cache_paths(mut self, paths: &[&str]) -> Self {
        self.cache.incremental_paths = paths.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn package_store_paths(mut self, scope: &str, paths: &[&str]) -> Self {
        self.cache.package_store.insert(
            scope.to_string(),
            paths.iter().map(|s| s.to_string()).collect(),
        );
        self
    }
    pub fn no_cache(mut self) -> Self {
        self.cache.enabled = false;
        self
    }
    pub fn needs_network(mut self) -> Self {
        self.network = StageNetwork::Registries;
        self
    }
    pub fn with_network(mut self, network: StageNetwork) -> Self {
        self.network = network;
        self
    }
    pub fn with_timeout(mut self, seconds: u64) -> Self {
        self.timeout_secs = Some(seconds);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolchainKind {
    Builtin,
    System,
    VerifiedBundle,
    CustomLocal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainRequirement {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub executables: Vec<String>,
    #[serde(default = "default_toolchain_kind")]
    pub kind: ToolchainKind,
}
fn default_toolchain_kind() -> ToolchainKind {
    ToolchainKind::Builtin
}

impl ToolchainRequirement {
    pub fn builtin(id: &str, executables: &[&str]) -> Self {
        Self {
            id: id.into(),
            version: None,
            executables: executables.iter().map(|s| s.to_string()).collect(),
            kind: ToolchainKind::Builtin,
        }
    }
    pub fn with_version(mut self, version: &str) -> Self {
        self.version = Some(version.into());
        self
    }
}

/// What a native provider proposes to the planner. Providers describe builds;
/// they cannot execute commands or alter security policy.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProviderPlan {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    #[serde(default)]
    pub runtime_kind: RuntimeKind,
    #[serde(default)]
    pub stages: Vec<StageDraft>,
    #[serde(default)]
    pub artifact: ArtifactDraft,
    #[serde(default)]
    pub runtime: RuntimeDraft,
    #[serde(default)]
    pub toolchains: Vec<ToolchainRequirement>,
    #[serde(default)]
    pub package_manager: Option<String>,
    #[serde(default)]
    pub build_system: Option<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_directory: Option<String>,
    #[serde(default)]
    pub cache_paths: Vec<String>,
    /// Optional builder container image requested by the provider from the
    /// project's own constraints (for example a compatible Python release).
    /// The executor uses it unless the user explicitly pinned an image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
}

/// Explainable evidence produced by automatic detection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detection {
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
    #[serde(default = "default_runtime_kind")]
    pub kind: RuntimeKind,
    pub confidence: f32,
    #[serde(default = "default_working_directory")]
    pub root: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub toolchains: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}
fn default_runtime_kind() -> RuntimeKind {
    RuntimeKind::Unknown
}

/// Structured cache identity for trusted integrations. Populate only from
/// authenticated platform claims, never from repository or user-controlled strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheIdentityInput {
    pub organization_id: String,
    pub project_id: String,
    pub application_id: String,
    pub service_id: String,
    pub trust_domain: String,
}

/// Default official container image used by the Docker backend and Docker image
/// export for a provider language. Users can override it with `--image` or
/// `LINGOPACK_CONTAINER_IMAGE`.
pub fn default_container_image(language: &str, provider_id: &str) -> String {
    use crate::images::{
        BUN_IMAGE, DENO_IMAGE, DOTNET_IMAGE, ELIXIR_IMAGE, GCC_IMAGE, GO_IMAGE, GROOVY_IMAGE,
        HASKELL_IMAGE, JVM_IMAGE, NODE_IMAGE, PERL_IMAGE, PHP_IMAGE, PYTHON_IMAGE, RUBY_IMAGE,
        RUST_IMAGE, SWIFT_IMAGE, UBUNTU_IMAGE,
    };
    let key = format!(
        "{} {}",
        language.to_ascii_lowercase(),
        provider_id.to_ascii_lowercase()
    );
    if key.contains("bun") {
        return BUN_IMAGE.into();
    }
    if key.contains("deno") {
        return DENO_IMAGE.into();
    }
    if key.contains("typescript") || key.contains("javascript") || key.contains("node") {
        // Node 26 is the supported Node builder. Corepack is not required:
        // pnpm/yarn are provisioned directly inside the workspace from npm.
        return NODE_IMAGE.into();
    }
    if key.contains("python") {
        return PYTHON_IMAGE.into();
    }
    if key.contains("rust") {
        return RUST_IMAGE.into();
    }
    if key.contains("golang") || key.contains("go ") || key.ends_with(" go") {
        return GO_IMAGE.into();
    }
    if key.contains("groovy") {
        return GROOVY_IMAGE.into();
    }
    if key.contains("java")
        || key.contains("kotlin")
        || key.contains("scala")
        || key.contains("jvm")
    {
        return JVM_IMAGE.into();
    }
    if key.contains("dotnet")
        || key.contains("csharp")
        || key.contains("fsharp")
        || key.contains("vbnet")
    {
        return DOTNET_IMAGE.into();
    }
    if key.contains("swift") {
        return SWIFT_IMAGE.into();
    }
    if key.contains("ruby") {
        return RUBY_IMAGE.into();
    }
    if key.contains("php") {
        return PHP_IMAGE.into();
    }
    if key.contains("perl") {
        return PERL_IMAGE.into();
    }
    if key.contains("elixir") {
        return ELIXIR_IMAGE.into();
    }
    if key.contains("haskell") {
        return HASKELL_IMAGE.into();
    }
    if key.contains("c++")
        || key.contains(" cpp")
        || key == "c c"
        || key.starts_with("c c ")
        || key.contains("assembly")
        || key.contains("objective-c")
    {
        return GCC_IMAGE.into();
    }
    UBUNTU_IMAGE.into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildRequest {
    pub source_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    #[serde(default)]
    pub backend: BackendKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<SecurityProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_override: Option<NetworkPolicy>,
    #[serde(default = "default_true")]
    pub cache_enabled: bool,
    #[serde(default)]
    pub disable_cache_reuse: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub reproducible: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub json: bool,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub stats: bool,
    #[serde(default = "default_true")]
    pub show_progress: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_policy_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_policy_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_policy_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_scope: Option<String>,
    /// Structured identity supplied by a trusted integration (for example the
    /// trusted integration adapter from authenticated platform claims). Repository
    /// configuration can never populate this field directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_identity: Option<CacheIdentityInput>,
    #[serde(default)]
    pub artifact_formats: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    /// Optional build-stage resource overrides (still capped by policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_cpu: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pids_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_disk: Option<String>,
    #[serde(default)]
    pub keep_workspace: bool,
    #[serde(default)]
    pub no_sign: bool,
    /// Optional container image for the Docker backend and Docker image export.
    /// Defaults to a per-language official image when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// Optional output image reference for Docker image export
    /// (for example `my-app:latest`). Defaults to
    /// `lingopack/<app>:<version>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_tag: Option<String>,
    /// Optimize exported Docker images for size/performance (slim runtime base).
    #[serde(default)]
    pub optimized: bool,
    /// Base image refresh policy for Docker builds: `missing` (default), `always`, or `never`.
    /// `always` refreshes the selected tag before computing the cache key so
    /// security updates invalidate stale cached stages. CLI `--pull` sets this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_policy: Option<String>,
    /// Dependency advisory policy at build time: off (default), warn, or fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_policy: Option<String>,
    /// Operator-only authorization for trusted bare-metal builds, normally set
    /// from `LINGOPACK_BARE_METAL_AUTHORIZED=1`. Repository configuration cannot
    /// set this field.
    #[serde(default)]
    pub operator_bare_metal_authorized: bool,
}

impl BuildRequest {
    pub fn new(source_dir: impl Into<PathBuf>) -> Self {
        Self {
            source_dir: source_dir.into(),
            name: None,
            output_dir: None,
            backend: BackendKind::Auto,
            platform: None,
            architecture: None,
            security_profile: None,
            network_override: None,
            cache_enabled: true,
            disable_cache_reuse: false,
            timeout_secs: None,
            reproducible: false,
            offline: false,
            json: false,
            verbose: false,
            stats: false,
            show_progress: true,
            platform_policy_path: None,
            organization_policy_path: None,
            project_policy_path: None,
            tenant_id: None,
            cache_scope: None,
            artifact_formats: vec!["directory".into()],
            cache_identity: None,
            environment: BTreeMap::new(),
            resource_cpu: None,
            resource_memory: None,
            resource_pids_limit: None,
            resource_disk: None,
            keep_workspace: false,
            no_sign: false,
            container_image: None,
            docker_tag: None,
            optimized: false,
            image_pull_policy: None,
            advisory_policy: None,
            operator_bare_metal_authorized: false,
        }
    }
}

/// Validate common build request fields before planning.
pub fn validate_build_request(request: &BuildRequest) -> Result<()> {
    if let Some(name) = &request.name {
        validate_app_name(name)?;
    }
    if let Some(timeout) = request.timeout_secs {
        if timeout == 0 || timeout > 86_400 {
            return Err(LingoPackError::InvalidInput(
                "timeout must be between 1 and 86400 seconds".into(),
            ));
        }
    }
    if let Some(tag) = &request.docker_tag {
        let trimmed = tag.trim();
        if trimmed.is_empty()
            || trimmed.len() > 255
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            || trimmed.starts_with('-')
        {
            return Err(LingoPackError::InvalidInput(
                "docker_tag must be a non-empty image reference without whitespace".into(),
            ));
        }
    }
    for key in request.environment.keys() {
        validate_env_key(key)?;
    }
    if let Some(policy) = &request.image_pull_policy {
        let normalized = policy.trim().to_ascii_lowercase();
        if !matches!(
            normalized.as_str(),
            "missing" | "always" | "never" | "if-not-present"
        ) {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid image pull policy '{policy}' (expected missing, always, or never)"
            )));
        }
    }
    if let Some(cpu) = request.resource_cpu {
        let millis = (cpu * 1000.0).round();
        if !millis.is_finite() || millis < 1.0 || millis > 1_048_576.0 {
            return Err(LingoPackError::InvalidInput(
                "resource cpu must be > 0 and <= 1024".into(),
            ));
        }
    }
    for (name, value) in [
        ("resource memory", request.resource_memory.as_deref()),
        ("resource disk", request.resource_disk.as_deref()),
    ] {
        if let Some(raw) = value {
            let mib = crate::config::parse_size_mib(raw)?;
            if mib == 0 || mib > 1_048_576 {
                return Err(LingoPackError::InvalidInput(format!(
                    "{name} must be between 1MiB and 1024GiB"
                )));
            }
        }
    }
    if let Some(pids) = request.resource_pids_limit {
        if pids == 0 || pids > 1_000_000 {
            return Err(LingoPackError::InvalidInput(
                "resource pids limit must be between 1 and 1000000".into(),
            ));
        }
    }
    for format in &request.artifact_formats {
        match format.as_str() {
            "directory" | "bundle" | "oci" | "docker" | "docker-daemon" | "executable"
            | "static-directory" => {}
            other => {
                return Err(LingoPackError::InvalidInput(format!(
                    "unsupported artifact format '{other}'"
                )))
            }
        }
    }
    if request.reproducible && !request.offline {
        // Reproducible builds may use network only for prefetching; the executor
        // applies stricter environment controls. No error here.
    }
    Ok(())
}

/// Effective resource limits enforced outside the build process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(default = "default_cpu_millis")]
    pub cpu_millis: u32,
    #[serde(default = "default_memory_mib")]
    pub memory_mib: u64,
    #[serde(default = "default_pids")]
    pub pids_limit: u32,
    #[serde(default = "default_disk_mib")]
    pub disk_mib: u64,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "default_file_size_mib")]
    pub max_file_size_mib: u64,
    #[serde(default = "default_nofile")]
    pub nofile: u64,
}

fn default_cpu_millis() -> u32 {
    // Use the available CPU envelope (up to the 8-CPU platform cap) so cold
    // compiler builds use the whole worker without requesting more CPUs than a
    // smaller CI/Docker host has (Docker rejects `--cpus` above host capacity).
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4)
        .clamp(1, 8);
    cores * 1000
}
fn default_memory_mib() -> u64 {
    8192
}
fn default_pids() -> u32 {
    4096
}
fn default_disk_mib() -> u64 {
    16384
}
fn default_timeout_secs() -> u64 {
    1800
}
fn default_output_bytes() -> u64 {
    16 * 1024 * 1024
}
fn default_file_size_mib() -> u64 {
    512
}
fn default_nofile() -> u64 {
    4096
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_millis: default_cpu_millis(),
            memory_mib: default_memory_mib(),
            pids_limit: default_pids(),
            disk_mib: default_disk_mib(),
            timeout_secs: default_timeout_secs(),
            max_output_bytes: default_output_bytes(),
            max_file_size_mib: default_file_size_mib(),
            nofile: default_nofile(),
        }
    }
}

impl ResourceLimits {
    pub fn validate(&self) -> Result<()> {
        if self.cpu_millis == 0 || self.cpu_millis > 1_048_576 {
            return Err(LingoPackError::InvalidPlan(
                "cpu_millis must be between 1 and 1048576".into(),
            ));
        }
        for (name, value, max) in [
            ("memory_mib", self.memory_mib, 1_048_576u64),
            ("pids_limit", self.pids_limit as u64, 1_000_000),
            ("disk_mib", self.disk_mib, 1_048_576),
            ("timeout_secs", self.timeout_secs, 86_400),
            ("max_output_bytes", self.max_output_bytes, 1_073_741_824),
            ("max_file_size_mib", self.max_file_size_mib, 1_048_576),
            ("nofile", self.nofile, 1_048_576),
        ] {
            if value == 0 || value > max {
                return Err(LingoPackError::InvalidPlan(format!(
                    "{name} must be between 1 and {max}"
                )));
            }
        }
        Ok(())
    }
    /// Element-wise minimum, used to merge platform caps with project requests.
    pub fn tighten(&self, other: &Self) -> Self {
        Self {
            cpu_millis: self.cpu_millis.min(other.cpu_millis),
            memory_mib: self.memory_mib.min(other.memory_mib),
            pids_limit: self.pids_limit.min(other.pids_limit),
            disk_mib: self.disk_mib.min(other.disk_mib),
            timeout_secs: self.timeout_secs.min(other.timeout_secs),
            max_output_bytes: self.max_output_bytes.min(other.max_output_bytes),
            max_file_size_mib: self.max_file_size_mib.min(other.max_file_size_mib),
            nofile: self.nofile.min(other.nofile),
        }
    }
}

/// Validate a provider plan fully before converting it into IR.
pub fn validate_provider_plan(plan: &ProviderPlan) -> Result<()> {
    if plan.stages.is_empty() {
        return Err(LingoPackError::InvalidPlan(format!(
            "provider '{}' produced no stages",
            plan.provider_id
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    for stage in &plan.stages {
        validate_stage_id(&stage.id)?;
        if !ids.insert(stage.id.clone()) {
            return Err(LingoPackError::InvalidPlan(format!(
                "duplicate stage id '{}'",
                stage.id
            )));
        }
        validate_relative_path(&stage.working_directory, true)?;
        if stage.commands.is_empty() {
            return Err(LingoPackError::InvalidPlan(format!(
                "stage '{}' has no commands; every planned stage must be executable",
                stage.id
            )));
        }
        for command in &stage.commands {
            match (&command.shell, command.argv.is_empty()) {
                (Some(script), _) if script.trim().is_empty() => {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' has an empty shell command",
                        stage.id
                    )))
                }
                (Some(_), true) => {}
                (None, false) if command.argv[0].trim().is_empty() => {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' has an empty argv[0]",
                        stage.id
                    )))
                }
                (None, true) => {
                    return Err(LingoPackError::InvalidPlan(format!(
                        "stage '{}' command has neither argv nor shell script",
                        stage.id
                    )))
                }
                _ => {}
            }
            if command.argv.iter().any(|arg| arg.contains('\0'))
                || command.shell.as_ref().is_some_and(|s| s.contains('\0'))
            {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' contains a NUL byte in a command",
                    stage.id
                )));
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
        }
        for path in &stage.cache.paths {
            validate_relative_path(path, true)?;
        }
        if !stage.working_directory.is_empty() {
            validate_relative_path(&stage.working_directory, true)?;
        }
    }
    for stage in &plan.stages {
        for dep in &stage.depends_on {
            if !ids.contains(dep) {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' depends on unknown stage '{dep}'",
                    stage.id
                )));
            }
            if dep == &stage.id {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' depends on itself",
                    stage.id
                )));
            }
        }
    }
    for path in &plan.artifact.include {
        if path == "." {
            continue;
        }
        if path.contains('*') || path.contains('?') || path.contains('[') {
            crate::path::validate_relative_pattern(path)?;
        } else {
            validate_relative_path(path, false)?;
        }
    }
    for path in &plan.artifact.exclude {
        if path.contains('*') || path.contains('?') || path.contains('[') {
            crate::path::validate_relative_pattern(path)?;
        } else {
            validate_relative_path(path, false)?;
        }
    }
    validate_relative_path(&plan.runtime.working_directory, true)?;
    if let Some(port) = plan.runtime.port {
        if port == 0 {
            return Err(LingoPackError::InvalidPlan(
                "runtime port must be 1..=65535".into(),
            ));
        }
    }
    for env in &plan.runtime.required_env {
        validate_env_key(&env.name)?;
    }
    for component in &plan.runtime.components {
        validate_relative_path(&component.working_directory, true)?;
        for env in &component.required_env {
            validate_env_key(&env.name)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_policy_parses_and_serializes() {
        assert_eq!(
            "deny".parse::<NetworkPolicy>().unwrap(),
            NetworkPolicy::Deny
        );
        let allowlist: NetworkPolicy =
            serde_json::from_str(r#"{"allowlist":["registry.npmjs.org"]}"#).unwrap();
        assert_eq!(
            allowlist,
            NetworkPolicy::Allowlist(vec!["registry.npmjs.org".into()])
        );
        assert!(NetworkPolicy::Deny.restrict_with(&NetworkPolicy::Allow) == NetworkPolicy::Deny);
        assert!(!NetworkPolicy::Deny.allows_stage_network(StageNetwork::Registries));
        assert!(NetworkPolicy::Allow.allows_stage_network(StageNetwork::Registries));
    }

    #[test]
    fn network_allowlist_validates_entries_and_rejects_bad_input() {
        let parsed: NetworkPolicy = serde_json::from_str(
            r#"{"allowlist":["registry.npmjs.org","registry.npmjs.org:443","*.githubusercontent.com","*.githubusercontent.com:443","203.0.113.10","203.0.113.10:443","[2001:db8::1]:443","203.0.113.0/24","2001:db8::/32"]}"#,
        )
        .unwrap();
        assert_eq!(parsed.as_str(), "allowlist");
        assert!(parsed.allows_stage_network(StageNetwork::Registries));
        assert!(NetworkPolicy::Allowlist(vec!["example.com".into()])
            .to_string()
            .contains("example.com"));
        for bad in [
            r#"{"allowlist":[]}"#,
            r#"{"allowlist":["*"]}"#,
            r#"{"allowlist":["https://example.com"]}"#,
            r#"{"allowlist":["user@example.com"]}"#,
            r#"{"allowlist":["example..com"]}"#,
            r#"{"allowlist":["*.com."]}"#,
            r#"{"allowlist":["203.0.113.0/33"]}"#,
            r#"{"allowlist":["not-an-ip/24"]}"#,
            r#"{"allowlist":["example.com:0"]}"#,
            r#"{"allowlist":["example.com:65536"]}"#,
            r#"{"allowlist":["example.com:443:8443"]}"#,
        ] {
            assert!(
                serde_json::from_str::<NetworkPolicy>(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn provider_plan_validation_catches_empty_and_bad_stages() {
        let mut plan = ProviderPlan::default();
        assert!(validate_provider_plan(&plan).is_err());
        plan.provider_id = "test".into();
        plan.stages.push(StageDraft::new(
            "build",
            StageKind::Build,
            vec![CommandDraft::argv(["true"])],
        ));
        assert!(validate_provider_plan(&plan).is_ok());
        plan.stages[0].outputs.push("../escape".into());
        assert!(validate_provider_plan(&plan).is_err());
    }

    #[test]
    fn backend_and_profile_aliases_parse() {
        assert_eq!(
            "sandbox-exec".parse::<BackendKind>().unwrap(),
            BackendKind::SandboxExec
        );
        assert_eq!(
            "rootless-oci".parse::<BackendKind>().unwrap(),
            BackendKind::Oci
        );
        assert_eq!(
            "trusted".parse::<SecurityProfile>().unwrap(),
            SecurityProfile::TrustedBareMetal
        );
        assert_eq!(
            "static".parse::<RuntimeKind>().unwrap(),
            RuntimeKind::StaticSite
        );
    }
}
