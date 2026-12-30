use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};

use crate::coverage::Maturity;
use crate::digest::Digest;
use crate::error::{LingoPackError, Result};
use crate::ids::{validate_app_name, validate_env_key};
use crate::model::{BackendKind, HealthCheckDraft, NetworkPolicy, RuntimeKind, SecurityProfile};
use crate::path::{validate_relative_path, validate_relative_pattern};
use crate::version::CONFIG_SCHEMA_VERSION;

/// Optional repository configuration (`lingopack.toml`). Every field is typed;
/// unknown keys are rejected so a typo cannot silently weaken a build.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub application: ApplicationConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<StartConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<ToolchainConfig>,
}

fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<RuntimeKind>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_directory: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<RuntimeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthCheckDraft>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceConfig {
    /// CPU cores, e.g. `4` or `1.5`. Converted to millicores by policy validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    #[serde(
        default,
        deserialize_with = "de_opt_size",
        skip_serializing_if = "Option::is_none"
    )]
    pub memory: Option<String>,
    #[serde(
        default,
        deserialize_with = "de_opt_size",
        skip_serializing_if = "Option::is_none"
    )]
    pub disk: Option<String>,
    #[serde(
        default,
        deserialize_with = "de_opt_duration",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
    #[serde(
        default,
        deserialize_with = "de_opt_size",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_output: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<SecurityProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_backend: Option<BackendKind>,
    /// Accepted in parsing only so validation can reject any attempt by a
    /// repository to self-authorize bare-metal execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_bare_metal: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_mb: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_discover: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formats: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolchainConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executables: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<CompilerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ValueOrString {
    Value(u64),
    String(String),
}

fn de_opt_size<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(value) = Option::<ValueOrString>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match value {
        ValueOrString::String(text) => Ok(Some(text)),
        ValueOrString::Value(number) => Ok(Some(format!("{number}MiB"))),
    }
}

fn de_opt_duration<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(value) = Option::<ValueOrString>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match value {
        ValueOrString::Value(number) => Ok(Some(number)),
        ValueOrString::String(text) => parse_duration_secs(&text)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// Parse `30`, `30s`, `5m`, `2h`, `1d` into seconds.
pub fn parse_duration_secs(raw: &str) -> Result<u64> {
    let text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err(LingoPackError::Config("duration must not be empty".into()));
    }
    let (number, multiplier) = match text.chars().last() {
        Some('s') => (&text[..text.len() - 1], 1u64),
        Some('m') => (&text[..text.len() - 1], 60),
        Some('h') => (&text[..text.len() - 1], 3600),
        Some('d') => (&text[..text.len() - 1], 86_400),
        _ => (text.as_str(), 1),
    };
    let value: u64 = number
        .trim()
        .parse()
        .map_err(|_| LingoPackError::Config(format!("invalid duration '{raw}'")))?;
    let seconds = value
        .checked_mul(multiplier)
        .ok_or_else(|| LingoPackError::Config(format!("duration '{raw}' is too large")))?;
    if seconds == 0 {
        return Err(LingoPackError::Config(format!(
            "duration '{raw}' must be greater than zero"
        )));
    }
    Ok(seconds)
}

/// Parse a byte-size string into MiB (rounded up, minimum 1 MiB for non-zero).
/// Supports B, KiB/KB, MiB/MB, GiB/GB, TiB/TB; an integer is interpreted as MiB.
pub fn parse_size_mib(raw: &str) -> Result<u64> {
    let text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err(LingoPackError::Config("size must not be empty".into()));
    }
    if let Ok(number) = text.parse::<u64>() {
        if number == 0 {
            return Err(LingoPackError::Config(
                "size must be greater than zero".into(),
            ));
        }
        return Ok(number);
    }
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number_text, unit) = text.split_at(split);
    let number: f64 = number_text
        .parse()
        .map_err(|_| LingoPackError::Config(format!("invalid size '{raw}'")))?;
    if !number.is_finite() || number <= 0.0 {
        return Err(LingoPackError::Config(format!(
            "size '{raw}' must be positive"
        )));
    }
    let multiplier: f64 = match unit.trim() {
        "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "ki" | "kib" => 1024.0,
        "m" | "mb" => 1_000_000.0,
        "mi" | "mib" => 1024.0_f64.powi(2),
        "g" | "gb" => 1_000_000_000.0,
        "gi" | "gib" => 1024.0_f64.powi(3),
        "t" | "tb" => 1_000_000_000_000.0,
        "ti" | "tib" => 1024.0_f64.powi(4),
        other => {
            return Err(LingoPackError::Config(format!(
                "unknown size unit '{other}' in '{raw}'"
            )))
        }
    };
    let bytes = number * multiplier;
    let mib = (bytes / (1024.0 * 1024.0)).ceil();
    if !mib.is_finite() || mib < 1.0 || mib > (u64::MAX as f64) {
        return Err(LingoPackError::Config(format!(
            "size '{raw}' is out of range"
        )));
    }
    Ok(mib as u64)
}

impl RepoConfig {
    /// Read `lingopack.toml` from a project directory if it exists.
    pub fn load_from_dir(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join("lingopack.toml");
        if !path.exists() {
            return Ok(None);
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() {
            return Err(LingoPackError::Config(
                "lingopack.toml must be a regular file, not a symlink".into(),
            ));
        }
        if metadata.len() > 1024 * 1024 {
            return Err(LingoPackError::Config(
                "lingopack.toml exceeds the 1 MiB configuration limit".into(),
            ));
        }
        let text = std::fs::read_to_string(&path)?;
        let config: RepoConfig = toml::from_str(&text)?;
        config.validate()?;
        Ok(Some(config))
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(LingoPackError::Config(format!(
                "unsupported lingopack.toml schema_version {} (this release supports {})",
                self.schema_version, CONFIG_SCHEMA_VERSION
            )));
        }
        if let Some(name) = &self.application.name {
            validate_app_name(name)?;
        }
        if let Some(build) = &self.build {
            if let Some(command) = &build.command {
                if command.trim().is_empty() {
                    return Err(LingoPackError::Config(
                        "build.command must not be empty".into(),
                    ));
                }
            }
            if let Some(command) = &build.install_command {
                if command.trim().is_empty() {
                    return Err(LingoPackError::Config(
                        "build.install_command must not be empty".into(),
                    ));
                }
            }
            if let Some(dir) = &build.working_directory {
                validate_relative_path(dir, true)?;
            }
            if let Some(dir) = &build.output_directory {
                validate_relative_pattern(dir)?;
            }
            for key in build.environment.keys() {
                validate_env_key(key)?;
            }
        }
        if let Some(start) = &self.start {
            if let Some(command) = &start.command {
                if command.trim().is_empty() {
                    return Err(LingoPackError::Config(
                        "start.command must not be empty".into(),
                    ));
                }
            }
            if let Some(dir) = &start.working_directory {
                validate_relative_path(dir, true)?;
            }
            if let Some(port) = start.port {
                if port == 0 {
                    return Err(LingoPackError::Config(
                        "start.port must be between 1 and 65535".into(),
                    ));
                }
            }
            if let Some(health) = &start.healthcheck {
                if health.kind.trim().is_empty() || health.target.trim().is_empty() {
                    return Err(LingoPackError::Config(
                        "start.healthcheck requires non-empty type and target".into(),
                    ));
                }
            }
        }
        if let Some(resources) = &self.resources {
            if let Some(cpu) = resources.cpu {
                if !cpu.is_finite() || cpu <= 0.0 || cpu > 1024.0 {
                    return Err(LingoPackError::Config(
                        "resources.cpu must be > 0 and <= 1024".into(),
                    ));
                }
            }
            if let Some(memory) = &resources.memory {
                parse_size_mib(memory)?;
            }
            if let Some(disk) = &resources.disk {
                parse_size_mib(disk)?;
            }
            if let Some(max_output) = &resources.max_output {
                parse_size_mib(max_output)?;
            }
            if let Some(pids) = resources.pids_limit {
                if pids == 0 || pids > 1_000_000 {
                    return Err(LingoPackError::Config(
                        "resources.pids_limit must be between 1 and 1000000".into(),
                    ));
                }
            }
        }
        if let Some(security) = &self.security {
            if security.allow_bare_metal == Some(true) {
                return Err(LingoPackError::Policy(
                    "repository configuration cannot authorize bare-metal execution; only platform policy and an explicit operator flag can".into(),
                ));
            }
        }
        if let Some(cache) = &self.cache {
            if let Some(isolation) = &cache.isolation {
                if isolation != "tenant" {
                    return Err(LingoPackError::Policy(
                        "cache.isolation must be 'tenant'; shared cache reuse requires platform policy, not repository configuration".into(),
                    ));
                }
            }
            if let Some(scope) = &cache.scope {
                if scope.is_empty()
                    || scope.len() > 128
                    || scope.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(LingoPackError::Config(
                        "cache.scope must be 1..=128 non-whitespace characters".into(),
                    ));
                }
            }
            if let Some(size) = cache.max_size_mb {
                if size == 0 {
                    return Err(LingoPackError::Config(
                        "cache.max_size_mb must be greater than zero".into(),
                    ));
                }
            }
        }
        if let Some(artifacts) = &self.artifacts {
            if let Some(directory) = &artifacts.directory {
                validate_relative_pattern(directory)?;
            }
            for pattern in artifacts
                .include
                .iter()
                .flatten()
                .chain(artifacts.exclude.iter().flatten())
            {
                validate_relative_pattern(pattern)?;
            }
            if let Some(formats) = &artifacts.formats {
                for format in formats {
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
                        return Err(LingoPackError::Config(format!(
                            "unsupported artifacts format '{format}'"
                        )));
                    }
                }
            }
        }
        if let Some(toolchain) = &self.toolchain {
            if toolchain.provider.is_none() && toolchain.id.is_none() {
                return Err(LingoPackError::Config(
                    "toolchain requires either provider or id".into(),
                ));
            }
            if toolchain.provider.is_some() && toolchain.id.is_some() {
                return Err(LingoPackError::Config(
                    "toolchain.provider and toolchain.id are mutually exclusive".into(),
                ));
            }
            if let Some(id) = &toolchain.id {
                if id.is_empty()
                    || id.len() > 64
                    || !id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    return Err(LingoPackError::Config(format!(
                        "invalid custom toolchain id '{id}'"
                    )));
                }
            }
            if toolchain.archive_url.is_some() != toolchain.archive_sha256.is_some() {
                return Err(LingoPackError::Config(
                    "toolchain.archive_url and toolchain.archive_sha256 must be provided together"
                        .into(),
                ));
            }
            if let Some(url) = &toolchain.archive_url {
                if !url.starts_with("https://") {
                    return Err(LingoPackError::Config(
                        "toolchain.archive_url must use https://".into(),
                    ));
                }
            }
            if let Some(sha) = &toolchain.archive_sha256 {
                Digest::from_hex(sha).map_err(|_| {
                    LingoPackError::Config(
                        "toolchain.archive_sha256 must be a 64-character SHA-256 digest".into(),
                    )
                })?;
            }
            if let Some(compiler) = &toolchain.compiler {
                if compiler
                    .command
                    .as_deref()
                    .is_none_or(|c| c.trim().is_empty())
                {
                    return Err(LingoPackError::Config(
                        "toolchain.compiler.command must not be empty".into(),
                    ));
                }
            }
            for key in toolchain.environment.iter().flat_map(|e| e.keys()) {
                validate_env_key(key)?;
            }
        }
        Ok(())
    }

    pub fn application_name(&self) -> Option<&str> {
        self.application.name.as_deref()
    }
    pub fn schema_maturity() -> Maturity {
        Maturity::ProductionValidated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_configuration() {
        let text = r#"
schema_version = 1
[application]
name = "my-app"
[build]
command = "npm run build"
working_directory = "."
[start]
command = "npm run start"
port = 3000
[resources]
cpu = 4
memory = "4GiB"
timeout = 1800
[security]
profile = "hardened"
network = "deny"
execution_backend = "auto"
[cache]
enabled = true
isolation = "tenant"
scope = "my-app"
[artifacts]
directory = "dist"
[toolchain]
provider = "node"
version = "22"
"#;
        let config: RepoConfig = toml::from_str(text).unwrap();
        config.validate().unwrap();
        assert_eq!(config.application.name.as_deref(), Some("my-app"));
        assert_eq!(
            config.build.as_ref().unwrap().command.as_deref(),
            Some("npm run build")
        );
        assert_eq!(parse_size_mib("4GiB").unwrap(), 4096);
        assert_eq!(parse_size_mib("1.5GB").unwrap(), 1431);
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
    }

    #[test]
    fn rejects_unknown_keys_and_repo_bare_metal_authorization() {
        assert!(toml::from_str::<RepoConfig>("[build]\ncommnd = \"x\"").is_err());
        let text = "[security]\nallow_bare_metal = true\n";
        let config: RepoConfig = toml::from_str(text).unwrap();
        assert!(matches!(config.validate(), Err(LingoPackError::Policy(_))));
        let text = "[cache]\nisolation = \"none\"\n";
        let config: RepoConfig = toml::from_str(text).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_custom_toolchain_shape() {
        let text = r#"
[toolchain]
id = "example-language"
version = "1.0.0"
archive_url = "https://example.invalid/toolchain.tar.gz"
archive_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[toolchain.compiler]
command = "examplec"
arguments = ["-O", "release"]
"#;
        let config: RepoConfig = toml::from_str(text).unwrap();
        config.validate().unwrap();
        let bad = text.replace("https://", "http://");
        let config: RepoConfig = toml::from_str(&bad).unwrap();
        assert!(config.validate().is_err());
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_toml_text_never_panics(input in ".*") {
            let _ = toml::from_str::<RepoConfig>(&input);
        }

        #[test]
        fn valid_application_config_roundtrips(name in "[a-z][a-z0-9-]{0,30}") {
            let config = RepoConfig {
                application: ApplicationConfig {
                    name: Some(name.clone()),
                    ..Default::default()
                },
                ..Default::default()
            };
            let text = toml::to_string(&config).unwrap();
            let parsed: RepoConfig = toml::from_str(&text).unwrap();
            prop_assert_eq!(parsed.application.name.as_deref(), Some(name.as_str()));
        }

        #[test]
        fn unknown_config_keys_are_always_rejected(key in "[a-z][a-z0-9_]{1,20}") {
            let text = format!("[{key}]\nvalue = 1\n");
            let parsed = toml::from_str::<RepoConfig>(&text);
            prop_assert!(parsed.is_err(), "unknown top-level table {key} was accepted");
        }
    }
}
