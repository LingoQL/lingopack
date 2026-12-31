use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::StageKind;

/// Stable, machine-readable category for a build failure.
///
/// Categories are additive across releases: new categories may be added, but
/// existing snake_case names never change. The pre-existing
/// [LingoPackError::code] values and human-readable messages are unchanged;
/// this classification is an additional layer for diagnostics, automation, and
/// report grouping that distinguishes LingoPack-side problems from project or
/// environment problems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    /// The build exceeded a configured resource budget (workspace size, memory,
    /// CPU, or time quota).
    ResourceLimit,
    /// A security or policy gate stopped the build (sandbox violation, denied
    /// network access, secret leak, or an integrity check failure).
    SandboxViolation,
    /// A package registry, download, or network request failed or timed out.
    NetworkRegistryError,
    /// A required compiler, runtime, or package-manager executable is missing
    /// from the build environment.
    MissingSystemDependency,
    /// LingoPack has no provider or supported plan for the detected project.
    UnsupportedProjectShape,
    /// The project's own build command failed (compiler, linker, test, or
    /// package-manager error).
    AppBuildError,
    /// The project configuration or requested build input is invalid.
    ConfigurationError,
    /// The build was cancelled (for example with Ctrl-C).
    Cancelled,
    /// An unexpected LingoPack-internal or host-side error.
    InternalError,
}

impl FailureCategory {
    /// Every category, in stable declaration order. Useful for schema tests,
    /// report generators, and documentation.
    pub const ALL: [FailureCategory; 9] = [
        Self::ResourceLimit,
        Self::SandboxViolation,
        Self::NetworkRegistryError,
        Self::MissingSystemDependency,
        Self::UnsupportedProjectShape,
        Self::AppBuildError,
        Self::ConfigurationError,
        Self::Cancelled,
        Self::InternalError,
    ];

    /// Stable snake_case identifier used in JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ResourceLimit => "resource_limit",
            Self::SandboxViolation => "sandbox_violation",
            Self::NetworkRegistryError => "network_registry_error",
            Self::MissingSystemDependency => "missing_system_dependency",
            Self::UnsupportedProjectShape => "unsupported_project_shape",
            Self::AppBuildError => "app_build_error",
            Self::ConfigurationError => "configuration_error",
            Self::Cancelled => "cancelled",
            Self::InternalError => "internal_error",
        }
    }

    /// One-line human explanation of what this category means.
    pub fn summary(self) -> &'static str {
        match self {
            Self::ResourceLimit => {
                "the build exceeded a configured resource budget (workspace size, memory, CPU, or time)"
            }
            Self::SandboxViolation => {
                "the build was blocked by a security, policy, or integrity gate"
            }
            Self::NetworkRegistryError => {
                "the build could not reach a package registry or another network dependency"
            }
            Self::MissingSystemDependency => {
                "a required compiler, runtime, or package-manager executable is missing from the environment"
            }
            Self::UnsupportedProjectShape => {
                "LingoPack has no provider or supported plan for this project shape"
            }
            Self::AppBuildError => {
                "the project's own build command failed (compiler, linker, or package-manager error)"
            }
            Self::ConfigurationError => {
                "the project configuration or a requested build input is invalid"
            }
            Self::Cancelled => "the build was cancelled before completion",
            Self::InternalError => "an unexpected LingoPack-internal or host error occurred",
        }
    }

    /// Actionable next step for a human reading the failure.
    pub fn hint(self) -> &'static str {
        match self {
            Self::ResourceLimit => {
                "Reduce build output or raise the configured limit (for workspace size, LINGOPACK_WORKSPACE_MAX_MIB=0 disables the cap; for container builds, raise the plan resources)."
            }
            Self::SandboxViolation => {
                "Inspect the effective policy and sandbox preflight with 'lingopack security check <path>'; remove denied paths/network access or adjust the policy."
            }
            Self::NetworkRegistryError => {
                "Check registry connectivity and credentials, confirm the network policy permits dependency downloads, and retry; transient DNS/TLS/registry errors can be retried."
            }
            Self::MissingSystemDependency => {
                "Install the missing compiler/runtime/package manager, or install a verified toolchain with 'lingopack toolchain install' and re-run."
            }
            Self::UnsupportedProjectShape => {
                "Add a lingopack.toml with a '[build] command' for a custom build, or commit a recognised project manifest; run 'lingopack plan <path> --json' to inspect detection."
            }
            Self::AppBuildError => {
                "Re-run with '--verbose --keep-workspace', read the compiler/linker/package-manager output above, fix the project, and rebuild."
            }
            Self::ConfigurationError => {
                "Validate the project and plan with 'lingopack validate <path>' and 'lingopack plan <path> --json', then fix the configuration or command-line input."
            }
            Self::Cancelled => "Re-run the build when ready; completed stages are reused from cache.",
            Self::InternalError => {
                "Run 'lingopack doctor --fix --verbose' and re-run with '--verbose --keep-workspace'; report the diagnostics if the failure persists."
            }
        }
    }

    /// True when the failure is most likely caused by the project, its
    /// configuration, or its build environment rather than by a LingoPack bug.
    pub fn is_project_problem(self) -> bool {
        matches!(
            self,
            Self::AppBuildError
                | Self::MissingSystemDependency
                | Self::NetworkRegistryError
                | Self::UnsupportedProjectShape
                | Self::ConfigurationError
        )
    }
}

impl std::fmt::Display for FailureCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Observable evidence for a failed (or timed-out) stage command.
///
/// The classifier deliberately only looks at already-captured, redactable
/// evidence: the argv program, the exit status, and the combined stage output.
/// It is pure so it can be unit-tested without running a sandbox.
#[derive(Debug, Clone, Copy, Default)]
pub struct StageFailureContext<'a> {
    /// Stage identifier from the build plan.
    pub stage: &'a str,
    /// Stage kind from the build plan.
    pub stage_kind: StageKind,
    /// Program that was executed (first argv element), when known.
    pub program: Option<&'a str>,
    /// Exit status reported by the sandbox, when the command exited.
    pub exit_code: Option<i32>,
    /// Combined stdout/stderr captured from the stage command.
    pub stdio: &'a str,
    /// True when the sandbox stopped the command because its timeout elapsed.
    pub timed_out: bool,
}

/// Classify a failed stage command from its observable evidence.
///
/// The ordering matters: explicit resource-limit markers and well-known
/// network/registry failures win over a generic non-zero exit; a missing
/// command (exit 127, or a shell "command not found" message) maps to
/// [FailureCategory::MissingSystemDependency]; a timeout during an install
/// or prepare stage is treated as a registry/network failure while a build
/// stage timeout stays an application build failure; everything else is an
/// application build failure.
pub fn classify_stage_failure(evidence: &StageFailureContext<'_>) -> FailureCategory {
    let text = evidence.stdio.to_ascii_lowercase();
    let program = program_basename(evidence.program.unwrap_or_default());
    let install_like = matches!(evidence.stage_kind, StageKind::Install | StageKind::Prepare)
        || is_package_manager(&program);

    if has_resource_limit_marker(&text) {
        return FailureCategory::ResourceLimit;
    }
    if has_network_marker(&text, install_like) {
        return FailureCategory::NetworkRegistryError;
    }
    if evidence.timed_out {
        return if matches!(evidence.stage_kind, StageKind::Install | StageKind::Prepare) {
            FailureCategory::NetworkRegistryError
        } else {
            FailureCategory::AppBuildError
        };
    }
    if evidence.exit_code == Some(127) || output_says_command_not_found(&text) {
        return FailureCategory::MissingSystemDependency;
    }
    if evidence.exit_code == Some(126)
        && contains_any(
            &text,
            &["permission denied", "not executable", "cannot execute"],
        )
    {
        return FailureCategory::MissingSystemDependency;
    }
    if evidence.exit_code == Some(137) {
        // SIGKILL is almost always the kernel/container OOM killer or a
        // resource-budget enforcement kill.
        return FailureCategory::ResourceLimit;
    }
    FailureCategory::AppBuildError
}

/// Serializable diagnostic for a build failure. Used by CLI JSON output and
/// suitable for reports; the legacy code, message, and exit_code fields are
/// preserved alongside the added category, summary, and hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureDiagnostic {
    /// Stable machine-readable failure category.
    pub category: FailureCategory,
    /// Existing stable machine-readable error code (unchanged).
    pub code: String,
    /// Existing human-readable error message (unchanged).
    pub message: String,
    /// Process exit code the CLI uses.
    pub exit_code: i32,
    /// Stage identifier for stage-level failures; omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// One-line explanation of the category.
    pub summary: String,
    /// Actionable remediation hint for humans.
    pub hint: String,
}

/// Typed error type used across all libraries. The CLI maps variants to stable
/// exit codes and structured error codes without losing the underlying cause.
#[derive(Debug, Error)]
pub enum LingoPackError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML parse error: {0}")]
    TomlParse(String),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("invalid build plan: {0}")]
    InvalidPlan(String),
    #[error("policy violation: {0}")]
    Policy(String),
    #[error("security violation: {0}")]
    Security(String),
    #[error("execution backend error: {0}")]
    Backend(String),
    #[error("stage '{stage}' failed: {message}")]
    StageFailed {
        stage: String,
        message: String,
        /// Structured classification computed from the stage exit evidence.
        category: FailureCategory,
    },
    #[error("stage '{stage}' timed out after {seconds}s")]
    StageTimeout {
        stage: String,
        seconds: u64,
        /// Structured classification computed from the stage kind and output.
        category: FailureCategory,
    },
    #[error("build cancelled")]
    Cancelled,
    #[error("cache error: {0}")]
    Cache(String),
    #[error("toolchain error: {0}")]
    Toolchain(String),
    #[error("artifact error: {0}")]
    Artifact(String),
    #[error("integration error: {0}")]
    Integration(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("{0}")]
    Other(String),
}

impl LingoPackError {
    /// Stable machine-readable error code for JSON output.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io_error",
            Self::Json(_) => "json_error",
            Self::TomlParse(_) | Self::Config(_) => "configuration_error",
            Self::InvalidPlan(_) => "invalid_plan",
            Self::Policy(_) => "policy_violation",
            Self::Security(_) => "security_violation",
            Self::Backend(_) => "backend_error",
            Self::StageFailed { .. } => "stage_failed",
            Self::StageTimeout { .. } => "stage_timeout",
            Self::Cancelled => "cancelled",
            Self::Cache(_) => "cache_error",
            Self::Toolchain(_) => "toolchain_error",
            Self::Artifact(_) => "artifact_error",
            Self::Integration(_) => "integration_error",
            Self::Unsupported(_) => "unsupported",
            Self::InvalidInput(_) => "invalid_input",
            Self::Verification(_) => "verification_failed",
            Self::Other(_) => "error",
        }
    }

    /// Stable failure category for diagnostics, automation, and report grouping.
    ///
    /// The mapping never changes the existing [Self::code] or message text;
    /// it adds a coarser axis that distinguishes project/build failures from
    /// LingoPack-side or environment failures.
    pub fn category(&self) -> FailureCategory {
        match self {
            Self::Io(error) => classify_failure_message(&error.to_string()),
            Self::Json(_) => FailureCategory::InternalError,
            Self::TomlParse(_) | Self::Config(_) | Self::InvalidInput(_) => {
                FailureCategory::ConfigurationError
            }
            Self::InvalidPlan(message) => classify_invalid_plan(message),
            Self::Policy(_) | Self::Security(_) => FailureCategory::SandboxViolation,
            Self::Backend(message) => classify_failure_message(message),
            Self::StageFailed { category, .. } | Self::StageTimeout { category, .. } => *category,
            Self::Cancelled => FailureCategory::Cancelled,
            Self::Cache(message) => classify_failure_message(message),
            Self::Toolchain(message) => classify_toolchain(message),
            Self::Artifact(_) => FailureCategory::InternalError,
            Self::Integration(message) => classify_failure_message(message),
            Self::Unsupported(_) => FailureCategory::UnsupportedProjectShape,
            Self::Verification(_) => FailureCategory::SandboxViolation,
            Self::Other(message) => classify_failure_message(message),
        }
    }

    /// Stage identifier for stage-level failures, when available.
    pub fn stage(&self) -> Option<&str> {
        match self {
            Self::StageFailed { stage, .. } | Self::StageTimeout { stage, .. } => Some(stage),
            _ => None,
        }
    }

    /// Build a serializable diagnostic that preserves the legacy code/message
    /// fields and adds the stable category, summary, and hint.
    pub fn diagnostic(&self) -> FailureDiagnostic {
        let category = self.category();
        FailureDiagnostic {
            category,
            code: self.code().to_string(),
            message: self.to_string(),
            exit_code: self.exit_code(),
            stage: self.stage().map(str::to_string),
            summary: category.summary().to_string(),
            hint: category.hint().to_string(),
        }
    }

    /// Process exit code. Security and policy failures are distinct from ordinary
    /// build failures so automation can react without parsing prose.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidInput(_) | Self::Config(_) | Self::TomlParse(_) | Self::InvalidPlan(_) => {
                2
            }
            Self::Policy(_) | Self::Security(_) | Self::Verification(_) => 3,
            Self::Unsupported(_) => 4,
            Self::Toolchain(_) | Self::Backend(_) => 5,
            Self::Cancelled => 130,
            _ => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, LingoPackError>;

impl From<toml::de::Error> for LingoPackError {
    fn from(error: toml::de::Error) -> Self {
        Self::TomlParse(error.to_string())
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn program_basename(program: &str) -> String {
    program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase()
}

fn is_package_manager(program: &str) -> bool {
    matches!(
        program,
        "npm"
            | "npx"
            | "yarn"
            | "pnpm"
            | "bun"
            | "pip"
            | "pip3"
            | "uv"
            | "poetry"
            | "pipenv"
            | "cargo"
            | "go"
            | "mvn"
            | "mvnw"
            | "gradle"
            | "gradlew"
            | "composer"
            | "bundle"
            | "gem"
            | "dotnet"
            | "nuget"
            | "mix"
            | "apt-get"
            | "apk"
            | "curl"
            | "wget"
            | "git"
    )
}

/// Lowercase markers that almost certainly come from a network or registry
/// failure, regardless of which stage emitted them.
const NETWORK_STRONG_MARKERS: &[&str] = &[
    "eai_again",
    "enotfound",
    "econnrefused",
    "econnreset",
    "econnaborted",
    "etimedout",
    "ehostunreach",
    "enetunreach",
    "getaddrinfo",
    "name or service not known",
    "temporary failure in name resolution",
    "temporary failure resolving",
    "could not resolve host",
    "could not resolve '",
    "failed to lookup address",
    "no such host",
    "network is unreachable",
    "no route to host",
    "connection refused",
    "connection reset by peer",
    "connection timed out",
    "socket hang up",
    "i/o timeout",
    "read timed out",
    "connect timed out",
    "connection timeout",
    "err_pnpm_",
    "npm err! network",
    "spurious network error",
    "network failure",
    "network error",
    "network request to",
    "request to https://",
    "request to http://",
    "request failed",
    "failed to fetch",
    "failed to download",
    "download from ",
    "download failed",
    "download stream failed",
    "could not download",
    "error downloading",
    "unable to download",
    "could not get resource",
    "could not get 'https",
    "could not transfer artifact",
    "failed to transfer",
    "failed to read artifact descriptor",
    "unknownhostexception",
    "proxy.golang.org",
    "sum.golang.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "crates.io",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "pypi.org",
    "files.pythonhosted.org",
    "packagist.org",
    "rubygems.org",
    "nuget.org",
    "hex.pm",
    "pub.dev",
    "max retries exceeded",
    "newconnectionerror",
    "connecttimeout",
    "readtimeout",
    "connectionerror",
    "proxyerror",
    "certificate verify failed",
    "certificate has expired",
    "tls handshake",
    "ssl error",
    "sslerror",
    "curl: (6)",
    "curl: (7)",
    "curl: (28)",
    "curl: (35)",
    "curl: (56)",
    "could not connect to",
    "failed to connect to",
    "failed to get '",
];

/// Markers that suggest a network problem only when the stage is an install or
/// prepare stage, or the program is a package manager. This keeps application
/// build output mentioning "timeout" or "network" from being misclassified.
const NETWORK_WEAK_MARKERS: &[&str] = &[
    "timeout",
    "timed out",
    "network",
    "registry",
    "download",
    "fetch",
    "proxy",
    "unreachable",
    "try again",
    "ssl",
    "tls",
    "http request",
    "http error",
];

const RESOURCE_LIMIT_MARKERS: &[&str] = &[
    "resource_limit",
    "no space left on device",
    "disk quota exceeded",
    "enospc",
    "out of memory",
    "oom-kill",
    "oom_kill",
    "memory limit exceeded",
    "exceeded memory limit",
    "cannot allocate memory",
];

fn has_resource_limit_marker(text: &str) -> bool {
    contains_any(text, RESOURCE_LIMIT_MARKERS)
        || (text.contains("workspace size") && text.contains("exceed"))
}

fn has_network_marker(text: &str, install_like: bool) -> bool {
    contains_any(text, NETWORK_STRONG_MARKERS)
        || (install_like && contains_any(text, NETWORK_WEAK_MARKERS))
}

fn output_says_command_not_found(text: &str) -> bool {
    contains_any(
        text,
        &[
            "command not found",
            "executable file not found",
            "not found in $path",
            "not found in path",
            "not found on path",
            "not recognized as an internal or external command",
        ],
    )
}

fn classify_failure_message(message: &str) -> FailureCategory {
    let text = message.to_ascii_lowercase();
    if has_resource_limit_marker(&text) || text.contains("quota exceeded") {
        return FailureCategory::ResourceLimit;
    }
    if contains_any(&text, NETWORK_STRONG_MARKERS) {
        return FailureCategory::NetworkRegistryError;
    }
    if contains_any(
        &text,
        &[
            "security",
            "policy",
            "sandbox",
            "seccomp",
            "bubblewrap",
            "violation",
            "integrity",
            "no secure backend",
            "no secure execution backend",
        ],
    ) {
        return FailureCategory::SandboxViolation;
    }
    if contains_any(
        &text,
        &[
            "command not found",
            "executable file not found",
            "not found in verified store or path",
            "not found on path",
            "not found in path",
            "is required for the",
            "requires access to a container runtime",
            "was not found",
            "not installed",
            "no verified acquisition source",
            "does not satisfy requested version",
            "missing from your system",
            "no such file or directory",
            "binary not found",
            "disappeared during preflight",
        ],
    ) {
        return FailureCategory::MissingSystemDependency;
    }
    FailureCategory::InternalError
}

fn classify_invalid_plan(message: &str) -> FailureCategory {
    let text = message.to_ascii_lowercase();
    if contains_any(
        &text,
        &[
            "no supported application",
            "unknown provider",
            "no provider",
            "no matching project",
            "unsupported",
            "not supported",
            "not available in this release",
        ],
    ) {
        return FailureCategory::UnsupportedProjectShape;
    }
    if contains_any(
        &text,
        &["internal", "scheduler", "produced an invalid plan"],
    ) {
        return FailureCategory::InternalError;
    }
    if has_resource_limit_marker(&text) {
        return FailureCategory::ResourceLimit;
    }
    if contains_any(&text, NETWORK_STRONG_MARKERS) {
        return FailureCategory::NetworkRegistryError;
    }
    FailureCategory::ConfigurationError
}

fn classify_toolchain(message: &str) -> FailureCategory {
    let text = message.to_ascii_lowercase();
    if contains_any(&text, NETWORK_STRONG_MARKERS) {
        return FailureCategory::NetworkRegistryError;
    }
    if contains_any(
        &text,
        &[
            "was not found",
            "not found in",
            "not installed",
            "no verified acquisition source",
            "does not satisfy requested version",
            "required executable",
            "missing from your system",
            "no such file or directory",
        ],
    ) {
        return FailureCategory::MissingSystemDependency;
    }
    if has_resource_limit_marker(&text) {
        return FailureCategory::ResourceLimit;
    }
    FailureCategory::InternalError
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage_failure(
        kind: StageKind,
        program: &str,
        exit_code: i32,
        stdio: &str,
    ) -> FailureCategory {
        classify_stage_failure(&StageFailureContext {
            stage: "build",
            stage_kind: kind,
            program: Some(program),
            exit_code: Some(exit_code),
            stdio,
            timed_out: false,
        })
    }

    #[test]
    fn security_and_policy_failures_are_sandbox_violations() {
        let security = LingoPackError::Security("secret material would leak".into());
        assert_eq!(security.code(), "security_violation");
        assert_eq!(security.category(), FailureCategory::SandboxViolation);
        assert_eq!(security.exit_code(), 3);
        let policy = LingoPackError::Policy("network access denied".into());
        assert_eq!(policy.category(), FailureCategory::SandboxViolation);
    }

    #[test]
    fn resource_limit_is_detected_from_backend_message_and_workspace_marker() {
        let error = LingoPackError::Backend(
            "resource_limit: workspace size for stage 'build' exceeded the configured limit".into(),
        );
        assert_eq!(error.code(), "backend_error");
        assert_eq!(error.category(), FailureCategory::ResourceLimit);
        assert_eq!(
            stage_failure(
                StageKind::Build,
                "node",
                1,
                "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory"
            ),
            FailureCategory::ResourceLimit
        );
        // SIGKILL without a timeout is treated as a resource kill.
        assert_eq!(
            stage_failure(StageKind::Install, "npm", 137, ""),
            FailureCategory::ResourceLimit
        );
    }

    #[test]
    fn compiler_linker_and_package_manager_errors_are_app_build_errors() {
        let category = stage_failure(
            StageKind::Build,
            "gcc",
            1,
            "main.c:3:1: error: expected ';' before '}' token",
        );
        assert_eq!(category, FailureCategory::AppBuildError);
        let linker = stage_failure(
            StageKind::Build,
            "cargo",
            101,
            "error: linking with 'cc' failed: undefined reference to 'main'",
        );
        assert_eq!(linker, FailureCategory::AppBuildError);
        let npm = stage_failure(
            StageKind::Install,
            "npm",
            1,
            "npm ERR! code ELIFECYCLE\nnpm ERR! errno 1\nnpm ERR! missing script: build",
        );
        assert_eq!(npm, FailureCategory::AppBuildError);
    }

    #[test]
    fn exit_127_and_command_not_found_are_missing_system_dependencies() {
        assert_eq!(
            stage_failure(StageKind::Build, "gcc", 127, ""),
            FailureCategory::MissingSystemDependency
        );
        assert_eq!(
            stage_failure(
                StageKind::Install,
                "/bin/sh",
                127,
                "/bin/sh: 1: poetry: not found\n"
            ),
            FailureCategory::MissingSystemDependency
        );
        assert_eq!(
            stage_failure(
                StageKind::Build,
                "npx",
                127,
                "exec: \"npx\": executable file not found in $PATH"
            ),
            FailureCategory::MissingSystemDependency
        );
    }

    #[test]
    fn network_and_registry_failures_are_classified_even_with_exit_1() {
        assert_eq!(
            stage_failure(
                StageKind::Install,
                "npm",
                1,
                "npm ERR! code EAI_AGAIN\nnpm ERR! errno EAI_AGAIN\nnpm ERR! network request to https://registry.npmjs.org failed"
            ),
            FailureCategory::NetworkRegistryError
        );
        assert_eq!(
            stage_failure(
                StageKind::Install,
                "pnpm",
                1,
                "ERR_PNPM_BROKEN_LOCKFILE The lockfile at /workspace/pnpm-lock.yaml is broken"
            ),
            FailureCategory::NetworkRegistryError
        );
        assert_eq!(
            stage_failure(
                StageKind::Build,
                "node",
                1,
                "Error: getaddrinfo EAI_AGAIN registry.npmjs.org"
            ),
            FailureCategory::NetworkRegistryError
        );
        // A bare timeout word in an application build log is not enough.
        assert_eq!(
            stage_failure(
                StageKind::Build,
                "node",
                1,
                "error: test fixture timeout assertion failed"
            ),
            FailureCategory::AppBuildError
        );
    }

    #[test]
    fn timeouts_are_network_failures_for_install_and_app_failures_for_builds() {
        let timeout = |kind: StageKind, stdio: &str| {
            classify_stage_failure(&StageFailureContext {
                stage: if kind == StageKind::Install {
                    "install"
                } else {
                    "build"
                },
                stage_kind: kind,
                program: Some("npm"),
                exit_code: None,
                stdio,
                timed_out: true,
            })
        };
        assert_eq!(
            timeout(StageKind::Install, ""),
            FailureCategory::NetworkRegistryError
        );
        assert_eq!(
            timeout(StageKind::Prepare, ""),
            FailureCategory::NetworkRegistryError
        );
        assert_eq!(
            timeout(StageKind::Build, ""),
            FailureCategory::AppBuildError
        );
        assert_eq!(
            timeout(StageKind::Build, "connect ECONNREFUSED 127.0.0.1:4873"),
            FailureCategory::NetworkRegistryError
        );
    }

    #[test]
    fn planner_and_unknown_errors_are_classified() {
        let unsupported = LingoPackError::Unsupported(
            "no supported application was detected. Add a lingopack.toml".into(),
        );
        assert_eq!(unsupported.code(), "unsupported");
        assert_eq!(
            unsupported.category(),
            FailureCategory::UnsupportedProjectShape
        );
        let invalid_plan =
            LingoPackError::InvalidPlan("detection references unknown provider 'mystery'".into());
        assert_eq!(
            invalid_plan.category(),
            FailureCategory::UnsupportedProjectShape
        );
        let internal = LingoPackError::Other("unexpected invariant break".into());
        assert_eq!(internal.category(), FailureCategory::InternalError);
        let missing_tool = LingoPackError::Toolchain(
            "required executable 'nix' for toolchain 'nix' was not found in the verified store or PATH"
                .into(),
        );
        assert_eq!(missing_tool.code(), "toolchain_error");
        assert_eq!(
            missing_tool.category(),
            FailureCategory::MissingSystemDependency
        );
    }

    #[test]
    fn category_names_are_stable_snake_case_and_round_trip_through_json() {
        for category in FailureCategory::ALL {
            let encoded = serde_json::to_string(&category).unwrap();
            assert_eq!(encoded, format!("\"{}\"", category.as_str()));
            let decoded: FailureCategory = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, category);
            assert!(!category.summary().is_empty());
            assert!(!category.hint().is_empty());
        }
        assert_eq!(FailureCategory::ResourceLimit.as_str(), "resource_limit");
        assert_eq!(
            FailureCategory::SandboxViolation.as_str(),
            "sandbox_violation"
        );
        assert_eq!(
            FailureCategory::NetworkRegistryError.as_str(),
            "network_registry_error"
        );
        assert_eq!(
            FailureCategory::MissingSystemDependency.as_str(),
            "missing_system_dependency"
        );
        assert_eq!(
            FailureCategory::UnsupportedProjectShape.as_str(),
            "unsupported_project_shape"
        );
        assert_eq!(FailureCategory::AppBuildError.as_str(), "app_build_error");
        assert_eq!(FailureCategory::InternalError.as_str(), "internal_error");
    }

    #[test]
    fn diagnostic_preserves_legacy_code_and_message_while_adding_category() {
        let error = LingoPackError::StageFailed {
            stage: "build".into(),
            message: "command 0 ('gcc') exited with Some(1)".into(),
            category: FailureCategory::AppBuildError,
        };
        assert_eq!(error.code(), "stage_failed");
        assert_eq!(
            error.to_string(),
            "stage 'build' failed: command 0 ('gcc') exited with Some(1)"
        );
        let diagnostic = error.diagnostic();
        assert_eq!(diagnostic.category, FailureCategory::AppBuildError);
        assert_eq!(diagnostic.code, "stage_failed");
        assert_eq!(diagnostic.message, error.to_string());
        assert_eq!(diagnostic.exit_code, 1);
        assert_eq!(diagnostic.stage.as_deref(), Some("build"));
        let value = serde_json::to_value(&diagnostic).unwrap();
        assert_eq!(value["category"], "app_build_error");
        assert_eq!(value["code"], "stage_failed");
        assert_eq!(value["stage"], "build");
    }
}
