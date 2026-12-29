use thiserror::Error;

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
    StageFailed { stage: String, message: String },
    #[error("stage '{stage}' timed out after {seconds}s")]
    StageTimeout { stage: String, seconds: u64 },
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
