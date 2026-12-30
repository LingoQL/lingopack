use serde::{Deserialize, Serialize};

/// Maturity ladder for a language. Higher levels imply all lower levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Maturity {
    NotStarted,
    Detected,
    GenericBuildable,
    NativeProvider,
    IntegrationTested,
    Reproducible,
    ProductionValidated,
}

impl Maturity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not-started",
            Self::Detected => "detected",
            Self::GenericBuildable => "generic-buildable",
            Self::NativeProvider => "native-provider",
            Self::IntegrationTested => "integration-tested",
            Self::Reproducible => "reproducible",
            Self::ProductionValidated => "production-validated",
        }
    }
}

impl std::fmt::Display for Maturity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TestResult {
    NotRun,
    Passed,
    Failed,
    Skipped,
}

/// Transparent compatibility record. Test fields must only be updated from
/// executed tests; recognition alone grants only `Detected` maturity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanguageCompatibility {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    pub detection: bool,
    #[serde(default)]
    pub native_provider: Option<String>,
    pub generic_toolchain: bool,
    #[serde(default)]
    pub build_systems: Vec<String>,
    #[serde(default)]
    pub toolchains: Vec<String>,
    pub runtime_packaging: bool,
    #[serde(default)]
    pub cross_compilation: String,
    #[serde(default)]
    pub tested_platforms: Vec<String>,
    #[serde(default)]
    pub last_verified: Option<String>,
    #[serde(default = "default_test_result")]
    pub test_result: TestResult,
    #[serde(default = "default_maturity")]
    pub maturity: Maturity,
    #[serde(default)]
    pub notes: Option<String>,
}
fn default_test_result() -> TestResult {
    TestResult::NotRun
}
fn default_maturity() -> Maturity {
    Maturity::Detected
}

impl LanguageCompatibility {
    pub fn new(id: &str, name: &str, extensions: &[&str]) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            aliases: Vec::new(),
            extensions: extensions.iter().map(|s| s.to_string()).collect(),
            detection: false,
            native_provider: None,
            generic_toolchain: false,
            build_systems: Vec::new(),
            toolchains: Vec::new(),
            runtime_packaging: false,
            cross_compilation: "unknown".into(),
            tested_platforms: Vec::new(),
            last_verified: None,
            test_result: TestResult::NotRun,
            maturity: Maturity::NotStarted,
            notes: None,
        }
    }
}
