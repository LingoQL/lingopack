//! LingoPack command-line interface.

mod reports;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use lingopack_benchmark::{execute_case, load_report, report_from_samples, save_report, RunSpec};
use lingopack_core::error::FailureCategory;
use lingopack_core::model::{BuildRequest, RuntimeKind, SecurityProfile};
use lingopack_core::{LingoPackError, Result, VERSION};
use lingopack_executor::{execute_build, load_build_record, CancelToken, ExecuteOptions};
use lingopack_planner::{plan_build, PlannedBuild};
use lingopack_toolchains::ToolchainStore;
use serde_json::{json, Value};

use reports::{run_doctor, run_info, DoctorArgs, InfoArgs};

/// ASCII welcome banner printed when the CLI starts without a command.
pub const BANNER: &str = r#"  _     _                 ____             _    
 | |   (_)_ __   __ _  __|  _ \ __ _  ___| | __
 | |   | | '_ \ / _` |/ _ \ |_) / _` |/ __| |/ /
 | |___| | | | | (_| | (_) |  __/ (_| | (__|   <
 |_____|_|_| |_|\__, |\___/|_|   \__,_|\___|_|\_\
                |___/   Build anything. Anywhere.
"#;

#[derive(Parser, Debug)]
#[command(
    name = "lingopack",
    version = VERSION,
    disable_version_flag = true,
    about = "LingoPack — build any application, from any language, once.",
    long_about = "LingoPack is a language-agnostic build engine with automatic detection, universal custom builds, verified toolchains, isolated execution, content-addressed caching, and verifiable supply-chain artifacts."
)]
struct Cli {
    /// Print the LingoPack banner and version
    #[arg(short = 'V', long = "version", action = clap::ArgAction::SetTrue)]
    version: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Build an application
    Build(BuildArgs),
    /// Plan a build and print the canonical JSON plan
    Plan(PlanArgs),
    /// Inspect source files, language signals, and detections
    Inspect(InspectArgs),
    /// Show the automatic detections for a project
    Detect(InspectArgs),
    /// Validate that a project can be planned
    Validate(PlanFlags),
    /// Security checks and advisories
    Security(SecurityArgs),
    /// Manage verified toolchains
    Toolchain(ToolchainArgs),
    /// Inspect and maintain the local cache
    Cache(CacheArgs),
    /// List built-in providers and language compatibility records
    Providers(ProvidersArgs),
    /// Run or compare local benchmarks
    Benchmark(BenchmarkArgs),
    /// Pre-pull the selected or all built-in builder base images so the first build does not wait on registry downloads
    Prewarm(PrewarmArgs),
    /// Verify artifact checksums, signature, provenance, and consistency
    Verify(VerifyArgs),
    /// Rebuild a recorded build with a fresh cache and compare artifact payloads
    VerifyReproducibility(ReproducibilityArgs),
    /// System, security, language, provider, backend, cache, toolchain, and feature information
    Info(InfoArgs),
    /// Diagnose the local environment and optionally probe the sandbox
    Doctor(DoctorArgs),
    /// Show detailed version information
    Version(VersionArgs),
    /// Upgrade information and release checks (never auto-updates)
    Upgrade(UpgradeArgs),
    /// Generate shell completion scripts
    Completions(CompletionsArgs),
    /// Create a lingopack.toml project configuration (interactive wizard)
    Init(InitArgs),
    /// Deploy the project to LingoQL (MCP API): zip upload, deploy, watch logs, final URL
    Deploy(DeployArgs),
    /// Distributed build coordinator and worker agent
    #[command(name = "coordinator", hide = true)]
    Coordinator(CoordinatorArgs),
    /// Remote artifact signing service, keyring, tokens, and trust verification
    #[command(name = "signing", hide = true)]
    Signing(SigningArgs),
}

#[derive(Args, Debug, Clone)]
struct CoordinatorArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Args, Debug, Clone)]
struct SigningArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Args, Debug, Clone)]
struct PrewarmArgs {
    #[command(flatten)]
    flags: PlanFlags,
    /// Pull every built-in language/default builder image instead of selecting from PATH
    #[arg(long)]
    all: bool,
    /// Build and sign project-specific Docker builder layers for every cacheable
    /// stage (runs a Docker build and captures its verified stage cache entries locally)
    #[arg(long, conflicts_with = "all")]
    layers: bool,
}

#[derive(Args, Debug, Clone)]
struct DeployArgs {
    /// Project directory to deploy
    #[arg(default_value = ".")]
    path: PathBuf,
    /// LingoQL MCP endpoint (default: LINGOQL_MCP_URL or https://api.lingoql.com/mcp)
    #[arg(long)]
    endpoint: Option<String>,
    /// LingoQL API key (default: LINGOQL_API_KEY); never written to disk or logs
    #[arg(long)]
    api_key: Option<String>,
    /// Workspace id or name (prompted interactively when omitted)
    #[arg(long)]
    workspace: Option<String>,
    /// Region code or name (prompted interactively when omitted)
    #[arg(long)]
    region: Option<String>,
    /// App name
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    ram: Option<u64>,
    #[arg(long)]
    vcpu: Option<u64>,
    #[arg(long)]
    volume: Option<u64>,
    #[arg(long)]
    build_command: Option<String>,
    #[arg(long)]
    start_command: Option<String>,
    #[arg(long)]
    publish_directory: Option<String>,
    #[arg(long)]
    is_static: bool,
    /// Do not watch the deployment to completion
    #[arg(long)]
    no_watch: bool,
    /// Environment variable passed to the deployed app as KEY=VALUE (repeatable)
    #[arg(long = "env", value_name = "KEY=VALUE")]
    environment: Vec<String>,
}

#[derive(Args, Debug, Clone)]
struct InitArgs {
    /// Project directory
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Application name (skips the prompt when provided)
    #[arg(long)]
    name: Option<String>,
    /// Start command
    #[arg(long)]
    start_command: Option<String>,
    /// Runtime kind: cli, server, api, static-site, library
    #[arg(long)]
    kind: Option<String>,
    /// Artifact formats (comma-separated: directory,bundle,oci,docker)
    #[arg(long)]
    formats: Option<String>,
    /// Build command (optional, custom builds)
    #[arg(long)]
    build_command: Option<String>,
    /// Disable cache reuse in the generated config
    #[arg(long)]
    no_cache: bool,
    /// Accept defaults without prompting
    #[arg(long)]
    yes: bool,
    /// Overwrite an existing lingopack.toml
    #[arg(long)]
    force: bool,
}

#[derive(Args, Debug, Clone)]
struct PlanFlags {
    /// Project directory
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Execution backend: auto, docker, sandbox-exec, bubblewrap, oci, microvm, bare-metal
    #[arg(long)]
    backend: Option<String>,
    /// Container image for Docker builds and Docker image export (default: per-language official image)
    #[arg(long)]
    image: Option<String>,
    /// Base image refresh policy for Docker builds: missing (default), always, or never
    #[arg(long = "image-pull")]
    image_pull: Option<String>,
    /// Output image reference for Docker export (default: lingopack/<app>:<version>)
    #[arg(long)]
    docker_tag: Option<String>,
    /// Optimize the exported Docker image: smaller slim runtime base, production env defaults, non-root-owned app files
    #[arg(long, alias = "optimzed")]
    optimized: bool,
    /// Security profile: hardened, networked, trusted-bare-metal
    #[arg(long)]
    security_profile: Option<String>,
    /// Explicit network override: deny or allow
    #[arg(long)]
    network: Option<String>,
    /// Target platform (current release supports the host platform only)
    #[arg(long)]
    platform: Option<String>,
    /// Target architecture (current release supports the host architecture only)
    #[arg(long)]
    architecture: Option<String>,
    /// Build timeout in seconds
    #[arg(long)]
    timeout: Option<u64>,
    /// Build-stage environment variable as KEY=VALUE (repeatable); values are redacted when LINGOPACK_SECRET_* env is set
    #[arg(long = "env", value_name = "KEY=VALUE")]
    environment: Vec<String>,
    /// Build CPU cores (e.g. 2 or 1.5); capped by policy
    #[arg(long)]
    cpu: Option<f64>,
    /// Build memory limit (e.g. 4GiB or 4096MiB); capped by policy
    #[arg(long)]
    memory: Option<String>,
    /// Build process/thread limit; capped by policy
    #[arg(long)]
    pids_limit: Option<u32>,
    /// Build disk scratch limit (e.g. 8GiB); capped by policy
    #[arg(long)]
    disk: Option<String>,
    /// Application name
    #[arg(long)]
    name: Option<String>,
    /// Cache setting: enabled or disabled
    #[arg(long, default_value = "enabled")]
    cache: String,
    /// Disable cache reuse for this build (isolation boundaries are unchanged)
    #[arg(long)]
    no_cache: bool,
    /// Standalone cache key/scope label (ignored for trusted structured identities)
    #[arg(long)]
    cache_key: Option<String>,
    /// Request reproducible artifact output
    #[arg(long)]
    reproducible: bool,
    /// Disable network for toolchains and stages
    #[arg(long)]
    offline: bool,
    /// Dependency advisory policy at build time (off, warn, fail), checked via OSV against SBOM components
    #[arg(long)]
    advisory_policy: Option<String>,
    /// Platform policy file
    #[arg(long)]
    platform_policy: Option<PathBuf>,
    /// Organization policy file
    #[arg(long = "org-policy")]
    org_policy: Option<PathBuf>,
    /// Project policy file
    #[arg(long)]
    project_policy: Option<PathBuf>,
    /// Machine-readable JSON output
    #[arg(long)]
    #[arg(global = true)]
    json: bool,
    /// Verbose diagnostics
    #[arg(long)]
    verbose: bool,
}

#[derive(Args, Debug, Clone)]
struct InspectArgs {
    /// Project directory
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Machine-readable JSON output
    #[arg(long)]
    json: bool,
    /// Include file lists and details
    #[arg(long)]
    verbose: bool,
}

#[derive(Args, Debug, Clone)]
struct PlanArgs {
    #[command(flatten)]
    flags: PlanFlags,
    /// Write the canonical plan to this file instead of stdout
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
struct BuildArgs {
    #[command(flatten)]
    plan: PlanFlags,
    /// Output directory for the sealed build artifact and metadata. Defaults
    /// to `lingopack-output` for file exports (and static sites); container
    /// formats such as `--format docker` only write files when this is given.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Keep the temporary build workspace for inspection
    #[arg(long)]
    keep_workspace: bool,
    /// Progress mode: auto, plain, or none
    #[arg(long, default_value = "auto")]
    progress: String,
    /// Show per-stage timing and cache statistics
    #[arg(long)]
    stats: bool,
    /// Additional artifact format (directory, static-directory, bundle, oci, docker)
    #[arg(long = "format")]
    artifact_format: Vec<String>,
    /// Skip artifact signing (not allowed by hardened policy)
    #[arg(long)]
    no_sign: bool,
    /// Rebuild whenever project files change (local iteration; Ctrl-C to stop)
    #[arg(long)]
    watch: bool,
    /// Also sign metadata/checksums.txt with cosign keyless signing (Sigstore)
    #[arg(long)]
    cosign: bool,
    /// Run all build stages to confirm the project builds, without exporting
    /// artifacts, copying static output, or creating a container image
    #[arg(long)]
    build_confirmation: bool,
}

#[derive(Args, Debug, Clone)]
struct SecurityArgs {
    #[command(subcommand)]
    command: SecurityCommands,
}

#[derive(Subcommand, Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum SecurityCommands {
    /// Plan, evaluate policy, and preflight the selected backend
    Check(SecurityCheckArgs),
    /// Query published GitHub security advisories
    Advisories(AdvisoriesArgs),
}

#[derive(Args, Debug, Clone)]
struct SecurityCheckArgs {
    #[command(flatten)]
    flags: PlanFlags,
}

#[derive(Args, Debug, Clone)]
struct AdvisoriesArgs {
    #[arg(long)]
    json: bool,
    /// GitHub repository in owner/name form
    #[arg(long, default_value = "LingoQL/lingopack")]
    repository: String,
}

#[derive(Args, Debug, Clone)]
struct ToolchainArgs {
    #[command(subcommand)]
    command: ToolchainCommands,
}

#[derive(Subcommand, Debug, Clone)]
enum ToolchainCommands {
    /// List built-in acquisition sources and installed verified toolchains
    List(JsonFlag),
    /// Install a verified built-in toolchain (node@22, go@1.22, ...)
    Install(InstallArgs),
}

#[derive(Args, Debug, Clone)]
struct JsonFlag {
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct InstallArgs {
    /// Toolchain specification, e.g. node@22 or go@1.22
    spec: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct CacheArgs {
    #[command(subcommand)]
    command: CacheCommands,
}

#[derive(Subcommand, Debug, Clone)]
enum CacheCommands {
    /// Show local cache namespace and size summary
    Status(JsonFlag),
    /// Remove unreferenced, unpinned cache entries from all namespaces
    Clean(JsonFlag),
    /// Verify signatures, namespace binding, manifests, and archives
    Verify(JsonFlag),
    /// Remove corrupt cache entries
    Repair(JsonFlag),
    /// Evict least-recently-used entries to enforce cache quotas
    Gc(GcArgs),
}

#[derive(Args, Debug, Clone)]
struct GcArgs {
    /// Total cache quota in MiB (defaults to LINGOPACK_CACHE_MAX_MB or 10240)
    #[arg(long)]
    max_size_mb: Option<u64>,
    /// Per-tenant/project namespace quota in MiB (defaults to LINGOPACK_CACHE_NAMESPACE_MAX_MB or unlimited)
    #[arg(long)]
    per_namespace_mb: Option<u64>,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct ProvidersArgs {
    #[command(subcommand)]
    command: ProvidersCommands,
}

#[derive(Subcommand, Debug, Clone)]
enum ProvidersCommands {
    /// List all built-in providers
    List(JsonFlag),
    /// Show a provider or language compatibility record
    Info(ProviderInfoArgs),
}

#[derive(Args, Debug, Clone)]
struct ProviderInfoArgs {
    /// Provider id, language id, or language name
    query: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct BenchmarkArgs {
    #[command(subcommand)]
    command: BenchmarkCommands,
}

#[derive(Subcommand, Debug, Clone)]
enum BenchmarkCommands {
    /// Run the local LingoPack benchmark harness against fixture directories
    Run(BenchmarkRunArgs),
    /// Compare median wall times between two benchmark reports
    Compare(BenchmarkCompareArgs),
}

#[derive(Args, Debug, Clone)]
struct BenchmarkRunArgs {
    #[arg(long, default_value = "benchmarks/fixtures")]
    fixtures: PathBuf,
    #[arg(long, default_value = "benchmarks/results/lingopack-local.json")]
    output: PathBuf,
    #[arg(long, default_value_t = 3)]
    runs: u32,
    /// Comma-separated modes: cold,warm
    #[arg(long, default_value = "cold,warm")]
    modes: String,
    /// Execution backend for benchmarked builds (default: auto)
    #[arg(long)]
    backend: Option<String>,
    /// Container image when benchmarking the docker backend
    #[arg(long)]
    image: Option<String>,
    /// Additional artifact format exported during benchmarked builds (e.g. docker)
    #[arg(long = "format")]
    format: Vec<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct BenchmarkCompareArgs {
    baseline: PathBuf,
    candidate: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct VerifyArgs {
    /// Output directory produced by a LingoPack build
    output: PathBuf,
    /// Pin verification to this Ed25519 public key (hex)
    #[arg(long)]
    trusted_public_key: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct ReproducibilityArgs {
    /// Build id recorded in the local build state directory
    build_id: String,
    /// Coordinator URL for distributed cross-machine verification
    #[arg(long)]
    coordinator: Option<String>,
    /// Bearer token for the coordinator (default: LINGOPACK_COORDINATOR_TOKEN)
    #[arg(long, env = "LINGOPACK_COORDINATOR_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// PEM CA certificate to trust for an HTTPS coordinator (default: LINGOPACK_COORDINATOR_CA_CERT)
    #[arg(long, env = "LINGOPACK_COORDINATOR_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// Workers to pin the two verification builds to (comma separated)
    #[arg(long, value_delimiter = ',')]
    workers: Vec<String>,
    /// Project path as seen on the remote workers (defaults to the recorded source path)
    #[arg(long)]
    remote_project: Option<PathBuf>,
    /// Maximum seconds to wait for both remote builds
    #[arg(long, default_value_t = 900)]
    timeout_seconds: u64,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    verbose: bool,
}

#[derive(Args, Debug, Clone)]
struct VersionArgs {
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug, Clone)]
struct UpgradeArgs {
    #[command(subcommand)]
    command: UpgradeCommands,
}

#[derive(Subcommand, Debug, Clone)]
enum UpgradeCommands {
    /// Show release channels, schema versions, and rollback guidance
    Info(JsonFlag),
    /// Check the latest published GitHub release (read-only; does not install)
    Check(JsonFlag),
}

#[derive(Args, Debug, Clone)]
struct CompletionsArgs {
    shell: Shell,
}

fn request_from_flags(flags: &PlanFlags) -> Result<BuildRequest> {
    let mut request = BuildRequest::new(&flags.path);
    let backend_choice = flags.backend.clone().or_else(|| {
        std::env::var("LINGOPACK_BACKEND")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    if let Some(backend) = backend_choice {
        request.backend = backend.parse()?;
    }
    if let Some(profile) = &flags.security_profile {
        request.security_profile = Some(profile.parse::<SecurityProfile>()?);
    }
    if let Some(network) = &flags.network {
        request.network_override = Some(network.parse()?);
    }
    request.platform = flags.platform.clone();
    request.architecture = flags.architecture.clone();
    request.timeout_secs = flags.timeout;
    request.resource_cpu = flags.cpu;
    request.resource_memory = flags.memory.clone();
    request.resource_pids_limit = flags.pids_limit;
    request.resource_disk = flags.disk.clone();
    for item in &flags.environment {
        let Some((key, value)) = item.split_once('=') else {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid --env '{item}': expected KEY=VALUE"
            )));
        };
        lingopack_core::ids::validate_env_key(key)?;
        request
            .environment
            .insert(key.to_string(), value.to_string());
    }
    request.name = flags.name.clone();
    request.container_image = flags.image.clone();
    request.image_pull_policy = flags.image_pull.clone();
    request.docker_tag = flags.docker_tag.clone();
    request.optimized = flags.optimized;
    if let Some(policy) = &flags.advisory_policy {
        let normalized = policy.trim().to_ascii_lowercase();
        if !matches!(normalized.as_str(), "off" | "warn" | "fail") {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid --advisory-policy '{policy}' (expected off, warn, or fail)"
            )));
        }
        request.advisory_policy = Some(normalized);
    }
    request.cache_enabled = match flags.cache.trim().to_ascii_lowercase().as_str() {
        "enabled" | "true" | "on" => true,
        "disabled" | "false" | "off" => false,
        other => {
            return Err(LingoPackError::InvalidInput(format!(
                "invalid --cache value '{other}' (expected enabled or disabled)"
            )))
        }
    };
    if flags.no_cache {
        request.disable_cache_reuse = true;
    }
    request.cache_scope = flags.cache_key.clone();
    request.reproducible = flags.reproducible;
    request.offline = flags.offline;
    request.json = flags.json;
    request.verbose = flags.verbose;
    request.platform_policy_path = flags.platform_policy.clone();
    request.organization_policy_path = flags.org_policy.clone();
    request.project_policy_path = flags.project_policy.clone();
    request.tenant_id = std::env::var("LINGOPACK_TENANT_ID")
        .ok()
        .filter(|v| !v.is_empty());
    request.operator_bare_metal_authorized = std::env::var("LINGOPACK_BARE_METAL_AUTHORIZED")
        .ok()
        .as_deref()
        == Some("1");
    Ok(request)
}

fn compact(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .map(|v| match v {
            Value::String(s) => s,
            other => other.to_string(),
        })
        .unwrap_or_else(|_| "unknown".into())
}

fn plan_overview(planned: &PlannedBuild) -> String {
    let plan = &planned.plan;
    let mut out = String::new();
    out.push_str(&format!("LingoPack {VERSION}\n"));
    out.push_str(&format!(
        "Application: {} ({})\n",
        plan.application.name,
        compact(&plan.application.kind)
    ));
    if let Some(framework) = &plan.application.framework {
        out.push_str(&format!("Framework: {framework}\n"));
    }
    let providers: Vec<&str> = plan.providers.iter().map(|p| p.id.as_str()).collect();
    out.push_str(&format!(
        "Providers: {}\n",
        if providers.is_empty() {
            "custom build".into()
        } else {
            providers.join(", ")
        }
    ));
    out.push_str(&format!(
        "Plan digest: {}\n",
        plan.plan_digest()
            .map(|d| d.to_string())
            .unwrap_or_else(|_| "unavailable".into())
    ));
    out.push_str(&format!(
        "Security: profile {}, network {}, backend {}\n",
        planned.policy.profile.as_str(),
        compact(&planned.policy.network),
        planned.policy.backend.as_str()
    ));
    if planned.policy.network.denies() {
        let network_stages: Vec<&str> = plan
            .stages
            .iter()
            .filter(|stage| stage.requires_network())
            .map(|stage| stage.id.as_str())
            .collect();
        if !network_stages.is_empty() {
            out.push_str(&format!(
                "Network note: stage(s) {} require network access, but the effective policy is deny.\n  Dependency-install stages select the networked profile automatically when policy permits; this plan stays deny because of an explicit hardened profile, --offline/--network deny, or platform policy. Execution fails closed before running these stages.\n",
                network_stages.join(", ")
            ));
        }
    }
    out.push_str(&format!(
        "Cache: {} | reuse {}\n",
        if planned.policy.cache_reuse_allowed {
            "enabled (tenant-isolated)"
        } else {
            "disabled (fresh build)"
        },
        if planned.policy.cache_reuse_allowed {
            "allowed"
        } else {
            "disabled"
        }
    ));
    out.push_str(&format!("Stages ({}):\n", plan.stages.len()));
    for stage in &plan.stages {
        let command = stage
            .commands
            .first()
            .map(|c| {
                c.effective_argv()
                    .map(|a| a.join(" "))
                    .unwrap_or_else(|| "(builtin)".into())
            })
            .unwrap_or_else(|| "(none)".into());
        out.push_str(&format!(
            "  {:<18} {}\n",
            stage.id,
            if command.len() > 110 {
                format!("{}...", &command[..110])
            } else {
                command
            }
        ));
    }
    out.push_str(&format!(
        "Artifact include: {}\n",
        if plan.artifact.include.is_empty() {
            "(auto)".into()
        } else {
            plan.artifact.include.join(", ")
        }
    ));
    out
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Structured error object used by all `--json` failure paths. The legacy
/// `code`, `message`, and `exit_code` keys are preserved; `category`, `hint`,
/// `summary`, and (for stage failures) `stage` are additive.
fn error_diagnostic_value(error: &LingoPackError) -> Value {
    let diagnostic = error.diagnostic();
    let mut value = json!({
        "code": diagnostic.code,
        "category": diagnostic.category.as_str(),
        "message": diagnostic.message,
        "exit_code": diagnostic.exit_code,
        "summary": diagnostic.summary,
        "hint": diagnostic.hint,
    });
    if let Some(stage) = diagnostic.stage {
        value["stage"] = json!(stage);
    }
    value
}

fn json_error(error: &LingoPackError) -> Value {
    json!({
        "success": false,
        "category": error.category().as_str(),
        "error": error_diagnostic_value(error),
    })
}

fn print_failure_category(error: &LingoPackError) {
    let category = error.category();
    eprintln!(
        "failure category: {} - {}",
        category.as_str(),
        category.summary()
    );
}

async fn cmd_prewarm(args: PrewarmArgs) -> Result<i32> {
    if args.flags.offline {
        return Err(LingoPackError::InvalidInput(
            "prewarm pulls builder images and requires network access; omit --offline".into(),
        ));
    }
    let capabilities = lingopack_sandbox::docker::capabilities();
    if !capabilities.available {
        return Err(LingoPackError::Backend(
            capabilities
                .reason
                .unwrap_or_else(|| "Docker backend unavailable".into()),
        ));
    }
    if args.layers {
        let mut request = request_from_flags(&args.flags)?;
        request.backend = lingopack_core::model::BackendKind::Docker;
        let planned = plan_build(&request)?;
        let image = lingopack_executor::selected_container_image(&planned.plan, &request);
        if !args.flags.json {
            println!("Pulling builder base image {image} ...");
        }
        lingopack_sandbox::docker::ensure_image(
            &image,
            lingopack_sandbox::docker::ImagePullPolicy::Always,
        )?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let output_dir = std::env::temp_dir().join(format!(
            "lingopack-prewarm-layers-{}-{nanos}",
            std::process::id()
        ));
        let mut options = lingopack_executor::ExecuteOptions::new(&output_dir);
        options.prewarm_builder_layers = true;
        let result = lingopack_executor::execute_build(&planned.plan, &request, &options).await;
        let _ = std::fs::remove_dir_all(&output_dir);
        let execution = result?;
        let layers: Vec<String> = execution
            .events
            .iter()
            .filter(|event| event.event == "builder_layer_created")
            .map(|event| event.message.clone())
            .collect();
        if args.flags.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "image": image,
                    "pulled": true,
                    "built": true,
                    "builder_layers": layers,
                }))?
            );
        } else {
            println!(
                "Prewarmed builder image {image} and {} project-specific builder layer(s).",
                layers.len()
            );
            for layer in &layers {
                println!("  {layer}");
            }
        }
        return Ok(0);
    }
    let images: Vec<String> = if args.all {
        use lingopack_core::images::{
            BUN_IMAGE, DENO_IMAGE, DOTNET_IMAGE, ELIXIR_IMAGE, GCC_IMAGE, GO_IMAGE, GROOVY_IMAGE,
            HASKELL_IMAGE, JVM_IMAGE, NODE_IMAGE, PERL_IMAGE, PHP_IMAGE, PYTHON_IMAGE, RUBY_IMAGE,
            RUST_IMAGE, STATIC_IMAGE, SWIFT_IMAGE, UBUNTU_IMAGE,
        };
        let mut images: Vec<String> = [
            BUN_IMAGE,
            DENO_IMAGE,
            DOTNET_IMAGE,
            ELIXIR_IMAGE,
            GCC_IMAGE,
            GO_IMAGE,
            GROOVY_IMAGE,
            HASKELL_IMAGE,
            JVM_IMAGE,
            NODE_IMAGE,
            PERL_IMAGE,
            PHP_IMAGE,
            PYTHON_IMAGE,
            RUBY_IMAGE,
            RUST_IMAGE,
            STATIC_IMAGE,
            SWIFT_IMAGE,
            UBUNTU_IMAGE,
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        images.sort();
        images.dedup();
        images
    } else {
        let request = request_from_flags(&args.flags)?;
        let planned = plan_build(&request)?;
        vec![lingopack_executor::selected_container_image(
            &planned.plan,
            &request,
        )]
    };
    for image in &images {
        if !args.flags.json {
            println!("Pulling builder base image {image} ...");
        }
        lingopack_sandbox::docker::ensure_image(
            image,
            lingopack_sandbox::docker::ImagePullPolicy::Always,
        )?;
        if !args.flags.json {
            println!("  ready: {image}");
        }
    }
    if args.flags.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "images": images,
                "pulled": true,
            }))?
        );
    } else {
        println!("Prewarmed {} builder base image(s).", images.len());
    }
    Ok(0)
}

async fn cmd_build(args: BuildArgs) -> Result<i32> {
    if args.watch {
        return run_watch(&args).await;
    }
    let json_mode = args.plan.json;
    let explicit_output = args.output.is_some();
    let output_path = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from("lingopack-output"));
    let mut request = match request_from_flags(&args.plan) {
        Ok(request) => request,
        Err(error) => {
            if json_mode {
                print_json(&json_error(&error))?;
            } else {
                eprintln!("error: {error}");
                print_failure_category(&error);
            }
            return Ok(error.exit_code());
        }
    };
    match args.progress.trim().to_ascii_lowercase().as_str() {
        "auto" | "plain" => request.show_progress = true,
        "none" | "quiet" => request.show_progress = false,
        other => {
            let error = LingoPackError::InvalidInput(format!(
                "invalid --progress value '{other}' (expected auto, plain, or none)"
            ));
            if json_mode {
                print_json(&json_error(&error))?;
            } else {
                eprintln!("error: {error}");
                print_failure_category(&error);
            }
            return Ok(error.exit_code());
        }
    }
    request.stats = args.stats;
    request.keep_workspace = args.keep_workspace;
    request.no_sign = args.no_sign;
    if !args.artifact_format.is_empty() {
        // An explicit --format selects the requested output formats instead of
        // silently adding the default directory export. This is what makes
        // `--format docker` / `--format docker-daemon` image-only unless the
        // user also asks for a directory (or passes --output DIR).
        request.artifact_formats = args.artifact_format.clone();
        request.artifact_formats.sort();
        request.artifact_formats.dedup();
    }
    let planned = match plan_build(&request) {
        Ok(planned) => planned,
        Err(error) => {
            if json_mode {
                print_json(&json_error(&error))?;
            } else {
                eprintln!("error: {error}");
                print_failure_category(&error);
            }
            return Ok(error.exit_code());
        }
    };
    if !json_mode {
        print_build_start_banner(&planned.plan);
        print!("{}", plan_overview(&planned));
        if args.build_confirmation {
            println!("Build confirmation mode: stages only; skipping artifact/image export\n");
        }
        let stage_count = planned.plan.stages.len();
        println!("Executing {} stage(s):", stage_count);
        for stage in &planned.plan.stages {
            let command = stage
                .commands
                .first()
                .map(|c| c.argv.join(" "))
                .unwrap_or_else(|| "(no command)".into());
            println!("  {}: {}", stage.id, command);
        }
        println!();
    }
    let container_only = planned.plan.runtime.kind != RuntimeKind::StaticSite
        && !planned.plan.artifact.formats.is_empty()
        && planned
            .plan
            .artifact
            .formats
            .iter()
            .all(|format| matches!(format.as_str(), "docker" | "docker-daemon"));
    let cosign_requested = args.cosign
        || matches!(
            std::env::var("LINGOPACK_COSIGN").as_deref(),
            Ok("1") | Ok("true") | Ok("yes")
        );
    if cosign_requested && args.build_confirmation {
        let error = LingoPackError::InvalidInput(
            "--cosign cannot be used with --build-confirmation (no artifact is exported)".into(),
        );
        if json_mode {
            print_json(&json_error(&error))?;
        } else {
            eprintln!("error: {error}");
            print_failure_category(&error);
        }
        return Ok(error.exit_code());
    }
    if cosign_requested && container_only && !explicit_output {
        let error = LingoPackError::InvalidInput(
            "--cosign requires a file artifact output; pass --output DIR with --format docker/docker-daemon".into(),
        );
        if json_mode {
            print_json(&json_error(&error))?;
        } else {
            eprintln!("error: {error}");
            print_failure_category(&error);
        }
        return Ok(error.exit_code());
    }
    let mut options = ExecuteOptions::new(&output_path);
    options.output_requested = explicit_output && !args.build_confirmation;
    options.build_confirmation = args.build_confirmation;
    options.keep_workspace = args.keep_workspace;
    if !json_mode && request.show_progress {
        // Stage output is streamed line-by-line to stderr (with secret redaction)
        // so long installs/builds never look hung; the executor then skips the
        // duplicate end-of-stage log dump.
        std::env::set_var("LINGOPACK_LIVE_OUTPUT", "1");
    } else {
        std::env::remove_var("LINGOPACK_LIVE_OUTPUT");
    }
    let cancel: CancelToken = options.cancel.clone();
    let signal = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel.cancel();
        }
    });
    let result = execute_build(&planned.plan, &request, &options).await;
    signal.abort();
    match result {
        Ok(execution) => {
            record_optin_telemetry(&planned, &execution);
            let cosign_status = if cosign_requested {
                let output_dir = execution.output_dir.as_deref().ok_or_else(|| {
                    LingoPackError::InvalidInput(
                        "--cosign requires a file artifact output; pass --output DIR".into(),
                    )
                })?;
                Some(run_cosign_keyless(output_dir)?)
            } else {
                None
            };
            if json_mode {
                let mut value = serde_json::to_value(&execution)?;
                if let Value::Object(map) = &mut value {
                    map.remove("events");
                    map.insert("success".into(), Value::Bool(true));
                    let app_name = execution
                        .export
                        .output_dir
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| planned.plan.application.name.clone());
                    map.insert("application".into(), json!({"name": app_name, "plan_application": planned.plan.application.name, "kind": planned.plan.application.kind, "framework": planned.plan.application.framework}));
                    map.insert("security".into(), json!({"profile": planned.policy.profile, "network": planned.policy.network, "requested_backend": planned.policy.backend, "actual_backend": execution.backend, "policy_version": planned.policy.policy_version, "reproducible": request.reproducible, "artifact_verified": !execution.build_confirmation}));
                    map.insert(
                        "cosign".into(),
                        cosign_status.clone().unwrap_or(Value::Null),
                    );
                }
                print_json(&value)?;
            } else {
                if execution.build_confirmation {
                    println!("Build confirmed (no artifact or container image exported)");
                } else {
                    println!("Build succeeded");
                }
                println!("  Build ID:        {}", execution.build_id);
                if let Some(image) = &execution.export.image {
                    println!("  Image:           {}", image.image_ref);
                    println!("  Image ID:        {}", image.image_id);
                    println!("  Base image:      {}", image.base_image);
                    if let Some(size) = image.size_bytes {
                        println!("  Image size:      {size} bytes");
                    }
                    println!("  Optimized:       {}", image.optimized);
                }
                if let Some(digest) = execution.artifact_digest {
                    println!("  Artifact digest: {digest}");
                }
                if let Some(output_dir) = &execution.output_dir {
                    println!("  Output:          {}", output_dir.display());
                }
                if let Some(artifact_dir) = &execution.export.artifact_dir {
                    println!("  Artifact root:   {}", artifact_dir.display());
                }
                if let Some(primary) = &execution.export.primary_artifact {
                    println!(
                        "  Primary artifact: {} ({} bytes, selected by {})",
                        primary.path, primary.size, primary.selected_by
                    );
                }
                if !execution.export.resolved_runtime_command.is_empty() {
                    println!(
                        "  Runtime command: {}",
                        execution.export.resolved_runtime_command.join(" ")
                    );
                }
                println!("  Backend:         {}", execution.backend.as_str());
                println!(
                    "  Security:        profile {}, network {}",
                    planned.policy.profile.as_str(),
                    compact(&planned.policy.network)
                );
                println!("  Duration:        {} ms", execution.duration_ms);
                println!(
                    "  Stages:          {} completed",
                    execution.stage_results.len()
                );
                println!("  Cache:           {} hit(s), {} miss(es), {} byte(s) restored, {} byte(s) stored", execution.cache.hits, execution.cache.misses, execution.cache.bytes_restored, execution.cache.bytes_stored);
                if !execution.source_modified.is_empty() {
                    println!(
                        "  Warning: source files modified during build: {}",
                        execution.source_modified.join(", ")
                    );
                }
                if let Some(workspace) = &execution.workspace_path {
                    println!("  Workspace kept:  {}", workspace.display());
                }
                if let Some(cosign) = &cosign_status {
                    println!(
                        "  Cosign:          keyless signature bundle at {} (tool: {})",
                        cosign["bundle"]
                            .as_str()
                            .unwrap_or("metadata/cosign.bundle"),
                        cosign["tool"].as_str().unwrap_or("cosign")
                    );
                }
                if args.stats {
                    println!("\nStage statistics:");
                    for stage in &execution.stage_results {
                        println!(
                            "  {:<20} {:<9} {:>7} ms  cache={}  exit={}",
                            stage.id,
                            stage.status,
                            stage.duration_ms,
                            stage.cache,
                            stage
                                .exit_code
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "-".into())
                        );
                    }
                }
                if let Some(image) = &execution.export.image {
                    println!("\nRun: {}", image.run_command);
                } else if let Some(output_dir) = &execution.output_dir {
                    println!("\nNext: lingopack verify {}", output_dir.display());
                }
            }
            Ok(0)
        }
        Err(error) => {
            if json_mode {
                print_json(&json_error(&error))?;
            } else {
                eprintln!("error: {error}");
                print_failure_guidance(&error, &request.source_dir, &output_path);
            }
            Ok(error.exit_code())
        }
    }
}

async fn cmd_plan(args: PlanArgs) -> Result<i32> {
    let request = request_from_flags(&args.flags)?;
    let planned = plan_build(&request)?;
    let plan_json = planned.plan.canonical_json_pretty()?;
    if let Some(output) = &args.output {
        if let Some(parent) = output.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(output, &plan_json)?;
        if args.flags.json {
            print_json(
                &json!({"success": true, "plan_path": output, "plan_digest": planned.plan.plan_digest()?, "stage_count": planned.plan.stages.len(), "policy": planned.policy}),
            )?;
        } else {
            println!("{}", plan_overview(&planned));
            println!("Plan written to {}", output.display());
        }
    } else {
        if !args.flags.json {
            eprintln!("{}", plan_overview(&planned));
        }
        println!("{plan_json}");
    }
    Ok(0)
}

fn cmd_inspect(args: &InspectArgs, detailed: bool) -> Result<i32> {
    let canonical = fs::canonicalize(&args.path).map_err(|e| {
        LingoPackError::InvalidInput(format!("cannot resolve {}: {e}", args.path.display()))
    })?;
    let inspection = lingopack_detector::inspect_source(&canonical)?;
    if args.json {
        let value = json!({
            "source": {"root": canonical, "tree_digest": inspection.source.tree_digest, "file_count": inspection.source.file_count, "directory_count": inspection.source.directory_count, "symlink_count": inspection.source.symlink_count, "total_bytes": inspection.source.total_bytes, "entries": if args.verbose { Some(&inspection.source.entries) } else { None }},
            "detections": inspection.detections,
            "language_signals": inspection.language_signals,
            "files": if args.verbose { Some(&inspection.files) } else { None },
        });
        print_json(&value)?;
        return Ok(0);
    }
    println!(
        "LingoPack {} — {}",
        if detailed { "detect" } else { "inspect" },
        canonical.display()
    );
    println!("Source digest: {}", inspection.source.tree_digest);
    println!(
        "Files: {} regular, {} directories, {} symlinks, {} bytes",
        inspection.source.file_count,
        inspection.source.directory_count,
        inspection.source.symlink_count,
        inspection.source.total_bytes
    );
    if inspection.detections.is_empty() {
        println!("Detections: none automatic (a custom build via lingopack.toml is required)");
    } else {
        println!("Detections:");
        for d in &inspection.detections {
            println!("  {:<12} {:<10} kind={:<12} framework={:<14} package_manager={:<8} build_system={:<10} confidence={:.2} root={}", d.provider_id, d.language, compact(&d.kind), d.framework.as_deref().unwrap_or("-"), d.package_manager.as_deref().unwrap_or("-"), d.build_system.as_deref().unwrap_or("-"), d.confidence, d.root);
            for evidence in &d.evidence {
                println!("      evidence: {evidence}");
            }
            if !d.toolchains.is_empty() {
                println!("      toolchains: {}", d.toolchains.join(", "));
            }
        }
    }
    if !inspection.language_signals.is_empty() {
        println!("Language signals:");
        for s in &inspection.language_signals {
            println!(
                "  {:<14} {:>4} file(s)  {}  [{}]",
                s.language,
                s.file_count,
                s.evidence,
                s.extensions.join(", ")
            );
        }
    }
    if args.verbose {
        println!("Files ({}):", inspection.files.len());
        for file in &inspection.files {
            println!("  {file}");
        }
    }
    Ok(0)
}

fn cmd_validate(flags: &PlanFlags) -> Result<i32> {
    match plan_build(&request_from_flags(flags)?) {
        Ok(planned) => {
            if flags.json {
                print_json(
                    &json!({"valid": true, "plan_digest": planned.plan.plan_digest()?, "stage_count": planned.plan.stages.len(), "stages": planned.plan.stages.iter().map(|s| s.id.clone()).collect::<Vec<_>>(), "policy": planned.policy}),
                )?;
            } else {
                println!(
                    "Valid: {} plan(s) with {} stage(s), plan digest {}",
                    planned.plan.application.name,
                    planned.plan.stages.len(),
                    planned.plan.plan_digest()?
                );
            }
            Ok(0)
        }
        Err(error) => {
            if flags.json {
                print_json(
                    &json!({"valid": false, "category": error.category().as_str(), "error": error_diagnostic_value(&error)}),
                )?;
            } else {
                eprintln!("Invalid: {error}");
                print_failure_category(&error);
            }
            Ok(error.exit_code())
        }
    }
}

async fn cmd_security(args: SecurityArgs) -> Result<i32> {
    match args.command {
        SecurityCommands::Check(args) => {
            let json_mode = args.flags.json;
            let request = match request_from_flags(&args.flags) {
                Ok(r) => r,
                Err(e) => {
                    if json_mode {
                        print_json(&json_error(&e))?;
                    } else {
                        eprintln!("error: {e}");
                    }
                    return Ok(e.exit_code());
                }
            };
            match plan_build(&request) {
                Ok(planned) => {
                    let resolved = request.backend; // requested backend; effective selection follows policy
                    let backend = lingopack_sandbox::resolve_backend(
                        planned.policy.backend,
                        planned.policy.profile,
                    );
                    let capabilities = lingopack_sandbox::probe_capabilities();
                    match backend {
                        Ok(kind) => {
                            let plan_digest = planned.plan.plan_digest()?;
                            if json_mode {
                                print_json(
                                    &json!({"ok": true, "plan": {"application": planned.plan.application.name, "plan_digest": plan_digest, "stages": planned.plan.stages.len()}, "policy": planned.policy, "requested_backend": resolved, "resolved_backend": kind, "backend_capabilities": capabilities, "independent_verification": {"status": "not-run", "note": "preflight only; run 'lingopack doctor --security' for a live sandbox probe"}}),
                                )?;
                            } else {
                                println!("Security check: OK");
                                println!("  Application: {}", planned.plan.application.name);
                                println!("  Profile:     {}", planned.policy.profile.as_str());
                                println!("  Network:     {}", compact(&planned.policy.network));
                                println!(
                                    "  Backend:     {} -> {}",
                                    planned.policy.backend.as_str(),
                                    kind.as_str()
                                );
                                println!("  Policy hash: {}", planned.policy.policy_version);
                                println!(
                                    "  Cache:       tenant-isolated, reuse {}",
                                    if planned.policy.cache_reuse_allowed {
                                        "allowed"
                                    } else {
                                        "disabled"
                                    }
                                );
                                println!("  Note: preflight only. Run 'lingopack doctor --security' for a live backend probe; this is not a security audit.");
                                if let Some(cap) = capabilities.iter().find(|c| c.kind == kind) {
                                    println!("  Isolation:   {}", cap.isolation);
                                    if cap.residual_risks.is_empty() {
                                        println!(
                                            "  Residual risks: see docs/security/threat-model.md"
                                        );
                                    } else {
                                        for risk in &cap.residual_risks {
                                            println!("  Residual risk: {risk}");
                                        }
                                    }
                                }
                            }
                            Ok(0)
                        }
                        Err(error) => {
                            if json_mode {
                                print_json(
                                    &json!({"ok": false, "category": error.category().as_str(), "policy": planned.policy, "requested_backend": resolved, "backend_capabilities": capabilities, "error": error_diagnostic_value(&error)}),
                                )?;
                            } else {
                                eprintln!("Security check: FAILED — {error}");
                                print_failure_category(&error);
                            }
                            Ok(error.exit_code())
                        }
                    }
                }
                Err(error) => {
                    if json_mode {
                        print_json(&json_error(&error))?;
                    } else {
                        eprintln!("Security check failed: {error}");
                        print_failure_category(&error);
                    }
                    Ok(error.exit_code())
                }
            }
        }
        SecurityCommands::Advisories(args) => {
            let repository = args.repository.trim();
            if repository.contains("..")
                || repository.matches('/').count() != 1
                || repository.chars().any(|c| c.is_whitespace())
            {
                return Err(LingoPackError::InvalidInput(
                    "repository must be in owner/name form".into(),
                ));
            }
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .tls_config(
                    ureq::tls::TlsConfig::builder()
                        .provider(ureq::tls::TlsProvider::NativeTls)
                        .build(),
                )
                .build()
                .new_agent();
            let url = format!(
                "https://api.github.com/repos/{repository}/security-advisories?per_page=100"
            );
            let response = agent
                .get(&url)
                .header("User-Agent", &format!("lingopack/{VERSION}"))
                .header("Accept", "application/vnd.github+json")
                .call();
            match response {
                Ok(mut response) => {
                    let value: Value = response.body_mut().read_json().map_err(|e| {
                        LingoPackError::InvalidInput(format!(
                            "cannot parse advisories response: {e}"
                        ))
                    })?;
                    let advisories = value.as_array().cloned().unwrap_or_default();
                    let items: Vec<Value> = advisories.iter().map(|a| json!({"ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "severity": a.get("severity"), "summary": a.get("summary"), "html_url": a.get("html_url"), "published_at": a.get("published_at")})).collect();
                    if args.json {
                        print_json(
                            &json!({"repository": repository, "advisories": items, "count": items.len()}),
                        )?;
                    } else if items.is_empty() {
                        println!("No published security advisories for {repository}.");
                    } else {
                        println!(
                            "{} published security advisor{} for {repository}:",
                            items.len(),
                            if items.len() == 1 { "y" } else { "ies" }
                        );
                        for item in &items {
                            println!(
                                "  [{}] {} — {}\n    {}",
                                item["severity"].as_str().unwrap_or("unknown"),
                                item["ghsa_id"].as_str().unwrap_or("?"),
                                item["summary"].as_str().unwrap_or(""),
                                item["html_url"].as_str().unwrap_or("")
                            );
                        }
                    }
                    Ok(0)
                }
                Err(ureq::Error::StatusCode(404)) => {
                    if args.json {
                        print_json(
                            &json!({"repository": repository, "status": "not-found-or-unavailable", "advisories": []}),
                        )?;
                    } else {
                        println!("No advisory data is available for {repository} (repository or advisories endpoint not found).");
                    }
                    Ok(0)
                }
                Err(error) => {
                    let message = format!("unable to query GitHub advisories: {error}");
                    if args.json {
                        print_json(
                            &json!({"repository": repository, "status": "query-failed", "error": message}),
                        )?;
                    } else {
                        eprintln!("{message}");
                    }
                    Ok(1)
                }
            }
        }
    }
}

fn split_spec(spec: &str) -> Result<(String, String)> {
    let trimmed = spec.trim();
    let (id, version) = match trimmed.split_once('@') {
        Some((id, version)) => (id, version),
        None => (trimmed, "latest"),
    };
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid toolchain specification '{spec}' (expected id@version, e.g. node@22)"
        )));
    }
    if version.len() > 64
        || version
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
    {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid toolchain version in '{spec}'"
        )));
    }
    Ok((
        id.to_ascii_lowercase(),
        if version.is_empty() {
            "latest".into()
        } else {
            version.to_string()
        },
    ))
}

fn cmd_toolchain(args: ToolchainArgs) -> Result<i32> {
    match args.command {
        ToolchainCommands::List(flag) => {
            let store = ToolchainStore::open()?;
            if flag.json {
                print_json(
                    &json!({"store": store.root(), "sources": lingopack_toolchains::BUILTIN_SOURCES.iter().map(|s| json!({"id": s.id, "name": s.name, "executables": s.executables, "acquisition": s.acquisition})).collect::<Vec<_>>(), "installed": store.list_installed()?}),
                )?;
            } else {
                print!("{}", lingopack_toolchains::format_source_list(&store)?);
            }
            Ok(0)
        }
        ToolchainCommands::Install(args) => {
            let (id, version) = split_spec(&args.spec)?;
            let offline = std::env::var("LINGOPACK_OFFLINE").ok().as_deref() == Some("1");
            let store = ToolchainStore::open()?.offline(offline);
            match store.install(&id, &version) {
                Ok(outcome) => {
                    let value = match &outcome {
                        lingopack_toolchains::InstallOutcome::Installed {
                            id,
                            version,
                            path,
                            archive_sha256,
                        } => {
                            json!({"success": true, "outcome": "installed", "id": id, "version": version, "path": path, "archive_sha256": archive_sha256})
                        }
                        lingopack_toolchains::InstallOutcome::AlreadyInstalled {
                            id,
                            version,
                            path,
                        } => {
                            json!({"success": true, "outcome": "already-installed", "id": id, "version": version, "path": path})
                        }
                    };
                    if args.json {
                        print_json(&value)?;
                    } else {
                        println!(
                            "{} toolchain {} {} at {}",
                            if value["outcome"] == "installed" {
                                "Installed"
                            } else {
                                "Already installed"
                            },
                            id,
                            version,
                            value["path"].as_str().unwrap_or("")
                        );
                        if let Some(hash) = value.get("archive_sha256").and_then(|v| v.as_str()) {
                            println!("Archive SHA-256: {hash}");
                        }
                    }
                    Ok(0)
                }
                Err(error) => {
                    if args.json {
                        print_json(&json_error(&error))?;
                    } else {
                        eprintln!("error: {error}");
                    }
                    Ok(error.exit_code())
                }
            }
        }
    }
}

fn cmd_cache(args: CacheArgs) -> Result<i32> {
    let root = lingopack_cache::cache_root();
    match args.command {
        CacheCommands::Status(flag) => {
            let namespaces = if root.is_dir() {
                lingopack_cache::list_namespaces(&root)?
            } else {
                Vec::new()
            };
            let entries: u64 = namespaces.iter().map(|n| n.entry_count).sum();
            let bytes: u64 = namespaces.iter().map(|n| n.total_bytes).sum();
            let env_mb = |name: &str, default: u64| -> u64 {
                std::env::var(name)
                    .ok()
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .filter(|value| *value > 0)
                    .unwrap_or(default)
            };
            let max_size_mb = env_mb("LINGOPACK_CACHE_MAX_MB", 10240);
            let per_namespace_mb = std::env::var("LINGOPACK_CACHE_NAMESPACE_MAX_MB")
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
                .filter(|value| *value > 0);
            let quota_bytes = max_size_mb.saturating_mul(1024 * 1024);
            let usage_percent = if quota_bytes == 0 {
                0.0
            } else {
                (bytes as f64 / quota_bytes as f64) * 100.0
            };
            let locked: u64 = namespaces.iter().map(|n| n.locked_entries).sum();
            if flag.json {
                print_json(
                    &json!({"root": root, "status": "enabled", "isolation": "tenant", "namespace_count": namespaces.len(), "entry_count": entries, "total_bytes": bytes, "max_size_mb": max_size_mb, "quota_bytes": quota_bytes, "usage_percent": usage_percent, "locked_entries": locked, "per_namespace_max_mb": per_namespace_mb, "namespaces": namespaces.iter().map(|n| json!({"namespace": n.namespace, "entries": n.entry_count, "bytes": n.total_bytes, "locked_entries": n.locked_entries, "oldest_last_access_unix": n.oldest_last_access_unix, "newest_last_access_unix": n.newest_last_access_unix})).collect::<Vec<_>>()}),
                )?;
            } else {
                println!("Cache root: {}", root.display());
                println!("Isolation: tenant-scoped namespaces with signed manifests");
                println!(
                    "Namespaces: {} | entries: {} | bytes: {}",
                    namespaces.len(),
                    entries,
                    bytes
                );
                for n in &namespaces {
                    println!(
                        "  {} entries={} bytes={}",
                        n.namespace, n.entry_count, n.total_bytes
                    );
                }
            }
            Ok(0)
        }
        CacheCommands::Gc(args) => {
            let max_size_mb = args.max_size_mb.or_else(|| {
                std::env::var("LINGOPACK_CACHE_MAX_MB")
                    .ok()
                    .and_then(|value| value.trim().parse::<u64>().ok())
            });
            let per_namespace_mb = args.per_namespace_mb.or_else(|| {
                std::env::var("LINGOPACK_CACHE_NAMESPACE_MAX_MB")
                    .ok()
                    .and_then(|value| value.trim().parse::<u64>().ok())
            });
            let report = if root.is_dir() {
                lingopack_cache::gc_all(
                    &root,
                    max_size_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
                    per_namespace_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
                )?
            } else {
                Default::default()
            };
            if args.json {
                print_json(
                    &json!({"success": true, "action": "gc", "root": root, "removed_entries": report.removed_entries, "removed_bytes": report.removed_bytes, "skipped_active": report.skipped_active, "max_size_mb": max_size_mb, "per_namespace_mb": per_namespace_mb}),
                )?;
            } else {
                println!(
                    "Cache gc: removed {} entries ({} bytes), {} active/pinned skipped (max_size_mb={:?}, per_namespace_mb={:?})",
                    report.removed_entries, report.removed_bytes, report.skipped_active, max_size_mb, per_namespace_mb
                );
            }
            Ok(0)
        }
        CacheCommands::Clean(flag) => {
            let report = if root.is_dir() {
                lingopack_cache::clean_all(&root)?
            } else {
                Default::default()
            };
            if flag.json {
                print_json(
                    &json!({"success": true, "action": "clean", "root": root, "removed_entries": report.removed_entries, "removed_bytes": report.removed_bytes, "skipped_active": report.skipped_active}),
                )?;
            } else {
                println!(
                    "Cache clean: removed {} entries ({} bytes), {} active/pinned skipped",
                    report.removed_entries, report.removed_bytes, report.skipped_active
                );
            }
            Ok(0)
        }
        CacheCommands::Verify(flag) => {
            let report = if root.is_dir() {
                lingopack_cache::verify_all(&root)?
            } else {
                Default::default()
            };
            let ok = report.corrupt.is_empty();
            if flag.json {
                print_json(
                    &json!({"success": ok, "action": "verify", "root": root, "checked": report.checked, "valid": report.valid, "corrupt": report.corrupt}),
                )?;
            } else {
                println!(
                    "Cache verify: checked {} entries, {} valid, {} corrupt",
                    report.checked,
                    report.valid,
                    report.corrupt.len()
                );
                for entry in &report.corrupt {
                    println!("  corrupt: {entry}");
                }
            }
            Ok(if ok { 0 } else { 1 })
        }
        CacheCommands::Repair(flag) => {
            let report = if root.is_dir() {
                lingopack_cache::repair_all(&root)?
            } else {
                Default::default()
            };
            if flag.json {
                print_json(
                    &json!({"success": true, "action": "repair", "root": root, "removed_entries": report.removed_entries, "removed_bytes": report.removed_bytes, "skipped_active": report.skipped_active}),
                )?;
            } else {
                println!(
                    "Cache repair: removed {} corrupt entries ({} bytes), {} active/pinned skipped",
                    report.removed_entries, report.removed_bytes, report.skipped_active
                );
            }
            Ok(0)
        }
    }
}

fn cmd_providers(args: ProvidersArgs) -> Result<i32> {
    match args.command {
        ProvidersCommands::List(flag) => {
            let providers: Vec<Value> = lingopack_providers::builtin_providers().into_iter().map(|p| json!({"id": p.id(), "version": p.version(), "api_version": lingopack_core::PROVIDER_API_VERSION, "languages": p.languages()})).collect();
            if flag.json {
                print_json(&Value::Array(providers))?;
            } else {
                println!("{:<16} {:<8} {:<8} LANGUAGES", "ID", "VERSION", "API");
                for p in providers {
                    println!(
                        "{:<16} {:<8} {:<8} {}",
                        p["id"].as_str().unwrap_or(""),
                        p["version"].as_str().unwrap_or(""),
                        p["api_version"],
                        p["languages"]
                            .as_array()
                            .map(|l| l
                                .iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(", "))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(0)
        }
        ProvidersCommands::Info(args) => {
            let query = args.query.trim().to_ascii_lowercase();
            if let Some(provider) = lingopack_providers::provider_by_id(&query) {
                let value = json!({"kind": "provider", "id": provider.id(), "version": provider.version(), "api_version": lingopack_core::PROVIDER_API_VERSION, "languages": provider.languages()});
                if args.json {
                    print_json(&value)?;
                } else {
                    println!("Provider {}", provider.id());
                    println!("  Version: {}", provider.version());
                    println!("  API version: {}", lingopack_core::PROVIDER_API_VERSION);
                    println!("  Languages: {}", provider.languages().join(", "));
                }
                return Ok(0);
            }
            let catalog = lingopack_providers::catalog::verified_catalog();
            let found = catalog.iter().find(|r| {
                r.id.eq_ignore_ascii_case(&query)
                    || r.name.eq_ignore_ascii_case(&query)
                    || r.aliases.iter().any(|a| a.eq_ignore_ascii_case(&query))
            });
            match found {
                Some(record) => {
                    if args.json {
                        print_json(record)?;
                    } else {
                        println!("{} ({})", record.name, record.id);
                        if !record.aliases.is_empty() {
                            println!("  Aliases: {}", record.aliases.join(", "));
                        }
                        println!("  Extensions: {}", record.extensions.join(", "));
                        println!("  Automatic detection: {} | Native provider: {} | Generic toolchain: {}", record.detection, record.native_provider.as_deref().unwrap_or("none"), record.generic_toolchain);
                        println!("  Build systems: {}", record.build_systems.join(", "));
                        println!("  Toolchains: {}", record.toolchains.join(", "));
                        println!(
                            "  Test result: {:?} | Maturity: {:?}",
                            record.test_result, record.maturity
                        );
                        println!(
                            "  Tested platforms: {}",
                            if record.tested_platforms.is_empty() {
                                "not run".into()
                            } else {
                                record.tested_platforms.join(", ")
                            }
                        );
                        if let Some(notes) = &record.notes {
                            println!("  Notes: {notes}");
                        }
                    }
                    Ok(0)
                }
                None => {
                    let error = LingoPackError::InvalidInput(format!(
                        "unknown provider or language '{}'",
                        args.query
                    ));
                    if args.json {
                        print_json(&json_error(&error))?;
                    } else {
                        eprintln!("error: {error}");
                    }
                    Ok(error.exit_code())
                }
            }
        }
    }
}

fn copy_dir_all(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = destination.join(entry.file_name());
        if file_type.is_dir() {
            if entry.file_name() == "node_modules"
                || entry.file_name() == "target"
                || entry.file_name() == ".git"
            {
                continue;
            }
            copy_dir_all(&entry.path(), &target)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &target)?;
        } else if file_type.is_symlink() {
            let link = fs::read_link(entry.path())?;
            if link.is_absolute()
                || link
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(LingoPackError::Security(format!(
                    "fixture contains unsafe symlink {}",
                    entry.path().display()
                )));
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link, &target)?;
        }
    }
    Ok(())
}

fn fixture_category(fixtures: &Path, name: &str) -> String {
    let manifest = fixtures.join("manifest.json");
    if let Ok(text) = fs::read_to_string(manifest) {
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            if let Some(entry) = value
                .get("fixtures")
                .and_then(|v| v.get(name))
                .or_else(|| value.get(name))
            {
                if let Some(category) = entry.get("category").and_then(|v| v.as_str()) {
                    return category.to_string();
                }
                if let Some(category) = entry.as_str() {
                    return category.to_string();
                }
            }
        }
    }
    name.to_string()
}

fn cmd_benchmark(args: BenchmarkArgs) -> Result<i32> {
    match args.command {
        BenchmarkCommands::Run(args) => {
            let fixtures_dir = fs::canonicalize(&args.fixtures).map_err(|e| {
                LingoPackError::InvalidInput(format!(
                    "cannot resolve benchmark fixtures directory {}: {e}",
                    args.fixtures.display()
                ))
            })?;
            let modes: Vec<String> = args
                .modes
                .split(',')
                .map(|m| m.trim().to_ascii_lowercase())
                .filter(|m| !m.is_empty())
                .collect();
            if modes.is_empty() || modes.iter().any(|m| m != "cold" && m != "warm") {
                return Err(LingoPackError::InvalidInput(
                    "benchmark --modes accepts only cold and warm".into(),
                ));
            }
            if args.runs == 0 || args.runs > 100 {
                return Err(LingoPackError::InvalidInput(
                    "benchmark --runs must be between 1 and 100".into(),
                ));
            }
            let mut fixture_paths: Vec<PathBuf> = fs::read_dir(&fixtures_dir)?
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .map(|e| e.path())
                .collect();
            fixture_paths.sort();
            if fixture_paths.is_empty() {
                return Err(LingoPackError::Unsupported(
                    "no fixture directories found under benchmarks/fixtures".into(),
                ));
            }
            let executable = std::env::current_exe()?;
            let results_parent = args
                .output
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let logs_dir = results_parent.join("logs");
            fs::create_dir_all(&logs_dir)?;
            let mut samples = Vec::new();
            let mut succeeded_runs = 0usize;
            let mut total_runs = 0usize;
            for fixture in &fixture_paths {
                let name = fixture
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("fixture")
                    .to_string();
                let category = fixture_category(&fixtures_dir, &name);
                if !args.json {
                    println!("Benchmark fixture: {name} ({category})");
                }
                let scratch = tempfile::tempdir().map_err(|e| {
                    LingoPackError::InvalidInput(format!(
                        "cannot create benchmark scratch directory: {e}"
                    ))
                })?;
                let project = scratch.path().join("project");
                copy_dir_all(fixture, &project)?;
                let signing_key = scratch.path().join("signing.key");
                let log_root = logs_dir.join(&name);
                fs::create_dir_all(&log_root)?;
                let env_for = |cache_dir: &Path, state_dir: &Path| -> BTreeMap<String, String> {
                    BTreeMap::from([
                        (
                            "LINGOPACK_CACHE_DIR".to_string(),
                            cache_dir.to_string_lossy().to_string(),
                        ),
                        (
                            "LINGOPACK_STATE_DIR".to_string(),
                            state_dir.to_string_lossy().to_string(),
                        ),
                        (
                            "LINGOPACK_SIGNING_KEY_FILE".to_string(),
                            signing_key.to_string_lossy().to_string(),
                        ),
                    ])
                };
                let args_for = |mode: &str, run: u32, output_project: &Path| -> Vec<String> {
                    let mut a = vec![
                        "build".into(),
                        project.to_string_lossy().to_string(),
                        "--output".into(),
                        output_project.to_string_lossy().to_string(),
                        "--json".into(),
                        "--progress".into(),
                        "none".into(),
                        "--timeout".into(),
                        "900".into(),
                    ];
                    if let Some(backend) = &args.backend {
                        a.extend(["--backend".into(), backend.clone()]);
                    }
                    if let Some(image) = &args.image {
                        a.extend(["--image".into(), image.clone()]);
                    }
                    for format in &args.format {
                        a.extend(["--format".into(), format.clone()]);
                    }
                    if mode == "warm" {
                        let _ = run;
                    }
                    a
                };
                for mode in &modes {
                    // Cold: every run gets its own empty cache directory, so
                    // later cold runs cannot silently reuse an earlier run's
                    // cache. Warm: one untimed warm-up populates a separate
                    // cache, then every timed warm run reuses it.
                    let cache_dir = match mode.as_str() {
                        "cold" => scratch.path().join("cache-cold"),
                        _ => scratch.path().join("cache-warm"),
                    };
                    for run in 1..=args.runs {
                        let state_dir = scratch.path().join(format!("state-{mode}-{run}"));
                        let env = env_for(&cache_dir, &state_dir);
                        let output_project = scratch.path().join(format!("output-{mode}-{run}"));
                        if mode == "warm" {
                            let cold_log = log_root.join(format!("cold-run-{run}.log"));
                            let cold_ok = fs::read_to_string(&cold_log)
                                .map(|t| t.contains("\"success\": true"))
                                .unwrap_or(false);
                            if !cold_ok {
                                if !args.json {
                                    println!("  {mode} run {run}: skipped (cold run failed)");
                                }
                                continue;
                            }
                            if run == 1 {
                                let warmup_log = log_root.join("warmup.log");
                                let warmup_state = scratch.path().join("state-warmup");
                                let warmup_output = scratch.path().join("output-warmup");
                                let warmup_spec = RunSpec {
                                    tool: "lingopack".into(),
                                    tool_version: VERSION.into(),
                                    fixture: name.clone(),
                                    category: category.clone(),
                                    mode: "warmup".into(),
                                    run: 0,
                                    program: executable.to_string_lossy().to_string(),
                                    args: args_for("warm", 0, &warmup_output),
                                    env: env_for(&cache_dir, &warmup_state),
                                    timeout_secs: 960,
                                    artifact_path: Some(warmup_output.join("artifact")),
                                    log_path: Some(warmup_log),
                                    cache_hit_rate: None,
                                };
                                let _ = execute_case(&warmup_spec, scratch.path());
                            }
                        } else {
                            // Fresh cache for every cold run.
                            let _ = fs::remove_dir_all(&cache_dir);
                        }
                        let log_path = log_root.join(format!("{mode}-run-{run}.log"));
                        let spec = RunSpec {
                            tool: "lingopack".into(),
                            tool_version: VERSION.into(),
                            fixture: name.clone(),
                            category: category.clone(),
                            mode: mode.clone(),
                            run,
                            program: executable.to_string_lossy().to_string(),
                            args: args_for(mode, run, &output_project),
                            env: env.clone(),
                            timeout_secs: 960,
                            artifact_path: Some(output_project.join("artifact")),
                            log_path: Some(log_path.clone()),
                            cache_hit_rate: None,
                        };
                        let mut sample = execute_case(&spec, scratch.path());
                        // Privacy: sanitize host paths/usernames in captured logs and
                        // store only a report-relative log path.
                        let mut redactions: Vec<(String, String)> = Vec::new();
                        for key in ["HOME", "USERPROFILE"] {
                            if let Some(home) = std::env::var_os(key) {
                                let home = PathBuf::from(home);
                                redactions
                                    .push((home.to_string_lossy().to_string(), "$HOME".into()));
                                if let Ok(canon) = fs::canonicalize(&home) {
                                    redactions.push((
                                        canon.to_string_lossy().to_string(),
                                        "$HOME".into(),
                                    ));
                                }
                            }
                        }
                        redactions.push((
                            scratch.path().to_string_lossy().to_string(),
                            "<scratch>".into(),
                        ));
                        if let Ok(canon) = fs::canonicalize(scratch.path()) {
                            redactions
                                .push((canon.to_string_lossy().to_string(), "<scratch>".into()));
                        }
                        if let Some(log_path) = &sample.log_path {
                            if let Ok(text) = fs::read_to_string(log_path) {
                                let mut clean = text;
                                for (from, to) in &redactions {
                                    if !from.is_empty() {
                                        clean = clean.replace(from, to);
                                    }
                                }
                                let _ = fs::write(log_path, clean);
                            }
                        }
                        sample.log_path = Some(format!("logs/{name}/{mode}-run-{run}.log"));
                        total_runs += 1;
                        if sample.success {
                            succeeded_runs += 1;
                        }
                        if !args.json {
                            println!(
                                "  {mode} run {run}: {} ms, success={}, exit={:?}{}",
                                sample.wall_ms,
                                sample.success,
                                sample.exit_code,
                                if sample.timed_out { " (timed out)" } else { "" }
                            );
                        }
                        samples.push(sample);
                    }
                }
            }
            let report = report_from_samples(samples, vec![
                "LingoPack-only local harness; every cold run gets a fresh source copy, cache, state directory, and signing key. Warm runs reuse only that run's scratch cache.".into(),
                "Wall time is measured by the harness around the lingopack CLI process; max RSS and user CPU are parsed from /usr/bin/time when available. Artifact size is the payload directory size.".into(),
                "Competitor measurements are produced separately by benchmarks/run_competitors.py when the tools are installed; only measured numbers belong in comparisons.".into(),
                "Privacy: host home/scratch paths are redacted from stored logs; machine model, CPU brand, exact RAM and kernel version are not recorded.".into(),
            ]);
            save_report(&report, &args.output)?;
            if args.json {
                print_json(
                    &json!({"success": succeeded_runs == total_runs && total_runs > 0, "report_path": args.output, "runs": total_runs, "successes": succeeded_runs, "report": report}),
                )?;
            } else {
                println!(
                    "\nBenchmark summary ({}/{} runs succeeded) — report saved to {}",
                    succeeded_runs,
                    total_runs,
                    args.output.display()
                );
                println!(
                    "{:<18} {:<8} {:<6} {:>5} {:>12} {:>10} {:>12}",
                    "FIXTURE", "MODE", "RUNS", "OK", "MEDIAN(ms)", "RSS(KB)", "ARTIFACT(B)"
                );
                for s in &report.summaries {
                    println!(
                        "{:<18} {:<8} {:<6} {:>5} {:>12.1} {:>10} {:>12.0}",
                        s.fixture,
                        s.mode,
                        s.runs,
                        s.successes,
                        s.median_ms,
                        s.median_rss_kb
                            .map(|v| format!("{v:.0}"))
                            .unwrap_or_else(|| "n/a".into()),
                        s.median_artifact_bytes
                    );
                }
            }
            Ok(if succeeded_runs == total_runs && total_runs > 0 {
                0
            } else {
                1
            })
        }
        BenchmarkCommands::Compare(args) => {
            let baseline = load_report(&args.baseline)?;
            let candidate = load_report(&args.candidate)?;
            let mut rows = Vec::new();
            for base in &baseline.summaries {
                let matches: Vec<_> = candidate
                    .summaries
                    .iter()
                    .filter(|c| c.fixture == base.fixture && c.mode == base.mode)
                    .collect();
                let cand = matches
                    .iter()
                    .find(|c| c.tool == base.tool)
                    .or_else(|| matches.iter().find(|c| c.tool == "lingopack"))
                    .or_else(|| matches.first());
                if let Some(cand) = cand {
                    let ratio = if base.median_ms > 0.0 {
                        cand.median_ms / base.median_ms
                    } else {
                        f64::NAN
                    };
                    rows.push(json!({"fixture": base.fixture, "mode": base.mode, "baseline_tool": base.tool, "baseline_median_ms": base.median_ms, "candidate_tool": cand.tool, "candidate_median_ms": cand.median_ms, "ratio_candidate_over_baseline": ratio, "speedup_baseline_over_candidate": if ratio > 0.0 { 1.0 / ratio } else { 0.0 }, "baseline_success_rate": base.success_rate, "candidate_success_rate": cand.success_rate}));
                }
            }
            let has_rows = !rows.is_empty();
            if args.json {
                print_json(&Value::Array(rows))?;
            } else {
                println!(
                    "{:<18} {:<6} {:<12} {:>13} {:<12} {:>13} {:>9}",
                    "FIXTURE",
                    "MODE",
                    "BASELINE",
                    "MEDIAN(ms)",
                    "CANDIDATE",
                    "MEDIAN(ms)",
                    "CAND/BASE"
                );
                for row in &rows {
                    println!(
                        "{:<18} {:<6} {:<12} {:>13.1} {:<12} {:>13.1} {:>9.2}",
                        row["fixture"].as_str().unwrap_or(""),
                        row["mode"].as_str().unwrap_or(""),
                        row["baseline_tool"].as_str().unwrap_or(""),
                        row["baseline_median_ms"].as_f64().unwrap_or(0.0),
                        row["candidate_tool"].as_str().unwrap_or(""),
                        row["candidate_median_ms"].as_f64().unwrap_or(0.0),
                        row["ratio_candidate_over_baseline"]
                            .as_f64()
                            .unwrap_or(f64::NAN)
                    );
                }
                if rows.is_empty() {
                    println!("No matching fixture/mode summaries in both reports.");
                }
            }
            Ok(if has_rows { 0 } else { 1 })
        }
    }
}

fn cmd_verify(args: VerifyArgs) -> Result<i32> {
    match lingopack_artifacts::verify_artifacts(&args.output, args.trusted_public_key.as_deref()) {
        Ok(report) => {
            if args.json {
                print_json(&json!({"success": true, "verification": report}))?;
            } else {
                println!("Verification succeeded for build {}", report.build_id);
                println!("  Artifact digest:    {}", report.artifact_digest);
                println!("  Checksums verified: {}", report.checksums_verified);
                println!(
                    "  Signature verified: {} (key {})",
                    report.signature_verified, report.key_id
                );
                println!("  Provenance verified: {}", report.provenance_verified);
                println!("  Files checked:      {}", report.files_checked);
                for warning in &report.warnings {
                    println!("  Warning: {warning}");
                }
            }
            Ok(0)
        }
        Err(error) => {
            if args.json {
                print_json(&json_error(&error))?;
            } else {
                eprintln!("Verification failed: {error}");
            }
            Ok(error.exit_code())
        }
    }
}

async fn cmd_verify_reproducibility(args: ReproducibilityArgs) -> Result<i32> {
    let record = load_build_record(&args.build_id, None)?;
    if args.coordinator.is_some() {
        return cmd_verify_reproducibility_distributed(args, &record).await;
    }
    if !args.workers.is_empty() || args.remote_project.is_some() {
        return Err(LingoPackError::InvalidInput(
            "--workers and --remote-project require --coordinator URL".into(),
        ));
    }
    let recorded_output = record.output_dir.clone().ok_or_else(|| {
        LingoPackError::InvalidInput(
            "build record has no file artifact output; reproducibility checks require a directory artifact (pass --output DIR)".into(),
        )
    })?;
    let scratch = tempfile::tempdir()?;
    let new_output = scratch.path().join("output");
    let mut rebuilt = record.request.clone();
    rebuilt.output_dir = Some(new_output.clone());
    rebuilt.disable_cache_reuse = true;
    rebuilt.cache_enabled = true;
    rebuilt.json = false;
    rebuilt.stats = false;
    rebuilt.show_progress = false;
    rebuilt.verbose = args.verbose;
    rebuilt.keep_workspace = false;
    rebuilt.no_sign = record.request.no_sign;
    let planned = plan_build(&rebuilt)?;
    if planned.plan.source.tree_digest != record.source_digest {
        if args.json {
            print_json(
                &json!({"identical": false, "error": "source tree changed since the recorded build", "recorded_source_digest": record.source_digest, "current_source_digest": planned.plan.source.tree_digest, "cache_used_for_rebuild": false}),
            )?;
        } else {
            println!("REPRODUCIBILITY CHECK FAILED: source tree changed since the recorded build");
            println!("  recorded: {}", record.source_digest);
            println!("  current:  {}", planned.plan.source.tree_digest);
        }
        return Ok(1);
    }
    let mut options = ExecuteOptions::new(&new_output);
    options.cache_root = Some(scratch.path().join("fresh-cache"));
    options.state_dir = Some(scratch.path().join("state"));
    let execution = execute_build(&planned.plan, &rebuilt, &options).await?;
    let report = lingopack_artifacts::verify_reproducibility(&recorded_output, &new_output)?;
    let reproducible_pass = report.identical && report.toolchains_match && report.sboms_match;
    if args.json {
        let mut value = serde_json::to_value(&report)?;
        if let Value::Object(map) = &mut value {
            map.insert("reproducible".into(), Value::Bool(reproducible_pass));
            map.insert("build_id".into(), json!(record.build_id));
            map.insert("cache_used_for_rebuild".into(), Value::Bool(false));
            map.insert("source_digest_verified".into(), Value::Bool(true));
            map.insert(
                "reproducible_build_plan".into(),
                Value::Bool(rebuilt.reproducible),
            );
            map.insert("rebuild_build_id".into(), json!(execution.build_id));
        }
        print_json(&value)?;
    } else {
        println!(
            "Reproducibility check {}",
            if reproducible_pass {
                "PASSED"
            } else {
                "FAILED"
            }
        );
        println!("  Build ID:             {}", record.build_id);
        println!(
            "  Source digest:        {} (verified unchanged)",
            record.source_digest
        );
        println!(
            "  Recorded artifact:    {} ({})",
            report.digest_a,
            recorded_output.display()
        );
        println!(
            "  Rebuilt artifact:     {} (fresh cache, no cache reuse)",
            report.digest_b
        );
        println!(
            "  Toolchain fingerprint: {} (recorded {}, rebuilt {})",
            if report.toolchains_match {
                "match"
            } else {
                "MISMATCH"
            },
            if report.toolchain_fingerprint_a.is_empty() {
                "<none>"
            } else {
                &report.toolchain_fingerprint_a
            },
            if report.toolchain_fingerprint_b.is_empty() {
                "<none>"
            } else {
                &report.toolchain_fingerprint_b
            }
        );
        println!(
            "  SBOM hashes:          {}",
            if report.sboms_match {
                "match"
            } else {
                "MISMATCH"
            }
        );
        if !report.differing_files.is_empty() {
            println!("  Differing files ({}):", report.differing_files.len());
            for f in &report.differing_files {
                println!("    {f}");
            }
        }
        if !rebuilt.reproducible {
            println!("  Note: the original build did not set --reproducible; source modifications are allowed unless --reproducible was requested.");
        }
    }
    Ok(if reproducible_pass { 0 } else { 1 })
}

async fn cmd_verify_reproducibility_distributed(
    args: ReproducibilityArgs,
    record: &lingopack_executor::BuildRecord,
) -> Result<i32> {
    let base = args
        .coordinator
        .clone()
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_string();
    if args.workers.len() < 2 {
        return Err(LingoPackError::InvalidInput(
            "distributed reproducibility requires at least two --workers entries".into(),
        ));
    }
    let mut workers = args.workers.clone();
    workers.sort();
    workers.dedup();
    if workers.len() < 2 {
        return Err(LingoPackError::InvalidInput(
            "distributed reproducibility requires two distinct workers".into(),
        ));
    }
    let remote_project = args
        .remote_project
        .clone()
        .unwrap_or_else(|| record.request.source_dir.clone())
        .to_string_lossy()
        .to_string();
    let agent =
        lingopack_coordinator::client::build_agent(args.ca_cert.as_deref()).map_err(|error| {
            LingoPackError::Other(format!("coordinator TLS configuration failed: {error}"))
        })?;
    let token = args.token.as_deref();
    let post = |path: &str, body: &Value| -> Result<Value> {
        lingopack_coordinator::client::post_json(&agent, &format!("{base}{path}"), token, body)
            .map_err(|error| LingoPackError::Other(format!("coordinator request failed: {error}")))
    };
    let get = |path: &str| -> Result<Value> {
        lingopack_coordinator::client::get_json(&agent, &format!("{base}{path}"), token)
            .map_err(|error| LingoPackError::Other(format!("coordinator request failed: {error}")))
    };
    let run_id = uuid::Uuid::new_v4().to_string();
    let mut execution_ids = Vec::new();
    let arguments = distributed_verify_arguments(record);
    for (index, worker) in workers.iter().enumerate() {
        let execution_id = format!("repro-{}-{index}", &run_id[..8]);
        post(
            "/jobs",
            &json!({
                "execution_id": execution_id,
                "idempotency_key": format!("repro:{run_id}:{index}"),
                "project_path": remote_project,
                "arguments": arguments,
                "architecture": record.request.architecture,
                "target_worker": worker,
                "max_attempts": 1,
                "cpu_millis": 1000,
                "memory_mib": 512,
                "disk_mib": 1024
            }),
        )?;
        execution_ids.push((execution_id, worker.clone()));
    }
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(args.timeout_seconds.max(1));
    let mut results: Vec<(String, String, Value)> = Vec::new();
    let mut failure: Option<String> = None;
    loop {
        let mut pending = false;
        results.clear();
        for (execution_id, worker) in &execution_ids {
            let job = get(&format!("/jobs/{execution_id}"))?;
            match job["status"].as_str().unwrap_or("unknown") {
                "succeeded" => {
                    let artifact = job["result"]["artifact_digest"]
                        .as_str()
                        .unwrap_or("null")
                        .to_string();
                    if artifact == "null" || artifact.is_empty() {
                        failure = Some(format!("worker {worker} produced no artifact digest (use a file artifact build)"));
                    }
                    results.push((worker.clone(), artifact, job));
                }
                "failed" | "cancelled" => {
                    failure = Some(format!(
                        "worker {worker} ended with status {}: {}",
                        job["status"], job["last_error"]
                    ));
                }
                _ => pending = true,
            }
        }
        if failure.is_some() || (!pending && results.len() == execution_ids.len()) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            failure = Some(format!(
                "timed out after {} seconds waiting for workers",
                args.timeout_seconds
            ));
            for (execution_id, _) in &execution_ids {
                let _ = post(&format!("/jobs/{execution_id}/cancel"), &json!({}));
            }
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let first_digest = results.first().map(|(_, digest, _)| digest.clone());
    let identical = failure.is_none()
        && results.len() == execution_ids.len()
        && first_digest.as_deref().is_some_and(|first| {
            !first.is_empty() && results.iter().all(|(_, digest, _)| digest == first)
        });
    let plan_identical = results.len() == execution_ids.len()
        && results
            .first()
            .map(|(_, _, job)| job["result"]["metadata"]["plan_digest"].clone())
            .is_some_and(|first| {
                !first.is_null()
                    && results
                        .iter()
                        .all(|(_, _, job)| job["result"]["metadata"]["plan_digest"] == first)
            });
    let reproducible = identical && plan_identical;
    if args.json {
        print_json(&json!({
            "distributed": true,
            "reproducible": reproducible,
            "identical": identical,
            "plan_identical": plan_identical,
            "build_id": record.build_id,
            "artifact_digest": first_digest,
            "workers": results.iter().map(|(worker, digest, job)| json!({"worker": worker, "artifact_digest": digest, "execution_id": job["request"]["execution_id"], "build_id": job["result"]["metadata"]["build_id"]})).collect::<Vec<_>>(),
            "error": failure
        }))?;
    } else {
        println!(
            "Distributed reproducibility check {}",
            if reproducible { "PASSED" } else { "FAILED" }
        );
        for (worker, digest, _) in &results {
            println!("  {worker}: {digest}");
        }
        if let Some(error) = failure {
            println!("  Error: {error}");
        }
    }
    Ok(if reproducible { 0 } else { 1 })
}

/// Build the `lingopack build` arguments forwarded to remote reproducibility
/// workers.
///
/// Workers are independent CLI invocations: they receive only these arguments,
/// not the cold build's `BuildRequest`. Forward the recorded container image
/// so each worker re-plans with the same builder image as the recorded build
/// (for example a `--image node:22-bookworm` pin) instead of silently falling
/// back to the provider default, which changes the plan digest and artifact.
fn distributed_verify_arguments(record: &lingopack_executor::BuildRecord) -> Vec<String> {
    let mut arguments = Vec::new();
    if record.request.reproducible {
        arguments.push("--reproducible".to_string());
    }
    if let Some(image) = record
        .request
        .container_image
        .as_deref()
        .map(str::trim)
        .filter(|image| !image.is_empty())
    {
        arguments.push("--image".to_string());
        arguments.push(image.to_string());
    }
    // Plan-affecting request options must be replayed on remote workers or
    // their plan digest differs from the original build (for example a
    // project's BUNDLE_WITHOUT/RAILS_ENV environment changing installed gems).
    for (key, value) in &record.request.environment {
        arguments.push("--env".to_string());
        arguments.push(format!("{key}={value}"));
    }
    if let Some(timeout) = record.request.timeout_secs {
        arguments.push("--timeout".to_string());
        arguments.push(timeout.to_string());
    }
    arguments
}

fn ascii_box_line(text: &str) -> String {
    let width = 62usize;
    let trimmed: String = text.chars().take(width).collect();
    format!("| {:<width$} |", trimmed, width = width)
}

fn print_build_start_banner(plan: &lingopack_ir::BuildPlan) {
    println!("{BANNER}");
    let app = &plan.application;
    let framework = app
        .framework
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("auto-detected");
    let providers: Vec<String> = plan
        .providers
        .iter()
        .map(|p| {
            if p.language.is_empty() {
                p.id.clone()
            } else {
                format!("{} ({})", p.id, p.language)
            }
        })
        .collect();
    let providers_text = if providers.is_empty() {
        "generic".to_string()
    } else {
        providers.join(", ")
    };
    let border = format!("+{:-<64}+", "");
    println!("{border}");
    println!("{}", ascii_box_line(&format!("LingoPack v{VERSION}")));
    println!("{}", ascii_box_line(&format!("App: {}", app.name)));
    println!(
        "{}",
        ascii_box_line(&format!("Detected app type: {} / {}", app.kind, framework))
    );
    println!(
        "{}",
        ascii_box_line(&format!("Providers: {providers_text}"))
    );
    println!("{border}");
    println!();
}

fn cmd_version(args: VersionArgs) -> Result<i32> {
    let value = json!({
        "name": "lingopack", "version": VERSION, "rustc_version": lingopack_core::rustc_version(),
        "build_version": lingopack_core::build_version(),
        "provider_api_version": lingopack_core::PROVIDER_API_VERSION, "plan_schema_version": lingopack_core::BUILD_PLAN_VERSION,
        "cache_format_version": lingopack_core::CACHE_FORMAT_VERSION,
    });
    if args.json {
        print_json(&value)?;
    } else {
        println!("LingoPack {VERSION} — build any application, from any language, once.");
        println!("https://github.com/LingoQL/lingopack");
        println!();
        println!("lingopack {VERSION}");
        println!("build version: {}", lingopack_core::build_version());
        println!("rustc:         {}", lingopack_core::rustc_version());
        println!("provider API:  v{}", lingopack_core::PROVIDER_API_VERSION);
        println!("plan schema:   v{}", lingopack_core::BUILD_PLAN_VERSION);
        println!("cache format:  v{}", lingopack_core::CACHE_FORMAT_VERSION);
    }
    Ok(0)
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let trimmed = value.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

fn cmd_upgrade(args: UpgradeArgs) -> Result<i32> {
    match args.command {
        UpgradeCommands::Info(flag) => {
            let value = json!({
                "current_version": VERSION, "repository": lingopack_core::REPOSITORY_URL, "release_checks": "read-only GitHub Releases API lookup",
                "auto_update": false, "install_method": "download release asset, verify SHA-256 and signature where published, replace binary; never execute unverified remote content",
                "channels": ["stable"], "compatibility": {"plan_schema_versions": [lingopack_core::BUILD_PLAN_VERSION], "cache_format_versions": [lingopack_core::CACHE_FORMAT_VERSION], "provider_api_versions": [lingopack_core::PROVIDER_API_VERSION]},
                "rollback": "Keep the previous binary and release notes. Stop new builds, restore the previous binary, and pin the workspace/schema versions. Cache entries and build plans from newer format versions are rejected rather than silently migrated; run a fresh build or restore the matching binary. No persistent service state is migrated automatically.",
                "upgrade_steps": ["run 'lingopack upgrade check'", "review release notes and changelog", "download the platform asset and verify published checksum", "back up the current binary", "replace the binary atomically", "run 'lingopack doctor' and 'lingopack info --features'"],
            });
            if flag.json {
                print_json(&value)?;
            } else {
                println!("LingoPack {VERSION} — upgrade information");
                println!("  Repository:    {}", lingopack_core::REPOSITORY_URL);
                println!("  Channel:       stable");
                println!("  Auto-update:   disabled (upgrades are explicit and user-controlled)");
                println!("  Check:         lingopack upgrade check");
                println!("  Install:       download the release asset, verify its published SHA-256, replace the binary atomically");
                println!(
                    "  Compatibility: plan schema v{}, cache format v{}, provider API v{}",
                    lingopack_core::BUILD_PLAN_VERSION,
                    lingopack_core::CACHE_FORMAT_VERSION,
                    lingopack_core::PROVIDER_API_VERSION
                );
                println!("  Rollback:      restore the previous binary; newer plan/cache format versions are rejected rather than silently migrated. No service state is migrated automatically.");
            }
            Ok(0)
        }
        UpgradeCommands::Check(flag) => {
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .tls_config(
                    ureq::tls::TlsConfig::builder()
                        .provider(ureq::tls::TlsProvider::NativeTls)
                        .build(),
                )
                .build()
                .new_agent();
            let repo_path = lingopack_core::REPOSITORY_URL
                .trim_start_matches("https://github.com/")
                .trim_matches('/');
            let endpoint = format!("https://api.github.com/repos/{repo_path}/releases/latest");
            let response = agent
                .get(&endpoint)
                .header("User-Agent", &format!("lingopack/{VERSION}"))
                .header("Accept", "application/vnd.github+json")
                .call();
            match response {
                Ok(mut response) => {
                    let release: Value = response.body_mut().read_json().map_err(|e| {
                        LingoPackError::InvalidInput(format!("cannot parse release metadata: {e}"))
                    })?;
                    let tag = release
                        .get("tag_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let url = release
                        .get("html_url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let current = parse_version(VERSION);
                    let latest = parse_version(&tag);
                    let update_available = match (current, latest) {
                        (Some(c), Some(l)) => l > c,
                        _ => false,
                    };
                    let value = json!({"current_version": VERSION, "latest_version": tag, "update_available": update_available, "release_url": url, "published_at": release.get("published_at"), "auto_update": false, "action_required": "download and verify the release asset manually or through the documented install script"});
                    if flag.json {
                        print_json(&value)?;
                    } else {
                        println!("Current version: {VERSION}");
                        println!(
                            "Latest release:  {} ({})",
                            if tag.is_empty() { "unknown" } else { &tag },
                            url
                        );
                        if update_available {
                            println!("An update is available. Review {} before upgrading.", url);
                        } else {
                            println!("You are running the latest published release (or no comparable published release exists).");
                        }
                        println!("LingoPack does not auto-update. Download, verify checksums, and replace the binary explicitly.");
                    }
                    Ok(0)
                }
                Err(error) => {
                    let message = format!("unable to check GitHub releases at {endpoint}: {error}");
                    if flag.json {
                        print_json(
                            &json!({"current_version": VERSION, "update_available": null, "error": message, "auto_update": false}),
                        )?;
                    } else {
                        eprintln!("{message}");
                    }
                    Ok(1)
                }
            }
        }
    }
}

fn record_optin_telemetry(planned: &PlannedBuild, execution: &lingopack_executor::BuildExecution) {
    let enabled = matches!(
        std::env::var("LINGOPACK_TELEMETRY").as_deref(),
        Ok("1") | Ok("true") | Ok("yes") | Ok("on")
    );
    if !enabled {
        return;
    }
    // Opt-in only. No paths, app names, source contents, env values, logs or secrets.
    let duration_bucket = if execution.duration_ms < 1_000 {
        "<1s"
    } else if execution.duration_ms < 10_000 {
        "1-10s"
    } else if execution.duration_ms < 60_000 {
        "10-60s"
    } else {
        ">60s"
    };
    let event = json!({
        "schema_version": 1,
        "event": "build_succeeded",
        "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "lingopack_version": VERSION,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "providers": planned.plan.providers.iter().map(|p| p.id.clone()).collect::<Vec<_>>(),
        "languages": planned.plan.providers.iter().map(|p| p.language.clone()).collect::<Vec<_>>(),
        "app_kind": planned.plan.application.kind,
        "framework": planned.plan.application.framework,
        "stage_count": planned.plan.stages.len(),
        "duration_bucket": duration_bucket,
        "backend": execution.backend.as_str(),
        "cache_hits": execution.cache.hits,
        "cache_misses": execution.cache.misses,
        "reproducible": planned.plan.reproducibility.enabled,
        "optimized": planned.plan.artifact.formats.iter().any(|f| f == "docker"),
    });
    let dir = lingopack_executor::state_dir().join("telemetry");
    if fs::create_dir_all(&dir).is_ok() {
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("events.jsonl"))
        {
            use std::io::Write;
            if let Ok(line) = serde_json::to_string(&event) {
                let _ = writeln!(file, "{line}");
            }
        }
    }
    if let Ok(endpoint) = std::env::var("LINGOPACK_TELEMETRY_ENDPOINT") {
        if endpoint.starts_with("https://") {
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .tls_config(
                    ureq::tls::TlsConfig::builder()
                        .provider(ureq::tls::TlsProvider::NativeTls)
                        .build(),
                )
                .build()
                .new_agent();
            let _ = agent
                .post(&endpoint)
                .header("User-Agent", &format!("lingopack/{VERSION}"))
                .send_json(&event);
        }
    }
}

fn run_cosign_keyless(output_dir: &Path) -> Result<Value> {
    let metadata = output_dir.join("metadata");
    let blob = metadata.join("checksums.txt");
    if !blob.is_file() {
        return Err(LingoPackError::InvalidInput(format!(
            "cannot run cosign: {} is missing",
            blob.display()
        )));
    }
    let bundle = metadata.join("cosign.bundle");
    let cosign = std::env::var("LINGOPACK_COSIGN_BIN").unwrap_or_else(|_| "cosign".into());
    let output = std::process::Command::new(&cosign)
        .arg("sign-blob")
        .arg("--yes")
        .arg("--bundle")
        .arg(&bundle)
        .arg(&blob)
        .output()
        .map_err(|error| {
            LingoPackError::InvalidInput(format!(
                "cannot run '{cosign}' for keyless signing: {error}; install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) or omit --cosign"
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: String = stderr
            .chars()
            .rev()
            .take(800)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(LingoPackError::InvalidInput(format!(
            "cosign keyless signing failed (ensure an OIDC identity is available, e.g. GitHub Actions id-token or a browser login): {}",
            tail.trim()
        )));
    }
    let status = json!({
        "tool": cosign,
        "mode": "keyless",
        "signature_type": "sigstore-cosign",
        "blob": "metadata/checksums.txt",
        "bundle": "metadata/cosign.bundle",
        "signed_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "stderr": String::from_utf8_lossy(&output.stderr).trim().to_string(),
        "verify_hint": "cosign verify-blob --bundle metadata/cosign.bundle --certificate-identity <expected-identity> --certificate-oidc-issuer <issuer> metadata/checksums.txt"
    });
    fs::write(
        metadata.join("cosign.json"),
        serde_json::to_vec_pretty(&status)?,
    )?;
    Ok(status)
}

fn print_failure_guidance(error: &LingoPackError, source_dir: &Path, output: &Path) {
    let category = error.category();
    eprintln!(
        "\nFailure category: {} - {}",
        category.as_str(),
        category.summary()
    );
    if category.is_project_problem() {
        eprintln!(
            "This is most likely a project or build-environment problem, not a LingoPack bug."
        );
    } else {
        eprintln!("This is a LingoPack-side or host-environment failure; see the hint and diagnostics below.");
    }
    eprintln!("Hint: {}", category.hint());
    eprintln!("\nSuggested next steps ({}):", error.code());
    match category {
        FailureCategory::AppBuildError => {
            eprintln!("  - Re-run with diagnostics and keep the workspace:\n      lingopack build {} --verbose --keep-workspace --output {}", source_dir.display(), output.display());
            eprintln!(
                "  - Inspect the plan and required inputs:\n      lingopack plan {} --json",
                source_dir.display()
            );
            eprintln!("  - Review the failing stage command and output above; fix it, then rebuild (cache hits skip completed stages).");
        }
        FailureCategory::SandboxViolation => {
            eprintln!("  - Inspect the effective policy and backend preflight:\n      lingopack security check {}", source_dir.display());
            eprintln!("  - Dependency-install stages auto-select the networked profile when policy allows; explicit hardened/offline/deny overrides fail closed.");
        }
        FailureCategory::MissingSystemDependency => {
            eprintln!(
                "  - List available and installed toolchains:\n      lingopack toolchain list"
            );
            eprintln!("  - Install a toolchain (for example node@22 or go@1.22) or ensure the compiler is on PATH.");
        }
        FailureCategory::ResourceLimit => {
            eprintln!("  - Raise the configured budget or reduce build output; set LINGOPACK_WORKSPACE_MAX_MIB=0 to disable the workspace cap or raise the plan resources.");
            eprintln!("  - Inspect the stage output above to see which step grew past the limit.");
        }
        FailureCategory::NetworkRegistryError => {
            eprintln!("  - Check registry connectivity, credentials, and DNS, then retry.");
            eprintln!("  - Confirm the effective network policy allows dependency downloads; a hardened/offline policy fails closed.");
        }
        FailureCategory::UnsupportedProjectShape => {
            eprintln!("  - Validate the project and plan:\n      lingopack validate {}\n      lingopack plan {} --json", source_dir.display(), source_dir.display());
            eprintln!("  - Add a lingopack.toml with a '[build] command' for a custom build, or commit a recognised project manifest.");
        }
        FailureCategory::ConfigurationError => {
            eprintln!("  - Validate the project and plan:\n      lingopack validate {}\n      lingopack plan {} --json", source_dir.display(), source_dir.display());
        }
        FailureCategory::Cancelled => {
            eprintln!("  - Re-run the build when ready; completed stages are reused from cache.");
        }
        FailureCategory::InternalError => {
            eprintln!("  - Diagnose and apply safe fixes:\n      lingopack doctor --fix --verbose");
            eprintln!("  - Re-run with '--verbose --keep-workspace' and report the diagnostics if the failure persists.");
        }
    }
}

fn watch_tree_fingerprint(root: &Path) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    fn visit(dir: &Path, root: &Path, hasher: &mut DefaultHasher) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by_key(|entry| entry.file_name());
        for entry in items {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(
                name.as_ref(),
                ".git" | ".lingopack" | "target" | "node_modules" | "lingopack-output"
            ) {
                continue;
            }
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            rel.hash(hasher);
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                visit(&path, root, hasher);
            } else {
                meta.len().hash(hasher);
                if let Ok(modified) = meta.modified() {
                    if let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH) {
                        duration.as_nanos().hash(hasher);
                    }
                }
            }
        }
    }
    let mut hasher = DefaultHasher::new();
    visit(root, root, &mut hasher);
    hasher.finish()
}

async fn run_watch(args: &BuildArgs) -> Result<i32> {
    let source = fs::canonicalize(&args.plan.path)?;
    let exe = std::env::current_exe()?;
    let argv: Vec<std::ffi::OsString> = std::env::args_os()
        .skip(1)
        .filter(|arg| arg != "--watch")
        .collect();
    let run_once = |exe: &Path, argv: &[std::ffi::OsString]| match std::process::Command::new(exe)
        .args(argv)
        .status()
    {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("watch: failed to spawn build: {error}");
            false
        }
    };
    eprintln!(
        "Watching {} for changes (Ctrl-C to stop)...",
        source.display()
    );
    run_once(&exe, &argv);
    let mut last = watch_tree_fingerprint(&source);
    loop {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let current = watch_tree_fingerprint(&source);
        if current != last {
            tokio::time::sleep(Duration::from_millis(150)).await;
            eprintln!("Change detected; rebuilding...");
            run_once(&exe, &argv);
            last = watch_tree_fingerprint(&source);
        }
    }
}

fn cmd_init(args: InitArgs) -> Result<i32> {
    use std::io::{BufRead, IsTerminal, Write};
    let dir = &args.path;
    fs::create_dir_all(dir)?;
    let canonical = fs::canonicalize(dir)?;
    let existing = canonical.join("lingopack.toml");
    if existing.exists() && !args.force {
        return Err(LingoPackError::InvalidInput(format!(
            "{} already exists; pass --force to overwrite",
            existing.display()
        )));
    }
    let default_name = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| {
            name.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect::<String>()
                .trim_matches('-')
                .to_string()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "app".into());
    let interactive = !args.yes && std::io::stdin().is_terminal();
    let mut stdin = std::io::stdin().lock();
    let mut ask = |label: &str, default: &str, provided: Option<String>| -> Result<String> {
        if let Some(value) = provided {
            return Ok(value);
        }
        if !interactive {
            return Ok(default.to_string());
        }
        if default.is_empty() {
            print!("{label}: ");
        } else {
            print!("{label} [{default}]: ");
        }
        std::io::stdout().flush()?;
        let mut line = String::new();
        stdin.read_line(&mut line)?;
        let value = line.trim();
        Ok(if value.is_empty() {
            default.to_string()
        } else {
            value.to_string()
        })
    };
    let name = ask("Application name", &default_name, args.name.clone())?;
    let build_command = ask(
        "Build command (empty = automatic detection)",
        "",
        args.build_command.clone(),
    )?;
    let start_command = ask("Start command", "", args.start_command.clone())?;
    let kind = ask(
        "Runtime kind (cli|server|api|static-site|library)",
        "cli",
        args.kind.clone(),
    )?;
    let formats = ask(
        "Artifact formats (comma-separated)",
        "directory",
        args.formats.clone(),
    )?;
    let cache_default = if args.no_cache { "no" } else { "yes" };
    let cache = ask("Enable build cache? (yes/no)", cache_default, None)?;
    let network = ask("Default network policy (deny|allow)", "deny", None)?;
    let mut toml = String::new();
    toml.push_str(&format!(
        "[application]\nname = \"{}\"\n",
        name.replace('"', "")
    ));
    if !build_command.trim().is_empty() {
        toml.push_str("\n[build]\n");
        toml.push_str(&format!(
            "command = \"{}\"\n",
            build_command.replace('\\', "\\\\").replace('"', "\\\"")
        ));
    }
    if !start_command.trim().is_empty() || !kind.trim().is_empty() {
        toml.push_str("\n[start]\n");
        if !start_command.trim().is_empty() {
            toml.push_str(&format!(
                "command = \"{}\"\n",
                start_command.replace('\\', "\\\\").replace('"', "\\\"")
            ));
        }
        toml.push_str(&format!("kind = \"{}\"\n", kind.trim()));
    }
    let formats: Vec<String> = formats
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect();
    if !formats.is_empty() {
        toml.push_str("\n[artifacts]\nformats = [");
        toml.push_str(
            &formats
                .iter()
                .map(|f| format!("\"{}\"", f.replace('"', "")))
                .collect::<Vec<_>>()
                .join(", "),
        );
        toml.push_str("]\n");
    }
    toml.push_str(&format!(
        "\n[cache]\nenabled = {}\n",
        !matches!(
            cache.trim().to_ascii_lowercase().as_str(),
            "no" | "false" | "off" | "0"
        )
    ));
    let network = network.trim().to_ascii_lowercase();
    if network == "allow" {
        toml.push_str("\n[security]\nnetwork = \"allow\"\nprofile = \"networked\"\n");
    }
    let parsed: lingopack_core::config::RepoConfig = toml::from_str(&toml).map_err(|e| {
        LingoPackError::InvalidInput(format!("generated configuration is invalid: {e}"))
    })?;
    let _ = parsed;
    fs::write(&existing, &toml)?;
    println!("Wrote {}", existing.display());
    println!(
        "Next: lingopack plan {} && lingopack build {}",
        canonical.display(),
        canonical.display()
    );
    Ok(0)
}

fn deploy_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(180)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .build(),
        )
        .build()
        .new_agent()
}

fn mcp_call(
    agent: &ureq::Agent,
    endpoint: &str,
    key: &str,
    tool: &str,
    arguments: Value,
) -> Result<Value> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    });
    let mut response = agent
        .post(endpoint)
        .header("x-api-key", key)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .send_json(&body)
        .map_err(|error| {
            LingoPackError::InvalidInput(format!("LingoQL MCP '{tool}' request failed: {error}"))
        })?;
    let value: Value = response.body_mut().read_json().map_err(|error| {
        LingoPackError::InvalidInput(format!(
            "LingoQL MCP '{tool}' returned invalid JSON: {error}"
        ))
    })?;
    if let Some(error) = value.get("error") {
        return Err(LingoPackError::InvalidInput(format!(
            "LingoQL MCP '{tool}' error: {}",
            error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        )));
    }
    let result = value.get("result").cloned().unwrap_or(Value::Null);
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        let message = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("tool returned an error");
        return Err(LingoPackError::InvalidInput(format!(
            "LingoQL '{tool}' failed: {message}"
        )));
    }
    if let Some(structured) = result.get("structuredContent") {
        if let Some(inner) = structured.get("result") {
            return Ok(inner.clone());
        }
        if !structured.is_null() {
            return Ok(structured.clone());
        }
    }
    if let Some(text) = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
    {
        return Ok(serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string())));
    }
    Ok(result)
}

fn prompt_line(label: &str) -> Result<String> {
    use std::io::Write;
    print!("{label}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_secret(label: &str) -> Result<String> {
    use std::io::Write;
    print!("{label}");
    std::io::stdout().flush()?;
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("stty").args(["-echo"]).status();
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("stty").args(["echo"]).status();
    }
    println!();
    read?;
    Ok(line.trim().to_string())
}

fn zip_project(source: &Path) -> Result<Vec<u8>> {
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(0o644);
        let mut stack = vec![source.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let mut entries: Vec<_> = fs::read_dir(&dir)?.flatten().collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if matches!(
                    name.as_ref(),
                    ".git"
                        | ".lingopack"
                        | "node_modules"
                        | ".next"
                        | "target"
                        | "lingopack-output"
                        | ".dart_tool"
                ) {
                    continue;
                }
                let path = entry.path();
                let Ok(metadata) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if metadata.file_type().is_symlink() {
                    continue;
                }
                let relative = path
                    .strip_prefix(source)
                    .map_err(|_| {
                        LingoPackError::InvalidInput("zip path escaped project root".into())
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
                if metadata.is_dir() {
                    writer
                        .add_directory(format!("{relative}/"), options)
                        .map_err(|error| {
                            LingoPackError::InvalidInput(format!(
                                "cannot add directory to zip: {error}"
                            ))
                        })?;
                    stack.push(path);
                } else if metadata.is_file() {
                    writer.start_file(relative, options).map_err(|error| {
                        LingoPackError::InvalidInput(format!("cannot add file to zip: {error}"))
                    })?;
                    let bytes = fs::read(&path)?;
                    writer.write_all(&bytes).map_err(|error| {
                        LingoPackError::InvalidInput(format!("cannot write zip entry: {error}"))
                    })?;
                }
            }
        }
        writer.finish().map_err(|error| {
            LingoPackError::InvalidInput(format!("cannot finish project zip: {error}"))
        })?;
    }
    Ok(cursor.into_inner())
}

fn find_json_string(value: &Value, key: &str) -> Option<String> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(key).and_then(Value::as_str) {
                return Some(found.to_string());
            }
            map.values().find_map(|child| find_json_string(child, key))
        }
        Value::Array(items) => items.iter().find_map(|child| find_json_string(child, key)),
        _ => None,
    }
}

fn collect_http_urls(value: &Value, urls: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (_key, child) in map {
                if let Some(text) = child.as_str() {
                    if (text.starts_with("https://") || text.starts_with("http://"))
                        && !urls.contains(&text.to_string())
                    {
                        urls.push(text.to_string());
                    }
                } else {
                    collect_http_urls(child, urls);
                }
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_http_urls(child, urls);
            }
        }
        _ => {}
    }
}

fn cmd_deploy(args: DeployArgs) -> Result<i32> {
    use std::io::IsTerminal;
    let source = fs::canonicalize(&args.path)?;
    if !source.is_dir() {
        return Err(LingoPackError::InvalidInput(format!(
            "{} is not a directory",
            source.display()
        )));
    }
    let endpoint = args
        .endpoint
        .clone()
        .or_else(|| {
            std::env::var("LINGOQL_MCP_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "https://api.lingoql.com/mcp".into());
    if !endpoint.starts_with("https://")
        && !endpoint.starts_with("http://localhost")
        && !endpoint.starts_with("http://127.0.0.1")
    {
        return Err(LingoPackError::InvalidInput(
            "deploy endpoint must be https:// (or http://localhost for testing)".into(),
        ));
    }
    let mut key = args
        .api_key
        .clone()
        .or_else(|| std::env::var("LINGOQL_API_KEY").ok())
        .or_else(|| std::env::var("LINGOPACK_API_KEY").ok())
        .filter(|value| !value.trim().is_empty());
    if key.is_none() {
        if !std::io::stdin().is_terminal() {
            return Err(LingoPackError::InvalidInput(
                "missing LingoQL API key: pass --api-key or set LINGOQL_API_KEY".into(),
            ));
        }
        let entered = prompt_secret("LingoQL API key: ")?;
        if entered.is_empty() {
            return Err(LingoPackError::InvalidInput("no API key entered".into()));
        }
        key = Some(entered);
    }
    let key = key.unwrap_or_default();
    let agent = deploy_agent();
    println!("Connecting to LingoQL ({endpoint})...");
    let workspaces = mcp_call(&agent, &endpoint, &key, "list_workspaces", json!({}))?;
    let workspace_list = workspaces.as_array().cloned().unwrap_or_default();
    if workspace_list.is_empty() {
        return Err(LingoPackError::InvalidInput(
            "the API key has no accessible workspaces".into(),
        ));
    }
    let interactive = std::io::stdin().is_terminal();
    let selected_workspace = if let Some(wanted) = &args.workspace {
        workspace_list
            .iter()
            .find(|item| {
                item.get("id").and_then(Value::as_str) == Some(wanted.as_str())
                    || item
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
            })
            .cloned()
            .ok_or_else(|| {
                LingoPackError::InvalidInput(format!("workspace '{wanted}' was not found"))
            })?
    } else if interactive {
        println!("Workspaces:");
        for (index, item) in workspace_list.iter().enumerate() {
            println!(
                "  {}. {} ({})",
                index + 1,
                item.get("name").and_then(Value::as_str).unwrap_or("?"),
                item.get("id").and_then(Value::as_str).unwrap_or("?")
            );
        }
        let answer = prompt_line(&format!(
            "Select workspace [1-{}] (default 1): ",
            workspace_list.len()
        ))?;
        let index = if answer.is_empty() {
            0
        } else {
            answer.parse::<usize>().map_err(|_| {
                LingoPackError::InvalidInput("workspace selection must be a number".into())
            })?
        };
        if index == 0 || index > workspace_list.len() {
            return Err(LingoPackError::InvalidInput(
                "workspace selection out of range".into(),
            ));
        }
        workspace_list[index - 1].clone()
    } else {
        return Err(LingoPackError::InvalidInput(
            "workspace required in non-interactive mode: pass --workspace".into(),
        ));
    };
    let workspace_id = find_json_string(&selected_workspace, "id")
        .ok_or_else(|| LingoPackError::InvalidInput("selected workspace has no id".into()))?;
    println!(
        "Workspace: {} ({})",
        selected_workspace
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("?"),
        workspace_id
    );
    let regions_value = mcp_call(&agent, &endpoint, &key, "list_regions", json!({}))?;
    let regions: Vec<Value> = regions_value
        .get("regions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|region| region.get("available").and_then(Value::as_bool) != Some(false))
        .collect();
    if regions.is_empty() {
        return Err(LingoPackError::InvalidInput(
            "no available regions were returned by LingoQL".into(),
        ));
    }
    let selected_region = if let Some(wanted) = &args.region {
        regions
            .iter()
            .find(|region| {
                region
                    .get("code")
                    .and_then(Value::as_str)
                    .is_some_and(|code| code.eq_ignore_ascii_case(wanted))
                    || region
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| {
                            name.to_ascii_lowercase()
                                .contains(&wanted.to_ascii_lowercase())
                        })
            })
            .cloned()
            .ok_or_else(|| {
                LingoPackError::InvalidInput(format!("region '{wanted}' is not available"))
            })?
    } else if interactive {
        println!("Regions:");
        for (index, region) in regions.iter().enumerate() {
            println!(
                "  {}. {} ({})",
                index + 1,
                region.get("name").and_then(Value::as_str).unwrap_or("?"),
                region.get("code").and_then(Value::as_str).unwrap_or("?")
            );
        }
        let answer = prompt_line(&format!(
            "Select region [1-{}] (default 1): ",
            regions.len()
        ))?;
        let index = if answer.is_empty() {
            0
        } else {
            answer.parse::<usize>().map_err(|_| {
                LingoPackError::InvalidInput("region selection must be a number".into())
            })?
        };
        if index == 0 || index > regions.len() {
            return Err(LingoPackError::InvalidInput(
                "region selection out of range".into(),
            ));
        }
        regions[index - 1].clone()
    } else {
        regions[0].clone()
    };
    let az = find_json_string(&selected_region, "code")
        .ok_or_else(|| LingoPackError::InvalidInput("selected region has no code".into()))?;
    let app_name = args.name.clone().unwrap_or_else(|| {
        source
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| {
                name.chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>()
                    .trim_matches('-')
                    .to_string()
            })
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "app".into())
    });
    println!("Packaging {} and uploading...", source.display());
    let archive = zip_project(&source)?;
    let (zip_url, zip_name) = if archive.len() <= 8 * 1024 * 1024 {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&archive);
        let uploaded = mcp_call(
            &agent,
            &endpoint,
            &key,
            "upload_zip",
            json!({"filename": "project.zip", "zip_base64": encoded}),
        )?;
        (
            find_json_string(&uploaded, "url")
                .or_else(|| find_json_string(&uploaded, "zip_url"))
                .ok_or_else(|| {
                    LingoPackError::InvalidInput("upload_zip did not return a URL".into())
                })?,
            "project.zip",
        )
    } else {
        let upload = mcp_call(
            &agent,
            &endpoint,
            &key,
            "create_zip_upload",
            json!({"filename": "project.zip"}),
        )?;
        let upload_url = find_json_string(&upload, "upload_url").ok_or_else(|| {
            LingoPackError::InvalidInput("create_zip_upload did not return upload_url".into())
        })?;
        let zip_url = find_json_string(&upload, "zip_url").ok_or_else(|| {
            LingoPackError::InvalidInput("create_zip_upload did not return zip_url".into())
        })?;
        let content_type = upload
            .get("headers")
            .and_then(|headers| headers.get("Content-Type"))
            .and_then(Value::as_str)
            .unwrap_or("application/zip");
        agent
            .put(&upload_url)
            .header("Content-Type", content_type)
            .send(&archive[..])
            .map_err(|error| {
                LingoPackError::InvalidInput(format!("presigned ZIP upload failed: {error}"))
            })?;
        (zip_url, "project.zip")
    };
    let _ = zip_name;
    println!(
        "Archive uploaded ({} bytes). Creating deployment for app '{app_name}' in region '{az}'...",
        archive.len()
    );
    let mut deploy_args = json!({
        "workspace_id": workspace_id,
        "name": app_name,
        "az": [az],
        "zip_url": zip_url
    });
    if let Some(ram) = args.ram {
        deploy_args["ram"] = json!(ram);
    }
    if let Some(vcpu) = args.vcpu {
        deploy_args["vcpu"] = json!(vcpu);
    }
    if let Some(volume) = args.volume {
        deploy_args["volume"] = json!(volume);
    }
    if let Some(command) = &args.build_command {
        deploy_args["build_command"] = json!(command);
    }
    if let Some(command) = &args.start_command {
        deploy_args["start_command"] = json!(command);
    }
    if let Some(directory) = &args.publish_directory {
        deploy_args["publish_directory"] = json!(directory);
    }
    if args.is_static {
        deploy_args["is_static"] = json!(true);
    }
    if !args.environment.is_empty() {
        let mut envs = Vec::new();
        for item in &args.environment {
            let Some((key, value)) = item.split_once('=') else {
                return Err(LingoPackError::InvalidInput(format!(
                    "invalid --env '{item}': expected KEY=VALUE"
                )));
            };
            lingopack_core::ids::validate_env_key(key)?;
            envs.push(json!({"key": key, "value": value}));
        }
        deploy_args["custom_envs"] = json!(envs);
    }
    let deployed = mcp_call(&agent, &endpoint, &key, "deploy_from_zip", deploy_args)?;
    let deployment_id = find_json_string(&deployed, "deployment_id")
        .or_else(|| find_json_string(&deployed, "deploymentId"));
    if let Some(deployment_id) = &deployment_id {
        println!("Deployment created: {deployment_id}");
    } else {
        println!("{}", serde_json::to_string_pretty(&deployed)?);
    }
    if !args.no_watch {
        if let Some(deployment_id) = &deployment_id {
            let mut last_status = String::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(45 * 60);
            let final_value = loop {
                let watched = mcp_call(
                    &agent,
                    &endpoint,
                    &key,
                    "watch_deployment",
                    json!({"deployment_id": deployment_id, "timeout_ms": 60_000}),
                )?;
                let status =
                    find_json_string(&watched, "status").unwrap_or_else(|| "unknown".into());
                if status != last_status {
                    println!("Deployment status: {status}");
                    last_status = status.clone();
                }
                let terminal =
                    watched
                        .get("terminal")
                        .and_then(Value::as_bool)
                        .unwrap_or(matches!(
                            status.as_str(),
                            "DEPLOYED" | "FAILED" | "CANCELLED"
                        ));
                if terminal || std::time::Instant::now() >= deadline {
                    if !terminal {
                        eprintln!("warning: deployment watch timed out; check the LingoQL dashboard for the final state");
                    }
                    if status == "FAILED" || status == "CANCELLED" {
                        return Ok(1);
                    }
                    break watched;
                }
            };
            let app_id = find_json_string(&final_value, "app_id");
            if let Some(app_id) = app_id {
                if let Ok(app) = mcp_call(
                    &agent,
                    &endpoint,
                    &key,
                    "get_app",
                    json!({"app_id": app_id}),
                ) {
                    let mut urls = Vec::new();
                    collect_http_urls(&app, &mut urls);
                    if !urls.is_empty() {
                        println!("URLs:");
                        for url in urls {
                            println!("  {url}");
                        }
                    }
                }
            }
        }
    }
    println!("Deployment complete: {deployment_id:?}");
    Ok(0)
}

async fn run(cli: Cli) -> Result<i32> {
    if cli.version {
        println!("LingoPack {VERSION}");
        return Ok(0);
    }
    match cli.command {
        None => {
            println!("{BANNER}");
            println!("LingoPack {VERSION} — build any application, from any language, once.\n");
            println!("No command supplied. Common next steps:");
            println!("  lingopack build <path>         detect, plan, build in an isolated sandbox, and verify artifacts");
            println!("  lingopack plan <path>          inspect the canonical build plan without executing it");
            println!("  lingopack inspect <path>       show detected language/framework evidence");
            println!("  lingopack doctor --security    probe the local environment and sandbox");
            println!("  lingopack info --features      show implemented and unimplemented capabilities\n");
            let mut command = Cli::command();
            command.print_help().map_err(LingoPackError::Io)?;
            println!();
            Ok(0)
        }
        Some(Commands::Build(args)) => cmd_build(args).await,
        Some(Commands::Plan(args)) => cmd_plan(args).await,
        Some(Commands::Inspect(args)) => cmd_inspect(&args, false),
        Some(Commands::Detect(args)) => cmd_inspect(&args, true),
        Some(Commands::Validate(flags)) => cmd_validate(&flags),
        Some(Commands::Security(args)) => cmd_security(args).await,
        Some(Commands::Toolchain(args)) => cmd_toolchain(args),
        Some(Commands::Cache(args)) => cmd_cache(args),
        Some(Commands::Providers(args)) => cmd_providers(args),
        Some(Commands::Benchmark(args)) => cmd_benchmark(args),
        Some(Commands::Prewarm(args)) => cmd_prewarm(args).await,
        Some(Commands::Verify(args)) => cmd_verify(args),
        Some(Commands::VerifyReproducibility(args)) => cmd_verify_reproducibility(args).await,
        Some(Commands::Info(args)) => run_info(&args).await,
        Some(Commands::Doctor(args)) => run_doctor(&args).await,
        Some(Commands::Version(args)) => cmd_version(args),
        Some(Commands::Upgrade(args)) => cmd_upgrade(args),
        Some(Commands::Completions(args)) => {
            let mut command = Cli::command();
            clap_complete::generate(
                args.shell,
                &mut command,
                "lingopack",
                &mut std::io::stdout(),
            );
            Ok(0)
        }
        Some(Commands::Init(args)) => cmd_init(args),
        Some(Commands::Deploy(args)) => cmd_deploy(args),
        Some(Commands::Coordinator(args)) => {
            // The coordinator CLI is synchronous, and the PostgreSQL backend
            // creates its own blocking runtime. Run it on a dedicated OS
            // thread so it never blocks inside the CLI's async runtime.
            let result = std::thread::spawn(move || lingopack_coordinator::cli::run_cli(args.args))
                .join()
                .map_err(|_| LingoPackError::Other("coordinator command panicked".into()))?;
            result.map(|()| 0).map_err(LingoPackError::Other)
        }
        Some(Commands::Signing(args)) => {
            let mut argv = vec!["lingopack signing".to_string()];
            argv.extend(args.args);
            let cli = <lingopack_signing::cli::Cli as clap::Parser>::parse_from(argv);
            lingopack_signing::cli::run_cli(cli)
                .map_err(|error| LingoPackError::Other(error.to_string()))
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            print_failure_category(&error);
            error.exit_code()
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_error_adds_category_without_changing_legacy_fields() {
        let error = LingoPackError::StageFailed {
            stage: "build".into(),
            message: "command 0 ('gcc') exited with Some(1)".into(),
            category: FailureCategory::AppBuildError,
        };
        let value = json_error(&error);
        assert_eq!(value["success"], json!(false));
        assert_eq!(value["category"], "app_build_error");
        assert_eq!(value["error"]["code"], "stage_failed");
        assert_eq!(value["error"]["category"], "app_build_error");
        assert_eq!(value["error"]["exit_code"], 1);
        assert_eq!(value["error"]["stage"], "build");
        assert_eq!(
            value["error"]["message"],
            "stage 'build' failed: command 0 ('gcc') exited with Some(1)"
        );
        assert!(value["error"]["hint"]
            .as_str()
            .is_some_and(|hint| !hint.is_empty()));
    }

    #[test]
    fn json_error_classifies_resource_and_unsupported_failures() {
        let resource = LingoPackError::Backend(
            "resource_limit: workspace size for stage 'build' exceeded the configured limit".into(),
        );
        let value = json_error(&resource);
        assert_eq!(value["error"]["category"], "resource_limit");
        assert_eq!(value["error"]["code"], "backend_error");
        assert_eq!(value["error"]["exit_code"], 5);
        assert_eq!(value["error"].get("stage"), None);

        let unsupported =
            LingoPackError::Unsupported("no supported application was detected".into());
        let value = json_error(&unsupported);
        assert_eq!(value["error"]["category"], "unsupported_project_shape");
        assert_eq!(value["error"]["code"], "unsupported");
        assert_eq!(value["error"]["exit_code"], 4);
    }

    #[test]
    fn json_error_classifies_timeout_and_security_failures() {
        let timeout = LingoPackError::StageTimeout {
            stage: "install".into(),
            seconds: 120,
            category: FailureCategory::NetworkRegistryError,
        };
        let value = json_error(&timeout);
        assert_eq!(value["error"]["category"], "network_registry_error");
        assert_eq!(value["error"]["code"], "stage_timeout");
        assert_eq!(value["error"]["stage"], "install");

        let security = LingoPackError::Security("denied".into());
        let value = json_error(&security);
        assert_eq!(value["error"]["category"], "sandbox_violation");
        assert_eq!(value["error"]["code"], "security_violation");
    }

    #[test]
    fn distributed_verify_forwards_recorded_container_image() {
        let record: lingopack_executor::BuildRecord = serde_json::from_value(json!({
            "schema_version": 1,
            "build_id": "b",
            "created_at": "2026-01-01T00:00:00Z",
            "request": {
                "source_dir": "/tmp/app",
                "container_image": "node:22-bookworm",
                "reproducible": true,
                "timeout_secs": 900,
                "environment": {"RAILS_ENV": "production", "BUNDLE_WITHOUT": "development:test"}
            },
            "plan_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "source_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "duration_ms": 1,
            "backend": "docker",
            "cache": {"hits": 0, "misses": 0, "skipped_secret": 0, "bytes_restored": 0, "bytes_stored": 0},
            "stages": []
        }))
        .unwrap();
        assert_eq!(
            distributed_verify_arguments(&record),
            vec![
                "--reproducible".to_string(),
                "--image".to_string(),
                "node:22-bookworm".to_string(),
                "--env".to_string(),
                "BUNDLE_WITHOUT=development:test".to_string(),
                "--env".to_string(),
                "RAILS_ENV=production".to_string(),
                "--timeout".to_string(),
                "900".to_string()
            ]
        );

        let unpinned: lingopack_executor::BuildRecord = serde_json::from_value(json!({
            "schema_version": 1,
            "build_id": "b",
            "created_at": "2026-01-01T00:00:00Z",
            "request": {"source_dir": "/tmp/app"},
            "plan_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "source_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "duration_ms": 1,
            "backend": "docker",
            "cache": {"hits": 0, "misses": 0, "skipped_secret": 0, "bytes_restored": 0, "bytes_stored": 0},
            "stages": []
        }))
        .unwrap();
        assert!(distributed_verify_arguments(&unpinned).is_empty());
    }
}
