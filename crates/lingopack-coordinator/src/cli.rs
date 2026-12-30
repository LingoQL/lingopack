//! Command line entry points for the coordinator binary and the
//! `lingopack coordinator` subcommand: serve, worker, health and token minting.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};

use crate::auth::{
    self, admin_claims, client_claims, decode_unverified, worker_claims, TokenClaims, TokenRole,
};
use crate::client;
use crate::postgres::{postgres_sslmode, PostgresSslMode};
use crate::quota::{QuotaConfig, RateLimitConfig};
use crate::{now_ms, serve, AuthConfig, AuthMode, Coordinator, ServerOptions};

#[derive(Parser, Debug)]
#[command(
    name = "lingopack-coordinator",
    version,
    about = "Lease-based distributed build coordinator, worker agent and token minter",
    long_about = "Run a lease-based distributed build coordinator over HTTP(S) with short-lived \
                  HMAC bearer tokens, optional PostgreSQL state and per-tenant quotas."
)]
struct CoordinatorCli {
    #[command(subcommand)]
    command: CoordinatorCommand,
}

#[derive(Subcommand, Debug)]
enum CoordinatorCommand {
    /// Run the coordinator HTTP(S) server
    Serve(ServeArgs),
    /// Run a worker agent that leases and executes jobs
    Worker(WorkerArgs),
    /// Check coordinator liveness (GET /healthz)
    Health(HealthArgs),
    /// Mint a short-lived HMAC-SHA256 bearer token
    Token(TokenArgs),
}

#[derive(Args, Debug, Clone)]
struct ServeArgs {
    /// Listen address (HOST:PORT)
    #[arg(
        long,
        env = "LINGOPACK_COORDINATOR_LISTEN",
        default_value = "127.0.0.1:8787"
    )]
    listen: String,
    /// Shared secret for HMAC bearer tokens (default: LINGOPACK_COORDINATOR_AUTH_SECRET)
    #[arg(
        long,
        env = "LINGOPACK_COORDINATOR_AUTH_SECRET",
        hide_env_values = true
    )]
    auth_secret: Option<String>,
    /// Previous HMAC secret(s) still accepted during a rotation overlap.
    /// Repeat the flag or pass a comma-separated list in
    /// LINGOPACK_COORDINATOR_AUTH_SECRET_PREVIOUS; remove the entry once all
    /// tokens minted with it have expired (default: none)
    #[arg(
        long = "auth-secret-previous",
        env = "LINGOPACK_COORDINATOR_AUTH_SECRET_PREVIOUS",
        hide_env_values = true,
        value_delimiter = ',',
        action = clap::ArgAction::Append
    )]
    auth_secret_previous: Vec<String>,
    /// Ed25519 public key (64 hex characters) used to verify asymmetric lp2
    /// bearer tokens; when set, this coordinator cannot mint tokens itself
    #[arg(long, env = "LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY")]
    auth_public_key: Option<String>,
    /// Previous Ed25519 public key(s) (64 hex characters each) still accepted
    /// during a rotation overlap. Repeat the flag or pass a comma-separated list
    /// in LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY_PREVIOUS; remove an entry once
    /// all lp2 tokens minted with it have expired (default: none)
    #[arg(
        long = "auth-public-key-previous",
        env = "LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY_PREVIOUS",
        value_delimiter = ',',
        action = clap::ArgAction::Append
    )]
    auth_public_key_previous: Vec<String>,
    /// Local development only: disable bearer authentication and allow plain HTTP
    #[arg(long)]
    insecure_dev: bool,
    /// PEM certificate chain for HTTPS (default: LINGOPACK_COORDINATOR_TLS_CERT)
    #[arg(long, env = "LINGOPACK_COORDINATOR_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for HTTPS (default: LINGOPACK_COORDINATOR_TLS_KEY)
    #[arg(long, env = "LINGOPACK_COORDINATOR_TLS_KEY")]
    tls_key: Option<PathBuf>,
    /// PostgreSQL URL; selects the persistent backend. sslmode=require,
    /// sslmode=verify-ca or sslmode=verify-full enables TLS with system roots
    /// (plus --database-ca-cert when given) and hostname verification;
    /// sslmode=disable or no sslmode is plaintext
    /// (default: LINGOPACK_COORDINATOR_DATABASE_URL)
    #[arg(
        long,
        env = "LINGOPACK_COORDINATOR_DATABASE_URL",
        hide_env_values = true
    )]
    database_url: Option<String>,
    /// PEM CA certificate bundle trusted in addition to the system roots for
    /// PostgreSQL TLS; requires sslmode=require, verify-ca or verify-full
    /// (default: LINGOPACK_COORDINATOR_DATABASE_CA_CERT)
    #[arg(long, env = "LINGOPACK_COORDINATOR_DATABASE_CA_CERT")]
    database_ca_cert: Option<PathBuf>,
    /// Allow plaintext NoTls connections to a non-local PostgreSQL host.
    /// Remote databases should use a trusted private link, local socket, or
    /// TLS tunnel; this flag is a deliberate local/operator escape hatch.
    #[arg(long, env = "LINGOPACK_COORDINATOR_ALLOW_INSECURE_DATABASE")]
    allow_insecure_database: bool,
    /// Lease-expiry reaper interval in milliseconds (100..60000; 0 disables)
    #[arg(
        long,
        env = "LINGOPACK_COORDINATOR_REAPER_INTERVAL_MS",
        default_value_t = 5000
    )]
    reaper_interval_ms: u64,
    /// JSON quota configuration file (default: LINGOPACK_COORDINATOR_QUOTA_CONFIG)
    #[arg(long, env = "LINGOPACK_COORDINATOR_QUOTA_CONFIG")]
    quota_config: Option<PathBuf>,
    /// Override the per-token/per-tenant request rate limit (requests per window; 0 disables)
    #[arg(long, env = "LINGOPACK_COORDINATOR_RATE_LIMIT_MAX")]
    rate_limit_max: Option<u32>,
    /// Override the request rate limit window in seconds
    #[arg(long, env = "LINGOPACK_COORDINATOR_RATE_LIMIT_WINDOW_SECONDS")]
    rate_limit_window_seconds: Option<u64>,
}

/// Validated server startup configuration produced by [`build_serve_runtime`].
struct ServeRuntime {
    listen: String,
    coordinator: Arc<Coordinator>,
    options: ServerOptions,
    persistent: bool,
}

#[derive(Args, Debug, Clone)]
struct WorkerArgs {
    /// Coordinator base URL
    #[arg(
        long,
        env = "LINGOPACK_COORDINATOR_URL",
        default_value = "http://127.0.0.1:8787"
    )]
    coordinator: String,
    /// Bearer token (default: LINGOPACK_COORDINATOR_TOKEN)
    #[arg(long, env = "LINGOPACK_COORDINATOR_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// PEM CA certificate to trust for an HTTPS coordinator
    #[arg(long, env = "LINGOPACK_COORDINATOR_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// Worker id; defaults to the worker_id bound in the bearer token
    #[arg(long)]
    worker_id: Option<String>,
    /// Worker CPU architecture
    #[arg(long)]
    architecture: Option<String>,
    /// Advertised CPU millis
    #[arg(long, default_value_t = 8000)]
    cpu_millis: u32,
    /// Advertised memory in MiB
    #[arg(long, default_value_t = 8192)]
    memory_mib: u64,
    /// Advertised disk in MiB
    #[arg(long, default_value_t = 16384)]
    disk_mib: u64,
    /// Maximum concurrently leased jobs
    #[arg(long, default_value_t = 1)]
    max_concurrency: u32,
    /// Cache project this worker advertises as warm
    #[arg(long)]
    cache_project: Option<String>,
    /// lingopack executable used to execute leased jobs
    #[arg(long, default_value = "lingopack")]
    lingopack: String,
    /// Working directory for job processes
    #[arg(long)]
    work_dir: Option<PathBuf>,
    /// Lease duration requested from the coordinator, in milliseconds
    #[arg(long, default_value_t = 60_000)]
    lease_ms: u64,
    /// Exit after processing one job attempt (or after one empty lease poll)
    #[arg(long)]
    once: bool,
}

#[derive(Args, Debug, Clone)]
struct HealthArgs {
    /// Coordinator base URL
    #[arg(
        long,
        env = "LINGOPACK_COORDINATOR_URL",
        default_value = "http://127.0.0.1:8787"
    )]
    coordinator: String,
    /// Bearer token (default: LINGOPACK_COORDINATOR_TOKEN)
    #[arg(long, env = "LINGOPACK_COORDINATOR_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// PEM CA certificate to trust for an HTTPS coordinator
    #[arg(long, env = "LINGOPACK_COORDINATOR_CA_CERT")]
    ca_cert: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct TokenArgs {
    #[command(subcommand)]
    command: TokenCommand,
    /// Shared HMAC secret (default: LINGOPACK_COORDINATOR_AUTH_SECRET)
    #[arg(
        long,
        global = true,
        env = "LINGOPACK_COORDINATOR_AUTH_SECRET",
        hide_env_values = true
    )]
    secret: Option<String>,
    /// Ed25519 private signing key (64 hex characters) for asymmetric lp2
    /// tokens; keep this only with the issuer, never on coordinator/workers
    #[arg(
        long,
        global = true,
        env = "LINGOPACK_COORDINATOR_AUTH_SIGNING_KEY",
        hide_env_values = true
    )]
    signing_key_hex: Option<String>,
    /// Token lifetime in seconds (default 3600, maximum 86400)
    #[arg(long, global = true, default_value_t = auth::DEFAULT_TOKEN_TTL_SECONDS)]
    ttl_seconds: u64,
    /// Explicit token id (default: random UUID)
    #[arg(long, global = true)]
    jti: Option<String>,
    /// Single-use token: the coordinator records its jti and rejects replays
    #[arg(long, global = true)]
    single_use: bool,
    /// Print the token and its claims as JSON
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum TokenCommand {
    /// Mint a worker token bound to a worker id and one or more tenants
    Worker {
        /// Worker id the token is bound to
        #[arg(long)]
        worker_id: String,
        /// Tenant the worker may serve (repeatable)
        #[arg(long = "tenant", required = true)]
        tenants: Vec<String>,
    },
    /// Mint a client token bound to one tenant
    Client {
        /// Tenant the client may submit, inspect and cancel jobs for
        #[arg(long)]
        tenant: String,
        /// Subject name recorded in the token (defaults to the tenant)
        #[arg(long)]
        subject: Option<String>,
    },
    /// Mint an admin token
    Admin {
        /// Subject name recorded in the token
        #[arg(long, default_value = "admin")]
        subject: String,
    },
}

fn listen_is_loopback(listen: &str) -> bool {
    let host = if let Some(rest) = listen.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        listen
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(listen)
    };
    let host = host.trim();
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false)
}

fn build_serve_runtime(args: &ServeArgs) -> Result<ServeRuntime, String> {
    let has_previous_secret = !args.auth_secret_previous.is_empty();
    let has_previous_public_key = !args.auth_public_key_previous.is_empty();
    let auth = if args.insecure_dev {
        if args.auth_secret.is_some()
            || args.auth_public_key.is_some()
            || has_previous_secret
            || has_previous_public_key
        {
            eprintln!(
                "warning: --insecure-dev set; ignoring auth keys/secrets and disabling bearer authentication"
            );
        }
        AuthMode::InsecureDev
    } else if args.auth_public_key.is_some() {
        if args.auth_secret.is_some() {
            return Err(
                "configure either --auth-secret (HMAC) or --auth-public-key (Ed25519), not both"
                    .into(),
            );
        }
        if has_previous_secret {
            return Err(
                "--auth-secret-previous can only be used with --auth-secret, not --auth-public-key"
                    .into(),
            );
        }
        let public_key = args.auth_public_key.clone().unwrap_or_default();
        let mut config = AuthConfig::from_ed25519_public_hex(&public_key)
            .map_err(|error| format!("invalid --auth-public-key: {error}"))?;
        for previous in &args.auth_public_key_previous {
            config = config
                .with_previous_ed25519_public_hex(previous)
                .map_err(|error| format!("invalid --auth-public-key-previous: {error}"))?;
        }
        AuthMode::Required(Arc::new(config))
    } else {
        if has_previous_public_key {
            return Err(
                "--auth-public-key-previous requires --auth-public-key (Ed25519), not --auth-secret"
                    .into(),
            );
        }
        let secret = args.auth_secret.clone().unwrap_or_default();
        if secret.is_empty() {
            if has_previous_secret {
                return Err(
                    "--auth-secret-previous requires the current --auth-secret / LINGOPACK_COORDINATOR_AUTH_SECRET"
                        .into(),
                );
            }
            return Err(
                "refusing to start without an auth secret: pass --auth-secret or set LINGOPACK_COORDINATOR_AUTH_SECRET (or pass --insecure-dev for local development)"
                    .into(),
            );
        }
        if secret.len() < 16 {
            return Err("auth secret is too short: use at least 16 bytes of shared secret".into());
        }
        let mut config = AuthConfig::new(secret);
        for previous in &args.auth_secret_previous {
            if previous.len() < 16 {
                return Err(
                    "previous auth secret is too short: use at least 16 bytes of shared secret"
                        .into(),
                );
            }
            config = config
                .with_previous_secret(previous)
                .map_err(|error| format!("invalid --auth-secret-previous: {error}"))?;
        }
        AuthMode::Required(Arc::new(config))
    };

    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            Some(crate::tls::load_server_config(cert, key).map_err(|error| error.to_string())?)
        }
        (None, None) => None,
        _ => {
            return Err("--tls-cert and --tls-key must be provided together".into());
        }
    };
    if tls.is_none() {
        if matches!(&auth, AuthMode::InsecureDev) {
            eprintln!(
                "warning: --insecure-dev: plain HTTP is enabled and bearer authentication is disabled; use only for local development"
            );
        } else if listen_is_loopback(&args.listen) {
            eprintln!(
                "warning: serving plain HTTP on a loopback address; use --tls-cert/--tls-key for HTTPS"
            );
        } else {
            return Err(
                "refusing to serve plain HTTP on a non-loopback address: configure --tls-cert and --tls-key (or pass --insecure-dev for local development)"
                    .into(),
            );
        }
    }

    let quota = match &args.quota_config {
        Some(path) => QuotaConfig::from_path(path).map_err(|error| error.to_string())?,
        None => QuotaConfig::default(),
    };
    let mut rate_limit: RateLimitConfig = quota.rate_limit.clone().unwrap_or_default();
    if let Some(max_requests) = args.rate_limit_max {
        rate_limit.max_requests = max_requests;
    }
    if let Some(window_seconds) = args.rate_limit_window_seconds {
        rate_limit.window_seconds = window_seconds;
    }
    if rate_limit.max_requests > 0 && rate_limit.window_seconds == 0 {
        return Err(
            "--rate-limit-window-seconds must be positive when rate limiting is enabled".into(),
        );
    }

    let database_url = args.database_url.clone();
    if let Some(url) = database_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
    {
        database_url_guardrail(url, args.allow_insecure_database)?;
    }
    let persistent = database_url
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty());
    if args.database_ca_cert.is_some() && !persistent {
        return Err(
            "--database-ca-cert requires --database-url / LINGOPACK_COORDINATOR_DATABASE_URL with PostgreSQL TLS enabled"
                .into(),
        );
    }
    let coordinator = if persistent {
        Coordinator::connect_postgres_with_ca(
            database_url.as_deref().unwrap_or_default(),
            quota,
            args.database_ca_cert.as_deref(),
        )
    } else {
        Coordinator::open(None, quota)
    }
    .map_err(|error| format!("cannot initialize coordinator state: {error}"))?;
    let options = ServerOptions {
        auth,
        rate_limit,
        tls,
    };
    Ok(ServeRuntime {
        listen: args.listen.clone(),
        coordinator: Arc::new(coordinator),
        options,
        persistent,
    })
}

fn run_serve(args: ServeArgs) -> Result<(), String> {
    let runtime = build_serve_runtime(&args)?;
    let listener = TcpListener::bind(&runtime.listen)
        .map_err(|error| format!("cannot bind {}: {error}", runtime.listen))?;
    let scheme = if runtime.options.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let state = if runtime.persistent {
        "postgres"
    } else {
        "memory"
    };
    let auth = match &runtime.options.auth {
        AuthMode::InsecureDev => "disabled (insecure-dev)",
        AuthMode::Required(config) => {
            if config.is_ed25519() {
                "bearer-ed25519"
            } else {
                "bearer-hmac-sha256"
            }
        }
    };
    let rotation = match &runtime.options.auth {
        AuthMode::Required(config) if config.previous_key_count() > 0 => {
            format!(", rotation={} previous", config.previous_key_count())
        }
        _ => String::new(),
    };
    eprintln!(
        "lingopack coordinator listening on {} ({scheme}, auth={auth}{rotation}, state={state})",
        runtime.listen
    );
    let reaper_interval = args.reaper_interval_ms.clamp(100, 60_000);
    if reaper_interval > 0 {
        let coordinator = Arc::clone(&runtime.coordinator);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(reaper_interval));
            if let Err(error) = coordinator.expire_leases(None) {
                eprintln!("lingopack coordinator lease reaper error: {error}");
            }
        });
    }
    serve(listener, runtime.coordinator, runtime.options).map_err(|error| error.to_string())
}

/// Extract the host portion of a PostgreSQL URL for the NoTls guardrail.
fn database_host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let host_port = authority.split('@').next_back().unwrap_or("");
    if let Some(bracket) = host_port.strip_prefix('[') {
        return bracket.split(']').next().unwrap_or("").to_string();
    }
    host_port.split(':').next().unwrap_or("").to_string()
}

/// Fail closed on PostgreSQL URLs that would connect without TLS.
///
/// URLs with `sslmode=require`, `sslmode=verify-ca` or
/// `sslmode=verify-full` connect through the native-tls client (system
/// roots, certificate and hostname verification) and always pass.
/// `sslmode=prefer` and `sslmode=allow` are rejected outright because
/// they may silently downgrade to plaintext. Plaintext URLs (no sslmode or
/// `sslmode=disable`) keep the NoTls rules: local loopback and Unix-socket
/// URLs are allowed by default, remote hosts require the explicit insecure
/// opt-in.
fn database_url_guardrail(url: &str, allow_insecure: bool) -> Result<(), String> {
    let sslmode = postgres_sslmode(url)?;
    match sslmode {
        Some(
            PostgresSslMode::Require | PostgresSslMode::VerifyCa | PostgresSslMode::VerifyFull,
        ) => return Ok(()),
        Some(PostgresSslMode::Prefer) | Some(PostgresSslMode::Allow) => {
            return Err(
                "sslmode=prefer and sslmode=allow are not supported by the coordinator PostgreSQL client: use sslmode=require or sslmode=verify-full (TLS with certificate and hostname verification) or sslmode=disable (plaintext)"
                    .into(),
            );
        }
        Some(PostgresSslMode::Disable) | None => {}
    }
    let host = database_host(url);
    let local = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
        || host.is_empty()
        || host.starts_with('/');
    if !local && !allow_insecure {
        return Err(format!(
            "refusing plaintext NoTls connection to non-local PostgreSQL host '{host}': use sslmode=require or sslmode=verify-full for TLS, a local/private transport, or pass --allow-insecure-database / LINGOPACK_COORDINATOR_ALLOW_INSECURE_DATABASE=1 deliberately"
        ));
    }
    if !local {
        eprintln!(
            "warning: --allow-insecure-database: plaintext PostgreSQL connection to '{host}'"
        );
    }
    Ok(())
}

fn resolve_worker_identity(
    flagged_worker_id: Option<&str>,
    token: Option<&str>,
) -> Result<String, String> {
    if let Some(raw) = token {
        if let Ok(claims) = decode_unverified(raw) {
            if claims.role != TokenRole::Worker {
                return Err("the bearer token is not a worker token".into());
            }
            let bound = claims
                .worker_id
                .clone()
                .unwrap_or_else(|| claims.sub.clone());
            if let Some(flagged) = flagged_worker_id {
                if flagged != bound {
                    return Err(format!(
                        "--worker-id '{flagged}' does not match the worker_id bound in the bearer token"
                    ));
                }
            }
            return Ok(bound);
        }
    }
    flagged_worker_id
        .map(str::to_string)
        .ok_or_else(|| "--worker-id is required when no worker token is provided".into())
}

/// Shared per-worker state cloned into each job execution thread.
#[derive(Clone)]
struct WorkerJobContext {
    coordinator: String,
    token: Option<String>,
    worker_id: String,
    lingopack: String,
    work_dir: PathBuf,
    lease_ms: u64,
    max_concurrency: u32,
    agent: ureq::Agent,
}

impl WorkerJobContext {
    fn post(&self, path: &str, body: &Value) -> Result<Value, client::ClientError> {
        client::post_json(
            &self.agent,
            &format!("{}{path}", self.coordinator),
            self.token.as_deref(),
            body,
        )
    }

    fn worker_post(&self, action: &str, body: &Value) -> Result<Value, client::ClientError> {
        self.post(&format!("/workers/{}/{action}", self.worker_id), body)
    }
}

/// Pick the working directory for one lease attempt.
///
/// A worker always uses its own working directory. When several jobs run in
/// parallel, each lease also gets a fresh child directory so concurrent
/// `lingopack build` processes never share mutable working-directory state.
fn job_work_directory(
    context: &WorkerJobContext,
    execution_id: &str,
    attempt: u32,
    lease_generation: u64,
) -> Result<PathBuf, String> {
    if context.max_concurrency <= 1 {
        return Ok(context.work_dir.clone());
    }
    let sanitized: String = execution_id
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let sanitized = if sanitized.is_empty() {
        "job".to_string()
    } else {
        sanitized
    };
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let directory = context.work_dir.join("jobs").join(format!(
        "{sanitized}-{attempt}-{lease_generation}-{}",
        &unique[..8]
    ));
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("cannot create job directory: {error}"))?;
    Ok(directory)
}

fn execute_leased_job(context: &WorkerJobContext, lease: &Value) {
    let execution_id = lease
        .pointer("/job/request/execution_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let project = lease
        .pointer("/job/request/project_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let attempt = lease.get("attempt").and_then(Value::as_u64).unwrap_or(0) as u32;
    let lease_generation = lease
        .get("lease_generation")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let arguments: Vec<String> = lease
        .pointer("/job/request/arguments")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    eprintln!(
        "leasing {execution_id} attempt {attempt} generation {lease_generation} for {project}"
    );
    let working_directory =
        match job_work_directory(context, &execution_id, attempt, lease_generation) {
            Ok(directory) => directory,
            Err(error) => {
                eprintln!("cannot create job directory for {execution_id}: {error}");
                let _ = context.post(
                    &format!("/jobs/{execution_id}/fail"),
                    &json!({
                        "worker_id": context.worker_id,
                        "attempt": attempt,
                        "lease_generation": lease_generation,
                        "retryable": true,
                        "error": format!("cannot create job directory: {error}")
                    }),
                );
                return;
            }
        };
    // Parallel jobs get isolated child directories. Resolve a relative project
    // path against the worker directory first so it still means the same thing
    // as it did in the single-job layout.
    let project_argument = if working_directory == context.work_dir {
        project.clone()
    } else {
        let path = std::path::Path::new(&project);
        if path.is_absolute() {
            project.clone()
        } else {
            context.work_dir.join(path).to_string_lossy().into_owned()
        }
    };
    let mut command = Command::new(&context.lingopack);
    command
        .arg("build")
        .arg(&project_argument)
        .args(&arguments)
        .arg("--json");
    command
        .current_dir(&working_directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("spawn failed for {execution_id}: {error}");
            let _ = context.post(
                &format!("/jobs/{execution_id}/fail"),
                &json!({
                    "worker_id": context.worker_id,
                    "attempt": attempt,
                    "lease_generation": lease_generation,
                    "retryable": true,
                    "error": format!("spawn failed: {error}")
                }),
            );
            return;
        }
    };
    let started = Instant::now();
    let mut last_renew = Instant::now();
    let mut lease_lost = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if last_renew.elapsed() >= Duration::from_millis((context.lease_ms / 3).max(100)) {
                    match context.post(
                        &format!("/jobs/{execution_id}/renew"),
                        &json!({
                            "worker_id": context.worker_id,
                            "attempt": attempt,
                            "lease_generation": lease_generation,
                            "lease_ms": context.lease_ms
                        }),
                    ) {
                        Ok(_) => last_renew = Instant::now(),
                        Err(error) => {
                            eprintln!("lease renew failed for {execution_id}: {error}");
                            if matches!(error.status, Some(401) | Some(403) | Some(404) | Some(409))
                            {
                                lease_lost = true;
                            }
                            let _ = child.kill();
                            break None;
                        }
                    }
                }
                if started.elapsed() > Duration::from_secs(6 * 3600) {
                    let _ = child.kill();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(error) => {
                eprintln!("wait failed for {execution_id}: {error}");
                let _ = child.kill();
                break None;
            }
        }
    };
    let output = child.wait_with_output().ok();
    let stdout = output
        .as_ref()
        .map(|output| String::from_utf8_lossy(&output.stdout).to_string())
        .unwrap_or_default();
    let parsed: Option<Value> = serde_json::from_str(stdout.trim()).ok();
    let success = status.is_some_and(|status| status.success())
        && parsed
            .as_ref()
            .and_then(|parsed| parsed.get("success"))
            .and_then(Value::as_bool)
            != Some(false);
    if lease_lost {
        eprintln!("lease for {execution_id} was lost; not publishing a result");
    } else if success {
        let result_digest = parsed
            .as_ref()
            .and_then(|parsed| {
                parsed
                    .get("artifact_digest")
                    .or_else(|| parsed.get("plan_digest"))
                    .or_else(|| parsed.get("build_id"))
            })
            .and_then(Value::as_str)
            .unwrap_or("completed")
            .to_string();
        let artifact_digest = parsed
            .as_ref()
            .and_then(|parsed| parsed.get("artifact_digest"))
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Err(error) = context.post(
            &format!("/jobs/{execution_id}/complete"),
            &json!({
                "worker_id": context.worker_id,
                "attempt": attempt,
                "lease_generation": lease_generation,
                "result": {
                    "result_digest": result_digest,
                    "artifact_digest": artifact_digest,
                    "metadata": parsed
                }
            }),
        ) {
            eprintln!("completion publish failed for {execution_id}: {error}");
        } else {
            eprintln!("published result for {execution_id}");
        }
    } else {
        let code = status.and_then(|status| status.code()).unwrap_or(-1);
        if let Err(error) = context.post(
            &format!("/jobs/{execution_id}/fail"),
            &json!({
                "worker_id": context.worker_id,
                "attempt": attempt,
                "lease_generation": lease_generation,
                "retryable": false,
                "error": format!("build exited with {code}")
            }),
        ) {
            eprintln!("failure publish failed for {execution_id}: {error}");
        } else {
            eprintln!("failed {execution_id}");
        }
    }
}

fn run_worker(args: &WorkerArgs) -> Result<(), String> {
    if args.max_concurrency == 0 {
        return Err("--max-concurrency must be at least 1".into());
    }
    let coordinator = args.coordinator.trim_end_matches('/').to_string();
    let token = args.token.clone();
    let worker_id = resolve_worker_identity(args.worker_id.as_deref(), token.as_deref())?;
    let architecture = args
        .architecture
        .clone()
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let cache_project = args.cache_project.clone();
    let work_dir = args.work_dir.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!(
            "lingopack-worker-{worker_id}-{}",
            std::process::id()
        ))
    });
    std::fs::create_dir_all(&work_dir)
        .map_err(|error| format!("cannot create worker directory: {error}"))?;
    let capabilities = crate::WorkerCapabilities {
        architecture,
        cpu_millis: args.cpu_millis,
        memory_mib: args.memory_mib,
        disk_mib: args.disk_mib,
        max_concurrency: args.max_concurrency,
        cache_projects: cache_project.into_iter().collect(),
    };
    let agent = client::build_agent(args.ca_cert.as_deref()).map_err(|error| error.to_string())?;
    client::post_json(
        &agent,
        &format!("{coordinator}/workers/register"),
        token.as_deref(),
        &json!({"worker_id": worker_id, "capabilities": capabilities}),
    )
    .map_err(|error| format!("worker registration failed: {error}"))?;
    eprintln!(
        "worker {worker_id} registered with {coordinator} (max_concurrency={})",
        args.max_concurrency
    );
    let context = WorkerJobContext {
        coordinator,
        token,
        worker_id,
        lingopack: args.lingopack.clone(),
        work_dir,
        lease_ms: args.lease_ms,
        max_concurrency: args.max_concurrency,
        agent,
    };
    let max_concurrency = context.max_concurrency as usize;
    let mut active_jobs: Vec<std::thread::JoinHandle<()>> = Vec::new();
    // Heartbeat on the first loop iteration, then at most every five seconds
    // while jobs run; each running job also refreshes its lease and heartbeat.
    let mut last_heartbeat = Instant::now() - Duration::from_secs(6);
    loop {
        let mut still_running = Vec::with_capacity(active_jobs.len());
        for handle in active_jobs.drain(..) {
            if handle.is_finished() {
                if handle.join().is_err() {
                    eprintln!("a worker job thread panicked");
                }
            } else {
                still_running.push(handle);
            }
        }
        active_jobs = still_running;

        if last_heartbeat.elapsed() >= Duration::from_secs(5) {
            let _ = context.worker_post("heartbeat", &json!({}));
            last_heartbeat = Instant::now();
        }

        if active_jobs.len() >= max_concurrency {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }

        let lease = match context.worker_post("lease", &json!({"lease_ms": context.lease_ms})) {
            Ok(value) => value.get("lease").cloned().unwrap_or(Value::Null),
            Err(error) => {
                if matches!(error.status, Some(401) | Some(403)) {
                    for handle in active_jobs {
                        let _ = handle.join();
                    }
                    return Err(format!("lease request rejected: {error}"));
                }
                eprintln!("lease request failed: {error}");
                std::thread::sleep(Duration::from_millis(1000));
                continue;
            }
        };
        if lease.is_null() {
            if args.once {
                break;
            }
            let delay_ms = if active_jobs.is_empty() { 500 } else { 200 };
            std::thread::sleep(Duration::from_millis(delay_ms));
            continue;
        }
        let job_context = context.clone();
        let job_lease = lease.clone();
        let handle = std::thread::spawn(move || execute_leased_job(&job_context, &job_lease));
        if args.once {
            let _ = handle.join();
            break;
        }
        active_jobs.push(handle);
    }
    // Only `--once` reaches this point; no job handles are active there.
    for handle in active_jobs {
        let _ = handle.join();
    }
    Ok(())
}

fn run_health(args: &HealthArgs) -> Result<(), String> {
    let agent = client::build_agent(args.ca_cert.as_deref()).map_err(|error| error.to_string())?;
    let url = format!("{}/healthz", args.coordinator.trim_end_matches('/'));
    let value =
        client::get_json(&agent, &url, args.token.as_deref()).map_err(|error| error.to_string())?;
    println!(
        "{}",
        serde_json::to_string(&value).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}

fn build_token_claims(args: &TokenArgs) -> Result<TokenClaims, String> {
    let now = now_ms() / 1000;
    if args.ttl_seconds == 0 || args.ttl_seconds > auth::MAX_TOKEN_TTL_SECONDS {
        return Err(format!(
            "--ttl-seconds must be between 1 and {}",
            auth::MAX_TOKEN_TTL_SECONDS
        ));
    }
    let jti = args
        .jti
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if jti.trim().is_empty() {
        return Err("--jti must not be empty".into());
    }
    match &args.command {
        TokenCommand::Worker { worker_id, tenants } => {
            if worker_id.trim().is_empty() {
                return Err("--worker-id must not be empty".into());
            }
            if tenants.iter().any(|tenant| tenant.trim().is_empty()) {
                return Err("--tenant values must not be empty".into());
            }
            Ok(worker_claims(
                worker_id,
                tenants.clone(),
                now,
                args.ttl_seconds,
                jti,
                args.single_use,
            ))
        }
        TokenCommand::Client { tenant, subject } => {
            if tenant.trim().is_empty() {
                return Err("--tenant must not be empty".into());
            }
            Ok(client_claims(
                subject.as_deref().unwrap_or(tenant),
                tenant,
                now,
                args.ttl_seconds,
                jti,
                args.single_use,
            ))
        }
        TokenCommand::Admin { subject } => Ok(admin_claims(
            subject,
            now,
            args.ttl_seconds,
            jti,
            args.single_use,
        )),
    }
}

fn run_token(args: TokenArgs) -> Result<(), String> {
    let claims = build_token_claims(&args)?;
    let token = if let Some(signing_hex) = args.signing_key_hex.clone() {
        if args.secret.is_some() {
            return Err(
                "configure either --secret (HMAC) or --signing-key-hex (Ed25519), not both".into(),
            );
        }
        let bytes = hex::decode(signing_hex.trim())
            .map_err(|_| "--signing-key-hex must be hex".to_string())?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "--signing-key-hex must be 32 bytes (64 hex characters)".to_string())?;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&bytes);
        auth::sign_token_ed25519(&signing_key, &claims).map_err(|error| error.to_string())?
    } else {
        let secret = args
            .secret
            .clone()
            .or_else(|| std::env::var("LINGOPACK_COORDINATOR_AUTH_SECRET").ok())
            .unwrap_or_default();
        if secret.is_empty() {
            return Err(
                "refusing to mint a token without credentials: pass --secret or --signing-key-hex, or set LINGOPACK_COORDINATOR_AUTH_SECRET / LINGOPACK_COORDINATOR_AUTH_SIGNING_KEY"
                    .into(),
            );
        }
        if secret.len() < 16 {
            return Err("auth secret is too short: use at least 16 bytes of shared secret".into());
        }
        auth::sign_token(secret.as_bytes(), &claims).map_err(|error| error.to_string())?
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&json!({"token": token, "claims": claims}))
                .map_err(|error| error.to_string())?
        );
    } else {
        println!("{token}");
    }
    Ok(())
}

/// Run the coordinator or worker command line from an argument vector.
pub fn run_cli(args: Vec<String>) -> Result<(), String> {
    let mut argv: Vec<String> = Vec::with_capacity(args.len() + 1);
    argv.push("lingopack-coordinator".to_string());
    argv.extend(args);
    let cli = match CoordinatorCli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                print!("{error}");
                return Ok(());
            }
            let text = error.to_string();
            return Err(text
                .strip_prefix("error: ")
                .unwrap_or(&text)
                .trim_end()
                .to_string());
        }
    };
    match cli.command {
        CoordinatorCommand::Serve(args) => run_serve(args),
        CoordinatorCommand::Worker(args) => run_worker(&args),
        CoordinatorCommand::Health(args) => run_health(&args),
        CoordinatorCommand::Token(args) => run_token(args),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn parse(args: &[&str]) -> CoordinatorCli {
        let mut argv = vec!["lingopack-coordinator".to_string()];
        argv.extend(args.iter().map(|value| value.to_string()));
        CoordinatorCli::try_parse_from(argv).unwrap()
    }

    fn serve_args(args: &[&str]) -> ServeArgs {
        match parse(args).command {
            CoordinatorCommand::Serve(serve) => serve,
            _ => panic!("expected serve"),
        }
    }

    fn token_args(args: &[&str]) -> TokenArgs {
        match parse(args).command {
            CoordinatorCommand::Token(token) => token,
            _ => panic!("expected token"),
        }
    }

    fn serve_err(args: &[&str]) -> String {
        let args = serve_args(args);
        match build_serve_runtime(&args) {
            Ok(_) => panic!("expected startup failure"),
            Err(error) => error,
        }
    }

    #[test]
    fn serve_requires_auth_secret_and_tls_guardrails() {
        let error = serve_err(&["serve"]);
        assert!(error.contains("auth secret"), "{error}");
        let error = serve_err(&[
            "serve",
            "--auth-secret",
            "short",
            "--listen",
            "127.0.0.1:8787",
        ]);
        assert!(error.contains("too short"), "{error}");
        let error = serve_err(&["serve", "--auth-secret", SECRET, "--listen", "0.0.0.0:8787"]);
        assert!(error.contains("non-loopback"), "{error}");
        let error = serve_err(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--listen",
            "127.0.0.1:8787",
            "--tls-cert",
            "/nonexistent/cert.pem",
        ]);
        assert!(error.contains("must be provided together"), "{error}");
        let error = serve_err(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--listen",
            "127.0.0.1:8787",
            "--tls-cert",
            "/nonexistent/cert.pem",
            "--tls-key",
            "/nonexistent/key.pem",
        ]);
        assert!(error.contains("cannot read TLS certificate"), "{error}");
        let error = serve_err(&[
            "serve",
            "--insecure-dev",
            "--rate-limit-max",
            "5",
            "--rate-limit-window-seconds",
            "0",
        ]);
        assert!(error.contains("window"), "{error}");

        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--insecure-dev",
            "--listen",
            "0.0.0.0:8787",
        ]))
        .unwrap();
        assert!(matches!(&runtime.options.auth, AuthMode::InsecureDev));
        assert!(runtime.options.tls.is_none());

        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--listen",
            "127.0.0.1:8787",
        ]))
        .unwrap();
        assert!(matches!(&runtime.options.auth, AuthMode::Required(_)));
        assert!(runtime.options.tls.is_none());

        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--insecure-dev",
            "--rate-limit-max",
            "7",
            "--rate-limit-window-seconds",
            "30",
        ]))
        .unwrap();
        assert_eq!(runtime.options.rate_limit.max_requests, 7);
        assert_eq!(runtime.options.rate_limit.window_seconds, 30);
    }

    #[test]
    fn serve_loads_quota_configuration() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("quota.json");
        std::fs::write(&path, r#"{"default": {"max_queue_depth": 5}}"#).unwrap();
        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--insecure-dev",
            "--quota-config",
            path.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(
            runtime
                .coordinator
                .quota_config()
                .for_tenant("any")
                .max_queue_depth,
            5
        );
        let missing = serve_err(&[
            "serve",
            "--insecure-dev",
            "--quota-config",
            "/nonexistent/quota.json",
        ]);
        assert!(missing.contains("cannot read quota config"), "{missing}");
    }

    #[test]
    fn token_mint_builds_role_bound_claims() {
        let args = token_args(&[
            "token",
            "worker",
            "--worker-id",
            "w1",
            "--tenant",
            "acme",
            "--tenant",
            "beta",
            "--secret",
            SECRET,
        ]);
        let claims = build_token_claims(&args).unwrap();
        assert_eq!(claims.role, TokenRole::Worker);
        assert_eq!(claims.worker_id.as_deref(), Some("w1"));
        assert_eq!(claims.allowed_tenants, vec!["acme", "beta"]);
        assert!(claims.tenant_id.is_none());
        assert!(!claims.jti.is_empty());
        assert!(claims.exp > claims.iat);
        let token = auth::sign_token(SECRET.as_bytes(), &claims).unwrap();
        let verified = auth::verify_token(SECRET.as_bytes(), &token, claims.iat).unwrap();
        assert_eq!(verified, claims);

        let args = token_args(&["token", "client", "--tenant", "acme", "--secret", SECRET]);
        let claims = build_token_claims(&args).unwrap();
        assert_eq!(claims.role, TokenRole::Client);
        assert_eq!(claims.tenant_id.as_deref(), Some("acme"));
        assert_eq!(claims.sub, "acme");

        let args = token_args(&[
            "token",
            "admin",
            "--subject",
            "ops",
            "--secret",
            SECRET,
            "--ttl-seconds",
            "120",
            "--jti",
            "fixed-jti",
            "--single-use",
        ]);
        let claims = build_token_claims(&args).unwrap();
        assert_eq!(claims.role, TokenRole::Admin);
        assert_eq!(claims.sub, "ops");
        assert_eq!(claims.jti, "fixed-jti");
        assert!(claims.single_use);
        assert_eq!(claims.exp - claims.iat, 120);
    }

    #[test]
    fn token_mint_rejects_invalid_lifetime_and_missing_worker_identity() {
        let args = token_args(&[
            "token",
            "client",
            "--tenant",
            "acme",
            "--secret",
            SECRET,
            "--ttl-seconds",
            "0",
        ]);
        assert!(build_token_claims(&args).is_err());
        let args = token_args(&[
            "token",
            "client",
            "--tenant",
            "acme",
            "--secret",
            SECRET,
            "--ttl-seconds",
            "90000",
        ]);
        assert!(build_token_claims(&args).is_err());
        let argv = vec![
            "lingopack-coordinator".to_string(),
            "token".into(),
            "worker".into(),
            "--worker-id".into(),
            "w1".into(),
        ];
        assert!(CoordinatorCli::try_parse_from(argv).is_err());
        let mut argv = vec![
            "lingopack-coordinator".to_string(),
            "token".into(),
            "worker".into(),
            "--worker-id".into(),
            "w1".into(),
        ];
        argv.extend(["--tenant".into(), "acme".into()]);
        assert!(CoordinatorCli::try_parse_from(argv).is_ok());
    }

    #[test]
    fn worker_identity_is_bound_by_the_token() {
        let args = token_args(&[
            "token",
            "worker",
            "--worker-id",
            "w1",
            "--tenant",
            "acme",
            "--secret",
            SECRET,
        ]);
        let claims = build_token_claims(&args).unwrap();
        let token = auth::sign_token(SECRET.as_bytes(), &claims).unwrap();
        assert_eq!(resolve_worker_identity(None, Some(&token)).unwrap(), "w1");
        assert_eq!(
            resolve_worker_identity(Some("w1"), Some(&token)).unwrap(),
            "w1"
        );
        assert!(resolve_worker_identity(Some("other"), Some(&token)).is_err());
        let args = token_args(&["token", "client", "--tenant", "acme", "--secret", SECRET]);
        let client_token =
            auth::sign_token(SECRET.as_bytes(), &build_token_claims(&args).unwrap()).unwrap();
        assert!(resolve_worker_identity(None, Some(&client_token)).is_err());
        assert!(resolve_worker_identity(None, None).is_err());
        assert_eq!(
            resolve_worker_identity(Some("w-explicit"), None).unwrap(),
            "w-explicit"
        );
    }

    #[test]
    fn loopback_detection_is_exact() {
        assert!(listen_is_loopback("127.0.0.1:8787"));
        assert!(listen_is_loopback("localhost:8787"));
        assert!(listen_is_loopback("[::1]:8787"));
        assert!(!listen_is_loopback("0.0.0.0:8787"));
        assert!(!listen_is_loopback("example.com:8787"));
        assert!(!listen_is_loopback(":8787"));
    }

    #[test]
    fn database_host_parsing_is_exact() {
        assert_eq!(
            database_host("postgres://user:pass@db.internal:5432/lingopack"),
            "db.internal"
        );
        assert_eq!(
            database_host("postgres://127.0.0.1:5432/lingopack"),
            "127.0.0.1"
        );
        assert_eq!(database_host("postgres://[::1]:5432/lingopack"), "::1");
        assert_eq!(
            database_host("postgres://user@[2001:db8::1]/lingopack"),
            "2001:db8::1"
        );
        assert_eq!(database_host("/var/run/postgresql"), "");
    }

    #[test]
    fn insecure_database_guardrails_fail_closed() {
        let error =
            database_url_guardrail("postgres://user:pass@db.internal:5432/lingopack", false)
                .unwrap_err();
        assert!(
            error.contains("NoTls") && error.contains("db.internal"),
            "{error}"
        );
        // prefer/allow fail closed with guidance toward TLS or explicit plaintext.
        let error = database_url_guardrail(
            "postgres://db.internal:5432/lingopack?sslmode=prefer",
            false,
        )
        .unwrap_err();
        assert!(
            error.contains("sslmode=prefer")
                && error.contains("verify-full")
                && error.contains("disable"),
            "{error}"
        );
        let error =
            database_url_guardrail("postgres://db.internal:5432/lingopack?sslmode=allow", false)
                .unwrap_err();
        assert!(error.contains("sslmode=allow"), "{error}");
        // Unknown sslmode values fail closed as well.
        let error = database_url_guardrail(
            "postgres://db.internal:5432/lingopack?sslmode=invented",
            false,
        )
        .unwrap_err();
        assert!(error.contains("unsupported sslmode"), "{error}");
        // Explicit plaintext still obeys the NoTls host rule.
        let error = database_url_guardrail(
            "postgres://db.internal:5432/lingopack?sslmode=disable",
            false,
        )
        .unwrap_err();
        assert!(error.contains("NoTls"), "{error}");
        // Local loopback and Unix-socket URLs remain allowed without the flag.
        database_url_guardrail("postgres://127.0.0.1:5432/lingopack", false).unwrap();
        database_url_guardrail("/var/run/postgresql", false).unwrap();
        // Explicit opt-out is accepted for remote hosts.
        database_url_guardrail("postgres://db.internal:5432/lingopack", true).unwrap();
        database_url_guardrail(
            "postgres://db.internal:5432/lingopack?sslmode=disable",
            true,
        )
        .unwrap();
    }

    #[test]
    fn tls_sslmode_urls_pass_the_database_guardrail() {
        for mode in ["require", "verify-ca", "verify-full"] {
            let url = format!("postgres://user:pass@db.internal:5432/lingopack?sslmode={mode}");
            database_url_guardrail(&url, false).unwrap_or_else(|error| panic!("{url}: {error}"));
        }
    }

    #[test]
    fn database_ca_cert_requires_postgres_tls_and_reads_its_bundle() {
        // A CA bundle without a PostgreSQL URL is a configuration mistake.
        let error = serve_err(&[
            "serve",
            "--insecure-dev",
            "--database-ca-cert",
            "/nonexistent/ca.pem",
        ]);
        assert!(error.contains("requires --database-url"), "{error}");

        // A CA bundle cannot silently apply to a plaintext connection.
        let error = serve_err(&[
            "serve",
            "--insecure-dev",
            "--database-url",
            "postgres://127.0.0.1:1/lingopack?sslmode=disable",
            "--database-ca-cert",
            "/nonexistent/ca.pem",
        ]);
        assert!(error.contains("does not enable TLS"), "{error}");

        // With TLS selected, an unreadable CA bundle fails startup before any
        // database connection is attempted.
        let error = serve_err(&[
            "serve",
            "--insecure-dev",
            "--database-url",
            "postgres://db.internal:5432/lingopack?sslmode=verify-full",
            "--database-ca-cert",
            "/nonexistent/ca.pem",
        ]);
        assert!(
            error.contains("cannot read PostgreSQL CA certificate"),
            "{error}"
        );

        // An empty or non-PEM file is rejected too.
        let directory = tempfile::tempdir().unwrap();
        let empty = directory.path().join("empty-ca.pem");
        std::fs::write(&empty, "not a certificate\n").unwrap();
        let error = serve_err(&[
            "serve",
            "--insecure-dev",
            "--database-url",
            "postgres://db.internal:5432/lingopack?sslmode=verify-full",
            "--database-ca-cert",
            empty.to_str().unwrap(),
        ]);
        assert!(
            error.contains("cannot parse PostgreSQL CA certificate")
                || error.contains("contains no certificates"),
            "{error}"
        );
    }

    #[test]
    fn ed25519_tokens_mint_and_verify_without_a_shared_secret() {
        let seed = [5u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let claims = worker_claims(
            "w-ed",
            vec!["acme".into()],
            1_000,
            60,
            "jti-ed".into(),
            false,
        );
        let token = auth::sign_token_ed25519(&signing_key, &claims).unwrap();
        let public_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let config = AuthConfig::from_ed25519_public_hex(&public_hex).unwrap();
        assert!(config.is_ed25519());
        assert_eq!(config.verify(&token, 1_000).unwrap(), claims);
        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--auth-public-key",
            &public_hex,
            "--listen",
            "127.0.0.1:8787",
        ]))
        .unwrap();
        assert!(matches!(&runtime.options.auth, AuthMode::Required(config) if config.is_ed25519()));
        let error = serve_err(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--auth-public-key",
            &public_hex,
        ]);
        assert!(error.contains("not both"), "{error}");
    }

    #[test]
    fn serve_accepts_previous_auth_keys_for_rotation() {
        const OLD_SECRET: &str = "previous-rotation-secret-0123456789";
        const OLDER_SECRET: &str = "older-rotation-secret-0123456789abc";

        // Repeatable flags accept several previous HMAC secrets at once.
        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--auth-secret-previous",
            OLD_SECRET,
            "--auth-secret-previous",
            OLDER_SECRET,
            "--listen",
            "127.0.0.1:8787",
        ]))
        .unwrap();
        let AuthMode::Required(config) = &runtime.options.auth else {
            panic!("expected bearer auth");
        };
        assert_eq!(config.previous_key_count(), 2);
        let claims = client_claims("rotate", "acme", 1_000, 60, "jti-old".into(), false);
        for secret in [SECRET, OLD_SECRET, OLDER_SECRET] {
            let token = auth::sign_token(secret.as_bytes(), &claims).unwrap();
            assert_eq!(config.verify(&token, 1_000).unwrap(), claims);
        }

        // A comma-separated list (the env-var form) is accepted too.
        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--auth-secret-previous",
            &format!("{OLD_SECRET},{OLDER_SECRET}"),
            "--listen",
            "127.0.0.1:8787",
        ]))
        .unwrap();
        let AuthMode::Required(config) = &runtime.options.auth else {
            panic!("expected bearer auth");
        };
        assert_eq!(config.previous_key_count(), 2);

        // Removing the previous secret from configuration rejects old tokens.
        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--listen",
            "127.0.0.1:8787",
        ]))
        .unwrap();
        let AuthMode::Required(config) = &runtime.options.auth else {
            panic!("expected bearer auth");
        };
        assert_eq!(config.previous_key_count(), 0);
        let old_token = auth::sign_token(OLD_SECRET.as_bytes(), &claims).unwrap();
        assert!(config.verify(&old_token, 1_000).is_err());

        // Previous HMAC secrets must be paired with a current HMAC secret.
        let error = serve_err(&[
            "serve",
            "--auth-secret-previous",
            OLD_SECRET,
            "--listen",
            "127.0.0.1:8787",
        ]);
        assert!(error.contains("requires the current"), "{error}");
        let error = serve_err(&[
            "serve",
            "--auth-secret-previous",
            "short",
            "--auth-secret",
            SECRET,
            "--listen",
            "127.0.0.1:8787",
        ]);
        assert!(
            error.contains("previous auth secret is too short"),
            "{error}"
        );
        let current_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let current_hex = hex::encode(current_key.verifying_key().to_bytes());
        let error = serve_err(&[
            "serve",
            "--auth-public-key",
            &current_hex,
            "--auth-secret-previous",
            OLD_SECRET,
            "--listen",
            "127.0.0.1:8787",
        ]);
        assert!(
            error.contains("can only be used with --auth-secret"),
            "{error}"
        );
        let error = serve_err(&[
            "serve",
            "--auth-secret",
            SECRET,
            "--auth-public-key-previous",
            &current_hex,
            "--listen",
            "127.0.0.1:8787",
        ]);
        assert!(error.contains("requires --auth-public-key"), "{error}");
    }

    #[test]
    fn serve_accepts_previous_ed25519_public_keys_for_rotation() {
        let current_key = ed25519_dalek::SigningKey::from_bytes(&[31u8; 32]);
        let old_key = ed25519_dalek::SigningKey::from_bytes(&[37u8; 32]);
        let current_hex = hex::encode(current_key.verifying_key().to_bytes());
        let old_hex = hex::encode(old_key.verifying_key().to_bytes());
        let runtime = build_serve_runtime(&serve_args(&[
            "serve",
            "--auth-public-key",
            &current_hex,
            "--auth-public-key-previous",
            &old_hex,
            "--listen",
            "127.0.0.1:8787",
        ]))
        .unwrap();
        let AuthMode::Required(config) = &runtime.options.auth else {
            panic!("expected bearer auth");
        };
        assert_eq!(config.previous_key_count(), 1);
        let claims = client_claims("rotate-ed", "acme", 1_000, 60, "jti-ed-old".into(), false);
        let old_token = auth::sign_token_ed25519(&old_key, &claims).unwrap();
        assert_eq!(config.verify(&old_token, 1_000).unwrap(), claims);
        let current_token = auth::sign_token_ed25519(&current_key, &claims).unwrap();
        assert_eq!(config.verify(&current_token, 1_000).unwrap(), claims);
        let error = serve_err(&[
            "serve",
            "--auth-public-key",
            &current_hex,
            "--auth-public-key-previous",
            "not-hex",
            "--listen",
            "127.0.0.1:8787",
        ]);
        assert!(
            error.contains("invalid --auth-public-key-previous"),
            "{error}"
        );
    }
}
