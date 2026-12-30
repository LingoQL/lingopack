//! Command-line interface for the signing service, key lifecycle, token
//! issuance, and trust-policy verification.

macro_rules! log_stderr {
    ($($arg:tt)*) => {{
        {{
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), $($arg)*);
        }}
    }};
}

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use lingopack_core::{LingoPackError, Result};
use lingopack_security::snapshot::{scan_source_tree, SourceSnapshotOptions};
use serde_json::{json, Value};

use crate::attestation::{normalize_sha256_hex, parse_rfc3339, SignedAttestation};
use crate::client::SigningClient;
use crate::keys::{default_keyring_dir, provider_from_config, RotateOptions};
use crate::server::{bind_listener, ServiceConfig, SigningService};
use crate::token::{issue_token, validate_token_secret, Action};
use crate::trust::{verify_attestation, verify_attestation_for_output, TrustPolicy};
use crate::SERVICE_VERSION;

const DEFAULT_TENANT: &str = "default";

#[derive(Parser, Debug)]
#[command(
    name = "lingopack-signing-service",
    version,
    about = "LingoPack artifact signing service, key ring, attestations, and trust policy",
    long_about = "Runs the HTTP artifact signing service and provides operator commands for key rotation/revocation, short-lived bearer token issuance, remote service probing, and consumer trust-policy verification. Built-in TLS is available with --tls-cert/--tls-key, and --tls-client-ca requires and verifies client certificates (mTLS). --tls-bind serves HTTPS on a second listener while --bind stays plain HTTP. Binds default to loopback, and non-loopback binds require built-in TLS or --allow-non-loopback behind a TLS terminator."
)]
pub struct Cli {
    /// Signing key ring directory (default: LINGOPACK_SIGNING_KEYRING_DIR or ~/.config/lingopack/signing-keyring)
    #[arg(long, global = true, env = "LINGOPACK_SIGNING_KEYRING_DIR")]
    pub keyring: Option<PathBuf>,
    /// External KMS bridge command; when set, signing/generation is delegated to
    /// the command and no private keys are stored in the key ring
    #[arg(long, global = true, env = "LINGOPACK_SIGNING_KMS_COMMAND")]
    pub kms_command: Option<String>,
    /// File containing the HMAC token secret (alternative: LINGOPACK_SIGNING_TOKEN_SECRET)
    #[arg(long, global = true, env = "LINGOPACK_SIGNING_TOKEN_SECRET_FILE")]
    pub token_secret_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run the HTTP signing service
    Serve(ServeArgs),
    /// Manage signing keys (list, active, rotate, revoke, retire)
    Key(KeyArgs),
    /// Issue a short-lived signed bearer token
    Token(TokenArgs),
    /// Verify an attestation and artifact output against a consumer trust policy
    ///
    /// Checks the attestation signature and policy, claim binding to the exported
    /// metadata, the actual artifact tree digest and the signature bundle. Use
    /// 'lingopack verify' for the full checksum coverage audit.
    Verify(VerifyArgs),
    /// Probe a remote signing service over TLS (including mTLS client identity)
    Probe(ProbeArgs),
}

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Address to bind (default loopback). Non-loopback requires --allow-non-loopback.
    #[arg(long, env = "LINGOPACK_SIGNING_BIND", default_value = "127.0.0.1:8787")]
    pub bind: String,
    /// Default tenant when a request omits one and the token allows it
    #[arg(long, env = "LINGOPACK_SIGNING_TENANT")]
    pub tenant: Option<String>,
    /// Max requests per subject (or unauthenticated peer) per window; 0 disables
    #[arg(long, default_value_t = 120)]
    pub rate_limit_requests: u32,
    #[arg(long, default_value_t = 60)]
    pub rate_limit_window_secs: u64,
    /// Reject tokens whose lifetime exceeds this many seconds
    #[arg(long, default_value_t = 3600)]
    pub max_token_ttl_secs: u64,
    #[arg(long, default_value_t = 60)]
    pub clock_skew_secs: u64,
    #[arg(long, default_value_t = 8 * 1024 * 1024)]
    pub max_body_bytes: usize,
    /// Allow binding a non-loopback address without built-in TLS (terminate TLS at a reverse proxy)
    #[arg(long)]
    pub allow_non_loopback: bool,
    /// Suppress access log lines on stderr
    #[arg(long)]
    pub quiet: bool,
    /// JSONL audit file for sign/rotate/revoke/retire decisions
    #[arg(long, env = "LINGOPACK_SIGNING_AUDIT_FILE")]
    pub audit_file: Option<PathBuf>,
    /// Fail mutating requests closed when audit writes fail
    #[arg(long, env = "LINGOPACK_SIGNING_AUDIT_FAIL_CLOSED")]
    pub audit_fail_closed: bool,
    /// PEM certificate chain for built-in TLS on the listener
    #[arg(long, env = "LINGOPACK_SIGNING_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for built-in TLS on the listener
    #[arg(long, env = "LINGOPACK_SIGNING_TLS_KEY")]
    pub tls_key: Option<PathBuf>,
    /// PEM CA bundle used to require and verify TLS client certificates (mTLS)
    #[arg(long, env = "LINGOPACK_SIGNING_TLS_CLIENT_CA")]
    pub tls_client_ca: Option<PathBuf>,
    /// Secondary listen address serving HTTPS while --bind serves plain HTTP
    #[arg(long, env = "LINGOPACK_SIGNING_TLS_BIND")]
    pub tls_bind: Option<String>,
}

#[derive(Args, Debug)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub command: KeyCommand,
}

#[derive(Subcommand, Debug)]
pub enum KeyCommand {
    /// List public metadata for all keys of a tenant
    List(KeyListArgs),
    /// Show the currently active signing key for a tenant
    Active(KeyListArgs),
    /// Generate a new active key and (by default) retire the previous active key
    Rotate(KeyRotateArgs),
    /// Revoke a key (it can no longer sign and verifiers should reject it)
    Revoke(KeyRevokeArgs),
    /// Retire a key without marking it compromised (no longer signs)
    Retire(KeyRetireArgs),
}

#[derive(Args, Debug)]
pub struct KeyListArgs {
    #[arg(long, env = "LINGOPACK_SIGNING_TENANT", default_value = DEFAULT_TENANT)]
    pub tenant: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct KeyRotateArgs {
    #[arg(long, env = "LINGOPACK_SIGNING_TENANT", default_value = DEFAULT_TENANT)]
    pub tenant: String,
    /// Lifetime of the new key in days when --expires-at is not set
    #[arg(long, default_value_t = 90)]
    pub ttl_days: u32,
    /// Start of the key validity window (RFC 3339); defaults to now
    #[arg(long)]
    pub not_before: Option<String>,
    /// Explicit expiry (RFC 3339)
    #[arg(long)]
    pub expires_at: Option<String>,
    /// Keep the previous active key active (default: retire it)
    #[arg(long)]
    pub keep_previous_active: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct KeyRevokeArgs {
    /// Key id to revoke
    pub key_id: String,
    #[arg(long, env = "LINGOPACK_SIGNING_TENANT", default_value = DEFAULT_TENANT)]
    pub tenant: String,
    #[arg(long)]
    pub reason: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct KeyRetireArgs {
    pub key_id: String,
    #[arg(long, env = "LINGOPACK_SIGNING_TENANT", default_value = DEFAULT_TENANT)]
    pub tenant: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct TokenArgs {
    #[command(subcommand)]
    pub command: TokenCommand,
}

#[derive(Subcommand, Debug)]
pub enum TokenCommand {
    /// Mint a short-lived bearer token signed with the shared HMAC secret
    Issue(TokenIssueArgs),
}

#[derive(Args, Debug)]
pub struct TokenIssueArgs {
    /// Worker/builder identity bound to the token (token subject)
    #[arg(long)]
    pub subject: String,
    /// Tenant the token may act for (repeatable or comma separated)
    #[arg(long = "tenant", value_delimiter = ',', required = true)]
    pub tenants: Vec<String>,
    /// Allowed action: sign, verify, read-keys, rotate, revoke (repeatable or comma separated)
    #[arg(long = "action", value_delimiter = ',', required = true)]
    pub actions: Vec<String>,
    /// Token lifetime in seconds (must be <= --max-ttl-secs)
    #[arg(long, default_value_t = 600)]
    pub ttl_secs: u64,
    /// Hard cap on token lifetime this operator will mint
    #[arg(long, default_value_t = 3600)]
    pub max_ttl_secs: u64,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Consumer trust policy JSON file
    #[arg(long)]
    pub trust_policy: PathBuf,
    /// Artifact output directory containing metadata/attestation.json
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Standalone signed attestation envelope JSON file
    #[arg(long)]
    pub attestation: Option<PathBuf>,
    /// Optional artifact directory to compare against the signed artifact digest
    #[arg(long)]
    pub artifact_dir: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ProbeArgs {
    /// Base URL of the remote signing service (http:// or https://)
    #[arg(long, env = "LINGOPACK_SIGNING_SERVICE_URL")]
    pub service_url: String,
    /// Short-lived bearer token with read-keys or sign permission
    #[arg(long, env = "LINGOPACK_SIGNING_TOKEN")]
    pub token: String,
    /// Tenant whose active signing key should be read
    #[arg(long, env = "LINGOPACK_SIGNING_TENANT")]
    pub tenant: Option<String>,
    /// PEM CA bundle used to verify the service TLS certificate
    #[arg(long, env = "LINGOPACK_SIGNING_CA_CERT")]
    pub ca_cert: Option<PathBuf>,
    /// PEM client certificate chain (or combined certificate+key PEM) for mTLS
    #[arg(long, env = "LINGOPACK_SIGNING_TLS_CLIENT_CERT")]
    pub tls_client_cert: Option<PathBuf>,
    /// PEM client private key for mTLS (optional with a combined certificate PEM)
    #[arg(long, env = "LINGOPACK_SIGNING_TLS_CLIENT_KEY")]
    pub tls_client_key: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Debug, Default)]
struct Globals {
    keyring: Option<PathBuf>,
    kms_command: Option<String>,
    token_secret_file: Option<PathBuf>,
}

/// Entry point used by the binary.
pub fn run_cli(cli: Cli) -> Result<i32> {
    let globals = Globals {
        keyring: cli.keyring.clone(),
        kms_command: cli.kms_command.clone(),
        token_secret_file: cli.token_secret_file.clone(),
    };
    match cli.command {
        Commands::Serve(args) => {
            run_serve(&globals, args)?;
            Ok(0)
        }
        Commands::Key(args) => {
            run_key(&globals, args)?;
            Ok(0)
        }
        Commands::Token(args) => {
            run_token(&globals, args)?;
            Ok(0)
        }
        Commands::Verify(args) => run_verify(args),
        Commands::Probe(args) => run_probe(args),
    }
}

fn keyring_path(globals: &Globals) -> PathBuf {
    globals.keyring.clone().unwrap_or_else(default_keyring_dir)
}

fn run_serve(globals: &Globals, args: ServeArgs) -> Result<()> {
    let tls = match (args.tls_cert.as_deref(), args.tls_key.as_deref()) {
        (Some(cert), Some(key)) => Some(crate::tls::load_server_config_with_client_ca(
            cert,
            key,
            args.tls_client_ca.as_deref(),
        )?),
        (None, None) => {
            if args.tls_client_ca.is_some() {
                return Err(LingoPackError::InvalidInput(
                    "--tls-client-ca requires built-in TLS; pass --tls-cert and --tls-key (or LINGOPACK_SIGNING_TLS_CERT and LINGOPACK_SIGNING_TLS_KEY)".into(),
                ));
            }
            None
        }
        _ => {
            return Err(LingoPackError::InvalidInput(
                "built-in TLS requires both --tls-cert and --tls-key (or LINGOPACK_SIGNING_TLS_CERT and LINGOPACK_SIGNING_TLS_KEY)".into(),
            ));
        }
    };
    if args.tls_bind.is_some() && tls.is_none() {
        return Err(LingoPackError::InvalidInput(
            "--tls-bind requires built-in TLS; pass --tls-cert and --tls-key (or LINGOPACK_SIGNING_TLS_CERT and LINGOPACK_SIGNING_TLS_KEY)".into(),
        ));
    }
    let secret = resolve_token_secret(globals)?;
    let keyring = keyring_path(globals);
    let provider = provider_from_config(&keyring, globals.kms_command.as_deref())
        .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
    let config = ServiceConfig {
        default_tenant: args.tenant.clone(),
        max_token_ttl_secs: args.max_token_ttl_secs,
        clock_skew_secs: args.clock_skew_secs,
        rate_limit_requests: args.rate_limit_requests,
        rate_limit_window_secs: args.rate_limit_window_secs,
        max_body_bytes: args.max_body_bytes,
        access_log: !args.quiet,
        audit_file: args.audit_file.clone(),
        audit_fail_closed: args.audit_fail_closed,
        tls: tls.clone(),
    };
    let service = Arc::new(SigningService::new(provider.into(), secret, config)?);
    let mtls_note = if args.tls_client_ca.is_some() {
        " with required client certificates (mTLS)"
    } else {
        ""
    };
    if let Some(tls_bind) = args.tls_bind.as_deref() {
        let http_listener = bind_listener(&args.bind, args.allow_non_loopback, false)?;
        let https_listener = bind_listener(tls_bind, false, true)?;
        let http_address = listener_address(&http_listener, &args.bind);
        let https_address = listener_address(&https_listener, tls_bind);
        log_stderr!(
            "lingopack-signing-service {SERVICE_VERSION} listening on http://{http_address} and https://{https_address} (provider: {}, keyring: {})",
            service.provider_kind(),
            keyring.display()
        );
        log_stderr!(
            "bearer auth required for sign/verify/keys/rotate/revoke; built-in TLS enabled on https://{https_address}{mtls_note}; plain HTTP is served only on the primary --bind listener"
        );
        return service.serve_dual(http_listener, https_listener);
    }
    let listener = bind_listener(&args.bind, args.allow_non_loopback, tls.is_some())?;
    let address = listener_address(&listener, &args.bind);
    let scheme = if tls.is_some() { "https" } else { "http" };
    log_stderr!(
        "lingopack-signing-service {SERVICE_VERSION} listening on {scheme}://{address} (provider: {}, keyring: {})",
        service.provider_kind(),
        keyring.display()
    );
    if tls.is_some() {
        log_stderr!(
            "bearer auth required for sign/verify/keys/rotate/revoke; built-in TLS enabled (PEM certificate and key){mtls_note}"
        );
    } else {
        log_stderr!(
            "bearer auth required for sign/verify/keys/rotate/revoke; built-in TLS not enabled (use a reverse proxy for remote workers)"
        );
    }
    service.serve(listener)
}

fn listener_address(listener: &std::net::TcpListener, fallback: &str) -> String {
    listener
        .local_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| fallback.to_string())
}

fn run_key(globals: &Globals, args: KeyArgs) -> Result<()> {
    let keyring = keyring_path(globals);
    let provider = provider_from_config(&keyring, globals.kms_command.as_deref())
        .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
    match args.command {
        KeyCommand::List(list) => {
            let keys = provider
                .list_keys(&list.tenant)
                .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
            if list.json {
                print_json(&json!({"tenant": list.tenant, "keys": keys}))?;
            } else if keys.is_empty() {
                println!("no signing keys for tenant '{}'", list.tenant);
            } else {
                println!(
                    "{:<20} {:<10} {:<22} {:<22} PUBLIC KEY",
                    "KEY ID", "STATUS", "NOT BEFORE", "EXPIRES"
                );
                for key in &keys {
                    println!(
                        "{:<20} {:<10} {:<22} {:<22} {}",
                        key.key_id,
                        key.status.as_str(),
                        key.not_before,
                        key.expires_at,
                        key.public_key
                    );
                }
            }
        }
        KeyCommand::Active(list) => {
            let key = provider
                .active_key(&list.tenant)
                .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
            if list.json {
                print_json(&json!({"tenant": list.tenant, "key": key}))?;
            } else {
                println!(
                    "active signing key for tenant '{}': {} (expires {})",
                    list.tenant, key.key_id, key.expires_at
                );
                println!("public key: {}", key.public_key);
            }
        }
        KeyCommand::Rotate(rotate) => {
            let mut options = RotateOptions::new(rotate.tenant.clone());
            options.ttl_days = rotate.ttl_days;
            options.retire_previous = !rotate.keep_previous_active;
            if let Some(not_before) = rotate.not_before.as_deref() {
                options.not_before = Some(parse_rfc3339(not_before, "not_before")?);
            }
            if let Some(expires_at) = rotate.expires_at.as_deref() {
                options.expires_at = Some(parse_rfc3339(expires_at, "expires_at")?);
            }
            let key = provider
                .rotate(&options)
                .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
            if rotate.json {
                print_json(&json!({"key": key}))?;
            } else {
                println!("rotated signing key for tenant '{}'", rotate.tenant);
                println!("  key id:      {}", key.key_id);
                println!("  public key:  {}", key.public_key);
                println!("  not before:  {}", key.not_before);
                println!("  expires at:  {}", key.expires_at);
                if options.retire_previous {
                    println!("  previous active key was retired");
                }
            }
        }
        KeyCommand::Revoke(revoke) => {
            let key = provider
                .revoke(&revoke.tenant, &revoke.key_id, revoke.reason.as_deref())
                .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
            if revoke.json {
                print_json(&json!({"key": key}))?;
            } else {
                println!(
                    "revoked signing key '{}' for tenant '{}'",
                    key.key_id, revoke.tenant
                );
                println!("  revoked at: {}", key.revoked_at.as_deref().unwrap_or(""));
            }
        }
        KeyCommand::Retire(retire) => {
            let key = provider
                .retire(&retire.tenant, &retire.key_id)
                .map_err(|error| LingoPackError::Artifact(error.to_string()))?;
            if retire.json {
                print_json(&json!({"key": key}))?;
            } else {
                println!(
                    "retired signing key '{}' for tenant '{}'",
                    key.key_id, retire.tenant
                );
            }
        }
    }
    Ok(())
}

fn run_token(globals: &Globals, args: TokenArgs) -> Result<()> {
    match args.command {
        TokenCommand::Issue(issue) => {
            let secret = resolve_token_secret(globals)?;
            if issue.ttl_secs == 0 {
                return Err(LingoPackError::InvalidInput(
                    "--ttl-secs must be greater than zero".into(),
                ));
            }
            if issue.ttl_secs > issue.max_ttl_secs {
                return Err(LingoPackError::InvalidInput(format!(
                    "--ttl-secs {} exceeds --max-ttl-secs {}",
                    issue.ttl_secs, issue.max_ttl_secs
                )));
            }
            let mut actions: Vec<Action> = Vec::new();
            for raw in &issue.actions {
                let action: Action = raw
                    .parse()
                    .map_err(|error: String| LingoPackError::InvalidInput(error))?;
                if !actions.contains(&action) {
                    actions.push(action);
                }
            }
            let (token, claims) = issue_token(
                &secret,
                &issue.subject,
                &issue.tenants,
                &actions,
                issue.ttl_secs,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0),
            )?;
            if issue.json {
                print_json(&json!({"token": token, "claims": claims}))?;
            } else {
                println!("token: {token}");
                println!("  subject: {}", claims.sub);
                println!("  tenants: {}", claims.tenants.join(", "));
                println!(
                    "  actions: {}",
                    claims
                        .actions
                        .iter()
                        .map(|action| action.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                println!("  expires at (unix): {}", claims.exp);
                println!("  token id: {}", claims.jti);
            }
        }
    }
    Ok(())
}

fn run_verify(args: VerifyArgs) -> Result<i32> {
    let outcome = verify_command(&args);
    match outcome {
        Ok(verified) => {
            if args.json {
                print_json(&json!({"valid": true, "attestation": verified}))?;
            } else {
                println!("Trust policy verification succeeded");
                println!("  Builder identity: {}", verified.builder_identity);
                println!("  Tenant:           {}", verified.tenant);
                println!("  Signing key:      {}", verified.key_id);
                println!("  Timestamp:        {}", verified.timestamp);
                println!("  Artifact digest:  {}", verified.statement.artifact_digest);
                println!(
                    "  Required claims:  {}",
                    verified.required_claims_verified.join(", ")
                );
                println!(
                    "  Note: run 'lingopack verify <output>' for the full checksum coverage audit."
                );
            }
            Ok(0)
        }
        Err(error) => {
            if args.json {
                print_json(&json!({
                    "valid": false,
                    "error": error.to_string(),
                    "code": error.code(),
                }))?;
            } else {
                log_stderr!("Trust policy verification failed: {error}");
            }
            Ok(error.exit_code())
        }
    }
}

fn verify_command(args: &VerifyArgs) -> Result<crate::trust::VerifiedAttestation> {
    let policy = TrustPolicy::from_path(&args.trust_policy)?;
    if args.output.is_some() && args.attestation.is_some() {
        return Err(LingoPackError::InvalidInput(
            "pass either --output or --attestation, not both".into(),
        ));
    }
    if args.output.is_some() && args.artifact_dir.is_some() {
        return Err(LingoPackError::InvalidInput(
            "--artifact-dir is only used with --attestation; --output checks its own artifact directory".into(),
        ));
    }
    if let Some(output) = &args.output {
        let verified = verify_attestation_for_output(output, &policy)?;
        return Ok(verified);
    }
    let attestation_path = args.attestation.as_ref().ok_or_else(|| {
        LingoPackError::InvalidInput(
            "verification requires --output DIR or --attestation FILE".into(),
        )
    })?;
    let bytes = fs::read(attestation_path).map_err(|error| {
        LingoPackError::InvalidInput(format!(
            "cannot read attestation {}: {error}",
            attestation_path.display()
        ))
    })?;
    let envelope: SignedAttestation = serde_json::from_slice(&bytes).map_err(|error| {
        LingoPackError::Verification(format!("invalid attestation envelope: {error}"))
    })?;
    let verified = verify_attestation(&envelope, &policy)?;
    if let Some(artifact_dir) = &args.artifact_dir {
        let manifest = scan_source_tree(artifact_dir, &SourceSnapshotOptions::default())?;
        let actual = manifest.tree_digest.to_hex();
        let claimed =
            normalize_sha256_hex(&envelope.statement.artifact_digest).ok_or_else(|| {
                LingoPackError::Verification(
                    "attestation artifact_digest is not a SHA-256 digest".into(),
                )
            })?;
        if actual != claimed {
            return Err(LingoPackError::Verification(
                "attestation artifact digest does not match the artifact directory".into(),
            ));
        }
    }
    Ok(verified)
}

fn run_probe(args: ProbeArgs) -> Result<i32> {
    let client = SigningClient::new_with_tls(
        &args.service_url,
        &args.token,
        args.ca_cert.as_deref(),
        args.tls_client_cert.as_deref(),
        args.tls_client_key.as_deref(),
    )?;
    let health = client.health()?;
    let active_key = client.active_key(args.tenant.as_deref())?;
    if args.json {
        print_json(&json!({
            "service_url": client.base_url(),
            "health": health,
            "active_key": active_key,
        }))?;
    } else {
        println!(
            "signing service {} is healthy ({} {}); active key {} for tenant '{}'",
            client.base_url(),
            health["service"].as_str().unwrap_or("unknown"),
            health["version"].as_str().unwrap_or("?"),
            active_key.key_id,
            active_key.tenant,
        );
    }
    Ok(0)
}

fn resolve_token_secret(globals: &Globals) -> Result<Vec<u8>> {
    if let Some(path) = &globals.token_secret_file {
        let text = fs::read_to_string(path).map_err(|error| {
            LingoPackError::InvalidInput(format!(
                "cannot read token secret file {}: {error}",
                path.display()
            ))
        })?;
        let secret = text.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
        validate_token_secret(&secret)?;
        return Ok(secret);
    }
    if let Ok(secret) = std::env::var("LINGOPACK_SIGNING_TOKEN_SECRET") {
        let trimmed = secret.trim().to_string();
        validate_token_secret(trimmed.as_bytes())?;
        return Ok(trimmed.into_bytes());
    }
    Err(LingoPackError::InvalidInput(
        "signing token secret is required: set LINGOPACK_SIGNING_TOKEN_SECRET (at least 32 bytes) or pass --token-secret-file".into(),
    ))
}

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
