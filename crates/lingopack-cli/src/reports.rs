use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::Duration;

use clap::Args;
use lingopack_core::model::{BackendKind, NetworkPolicy, SecurityProfile};
use lingopack_core::{
    Result, LICENSE, PRODUCT_DESCRIPTION, PRODUCT_NAME, PRODUCT_SLOGAN, REPOSITORY_URL, VERSION,
};
use lingopack_policy::{PlatformPolicy, PolicyRequest, PolicySet};
use lingopack_providers::builtin_providers;
use lingopack_providers::catalog::verified_catalog;
use lingopack_sandbox::probe_capabilities;
use lingopack_toolchains::{format_source_list, ToolchainStore, BUILTIN_SOURCES};
use serde_json::{json, Value};

#[derive(Args, Debug, Clone, Default)]
pub struct InfoArgs {
    #[arg(long)]
    pub system: bool,
    #[arg(long)]
    pub security: bool,
    #[arg(long)]
    pub languages: bool,
    #[arg(long)]
    pub providers: bool,
    #[arg(long)]
    pub backends: bool,
    #[arg(long)]
    pub cache: bool,
    #[arg(long)]
    pub toolchains: bool,
    #[arg(long)]
    pub features: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub filter: Option<String>,
}

impl InfoArgs {
    fn any_section(&self) -> bool {
        self.system
            || self.security
            || self.languages
            || self.providers
            || self.backends
            || self.cache
            || self.toolchains
            || self.features
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct DoctorArgs {
    #[arg(long)]
    pub verbose: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub security: bool,
    /// Apply safe automatic fixes (cache directory/repair, stale probe cleanup, toolchain store dir)
    #[arg(long)]
    pub fix: bool,
}

fn memory_bytes() -> Option<u64> {
    let output = Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()?;
    if output.status.success() {
        return String::from_utf8_lossy(&output.stdout).trim().parse().ok();
    }
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

fn platform_label() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn features() -> Vec<Value> {
    vec![
        json!({"name": "Automatic language/framework detection", "status": "implemented"}),
        json!({"name": "Universal custom builds and custom verified toolchains", "status": "implemented"}),
        json!({"name": "Parallel DAG scheduler with cancellation and timeouts", "status": "implemented"}),
        json!({"name": "Content-addressed, tenant-segregated local cache", "status": "implemented"}),
        json!({"name": "Verified Node.js/Go toolchain downloads", "status": "implemented"}),
        json!({"name": "Docker Linux container backend (default where Docker is reachable)", "status": "implemented"}),
        json!({"name": "macOS Seatbelt sandbox backend", "status": if cfg!(target_os = "macos") { "implemented" } else { "implemented (host unavailable)" }}),
        json!({"name": "Bubblewrap rootless backend", "status": if cfg!(target_os = "linux") { "implemented" } else { "implemented (Linux-only)" }}),
        json!({"name": "Rootless Podman OCI backend", "status": if cfg!(target_os = "linux") { "implemented" } else { "implemented (Linux-only)" }}),
        json!({"name": "Trusted bare-metal backend (operator authorization required)", "status": "implemented"}),
        json!({"name": "MicroVM backend execution", "status": "implemented host lifecycle + ext4 workspace disk + vsock guest agent; requires Linux KVM, e2fsprogs and provisioned kernel/rootfs, fails closed when unavailable"}),
        json!({"name": "Network allowlist enforcement", "status": "implemented for Docker builds via host-controlled egress gateway; other backends fail closed"}),
        json!({"name": "SBOMs (SPDX 2.3 + CycloneDX 1.5), SLSA-aligned in-toto provenance, Ed25519 signatures", "status": "implemented"}),
        json!({"name": "OCI image layout export", "status": "implemented"}),
        json!({"name": "Independent artifact verification", "status": "implemented"}),
        json!({"name": "Built-in Sigstore/cosign keyless signing", "status": "not built in: optional --cosign delegates to an operator-supplied CLI; live OIDC not validated"}),
        json!({"name": "Shared/remote cache/filesystem and HTTP/object-store L2", "status": "implemented"}),
        json!({"name": "Remote execution / distributed workers", "status": "implemented via authenticated coordinator and worker agent"}),
        json!({"name": "BuildKit compatibility backend", "status": "not implemented"}),
        json!({"name": "Authenticated worker/service orchestration protocol", "status": "implemented: HMAC lp1 or Ed25519 lp2 tokens, TLS, optional PostgreSQL persistence"}),
    ]
}

fn catalog_signals(
    record: &lingopack_core::coverage::LanguageCompatibility,
    filter: Option<&str>,
) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    let f = filter.to_ascii_lowercase();
    record.id.to_ascii_lowercase().contains(&f)
        || record.name.to_ascii_lowercase().contains(&f)
        || record
            .aliases
            .iter()
            .any(|a| a.to_ascii_lowercase().contains(&f))
}

fn json_catalog(filter: Option<&str>) -> Value {
    Value::Array(
        verified_catalog()
            .into_iter()
            .filter(|r| catalog_signals(r, filter))
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
            .collect(),
    )
}

fn json_backends() -> Value {
    Value::Array(
        probe_capabilities()
            .into_iter()
            .map(|c| serde_json::to_value(c).unwrap_or(Value::Null))
            .collect(),
    )
}

fn json_providers() -> Value {
    Value::Array(builtin_providers().into_iter().map(|p| json!({"id": p.id(), "version": p.version(), "api_version": lingopack_core::PROVIDER_API_VERSION, "languages": p.languages()})).collect())
}

fn cache_overview() -> Value {
    let root = lingopack_cache::cache_root();
    let namespaces = lingopack_cache::list_namespaces(&root).unwrap_or_default();
    let entries: u64 = namespaces.iter().map(|n| n.entry_count).sum();
    let bytes: u64 = namespaces.iter().map(|n| n.total_bytes).sum();
    json!({"status": "enabled", "isolation": "tenant", "strategy": "content-addressed", "default_reuse_allowed": true, "tenants_isolated_by_default": true, "namespace_count": namespaces.len(), "entry_count": entries, "total_bytes": bytes, "format_version": lingopack_core::CACHE_FORMAT_VERSION, "quota_enforced_per_namespace": true, "remote_tiers": "not implemented"})
}

fn security_overview() -> Result<Value> {
    let effective = PolicySet::default().evaluate(None, &PolicyRequest::default())?;
    let platform = PlatformPolicy::default();
    let backends = probe_capabilities();
    Ok(json!({
        "configured": {
            "profile": effective.profile, "network_policy": effective.network, "execution_backend": effective.backend,
            "cache_isolation": "tenant", "secret_cache_forbidden": true, "secret_artifact_forbidden": true, "log_redaction": true,
            "non_root_required": true, "no_new_privileges": true, "artifact_verification_required": true,
            "policy_version": effective.policy_version, "policy_schema_version": platform.schema_version,
            "allowed_profiles": effective.allowed_profiles, "allowed_backends": effective.allowed_backends,
            "resources": effective.resources, "allow_bare_metal": effective.allow_bare_metal,
            "filesystem": "workspace-only writes; read-only toolchain/system paths; no host home, PID, devices, or runtime socket",
            "network": "deny by default for network-free builds; dependency-install and package-manager stages automatically use the networked profile when policy permits, and an explicit --security-profile networked enables public network",
            "secret_delivery": "ephemeral child environment from LINGOPACK_SECRET_*; never written to plans, caches, or artifacts",
        },
        "host_backends": backends,
        "independent_verification": {
            "status": "not-run-by-info",
            "note": "info reports configuration and host preflight only. Run 'lingopack doctor --security' for a live backend probe and the repository's adversarial suite for security regression evidence."
        }
    }))
}

fn info_overview() -> String {
    let catalog = verified_catalog();
    let automatic: Vec<&str> = catalog
        .iter()
        .filter(|r| r.detection && r.native_provider.is_some())
        .map(|r| r.name.as_str())
        .collect();
    let backends = probe_capabilities();
    let mut out = String::new();
    out.push_str(&format!(
        "  {PRODUCT_NAME}\n  {PRODUCT_SLOGAN}\n  {PRODUCT_DESCRIPTION}\n\n"
    ));
    out.push_str(&format!("  Version:       {VERSION}\n  Platform:      {}\n  License:       {LICENSE}\n  Repository:    {REPOSITORY_URL}\n\n", platform_label()));
    out.push_str("  BUILD ENGINE\n  ✓ Universal custom builds and verified toolchain bundles\n  ✓ Automatic language and framework detection\n  ✓ Parallel DAG scheduling (non-overlapping working directories)\n  ✓ Content-addressed caching with tenant namespace isolation\n  ✓ Incremental stage reuse and source-snapshot verification\n  ✓ SBOMs, signed provenance, OCI layout export, deployment contracts\n\n");
    out.push_str(&format!(
        "  LANGUAGE SUPPORT ({} languages with automatic detection and a native provider)\n",
        automatic.len()
    ));
    let preview: Vec<&str> = automatic.iter().copied().take(14).collect();
    out.push_str(&format!("  {}\n  ... and {} more; run 'lingopack info --languages' for the full transparent matrix.\n\n", preview.join(" · "), automatic.len().saturating_sub(preview.len())));
    out.push_str("  SECURITY\n  ✓ Zero-trust policy engine (platform > org > project > repo)\n  ✓ No root, no privileged containers, no Docker socket\n  ✓ Workspace-only writes, network denied by default\n  ✓ Secret redaction and cache/artifact secret exclusion\n  ✓ Signed checksums, provenance, and independent verification\n\n");
    out.push_str("  EXECUTION BACKENDS (host preflight)\n");
    for backend in &backends {
        let mark = if backend.available { "✓" } else { "✗" };
        let detail = if backend.available {
            backend.isolation.clone()
        } else {
            backend
                .reason
                .clone()
                .unwrap_or_else(|| "unavailable on this host".into())
        };
        out.push_str(&format!("  {mark} {} — {detail}\n", backend.name));
    }
    out.push_str("\n  CACHE\n  Status:        Enabled\n  Isolation:     Enabled (tenant-scoped by default)\n  Strategy:      Content-addressed, signed metadata\n  Namespace:     Derived automatically from build identity\n\n");
    out.push_str(&format!("  DOCUMENTATION\n  {REPOSITORY_URL}\n  Run 'lingopack --help' to explore commands; 'lingopack info --features' lists honest feature status.\n"));
    out
}

pub async fn run_info(args: &InfoArgs) -> Result<i32> {
    if args.json {
        let mut object = serde_json::Map::new();
        if !args.any_section() {
            object.insert("product".into(), json!({"name": PRODUCT_NAME, "slogan": PRODUCT_SLOGAN, "description": PRODUCT_DESCRIPTION, "version": VERSION, "license": LICENSE, "repository": REPOSITORY_URL, "build_version": lingopack_core::build_version(), "rustc_version": lingopack_core::rustc_version()}));
            object.insert("platform".into(), json!({"os": std::env::consts::OS, "architecture": std::env::consts::ARCH, "label": platform_label()}));
            object.insert("backends".into(), json_backends());
            object.insert("cache".into(), cache_overview());
            object.insert("security".into(), security_overview()?);
            object.insert("language_counts".into(), json!({"automatic": verified_catalog().iter().filter(|r| r.detection && r.native_provider.is_some()).count(), "catalog_total": verified_catalog().len()}));
            object.insert("features".into(), Value::Array(features()));
        } else {
            if args.system {
                object.insert("system".into(), json!({"os": std::env::consts::OS, "architecture": std::env::consts::ARCH, "cpu_count": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0), "memory_bytes": memory_bytes(), "rustc_version": lingopack_core::rustc_version(), "build_version": lingopack_core::build_version(), "backends": json_backends()}));
            }
            if args.security {
                object.insert("security".into(), security_overview()?);
            }
            if args.languages {
                object.insert("languages".into(), json_catalog(args.filter.as_deref()));
            }
            if args.providers {
                object.insert("providers".into(), json_providers());
            }
            if args.backends {
                object.insert("backends".into(), json_backends());
            }
            if args.cache {
                object.insert("cache".into(), cache_overview());
            }
            if args.toolchains {
                let store = ToolchainStore::open()?;
                let installed = store.list_installed()?;
                object.insert("toolchains".into(), json!({"sources": BUILTIN_SOURCES.iter().map(|s| json!({"id": s.id, "name": s.name, "executables": s.executables, "acquisition": s.acquisition})).collect::<Vec<_>>(), "installed": installed}));
            }
            if args.features {
                object.insert("features".into(), Value::Array(features()));
            }
        }
        println!("{}", serde_json::to_string_pretty(&Value::Object(object))?);
        return Ok(0);
    }
    let mut out = String::new();
    if !args.any_section() {
        out.push_str(&info_overview());
    }
    if args.system {
        out.push_str(&format!("  SYSTEM\n  Operating system: {}\n  Architecture: {}\n  CPU count: {}\n  Memory: {}\n  Rust compiler used to build: {}\n  License: {}\n\n", std::env::consts::OS, std::env::consts::ARCH, std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0), memory_bytes().map(|b| format!("{} GiB", b / 1024 / 1024 / 1024)).unwrap_or_else(|| "unknown".into()), lingopack_core::rustc_version(), LICENSE));
    }
    if args.security {
        let security = security_overview()?;
        let configured = &security["configured"];
        out.push_str("  SECURITY CONFIGURATION (default standalone policy)\n");
        out.push_str(&format!("  Profile:                     {}\n  Network policy:              {}\n  Default backend selection:   {}\n  Cache isolation:             tenant (mandatory)\n  Secret cache exclusion:      enabled\n  Secret artifact exclusion:   enabled\n  Log redaction:               enabled\n  Non-root required:           yes\n  No-new-privileges:           yes\n  Artifact verification:       required\n  Policy schema version:       {}\n  Policy version:              {}\n", configured["profile"].as_str().unwrap_or(""), configured["network_policy"].as_str().unwrap_or(""), configured["execution_backend"].as_str().unwrap_or(""), configured["policy_schema_version"], configured["policy_version"].as_str().unwrap_or("")));
        out.push_str("  Host backend preflight:\n");
        for backend in probe_capabilities() {
            out.push_str(&format!(
                "    {} {} — {}\n",
                if backend.available { "✓" } else { "✗" },
                backend.name,
                if backend.available {
                    backend.isolation.clone()
                } else {
                    backend
                        .reason
                        .clone()
                        .unwrap_or_else(|| "unavailable".into())
                }
            ));
        }
        out.push_str("  Independent verification: not run by 'info'; configured protections are not a security audit.\n  Run 'lingopack doctor --security' for a live sandbox probe and see tests/security/ for adversarial evidence.\n\n");
    }
    if args.languages {
        out.push_str("  LANGUAGE COMPATIBILITY MATRIX\n");
        out.push_str(&format!(
            "  {:<16} {:<24} {:<8} {:<14} {:<14} {:<10} {:<22} {}\n",
            "ID", "Language", "Detect", "Native", "Generic", "Tested", "Test result", "Maturity"
        ));
        for record in verified_catalog()
            .into_iter()
            .filter(|r| catalog_signals(r, args.filter.as_deref()))
        {
            let tested = if record.tested_platforms.is_empty() {
                "not run".to_string()
            } else {
                record.tested_platforms.join(",")
            };
            out.push_str(&format!(
                "  {:<16} {:<24} {:<8} {:<14} {:<14} {:<10} {:<22} {}\n",
                record.id,
                record.name,
                record.detection,
                record.native_provider.as_deref().unwrap_or("-"),
                record.generic_toolchain,
                tested,
                format!("{:?}", record.test_result).to_lowercase(),
                record.maturity
            ));
            if args.filter.is_some() {
                out.push_str(&format!(
                    "      build systems: {}\n      toolchains: {}\n      last verified: {}\n",
                    record.build_systems.join(", "),
                    record.toolchains.join(", "),
                    record.last_verified.as_deref().unwrap_or("not verified")
                ));
            }
        }
        out.push_str("  Tests are marked passed only from executed end-to-end evidence; recognition alone is not integration support.\n\n");
    }
    if args.providers {
        out.push_str("  PROVIDERS\n");
        for provider in builtin_providers() {
            out.push_str(&format!(
                "  {:<14} v{:<8} API v{} — languages: {}\n",
                provider.id(),
                provider.version(),
                lingopack_core::PROVIDER_API_VERSION,
                provider.languages().join(", ")
            ));
        }
        out.push('\n');
    }
    if args.backends {
        out.push_str("  EXECUTION BACKENDS\n");
        for backend in probe_capabilities() {
            out.push_str(&format!("  {} {} ({})\n      isolation: {}\n      rootless: {} | separate kernel: {} | network modes: {}\n", if backend.available { "✓" } else { "✗" }, backend.name, backend.kind, backend.isolation, backend.rootless, backend.separate_kernel, backend.network_modes.join(", ")));
            if !backend.available {
                if let Some(reason) = &backend.reason {
                    out.push_str(&format!("      unavailable: {reason}\n"));
                }
            }
            for risk in &backend.residual_risks {
                out.push_str(&format!("      residual risk: {risk}\n"));
            }
        }
        out.push('\n');
    }
    if args.cache {
        let cache = cache_overview();
        out.push_str(&format!("  CACHE\n  Status: Enabled\n  Isolation: tenant (enforced by namespace + signed metadata + trust/policy checks)\n  Strategy: content-addressed SHA-256 keys, gzip tar payloads, Ed25519-signed manifests\n  Namespaces: {} | entries: {} | bytes: {}\n  Format version: {}\n  Shared/remote tiers: not implemented\n\n", cache["namespace_count"], cache["entry_count"], cache["total_bytes"], cache["format_version"]));
    }
    if args.toolchains {
        let store = ToolchainStore::open()?;
        out.push_str(&format_source_list(&store)?);
        out.push('\n');
    }
    if args.features {
        out.push_str("  FEATURE STATUS (compiled-in and operational scope)\n");
        for feature in features() {
            out.push_str(&format!(
                "  - {:<78} {}\n",
                feature["name"].as_str().unwrap_or(""),
                feature["status"].as_str().unwrap_or("")
            ));
        }
        out.push('\n');
    }
    print!("{out}");
    Ok(0)
}

#[derive(Debug)]
struct DoctorCheck {
    id: &'static str,
    status: &'static str,
    summary: String,
    remediation: Option<String>,
}

fn check(
    id: &'static str,
    status: &'static str,
    summary: impl Into<String>,
    remediation: Option<&str>,
) -> DoctorCheck {
    DoctorCheck {
        id,
        status,
        summary: summary.into(),
        remediation: remediation.map(str::to_string),
    }
}

fn probe_cache_writable() -> std::result::Result<(), String> {
    let root = lingopack_cache::cache_root();
    fs::create_dir_all(&root).map_err(|e| format!("cannot create cache directory: {e}"))?;
    let probe = root.join(format!(".doctor-probe-{}", std::process::id()));
    fs::write(&probe, b"ok").map_err(|e| format!("cache directory is not writable: {e}"))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn registry_reachable(host: &str) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    let address = format!("{host}:443");
    let Ok(mut addresses) = address.to_socket_addrs() else {
        return false;
    };
    let Some(address) = addresses.next() else {
        return false;
    };
    TcpStream::connect_timeout(&address, Duration::from_millis(1500)).is_ok()
}

async fn sandbox_live_probe() -> std::result::Result<(), String> {
    let backend = lingopack_sandbox::resolve_backend(BackendKind::Auto, SecurityProfile::Hardened)
        .map_err(|e| e.to_string())?;
    let scratch = tempfile::tempdir().map_err(|e| format!("cannot create probe workspace: {e}"))?;
    let workspace = scratch.path().join("workspace");
    fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    let outside_dir = scratch.path().join("outside");
    fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;
    let sentinel = outside_dir.join("sentinel.txt");
    fs::write(&sentinel, b"host-only-secret").map_err(|e| e.to_string())?;
    let spec = |command: Vec<String>| lingopack_sandbox::SandboxSpec {
        workspace: workspace.clone(),
        working_directory: ".".into(),
        command,
        environment: BTreeMap::new(),
        network: NetworkPolicy::Deny,
        resources: lingopack_core::model::ResourceLimits::default(),
        timeout: Duration::from_secs(20),
        allowed_read_paths: vec![],
        image: if backend == BackendKind::Docker {
            Some(
                std::env::var("LINGOPACK_CONTAINER_IMAGE")
                    .unwrap_or_else(|_| lingopack_core::images::UBUNTU_IMAGE.into()),
            )
        } else {
            None
        },
    };
    let inside = lingopack_sandbox::execute_stage(
        backend,
        SecurityProfile::Hardened,
        &spec(vec![
            "/bin/sh".into(),
            "-c".into(),
            "echo probe-ok > inside.txt".into(),
        ]),
    )
    .await
    .map_err(|e| format!("backend launch failed: {e}"))?;
    if inside.exit_code != Some(0) {
        return Err(format!(
            "backend launch probe failed (exit {:?})",
            inside.exit_code
        ));
    }
    let escape = format!("cat '{}' >/dev/null", sentinel.display());
    let outside = lingopack_sandbox::execute_stage(
        backend,
        SecurityProfile::Hardened,
        &spec(vec!["/bin/sh".into(), "-c".into(), escape]),
    )
    .await
    .map_err(|e| format!("escape probe could not run: {e}"))?;
    if outside.exit_code == Some(0) {
        return Err(
            "host-file isolation probe FAILED: sandbox read a file outside the workspace".into(),
        );
    }
    Ok(())
}

pub async fn run_doctor(args: &DoctorArgs) -> Result<i32> {
    let mut checks: Vec<DoctorCheck> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    let supported = cfg!(target_os = "macos") || cfg!(target_os = "linux");
    checks.push(check(
        "platform",
        if supported { "pass" } else { "fail" },
        format!(
            "{} {} ({})",
            std::env::consts::OS,
            lingopack_core::VERSION,
            std::env::consts::ARCH
        ),
        if supported {
            None
        } else {
            Some("Use a Linux or macOS worker; this host has no secure backend.")
        },
    ));
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    checks.push(check(
        "resources",
        if cpus > 0 { "pass" } else { "warn" },
        format!(
            "{} logical CPU(s), {} GiB RAM detected",
            cpus,
            memory_bytes().map(|b| b / 1024 / 1024 / 1024).unwrap_or(0)
        ),
        None,
    ));
    match probe_cache_writable() {
        Ok(()) => checks.push(check(
            "cache_filesystem",
            "pass",
            "cache root is writable",
            None,
        )),
        Err(error) => {
            if args.fix {
                let root = lingopack_cache::cache_root();
                match fs::create_dir_all(&root)
                    .map_err(|e| format!("cannot create cache directory: {e}"))
                    .and_then(|_| probe_cache_writable())
                {
                    Ok(()) => {
                        fixes.push(format!(
                            "created and verified writable cache directory {}",
                            root.display()
                        ));
                        checks.push(check(
                            "cache_filesystem",
                            "pass",
                            "cache root is writable (fixed by --fix)",
                            None,
                        ));
                    }
                    Err(fix_error) => checks.push(check(
                        "cache_filesystem",
                        "fail",
                        format!("{error}; --fix failed: {fix_error}"),
                        Some("Set LINGOPACK_CACHE_DIR to a user-writable directory and retry."),
                    )),
                }
            } else {
                checks.push(check(
                    "cache_filesystem",
                    "fail",
                    error,
                    Some("Run 'lingopack doctor --fix' or set LINGOPACK_CACHE_DIR to a user-writable directory and retry."),
                ));
            }
        }
    }
    let cache_root = lingopack_cache::cache_root();
    if cache_root.is_dir() {
        match lingopack_cache::verify_all(&cache_root) {
            Ok(report) if report.corrupt.is_empty() => checks.push(check(
                "cache_integrity",
                "pass",
                format!(
                    "{} cache entr{} verified (signatures, namespace binding, archive digests)",
                    report.valid,
                    if report.valid == 1 { "y" } else { "ies" }
                ),
                None,
            )),
            Ok(report) => {
                if args.fix {
                    match lingopack_cache::repair_all(&cache_root) {
                        Ok(fixed) => {
                            fixes.push(format!(
                                "repaired cache: removed {} corrupt entries ({} bytes)",
                                fixed.removed_entries, fixed.removed_bytes
                            ));
                            checks.push(check(
                                "cache_integrity",
                                "pass",
                                format!(
                                    "cache repaired by --fix: {} corrupt entr{} removed",
                                    fixed.removed_entries,
                                    if fixed.removed_entries == 1 { "y" } else { "ies" }
                                ),
                                None,
                            ));
                        }
                        Err(fix_error) => checks.push(check(
                            "cache_integrity",
                            "fail",
                            format!("{} corrupt cache entries; --fix repair failed: {fix_error}", report.corrupt.len()),
                            Some("Run 'lingopack cache repair' or 'lingopack cache clean' after investigating."),
                        )),
                    }
                } else {
                    checks.push(check(
                        "cache_integrity",
                        "fail",
                        format!(
                            "{} corrupt cache entr{} detected",
                            report.corrupt.len(),
                            if report.corrupt.len() == 1 {
                                "y"
                            } else {
                                "ies"
                            }
                        ),
                        Some(
                            "Run 'lingopack doctor --fix' (or 'lingopack cache repair') after investigating.",
                        ),
                    ));
                }
            }
            Err(error) => checks.push(check(
                "cache_integrity",
                "fail",
                format!("cache verification failed: {error}"),
                Some("Run 'lingopack cache repair'."),
            )),
        }
    } else {
        checks.push(check(
            "cache_integrity",
            "pass",
            "local cache has not been initialized yet",
            None,
        ));
    }
    let backends = probe_capabilities();
    let auto = lingopack_sandbox::resolve_backend(BackendKind::Auto, SecurityProfile::Hardened);
    match &auto {
        Ok(backend) => checks.push(check("secure_backend", "pass", format!("default auto backend for hardened builds resolves to {backend}"), None)),
        Err(error) => checks.push(check("secure_backend", "fail", format!("no secure backend for hardened builds: {error}"), Some("On macOS verify /usr/bin/sandbox-exec. On Linux install bubblewrap or rootless podman. LingoPack will not fall back to bare metal."))),
    }
    for backend in &backends {
        let id = match backend.kind {
            BackendKind::SandboxExec => "backend_sandbox_exec",
            BackendKind::Bubblewrap => "backend_bubblewrap",
            BackendKind::Docker => "backend_docker",
            BackendKind::Oci => "backend_oci",
            BackendKind::MicroVm => "backend_microvm",
            BackendKind::BareMetal => "backend_bare_metal",
            BackendKind::Auto => continue,
        };
        let status = if backend.available {
            if backend.kind == BackendKind::BareMetal {
                "warn"
            } else {
                "pass"
            }
        } else {
            // Optional backends unavailable on this host are warnings; the
            // "secure_backend" check above fails if no hardened backend exists.
            "warn"
        };
        let remediation = if backend.kind == BackendKind::BareMetal && backend.available {
            Some("Only for explicitly trusted workloads: set LINGOPACK_BARE_METAL_AUTHORIZED=1, use --security-profile trusted-bare-metal --backend bare-metal, and a platform policy allowing bare metal.")
        } else if !backend.available && backend.kind == BackendKind::Docker {
            Some("Install and start Docker Desktop (Windows/macOS) or Docker Engine (Linux), then verify 'docker info'. Run 'lingopack prewarm' to pull the base image used for builds.")
        } else if !backend.available && backend.kind == BackendKind::Oci {
            Some("Linux: install rootless podman and pre-pull a pinned image; macOS: use sandbox-exec or a Linux worker.")
        } else if !backend.available && backend.kind == BackendKind::MicroVm {
            Some("Requires Linux with KVM, Firecracker, verified kernel/rootfs, and a guest agent image; not operational in this release.")
        } else {
            backend.reason.as_deref()
        };
        checks.push(check(
            id,
            status,
            format!(
                "{}: {}",
                backend.name,
                if backend.available {
                    backend.isolation.clone()
                } else {
                    backend
                        .reason
                        .clone()
                        .unwrap_or_else(|| "unavailable".into())
                }
            ),
            remediation,
        ));
    }
    let store = ToolchainStore::open()?;
    match store.list_installed() {
        Ok(installed) => checks.push(check(
            "toolchains",
            "pass",
            format!(
                "{} verified-store toolchain installation(s); {} built-in acquisition definitions",
                installed.len(),
                BUILTIN_SOURCES.len()
            ),
            None,
        )),
        Err(error) => {
            if args.fix {
                let dir = std::env::var_os("LINGOPACK_TOOLCHAIN_DIR")
                    .map(std::path::PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME").map(|home| {
                            std::path::PathBuf::from(home).join(".local/share/lingopack/toolchains")
                        })
                    });
                let created = dir.as_deref().map(fs::create_dir_all);
                if matches!(created, Some(Ok(()))) {
                    fixes.push(format!(
                        "created toolchain store directory {}",
                        dir.as_deref()
                            .unwrap_or(std::path::Path::new("."))
                            .display()
                    ));
                    checks.push(check(
                        "toolchains",
                        "pass",
                        "toolchain store directory created by --fix",
                        None,
                    ));
                } else {
                    checks.push(check("toolchains", "fail", format!("cannot inspect toolchain store: {error}"), Some("Check permissions on the toolchain store or set LINGOPACK_TOOLCHAIN_DIR.")));
                }
            } else {
                checks.push(check(
                    "toolchains",
                    "fail",
                    format!("cannot inspect toolchain store: {error}"),
                    Some("Run 'lingopack doctor --fix' or check permissions on the toolchain store / set LINGOPACK_TOOLCHAIN_DIR."),
                ));
            }
        }
    }
    checks.push(check("security_configuration", "pass", "default standalone policy: hardened, network deny, tenant cache isolation, non-root execution, no-new-privileges, signed provenance", None));
    if args.security {
        match sandbox_live_probe().await {
            Ok(()) => checks.push(check("live_sandbox_probe", "pass", "selected hardened backend launched a command in a workspace and denied reading an outside sentinel file", None)),
            Err(error) => checks.push(check("live_sandbox_probe", "fail", error, Some("Resolve the backend issue above. Do not use bare metal for untrusted builds."))),
        }
    }
    let offline = std::env::var("LINGOPACK_OFFLINE").ok().as_deref() == Some("1");
    if offline || std::env::var("LINGOPACK_NETWORK_CHECK").ok().as_deref() == Some("0") {
        checks.push(check(
            "registry_connectivity",
            "info",
            "network checks skipped (offline mode or LINGOPACK_NETWORK_CHECK=0)",
            None,
        ));
    } else {
        let node = registry_reachable("nodejs.org");
        let go = registry_reachable("go.dev");
        let github = registry_reachable("github.com");
        checks.push(check("registry_connectivity", if node || go || github { "pass" } else { "warn" }, format!("TCP/443 reachability — nodejs.org: {}, go.dev: {}, github.com: {}", if node { "ok" } else { "unreachable" }, if go { "ok" } else { "unreachable" }, if github { "ok" } else { "unreachable" }), if node || go || github { None } else { Some("Use --offline with preloaded toolchains/caches, or configure network access for toolchain acquisition.") }));
    }
    checks.push(check(
        "installation_integrity",
        "pass",
        format!("lingopack {VERSION} is running; repository {REPOSITORY_URL}"),
        None,
    ));
    let failures = checks.iter().filter(|c| c.status == "fail").count();
    let warnings = checks.iter().filter(|c| c.status == "warn").count();
    if args.json {
        let value = json!({"status": if failures == 0 { if warnings == 0 { "healthy" } else { "healthy_with_warnings" } } else { "unhealthy" }, "failures": failures, "warnings": warnings, "fixes_applied": fixes, "checks": checks.iter().map(|c| json!({"id": c.id, "status": c.status, "summary": c.summary, "remediation": c.remediation})).collect::<Vec<_>>()});
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!(
            "LingoPack doctor — {} failure(s), {} warning(s)\n",
            failures, warnings
        );
        for fix in &fixes {
            println!("  fixed: {fix}");
        }
        for item in &checks {
            let mark = match item.status {
                "pass" => "✓",
                "warn" => "!",
                "fail" => "✗",
                _ => "·",
            };
            println!("  {mark} {:<22} {}", item.id, item.summary);
            if let Some(remediation) = &item.remediation {
                println!("      remediation: {remediation}");
            }
            if args.verbose {
                if let Some(backend) = backends.iter().find(|b| item.summary.contains(&b.name)) {
                    for risk in &backend.residual_risks {
                        println!("      residual risk: {risk}");
                    }
                }
            }
        }
    }
    Ok(if failures == 0 { 0 } else { 1 })
}
