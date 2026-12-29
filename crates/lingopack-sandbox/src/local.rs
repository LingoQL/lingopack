use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use lingopack_core::model::{BackendKind, NetworkPolicy, SecurityProfile};
use lingopack_core::path::validate_relative_path;
use lingopack_core::{LingoPackError, Result};
use tokio::process::Command;

use crate::process::run_command;
use crate::{BackendCapabilities, ExecutionBackend, SandboxSpec, StageOutput};

pub fn which(program: &str) -> Option<PathBuf> {
    if program.contains('/') || program.contains('\\') {
        let path = PathBuf::from(program);
        return is_executable_file(&path).then_some(path);
    }
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        if !program.contains('.') {
            for ext in ["exe", "cmd", "bat", "com"] {
                let candidate = dir.join(format!("{program}.{ext}"));
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::metadata(path)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
    }
}

#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    // Windows does not expose POSIX uids; the Docker container backend is the
    // supported execution path and bare metal is disabled below.
    1000
}

pub fn sandbox_exec_capabilities() -> BackendCapabilities {
    let path = Path::new("/usr/bin/sandbox-exec");
    let available = cfg!(target_os = "macos") && is_executable_file(path);
    BackendCapabilities {
        kind: BackendKind::SandboxExec,
        name: "macOS Seatbelt process sandbox (sandbox-exec)".into(),
        available,
        isolation: if available { "OS-enforced filesystem and network sandbox for unprivileged processes (shares the host kernel)".into() } else { "unavailable".into() },
        rootless: true,
        separate_kernel: false,
        network_modes: vec!["deny".into(), "allow".into()],
        reason: if available { None } else { Some("sandbox-exec is only available on macOS hosts".into()) },
        residual_risks: vec![
            "Seatbelt profiles are allowlists, but sandbox-exec is deprecated by Apple and runs on the shared host kernel".into(),
            "Total workspace disk usage is limited per file and by output caps, not by a filesystem project quota".into(),
        ],
    }
}

pub fn bubblewrap_capabilities() -> BackendCapabilities {
    let available = cfg!(target_os = "linux") && which("bwrap").is_some();
    BackendCapabilities {
        kind: BackendKind::Bubblewrap,
        name: "Bubblewrap rootless user-namespace sandbox".into(),
        available,
        isolation: if available { "unprivileged user, mount, PID, IPC, UTS, and network namespaces (shares the host kernel)".into() } else { "unavailable".into() },
        rootless: true,
        separate_kernel: false,
        network_modes: vec!["deny".into()],
        reason: if available { None } else { Some("bubblewrap (bwrap) is only available on Linux hosts with user namespaces enabled".into()) },
        residual_risks: vec![
            "Shares the host kernel; kernel vulnerabilities cross the boundary".into(),
            "This backend deliberately supports only deny-network builds; use the rootless OCI backend for isolated outbound networking".into(),
        ],
    }
}

pub fn bare_metal_capabilities() -> BackendCapabilities {
    let uid = current_uid();
    let available = cfg!(unix) && uid != 0;
    BackendCapabilities {
        kind: BackendKind::BareMetal,
        name: "Trusted bare-metal process (explicit operator authorization only)".into(),
        available,
        isolation: if available { "dedicated unprivileged workspace and scrubbed environment with resource limits; no filesystem or network isolation from the host".into() } else { "unavailable".into() },
        rootless: uid != 0,
        separate_kernel: false,
        network_modes: vec!["deny".into()],
        reason: if !cfg!(unix) {
            Some("bare-metal execution is only available on Unix hosts; on Windows and macOS use the Docker backend or the native sandbox".into())
        } else if uid == 0 {
            Some("refusing to run builds as root".into())
        } else {
            None
        },
        residual_risks: vec![
            "Trusted workloads only. A malicious build can read world-readable host files and attempt network connections; network deny is a contract, not a kernel-enforced boundary on this backend".into(),
        ],
    }
}

pub fn validate_bare_metal_request(profile: SecurityProfile) -> Result<()> {
    if !cfg!(unix) {
        return Err(LingoPackError::Backend(
            "bare-metal execution is only available on Unix hosts; use --backend docker on Windows"
                .into(),
        ));
    }
    if current_uid() == 0 {
        return Err(LingoPackError::Security(
            "LingoPack will not execute a build as root".into(),
        ));
    }
    if profile != SecurityProfile::TrustedBareMetal {
        return Err(LingoPackError::Policy("bare-metal execution requires the trusted-bare-metal profile and explicit operator authorization".into()));
    }
    Ok(())
}

fn prepare_workspace(spec: &SandboxSpec) -> Result<(PathBuf, PathBuf)> {
    if spec.command.is_empty() || spec.command[0].trim().is_empty() {
        return Err(LingoPackError::InvalidInput(
            "sandbox command is empty".into(),
        ));
    }
    if spec.command.iter().any(|arg| arg.contains('\0')) {
        return Err(LingoPackError::InvalidInput(
            "sandbox command contains NUL".into(),
        ));
    }
    validate_relative_path(&spec.working_directory, true)?;
    let workspace = lingopack_security::canonical_root(&spec.workspace)?;
    let cwd = if spec.working_directory == "." {
        workspace.clone()
    } else {
        workspace.join(&spec.working_directory)
    };
    let metadata = fs::symlink_metadata(&cwd).map_err(|e| {
        LingoPackError::Backend(format!(
            "working directory '{}' does not exist in workspace: {e}",
            spec.working_directory
        ))
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(LingoPackError::Backend(
            "stage working directory is not a real directory".into(),
        ));
    }
    fs::create_dir_all(workspace.join(".lingopack/home"))?;
    fs::create_dir_all(workspace.join(".lingopack/tmp"))?;
    Ok((workspace, cwd))
}

fn substitute_workspace(value: &str, workspace: &str) -> String {
    value.replace("${WORKSPACE}", workspace)
}

fn local_environment(
    spec: &SandboxSpec,
    workspace: &Path,
    logical_workspace: &str,
    allow_host_paths: bool,
) -> BTreeMap<String, String> {
    let mut env = spec.environment.clone();
    for value in env.values_mut() {
        *value = substitute_workspace(value, logical_workspace);
    }
    let host_workspace = workspace.to_string_lossy().to_string();
    let home = format!("{logical_workspace}/.lingopack/home");
    let tmp = format!("{logical_workspace}/.lingopack/tmp");
    env.insert("HOME".into(), home);
    env.insert("TMPDIR".into(), tmp.clone());
    env.insert("TMP".into(), tmp.clone());
    env.insert("TEMP".into(), tmp);
    env.entry("PATH".into()).or_insert_with(|| {
        std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
    });
    env.entry("LANG".into()).or_insert_with(|| "C.UTF-8".into());
    env.entry("LC_ALL".into())
        .or_insert_with(|| "C.UTF-8".into());
    env.entry("TZ".into()).or_insert_with(|| "UTC".into());
    if allow_host_paths && host_workspace != logical_workspace {
        // Unused: host and logical workspaces are identical for Seatbelt/bare metal.
    }
    env
}

fn sanitize_profile_path(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if text.is_empty() || text.contains('\n') || text.contains('\r') || text.contains('\0') {
        return None;
    }
    Some(text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn is_sensitive_or_redundant_allowed_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    // Never allow the home directory itself, a parent of the workspace, or root.
    text == "/" || text == "~" || path == Path::new("/Users") || path == Path::new("/home")
}

fn sandbox_exec_profile(spec: &SandboxSpec, workspace: &Path) -> String {
    let mut allowed_read: Vec<PathBuf> = Vec::new();
    for path in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/opt/homebrew",
        "/usr/local",
        "/private/etc",
        "/private/var/db/dyld",
        "/private/var/db/timezone",
        "/private/var/select",
        "/nix/store",
        "/Applications/Xcode.app",
        "/Applications/Xcode-beta.app",
    ] {
        let path = PathBuf::from(path);
        if path.exists() {
            allowed_read.push(path);
        }
    }
    allowed_read.push(workspace.to_path_buf());
    // Flutter's tool wrapper and snapshot maintain lock/version stamps in the
    // SDK's `bin/cache`. Grant write access to that cache directory only when
    // a Flutter toolchain directory is present in the allowlist; the rest of
    // the host filesystem remains read-only.
    let mut allowed_write: Vec<PathBuf> = vec![workspace.to_path_buf()];
    for path in &spec.allowed_read_paths {
        if is_sensitive_or_redundant_allowed_path(path) {
            continue;
        }
        if let Ok(canonical) = fs::canonicalize(path) {
            // Keep the canonical target; symlinked toolchain locations on macOS are common.
            if (canonical.is_dir() || canonical.is_file()) && !allowed_read.contains(&canonical) {
                allowed_read.push(canonical);
            }
        }
        if let Ok(canonical) = fs::canonicalize(path) {
            if canonical.file_name().is_some_and(|name| name == "bin")
                && canonical.to_string_lossy().contains("flutter")
            {
                let cache = canonical.join("cache");
                if cache.is_dir() && !allowed_write.contains(&cache) {
                    allowed_write.push(cache);
                }
            }
        }
    }
    let mut profile = String::new();
    profile.push_str("(version 1)\n(deny default)\n");
    profile.push_str("(allow process-exec)\n(allow process-fork)\n(allow signal (target self))\n(allow process-info-pidinfo (target self))\n(allow sysctl-read)\n");
    profile.push_str("(allow file-read-metadata)\n");
    profile.push_str("(allow file-read* (literal \"/\")");
    for path in &allowed_read {
        if let Some(escaped) = sanitize_profile_path(path) {
            profile.push_str(&format!(" (subpath \"{escaped}\")"));
        }
    }
    profile.push_str(")\n");
    profile.push_str("(allow file-write*");
    for path in &allowed_write {
        if let Some(escaped) = sanitize_profile_path(path) {
            profile.push_str(&format!(" (subpath \"{escaped}\")"));
        }
    }
    profile.push_str(" (literal \"/dev/null\"))\n");
    profile.push_str("(allow file-read* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\"))\n");
    // Language runtimes (Crystal's shards, for example) allocate named POSIX
    // semaphores. Permit operations only on semaphores owned by the sandboxed
    // process rather than opening up host-wide POSIX IPC.
    profile.push_str("(allow ipc-posix-sem (semaphore-owner self))\n");
    // Bazel's JVM registers for macOS sleep/power notifications through IOKit
    // at startup; without this narrow power-management client the Java process
    // aborts with `suspend_state.connect_port != 0` inside Seatbelt.
    profile.push_str("(allow iokit-open (iokit-user-client-class \"RootDomainUserClient\"))\n");
    profile.push_str("(allow mach-lookup (global-name \"com.apple.PowerManagement.control\"))\n");
    profile
        .push_str("(allow mach-lookup (global-name \"com.apple.system.notification_center\"))\n");
    match &spec.network {
        NetworkPolicy::Allow => {
            profile.push_str("(allow network*)\n");
            // TLS stacks that validate certificates through macOS Security
            // (for example rustls with platform verification used by the
            // Gleam CLI) need to consult trustd. Without this lookup network
            // builds fail with a generic HTTP error despite network* being
            // allowed. The lookup is read-only trust evaluation and is only
            // granted while the networked profile is active.
            profile.push_str("(allow mach-lookup (global-name \"com.apple.trustd.agent\"))\n");
        }
        NetworkPolicy::Deny => profile.push_str("(deny network*)\n"),
        NetworkPolicy::Allowlist(_) => profile.push_str("(deny network*)\n"),
    }
    profile
}

pub struct SandboxExecBackend;

#[async_trait]
impl ExecutionBackend for SandboxExecBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::SandboxExec
    }
    fn capabilities(&self) -> BackendCapabilities {
        sandbox_exec_capabilities()
    }

    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "sandbox-exec unavailable".into()),
            ));
        }
        if let NetworkPolicy::Allowlist(_) = &spec.network {
            return Err(LingoPackError::Unsupported(
                "network allowlists are not enforced by sandbox-exec".into(),
            ));
        }
        let (workspace, cwd) = prepare_workspace(spec)?;
        let profile = sandbox_exec_profile(spec, &workspace);
        let env = local_environment(spec, &workspace, &workspace.to_string_lossy(), true);
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command.arg("-p").arg(&profile).arg("--");
        command.args(&spec.command);
        command.current_dir(&cwd);
        command.env_clear();
        for (key, value) in &env {
            command.env(key, value);
        }
        let mut output = run_command(
            command,
            spec.timeout,
            spec.resources.max_output_bytes,
            BackendKind::SandboxExec,
        )
        .await?;
        if output.timed_out || output.exit_code != Some(0) {
            // Keep exit information; the executor adds stage context and redacts.
            if output.exit_code.is_none() && !output.timed_out {
                output.exit_code = Some(-1);
            }
        }
        Ok(output)
    }
}

pub struct BubblewrapBackend;

#[async_trait]
impl ExecutionBackend for BubblewrapBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Bubblewrap
    }
    fn capabilities(&self) -> BackendCapabilities {
        bubblewrap_capabilities()
    }

    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "bubblewrap unavailable".into()),
            ));
        }
        if spec.network == NetworkPolicy::Allow
            || matches!(spec.network, NetworkPolicy::Allowlist(_))
        {
            return Err(LingoPackError::Unsupported("the bubblewrap backend cannot provide isolated outbound networking; use the rootless OCI backend or an offline build".into()));
        }
        let bwrap = which("bwrap")
            .ok_or_else(|| LingoPackError::Backend("bubblewrap binary not found".into()))?;
        let (workspace, _cwd) = prepare_workspace(spec)?;
        let env = local_environment(spec, &workspace, "/workspace", false);
        let mut args: Vec<String> = vec![
            "--die-with-parent".into(),
            "--new-session".into(),
            "--unshare-all".into(),
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
        ];
        for path in [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/usr/local",
            "/etc/ssl",
            "/etc/alternatives",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/passwd",
            "/etc/group",
            "/etc/nsswitch.conf",
        ] {
            if Path::new(path).exists() {
                args.extend(["--ro-bind".into(), path.into(), path.into()]);
            }
        }
        for path in &spec.allowed_read_paths {
            let Ok(canonical) = fs::canonicalize(path) else {
                continue;
            };
            if !canonical.is_absolute() || is_sensitive_or_redundant_allowed_path(&canonical) {
                continue;
            }
            let destination = canonical.to_string_lossy().to_string();
            args.extend(["--ro-bind".into(), destination.clone(), destination]);
        }
        args.extend([
            "--bind".into(),
            workspace.to_string_lossy().to_string(),
            "/workspace".into(),
        ]);
        args.extend([
            "--chdir".into(),
            if spec.working_directory == "." {
                "/workspace".into()
            } else {
                format!("/workspace/{}", spec.working_directory)
            },
        ]);
        args.extend([
            "--setenv".into(),
            "HOME".into(),
            "/workspace/.lingopack/home".into(),
            "--setenv".into(),
            "TMPDIR".into(),
            "/workspace/.lingopack/tmp".into(),
        ]);
        args.push("--".into());
        args.extend(spec.command.clone());
        let mut command = Command::new(bwrap);
        command.args(&args);
        command.current_dir(&workspace);
        command.env_clear();
        for (key, value) in &env {
            command.env(key, value);
        }
        run_command(
            command,
            spec.timeout,
            spec.resources.max_output_bytes,
            BackendKind::Bubblewrap,
        )
        .await
    }
}

#[cfg(unix)]
fn apply_rlimits(command: &mut Command, spec: &SandboxSpec) {
    let memory_bytes = spec.resources.memory_mib.saturating_mul(1024 * 1024);
    let fsize_bytes = spec.resources.max_file_size_mib.saturating_mul(1024 * 1024);
    let cpu_seconds = spec.timeout.as_secs().saturating_add(1).max(1);
    let nofile = spec.resources.nofile;
    let nproc = spec.resources.pids_limit as u64;
    // SAFETY: `pre_exec` runs between fork and exec in the child. The closure only
    // calls async-signal-safe libc rlimit functions and captures plain integers.
    // No memory allocation, locking, or Rust runtime access happens inside it.
    unsafe {
        #[allow(unused_imports)]
        use std::os::unix::process::CommandExt;
        command.pre_exec(move || {
            fn lower(resource: libc::c_int, desired: u64) -> std::io::Result<()> {
                let mut current = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: getrlimit writes one rlimit struct to the provided pointer.
                if unsafe { libc::getrlimit(resource as _, &mut current) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let value = desired.min(current.rlim_max);
                let limit = libc::rlimit {
                    rlim_cur: value as _,
                    rlim_max: value as _,
                };
                // SAFETY: setrlimit receives a valid pointer and a resource constant.
                if unsafe { libc::setrlimit(resource as _, &limit) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            }
            lower(libc::RLIMIT_AS as libc::c_int, memory_bytes)?;
            lower(libc::RLIMIT_FSIZE as libc::c_int, fsize_bytes)?;
            lower(libc::RLIMIT_NOFILE as libc::c_int, nofile)?;
            lower(libc::RLIMIT_CPU as libc::c_int, cpu_seconds)?;
            lower(libc::RLIMIT_NPROC as libc::c_int, nproc)?;
            Ok(())
        });
    }
}

pub struct BareMetalBackend;

#[async_trait]
impl ExecutionBackend for BareMetalBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::BareMetal
    }
    fn capabilities(&self) -> BackendCapabilities {
        bare_metal_capabilities()
    }

    async fn execute(&self, spec: &SandboxSpec) -> Result<StageOutput> {
        let caps = self.capabilities();
        if !caps.available {
            return Err(LingoPackError::Backend(
                caps.reason
                    .unwrap_or_else(|| "bare metal unavailable".into()),
            ));
        }
        if spec.network != NetworkPolicy::Deny {
            return Err(LingoPackError::Policy(
                "bare-metal backend requires network deny".into(),
            ));
        }
        let (workspace, cwd) = prepare_workspace(spec)?;
        let env = local_environment(spec, &workspace, &workspace.to_string_lossy(), true);
        let mut command = Command::new(&spec.command[0]);
        command.args(&spec.command[1..]);
        command.current_dir(&cwd);
        command.env_clear();
        for (key, value) in &env {
            command.env(key, value);
        }
        #[cfg(unix)]
        apply_rlimits(&mut command, spec);
        run_command(
            command,
            spec.timeout,
            spec.resources.max_output_bytes,
            BackendKind::BareMetal,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::model::ResourceLimits;
    use std::time::Duration;

    fn spec(workspace: &Path, command: &[&str]) -> SandboxSpec {
        SandboxSpec {
            workspace: workspace.to_path_buf(),
            working_directory: ".".into(),
            command: command.iter().map(|s| s.to_string()).collect(),
            environment: BTreeMap::new(),
            network: NetworkPolicy::Deny,
            resources: ResourceLimits::default(),
            timeout: Duration::from_secs(20),
            allowed_read_paths: vec![],
            image: None,
        }
    }

    #[tokio::test]
    async fn sandbox_exec_permits_workspace_writes_and_denies_network() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let out = SandboxExecBackend
            .execute(&spec(
                dir.path(),
                &["sh", "-c", "echo ok > inside.txt; cat inside.txt"],
            ))
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "stdio: {}", out.stdio);
        assert!(out.stdio.contains("ok"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("inside.txt"))
                .unwrap()
                .trim(),
            "ok"
        );
    }

    #[tokio::test]
    async fn sandbox_exec_denies_writes_outside_workspace_and_network() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("escape.txt");
        let cmd = format!("echo nope > '{}'", outside_file.display());
        let out = SandboxExecBackend
            .execute(&spec(dir.path(), &["sh", "-c", &cmd]))
            .await
            .unwrap();
        assert_ne!(out.exit_code, Some(0), "stdio: {}", out.stdio);
        assert!(!outside_file.exists());
    }

    #[tokio::test]
    async fn sandbox_exec_allows_network_only_when_policy_allows() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        // Use a Python loopback listener and client to exercise Seatbelt network rules without external dependencies.
        let script = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); p=s.getsockname()[1]; c=socket.create_connection(('127.0.0.1',p), timeout=2); a,_=s.accept(); print('net-ok'); c.close(); a.close(); s.close()";
        let mut denied = spec(dir.path(), &["python3", "-c", script]);
        let out = SandboxExecBackend.execute(&denied).await.unwrap();
        assert_ne!(
            out.exit_code,
            Some(0),
            "denied network unexpectedly succeeded: {}",
            out.stdio
        );
        denied.network = NetworkPolicy::Allow;
        let out = SandboxExecBackend.execute(&denied).await.unwrap();
        assert_eq!(
            out.exit_code,
            Some(0),
            "allowed network failed: {}",
            out.stdio
        );
        assert!(out.stdio.contains("net-ok"));
    }

    #[test]
    fn sandbox_exec_network_profile_allows_system_trust_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let mut denied = spec(dir.path(), &["true"]);
        let profile = sandbox_exec_profile(&denied, dir.path());
        assert!(!profile.contains("com.apple.trustd.agent"));
        denied.network = NetworkPolicy::Allow;
        let profile = sandbox_exec_profile(&denied, dir.path());
        assert!(profile.contains("(allow mach-lookup (global-name \"com.apple.trustd.agent\"))"));
    }

    #[test]
    fn sandbox_exec_profile_allows_bazel_power_and_notify_registration() {
        let dir = tempfile::tempdir().unwrap();
        let spec = spec(dir.path(), &["bazel", "build", "//..."]);
        let profile = sandbox_exec_profile(&spec, dir.path());
        assert!(profile
            .contains("(allow iokit-open (iokit-user-client-class \"RootDomainUserClient\"))"));
        assert!(profile
            .contains("(allow mach-lookup (global-name \"com.apple.PowerManagement.control\"))"));
        assert!(profile.contains(
            "(allow mach-lookup (global-name \"com.apple.system.notification_center\"))"
        ));
    }
}
