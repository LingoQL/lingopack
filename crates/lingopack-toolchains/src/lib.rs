//! Verified toolchain discovery, isolated acquisition, and execution resolution.
//!
//! Downloads always come from approved HTTPS endpoints, are checked against a
//! declared or registry-published SHA-256 digest, and are extracted with the
//! fail-closed archive extractor. No install scripts are executed.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

use fs2::FileExt;
use lingopack_core::digest::{Digest, DigestWriter};
use lingopack_core::model::ToolchainKind;
use lingopack_core::{LingoPackError, Result, VERSION};
use lingopack_ir::ToolchainRef;
use lingopack_security::{extract_tar_gz, ExtractionLimits};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};

#[derive(Clone, Debug)]
pub struct BuiltinSource {
    pub id: &'static str,
    pub name: &'static str,
    pub executables: &'static [&'static str],
    pub acquisition: &'static str,
}

pub const BUILTIN_SOURCES: &[BuiltinSource] = &[
    BuiltinSource {
        id: "node",
        name: "Node.js",
        executables: &["node", "npm"],
        acquisition: "verified download from nodejs.org",
    },
    BuiltinSource {
        id: "go",
        name: "Go",
        executables: &["go"],
        acquisition: "verified download from go.dev",
    },
    BuiltinSource {
        id: "bun",
        name: "Bun",
        executables: &["bun"],
        acquisition: "system, verified bundle, or future verified download",
    },
    BuiltinSource {
        id: "deno",
        name: "Deno",
        executables: &["deno"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "python",
        name: "Python",
        executables: &["python3"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "rust",
        name: "Rust",
        executables: &["cargo", "rustc"],
        acquisition: "system rustup or verified bundle",
    },
    BuiltinSource {
        id: "java",
        name: "Java",
        executables: &["java", "javac", "jar"],
        acquisition: "system JDK or verified bundle",
    },
    BuiltinSource {
        id: "kotlin",
        name: "Kotlin",
        executables: &["kotlinc"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "scala",
        name: "Scala",
        executables: &["scalac", "scala"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "dotnet",
        name: ".NET SDK",
        executables: &["dotnet"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "php",
        name: "PHP",
        executables: &["php"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "ruby",
        name: "Ruby",
        executables: &["ruby"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "elixir",
        name: "Elixir",
        executables: &["elixir", "mix"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "gleam",
        name: "Gleam",
        executables: &["gleam"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "haskell",
        name: "GHC/Cabal",
        executables: &["ghc", "cabal"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "zig",
        name: "Zig",
        executables: &["zig"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "dart",
        name: "Dart",
        executables: &["dart"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "flutter",
        name: "Flutter",
        executables: &["flutter"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "swift",
        name: "Swift",
        executables: &["swift", "swiftc"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "crystal",
        name: "Crystal",
        executables: &["crystal", "shards"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "cobc",
        name: "GnuCOBOL",
        executables: &["cobc"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "fortran",
        name: "Fortran",
        executables: &["gfortran"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "lua",
        name: "Lua",
        executables: &["lua", "luac"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "perl",
        name: "Perl",
        executables: &["perl"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "tcl",
        name: "Tcl",
        executables: &["tclsh"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "powershell",
        name: "PowerShell",
        executables: &["pwsh"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "clojure",
        name: "Clojure",
        executables: &["clojure"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "cc",
        name: "C compiler",
        executables: &["cc"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "make",
        name: "Make",
        executables: &["make"],
        acquisition: "system or verified bundle",
    },
    BuiltinSource {
        id: "cmake",
        name: "CMake",
        executables: &["cmake"],
        acquisition: "system or verified bundle",
    },
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledToolchain {
    pub id: String,
    pub version: String,
    pub path: PathBuf,
    pub executables: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    Installed {
        id: String,
        version: String,
        path: PathBuf,
        archive_sha256: Digest,
    },
    AlreadyInstalled {
        id: String,
        version: String,
        path: PathBuf,
    },
}

#[derive(Clone, Debug)]
pub struct ResolvedExecutable {
    pub name: String,
    pub path: PathBuf,
    pub sha256: Digest,
    pub version_output: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ResolvedToolchain {
    pub id: String,
    pub version: String,
    pub source: String,
    pub directories: Vec<PathBuf>,
    pub executables: Vec<ResolvedExecutable>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolchainEvidence {
    pub id: String,
    pub version: String,
    pub fingerprint: String,
    pub executables: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ToolchainResolution {
    pub toolchains: Vec<ResolvedToolchain>,
    pub path_prefix: Vec<PathBuf>,
    pub fingerprint: String,
    pub evidence: Vec<ToolchainEvidence>,
}

#[derive(Clone, Debug)]
pub struct ToolchainStore {
    root: PathBuf,
    offline: bool,
}

impl ToolchainStore {
    pub fn default_root() -> PathBuf {
        if let Some(dir) = std::env::var_os("LINGOPACK_TOOLCHAIN_DIR") {
            return PathBuf::from(dir);
        }
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("lingopack/toolchains");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share/lingopack/toolchains");
        }
        std::env::temp_dir().join("lingopack-toolchains")
    }

    pub fn open() -> Result<Self> {
        Self::with_root(Self::default_root())
    }
    pub fn with_root(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            offline: std::env::var("LINGOPACK_OFFLINE").ok().as_deref() == Some("1"),
        })
    }
    pub fn offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn list_installed(&self) -> Result<Vec<InstalledToolchain>> {
        let mut out = Vec::new();
        if !self.root.is_dir() {
            return Ok(out);
        }
        for id_entry in fs::read_dir(&self.root)? {
            let id_entry = id_entry?;
            if !id_entry.file_type()?.is_dir() {
                continue;
            }
            let id = id_entry.file_name().to_string_lossy().to_string();
            if id.starts_with('.') {
                continue;
            }
            for version_entry in fs::read_dir(id_entry.path())? {
                let version_entry = version_entry?;
                if !version_entry.file_type()?.is_dir() {
                    continue;
                }
                let version = version_entry.file_name().to_string_lossy().to_string();
                if version.starts_with('.') {
                    continue;
                }
                let path = version_entry.path();
                let mut executables = Vec::new();
                for sub in ["bin", ""] {
                    let dir = if sub.is_empty() {
                        path.clone()
                    } else {
                        path.join(sub)
                    };
                    if let Ok(entries) = fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            if entry
                                .file_type()
                                .map(|t| t.is_file() || t.is_symlink())
                                .unwrap_or(false)
                            {
                                executables.push(entry.file_name().to_string_lossy().to_string());
                            }
                        }
                    }
                }
                executables.sort();
                executables.dedup();
                out.push(InstalledToolchain {
                    id: id.clone(),
                    version,
                    path,
                    executables,
                });
            }
        }
        out.sort_by(|a, b| {
            a.id.cmp(&b.id)
                .then_with(|| version_cmp(&a.version, &b.version))
        });
        Ok(out)
    }

    fn lock(&self) -> Result<File> {
        fs::create_dir_all(&self.root)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.root.join(".install.lock"))?;
        FileExt::lock_exclusive(&file)
            .map_err(|e| LingoPackError::Toolchain(format!("cannot lock toolchain store: {e}")))?;
        Ok(file)
    }

    fn install_dir(&self, id: &str, version: &str) -> PathBuf {
        self.root.join(id).join(version)
    }

    fn find_installed(&self, id: &str, version_prefix: &str) -> Option<(String, PathBuf)> {
        let mut versions: Vec<String> = Vec::new();
        if let Ok(entries) = fs::read_dir(self.root.join(id)) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let version = entry.file_name().to_string_lossy().to_string();
                    if version_prefix.is_empty()
                        || version == version_prefix
                        || version.starts_with(&format!("{version_prefix}."))
                        || version.starts_with(version_prefix)
                    {
                        versions.push(version);
                    }
                }
            }
        }
        versions.sort_by(|a, b| version_cmp(a, b));
        let best = versions.pop()?;
        Some((best.clone(), self.install_dir(id, &best)))
    }

    /// Install a builtin toolchain from an approved source. Node.js and Go have
    /// live verified-download resolvers in this release.
    pub fn install(&self, id: &str, version_req: &str) -> Result<InstallOutcome> {
        if self.offline {
            return Err(LingoPackError::Toolchain(
                "offline mode forbids toolchain downloads".into(),
            ));
        }
        match id {
            "node" => self.install_node(version_req),
            "go" => self.install_go(version_req),
            _ => Err(LingoPackError::Toolchain(format!("no verified acquisition source is implemented for toolchain '{id}'; use the system toolchain, provide toolchain.id with a verified archive bundle in lingopack.toml, or preload the store"))),
        }
    }

    fn install_node(&self, version_req: &str) -> Result<InstallOutcome> {
        let _lock = self.lock()?;
        let agent = http_agent();
        let index: Value = get_json(&agent, "https://nodejs.org/dist/index.json")?;
        let suffix = node_archive_suffix()?;
        let required_files = node_index_file_key();
        let mut candidates: Vec<(String, Vec<u64>)> = Vec::new();
        if let Some(entries) = index.as_array() {
            for entry in entries {
                let Some(version) = entry.get("version").and_then(Value::as_str) else {
                    continue;
                };
                let bare = version.trim_start_matches('v');
                if !version_req.is_empty()
                    && version_req != "latest"
                    && !(bare == version_req || bare.starts_with(&format!("{version_req}.")))
                {
                    continue;
                }
                let file_ok = entry
                    .get("files")
                    .and_then(Value::as_array)
                    .map(|files| files.iter().any(|f| f.as_str() == Some(required_files)))
                    .unwrap_or(false);
                if file_ok {
                    candidates.push((bare.to_string(), version_key(bare)));
                }
            }
        }
        candidates.sort_by(|a, b| a.1.cmp(&b.1));
        let (version, _) = candidates.pop().ok_or_else(|| {
            LingoPackError::Toolchain(format!(
                "no Node.js release matches '{version_req}' for this platform"
            ))
        })?;
        if let Some((installed_version, path)) = self.find_installed("node", &version) {
            if installed_version == version {
                return Ok(InstallOutcome::AlreadyInstalled {
                    id: "node".into(),
                    version,
                    path,
                });
            }
        }
        let filename = format!("node-v{version}-{suffix}");
        let base = format!("https://nodejs.org/dist/v{version}");
        let sums = get_text(&agent, &format!("{base}/SHASUMS256.txt"))?;
        let expected = parse_shasums(&sums, &filename).ok_or_else(|| {
            LingoPackError::Toolchain(format!("no published SHA-256 digest for {filename}"))
        })?;
        let archive = self.root.join(format!(
            ".download-node-{version}-{}.tar.gz",
            std::process::id()
        ));
        let actual = download_verified(
            &agent,
            &format!("{base}/{filename}"),
            &archive,
            &expected,
            512 * 1024 * 1024,
        )?;
        let result = self.finish_install(
            "node",
            &version,
            &archive,
            &format!("{base}/{filename}"),
            actual,
            &["bin/node"],
        );
        let _ = fs::remove_file(&archive);
        result
    }

    fn install_go(&self, version_req: &str) -> Result<InstallOutcome> {
        let _lock = self.lock()?;
        let agent = http_agent();
        let index: Value = get_json(&agent, "https://go.dev/dl/?mode=json")?;
        let (go_os, go_arch) = go_platform()?;
        let mut candidates: Vec<(String, String, Digest)> = Vec::new();
        if let Some(releases) = index.as_array() {
            for release in releases {
                let Some(version_full) = release.get("version").and_then(Value::as_str) else {
                    continue;
                };
                let bare = version_full.trim_start_matches("go");
                if !version_req.is_empty()
                    && version_req != "latest"
                    && !(bare == version_req || bare.starts_with(&format!("{version_req}.")))
                {
                    continue;
                }
                if let Some(files) = release.get("files").and_then(Value::as_array) {
                    for file in files {
                        if file.get("os").and_then(Value::as_str) != Some(go_os)
                            || file.get("arch").and_then(Value::as_str) != Some(go_arch)
                            || file.get("kind").and_then(Value::as_str) != Some("archive")
                        {
                            continue;
                        }
                        let Some(filename) = file.get("filename").and_then(Value::as_str) else {
                            continue;
                        };
                        let Some(sha) = file
                            .get("sha256")
                            .and_then(Value::as_str)
                            .and_then(|s| Digest::from_hex(s).ok())
                        else {
                            continue;
                        };
                        candidates.push((bare.to_string(), filename.to_string(), sha));
                        break;
                    }
                }
            }
        }
        candidates.sort_by_key(|a| version_key(&a.0));
        let (version, filename, expected) = candidates.pop().ok_or_else(|| {
            LingoPackError::Toolchain(format!(
                "no Go release matches '{version_req}' for {go_os}/{go_arch}"
            ))
        })?;
        if let Some((installed_version, path)) = self.find_installed("go", &version) {
            if installed_version == version {
                return Ok(InstallOutcome::AlreadyInstalled {
                    id: "go".into(),
                    version,
                    path,
                });
            }
        }
        let url = format!("https://go.dev/dl/{filename}");
        let archive = self.root.join(format!(
            ".download-go-{version}-{}.tar.gz",
            std::process::id()
        ));
        let actual = download_verified(&agent, &url, &archive, &expected, 512 * 1024 * 1024)?;
        let result = self.finish_install("go", &version, &archive, &url, actual, &["bin/go"]);
        let _ = fs::remove_file(&archive);
        result
    }

    fn finish_install(
        &self,
        id: &str,
        version: &str,
        archive: &Path,
        url: &str,
        digest: Digest,
        required_paths: &[&str],
    ) -> Result<InstallOutcome> {
        let final_dir = self.install_dir(id, version);
        if final_dir.is_dir() && required_paths.iter().all(|p| final_dir.join(p).is_file()) {
            return Ok(InstallOutcome::AlreadyInstalled {
                id: id.into(),
                version: version.into(),
                path: final_dir,
            });
        }
        let tmp = self
            .root
            .join(format!(".tmp-{id}-{version}-{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(&tmp)?;
        let extract_dir = tmp.join("extract");
        let result = (|| -> Result<()> {
            extract_tar_gz(archive, &extract_dir, &ExtractionLimits::toolchain()).map_err(|e| {
                LingoPackError::Toolchain(format!(
                    "toolchain archive failed verification/extraction: {e}"
                ))
            })?;
            let entries: Vec<_> = fs::read_dir(&extract_dir)?
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .collect();
            if entries.len() != 1 {
                return Err(LingoPackError::Toolchain(
                    "toolchain archive must contain exactly one top-level directory".into(),
                ));
            }
            let top = entries[0].path();
            for required in required_paths {
                if !top.join(required).is_file() {
                    return Err(LingoPackError::Toolchain(format!(
                        "toolchain archive is missing required file '{required}'"
                    )));
                }
            }
            let parent = final_dir.parent().ok_or_else(|| {
                LingoPackError::Toolchain("invalid toolchain install path".into())
            })?;
            fs::create_dir_all(parent)?;
            if final_dir.exists() {
                fs::remove_dir_all(&final_dir)?;
            }
            fs::rename(&top, &final_dir)?;
            let marker = serde_json::json!({"id": id, "version": version, "archive_url": url, "archive_sha256": digest, "installed_at": chrono::Utc::now().to_rfc3339()});
            fs::write(
                final_dir.join(".lingopack-toolchain.json"),
                serde_json::to_vec_pretty(&marker)?,
            )?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&tmp);
        result?;
        Ok(InstallOutcome::Installed {
            id: id.into(),
            version: version.into(),
            path: final_dir,
            archive_sha256: digest,
        })
    }

    /// Install a verified toolchain archive bundle. The caller must supply an
    /// approved HTTPS URL and its expected SHA-256 digest (from platform policy or
    /// repository toolchain configuration).
    pub fn install_bundle(
        &self,
        id: &str,
        url: &str,
        expected: &Digest,
        version: &str,
    ) -> Result<InstallOutcome> {
        if self.offline {
            return Err(LingoPackError::Toolchain(
                "offline mode forbids toolchain downloads".into(),
            ));
        }
        if !url.starts_with("https://") {
            return Err(LingoPackError::Toolchain(
                "toolchain bundle URL must use https://".into(),
            ));
        }
        if id.is_empty() || id.contains('/') || id.contains("..") {
            return Err(LingoPackError::Toolchain("invalid toolchain id".into()));
        }
        let _lock = self.lock()?;
        let version = if version.trim().is_empty() {
            expected.short()
        } else {
            version.trim().to_string()
        };
        let final_dir = self.install_dir(id, &version);
        if final_dir.is_dir() {
            return Ok(InstallOutcome::AlreadyInstalled {
                id: id.into(),
                version,
                path: final_dir,
            });
        }
        let agent = http_agent();
        let archive = self.root.join(format!(
            ".download-bundle-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let actual = download_verified(&agent, url, &archive, expected, 1024 * 1024 * 1024)?;
        let tmp = self
            .root
            .join(format!(".tmp-bundle-{}", uuid::Uuid::new_v4().simple()));
        let extract = tmp.join("extract");
        let result = (|| -> Result<()> {
            extract_tar_gz(&archive, &extract, &ExtractionLimits::toolchain())
                .map_err(|e| LingoPackError::Toolchain(format!("bundle extraction failed: {e}")))?;
            let entries: Vec<_> = fs::read_dir(&extract)?.filter_map(|e| e.ok()).collect();
            let content_root = if entries.len() == 1 && entries[0].file_type()?.is_dir() {
                entries[0].path()
            } else {
                extract.clone()
            };
            let parent = final_dir.parent().ok_or_else(|| {
                LingoPackError::Toolchain("invalid toolchain install path".into())
            })?;
            fs::create_dir_all(parent)?;
            if final_dir.exists() {
                fs::remove_dir_all(&final_dir)?;
            }
            fs::rename(&content_root, &final_dir)?;
            let marker = serde_json::json!({"id": id, "version": version, "archive_url": url, "archive_sha256": actual, "verified_bundle": true});
            fs::write(
                final_dir.join(".lingopack-toolchain.json"),
                serde_json::to_vec_pretty(&marker)?,
            )?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_file(&archive);
        result?;
        Ok(InstallOutcome::Installed {
            id: id.into(),
            version,
            path: final_dir,
            archive_sha256: actual,
        })
    }

    pub fn verify_bundle_hash(dir: &Path, expected: &Digest) -> bool {
        fs::read(dir.join(".lingopack-toolchain.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| {
                v.get("archive_sha256")
                    .and_then(Value::as_str)
                    .and_then(|s| Digest::from_hex(s).ok())
            })
            .is_some_and(|d| d == *expected)
    }
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_per_read(Some(Duration::from_secs(180)))
        .user_agent(format!("lingopack/{VERSION}"))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .build(),
        )
        .build()
        .new_agent()
}

fn get_text(agent: &ureq::Agent, url: &str) -> Result<String> {
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| LingoPackError::Toolchain(format!("request to {url} failed: {e}")))?;
    response
        .body_mut()
        .read_to_string()
        .map_err(|e| LingoPackError::Toolchain(format!("reading {url} failed: {e}")))
}

fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value> {
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| LingoPackError::Toolchain(format!("request to {url} failed: {e}")))?;
    response
        .body_mut()
        .read_json::<Value>()
        .map_err(|e| LingoPackError::Toolchain(format!("parsing JSON from {url} failed: {e}")))
}

fn download_verified(
    agent: &ureq::Agent,
    url: &str,
    destination: &Path,
    expected: &Digest,
    max_bytes: u64,
) -> Result<Digest> {
    if !url.starts_with("https://") {
        return Err(LingoPackError::Toolchain(format!(
            "refusing non-HTTPS download: {url}"
        )));
    }
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| LingoPackError::Toolchain(format!("download from {url} failed: {e}")))?;
    let mut reader = response.body_mut().as_reader();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(destination)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| LingoPackError::Toolchain(format!("download stream failed: {e}")))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            let _ = fs::remove_file(destination);
            return Err(LingoPackError::Toolchain(format!(
                "download exceeds the {max_bytes}-byte limit"
            )));
        }
        hasher.update(&buffer[..read]);
        file.write_all(&buffer[..read])?;
    }
    file.sync_all()?;
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    let actual = Digest::from_bytes(bytes);
    if actual != *expected {
        let _ = fs::remove_file(destination);
        return Err(LingoPackError::Toolchain(format!(
            "downloaded archive digest mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(actual)
}

fn parse_shasums(text: &str, filename: &str) -> Option<Digest> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?;
        if name.trim_start_matches('*') == filename {
            return Digest::from_hex(hash).ok();
        }
    }
    None
}

fn node_archive_suffix() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("darwin-arm64.tar.gz"),
        ("macos", "x86_64") => Ok("darwin-x64.tar.gz"),
        ("linux", "aarch64") => Ok("linux-arm64.tar.gz"),
        ("linux", "x86_64") => Ok("linux-x64.tar.gz"),
        (os, arch) => Err(LingoPackError::Toolchain(format!(
            "no verified Node.js download mapping for {os}/{arch}"
        ))),
    }
}

fn node_index_file_key() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "osx-arm64-tar",
        ("macos", "x86_64") => "osx-x64-tar",
        ("linux", "aarch64") => "linux-arm64",
        ("linux", "x86_64") => "linux-x64",
        _ => "",
    }
}

fn go_platform() -> Result<(&'static str, &'static str)> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok(("darwin", "arm64")),
        ("macos", "x86_64") => Ok(("darwin", "amd64")),
        ("linux", "aarch64") => Ok(("linux", "arm64")),
        ("linux", "x86_64") => Ok(("linux", "amd64")),
        (os, arch) => Err(LingoPackError::Toolchain(format!(
            "no verified Go download mapping for {os}/{arch}"
        ))),
    }
}

fn version_key(version: &str) -> Vec<u64> {
    version
        .trim_start_matches('v')
        .trim_start_matches("go")
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().unwrap_or(0))
        .collect()
}
fn version_cmp(a: &str, b: &str) -> Ordering {
    version_key(a).cmp(&version_key(b))
}

fn jdk_bin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("JAVA_HOME") {
        dirs.push(PathBuf::from(home).join("bin"));
    }
    #[cfg(target_os = "macos")]
    if dirs.is_empty() {
        if let Ok(output) = StdCommand::new("/usr/libexec/java_home").output() {
            if output.status.success() {
                let home = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !home.is_empty() {
                    dirs.push(PathBuf::from(home).join("bin"));
                }
            }
        }
    }
    if dirs.is_empty() {
        for home in [
            "/usr/lib/jvm/default-java",
            "/usr/lib/jvm/java-17-openjdk",
            "/usr/lib/jvm/java-21-openjdk",
        ] {
            let bin = PathBuf::from(home).join("bin");
            if bin.is_dir() {
                dirs.push(bin);
                break;
            }
        }
    }
    dirs
}

fn find_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    let candidate = dir.join(name);
    if candidate.is_file() {
        return Some(candidate);
    }
    #[cfg(windows)]
    if !name.contains('.') {
        for ext in ["exe", "cmd", "bat", "com"] {
            let candidate = dir.join(format!("{name}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_program(name: &str, extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    for dir in extra_dirs {
        if let Some(candidate) = find_in_dir(dir, name) {
            return Some(candidate);
        }
    }
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        if let Some(candidate) = find_in_dir(&dir, name) {
            return Some(candidate);
        }
    }
    None
}

fn executable_version(path: &Path, name: &str) -> Option<String> {
    let args: &[&str] = if name == "go" {
        &["version"]
    } else if matches!(name, "java" | "javac") {
        &["-version"]
    } else {
        &["--version"]
    };
    let output = StdCommand::new(path).args(args).output().ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    if text.trim().is_empty() {
        text = String::from_utf8_lossy(&output.stderr).to_string();
    }
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty())?
        .trim()
        .to_string();
    Some(line.chars().take(160).collect())
}

fn sha256_of_file(path: &Path) -> Result<Digest> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    Ok(Digest::from_bytes(bytes))
}

/// Resolve toolchain references into concrete executables, PATH prefixes, a
/// content-derived fingerprint (for cache keys), and non-sensitive evidence.
pub fn resolve_toolchains(
    store: &ToolchainStore,
    requirements: &[ToolchainRef],
    offline: bool,
) -> Result<ToolchainResolution> {
    let mut resolved: Vec<ResolvedToolchain> = Vec::new();
    let mut path_prefix: Vec<PathBuf> = Vec::new();
    let mut version_cache: BTreeMap<PathBuf, (Digest, Option<String>)> = BTreeMap::new();
    let mut sorted_reqs = requirements.to_vec();
    sorted_reqs.sort_by(|a, b| a.id.cmp(&b.id));
    for requirement in &sorted_reqs {
        let mut directories: Vec<PathBuf> = Vec::new();
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        let mut source = "system".to_string();
        let mut resolved_version = requirement.version.clone();
        let mut archive_digest: Option<Digest> = None;
        match requirement.kind {
            ToolchainKind::VerifiedBundle => {
                let expected = requirement.archive_sha256.ok_or_else(|| {
                    LingoPackError::Toolchain(format!(
                        "toolchain '{}' bundle is missing archive_sha256",
                        requirement.id
                    ))
                })?;
                let url = requirement.archive_url.clone().ok_or_else(|| {
                    LingoPackError::Toolchain(format!(
                        "toolchain '{}' bundle is missing archive_url",
                        requirement.id
                    ))
                })?;
                let version = if requirement.version.trim().is_empty() {
                    expected.short()
                } else {
                    requirement.version.clone()
                };
                let dir = store.install_dir(&requirement.id, &version);
                let outcome = if dir.is_dir() {
                    if !ToolchainStore::verify_bundle_hash(&dir, &expected) {
                        return Err(LingoPackError::Toolchain(format!(
                            "installed bundle '{}' does not match the configured SHA-256 digest",
                            requirement.id
                        )));
                    }
                    InstallOutcome::AlreadyInstalled {
                        id: requirement.id.clone(),
                        version: version.clone(),
                        path: dir.clone(),
                    }
                } else {
                    if offline {
                        return Err(LingoPackError::Toolchain(format!("verified toolchain bundle '{}' is not installed and offline mode forbids downloading it", requirement.id)));
                    }
                    store.install_bundle(&requirement.id, &url, &expected, &version)?
                };
                let installed_path = match &outcome {
                    InstallOutcome::Installed { path, .. }
                    | InstallOutcome::AlreadyInstalled { path, .. } => path.clone(),
                };
                for sub in ["bin", ""] {
                    let dir = if sub.is_empty() {
                        installed_path.clone()
                    } else {
                        installed_path.join(sub)
                    };
                    if dir.is_dir() {
                        search_dirs.push(dir.clone());
                        directories.push(dir);
                    }
                }
                source = "verified-store".into();
                resolved_version = version;
                archive_digest = Some(expected);
            }
            ToolchainKind::Builtin | ToolchainKind::System => {
                let mut used_store = false;
                if matches!(requirement.kind, ToolchainKind::Builtin)
                    && !requirement.version.is_empty()
                {
                    if let Some((version, dir)) =
                        store.find_installed(&requirement.id, &requirement.version)
                    {
                        for sub in ["bin", ""] {
                            let d = if sub.is_empty() {
                                dir.clone()
                            } else {
                                dir.join(sub)
                            };
                            if d.is_dir() {
                                search_dirs.push(d.clone());
                                directories.push(d);
                            }
                        }
                        source = "verified-store".into();
                        resolved_version = version;
                        used_store = true;
                    }
                }
                if !used_store
                    && matches!(requirement.kind, ToolchainKind::Builtin)
                    && requirement.version.is_empty()
                {
                    if let Some((version, dir)) = store.find_installed(&requirement.id, "") {
                        // Only prefer the store when the system lacks the primary executable.
                        if find_program(
                            &requirement
                                .executables
                                .first()
                                .cloned()
                                .unwrap_or(requirement.id.clone()),
                            &[],
                        )
                        .is_none()
                        {
                            for sub in ["bin", ""] {
                                let d = if sub.is_empty() {
                                    dir.clone()
                                } else {
                                    dir.join(sub)
                                };
                                if d.is_dir() {
                                    search_dirs.push(d.clone());
                                    directories.push(d);
                                }
                            }
                            source = "verified-store".into();
                            resolved_version = version;
                            used_store = true;
                        }
                    }
                }
                if used_store {
                    for dir in &directories {
                        path_prefix.push(dir.clone());
                    }
                }
            }
            ToolchainKind::CustomLocal => {
                source = "system".into();
            }
        }

        // macOS /usr/bin/java is a launcher shim that cannot discover the JDK inside the
        // read-restricted sandbox. Resolve JDK tools directly and allow read-only access to the JDK.
        if requirement.id == "java" && source == "system" {
            for bin in jdk_bin_dirs() {
                if bin.is_dir() {
                    if let Some(home) = bin.parent() {
                        directories.push(home.to_path_buf());
                    }
                    directories.push(bin.clone());
                    search_dirs.push(bin.clone());
                    if !path_prefix.contains(&bin) {
                        path_prefix.push(bin);
                    }
                }
            }
        }

        let mut executables = Vec::new();
        for name in &requirement.executables {
            let path = find_program(name, &search_dirs).ok_or_else(|| {
                let hint = if matches!(requirement.id.as_str(), "node" | "go") { format!("; install it with 'lingopack toolchain install {}@{}'", requirement.id, if requirement.version.is_empty() { "latest" } else { &requirement.version }) } else { String::new() };
                LingoPackError::Toolchain(format!("required executable '{name}' for toolchain '{}' was not found in the verified store or PATH{hint}", requirement.id))
            })?;
            let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let (digest, version_output) = if let Some(cached) = version_cache.get(&canonical) {
                cached.clone()
            } else {
                let digest = sha256_of_file(&canonical)?;
                // Version checks run once per distinct executable; an executable may be a script whose interpreter is on PATH.
                let output = executable_version(&canonical, name);
                version_cache.insert(canonical.clone(), (digest, output.clone()));
                (digest, output)
            };
            executables.push(ResolvedExecutable {
                name: name.to_string(),
                path: canonical,
                sha256: digest,
                version_output,
            });
        }
        // If no executables were declared, the toolchain may still contribute a bin directory (e.g. custom compiler).
        let required_version = requirement.version.as_str();
        if source == "system"
            && !required_version.is_empty()
            && matches!(requirement.id.as_str(), "node" | "go")
        {
            let primary = executables.first().ok_or_else(|| {
                LingoPackError::Toolchain(format!(
                    "toolchain '{}' has no executables to version-check",
                    requirement.id
                ))
            })?;
            let output = primary.version_output.clone().unwrap_or_default();
            let looks_ok = output
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
                .any(|part| {
                    part == required_version
                        || part.starts_with(&format!("{required_version}."))
                        || part
                            .trim_start_matches('v')
                            .starts_with(&format!("{required_version}."))
                        || part == format!("v{required_version}")
                });
            if !looks_ok {
                return Err(LingoPackError::Toolchain(format!("system {} reports '{}' which does not satisfy requested version '{}'; install a verified toolchain with 'lingopack toolchain install {}@{}'", requirement.id, output, required_version, requirement.id, required_version)));
            }
        }
        resolved.push(ResolvedToolchain {
            id: requirement.id.clone(),
            version: resolved_version,
            source,
            directories,
            executables,
        });
        let _ = archive_digest;
    }
    path_prefix.sort();
    path_prefix.dedup();
    // Content-derived fingerprint: id, version, source, archive digest, and every executable's digest/version text.
    let mut writer = DigestWriter::new("lingopack-toolchain-fingerprint-v1");
    let mut evidence = Vec::new();
    for toolchain in &resolved {
        writer.field_str(&toolchain.id);
        writer.field_str(&toolchain.version);
        writer.field_str(&toolchain.source);
        let mut exes = toolchain.executables.clone();
        exes.sort_by(|a, b| a.name.cmp(&b.name));
        writer.field_u64(exes.len() as u64);
        for executable in &exes {
            writer.field_str(&executable.name);
            writer.field(executable.sha256.as_bytes());
            writer.field_str(executable.version_output.as_deref().unwrap_or(""));
        }
        if let Some(req) = sorted_reqs.iter().find(|r| r.id == toolchain.id) {
            if let Some(archive) = req.archive_sha256 {
                writer.field(archive.as_bytes());
            }
        }
        let fingerprint = Digest::tagged(
            "lingopack-toolchain-v1",
            &[
                toolchain.id.as_bytes(),
                toolchain.version.as_bytes(),
                toolchain.source.as_bytes(),
            ],
        );
        evidence.push(ToolchainEvidence {
            id: toolchain.id.clone(),
            version: toolchain.version.clone(),
            fingerprint: fingerprint.short(),
            executables: exes.iter().map(|e| e.name.clone()).collect(),
        });
    }
    let fingerprint = writer.finish();
    Ok(ToolchainResolution {
        toolchains: resolved,
        path_prefix,
        fingerprint: fingerprint.to_string(),
        evidence,
    })
}

pub fn format_source_list(store: &ToolchainStore) -> Result<String> {
    let installed = store.list_installed()?;
    let mut out = String::new();
    out.push_str("Toolchains (verified store + system discovery)\n");
    for source in BUILTIN_SOURCES {
        let versions: Vec<&InstalledToolchain> =
            installed.iter().filter(|t| t.id == source.id).collect();
        let installed_text = if versions.is_empty() {
            "not installed in verified store".to_string()
        } else {
            versions
                .iter()
                .map(|t| t.version.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "  {:<12} {:<18} installed: {:<28} executables: {} | {}\n",
            source.id,
            source.name,
            installed_text,
            source.executables.join(", "),
            source.acquisition
        ));
    }
    for toolchain in &installed {
        if !BUILTIN_SOURCES.iter().any(|s| s.id == toolchain.id) {
            out.push_str(&format!(
                "  {:<12} custom bundle     installed: {}\n",
                toolchain.id, toolchain.version
            ));
        }
    }
    out.push_str(&format!("Store: {}\n", store.root().display()));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_shasums_and_versions() {
        let sum = "abc123  node-v22.0.0-darwin-arm64.tar.gz\n";
        assert_eq!(
            parse_shasums(sum, "node-v22.0.0-darwin-arm64.tar.gz"),
            Digest::from_hex("abc123").ok()
        );
        assert!(parse_shasums(sum, "other.tar.gz").is_none());
        assert!(version_key("v22.10.0") > version_key("v22.9.0"));
        assert!(version_key("go1.25.1") > version_key("go1.24.9"));
    }

    #[test]
    fn resolves_system_toolchains_with_content_fingerprint() {
        let store = ToolchainStore::with_root(tempfile::tempdir().unwrap().path()).unwrap();
        let executable = if cfg!(windows) { "cmd" } else { "cc" };
        let reqs = vec![ToolchainRef {
            id: "cc".into(),
            version: String::new(),
            kind: ToolchainKind::Builtin,
            digest: None,
            executables: vec![executable.into()],
            archive_url: None,
            archive_sha256: None,
            environment: Default::default(),
        }];
        let resolution = resolve_toolchains(&store, &reqs, true).unwrap();
        assert_eq!(resolution.toolchains.len(), 1);
        assert_eq!(resolution.toolchains[0].executables[0].name, executable);
        assert!(resolution.fingerprint.starts_with("sha256:"));
        assert_eq!(resolution.evidence.len(), 1);
    }

    #[test]
    fn missing_executable_fails_with_hint() {
        let store = ToolchainStore::with_root(tempfile::tempdir().unwrap().path()).unwrap();
        let reqs = vec![ToolchainRef {
            id: "node".into(),
            version: "22".into(),
            kind: ToolchainKind::Builtin,
            digest: None,
            executables: vec!["definitely-not-a-real-node-binary".into()],
            archive_url: None,
            archive_sha256: None,
            environment: Default::default(),
        }];
        let error = resolve_toolchains(&store, &reqs, true).unwrap_err();
        assert!(error
            .to_string()
            .contains("lingopack toolchain install node@22"));
    }
}
