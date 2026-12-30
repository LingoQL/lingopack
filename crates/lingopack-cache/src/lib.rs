//! Tenant-scoped, content-addressed, integrity-verified build cache.
//!
//! Cache namespaces are derived from the complete build identity (organization,
//! project, application, service, trust domain, platform, architecture,
//! toolchain identity, and security policy version). The namespace is part of
//! every path and manifest check; callers cannot opt out of segmentation.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::write::GzEncoder;
use flate2::Compression;
use fs2::FileExt;
use lingopack_core::digest::{Digest, DigestWriter};
use lingopack_core::path::validate_relative_path;
use lingopack_core::{LingoPackError, Result, CACHE_FORMAT_VERSION};
use lingopack_security::{extract_tar_gz, ExtractionLimits, SecretRedactor};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use walkdir::WalkDir;

mod remote;
pub use remote::{RemoteCache, RemoteCacheOptions};
mod package_store;
pub use package_store::{PackageStoreSyncReport, SharedPackageStore};
mod builder_layer;
pub use builder_layer::{
    BuilderLayerEntryFiles, BuilderLayerManifest, BUILDER_LAYER_FORMAT_VERSION,
};

/// Authenticated (or explicitly configured standalone) build identity. All
/// fields participate in the namespace derivation; caller-provided strings are
/// never used as filesystem paths directly.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheIdentity {
    pub organization_id: String,
    pub project_id: String,
    pub application_id: String,
    pub service_id: String,
    pub trust_domain: String,
    pub platform: String,
    pub architecture: String,
    pub toolchain_identity: String,
    pub policy_version: Digest,
}

impl CacheIdentity {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        organization_id: &str,
        project_id: &str,
        application_id: &str,
        service_id: &str,
        trust_domain: &str,
        platform: &str,
        architecture: &str,
        toolchain_identity: &str,
        policy_version: Digest,
    ) -> Result<Self> {
        let identity = Self {
            organization_id: organization_id.to_string(),
            project_id: project_id.to_string(),
            application_id: application_id.to_string(),
            service_id: service_id.to_string(),
            trust_domain: trust_domain.to_string(),
            platform: platform.to_string(),
            architecture: architecture.to_string(),
            toolchain_identity: toolchain_identity.to_string(),
            policy_version,
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Standalone identity. The tenant id is the explicitly configured local
    /// standalone identity (CLI user or platform-configured value), not a
    /// repository-controlled cache scope.
    #[allow(clippy::too_many_arguments)]
    pub fn standalone(
        tenant_id: &str,
        application_id: &str,
        service_scope: &str,
        trust_domain: &str,
        platform: &str,
        architecture: &str,
        toolchain_identity: &str,
        policy_version: Digest,
    ) -> Result<Self> {
        Self::new(
            "standalone",
            tenant_id,
            application_id,
            service_scope,
            trust_domain,
            platform,
            architecture,
            toolchain_identity,
            policy_version,
        )
    }

    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("organization_id", &self.organization_id),
            ("project_id", &self.project_id),
            ("application_id", &self.application_id),
            ("service_id", &self.service_id),
            ("trust_domain", &self.trust_domain),
            ("platform", &self.platform),
            ("architecture", &self.architecture),
            ("toolchain_identity", &self.toolchain_identity),
        ] {
            if value.is_empty()
                || value.len() > 256
                || value.chars().any(|c| c == '\0' || c == '\n' || c == '\r')
            {
                return Err(LingoPackError::Cache(format!(
                    "cache identity field '{name}' is invalid"
                )));
            }
        }
        if self.policy_version.is_zero() {
            return Err(LingoPackError::Cache(
                "cache identity requires a non-zero policy version".into(),
            ));
        }
        Ok(())
    }

    /// Collision-resistant namespace directory name. Includes the schema version
    /// and every identity field with length-prefixed hashing.
    pub fn namespace(&self) -> String {
        let mut writer = DigestWriter::new("lingopack-cache-namespace-v1");
        writer.field_str(&format!("cache-format-v{CACHE_FORMAT_VERSION}"));
        for value in [
            &self.organization_id,
            &self.project_id,
            &self.application_id,
            &self.service_id,
            &self.trust_domain,
            &self.platform,
            &self.architecture,
            &self.toolchain_identity,
        ] {
            writer.field_str(value);
        }
        writer.field(self.policy_version.as_bytes());
        format!("ns-{}", writer.finish().to_hex())
    }
}

/// Inputs to one stage's content-addressed cache key. `environment` covers
/// every ordinary environment variable visible to the stage (values are hashed
/// into the key, never stored or logged). Explicit `LINGOPACK_SECRET_*` values
/// never enter the plan or this structure in plaintext; their only contribution
/// is the keyed `secret_environment_digest` computed by the executor, so a
/// changed secret invalidates the stage without exposing the secret or creating
/// an unkeyed offline-guessing oracle from the cache key. Key names are never
/// classified by a substring heuristic.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageFingerprint {
    pub source_tree_digest: Digest,
    pub plan_digest: Digest,
    pub stage_id: String,
    pub stage_digest: Digest,
    pub dependency_keys: Vec<(String, Digest)>,
    pub platform: String,
    pub architecture: String,
    pub policy_version: Digest,
    pub toolchain_fingerprint: String,
    pub relevant_inputs_digest: Digest,
    pub environment: BTreeMap<String, String>,
    /// Keyed digest of the explicit secret environment delivered to the stage
    /// (key names and values, canonicalized and keyed with cache-root material).
    /// `None` means no explicit secret channel was active.
    #[serde(default)]
    pub secret_environment_digest: Option<Digest>,
    pub provider_versions: Vec<(String, String)>,
}

/// Compute the stage cache key. Every ordinary build environment value and the
/// keyed digest of explicit secret values participate in the digest. Raw secret
/// values never enter the plan, cache manifests, or logs.
pub fn compute_stage_cache_key(fingerprint: &StageFingerprint) -> Digest {
    let mut writer = DigestWriter::new("lingopack-stage-cache-key-v2");
    writer.field(self_noop().as_bytes());
    writer.field(fingerprint.source_tree_digest.as_bytes());
    writer.field(fingerprint.plan_digest.as_bytes());
    writer.field_str(&fingerprint.stage_id);
    writer.field(fingerprint.stage_digest.as_bytes());
    let mut deps = fingerprint.dependency_keys.clone();
    deps.sort_by(|a, b| a.0.cmp(&b.0));
    writer.field_u64(deps.len() as u64);
    for (id, key) in deps {
        writer.field_str(&id);
        writer.field(key.as_bytes());
    }
    writer.field_str(&fingerprint.platform);
    writer.field_str(&fingerprint.architecture);
    writer.field(fingerprint.policy_version.as_bytes());
    writer.field_str(&fingerprint.toolchain_fingerprint);
    writer.field(fingerprint.relevant_inputs_digest.as_bytes());
    writer.field_u64(fingerprint.environment.len() as u64);
    for (key, value) in &fingerprint.environment {
        writer.field_str(key);
        writer.field_str(value);
    }
    match &fingerprint.secret_environment_digest {
        Some(digest) => {
            writer.field(b"secret-env");
            writer.field(digest.as_bytes());
        }
        None => {
            writer.field(b"no-secret-env");
        }
    }
    let mut providers = fingerprint.provider_versions.clone();
    providers.sort();
    writer.field_u64(providers.len() as u64);
    for (id, version) in providers {
        writer.field_str(&id);
        writer.field_str(&version);
    }
    writer.finish()
}

fn self_noop() -> &'static str {
    "stage-key-v2"
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheEntryManifest {
    pub format_version: u32,
    pub namespace: String,
    pub key: Digest,
    pub created_at: String,
    pub trust_domain: String,
    pub policy_version: Digest,
    pub toolchain_fingerprint: String,
    pub archive_sha256: Digest,
    pub archive_size: u64,
    pub paths: Vec<String>,
    pub entry_count: u64,
    pub uncompressed_bytes: u64,
    pub secrets_checked: bool,
}

#[derive(Clone, Debug)]
pub enum CacheGetResult {
    Hit { paths: Vec<String>, bytes: u64 },
    Miss,
    Rejected { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CachePutResult {
    Stored,
    AlreadyPresent,
    SkippedMissing,
    SkippedSecret,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CacheStatus {
    pub root: String,
    pub namespace: String,
    pub trust_domain: String,
    pub entry_count: u64,
    pub total_bytes: u64,
    pub max_size_mb: u64,
    pub quota_bytes: u64,
    pub usage_percent: f64,
    pub oldest_last_access_unix: Option<u128>,
    pub newest_last_access_unix: Option<u128>,
    pub format_version: u32,
    pub locked_entries: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CleanReport {
    pub removed_entries: u64,
    pub removed_bytes: u64,
    pub skipped_active: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CacheVerifyReport {
    pub checked: u64,
    pub valid: u64,
    pub corrupt: Vec<String>,
}

/// Holds a shared lock on an entry so garbage collection cannot remove it.
pub struct EntryPin {
    file: File,
}
impl Drop for EntryPin {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

#[derive(Clone, Debug)]
pub struct CacheStore {
    root: PathBuf,
    identity: CacheIdentity,
    namespace: String,
    max_size_mb: u64,
}

fn cache_root_default() -> PathBuf {
    if let Some(root) = std::env::var_os("LINGOPACK_CACHE_DIR") {
        return PathBuf::from(root);
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(xdg).join("lingopack");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cache/lingopack");
    }
    std::env::temp_dir().join("lingopack-cache")
}

fn unix_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}
fn unique_suffix() -> String {
    format!("{}-{}", std::process::id(), unix_now())
}

fn security(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Security(message.into())
}
fn cache_err(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Cache(message.into())
}

fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

fn sha256_file(path: &Path) -> Result<(Digest, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    Ok((Digest::from_bytes(bytes), total))
}

fn file_contains_secret(path: &Path, redactor: &SecretRedactor) -> Result<bool> {
    if redactor.is_empty() {
        return Ok(false);
    }
    let overlap = redactor.max_secret_len().max(8192);
    let mut file = File::open(path)?;
    let mut carry: Vec<u8> = Vec::new();
    let mut buffer = vec![0u8; 65536];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let mut window = Vec::with_capacity(carry.len() + read);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buffer[..read]);
        if redactor.contains_secret(&window) {
            return Ok(true);
        }
        let keep = window.len().min(overlap);
        carry = window[window.len() - keep..].to_vec();
    }
    Ok(redactor.contains_secret(&carry))
}

fn load_or_create_signing_key(root: &Path) -> Result<SigningKey> {
    ensure_dir(root)?;
    let lock_path = root.join(".signing-key.lock");
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    FileExt::lock_exclusive(&lock)
        .map_err(|e| cache_err(format!("cannot lock cache signing key: {e}")))?;
    let key_path = root.join("signing.key");
    let signing_key = if key_path.exists() {
        let metadata = fs::symlink_metadata(&key_path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(security("cache signing key must be a regular file"));
        }
        let bytes = fs::read(&key_path)?;
        let decoded = hex::decode(String::from_utf8_lossy(&bytes).trim())
            .map_err(|_| security("cache signing key is corrupt"))?;
        if decoded.len() != 32 {
            return Err(security("cache signing key has invalid length"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        SigningKey::from_bytes(&arr)
    } else {
        let mut secret_bytes = [0u8; 32];
        getrandom::fill(&mut secret_bytes).map_err(|e| {
            cache_err(format!(
                "cannot obtain OS randomness for cache signing key: {e}"
            ))
        })?;
        let key = SigningKey::from_bytes(&secret_bytes);
        zeroize::Zeroize::zeroize(&mut secret_bytes);
        let tmp_path = root.join(format!(".signing.key.{}.tmp", unique_suffix()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut tmp = options.open(&tmp_path)?;
        tmp.write_all(hex::encode(key.to_bytes()).as_bytes())?;
        tmp.sync_all()?;
        fs::rename(&tmp_path, &key_path)?;
        key
    };
    let _ = FileExt::unlock(&lock);
    Ok(signing_key)
}

/// Derive a purpose-specific key from the cache signing key. Domain
/// separation prevents the HMAC key from being equal to the Ed25519 seed.
fn derive_secret_environment_key(signing_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"lingopack-secret-environment-key-v1\0");
    hasher.update(signing_key);
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

/// HMAC-SHA256 over a canonical, length-prefixed encoding of secret environment
/// pairs. BTreeMap iteration order is deterministic (sorted by name), and every
/// name/value is framed so concatenation ambiguity is impossible.
fn hmac_sha256_secret_environment(key: &[u8; 32], secrets: &BTreeMap<String, String>) -> Digest {
    const BLOCK_SIZE: usize = 64;
    let mut block = [0u8; BLOCK_SIZE];
    block[..key.len()].copy_from_slice(key);
    let mut inner_pad = [0x36u8; BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; BLOCK_SIZE];
    for index in 0..BLOCK_SIZE {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(b"lingopack-secret-environment-v1");
    inner.update((secrets.len() as u64).to_be_bytes());
    for (name, value) in secrets {
        inner.update((name.len() as u64).to_be_bytes());
        inner.update(name.as_bytes());
        inner.update((value.len() as u64).to_be_bytes());
        inner.update(value.as_bytes());
    }
    let mut inner_digest = [0u8; 32];
    inner_digest.copy_from_slice(&inner.finalize());
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut digest_bytes = [0u8; 32];
    digest_bytes.copy_from_slice(&out);
    zeroize::Zeroize::zeroize(&mut block);
    zeroize::Zeroize::zeroize(&mut inner_pad);
    zeroize::Zeroize::zeroize(&mut outer_pad);
    zeroize::Zeroize::zeroize(&mut inner_digest);
    let digest = Digest::from_bytes(digest_bytes);
    zeroize::Zeroize::zeroize(&mut digest_bytes);
    digest
}

/// Digest explicit secrets for a build that has no persistent cache store (for
/// example `--no-cache`). The ephemeral key keeps secret-derived cache keys
/// from becoming deterministic unkeyed hashes in build records; no cache
/// lookup or storage uses these keys.
pub fn ephemeral_secret_environment_digest(secrets: &BTreeMap<String, String>) -> Result<Digest> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| {
        cache_err(format!(
            "cannot obtain OS randomness for secret fingerprint key: {e}"
        ))
    })?;
    let digest = hmac_sha256_secret_environment(&key, secrets);
    zeroize::Zeroize::zeroize(&mut key);
    Ok(digest)
}

/// Compute the keyed secret-environment digest using an operator-provided
/// 32-byte hex key. This lets remote-only deployments share secret-dependent
/// stage keys across workers without sharing each worker's local cache signing
/// key. The supplied key is domain-separated before HMAC use.
pub fn secret_environment_digest_from_key_hex(
    key_hex: &str,
    secrets: &BTreeMap<String, String>,
) -> Result<Digest> {
    let trimmed = key_hex.trim();
    let decoded = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    let bytes = hex::decode(decoded)
        .map_err(|_| LingoPackError::InvalidInput("secret fingerprint key is not hex".into()))?;
    if bytes.len() != 32 {
        return Err(LingoPackError::InvalidInput(
            "secret fingerprint key must be 32 bytes (64 hex characters)".into(),
        ));
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    let mut key = derive_secret_environment_key(&raw);
    zeroize::Zeroize::zeroize(&mut raw);
    let digest = hmac_sha256_secret_environment(&key, secrets);
    zeroize::Zeroize::zeroize(&mut key);
    Ok(digest)
}

fn sign_manifest(key: &SigningKey, manifest: &CacheEntryManifest) -> Result<String> {
    let bytes = serde_json::to_vec(manifest)?;
    Ok(hex::encode(key.sign(&bytes).to_bytes()))
}

fn verify_manifest(
    key: &SigningKey,
    manifest: &CacheEntryManifest,
    signature_hex: &str,
) -> Result<()> {
    verify_manifest_with_keys(&[key.verifying_key()], manifest, signature_hex)
}

fn verify_manifest_with_keys(
    verifying_keys: &[VerifyingKey],
    manifest: &CacheEntryManifest,
    signature_hex: &str,
) -> Result<()> {
    let bytes = serde_json::to_vec(manifest)?;
    verify_manifest_bytes_with_keys(verifying_keys, &bytes, signature_hex)
}

fn verify_manifest_bytes_with_keys(
    verifying_keys: &[VerifyingKey],
    bytes: &[u8],
    signature_hex: &str,
) -> Result<()> {
    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|_| security("cache manifest signature is not valid hex"))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|_| security("cache manifest signature has invalid length"))?;
    if verifying_keys.is_empty() {
        return Err(security("no trusted cache signing key is configured"));
    }
    for verifying in verifying_keys {
        if verifying.verify(bytes, &signature).is_ok() {
            return Ok(());
        }
    }
    Err(security("cache manifest signature verification failed"))
}

fn validate_cache_path(path: &str) -> Result<()> {
    validate_relative_path(path, false)?;
    if path == ".git" || path.starts_with(".git/") {
        return Err(security("VCS metadata cannot be cached"));
    }
    if path == ".lingopack/cache" || path.starts_with(".lingopack/cache/") {
        return Err(security("internal cache directories cannot be cached"));
    }
    Ok(())
}

fn remove_existing_path(workspace: &Path, relative: &str) -> Result<()> {
    validate_cache_path(relative)?;
    let workspace = lingopack_security::canonical_root(workspace)?;
    let mut parts: Vec<&str> = relative.split('/').collect();
    let leaf = parts.pop().ok_or_else(|| security("empty cache path"))?;
    let parent_rel = if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    };
    let parent = lingopack_security::ensure_safe_dir(&workspace, &parent_rel)?;
    let target = parent.join(leaf);
    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                fs::remove_dir_all(&target)?;
            } else {
                fs::remove_file(&target)?;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

impl CacheStore {
    pub fn open(root: impl AsRef<Path>, identity: CacheIdentity, max_size_mb: u64) -> Result<Self> {
        identity.validate()?;
        if max_size_mb == 0 {
            return Err(cache_err("cache quota must be positive"));
        }
        let root = root.as_ref().to_path_buf();
        ensure_dir(&root)?;
        let root = fs::canonicalize(&root)
            .map_err(|e| cache_err(format!("cannot resolve cache root: {e}")))?;
        ensure_dir(&root.join("v1"))?;
        let namespace = identity.namespace();
        ensure_dir(&root.join("v1").join(&namespace).join("entries"))?;
        ensure_dir(&root.join("v1").join(&namespace).join("locks"))?;
        Ok(Self {
            root,
            identity,
            namespace,
            max_size_mb,
        })
    }

    pub fn open_default(identity: CacheIdentity, max_size_mb: u64) -> Result<Self> {
        Self::open(cache_root_default(), identity, max_size_mb)
    }

    /// Keyed digest of explicit secret environment pairs (names + values).
    /// Raw secret material never leaves this function; the returned digest is
    /// the only secret contribution to stage and incremental cache keys. The
    /// key is domain-separated from the cache signing key, so the cache key is
    /// not an unkeyed oracle for guessing low-entropy secrets.
    pub fn secret_environment_digest(&self, secrets: &BTreeMap<String, String>) -> Result<Digest> {
        let signing_key = load_or_create_signing_key(&self.root)?;
        let mut raw = signing_key.to_bytes();
        let mut key = derive_secret_environment_key(&raw);
        zeroize::Zeroize::zeroize(&mut raw);
        let digest = hmac_sha256_secret_environment(&key, secrets);
        zeroize::Zeroize::zeroize(&mut key);
        Ok(digest)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn identity(&self) -> &CacheIdentity {
        &self.identity
    }
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    fn entries_dir(&self) -> PathBuf {
        self.root.join("v1").join(&self.namespace).join("entries")
    }
    fn locks_dir(&self) -> PathBuf {
        self.root.join("v1").join(&self.namespace).join("locks")
    }
    fn entry_dir(&self, key: &Digest) -> PathBuf {
        self.entries_dir().join(key.to_hex())
    }
    fn lock_file(&self, key: &Digest) -> Result<File> {
        ensure_dir(&self.locks_dir())?;
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.locks_dir().join(format!("{}.lock", key.to_hex())))
            .map_err(LingoPackError::from)
    }

    fn access_marker_path(&self, key: &Digest) -> PathBuf {
        self.entry_dir(key).join(".last-access")
    }

    fn touch_last_access(&self, key: &Digest) {
        let _ = fs::write(self.access_marker_path(key), unix_now().to_string());
    }

    /// Pin an entry with a shared lock. Garbage collection skips pinned entries.
    pub fn pin_entry(&self, key: &Digest) -> Result<EntryPin> {
        let file = self.lock_file(key)?;
        FileExt::lock_shared(&file)
            .map_err(|e| cache_err(format!("cannot lock cache entry: {e}")))?;
        Ok(EntryPin { file })
    }

    fn exclusive_lock(&self, key: &Digest) -> Result<File> {
        let file = self.lock_file(key)?;
        FileExt::lock_exclusive(&file)
            .map_err(|e| cache_err(format!("cannot exclusively lock cache entry: {e}")))?;
        Ok(file)
    }

    /// Check that an entry's signed manifest, namespace/trust/policy/toolchain
    /// metadata, paths, and archive metadata are valid without extracting the
    /// archive or hashing its full payload. Callers that use this for an
    /// image-reuse preflight still verify the referenced container image and
    /// base image IDs independently; the cache archive itself is not read.
    pub fn has_valid_entry(&self, key: &Digest) -> Result<bool> {
        let entry = self.entry_dir(key);
        if !entry.is_dir() {
            return Ok(false);
        }
        let _pin = self.pin_entry(key)?;
        let manifest_bytes = match fs::read(entry.join("manifest.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let manifest: CacheEntryManifest = match serde_json::from_slice(&manifest_bytes) {
            Ok(manifest) => manifest,
            Err(_) => return Ok(false),
        };
        let signature = match fs::read_to_string(entry.join("manifest.sig")) {
            Ok(signature) => signature,
            Err(_) => return Ok(false),
        };
        let signing_key = load_or_create_signing_key(&self.root)?;
        if verify_manifest(&signing_key, &manifest, &signature).is_err() {
            return Ok(false);
        }
        if manifest.format_version != CACHE_FORMAT_VERSION
            || manifest.namespace != self.namespace
            || manifest.key != *key
            || manifest.trust_domain != self.identity.trust_domain
            || manifest.policy_version != self.identity.policy_version
            || manifest.toolchain_fingerprint != self.identity.toolchain_identity
            || !manifest.secrets_checked
        {
            return Ok(false);
        }
        for path in &manifest.paths {
            if validate_cache_path(path).is_err() {
                return Ok(false);
            }
        }
        let archive = entry.join("entry.tar.gz");
        let metadata = match fs::symlink_metadata(&archive) {
            Ok(metadata) => metadata,
            Err(_) => return Ok(false),
        };
        Ok(metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() == manifest.archive_size)
    }

    /// Verify and restore an entry. Any integrity, signature, namespace, trust
    /// domain, or policy mismatch is rejected without touching the workspace.
    fn manifest_rejection(&self, key: &Digest, manifest: &CacheEntryManifest) -> Option<String> {
        if manifest.format_version != CACHE_FORMAT_VERSION {
            return Some(format!(
                "unsupported cache format version {}",
                manifest.format_version
            ));
        }
        if manifest.namespace != self.namespace {
            return Some("cache entry belongs to a different tenant namespace".into());
        }
        if manifest.key != *key {
            return Some("cache entry key mismatch".into());
        }
        if manifest.trust_domain != self.identity.trust_domain {
            return Some("cache entry trust domain mismatch".into());
        }
        if manifest.policy_version != self.identity.policy_version {
            return Some("cache entry policy version mismatch".into());
        }
        if manifest.toolchain_fingerprint != self.identity.toolchain_identity {
            return Some("cache entry toolchain identity mismatch".into());
        }
        if !manifest.secrets_checked {
            return Some("cache entry lacks a secrets-check assertion".into());
        }
        for path in &manifest.paths {
            if let Err(e) = validate_cache_path(path) {
                return Some(format!("cache manifest contains an unsafe path: {e}"));
            }
        }
        None
    }

    fn restore_manifest_archive(
        &self,
        manifest: &CacheEntryManifest,
        archive_path: &Path,
        workspace: &Path,
    ) -> Result<CacheGetResult> {
        // Do not modify the workspace until all entry checks have succeeded in memory.
        let workspace_root = lingopack_security::canonical_root(workspace)?;
        for path in &manifest.paths {
            if let Err(e) = remove_existing_path(&workspace_root, path) {
                return Ok(CacheGetResult::Rejected {
                    reason: format!("cannot prepare workspace for restore: {e}"),
                });
            }
        }
        let limits = ExtractionLimits {
            max_entries: 1_000_000,
            max_total_bytes: 16 * 1024 * 1024 * 1024,
            max_file_bytes: 8 * 1024 * 1024 * 1024,
            max_path_length: 1024,
            max_symlink_target_bytes: 4096,
        };
        match extract_tar_gz(archive_path, &workspace_root, &limits) {
            Ok(_) => Ok(CacheGetResult::Hit {
                paths: manifest.paths.clone(),
                bytes: manifest.archive_size,
            }),
            Err(e) => Ok(CacheGetResult::Rejected {
                reason: format!("cache archive failed safe extraction: {e}"),
            }),
        }
    }

    /// Return the verified local entry's manifest and archive path for remote
    /// replication. The caller re-signs the manifest with the remote writer key.
    fn entry_for_remote_upload(
        &self,
        key: &Digest,
    ) -> Result<Option<(CacheEntryManifest, PathBuf)>> {
        let entry = self.entry_dir(key);
        if !entry.is_dir() {
            return Ok(None);
        }
        let _pin = self.pin_entry(key)?;
        if self.verify_entry_dir(key, &entry).is_err() {
            return Ok(None);
        }
        let manifest: CacheEntryManifest =
            serde_json::from_slice(&fs::read(entry.join("manifest.json"))?)?;
        if let Some(reason) = self.manifest_rejection(key, &manifest) {
            return Err(security(reason));
        }
        Ok(Some((manifest, entry.join("entry.tar.gz"))))
    }

    pub fn get(&self, key: &Digest, workspace: &Path) -> Result<CacheGetResult> {
        let entry = self.entry_dir(key);
        if !entry.is_dir() {
            return Ok(CacheGetResult::Miss);
        }
        let _pin = self.pin_entry(key)?;
        let manifest_path = entry.join("manifest.json");
        let signature_path = entry.join("manifest.sig");
        let archive_path = entry.join("entry.tar.gz");
        let manifest_bytes = match fs::read(&manifest_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(CacheGetResult::Miss),
            Err(e) => return Err(e.into()),
        };
        let manifest: CacheEntryManifest = match serde_json::from_slice(&manifest_bytes) {
            Ok(manifest) => manifest,
            Err(e) => {
                return Ok(CacheGetResult::Rejected {
                    reason: format!("cache manifest is not valid JSON: {e}"),
                })
            }
        };
        let signature = match fs::read_to_string(&signature_path) {
            Ok(sig) => sig,
            Err(_) => {
                return Ok(CacheGetResult::Rejected {
                    reason: "cache manifest signature is missing".into(),
                })
            }
        };
        let signing_key = load_or_create_signing_key(&self.root)?;
        if let Err(e) = verify_manifest(&signing_key, &manifest, &signature) {
            return Ok(CacheGetResult::Rejected {
                reason: e.to_string(),
            });
        }
        if let Some(reason) = self.manifest_rejection(key, &manifest) {
            return Ok(CacheGetResult::Rejected { reason });
        }
        let metadata = match fs::symlink_metadata(&archive_path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(CacheGetResult::Rejected {
                    reason: "cache archive is missing".into(),
                })
            }
            Err(e) => return Err(e.into()),
        };
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Ok(CacheGetResult::Rejected {
                reason: "cache archive is not a regular file".into(),
            });
        }
        if metadata.len() != manifest.archive_size {
            return Ok(CacheGetResult::Rejected {
                reason: "cache archive size mismatch".into(),
            });
        }
        let (actual_digest, _) = sha256_file(&archive_path)?;
        if actual_digest != manifest.archive_sha256 {
            return Ok(CacheGetResult::Rejected {
                reason: "cache archive digest mismatch".into(),
            });
        }
        match self.restore_manifest_archive(&manifest, &archive_path, workspace)? {
            CacheGetResult::Hit { paths, bytes } => {
                self.touch_last_access(key);
                Ok(CacheGetResult::Hit { paths, bytes })
            }
            other => Ok(other),
        }
    }

    /// Publish a content-addressed entry. Files are scanned for registered
    /// secret values before any archive or manifest is published.
    pub fn put(
        &self,
        key: &Digest,
        workspace: &Path,
        paths: &[String],
        redactor: &SecretRedactor,
        toolchain_fingerprint: &str,
    ) -> Result<CachePutResult> {
        let workspace = lingopack_security::canonical_root(workspace)?;
        let mut normalized: Vec<String> = paths
            .iter()
            .map(|p| p.trim_start_matches("./").trim_end_matches('/').to_string())
            .collect();
        normalized.sort();
        normalized.dedup();
        for path in &normalized {
            validate_cache_path(path)?;
        }
        let mut entries: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
        for top in &normalized {
            let metadata = match fs::symlink_metadata(workspace.join(top)) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if metadata.file_type().is_symlink() {
                return Err(security(format!(
                    "cache path '{top}' is a symlink; refusing to follow it"
                )));
            }
            let walk = WalkDir::new(workspace.join(top))
                .follow_links(false)
                .sort_by_file_name();
            for entry in walk {
                let entry = entry.map_err(|e| cache_err(format!("cache walk failed: {e}")))?;
                let rel = entry
                    .path()
                    .strip_prefix(&workspace)
                    .map_err(|_| security("cache path escaped workspace"))?
                    .to_str()
                    .ok_or_else(|| security("cache path is not UTF-8"))?
                    .replace('\\', "/");
                validate_cache_path(&rel)?;
                let meta = fs::symlink_metadata(entry.path())?;
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(entry.path())?;
                    let target_text = target
                        .to_str()
                        .ok_or_else(|| security("cache symlink target is not UTF-8"))?
                        .to_string();
                    if target.is_absolute() || target_text.contains('\\') {
                        return Err(security(format!("cache symlink '{rel}' uses an unsupported absolute or backslash target")));
                    }
                    let canonical_target = fs::canonicalize(entry.path())
                        .map_err(|e| security(format!("cache symlink '{rel}' is broken: {e}")))?;
                    if !lingopack_security::is_within(&workspace, &canonical_target) {
                        return Err(security(format!(
                            "cache symlink '{rel}' escapes the workspace"
                        )));
                    }
                    // Internal symlinks may cross between cached stage paths
                    // (for example .next/node_modules -> ../../node_modules
                    // from a pnpm install stage). They remain confined to the
                    // workspace and are re-validated against the extraction
                    // root when the cache entry is restored.
                    let _ = canonical_target;
                } else if !meta.is_file() && !meta.is_dir() {
                    return Err(security(format!(
                        "cache path '{rel}' contains a special file"
                    )));
                }
                entries.push((rel, entry.path().to_path_buf(), meta));
            }
        }
        // An empty path list is a valid cached result for no-output stages
        // (syntax checks / no-op builds). Only skip when paths were requested
        // but none of them exist on disk.
        if entries.is_empty() && !normalized.is_empty() {
            return Ok(CachePutResult::SkippedMissing);
        }
        // Scan all regular files for secrets before creating an archive.
        for (rel, path, meta) in &entries {
            if meta.is_file() && file_contains_secret(path, redactor)? {
                let _ = rel;
                return Ok(CachePutResult::SkippedSecret);
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let _lock = self.exclusive_lock(key)?;
        let final_dir = self.entry_dir(key);
        if final_dir.exists() {
            // Validate the existing entry under the exclusive lock; replace only if invalid.
            if self.verify_entry_dir(key, &final_dir).is_ok() {
                return Ok(CachePutResult::AlreadyPresent);
            }
            fs::remove_dir_all(&final_dir)?;
        }
        let tmp_dir = self.entries_dir().join(format!(".tmp-{}", unique_suffix()));
        ensure_dir(&tmp_dir)?;
        let archive_path = tmp_dir.join("entry.tar.gz");
        let payload_bytes: u64 = entries
            .iter()
            .filter(|(_, _, meta)| meta.is_file())
            .map(|(_, _, meta)| meta.len())
            .sum();
        // Large dependency/build outputs are written as stored gzip blocks:
        // compressing hundreds of megabytes of node_modules costs more time
        // than it saves on a cache that is usually read only once per key.
        let compression = if payload_bytes > 128 * 1024 * 1024 {
            Compression::none()
        } else {
            Compression::fast()
        };
        let result = (|| -> Result<CachePutResult> {
            let archive_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&archive_path)?;
            // Cache creation is on the build critical path. Level-1 gzip keeps
            // archives compact while avoiding the CPU stall of default-level
            // compression on large node_modules/.next outputs.
            let gz = GzEncoder::new(archive_file, compression);
            let mut builder = tar::Builder::new(gz);
            let mut entry_count = 0u64;
            let mut uncompressed_bytes = 0u64;
            for (rel, path, meta) in &entries {
                let mut header = tar::Header::new_gnu();
                header.set_mtime(0);
                header.set_uid(0);
                header.set_gid(0);
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(path)?;
                    let target = target
                        .to_str()
                        .ok_or_else(|| security("cache symlink target is not UTF-8"))?;
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    header.set_mode(0o777);
                    // append_link writes the GNU long-link extension for pnpm
                    // targets that exceed the 100-byte ustar link-name field.
                    builder.append_link(&mut header, rel, target)?;
                    entry_count += 1;
                } else if meta.is_dir() {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    header.set_cksum();
                    builder.append_data(&mut header, format!("{rel}/"), io::empty())?;
                    entry_count += 1;
                } else {
                    let mode = {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            if meta.permissions().mode() & 0o111 != 0 {
                                0o755
                            } else {
                                0o644
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            0o644
                        }
                    };
                    let mut source = File::open(path)?;
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(meta.len());
                    header.set_mode(mode);
                    header.set_cksum();
                    builder.append_data(&mut header, rel, &mut source)?;
                    entry_count += 1;
                    uncompressed_bytes += meta.len();
                }
            }
            let gz = builder
                .into_inner()
                .map_err(|e| cache_err(format!("cannot finish cache archive: {e}")))?;
            let file = gz
                .finish()
                .map_err(|e| cache_err(format!("cannot finish cache compression: {e}")))?;
            file.sync_all()?;
            // Windows cannot rename a directory while a file inside it is open.
            drop(file);
            let (archive_digest, archive_size) = sha256_file(&archive_path)?;
            let manifest = CacheEntryManifest {
                format_version: CACHE_FORMAT_VERSION,
                namespace: self.namespace.clone(),
                key: *key,
                created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                trust_domain: self.identity.trust_domain.clone(),
                policy_version: self.identity.policy_version,
                toolchain_fingerprint: toolchain_fingerprint.to_string(),
                archive_sha256: archive_digest,
                archive_size,
                paths: normalized.clone(),
                entry_count,
                uncompressed_bytes,
                secrets_checked: true,
            };
            let signing_key = load_or_create_signing_key(&self.root)?;
            let signature = sign_manifest(&signing_key, &manifest)?;
            fs::write(
                tmp_dir.join("manifest.json"),
                serde_json::to_vec_pretty(&manifest)?,
            )?;
            fs::write(tmp_dir.join("manifest.sig"), signature)?;
            fs::rename(&tmp_dir, &final_dir)
                .map_err(|e| cache_err(format!("cannot atomically publish cache entry: {e}")))?;
            self.touch_last_access(key);
            Ok(CachePutResult::Stored)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&tmp_dir);
        }
        if matches!(result, Ok(CachePutResult::Stored)) {
            let _ = self.enforce_quota();
        }
        result
    }

    fn verify_entry_dir(&self, key: &Digest, entry: &Path) -> Result<()> {
        let manifest: CacheEntryManifest =
            serde_json::from_slice(&fs::read(entry.join("manifest.json"))?)?;
        let signature = fs::read_to_string(entry.join("manifest.sig"))?;
        let signing_key = load_or_create_signing_key(&self.root)?;
        verify_manifest(&signing_key, &manifest, &signature)?;
        if manifest.namespace != self.namespace
            || manifest.key != *key
            || manifest.trust_domain != self.identity.trust_domain
            || manifest.policy_version != self.identity.policy_version
        {
            return Err(security("cache metadata does not match tenant identity"));
        }
        let (digest, size) = sha256_file(&entry.join("entry.tar.gz"))?;
        if digest != manifest.archive_sha256 || size != manifest.archive_size {
            return Err(security("cache archive integrity check failed"));
        }
        Ok(())
    }

    pub fn status(&self) -> Result<CacheStatus> {
        let entries = self.entries_dir();
        let mut entry_count = 0u64;
        let mut total_bytes = 0u64;
        let mut locked_entries = 0u64;
        let mut oldest: Option<u128> = None;
        let mut newest: Option<u128> = None;
        if entries.is_dir() {
            for entry in fs::read_dir(&entries)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || !entry.file_type()?.is_dir() {
                    continue;
                }
                entry_count += 1;
                total_bytes += dir_size(&entry.path());
                let access = entry_last_access(&entry.path());
                oldest = Some(oldest.map_or(access, |value| value.min(access)));
                newest = Some(newest.map_or(access, |value| value.max(access)));
                if let Ok(key) = Digest::from_hex(&name) {
                    if let Ok(lock) = self.lock_file(&key) {
                        if FileExt::try_lock_exclusive(&lock).is_ok() {
                            let _ = FileExt::unlock(&lock);
                        } else {
                            locked_entries += 1;
                        }
                    }
                }
            }
        }
        let quota_bytes = self.max_size_mb.saturating_mul(1024 * 1024);
        let usage_percent = if quota_bytes == 0 {
            0.0
        } else {
            (total_bytes as f64 / quota_bytes as f64) * 100.0
        };
        Ok(CacheStatus {
            root: self.root.to_string_lossy().to_string(),
            namespace: self.namespace.clone(),
            trust_domain: self.identity.trust_domain.clone(),
            entry_count,
            total_bytes,
            max_size_mb: self.max_size_mb,
            quota_bytes,
            usage_percent,
            oldest_last_access_unix: oldest,
            newest_last_access_unix: newest,
            format_version: CACHE_FORMAT_VERSION,
            locked_entries,
        })
    }

    fn entry_manifests(&self) -> Result<Vec<(Digest, PathBuf, CacheEntryManifest)>> {
        let mut out = Vec::new();
        let entries = self.entries_dir();
        if !entries.is_dir() {
            return Ok(out);
        }
        for entry in fs::read_dir(&entries)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !entry.file_type()?.is_dir() {
                continue;
            }
            let Ok(key) = Digest::from_hex(&name) else {
                continue;
            };
            let manifest_path = entry.path().join("manifest.json");
            let manifest: CacheEntryManifest = match fs::read(&manifest_path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
            {
                Some(m) => m,
                None => continue,
            };
            out.push((key, entry.path(), manifest));
        }
        Ok(out)
    }

    fn entry_dirs(&self) -> Result<Vec<(Digest, PathBuf)>> {
        let mut out = Vec::new();
        let entries = self.entries_dir();
        if !entries.is_dir() {
            return Ok(out);
        }
        for entry in fs::read_dir(&entries)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !entry.file_type()?.is_dir() {
                continue;
            }
            if let Ok(key) = Digest::from_hex(&name) {
                out.push((key, entry.path()));
            }
        }
        Ok(out)
    }

    fn enforce_quota(&self) -> Result<()> {
        let mut manifests = self.entry_manifests()?;
        let mut total: u64 = manifests.iter().map(|(_, path, _)| dir_size(path)).sum();
        let limit = self.max_size_mb.saturating_mul(1024 * 1024);
        if total <= limit {
            return Ok(());
        }
        // Least-recently-used eviction: last access is recorded on cache hits
        // and stores, so hot entries survive quota pressure.
        manifests.sort_by_key(|(_, path, _)| entry_last_access(path));
        for (key, path, _) in manifests {
            if total <= limit {
                break;
            }
            let Ok(lock) = self.lock_file(&key) else {
                continue;
            };
            if FileExt::try_lock_exclusive(&lock).is_err() {
                continue;
            }
            let size = dir_size(&path);
            if fs::remove_dir_all(&path).is_ok() {
                total = total.saturating_sub(size);
            }
            let _ = FileExt::unlock(&lock);
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<CacheVerifyReport> {
        let mut report = CacheVerifyReport::default();
        for (key, path) in self.entry_dirs()? {
            report.checked += 1;
            let _pin = self.pin_entry(&key)?;
            match self.verify_entry_dir(&key, &path) {
                Ok(()) => report.valid += 1,
                Err(_) => report.corrupt.push(key.to_hex()),
            }
        }
        Ok(report)
    }

    /// Remove invalid entries from this namespace. Valid entries are untouched.
    pub fn repair(&self) -> Result<CleanReport> {
        let mut report = CleanReport::default();
        for (key, path) in self.entry_dirs()? {
            let Ok(lock) = self.lock_file(&key) else {
                continue;
            };
            if FileExt::try_lock_exclusive(&lock).is_err() {
                report.skipped_active += 1;
                continue;
            }
            if self.verify_entry_dir(&key, &path).is_err() {
                let size = dir_size(&path);
                if fs::remove_dir_all(&path).is_ok() {
                    report.removed_entries += 1;
                    report.removed_bytes += size;
                }
            }
            let _ = FileExt::unlock(&lock);
        }
        Ok(report)
    }

    pub fn clean_namespace(&self) -> Result<CleanReport> {
        clean_namespace_dir(&self.root, &self.namespace)
    }
}

fn clean_namespace_dir(root: &Path, namespace: &str) -> Result<CleanReport> {
    let mut report = CleanReport::default();
    let ns = root.join("v1").join(namespace);
    let entries = ns.join("entries");
    let locks = ns.join("locks");
    if !entries.is_dir() {
        return Ok(report);
    }
    for entry in fs::read_dir(&entries)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || !entry.file_type()?.is_dir() {
            continue;
        }
        let lock_path = locks.join(format!("{name}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        if FileExt::try_lock_exclusive(&lock).is_err() {
            report.skipped_active += 1;
            continue;
        }
        let size = dir_size(&entry.path());
        if fs::remove_dir_all(entry.path()).is_ok() {
            report.removed_entries += 1;
            report.removed_bytes += size;
        }
        let _ = FileExt::unlock(&lock);
    }
    Ok(report)
}

/// Clean all namespaces under a cache root. Active entries (pinned by a shared or
/// exclusive lock) are skipped, never deleted.
pub fn clean_all(root: &Path) -> Result<CleanReport> {
    let root = fs::canonicalize(root)?;
    let mut total = CleanReport::default();
    let v1 = root.join("v1");
    if !v1.is_dir() {
        return Ok(total);
    }
    for entry in fs::read_dir(&v1)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let namespace = entry.file_name().to_string_lossy().to_string();
        if !namespace.starts_with("ns-") {
            continue;
        }
        let report = clean_namespace_dir(&root, &namespace)?;
        total.removed_entries += report.removed_entries;
        total.removed_bytes += report.removed_bytes;
        total.skipped_active += report.skipped_active;
    }
    Ok(total)
}

pub fn cache_root() -> PathBuf {
    cache_root_default()
}

#[allow(dead_code)]
fn _hash_canonical_json<T: Serialize>(value: &T) -> Result<Digest> {
    let bytes = serde_json::to_vec(value)?;
    let mut h = Sha256::new();
    h.update(&bytes);
    let out = h.finalize();
    let mut b = [0u8; 32];
    b.copy_from_slice(&out);
    Ok(Digest::from_bytes(b))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NamespaceSummary {
    pub namespace: String,
    pub entry_count: u64,
    pub total_bytes: u64,
    pub locked_entries: u64,
    pub oldest_last_access_unix: Option<u128>,
    pub newest_last_access_unix: Option<u128>,
}

fn entry_last_access(path: &Path) -> u128 {
    if let Some(marker) = path.join(".last-access").to_str() {
        if let Ok(text) = fs::read_to_string(marker) {
            if let Ok(value) = text.trim().parse::<u128>() {
                return value;
            }
        }
    }
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

/// Summarize every tenant namespace under a cache root without requiring a caller identity.
pub fn list_namespaces(root: &Path) -> Result<Vec<NamespaceSummary>> {
    let root = fs::canonicalize(root)?;
    let mut out = Vec::new();
    let v1 = root.join("v1");
    if !v1.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(&v1)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let namespace = entry.file_name().to_string_lossy().to_string();
        if !namespace.starts_with("ns-") {
            continue;
        }
        let entries = entry.path().join("entries");
        let mut summary = NamespaceSummary {
            namespace: namespace.clone(),
            entry_count: 0,
            total_bytes: 0,
            locked_entries: 0,
            oldest_last_access_unix: None,
            newest_last_access_unix: None,
        };
        let locks = entry.path().join("locks");
        if entries.is_dir() {
            for item in fs::read_dir(&entries)? {
                let item = item?;
                let name = item.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || !item.file_type()?.is_dir() {
                    continue;
                }
                summary.entry_count += 1;
                summary.total_bytes += dir_size(&item.path());
                let access = entry_last_access(&item.path());
                summary.oldest_last_access_unix = Some(
                    summary
                        .oldest_last_access_unix
                        .map_or(access, |value| value.min(access)),
                );
                summary.newest_last_access_unix = Some(
                    summary
                        .newest_last_access_unix
                        .map_or(access, |value| value.max(access)),
                );
                if let Ok(lock) = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(locks.join(format!("{name}.lock")))
                {
                    if FileExt::try_lock_exclusive(&lock).is_ok() {
                        let _ = FileExt::unlock(&lock);
                    } else {
                        summary.locked_entries += 1;
                    }
                }
            }
        }
        out.push(summary);
    }
    out.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    Ok(out)
}

/// Garbage-collect all namespaces under a cache root using least-recently-used
/// eviction. `max_bytes` is the total cache quota; `per_namespace_bytes` caps
/// each tenant/project namespace independently. Active/pinned entries are
/// skipped. Entries without a recorded access time fall back to directory
/// modification time and evict first.
pub fn gc_all(
    root: &Path,
    max_bytes: Option<u64>,
    per_namespace_bytes: Option<u64>,
) -> Result<CleanReport> {
    let root = fs::canonicalize(root)?;
    let v1 = root.join("v1");
    let mut report = CleanReport::default();
    if !v1.is_dir() {
        return Ok(report);
    }
    let mut all_entries: Vec<(u128, PathBuf, PathBuf, u64)> = Vec::new();
    for namespace in fs::read_dir(&v1)? {
        let namespace = namespace?;
        if !namespace.file_type()?.is_dir() {
            continue;
        }
        let name = namespace.file_name().to_string_lossy().to_string();
        if !name.starts_with("ns-") {
            continue;
        }
        let entries_dir = namespace.path().join("entries");
        let locks_dir = namespace.path().join("locks");
        if !entries_dir.is_dir() {
            continue;
        }
        let mut entries: Vec<(u128, PathBuf, PathBuf, u64)> = Vec::new();
        for item in fs::read_dir(&entries_dir)? {
            let item = item?;
            if !item.file_type()?.is_dir() {
                continue;
            }
            let name = item.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            entries.push((
                entry_last_access(&item.path()),
                item.path(),
                locks_dir.join(format!("{name}.lock")),
                dir_size(&item.path()),
            ));
        }
        entries.sort_by_key(|entry| entry.0);
        if let Some(limit) = per_namespace_bytes {
            let mut total: u64 = entries.iter().map(|entry| entry.3).sum();
            for (_, path, lock_path, size) in &entries {
                if total <= limit {
                    break;
                }
                let Ok(lock) = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(lock_path)
                else {
                    continue;
                };
                if FileExt::try_lock_exclusive(&lock).is_err() {
                    report.skipped_active += 1;
                    continue;
                }
                if fs::remove_dir_all(path).is_ok() {
                    report.removed_entries += 1;
                    report.removed_bytes += size;
                    total = total.saturating_sub(*size);
                }
                let _ = FileExt::unlock(&lock);
            }
            entries.retain(|entry| entry.1.exists());
        }
        all_entries.extend(entries);
    }
    if let Some(limit) = max_bytes {
        let mut total: u64 = all_entries.iter().map(|entry| entry.3).sum();
        all_entries.sort_by_key(|entry| entry.0);
        for (_, path, lock_path, size) in &all_entries {
            if total <= limit {
                break;
            }
            let Ok(lock) = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(lock_path)
            else {
                continue;
            };
            if FileExt::try_lock_exclusive(&lock).is_err() {
                report.skipped_active += 1;
                continue;
            }
            if fs::remove_dir_all(path).is_ok() {
                report.removed_entries += 1;
                report.removed_bytes += size;
                total = total.saturating_sub(*size);
            }
            let _ = FileExt::unlock(&lock);
        }
    }
    Ok(report)
}

fn verify_entry_global(root: &Path, namespace: &str, key: &Digest, dir: &Path) -> Result<()> {
    let manifest: CacheEntryManifest =
        serde_json::from_slice(&fs::read(dir.join("manifest.json"))?)?;
    let signature = fs::read_to_string(dir.join("manifest.sig"))?;
    let signing_key = load_or_create_signing_key(root)?;
    verify_manifest(&signing_key, &manifest, &signature)?;
    if manifest.format_version != CACHE_FORMAT_VERSION {
        return Err(security("unsupported cache format version"));
    }
    if manifest.namespace != namespace || manifest.key != *key {
        return Err(security("cache namespace/key mismatch"));
    }
    if !manifest.secrets_checked {
        return Err(security("cache entry lacks secrets-check assertion"));
    }
    let (digest, size) = sha256_file(&dir.join("entry.tar.gz"))?;
    if digest != manifest.archive_sha256 || size != manifest.archive_size {
        return Err(security("cache archive integrity check failed"));
    }
    Ok(())
}

/// Verify every entry under a cache root (signatures, namespace binding, archive digests).
pub fn verify_all(root: &Path) -> Result<CacheVerifyReport> {
    let root = fs::canonicalize(root)?;
    let mut report = CacheVerifyReport::default();
    for namespace in list_namespaces(&root)? {
        let entries = root.join("v1").join(&namespace.namespace).join("entries");
        for item in fs::read_dir(&entries)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !item.file_type()?.is_dir() {
                continue;
            }
            report.checked += 1;
            match Digest::from_hex(&name).map_err(|_| security("invalid cache entry name")) {
                Ok(key) => {
                    match verify_entry_global(&root, &namespace.namespace, &key, &item.path()) {
                        Ok(()) => report.valid += 1,
                        Err(_) => report
                            .corrupt
                            .push(format!("{}/{}", namespace.namespace, name)),
                    }
                }
                Err(_) => report
                    .corrupt
                    .push(format!("{}/{}", namespace.namespace, name)),
            }
        }
    }
    Ok(report)
}

/// Remove invalid entries under a cache root, skipping entries pinned by active builds.
pub fn repair_all(root: &Path) -> Result<CleanReport> {
    let root = fs::canonicalize(root)?;
    let mut report = CleanReport::default();
    for namespace in list_namespaces(&root)? {
        let ns_dir = root.join("v1").join(&namespace.namespace);
        let entries = ns_dir.join("entries");
        let locks = ns_dir.join("locks");
        for item in fs::read_dir(&entries)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !item.file_type()?.is_dir() {
                continue;
            }
            let lock = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(locks.join(format!("{name}.lock")))?;
            if FileExt::try_lock_exclusive(&lock).is_err() {
                report.skipped_active += 1;
                continue;
            }
            let valid = Digest::from_hex(&name).ok().is_some_and(|key| {
                verify_entry_global(&root, &namespace.namespace, &key, &item.path()).is_ok()
            });
            if !valid {
                let size = dir_size(&item.path());
                if fs::remove_dir_all(item.path()).is_ok() {
                    report.removed_entries += 1;
                    report.removed_bytes += size;
                }
            }
            let _ = FileExt::unlock(&lock);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn identity(tenant: &str) -> CacheIdentity {
        CacheIdentity::standalone(
            tenant,
            "app",
            "default",
            "standalone-local",
            "macos",
            "arm64",
            "toolchains-v1",
            Digest::sha256(b"policy-v1"),
        )
        .unwrap()
    }

    fn write(root: &Path, rel: &str, data: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    #[test]
    fn tenant_namespaces_are_isolated_and_entries_cannot_be_promoted() {
        let root = tempfile::tempdir().unwrap();
        let a = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let b = CacheStore::open(root.path(), identity("tenant-b"), 64).unwrap();
        assert_ne!(a.namespace(), b.namespace());
        let ws_a = tempfile::tempdir().unwrap();
        write(ws_a.path(), "dist/app.txt", b"tenant-a-data");
        let key = Digest::sha256(b"stage-a");
        assert_eq!(
            a.put(
                &key,
                ws_a.path(),
                &["dist".into()],
                &SecretRedactor::new(),
                "toolchains-v1"
            )
            .unwrap(),
            CachePutResult::Stored
        );
        let ws_b = tempfile::tempdir().unwrap();
        assert!(matches!(
            b.get(&key, ws_b.path()).unwrap(),
            CacheGetResult::Miss
        ));
        // Simulate a malicious copy of A's entry into B's namespace directory.
        let src = a.entry_dir(&key);
        let dst = b.entry_dir(&key);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        copy_dir(&src, &dst);
        let result = b.get(&key, ws_b.path()).unwrap();
        assert!(
            matches!(result, CacheGetResult::Rejected { .. }),
            "unexpected: {result:?}"
        );
        assert!(!ws_b.path().join("dist/app.txt").exists());
    }

    fn copy_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let target = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    #[test]
    fn restoration_roundtrips_and_detects_tampering() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let ws = tempfile::tempdir().unwrap();
        write(ws.path(), "dist/index.html", b"<h1>hi</h1>");
        write(ws.path(), "dist/app.sh", b"#!/bin/sh\necho hi\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                ws.path().join("dist/app.sh"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let key = Digest::sha256(b"static-stage");
        assert_eq!(
            store
                .put(
                    &key,
                    ws.path(),
                    &["dist".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        );
        let target = tempfile::tempdir().unwrap();
        match store.get(&key, target.path()).unwrap() {
            CacheGetResult::Hit { paths, .. } => assert_eq!(paths, vec!["dist".to_string()]),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            fs::read(target.path().join("dist/index.html")).unwrap(),
            b"<h1>hi</h1>"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(
                fs::metadata(target.path().join("dist/app.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o111
                    != 0
            );
        }
        // Restoring twice is deterministic and replaces existing output.
        fs::write(target.path().join("dist/index.html"), b"stale").unwrap();
        assert!(matches!(
            store.get(&key, target.path()).unwrap(),
            CacheGetResult::Hit { .. }
        ));
        assert_eq!(
            fs::read(target.path().join("dist/index.html")).unwrap(),
            b"<h1>hi</h1>"
        );
        // Modify the archive bytes without changing the manifest.
        let archive = store.entry_dir(&key).join("entry.tar.gz");
        let mut bytes = fs::read(&archive).unwrap();
        bytes.push(0);
        fs::write(&archive, bytes).unwrap();
        let before = fs::read(target.path().join("dist/index.html")).unwrap();
        assert!(matches!(
            store.get(&key, target.path()).unwrap(),
            CacheGetResult::Rejected { .. }
        ));
        assert_eq!(
            fs::read(target.path().join("dist/index.html")).unwrap(),
            before
        );
    }

    #[test]
    fn gc_evicts_least_recently_used_and_reports_metrics() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let ws = tempfile::tempdir().unwrap();
        write(ws.path(), "dist/data.bin", &vec![b'a'; 4096]);
        let key1 = Digest::sha256(b"gc-entry-1");
        let key2 = Digest::sha256(b"gc-entry-2");
        for key in [&key1, &key2] {
            assert_eq!(
                store
                    .put(
                        key,
                        ws.path(),
                        &["dist".into()],
                        &SecretRedactor::new(),
                        "toolchains-v1"
                    )
                    .unwrap(),
                CachePutResult::Stored
            );
        }
        fs::write(store.access_marker_path(&key1), "100").unwrap();
        fs::write(store.access_marker_path(&key2), "200").unwrap();
        let status = store.status().unwrap();
        assert_eq!(status.oldest_last_access_unix, Some(100));
        assert_eq!(status.newest_last_access_unix, Some(200));
        assert!(status.total_bytes > 0);
        assert!(status.usage_percent > 0.0);
        let entry_size = dir_size(&store.entry_dir(&key1));
        let report = gc_all(root.path(), None, Some(entry_size)).unwrap();
        assert_eq!(report.removed_entries, 1);
        assert!(!store.entry_dir(&key1).exists());
        assert!(store.entry_dir(&key2).exists());
        let summaries = list_namespaces(root.path()).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].entry_count, 1);
        assert_eq!(summaries[0].newest_last_access_unix, Some(200));
    }

    #[test]
    fn secrets_never_enter_cache_even_across_scan_chunks() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let ws = tempfile::tempdir().unwrap();
        let secret = "sk-live-super-secret-token-1234567890";
        let mut data = vec![b'a'; 65530];
        data.extend_from_slice(secret.as_bytes());
        data.extend_from_slice(b"tail");
        write(ws.path(), "dist/config.txt", &data);
        let mut redactor = SecretRedactor::new();
        redactor.add_secret(secret);
        let key = Digest::sha256(b"secret-stage");
        assert_eq!(
            store
                .put(
                    &key,
                    ws.path(),
                    &["dist".into()],
                    &redactor,
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::SkippedSecret
        );
        assert!(!store.entry_dir(&key).exists());
        let mut redactor_without = SecretRedactor::new();
        let key2 = Digest::sha256(b"no-secret-stage");
        redactor_without.add_secret("different-secret");
        assert_eq!(
            store
                .put(
                    &key2,
                    ws.path(),
                    &["dist".into()],
                    &redactor_without,
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        );
    }

    #[test]
    fn stage_keys_change_with_build_inputs_and_track_secret_digest() {
        let mut fp = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            plan_digest: Digest::sha256(b"plan"),
            stage_id: "build".into(),
            stage_digest: Digest::sha256(b"stage"),
            dependency_keys: vec![("install".into(), Digest::sha256(b"install"))],
            platform: "macos".into(),
            architecture: "arm64".into(),
            policy_version: Digest::sha256(b"policy"),
            toolchain_fingerprint: "node-22-sha".into(),
            relevant_inputs_digest: Digest::sha256(b"lockfile"),
            environment: BTreeMap::from([("NODE_ENV".into(), "production".into())]),
            secret_environment_digest: None,
            provider_versions: vec![("node".into(), "0.1.0".into())],
        };
        let base = compute_stage_cache_key(&fp);
        assert_eq!(base, compute_stage_cache_key(&fp));
        assert!(!format!("{base:?}").contains("SECRET"));
        fp.source_tree_digest = Digest::sha256(b"source-changed");
        assert_ne!(base, compute_stage_cache_key(&fp));
        let mut fp2 = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            ..fp.clone()
        };
        fp2.relevant_inputs_digest = Digest::sha256(b"lockfile-changed");
        assert_ne!(base, compute_stage_cache_key(&fp2));
        let mut fp3 = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            ..fp.clone()
        };
        fp3.policy_version = Digest::sha256(b"policy-v2");
        assert_ne!(base, compute_stage_cache_key(&fp3));
        let mut fp4 = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            ..fp.clone()
        };
        fp4.environment
            .insert("NODE_ENV".into(), "development".into());
        assert_ne!(base, compute_stage_cache_key(&fp4));
        let mut fp5 = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            ..fp.clone()
        };
        fp5.toolchain_fingerprint = "node-20-sha".into();
        assert_ne!(base, compute_stage_cache_key(&fp5));
        let mut fp6 = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            ..fp.clone()
        };
        fp6.secret_environment_digest = Some(Digest::sha256(b"secret-a"));
        let secret_a = compute_stage_cache_key(&fp6);
        assert_ne!(base, secret_a);
        let mut fp7 = StageFingerprint {
            source_tree_digest: Digest::sha256(b"source"),
            ..fp.clone()
        };
        fp7.secret_environment_digest = Some(Digest::sha256(b"secret-a"));
        assert_eq!(secret_a, compute_stage_cache_key(&fp7));
        fp7.secret_environment_digest = Some(Digest::sha256(b"secret-b"));
        assert_ne!(secret_a, compute_stage_cache_key(&fp7));
        fp7.secret_environment_digest = None;
        assert_ne!(secret_a, compute_stage_cache_key(&fp7));
    }

    #[test]
    fn secret_environment_digest_is_keyed_stable_and_sensitive() {
        let root_one = tempfile::tempdir().unwrap();
        let root_two = tempfile::tempdir().unwrap();
        let store_one = CacheStore::open(root_one.path(), identity("tenant-a"), 1).unwrap();
        let store_one_reopened =
            CacheStore::open(root_one.path(), identity("tenant-a"), 1).unwrap();
        let store_two = CacheStore::open(root_two.path(), identity("tenant-a"), 1).unwrap();
        let secrets = BTreeMap::from([
            ("ARBITRARY_RUNTIME_FLAG".into(), "value-one".into()),
            ("NPM_TOKEN".into(), "abc-secret-value".into()),
        ]);
        let digest_one = store_one.secret_environment_digest(&secrets).unwrap();
        assert_eq!(
            digest_one,
            store_one_reopened
                .secret_environment_digest(&secrets)
                .unwrap()
        );
        assert_eq!(
            digest_one,
            store_one.secret_environment_digest(&secrets).unwrap()
        );
        assert_ne!(
            digest_one,
            store_two.secret_environment_digest(&secrets).unwrap()
        );
        let mut changed_value = secrets.clone();
        changed_value.insert("ARBITRARY_RUNTIME_FLAG".into(), "value-two".into());
        assert_ne!(
            digest_one,
            store_one.secret_environment_digest(&changed_value).unwrap()
        );
        let mut changed_name = secrets.clone();
        let removed = changed_name.remove("ARBITRARY_RUNTIME_FLAG").unwrap();
        changed_name.insert("SOME_OTHER_OPAQUE_NAME".into(), removed);
        assert_ne!(
            digest_one,
            store_one.secret_environment_digest(&changed_name).unwrap()
        );
        let mut empty_value = secrets.clone();
        empty_value.insert("EMPTY_SECRET".into(), String::new());
        assert_ne!(
            digest_one,
            store_one.secret_environment_digest(&empty_value).unwrap()
        );
        let rendered = digest_one.to_string();
        assert!(!rendered.contains("abc-secret-value"));
        assert!(!rendered.contains("value-one"));
        let mut without_anything = secrets.clone();
        without_anything.clear();
        assert_ne!(
            digest_one,
            store_one
                .secret_environment_digest(&without_anything)
                .unwrap()
        );
        let ephemeral_one = ephemeral_secret_environment_digest(&secrets).unwrap();
        let ephemeral_two = ephemeral_secret_environment_digest(&secrets).unwrap();
        assert_ne!(ephemeral_one, ephemeral_two);
        assert_ne!(ephemeral_one, digest_one);
    }

    #[test]
    fn secret_environment_hmac_matches_reference_vector() {
        let secrets = BTreeMap::from([
            ("ARBITRARY_RUNTIME_FLAG".into(), "value-one".into()),
            ("NPM_TOKEN".into(), "abc-secret-value".into()),
        ]);
        let digest = hmac_sha256_secret_environment(&[0x0b; 32], &secrets);
        assert_eq!(
            digest,
            Digest::from_hex("c6624269b574b6213a693926152399c9f2855e63e46886267c70849de242c736")
                .unwrap()
        );
    }

    #[test]
    fn pinned_entries_survive_cleanup_and_quota_gc() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 1).unwrap();
        let ws = tempfile::tempdir().unwrap();
        write(ws.path(), "dist/big.bin", &vec![b'a'; 600 * 1024]);
        let key1 = Digest::sha256(b"pinned");
        assert_eq!(
            store
                .put(
                    &key1,
                    ws.path(),
                    &["dist".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        );
        let pin = store.pin_entry(&key1).unwrap();
        let cleaned = store.clean_namespace().unwrap();
        assert_eq!(cleaned.removed_entries, 0);
        assert_eq!(cleaned.skipped_active, 1);
        assert!(store.entry_dir(&key1).is_dir());
        // A second entry exceeds the 1 MiB quota, but the pinned entry must not be evicted.
        let ws2 = tempfile::tempdir().unwrap();
        write(ws2.path(), "dist/big2.bin", &vec![b'b'; 600 * 1024]);
        let key2 = Digest::sha256(b"second");
        assert_eq!(
            store
                .put(
                    &key2,
                    ws2.path(),
                    &["dist".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        );
        assert!(store.entry_dir(&key1).is_dir(), "pinned entry was evicted");
        drop(pin);
        let cleaned = store.clean_namespace().unwrap();
        assert_eq!(cleaned.removed_entries, 2);
    }

    #[test]
    fn corruption_is_reported_and_repaired() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let ws = tempfile::tempdir().unwrap();
        write(ws.path(), "dist/a", b"hello");
        let good = Digest::sha256(b"good");
        let bad = Digest::sha256(b"bad");
        store
            .put(
                &good,
                ws.path(),
                &["dist".into()],
                &SecretRedactor::new(),
                "toolchains-v1",
            )
            .unwrap();
        store
            .put(
                &bad,
                ws.path(),
                &["dist".into()],
                &SecretRedactor::new(),
                "toolchains-v1",
            )
            .unwrap();
        fs::write(store.entry_dir(&bad).join("manifest.json"), b"not-json").unwrap();
        let report = store.verify().unwrap();
        assert_eq!(report.checked, 2);
        assert_eq!(report.valid, 1);
        assert_eq!(report.corrupt, vec![bad.to_hex()]);
        let repaired = store.repair().unwrap();
        assert_eq!(repaired.removed_entries, 1);
        assert!(store.entry_dir(&good).is_dir());
        assert!(!store.entry_dir(&bad).exists());
    }

    #[test]
    fn concurrent_writers_publish_a_consistent_entry() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"contended");
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for index in 0..4u8 {
            let store = store.clone();
            let barrier = barrier.clone();
            let root = root.path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                let ws = tempfile::tempdir_in(root).unwrap();
                let data = vec![b'a' + index; 128 * 1024];
                write(ws.path(), "dist/data.bin", &data);
                barrier.wait();
                store
                    .put(
                        &key,
                        ws.path(),
                        &["dist".into()],
                        &SecretRedactor::new(),
                        "toolchains-v1",
                    )
                    .unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let target = tempfile::tempdir().unwrap();
        assert!(matches!(
            store.get(&key, target.path()).unwrap(),
            CacheGetResult::Hit { .. }
        ));
        let bytes = fs::read(target.path().join("dist/data.bin")).unwrap();
        assert_eq!(bytes.len(), 128 * 1024);
        assert!(bytes.iter().all(|b| *b == bytes[0]));
        assert!(store.verify().unwrap().corrupt.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn caches_symlinks_with_long_targets() {
        let root = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"long-symlink");
        let long_segment = "very-long-package-segment-for-ustar-extension-testing";
        let target_dir = format!(
            "dist/.pnpm/@scope+pkg@1.0.0_peer@2.0.0/node_modules/{long_segment}/nested/{long_segment}/target"
        );
        write(ws.path(), &format!("{target_dir}/file.txt"), b"ok");
        let link = ws.path().join("dist/link");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        let target = format!(
            ".pnpm/@scope+pkg@1.0.0_peer@2.0.0/node_modules/{long_segment}/nested/{long_segment}/target"
        );
        assert!(target.len() > 100);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            store
                .put(
                    &key,
                    ws.path(),
                    &["dist".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        ));
        let target_ws = tempfile::tempdir().unwrap();
        assert!(matches!(
            store.get(&key, target_ws.path()).unwrap(),
            CacheGetResult::Hit { .. }
        ));
        assert_eq!(
            fs::read_link(target_ws.path().join("dist/link")).unwrap(),
            std::path::PathBuf::from(&target)
        );
    }

    #[cfg(unix)]
    #[test]
    fn caches_internal_symlinks_crossing_stage_paths() {
        let root = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"cross-path-symlink");
        write(
            ws.path(),
            "node_modules/pkg/index.js",
            b"module.exports = 1;",
        );
        fs::create_dir_all(ws.path().join(".next/node_modules")).unwrap();
        fs::write(ws.path().join(".next/BUILD_ID"), b"build").unwrap();
        std::os::unix::fs::symlink(
            "../../node_modules/pkg",
            ws.path().join(".next/node_modules/pkg"),
        )
        .unwrap();
        assert!(matches!(
            store
                .put(
                    &key,
                    ws.path(),
                    &[".next".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        ));
        let target_ws = tempfile::tempdir().unwrap();
        assert!(matches!(
            store.get(&key, target_ws.path()).unwrap(),
            CacheGetResult::Hit { .. }
        ));
        assert_eq!(
            fs::read_link(target_ws.path().join(".next/node_modules/pkg")).unwrap(),
            std::path::PathBuf::from("../../node_modules/pkg")
        );
        assert!(!target_ws.path().join("node_modules").exists());
    }

    #[test]
    fn preflight_entry_validation_accepts_valid_and_rejects_tampering() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-preflight"), 64).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        write(workspace.path(), "dist/app.txt", b"ok");
        let key = Digest::sha256(b"preflight-key");
        assert_eq!(
            store
                .put(
                    &key,
                    workspace.path(),
                    &["dist".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        );
        assert!(store.has_valid_entry(&key).unwrap());
        // Tampering with the signed manifest must fail the preflight check.
        let manifest_path = store.entry_dir(&key).join("manifest.json");
        let manifest = fs::read_to_string(&manifest_path).unwrap();
        fs::write(
            &manifest_path,
            manifest.replace("toolchains-v1", "toolchains-v2"),
        )
        .unwrap();
        assert!(!store.has_valid_entry(&key).unwrap());
        // Remove the entry and store a fresh one; a missing archive must fail.
        fs::remove_dir_all(store.entry_dir(&key)).unwrap();
        let key2 = Digest::sha256(b"preflight-key-2");
        assert_eq!(
            store
                .put(
                    &key2,
                    workspace.path(),
                    &["dist".into()],
                    &SecretRedactor::new(),
                    "toolchains-v1"
                )
                .unwrap(),
            CachePutResult::Stored
        );
        fs::remove_file(store.entry_dir(&key2).join("entry.tar.gz")).unwrap();
        assert!(!store.has_valid_entry(&key2).unwrap());
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_manifest_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            let _ = serde_json::from_slice::<CacheEntryManifest>(&bytes);
        }

        #[test]
        fn unsafe_cache_paths_are_always_rejected(suffix in "[a-zA-Z0-9_/.-]{0,40}") {
            let parent = format!("../{suffix}");
            let absolute = format!("/{suffix}");
            let nested = format!("dist/../../{suffix}");
            prop_assert!(validate_cache_path(&parent).is_err());
            prop_assert!(validate_cache_path(&absolute).is_err());
            prop_assert!(validate_cache_path(&nested).is_err());
        }

        #[test]
        fn valid_cache_paths_are_accepted(prefix in "[a-z][a-z0-9_-]{0,8}", suffix in "[a-zA-Z0-9_-][a-zA-Z0-9_-]{0,19}") {
            let path = format!("{prefix}/{suffix}");
            prop_assert!(validate_cache_path(&path).is_ok());
        }

        #[test]
        fn stage_fingerprints_are_deterministic_and_sensitive(input in any::<u8>()) {
            let mut fp = StageFingerprint {
                source_tree_digest: Digest::sha256(b"source"),
                plan_digest: Digest::sha256(b"plan"),
                stage_id: format!("stage-{input}"),
                stage_digest: Digest::sha256(b"stage"),
                dependency_keys: vec![("install".into(), Digest::sha256(b"install"))],
                platform: "linux".into(),
                architecture: "x86_64".into(),
                policy_version: Digest::sha256(b"policy"),
                toolchain_fingerprint: "toolchains-v1".into(),
                relevant_inputs_digest: Digest::sha256(b"lockfile"),
                environment: BTreeMap::from([("CI".into(), "true".into())]),
                secret_environment_digest: None,
                provider_versions: vec![("node".into(), "0.1.0".into())],
            };
            let key1 = compute_stage_cache_key(&fp);
            let key2 = compute_stage_cache_key(&fp);
            prop_assert_eq!(&key1, &key2);
            fp.stage_id.push('x');
            prop_assert_ne!(key1, compute_stage_cache_key(&fp));
        }
    }
}
