//! Signing key ring, key lifecycle, and pluggable key providers.
//!
//! The file backend stores Ed25519 key metadata in keyring.json and private
//! key material in secrets/<key_id>.key with 0600 permissions. The external
//! command backend keeps only public metadata in the keyring and delegates
//! signing and key generation to an operator-supplied KMS bridge command
//! (LINGOPACK_SIGNING_KMS_COMMAND); private keys never enter this process.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use fs2::FileExt;
use lingopack_core::digest::Digest;
use lingopack_core::LingoPackError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use zeroize::Zeroize;

use crate::attestation::{
    decode_public_key_hex, parse_rfc3339, verify_raw_ed25519, SIGNING_ALGORITHM,
};

const KEYRING_FILE: &str = "keyring.json";
const KEYRING_LOCK_FILE: &str = ".keyring.lock";
const SECRETS_DIR: &str = "secrets";
const KEYRING_SCHEMA_VERSION: u32 = 1;
const MIN_TTL_DAYS: u32 = 1;
const MAX_TTL_DAYS: u32 = 3650;
const MAX_EXTERNAL_STDERR_CHARS: usize = 400;

/// Lifecycle status of a signing key.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// May sign new attestations while within its not_before/expires_at window.
    Active,
    /// No longer used for signing; kept for verifying historical attestations.
    Retired,
    /// Compromised or withdrawn; must not sign and must be rejected by verifiers.
    Revoked,
}

impl KeyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyStatus::Active => "active",
            KeyStatus::Retired => "retired",
            KeyStatus::Revoked => "revoked",
        }
    }
}

/// Public metadata for a signing key. Never contains private key bytes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyRecord {
    pub key_id: String,
    pub tenant: String,
    pub algorithm: String,
    pub public_key: String,
    pub status: KeyStatus,
    pub created_at: String,
    pub not_before: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    /// Backend that produced the key: file or external-command.
    #[serde(default = "default_key_source")]
    pub source: String,
}

fn default_key_source() -> String {
    "file".into()
}

/// Options for rotating in a new signing key.
#[derive(Clone, Debug)]
pub struct RotateOptions {
    pub tenant: String,
    /// Start of the key validity window; defaults to now.
    pub not_before: Option<DateTime<Utc>>,
    /// Explicit expiry; when absent, ttl_days is used.
    pub expires_at: Option<DateTime<Utc>>,
    /// Lifetime in days when expires_at is not set (default 90).
    pub ttl_days: u32,
    /// Retire the currently active key for the tenant (default true).
    pub retire_previous: bool,
}

impl RotateOptions {
    pub fn new(tenant: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
            not_before: None,
            expires_at: None,
            ttl_days: 90,
            retire_previous: true,
        }
    }
}

/// Errors produced by key providers.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("keyring I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("keyring JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("signing keyring is corrupt: {0}")]
    Corrupt(String),
    #[error("invalid key request: {0}")]
    Invalid(String),
    #[error("signing key '{key_id}' was not found for tenant '{tenant}'")]
    NotFound { tenant: String, key_id: String },
    #[error("no active signing key for tenant '{tenant}' exists; rotate a key first")]
    NoActiveKey { tenant: String },
    #[error("signing key '{key_id}' is {status} and cannot be used for signing")]
    NotUsable { key_id: String, status: String },
    #[error("signing key '{key_id}' is not valid before {not_before}")]
    NotYetValid { key_id: String, not_before: String },
    #[error("signing key '{key_id}' expired at {expires_at}")]
    Expired { key_id: String, expires_at: String },
    #[error("external KMS command error: {0}")]
    External(String),
}

impl From<KeyError> for LingoPackError {
    fn from(error: KeyError) -> Self {
        LingoPackError::Artifact(error.to_string())
    }
}

/// Pluggable key lifecycle and signing backend.
pub trait KeyProvider: Send + Sync {
    /// Backend identifier: file or external-command.
    fn kind(&self) -> &'static str;

    fn list_keys(&self, tenant: &str) -> std::result::Result<Vec<KeyRecord>, KeyError>;

    fn get_key(&self, tenant: &str, key_id: &str) -> std::result::Result<KeyRecord, KeyError>;

    /// The currently valid active key for a tenant (newest not_before).
    fn active_key(&self, tenant: &str) -> std::result::Result<KeyRecord, KeyError>;

    /// Sign a raw message with a specific key. Implementations must refuse
    /// keys that are retired, revoked, not yet valid, or expired.
    fn sign(
        &self,
        tenant: &str,
        key_id: &str,
        message: &[u8],
    ) -> std::result::Result<String, KeyError>;

    fn rotate(&self, options: &RotateOptions) -> std::result::Result<KeyRecord, KeyError>;

    fn revoke(
        &self,
        tenant: &str,
        key_id: &str,
        reason: Option<&str>,
    ) -> std::result::Result<KeyRecord, KeyError>;

    fn retire(&self, tenant: &str, key_id: &str) -> std::result::Result<KeyRecord, KeyError>;
}

/// Resolve the default key ring directory from the environment.
pub fn default_keyring_dir() -> PathBuf {
    if let Some(value) = std::env::var_os("LINGOPACK_SIGNING_KEYRING_DIR") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("lingopack/signing-keyring");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".config/lingopack/signing-keyring");
        }
    }
    std::env::temp_dir().join("lingopack-signing-keyring")
}

/// Derive the key id from a hex Ed25519 public key (first 16 hex chars of
/// SHA-256 over the raw public key, matching the local signing convention).
pub fn key_id_for_public_key(public_key_hex: &str) -> std::result::Result<String, KeyError> {
    let public_bytes =
        decode_public_key_hex(public_key_hex).map_err(|e| KeyError::Invalid(e.to_string()))?;
    Ok(Digest::sha256(public_bytes).short())
}

/// Validate a key record: shape, derivable key id, and RFC 3339 timestamps.
pub fn validate_key_record(record: &KeyRecord) -> std::result::Result<(), KeyError> {
    if record.algorithm != SIGNING_ALGORITHM {
        return Err(KeyError::Corrupt(format!(
            "key '{}' uses unsupported algorithm '{}'",
            record.key_id, record.algorithm
        )));
    }
    if record.tenant.trim().is_empty() {
        return Err(KeyError::Corrupt(format!(
            "key '{}' has an empty tenant",
            record.key_id
        )));
    }
    let derived = key_id_for_public_key(&record.public_key)?;
    if derived != record.key_id {
        return Err(KeyError::Corrupt(format!(
            "key id '{}' does not match its public key",
            record.key_id
        )));
    }
    let public_bytes =
        decode_public_key_hex(&record.public_key).map_err(|e| KeyError::Corrupt(e.to_string()))?;
    VerifyingKey::from_bytes(&public_bytes).map_err(|_| {
        KeyError::Corrupt(format!(
            "key '{}' is not a valid Ed25519 public key",
            record.key_id
        ))
    })?;
    parse_timestamp(&record.created_at, "created_at")?;
    let not_before = parse_timestamp(&record.not_before, "not_before")?;
    let expires_at = parse_timestamp(&record.expires_at, "expires_at")?;
    if expires_at <= not_before {
        return Err(KeyError::Corrupt(format!(
            "key '{}' expires before its not_before time",
            record.key_id
        )));
    }
    Ok(())
}

fn parse_timestamp(value: &str, field: &str) -> std::result::Result<DateTime<Utc>, KeyError> {
    parse_rfc3339(value, field)
        .map_err(|_| KeyError::Corrupt(format!("{field} is not a valid RFC 3339 timestamp")))
}

fn format_timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn check_key_usable(record: &KeyRecord, now: DateTime<Utc>) -> std::result::Result<(), KeyError> {
    match record.status {
        KeyStatus::Active => {}
        other => {
            return Err(KeyError::NotUsable {
                key_id: record.key_id.clone(),
                status: other.as_str().into(),
            })
        }
    }
    let not_before = parse_timestamp(&record.not_before, "not_before")?;
    let expires_at = parse_timestamp(&record.expires_at, "expires_at")?;
    if now < not_before {
        return Err(KeyError::NotYetValid {
            key_id: record.key_id.clone(),
            not_before: record.not_before.clone(),
        });
    }
    if now >= expires_at {
        return Err(KeyError::Expired {
            key_id: record.key_id.clone(),
            expires_at: record.expires_at.clone(),
        });
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyRingFile {
    schema_version: u32,
    #[serde(default)]
    keys: Vec<KeyRecord>,
}

impl Default for KeyRingFile {
    fn default() -> Self {
        Self {
            schema_version: KEYRING_SCHEMA_VERSION,
            keys: Vec::new(),
        }
    }
}

struct RingStore {
    root: PathBuf,
}

struct RingLock {
    lock_file: File,
    root: PathBuf,
    ring: KeyRingFile,
    dirty: bool,
}

impl RingLock {
    fn save(&mut self) -> std::result::Result<(), KeyError> {
        if !self.dirty {
            return Ok(());
        }
        let bytes = serde_json::to_vec_pretty(&self.ring)?;
        write_atomic(&self.root.join(KEYRING_FILE), &bytes, 0o600)?;
        self.dirty = false;
        Ok(())
    }

    fn find_mut(&mut self, tenant: &str, key_id: &str) -> Option<&mut KeyRecord> {
        self.ring
            .keys
            .iter_mut()
            .find(|record| record.tenant == tenant && record.key_id == key_id)
    }

    fn find(&self, tenant: &str, key_id: &str) -> Option<&KeyRecord> {
        self.ring
            .keys
            .iter()
            .find(|record| record.tenant == tenant && record.key_id == key_id)
    }
}

impl Drop for RingLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.lock_file);
    }
}

impl RingStore {
    fn open(root: PathBuf) -> std::result::Result<Self, KeyError> {
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn lock(&self) -> std::result::Result<RingLock, KeyError> {
        let lock_path = self.root.join(KEYRING_LOCK_FILE);
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file
            .lock_exclusive()
            .map_err(|e| KeyError::Corrupt(format!("cannot lock keyring: {e}")))?;
        let ring = self.read_ring()?;
        Ok(RingLock {
            lock_file,
            root: self.root.clone(),
            ring,
            dirty: false,
        })
    }

    fn read_ring(&self) -> std::result::Result<KeyRingFile, KeyError> {
        let path = self.root.join(KEYRING_FILE);
        if !path.exists() {
            return Ok(KeyRingFile::default());
        }
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(KeyError::Corrupt(
                "keyring.json must be a regular file".into(),
            ));
        }
        let bytes = fs::read(&path)?;
        let ring: KeyRingFile = serde_json::from_slice(&bytes)?;
        if ring.schema_version != KEYRING_SCHEMA_VERSION {
            return Err(KeyError::Corrupt(format!(
                "unsupported keyring schema version {}",
                ring.schema_version
            )));
        }
        for record in &ring.keys {
            validate_key_record(record)?;
        }
        Ok(ring)
    }

    fn secrets_dir(&self) -> PathBuf {
        self.root.join(SECRETS_DIR)
    }

    fn write_secret(&self, key_id: &str, secret_hex: &str) -> std::result::Result<(), KeyError> {
        let dir = self.secrets_dir();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        write_atomic(
            &dir.join(format!("{key_id}.key")),
            secret_hex.as_bytes(),
            0o600,
        )
    }

    fn read_secret(&self, key_id: &str) -> std::result::Result<SigningKey, KeyError> {
        let path = self.secrets_dir().join(format!("{key_id}.key"));
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                KeyError::Corrupt(format!(
                    "private key material for '{key_id}' is missing from the keyring"
                ))
            } else {
                KeyError::Io(error)
            }
        })?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(KeyError::Corrupt(
                "private key material must be a regular file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(KeyError::Corrupt(format!(
                    "private key file for '{key_id}' is group/world accessible; expected 0600"
                )));
            }
        }
        let text = fs::read_to_string(&path)?;
        let mut bytes = hex::decode(text.trim()).map_err(|_| {
            KeyError::Corrupt(format!(
                "private key material for '{key_id}' is not valid hex"
            ))
        })?;
        if bytes.len() != 32 {
            bytes.zeroize();
            return Err(KeyError::Corrupt(format!(
                "private key material for '{key_id}' has an invalid length"
            )));
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes);
        bytes.zeroize();
        let key = SigningKey::from_bytes(&secret);
        secret.zeroize();
        Ok(key)
    }

    fn remove_secret(&self, key_id: &str) {
        let _ = fs::remove_file(self.secrets_dir().join(format!("{key_id}.key")));
    }

    fn list_for_tenant(&self, ring: &KeyRingFile, tenant: &str) -> Vec<KeyRecord> {
        let mut keys: Vec<KeyRecord> = ring
            .keys
            .iter()
            .filter(|record| record.tenant == tenant)
            .cloned()
            .collect();
        keys.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.key_id.cmp(&right.key_id))
        });
        keys
    }
}

/// File-backed key provider using Ed25519 secret files with 0600 permissions.
pub struct FileKeyProvider {
    store: RingStore,
}

impl FileKeyProvider {
    pub fn open(root: impl Into<PathBuf>) -> std::result::Result<Self, KeyError> {
        let store = RingStore::open(root.into())?;
        fs::create_dir_all(store.secrets_dir())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(store.secrets_dir(), fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { store })
    }

    pub fn root(&self) -> &Path {
        &self.store.root
    }
}

impl KeyProvider for FileKeyProvider {
    fn kind(&self) -> &'static str {
        "file"
    }

    fn list_keys(&self, tenant: &str) -> std::result::Result<Vec<KeyRecord>, KeyError> {
        let lock = self.store.lock()?;
        Ok(self.store.list_for_tenant(&lock.ring, tenant))
    }

    fn get_key(&self, tenant: &str, key_id: &str) -> std::result::Result<KeyRecord, KeyError> {
        let lock = self.store.lock()?;
        lock.find(tenant, key_id)
            .cloned()
            .ok_or_else(|| KeyError::NotFound {
                tenant: tenant.into(),
                key_id: key_id.into(),
            })
    }

    fn active_key(&self, tenant: &str) -> std::result::Result<KeyRecord, KeyError> {
        let lock = self.store.lock()?;
        let now = Utc::now();
        // Prefer the most recently rotated key: insertion order in the ring
        // breaks same-second timestamp ties deterministically.
        lock.ring
            .keys
            .iter()
            .enumerate()
            .filter(|(_, record)| record.tenant == tenant && record.status == KeyStatus::Active)
            .filter(|(_, record)| check_key_usable(record, now).is_ok())
            .max_by_key(|(index, _)| *index)
            .map(|(_, record)| record.clone())
            .ok_or_else(|| KeyError::NoActiveKey {
                tenant: tenant.into(),
            })
    }

    fn sign(
        &self,
        tenant: &str,
        key_id: &str,
        message: &[u8],
    ) -> std::result::Result<String, KeyError> {
        let lock = self.store.lock()?;
        let record = lock
            .find(tenant, key_id)
            .cloned()
            .ok_or_else(|| KeyError::NotFound {
                tenant: tenant.into(),
                key_id: key_id.into(),
            })?;
        check_key_usable(&record, Utc::now())?;
        let signing = self.store.read_secret(key_id)?;
        let signature = signing.sign(message);
        Ok(hex::encode(signature.to_bytes()))
    }

    fn rotate(&self, options: &RotateOptions) -> std::result::Result<KeyRecord, KeyError> {
        let (not_before, expires_at, now) = key_window(options)?;
        let mut lock = self.store.lock()?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|error| {
            KeyError::Corrupt(format!(
                "cannot obtain OS randomness for signing key: {error}"
            ))
        })?;
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        let public_hex = hex::encode(signing.verifying_key().to_bytes());
        let key_id = key_id_for_public_key(&public_hex)?;
        if lock.ring.keys.iter().any(|record| record.key_id == key_id) {
            return Err(KeyError::Corrupt(format!(
                "generated key id '{key_id}' already exists in the keyring"
            )));
        }
        let retired_ids = if options.retire_previous {
            retire_active_keys(&mut lock.ring, &options.tenant, now)
        } else {
            Vec::new()
        };
        self.store
            .write_secret(&key_id, &hex::encode(signing.to_bytes()))?;
        let record = KeyRecord {
            key_id,
            tenant: options.tenant.clone(),
            algorithm: SIGNING_ALGORITHM.into(),
            public_key: public_hex,
            status: KeyStatus::Active,
            created_at: format_timestamp(now),
            not_before: format_timestamp(not_before),
            expires_at: format_timestamp(expires_at),
            retired_at: None,
            revoked_at: None,
            revocation_reason: None,
            source: "file".into(),
        };
        lock.ring.keys.push(record.clone());
        lock.dirty = true;
        lock.save()?;
        for retired_id in retired_ids {
            self.store.remove_secret(&retired_id);
        }
        Ok(record)
    }

    fn revoke(
        &self,
        tenant: &str,
        key_id: &str,
        reason: Option<&str>,
    ) -> std::result::Result<KeyRecord, KeyError> {
        let mut lock = self.store.lock()?;
        let now = Utc::now();
        let updated = {
            let record = lock
                .find_mut(tenant, key_id)
                .ok_or_else(|| KeyError::NotFound {
                    tenant: tenant.into(),
                    key_id: key_id.into(),
                })?;
            if record.status != KeyStatus::Revoked {
                record.status = KeyStatus::Revoked;
                record.revoked_at = Some(format_timestamp(now));
                record.revocation_reason = reason.map(str::to_string);
            }
            record.clone()
        };
        lock.dirty = true;
        lock.save()?;
        self.store.remove_secret(key_id);
        Ok(updated)
    }

    fn retire(&self, tenant: &str, key_id: &str) -> std::result::Result<KeyRecord, KeyError> {
        let mut lock = self.store.lock()?;
        let now = Utc::now();
        let updated = {
            let record = lock
                .find_mut(tenant, key_id)
                .ok_or_else(|| KeyError::NotFound {
                    tenant: tenant.into(),
                    key_id: key_id.into(),
                })?;
            match record.status {
                KeyStatus::Active => {
                    record.status = KeyStatus::Retired;
                    record.retired_at = Some(format_timestamp(now));
                }
                KeyStatus::Retired => {}
                KeyStatus::Revoked => {
                    return Err(KeyError::NotUsable {
                        key_id: record.key_id.clone(),
                        status: "revoked".into(),
                    })
                }
            }
            record.clone()
        };
        lock.dirty = true;
        lock.save()?;
        self.store.remove_secret(key_id);
        Ok(updated)
    }
}

/// Key provider that delegates signing and key generation to an external
/// command (a KMS bridge). The bridge must accept the operation name as its
/// first argument and a JSON request on stdin, then print one JSON object on
/// stdout. Operations used by this provider:
///
/// - generate-key: request {tenant, not_before, expires_at}; response
///   {public_key: "<64 hex>"}. The bridge must retain the private key for the
///   derived key id and later sign for it.
/// - sign: request {tenant, key_id, public_key, algorithm, message_hex};
///   response {signature_hex: "<128 hex>"}.
///
/// Key lifecycle metadata (status, expiry, revocation) stays in the local
/// keyring; revoke/retire only update metadata here. Operators should also
/// disable the key in their KMS.
///
/// `scripts/examples/aws-kms-sign-ed25519.sh` is an example (not live-tested)
/// AWS KMS bridge that implements this protocol for Ed25519 signing keys.
pub struct ExternalCommandKeyProvider {
    store: RingStore,
    command: String,
}

impl ExternalCommandKeyProvider {
    pub fn new(
        keyring_dir: impl Into<PathBuf>,
        command: impl Into<String>,
    ) -> std::result::Result<Self, KeyError> {
        let command = command.into();
        if command.trim().is_empty() {
            return Err(KeyError::Invalid(
                "external KMS command must not be empty".into(),
            ));
        }
        let store = RingStore::open(keyring_dir.into())?;
        Ok(Self { store, command })
    }

    fn invoke(&self, operation: &str, request: &Value) -> std::result::Result<Value, KeyError> {
        use std::process::{Command, Stdio};
        let mut child = Command::new(&self.command)
            .arg(operation)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                KeyError::External(format!(
                    "cannot start external KMS command '{}': {error}",
                    self.command
                ))
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            let payload = serde_json::to_vec(request)?;
            stdin.write_all(&payload).map_err(|error| {
                KeyError::External(format!("cannot write to external KMS command: {error}"))
            })?;
            // Dropping stdin closes the pipe so the bridge can finish.
        }
        let output = child.wait_with_output().map_err(|error| {
            KeyError::External(format!("external KMS command failed to run: {error}"))
        })?;
        if !output.status.success() {
            let mut stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if stderr.chars().count() > MAX_EXTERNAL_STDERR_CHARS {
                stderr = stderr.chars().take(MAX_EXTERNAL_STDERR_CHARS).collect();
            }
            return Err(KeyError::External(format!(
                "external KMS command '{operation}' exited with {}: {stderr}",
                output.status
            )));
        }
        serde_json::from_slice(&output.stdout).map_err(|error| {
            KeyError::External(format!(
                "external KMS command '{operation}' returned invalid JSON: {error}"
            ))
        })
    }
}

impl KeyProvider for ExternalCommandKeyProvider {
    fn kind(&self) -> &'static str {
        "external-command"
    }

    fn list_keys(&self, tenant: &str) -> std::result::Result<Vec<KeyRecord>, KeyError> {
        let lock = self.store.lock()?;
        Ok(self.store.list_for_tenant(&lock.ring, tenant))
    }

    fn get_key(&self, tenant: &str, key_id: &str) -> std::result::Result<KeyRecord, KeyError> {
        let lock = self.store.lock()?;
        lock.find(tenant, key_id)
            .cloned()
            .ok_or_else(|| KeyError::NotFound {
                tenant: tenant.into(),
                key_id: key_id.into(),
            })
    }

    fn active_key(&self, tenant: &str) -> std::result::Result<KeyRecord, KeyError> {
        let lock = self.store.lock()?;
        let now = Utc::now();
        // Prefer the most recently rotated key: insertion order in the ring
        // breaks same-second timestamp ties deterministically.
        lock.ring
            .keys
            .iter()
            .enumerate()
            .filter(|(_, record)| record.tenant == tenant && record.status == KeyStatus::Active)
            .filter(|(_, record)| check_key_usable(record, now).is_ok())
            .max_by_key(|(index, _)| *index)
            .map(|(_, record)| record.clone())
            .ok_or_else(|| KeyError::NoActiveKey {
                tenant: tenant.into(),
            })
    }

    fn sign(
        &self,
        tenant: &str,
        key_id: &str,
        message: &[u8],
    ) -> std::result::Result<String, KeyError> {
        let lock = self.store.lock()?;
        let record = lock
            .find(tenant, key_id)
            .cloned()
            .ok_or_else(|| KeyError::NotFound {
                tenant: tenant.into(),
                key_id: key_id.into(),
            })?;
        check_key_usable(&record, Utc::now())?;
        let request = json!({
            "operation": "sign",
            "tenant": tenant,
            "key_id": record.key_id,
            "public_key": record.public_key,
            "algorithm": record.algorithm,
            "message_hex": hex::encode(message),
        });
        let response = self.invoke("sign", &request)?;
        let signature = response
            .get("signature_hex")
            .or_else(|| response.get("signature"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KeyError::External("external KMS sign response is missing signature_hex".into())
            })?;
        verify_raw_ed25519(&record.public_key, message, signature).map_err(|error| {
            KeyError::External(format!(
                "external KMS command returned a signature that does not verify: {error}"
            ))
        })?;
        Ok(signature.trim().to_string())
    }

    fn rotate(&self, options: &RotateOptions) -> std::result::Result<KeyRecord, KeyError> {
        let (not_before, expires_at, now) = key_window(options)?;
        let mut lock = self.store.lock()?;
        let request = json!({
            "operation": "generate-key",
            "tenant": options.tenant,
            "not_before": format_timestamp(not_before),
            "expires_at": format_timestamp(expires_at),
        });
        let response = self.invoke("generate-key", &request)?;
        let public_key = response
            .get("public_key")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KeyError::External(
                    "external KMS generate-key response is missing public_key".into(),
                )
            })?
            .trim()
            .to_ascii_lowercase();
        let public_bytes = decode_public_key_hex(&public_key)
            .map_err(|error| KeyError::External(error.to_string()))?;
        VerifyingKey::from_bytes(&public_bytes).map_err(|_| {
            KeyError::External("external KMS returned an invalid Ed25519 public key".into())
        })?;
        let key_id = key_id_for_public_key(&public_key)?;
        if lock.ring.keys.iter().any(|record| record.key_id == key_id) {
            return Err(KeyError::Corrupt(format!(
                "external KMS returned key id '{key_id}' which already exists in the keyring"
            )));
        }
        if options.retire_previous {
            retire_active_keys(&mut lock.ring, &options.tenant, now);
        }
        let record = KeyRecord {
            key_id,
            tenant: options.tenant.clone(),
            algorithm: SIGNING_ALGORITHM.into(),
            public_key,
            status: KeyStatus::Active,
            created_at: format_timestamp(now),
            not_before: format_timestamp(not_before),
            expires_at: format_timestamp(expires_at),
            retired_at: None,
            revoked_at: None,
            revocation_reason: None,
            source: "external-command".into(),
        };
        lock.ring.keys.push(record.clone());
        lock.dirty = true;
        lock.save()?;
        Ok(record)
    }

    fn revoke(
        &self,
        tenant: &str,
        key_id: &str,
        reason: Option<&str>,
    ) -> std::result::Result<KeyRecord, KeyError> {
        ensure_external_command_present(&self.command)?;
        let mut lock = self.store.lock()?;
        let now = Utc::now();
        let updated = {
            let record = lock
                .find_mut(tenant, key_id)
                .ok_or_else(|| KeyError::NotFound {
                    tenant: tenant.into(),
                    key_id: key_id.into(),
                })?;
            if record.status != KeyStatus::Revoked {
                record.status = KeyStatus::Revoked;
                record.revoked_at = Some(format_timestamp(now));
                record.revocation_reason = reason.map(str::to_string);
            }
            record.clone()
        };
        lock.dirty = true;
        lock.save()?;
        Ok(updated)
    }

    fn retire(&self, tenant: &str, key_id: &str) -> std::result::Result<KeyRecord, KeyError> {
        ensure_external_command_present(&self.command)?;
        let mut lock = self.store.lock()?;
        let now = Utc::now();
        let updated = {
            let record = lock
                .find_mut(tenant, key_id)
                .ok_or_else(|| KeyError::NotFound {
                    tenant: tenant.into(),
                    key_id: key_id.into(),
                })?;
            match record.status {
                KeyStatus::Active => {
                    record.status = KeyStatus::Retired;
                    record.retired_at = Some(format_timestamp(now));
                }
                KeyStatus::Retired => {}
                KeyStatus::Revoked => {
                    return Err(KeyError::NotUsable {
                        key_id: record.key_id.clone(),
                        status: "revoked".into(),
                    })
                }
            }
            record.clone()
        };
        lock.dirty = true;
        lock.save()?;
        Ok(updated)
    }
}

fn ensure_external_command_present(command: &str) -> std::result::Result<(), KeyError> {
    if command.trim().is_empty() {
        Err(KeyError::Invalid(
            "external KMS command must not be empty".into(),
        ))
    } else {
        Ok(())
    }
}

fn retire_active_keys(ring: &mut KeyRingFile, tenant: &str, now: DateTime<Utc>) -> Vec<String> {
    let stamp = format_timestamp(now);
    let mut retired = Vec::new();
    for record in ring.keys.iter_mut() {
        if record.tenant == tenant && record.status == KeyStatus::Active {
            record.status = KeyStatus::Retired;
            record.retired_at = Some(stamp.clone());
            retired.push(record.key_id.clone());
        }
    }
    retired
}

type KeyWindow = (DateTime<Utc>, DateTime<Utc>, DateTime<Utc>);

fn key_window(options: &RotateOptions) -> std::result::Result<KeyWindow, KeyError> {
    let now = Utc::now();
    let not_before = options.not_before.unwrap_or(now);
    let expires_at = match options.expires_at {
        Some(value) => value,
        None => {
            if !(MIN_TTL_DAYS..=MAX_TTL_DAYS).contains(&options.ttl_days) {
                return Err(KeyError::Invalid(format!(
                    "ttl_days must be between {MIN_TTL_DAYS} and {MAX_TTL_DAYS}"
                )));
            }
            not_before + Duration::days(i64::from(options.ttl_days))
        }
    };
    if expires_at <= not_before {
        return Err(KeyError::Invalid(
            "key expiry must be after its not_before time".into(),
        ));
    }
    if expires_at <= now {
        return Err(KeyError::Invalid("key expiry must be in the future".into()));
    }
    if options.retire_previous && not_before > now {
        return Err(KeyError::Invalid(
            "cannot retire the current active key before the new key is valid".into(),
        ));
    }
    Ok((not_before, expires_at, now))
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::result::Result<(), KeyError> {
    #[cfg(not(unix))]
    let _ = mode;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let temp = parent.join(format!(
        ".{file_name}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, path)?;
    Ok(())
}

/// Build the configured provider: an external command bridge when
/// LINGOPACK_SIGNING_KMS_COMMAND / --kms-command is set, otherwise the
/// file-backed keyring.
pub fn provider_from_config(
    keyring_dir: &Path,
    kms_command: Option<&str>,
) -> std::result::Result<Box<dyn KeyProvider>, KeyError> {
    match kms_command.map(str::trim).filter(|value| !value.is_empty()) {
        Some(command) => Ok(Box::new(ExternalCommandKeyProvider::new(
            keyring_dir.to_path_buf(),
            command.to_string(),
        )?)),
        None => Ok(Box::new(FileKeyProvider::open(keyring_dir.to_path_buf())?)),
    }
}

/// Merge key lists from multiple tenants keyed by tenant name (helper for
/// operator tooling and tests).
pub fn group_keys_by_tenant(keys: Vec<KeyRecord>) -> BTreeMap<String, Vec<KeyRecord>> {
    let mut grouped: BTreeMap<String, Vec<KeyRecord>> = BTreeMap::new();
    for key in keys {
        grouped.entry(key.tenant.clone()).or_default().push(key);
    }
    grouped
}
