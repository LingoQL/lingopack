//! HTTP/object-store transport for the verified shared L2 cache.
//!
//! Remote objects use the same signed tenant-namespaced cache entry format as
//! the local filesystem cache:
//!
//! `{base}/v1/{namespace}/{stage-key}/entry.tar.gz`
//! `{base}/v1/{namespace}/{stage-key}/manifest.sig`
//! `{base}/v1/{namespace}/{stage-key}/manifest.json`
//!
//! Readers verify an Ed25519 signature from a configured trusted public key,
//! the tenant namespace, trust domain, policy and toolchain identity, archive
//! size and SHA-256 digest, and safe-extract only after all checks pass. The
//! transport is deliberately dumb object GET/PUT so it works with a minimal
//! HTTP gateway or an S3-compatible object-store HTTP endpoint; no unsigned
//! payload is ever accepted.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use ed25519_dalek::Signer;
use ed25519_dalek::{SigningKey, VerifyingKey};
use lingopack_core::digest::Digest;
use lingopack_core::{LingoPackError, Result};
use sha2::Digest as _;

use super::{
    cache_err, security, unique_suffix, verify_manifest_bytes_with_keys, CacheEntryManifest,
    CacheGetResult, CacheStore, CACHE_FORMAT_VERSION,
};

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 16 * 1024;
const MAX_REMOTE_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Operator-supplied remote L2 configuration. At least one trusted public key
/// (or a writer signing key, whose public key becomes the trust anchor when no
/// explicit trust list is supplied) is required: an unsigned remote cache is
/// never accepted.
#[derive(Clone, Debug)]
pub struct RemoteCacheOptions {
    pub base_url: String,
    pub bearer_token: Option<String>,
    /// Optional Ed25519 signing key (64 hex characters) used to sign uploads.
    /// When absent the remote cache is read-only.
    pub signing_key_hex: Option<String>,
    /// Ed25519 public keys (64 hex characters, optional `ed25519:` prefix)
    /// trusted to verify remote manifests. Multiple keys support key rotation
    /// and multi-writer deployments.
    pub trusted_public_keys_hex: Vec<String>,
    /// Permit plaintext HTTP only when explicitly enabled. Loopback HTTP is
    /// always permitted for local object-store gateways and tests.
    pub allow_insecure_http: bool,
}

/// Signed, tenant-namespaced HTTP/object-store L2 cache client.
pub struct RemoteCache {
    base_url: String,
    bearer_token: Option<String>,
    agent: ureq::Agent,
    writer_key: Option<SigningKey>,
    trusted_keys: Vec<VerifyingKey>,
}

impl RemoteCache {
    pub fn new(options: RemoteCacheOptions) -> Result<Self> {
        let base_url = validate_base_url(&options.base_url, options.allow_insecure_http)?;
        if let Some(token) = &options.bearer_token {
            if token.contains(['\r', '\n', '\0']) {
                return Err(LingoPackError::InvalidInput(
                    "remote cache bearer token contains invalid control characters".into(),
                ));
            }
        }
        let writer_key = match options
            .signing_key_hex
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => Some(parse_signing_key(value)?),
            None => None,
        };
        let mut trusted_keys = Vec::new();
        for value in &options.trusted_public_keys_hex {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            trusted_keys.push(parse_verifying_key(value)?);
        }
        if trusted_keys.is_empty() {
            if let Some(key) = &writer_key {
                trusted_keys.push(key.verifying_key());
            }
        }
        if trusted_keys.is_empty() {
            return Err(LingoPackError::InvalidInput(
                "remote cache requires LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS or a writer signing key".into(),
            ));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_per_read(Some(Duration::from_secs(120)))
            .user_agent(format!("lingopack/{}", lingopack_core::version::VERSION))
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .build(),
            )
            .build()
            .new_agent();
        Ok(Self {
            base_url,
            bearer_token: options
                .bearer_token
                .filter(|token| !token.trim().is_empty()),
            agent,
            writer_key,
            trusted_keys,
        })
    }

    pub fn writable(&self) -> bool {
        self.writer_key.is_some()
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn entry_url(&self, namespace: &str, key: &Digest, object: &str) -> String {
        format!(
            "{}/v1/{}/{}/{}",
            self.base_url,
            namespace,
            key.to_hex(),
            object
        )
    }

    fn request_get(&self, url: &str) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
        let mut request = self.agent.get(url);
        if let Some(token) = &self.bearer_token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        request
    }

    fn request_put(&self, url: &str) -> ureq::RequestBuilder<ureq::typestate::WithBody> {
        let mut request = self.agent.put(url);
        if let Some(token) = &self.bearer_token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        request
    }

    fn get_bytes(&self, url: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        match self.request_get(url).call() {
            Ok(mut response) => {
                if !(200..300).contains(&response.status().as_u16()) {
                    return Err(cache_err(format!(
                        "remote cache returned HTTP {} for a read",
                        response.status().as_u16()
                    )));
                }
                let bytes = response
                    .body_mut()
                    .with_config()
                    .limit(limit)
                    .read_to_vec()
                    .map_err(|e| cache_err(format!("remote cache read failed: {e}")))?;
                Ok(Some(bytes))
            }
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(error) => Err(cache_err(format!("remote cache read failed: {error}"))),
        }
    }

    fn put_bytes(&self, url: &str, bytes: &[u8]) -> Result<()> {
        match self.request_put(url).send(bytes) {
            Ok(_) => Ok(()),
            Err(ureq::Error::StatusCode(409)) => Ok(()),
            Err(error) => Err(cache_err(format!("remote cache write failed: {error}"))),
        }
    }

    fn put_file(&self, url: &str, file: &File) -> Result<()> {
        match self.request_put(url).send(file) {
            Ok(_) => Ok(()),
            Err(ureq::Error::StatusCode(409)) => Ok(()),
            Err(error) => Err(cache_err(format!("remote cache upload failed: {error}"))),
        }
    }

    /// Fetch and verify a remote entry, then restore it into the workspace.
    /// Anything unsigned, untrusted, tampered, from another tenant namespace,
    /// or for a different policy/toolchain is rejected before touching the
    /// workspace.
    pub fn get_entry(
        &self,
        store: &CacheStore,
        key: &Digest,
        workspace: &Path,
    ) -> Result<CacheGetResult> {
        let namespace = store.namespace.as_str();
        let manifest_url = self.entry_url(namespace, key, "manifest.json");
        let Some(manifest_bytes) = self.get_bytes(&manifest_url, MAX_MANIFEST_BYTES)? else {
            return Ok(CacheGetResult::Miss);
        };
        let manifest: CacheEntryManifest = match serde_json::from_slice(&manifest_bytes) {
            Ok(manifest) => manifest,
            Err(error) => {
                return Ok(CacheGetResult::Rejected {
                    reason: format!("remote cache manifest is not valid JSON: {error}"),
                })
            }
        };
        let signature_url = self.entry_url(namespace, key, "manifest.sig");
        let Some(signature_bytes) = self.get_bytes(&signature_url, MAX_SIGNATURE_BYTES)? else {
            return Ok(CacheGetResult::Rejected {
                reason: "remote cache manifest signature is missing".into(),
            });
        };
        let signature = String::from_utf8_lossy(&signature_bytes);
        if let Err(error) =
            verify_manifest_bytes_with_keys(&self.trusted_keys, &manifest_bytes, &signature)
        {
            return Ok(CacheGetResult::Rejected {
                reason: format!("remote cache: {error}"),
            });
        }
        if let Some(reason) = store.manifest_rejection(key, &manifest) {
            return Ok(CacheGetResult::Rejected { reason });
        }
        if manifest.archive_size > MAX_REMOTE_ARCHIVE_BYTES {
            return Ok(CacheGetResult::Rejected {
                reason: "remote cache archive exceeds the maximum supported size".into(),
            });
        }
        let archive_url = self.entry_url(namespace, key, "entry.tar.gz");
        let temp = RemoteTempArchive::new(&store.root)?;
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp.path)?;
        let mut response = match self.request_get(&archive_url).call() {
            Ok(response) => response,
            Err(ureq::Error::StatusCode(404)) => {
                return Ok(CacheGetResult::Rejected {
                    reason: "remote cache archive is missing".into(),
                })
            }
            Err(error) => {
                return Err(cache_err(format!(
                    "remote cache archive read failed: {error}"
                )))
            }
        };
        let mut reader = response.body_mut().as_reader();
        let mut hasher = sha2::Sha256::new();
        let mut total = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|e| cache_err(format!("remote cache archive stream failed: {e}")))?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > manifest.archive_size {
                return Ok(CacheGetResult::Rejected {
                    reason: "remote cache archive size mismatch".into(),
                });
            }
            hasher.update(&buffer[..read]);
            file.write_all(&buffer[..read])?;
        }
        file.sync_all()?;
        drop(file);
        if total != manifest.archive_size {
            return Ok(CacheGetResult::Rejected {
                reason: "remote cache archive size mismatch".into(),
            });
        }
        let digest = hasher.finalize();
        let mut actual_bytes = [0u8; 32];
        actual_bytes.copy_from_slice(&digest);
        if Digest::from_bytes(actual_bytes) != manifest.archive_sha256 {
            return Ok(CacheGetResult::Rejected {
                reason: "remote cache archive digest mismatch".into(),
            });
        }
        store.restore_manifest_archive(&manifest, &temp.path, workspace)
    }

    /// Upload a verified local entry after re-signing its manifest with the
    /// configured remote writer key. Objects are published archive -> signature
    /// -> manifest so readers never observe a manifest before its payload.
    pub fn put_entry(&self, store: &CacheStore, key: &Digest) -> Result<()> {
        let Some(writer_key) = &self.writer_key else {
            return Err(LingoPackError::InvalidInput(
                "remote cache is read-only; configure a writer signing key to upload".into(),
            ));
        };
        let Some((manifest, archive_path)) = store.entry_for_remote_upload(key)? else {
            return Ok(());
        };
        let namespace = store.namespace.as_str();
        let archive_url = self.entry_url(namespace, key, "entry.tar.gz");
        let signature_url = self.entry_url(namespace, key, "manifest.sig");
        let manifest_url = self.entry_url(namespace, key, "manifest.json");
        let mut remote_manifest = manifest;
        if remote_manifest.format_version != CACHE_FORMAT_VERSION {
            return Err(security("cache entry has an unexpected format version"));
        }
        remote_manifest.created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let manifest_bytes = serde_json::to_vec_pretty(&remote_manifest)?;
        let signature = hex::encode(writer_key.sign(&manifest_bytes).to_bytes());
        let archive = File::open(&archive_path)?;
        self.put_file(&archive_url, &archive)?;
        self.put_bytes(&signature_url, signature.as_bytes())?;
        self.put_bytes(&manifest_url, &manifest_bytes)?;
        Ok(())
    }
}

fn parse_signing_key(value: &str) -> Result<SigningKey> {
    let value = value
        .trim()
        .strip_prefix("ed25519:")
        .unwrap_or(value.trim());
    let bytes = hex::decode(value)
        .map_err(|_| LingoPackError::InvalidInput("remote cache signing key is not hex".into()))?;
    if bytes.len() != 32 {
        return Err(LingoPackError::InvalidInput(
            "remote cache signing key must be 32 bytes (64 hex characters)".into(),
        ));
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&raw))
}

fn parse_verifying_key(value: &str) -> Result<VerifyingKey> {
    let mut value = value.trim();
    if let Some(rest) = value.strip_prefix("ed25519:") {
        value = rest;
    }
    if let Some(rest) = value.strip_prefix("sha256:") {
        value = rest;
    }
    let bytes = hex::decode(value)
        .map_err(|_| LingoPackError::InvalidInput("remote cache public key is not hex".into()))?;
    if bytes.len() != 32 {
        return Err(LingoPackError::InvalidInput(
            "remote cache public key must be 32 bytes (64 hex characters)".into(),
        ));
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&raw)
        .map_err(|_| LingoPackError::InvalidInput("remote cache public key is invalid".into()))
}

fn validate_base_url(raw: &str, allow_insecure_http: bool) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(LingoPackError::InvalidInput(
            "remote cache URL must not be empty".into(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '?' || c == '#')
    {
        return Err(LingoPackError::InvalidInput(
            "remote cache URL contains unsupported characters".into(),
        ));
    }
    let (is_https, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(LingoPackError::InvalidInput(
            "remote cache URL must use https:// (or http:// for loopback)".into(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(LingoPackError::InvalidInput(
            "remote cache URL has an invalid authority".into(),
        ));
    }
    if !is_https && !allow_insecure_http && !is_loopback_authority(authority) {
        return Err(LingoPackError::InvalidInput(
            "refusing non-HTTPS remote cache URL; use https:// or set LINGOPACK_REMOTE_CACHE_ALLOW_INSECURE_HTTP=1 for an explicitly trusted network".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn is_loopback_authority(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

struct RemoteTempArchive {
    path: PathBuf,
}

impl RemoteTempArchive {
    fn new(parent: &Path) -> Result<Self> {
        let path = parent.join(format!(
            ".remote-cache-{}-{}.tar.gz",
            std::process::id(),
            unique_suffix()
        ));
        Ok(Self { path })
    }
}

impl Drop for RemoteTempArchive {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use crate::{CacheIdentity, CachePutResult};
    use ed25519_dalek::SigningKey;
    use lingopack_core::digest::Digest;
    use lingopack_security::SecretRedactor;

    type ObjectMap = Arc<Mutex<HashMap<String, Vec<u8>>>>;

    fn identity(tenant: &str) -> CacheIdentity {
        CacheIdentity::standalone(
            tenant,
            "project",
            "service",
            "test-domain",
            "linux",
            "x86_64",
            "toolchain-test",
            Digest::sha256(b"policy"),
        )
        .unwrap()
    }

    fn key_hex(seed: u8) -> String {
        hex::encode(SigningKey::from_bytes(&[seed; 32]).to_bytes())
    }

    fn pub_hex(seed: u8) -> String {
        hex::encode(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    fn start_server() -> (String, ObjectMap) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let objects = Arc::new(Mutex::new(HashMap::new()));
        let server_objects = objects.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let objects = server_objects.clone();
                thread::spawn(move || handle_connection(stream, objects));
            }
        });
        (format!("http://{addr}"), objects)
    }

    fn handle_connection(mut stream: TcpStream, objects: ObjectMap) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut temp = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length = 0usize;
        loop {
            let read = match stream.read(&mut temp) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&temp[..read]);
            if header_end.is_none() {
                if let Some(position) = find_bytes(&buf, b"\r\n\r\n") {
                    header_end = Some(position + 4);
                    let head = String::from_utf8_lossy(&buf[..position]);
                    for line in head.lines() {
                        let lower = line.to_ascii_lowercase();
                        if let Some(value) = lower.strip_prefix("content-length:") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_length {
                    break;
                }
            }
        }
        let Some(end) = header_end else { return };
        let head = String::from_utf8_lossy(&buf[..end - 4]);
        let mut lines = head.lines();
        let Some(request_line) = lines.next() else {
            return;
        };
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let mut authorization_ok = false;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("authorization") && value.trim() == "Bearer test-token"
                {
                    authorization_ok = true;
                }
            }
        }
        let body_end = (end + content_length).min(buf.len());
        let body = buf[end..body_end].to_vec();
        let (status, response_body) = if !authorization_ok {
            (401, Vec::new())
        } else {
            match method {
                "GET" => match objects.lock().unwrap().get(path) {
                    Some(value) => (200, value.clone()),
                    None => (404, Vec::new()),
                },
                "PUT" => {
                    objects.lock().unwrap().insert(path.to_string(), body);
                    (201, Vec::new())
                }
                _ => (405, Vec::new()),
            }
        };
        let reason = match status {
            200 => "OK",
            201 => "Created",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&response_body);
        let _ = stream.flush();
    }

    fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    fn options(
        base_url: &str,
        writer_seed: Option<u8>,
        trusted: Vec<String>,
    ) -> RemoteCacheOptions {
        RemoteCacheOptions {
            base_url: base_url.to_string(),
            bearer_token: Some("test-token".into()),
            signing_key_hex: writer_seed.map(key_hex),
            trusted_public_keys_hex: trusted,
            allow_insecure_http: false,
        }
    }

    #[test]
    fn remote_roundtrip_verifies_signature_and_restores() {
        let (base, objects) = start_server();
        let writer = RemoteCache::new(options(&base, Some(7), vec![])).unwrap();
        assert!(writer.writable());
        let writer_root = tempfile::tempdir().unwrap();
        let writer_ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(writer_ws.path().join("dist")).unwrap();
        std::fs::write(writer_ws.path().join("dist/value.txt"), "from-remote").unwrap();
        let writer_store = CacheStore::open(writer_root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"remote-key");
        assert_eq!(
            writer_store
                .put(
                    &key,
                    writer_ws.path(),
                    &["dist".to_string()],
                    &SecretRedactor::new(),
                    "toolchain-test",
                )
                .unwrap(),
            CachePutResult::Stored
        );
        writer.put_entry(&writer_store, &key).unwrap();
        assert_eq!(objects.lock().unwrap().len(), 3);
        let reader = RemoteCache::new(options(&base, None, vec![pub_hex(7)])).unwrap();
        assert!(!reader.writable());
        let reader_root = tempfile::tempdir().unwrap();
        let reader_ws = tempfile::tempdir().unwrap();
        let reader_store = CacheStore::open(reader_root.path(), identity("tenant-a"), 64).unwrap();
        match reader
            .get_entry(&reader_store, &key, reader_ws.path())
            .unwrap()
        {
            CacheGetResult::Hit { paths, bytes } => {
                assert_eq!(paths, vec!["dist".to_string()]);
                assert!(bytes > 0);
            }
            other => panic!("expected hit, got {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(reader_ws.path().join("dist/value.txt")).unwrap(),
            "from-remote"
        );
        // A different tenant looks in its own namespace and cannot see the
        // entry. If an object is copied under that namespace, the manifest's
        // namespace binding still causes rejection.
        let other_ws = tempfile::tempdir().unwrap();
        let other_store = CacheStore::open(reader_root.path(), identity("tenant-b"), 64).unwrap();
        match reader
            .get_entry(&other_store, &key, other_ws.path())
            .unwrap()
        {
            CacheGetResult::Miss => {}
            other => panic!("expected isolated tenant miss, got {other:?}"),
        }
        let from_namespace = reader_store.namespace().to_string();
        let to_namespace = other_store.namespace().to_string();
        let copies: Vec<(String, Vec<u8>)> = objects
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.contains(&from_namespace))
            .map(|(path, value)| {
                (
                    path.replacen(&from_namespace, &to_namespace, 1),
                    value.clone(),
                )
            })
            .collect();
        objects.lock().unwrap().extend(copies);
        match reader
            .get_entry(&other_store, &key, other_ws.path())
            .unwrap()
        {
            CacheGetResult::Rejected { reason } => assert!(reason.contains("namespace")),
            other => panic!("expected namespace rejection, got {other:?}"),
        }
    }

    #[test]
    fn remote_rejects_tampering_untrusted_writers_and_readonly_uploads() {
        let (base, objects) = start_server();
        let writer = RemoteCache::new(options(&base, Some(7), vec![])).unwrap();
        let root = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("dist")).unwrap();
        std::fs::write(ws.path().join("dist/value.txt"), "payload").unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"tamper-key");
        store
            .put(
                &key,
                ws.path(),
                &["dist".to_string()],
                &SecretRedactor::new(),
                "toolchain-test",
            )
            .unwrap();
        writer.put_entry(&store, &key).unwrap();

        // A reader that trusts a different writer key must reject the entry.
        let untrusted = RemoteCache::new(options(&base, None, vec![pub_hex(9)])).unwrap();
        let restore_ws = tempfile::tempdir().unwrap();
        match untrusted
            .get_entry(&store, &key, restore_ws.path())
            .unwrap()
        {
            CacheGetResult::Rejected { reason } => assert!(reason.contains("signature")),
            other => panic!("expected signature rejection, got {other:?}"),
        }

        // Tampering with the archive after publication is detected by digest.
        {
            let mut objects = objects.lock().unwrap();
            let archive = objects
                .iter_mut()
                .find(|(path, _)| path.ends_with("/entry.tar.gz"))
                .expect("archive uploaded");
            archive.1.push(0);
        }
        let reader = RemoteCache::new(options(&base, None, vec![pub_hex(7)])).unwrap();
        let tamper_ws = tempfile::tempdir().unwrap();
        match reader.get_entry(&store, &key, tamper_ws.path()).unwrap() {
            CacheGetResult::Rejected { reason } => assert!(
                reason.contains("mismatch") || reason.contains("size"),
                "unexpected reason: {reason}"
            ),
            other => panic!("expected integrity rejection, got {other:?}"),
        }
        // Read-only clients refuse to upload.
        let err = reader.put_entry(&store, &key).unwrap_err();
        assert!(err.to_string().contains("read-only"));
    }

    #[test]
    fn remote_url_and_key_configuration_fails_closed() {
        assert!(RemoteCache::new(RemoteCacheOptions {
            base_url: "http://example.com/cache".into(),
            bearer_token: None,
            signing_key_hex: Some(key_hex(7)),
            trusted_public_keys_hex: vec![],
            allow_insecure_http: false,
        })
        .is_err());
        assert!(RemoteCache::new(RemoteCacheOptions {
            base_url: "https://example.com/cache".into(),
            bearer_token: None,
            signing_key_hex: Some(key_hex(7)),
            trusted_public_keys_hex: vec![],
            allow_insecure_http: false,
        })
        .is_ok());
        assert!(RemoteCache::new(RemoteCacheOptions {
            base_url: "https://example.com/cache".into(),
            bearer_token: None,
            signing_key_hex: None,
            trusted_public_keys_hex: vec![],
            allow_insecure_http: false,
        })
        .is_err());
        // Documented key prefixes are accepted without leaking into hex decode.
        for prefix in ["ed25519:", "sha256:"] {
            assert!(RemoteCache::new(RemoteCacheOptions {
                base_url: "https://example.com/cache".into(),
                bearer_token: None,
                signing_key_hex: None,
                trusted_public_keys_hex: vec![format!("{prefix}{}", pub_hex(7))],
                allow_insecure_http: false,
            })
            .is_ok());
        }
    }

    #[test]
    fn remote_miss_returns_miss() {
        let (base, _) = start_server();
        let reader = RemoteCache::new(options(&base, None, vec![pub_hex(7)])).unwrap();
        let root = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"absent");
        match reader.get_entry(&store, &key, ws.path()).unwrap() {
            CacheGetResult::Miss => {}
            other => panic!("expected miss, got {other:?}"),
        }
    }
}
