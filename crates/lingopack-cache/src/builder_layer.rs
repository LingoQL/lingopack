//! Project-specific prebuilt builder layers.
//!
//! A builder layer is a local Docker image containing a verified stage-cache
//! entry (manifest + signature + archive) for a completed install/prepare
//! stage. The host-side signed manifest binds the layer to the cache tenant
//! namespace, exact stage key, full base-image ID, and exact builder-image ID.
//! Builds only materialize a layer after verifying those bindings and the
//! embedded cache entry; any mismatch falls back to normal cache/build flow.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use lingopack_core::digest::Digest;
use lingopack_core::Result;
use serde::{Deserialize, Serialize};

use super::{
    cache_err, ensure_dir, load_or_create_signing_key, security, verify_manifest,
    verify_manifest_bytes_with_keys, CacheEntryManifest, CacheGetResult, CacheStore,
};

pub const BUILDER_LAYER_FORMAT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuilderLayerManifest {
    pub format_version: u32,
    pub namespace: String,
    pub stage_id: String,
    pub stage_cache_key: Digest,
    pub base_image: String,
    pub base_image_id: String,
    pub image_ref: String,
    pub image_id: String,
    pub paths: Vec<String>,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct BuilderLayerEntryFiles {
    pub manifest_path: PathBuf,
    pub signature_path: PathBuf,
    pub archive_path: PathBuf,
    pub paths: Vec<String>,
}

impl CacheStore {
    fn builder_layers_dir(&self) -> PathBuf {
        self.root
            .join("builder-layers")
            .join("v1")
            .join(&self.namespace)
    }

    pub fn builder_layer_manifest_path(&self, stage_key: &Digest) -> PathBuf {
        self.builder_layers_dir()
            .join(format!("{}.json", stage_key.to_hex()))
    }

    /// Persist a signed builder-layer manifest atomically under the local cache
    /// root. The manifest is bound to the same tenant namespace as stage cache
    /// entries; its signature is made with the cache root signing key over the
    /// exact stored bytes.
    pub fn save_builder_layer_manifest(&self, manifest: &BuilderLayerManifest) -> Result<()> {
        self.validate_builder_layer_manifest(manifest)?;
        let dir = self.builder_layers_dir();
        ensure_dir(&dir)?;
        let bytes = serde_json::to_vec(manifest)?;
        let signing_key = load_or_create_signing_key(&self.root)?;
        use ed25519_dalek::Signer;
        let signature = hex::encode(signing_key.sign(&bytes).to_bytes());
        let _lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.join(".lock"))?;
        FileExt::lock_exclusive(&_lock)
            .map_err(|e| cache_err(format!("cannot lock builder-layer store: {e}")))?;
        let json_path = self.builder_layer_manifest_path(&manifest.stage_cache_key);
        let sig_path = dir.join(format!("{}.sig", manifest.stage_cache_key.to_hex()));
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let tmp_json = dir.join(format!(
            ".{}.json.tmp-{suffix}",
            manifest.stage_cache_key.to_hex()
        ));
        let tmp_sig = dir.join(format!(
            ".{}.sig.tmp-{suffix}",
            manifest.stage_cache_key.to_hex()
        ));
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_sig)?;
            file.write_all(signature.as_bytes())?;
            file.sync_all()?;
        }
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_json)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        if let Err(error) = fs::rename(&tmp_sig, &sig_path) {
            let _ = fs::remove_file(&tmp_sig);
            let _ = fs::remove_file(&tmp_json);
            return Err(error.into());
        }
        if let Err(error) = fs::rename(&tmp_json, &json_path) {
            let _ = fs::remove_file(&tmp_json);
            return Err(error.into());
        }
        Ok(())
    }

    /// Load and verify the signed builder-layer manifest for a stage key.
    /// Returns Ok(None) when no layer was prewarmed; invalid/tampered manifests
    /// return an error so callers can warn and ignore the layer.
    pub fn load_builder_layer_manifest(
        &self,
        stage_key: &Digest,
    ) -> Result<Option<BuilderLayerManifest>> {
        let dir = self.builder_layers_dir();
        let json_path = self.builder_layer_manifest_path(stage_key);
        let sig_path = dir.join(format!("{}.sig", stage_key.to_hex()));
        let bytes = match fs::read(&json_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let signature = fs::read_to_string(&sig_path)?;
        let signing_key = load_or_create_signing_key(&self.root)?;
        verify_manifest_bytes_with_keys(&[signing_key.verifying_key()], &bytes, &signature)?;
        let manifest: BuilderLayerManifest = serde_json::from_slice(&bytes)?;
        self.validate_builder_layer_manifest(&manifest)?;
        if manifest.stage_cache_key != *stage_key {
            return Err(security("builder-layer manifest stage key mismatch"));
        }
        Ok(Some(manifest))
    }

    fn validate_builder_layer_manifest(&self, manifest: &BuilderLayerManifest) -> Result<()> {
        if manifest.format_version != BUILDER_LAYER_FORMAT_VERSION {
            return Err(security(format!(
                "unsupported builder-layer format version {}",
                manifest.format_version
            )));
        }
        if manifest.namespace != self.namespace {
            return Err(security("builder-layer namespace mismatch"));
        }
        if manifest.stage_id.is_empty()
            || manifest.base_image.is_empty()
            || manifest.base_image_id.is_empty()
            || manifest.image_ref.is_empty()
            || manifest.image_id.is_empty()
        {
            return Err(security("builder-layer manifest has empty required fields"));
        }
        for path in &manifest.paths {
            super::validate_cache_path(path)?;
        }
        Ok(())
    }

    /// Return verified cache-entry files for a stage, used by prewarm to build
    /// a Docker builder-layer image. Only entries that passed secret scanning
    /// and local signing exist in the cache and can be exported.
    pub fn builder_layer_entry_files(
        &self,
        stage_key: &Digest,
    ) -> Result<Option<BuilderLayerEntryFiles>> {
        let entry = self.entry_dir(stage_key);
        if !entry.is_dir() {
            return Ok(None);
        }
        let _pin = self.pin_entry(stage_key)?;
        self.verify_entry_dir(stage_key, &entry)?;
        let manifest: CacheEntryManifest =
            serde_json::from_slice(&fs::read(entry.join("manifest.json"))?)?;
        if let Some(reason) = self.manifest_rejection(stage_key, &manifest) {
            return Err(security(reason));
        }
        let manifest_path = entry.join("manifest.json");
        let signature_path = entry.join("manifest.sig");
        let archive_path = entry.join("entry.tar.gz");
        for path in [&manifest_path, &signature_path, &archive_path] {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(security(
                    "builder-layer cache entry file is not a regular file",
                ));
            }
        }
        Ok(Some(BuilderLayerEntryFiles {
            manifest_path,
            signature_path,
            archive_path,
            paths: manifest.paths,
        }))
    }

    /// Verify a cache-entry directory extracted from a builder-layer image and
    /// restore it into the workspace. The directory must contain a cache entry
    /// signed by this cache root for the exact stage key.
    pub fn restore_entry_directory(
        &self,
        key: &Digest,
        entry_dir: &Path,
        workspace: &Path,
    ) -> Result<CacheGetResult> {
        let root = lingopack_security::canonical_root(entry_dir)?;
        let manifest_path = root.join("manifest.json");
        let signature_path = root.join("manifest.sig");
        let archive_path = root.join("entry.tar.gz");
        for path in [&manifest_path, &signature_path, &archive_path] {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Ok(CacheGetResult::Rejected {
                    reason: "builder-layer entry contains a non-regular file".into(),
                });
            }
        }
        let manifest_bytes = fs::read(&manifest_path)?;
        let manifest: CacheEntryManifest = match serde_json::from_slice(&manifest_bytes) {
            Ok(manifest) => manifest,
            Err(error) => {
                return Ok(CacheGetResult::Rejected {
                    reason: format!("builder-layer manifest is not valid JSON: {error}"),
                })
            }
        };
        let signature = match fs::read_to_string(&signature_path) {
            Ok(signature) => signature,
            Err(_) => {
                return Ok(CacheGetResult::Rejected {
                    reason: "builder-layer manifest signature is missing".into(),
                })
            }
        };
        let signing_key = load_or_create_signing_key(&self.root)?;
        if let Err(error) = verify_manifest(&signing_key, &manifest, &signature) {
            return Ok(CacheGetResult::Rejected {
                reason: format!("builder-layer: {error}"),
            });
        }
        if let Some(reason) = self.manifest_rejection(key, &manifest) {
            return Ok(CacheGetResult::Rejected { reason });
        }
        let metadata = fs::symlink_metadata(&archive_path)?;
        if metadata.len() != manifest.archive_size {
            return Ok(CacheGetResult::Rejected {
                reason: "builder-layer archive size mismatch".into(),
            });
        }
        let (digest, _) = super::sha256_file(&archive_path)?;
        if digest != manifest.archive_sha256 {
            return Ok(CacheGetResult::Rejected {
                reason: "builder-layer archive digest mismatch".into(),
            });
        }
        self.restore_manifest_archive(&manifest, &archive_path, workspace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_security::SecretRedactor;

    fn identity(tenant: &str) -> super::super::CacheIdentity {
        super::super::CacheIdentity::standalone(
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

    fn manifest(key: Digest, namespace: &str) -> BuilderLayerManifest {
        BuilderLayerManifest {
            format_version: BUILDER_LAYER_FORMAT_VERSION,
            namespace: namespace.to_string(),
            stage_id: "install".into(),
            stage_cache_key: key,
            base_image: "node:26-bookworm".into(),
            base_image_id: "sha256:base-id".into(),
            image_ref: "lingopack-builder/app:abc".into(),
            image_id: "sha256:builder-id".into(),
            paths: vec!["dist".into()],
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn builder_layer_manifest_and_entry_roundtrip() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(workspace.path().join("dist")).unwrap();
        std::fs::write(workspace.path().join("dist/app"), "builder-payload").unwrap();
        let key = Digest::sha256(b"install-stage-key");
        store
            .put(
                &key,
                workspace.path(),
                &["dist".to_string()],
                &SecretRedactor::new(),
                "toolchain-test",
            )
            .unwrap();
        let files = store.builder_layer_entry_files(&key).unwrap().unwrap();
        assert_eq!(files.paths, vec!["dist".to_string()]);
        let layer_manifest = manifest(key, store.namespace());
        store.save_builder_layer_manifest(&layer_manifest).unwrap();
        let loaded = store.load_builder_layer_manifest(&key).unwrap().unwrap();
        assert_eq!(loaded, layer_manifest);

        // Restore from an extracted entry directory verifies signature/digest
        // and safely extracts into a fresh workspace.
        let extracted = tempfile::tempdir().unwrap();
        for (source, name) in [
            (&files.manifest_path, "manifest.json"),
            (&files.signature_path, "manifest.sig"),
            (&files.archive_path, "entry.tar.gz"),
        ] {
            std::fs::copy(source, extracted.path().join(name)).unwrap();
        }
        let restore_ws = tempfile::tempdir().unwrap();
        match store
            .restore_entry_directory(&key, extracted.path(), restore_ws.path())
            .unwrap()
        {
            CacheGetResult::Hit { paths, .. } => assert_eq!(paths, vec!["dist".to_string()]),
            other => panic!("expected builder restore hit, got {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(restore_ws.path().join("dist/app")).unwrap(),
            "builder-payload"
        );
    }

    #[test]
    fn builder_layer_manifest_tampering_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let store = CacheStore::open(root.path(), identity("tenant-a"), 64).unwrap();
        let key = Digest::sha256(b"stage-key");
        let mut layer_manifest = manifest(key, store.namespace());
        store.save_builder_layer_manifest(&layer_manifest).unwrap();
        let path = store.builder_layer_manifest_path(&key);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(b' ');
        std::fs::write(&path, bytes).unwrap();
        assert!(store.load_builder_layer_manifest(&key).is_err());

        // A manifest from another namespace is never accepted.
        let other_root = tempfile::tempdir().unwrap();
        let other = CacheStore::open(other_root.path(), identity("tenant-b"), 64).unwrap();
        layer_manifest.namespace = other.namespace().to_string();
        other.save_builder_layer_manifest(&layer_manifest).unwrap();
        assert!(other.load_builder_layer_manifest(&key).unwrap().is_some());
    }
}
