//! Cross-project shared package-manager download store.
//!
//! The store is a host-side, operator-configured directory. Builds never mount
//! it directly: the executor seeds declared workspace-relative package caches
//! from it before a cache-missed stage and mirrors newly downloaded regular
//! files back after success. This keeps every build sandbox limited to its
//! workspace while allowing verified package tarballs/caches to be reused
//! across projects in the same tenant/trust/toolchain scope.
//!
//! Trust boundaries:
//! - Opt-in via LINGOPACK_SHARED_PACKAGE_STORE_DIR; no default shared location.
//! - Namespace excludes project/application/service so projects can share,
//!   but includes tenant identity, trust domain, platform, architecture,
//!   toolchain identity, and policy version.
//! - Scope keys (ecosystem names) keep npm/pip/cargo/go/etc. trees separate.
//! - Only regular files are synced; symlinks and special files are skipped.
//! - Sync-back scans every file with the active secret redactor and skips any
//!   file containing registered secret material. Partial writes are removed.
//! - Merge policy is create-only: existing shared files are never overwritten,
//!   so one project cannot replace another project's cached package payload.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use lingopack_core::digest::DigestWriter;
use lingopack_core::path::validate_relative_path;
use lingopack_core::{LingoPackError, Result};
use lingopack_security::SecretRedactor;
use walkdir::WalkDir;

use super::{cache_err, ensure_dir, file_contains_secret, security, CacheIdentity, CacheStore};

const MAX_SYNC_FILES: u64 = 250_000;
const MAX_PACKAGE_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_SYNC_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct PackageStoreSyncReport {
    pub files_copied: u64,
    pub bytes_copied: u64,
    pub files_skipped_existing: u64,
    pub files_skipped_secret: u64,
    pub files_skipped_oversize: u64,
    pub symlinks_skipped: u64,
}

#[derive(Clone, Debug)]
pub struct SharedPackageStore {
    root: PathBuf,
    namespace: String,
}

impl CacheIdentity {
    /// Collision-resistant cross-project package-store namespace. Unlike the
    /// stage cache namespace, this deliberately omits project/application/
    /// service identity so projects in the same tenant, trust domain,
    /// platform/architecture, toolchain, and policy version can share package
    /// downloads. Standalone tenant identity is stored in `project_id` by
    /// `CacheIdentity::standalone`.
    pub fn package_store_namespace(&self) -> String {
        let mut writer = DigestWriter::new("lingopack-package-store-namespace-v1");
        if self.organization_id == "standalone" {
            writer.field_str(&self.organization_id);
            writer.field_str(&self.project_id);
        } else {
            writer.field_str(&self.organization_id);
        }
        writer.field_str(&self.trust_domain);
        writer.field_str(&self.platform);
        writer.field_str(&self.architecture);
        writer.field_str(&self.toolchain_identity);
        writer.field(self.policy_version.as_bytes());
        format!("pkg-{}", writer.finish().to_hex())
    }
}

impl CacheStore {
    /// Open a shared package store scoped to this store's tenant/policy/toolchain
    /// identity (excluding project identity for cross-project reuse).
    pub fn package_store(&self, root: impl AsRef<Path>) -> Result<SharedPackageStore> {
        SharedPackageStore::open(root, &self.identity)
    }
}

impl SharedPackageStore {
    pub fn open(root: impl AsRef<Path>, identity: &CacheIdentity) -> Result<Self> {
        let root = root.as_ref();
        ensure_dir(root)?;
        let root = fs::canonicalize(root)
            .map_err(|e| cache_err(format!("cannot resolve shared package store: {e}")))?;
        ensure_dir(&root.join("v1"))?;
        Ok(Self {
            root,
            namespace: identity.package_store_namespace(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    fn scope_dir(&self, scope: &str) -> Result<PathBuf> {
        validate_scope(scope)?;
        lingopack_security::ensure_safe_dir(&self.root, &format!("v1/{}/{}", self.namespace, scope))
    }

    fn lock(&self, scope_dir: &Path, exclusive: bool) -> Result<File> {
        let lock_path = scope_dir.join(".lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        if exclusive {
            FileExt::lock_exclusive(&file)
                .map_err(|e| cache_err(format!("cannot lock shared package store: {e}")))?;
        } else {
            FileExt::lock_shared(&file)
                .map_err(|e| cache_err(format!("cannot lock shared package store: {e}")))?;
        }
        Ok(file)
    }

    /// Copy missing regular files from the shared scope into the workspace
    /// package-cache paths before a cache-missed stage runs.
    pub fn seed(
        &self,
        scope: &str,
        paths: &[String],
        workspace: &Path,
    ) -> Result<PackageStoreSyncReport> {
        let scope_dir = self.scope_dir(scope)?;
        let _lock = self.lock(&scope_dir, false)?;
        let workspace_root = lingopack_security::canonical_root(workspace)?;
        let mut report = PackageStoreSyncReport::default();
        let mut visited = 0u64;
        for declared in paths {
            validate_package_path(declared)?;
            let source_root = scope_dir.join(declared);
            let metadata = match fs::symlink_metadata(&source_root) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if metadata.file_type().is_symlink() {
                report.symlinks_skipped += 1;
                continue;
            }
            if metadata.is_file() {
                visit_seed_file(
                    &source_root,
                    declared,
                    &workspace_root,
                    &mut report,
                    &mut visited,
                )?;
                continue;
            }
            if !metadata.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&source_root)
                .follow_links(false)
                .sort_by_file_name()
            {
                let entry =
                    entry.map_err(|e| cache_err(format!("package store walk failed: {e}")))?;
                let relative = entry
                    .path()
                    .strip_prefix(&scope_dir)
                    .map_err(|_| security("package store path escaped its scope"))?
                    .to_str()
                    .ok_or_else(|| security("package store path is not UTF-8"))?
                    .replace('\\', "/");
                validate_package_path(&relative)?;
                if is_ignored_package_cache_path(&relative) {
                    continue;
                }
                let meta = fs::symlink_metadata(entry.path())?;
                if meta.file_type().is_symlink() {
                    report.symlinks_skipped += 1;
                    continue;
                }
                if meta.is_file() {
                    visit_seed_file(
                        entry.path(),
                        &relative,
                        &workspace_root,
                        &mut report,
                        &mut visited,
                    )?;
                }
            }
        }
        Ok(report)
    }

    /// Mirror new regular package-cache files from the workspace to the shared
    /// store after a successful stage. Existing shared files are never
    /// overwritten; files containing active secrets are skipped.
    pub fn sync_back(
        &self,
        scope: &str,
        paths: &[String],
        workspace: &Path,
        redactor: &SecretRedactor,
    ) -> Result<PackageStoreSyncReport> {
        let scope_dir = self.scope_dir(scope)?;
        let _lock = self.lock(&scope_dir, true)?;
        let workspace_root = lingopack_security::canonical_root(workspace)?;
        let mut report = PackageStoreSyncReport::default();
        let mut visited = 0u64;
        for declared in paths {
            validate_package_path(declared)?;
            let source_root = workspace_root.join(declared);
            let metadata = match fs::symlink_metadata(&source_root) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if metadata.file_type().is_symlink() {
                report.symlinks_skipped += 1;
                continue;
            }
            if metadata.is_file() {
                visit_sync_file(
                    &source_root,
                    declared,
                    &scope_dir,
                    redactor,
                    &mut report,
                    &mut visited,
                )?;
                continue;
            }
            if !metadata.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&source_root)
                .follow_links(false)
                .sort_by_file_name()
            {
                let entry =
                    entry.map_err(|e| cache_err(format!("package cache walk failed: {e}")))?;
                let relative = entry
                    .path()
                    .strip_prefix(&workspace_root)
                    .map_err(|_| security("package cache path escaped the workspace"))?
                    .to_str()
                    .ok_or_else(|| security("package cache path is not UTF-8"))?
                    .replace('\\', "/");
                validate_package_path(&relative)?;
                if is_ignored_package_cache_path(&relative) {
                    continue;
                }
                let meta = fs::symlink_metadata(entry.path())?;
                if meta.file_type().is_symlink() {
                    report.symlinks_skipped += 1;
                    continue;
                }
                if meta.is_file() {
                    visit_sync_file(
                        entry.path(),
                        &relative,
                        &scope_dir,
                        redactor,
                        &mut report,
                        &mut visited,
                    )?;
                }
            }
        }
        Ok(report)
    }
}

fn validate_scope(scope: &str) -> Result<()> {
    if scope.is_empty()
        || scope.len() > 64
        || scope == "."
        || scope == ".."
        || !scope
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid shared package-store scope '{scope}'"
        )));
    }
    Ok(())
}

fn validate_package_path(path: &str) -> Result<()> {
    validate_relative_path(path, false)?;
    if path == ".git" || path.starts_with(".git/") {
        return Err(security(
            "VCS metadata cannot enter the shared package store",
        ));
    }
    Ok(())
}

fn is_ignored_package_cache_path(relative: &str) -> bool {
    relative
        .split('/')
        .any(|component| component == "_logs" || component == "logs")
        || relative.ends_with(".log")
}

fn parent_relative(relative: &str) -> &str {
    match relative.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => parent,
        _ => ".",
    }
}

fn visit_seed_file(
    source: &Path,
    relative: &str,
    workspace_root: &Path,
    report: &mut PackageStoreSyncReport,
    visited: &mut u64,
) -> Result<()> {
    *visited += 1;
    if *visited > MAX_SYNC_FILES {
        return Err(cache_err(
            "shared package store exceeds the maximum synced file count",
        ));
    }
    let metadata = fs::symlink_metadata(source)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.len() > MAX_PACKAGE_FILE_BYTES {
        report.files_skipped_oversize += 1;
        return Ok(());
    }
    if report.bytes_copied.saturating_add(metadata.len()) > MAX_SYNC_BYTES {
        return Err(cache_err(
            "shared package store sync exceeded the per-operation byte limit",
        ));
    }
    let parent = parent_relative(relative);
    let parent_dir = lingopack_security::ensure_safe_dir(workspace_root, parent)?;
    let destination = parent_dir.join(
        relative
            .rsplit('/')
            .next()
            .ok_or_else(|| security("invalid package-cache relative path"))?,
    );
    if fs::symlink_metadata(&destination).is_ok() {
        report.files_skipped_existing += 1;
        return Ok(());
    }
    copy_regular_file_atomic(source, &destination, &parent_dir, report)
}

fn visit_sync_file(
    source: &Path,
    relative: &str,
    scope_dir: &Path,
    redactor: &SecretRedactor,
    report: &mut PackageStoreSyncReport,
    visited: &mut u64,
) -> Result<()> {
    *visited += 1;
    if *visited > MAX_SYNC_FILES {
        return Err(cache_err(
            "shared package store exceeds the maximum synced file count",
        ));
    }
    let metadata = fs::symlink_metadata(source)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.len() > MAX_PACKAGE_FILE_BYTES {
        report.files_skipped_oversize += 1;
        return Ok(());
    }
    if report.bytes_copied.saturating_add(metadata.len()) > MAX_SYNC_BYTES {
        return Err(cache_err(
            "shared package store sync exceeded the per-operation byte limit",
        ));
    }
    if file_contains_secret(source, redactor)? {
        report.files_skipped_secret += 1;
        return Ok(());
    }
    let parent = parent_relative(relative);
    let parent_dir = lingopack_security::ensure_safe_dir(scope_dir, parent)?;
    let destination = parent_dir.join(
        relative
            .rsplit('/')
            .next()
            .ok_or_else(|| security("invalid package-cache relative path"))?,
    );
    if fs::symlink_metadata(&destination).is_ok() {
        report.files_skipped_existing += 1;
        return Ok(());
    }
    copy_regular_file_atomic(source, &destination, &parent_dir, report)
}

fn copy_regular_file_atomic(
    source: &Path,
    destination: &Path,
    parent_dir: &Path,
    report: &mut PackageStoreSyncReport,
) -> Result<()> {
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| security("invalid package-cache destination filename"))?;
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    );
    let temp = parent_dir.join(format!(".{file_name}.tmp-{suffix}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Preserve the source mode: package-manager caches contain executable
        // wrapper launchers (for example the Maven wrapper's bin/mvn under
        // wrapper/dists), and seeding them as 0644 makes later builds fail
        // with "Permission denied". Mask off special permission bits.
        let mode = fs::metadata(source)
            .map(|metadata| (metadata.permissions().mode() | 0o600) & 0o777)
            .unwrap_or(0o644);
        options.mode(mode);
    }
    let mut output = options.open(&temp)?;
    let mut input = File::open(source)?;
    let bytes = match std::io::copy(&mut input, &mut output) {
        Ok(bytes) => bytes,
        Err(error) => {
            drop(output);
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
    };
    drop(output);
    // Hard-link publication is atomic and create-only: an existing shared file
    // is never overwritten, even under a race with another host.
    match fs::hard_link(&temp, destination) {
        Ok(()) => {
            let _ = fs::remove_file(&temp);
            report.files_copied += 1;
            report.bytes_copied += bytes;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&temp);
            report.files_skipped_existing += 1;
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&temp);
            Err(error.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lingopack_core::digest::Digest;

    fn identity(tenant: &str, project: &str, toolchain: &str) -> CacheIdentity {
        CacheIdentity::standalone(
            tenant,
            project,
            "service",
            "test-domain",
            "linux",
            "x86_64",
            toolchain,
            Digest::sha256(b"policy"),
        )
        .unwrap()
    }

    #[test]
    fn namespace_shares_across_projects_but_not_tenants_or_toolchains() {
        let root = tempfile::tempdir().unwrap();
        let one = SharedPackageStore::open(root.path(), &identity("tenant-a", "project-1", "tool"))
            .unwrap();
        let two = SharedPackageStore::open(root.path(), &identity("tenant-a", "project-2", "tool"))
            .unwrap();
        assert_eq!(one.namespace(), two.namespace());
        let other_tenant =
            SharedPackageStore::open(root.path(), &identity("tenant-b", "project-1", "tool"))
                .unwrap();
        assert_ne!(one.namespace(), other_tenant.namespace());
        let other_toolchain =
            SharedPackageStore::open(root.path(), &identity("tenant-a", "project-1", "tool-v2"))
                .unwrap();
        assert_ne!(one.namespace(), other_toolchain.namespace());
        assert!(one
            .root()
            .starts_with(std::fs::canonicalize(root.path()).unwrap()));
    }

    #[test]
    fn sync_and_seed_share_package_files_without_secrets_or_overwrites() {
        let root = tempfile::tempdir().unwrap();
        let identity_one = identity("tenant-a", "project-1", "tool");
        let store = SharedPackageStore::open(root.path(), &identity_one).unwrap();
        let workspace_one = tempfile::tempdir().unwrap();
        let cache_dir = workspace_one.path().join(".lingopack/npm-cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(cache_dir.join("good.tgz"), b"package-payload").unwrap();
        std::fs::write(cache_dir.join("leak.tgz"), b"prefix-supersecret-suffix").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("good.tgz", cache_dir.join("link.tgz")).unwrap();
        }
        let mut redactor = SecretRedactor::new();
        redactor.add_secret("supersecret");
        let report = store
            .sync_back(
                "npm",
                &[".lingopack/npm-cache".to_string()],
                workspace_one.path(),
                &redactor,
            )
            .unwrap();
        assert_eq!(report.files_copied, 1);
        assert_eq!(report.files_skipped_secret, 1);
        // Symlinks are only created on Unix; Windows requires a separate
        // symlink privilege, so this assertion is platform-specific.
        #[cfg(unix)]
        assert!(report.symlinks_skipped >= 1);
        #[cfg(not(unix))]
        assert_eq!(report.symlinks_skipped, 0);

        let namespace = store.namespace().to_string();
        let shared_good = root
            .path()
            .join("v1")
            .join(&namespace)
            .join("npm")
            .join(".lingopack/npm-cache/good.tgz");
        assert_eq!(std::fs::read(&shared_good).unwrap(), b"package-payload");
        assert!(!root
            .path()
            .join("v1")
            .join(&namespace)
            .join("npm")
            .join(".lingopack/npm-cache/leak.tgz")
            .exists());

        // A second project with the same tenant/toolchain scope receives the
        // shared file on seed, and its existing files are preserved.
        let workspace_two = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(workspace_two.path().join(".lingopack/npm-cache")).unwrap();
        std::fs::write(
            workspace_two.path().join(".lingopack/npm-cache/good.tgz"),
            b"local-existing",
        )
        .unwrap();
        let store_two =
            SharedPackageStore::open(root.path(), &identity("tenant-a", "project-2", "tool"))
                .unwrap();
        let seeded = store_two
            .seed(
                "npm",
                &[".lingopack/npm-cache".to_string()],
                workspace_two.path(),
            )
            .unwrap();
        assert_eq!(seeded.files_skipped_existing, 1);
        assert_eq!(
            std::fs::read(workspace_two.path().join(".lingopack/npm-cache/good.tgz")).unwrap(),
            b"local-existing"
        );
        std::fs::remove_file(workspace_two.path().join(".lingopack/npm-cache/good.tgz")).unwrap();
        let seeded = store_two
            .seed(
                "npm",
                &[".lingopack/npm-cache".to_string()],
                workspace_two.path(),
            )
            .unwrap();
        assert_eq!(seeded.files_copied, 1);
        assert_eq!(
            std::fs::read(workspace_two.path().join(".lingopack/npm-cache/good.tgz")).unwrap(),
            b"package-payload"
        );
        // Existing shared files are never overwritten by a later project.
        std::fs::write(
            workspace_two.path().join(".lingopack/npm-cache/good.tgz"),
            b"different-project-content",
        )
        .unwrap();
        let report = store_two
            .sync_back(
                "npm",
                &[".lingopack/npm-cache".to_string()],
                workspace_two.path(),
                &redactor,
            )
            .unwrap();
        assert_eq!(report.files_skipped_existing, 1);
        assert_eq!(std::fs::read(&shared_good).unwrap(), b"package-payload");
    }

    #[cfg(unix)]
    #[test]
    fn sync_and_seed_preserve_executable_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let store =
            SharedPackageStore::open(root.path(), &identity("tenant-a", "p1", "tool")).unwrap();
        let workspace_one = tempfile::tempdir().unwrap();
        let cache_dir = workspace_one.path().join(".lingopack/m2/wrapper");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let launcher = cache_dir.join("mvn");
        std::fs::write(&launcher, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        let report = store
            .sync_back(
                "jvm",
                &[".lingopack/m2".to_string()],
                workspace_one.path(),
                &SecretRedactor::new(),
            )
            .unwrap();
        assert_eq!(report.files_copied, 1);
        let shared = root
            .path()
            .join("v1")
            .join(store.namespace())
            .join("jvm")
            .join(".lingopack/m2/wrapper/mvn");
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let workspace_two = tempfile::tempdir().unwrap();
        let seeded = store
            .seed("jvm", &[".lingopack/m2".to_string()], workspace_two.path())
            .unwrap();
        assert_eq!(seeded.files_copied, 1);
        let seeded_launcher = workspace_two.path().join(".lingopack/m2/wrapper/mvn");
        assert_eq!(
            std::fs::metadata(&seeded_launcher)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[test]
    fn invalid_scope_and_paths_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let store =
            SharedPackageStore::open(root.path(), &identity("tenant-a", "p", "tool")).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        assert!(store
            .seed("../escape", &[".cache".into()], workspace.path())
            .is_err());
        assert!(store
            .sync_back(
                "npm",
                &[".git/config".into()],
                workspace.path(),
                &SecretRedactor::new()
            )
            .is_err());
        assert!(store
            .sync_back(
                "npm",
                &["../escape".into()],
                workspace.path(),
                &SecretRedactor::new()
            )
            .is_err());
    }
}
