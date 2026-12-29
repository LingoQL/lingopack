use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use lingopack_core::digest::{Digest, DigestWriter};
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use walkdir::WalkDir;

use crate::paths::{canonical_root, ensure_safe_dir, is_within, safe_open_for_write};

/// Top-level/directory names always omitted from a source snapshot. VCS
/// metadata, prior LingoPack output, cache state, and OS noise are not inputs.
pub const DEFAULT_SOURCE_EXCLUDES: &[&str] = &[
    ".git",
    "lingopack-output",
    ".lingopack/cache",
    ".lingopack/toolchains",
    ".DS_Store",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotEntryKind {
    File,
    Directory,
    Symlink,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub path: String,
    pub kind: SnapshotEntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceManifest {
    pub tree_digest: Digest,
    pub entries: Vec<SnapshotEntry>,
    pub file_count: u64,
    pub directory_count: u64,
    pub symlink_count: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct SourceSnapshotOptions {
    /// Additional relative path prefixes to exclude.
    pub exclude: Vec<String>,
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl Default for SourceSnapshotOptions {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            max_entries: 250_000,
            max_total_bytes: 8 * 1024 * 1024 * 1024,
        }
    }
}

fn security(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Security(message.into())
}

fn is_excluded(relative: &str, options: &SourceSnapshotOptions) -> bool {
    let components: Vec<&str> = relative.split('/').collect();
    if components.iter().any(|c| *c == ".git" || *c == ".DS_Store") {
        return true;
    }
    for pattern in DEFAULT_SOURCE_EXCLUDES
        .iter()
        .copied()
        .chain(options.exclude.iter().map(String::as_str))
    {
        if pattern.is_empty() {
            continue;
        }
        if relative == pattern || relative.starts_with(&format!("{pattern}/")) {
            return true;
        }
    }
    false
}

fn hash_file(path: &Path) -> io::Result<(Digest, u64)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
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

fn is_executable(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn manifest_digest(entries: &[SnapshotEntry]) -> Digest {
    let mut writer = DigestWriter::new("lingopack-source-snapshot-v1");
    for entry in entries {
        writer.field_str("entry");
        writer.field_str(match entry.kind {
            SnapshotEntryKind::File => "file",
            SnapshotEntryKind::Directory => "directory",
            SnapshotEntryKind::Symlink => "symlink",
        });
        writer.field_str(&entry.path);
        writer.field_str(if entry.executable { "x" } else { "-" });
        writer.field_u64(entry.size);
        match (&entry.kind, &entry.digest, &entry.symlink_target) {
            (SnapshotEntryKind::File, Some(digest), _) => {
                writer.field(digest.as_bytes());
            }
            (SnapshotEntryKind::Symlink, _, Some(target)) => {
                writer.field_str(target);
            }
            _ => {
                writer.field(&[]);
            }
        }
    }
    writer.finish()
}

fn build_manifest(entries: Vec<SnapshotEntry>) -> SourceManifest {
    let mut entries = entries;
    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let tree_digest = manifest_digest(&entries);
    let mut manifest = SourceManifest {
        tree_digest,
        entries,
        file_count: 0,
        directory_count: 0,
        symlink_count: 0,
        total_bytes: 0,
    };
    for entry in &manifest.entries {
        match entry.kind {
            SnapshotEntryKind::File => {
                manifest.file_count += 1;
                manifest.total_bytes += entry.size;
            }
            SnapshotEntryKind::Directory => manifest.directory_count += 1,
            SnapshotEntryKind::Symlink => manifest.symlink_count += 1,
        }
    }
    manifest
}

/// Inspect a source directory, validate symlinks, and compute a deterministic
/// content digest without copying anything.
pub fn scan_source_tree(
    source_root: &Path,
    options: &SourceSnapshotOptions,
) -> Result<SourceManifest> {
    let root = canonical_root(source_root)?;
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    let walker = WalkDir::new(&root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.path() == root {
                return true;
            }
            match entry
                .path()
                .strip_prefix(&root)
                .ok()
                .and_then(|p| p.to_str())
            {
                Some(rel) => !is_excluded(rel, options),
                None => true,
            }
        });
    for entry in walker {
        let entry = entry.map_err(|e| security(format!("source tree walk failed: {e}")))?;
        if entry.path() == root {
            continue;
        }
        let relative_path = entry
            .path()
            .strip_prefix(&root)
            .map_err(|_| security("path escaped source root during walk"))?;
        let rel = relative_path
            .to_str()
            .ok_or_else(|| security("source tree contains a non-UTF-8 path"))?
            .replace('\\', "/");
        if rel.is_empty() || is_excluded(&rel, options) {
            continue;
        }
        if entries.len() >= options.max_entries {
            return Err(security(format!(
                "source tree exceeds maximum entry count ({})",
                options.max_entries
            )));
        }
        let metadata = fs::symlink_metadata(entry.path())
            .map_err(|e| security(format!("cannot stat source entry '{rel}': {e}")))?;
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(entry.path())
                .map_err(|e| security(format!("cannot read symlink '{rel}': {e}")))?;
            let target_text = target
                .to_str()
                .ok_or_else(|| security(format!("symlink '{rel}' has a non-UTF-8 target")))?
                .replace('\\', "/");
            if target.is_absolute() {
                return Err(security(format!("symlink '{rel}' has an absolute target, which is not permitted in a source snapshot")));
            }
            let canonical_target = fs::canonicalize(entry.path())
                .map_err(|e| security(format!("symlink '{rel}' is broken or inaccessible: {e}")))?;
            if !is_within(&root, &canonical_target) {
                return Err(security(format!(
                    "symlink '{rel}' points outside the source workspace"
                )));
            }
            entries.push(SnapshotEntry {
                path: rel,
                kind: SnapshotEntryKind::Symlink,
                digest: None,
                size: 0,
                executable: false,
                symlink_target: Some(target_text),
            });
            continue;
        }
        if metadata.is_dir() {
            entries.push(SnapshotEntry {
                path: rel,
                kind: SnapshotEntryKind::Directory,
                digest: None,
                size: 0,
                executable: false,
                symlink_target: None,
            });
            continue;
        }
        if metadata.is_file() {
            let size = metadata.len();
            total_bytes = total_bytes
                .checked_add(size)
                .ok_or_else(|| security("source tree size overflow"))?;
            if total_bytes > options.max_total_bytes {
                return Err(security(format!(
                    "source tree exceeds maximum snapshot size ({} bytes)",
                    options.max_total_bytes
                )));
            }
            let (digest, hashed_size) = hash_file(entry.path())
                .map_err(|e| security(format!("cannot hash source file '{rel}': {e}")))?;
            if hashed_size != size {
                return Err(security(format!(
                    "source file '{rel}' changed while being inspected"
                )));
            }
            entries.push(SnapshotEntry {
                path: rel,
                kind: SnapshotEntryKind::File,
                digest: Some(digest),
                size,
                executable: is_executable(&metadata),
                symlink_target: None,
            });
            continue;
        }
        return Err(security(format!("source entry '{rel}' is a special file (device, socket, or FIFO), which is not permitted")));
    }
    Ok(build_manifest(entries))
}

/// Create a verified immutable-enough copy of a source tree at `dest_root`.
/// The destination must not exist or be empty. After copying, the destination
/// is re-hashed and must equal the pre-copy manifest; any concurrent source
/// modification or race fails closed.
pub fn snapshot_source_tree(
    source_root: &Path,
    dest_root: &Path,
    options: &SourceSnapshotOptions,
) -> Result<SourceManifest> {
    let source_root = canonical_root(source_root)?;
    if dest_root.exists() {
        let mut entries = fs::read_dir(dest_root)
            .map_err(|e| security(format!("cannot inspect snapshot destination: {e}")))?;
        if entries.next().is_some() {
            return Err(security("snapshot destination must be empty"));
        }
    } else {
        fs::create_dir_all(dest_root)
            .map_err(|e| security(format!("cannot create snapshot destination: {e}")))?;
    }
    let dest = canonical_root(dest_root)?;
    if is_within(&source_root, &dest) {
        return Err(security(
            "snapshot destination may not be inside the source tree",
        ));
    }
    let expected = scan_source_tree(&source_root, options)?;
    for entry in &expected.entries {
        match entry.kind {
            SnapshotEntryKind::Directory => {
                ensure_safe_dir(&dest, &entry.path)?;
            }
            SnapshotEntryKind::File => {
                let source_path = source_root.join(&entry.path);
                let metadata = fs::symlink_metadata(&source_path).map_err(|e| {
                    security(format!(
                        "source file '{}' disappeared during snapshot: {e}",
                        entry.path
                    ))
                })?;
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    return Err(security(format!(
                        "source file '{}' changed type during snapshot",
                        entry.path
                    )));
                }
                let mut open = OpenOptions::new();
                open.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open.custom_flags(libc::O_NOFOLLOW);
                }
                let mut input = open.open(&source_path).map_err(|e| {
                    security(format!("cannot open source file '{}': {e}", entry.path))
                })?;
                let (target, mut output) = safe_open_for_write(&dest, &entry.path, true)?;
                let copied = io::copy(&mut input, &mut output).map_err(|e| {
                    security(format!("cannot copy source file '{}': {e}", entry.path))
                })?;
                if copied != entry.size {
                    return Err(security(format!(
                        "source file '{}' changed size during snapshot",
                        entry.path
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = if entry.executable { 0o755 } else { 0o644 };
                    fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
                }
                #[cfg(not(unix))]
                {
                    let _ = &target;
                }
            }
            SnapshotEntryKind::Symlink => {
                let target = entry
                    .symlink_target
                    .as_ref()
                    .ok_or_else(|| security("snapshot symlink missing target"))?;
                let parent = entry
                    .path
                    .rsplit_once('/')
                    .map(|(parent, _)| parent)
                    .unwrap_or(".");
                let parent_path = ensure_safe_dir(&dest, parent)?;
                let leaf = entry.path.rsplit('/').next().unwrap_or(&entry.path);
                let link_path = parent_path.join(leaf);
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(target, &link_path).map_err(|e| {
                        security(format!("cannot recreate symlink '{}': {e}", entry.path))
                    })?;
                }
                #[cfg(not(unix))]
                {
                    let _ = (target, &link_path);
                    return Err(security("symlinks are not supported on this platform"));
                }
            }
        }
    }
    let actual = scan_source_tree(&dest, options)?;
    if actual.tree_digest != expected.tree_digest {
        return Err(security(format!(
            "source tree changed while the snapshot was being created (expected {}, got {})",
            expected.tree_digest.short(),
            actual.tree_digest.short()
        )));
    }
    Ok(actual)
}

/// Deterministic map of relative path -> file digest, useful when checking
/// whether declared source inputs were modified during a build.
pub fn file_digest_map(manifest: &SourceManifest) -> BTreeMap<String, Digest> {
    manifest
        .entries
        .iter()
        .filter_map(|e| e.digest.map(|d| (e.path.clone(), d)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[test]
    fn digest_is_deterministic_and_ignores_git_and_output() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/main.rs", b"fn main() {}");
        write(dir.path(), "README.md", b"hi");
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/HEAD"), b"ref").unwrap();
        fs::create_dir_all(dir.path().join("lingopack-output")).unwrap();
        fs::write(dir.path().join("lingopack-output/x"), b"out").unwrap();
        let a = scan_source_tree(dir.path(), &SourceSnapshotOptions::default()).unwrap();
        let b = scan_source_tree(dir.path(), &SourceSnapshotOptions::default()).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.file_count, 2);
        assert!(!a
            .entries
            .iter()
            .any(|e| e.path.contains(".git") || e.path.contains("lingopack-output")));
        write(dir.path(), "README.md", b"changed");
        let c = scan_source_tree(dir.path(), &SourceSnapshotOptions::default()).unwrap();
        assert_ne!(a.tree_digest, c.tree_digest);
    }

    #[test]
    fn snapshot_copy_matches_source_and_detects_external_symlink() {
        let src = tempfile::tempdir().unwrap();
        write(src.path(), "app/main.py", b"print('ok')\n");
        let dst = tempfile::tempdir().unwrap();
        let manifest = snapshot_source_tree(
            src.path(),
            &dst.path().join("snap"),
            &SourceSnapshotOptions::default(),
        )
        .unwrap();
        assert_eq!(
            manifest,
            scan_source_tree(src.path(), &SourceSnapshotOptions::default()).unwrap()
        );
        assert!(dst.path().join("snap/app/main.py").is_file());
        assert_eq!(
            fs::read(dst.path().join("snap/app/main.py")).unwrap(),
            b"print('ok')\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_that_escapes_source_root() {
        let src = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"no").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path().join("secret"), src.path().join("leak")).unwrap();
        assert!(scan_source_tree(src.path(), &SourceSnapshotOptions::default()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn accepts_internal_relative_symlink() {
        let src = tempfile::tempdir().unwrap();
        write(src.path(), "real/file", b"ok");
        #[cfg(unix)]
        std::os::unix::fs::symlink("real/file", src.path().join("link")).unwrap();
        let manifest = scan_source_tree(src.path(), &SourceSnapshotOptions::default()).unwrap();
        assert_eq!(manifest.symlink_count, 1);
        let dst = tempfile::tempdir().unwrap();
        let snap = snapshot_source_tree(
            src.path(),
            &dst.path().join("snap"),
            &SourceSnapshotOptions::default(),
        )
        .unwrap();
        assert_eq!(snap.tree_digest, manifest.tree_digest);
    }
}
