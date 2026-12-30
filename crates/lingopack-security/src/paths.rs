use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};

use lingopack_core::path::validate_relative_path;
use lingopack_core::{LingoPackError, Result};

/// Canonicalize an existing workspace root and require it to be a real directory.
pub fn canonical_root(root: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(root).map_err(|e| {
        LingoPackError::Security(format!(
            "cannot canonicalize workspace {}: {e}",
            root.display()
        ))
    })?;
    let metadata = fs::symlink_metadata(&canonical)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(LingoPackError::Security(
            "workspace root must be a real directory".into(),
        ));
    }
    Ok(canonical)
}

/// Component-wise containment check, not a string-prefix check.
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    candidate.strip_prefix(root).is_ok()
}

fn reject_symlink(metadata: &fs::Metadata, path: &Path) -> Result<()> {
    if metadata.file_type().is_symlink() {
        return Err(LingoPackError::Security(format!(
            "symlink is not permitted at security boundary: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Walk an existing relative path under `root`, rejecting any symlink component
/// and verifying canonical containment by path components.
pub fn safe_join_existing(root: &Path, relative: &str) -> Result<PathBuf> {
    let root = canonical_root(root)?;
    validate_relative_path(relative, true)?;
    if relative == "." {
        return Ok(root);
    }
    let mut current = root.clone();
    for component in relative.split('/') {
        current.push(component);
        let metadata = fs::symlink_metadata(&current).map_err(|e| {
            LingoPackError::Security(format!(
                "refusing to access missing or inaccessible path '{relative}': {e}"
            ))
        })?;
        reject_symlink(&metadata, &current)?;
    }
    let canonical = fs::canonicalize(&current)?;
    if !is_within(&root, &canonical) {
        return Err(LingoPackError::Security(format!(
            "path '{relative}' escapes the workspace"
        )));
    }
    Ok(canonical)
}

/// Ensure a directory exists under `root`, creating each component with
/// symlink checks. The returned path is canonical and contained in `root`.
pub fn ensure_safe_dir(root: &Path, relative: &str) -> Result<PathBuf> {
    let root = canonical_root(root)?;
    validate_relative_path(relative, true)?;
    if relative == "." {
        return Ok(root);
    }
    let mut current = root.clone();
    for component in relative.split('/') {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                reject_symlink(&metadata, &current)?;
                if !metadata.is_dir() {
                    return Err(LingoPackError::Security(format!(
                        "path component '{}' exists and is not a directory",
                        current.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&current) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&current)?;
                    reject_symlink(&metadata, &current)?;
                    if !metadata.is_dir() {
                        return Err(LingoPackError::Security(format!(
                            "path component '{}' is not a directory",
                            current.display()
                        )));
                    }
                }
                Err(e) => return Err(e.into()),
            },
            Err(e) => return Err(e.into()),
        }
    }
    let canonical = fs::canonicalize(&current)?;
    if !is_within(&root, &canonical) {
        return Err(LingoPackError::Security(
            "directory escaped the workspace".into(),
        ));
    }
    Ok(canonical)
}

/// Ensure the parent of `relative` exists and return the safe target path.
/// The final component is not created; it may already exist.
pub fn safe_join_for_write(root: &Path, relative: &str) -> Result<PathBuf> {
    let root = canonical_root(root)?;
    validate_relative_path(relative, false)?;
    let mut parts: Vec<&str> = relative.split('/').collect();
    let _leaf = parts
        .pop()
        .ok_or_else(|| LingoPackError::Security("empty write path".into()))?;
    let parent_rel = if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    };
    let parent = ensure_safe_dir(&root, &parent_rel)?;
    let target = parent.join(_leaf);
    match fs::symlink_metadata(&target) {
        Ok(metadata) => reject_symlink(&metadata, &target)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if !is_within(&root, &target) {
        return Err(LingoPackError::Security(format!(
            "write path '{relative}' escapes the workspace"
        )));
    }
    Ok(target)
}

/// Open a workspace-relative file for writing without following a symlink at
/// the final component. `create_new` is used by archive extraction.
pub fn safe_open_for_write(
    root: &Path,
    relative: &str,
    create_new: bool,
) -> Result<(PathBuf, File)> {
    let target = safe_join_for_write(root, relative)?;
    let mut options = OpenOptions::new();
    options.write(true);
    if create_new {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW closes the race between symlink_metadata and open on the
        // final component; parent components were checked component by component.
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&target).map_err(|e| {
        LingoPackError::Security(format!(
            "refusing unsafe open of '{}': {e}",
            target.display()
        ))
    })?;
    // Re-check after open: the opened descriptor must refer to a regular file.
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(LingoPackError::Security(
            "write target is not a regular file".into(),
        ));
    }
    Ok((target, file))
}

/// Lexically normalize a relative path without touching the filesystem. Used
/// only to pre-validate symlink targets in archives; returns None if the target
/// would escape its base.
pub fn normalize_relative_lexical(base: &str, target: &str) -> Option<String> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.contains('\0')
    {
        return None;
    }
    let mut stack: Vec<&str> = base
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    for component in target.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => {
                if other.contains(':') || other.chars().any(|c| c.is_control()) {
                    return None;
                }
                stack.push(other);
            }
        }
    }
    Some(stack.join("/"))
}

/// Normalize a relative path for internal display (pure lexical rewrite of
/// `./`, empty components and safe parent components when they remain inside).
pub fn relative_components(path: &Path) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => out.push(value.to_string_lossy().to_string()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join("link")).unwrap();
        let err = safe_join_existing(dir.path(), "link").unwrap_err();
        assert!(matches!(err, LingoPackError::Security(_)));
        assert!(safe_open_for_write(dir.path(), "link", false).is_err());
    }

    #[test]
    fn safe_new_file_stays_inside() {
        let dir = tempfile::tempdir().unwrap();
        let (_path, mut file) = safe_open_for_write(dir.path(), "a/b/c.txt", true).unwrap();
        use std::io::Write;
        file.write_all(b"ok").unwrap();
        assert_eq!(std::fs::read(dir.path().join("a/b/c.txt")).unwrap(), b"ok");
        assert!(safe_open_for_write(dir.path(), "a/b/c.txt", true).is_err());
        assert!(safe_open_for_write(dir.path(), "../escape.txt", false).is_err());
    }

    #[test]
    fn lexical_symlink_target_normalization() {
        assert_eq!(
            normalize_relative_lexical("bin", "../lib/node").as_deref(),
            Some("lib/node")
        );
        assert_eq!(normalize_relative_lexical("", "../evil"), None);
        assert_eq!(normalize_relative_lexical("bin", "/etc/passwd"), None);
    }
}
