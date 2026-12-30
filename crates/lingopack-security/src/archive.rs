use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use lingopack_core::{LingoPackError, Result};

use crate::paths::{canonical_root, normalize_relative_lexical};

/// Hard limits applied while reading untrusted archives. Extraction fails closed
/// before writing a file whose declared size would exceed a limit.
#[derive(Clone, Debug)]
pub struct ExtractionLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_path_length: usize,
    pub max_symlink_target_bytes: usize,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_file_bytes: 1024 * 1024 * 1024,
            max_path_length: 1024,
            max_symlink_target_bytes: 4096,
        }
    }
}

impl ExtractionLimits {
    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0
            || self.max_total_bytes == 0
            || self.max_file_bytes == 0
            || self.max_path_length < 16
            || self.max_symlink_target_bytes == 0
        {
            return Err(LingoPackError::Security(
                "archive extraction limits must be positive".into(),
            ));
        }
        if self.max_file_bytes > self.max_total_bytes {
            return Err(LingoPackError::Security(
                "max_file_bytes cannot exceed max_total_bytes".into(),
            ));
        }
        Ok(())
    }

    /// Limits for large, checksum-verified toolchain archives.
    pub fn toolchain() -> Self {
        Self {
            max_entries: 200_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            max_file_bytes: 2 * 1024 * 1024 * 1024,
            max_path_length: 1024,
            max_symlink_target_bytes: 4096,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractionReport {
    pub entries: usize,
    pub regular_files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub total_bytes: u64,
}

fn security(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Security(message.into())
}

fn prepare_destination(dest: &Path) -> Result<PathBuf> {
    if !dest.exists() {
        fs::create_dir_all(dest)
            .map_err(|e| security(format!("cannot create extraction destination: {e}")))?;
    }
    let canonical = canonical_root(dest).map_err(|e| security(e.to_string()))?;
    Ok(canonical)
}

fn normalize_entry_path(raw: &str, max_len: usize) -> Result<Option<String>> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(security("archive entry path contains NUL or backslash"));
    }
    if raw.len() > max_len {
        return Err(security("archive entry path exceeds the configured limit"));
    }
    if raw.starts_with('/') || raw.starts_with('~') {
        return Err(security(format!(
            "archive entry uses an absolute path: {raw}"
        )));
    }
    let mut components = Vec::new();
    for component in raw.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                return Err(security(format!(
                    "archive entry contains path traversal: {raw}"
                )))
            }
            other => {
                if other.contains(':') || other.chars().any(|c| c.is_control()) {
                    return Err(security(format!(
                        "archive entry contains an unsafe component: {raw}"
                    )));
                }
                components.push(other);
            }
        }
    }
    if components.is_empty() {
        return Ok(None);
    }
    let normalized = components.join("/");
    if normalized.starts_with(".git/") || normalized == ".git" {
        // Toolchain/archives may ship metadata files named .gitignore, which are
        // fine; a literal `.git` metadata directory is rejected.
        if normalized == ".git" || normalized.starts_with(".git/") {
            return Err(security("archive may not write VCS metadata"));
        }
    }
    Ok(Some(normalized))
}

fn check_total(report: &ExtractionReport, limits: &ExtractionLimits, add: u64) -> Result<()> {
    if report.entries + 1 > limits.max_entries {
        return Err(security(format!(
            "archive exceeds maximum entry count ({})",
            limits.max_entries
        )));
    }
    let total = report
        .total_bytes
        .checked_add(add)
        .ok_or_else(|| security("archive size overflow"))?;
    if total > limits.max_total_bytes {
        return Err(security(format!(
            "archive exceeds maximum extracted size ({} bytes)",
            limits.max_total_bytes
        )));
    }
    Ok(())
}

fn ensure_extraction_dir(
    root: &Path,
    relative: &str,
    ensured: &mut HashSet<String>,
) -> Result<PathBuf> {
    if relative.is_empty() || relative == "." {
        return Ok(root.to_path_buf());
    }
    let mut current = root.to_path_buf();
    let mut current_rel = String::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." || component.contains('\\') || component.contains('\0') {
            return Err(security(format!(
                "unsafe extraction directory '{relative}'"
            )));
        }
        if !current_rel.is_empty() {
            current_rel.push('/');
        }
        current_rel.push_str(component);
        current.push(component);
        if ensured.contains(&current_rel) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(security(format!(
                        "extraction destination path '{}' is not a safe directory",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        let metadata = fs::symlink_metadata(&current)?;
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            return Err(security(format!(
                                "extraction destination path '{}' is not a safe directory",
                                current.display()
                            )));
                        }
                    }
                    Err(error) => {
                        return Err(security(format!(
                            "cannot create extraction directory '{}': {error}",
                            current.display()
                        )))
                    }
                }
            }
            Err(error) => {
                return Err(security(format!(
                    "cannot inspect extraction destination '{}': {error}",
                    current.display()
                )))
            }
        }
        ensured.insert(current_rel.clone());
    }
    Ok(current)
}

fn open_extraction_target(root: &Path, relative: &str) -> Result<(PathBuf, File)> {
    let target = root.join(relative);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(&target)
        .map_err(|e| security(format!("unsafe file entry '{relative}': {e}")))?;
    if !file.metadata()?.is_file() {
        return Err(security("write target is not a regular file"));
    }
    Ok((target, file))
}

/// Extract a gzip-compressed tar archive into `dest` with fail-closed checks.
pub fn extract_tar_gz(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractionLimits,
) -> Result<ExtractionReport> {
    let file = File::open(archive_path).map_err(|e| {
        security(format!(
            "cannot open archive {}: {e}",
            archive_path.display()
        ))
    })?;
    let reader = GzDecoder::new(BufReader::new(file));
    extract_tar(reader, dest, limits).map_err(|e| match e {
        LingoPackError::Security(message) => {
            LingoPackError::Security(format!("archive {}: {message}", archive_path.display()))
        }
        other => other,
    })
}

/// Extract an uncompressed or already-decompressed tar stream into `dest`.
pub fn extract_tar<R: Read>(
    reader: R,
    dest: &Path,
    limits: &ExtractionLimits,
) -> Result<ExtractionReport> {
    limits.validate()?;
    let dest = prepare_destination(dest)?;
    let mut archive = tar::Archive::new(reader);
    let mut report = ExtractionReport::default();
    let mut ensured: HashSet<String> = HashSet::new();
    let mut copy_buffer = vec![0u8; 256 * 1024];
    let entries = archive
        .entries()
        .map_err(|e| security(format!("invalid tar archive: {e}")))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| security(format!("invalid tar entry: {e}")))?;
        let entry_type = entry.header().entry_type();
        // Extension records are consumed by the tar crate; ignore any that surface.
        if entry_type.is_gnu_longname()
            || entry_type.is_gnu_longlink()
            || entry_type.is_pax_global_extensions()
            || entry_type.is_pax_local_extensions()
        {
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| security(format!("invalid archive entry path: {e}")))?;
        let raw_path = raw_path
            .to_str()
            .ok_or_else(|| security("archive entry path is not valid UTF-8"))?
            .to_string();
        let Some(relative) = normalize_entry_path(&raw_path, limits.max_path_length)? else {
            continue;
        };
        if entry_type.is_dir() {
            check_total(&report, limits, 0)?;
            ensure_extraction_dir(&dest, &relative, &mut ensured)
                .map_err(|e| security(format!("unsafe directory entry '{relative}': {e}")))?;
            report.entries += 1;
            report.directories += 1;
            continue;
        }
        if entry_type.is_file() {
            let size = entry
                .header()
                .size()
                .map_err(|e| security(format!("invalid file size in archive: {e}")))?;
            if size > limits.max_file_bytes {
                return Err(security(format!(
                    "archive file '{relative}' exceeds maximum file size"
                )));
            }
            check_total(&report, limits, size)?;
            let parent = relative
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .unwrap_or(".");
            ensure_extraction_dir(&dest, parent, &mut ensured)
                .map_err(|e| security(format!("unsafe file entry '{relative}': {e}")))?;
            let (target, mut output) = open_extraction_target(&dest, &relative)?;
            let mut copied = 0u64;
            loop {
                let read = entry
                    .read(&mut copy_buffer)
                    .map_err(|e| security(format!("failed reading '{relative}': {e}")))?;
                if read == 0 {
                    break;
                }
                output
                    .write_all(&copy_buffer[..read])
                    .map_err(|e| security(format!("failed writing '{relative}': {e}")))?;
                copied += read as u64;
            }
            if copied != size {
                let _ = fs::remove_file(&target);
                return Err(security(format!("archive file '{relative}' was truncated")));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
                // Never preserve setuid/setgid/sticky bits.
                fs::set_permissions(&target, fs::Permissions::from_mode(mode)).map_err(|e| {
                    security(format!("failed setting permissions on '{relative}': {e}"))
                })?;
            }
            report.entries += 1;
            report.regular_files += 1;
            report.total_bytes += copied;
            continue;
        }
        if entry_type.is_symlink() {
            let link = entry
                .link_name()
                .map_err(|e| security(format!("invalid symlink entry: {e}")))?;
            let link =
                link.ok_or_else(|| security(format!("symlink entry '{relative}' has no target")))?;
            let link = link
                .to_str()
                .ok_or_else(|| security("archive symlink target is not valid UTF-8"))?;
            if link.len() > limits.max_symlink_target_bytes {
                return Err(security(format!(
                    "archive symlink target for '{relative}' is too long"
                )));
            }
            check_total(&report, limits, 0)?;
            let parent = relative
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .unwrap_or("");
            if normalize_relative_lexical(parent, link).is_none() {
                return Err(security(format!(
                    "archive symlink '{relative}' escapes the extraction root"
                )));
            }
            let parent_dir = if parent.is_empty() { "." } else { parent };
            let parent_path = ensure_extraction_dir(&dest, parent_dir, &mut ensured)
                .map_err(|e| security(format!("unsafe symlink parent for '{relative}': {e}")))?;
            let target_path = parent_path.join(relative.rsplit('/').next().unwrap_or(&relative));
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(link, &target_path)
                    .map_err(|e| security(format!("failed creating symlink '{relative}': {e}")))?;
                report.entries += 1;
                report.symlinks += 1;
                continue;
            }
            #[cfg(not(unix))]
            {
                let _ = (&parent_path, &target_path);
                return Err(LingoPackError::Security(
                    "archive symlinks are not supported on this platform".into(),
                ));
            }
        }
        if entry_type.is_hard_link() {
            return Err(security(format!(
                "archive hard link '{relative}' is not permitted"
            )));
        }
        return Err(security(format!(
            "archive entry '{relative}' has unsupported type {:?}",
            entry_type
        )));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn archive_bytes(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        build(&mut builder);
        builder.into_inner().unwrap()
    }

    /// Append an entry with a raw GNU name so the test can exercise names that
    /// the tar builder's convenience API refuses to construct.
    fn append_raw(builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8], mode: u32) {
        let mut h = header(data.len() as u64, mode, tar::EntryType::Regular);
        {
            let bytes = name.as_bytes();
            let gnu = h.as_gnu_mut().expect("gnu header");
            gnu.name.fill(0);
            gnu.name[..bytes.len()].copy_from_slice(bytes);
        }
        h.set_cksum();
        builder.append(&h, data).unwrap();
    }

    fn header(size: u64, mode: u32, entry_type: tar::EntryType) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_mode(mode);
        header.set_entry_type(entry_type);
        header.set_cksum();
        header
    }

    #[test]
    fn extracts_valid_archive_and_preserves_executable_bit() {
        let bytes = archive_bytes(|builder| {
            let data = b"hello";
            let mut h = header(data.len() as u64, 0o755, tar::EntryType::Regular);
            builder.append_data(&mut h, "bin/hello", &data[..]).unwrap();
            let mut d = header(0, 0o755, tar::EntryType::Directory);
            builder.append_data(&mut d, "empty", io::empty()).unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).unwrap();
        assert_eq!(report.regular_files, 1);
        assert_eq!(fs::read(dir.path().join("bin/hello")).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dir.path().join("bin/hello"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }
        assert!(dir.path().join("empty").is_dir());
    }

    #[test]
    fn rejects_traversal_absolute_and_hardlinks() {
        for name in ["../evil", "/tmp/evil", "a/../../evil"] {
            let bytes = archive_bytes(|builder| {
                append_raw(builder, name, b"x", 0o644);
            });
            let dir = tempfile::tempdir().unwrap();
            assert!(
                extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).is_err(),
                "{name}"
            );
            assert!(!dir.path().parent().unwrap().join("evil").exists());
        }
        let bytes = archive_bytes(|builder| {
            let data = b"x";
            let mut h = header(1, 0o644, tar::EntryType::Regular);
            builder.append_data(&mut h, "real", &data[..]).unwrap();
            let mut link = header(0, 0o644, tar::EntryType::Link);
            link.set_link_name("real").unwrap();
            builder.append_data(&mut link, "hard", io::empty()).unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).is_err());
    }

    #[test]
    fn rejects_escaping_symlink_and_symlink_directory_writes() {
        let bytes = archive_bytes(|builder| {
            let target = "../../outside";
            let mut link = header(0, 0o777, tar::EntryType::Symlink);
            link.set_link_name(target).unwrap();
            builder
                .append_data(&mut link, "escape", io::empty())
                .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).is_err());

        let bytes = archive_bytes(|builder| {
            let mut link = header(0, 0o777, tar::EntryType::Symlink);
            link.set_link_name("real").unwrap();
            builder
                .append_data(&mut link, "alias", io::empty())
                .unwrap();
            let mut d = header(0, 0o755, tar::EntryType::Directory);
            builder.append_data(&mut d, "real", io::empty()).unwrap();
            let data = b"pwn";
            let mut h = header(3, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, "alias/file", &data[..])
                .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).is_err());
    }

    #[test]
    fn rejects_oversized_entries_and_duplicate_paths() {
        let bytes = archive_bytes(|builder| {
            let data = vec![b'a'; 2048];
            let mut h = header(data.len() as u64, 0o644, tar::EntryType::Regular);
            builder.append_data(&mut h, "big", &data[..]).unwrap();
        });
        let limits = ExtractionLimits {
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            ..ExtractionLimits::default()
        };
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_tar(&bytes[..], dir.path(), &limits).is_err());
        assert!(!dir.path().join("big").exists());

        let bytes = archive_bytes(|builder| {
            for _ in 0..2 {
                let mut h = header(1, 0o644, tar::EntryType::Regular);
                builder.append_data(&mut h, "same", &b"x"[..]).unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        assert!(extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn accepts_internal_relative_symlink() {
        let bytes = archive_bytes(|builder| {
            let data = b"ok";
            let mut h = header(2, 0o644, tar::EntryType::Regular);
            builder.append_data(&mut h, "lib/file", &data[..]).unwrap();
            let mut link = header(0, 0o777, tar::EntryType::Symlink);
            link.set_link_name("../lib/file").unwrap();
            builder
                .append_data(&mut link, "bin/file", io::empty())
                .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).unwrap();
        assert_eq!(report.symlinks, 1);
        assert_eq!(
            fs::read_to_string(dir.path().join("bin/file")).unwrap(),
            "ok"
        );
    }

    proptest! {
        #[test]
        fn arbitrary_relative_files_roundtrip_through_tar(
            files in prop::collection::vec(("[a-z][a-z0-9_]{0,6}", prop::collection::vec(any::<u8>(), 0..64)), 1..6)
        ) {
            let dir = tempfile::tempdir().unwrap();
            let bytes = archive_bytes(|builder| {
                for (index, (name, data)) in files.iter().enumerate() {
                    let unique = format!("dir{index}/{name}");
                    let mut h = header(data.len() as u64, 0o644, tar::EntryType::Regular);
                    builder.append_data(&mut h, unique, data.as_slice()).unwrap();
                }
            });
            let report = extract_tar(&bytes[..], dir.path(), &ExtractionLimits::default()).unwrap();
            prop_assert_eq!(report.regular_files, files.len());
            for (index, (name, data)) in files.iter().enumerate() {
                prop_assert_eq!(
                    fs::read(dir.path().join(format!("dir{index}/{name}"))).unwrap(),
                    data.clone()
                );
            }
        }

        #[test]
        fn arbitrary_entry_paths_never_write_outside_destination(
            names in prop::collection::vec("[.a-zA-Z0-9_/-]{1,48}", 1..10)
        ) {
            let outer = tempfile::tempdir().unwrap();
            let dir = outer.path().join("dest");
            fs::create_dir(&dir).unwrap();
            let parent = outer.path().to_path_buf();
            let mut before: Vec<_> = fs::read_dir(&parent)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name())
                .collect();
            before.sort();
            let bytes = archive_bytes(|builder| {
                for (index, name) in names.iter().enumerate() {
                    let data = format!("payload-{index}");
                    let mut h = header(data.len() as u64, 0o644, tar::EntryType::Regular);
                    let _ = builder.append_data(&mut h, name.as_str(), data.as_bytes());
                }
            });
            let _ = extract_tar(&bytes[..], &dir, &ExtractionLimits::default());
            let mut after: Vec<_> = fs::read_dir(&parent)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name())
                .collect();
            after.sort();
            prop_assert_eq!(before, after);
        }
    }
}
