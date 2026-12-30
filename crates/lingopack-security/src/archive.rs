#[cfg(unix)]
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use lingopack_core::{LingoPackError, Result};

use crate::paths::{canonical_root, is_within, normalize_relative_lexical};

/// Hard limits applied while reading untrusted archives. Extraction fails closed
/// before writing a file whose declared size would exceed a limit.
#[derive(Clone, Debug)]
pub struct ExtractionLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_path_length: usize,
    pub max_symlink_target_bytes: usize,
    /// Maximum number of bytes consumed from the (possibly decompressed) tar
    /// stream, including headers, padding and trailing data. This bounds
    /// decompression bombs independently of the sizes declared in headers.
    pub max_stream_bytes: u64,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_file_bytes: 1024 * 1024 * 1024,
            max_path_length: 1024,
            max_symlink_target_bytes: 4096,
            max_stream_bytes: 2 * 1024 * 1024 * 1024 + 512 * 1024 * 1024,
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
            || self.max_stream_bytes == 0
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
            max_stream_bytes: 4 * 1024 * 1024 * 1024 + 512 * 1024 * 1024,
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

/// Optional caller-supplied constraints applied atomically while extracting.
/// The default policy imposes no path scope and no expected totals.
#[derive(Clone, Debug, Default)]
pub struct ExtractionPolicy {
    /// When `Some`, every archive entry path must equal or descend from one of
    /// these already-normalized relative roots. `Some(vec![])` permits no
    /// entries at all, unlike `None` which allows any confined path.
    pub allowed_roots: Option<Vec<String>>,
    /// When `Some`, the archive must contribute exactly this many accepted
    /// entries (regular files, directories and symlinks), excluding skipped
    /// placeholder paths and tar metadata records.
    pub expected_entries: Option<u64>,
    /// When `Some`, the total number of extracted regular-file bytes must
    /// match exactly.
    pub expected_total_bytes: Option<u64>,
}

impl ExtractionPolicy {
    fn validate(&self, limits: &ExtractionLimits) -> Result<()> {
        if let Some(roots) = &self.allowed_roots {
            let mut seen = HashSet::new();
            for root in roots {
                match normalize_entry_path(root, limits.max_path_length)? {
                    Some(normalized) if normalized == *root => {
                        if !seen.insert(normalized) {
                            return Err(security(format!(
                                "duplicate extraction allowed root '{root}'"
                            )));
                        }
                    }
                    _ => {
                        return Err(security(format!(
                            "extraction allowed root '{root}' is not a normalized relative path"
                        )))
                    }
                }
            }
        }
        Ok(())
    }

    fn allows(&self, relative: &str) -> bool {
        match &self.allowed_roots {
            None => true,
            Some(roots) => roots.iter().any(|root| {
                relative == root
                    || relative
                        .strip_prefix(root)
                        .is_some_and(|rest| rest.starts_with('/'))
            }),
        }
    }
}

fn security(message: impl Into<String>) -> LingoPackError {
    LingoPackError::Security(message.into())
}

fn prepare_destination(dest: &Path) -> Result<(PathBuf, bool)> {
    let existed = dest.exists();
    if !existed {
        fs::create_dir_all(dest)
            .map_err(|e| security(format!("cannot create extraction destination: {e}")))?;
    }
    let canonical = canonical_root(dest).map_err(|e| security(e.to_string()))?;
    Ok((canonical, !existed))
}

/// Reject path components that different platforms interpret differently:
/// trailing dots/spaces are stripped by Windows, reserved device names alias
/// devices, and components longer than 255 bytes are not portable.
fn validate_entry_component(component: &str) -> Result<()> {
    if component.len() > 255 {
        return Err(security(
            "archive entry contains a component longer than 255 bytes",
        ));
    }
    if component.contains(':') || component.chars().any(|c| c.is_control()) {
        return Err(security(format!(
            "archive entry contains an unsafe component: {component}"
        )));
    }
    #[cfg(windows)]
    {
        // Windows strips trailing dots/spaces and aliases reserved device names.
        if component.ends_with('.') || component.ends_with(' ') {
            return Err(security(format!(
                "archive entry component ends with a dot or space: {component}"
            )));
        }
        if is_windows_reserved_component(component) {
            return Err(security(format!(
                "archive entry uses a reserved device name: {component}"
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_windows_reserved_component(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
}

fn is_vcs_metadata_path(normalized: &str) -> bool {
    normalized
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case(".git"))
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
                validate_entry_component(other)?;
                components.push(other);
            }
        }
    }
    if components.is_empty() {
        return Ok(None);
    }
    let normalized = components.join("/");
    if is_vcs_metadata_path(&normalized) {
        // Toolchain/archives may ship metadata files named .gitignore, which are
        // fine; a .git metadata directory is rejected on every filesystem.
        return Err(security("archive may not write VCS metadata"));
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

/// Lowercase characters whose canonical NFD decomposition differs from the
/// character itself. Sorted by character for binary search.
const NFD_DECOMPOSITIONS: &[(char, &str)] = &[
    ('\u{00E0}', "\u{0061}\u{0300}"),
    ('\u{00E1}', "\u{0061}\u{0301}"),
    ('\u{00E2}', "\u{0061}\u{0302}"),
    ('\u{00E3}', "\u{0061}\u{0303}"),
    ('\u{00E4}', "\u{0061}\u{0308}"),
    ('\u{00E5}', "\u{0061}\u{030A}"),
    ('\u{00E7}', "\u{0063}\u{0327}"),
    ('\u{00E8}', "\u{0065}\u{0300}"),
    ('\u{00E9}', "\u{0065}\u{0301}"),
    ('\u{00EA}', "\u{0065}\u{0302}"),
    ('\u{00EB}', "\u{0065}\u{0308}"),
    ('\u{00EC}', "\u{0069}\u{0300}"),
    ('\u{00ED}', "\u{0069}\u{0301}"),
    ('\u{00EE}', "\u{0069}\u{0302}"),
    ('\u{00EF}', "\u{0069}\u{0308}"),
    ('\u{00F1}', "\u{006E}\u{0303}"),
    ('\u{00F2}', "\u{006F}\u{0300}"),
    ('\u{00F3}', "\u{006F}\u{0301}"),
    ('\u{00F4}', "\u{006F}\u{0302}"),
    ('\u{00F5}', "\u{006F}\u{0303}"),
    ('\u{00F6}', "\u{006F}\u{0308}"),
    ('\u{00F9}', "\u{0075}\u{0300}"),
    ('\u{00FA}', "\u{0075}\u{0301}"),
    ('\u{00FB}', "\u{0075}\u{0302}"),
    ('\u{00FC}', "\u{0075}\u{0308}"),
    ('\u{00FD}', "\u{0079}\u{0301}"),
    ('\u{00FF}', "\u{0079}\u{0308}"),
    ('\u{0101}', "\u{0061}\u{0304}"),
    ('\u{0103}', "\u{0061}\u{0306}"),
    ('\u{0105}', "\u{0061}\u{0328}"),
    ('\u{0107}', "\u{0063}\u{0301}"),
    ('\u{0109}', "\u{0063}\u{0302}"),
    ('\u{010B}', "\u{0063}\u{0307}"),
    ('\u{010D}', "\u{0063}\u{030C}"),
    ('\u{010F}', "\u{0064}\u{030C}"),
    ('\u{0113}', "\u{0065}\u{0304}"),
    ('\u{0115}', "\u{0065}\u{0306}"),
    ('\u{0117}', "\u{0065}\u{0307}"),
    ('\u{0119}', "\u{0065}\u{0328}"),
    ('\u{011B}', "\u{0065}\u{030C}"),
    ('\u{011D}', "\u{0067}\u{0302}"),
    ('\u{011F}', "\u{0067}\u{0306}"),
    ('\u{0121}', "\u{0067}\u{0307}"),
    ('\u{0123}', "\u{0067}\u{0327}"),
    ('\u{0125}', "\u{0068}\u{0302}"),
    ('\u{0129}', "\u{0069}\u{0303}"),
    ('\u{012B}', "\u{0069}\u{0304}"),
    ('\u{012D}', "\u{0069}\u{0306}"),
    ('\u{012F}', "\u{0069}\u{0328}"),
    ('\u{0135}', "\u{006A}\u{0302}"),
    ('\u{0137}', "\u{006B}\u{0327}"),
    ('\u{013A}', "\u{006C}\u{0301}"),
    ('\u{013C}', "\u{006C}\u{0327}"),
    ('\u{013E}', "\u{006C}\u{030C}"),
    ('\u{0144}', "\u{006E}\u{0301}"),
    ('\u{0146}', "\u{006E}\u{0327}"),
    ('\u{0148}', "\u{006E}\u{030C}"),
    ('\u{014D}', "\u{006F}\u{0304}"),
    ('\u{014F}', "\u{006F}\u{0306}"),
    ('\u{0151}', "\u{006F}\u{030B}"),
    ('\u{0155}', "\u{0072}\u{0301}"),
    ('\u{0157}', "\u{0072}\u{0327}"),
    ('\u{0159}', "\u{0072}\u{030C}"),
    ('\u{015B}', "\u{0073}\u{0301}"),
    ('\u{015D}', "\u{0073}\u{0302}"),
    ('\u{015F}', "\u{0073}\u{0327}"),
    ('\u{0161}', "\u{0073}\u{030C}"),
    ('\u{0163}', "\u{0074}\u{0327}"),
    ('\u{0165}', "\u{0074}\u{030C}"),
    ('\u{0169}', "\u{0075}\u{0303}"),
    ('\u{016B}', "\u{0075}\u{0304}"),
    ('\u{016D}', "\u{0075}\u{0306}"),
    ('\u{016F}', "\u{0075}\u{030A}"),
    ('\u{0171}', "\u{0075}\u{030B}"),
    ('\u{0173}', "\u{0075}\u{0328}"),
    ('\u{0175}', "\u{0077}\u{0302}"),
    ('\u{0177}', "\u{0079}\u{0302}"),
    ('\u{017A}', "\u{007A}\u{0301}"),
    ('\u{017C}', "\u{007A}\u{0307}"),
    ('\u{017E}', "\u{007A}\u{030C}"),
    ('\u{01A1}', "\u{006F}\u{031B}"),
    ('\u{01B0}', "\u{0075}\u{031B}"),
    ('\u{01CE}', "\u{0061}\u{030C}"),
    ('\u{01D0}', "\u{0069}\u{030C}"),
    ('\u{01D2}', "\u{006F}\u{030C}"),
    ('\u{01D4}', "\u{0075}\u{030C}"),
    ('\u{01D6}', "\u{0075}\u{0308}\u{0304}"),
    ('\u{01D8}', "\u{0075}\u{0308}\u{0301}"),
    ('\u{01DA}', "\u{0075}\u{0308}\u{030C}"),
    ('\u{01DC}', "\u{0075}\u{0308}\u{0300}"),
    ('\u{01DF}', "\u{0061}\u{0308}\u{0304}"),
    ('\u{01E1}', "\u{0061}\u{0307}\u{0304}"),
    ('\u{01E3}', "\u{00E6}\u{0304}"),
    ('\u{01E7}', "\u{0067}\u{030C}"),
    ('\u{01E9}', "\u{006B}\u{030C}"),
    ('\u{01EB}', "\u{006F}\u{0328}"),
    ('\u{01ED}', "\u{006F}\u{0328}\u{0304}"),
    ('\u{01EF}', "\u{0292}\u{030C}"),
    ('\u{01F0}', "\u{006A}\u{030C}"),
    ('\u{01F5}', "\u{0067}\u{0301}"),
    ('\u{01F9}', "\u{006E}\u{0300}"),
    ('\u{01FB}', "\u{0061}\u{030A}\u{0301}"),
    ('\u{01FD}', "\u{00E6}\u{0301}"),
    ('\u{01FF}', "\u{00F8}\u{0301}"),
    ('\u{0201}', "\u{0061}\u{030F}"),
    ('\u{0203}', "\u{0061}\u{0311}"),
    ('\u{0205}', "\u{0065}\u{030F}"),
    ('\u{0207}', "\u{0065}\u{0311}"),
    ('\u{0209}', "\u{0069}\u{030F}"),
    ('\u{020B}', "\u{0069}\u{0311}"),
    ('\u{020D}', "\u{006F}\u{030F}"),
    ('\u{020F}', "\u{006F}\u{0311}"),
    ('\u{0211}', "\u{0072}\u{030F}"),
    ('\u{0213}', "\u{0072}\u{0311}"),
    ('\u{0215}', "\u{0075}\u{030F}"),
    ('\u{0217}', "\u{0075}\u{0311}"),
    ('\u{0219}', "\u{0073}\u{0326}"),
    ('\u{021B}', "\u{0074}\u{0326}"),
    ('\u{021F}', "\u{0068}\u{030C}"),
    ('\u{0227}', "\u{0061}\u{0307}"),
    ('\u{0229}', "\u{0065}\u{0327}"),
    ('\u{022B}', "\u{006F}\u{0308}\u{0304}"),
    ('\u{022D}', "\u{006F}\u{0303}\u{0304}"),
    ('\u{022F}', "\u{006F}\u{0307}"),
    ('\u{0231}', "\u{006F}\u{0307}\u{0304}"),
    ('\u{0233}', "\u{0079}\u{0304}"),
    ('\u{0374}', "\u{02B9}"),
    ('\u{037E}', "\u{003B}"),
    ('\u{0385}', "\u{00A8}\u{0301}"),
    ('\u{0387}', "\u{00B7}"),
    ('\u{0390}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{03AC}', "\u{03B1}\u{0301}"),
    ('\u{03AD}', "\u{03B5}\u{0301}"),
    ('\u{03AE}', "\u{03B7}\u{0301}"),
    ('\u{03AF}', "\u{03B9}\u{0301}"),
    ('\u{03B0}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{03CA}', "\u{03B9}\u{0308}"),
    ('\u{03CB}', "\u{03C5}\u{0308}"),
    ('\u{03CC}', "\u{03BF}\u{0301}"),
    ('\u{03CD}', "\u{03C5}\u{0301}"),
    ('\u{03CE}', "\u{03C9}\u{0301}"),
    ('\u{03D3}', "\u{03D2}\u{0301}"),
    ('\u{03D4}', "\u{03D2}\u{0308}"),
    ('\u{0439}', "\u{0438}\u{0306}"),
    ('\u{0450}', "\u{0435}\u{0300}"),
    ('\u{0451}', "\u{0435}\u{0308}"),
    ('\u{0453}', "\u{0433}\u{0301}"),
    ('\u{0457}', "\u{0456}\u{0308}"),
    ('\u{045C}', "\u{043A}\u{0301}"),
    ('\u{045D}', "\u{0438}\u{0300}"),
    ('\u{045E}', "\u{0443}\u{0306}"),
    ('\u{0477}', "\u{0475}\u{030F}"),
    ('\u{04C2}', "\u{0436}\u{0306}"),
    ('\u{04D1}', "\u{0430}\u{0306}"),
    ('\u{04D3}', "\u{0430}\u{0308}"),
    ('\u{04D7}', "\u{0435}\u{0306}"),
    ('\u{04DB}', "\u{04D9}\u{0308}"),
    ('\u{04DD}', "\u{0436}\u{0308}"),
    ('\u{04DF}', "\u{0437}\u{0308}"),
    ('\u{04E3}', "\u{0438}\u{0304}"),
    ('\u{04E5}', "\u{0438}\u{0308}"),
    ('\u{04E7}', "\u{043E}\u{0308}"),
    ('\u{04EB}', "\u{04E9}\u{0308}"),
    ('\u{04ED}', "\u{044D}\u{0308}"),
    ('\u{04EF}', "\u{0443}\u{0304}"),
    ('\u{04F1}', "\u{0443}\u{0308}"),
    ('\u{04F3}', "\u{0443}\u{030B}"),
    ('\u{04F5}', "\u{0447}\u{0308}"),
    ('\u{04F9}', "\u{044B}\u{0308}"),
    ('\u{1E01}', "\u{0061}\u{0325}"),
    ('\u{1E03}', "\u{0062}\u{0307}"),
    ('\u{1E05}', "\u{0062}\u{0323}"),
    ('\u{1E07}', "\u{0062}\u{0331}"),
    ('\u{1E09}', "\u{0063}\u{0327}\u{0301}"),
    ('\u{1E0B}', "\u{0064}\u{0307}"),
    ('\u{1E0D}', "\u{0064}\u{0323}"),
    ('\u{1E0F}', "\u{0064}\u{0331}"),
    ('\u{1E11}', "\u{0064}\u{0327}"),
    ('\u{1E13}', "\u{0064}\u{032D}"),
    ('\u{1E15}', "\u{0065}\u{0304}\u{0300}"),
    ('\u{1E17}', "\u{0065}\u{0304}\u{0301}"),
    ('\u{1E19}', "\u{0065}\u{032D}"),
    ('\u{1E1B}', "\u{0065}\u{0330}"),
    ('\u{1E1D}', "\u{0065}\u{0327}\u{0306}"),
    ('\u{1E1F}', "\u{0066}\u{0307}"),
    ('\u{1E21}', "\u{0067}\u{0304}"),
    ('\u{1E23}', "\u{0068}\u{0307}"),
    ('\u{1E25}', "\u{0068}\u{0323}"),
    ('\u{1E27}', "\u{0068}\u{0308}"),
    ('\u{1E29}', "\u{0068}\u{0327}"),
    ('\u{1E2B}', "\u{0068}\u{032E}"),
    ('\u{1E2D}', "\u{0069}\u{0330}"),
    ('\u{1E2F}', "\u{0069}\u{0308}\u{0301}"),
    ('\u{1E31}', "\u{006B}\u{0301}"),
    ('\u{1E33}', "\u{006B}\u{0323}"),
    ('\u{1E35}', "\u{006B}\u{0331}"),
    ('\u{1E37}', "\u{006C}\u{0323}"),
    ('\u{1E39}', "\u{006C}\u{0323}\u{0304}"),
    ('\u{1E3B}', "\u{006C}\u{0331}"),
    ('\u{1E3D}', "\u{006C}\u{032D}"),
    ('\u{1E3F}', "\u{006D}\u{0301}"),
    ('\u{1E41}', "\u{006D}\u{0307}"),
    ('\u{1E43}', "\u{006D}\u{0323}"),
    ('\u{1E45}', "\u{006E}\u{0307}"),
    ('\u{1E47}', "\u{006E}\u{0323}"),
    ('\u{1E49}', "\u{006E}\u{0331}"),
    ('\u{1E4B}', "\u{006E}\u{032D}"),
    ('\u{1E4D}', "\u{006F}\u{0303}\u{0301}"),
    ('\u{1E4F}', "\u{006F}\u{0303}\u{0308}"),
    ('\u{1E51}', "\u{006F}\u{0304}\u{0300}"),
    ('\u{1E53}', "\u{006F}\u{0304}\u{0301}"),
    ('\u{1E55}', "\u{0070}\u{0301}"),
    ('\u{1E57}', "\u{0070}\u{0307}"),
    ('\u{1E59}', "\u{0072}\u{0307}"),
    ('\u{1E5B}', "\u{0072}\u{0323}"),
    ('\u{1E5D}', "\u{0072}\u{0323}\u{0304}"),
    ('\u{1E5F}', "\u{0072}\u{0331}"),
    ('\u{1E61}', "\u{0073}\u{0307}"),
    ('\u{1E63}', "\u{0073}\u{0323}"),
    ('\u{1E65}', "\u{0073}\u{0301}\u{0307}"),
    ('\u{1E67}', "\u{0073}\u{030C}\u{0307}"),
    ('\u{1E69}', "\u{0073}\u{0323}\u{0307}"),
    ('\u{1E6B}', "\u{0074}\u{0307}"),
    ('\u{1E6D}', "\u{0074}\u{0323}"),
    ('\u{1E6F}', "\u{0074}\u{0331}"),
    ('\u{1E71}', "\u{0074}\u{032D}"),
    ('\u{1E73}', "\u{0075}\u{0324}"),
    ('\u{1E75}', "\u{0075}\u{0330}"),
    ('\u{1E77}', "\u{0075}\u{032D}"),
    ('\u{1E79}', "\u{0075}\u{0303}\u{0301}"),
    ('\u{1E7B}', "\u{0075}\u{0304}\u{0308}"),
    ('\u{1E7D}', "\u{0076}\u{0303}"),
    ('\u{1E7F}', "\u{0076}\u{0323}"),
    ('\u{1E81}', "\u{0077}\u{0300}"),
    ('\u{1E83}', "\u{0077}\u{0301}"),
    ('\u{1E85}', "\u{0077}\u{0308}"),
    ('\u{1E87}', "\u{0077}\u{0307}"),
    ('\u{1E89}', "\u{0077}\u{0323}"),
    ('\u{1E8B}', "\u{0078}\u{0307}"),
    ('\u{1E8D}', "\u{0078}\u{0308}"),
    ('\u{1E8F}', "\u{0079}\u{0307}"),
    ('\u{1E91}', "\u{007A}\u{0302}"),
    ('\u{1E93}', "\u{007A}\u{0323}"),
    ('\u{1E95}', "\u{007A}\u{0331}"),
    ('\u{1E96}', "\u{0068}\u{0331}"),
    ('\u{1E97}', "\u{0074}\u{0308}"),
    ('\u{1E98}', "\u{0077}\u{030A}"),
    ('\u{1E99}', "\u{0079}\u{030A}"),
    ('\u{1E9B}', "\u{017F}\u{0307}"),
    ('\u{1EA1}', "\u{0061}\u{0323}"),
    ('\u{1EA3}', "\u{0061}\u{0309}"),
    ('\u{1EA5}', "\u{0061}\u{0302}\u{0301}"),
    ('\u{1EA7}', "\u{0061}\u{0302}\u{0300}"),
    ('\u{1EA9}', "\u{0061}\u{0302}\u{0309}"),
    ('\u{1EAB}', "\u{0061}\u{0302}\u{0303}"),
    ('\u{1EAD}', "\u{0061}\u{0323}\u{0302}"),
    ('\u{1EAF}', "\u{0061}\u{0306}\u{0301}"),
    ('\u{1EB1}', "\u{0061}\u{0306}\u{0300}"),
    ('\u{1EB3}', "\u{0061}\u{0306}\u{0309}"),
    ('\u{1EB5}', "\u{0061}\u{0306}\u{0303}"),
    ('\u{1EB7}', "\u{0061}\u{0323}\u{0306}"),
    ('\u{1EB9}', "\u{0065}\u{0323}"),
    ('\u{1EBB}', "\u{0065}\u{0309}"),
    ('\u{1EBD}', "\u{0065}\u{0303}"),
    ('\u{1EBF}', "\u{0065}\u{0302}\u{0301}"),
    ('\u{1EC1}', "\u{0065}\u{0302}\u{0300}"),
    ('\u{1EC3}', "\u{0065}\u{0302}\u{0309}"),
    ('\u{1EC5}', "\u{0065}\u{0302}\u{0303}"),
    ('\u{1EC7}', "\u{0065}\u{0323}\u{0302}"),
    ('\u{1EC9}', "\u{0069}\u{0309}"),
    ('\u{1ECB}', "\u{0069}\u{0323}"),
    ('\u{1ECD}', "\u{006F}\u{0323}"),
    ('\u{1ECF}', "\u{006F}\u{0309}"),
    ('\u{1ED1}', "\u{006F}\u{0302}\u{0301}"),
    ('\u{1ED3}', "\u{006F}\u{0302}\u{0300}"),
    ('\u{1ED5}', "\u{006F}\u{0302}\u{0309}"),
    ('\u{1ED7}', "\u{006F}\u{0302}\u{0303}"),
    ('\u{1ED9}', "\u{006F}\u{0323}\u{0302}"),
    ('\u{1EDB}', "\u{006F}\u{031B}\u{0301}"),
    ('\u{1EDD}', "\u{006F}\u{031B}\u{0300}"),
    ('\u{1EDF}', "\u{006F}\u{031B}\u{0309}"),
    ('\u{1EE1}', "\u{006F}\u{031B}\u{0303}"),
    ('\u{1EE3}', "\u{006F}\u{031B}\u{0323}"),
    ('\u{1EE5}', "\u{0075}\u{0323}"),
    ('\u{1EE7}', "\u{0075}\u{0309}"),
    ('\u{1EE9}', "\u{0075}\u{031B}\u{0301}"),
    ('\u{1EEB}', "\u{0075}\u{031B}\u{0300}"),
    ('\u{1EED}', "\u{0075}\u{031B}\u{0309}"),
    ('\u{1EEF}', "\u{0075}\u{031B}\u{0303}"),
    ('\u{1EF1}', "\u{0075}\u{031B}\u{0323}"),
    ('\u{1EF3}', "\u{0079}\u{0300}"),
    ('\u{1EF5}', "\u{0079}\u{0323}"),
    ('\u{1EF7}', "\u{0079}\u{0309}"),
    ('\u{1EF9}', "\u{0079}\u{0303}"),
];

/// Fold a path for collision detection: lowercase and canonically decompose
/// the common Latin, Greek and Cyrillic precomposed characters. Two archive
/// entries that fold to the same value could alias on a case-insensitive or
/// normalization-insensitive filesystem (macOS APFS, Windows NTFS), so they
/// are rejected deterministically on every platform.
fn collision_fold(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for character in input.chars() {
        let character = if character == '\u{03C2}' {
            '\u{03C3}'
        } else {
            character
        };
        for lower in character.to_lowercase() {
            match NFD_DECOMPOSITIONS.binary_search_by_key(&lower, |(key, _)| *key) {
                Ok(index) => out.push_str(NFD_DECOMPOSITIONS[index].1),
                Err(_) => out.push(lower),
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlannedKind {
    Directory,
    File,
    Symlink,
}

/// Tracks every archive path (including implicit parent directories) so
/// duplicates, file/directory conflicts, and case or normalization aliases
/// are rejected before they reach the filesystem.
#[derive(Default)]
struct PathRegistry {
    exact: HashMap<String, PlannedKind>,
    folded: HashMap<String, String>,
}

impl PathRegistry {
    fn register(&mut self, path: &str, kind: PlannedKind) -> Result<()> {
        let components: Vec<&str> = path.split('/').collect();
        let mut prefix = String::new();
        for (index, component) in components.iter().enumerate() {
            if index > 0 {
                prefix.push('/');
            }
            prefix.push_str(component);
            let entry_kind = if index + 1 == components.len() {
                kind
            } else {
                PlannedKind::Directory
            };
            self.register_single(&prefix, entry_kind)?;
        }
        Ok(())
    }

    fn register_single(&mut self, path: &str, kind: PlannedKind) -> Result<()> {
        if let Some(previous) = self.exact.get(path) {
            if *previous == PlannedKind::Directory && kind == PlannedKind::Directory {
                return Ok(());
            }
            return Err(security(format!(
                "archive contains a duplicate or conflicting entry '{path}'"
            )));
        }
        let key = collision_fold(path);
        if let Some(existing) = self.folded.get(&key) {
            if existing != path {
                return Err(security(format!(
                    "archive entry '{path}' collides with '{existing}' under case or Unicode normalization folding"
                )));
            }
        }
        self.exact.insert(path.to_string(), kind);
        self.folded.insert(key, path.to_string());
        Ok(())
    }
}

/// Bounds the number of bytes consumed from the underlying (possibly
/// decompressed) tar stream and fails when the budget is exhausted.
struct BoundedReader<R> {
    inner: R,
    remaining: u64,
    limit: u64,
    exceeded: bool,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
            limit,
            exceeded: false,
        }
    }

    fn limit_error(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("archive stream exceeds the maximum of {} bytes", self.limit),
        )
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.exceeded {
            return Err(self.limit_error());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(self.limit_error())
                }
            };
        }
        let max = if self.remaining >= buf.len() as u64 {
            buf.len()
        } else {
            self.remaining as usize
        };
        let read = self.inner.read(&mut buf[..max])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

#[derive(Default)]
struct ExtractionTransaction {
    created_files: Vec<PathBuf>,
    created_symlinks: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
}

impl ExtractionTransaction {
    fn rollback(&mut self, dest: &Path, dest_created: bool) {
        for path in self.created_symlinks.drain(..).rev() {
            remove_file_best_effort(&path);
        }
        for path in self.created_files.drain(..).rev() {
            remove_file_best_effort(&path);
        }
        for path in self.created_dirs.drain(..).rev() {
            remove_dir_best_effort(&path);
        }
        if dest_created {
            let _ = fs::remove_dir(dest);
        }
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn remove_file_best_effort(path: &Path) {
    if fs::remove_file(path).is_ok() {
        return;
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.file_type().is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            #[cfg(not(unix))]
            {
                let mut permissions = metadata.permissions();
                permissions.set_readonly(false);
                let _ = fs::set_permissions(path, permissions);
            }
            let _ = fs::remove_file(path);
        }
    }
}

fn remove_dir_best_effort(path: &Path) {
    if fs::remove_dir(path).is_ok() {
        return;
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

#[derive(Default)]
struct DirectoryTracker {
    ensured: HashSet<String>,
    canonical_dirs: HashMap<PathBuf, String>,
}

fn ensure_extraction_dir(
    root: &Path,
    relative: &str,
    tracker: &mut DirectoryTracker,
    transaction: &mut ExtractionTransaction,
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
        if tracker.ensured.contains(&current_rel) {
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
                    Ok(()) => transaction.created_dirs.push(current.clone()),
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
                )));
            }
        }
        // Detect directories that alias under the host filesystem's case or
        // normalization rules even when the static folding table missed them.
        let canonical = fs::canonicalize(&current).map_err(|error| {
            security(format!(
                "cannot resolve extraction directory '{}': {error}",
                current.display()
            ))
        })?;
        if !is_within(root, &canonical) {
            return Err(security(format!(
                "extraction directory '{}' escapes the destination",
                current.display()
            )));
        }
        if let Some(previous) = tracker.canonical_dirs.get(&canonical) {
            if previous != &current_rel {
                return Err(security(format!(
                    "extraction directory '{current_rel}' collides with '{previous}' on this filesystem"
                )));
            }
        } else {
            tracker
                .canonical_dirs
                .insert(canonical, current_rel.clone());
        }
        tracker.ensured.insert(current_rel.clone());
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
    match file.metadata() {
        Ok(metadata) if metadata.is_file() => Ok((target, file)),
        Ok(_) => {
            drop(file);
            let _ = fs::remove_file(&target);
            Err(security("write target is not a regular file"))
        }
        Err(error) => {
            drop(file);
            let _ = fs::remove_file(&target);
            Err(security(format!(
                "cannot inspect write target '{relative}': {error}"
            )))
        }
    }
}

#[cfg(any(unix, test))]
fn relative_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// After creating a symlink, prove that resolving it stays inside `root`.
/// Existing targets are resolved with the OS; dangling chains are walked
/// component by component so a pre-existing symlink in the destination cannot
/// redirect the new link outside the extraction root.
#[cfg(unix)]
fn validate_symlink_resolution(root: &Path, link_path: &Path) -> Result<()> {
    match fs::canonicalize(link_path) {
        Ok(resolved) => {
            if is_within(root, &resolved) {
                Ok(())
            } else {
                Err(security(format!(
                    "archive symlink '{}' resolves outside the extraction root",
                    relative_display(root, link_path)
                )))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let target = fs::read_link(link_path).map_err(|error| {
                security(format!(
                    "cannot read archive symlink '{}': {error}",
                    relative_display(root, link_path)
                ))
            })?;
            validate_dangling_symlink_chain(root, link_path, &target).map_err(|error| {
                security(format!(
                    "archive symlink '{}': {error}",
                    relative_display(root, link_path)
                ))
            })
        }
        Err(error) => Err(security(format!(
            "archive symlink '{}' does not resolve safely: {error}",
            relative_display(root, link_path)
        ))),
    }
}

/// Non-Unix extraction rejects symlink entries outright, so tests asserting
/// containment after successful extraction have no symlinks to resolve there.
#[cfg(all(test, not(unix)))]
fn validate_symlink_resolution(root: &Path, link_path: &Path) -> Result<()> {
    match fs::canonicalize(link_path) {
        Ok(resolved) if is_within(root, &resolved) => Ok(()),
        Ok(_) => Err(security(format!(
            "archive symlink '{}' resolves outside the extraction root",
            relative_display(root, link_path)
        ))),
        Err(_) => Ok(()),
    }
}

#[cfg(unix)]
fn validate_dangling_symlink_chain(root: &Path, link_path: &Path, target: &Path) -> Result<()> {
    let link_relative = link_path
        .strip_prefix(root)
        .map_err(|_| security("symlink path escaped the extraction root"))?;
    let mut resolved: Vec<String> = Vec::new();
    let parent = link_relative.parent().unwrap_or_else(|| Path::new(""));
    for component in parent.components() {
        match component {
            Component::Normal(value) => resolved.push(
                value
                    .to_str()
                    .ok_or_else(|| security("symlink path is not valid UTF-8"))?
                    .to_string(),
            ),
            Component::CurDir => {}
            _ => return Err(security("symlink path is not a normalized relative path")),
        }
    }
    let mut pending: VecDeque<String> = VecDeque::new();
    if target.is_absolute() {
        let relative = target.strip_prefix(root).map_err(|_| {
            security("symlink chain target is absolute and leaves the extraction root")
        })?;
        resolved.clear();
        push_chain_components(relative, &mut pending)?;
    } else {
        push_chain_components(target, &mut pending)?;
    }
    let mut followed = 0usize;
    while let Some(component) = pending.pop_front() {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            if resolved.pop().is_none() {
                return Err(security("symlink chain escapes the extraction root"));
            }
            continue;
        }
        let mut current = root.to_path_buf();
        for part in &resolved {
            current.push(part);
        }
        let candidate = current.join(&component);
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                followed += 1;
                if followed > 40 {
                    return Err(security("symlink chain is too deep or looping"));
                }
                let next_target = fs::read_link(&candidate).map_err(|error| {
                    security(format!("cannot read symlink chain target: {error}"))
                })?;
                let mut next: VecDeque<String> = VecDeque::new();
                if next_target.is_absolute() {
                    let relative = next_target.strip_prefix(root).map_err(|_| {
                        security("symlink chain target is absolute and leaves the extraction root")
                    })?;
                    resolved.clear();
                    push_chain_components(relative, &mut next)?;
                } else {
                    push_chain_components(&next_target, &mut next)?;
                }
                next.append(&mut pending);
                pending = next;
            }
            Ok(_) => resolved.push(component),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                for rest in pending.drain(..) {
                    if rest.is_empty() || rest == "." {
                        continue;
                    }
                    if rest == ".." {
                        if resolved.pop().is_none() {
                            return Err(security("symlink chain escapes the extraction root"));
                        }
                    } else {
                        resolved.push(rest);
                    }
                }
                return Ok(());
            }
            Err(error) => {
                return Err(security(format!(
                    "cannot inspect symlink chain component: {error}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn push_chain_components(path: &Path, out: &mut VecDeque<String>) -> Result<()> {
    for component in path.components() {
        match component {
            Component::Normal(value) => out.push_back(
                value
                    .to_str()
                    .ok_or_else(|| security("symlink target is not valid UTF-8"))?
                    .to_string(),
            ),
            Component::CurDir => {}
            Component::ParentDir => out.push_back("..".to_string()),
            Component::RootDir | Component::Prefix(_) => {
                return Err(security("symlink target uses an unsupported absolute path"))
            }
        }
    }
    Ok(())
}

fn extract_tar_inner<R: Read>(
    reader: R,
    dest: &Path,
    limits: &ExtractionLimits,
    policy: &ExtractionPolicy,
    transaction: &mut ExtractionTransaction,
) -> Result<ExtractionReport> {
    let mut archive = tar::Archive::new(BoundedReader::new(reader, limits.max_stream_bytes));
    let mut report = ExtractionReport::default();
    let mut tracker = DirectoryTracker::default();
    let mut registry = PathRegistry::default();
    let mut copy_buffer = vec![0u8; 256 * 1024];
    let max_records = limits.max_entries.saturating_mul(4).saturating_add(16);
    let mut records = 0usize;
    let mut logical_entries = 0usize;
    {
        let entries = archive
            .entries()
            .map_err(|e| security(format!("invalid tar archive: {e}")))?;
        for entry in entries {
            records += 1;
            if records > max_records {
                return Err(security(format!(
                    "archive exceeds maximum metadata record count ({max_records})"
                )));
            }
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
            // Count every logical entry, including paths that normalize to
            // nothing, so placeholder-only archives cannot bypass max_entries.
            logical_entries += 1;
            if logical_entries > limits.max_entries {
                return Err(security(format!(
                    "archive exceeds maximum entry count ({})",
                    limits.max_entries
                )));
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
            if !policy.allows(&relative) {
                return Err(security(format!(
                    "archive entry '{relative}' is outside the permitted extraction paths"
                )));
            }
            if entry_type.is_dir() {
                registry.register(&relative, PlannedKind::Directory)?;
                check_total(&report, limits, 0)?;
                ensure_extraction_dir(dest, &relative, &mut tracker, transaction)
                    .map_err(|e| security(format!("unsafe directory entry '{relative}': {e}")))?;
                report.entries += 1;
                report.directories += 1;
                continue;
            }
            if entry_type.is_file() {
                // `entry.size()` honours PAX size overrides; `header().size()`
                // does not. Limits must use the same value the reader consumes.
                let size = entry.size();
                if size > limits.max_file_bytes {
                    return Err(security(format!(
                        "archive file '{relative}' exceeds maximum file size"
                    )));
                }
                check_total(&report, limits, size)?;
                registry.register(&relative, PlannedKind::File)?;
                let parent = relative
                    .rsplit_once('/')
                    .map(|(parent, _)| parent)
                    .unwrap_or(".");
                ensure_extraction_dir(dest, parent, &mut tracker, transaction)
                    .map_err(|e| security(format!("unsafe file entry '{relative}': {e}")))?;
                let (target, mut output) = open_extraction_target(dest, &relative)?;
                transaction.created_files.push(target.clone());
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
                    if copied > size {
                        return Err(security(format!(
                            "archive file '{relative}' exceeds its declared size"
                        )));
                    }
                }
                if copied != size {
                    return Err(security(format!(
                        "archive file '{relative}' was truncated or has an inconsistent size"
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
                    // Never preserve setuid/setgid/sticky bits.
                    fs::set_permissions(&target, fs::Permissions::from_mode(mode)).map_err(
                        |e| security(format!("failed setting permissions on '{relative}': {e}")),
                    )?;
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
                let link = link
                    .ok_or_else(|| security(format!("symlink entry '{relative}' has no target")))?;
                let link = link
                    .to_str()
                    .ok_or_else(|| security("archive symlink target is not valid UTF-8"))?;
                if link.len() > limits.max_symlink_target_bytes {
                    return Err(security(format!(
                        "archive symlink target for '{relative}' is too long"
                    )));
                }
                registry.register(&relative, PlannedKind::Symlink)?;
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
                let parent_path =
                    ensure_extraction_dir(dest, parent_dir, &mut tracker, transaction).map_err(
                        |e| security(format!("unsafe symlink parent for '{relative}': {e}")),
                    )?;
                let target_path =
                    parent_path.join(relative.rsplit('/').next().unwrap_or(&relative));
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(link, &target_path).map_err(|e| {
                        security(format!("failed creating symlink '{relative}': {e}"))
                    })?;
                    transaction.created_symlinks.push(target_path.clone());
                    validate_symlink_resolution(dest, &target_path)
                        .map_err(|e| security(format!("unsafe symlink '{relative}': {e}")))?;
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
    }
    // Re-check every symlink once all entries exist: a forward reference may
    // now resolve, and any chain that left the destination is rejected.
    #[cfg(unix)]
    for link in &transaction.created_symlinks {
        validate_symlink_resolution(dest, link)?;
    }
    if let Some(expected) = policy.expected_entries {
        if report.entries as u64 != expected {
            return Err(security(format!(
                "archive contains {} entries but {expected} were expected",
                report.entries
            )));
        }
    }
    if let Some(expected) = policy.expected_total_bytes {
        if report.total_bytes != expected {
            return Err(security(format!(
                "archive contains {} file bytes but {expected} were expected",
                report.total_bytes
            )));
        }
    }
    // Drain the stream after the tar end marker so gzip trailers/checksums are
    // read and validated, and trailing decompressed data remains budgeted.
    let mut inner = archive.into_inner();
    io::copy(&mut inner, &mut io::sink())
        .map_err(|e| security(format!("invalid archive stream: {e}")))?;
    Ok(report)
}

/// Extract a gzip-compressed tar archive into `dest` with fail-closed checks.
pub fn extract_tar_gz(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractionLimits,
) -> Result<ExtractionReport> {
    extract_tar_gz_with_policy(archive_path, dest, limits, &ExtractionPolicy::default())
}

/// Extract a gzip-compressed tar archive with caller-supplied path scope and
/// exact-count expectations. All checks are transactional: on any error the
/// destination is returned to its pre-extraction state.
pub fn extract_tar_gz_with_policy(
    archive_path: &Path,
    dest: &Path,
    limits: &ExtractionLimits,
    policy: &ExtractionPolicy,
) -> Result<ExtractionReport> {
    let file = File::open(archive_path).map_err(|e| {
        security(format!(
            "cannot open archive {}: {e}",
            archive_path.display()
        ))
    })?;
    let reader = GzDecoder::new(BufReader::new(file));
    extract_tar_with_policy(reader, dest, limits, policy).map_err(|e| match e {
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
    extract_tar_with_policy(reader, dest, limits, &ExtractionPolicy::default())
}

/// Extract a tar stream with caller-supplied path scope and exact-count
/// expectations. All checks are transactional: on any error the destination
/// is returned to its pre-extraction state.
pub fn extract_tar_with_policy<R: Read>(
    reader: R,
    dest: &Path,
    limits: &ExtractionLimits,
    policy: &ExtractionPolicy,
) -> Result<ExtractionReport> {
    limits.validate()?;
    policy.validate(limits)?;
    let (dest, dest_created) = prepare_destination(dest)?;
    let mut transaction = ExtractionTransaction::default();
    match extract_tar_inner(reader, &dest, limits, policy, &mut transaction) {
        Ok(report) => Ok(report),
        Err(error) => {
            transaction.rollback(&dest, dest_created);
            Err(error)
        }
    }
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
            files in prop::collection::vec(("f_[a-z][a-z0-9_]{0,6}", prop::collection::vec(any::<u8>(), 0..64)), 1..6)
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

    // ---- Adversarial extraction hardening tests ----

    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq, Eq)]
    enum TreeState {
        Directory,
        File(Vec<u8>),
        UnreadableFile,
        Symlink(PathBuf),
    }

    fn tree_state(root: &Path) -> BTreeMap<String, TreeState> {
        fn walk(root: &Path, current: &Path, out: &mut BTreeMap<String, TreeState>) {
            let mut entries: Vec<_> = fs::read_dir(current)
                .unwrap()
                .map(|entry| entry.unwrap())
                .collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let metadata = fs::symlink_metadata(&path).unwrap();
                if metadata.file_type().is_symlink() {
                    out.insert(relative, TreeState::Symlink(fs::read_link(&path).unwrap()));
                } else if metadata.is_dir() {
                    out.insert(relative.clone(), TreeState::Directory);
                    walk(root, &path, out);
                } else {
                    match fs::read(&path) {
                        Ok(data) => out.insert(relative, TreeState::File(data)),
                        // Extracted permission bits may legitimately make a file
                        // unreadable to the current user; presence is still tracked.
                        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                            out.insert(relative, TreeState::UnreadableFile)
                        }
                        Err(error) => panic!("cannot read {}: {error}", path.display()),
                    };
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write as _;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn small_limits() -> ExtractionLimits {
        ExtractionLimits {
            max_entries: 64,
            max_total_bytes: 16 * 1024,
            max_file_bytes: 16 * 1024,
            max_path_length: 256,
            max_symlink_target_bytes: 256,
            max_stream_bytes: 64 * 1024,
        }
    }

    /// Append a raw GNU header with a name the builder's convenience API would
    /// normalize or refuse.
    fn append_typed(
        builder: &mut tar::Builder<Vec<u8>>,
        name: &str,
        data: &[u8],
        header_size: u64,
        mode: u32,
        entry_type: tar::EntryType,
    ) {
        let mut h = header(header_size, mode, entry_type);
        let bytes = name.as_bytes();
        assert!(bytes.len() < 100, "raw GNU test name too long: {name}");
        {
            let gnu = h.as_gnu_mut().expect("gnu header");
            gnu.name.fill(0);
            gnu.name[..bytes.len()].copy_from_slice(bytes);
        }
        h.set_cksum();
        builder.append(&h, data).unwrap();
    }

    fn append_raw_type(
        builder: &mut tar::Builder<Vec<u8>>,
        name: &str,
        data: &[u8],
        mode: u32,
        entry_type: tar::EntryType,
    ) {
        append_typed(builder, name, data, data.len() as u64, mode, entry_type);
    }

    fn assert_rejected_clean(bytes: &[u8], limits: &ExtractionLimits) -> String {
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let error = extract_tar(bytes, &dest, limits).expect_err("archive should be rejected");
        assert!(
            tree_state(&dest).is_empty(),
            "rejected archive left output: {:?}",
            tree_state(&dest)
        );
        assert_eq!(
            fs::read_dir(outer.path()).unwrap().count(),
            1,
            "rejected archive wrote outside the destination"
        );
        error.to_string()
    }

    #[test]
    fn rejected_archive_rolls_back_files_directories_and_symlinks() {
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir_all(dest.join("shared/preexisting")).unwrap();
        fs::write(dest.join("keep.txt"), b"keep").unwrap();
        fs::write(dest.join("shared/keep2.txt"), b"keep2").unwrap();
        let before = tree_state(&dest);
        let bytes = archive_bytes(|builder| {
            let mut dir = header(0, 0o755, tar::EntryType::Directory);
            builder
                .append_data(&mut dir, "shared", io::empty())
                .unwrap();
            let mut f = header(5, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut f, "shared/new.txt", &b"hello"[..])
                .unwrap();
            let mut d = header(0, 0o755, tar::EntryType::Directory);
            builder
                .append_data(&mut d, "shared/newdir", io::empty())
                .unwrap();
            let mut n = header(4, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut n, "shared/newdir/nested.txt", &b"nest"[..])
                .unwrap();
            let mut fresh = header(0, 0o755, tar::EntryType::Directory);
            builder
                .append_data(&mut fresh, "fresh", io::empty())
                .unwrap();
            let mut f2 = header(5, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut f2, "fresh/file.txt", &b"fresh"[..])
                .unwrap();
            #[cfg(unix)]
            {
                let mut link = header(0, 0o777, tar::EntryType::Symlink);
                link.set_link_name("file.txt").unwrap();
                builder
                    .append_data(&mut link, "fresh/link", io::empty())
                    .unwrap();
            }
            // Fail only after every kind of output above has been created.
            append_raw_type(builder, "bad-link", b"", 0o644, tar::EntryType::Link);
        });
        let error = extract_tar(&bytes[..], &dest, &small_limits()).unwrap_err();
        assert!(error.to_string().contains("hard link"), "{error}");
        assert_eq!(
            tree_state(&dest),
            before,
            "failed extraction was not rolled back"
        );
        assert_eq!(fs::read_dir(outer.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_extraction_removes_a_newly_created_destination() {
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("never-created-before");
        let bytes = archive_bytes(|builder| {
            let mut f = header(3, 0o644, tar::EntryType::Regular);
            builder.append_data(&mut f, "ok.txt", &b"ok"[..]).unwrap();
            append_raw_type(builder, "bad", b"", 0o644, tar::EntryType::Fifo);
        });
        assert!(extract_tar(&bytes[..], &dest, &small_limits()).is_err());
        assert!(
            !dest.exists(),
            "newly created destination survived rollback"
        );
    }

    #[test]
    fn truncated_tar_and_corrupt_gzip_are_rejected_without_partial_output() {
        let bytes = archive_bytes(|builder| {
            let mut first = header(5, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut first, "first.txt", &b"first"[..])
                .unwrap();
            let data = vec![b'z'; 4096];
            let mut second = header(data.len() as u64, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut second, "second.bin", data.as_slice())
                .unwrap();
        });
        let truncated = &bytes[..bytes.len() - 2048];
        assert_rejected_clean(truncated, &small_limits());

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let archive = outer.path().join("archive.tar.gz");
        fs::write(&archive, gzip_bytes(&bytes)).unwrap();
        let report = extract_tar_gz(&archive, &dest, &small_limits()).unwrap();
        assert_eq!(report.regular_files, 2);
        assert_eq!(fs::read(dest.join("first.txt")).unwrap(), b"first");

        let target = tempfile::tempdir().unwrap();
        let bad_archive = target.path().join("bad.tar.gz");
        let gz = gzip_bytes(&bytes);
        fs::write(&bad_archive, &gz[..gz.len() - 8]).unwrap();
        let bad_dest = target.path().join("bad-dest");
        fs::create_dir(&bad_dest).unwrap();
        assert!(extract_tar_gz(&bad_archive, &bad_dest, &small_limits()).is_err());
        assert!(tree_state(&bad_dest).is_empty());

        let mut flipped = gz.clone();
        let index = flipped.len() / 2;
        flipped[index] ^= 0x5a;
        let flipped_archive = target.path().join("flipped.tar.gz");
        fs::write(&flipped_archive, &flipped).unwrap();
        let flipped_dest = target.path().join("flipped-dest");
        fs::create_dir(&flipped_dest).unwrap();
        assert!(extract_tar_gz(&flipped_archive, &flipped_dest, &small_limits()).is_err());
        assert!(tree_state(&flipped_dest).is_empty());
    }

    type RawTestEntry<'a> = (&'a str, &'a [u8], tar::EntryType);

    #[test]
    fn duplicate_conflicting_case_and_unicode_collisions_are_rejected() {
        let cases: Vec<(&str, Vec<RawTestEntry<'_>>)> = vec![
            (
                "duplicate file",
                vec![
                    ("same", b"one", tar::EntryType::Regular),
                    ("same", b"two", tar::EntryType::Regular),
                ],
            ),
            (
                "normalized duplicate",
                vec![
                    ("a/b", b"one", tar::EntryType::Regular),
                    ("a//b", b"two", tar::EntryType::Regular),
                ],
            ),
            (
                "file then directory",
                vec![
                    ("x", b"one", tar::EntryType::Regular),
                    ("x", b"", tar::EntryType::Directory),
                ],
            ),
            (
                "directory then file",
                vec![
                    ("y", b"", tar::EntryType::Directory),
                    ("y", b"one", tar::EntryType::Regular),
                ],
            ),
            (
                "file parent conflict",
                vec![
                    ("a", b"one", tar::EntryType::Regular),
                    ("a/b", b"two", tar::EntryType::Regular),
                ],
            ),
            (
                "ascii case collision",
                vec![
                    ("dist/File", b"one", tar::EntryType::Regular),
                    ("dist/file", b"two", tar::EntryType::Regular),
                ],
            ),
            (
                "unicode case collision",
                vec![
                    ("dist/Ä", b"one", tar::EntryType::Regular),
                    ("dist/ä", b"two", tar::EntryType::Regular),
                ],
            ),
            (
                "nfc nfd collision",
                vec![
                    ("dist/café", b"one", tar::EntryType::Regular),
                    ("dist/cafe\u{301}", b"two", tar::EntryType::Regular),
                ],
            ),
            (
                "implicit directory case collision",
                vec![
                    ("A/one", b"one", tar::EntryType::Regular),
                    ("a/two", b"two", tar::EntryType::Regular),
                ],
            ),
        ];
        for (label, entries) in cases {
            let bytes = archive_bytes(|builder| {
                for (name, data, kind) in &entries {
                    append_raw_type(builder, name, data, 0o644, *kind);
                }
            });
            let outer = tempfile::tempdir().unwrap();
            let dest = outer.path().join("dest");
            fs::create_dir(&dest).unwrap();
            let error = extract_tar(&bytes[..], &dest, &small_limits()).expect_err(label);
            assert!(tree_state(&dest).is_empty(), "{label} left output");
            let message = error.to_string();
            assert!(
                message.contains("duplicate") || message.contains("collides"),
                "{label} produced unexpected error: {message}"
            );
        }
    }

    #[test]
    fn repeated_identical_directory_entries_are_idempotent() {
        let bytes = archive_bytes(|builder| {
            for _ in 0..2 {
                append_raw_type(builder, "d", b"", 0o755, tar::EntryType::Directory);
            }
            append_raw_type(builder, "d/file", b"ok", 0o644, tar::EntryType::Regular);
        });
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&bytes[..], dir.path(), &small_limits()).unwrap();
        assert_eq!(report.directories, 2);
        assert_eq!(fs::read(dir.path().join("d/file")).unwrap(), b"ok");
    }

    #[test]
    fn collision_fold_treats_canonical_equivalents_as_equal() {
        assert_eq!(collision_fold("dist/File"), collision_fold("dist/file"));
        assert_eq!(collision_fold("café"), collision_fold("cafe\u{301}"));
        assert_eq!(collision_fold("Ä"), collision_fold("ä"));
        assert_ne!(collision_fold("café"), collision_fold("cafe"));
        assert_ne!(collision_fold("a/b"), collision_fold("ab"));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_chains_are_confined_to_the_extraction_root() {
        // Internal forward-referencing chain resolves inside the destination.
        let bytes = archive_bytes(|builder| {
            for (name, target) in [("a", "b"), ("b", "sub/c")] {
                let mut link = header(0, 0o777, tar::EntryType::Symlink);
                link.set_link_name(target).unwrap();
                builder.append_data(&mut link, name, io::empty()).unwrap();
            }
            let mut dir = header(0, 0o755, tar::EntryType::Directory);
            builder.append_data(&mut dir, "sub", io::empty()).unwrap();
            let mut file = header(5, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut file, "sub/c", &b"chain"[..])
                .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&bytes[..], dir.path(), &small_limits()).unwrap();
        assert_eq!(report.symlinks, 2);
        assert_eq!(fs::read(dir.path().join("a")).unwrap(), b"chain");

        // Escaping chain: the second link is rejected and the first is rolled back.
        let bytes = archive_bytes(|builder| {
            let mut first = header(0, 0o777, tar::EntryType::Symlink);
            first.set_link_name("b").unwrap();
            builder.append_data(&mut first, "a", io::empty()).unwrap();
            let mut second = header(0, 0o777, tar::EntryType::Symlink);
            second.set_link_name("../outside").unwrap();
            builder.append_data(&mut second, "b", io::empty()).unwrap();
        });
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        assert!(extract_tar(&bytes[..], &dest, &small_limits()).is_err());
        assert!(tree_state(&dest).is_empty());
        assert!(!outer.path().join("outside").exists());

        // A symlink loop is rejected and both links are rolled back.
        let bytes = archive_bytes(|builder| {
            let mut first = header(0, 0o777, tar::EntryType::Symlink);
            first.set_link_name("b").unwrap();
            builder.append_data(&mut first, "a", io::empty()).unwrap();
            let mut second = header(0, 0o777, tar::EntryType::Symlink);
            second.set_link_name("a").unwrap();
            builder.append_data(&mut second, "b", io::empty()).unwrap();
        });
        let loop_dest = outer.path().join("loop-dest");
        fs::create_dir(&loop_dest).unwrap();
        assert!(extract_tar(&bytes[..], &loop_dest, &small_limits()).is_err());
        assert!(tree_state(&loop_dest).is_empty());

        // Absolute and backslash targets are always refused.
        for target in ["/etc/passwd", "..\\\\outside", "C:/Windows"] {
            let bytes = archive_bytes(|builder| {
                let mut link = header(0, 0o777, tar::EntryType::Symlink);
                link.set_link_name(target).unwrap();
                builder.append_data(&mut link, "abs", io::empty()).unwrap();
            });
            assert_rejected_clean(&bytes, &small_limits());
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_cannot_escape_through_preexisting_destination_symlinks() {
        // Existing target outside the destination: canonical resolution detects it.
        let outer = tempfile::tempdir().unwrap();
        let outside = outer.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("out")).unwrap();
        let before = tree_state(&dest);
        let bytes = archive_bytes(|builder| {
            let mut link = header(0, 0o777, tar::EntryType::Symlink);
            link.set_link_name("out/secret.txt").unwrap();
            builder.append_data(&mut link, "leak", io::empty()).unwrap();
        });
        assert!(extract_tar(&bytes[..], &dest, &small_limits()).is_err());
        assert_eq!(tree_state(&dest), before);
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"secret");

        // Dangling pre-existing symlink that points at a missing outside path.
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        std::os::unix::fs::symlink("../outside", dest.join("out")).unwrap();
        let before = tree_state(&dest);
        let bytes = archive_bytes(|builder| {
            let mut link = header(0, 0o777, tar::EntryType::Symlink);
            link.set_link_name("out/newfile").unwrap();
            builder.append_data(&mut link, "leak", io::empty()).unwrap();
        });
        let error = extract_tar(&bytes[..], &dest, &small_limits()).unwrap_err();
        assert_eq!(tree_state(&dest), before, "{error}");
        assert!(!outer.path().join("outside").exists());

        // A pre-existing directory symlink blocks writes through its alias.
        let outer = tempfile::tempdir().unwrap();
        let outside = outer.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("dist")).unwrap();
        let bytes = archive_bytes(|builder| {
            let mut file = header(4, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut file, "dist/evil.txt", &b"evil"[..])
                .unwrap();
        });
        assert!(extract_tar(&bytes[..], &dest, &small_limits()).is_err());
        assert!(!outside.join("evil.txt").exists());
    }

    #[test]
    fn special_file_types_and_setid_bits_are_not_restored() {
        for kind in [
            tar::EntryType::Char,
            tar::EntryType::Block,
            tar::EntryType::Fifo,
            tar::EntryType::GNUSparse,
            tar::EntryType::Continuous,
        ] {
            let bytes = archive_bytes(|builder| {
                append_raw_type(builder, "special", b"", 0o644, kind);
            });
            let error = assert_rejected_clean(&bytes, &small_limits());
            assert!(
                error.contains("unsupported")
                    || error.contains("sparse")
                    || error.contains("invalid"),
                "unexpected error for {kind:?}: {error}"
            );
        }

        let bytes = archive_bytes(|builder| {
            for (name, mode) in [
                ("setuid", 0o4755u32),
                ("setgid", 0o2755u32),
                ("sticky", 0o1755u32),
                ("all-special", 0o7777u32),
                ("plain", 0o640u32),
            ] {
                let mut h = header(1, mode, tar::EntryType::Regular);
                builder.append_data(&mut h, name, &b"x"[..]).unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        extract_tar(&bytes[..], dir.path(), &small_limits()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["setuid", "setgid", "sticky"] {
                let mode = fs::metadata(dir.path().join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777;
                assert_eq!(mode, 0o755, "{name} kept special permission bits");
            }
            assert_eq!(
                fs::metadata(dir.path().join("all-special"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o777
            );
            assert_eq!(
                fs::metadata(dir.path().join("plain"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o640
            );
        }
    }

    fn pax_record(key: &str, value: &str) -> String {
        let mut length = key.len() + value.len() + 3;
        loop {
            let candidate = format!("{length} {key}={value}\n");
            if candidate.len() == length {
                return candidate;
            }
            length = candidate.len();
        }
    }

    #[test]
    fn pax_size_override_is_authoritative_for_limits_and_copying() {
        let pax = pax_record("size", "4096");
        let archive = {
            let mut builder = tar::Builder::new(Vec::new());
            append_raw_type(
                &mut builder,
                "PaxHeaders/big",
                pax.as_bytes(),
                0o644,
                tar::EntryType::XHeader,
            );
            // Header size lies (10); the PAX size (4096) is what tar-rs reads.
            append_typed(
                &mut builder,
                "big",
                &vec![b'p'; 4096],
                10,
                0o644,
                tar::EntryType::Regular,
            );
            builder.into_inner().unwrap()
        };
        let tight = ExtractionLimits {
            max_file_bytes: 1024,
            max_total_bytes: 2048,
            ..small_limits()
        };
        let error = assert_rejected_clean(&archive, &tight);
        assert!(error.contains("maximum file size"), "{error}");

        let enough = ExtractionLimits {
            max_file_bytes: 4096,
            max_total_bytes: 4096,
            max_stream_bytes: 64 * 1024,
            ..small_limits()
        };
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&archive[..], dir.path(), &enough).unwrap();
        assert_eq!(report.total_bytes, 4096);
        assert_eq!(fs::read(dir.path().join("big")).unwrap().len(), 4096);
    }

    #[test]
    fn pax_path_overrides_are_subject_to_path_validation() {
        let pax = pax_record("path", "../pax-escape");
        let archive = {
            let mut builder = tar::Builder::new(Vec::new());
            append_raw_type(
                &mut builder,
                "PaxHeaders/escape",
                pax.as_bytes(),
                0o644,
                tar::EntryType::XHeader,
            );
            append_raw_type(
                &mut builder,
                "safe-name",
                b"",
                0o644,
                tar::EntryType::Regular,
            );
            builder.into_inner().unwrap()
        };
        let error = assert_rejected_clean(&archive, &small_limits());
        assert!(error.contains("traversal"), "{error}");
    }

    #[test]
    fn extraction_policy_enforces_scope_and_exact_counts() {
        let scoped = archive_bytes(|builder| {
            let mut file = header(2, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut file, "dist/ok", &b"ok"[..])
                .unwrap();
            let mut other = header(3, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut other, "other/evil", &b"bad"[..])
                .unwrap();
        });
        let only_dist = archive_bytes(|builder| {
            let mut file = header(2, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut file, "dist/ok", &b"ok"[..])
                .unwrap();
        });
        let same_prefix = archive_bytes(|builder| {
            let mut file = header(3, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut file, "dist2/evil", &b"bad"[..])
                .unwrap();
        });
        let empty = archive_bytes(|_| {});
        let policy = |roots: &[&str]| ExtractionPolicy {
            allowed_roots: Some(roots.iter().map(|root| root.to_string()).collect()),
            ..ExtractionPolicy::default()
        };

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        assert!(
            extract_tar_with_policy(&scoped[..], &dest, &small_limits(), &policy(&["dist"]))
                .unwrap_err()
                .to_string()
                .contains("permitted")
        );
        assert!(tree_state(&dest).is_empty());
        assert!(extract_tar_with_policy(
            &same_prefix[..],
            &dest,
            &small_limits(),
            &policy(&["dist"])
        )
        .is_err());
        assert!(tree_state(&dest).is_empty());
        assert!(extract_tar_with_policy(&empty[..], &dest, &small_limits(), &policy(&[])).is_ok());
        assert!(
            extract_tar_with_policy(&only_dist[..], &dest, &small_limits(), &policy(&[])).is_err()
        );
        assert!(tree_state(&dest).is_empty());
        let report =
            extract_tar_with_policy(&only_dist[..], &dest, &small_limits(), &policy(&["dist"]))
                .unwrap();
        assert_eq!(report.entries, 1);
        let dup = ExtractionPolicy {
            allowed_roots: Some(vec!["dist".into(), "dist".into()]),
            ..ExtractionPolicy::default()
        };
        assert!(extract_tar_with_policy(&only_dist[..], &dest, &small_limits(), &dup).is_err());
        let traversal = ExtractionPolicy {
            allowed_roots: Some(vec!["../dist".into()]),
            ..ExtractionPolicy::default()
        };
        assert!(
            extract_tar_with_policy(&only_dist[..], &dest, &small_limits(), &traversal).is_err()
        );

        let counted = archive_bytes(|builder| {
            let mut dir = header(0, 0o755, tar::EntryType::Directory);
            builder.append_data(&mut dir, "dist", io::empty()).unwrap();
            let mut file = header(2, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut file, "dist/a", &b"ab"[..])
                .unwrap();
        });
        let target = tempfile::tempdir().unwrap();
        let counted_policy = ExtractionPolicy {
            allowed_roots: Some(vec!["dist".into()]),
            expected_entries: Some(2),
            expected_total_bytes: Some(2),
        };
        assert!(extract_tar_with_policy(
            &counted[..],
            target.path(),
            &small_limits(),
            &counted_policy
        )
        .is_ok());
        let wrong_entries = ExtractionPolicy {
            expected_entries: Some(3),
            ..counted_policy.clone()
        };
        let dir2 = tempfile::tempdir().unwrap();
        assert!(extract_tar_with_policy(
            &counted[..],
            dir2.path(),
            &small_limits(),
            &wrong_entries
        )
        .is_err());
        assert!(tree_state(dir2.path()).is_empty());
        let wrong_bytes = ExtractionPolicy {
            expected_total_bytes: Some(3),
            ..counted_policy
        };
        let dir3 = tempfile::tempdir().unwrap();
        assert!(
            extract_tar_with_policy(&counted[..], dir3.path(), &small_limits(), &wrong_bytes)
                .is_err()
        );
        assert!(tree_state(dir3.path()).is_empty());
    }

    #[test]
    fn decompression_bombs_and_placeholder_entries_are_bounded() {
        let data = vec![0u8; 1024 * 1024];
        let tar = archive_bytes(|builder| {
            let mut h = header(data.len() as u64, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, "bomb", data.as_slice())
                .unwrap();
        });
        let gz = gzip_bytes(&tar);
        assert!(
            gz.len() < 64 * 1024,
            "gzip fixture is not a bomb: {}",
            gz.len()
        );
        let tight = ExtractionLimits {
            max_file_bytes: 2 * 1024 * 1024,
            max_total_bytes: 2 * 1024 * 1024,
            max_stream_bytes: 64 * 1024,
            ..small_limits()
        };
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let archive = outer.path().join("bomb.tar.gz");
        fs::write(&archive, &gz).unwrap();
        let error = extract_tar_gz(&archive, &dest, &tight).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("stream") || message.contains("invalid tar"),
            "unexpected bomb error: {message}"
        );
        assert!(tree_state(&dest).is_empty());

        let placeholders = archive_bytes(|builder| {
            for _ in 0..16 {
                append_raw_type(builder, ".", b"", 0o644, tar::EntryType::Regular);
            }
        });
        let counted = ExtractionLimits {
            max_entries: 4,
            ..small_limits()
        };
        let error = assert_rejected_clean(&placeholders, &counted);
        assert!(error.contains("maximum entry count"), "{error}");

        let metadata_records = archive_bytes(|builder| {
            for _ in 0..40 {
                append_raw_type(builder, "g", b"", 0o644, tar::EntryType::XGlobalHeader);
            }
        });
        let error = assert_rejected_clean(&metadata_records, &counted);
        assert!(
            error.contains("metadata record") || error.contains("entry count"),
            "{error}"
        );
    }

    #[test]
    fn vcs_metadata_paths_are_rejected_case_insensitively() {
        for name in [".git/config", ".GIT/config", ".Git/HEAD"] {
            let bytes = archive_bytes(|builder| {
                append_raw_type(builder, name, b"x", 0o644, tar::EntryType::Regular);
            });
            let error = assert_rejected_clean(&bytes, &small_limits());
            assert!(error.contains("VCS") || error.contains("Vcs"), "{error}");
        }
        let bytes = archive_bytes(|builder| {
            let mut h = header(2, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, ".gitignore", &b"ok"[..])
                .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        extract_tar(&bytes[..], dir.path(), &small_limits()).unwrap();
        assert_eq!(fs::read(dir.path().join(".gitignore")).unwrap(), b"ok");
    }

    #[test]
    fn long_paths_and_deep_nesting_are_bounded() {
        let long_component = "a".repeat(300);
        let archive = archive_bytes(|builder| {
            let mut h = header(1, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, format!("{long_component}/file"), &b"x"[..])
                .unwrap();
        });
        let error = assert_rejected_clean(&archive, &small_limits());
        assert!(error.contains("255") || error.contains("limit"), "{error}");

        let long_path = vec!["a".repeat(40); 10].join("/");
        let archive = archive_bytes(|builder| {
            let mut h = header(1, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, long_path.as_str(), &b"x"[..])
                .unwrap();
        });
        let error = assert_rejected_clean(&archive, &small_limits());
        assert!(error.contains("path"), "{error}");

        let deep = format!("{}/leaf.txt", vec!["d"; 40].join("/"));
        let archive = archive_bytes(|builder| {
            let mut h = header(4, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, deep.as_str(), &b"deep"[..])
                .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let report = extract_tar(&archive[..], dir.path(), &ExtractionLimits::default()).unwrap();
        assert_eq!(report.regular_files, 1);
        assert_eq!(fs::read(dir.path().join(&deep)).unwrap(), b"deep");

        let too_deep = format!("{}/leaf.txt", vec!["d"; 200].join("/"));
        let archive = archive_bytes(|builder| {
            let mut h = header(4, 0o644, tar::EntryType::Regular);
            builder
                .append_data(&mut h, too_deep.as_str(), &b"deep"[..])
                .unwrap();
        });
        let narrow = ExtractionLimits {
            max_path_length: 128,
            ..small_limits()
        };
        let error = assert_rejected_clean(&archive, &narrow);
        assert!(error.contains("path"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn archive_roundtrip_matches_source_tree_snapshot() {
        use crate::{scan_source_tree, SourceSnapshotOptions};
        use std::os::unix::fs::PermissionsExt;
        use walkdir::WalkDir;

        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("src")).unwrap();
        fs::create_dir_all(source.path().join("assets/empty")).unwrap();
        fs::create_dir_all(source.path().join("bin")).unwrap();
        fs::write(source.path().join("src/main.rs"), b"fn main() {}\n").unwrap();
        fs::write(source.path().join("src/lib.rs"), [0u8, 1, 2, 255, 10]).unwrap();
        fs::write(source.path().join("src/café.txt"), "unicode").unwrap();
        fs::write(source.path().join("bin/tool"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(
            source.path().join("bin/tool"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("main.rs", source.path().join("src/link-to-main")).unwrap();

        let build_archive = || {
            let mut builder = tar::Builder::new(Vec::new());
            let entries: Vec<_> = WalkDir::new(source.path())
                .follow_links(false)
                .sort_by_file_name()
                .into_iter()
                .map(|entry| entry.unwrap())
                .filter(|entry| entry.path() != source.path())
                .collect();
            for entry in entries {
                let path = entry.path();
                let rel = path
                    .strip_prefix(source.path())
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .replace('\\', "/");
                let metadata = fs::symlink_metadata(path).unwrap();
                let mut header = tar::Header::new_gnu();
                header.set_mtime(0);
                header.set_uid(0);
                header.set_gid(0);
                if metadata.file_type().is_symlink() {
                    let target = fs::read_link(path).unwrap();
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    header.set_mode(0o777);
                    builder.append_link(&mut header, &rel, &target).unwrap();
                } else if metadata.is_dir() {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    builder
                        .append_data(&mut header, format!("{rel}/"), io::empty())
                        .unwrap();
                } else {
                    let mode = if metadata.permissions().mode() & 0o111 != 0 {
                        0o755
                    } else {
                        0o644
                    };
                    let mut reader = File::open(path).unwrap();
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(metadata.len());
                    header.set_mode(mode);
                    builder.append_data(&mut header, &rel, &mut reader).unwrap();
                }
            }
            builder.into_inner().unwrap()
        };
        let archive_one = build_archive();
        let archive_two = build_archive();
        assert_eq!(
            archive_one, archive_two,
            "tar serialization must be deterministic"
        );

        let source_manifest =
            scan_source_tree(source.path(), &SourceSnapshotOptions::default()).unwrap();
        let dest_one = tempfile::tempdir().unwrap();
        let report = extract_tar(
            &archive_one[..],
            dest_one.path(),
            &ExtractionLimits::default(),
        )
        .unwrap();
        assert_eq!(report.entries as u64, source_manifest.entries.len() as u64);
        let extracted =
            scan_source_tree(dest_one.path(), &SourceSnapshotOptions::default()).unwrap();
        assert_eq!(source_manifest, extracted);

        let dest_two = tempfile::tempdir().unwrap();
        extract_tar(
            &archive_two[..],
            dest_two.path(),
            &ExtractionLimits::default(),
        )
        .unwrap();
        let extracted_two =
            scan_source_tree(dest_two.path(), &SourceSnapshotOptions::default()).unwrap();
        assert_eq!(source_manifest.tree_digest, extracted_two.tree_digest);
        assert_eq!(tree_state(dest_one.path()), tree_state(dest_two.path()));
    }

    const ADVERSARIAL_COMPONENTS: &[&str] = &[
        "a",
        "A",
        "b",
        "B",
        "c",
        "x.",
        "x ",
        ".",
        "..",
        "...",
        ".git",
        ".GIT",
        "nul",
        "CON",
        "café",
        "cafe\u{301}",
        "",
        "sub",
        "deep",
    ];
    const ADVERSARIAL_KINDS: &[&str] = &[
        "file", "dir", "symlink", "hardlink", "fifo", "char", "block",
    ];
    const ADVERSARIAL_TARGETS: &[&str] = &[
        "../x", "a", "sub/../a", "/abs", "", "a/b", "C:/x", "..\\x", "café",
    ];

    fn append_structured(
        builder: &mut tar::Builder<Vec<u8>>,
        name: &str,
        kind: &str,
        data: &[u8],
        target: &str,
        mode: u32,
    ) {
        let entry_type = match kind {
            "file" => tar::EntryType::Regular,
            "dir" => tar::EntryType::Directory,
            "symlink" => tar::EntryType::Symlink,
            "hardlink" => tar::EntryType::Link,
            "fifo" => tar::EntryType::Fifo,
            "char" => tar::EntryType::Char,
            _ => tar::EntryType::Block,
        };
        if entry_type.is_file() {
            append_raw_type(builder, name, data, mode, entry_type);
        } else if entry_type.is_symlink() || entry_type.is_hard_link() {
            let mut h = header(0, mode, entry_type);
            let bytes = name.as_bytes();
            {
                let gnu = h.as_gnu_mut().expect("gnu header");
                gnu.name.fill(0);
                gnu.name[..bytes.len()].copy_from_slice(bytes);
            }
            let _ = h.set_link_name(target);
            h.set_cksum();
            builder.append(&h, io::empty()).unwrap();
        } else {
            append_raw_type(builder, name, b"", mode, entry_type);
        }
    }

    fn assert_blob_is_contained(bytes: &[u8]) {
        fn check(outer: &Path, dest: &Path, before: &BTreeMap<String, TreeState>) {
            let after = tree_state(outer);
            assert_eq!(
                after.get("canary"),
                before.get("canary"),
                "extraction modified a file outside the destination"
            );
            for key in after.keys() {
                assert!(
                    key == "canary" || key == "dest" || key.starts_with("dest/"),
                    "extraction created a path outside the destination: {key}"
                );
            }
            let _ = before;
            let canonical_dest = fs::canonicalize(dest).unwrap();
            for (key, state) in tree_state(dest) {
                if matches!(state, TreeState::Symlink(_)) {
                    validate_symlink_resolution(&canonical_dest, &canonical_dest.join(&key))
                        .unwrap();
                }
            }
        }
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        fs::write(outer.path().join("canary"), b"canary").unwrap();
        let before = tree_state(outer.path());
        let result = extract_tar(bytes, &dest, &small_limits());
        if result.is_err() {
            assert_eq!(
                tree_state(outer.path()),
                before,
                "rejected archive left partial output"
            );
        }
        check(outer.path(), &dest, &before);

        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("blob.tar.gz");
        fs::write(&archive_path, gzip_bytes(bytes)).unwrap();
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir(&dest).unwrap();
        fs::write(outer.path().join("canary"), b"canary").unwrap();
        let before = tree_state(outer.path());
        let result = extract_tar_gz(&archive_path, &dest, &small_limits());
        if result.is_err() {
            assert_eq!(
                tree_state(outer.path()),
                before,
                "rejected archive left partial output"
            );
        }
        check(outer.path(), &dest, &before);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn arbitrary_archive_bytes_never_panic_or_escape(
            bytes in prop::collection::vec(any::<u8>(), 0..4096)
        ) {
            assert_blob_is_contained(&bytes);
        }

        #[test]
        fn structured_adversarial_tar_never_escapes_or_leaves_partial_output(
            entries in prop::collection::vec(
                (
                    prop::collection::vec(prop::sample::select(ADVERSARIAL_COMPONENTS), 1..5)
                        .prop_map(|parts| parts.join("/")),
                    prop::sample::select(ADVERSARIAL_KINDS),
                    prop::sample::select(ADVERSARIAL_TARGETS),
                    prop::collection::vec(any::<u8>(), 0..24),
                    0u32..=0o7777u32,
                ),
                0..12,
            )
        ) {
            let outer = tempfile::tempdir().unwrap();
            let dest = outer.path().join("dest");
            fs::create_dir_all(dest.join("pre")).unwrap();
            fs::write(dest.join("pre/keep.txt"), b"keep").unwrap();
            fs::write(outer.path().join("canary"), b"canary").unwrap();
            let before = tree_state(outer.path());
            let bytes = archive_bytes(|builder| {
                for (name, kind, target, data, mode) in &entries {
                    if name.is_empty() || name.len() >= 100 || name.contains('\0') {
                        continue;
                    }
                    append_structured(builder, name, kind, data, target, *mode);
                }
            });
            let result = extract_tar(&bytes[..], &dest, &small_limits());
            let after = tree_state(outer.path());
            prop_assert_eq!(after.get("canary"), before.get("canary"));
            for key in after.keys() {
                prop_assert!(key == "canary" || key == "dest" || key.starts_with("dest/"));
            }
            if result.is_err() {
                prop_assert_eq!(after, before, "rejected archive was not rolled back");
            } else {
                let canonical_dest = fs::canonicalize(&dest).unwrap();
                for (key, state) in tree_state(&dest) {
                    if matches!(state, TreeState::Symlink(_)) {
                        validate_symlink_resolution(&canonical_dest, &canonical_dest.join(&key)).unwrap();
                    }
                }
            }
        }
    }
}
