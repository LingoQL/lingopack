//! Lexical path validation shared by configuration and the IR. This is not the
//! filesystem security boundary: descriptor-relative checks live in
//! `lingopack-security`.

use crate::error::{LingoPackError, Result};

/// Validate a relative path that does not contain traversal, backslashes, NUL,
/// drive prefixes, or empty path components. `.` is allowed only if
/// `allow_dot` is true.
pub fn validate_relative_path(path: &str, allow_dot: bool) -> Result<()> {
    if path.is_empty() {
        return Err(LingoPackError::InvalidInput(
            "path must not be empty".into(),
        ));
    }
    if path.len() > 4096 {
        return Err(LingoPackError::InvalidInput("path is too long".into()));
    }
    if path.contains('\0') || path.contains('\\') {
        return Err(LingoPackError::InvalidInput(format!(
            "path '{path}' contains a NUL or backslash"
        )));
    }
    if path.starts_with('/') || path.starts_with('~') || path.contains(':') {
        return Err(LingoPackError::InvalidInput(format!(
            "path '{path}' must be relative and must not contain a drive prefix"
        )));
    }
    if path == "." {
        return if allow_dot {
            Ok(())
        } else {
            Err(LingoPackError::InvalidInput(
                "'.' is not allowed here".into(),
            ))
        };
    }
    for component in path.split('/') {
        if component.is_empty() {
            return Err(LingoPackError::InvalidInput(format!(
                "path '{path}' contains an empty component"
            )));
        }
        if component == ".." || component == "." {
            return Err(LingoPackError::InvalidInput(format!(
                "path '{path}' contains a traversal component"
            )));
        }
        if component.chars().any(|c| c.is_control()) {
            return Err(LingoPackError::InvalidInput(format!(
                "path '{path}' contains a control character"
            )));
        }
    }
    Ok(())
}

/// Validate a relative glob pattern. Traversal and absolute paths remain
/// forbidden; glob metacharacters are permitted only by the artifact collector
/// which matches them exclusively against workspace-relative entries.
pub fn validate_relative_pattern(pattern: &str) -> Result<()> {
    if pattern.is_empty() {
        return Err(LingoPackError::InvalidInput(
            "artifact pattern must not be empty".into(),
        ));
    }
    if pattern.contains('\0') || pattern.contains('\\') || pattern.starts_with('/') {
        return Err(LingoPackError::InvalidInput(format!(
            "artifact pattern '{pattern}' must be a relative POSIX path"
        )));
    }
    for component in pattern.split('/') {
        if component.is_empty() || component == ".." || component == "." {
            return Err(LingoPackError::InvalidInput(format!(
                "artifact pattern '{pattern}' contains an unsafe component"
            )));
        }
    }
    if pattern.contains(':') {
        return Err(LingoPackError::InvalidInput(format!(
            "artifact pattern '{pattern}' contains ':'"
        )));
    }
    Ok(())
}

/// Normalize slashes for a relative path and strip trailing `/`.
pub fn clean_relative(path: &str) -> String {
    path.trim_end_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert!(validate_relative_path("dist/app", false).is_ok());
        assert!(validate_relative_path(".", true).is_ok());
        assert!(validate_relative_path(".", false).is_err());
        for bad in [
            "../x",
            "a/../../x",
            "/etc/passwd",
            "C:/x",
            "a\\b",
            "a//b",
            "~/x",
            "",
        ] {
            assert!(validate_relative_path(bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn patterns_allow_globs_but_not_traversal() {
        assert!(validate_relative_pattern("dist/**/*.js").is_ok());
        assert!(validate_relative_pattern("../secret").is_err());
        assert!(validate_relative_pattern("/etc/*").is_err());
    }
}
