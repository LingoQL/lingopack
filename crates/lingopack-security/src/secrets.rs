use std::fmt;

use zeroize::Zeroizing;

/// A secret value that never prints or serializes its contents. It is zeroized
/// on drop. Call `expose` only at the point of ephemeral delivery to a child.
#[derive(Clone)]
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Redacts registered secret values from logs, cache entries, and artifacts.
/// It intentionally has no Serialize implementation.
#[derive(Clone, Default)]
pub struct SecretRedactor {
    secrets: Vec<SecretValue>,
    min_len: usize,
}

impl SecretRedactor {
    pub fn new() -> Self {
        Self {
            secrets: Vec::new(),
            min_len: 4,
        }
    }

    /// Register a secret. Values shorter than `min_len` are ignored to avoid
    /// corrupting unrelated output; the minimum can only be lowered explicitly.
    pub fn with_min_len(mut self, min_len: usize) -> Self {
        self.min_len = min_len.max(1);
        self
    }

    pub fn add_secret(&mut self, value: impl Into<String>) {
        let value = value.into();
        if value.len() < self.min_len {
            return;
        }
        if self
            .secrets
            .iter()
            .any(|existing| existing.expose() == value)
        {
            return;
        }
        self.secrets.push(SecretValue::new(value));
        // Longest first so a secret containing another secret is fully redacted.
        self.secrets
            .sort_by_key(|s| std::cmp::Reverse(s.expose().len()));
    }

    /// Register every environment variable starting with `prefix` (for example
    /// `LINGOPACK_SECRET_`). Returns only the variable names, never values.
    pub fn add_from_env_prefix(&mut self, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = std::env::vars()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, _)| key)
            .collect();
        names.sort();
        for name in &names {
            if let Ok(value) = std::env::var(name) {
                self.add_secret(value);
            }
        }
        names
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }
    pub fn len(&self) -> usize {
        self.secrets.len()
    }
    /// Longest registered secret in bytes. Used by streaming cache/artifact scans
    /// to size the overlap window so a secret split across chunks is still found.
    pub fn max_secret_len(&self) -> usize {
        self.secrets
            .iter()
            .map(|secret| secret.expose().len())
            .max()
            .unwrap_or(0)
    }

    /// Replace every registered secret occurrence with `[REDACTED]`.
    pub fn redact(&self, text: &str) -> String {
        let mut output = text.to_string();
        for secret in &self.secrets {
            if !secret.is_empty() && output.contains(secret.expose()) {
                output = output.replace(secret.expose(), "[REDACTED]");
            }
        }
        output
    }

    /// Byte-level scan used before writing caches or artifacts.
    pub fn contains_secret(&self, bytes: &[u8]) -> bool {
        self.secrets.iter().any(|secret| {
            let needle = secret.expose().as_bytes();
            !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
        })
    }

    /// True if any file content in these `(path, bytes)` pairs contains a secret.
    pub fn any_file_contains_secret<'a>(
        &self,
        files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> Option<String> {
        for (path, bytes) in files {
            // Never include the secret or file contents in the error path.
            if self.contains_secret(bytes) {
                return Some(path.to_string());
            }
        }
        None
    }
}

impl fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRedactor")
            .field("count", &self.secrets.len())
            .field("min_len", &self.min_len)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_secret_and_bytes() {
        let mut redactor = SecretRedactor::new();
        redactor.add_secret("supersecret-token");
        redactor.add_secret("supersecret");
        let output = redactor.redact("token=supersecret-token and supersecret");
        assert_eq!(output, "token=[REDACTED] and [REDACTED]");
        assert!(redactor.contains_secret(b"prefix-supersecret-token-suffix"));
        assert!(!redactor.contains_secret(b"nothing here"));
        assert!(format!("{:?}", redactor).contains("count: 2"));
    }

    #[test]
    fn secret_value_debug_and_display_do_not_leak() {
        let value = SecretValue::new("hunter2");
        assert_eq!(value.to_string(), "[REDACTED]");
        assert!(!format!("{value:?}").contains("hunter2"));
        assert_eq!(value.expose(), "hunter2");
    }

    #[test]
    fn short_values_are_not_registered_by_default() {
        let mut redactor = SecretRedactor::new();
        redactor.add_secret("abc");
        assert!(redactor.is_empty());
        assert_eq!(redactor.redact("abc def"), "abc def");
    }
}
