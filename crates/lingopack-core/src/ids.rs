use crate::error::{LingoPackError, Result};

pub fn validate_app_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(LingoPackError::InvalidInput(
            "application name must be 1..=64 characters".into(),
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('-');
    if !first.is_ascii_alphanumeric() {
        return Err(LingoPackError::InvalidInput(
            "application name must start with an ASCII letter or digit".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(LingoPackError::InvalidInput(
            "application name may only contain ASCII letters, digits, '-', '_' and '.'".into(),
        ));
    }
    Ok(())
}

/// Convert an arbitrary directory/project name into a safe application name.
pub fn sanitize_app_name(raw: &str) -> String {
    let mut name: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while name.contains("--") {
        name = name.replace("--", "-");
    }
    let name = name.trim_matches(|c| c == '-' || c == '.' || c == '_');
    let mut out: String = name.chars().take(48).collect();
    if out.is_empty()
        || !out
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        out = format!("app-{out}");
    }
    out.trim_end_matches('-').to_string()
}

pub fn validate_stage_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 80 {
        return Err(LingoPackError::InvalidPlan(
            "stage id must be 1..=80 characters".into(),
        ));
    }
    let first = id.chars().next().unwrap_or('-');
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(LingoPackError::InvalidPlan(format!(
            "stage id '{id}' must start with a lowercase letter or digit"
        )));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
    {
        return Err(LingoPackError::InvalidPlan(format!(
            "stage id '{id}' contains unsupported characters"
        )));
    }
    Ok(())
}

pub fn validate_env_key(key: &str) -> Result<()> {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err(LingoPackError::InvalidInput(
            "environment variable name is empty".into(),
        ));
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(LingoPackError::InvalidInput(format!(
            "invalid environment variable name '{key}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_sanitizes_names() {
        assert!(validate_app_name("my-app").is_ok());
        assert!(validate_app_name("../evil").is_err());
        assert_eq!(sanitize_app_name("My Cool App!"), "my-cool-app");
        assert_eq!(sanitize_app_name("___"), "app");
        assert_eq!(sanitize_app_name("my_app.v2"), "my_app.v2");
        assert!(validate_stage_id("node-install").is_ok());
        assert!(validate_stage_id("Node Install").is_err());
        assert!(validate_env_key("NODE_ENV").is_ok());
        assert!(validate_env_key("1BAD").is_err());
    }
}
