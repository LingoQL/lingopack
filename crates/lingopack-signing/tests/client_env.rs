use lingopack_signing::{normalize_service_url, RemoteSigningConfig, SigningClient};

const ENV_KEYS: [&str; 6] = [
    "LINGOPACK_SIGNING_SERVICE_URL",
    "LINGOPACK_SIGNING_TOKEN",
    "LINGOPACK_SIGNING_TENANT",
    "LINGOPACK_SIGNING_CA_CERT",
    "LINGOPACK_SIGNING_TLS_CLIENT_CERT",
    "LINGOPACK_SIGNING_TLS_CLIENT_KEY",
];

fn clear_env() {
    for key in ENV_KEYS {
        std::env::remove_var(key);
    }
}

#[test]
fn remote_signing_config_is_read_from_environment() {
    // This is the only test in this integration test binary, so mutating the
    // process environment cannot race with other tests.
    let saved: Vec<(&str, Option<String>)> = ENV_KEYS
        .iter()
        .map(|key| (*key, std::env::var(key).ok()))
        .collect();
    clear_env();

    // Unset -> None (the caller falls back to the local signing key).
    assert!(RemoteSigningConfig::from_env().unwrap().is_none());

    // Setting only one of the pair is an error, never a silent fallback.
    std::env::set_var("LINGOPACK_SIGNING_SERVICE_URL", "http://127.0.0.1:8787/");
    let error = RemoteSigningConfig::from_env().unwrap_err();
    assert!(
        error.to_string().contains("LINGOPACK_SIGNING_TOKEN"),
        "{error}"
    );
    clear_env();

    std::env::set_var("LINGOPACK_SIGNING_TOKEN", "short-lived-token");
    let error = RemoteSigningConfig::from_env().unwrap_err();
    assert!(
        error.to_string().contains("LINGOPACK_SIGNING_SERVICE_URL"),
        "{error}"
    );
    clear_env();

    std::env::set_var("LINGOPACK_SIGNING_SERVICE_URL", "http://127.0.0.1:8787/");
    std::env::set_var("LINGOPACK_SIGNING_TOKEN", "short-lived-token");
    std::env::set_var("LINGOPACK_SIGNING_TENANT", "acme");
    let config = RemoteSigningConfig::from_env().unwrap().unwrap();
    assert_eq!(config.service_url, "http://127.0.0.1:8787");
    assert_eq!(config.token, "short-lived-token");
    assert_eq!(config.tenant.as_deref(), Some("acme"));
    // Debug output must not leak the bearer token.
    let debug = format!("{config:?}");
    assert!(!debug.contains("short-lived-token"), "{debug}");
    let client = config.client().unwrap();
    let client_debug = format!("{client:?}");
    assert!(
        !client_debug.contains("short-lived-token"),
        "{client_debug}"
    );
    assert_eq!(client.base_url(), "http://127.0.0.1:8787");

    // Optional TLS client identity paths are read for mTLS signing clients.
    std::env::set_var("LINGOPACK_SIGNING_CA_CERT", "/etc/lingopack/signing-ca.pem");
    std::env::set_var(
        "LINGOPACK_SIGNING_TLS_CLIENT_CERT",
        "/etc/lingopack/client.crt",
    );
    std::env::set_var(
        "LINGOPACK_SIGNING_TLS_CLIENT_KEY",
        "/etc/lingopack/client.key",
    );
    let config = RemoteSigningConfig::from_env().unwrap().unwrap();
    assert_eq!(
        config.ca_cert.as_deref(),
        Some(std::path::Path::new("/etc/lingopack/signing-ca.pem"))
    );
    assert_eq!(
        config.client_cert.as_deref(),
        Some(std::path::Path::new("/etc/lingopack/client.crt"))
    );
    assert_eq!(
        config.client_key.as_deref(),
        Some(std::path::Path::new("/etc/lingopack/client.key"))
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains("short-lived-token"), "{debug}");

    // A key without a certificate is rejected instead of silently skipping mTLS.
    std::env::remove_var("LINGOPACK_SIGNING_TLS_CLIENT_CERT");
    let error = RemoteSigningConfig::from_env().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("LINGOPACK_SIGNING_TLS_CLIENT_CERT"),
        "{error}"
    );
    std::env::remove_var("LINGOPACK_SIGNING_TLS_CLIENT_KEY");

    // Client identity variables are ignored when remote signing is not configured.
    std::env::set_var(
        "LINGOPACK_SIGNING_TLS_CLIENT_CERT",
        "/etc/lingopack/client.crt",
    );
    std::env::remove_var("LINGOPACK_SIGNING_SERVICE_URL");
    std::env::remove_var("LINGOPACK_SIGNING_TOKEN");
    assert!(RemoteSigningConfig::from_env().unwrap().is_none());
    std::env::remove_var("LINGOPACK_SIGNING_TLS_CLIENT_CERT");
    std::env::remove_var("LINGOPACK_SIGNING_CA_CERT");
    std::env::set_var("LINGOPACK_SIGNING_SERVICE_URL", "http://127.0.0.1:8787/");
    std::env::set_var("LINGOPACK_SIGNING_TOKEN", "short-lived-token");

    // Non-http schemes and bad URLs are rejected.
    std::env::set_var("LINGOPACK_SIGNING_SERVICE_URL", "ftp://example.test");
    assert!(RemoteSigningConfig::from_env().is_err());
    assert!(normalize_service_url("not a url").is_err());
    assert!(normalize_service_url("http://example.test/").is_ok());
    assert!(SigningClient::new("http://example.test", "  ").is_err());
    assert!(SigningClient::new("ftp://example.test", "token").is_err());

    // Restore whatever the outer environment had.
    clear_env();
    for (key, value) in saved {
        if let Some(value) = value {
            std::env::set_var(key, value);
        }
    }
}
