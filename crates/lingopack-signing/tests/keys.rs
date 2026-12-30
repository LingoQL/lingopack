mod common;

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
#[cfg(unix)]
use common::TestKey;
#[cfg(unix)]
use ed25519_dalek::Signer;
#[cfg(unix)]
use lingopack_signing::ExternalCommandKeyProvider;
use lingopack_signing::{
    key_id_for_public_key, provider_from_config, verify_raw_ed25519, FileKeyProvider, KeyError,
    KeyProvider, KeyStatus, RotateOptions,
};

fn file_provider(dir: &tempfile::TempDir) -> FileKeyProvider {
    FileKeyProvider::open(dir.path().join("keyring")).unwrap()
}

#[test]
fn file_provider_rotate_sign_verify_and_key_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let provider = file_provider(&dir);
    let message = b"metadata/checksums.txt bytes";

    let first = provider.rotate(&RotateOptions::new("acme")).unwrap();
    assert_eq!(first.status, KeyStatus::Active);
    assert_eq!(first.tenant, "acme");
    assert_eq!(first.algorithm, "ed25519");
    assert_eq!(first.source, "file");
    assert_eq!(
        first.key_id,
        key_id_for_public_key(&first.public_key).unwrap()
    );
    assert!(first.retired_at.is_none());
    assert!(first.revoked_at.is_none());

    let signature = provider.sign("acme", &first.key_id, message).unwrap();
    verify_raw_ed25519(&first.public_key, message, &signature).unwrap();

    let listed = provider.list_keys("acme").unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key_id, first.key_id);
    assert_eq!(provider.active_key("acme").unwrap().key_id, first.key_id);
    assert!(provider.list_keys("other-tenant").unwrap().is_empty());
    assert!(matches!(
        provider.sign("other-tenant", &first.key_id, message),
        Err(KeyError::NotFound { .. })
    ));

    // Private key bytes never appear in public metadata.
    let keyring_text = std::fs::read_to_string(dir.path().join("keyring/keyring.json")).unwrap();
    let secret_text = std::fs::read_to_string(
        dir.path()
            .join("keyring/secrets")
            .join(format!("{}.key", first.key_id)),
    )
    .unwrap();
    let secret_hex = secret_text.trim();
    assert_eq!(secret_hex.len(), 64);
    assert!(!keyring_text.contains(secret_hex));
    assert!(!serde_json::to_string(&first).unwrap().contains(secret_hex));
    assert!(!keyring_text.contains("private"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(
            dir.path()
                .join("keyring/secrets")
                .join(format!("{}.key", first.key_id)),
        )
        .unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    // Rotation creates a new active key and retires the previous one.
    let second = provider.rotate(&RotateOptions::new("acme")).unwrap();
    assert_ne!(second.key_id, first.key_id);
    let old = provider.get_key("acme", &first.key_id).unwrap();
    assert_eq!(old.status, KeyStatus::Retired);
    assert!(old.retired_at.is_some());
    assert!(matches!(
        provider.sign("acme", &first.key_id, message),
        Err(KeyError::NotUsable { .. })
    ));
    assert_eq!(provider.active_key("acme").unwrap().key_id, second.key_id);
    let signature = provider.sign("acme", &second.key_id, message).unwrap();
    verify_raw_ed25519(&second.public_key, message, &signature).unwrap();

    // Keeping the previous key active leaves two usable keys.
    let mut keep = RotateOptions::new("acme");
    keep.retire_previous = false;
    let third = provider.rotate(&keep).unwrap();
    assert_eq!(
        provider.get_key("acme", &second.key_id).unwrap().status,
        KeyStatus::Active
    );
    assert_eq!(provider.active_key("acme").unwrap().key_id, third.key_id);

    // Explicit retire stops signing.
    let retired = provider.retire("acme", &second.key_id).unwrap();
    assert_eq!(retired.status, KeyStatus::Retired);
    assert!(provider.sign("acme", &second.key_id, message).is_err());

    // Revocation is durable and exposed in the public listing.
    let revoked = provider
        .revoke("acme", &third.key_id, Some("suspected key compromise"))
        .unwrap();
    assert_eq!(revoked.status, KeyStatus::Revoked);
    assert!(revoked.revoked_at.is_some());
    assert_eq!(
        revoked.revocation_reason.as_deref(),
        Some("suspected key compromise")
    );
    assert!(matches!(
        provider.sign("acme", &third.key_id, message),
        Err(KeyError::NotUsable { .. })
    ));
    let listed = provider.list_keys("acme").unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(
        listed
            .iter()
            .filter(|key| key.status == KeyStatus::Active)
            .count(),
        0
    );
    assert!(matches!(
        provider.active_key("acme"),
        Err(KeyError::NoActiveKey { .. })
    ));
    assert!(matches!(
        provider.revoke("acme", "does-not-exist", None),
        Err(KeyError::NotFound { .. })
    ));
    assert!(provider.retire("acme", &third.key_id).is_err());
}

#[test]
fn refuses_not_yet_valid_and_expired_keys() {
    let dir = tempfile::tempdir().unwrap();
    let provider = file_provider(&dir);

    let mut future = RotateOptions::new("acme");
    future.not_before = Some(Utc::now() + ChronoDuration::hours(1));
    future.retire_previous = false;
    let not_ready = provider.rotate(&future).unwrap();
    assert!(matches!(
        provider.sign("acme", &not_ready.key_id, b"x"),
        Err(KeyError::NotYetValid { .. })
    ));
    assert!(provider.active_key("acme").is_err());

    // A new key that starts in the future cannot retire the current active key.
    let mut bad = RotateOptions::new("acme");
    bad.not_before = Some(Utc::now() + ChronoDuration::hours(1));
    bad.retire_previous = true;
    assert!(matches!(provider.rotate(&bad), Err(KeyError::Invalid(_))));

    let mut short = RotateOptions::new("short-lived");
    // Serialized expiry has second granularity, so leave enough headroom for the
    // immediate sign to succeed even on a slow or heavily loaded runner, then
    // sleep until just past the persisted expiry timestamp.
    short.expires_at = Some(Utc::now() + ChronoDuration::seconds(5));
    let expiring = provider.rotate(&short).unwrap();
    assert!(provider.sign("short-lived", &expiring.key_id, b"x").is_ok());
    let expires_at = DateTime::parse_from_rfc3339(&expiring.expires_at)
        .unwrap()
        .with_timezone(&Utc);
    let remaining = (expires_at - Utc::now()).to_std().unwrap_or_default();
    std::thread::sleep(remaining + Duration::from_millis(1100));
    assert!(matches!(
        provider.sign("short-lived", &expiring.key_id, b"x"),
        Err(KeyError::Expired { .. })
    ));
    assert!(matches!(
        provider.active_key("short-lived"),
        Err(KeyError::NoActiveKey { .. })
    ));

    let mut invalid = RotateOptions::new("acme");
    invalid.ttl_days = 0;
    assert!(provider.rotate(&invalid).is_err());
    let mut backwards = RotateOptions::new("acme");
    backwards.expires_at = Some(Utc::now() - ChronoDuration::minutes(1));
    assert!(provider.rotate(&backwards).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_secret_files_with_unsafe_permissions_and_corrupt_keyring() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let provider = file_provider(&dir);
    let key = provider.rotate(&RotateOptions::new("acme")).unwrap();
    let secret_path = dir
        .path()
        .join("keyring/secrets")
        .join(format!("{}.key", key.key_id));
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = provider.sign("acme", &key.key_id, b"x").unwrap_err();
    assert!(error.to_string().contains("0600"), "{error}");
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(provider.sign("acme", &key.key_id, b"x").is_ok());

    std::fs::write(dir.path().join("keyring/keyring.json"), b"{ not json").unwrap();
    assert!(provider.list_keys("acme").is_err());
}

#[cfg(unix)]
#[test]
fn external_command_provider_signs_through_a_bridge_script() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let key = TestKey::new(7);
    let message = b"attestation signing payload";
    let signature = hex::encode(key.signing.sign(message).to_bytes());
    let script_path = dir.path().join("kms-bridge.sh");
    let script = format!(
        r#"#!/bin/sh
case "$1" in
  generate-key) cat >/dev/null; printf '%s' '{{"public_key":"{public}"}}' ;;
  sign) cat >/dev/null; printf '%s' '{{"signature_hex":"{signature}"}}' ;;
  *) echo "unsupported operation $1" >&2; exit 2 ;;
esac
"#,
        public = key.public_key,
        signature = signature,
    );
    std::fs::write(&script_path, script).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let provider =
        ExternalCommandKeyProvider::new(dir.path().join("keyring"), script_path.to_str().unwrap())
            .unwrap();
    assert_eq!(provider.kind(), "external-command");

    let record = provider.rotate(&RotateOptions::new("acme")).unwrap();
    assert_eq!(record.public_key, key.public_key);
    assert_eq!(record.key_id, key.key_id);
    assert_eq!(record.source, "external-command");
    assert!(!dir.path().join("keyring/secrets").exists());

    let signature_hex = provider.sign("acme", &record.key_id, message).unwrap();
    verify_raw_ed25519(&record.public_key, message, &signature_hex).unwrap();
    assert_eq!(signature_hex, signature);

    // A signature that does not verify for the requested message is rejected.
    let error = provider
        .sign("acme", &record.key_id, b"different message")
        .unwrap_err();
    assert!(error.to_string().contains("does not verify"), "{error}");

    // Lifecycle metadata is local and still enforced.
    let revoked = provider
        .revoke("acme", &record.key_id, Some("test"))
        .unwrap();
    assert_eq!(revoked.status, KeyStatus::Revoked);
    assert!(provider.sign("acme", &record.key_id, message).is_err());

    // A broken bridge surfaces an error instead of signing.
    let broken = dir.path().join("broken.sh");
    std::fs::write(
        &broken,
        "#!/bin/sh
cat >/dev/null
printf 'not-json'
",
    )
    .unwrap();
    std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755)).unwrap();
    let broken_provider = ExternalCommandKeyProvider::new(
        dir.path().join("broken-keyring"),
        broken.to_str().unwrap(),
    )
    .unwrap();
    assert!(broken_provider.rotate(&RotateOptions::new("acme")).is_err());

    let missing = ExternalCommandKeyProvider::new(
        dir.path().join("broken-keyring"),
        "/nonexistent/kms-bridge-command",
    )
    .unwrap();
    assert!(missing.rotate(&RotateOptions::new("acme")).is_err());
}

#[test]
fn provider_from_config_selects_backend_and_default_keyring_is_configurable() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("ring");
    let file_provider = provider_from_config(&keyring, None).unwrap();
    assert_eq!(file_provider.kind(), "file");
    file_provider.rotate(&RotateOptions::new("acme")).unwrap();
    assert!(keyring.join("keyring.json").is_file());

    let external = provider_from_config(&keyring, Some("/bin/true")).unwrap();
    assert_eq!(external.kind(), "external-command");
}
