mod common;

use chrono::{Duration, Utc};
use common::*;
use lingopack_signing::{
    verify_attestation, verify_attestation_at, KeyStatus, TrustPolicy, TrustedKey,
    DEFAULT_REQUIRED_CLAIMS,
};

fn valid_envelope() -> (TestKey, lingopack_signing::SignedAttestation) {
    let key = TestKey::new(1);
    let claims = sample_claims();
    let envelope = make_envelope(&key, &claims, "acme", "worker:build-01", now());
    (key, envelope)
}

fn default_policy(key: &TestKey, builder: &str) -> TrustPolicy {
    policy_for(key, builder)
}

#[test]
fn accepts_valid_attestation() {
    let (key, envelope) = valid_envelope();
    let policy = default_policy(&key, "worker:build-01");
    let verified = verify_attestation(&envelope, &policy).unwrap();
    assert_eq!(verified.builder_identity, "worker:build-01");
    assert_eq!(verified.tenant, "acme");
    assert_eq!(verified.key_id, key.key_id);
    assert_eq!(
        verified.statement.artifact_digest,
        sample_claims().artifact_digest
    );
    assert_eq!(
        verified.required_claims_verified,
        DEFAULT_REQUIRED_CLAIMS
            .iter()
            .map(|claim| claim.to_string())
            .collect::<Vec<_>>()
    );
}

#[test]
fn rejects_tampered_artifact_digest_and_other_signed_fields() {
    let (key, envelope) = valid_envelope();
    let policy = default_policy(&key, "worker:build-01");

    let mut tampered = envelope.clone();
    tampered.statement.artifact_digest = "11".repeat(32);
    let error = verify_attestation(&tampered, &policy).unwrap_err();
    assert!(error.to_string().contains("signature"), "{error}");

    let mut tampered = envelope.clone();
    tampered.statement.source_revision = Some("ffffffffffffffffffffffffffffffffffffffff".into());
    assert!(verify_attestation(&tampered, &policy).is_err());

    let mut tampered = envelope.clone();
    tampered.statement.plan_digest = "22".repeat(32);
    assert!(verify_attestation(&tampered, &policy).is_err());

    // Envelope metadata is part of the signed payload too.
    let mut tampered = envelope.clone();
    tampered.key_expires_at = ts(now() + Duration::days(3650));
    let error = verify_attestation(&tampered, &policy).unwrap_err();
    assert!(error.to_string().contains("signature"), "{error}");

    let mut tampered = envelope.clone();
    tampered.signature = "00".repeat(64);
    assert!(verify_attestation(&tampered, &policy).is_err());
}

#[test]
fn rejects_revoked_keys() {
    let (key, envelope) = valid_envelope();

    let mut policy = default_policy(&key, "worker:build-01");
    policy.revoked_key_ids.push(key.key_id.clone());
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("revoked"), "{error}");

    let mut policy = default_policy(&key, "worker:build-01");
    policy.revoked_public_keys.push(key.public_key.clone());
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("revoked"), "{error}");

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_keys[0].status = Some(KeyStatus::Revoked);
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("revoked"), "{error}");
}

#[test]
fn rejects_unknown_builders_and_accepts_wildcard() {
    let (key, envelope) = valid_envelope();

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_builders = vec!["worker:someone-else".into()];
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("builder identity"), "{error}");
    assert!(error.to_string().contains("not allowed"), "{error}");

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_builders = vec!["*".into()];
    assert!(verify_attestation(&envelope, &policy).is_ok());

    // A per-key builder binding is enforced even with a wildcard allowlist.
    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_builders = vec!["*".into()];
    policy.allowed_keys[0].builder = Some("worker:other".into());
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(
        error.to_string().contains("builder bound to signing key"),
        "{error}"
    );

    // Builder binding matching the statement is accepted.
    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_builders = vec!["*".into()];
    policy.allowed_keys[0].builder = Some("worker:build-01".into());
    assert!(verify_attestation(&envelope, &policy).is_ok());
}

#[test]
fn rejects_unknown_signing_key() {
    let (_key, envelope) = valid_envelope();
    let other = TestKey::new(9);
    let policy = default_policy(&other, "worker:build-01");
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not allowed by the trust policy"),
        "{error}"
    );
    assert!(error.to_string().contains("signing key"), "{error}");
}

#[test]
fn rejects_missing_source_and_policy_claims() {
    let key = TestKey::new(1);

    let mut claims = sample_claims();
    claims.source_revision = None;
    let envelope = make_envelope(&key, &claims, "acme", "worker:build-01", now());
    let policy = default_policy(&key, "worker:build-01");
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("required claim 'source_revision'"),
        "{error}"
    );

    let mut claims = sample_claims();
    claims.policy_version = String::new();
    let envelope = make_envelope(&key, &claims, "acme", "worker:build-01", now());
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("required claim 'policy_version'"),
        "{error}"
    );

    // A policy that does not require the missing claim accepts the attestation.
    let mut claims = sample_claims();
    claims.source_revision = None;
    let envelope = make_envelope(&key, &claims, "acme", "worker:build-01", now());
    let mut relaxed = default_policy(&key, "worker:build-01");
    relaxed.required_claims = vec!["build_id".into(), "builder_identity".into()];
    assert!(verify_attestation(&envelope, &relaxed).is_ok());
}

#[test]
fn rejects_expired_and_not_yet_valid_keys() {
    let now_time = Utc::now();

    let expired_key =
        TestKey::new(1).with_window(now_time - Duration::days(20), now_time - Duration::days(5));
    let claims = sample_claims();
    let envelope = make_envelope(
        &expired_key,
        &claims,
        "acme",
        "worker:build-01",
        now_time - Duration::days(10),
    );
    let policy = default_policy(&expired_key, "worker:build-01");
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("expired"), "{error}");

    // A policy-pinned expiry is authoritative even when the envelope claims a
    // much longer key lifetime.
    let current_key = TestKey::new(2);
    let envelope = make_envelope(&current_key, &claims, "acme", "worker:build-01", now_time);
    let mut policy = default_policy(&current_key, "worker:build-01");
    policy.allowed_keys[0].not_before = Some(ts(now_time - Duration::hours(2)));
    policy.allowed_keys[0].expires_at = Some(ts(now_time - Duration::minutes(1)));
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("expired"), "{error}");

    // Expiry checks can be disabled explicitly.
    policy.reject_expired_keys = false;
    assert!(verify_attestation(&envelope, &policy).is_ok());

    let future_key =
        TestKey::new(3).with_window(now_time + Duration::hours(1), now_time + Duration::days(10));
    let envelope = make_envelope(&future_key, &claims, "acme", "worker:build-01", now_time);
    let policy = default_policy(&future_key, "worker:build-01");
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(
        error.to_string().contains("not yet valid")
            || error.to_string().contains("validity window"),
        "{error}"
    );
}

#[test]
fn rejects_retired_keys_by_default() {
    let (key, envelope) = valid_envelope();
    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_keys[0].status = Some(KeyStatus::Retired);
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("retired"), "{error}");
    policy.reject_retired_keys = false;
    assert!(verify_attestation(&envelope, &policy).is_ok());
}

#[test]
fn rejects_stale_or_future_attestations() {
    let key = TestKey::new(1).with_window(
        Utc::now() - Duration::hours(5),
        Utc::now() + Duration::days(30),
    );
    let claims = sample_claims();
    let old_envelope = make_envelope(
        &key,
        &claims,
        "acme",
        "worker:build-01",
        Utc::now() - Duration::hours(3),
    );
    let mut policy = default_policy(&key, "worker:build-01");
    policy.max_attestation_age_secs = Some(60);
    let error = verify_attestation(&old_envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("older than"), "{error}");

    policy.max_attestation_age_secs = Some(4 * 3600);
    assert!(verify_attestation(&old_envelope, &policy).is_ok());

    let future_envelope = make_envelope(
        &key,
        &claims,
        "acme",
        "worker:build-01",
        Utc::now() + Duration::hours(1),
    );
    let mut policy = default_policy(&key, "worker:build-01");
    policy.max_clock_skew_secs = 60;
    let error = verify_attestation(&future_envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("future"), "{error}");
}

#[test]
fn enforces_tenant_and_policy_version_allowlists() {
    let (key, envelope) = valid_envelope();

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_tenants = vec!["other-tenant".into()];
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("tenant"), "{error}");

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_tenants = vec!["acme".into()];
    assert!(verify_attestation(&envelope, &policy).is_ok());

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_policy_versions = vec!["00".repeat(32)];
    let error = verify_attestation(&envelope, &policy).unwrap_err();
    assert!(error.to_string().contains("policy version"), "{error}");

    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_policy_versions = vec![format!("sha256:{}", sample_claims().policy_version)];
    assert!(verify_attestation(&envelope, &policy).is_ok());
}

#[test]
fn validates_trust_policy_shape() {
    let (key, _) = valid_envelope();

    // No allowed keys.
    assert!(TrustPolicy::default().validate().is_err());

    // No builder restriction at all.
    let policy = TrustPolicy {
        allowed_keys: vec![TrustedKey::new(key.public_key.clone())],
        ..TrustPolicy::default()
    };
    let error = policy.validate().unwrap_err();
    assert!(error.to_string().contains("builder identities"), "{error}");

    // Unknown required claim.
    let mut policy = default_policy(&key, "worker:build-01");
    policy.required_claims.push("does_not_exist".into());
    let error = policy.validate().unwrap_err();
    assert!(error.to_string().contains("unknown claim"), "{error}");

    // Key id must match the public key.
    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_keys[0].key_id = Some("0000000000000000".into());
    let error = policy.validate().unwrap_err();
    assert!(error.to_string().contains("key id"), "{error}");

    // Invalid public key.
    let mut policy = default_policy(&key, "worker:build-01");
    policy.allowed_keys[0].public_key = "not-hex".into();
    assert!(policy.validate().is_err());

    // JSON round-trip.
    let policy = default_policy(&key, "worker:build-01");
    let json = serde_json::to_vec(&policy).unwrap();
    let parsed = TrustPolicy::from_json_slice(&json).unwrap();
    assert_eq!(policy, parsed);
}

#[test]
fn verify_attestation_at_uses_supplied_clock() {
    let (key, envelope) = valid_envelope();
    let policy = default_policy(&key, "worker:build-01");
    let later = Utc::now() + Duration::days(60);
    let error = verify_attestation_at(&envelope, &policy, later).unwrap_err();
    assert!(error.to_string().contains("expired"), "{error}");
}
