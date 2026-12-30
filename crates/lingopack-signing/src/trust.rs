//! Consumer-side trust policy and attestation verification.
//!
//! A trust policy pins the public keys and builder identities a consumer
//! accepts, the claims an attestation must carry, revocation information, and
//! expiry/freshness limits. Verification is fail-closed: the policy must
//! restrict at least one builder and one signing key.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use lingopack_core::{LingoPackError, Result};
use lingopack_security::canonical_root;
use lingopack_security::snapshot::{scan_source_tree, SourceSnapshotOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::attestation::{
    normalize_sha256_hex, parse_rfc3339, sbom_bundle_digest, sha256_hex,
    validate_attestation_against_metadata, verify_raw_ed25519, ArtifactMetadataInput,
    BuildAttestation, SignedAttestation, CHECKSUMS_FILE, PROVENANCE_FILE,
};
use crate::keys::KeyStatus;

/// Trust policy schema version.
pub const TRUST_POLICY_SCHEMA_VERSION: u32 = 1;

/// Claim names understood by required_claims.
pub const KNOWN_CLAIMS: &[&str] = &[
    "tenant",
    "build_id",
    "builder_identity",
    "source_revision",
    "source_digest",
    "plan_digest",
    "toolchain_fingerprint",
    "policy_version",
    "artifact_digest",
    "sbom_digest",
    "sbom_spdx_digest",
    "sbom_cyclonedx_digest",
    "checksums_sha256",
    "provenance_sha256",
    "timestamp",
];

/// Claims required when a policy does not specify required_claims.
pub const DEFAULT_REQUIRED_CLAIMS: &[&str] = KNOWN_CLAIMS;

/// A signing key (and optionally builder binding) accepted by a trust policy.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedKey {
    /// Optional key id. When set it must equal the key id in the attestation
    /// and the value derived from public_key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Ed25519 public key as 64 hex characters.
    pub public_key: String,
    /// Optional builder identity this key is limited to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder: Option<String>,
    /// Optional start of the accepted validity window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// Optional end of the accepted validity window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Key status copied from a key listing. Revoked keys are always rejected;
    /// retired keys are rejected when reject_retired_keys is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<KeyStatus>,
}

impl TrustedKey {
    pub fn new(public_key: impl Into<String>) -> Self {
        Self {
            key_id: None,
            public_key: public_key.into(),
            builder: None,
            not_before: None,
            expires_at: None,
            status: None,
        }
    }
}

/// Consumer trust policy for build attestations.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustPolicy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Allowed builder/worker identities. Supports the literal "*" wildcard;
    /// an empty list is only valid when every trusted key pins a builder.
    #[serde(default)]
    pub allowed_builders: Vec<String>,
    /// Signing keys accepted by this policy (required, non-empty).
    #[serde(default)]
    pub allowed_keys: Vec<TrustedKey>,
    /// Claims that must be present and non-empty in the attestation.
    #[serde(default = "default_required_claims")]
    pub required_claims: Vec<String>,
    /// Key ids explicitly revoked by this policy.
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    /// Public keys explicitly revoked by this policy (hex).
    #[serde(default)]
    pub revoked_public_keys: Vec<String>,
    /// Reject keys past their expiry (or before not_before, or attestations
    /// signed outside the key validity window).
    #[serde(default = "default_true")]
    pub reject_expired_keys: bool,
    /// Reject trusted keys marked retired.
    #[serde(default = "default_true")]
    pub reject_retired_keys: bool,
    /// Optional maximum age of the attestation timestamp in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attestation_age_secs: Option<u64>,
    /// Allowed future clock skew for the attestation timestamp.
    #[serde(default = "default_clock_skew")]
    pub max_clock_skew_secs: u64,
    /// Optional tenant allowlist.
    #[serde(default)]
    pub allowed_tenants: Vec<String>,
    /// Optional policy-version allowlist (SHA-256 hex, "sha256:" prefix allowed).
    #[serde(default)]
    pub allowed_policy_versions: Vec<String>,
}

fn default_schema_version() -> u32 {
    TRUST_POLICY_SCHEMA_VERSION
}

fn default_required_claims() -> Vec<String> {
    DEFAULT_REQUIRED_CLAIMS
        .iter()
        .map(|claim| (*claim).to_string())
        .collect()
}

fn default_true() -> bool {
    true
}

fn default_clock_skew() -> u64 {
    300
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            schema_version: TRUST_POLICY_SCHEMA_VERSION,
            allowed_builders: Vec::new(),
            allowed_keys: Vec::new(),
            required_claims: default_required_claims(),
            revoked_key_ids: Vec::new(),
            revoked_public_keys: Vec::new(),
            reject_expired_keys: true,
            reject_retired_keys: true,
            max_attestation_age_secs: None,
            max_clock_skew_secs: default_clock_skew(),
            allowed_tenants: Vec::new(),
            allowed_policy_versions: Vec::new(),
        }
    }
}

impl TrustPolicy {
    /// Load a policy from JSON bytes.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        let policy: TrustPolicy = serde_json::from_slice(bytes)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Load and validate a policy from a JSON file.
    pub fn from_path(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).map_err(|error| {
            LingoPackError::InvalidInput(format!(
                "cannot read trust policy {}: {error}",
                path.display()
            ))
        })?;
        Self::from_json_slice(&bytes)
    }

    /// Fail-closed structural validation of a trust policy.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != TRUST_POLICY_SCHEMA_VERSION {
            return Err(LingoPackError::InvalidInput(format!(
                "unsupported trust policy schema version {}",
                self.schema_version
            )));
        }
        if self.allowed_keys.is_empty() {
            return Err(LingoPackError::InvalidInput(
                "trust policy must allow at least one signing key".into(),
            ));
        }
        let builder_restricted = !self.allowed_builders.is_empty()
            || self.allowed_keys.iter().any(|key| key.builder.is_some());
        if !builder_restricted {
            return Err(LingoPackError::InvalidInput(
                "trust policy must restrict builder identities via allowed_builders or a key builder binding".into(),
            ));
        }
        for builder in &self.allowed_builders {
            if builder.trim().is_empty() {
                return Err(LingoPackError::InvalidInput(
                    "allowed_builders entries must not be empty".into(),
                ));
            }
        }
        for key in &self.allowed_keys {
            validate_trusted_key(key)?;
        }
        for claim in &self.required_claims {
            if !KNOWN_CLAIMS.contains(&claim.as_str()) {
                return Err(LingoPackError::InvalidInput(format!(
                    "trust policy requires unknown claim '{claim}'"
                )));
            }
        }
        for version in &self.allowed_policy_versions {
            if normalize_sha256_hex(version).is_none() {
                return Err(LingoPackError::InvalidInput(format!(
                    "allowed_policy_versions entry '{version}' is not a SHA-256 digest"
                )));
            }
        }
        for public_key in &self.revoked_public_keys {
            if normalize_sha256_hex(public_key).is_none() {
                return Err(LingoPackError::InvalidInput(format!(
                    "revoked_public_keys entry '{public_key}' is not a SHA-256 digest"
                )));
            }
        }
        if self
            .allowed_tenants
            .iter()
            .any(|tenant| tenant.trim().is_empty())
        {
            return Err(LingoPackError::InvalidInput(
                "allowed_tenants entries must not be empty".into(),
            ));
        }
        Ok(())
    }
}

fn validate_trusted_key(key: &TrustedKey) -> Result<()> {
    let public_bytes = crate::attestation::decode_public_key_hex(&key.public_key).map_err(|e| {
        LingoPackError::InvalidInput(format!("trust policy allowed key is invalid: {e}"))
    })?;
    let derived = lingopack_core::digest::Digest::sha256(public_bytes).short();
    if let Some(key_id) = &key.key_id {
        if key_id != &derived {
            return Err(LingoPackError::InvalidInput(format!(
                "trust policy key id '{key_id}' does not match its public key"
            )));
        }
    }
    if let Some(builder) = &key.builder {
        if builder.trim().is_empty() {
            return Err(LingoPackError::InvalidInput(
                "trusted key builder binding must not be empty".into(),
            ));
        }
    }
    let not_before = key
        .not_before
        .as_deref()
        .map(|value| parse_policy_time(value, "not_before"))
        .transpose()?;
    let expires_at = key
        .expires_at
        .as_deref()
        .map(|value| parse_policy_time(value, "expires_at"))
        .transpose()?;
    if let (Some(not_before), Some(expires_at)) = (not_before, expires_at) {
        if expires_at <= not_before {
            return Err(LingoPackError::InvalidInput(
                "trusted key expires_at must be after not_before".into(),
            ));
        }
    }
    Ok(())
}

fn parse_policy_time(value: &str, field: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|_| {
            LingoPackError::InvalidInput(format!(
                "trust policy {field} '{value}' is not a valid RFC 3339 timestamp"
            ))
        })
}

/// Result of a successful trust-policy verification.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub statement: BuildAttestation,
    pub key_id: String,
    pub public_key: String,
    pub builder_identity: String,
    pub tenant: String,
    pub timestamp: String,
    pub key_expires_at: String,
    /// Required claims that were checked and present.
    pub required_claims_verified: Vec<String>,
}

/// Verify an attestation against a trust policy using the current time.
pub fn verify_attestation(
    envelope: &SignedAttestation,
    policy: &TrustPolicy,
) -> Result<VerifiedAttestation> {
    verify_attestation_at(envelope, policy, Utc::now())
}

/// Verify an attestation against a trust policy at a supplied time. Rejects
/// invalid signatures, keys/builders outside the policy, revoked keys, expired
/// keys/attestations, forbidden tenants/policy versions, and missing required
/// claims.
pub fn verify_attestation_at(
    envelope: &SignedAttestation,
    policy: &TrustPolicy,
    now: DateTime<Utc>,
) -> Result<VerifiedAttestation> {
    policy.validate()?;
    envelope.verify_signature()?;
    let statement = &envelope.statement;
    if envelope.key_status != "active" {
        return Err(LingoPackError::Verification(format!(
            "attestation was not signed by an active key (status '{}')",
            envelope.key_status
        )));
    }
    let public_hex = envelope.public_key.trim().to_ascii_lowercase();
    let trusted_key = policy
        .allowed_keys
        .iter()
        .find(|key| {
            key.public_key.trim().eq_ignore_ascii_case(&public_hex)
                && key
                    .key_id
                    .as_deref()
                    .is_none_or(|key_id| key_id == envelope.key_id)
        })
        .ok_or_else(|| {
            LingoPackError::Verification(format!(
                "signing key '{}' is not allowed by the trust policy",
                envelope.key_id
            ))
        })?;

    // Builder identity checks: policy allowlist, then optional per-key binding.
    let builder = statement.builder_identity.as_str();
    if !policy.allowed_builders.is_empty()
        && !policy
            .allowed_builders
            .iter()
            .any(|allowed| allowed == "*" || allowed == builder)
    {
        return Err(LingoPackError::Verification(format!(
            "builder identity '{builder}' is not allowed by the trust policy"
        )));
    }
    if let Some(required_builder) = &trusted_key.builder {
        if required_builder != builder {
            return Err(LingoPackError::Verification(format!(
                "builder identity '{builder}' does not match the builder bound to signing key '{}'",
                envelope.key_id
            )));
        }
    }

    // Revocation: explicit lists and the key status copied into the policy.
    let revoked_public = policy.revoked_public_keys.iter().any(|key| {
        normalize_sha256_hex(key).as_deref() == normalize_sha256_hex(&public_hex).as_deref()
    });
    if policy
        .revoked_key_ids
        .iter()
        .any(|key_id| key_id == &envelope.key_id)
        || revoked_public
        || trusted_key.status == Some(KeyStatus::Revoked)
    {
        return Err(LingoPackError::Verification(format!(
            "signing key '{}' is revoked by the trust policy",
            envelope.key_id
        )));
    }
    if policy.reject_retired_keys && trusted_key.status == Some(KeyStatus::Retired) {
        return Err(LingoPackError::Verification(format!(
            "signing key '{}' is retired and rejected by the trust policy",
            envelope.key_id
        )));
    }

    // Expiry: intersect the policy key window with the signing-time metadata.
    let envelope_not_before = parse_rfc3339(&envelope.key_not_before, "key_not_before")?;
    let envelope_expires_at = parse_rfc3339(&envelope.key_expires_at, "key_expires_at")?;
    let policy_not_before = trusted_key
        .not_before
        .as_deref()
        .map(|value| parse_policy_time(value, "not_before"))
        .transpose()?;
    let policy_expires_at = trusted_key
        .expires_at
        .as_deref()
        .map(|value| parse_policy_time(value, "expires_at"))
        .transpose()?;
    let not_before = policy_not_before
        .map(|value| value.max(envelope_not_before))
        .unwrap_or(envelope_not_before);
    let expires_at = policy_expires_at
        .map(|value| value.min(envelope_expires_at))
        .unwrap_or(envelope_expires_at);
    let signed_at = parse_rfc3339(&statement.timestamp, "timestamp")?;
    if policy.reject_expired_keys {
        if now < not_before {
            return Err(LingoPackError::Verification(format!(
                "signing key '{}' is not yet valid",
                envelope.key_id
            )));
        }
        if now >= expires_at {
            return Err(LingoPackError::Verification(format!(
                "signing key '{}' has expired",
                envelope.key_id
            )));
        }
        if signed_at < not_before || signed_at >= expires_at {
            return Err(LingoPackError::Verification(format!(
                "attestation timestamp is outside the validity window of signing key '{}'",
                envelope.key_id
            )));
        }
    }

    // Freshness and clock skew.
    if signed_at > now + Duration::seconds(policy.max_clock_skew_secs.min(i64::MAX as u64) as i64) {
        return Err(LingoPackError::Verification(
            "attestation timestamp is in the future".into(),
        ));
    }
    if let Some(max_age) = policy.max_attestation_age_secs {
        let age = now.signed_duration_since(signed_at).num_seconds();
        if age > max_age as i64 {
            return Err(LingoPackError::Verification(format!(
                "attestation is older than the trust policy allows ({age}s > {max_age}s)"
            )));
        }
    }

    // Tenant and policy version allowlists.
    if !policy.allowed_tenants.is_empty()
        && !policy
            .allowed_tenants
            .iter()
            .any(|tenant| tenant == &statement.tenant)
    {
        return Err(LingoPackError::Verification(format!(
            "tenant '{}' is not allowed by the trust policy",
            statement.tenant
        )));
    }
    if !policy.allowed_policy_versions.is_empty() {
        let stated = normalize_sha256_hex(&statement.policy_version).ok_or_else(|| {
            LingoPackError::Verification(
                "attestation policy_version is not a SHA-256 digest".into(),
            )
        })?;
        let allowed = policy
            .allowed_policy_versions
            .iter()
            .any(|version| normalize_sha256_hex(version).as_deref() == Some(stated.as_str()));
        if !allowed {
            return Err(LingoPackError::Verification(format!(
                "policy version '{}' is not allowed by the trust policy",
                statement.policy_version
            )));
        }
    }

    // Required claims: present and non-empty.
    for claim in &policy.required_claims {
        let present = claim_value(statement, claim)
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
        if !present {
            return Err(LingoPackError::Verification(format!(
                "required claim '{claim}' is missing from the attestation"
            )));
        }
    }

    validate_statement_formats(statement)?;

    Ok(VerifiedAttestation {
        statement: statement.clone(),
        key_id: envelope.key_id.clone(),
        public_key: envelope.public_key.clone(),
        builder_identity: statement.builder_identity.clone(),
        tenant: statement.tenant.clone(),
        timestamp: statement.timestamp.clone(),
        key_expires_at: envelope.key_expires_at.clone(),
        required_claims_verified: policy.required_claims.clone(),
    })
}

fn claim_value<'a>(statement: &'a BuildAttestation, claim: &str) -> Option<&'a str> {
    match claim {
        "tenant" => Some(statement.tenant.as_str()),
        "build_id" => Some(statement.build_id.as_str()),
        "builder_identity" => Some(statement.builder_identity.as_str()),
        "source_revision" => statement.source_revision.as_deref(),
        "source_digest" => Some(statement.source_digest.as_str()),
        "plan_digest" => Some(statement.plan_digest.as_str()),
        "toolchain_fingerprint" => Some(statement.toolchain_fingerprint.as_str()),
        "policy_version" => Some(statement.policy_version.as_str()),
        "artifact_digest" => Some(statement.artifact_digest.as_str()),
        "sbom_digest" => Some(statement.sbom_digest.as_str()),
        "sbom_spdx_digest" => Some(statement.sbom_spdx_digest.as_str()),
        "sbom_cyclonedx_digest" => Some(statement.sbom_cyclonedx_digest.as_str()),
        "checksums_sha256" => Some(statement.checksums_sha256.as_str()),
        "provenance_sha256" => Some(statement.provenance_sha256.as_str()),
        "timestamp" => Some(statement.timestamp.as_str()),
        _ => None,
    }
}

fn validate_statement_formats(statement: &BuildAttestation) -> Result<()> {
    let digest_fields = [
        ("source_digest", &statement.source_digest),
        ("plan_digest", &statement.plan_digest),
        ("toolchain_fingerprint", &statement.toolchain_fingerprint),
        ("policy_version", &statement.policy_version),
        ("artifact_digest", &statement.artifact_digest),
        ("sbom_digest", &statement.sbom_digest),
        ("sbom_spdx_digest", &statement.sbom_spdx_digest),
        ("sbom_cyclonedx_digest", &statement.sbom_cyclonedx_digest),
        ("checksums_sha256", &statement.checksums_sha256),
        ("provenance_sha256", &statement.provenance_sha256),
    ];
    for (field, value) in digest_fields {
        if !value.trim().is_empty() && normalize_sha256_hex(value).is_none() {
            return Err(LingoPackError::Verification(format!(
                "attestation claim '{field}' is not a SHA-256 digest"
            )));
        }
    }
    if !statement.sbom_spdx_digest.trim().is_empty()
        && !statement.sbom_cyclonedx_digest.trim().is_empty()
        && !statement.sbom_digest.trim().is_empty()
    {
        let expected = sbom_bundle_digest(
            &statement.sbom_spdx_digest,
            &statement.sbom_cyclonedx_digest,
        )?;
        if normalize_sha256_hex(&statement.sbom_digest).as_deref() != Some(expected.as_str()) {
            return Err(LingoPackError::Verification(
                "attestation sbom_digest does not match its SBOM file digests".into(),
            ));
        }
    }
    Ok(())
}

/// Verify a complete artifact output directory against a consumer trust
/// policy: attestation signature and policy, attestation/claim binding to the
/// metadata and actual artifact tree digest, and signature.bundle consistency.
///
/// This complements the existing artifact verifier (which performs the full
/// checksum coverage walk and signature audit). It is the library entry point
/// for policy enforcement.
pub fn verify_attestation_for_output(
    output_dir: &Path,
    policy: &TrustPolicy,
) -> Result<VerifiedAttestation> {
    policy.validate()?;
    let output = canonical_root(output_dir)?;
    let metadata = output.join("metadata");
    let attestation_path = metadata.join("attestation.json");
    let attestation_bytes = fs::read(&attestation_path).map_err(|error| {
        LingoPackError::Verification(format!(
            "cannot read {}: {error}",
            attestation_path.display()
        ))
    })?;
    let envelope: SignedAttestation =
        serde_json::from_slice(&attestation_bytes).map_err(|error| {
            LingoPackError::Verification(format!("invalid attestation envelope: {error}"))
        })?;
    let verified = verify_attestation(&envelope, policy)?;

    let build_bytes = fs::read(metadata.join("build.json"))?;
    let build_json: Value = serde_json::from_slice(&build_bytes)?;
    let provenance_bytes = fs::read(metadata.join("provenance.json"))?;
    let provenance_json: Value = serde_json::from_slice(&provenance_bytes)?;
    let checksums_bytes = fs::read(metadata.join("checksums.txt"))?;
    let sbom_spdx = fs::read(metadata.join("sbom.spdx.json"))?;
    let sbom_cyclonedx = fs::read(metadata.join("sbom.cyclonedx.json"))?;
    let artifact_digest =
        scan_source_tree(&output.join("artifact"), &SourceSnapshotOptions::default())?.tree_digest;
    let input = ArtifactMetadataInput {
        artifact_digest: &artifact_digest.to_hex(),
        build_json: &build_json,
        provenance_json: &provenance_json,
        checksums: &checksums_bytes,
        provenance_bytes: &provenance_bytes,
        sbom_spdx: &sbom_spdx,
        sbom_cyclonedx: &sbom_cyclonedx,
    };
    validate_attestation_against_metadata(&envelope.statement, &input).map_err(|error| {
        if matches!(error, LingoPackError::Verification(_)) {
            error
        } else {
            LingoPackError::Verification(error.to_string())
        }
    })?;

    verify_signature_bundle(&metadata, &envelope, &checksums_bytes, &provenance_bytes)?;
    let public_key_hex = fs::read_to_string(metadata.join("public-key.hex"))?;
    if !public_key_hex
        .trim()
        .eq_ignore_ascii_case(envelope.public_key.trim())
    {
        return Err(LingoPackError::Verification(
            "metadata/public-key.hex does not match the attestation public key".into(),
        ));
    }
    Ok(verified)
}

fn verify_signature_bundle(
    metadata: &Path,
    envelope: &SignedAttestation,
    checksums_bytes: &[u8],
    provenance_bytes: &[u8],
) -> Result<()> {
    let bundle_bytes = fs::read(metadata.join("signature.bundle")).map_err(|error| {
        LingoPackError::Verification(format!("cannot read signature.bundle: {error}"))
    })?;
    let bundle: Value = serde_json::from_slice(&bundle_bytes).map_err(|error| {
        LingoPackError::Verification(format!("invalid signature.bundle JSON: {error}"))
    })?;
    if bundle["public_key"].as_str() != Some(envelope.public_key.as_str()) {
        return Err(LingoPackError::Verification(
            "signature.bundle public key does not match the attestation".into(),
        ));
    }
    if bundle["key_id"].as_str() != Some(envelope.key_id.as_str()) {
        return Err(LingoPackError::Verification(
            "signature.bundle key id does not match the attestation".into(),
        ));
    }
    let signatures = bundle["signatures"].as_array().ok_or_else(|| {
        LingoPackError::Verification("signature.bundle has no signature list".into())
    })?;
    let mut covered = BTreeSet::new();
    for sig in signatures {
        let name = sig["name"].as_str().ok_or_else(|| {
            LingoPackError::Verification("signature.bundle entry has no name".into())
        })?;
        let bytes = match name {
            CHECKSUMS_FILE => checksums_bytes.to_vec(),
            PROVENANCE_FILE => provenance_bytes.to_vec(),
            other => {
                return Err(LingoPackError::Verification(format!(
                    "signature.bundle contains unexpected file '{other}'"
                )))
            }
        };
        let expected_digest = sig["sha256"].as_str().unwrap_or("");
        if normalize_sha256_hex(expected_digest).as_deref() != Some(sha256_hex(&bytes).as_str()) {
            return Err(LingoPackError::Verification(format!(
                "signature.bundle digest mismatch for '{name}'"
            )));
        }
        let signature = sig["signature"].as_str().unwrap_or("");
        verify_raw_ed25519(&envelope.public_key, &bytes, signature).map_err(|_| {
            LingoPackError::Verification(format!(
                "signature.bundle signature is invalid for '{name}'"
            ))
        })?;
        covered.insert(name.to_string());
    }
    if !covered.contains(CHECKSUMS_FILE) || !covered.contains(PROVENANCE_FILE) {
        return Err(LingoPackError::Verification(
            "signature.bundle must cover metadata/checksums.txt and metadata/provenance.json"
                .into(),
        ));
    }
    Ok(())
}
