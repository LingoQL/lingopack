//! Build attestation statements and canonical signing payloads.
//!
//! The signing service signs a canonical JSON encoding (sorted object keys,
//! compact separators) of the signed envelope: the BuildAttestation statement
//! plus the signing key id, public key, and validity window. The payload is
//! prefixed with ATTESTATION_SIGNING_DOMAIN. The domain prefix separates
//! attestation signatures from the raw Ed25519 file signatures stored in
//! metadata/signature.bundle, so a signature produced for one purpose can
//! never be replayed for the other.

use std::collections::BTreeSet;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use lingopack_core::digest::Digest;
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};

/// Media type for the signed attestation envelope stored at
/// metadata/attestation.json.
pub const ATTESTATION_MEDIA_TYPE: &str = "application/vnd.lingopack.attestation.v1+json";
/// Media type of metadata/signature.bundle (shared with the local signer).
pub const SIGNATURE_BUNDLE_MEDIA_TYPE: &str = "application/vnd.lingopack.signature.v1+json";
/// Version of the attestation statement and envelope schema.
pub const ATTESTATION_SCHEMA_VERSION: u32 = 1;
/// Domain separator prepended to the canonical statement before signing.
pub const ATTESTATION_SIGNING_DOMAIN: &[u8] = b"lingopack-artifact-attestation-v1\n";
/// Signing algorithm identifier used across the service protocol.
pub const SIGNING_ALGORITHM: &str = "ed25519";
/// signature.bundle.signer value written for service-signed artifacts.
pub const REMOTE_SIGNER_ID: &str = "lingopack-signing-service";
/// signature.bundle.signer value written by the local Ed25519 signer.
pub const LOCAL_SIGNER_ID: &str = "local-ed25519";
/// Relative path of the checksums file inside an artifact output directory.
pub const CHECKSUMS_FILE: &str = "metadata/checksums.txt";
/// Relative path of the provenance file inside an artifact output directory.
pub const PROVENANCE_FILE: &str = "metadata/provenance.json";
/// Relative path of the attestation envelope inside an artifact output dir.
pub const ATTESTATION_FILE: &str = "metadata/attestation.json";
/// Relative path of the SBOM files (used to derive sbom_digest).
pub const SBOM_SPDX_FILE: &str = "sbom.spdx.json";
pub const SBOM_CYCLONEDX_FILE: &str = "sbom.cyclonedx.json";

/// Digest fields carried in an artifact attestation. The signing service fills
/// in tenant, builder_identity and timestamp; everything here comes from the
/// build that produced the artifact.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactClaims {
    pub build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    pub source_digest: String,
    pub plan_digest: String,
    pub toolchain_fingerprint: String,
    pub policy_version: String,
    pub artifact_digest: String,
    pub sbom_digest: String,
    pub sbom_spdx_digest: String,
    pub sbom_cyclonedx_digest: String,
    pub checksums_sha256: String,
    pub provenance_sha256: String,
}

impl ArtifactClaims {
    /// Return a normalized copy where every SHA-256 field is lowercase hex
    /// without the optional "sha256:" prefix.
    pub fn normalized(&self) -> Result<Self> {
        let mut claims = self.clone();
        for (value, field) in [
            (&mut claims.source_digest, "source_digest"),
            (&mut claims.plan_digest, "plan_digest"),
            (&mut claims.toolchain_fingerprint, "toolchain_fingerprint"),
            (&mut claims.policy_version, "policy_version"),
            (&mut claims.artifact_digest, "artifact_digest"),
            (&mut claims.sbom_digest, "sbom_digest"),
            (&mut claims.sbom_spdx_digest, "sbom_spdx_digest"),
            (&mut claims.sbom_cyclonedx_digest, "sbom_cyclonedx_digest"),
            (&mut claims.checksums_sha256, "checksums_sha256"),
            (&mut claims.provenance_sha256, "provenance_sha256"),
        ] {
            *value = normalize_sha256_hex(value).ok_or_else(|| {
                LingoPackError::InvalidInput(format!(
                    "claim '{field}' must be a SHA-256 hex digest"
                ))
            })?;
        }
        if claims.build_id.trim().is_empty() {
            return Err(LingoPackError::InvalidInput(
                "claim 'build_id' must not be empty".into(),
            ));
        }
        if let Some(revision) = &claims.source_revision {
            if revision.trim().is_empty() || revision.chars().any(char::is_control) {
                return Err(LingoPackError::InvalidInput(
                    "claim 'source_revision' must be a non-empty printable string".into(),
                ));
            }
        }
        let expected_sbom =
            sbom_bundle_digest(&claims.sbom_spdx_digest, &claims.sbom_cyclonedx_digest)?;
        if claims.sbom_digest != expected_sbom {
            return Err(LingoPackError::InvalidInput(
                "claim 'sbom_digest' does not match the SBOM file digests".into(),
            ));
        }
        Ok(claims)
    }
}

/// A signed, canonical build attestation statement.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildAttestation {
    pub schema_version: u32,
    pub tenant: String,
    pub build_id: String,
    /// Worker/identity bound to the bearer token that requested the signature.
    pub builder_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    pub source_digest: String,
    pub plan_digest: String,
    pub toolchain_fingerprint: String,
    pub policy_version: String,
    pub artifact_digest: String,
    pub sbom_digest: String,
    pub sbom_spdx_digest: String,
    pub sbom_cyclonedx_digest: String,
    pub checksums_sha256: String,
    pub provenance_sha256: String,
    /// RFC 3339 timestamp at which the signing service issued the signature.
    pub timestamp: String,
}

impl BuildAttestation {
    /// Build a statement from request claims plus service-supplied fields.
    pub fn from_claims(
        claims: ArtifactClaims,
        tenant: String,
        builder_identity: String,
        timestamp: String,
    ) -> Self {
        Self {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            tenant,
            build_id: claims.build_id,
            builder_identity,
            source_revision: claims.source_revision,
            source_digest: claims.source_digest,
            plan_digest: claims.plan_digest,
            toolchain_fingerprint: claims.toolchain_fingerprint,
            policy_version: claims.policy_version,
            artifact_digest: claims.artifact_digest,
            sbom_digest: claims.sbom_digest,
            sbom_spdx_digest: claims.sbom_spdx_digest,
            sbom_cyclonedx_digest: claims.sbom_cyclonedx_digest,
            checksums_sha256: claims.checksums_sha256,
            provenance_sha256: claims.provenance_sha256,
            timestamp,
        }
    }

    /// Project the statement back into the claim fields used for signing
    /// requests (tenant/builder/timestamp excluded).
    pub fn claims(&self) -> ArtifactClaims {
        ArtifactClaims {
            build_id: self.build_id.clone(),
            source_revision: self.source_revision.clone(),
            source_digest: self.source_digest.clone(),
            plan_digest: self.plan_digest.clone(),
            toolchain_fingerprint: self.toolchain_fingerprint.clone(),
            policy_version: self.policy_version.clone(),
            artifact_digest: self.artifact_digest.clone(),
            sbom_digest: self.sbom_digest.clone(),
            sbom_spdx_digest: self.sbom_spdx_digest.clone(),
            sbom_cyclonedx_digest: self.sbom_cyclonedx_digest.clone(),
            checksums_sha256: self.checksums_sha256.clone(),
            provenance_sha256: self.provenance_sha256.clone(),
        }
    }
}

/// Envelope written to metadata/attestation.json. The signature covers the
/// canonical statement, domain separated by ATTESTATION_SIGNING_DOMAIN.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAttestation {
    pub media_type: String,
    pub schema_version: u32,
    pub statement: BuildAttestation,
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
    pub signature: String,
    pub key_not_before: String,
    pub key_expires_at: String,
    /// Key status reported by the service at signing time (always active).
    pub key_status: String,
}

impl SignedAttestation {
    /// Canonical bytes that are signed by the service: the full envelope
    /// (statement plus key id, public key and key validity window), excluding
    /// the signature field itself.
    pub fn signing_payload(&self) -> Result<Vec<u8>> {
        attestation_signing_payload(self)
    }

    /// Verify the envelope shape, key id derivation, and Ed25519 signature.
    /// Trust policy decisions (allowed keys/builders, revocation, expiry) are
    /// applied separately by crate::trust::verify_attestation.
    pub fn verify_signature(&self) -> Result<()> {
        if self.media_type != ATTESTATION_MEDIA_TYPE {
            return Err(LingoPackError::Verification(
                "unsupported attestation media type".into(),
            ));
        }
        if self.schema_version != ATTESTATION_SCHEMA_VERSION {
            return Err(LingoPackError::Verification(format!(
                "unsupported attestation envelope schema version {}",
                self.schema_version
            )));
        }
        if self.statement.schema_version != ATTESTATION_SCHEMA_VERSION {
            return Err(LingoPackError::Verification(format!(
                "unsupported attestation statement schema version {}",
                self.statement.schema_version
            )));
        }
        if self.algorithm != SIGNING_ALGORITHM {
            return Err(LingoPackError::Verification(format!(
                "unsupported attestation signature algorithm '{}'",
                self.algorithm
            )));
        }
        let public_bytes = decode_public_key_hex(&self.public_key)?;
        let derived_key_id = Digest::sha256(public_bytes).short();
        if derived_key_id != self.key_id {
            return Err(LingoPackError::Verification(
                "attestation key id does not match its public key".into(),
            ));
        }
        let signature_bytes = hex::decode(self.signature.trim()).map_err(|_| {
            LingoPackError::Verification("attestation signature is not valid hex".into())
        })?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
            LingoPackError::Verification("attestation signature has an invalid length".into())
        })?;
        let verifying = VerifyingKey::from_bytes(&public_bytes).map_err(|_| {
            LingoPackError::Verification("attestation public key is not a valid Ed25519 key".into())
        })?;
        let payload = self.signing_payload()?;
        verifying
            .verify_strict(&payload, &signature)
            .map_err(|_| LingoPackError::Verification("attestation signature is invalid".into()))?;
        parse_rfc3339(&self.key_not_before, "key_not_before")?;
        parse_rfc3339(&self.key_expires_at, "key_expires_at")?;
        Ok(())
    }
}

/// A single file digest requested for the backward-compatible signature
/// bundle (metadata/signature.bundle).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignFilePayload {
    pub name: String,
    pub sha256: String,
    pub content_base64: String,
}

/// One raw Ed25519 file signature returned by the signing service.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedFileDigest {
    pub name: String,
    pub sha256: String,
    pub signature: String,
}

/// POST /v1/sign request body.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignArtifactRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Optional assertion of the caller identity. When present it must equal the
    /// authenticated token subject; the service always binds the token subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_identity: Option<String>,
    pub claims: ArtifactClaims,
    pub files: Vec<SignFilePayload>,
}

/// POST /v1/sign response body.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignArtifactResponse {
    pub schema_version: u32,
    pub signer: String,
    pub key_id: String,
    pub public_key: String,
    pub algorithm: String,
    pub attestation: SignedAttestation,
    pub file_signatures: Vec<SignedFileDigest>,
}

/// POST /v1/verify request body.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyAttestationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub attestation: SignedAttestation,
}

/// Build a sign request from claims plus the two files the service signs
/// verbatim (for the legacy-compatible signature bundle).
pub fn build_sign_request(
    tenant: Option<String>,
    claims: ArtifactClaims,
    checksums: &[u8],
    provenance: &[u8],
) -> Result<SignArtifactRequest> {
    let claims = claims.normalized()?;
    let checksums_sha = sha256_hex(checksums);
    let provenance_sha = sha256_hex(provenance);
    if claims.checksums_sha256 != checksums_sha {
        return Err(LingoPackError::InvalidInput(
            "claim 'checksums_sha256' does not match the checksums file".into(),
        ));
    }
    if claims.provenance_sha256 != provenance_sha {
        return Err(LingoPackError::InvalidInput(
            "claim 'provenance_sha256' does not match the provenance file".into(),
        ));
    }
    Ok(SignArtifactRequest {
        tenant,
        builder_identity: None,
        claims,
        files: vec![
            SignFilePayload {
                name: CHECKSUMS_FILE.into(),
                sha256: checksums_sha,
                content_base64: encode_base64(checksums),
            },
            SignFilePayload {
                name: PROVENANCE_FILE.into(),
                sha256: provenance_sha,
                content_base64: encode_base64(provenance),
            },
        ],
    })
}

/// Normalized claims plus decoded file payloads returned by
/// validate_sign_request.
pub type ValidatedSignRequest = (ArtifactClaims, Vec<(String, Vec<u8>)>);

/// Validate a sign request before signing. This is the service-side gate: it
/// checks the claim formats, SBOM digest binding, file contents/digests, and
/// that the provenance subject commits to the claimed artifact and plan.
///
/// Returns the normalized claims and the decoded file payloads in request
/// order.
pub fn validate_sign_request(request: &SignArtifactRequest) -> Result<ValidatedSignRequest> {
    let claims = request.claims.normalized()?;
    let mut files = Vec::with_capacity(request.files.len());
    let mut seen = BTreeSet::new();
    for file in &request.files {
        if !seen.insert(file.name.as_str()) {
            return Err(LingoPackError::InvalidInput(format!(
                "duplicate file payload '{}'",
                file.name
            )));
        }
        let expected = match file.name.as_str() {
            CHECKSUMS_FILE => &claims.checksums_sha256,
            PROVENANCE_FILE => &claims.provenance_sha256,
            other => {
                return Err(LingoPackError::InvalidInput(format!(
                    "signing service only signs checksums and provenance files, not '{other}'"
                )))
            }
        };
        let bytes = decode_base64(&file.content_base64)?;
        let actual = sha256_hex(&bytes);
        let claimed = normalize_sha256_hex(&file.sha256).ok_or_else(|| {
            LingoPackError::InvalidInput(format!("file '{}' sha256 is not valid hex", file.name))
        })?;
        if actual != claimed || actual != *expected {
            return Err(LingoPackError::InvalidInput(format!(
                "file '{}' content does not match the claimed digest",
                file.name
            )));
        }
        files.push((file.name.clone(), bytes));
    }
    for required in [CHECKSUMS_FILE, PROVENANCE_FILE] {
        if !seen.contains(required) {
            return Err(LingoPackError::InvalidInput(format!(
                "sign request is missing the '{required}' file payload"
            )));
        }
    }
    let provenance = files
        .iter()
        .find(|(name, _)| name == PROVENANCE_FILE)
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or_else(|| LingoPackError::InvalidInput("missing provenance file".into()))?;
    validate_claims_against_provenance(&claims, provenance)?;
    Ok((claims, files))
}

/// Validate that the claims are consistent with the provenance statement.
pub fn validate_claims_against_provenance(
    claims: &ArtifactClaims,
    provenance_bytes: &[u8],
) -> Result<()> {
    let provenance: Value = serde_json::from_slice(provenance_bytes)
        .map_err(|e| LingoPackError::InvalidInput(format!("provenance is not valid JSON: {e}")))?;
    let subject_digest = provenance
        .pointer("/subject/0/digest/sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LingoPackError::InvalidInput("provenance subject digest is missing".into())
        })?;
    require_digest_match(
        "artifact_digest",
        &claims.artifact_digest,
        subject_digest,
        "provenance subject",
    )?;
    let external = "/predicate/buildDefinition/externalParameters";
    require_json_digest_match(
        &provenance,
        &format!("{external}/plan_digest"),
        &claims.plan_digest,
        "plan_digest",
    )?;
    require_json_digest_match(
        &provenance,
        &format!("{external}/source/tree_digest"),
        &claims.source_digest,
        "source_digest",
    )?;
    require_json_digest_match(
        &provenance,
        &format!("{external}/toolchain_fingerprint"),
        &claims.toolchain_fingerprint,
        "toolchain_fingerprint",
    )?;
    let revision = provenance
        .pointer(&format!("{external}/source/revision"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if revision.as_deref() != claims.source_revision.as_deref() {
        return Err(LingoPackError::InvalidInput(
            "claim 'source_revision' does not match the provenance source revision".into(),
        ));
    }
    let invocation = provenance
        .pointer("/predicate/runDetails/metadata/invocationId")
        .and_then(Value::as_str);
    if invocation != Some(claims.build_id.as_str()) {
        return Err(LingoPackError::InvalidInput(
            "claim 'build_id' does not match the provenance invocation id".into(),
        ));
    }
    let policy_version = provenance
        .pointer("/predicate/buildDefinition/internalParameters/policy_version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LingoPackError::InvalidInput("provenance policy_version is missing".into())
        })?;
    require_digest_match(
        "policy_version",
        &claims.policy_version,
        policy_version,
        "provenance policy_version",
    )?;
    let byproducts = provenance
        .pointer("/predicate/runDetails/byproducts")
        .and_then(Value::as_array)
        .ok_or_else(|| LingoPackError::InvalidInput("provenance byproducts are missing".into()))?;
    let spdx = byproduct_digest(byproducts, SBOM_SPDX_FILE).ok_or_else(|| {
        LingoPackError::InvalidInput("provenance is missing the SPDX SBOM byproduct".into())
    })?;
    let cdx = byproduct_digest(byproducts, SBOM_CYCLONEDX_FILE).ok_or_else(|| {
        LingoPackError::InvalidInput("provenance is missing the CycloneDX SBOM byproduct".into())
    })?;
    require_digest_match(
        "sbom_spdx_digest",
        &claims.sbom_spdx_digest,
        spdx,
        "provenance SPDX byproduct",
    )?;
    require_digest_match(
        "sbom_cyclonedx_digest",
        &claims.sbom_cyclonedx_digest,
        cdx,
        "provenance CycloneDX byproduct",
    )?;
    let expected_sbom =
        sbom_bundle_digest(&claims.sbom_spdx_digest, &claims.sbom_cyclonedx_digest)?;
    if claims.sbom_digest != expected_sbom {
        return Err(LingoPackError::InvalidInput(
            "claim 'sbom_digest' does not match the SBOM byproduct digests".into(),
        ));
    }
    Ok(())
}

/// Inputs required to bind an attestation to the concrete metadata written
/// next to an exported artifact.
pub struct ArtifactMetadataInput<'a> {
    /// Hex artifact tree digest computed from artifact/.
    pub artifact_digest: &'a str,
    pub build_json: &'a Value,
    pub provenance_json: &'a Value,
    pub checksums: &'a [u8],
    pub provenance_bytes: &'a [u8],
    pub sbom_spdx: &'a [u8],
    pub sbom_cyclonedx: &'a [u8],
}

/// Verify that an attestation statement is consistent with the exported
/// build metadata and the actual artifact tree digest. This is an integrity
/// check only; trusted builders/keys are enforced by the trust policy.
pub fn validate_attestation_against_metadata(
    attestation: &BuildAttestation,
    input: &ArtifactMetadataInput<'_>,
) -> Result<()> {
    if attestation.schema_version != ATTESTATION_SCHEMA_VERSION {
        return Err(LingoPackError::Verification(format!(
            "unsupported attestation statement schema version {}",
            attestation.schema_version
        )));
    }
    let claims = attestation.claims().normalized().map_err(|e| {
        LingoPackError::Verification(format!("attestation claims are malformed: {e}"))
    })?;
    let actual_artifact = normalize_sha256_hex(input.artifact_digest).ok_or_else(|| {
        LingoPackError::Verification("actual artifact digest is malformed".into())
    })?;
    if claims.artifact_digest != actual_artifact {
        return Err(LingoPackError::Verification(
            "attestation artifact digest does not match the artifact tree".into(),
        ));
    }
    let build = input.build_json;
    if claims.build_id != build["build_id"].as_str().unwrap_or("") {
        return Err(LingoPackError::Verification(
            "attestation build id does not match build.json".into(),
        ));
    }
    let build_artifact = build["artifact"]["digest"].as_str().unwrap_or("");
    require_digest_match(
        "artifact_digest",
        &claims.artifact_digest,
        build_artifact,
        "build.json artifact digest",
    )?;
    let build_plan = build["plan_digest"].as_str().unwrap_or("");
    require_digest_match(
        "plan_digest",
        &claims.plan_digest,
        build_plan,
        "build.json plan_digest",
    )?;
    let build_source = build["source"]["tree_digest"].as_str().unwrap_or("");
    require_digest_match(
        "source_digest",
        &claims.source_digest,
        build_source,
        "build.json source digest",
    )?;
    let build_toolchain = build["toolchain_fingerprint"].as_str().unwrap_or("");
    require_digest_match(
        "toolchain_fingerprint",
        &claims.toolchain_fingerprint,
        build_toolchain,
        "build.json toolchain fingerprint",
    )?;
    let build_policy = build["execution"]["policy_version"].as_str().unwrap_or("");
    require_digest_match(
        "policy_version",
        &claims.policy_version,
        build_policy,
        "build.json policy version",
    )?;
    let build_revision = build["source"]["revision"].as_str();
    if build_revision != attestation.source_revision.as_deref() {
        return Err(LingoPackError::Verification(
            "attestation source revision does not match build.json".into(),
        ));
    }
    validate_claims_against_provenance(&claims, input.provenance_bytes).map_err(|e| {
        LingoPackError::Verification(format!("attestation/provenance mismatch: {e}"))
    })?;
    let provenance_subject = input
        .provenance_json
        .pointer("/subject/0/digest/sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    require_digest_match(
        "artifact_digest",
        &claims.artifact_digest,
        provenance_subject,
        "provenance subject",
    )?;
    let build_artifact_digest = normalize_sha256_hex(build_artifact).unwrap_or_default();
    if build_artifact_digest != actual_artifact {
        return Err(LingoPackError::Verification(
            "build.json artifact digest does not match the artifact tree".into(),
        ));
    }
    let checksums_sha = sha256_hex(input.checksums);
    if claims.checksums_sha256 != checksums_sha {
        return Err(LingoPackError::Verification(
            "attestation checksums digest does not match metadata/checksums.txt".into(),
        ));
    }
    let provenance_sha = sha256_hex(input.provenance_bytes);
    if claims.provenance_sha256 != provenance_sha {
        return Err(LingoPackError::Verification(
            "attestation provenance digest does not match metadata/provenance.json".into(),
        ));
    }
    if !checksums_lists_provenance(input.checksums, &provenance_sha) {
        return Err(LingoPackError::Verification(
            "metadata/checksums.txt does not list metadata/provenance.json with the signed digest"
                .into(),
        ));
    }
    let spdx_sha = sha256_hex(input.sbom_spdx);
    let cdx_sha = sha256_hex(input.sbom_cyclonedx);
    if claims.sbom_spdx_digest != spdx_sha || claims.sbom_cyclonedx_digest != cdx_sha {
        return Err(LingoPackError::Verification(
            "attestation SBOM digests do not match the exported SBOM files".into(),
        ));
    }
    let expected_sbom = sbom_bundle_digest(&spdx_sha, &cdx_sha)?;
    if claims.sbom_digest != expected_sbom {
        return Err(LingoPackError::Verification(
            "attestation sbom_digest does not match the exported SBOM files".into(),
        ));
    }
    parse_rfc3339(&attestation.timestamp, "timestamp")?;
    Ok(())
}

/// Validate that a sign response matches its request and carries valid
/// signatures. Used by clients before writing metadata.
pub fn validate_sign_response(
    request: &SignArtifactRequest,
    response: &SignArtifactResponse,
) -> Result<()> {
    if response.schema_version != ATTESTATION_SCHEMA_VERSION {
        return Err(LingoPackError::Verification(
            "signing service returned an unsupported response schema".into(),
        ));
    }
    if response.signer != REMOTE_SIGNER_ID {
        return Err(LingoPackError::Verification(format!(
            "signing service returned an unexpected signer id '{}'",
            response.signer
        )));
    }
    if response.algorithm != SIGNING_ALGORITHM {
        return Err(LingoPackError::Verification(
            "signing service returned an unsupported signature algorithm".into(),
        ));
    }
    response.attestation.verify_signature()?;
    if response.attestation.key_id != response.key_id
        || response.attestation.public_key != response.public_key
    {
        return Err(LingoPackError::Verification(
            "signing service response key fields are inconsistent".into(),
        ));
    }
    let statement = &response.attestation.statement;
    let expected_claims = request.claims.normalized()?;
    if statement.claims() != expected_claims {
        return Err(LingoPackError::Verification(
            "signing service signed claims that differ from the request".into(),
        ));
    }
    if let Some(tenant) = &request.tenant {
        if &statement.tenant != tenant {
            return Err(LingoPackError::Verification(
                "signing service signed a different tenant than requested".into(),
            ));
        }
    }
    if statement.builder_identity.trim().is_empty() {
        return Err(LingoPackError::Verification(
            "signing service returned an empty builder identity".into(),
        ));
    }
    if let Some(asserted) = &request.builder_identity {
        if &statement.builder_identity != asserted {
            return Err(LingoPackError::Verification(
                "signing service builder identity does not match the asserted identity".into(),
            ));
        }
    }
    parse_rfc3339(&statement.timestamp, "timestamp")?;
    for file in &request.files {
        let matching: Vec<&SignedFileDigest> = response
            .file_signatures
            .iter()
            .filter(|sig| sig.name == file.name)
            .collect();
        if matching.len() != 1 {
            return Err(LingoPackError::Verification(format!(
                "signing service returned {} signatures for '{}'",
                matching.len(),
                file.name
            )));
        }
        let sig = matching[0];
        let expected_digest = normalize_sha256_hex(&file.sha256).ok_or_else(|| {
            LingoPackError::Verification("request file digest is malformed".into())
        })?;
        let returned_digest = normalize_sha256_hex(&sig.sha256).ok_or_else(|| {
            LingoPackError::Verification("response file digest is malformed".into())
        })?;
        if returned_digest != expected_digest {
            return Err(LingoPackError::Verification(format!(
                "signing service returned a different digest for '{}'",
                file.name
            )));
        }
        let bytes = decode_base64(&file.content_base64)?;
        verify_raw_ed25519(&response.public_key, &bytes, &sig.signature).map_err(|_| {
            LingoPackError::Verification(format!(
                "signing service returned an invalid file signature for '{}'",
                file.name
            ))
        })?;
    }
    Ok(())
}

/// Verify a raw Ed25519 signature (hex) over message with a hex public key.
pub fn verify_raw_ed25519(public_key_hex: &str, message: &[u8], signature_hex: &str) -> Result<()> {
    let public_bytes = decode_public_key_hex(public_key_hex)?;
    let signature_bytes = hex::decode(signature_hex.trim())
        .map_err(|_| LingoPackError::Verification("signature is not valid hex".into()))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| LingoPackError::Verification("signature has an invalid length".into()))?;
    let verifying = VerifyingKey::from_bytes(&public_bytes).map_err(|_| {
        LingoPackError::Verification("public key is not a valid Ed25519 key".into())
    })?;
    verifying
        .verify_strict(message, &signature)
        .map_err(|_| LingoPackError::Verification("invalid Ed25519 signature".into()))?;
    Ok(())
}

/// Canonical signing payload: domain separator followed by canonical JSON of
/// the signed envelope (statement plus key id, public key, algorithm, and key
/// validity window; the signature field is excluded). Object keys are sorted
/// lexicographically with no insignificant whitespace.
pub fn attestation_signing_payload(envelope: &SignedAttestation) -> Result<Vec<u8>> {
    let value = serde_json::json!({
        "media_type": envelope.media_type,
        "schema_version": envelope.schema_version,
        "statement": &envelope.statement,
        "algorithm": envelope.algorithm,
        "key_id": envelope.key_id,
        "public_key": envelope.public_key,
        "key_not_before": envelope.key_not_before,
        "key_expires_at": envelope.key_expires_at,
        "key_status": envelope.key_status,
    });
    let canonical = canonical_json_bytes(&value);
    let mut payload = Vec::with_capacity(ATTESTATION_SIGNING_DOMAIN.len() + canonical.len());
    payload.extend_from_slice(ATTESTATION_SIGNING_DOMAIN);
    payload.extend_from_slice(&canonical);
    Ok(payload)
}

/// Deterministic JSON encoding with sorted object keys and no whitespace.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => out.extend_from_slice(number.to_string().as_bytes()),
        Value::String(text) => {
            out.extend_from_slice(serde_json::to_string(text).unwrap_or_default().as_bytes());
        }
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(serde_json::to_string(key).unwrap_or_default().as_bytes());
                out.push(b':');
                write_canonical_json(&map[key], out);
            }
            out.push(b'}');
        }
    }
}

/// Normalize a SHA-256 digest to lowercase bare hex (accepting an optional
/// "sha256:" prefix). Returns None when the value is not a 32-byte digest.
pub fn normalize_sha256_hex(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let hex_part = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex_part.to_ascii_lowercase())
}

/// SHA-256 of arbitrary bytes as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Combined SBOM digest: SHA-256 over canonical JSON of the two SBOM file
/// SHA-256 digests (object keys sorted: sbom.cyclonedx.json, sbom.spdx.json).
pub fn sbom_bundle_digest(spdx_sha256: &str, cyclonedx_sha256: &str) -> Result<String> {
    let spdx = normalize_sha256_hex(spdx_sha256)
        .ok_or_else(|| LingoPackError::InvalidInput("invalid SPDX SBOM digest".into()))?;
    let cdx = normalize_sha256_hex(cyclonedx_sha256)
        .ok_or_else(|| LingoPackError::InvalidInput("invalid CycloneDX SBOM digest".into()))?;
    let canonical = format!(r#"{{"sbom.cyclonedx.json":"{cdx}","sbom.spdx.json":"{spdx}"}}"#);
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Decode a hex Ed25519 public key into 32 bytes.
pub fn decode_public_key_hex(public_key_hex: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(public_key_hex.trim())
        .map_err(|_| LingoPackError::InvalidInput("public key is not valid hex".into()))?;
    if bytes.len() != 32 {
        return Err(LingoPackError::InvalidInput(
            "Ed25519 public key must be exactly 32 bytes".into(),
        ));
    }
    let mut array = [0u8; 32];
    array.copy_from_slice(&bytes);
    Ok(array)
}

/// Parse an RFC 3339 timestamp or return a verification error.
pub fn parse_rfc3339(value: &str, field: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|_| {
            LingoPackError::Verification(format!("{field} is not a valid RFC 3339 timestamp"))
        })
}

fn encode_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_base64(value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| LingoPackError::InvalidInput("file content is not valid base64".into()))
}

fn require_json_digest_match(
    provenance: &Value,
    pointer: &str,
    claimed: &str,
    field: &str,
) -> Result<()> {
    let value = provenance
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            LingoPackError::InvalidInput(format!("provenance is missing the {field} claim"))
        })?;
    require_digest_match(field, claimed, value, "provenance")
}

fn require_digest_match(field: &str, claimed: &str, actual: &str, source: &str) -> Result<()> {
    let claimed = normalize_sha256_hex(claimed).ok_or_else(|| {
        LingoPackError::InvalidInput(format!("claim '{field}' is not a SHA-256 digest"))
    })?;
    let actual = normalize_sha256_hex(actual).ok_or_else(|| {
        LingoPackError::InvalidInput(format!("{source} {field} is not a SHA-256 digest"))
    })?;
    if claimed != actual {
        return Err(LingoPackError::InvalidInput(format!(
            "claim '{field}' does not match the {source} value"
        )));
    }
    Ok(())
}

fn byproduct_digest<'a>(byproducts: &'a [Value], name: &str) -> Option<&'a str> {
    byproducts
        .iter()
        .find(|item| item["uri"].as_str() == Some(name))
        .and_then(|item| item["digest"]["sha256"].as_str())
}

fn checksums_lists_provenance(checksums: &[u8], provenance_sha: &str) -> bool {
    let text = String::from_utf8_lossy(checksums);
    for line in text.lines() {
        if let Some((digest, rest)) = line.split_once("  ") {
            if rest.trim() == PROVENANCE_FILE
                && normalize_sha256_hex(digest).as_deref() == Some(provenance_sha)
            {
                return true;
            }
        }
    }
    false
}
