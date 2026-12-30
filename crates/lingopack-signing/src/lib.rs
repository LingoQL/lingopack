//! LingoPack artifact signing, build attestations, and consumer trust policy.
//!
//! This crate provides:
//!
//! - a file-backed Ed25519 signing key ring with key lifecycle (rotate,
//!   retire, revoke, expiry) and a pluggable KeyProvider abstraction with an
//!   external-command KMS bridge for operators that do not want long-lived
//!   private keys on workers;
//! - short-lived HMAC-SHA256 bearer tokens binding a worker subject, tenants,
//!   actions (sign, verify, read-keys, rotate, revoke) and expiry;
//! - the HTTP signing service binary lingopack-signing-service, with auth,
//!   authorization, rate limiting, and a loopback-by-default bind;
//! - signed build attestations binding source revision, plan digest,
//!   toolchain fingerprint, builder identity, policy version, artifact digest,
//!   SBOM digest, checksums/provenance digests and timestamp;
//! - a consumer trust policy verifier (allowed builders/keys, required
//!   claims, revocation, expiry, freshness, tenant/policy-version allowlists).
//!
//! The service never learns workers' long-lived signing keys: workers receive
//! only short-lived bearer tokens. Built-in TLS (rustls, PEM certificate and
//! key) is available via --tls-cert/--tls-key, and --tls-client-ca additionally
//! requires and verifies client certificates (mTLS). --tls-bind can serve HTTPS
//! on a second listener while --bind stays plain HTTP on loopback. Binds stay
//! loopback by default, and non-loopback binds require built-in TLS or an
//! explicit opt-in to a TLS-terminating reverse proxy. Sigstore/cosign keyless
//! signing remains an
//! optional external CLI flow (see docs/deployment/artifacts.md) and is not
//! emulated here.

pub mod attestation;
pub mod cli;
pub mod client;
pub mod keys;
pub mod server;
pub mod tls;
pub mod token;
pub mod trust;

pub const SERVICE_NAME: &str = "lingopack-signing-service";
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use attestation::{
    attestation_signing_payload, build_sign_request, canonical_json_bytes, normalize_sha256_hex,
    sbom_bundle_digest, sha256_hex, validate_attestation_against_metadata,
    validate_claims_against_provenance, validate_sign_request, validate_sign_response,
    verify_raw_ed25519, ArtifactClaims, ArtifactMetadataInput, BuildAttestation,
    SignArtifactRequest, SignArtifactResponse, SignFilePayload, SignedAttestation,
    SignedFileDigest, ValidatedSignRequest, VerifyAttestationRequest, ATTESTATION_FILE,
    ATTESTATION_MEDIA_TYPE, ATTESTATION_SCHEMA_VERSION, LOCAL_SIGNER_ID, PROVENANCE_FILE,
    REMOTE_SIGNER_ID, SIGNING_ALGORITHM,
};
pub use client::{normalize_service_url, RemoteSigningConfig, SigningClient};
pub use keys::{
    default_keyring_dir, key_id_for_public_key, provider_from_config, validate_key_record,
    ExternalCommandKeyProvider, FileKeyProvider, KeyError, KeyProvider, KeyRecord, KeyStatus,
    RotateOptions,
};
pub use server::{bind_listener, HttpRequest, HttpResponse, ServiceConfig, SigningService};
pub use token::{
    issue_token, mint_token, validate_token_secret, Action, TokenClaims, TokenError, TokenVerifier,
    MIN_TOKEN_SECRET_LEN, TOKEN_ISSUER, TOKEN_PREFIX, TOKEN_SCHEMA_VERSION,
};
pub use trust::{
    verify_attestation, verify_attestation_at, verify_attestation_for_output, TrustPolicy,
    TrustedKey, VerifiedAttestation, DEFAULT_REQUIRED_CLAIMS, KNOWN_CLAIMS,
};
