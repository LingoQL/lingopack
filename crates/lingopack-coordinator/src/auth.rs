//! Short-lived HMAC-SHA256 bearer tokens for the coordinator HTTP API.
//!
//! Token format: `lp1.<base64url(payload)>.<base64url(hmac_sha256)>`. The MAC
//! covers the ASCII bytes of `lp1.<payload>` and is verified with the
//! constant-time comparison provided by `hmac::Mac::verify_slice`.
//!
//! Tokens are reusable within their lifetime (workers need to heartbeat, lease
//! and renew repeatedly). Replay protection for mutating requests comes from
//! execution-id/idempotency-key semantics and from the lease generation fence.
//! Tokens minted with single-use enabled additionally record their unique
//! `jti` in the coordinator so they are accepted for at most one request.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::Signer;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{CoordinatorError, Result};

/// Prefix of the signed token envelope.
pub const TOKEN_VERSION: &str = "lp1";
/// Prefix of the asymmetric Ed25519 token envelope.
pub const TOKEN_VERSION_ED25519: &str = "lp2";
/// Default token lifetime in seconds.
pub const DEFAULT_TOKEN_TTL_SECONDS: u64 = 3600;
/// Maximum accepted token lifetime in seconds (tokens are meant to be short-lived).
pub const MAX_TOKEN_TTL_SECONDS: u64 = 86_400;
/// Allowed clock skew for tokens issued slightly in the future.
pub const CLOCK_SKEW_SECONDS: u64 = 60;

const SIGNATURE_BYTES: usize = 32;
const MAX_TOKEN_BYTES: usize = 16 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Authorization role bound into a bearer token.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TokenRole {
    /// May register, heartbeat, lease, renew, complete and fail its own jobs.
    Worker,
    /// May submit, inspect and cancel jobs for its tenant.
    Client,
    /// Unrestricted coordinator operator.
    Admin,
}

/// Signed claims carried by a bearer token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenClaims {
    pub role: TokenRole,
    /// Human-readable subject (worker id, client name or admin name).
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tenants: Vec<String>,
    /// Issued-at time in Unix seconds.
    pub iat: u64,
    /// Expiry time in Unix seconds.
    pub exp: u64,
    /// Unique token id; required.
    pub jti: String,
    /// When true the coordinator accepts this token for at most one request.
    #[serde(default, skip_serializing_if = "is_false")]
    pub single_use: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn unauthorized(message: impl Into<String>) -> CoordinatorError {
    CoordinatorError::Unauthorized(message.into())
}

fn invalid_claims(message: impl Into<String>) -> CoordinatorError {
    CoordinatorError::InvalidInput(message.into())
}

/// Return the claim-shape validation error, if any.
fn claim_shape_error(claims: &TokenClaims) -> Option<String> {
    if claims.sub.trim().is_empty() {
        return Some("token subject is required".into());
    }
    if claims.jti.trim().is_empty() || claims.jti.len() > 256 {
        return Some("token jti is required".into());
    }
    if claims.exp <= claims.iat {
        return Some("token exp must be greater than iat".into());
    }
    if claims.exp.saturating_sub(claims.iat) > MAX_TOKEN_TTL_SECONDS {
        return Some("token lifetime exceeds the maximum".into());
    }
    match claims.role {
        TokenRole::Worker => {
            if claims.worker_id.as_deref().unwrap_or("").trim().is_empty() {
                return Some("worker token requires worker_id".into());
            }
            if claims.allowed_tenants.is_empty()
                || claims
                    .allowed_tenants
                    .iter()
                    .any(|tenant| tenant.trim().is_empty())
            {
                return Some("worker token requires at least one allowed tenant".into());
            }
        }
        TokenRole::Client => {
            if claims.tenant_id.as_deref().unwrap_or("").trim().is_empty() {
                return Some("client token requires tenant_id".into());
            }
        }
        TokenRole::Admin => {}
    }
    None
}

/// Sign claims into a bearer token.
///
/// Fails for an empty secret or malformed claims (for example a token lifetime
/// above [MAX_TOKEN_TTL_SECONDS]).
pub fn sign_token(secret: &[u8], claims: &TokenClaims) -> Result<String> {
    if secret.is_empty() {
        return Err(invalid_claims("auth secret must not be empty"));
    }
    if let Some(message) = claim_shape_error(claims) {
        return Err(invalid_claims(message));
    }
    let payload = serde_json::to_vec(claims)
        .map_err(|error| invalid_claims(format!("cannot serialize token claims: {error}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{TOKEN_VERSION}.{payload_b64}");
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| invalid_claims("invalid auth secret"))?;
    mac.update(signing_input.as_bytes());
    let signature = mac.finalize().into_bytes();
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Verify a bearer token at the given Unix timestamp.
///
/// Rejects malformed envelopes, invalid signatures, expired tokens, tokens
/// issued too far in the future and claims that do not match their role.
pub fn verify_token(secret: &[u8], token: &str, now_unix_secs: u64) -> Result<TokenClaims> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(unauthorized("bearer token is too large"));
    }
    let mut parts = token.split('.');
    let version = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let signature_b64 = parts.next().unwrap_or("");
    if parts.next().is_some()
        || version != TOKEN_VERSION
        || payload_b64.is_empty()
        || signature_b64.is_empty()
    {
        return Err(unauthorized("malformed bearer token"));
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| unauthorized("malformed bearer token signature"))?;
    if signature.len() != SIGNATURE_BYTES {
        return Err(unauthorized("malformed bearer token signature"));
    }
    let signing_input = format!("{version}.{payload_b64}");
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| unauthorized("invalid coordinator auth configuration"))?;
    mac.update(signing_input.as_bytes());
    // Constant-time verification of the full HMAC tag.
    mac.verify_slice(&signature)
        .map_err(|_| unauthorized("invalid bearer token signature"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| unauthorized("malformed bearer token payload"))?;
    let claims: TokenClaims = serde_json::from_slice(&payload)
        .map_err(|_| unauthorized("malformed bearer token payload"))?;
    if let Some(message) = claim_shape_error(&claims) {
        return Err(unauthorized(format!(
            "invalid bearer token claims: {message}"
        )));
    }
    if claims.exp <= now_unix_secs {
        return Err(unauthorized("bearer token has expired"));
    }
    if claims.iat > now_unix_secs.saturating_add(CLOCK_SKEW_SECONDS) {
        return Err(unauthorized("bearer token is not yet valid"));
    }
    Ok(claims)
}

/// Sign claims into an asymmetric `lp2` bearer token using an Ed25519 private
/// signing key. The issuer keeps the private key; coordinators verify with
/// only the corresponding public key, so a compromised verifier cannot mint
/// credentials.
pub fn sign_token_ed25519(
    signing_key: &ed25519_dalek::SigningKey,
    claims: &TokenClaims,
) -> Result<String> {
    if let Some(message) = claim_shape_error(claims) {
        return Err(invalid_claims(message));
    }
    let payload = serde_json::to_vec(claims)
        .map_err(|error| invalid_claims(format!("cannot serialize token claims: {error}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{TOKEN_VERSION_ED25519}.{payload_b64}");
    let signature = signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

/// Verify an `lp2` bearer token with the issuer's pinned public key.
pub fn verify_token_ed25519(
    public_key: &ed25519_dalek::VerifyingKey,
    token: &str,
    now_unix_secs: u64,
) -> Result<TokenClaims> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(unauthorized("bearer token is too large"));
    }
    let mut parts = token.split('.');
    let version = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let signature_b64 = parts.next().unwrap_or("");
    if parts.next().is_some()
        || version != TOKEN_VERSION_ED25519
        || payload_b64.is_empty()
        || signature_b64.is_empty()
    {
        return Err(unauthorized("malformed bearer token"));
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| unauthorized("malformed bearer token signature"))?;
    let signature = ed25519_dalek::Signature::from_slice(&signature_bytes)
        .map_err(|_| unauthorized("malformed bearer token signature"))?;
    let signing_input = format!("{version}.{payload_b64}");
    public_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| unauthorized("invalid bearer token signature"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| unauthorized("malformed bearer token payload"))?;
    let claims: TokenClaims = serde_json::from_slice(&payload)
        .map_err(|_| unauthorized("malformed bearer token payload"))?;
    if let Some(message) = claim_shape_error(&claims) {
        return Err(unauthorized(format!(
            "invalid bearer token claims: {message}"
        )));
    }
    if claims.exp <= now_unix_secs {
        return Err(unauthorized("bearer token has expired"));
    }
    if claims.iat > now_unix_secs.saturating_add(CLOCK_SKEW_SECONDS) {
        return Err(unauthorized("bearer token is not yet valid"));
    }
    Ok(claims)
}

/// Decode the payload of a token without checking its signature.
///
/// This is only useful for client-side hints such as deriving the worker id a
/// worker token is bound to. Never use it for authorization decisions.
pub fn decode_unverified(token: &str) -> Result<TokenClaims> {
    let mut parts = token.split('.');
    let version = parts.next().unwrap_or("");
    let payload_b64 = parts.next().unwrap_or("");
    let _signature = parts.next().unwrap_or("");
    if parts.next().is_some() || version != TOKEN_VERSION || payload_b64.is_empty() {
        return Err(unauthorized("malformed bearer token"));
    }
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| unauthorized("malformed bearer token payload"))?;
    serde_json::from_slice(&payload).map_err(|_| unauthorized("malformed bearer token payload"))
}

/// Build worker claims for the given identity and authorized tenants.
pub fn worker_claims(
    worker_id: &str,
    allowed_tenants: Vec<String>,
    iat: u64,
    ttl_seconds: u64,
    jti: String,
    single_use: bool,
) -> TokenClaims {
    TokenClaims {
        role: TokenRole::Worker,
        sub: worker_id.to_string(),
        worker_id: Some(worker_id.to_string()),
        tenant_id: None,
        allowed_tenants,
        iat,
        exp: iat.saturating_add(ttl_seconds),
        jti,
        single_use,
    }
}

/// Build client claims bound to one tenant.
pub fn client_claims(
    subject: &str,
    tenant_id: &str,
    iat: u64,
    ttl_seconds: u64,
    jti: String,
    single_use: bool,
) -> TokenClaims {
    TokenClaims {
        role: TokenRole::Client,
        sub: subject.to_string(),
        worker_id: None,
        tenant_id: Some(tenant_id.to_string()),
        allowed_tenants: Vec::new(),
        iat,
        exp: iat.saturating_add(ttl_seconds),
        jti,
        single_use,
    }
}

/// Build admin claims.
pub fn admin_claims(
    subject: &str,
    iat: u64,
    ttl_seconds: u64,
    jti: String,
    single_use: bool,
) -> TokenClaims {
    TokenClaims {
        role: TokenRole::Admin,
        sub: subject.to_string(),
        worker_id: None,
        tenant_id: None,
        allowed_tenants: Vec::new(),
        iat,
        exp: iat.saturating_add(ttl_seconds),
        jti,
        single_use,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Coordinator;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn sample_worker_claims() -> TokenClaims {
        worker_claims(
            "w1",
            vec!["acme".into()],
            1_000,
            60,
            "jti-worker".into(),
            false,
        )
    }

    fn sample_client_claims() -> TokenClaims {
        client_claims("builder", "acme", 1_000, 60, "jti-client".into(), false)
    }

    fn sign_raw(secret: &[u8], payload: &serde_json::Value) -> String {
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{TOKEN_VERSION}.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn token_round_trip_for_all_roles() {
        let claims = vec![
            sample_worker_claims(),
            sample_client_claims(),
            admin_claims("ops", 1_000, 60, "jti-admin".into(), false),
        ];
        for claims in claims {
            let token = sign_token(SECRET, &claims).unwrap();
            let verified = verify_token(SECRET, &token, 1_000).unwrap();
            assert_eq!(verified, claims);
        }
    }

    #[test]
    fn token_rejects_tampering_wrong_secret_and_malformed_input() {
        let claims = sample_worker_claims();
        let token = sign_token(SECRET, &claims).unwrap();
        assert!(verify_token(SECRET, &token, 1_000).is_ok());
        let parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut payload = parts[1].clone().into_bytes();
        payload[0] = if payload[0] == b'A' { b'B' } else { b'A' };
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            String::from_utf8(payload).unwrap(),
            parts[2]
        );
        let error = verify_token(SECRET, &tampered, 1_000).unwrap_err();
        assert!(matches!(error, CoordinatorError::Unauthorized(_)));
        assert!(error.to_string().contains("signature"));
        assert!(matches!(
            verify_token(b"another-secret-another-secret", &token, 1_000),
            Err(CoordinatorError::Unauthorized(_))
        ));
        for malformed in ["", "lp1", "lp1.abc", "lp1.abc.def", "v2.x.y", "lp1.."] {
            assert!(matches!(
                verify_token(SECRET, malformed, 1_000),
                Err(CoordinatorError::Unauthorized(_))
            ));
        }
    }

    #[test]
    fn ed25519_tokens_round_trip_separate_issuer_from_verifier() {
        let seed = [7u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key();
        let claims = sample_worker_claims();
        let token = sign_token_ed25519(&signing_key, &claims).unwrap();
        assert!(token.starts_with("lp2."));
        assert_eq!(
            verify_token_ed25519(&public_key, &token, 1_000).unwrap(),
            claims
        );
        // The verifier never needs the private key.
        assert_eq!(
            verify_token_ed25519(&public_key, &token, 1_000)
                .unwrap()
                .worker_id,
            Some("w1".to_string())
        );
        let parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut payload = parts[1].clone().into_bytes();
        payload[0] = if payload[0] == b'A' { b'B' } else { b'A' };
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            String::from_utf8(payload).unwrap(),
            parts[2]
        );
        assert!(matches!(
            verify_token_ed25519(&public_key, &tampered, 1_000),
            Err(CoordinatorError::Unauthorized(_))
        ));
        let other_public = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(verify_token_ed25519(&other_public, &token, 1_000).is_err());
    }

    #[test]
    fn token_expiry_and_not_before_are_enforced() {
        let claims = client_claims("builder", "acme", 1_000, 60, "jti-x".into(), false);
        let token = sign_token(SECRET, &claims).unwrap();
        assert!(verify_token(SECRET, &token, 1_000).is_ok());
        assert!(verify_token(SECRET, &token, 1_059).is_ok());
        let expired = verify_token(SECRET, &token, 1_060).unwrap_err();
        assert!(expired.to_string().contains("expired"));
        let future = client_claims("builder", "acme", 2_000, 60, "jti-y".into(), false);
        let future_token = sign_token(SECRET, &future).unwrap();
        assert!(matches!(
            verify_token(SECRET, &future_token, 1_000),
            Err(CoordinatorError::Unauthorized(_))
        ));
        // A small clock skew is tolerated, but not an arbitrary future iat.
        assert!(verify_token(SECRET, &future_token, 2_000 - CLOCK_SKEW_SECONDS).is_ok());
        assert!(verify_token(SECRET, &future_token, 2_000 - CLOCK_SKEW_SECONDS - 1).is_err());
    }

    #[test]
    fn token_claims_are_validated_for_role_and_lifetime() {
        let mut claims = sample_worker_claims();
        claims.worker_id = None;
        assert!(matches!(
            sign_token(SECRET, &claims),
            Err(CoordinatorError::InvalidInput(_))
        ));
        let mut claims = sample_worker_claims();
        claims.allowed_tenants.clear();
        assert!(sign_token(SECRET, &claims).is_err());
        let mut claims = client_claims("builder", "acme", 1_000, 60, "jti-c".into(), false);
        claims.tenant_id = Some("".into());
        assert!(sign_token(SECRET, &claims).is_err());
        let mut claims = sample_worker_claims();
        claims.jti = "  ".into();
        assert!(sign_token(SECRET, &claims).is_err());
        let mut claims = sample_worker_claims();
        claims.exp = claims.iat + MAX_TOKEN_TTL_SECONDS + 1;
        assert!(sign_token(SECRET, &claims).is_err());
        assert!(sign_token(b"", &sample_worker_claims()).is_err());

        // Even correctly signed tokens with invalid claims are rejected on verify.
        let mut invalid = serde_json::to_value(sample_worker_claims()).unwrap();
        invalid["worker_id"] = serde_json::Value::Null;
        let token = sign_raw(SECRET, &invalid);
        assert!(matches!(
            verify_token(SECRET, &token, 1_000),
            Err(CoordinatorError::Unauthorized(_))
        ));
        let mut invalid = serde_json::to_value(sample_worker_claims()).unwrap();
        invalid["jti"] = serde_json::Value::String(String::new());
        let token = sign_raw(SECRET, &invalid);
        assert!(verify_token(SECRET, &token, 1_000).is_err());
    }

    #[test]
    fn unverified_decode_only_reads_the_payload() {
        let token = sign_token(SECRET, &sample_worker_claims()).unwrap();
        let claims = decode_unverified(&token).unwrap();
        assert_eq!(claims.worker_id.as_deref(), Some("w1"));
        assert!(decode_unverified("not-a-token").is_err());
    }

    #[test]
    fn single_use_jti_registry_is_one_shot() {
        let coordinator = Coordinator::new();
        assert!(coordinator.consume_jti("jti-1", 1_060, 1_000_000).unwrap());
        assert!(!coordinator.consume_jti("jti-1", 1_060, 1_000_001).unwrap());
        assert!(coordinator.consume_jti("jti-2", 1_060, 1_000_002).unwrap());
        // Once the recorded expiry has passed, the jti is pruned and reusable.
        assert!(coordinator.consume_jti("jti-1", 2_000, 2_000_000).unwrap());
    }
}
