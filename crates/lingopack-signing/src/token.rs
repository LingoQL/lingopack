//! Short-lived HMAC-SHA256 bearer tokens issued by the signing operator.
//!
//! Token format: lps1.<base64url(payload JSON)>.<base64url(HMAC-SHA256)>
//! The MAC covers "lps1.<payload>" with a shared secret supplied through
//! LINGOPACK_SIGNING_TOKEN_SECRET or a secret file. Tokens bind the worker
//! subject, allowed tenants, allowed actions and an expiry timestamp.

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use lingopack_core::{LingoPackError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Bearer token version prefix.
pub const TOKEN_PREFIX: &str = "lps1";
/// Token payload schema version.
pub const TOKEN_SCHEMA_VERSION: u32 = 1;
/// Issuer value embedded in tokens minted by this crate.
pub const TOKEN_ISSUER: &str = "lingopack-signing-service";
/// Minimum HMAC secret length in bytes.
pub const MIN_TOKEN_SECRET_LEN: usize = 32;

/// Actions a token can authorize.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Sign,
    Verify,
    ReadKeys,
    Rotate,
    Revoke,
}

impl Action {
    pub const ALL: [Action; 5] = [
        Action::Sign,
        Action::Verify,
        Action::ReadKeys,
        Action::Rotate,
        Action::Revoke,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Sign => "sign",
            Action::Verify => "verify",
            Action::ReadKeys => "read-keys",
            Action::Rotate => "rotate",
            Action::Revoke => "revoke",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Action {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "sign" => Ok(Action::Sign),
            "verify" => Ok(Action::Verify),
            "read-keys" | "readkeys" => Ok(Action::ReadKeys),
            "rotate" => Ok(Action::Rotate),
            "revoke" => Ok(Action::Revoke),
            other => Err(format!(
                "unknown action '{other}' (expected sign, verify, read-keys, rotate, or revoke)"
            )),
        }
    }
}

/// Claims carried in a signing bearer token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenClaims {
    /// Schema version (1).
    pub v: u32,
    /// Unique token id (UUID v4).
    pub jti: String,
    /// Worker subject / builder identity the token authenticates.
    pub sub: String,
    /// Tenants the subject may act for.
    pub tenants: Vec<String>,
    /// Actions the subject may perform.
    pub actions: Vec<Action>,
    /// Issued-at, Unix seconds.
    pub iat: u64,
    /// Expiry, Unix seconds.
    pub exp: u64,
    /// Issuer identifier.
    pub iss: String,
}

impl TokenClaims {
    pub fn subject(&self) -> &str {
        &self.sub
    }

    pub fn has_action(&self, action: Action) -> bool {
        self.actions.contains(&action)
    }

    pub fn allows_tenant(&self, tenant: &str) -> bool {
        self.tenants.iter().any(|allowed| allowed == tenant)
    }
}

/// Errors returned while verifying a bearer token.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed bearer token")]
    Malformed,
    #[error("invalid bearer token signature")]
    InvalidSignature,
    #[error("bearer token is expired")]
    Expired,
    #[error("bearer token is not valid yet")]
    NotYetValid,
    #[error("bearer token lifetime exceeds the configured maximum")]
    TtlTooLong,
    #[error("invalid bearer token claims: {0}")]
    InvalidClaims(String),
}

impl From<TokenError> for LingoPackError {
    fn from(error: TokenError) -> Self {
        LingoPackError::Verification(error.to_string())
    }
}

/// Validate that an HMAC secret meets the minimum length requirement.
pub fn validate_token_secret(secret: &[u8]) -> Result<()> {
    if secret.len() < MIN_TOKEN_SECRET_LEN {
        return Err(LingoPackError::InvalidInput(format!(
            "signing token secret must be at least {MIN_TOKEN_SECRET_LEN} bytes"
        )));
    }
    Ok(())
}

/// Verify tokens and their TTL policy.
#[derive(Clone)]
pub struct TokenVerifier {
    secret: Vec<u8>,
    max_ttl_secs: u64,
    clock_skew_secs: u64,
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("secret", &"[REDACTED]")
            .field("max_ttl_secs", &self.max_ttl_secs)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .finish()
    }
}

impl TokenVerifier {
    pub fn new(
        secret: impl Into<Vec<u8>>,
        max_ttl_secs: u64,
        clock_skew_secs: u64,
    ) -> Result<Self> {
        let secret = secret.into();
        validate_token_secret(&secret)?;
        if max_ttl_secs == 0 {
            return Err(LingoPackError::InvalidInput(
                "max token TTL must be greater than zero".into(),
            ));
        }
        Ok(Self {
            secret,
            max_ttl_secs,
            clock_skew_secs,
        })
    }

    /// Verify a bearer token against the current wall clock.
    pub fn verify_now(&self, token: &str) -> std::result::Result<TokenClaims, TokenError> {
        self.verify(token, unix_now())
    }

    /// Verify a bearer token at the supplied Unix timestamp.
    pub fn verify(
        &self,
        token: &str,
        now_unix: u64,
    ) -> std::result::Result<TokenClaims, TokenError> {
        let token = token.trim();
        let mut parts = token.split('.');
        let prefix = parts.next().ok_or(TokenError::Malformed)?;
        let payload_part = parts.next().ok_or(TokenError::Malformed)?;
        let mac_part = parts.next().ok_or(TokenError::Malformed)?;
        if parts.next().is_some() || prefix != TOKEN_PREFIX {
            return Err(TokenError::Malformed);
        }
        let signing_input = format!("{prefix}.{payload_part}");
        let expected_mac = hmac_sha256(&self.secret, signing_input.as_bytes());
        let provided_mac = decode_b64url(mac_part).map_err(|_| TokenError::Malformed)?;
        if !constant_time_eq(&expected_mac, &provided_mac) {
            return Err(TokenError::InvalidSignature);
        }
        let payload_bytes = decode_b64url(payload_part).map_err(|_| TokenError::Malformed)?;
        let claims: TokenClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| TokenError::Malformed)?;
        validate_claims_shape(&claims).map_err(TokenError::InvalidClaims)?;
        if claims.exp <= now_unix {
            return Err(TokenError::Expired);
        }
        if claims.iat > now_unix.saturating_add(self.clock_skew_secs) {
            return Err(TokenError::NotYetValid);
        }
        let lifetime = claims.exp.saturating_sub(claims.iat);
        if lifetime == 0 || lifetime > self.max_ttl_secs {
            return Err(TokenError::TtlTooLong);
        }
        Ok(claims)
    }
}

/// Mint a token with a fresh id at the supplied issue time.
pub fn issue_token(
    secret: &[u8],
    subject: &str,
    tenants: &[String],
    actions: &[Action],
    ttl_secs: u64,
    now_unix: u64,
) -> Result<(String, TokenClaims)> {
    validate_token_secret(secret)?;
    if ttl_secs == 0 {
        return Err(LingoPackError::InvalidInput(
            "token TTL must be greater than zero".into(),
        ));
    }
    let claims = TokenClaims {
        v: TOKEN_SCHEMA_VERSION,
        jti: Uuid::new_v4().to_string(),
        sub: subject.trim().to_string(),
        tenants: tenants.iter().map(|t| t.trim().to_string()).collect(),
        actions: actions.to_vec(),
        iat: now_unix,
        exp: now_unix.saturating_add(ttl_secs),
        iss: TOKEN_ISSUER.into(),
    };
    validate_claims_shape(&claims).map_err(LingoPackError::InvalidInput)?;
    let token = mint_token(secret, &claims)?;
    Ok((token, claims))
}

/// Sign a claims structure as a bearer token.
pub fn mint_token(secret: &[u8], claims: &TokenClaims) -> Result<String> {
    validate_token_secret(secret)?;
    validate_claims_shape(claims).map_err(LingoPackError::InvalidInput)?;
    let payload = serde_json::to_vec(claims)?;
    let payload_part = encode_b64url(&payload);
    let signing_input = format!("{TOKEN_PREFIX}.{payload_part}");
    let mac = hmac_sha256(secret, signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", encode_b64url(&mac)))
}

/// Unix seconds for the current wall clock (clamped to zero).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn validate_claims_shape(claims: &TokenClaims) -> std::result::Result<(), String> {
    if claims.v != TOKEN_SCHEMA_VERSION {
        return Err(format!("unsupported token version {}", claims.v));
    }
    if claims.iss != TOKEN_ISSUER {
        return Err("unexpected token issuer".into());
    }
    if claims.jti.trim().is_empty() {
        return Err("token id is empty".into());
    }
    if claims.sub.trim().is_empty() || claims.sub.chars().any(char::is_control) {
        return Err("token subject is empty or invalid".into());
    }
    if claims.tenants.is_empty() {
        return Err("token must bind at least one tenant".into());
    }
    if claims.tenants.iter().any(|t| t.trim().is_empty()) {
        return Err("token tenant is empty".into());
    }
    if claims.actions.is_empty() {
        return Err("token must bind at least one action".into());
    }
    if claims.exp <= claims.iat {
        return Err("token expiry must be after issue time".into());
    }
    Ok(())
}

fn encode_b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64url(value: &str) -> std::result::Result<Vec<u8>, ()> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; BLOCK_SIZE];
    for index in 0..BLOCK_SIZE {
        inner_pad[index] ^= key_block[index];
        outer_pad[index] ^= key_block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let output = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&output);
    result
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}
