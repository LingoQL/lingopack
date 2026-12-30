mod common;

use lingopack_signing::{
    issue_token, mint_token, validate_token_secret, Action, TokenClaims, TokenError, TokenVerifier,
    TOKEN_ISSUER,
};

fn secret() -> Vec<u8> {
    b"test-signing-token-secret-0123456789abcdef-64-bytes-long".to_vec()
}

fn verifier(max_ttl: u64, skew: u64) -> TokenVerifier {
    TokenVerifier::new(secret(), max_ttl, skew).unwrap()
}

#[test]
fn mints_and_verifies_tokens_binding_subject_tenants_actions_expiry() {
    let now = 1_800_000_000u64;
    let tenants = vec!["acme".to_string(), "beta".to_string()];
    let actions = vec![Action::Sign, Action::Verify, Action::ReadKeys];
    let (token, claims) =
        issue_token(&secret(), "worker:build-01", &tenants, &actions, 600, now).unwrap();
    assert_eq!(claims.v, 1);
    assert_eq!(claims.sub, "worker:build-01");
    assert_eq!(claims.tenants, tenants);
    assert_eq!(claims.actions, actions);
    assert_eq!(claims.iat, now);
    assert_eq!(claims.exp, now + 600);
    assert_eq!(claims.iss, TOKEN_ISSUER);
    assert_eq!(claims.jti.len(), 36);
    assert!(token.starts_with("lps1."));

    let verifier = verifier(3600, 60);
    let verified = verifier.verify(&token, now + 10).unwrap();
    assert_eq!(verified, claims);
    assert_eq!(verified.subject(), "worker:build-01");
    assert!(verified.has_action(Action::Sign));
    assert!(!verified.has_action(Action::Revoke));
    assert!(verified.allows_tenant("acme"));
    assert!(!verified.allows_tenant("other"));
    assert!(
        verifier.verify_now(&token).is_err(),
        "token is from the future in wall-clock terms"
    );
}

#[test]
fn rejects_expired_tokens() {
    let now = 1_800_000_000u64;
    let (token, _) = issue_token(
        &secret(),
        "worker:1",
        &["acme".into()],
        &[Action::Sign],
        60,
        now,
    )
    .unwrap();
    let verifier = verifier(3600, 60);
    assert!(verifier.verify(&token, now + 59).is_ok());
    assert_eq!(verifier.verify(&token, now + 60), Err(TokenError::Expired));
    assert_eq!(verifier.verify(&token, now + 61), Err(TokenError::Expired));
}

#[test]
fn rejects_tampered_and_garbage_tokens() {
    let now = 1_800_000_000u64;
    let (token, claims) = issue_token(
        &secret(),
        "worker:1",
        &["acme".into()],
        &[Action::Sign],
        600,
        now,
    )
    .unwrap();
    let verifier = verifier(3600, 60);

    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);

    let mut tampered_payload = parts[1].to_string();
    let replacement = if tampered_payload.starts_with('A') {
        'B'
    } else {
        'A'
    };
    tampered_payload.replace_range(0..1, &replacement.to_string());
    let tampered = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    assert_eq!(
        verifier.verify(&tampered, now + 10),
        Err(TokenError::InvalidSignature)
    );

    let mut tampered_signature = parts[2].to_string();
    let replacement = if tampered_signature.starts_with('A') {
        'B'
    } else {
        'A'
    };
    tampered_signature.replace_range(0..1, &replacement.to_string());
    let tampered = format!("{}.{}.{}", parts[0], parts[1], tampered_signature);
    assert_eq!(
        verifier.verify(&tampered, now + 10),
        Err(TokenError::InvalidSignature)
    );

    assert_eq!(verifier.verify("garbage", now), Err(TokenError::Malformed));
    assert_eq!(
        verifier.verify("lps2.aaa.bbb", now),
        Err(TokenError::Malformed)
    );

    // A token signed with a different secret does not verify.
    let (other_token, _) = issue_token(
        b"another-signing-token-secret-0123456789abcdef-64-bytes-long",
        "worker:1",
        &["acme".into()],
        &[Action::Sign],
        600,
        now,
    )
    .unwrap();
    assert_eq!(
        verifier.verify(&other_token, now + 10),
        Err(TokenError::InvalidSignature)
    );

    // Re-encoding the payload to escalate actions breaks the MAC.
    let mut escalated = claims.clone();
    escalated.actions = vec![Action::Sign, Action::Rotate, Action::Revoke];
    let payload = serde_json::to_vec(&escalated).unwrap();
    use base64::Engine as _;
    let payload_part = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
    let forged = format!("lps1.{payload_part}.{}", parts[2]);
    assert_eq!(
        verifier.verify(&forged, now + 10),
        Err(TokenError::InvalidSignature)
    );
}

#[test]
fn enforces_max_ttl_and_clock_skew() {
    let now = 1_800_000_000u64;
    let (long_token, _) = issue_token(
        &secret(),
        "worker:1",
        &["acme".into()],
        &[Action::Sign],
        600,
        now,
    )
    .unwrap();
    let short_ttl_verifier = verifier(300, 60);
    assert_eq!(
        short_ttl_verifier.verify(&long_token, now + 10),
        Err(TokenError::TtlTooLong)
    );
    assert!(verifier(600, 60).verify(&long_token, now + 10).is_ok());

    // Issued slightly in the future: accepted only within clock skew.
    let (future_token, _) = issue_token(
        &secret(),
        "worker:1",
        &["acme".into()],
        &[Action::Sign],
        60,
        now + 30,
    )
    .unwrap();
    assert!(verifier(3600, 60).verify(&future_token, now).is_ok());
    assert_eq!(
        verifier(3600, 10).verify(&future_token, now),
        Err(TokenError::NotYetValid)
    );
}

#[test]
fn validates_secret_and_claim_shape() {
    assert!(validate_token_secret(b"short").is_err());
    assert!(validate_token_secret(&secret()).is_ok());
    assert!(TokenVerifier::new(b"short".to_vec(), 600, 60).is_err());
    assert!(TokenVerifier::new(secret(), 0, 60).is_err());

    let now = 1_800_000_000u64;
    assert!(issue_token(&secret(), " ", &["acme".into()], &[Action::Sign], 60, now).is_err());
    assert!(issue_token(&secret(), "worker:1", &[], &[Action::Sign], 60, now).is_err());
    assert!(issue_token(&secret(), "worker:1", &["acme".into()], &[], 60, now).is_err());
    assert!(issue_token(
        &secret(),
        "worker:1",
        &["acme".into()],
        &[Action::Sign],
        0,
        now
    )
    .is_err());

    let bad_claims = TokenClaims {
        v: 1,
        jti: "id".into(),
        sub: "worker:1".into(),
        tenants: vec!["acme".into()],
        actions: vec![Action::Sign],
        iat: now,
        exp: now,
        iss: TOKEN_ISSUER.into(),
    };
    assert!(mint_token(&secret(), &bad_claims).is_err());
}

#[test]
fn action_names_round_trip() {
    for (raw, action) in [
        ("sign", Action::Sign),
        ("verify", Action::Verify),
        ("read-keys", Action::ReadKeys),
        ("read_keys", Action::ReadKeys),
        ("ROTATE", Action::Rotate),
        ("revoke", Action::Revoke),
    ] {
        assert_eq!(raw.parse::<Action>().unwrap(), action);
        assert_eq!(action.to_string(), action.as_str());
    }
    assert!("explode".parse::<Action>().is_err());
    assert_eq!(
        serde_json::to_string(&Action::ReadKeys).unwrap(),
        "\"read-keys\""
    );
    assert_eq!(
        serde_json::from_str::<Action>("\"sign\"").unwrap(),
        Action::Sign
    );
    assert_eq!(Action::ALL.len(), 5);
}
