# Remote signing and trust policy

LingoPack supports local Ed25519 signing by default and an optional remote signing service so build workers do not hold long-lived artifact-signing private keys. The service, key ring, token and trust-verification commands are available both as `lingopack signing ...` and the standalone `lingopack-signing-service` binary.

## Run the signing service

```bash
export LINGOPACK_SIGNING_KEYRING_DIR="$PWD/signing-keyring"
export LINGOPACK_SIGNING_TOKEN_SECRET="$(openssl rand -hex 32)"

lingopack signing key rotate --tenant acme --ttl-days 90
lingopack signing token issue --subject worker:build-01 --tenant acme --action sign --ttl-secs 600
lingopack signing serve --tenant acme
```

On a worker, set `LINGOPACK_SIGNING_SERVICE_URL` and `LINGOPACK_SIGNING_TOKEN` (and `LINGOPACK_SIGNING_TENANT` if the token allows several tenants). Artifact export then:

- preflights an active key from the service;
- writes `metadata/attestation.json` and a `metadata/signature.bundle` with `signer: "lingopack-signing-service"`;
- never opens or creates the local signing key file;
- leaves existing local-signed outputs unchanged when both variables are unset.

Setting only one remote-signing variable is a hard error. `lingopack verify` accepts both local and service-signed outputs and checks the attestation binding to the build, provenance, SBOMs, checksums, artifact tree digest and public key.

## Attestation and trust policy

The signed attestation binds source revision and digest, plan digest, toolchain fingerprint, builder identity, policy version, tenant, artifact digest, SBOM digests, checksums/provenance digests and timestamp. Consumers can verify against a trust policy pinning allowed builders/keys, required claims, key validity window, revocation status, freshness/skew, allowed tenants and allowed policy versions:

```bash
lingopack signing verify --trust-policy trust-policy.json --output ./lingopack-output --json
```

Revoked, unknown or expired keys, unknown builders, missing source/policy claims and tampered digests are rejected. The Rust API also exposes `verify_artifacts_with_trust_policy` for the complete checksum/tree audit.

## Key lifecycle and KMS

- Keys are active, retired or revoked; rotation creates a new active key and retires the previous one; revocation is durable in the key ring and rejected by verifiers.
- File-backed keys live under the key ring directory with restrictive permissions and atomic locked writes. This is suitable for evaluation only if the host is trusted.
- For real custody, set `LINGOPACK_SIGNING_KMS_COMMAND` to an external command bridge implementing `generate-key` and `sign` as JSON stdin/stdout; the service keeps only public metadata and verifies returned signatures against the stored public key. No cloud-KMS-specific bridge is shipped, and revoke/retire must also be applied in the external KMS.
- The service uses short-lived HMAC bearer tokens with actions/tenant binding, per-subject rate limiting and a loopback-by-default bind. Non-loopback binds require explicit `--allow-non-loopback`.
- Sign/rotate/revoke/retire decisions append a JSONL audit record when `LINGOPACK_SIGNING_AUDIT_FILE` is set; with `LINGOPACK_SIGNING_AUDIT_FAIL_CLOSED=1`, a failed audit write trips the service and subsequent mutating requests return 503.

## Transport security

`lingopack signing serve` supports built-in HTTPS with `--tls-cert`/`--tls-key` (env `LINGOPACK_SIGNING_TLS_CERT`/`LINGOPACK_SIGNING_TLS_KEY`); non-loopback binds require TLS or the explicit `--allow-non-loopback` behind a trusted terminator. Clients and the artifact remote-signing path accept a custom CA through `--ca-cert` / `LINGOPACK_SIGNING_CA_CERT` (verification is never disabled). mTLS client certificates are not implemented yet.

## Current limitations


- mTLS client certificates are not implemented; one listener serves either plain HTTP or TLS (no dual-port mode). For strongest service-to-service identity terminate mutual TLS at a reverse proxy or pin client identities through scoped tokens plus trust policies.
- File-backed keys are not an HSM/KMS; the KMS bridge is the operator integration point.
- Token revocation is by short TTL or rotating the shared HMAC secret; there is no token denylist or distributed rate limiter.
- The audit trail is a local append-only JSONL file; use a monitored volume and the fail-closed switch for durable audit posture.
- Optional `--cosign` remains an external CLI integration (`cosign sign-blob` with ambient OIDC). The live Fulcio/Rekor OIDC flow is not validated in this repository, and `lingopack verify` does not validate Sigstore bundles. This service is not a transparency-log replacement or certified SLSA attestation.
