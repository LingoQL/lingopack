# lingopack-signing

Artifact signing service, key ring, build attestations, and consumer trust
policy for LingoPack.

This crate provides the library `lingopack_signing` and the operator binary
`lingopack-signing-service`. Workers never need long-lived private signing
keys: they present a short-lived bearer token to the signing service and
receive an Ed25519 attestation plus a signature bundle that the existing
`lingopack verify` path accepts.

## Components

- File-backed Ed25519 key ring with key ids, created/not_before/expires_at
  lifecycle metadata and active/retired/revoked status.
- Pluggable KeyProvider: FileKeyProvider (local secret files, 0600) and
  ExternalCommandKeyProvider (KMS bridge command; private keys never enter the
  service process).
- Short-lived HMAC-SHA256 bearer tokens binding subject, tenants, actions
  (sign, verify, read-keys, rotate, revoke) and expiry.
- HTTP signing service with authentication, authorization, per-subject fixed
  window rate limiting, loopback-by-default binding and bounded request bodies.
- Signed build attestation binding source revision, source digest, plan
  digest, toolchain fingerprint, builder/worker identity, policy version,
  artifact digest, SBOM digests, checksums/provenance digests and timestamp.
- Consumer trust policy verification (allowed builders/keys, required claims,
  revocation, expiry, freshness, tenant/policy-version allowlists).

## Quick start

```sh
# 1. Create or rotate the active key for a tenant (key ring defaults to
#    $XDG_CONFIG_HOME/lingopack/signing-keyring or ~/.config/lingopack/signing-keyring).
export LINGOPACK_SIGNING_KEYRING_DIR="$PWD/signing-keyring"
lingopack-signing-service key rotate --tenant acme --ttl-days 90

# 2. Configure the token HMAC secret (>= 32 bytes; file or environment).
export LINGOPACK_SIGNING_TOKEN_SECRET="$(openssl rand -hex 32)"

# 3. Mint short-lived tokens for workers and operators.
lingopack-signing-service token issue --subject worker:build-01 \
  --tenant acme --action sign --ttl-secs 600

# 4. Run the signing service on loopback (default 127.0.0.1:8787).
lingopack-signing-service serve --tenant acme

# 5. On the worker, point artifact export at the service.
export LINGOPACK_SIGNING_SERVICE_URL=http://127.0.0.1:8787
export LINGOPACK_SIGNING_TOKEN="<short-lived token>"
export LINGOPACK_SIGNING_TENANT=acme
lingopack build . --output ./lingopack-output

# 6. On the consumer, verify the existing artifact audit and the trust policy.
lingopack verify ./lingopack-output --trusted-public-key "$(cat ./lingopack-output/metadata/public-key.hex)"
lingopack-signing-service verify --output ./lingopack-output --trust-policy ./trust-policy.json
```

When LINGOPACK_SIGNING_SERVICE_URL and LINGOPACK_SIGNING_TOKEN are both set,
artifact export calls the signing service instead of loading
LINGOPACK_SIGNING_KEY_FILE (or the default local signing key). Setting only
one of the two is a hard error; unset both to keep the existing local Ed25519
behaviour. `LINGOPACK_SIGNING_TENANT` selects the tenant sent with requests
when the token binds more than one tenant.

Remote-signed outputs add two metadata files:

- `metadata/attestation.json` - signed build attestation envelope.
- `metadata/signature.bundle` with `"signer": "lingopack-signing-service"` -
  the same raw Ed25519 file signatures over checksums.txt and provenance.json
  that `lingopack verify` already checks. No CLI change is needed: the
  artifact verifier accepts both local-ed25519 and service-signed bundles and
  also checks that the attestation binds the exported metadata and artifact
  tree digest.

Local-signed outputs are unchanged: signer `"local-ed25519"`, no
attestation file.

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `LINGOPACK_SIGNING_KEYRING_DIR` | CLI/service | Key ring directory (also `--keyring`). |
| `LINGOPACK_SIGNING_KMS_COMMAND` | CLI/service | External KMS bridge executable (also `--kms-command`). |
| `LINGOPACK_SIGNING_TOKEN_SECRET` | CLI/service | HMAC token secret (>= 32 bytes). |
| `LINGOPACK_SIGNING_TOKEN_SECRET_FILE` | CLI/service | File holding the HMAC token secret (also `--token-secret-file`). |
| `LINGOPACK_SIGNING_BIND` | serve | Listen address; default 127.0.0.1:8787. |
| `LINGOPACK_SIGNING_TENANT` | CLI/service/worker | Default tenant or request tenant. |
| `LINGOPACK_SIGNING_SERVICE_URL` | artifact export | Signing service base URL (requires token). |
| `LINGOPACK_SIGNING_TOKEN` | artifact export | Short-lived bearer token. |
| `LINGOPACK_SIGNING_KEY_FILE` | artifact export (local) | Local long-lived key path; unused when remote signing is configured. |

## CLI

```text
lingopack-signing-service serve [--bind 127.0.0.1:8787] [--tenant T]
    [--rate-limit-requests 120] [--rate-limit-window-secs 60]
    [--max-token-ttl-secs 3600] [--clock-skew-secs 60]
    [--max-body-bytes 8388608] [--allow-non-loopback] [--quiet]
lingopack-signing-service key list|active|rotate|revoke|retire --tenant T ...
lingopack-signing-service token issue --subject SUBJECT --tenant T --action sign \
    [--ttl-secs 600] [--max-ttl-secs 3600]
lingopack-signing-service verify --trust-policy policy.json \
    (--output DIR | --attestation FILE [--artifact-dir DIR]) [--json]
```

Key administration commands operate directly on the key ring (or the KMS
bridge) and do not need the HTTP service to be running.

## HTTP API

All endpoints except `GET /v1/health` require
`Authorization: Bearer <token>` and a token that allows the action and the
tenant.

| Method and path | Action | Purpose |
| --- | --- | --- |
| `GET /v1/health` | none | Liveness and provider kind; no keys or secrets. |
| `POST /v1/sign` | sign | Sign an attestation and the checksums/provenance files. |
| `POST /v1/verify` | verify | Verify an attestation against the service key ring and revocation state. |
| `GET /v1/keys` | read-keys | List public key metadata for a tenant. |
| `GET /v1/keys/active` | sign or read-keys | Active public key metadata (needed before signing). |
| `GET /v1/keys/{key_id}` | read-keys | One public key record. |
| `POST /v1/keys/rotate` | rotate | Create a new active key and retire the previous active key. |
| `POST /v1/keys/{key_id}/retire` | rotate | Retire a key without marking it compromised. |
| `POST /v1/keys/{key_id}/revoke` | revoke | Revoke a key with an optional reason. |

Request bodies and responses are JSON. Private key bytes are never included in
any response or log line. The service logs only method, path, status (no
headers, bodies or tokens). Responses set `Cache-Control: no-store` and
errors carry `{"error": "...", "code": "..."}`. `429` responses include
`Retry-After`.

### Sign request validation

The service only signs well-formed artifact statements. It validates claim
digest formats, that sbom_digest is derived from the two SBOM digests, that
the checksums/provenance file contents match their claimed SHA-256 digests,
and that provenance.json commits to the claimed artifact digest, source
revision/digest, plan digest, toolchain fingerprint, policy version, build id
and both SBOM byproduct digests. builder_identity always comes from the
authenticated token subject; a request may assert it only if it matches.
The signing time and key metadata are filled in by the service. The signature
covers the canonical envelope (statement plus key id, public key, validity
window and algorithm), domain separated from raw file signatures.

## Authentication

Tokens are short-lived HMAC-SHA256 bearer tokens:

```text
lps1.<base64url(payload JSON)>.<base64url(HMAC-SHA256)>
```

The payload binds sub (worker/builder identity), tenants, actions (sign,
verify, read-keys, rotate, revoke), iat, exp, jti, iss and schema version.
Tokens are rejected when the MAC is invalid, they are expired or not yet valid
(clock skew applies), their lifetime exceeds --max-token-ttl-secs (default
3600), or they lack the action/tenant needed for the request. Mint tokens with
`token issue`; the secret comes from LINGOPACK_SIGNING_TOKEN_SECRET or
`--token-secret-file` (minimum 32 bytes). There is no token denylist: keep
TTLs short, rotate the shared secret to invalidate all outstanding tokens, and
never log or commit tokens.

## Key lifecycle

- active: may sign while not_before <= now < expires_at.
- retired: no longer signs; retained for historical verification.
- revoked: no longer signs and must be rejected by verifiers.

`key rotate` creates a new active key, defaults to a 90 day TTL
(`--ttl-days`), and by default retires the previous active key
(`--keep-previous-active` keeps it active). Rotation and explicit
retire/revoke remove the local private key file for retired/revoked keys.
Revocation is durable in the key ring; a revoked key cannot become active
again. Expired keys are skipped by active key selection and refused for
signing. Key ids are the first 16 hex characters of SHA-256 over the raw
Ed25519 public key (the same convention as the local signer), so
`lingopack verify` key-id checks keep working.

With FileKeyProvider, keyring.json contains public metadata only and secret
files live in `secrets/<key_id>.key` with mode 0600 (directory 0700). Files
with group/world-accessible permissions are refused. This is still a local
file-backed key: protect and back it up like any signing key, or use the KMS
bridge below.

### External command / KMS bridge

Set `--kms-command` (or `LINGOPACK_SIGNING_KMS_COMMAND`) to an
executable. The service then keeps only public key metadata in the key ring and
delegates signing and key generation to the command. The command receives the
operation name as argv[1] and one JSON object on stdin, and must print one JSON
object on stdout (diagnostics to stderr; a non-zero exit is an error):

- argv[1] = `generate-key`, stdin
  `{"operation":"generate-key","tenant":"acme","not_before":"...","expires_at":"..."}`
  -> stdout `{"public_key":"<64 hex>"}`.
  The bridge must retain the private key for the derived key id (the service
  records the public key and computes the key id).
- argv[1] = `sign`, stdin
  `{"operation":"sign","tenant":"acme","key_id":"...","public_key":"...","algorithm":"ed25519","message_hex":"..."}`
  -> stdout `{"signature_hex":"<128 hex>"}`. The service verifies the
  returned signature against the stored public key before accepting it.

Revoke/retire only update service-side key ring metadata; disable the key in
your KMS as well. A suitable bridge can wrap a cloud KMS asymmetric-sign call.
Private keys never enter the service process with this provider.

## Consumer trust policy

Example policy (pin public keys, builder identities and revocation state):

```json
{
  "schema_version": 1,
  "allowed_builders": ["worker:build-01"],
  "allowed_keys": [
    {
      "key_id": "0123456789abcdef",
      "public_key": "<64 hex chars>",
      "builder": "worker:build-01",
      "not_before": "2026-01-01T00:00:00Z",
      "expires_at": "2026-04-01T00:00:00Z",
      "status": "active"
    }
  ],
  "required_claims": [
    "tenant", "build_id", "builder_identity", "source_revision", "source_digest",
    "plan_digest", "toolchain_fingerprint", "policy_version", "artifact_digest",
    "sbom_digest", "sbom_spdx_digest", "sbom_cyclonedx_digest",
    "checksums_sha256", "provenance_sha256", "timestamp"
  ],
  "revoked_key_ids": [],
  "revoked_public_keys": [],
  "reject_expired_keys": true,
  "reject_retired_keys": true,
  "max_attestation_age_secs": 86400,
  "max_clock_skew_secs": 300,
  "allowed_tenants": ["acme"],
  "allowed_policy_versions": ["<64 hex sha256>"]
}
```

Semantics:

- allowed_keys is required and non-empty; public keys are pinned. key_id, when
  present, must match the key id derived from public_key.
- Builders must be restricted: non-empty allowed_builders (the literal "*"
  wildcard allows any builder) or a per-key builder binding. Allowed builder
  lists and per-key bindings are both enforced.
- revoked_key_ids, revoked_public_keys and a trusted key entry with
  "status": "revoked" reject the attestation. Retired entries are rejected
  when reject_retired_keys is true (default).
- Key validity is the intersection of the envelope's signed key window and
  trusted-key not_before/expires_at (when present). With reject_expired_keys
  (default) the key must be valid now and the attestation timestamp must fall
  inside the validity window. Attestations whose timestamp is older than
  max_attestation_age_secs or further in the future than max_clock_skew_secs
  are rejected.
- required_claims must be present and non-empty; unknown claim names make the
  policy invalid (fail closed). The default list is all statement claims.
- allowed_tenants and allowed_policy_versions are optional allowlists.

Verify with the CLI or library:

```sh
lingopack-signing-service verify --trust-policy policy.json --output ./lingopack-output
lingopack-signing-service verify --trust-policy policy.json --attestation metadata/attestation.json --artifact-dir ./lingopack-output/artifact
```

The signing-crate CLI checks attestation signature, policy, claim binding to
build.json/provenance/SBOM files, the actual artifact tree digest, the
signature bundle's file signatures and public-key.hex. The artifact crate also
exposes verify_artifacts_with_trust_policy(output_dir, &policy), which
additionally runs the full checksum coverage audit. Use
`lingopack verify ./lingopack-output` for the complete existing audit. The
trust policy path only applies to service-signed outputs (it requires
metadata/attestation.json); local-signed outputs have no attestation.

## TLS, bind and network posture

Built-in TLS is not implemented in this build: the workspace has no TLS server
stack. The service binds loopback by default (127.0.0.1:8787) and refuses
non-loopback addresses unless --allow-non-loopback is passed. The
--tls-cert/--tls-key flags are recognised but return an explicit unsupported
error. For remote workers, terminate TLS at a reverse proxy (or use an SSH
tunnel/VPN) and pass --allow-non-loopback only behind that terminator. The
service has no built-in user database; the HMAC token is the sole bearer
credential.

Rate limiting is basic and single-process: a fixed-window counter per token
subject (and per peer IP for unauthenticated requests), default 120 requests
per 60 seconds, returning HTTP 429 with Retry-After. It is not shared across
replicas and resets on restart. Request bodies are capped at 8 MiB by default
and headers at 64 KiB; connections have read/write timeouts.

## Cosign / keyless status

Sigstore/cosign keyless signing is not implemented here and no live OIDC flow
is emulated or validated. The existing optional external cosign CLI behaviour
(`lingopack build --cosign` invoking the operator-installed cosign binary
and recording metadata/cosign.bundle + cosign.json) is unchanged. Verification
of those bundles remains an external cosign verify-blob step, not part of
lingopack verify. This signing service issues its own Ed25519 attestations
under its own key ring and trust policy; it is not a Sigstore transparency-log
substitute and not a formally certified SLSA attestation.

## Residual risks and limitations

- File-backed Ed25519 keys are only as protected as the host filesystem and
  the service process. Use the external-command/KMS bridge for real HSM/KMS
  custody; this repository does not ship a cloud KMS implementation.
- No built-in TLS; loopback is the trusted deployment boundary unless a TLS
  reverse proxy is in front.
- Tokens are bearer credentials with no revocation list; short TTLs and
  rotating the HMAC secret are the revocation mechanism.
- Rate limiting and the key ring lock are per-host, not distributed/HA. Key
  ring writes are atomic (temp file + rename) and serialized with a file lock.
- /v1/verify checks service-side key state at request time; consumers should
  still pin allowed keys/revocations in their own trust policy.
- Key revocation/expiry are only observed by a consumer through its trust
  policy (or by calling the service). There is no transparency log or
  push-based revocation distribution.
- The attestation is an in-toto-shaped statement with the fields listed above;
  it is not a certified SLSA provenance attestation.
