#!/usr/bin/env bash
# Example-only AWS KMS bridge for the LingoPack external-command signing provider.
#
# EXAMPLE, NOT LIVE-TESTED: this template was exercised against a stub AWS CLI
# only. It has not been run against a real AWS account or region. Review it,
# test it in a non-production account, and scope IAM permissions before use.
#
# Protocol (see crates/lingopack-signing/README.md):
#   aws-kms-sign-ed25519.sh generate-key < request.json  -> {"public_key":"<64 hex>"}
#   aws-kms-sign-ed25519.sh sign         < request.json  -> {"signature_hex":"<128 hex>"}
#
# Wire it into the signing service with:
#   export LINGOPACK_SIGNING_KMS_COMMAND=/absolute/path/to/aws-kms-sign-ed25519.sh
#
# Keys are AWS KMS asymmetric signing keys with key spec ECC_NIST_EDWARDS25519
# and key usage SIGN_VERIFY. Signing uses ED25519_SHA_512 with MessageType=RAW.
# Private key material never leaves KMS. Each key is addressed by the
# deterministic alias alias/$LINGOPACK_KMS_ALIAS_PREFIX-<key_id> and tagged
# with lingopack-managed and lingopack-key-id. The tenant is recorded in the
# KMS key description (AWS tag values reject some tenant characters).
#
# Credentials are resolved by the AWS CLI standard credential chain (shared
# profile, environment, web identity/IRSA, instance role). No credentials or
# secrets are embedded in, or accepted as arguments by, this script.
#
# Requirements: bash 4+, aws CLI v2, jq, openssl, xxd, od, mktemp.
# Environment:
#   AWS_REGION or AWS_DEFAULT_REGION   region for the KMS keys (required)
#   LINGOPACK_KMS_ALIAS_PREFIX         alias prefix, default "lingopack"
#
# Known limits:
#   * AWS KMS ED25519_SHA_512 requires MessageType=RAW and accepts at most 4096
#     message bytes per call. Requests above that size are rejected; measure
#     your real attestation and provenance sizes before relying on this.
#   * A partial failure after create-key (for example create-alias failing) can
#     leave an orphaned KMS key; clean it up manually.
#   * Revoking or retiring a key in the LingoPack key ring does not disable it
#     in KMS. Disable or schedule deletion of the KMS key as well.
#   * Suggested least-privilege actions for the caller: kms:CreateKey,
#     kms:CreateAlias, kms:TagResource, kms:GetPublicKey, kms:Sign, scoped to
#     the key/alias this bridge manages.
#   * The AWS KMS key id is not the LingoPack key id; the alias and the
#     lingopack-key-id tag provide the mapping. Do not delete aliases.

set -euo pipefail
umask 077
export AWS_PAGER=""
export AWS_CLI_AUTO_PROMPT=off

readonly ALIAS_PREFIX="${LINGOPACK_KMS_ALIAS_PREFIX:-lingopack}"
readonly MAX_MESSAGE_BYTES=4096
readonly SPKI_PREFIX="302a300506032b6570032100"

fail() {
  printf 'aws-kms-sign-ed25519: %s\n' "$*" >&2
  exit 1
}

command -v aws >/dev/null 2>&1 || fail "aws CLI not found on PATH"
command -v jq >/dev/null 2>&1 || fail "jq not found on PATH"
command -v openssl >/dev/null 2>&1 || fail "openssl not found on PATH"
command -v xxd >/dev/null 2>&1 || fail "xxd not found on PATH"

[[ $# -eq 1 ]] || fail "usage: $0 <generate-key|sign> (JSON request on stdin)"
readonly OPERATION="$1"
case "$OPERATION" in
  generate-key | sign) ;;
  *) fail "unsupported operation '$OPERATION' (expected generate-key or sign)" ;;
esac

[[ "$ALIAS_PREFIX" =~ ^[A-Za-z0-9_-]{1,40}$ ]] ||
  fail "LINGOPACK_KMS_ALIAS_PREFIX must match ^[A-Za-z0-9_-]{1,40}$"

if [[ -z "${AWS_REGION:-}" ]]; then
  [[ -n "${AWS_DEFAULT_REGION:-}" ]] || fail "AWS_REGION (or AWS_DEFAULT_REGION) must be set"
  export AWS_REGION="$AWS_DEFAULT_REGION"
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/lingopack-aws-kms.XXXXXXXX")"
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT HUP INT TERM

validate_tenant() {
  local tenant="$1"
  [[ -n "$tenant" && ${#tenant} -le 128 ]] ||
    fail "tenant must be a non-empty string of at most 128 characters"
  [[ "$tenant" != *[[:cntrl:]]* ]] || fail "tenant must not contain control characters"
}

validate_hex() {
  local value="$1" expected_length="$2" field="$3"
  [[ "$value" =~ ^[0-9a-f]+$ ]] || fail "$field must be lowercase hexadecimal"
  [[ ${#value} -eq "$expected_length" ]] ||
    fail "$field must be exactly $expected_length hex characters"
}

# Read a base64 DER SubjectPublicKeyInfo (as printed by the AWS CLI), require
# an Ed25519 key, and print the raw 32-byte public key as hex. Writes the raw
# key to <prefix>.raw.pub and the normalized SPKI to <prefix>.spki.norm.der.
spki_to_raw_hex() {
  local spki_b64="$1" prefix="$2" spki_hex
  printf '%s' "$spki_b64" | tr -d '\r\n' |
    openssl base64 -d -A -out "$prefix.spki.der" ||
    fail "cannot decode AWS KMS public key"
  openssl pkey -pubin -inform DER -in "$prefix.spki.der" -outform DER -out "$prefix.spki.norm.der" >/dev/null 2>&1 ||
    fail "AWS KMS public key is not a valid DER SubjectPublicKeyInfo"
  spki_hex="$(od -An -v -tx1 "$prefix.spki.norm.der" | tr -d ' \n')"
  [[ ${#spki_hex} -eq 88 && "$spki_hex" == "$SPKI_PREFIX"* ]] ||
    fail "AWS KMS public key is not an Ed25519 SubjectPublicKeyInfo"
  tail -c 32 "$prefix.spki.norm.der" > "$prefix.raw.pub"
  od -An -v -tx1 "$prefix.raw.pub" | tr -d ' \n'
}

# Bound and capture the JSON request: never accept unbounded stdin.
head -c 1048577 > "$tmp/request.json" || fail "cannot read request body from stdin"
request_bytes="$(wc -c < "$tmp/request.json" | tr -d ' ')"
[[ "$request_bytes" -le 1048576 ]] || fail "request body exceeds 1 MiB"
[[ "$request_bytes" -gt 0 ]] || fail "request body is empty"

if [[ "$OPERATION" == "generate-key" ]]; then
  jq -e '
    type == "object"
    and (keys | sort) == ["expires_at", "not_before", "operation", "tenant"]
    and .operation == "generate-key"
    and (.tenant | type == "string")
    and (.not_before | type == "string")
    and (.expires_at | type == "string")
  ' "$tmp/request.json" >/dev/null || fail "invalid generate-key request"
  tenant="$(jq -r '.tenant' "$tmp/request.json")"
  not_before="$(jq -r '.not_before' "$tmp/request.json")"
  expires_at="$(jq -r '.expires_at' "$tmp/request.json")"
  validate_tenant "$tenant"
  [[ "$not_before" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    fail "not_before must be an RFC 3339 UTC timestamp"
  [[ "$expires_at" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    fail "expires_at must be an RFC 3339 UTC timestamp"

  kms_key_id="$(aws kms create-key \
    --key-spec ECC_NIST_EDWARDS25519 \
    --key-usage SIGN_VERIFY \
    --description "LingoPack Ed25519 signing key for tenant ${tenant} (${not_before} to ${expires_at})" \
    --tags "TagKey=lingopack-managed,TagValue=true" \
    --query 'KeyMetadata.KeyId' --output text)" || fail "aws kms create-key failed"
  [[ -n "$kms_key_id" && "$kms_key_id" != "None" ]] ||
    fail "aws kms create-key returned no key id"

  aws kms get-public-key --key-id "$kms_key_id" --query PublicKey --output text > "$tmp/public.b64" ||
    fail "aws kms get-public-key failed"
  public_key_hex="$(spki_to_raw_hex "$(cat "$tmp/public.b64")" "$tmp/public")"
  validate_hex "$public_key_hex" 64 "public_key"
  key_id="$(openssl dgst -sha256 -r "$tmp/public.raw.pub" | cut -d' ' -f1 | cut -c1-16)"
  validate_hex "$key_id" 16 "key_id"
  alias_name="alias/${ALIAS_PREFIX}-${key_id}"

  aws kms create-alias --alias-name "$alias_name" --target-key-id "$kms_key_id" >/dev/null ||
    fail "aws kms create-alias failed for $alias_name; clean up KMS key $kms_key_id"
  aws kms tag-resource --key-id "$kms_key_id" \
    --tags "TagKey=lingopack-key-id,TagValue=${key_id}" >/dev/null ||
    fail "aws kms tag-resource failed for key $kms_key_id"
  printf '{"public_key":"%s"}\n' "$public_key_hex"
  exit 0
fi

jq -e '
  type == "object"
  and (keys | sort) == ["algorithm", "key_id", "message_hex", "operation", "public_key", "tenant"]
  and .operation == "sign"
  and (.tenant | type == "string")
  and (.key_id | type == "string")
  and (.public_key | type == "string")
  and (.algorithm | type == "string")
  and (.message_hex | type == "string")
' "$tmp/request.json" >/dev/null || fail "invalid sign request"
tenant="$(jq -r '.tenant' "$tmp/request.json")"
key_id="$(jq -r '.key_id' "$tmp/request.json")"
public_key="$(jq -r '.public_key' "$tmp/request.json")"
algorithm="$(jq -r '.algorithm' "$tmp/request.json")"
message_hex="$(jq -r '.message_hex' "$tmp/request.json")"
validate_tenant "$tenant"
validate_hex "$key_id" 16 "key_id"
validate_hex "$public_key" 64 "public_key"
[[ "$algorithm" == "ed25519" ]] || fail "algorithm must be ed25519"
[[ "$message_hex" =~ ^([0-9a-f]{2})+$ ]] ||
  fail "message_hex must be non-empty lowercase hexadecimal"
if [[ ${#message_hex} -gt $((MAX_MESSAGE_BYTES * 2)) ]]; then
  fail "message is $(( ${#message_hex} / 2 )) bytes; AWS KMS ED25519_SHA_512 RAW signing accepts at most ${MAX_MESSAGE_BYTES} bytes"
fi

alias_name="alias/${ALIAS_PREFIX}-${key_id}"
aws kms get-public-key --key-id "$alias_name" --query PublicKey --output text > "$tmp/public.b64" ||
  fail "aws kms get-public-key failed for $alias_name"
kms_public_key_hex="$(spki_to_raw_hex "$(cat "$tmp/public.b64")" "$tmp/public")"
if [[ "$kms_public_key_hex" != "$public_key" ]]; then
  fail "KMS key bound to $alias_name does not match the request public_key; refusing to sign"
fi

printf '%s' "$message_hex" | xxd -r -p > "$tmp/message.bin"
message_bytes="$(wc -c < "$tmp/message.bin" | tr -d ' ')"
[[ "$message_bytes" -le "$MAX_MESSAGE_BYTES" ]] ||
  fail "message exceeds ${MAX_MESSAGE_BYTES} bytes"

aws kms sign \
  --key-id "$alias_name" \
  --message "fileb://$tmp/message.bin" \
  --message-type RAW \
  --signing-algorithm ED25519_SHA_512 \
  --query Signature --output text > "$tmp/signature.b64" ||
  fail "aws kms sign failed for $alias_name"
tr -d '\r\n' < "$tmp/signature.b64" > "$tmp/signature.one"
openssl base64 -d -A -in "$tmp/signature.one" -out "$tmp/signature.bin" ||
  fail "cannot decode AWS KMS signature"
signature_bytes="$(wc -c < "$tmp/signature.bin" | tr -d ' ')"
[[ "$signature_bytes" -eq 64 ]] ||
  fail "AWS KMS returned a ${signature_bytes}-byte signature; expected a raw 64-byte Ed25519 signature"

openssl pkey -pubin -inform DER -in "$tmp/public.spki.der" -out "$tmp/public.pem" >/dev/null 2>&1 ||
  fail "cannot convert KMS public key to PEM"
openssl pkeyutl -verify -pubin -inkey "$tmp/public.pem" -rawin -in "$tmp/message.bin" -sigfile "$tmp/signature.bin" >/dev/null 2>&1 ||
  fail "AWS KMS signature does not verify against the request public_key"

signature_hex="$(od -An -v -tx1 "$tmp/signature.bin" | tr -d ' \n')"
validate_hex "$signature_hex" 128 "signature_hex"
printf '{"signature_hex":"%s"}\n' "$signature_hex"
