# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.0.x   | Security fixes on a best-effort basis; pre-1.0 API may change |

## Reporting a vulnerability

Please do **not** open a public issue for suspected vulnerabilities. Report
them privately through GitHub Security Advisories for the repository
(`LingoQL/lingopack` → Security → Advisories → Report a vulnerability). If
advisory reporting is unavailable, contact the maintainers through the
organization's public profile.

Include: affected version/commit, host OS and architecture, backend and policy,
a minimal reproducer, observed vs expected behavior, and any known impact.

We aim to acknowledge reports within 3 business days and provide a remediation
plan or explanation within 10 business days. Please allow time for a fix
before public disclosure.

## Security model in one paragraph

LingoPack treats repository source as untrusted. Default standalone builds run
in a non-root, read-restricted, network-denied sandbox with a scrubbed
environment, workspace-only writes, resource limits, and no host runtime
socket. Secrets are delivered only through a filtered child environment and
are never written to plans, caches, or exported artifacts; logs are redacted.
Artifacts are checksummed, signed, and independently verifiable. These are
implemented controls, not a guarantee against every kernel or supply-chain
attack; see [the threat model](docs/security/threat-model.md) and the
[security test report](reports/security-test-report.md) for residual risks and
which backends were exercised on which hosts.

## What we explicitly do not claim

- Firecracker microVM host/guest code paths are implemented and the workspace-disk
  round-trip passes Linux CI, but KVM boot/stage lifecycle and escape testing have
  not been runtime-validated in this release. The backend fails closed without
  KVM, e2fsprogs and an operator-provisioned kernel/rootfs containing the guest
  agent, and must not be treated as a validated production boundary yet.
- Network allowlists are enforced for the Docker backend by a host-controlled
  gateway on an internal container network (hostname/wildcard/IP/CIDR policy,
  optional per-entry port restrictions, bounded request headers, private and
  metadata range blocking, validated resolved-IP connections and JSONL audit
  logs with optional fail-closed mode and per-connection byte budgets). OCI,
  Seatbelt, Bubblewrap and microVM fail closed for allowlist policies. HTTPS
  tunnels require the TLS ClientHello SNI to match the CONNECT hostname and
  allowlist (IP-literal targets require any present SNI to be allowlisted or
  equal the IP), non-TLS CONNECT tunnels are denied unless explicitly opted in,
  an opt-in DNS sinkhole (`LINGOPACK_EGRESS_DNS_SINKHOLE=1`) removes DNS-label
  exfiltration, and an optional Linux nftables helper is provided for host
  firewalling (not validated on a live Linux host).
- Optional cosign integration invokes the operator-supplied `cosign sign-blob`
  command with ambient OIDC credentials; the local stub-binary flow is tested,
  but a live Fulcio/Rekor OIDC signing flow is not validated in repository
  evidence. Default Ed25519 signatures are local-key signatures, and the remote
  signing service supports built-in rustls HTTPS (`--tls-cert`/`--tls-key`) plus
  client CA pinning via `LINGOPACK_SIGNING_CA_CERT`, optional dual plain/TLS
  listeners (`--tls-bind`), and mandatory mTLS client certificates
  (`--tls-client-ca`) with client identities for signing clients/artifact
  remote signing. There is no managed KMS/HSM, revocation or transparency-log
  service in this release.
- The distributed coordinator requires signed bearer credentials and supports
  symmetric HMAC or asymmetric Ed25519 tokens, Postgres-backed state with a
  fail-closed NoTls guardrail, lease-generation fencing, a background reaper
  and TLS in hardened mode, but remains pre-1.0 infrastructure to validate on
  your network; see the coordinator documentation for deployment assumptions
  and known limits.
- Cross-platform/VM/container backends have different coverage; see the
  feature matrix and reports for exact test evidence.
- `trusted-bare-metal` is not a security boundary: it provides resource limits
  and a dedicated workspace but no kernel filesystem/network isolation.

## Dependency and release hygiene

- Pin third-party GitHub Actions to full commit SHAs in workflows.
- No secrets or private keys are stored in the repository.
- Release artifacts require checksum verification at install time; the install
  script refuses to execute unverified downloads.
- Report dependency issues through GitHub advisories or the private channel
  above.
