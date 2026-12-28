# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Security fixes on a best-effort basis; pre-1.0 API may change |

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

- Firecracker microVM execution is not operational in 0.1.0.
- Network allowlist enforcement is modeled but not implemented; allowlists fail
  closed as Unsupported.
- Sigstore/cosign keyless signing is not implemented; local Ed25519 signatures
  bind checksums and provenance to a key you must distribute and pin yourself.
- Cross-platform/VM/container backends were not executed on the macOS evidence
  host; see the reports for exact test coverage.
- `trusted-bare-metal` is not a security boundary: it provides resource limits
  and a dedicated workspace but no kernel filesystem/network isolation.

## Dependency and release hygiene

- Pin third-party GitHub Actions to full commit SHAs in workflows.
- No secrets or private keys are stored in the repository.
- Release artifacts require checksum verification at install time; the install
  script refuses to execute unverified downloads.
- Report dependency issues through GitHub advisories or the private channel
  above.
