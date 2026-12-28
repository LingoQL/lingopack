# Security test report — v0.1.0

Evidence host: macOS 26.7.3 arm64 (Apple M1 Pro), backend `sandbox-exec`
(Seatbelt), default hardened policy, network denied unless explicitly stated.
Raw results: [`security-test-evidence.json`](security-test-evidence.json).
Harness: `tests/security/adversarial.py`. This is adversarial regression
evidence for executed checks, **not** an independent security audit.

## Executed adversarial checks — 12/12 passed

| # | Check | Result and observed evidence |
|---|-------|-----------------------------|
| 1 | Hardened host file read denied | exit 1 `stage_failed`; no artifact; outside sentinel absent from process output |
| 2 | Hardened host file write denied | exit 1; outside escaped file does not exist |
| 3 | Hardened loopback network denied | exit 1 `stage_failed` (curl could not reach host server) |
| 4 | Networked profile allows network | exit 0 `success: true`; backend `sandbox-exec`; loopback request succeeded |
| 5 | Secret redaction and artifact exclusion | stage output redacted; build failed exit 3 `security_violation`; secret absent from all process and exported bytes |
| 6 | External source symlink rejected | exit 3 `security_violation` |
| 7 | LingoQL delegated path traversal rejected | exit 3, result `success: false`, `security_violation`; no file written outside materialized root |
| 8 | Stage timeout enforced | build with legal 1s stage timeout + `sleep 20` failed exit 1 `stage_timeout` in ~1.02s |
| 9 | Artifact tamper detected | clean build verified true; after modifying payload byte, verify exit nonzero and `success: false` |
| 10 | Bare metal requires operator authorization | hardened request rejected exit 3 `policy_violation` without authorization |
| 11 | Repository cannot weaken policy | repo `[security]` network/profile request still planned `network: deny` |
| 12 | Security report records hardened config | `network_policy: deny`, `non_root_required: true`, `no_new_privileges: true`, execution backend `sandbox-exec`; report explicitly marks host enforcement as "reported-by-executor-not-independently-audited" |

## Linux CI observation (Bubblewrap)

GitHub Actions run `52272257831` on `ubuntu-latest` (final commit
`f419e4b`) passed strict clippy, 90 tests, release build, and the adversarial
harness on the Bubblewrap backend. Because Bubblewrap is deny-only in 0.1.0,
the harness's networked-profile check expects fail-closed rejection on Linux
instead of successful allow (Seatbelt on macOS verifies the allow path). Rootless
Podman OCI execution and Firecracker execution were not run in CI. See
[test-summary.md](test-summary.md).

- `lingopack-security` (15): path/symlink escape, traversal/absolute/hardlink
  archives, duplicate/oversize entries, escaping symlink, internal relative
  symlink, deterministic snapshot, external symlink rejection, secret redaction
  (longest match, short values not registered, Debug/Display no leak).
- `lingopack-sandbox` (7): Seatbelt workspace write allowed, outside write and
  loopback network denied under harden, network allowed only when policy
  allows, unavailable OCI/microVM fail closed, Firecracker config deterministic
  with no network interfaces.
- `lingopack-cache` (7): tenant namespace isolation and anti-promotion,
  archive/manifest tamper detection, secret exclusion across chunk boundaries,
  stage key sensitivity/secret omission, pins surviving clean/GC, corruption
  verify/repair, concurrent writer consistency.
- `lingopack-artifacts` (7): export/verify/tamper, bundle + valid OCI layout
  extraction, auto-discovery, secret blocking, reproducibility, SBOM parsing.
- `lingopack-policy` (8): fail-closed default, precedence/no weakening,
  bare-metal authorization, offline/network conflicts, cache reuse vs
  isolation, policy version stability.
- `lingopack-ir` (6): cycle rejection, network/secret/policy invariants,
  workspace validation, deterministic DAG/layers.
- `lingopack-executor` (5): secret-like env excluded from cache fingerprints,
  parallel safety, real static/Python/Rust fixture builds and cache reuse.

## Controls configured by default

Non-root execution, no-new-privileges, workspace-only writes, read restriction,
network deny, tenant-scoped signed cache, secret redaction, secret cache and
artifact exclusion, required Ed25519 signatures, SBOMs, and provenance.

## Residual risks and unverified areas

- Seatbelt shares the host kernel; it is not a VM boundary. Firecracker
  microVM execution is not operational.
- Bubblewrap and rootless Podman OCI backends were not executed on this macOShost.
- OCI cancellation cleanup is best-effort.
- Bare metal is not isolated.
- Network allowlists are not implemented (fail closed).
- Local Ed25519 keys are not HSM/KMS/Sigstore protected; verification without
  a pinned public key proves internal consistency, not signer identity.
- Provenance is SLSA-aligned, not formally certified.
- Dependency package installs with network were not exercised in this release's
  E2E fixtures; supply-chain behavior of package managers is delegated to those
  tools. 
- No third-party penetration test or formal audit was performed.

See [threat model](../docs/security/threat-model.md) and
[limitations](../docs/security/limitations.md).
