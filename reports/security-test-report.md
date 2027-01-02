# Security test report — v0.0.1 (updated 2027-01-02)

This is regression evidence for the checks actually executed, not an independent audit. Raw adversarial evidence:
[`security-test-evidence.json`](security-test-evidence.json). Container smoke evidence:
[`docker-smoke-evidence.json`](docker-smoke-evidence.json). Egress gateway adversarial evidence:
[`network-allowlist-evidence.json`](network-allowlist-evidence.json). Real-world corpus smoke:
[`../tests/realworld/reports/smoke-20261230.json`](../tests/realworld/reports/smoke-20261230.json).

## macOS Seatbelt: 11/11 adversarial checks passed (2026-12-28)

Run with `LINGOPACK_TEST_BACKEND=sandbox-exec` against the standalone release CLI on macOS arm64:

1. Hardened host file read outside workspace — denied.
2. Hardened host file write outside workspace — denied; outside file absent.
3. Hardened loopback network request — denied.
4. Explicit `--security-profile networked` — allowed; backend `sandbox-exec`.
5. Secret in `LINGOPACK_SECRET_*` — redacted in logs; artifact export failed with `security_violation`; secret bytes absent from exported output.
6. External source symlink — rejected with `security_violation`.
7. Stage timeout (1 s on `sleep 20`) — failed with `stage_timeout` in ~1.3 s.
8. Artifact tamper — clean verify passed; modified payload failed verify.
9. Bare metal without operator authorization — rejected `policy_violation`.
10. Repository security config trying to weaken policy — effective plan stays network deny.
11. Security report — records non-root, no-new-privileges, network deny; marks host enforcement as self-reported, not independently audited.

## Docker backend: smoke + allowlist gateway

`python3 tests/docker_smoke.py` passes build/export/verify/load/run on the official Node image. Build containers use read-only rootfs, `--cap-drop ALL`, `no-new-privileges`, pids/memory/CPU/file limits, network `none` under the hardened profile, only the workspace bind mount read-write, and no Docker socket.

The Docker host-controlled egress gateway is exercised by
`tests/security/network_allowlist_adversarial.py` (allow/deny, direct
TCP/UDP/DNS bypass, metadata/host-service blocking, redirects, CONNECT tricks,
wildcard edges, IPv6 transition/mapped forms, proxy-override scrubbing,
plain-HTTP `Host`-header validation, TLS SNI match/deny/missing-SNI cases,
DNS-sinkhole REFUSED/alias/proxy cases, DoS bounds, audit and cleanup).
Committed evidence: the non-strict run
(`network-allowlist-evidence.json`) passed **108/108** checks; the latest
strict-egress full run (`network-allowlist-evidence-strict-final.json`)
passed **112/113**, with the only failure being the DoS audit-field-clipping
assertion in that full run (`clipped_host_records=0`, max host length 11).
The targeted strict DoS rerun
(`network-allowlist-evidence-strict-final-dos.json`) passed **11/11**
including `dos_audit_fields_clipped` (`clipped_host_records=1`,
`max_host_len=515`). The gateway bounds request headers and supports
per-entry port restrictions, optional per-connection byte budgets
(`LINGOPACK_EGRESS_MAX_BYTES`), fail-closed audit
(`LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1`), an opt-in always-REFUSED DNS
sinkhole (`LINGOPACK_EGRESS_DNS_SINKHOLE=1`) and strict SNI mode
(`LINGOPACK_EGRESS_STRICT=1`). Residual limits: TLS payload remains
end-to-end encrypted (only the unencrypted ClientHello SNI is checked);
IP-literal CONNECT targets accept missing SNI unless strict mode is enabled;
non-TLS CONNECT tunnels are denied by default; DNS sinkhole and fail-closed
audit are opt-in; Docker internal-network topology provides the routing
boundary rather than an OS host firewall; IPv6 transport was not exercisable
on this Docker Desktop bridge; the Docker daemon and shared host kernel
remain privileged. This is regression evidence, not an independent audit.

## Archive and cache extraction

Transactional rollback, PAX-size accounting, bounded decompression, entry/
metadata limits, symlink chain/loop escape rejection, duplicate/case/Unicode
collision detection, VCS/internal path rejection, Windows reserved-name guards
and strict cache manifest binding. Evidence: 25 archive tests + 33 cache tests,
a standalone proptest fuzz driver (`fuzz/`, 2048 cases per target) and
`tests/archive_adversarial.py`, all passing on macOS.

## Coordinator authentication, fencing, persistence

- 39 coordinator library tests pass: HMAC and asymmetric Ed25519 (`lp2`)
  tokens, role/tenant authorization, expiry/skew/jti, single-use replay,
  lease-generation fencing, quotas, rate limits (memory and shared-Postgres
  modes), sslmode parsing/guardrails and the HTTP error matrix.
- `tests/tls_auth.rs` proves authenticated registration/submission/lease/
  completion over rustls HTTPS and cross-tenant 403s.
- PostgreSQL 16 integration (`postgres_integration.rs`) passes against a real
  local instance: schema bootstrap, restart persistence, two-coordinator
  no-duplicate-leasing, fencing, quotas and the cross-instance shared rate
  limiter.
- `sslmode=require/verify-ca/verify-full` connect through a system-rooted
  native-tls connector with hostname verification; `prefer`/`allow` and
  unknown modes fail closed. Plaintext links keep the NoTls guardrail
  (non-local hosts and `sslmode=` URLs refuse startup without the explicit
  insecure opt-out), and a default background lease reaper bounds dead-worker
  recovery.
- `tests/coordinator/chaos_smoke.sh` passes twice consecutively: kills a
  coordinator mid-lease, proves replacement-lease generation fencing (409 on
  stale renew/complete) and full-restart result persistence.

## Remote signing and trust service

46 signing crate tests + artifact integration tests pass: rotating/revocable
key rings, external-command KMS bridge, scoped tokens, authenticated/
rate-limited sign/verify/keys API, built-in rustls HTTPS with client CA
pinning, signed build attestations, consumer trust policy verification,
remote-signed artifact export, `lingopack verify` attestation validation, and
a JSONL audit trail with fail-closed mode. Limits: mTLS client certificates
are not implemented, no cloud-KMS bridge is shipped, and live Fulcio/Rekor
OIDC signing is not validated; optional external `cosign` remains a
stub-flow-verified CLI integration.

## Build telemetry and tenant accounting

Executor tests cover deterministic trace/span ids, measured phase/stage/
cache/export timings, quota-based CPU/memory billing approximations, OTLP JSON
trace/metric export (disabled by default), legacy-record deserialization, and
no secret/path leakage or cache-key changes.

## Linux CI

The Ubuntu CI job runs Rust workspace tests, strict clippy, the Bubblewrap
adversarial harness (11/11; networked builds fail closed), Docker smoke/
readiness/language-matrix fixtures, and real rootless Podman 5.7 lifecycle
validation (normal, timeout and cancellation cleanup). Windows CI runs tests,
strict clippy, release builds and installer validation.

## Firecracker microVM

Workspace-disk round-trip and malformed-protocol unit tests pass, and
`tests/microvm/run_kvm_integration.py` plus the manual self-hosted KVM workflow
define boot/execute/export/verify, disk-quota, timeout, cancellation and
isolation checks. **KVM boot execution has not been performed on a
KVM-capable host in this report**; the backend fails closed without KVM,
e2fsprogs and provisioned kernel/rootfs, and must not be treated as a
production isolation boundary yet.

## Real-world application corpus

The bundled zero-network Node smoke passes 13/13 assertions. 14 of 21 pinned
external applications have now been attempted with real builds (7 remain
blocked/unrun: nuxt, svelte, django, rails, laravel, t3, audiobookshelf).
Evidence: tests/realworld/reports/corpus-executed-20261230.json,
corpus-attempts-round2-20261230.json, corpus-provider-fixes-20261230.json.
Passing all executed phases: go-gin-realworld (CGo-default fix).
spring-petclinic cold build + cached rebuild + runtime health verified after
moving Maven/Gradle caches under target/ and build/ (full harness rerun not
run post-fix). symfony-demo cold build, image, runtime health and offline
runtime pass after Composer provisioning, but warm artifact digest differs
and dev-mode output is not byte-reproducible. quarkus cold build passes;
warm-after-seed failed on a package-store exec-bit loss, fixed in
package_store.rs (not yet rerun via harness). remix cold build passes but
warm artifact omits public/build. nestjs (vite devDependency misdetected as
Vite static site), express (Nx provider hijack + image without npx), fastapi
(poetry not provisioned) and flask (greenlet 3.0.1 fails on Python 3.15) are
recorded provider defects; nextjs-saas-starter needs real Stripe credentials
at build; hono builds but is not yet reproducible/runtime-healthy; fastify
builds but seeds with a devDependency at boot; micronaut hit Maven Central
read timeouts and was timeboxed; kellnr was timeboxed during cargo fetch. A
weekly/manual corpus workflow re-runs the suite.

## Residual risk

- Docker Engine on Linux shares the host kernel; Docker Desktop adds a VM boundary. Treat Docker daemon access as privileged.
- Firecracker KVM runtime qualification and escape testing remain outstanding.
- Rootless Podman concurrent/resource/networked validation is not yet demonstrated (cleanup is CI-validated).
- Network allowlists are Docker-only; other backends fail closed. TLS payload stays end-to-end encrypted (ClientHello SNI enforced, including allowlisted-SNI checks on IP-literal targets); non-TLS CONNECT tunnels are denied by default; missing SNI on IP-literal targets relies on destination allowlisting; IPv6 transport was not exercisable locally; the optional Linux nftables helper is not validated on a live Linux host; Docker daemon access remains privileged.
- Coordinator Postgres links use `NoTls` (guarded by a fail-closed startup check); fixed-window rate limiting is per instance; tokens are bearer credentials; multi-host chaos tests have not run.
- Signing is not HSM-backed by default and has no transparency log; live OIDC is unvalidated.
- This report is regression evidence, not a source-level penetration test or independent audit.
