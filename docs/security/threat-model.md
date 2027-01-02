# Threat model

## Assets

- Host user files, credentials, SSH keys, browser data, package caches.
- Network access and the local network.
- Build secrets passed through environment.
- Source integrity and artifact integrity (cache poisoning, artifact tampering).
- Tenant isolation for cache namespaces and optional delegated integration builds.
- Host availability (CPU, memory, processes, disk, output flooding).

## Adversary

A malicious or compromised repository, dependency install script, or build
command executed by LingoPack. The adversary controls arbitrary code run in a
build stage and can read/write only what the backend permits. A separate
adversary may tamper with cache or artifact files at rest.

## Implemented controls (hardened default)

| Threat | Control | Verified evidence |
|--------|---------|-------------------|
| Read host files outside workspace | Deny-default Seatbelt profile; read whitelist only system runtime roots, workspace, resolved toolchains, safe read paths; no home/PID/devices/runtime sockets | `hardened_host_file_read_denied` (real CLI), `sandbox_exec_denies_writes_outside_workspace_and_network` |
| Write outside workspace | Seatbelt write allowlist only workspace + `/dev/null` | `hardened_host_file_write_denied` (real CLI) |
| Exfiltrate over network | Seatbelt network deny by default; only stages that declare registry access (dependency installs, Node package-manager provisioning for pnpm/yarn) auto-select the networked profile, and only when platform policy permits; explicit hardened/offline/policy denial stays deny | `hardened_network_denied`, `networked_profile_allows_network` (real CLI, loopback server) |
| Read/alter host processes | Process-exec/fork allowed, signals and pidinfo restricted to self; no host pid namespace access | Sandbox unit tests; adversarial suite (process-boundary subchecks remain a documented gap on Seatbelt; not claimed as malicious process isolation) |
| Secrets in logs, cache, artifacts | Ephemeral filtered child env; redactor on logs; secret scan before cache put and artifact export; cache/artifact secret exclusion; secret values contribute only a cache-key-derived HMAC digest to cache keys so changed secrets invalidate cached stages/images | `secret_redacted_and_excluded_from_artifact` (real CLI), `secrets_never_enter_cache_even_across_scan_chunks`, redaction and secret-fingerprint unit tests |
| Path traversal / symlink escape | Safe joins with `O_NOFOLLOW`, canonical containment checks, source snapshot external symlink rejection, archive extractor rejects traversal/absolute/hardlinks/escaping symlinks | `external_source_symlink_rejected`, archive/path unit tests; internal adapter harness checks delegated path traversal |
| Resource exhaustion | rlimits, stage timeouts, process groups killed, bounded stdout/stderr capture | `stage_timeout_enforced` (real CLI) |
| Policy downgrade by repo | Platform > org > project > repo restriction merge; hardened default; bare metal requires operator env + platform policy + explicit profile | `repository_cannot_weaken_policy`, `bare_metal_requires_operator_authorization`, policy tests |
| Cache poisoning/tamper | Tenant namespace binding, Ed25519-signed manifest, archive digest verify, safe extraction, per-entry locks, pins; copy into another namespace rejected | `tenant_namespaces_are_isolated_and_entries_cannot_be_promoted`, `restoration_roundtrips_and_detects_tampering`, `corruption_is_reported_and_repaired` |
| Artifact tamper | Checksums, Ed25519 signature bundle, provenance/plan/marker consistency, artifact tree digest, unlisted-file rejection | `artifact_tamper_detected` (real CLI), artifact unit tests |
| Tenant cache confusion in integration adapters | Client-supplied `cache_key` ignored for namespace; structured claims only from trusted caller context; legacy jobs get isolated namespace | Adapter tests in the internal harness; cache tenant isolation tests |
| Source modification during build | Post-build snapshot comparison; reproducible builds fail on modification | Executor unit tests (static/Python/Rust builds detect clean source) |

## Residual risks and unimplemented protections (honest)

1. **Process sandbox, not a VM.** macOS Seatbelt shares the host kernel. A
   Seatbelt or kernel escape, side-channel, or bug in the profile is possible.
   The opt-in Firecracker `microvm` backend has a host lifecycle, per-run ext4
   workspace disk and shipped vsock guest agent, but requires Linux KVM,
   e2fsprogs and an operator-provisioned kernel/rootfs; it has not been
   runtime-validated on this macOS development host and fails closed when not
   provisioned.
2. **Linux backends coverage differs.** Bubblewrap passed the Rust suite and
   the adversarial harness on GitHub Actions `ubuntu-latest` (Linux CI run
   `52272257831`), with explicit networked builds failing closed because
   Bubblewrap is deny-only. Rootless Podman OCI compiled and has unit tests
   for fail-closed/availability and configuration; a Linux integration test
   (`rootless_oci_normal_timeout_and_cancel_cleanup`, enabled with
   `LINGOPACK_OCI_INTEGRATION=1`) covers normal, timeout and cancellation
   cleanup. Rootless Podman 5.7 on Linux GitHub Actions CI passes that test
   (CI run 52770909836); it is not executable on macOS development hosts.
3. **OCI cleanup guard.** OCI containers use a synchronous `Drop` cleanup
   guard that runs `podman rm -f <name>` on normal exit, timeout and dropped
   async futures, in addition to `--rm`. This is unit-tested; operators should
   still monitor for leftover containers on unusual runtime/Podman failures.
4. **Bare metal has no isolation.** `trusted-bare-metal` only limits resources
   and scrubs environment in a dedicated workspace. Only use with explicitly
   trusted workloads and operator authorization.
5. **Network allowlists are Docker-only.** The Docker backend enforces domain,
   `*.` wildcard, IP and IP/CIDR allowlists through a host-controlled gateway
   sidecar on an internal network, blocks private/reserved/metadata ranges,
   resolves once and connects only to the validated public IP, and writes
   JSONL audit logs. The gateway validates the CONNECT destination and the
   unencrypted TLS ClientHello SNI (hostname targets require a matching SNI;
   on IP-literal targets any present SNI must itself be allowlisted or equal
   the target IP, and strict mode `LINGOPACK_EGRESS_STRICT=1` rejects missing
   SNI). The TLS payload remains end-to-end encrypted and is not inspected.
   Non-TLS CONNECT tunnels are denied by default; the DNS sinkhole and
   fail-closed audit are opt-in. OCI, Seatbelt, Bubblewrap and microVM fail
   closed for allowlist policies. Explicit networked mode without an allowlist
   permits public network without domain restrictions.
6. **Signing keys are local files by default.** Ed25519 keys live on the host
   (`LINGOPACK_SIGNING_KEY_FILE` / config dir / cache root). There is no HSM,
   built-in Sigstore keyless flow, or transparency log; optional `--cosign`
   delegates to an operator-supplied CLI and is not live-OIDC validated. The
   signing service adds built-in TLS/mTLS, rotating/revoking key-ring metadata,
   opt-in fail-closed audit and an external-command KMS bridge; the sample AWS
   bridge is example-only and not live-tested, and local revoke/retire does not
   disable an external KMS key. Verification without a pinned trusted public
   key proves internal consistency, not signer identity.
7. **Provenance is SLSA-aligned, not certified.** in-toto statement fields are
   emitted for build definition/plan, source, builder and materials; this is
   not a formal SLSA level attestation.
8. **Package supply chain.** Dependency downloads (npm/pip/etc.) and custom
   toolchain bundles execute third-party code; only Node.js and Go built-in
   downloads have live verified SHA-256 resolution in 0.0.1. Other ecosystems
   rely on system toolchains or explicitly configured verified bundles.
9. **Host kernel/driver bugs, Rowhammer, speculative execution, physical
   access** are outside scope.
10. **Dependency installs need network access.** The default policy is
    hardened with network denied; when the plan contains stages that declare
    registry access (package-manager installs, Node package-manager provisioning for pnpm/yarn, or
    a custom `install_command`), LingoPack automatically selects the
    networked profile if platform/org/project policy permits it. Explicit
    hardened profiles, repository-pinned hardened config, `--offline`,
    `--network deny`, and policies with `allow_networked_builds = false`
    still fail closed before those stages run.
11. **Seatbelt profile breadth.** It allows process exec/fork, metadata reads,
    and read access to standard runtime directories for toolchains; a
    sufficiently creative exploit may leverage readable system files or
    executables. Review the generated profile and run the adversarial harness
    on your OS before relying on it for high-value secrets on the host.

## Reporting

See [SECURITY.md](../../SECURITY.md). Include backend, OS version, policy, and
minimal reproducer. Do not publish sensitive exploit details before a fix.
