# Implementation plan and delivery ledger

This ledger records the phases used to build LingoPack v0.0.1. It is a status document and does not claim that future work is complete.

| Phase | Scope | Current status |
|-------|-------|----------------|
| 0 | Workspace, toolchain, shared model/error/IR foundations | Complete |
| 1 | Detector + providers (native, table, build-system, catalog) | Complete: 81 catalog records; 97 fixture plans; 80 verified language records; only executed evidence counts as integration-tested |
| 2 | Planner/config overrides/custom toolchains/multi-service | Complete, tested |
| 3 | Policy engine, precedence, bare-metal authorization | Complete, tested |
| 4 | Security primitives (paths, archives, secrets, snapshots) | Complete, tested |
| 5 | Sandbox backends + bounded process runtime | Docker and Bubblewrap CI-exercised; macOS Seatbelt locally tested; Docker allowlist gateway smoke-tested; OCI has deterministic `podman rm -f` cleanup guard and passes Linux CI rootless Podman normal/timeout/cancellation lifecycle validation (run 52770909836); Firecracker host lifecycle + ext4 workspace disk + shipped vsock guest agent implemented, workspace-disk round-trip passes Linux CI, KVM runtime validation pending on Linux; bare-metal trusted gate |
| 6 | Toolchains (verified Node/Go downloads, bundles, resolution) | Complete for verified built-in toolchains; expand coverage later |
| 7 | Cache (identity, keys, signed CAS, GC, verify/repair, secret scan) | Complete: L1, shared filesystem L2, signed remote L2, package store, builder layers, incremental caches |
| 8 | Artifacts (seal, SBOM, provenance, signing, bundle, OCI, verify, reproducibility) | Complete and tested; formal SLSA certification not claimed |
| 9 | Logging + executor (DAG, cache, sandbox, export, records, cancel, build confirmation) | Complete; read/write-aware DAG concurrency; confirmation scan-only all-stage cache fast path; snapshot excludes host build dirs; default tenant-scoped package download store; OCI cleanup guard and lifecycle test added |
| 10 | Public CLI and docs | Complete: commands, doctor/info/benchmark/upgrade/completions, Corepack-free Node 26, Rust fast profile, responsive performance/configuration/environment docs; only public `lingopack deploy` LingoQL capability is documented |
| 11 | Fixtures + E2E harness + evidence overlay | Complete: 97 fixtures, 17-language incremental matrix, 7-ecosystem dependency workloads, 90/90 attempted Docker fixtures with explicit skips recorded |
| 12 | Adversarial security harness + report | Complete on macOS Seatbelt; expanded Linux cross-backend suite is next work |
| 13 | Benchmarks + charts + competitor comparison | Complete evidence for current fixtures; realistic head-to-head fixtures remain future work |
| 14 | Documentation, license, ADRs, community, CI, installers, templates | Complete; documentation site published at https://lingoql.github.io/lingopack/ |
| 15 | Public repository, release, install verification, history hygiene | Complete: v0.0.1 tag/release, installers, CI, and sanitized public history |
| 16 | Post-release security/isolation/scale work (first pass) | Implemented: Docker host-controlled network allowlist gateway + audit, OCI deterministic cleanup + Linux CI lifecycle validation, Firecracker host/guest lifecycle code (KVM provisioning required), distributed coordinator/worker, cross-worker reproducibility verification |
| 17 | Production hardening pass | Implemented: coordinator HMAC+Ed25519 auth/TLS/PostgreSQL HA/lease fencing/quotas/rate limits + DB NoTls fail-closed guardrail + background lease reaper with tests; 66-check network adversarial suite + gateway fixes + port restrictions/byte budgets/fail-closed audit; transactional archive/cache extraction with property/fuzz tests; remote signing/trust service + artifact integration + audit trail/fail-closed; observability/tenant accounting + optional OTLP JSON export; Firecracker resource clamping + KVM harness/rootfs builder/workflow; 21-app real-world corpus harness + passing smoke + 6 external cases executed (go-gin passes; provider fixes for Go CGo default, Node HUSKY=0 and pnpm 11 build approval; PHP Composer and JVM workspace-cache gaps recorded); SBOM semantic reproducibility fix; CI-built macOS release archive + scoped release permissions; 80-check network suite with SNI enforcement + optional DNS sinkhole; coordinator Postgres sslmode TLS, shared rate limiter and chaos smoke; signing service built-in TLS + client CA pinning; docs/security/cosign/security-report reconciliation. Remaining: KVM runtime execution on KVM hardware, 15 external corpus cases + PHP Composer/JVM cache-scanner fixes, signing mTLS/cloud KMS bridge/live OIDC validation, cross-host coordinator chaos |

## Working agreements

- Fail closed on unavailable isolation; never fall back to bare metal automatically.
- Update compatibility evidence only from actual harness runs.
- Verify third-party release binaries against published checksums/digests before executing them in benchmarks.
- Never claim CI, cross-platform, production-operation, or benchmark results that were not observed.
- Keep README, roadmap, feature matrix, changelog, and release metadata synchronized at release time.
