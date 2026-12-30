# Architecture overview

LingoPack is a Rust workspace of small crates with one direction of
dependencies: core types → planning → execution → reporting.

```
                lingopack-cli (binary)
                 │
   ┌─────────────┼─────────────────────────────┐
   │             │                             │
detector       planner ── policy          benchmark/reports
   │             │
providers       ir (BuildPlan, DAG, canonicalization, validation)
   │             │
toolchains ── executor ── sandbox (Seatbelt / Bubblewrap / OCI / Firecracker microVM / bare metal)
                 │            │
                 │       security (safe paths, archives, snapshots, secret redaction)
                 ├── cache (tenant-scoped signed CAS)
                 ├── artifacts (seal, SBOM, provenance, signing, OCI, verification)
                 └── logging (structured redacted events)
```

## Crate responsibilities

| Crate | Responsibility |
|-------|----------------|
| `lingopack-core` | Errors/exit codes, digests, IDs, request/model types, `lingopack.toml` schema, compatibility catalog types |
| `lingopack-ir` | Versioned BuildPlan IR, layers/critical path, canonical JSON and digest, structural validation |
| `lingopack-policy` | Platform/organization/project precedence, effective policy fingerprint, bare-metal authorization |
| `lingopack-security` | Safe path joins/opens with `O_NOFOLLOW`, symlink-safe extraction, secret redaction, deterministic snapshots |
| `lingopack-providers` | Provider trait, built-in language/framework/build-system providers, transparent catalog |
| `lingopack-detector` | File inventory, source manifest, language signals, multi-service nested roots |
| `lingopack-planner` | Request + detection + config + policy → canonical validated BuildPlan |
| `lingopack-toolchains` | Verified Node.js/Go downloads, verified bundles, system resolution, fingerprints |
| `lingopack-cache` | Stage cache identity, keys, signed tenant-scoped local CAS, GC, verify/repair |
| `lingopack-artifacts` | Artifact sealing/export, SBOMs, provenance, signatures, bundles, OCI layout, verification, reproducibility |
| `lingopack-sandbox` | Backend capabilities, process runtime, bounded output, timeouts/process-group cleanup |
| `lingopack-logging` | Redacted structured build logger and metrics |
| `lingopack-executor` | DAG scheduling, toolchain resolution, cache orchestration, execution, artifact export, build records |
| `lingopack-benchmark` | Local benchmark runner, timing/RSS parsing, summaries, report compare |
| `lingopack-coordinator` | Lease-based distributed build coordinator, cache-aware placement, idempotent result publication, worker agent CLI, HTTP protocol |
| `lingopack-microvm-agent` | Linux guest init and vsock JSON command agent installed in the Firecracker rootfs (`/opt/lingopack/guest-init`) |
| `lingopack-cli` | Clap command-line interface, reporting, doctor |

## Trust flow

1. **Request**: CLI or an optional internal integration adapter creates a `BuildRequest`. Trusted
   integration claims (tenant/project/application/service/trust domain) are
   kept separate from wire fields and can only come from authenticated caller
   context.
2. **Policy**: platform policy (admin) is loaded; organization and project
   restrictions may only tighten. Repository `lingopack.toml` can restrict
   allowed behavior but cannot relax profile, network, or backend.
3. **Plan**: source is snapshotted deterministically (rejecting escaping
   symlinks), providers propose plans, config overrides apply, IR is
   canonicalized, validated, and hashed.
4. **Execute**: source snapshot is re-verified, toolchains resolved with
   content fingerprints, stage keys computed from source/plan/policy/toolchain
   inputs, stages run in the selected sandbox with scrubbed environment and
   secret-only injection.
5. **Export**: workspace outputs are collected, secret-scanned, sealed into a
   new output directory with metadata, SBOMs, provenance, checksums and
   Ed25519 signature. Build record is saved for reproducibility checks.

## Process and data boundaries

- Build workspace is a temporary private copy of the snapshotted source; host
  source is never executed directly.
- Only the workspace and `/dev/null` are writable in hardened Seatbelt.
- Read access is limited to system runtime roots, resolved toolchains, the
  workspace, and explicit safe read paths (no home directory or PID/devices/
  runtime sockets beyond the backend's minimal system needs).
- Artifact payloads are read from the workspace after stage outputs are
  verified to exist; exports never follow symlinks outside the artifact root.
