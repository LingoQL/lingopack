# How builds run

## Pipeline overview

1. **Detect** — scan repository files, manifests, lockfiles, toolchain markers, first-party scripts, frameworks and nested service roots.
2. **Plan** — construct a canonical, versioned `BuildPlan` IR containing detection records, providers, toolchains, stages, commands, declared inputs/outputs, cache paths, incremental paths, package stores, artifact contract, runtime contract, resources, security policy and provenance settings. `lingopack plan` prints the same plan JSON used for execution.
3. **Preflight** — resolve backend (Docker or native sandbox), ensure builder base image, prefetch runtime base image for container exports when needed (with retry), and resolve/verify toolchains.
4. **Snapshot** — copy source into a private temporary workspace, verifying the snapshot tree digest matches the planned digest. For `--build-confirmation`, a scan-only source pass runs first and the copy is skipped when every stage is a valid cache hit. Generated host build directories are excluded from source snapshots: `.lingopack/target`, `.lingopack/out`, `node_modules`, `.next`, and — when the corresponding manifest is present — `target`/`build` (Rust, Maven/Gradle) and `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache` (Python). Excluding host build directories changes the source digest once for affected projects, so their first warm build after upgrading repopulates the cache.
5. **Execute DAG** — group stages into dependency layers. Stages in the same layer run concurrently only when their declared write sets are disjoint and no stage reads another’s writes; otherwise they serialize conservatively.
6. **Cache** — lookup full stage key in L1 → shared filesystem L2 → signed remote/object-store L2; on a hit restore declared cache paths and skip the command. On a miss, restore incremental compiler paths, seed package stores, run commands, scan/write full and incremental cache entries to L1/L2, and mirror package downloads to the shared store.
7. **Export** — unless `--build-confirmation` is set, assemble artifacts/metadata/SBOMs/provenance/signatures and requested formats (directory, static-directory, bundle, OCI, Docker archive/daemon image). Image-only warm path validates all stage entries plus cached image/base IDs and reuses the image without extracting caches or running stages.
8. **Record telemetry** — every execution/record carries measured phase/stage/cache/export timings, per-stage spans and per-tenant accounting; optional OTLP JSON trace/metric files can be written via `LINGOPACK_OTEL_TRACES_FILE`/`LINGOPACK_OTEL_METRICS_FILE`. See [Observability & accounting](observability.html).

## BuildPlan IR

The IR is language-independent, versioned and validated. A stage declares:

- `id`, `kind`, `depends_on`, `working_directory`, `commands` (argv or explicit shell), `environment`
- `inputs` (manifest-narrowed for install stages; whole-tree/root for build stages)
- `outputs` (write set used for artifact discovery and DAG conflict checks)
- `cache.enabled`, `cache.paths` (full stage cache), `cache.incremental_paths` (restored on miss), `cache.package_store` (cross-project download caches)
- `network` requirement, `timeout_secs`

The planner normalizes source-derived plan fields for cache keys, applies policy caps, injects resource/network environments (for example V8 heap limits for Node), validates paths, and maps provider plans into the IR.

## Cache keys

A full stage key hashes:

- the source-independent stage plan digest,
- the stage IR digest,
- the declared stage input digest (manifest files for install stages; full tree or declared paths for builds),
- dependency-stage keys,
- platform/architecture, policy version, toolchain fingerprint, provider versions,
- the effective stage environment (including keyed secret digest),
- target/backend-relevant fields.

Incremental cache keys use the same plan/stage/toolchain/environment scope and resolved dependency-stage keys, so changing a lockfile invalidates stale compiler caches. Source edits rotate the full stage key while preserving the incremental key.

## Sandboxes and backends

| Backend | Isolation | Network | Practical notes |
|---------|-----------|---------|-----------------|
| Docker | Read-only rootfs, cap-drop ALL, no-new-privileges, PID/memory/CPU/file limits, workspace-only rw bind mount, no Docker socket | `--network none`, bridge, or host-controlled allowlist gateway | Linux containers via Docker Desktop VM (macOS/Windows) or Docker Engine (Linux). |
| macOS Seatbelt | OS process sandbox, workspace-only writes, read allowlist | Deny or explicit allow | Native macOS arm64/x86_64; `--backend sandbox-exec`. |
| Bubblewrap | Rootless user + mount namespaces | Deny only | Linux CI native backend; networked builds fail closed. |
| Rootless Podman OCI | Container namespaces, non-root UID, read-only rootfs | none/bridge (allowlist fails closed) | Requires rootless Podman on Linux; synchronous `podman rm -f` cleanup guard on normal exit, timeout and cancellation; normal/timeout/cancellation lifecycle passes Linux CI with rootless Podman 5.7. |
| MicroVM | Firecracker microVM, dedicated kernel, no network device | Deny only | Requires Linux with KVM, e2fsprogs (`mke2fs`/`debugfs`), and an operator-provisioned kernel/rootfs containing the `guest-init` agent (`LINGOPACK_MICROVM_GUEST_AGENT=v1`); fails closed when not provisioned. |
| Bare metal | Trusted Unix only | Operator authorization | Explicit opt-in, never default. |

See [Execution backends & isolation](security-backends.html) and [Threat model](threat-model.html) for details and residual risk.

## Artifacts and deployment contract

Every export writes a structured output tree: artifact payload, `metadata/build.json`, `build-plan.json`, `deployment-contract.json` (runtime command, working directory, port, required/optional env, healthcheck), `sbom.spdx.json`, `sbom.cyclonedx.json`, `provenance.json`, `advisory-report.json`, `security-report.json`, checksums and Ed25519 signature bundle. Container formats add `docker-image.json` / `image.tar` or `oci-image.json` + OCI layout.

## Build confirmation

`--build-confirmation` stops after stages. It still verifies the snapshot, executes stages, honors failures/timeouts, and populates caches, but skips artifact assembly, static output copying, signing, image export and runtime base pulls, and writes no output directory. See [Build confirmation](build-confirmation.html).

## Failure handling and exit codes

Stage failures return non-zero and include the failing command, exit code and actionable guidance. `--keep-workspace` preserves the private snapshot workspace for inspection. `--stats` prints per-stage timing and cache state. Source modifications during build are detected and reported in `source_modified`.
