# Execution, caching, and artifacts

## Stage lifecycle

1. Resolve toolchains (verified store preferred when version pinned or system
   missing; built-in policy may forbid network).
2. Compute content-addressed stage key. Every plan, toolchain, stage, command,
   and backend-derived environment value is hashed into the fingerprint;
   explicit `LINGOPACK_SECRET_*` values are delivered at command spawn and
   never enter the plan or logs in plaintext, but their keyed digest is part
   of the stage, incremental-cache, and image-reuse keys.
3. If cache reuse is allowed, try the tenant-scoped store: verify signature,
   namespace binding, manifest, and archive digest; extract via the safe
   extractor into the workspace. A rejected entry is never used.
4. Execute commands sequentially within a stage, each in the sandbox through
   the selected backend. The host process groups are tracked and killed on
   timeout/cancellation. Output is bounded and redacted before logging.
5. After stages succeed, compare source inputs against the original snapshot.
   Reproducible builds fail if inputs were modified; other builds warn.
6. Collect artifact includes (and auto-discovered executables), scan for
   registered secrets, seal into a fresh output directory, and write metadata.
7. Save the build record (`$XDG_STATE_HOME/lingopack/builds` or
   `~/.local/state/lingopack/builds`, overridable with
   `LINGOPACK_STATE_DIR`).

## Cache

- Cache root: `$LINGOPACK_CACHE_DIR` else `$XDG_CACHE_HOME/lingopack` else
  `~/.cache/lingopack`.
- Namespace is derived from trusted identity (tenant/project/application/
  service/trust domain), platform/architecture, toolchain fingerprint and
  policy version. Standalone defaults to `standalone-local` and an explicit
  local tenant id.
- Entries use the full stage key as directory name, contain `manifest.json`
  (Ed25519-signed over the entry), `entry.tar.gz`, and are published
  atomically under per-entry locks. The cache signing key is local to the cache
  root (`signing.key`).
- Put operations scan payloads for registered secrets and skip storage on a
  hit. GC respects pins (active readers) and quota (LRU); clean/verify/repair
  are available from the CLI.
- Stage cache spec may declare `incremental_paths` (Next.js `.next/cache`). On
  a full stage miss these verified paths are restored before the commands run
  and refreshed after success; they are never a stage hit or exported artifact.
- Optional shared L2: set `LINGOPACK_SHARED_CACHE_DIR`. L1 is the local cache
  root; L2 uses the same tenant namespace and signed-manifest verification,
  is read on L1 miss, promoted to L1, and written on cold builds. The shared
  root owns its signing key, so treat it as trusted shared infrastructure and
  limit write access. Signed HTTP/object-store L2 replication is available via
  `LINGOPACK_REMOTE_CACHE_URL` (`LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS`,
  optional writer signing key and Bearer token; `--offline` disables it).
- Node pnpm/Yarn package managers are provisioned from exact pinned npm
  distributions in a separately cached `provision-package-manager` stage (no
  Corepack); generated runtime images carry only the selected manager.
- Independent stages in one execution layer use declared write sets
  (`outputs`, `cache.paths`, `cache.incremental_paths`) to decide concurrency;
  undeclared writes keep the conservative working-directory rule.

## Artifact directory

```
<output>/
  artifact/                 payload (primary artifact and dependencies)
  metadata/
    build.json              build/application/backend/toolchain summary
    build-plan.json         canonical BuildPlan
    deployment-contract.json runtime command, working directory, env, ports, healthcheck, resources
    sbom.spdx.json          SPDX 2.3 JSON
    sbom.cyclonedx.json     CycloneDX 1.5 JSON
    provenance.json         SLSA-aligned in-toto Statement (not formally certified)
    security-report.json    configured controls and build-time integrity statements
    checksums.txt           SHA-256 of files except control files
    signature.bundle        Ed25519 signatures over checksums and provenance
    public-key.hex          verification key (pin it for strong trust)
  bundle.tar.gz             optional tar.gz payload bundle
  oci/                      optional OCI image layout (if requested)
```

`lingopack verify <output>` checks checksums, signature, provenance, marker
and build consistency, artifact tree digest, and rejects unlisted files. Use
`--trusted-public-key` (hex) for key pinning; without pinning verification
proves integrity relative to the key stored in the artifact, not identity.

## Reproducibility

`lingopack verify-reproducibility <build-id>` loads the saved record, verifies
the source tree digest is unchanged, rebuilds in a fresh cache with cache reuse
disabled, and compares artifact payload trees. Signatures, timestamps, and
metadata are excluded from the payload comparison. Builds with source
modifications fail; use `--reproducible` to enforce this during the build.

For cross-machine verification, pass `--coordinator URL --workers w1,w2 --remote-project PATH`.
The command submits two pinned coordinator jobs (one per worker) for the same
recorded source, waits for immutable result publication, and exits 0 only when
both artifact digests and plan digests match. Workers must have the source and
compatible toolchains/images available; see the
[Distributed builds guide](../../website/content/distributed.md).
