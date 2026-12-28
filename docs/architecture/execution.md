# Execution, caching, and artifacts

## Stage lifecycle

1. Resolve toolchains (verified store preferred when version pinned or system
   missing; built-in policy may forbid network).
2. Compute content-addressed stage key. Secret-like environment names are
   excluded from fingerprints.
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
- Cache tiers are local only. Remote/shared cache tiers are not implemented.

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
