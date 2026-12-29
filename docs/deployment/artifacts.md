# Deploying LingoPack artifacts

## Layout

Every successful build writes a fresh output directory:

```
lingopack-output/
  artifact/                      payload to deploy
  metadata/
    build.json
    build-plan.json
    deployment-contract.json
    sbom.spdx.json
    sbom.cyclonedx.json
    provenance.json
    security-report.json
    checksums.txt
    signature.bundle
    public-key.hex
  bundle.tar.gz                  (with --format tar-gz)
  oci/                           (with --format oci; OCI image layout)
```

The runtime command uses `${ARTIFACT}` resolved to the primary artifact inside
the deploy root and preserves the working directory recorded in
`deployment-contract.json`. Ports are exposed only when configured/detected;
LingoPack does not silently assume a port for arbitrary binaries.

## Formats

- `directory` (default): copy the artifact payload into your runtime.
- `static-directory`: static site payload (detected static provider).
- `tar-gz`: portable payload bundle `bundle.tar.gz` alongside metadata.
- `oci`: OCI image layout under `oci/` (manifest, config, layer blobs, index)
  containing the artifact payload. It is an image layout, not a pushed image;
  pushing to a registry is outside 0.0.1.

Request additional formats with `--format tar-gz --format oci` (or config
artifact formats where supported).

## Verification before deployment

```bash
lingopack verify ./lingopack-output \
  --trusted-public-key "$(cat pinned-public-key.hex)"
```

Checks:
- every listed file checksum; no unlisted payload files;
- Ed25519 signature bundle over checksums and provenance (with key id check);
- metadata public key matches bundle;
- provenance/plan/build/marker consistency and artifact tree digest.

Pinning `--trusted-public-key` is strongly recommended: without a pinned key,
verification establishes internal consistency with the embedded public key,
not the identity of the signer. The local signing key is generated under
`$XDG_CONFIG_HOME/lingopack/signing.key` (or `~/.config/lingopack`,
`LINGOPACK_SIGNING_KEY_FILE` override) with restrictive permissions; protect
and back it up like any signing key.

## SBOM and provenance

- `sbom.spdx.json` (SPDX 2.3 JSON) and `sbom.cyclonedx.json` (CycloneDX 1.5
  JSON) enumerate application, artifact files, build plan components, and
  parsed dependency manifests (package-lock, Cargo.lock, go.sum, requirements,
  composer.lock, Gemfile.lock, poetry.lock, yarn.lock, pnpm-lock).
- `provenance.json` is a SLSA-aligned in-toto Statement with build definition
  (plan), builder identity, materials (source digest), and byproducts
  (artifact digest), signed via the signature bundle. It is not a formally
  certified SLSA attestation.

## Reproducibility

```bash
lingopack build . --reproducible --output ./out1
lingopack build . --reproducible --output ./out2
# or use the saved record:
lingopack verify-reproducibility <build-id>
```

Payload comparison ignores signatures, timestamps, and metadata. For strict
reproducibility, toolchains/compiler output must themselves be deterministic;
source modifications during build fail reproducible builds.
