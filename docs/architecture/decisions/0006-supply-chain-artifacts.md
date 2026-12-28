# ADR-0006: Sealed artifacts with SBOMs, signed checksums, and independent verification

- Status: accepted
- Context: Consumers need verifiable deployments and a clear runtime contract.
- Decision: export into a fresh directory with payload + metadata; generate
  SPDX/CycloneDX SBOMs, SLSA-aligned in-toto provenance, checksums, Ed25519
  signature bundle, optional tar.gz and OCI layout. Verify checksums, signature,
  provenance/marker/build consistency, tree digest, unlisted files. Pin keys
  explicitly for identity.
- Consequences: offline verification works; key management and cosign keyless
  support remain future work; SLSA alignment is not claimed as certification.
