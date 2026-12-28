# Competitor benchmark attempts — raw observations

This file is filled from actual observed runs only. Third-party binaries
were checksum/digest verified before execution.

## Verified tools

- Railpack v0.46.2 darwin arm64: SHA-256 verified against release `checksums.txt`: `e7247df2e6dadcf6d9dd67be818158b1241df6d8d1c62c9d13f13e46fcaa5476`.
- Nixpacks v1.41.0 aarch64-apple-darwin: SHA-256 verified against GitHub release
  asset digest: `0c6799690ad0b7328691fe3e457ec93ddc250ab229b7422fe8d8cb6ecc72a70c`.
- BuildKit: `moby/buildkit:latest` container `lingopack-buildkit`, started
  privileged in Docker Desktop 29.9.2 for Railpack (`BUILDKIT_HOST=docker-container://lingopack-buildkit`).

## Observed attempts

1. **Railpack, Node fixture, first attempt without BuildKit:** exited 1 with
   `BUILDKIT_HOST environment variable is not set`; this is a setup failure,
   not a build-time measurement.
2. **Nixpacks, Node fixture, `--out` mode:** exited 0 in 0.02s, but the output
   contained only `.nixpacks/Dockerfile`, `build.sh` and a nixpkgs expression
   — it did not build an image, so it is **not** a completed build timing and is
   excluded from comparison. Nixpacks full build requires Docker.
3. **Railpack/Nixpacks full Node builds:** in progress / result recorded below
   by the session evidence (see appended final observation section).
