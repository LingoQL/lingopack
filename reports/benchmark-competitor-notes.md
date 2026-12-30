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
3. **Railpack full Node build with BuildKit container:** started a privileged
   `moby/buildkit:latest` container named `lingopack-buildkit` and set
   `BUILDKIT_HOST=docker-container://lingopack-buildkit`. The Railpack plan
   resolved (node 26.15.0, `npm install`, `node index.js`) and BuildKit built
   layers, installing mise/Node and merging artifacts. The run reached
   `#21 exporting to client directory / copying files` (partial output ~88 MB)
   and did **not** complete during an extended wait; the job was terminated and
   the container removed. No completed timing exists, so Railpack is excluded
   from the comparison chart. This is a harness/runtime observation, not a
   statement about Railpack quality.
4. **Nixpacks full Node build (cold):** `nixpacks build <copy> --name
   lingopack-bench-node-nixpacks` with Docker Desktop 29.9.2 (linux/aarch64
   VM) exited 0. Shell timing with `date +%s` measured **654 s** (1 s
   resolution). The log (copied to
   `benchmarks/results/logs/nixpacks/nixpacks-node-cli-cold-run-1.log`)
   shows first-time base image pulls, Nix package downloads for `nodejs_18`
   and `npm-9_x`, `npm i`, Docker build layers, and image export/unpacking.
5. **Nixpacks full Node build (warm):** `python3
   benchmarks/run_competitors.py --tool nixpacks --binary
   /tmp/lingopack-competitors/nixpacks/nixpacks --version 1.41.0 --fixture
   node-cli --modes warm --runs 1 --output
   benchmarks/results/nixpacks-local.json` exited 0 in **15,706 ms**. Docker
   image `lingopack-bench-nixpacks-node-cli-warm-1` size was
   928,805,739 bytes (includes base image/toolchain, not app payload alone).
   Log: `benchmarks/results/logs/nixpacks/nixpacks-node-cli-warm-run-1.log`.
6. **Interpretation:** Nixpacks builds Docker images through a Docker daemon;
   LingoPack builds a local sandboxed payload using host toolchains. Timings
   and artifact sizes are not apples-to-apples. Only the node-cli fixture was
   measured with Nixpacks; other fixtures and other competitors were not
   completed and are not claimed.
