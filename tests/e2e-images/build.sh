#!/usr/bin/env bash
# Build the arm64 Linux E2E toolchain images used by tests/docker_full_catalog.py.
set -euo pipefail
cd "$(dirname "$0")"
for spec in \
  "Dockerfile.toolbox lingopack/e2e-toolbox:latest" \
  "Dockerfile.node lingopack/e2e-node:latest" \
  "Dockerfile.node-orchestrators lingopack/e2e-node-orchestrators:latest" \
  "Dockerfile.jvm lingopack/e2e-jvm:latest" \
  "Dockerfile.rust lingopack/e2e-rust:latest" \
  "Dockerfile.extras lingopack/e2e-extras:latest" \
  "Dockerfile.clojure lingopack/e2e-clojure:latest" \
  "Dockerfile.buck2 lingopack/e2e-buck2:latest" \
  "Dockerfile.lean lingopack/e2e-lean:latest"; do
  read -r dockerfile tag <<<"$spec"
  echo "==> building $tag from $dockerfile"
  docker build -f "$dockerfile" -t "$tag" .
done
