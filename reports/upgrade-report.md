# Automated upgrade report

Generated: 2026-12-30T00:15:56.819928+00:00

## Rust toolchain
- Unchanged: 1.101.0 (latest stable channel)

## Cargo dependencies
- Cargo.lock unchanged (no newer semver-compatible versions).

## Base images
- PYTHON_IMAGE: `python:3.14-bookworm` → `python:3.15-bookworm`
- PYTHON_OPTIMIZED_IMAGE: `python:3.14-slim-bookworm` → `python:3.15-slim-bookworm`
- JVM_IMAGE: `eclipse-temurin:25-jdk` → `eclipse-temurin:27-jdk`
- JVM_OPTIMIZED_IMAGE: `eclipse-temurin:25-jre` → `eclipse-temurin:27-jre`
- DOTNET_IMAGE: `mcr.microsoft.com/dotnet/sdk:10.0` → `mcr.microsoft.com/dotnet/sdk:11.0`
- SWIFT_IMAGE: `swift:6.2-bookworm` → `swift:6.4-bookworm`
- PHP_IMAGE: `php:8.5-cli-bookworm` → `php:8.6-cli-bookworm`
- UBUNTU_IMAGE: `ubuntu:26.04` → `ubuntu:27.04`
- NODE_IMAGE: updated to node:26-bookworm (Corepack-free pnpm/Yarn provisioning implemented; Node 26 builder validated).
- NODE_OPTIMIZED_IMAGE: updated to node:26-bookworm-slim (tracks NODE_IMAGE; runtime images carry the provisioned manager).

## Latest upstream resources
- Node.js latest LTS: v26.15.1 (latest release v27.0.0-alpha.0.5.0); verified downloads resolve dynamically from nodejs.org.
- Go latest stable: go1.27.5; verified downloads resolve dynamically from go.dev.

## Applied
- Updates applied; the GitHub upgrade workflow runs Rust, Docker, and language tests before publishing a new version.
