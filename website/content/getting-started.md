# Getting started

LingoPack is a universal build and artifact engine. It turns a repository into a planned, sandboxed, cached, verifiable build — producing signed artifacts, static payloads, OCI layouts, or optimized Docker images.

## Install

**macOS / Linux**

```bash
curl -fsSL https://raw.githubusercontent.com/LingoQL/lingopack/main/install.sh | sh
lingopack --version
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/LingoQL/lingopack/main/install.ps1 | iex
lingopack --version
```

You can also build from source with the pinned Rust toolchain:

```bash
cargo build --release
./target/release/lingopack --version
```

## Your first build

Run from any supported repository:

```bash
lingopack plan .                 # inspect detection + canonical BuildPlan JSON (does not build)
lingopack build . --output out   # build, verify-ready signed directory artifact
lingopack verify out             # verify checksums, signature, provenance, SBOM
```

LingoPack inspects manifests, lockfiles, source files, and first-party scripts. It detects the provider, plans stages, resolves toolchains, snapshots the source into a private workspace, and executes the stages in a sandbox. Dependency-install stages that need registry access automatically select the networked profile when policy permits it.

## Common build modes

| Goal | Command |
|------|---------|
| Local directory artifact | `lingopack build . --output ./out` |
| Static site publishable payload | `lingopack build ./site --format static-directory --output ./out` |
| Load an image into Docker | `lingopack build . --format docker-daemon --docker-tag my-app:latest` |
| Portable Docker archive | `lingopack build . --format docker --output ./out` |
| Optimized runtime image | `lingopack build . --format docker --optimized` |
| Prove it builds, export nothing | `lingopack build . --build-confirmation` |
| Plan only | `lingopack plan . --json` |
| Pull/inspect required builder image | `lingopack prewarm .` |

## Choose the right mode

- **Deploying an application** (for example a multi-service web app, API server, frontend, or production CLI release): use the default directory artifact or `--format docker / docker-daemon`, optionally `--optimized`.
- **Pre-deploy validation** (for example asking “will this build?” before scheduling a deployment): use `--build-confirmation`. It runs all stages, fails on compile/static-generation errors, and skips artifact assembly, output copying, signing, image export, and runtime base-image pulls. See [Build confirmation](build-confirmation.html).
- **Fresh worker / cold-start performance**: warm builder base images with `lingopack prewarm .`, enable a shared package store for cross-project downloads, and use the default 8-CPU envelope. See [Cold-build performance](performance.html) and [Caching](caching.html).

## Inspect and diagnose

```bash
lingopack inspect . --verbose
lingopack providers list
lingopack doctor --security
lingopack security check . --json
```

For a failed stage, re-run with `--verbose --keep-workspace` or inspect the logs with `--json`. Stage cache hits skip completed work, so fixing a later stage does not repeat earlier successful stages.

## Where to go next

- [CLI reference](cli.html) — every command and build flag.
- [Configuration](configuration.html) — `lingopack.toml`, policies, resources, custom builds.
- [Environment variables](environment.html) — host variables, build-stage overrides, and provider tuning defaults.
- [Languages & providers](languages.html) — all supported ecosystems and fixture evidence.
- [How builds run](how-builds-run.html) — detection, BuildPlan IR, DAG execution, export.
- [Caching & incremental builds](caching.html) — L1/L2/remote, package store, builder layers, incremental compiler caches.
