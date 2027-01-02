# LingoPack

LingoPack builds applications from source in isolated containers or OS
sandboxes. It detects the project type, creates a readable build plan, runs the
build stages, and exports a signed artifact with an SBOM and provenance.

Version 0.0.1 adds Docker builds, runnable Docker image export, Windows support,
Rust 1.101, and updated benchmarks.

[Report a bug](https://github.com/LingoQL/lingopack/issues) · [Release notes](CHANGELOG.md) · Apache-2.0

**Documentation website:** <https://lingoql.github.io/lingopack/> — the full
documentation site is generated from this repository (see `website/`).

## Contents

- [Install](#install)
- [Upgrade and uninstall](#upgrade-and-uninstall)
- [Quick start](#quick-start)
- [Every command](#every-command)
- [Common `build` flags](#common-build-flags)
- [Build-time environment and resources](#build-time-environment-and-resources)
- [Host and build-stage environment variables](#host-and-build-stage-environment-variables)
- [Node projects and package managers](#node-projects-and-package-managers)
- [Deploying to LingoQL](#deploying-to-lingoql)
- [How builds run](#how-builds-run)
- [Benchmarks](#benchmarks)
- [Security](#security)
- [Caching](#caching)
- [Cache isolation](#cache-isolation)
- [Languages, frameworks and custom use](#languages-frameworks-and-custom-use)
- [Configuration example](#configuration-example)
- [Development](#development)
- [Documentation](#documentation)

## Install

The installers verify the SHA-256 checksum from the release's
`SHA256SUMS.txt` before extracting anything. They install for the current
user only and do not use sudo or Administrator.

### macOS and Linux

```bash
curl -fsSL https://raw.githubusercontent.com/LingoQL/lingopack/v0.0.1/install.sh -o install.sh
sh install.sh --version v0.0.1
```

To upgrade to the latest published release without knowing its tag, pass
`latest` or `@latest`:

```bash
sh install.sh --version latest
# or: sh install.sh --version @latest
```

The installer resolves the latest tag from the GitHub Releases API, downloads
that release's asset and `SHA256SUMS.txt`, and verifies the SHA-256 before
installing. Pinning an explicit tag such as `--version v0.0.1` is still
supported for reproducible installs.

The default install directory is `~/.local/bin`. Use `--install-dir` to
change it. Supported: macOS arm64/x86_64, Linux x86_64/aarch64.

On Linux, install Docker (recommended) or Bubblewrap:

```bash
# Docker: https://docs.docker.com/engine/install/
# Or native fallback:
sudo apt-get install bubblewrap
```

### Windows (x64 and ARM64)

Open PowerShell and run:

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/LingoQL/lingopack/v0.0.1/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.0.1
# or latest: -Version latest   (or -Version @latest)
```

This installs `lingopack.exe` under `%LOCALAPPDATA%\Programs\LingoPack` and
adds that directory to your user PATH. Open a new terminal afterwards.

Windows builds use Docker Desktop with Linux containers. Install and start
Docker Desktop before running `lingopack build`:

```powershell
docker info
lingopack doctor --security
```

If Docker is not running, `lingopack doctor` tells you exactly what to start.
Windows containers are not required; Docker Desktop's Linux engine is used.

### Manual install

Every release provides:

| Platform | Archive |
|----------|---------|
| macOS arm64 | `lingopack-v0.0.1-aarch64-apple-darwin.tar.gz` |
| Linux x86_64 | `lingopack-v0.0.1-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64 | `lingopack-v0.0.1-aarch64-unknown-linux-gnu.tar.gz` |
| Windows x64 | `lingopack-v0.0.1-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `lingopack-v0.0.1-aarch64-pc-windows-msvc.zip` |

Download the archive and `SHA256SUMS.txt` from the
[releases page](https://github.com/LingoQL/lingopack/releases/latest), verify the
checksum, then extract the binary into a directory on your PATH.

The published `SHA256SUMS.txt` attached to each GitHub release is the source
of truth for asset hashes (it covers every platform archive).

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

```powershell
Get-FileHash .\lingopack-v0.0.1-x86_64-pc-windows-msvc.zip -Algorithm SHA256
# Compare the hash with the matching line in SHA256SUMS.txt
```

## Upgrade and uninstall

### Upgrade

`lingopack upgrade check` only checks the latest GitHub release; it never
updates automatically. To upgrade, run the installer again with the new tag:

```bash
sh install.sh --version latest
lingopack version
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version latest
lingopack version
```

Keep the previous binary until you have run `lingopack doctor --security`. To
roll back, install the older release tag the same way.

### Uninstall

macOS / Linux:

```bash
rm -f ~/.local/bin/lingopack
rm -rf ~/.cache/lingopack ~/.local/state/lingopack ~/.local/share/lingopack
# Optional: remove the local signing key. Back it up first if you need to verify old artifacts.
rm -rf ~/.config/lingopack
```

Windows PowerShell:

```powershell
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Programs\LingoPack"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", (($userPath -split ';' | Where-Object { $_ -ne "$env:LOCALAPPDATA\Programs\LingoPack" }) -join ';'), "User")
Remove-Item -Recurse -Force "$env:USERPROFILE\.cache\lingopack", "$env:USERPROFILE\.local\state\lingopack" -ErrorAction SilentlyContinue
```

## Quick start

```bash
lingopack plan ./my-app          # show the build plan, does not build
lingopack build ./my-app --output ./out --stats
lingopack verify ./out
lingopack info --backends
lingopack doctor --security
```

The installers print the LingoPack ASCII logo once after installation.
`lingopack --version` prints a single plain version line and `lingopack version`
prints build details without repeating the logo. Every non-JSON
`lingopack build` starts with an ASCII build header showing the LingoPack
version, app name, detected app type/framework and providers.

`lingopack plan ./` succeeds even when the project has dependency-install
stages that need network access. When a plan contains stages that need
registry access (pip/npm/cargo/go installs, Node package-manager provisioning
for pnpm/yarn, or a custom `install_command`), LingoPack automatically applies the `networked`
profile for the build when platform policy permits it — no extra flag is
required. Builds with no network-requiring stages keep the hardened,
network-denied default. An explicit `--security-profile hardened`, a
repository-pinned hardened profile, `--offline`/`--network deny`, or a
platform policy that disables networked builds still fail closed before such
a stage runs.

### Every command

| Command | What it does |
|---------|--------------|
| `lingopack build [PATH] [OPTIONS]` | Detect, plan, sandbox-execute, cache, sign and export an application. Defaults to the current directory; file exports default to `./lingopack-output`, while Docker image formats are image-only unless `--output` is given. |
| `lingopack init [PATH]` | Interactive project wizard writing `lingopack.toml` (app name, build/start command, kind, formats, cache/network settings; `--yes` for non-interactive defaults). |
| `lingopack deploy [PATH]` | Deploy the project to LingoQL via the MCP API: zips the project, prompts for workspace/region/API key interactively (or takes flags/env), uploads via `upload_zip`/`create_zip_upload`, calls `deploy_from_zip`, streams `watch_deployment` status and prints the final public URL. |
| `lingopack plan [PATH]` | Print the canonical JSON build plan without building. Lists stages, commands, required network, toolchains, runtime and artifact contract. |
| `lingopack inspect [PATH]` | Inspect source files, language signals and framework/detection evidence. |
| `lingopack detect [PATH]` | Show automatic language/framework detections for a project. |
| `lingopack validate [PATH]` | Check that a project can be planned (config, policy, inputs). |
| `lingopack verify <OUTPUT>` | Verify artifact checksums, Ed25519 signature, provenance, SBOM and tree consistency. |
| `lingopack verify-reproducibility <BUILD_ID>` | Rebuild a recorded build with a fresh cache and compare artifact payload digests. Add `--coordinator URL --workers w1,w2` to reproduce the recorded build on two coordinator workers and compare artifact/plan digests across machines. |
| `lingopack coordinator serve --listen HOST:PORT` / `worker --coordinator URL` | Run the lease-based distributed build coordinator or a worker agent. Jobs are deduplicated, leases expire and requeue, placement is cache-aware, completion is idempotent, and cancelled builds are killed on the worker. See [Distributed builds](https://lingoql.github.io/lingopack/docs/distributed.html). |
| `lingopack signing <command> ...` | Run the remote artifact signing service, manage rotating/revocable keyrings (file or external KMS bridge), issue scoped short-lived tokens, or verify signed build attestations against a consumer trust policy. Also shipped as the standalone `lingopack-signing-service` binary. See [Remote signing](https://lingoql.github.io/lingopack/docs/signing.html). |
| `lingopack security check [PATH]` | Plan, evaluate policy and preflight the selected execution backend. |
| `lingopack security advisories` | Query published GitHub security advisories for a dependency or package. |
| `lingopack toolchain list` | List built-in verified toolchain acquisition sources and installed toolchains. |
| `lingopack toolchain install <name@version>` | Download and verify a built-in toolchain (for example `node@22`, `go@1.22`). |
| `lingopack cache status` | Show the local tenant/project cache namespace, size, quota usage, locked entries and last-access metrics (`--json`). |
| `lingopack cache gc [--max-size-mb N] [--per-namespace-mb M]` | Evict least-recently-used entries to enforce global and per-tenant/project quotas (`--json`). |
| `lingopack cache clean` | Remove unreferenced, unpinned cache entries from all namespaces. |
| `lingopack cache verify` | Verify cache signatures, namespace binding, manifests and archives. |
| `lingopack cache repair` | Remove corrupt cache entries. |
| `lingopack providers list` | List every built-in language/framework provider. |
| `lingopack providers info <id>` | Show provider details and the language compatibility record. |
| `lingopack benchmark run [OPTIONS]` | Run the local benchmark harness against fixture directories (`--backend`, `--image`, `--format`, `--runs`, `--modes`). |
| `lingopack benchmark compare <A> <B>` | Compare median wall times between two benchmark reports. |
| `lingopack prewarm [PATH] [--all] [--layers] [--image <ref>]` | Pull and verify builder base images ahead of time (`--all` pulls every built-in default image); `--layers` runs a Docker build and captures signed project-specific builder layers for cacheable stages. |
| `lingopack doctor [OPTIONS]` | Diagnose Docker, sandboxes, toolchains, cache and security; `--security` runs a live sandbox probe; `--fix` applies safe fixes (cache dir/repair, toolchain directory). |
| `lingopack info [OPTIONS]` | Show system, security, providers, backends, cache, toolchains, features (`--features`), all as `--json` if needed. |
| `lingopack version [--json]` | Show detailed version, build, Rust and schema information. |
| `lingopack upgrade info` | Show release channels, schema compatibility and rollback guidance. |
| `lingopack upgrade check` | Read-only check of the latest published GitHub release; never auto-updates. |
| `lingopack completions <shell>` | Generate shell completion scripts. |

### Common `build` flags

| Flag | Meaning |
|------|---------|
| `--backend auto\|docker\|sandbox-exec\|bubblewrap\|oci\|microvm\|bare-metal` | Execution backend. Auto picks Docker when reachable, otherwise native Seatbelt/Bubblewrap. |
| `--image <ref>` | Optional base-image override; normally auto-detected and pulled on demand. |
| `--image-pull missing\|always\|never` | Refresh policy for mutable base-image tags (default `missing`; `LINGOPACK_IMAGE_PULL` sets the same policy). `always` runs before cache-key computation so updated image IDs invalidate stale cached stages. |
| `--docker-tag <ref>` | Output image reference for Docker export (default `lingopack/<app>:<version>`). |
| `--optimized` | Optimize the exported Docker image: slimmer runtime base, production env defaults (`NODE_ENV=production` / `PYTHONUNBUFFERED=1`), non-root-owned app files. App files are always owned by UID 65532 in both modes. Optional; `--optimzed` is accepted as an alias. |
| `--build-confirmation` | Run all build stages to confirm the project builds, then stop without assembling artifacts, copying static output, signing, building an image, or pulling the runtime base image. No output directory is created; exits non-zero on any stage failure. Useful for delegated pre-deploy checks that only need compile/static-generation proof. |
| `--format <list>` | Artifact formats: `directory`, `bundle`, `oci`, `docker`, `docker-daemon`, `static-directory`, `executable`. Repeat or comma-separate. Giving `--format` replaces the default `directory` format; `docker`/`docker-daemon` are image-only by default (no output tree) unless `--output` is passed. |
| `--security-profile hardened\|networked\|trusted-bare-metal` | Policy profile. Defaults to hardened; plans with registry-access stages (dependency installs, pnpm/yarn package-manager provisioning, custom `install_command`) automatically select networked when policy permits. |
| `--network deny\|allow` | Explicit network override for stages. |
| `--cache enabled\|disabled`, `--no-cache`, `--cache-key <key>` | Cache controls. |
| `--output <dir>`, `--progress auto\|plain\|none`, `--stats`, `--json`, `--verbose` | Output directory (explicitly opts container builds back into writing artifact tree/metadata/image.tar), progress, timing and diagnostics. |
| `--timeout <secs>` | Build timeout. |
| `--env KEY=VALUE` | Repeatable environment variable for every build stage (merged with `[build.environment]`). Values are visible in plan JSON; supply secrets through `LINGOPACK_SECRET_*` instead. |
| `--cpu <cores>`, `--memory <size>`, `--pids-limit <n>`, `--disk <size>` | Per-build resource overrides (for example `--cpu 2 --memory 4GiB`). They override `[resources]`, are clamped to platform/org policy caps, and accept suffixes such as `GiB`/`MiB`. |
| `--reproducible`, `--offline` | Reproducible artifact output; disable toolchain/stage network. |
| `--watch` | Rebuild the project whenever source files change (local iteration; Ctrl-C to stop). |
| `--advisory-policy off\|warn\|fail` | Query OSV advisories for SBOM dependency components at build time; `fail` blocks export, `warn` writes `metadata/advisory-report.json` and continues. |
| `--cosign` | Also invoke an operator-supplied `cosign sign-blob` with ambient OIDC credentials, writing `metadata/cosign.bundle` and `metadata/cosign.json`. Optional CLI integration only: stub flow tested, live Fulcio/Rekor OIDC flow not validated here; no managed keyless service is provided. |
| `--platform-policy <file>`, `--org-policy <file>`, `--project-policy <file>` | Policy files (merge only tightens restrictions). |
| `--name <name>`, `--platform <p>`, `--architecture <a>`, `--keep-workspace`, `--no-sign` | Naming, target checks, workspace debugging and signing controls. |

Run `lingopack <command> --help` for the complete, authoritative flag list.

### Build-time environment and resources

Build stages can receive environment variables in two ways:

```bash
# Per invocation (repeatable; non-secret values)
lingopack build . --env NODE_OPTIONS=--max-old-space-size=3072
```

```toml
# Persisted in lingopack.toml; applies to provider and custom-build stages
[build.environment]
NODE_OPTIONS = "--max-old-space-size=3072"

[resources]
cpu = 2                 # cores, converted to millicores
memory = "4GiB"         # build-stage memory limit
pids_limit = 2048
disk = "16GiB"
timeout = 1800          # seconds
```

`--env` values are merged into the plan environment and passed to every stage;
`[build.environment]` is applied to provider stages as well as custom builds.
Both are ordinary build inputs and appear in `lingopack plan --json` and build
metadata, so do not store credentials there. Secrets belong in the host
environment with the `LINGOPACK_SECRET_` prefix (for example
`LINGOPACK_SECRET_NPM_TOKEN` is delivered to stages as `NPM_TOKEN`) and are
redacted from logs, excluded from caches and blocked from artifact export.
Every environment value delivered to a stage is hashed into the stage cache
key — there is no name-based secret heuristic or fixed allowlist, so changing
`NODE_ENV`, an arbitrary `--env` key, or a variable named `MY_API_TOKEN`
invalidates cached stages. Explicit `LINGOPACK_SECRET_*` names and values are
never written to the plan, logs, or cache manifests; instead their canonical
keyed digest is included in the stage key, incremental cache key, and
container-image reuse key. Changing, adding, or removing any secret therefore
also forces a rebuild without exposing the secret or creating an unkeyed
guessing oracle from the cache key. Ambient host variables not declared through
`--env`, `[build.environment]`, or `LINGOPACK_SECRET_*` are not inherited by
build stages, so they cannot affect outputs.

#### Environment changes and cached secrets

The `LINGOPACK_SECRET_*` pattern is a **host-side prefix selector**, not a
wildcard over project variables and not an allowlist of names. Any host variable
starting with that prefix is delivered to stages with the prefix removed; its
exact name and value are excluded from plan JSON, logs, cache manifests and
exported artifacts, while an HMAC-SHA256 digest keyed by
`LINGOPACK_SECRET_FINGERPRINT_KEY_HEX`/`FILE` (or the cache signing key) enters
the stage, incremental and image-reuse keys. Changing, adding or removing a
secret therefore invalidates affected cache entries without storing the secret
or creating an unkeyed guessable hash. No arbitrary project key is treated as a
secret based on its name: `NPM_TOKEN`, `DATABASE_URL` or any other ordinary key
passed through `--env`, `[build.environment]`, toolchain/plan/stage/command
environment is hashed in full and invalidates the relevant stage keys when its
name or value changes. Other stages with different declared inputs or
environments keep their cache entries; this is selective invalidation, not a
whole-project cache wipe. Provider defaults and automatic runtime variables
(`CI`, `TZ`, `LANG`, `LC_ALL`, `SOURCE_DATE_EPOCH`, etc.) participate the same
way. See [Caching & incremental builds](https://lingoql.github.io/lingopack/docs/caching.html).

CLI resource flags override `[resources]` for that build and are capped by the
evaluated platform/organization policy; values above a cap are clamped, never
allowed to weaken policy. Defaults use available CPU cores up to 8, 8 GiB memory, 4096 PIDs,
16 GiB disk and 1800 seconds; `--timeout` remains an independent request-level
override (capped at 3600 seconds by the default platform policy).

### Host and build-stage environment variables

LingoPack distinguishes host variables that configure the CLI or executor from build-stage variables that are passed into the sandbox. Host variables are never inherited silently by build stages; pass a value explicitly with `--env KEY=VALUE` or `[build.environment]` when a build tool needs it. Stage-variable precedence is provider defaults, then `[build.environment]`, then CLI `--env`. Every ordinary stage variable is hashed into the stage cache key, while `LINGOPACK_SECRET_*` values are represented only by a keyed digest.

The documentation website has the complete host and provider reference, including advanced settings, at <https://lingoql.github.io/lingopack/docs/environment.html>. The most important host variables are listed below.

| Host variable | Default | What it controls |
|---------------|---------|------------------|
| `LINGOPACK_BACKEND` | auto-detected | Default execution backend (`auto`, `docker`, `sandbox-exec`, `bubblewrap`, `oci`, `microvm`, or `bare-metal`) when `--backend` is not passed. |
| `LINGOPACK_OFFLINE` | unset | Set to `1` to disable toolchain downloads, stage network access, and remote cache access, like `--offline`. |
| `LINGOPACK_CONTAINER_IMAGE` | per-language default | Fallback Docker base-image override when `--image` is not passed. An explicit `--image` wins. |
| `LINGOPACK_OCI_IMAGE` | `docker.io/library/ubuntu:27.04` | Base image for the rootless OCI backend. Prefer a digest pin for reproducible builds. |
| `LINGOPACK_DOCKER_TAG` | `lingopack/<app>:<version>` | Fallback output image tag for Docker exports when `--docker-tag` is not passed. |
| `LINGOPACK_IMAGE_PULL` | `missing` | Mutable-tag pull policy: `missing` (alias `if-not-present`), `always`, or `never`. `--image-pull` wins. |
| `LINGOPACK_IMAGE_PULL_ATTEMPTS` | `3` | Number of pull attempts for base-image preflight and runtime image export, clamped to 1 through 10. |
| `LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS` | `2000` | Base delay in milliseconds between pull attempts, capped at 60000. The delay grows linearly by attempt number (2 s, then 4 s, and so on at the default). |
| `LINGOPACK_CACHE_DIR` | XDG/`~/.cache/lingopack` | Local tenant-isolated L1 cache root. |
| `LINGOPACK_STATE_DIR` | XDG/`~/.local/state/lingopack` | Build records and opt-in telemetry state. |
| `LINGOPACK_TOOLCHAIN_DIR` | XDG/`~/.local/share/lingopack/toolchains` | Verified toolchain bundle store. |
| `LINGOPACK_TENANT_ID` | OS user identity | Tenant identifier used in standalone cache namespaces. |
| `LINGOPACK_CACHE_PROJECT_ID` | canonical path hash | Stable project identifier for remote-only or multi-worker caches. |
| `LINGOPACK_SHARED_CACHE_DIR` | unset | Shared filesystem L2 cache directory; must differ from the local cache root. |
| `LINGOPACK_SHARED_PACKAGE_STORE_DIR` | unset (default `<LINGOPACK_CACHE_DIR>/package-store`) | Cross-project shared package download store scoped to tenant and toolchain. A tenant-scoped local store is enabled by default; set this variable to an operator-managed path or to an empty string to disable it. |
| `LINGOPACK_CACHE_MAX_MB` | `10240` | Global cache quota in MiB shown by `cache status` and used by `cache gc` unless overridden by `--max-size-mb`. |
| `LINGOPACK_CACHE_NAMESPACE_MAX_MB` | unlimited | Per-tenant/project namespace quota in MiB for `cache status` and `cache gc`. |
| `LINGOPACK_REMOTE_CACHE_URL` | unset | Base URL for signed HTTP/object-store L2 cache; HTTPS is required unless explicitly allowed. |
| `LINGOPACK_REMOTE_CACHE_TOKEN` | unset | Optional bearer token for the remote cache. |
| `LINGOPACK_REMOTE_CACHE_SIGNING_KEY_HEX` | unset | Ed25519 writer private key in hex; makes the remote cache writable. |
| `LINGOPACK_REMOTE_CACHE_SIGNING_KEY_FILE` | unset | File containing the remote cache writer key. |
| `LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS` | unset | Comma-separated Ed25519 public keys in hex for verifying remote entries. |
| `LINGOPACK_REMOTE_CACHE_PUBLIC_KEY` | unset | Legacy alias for a single trusted remote cache public key. |
| `LINGOPACK_REMOTE_CACHE_ALLOW_INSECURE_HTTP` | off | Set to `1`, `true`, or `yes` to allow plain HTTP on an explicitly trusted network only. |
| `LINGOPACK_SIGNING_KEY_FILE` | XDG config `lingopack/signing.key` | Ed25519 artifact signing key file; back it up if you need to verify old artifacts. |
| `LINGOPACK_COSIGN` | off | Set to `1`, `true`, or `yes` to invoke the operator-supplied `cosign sign-blob` for artifact exports using ambient OIDC credentials. Optional integration; live OIDC flow not validated in repo evidence. |
| `LINGOPACK_COSIGN_BIN` | `cosign` | Cosign executable used when signing is enabled. |
| `LINGOPACK_TELEMETRY` | off | Set to `1`, `true`, `yes`, or `on` to opt in to local telemetry events. |
| `LINGOPACK_TELEMETRY_ENDPOINT` | unset | Optional HTTPS collector URL for redacted telemetry events. |
| `LINGOPACK_ADVISORY_POLICY` | `off` | Default OSV advisory policy when `--advisory-policy` is not passed: `off`, `warn`, or `fail`. |
| `LINGOPACK_NETWORK_CHECK` | enabled | Set to `0` to skip network checks in `lingopack doctor`. |
| `LINGOPACK_BARE_METAL_AUTHORIZED` | unset | Set to `1` only for explicitly trusted workloads; bare metal also requires the trusted profile, backend, and policy. |
| `LINGOPACK_FIRECRACKER_BIN`, `LINGOPACK_MICROVM_KERNEL`, `LINGOPACK_MICROVM_ROOTFS`, `LINGOPACK_MICROVM_GUEST_AGENT` | unset | Provisioning for the opt-in Firecracker `microvm` backend: Firecracker binary, kernel image, rootfs image containing `/opt/lingopack/guest-init`, and guest protocol version `v1`. Requires Linux KVM and e2fsprogs (`mke2fs`/`debugfs`). |
| `LINGOPACK_MICROVM_VCPUS`, `LINGOPACK_MICROVM_MEMORY_MIB` | `2`, `2048` | Operator-configured upper bounds for each microVM's vCPU count and RAM. Stage resource requests are clamped to these values by Firecracker machine-config; workspace disk size is the stage `--disk` quota. |
| `LINGOPACK_COORDINATOR_AUTH_SECRET`, `LINGOPACK_COORDINATOR_LISTEN`, `LINGOPACK_COORDINATOR_URL`, `LINGOPACK_COORDINATOR_TOKEN`, `LINGOPACK_COORDINATOR_CA_CERT` | unset / `127.0.0.1:8787` / unset | Coordinator HMAC bearer-token secret (at least 16 bytes), listen address, worker/coordinator URL, bearer token, and CA certificate for HTTPS verification. `--insecure-dev` is required to disable authentication for local tests. |
| `LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY`, `LINGOPACK_COORDINATOR_AUTH_SIGNING_KEY` | unset | Asymmetric `lp2` Ed25519 token mode: the issuer holds the private signing key (64 hex chars) and coordinators verify with only the public key, separating minting from verification. Mutually exclusive with the HMAC secret. |
| `LINGOPACK_COORDINATOR_AUTH_SECRET_PREVIOUS`, `LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY_PREVIOUS` | unset | Rotation overlap: previous HMAC secret(s) or Ed25519 public key(s) accepted alongside the current key so tokens can be rolled without downtime; remove after tokens expire. |
| `LINGOPACK_COORDINATOR_TLS_CERT`, `LINGOPACK_COORDINATOR_TLS_KEY`, `LINGOPACK_COORDINATOR_DATABASE_URL`, `LINGOPACK_COORDINATOR_ALLOW_INSECURE_DATABASE`, `LINGOPACK_COORDINATOR_REAPER_INTERVAL_MS`, `LINGOPACK_COORDINATOR_QUOTA_CONFIG`, `LINGOPACK_COORDINATOR_RATE_LIMIT_MAX`, `LINGOPACK_COORDINATOR_RATE_LIMIT_WINDOW_SECONDS` | unset / `5000` / unset | HTTPS certificate/key pair (required for non-loopback), PostgreSQL URL for persistent/HA state (`sslmode=require/verify-ca/verify-full` use native-tls with hostname verification; `disable`/absent keeps the fail-closed NoTls guardrail), lease-expiry reaper interval, tenant quota JSON config, and fixed-window rate limit controls (cluster-wide in Postgres mode). |
| `LINGOPACK_SIGNING_KEYRING_DIR`, `LINGOPACK_SIGNING_KMS_COMMAND`, `LINGOPACK_SIGNING_TOKEN_SECRET`, `LINGOPACK_SIGNING_TOKEN_SECRET_FILE`, `LINGOPACK_SIGNING_BIND`, `LINGOPACK_SIGNING_TENANT` | config keyring / unset / unset / unset / `127.0.0.1:8787` / unset | Remote signing service key ring, external KMS bridge command, HMAC token secret (at least 32 bytes), bind address and tenant. |
| `LINGOPACK_SIGNING_SERVICE_URL`, `LINGOPACK_SIGNING_TOKEN` | unset | When both are set, artifact export requests a remote-signed Ed25519 build attestation from `lingopack signing serve` instead of loading a local long-lived signing key. Setting only one is an error; both unset keeps local signing unchanged. |
| `LINGOPACK_SIGNING_AUDIT_FILE`, `LINGOPACK_SIGNING_AUDIT_FAIL_CLOSED` | unset | JSONL audit trail of sign/rotate/revoke/retire decisions and fail-closed mode (mutating requests return 503 after an audit write failure). |
| `LINGOPACK_SIGNING_TLS_CERT`, `LINGOPACK_SIGNING_TLS_KEY` | unset | PEM certificate chain and private key for built-in rustls HTTPS on the signing service; non-loopback binds require TLS (or an explicit `--allow-non-loopback` behind a trusted terminator). |
| `LINGOPACK_SIGNING_CA_CERT` | system roots | Optional PEM CA for the signing client and the artifact remote-signing path; certificate verification is never disabled. |
| `LINGOPACK_SIGNING_TLS_CLIENT_CA`, `LINGOPACK_SIGNING_TLS_CLIENT_CERT`, `LINGOPACK_SIGNING_TLS_CLIENT_KEY`, `LINGOPACK_SIGNING_TLS_BIND` | unset | Mutual TLS for the signing service: require/verify client certificates against the CA, client identity (pair or combined PEM) for `SigningClient`/artifact remote signing, and optional second HTTPS listener while `--bind` stays plain HTTP. |
| `LINGOPACK_OTEL_TRACES_FILE`, `LINGOPACK_OTEL_METRICS_FILE` | unset | Optional best-effort OpenTelemetry-compatible OTLP JSON trace/metric file outputs, disabled by default; telemetry contains no paths, raw environment values, commands or secrets. |
| `LINGOPACK_EGRESS_MAX_BYTES`, `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED` | unset | Optional gateway egress controls: per-connection byte budget in each direction and fail-closed audit mode for the Docker host-controlled allowlist gateway. |
| `LINGOPACK_EGRESS_DNS_SINKHOLE` | unset | Set to `1` to run an opt-in DNS sinkhole on the gateway (port 53, UDP/TCP, always REFUSED) and point the build container upstream DNS at the gateway, closing DNS-label exfiltration while the proxy still resolves allowlisted destinations itself. |
| `LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS` | unset | Non-TLS CONNECT tunnels are denied by default (TLS tunnels are SNI-checked); set to `1` to restore the legacy host-constrained plain-tunnel relay. Plain absolute-form HTTP proxy requests are unaffected. |
| `LINGOPACK_EGRESS_STRICT`, `LINGOPACK_EGRESS_MAX_CONNECTIONS` | unset / `64` | Strict mode rejects TLS CONNECT with IP-literal target and missing SNI; max concurrent gateway connections (clamped to 1-4096). |
| `LINGOPACK_DOCKER_SWEEP_STALE`, `LINGOPACK_WORKSPACE_MAX_MIB`, `LINGOPACK_WORKSPACE_POLL_MS` | `1` / `16384` / `500` | Startup stale-resource sweep toggle, host-side workspace polling cap in MiB (`0` disables; not a kernel quota), and poll interval in milliseconds. |
| `LINGOQL_API_KEY` | unset | LingoQL MCP API key for the public `lingopack deploy` command; `LINGOPACK_API_KEY` is accepted as a legacy alias. Never written to disk, logs, or artifacts. |
| `LINGOQL_MCP_URL` | `https://api.lingoql.com/mcp` | Override the MCP endpoint for `lingopack deploy` (same as `--endpoint`). |

Secrets use the `LINGOPACK_SECRET_` prefix. The prefix is removed and the exact suffix becomes the variable name delivered to every build stage; for example, `LINGOPACK_SECRET_NPM_TOKEN=abc` is delivered as `NPM_TOKEN`. Secret values are redacted from logs and metadata, omitted from plan JSON, and never written to cache manifests. `LINGOPACK_SECRET_FINGERPRINT_KEY_HEX` or `LINGOPACK_SECRET_FINGERPRINT_KEY_FILE` optionally supplies a dedicated HMAC key for the keyed digests used in shared caches; otherwise LingoPack derives one from the cache signing key.

#### Provider defaults and language-specific tuning

The following stage defaults can be overridden with `[build.environment]` or `--env`. All ordinary provider variables are documented in full on the environment page.

- **Node.js / npm / pnpm / Yarn / Bun / Deno:** `NODE_OPTIONS` gets `--max-old-space-size=<25% of memory budget>`; `CIRCLE_NODE_TOTAL` follows the CPU budget (2 under <=2 GiB memory); under <=2 GiB memory `RAYON_NUM_THREADS=1` and `TURBO_TASKS_AVAILABLE_PARALLELISM=1` cap worker fan-out. npm/pnpm installs default to `fetch_retries=5`, retry timeouts of 1–5 seconds with factor 2, `network_concurrency=32`, and `maxsockets=32`, using `npm_config_*` and `pnpm_config_*` names. `NEXT_TELEMETRY_DISABLED` is not forced; set it yourself to opt out.
- **Rust / Cargo:** the fast release profile defaults are `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=2`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256`, `CARGO_PROFILE_RELEASE_DEBUG=false`, `CARGO_PROFILE_RELEASE_LTO=off`, and `CARGO_PROFILE_RELEASE_STRIP=symbols`. Workspace builds target only packages and binary targets that own discovered applications. For maximum runtime optimization, override `CARGO_PROFILE_RELEASE_OPT_LEVEL="3"` and optionally `CARGO_PROFILE_RELEASE_LTO="thin"`; set `CARGO_BUILD_JOBS` to cap Cargo parallelism.
- **Python:** `PIP_DISABLE_PIP_VERSION_CHECK=1` is set, and pip/uv download caches are declared as package stores when requirements or lockfiles pin dependencies. `PIP_CACHE_DIR` and `UV_CACHE_DIR` point inside the isolated workspace. Relocatable checked-hash `.pyc` files are cached under `.lingopack/pycache`.
- **Go:** `GOMODCACHE`, `GOCACHE`, and `GOPATH` point inside the workspace, `GOTOOLCHAIN=local`, `GOTELEMETRY=off`, and CGo follows the toolchain default so CGo-dependent dependencies build and run correctly (set `--env CGO_ENABLED=0` for portable binaries). Go uses native CPU parallelism; set `GOMAXPROCS` or `GOFLAGS` to tune it.
- **JVM:** Maven runs with `-B -T 1C -DskipTests package`; Gradle runs with `build -x test --no-daemon --parallel`; SBT compiles with `-batch compile`. Maven/Gradle dependency caches live under app output dirs (`target/.lingopack-m2`, `build/.lingopack-gradle`) so source-tree linters stay clean while cache paths stay workspace-relative; user `MAVEN_OPTS`/`GRADLE_OPTS` are respected.
- **.NET:** `NUGET_PACKAGES` points inside the workspace, `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `DOTNET_NOLOGO=1`, and `NuGetAudit=false` are defaults. `dotnet publish ... -c Release` restores NuGet and per-project `obj` caches incrementally.
- **Ruby / Rails / Rack / Jekyll:** Bundler installs with `BUNDLE_JOBS=4`; `BUNDLE_PATH`, `BUNDLE_USER_CACHE`, `BUNDLE_APP_CONFIG`, and `BUNDLE_USER_HOME` stay inside the workspace, and Jekyll installs with `BUNDLE_FROZEN=true`.
- **PHP / Composer:** Composer 2.11.4 is provisioned in a separate stage into `.lingopack/tools/composer.phar` with pinned SHA-256 verification (plus a PharData unzip shim when the image lacks zip), then installs with `--no-interaction --no-progress --prefer-dist --optimize-autoloader` (dev dependencies included because apps such as symfony-demo need dev bundles at runtime); `COMPOSER_CACHE_DIR` and `COMPOSER_HOME` are workspace-local. Build-stage PHP linting runs concurrently through `xargs -P` with the available CPU count.
- **Dart / Flutter / Swift / Zig / Crystal:** `PUB_CACHE` and `FLUTTER_SUPPRESS_ANALYTICS=true` are set for Dart/Flutter. Flutter web runs an explicit offline `pub get` and then builds with `--no-pub`; SwiftPM restores `.build` and SwiftPM caches; Zig restores local/global caches; Crystal restores `CRYSTAL_CACHE_DIR`.
- **Elixir / Gleam / Haskell / table providers:** `MIX_ENV=prod`, workspace-local `MIX_HOME` and `HEX_HOME`, Gleam's `build/packages` store, and Cabal `-j` are defaults. Table compiler providers use release optimization flags and declare incremental caches where the toolchain supports them.
- **Build systems:** GNU Make, Autotools, and SCons pass `-j` with the available CPU count; CMake passes `--parallel`; Meson and Ninja parallelize by default; Maven, Gradle, Bundler, PHP lint, and Cabal use the flags above. Pass tool-specific variables such as `MAKEFLAGS`, `CMAKE_BUILD_PARALLEL_LEVEL`, `CARGO_BUILD_JOBS`, `GRADLE_OPTS`, or `MAVEN_OPTS` through `--env` or `[build.environment]` when you need tighter control.

### Node projects and package managers

The Node provider supports npm (`npm ci`/`npm install`; bundled with Node),
pnpm (frozen lockfile when present) and Yarn (Classic 1.x and Berry 2-5,
including PnP, immutable/frozen lockfile when present), including
Next.js/Turbopack builds, **without Corepack**. The builder resolves the
package manager from `package.json` `packageManager` (or
`devEngines.packageManager`), requires exact pinned versions, reports multiple
conflicting lockfiles as a planning error, and provisions pnpm/Yarn from npm
into a dedicated cacheable `provision-package-manager` stage
(`npm install --global --ignore-scripts`). Exact version manager binaries are
cached independently of application dependencies; deterministic fallbacks are
pnpm 11.22.0, Yarn Classic 1.22.22 and Yarn Berry 4.19.0. Package-manager
provisioning and dependency-install stages automatically use the networked
profile when policy permits; build stages do not invoke Corepack. Default stage resources are sized for modern frameworks: **8 GiB
memory, up to 8 CPUs, 4096 PIDs, 16 GiB disk, 4096 open files** (all still bounded by
platform policy caps; override with `[resources]` in `lingopack.toml`).

Host `node_modules` and `.next` directories are excluded from the isolated source
snapshot; dependencies are installed from the lockfile by an explicit, cacheable
install stage and build outputs are regenerated rather than trusting stale host
state. Node install/build stages default to fast registry retry settings
(`fetch_retries=5`, retry delay 1–5 seconds with factor 2, network concurrency
32) so a transient registry error does not stall for 10 seconds per retry. Set
`pnpm_config_fetch_retry_mintimeout` / `npm_config_fetch_retry_mintimeout` (or
`--env` / `[build.environment]`) to tune them; `--env` overrides provider
defaults. Stage cache writes use fast compression for small entries and stored
gzip blocks for very large outputs, support pnpm symlink targets longer than
100 bytes, and artifact assembly reuses snapshot hashes instead of re-reading
large trees; SBOM collection reads lockfiles only.

Every provider family receives language-appropriate cold-build speedups. The
default host-aware CPU envelope (available CPUs, capped at 8) accelerates
Cargo, Go, CMake/Meson/Ninja, JVM, Node/Turbopack, and other parallel
toolchains. GNU Make, Autotools, and SCons run parallel jobs; Maven uses
`-T 1C`; Gradle uses `--parallel`; Bundler uses `BUNDLE_JOBS=4`; PHP linting
runs through parallel `xargs -P`; Flutter web adds `--no-pub` after its explicit
offline pub resolution; and Cabal builds with `-j`. Node install stages raise
npm/pnpm network concurrency and socket limits, and Go, Python, JVM, .NET,
Ruby, Swift, Zig, Crystal, Elixir, Gleam, Haskell, and table providers each use
their own release flags, incremental caches, and package stores. The Rust
provider uses a fast release profile (`CARGO_INCREMENTAL=0`, opt-level 2, 256
codegen units, debug off, LTO off, symbols stripped — override with
`[build.environment]` or `--env`) and targets only the workspace package(s)
and binary target(s) it actually exports. Single-threaded compilers still
benefit from release flags, dependency caches, and warm or parallel stages
rather than artificial parallelism. See [Environment variables](#host-and-build-stage-environment-variables)
and the [cold-build performance guide](https://lingoql.github.io/lingopack/docs/performance.html)
for exact defaults and tuning.

Incremental compiler/build caches are declared per provider and are not
Next.js-specific: Node/Next.js/Bun/Deno web caches, Rust Cargo incremental
targets, Go `GOCACHE`, Python checked-hash bytecode cache, JVM native/Maven/
Gradle/SBT caches, .NET `obj`/NuGet, Ninja/SCons/Please/Buck2/Pants outputs,
Swift `.build` plus SwiftPM cache, Zig local and global caches, Crystal
compiler cache, Elixir/Gleam/Haskell builds, Clojure
`.cpcache`, Racket `compiled`, Nim nimcache, D/Fortran/Pascal compiler caches,
Hugo/Jekyll caches and more flow through the same L1/L2 mechanism. CMake and
Meson and Dart/Flutter keep full stage caching, but do not restore their
path-dependent build state (CMakeCache and `.dart_tool/package_config.json`
contain absolute temporary workspace paths) across fresh temporary
workspaces; Dart/Flutter regenerate `.dart_tool` with an offline `pub get`
from the cached pub store. Bazel opts out of stage caching for absolute-symlink
safety. On a
full stage-cache miss (for example after editing application source) LingoPack
restores only the stage's declared incremental paths, runs the build, and
refreshes the snapshot after success; compiled outputs are still rebuilt and
incremental paths are excluded from exported artifacts. In a small Next.js
16.4.6 fixture an edit-build restored `.next/cache` and reduced compile time
from 4.1 s to 1.6 s (build stage 19.6 s to 13.7 s); this is a cache reuse
optimization, not a full shared build.

Incremental cache keys include the resolved keys of all dependency stages, so
changing a lockfile invalidates restored compiler state instead of mixing it
with stale dependency artifacts. Run `python3 tests/cache_matrix.py --binary
target/release/lingopack` to audit cache declarations for all 97 fixed-device
fixtures and write `reports/all-language-cache-evidence.json`. Run
`python3 tests/incremental_matrix.py --binary target/release/lingopack` to build
17 representative language fixtures cold/warm/source-edit and assert a fresh
build-stage run with an L1 incremental-cache restore.

For Node builds, LingoPack derives the V8 heap ceiling automatically from the
effective memory budget (`--memory`, `[resources] memory`, or the 8 GiB default):
25% of the budget is passed as `NODE_OPTIONS=--max-old-space-size=<MiB>` on the
install and build stages (leaving headroom for native code and child processes
that inherit NODE_OPTIONS). For example `lingopack build . --memory 2GiB` sets a
512 MiB heap with no extra flags; `--memory 4GiB` sets 1024 MiB. Existing
`NODE_OPTIONS` without a heap flag is preserved and the derived flag is
appended; an explicit `--max-old-space-size` in `[build.environment]` or
`NODE_OPTIONS` from `--env` overrides the automatic value. `--memory`/`--cpu`
overrides are retained even when a Node install stage auto-selects the
networked profile. Under a <=2 GiB budget LingoPack also caps Next.js workers
(`CIRCLE_NODE_TOTAL=2`) and Rust/Turbopack task parallelism
(`RAYON_NUM_THREADS=1`, `TURBO_TASKS_AVAILABLE_PARALLELISM=1`). Even with these
caps, a fresh `next-ui` Next.js 16.4.6 Turbopack build is still OOM-killed
in a 2 GiB container during compile or TypeScript checking; 4 GiB with 1024 MiB
heap is the smallest verified budget for that app, and 1 GiB is not sufficient
for it.

LingoPack does not patch CVEs in base images or language packages. It seals
artifacts with checksums, an Ed25519 signature, SPDX/CycloneDX SBOMs and
provenance, and `--advisory-policy warn|fail` queries OSV for SBOM components;
Docker Scout/Trivy findings in an image include upstream OS packages from the
base image (for example `node:26-bookworm`). Use `--optimized` for the slim
runtime base, refresh/pin the base image, and patch dependencies in the
project lockfile; re-scan after rebuilding. LingoPack cannot make an old base
image vulnerability-free. Base defaults now use current LTS/stable releases;
use `--image-pull always` (or `LINGOPACK_IMAGE_PULL=always`) to refresh a
mutable tag before a build, or `--image name@sha256:...` for an immutable pin.

Custom tuning remains available when needed:

```toml
[resources]
cpu = 2
memory = "4GiB"
pids_limit = 2048

[build.environment]
# Optional explicit override; otherwise derived from memory (25%)
NODE_OPTIONS = "--max-old-space-size=3072"
# Optional for pnpm workspaces that fan out many child processes:
npm_config_child_concurrency = "1"
```

The same can be passed per build with `lingopack build . --cpu 2 --memory 4GiB`
(add `--env NODE_OPTIONS=...` only to override the derived heap). Use
`--optimized` when exporting Docker images to switch runtime images to slim
bases with production environment defaults. Artifact assembly uses APFS
`clonefile` copy-on-write clones on macOS for independent artifact inodes and
fast large-tree export, with secure byte-copy fallback on other filesystems.

LingoPack does not force `NEXT_TELEMETRY_DISABLED=1`; Next.js telemetry follows
Next.js defaults and your environment. Set `NEXT_TELEMETRY_DISABLED=1` yourself
(in the project environment, `[build.environment]`, or `--env`) to opt out;
user-supplied `NEXT_TELEMETRY_ENABLED=1` is passed through unchanged.

Stage output is streamed live line-by-line to stderr (with secret redaction) in
non-JSON builds so long installs and builds do not look hung; the end-of-stage
log dump is skipped when live streaming is active.

### Deploying to LingoQL

```bash
export LINGOQL_API_KEY=lql_...          # or pass --api-key / enter at hidden prompt
lingopack deploy . --workspace "My Workspace" --region weur --name my-app
```

`--endpoint` (or `LINGOQL_MCP_URL`) overrides the default
`https://api.lingoql.com/mcp`. Interactive runs list workspaces and available
regions from the API; non-interactive runs require `--workspace` and choose the
first available region unless `--region` is passed. Optional flags: `--ram`,
`--vcpu`, `--volume`, `--build-command`, `--start-command`,
`--publish-directory`, `--is-static`, `--no-watch`, and repeatable
`--env KEY=VALUE` (sent as custom environment variables for the deployed app).
The API key is never written to disk, logs, artifacts, or shell history by
LingoPack.

### Opt-in telemetry

Telemetry is **off by default**. Set `LINGOPACK_TELEMETRY=1` to record one
redacted JSON event per successful build under
`$LINGOPACK_STATE_DIR/telemetry/events.jsonl` (default
`~/.local/state/lingopack/telemetry/events.jsonl`), or additionally POST it to
an HTTPS collector by setting `LINGOPACK_TELEMETRY_ENDPOINT`. Events contain
only version, OS/arch, provider/language IDs, app kind/framework, stage count,
duration bucket, backend, cache hit/miss counts and boolean flags — never paths,
app names, source code, environment values, logs, or secrets.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Build/stage failure, cache verification failure, or other operational error |
| 2 | Invalid input, configuration, or plan |
| 3 | Policy/security violation or artifact verification failure |
| 4 | Unsupported platform/feature (for example network allowlists or an unsupported backend mode) |
| 5 | Toolchain resolution or execution backend failure |
| 130 | Cancelled (Ctrl-C) |

Build failures print suggested next commands (for example `--verbose --keep-workspace`,
`lingopack plan --json`, `lingopack doctor --fix`, `lingopack security check`).

## How builds run

- **Docker is the default when Docker is reachable.** `lingopack build`
  selects the `docker` backend automatically. Each stage runs in a fresh
  container with a read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, memory/CPU/PID/file limits, only the workspace bind
  mounted read-write, and no host Docker socket inside the container.
  Container stages keep the base image's own `PATH` and all plan/stage
  environment variables (for example `CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`,
  `GOCACHE`, `NUGET_PACKAGES`, `BUNDLE_PATH`, `MIX_HOME`, `PUB_CACHE`), so
  language toolchains such as `/opt/java/openjdk/bin` and `/usr/local/cargo/bin`
  are found and workspace-local dependency caches work on read-only rootfs.
  Only host-identity/sandbox variables (`HOME`, temp dirs, locale) are replaced
  with container-side values; host `PATH`/`HOME` are never leaked into the build.
- **Without Docker**, macOS falls back to the Seatbelt sandbox and Linux falls
  back to Bubblewrap (or rootless Podman OCI if configured). Windows requires
  Docker.
- **Host-controlled network allowlists (Docker backend).** Configure `[security] network = { allowlist = ["registry.npmjs.org", "*.githubusercontent.com", "203.0.113.10", "203.0.113.0/24"] }` and activate the networked profile (`--security-profile networked` for custom stage egress; registry install stages use it automatically when permitted). The Docker backend attaches the build container only to an internal network and forces HTTP/HTTPS through a trusted host-controlled gateway sidecar. The gateway enforces exact hostnames, `*.` subdomain wildcards and IP/CIDR entries, always blocks private/loopback/link-local/CGNAT/cloud-metadata ranges, resolves once and connects only to the validated public IP, and writes allow/deny audit records to `$LINGOPACK_STATE_DIR/egress-audit/egress-audit.jsonl`. Other backends fail closed for allowlist policies. HTTPS is tunnelled with hostname/IP validation, not TLS interception. See [Network allowlist gateway](https://lingoql.github.io/lingopack/docs/configuration.html#network-allowlist-gateway).
- **Base images are pulled automatically when absent.** By default a locally
  present image is reused (`--image-pull missing`); `--image-pull always`
  refreshes the mutable tag before the cache key is computed, and `never`
  fails closed if the image is missing. Pre-pull ahead of time with
  `lingopack prewarm` (or `lingopack prewarm --all`):

  ```bash
  docker pull node:26-bookworm
  lingopack build . --image node:26-bookworm
  lingopack prewarm --image node:26-bookworm
  lingopack prewarm . --layers   # also build/sign project builder layers for cacheable stages
  ```

  Without `--image`, LingoPack picks an official image for the detected
  language (for example `node:26-bookworm`, `python:3.15-bookworm`,
  `rust:1-bookworm`, `golang:1-bookworm`, `eclipse-temurin:27-jdk`,
  `gcc:15-bookworm`, `ruby:4-bookworm`, or `ubuntu:27.04` for generic
  projects). `LINGOPACK_CONTAINER_IMAGE` sets the same override.
- **Use the native sandbox explicitly** with `--backend sandbox-exec` (macOS)
  or `--backend bubblewrap` (Linux).
- **Firecracker is opt-in** via `--backend microvm`. The backend builds a per-run ext4 workspace disk sized to the stage `--disk` quota, clamps stage CPU/RAM requests into Firecracker machine-config under `LINGOPACK_MICROVM_VCPUS`/`LINGOPACK_MICROVM_MEMORY_MIB` caps, boots Firecracker with no network device, mounts the rootfs read-only, runs the stage through the shipped `guest-init` vsock protocol, and extracts the workspace disk back after completion or timeout. It requires a Linux host with `/dev/kvm`, `mke2fs`/`debugfs` from e2fsprogs, and an operator-provisioned kernel and rootfs containing the guest agent (`LINGOPACK_MICROVM_GUEST_AGENT=v1`); `scripts/build-microvm-rootfs.sh` builds images and `tests/microvm/run_kvm_integration.py` (manual self-hosted KVM workflow) runs boot/execute/export/verify, quota, timeout, cancellation and isolation checks. When any prerequisite is absent it fails closed; it does not affect default builds. The workspace-disk round-trip and protocol tests pass locally/Linux CI, but this macOS-based development environment cannot execute KVM microVMs, so the KVM boot/stage lifecycle has not yet been executed on a KVM-capable runner.

### Base images and `--image`

A base image is the starting filesystem (`FROM`) for the container that runs
each build stage and, when you export a Docker image, the base of the image
you run. LingoPack does not bundle language runtimes or ship its own image
registry. It selects an official per-language base automatically:

| Project | Default base image |
|---------|--------------------|
| Node / JavaScript / TypeScript | `node:26-bookworm` |
| Bun | `oven/bun:1-debian` |
| Deno | `denoland/deno:debian` |
| Python | `python:3.15-bookworm` |
| Rust | `rust:1-bookworm` |
| Go | `golang:1-bookworm` |
| Java / Kotlin / Scala | `eclipse-temurin:27-jdk` |
| Groovy | `groovy:6.0` |
| .NET / C# / F# / VB.NET | `mcr.microsoft.com/dotnet/sdk:11.0` |
| Swift | `swift:6.4-bookworm` |
| Ruby | `ruby:4-bookworm` |
| PHP | `php:8.6-cli-bookworm` |
| Perl | `perl:5-bookworm` |
| Elixir | `elixir:1.20` |
| Haskell | `haskell:9.14-bookworm` |
| C / C++ / Objective-C / Assembly | `gcc:15-bookworm` |
| Static sites (image export) | `nginx:stable-alpine` |
| Other / generic | `ubuntu:27.04` |

You normally pass **no image flag at all**. LingoPack detects the project
type and uses the appropriate default. If that image is not on the machine
yet, it pulls it automatically on first use (the registry pull is a host
operation; build stages still run with network denied under the hardened
profile). Later builds reuse the local image unless you request a refresh with
`--image-pull always` (or `LINGOPACK_IMAGE_PULL=always`). Node defaults to
the Node 26 builder image. Node 26 has npm built in and no Corepack; pnpm and
Yarn are provisioned directly inside the workspace (see
[Node projects and package managers](#node-projects-and-package-managers)).
Pin `--image node:24-bookworm` only when a project needs an older runtime.

Pass `--image <ref>` (or set `LINGOPACK_CONTAINER_IMAGE`) only when you want
to override the default — for example to pin Node 24, use a slimmer distro, a
digest-pinned image for reproducibility, or an image from your private
registry. The image must use Linux containers on a Docker Desktop host.
If you are offline or use a private registry, pre-pull the image and/or
authenticate Docker first; an unsatisfied pull fails with an actionable error.

### Build and run a Docker image

```bash
# Fast default: build/tag the image in the local Docker daemon; no output tree
lingopack build . --image node:26-bookworm --format docker
docker run --rm lingopack/my-app:1.0.0

# Custom tag, still image-only
lingopack build . --backend docker --format docker-daemon \
  --docker-tag my-app:latest
docker run --rm my-app:latest

# Opt in to a portable archive plus artifact tree and metadata
lingopack build . --image node:26-bookworm --format docker --output ./out
docker load -i ./out/image.tar
docker run --rm lingopack/my-app:1.0.0

# Static sites still write their artifact output and become a runnable nginx image
lingopack build ./static-site --format docker-daemon \
  --docker-tag my-static-site:latest
```

For non-static projects, `--format docker` and `--format docker-daemon` are
image-only by default: LingoPack builds and tags the image in the Docker daemon
and does **not** create `lingopack-output` (no artifact tree copy, SBOM,
checksum, signature or archive pass). Pass `--output DIR` when you want the
artifact tree, metadata and (for `--format docker`) `image.tar` as well. Static
sites keep creating the output directory by default because their files are a
deployable artifact.

Build stages are shared across output formats: switching between plain,
`--format docker` and `--format docker-daemon` reuses the same install/build
cache entries. Every successful image build records a content-derived daemon
image cache entry (even on a cold build), and when every stage is a cache hit
and the recorded image and base image are still present in the daemon, the
previous image result is reused without rerunning `docker build`; if the image
was removed or retagged, it is rebuilt. Only all-stage cache hits can reuse the
daemon image, so changing source code or non-secret environment variables
forces a stage miss and a fresh `docker build`.

Image-only builds stage their Docker context in a stable per-project directory
under `LINGOPACK_CACHE_DIR/container-context/` instead of a random temp path,
letting Docker Desktop reuse unchanged files between builds. In an isolated
next-ui payload benchmark (781 MB build context) context transfer dropped
from 24.6 s to 1.9 s and a cold Docker build from 74.9 s to 54.5 s on the same
Docker Desktop host. Stage cache fingerprints now use each stage declared
inputs instead of the whole source tree: the Node dependency-install stage
depends on manifests/lockfiles/workspace package manifests, so editing
application source invalidates only the build stage. A measured pnpm fixture
editing one source file changed from a full 10.9 s rebuild to 3.36 s with
install cache hit (254 ms) and build miss.

Node server/API images and runtime contracts advertise the default TCP port
3000, so Docker Desktop shows the port and `docker run -p 3000:3000` works;
[start] port in lingopack.toml overrides it.

For explicit `--format docker --output DIR` exports, `image.tar` and
`metadata/docker-image.json` are written. The archive cache under
`LINGOPACK_CACHE_DIR/docker-archives` is keyed by the artifact tree digest plus
runtime, base image and optimized mode, so lookup never re-reads the artifact
tree. Optimized and standard builds use separate cache entries and can be
switched freely. Runtime images are built with BuildKit
(`DOCKER_BUILDKIT=1`) and split into per-top-level-entry `COPY` layers, with
dependency directories (`node_modules`, `.venv`, `vendor`) copied in an earlier
layer, so multi-stage framework builds reuse cached dependency layers when only
application code changes. `--docker-tag` sets the output image reference
(default `lingopack/<app>:<version>`). `--format oci` writes an OCI image
layout under `oci/`, and `--format bundle` writes `bundle.tar.gz`.

Generated images run as non-root UID 65532 with a writable
`HOME=/home/lingopack`, the exact package manager provisioned during the build
(pnpm or Yarn) copied to `/home/lingopack/node-pm` and added to `PATH`, and
pnpm's `verifyDepsBeforeRun` install check disabled (the image already
contains installed dependencies). App files are owned by the runtime user, so
`pnpm run start` / `yarn run start` / `npm run start` work offline without
Corepack or writes to `/.cache`. Standard and `--optimized` images were built
and run with `docker run --network none` on Node 26 fixtures.

Static sites get a generated nginx image that serves the artifact on port 3000
and works with `--read-only --tmpfs /tmp:rw`.

### Optimize built images with `--optimized`

Pass **`--optimized`** with a Docker image export to produce a smaller runtime image without changing how the project builds. Build stages still use the full language toolchain image; the exported runtime image uses a slim runtime base where supported:

| Project | Standard runtime base | Optimized runtime base |
|---------|------------------------|------------------------|
| Node / JavaScript / TypeScript | `node:26-bookworm` | `node:26-bookworm-slim` |
| Python | `python:3.15-bookworm` | `python:3.15-slim-bookworm` |
| Ruby | `ruby:4-bookworm` | `ruby:4-slim-bookworm` |
| Java (JVM) | `eclipse-temurin:27-jdk` | `eclipse-temurin:27-jre` |
| Rust / Go / C / C++ / Zig | compiler/toolchain image | `debian:trixie-slim` |
| Static sites | `nginx:stable-alpine` | `nginx:stable-alpine` (already minimal) |

It also sets production-oriented runtime defaults (`NODE_ENV=production`,
`PYTHONUNBUFFERED=1`, `PYTHONDONTWRITEBYTECODE=1`). App files are owned by
the non-root runtime user (`--chown=65532:65532`) in both standard and
optimized images. Missing slim base images are prefetched before build stages
and pulled automatically with transient-failure retries (`LINGOPACK_IMAGE_PULL_ATTEMPTS`,
default 3). If you pass an explicit `--image` (or
`LINGOPACK_CONTAINER_IMAGE`), your image is respected for both build and runtime.

```bash
lingopack build . --format docker-daemon --optimized --docker-tag my-app:optimized
# Or portable archive:
lingopack build . --format docker --optimized --output ./out
```

**Build confirmation without exporting.** When a caller only needs to know that
the project compiles/static-generates successfully (for example a delegated
pre-deploy check), pass `--build-confirmation`. LingoPack runs every build
stage and exits non-zero on failure, but skips artifact assembly, static output
copying, signing, Docker image creation/save, and runtime base-image pulls; no
output directory is written. Stage caches are still populated/reused so a later
real deploy build can reuse the completed work.

On a fully warm cache, confirmation takes a **scan-only fast path**: it validates
the plan against a scan-only source pass, checks that every stage key has a
valid signed cache entry, reports all stages as hits and returns without copying
the full source workspace or extracting any cache archives (`build_confirmation_fast_path`).
Measured on an 8-logical-CPU Apple Silicon host: a large Next.js site dropped
from ~9 s warm confirmation (extracting ~1.18 GB of cache archives) to ~1.0 s
engine / ~1.2 s wall. Its cold confirmation remained ~327 s because the real
work dominates (~87 s dependency install, ~120 s Next compile, ~71 s TypeScript,
~17 s static generation). A large Rust workspace warm confirmation previously
spent most of its time snapshotting a ~2.5 GB host `target/` directory; source
snapshots now exclude manifest-aware generated host build directories, reducing
that project to ~1,038 files / ~585 MB and a release plan time of ~0.6 s.
Warm confirmation after the one-time cache repopulation takes the same fast
path (~1 s). See
[Build confirmation](https://lingoql.github.io/lingopack/docs/build-confirmation.html)
and [Cold-build performance](https://lingoql.github.io/lingopack/docs/performance.html#warm-confirmation-and-source-snapshot-costs).

Measured on this host (real builds, real container run/HTTP probe, 2/2 checks passed):

| Fixture | Standard image | Optimized image | Size reduction |
|---|---:|---:|---:|
| node-http | 1,621,365,113 B | 349,615,258 B | **78.4%** |
| python-http | 1,490,590,497 B | 212,794,898 B | **85.7%** |

Both optimized images built, loaded, ran and answered HTTP on port 3000. Evidence:
[`reports/docker-optimization-evidence.json`](reports/docker-optimization-evidence.json);
harness: [`tests/docker_optimized.py`](tests/docker_optimized.py). Smaller images
pull/start faster in practice; absolute runtime performance still depends on
the application and host, so no universal performance guarantee is claimed.

**Why `--optimized` is opt-in, not the default.** It reduces image size/CVE
surface and adds production env defaults, but it changes the runtime base from
the toolchain image to a slim/JRE image. Apps that need OS libraries or tools
present only in the full build image (compilers at runtime, native shared
libraries, browser/ffmpeg packages, or additional global tools) can break;
`NODE_ENV=production`, `PYTHONUNBUFFERED=1`, etc. can change application
behavior. Build stages still use the full hardened image in both modes, and
the runtime user is UID 65532 regardless. Defaulting optimization would require
per-provider runtime compatibility tests and an explicit opt-out; for now it
is a deliberate opt-in. Optimized runtime bases are currently mapped for
Node/Python/Ruby/JVM/Rust/Go/C/Zig/static; other providers keep their selected
image even when the flag is set.

**Can every image be capped at 200 MB?** No, not without changing application
semantics. The base image is only part of the picture: package trees, compiled
output, static assets, and required native binaries dominate size. For example
next-ui's optimized image is dominated by application `node_modules` and
Next.js output, not the OS layer; dropping files blindly to meet a 200 MB cap
would remove dependencies the app needs at runtime. Practical reductions are
production-only dependency pruning, framework standalone output, removing
source maps/build-only files, and smaller/distroless base images — each must
be validated for the specific app. A universal hard cap is not offered.

### Static sites: export built files for S3 or any object store

Static sites do not have to run in nginx. Build the site as a directory payload:

```bash
lingopack build ./my-static-site --format static-directory --output ./out
# Built files ready to publish:
ls ./out/artifact/
```

Upload **`./out/artifact/`** to any static host or object store (S3, Cloudflare
R2, Google Cloud Storage, Azure Blob, or a CDN origin):

```bash
# Amazon S3
aws s3 sync ./out/artifact/ s3://my-bucket/site/ --delete
# Google Cloud Storage
gsutil -m rsync -r ./out/artifact/ gs://my-bucket/site/
# Any S3-compatible store (R2, MinIO, etc.) with rclone
rclone sync ./out/artifact/ r2:my-bucket/site/
```

Only files under `out/artifact/` are the deployable payload; `out/metadata/`
(SBOM, provenance, checksums, deployment contract) stays local. `lingopack
verify ./out` still verifies the build before you upload. If you build a
project whose static output is a subdirectory (for example Vite's `dist/` or
Next's `out/`), the artifact already contains that built output directory;
configure your framework output as usual so the publish files land in
`out/artifact/`.

If you prefer a container instead of object storage, the generated nginx image
also places the same static files at `/app` (and serves them from
`/usr/share/nginx/html`), so `docker cp <container>:/app/. ./export/` gives
you the raw files to upload.

The container readiness harness tests all of these paths:

```bash
docker pull node:26-bookworm python:3.15-bookworm nginx:stable-alpine
python3 tests/docker_readiness.py target/release/lingopack
```

Latest local result: **12/12 checks passed** (Node CLI image archive/verify/load/
run; Node HTTP and Python HTTP daemon-tagged images run and HTTP-probed; static
nginx image run read-only and probed; static files extracted from `/app` and an
uploadable directory payload checked). Evidence: [reports/docker-readiness-evidence.json](reports/docker-readiness-evidence.json).

## Benchmarks

Measured on the same Apple Silicon macOS arm64 machine (8 logical CPUs, 16 GB
RAM). Native and Docker LingoPack benchmarks were refreshed on 2026-12-30 with
the current release binary and latest base images; cross-tool competitor runs
are from 2026-12-28. Raw data, logs and CSV are in `benchmarks/results/`.
Host model, CPU brand, exact RAM and kernel version are not stored.

### Node fixture: LingoPack vs Railpack vs Nixpacks

`node-cli` is a zero-dependency Node script. "Cold" means no builder cache
for the build; "warm" reuses the builder's cache. Lower is better.

| Builder | Output | Cold median | Cold runs | Warm median | Warm runs |
|---------|--------|------------:|----------:|------------:|----------:|
| LingoPack 0.0.1 (native macOS sandbox) | macOS payload (150 B) | 524 ms | 3 | 309 ms | 3 |
| LingoPack 0.0.1 (Docker, image-only, latest default) | Docker image | 1,566 ms | 3 | 331 ms | 3 |
| Railpack 0.46.2 | Docker image | 40,082 ms | 1 | 3,976 ms | 3 |
| Nixpacks 1.41.0 | Docker image (~929 MB incl. base) | 654,000 ms | 1 | 1,875 ms | 3 |

What these numbers mean:

- All three Docker builders are compared on the same work product: a runnable
  Docker image loaded in the Docker daemon. LingoPack uses
  `--format docker-daemon` for this comparison, so it does not pay for
  writing a portable archive.
- LingoPack's native sandbox is fastest overall because it runs no container
  build. LingoPack's Docker builder is also fastest in **both cold and warm**
  runs on this Node fixture: 1.57 s / 0.33 s versus Railpack 40.1 s / 3.98 s
  and Nixpacks 654 s / 1.88 s. LingoPack Docker warm uses the signed all-stage
  manifest preflight + cached image IDs, so it skips cache extraction; cold
  includes a fresh cache and image build.
- Benchmark harness (v0.0.1): every cold run gets its own fresh cache, fresh
  state and fresh output directory; warm runs use a separately cache-warmed
  cache plus fresh state/output per run, with one untimed warm-up build before
  timed warm runs. This removes the old bug where later "cold" runs were
  silently warm.
- Railpack cold used `--no-cache` with its base/toolchain layers already
  pulled. Nixpacks cold was the first full build and includes first-time
  Docker image pulls, nixpkgs/Nix store downloads and image export; treat that
  number as a first-run cost, not steady state.
- Portable archive export (`--format docker`) is a separate feature, not part
  of the buildpack speed comparison. Unchanged repeat archives hit a
  content-addressed cache before Docker is invoked (Node fixture: 0.34–0.54 s
  warm vs 9.34 s cold); use `--format docker-daemon` when the image only needs
  to be loaded locally.
- Only the Node fixture has a completed head-to-head against Railpack and
  Nixpacks in this release. Other languages are measured natively below and
  are not claimed as cross-tool wins.

![Node build time, warm cache](assets/benchmarks/competitor-warm-ms.png)

![Node build time, cold/first run](assets/benchmarks/competitor-cold-ms.png)

### LingoPack Docker build matrix (latest base images, image-only)

All rows are real `lingopack build --backend docker --format docker-daemon`
runs with no `--output` tree (the default image-only flow), measured on
2026-12-30. Images are the default builder/runtime images from
`tools/upgrade-config.json` (Node 26, Python 3.15, Java 27, PHP 8.6, Ruby 4,
Go 1, Rust 1, GCC 15, nginx stable-alpine). Cold = fresh LingoPack cache per
run; warm = populated cache (untimed warm-up, then timed runs). Each CLI
fixture has 3 cold + 3 warm runs; the realistic Next.js 16.4.6 `next-mini`
fixture has 1 cold + 1 warm run per variant due to its ~70 s cold build.

| Fixture | Standard cold | Standard warm | Optimized cold | Optimized warm | Standard image | Optimized image |
|---------|--------------:|--------------:|---------------:|---------------:|---------------:|----------------:|
| c-cli | 3,912 ms | 342 ms | 1,563 ms | 340 ms | 1,892.3 MB | 133.8 MB |
| go-cli | 6,406 ms | 330 ms | 5,054 ms | 331 ms | 1,183.0 MB | 135.8 MB |
| java-cli | 2,923 ms | 342 ms | 2,801 ms | 335 ms | 583.3 MB | 469.4 MB |
| next-mini | 70,368 ms | 982 ms | 75,991 ms | 967 ms | 2,050.8 MB | 838.0 MB |
| node-cli | 1,566 ms | 331 ms | 2,097 ms | 579 ms | 1,546.3 MB | 333.4 MB |
| php-cli | 1,769 ms | 333 ms | 1,509 ms | 361 ms | 732.3 MB | 732.3 MB |
| python-cli | 2,002 ms | 353 ms | 1,893 ms | 394 ms | 1,421.5 MB | 202.9 MB |
| ruby-cli | 1,541 ms | 321 ms | 1,660 ms | 324 ms | 1,436.6 MB | 300.0 MB |
| rust-cli | 3,346 ms | 375 ms | 1,737 ms | 352 ms | 1,964.9 MB | 134.2 MB |
| static-site | 1,709 ms | 872 ms | 1,743 ms | 891 ms | 96.2 MB | 96.2 MB |

- **112 samples, 40 summaries, all runs succeeded.** Raw report:
  [`benchmarks/results/lingopack-docker-matrix.json`](benchmarks/results/lingopack-docker-matrix.json);
  harness: [`benchmarks/run_docker.py`](benchmarks/run_docker.py).
- **Warm image-only fast path works across languages:** every timed warm run
  for Node, Python, Java, PHP, Ruby, Go, Rust, C and Next reused validated
  stage manifests + cached image/base IDs without extracting caches; median
  wall time was ~320–580 ms for CLI fixtures and **982 ms** for the 2 GB
  Next.js image vs 70.4 s cold. Static sites keep writing their artifact tree,
  so their warm runs restore caches/export (872 ms median) instead of using
  the image-only fast path.
- **Optimization size impact:** optimized vs standard runtime images were
  C 1,892 → 134 MB, Go 1,183 → 136 MB, Rust 1,965 → 134 MB, Node 1,546 →
  333 MB, Python 1,422 → 203 MB, Ruby 1,437 → 300 MB, Next.js 2,051 → 838 MB,
  Java 583 → 469 MB. PHP and static are unchanged because no smaller mapped
  runtime image is configured yet.
- **Cold times** include fresh LingoPack cache and Docker image creation;
  Docker daemon layer cache may persist across cold runs (for example C
  standard cold runs were 15.2 s, 3.9 s, 1.8 s as layers warmed). Treat cold
  medians as local fresh-cache builds, not cold Docker daemon pulls.
- Optimized cold builds are not uniformly slower/faster; the main wins are
  image size/pull time, while warm timing is dominated by CLI/source/key
  preflight (~0.3–1 s) on image-only builds.

![Docker cold image-only builds](assets/benchmarks/docker-cold-ms.png)

![Docker warm image-only builds](assets/benchmarks/docker-warm-ms.png)

![Docker runtime image sizes](assets/benchmarks/docker-image-size-mb.png)

### Real dependency workloads (native + Docker)

These fixtures install real third-party dependencies over the network. The
provider marks the install stage as network-requiring, so LingoPack selects
the networked profile automatically when policy permits (no extra flag); the
build itself still runs in the sandbox. Each artifact is verified and run
after building to prove the dependency is actually usable.

`tests/deps/run_dependency_workloads.py` drives these workloads through the
same fixture contract in native and Docker backends in cold and warm modes
and writes structured evidence:

```bash
python3 tests/deps/run_dependency_workloads.py --backend both --runs 1
```

Latest evidence ([`reports/dependency-workload-evidence.json`](reports/dependency-workload-evidence.json)):
**26/26 attempted checks passed, 0 failed, 1 expected skip** (native
`dotnet-deps` is skipped because NuGet restore fails under the macOS
`sandbox-exec` TLS sandbox; the Docker path is checked). Covered fixtures and
dependencies:

| Fixture | Dependency | Backends |
|---------|------------|----------|
| node-deps | `npm ci`: `picocolors@1.1.1` | native, Docker |
| python-deps | `pip install`: `six@1.17.0` | native, Docker |
| rust-deps | `cargo fetch`: `itoa` (Cargo.lock) | native, Docker |
| go-deps | `go mod download`: `github.com/google/uuid v1.6.0` | native, Docker |
| bun-deps | `bun install`: `picocolors@1.1.1` | native, Docker |
| ruby-deps | `bundle install`: `colorize@1.1.0` | native, Docker |
| dotnet-deps | NuGet restore: `Newtonsoft.Json 13.0.3` | Docker (native skipped) |

Dependency-install inputs are narrowed to manifest/lockfile files so source
edits do not invalidate install stages; install outputs are still packaged
in artifacts where needed (for example `node_modules` for Node runnable apps,
`.lingopack/deps` + `PYTHONPATH` for Python). Timings are recorded per
backend/mode in the evidence file and are dominated by network and sandbox
startup, so only LingoPack is measured here; competitor head-to-head remains
the zero-dependency Node fixture above.

### LingoPack native fixture results (3 runs each)

| Fixture | Cold median | Warm median | Payload bytes |
|---------|------------:|------------:|--------------:|
| bash-cli | 432 ms | 243 ms | 69 |
| c-cli | 2,134 ms | 245 ms | 33,424 |
| cpp-cli | 2,897 ms | 245 ms | 36,208 |
| custom-build | 385 ms | 215 ms | 58 |
| go-cli | 3,574 ms | 217 ms | 1,571,202 |
| haskell-cli | 3,898 ms | 331 ms | 13,386,768 |
| java-cli | 1,314 ms | 422 ms | 761 |
| make-c | 5,491 ms | 3,871 ms | 33,424 |
| multi-service | 715 ms | 198 ms | 106 |
| node-cli | 524 ms | 309 ms | 150 |
| perl-cli | 405 ms | 194 ms | 81 |
| python-cli | 474 ms | 223 ms | 197 |
| ruby-cli | 528 ms | 301 ms | 51 |
| rust-cli | 3,048 ms | 225 ms | 342,016 |
| shell-cli | 384 ms | 191 ms | 50 |
| static-site | 378 ms | 197 ms | 393 |
| swift-cli | 4,634 ms | 426 ms | 50,640 |
| tcl-cli | 415 ms | 196 ms | 51 |
| zig-cli | 12,595 ms | 275 ms | 468,960 |
| zsh-cli | 417 ms | 190 ms | 56 |

![LingoPack native cold and warm build times](assets/benchmarks/lingopack-cold-warm-ms.png)

Full local run (2026-12-30, release binary): **120/120 runs succeeded across 20
fixtures**; warm median is lower than cold on all 20 fixtures. This native set
contains the CLI/language fixtures runnable on the native macOS sandbox; the
realistic Next.js fixture is measured in the Docker matrix above (native
Next/Turbopack workers need the Docker backend on this host). See
[reports/benchmark-report.md](reports/benchmark-report.md) for methodology
and caveats. Earlier v0.0.1 results are in git history.

## Security

Default policy is hardened: network denied during builds that do not require
registries, non-root execution, no-new-privileges, tenant-isolated signed
cache, secret redaction and secret scanning before cache/artifact export.
Only stages that declare registry access (dependency installs and
pnpm/yarn package-manager provisioning) auto-select the networked profile, and only when policy
permits. Repository config can only tighten policy; platform policy can be
pinned with `--platform-policy`.

### Is the native sandbox safe for arbitrary code?

**Not for hostile multi-tenant code in production.** macOS Seatbelt and Linux
Bubblewrap are OS-level process sandboxes: they restrict filesystem writes to
the workspace, apply a read allowlist, drop network by default and keep a
scrubbed environment, but they share the host kernel. A kernel or sandbox
escape, or a toolchain/supply-chain compromise, can reach the host user's data.
Use them for your own or trusted repositories, CI workers with no sensitive
secrets, and local development.

**Docker is stronger but still not a VM boundary.** LingoPack's Docker backend
runs each stage with `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges`, non-root user, PID/memory/CPU/file limits,
no Docker socket inside the container and only the workspace bind-mounted
read-write. On macOS/Windows Docker Desktop runs a Linux VM; on Linux the
container shares the host kernel and the Docker daemon itself is privileged.
It is the recommended default for building untrusted-ish repositories when
the worker is dedicated and holds no unrelated secrets.

For arbitrary code from arbitrary users, build on **ephemeral, dedicated
workers** (no host secrets, short-lived credentials, network egress restrictions
at the host/firewall) and use a **VM/microVM boundary** where available. The
opt-in Firecracker `microvm` backend implements a per-run workspace disk, vsock
guest agent protocol and timeout/cancellation VM cleanup, but requires a
provisioned KVM-capable Linux host and verified kernel/rootfs; it is not
runtime-validated in this macOS development environment, so verify it on your
Linux infrastructure before relying on it for hostile workloads. Never run
untrusted builds with `--backend bare-metal` or `trusted-bare-metal`.

| Check (executed against the real CLI) | Result |
|---------------------------------------|--------|
| Read host file outside workspace | Denied |
| Write outside workspace | Denied |
| Network connection in hardened mode | Denied |
| Network when the networked profile is active (auto-selected for registry install stages, or explicit `--security-profile networked`) | Allowed on Seatbelt and Docker |
| Secret in `LINGOPACK_SECRET_*` | Redacted in logs; artifact export blocked |
| External/host symlink in source, artifact, cache archive, or symlink-as-directory traversal | Rejected/fail-closed: source snapshots canonicalize symlinks inside the source root; cache/archive extraction validates targets lexically inside the destination and opens files/directories without following symlinks; artifact export rejects absolute/dangling/escaping links; Docker mounts only the private workspace and never a host socket |
| Stage timeout | Process group killed, build failed |
| Artifact tampered after build | `lingopack verify` fails |
| Bare-metal without operator authorization | Rejected |
| Repo config weakens policy | Effective policy stays deny |
| Security report flags | Records configured controls, labels host enforcement as not independently audited |

macOS Seatbelt: 11/11 adversarial checks passed. Linux CI runs the same harness
on Bubblewrap (11/11, with explicit networked builds failing closed because
Bubblewrap is deny-only). Linux CI also validates rootless Podman OCI normal
execution plus timeout and cancellation cleanup (CI run 52770909836). Docker
smoke test: build, image export, `docker load`, and run container successfully;
see `reports/docker-smoke-evidence.json`.

### How LingoPack compares on security

| Capability | LingoPack | Railpack 0.46.2 | Nixpacks 1.41.0 |
|---|---|---|---|
| Builds run in isolated container/sandbox | Yes: Docker container by default where available, or native sandbox | Yes: BuildKit containers | Yes: Docker build |
| Hardened container flags on build steps (read-only rootfs, cap-drop ALL, no-new-privileges, PID/CPU/memory limits) | Yes (Docker backend) | No default: build step observed as uid=0(root); no CLI controls for these flags | No default: build step observed as uid=0(root); no CLI controls for these flags |
| Network denied by default unless a stage needs registries | Yes: hardened default for network-free builds; only stages that declare registry access auto-select networked when policy permits | No: BuildKit build steps have network enabled; no deny-by-default switch | No: observed `NIX_NET=200` in build; no deny-by-default switch |
| App-level signed cache with tenant/project namespaces | Yes: Ed25519-signed, namespace-bound cache; tamper/cross-tenant rejection tested | No: BuildKit cache-key/cache-from only; no signing or tenant binding | No: Docker/Nix cache and `--cache-key`/incremental cache image only; no signing |
| SBOM (SPDX + CycloneDX) and signed provenance | Yes: generated per build and checked by verify | Not built in: CLI produces images only; no SBOM/signing command | Not built in: CLI produces images only; no SBOM/signing command |
| Local artifact verification (`lingopack verify`) | Yes: checksums, Ed25519 signature, provenance, SBOM and consistency | No: no verify command | No: no verify command |

Competitor cells are evaluated from the official binaries' CLI surfaces and executed build probes on this host (Nixpacks build UID/network, Railpack build UID); see [reports/competitor-security-evaluation.md](reports/competitor-security-evaluation.md). This is not an independent penetration test; "Not built in" means no such feature was found in the evaluated CLI/output.
See [docs/security/threat-model.md](docs/security/threat-model.md) for LingoPack's
own limitations: Docker on Linux shares the host kernel, Docker Desktop uses a
Linux VM, Firecracker requires operator-provisioned KVM infrastructure, network
allowlists are implemented for the Docker backend via a host-controlled gateway
(other backends fail closed), and cosign is an optional CLI integration whose live
Fulcio/Rekor OIDC flow is not validated here (default signing uses local Ed25519
keys pinned by consumers).

## Caching

Caching is **enabled by default** for every `lingopack build`; there is no
flag needed to turn it on. Opt out explicitly with `--no-cache` (skip reuse and
population for that build) or `--cache disabled` (same policy switch):

```bash
lingopack build . --output ./out --stats       # caching on (default)
lingopack build . --output ./out --no-cache    # bypass cache for this build
```

Only stages that declare cache paths can hit or store entries. Providers mark
those stages in the plan (`lingopack plan .` shows `cache.enabled` and
`cache.paths`); for example Node dependency installs cache `node_modules`,
Python dependency installs cache `.lingopack/deps`, while trivial static or
`true` build stages have nothing to cache and show `cache=disabled`.

Verified with real Node dependency builds on Docker:

| Run | Flags | Cache result |
|-----|-------|--------------|
| 1 | default | 2 misses, 13,564 bytes stored |
| 2 | default | 2 hits, 5,842 bytes restored |
| 3 | `--no-cache` | 0 hits, 0 misses, 0 bytes |

`--cache-key <label>` optionally sets a standalone cache scope label; cache
entries remain isolated per local user/project and signed.

### Environment inputs, incremental caches, and shared L2

- **Environment values are build inputs.** Every plan, toolchain, stage, and
  command environment entry plus the native backend's effective `PATH` and
  auto-detected `RUSTUP_HOME` is included in the stage cache key (hashed with
  the rest of the fingerprint; raw values are never written into cache
  manifests or logs). There is no hardcoded key allowlist or name-based secret
  heuristic. Explicit `LINGOPACK_SECRET_*` values are injected into the child
  process environment at command time and never enter plans, logs, or cache
  manifests in plaintext; a keyed digest of every secret name and value is
  included in the stage key, incremental cache key, and container-image reuse
  key, so changing, adding, or removing any secret invalidates cached results.
  The digest key is derived from the cache signing key (the shared-cache
  signing key when L2 is configured), so secret-dependent entries are scoped
  to that cache trust root. Ambient host variables that are not explicitly
  declared are not inherited by stages.
- **Incremental compiler caches.** A stage may declare
  `cache.incremental_paths`. All providers declare language-appropriate
  incremental paths (Node/web caches including `.next/cache`, Cargo targets,
  `GOCACHE`, Python bytecode cache, JVM/.NET/Swift/Zig/Dart/Elixir/Gleam/
  Haskell/build-system caches). On a full stage-cache miss LingoPack verifies
  and restores only those paths,
  logs `incremental_cache_hit`, runs the stage, then refreshes the incremental
  snapshot after success. This never turns a miss into a stage hit: compiled
  outputs such as `.next` are still rebuilt, and the incremental path is
  excluded from exported artifacts. Incremental entries use the same L1,
  filesystem L2, and signed HTTP/object-store L2 tiers as full stage entries.
- **Shared L2 cache.** Set `LINGOPACK_SHARED_CACHE_DIR` to a mounted shared
  directory (NFS/SMB/EFS, or another trusted shared volume). L1 remains the
  local `LINGOPACK_CACHE_DIR`; on an L1 miss LingoPack verifies the shared
  entry with the same tenant namespace, Ed25519 manifest signature, archive
  digest, and secret-scan checks, restores it, and promotes it into L1. Cold
  builds write both tiers. A shared entry from another tenant, trust domain,
  toolchain, or policy version is rejected. The shared root stores its own
  signing key; treat the shared store as trusted infrastructure and limit
  write access.
- **HTTP/object-store L2.** Set `LINGOPACK_REMOTE_CACHE_URL` to an HTTPS
  object-store HTTP gateway/base URL (loopback HTTP is allowed for local
  gateways; non-loopback HTTP requires
  `LINGOPACK_REMOTE_CACHE_ALLOW_INSECURE_HTTP=1`). Optional
  `LINGOPACK_REMOTE_CACHE_TOKEN` is sent as a Bearer token. Objects are stored
  at `v1/<tenant-namespace>/<stage-key>/{entry.tar.gz,manifest.sig,manifest.json}`.
  Writers sign manifests with `LINGOPACK_REMOTE_CACHE_SIGNING_KEY_FILE` (64-hex
  32-byte Ed25519 seed; read-only if omitted); readers verify against
  `LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS` (comma-separated hex public
  keys, optional `ed25519:` prefix) or the writer's derived public key.
  Archive upload is streamed, manifest upload comes last, and fetched entries
  are verified for trusted signature, tenant namespace, trust domain, policy,
  toolchain, archive size and SHA-256 before safe extraction; hits are promoted
  to L1. `--offline` disables HTTP L2 entirely. Supported remote authentication
  is Bearer-token HTTP; direct SigV4 or other provider-specific signing can be
  fronted by a gateway.
- **Stable cross-worker identity.** Standalone cache project identity normally
  includes the canonical project path. Set `LINGOPACK_CACHE_PROJECT_ID` to an
  operator-chosen stable project identifier and ensure `LINGOPACK_TENANT_ID`
  matches on every worker so filesystem or HTTP L2 namespaces can hit across
  machines. For remote-only deployments with explicit `LINGOPACK_SECRET_*`
  values, set `LINGOPACK_SECRET_FINGERPRINT_KEY_FILE` (or
  `LINGOPACK_SECRET_FINGERPRINT_KEY_HEX`) to the same 32-byte key on workers
  so secret-dependent stage keys match without sharing local cache signing
  keys.
- **Prewarmed base images.** `lingopack prewarm` plans the selected project and
  pulls its builder base image; `lingopack prewarm --all` pulls every built-in
  default builder image, including Perl and Ubuntu. Use `--image <ref>` to
  override. Pulls refresh mutable tags; build stages themselves never pull.
- **Project-specific prebuilt builder layers.** `lingopack prewarm PATH
  --layers` performs a Docker build and captures each completed cacheable
  stage as a local Docker image containing its signed cache entry. A signed
  manifest binds the layer to the tenant
  namespace, exact stage key, base image, full base-image ID, and builder image
  ID. On a later cold L1 build, the executor verifies those bindings, verifies
  and safely extracts the embedded cache entry, and treats the stage as a
  `builder` cache hit; any missing, stale, or tampered layer falls back to
  normal L2/build execution. Builder images are local-only and never pulled
  during builds.
- **Cross-project shared package-manager download store.** A tenant-scoped local
  store is enabled by default at `<LINGOPACK_CACHE_DIR>/package-store`.
  Set
  `LINGOPACK_SHARED_PACKAGE_STORE_DIR` to an operator-managed host directory
  to reuse package downloads across projects in the same tenant, trust domain,
  platform/architecture, toolchain and policy scope (project/application
  identity is intentionally excluded). Builds never mount this directory:
  LingoPack seeds declared workspace package caches before a cache-missed
  stage and mirrors only new regular files back after success. Sync is
  create-only and atomic (existing shared files are never overwritten), skips
  symlinks and special files, caps files at 2 GiB and writes at 16 GiB per
  operation, and scans every synced file with the active secret redactor.
  Ecosystem scopes are isolated; declarations are present for npm/pnpm/yarn
  download caches, Cargo registry/git, Go module cache, pip/uv, Maven/Gradle/SBT,
  NuGet, Composer, Hex, pub and Gleam where manifests/lockfiles make reuse
  meaningful. The store is an untrusted cache hint and package managers still
  verify lockfile integrity. Set the variable to an empty string to opt out of
  the default store.
- **Confirmation fast path and snapshot excludes.** With
  `--build-confirmation`, a scan-only source pass runs first; if every stage key
  has a valid signed cache entry, stages are marked hit without copying the
  source workspace or extracting cache archives. Source snapshots exclude
  generated host directories rebuilt inside the isolated workspace: `.lingopack/target`,
  `.lingopack/out`, `node_modules`, `.next`, and manifest-aware `target`/`build`
  (Rust, Maven/Gradle) or Python `.venv`/`venv`/`__pycache__`/`.pytest_cache`/
  `.mypy_cache`/`.ruff_cache`. Projects that previously included those host
  directories in their source digest repopulate the cache once after upgrading.
- **Build observability and tenant accounting.** Every `BuildExecution` and
  `BuildRecord` includes additive `telemetry` data: deterministic trace/span
  ids, measured snapshot/stage/cache/export timings, per-stage spans, cache
  lookup/restore/write timings, source/artifact bytes, cache bytes restored and
  written, best-effort egress allow/deny counts, and per-tenant accounting
  (`billed_cpu_millis_seconds`, `billed_memory_mib_seconds`, disk/cache/network
  usage and optional queue wait). CPU/memory billing is an explicitly documented
  approximation (effective stage limits × measured stage duration, not per-process
  sampling). Set `LINGOPACK_OTEL_TRACES_FILE` / `LINGOPACK_OTEL_METRICS_FILE` to
  write OTLP JSON-compatible traces and gauge metrics; exporting is disabled by
  default, best-effort and never fails a build. Telemetry never includes local
  paths, raw environment values, commands or secrets, and does not change cache
  keys or artifact outputs.
- **Concurrency.** Independent stages in the same DAG layer run concurrently
  when their write scopes do not overlap each other or any explicit read path
  of the other stage. Declared write sets (`outputs`, `cache.paths`,
  `cache.incremental_paths`) are exact; stages with undeclared writes are
  conservatively treated as writing anywhere under their working directory.
  Artifact includes that already exist in the source snapshot are not
  misclassified as stage outputs, and generated artifact paths are attributed
  to the owning stage.
- **Image-only warm fast path (all languages).** For `--format docker` or
  `--format docker-daemon` without `--output`, if every stage key has a valid
  signed cache manifest and the previously built image plus its base image are
  still present in Docker with matching IDs, LingoPack reuses the image
  without extracting stage caches or rerunning stages. A Node CLI warm image
  build dropped from 10.2 s to about 0.5 s on the evidence host. Any missing/
  invalid manifest, image, or base ID falls back to normal cache restore and
  build; cache archives used only for this preflight are not extracted, while
  image/config identity is verified by Docker.

Next.js incremental benchmark: `python3 benchmarks/run_incremental.py
--binary target/release/lingopack --backend docker` runs a cold build, a warm
build, a source-edit build using L1, and a source-edit build with a fresh L1
served from shared L2 against `benchmarks/fixtures/next-mini`. The recorded
sample in `benchmarks/results/next-mini-incremental.json` covers the scenario
matrix; it is a single-sample harness, not a statistical benchmark.
Latest local sample (2026-12-30): cold 53.2 s (install 34.9 s, build 9.7 s),
warm 5.9 s (install 1.9 s hit, build 116 ms hit), source-edit with warm L1
12.4 s (install hit, build miss with `.next/cache` restored from L1), and
source-edit with a fresh L1 plus shared L2 16.8 s (install hit from L2, build
miss with `.next/cache` restored from L2). Single-sample timings vary with
network and filesystem cache state; the invariant is that edit builds remain
stage misses while the incremental cache is restored.

## Cache isolation

Each user and project gets its own cache namespace:

- The local tenant id includes the OS user ID (Unix UID or Windows username +
  user profile hash).
- The project id is a hash of the application name and canonical source path.
  Set `LINGOPACK_CACHE_PROJECT_ID` to an operator-chosen stable identifier to
  opt into cross-worker sharing of the same project (combine with
  `LINGOPACK_TENANT_ID` and a shared filesystem or HTTP L2).
- The namespace also includes platform, architecture, toolchain/image
  fingerprint, policy version and service scope. Trusted integration adapters
  can supply authenticated tenant claims; untrusted client cache keys are never
  used for cache access.

So if user A and user B share a cache directory, or build two projects with the
same package name, their entries do not collide. Cache entries are signed and
bound to the namespace; copying an entry into another namespace is rejected.

## Languages, frameworks and custom use

LingoPack ships **42 built-in providers** covering 81 language/framework labels
plus universal custom builds. A provider being listed means detection and
planning are built in; it is only claimed as integration-tested when a fixture
has passed build + `lingopack verify` + runtime smoke (97 fixtures currently
pass; see the results table below). Unlisted providers are **not yet run E2E**
and should be validated by you before relying on them.

| Provider | Languages / frameworks | E2E fixture |
|---|---|---|
| `node` | JavaScript, TypeScript, Node.js | node-cli, typescript-cli |
| `bun` | JavaScript, TypeScript, Bun | bun-cli |
| `deno` | TypeScript, JavaScript, Deno | deno-cli |
| `python` | Python | python-cli |
| `rust` | Rust | rust-cli |
| `go` | Go | go-cli |
| `jvm` | Java, Kotlin, Scala, Groovy | java-cli, kotlin-cli, scala-cli, groovy-cli |
| `dotnet` | C#, .NET, F#, Visual Basic .NET | dotnet-cli, fsharp-cli, vbnet-cli |
| `c` | C, C++, Assembly, Objective-C | c-cli, cpp-cli, make-c, assembly-cli, objective-c-cli |
| `swift` | Swift | swift-cli |
| `zig` | Zig | zig-cli |
| `dart` | Dart, Flutter | dart-cli, flutter-site |
| `crystal` | Crystal | crystal-cli |
| `ruby` | Ruby | ruby-cli |
| `php` | PHP | php-cli |
| `elixir` | Elixir | elixir-cli |
| `gleam` | Gleam | gleam-cli |
| `haskell` | Haskell | haskell-cli |
| `shell` | Shell, Bash, Zsh, Fish | shell-cli, bash-cli, zsh-cli, fish-cli |
| `static` | HTML, CSS, JavaScript, Staticfile, Hugo, Jekyll | static-site, staticfile-site, multi-service, hugo-site, jekyll-site |
| `cobol` | COBOL | cobol-cli |
| `fortran` | Fortran | fortran-cli |
| `pascal` | Pascal, Delphi | pascal-cli, delphi-cli |
| `scheme` | Scheme | scheme-cli |
| `racket` | Racket | racket-cli |
| `lua` | Lua | lua-cli |
| `perl` | Perl | perl-cli |
| `tcl` | Tcl | tcl-cli |
| `powershell` | PowerShell | powershell-cli |
| `nim` | Nim | nim-cli |
| `dlang` | D | dlang-cli |
| `julia` | Julia | julia-cli |
| `r` | R | r-cli |
| `ocaml` | OCaml | ocaml-cli |
| `clojure` | Clojure | clojure-cli |
| `ada` | Ada | ada-cli |
| `prolog` | Prolog | prolog-cli |
| `smalltalk` | Smalltalk | smalltalk-cli |
| `solidity` | Solidity | solidity-cli |
| `cuda` | CUDA | not yet run E2E |
| `verilog` | Verilog, SystemVerilog | verilog-cli, systemverilog-cli |
| `build-system` | CMake, Meson, Autotools, Ninja, Make, Bazel, Please, SCons, Task, Just, Turborepo, Nx, Lerna, Lage, Buck2, Pants, Rush, Custom shell build; Nix/Earthly not yet run E2E | cmake-build-system, meson-build-system, autotools-build-system, ninja-build-system, make-build-system, bazel-build-system, please-build-system, scons-build-system, task-build-system, just-build-system, turborepo-build-system, nx-build-system, lerna-build-system, lage-build-system, shell-build-system |

Run `lingopack providers list` for the live list and
`lingopack providers info <language-or-id>` for details.

### Generic ecosystem fixtures (custom-build / lingopack.toml)

| Record | Fixture | Build / runtime smoke |
|---|---|---|
| Haxe | `haxe-cli` | `haxe -js` compiled output run with Node |
| GDScript / Godot | `godot-cli` | headless Godot script builds and runs |
| Elm | `elm-cli` | `elm make` worker compiled, Node loads it |
| Idris 2 | `idris2-cli` | `idris2 -o app` native executable runs |
| Common Lisp | `common-lisp-cli` | SBCL save-lisp-and-die executable runs |
| Cairo | `cairo-cli` | `scarb build` Sierra output verified |
| OpenCL | `opencl-cli` | `clang -x cl -fsyntax-only` validates kernel source (no GPU on evidence host) |
| WebAssembly / WASI | `wasm-cli` | `rustc --target wasm32-wasip1` → `wasmtime` prints output |
| Agda | `agda-cli` | `agda --compile` native executable runs |
| ReasonML | `reasonml-cli` | `dune build` native executable runs |
| ReScript | `rescript-cli` | `rescript build` JS output run with Node |
| PureScript | `purescript-cli` | `purs compile` and Node FFI run the compiled output |
| Lunatic | `lunatic-cli` | Rust WASI module built with `rustc`, executed by `lunatic run` |
| VHDL | `vhdl-cli` | GHDL analyzes and simulates a VHDL entity (LLVM JIT), capturing the report |
| Vyper | `vyper-cli` | Vyper compiles bytecode and ABI (compile-only; no EVM runtime on the evidence host) |
| Move | `move-cli` | Sui Move builds the package, runs a Move VM unit test, and emits bytecode |
| Lean 4 | `lean-cli` | `lake build` compiles a native executable that runs with Lean output |
| Zig CC | `zig-cc-cli` | `zig cc` compiles C source; the native executable runs |

### Custom builds (any language)

Anything not covered by a built-in provider can be built with a
`lingopack.toml` in the project root:

```toml
[application]
name = "my-custom-app"
version = "1.0.0"

[build]
command = "make release"

[start]
command = "dist/my-app"
kind = "cli"
```

For a language with a compiler in a custom location, declare a custom verified
toolchain or put it on `PATH`. See [examples/README.md](examples/README.md).
Build, verify, and run custom projects with the same commands as built-ins:
`lingopack build . --output ./out && lingopack verify ./out`.

### Not yet integration-tested

The remaining untested item is:

- **CUDA** — requires an NVIDIA GPU and `nvcc` (the OpenCL fixture only validates
  kernel syntax on this host).
Everything else in the language catalog has a passing fixture in
`tests/verified.json`, including TypeScript (`typescript-cli`), Delphi
(`delphi-cli`), Ada (GNAT), VHDL (GHDL), Vyper, Lean 4, Move, Lunatic,
PureScript, Zig CC, Staticfile, and SystemVerilog.

### Build-system adapters: additional E2E coverage and blockers

Buck2, Pants, and Rush now have passing end-to-end fixtures on macOS arm64
(`buck2-build-system`, `pants-build-system`, `rush-build-system`: Seatbelt
build + `lingopack verify` + runtime smoke). That brings E2E-tested
build-system adapters to 18. Buck2 uses the bundled prelude with the
`fs_hash_crawler` file watcher (Seatbelt blocks FSEvents) and a short daemon
idle timeout; Pants runs `package_shell_command` with `pantsd=false`; the
fixtures set `SSL_CERT_FILE` and Pants identity variables locally in
`[build.environment]`.

Rush normally takes a repository lock whose owner probe runs `/bin/ps`. On
macOS `/bin/ps` is setuid root and Seatbelt refuses to execute setuid
binaries, so `rush build` fails with `Unexpected output from "ps" command`.
Rush's documented `safeForSimultaneousRushProcesses` opt-out is accepted only
for custom bulk commands, so the adapter uses `rush lingobuild` only when the
repository declares that lock-free bulk command in
`common/config/rush/command-line.json`; all other repos keep `rush build`.
The sandbox was not weakened.

Nix and Earthly remain blocked and are not part of the passing fixture set:
Nix is not installed and cannot be installed without root on this host (/nix
is missing, the root filesystem is read-only, `sudo -n` requires a password,
and the official Nix 2.36.1 installer rejects `--no-daemon` on macOS);
Earthly is rejected at plan time by design because it requires a
container-runtime socket, which LingoPack deliberately does not expose to
untrusted builds. Run `python3 tests/adapter_blockers.py` to reproduce the
fail-closed Earthly rejection and the Nix host-blocker facts.

### Full Docker fixture catalog (linux/arm64)

`tests/docker_full_catalog.py` runs the manifest-driven 97-fixture catalog in
Docker with directory export (`artifact/`), `lingopack verify`, and offline
runtime/artifact smoke. `tests/docker_fixture_manifest.json` records each
fixture's default/override/custom/unsupported status and reason; the
reproducible toolchain images are under [`tests/e2e-images/`](tests/e2e-images/).

```bash
python3 tests/docker_full_catalog.py \
  --binary target/release/lingopack \
  --output reports/docker-full-catalog-evidence.json
```

Latest evidence
([`reports/docker-full-catalog-evidence.json`](reports/docker-full-catalog-evidence.json)):
90 attempted, all 90 passed build + verify + smoke; 7 manifest skips (6 custom
arm64 toolchain images not provisioned: Agda, Flutter, Idris2, Lunatic,
Move/Sui, GNU Smalltalk; and 1 unsupported: macOS Mach-O assembly). Skips are
reported explicitly and never counted as passes. Native macOS coverage
remains 97/97.

Corepack-free Node 26 package-manager provisioning has its own native + Docker
harness and committed fixtures for npm, pnpm, Yarn Classic, Yarn Berry
(node-modules) and Yarn Berry PnP:

```bash
python3 tests/node_package_managers.py --binary target/release/lingopack
```

Latest evidence
([`reports/node-package-manager-evidence.json`](reports/node-package-manager-evidence.json)):
5/5 fixtures passed native build/verify/runtime, Docker build/verify/offline
generated-image runtime, warm-cache reuse, and source-edit cache behavior
(provision + install hit, build miss) on `node:26-bookworm`.

## Configuration example

`lingopack.toml` is optional when automatic detection is enough. The complete annotated schema, every field default, precedence rules, health checks, security settings, cache controls, artifacts, and custom verified toolchains are documented on the [Configuration page](https://lingoql.github.io/lingopack/docs/configuration.html). The complete host and stage variable reference is on the [Environment variables page](https://lingoql.github.io/lingopack/docs/environment.html).

A small custom build configuration looks like this:

```toml
schema_version = 1

[application]
name = "my-service"
version = "1.0.0"
kind = "server"

[build]
command = "make release"
install_command = "make deps"   # optional; runs with registry access when needed
working_directory = "."
output_directory = "dist"       # optional; used by the runtime/artifact contract

[build.environment]             # optional; passed to every build stage; --env overrides these
NODE_OPTIONS = "--max-old-space-size=3072"

[start]
command = "dist/my-service"
port = 3000
kind = "server"

[start.healthcheck]
type = "http"
target = "http://127.0.0.1:3000/health"
interval_secs = 30
timeout_secs = 5
initial_delay_secs = 5

[resources]                     # optional; bounded by policy caps
cpu = 2
memory = "4GiB"
disk = "16GiB"
timeout = 1800
pids_limit = 2048

[security]
profile = "hardened"
network = "deny"

[cache]
enabled = true
scope = "default"
max_size_mb = 4096

[artifacts]
directory = "dist"
include = ["dist/bin"]
exclude = ["dist/**/*.map"]
```

Repository configuration can tighten security and resource limits but can never weaken platform, organization, or project policy. Unknown keys are rejected so a typo cannot silently change a build. Use `lingopack plan --json` to inspect the resolved plan and effective environment before running a build.

Compared with Railpack, the equivalent configuration fields map directly:

| Railpack field | `lingopack.toml` |
|---------------------------------|--------------------|
| `buildCommand` | `[build] command` |
| `installCommand` | `[build] install_command` |
| `publishDirectory` | `[build] output_directory` or `[artifacts] directory` |
| `startCommand` | `[start] command` |

Projects using pnpm or Yarn are **Corepack-free**. The provider reads an exact
`packageManager` (or `devEngines.packageManager`) declaration, or uses a
deterministic fallback when a lockfile is present without one, and provisions
the pinned manager with `npm install --global --ignore-scripts` into the build
workspace. Provisioning and dependency install are the only stages that need
registry access, so the build automatically selects the networked profile when
policy permits — no extra flag is needed. The custom build stage and generated
runtime image run offline and invoke the provisioned manager directly.
Conflicting lockfiles fail closed instead of silently choosing a manager.
Yarn 6/Yarn Switch is not currently published by the available Yarn
distribution (npm `@yarnpkg/cli-dist` ends at 4.19.0 and the official installer
URL returns 404), so Yarn 6 declarations fail with a clear error rather than
installing an unverified substitute.

Custom toolchains and verified archives are covered in
[examples/README.md](examples/README.md) and the [architecture docs](docs/architecture/overview.md).

## Development

Requirements: Rust 1.101.0 (pinned in `rust-toolchain.toml`), a C linker,
OpenSSL development headers on Linux, and Docker or Bubblewrap for sandboxed
execution.

```bash
cargo build --workspace --release
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
python3 tests/run_e2e.py target/release/lingopack
python3 tests/security/adversarial.py target/release/lingopack
python3 tests/docker_smoke.py target/release/lingopack node:26-bookworm
python3 tests/docker_language_matrix.py --binary target/release/lingopack
```

`docker_language_matrix.py` builds and (for CLI fixtures) runs offline one
fixture for every official-image language: Node, Bun, Deno, Python, Rust
(including a dependency-fetch fixture), Go, Java, .NET/F#/VB.NET, Swift, Ruby,
PHP, Elixir, Haskell, C, C++, Groovy, Perl, and static/nginx. The manual
Automated Upgrade workflow runs it in per-language groups before publishing so
Docker PATH/environment/cache regressions are caught across languages.

### Automated dependency, toolchain, and base-image upgrades

`tools/upgrade-config.json` is the source of truth for default builder and
optimized runtime images; `crates/lingopack-core/src/images.rs` is generated
from it. The upgrade tooling checks the latest Rust stable channel, updates
`rust-toolchain.toml`/workspace MSRV and workflow pins, refreshes `Cargo.lock`,
checks every configured image tag against Docker Hub/MCR, regenerates image
constants/docs, and records a report in `reports/upgrade-report.md` plus a
CHANGELOG section. The Node builder tracks the current official Node 26 image; pnpm/Yarn
provisioning is Corepack-independent so Node upgrades are no longer blocked
by Corepack removal.

```bash
python3 scripts/upgrade.py check          # dry run: show available upgrades
python3 scripts/upgrade.py apply          # update files (run tests afterwards)
python3 scripts/upgrade.py selftest
```

The manual **Automated Upgrade** GitHub workflow (`.github/workflows/upgrade.yml`)
runs `apply`, then Rust format/clippy/tests/release build, security and Docker
smoke/readiness/optimized harnesses, a pnpm Next.js Docker smoke, and
the full language-matrix fixture groups. Only if every job passes does it merge
its automatically created PR, tag the next semantic version, and let the
release workflow publish the new version; the generated upgrade report and
CHANGELOG section describe what changed. No upgrade is published on a test
failure.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
[SUPPORT.md](SUPPORT.md), and the [reports](reports/) directory for actual test
evidence.

## Documentation

- [Architecture](docs/architecture/overview.md) · [IR and planning](docs/architecture/ir-and-planning.md) · [Execution and artifacts](docs/architecture/execution.md)
- [Distributed builds](https://lingoql.github.io/lingopack/docs/distributed.html) · [Remote signing](https://lingoql.github.io/lingopack/docs/signing.html) · [Observability & accounting](https://lingoql.github.io/lingopack/docs/observability.html) · [Real-world corpus](https://lingoql.github.io/lingopack/docs/realworld.html)
- [Threat model](docs/security/threat-model.md) · [Limitations](docs/security/limitations.md)
- [Deployment](docs/deployment/production.md) · [Artifact layout](docs/deployment/artifacts.md)
- [Feature matrix](FEATURE_MATRIX.md) · [Roadmap](ROADMAP.md) · [Release report](reports/RELEASE_REPORT.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
