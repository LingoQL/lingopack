# Environment variables

LingoPack uses two different kinds of environment variables: **host variables** that configure the LingoPack CLI or executor, and **build-stage variables** that are passed into the sandboxed build stages.

- Host variables are read by the LingoPack process (for example `LINGOPACK_CACHE_DIR` or `LINGOPACK_IMAGE_PULL`).
- Stage variables are ordinary build inputs. They are supplied with `--env KEY=VALUE`, persisted in `[build.environment]` in `lingopack.toml`, or provided as `LINGOPACK_SECRET_*` secrets. They are hashed into stage cache keys.
- Precedence for stage variables is: provider defaults < `[build.environment]` < `--env` on the command line.
- Host variables are never silently inherited by build stages. Use `--env` or `[build.environment]` when a build tool needs a variable inside the sandbox.

## Core CLI and runtime variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `LINGOPACK_BACKEND` | auto-detected (`docker`, native Seatbelt/Bubblewrap, or `auto`) | Select the execution backend when `--backend` is not passed. Accepted values: `auto`, `docker`, `sandbox-exec`, `bubblewrap`, `oci`, `microvm`, `bare-metal`. |
| `LINGOPACK_OFFLINE` | unset | Set to `1` to disable toolchain downloads, stage network access, and remote cache uploads. Equivalent to passing `--offline`. |
| `LINGOPACK_LIVE_OUTPUT` | unset (CLI sets it for non-JSON builds) | Internal streaming switch: `1` streams stage output live line by line with secret redaction. Normally controlled automatically by the CLI. |
| `LINGOPACK_TELEMETRY` | off | Set to `1`, `true`, `yes`, or `on` to opt in to local telemetry events. No paths, names, source, logs, or secrets are recorded. |
| `LINGOPACK_TELEMETRY_ENDPOINT` | unset | Optional HTTPS collector URL. When telemetry is enabled, the redacted event is also POSTed to this endpoint (5-second timeout). |
| `LINGOPACK_NETWORK_CHECK` | enabled | Set to `0` to skip network reachability checks in `lingopack doctor`. |
| `LINGOPACK_ADVISORY_POLICY` | `off` | Default OSV advisory policy when `--advisory-policy` is not passed: `off`, `warn`, or `fail`. |

## Image, backend, and signing variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `LINGOPACK_CONTAINER_IMAGE` | per-language builder/runtime image | Overrides the container base image used by the Docker backend and container artifact export when `--image` is not passed. An explicit `--image` wins. |
| `LINGOPACK_OCI_IMAGE` | `docker.io/library/ubuntu:27.04` | Base image for the rootless Podman/OCI backend. Prefer pinning a digest with `@sha256:...` for reproducibility. |
| `LINGOPACK_DOCKER_TAG` | `lingopack/<app>:<version>` | Fallback output image reference for Docker exports when `--docker-tag` is not passed. An explicit `--docker-tag` wins. |
| `LINGOPACK_IMAGE_PULL` | `missing` | Mutable-tag pull policy: `missing` (pull only when absent; alias `if-not-present`), `always` (refresh before cache keys), or `never` (fail if absent). `--image-pull` wins. |
| `LINGOPACK_IMAGE_PULL_ATTEMPTS` | `3` | Number of Docker pull attempts for base-image preflight and runtime image export; accepts 1-10. |
| `LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS` | `2000` | Base delay between image pull attempts in milliseconds, capped at 60000. The delay scales linearly by attempt number (for example 2 s before attempt 2 and 4 s before attempt 3 at the default). |
| `LINGOPACK_COSIGN` | off | Set to `1`, `true`, or `yes` to enable cosign keyless signing of `metadata/checksums.txt` for artifact exports. |
| `LINGOPACK_COSIGN_BIN` | `cosign` | Path or name of the cosign executable used when signing is enabled. |
| `LINGOPACK_SIGNING_KEY_FILE` | XDG config path `lingopack/signing.key` (or `~/.config/lingopack/signing.key`) | Ed25519 artifact signing key file. LingoPack generates one on first use; back it up if you need to verify old artifacts. |
| `LINGOPACK_BARE_METAL_AUTHORIZED` | unset | Set to `1` only for explicitly trusted workloads; required together with `--security-profile trusted-bare-metal`, `--backend bare-metal`, and a platform policy that permits bare metal. |
| `LINGOPACK_FIRECRACKER_BIN` | unset | Path to the Firecracker binary for the opt-in `microvm` backend (Linux + `/dev/kvm` required). |
| `LINGOPACK_MICROVM_KERNEL` | unset | Path to the Linux kernel image booted by Firecracker. |
| `LINGOPACK_MICROVM_ROOTFS` | unset | Path to a read-only rootfs image that invokes `/opt/lingopack/guest-init` and includes the shipped guest agent (`lingopack-microvm-agent`). |
| `LINGOPACK_MICROVM_GUEST_AGENT` | unset | Guest protocol version; set to `v1` to match the shipped guest-init/vsock protocol. |
| `LINGOPACK_MICROVM_VCPUS` | `2` | Operator upper bound on microVM vCPUs (1-32); stage CPU requests are clamped to it in Firecracker machine-config. |
| `LINGOPACK_MICROVM_MEMORY_MIB` | `2048` | Operator upper bound on microVM RAM in MiB (at least 128); stage memory requests are clamped to it in Firecracker machine-config. |

## Cache, identity, and quotas

| Variable | Default | Purpose |
|----------|---------|---------|
| `LINGOPACK_CACHE_DIR` | `$XDG_CACHE_HOME/lingopack` or `~/.cache/lingopack` | Local tenant-isolated L1 cache root. |
| `LINGOPACK_STATE_DIR` | `$XDG_STATE_HOME/lingopack` or `~/.local/state/lingopack` | State directory for build records and telemetry. |
| `LINGOPACK_TOOLCHAIN_DIR` | `$XDG_DATA_HOME/lingopack/toolchains` or `~/.local/share/lingopack/toolchains` | Store for verified toolchain bundles. |
| `LINGOPACK_TENANT_ID` | OS user identity | Tenant identifier included in standalone cache namespaces. |
| `LINGOPACK_CACHE_PROJECT_ID` | canonical project path hash | Stable project identifier for cross-worker or remote-only caches where temporary checkout paths differ. |
| `LINGOPACK_SHARED_CACHE_DIR` | unset | Shared filesystem L2 cache directory (must differ from the L1 root). Entries stay tenant/trust/toolchain scoped and signed. |
| `LINGOPACK_SHARED_PACKAGE_STORE_DIR` | unset (defaults to `<LINGOPACK_CACHE_DIR>/package-store`) | Cross-project shared package download store, scoped to the tenant and toolchain; declared package-manager caches are seeded from and mirrored into it. Set to an empty string to disable the default store. |
| `LINGOPACK_CACHE_MAX_MB` | `10240` | Global cache quota in MiB displayed by `cache status` and used by `cache gc` when `--max-size-mb` is not passed. |
| `LINGOPACK_CACHE_NAMESPACE_MAX_MB` | unlimited | Per-tenant/project namespace quota in MiB for `cache status` and `cache gc` when `--per-namespace-mb` is not passed. |
| `--cache-key <key>` or `[cache] scope` | `default` | Labels a standalone cache scope. Not an environment variable; shown here because it is used with the cache variables above. |

## Signed remote cache variables

All remote cache settings are optional. If remote cache configuration is incomplete or invalid, LingoPack logs a warning and continues with local caching.

| Variable | Purpose |
|----------|---------|
| `LINGOPACK_REMOTE_CACHE_URL` | Base URL for the HTTP/object-store L2 cache. HTTPS is required unless explicitly allowed. |
| `LINGOPACK_REMOTE_CACHE_TOKEN` | Optional bearer token sent to the remote cache. |
| `LINGOPACK_REMOTE_CACHE_SIGNING_KEY_HEX` | Ed25519 writer private key in hex; makes the remote cache writable. |
| `LINGOPACK_REMOTE_CACHE_SIGNING_KEY_FILE` | File containing the writer private key (used when the hex variable is unset). |
| `LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS` | Comma-separated Ed25519 public keys in hex used to verify remote entries. |
| `LINGOPACK_REMOTE_CACHE_PUBLIC_KEY` | Legacy single public key alias for `LINGOPACK_REMOTE_CACHE_TRUSTED_PUBLIC_KEYS`. |
| `LINGOPACK_REMOTE_CACHE_ALLOW_INSECURE_HTTP` | Set to `1`, `true`, or `yes` to allow plain HTTP for an explicitly trusted network only. |
| `LINGOPACK_OFFLINE` | Set to `1` to disable remote cache access completely. |

## Secrets

Secrets are host environment variables whose names start with `LINGOPACK_SECRET_`. The prefix is removed and the remaining name is delivered to every build stage with its exact casing. For example, `LINGOPACK_SECRET_NPM_TOKEN=abc` is available inside the stage as `NPM_TOKEN`.

- Secret values are redacted from logs and metadata, omitted from plan JSON, and never written to cache manifests.
- Their keyed digest still participates in stage, incremental-cache, and container-image reuse keys, so changing a secret invalidates the affected build.
- `LINGOPACK_SECRET_FINGERPRINT_KEY_HEX` or `LINGOPACK_SECRET_FINGERPRINT_KEY_FILE` can supply a dedicated HMAC key for those digests, which is useful when several workers share a cache. Without it, LingoPack derives the key from the cache signing key.
- Do not put credentials in `--env` or `[build.environment]`; those values are visible in plan JSON and build metadata by design.

## Provider build defaults and tuning

These variables are applied by LingoPack as **stage defaults**. Override any of them with `[build.environment]` in `lingopack.toml` or with `--env KEY=VALUE` on the command line. Values marked *managed* point at workspace-relative cache paths; overriding them is possible but may bypass package-store sharing or cache declarations.

### Node.js, npm, pnpm, Yarn, Bun, Deno, Next.js

| Variable | Default | Purpose |
|----------|---------|---------|
| `NODE_OPTIONS` | `--max-old-space-size=<25% of memory budget>` | Heap ceiling derived from `--memory` / `[resources] memory`. Existing non-heap flags are preserved; an explicit heap flag wins. |
| `CIRCLE_NODE_TOTAL` | effective CPU budget (2 under <=2 GiB memory) | Next.js worker count. Override to limit Turbo/Next worker fan-out. |
| `RAYON_NUM_THREADS`, `TURBO_TASKS_AVAILABLE_PARALLELISM` | `1` under <=2 GiB memory; otherwise runtime default | Caps Rust/Turbopack task parallelism in tight memory budgets. |
| `npm_config_fetch_retries`, `pnpm_config_fetch_retries` | `5` | Registry retry count for npm/pnpm install stages. |
| `npm_config_fetch_retry_mintimeout`, `pnpm_config_fetch_retry_mintimeout` | `1000` | Minimum retry delay in milliseconds. |
| `npm_config_fetch_retry_maxtimeout`, `pnpm_config_fetch_retry_maxtimeout` | `5000` | Maximum retry delay in milliseconds. |
| `npm_config_fetch_retry_factor`, `pnpm_config_fetch_retry_factor` | `2` | Exponential retry factor. |
| `npm_config_network_concurrency`, `pnpm_config_network_concurrency`, `npm_config_maxsockets` | `32` | Package download concurrency/socket limit for npm and pnpm. |
| `NEXT_TELEMETRY_DISABLED` | unset | LingoPack does not force it; set to `1` yourself to opt out of Next.js telemetry. User `NEXT_TELEMETRY_ENABLED=1` is passed through. |
| `NODE_ENV`, `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE` | set only for optimized runtime images | Production runtime environment defaults; not a stage override. |

Node package-manager cache locations (`npm_config_cache`, `pnpm_config_store_dir`, `YARN_CACHE_FOLDER`, `BUN_INSTALL_CACHE_DIR`) are managed inside the workspace so stage caches and shared package stores stay tenant-safe. Node dependency installs are Corepack-free and run from lockfiles; cache paths are published in `lingopack plan --json`.

### Rust and Cargo

Cargo builds use a fast release profile by default. The profile variables are ordinary environment defaults; override them with `[build.environment]` or `--env` when you need maximum runtime optimization at the cost of a slower cold compile.

| Variable | Default | Purpose |
|----------|---------|---------|
| `CARGO_INCREMENTAL` | `0` | Disables release incremental metadata, reducing compile overhead and cache archive size. |
| `CARGO_PROFILE_RELEASE_OPT_LEVEL` | `2` | Optimized compilation that is faster than opt-level 3. Set to `3` for maximum runtime optimization. |
| `CARGO_PROFILE_RELEASE_CODEGEN_UNITS` | `256` | More parallel code generation units for faster builds. |
| `CARGO_PROFILE_RELEASE_DEBUG` | `false` | Omits debug information from release builds. |
| `CARGO_PROFILE_RELEASE_LTO` | `off` | Disables link-time optimization for cold-build speed; set `thin` or `fat` if runtime throughput matters more. |
| `CARGO_PROFILE_RELEASE_STRIP` | `symbols` | Strips symbols for smaller deploy artifacts and cache writes. |
| `CARGO_BUILD_JOBS` | Cargo/CPU default | Optional Cargo job count; set it in `[build.environment]` or `--env` to cap parallel compilation. |
| `CARGO_HOME`, `CARGO_TARGET_DIR`, `CARGO_TERM_COLOR` | managed workspace paths / `never` | Cache and target locations inside the isolated workspace. |

Example runtime-optimized override:

```toml
[build.environment]
CARGO_PROFILE_RELEASE_OPT_LEVEL = "3"
CARGO_PROFILE_RELEASE_LTO = "thin"
CARGO_BUILD_JOBS = "8"
```

In Cargo workspaces, LingoPack selects the package(s) and binary targets that own discovered applications (`--package <pkg> --bin <bin>`) instead of compiling every workspace member with `--workspace`. Set `--locked` behavior remains automatic when a lockfile exists.

### Python

| Variable | Default | Purpose |
|----------|---------|---------|
| `PIP_DISABLE_PIP_VERSION_CHECK` | `1` | Avoids a network/version check during install stages. |
| `PIP_CACHE_DIR`, `UV_CACHE_DIR` | managed workspace paths | Download caches declared as package stores when a lockfile or requirements file is present. |
| `PIP_NO_INPUT` | not set | Set to `1` in `[build.environment]` or `--env` for non-interactive pip behavior. |
| `PYTHONPYCACHEPREFIX` | not used by LingoPack | LingoPack writes relocatable checked-hash bytecode to `.lingopack/pycache`; set this yourself only for custom builds. |

### Go

| Variable | Default | Purpose |
|----------|---------|---------|
| `GOMODCACHE`, `GOCACHE`, `GOPATH` | managed workspace paths | Module download, compiler, and workspace caches; `GOCACHE` is an incremental cache path. |
| `GOTOOLCHAIN` | `local` | Prevents Go from auto-downloading another toolchain during a build. |
| `GOTELEMETRY` | `off` | Disables Go telemetry in build stages. |
| `CGO_ENABLED` | `0` when the project has no CGo | Pure-Go builds skip the C toolchain unless the project uses CGo. Override with `--env CGO_ENABLED=1`. |
| `GOMAXPROCS` | Go runtime default (CPU budget) | Set in `[build.environment]` or `--env` to cap Go compiler parallelism. |

### JVM: Java, Kotlin, Scala, Groovy, Maven, Gradle, SBT, Ant

| Variable | Default | Purpose |
|----------|---------|---------|
| `MAVEN_USER_HOME` | managed workspace path | Maven local repository (`-Dmaven.repo.local` is also passed). |
| `MAVEN_OPTS` | JVM default | Optional JVM options forwarded to Maven. |
| `GRADLE_USER_HOME` | managed workspace path | Gradle dependency and daemon cache. |
| `JAVA_HOME` | toolchain default | Java installation used by Maven/Gradle/SBT/Ant. |

Maven runs with `-B -T 1C -DskipTests package`; Gradle runs with `build -x test --no-daemon --parallel`; SBT compiles with `-batch compile`. Use `MAVEN_OPTS`/`JAVA_TOOL_OPTIONS` or `GRADLE_OPTS` in `[build.environment]` for JVM-level tuning.

### .NET (C#, F#, VB.NET)

| Variable | Default | Purpose |
|----------|---------|---------|
| `NUGET_PACKAGES` | managed `.lingopack/nuget` | NuGet package cache, restored incrementally and packaged as a package store. |
| `DOTNET_CLI_TELEMETRY_OPTOUT` | `1` | Disables .NET CLI telemetry. |
| `DOTNET_NOLOGO` | `1` | Suppresses first-run/logo output. |
| `NuGetAudit` | `false` | Stage environment key disabling NuGet audit during build publish; override in `[build.environment]` if desired. |
| `DOTNET_CLI_HOME` | managed sandbox HOME | Keeps CLI state inside the workspace. |

`.NET` stages run `dotnet publish <target> -c Release -o .lingopack/out --nologo` with `obj` and NuGet caches restored on source edits.

### Ruby, Rails, Rack, Jekyll

| Variable | Default | Purpose |
|----------|---------|---------|
| `BUNDLE_JOBS` | `4` | Parallel gem installation jobs for Bundler (both application and static-site Ruby builds). |
| `BUNDLE_PATH` | managed workspace vendor path | Bundled gems inside the isolated workspace. |
| `BUNDLE_USER_CACHE`, `BUNDLE_APP_CONFIG`, `BUNDLE_USER_HOME` | managed workspace paths | Bundler caches and configuration kept isolated and cacheable. |
| `BUNDLE_FROZEN` | `true` in static-site installs | Uses the lockfile without resolution drift. |

### PHP and Composer

| Variable | Default | Purpose |
|----------|---------|---------|
| `COMPOSER_CACHE_DIR` | managed workspace path | Composer download cache and shared package store. |
| `COMPOSER_HOME` | managed workspace HOME | Keeps Composer state inside the sandbox. |
| `COMPOSER_PROCESS_TIMEOUT` | Composer default | Set in `[build.environment]` when dependency scripts need more time. |

Composer installs with `--no-dev --no-interaction --no-progress --prefer-dist --optimize-autoloader`. The PHP build stage lints source files in parallel with `xargs -P` using the available CPU count.

### Dart, Flutter, Swift, Zig, Crystal

| Variable | Default | Purpose |
|----------|---------|---------|
| `PUB_CACHE`, `FLUTTER_SUPPRESS_ANALYTICS` | managed pub cache / `true` | Dart/Flutter package cache and analytics suppression. |
| `FLUTTER_BIN`, `FLUTTER_ROOT` | resolved toolchain paths | Flutter executable resolution inside build stages. |
| `CRYSTAL_CACHE_DIR` | managed workspace path | Crystal compiler cache (incremental). |
| Zig cache directories | managed workspace paths | Zig is invoked with `--global-cache-dir` and its local `.zig-cache` directory; both are declared as incremental/package-store state. |

Dart/Flutter regenerate `.dart_tool` offline from the cached pub store; Flutter web builds pass `--no-pub` after the explicit offline `pub get` to avoid a duplicate resolution. SwiftPM, Zig, and Crystal use their compiler caches with the host CPU envelope.

### Elixir, Gleam, Haskell, and other table providers

| Variable | Default | Purpose |
|----------|---------|---------|
| `MIX_ENV` | `prod` | Production Mix environment for Elixir builds. |
| `MIX_HOME`, `HEX_HOME` | managed workspace paths | Mix and Hex caches. |
| Gleam package cache | managed workspace path | Gleam's `build/packages` cache is declared as a package store automatically. |
| `CABAL_DIR` | toolchain default | Cabal's store and cache; Cabal builds run with `-j` for parallel package compilation. |
| `GHCRTS` | GHC default | Optional GHC RTS tuning for direct GHC builds. |

Table providers for single-file compilers (Nim, D, Fortran, Pascal, COBOL, OCaml, Ada, Julia, R, Lua, Perl, PowerShell, Clojure, Racket, Solidity, Verilog, CUDA, and similar) use release compiler flags where available and declare incremental output/cache directories. The host-aware CPU envelope accelerates the build tools that support parallel compilation; single-threaded compilers still benefit from release flags, dependency/package caching, and warm or parallel stage execution.

### Build systems and orchestration

- GNU Make, Autotools, and SCons run parallel jobs with `-j $(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)`. Override `MAKEFLAGS` in the project only when the Makefile does not already set job flags.
- CMake runs `cmake --build ... --parallel`; Meson and Ninja parallelize by default using available CPUs.
- Maven adds `-T 1C`; Gradle adds `--parallel`; Bundler uses `BUNDLE_JOBS=4`; Cabal uses `-j`.
- Turborepo, Nx, Lerna, Lage, Rush, Bazel, Buck2, Pants, Please, Task, Just, Nix, and custom `build.sh` use their own scheduler. Set tool-specific concurrency variables in `[build.environment]` or `--env` when you need a tighter or wider worker count.
- `MAKEFLAGS`, `CMAKE_BUILD_PARALLEL_LEVEL`, `CARGO_BUILD_JOBS`, `GRADLE_OPTS`, and `MAVEN_OPTS` can be passed as standard stage environment variables when you need custom behavior.

## Public deploy variables

`lingopack deploy` is the public deployment command that uses your LingoQL MCP API key.

| Variable | Default | Purpose |
|----------|---------|---------|
| `LINGOQL_API_KEY` | unset | LingoQL MCP API key for `lingopack deploy`; prefer `--api-key` or the hidden prompt when possible. The legacy alias `LINGOPACK_API_KEY` is also accepted. Never written to disk, logs, or artifacts. |
| `LINGOQL_MCP_URL` | `https://api.lingoql.com/mcp` | Override the MCP endpoint with `--endpoint`. |

## Maintainer and build-time variables

These variables are primarily for release builds, CI, and development and are not needed for normal use:

- `LINGOPACK_VERIFIED_CATALOG` — override the path to verified language evidence at runtime.
- `LINGOPACK_VERIFIED_EVIDENCE` — compile-time embedded verified evidence (set by release CI).
- `LINGOPACK_BUILD_VERSION`, `LINGOPACK_RUSTC_VERSION` — compile-time version metadata for official builds.
- `LINGOPACK_TEST_BACKEND` — selects the backend for the repository CI test harness.
- `LINGOPACK_APP_NAME` — application name passed to stages by the planner.

## Coordinator, remote signing and telemetry

| Variable | Default | Purpose |
|----------|---------|---------|
| `LINGOPACK_COORDINATOR_AUTH_SECRET` | unset (required unless `--insecure-dev`) | Shared HMAC-SHA256 secret (minimum 16 bytes) for coordinator bearer tokens. |
| `LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY` | unset | Asymmetric `lp2` Ed25519 mode: verify tokens with only the issuer's public key (64 hex chars). Mutually exclusive with the HMAC secret. |
| `LINGOPACK_COORDINATOR_AUTH_SIGNING_KEY` | unset | Ed25519 private signing key (64 hex chars) used only by the token issuer (`lingopack coordinator token --signing-key-hex`); never needed on coordinators/workers. |
| `LINGOPACK_COORDINATOR_AUTH_SECRET_PREVIOUS`, `LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY_PREVIOUS` | unset | Previous key(s) accepted during token-rotation overlap; remove after outstanding tokens expire. |
| `LINGOPACK_COORDINATOR_LISTEN` | `127.0.0.1:8787` | Coordinator listen address. Non-loopback requires TLS certificates unless `--insecure-dev`. |
| `LINGOPACK_COORDINATOR_URL` | `http://127.0.0.1:8787` | Coordinator base URL used by `lingopack coordinator worker`. |
| `LINGOPACK_COORDINATOR_TOKEN` | unset | Short-lived bearer token for worker, health and distributed reproducibility commands (or pass `--token`). |
| `LINGOPACK_COORDINATOR_CA_CERT` | system webpki roots | PEM CA certificate trusted for an HTTPS coordinator (or `--ca-cert`); certificate verification is never disabled. |
| `LINGOPACK_COORDINATOR_TLS_CERT`, `LINGOPACK_COORDINATOR_TLS_KEY` | unset | PEM certificate chain and private key for HTTPS coordinator serving. |
| `LINGOPACK_COORDINATOR_DATABASE_URL` | unset (in-memory) | PostgreSQL URL for persistent, multi-coordinator state. Supports `sslmode=require/verify-ca/verify-full` (native-tls with hostname verification); `disable`/absent uses NoTls with the fail-closed guardrail. |
| `LINGOPACK_COORDINATOR_DATABASE_CA_CERT` | system roots | Optional PEM CA added to system roots for PostgreSQL TLS verification. |
| `LINGOPACK_COORDINATOR_ALLOW_INSECURE_DATABASE` | unset | Deliberate opt-out allowing plaintext NoTls to a non-local PostgreSQL host. Remote hosts and `sslmode=` URLs otherwise refuse startup (fail closed). |
| `LINGOPACK_COORDINATOR_REAPER_INTERVAL_MS` | `5000` | Lease-expiry reaper interval (100-60000 ms; `0` disables the background reaper). |
| `LINGOPACK_COORDINATOR_QUOTA_CONFIG` | in-built defaults | JSON file of per-tenant queue/concurrency/CPU/memory/disk/execution-time quotas and rate limits. |
| `LINGOPACK_COORDINATOR_RATE_LIMIT_MAX`, `LINGOPACK_COORDINATOR_RATE_LIMIT_WINDOW_SECONDS` | `600`, `60` | Per-token/tenant or worker request rate limit overrides; `0` disables. |
| `LINGOPACK_SIGNING_KEYRING_DIR` | XDG config `lingopack/signing-keyring` | Signing service key ring directory (public metadata; private key files 0600). |
| `LINGOPACK_SIGNING_KMS_COMMAND` | unset | External command bridge implementing generate-key/sign calls to an operator KMS/HSM. |
| `LINGOPACK_SIGNING_TOKEN_SECRET`, `LINGOPACK_SIGNING_TOKEN_SECRET_FILE` | unset | HMAC secret for signing service bearer tokens (minimum 32 bytes). |
| `LINGOPACK_SIGNING_BIND`, `LINGOPACK_SIGNING_TENANT` | `127.0.0.1:8787`, unset | Signing service listen address and default/request tenant. |
| `LINGOPACK_SIGNING_SERVICE_URL`, `LINGOPACK_SIGNING_TOKEN` | unset | Enable remote artifact signing at export when both are set; partial configuration is an error, both unset keeps local Ed25519 signing. |
| `LINGOPACK_SIGNING_AUDIT_FILE` | unset | JSONL audit trail for sign/rotate/revoke/retire decisions. |
| `LINGOPACK_SIGNING_AUDIT_FAIL_CLOSED` | unset | Set to `1` to fail mutating signing requests closed with 503 after an audit write failure. |
| `LINGOPACK_SIGNING_TLS_CERT`, `LINGOPACK_SIGNING_TLS_KEY` | unset | PEM certificate/key enabling built-in HTTPS on the signing service. |
| `LINGOPACK_SIGNING_CA_CERT` | system roots | Optional PEM CA trusted by the signing client and the artifact remote-signing path. |
| `LINGOPACK_SIGNING_TLS_CLIENT_CA` | unset | PEM CA that client certificates must chain to; when set the signing service requires mTLS. |
| `LINGOPACK_SIGNING_TLS_CLIENT_CERT`, `LINGOPACK_SIGNING_TLS_CLIENT_KEY` | unset | Client identity for signing clients/artifact remote signing (pair or combined PEM). |
| `LINGOPACK_SIGNING_TLS_BIND` | unset | Optional second listener serving HTTPS (and mTLS when configured) while `--bind` stays plain HTTP. |
| `LINGOPACK_EGRESS_MAX_BYTES` | unset | Optional per-connection byte budget in each direction for the Docker allowlist gateway. |
| `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED` | unset | Set to `1` so the gateway returns 503 for new requests after its egress audit log becomes unwritable. |
| `LINGOPACK_EGRESS_DNS_SINKHOLE` | unset | Set to `1` to bind an always-REFUSED DNS sinkhole on the gateway (UDP+TCP port 53) and route the build container upstream DNS to it, blocking DNS-label exfiltration while the proxy still resolves allowlisted names itself. |
| `LINGOPACK_EGRESS_STRICT` | unset | Set to `1` for strict egress mode: TLS CONNECT targets given as IP literals must present an allowlisted SNI and missing SNI is denied and audited. |
| `LINGOPACK_EGRESS_MAX_CONNECTIONS` | `64` | Maximum concurrent proxy connections to the egress gateway (clamped to 1-4096); excess connections receive 503. |
| `LINGOPACK_DOCKER_SWEEP_STALE` | `1` | Startup sweep removes stale labelled exited/dead/created Lingopack containers and unattached labelled networks older than the grace period; set to `0` to disable. |
| `LINGOPACK_WORKSPACE_MAX_MIB` | `16384` | Host-side polling cap for each stage workspace in MiB; set to `0` to disable. This is a polling safety net, not a kernel quota. |
| `LINGOPACK_WORKSPACE_POLL_MS` | `500` | Workspace size polling interval in milliseconds (fast 100 ms polling during the first 5 seconds of a command). |
| `LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS` | unset | Non-TLS CONNECT tunnels are denied by default; set to `1` to restore the legacy host-constrained plain-tunnel relay. Plain HTTP proxy requests are unaffected. |
| `LINGOPACK_OTEL_TRACES_FILE`, `LINGOPACK_OTEL_METRICS_FILE` | unset | Optional OTLP JSON-compatible trace/metric file exporters; disabled by default and best-effort. |

## See also

- [Configuration](configuration.html) — annotated `lingopack.toml`, every field, precedence, and examples.
- [Cold-build performance](performance.html) — language-by-language speedups and tuning guidance.
- [Caching & incremental builds](caching.html) — L1/L2/remote caches, package stores, and incremental paths.
- [CLI reference](cli.html) — commands, flags, and exit codes.
