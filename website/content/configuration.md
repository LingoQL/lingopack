# Configuration

Most repositories work with automatic detection alone. Add a `lingopack.toml` at the repository root (or service root) when you need custom commands, explicit outputs, runtime metadata, resources, security constraints, or toolchain pins.

`lingopack.toml` is parsed with a strict schema: unknown keys are rejected so a typo cannot silently weaken a build.

## Complete annotated example

```toml
schema_version = 1

[application]
name = "my-service"
version = "1.0.0"
kind = "server"              # server, api, static-site, cli, worker, library, ...

[build]
# A custom build command takes precedence over automatic language detection.
command = "make release"
# Optional dependency/install stage; receives registry access when needed.
install_command = "make deps"
working_directory = "."
output_directory = "dist"

[build.environment]
# Passed to every build stage. CLI --env overrides these values.
NODE_OPTIONS = "--max-old-space-size=3072"

[start]
command = "dist/my-service"
working_directory = "."
port = 3000
kind = "server"

[start.healthcheck]
type = "http"                 # http, tcp, or command
target = "http://127.0.0.1:3000/health"
interval_secs = 30
timeout_secs = 5
initial_delay_secs = 5

[resources]
# Defaults: available CPUs capped at 8, 8192 MiB memory, 16384 MiB disk,
# 1800 seconds, 4096 PIDs. Policy caps always win.
cpu = 4
memory = "8GiB"
disk = "16GiB"
timeout = 1800
pids_limit = 4096
max_output = "16MiB"

[security]
# Repository config may only tighten policy; it cannot weaken platform policy.
profile = "hardened"          # hardened, networked, trusted-bare-metal
network = "deny"              # deny, allow, or { allowlist = ["registry.npmjs.org", "*.githubusercontent.com"] }
execution_backend = "docker"  # optional backend preference

[cache]
enabled = true
scope = "default"
max_size_mb = 4096

[artifacts]
directory = "dist"
include = ["dist/bin"]
exclude = ["dist/**/*.map"]
auto_discover = false
formats = ["directory"]

[toolchain]
provider = "custom"
id = "my-toolchain"
version = "1.2.3"
archive_url = "https://example.com/toolchain-1.2.3.tar.gz"
archive_sha256 = "<64-character-sha256>"
executables = ["mytool"]
environment = { MYTOOL_HOME = "$PWD/.mytool" }

[toolchain.compiler]
command = "mytool"
arguments = ["--release"]
```

## Field reference

### Top level

| Key | Type | Default | Notes |
|-----|------|---------|-------|
| `schema_version` | integer | `1` | Configuration schema version. |
| `[application]` | table | empty | Application metadata. |
| `[build]` | table | automatic provider | Custom build, install command, working directory, output hint, and stage environment. |
| `[start]` | table | detected runtime | Runtime command, port, kind, working directory, and health check. |
| `[resources]` | table | host-aware defaults | CPU, memory, disk, timeout, PIDs, and captured-output budget. |
| `[security]` | table | hardened profile | Security profile, network policy, and backend preference; cannot weaken policy. |
| `[cache]` | table | enabled | Cache toggle, scope label, and size limit. |
| `[artifacts]` | table | detected outputs | Artifact directory, include/exclude patterns, auto-discovery, and export formats. |
| `[toolchain]` | table | built-in toolchains | Custom verified toolchain archive and compiler metadata. |

### `[application]`

| Key | Type | Notes |
|-----|------|-------|
| `name` | string | Application name used in artifact metadata, Docker tags, and cache project identity. |
| `version` | string | Application version (defaults to `0.0.1` when omitted). |
| `kind` | string | `static-site`, `server`, `api`, `worker`, `scheduled-job`, `one-off-job`, `cli`, `library`, `websocket`, `multi-service`, or `unknown`. |

### `[build]`

| Key | Type | Notes |
|-----|------|-------|
| `command` | string | Custom build command. When present, the custom provider overrides automatic language detection. |
| `install_command` | string | Optional dependency install command. It receives registry network access when policy permits and can be cached by declared manifests. |
| `working_directory` | string | Relative working directory for custom commands (defaults to the project root). |
| `output_directory` | string | Optional output hint used for runtime/artifact discovery. |
| `environment` | table of strings | Environment variables passed to every provider or custom stage. CLI `--env` takes precedence. |

### `[start]`

| Key | Type | Default | Notes |
|-----|------|---------|-------|
| `command` | string | detected | Start command for servers or CLI entrypoint. |
| `working_directory` | string | project root | Relative runtime working directory. |
| `port` | integer | provider default (often `3000`) | TCP port exposed by generated container images and runtime metadata. |
| `kind` | string | application kind | Overrides `[application] kind` for runtime metadata. |
| `healthcheck.type` | string | none | `http`, `tcp`, or `command`. |
| `healthcheck.target` | string | required | URL, host:port, or command. |
| `healthcheck.interval_secs` | integer | `30` | Probe interval. |
| `healthcheck.timeout_secs` | integer | `5` | Probe timeout. |
| `healthcheck.initial_delay_secs` | integer | `5` | Delay before the first probe. |

### `[resources]`

| Key | Type | Default | Notes |
|-----|------|---------|-------|
| `cpu` | number | available CPUs, capped at 8 | CPU cores, including fractional values such as `1.5`. Use `--cpu` to override per build. |
| `memory` | size string or integer MiB | `8192 MiB` (8 GiB) | Accepts `GiB`, `MiB`, `GB`, `MB`, or an integer. Clamped to policy caps. |
| `disk` | size string or integer MiB | `16384 MiB` (16 GiB) | Scratch disk limit. |
| `timeout` | seconds or duration string | `1800` (30 minutes) | Accepts `30`, `30s`, `5m`, `2h`, or `1d`; capped by policy (default 3600 seconds). |
| `pids_limit` | integer | `4096` | Process/thread limit. |
| `max_output` | size string | `16 MiB` | Captured stage output budget. |

### `[security]`

| Key | Type | Notes |
|-----|------|-------|
| `profile` | string | `hardened` (default), `networked`, or `trusted-bare-metal`. Auto-networked dependency stages are selected only when policy permits. |
| `network` | string or table | `deny`, `allow`, or `{ allowlist = [...] }`. Allowlist entries are exact domains, `*.` wildcards, IP literals, IP/CIDR networks, plus an optional `:port` restriction on host/wildcard/IP entries. See [Network allowlist gateway](#network-allowlist-gateway). CLI `--network` and `--offline` can tighten further. |
| `execution_backend` | string | Optional backend: `auto`, `docker`, `sandbox-exec`, `bubblewrap`, `oci`, `microvm`, or `bare-metal`. |
| `allow_bare_metal` | boolean | Parsed only so validation can reject repository attempts to self-authorize bare metal. |

### Network allowlist gateway

An allowlist restricts build-stage egress to named public destinations. It is enforced by the Docker backend through a host-controlled gateway sidecar: the build container is attached only to an internal Docker network with no external route, and all HTTP/HTTPS traffic must pass through the gateway, which applies the allowlist, blocks private/loopback/link-local/CGNAT/cloud-metadata ranges, validates the resolved public IP and connects only to that validated address. Proxy variables are injected and any user-supplied proxy/`NO_PROXY` values are overridden so direct egress cannot bypass the gateway.

```toml
[security]
profile = "networked"
network = { allowlist = ["registry.npmjs.org", "*.githubusercontent.com", "203.0.113.10", "203.0.113.0/24"] }
```

Use the networked profile explicitly (`lingopack build . --security-profile networked`) when a custom or non-install stage needs egress; repository `[security] profile` cannot weaken the default hardened platform policy on its own. Auto-networked dependency-install stages also use the allowlist when configured. Wildcards match subdomains only for `*.example.com` entries. Entries accept an optional port restriction (`registry.npmjs.org:443`, `*.githubusercontent.com:443`, `203.0.113.10:443`, `[2001:db8::1]:443`); an entry without a port allows any port, while a port-restricted entry denies other ports. CIDR entries cannot carry ports. HTTPS is tunnelled with `CONNECT` to the allowlisted hostname; the gateway validates hostname and DNS-resolved destination, derives plain-HTTP `Host` from the validated authority, requires the TLS ClientHello SNI to match the CONNECT hostname and allowlist, and bounds request headers and per-connection bytes. TLS payload remains end-to-end encrypted; only the unencrypted handshake metadata is inspected. The OCI, Seatbelt, Bubblewrap and microVM backends fail closed for allowlist policies. Audit decisions are appended as JSONL under `$LINGOPACK_STATE_DIR/egress-audit/egress-audit.jsonl` (or the XDG/HOME state default). Set `LINGOPACK_EGRESS_MAX_BYTES` for a per-connection byte budget, `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1` to return 503 for new requests once the audit log becomes unwritable, and `LINGOPACK_EGRESS_DNS_SINKHOLE=1` to deny DNS-label exfiltration with a gateway sinkhole. Non-TLS CONNECT tunnels are denied unless `LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1`; on IP-literal TLS targets any present SNI must be allowlisted or equal the target IP.

### `[cache]`

| Key | Type | Notes |
|-----|------|-------|
| `enabled` | boolean | Enable cache lookup and writes. |
| `isolation` | string | Cache isolation label; tenant isolation is always enforced by the cache implementation. |
| `scope` | string | Standalone cache scope label (same role as `--cache-key` for standalone builds). |
| `max_size_mb` | integer | Per-namespace cache size limit in MiB. |

### `[artifacts]`

| Key | Type | Notes |
|-----|------|-------|
| `directory` | string | Directory collected into the artifact tree. |
| `include` | array of strings | Explicit include paths or globs. |
| `exclude` | array of strings | Exclude paths or globs. |
| `auto_discover` | boolean | Allow automatic artifact discovery when no explicit include list is given. |
| `formats` | array of strings | Requested export formats: `directory`, `static-directory`, `executable`, `bundle`, `oci`, `docker`, `docker-daemon`. |

### `[toolchain]`

| Key | Type | Notes |
|-----|------|-------|
| `provider` | string | Toolchain provider identifier. |
| `id` | string | Toolchain identifier or name. |
| `version` | string | Toolchain version. |
| `archive_url` | string | Verified download URL for a toolchain archive. |
| `archive_sha256` | string | Required published SHA-256 digest for the archive; verification fails closed on mismatch. |
| `executables` | array of strings | Executables expected from the archive. |
| `compiler.command` | string | Compiler executable or wrapper. |
| `compiler.arguments` | array of strings | Default compiler arguments. |
| `environment` | table of strings | Toolchain-stage environment variables. |

## Configuration precedence

- **Policy is never weakened by the repository.** Platform, organization, project, and repository policies merge by tightening: a repository cannot lower security, expand network access, exceed resource caps, enable bare-metal execution, or weaken cache isolation.
- **CLI flags override configuration request values within policy caps.** For example, `--cpu 2` overrides `[resources] cpu`; `--offline` forces network deny; `--security-profile hardened` stays hardened.
- **Build environment precedence:** provider defaults are applied first, then `[build.environment]`, then CLI `--env`. The effective environment participates in cache keys.
- **Secret values** supplied through `LINGOPACK_SECRET_*` are redacted, excluded from plan JSON, and represented in cache keys only through a keyed digest. See [Environment variables](environment.html).

## Detection controls

| Situation | Behavior |
|-----------|----------|
| No `lingopack.toml`, recognized language or framework | Native provider detects manifests, lockfiles, sources, entrypoints, and frameworks. |
| Root workspace with many services | Workspace-wide manifests (Cargo workspace, pnpm/npm workspaces, and similar) build the workspace; nested roots are discovered under conventional folders when no workspace-wide build owns the repository. |
| Root and nested services | Multi-service plans run per-service roots and produce runtime components. |
| Existing build system | Build-system adapters recognize CMake, Meson, Autotools, Ninja, Make, Bazel, Buck2, Pants, Please, SCons, Task, Just, Turborepo, Nx, Lerna, Lage, Rush, Nix, and custom `build.sh`. |
| Unrecognized language | Use a custom `[build] command` and artifact/output contract, or declare a verified custom toolchain. |
| First-party `build.sh` or orchestrator manifest | Takes priority over generic language detection so the repository's declared build entrypoint wins. |

## Language-specific behavior worth knowing

- **Node.js:** pnpm and Yarn are provisioned without Corepack. Exact `packageManager` or `devEngines.packageManager` declarations, or deterministic lockfile fallbacks, provision the manager in a dedicated cacheable stage. Conflicting lockfiles and unpublished Yarn 6 fail closed. Lockfile install inputs are narrowed so source edits do not rerun installs.
- **Rust:** Cargo builds use the fast release profile (`CARGO_INCREMENTAL=0`, opt-level 2, 256 codegen units, debug off, LTO off, symbols stripped) and target only packages owning discovered binaries in workspaces. Override `CARGO_*` values with `[build.environment]` or `--env`.
- **Dart/Flutter:** `.dart_tool/package_config.json` contains absolute temporary paths, so it is regenerated by an offline `pub get` from the cached pub store rather than restored as stale incremental state. Flutter web builds pass `--no-pub` after that explicit resolution.
- **CMake/Meson:** Full stage caches are supported, but their build directories are not restored as incremental state across fresh workspaces because CMakeCache contains absolute paths.
- **Bazel:** Stages opt out of stage caching because Bazel execroots contain absolute symlinks rejected by cache safety; Bazel's own action cache accelerates repeated builds.
- **Bun/Deno:** Server build stages cache candidate output directories when produced; Deno restores `DENO_DIR` and caches lockfile installs.
- **Python, Go, JVM, .NET, Ruby, PHP, Swift, Zig, Crystal, and table providers:** Each provider declares language-appropriate incremental caches and package stores. See [Cold-build performance](performance.html) and [Caching & incremental builds](caching.html).

## Custom builds and toolchains

A custom build is any project declaring `[build] command` (plus optional `install_command`). Commands run inside the chosen sandbox in the source workspace. Declare `[artifacts]` and `[start]` so LingoPack can build the deployment contract and select a primary artifact.

Verified toolchain bundles are documented in `examples/README.md`. Pin archive URLs and published SHA-256 hashes; LingoPack downloads, verifies, and extracts them into a verified toolchain store, fails closed if a hash or signature does not match, and records toolchain fingerprints in cache keys and artifact provenance.

## Cache, network, and environment settings

See [Environment variables](environment.html) for the complete host and stage variable reference, including `LINGOPACK_CACHE_DIR`, shared/remote cache variables, image pull retries, secrets, and per-language compiler tuning.

- `LINGOPACK_CACHE_DIR` sets the local tenant cache root.
- `LINGOPACK_SHARED_CACHE_DIR` adds a shared filesystem L2 cache.
- `LINGOPACK_REMOTE_CACHE_URL`, `LINGOPACK_REMOTE_CACHE_TOKEN`, writer key, and trusted public keys configure the signed HTTP/object-store L2 cache.
- `LINGOPACK_SHARED_PACKAGE_STORE_DIR` enables the tenant-scoped cross-project package download store.
- `LINGOPACK_CACHE_PROJECT_ID` stabilizes project identity for remote-only multi-worker caches.
- `LINGOPACK_IMAGE_PULL`, `--image-pull`, `LINGOPACK_IMAGE_PULL_ATTEMPTS`, and `LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS` control mutable image pulls and retries.
