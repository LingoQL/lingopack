# Changelog

All notable changes to LingoPack are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions use [Semantic Versioning](https://semver.org/).

## Automated upgrade — 2026-12-30

- Default base images updated: python:3.14-bookworm → python:3.15-bookworm, python:3.14-slim-bookworm → python:3.15-slim-bookworm, eclipse-temurin:25-jdk → eclipse-temurin:27-jdk, eclipse-temurin:25-jre → eclipse-temurin:27-jre, mcr.microsoft.com/dotnet/sdk:10.0 → mcr.microsoft.com/dotnet/sdk:11.0, swift:6.2-bookworm → swift:6.4-bookworm, php:8.5-cli-bookworm → php:8.6-cli-bookworm, ubuntu:26.04 → ubuntu:27.04.
- Latest upstream resources checked: Node.js v26.15.1, Go go1.27.5.

## [Unreleased]
- Final hardening pass: universal framework mode extended to Bun/Deno with shared resolver, Nuxt 2/3/4 output layouts, custom outDir/distDir/buildDirectory parsing and tighter Qwik/SolidStart/Angular server entries (58 provider tests). Docker DoS controls: workspace aggregate growth cap via LINGOPACK_WORKSPACE_MAX_MIB (default 16384, polled per stage, kills container on exceed; 0 disables), default 4 GiB per-tunnel byte budget and 120 s idle timeout (LINGOPACK_EGRESS_IDLE_TIMEOUT_SECS), bounded docker rm/network rm cleanup timeouts (LINGOPACK_DOCKER_CLEANUP_TIMEOUT_SECS) and optional LINGOPACK_DOCKER_SWEEP_STALE, flock-protected audit rotation, adversarial suite 108/108. Nuxt pnpm store symlinks are materialized safely during artifact export/verification (outside-workspace escapes still rejected; 17 artifact tests).
- Security audit of Docker backend: fixed repository env leaking into host docker CLI (DOCKER_HOST/DOCKER_CONFIG/DOCKER_CONTEXT/DOCKER_TLS_VERIFY etc. are now filtered to operator-only env) and fixed plain-HTTP header/body framing (leftover bytes are relayed as body/prefix, headers bounded inclusively) plus header-limit edge; adversarial suite now 94/94 with evidence regenerated. Node provider fixes: NestJS no longer misdetected as Vite, Express root app uses Node plan instead of Nx hijack, Remix outputs/cache include public/build and Vite/React Router client dirs (Remix cold/warm digests now identical). Python provider fixes: Poetry/uv provisioned into .lingopack/tools, per-project Python image selection (3.10 for greenlet<2/FastAPI, 3.12 for Flask/Django, default unchanged 3.15) wired through plan/executor/runtime, upgrade-config updated. Corpus round 3 attempted the 7 previously unrun apps (nuxt, svelte, django, laravel, audiobookshelf): django cold build passes but warm digest differs; nuxt hits pnpm symlink cache rejection, svelte has broken upstream lockfile, laravel needs PHP extensions, audiobookshelf artifact manifest corrected but not rerun; rails/t3 not run. Evidence committed under tests/realworld/reports/.


### Added

- Host-controlled Docker network egress allowlists: `[security] network = { allowlist = [...] }` supports exact hostnames, `*.` subdomain wildcards, IP literals and IP/CIDR entries. The Docker backend attaches the build container only to an internal network, forces HTTP/HTTPS through a trusted gateway sidecar, clears user proxy/`NO_PROXY` values, blocks private/loopback/link-local/CGNAT/metadata ranges, resolves once and connects only to the validated public IP, and appends JSONL allow/deny audit records under the state directory. OCI/Seatbelt/Bubblewrap/microVM fail closed for allowlists.
- Build-confirmation fast path and source-snapshot exclusions: confirmation performs a scan-only source pass first; when every stage key has a valid signed cache entry it reports all stages as hits without copying the workspace or extracting cache archives. Generated host directories (`.lingopack/target`, `.lingopack/out`, `node_modules`, `.next`, plus manifest-aware `target`/`build` and Python virtual/cache directories) are excluded from snapshots. Measured warm confirmation on a Next.js project dropped from ~9 s to ~1.0 s engine / ~1.2 s wall (cold unchanged at ~327 s of real build work); a large Rust workspace snapshot fell from ~3.8 GB to ~585 MB.
- Default tenant-scoped local package download store at `<LINGOPACK_CACHE_DIR>/package-store`; `LINGOPACK_SHARED_PACKAGE_STORE_DIR` overrides the location and an empty value opts out.
- Distributed build coordinator and worker agent, hardened: `lingopack coordinator` requires short-lived HMAC bearer tokens by default (worker/client/admin roles with tenant and action binding, expiry, jti and optional single-use replay protection; explicit `--insecure-dev` only for local tests); serves HTTPS with rustls on non-loopback listeners; persists workers, jobs, execution records, results and idempotency keys in PostgreSQL with transactional row/advisory locking for restart recovery and multi-coordinator HA (in-memory backend remains for dev/tests); increments a monotonically increasing `lease_generation` on every grant and rejects stale renew/complete/fail writes; enforces per-tenant queue/concurrency/CPU/memory/disk/execution-time quotas, request rate limits, payload bounds and structured 400/401/403/404/409/413/429 errors. The worker renews leases, terminates builds on lease loss, isolates its working directory and supports `--token`/`--ca-cert`/`--once`. Locally verified with 31 coordinator lib tests, a TLS auth integration test, and a real PostgreSQL 16 restart/multi-coordinator/fencing integration test.
- Coordinator trust hardening continued: asymmetric `lp2` Ed25519 bearer tokens (`--auth-public-key`/`LINGOPACK_COORDINATOR_AUTH_PUBLIC_KEY` on verifiers, `--signing-key-hex`/`LINGOPACK_COORDINATOR_AUTH_SIGNING_KEY` only on the issuer) separate minting from verification; a fail-closed PostgreSQL guardrail refuses startup for non-local hosts or any `sslmode=` URL unless `--allow-insecure-database`/`LINGOPACK_COORDINATOR_ALLOW_INSECURE_DATABASE=1` is set explicitly; and a background lease-expiry reaper (`--reaper-interval-ms`/`LINGOPACK_COORDINATOR_REAPER_INTERVAL_MS`, default 5000 ms) bounds dead-worker recovery. Coordinator tests now 35 lib tests plus TLS auth and real PostgreSQL integration.
- Coordinator PostgreSQL hardening continued: `sslmode=require`, `verify-ca` and `verify-full` connect through a system-rooted native-tls connector with hostname verification (`verify-ca` intentionally stricter than libpq); `prefer`/`allow` and unknown modes fail closed. In Postgres mode fixed-window rate limiting is now cluster-wide via an atomic per-key window table (in-memory mode stays per instance). Added `tests/coordinator/chaos_smoke.sh`, which kills a coordinator mid-lease and verifies replacement leases, fencing and full-restart persistence; coordinator tests now 39 lib/server tests plus 3 real-Postgres integration tests and a passing chaos run.
- Coordinator production completion: optional `--database-ca-cert`/`LINGOPACK_COORDINATOR_DATABASE_CA_CERT` adds a private CA on top of system roots (real CA-signed TLS PostgreSQL integration verified with sslmode=require/verify-ca/verify-full and hostname mismatch rejection); `--auth-secret-previous`/`--auth-public-key-previous` enable zero-downtime token rotation overlap; workers now process up to `--max-concurrency` leased jobs concurrently with per-job renewal/fencing and isolated job directories; added `tls_postgres_smoke.sh`, `partition_clock_skew_smoke.sh` and `worker_concurrency.rs` (single-host partition/clock-skew simulation and concurrency test). Coordinator now 45 lib tests + worker/TLS tests + 3 Postgres + 2 TLS-Postgres + clock-skew tests, all passing.
- Cross-worker reproducibility verification: `lingopack verify-reproducibility <build-id> --coordinator URL --workers w1,w2 [--remote-project PATH]` runs the recorded source on two pinned workers and verifies matching artifact and plan digests. Verified end-to-end with two local coordinator workers.
- Rootless OCI lifecycle cleanup: synchronous `Drop` guard runs `podman rm -f` on normal exit, timeout and dropped/cancelled futures; cleanup-guard unit test and Linux-gated normal/timeout/cancellation integration test. Linux GitHub Actions CI validates the lifecycle with rootless Podman 5.7 (CI run 52770909836); the OCI backend now preserves host Podman client environment (HOME/XDG runtime/PATH) while passing container-specific HOME/TMPDIR explicitly.
- Firecracker microVM backend implementation: per-run ext4 workspace disk creation/extraction (`mke2fs -d`/`debugfs`), deterministic no-network Firecracker config, vsock JSON command protocol, VM process-group kill drop guard, and Linux guest init/agent crate (`lingopack-microvm-agent`, installed as `/opt/lingopack/guest-init`). Requires Linux KVM, e2fsprogs and operator-provisioned kernel/rootfs (`LINGOPACK_MICROVM_GUEST_AGENT=v1`); fails closed when unavailable, workspace-disk round-trip passes Linux CI, and KVM boot lifecycle is not runtime-validated on this macOS host.
- Docker network allowlist adversarial hardening: gateway now strips client `Host` headers and derives the authority from the validated absolute-form target (fixing plain-HTTP virtual-host coalescing), blocks IPv4-mapped/compatible, NAT64 and 6to4 transition ranges even when allowlisted, rejects malformed hostnames, scrubs any `*_PROXY`/`NO_PROXY` env key case-insensitively, and cleans up relay sockets. Added `tests/security/network_allowlist_adversarial.py` with 66 passing checks and `reports/network-allowlist-evidence.json` covering direct TCP/UDP/DNS bypass, metadata/host-service blocking, redirects, CONNECT tricks, wildcard edges, proxy overrides, audit and cleanup.
- Docker allowlist gateway hardening continued: optional `:port` restrictions on hostname/wildcard/IP entries (entries without a port stay unrestricted; CIDR entries cannot carry ports), bounded HTTP request-header reads, opt-in per-connection byte budgets via `LINGOPACK_EGRESS_MAX_BYTES`, and fail-closed audit via `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1` (the gateway returns 503 for new requests once the audit log is unwritable).
- Docker egress TLS SNI and DNS sinkhole: the gateway now parses the client TLS ClientHello on CONNECT tunnels and requires the SNI to match the CONNECT hostname and allowlist (mismatch/missing SNI is denied and audited; IP-literal targets record SNI without enforcing; non-TLS tunnels stay host-constrained). Optional `LINGOPACK_EGRESS_DNS_SINKHOLE=1` binds an always-REFUSED DNS sinkhole on the gateway and routes the build container upstream DNS to it, removing DNS-label exfiltration while the proxy still resolves allowlisted destinations. The adversarial suite grew to 80 passing checks.
- Docker egress final hardening: non-TLS CONNECT tunnels are denied by default (`LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1` restores the legacy host-constrained relay; plain absolute-form HTTP proxy requests are unchanged); IP-literal TLS targets now require any present SNI to be allowlisted or equal the target IP. Added optional Linux nftables helper `scripts/harden-docker-egress-nftables.sh` (dry-run by default, documented as not validated on a live Linux host). Adversarial suite now 90/90 passing checks.
- Remote artifact signing and trust service (`lingopack-signing`, also exposed as `lingopack signing` inside the main release binary): file-backed rotating/revocable/expiring Ed25519 key ring, external-command KMS bridge, short-lived scoped HMAC tokens, authenticated/rate-limited signing API, signed build attestations binding source/plan/toolchain/builder/policy/artifact/SBOM/checksum/provenance claims, consumer trust-policy verification, and artifact export integration via `LINGOPACK_SIGNING_SERVICE_URL`/`LINGOPACK_SIGNING_TOKEN` (worker does not hold long-lived signing keys; `lingopack verify` accepts service-signed outputs). Built-in TLS was subsequently added via rustls (see below). Optional external cosign CLI integration remains stub-flow verified but live Fulcio/Rekor OIDC is not validated and `lingopack verify` does not verify Sigstore bundles.
- Signing service audit trail: sign/rotate/revoke/retire decisions append JSONL audit records via `LINGOPACK_SIGNING_AUDIT_FILE`, and `LINGOPACK_SIGNING_AUDIT_FAIL_CLOSED=1` fails subsequent mutating requests closed with 503 after an audit write failure.
- Signing service built-in TLS: `--tls-cert`/`--tls-key` (env `LINGOPACK_SIGNING_TLS_CERT`/`LINGOPACK_SIGNING_TLS_KEY`) enables rustls HTTPS with a generic Read/Write server refactor; non-loopback binds require TLS or the explicit `--allow-non-loopback` behind a terminator. Clients and the artifact remote-signing path support a custom CA via `--ca-cert` / `LINGOPACK_SIGNING_CA_CERT` with verification never disabled. Signing tests grew to 46 plus artifact tests; mTLS client certificates remain unimplemented.
- Signing service mTLS and dual listener: `--tls-client-ca`/`LINGOPACK_SIGNING_TLS_CLIENT_CA` enforces verified client certificates (WebPkiClientVerifier), `LINGOPACK_SIGNING_TLS_CLIENT_CERT`/`LINGOPACK_SIGNING_TLS_CLIENT_KEY` (pair or combined PEM) supplies client identity for `SigningClient`, artifact remote signing and the `lingopack signing probe` command, and `--tls-bind`/`LINGOPACK_SIGNING_TLS_BIND` serves HTTPS/mTLS on a second listener while `--bind` stays plain HTTP. Added example AWS KMS Ed25519 bridge `scripts/examples/aws-kms-sign-ed25519.sh` (validated against a stub aws CLI and the real external-command provider; not live-tested against AWS). Signing tests now 58, artifacts 14.
- Signing service logging robustness: startup/access/error log writes no longer panic if stderr is closed (for example a supervisor or test harness that closes the pipe after reading the listen URL), fixing a rare readiness-test race on slow release runners.
- Build observability and per-tenant accounting: additive `BuildExecution.telemetry`/`BuildRecord.telemetry` with deterministic trace/span ids, measured snapshot/preparation/stage/cache/export timings, per-stage spans, cache bytes, source/artifact bytes, best-effort egress counts, quota-based CPU/memory billing approximations and disk/cache/network accounting. Optional disabled-by-default best-effort OTLP JSON trace/metric export via `LINGOPACK_OTEL_TRACES_FILE`/`LINGOPACK_OTEL_METRICS_FILE`; export failures never fail builds, telemetry excludes paths/env/commands/secrets and does not change cache keys or outputs.
- Archive and cache extraction hardening: transactional rollback on extraction failure, PAX override-aware size enforcement, bounded decompressed-stream/decompression-bomb limits, counted placeholder/metadata/entry limits, pre-existing destination symlink chain/loop escape checks, duplicate/case/Unicode-collision detection, VCS/internal cache path rejection, Windows reserved-name guards, strict manifest validation (`deny_unknown_fields`, identity/key/namespace/trust/policy/toolchain/timestamp/path/count/size binding), and scoped restore with backup rollback. Added 18 archive property/adversarial tests, 7 cache tests, a standalone proptest fuzz driver (`fuzz/`, 2048 cases/target) and `tests/archive_adversarial.py`.
- Real-world compatibility/reproducibility corpus: `tests/realworld/manifest.json` pins 21 public OSS apps across requested web/service/monorepo/native categories; `tests/realworld/run_corpus.py` runs pinned checkout, cold/warm/source-edit/lockfile-edit builds, verify, local/cross-worker reproducibility, Docker runtime/offline checks and sanitized JSON reporting. Bundled smoke passed 13/13 assertions with raw case status passed; six external cases were executed later in this cycle (see below).
- Provider correctness fixes from real-world corpus execution: Go builds no longer force `CGO_ENABLED=0`, so CGo-dependent applications (for example `mattn/go-sqlite3`) compile and run correctly with the official builder image; Node dependency installs set `HUSKY=0` so `prepare` git-hook scripts do not abort snapshot-based builds. Added a weekly/manual `Real-world application corpus` GitHub Actions workflow for pinned-app evidence.
- Provider fixes round 2: PHP builds provision Composer 2.11.4 into .lingopack/tools with pinned SHA-256 verification (and a PharData unzip shim when the image lacks zip), installing full dev dependencies so symfony-demo builds and runs; Maven/Gradle dependency caches moved under target/ and build/ so app source-tree linters (spring-petclinic checkstyle) stay clean while cache/package-store paths remain workspace-relative; package-store copies preserve executable permission bits so Maven wrappers restored from the jvm scope stay runnable (quarkus warm-after-seed). Corpus harness now orchestrates per-case Docker services (postgres/mysql/redis/memcached), env placeholders, overlays and service-isolated offline networks; 14 of 21 apps are now attempted with sanitized evidence, with remaining provider/blocker defects recorded (nestjs vite misdetection, express Nx hijack, fastapi poetry, flask greenlet on Python 3.15, remix/hono/symfony reproducibility, nextjs Stripe creds, 7 unrun apps).
- Reproducibility comparison now normalizes volatile SBOM envelope fields (`documentNamespace`, `serialNumber`, `creationInfo.created`, `metadata.timestamp`) while comparing semantic dependency inventory, so independent builds with identical lockfiles match while changed components still fail.
- Release pipeline hardening: top-level workflow permissions reduced to `contents: read` with `contents: write` scoped to the publish job only; the macOS `aarch64-apple-darwin` archive is now built, path-remapped and packaged by a macOS CI job from the tagged commit instead of a local workstation, and the publish job assembles all five archives and `SHA256SUMS.txt` from CI artifacts.
- Firecracker resource enforcement and validation scaffolding: stage CPU/RAM requests are clamped into Firecracker machine-config with operator caps (`LINGOPACK_MICROVM_VCPUS`/`LINGOPACK_MICROVM_MEMORY_MIB`), workspace ext4 image size matches the stage `--disk` quota, malformed vsock protocol responses are rejected safely, and `scripts/build-microvm-rootfs.sh`, `tests/microvm/run_kvm_integration.py` and the manual self-hosted KVM workflow define boot/execute/export/verify, disk-quota, timeout, cancellation and isolation tests. KVM boot lifecycle still has not been executed on a KVM-capable host.
- Documentation/status reconciliation: `SECURITY.md` now reflects supported `0.0.x`, Docker allowlists, Firecracker/OCI validation state, coordinator hardening and the authoritative optional-cosign status; README/environment/caching/CLI/backend/ADR/testing docs and new signing, observability, distributed and real-world pages document environment/secret cache semantics, new flags/variables and remaining limits. Distributed builds documentation page and updates to configuration, CLI, Docker, build confirmation, caching, performance, environment, security, backend, and production docs.
- Documentation website: `website/` contains a zero-dependency static site
  generator, custom landing page, and 28 searchable documentation pages
  covering getting started, CLI, distributed builds, remote signing, observability, real-world corpus, complete `lingopack.toml` configuration,
  environment variables, languages, caching/incremental builds, build
  confirmation, cold-build performance, Docker/optimized images, CI and
  automation, architecture, deployment, security, benchmarks, and the full
  README. `.github/workflows/pages.yml` publishes it to GitHub Pages at
  https://lingoql.github.io/lingopack/.
- Cold-build speedups across languages: default CPU envelope is now host-aware
  (available CPUs capped at 8, clamped again by Docker/OCI to the host count);
  Rust provider uses `CARGO_INCREMENTAL=0`, release opt-level 2,
  256 codegen units, debug/LTO off, and builds only workspace packages owning
  discovered binaries (`-p <pkg> --bin <bin>`) instead of every workspace
  member; GNU Make/Autotools/SCons parallelize with `-j`; Maven adds `-T 1C`,
  Gradle `--parallel`, Bundler `BUNDLE_JOBS=4`; PHP linting runs in parallel
  via `xargs -P`; Flutter skips a duplicate pub resolution with `--no-pub`;
  Cabal builds with `-j`; Node installs raise npm/pnpm network concurrency and
  socket limits to 32.
- `lingopack build --build-confirmation` runs every build stage to prove the
  project compiles or static-generates successfully, then skips artifact
  assembly, static output copying, signing, container image creation/save and
  runtime base-image pulls. No output directory is written; stage caches are
  still populated for a later deploy build. Exposed through `ExecuteOptions`,
  `BuildExecution.build_confirmation`, `--json` (`artifact_verified: false`),
  and the `--build-confirmation` CLI flag.
- Optimized/runtime container exports now prefetch the runtime base image
  before running build stages and retry transient `docker pull` failures up to
  3 times (configurable with `LINGOPACK_IMAGE_PULL_ATTEMPTS` and
  `LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS`), both in Docker execution preflight
  and artifact image export.
- All-language cache conformance pass: incremental cache keys now include
  dependency-stage keys (lockfile changes invalidate restored compiler state),
  and stage-cache plan digests ignore source-derived detection evidence so
  adding/removing a source file no longer rotates every install/build key.
- Relocatable Python bytecode incremental cache using checked-hash `.pyc`
  headers under `.lingopack/pycache` (no absolute `PYTHONPYCACHEPREFIX` paths).
- Incremental cache declarations extended to Nim (`nimcache`), D (`-od`),
  Fortran (`-J` module dir), Pascal (`-FU` unit cache), Clojure (`.cpcache`),
  Racket (`compiled`), JVM native compilers, Crystal compiler cache, Deno
  (`DENO_DIR`), Bun server output candidates, TypeScript `tsbuildinfo` and
  Angular `.angular/cache`, SwiftPM caches, Zig local/global caches and direct
  GHC output; validation-only table languages (Lua, PowerShell, R) cache
  successful checks. Julia now installs into a workspace depot with package
  store support; Gleam caches the real `build/packages` tree instead of an
  ignored env path; Bundler/Jekyll use `BUNDLE_USER_CACHE` plus a shared
  package store; Crystal/Shards, SwiftPM and Zig declare package stores;
  .NET solution builds discover every project's `obj` tree; Go library-only
  builds cache a validation result instead of a missing output path.
- Correctness fix: CMake/Meson no longer restore the whole path-dependent build
  directory as incremental state across fresh temporary workspaces (which
  could restore a CMakeCache with old absolute paths); they retain full stage
  caching. Build-system orchestrator caches now include Lage, Turbo and Rush
  lockfile handling, and Autotools caches its staged prefix.
- Added `tests/cache_matrix.py`, an all-97-fixture planning-level cache
  declaration audit; final matrix: 97/97 planned, 0 failed, 37 fixture plans
  with incremental paths, 95/97 cacheable (Bazel and C Make intentionally
  opt out), and package-store coverage across all lockfile-aware ecosystems.
  Added `tests/incremental_matrix.py`: 17/17 representative language fixtures
  (Nim, D, Fortran, Pascal, Clojure, Racket, Gleam, Python, Go, Rust, Java,
  Kotlin, Groovy, .NET, Crystal, Zig and Deno) pass cold/warm/source-edit
  builds with an L1 incremental-restore event and a fresh build-stage run.
- Rust workspace binary discovery no longer emits a phantom default
  package-name binary when an explicit \`[[bin]]\` target already claims
  \`src/main.rs\` (and respects \`autobins = false\`). This fixes multi-service
  artifact exports (for example a workspace member package named \`app\` with
  \`[[bin]] name = "demo", path = "src/main.rs"\`) that otherwise failed
  with a missing \`.lingopack/target/release/app\` artifact. Added a unit test.
- Global Docker read-only-root hardening for language caches: provider cache
  environment variables (Rust CARGO_HOME/CARGO_TARGET_DIR, Ruby BUNDLE_PATH,
  PHP Composer cache, etc.) are workspace-absolute (`${WORKSPACE}/...`), and
  the Docker backend now supplies writable workspace defaults for Cargo, Go,
  pip/uv, Bundler (including BUNDLE_APP_CONFIG), Composer, Gradle, Mix/Hex,
  pub, Deno, Gleam, Hugo, npm/Yarn, NuGet and .NET CLI when the plan does not
  override them. This prevents tools from writing to read-only image paths
  such as `/usr/local/cargo`, `/go` or `/usr/local/bundle` across all
  languages, custom builds and build-system adapters.
- Corepack-free Node 26 support: `node:26-bookworm` and
  `node:26-bookworm-slim` are now the default builder/optimized runtime images.
  The Node provider resolves exact `packageManager` or `devEngines.packageManager`
  versions, rejects conflicting lockfiles and non-exact versions, provisions
  pnpm/Yarn Classic/Berry (including PnP) directly from npm with `--ignore-scripts`
  in a dedicated cacheable `provision-package-manager` stage, keeps manager
  binaries independent of application source/dependency changes, and copies the
  selected manager into generated runtime images on PATH. Deterministic fallbacks
  are pnpm 11.22.0, Yarn Classic 1.22.22 and Yarn Berry 4.19.0. Yarn 6/Yarn Switch
  is not available from the official distribution and fails closed. Added
  `tests/node_package_managers.py` and five committed fixtures covering npm,
  pnpm, Yarn Classic, Yarn Berry node-modules and Yarn PnP on Node 26 natively
  and in Docker (cold/warm/source-edit/runtime offline).
- Cross-language incremental cache coverage: every provider now declares
  language-appropriate compiler/build caches (Node/web including Next.js,
  Rust Cargo, Go GOCACHE, Python bytecode, JVM Maven/Gradle/SBT, .NET,
  Ninja/SCons/Please/Buck2/Pants, Swift, Zig, Elixir, Gleam,
  Haskell, Hugo/Jekyll), with narrowed manifest/lockfile install inputs,
  corrected artifact write-set attribution, and stricter DAG read/write
  conflict checks for undeclared-write stages. Bazel stages explicitly opt out
  of stage caching because Bazel execroots contain absolute symlinks rejected
  by cache safety.
- HTTP/object-store shared L2 cache via `LINGOPACK_REMOTE_CACHE_URL`,
  optional Bearer token, writer signing key file and trusted Ed25519 reader
  public keys; archive streaming, signed tenant/stage manifests, digest/size
  verification, L1 promotion, and `--offline` opt-out.
- Project-specific prebuilt builder layers: `lingopack prewarm PATH --layers`
  builds local Docker images containing verified cache entries for every cacheable stage
  with signed manifests bound to namespace, stage key, base image and image
  IDs; cold-L1 builds restore them as a verified `builder` cache layer with
  fail-open fallback.
- Cross-project shared package-manager download store via
  `LINGOPACK_SHARED_PACKAGE_STORE_DIR`: tenant/trust/toolchain-scoped
  host-side store seeded into workspace caches before cache-missed stages and
  mirrored back after success with create-only atomic writes, secret scanning,
  symlink rejection, and size/count limits; provider declarations cover Node,
  Bun, Deno, Cargo, Go, Python, JVM, .NET, Composer, Hex, pub and Gleam where
  lockfiles/manifests permit.
- Stable cross-worker cache identity (`LINGOPACK_CACHE_PROJECT_ID`) and
  operator-provided secret fingerprint key (`LINGOPACK_SECRET_FINGERPRINT_KEY_FILE`
  / `_HEX`) for remote-only multi-worker L2.
- `lingopack prewarm --all` now derives its image set from all built-in image
  constants (including Perl and Ubuntu); builder/runtime image selection is
  separated for static-site and multi-provider projects.
- Full Docker fixture catalog harness (`tests/docker_full_catalog.py`, manifest, reproducible arm64 toolchain Dockerfiles in `tests/e2e-images/`) and expanded native+Docker dependency workload harness (`tests/deps/run_dependency_workloads.py`, 7 ecosystems); evidence reports updated from native 97/97, Docker 90/90 attempted with 7 explicit skips, and 26/26 dependency checks with 1 expected skip.
- Shared/remote-mounted L2 build cache via `LINGOPACK_SHARED_CACHE_DIR`. L1 is
  the local cache root; an L1 miss verifies the shared entry with the same
  tenant namespace, Ed25519 manifest signature, archive digest, trust domain,
  toolchain, and policy checks, restores it, and promotes it to L1. Cold
  builds write both tiers; shared-cache failures warn rather than fail a build.
- Incremental compiler cache preservation. `Stage.cache.incremental_paths` is
  restored before a cache-missed build stage and refreshed after success. The
  Node/Next.js provider declares `.next/cache`; verified on a Next.js 16.4.6
  fixture: source-edit build restored the cache and reduced compile time from
  4.1 s to 1.6 s (build stage 19.6 s to 13.7 s), while the full stage remained
  a miss and `.next` was rebuilt. The shared-L2 path was also verified with a
  fresh local L1 (install cache hit and incremental cache restored from L2).
- Current stable default base images refreshed by the upgrade tooling (Node 24,
  Python 3.15, Java 27, .NET 11, Ruby 4, PHP 8.6, Swift 6.4, Elixir 1.20,
  Haskell 9.14, GCC 15, Ubuntu 27.04, nginx stable-alpine), including fixes for
  previously nonexistent Elixir and Haskell tags. Node was initially held on 24 LTS
  because Node 26 removed bundled Corepack; it is now upgraded to Node 26 in the
  Corepack-free provisioning change above. Added `--image-pull
  missing|always|never` / `LINGOPACK_IMAGE_PULL`; Docker image preparation now
  happens before cache identity computation, so refreshed image IDs invalidate
  stale stages and cold first builds no longer hash a "not-pulled" placeholder.
- `lingopack prewarm` to pre-pull the selected builder image or `--all`
  built-in default images.
- Read/write-set-aware DAG concurrency: stages in the same layer may run
  concurrently when their declared write sets (`outputs`, `cache.paths`,
  `cache.incremental_paths`) are disjoint and do not overlap another stage's
  explicit read paths. Undeclared writes keep the conservative working-
  directory rule.
- Realistic Next.js incremental benchmark fixture and harness:
  `benchmarks/fixtures/next-mini`, `benchmarks/run_incremental.py`.

### Changed

- Docker language environment fix: container stages now preserve plan/stage
  environment variables such as `CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`,
  `GOCACHE`, `NUGET_PACKAGES`, `BUNDLE_PATH`, `MIX_HOME`, `PUB_CACHE` in
  addition to the image's own `PATH` (with any explicit stage `PATH` prepended).
  This fixes Rust Docker builds failing with `cargo: executable file not found`
  or read-only `/usr/local/cargo` errors, and keeps workspace-local caches
  working on the read-only container rootfs for every language. Added unit
  coverage for container env construction.
- Fixed Bun Docker/artifact runtime missing dependencies (`node_modules` is now
  explicitly included in Bun artifacts, matching Node/Deno). Added official
  Groovy (`groovy:6.0`) and Perl (`perl:5-bookworm`) default images, plus a
  Rust dependency-fetch fixture.
- Added `tests/docker_language_matrix.py`: **21/21** Docker build + offline
  runtime checks across Node, Bun, Deno, Python, Rust, Rust deps, Go, Java,
  .NET/F#/VB.NET, Swift, Ruby, PHP, Elixir, Haskell, C, C++, Groovy, Perl and
  static nginx. CI runs a core guard (Rust/Rust-deps/Bun/Deno/Groovy); the
  upgrade workflow runs all language groups before publishing.
- Stage/image preflight fast path: image-only warm builds verify signed stage
  manifests and live Docker image/base IDs, then reuse the existing image
  without extracting stage caches or rerunning stages (Node CLI warm image build
  10.2 s → 0.5 s locally). Falls back to full restore/build on any miss or
  mismatch; applies to every language/provider.
- Automated upgrade tooling and manual GitHub workflow
  (`scripts/upgrade.py`, `tools/upgrade-config.json`,
  `.github/workflows/upgrade.yml`): refreshes Rust pins, `Cargo.lock`, and
  latest stable base-image tags, runs Rust/Docker/language-matrix validation,
  records `reports/upgrade-report.md`, and publishes only after all checks pass.
  Generated image constants live in `crates/lingopack-core/src/images.rs`.
- Removed remaining hardcoded Rust/image pins from CI workflows and Docker
  tests; they now read `rust-toolchain.toml` / `tools/upgrade-config.json`.
- Benchmark refresh (2026-12-30): native 20-fixture suite 120/120 runs with
  refreshed medians; new Docker image-only matrix covering 10 fixtures (C, Go,
  Java, Next.js 16.4.6, Node, PHP, Python, Ruby, Rust, static) across
  standard/optimized and cold/warm — 112/112 samples, 40 summaries, 3 new
  charts, image-size and fast-path tracking, updated CSV/README/report.
  Added `benchmarks/run_docker.py`; fixed benchmark workflow/regression check
  to use the Docker matrix.
- Docker build stages now preserve the base image's own `PATH` (for example
  `/opt/java/openjdk/bin` in `eclipse-temurin`) instead of forcing a fixed
  Debian path. This fixes `javac`/other image-provided tools being missing in
  Docker builds for Java and other images with custom toolchain paths, across
  all languages, and keeps the hardened container environment unchanged.
- Latest defaults refreshed by upgrade tooling: Python 3.15, Java 27, .NET
  11, Swift 6.4, PHP 8.6, Ubuntu 27.04; Docker readiness
  with Python 3.15 and a Java 27 `javac` build verified locally.

- Environment cache invalidation now covers arbitrary keys everywhere they can
  enter a build: plan/toolchain/stage/command values (including shadowed
  per-command keys), the native backend's effective `PATH` and
  auto-detected `RUSTUP_HOME`, and explicit `LINGOPACK_SECRET_*` names and
  values. Raw secrets remain confined to the child environment; only a
  cache-key-derived HMAC-SHA256 digest participates in the stage key,
  incremental compiler cache key, and container-image reuse key. Changing,
  adding, or removing any secret now invalidates cached stages and images
  instead of silently reusing results. Stage key and incremental key formats
  were bumped, so existing cache entries rebuild once.

## [0.0.1] - 2026-12-29

Initial public v0.0.1 release.

### Highlights

- Automatic detection and planning for 42 providers / 81 language and framework
  labels plus universal custom builds, a canonical build-plan IR, isolated
  execution backends (Docker, macOS Seatbelt, Linux Bubblewrap, rootless OCI),
  and a fail-closed policy engine.
- Dependency-install and package-manager stages (pip/npm/cargo/go installs,
  Corepack-free pnpm/yarn package-manager provisioning, custom `install_command`) automatically select
  the networked profile when policy permits; network-free builds keep the
  hardened, network-denied default. Explicit hardened/offline/deny overrides
  and policies that disable networked builds fail closed.
- Content-addressed stage cache with signed, tenant-isolated entries, LRU
  eviction and quotas (`lingopack cache gc`, `cache status --json`).
- Verifiable artifacts: checksums, Ed25519 signatures, SPDX + CycloneDX SBOMs,
  SLSA-aligned provenance, toolchain fingerprints in build records/provenance,
  SBOM digest verification, and reproducibility comparison of artifact trees,
  toolchains and SBOM hashes.
- Optional Sigstore/cosign keyless signing via `lingopack build --cosign`
  (writes `metadata/cosign.bundle` and `metadata/cosign.json`).
- Optional build-time dependency advisory policy (`--advisory-policy
  off|warn|fail`) backed by OSV queries against SBOM components; the report is
  written to `metadata/advisory-report.json`.
- `lingopack init` interactive project wizard, `lingopack build --watch`,
  `lingopack doctor --fix`, richer failure guidance, and documented exit codes.
- Build-stage environment and resource controls: repeatable `--env KEY=VALUE`
  for `build`/`plan`/`security check`, deploy `--env` mapped to `custom_envs`,
  and `--cpu`/`--memory`/`--pids-limit`/`--disk` request overrides clamped to
  the evaluated policy caps. `[build.environment]` is now applied to provider
  stages as well as custom builds, and `[resources]` remains the persisted
  project-level setting. Secrets stay in `LINGOPACK_SECRET_*` and are delivered
  ephemerally as the suffix name.
- Production build speed: host `node_modules`/`.next` are excluded from source
  snapshots (dependencies are installed in an explicit isolated stage), Node
  install/build stages use fast npm/pnpm retry defaults (`pnpm_config_*` and
  `npm_config_*`, 1–5 second retry window, concurrency 32), source/artifact file
  copying and hashing run in parallel with cached directory creation, per-file
  fsyncs were removed, artifact checksums reuse snapshot digests, SBOM discovery
  reads only lockfiles, large stage-cache entries use stored gzip blocks, and
  cache tar archives support pnpm symlink targets over 100 bytes via GNU long
  links. Temporary `.lingopack-tmp-*`/backup staging directories are excluded
  from source scans and never cause dangling-symlink failures in concurrent or
  interrupted exports.
- Next.js build stages no longer force `NEXT_TELEMETRY_DISABLED=1`; telemetry
  follows Next.js defaults and the user's environment. Set
  `NEXT_TELEMETRY_DISABLED=1` explicitly to opt out; supplied
  `NEXT_TELEMETRY_ENABLED=1` is passed through unchanged.
- Artifact collection excludes `.lingopack/home` (build HOME and tool VCS
  caches), `.lingopack/tmp`, nested `.git`/`.DS_Store` metadata, and temporary
  export staging directories; artifact checksums match the snapshot manifest
  and verification covers every delivered file.
- Node builds derive `NODE_OPTIONS=--max-old-space-size=<25% of memory budget>`
  automatically on install/build stages from `--memory` or `[resources] memory`
  (for example `--memory 2GiB` → 512 MiB, `--memory 4GiB` → 1024 MiB). A quarter
  leaves headroom for native code and the multiple Node/Turbopack/TypeScript
  children that all inherit NODE_OPTIONS: a real `next-ui` Next.js 16.4.6
  (Turbopack) build was OOM-killed in a 4 GiB container with 75% (3072 MiB) and
  with 50% (2048 MiB), and succeeded with 25% (1024 MiB): 337 s cold
  (install 114 s network-bound, build 202 s, export 10 s), verify passed for
  50,127 files. Existing non-heap `NODE_OPTIONS` flags are preserved, explicit
  heap flags and `--env` overrides win, and request resource overrides now
  survive auto-networked policy re-evaluation.
- Artifact export uses macOS APFS `clonefile` (independent copy-on-write inodes)
  with safe byte-copy fallback; source snapshot copies use the same fast path.
- Fixed warm image-only builds rerunning `docker build`: a cold build now
  records the daemon image cache entry instead of only recording after an
  all-stage cache hit. Reuse still requires every stage to be cache hit and the
  recorded image/base IDs to match. Docker build context is staged in a stable
  per-project cache directory so Docker Desktop file sync reuses unchanged
  files (isolated 781 MB payload: context transfer 24.6 s to 1.9 s; cold
  build 74.9 s to 54.5 s).
- Stage cache fingerprints now hash each stage's declared inputs instead of the
  whole source tree. Node install stages declare manifests/lockfiles and
  workspace package manifests, so application source edits hit the install
  cache and only rerun the build stage (pnpm fixture 10.9 s cold to 3.36 s
  after a source edit: install 254 ms hit, build miss).
- Node server/API/WebSocket runtime contracts and generated images expose the
  default TCP port 3000 (overridable with `[start] port`), fixing Docker
  Desktop's "No ports exposed in this image" for Next.js and Node servers.
- Container formats are image-only by default: `--format docker` and
  `--format docker-daemon` build/tag the image in the local Docker daemon
  without creating `lingopack-output` (no artifact-tree copy, SBOM, checksum,
  signature, archive cache key re-read or `docker save`). Pass `--output DIR`
  to opt back into the artifact tree, metadata and (for `docker`) `image.tar`.
  Giving `--format` replaces the default `directory` format, static sites keep
  writing their output, stage cache keys are shared across output formats, and
  a daemon image is reused without `docker build` when every stage was a cache
  hit and the recorded image/base are still present. Explicit `--format docker`
  archive cache keys use the artifact digest instead of re-reading the tree.
- Generated runtime images run as UID 65532 with writable HOME, the
  provisioned pnpm/Yarn manager copied to `/home/lingopack/node-pm` and added to
  PATH, pnpm `verifyDepsBeforeRun` disabled through the runtime contract
  (dependencies are already installed), and app files owned by the runtime
  user. Standard and optimized pnpm/Yarn images run offline with
  `docker run --network none --read-only` without Corepack.
- Low-memory Node scheduling caps Next.js workers at 2 GiB (`CIRCLE_NODE_TOTAL=2`,
  RAYON/Turbopack parallelism 1) to reduce memory blow-up from host-core
  worker counts; a fresh next-ui Next.js 16.4.6 Turbopack build still
  OOM-kills in a 2 GiB container even with these caps or experimental split
  compile/generate phases. 4 GiB with the 25% heap (1024 MiB) remains the
  smallest verified budget; 1 GiB is not sufficient for that app.
- Buck2, Pants and Rush adapters are now E2E-tested on macOS arm64
  (`buck2-build-system`, `pants-build-system`, `rush-build-system`), bringing
  build-system coverage to 18 adapters. Rush's adapter uses `rush lingobuild`
  only when the repository declares that lock-free bulk command (safe
  `safeForSimultaneousRushProcesses` opt-out); otherwise it keeps `rush build`.
  Nix (no root-installable Nix store on this host) and Earthly (plan-time
  fail-closed rejection for requiring a container-runtime socket) remain
  blocked and are checked by `tests/adapter_blockers.py`, not by the passing
  fixture harness. Full E2E is now 97 fixtures / 80 catalog records.

- Added dedicated TypeScript and Delphi fixtures (now 80/81 catalog records have
  passing integration evidence; only CUDA lacks a GPU host). Added explicit
  planning tests for Buck2/Pants/Nix/Rush and a fail-closed rejection test for
  Earthly, plus artifact symlink escape regression tests.
- E2E coverage includes 97 fixtures / 80 catalog records on macOS arm64:
  Ada (GNAT), VHDL (GHDL LLVM JIT), Vyper, Lean 4, Move (Sui Move VM test),
  Lunatic, PureScript, Zig CC, Staticfile and SystemVerilog, plus build-system
  adapters CMake, Meson, Autotools, Ninja, Make, Bazel, Please, SCons, Task,
  Just, Turborepo, Nx, Lerna, Lage and custom `build.sh`. Orchestrator markers
  (`turbo.json`, `nx.json`, `lerna.json`, `rush.json`, `lage.config.js`,
  `build.sh`) now take precedence over generic language detection, Bazel
  detection requires a workspace marker, Autotools uses an absolute install
  prefix, and Bazel runs in `--batch` mode without the in-workspace repo cache.
- `--format docker` checks its content-addressed archive cache before
  invoking Docker, so unchanged repeat archives skip Dockerfile generation,
  base-image inspect/pull, `docker build`, `docker save` and re-hashing.
  Optimized and standard modes use distinct cache keys and can be switched
  freely. Atomic cache writes.
- E2E fixtures and runtime smoke for all locally available providers plus
  custom-build fixtures for generic ecosystems; evidence lives in
  `reports/e2e-evidence.json` and `tests/verified.json`.
- Installers (`install.sh`, `install.ps1`) with SHA-256 verification and
  `--version latest`; release assets for Linux x86_64/aarch64, macOS arm64 and
  Windows x64/arm64; packaging manifests for Homebrew, winget, nix, deb and rpm;
  language-matrix, benchmark, packaging and semantic-release workflows.

### Security

- Default hardened profile with workspace-only writes, read-only system paths,
  network deny unless a dependency stage requires registries and policy allows
  networked builds, secret redaction/exclusion, signed cache and artifacts.
- macOS Seatbelt profile allows read-only timezone data and Racket roots,
  self-owned POSIX semaphores, trustd certificate validation for networked TLS
  toolchains, narrow power-management/notification lookups and the
  `RootDomainUserClient` IOKit client required by Bazel's JVM inside the
  sandbox, and write access only to a Flutter SDK cache directory when the
  Flutter toolchain is explicitly used.

### Known limitations

- Firecracker microVM execution remains fail-closed/preflight and is not
  operational on this host/CI (requires a KVM-capable Linux runner plus a full
  VM lifecycle implementation).
- CUDA requires an NVIDIA GPU; Nix cannot be installed without root on the
  evidence host, and Earthly is rejected at plan time by design because it
  needs a container-runtime socket (see `tests/adapter_blockers.py`); those two
  adapters are not E2E-tested. Buck2, Pants and Rush have passing E2E fixtures
  (Rush needs a repository-declared lock-free `lingobuild` bulk command on
  macOS Seatbelt). A fresh Next.js 16.4.6 (Turbopack) next-ui build still
  OOMs at 2 GiB; 4 GiB is the smallest verified budget. Live LingoQL deploy
  requires credentials/server; universal benchmark dominance is not claimed.
