# Caching & incremental builds

LingoPack treats caching as a content-addressed, signed, tenant-isolated system with multiple tiers and specialized reuse mechanisms for package downloads, prebuilt builder layers and incremental compilers.

## Cache tiers

| Tier | Mechanism | Scope / trust |
|------|-----------|---------------|
| **L1** | Local filesystem cache under `LINGOPACK_CACHE_DIR` (default XDG/HOME paths) | Tenant + project/application/service namespaces, signed entry manifests, content-addressed keys, LRU/quota GC |
| **Shared filesystem L2** | `LINGOPACK_SHARED_CACHE_DIR` | Same tenant namespace and signature/trust/toolchain/policy validation; verified hit is promoted to L1; failures warn rather than break builds |
| **Remote HTTP/object-store L2** | `LINGOPACK_REMOTE_CACHE_URL` | Signed manifests + archives, trusted Ed25519 reader public keys or writer key; HTTPS required (HTTP only for loopback/explicit insecure override); optional bearer token; streaming/size/digest/signature verification; disabled by `--offline` |
| **Builder layers** | `lingopack prewarm PATH --layers` | Local Docker images containing verified cache entries for each cacheable stage, with manifests bound to namespace, stage key, base image and full image/base IDs; cold-L1 builds restore as `builder` layer with fail-open fallback |
| **Package download store** | Default tenant-scoped store under `LINGOPACK_CACHE_DIR/package-store`; override with `LINGOPACK_SHARED_PACKAGE_STORE_DIR` | Tenant/trust/toolchain/platform-scoped (project-independent) store seeded into workspace caches before cache-missed stages and mirrored back after success; create-only atomic writes, secret scan, symlink rejection, size/count limits. Set the variable to an empty string to opt out of the default store. |
| **Incremental compiler caches** | `Stage.cache.incremental_paths` | Restored only on full stage miss, refreshed after success, keyed with dependency-stage keys; never satisfies a stage by themselves and is not copied into exported artifacts |

## What is cached

- **Full stage entries** (`cache.paths`): declared outputs such as build directories, binaries, `node_modules`, toolchain homes and caches. A full hit restores those paths and skips the stage command.
- **Incremental entries** (`cache.incremental_paths`): compiler/build caches that remain useful after source edits. Restored before a cache-missed stage runs; the stage command still executes and refreshes them. Examples:
  - Node/web: `node_modules/.cache`, `.vite`, `.turbo`, `.parcel-cache`, `.astro`, `.svelte-kit`, `.nuxt`, `.angular/cache`, `tsconfig.tsbuildinfo`, Next.js `.next/cache`
  - Rust: `.lingopack/target` (Cargo target cache)
  - Go: `.lingopack/gocache`
  - Python: relocatable checked-hash `.pyc` cache under `.lingopack/pycache`
  - JVM: native compiler classes/out, Maven `.lingopack/m2`, Gradle `.lingopack/gradle` + `.gradle`, SBT ivy/boot/global/Coursier
  - .NET: NuGet cache and every project’s `obj` tree (solution projects discovered)
  - CMake/Meson: full stage cache only (build dirs contain absolute paths and are not restored as incremental state)
  - Swift: `.build` + SwiftPM cache; Zig: `.zig-cache` + global cache; Crystal: compiler cache
  - Elixir/Gleam/Haskell/Clojure/Racket/Nim/D/Fortran/Pascal: language-appropriate build/compiler caches
  - Hugo/Jekyll/static: Hugo cache and module cache / Jekyll cache
  - Bazel: opts out of stage caching (execroot absolute symlinks); Bazel action cache handles rebuilds
  - Dart/Flutter: full stage cache only; offline `pub get` regenerates path-dependent `.dart_tool`

Validation-only stages (syntax checks/no-op builds) cache their successful empty result so warm builds skip them. All-language coverage is audited by `tests/cache_matrix.py` (97/97 plans; 37 fixtures declaring incremental paths; 95/97 cacheable; Bazel and C Make intentionally opt out). Real source-edit incremental restoration is verified across 17 representative outputs by `tests/incremental_matrix.py`.

## Cache key inputs and invalidation

Every full stage key includes source-independent plan digest, stage IR, declared input digest, dependency-stage keys, target platform/architecture, policy version, toolchain fingerprint, provider versions, effective stage environment and keyed secret digest. Consequently:

- editing application source does **not** invalidate manifest-narrowed install stages;
- changing a lockfile rotates dependency-stage keys and therefore both build and incremental keys;
- changing any ordinary environment value rotates stage and incremental keys;
- changing/adding/removing a `LINGOPACK_SECRET_*` rotates the keyed secret digest and invalidates cached stages and images without exposing the secret;
- switching artifact format does not rotate stage keys; container image reuse additionally verifies full live image/base IDs.

### What `LINGOPACK_SECRET_*` means, and what changes a cache key

`LINGOPACK_SECRET_*` is a **host environment prefix**, not a wildcard over project variables and not an allowlist. Variables on the host whose names begin with `LINGOPACK_SECRET_` are injected into stages with the prefix stripped, and only a keyed HMAC-SHA256 digest of their names/values participates in stage, incremental and image-reuse keys. Raw secret names and values do not enter plans, logs, cache manifests or artifacts. The HMAC key comes from `LINGOPACK_SECRET_FINGERPRINT_KEY_HEX`/`LINGOPACK_SECRET_FINGERPRINT_KEY_FILE` when set, otherwise from the cache signing key (or an ephemeral key for cache-disabled builds).

No arbitrary project variable is guessed to be secret: every ordinary key/value in `--env`, `[build.environment]`, toolchain, plan, stage or per-command environment is hashed as-is into the effective environment. Changing an ordinary variable invalidates the stages whose effective environment includes it (and their dependent stages), while unrelated install stages with manifest-narrowed inputs and unchanged environment stay cached. Changing the name as well as the value changes the key; adding or removing a variable changes it too. Automatic runtime variables (`CI`, `TZ`, `LANG`, `LC_ALL`, reproducible `SOURCE_DATE_EPOCH` and the like) are included in the same effective environment digest.

Source snapshots exclude generated host directories that LingoPack rebuilds inside the isolated workspace: `.lingopack/target`, `.lingopack/out`, `node_modules`, `.next`, plus manifest-aware exclusions (`target` and `build` for Rust/Maven/Gradle; `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache` for Python). This prevents a host `target/` or dependency tree from dominating snapshot and digest time. Because the source tree digest changes when those directories were previously included, pre-upgrade cache keys for affected projects miss once and repopulate.

## Build-confirmation fast path

With `--build-confirmation`, a scan-only source pass runs first. When cache reuse is enabled and every stage key has a valid signed cache manifest, the executor marks all stages as hits without copying the source workspace or restoring any cache archives, then returns a build-success verdict. No artifact is claimed to be verified (`artifact_verified: false`). On a miss, normal snapshot, cache restore and stage execution run. Log event: `build_confirmation_fast_path`.

## Package stores by ecosystem

Providers declare package-store scopes where lockfiles/manifests pin the dependency graph: Node/npm/pnpm/Yarn, Bun, Deno, Python (pip/uv/poetry/pipenv), Cargo (registry/git), Go modules, JVM managers, NuGet, Composer, Bundler (Ruby/Jekyll), Hex, Gleam, pub, Shards, SwiftPM, Zig and Julia depot. By default LingoPack enables a tenant-scoped local download store at `<LINGOPACK_CACHE_DIR>/package-store`, so repeated builds and different projects reuse package downloads without configuration. Set `LINGOPACK_SHARED_PACKAGE_STORE_DIR=/path/to/store` for an operator-managed cross-project location, or set it to an empty string to disable package-store seeding/mirroring.

## Cache management

```bash
lingopack cache status --json
lingopack cache gc --max-size-mb 8192 --per-namespace-mb 1024
lingopack cache verify
lingopack cache repair
lingopack cache clean
```

Cache entries are verified for signatures, namespace binding, manifests, archive digests/sizes and safe symlinks before restoration. Corrupt entries are rejected/repaired; secrets found in cache paths prevent storage.

## Incremental build example across languages

Run the repository harness to see cold, warm and source-edit builds across languages:

```bash
python3 tests/incremental_matrix.py --binary target/release/lingopack
python3 tests/cache_matrix.py --binary target/release/lingopack
```

Current evidence (2026-12-30): native E2E 97/97; cache matrix 97/97 planned, 37 fixture plans with incremental paths, 95/97 cacheable; source-edit incremental matrix 17/17 languages (Nim, D, Fortran, Pascal, Clojure, Racket, Gleam, Python, Go, Rust, Java, Kotlin, Groovy, .NET, Crystal, Zig, Deno) restored an L1 incremental cache while rerunning the missed build stage; dependency workloads 26/26 with one expected native macOS .NET skip.
