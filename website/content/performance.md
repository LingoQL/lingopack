# Cold-build performance

Cold builds are dominated by dependency downloads, compilation, typechecking, and image export. LingoPack applies safe, language-appropriate speedups to every provider family, while letting build confirmation stop before export when only a build-success verdict is needed.

All providers share the same foundation:

- **Host-aware CPU budget:** the default resource envelope uses available CPU cores, capped at 8, and Docker/OCI clamp the container CPU limit to the actual host count so builds never fail by requesting more CPUs than the host has.
- **Parallel-safe stage execution:** independent stages run concurrently when their declared read/write scopes permit it, while each stage gets language-appropriate parallelism settings.
- **Cache-first cold starts:** content-addressed stage caches, package-download stores, incremental compiler/build caches, and `lingopack prewarm` reduce repeated work on distributed workers.

## Rust and Cargo

Large Rust workspaces are CPU-bound during release compilation. LingoPack's Rust provider applies:

- **Host-aware CPU envelope (up to 8 cores):** Cargo can use the whole Docker VM or available host CPUs without requesting more CPUs than Docker allows. Override with `--cpu` or `[resources] cpu`.
- **Fast release profile:**
  - `CARGO_INCREMENTAL=0` — release incremental data adds compile and cache-save overhead and is not reused across fresh temporary workspaces.
  - `CARGO_PROFILE_RELEASE_OPT_LEVEL=2` — optimized, meaningfully faster compilation than opt-level 3.
  - `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256` — more parallel codegen units.
  - `CARGO_PROFILE_RELEASE_DEBUG=false` — omits debug information.
  - `CARGO_PROFILE_RELEASE_LTO=off` — avoids expensive link-time optimization during cold builds.
  - `CARGO_PROFILE_RELEASE_STRIP=symbols` — retained for smaller deploy artifacts and cache writes.
  - All six are defaults and can be overridden with `--env` or `[build.environment]`; for example, set `CARGO_PROFILE_RELEASE_OPT_LEVEL=3` and `CARGO_PROFILE_RELEASE_LTO=thin` when maximum runtime optimization matters more than compile speed.
- **Targeted workspace builds:** when workspace binaries map to packages, LingoPack runs `cargo build --release --locked --package <pkg> --bin <bin>` instead of `--workspace`, avoiding unrelated workspace members.
- **Smaller cache writes:** disabling incremental compilation significantly reduces the target tree stored to L1/L2 and the time spent scanning and packaging it.
- **Build confirmation:** skips artifact/image export and runtime base pulls; on a fully warm cache it takes a scan-only fast path with no source workspace copy or cache archive extraction (about 1 s in the measured Next.js and Rust projects below).

Tune further per project:

```toml
[build.environment]
CARGO_PROFILE_RELEASE_OPT_LEVEL = "1"   # faster compile, slower runtime; use "3" for max runtime
CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "512"
CARGO_BUILD_JOBS = "8"
```

Or use `--build-confirmation`, `--cpu 8`, or warm caches via `lingopack prewarm --layers`.

## Node.js, Next.js, npm, pnpm, Yarn, Bun, and Deno

- **Host-aware CPU budget (up to 8 cores)** lets Turbopack/Next workers and Node builds use available cores; the Node heap ceiling is derived from the memory budget (`NODE_OPTIONS=--max-old-space-size=<25%>`).
- **Lifecycle-safe installs:** dependency install stages set `HUSKY=0` so `prepare` git-hook scripts (which expect a git checkout) do not abort builds running from a source snapshot; `CI=true` is already set.
- **Node worker caps for tight memory:** `CIRCLE_NODE_TOTAL` is derived from the CPU budget (capped at 2 workers under <=2 GiB memory); under <=2 GiB, `RAYON_NUM_THREADS=1` and `TURBO_TASKS_AVAILABLE_PARALLELISM=1` prevent worker fan-out from exhausting memory. Explicit `--env` or `[build.environment]` values win.
- **Fresh registry settings:** npm and pnpm install stages default to five retries with a 1–5 second backoff, network concurrency 32, and npm `maxsockets=32`; override `npm_config_*` / `pnpm_config_*` via `[build.environment]` or `--env`.
- **Package-manager provisioning is separate and cached:** pnpm and Yarn install into `.lingopack/home/node-pm` in a stage with empty source inputs, so source edits do not reinstall managers. Dependency installs are manifest-narrowed and use lockfile/package-store caches.
- **Incremental framework caches** (`.next/cache`, `.angular/cache`, `tsconfig.tsbuildinfo`, `.turbo`, Vite/Parcel/Astro/SvelteKit/Nuxt caches, and more) make source-edit rebuilds much faster.
- **Build confirmation** skips image export and runtime slim-base pulls; use it for compile checks where no artifact is needed.
- **Package download store:** a tenant-scoped local store at `<LINGOPACK_CACHE_DIR>/package-store` is enabled by default to reuse npm/pnpm/Yarn/Bun/Deno and other declared package downloads across projects and rebuilds. Point `LINGOPACK_SHARED_PACKAGE_STORE_DIR` at an operator-managed path to relocate it, or set it to an empty string to opt out.
- **Prewarm builder layers:** `lingopack prewarm . --layers` captures built install stages as signed Docker layer images for cold-cache workers.

## Python

- **Relocatable bytecode cache:** Python sources are checked and byte-compiled with checked-hash headers under `.lingopack/pycache`, so validated bytecode can be restored across source edits and fresh workspaces.
- **Download caches:** pip and uv use tenant-isolated download caches declared as package stores when requirements or lockfiles pin dependencies; `uv` also provides parallel package operations.
- **Dependency extraction is skipped when cached:** pip/uv install stages are manifest-narrowed so source edits do not reinstall dependencies.

## Go

- **Native parallelism:** `go build` uses Go's default CPU parallelism under the host-aware CPU envelope; set `GOMAXPROCS` in `[build.environment]` or `--env` to cap it.
- **Persistent compiler/module caches:** `GOCACHE` is restored as an incremental cache, and `GOMODCACHE` is a cache/package store for locked projects.
- **Trimmed, stripped binaries:** Go builds run with `-trimpath`, `-buildvcs=false`, and `-ldflags=-s -w -buildid=`. CGo now follows the toolchain default (official Go builder images ship a C compiler), so CGo-dependent applications such as `mattn/go-sqlite3` build and run correctly; operators that want portable `CGO_ENABLED=0` binaries can set `--env CGO_ENABLED=0` explicitly.

## C, C++, Objective-C, CMake, Meson, Ninja, Make, Autotools, and SCons

- **CMake:** configures with `-DCMAKE_BUILD_TYPE=Release` and compiles with `cmake --build ... --parallel`.
- **Meson and Ninja:** compile in parallel by default using the available CPU count; Ninja restores `.ninja_log` and `.ninja_deps` as incremental caches.
- **GNU Make, Autotools, and SCons:** run with `-j $(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)` instead of single-threaded defaults. Autotools caches its staged install prefix; SCons restores `.sconsign.dblite`.
- **CMake/Meson stage caching:** full stage caches make unchanged builds instant, but their build directories are not restored as incremental state across fresh workspaces because CMakeCache and similar files contain absolute paths.

## JVM: Java, Kotlin, Scala, Groovy, Maven, Gradle, SBT, and Ant

- **Maven:** runs `-B -T 1C -DskipTests package` to build modules across all available cores; local repository and compiler caches are restored incrementally.
- **Gradle:** runs `build -x test --no-daemon --parallel`, with Gradle dependency and build caches restored incrementally.
- **SBT:** compiles with `-batch compile` and declares Ivy, Coursier, SBT boot, and local SBT caches as incremental state. Ant runs its default build target with JVM compiler caches restored; pass Ant concurrency flags in `[build.environment]` if the build file is thread-safe.

## .NET: C#, F#, and VB.NET

- **Release publish:** `dotnet publish -c Release -o .lingopack/out --nologo` restores the NuGet package cache and every project's `obj` tree as incremental paths, including solution workspaces.
- **Less noise and fewer checks:** `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `DOTNET_NOLOGO=1`, and `NuGetAudit=false` are stage defaults; override them with `[build.environment]` or `--env`.
- **MSBuild parallelism** follows the installed .NET SDK defaults; the runnable build is dominated by restore and compilation, which are both backed by the incremental NuGet and `obj` caches above. Pass MSBuild tuning properties through `[build.environment]` or `--env` when your project needs custom concurrency.

## Ruby, Rails, Rack, and Jekyll

- **Bundler:** installs gems in parallel with `BUNDLE_JOBS=4`, using workspace-isolated `BUNDLE_PATH` and `BUNDLE_USER_CACHE` plus a shared package-store declaration.
- **Static sites:** Jekyll uses the same Bundler parallelism and cache settings with `BUNDLE_FROZEN=true`.

## PHP and Composer

- **Composer:** installs production dependencies with `--prefer-dist --no-dev --no-progress --no-interaction --optimize-autoloader`; its download cache is a declared package store.
- **Parallel linting:** the build stage lints PHP files concurrently with `xargs -0 -n1 -P <available CPUs> php -l`, replacing serial per-file linting.

## Dart, Flutter, Swift, Zig, and Crystal

- **Dart/Flutter:** resolved pub packages are cached and the build regenerates `.dart_tool` with an offline `pub get`; Flutter web adds `--no-pub` so it does not run a second resolution, then builds in release mode.
- **SwiftPM:** builds in release mode with SwiftPM's native parallel jobs and restores `.build` plus SwiftPM cache/config/security caches incrementally.
- **Zig:** builds with `-Doptimize=ReleaseSafe` or `build-exe -O ReleaseSafe` using Zig's default parallel compilation, and restores local/global compiler caches.
- **Crystal:** builds in release/production mode and restores `CRYSTAL_CACHE_DIR` as an incremental cache.

## Elixir, Gleam, Haskell, and table compilers

- **Elixir/Mix:** builds `MIX_ENV=prod` with Mix/Hex caches inside the workspace; Mix compiles applications in parallel.
- **Gleam:** uses its native compiler parallelism and caches `build/packages` as a package store.
- **Haskell/Cabal:** runs `cabal build all -j` to compile packages in parallel and restores `dist-newstyle`; Stack builds restore `.stack-work`.
- **Single-file compiler providers** (Nim, D, Fortran, Pascal, COBOL, OCaml, Ada, Julia, R, Lua, Perl, PowerShell, Clojure, Racket, Solidity, Verilog, CUDA, and similar): LingoPack runs them with release optimization flags where the compiler supports them (`-O2`/`-O3`, `--release`, `-d:release`, and similar), declares incremental caches where available, and uses the host CPU envelope for tools that can use it. Compilers that are inherently single-threaded still benefit from caching and faster release flags rather than artificial parallelism.

## Build-system and monorepo orchestrators

- **Turborepo, Nx, Lerna, Lage, Rush, Bazel, Buck2, Pants, Please, Task, Just, Nix, and custom `build.sh`:** LingoPack preserves each tool's scheduler and lets it use the available CPU budget; set tool-specific concurrency variables in `[build.environment]` or `--env` when you need tighter control.
- **Turborepo/Nx/Lerna/Lage:** orchestrator manifests take precedence over generic language detection, and dependency stages remain separately cacheable.

## Cache-first workflow for workers

1. Install LingoPack and run `lingopack doctor --security`.
2. Prewarm base images: `lingopack prewarm --all` or `lingopack prewarm PATH`.
3. Optional: enable shared filesystem L2 (`LINGOPACK_SHARED_CACHE_DIR`) or signed HTTP L2 (`LINGOPACK_REMOTE_CACHE_URL`). Package-download reuse is on by default under the local cache root; use `LINGOPACK_SHARED_PACKAGE_STORE_DIR` to relocate it or an empty value to opt out.
4. For project-specific prebuilt builder layers: `lingopack prewarm PATH --layers` on a worker that builds the project; cold workers restore these as builder hits.
5. Use `--build-confirmation` for pre-deploy build checks; keep normal export for actual deploys.

## Measured context

### Warm confirmation and source snapshot costs

Measurements on an 8-logical-CPU Apple Silicon macOS arm64 host with Docker Desktop linux/arm64:

| Workload | Before | After |
|---|---:|---:|
| Next.js site, cold `--build-confirmation` | ~327 s | ~327 s (full install/compile/typecheck/static generation; confirmation never skipped these) |
| Next.js site, warm `--build-confirmation` | ~9 s (restore/extract ~1.18 GB stage caches) | ~1.0 s engine (`973–1,100 ms`) and ~1.0–1.2 s wall (`build_confirmation_fast_path`; no source workspace copy or archive extraction) |
| Rust workspace project, plan/snapshot inputs | ~6,578 files / ~3.8 GB, dominated by a ~2.5 GB host `target/` and copied into the snapshot | ~1,038 files / ~585 MB after manifest-aware snapshot excludes; release `plan` ~0.6 s; warm confirmation after cache repopulation takes the same ~1 s fast path |

The cold Next.js time is real work, not confirmation overhead: the recorded breakdown was about 87 s dependency installation, 120 s Next compile, 71 s TypeScript checking and 17 s static generation. Cold times are network- and CPU-bound and vary by machine. Warm times depend on cache hits; the first warm build after upgrading snapshot exclusions for a project that previously included host `target/` repopulates its cache once.

On the benchmark host (Apple Silicon macOS arm64, 8 logical CPUs, Docker Desktop linux/arm64 VM), LingoPack Docker image-only warm builds of the zero-dependency Node fixture run around 0.3 s versus 1.57 s cold. Real seven-ecosystem dependency workloads and cold/warm evidence are committed in `reports/dependency-workload-evidence.json`. Full details and methodology are in [Benchmarks & evidence](benchmarks.html). First-run network downloads remain a floor for cold builds; caching, shared package stores, and prewarming remove repeated download and compile work.
