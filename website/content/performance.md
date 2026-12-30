# Cold-build performance

Cold builds are dominated by dependency downloads, compilation, typechecking and image export. LingoPack applies safe, language-appropriate reductions and lets build confirmation stop before export.

## Rust: the 16-minute cold build

Large Rust workspaces (for example rainbow with ~600 crates and AWS/rav1e/sqlx/image dependencies) are CPU-bound during `cargo build --release`. LingoPack’s Rust provider now applies:

- **Available-CPU default envelope, up to 8 cores** (for example 8 on an 8-core worker, 4 on a 4-core CI runner; platform cap is 8) so Cargo can use the whole Docker VM/available host CPUs without requesting more CPUs than Docker allows. Override with `--cpu` or `[resources] cpu`.
- **Fast release profile**:
  - `CARGO_INCREMENTAL=0` — release incremental data adds compile and cache-save overhead and is not reused across fresh temporary workspaces
  - `CARGO_PROFILE_RELEASE_OPT_LEVEL=2` — still optimized, meaningfully faster compilation than opt-level 3
  - `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256` — more parallel codegen; `CARGO_PROFILE_RELEASE_DEBUG=false`, `CARGO_PROFILE_RELEASE_LTO=off`
  - `CARGO_PROFILE_RELEASE_STRIP=symbols` retained for smaller deploy artifacts
  - Values are defaults and can be overridden with `--env` / `[build.environment]` (for example `CARGO_PROFILE_RELEASE_OPT_LEVEL=3` for maximum runtime optimization).
- **Targeted workspace builds**: when workspace binaries map to packages, LingoPack runs `cargo build --release --locked --package <pkg> --bin <bin>` instead of `--workspace`, avoiding unrelated workspace members.
- **Smaller cache writes**: disabling incremental significantly reduces the target tree stored to L1/L2 and the time spent scanning/packaging it.
- **Build confirmation**: skips artifact/image export and runtime base pulls when only a build check is needed.

Tune further per project:

```toml
[build.environment]
CARGO_PROFILE_RELEASE_OPT_LEVEL = "1"   # faster compile, slower runtime; use "3" for max runtime
CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "512"
CARGO_BUILD_JOBS = "8"
```

Or use `--build-confirmation` / `--cpu 8` / warm caches via `lingopack prewarm --layers`.

## Node.js / Next.js / Bun / Deno

- **Available-CPU default (up to 8)** lets Turbopack/Next workers and Node builds use available cores; Node heap sizing derives from memory budget.
- **Package-manager provisioning is separate and cached**: pnpm/Yarn install into `.lingopack/home/node-pm` in a stage with empty source inputs, so source edits do not reinstall managers. Install stage is manifest-narrowed and uses lockfile/package store caches.
- **Incremental framework caches** (`.next/cache`, `.angular/cache`, `tsconfig.tsbuildinfo`, `.turbo`, Vite/Parcel/Astro/SvelteKit/Nuxt caches) make source-edit rebuilds much faster.
- **Build confirmation** skips image export and runtime slim-base pulls; use it for compile checks where no artifact is needed.
- **Shared package download store**: point `LINGOPACK_SHARED_PACKAGE_STORE_DIR` at a persistent path to reuse npm/pnpm/Yarn/Bun/Deno downloads across projects and rebuilds.
- **Prewarm builder layers**: `lingopack prewarm . --layers` captures built install stages as signed Docker layer images for cold-cache workers.

## Other languages

- **Available CPU default (up to 8)** benefits Go/Cargo/CMake/Meson/Ninja/Gradle/etc. automatically.
- **GNU Make, Autotools and SCons** now run parallel jobs via `-j $(nproc || getconf _NPROCESSORS_ONLN)`.
- **Maven** adds `-T 1C`; **Gradle** adds `--parallel`; **Bundler** installs with `BUNDLE_JOBS=4`.
- **JVM/Swift/Zig/Go/CMake/Meson/Ninja** build tools generally parallelize by default; with 8 CPUs allocated they use the larger envelope.
- **Python** uses checked-hash bytecode incremental cache and pip/uv download caches; **Go** reuses `GOCACHE` and module cache; **.NET** reuses NuGet and every project’s `obj`; **SwiftPM/Zig/Crystal/Deno** reuse their compiler/download caches.
- **CMake/Meson** avoid restoring path-dependent build directories that could corrupt relocated builds; full stage caching still makes unchanged builds instant.

## Cache-first workflow for workers

1. Install LingoPack and run `lingopack doctor --security`.
2. Prewarm base images: `lingopack prewarm --all` or `lingopack prewarm PATH`.
3. Optional: enable shared filesystem L2 (`LINGOPACK_SHARED_CACHE_DIR`) or signed HTTP L2 (`LINGOPACK_REMOTE_CACHE_URL`), and `LINGOPACK_SHARED_PACKAGE_STORE_DIR`.
4. For project-specific prebuilt builder layers: `lingopack prewarm PATH --layers` on a worker that builds the project; cold workers restore these as builder hits.
5. Use `--build-confirmation` for delegated pre-deploy build checks; keep normal export for actual deploys.

## Measured context

On the benchmark host (Apple Silicon macOS arm64, 8 logical CPUs, Docker Desktop linux/arm64 VM), LingoPack Docker image-only warm builds of the zero-dependency Node fixture run around 0.3 s vs 1.57 s cold; real 7-ecosystem dependency workloads cold/warm evidence is committed in `reports/dependency-workload-evidence.json`. Full details and methodology are in [Benchmarks & evidence](benchmarks.html). First-run network downloads remain a floor for cold builds; caching, shared package stores and prewarming remove repeated download/compile work.
