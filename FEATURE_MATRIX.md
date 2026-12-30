# Feature matrix — LingoPack v0.0.1

| Capability | Status | Evidence / notes |
|------------|--------|------------------|
| Rust toolchain | 1.101.0 pinned | `rust-toolchain.toml` and workspace `rust-version = "1.101"` |
| Dependencies | Upgraded | toml 1.2, sha2 0.11, base64 0.23, walkdir 3.1, ureq 3.6; lockfile refreshed |
| Automatic detection + canonical BuildPlan IR | Implemented | 15 detector/provider/planner/IR tests; self-plan `lingopack plan ./` works |
| Native/table/generic providers (81 catalog records) | Implemented; 80 verified records (97 fixtures) | Only `tests/verified.json` records have real E2E evidence; remaining: CUDA (no GPU) |
| Custom builds + verified toolchain bundles | Implemented | custom-build fixture + unit tests |
| Verified Node.js/Go downloads | Live verified | Node 22.24.0, Go 1.27.5 installed with published SHA-256 |
| Policy engine (platform > org > project > repo) | Implemented | 8 policy tests; repo weakening rejected by harness |
| Hardened default + explicit networked profile | Implemented | 12/12 macOS adversarial checks |
| Docker container backend | Implemented, default Auto where daemon reachable | Docker smoke 5/5 on macOS: build in container, image export, load, run; CI Linux smoke |
| Docker language coverage | Implemented + matrix | `tests/docker_language_matrix.py`: 21/21 checks pass on 2026-12-30 — Node, Bun, Deno, Python, Rust (incl. dependency fixture), Go, Java, .NET/F#/VB.NET, Swift, Ruby, PHP, Elixir, Haskell, C, C++, Groovy, Perl, static nginx; every official-image language builds and CLI images run offline. Docker env preserves image PATH + plan caches (`CARGO_HOME`, `GOPATH`, `GOCACHE`, `NUGET_PACKAGES`, ...) |
| Docker image export (`--format docker`) | Implemented | Image-only by default (no output tree); `--output DIR` writes `image.tar` loadable with `docker load` plus metadata; archive cache keyed by artifact digest; runtime image non-root offline Corepack/pnpm tested |
| Daemon-only tagged image (`--format docker-daemon --docker-tag`) | Implemented | Image-only default with cached image reuse on all-stage cache hits; `--output DIR` writes artifact tree/metadata; Node/Python HTTP images run and respond on port 3000; static nginx runs read-only; standard and optimized pnpm images run offline as non-root with Corepack cache and writable HOME |
| Static site directory payload for S3/object storage | Implemented | `--format static-directory` leaves publishable payload under `out/artifact/`; `out/metadata/` stays local |
| macOS Seatbelt backend | Implemented | 97/97 E2E + 11/11 adversarial on macOS arm64 |
| Build-system adapters | Implemented and E2E-tested for 18 adapters | CMake, Meson, Autotools, Ninja, Make, Bazel, Please, SCons, Task, Just, Turborepo, Nx, Lerna, Lage, custom `build.sh`, plus Buck2, Pants and Rush (Rush uses `lingobuild` only when a repo declares that lock-free bulk command); Nix and Earthly remain blocked (no root-installable Nix on this host; Earthly rejected at plan time because it requires a container-runtime socket) — see `tests/adapter_blockers.py` |
| Bubblewrap backend | Implemented | Linux CI adversarial harness (deny-only network) |
| Rootless Podman OCI backend | Implemented, execution unverified | Compile/config tests; not executed |
| Firecracker microVM | Opt-in only, not operational | Config generator + fail-closed preflight; `--backend microvm`; never blocks default |
| Bare metal | Trusted-only, Unix only, operator authorization | Rejection tests; not used by default |
| Plan with network-requiring stages | Fixed | `lingopack plan` succeeds and prints network note; executor fails closed unless `--security-profile networked` |
| Cache isolation | Implemented | Tenant includes OS user identity; project hash includes canonical path; signed namespaces |
| Secrets redaction/exclusion | Implemented | Harness + unit tests |
| Environment inputs in stage cache keys | Implemented | All ordinary plan/toolchain/stage/command environment values hashed; no name-based secret heuristic; explicit `LINGOPACK_SECRET_*` omitted from plan/key; verified `--env MY_API_TOKEN` miss then warm same value hit and explicit secret does not change key |
| Incremental compiler caches | Implemented for Next.js `.next/cache` | Restored only on full stage miss, refreshed after success; never a stage hit or artifact; Next 16.4.6 fixture source-edit build compile 4.1 s → 1.6 s; unit test covers source edit |
| Base image freshness | Implemented | Current stable default images refreshed by upgrade tooling (Python 3.15, Java 27, .NET 11, Swift 6.4, PHP 8.6, Ubuntu 27.04, Node 24 policy cap); `--image-pull missing\|always\|never` / `LINGOPACK_IMAGE_PULL`; image ensured before cache key; `lingopack prewarm [--all]` |
| Read/write-set-aware DAG concurrency | Implemented | Disjoint declared write sets and explicit read conflicts checked per layer; undeclared writes keep conservative working-dir rule; unit tests |
| Image-only warm fast path | Implemented (all providers) | Signed manifest/namespace/archive-metadata preflight plus live Docker image/base ID verification reuses the image without cache extraction or stages; falls back on any miss/mismatch; Node CLI warm image build 10.2 s → 0.5 s |
| Automated upgrades | Implemented (manual workflow) | `scripts/upgrade.py` + `tools/upgrade-config.json` + generated `images.rs`; Rust stable, Cargo.lock, Docker Hub/MCR image tags, policy hold-backs, docs/changelog/report; `.github/workflows/upgrade.yml` runs Rust/Docker/language-matrix tests and publishes only after all pass |
| Build-time environment and resource controls | Implemented | Repeatable `--env KEY=VALUE`; `--cpu`/`--memory`/`--pids-limit`/`--disk` overrides clamped to policy caps (and preserved through auto-networked policy re-evaluation); `[build.environment]` applied to provider stages; Node stages derive `NODE_OPTIONS=--max-old-space-size=<25% of memory budget>` while preserving custom heap flags and `--env` overrides; under <=2 GiB, Next.js workers are capped via `CIRCLE_NODE_TOTAL=2` and Rayon/Turbopack parallelism via `RAYON_NUM_THREADS=1`/`TURBO_TASKS_AVAILABLE_PARALLELISM=1` (fresh rainbow-ui Next 16.4.6 still OOMs at 2 GiB; 4 GiB with 1024 MiB heap is the smallest verified budget, 1 GiB insufficient); deploy `--env` maps to `custom_envs`; unit tests + sandbox/Docker CLI smoke |
| Fast isolated build assembly | Implemented | Host `node_modules`/`.next` excluded from source snapshot and reinstalled explicitly; parallel copy/hash; cached directory creation; no per-file fsync; artifact checksums reuse snapshot hashes; SBOM reads lockfiles only; large cache entries use stored gzip blocks; pnpm long symlinks supported; fast npm/pnpm retry defaults (1–5s, concurrency 32); temp staging dirs excluded from source scans; macOS APFS `clonefile` copy-on-write fast path for artifact export and snapshot copies (safe byte-copy fallback), with artifact symlink escape regression test; image-only default for container formats with `--output` opt-in; stage cache keys independent of artifact format; per-stage declared-input fingerprints so source edits do not invalidate dependency install; cold builds record daemon image cache entries, reuse requires all-stage cache hits and matching image/base IDs; stable per-project Docker build context for incremental file sync; artifact archive cache keyed by tree digest |
| Artifact checksums, Ed25519 signature, SBOM (SPDX/CycloneDX), SLSA-aligned provenance | Implemented | Artifact tests + verify on 18 fixtures; provenance not formally certified |
| Reproducibility check | Implemented | Fresh-cache rebuild identical on custom-build in v0.0.1; unit tests cover comparison |
| Benchmark harness + charts | Implemented | Refreshed 2026-12-30: native 20-fixture × 3 cold/warm = 120/120; Docker image-only matrix 10 fixtures × standard/optimized × cold/warm = 112/112 samples (incl. Next.js 16.4.6, image size + fast-path tracking); Node cross-tool LingoPack/Railpack/Nixpacks; privacy-redacted reports + charts/CSV |
| Windows support | Implemented + CI | Cross-compiles, clippy clean for windows-msvc; `install.ps1`; Windows CI and release zip |
| Installers | Implemented | `install.sh` (macOS/Linux) + `install.ps1` (Windows x64), SHA-256 verified, ASCII banner |
| Network allowlists | Not implemented | Fails closed as Unsupported |
| Sigstore/cosign keyless signing | Implemented (optional `--cosign`) | Delegates to `cosign sign-blob` with ambient OIDC; bundle + `cosign.json` written; stub-binary flow verified; live Fulcio/Rekor requires OIDC identity |
| Cache quotas/GC/metrics | Implemented | `cache gc --max-size-mb/--per-namespace-mb`, LRU last-access eviction, `cache status --json`; unit + CLI tests |
| Build-time dependency advisory policy | Implemented | `--advisory-policy off|warn|fail` queries OSV against SBOM components; live warn/fail verified |
| Reproducibility fingerprints | Implemented | Build records/provenance include toolchain fingerprint; verify-reproducibility checks artifacts, toolchains and SBOM hashes |
| Init wizard / watch / doctor --fix | Implemented | `lingopack init`, `build --watch`, `doctor --fix`; CLI smoke tests on macOS |
| Packaging + automation | Added manifests/workflows | Homebrew/winget/nix/deb/rpm manifests, language-matrix/benchmark/packaging/semantic-release workflows |
| Shared/remote-mounted L2 cache | Implemented (filesystem) | `LINGOPACK_SHARED_CACHE_DIR`: signed, tenant-namespaced shared directory read on L1 miss, promoted to L1, written on cold builds; object-store/HTTP replication and remote execution not implemented |
| Cross-project shared package-manager download store | Not implemented | Base-image prewarming and per-project stage L2 exist; sharing package tarballs/stores across projects needs a separate trust and namespace design |
| BuildKit compatibility backend | Not implemented | Docker backend uses docker CLI; Railpack/Nixpacks use BuildKit/Docker as competitors |
| Authenticated worker orchestration server | Not implemented | Adapter CLI/library only |
| Full 81-language E2E coverage | **80/81 records verified** | 97 fixtures / 80 records verified on macOS arm64; remaining: CUDA (GPU unavailable); see language report |

See [README](README.md), [reports](reports/), and [ROADMAP](ROADMAP.md).
