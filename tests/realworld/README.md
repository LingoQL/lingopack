# Real-world compatibility and reproducibility corpus

`tests/realworld/` is a reproducible compatibility programme for LingoPack on **real public
applications** (not synthetic language fixtures). It contains:

- `manifest.json` - 21 curated public OSS applications, **one per category**, each pinned to a
  full 40-character commit SHA, with app subpath, language/framework, package manager, build
  hint, runtime command/health hint, network needs, external-service prerequisites, known
  blockers, and deterministic source/dependency edit targets.
- `run_corpus.py` - depth-one harness that clones a pinned commit, runs cold and warm builds,
  source-only and dependency/lockfile edits, `lingopack verify`, local
  `verify-reproducibility`, a Docker image build/load/run/health check, an offline
  (`docker run --network none`) runtime probe, and a two-worker `verify-reproducibility
  --coordinator` check; it writes a sanitized JSON report.
- `smoke/manifest.json` + `fixtures/smoke-node/` - deterministic, zero-network Node HTTP
  fixture and self-test that exercises every harness phase.
- `reports/` - evidence produced by actual runs (see "Execution status" below).

> **Curated is not tested.** Every row in `manifest.json` is a curated candidate. Only rows
> with a recorded report in `reports/` (and the smoke self-test) have actually been executed.
> At the time of writing, **no real-world corpus case has been run end-to-end**; only the
> bundled smoke self-test was executed. See "Execution status" and the JSON report for exact
> evidence and failures. Do not describe the whole corpus as passing.

## Categories and curated applications

One entry per requested category; all repositories are public. Licences are as declared by the
repository at the pinned commit (see `license` in the manifest and the repo's own LICENSE).

| Category | Case id | Repository | Commit | Licence |
|---|---|---|---|---|
| Next.js | `nextjs-saas-starter` | `nextjs/saas-starter` | `6e33e58b1e55` | MIT |
| Nuxt | `nuxt-movies` | `nuxt/movies` | `e4653339df48` | MIT |
| SvelteKit | `sveltejs-realworld` | `sveltejs/realworld` | `df796708040f` | MIT |
| Remix | `remix-indie-stack` | `remix-run/indie-stack` | `56abb93bf81f` | MIT |
| NestJS | `nestjs-realworld-mikroorm` | `mikro-orm/nestjs-realworld-example-app` | `f6dcc383eb92` | MIT |
| Fastify | `fastify-realworld` | `avanelli/fastify-realworld-example-app` | `bdb8ce4e1309` | MIT |
| Express | `express-realworld` | `gothinkster/node-express-realworld-example-app` | `30b68e1e8814` | MIT (package.json only; no LICENSE file) |
| Hono | `hono-realworld-drizzle` | `illright/realworld-hono-drizzle` | `8b1d252515ca` | ISC |
| Django | `django-djangoproject` | `django/djangoproject.com` | `c3b014683d67` | BSD-3-Clause |
| FastAPI | `fastapi-realworld` | `nsidnev/fastapi-realworld-example-app` | `029eb7781c60` | MIT |
| Flask | `flask-microblog` | `miguelgrinberg/microblog` | `a975ef648643` | MIT |
| Rails | `rails-rubygems` | `rubygems/rubygems.org` | `d574e6c5c79d` | MIT |
| Laravel | `laravel-bookstack` | `BookStackApp/BookStack` | `173fd868bc41` | MIT |
| Symfony | `symfony-demo` | `symfony/demo` | `2057831c670e` | MIT |
| Spring Boot | `spring-petclinic` | `spring-projects/spring-petclinic` | `3be767b4d6eb` | Apache-2.0 |
| Quarkus | `quarkus-super-heroes-rest-villains` | `quarkusio/quarkus-super-heroes` (`rest-villains/`) | `2c653a50944e` | Apache-2.0 |
| Micronaut | `micronaut-realworld` | `alexey-lapin/realworld-backend-micronaut` | `7687abbea9be` | MIT |
| Go service | `go-gin-realworld` | `realworld-apps/golang-gin-realworld-example-app` | `de2be2ab8832` | MIT |
| Rust web service | `kellnr` | `kellnr/kellnr` | `244513821ada` | MIT OR Apache-2.0 |
| Multi-app monorepo | `t3-turbo-monorepo` | `t3-oss/create-t3-turbo` | `8f945b7bb3bf` | MIT |
| Native deps / system packages | `audiobookshelf-native` | `audiobookshelf/audiobookshelf` | `c4ad87dea88c` | GPL-3.0 |

All SHAs were captured on 2026-12-30 from the default branch (`ref` in the manifest) and are
verified after clone: the harness fails the case if `git rev-parse HEAD` differs from the
pinned `commit`. No branch names are trusted for reproducibility. The per-case `notes`,
`blockers`, `build.requires_env`, `runtime.requires_services`, `network` and `system_packages`
fields record expected prerequisites, including likely blockers (for example Django's exact
`requires-python ==3.12.*`, SvelteKit's adapter-vercel output, or Go's CGO sqlite3 build).

## Requirements

- Python 3.9+ (standard library only) and `git`.
- A LingoPack binary: default `target/release/lingopack` from this repository, or `--binary`.
- Docker with a working daemon for the Docker image, health, offline runtime and (by default)
  the build backend. Without Docker those phases are recorded as skipped; the case is then
  `partial`, never `passed`.
- Outbound network for real cases (GitHub clone, package registries). The smoke manifest sets
  `needs_network: false` and needs no registry access (it uses a vendored `file:` dependency).
- The harness does **not** provision databases, caches, API keys or other external services.
  Cases that declare `runtime.requires_services` still get build/verify/cache checks, but their
  runtime and offline phases are recorded as skipped with the service list as the reason.

## Commands

```bash
# List the curated cases (no execution)
python3 tests/realworld/run_corpus.py --list

# Deterministic bundled self-test (Docker + coordinator required for full coverage)
python3 tests/realworld/run_corpus.py --smoke --binary target/release/lingopack \
  --json /tmp/lingopack-realworld-smoke.json

# A single curated case
python3 tests/realworld/run_corpus.py --case fastify-realworld \
  --binary target/release/lingopack --json /tmp/fastify.json

# Selection: --case (repeatable), --filter REGEX (id/category/repo/language/framework), --limit N
python3 tests/realworld/run_corpus.py --filter '^(Next.js|Nuxt)$' --limit 2

# Custom manifest / workdir; skip expensive phases while iterating
python3 tests/realworld/run_corpus.py --manifest tests/realworld/manifest.json \
  --workdir /tmp/lp-realworld --no-docker --no-coordinator --case go-gin-realworld
```

Important flags: `--manifest`, `--case`, `--filter`, `--binary` (default
`target/release/lingopack`), `--workdir` (default `$TMPDIR/lingopack-realworld-corpus`, or
`$LINGOPACK_REALWORLD_WORKDIR`), `--limit`, `--json [PATH]` (no PATH or `-` writes JSON to
stdout; a PATH writes it there; a copy of the sanitized report is always written to
`<workdir>/runs/<run_id>/report.json`), `--smoke`/`--self-test`, `--refresh`, `--backend`, 
`--timeout`, `--coordinator-timeout`, `--no-docker`, `--no-coordinator`, `--no-network-check`,
`--strict`, `--list`.

Exit codes: `0` when no selected case failed (corpus mode; `--strict` additionally fails on
`partial`/`skipped`); `1` when any case failed (or the smoke self-test failed); `2` for usage,
manifest, binary or git errors. In `--smoke` mode the exit code is based only on the
self-test assertions; the raw compatibility results (including any reproducibility result)
are still recorded honestly in the report.

## What one case does

1. **Preflight + checkout** - network probe (unless `needs_network: false`), then
   `git init` + `git fetch --depth 1 origin <commit>` + `git checkout --detach`. The harness
   falls back to fetching `ref` and (last resort) unshallowing. It verifies `HEAD == commit`
   and reuses a clean checkout only when it already matches the pinned commit (`--refresh`
   discards it). All checkouts live under `<workdir>/checkouts/<case-id>`; nothing outside the
   harness workdir is modified.
2. **Cold build** - isolated cache/state/signing key per case, `lingopack build <app> --output
   <cold-out> --json --progress none`, timed; records `build_id`, artifact/plan digests,
   backend, security profile/network mode, per-stage cache state and cache counts.
3. **Artifact verify** - `lingopack verify <cold-out> --json`; records checksum/signature/
   provenance booleans and file count.
4. **Warm build** - same command/cache, new output dir; records cache hits/misses, timing and
   whether the artifact digest matches cold.
5. **Local reproducibility** - `lingopack verify-reproducibility <cold-build-id> --json`;
   records verbatim `reproducible`, `identical`, `toolchains_match`, `sboms_match`,
   `source_digest_verified`, `differing_files`, both digests and the rebuild id. (Exit code 1
   with `identical: true` and `sboms_match: false` is recorded as a failed reproducibility
   check, not silently converted to a pass.)
6. **Docker image** - `lingopack build ... --format docker --backend docker --docker-tag
   lingopack-realworld/<id>:<sha12> --output <docker-out>`; `docker load -i image.tar`; then
   `docker run -d -p 127.0.0.1:<free>:<port>` (env from `runtime.env`, `PORT` mapped) and
   HTTP health-polling at `runtime.health.path` until `timeout_seconds`. Container logs are
   captured and the container is always removed. Skipped when Docker is unavailable, the
   backend override is not Docker-compatible, or the manifest declares
   `runtime.requires_services`/`runtime.skip_reason`.
7. **Offline runtime** - only after online health passes: a second container with
   `--network none`; a probe is executed **inside** the container (loopback only) via
   `docker exec`. Node and Python probes are generated automatically; other ecosystems need
   `runtime.offline_probe` in the manifest (Symfony does; others without probes are recorded
   as skipped). The Node/Python probes check the expected status and optional body substring.
8. **Cross-worker reproducibility** - starts a loopback `lingopack coordinator serve` and
   two `lingopack coordinator worker` processes with separate cache/state dirs, waits for
   registration, then runs `lingopack verify-reproducibility <cold-build-id> --coordinator
   <url> ... --json` pinned to the two workers. It records worker digests, `identical`,
   `plan_identical`, `reproducible`, per-worker cache/stage state (fetched from `/jobs`) and
   whether both worker digests equal the cold digest. The harness probes `--help` to support
   both the current positional-workers CLI and the older `--workers` flag, and prefers
   HMAC-token auth (tokens passed via environment, never written to reports) with a
   loopback-only `--insecure-dev` fallback. **This is two workers on one host, not two
   machines**; it validates the coordinator path and atomicity of digests, not cross-host
   toolchain equivalence.
9. **Source-only edit** - appends the manifest's comment to one source file (no behavioural
   change), rebuilds with the same cache, records per-stage cache transitions vs warm and
   whether the artifact digest changed, restores the file with `git checkout -- <file>`, and
   checks the tree is clean.
10. **Dependency/lockfile edit** - same for a deterministic comment/whitespace edit (or an
    XML comment before `</project>`) that does not change any version; records cache
    transitions (e.g. install miss), digest and restore. Formats where comments are unsafe
    (`package-lock.json`, `composer.lock`, `Gemfile.lock`) get a whitespace-only append; the
    manifest states the exact edit per case.
11. **Final tree** - verifies `HEAD == commit` and `git status --porcelain` is empty after
    both restores. Failures/skips are recorded per phase; a case with no failures but at
    least one skipped phase is `partial`; a preflight-skipped case is `skipped`.

Case statuses: `passed` (all phases passed), `partial` (no failures, some phases skipped),
`failed` (any attempted phase failed), `skipped` (never attempted, e.g. network preflight).
The smoke manifest adds a `self_test` block with named assertions and a pass/fail verdict for
the harness logic itself; it does not hide raw phase results.

## Report

The JSON report is schema_version 1 and includes: `mode`, `run_id`, `generated_at`,
`manifest_sha256`, sanitized binary label + version, platform, host probes (Docker version,
network/git availability), selection, `summary` counts, and per-case `checks`, `failures`,
`skips`, `digests`, `timings_ms`, plus `status`/`skip_reason`. Each check carries its
`status`, timing, exit codes, digests, cache hits/misses, per-stage cache map
(`stage_cache`), relevant stderr/stdout tails (truncated), and errors. `--json -` prints only
the report on stdout; human progress goes to stderr. A copy is always saved under
`<workdir>/runs/<run_id>/report.json`.

**Sanitization:** before writing, known paths (workdir, repo root, home, binary) are replaced
with `<workdir>`, `<repo>`, `<home>`, `<binary>`; `/Users/<name>` / `/home/<name>` forms are
replaced with `~`; then any leftover known-path occurrences are hard-replaced. Secrets
(coordinator HMAC secret/tokens) are generated in memory and never put in reports. The
manifest contains only public repository URLs and pinned SHAs.

## Smoke self-test

`--smoke` uses `smoke/manifest.json` and `fixtures/smoke-node/`: a zero-dependency Node HTTP
server plus a vendored local `file:` package (`local-greeter`), so `npm ci` succeeds with no
registry. On first use the harness materializes a local git repository at
`<workdir>/smoke/origin` with fixed author/committer/date (`2026-01-01T00:00:00Z`), producing
the deterministic commit `a57e6fbe2b69042113d9b172d17375f833c8d1c6`; the pin is verified. The
smoke manifest then runs the exact same phases as a corpus case with health `/health`,
expected status 200, and expected body `"status":"ok"`. Self-test assertions cover checkout
pin verification, cold/warm builds and cache hits, artifact verification, payload-digest
reproducibility, source-edit build stage invalidation (install preserved), dependency-edit
install invalidation, Docker image load/health, offline `--network none` probe, two-worker
coordinator reproducibility, and clean final tree. It needs Docker and the coordinator
subcommands; the smoke manifest does not need outbound network.

SBOM reproducibility comparison normalizes volatile envelope fields (`documentNamespace`,
`serialNumber`, `creationInfo.created`, `metadata.timestamp`) while comparing the semantic
dependency inventory, so independent builds of identical lockfiles match even with different
build IDs/timestamps; a changed component still fails `sboms_match`. The harness continues to
record the CLI's reproducibility fields verbatim and never fudges failures.

## Limitations / non-claims

- The 21 curated apps are **not** a claim of compatibility. Running the whole corpus needs a
  long time, large downloads and, for many cases, databases/credentials that this harness does
  not provision. Expect real failures: they are the point of the corpus. Runtime checks are
  skipped for cases whose `runtime.requires_services` is non-empty or which declare a
  `runtime.skip_reason`; those cases can at best reach `partial`.
- No database, queue, cache, API key or OAuth credential is provisioned. Builds that need
  those at build time may fail; that is recorded as a failure with the raw error, not hidden.
- Docker backend and Docker image checks depend on a working Docker daemon and local image
  pulls. Cross-worker checks use two worker processes on **one host** sharing the same source
  path; they are not cross-machine tests. The coordinator listens on loopback only; auth
  tokens use an ephemeral in-memory secret. TLS/mTLS coordinator setups are out of scope.
- The harness uses the CLI's own `verify-reproducibility` (local fresh-cache rebuild and
  coordinator path) and `verify`; it does not independently re-implement artifact signature or
  SBOM verification. See LingoPack docs for those guarantees.
- Rebuilds with network can pull newer dependency artifacts if the lockfile does not pin a
  transitive source; lockfile pins are used where the repo has one. Some repos have no lockfile
  (Remix Indie Stack) and the manifest says so.
- The pinned SHAs are snapshots (2026-12-30), not an automatic update channel. Updating a pin
  means editing `commit`/`ref` and re-running; expected blockers may change.
- `--smoke` runs on Node 26/24 Docker images provided by LingoPack; the fixture only uses
  standard library HTTP and a local package. It is intentionally tiny and is not a substitute
  for real apps.
- `--json` reports are sanitized of local paths; the workdir and raw logs remain on the host
  under `<workdir>/runs/<run_id>/` for debugging.

## Updating / extending the corpus

1. Pick a public OSS repository, choose a commit SHA (`git ls-remote origin HEAD`), record the
   full SHA in `commit` and the branch/tag in `ref`. Do not use a floating branch.
2. Fill `category`, `repository`, `app_subpath` (or `.`), `language`, `ecosystem`,
   `framework`, `package_manager`, `network`, `build`, `runtime`, `edits` (source +
   dependency), `blockers`, `notes`. Keep edit files existing at the pinned commit; edits are
   relative to the repo root. Use `"append"` or `"insert_before"`+"text".
3. Verify the manifest with `python3 -c "import json; json.load(open('tests/realworld/manifest.json'))"`
   and run `--list`. Then run just that case. Only add it to an "executed" claim after a report
   exists.
4. `--smoke` only reads `smoke/manifest.json`; changing the fixture changes its deterministic
   commit - update both the `smoke/manifest.json` `commit` and the README text if you do so.

## Execution status

### Round 2 (2026-12-30): remaining apps attempted

- 14 of 21 cases have been attempted (7 blocked/unrun: nuxt-movies, sveltejs-realworld, django-djangoproject, rails-rubygems, laravel-bookstack, t3-turbo-monorepo, audiobookshelf-native). Evidence: reports/corpus-attempts-round2-20261230.json.
- The harness now supports per-case Docker services (postgres/mysql/redis/memcached), env placeholders, overlays and service-isolated offline networks; smoke still passes 13/13.
- Provider fixes landed after these runs: PHP Composer provisioning, Maven/Gradle caches moved under target/ and build/, and package_store permission preservation. spring-petclinic cold build + cached rebuild + runtime health were verified directly; symfony-demo cold build/runtime pass but warm digest differs; quarkus cold build passed before the exec-bit fix.
- Remaining recorded defects: nestjs vite misdetection, express Nx provider hijack, fastapi poetry provisioning, flask greenlet on Python 3.15, remix missing public/build in warm artifact, hono tsup reproducibility/seed runtime, fastify devDependency seed, symfony warm/repro; micronaut and kellnr were timeboxed.

### Executed: 2026-12-30 - bundled smoke self-test plus six real-world cases

- **Real-world corpus cases executed: 6 of 21.** Evidence:
  [`reports/corpus-executed-20261230.json`](reports/corpus-executed-20261230.json).
  - `go-gin-realworld` **passes** every executed phase (cold/warm/verify, reproducibility,
    Docker image+load, runtime health, cross-worker, source/dependency edits) after the
    Go CGo default fix and the harness DB_PATH workaround.
  - `hono-realworld-drizzle` builds cold (install now succeeds after the provider sets
    `HUSKY=0` and auto-approves pnpm 11 build scripts) but its tsup artifact is not
    reproducible across machines and the runtime expects `src/db` seeds that the artifact
    omits - recorded app/blocker notes, not yet a pass.
  - `fastify-realworld` builds, verifies and reproduces but seeds with a devDependency at
    boot, so the runtime health phase cannot complete.
  - `spring-petclinic` exposes the JVM provider gap (Maven cache materialized inside the
    workspace trips the app's own nohttp-checkstyle scan).
  - `symfony-demo` exposes the PHP provider gap (builder image ships no Composer).
  - `micronaut-realworld` failed on Maven Central read timeouts from the build container
    (infrastructure, not app).
  The remaining 15 entries stay **curated only**. A weekly/manual `Real-world application
  corpus` GitHub Actions workflow re-runs the full suite with evidence artifacts.
- **Smoke self-test: PASSED 13/13 assertions; raw case status `passed`** (local reproducibility
  now reports `reproducible=true`, `identical=true`, `toolchains_match=true`,
  `sboms_match=true`). Evidence:
  [`reports/smoke-20261230.json`](reports/smoke-20261230.json) and
  [`reports/smoke-20261230.md`](reports/smoke-20261230.md).
- Run environment: macOS arm64, Python 3.15.3, Docker 29.9.2, git 2.54.0; binary
  `target/debug/lingopack` v0.0.1 (the default `target/release/lingopack` was an older build
  while coordinator hardening was in progress, so the smoke was validated against the debug
  binary; re-run `--smoke` with the final release binary for release-specific evidence).
- Command: `python3 tests/realworld/run_corpus.py --smoke --binary target/debug/lingopack
  --json ...` (run id `20261230T160730Z-33550e`; total 36.7 s). Phases that passed: pinned-commit checkout, cold
  build (4.0 s, 3 misses), artifact verify, warm build (0.28 s, 3 hits / 0 misses), Docker image
  build/load, HTTP health (200), offline `--network none` probe (200), two-worker auth-mode
  coordinator reproducibility (identical + plan_identical, both worker digests equal cold),
  source edit (install hit, build miss) and dependency edit (install miss), final clean tree.
- Static checks: `python3 -m py_compile tests/realworld/run_corpus.py`, manifest JSON validation,
  `--list` (21 curated cases) - all passed.
- **Not run:** any of the 21 curated corpus cases, any cross-machine worker, or any external
  service (databases, API keys). Re-run `--smoke` with the final release binary after release
  packaging for release-specific evidence.

See [`reports/smoke-20261230.md`](reports/smoke-20261230.md) for the per-phase table and caveats.
