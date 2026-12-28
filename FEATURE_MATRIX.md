# Feature implementation matrix (v0.1.0)

Statuses reflect implementation **and** executed evidence on the evidence host
(Apple M1 Pro, macOS 26 arm64). `implemented, host-unverified` means code and
unit tests exist but execution was not run on the evidence host.

| Capability | Status | Evidence / limitation |
|------------|--------|-----------------------|
| Automatic language/framework/package-manager detection | Implemented, locally verified | 15 fixture detections; unit tests in detector/providers |
| Canonical BuildPlan IR + DAG layers/critical path/validation | Implemented, locally verified | 6 IR tests; plan snapshots in artifacts |
| Native providers (81 catalog records; 62 with extension/manifest detection) | Implemented; 14 language records integration-tested | Only languages in `tests/verified.json` passed real builds; others not run |
| Build-system adapters (Make/CMake/Meson/Ninja/Bazel/...) | Implemented; Make C fixture executed | Other adapters not executed; Earthly explicitly Unsupported |
| Universal custom builds (`[build] command`) | Implemented, locally verified | `custom-build` fixture build+verify+smoke |
| Custom/verified toolchain bundles | Implemented, unit-tested | Resolver/policy/archive tests; live custom bundle download not exercised |
| Verified Node.js download | Implemented, **live verified** | Installed Node 22.24.0 from nodejs.org with published SHA-256 |
| Verified Go download | Implemented, **live verified** | Installed Go 1.27.5 from go.dev with published SHA-256; requested 1.22 failed cleanly (not in current index) |
| System/verified-store toolchain resolution + fingerprints | Implemented, locally verified | Go fixture built via verified store; Node via system and store |
| Policy engine (platform/org/project/repo precedence) | Implemented, locally verified | 8 policy tests + repository-weakening harness check |
| Hardened default (network deny, tenant cache, non-root, no-new-privileges) | Implemented, locally verified | Security report + adversarial harness |
| Explicit networked profile | Implemented, locally verified | Loopback allow/deny harness check |
| Trusted bare-metal authorization gate | Implemented, locally tested (rejection only) | Policy unit tests + harness rejection; no bare-metal build executed |
| macOS Seatbelt sandbox backend | Implemented, locally verified | 12/12 adversarial checks + 15/15 E2E builds |
| Bubblewrap rootless backend | Implemented, **Linux CI verified** (not run on macOS host) | GitHub Actions ubuntu-latest: workspace tests + adversarial harness passed using Bubblewrap; explicit networked profile fails closed (deny-only backend) |
| Rootless Podman OCI backend | Implemented, execution unverified | Linux only + pre-pulled image; compile/config/unit tests; not executed on CI (no podman image preloaded) |
| Firecracker microVM backend | **Not operational** | Deterministic config generator + fail-closed preflight/unit tests only; execution Unsupported |
| Network allowlist enforcement | **Not implemented** | Policy models allowlist; fails closed Unsupported |
| Stage timeouts + process-group cleanup | Implemented, locally verified | Real CLI timeout (~1.02s) + unit tests |
| Parallel disjoint-stage scheduling | Implemented, locally verified | multi-service fixture ran Python API + static web layers |
| Bounded output + redacted structured logs | Implemented, locally verified | Secret harness + logger/process unit code |
| Source snapshot + external symlink rejection | Implemented, locally verified | 15 security tests + harness |
| Post-build source modification detection | Implemented, locally verified | Executor/unit tests; reproducible build fails on modification |
| Local CAS cache with tenant namespaces | Implemented, locally verified | 7 cache tests + CLI cache status/verify |
| Signed cache manifests + tamper rejection | Implemented, locally verified | Cache tests include namespace copy and archive mutation |
| Cache pins, LRU/quota GC, verify/repair/clean | Implemented, locally verified | Unit tests + CLI |
| Secret scanning before cache put/artifact export | Implemented, locally verified | Harness secret blocked; cache/artifact unit tests |
| Artifact seal + checksums + Ed25519 signature | Implemented, locally verified | 7 artifact tests + CLI verify on 15 fixtures |
| Independent artifact verification | Implemented, locally verified | 15 fixtures + tamper harness; key pinning supported |
| SPDX 2.3 + CycloneDX 1.5 SBOMs | Implemented, locally verified | Artifact unit tests; generated per build |
| SLSA-aligned in-toto provenance | Implemented, locally verified | Generated/verified in artifacts; **not formally certified** |
| Deployment contract | Implemented, locally verified | Payload/runtime metadata in every build |
| tar.gz bundle + OCI image layout export | Implemented, locally tested | Artifact unit tests; no registry push |
| Reproducibility payload comparison | Implemented, locally verified | CLI fresh-cache rebuild identical on `custom-build`; see report |
| Signed-key pinning / keyless Sigstore/cosign | Key pinning implemented; **keyless not implemented** | Local Ed25519 key files only |
| LingoQL RainbowBuild compatibility adapter | Implemented, locally verified | 4 adapter tests + CLI delegated build; no worker server |
| Authenticated worker/service orchestration protocol | **Not implemented** | Adapter library/CLI only |
| Remote/shared cache tiers + remote execution | **Not implemented** | Local cache only |
| BuildKit compatibility backend | **Not implemented** | Docker used only as external competitor runtime |
| CLI commands + JSON output + doctor/info/security/toolchain/cache/providers/benchmark/upgrade/completions | Implemented, locally exercised | See README CLI reference |
| Benchmarks (LingoPack local harness + charts) | Implemented, locally run | 90/90 runs, raw JSON + PNG chart |
| Competitor benchmarks (Railpack/Nixpacks/Docker) | Attempted with official verified binaries | See benchmark report for exact completed/failed measurements; no unmeasured claims |
| Unit/integration tests, E2E + adversarial harnesses | Implemented, locally run | 90 Rust tests; 15/15 E2E; 12/12 security |
| CI workflows, installer, docs, community files | Implemented and live-tested | GitHub Actions ubuntu-latest CI passed (fmt, strict clippy, tests, release build, Bubblewrap adversarial harness); macOS hosted runner stayed queued. Release workflow built and uploaded x86_64 Linux asset + merged checksums; local macOS arm64 asset built and installer-tested. |
