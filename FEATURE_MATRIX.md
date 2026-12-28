# Feature matrix — LingoPack v0.1.2

| Capability | Status | Evidence / notes |
|------------|--------|------------------|
| Rust toolchain | 1.101.0 pinned | `rust-toolchain.toml` and workspace `rust-version = "1.101"` |
| Dependencies | Upgraded | toml 1.2, sha2 0.11, base64 0.23, walkdir 3.1, ureq 3.6; lockfile refreshed |
| Automatic detection + canonical BuildPlan IR | Implemented | 15 detector/provider/planner/IR tests; self-plan `lingopack plan ./` works |
| Native/table providers (81 catalog records) | Implemented; 17 records integration-tested | Only `tests/verified.json` records have real E2E evidence; rest not run |
| Custom builds + verified toolchain bundles | Implemented | custom-build fixture + unit tests |
| Verified Node.js/Go downloads | Live verified | Node 22.24.0, Go 1.27.5 installed with published SHA-256 |
| Policy engine (platform > org > project > repo) | Implemented | 8 policy tests; repo weakening rejected by harness |
| Hardened default + explicit networked profile | Implemented | 12/12 macOS adversarial checks |
| Docker container backend | Implemented, default Auto where daemon reachable | Docker smoke 5/5 on macOS: build in container, image export, load, run; CI Linux smoke |
| Docker image export (`--format docker`) | Implemented | `image.tar` loadable with `docker load`, `metadata/docker-image.json`; artifact verify includes it |
| Daemon-only tagged image (`--format docker-daemon --docker-tag`) | Implemented | Readiness harness: Node/Python HTTP images run and respond on port 3000; static nginx image runs read-only |
| LingoQL adapter Docker image (`lingoql build-request --docker`) | Implemented | Builds/loads `rainbow-build-<job_id>:latest`; run/probe passes, client `cache_key` still ignored |
| macOS Seatbelt backend | Implemented | 18/18 E2E + 12/12 adversarial on macOS |
| Bubblewrap backend | Implemented | Linux CI adversarial harness (deny-only network) |
| Rootless Podman OCI backend | Implemented, execution unverified | Compile/config tests; not executed |
| Firecracker microVM | Opt-in only, not operational | Config generator + fail-closed preflight; `--backend microvm`; never blocks default |
| Bare metal | Trusted-only, Unix only, operator authorization | Rejection tests; not used by default |
| Plan with network-requiring stages | Fixed | `lingopack plan` succeeds and prints network note; executor fails closed unless `--security-profile networked` |
| Cache isolation | Implemented | Tenant includes OS user identity; project hash includes canonical path; signed namespaces |
| Secrets redaction/exclusion | Implemented | Harness + unit tests |
| Artifact checksums, Ed25519 signature, SBOM (SPDX/CycloneDX), SLSA-aligned provenance | Implemented | Artifact tests + verify on 18 fixtures; provenance not formally certified |
| Reproducibility check | Implemented | Fresh-cache rebuild identical on custom-build in v0.1.0; unit tests cover comparison |
| Benchmark harness + charts | Implemented | Native 15-fixture × 3 runs × cold/warm = 90/90; Node cross-tool LingoPack/Railpack/Nixpacks; privacy-redacted reports |
| LingoQL adapter | Implemented | 4 tests + delegated build; `inspect-request` parses only; no worker server |
| Windows support | Implemented + CI | Cross-compiles, clippy clean for windows-msvc; `install.ps1`; Windows CI and release zip |
| Installers | Implemented | `install.sh` (macOS/Linux) + `install.ps1` (Windows x64), SHA-256 verified, ASCII banner |
| Network allowlists | Not implemented | Fails closed as Unsupported |
| Sigstore/cosign keyless signing | Not implemented | Local Ed25519 key only |
| Remote/shared cache, remote execution | Not implemented | Local cache only |
| BuildKit compatibility backend | Not implemented | Docker backend uses docker CLI; Railpack/Nixpacks use BuildKit/Docker as competitors |
| Authenticated worker orchestration server | Not implemented | Adapter CLI/library only |
| Full 81-language E2E coverage | **Not achieved** | 18 fixtures / 17 records passed; 64 catalog records still not run due missing compilers; see language report |

See [README](README.md), [reports](reports/), and [ROADMAP](ROADMAP.md).