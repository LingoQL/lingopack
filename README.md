# LingoPack

**Build any application, from any language, once.**

LingoPack is a language-agnostic, zero-trust application build engine written in
Rust. It inspects a repository, selects a provider, produces an explainable
canonical build plan, executes stages in an isolated sandbox with
tenant-scoped caching, and exports verifiable artifacts with SBOMs, signed
provenance, checksums, and a deployment contract.

[Apache-2.0 licensed](LICENSE) · [v0.1.0](CHANGELOG.md) · [LingoQL/lingopack](https://github.com/LingoQL/lingopack)

> **Release honesty:** LingoPack 0.1.0 is a real, tested source release, but it
> is pre-1.0 and not every backend or provider has been executed. The only
> backend exercised end-to-end on the evidence host (macOS 26 arm64) is the
> macOS Seatbelt sandbox. Firecracker microVM execution, network allowlists,
> keyless signing, remote cache, BuildKit backend, and worker orchestration are
> not implemented. See [Feature matrix](FEATURE_MATRIX.md) and
> [reports/](reports/).

## Contents

1. [Introduction](#1-introduction)
2. [Vision](#2-vision)
3. [Features](#3-features)
4. [Architecture](#4-architecture)
5. [Automatic detection](#5-automatic-detection)
6. [Language providers](#6-language-providers)
7. [Build systems](#7-build-systems)
8. [Execution backends and isolation](#8-execution-backends-and-isolation)
9. [Security model](#9-security-model)
10. [Cache](#10-cache)
11. [Performance](#11-performance)
12. [Reproducibility](#12-reproducibility)
13. [Supply chain artifacts](#13-supply-chain-artifacts)
14. [Installation](#14-installation)
15. [Quickstart](#15-quickstart)
16. [CLI reference](#16-cli-reference)
17. [Configuration](#17-configuration)
18. [Provider system](#18-provider-system)
19. [Custom toolchains and custom builds](#19-custom-toolchains-and-custom-builds)
20. [Container and static outputs](#20-container-and-static-outputs)
21. [Benchmarks](#21-benchmarks)
22. [Security testing](#22-security-testing)
23. [Language compatibility evidence](#23-language-compatibility-evidence)
24. [LingoQL integration](#24-lingoql-integration)
25. [Legacy RainbowBuild protocol](#25-legacy-rainbowbuild-protocol)
26. [Self-hosting and CI](#26-self-hosting-and-ci)
27. [Building from source](#27-building-from-source)
28. [Testing](#28-testing)
29. [Contributing](#29-contributing)
30. [Roadmap](#30-roadmap)
31. [License](#31-license)

## 1. Introduction

Most build platforms start with one language and grow into dozens of
incompatible scripts. LingoPack starts from the opposite direction: a small
language-independent build plan, a policy engine that can only tighten, a
sandbox contract, a cache key that includes security and toolchain identity,
and artifacts a consumer can verify offline.

What works today on macOS arm64 (verified by executed fixtures and harnesses):

- automatic planning and end-to-end builds for static sites, Python, Rust, Go,
  C, C++, Java, JavaScript/Node.js, Ruby, Swift, Perl, Shell, custom
  `lingopack.toml` builds, and a multi-service Python+static repository;
- every fixture above was built in the real Seatbelt sandbox, verified with
  `lingopack verify`, and its primary artifact was executed in a runtime smoke
  check (`reports/e2e-evidence.json`);
- verified Node.js and Go downloads into the toolchain store;
- cache put/hit, tamper rejection, signature verification, artifact tamper
  detection, reproducibility check, LingoQL delegated build, and adversarial
  host-read/write/network/secret/timeout checks.

What is not verified or not implemented is listed explicitly in every relevant
section and in the [feature matrix](FEATURE_MATRIX.md).

## 2. Vision

- **One plan model for every language.** Providers translate ecosystem
  conventions into the same typed BuildPlan; scheduling, sandboxing, caching,
  and supply-chain metadata are uniform.
- **Secure by construction, not by configuration luck.** Defaults are
  hardened, repository config cannot weaken platform policy, and unavailable
  isolation fails closed instead of falling back.
- **Explainable and verifiable.** Plans are inspectable canonical JSON;
  artifacts carry checksums, signatures, SBOMs, provenance, and the exact plan.
- **Transparent compatibility.** Detecting a language is not the same as
  supporting it. Only executed evidence marks a language integration-tested.
- **Delightful developer experience.** One command builds, logs are readable,
  diagnostics name the remediation, and output directories are sealed.

## 3. Features

- Automatic language/framework/package-manager detection with evidence.
- Canonical versioned BuildPlan IR with DAG topology, layers, critical path,
  validation, and digest.
- Native providers across major language ecosystems and table-driven
  extension-signal providers for many more; universal custom builds and build
  system adapter definitions.
- Policy engine: platform > organization > project > repository; hardened
  default; network deny by default; explicit networked profile; operator-only
  bare-metal authorization.
- Sandboxed stage execution with bounded output, timeouts, cancellation,
  process-group cleanup, structured redacted logs, and source-modification
  detection.
- Verified Node.js and Go toolchain acquisition from official sources with
  published SHA-256 verification, plus verified archive bundles.
- Content-addressed local cache with tenant namespaces, Ed25519-signed
  manifests, locks/pins, LRU quota GC, verify/repair/clean, and secret
  exclusion.
- Sealed artifacts with SPDX 2.3 and CycloneDX 1.5 SBOMs, SLSA-aligned in-toto
  provenance, checksums, Ed25519 signatures, optional tar.gz and OCI image
  layout, deployment contract, independent verification, and reproducibility
  verification.
- LingoQL RainbowBuild compatibility adapter with safe file materialization and
  trusted tenant cache identity.
- CLI with human and JSON output, diagnostics (`doctor`), features/info,
  providers/catalog, cache/toolchain management, benchmark harness, upgrade
  check, shell completions.
- Build records, benchmarks, security harness, E2E harness, docs, CI workflows,
  installer, and community files.

See [FEATURE_MATRIX.md](FEATURE_MATRIX.md) for exact status.

## 4. Architecture

```
CLI / LingoQL adapter
        │ BuildRequest + trusted identity
        ▼
detector ──► providers ──► planner ──► canonical BuildPlan IR
                              │ policy (platform > org > project > repo)
                              ▼
                         executor ──► toolchains (store/system/verified bundle)
                              ├────► cache (tenant namespace, signed CAS)
                              ├────► sandbox (Seatbelt / Bubblewrap / OCI / microVM preflight / bare metal)
                              └────► artifacts (payload, metadata, SBOM, provenance, signature)
```

Detailed documents:

- [Architecture overview](docs/architecture/overview.md)
- [BuildPlan IR and planning](docs/architecture/ir-and-planning.md)
- [Execution, caching, and artifacts](docs/architecture/execution.md)
- [Backends and isolation](docs/architecture/security-backends.md)
- [Testing strategy](docs/architecture/testing-strategy.md)
- [Architecture decision records](.docs/architecture/decisions/)

## 5. Automatic detection

`lingopack inspect <path>` lists source files, language signals, and provider
detections with confidence and evidence. Detection is manifest-first and
avoiding false positives from random files in repositories owned by other
ecosystems. Nested roots such as `services/*` and `apps/*` are detected as
multiple services. Detection only chooses a planning path; it is not a
compatibility guarantee.

## 6. Language providers

Built-in providers cover the mandatory JavaScript/TypeScript ecosystem (Node,
npm/pnpm/yarn, Next.js, Nuxt, Astro, SvelteKit, Remix, SolidStart, React, Vite,
Gatsby, Angular, Vue, Svelte, Qwik, Ember, Eleventy), Bun, Deno, Python
(pip/uv/poetry/pipenv, Django/Flask/FastAPI conventions), Rust/Cargo
(workspaces/bins), Go, JVM (Java/Kotlin/Scala/Groovy; Maven/Gradle/Ant/SBT/bare
compilers), .NET (C#/F#/VB), C/C++/Objective-C/Assembly (Make/CMake/Meson/Ninja/
Autotools/direct), Swift, Zig, Dart/Flutter, Crystal, Ruby, PHP, Elixir, Gleam,
Haskell, Shell, Static (HTML/CSS/Staticfile/Hugo/Jekyll), plus table-driven
providers for COBOL, Fortran, Pascal/Delphi, Scheme, Racket, Lua, Perl, Tcl,
PowerShell, Nim, D, Julia, R, OCaml, Clojure, Ada, Prolog, Smalltalk, Solidity,
CUDA, Verilog/SystemVerilog and generic custom toolchain records.

**Verified by execution on macOS arm64 in 0.1.0:** HTML/CSS static, Python,
Rust, Go, C, C++, Java, JavaScript/Node.js, Ruby, Swift, Perl, Shell. These
are zero-dependency/standard-library fixtures. Package-manager network
installs for third-party dependencies were not executed. All other catalog
entries are recognized/planned but their test result is `not run`; see
[section 23](#23-language-compatibility-evidence) and
`lingopack info --languages`.

## 7. Build systems

The planner includes a build-system adapter for CMake, Meson, Ninja, Make,
Bazel, Buck2, Pants, Please, SCons, Nix, Task, Just, Turbo, Nx, Lerna, Rush,
Lage, and custom `build.sh`. Earthly is explicitly Unsupported because it
requires a daemon socket. The `make-c` fixture builds successfully; the
remaining build-system adapters were not executed in this release. Detection
of these tools is implemented; actual builds require the corresponding
toolchains to be present and are marked untested in the matrix.

## 8. Execution backends and isolation

| Backend | Selection | Filesystem | Network | Tested on evidence host |
|---------|-----------|------------|---------|-------------------------|
| `sandbox-exec` (macOS Seatbelt) | default Auto on macOS when available | read allowlist; write only workspace + `/dev/null` | deny by default; explicit allow with networked profile | **Yes**, adversarial + E2E harnesses |
| `bubblewrap` | preferred Auto on Linux if installed | read-only system/toolchains, workspace writable, userns/mount namespace | deny only (allow fails as Unsupported) | No (Linux only, not on macOS) |
| `oci` (rootless Podman) | Auto on Linux if bwrap unavailable and Podman/rootless usable | read-only rootfs, workspace volume, cap-drop ALL, non-root userns | none or bridge; images must be pre-pulled | No (Linux only); compile + config tests |
| `microvm` (Firecracker) | explicit only | **not operational**: preflight + deterministic config generator, execution Unsupported | none in model | No execution; unit tests |
| `bare-metal` | explicit operator authorization + trusted profile | **no kernel isolation**; workspace + rlimits + scrubbed env | deny only | No local E2E; policy tests |

macOS `sandbox-exec` is an OS process sandbox sharing the host kernel, not a
VM. See [threat model](docs/security/threat-model.md) for residual risks,
including best-effort OCI cancellation cleanup and unverified Linux backends.

## 9. Security model

Default standalone policy is `hardened`: network denied, tenant cache
isolation, non-root requirement, no-new-privileges flag, secret cache/artifact
exclusion, and required signatures. Policy precedence is platform >
organization > project > repository; lower layers can only tighten. Bare metal
requires platform policy allowing it **and** operator env
`LINGOPACK_BARE_METAL_AUTHORIZED=1` **and** explicit
`--security-profile trusted-bare-metal --backend bare-metal`.

- Secrets: `LINGOPACK_SECRET_<NAME>` is delivered to stage processes as
  `<NAME>`, stripped from ordinary environment inheritance, redacted in logs,
  scanned before cache put and artifact export, and never serialized in plans.
- Paths/archives: symlink-safe joins/opens, snapshot rejects external
  symlinks, archive extraction rejects traversal, absolute paths, hardlinks,
  escaping symlinks, duplicates and oversize entries.
- Source integrity: post-build snapshot comparison; reproducible builds fail
  on modification.
- Artifact integrity: sealed output, checksums, Ed25519 signature bundle,
  provenance consistency, unlisted-file rejection, optional key pinning.

**Not implemented / not claimed:** Firecracker execution, network allowlists
(fails closed), Sigstore/cosign keyless signing or transparency logs, remote
cache, BuildKit backend, authenticated worker protocol, VM-grade isolation on
macOS. Read the [threat model](docs/security/threat-model.md) and
[security report](reports/security-test-report.md).

## 10. Cache

- Local CAS root: `LINGOPACK_CACHE_DIR`, else `$XDG_CACHE_HOME/lingopack`
  else `~/.cache/lingopack`.
- Namespace identity: trusted tenant/project/application/service/trust domain,
  platform/architecture, toolchain fingerprint, policy version. Standalone
  builds default to `standalone-local` and `LINGOPACK_TENANT_ID`.
- Stage key: source digest, plan/stage/dependency digests, target, policy
  version, toolchain fingerprint, relevant inputs, provider versions,
  non-secret environment. Secret-like names are excluded.
- Entries: signed manifest (Ed25519), gzip tar payload, safe extraction,
  namespace binding verification, per-entry locks, active pins, quota/LRU GC,
  atomic publish, secret scan before publish.
- Commands: `lingopack cache status|verify|clean|repair [--json]`.
- `--no-cache` disables reuse for one build without weakening isolation;
  `--cache disabled` disables cache use for the build. `--cache-key` is only a
  standalone local scope label and is never trusted for tenant identity.
- Remote/shared cache tiers are not implemented.

## 11. Performance

LingoPack is a native Rust binary with no runtime daemon. Most CLI overhead is
process launch, source snapshot hashing, artifact generation, signing, and the
actual toolchain commands. Warm cache reuse avoids re-running cacheable stages,
but small fixtures are dominated by fixed artifact/signing work; see the
measured data rather than assuming cache speedups. Timing includes cold start
of the CLI only; build toolchains (Node, Python, Java, etc.) are already
installed on the host.

The local benchmark harness (`lingopack benchmark run`) records wall time,
max RSS, user CPU (from `/usr/bin/time` when available), success rate, and
artifact payload bytes per fixture/mode/run. Results and methodology are in
[Benchmarks](#21-benchmarks) and [reports/benchmark-report.md](reports/benchmark-report.md).

## 12. Reproducibility

- `lingopack build . --reproducible` requests reproducible output and fails if
  source inputs are modified during build.
- `lingopack verify-reproducibility <build-id>` loads the saved record, checks
  source digest unchanged, rebuilds with a fresh cache and reuse disabled, and
  compares artifact payload trees (ignoring signatures/timestamps/metadata).
- Artifacts include the canonical plan, checksums, and deterministic payload
  digest. Compiler/toolchain nondeterminism remains the provider's
  responsibility.
- Verified locally by CLI on the `custom-build` fixture: identical payload
  digest with a fresh-cache rebuild; see
  [reproducibility-report.md](reports/reproducibility-report.md). Rust
  fixture builds were also compared across runs in the reports.

## 13. Supply chain artifacts

Output directory layout, verification, SBOMs (SPDX 2.3, CycloneDX 1.5),
SLSA-aligned in-toto provenance, Ed25519 signatures, optional tar.gz and OCI
layout, and deployment contract are documented in
[Deploying artifacts](docs/deployment/artifacts.md). Signing keys are local;
Sigstore keyless signing is not implemented. Pin `--trusted-public-key` for
signer identity.

## 14. Installation

### Supported hosts

- **macOS arm64/x86_64**: sandboxed execution via `/usr/bin/sandbox-exec`.
- **Linux x86_64/aarch64**: source builds are expected to work; Bubblewrap or
  rootless Podman is required for sandboxed execution. Linux execution was not
  validated on the macOS evidence host.
- **Windows**: source may compile, but there is no secure backend and hardened
  builds fail closed. Not recommended in 0.1.0.

### Install script (macOS/Linux)

```bash
curl -fsSLO https://raw.githubusercontent.com/LingoQL/lingopack/v0.1.0/install.sh
# Review the script, then:
sh install.sh --version v0.1.0 --install-dir "$HOME/.local/bin"
```

The script detects OS/architecture, downloads the named release asset and its
published SHA-256 (and Ed25519 signature when present), verifies them before
installing, defaults to `~/.local/bin`, and never uses sudo/root or executes
unverified downloads. It does not auto-elevate privileges.

### Package managers

No Homebrew formula, apt repository, or cargo-install release is published in
0.1.0. Build from source or use verified release assets.

### Docker

No official LingoPack container image is published in 0.1.0. OCI output is an
artifact format, not a LingoPack execution image.

### From source

See [section 27](#27-building-from-source).

## 15. Quickstart

```bash
# Inspect what LingoPack detects
lingopack inspect ./my-app

# Preview the canonical plan without executing
lingopack plan ./my-app

# Build in the isolated sandbox with local tenant cache
lingopack build ./my-app --output ./lingopack-output --stats

# Verify checksums, signature, provenance and consistency
lingopack verify ./lingopack-output

# Check environment, backends and live sandbox isolation
lingopack doctor --security

# See implemented vs unimplemented features
lingopack info --features
```

Dependency installation requires network. Hardened builds deny network, so a
project that runs `npm install`/`pip install` must be built with the explicit
opt-in `--security-profile networked`, on a worker approved for networked
builds. All bundled fixtures are zero-dependency and pass in hardened mode.

## 16. CLI reference

`lingopack [--help] [--version]` with no arguments prints a welcome and help.

| Command | Purpose |
|---------|---------|
| `build <path>` | Plan, sandbox, execute, cache, export, sign; flags below |
| `plan <path> [--output FILE]` | Print canonical JSON plan to stdout or file |
| `inspect <path>` / `detect <path>` | Source, language signals, detections (detailed mode) |
| `validate <path>` | Plan validation without execution |
| `verify <OUTPUT> [--trusted-public-key HEX]` | Independent artifact verification |
| `verify-reproducibility <BUILD_ID>` | Fresh-cache rebuild and payload comparison |
| `security check <path>` | Plan, policy, backend preflight (not a live probe) |
| `security advisories [--repository owner/name]` | Query GitHub security advisories |
| `toolchain list` / `toolchain install <id>@<version>` | Verified store status / Node.js, Go install |
| `cache status` / `verify` / `clean` / `repair` | Local cache management |
| `providers list` / `providers info <query>` | Built-in providers / catalog record |
| `doctor [--security] [--verbose]` | Host, cache, backend, toolchain, registry checks; optional live sandbox probe |
| `info [--system --security --languages --providers --backends --cache --toolchains --features --filter X]` | Product/capability overview |
| `benchmark run --fixtures DIR --output FILE [--runs N] [--modes cold,warm]` | Local benchmark harness |
| `benchmark compare BASELINE CANDIDATE` | Median wall-time comparison |
| `lingoql inspect-request` / `build-request` / `features` | LingoQL adapter commands |
| `version` | Detailed version/schema info |
| `upgrade info` / `upgrade check` | Read-only upgrade guidance / latest release check |
| `completions <bash\|zsh\|fish\|powershell\|elvish>` | Shell completions |

Most commands accept `--json` for machine-readable output.

### Build/plan flags

`--backend auto|sandbox-exec|bubblewrap|oci|microvm|bare-metal`,
`--security-profile hardened|networked|trusted-bare-metal`,
`--network deny|allow`, `--platform`, `--architecture` (host only in 0.1.0),
`--timeout SECONDS`, `--name NAME`, `--cache enabled|disabled`,
`--no-cache`, `--cache-key SCOPE`, `--reproducible`, `--offline`,
`--platform-policy FILE`, `--org-policy FILE`, `--project-policy FILE`,
`--verbose`. Build adds `--output DIR` (default `lingopack-output`),
`--stats`, `--progress auto|plain|none`, `--keep-workspace`,
`--format directory|static-directory|tar-gz|oci`, `--no-sign`.

Environment: `LINGOPACK_CACHE_DIR`, `LINGOPACK_STATE_DIR`,
`LINGOPACK_SIGNING_KEY_FILE`, `LINGOPACK_TOOLCHAIN_DIR`,
`LINGOPACK_TENANT_ID`, `LINGOPACK_BARE_METAL_AUTHORIZED=1`,
`LINGOPACK_SECRET_<NAME>`, `LINGOPACK_OFFLINE=1`,
`LINGOPACK_VERIFIED_CATALOG`, `LINGOPACK_NETWORK_CHECK=0`,
`LINGOPACK_BUILD_VERSION`, `LINGOPACK_GIT_COMMIT`, `LINGOPACK_RUSTC_VERSION`.

Exit codes: 1 generic/build failure, 2 invalid input, 3 policy/security,
4 cache, 5 toolchain/backend/other mapped codes — use the `exit_code` field
in JSON errors for exact values; `lingopack version --json` is the source for
versions. Ctrl-C cancels the build and kills stage process groups.

## 17. Configuration

`lingopack.toml` is optional for auto-detected projects and required for
custom builds. Example:

```toml
[application]
name = "my-service"
version = "1.0.0"

[build]
command = "make release"
install_command = "make deps"          # optional install stage
working_directory = "."
output_directory = "dist"              # optional when artifacts unset
environment = { NODE_ENV = "production" }

[artifacts]
directory = "dist"                     # or include/exclude lists
exclude = ["dist/*.map"]

[start]
command = "dist/my-service"
kind = "cli"                           # server, api, worker, static-site, cli, ...
port = 8080                            # optional
working_directory = "dist"

[resources]
cpu = 1.5
memory = "512MiB"
timeout = 300

[security]
# Repository config may tighten but never weaken platform policy.
# network deny/allow requests remain subject to policy precedence.

[toolchain]
id = "example-lang"
version = "1.0.0"
archive_url = "https://example.com/toolchain.tar.gz"
archive_sha256 = "<64-hex-sha256>"
executables = ["myc"]
[toolchain.compiler]
command = "myc"
arguments = ["-O2"]
```

Supported config includes application metadata, build command/install command/
working directory/output directory/environment, start command/kind/port/
working directory/healthcheck, artifacts include/exclude/directory/
auto-discovery, resource requests (lower than policy caps are honored; higher
requests are clamped), toolchain bundles/overrides, service definitions for
multi-service repositories, and restrictive security settings. Unknown fields
and weakening attempts are rejected or ignored according to schema/policy
validation; see `crates/lingopack-core/src/config.rs`.

## 18. Provider system

`lingopack_providers::Provider` exposes id, API version, languages,
`detect(ctx, root) -> Vec<Detection>`, and `plan(ctx, detection) ->
ProviderPlan`. Detection carries evidence, confidence, runtime kind, metadata,
and required toolchain hints. Provider plans are converted to the common IR,
validated, canonicalized, and then governed by policy/config.

To add a provider: implement the trait (or add a table spec), register it in
`core_providers()`/`builtin_providers()`, add a catalog record with honest
maturity, add detection/planning tests, add a fixture, and only mark
integration-tested after a real end-to-end pass. Provider API version is 1.

## 19. Custom toolchains and custom builds

- **Custom builds**: specify `[build] command` (plus optional install command,
  outputs, artifacts, runtime, resources). No recognized language is required.
- **System/custom toolchains**: declare executables or a compiler command in
  `[toolchain]`; the resolver records executable SHA-256, version output, and
  content fingerprint in plans/artifacts for cache identity and provenance.
- **Verified bundles**: `archive_url` must be HTTPS, `archive_sha256` is
  mandatory, extraction is symlink-safe and bounded, install is atomic in the
  toolchain store, and the marker records the archive digest. A mismatched
  digest or tampered installed marker fails closed.
- **Verified store**: `lingopack toolchain install node@22` resolved
  Node.js 22.24.0 and `go@latest` resolved Go 1.27.5 via live official
  downloads with published SHA-256 verification on the evidence host. Go 1.22
  was not available from the current go.dev release index and failed cleanly
  ("no Go release matches '1.22'") rather than substituting an unverified
  binary.

## 20. Container and static outputs

- Static sites produce a static directory payload and `static-directory`
  artifact format; the deployment contract records the runtime kind and
  working directory.
- `--format oci` builds an OCI image layout under `oci/` with manifest,
  config, compressed layer blob with diffID, and index. Unit tests extract the
  layer and verify its contents. It is **not** pushed to a registry and is not
  used as a LingoPack execution backend.
- `--format tar-gz` writes `bundle.tar.gz` of the payload.
- The deployment contract resolves `${ARTIFACT}` and working directory; ports
  are only exposed when configured or detected, never silently invented for
  arbitrary binaries.
- BuildKit compatibility backend is not implemented in 0.1.0.

## 21. Benchmarks

Harness: `target/release/lingopack benchmark run --fixtures benchmarks/fixtures
--output benchmarks/results/lingopack-local.json --runs 3 --modes cold,warm`.
Each cold run copies the fixture into a fresh scratch directory and uses fresh
cache, state, and signing key; warm runs reuse only that run's cache. Wall
time covers the full CLI build; RSS/user CPU come from `/usr/bin/time` when
available; artifact bytes are payload directory size.

LingoPack results on the evidence host (Apple M1 Pro, 8 CPUs, 16 GB RAM,
macOS arm64; 3 runs per cell; 90/90 runs succeeded):

| Fixture | Category | Cold median (ms) | Warm median (ms) | Median RSS cold (KB) | Artifact bytes |
|---------|----------|-----------------:|-----------------:|---------------------:|---------------:|
| c-cli | C | 546 | 160 | 14256 | 33424 |
| cpp-cli | C++ | 86 | 79 | 14256 | 36208 |
| custom-build | custom | 55 | 55 | 11360 | 58 |
| go-cli | Go | 169 | 161 | 14128 | 1571202 |
| java-cli | Java | 454 | 339 | 52112 | 761 |
| make-c | C + Make | 6682 | 5620 | 36224 | 33424 |
| multi-service | Python + static | 7012 | 2996 | 19680 | 106 |
| node-cli | Node.js | 338 | 257 | 65808 | 150 |
| perl-cli | Perl | 87 | 91 | 11520 | 81 |
| python-cli | Python | 4269 | 3371 | 19536 | 424998 |
| ruby-cli | Ruby | 302 | 198 | 25664 | 51 |
| rust-cli | Rust | 174 | 142 | 29696 | 342016 |
| shell-cli | Shell | 60 | 85 | 11104 | 50 |
| static-site | static HTML/CSS | 117 | 125 | 11376 | 393 |
| swift-cli | Swift | 417 | 395 | 35632 | 50640 |

Interpretation: these are small fixtures; fixed CLI/artifact/signing cost and
host toolchain startup dominate. Warm cache did not produce large gains for
most fixtures because their build stages are intentionally cache-disabled
(static/interpreted copies), and make-c ran the Makefile each time. LingoPack
makes no universal "faster than X" claim.

**Measured competitor sample (only completed runs are reported):** official
Nixpacks 1.41.0 (verified against its GitHub release digest) built the
`node-cli` fixture through Docker Desktop linux/arm64: cold run **654 s**
(one run; includes first-time base image, nixpkgs and Nix store downloads, npm
install, and Docker image export) and warm run **15,706 ms**; Docker image size
~929 MB including base image/toolchain. LingoPack `node-cli`: 338 ms cold /
257 ms warm, macOS payload 150 bytes. These architectures are not
apples-to-apples (Docker image vs local sandboxed payload using host Node), so
the numbers show one executed workload, not a general speed ranking. Railpack
0.46.2 (verified checksum) had a setup failure without `BUILDKIT_HOST` and
then remained in BuildKit's local-directory export stage without completing
during an extended wait; it was terminated and no timing is claimed. Details,
logs, raw JSON and charts: [reports/benchmark-report.md](reports/benchmark-report.md),
`benchmarks/results/`, and `assets/benchmarks/` (including
`competitor-cold-ms.png`).

## 22. Security testing

`python3 tests/security/adversarial.py target/debug/lingopack` runs real CLI
attacks. On macOS 26 arm64, 12/12 passed:

- hardened host file read denied (sentinel outside workspace unreadable);
- hardened host file write denied (outside file never created);
- hardened loopback network denied; explicit networked profile allows it;
- secret in `LINGOPACK_SECRET_*` absent from logs and blocked from artifact
  (build failed with security violation; no secret bytes in output);
- external source symlink rejected (security violation);
- LingoQL `../` file path rejected, nothing written;
- stage timeout enforced (~1.02s for a legal 1s timeout on `sleep 20`);
- artifact tamper detected by `lingopack verify`;
- bare metal rejected without operator authorization;
- repository config cannot weaken network policy (effective plan deny);
- security report records non-root, no-new-privileges, hardened network policy,
  and explicitly labels host enforcement as self-reported, not an audit.

Rust test suite adds unit/integration coverage for sandbox escapes, archive
attacks, cache tamper, secret redaction, and policy precedence. See
[reports/security-test-report.md](reports/security-test-report.md) and
[reports/security-test-evidence.json](reports/security-test-evidence.json).

## 23. Language compatibility evidence

`tests/run_e2e.py` builds every fixture with the real CLI in a fresh temp
cache/state/signing key, runs `lingopack verify`, and executes the primary
artifact (smoke check). Result: **15/15 fixtures passed build + verification +
runtime smoke** on macOS arm64:

| Language / scenario | Fixture | Evidence mapping |
|---------------------|---------|------------------|
| HTML / CSS static site | `static-site` | `html`, `css` integration-tested |
| Python | `python-cli` | `python` integration-tested |
| Rust | `rust-cli` | `rust` integration-tested |
| Go (verified store Go 1.27.5) | `go-cli` | `go` integration-tested |
| C | `c-cli`, `make-c` | `c` integration-tested |
| C++ | `cpp-cli` | `cpp` integration-tested |
| Java (JDK 17) | `java-cli` | `java` integration-tested |
| JavaScript / Node.js (v26 system; verified store Node 22.24.0 build also tested manually) | `node-cli` | `javascript`, `nodejs` integration-tested |
| Ruby | `ruby-cli` | `ruby` integration-tested |
| Swift | `swift-cli` | `swift` integration-tested |
| Perl | `perl-cli` | `perl` integration-tested |
| Shell | `shell-cli` | `shell` integration-tested |
| Custom build | `custom-build` | universal custom build verified |
| Multi-service | `multi-service` | parallel-disjoint Python API + static web verified |

Only the languages listed above were updated in `tests/verified.json`.
Everything else (including TypeScript with third-party dependencies, Kotlin,
Scala, Groovy, PHP, .NET, Bun, Deno, Elixir, Gleam, Haskell, Zig, Dart, Flutter,
Crystal, Objective-C, Assembly, Fortran, COBOL, Pascal, Lua, Tcl, PowerShell,
Nim, D, Julia, R, OCaml, Clojure, Ada, Prolog, Smalltalk, Solidity, CUDA,
Verilog/SystemVerilog, and generic records) is `not run` and must not be read
as supported. `lingopack info --languages` displays the live matrix. Detailed
results, raw JSON and limitations: [reports/language-compatibility.md](reports/language-compatibility.md),
[reports/e2e-evidence.json](reports/e2e-evidence.json).

## 24. LingoQL integration

The `lingopack-lingoql` crate mirrors LingoQL Deploy's
`RainbowBuildRequest`/`RainbowBuildResult` structs and
`RainbowBuild` message envelope, materializes files safely, merges request
overrides without weakening security, and derives cache identity only from
trusted claims. CLI commands:

```bash
lingopack lingoql inspect-request request.json --json
lingopack lingoql build-request request.json --output ./out \
  --auth-context auth.json --result result.json
lingopack lingoql features --json
```

Wire `cache_key` is deliberately ignored for namespace/authorization. Without
`--auth-context`, each legacy job gets an isolated, non-reusable namespace
derived from validated job id. See [docs/integration/lingoql.md](docs/integration/lingoql.md)
and the [legacy protocol section](#25-legacy-rainbowbuild-protocol).

## 25. Legacy RainbowBuild protocol

```json
{
  "job_id": "job-123",
  "files": { "index.html": "<h1>hi</h1>" },
  "framework": "static",
  "cache_key": "project-123",
  "is_static": true,
  "build_command": null,
  "start_command": null,
  "memory_mb": 2048,
  "cpu_millis": 1000,
  "timeout_secs": 300
}
```

Result fields (always present): `job_id`, `status`, `success`, `errors`
(`file`, `line`, `code`, `message`), `logs` (redacted, tail-truncated to
12,000 chars), `agent`, `duration_ms`, `message`, `timed_out`. Supported
feature names: `files`, `build_command`, `start_command`, `is_static`,
`resource_limits`, `timeout`, `cache_identity_v1`; protocol version
`lingopack.lingoql/v1`. Binary payload support is not implemented (files are
UTF-8 text); extend the wire contract explicitly before sending binary files.
Delegated builds use timeout clamp 10–600s and remain hardened/network-denied.
The adapter is worker-side library/CLI only: no authenticated worker queue
server exists in 0.1.0.

## 26. Self-hosting and CI

- **Self-hosted builder**: run LingoPack on a dedicated unprivileged worker;
  pin the platform policy; validate `doctor --security` in the health check;
  isolate tenant identities; keep signing keys and caches on the worker.
- **GitHub Actions**: `.github/workflows/ci.yml` runs formatting, strict
  clippy, workspace tests, release build, and the adversarial sandbox harness
  on Ubuntu Linux. Third-party actions are pinned to full commit SHAs. The
  macOS-hosted runner was not available to this repository during the 0.1.0
  session (the job stayed queued), so hosted CI covers Linux and the macOS
  evidence in `reports/` comes from the local evidence host. Linux CI passed
  the Rust suite and the Bubblewrap-backed adversarial harness. `.github/workflows/security.yml`
  runs the adversarial harness and dependency audit on a schedule;
  `.github/workflows/release.yml` builds/tests and attaches Linux release
  artifacts with checksums when triggered by a tag (the publish job merges
  `SHA256SUMS.txt` with existing release entries).
- **Other CI systems**: use the same commands from [Testing](#28-testing).

## 27. Building from source

Requirements: Rust stable (workspace declares `rust-version`; developed with
rustc 1.98.1), C compiler/linker, and on macOS `/usr/bin/sandbox-exec`. Optional
language toolchains for fixtures: Node.js, Python 3, JDK 17, Ruby, Perl, Swift,
a C/C++ compiler; Go can be installed through `lingopack toolchain install`.

```bash
git clone https://github.com/LingoQL/lingopack.git
cd lingopack
cargo build --workspace --release
./target/release/lingopack version
./target/release/lingopack doctor --security
```

Runtime build metadata (`LINGOPACK_BUILD_VERSION`, `LINGOPACK_GIT_COMMIT`,
`LINGOPACK_RUSTC_VERSION`) can be supplied at compile time. Verified-catalog
evidence can be embedded with `LINGOPACK_VERIFIED_EVIDENCE`; otherwise update
`tests/verified.json` and rebuild with the evidence content (CI/Makefile
instructions are in [docs/architecture/testing-strategy.md](docs/architecture/testing-strategy.md)).

## 28. Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo build --workspace --release
python3 tests/run_e2e.py target/release/lingopack
python3 tests/security/adversarial.py target/release/lingopack
target/release/lingopack benchmark run --fixtures benchmarks/fixtures \
  --output benchmarks/results/lingopack-local.json --runs 3 --modes cold,warm
```

Local 0.1.0 evidence: 90 passing Rust tests (0 failed) across 16 crates,
clippy/fmt clean, 15/15 E2E fixtures with verification and runtime smoke,
12/12 adversarial security checks, 90/90 benchmark runs. See
[reports/test-summary.md](reports/test-summary.md).

## 29. Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
[SECURITY.md](SECURITY.md), [SUPPORT.md](SUPPORT.md), and
[GOVERNANCE.md](GOVERNANCE.md). Evidence honesty is a contribution
requirement: never fabricate passes or benchmarks.

## 30. Roadmap

See [ROADMAP.md](ROADMAP.md) and [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).
Immediate priorities: execute and harden Linux backends in CI, expand
package-manager/network integration tests, implement Sigstore keyless signing
and network allowlists, and only then consider remote cache/orchestration and
Firecracker execution.

## 31. License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
