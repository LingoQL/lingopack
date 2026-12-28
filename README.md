# LingoPack

LingoPack builds applications from source in isolated containers or OS
sandboxes. It detects the project type, creates a readable build plan, runs the
build stages, and exports a signed artifact with an SBOM and provenance.

Version 0.1.1 adds Docker builds, runnable Docker image export, Windows support,
Rust 1.101, and updated benchmarks.

[Report a bug](https://github.com/LingoQL/lingopack/issues) · [Release notes](CHANGELOG.md) · Apache-2.0

## Install

The installers verify the SHA-256 checksum from the release's
`SHA256SUMS.txt` before extracting anything. They install for the current
user only and do not use sudo or Administrator.

### macOS and Linux

```bash
curl -fsSL https://raw.githubusercontent.com/LingoQL/lingopack/v0.1.2/install.sh -o install.sh
sh install.sh --version v0.1.2
```

The default install directory is `~/.local/bin`. Use `--install-dir` to
change it. Supported: macOS arm64/x86_64, Linux x86_64/aarch64.

On Linux, install Docker (recommended) or Bubblewrap:

```bash
# Docker: https://docs.docker.com/engine/install/
# Or native fallback:
sudo apt-get install bubblewrap
```

### Windows (x64)

Open PowerShell and run:

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/LingoQL/lingopack/v0.1.2/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.1.2
```

This installs `lingopack.exe` under `%LOCALAPPDATA%\Programs\LingoPack` and
adds that directory to your user PATH. Open a new terminal afterwards.

Windows builds use Docker Desktop with Linux containers. Install and start
Docker Desktop before running `lingopack build`:

```powershell
docker info
lingopack doctor --security
```

If Docker is not running, `lingopack doctor` tells you exactly what to start.
Windows containers are not required; Docker Desktop's Linux engine is used.

### Manual install

Every release provides:

| Platform | Archive |
|----------|---------|
| macOS arm64 | `lingopack-v0.1.2-aarch64-apple-darwin.tar.gz` |
| Linux x86_64 | `lingopack-v0.1.2-x86_64-unknown-linux-gnu.tar.gz` |
| Windows x64 | `lingopack-v0.1.2-x86_64-pc-windows-msvc.zip` |

Download the archive and `SHA256SUMS.txt` from the
[releases page](https://github.com/LingoQL/lingopack/releases/latest), verify the
checksum, then extract the binary into a directory on your PATH.

Published SHA-256 checksums for v0.1.2:

| Asset | SHA-256 |
|-------|---------|
| `lingopack-v0.1.2-aarch64-apple-darwin.tar.gz` | `26b6cbfa165bd18d8026280f57fca2865bc9a344b12831fe45506c49370c3ea6` |
| `lingopack-v0.1.2-x86_64-unknown-linux-gnu.tar.gz` | `685d684d68dc5ddd4377dba09cb5b766a6d2297ec90a8de6ccb1208b2ba72a04` |
| `lingopack-v0.1.2-x86_64-pc-windows-msvc.zip` | `41144bd0c5247240fc8d2d7faf980c103205f27e2cc461ebe1792a0db9636c6c` |

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

```powershell
Get-FileHash .\lingopack-v0.1.2-x86_64-pc-windows-msvc.zip -Algorithm SHA256
# Compare the hash with the matching line in SHA256SUMS.txt
```

## Upgrade and uninstall

### Upgrade

`lingopack upgrade check` only checks the latest GitHub release; it never
updates automatically. To upgrade, run the installer again with the new tag:

```bash
sh install.sh --version v0.1.2
lingopack version
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.1.2
lingopack version
```

Keep the previous binary until you have run `lingopack doctor --security`. To
roll back, install the older release tag the same way.

### Uninstall

macOS / Linux:

```bash
rm -f ~/.local/bin/lingopack
rm -rf ~/.cache/lingopack ~/.local/state/lingopack ~/.local/share/lingopack
# Optional: remove the local signing key. Back it up first if you need to verify old artifacts.
rm -rf ~/.config/lingopack
```

Windows PowerShell:

```powershell
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Programs\LingoPack"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", (($userPath -split ';' | Where-Object { $_ -ne "$env:LOCALAPPDATA\Programs\LingoPack" }) -join ';'), "User")
Remove-Item -Recurse -Force "$env:USERPROFILE\.cache\lingopack", "$env:USERPROFILE\.local\state\lingopack" -ErrorAction SilentlyContinue
```

## Quick start

```bash
lingopack plan ./my-app          # show the build plan, does not build
lingopack build ./my-app --output ./out --stats
lingopack verify ./out
lingopack info --backends
lingopack doctor --security
```

`lingopack plan ./` succeeds even when the project has dependency-install
stages that need network access. The plan prints a note naming those stages
and shows the command to build with network:

```bash
lingopack build . --security-profile networked
```

Execution still fails closed under the default hardened profile if a stage
needs network and you did not opt in.

## How builds run

- **Docker is the default when Docker is reachable.** `lingopack build`
  selects the `docker` backend automatically. Each stage runs in a fresh
  container with a read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, memory/CPU/PID/file limits, only the workspace bind
  mounted read-write, and no host Docker socket inside the container.
- **Without Docker**, macOS falls back to the Seatbelt sandbox and Linux falls
  back to Bubblewrap (or rootless Podman OCI if configured). Windows requires
  Docker.
- **Images are not pulled automatically during a build.** Pull the image first:

  ```bash
  docker pull node:22-bookworm
  lingopack build . --image node:22-bookworm
  ```

  Without `--image`, LingoPack picks an official image for the detected
  language (for example `node:22-bookworm`, `python:3.12-bookworm`,
  `rust:1-bookworm`, `golang:1-bookworm`, `eclipse-temurin:21-jdk`,
  `gcc:14-bookworm`, `ruby:3-bookworm`, or `ubuntu:24.04` for generic
  projects). `LINGOPACK_CONTAINER_IMAGE` sets the same override.
- **Use the native sandbox explicitly** with `--backend sandbox-exec` (macOS)
  or `--backend bubblewrap` (Linux).
- **Firecracker is opt-in** via `--backend microvm`. It is still a
  preflight/config model and does not execute builds in 0.1.1. It does not
  affect default builds.

### Build and run a Docker image

```bash
# Write a portable image archive
lingopack build . --image node:22-bookworm --format docker --output ./out
docker load -i ./out/image.tar
docker run --rm lingopack/my-app:1.0.0

# Or load the image straight into the Docker daemon with a custom tag
lingopack build . --backend docker --image node:22-bookworm \
  --format docker-daemon --docker-tag my-app:latest --output ./out
docker run --rm my-app:latest

# Static sites become a runnable nginx:1.27-alpine image on port 3000
lingopack build ./static-site --format docker-daemon \
  --docker-tag my-static-site:latest
```

`--format docker` writes `image.tar` and `metadata/docker-image.json`.
`--format docker-daemon` builds and loads the image without writing the
archive. `--docker-tag` sets the output image reference (default
`lingopack/<app>:<version>`). `--format oci` writes an OCI image layout under
`oci/`, and `--format bundle` writes `bundle.tar.gz`.

Static sites get a generated nginx image that serves the artifact on port 3000
and works with `--read-only --tmpfs /tmp:rw`.

For a LingoQL-compatible delegated build that produces and loads an image
tagged `rainbow-build-<job_id>:latest`:

```bash
lingopack lingoql build-request request.json --output ./out --result result.json \
  --docker --image node:22-bookworm
```

The container readiness harness tests all of these paths:

```bash
docker pull node:22-bookworm python:3.12-bookworm nginx:1.27-alpine
python3 tests/docker_readiness.py target/release/lingopack
```

Latest local result: **13/13 checks passed** (Node CLI image archive/verify/load/
run; Node HTTP daemon-tagged image run and HTTP probe; Python HTTP run and
probe; static nginx image read-only run and probe; LingoQL adapter image build,
tag and probe). Evidence: [reports/docker-readiness-evidence.json](reports/docker-readiness-evidence.json).

## Benchmarks

Measured on the same Apple Silicon macOS arm64 machine (8 logical CPUs, 16 GB
RAM) on 2026-12-28. Raw data, logs and CSV are in `benchmarks/results/`.
Host model, CPU brand, exact RAM and kernel version are not stored.

### Node fixture: LingoPack vs Railpack vs Nixpacks

`node-cli` is a zero-dependency Node script. "Cold" means no builder cache
for the build; "warm" reuses the builder's cache. Lower is better.

| Builder | Output | Cold median | Cold runs | Warm median | Warm runs |
|---------|--------|------------:|----------:|------------:|----------:|
| LingoPack 0.1.1 (native macOS sandbox) | macOS payload (150 B) | 556 ms | 3 | 505 ms | 3 |
| LingoPack 0.1.1 (Docker + image export) | Docker image archive | 9,211 ms | 3 | 8,047 ms | 3 |
| Railpack 0.46.2 | Docker image | 40,082 ms | 1 | 3,976 ms | 3 |
| Nixpacks 1.41.0 | Docker image (~929 MB incl. base) | 654,000 ms | 1 | 1,875 ms | 3 |

What these numbers mean:

- LingoPack Docker cold and warm include `docker run` build stages,
  `docker build` for the final image and `docker save` of the archive.
- Railpack cold used `--no-cache` with its base/toolchain layers already
  pulled. Nixpacks cold was the first full build and includes first-time
  Docker image pulls, nixpkgs/Nix store downloads and image export; treat that
  number as a first-run cost, not steady state.
- Only the Node fixture was compared across tools. Nixpacks/Python, Go and
  other language comparisons were not completed and are not claimed.
- These are not universal rankings. Warm cache reuse makes Nixpacks and
  Railpack faster than LingoPack Docker on this fixture; LingoPack's native
  sandbox is faster because it runs no container build.

![Node build time, warm cache](assets/benchmarks/competitor-warm-ms.png)

![Node build time, cold/first run](assets/benchmarks/competitor-cold-ms.png)

### LingoPack native fixture results (3 runs each)

| Fixture | Cold median | Warm median | Payload bytes |
|---------|------------:|------------:|--------------:|
| c-cli | 361 ms | 301 ms | 33,424 |
| cpp-cli | 628 ms | 363 ms | 36,208 |
| custom-build | 356 ms | 351 ms | 58 |
| go-cli | 424 ms | 304 ms | 1,571,202 |
| java-cli | 823 ms | 514 ms | 761 |
| make-c | 4,607 ms | 3,962 ms | 33,424 |
| multi-service | 2,532 ms | 2,532 ms | 106 |
| node-cli | 556 ms | 505 ms | 150 |
| perl-cli | 393 ms | 404 ms | 81 |
| python-cli | 2,363 ms | 2,344 ms | 424,998 |
| ruby-cli | 628 ms | 647 ms | 51 |
| rust-cli | 527 ms | 358 ms | 342,016 |
| shell-cli | 527 ms | 440 ms | 50 |
| static-site | 474 ms | 427 ms | 393 |
| swift-cli | 1,492 ms | 678 ms | 50,640 |

![LingoPack native cold and warm build times](assets/benchmarks/lingopack-cold-warm-ms.png)

Full local run: 90/90 runs succeeded. See
[reports/benchmark-report.md](reports/benchmark-report.md) for methodology
and caveats. Earlier v0.1.0 results are in git history.

## Security

Default policy is hardened: network denied during builds, non-root execution,
no-new-privileges, tenant-isolated signed cache, secret redaction and secret
scanning before cache/artifact export. Repository config can only tighten
policy; platform policy can be pinned with `--platform-policy`.

| Check (executed against the real CLI) | Result |
|---------------------------------------|--------|
| Read host file outside workspace | Denied |
| Write outside workspace | Denied |
| Network connection in hardened mode | Denied |
| Network with `--security-profile networked` | Allowed on Seatbelt and Docker |
| Secret in `LINGOPACK_SECRET_*` | Redacted in logs; artifact export blocked |
| External symlink in source | Rejected |
| LingoQL path traversal | Rejected, nothing written |
| Stage timeout | Process group killed, build failed |
| Artifact tampered after build | `lingopack verify` fails |
| Bare-metal without operator authorization | Rejected |
| Repo config weakens policy | Effective policy stays deny |
| Security report flags | Records configured controls, labels host enforcement as not independently audited |

macOS Seatbelt: 12/12 adversarial checks passed. Linux CI runs the same harness
on Bubblewrap (12/12, with explicit networked builds failing closed because
Bubblewrap is deny-only). Docker smoke test: build, image export, `docker load`,
and run container successfully; see `reports/docker-smoke-evidence.json`.

### How LingoPack compares on security

| Capability | LingoPack | Railpack 0.46.2 | Nixpacks 1.41.0 |
|------------|-----------|-----------------|-----------------|
| Builds run in isolated container/sandbox | Yes: Docker container by default where available, or native sandbox | BuildKit containers | Docker builds |
| Hardened container flags on build steps (read-only rootfs, cap-drop ALL, no-new-privileges, PID/CPU/memory limits) | Yes (Docker backend) | Not evaluated here | Not evaluated here |
| Network denied by default unless explicitly enabled | Yes | Not evaluated here | Not evaluated here |
| App-level signed cache with tenant/project namespaces | Yes | Not evaluated here | Not evaluated here |
| SBOM (SPDX + CycloneDX) and signed provenance | Yes | Not evaluated here | Not evaluated here |
| Local artifact verification (`lingopack verify`) | Yes | Not evaluated here | Not evaluated here |

Cells marked "Not evaluated here" mean we did not audit that tool's security
features in this release. They are not claims that those features are absent.
See [docs/security/threat-model.md](docs/security/threat-model.md) for LingoPack's
own limitations: Docker on Linux shares the host kernel, Docker Desktop uses a
Linux VM, Firecracker is not operational, network allowlists and Sigstore
keyless signing are not implemented.

## Cache isolation

Each user and project gets its own cache namespace:

- The local tenant id includes the OS user ID (Unix UID or Windows username +
  user profile hash).
- The project id is a hash of the application name and canonical source path.
- The namespace also includes platform, architecture, toolchain/image
  fingerprint, policy version and service scope. Trusted LingoQL builds use
  authenticated tenant claims and ignore the client `cache_key`.

So if user A and user B share a cache directory, or build two projects with the
same package name, their entries do not collide. Cache entries are signed and
bound to the namespace; copying an entry into another namespace is rejected.

## Languages tested

18 fixtures pass end-to-end on macOS arm64 (build, `lingopack verify`, and a
runtime smoke check): C, C++, custom build, Go, Java, Make/C, multi-service
Python + static, Node.js, Perl, Python, Ruby, Rust, Shell, static HTML/CSS,
Swift, Bash, Zsh and Tcl.

That is **not all 81 catalog entries**. The remaining catalog languages
(Kotlin, Scala, Groovy, .NET, Bun, Deno, PHP, Elixir, Gleam, Haskell, Zig, Dart,
Crystal, Objective-C, Assembly, COBOL, Fortran, Pascal, Lua, PowerShell, Nim,
D, Julia, R, OCaml, Clojure, Ada, Prolog, Smalltalk, Solidity, CUDA,
Verilog/SystemVerilog, etc.) were not executed end-to-end because their
compilers/toolchains are not installed on the evidence host. Their catalog
status remains `not run`; detection is not a support claim. TypeScript with
third-party packages and package-manager installs requiring network were also
not end-to-end tested. See [reports/language-compatibility.md](reports/language-compatibility.md).

## LingoQL commands explained

`lingopack lingoql` is a compatibility adapter for LingoQL jobs that send a
`RainbowBuildRequest` JSON message.

- `lingopack lingoql inspect-request request.json [--json]` **only parses and
  validates the request**. It prints the job id, framework, static flag, file
  count and total bytes, build/start command overrides, resource limits,
  timeout, whether a client `cache_key` is present, the suggested app name,
  and protocol/feature support. It does not write files, build anything, or
  touch the cache. Use it to diagnose a request before delegating it.
- `lingopack lingoql build-request request.json --output ./out --result result.json`
  materializes the request files into a private source tree, applies command/
  resource overrides, runs the build (hardened, network-denied), and writes a
  `RainbowBuildResult`. Add `--docker --image node:22-bookworm` to also build
  and load a runnable Docker image tagged `rainbow-build-<job_id>:latest`.
  Pass `--auth-context auth.json` with tenant claims
  for shared cache identity; without it each job gets an isolated namespace.
  A client-supplied `cache_key` is never trusted for cache access.
- `lingopack lingoql features [--json]` prints the protocol version and
  supported feature names.

Details: [docs/integration/lingoql.md](docs/integration/lingoql.md).

## Configuration example

```toml
[application]
name = "my-service"
version = "1.0.0"

[build]
command = "make release"
install_command = "make deps"   # optional; may need --security-profile networked

[artifacts]
directory = "dist"

[start]
command = "dist/my-service"
kind = "cli"                    # or server, api, static-site, etc.
```

Custom toolchains and verified archives are covered in
[examples/README.md](examples/README.md) and the [architecture docs](docs/architecture/overview.md).

## Development

Requirements: Rust 1.101.0 (pinned in `rust-toolchain.toml`), a C linker,
OpenSSL development headers on Linux, and Docker or Bubblewrap for sandboxed
execution.

```bash
cargo build --workspace --release
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
python3 tests/run_e2e.py target/release/lingopack
python3 tests/security/adversarial.py target/release/lingopack
python3 tests/docker_smoke.py target/release/lingopack node:22-bookworm
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
[SUPPORT.md](SUPPORT.md), and the [reports](reports/) directory for actual test
evidence.

## Documentation

- [Architecture](docs/architecture/overview.md) · [IR and planning](docs/architecture/ir-and-planning.md) · [Execution and artifacts](docs/architecture/execution.md)
- [Threat model](docs/security/threat-model.md) · [Limitations](docs/security/limitations.md)
- [LingoQL integration](docs/integration/lingoql.md)
- [Deployment](docs/deployment/production.md) · [Artifact layout](docs/deployment/artifacts.md)
- [Feature matrix](FEATURE_MATRIX.md) · [Roadmap](ROADMAP.md) · [Release report](reports/RELEASE_REPORT.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
