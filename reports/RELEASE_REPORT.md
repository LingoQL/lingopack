# LingoPack v0.1.3 release report

## Focus: standalone product surface and static hosting readiness

LingoPack is a standalone buildpack and CLI. This release separates optional
ecosystem-specific integration adapters from the public product:

- The published standalone CLI is built with default Cargo features. It has
  no ecosystem-specific subcommand, no ecosystem naming in `--help`,
  `version` or `upgrade` output, and does not depend on any organization
  service to run.
- Optional integration adapters are Cargo-feature-gated
  (`internal-adapters`), live outside the public documentation tree, and are
  not included in the standalone CLI or documented in the public README.
- Public test harnesses contain only standalone checks. Internal adapter
  checks have their own harness outside the public surface.

## Static sites and object storage

- `--format static-directory` builds the site and leaves the uploadable
  payload under `out/artifact/`; `out/metadata/` stays local. Users can sync
  `out/artifact/` to S3, Cloudflare R2, Google Cloud Storage, Azure Blob or
  any CDN origin with their preferred tool.
- Generated static nginx images place the same raw built files at `/app` and
  serve them from `/usr/share/nginx/html` on port 3000. `docker cp
  <container>:/app/. ./export/` produces an uploadable directory.
- `lingopack.toml` is excluded from plain static-site artifacts so build
  configuration is not published with the site.

## Docker image readiness evidence (macOS arm64, Docker Desktop)

`python3 tests/docker_readiness.py target/release/lingopack`: **12/12 passed**.
Raw evidence: [`docker-readiness-evidence.json`](docker-readiness-evidence.json).

| Check | Result |
|-------|--------|
| Node CLI: build in Docker, export `image.tar`, verify, `docker load`, run | Pass |
| Node HTTP service: daemon-only image with custom tag, run, GET / -> "hello from node http" | Pass |
| Python HTTP service: `python:3.12-bookworm`, daemon-only tagged image, run, GET / -> "hello from python http" | Pass |
| Static site: nginx image, read-only rootfs + tmpfs, GET / -> fixture title | Pass |
| Static images: raw files extracted from `/app` for object-storage export | Pass |
| Static directory artifact payload under `out/artifact/` | Pass |

Service containers ran with `--cap-drop ALL`, `no-new-privileges`, memory,
CPU and PID limits, and an explicit host port mapped to container port 3000.
Test images were removed after probing.

## Other verification

- 92 workspace tests pass (including optional internal adapter tests);
  standalone native and Windows strict clippy pass.
- Public adversarial harness (macOS Seatbelt): 11/11 passed.
- Optional internal adapter readiness harness: 6/6 passed locally (Node HTTP
  image + probe, static image + probe, raw `/app` extraction, path traversal
  rejection); evidence lives outside the public reports.
- 18 language fixtures pass E2E; 17 of 81 catalog records are marked
  integration-tested. The other 64 lack installed toolchains and are not
  claimed as tested.
- Version bumped to 0.1.3; installers default to v0.1.3.

## Publication and assets

- **Repository:** https://github.com/LingoQL/lingopack (Apache-2.0)
- **Tag:** `v0.1.3` → commit `30299e3bb666e5920c8aaf03cb2a5f6879fcfa2f`
- **Release:** https://github.com/LingoQL/lingopack/releases/tag/v0.1.3

| Asset | Built by | Size | SHA-256 |
|-------|----------|-----:|---------|
| `lingopack-v0.1.3-aarch64-apple-darwin.tar.gz` | Local macOS arm64 release build | 3,160,875 | `50cbfd7a12bf0afc7923029205444b8dc72be6e17e9fa4238ddb2679f21e3ab6` |
| `lingopack-v0.1.3-x86_64-pc-windows-msvc.zip` | GitHub Actions Windows release workflow | 3,559,023 | `ddcc0b1ab8d2f5ce198ba2315c68d20684f04a13cded722a1f3b199cad8850cf` |
| `lingopack-v0.1.3-x86_64-unknown-linux-gnu.tar.gz` | GitHub Actions Ubuntu release workflow | 3,543,114 | `6f5f4e2dd819f666cf6f4e263fb511f321bc6e5f5f01f00cb296eab02eb739c4` |

- **CI (commit 30299e3):** run
  [`52374977806`](https://github.com/LingoQL/lingopack/actions/runs/52374977806)
  passed both Ubuntu and Windows jobs. Ubuntu ran formatting, strict clippy,
  workspace tests, release build, Bubblewrap adversarial harness (11/11),
  Docker smoke test (5/5) and public Docker readiness harness (12/12). Windows
  ran strict clippy, tests, release build, installer validation and CLI smoke.
- **Release workflow:** run
  [`52375690804`](https://github.com/LingoQL/lingopack/actions/runs/52375690804)
  completed success on tag `v0.1.3`: Linux and Windows builds passed and the
  publish job uploaded the archives and merged the three checksum lines.
- **Installer:** `sh install.sh` with default v0.1.3 downloaded the mac asset,
  verified SHA-256 `50cbfd7a...`, installed and the binary reported version
  `0.1.3`, build `v0.1.3`, Rust 1.101.0, git commit `30299e3...`. Public
  `--help` and `version` contain no ecosystem integration naming.
- **Security workflow:** run
  [`52376459792`](https://github.com/LingoQL/lingopack/actions/runs/52376459792)
  passed: `cargo audit`, release build and Bubblewrap adversarial harness.
- **Final docs commit:** reruns CI with the live Windows installer pointed at
  published v0.1.3.