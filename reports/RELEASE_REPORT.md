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

See the GitHub release page for v0.1.3 assets, checksums and CI run links.
Docker base images are not bundled by LingoPack: `node:22-bookworm`,
`python:3.12-bookworm`, `nginx:1.27-alpine` and other per-language images
must already be present on the host or supplied with `--image`.
