# LingoPack v0.1.2 release report

## Focus: Docker image readiness for a future Railpack replacement

LingoPack 0.1.1 already built in Docker containers and exported image archives.
0.1.2 adds the remaining pieces needed for a LingoQL Deploy build-validation
flow, without modifying LingoQL Deploy:

- `--docker-tag <ref>` sets the output image reference.
- `--format docker-daemon` builds and loads an image into the Docker daemon
  without writing a large `image.tar` archive.
- `lingoql build-request --docker [--image <base>] [--docker-tag <ref>]`
  builds and loads a runnable image; default tag is
  `rainbow-build-<job_id>:latest`, matching LingoQL Deploy's Railpack flow.
- Static sites export a runnable `nginx:1.27-alpine` image serving on port
  3000, working with a read-only root filesystem and `/tmp` tmpfs.
- `tests/docker_readiness.py` runs 13 real container checks.

## Docker readiness evidence (macOS arm64, Docker Desktop 29.9.2)

`python3 tests/docker_readiness.py target/release/lingopack`: **13/13 passed**.
Raw evidence: [`docker-readiness-evidence.json`](docker-readiness-evidence.json).

| Check | Result |
|-------|--------|
| Node CLI: build in Docker, export `image.tar`, verify, `docker load`, run | Pass |
| Node HTTP service: build, daemon-only image tagged `rainbow-build-node-http-test:latest`, run, GET / -> "hello from node http" | Pass |
| Python HTTP service: build with `python:3.12-bookworm`, daemon-only tagged image, run, GET / -> "hello from python http" | Pass |
| Static site: nginx image, read-only rootfs + tmpfs, GET / -> fixture title | Pass |
| LingoQL adapter `build-request --docker`: result success, tag `rainbow-build-lingoql-readiness-job-1:latest`, container run + HTTP probe | Pass |

All service containers were run with `--cap-drop ALL`,
`no-new-privileges`, memory/CPU/PID limits and an explicit host port mapped to
container port 3000. The test images were removed after probing.

## Other verification

- 92 Rust tests pass; native and Windows strict clippy pass; `cargo audit`
  passes (security workflow green on the preceding release commit).
- 18 language fixtures pass E2E; 17 of 81 catalog records are marked
  integration-tested (the other 64 still lack installed toolchains — not
  claimed as tested).
- Version bumped to 0.1.2; installers default to v0.1.2; workflows unchanged
  except Linux CI also pulls Python/nginx images and runs the readiness harness.

## Publication and assets

See the GitHub release page for v0.1.2 assets, checksums, and final CI run
links.
