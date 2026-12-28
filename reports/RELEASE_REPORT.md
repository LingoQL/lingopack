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

- **Repository:** https://github.com/LingoQL/lingopack (public, Apache-2.0)
- **Tag:** `v0.1.2` → commit `63063bb5cfe137644dca5e1b862a75b321920def`
- **Release:** https://github.com/LingoQL/lingopack/releases/tag/v0.1.2

| Asset | Built by | Size | SHA-256 |
|-------|----------|-----:|---------|
| `lingopack-v0.1.2-aarch64-apple-darwin.tar.gz` | Local macOS arm64 release build | 3,310,203 | `26b6cbfa165bd18d8026280f57fca2865bc9a344b12831fe45506c49370c3ea6` |
| `lingopack-v0.1.2-x86_64-pc-windows-msvc.zip` | GitHub Actions Windows release workflow | 3,750,985 | `41144bd0c5247240fc8d2d7faf980c103205f27e2cc461ebe1792a0db9636c6c` |
| `lingopack-v0.1.2-x86_64-unknown-linux-gnu.tar.gz` | GitHub Actions Ubuntu release workflow | 3,720,880 | `685d684d68dc5ddd4377dba09cb5b766a6d2297ec90a8de6ccb1208b2ba72a04` |

- **CI (commit 63063bb):** run
  [`52364303172`](https://github.com/LingoQL/lingopack/actions/runs/52364303172)
  passed both Ubuntu and Windows jobs. Ubuntu ran formatting, strict clippy,
  92 tests, release build, Bubblewrap adversarial harness, Docker smoke test,
  and the new 13-check Docker readiness harness (all passed). Windows ran strict
  clippy, 92 tests, release build and installer validation.
- **Release workflow:** run
  [`52365063154`](https://github.com/LingoQL/lingopack/actions/runs/52365063154)
  completed success on tag `v0.1.2`: Linux and Windows builds passed and the
  publish job uploaded both archives and merged the three checksum lines.
- **Installer:** `sh install.sh` with default v0.1.2 downloaded the mac asset,
  verified SHA-256 `26b6cbfa...`, installed and the binary reported version
  `0.1.2`, build `v0.1.2`, Rust 1.101.0, git commit `63063bb...`. The
  checksum file downloaded from the release contains matching entries for all
  three assets.
- **LingoQL Deploy:** not modified. LingoPack 0.1.2 provides the CLI/adapter
  primitives needed for a later switch: arbitrary `--docker-tag`, daemon-only
  `--format docker-daemon`, `lingoql build-request --docker` producing
  `rainbow-build-<job_id>:latest`, and runnable images for Node, Python and
  static sites (all built, loaded, run and probed).
