# Benchmark report — LingoPack v0.1.3

Measured on 2026-12-28 on an Apple Silicon macOS arm64 host (8 logical CPUs,
16 GB RAM), Docker Desktop 29.9.2 (linux/arm64 VM). For privacy, reports do
not include the hardware model, CPU brand, exact memory, kernel release,
hostname or local user paths.

Raw data: [`../benchmarks/results/`](../benchmarks/results/) and
[`../benchmarks/results/benchmark-summary.csv`](../benchmarks/results/benchmark-summary.csv).

## Node fixture: LingoPack vs Railpack vs Nixpacks

Fixture: `node-cli` (zero-dependency Node script, prints one line). All three
Docker builders produce the same work product: a runnable Docker image loaded
in the Docker daemon. Lower is better.

| Builder | Version | Output | Cold median | Cold runs | Warm median | Warm runs |
|---------|---------|--------|------------:|----------:|------------:|----------:|
| LingoPack native macOS sandbox | 0.1.8 | macOS payload (150 B) | 592 ms | 3 | 388 ms | 3 |
| LingoPack Docker, image loaded in daemon | 0.1.8 | Docker image (`--format docker-daemon`) | 1,711 ms | 3 | 794 ms | 3 |
| Railpack | 0.46.2 | Docker image loaded into daemon | 40,082 ms | 1 | 3,976 ms | 3 |
| Nixpacks | 1.41.0 | Docker image (~929 MB incl. base) | 654,000 ms | 1 | 1,875 ms | 3 |

How each tool was run:

- Official Railpack and Nixpacks binaries were downloaded from GitHub releases
  and verified before use. Railpack SHA-256
  `e7247df2e6dadcf6d9dd67be818158b1241df6d8d1c62c9d13f13e46fcaa5476` matched
  release `checksums.txt`. Nixpacks SHA-256
  `0c6799690ad0b7328691fe3e457ec93ddc250ab229b7422fe8d8cb6ecc72a70c` matched
  the GitHub release asset digest.
- **Railpack:** privileged `moby/buildkit` container; `BUILDKIT_HOST=docker-container://lingopack-buildkit`.
  Cold: `railpack build <copy> --name <tag> --progress plain --no-cache`.
  Warm: same without `--no-cache`. Railpack exports a Docker image and loads
  it into the Docker daemon. Initial local-directory export (`--output`)
  stalled and was not used; image export completed and was measured.
- **Nixpacks:** `nixpacks build <copy> --name <tag>` (cold adds `--no-cache`).
  Cold number (654 s, measured with 1 s shell resolution) was the first full
  build on this host and includes Docker base image pulls, nixpkgs/Nix store
  downloads, npm install, and image export. Warm numbers (3 runs) reuse
  Docker/Nix build caches. The image includes the base image and toolchain,
  not just the app.
- **LingoPack Docker:** `lingopack benchmark run --fixtures <node-cli copy>
  --backend docker --format docker-daemon --runs 3 --modes cold,warm`.
  No `--image` flag was needed: the default Node base image was selected
  automatically (and is pulled on demand on a fresh host). Each run starts
  from a fresh scratch source tree; cold runs use `--no-cache` with a fresh
  cache and warm runs reuse the scratch cache. Build stages run with
  `docker run`; image export runs `docker build` and loads the image into the
  Docker daemon without writing `image.tar`. There is no external builder
  cache in LingoPack, so "warm" is still a full container build, not a cached
  container layer.
- **Portable archive export is not part of this table.** `--format docker`
  additionally runs `docker save` and hashes the ~400 MB image archive, which
  adds roughly 6–7 seconds on this host. It is an optional distribution
  feature, not the buildpack comparison workload.
- **LingoPack native:** `lingopack benchmark run --fixtures benchmarks/fixtures
  --backend sandbox-exec --runs 3 --modes cold,warm` (macOS Seatbelt).

Interpretation:

- On this Node fixture LingoPack is fastest in **both cold and warm** runs:
  native 592 ms / 388 ms; Docker daemon image 1.71 s / 0.79 s; Railpack
  40.1 s / 3.98 s; Nixpacks 654 s / 1.88 s. LingoPack Docker warm is ~5.0×
  faster than Railpack and ~2.4× faster than Nixpacks; cold is ~23.4× faster
  than Railpack and ~382× faster than Nixpacks (Nixpacks includes first-run
  downloads).
- Cold run counts differ (3 for LingoPack, 1 for Railpack/Nixpacks); warm has
  3 runs each. These are measured results for this host and fixture, not a
  guarantee for every project or language.
- Only `node-cli` was compared head-to-head across tools in this release.
  Other languages are measured natively below and are not claimed as
  cross-tool wins.

Charts:

- [`competitor-warm-ms.png`](../assets/benchmarks/competitor-warm-ms.png)
- [`competitor-cold-ms.png`](../assets/benchmarks/competitor-cold-ms.png)
- [`lingopack-cold-warm-ms.png`](../assets/benchmarks/lingopack-cold-warm-ms.png)

## LingoPack native fixture benchmark (3 runs each)

120/120 runs succeeded across 20 fixtures; see the README table for medians
and artifact sizes. Every cold run used a fresh source copy, cache, state dir and
signing key. Warm runs reused that scratch cache. RSS was ~103–105 MB on this
run for every fixture (including tiny scripts); we report it as measured
rather than guessing why.

New v0.1.1 fixtures `bash-cli`, `zsh-cli`, and `tcl-cli` passed the E2E
harness (18/18) but are not included in the 15-fixture timing table above.

## Reproduce

```bash
target/release/lingopack benchmark run --fixtures benchmarks/fixtures \
  --backend sandbox-exec --runs 3 --modes cold,warm \
  --output benchmarks/results/lingopack-local.json
python3 benchmarks/run_competitors.py --help
python3 benchmarks/generate_charts.py   # needs Pillow
```

The competitor harness is [`../benchmarks/run_competitors.py`](../benchmarks/run_competitors.py).