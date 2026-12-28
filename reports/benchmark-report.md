# Benchmark report — LingoPack v0.1.1

Measured on 2026-12-28 on an Apple Silicon macOS arm64 host (8 logical CPUs,
16 GB RAM), Docker Desktop 29.9.2 (linux/arm64 VM). For privacy, reports do
not include the hardware model, CPU brand, exact memory, kernel release,
hostname or local user paths.

Raw data: [`../benchmarks/results/`](../benchmarks/results/) and
[`../benchmarks/results/benchmark-summary.csv`](../benchmarks/results/benchmark-summary.csv).

## Node fixture: LingoPack vs Railpack vs Nixpacks

Fixture: `node-cli` (zero-dependency Node script, prints one line).

| Builder | Version | Output | Cold median | Cold runs | Warm median | Warm runs |
|---------|---------|--------|------------:|----------:|------------:|----------:|
| LingoPack native macOS sandbox | 0.1.1 | macOS payload (150 B) | 556 ms | 3 | 505 ms | 3 |
| LingoPack Docker + image export | 0.1.1 | Docker image archive (`image.tar`) | 9,211 ms | 3 | 8,047 ms | 3 |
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
  --backend docker --image node:22-bookworm --format docker --runs 3 --modes cold,warm`.
  Each run starts from a fresh scratch source tree; cold runs use a fresh
  cache and warm runs reuse the scratch cache. Build stages run with
  `docker run`; image export runs `docker build` and `docker save`. There is
  no external builder cache in LingoPack, so "warm" is still a full container
  build plus image export, not a cached container layer.
- **LingoPack native:** `lingopack benchmark run --fixtures benchmarks/fixtures
  --backend sandbox-exec --runs 3 --modes cold,warm` (macOS Seatbelt).

Interpretation:

- Steady-state warm: Nixpacks (1.9 s) and Railpack (4.0 s) are faster than
  LingoPack Docker (8.0 s) on this tiny fixture. LingoPack native is fastest
  (0.5 s) because it does not build or export a container image.
- Cold/first-run: LingoPack Docker 9.2 s, Railpack 40.1 s, Nixpacks 654 s
  (first-run downloads included). Cold run counts differ (3 vs 1 vs 1); do not
  treat this as a statistically strong ranking.
- Only `node-cli` was compared across tools. Other language comparisons were
  not completed and are not claimed. Outputs differ: Railpack/Nixpacks produce
  Docker images loaded into Docker; LingoPack Docker additionally saves a
  loadable `image.tar`; LingoPack native produces a payload for direct use.

Charts:

- [`competitor-warm-ms.png`](../assets/benchmarks/competitor-warm-ms.png)
- [`competitor-cold-ms.png`](../assets/benchmarks/competitor-cold-ms.png)
- [`lingopack-cold-warm-ms.png`](../assets/benchmarks/lingopack-cold-warm-ms.png)

## LingoPack native fixture benchmark (3 runs each)

90/90 runs succeeded across 15 fixtures; see the README table for medians and
artifact sizes. Every cold run used a fresh source copy, cache, state dir and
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
