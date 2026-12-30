# Benchmark report — LingoPack v0.0.1

LingoPack native and Docker benchmarks below were refreshed on 2026-12-30
with the current release binary and the latest default base images. The
cross-tool Railpack/Nixpacks runs are from 2026-12-28 and kept as measured.
Host: Apple Silicon macOS arm64, 8 logical CPUs, 16 GB RAM, Docker Desktop
29.9.2 (linux/arm64 VM). Reports omit hardware model, CPU brand, exact memory,
kernel release, hostname, and local user paths.

Raw data: [`../benchmarks/results/`](../benchmarks/results/) and
[`../benchmarks/results/benchmark-summary.csv`](../benchmarks/results/benchmark-summary.csv).

## Node fixture: LingoPack vs Railpack vs Nixpacks

Fixture: `node-cli` (zero-dependency Node script, prints one line). All three
Docker builders produce a runnable Docker image; the LingoPack Docker row is
now the default image-only flow (`--format docker-daemon`, no `--output`)
measured 2026-12-30. Lower is better.

| Builder | Version | Output | Cold median | Cold runs | Warm median | Warm runs |
|---------|---------|--------|------------:|----------:|------------:|----------:|
| LingoPack native macOS sandbox | 0.0.1 | macOS payload (150 B) | 524 ms | 3 | 309 ms | 3 |
| LingoPack Docker, image-only latest default | 0.0.1 | Docker image (`docker-daemon`) | 1,566 ms | 3 | 331 ms | 3 |
| Railpack | 0.46.2 | Docker image loaded into daemon | 40,082 ms | 1 | 3,976 ms | 3 |
| Nixpacks | 1.41.0 | Docker image (~929 MB incl. base) | 654,000 ms | 1 | 1,875 ms | 3 |

How each tool was run:

- Official Railpack/Nixpacks binaries were verified against release checksums
  before use (Railpack SHA-256
  `e7247df2e6dadcf6d9dd67be818158b1241df6d8d1c62c9d13f13e46fcaa5476`;
  Nixpacks SHA-256
  `0c6799690ad0b7328691fe3e457ec93ddc250ab229b7422fe8d8cb6ecc72a70c`).
- **Railpack:** privileged `moby/buildkit` container;
  `BUILDKIT_HOST=docker-container://lingopack-buildkit`. Cold adds `--no-cache`;
  warm reuses BuildKit cache. It exports/loads a Docker image.
- **Nixpacks:** `nixpacks build <copy> --name <tag>` (cold adds `--no-cache`).
  Cold (654 s) was the first full build and includes base image/Nix store
  downloads, npm install, and image export. Warm runs reuse Docker/Nix caches.
- **LingoPack Docker:** `python3 benchmarks/run_docker.py --fixtures node-cli
  --variants standard --runs 3` (real `lingopack build --backend docker
  --format docker-daemon`, no `--output`, latest default image). Cold uses a
  fresh LingoPack cache per run; warm uses a populated cache after one untimed
  warm-up. Warm timed runs take the signed manifest + cached image/base ID
  fast path and do not extract stage caches. Docker daemon layer cache can
  persist across runs.
- **LingoPack native:** `lingopack benchmark run --backend sandbox-exec
  --runs 3 --modes cold,warm` on the 20-fixture native set (see below).
- Portable archive export (`--format docker` with `image.tar`) is not part of
  this comparison; it additionally runs `docker save` and hashing.

Interpretation:

- LingoPack is fastest in both cold and warm runs on this fixture. Native is
  524 ms / 309 ms; LingoPack Docker image-only is 1.57 s / 0.33 s; Railpack
  40.1 s / 3.98 s; Nixpacks 654 s / 1.88 s. LingoPack Docker warm is ~12×
  faster than Railpack and ~5.7× faster than Nixpacks on this measurement;
  cold comparisons remain affected by Nixpacks' first-run downloads and
  Railpack's BuildKit layer behavior.
- These are measured results for this host and fixture, not a universal
  guarantee. Only `node-cli` is compared head-to-head with other builders.

Charts:

- [`competitor-warm-ms.png`](../assets/benchmarks/competitor-warm-ms.png)
- [`competitor-cold-ms.png`](../assets/benchmarks/competitor-cold-ms.png)
- [`lingopack-cold-warm-ms.png`](../assets/benchmarks/lingopack-cold-warm-ms.png)

## LingoPack Docker build matrix (latest base images, image-only)

Raw: [`../benchmarks/results/lingopack-docker-matrix.json`](../benchmarks/results/lingopack-docker-matrix.json);
harness: [`../benchmarks/run_docker.py`](../benchmarks/run_docker.py).
All 112 samples succeeded across 10 fixtures, 2 variants (standard/optimized),
and cold/warm modes (40 summaries). CLI fixtures have 3 cold + 3 warm runs;
the realistic Next.js 16.4.6 fixture has 1 cold + 1 warm run per variant.

| Fixture | Standard cold | Standard warm | Optimized cold | Optimized warm | Standard image | Optimized image |
|---------|--------------:|--------------:|---------------:|---------------:|---------------:|----------------:|
| c-cli | 3,912 ms | 342 ms | 1,563 ms | 340 ms | 1,892.3 MB | 133.8 MB |
| go-cli | 6,406 ms | 330 ms | 5,054 ms | 331 ms | 1,183.0 MB | 135.8 MB |
| java-cli | 2,923 ms | 342 ms | 2,801 ms | 335 ms | 583.3 MB | 469.4 MB |
| next-mini | 70,368 ms | 982 ms | 75,991 ms | 967 ms | 2,050.8 MB | 838.0 MB |
| node-cli | 1,566 ms | 331 ms | 2,097 ms | 579 ms | 1,546.3 MB | 333.4 MB |
| php-cli | 1,769 ms | 333 ms | 1,509 ms | 361 ms | 732.3 MB | 732.3 MB |
| python-cli | 2,002 ms | 353 ms | 1,893 ms | 394 ms | 1,421.5 MB | 202.9 MB |
| ruby-cli | 1,541 ms | 321 ms | 1,660 ms | 324 ms | 1,436.6 MB | 300.0 MB |
| rust-cli | 3,346 ms | 375 ms | 1,737 ms | 352 ms | 1,964.9 MB | 134.2 MB |
| static-site | 1,709 ms | 872 ms | 1,743 ms | 891 ms | 96.2 MB | 96.2 MB |

Notes:

- Base images are the latest defaults in `tools/upgrade-config.json` (Node 24,
  Python 3.15, Java 27, PHP 8.6, Ruby 4, Go 1, Rust 1, GCC 15, nginx
  stable-alpine) and were pre-pulled before measurement.
- Warm runs for all non-static fixtures used the image-only fast path: every
  timed warm run verified signed stage manifests and live Docker image/base
  IDs and skipped cache extraction, giving ~320–580 ms medians for CLI
  fixtures and 982 ms for the 2 GB Next.js image vs 70.4 s cold. Static sites
  still produce their artifact output tree, so warm static runs restore caches
  and export (872 ms) without the image-only fast path.
- Cold times are local fresh-LingoPack-cache image builds, not cold Docker
  daemon pulls; Docker layer cache may persist across runs (C standard cold
  runs were 15.2 s, 3.9 s, 1.8 s as layers warmed).
- Optimized images are smaller where a runtime base is mapped (C/Go/Rust/
  Node/Python/Ruby/Next/Java); PHP and static currently map to the same image.

Charts:

- [`docker-cold-ms.png`](../assets/benchmarks/docker-cold-ms.png)
- [`docker-warm-ms.png`](../assets/benchmarks/docker-warm-ms.png)
- [`docker-image-size-mb.png`](../assets/benchmarks/docker-image-size-mb.png)

## LingoPack native fixture benchmark (3 runs each)

Raw: [`../benchmarks/results/lingopack-local.json`](../benchmarks/results/lingopack-local.json).
**120/120 runs succeeded across 20 fixtures** on 2026-12-30; warm median is
lower than cold on all 20. Every cold run used a fresh source copy, cache,
state dir, and signing key; warm runs reused that scratch cache. The native
set covers CLI/language fixtures runnable on macOS Seatbelt; the realistic
Next.js fixture is measured in the Docker matrix because Next/Turbopack
workers require the Docker backend on this host. See the README for the full
per-fixture table and artifact sizes.

## Next.js incremental benchmark

`benchmarks/run_incremental.py` measures cold, warm, source-edit L1, and
source-edit fresh-L1/shared-L2 scenarios on `benchmarks/fixtures/next-mini`;
the recorded single-sample report is
[`../benchmarks/results/next-mini-incremental.json`](../benchmarks/results/next-mini-incremental.json).
Separately, the Docker matrix above shows the realistic Next.js image-only
fast path: 70.4 s cold → 0.98 s warm (~72×) with validated signed stage
manifests and cached Docker image/base IDs.

## Reproduce

```bash
# Native 20-fixture suite (fresh cache/state per cold run)
target/release/lingopack benchmark run --fixtures benchmarks/fixtures \
  --backend sandbox-exec --runs 3 --modes cold,warm \
  --output benchmarks/results/lingopack-local.json

# Docker image-only matrix (standard vs optimized, latest defaults)
python3 benchmarks/run_docker.py --binary target/release/lingopack \
  --fixtures node-cli,python-cli,static-site,java-cli,php-cli,ruby-cli,go-cli,rust-cli,c-cli,next-mini \
  --variants standard,optimized --runs 3 \
  --output benchmarks/results/lingopack-docker-matrix.json

# Next.js incremental scenario
python3 benchmarks/run_incremental.py --binary target/release/lingopack --backend docker

# CSV + PNG charts (needs Pillow)
python3 benchmarks/generate_charts.py
```

The competitor harness is [`../benchmarks/run_competitors.py`](../benchmarks/run_competitors.py).
