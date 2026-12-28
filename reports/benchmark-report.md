# Benchmark report — v0.1.0

Evidence host: Apple M1 Pro, 8 logical CPUs, 16 GB RAM, macOS 26.7.3 arm64.
Harness: `lingopack benchmark run` (release binary) on 15 fixtures, 3 runs
each, cold and warm. Raw data: [`../benchmarks/results/lingopack-local.json`](../benchmarks/results/lingopack-local.json);
summary CSV: [`../benchmarks/results/benchmark-summary.csv`](../benchmarks/results/benchmark-summary.csv);
chart: [`../assets/benchmarks/lingopack-cold-warm-ms.png`](../assets/benchmarks/lingopack-cold-warm-ms.png).

## Methodology

- Cold: each run copies the fixture into a fresh scratch directory and uses a
  fresh cache root, state dir, and signing key. Warm: repeated run in the same
  scratch directory reusing only that run's cache.
- Command: `lingopack build <copy> --output <scratch>/lingopack-output --json
  --progress none --timeout 900`.
- Wall time measured by the harness around the CLI process. Max RSS/user CPU
  parsed from `/usr/bin/time` when available. Artifact bytes are payload
  directory size. Cold includes compiling/copying fixtures; warm reuses cache
  only for cacheable stages. Host toolchains were preinstalled; network was
  denied for hardened builds (fixtures are zero-dependency).
- 90/90 runs succeeded (15 fixtures × 2 modes × 3 runs).

## LingoPack median wall time (ms)

| Fixture | Cold | Warm | Cold RSS (KB) | Artifact bytes |
|---------|-----:|-----:|--------------:|---------------:|
| c-cli | 546 | 160 | 14256 | 33424 |
| cpp-cli | 86 | 79 | 14256 | 36208 |
| custom-build | 55 | 55 | 11360 | 58 |
| go-cli | 169 | 161 | 14128 | 1571202 |
| java-cli | 454 | 339 | 52112 | 761 |
| make-c | 6682 | 5620 | 36224 | 33424 |
| multi-service | 7012 | 2996 | 19680 | 106 |
| node-cli | 338 | 257 | 65808 | 150 |
| perl-cli | 87 | 91 | 11520 | 81 |
| python-cli | 4269 | 3371 | 19536 | 424998 |
| ruby-cli | 302 | 198 | 25664 | 51 |
| rust-cli | 174 | 142 | 29696 | 342016 |
| shell-cli | 60 | 85 | 11104 | 50 |
| static-site | 117 | 125 | 11376 | 393 |
| swift-cli | 417 | 395 | 35632 | 50640 |

These are small fixtures; fixed CLI/snapshot/signing/artifact costs and host
toolchain startup dominate. Warm wins are modest or absent for stages that are
cache-disabled, so LingoPack does not claim universal warm-build speedups.

## Competitor comparison status (measured facts only)

Competitor tools were obtained as official release binaries from GitHub:
Railpack `v0.46.2` (`railpack-v0.46.2-arm64-apple-darwin.tar.gz`) with
SHA-256 `e7247df2e6dadcf6d9dd67be818158b1241df6d8d1c62c9d13f13e46fcaa5476`
from the release `checksums.txt` verified; Nixpacks `v1.41.0`
(`nixpacks-v1.41.0-aarch64-apple-darwin.tar.gz`) with SHA-256
`0c6799690ad0b7328691fe3e457ec93ddc250ab229b7422fe8d8cb6ecc72a70c` verified
against the GitHub release asset digest. Docker Desktop 29.9.2 (linux/aarch64
VM) was available. They are external tools with different architectures
(Nixpacks builds Docker images, Railpack builds BuildKit images via a
privileged BuildKit container, LingoPack produces a local sandboxed payload),
so timings are not strictly apples-to-apples.

**Measured outcomes:** `reports/benchmark-competitor-notes.md` records the
exact commands, observed logs, successes/failures, and any completed raw JSON
for Railpack/Nixpacks/Docker. Only completed samples from that file should be
used for comparison claims; if a run did not complete, no timing is invented.
The Chart generator (`benchmarks/generate_charts.py`) automatically plots
successful competitor summaries if a verified report JSON exists.
