# LingoPack v0.0.1 release report

This release restarts the LingoPack version line at **v0.0.1** with the same
repository, package name and installation links.

- Version: 0.0.1
- Platform: macOS arm64 evidence host, Windows/Linux CI required checks
- Source of truth: `tests/verified.json`, `reports/e2e-evidence.json`
- Install: `install.sh` / `install.ps1` (`--version latest`, `--version v0.0.1`)
- Release assets: Linux x86_64/aarch64, macOS arm64, Windows x64/arm64

Key measured results on the evidence host:

| Workload | Result |
|---|---|
| `--format docker` Node archive | 9.34 s cold → 0.34–0.54 s cache hit (standard and optimized entries) |
| Node cross-tool (v0.0.1) | native / Docker image faster than Railpack and Nixpacks in measured runs; see `reports/benchmark-report.md` |
| Optimized Node image | 1.62 GB → 346 MB; Python 1.47 GB → 211 MB |
| E2E matrix | see `tests/verified.json` (fixture build + verify + runtime smoke on this host) |
| Dependency advisories | OSV `warn`/report and `fail` verified against a known vulnerable lockfile |
| Cache GC | LRU eviction + status metrics covered by unit tests and CLI smoke |
