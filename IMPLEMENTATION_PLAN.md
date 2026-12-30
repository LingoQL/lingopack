# Implementation plan and delivery ledger

This ledger records the phases used to build LingoPack 0.1.0. It is a status
document, not a claim that future work is complete.

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Workspace, toolchain, shared model/error/IR foundations | Complete |
| 1 | Detector + providers (native, table, build-system, catalog) | Complete: 81 records; only executed fixtures count as integration-tested |
| 2 | Planner/config overrides/custom toolchains/multi-service | Complete, tested |
| 3 | Policy engine, precedence, bare-metal authorization | Complete, tested |
| 4 | Security primitives (paths, archives, secrets, snapshots) | Complete, tested |
| 5 | Sandbox backends + bounded process runtime | Seatbelt executed; Bubblewrap/OCI implemented unexecuted locally; microVM config/preflight only; bare metal trusted gate |
| 6 | Toolchains (verified Node/Go downloads, bundles, resolution) | Complete; live Node 22.24.0 and Go 1.27.5 installs verified |
| 7 | Cache (identity, keys, signed CAS, GC, verify/repair, secret scan) | Complete, tested |
| 8 | Artifacts (seal, SBOM, provenance, signing, bundle, OCI, verify, reproducibility) | Complete, tested |
| 9 | Logging + executor (DAG, cache, sandbox, export, build records, cancel) | Complete; 15 fixtures E2E; OCI cancel cleanup documented best-effort |
| 10 | Optional internal integration adapter (feature-gated; outside standalone CLI) | Present under `integrations/`; excluded from public binary/docs |
| 11 | CLI (all commands, info/doctor, benchmark, upgrade, completions) | Complete, exercised; strict clippy/fmt clean |
| 12 | Fixtures + E2E harness + evidence overlay | Complete: 15/15 pass build+verify+smoke; `tests/verified.json` updated |
| 13 | Adversarial security harness + report | Complete: 12/12 pass on macOS Seatbelt |
| 14 | Benchmarks + charts + competitor comparison | LingoPack 90/90 runs and chart complete; competitor attempts recorded in benchmark report (only actual results) |
| 15 | Documentation, license, ADRs, community, CI, installer, templates | Complete in repo |
| 16 | Git init, secret scan, public GitHub repo, tag/release, install verification | Pending (see release report for exact publication status) |
| 17 | Post-release: Linux CI validation, package-manager fixtures, Sigstore, allowlists, remote cache, microVM, orchestration server | Roadmap (not 0.1.0 implementation) |

## Working agreements

- Fail closed on unavailable isolation; no silent bare-metal fallback.
- Update compatibility evidence only from actual harness runs.
- Verify third-party release binaries against published checksums/digests
  before executing them in benchmarks.
- Never claim CI, cross-platform, or benchmark results that were not observed.