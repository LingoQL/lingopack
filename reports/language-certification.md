# Tier-1 language certification report

Generated: `2026-12-31T13:50:28.964727+00:00`

- Config: [`certification/tier1.json`](../certification/tier1.json)
- Runner: [`tests/language_certification.py`](../tests/language_certification.py)
- Backend: `docker`; certified platform(s): `linux/amd64`
- Platform observed: `linux/arm64` (certified: False)
- Scope: `local-subset`; complete: `False`
- Binary: `target/release/lingopack`

## Summary

- Tier-1 languages: 32; Tier-1 fixtures: 34
- Selected: 8; passed: 8; failed: 0
- Non-certified fixtures retained in config: 63 (pending: 49, excluded: 14)

## Certification checks

| Language | Fixture | Image | Build | Verify | Digest | Smoke | Warm cache | Reproducible | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Rust | `rust-cli` | `rust:1-bookworm` | pass | pass | `796d517dfb4f` | pass (docker) | pass (1 hit/0 miss) | pass [required] | **PASS** |
| C | `c-cli` | `gcc:15-bookworm` | pass | pass | `6c343fa11442` | pass (docker) | pass (1 hit/0 miss) | pass [required] | **PASS** |
| Go | `go-cli` | `golang:1-bookworm` | pass | pass | `064044664379` | pass (docker) | pass (1 hit/0 miss) | pass [required] | **PASS** |
| JavaScript (Node.js) | `node-cli` | `node:26-bookworm` | pass | pass | `8d78eb38bced` | pass (docker) | pass (1 hit/0 miss) | pass [required] | **PASS** |
| Python | `python-cli` | `python:3.15-bookworm` | pass | pass | `136df4cf599c` | pass (docker) | pass (1 hit/0 miss) | pass [observed] | **PASS** |
| Java | `java-cli` | `eclipse-temurin:27-jdk` | pass | pass | `1de924de00d5` | pass (docker) | pass (1 hit/0 miss) | FAIL [observed] | **PASS** |
| Ruby | `ruby-cli` | `ruby:4-bookworm` | pass | pass | `df4fd51b679f` | pass (docker) | pass (1 hit/0 miss) | pass [required] | **PASS** |
| PHP | `php-cli` | `php:8.6-cli-bookworm` | pass | pass | `676484a7854c` | pass (docker) | pass (1 hit/0 miss) | pass [required] | **PASS** |

`Digest` is the first 12 hex characters of the artifact digest recorded in the JSON report.

## Evidence method

- **build**: lingopack build --backend docker --format directory --format docker-daemon --docker-tag <tag> --output <dir> --json exits 0 with success=true and produces both the verified artifact tree and the docker-daemon image.
- **verify**: lingopack verify <output dir> --json reports signature_verified=true, checksums_verified=true, provenance_verified=true and artifact_digest equal to the build artifact_digest.
- **digest**: the artifact_digest from the build JSON is recorded per fixture; a warm rebuild must report the same artifact_digest (digest_stable=true).
- **runtime_smoke**: docker smoke: the deployment-contract runtime command runs in the exported image with --network none and --read-only and its stdout contains expected_stdout. Artifact smoke: run_e2e.smoke() validates the artifact tree for static sites, build-system, custom-build and multi-service fixtures.
- **cache_warm_hit**: a second build of the same fixture against the same content-addressed cache reports cache.hits >= 1 (at least one stage is a cache hit) and no build failure.
- **reproducibility**: lingopack verify-reproducibility <build id> --json is run after the warm build: a fresh-cache rebuild must report identical=true and equal digest_a/digest_b. It is gating where languages[].reproducibility == "required" and recorded as an observation where it is "observed". Toolchain outputs that may embed timestamps or build ids (JVM, .NET, Swift, Go, Python, package managers) use "observed".
- **platform**: the report records docker OSt/architecture; the merge gate requires the certified platform linux/amd64.

## Non-certified fixtures retained

All other fixtures remain in `tests/docker_fixture_manifest.json` and the full 97-fixture catalog is unchanged.
`certification/tier1.json` lists each non-certified fixture with `status` (`pending` or `excluded`) and a reason.

## Reproduce

```bash
python3 tests/language_certification.py --binary target/release/lingopack   # full Tier-1 matrix
python3 tests/language_certification.py --shard 0/8 --output reports/language-certification-shard-0.json
python3 tests/language_certification.py --merge reports/language-certification-shard-*.json
```

