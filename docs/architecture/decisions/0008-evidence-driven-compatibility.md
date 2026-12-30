# ADR-0008: Evidence-driven compatibility claims and benchmarks

- Status: accepted
- Context: A broad provider catalog can be mistaken for verified support;
  benchmarks are often unverifiable marketing.
- Decision: separate recognition/detection from execution evidence. Catalog
  tests become passed only from actual executed fixtures recorded in
  `tests/verified.json`. Benchmarks publish raw reports, scripts, machine
  details, and failures; competitor comparisons use official checksum-verified
  release binaries where feasible.
- Consequences: matrix has many "not run" entries; claims are traceable and
  reproducible; evidence files are updated only by harnesses that actually ran.
