# ADR-0001: Rust workspace of small, single-purpose crates

- Status: accepted
- Context: LingoPack needs memory-safe core logic, strong types for plans and
  policy, deterministic serialization, and clear boundaries for security review.
- Decision: implement as a Cargo workspace with small crates and dependencies
  flowing toward `lingopack-core`; keep CLI, adapter, and benchmark crates thin.
- Consequences: independent unit testing and reasoning; more crates and some
  boilerplate; internal APIs are pre-1.0 and may change.
