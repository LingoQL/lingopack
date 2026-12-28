# ADR-0002: Language-agnostic canonical BuildPlan IR

- Status: accepted
- Context: Native language build providers differ widely, but downstream
  scheduling, caching, sandboxing, and artifact export must be uniform.
- Decision: providers emit the same stage/artifact/runtime model, converted to
  a versioned canonical IR that is validated, hashed, and stored with artifacts.
- Consequences: uniform policy/caching and explainable plans; provider-specific
  logic must be expressed as commands/resources rather than custom executor
  paths; canonicalization changes require IR version bumps.
