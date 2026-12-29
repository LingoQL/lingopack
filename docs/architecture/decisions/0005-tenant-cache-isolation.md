# ADR-0005: Content-addressed, tenant-scoped, signed local cache

- Status: accepted
- Context: Build caching must not leak or poison across tenants; cache keys
  must include security-policy and toolchain identity.
- Decision: stage keys hash source/plan/stage/dependency keys, target,
  policy, toolchain fingerprint, relevant inputs and non-secret env. Namespaces
  derive from trusted identity + platform/arch/toolchain/policy. Entries are
  Ed25519-signed, verified against namespace binding, atomically published
  under locks, pinned during reads, secret-scanned before put.
- Consequences: strong isolation and tamper detection; no remote sharing in
  0.0.1; local keys protect against at-rest modification but not a compromised
  same-user host.
