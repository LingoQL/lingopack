# ADR-0003: Fail-closed policy and explicit security profiles

- Status: accepted
- Context: Repository-controlled configuration untrusted; users expect secure
  defaults while needing network for dependency installs.
- Decision: default standalone profile is hardened with network denied and
  tenant cache isolation. Admin platform policy is the hard ceiling; repo config
  can only tighten. `--security-profile networked` is an explicit opt-in.
  Unknown/unavailable isolation mechanisms return errors, never fallback.
- Consequences: hardened dependency installations require explicit opt-in;
  allowlists are modeled but fail closed until implemented; bare metal requires
  operator-only authorization.
