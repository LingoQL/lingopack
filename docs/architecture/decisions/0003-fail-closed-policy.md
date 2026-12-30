# ADR-0003: Fail-closed policy and explicit security profiles

- Status: accepted
- Context: Repository-controlled configuration untrusted; users expect secure
  defaults while needing network for dependency installs.
- Decision: default standalone profile is hardened with network denied and
  tenant cache isolation. Admin platform policy is the hard ceiling; repo config
  can only tighten. When a plan contains stages that declare registry access
  (dependency installs, Node package-manager provisioning for pnpm/yarn, custom `install_command`),
  the planner transparently evaluates the networked profile for that build if
  policy permits it; users do not have to pass `--security-profile networked`.
  An explicit hardened profile, repository-pinned hardened config, `--offline`,
  `--network deny`, or a policy disabling networked builds still fails closed.
  Unknown/unavailable isolation mechanisms return errors, never fallback.
- Consequences: dependency installations work out of the box while
  network-free builds stay hardened. Host-controlled network allowlists are
  enforced by the Docker backend via an internal network and gateway sidecar;
  OCI, Seatbelt, Bubblewrap and microVM fail closed for allowlist policies.
  Bare metal requires operator-only authorization.
