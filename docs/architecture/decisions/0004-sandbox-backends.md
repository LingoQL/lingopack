# ADR-0004: Pluggable rootless execution backends with honest capability matrix

- Status: accepted
- Context: isolation primitives differ per host; Docker Desktop is not accepted
  as the OCI backend; microVM is not ready.
- Decision: define an ExecutionBackend abstraction and backend capability
  probe. Use macOS Seatbelt in 0.0.1; implement Linux Bubblewrap and rootless
  Podman OCI with fail-closed preflight; keep Firecracker as fail-closed config
  model; bare metal only trusted. Report availability and residual risks via
  `info --backends` and `doctor`.
- Consequences: macOShost only verifies Seatbelt; Linux backends need CI; no
  privileged daemon or Docker socket usage; microVM claims are explicitly
  withheld.
