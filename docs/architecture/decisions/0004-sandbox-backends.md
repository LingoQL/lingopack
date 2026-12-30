# ADR-0004: Pluggable rootless execution backends with honest capability matrix

- Status: accepted; backend details updated 2026-12-30
- Context: isolation primitives differ per host; Docker Desktop is not accepted
  as the OCI backend; microVM is not ready.
- Decision: define an ExecutionBackend abstraction and backend capability
  probe. Use Docker where reachable, macOS Seatbelt, Linux Bubblewrap, and
  rootless Podman OCI with a synchronous cleanup guard and Linux CI lifecycle
  validation. The opt-in Firecracker backend implements a host lifecycle,
  per-run workspace disk and shipped vsock guest agent, requires KVM/e2fsprogs
  and an operator-provisioned kernel/rootfs, and fails closed when unavailable;
  its KVM boot lifecycle is validated by the dedicated KVM integration suite
  before hosted use. Bare metal only trusted. Report availability and residual risks via
  `info --backends` and `doctor`.
- Consequences: Linux backends require CI or target Linux validation; no
  privileged daemon or Docker socket usage inside builds; microVM production
  claims remain withheld until the KVM integration suite and escape tests pass.
