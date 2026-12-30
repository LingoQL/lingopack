# Production deployment guidance

LingoPack 0.0.1 is a pre-1.0 source release. A prudent production rollout:

1. **Pin a reviewed commit and build from source** or verify release checksums
   before installing (`install.sh` verifies published SHA-256 and refuses
   unverified downloads).
2. **Run `lingopack doctor --security --json`** on every worker image and
   include the result in deployment health checks. Treat a missing hardened
   backend as fatal; never fall back to bare metal for untrusted source.
3. **Pin platform policy** with `--platform-policy` (see
   `policies/default-platform.toml`) and restrict org/project policies so
   repository config cannot weaken them.
4. **Network**: network-free builds stay hardened and network-denied.
   Dependency-install and package-manager stages (including Corepack-free
   pnpm/yarn provisioning and a custom `install_command`) automatically select the networked
   profile when platform policy permits; to force fully network-free builds,
   pin the hardened profile in platform policy, set `profile = "hardened"`
   in repository config, or pass `--offline`. On Docker workers, restrict
   egress with `[security] network = { allowlist = [...] }` and an explicit
   networked profile; the host-controlled gateway blocks private/metadata
   ranges and logs allow/deny audit records. Other backends fail closed for
   allowlist policies.
5. **Secrets**: pass only through `LINGOPACK_SECRET_*` (delivered to stages as
   the suffix name, e.g. `LINGOPACK_SECRET_TOKEN` → `TOKEN`). Use ephemeral
   secrets, never bake them into artifacts; exports scan and block registered
   secret values.
6. **Signing**: protect the local Ed25519 signing key and pin
   `public-key.hex` in deployment verification. Keyless signing/KMS is not
   implemented.
7. **Cache**: place `LINGOPACK_CACHE_DIR` on a host-local, user-writable
   volume; verify with `lingopack cache verify` and repair corrupt entries.
   For a shared L2, mount a trusted shared filesystem at
   `LINGOPACK_SHARED_CACHE_DIR`; entries stay tenant-namespaced and signed,
   but the shared root's signing key must be protected and write access
   restricted to trusted workers. Object-store/HTTP L2 replication is available via
   `LINGOPACK_REMOTE_CACHE_URL` with trusted Ed25519 reader keys. Use `--image-pull always` (or a periodic prewarm/cron) to
   refresh mutable base-image tags; build stages never pull.
8. **Workers**: run as non-root unprivileged users. On Linux, validate the
   Bubblewrap/OCI backends on your distribution before production use; these
   were not executed on the macOS evidence host. Never expose the Docker
   socket to builds. Firecracker microVMs require KVM, e2fsprogs and a
   trusted provisioned kernel/rootfs with `/opt/lingopack/guest-init`; verify
   their boot/cleanup lifecycle before production use.
9. **Distributed coordinator**: `lingopack coordinator` exposes an
   unauthenticated plain-HTTP API with in-memory state. Bind it to loopback or
   place it behind mutual TLS / a private authenticated proxy; do not expose
   it to untrusted networks. Use worker cache/project IDs to get cache-aware
   placement and `lingopack verify-reproducibility --coordinator ... --workers
   w1,w2` to verify artifact identity across machines.
9. **Observability**: use structured logs with redaction enabled, retain build
   records, and archive `metadata/` for audit.
10. **Deployment**: use `deployment-contract.json` to derive runtime commands,
    working directories, env, ports and healthcheck. LingoPack builds artifacts;
    process supervision, registry push, routing, and rolling deploys are
    platform responsibilities. Optional integration adapters must supply
    authenticated tenant identity themselves and never trust client cache keys.
