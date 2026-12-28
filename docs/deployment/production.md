# Production deployment guidance

LingoPack 0.1.0 is a pre-1.0 source release. A prudent production rollout:

1. **Pin a reviewed commit and build from source** or verify release checksums
   before installing (`install.sh` verifies published SHA-256 and refuses
   unverified downloads).
2. **Run `lingopack doctor --security --json`** on every worker image and
   include the result in deployment health checks. Treat a missing hardened
   backend as fatal; never fall back to bare metal for untrusted source.
3. **Pin platform policy** with `--platform-policy` (see
   `policies/default-platform.toml`) and restrict org/project policies so
   repository config cannot weaken them.
4. **Network**: keep hardened builds network-denied. Enable
   `--security-profile networked` only for explicitly approved dependency
   installation jobs, preferably on dedicated workers. Network allowlists are
   not implemented in 0.1.0.
5. **Secrets**: pass only through `LINGOPACK_SECRET_*` (delivered to stages as
   the suffix name, e.g. `LINGOPACK_SECRET_TOKEN` → `TOKEN`). Use ephemeral
   secrets, never bake them into artifacts; exports scan and block registered
   secret values.
6. **Signing**: protect the local Ed25519 signing key and pin
   `public-key.hex` in deployment verification. Keyless signing/KMS is not
   implemented.
7. **Cache**: place `LINGOPACK_CACHE_DIR` on a host-local, user-writable
   volume; verify with `lingopack cache verify` and repair corrupt entries.
   Remote/shared cache tiers are not implemented.
8. **Workers**: run as non-root unprivileged users. On Linux, validate the
   Bubblewrap/OCI backends on your distribution before production use; these
   were not executed on the macOS evidence host. Never expose the Docker
   socket to builds.
9. **Observability**: use structured logs with redaction enabled, retain build
   records, and archive `metadata/` for audit.
10. **Deployment**: use `deployment-contract.json` to derive runtime commands,
    working directories, env, ports and healthcheck. LingoPack builds artifacts;
    process supervision, registry push, routing, and rolling deploys are
    platform responsibilities (for LingoQL, see the integration guide).
11. **LingoQL**: run the adapter command or link the crate with authenticated
    tenant identity; do not trust client `cache_key`. The orchestration
    server protocol is not included.
