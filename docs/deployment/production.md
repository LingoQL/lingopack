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
   ranges and logs allow/deny audit records. For high-assurance egress set
   `LINGOPACK_EGRESS_STRICT=1`, enable the DNS sinkhole with
   `LINGOPACK_EGRESS_DNS_SINKHOLE=1` where the gateway can bind port 53, and
   set `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1`. TLS payloads stay end-to-end
   encrypted; only destination and ClientHello SNI are allowlisted. Other
   backends fail closed for allowlist policies.
5. **Secrets**: pass only through `LINGOPACK_SECRET_*` (delivered to stages as
   the suffix name, e.g. `LINGOPACK_SECRET_TOKEN` → `TOKEN`). Use ephemeral
   secrets, never bake them into artifacts; exports scan and block registered
   secret values.
6. **Signing**: protect the local Ed25519 signing key and pin
   `public-key.hex` in deployment verification. For centralized signing use
   `lingopack signing serve` with built-in TLS (and mTLS when
   `LINGOPACK_SIGNING_TLS_CLIENT_CA` is set), protected audit with
   `LINGOPACK_SIGNING_AUDIT_FAIL_CLOSED=1`, and an operator-managed KMS bridge
   via `LINGOPACK_SIGNING_KMS_COMMAND` when required. The sample AWS bridge is
   example-only and not live-tested; local key-ring revoke/retire does not
   disable an external KMS key. Built-in Sigstore keyless/transparency signing
   is not implemented (optional `--cosign` delegates to an operator-supplied
   CLI). Verification without a pinned trusted key proves internal consistency,
   not signer identity.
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
9. **Distributed coordinator**: `lingopack coordinator` requires bearer
   authentication by default (HMAC `lp1` or asymmetric Ed25519 `lp2` tokens,
   with previous-key rotation overlap) and requires TLS for non-loopback
   listeners. For production use PostgreSQL (`LINGOPACK_COORDINATOR_DATABASE_URL`
   with `sslmode=verify-full` or `require`; plaintext to remote databases is
   refused unless explicitly opted out) and plan for multiple coordinator
   processes. Without a database URL, state and rate limits are in-process and
   non-persistent. Built-in TLS authenticates the server only (no
   client-certificate mTLS); isolate the coordinator on a private network or
   put it behind an authenticated TLS terminator. The coordinator does not
   transfer artifact payloads, so workers must share artifact storage. Test
   network partitions and clock skew in your environment. Use worker
   cache/project IDs for placement and `lingopack verify-reproducibility
   --coordinator ... --workers w1,w2` to verify artifact identity across
   workers.
10. **Observability**: use structured logs with redaction enabled, retain build
    records, and archive `metadata/` for audit.
11. **Deployment**: use `deployment-contract.json` to derive runtime commands,
    working directories, env, ports and healthcheck. LingoPack builds artifacts;
    process supervision, registry push, routing, and rolling deploys are
    platform responsibilities. Optional integration adapters must supply
    authenticated tenant identity themselves and never trust client cache keys.
