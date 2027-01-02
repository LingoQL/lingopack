# Docker & optimized images

## Builder image vs runtime image

LingoPack runs build stages inside a full language toolchain image, then exports an image based on a runtime image:

| Project | Builder image (default) | Standard runtime base | Optimized runtime base |
|---------|-------------------------|-----------------------|------------------------|
| Node / JS / TS | `node:26-bookworm` | `node:26-bookworm` | `node:26-bookworm-slim` |
| Python | `python:3.15-bookworm` | same | `python:3.15-slim-bookworm` |
| Ruby | `ruby:4-bookworm` | same | `ruby:4-slim-bookworm` |
| Java/JVM | `eclipse-temurin:27-jdk` | same | `eclipse-temurin:27-jre` |
| Rust/Go/C/C++/Zig | `rust:1-bookworm`, `golang:1-bookworm`, `gcc:15-bookworm`, … | same | `debian:trixie-slim` |
| Static sites | toolchain image (Hugo/Jekyll/nginx/static) | `nginx:stable-alpine` | `nginx:stable-alpine` (already minimal) |

### Why build on `node:26-bookworm` and export on `node:26-bookworm-slim`?

The builder image provides the full toolchain: npm/pnpm/Yarn, shell, Python/build tools, compilers and headers needed for dependency installation and native modules. The runtime image only needs Node plus your built application and production dependencies. Slim images drop build tools to reduce size, startup and CVE surface, but using slim during the build can break projects that need build-only tools or system libraries. So `--optimized` changes the **runtime** base and production env defaults without changing how the project builds. If your project is proven to need no build-time tools, you can pass an explicit `--image` override.

## Image export formats

- `--format docker-daemon [--docker-tag APP:TAG]` — build/load an image in the local Docker daemon (image-only unless `--output DIR`).
- `--format docker [--output DIR]` — also save `image.tar` and metadata; archive caching keyed by artifact digest.
- `--format oci` — OCI layout export (tar layers, manifest/index, media types), no Docker daemon required.
- Default static site output / `--format static-directory` — publishable payload copy.
- `bundle` — `bundle.tar.gz`.

## `--optimized`

```bash
lingopack build . --format docker --optimized
lingopack build . --format docker-daemon --optimized --docker-tag my-app:optimized
lingopack build . --format docker --optimized --output ./out
```

Sets production env defaults (`NODE_ENV=production`, `PYTHONUNBUFFERED=1`, `PYTHONDONTWRITEBYTECODE=1`), non-root runtime ownership (UID 65532) and slimmer runtime bases where mapped. Base images are automatically pulled on demand. Missing runtime base images are prefetched **before** build stages with retries, so transient registry failures fail early instead of after a long build; `LINGOPACK_IMAGE_PULL_ATTEMPTS` (default 3) and `LINGOPACK_IMAGE_PULL_RETRY_DELAY_MS` tune retries.

## Warm image fast path

For image-only container builds (`--format docker-daemon`/`docker` without `--output`), if every stage cache key has a valid entry and the cached daemon image/base IDs match, LingoPack reuses the image without restoring stage caches or rerunning stages. This is all-provider and makes repeated deploy builds near-instant.

## Docker cache isolation

Containers run with a read-only rootfs, `--cap-drop ALL`, `no-new-privileges`, bounded PIDs/memory/CPU/files, tmpfs `/tmp`, only the private workspace mounted read-write, and no Docker socket. Provider cache environment paths (Cargo, Go, pip/uv, Bundler, Composer, Gradle, Mix/Hex, pub, Deno, Gleam, Hugo, npm/Yarn, NuGet/.NET, etc.) are workspace-absolute; the Docker backend injects workspace-local defaults for any unset cache variable so toolchains never write to read-only `/usr/local/cargo`, `/go`, or `/usr/local/bundle`.

## Host-controlled network egress allowlist

For builds that need limited network access, configure a domain/IP allowlist:

```toml
[security]
profile = "networked"
network = { allowlist = ["registry.npmjs.org", "*.githubusercontent.com", "203.0.113.10", "203.0.113.0/24"] }
```

The Docker backend starts a trusted gateway sidecar on an internal Docker network, attaches the build container only to that internal network, and injects proxy variables (including npm and Cargo proxy settings) with user-supplied proxy and `NO_PROXY` values cleared. The gateway accepts only allowlisted hostnames, `*.` subdomain wildcards and IP/CIDR destinations, resolves each hostname once and rejects any non-public address, then connects only to the validated resolved IP. Loopback, private, link-local, CGNAT and cloud-metadata ranges are always blocked. Allowed and denied requests are appended to `$LINGOPACK_STATE_DIR/egress-audit/egress-audit.jsonl`.

Allowlist entries may restrict destination ports with a `:port` suffix (for example `registry.npmjs.org:443`). The gateway derives the forwarded plain-HTTP `Host` from the validated request target (preventing shared-CDN virtual-host selection), bounds request headers and per-connection bytes, requires the TLS ClientHello SNI to match the CONNECT hostname and allowlist on HTTPS tunnels (mismatching/missing SNI is denied and audited; on IP-literal targets any present SNI must itself be allowlisted or equal the target IP, while missing SNI relies on the destination allowlist), and blocks IPv4-mapped/compatible, NAT64 and 6to4 ranges even when allowlisted. Set `LINGOPACK_EGRESS_MAX_BYTES` for a byte budget and `LINGOPACK_EGRESS_AUDIT_FAIL_CLOSED=1` to fail new requests closed if the audit log becomes unwritable. Set `LINGOPACK_EGRESS_DNS_SINKHOLE=1` for an always-REFUSED gateway DNS sinkhole that removes DNS-label exfiltration. Non-TLS CONNECT tunnels are denied by default (plain absolute-form HTTP proxying is unaffected); set `LINGOPACK_EGRESS_ALLOW_PLAIN_TUNNELS=1` to restore the legacy host-constrained relay. Optional Linux host hardening beyond Docker internal networks is provided by `scripts/harden-docker-egress-nftables.sh` (dry-run by default, not validated on macOS).

Allowlist enforcement is currently Docker-only; OCI, Seatbelt, Bubblewrap and microVM policies fail closed. The gateway checks the CONNECT destination and the unencrypted TLS ClientHello SNI before relaying, but TLS payload remains end-to-end encrypted and is not inspected; set `LINGOPACK_EGRESS_STRICT=1` to require SNI on IP-literal targets. Ensure the networked profile is active (`--security-profile networked` for custom stage egress; auto-networked install stages use it when configured). Never rely on repository config alone to grant network if your platform policy keeps hardened mode.

## Build confirmation and Docker

If you only need to prove a project builds (for example a delegated pre-deploy check), use `--build-confirmation`. It still runs build stages in the builder image, but does not build/save/load an image, copy artifacts, or pull the optimized runtime base image. See [Build confirmation](build-confirmation.html).
