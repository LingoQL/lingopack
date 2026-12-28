# Competitor security evaluation (Railpack 0.46.2 and Nixpacks 1.41.0)

Date: 2026-12-28. Host: Apple Silicon macOS arm64, Docker Desktop 29.9.2.
This is a feature/probe comparison, not an independent penetration test.
It records what was observed with the official binaries and what their CLI
surfaces expose.

## Commands inspected

- Railpack 0.46.2 `--help`: commands are `build`, `prepare`, `info`, `plan`,
  `schema`, `frontend`, `completion`. No artifact verification, SBOM,
  provenance-signing, or signed-cache command is present. Build runs through
  BuildKit (`railpack build` / `--cache-key` / `--cache-from` / `--no-cache`).
- Nixpacks 1.41.0 `--help`: commands are `plan`, `detect`, `build`. No
  artifact verification, SBOM, provenance-signing, or signed-cache command is
  present. Build runs through Docker; cache controls are `--cache-key`,
  `--no-cache` and `--incremental-cache-image`.

## Executed probes

### Nixpacks 1.41.0

- Build command override `id`, on `tests/fixtures/node-cli`:
  BuildKit log line `uid=0(root) gid=0(root) groups=0(root)`. The build step
  runs as root with default capabilities.
- Build command override running
  `node -e "fetch('https://example.com')..."`:
  output `NIX_NET=200`. Network egress is enabled during the build; Nixpacks
  has no deny-by-default network control.

### Railpack 0.46.2

- Build command override `id`, on `tests/fixtures/node-cli` via a privileged
  `moby/buildkit` container (`BUILDKIT_HOST=docker-container://...`):
  BuildKit log line `#15 0.121 uid=0(root) gid=0(root) groups=0(root)`. The
  build step runs as root with default BuildKit capabilities.
- Railpack's build steps use BuildKit's normal network-enabled sandbox; its
  install plans execute package-manager downloads (for example npm install)
  and it has no flag to deny network per plan/stage.
- Railpack's build options include image naming, outputs, cache-key/cache-from
  and build/start command overrides; none expose read-only rootfs,
  `--cap-drop ALL`, `no-new-privileges`, PID/memory/CPU/file limits, or
  per-tenant signed cache namespaces.

## Comparison

| Capability | LingoPack 0.1.4 | Railpack 0.46.2 | Nixpacks 1.41.0 |
|---|---|---|---|
| Builds in isolated container/sandbox | Yes — Docker default where available, native Seatbelt/Bubblewrap fallback | Yes — BuildKit containers | Yes — Docker build |
| Hardened build-step flags (read-only rootfs, cap-drop ALL, no-new-privileges, pids/memory/CPU/file limits) | Yes (Docker backend) | No default — observed build step as `uid=0(root)`; no CLI controls for these flags | No default — observed build step as `uid=0(root)`; no CLI controls for these flags |
| Network denied by default | Yes — hardened profile denies stage network; explicit `--security-profile networked` needed | No — BuildKit build steps have network (needed for package installs); no deny-by-default switch | No — observed `NIX_NET=200` inside build; no deny-by-default switch |
| App-level signed cache with tenant/project namespaces | Yes — Ed25519-signed cache entries bound to tenant+project namespace; tamper/cross-namespace rejection tested | No — BuildKit cache key/cache-from only; no signing or tenant namespace verification | No — Docker/Nix cache and `--cache-key`/incremental cache image only; no signing |
| SBOM (SPDX + CycloneDX) and signed provenance | Yes — generated with every build; verify checks signature, provenance, SBOM and tree digest | Not built in — CLI produces images only; no SBOM/signing command or artifact metadata | Not built in — CLI produces images only; no SBOM/signing command or artifact metadata |
| Local artifact verification | Yes — `lingopack verify` (checksums, Ed25519 signature, provenance, SBOM, consistency) | No verify command in CLI | No verify command in CLI |

## LingoPack evidence

- Adversarial harness (macOS Seatbelt): 11/11 checks passed, including
  `hardened_network_denied`, `hardened_host_file_read_denied`,
  `hardened_host_file_write_denied`, `secret_redacted_and_excluded_from_artifact`,
  `artifact_tamper_detected`.
- Docker readiness: 12/12 checks passed; build stages run with read-only
  rootfs, `--cap-drop ALL`, `no-new-privileges`, PID/memory/CPU/file limits,
  network `none` under hardened profile.
- `lingopack verify` passes on a fresh build; tampered artifact fails.

## Caveats

- This comparison covers the specific binaries/versions on this host and
  default CLI behavior. It is not a claim that competitors cannot be hardened
  externally, nor a full security audit. "Not built in" means no such feature
  was found in the evaluated CLI/build output.
