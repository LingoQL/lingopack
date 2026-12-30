# Toolchain manifests and verified checksums

Built-in verified downloads are defined in
`crates/lingopack-toolchains/src/lib.rs`:

- Node.js: resolves the latest matching release for the requested version from
  `https://nodejs.org/dist/index.json`, downloads the platform archive and
  `SHASUMS256.txt`, and verifies the published SHA-256 before safe extraction
  and atomic install under the toolchain store
  (`~/.local/share/lingopack/toolchains/<id>/<version>` or
  `LINGOPACK_TOOLCHAIN_DIR`).
- Go: resolves the latest matching release from
  `https://go.dev/dl/?mode=json`, verifies the published `sha256`, downloads
  from `go.dev/dl`, extracts safely and installs atomically.

Installed markers (`.lingopack-toolchain.json`) record id, version, archive
URL and archive SHA-256. Verified custom bundles require an HTTPS URL and
explicit 64-hex SHA-256 in `lingopack.toml`; the installed marker is checked
against the configured digest and mismatch fails closed.

Live evidence on 2026-12-28 (macOS arm64):

| Toolchain | Requested | Resolved | Archive SHA-256 |
|-----------|-----------|----------|-----------------|
| Node.js | `node@22` | 22.24.0 | `3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b` |
| Go | `go@latest` | 1.27.5 | `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0` |
| Go | `go@1.22` | error | "no Go release matches '1.22' for darwin/arm64" (current go.dev index does not list 1.22) |

Only Node.js and Go have built-in live verified downloads in 0.1.0. Other
toolchains use system executables or operator-supplied verified bundles; no
invented checksums are stored here.
