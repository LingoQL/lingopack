# Packaging

LingoPack v0.0.1 distribution assets are built by the Release workflow for:

- Linux x86_64 / aarch64 (`.tar.gz`)
- macOS arm64 (`.tar.gz`)
- Windows x64 / arm64 (`.zip`)

This directory contains manifests for downstream package channels:

- `homebrew/lingopack.rb.tmpl` — Homebrew tap formula template (sha256 values come from the release `SHA256SUMS.txt`).
- `winget/` — Windows Package Manager multi-file manifests for x64 and arm64.
- `deb/build.sh` — builds a `.deb` from a Linux release archive.
- `rpm/lingopack.spec` — RPM spec file (set `version`/`sources` for the release tarball).
- `../flake.nix` — Nix flake building the pinned Rust workspace.

Release automation renders the Homebrew formula with the published checksums and
attaches `SHA256SUMS.txt` to the GitHub release. The installers in the repository
root remain the primary installation path (SHA-256 verified, `--version latest`).
