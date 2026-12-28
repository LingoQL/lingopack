#!/bin/sh
# LingoPack verified installer for macOS and Linux.
# Downloads a release asset and published SHA-256, verifies before extracting,
# and installs the binary without sudo/root (default: ~/.local/bin).
set -eu

VERSION="v0.1.10"
INSTALL_DIR="${HOME:-}/.local/bin"
PUBLIC_KEY=""
REPO="LingoQL/lingopack"

usage() {
  cat <<EOF
Usage: sh install.sh [options]
  --version VERSION        Release tag to install (default: v0.1.0)
  --install-dir DIR        Installation directory (default: ~/.local/bin)
  --public-key FILE        Optional Ed25519 public key for verifying SHA256SUMS signature
  --repo OWNER/NAME        GitHub repository (default: LingoQL/lingopack)
  -h, --help               Show this help

The installer runs as the current user, never uses sudo, and refuses to extract
or install a download whose SHA-256 does not match the published checksum.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || { echo "missing value for --version" >&2; exit 2; }; VERSION="$2"; shift 2 ;;
    --install-dir) [ "$#" -ge 2 ] || { echo "missing value for --install-dir" >&2; exit 2; }; INSTALL_DIR="$2"; shift 2 ;;
    --public-key) [ "$#" -ge 2 ] || { echo "missing value for --public-key" >&2; exit 2; }; PUBLIC_KEY="$2"; shift 2 ;;
    --repo) [ "$#" -ge 2 ] || { echo "missing value for --repo" >&2; exit 2; }; REPO="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$VERSION" in
  latest|@latest) VERSION="latest" ;;
esac
if [ "$VERSION" != "latest" ]; then
  case "$VERSION" in
    v[0-9]*) ;;
    *) echo "invalid version tag: $VERSION (expected e.g. v0.1.9, latest, or @latest)" >&2; exit 2 ;;
  esac
  case "$VERSION" in *[!A-Za-z0-9._-]*) echo "invalid version tag: $VERSION" >&2; exit 2 ;; esac
fi
case "$REPO" in *[!A-Za-z0-9._/-]*|*..*|/*|*/) echo "invalid repository: $REPO" >&2; exit 2 ;; esac
case "$REPO" in */*/*) echo "invalid repository: $REPO" >&2; exit 2 ;; esac
case "$INSTALL_DIR" in /*) ;; *) INSTALL_DIR="$(pwd)/$INSTALL_DIR" ;; esac

if [ -z "${HOME:-}" ] && [ "$INSTALL_DIR" = "/.local/bin" ]; then
  echo "HOME is not set; pass --install-dir" >&2; exit 2
fi

OS="$(uname -s 2>/dev/null || echo unknown)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$OS/$ARCH" in
  Darwin/arm64) TARGET="aarch64-apple-darwin" ;;
  Darwin/x86_64) TARGET="x86_64-apple-darwin" ;;
  Linux/x86_64|Linux/amd64) TARGET="x86_64-unknown-linux-gnu" ;;
  Linux/aarch64|Linux/arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  *) echo "unsupported platform: $OS/$ARCH (supported: macOS arm64/x86_64, Linux x86_64/aarch64)" >&2; exit 1 ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 20 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  echo "curl or wget is required" >&2; exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA_CMD="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_CMD="shasum -a 256"
else
  echo "sha256sum or shasum is required for verification" >&2; exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/lingopack-install.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

if [ "$VERSION" = "latest" ]; then
  echo "Resolving latest release of $REPO..."
  fetch "https://api.github.com/repos/$REPO/releases/latest" "$TMP/latest.json" || { echo "failed to resolve latest release for $REPO" >&2; exit 1; }
  VERSION="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP/latest.json" | head -n 1)"
  case "$VERSION" in
    v[0-9]*) ;;
    *) echo "could not resolve a valid latest release tag for $REPO (got: ${VERSION:-empty})" >&2; exit 1 ;;
  esac
  case "$VERSION" in *[!A-Za-z0-9._-]*) echo "invalid resolved release tag: $VERSION" >&2; exit 1 ;; esac
  echo "Latest release is $VERSION"
fi

BASE="https://github.com/$REPO/releases/download/$VERSION"
ASSET="lingopack-$VERSION-$TARGET.tar.gz"

echo "Downloading $ASSET from $REPO $VERSION..."
fetch "$BASE/$ASSET" "$TMP/$ASSET" || { echo "download failed: $BASE/$ASSET" >&2; exit 1; }
fetch "$BASE/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt" || { echo "failed to download SHA256SUMS.txt; refusing to install unverified" >&2; exit 1; }

if [ -n "$PUBLIC_KEY" ]; then
  fetch "$BASE/SHA256SUMS.txt.sig" "$TMP/SHA256SUMS.txt.sig" || { echo "failed to download SHA256SUMS.txt.sig" >&2; exit 1; }
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required for --public-key verification" >&2; exit 1; }
  openssl pkeyutl -verify -pubin -inkey "$PUBLIC_KEY" -rawin -in "$TMP/SHA256SUMS.txt" -sigfile "$TMP/SHA256SUMS.txt.sig" >/dev/null || { echo "Ed25519 signature verification of SHA256SUMS.txt failed" >&2; exit 1; }
  echo "Verified release checksum signature with $PUBLIC_KEY"
fi

EXPECTED="$(awk -v name="$ASSET" '$2 == name || $2 == "*" name { print $1; exit }' "$TMP/SHA256SUMS.txt")"
case "$EXPECTED" in
  *[!0-9a-fA-F]*|"") echo "no valid published SHA-256 entry for $ASSET" >&2; exit 1 ;;
esac
[ "${#EXPECTED}" -eq 64 ] || { echo "published SHA-256 for $ASSET has invalid length" >&2; exit 1; }
ACTUAL="$($SHA_CMD "$TMP/$ASSET" | awk '{print $1}')"
if [ "$(printf '%s' "$ACTUAL" | tr 'A-F' 'a-f')" != "$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')" ]; then
  echo "SHA-256 verification FAILED for $ASSET; refusing to extract or install" >&2
  exit 1
fi
echo "Verified SHA-256: $ACTUAL"

mkdir -p "$TMP/extract"
tar -xzf "$TMP/$ASSET" -C "$TMP/extract"
[ -f "$TMP/extract/lingopack" ] || { echo "release archive does not contain lingopack binary" >&2; exit 1; }
if [ -L "$TMP/extract/lingopack" ]; then echo "release binary must not be a symlink" >&2; exit 1; fi

mkdir -p "$INSTALL_DIR"
[ -w "$INSTALL_DIR" ] || { echo "install directory is not writable: $INSTALL_DIR" >&2; exit 1; }
STAGE="$INSTALL_DIR/.lingopack-install.$$"
if command -v install >/dev/null 2>&1; then install -m 0755 "$TMP/extract/lingopack" "$STAGE"; else cp "$TMP/extract/lingopack" "$STAGE" && chmod 0755 "$STAGE"; fi
mv -f "$STAGE" "$INSTALL_DIR/lingopack"
echo "Installed LingoPack $VERSION to $INSTALL_DIR/lingopack"
printf '\n'
cat <<'BANNER'
  _     _                 ____             _
 | |   (_)_ __   __ _  __|  _ \ __ _  ___| | __
 | |   | | '_ \ / _` |/ _ \ |_) / _` |/ __| |/ /
 | |___| | | | | (_| | (_) |  __/ (_| | (__|   <
 |_____|_|_| |_|\__, |\___/|_|   \__,_|\___|_|\_\
                |___/   Build anything. Anywhere.

BANNER
"$INSTALL_DIR/lingopack" version || true
case ":${PATH:-}:" in *":$INSTALL_DIR:"*) ;; *) echo "Note: add $INSTALL_DIR to PATH to run 'lingopack' directly." ;; esac
