#!/bin/sh
# Build a .deb from a Linux release tarball:
#   packaging/deb/build.sh lingopack-v0.0.1-x86_64-unknown-linux-gnu.tar.gz [arch]
set -eu
TARBALL="${1:?usage: build.sh <release-tarball> [arch]}"
ARCH="${2:-amd64}"
VERSION="0.0.1"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
tar -xzf "$TARBALL" -C "$WORK"
ROOT="$WORK/root"
mkdir -p "$ROOT/usr/bin" "$ROOT/DEBIAN"
cp "$WORK/lingopack" "$ROOT/usr/bin/lingopack"
chmod 0755 "$ROOT/usr/bin/lingopack"
cat > "$ROOT/DEBIAN/control" <<EOF
Package: lingopack
Version: $VERSION
Section: devel
Priority: optional
Architecture: $ARCH
Maintainer: LingoQL <https://github.com/LingoQL/lingopack>
Description: Language-agnostic build engine with isolated execution and verifiable artifacts
EOF
dpkg-deb --build "$ROOT" "lingopack_${VERSION}_${ARCH}.deb"
