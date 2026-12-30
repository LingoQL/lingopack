#!/usr/bin/env bash
# Build a reproducible ext4 rootfs for the LingoPack Firecracker backend.
# Requires Linux (or macOS with compatible mke2fs) and Docker for exporting a base image.
set -euo pipefail

usage() {
  echo "usage: $0 --kernel PATH --guest-init PATH --output-dir DIR [--base-image IMAGE] [--size-mib N]" >&2
  exit 2
}

KERNEL=""
GUEST_INIT=""
OUT_DIR=""
BASE_IMAGE="${LINGOPACK_MICROVM_BASE_IMAGE:-ubuntu:27.04}"
SIZE_MIB="2048"
while [ $# -gt 0 ]; do
  case "$1" in
    --kernel) KERNEL="${2:-}"; shift 2 ;;
    --guest-init) GUEST_INIT="${2:-}"; shift 2 ;;
    --output-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --base-image) BASE_IMAGE="${2:-}"; shift 2 ;;
    --size-mib) SIZE_MIB="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
[ -n "$KERNEL" ] && [ -n "$GUEST_INIT" ] && [ -n "$OUT_DIR" ] || usage
[ -f "$KERNEL" ] || { echo "kernel image not found: $KERNEL" >&2; exit 1; }
[ -f "$GUEST_INIT" ] || { echo "guest-init binary not found: $GUEST_INIT" >&2; exit 1; }
[[ "$SIZE_MIB" =~ ^[0-9]+$ ]] && [ "$SIZE_MIB" -ge 256 ] || { echo "--size-mib must be an integer >= 256" >&2; exit 1; }
command -v docker >/dev/null || { echo "docker is required to export the base rootfs image" >&2; exit 1; }
command -v mke2fs >/dev/null || { echo "mke2fs (e2fsprogs) is required" >&2; exit 1; }
command -v truncate >/dev/null || { echo "truncate is required" >&2; exit 1; }
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
STAGING="$(mktemp -d "${TMPDIR:-/tmp}/lingopack-rootfs.XXXXXX")"
CONTAINER=""
cleanup() {
  if [ -n "$CONTAINER" ]; then docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; fi
  rm -rf "$STAGING"
}
trap cleanup EXIT
echo "Exporting base image $BASE_IMAGE ..."
CONTAINER="$(docker create "$BASE_IMAGE" /bin/true)"
docker export "$CONTAINER" | tar -x -C "$STAGING"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
CONTAINER=""
mkdir -p "$STAGING/opt/lingopack" "$STAGING/proc" "$STAGING/sys" "$STAGING/dev" "$STAGING/tmp" "$STAGING/run" "$STAGING/workspace"
cp "$GUEST_INIT" "$STAGING/opt/lingopack/guest-init"
chmod 0755 "$STAGING/opt/lingopack/guest-init"
# Mount points must be ordinary directories in the image; guest-init mounts tmpfs/devtmpfs.
chmod 1777 "$STAGING/tmp"
cp "$KERNEL" "$OUT_DIR/vmlinux"
ROOTFS="$OUT_DIR/rootfs.ext4"
rm -f "$ROOTFS"
truncate -s "${SIZE_MIB}M" "$ROOTFS"
mke2fs -q -t ext4 -F -L lingopack-rootfs -d "$STAGING" "$ROOTFS"
cp "$GUEST_INIT" "$OUT_DIR/guest-init"
chmod 0755 "$OUT_DIR/guest-init"
(cd "$OUT_DIR" && sha256sum vmlinux rootfs.ext4 guest-init > SHA256SUMS.txt)
echo "Built microVM images in $OUT_DIR"
echo "  export LINGOPACK_MICROVM_KERNEL=$OUT_DIR/vmlinux"
echo "  export LINGOPACK_MICROVM_ROOTFS=$OUT_DIR/rootfs.ext4"
echo "  export LINGOPACK_MICROVM_GUEST_AGENT=v1"
cat "$OUT_DIR/SHA256SUMS.txt"
