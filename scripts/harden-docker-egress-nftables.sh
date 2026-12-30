#!/usr/bin/env bash
# Optional Linux host-firewall helper for LingoPack's Docker egress gateway.
#
# Why this exists
# ---------------
# LingoPack's per-build Docker network is created with `--internal`, so
# containers on it have no default route and Docker does not install NAT for
# it. That topology is the primary direct-egress control. This helper is a
# best-effort, documentation-grade additional host firewall for native Linux
# Docker Engine hosts. It is not required for the allowlist gateway or its
# adversarial suite to pass.
#
# What it enforces
# ----------------
#   * Any IPv4/IPv6 packet entering the host through a guarded bridge
#     (a Docker network named `lingopack-egress-*`) is dropped in the
#     forward hook unless its source or destination is a known LingoPack
#     gateway container address.
#   * The same traffic is dropped in a postrouting filter chain at priority
#     `srcnat - 10`, before Docker's srcnat/masquerade priority, so a direct
#     forward cannot be rewritten and NATed out of the host.
#   * A gateway container's own egress arrives on its other bridge interface
#     and is not matched. Gateway-to-build return traffic is accepted so the
#     normal build <-> gateway proxy path keeps working even on hosts where
#     br_netfilter exposes bridged packets to netfilter hooks.
#
# What it does not do
# -------------------
#   * It does not inspect TLS or proxy payloads; the allowlist gateway stays
#     the policy point for proxied requests.
#   * It only guards bridge interfaces that exist when the script runs. Every
#     LingoPack build creates a new per-build `lingopack-egress-*` network and
#     bridge, so rerun this helper (with --apply) after a build's gateway is
#     up if the new bridge should be covered. If no guarded bridge is found
#     the script refuses to install a no-op.
#   * It does not cover host-local input (for example a build container
#     reaching the host's bridge gateway address or a published host port)
#     and it does not filter traffic entering a guarded bridge from another
#     host interface. Pair it with host input policy if those paths matter.
#   * It does not modify Docker's tables or the host's global ruleset; it uses
#     only its own table. `--remove --apply` deletes that table.
#   * It expects native Linux Docker Engine (not Docker Desktop or rootless
#     Docker, where the bridge interface is not on this network namespace).
#     It has not been validated against every Docker, nftables or kernel
#     version.
#
# Safety
# ------
#   * Linux only: exits non-zero on any other kernel before touching nft.
#   * Dry run by default. Nothing is changed without both root and --apply.
#   * Runs `nft -c -f` first and applies its dedicated table as one nft batch.
#   * Refuses to run when no guarded bridge or gateway address can be
#     identified; there is no silent no-op.
#
# Usage
# -----
#   scripts/harden-docker-egress-nftables.sh                    # dry-run plan
#   sudo scripts/harden-docker-egress-nftables.sh --apply       # install/replace
#   sudo scripts/harden-docker-egress-nftables.sh --apply --remove
#   ... --bridge br-0123456789ab --gateway-ip 172.18.0.2         # explicit values
#
# Discovery inspects Docker for networks named `lingopack-egress-*`, maps each
# Docker network ID to its bridge interface (`br-<first 12 id chars>`, or the
# `com.docker.network.bridge.name` option), and collects IP addresses from
# running containers named `lingopack-gateway-*`. Re-run after a new build
# starts its gateway if the bridge was not present earlier.

set -euo pipefail

TABLE_FAMILY="inet"
TABLE_NAME="lingopack_egress_guard"
NETWORK_PREFIX="lingopack-egress-"
GATEWAY_PREFIX="lingopack-gateway-"

APPLY=0
REMOVE=0
declare -a BRIDGES=()
declare -a GATEWAY_ADDRS=()

usage() {
  cat <<'EOF'
Usage: harden-docker-egress-nftables.sh [--apply] [--remove] [--bridge IFACE]... [--gateway-ip ADDR]...

Best-effort Linux nftables guard that drops direct forwarding/NAT from
LingoPack's per-build Docker egress bridges unless a known gateway
container address is the source or destination.

Without --apply the script prints the ruleset it would install and makes no
changes. --apply requires root and nftables. --remove deletes only this
script's own table (lingopack_egress_guard); it does not touch other rules.

Options:
  --apply                validate and atomically install/replace the table
  --remove               remove the table (with --apply); implies no discovery
  --bridge IFACE         guard this bridge instead of auto-discovering
                         lingopack-egress-* bridges (repeatable)
  --gateway-ip ADDR      allow traffic to/from this gateway address instead
                         of discovering running lingopack-gateway-* containers
                         (repeatable)
  -h, --help             show this help
EOF
}

die() {
  printf 'harden-docker-egress-nftables: error: %s\n' "$*" >&2
  exit 1
}

warn() {
  printf 'harden-docker-egress-nftables: warning: %s\n' "$*" >&2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --apply)
      APPLY=1
      ;;
    --remove)
      REMOVE=1
      ;;
    --bridge)
      [ "$#" -ge 2 ] || die "--bridge requires an interface name"
      BRIDGES+=("$2")
      shift
      ;;
    --gateway-ip)
      [ "$#" -ge 2 ] || die "--gateway-ip requires an IPv4 or IPv6 address"
      GATEWAY_ADDRS+=("$2")
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $1"
      ;;
  esac
  shift
done

# ---------------------------------------------------------------------------
# Platform and privilege guards. Run these before any Docker/nft inspection.
# ---------------------------------------------------------------------------
kernel_name="$(uname -s)"
if [ "$kernel_name" != "Linux" ]; then
  die "Linux-only helper (this kernel is $kernel_name); no firewall changes were made"
fi

if [ "$APPLY" -eq 1 ]; then
  [ "$(id -u)" -eq 0 ] || die "--apply requires root (for example: sudo $0 --apply); no firewall changes were made"
  command -v nft >/dev/null 2>&1 || die "nft (nftables) is required for --apply"
fi

# ---------------------------------------------------------------------------
# --remove: only our dedicated table is ever deleted.
# ---------------------------------------------------------------------------
if [ "$REMOVE" -eq 1 ]; then
  if [ "$APPLY" -ne 1 ]; then
    printf '[dry-run] would delete nftables table %s %s; pass --apply as root to remove it\n' "$TABLE_FAMILY" "$TABLE_NAME"
    exit 0
  fi
  if nft list table "$TABLE_FAMILY" "$TABLE_NAME" >/dev/null 2>&1; then
    nft delete table "$TABLE_FAMILY" "$TABLE_NAME" || die "failed to delete nftables table $TABLE_FAMILY $TABLE_NAME"
    printf 'removed nftables table %s %s\n' "$TABLE_FAMILY" "$TABLE_NAME"
  else
    printf 'nftables table %s %s is not present; nothing to remove\n' "$TABLE_FAMILY" "$TABLE_NAME"
  fi
  exit 0
fi

# ---------------------------------------------------------------------------
# Discovery. Docker is only required when values are not supplied explicitly.
# ---------------------------------------------------------------------------
if [ "${#BRIDGES[@]}" -eq 0 ] || [ "${#GATEWAY_ADDRS[@]}" -eq 0 ]; then
  command -v docker >/dev/null 2>&1 || die "docker is required for automatic discovery; pass --bridge and --gateway-ip explicitly to skip it"
  docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon for discovery; start it or pass --bridge and --gateway-ip explicitly"
fi

if [ "${#BRIDGES[@]}" -eq 0 ]; then
  found_network=0
  while IFS= read -r row; do
    [ -n "$row" ] || continue
    read -r network_id network_name <<< "$row"
    case "$network_name" in
      "$NETWORK_PREFIX"*) ;;
      *) continue ;;
    esac
    found_network=1
    inspected="$(docker network inspect --format '{{.Internal}}|{{with index .Options "com.docker.network.bridge.name"}}{{.}}{{end}}' "$network_id")" || die "cannot inspect Docker network $network_name"
    network_internal="${inspected%%|*}"
    ifname="${inspected#*|}"
    if [ -z "$ifname" ]; then
      # Docker's default bridge interface name for a user-defined network is
      # br- followed by the first 12 characters of its network ID.
      ifname="br-${network_id:0:12}"
    fi
    if [ "$network_internal" != "true" ]; then
      warn "Docker network $network_name is not marked internal; guarding its bridge anyway"
    fi
    BRIDGES+=("$ifname")
  done < <(docker network ls --filter "name=$NETWORK_PREFIX" --format '{{.ID}} {{.Name}}')
  if [ "$found_network" -eq 0 ]; then
    die "no Docker network named ${NETWORK_PREFIX}* was found; start a LingoPack build with an allowlist (or pass --bridge) and retry"
  fi
fi

if [ "${#GATEWAY_ADDRS[@]}" -eq 0 ]; then
  # Collect every address of every running gateway container (it is
  # dual-homed: one address on the internal bridge and one on its egress
  # bridge). Both are trusted gateway destinations.
  while IFS= read -r container; do
    [ -n "$container" ] || continue
    case "$container" in
      "$GATEWAY_PREFIX"*) ;;
      *) continue ;;
    esac
    while IFS= read -r address; do
      [ -n "$address" ] || continue
      GATEWAY_ADDRS+=("$address")
    done < <(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}} {{end}}' "$container" | tr ' ' '\n')
  done < <(docker ps --filter "name=$GATEWAY_PREFIX" --format '{{.Names}}')
  if [ "${#GATEWAY_ADDRS[@]}" -eq 0 ]; then
    die "no running ${GATEWAY_PREFIX}* container addresses were found; start the build gateway (or pass --gateway-ip) so proxy traffic is not dropped"
  fi
fi

# ---------------------------------------------------------------------------
# Validate and de-duplicate discovered/user-supplied values before they are
# interpolated into the nftables ruleset.
# ---------------------------------------------------------------------------
for bridge in "${BRIDGES[@]}"; do
  case "$bridge" in
    ''|*[!A-Za-z0-9_.-]*) die "unsafe or empty bridge interface name: '$bridge'" ;;
  esac
  [ -e "/sys/class/net/$bridge" ] || die "bridge interface '$bridge' does not exist on this host (Docker Desktop/rootless Docker bridges are not visible; pass a native Linux bridge or run on the Docker host)"
done

declare -a UNIQUE_BRIDGES=()
while IFS= read -r item; do
  [ -n "$item" ] && UNIQUE_BRIDGES+=("$item")
done < <(printf '%s\n' "${BRIDGES[@]}" | sort -u)
BRIDGES=("${UNIQUE_BRIDGES[@]}")

declare -a UNIQUE_GATEWAY_ADDRS=()
while IFS= read -r item; do
  [ -n "$item" ] && UNIQUE_GATEWAY_ADDRS+=("$item")
done < <(printf '%s\n' "${GATEWAY_ADDRS[@]}" | sort -u)
GATEWAY_ADDRS=("${UNIQUE_GATEWAY_ADDRS[@]}")

declare -a GATEWAY_V4=()
declare -a GATEWAY_V6=()
# Keep regexes in variables: an unquoted expansion keeps =~ in regex mode on
# older Bash versions, and avoids a trailing $ next to a closing quote.
ipv4_re='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
ipv6_re='^[0-9A-Fa-f:.]+$'
for address in "${GATEWAY_ADDRS[@]}"; do
  case "$address" in
    *:*)
      [[ "$address" =~ $ipv6_re ]] || die "invalid IPv6 gateway address: '$address'"
      GATEWAY_V6+=("$address")
      ;;
    *)
      [[ "$address" =~ $ipv4_re ]] || die "invalid IPv4 gateway address: '$address'"
      for octet in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
        [ "$((10#$octet))" -le 255 ] || die "invalid IPv4 gateway address: '$address'"
      done
      GATEWAY_V4+=("$address")
      ;;
  esac
done

dedupe_array() {
  local name="$1"
  local -n source="$name"
  local -a unique=()
  local item
  while IFS= read -r item; do
    [ -n "$item" ] && unique+=("$item")
  done < <(printf '%s\n' "${source[@]}" | sort -u)
  source=("${unique[@]}")
}
dedupe_array GATEWAY_V4
dedupe_array GATEWAY_V6

# ---------------------------------------------------------------------------
# Ruleset generation. One dedicated inet table, never a global flush.
#
# forward: rules at priority filter - 10 run before Docker's own FORWARD
# rules. Everything entering a guarded bridge is dropped unless the packet is
# addressed to a gateway or sourced from a gateway. The source match keeps
# gateway-to-build return traffic working on hosts where br_netfilter exposes
# bridged traffic to netfilter. Build containers have all capabilities dropped
# and no default route, so this is not a usable source-spoofing egress path.
#
# postrouting: rules at priority srcnat - 10 run before Docker's NAT hooks
# (srcnat = 100), so direct forwards cannot be masqueraded/SNATed out. The
# same gateway source/destination allowance is needed for bridged traffic.
# ---------------------------------------------------------------------------
emit_ruleset() {
  printf 'table %s %s {\n' "$TABLE_FAMILY" "$TABLE_NAME"
  if [ "${#GATEWAY_V4[@]}" -gt 0 ]; then
    printf '  set gateway_v4 {\n'
    printf '    type ipv4_addr\n'
    printf '    elements = { %s }\n' "$(join_by ', ' "${GATEWAY_V4[@]}")"
    printf '  }\n'
  fi
  if [ "${#GATEWAY_V6[@]}" -gt 0 ]; then
    printf '  set gateway_v6 {\n'
    printf '    type ipv6_addr\n'
    printf '    elements = { %s }\n' "$(join_by ', ' "${GATEWAY_V6[@]}")"
    printf '  }\n'
  fi
  printf '  chain forward {\n'
  printf '    type filter hook forward priority filter - 10; policy accept;\n'
  printf '    # Drop direct forwarding from guarded bridges except to/from gateways.\n'
  for bridge in "${BRIDGES[@]}"; do
    if [ "${#GATEWAY_V4[@]}" -gt 0 ]; then
      printf '    iifname "%s" ip daddr @gateway_v4 accept\n' "$bridge"
      printf '    iifname "%s" ip saddr @gateway_v4 accept\n' "$bridge"
    fi
    if [ "${#GATEWAY_V6[@]}" -gt 0 ]; then
      printf '    iifname "%s" ip6 daddr @gateway_v6 accept\n' "$bridge"
      printf '    iifname "%s" ip6 saddr @gateway_v6 accept\n' "$bridge"
    fi
    printf '    iifname "%s" drop\n' "$bridge"
  done
  printf '  }\n'
  printf '  chain postrouting {\n'
  printf '    type filter hook postrouting priority srcnat - 10; policy accept;\n'
  printf '    # Runs before Docker srcnat/NAT; no direct egress can be masqueraded.\n'
  for bridge in "${BRIDGES[@]}"; do
    if [ "${#GATEWAY_V4[@]}" -gt 0 ]; then
      printf '    iifname "%s" ip daddr @gateway_v4 accept\n' "$bridge"
      printf '    iifname "%s" ip saddr @gateway_v4 accept\n' "$bridge"
    fi
    if [ "${#GATEWAY_V6[@]}" -gt 0 ]; then
      printf '    iifname "%s" ip6 daddr @gateway_v6 accept\n' "$bridge"
      printf '    iifname "%s" ip6 saddr @gateway_v6 accept\n' "$bridge"
    fi
    printf '    iifname "%s" drop\n' "$bridge"
  done
  printf '  }\n'
  printf '}\n'
}

join_by() {
  local separator="$1"
  shift
  local first=1 item
  for item in "$@"; do
    if [ "$first" -eq 1 ]; then
      printf '%s' "$item"
      first=0
    else
      printf '%s%s' "$separator" "$item"
    fi
  done
}

# ---------------------------------------------------------------------------
# Dry run by default: no nft command that changes state is run here.
# ---------------------------------------------------------------------------
if [ "$APPLY" -ne 1 ]; then
  printf '[dry-run] no firewall changes made; would install this nftables table for %d guarded bridge(s) and %d gateway address(es):\n\n' "${#BRIDGES[@]}" "${#GATEWAY_ADDRS[@]}"
  emit_ruleset
  printf '\n[dry-run] re-run as root with --apply to validate and install:\n'
  printf '  sudo %s --apply\n' "$0"
  exit 0
fi

# ---------------------------------------------------------------------------
# Apply: replace only our own table in one nft transaction. `nft -c -f` first
# checks the generated ruleset; if it fails, the existing rules stay untouched.
# ---------------------------------------------------------------------------
ruleset_file="$(mktemp "${TMPDIR:-/tmp}/lingopack-egress-nft.XXXXXX")"
trap 'rm -f "$ruleset_file"' EXIT
if nft list table "$TABLE_FAMILY" "$TABLE_NAME" >/dev/null 2>&1; then
  printf 'delete table %s %s\n' "$TABLE_FAMILY" "$TABLE_NAME" > "$ruleset_file"
fi
emit_ruleset >> "$ruleset_file"

nft -c -f "$ruleset_file" || die "nftables rejected the generated ruleset; existing firewall rules were left untouched"
nft -f "$ruleset_file" || die "failed to apply the nftables ruleset; inspect 'nft list ruleset' and re-run"
nft list table "$TABLE_FAMILY" "$TABLE_NAME" >/dev/null 2>&1 || die "ruleset applied but table $TABLE_FAMILY $TABLE_NAME could not be verified"

printf 'installed nftables table %s %s\n' "$TABLE_FAMILY" "$TABLE_NAME"
printf 'guarded bridges: %s\n' "${BRIDGES[*]}"
printf 'allowed gateway addresses: %s\n' "${GATEWAY_ADDRS[*]}"
printf 'note: rerun with --apply after a new per-build lingopack-egress-* bridge appears\n'
