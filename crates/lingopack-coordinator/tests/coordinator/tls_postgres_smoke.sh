#!/usr/bin/env bash
# PostgreSQL TLS smoke test for the LingoPack coordinator.
#
# Starts a disposable postgres:16-alpine container with SSL enabled using an
# openssl-generated CA and server certificate (SAN: db.lingopack.test,
# localhost, 127.0.0.1), then runs the real-Postgres TLS integration tests
# that exercise sslmode=require, verify-ca and verify-full:
#
#   - verify-full with the CA and matching hostname connects and runs a job
#   - all three TLS modes fail without the CA, with a different CA, and with
#     a trusted CA but the wrong hostname (strict hostname verification)
#   - the coordinator CLI starts with --database-url/--database-ca-cert and
#     fails closed when the CA bundle is omitted
#
# Requirements: docker (daemon reachable), openssl, curl, cargo.
# Nothing outside the temporary directory and a disposable container is touched.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
CONTAINER="lingopack-pg-tls-$$-$RANDOM"
CERT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lingopack-pg-tls.XXXXXX")"
COORD_PID=""
NO_CA_PID=""

log()  { printf "[tls-postgres-smoke] %s\n" "$*"; }
fail() { printf "[tls-postgres-smoke] FAIL: %s\n" "$*" >&2; exit 1; }

cleanup() {
  local pid
  for pid in "${COORD_PID:-}" "${NO_CA_PID:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done
  for pid in "${COORD_PID:-}" "${NO_CA_PID:-}"; do
    [[ -n "$pid" ]] && wait "$pid" 2>/dev/null || true
  done
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR"
}
trap cleanup EXIT

free_port() {
  local port
  for _ in $(seq 1 50); do
    port=$(( 30000 + RANDOM % 25000 ))
    if ! (echo > "/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      printf "%s\n" "$port"
      return 0
    fi
  done
  fail "no free local port found"
}

command -v docker >/dev/null 2>&1 || fail "docker is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v cargo >/dev/null 2>&1 || fail "cargo is required"
docker info >/dev/null 2>&1 || fail "docker daemon is not reachable"

# ---- openssl PKI: CA, wrong CA, and server certificate for db.lingopack.test ---
log "generating CA and server certificate with openssl"
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
  -subj "/CN=LingoPack PostgreSQL Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 \
  -keyout "$CERT_DIR/wrong-ca.key" -out "$CERT_DIR/wrong-ca.crt" \
  -subj "/CN=LingoPack Wrong PostgreSQL Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -sha256 -nodes \
  -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
  -subj "/CN=db.lingopack.test" >/dev/null 2>&1
cat > "$CERT_DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:db.lingopack.test,DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
  -out "$CERT_DIR/server.crt" -days 7 -sha256 \
  -extfile "$CERT_DIR/server.ext" >/dev/null 2>&1

# ---- disposable SSL-enabled PostgreSQL container ----------------------------
log "starting postgres:16-alpine with ssl=on"
docker run -d --name "$CONTAINER" \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=postgres \
  -p 127.0.0.1::5432 \
  -v "$CERT_DIR:/certs:ro" \
  --entrypoint /bin/sh \
  postgres:16-alpine -c '
    set -eu
    mkdir -p /var/lib/postgresql/tls
    cp /certs/server.crt /certs/server.key /var/lib/postgresql/tls/
    chown -R postgres:postgres /var/lib/postgresql/tls
    chmod 700 /var/lib/postgresql/tls
    chmod 600 /var/lib/postgresql/tls/server.key
    chmod 644 /var/lib/postgresql/tls/server.crt
    exec docker-entrypoint.sh postgres \
      -c ssl=on \
      -c ssl_cert_file=/var/lib/postgresql/tls/server.crt \
      -c ssl_key_file=/var/lib/postgresql/tls/server.key
  ' >/dev/null

ready=0
for _ in $(seq 1 120); do
  if docker exec "$CONTAINER" pg_isready -U postgres -d postgres >/dev/null 2>&1; then
    ready=1
    break
  fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo false)" != "true" ]]; then
    docker logs "$CONTAINER" >&2 || true
    fail "postgres container exited during startup"
  fi
  sleep 0.5
done
[[ "$ready" == "1" ]] || { docker logs "$CONTAINER" >&2 || true; fail "postgres did not become ready"; }
SSL_STATE="$(docker exec "$CONTAINER" psql -U postgres -d postgres -Atc 'SHOW ssl' | tr -d '[:space:]')"
[[ "$SSL_STATE" == "on" ]] || { docker logs "$CONTAINER" >&2 || true; fail "postgres SSL is not enabled (SHOW ssl = $SSL_STATE)"; }

PORT_LINE="$(docker port "$CONTAINER" 5432/tcp | head -n 1)"
PORT="${PORT_LINE##*:}"
[[ "$PORT" =~ ^[0-9]+$ ]] || fail "cannot determine published port from '$PORT_LINE'"
for _ in $(seq 1 50); do
  if (echo > "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then break; fi
  sleep 0.2
done
log "postgres ready on 127.0.0.1:$PORT with ssl=on"

# The authority host is validated for TLS (db.lingopack.test); hostaddr pins the
# actual TCP connection to 127.0.0.1 so no DNS or /etc/hosts change is needed.
TLS_URL="postgres://postgres:postgres@db.lingopack.test:${PORT}/postgres?sslmode=verify-full&hostaddr=127.0.0.1"
WRONG_HOST_URL="postgres://postgres:postgres@wrong-host.lingopack.test:${PORT}/postgres?sslmode=verify-full&hostaddr=127.0.0.1"

export LINGOPACK_TEST_POSTGRES_TLS_URL="$TLS_URL"
export LINGOPACK_TEST_POSTGRES_TLS_WRONG_HOST_URL="$WRONG_HOST_URL"
export LINGOPACK_TEST_POSTGRES_TLS_CA_CERT="$CERT_DIR/ca.crt"
export LINGOPACK_TEST_POSTGRES_TLS_WRONG_CA_CERT="$CERT_DIR/wrong-ca.crt"

cd "$ROOT"
log "running postgres_tls_integration tests"
cargo test -p lingopack-coordinator --test postgres_tls_integration -- --nocapture

# ---- CLI wiring: --database-ca-cert works and fails closed without it -------
log "building the coordinator binary for the CLI wiring check"
cargo build -p lingopack-coordinator --bin lingopack-coordinator >/dev/null 2>&1 \
  || cargo build -p lingopack-coordinator --bin lingopack-coordinator
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug/lingopack-coordinator"
[[ -x "$BIN" ]] || fail "coordinator binary not found at $BIN"

COORD_PORT=$(free_port)
log "starting coordinator CLI with --database-ca-cert on port $COORD_PORT"
"$BIN" serve \
  --listen "127.0.0.1:$COORD_PORT" \
  --auth-secret "tls-postgres-smoke-secret-0123456789abcdef" \
  --database-url "$TLS_URL" \
  --database-ca-cert "$CERT_DIR/ca.crt" \
  --reaper-interval-ms 0 \
  >"$CERT_DIR/coordinator.log" 2>&1 &
COORD_PID=$!
deadline=$(( $(date +%s) + 30 ))
while :; do
  if ! kill -0 "$COORD_PID" 2>/dev/null; then
    cat "$CERT_DIR/coordinator.log" >&2 || true
    fail "coordinator CLI exited with the TLS URL and CA bundle"
  fi
  if curl -sf "http://127.0.0.1:$COORD_PORT/healthz" >/dev/null 2>&1; then
    break
  fi
  if [[ $(date +%s) -ge $deadline ]]; then
    cat "$CERT_DIR/coordinator.log" >&2 || true
    fail "coordinator CLI did not become healthy with the TLS URL and CA bundle"
  fi
  sleep 0.2
done
log "coordinator CLI is healthy with the CA-verified PostgreSQL connection"
kill "$COORD_PID" 2>/dev/null || true
wait "$COORD_PID" 2>/dev/null || true
COORD_PID=""

NO_CA_PORT=$(free_port)
log "checking the coordinator CLI refuses to start without the CA bundle"
"$BIN" serve \
  --listen "127.0.0.1:$NO_CA_PORT" \
  --auth-secret "tls-postgres-smoke-secret-0123456789abcdef" \
  --database-url "$TLS_URL" \
  --reaper-interval-ms 0 \
  >"$CERT_DIR/no-ca.log" 2>&1 &
NO_CA_PID=$!
exited_without_ca=0
for _ in $(seq 1 100); do
  if ! kill -0 "$NO_CA_PID" 2>/dev/null; then
    if wait "$NO_CA_PID"; then
      fail "coordinator CLI started without the CA bundle"
    fi
    exited_without_ca=1
    break
  fi
  sleep 0.2
done
if [[ "$exited_without_ca" != "1" ]]; then
  kill "$NO_CA_PID" 2>/dev/null || true
  wait "$NO_CA_PID" 2>/dev/null || true
  NO_CA_PID=""
  cat "$CERT_DIR/no-ca.log" >&2 || true
  fail "coordinator CLI did not fail closed without the CA bundle"
fi
NO_CA_PID=""
grep -Eqi "certificate|connect with TLS|TLS verification" "$CERT_DIR/no-ca.log" \
  || { cat "$CERT_DIR/no-ca.log" >&2; fail "missing TLS verification error in no-CA log"; }
log "coordinator CLI failed closed without the CA bundle (TLS verification error)"

log "PostgreSQL TLS smoke test passed"
