#!/usr/bin/env bash
# Cross-instance chaos smoke test for the LingoPack coordinator.
#
# Requires:
#   - LINGOPACK_TEST_POSTGRES_URL pointing at a disposable PostgreSQL database
#   - a built target/debug/lingopack (cargo build)
#
# Scenario: two coordinators share one PostgreSQL database. A job is leased
# from the first coordinator, which is then killed mid-lease. The replacement
# coordinator must let the lease expire and requeue the job, grant a new lease
# generation, fence the old generation (renew/complete rejected), and the
# result must survive a full restart of every coordinator process.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
BIN="${LINGOPACK_BIN:-$ROOT/target/debug/lingopack}"
DB_URL="${LINGOPACK_TEST_POSTGRES_URL:-}"

SECRET="chaos-smoke-secret-0123456789abcdef"
# Per-run tenant and worker ids: the database may hold leftovers from earlier
# (possibly aborted) runs, and a unique tenant isolates this run completely
# from that stale state.
TENANT="chaos-tenant-$$"
WORKER_W1="chaos-w1-$$"
WORKER_W2="chaos-w2-$$"

log()  { printf "[chaos-smoke] %s\n" "$*"; }
fail() { printf "[chaos-smoke] FAIL: %s\n" "$*" >&2; exit 1; }

[[ -n "$DB_URL" ]] || fail "LINGOPACK_TEST_POSTGRES_URL is required (use a disposable database)"
[[ -x "$BIN" ]] || fail "lingopack binary not found at $BIN; build it with: cargo build"
command -v curl >/dev/null 2>&1 || fail "curl is required"
if ! command -v python3 >/dev/null 2>&1 && ! command -v jq >/dev/null 2>&1; then
  fail "python3 or jq is required to parse JSON responses"
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/lingopack-chaos.XXXXXX")"
PIDS=()

cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$WORKDIR"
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

# json_get <file> <dot.path> - extract a nested field from a JSON document.
json_get() {
  local file=$1 path=$2
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import json, sys
data = json.load(open(sys.argv[1]))
for key in sys.argv[2].split('.'):
    data = data[key]
print(data)" "$file" "$path"
  else
    jq -r ".$path" "$file"
  fi
}

# request METHOD PORT PATH TOKEN [JSON_BODY]
# Sets REQ_CODE (HTTP status or 000 on transport failure) and writes the
# response body to "$WORKDIR/last_body".
request() {
  local method=$1 port=$2 path=$3 token=$4 body=${5:-}
  REQ_CODE=000
  : > "$WORKDIR/last_body"
  if [[ -n "$body" ]]; then
    if ! REQ_CODE=$(curl -sS -o "$WORKDIR/last_body" -w "%{http_code}" -X "$method" \
        -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        --data "$body" "http://127.0.0.1:$port$path" 2>>"$WORKDIR/curl.log"); then
      REQ_CODE=000
    fi
  else
    if ! REQ_CODE=$(curl -sS -o "$WORKDIR/last_body" -w "%{http_code}" -X "$method" \
        -H "Authorization: Bearer $token" "http://127.0.0.1:$port$path" 2>>"$WORKDIR/curl.log"); then
      REQ_CODE=000
    fi
  fi
}

# start_coordinator NAME PORT - launches a coordinator in the background and
# waits for its /healthz endpoint; sets COORD_PID.
start_coordinator() {
  local name=$1 port=$2
  "$BIN" coordinator serve \
    --listen "127.0.0.1:$port" \
    --auth-secret "$SECRET" \
    --database-url "$DB_URL" \
    --reaper-interval-ms 500 \
    >"$WORKDIR/$name.log" 2>&1 &
  COORD_PID=$!
  PIDS+=("$COORD_PID")
  local deadline=$(( $(date +%s) + 30 ))
  while :; do
    if [[ "$(ps -o stat= -p "$COORD_PID" 2>/dev/null | tr -d " ")" == *Z* ]] || ! kill -0 "$COORD_PID" 2>/dev/null; then
      tail -n 30 "$WORKDIR/$name.log" >&2 || true
      fail "coordinator $name (port $port) exited during startup"
    fi
    if curl -sf "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; then
      log "coordinator $name healthy on port $port (pid $COORD_PID)"
      return 0
    fi
    if [[ $(date +%s) -ge $deadline ]]; then
      tail -n 30 "$WORKDIR/$name.log" >&2 || true
      fail "coordinator $name did not become healthy on port $port"
    fi
    sleep 0.2
  done
}

kill_coordinator() {
  local pid=$1
  log "killing coordinator pid $pid mid-lease"
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

log "database: $DB_URL"
log "binary:   $BIN"

CLIENT_TOKEN=$("$BIN" coordinator token client --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
TOKEN_W1=$("$BIN" coordinator token worker --worker-id "$WORKER_W1" --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
TOKEN_W2=$("$BIN" coordinator token worker --worker-id "$WORKER_W2" --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
log "minted client and worker tokens"

PORT_A=$(free_port)
PORT_B=$(free_port)
PORT_C=$(free_port)
EXEC_ID="chaos-$$-$(date +%s)"

CAPS_W1="{\"worker_id\":\"$WORKER_W1\",\"capabilities\":{\"architecture\":\"arm64\",\"cpu_millis\":8000,\"memory_mib\":8192,\"disk_mib\":16384,\"max_concurrency\":4,\"cache_projects\":[]}}"
CAPS_W2="{\"worker_id\":\"$WORKER_W2\",\"capabilities\":{\"architecture\":\"arm64\",\"cpu_millis\":8000,\"memory_mib\":8192,\"disk_mib\":16384,\"max_concurrency\":4,\"cache_projects\":[]}}"

# ---- instance A: register worker, submit job, grant a short lease --------
start_coordinator coord-a "$PORT_A"
PID_A=$COORD_PID

request POST "$PORT_A" "/workers/register" "$TOKEN_W1" "$CAPS_W1"
[[ "$REQ_CODE" == "200" ]] || fail "worker register on A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"

request POST "$PORT_A" "/jobs" "$CLIENT_TOKEN" \
  "{\"execution_id\":\"$EXEC_ID\",\"idempotency_key\":\"chaos-key-$EXEC_ID\",\"project_path\":\"/tmp/chaos-project\",\"tenant_id\":\"$TENANT\",\"max_attempts\":3}"
[[ "$REQ_CODE" == "200" ]] || fail "job submit on A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
log "submitted job $EXEC_ID"

request POST "$PORT_A" "/workers/$WORKER_W1/lease" "$TOKEN_W1" '{"lease_ms":3000}'
[[ "$REQ_CODE" == "200" ]] || fail "lease on A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
GEN1=$(json_get "$WORKDIR/last_body" lease.lease_generation)
[[ "$GEN1" == "1" ]] || fail "first lease generation must be 1, got $GEN1"
log "worker $WORKER_W1 holds lease generation $GEN1 on job $EXEC_ID"

# ---- kill A mid-lease -------------------------------------------------------
kill_coordinator "$PID_A"

# ---- instance B: replacement; the lease must expire and requeue ------------
start_coordinator coord-b "$PORT_B"
PID_B=$COORD_PID

deadline=$(( $(date +%s) + 30 ))
while :; do
  request GET "$PORT_B" "/jobs/$EXEC_ID" "$CLIENT_TOKEN"
  [[ "$REQ_CODE" == "200" ]] || fail "GET /jobs/$EXEC_ID on B returned $REQ_CODE"
  STATUS=$(json_get "$WORKDIR/last_body" status)
  [[ "$STATUS" != "leased" ]] && break
  [[ $(date +%s) -ge $deadline ]] && fail "lease never expired on replacement coordinator"
  sleep 0.25
done
[[ "$STATUS" == "queued" ]] || fail "expired lease must requeue the job, got status=$STATUS"
[[ "$(json_get "$WORKDIR/last_body" attempts)" == "1" ]] || fail "requeue must keep attempts=1"
[[ "$(json_get "$WORKDIR/last_body" lease_generation)" == "1" ]] || fail "requeue must keep lease_generation=1"
log "lease expired and job $EXEC_ID requeued on B"

# ---- new generation granted from B ------------------------------------------
request POST "$PORT_B" "/workers/register" "$TOKEN_W2" "$CAPS_W2"
[[ "$REQ_CODE" == "200" ]] || fail "worker register on B returned $REQ_CODE: $(cat "$WORKDIR/last_body")"

request POST "$PORT_B" "/workers/$WORKER_W2/lease" "$TOKEN_W2" '{"lease_ms":60000}'
[[ "$REQ_CODE" == "200" ]] || fail "second lease on B returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
GEN2=$(json_get "$WORKDIR/last_body" lease.lease_generation)
[[ "$GEN2" == "2" ]] || fail "replacement lease generation must be 2, got $GEN2"
ATTEMPT2=$(json_get "$WORKDIR/last_body" lease.attempt)
[[ "$ATTEMPT2" == "2" ]] || fail "replacement lease attempt must be 2, got $ATTEMPT2"
log "worker $WORKER_W2 granted generation $GEN2 attempt $ATTEMPT2 on B"

# ---- the old generation is fenced ------------------------------------------
request POST "$PORT_B" "/jobs/$EXEC_ID/renew" "$TOKEN_W1" \
  "{\"worker_id\":\"$WORKER_W1\",\"attempt\":1,\"lease_generation\":$GEN1,\"lease_ms\":60000}"
[[ "$REQ_CODE" == "409" ]] || fail "old generation renew must be rejected with 409, got $REQ_CODE"

request POST "$PORT_B" "/jobs/$EXEC_ID/complete" "$TOKEN_W1" \
  "{\"worker_id\":\"$WORKER_W1\",\"attempt\":1,\"lease_generation\":$GEN1,\"result\":{\"result_digest\":\"stale-result\"}}"
[[ "$REQ_CODE" == "409" ]] || fail "old generation complete must be rejected with 409, got $REQ_CODE"
log "old generation renew/complete rejected with 409"

# ---- the new generation completes the job -----------------------------------
request POST "$PORT_B" "/jobs/$EXEC_ID/complete" "$TOKEN_W2" \
  "{\"worker_id\":\"$WORKER_W2\",\"attempt\":$ATTEMPT2,\"lease_generation\":$GEN2,\"result\":{\"result_digest\":\"chaos-result\",\"artifact_digest\":\"sha256:chaos\"}}"
[[ "$REQ_CODE" == "200" ]] || fail "new generation complete returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
[[ "$(json_get "$WORKDIR/last_body" status)" == "succeeded" ]] || fail "job must succeed via the new generation"
log "job completed by generation $GEN2"

# ---- full restart: results must survive -------------------------------------
kill_coordinator "$PID_B"
start_coordinator coord-c "$PORT_C"
PID_C=$COORD_PID

request GET "$PORT_C" "/jobs/$EXEC_ID" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "GET /jobs/$EXEC_ID on C returned $REQ_CODE"
[[ "$(json_get "$WORKDIR/last_body" status)" == "succeeded" ]] || fail "result must survive a full restart"
[[ "$(json_get "$WORKDIR/last_body" result.result_digest)" == "chaos-result" ]] || fail "result digest changed across restart"
[[ "$(json_get "$WORKDIR/last_body" lease_generation)" == "2" ]] || fail "lease_generation changed across restart"
log "result preserved after full restart"

kill_coordinator "$PID_C"
log "chaos smoke test passed"

