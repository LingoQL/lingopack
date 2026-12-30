#!/usr/bin/env bash
# Partition / latency / clock-skew chaos smoke test for the LingoPack coordinator.
#
# Requires:
#   - LINGOPACK_TEST_POSTGRES_URL pointing at a disposable PostgreSQL database
#   - a built target/debug/lingopack (cargo build) or LINGOPACK_BIN
#   - curl and python3 (JSON parsing and HMAC token crafting)
#
# This is a single-host simulation, not a real multi-host network test:
#   * "partition": one of two coordinators sharing PostgreSQL is frozen with
#     SIGSTOP/SIGCONT, so clients see timeouts while the other coordinator keeps
#     serving and the paused process holds no database lock.
#   * "clock skew": tokens with controlled future/expired iat/exp are signed
#     with the shared secret and checked against the 60s skew allowance; a
#     short-TTL token is allowed to expire via a real sleep; a lease is allowed
#     to expire while its coordinator is frozen. Real host clocks are not
#     changed. If cargo is available the controlled-timestamp two-connection
#     PostgreSQL test (postgres_clock_skew) is also run for lease clock skew.
#   * "latency": a request to the frozen coordinator is given a 1s curl timeout
#     and must fail while the healthy coordinator still responds.
#
# What it proves across two real coordinator processes sharing PostgreSQL:
#   - no duplicate active lease (active lease cannot be re-leased; concurrent
#     leasing from A and B yields each job exactly once with generation 1)
#   - stale-generation renew/complete are fenced with 409, before and after
#     resuming the frozen coordinator
#   - the paused coordinator recovers, sees the replacement lease and can
#     complete it, and a full restart preserves results
#   - token rotation overlap accepts a previous secret and rejects it after
#     the previous secret is removed from a restarted coordinator
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
BIN="${LINGOPACK_BIN:-$ROOT/target/debug/lingopack}"
DB_URL="${LINGOPACK_TEST_POSTGRES_URL:-}"

SECRET="partition-smoke-secret-0123456789abcdef"
PREVIOUS_SECRET="partition-smoke-previous-0123456789"
SUFFIX="$$-$(date +%s)"
TENANT="partition-tenant-$SUFFIX"
WORKER_W1="partition-w1-$SUFFIX"
WORKER_W2="partition-w2-$SUFFIX"
WORKER_W3="partition-w3-$SUFFIX"
WORKER_W4="partition-w4-$SUFFIX"
EXEC_PAUSE="partition-pause-$SUFFIX"
EXEC_ROT="partition-rotation-$SUFFIX"
RACE_COUNT=6

log()  { printf "[partition-chaos] %s\n" "$*"; }
fail() { printf "[partition-chaos] FAIL: %s\n" "$*" >&2; exit 1; }

[[ -n "$DB_URL" ]] || fail "LINGOPACK_TEST_POSTGRES_URL is required (use a disposable database)"
[[ -x "$BIN" ]] || fail "lingopack binary not found at $BIN; build it with: cargo build"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required (JSON parsing and HMAC token crafting)"
export LINGOPACK_TEST_POSTGRES_URL="$DB_URL"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/lingopack-partition.XXXXXX")"
PIDS=()
STOPPED_PID=""

cleanup() {
  local pid
  if [[ -n "${STOPPED_PID:-}" ]]; then kill -CONT "$STOPPED_PID" 2>/dev/null || true; fi
  for pid in "${PIDS[@]:-}"; do kill -9 "$pid" 2>/dev/null || true; done
  for pid in "${PIDS[@]:-}"; do wait "$pid" 2>/dev/null || true; done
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

# json_get <file> <dot.path> - print a scalar field; JSON null prints "null".
json_get() {
  python3 -c 'import json, sys
data = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    data = data[key]
print("null" if data is None else data)' "$1" "$2"
}

assert_no_lease() {
  python3 -c 'import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("lease") is None, data' "$WORKDIR/last_body"
}

# request METHOD PORT PATH TOKEN [JSON_BODY]
# Sets REQ_CODE (HTTP status or 000 on transport failure/timeout) and writes
# the response body to "$WORKDIR/last_body".
request() {
  local method=$1 port=$2 path=$3 token=$4 body=${5:-}
  local max_time="${CURL_MAX_TIME:-15}"
  REQ_CODE=000
  : > "$WORKDIR/last_body"
  if [[ -n "$body" ]]; then
    if ! REQ_CODE=$(curl -sS --max-time "$max_time" -o "$WORKDIR/last_body" -w "%{http_code}" -X "$method" \
        -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        --data "$body" "http://127.0.0.1:$port$path" 2>>"$WORKDIR/curl.log"); then
      REQ_CODE=000
    fi
  else
    if ! REQ_CODE=$(curl -sS --max-time "$max_time" -o "$WORKDIR/last_body" -w "%{http_code}" -X "$method" \
        -H "Authorization: Bearer $token" "http://127.0.0.1:$port$path" 2>>"$WORKDIR/curl.log"); then
      REQ_CODE=000
    fi
  fi
}

start_coordinator() {
  local name=$1 port=$2
  shift 2
  "$BIN" coordinator serve \
    --listen "127.0.0.1:$port" \
    --auth-secret "$SECRET" \
    --database-url "$DB_URL" \
    --reaper-interval-ms 300 \
    "$@" \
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
  log "killing coordinator pid $pid"
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  if [[ "$STOPPED_PID" == "$pid" ]]; then STOPPED_PID=""; fi
}

wait_healthy() {
  local port=$1 deadline=$(( $(date +%s) + 30 ))
  while :; do
    if curl -sf "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; then return 0; fi
    if [[ $(date +%s) -ge $deadline ]]; then fail "coordinator on port $port did not recover"; fi
    sleep 0.2
  done
}

# Craft an lp1 client token with controlled iat/exp offsets to simulate token
# clock skew (no system clock is modified).
mint_skew_token() {
  local iat_offset=$1 exp_offset=$2
  SKEW_SECRET="$SECRET" SKEW_TENANT="$TENANT" IAT_OFFSET="$iat_offset" EXP_OFFSET="$exp_offset" python3 - <<'PY'
import base64, hashlib, hmac, json, os, time, uuid
def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
now = int(time.time())
claims = {
    "role": "client",
    "sub": "partition-skew-client",
    "tenant_id": os.environ["SKEW_TENANT"],
    "iat": now + int(os.environ["IAT_OFFSET"]),
    "exp": now + int(os.environ["EXP_OFFSET"]),
    "jti": "skew-" + str(uuid.uuid4()),
}
payload = b64(json.dumps(claims, separators=(",", ":")).encode())
input = "lp1." + payload
signature = hmac.new(os.environ["SKEW_SECRET"].encode(), input.encode(), hashlib.sha256).digest()
print(input + "." + b64(signature))
PY
}

# lease_loop TAG LEASE_PORT WORKER TOKEN COMPLETE_PORT
# Leases and completes jobs until the lease endpoint returns null. Leases are
# submitted to one coordinator and completed through the other.
lease_loop() {
  local tag=$1 lease_port=$2 worker=$3 token=$4 complete_port=$5
  local body="$WORKDIR/race-body-$tag.json"
  local grants="$WORKDIR/grants-$tag"
  local code parsed exec_id attempt gen
  : > "$grants"
  while :; do
    if ! code=$(curl -sS --max-time 15 -o "$body" -w "%{http_code}" -X POST \
        -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        --data '{"lease_ms":60000}' \
        "http://127.0.0.1:$lease_port/workers/$worker/lease" 2>>"$WORKDIR/curl.log"); then
      echo "lease-curl-error" >> "$grants"
      break
    fi
    if [[ "$code" != "200" ]]; then echo "lease-http-$code" >> "$grants"; break; fi
    parsed=$(python3 -c 'import json, sys
data = json.load(open(sys.argv[1])).get("lease")
if data is None:
    print("")
else:
    print(data["job"]["request"]["execution_id"], data["attempt"], data["lease_generation"])' "$body")
    if [[ -z "$parsed" ]]; then break; fi
    read -r exec_id attempt gen <<< "$parsed"
    printf '%s %s %s\n' "$exec_id" "$attempt" "$gen" >> "$grants"
    # Small simulated build duration so both workers hold leases concurrently.
    sleep 0.1
    if ! code=$(curl -sS --max-time 15 -o "$body.complete" -w "%{http_code}" -X POST \
        -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
        --data "{\"worker_id\":\"$worker\",\"attempt\":$attempt,\"lease_generation\":$gen,\"result\":{\"result_digest\":\"race-$exec_id\",\"artifact_digest\":\"sha256:race\"}}" \
        "http://127.0.0.1:$complete_port/jobs/$exec_id/complete" 2>>"$WORKDIR/curl.log"); then
      echo "complete-curl-error-$exec_id" >> "$grants"
      break
    fi
    if [[ "$code" != "200" ]]; then echo "complete-http-$code-$exec_id" >> "$grants"; break; fi
  done
  return 0
}

log "database: $DB_URL"
log "binary:   $BIN"
log "tenant:   $TENANT"

CLIENT_TOKEN=$("$BIN" coordinator token client --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
OLD_CLIENT_TOKEN=$("$BIN" coordinator token client --tenant "$TENANT" --secret "$PREVIOUS_SECRET" --ttl-seconds 3600)
TOKEN_W1=$("$BIN" coordinator token worker --worker-id "$WORKER_W1" --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
TOKEN_W2=$("$BIN" coordinator token worker --worker-id "$WORKER_W2" --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
TOKEN_W3=$("$BIN" coordinator token worker --worker-id "$WORKER_W3" --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
TOKEN_W4=$("$BIN" coordinator token worker --worker-id "$WORKER_W4" --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 3600)
log "minted client and worker tokens (including one signed by the previous secret)"

PORT_A=$(free_port)
PORT_B=$(free_port)
PORT_C=$(free_port)

# Both coordinators accept the current and previous HMAC secret (rotation overlap).
start_coordinator coord-a "$PORT_A" --auth-secret-previous "$PREVIOUS_SECRET"
PID_A=$COORD_PID
start_coordinator coord-b "$PORT_B" --auth-secret-previous "$PREVIOUS_SECRET"
PID_B=$COORD_PID

# ---- 1. Token rotation overlap on a live process --------------------------
request POST "$PORT_A" "/jobs" "$OLD_CLIENT_TOKEN" \
  "{\"execution_id\":\"$EXEC_ROT\",\"idempotency_key\":\"rot-key-$EXEC_ROT\",\"project_path\":\"/tmp/partition-project\",\"tenant_id\":\"$TENANT\",\"max_attempts\":1}"
[[ "$REQ_CODE" == "200" ]] || fail "a token signed by the previous secret must be accepted during overlap (got $REQ_CODE: $(cat "$WORKDIR/last_body"))"
request GET "$PORT_A" "/jobs/$EXEC_ROT" "$OLD_CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "GET with the previous-secret token returned $REQ_CODE"
log "previous HMAC secret token accepted during rotation overlap"

# ---- 2. Token clock-skew checks (controlled iat/exp, no system clock change) --
GOOD_TOKEN=$(mint_skew_token 30 3600)
request GET "$PORT_A" "/jobs/$EXEC_ROT" "$GOOD_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "token with iat +30s (inside 60s skew allowance) must be accepted, got $REQ_CODE: $(cat "$WORKDIR/last_body")"
FUTURE_TOKEN=$(mint_skew_token 120 3600)
request GET "$PORT_A" "/jobs/$EXEC_ROT" "$FUTURE_TOKEN"
[[ "$REQ_CODE" == "401" ]] || fail "token with iat +120s (beyond 60s skew allowance) must be rejected with 401, got $REQ_CODE"
EXPIRED_TOKEN=$(mint_skew_token -120 -60)
request GET "$PORT_A" "/jobs/$EXEC_ROT" "$EXPIRED_TOKEN"
[[ "$REQ_CODE" == "401" ]] || fail "expired token must be rejected with 401, got $REQ_CODE"
SHORT_TOKEN=$("$BIN" coordinator token client --tenant "$TENANT" --secret "$SECRET" --ttl-seconds 2)
request GET "$PORT_A" "/jobs/$EXEC_ROT" "$SHORT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "fresh 2s token must be accepted, got $REQ_CODE"
sleep 3
request GET "$PORT_A" "/jobs/$EXEC_ROT" "$SHORT_TOKEN"
[[ "$REQ_CODE" == "401" ]] || fail "token must expire after a controlled sleep, got $REQ_CODE"
log "token clock-skew checks passed (iat +30 accepted, iat +120 rejected, expired rejected, sleep expiry rejected)"

# Retire the rotation probe job so it cannot be picked up by later lease checks.
request POST "$PORT_A" "/jobs/$EXEC_ROT/cancel" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "cancelling the rotation probe job returned $REQ_CODE: $(cat "$WORKDIR/last_body")"

# ---- 3. Pause/partition one coordinator mid-lease ---------------------------
CAPS_W1="{\"worker_id\":\"$WORKER_W1\",\"capabilities\":{\"architecture\":\"arm64\",\"cpu_millis\":8000,\"memory_mib\":8192,\"disk_mib\":16384,\"max_concurrency\":1,\"cache_projects\":[]}}"
CAPS_W2="{\"worker_id\":\"$WORKER_W2\",\"capabilities\":{\"architecture\":\"arm64\",\"cpu_millis\":8000,\"memory_mib\":8192,\"disk_mib\":16384,\"max_concurrency\":1,\"cache_projects\":[]}}"
request POST "$PORT_A" "/workers/register" "$TOKEN_W1" "$CAPS_W1"
[[ "$REQ_CODE" == "200" ]] || fail "worker W1 register via A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
request POST "$PORT_B" "/workers/register" "$TOKEN_W2" "$CAPS_W2"
[[ "$REQ_CODE" == "200" ]] || fail "worker W2 register via B returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
request POST "$PORT_A" "/jobs" "$CLIENT_TOKEN" \
  "{\"execution_id\":\"$EXEC_PAUSE\",\"idempotency_key\":\"pause-key-$EXEC_PAUSE\",\"project_path\":\"/tmp/partition-project\",\"tenant_id\":\"$TENANT\",\"max_attempts\":3}"
[[ "$REQ_CODE" == "200" ]] || fail "job submit on A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
request POST "$PORT_A" "/workers/$WORKER_W1/lease" "$TOKEN_W1" '{"lease_ms":6000}'
[[ "$REQ_CODE" == "200" ]] || fail "lease on A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
GEN1=$(json_get "$WORKDIR/last_body" lease.lease_generation)
ATTEMPT1=$(json_get "$WORKDIR/last_body" lease.attempt)
[[ "$GEN1" == "1" && "$ATTEMPT1" == "1" ]] || fail "first lease must be generation 1 attempt 1, got gen=$GEN1 attempt=$ATTEMPT1"

# While the lease is active, neither the same worker nor a free worker may get a duplicate lease.
request POST "$PORT_B" "/workers/$WORKER_W1/lease" "$TOKEN_W1" '{"lease_ms":60000}'
[[ "$REQ_CODE" == "200" ]] || fail "duplicate lease check via B returned $REQ_CODE"
assert_no_lease || fail "B granted a duplicate lease to the worker already holding the job"
request POST "$PORT_B" "/workers/$WORKER_W2/lease" "$TOKEN_W2" '{"lease_ms":60000}'
[[ "$REQ_CODE" == "200" ]] || fail "free-worker lease check via B returned $REQ_CODE"
assert_no_lease || fail "B granted a second active lease for a job already leased on A"
log "no duplicate active lease while generation $GEN1 is held on A"

# Freeze A: clients time out; B stays healthy and must respect the lease until expiry.
log "SIGSTOP coordinator A (pid $PID_A) to simulate a partition/frozen host"
kill -STOP "$PID_A"
STOPPED_PID="$PID_A"
sleep 0.3
STATE_A=$(ps -o stat= -p "$PID_A" | tr -d " ")
[[ "$STATE_A" == T* ]] || fail "coordinator A was not stopped (state=$STATE_A)"
CURL_MAX_TIME=1 request GET "$PORT_A" "/healthz" ""
[[ "$REQ_CODE" == "000" ]] || fail "frozen coordinator A should time out, got HTTP $REQ_CODE"
request GET "$PORT_B" "/jobs/$EXEC_PAUSE" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" && "$(json_get "$WORKDIR/last_body" status)" == "leased" ]] || fail "B should still serve the leased job while A is frozen"
request POST "$PORT_B" "/workers/$WORKER_W2/lease" "$TOKEN_W2" '{"lease_ms":60000}'
[[ "$REQ_CODE" == "200" ]] || fail "lease W2 via B before expiry returned $REQ_CODE"
assert_no_lease || fail "B granted a replacement lease before generation $GEN1 expired"
log "frozen A times out for clients; B keeps the active lease intact until expiry"

# Wait for the lease to expire on B (A is frozen and cannot reap it).
deadline=$(( $(date +%s) + 30 ))
while :; do
  request POST "$PORT_B" "/workers/$WORKER_W2/lease" "$TOKEN_W2" '{"lease_ms":60000}'
  [[ "$REQ_CODE" == "200" ]] || fail "lease W2 via B returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
  if [[ "$(json_get "$WORKDIR/last_body" lease)" != "null" ]]; then break; fi
  [[ $(date +%s) -ge $deadline ]] && fail "lease never expired/replaced on B while A was frozen"
  sleep 0.3
done
GEN2=$(json_get "$WORKDIR/last_body" lease.lease_generation)
ATTEMPT2=$(json_get "$WORKDIR/last_body" lease.attempt)
LEASE_A2=$(json_get "$WORKDIR/last_body" lease.worker_id)
LEASE_EXEC=$(json_get "$WORKDIR/last_body" lease.job.request.execution_id)
[[ "$GEN2" == "2" && "$ATTEMPT2" == "2" ]] || fail "replacement lease must be generation 2 attempt 2, got gen=$GEN2 attempt=$ATTEMPT2"
[[ "$LEASE_A2" == "$WORKER_W2" && "$LEASE_EXEC" == "$EXEC_PAUSE" ]] || fail "unexpected replacement lease worker=$LEASE_A2 job=$LEASE_EXEC"
log "worker $WORKER_W2 granted generation $GEN2 attempt $ATTEMPT2 on B while A is frozen"

# Old generation is fenced on B.
request POST "$PORT_B" "/jobs/$EXEC_PAUSE/renew" "$TOKEN_W1" \
  "{\"worker_id\":\"$WORKER_W1\",\"attempt\":$ATTEMPT1,\"lease_generation\":$GEN1,\"lease_ms\":60000}"
[[ "$REQ_CODE" == "409" ]] || fail "old generation renew on B must be 409, got $REQ_CODE"
request POST "$PORT_B" "/jobs/$EXEC_PAUSE/complete" "$TOKEN_W1" \
  "{\"worker_id\":\"$WORKER_W1\",\"attempt\":$ATTEMPT1,\"lease_generation\":$GEN1,\"result\":{\"result_digest\":\"stale-result\"}}"
[[ "$REQ_CODE" == "409" ]] || fail "old generation complete on B must be 409, got $REQ_CODE"
log "old generation $GEN1 fenced with 409 on B"

# Resume A: it must recover from shared state, reject the stale generation, and
# let the replacement generation complete. No duplicate lease may be granted.
log "SIGCONT coordinator A (pid $PID_A)"
kill -CONT "$PID_A"
STOPPED_PID=""
wait_healthy "$PORT_A"
request GET "$PORT_A" "/jobs/$EXEC_PAUSE" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "GET job on recovered A returned $REQ_CODE"
[[ "$(json_get "$WORKDIR/last_body" status)" == "leased" ]] || fail "recovered A must see the job leased by B"
[[ "$(json_get "$WORKDIR/last_body" lease_generation)" == "$GEN2" ]] || fail "recovered A must see lease_generation $GEN2"
[[ "$(json_get "$WORKDIR/last_body" attempts)" == "2" ]] || fail "recovered A must see attempts=2"
request POST "$PORT_A" "/jobs/$EXEC_PAUSE/renew" "$TOKEN_W1" \
  "{\"worker_id\":\"$WORKER_W1\",\"attempt\":$ATTEMPT1,\"lease_generation\":$GEN1,\"lease_ms\":60000}"
[[ "$REQ_CODE" == "409" ]] || fail "old generation renew on recovered A must be 409, got $REQ_CODE"
request POST "$PORT_A" "/jobs/$EXEC_PAUSE/complete" "$TOKEN_W1" \
  "{\"worker_id\":\"$WORKER_W1\",\"attempt\":$ATTEMPT1,\"lease_generation\":$GEN1,\"result\":{\"result_digest\":\"stale-result\"}}"
[[ "$REQ_CODE" == "409" ]] || fail "old generation complete on recovered A must be 409, got $REQ_CODE"
request POST "$PORT_A" "/workers/$WORKER_W1/lease" "$TOKEN_W1" '{"lease_ms":60000}'
[[ "$REQ_CODE" == "200" ]] || fail "lease check for W1 on recovered A returned $REQ_CODE"
assert_no_lease || fail "recovered A granted a duplicate lease for the already-leased job"
request POST "$PORT_A" "/jobs/$EXEC_PAUSE/complete" "$TOKEN_W2" \
  "{\"worker_id\":\"$WORKER_W2\",\"attempt\":$ATTEMPT2,\"lease_generation\":$GEN2,\"result\":{\"result_digest\":\"partition-result\",\"artifact_digest\":\"sha256:partition\"}}"
[[ "$REQ_CODE" == "200" ]] || fail "replacement generation complete on recovered A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
[[ "$(json_get "$WORKDIR/last_body" status)" == "succeeded" ]] || fail "job must succeed via generation $GEN2 on recovered A"
request GET "$PORT_B" "/jobs/$EXEC_PAUSE" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" && "$(json_get "$WORKDIR/last_body" status)" == "succeeded" ]] || fail "B must see the succeeded job after A recovered"
[[ "$(json_get "$WORKDIR/last_body" result.result_digest)" == "partition-result" ]] || fail "result digest changed across recovery"
log "recovered A accepted generation $GEN2 completion; stale generation remained fenced"

# ---- 4. Concurrent leasing from both coordinators: no duplicate active leases --
CAPS_W3="{\"worker_id\":\"$WORKER_W3\",\"capabilities\":{\"architecture\":\"arm64\",\"cpu_millis\":8000,\"memory_mib\":8192,\"disk_mib\":16384,\"max_concurrency\":1,\"cache_projects\":[]}}"
CAPS_W4="{\"worker_id\":\"$WORKER_W4\",\"capabilities\":{\"architecture\":\"arm64\",\"cpu_millis\":8000,\"memory_mib\":8192,\"disk_mib\":16384,\"max_concurrency\":1,\"cache_projects\":[]}}"
request POST "$PORT_A" "/workers/register" "$TOKEN_W3" "$CAPS_W3"
[[ "$REQ_CODE" == "200" ]] || fail "worker W3 register via A returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
request POST "$PORT_B" "/workers/register" "$TOKEN_W4" "$CAPS_W4"
[[ "$REQ_CODE" == "200" ]] || fail "worker W4 register via B returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
for index in $(seq 0 $(( RACE_COUNT - 1 ))); do
  request POST "$PORT_A" "/jobs" "$CLIENT_TOKEN" \
    "{\"execution_id\":\"partition-race-$SUFFIX-$index\",\"idempotency_key\":\"race-key-$SUFFIX-$index\",\"project_path\":\"/tmp/partition-project\",\"tenant_id\":\"$TENANT\",\"max_attempts\":1}"
  [[ "$REQ_CODE" == "200" ]] || fail "race job $index submit returned $REQ_CODE: $(cat "$WORKDIR/last_body")"
done
lease_loop w3 "$PORT_A" "$WORKER_W3" "$TOKEN_W3" "$PORT_B" &
LOOP_A=$!
PIDS+=("$LOOP_A")
lease_loop w4 "$PORT_B" "$WORKER_W4" "$TOKEN_W4" "$PORT_A" &
LOOP_B=$!
PIDS+=("$LOOP_B")
wait "$LOOP_A" || fail "concurrent leasing loop W3 failed"
wait "$LOOP_B" || fail "concurrent leasing loop W4 failed"
cat "$WORKDIR/grants-w3" "$WORKDIR/grants-w4" > "$WORKDIR/grants-all"
[[ -s "$WORKDIR/grants-w3" && -s "$WORKDIR/grants-w4" ]] \
  || fail "both coordinators must have granted at least one lease in the concurrent phase"
if grep -Eq '^(lease|complete)-' "$WORKDIR/grants-all"; then
  cat "$WORKDIR/grants-all" >&2
  fail "concurrent lease/complete loop reported an error"
fi
python3 - "$WORKDIR/grants-all" "$RACE_COUNT" <<'PY'
import sys
path, expected = sys.argv[1], int(sys.argv[2])
seen = {}
for line in open(path):
    parts = line.split()
    if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
        raise SystemExit(f"unexpected grant record: {line!r}")
    execution_id, attempt, generation = parts
    if execution_id in seen:
        raise SystemExit(f"duplicate active lease grant for {execution_id}: {seen[execution_id]} and {(attempt, generation)}")
    if attempt != "1" or generation != "1":
        raise SystemExit(f"unexpected attempt/generation for {execution_id}: {attempt}/{generation}")
    seen[execution_id] = (attempt, generation)
if len(seen) != expected:
    raise SystemExit(f"expected {expected} unique leases, got {len(seen)}")
print(f"verified {len(seen)} unique generation-1 leases across both coordinators")
PY
for index in $(seq 0 $(( RACE_COUNT - 1 ))); do
  race_id="partition-race-$SUFFIX-$index"
  request GET "$PORT_B" "/jobs/$race_id" "$CLIENT_TOKEN"
  [[ "$REQ_CODE" == "200" ]] || fail "GET race job $index on B returned $REQ_CODE"
  [[ "$(json_get "$WORKDIR/last_body" status)" == "succeeded" ]] || fail "race job $index must be succeeded"
  [[ "$(json_get "$WORKDIR/last_body" attempts)" == "1" ]] || fail "race job $index must have attempts=1"
  [[ "$(json_get "$WORKDIR/last_body" lease_generation)" == "1" ]] || fail "race job $index must have lease_generation=1"
done
log "concurrent leasing from A and B granted every job exactly once (generation 1) and completed it"

# ---- 5. Full restart: results survive; removed previous secret is rejected ----
kill_coordinator "$PID_A"
kill_coordinator "$PID_B"
start_coordinator coord-c "$PORT_C"
PID_C=$COORD_PID
request GET "$PORT_C" "/jobs/$EXEC_PAUSE" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "GET paused job on restarted C returned $REQ_CODE"
[[ "$(json_get "$WORKDIR/last_body" status)" == "succeeded" ]] || fail "paused job result must survive a full restart"
[[ "$(json_get "$WORKDIR/last_body" result.result_digest)" == "partition-result" ]] || fail "paused job digest changed across restart"
[[ "$(json_get "$WORKDIR/last_body" lease_generation)" == "$GEN2" ]] || fail "lease_generation changed across restart"
request GET "$PORT_C" "/jobs/$EXEC_ROT" "$CLIENT_TOKEN"
[[ "$REQ_CODE" == "200" ]] || fail "GET rotation job on C with current token returned $REQ_CODE"
request GET "$PORT_C" "/jobs/$EXEC_ROT" "$OLD_CLIENT_TOKEN"
[[ "$REQ_CODE" == "401" ]] || fail "removed previous secret must reject its old token with 401 after restart, got $REQ_CODE"
log "restart preserved results and rejected the token signed by the removed previous secret"
kill_coordinator "$PID_C"

# ---- 6. Controlled-timestamp clock skew with two PostgreSQL connections -------
if command -v cargo >/dev/null 2>&1; then
  log "running controlled-clock PostgreSQL lease skew test (postgres_clock_skew)"
  ( cd "$ROOT" && cargo test -p lingopack-coordinator --test postgres_clock_skew -- --nocapture ) \
    || fail "controlled-clock PostgreSQL lease skew test failed"
else
  log "cargo not available; skipping controlled-clock Rust test"
fi

log "partition/clock-skew chaos smoke test passed"

log "NOTE: single-host simulation only (SIGSTOP/SIGCONT, crafted token timestamps, controlled sleeps); no real multi-host network partition or system clock skew was used."
