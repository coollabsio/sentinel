#!/usr/bin/env bash
# Runs two sentinel binaries side by side against the real Docker daemon,
# each with its own DATA_DIR, API port and push sink, then compares what
# they wrote (compare.py). Needs /var/run/docker.sock, python3.
#
#   cmd/sentinel/testdata/e2e/run.sh BIN_A BIN_B [SECONDS]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin_a="$(realpath "$1")"; bin_b="$(realpath "$2")"; seconds="${3:-30}"
work="$(mktemp -d /tmp/sentinel-e2e.XXXXXX)"
echo "workdir: $work"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

start() { # side binary
  local side="$1" bin="$2" api sink
  api="$(free_port)"; sink="$(free_port)"
  mkdir -p "$work/$side/data" "$work/$side/api"
  : > "$work/$side/access.log"
  python3 -I "$here/sink.py" "$sink" "$work/$side/sink" & pids+=($!)
  echo "$api" > "$work/$side/port"
  (cd "$work/$side" && exec env -i PATH=/usr/bin:/bin TOKEN=e2e-token PORT="$api" BIND_ADDRESS=127.0.0.1 \
    DATA_DIR="$work/$side/data" SENTINEL_DEVELOPMENT=0 \
    PUSH_ENDPOINT="http://127.0.0.1:$sink" PUSH_INTERVAL_SECONDS=5 \
    COLLECTOR_ENABLED=true COLLECTOR_REFRESH_RATE_SECONDS=5 \
    STORAGE_ENABLED=true STORAGE_REFRESH_RATE_SECONDS=10 STORAGE_VOLUMES_REFRESH_RATE_SECONDS=10 \
    LOG_ARCHIVE_ENABLED=true \
    TRAFFIC_ENABLED=true GEOIP_ENABLED=false TRAFFIC_ACCESS_LOG_PATH="$work/$side/access.log" \
    "$bin" > "$work/$side/stdout.log" 2> "$work/$side/stderr.log") & pids+=($!)
  echo $! > "$work/$side/pid"
}

# A Coolify-managed container that logs, so the log archive has work.
logger="sentinel-e2e-logger-$$"
docker run -d --rm --name "$logger" --label coolify.managed=true --label coolify.applicationUuid=e2e-app \
  busybox sh -c 'i=0; while true; do i=$((i+1)); echo "line $i"; echo "err $i" >&2; sleep 0.2; done' > /dev/null
trap 'cleanup; docker rm -f "$logger" > /dev/null 2>&1 || true' EXIT

start A "$bin_a"
start B "$bin_b"
sleep "$seconds"
docker stop -t 1 "$logger" > /dev/null
sleep 2

for side in A B; do
  port="$(cat "$work/$side/port")"
  for route in summary containers/current cpu/current memory/current cpu/history memory/history push-status disk/history network/history load/history traffic/apps; do
    python3 -I - "$port" "$route" "$work/$side/api/$(echo "$route" | tr / _).json" <<'PY'
import json, sys, urllib.request, urllib.error
port, route, out = sys.argv[1:]
req = urllib.request.Request(f"http://127.0.0.1:{port}/api/{route}", headers={"Authorization": "Bearer e2e-token"})
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        status, body = r.status, r.read()
except urllib.error.HTTPError as e:
    status, body = e.code, e.read()
try:
    body = json.loads(body)
except ValueError:
    body = body.decode()
open(out, "w").write(json.dumps({"status": status, "body": body}))
PY
  done
done

for side in A B; do
  pid="$(cat "$work/$side/pid")"
  start_ns=$(date +%s%N)
  kill -TERM "$pid"
  code=0; wait "$pid" || code=$?
  ms=$(( ($(date +%s%N) - start_ns) / 1000000 ))
  stopped=$(grep -c "all services stopped" "$work/$side/stdout.log" || true)
  echo "exit=$code after ${ms}ms, 'all services stopped' lines=$stopped, stderr=$(wc -c < "$work/$side/stderr.log")B" > "$work/$side/shutdown.txt"
done
cleanup
python3 -I "$here/compare.py" "$work"
