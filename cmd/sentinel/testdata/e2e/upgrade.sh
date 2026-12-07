#!/usr/bin/env bash
# Upgrade path: the Go binary serves a DATA_DIR that the Rust binary wrote.
# Rust and Go each serve a copy of RUST_DATA_DIR (collector, storage, push
# off) and must answer the stored-data routes with the same bytes. Then Go
# runs with the collector on and must append without losing the old rows.
#
#   cmd/sentinel/testdata/e2e/upgrade.sh RUST_BIN GO_BIN RUST_DATA_DIR
#
# docs/go-port/oracles.md says how to get RUST_BIN.
set -euo pipefail
rust="$(realpath "$1")"; go="$(realpath "$2")"; src="$(realpath "$3")"
work="$(mktemp -d /tmp/sentinel-upgrade.XXXXXX)"
echo "workdir: $work"
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done' EXIT
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

serve() { # name binary collector
  local name="$1" bin="$2" collector="$3" port
  port="$(free_port)"; echo "$port" > "$work/$name.port"
  (cd "$work" && exec env -i PATH=/usr/bin:/bin TOKEN=t PORT="$port" BIND_ADDRESS=127.0.0.1 \
    DATA_DIR="$work/$name" SENTINEL_DEVELOPMENT=0 PUSH_ENABLED=false \
    COLLECTOR_ENABLED="$collector" COLLECTOR_REFRESH_RATE_SECONDS=2 STORAGE_ENABLED=false LOG_ARCHIVE_ENABLED=false \
    TRAFFIC_ENABLED=true GEOIP_ENABLED=false TRAFFIC_ACCESS_LOG_PATH=/nonexistent "$bin" > "$work/$name.log" 2>&1) &
  pids+=($!); echo $! > "$work/$name.pid"
}
stop() { local pid; pid="$(cat "$work/$1.pid")"; kill -TERM "$pid"; wait "$pid" || echo "$1 exited $?"; }
counts() { python3 -I - "$1" <<'PY'
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}/metrics.sqlite?mode=ro", uri=True)
names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
print(" ".join(f"{n}={con.execute(f'SELECT COUNT(*) FROM \"{n}\"').fetchone()[0]}" for n in names))
PY
}

cp -a "$src" "$work/rust"; cp -a "$src" "$work/go"
container="$(python3 -I -c "import sqlite3,sys; print(sqlite3.connect('$src/metrics.sqlite').execute('SELECT container_id FROM container_cpu_usage LIMIT 1').fetchone()[0])")"
echo "before: $(counts "$work/go")"
serve rust "$rust" false; serve go "$go" false; sleep 2

from="from=2000-01-01T00:00:00Z"
routes=(cpu/history memory/history disk/history network/history load/history disk/current
  "container/$container/cpu/history" "container/$container/memory/history" "container/$container/network/history"
  "container/$container/disk/history" "container/$container/disk/current" traffic/apps traffic/overview)
same=0; total=0
for route in "${routes[@]}"; do
  q="$from"; case "$route" in */current|traffic/*) q="";; esac
  a="$(curl -s -H 'Authorization: Bearer t' "http://127.0.0.1:$(cat "$work/rust.port")/api/$route?$q")"
  b="$(curl -s -H 'Authorization: Bearer t' "http://127.0.0.1:$(cat "$work/go.port")/api/$route?$q")"
  total=$((total+1))
  if [ "$a" = "$b" ]; then same=$((same+1)); r=SAME; else r=DIFF; fi
  printf '  %-4s %-48s %6d bytes\n' "$r" "$route" "${#a}"
done
echo "stored-data routes byte-identical: $same/$total"
stop rust; stop go

serve go "$go" true; sleep 8; stop go
echo "after Go appended: $(counts "$work/go")"
python3 -I - "$src" "$work/go" <<'PY'
import sqlite3, sys
old, new = (sqlite3.connect(f"file:{d}/metrics.sqlite?mode=ro", uri=True) for d in sys.argv[1:])
for table in ["cpu_usage", "memory_usage", "container_cpu_usage"]:
    rows = old.execute(f"SELECT * FROM {table}").fetchall()
    kept = sum(1 for r in rows if new.execute(f"SELECT COUNT(*) FROM {table} WHERE " + " AND ".join(
        f"{c[1]} IS ?" for c in old.execute(f"PRAGMA table_info({table})")), r).fetchone()[0])
    print(f"  {table}: {kept}/{len(rows)} Rust rows still present")
PY
