# HTTP differential harness

`scripts/go-port/diff-http.sh` runs two sentinel binaries on copies of one
seeded database. It sends the same requests to both and compares the answers.
It covers item 3 of the definition of done in `PLAN.md`.

## Usage

"Get a Rust baseline binary" in [`../oracles.md`](../oracles.md) says how
to get `./sentinel-rust` from the `1.1.11` release image or commit `a20f070`.

```bash
go build -o sentinel-go ./cmd/sentinel
scripts/go-port/diff-http.sh ./sentinel-rust ./sentinel-go
scripts/go-port/diff-http.sh ./sentinel-go ./sentinel-rust   # binA also seeds the DB, so run both orders
```

Options (after the two binaries):

| Option | Effect |
|---|---|
| `--only REGEX` | Run only the cases whose name matches. Skips the coverage gate. |
| `--keep` | Keep the workdir on success. It is always kept on failure. |
| `--env-a K=V`, `--env-b K=V` | Extra environment for one side, for example to plant a mismatch. |
| `--sql-b DB:SQL` | Run SQL on B's copy of `metrics` or `analytics` before B starts. |
| `--openapi FILE` | The contract to check coverage against. Default: `openapi.json`. |

The script prints one row per case (`PASS`/`FAIL`, profile, status, JSON
verdict, raw-bytes verdict, case name) and the first difference under each
failure. It exits non-zero if a case fails, or if an `openapi.json` operation
got no `200` from A with a valid token. The workdir keeps every response as
`responses/<profile>/<case>.A|.B` (first line: status and content type), plus
the log of each process.

`diff-http.sh harvest <rust-binary>` regenerates
`scripts/go-port/diff-http-traffic-sample.json`. See "Seed".

Needs `python3` (stdlib only) and nothing else.

## What one run does

1. Starts a fake Docker Engine on a Unix socket (`DOCKER_HOST`). It lists five
   fixed containers: one with no name, one whose inspect returns 404, and one
   with `RestartCount: -1`. `/api/push-payload` is then deterministic.
2. Starts binA on an empty data directory so it creates the schema, then stops it.
3. Inserts the seed rows with the `sqlite3` module.
4. Starts binA again and waits 3 s so its startup passes (metrics retention and
   downsample, traffic 1m to 1h and 1h to 1d compaction) settle the data. Then
   it stops binA and checkpoints the WAL.
5. For each profile, copies the settled directory for A and B, starts both, and
   runs the cases. Each request goes to A, then to B.

Environment for every process: `TOKEN`, `PORT`, `BIND_ADDRESS=127.0.0.1`,
`DATA_DIR`, `PUSH_ENABLED=false`, `COLLECTOR_ENABLED=false`,
`STORAGE_ENABLED=false`, `CONTROL_PLANE_ENABLED=false`,
`LOG_ARCHIVE_ENABLED=false`, `GEOIP_ENABLED=false`, `DOCKER_HOST`, and a
`TRAFFIC_ACCESS_LOG_PATH` that never exists. Nothing writes to the database
while the cases run.

| Profile | `DEBUG` | `TRAFFIC_ENABLED` | Purpose |
|---|---|---|---|
| `main` | `true` | `true` | Every route. `/api/stats` is only routed with `DEBUG`. History rows carry `human_friendly_time`. |
| `plain` | `false` | `false` | `/api/stats` 404, traffic routes 404 (disabled), history without `human_friendly_time`. |

## Seed

The seed is relative to an anchor: the current time, floored to the minute.
Each request's `from`/`to` is a fixed offset from that anchor.

- Host series (`cpu_usage`, `memory_usage`, `network_usage`, `load_average`):
  one row every 5 s for the last 3 h, and one row per minute from 3 days to
  25 h ago. Fixed rows hold values that test number formatting: `{:.2}`
  rounding ties (`0.125`, `2.675`, `1.005`, `99.995`), shortest float output
  (`0.1+0.2`), and exponents (`1e-7`, `1.5e21`).
- No host rows fall in [anchor-70 min, anchor-50 min). The push payload's
  trailing 1 h window therefore stays the same for 10 minutes after seeding.
- `disk_usage`: three mounts. `container_*`: three containers with series,
  including the name `postgres db`, plus `worker-old`, which has a status row
  and no series. Also `host_status` and `container_status`.
- Traffic: the sample rows are spread over twelve 1m buckets, eleven 1h buckets
  and nine 1d buckets. Counters are scaled per bucket, and some apps are left
  out of some buckets. The `city` and `traffic_city_coords` rows are written
  by the script. `JP|Tokyo|Tokyo` has no coordinates.
- Traffic keys: `jc4wsgs`, and the resource `rs1abc` with `rs1abc-web` and
  `rs1abc-pr-2`. Also `rs1abcx`, which the resource routes must not include.

The traffic sample holds real HyperLogLog and t-digest blobs. The Rust traffic
pipeline wrote them from a synthetic Traefik access log (`TRAFFIC_TOPN=8`, so
the sample has `__other__` rows). Because the blobs come from Rust, the Go
binary must decode sketches that Rust wrote, as `PLAN.md` requires. Regenerate
the sample only when the sketch format changes on purpose.

## Comparison rules

A case passes when all of these hold:

- The status codes are equal.
- The `Content-Type` headers are equal.
- The JSON bodies are equal by a strict comparison: `1` and `1.0` differ, and
  so do key sets and list lengths. A body that is not JSON is compared as bytes.
- The raw bytes are equal. This rule does not apply to a case that lists
  ignored fields or a `raw_exempt` reason. Its raw column then shows `masked`.

The script lists the time-dependent and host-dependent fields in `diff-http.py`,
next to the cases. Everything else is compared.

| Case | Ignored or normalized | Why |
|---|---|---|
| `/api/cpu/current` | `time`, `percent` | sysinfo samples them at request time |
| `/api/memory/current` | `time`, `available`, `used`, `usedPercent`, `free` | `/proc/meminfo`, refreshed every 500 ms. `total` is compared. |
| `/api/stats` | `memory_usage.{available,used,usedPercent,free}` | same as above |
| `/api/push-payload` | `payload.containers[*].time` | time of the push cycle |
| `/api/push-payload` | `payload.containers` sorted by `id`. Raw bytes exempt. | Rust lists containers in inspect completion order. `labels` is a `HashMap` with random key order. |

An ignored value is not removed. It is replaced by its JSON type and, for a
string, its shape with digit runs collapsed (`<ignored str N-N-NTN:N:N.NZ>`).
A change of type or timestamp format still fails. An ignore path that matches
nothing in a 200 response fails the case, so a misspelled path cannot turn a
check off.

Cases marked `now_relative` are the traffic `series` and `dashboard` cases.
Their buckets follow the wall clock. A mismatch there is retried once, because
an hour or day boundary can fall between the A and B requests. The table marks
such a case `(retried)`.

## Cases

384 cases over the 39 `openapi.json` operations (39 paths, all `GET`). All 39
get a 200 with a valid token.

- History routes (host and per-container): full range, bucketed, no
  parameters, empty and inverted ranges, empty `from`/`bucket_ms`, malformed
  `from`/`to`, and `bucket_ms` of `0`, `-5`, `abc`, and overflow.
- `/api/disk/history`: mount filters, duplicates, empty items, and the
  1000/1001 mount limit.
- Containers: names with a space (`%20` and `+`), a status-only container, and
  an unknown container.
- Traffic, at server, app, and resource scope: every dimension, an unknown
  dimension, `limit` of `0`, `-1`, `abc`, and `5000` (clamped), every
  `range`, dashboard limits, an unknown uuid, and `rs1abc-`.
- Auth: no header, wrong token, `bearer` in lower case, a bare token, a double
  space, and the public routes without a token.
- Off-contract probes (not counted for coverage): unknown paths, a trailing
  slash, `POST`/`DELETE` on GET routes, and `/`. Rust answers 405 with an empty
  body and no content type. Go's `ServeMux` answers 405 with a `text/plain`
  body by default, so the Go port has to match this explicitly.

## What the harness does not exercise

| Gap | Reason |
|---|---|
| `/api/traffic/attribution` with a value | Needs a GeoIP database, and `GEOIP_ENABLED=true` downloads one from the network. Only `{"attribution": null}` is compared. |
| `/api/push-status` after a push | Push is off, so only the initial state (all `null`, `0`) is compared. The push crate tests cover the other states. |
| 500 responses | Need a broken database or a failing blocking task. Not reachable from outside without fault injection. |
| `/api/push-payload` when Docker is unreachable | The 500 body contains the Docker client's error text (bollard compared with moby), so the two binaries cannot match. This needs a decision in the api port. |
| `cpu/current` and `memory/current` values | Live host readings. The harness checks only their shape. |
| `payload.filesystem_usage_root.used_percentage` | Compared, not ignored. It reads `statfs("/")` on the same host for both binaries. It can flake only if root disk use crosses a whole percent between the two requests. |

## Proof runs (Rust on both sides)

All runs on `target/release/sentinel` built with `--features traffic`, version 1.1.11.

| Run | Result |
|---|---|
| `diff-http.sh rust rust`, six times | 384/384 PASS each time, 39/39 operations exercised, no retries, exit 0, about 9 s per run |
| `--sql-b "metrics:UPDATE cpu_usage SET percent = percent + 0.01 WHERE time = (SELECT MAX(time) FROM cpu_usage)"` | 6 FAIL (`cpu history all`/`no params` `'61.50' vs '61.51'`, `summary`, `push-payload`, and both `plain` variants), exit 1 |
| `--env-b TOKEN=other-token` | 360 FAIL (`status 200 vs 401`). The 24 public and unauthenticated cases pass. Exit 1. |
| `--sql-b "analytics:DELETE ..."` (one `os` row in `traffic_breakdown_1d`) | 8 FAIL (`breakdown os` and the dashboards, `$.breakdowns.os[1].requests: 13381 vs 13266`), exit 1 |

One early run failed on `stats` with `usedPercent: 66.05 vs 66.07`. The cause
was an ignore path spelled `used_percent`, which matched nothing. That run is
why an ignore path that matches nothing now fails the case.
