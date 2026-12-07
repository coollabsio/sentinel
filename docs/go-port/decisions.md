# Go port decision trail

| # | Date | Unit | Decision / result | Evidence |
|---|---|---|---|---|
| 1 | 2026-12-07 | plan | Go module at repo root next to Rust; Rust is the oracle until the swap | PLAN.md |
| 2 | 2026-12-07 | W0 | moby/moby client, modernc sqlite, grpc-go, sketches ported in-package (bytes on disk) | deps.md |
| 3 | 2026-12-07 | W0 | gopsutil dropped: formulas differ from Rust sysinfo; read /proc directly | deps.md |
| 4 | 2026-12-07 | config | own URL validator (net/url disagreed with Rust url crate on 17/105 inputs); IDNA check missing — open | 105-URL Rust oracle test |
| 5 | 2026-12-07 | docker | 25/25 tests; live daemon memory matches `docker stats` | worker report |
| 6 | 2026-12-07 | store | 88/88 tests; Rust<->Go DB files read/append both ways, identical dumps | worker report |
| 7 | 2026-12-07 | store | Go mutex has no poisoning; panic in tx rolls back and re-panics | TestCompactWindowPanicLeavesTheStoreUsable |
| 8 | 2026-12-07 | protocol+flux | 63/63 tests; 133 bodies + 35 routes byte-equal vs Rust flux binary | notes/flux.md |
| 9 | 2026-12-07 | diff-http | 384 cases, 39/39 routes, Rust vs Rust PASS, 3 planted mismatches FAIL | notes/diff-http.md |
| 10 | 2026-12-07 | api (todo) | 405 must be empty body like Rust; docker-unreachable push-payload error text differs | notes/diff-http.md |
| 11 | 2026-12-07 | collector | sysinfo formulas reproduced; goldens from real Rust code under fake /proc, float bits equal | internal/collector/testdata/sysinfo |
| 12 | 2026-12-07 | push | payload byte-identical (serde keys sorted, `3.0` floats); connection error text differs | notes/push.md |
| 13 | 2026-12-07 | logarchive | live Docker run: Rust and Go archive trees byte-identical (rotation, TTY, OOM, resume) | notes/logarchive.md |
| 14 | 2026-12-07 | traffic | woothee-go differed on 436/30,778 UAs -> ported Rust woothee; sketches + pipeline equal to Rust goldens | notes/traffic.md |
| 15 | 2026-12-07 | control | split: core + net, ingress, workload, transfer, images subpackages; core 56 tests | notes/control-split.md |
| 16 | 2026-12-07 | swap (todo) | Rust oracle programs in testdata (collector, traffic) need cargo; keep goldens, drop or archive oracles at W5 | |
| 17 | 2026-12-07 | api | own router (ServeMux redirects/decodes/405 body); diff-http Rust vs Go 384/384 both orders; `internal/serdejson` shared | notes/api.md |
| 18 | 2026-12-07 | control net | 55 tests + 559-input oracle vs Rust render functions | notes/net.md |
| 19 | 2026-12-07 | control ingress | Caddy config byte-equal to Rust; sealed secrets/ACME keys cross-readable; live Pebble ACME run | notes/ingress.md |
| 20 | 2026-12-07 | control workload | 77 tests; fake podman logs line-equal to Rust | notes/workload.md |
| 21 | 2026-12-07 | control transfer | 16 tests; 42 engine scripts byte-equal; rsync/podman not live-tested (not installed) | notes/transfer.md |
| 22 | 2026-12-07 | control images | 27 tests + live PTY terminal through fake Flux | worker report |
| 23 | 2026-12-07 | control all | merge order transfer, images, workload, net, ingress keeps Rust cleanup order | assignment.rs:358 |
