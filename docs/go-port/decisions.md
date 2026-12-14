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
| 24 | 2026-12-07 | sentinel | 27/27 tests; 72 CLI lines equal; diff-http 384/384 both orders; live Docker run equal tables/rows/push shape; Rust data dir upgrade served byte-equal | notes/sentinel.md |
| 25 | 2026-12-07 | infra | Dockerfile.golang (not `.go`: breaks `go vet .`); swap files in docs/go-port/swap | swap/README.md |
| 26 | 2026-12-07 | config | IDNA via x/net/idna + xn-- fix; 58 hosts equal to Rust url crate; reused in control flux_url | TestDomainToASCIIMatchesRustUrlCrate |
| 27 | 2026-12-07 | deps | toolchain go1.27.4 (GO-2026-6859), otel 1.47.0 (GO-2026-6974); internal/deps removed (all deps used); govulncheck clean, staticcheck clean | |
| 28 | 2026-12-07 | build time | measured, this host, 12 cores: cold Go 11.9 s vs Rust 192.8 s; one-file change Go 1.2 s vs Rust 141.2 s | single run each |
| 29 | 2026-12-07 | memory | measured, collector on, 23 containers: idle RSS Go ~29.5 MB vs Rust ~18.7 MB (+58%); images: sentinel 67.3 vs 58 MB, host 32.6 vs 33.8 MB | single run |
| 30 | 2026-12-07 | control e2e | real binaries, 4 pairings (RR baseline, GG, GR, RG): all commands PASS; Go flux bug fixed (EOF dropped -> disconnected late), regression test added | notes/diff-control.md |
| 31 | 2026-12-07 | control e2e | Rust bug not replicated: old stream stays open after revoke (connection.rs:264); Go reports disconnected at once | notes/diff-control.md |
| 32 | 2026-12-07 | bench | sentinel-bench ported (9/9 tests); raw-conn client (net/http client capped c=1 at half); Rust bench phase E bug fixed in Go | notes/sentinel-bench.md |
| 33 | 2026-12-07 | perf | measured, one run each: Go server slower on DB-heavy routes at c=10 (cpu/history ~35k vs 100-130k rps, summary ~11k vs 40-70k); cheap routes equal; OPEN | notes/sentinel-bench.md |
| 34 | 2026-12-07 | swap | Rust removed (reverted in row 38, done again in row 40); last Rust commit then a20f070; proto moved to proto/; oracle generators removed, goldens kept (docs/go-port/oracles.md) | |
| 35 | 2026-12-07 | swap verify | gofmt, vet, staticcheck, govulncheck clean; go test -race all pass; 3 images build, static binary; diff-http Go vs Rust 384/384 both orders | |
| 36 | 2026-12-07 | perf | root cause: Go re-prepared SQL per call (Rust used prepare_cached). Added per-connection LRU statement cache (16, as rusqlite): HostSummary 46.5 -> 23.4 us/op (median of 5) | internal/store/bench_test.go |
| 37 | 2026-12-07 | perf | single reader mutex bound Go to 1.9 cores; 4 read-only connections per store. /api/summary c=10: 11.8-12.4k -> 35.9-47.5k rps (Rust 60.6-76.2k); cpu/history 17-31k -> 45-85k (Rust 57-117k); RSS after load Go 33.4 MB vs Rust 32.5 MB. 3 runs each, same host; user does not need Rust-level performance | |
| 38 | 2026-12-07 | dual run | swap reverted: Rust stays default; Go ships as `-go` image tags from the same workflows; CI runs Go tests and diff-http Rust vs Go | user decision |
| 39 | 2026-12-07 | memory | seeded 77 MB metrics DB (25 containers, 7-day retention shape), 45 s history load, one run each. SQLite cache_size 2000 -> 500 KiB per connection: private memory idle 27 -> 19 MB, load 70 -> 52 MB, 40 s after 38 -> 27 MB, same rps (5460). Rust: 10 idle, 116 load and after. Not done: `runtime.MemProfileRate = 0` in code (the rate change itself records one sample, which allocates the 1.4 MB profile table; only `GODEBUG=memprofilerate=0` at start avoids it); GOMAXPROCS=2 (about half the rps); GOGC/GOMEMLIMIT (CPU cost) | |
| 40 | 2026-12-14 | swap | Rust removed (re-applied fa6a159 on the current tree); last Rust commit 2a51f38: Go is the only build; Dockerfile.golang -> Dockerfile; CI Go-only (gofmt, vet, staticcheck, go test -race, govulncheck); parity and diff-http jobs removed; openapi.json hand-edited, checked by TestOpenapiJsonIsUpToDate; release 1.2.0 | user decision |
