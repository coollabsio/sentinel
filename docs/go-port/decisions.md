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
