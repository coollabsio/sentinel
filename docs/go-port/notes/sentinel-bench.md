# sentinel-bench port notes

`crates/sentinel-bench` is now `cmd/sentinel-bench` (package `main`). Same
subcommands, flags, env vars, output lines and exit codes (2 for a failed
stress threshold or a usage error, 1 for a run error). `sys` output is
byte-identical to the Rust tool on the same host.

## Deliberate differences

- **HTTP client.** latency, load and stress send requests on raw keep-alive
  HTTP/1.1 connections (`conn.go`), one per worker, instead of `net/http`'s
  client. `net/http` costs about 40us per request on loopback against 20us
  for a raw connection, which halved c=1 throughput on cheap endpoints
  compared with the Rust tool. With the raw client the Go tool reports equal
  or higher throughput than the Rust tool on the same target (see the
  verification below). The analytics live phases and container-id discovery
  still use `net/http`, as their timings are not on the hot path.
- **Phase E/F overview query.** The Rust tool formatted `from`/`to` as RFC 3339
  with milliseconds, which the API rejects (`YYYY-MM-DDTHH:MM:SSZ` only), so
  phase E always timed out ("analytics ingestion was not visible before
  timeout"), against the Rust and the Go server alike. The Go tool sends whole
  seconds; phases E and F pass against the Go server.
- **Flag parsing.** Go `flag` instead of clap: `--flag value` and
  `--flag=value` both work, `--help` text differs, and an env var set to the
  empty string counts as unset.
- `storage` and `analytics` phases A-D run the Go store, collector and traffic
  code in-process, so their timings measure the Go implementation. Work counts
  (rows, dirs, files, compaction rows, country splits) match the Rust tool.

## Verification (2026-12-07, i5-12400F, 12 cores, loopback)

7 alternating runs per tool, `/api/health` load, median (range):

| Server | Tool | c=1 rps | c=10 rps |
|---|---|---|---|
| Go | Go bench | 37 930 (27 911-43 321) | 160 665 (144 626-173 902) |
| Go | Rust bench | 33 083 (30 467-34 183) | 120 726 (116 801-123 755) |
| Rust | Go bench | 53 827 (52 035-57 411) | 155 065 (150 852-167 573) |
| Rust | Rust bench | 45 579 (45 037-46 719) | 157 678 (143 527-161 546) |

Sequential latency (mean of per-endpoint p50) is within run-to-run noise
for both tools: 0.08-0.25 ms (Go tool), 0.09-0.40 ms (Rust tool) on the
Go server.
