# sentinel binary

`src/main.rs`, `src/discovery_dns.rs`, `src/tests.rs`, `tests/parity.rs` and
`tests/startup.rs` are now `cmd/sentinel` (one package, like the one Rust
crate). `scripts/go-port/test-parity.sh sentinel`: 27 Rust, 27 Go, none
skipped.

## Files

| File | Holds |
|---|---|
| `main.go` | `run`: dotenv, config, logging, bind, startup API, stores, services, shutdown |
| `cli.go` | the clap command line: help, version, `discovery-dns`, usage errors |
| `logging.go` | the `RUST_LOG`/`DEBUG` filter in front of `logs.Handler` |
| `discovery_dns.go` | the private discovery DNS server |
| `testdata/cli.json` | Rust answers to 72 command lines (`gen-cli-golden.py`) |
| `testdata/e2e/` | live Docker comparison (`run.sh`) and upgrade check (`upgrade.sh`) |

## Wiring choices

- Services run on a small set (`services`): every task reports how it ended
  on one channel, and the first end before a signal exits 1 with the Rust
  text (`required service stopped unexpectedly`, the service error,
  `Sentinel control task stopped unexpectedly`). A panic is recovered and
  reported the same way, so the exit code is 1 as in Rust, not Go's 2.
- The startup API serves a `File`/`FileListener` duplicate of the bound
  socket, as Rust served `try_clone`. Stopping it closes only the duplicate.
- Bind errors print like Rust `io::Error`: `Address already in use (os
  error 98)`.
- `RUST_LOG` unset or invalid gives the default filter, set and empty logs
  nothing, as `EnvFilter::try_from_default_env` did. The target of a record
  is its `target` attribute, else the caller's package named like a Rust
  module (`control::host`, `sentinel` for main). The filter drops records
  before `logs.Handler`, so the `logs.read.v1` buffer holds what stdout
  holds.
- After a clean shutdown the stores are closed, as the Rust drop did.

## Checked against the Rust binary

- `diff-http.sh target/release/sentinel <go>`: 384/384 PASS, 39/39 routes.
  Reverse order (Go seeds and settles the database): 384/384 PASS.
- `go test ./cmd/sentinel` replays `testdata/cli.json`: exit code, stdout
  and stderr equal for 72 command lines (help, version, clap errors and
  suggestions, discovery-dns validation).
- `testdata/e2e/run.sh <rust> <go> 30`, real Docker (23 containers), one
  Coolify-labelled container logging: equal table set, row counts and
  schema SQL in `metrics.sqlite` and `analytics.sqlite`; 6 push requests
  each with the same method, path, HTTP version, header names and 123
  payload key paths with the same JSON types; 11 API routes with the same
  status and keys; the archived container log byte-identical; SIGTERM exits
  0 with `all services stopped`.
- `testdata/e2e/upgrade.sh <rust> <go> <rust data dir>`: on copies of a
  Rust-written DATA_DIR, 13/13 stored-data routes byte-identical. Go then
  collected on the Rust data and kept every Rust row.
- `CONTROL_PLANE_ENABLED=true` with an unreachable endpoint: both create
  `commands.sqlite`, poll, and stop cleanly on SIGTERM.
- Mutation: with the startup API removed, the migration health test fails.

## Differences

- Log lines are slog text (`level=INFO msg=...`), not tracing's format, and
  carry no target or colors.
- `RUST_LOG` accepts `level`, `target=level` and `target`. Span filters
  (`[span]=debug`) and field filters make the filter invalid, so the
  default applies. Rust accepted them.
- `.env` is parsed by godotenv, not dotenvy, and its error text differs.
- Rust caught a panic of one retention or compaction pass, logged it and
  kept the loop. Go exits 1 with `required service task failed: ...`.
- A panic message reads `task panicked with message "..."` without the
  tokio task ID.
- The CLI reproduces clap for the recorded inputs only. Rarer forms (for
  example `help help extra`) can print different text.
