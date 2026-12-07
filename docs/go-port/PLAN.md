# Go port of Sentinel

## Goal

Replace the Rust workspace with a Go module that behaves the same way: same
HTTP API, same environment variables, same SQLite schema and data files, same
gRPC control protocol, same push payloads, same Docker images. Reasons: build
time, code sharing with Coolify Go services, other components move to Go.

## Definition of done

1. Every Rust test (about 850 `#[test]`/`#[tokio::test]`) has a Go test with the
   same behavior, or a row in `docs/go-port/skipped-tests.md` with a reason.
   `scripts/go-port/test-parity.sh` checked this. It ran green at `a20f070`, the
   last Rust commit, and was removed with the Rust code.
2. `go vet ./...` and `go test ./...` pass.
3. The HTTP differential harness (`scripts/go-port/diff-http.sh`) shows the same
   JSON from the Rust and the Go binary for every route in `openapi.json`, on
   the same database file.
4. `docker build` produces the `sentinel`, `host` and `flux` images from Go, with
   static binaries.
5. The Rust code, Cargo files and Rust CI are removed in the last step, after 1-4
   pass.

## Layout

| Rust | Go |
|---|---|
| `src/` (sentinel binary) | `cmd/sentinel/` |
| `crates/flux` (binary + lib) | `cmd/flux/`, `internal/flux/` |
| `crates/config` | `internal/config/` |
| `crates/docker` | `internal/docker/` |
| `crates/store` | `internal/store/` |
| `crates/collector` | `internal/collector/` |
| `crates/push` | `internal/push/` |
| `crates/logarchive` | `internal/logarchive/` |
| `crates/protocol` | `internal/protocol/` (generated `controlv1` + constants) |
| `crates/api` | `internal/api/` |
| `crates/traffic` | `internal/traffic/` |
| `crates/control` | `internal/control/` |
| `crates/sentinel-bench` | stays Rust until the swap, then decided |

Module path: `github.com/coollabsio/sentinel`. Version: `internal/version`
(constant, overridden with `-ldflags -X` from the `VERSION` build arg).

## Library choices

| Need | Go library | Why |
|---|---|---|
| HTTP server | `net/http` `ServeMux` (method + path patterns) | stdlib, enough for the routes |
| Docker | `github.com/moby/moby/client`, `github.com/moby/moby/api` | `github.com/docker/docker` is deprecated since Docker 29 |
| SQLite | `modernc.org/sqlite` | pure Go, no CGO, static binary, fast build |
| gRPC | `google.golang.org/grpc`, `google.golang.org/protobuf` | generated code committed |
| Logging | `log/slog` | stdlib |
| ACME | `golang.org/x/crypto/acme` | |
| PTY | `github.com/creack/pty` | |
| WebSocket | `github.com/coder/websocket` | |
| GeoIP | `github.com/oschwald/maxminddb-golang/v2` | |

Rules for the port:

- Port behavior, not Rust idioms. Keep wire formats, SQL, file formats, env
  names, defaults and error texts that a client can see byte-for-byte the same.
- `openapi.json` is now the frozen contract. A Go test checks that the router
  serves exactly its paths and methods, and that `info.version` matches.
- The traffic subsystem is always compiled; `TRAFFIC_ENABLED` gates it at
  runtime (the shipped Rust image always built with `--features traffic`).
- On-disk data written by Rust (SQLite rows, sketch blobs, archive files) must
  stay readable after an upgrade to the Go binary.
- Each Go test name maps to its Rust test: `Test<PascalCaseOfRustName>` (or a
  subtest with the Rust name) so the parity script can match them.

## Waves

| Wave | Units (parallel inside a wave) |
|---|---|
| 0 | scaffold: go.mod with all deps, proto codegen, `internal/version`, parity script, Go CI job |
| 1 | config, docker, store, protocol, flux, HTTP diff harness |
| 2 | collector, push, logarchive, traffic, control core |
| 3 | api, control feature modules (split decided by the control core unit) |
| 4 | cmd/sentinel, startup tests, diff runs, Dockerfile, CI, justfile, AGENTS.md |
| 5 | remove Rust |

Workers own one package directory each and do not edit `go.mod`, `go.sum` or
another package. They build and test only their own package.
