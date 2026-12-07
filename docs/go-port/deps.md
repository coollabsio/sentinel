# Rust crate to Go dependency map

Every third-party Go module the port needs is already in `go.mod`, pinned by
`internal/deps/deps.go` (build tag `tools`, so `go build ./...` skips it and
`go mod tidy` keeps it). Workers do not edit `go.mod`. If a package needs a
module that is not listed here, the worker stops and reports it.

Versions were the latest stable releases on 2026-12-07 (`go get @latest`).

## Go modules in go.mod

| Module | Version | Replaces |
|---|---|---|
| `github.com/moby/moby/client` | v0.6.3 | bollard |
| `github.com/moby/moby/api` | v1.57.0 | bollard (types) |
| `modernc.org/sqlite` | v1.64.0 | rusqlite (bundled) |
| `google.golang.org/grpc` | v1.85.0 | tonic, tonic-health (`grpc/health`) |
| `google.golang.org/protobuf` | v1.36.12 | prost |
| `golang.org/x/crypto` | v0.60.0 | instant-acme (`acme`), ring AEAD (`chacha20poly1305`) |
| `golang.org/x/sys` | v0.50.0 | libc `statfs`, rustix `termios` (`unix`) |
| `github.com/creack/pty` | v1.1.24 | rustix `pty` |
| `github.com/coder/websocket` | v1.8.15 | axum `ws` feature |
| `github.com/oschwald/maxminddb-golang/v2` | v2.9.1 | maxminddb |
| `github.com/hashicorp/golang-lru/v2` | v2.0.7 | lru |
| `github.com/woothee/woothee-go` | v1.10.0 | woothee |
| `github.com/joho/godotenv` | v1.5.1 | dotenvy |

Code generation tools are not in `go.mod`. `scripts/go-port/gen-proto.sh` pins
protoc 36.2, protoc-gen-go v1.36.12 and protoc-gen-go-grpc v1.6.2.

## Rust crate -> Go choice

| Rust crate | Used in | Go choice |
|---|---|---|
| axum | api, flux, sentinel | `net/http` `ServeMux` |
| axum `ws` | flux | `github.com/coder/websocket` |
| utoipa, utoipa-axum | api | none: `openapi.json` is frozen and checked by a Go test |
| bollard | docker, logarchive | `github.com/moby/moby/client` + `api` |
| rusqlite (bundled) | store | `modernc.org/sqlite` (pure Go, no CGO) |
| prost, tonic, tonic-prost | protocol, control, flux | `google.golang.org/protobuf`, `google.golang.org/grpc` |
| prost-build, tonic-prost-build, protoc-bin-vendored | protocol (build) | `scripts/go-port/gen-proto.sh`, output committed in `internal/protocol/controlv1` |
| tonic-health | flux, control tests | `google.golang.org/grpc/health` |
| tokio, tokio-stream, futures-util | all | goroutines, channels, `context` |
| tracing, tracing-subscriber | all | `log/slog` |
| thiserror | all | `errors`, `fmt.Errorf` with `%w` |
| serde, serde_json | all | `encoding/json` |
| clap | sentinel | `flag` |
| dotenvy | sentinel | `github.com/joho/godotenv` |
| url | config, control | `net/url` |
| time | many | `time` |
| reqwest (rustls) | push, control, flux, traffic | `net/http`, `crypto/tls` |
| rustls, rustls-pemfile, tokio-rustls | control, flux, push | `crypto/tls`, `encoding/pem` |
| ring (rand, AEAD CHACHA20_POLY1305) | control | `crypto/rand`, `golang.org/x/crypto/chacha20poly1305` |
| x509-parser | control, flux | `crypto/x509` |
| rcgen | control, flux, push (tests, ACME CSR) | `crypto/x509` (`CreateCertificate`, `CreateCertificateRequest`) |
| instant-acme | control | `golang.org/x/crypto/acme` |
| ed25519-dalek | flux | `crypto/ed25519` |
| sha2 | control, store | `crypto/sha256` |
| base64 | control, flux | `encoding/base64` |
| uuid (v4) | flux | `uuid` (stdlib since Go 1.27) |
| rustix (pty, termios) | control | `github.com/creack/pty`, `golang.org/x/sys/unix` |
| libc (`statfs`) | push | `golang.org/x/sys/unix.Statfs` |
| sysinfo | collector, push, control | read `/proc` and `/etc/os-release` in package, `unix.Statfs` for disks (see below) |
| maxminddb (mmap) | traffic | `github.com/oschwald/maxminddb-golang/v2` |
| arc-swap | traffic | `sync/atomic.Pointer` |
| foldhash | traffic | Go `map` (in-memory hasher only, never serialized) |
| flate2, tar | traffic | `compress/gzip`, `archive/tar` |
| woothee | traffic | `github.com/woothee/woothee-go` (see below) |
| lru | traffic | `github.com/hashicorp/golang-lru/v2` |
| postcard | traffic | port in package (see below) |
| tdigests | traffic | port in package (see below) |
| hyperloglogplus | traffic | port in package (see below) |
| siphasher (SipHash-1-3) | traffic | port in package (see below) |
| tempfile | tests | `t.TempDir()` |
| tower, http-body-util | tests | `net/http/httptest` |

## Decisions and risks for port workers

- **Sketch blobs are ported, not imported.** The traffic tables store postcard
  bytes of a t-digest (`tdigests`), a HyperLogLog++ (`hyperloglogplus`, hashed
  with SipHash-1-3 and a fixed zero key) and `TopN` maps. Go must read rows
  written by Rust and write rows Rust can read. No Go library writes these
  bytes, so `internal/traffic` ports the postcard varint codec, SipHash-1-3,
  the HLL++ register layout and the t-digest merge in package, and checks them
  against golden blobs from the Rust tests.
- **TopN map order.** Rust serializes `TopN` maps in hash order, which is not
  stable. Readers must not depend on entry order, in Go either.
- **sysinfo semantics.** gopsutil computes "used memory" and CPU percent
  differently from sysinfo, so it is not in `go.mod`. Port the few sysinfo
  reads the Rust code makes (CPU usage, memory, load average, uptime, host
  name, OS and kernel version, disk list) from `/proc`, `/etc/os-release` and
  `statfs`, with the same formulas sysinfo uses.
- **woothee data age.** woothee-go v1.10.0 is from 2019; the Rust woothee
  0.13.0 may carry newer rules. The traffic worker compares both on the
  user agents the Rust tests use. If they differ, port the Rust parser in
  package and report it.
- **JSON number output.** serde_json writes an `f64` with a whole value as
  `3.0`; `encoding/json` writes `3`. A field that is `f64` in Rust needs a Go
  type that keeps the `.0`, and the differential harness checks it.
  `encoding/json/v2` needs `GOEXPERIMENT=jsonv2` in Go 1.27.3, so do not use
  it.
- **Protobuf debug output.** prost skipped `Debug` on messages with secrets
  (`ImageBuildRequest`, `WorkloadDeployRequest`, `VolumeBackupPartUrl`,
  `VolumeRestoreRequest`, `DatabaseRestoreRequest`, `ImageServeRequest`,
  `ImageFetchRequest`, `IngressRoute`). Generated Go `String()` prints every
  field, so never log these messages with `%v` or slog attributes.
