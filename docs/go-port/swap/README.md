# Swap kit: Go build and release files

These files replace the Rust build and release files in wave 5 of `../PLAN.md`. Until then the Rust files stay active, and nothing here runs.

## File moves

Run these commands from the repository root, in the same commit that removes the Rust code.

| Action | Command |
|---|---|
| Go Dockerfile becomes the only Dockerfile | `git mv -f Dockerfile.golang Dockerfile` |
| CI with Go jobs only | `cp docs/go-port/swap/ci.yaml .github/workflows/ci.yaml` |
| Release on a GitHub release | `cp docs/go-port/swap/release.yaml .github/workflows/release.yaml` |
| Release on a push to `main` | `cp docs/go-port/swap/release-main.yaml .github/workflows/release-main.yaml` |
| staticcheck configuration | `cp docs/go-port/swap/staticcheck.conf staticcheck.conf` |
| justfile | `cp docs/go-port/swap/justfile justfile` |
| Agent guide | `cp docs/go-port/swap/AGENTS.md AGENTS.md` |
| Dev image script reads the Go version | `cp docs/go-port/swap/coolify-dev.sh scripts/coolify-dev.sh` |
| Remove this kit | `git rm -r docs/go-port/swap` |

`.github/workflows/release-next.yaml` and `Dockerfile.builder` stay as they are. `release-next.yaml` builds only the default target, without build arguments, so the Go Dockerfile needs no change in it.

The Dockerfile is named `Dockerfile.golang` until the swap, not `Dockerfile.go`. A `.go` file at the module root belongs to the root package, so `go vet ./...` and `go test ./...` fail on it.

## What stays the same

- The job names are `test` and `docker` in CI, and `build-push` and `merge-manifest` in the release workflows.
- The image names, tags, labels, secrets, runners, and `cache-from` and `cache-to` scopes are the same.
- The `VERSION` build argument is still the only build argument. An empty value keeps `version.Package`, as an empty `SENTINEL_BUILD_VERSION` did in Rust.
- The final images have the same base (`alpine:3.24` and `scratch`), packages, `PORT`, `/app/db` mode 750, `HEALTHCHECK`, `CMD`, `USER 65532:65532`, `ENTRYPOINT`, and binary paths.

The release workflows differ from the active ones only in one comment. The Go Dockerfile compiles sentinel and flux in separate stages, so the Flux step compiles `cmd/flux` and does not reuse a binary from the first step.

## CI changes

- `cargo fmt` becomes a `gofmt -l` check.
- `cargo clippy` becomes `go vet` and staticcheck v0.8.2. `staticcheck.conf` turns off ST1005, because error texts copy the Rust texts, and SA5008, because `internal/serdejson` reads the `default` and `flatten` tag options.
- `cargo test` (two feature sets) becomes one `go test -race ./...`. Traffic is always compiled in Go.
- `cargo audit` becomes govulncheck v1.10.0.
- The `go` job and its `Test parity` step are removed. The `test` job is now the Go job.

## Prerequisites before the swap

Each item below fails the new CI on the current tree.

1. **staticcheck.** SA4023 at `internal/protocol/protocol_test.go:286` (`server == nil` is never true). Delete the `server == nil` comparison.
2. **govulncheck.** GO-2026-6974 is reachable through `go.opentelemetry.io/otel/trace@v1.45.0`. Fixed in v1.47.0.
3. **govulncheck.** GO-2026-6859 (net/http) is in go1.27.3, the version `go.mod` pins, and is fixed in go1.27.4. Add `toolchain go1.27.4` to `go.mod`. `actions/setup-go` reads the `toolchain` line before the `go` line. The Dockerfile already builds with `golang:1.27.4-alpine3.24`.
4. **internal/version.** Delete `TestPackageMatchesCargoWorkspaceVersion`, which reads `Cargo.toml`.
5. **docs.** `README.md` still documents `cargo run`, `cargo watch`, the `traffic` Cargo feature, the Rust toolchain, and the debug build profile as development mode. Rewrite those parts. Delete `flake.nix` and `flake.lock`, or switch them to a Go toolchain. Delete `rust-toolchain.toml`.
