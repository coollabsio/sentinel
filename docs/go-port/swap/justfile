# https://just.systems

set unstable
set dotenv-load
default:
    just --choose

dev:
    # DOCKER_HOST defaults to the rootless Podman socket; override by
    # exporting it (e.g. DOCKER_HOST=unix:///var/run/docker.sock).
    # SENTINEL_DEVELOPMENT=true stands in for the Rust debug build profile,
    # which turned on development mode under `cargo run`.
    # No hot reload: rerun the recipe after an edit (a Go rebuild is fast).
    TOKEN=your-secret-token PUSH_ENABLED=false SENTINEL_DEVELOPMENT=true DOCKER_HOST=${DOCKER_HOST:-unix://$XDG_RUNTIME_DIR/podman/podman.sock} go run ./cmd/sentinel

# Check the hand-edited openapi.json against the router and the version.
openapi:
    go test ./internal/api -run '^TestOpenapi'

test:
    go test -race ./...

# The same checks as the CI `test` job.
check:
    test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
    go vet ./...
    go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
    go test -race ./...
    go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
