# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

## Project Overview
Sentinel is an API for gathering Linux server and Docker Engine metrics, built for integration with Coolify.io. It's a Rust-based service that collects system metrics (CPU, memory) and Docker container stats, storing them in SQLite and pushing them to a configured endpoint.

## Development Commands

### Building and Running
```bash
cargo install cargo-watch
TOKEN=your-secret-token cargo watch -x run     # hot reload (replaces air)
cargo build --release  # build
cargo test --workspace # test
docker build -t sentinel .
```

## Architecture

### Core Services Structure
The application follows a service-oriented architecture with these main components:

1. **API Server** (`crates/api/`) - Axum-based HTTP server exposing metrics endpoints
   - Routes handle CPU, memory, and container metrics
   - Debug routes available when DEBUG=true
   - `openapi.json` is generated from `#[utoipa::path]` route annotations (utoipa-axum
     `OpenApiRouter`) and is not served at runtime. Never hand-edit it — annotate the
     route, then run `just openapi` (or `cargo run -p api --features traffic --example openapi`).
     The test `openapi_json_is_up_to_date` fails in CI when the file drifts.

2. **Collector Service** (`crates/collector/`) - Background service that periodically collects system and Docker metrics
   - Runs on configurable interval (COLLECTOR_REFRESH_RATE_SECONDS)
   - Stores metrics in SQLite database with retention policy

3. **Push Service** (`crates/push/`) - Sends collected metrics to external endpoint
   - Pushes container states to configured PUSH_ENDPOINT
   - Runs on interval defined by PUSH_INTERVAL_SECONDS

4. **Database Layer** (`crates/store/`) - SQLite storage for metrics (rusqlite, bundled)
   - Automatic cleanup based on COLLECTOR_RETENTION_PERIOD_DAYS
   - Stores CPU, memory, and container metrics in separate tables

5. **Docker Client** (`crates/docker/`) - bollard-based Docker Engine client with cgroup v1/v2 fallback

6. **Configuration** (`crates/config/`) - environment-variable driven configuration and validation

### Service Initialization Flow
`src/main.rs` orchestrates service startup:
1. Loads configuration from environment variables
2. Initializes SQLite database
3. Starts concurrent services on a `tokio::task::JoinSet`:
   - API server
   - Push service
   - Collector service (if enabled)
   - Database cleanup routine
4. A `tokio::sync::watch::Receiver<bool>` broadcasts shutdown to every task, signal handling triggers a 5-second graceful shutdown window
5. Any task failure (e.g. a bind failure) propagates out and exits the process non-zero

### Key Dependencies
- **axum**: HTTP web framework
- **bollard**: Docker API client for container metrics
- **sysinfo**: System metrics collection (CPU, memory)
- **rusqlite** (bundled): SQLite database driver
- **tokio**: Async runtime and concurrent service management

## Environment Configuration

Required environment variables:
- `TOKEN`: Authentication token (required)
- `PUSH_ENDPOINT`: URL to push metrics to (required in production)

Optional configuration:
- `DEBUG`: Enable debug mode and routes
- `PUSH_INTERVAL_SECONDS`: Interval for pushing metrics (default varies)
- `COLLECTOR_ENABLED`: Enable/disable metrics collection
- `COLLECTOR_REFRESH_RATE_SECONDS`: Metrics collection interval
- `COLLECTOR_RETENTION_PERIOD_DAYS`: How long to keep metrics in database

## Docker Integration
The application connects to Docker daemon via Unix socket to collect container statistics. It uses a custom HTTP client with connection pooling for efficient Docker API communication.

## Compatibility With Coolify (host Sentinel)
Coolify v5 installs host Sentinel from the `sentinel-host` entry of the CDN `versions.json` and upgrades every cluster to it
automatically, without a Coolify release. Flux and the builder image change only with a Coolify release. So each
host Sentinel release must work with the Flux, builder image, and Coolify API of the Coolify versions in use:
- Keep `PROTOCOL_MIN` (`crates/protocol/src/lib.rs`) at the oldest control protocol that released Flux versions
  speak. Add a new protocol version instead of changing an old one, and keep old commands and message fields working.
- A new feature that needs a new command, capability, or builder image works only with a new Coolify; the old
  behavior stays when Coolify does not send it.
- A failed upgrade restores the previous Sentinel on the first node and stops the cluster. Before you change
  `versions.json`, test the release with the Flux image of the current Coolify release.

## Release Process

### Version Locations
`Cargo.toml` — `[workspace.package] version = "X.Y.Z"` is the ONLY manual bump
location. `openapi.json` takes its version from `CARGO_PKG_VERSION`, so
regenerate it after the bump (CI fails until you do).

### Steps
1. **Bump version** in `Cargo.toml`, run `just openapi`, then verify `cargo build --release --locked` passes
2. **Commit & push to `next`** — triggers `release-next.yaml` workflow
   - Builds multi-arch Docker images (amd64 + aarch64)
   - Pushes to Docker Hub & GHCR with `next` tag
   - Sends Discord notification (dev channel)
3. **PR `next` → `main`** and merge
4. **Create GitHub Release** with tag `vX.Y.Z` — triggers `release.yaml` workflow
   - Builds multi-arch Docker images tagged with version
   - Pushes to Docker Hub (`coollabsio/sentinel`) and GHCR
   - Sends Discord notification (production channel)
5. **Update the CDN `versions.json`** — test the release with the Flux image of the current Coolify release, then set
   the `sentinel-host` entry to the new version and digest. Coolify upgrades every cluster to it.

## Go build (side-by-side testing)

`cmd/` and `internal/` hold a Go port with the same behavior (see
`docs/go-port/`). The Rust build stays the default image. The Go build ships
from the same workflows, in separate jobs (`build-push-go`, `merge-manifest-go`, CI `docker-go`), as extra tags: `main-go` and `main-<sha>-go` on every
merge to `main`, and `<version>-go` on a release (`Dockerfile.golang`).

Until one implementation is chosen, port every behavior change to both:

- `scripts/go-port/test-parity.sh` (CI job `go`) fails when a Rust test has
  no Go test with the same name (`Test<PascalCase>`).
- CI job `diff-http` compares both binaries on every `openapi.json` route.
- Bump `internal/version/version.go` `Package` together with `Cargo.toml`;
  a Go test fails when they differ.
