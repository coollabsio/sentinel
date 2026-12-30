# AGENTS.md

This file guides AI coding agents that work on code in this repository.

## Project overview

Sentinel is an API that gathers Linux server and Docker Engine metrics for Coolify.io. It is a Go service. It collects system metrics (CPU, memory, disk, network, load) and Docker container stats, stores them in SQLite, and pushes them to a configured endpoint.

## Development commands

### Build and run

```bash
just dev                  # go run ./cmd/sentinel with a dev TOKEN, push off
go build ./cmd/sentinel   # build
just test                 # go test -race ./...
just check                # the CI checks: gofmt, vet, staticcheck, tests, govulncheck
docker build -t sentinel .
```

`just dev` sets `SENTINEL_DEVELOPMENT=true`, so `PUSH_ENDPOINT` defaults to `http://localhost:8000`. It has no hot reload. Rerun it after an edit.

The shipped binaries are static: the Dockerfile builds with `CGO_ENABLED=0`. Do not add a dependency that needs cgo. SQLite is `modernc.org/sqlite`, a pure Go driver. `go test -race` needs cgo, which the CI runner has.

## Architecture

### Core services

Each Rust crate became one Go package. Packages under `internal/` cannot be imported from outside this module. Coolify imports `protocol/`, so keep its exported names, and import nothing from `internal/` there.

1. **API server** (`internal/api/`). A `net/http` server that exposes the metrics endpoints.
   - Its own router (`internal/api/router.go`) serves CPU, memory, disk, network, load, container and traffic routes. It replaces `ServeMux` because `ServeMux` redirects, decodes paths and writes 405 bodies differently from the Rust server.
   - The `/api/stats` debug route is served when `DEBUG=true`.
   - `openapi.json` is a frozen contract, edited by hand and not served at runtime. When you add or change a route, edit `openapi.json` in the same change. `TestOpenapiJsonIsUpToDate` in `internal/api` fails when the router paths and the `openapi.json` paths differ, or when `info.version` differs from `version.Package`. Run `just openapi` to run that check alone.

2. **Collector service** (`internal/collector/`). A background service that collects system and Docker metrics on an interval.
   - It reads `/proc` directly. The formulas copy the Rust `sysinfo` crate, so stored values do not change across the upgrade.
   - It runs every `COLLECTOR_REFRESH_RATE_SECONDS`.
   - It stores metrics in SQLite and applies the retention period.

3. **Push service** (`internal/push/`). Sends collected metrics to an external endpoint.
   - It pushes container states to `PUSH_ENDPOINT` every `PUSH_INTERVAL_SECONDS`.
   - The payload bytes match the Rust payload (sorted keys, `3.0` float format, from `internal/serdejson`).

4. **Database layer** (`internal/store/`). SQLite storage for metrics.
   - It deletes old rows after `COLLECTOR_RETENTION_PERIOD_DAYS`.
   - CPU, memory and container metrics live in separate tables. The schema and the data files are the ones the Rust build wrote. Never change the meaning of a stored column.

5. **Docker client** (`internal/docker/`). A `github.com/moby/moby/client` Engine client with a cgroup v1 and v2 fallback.

6. **Configuration** (`internal/config/`). Reads and validates the environment variables.

The other packages:

- `internal/traffic/`: the traffic subsystem. It is always compiled and gated at runtime by `TRAFFIC_ENABLED`.
- `internal/logarchive/`: the container log archive.
- `internal/control/`: the gRPC control agent, with one subpackage per feature (`net`, `ingress`, `workload`, `transfer`, `images` and others).
- `protocol/`: the public package of the control protocol, with the generated `controlv1` gRPC code and the protocol constants. Regenerate it with `scripts/go-port/gen-proto.sh`. Do not edit the generated files.
- `internal/flux/` and `cmd/flux/`: the Flux connection broker, shipped as the `coollabsio/flux` image.
- `internal/serdejson/`: JSON encoding that matches the byte output of Rust serde.
- `internal/version/`: the release version and the build version.

### Service startup flow

`cmd/sentinel/main.go` starts the service:

1. It loads the configuration from the environment variables.
2. It opens the SQLite database.
3. It starts these services as concurrent goroutines:
   - the API server
   - the push service
   - the collector service, if it is enabled
   - the database cleanup routine
4. A shared context is cancelled on shutdown. A signal starts a 5-second graceful shutdown window.
5. When a service fails, for example on a bind failure, the process exits with a non-zero status.

### Key dependencies

- `net/http`: the HTTP server and the push client.
- `github.com/moby/moby/client`: the Docker Engine API client.
- `modernc.org/sqlite`: the SQLite driver, pure Go.
- `google.golang.org/grpc`: the control protocol.
- `github.com/caddyserver/certmagic`: orders and renews the ingress certificates on the issuer Node. `internal/control/ingress/certstorage.go` keeps its data in the Corrosion tables `tls_certificates`, `acme_accounts`, and `acme_challenges`, in the form that older Sentinel versions read.
- `log/slog`: logging.

## Environment configuration

Required environment variables:

- `TOKEN`: the authentication token.
- `PUSH_ENDPOINT`: the URL that receives the metrics. Required in production.

Optional configuration:

- `DEBUG`: turns on debug mode and the debug routes.
- `SENTINEL_DEVELOPMENT`: turns on development mode, in which `PUSH_ENDPOINT` defaults to `http://localhost:8000`.
- `PUSH_INTERVAL_SECONDS`: the push interval. The default is 60.
- `COLLECTOR_ENABLED`: turns metrics collection on or off.
- `COLLECTOR_REFRESH_RATE_SECONDS`: the collection interval.
- `COLLECTOR_RETENTION_PERIOD_DAYS`: how many days the database keeps metrics.

## Docker integration

Sentinel connects to the Docker daemon through the Unix socket to collect container statistics.

One `Dockerfile` builds every image. The build stage runs on the build platform and cross-compiles with `GOOS` and `GOARCH`, so a multi-arch build does not compile under QEMU.

| Target | Image | Base |
|---|---|---|
| default (last stage) | `coollabsio/sentinel` | alpine |
| `host` | `coollabsio/sentinel-host` | scratch |
| `flux` | `coollabsio/flux` | alpine |

The `VERSION` build argument sets `internal/version.Version` through `-ldflags -X`. An empty `VERSION` keeps `version.Package`.

## Compatibility With Coolify (host Sentinel)
Coolify v5 installs host Sentinel from the `sentinel-host` entry of the CDN `versions.json` and upgrades every cluster to it
automatically, without a Coolify release. Flux and the builder image change only with a Coolify release. So each
host Sentinel release must work with the Flux, builder image, and Coolify API of the Coolify versions in use:
- Keep `ProtocolMin` (`protocol/constants.go`) at the oldest control protocol that released Flux versions
  speak. Add a new protocol version instead of changing an old one, and keep old commands and message fields working.
- A new feature that needs a new command, capability, or builder image works only with a new Coolify; the old
  behavior stays when Coolify does not send it.
- A failed upgrade restores the previous Sentinel on the first node and stops the cluster. Before you change
  `versions.json`, test the release with the Flux image of the current Coolify release.

## Release process

### Version location

`internal/version/version.go` holds `const Package = "X.Y.Z"`. It is the one version you bump by hand. `openapi.json` `info.version` must equal it, and `TestOpenapiJsonIsUpToDate` fails until you edit both.

### Steps

1. **Bump the version.** Edit `Package` in `internal/version/version.go` and `info.version` in `openapi.json`. Then run `just test` and `docker build .`.
2. **Commit and push to `next`.** This starts the `release-next.yaml` workflow.
   - It builds multi-arch Docker images (amd64 and aarch64).
   - It pushes them to Docker Hub and GHCR with the `next` tag.
   - It sends a Discord notification to the dev channel.
3. **Open a PR from `next` to `main` and merge it.**
4. **Create a GitHub release** with the tag `vX.Y.Z`. This starts the `release.yaml` workflow.
   - It builds multi-arch Docker images tagged with the version.
   - It pushes them to Docker Hub (`coollabsio/sentinel`) and GHCR.
   - It sends a Discord notification to the production channel.
5. **Update the CDN `versions.json`.** Test the release with the Flux image of the current Coolify release. Then set
   the `sentinel` entry to the new version, and the `sentinel-host` entry to the new version and digest. Coolify
   upgrades every server and cluster to it. A lower version does not downgrade a running Sentinel container, so a
   rollback needs a new, higher version.
