# Sentinel

An API for gathering Linux server / Docker Engine metrics.

> It is used in [coolify.io](https://coolify.io).

## Features

- Host metrics: CPU, memory, load average, network, and disk usage
- Docker container metrics: CPU, memory, network, and disk (volume and bind mount sizes)
- Historical metrics storage in SQLite, with history queries bucketed to a requested resolution
- REST API for querying current and historical metrics (described in [openapi.json](./openapi.json))
- Configurable data retention
- Push metrics to external endpoints
- Debug mode with verbose logging and a database statistics endpoint
- Optional on-box web/traffic analytics computed from the reverse-proxy access log (see [Traffic Analytics](#traffic-analytics))

## Quick Start

### Prerequisites

- Go 1.27 (for development). `go.mod` pins the `go1.27.5` toolchain, and the `go` command downloads it when your local Go is older
- [just](https://just.systems) (optional, for the development recipes)
- Docker Engine, or Podman with its Docker-compatible socket (for container metrics)
- Linux environment (production deployment)

### Installation

#### Using Docker (Recommended)

```bash
docker run -d \
  -p 8888:8888 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v sentinel-data:/app/db \
  -e BIND_ADDRESS=:: \
  -e TOKEN=your-secret-token \
  -e PUSH_ENDPOINT=https://coolify.example.com \
  -e COLLECTOR_ENABLED=true \
  ghcr.io/coollabsio/sentinel:latest
```

#### From source

```bash
# Clone the repository
git clone https://github.com/coollabsio/sentinel.git
cd sentinel

# Run the application in development mode
TOKEN=your-secret-token SENTINEL_DEVELOPMENT=true go run ./cmd/sentinel

# Or use the just recipe: it also disables push and, unless DOCKER_HOST is set, uses the rootless Podman socket
just dev
```

There is no hot reload. Run the command again after an edit.

In development mode (`SENTINEL_DEVELOPMENT=true`), the SQLite database is written to `./db/` instead of `/app/db/`. Set `DATA_DIR` to use a different directory.

## Configuration

Sentinel is configured using environment variables:

### Required Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `TOKEN` | Authentication token for API access | `your-secret-token` |
| `PUSH_ENDPOINT` | Coolify base URL that receives Sentinel pushes. Sentinel appends `/api/v1/sentinel/push` | `https://coolify.example.com` |

### Optional Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PUSH_ENABLED` | `true` | Enable/disable the push service |
| `PUSH_INTERVAL_SECONDS` | 60 | Interval for pushing metrics |
| `PUSH_ENDPOINT_CA_PATH` | *(empty)* | PEM file with one or more CA certificates that Sentinel trusts for HTTPS requests to `PUSH_ENDPOINT`, in addition to the system roots. Use it when the certificate of your Coolify instance comes from a private or internal CA. Mount the file into the container (for example `-v /etc/ssl/internal-ca.pem:/app/push-ca.pem:ro`). An unreadable file, or a file without a PEM certificate, stops startup |
| `COLLECTOR_ENABLED` | `false` | Enable/disable metrics collection |
| `COLLECTOR_REFRESH_RATE_SECONDS` | 5 | Metrics collection interval |
| `COLLECTOR_RETENTION_PERIOD_DAYS` | 7 | How long to keep metrics in database |
| `STORAGE_ENABLED` | `true` | Enable/disable storage (disk + container storage) collection |
| `STORAGE_REFRESH_RATE_SECONDS` | 300 | Interval for the cheap per-mount filesystem stats |
| `STORAGE_VOLUMES_ENABLED` | `true` | Enable/disable per-container volume and bind mount sizes |
| `STORAGE_VOLUMES_REFRESH_RATE_SECONDS` | 900 | Interval for the expensive volume walk (kept separate so it can't hammer host I/O) |
| `HOST_MOUNT_PREFIX` | *(empty)* | Path prefix under which host paths are mounted into Sentinel's container. When set, bind mount sources are `du`-walked under it; when empty, bind mounts are not sized |
| `DATA_DIR` | `/app/db` (`./db` in development) | Directory of the SQLite databases (`metrics.sqlite`, `commands.sqlite`, `analytics.sqlite`). Set it when Sentinel runs on the host without the container mount |
| `DOCKER_HOST` | `/var/run/docker.sock` | Docker Engine API socket; `unix://` URLs and bare paths only — e.g. `unix:///run/user/1000/podman/podman.sock` for rootless Podman |
| `DEBUG` | `false` | Enable verbose logging, `human_friendly_time` fields, and the `/api/stats` route |
| `PORT` | `8888` | HTTP server port |
| `SENTINEL_COMMAND_RETENTION_DAYS` | 7 | Days to keep completed control-command results for replay |
| `SENTINEL_COMMAND_MAX_RECORDS` | 100000 | Maximum completed control-command results; active records are not removed |
| `LOG_ARCHIVE_ENABLED` | `false` | Archive the logs of Coolify-managed containers to files, so they stay readable after the container is removed. Coolify turns it on with the `Keep logs of removed containers` setting of the server |
| `LOG_ARCHIVE_DIR` | `/app/db/container-logs` | Archive root (next to the metrics database). Each container writes `<owner-uuid>/<container-name>.<short-id>.log` |
| `LOG_ARCHIVE_MAX_FILE_MB` | 10 | Size at which an archive file is rotated to `.log.1` (one rotated file is kept) |
| `LOG_ARCHIVE_MAX_TOTAL_MB` | 1024 | Total archive size; the oldest files are deleted above it. Files that are still being written are not deleted, so the total can go above it by up to one file per running container |
| `LOG_ARCHIVE_RETENTION_DAYS` | 7 | Archive files not written for this many days are deleted |
| `BIND_ADDRESS` | `127.0.0.1` | IP address the HTTP server listens on. The default accepts only connections from inside the container. Set `::` (all interfaces, IPv4 and IPv6) when you publish the port or call the API from another container |

#### Traffic Analytics Variables

Inert unless `TRAFFIC_ENABLED=true`. See [Traffic Analytics](#traffic-analytics) below for the full feature description.

| Variable | Default | Description |
|----------|---------|-------------|
| `TRAFFIC_ENABLED` | `false` | Opt-in toggle for the whole subsystem (mirrors `COLLECTOR_ENABLED`) |
| `TRAFFIC_ACCESS_LOG_PATH` | `/data/coolify/proxy/access.log` | Reverse-proxy JSON access log to tail |
| `TRAFFIC_PROXY_TYPE` | `auto` | `traefik`, `caddy`, or `auto` (sniffs the format; Nginx is deferred) |
| `TRAFFIC_TOPN` | `50` | Top-N cap per dimension (paths, countries, browsers, ...); overflow folds into a `__other__` row |
| `TRAFFIC_IP_MODE` | `full` | How the `ip` dimension stores client IPs: `full`, `anonymized` (only the IPv4 /24 or IPv6 /48 network, as `1.2.3.0/24`), or `off` (no `ip` rows, and no city either). At start, Sentinel deletes stored `ip` rows that the mode does not allow, and with `off` also the stored cities. Unique-visitor counts always use a HyperLogLog sketch, which stores no IPs |
| `TRAFFIC_EXCLUDE_USER_AGENTS` | `[]` | JSON array of case-insensitive literal User-Agent substrings, such as `["UptimeRobot", "Uptime-Kuma"]`. Matching requests are excluded before sampling and aggregation. The setting applies to new ingestion. |
| `TRAFFIC_SAMPLE_THRESHOLD` | `0` (off) | Events/sec above which to start sampling under extreme load |
| `TRAFFIC_RETENTION_1M_HOURS` | `48` | Safety net, **not** a queryable window — see note below |
| `TRAFFIC_RETENTION_1H_DAYS` | `30` | How long hourly rollups are kept; this is your real fine-grained history |
| `TRAFFIC_RETENTION_1D_DAYS` | `395` | How long daily rollups are kept before deletion (~13 months) |
| `GEOIP_ENABLED` | `true` | Enable/disable country and city enrichment. The database downloads in the background and is reused from disk on the next start |
| `GEOIP_DB_URL` | *(unset)* | Explicit GeoIP database URL; when set, used with no fallback |
| `GEOIP_MAXMIND_LICENSE_KEY` | *(unset)* | MaxMind license key; when set, GeoLite2 is downloaded directly from MaxMind, taking priority over `GEOIP_DB_URL` |
| `GEOIP_MAXMIND_EDITION` | `GeoLite2-City` | MaxMind edition ID used when `GEOIP_MAXMIND_LICENSE_KEY` is set. A country edition gives country data only |
| `GEOIP_REFRESH_DAYS` | `30` | How often to re-check the GeoIP database for updates (a conditional request; cheap even when unchanged) |

> **Note:** `TRAFFIC_RETENTION_1M_HOURS` is a backlog safety net, not a queryable window. Hourly compaction deletes per-minute rows as it folds them into the hourly tier, so the minute table normally holds only the last hour or two — this cap just bounds how far it can grow if compaction falls behind. Longer ranges are served from the hourly and daily tiers.

In development mode (`SENTINEL_DEVELOPMENT` set to any value except `0` or `false`), `PUSH_ENDPOINT` defaults to `http://localhost:8000`.

> **Storage collection & host paths.** Disk stats only cover filesystems Sentinel's container can see. **Named volumes** are sized by the Docker daemon (`/system/df?type=volume`), so they need no host mounts (volumes of drivers other than `local` count as `0`). Docker Engine API versions older than 1.52 (Docker 29) answer in a format that Sentinel cannot read, so on those daemons volumes count as `0` and Sentinel does not call `/system/df`. **Bind mounts** count as `0` unless you mount their host paths (read-only is fine) and point `HOST_MOUNT_PREFIX` at them (e.g. `/host`); a missing path then logs one warning. Large trees (`/`, `/var`, home dirs) are walked every cycle and can be slow; the walk is capped, or set `STORAGE_VOLUMES_ENABLED=false` to skip all volume sizing.

### Example Configuration

```bash
export TOKEN=your-secret-token
export PUSH_ENDPOINT=https://coolify.example.com
export COLLECTOR_ENABLED=true
export COLLECTOR_REFRESH_RATE_SECONDS=30
export COLLECTOR_RETENTION_PERIOD_DAYS=14
export DEBUG=false

./sentinel
```

## API Reference

Sentinel provides a comprehensive REST API for retrieving system and Docker container metrics.

### Quick API Overview

Public:

- `GET /api/health` - Health check
- `GET /api/version` - Service version

Host metrics:

- `GET /api/cpu/current`, `GET /api/cpu/history` - CPU usage
- `GET /api/memory/current`, `GET /api/memory/history` - Memory usage
- `GET /api/load/current`, `GET /api/load/history` - Load average
- `GET /api/network/current`, `GET /api/network/history` - Network throughput
- `GET /api/disk/current`, `GET /api/disk/history` - Disk usage per mount
- `GET /api/summary` - Latest host CPU, memory, disk, network, load, uptime, and swap in one response

Containers:

- `GET /api/containers/current` - Current stats for all containers
- `GET /api/container/{containerId}/cpu/history` - Container CPU history
- `GET /api/container/{containerId}/memory/history` - Container memory history
- `GET /api/container/{containerId}/network/history` - Container network history
- `GET /api/container/{containerId}/disk/current`, `GET /api/container/{containerId}/disk/history` - Container volume and bind mount sizes

Other:

- `GET /api/push-status` - State of the last push to Coolify
- `GET /api/stats` - Database statistics (only when `DEBUG=true`)
- `GET /api/traffic/...`, `/api/app/{uuid}/traffic/...`, `/api/resource/{uuid}/traffic/...` - Traffic analytics (only when `TRAFFIC_ENABLED=true`; see [Traffic Analytics](#traffic-analytics))

### Authentication

Metrics and debug API requests require a Bearer token. Health and version endpoints remain public for probes:

```bash
curl -H "Authorization: Bearer YOUR_TOKEN" \
  http://localhost:8888/api/cpu/current
```

### Complete API Documentation

For detailed API documentation including request/response examples, query parameters, and error responses, see [API.md](./API.md) and the OpenAPI spec [openapi.json](./openapi.json).

### OpenAPI Specification

[openapi.json](./openapi.json) is edited by hand. A test fails in CI when its paths differ from the router's paths or its version differs from the release version. Open it in any OpenAPI tool (for example <https://editor.swagger.io>). See [API.md](./API.md) for how to check it after you change a route.

## Traffic Analytics

Sentinel can optionally compute Cloudflare-style web analytics (requests, bandwidth, status classes, latency percentiles, unique visitors, geo, browser/OS/device, bot classification, referers, top paths) on the server from the reverse-proxy's JSON access log (Traefik or Caddy).

Only per-minute aggregate rollups are stored, never raw request rows, so storage doesn't grow with traffic. Rollups compact minute → hourly → daily with per-tier retention. Coolify pulls the aggregates the same way it does CPU/memory metrics; see the *Traffic Analytics* tag in [openapi.json](./openapi.json) for the query endpoints.

The feature is opt-in at runtime (`TRAFFIC_ENABLED=true`). Every build includes the traffic code, so a binary you build yourself needs no extra flag.

### Coolify integration

This repo implements the agent side only. Wiring it into Coolify — JSON access logs on the proxy, retaining Cloudflare headers, mounting the log into the container, passing the `TRAFFIC_*`/`GEOIP_*` env vars, and the pull/render UI — is tracked separately.

**App attribution.** Traffic is keyed per app. For Traefik the app UUID is parsed from the router name. For Caddy, if the access-log entry carries a `coolify_app_id` field (a custom log field Coolify can inject), that UUID is used — identical semantics to Traefik; otherwise attribution falls back to the request host, so hand-configured Caddy sites still work.

## Architecture

Sentinel follows a service-oriented architecture with these components:

### Core Services

1. **API Server** (`internal/api/`) - `net/http` server exposing metrics endpoints
2. **Collector Service** (`internal/collector/`) - Periodically collects host, container, and storage metrics
3. **Push Service** (`internal/push/`) - Sends container states and metrics to Coolify
4. **Database Layer** (`internal/store/`) - SQLite storage (`modernc.org/sqlite`, pure Go) with automatic cleanup
5. **Docker Client** (`internal/docker/`) - Docker Engine client (`github.com/moby/moby/client`) with cgroup v1/v2 fallback
6. **Configuration** (`internal/config/`) - Environment-variable configuration and validation
7. **Traffic Analytics** (`internal/traffic/`) - Optional access-log tailer and rollup engine (`TRAFFIC_ENABLED`)

`cmd/sentinel/main.go` starts all services as goroutines that share one context. A shutdown signal cancels the context and gives the services a 5-second window to stop. If one service fails (for example, the port is already in use), the process exits with a non-zero code.

### Data Flow

```
Docker Engine ──┐
                ├──> Collector Service ──> SQLite Database ──> API Server ──> Clients
System Stats ───┘                              │
                                               └──> Push Service ──> Coolify

Proxy access log ──> Traffic Analytics ──> SQLite rollups ──> API Server   (optional)
```

## Development

### Project Structure

```
sentinel/
├── cmd/
│   ├── sentinel/      # Application entry point (main.go)
│   ├── flux/          # Flux connection broker
│   └── sentinel-bench/ # HTTP load and latency benchmark harness
├── internal/
│   ├── api/          # HTTP API and routes (net/http)
│   ├── collector/    # Metrics collection service
│   ├── push/         # Push service
│   ├── store/        # Database layer (modernc.org/sqlite)
│   ├── config/       # Configuration management
│   ├── docker/       # Docker Engine client
│   ├── traffic/      # Traffic analytics (TRAFFIC_ENABLED)
│   ├── control/      # gRPC control agent
│   └── ...           # logarchive, protocol, flux, serdejson, version
├── proto/             # Control protocol definition (control.proto)
├── scripts/           # Coolify development helpers (coolify-dev.sh)
├── docs/              # Design specs and benchmark results
├── go.mod             # Module definition and Go toolchain
├── justfile           # Development recipes (dev, test, check, openapi)
├── Dockerfile         # Docker build configuration
├── API.md             # API documentation
├── BENCHMARK.md       # How to benchmark Sentinel
└── openapi.json       # OpenAPI spec, edited by hand, checked by TestOpenapiJsonIsUpToDate
```

### Building

```bash
# Build the binary
go build ./cmd/sentinel

# Check openapi.json after you edit a route and the spec
just openapi

# Build Docker image
docker build -t sentinel .

# Run tests (with the race detector, which needs cgo)
just test

# Format code
gofmt -w .

# Run the CI checks: gofmt, go vet, staticcheck, tests, govulncheck
just check
```

The Dockerfile builds static binaries with `CGO_ENABLED=0`.

### Test with Coolify development

Coolify's development testing host uses the same Docker daemon, and its Sentinel page already accepts a custom development image.

```bash
# Start Coolify development first from the Coolify repository.
spin up

# Build Sentinel in this repository.
./scripts/coolify-dev.sh build
```

The image receives a build-time version such as `1.0.0-dev+9b1cd1a.dirty`, so startup logs and `/api/version` clearly distinguish it from a release build. Set `SENTINEL_DEV_VERSION` to override this value.

In Coolify, open **Servers → localhost → Sentinel**, set **Custom Sentinel Docker Image (Dev Only)** to `sentinel:dev`, then enable or restart Sentinel. Verify the running container afterwards:

```bash
./scripts/coolify-dev.sh smoke
docker logs coolify-sentinel
```

The smoke command checks Docker health plus authenticated history access from inside the Sentinel container. The Coolify UI heartbeat confirms that push delivery to `/api/v1/sentinel/push` succeeds.

For an isolated end-to-end check, keep the Coolify-managed `coolify-sentinel` container running and execute:

```bash
./scripts/coolify-dev.sh integration
```

This starts a temporary candidate container using the development server's existing token and endpoint, then checks a custom listener port, health, authentication, collection, and a real push to Coolify before removing the container.

### Dependencies

Key dependencies used in the project:

- **net/http** (standard library): HTTP server and push client
- **github.com/moby/moby/client**: Docker Engine API client
- **modernc.org/sqlite**: SQLite database driver, pure Go
- **google.golang.org/grpc**: Control protocol
- **log/slog** (standard library): Logging

Host metrics come from `/proc`, read directly.

## Deployment

### Docker Compose Example

```yaml
services:
  sentinel:
    image: ghcr.io/coollabsio/sentinel:latest
    ports:
      - "8888:8888"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - sentinel-data:/app/db
    environment:
      BIND_ADDRESS: "::"
      TOKEN: ${SENTINEL_TOKEN}
      PUSH_ENDPOINT: ${PUSH_ENDPOINT}
      COLLECTOR_ENABLED: "true"
      COLLECTOR_REFRESH_RATE_SECONDS: 30
      COLLECTOR_RETENTION_PERIOD_DAYS: 14
    restart: unless-stopped

volumes:
  sentinel-data:
```

## Monitoring and Debugging

### Health Check

```bash
curl http://localhost:8888/api/health
```

### Database Statistics (Debug Mode)

When `DEBUG=true`, access database statistics:

```bash
curl -H "Authorization: Bearer YOUR_TOKEN" \
  http://localhost:8888/api/stats
```

## Contributing

This project is built for Coolify.io. Contributions are welcome!

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

See [LICENSE](./LICENSE) file for details.

## Support

For issues and questions:
- GitHub Issues: <https://github.com/coollabsio/sentinel/issues>
- Coolify Discord: <https://discord.gg/coolify>
