use serde::Serialize;
use utoipa::{ToResponse, ToSchema};

/// WIRE FORMAT IS FROZEN. `percent` is a string here (history endpoints) but a
/// number in /api/cpu/current. Do not "fix" this — Coolify parses it as-is.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CpuUsage {
    pub time: String,
    pub percent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Current CPU usage. WIRE FORMAT IS FROZEN: `percent` is a NUMBER here,
/// unlike /api/cpu/history where it is a string. Do not "fix" this.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CpuCurrent {
    pub time: String,
    pub percent: f64,
}

/// WIRE FORMAT IS FROZEN. `usedPercent` is the only camelCase key in the API.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MemUsage {
    pub time: String,
    pub total: u64,
    pub available: u64,
    pub used: u64,
    #[serde(rename = "usedPercent")]
    pub used_percent: f64,
    pub free: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Server filesystem usage for one mountpoint. These endpoints are new (not
/// part of the frozen Go wire format), so `time` is a stringified millis for
/// consistency with the other series while byte fields stay numeric.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DiskUsage {
    pub time: String,
    pub mount: String,
    pub total: u64,
    pub used: u64,
    pub available: u64,
    #[serde(rename = "usedPercent")]
    pub used_percent: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Per-container storage: Docker writable-layer size plus summed volume sizes.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ContainerDiskUsage {
    pub time: String,
    #[serde(rename = "writableLayer")]
    pub writable_layer: u64,
    #[serde(rename = "volumesTotal")]
    pub volumes_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Outcome of the most recent push attempts to Coolify.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PushStatusBody {
    /// Time of the last push attempt (RFC 3339, UTC), null if none yet.
    #[schema(example = "2026-10-04T12:00:00Z")]
    pub last_attempt_at: Option<String>,
    /// Time of the last successful push (RFC 3339, UTC), null if none yet.
    #[schema(example = "2026-10-04T11:59:00Z")]
    pub last_success_at: Option<String>,
    /// Error of the last failed attempt (at most 500 chars); null after a success.
    #[schema(
        example = "push to https://coolify.example/api/v1/sentinel/push returned 401: Unauthenticated."
    )]
    pub last_error: Option<String>,
    /// HTTP status of the last failed attempt when it was a non-2xx response; null otherwise and after a success.
    #[schema(example = 401)]
    pub last_status: Option<u16>,
    /// Failed attempts since the last success.
    #[schema(example = 1)]
    pub consecutive_failures: u64,
}

/// What Sentinel would push to Coolify, for Coolify to pull instead.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PushPayloadBody {
    /// Sentinel version, the value pushes send as `X-Sentinel-Version`.
    #[schema(example = "1.0.0")]
    pub version: String,
    /// The push body: `containers`, `filesystem_usage_root`, `filesystem_usage`,
    /// `container_storage`, `snapshot`, `summary` (the `GET /api/summary`
    /// body, or null when the store cannot be read) and `host_usage` (average
    /// and peak host CPU and memory over the last hour, or null when the store
    /// cannot be read).
    #[schema(value_type = Object)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: String,
}

// --- Reusable OpenAPI error responses ---------------------------------------
//
// Referenced in `#[utoipa::path]` annotations as
// `(status = 401, response = UnauthorizedError)`. Never constructed — they
// exist so the generated spec keeps named `components/responses` entries like
// the old hand-written openapi.yaml instead of inlining the same body on
// every operation.

/// Bad request — invalid query parameters (date format, range, or limit).
#[derive(Debug, ToResponse)]
#[response(
    description = "Bad request",
    example = json!({"error": "Invalid 'from' date format. Use YYYY-MM-DDTHH:MM:SSZ"})
)]
pub struct BadRequestError(pub ErrorBody);

/// Missing or invalid bearer token.
#[derive(Debug, ToResponse)]
#[response(
    description = "Unauthorized",
    example = json!({"error": "Unauthorized"})
)]
pub struct UnauthorizedError(pub ErrorBody);

/// Not found — e.g. traffic analytics not enabled on this build/instance.
#[derive(Debug, ToResponse)]
#[response(
    description = "Not found",
    example = json!({"error": "traffic analytics not enabled"})
)]
pub struct NotFoundError(pub ErrorBody);

/// Internal server error.
#[derive(Debug, ToResponse)]
#[response(
    description = "Internal server error",
    example = json!({"error": "Internal server error"})
)]
pub struct InternalServerError(pub ErrorBody);

// --- Debug-only /api/stats ---------------------------------------------------

/// Database storage statistics and estimated logical table sizes.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StatsResponse {
    pub row_count: i64,
    /// Human-readable strings ("{:.2}"), part of the wire format.
    pub storage_usage_kb: String,
    pub storage_usage_mb: String,
    pub memory_usage: StatsMemoryUsage,
    pub table_sizes: Vec<StatsTableSize>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StatsMemoryUsage {
    pub total: u64,
    pub available: u64,
    pub used: u64,
    #[serde(rename = "usedPercent")]
    pub used_percent: f64,
    pub free: u64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StatsTableSize {
    pub table_name: String,
    pub row_count: i64,
    /// Human-readable strings ("{:.2}"), part of the wire format.
    pub size_mb: String,
    pub size_kb: String,
}

/// Network throughput as a rate (bytes/sec), for host and per-container network
/// endpoints. Rates rather than raw counters, so they downsample by mean.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NetworkUsage {
    pub time: String,
    #[serde(rename = "rxBytesPerSec")]
    pub rx_bytes_per_sec: f64,
    #[serde(rename = "txBytesPerSec")]
    pub tx_bytes_per_sec: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Host load average (1 / 5 / 15 minute).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LoadAverage {
    pub time: String,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Current-only host status: uptime plus swap (no history series).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HostInfo {
    pub time: String,
    #[serde(rename = "uptimeSeconds")]
    pub uptime_seconds: u64,
    #[serde(rename = "swapTotal")]
    pub swap_total: u64,
    #[serde(rename = "swapUsed")]
    pub swap_used: u64,
    #[serde(rename = "swapFree")]
    pub swap_free: u64,
    #[serde(rename = "swapUsedPercent")]
    pub swap_used_percent: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_friendly_time: Option<String>,
}

/// Current-only container status from Docker `state` + inspect.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ContainerStatus {
    pub state: String,
    pub health: String,
    #[serde(rename = "restartCount")]
    pub restart_count: u64,
}

/// Host current snapshot bundle for `GET /api/summary`: the latest stored CPU,
/// memory, disk, network and load rows plus current host status, in one
/// response. Any series with no rows is `null`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HostSummary {
    pub cpu: Option<CpuCurrent>,
    pub memory: Option<MemUsage>,
    pub disk: Option<Vec<DiskUsage>>,
    pub network: Option<NetworkUsage>,
    pub load: Option<LoadAverage>,
    pub host: Option<HostInfo>,
}

/// One container's latest snapshot for `GET /api/containers/current`. Each
/// metric reuses the same shape its per-container history endpoint returns and
/// is `null` when that series has no rows for the container. `time` is the
/// newest millisecond timestamp (as a string, like every other `time`) across
/// whichever metric samples are present (`status` is a current-only row and
/// does not affect it).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ContainerCurrent {
    pub id: String,
    pub cpu: Option<CpuUsage>,
    pub memory: Option<MemUsage>,
    pub disk: Option<ContainerDiskUsage>,
    pub network: Option<NetworkUsage>,
    pub status: Option<ContainerStatus>,
    pub time: String,
}

// --- Traffic analytics (design spec §7) -------------------------------------
//
// These four types are NEW wire format — nothing in the frozen Go API
// corresponds to them — so they use plain snake_case and numeric fields
// throughout rather than inheriting `CpuUsage`/`MemUsage`'s stringified and
// camelCase quirks. They are declared unconditionally (not behind the
// `traffic` feature), like `AppState::analytics`, to keep the module shape
// stable across builds.

/// App-level traffic totals for a query range, merged across *every* host
/// that served the app (per-host detail is deliberately not exposed here).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficOverview {
    pub requests: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub status: TrafficStatusBreakdown,
    pub latency: TrafficLatency,
    /// Approximate distinct client IPs (HyperLogLog++ estimate, ~1-2% error).
    pub unique_visitors: u64,
}

/// Request counts by HTTP status class.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficStatusBreakdown {
    pub s2xx: i64,
    pub s3xx: i64,
    pub s4xx: i64,
    pub s5xx: i64,
}

/// Approximate latency quantiles in milliseconds (t-digest estimate). `0.0`
/// on every field when the range holds no decodable latency sketch.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficLatency {
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

/// One row of the top-paths table, summed over every bucket in the range.
/// Carries only p50/p95 — p99 is omitted deliberately to keep a 50-row
/// payload small, and the app-level p99 is available from the overview.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficPath {
    pub path: String,
    /// The app (Coolify app UUID, or host for Caddy) that served this path,
    /// so a server-wide response can attribute each path back to its owning
    /// app/domain. On a per-app endpoint every row carries the queried app.
    pub app: String,
    pub requests: i64,
    pub bytes_out: i64,
    pub s4xx: i64,
    pub s5xx: i64,
    pub p50: f64,
    pub p95: f64,
}

/// One value of a breakdown dimension (country, device, status class, ...),
/// summed over every bucket in the range. `lat`/`lon` are present only on
/// `city` values that have coordinates.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficBreakdownEntry {
    pub value: String,
    pub requests: i64,
    pub bytes_out: i64,
    // Left out when unknown, never `null`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub lon: Option<f64>,
}

/// One time bucket of traffic totals, for the series endpoints. `bucket` is
/// the unix-millis start of the bucket (hour- or day-aligned by the request's
/// `range`). Counters are zero for buckets with no traffic.
///
/// `unique_visitors` is a per-bucket HyperLogLog++ estimate (the bucket's own
/// sketches merged, ~1-2% error) — it is *not* additive across buckets, so a
/// sum of these will overcount a range's true distinct visitors. `p95` is the
/// bucket's 95th-percentile latency in ms (t-digest estimate), `0.0` when the
/// bucket holds no decodable latency sketch.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficSeriesBucket {
    pub bucket: i64,
    pub requests: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub s2xx: i64,
    pub s3xx: i64,
    pub s4xx: i64,
    pub s5xx: i64,
    pub unique_visitors: u64,
    pub p95: f64,
}

/// The attribution string required by the license of whichever GeoIP source
/// is currently active (design spec §6), or `null` when none applies (GeoIP
/// disabled, not yet resolved, or an unrecognized `GEOIP_DB_URL` override).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficAttribution {
    pub attribution: Option<String>,
}

/// Everything Coolify's traffic dashboard needs in one payload, so it can
/// replace ~15 separate round-trips with a single request. Every member is the
/// verbatim shape of its standalone endpoint — the same serializers and
/// server-side sketch merges — bundled, never re-summed.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficDashboard {
    pub overview: TrafficOverview,
    pub paths: Vec<TrafficPath>,
    pub breakdowns: TrafficBreakdowns,
    pub series: Vec<TrafficSeriesBucket>,
    /// The active GeoIP attribution string, or `null`. Flattened out of
    /// [`TrafficAttribution`] so the dashboard carries the bare value.
    pub attribution: Option<String>,
    /// Per-app leaderboard, present only on the server-wide dashboard and
    /// omitted entirely on the per-app variant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apps: Option<Vec<TrafficAppEntry>>,
}

/// The twelve breakdown dimensions Coolify renders, each a top-N list in the
/// same shape as `GET /traffic/breakdown/{dim}`. A fixed struct rather than a
/// map so the dimension set is the single source of truth and always complete.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficBreakdowns {
    pub country: Vec<TrafficBreakdownEntry>,
    /// Values are `CC|subdivision|City`. Requests with no known city have no row.
    pub city: Vec<TrafficBreakdownEntry>,
    pub referer: Vec<TrafficBreakdownEntry>,
    pub browser: Vec<TrafficBreakdownEntry>,
    pub os: Vec<TrafficBreakdownEntry>,
    pub device: Vec<TrafficBreakdownEntry>,
    pub protocol: Vec<TrafficBreakdownEntry>,
    pub cache: Vec<TrafficBreakdownEntry>,
    pub status: Vec<TrafficBreakdownEntry>,
    pub agent: Vec<TrafficBreakdownEntry>,
    pub ip: Vec<TrafficBreakdownEntry>,
    pub useragent: Vec<TrafficBreakdownEntry>,
}

/// One row of the server-wide app leaderboard: an app UUID plus its overview,
/// ranked by request count descending.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficAppEntry {
    pub uuid: String,
    pub overview: TrafficOverview,
}
