#![deny(unsafe_code)]

pub mod fs_usage;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use config::Config;
use docker::DockerClient;
use serde::Serialize;
use store::Store;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::watch;
use tokio::task::JoinSet;

const MAX_CONCURRENT_INSPECTS: usize = 10;

/// Upper bound (in chars) on `PushStatus::last_error`, so a large response
/// body echoed in `PushError::Status` can't bloat `/api/push-status`.
pub const MAX_ERROR_CHARS: usize = 500;

/// Window of the `host_usage` averages and peaks.
const HOST_USAGE_WINDOW_SECONDS: i64 = 3600;

/// Upper bound on a `Retry-After` wait, so a wrong header cannot stop pushes for days.
const MAX_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("docker: {0}")]
    Docker(#[from] docker::DockerError),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("time format: {0}")]
    TimeFormat(#[from] time::error::Format),
    #[error("PUSH_ENDPOINT_CA_PATH {path}: {reason}")]
    EndpointCa { path: String, reason: String },
    #[error("push to {url} returned {status}: {body}")]
    Status {
        url: String,
        status: u16,
        body: String,
        /// Wait that Coolify asked for with `Retry-After` (in seconds), capped at 24 hours.
        retry_after: Option<std::time::Duration>,
    },
}

impl PushError {
    fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            PushError::Status { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Container {
    pub time: String,
    pub id: String,
    pub image: String,
    pub name: String,
    pub state: String,
    pub labels: HashMap<String, String>,
    pub health_status: String,
    pub restart_count: u64,
}

pub fn snapshot_metadata(inspection_failures: usize) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "complete": inspection_failures == 0,
        "inspection_failures": inspection_failures,
    })
}

/// Coolify reads `X-Sentinel-Version` on every push to detect an outdated
/// Sentinel without an SSH round trip.
pub fn push_request(
    client: &reqwest::Client,
    url: &str,
    config: &Config,
    payload: &serde_json::Value,
) -> reqwest::RequestBuilder {
    client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("X-Sentinel-Version", &config.version)
        .bearer_auth(&config.token)
        .json(payload)
}

/// Outcome of the most recent push attempts, served by `/api/push-status` so
/// Coolify can see why pushes fail (DNS, TLS, refused, non-2xx) instead of
/// only noticing that they stopped arriving. Stays at its default (all
/// `None` / 0) when push is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushStatus {
    pub last_attempt_at: Option<OffsetDateTime>,
    pub last_success_at: Option<OffsetDateTime>,
    /// Error chain of the last failed attempt, at most `MAX_ERROR_CHARS`
    /// chars. Cleared by a successful push.
    pub last_error: Option<String>,
    /// HTTP status of the last failed attempt when it was a non-2xx response.
    /// Cleared by a successful push.
    pub last_status: Option<u16>,
    pub consecutive_failures: u64,
}

impl PushStatus {
    pub fn record_success(&mut self, at: OffsetDateTime) {
        self.last_attempt_at = Some(at);
        self.last_success_at = Some(at);
        self.last_error = None;
        self.last_status = None;
        self.consecutive_failures = 0;
    }

    pub fn record_failure(&mut self, at: OffsetDateTime, error: &PushError) {
        self.last_attempt_at = Some(at);
        self.last_error = Some(error_message(error).chars().take(MAX_ERROR_CHARS).collect());
        self.last_status = match error {
            PushError::Status { status, .. } => Some(*status),
            _ => None,
        };
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

/// Shared between the push loop (writer) and the API (reader). A std mutex:
/// it is never held across an await.
pub type SharedPushStatus = Arc<Mutex<PushStatus>>;

/// The error's display string followed by its source chain. reqwest's own
/// display omits the cause ("error sending request for url (...)"), which is
/// exactly the part that tells DNS, TLS and connection-refused apart. Sources
/// whose text is already included (thiserror's `{0}` + `#[from]`) are skipped.
pub fn error_message(error: &PushError) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let text = cause.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        source = cause.source();
    }
    message
}

/// Builds the push body. Shared by the push loop and `/api/push-payload`,
/// which Coolify pulls over SSH when it cannot be reached by a push.
#[derive(Clone)]
pub struct PayloadBuilder {
    docker: DockerClient,
    store: Store,
    host_summary_json: HostSummaryJson,
    /// Logical CPUs of the host, the CPUs the collector's CPU percent averages over.
    cpu_count: Option<usize>,
}

/// Maps the stored host summary rows to the `GET /api/summary` body. The api
/// crate owns that wire shape and depends on this crate, so it passes the
/// mapping in.
pub type HostSummaryJson = fn(store::HostSummaryRows) -> serde_json::Value;

/// Reads the PEM CA certificates at PUSH_ENDPOINT_CA_PATH. The HTTP clients
/// add them to the system roots, so a public certificate still verifies.
pub fn load_endpoint_ca(path: &Path) -> Result<Vec<reqwest::Certificate>, PushError> {
    let invalid = |reason: String| PushError::EndpointCa {
        path: path.display().to_string(),
        reason,
    };
    let pem = std::fs::read(path).map_err(|e| invalid(e.to_string()))?;
    let certificates =
        reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| invalid(e.to_string()))?;
    if certificates.is_empty() {
        return Err(invalid("the file has no PEM certificate".into()));
    }
    Ok(certificates)
}

pub struct Pusher {
    config: Arc<Config>,
    url: String,
    payload: PayloadBuilder,
    client: reqwest::Client,
    status: SharedPushStatus,
}

impl Pusher {
    pub fn new(
        config: Arc<Config>,
        url: String,
        payload: PayloadBuilder,
        status: SharedPushStatus,
        endpoint_ca: &[reqwest::Certificate],
    ) -> Result<Self, PushError> {
        let client = reqwest::Client::builder()
            .tls_certs_merge(endpoint_ca.iter().cloned())
            .pool_max_idle_per_host(100)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Self {
            config,
            url,
            payload,
            client,
            status,
        })
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        // See the collector's identical fix: tokio::time::interval's first
        // tick fires immediately, unlike Go's time.NewTicker. interval_at
        // restores the Go behavior of waiting a full period before the first
        // push, avoiding a push attempt (and possible failure/log noise) at
        // the moment the process starts, before Docker/network may be ready.
        let period = std::time::Duration::from_secs(self.config.push_interval_seconds);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("stopping push service");
                    return;
                }
                _ = ticker.tick() => {
                    let result = self.push_once().await;
                    if let Err(e) = &result {
                        tracing::warn!(error = %e, "push operation failed");
                    }
                    record_attempt(&self.status, OffsetDateTime::now_utc(), &result);

                    // Coolify sends Retry-After when it rejects pushes from this server for a
                    // long time (deleted server, unpaid subscription). Wait, then push again.
                    if let Some(wait) = result.as_ref().err().and_then(PushError::retry_after) {
                        tracing::warn!(retry_after_seconds = wait.as_secs(), "Coolify asked to pause pushes");
                        tokio::select! {
                            _ = shutdown.changed() => {
                                tracing::info!("stopping push service");
                                return;
                            }
                            _ = tokio::time::sleep(wait) => ticker.reset(),
                        }
                    }
                }
            }
        }
    }

    pub async fn push_once(&self) -> Result<(), PushError> {
        tracing::info!(url = %self.url, "pushing");
        let payload = self.payload.build().await?;

        let response = push_request(&self.client, &self.url, &self.config, &payload)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(|seconds| std::time::Duration::from_secs(seconds).min(MAX_RETRY_AFTER));
            let body = response.text().await.unwrap_or_default();
            return Err(PushError::Status {
                url: self.url.clone(),
                status: status.as_u16(),
                body: body
                    .chars()
                    .take(4096)
                    .collect::<String>()
                    .trim()
                    .to_string(),
                retry_after,
            });
        }
        Ok(())
    }
}

impl PayloadBuilder {
    pub fn new(docker: DockerClient, store: Store, host_summary_json: HostSummaryJson) -> Self {
        let system = sysinfo::System::new_with_specifics(
            sysinfo::RefreshKind::nothing().with_cpu(sysinfo::CpuRefreshKind::nothing()),
        );
        let cpu_count = Some(system.cpus().len()).filter(|&n| n > 0);
        Self {
            docker,
            store,
            host_summary_json,
            cpu_count,
        }
    }

    pub async fn build(&self) -> Result<serde_json::Value, PushError> {
        let (containers, failures) = self.container_data().await?;
        let used_percentage = fs_usage::root_used_percentage()?;
        let (filesystem_usage, container_storage) = self.storage_data().await;
        let summary = self.summary_data().await;
        let host_usage = self.host_usage_data().await;

        // `filesystem_usage` and `container_storage` are additive: Coolify
        // validates only `containers` and reads other keys with data_get(), so
        // it ignores these until updated to consume them. `filesystem_usage_root`
        // (the frozen root-disk field) is left untouched.
        Ok(serde_json::json!({
            "containers": containers,
            "filesystem_usage_root": {
                // Go formats this with %d into a string.
                "used_percentage": used_percentage.to_string(),
            },
            "filesystem_usage": filesystem_usage,
            "container_storage": container_storage,
            "snapshot": snapshot_metadata(failures),
            "summary": summary,
            "host_usage": host_usage,
        }))
    }

    /// The latest stored host rows in the `GET /api/summary` shape. A read
    /// failure logs and sends `null` rather than failing the whole push.
    async fn summary_data(&self) -> serde_json::Value {
        let store = self.store.clone();
        match tokio::task::spawn_blocking(move || store.host_summary()).await {
            Ok(Ok(rows)) => (self.host_summary_json)(rows),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to read host summary for push");
                serde_json::Value::Null
            }
            Err(e) => {
                tracing::warn!(error = %e, "host summary read task panicked");
                serde_json::Value::Null
            }
        }
    }

    /// Average and peak of host CPU and memory over the last
    /// `HOST_USAGE_WINDOW_SECONDS`, so Coolify can show sustained load rather
    /// than one sample. A read failure logs and sends `null` rather than
    /// failing the whole push.
    async fn host_usage_data(&self) -> serde_json::Value {
        let store = self.store.clone();
        let since =
            OffsetDateTime::now_utc().unix_timestamp() * 1_000 - HOST_USAGE_WINDOW_SECONDS * 1_000;
        let window = match tokio::task::spawn_blocking(move || store.host_usage_window(since)).await
        {
            Ok(Ok(window)) => window,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to read host usage for push");
                return serde_json::Value::Null;
            }
            Err(e) => {
                tracing::warn!(error = %e, "host usage read task panicked");
                return serde_json::Value::Null;
            }
        };
        let round2 = |v: f64| (v * 100.0).round() / 100.0;
        serde_json::json!({
            "window_seconds": HOST_USAGE_WINDOW_SECONDS,
            "cpu_count": self.cpu_count,
            "cpu": window.cpu.map(|s| serde_json::json!({
                "avg_percent": round2(s.avg),
                "max_percent": s.max,
                "samples": s.samples,
            })),
            "memory": window.memory.map(|s| serde_json::json!({
                "avg_used_percent": round2(s.avg),
                "max_used_percent": s.max,
                "samples": s.samples,
            })),
        })
    }

    /// Reads the latest stored storage rows (never samples live — the `du`-walk
    /// only runs on the storage collector's own cadence). A read failure logs
    /// and contributes empty arrays rather than failing the whole push.
    async fn storage_data(&self) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
        let store = self.store.clone();
        let (disks, containers) = match tokio::task::spawn_blocking(move || {
            (store.disk_latest(), store.container_disk_latest())
        })
        .await
        {
            Ok((d, c)) => (
                d.unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "failed to read disk usage for push");
                    Vec::new()
                }),
                c.unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "failed to read container storage for push");
                    Vec::new()
                }),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "storage read task panicked");
                (Vec::new(), Vec::new())
            }
        };

        let filesystem_usage = disks
            .iter()
            .map(|d| {
                serde_json::json!({
                    "mount": d.mount,
                    "total": d.total,
                    "used": d.used,
                    "available": d.available,
                    "usedPercent": d.used_percent,
                })
            })
            .collect();
        let container_storage = containers
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.container_id,
                    "writableLayer": c.writable_layer,
                    "volumesTotal": c.volumes_total,
                })
            })
            .collect();
        (filesystem_usage, container_storage)
    }

    async fn container_data(&self) -> Result<(Vec<Container>, usize), PushError> {
        let summaries = self.docker.list_containers().await?;
        let total = summaries.len();
        if total == 0 {
            return Ok((Vec::new(), 0));
        }

        // One timestamp for the whole cycle so every container in a push shares
        // it, rather than each row carrying its own inspect-completion instant.
        let now = time::OffsetDateTime::now_utc().format(&Rfc3339)?;

        let mut out = Vec::with_capacity(total);
        let mut tasks = JoinSet::new();
        let mut queue = summaries.into_iter();

        for _ in 0..MAX_CONCURRENT_INSPECTS {
            match queue.next() {
                Some(c) => {
                    tasks.spawn(inspect(self.docker.clone(), c, now.clone()));
                }
                None => break,
            }
        }
        while let Some(joined) = tasks.join_next().await {
            if let Some(c) = queue.next() {
                tasks.spawn(inspect(self.docker.clone(), c, now.clone()));
            }
            if let Ok(Some(c)) = joined {
                out.push(c);
            }
        }

        let skipped = total - out.len();
        if skipped > 0 {
            tracing::warn!(
                skipped,
                total,
                "skipped containers due to inspection errors"
            );
        }
        Ok((out, skipped))
    }
}

/// Applies one push attempt's outcome to the shared status.
pub fn record_attempt(
    status: &SharedPushStatus,
    at: OffsetDateTime,
    result: &Result<(), PushError>,
) {
    let mut status = status.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(()) => status.record_success(at),
        Err(e) => status.record_failure(at, e),
    }
}

async fn inspect(
    docker: DockerClient,
    summary: docker::ContainerSummary,
    now: String,
) -> Option<Container> {
    let (health_status, restart_count) = match docker
        .health_and_restart_count(&summary.id, &summary.state)
        .await
    {
        Ok(details) => details,
        Err(e) => {
            tracing::warn!(id = %summary.id, error = %e, "failed to inspect container");
            return None;
        }
    };

    // The push payload uses the raw Docker name, NOT the coolify.name label
    // that the collector uses. Preserved from the Go implementation.
    let name = summary
        .names
        .first()
        .map(|n| n.trim_start_matches('/').to_string())
        .unwrap_or_else(|| summary.id.chars().take(12).collect());

    Some(Container {
        time: now,
        id: summary.id,
        image: summary.image,
        name,
        state: summary.state,
        labels: summary.labels,
        health_status,
        restart_count,
    })
}
