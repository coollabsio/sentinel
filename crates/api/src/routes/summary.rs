//! Bulk current-snapshot endpoints. One request each replaces the per-series
//! (`/api/summary`) or per-container (`/api/containers/current`) round-trips a
//! fleet-wide dashboard would otherwise make. Both read the latest stored rows
//! from the reader connection; neither touches the collector or push paths.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::AppState;
use crate::routes::container::to_container_disk;
use crate::routes::cpu::internal_error;
use crate::routes::disk::to_disk_usage;
use crate::routes::load::to_load;
use crate::routes::network::to_network_usage;
use crate::time::format_millis;
use crate::types::{
    ContainerCurrent, ContainerStatus, CpuCurrent, CpuUsage, HostInfo, HostSummary,
    InternalServerError, MemUsage, UnauthorizedError,
};

pub fn routes() -> OpenApiRouter<Arc<AppState>> {
    OpenApiRouter::new()
        .routes(routes!(summary))
        .routes(routes!(containers_current))
}

/// Latest host cpu, memory, disk, network, load and host status in one payload. Each key is `null` when its
/// table holds no rows yet.
#[utoipa::path(
    get,
    path = "/api/summary",
    tag = "System Metrics",
    summary = "Get host summary",
    description = "Latest stored host CPU, memory, disk, network and load average usage, plus host status (uptime and swap), in one response. Any series with no rows is null.",
    responses(
        (status = 200, description = "Host summary", body = HostSummary),
        (status = 401, response = UnauthorizedError),
        (status = 500, response = InternalServerError),
    ),
    security(("bearerAuth" = []))
)]
async fn summary(State(state): State<Arc<AppState>>) -> Response {
    let permit = match state.history_queries.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(e) => return internal_error(e),
    };
    let store = state.store.clone();
    let result = tokio::task::spawn_blocking(move || store.host_summary()).await;
    drop(permit);
    match result {
        Ok(Ok(rows)) => Json(host_summary(rows, state.config.debug)).into_response(),
        Ok(Err(e)) => internal_error(e),
        Err(e) => internal_error(e),
    }
}

/// The `GET /api/summary` body. The push payload sends it too, through
/// [`host_summary_json`], so both stay one wire shape.
pub fn host_summary(rows: store::HostSummaryRows, debug: bool) -> HostSummary {
    let store::HostSummaryRows {
        cpu,
        memory,
        disk,
        network,
        load,
        host,
    } = rows;
    HostSummary {
        // Matches /api/cpu/current: numeric percent, no human_friendly_time.
        cpu: cpu.map(|r| CpuCurrent {
            time: r.time.to_string(),
            percent: r.percent,
        }),
        memory: memory.map(|r| MemUsage {
            time: r.time.to_string(),
            total: r.total,
            available: r.available,
            used: r.used,
            used_percent: r.used_percent,
            free: r.free,
            human_friendly_time: debug.then(|| format_millis(r.time)),
        }),
        // Empty snapshot serializes as `null`, like the other keys.
        disk: Some(disk)
            .filter(|rows| !rows.is_empty())
            .map(|rows| rows.into_iter().map(|r| to_disk_usage(r, debug)).collect()),
        network: network.map(|r| to_network_usage(r, debug)),
        load: load.map(|r| to_load(r, debug)),
        host: host.map(|r| HostInfo {
            time: r.time.to_string(),
            uptime_seconds: r.uptime_seconds,
            swap_total: r.swap_total,
            swap_used: r.swap_used,
            swap_free: r.swap_free,
            swap_used_percent: r.swap_used_percent,
            human_friendly_time: debug.then(|| format_millis(r.time)),
        }),
    }
}

/// [`push::HostSummaryJson`] for `push::PayloadBuilder`: the summary body
/// without the debug-only fields.
pub fn host_summary_json(rows: store::HostSummaryRows) -> serde_json::Value {
    serde_json::to_value(host_summary(rows, false)).unwrap_or(serde_json::Value::Null)
}

/// One row per container, each carrying its latest cpu/memory/disk/network
/// sample and its status.
#[utoipa::path(
    get,
    path = "/api/containers/current",
    tag = "Container Metrics",
    summary = "Get all containers (current)",
    description = "Latest CPU, memory, storage and network sample, plus container status, for every container in one response. Empty array when nothing recorded.",
    responses(
        (status = 200, description = "Current snapshot of every container", body = Vec<ContainerCurrent>),
        (status = 401, response = UnauthorizedError),
        (status = 500, response = InternalServerError),
    ),
    security(("bearerAuth" = []))
)]
async fn containers_current(State(state): State<Arc<AppState>>) -> Response {
    let permit = match state.history_queries.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(e) => return internal_error(e),
    };
    let store = state.store.clone();
    let result = tokio::task::spawn_blocking(move || store.latest_container_metrics()).await;
    drop(permit);
    let rows = match result {
        Ok(Ok(rows)) => rows,
        Ok(Err(e)) => return internal_error(e),
        Err(e) => return internal_error(e),
    };

    let debug = state.config.debug;
    let out: Vec<ContainerCurrent> = rows
        .into_iter()
        .map(|m| ContainerCurrent {
            id: m.container_id,
            // Container cpu reuses the history shape: percent as a string.
            cpu: m.cpu.map(|r| CpuUsage {
                time: r.time.to_string(),
                percent: format!("{:.2}", r.percent),
                human_friendly_time: debug.then(|| format_millis(r.time)),
            }),
            memory: m.memory.map(|r| MemUsage {
                time: r.time.to_string(),
                total: r.total,
                available: r.available,
                used: r.used,
                used_percent: r.used_percent,
                free: r.free,
                human_friendly_time: debug.then(|| format_millis(r.time)),
            }),
            disk: m.disk.map(|r| to_container_disk(r, debug)),
            network: m.network.map(|r| to_network_usage(r.into(), debug)),
            status: m.status.map(|r| ContainerStatus {
                state: r.state,
                health: r.health_status,
                restart_count: r.restart_count,
            }),
            time: m.latest_time.to_string(),
        })
        .collect();
    Json(out).into_response()
}

#[cfg(test)]
mod tests;
