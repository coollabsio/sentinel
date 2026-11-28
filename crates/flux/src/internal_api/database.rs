//! Database dumps and restores (decision 0010). Sentinel validates every
//! field and chooses the commands; these handlers only map the JSON from
//! Coolify.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use sentinel_protocol::control::v1::command::Payload;
use sentinel_protocol::control::v1::command_result;
use sentinel_protocol::control::v1::{DatabaseDumpRequest, DatabaseRestoreRequest};
use sentinel_protocol::{
    CAPABILITY_DATABASE_DUMP, CAPABILITY_DATABASE_IMPORT, CAPABILITY_DATABASE_RESTORE,
};
use serde::Deserialize;

use super::volume::{PartUrl, backup_json, invalid_response, restore_json};
use super::{ApiError, ApiState, LIFECYCLE_TIMEOUT, authorize, dispatch_with_timeout};
use crate::now_millis;
use crate::transfer::RegisterError;

#[derive(Deserialize)]
pub(super) struct DatabaseDumpApiRequest {
    server_id: String,
    command_id: String,
    dump_id: String,
    container_name: String,
    engine: String,
    #[serde(default)]
    database: String,
    #[serde(default)]
    part_urls: Vec<PartUrl>,
    #[serde(default)]
    abort: bool,
}

#[derive(Deserialize)]
pub(super) struct DatabaseRestoreApiRequest {
    server_id: String,
    command_id: String,
    restore_id: String,
    container_name: String,
    engine: String,
    #[serde(default)]
    database: String,
    url: String,
    sha256: String,
    #[serde(default)]
    archive_bytes: u64,
}

/// Starts a dump on the Node, adds part URLs, or reads its state. It never
/// waits for the dump.
pub(super) async fn database_dump(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<DatabaseDumpApiRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let result = dispatch_with_timeout(
        &state,
        &headers,
        &request.server_id,
        &request.command_id,
        CAPABILITY_DATABASE_DUMP,
        Payload::DatabaseDump(DatabaseDumpRequest {
            dump_id: request.dump_id,
            container_name: request.container_name,
            engine: request.engine,
            database: request.database,
            part_urls: request
                .part_urls
                .into_iter()
                .map(PartUrl::protocol)
                .collect(),
            abort: request.abort,
        }),
        LIFECYCLE_TIMEOUT,
    )
    .await?;
    let Some(command_result::Payload::DatabaseDump(value)) = result.payload else {
        return Err(invalid_response());
    };
    Ok(Json(backup_json(
        &request.command_id,
        result.observed_at_unix_ms,
        value,
    )))
}

/// Starts a restore on the Node or reads its state.
pub(super) async fn database_restore(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<DatabaseRestoreApiRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let result = dispatch_with_timeout(
        &state,
        &headers,
        &request.server_id,
        &request.command_id,
        CAPABILITY_DATABASE_RESTORE,
        Payload::DatabaseRestore(DatabaseRestoreRequest {
            restore_id: request.restore_id,
            container_name: request.container_name,
            engine: request.engine,
            database: request.database,
            url: request.url,
            sha256: request.sha256,
            archive_bytes: request.archive_bytes,
            ..Default::default()
        }),
        LIFECYCLE_TIMEOUT,
    )
    .await?;
    let Some(command_result::Payload::DatabaseRestore(value)) = result.payload else {
        return Err(invalid_response());
    };
    Ok(Json(restore_json(
        &request.command_id,
        result.observed_at_unix_ms,
        value,
    )))
}

#[derive(Deserialize)]
pub(super) struct DatabaseImportApiRequest {
    server_id: String,
    command_id: String,
    restore_id: String,
    container_name: String,
    engine: String,
    #[serde(default)]
    database: String,
    #[serde(default)]
    url: String,
    sha256: String,
    #[serde(default)]
    archive_bytes: u64,
    #[serde(default)]
    transfer_id: String,
    #[serde(default)]
    compression: String,
    #[serde(default)]
    format: String,
}

/// Starts an import on the Node or reads its state (decision 0034). The file
/// comes from a presigned URL or from a transfer of `POST /v1/transfers`.
pub(super) async fn database_import(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<DatabaseImportApiRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let result = dispatch_with_timeout(
        &state,
        &headers,
        &request.server_id,
        &request.command_id,
        CAPABILITY_DATABASE_IMPORT,
        Payload::DatabaseRestore(DatabaseRestoreRequest {
            restore_id: request.restore_id,
            container_name: request.container_name,
            engine: request.engine,
            database: request.database,
            url: request.url,
            sha256: request.sha256,
            archive_bytes: request.archive_bytes,
            compression: request.compression,
            format: request.format,
            transfer_id: request.transfer_id,
        }),
        LIFECYCLE_TIMEOUT,
    )
    .await?;
    let Some(command_result::Payload::DatabaseRestore(value)) = result.payload else {
        return Err(invalid_response());
    };
    Ok(Json(restore_json(
        &request.command_id,
        result.observed_at_unix_ms,
        value,
    )))
}

#[derive(Deserialize)]
pub(super) struct TransferApiRequest {
    transfer_id: String,
    server_id: String,
    path: String,
    size_bytes: u64,
    sha256: String,
    expires_in_seconds: u64,
}

/// Registers a one-time download of a file for one Node (decision 0034).
pub(super) async fn transfer_register(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<TransferApiRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state.token, &headers)?;
    let expires_in = Duration::from_secs(request.expires_in_seconds);
    state
        .registry
        .transfers()
        .register(
            &request.transfer_id,
            &request.server_id,
            &request.path,
            request.size_bytes,
            &request.sha256,
            expires_in,
        )
        .map_err(|error| -> ApiError {
            match error {
                RegisterError::Disabled => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "file transfers are not configured",
                )
                    .into(),
                RegisterError::Invalid(message) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, message).into()
                }
                RegisterError::Full => {
                    (StatusCode::TOO_MANY_REQUESTS, "too many file transfers").into()
                }
            }
        })?;
    tracing::info!(transfer_id = %request.transfer_id, server_id = %request.server_id, "a file transfer is registered");
    let expires_at_unix_ms =
        now_millis().saturating_add(i64::try_from(expires_in.as_millis()).unwrap_or(i64::MAX));
    Ok(Json(serde_json::json!({
        "transfer_id": request.transfer_id,
        "expires_at_unix_ms": expires_at_unix_ms,
    })))
}

/// Deletes a transfer. A missing transfer is not an error.
pub(super) async fn transfer_delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(transfer_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    authorize(&state.token, &headers)?;
    state.registry.transfers().remove(&transfer_id);
    Ok(StatusCode::NO_CONTENT)
}
