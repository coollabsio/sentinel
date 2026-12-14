use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use config::ControlTlsConfig;
use reqwest::StatusCode;
use sentinel_protocol::DATABASE_CAPABILITIES;
use sentinel_protocol::STACK_CAPABILITIES;
use sentinel_protocol::{
    BUILD_CAPABILITIES, CAPABILITY_CONTAINER_LIST, CAPABILITY_CONTAINER_LOGS, CAPABILITY_LOGS_READ,
    CAPABILITY_SYSTEM_INFO, CAPABILITY_SYSTEM_PING, CAPABILITY_TRUST_BUNDLE_UPDATE,
    CAPABILITY_WORKLOAD_DEPLOY, CAPABILITY_WORKLOAD_HEALTHCHECK, CAPABILITY_WORKLOAD_LIFECYCLE,
    CAPABILITY_WORKLOAD_RESOURCES, CAPABILITY_WORKLOAD_SECRETS, CAPABILITY_WORKLOAD_SECRETS_OWNER,
    EXEC_CAPABILITIES, NETWORK_CAPABILITIES, PROTOCOL_MAX, PROTOCOL_MIN, VOLUME_CAPABILITIES,
    select_protocol,
};
use sentinel_protocol::{CAPABILITY_WORKLOAD_INSTANCES, CAPABILITY_WORKLOAD_ROLLING_DEPLOY};
use serde::{Deserialize, Serialize};
use store::CommandJournal;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

const ASSIGNMENT_PATH: &str = "/api/v1/sentinel/control/assignment";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ASSIGNMENT_RESPONSE_BYTES: usize = 64 * 1024;
const MIN_HEARTBEAT_SECONDS: u64 = 10;
const MAX_HEARTBEAT_SECONDS: u64 = 120;
const DEFAULT_RATE_LIMIT_RETRY_DELAY: Duration = Duration::from_secs(60);
const AUTHENTICATION_RETRY_DELAY: Duration = Duration::from_secs(15 * 60);
const UNSUPPORTED_RETRY_DELAY: Duration = Duration::from_secs(60 * 60);
const MAX_TEMPORARY_RETRY_SECONDS: u64 = 60;
/// A Flux connection that ends sooner without an error (for example a
/// credential that expires at once because the Node clock is ahead) counts as
/// a failed attempt, so reconnects back off instead of running every second.
const MIN_STABLE_CONNECTION: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignmentErrorKind {
    InvalidConfiguration,
    InvalidResponse,
    Authentication,
    Unsupported,
    Incompatible,
    RateLimited,
    Temporary,
}

#[derive(Debug, thiserror::Error)]
pub enum AssignmentError {
    #[error("invalid assignment client configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[error("invalid assignment response: {0}")]
    InvalidResponse(&'static str),
    #[error("assignment authentication was rejected")]
    AuthenticationRejected,
    #[error("Coolify does not support Sentinel control assignment")]
    Unsupported,
    #[error("Sentinel control assignment is incompatible")]
    Incompatible,
    #[error("assignment request was rate limited")]
    RateLimited { retry_after: Option<Duration> },
    #[error("assignment service is temporarily unavailable")]
    Temporary,
}

impl AssignmentError {
    pub fn kind(&self) -> AssignmentErrorKind {
        match self {
            Self::InvalidConfiguration(_) => AssignmentErrorKind::InvalidConfiguration,
            Self::InvalidResponse(_) => AssignmentErrorKind::InvalidResponse,
            Self::AuthenticationRejected => AssignmentErrorKind::Authentication,
            Self::Unsupported => AssignmentErrorKind::Unsupported,
            Self::Incompatible => AssignmentErrorKind::Incompatible,
            Self::RateLimited { .. } => AssignmentErrorKind::RateLimited,
            Self::Temporary => AssignmentErrorKind::Temporary,
        }
    }
}

pub struct Assignment {
    server_id: String,
    flux_url: Url,
    credential: String,
    credential_expires_at: OffsetDateTime,
    protocol_min: u32,
    protocol_max: u32,
    heartbeat_interval: Duration,
    trust_bundle_version: u64,
}

impl Assignment {
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    pub fn flux_url(&self) -> &Url {
        &self.flux_url
    }

    pub fn credential(&self) -> &str {
        &self.credential
    }

    pub fn credential_expires_at(&self) -> OffsetDateTime {
        self.credential_expires_at
    }

    pub fn protocol_min(&self) -> u32 {
        self.protocol_min
    }

    pub fn protocol_max(&self) -> u32 {
        self.protocol_max
    }

    pub fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    pub fn trust_bundle_version(&self) -> u64 {
        self.trust_bundle_version
    }
}

impl fmt::Debug for Assignment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Assignment")
            .field("server_id", &self.server_id)
            .field("flux_url", &self.flux_url)
            .field("credential", &"[REDACTED]")
            .field("credential_expires_at", &self.credential_expires_at)
            .field("protocol_min", &self.protocol_min)
            .field("protocol_max", &self.protocol_max)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("trust_bundle_version", &self.trust_bundle_version)
            .finish()
    }
}

#[derive(Debug)]
pub enum AssignmentOutcome {
    Enabled(Assignment),
    Disabled { retry_after: Duration },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollStatus {
    Disabled,
    Enabled,
    Error(AssignmentErrorKind),
}

pub(crate) fn retry_delay(
    error: &AssignmentError,
    temporary_attempt: u32,
    jitter_seed: u64,
) -> Duration {
    match error {
        AssignmentError::AuthenticationRejected => AUTHENTICATION_RETRY_DELAY,
        AssignmentError::Unsupported
        | AssignmentError::Incompatible
        | AssignmentError::InvalidConfiguration(_)
        | AssignmentError::InvalidResponse(_) => UNSUPPORTED_RETRY_DELAY,
        AssignmentError::RateLimited { retry_after } => {
            retry_after.unwrap_or(DEFAULT_RATE_LIMIT_RETRY_DELAY)
        }
        AssignmentError::Temporary => {
            let ceiling = 1_u64
                .checked_shl(temporary_attempt.min(6))
                .unwrap_or(MAX_TEMPORARY_RETRY_SECONDS)
                .min(MAX_TEMPORARY_RETRY_SECONDS);
            Duration::from_secs(1 + jitter_seed % ceiling)
        }
    }
}

fn jitter_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        .into()
}

pub struct AssignmentClient {
    client: reqwest::Client,
    assignment_url: Url,
    token: String,
    sentinel_version: String,
    control_tls: ControlTlsConfig,
    command_journal: CommandJournal,
    /// The podman binary of the startup cleanup. Tests replace it, so they do
    /// not wait for the podman of the host.
    pub(crate) podman: std::path::PathBuf,
}

impl AssignmentClient {
    pub fn new(
        endpoint: &str,
        token: &str,
        sentinel_version: &str,
        control_tls: ControlTlsConfig,
        endpoint_ca: &[reqwest::Certificate],
    ) -> Result<Self, AssignmentError> {
        let assignment_url = assignment_url(endpoint)?;
        if token.is_empty() {
            return Err(AssignmentError::InvalidConfiguration("token is empty"));
        }
        if sentinel_version.is_empty() {
            return Err(AssignmentError::InvalidConfiguration(
                "Sentinel version is empty",
            ));
        }

        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_merge(endpoint_ca.iter().cloned())
            .build()
            .map_err(|_| AssignmentError::InvalidConfiguration("HTTP client could not start"))?;

        Ok(Self {
            client,
            assignment_url,
            token: token.to_string(),
            sentinel_version: sentinel_version.to_string(),
            control_tls,
            command_journal: CommandJournal::open_in_memory(7, 100_000).map_err(|_| {
                AssignmentError::InvalidConfiguration("command journal could not start")
            })?,
            podman: std::path::PathBuf::from("podman"),
        })
    }

    pub fn with_command_journal(mut self, command_journal: CommandJournal) -> Self {
        self.command_journal = command_journal;
        self
    }

    pub async fn request(&self) -> Result<AssignmentOutcome, AssignmentError> {
        let request = AssignmentRequest {
            sentinel_version: &self.sentinel_version,
            protocol_min: PROTOCOL_MIN,
            protocol_max: PROTOCOL_MAX,
            capabilities: vec![
                CAPABILITY_SYSTEM_PING,
                CAPABILITY_SYSTEM_INFO,
                CAPABILITY_CONTAINER_LIST,
                CAPABILITY_WORKLOAD_DEPLOY,
                CAPABILITY_WORKLOAD_RESOURCES,
                CAPABILITY_WORKLOAD_LIFECYCLE,
                CAPABILITY_WORKLOAD_HEALTHCHECK,
                CAPABILITY_WORKLOAD_SECRETS,
                CAPABILITY_WORKLOAD_SECRETS_OWNER,
                CAPABILITY_WORKLOAD_ROLLING_DEPLOY,
                CAPABILITY_WORKLOAD_INSTANCES,
                CAPABILITY_LOGS_READ,
                CAPABILITY_CONTAINER_LOGS,
                CAPABILITY_TRUST_BUNDLE_UPDATE,
                sentinel_protocol::CAPABILITY_WORKLOAD_RECONCILE,
            ]
            .into_iter()
            .chain(NETWORK_CAPABILITIES)
            .chain(BUILD_CAPABILITIES)
            .chain(VOLUME_CAPABILITIES)
            .chain(DATABASE_CAPABILITIES)
            .chain(STACK_CAPABILITIES)
            .chain(EXEC_CAPABILITIES)
            .collect(),
            trust_bundle_version: crate::trust::installed_version(&self.control_tls),
        };
        let mut response = self
            .client
            .post(self.assignment_url.clone())
            .bearer_auth(&self.token)
            .json(&request)
            .send()
            .await
            .map_err(|_| AssignmentError::Temporary)?;

        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(AssignmentError::AuthenticationRejected);
            }
            StatusCode::NOT_FOUND => return Err(AssignmentError::Unsupported),
            StatusCode::CONFLICT => return Err(AssignmentError::Incompatible),
            StatusCode::TOO_MANY_REQUESTS => {
                let retry_after = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(Duration::from_secs);
                return Err(AssignmentError::RateLimited { retry_after });
            }
            status if status.is_server_error() => return Err(AssignmentError::Temporary),
            status if !status.is_success() => {
                return Err(AssignmentError::InvalidResponse(
                    "assignment request was rejected",
                ));
            }
            _ => {}
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| AssignmentError::Temporary)?
        {
            if body.len().saturating_add(chunk.len()) > MAX_ASSIGNMENT_RESPONSE_BYTES {
                return Err(AssignmentError::InvalidResponse(
                    "response exceeds size limit",
                ));
            }
            body.extend_from_slice(&chunk);
        }

        let response: AssignmentResponse = serde_json::from_slice(&body)
            .map_err(|_| AssignmentError::InvalidResponse("response is not valid JSON"))?;
        response.validate()
    }

    pub async fn run(self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        tracing::info!("Sentinel control assignment polling started");
        let mut last_status = None;
        let mut temporary_attempt = 0;
        let mut connection_attempt = 0;
        let discovery_trigger = Arc::new(tokio::sync::Notify::new());
        let ingress_trigger = Arc::new(tokio::sync::Notify::new());
        let workload_set = crate::workload_set::WorkloadSet::open(std::path::Path::new("/"));
        let command_executor = Arc::new(tokio::sync::Mutex::new(
            crate::commands::CommandExecutor::with_journal(
                &self.sentinel_version,
                self.command_journal.clone(),
            )
            .with_workload_set(workload_set.clone())
            .with_discovery_trigger(discovery_trigger.clone())
            .with_ingress_trigger(ingress_trigger.clone())
            .with_control_tls(self.control_tls.clone()),
        ));
        // Read-only commands run beside the serial lane (see connection.rs).
        // They share the journal, which serializes its own writes.
        let read_executor = Arc::new(tokio::sync::Mutex::new(
            crate::commands::CommandExecutor::with_journal(
                &self.sentinel_version,
                self.command_journal.clone(),
            )
            .with_workload_set(workload_set.clone()),
        ));
        // Volume and image transfers and database restores keep their state
        // in memory; daemons, exports, firewall elements, and restore archives
        // of an earlier Sentinel process have no owner any more. Git credentials of builds that an earlier process
        // started get a watcher. The built-in registry of earlier versions is
        // removed.
        let podman = self.podman.clone();
        let _ = tokio::task::spawn_blocking(move || {
            crate::volume_transfer::remove_leftovers(std::path::Path::new("/"));
            crate::image_transfer::remove_leftovers(std::path::Path::new("/"));
            crate::database_dump::remove_leftovers(std::path::Path::new("/"));
            crate::registry::remove_builtin_registry(std::path::Path::new("/"), &podman);
            crate::builder::remove_build_inputs_after_builds(std::path::Path::new("/"), &podman);
        })
        .await;
        // Restores the approved cluster network and stopped workloads once per
        // boot. It needs neither Coolify nor Flux; commands that arrive while it
        // runs wait for the command executor it holds.
        let boot_restore = tokio::spawn(crate::restore::run(
            std::path::PathBuf::from("/"),
            crate::commands::boot_id(),
            command_executor.clone(),
            discovery_trigger.clone(),
        ));
        // Converges the containers to the stored desired set, also while
        // Coolify and Flux are unavailable (decision 0026 of Coolify).
        // Podman events wake the converger and send `RuntimeChanged` to Flux
        // (decision 0038 of Coolify).
        let runtime_changed = Arc::new(tokio::sync::Notify::new());
        let runtime_events = tokio::spawn(crate::runtime_events::run(
            runtime_changed.clone(),
            shutdown.clone(),
        ));
        let converger = tokio::spawn(crate::convergence::run(
            workload_set.clone(),
            command_executor.clone(),
            runtime_changed,
            shutdown.clone(),
        ));
        // Publishes this Node's own discovery endpoints independently of the
        // Coolify and Flux connections, so DNS survives a control-plane outage.
        let discovery_publisher = tokio::spawn(crate::discovery::run(
            std::path::PathBuf::from("/"),
            discovery_trigger,
            ingress_trigger.clone(),
            shutdown.clone(),
        ));
        // Renders this Node's Caddy configuration from the local Corrosion when
        // ingress is enabled, so routing survives a control-plane outage too.
        let ingress_renderer = tokio::spawn(crate::ingress::run(
            std::path::PathBuf::from("/"),
            ingress_trigger,
            shutdown.clone(),
        ));
        // Orders and renews ingress certificates on the issuer Node, also
        // while Coolify is unavailable.
        let certificate_issuer = tokio::spawn(crate::acme::run(
            std::path::PathBuf::from("/"),
            shutdown.clone(),
        ));

        loop {
            if *shutdown.borrow() {
                break;
            }

            let outcome = tokio::select! {
                _ = shutdown.changed() => break,
                outcome = self.request() => outcome,
            };

            let (status, retry_after) = match outcome {
                Ok(AssignmentOutcome::Disabled { retry_after }) => {
                    temporary_attempt = 0;
                    connection_attempt = 0;
                    let status = PollStatus::Disabled;
                    if last_status != Some(status) {
                        tracing::info!(
                            retry_after_seconds = retry_after.as_secs(),
                            "Sentinel control assignment is disabled"
                        );
                    }
                    (status, retry_after)
                }
                Ok(AssignmentOutcome::Enabled(assignment)) => {
                    temporary_attempt = 0;
                    let status = PollStatus::Enabled;
                    let connected_at = std::time::Instant::now();
                    let retry_after = match crate::connection::connect(
                        &assignment,
                        &self.sentinel_version,
                        self.control_tls.clone(),
                        shutdown.clone(),
                        command_executor.clone(),
                        read_executor.clone(),
                        workload_set.clone(),
                    )
                    .await
                    {
                        Ok(()) if connected_at.elapsed() >= MIN_STABLE_CONNECTION => {
                            connection_attempt = 0;
                            Duration::from_secs(1)
                        }
                        Ok(()) => {
                            let retry_after = retry_delay(
                                &AssignmentError::Temporary,
                                connection_attempt,
                                jitter_seed(),
                            );
                            if !*shutdown.borrow() {
                                tracing::warn!(
                                    retry_after_seconds = retry_after.as_secs(),
                                    "Sentinel Flux connection ended soon after it started; check the Node clock if this repeats"
                                );
                            }
                            connection_attempt = connection_attempt.saturating_add(1);
                            retry_after
                        }
                        Err(error) => {
                            let retry_after = retry_delay(
                                &AssignmentError::Temporary,
                                connection_attempt,
                                jitter_seed(),
                            );
                            tracing::warn!(%error, retry_after_seconds = retry_after.as_secs(), "Sentinel Flux connection failed");
                            connection_attempt = connection_attempt.saturating_add(1);
                            retry_after
                        }
                    };
                    (status, retry_after)
                }
                Err(error) => {
                    connection_attempt = 0;
                    let kind = error.kind();
                    let status = PollStatus::Error(kind);
                    let retry_after = retry_delay(&error, temporary_attempt, jitter_seed());
                    if last_status != Some(status) {
                        tracing::warn!(
                            error = %error,
                            retry_after_seconds = retry_after.as_secs(),
                            "Sentinel control assignment request failed"
                        );
                    }
                    if matches!(error, AssignmentError::Temporary) {
                        temporary_attempt = temporary_attempt.saturating_add(1);
                    } else {
                        temporary_attempt = 0;
                    }
                    (status, retry_after)
                }
            };
            last_status = Some(status);

            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(retry_after) => {}
            }
        }

        boot_restore.abort();
        converger.abort();
        runtime_events.abort();
        discovery_publisher.abort();
        ingress_renderer.abort();
        certificate_issuer.abort();
        tracing::info!("Sentinel control assignment polling stopped");
    }
}

impl fmt::Debug for AssignmentClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AssignmentClient")
            .field("assignment_url", &self.assignment_url)
            .field("token", &"[REDACTED]")
            .field("sentinel_version", &self.sentinel_version)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct AssignmentRequest<'a> {
    sentinel_version: &'a str,
    protocol_min: u32,
    protocol_max: u32,
    capabilities: Vec<&'static str>,
    /// Lets Coolify return an assignment for the bundle this Node has installed.
    trust_bundle_version: u64,
}

#[derive(Deserialize)]
struct AssignmentResponse {
    enabled: bool,
    server_id: Option<String>,
    flux_url: Option<String>,
    credential: Option<String>,
    credential_expires_at: Option<String>,
    protocol_min: Option<u32>,
    protocol_max: Option<u32>,
    heartbeat_interval_seconds: Option<u64>,
    trust_bundle_version: Option<u64>,
    retry_after_seconds: Option<u64>,
}

impl AssignmentResponse {
    fn validate(self) -> Result<AssignmentOutcome, AssignmentError> {
        if !self.enabled {
            let retry_after = self
                .retry_after_seconds
                .filter(|seconds| *seconds > 0)
                .ok_or(AssignmentError::InvalidResponse(
                    "disabled assignment has no positive retry delay",
                ))?;
            return Ok(AssignmentOutcome::Disabled {
                retry_after: Duration::from_secs(retry_after),
            });
        }

        let server_id = required(self.server_id, "server ID is missing")?;
        let credential = required(self.credential, "credential is missing")?;
        let flux_url = required(self.flux_url, "Flux URL is missing")?;
        let flux_url = parse_service_url(&flux_url)
            .map_err(|_| AssignmentError::InvalidResponse("Flux URL is invalid"))?;
        let expires_at = required(self.credential_expires_at, "credential expiry is missing")?;
        let credential_expires_at = OffsetDateTime::parse(&expires_at, &Rfc3339)
            .map_err(|_| AssignmentError::InvalidResponse("credential expiry is invalid"))?;
        let protocol_min = self.protocol_min.ok_or(AssignmentError::InvalidResponse(
            "protocol minimum is missing",
        ))?;
        let protocol_max = self.protocol_max.ok_or(AssignmentError::InvalidResponse(
            "protocol maximum is missing",
        ))?;
        if select_protocol(PROTOCOL_MIN, PROTOCOL_MAX, protocol_min, protocol_max).is_none() {
            return Err(AssignmentError::InvalidResponse(
                "protocol range is incompatible",
            ));
        }
        let heartbeat_seconds =
            self.heartbeat_interval_seconds
                .ok_or(AssignmentError::InvalidResponse(
                    "heartbeat interval is missing",
                ))?;
        if !(MIN_HEARTBEAT_SECONDS..=MAX_HEARTBEAT_SECONDS).contains(&heartbeat_seconds) {
            return Err(AssignmentError::InvalidResponse(
                "heartbeat interval is outside allowed limits",
            ));
        }
        let trust_bundle_version = self
            .trust_bundle_version
            .filter(|version| *version > 0)
            .ok_or(AssignmentError::InvalidResponse(
                "trust bundle version is missing or invalid",
            ))?;

        Ok(AssignmentOutcome::Enabled(Assignment {
            server_id,
            flux_url,
            credential,
            credential_expires_at,
            protocol_min,
            protocol_max,
            heartbeat_interval: Duration::from_secs(heartbeat_seconds),
            trust_bundle_version,
        }))
    }
}

fn required(value: Option<String>, message: &'static str) -> Result<String, AssignmentError> {
    value
        .filter(|value| !value.is_empty())
        .ok_or(AssignmentError::InvalidResponse(message))
}

fn assignment_url(endpoint: &str) -> Result<Url, AssignmentError> {
    let mut endpoint = parse_service_url(endpoint)
        .map_err(|_| AssignmentError::InvalidConfiguration("endpoint is invalid"))?;
    let base_path = endpoint.path().trim_end_matches('/');
    endpoint.set_path(&format!("{base_path}{ASSIGNMENT_PATH}"));
    Ok(endpoint)
}

fn parse_service_url(value: &str) -> Result<Url, ()> {
    let url = Url::parse(value).map_err(|_| ())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(());
    }
    Ok(url)
}
