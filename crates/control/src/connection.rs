use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use config::ControlTlsConfig;
use sentinel_protocol::CAPABILITY_WORKLOAD_RECONCILE;
use sentinel_protocol::CAPABILITY_WORKLOAD_ROLLING_DEPLOY;
use sentinel_protocol::DATABASE_CAPABILITIES;
use sentinel_protocol::STACK_CAPABILITIES;
use sentinel_protocol::control::v1::agent_message;
use sentinel_protocol::control::v1::control_message;
use sentinel_protocol::control::v1::{
    AgentMessage, Command, CommandAccepted, Heartbeat, Hello, RuntimeChanged,
};
use sentinel_protocol::{
    BUILD_CAPABILITIES, CAPABILITY_CONTAINER_LIST, CAPABILITY_CONTAINER_LOGS, CAPABILITY_LOGS_READ,
    CAPABILITY_SYSTEM_INFO, CAPABILITY_SYSTEM_PING, CAPABILITY_TRUST_BUNDLE_UPDATE,
    CAPABILITY_WORKLOAD_DEPLOY, CAPABILITY_WORKLOAD_HEALTHCHECK, CAPABILITY_WORKLOAD_LIFECYCLE,
    CAPABILITY_WORKLOAD_RESOURCES, CAPABILITY_WORKLOAD_SECRETS, CAPABILITY_WORKLOAD_SECRETS_OWNER,
    CAPABILITY_WORKLOAD_TERMINAL, EXEC_CAPABILITIES, NETWORK_CAPABILITIES, VOLUME_CAPABILITIES,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};
use url::Url;

use crate::Assignment;
use crate::commands::CommandExecutor;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MESSAGE_LIMIT: usize = 16 * 1024 * 1024;
/// Commands received but not started yet. Each lane runs one at a time.
const COMMAND_QUEUE: usize = 64;

/// Commands that only read and that callers poll with a short timeout. They
/// run in their own lane, so a long command (a drain and stop, an image
/// pull, a backup) does not delay them. Inspections of the network stay in
/// the serial lane, because a reconcile changes what they read.
/// `workload.reconcile.v1` only stores the desired set, and the converger
/// applies it, so it also runs in this lane.
const READ_ONLY_COMMANDS: [&str; 6] = [
    CAPABILITY_SYSTEM_PING,
    CAPABILITY_SYSTEM_INFO,
    CAPABILITY_CONTAINER_LIST,
    CAPABILITY_CONTAINER_LOGS,
    CAPABILITY_LOGS_READ,
    CAPABILITY_WORKLOAD_RECONCILE,
];
/// Statuses that Flux did not acknowledge are sent again after this time.
const STATUS_RESEND_INTERVAL: Duration = Duration::from_secs(10);

pub(crate) fn is_read_only(command_type: &str) -> bool {
    READ_ONLY_COMMANDS.contains(&command_type)
}
static RUNTIME_EVENT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct RuntimeWatcherGuard(watch::Sender<bool>);

/// The channel and the credential of the current Flux connection. A database
/// import downloads its file with `Agent.Download` on it (decision 0034).
#[derive(Clone)]
pub(crate) struct FluxLink {
    pub(crate) channel: tonic::transport::Channel,
    pub(crate) credential: String,
}

static FLUX_LINK: std::sync::Mutex<Option<(u64, FluxLink)>> = std::sync::Mutex::new(None);
static FLUX_LINK_GENERATION: AtomicU64 = AtomicU64::new(0);

/// The current Flux connection, if Sentinel is connected.
pub(crate) fn current_flux_link() -> Option<FluxLink> {
    FLUX_LINK
        .lock()
        .ok()?
        .as_ref()
        .map(|(_, link)| link.clone())
}

/// Clears the link of its connection when the connection ends.
struct FluxLinkGuard(u64);

impl FluxLinkGuard {
    fn set(link: FluxLink) -> Self {
        let generation = FLUX_LINK_GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut current) = FLUX_LINK.lock() {
            *current = Some((generation, link));
        }
        Self(generation)
    }
}

impl Drop for FluxLinkGuard {
    fn drop(&mut self) {
        if let Ok(mut current) = FLUX_LINK.lock()
            && current
                .as_ref()
                .is_some_and(|(generation, _)| *generation == self.0)
        {
            *current = None;
        }
    }
}

impl Drop for RuntimeWatcherGuard {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FluxTransport {
    Plaintext,
    Tls,
}

impl FluxTransport {
    pub fn from_url(url: &Url, allow_plaintext: bool) -> Result<Self, FluxConnectionError> {
        match url.scheme() {
            "http" if allow_plaintext => Ok(Self::Plaintext),
            "http" => Err(FluxConnectionError::PlaintextRejected),
            "https" => Ok(Self::Tls),
            _ => Err(FluxConnectionError::InvalidEndpoint),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FluxConnectionError {
    #[error("invalid Flux endpoint")]
    InvalidEndpoint,
    #[error("invalid Flux credential")]
    InvalidCredential,
    #[error("Flux connection failed")]
    Connection,
    #[error("Flux handshake failed")]
    Handshake,
    #[error("Flux CA bundle is missing")]
    MissingCa,
    #[error("Flux CA bundle is invalid")]
    InvalidCa,
    #[error("Flux trust bundle version does not match the assignment")]
    TrustBundleVersionMismatch,
    #[error("plaintext Flux connections are disabled")]
    PlaintextRejected,
}

pub async fn connect(
    assignment: &Assignment,
    sentinel_version: &str,
    control_tls: ControlTlsConfig,
    mut shutdown: watch::Receiver<bool>,
    command_executor: Arc<tokio::sync::Mutex<CommandExecutor>>,
    read_executor: Arc<tokio::sync::Mutex<CommandExecutor>>,
    workload_set: crate::workload_set::WorkloadSet,
) -> Result<(), FluxConnectionError> {
    // The installed version can change at runtime through trust.bundle.update.v1.
    let trust_bundle_version = crate::trust::installed_version(&control_tls);
    if assignment.trust_bundle_version() != trust_bundle_version {
        return Err(FluxConnectionError::TrustBundleVersionMismatch);
    }
    let transport = FluxTransport::from_url(assignment.flux_url(), control_tls.allow_plaintext)?;
    let channel = tokio::select! {
        _ = shutdown.changed() => return Ok(()),
        result = connect_endpoint(assignment.flux_url(), &control_tls) => result?,
    };
    let link_channel = channel.clone();
    let mut client = sentinel_protocol::control::v1::agent_client::AgentClient::new(channel)
        .max_decoding_message_size(MESSAGE_LIMIT)
        .max_encoding_message_size(MESSAGE_LIMIT);
    let (sender, receiver) = mpsc::channel(32);
    // Coolify confirms the stored generation again on each connection.
    workload_set.connection_changed();
    let (workload_generation, workload_set_hash) = workload_set.reported_state();
    sender
        .send(AgentMessage {
            message: Some(agent_message::Message::Hello(Hello {
                server_id: assignment.server_id().into(),
                sentinel_version: sentinel_version.into(),
                protocol_min: assignment.protocol_min(),
                protocol_max: assignment.protocol_max(),
                capabilities: vec![
                    CAPABILITY_SYSTEM_PING.into(),
                    CAPABILITY_SYSTEM_INFO.into(),
                    CAPABILITY_CONTAINER_LIST.into(),
                    CAPABILITY_WORKLOAD_DEPLOY.into(),
                    CAPABILITY_WORKLOAD_RESOURCES.into(),
                    CAPABILITY_WORKLOAD_LIFECYCLE.into(),
                    CAPABILITY_WORKLOAD_HEALTHCHECK.into(),
                    CAPABILITY_WORKLOAD_SECRETS.into(),
                    CAPABILITY_WORKLOAD_SECRETS_OWNER.into(),
                    CAPABILITY_WORKLOAD_ROLLING_DEPLOY.into(),
                    CAPABILITY_LOGS_READ.into(),
                    CAPABILITY_CONTAINER_LOGS.into(),
                    CAPABILITY_TRUST_BUNDLE_UPDATE.into(),
                    CAPABILITY_WORKLOAD_RECONCILE.into(),
                ]
                .into_iter()
                .chain(NETWORK_CAPABILITIES.map(str::to_string))
                .chain(BUILD_CAPABILITIES.map(str::to_string))
                .chain(VOLUME_CAPABILITIES.map(str::to_string))
                .chain(DATABASE_CAPABILITIES.map(str::to_string))
                .chain(STACK_CAPABILITIES.map(str::to_string))
                .chain(EXEC_CAPABILITIES.map(str::to_string))
                .collect(),
                boot_id: boot_id(),
                trust_bundle_version,
                workload_generation,
                workload_set_hash,
            })),
        })
        .await
        .map_err(|_| FluxConnectionError::Connection)?;
    let mut request = Request::new(ReceiverStream::new(receiver));
    let authorization = MetadataValue::try_from(format!("Bearer {}", assignment.credential()))
        .map_err(|_| FluxConnectionError::InvalidCredential)?;
    request
        .metadata_mut()
        .insert("authorization", authorization);
    let mut inbound = tokio::select! {
        _ = shutdown.changed() => return Ok(()),
        result = client.stream(request) => result.map_err(|_| FluxConnectionError::Handshake)?.into_inner(),
    };
    let welcome = tokio::select! {
        _ = shutdown.changed() => return Ok(()),
        result = tokio::time::timeout(CONNECT_TIMEOUT, inbound.message()) => result.map_err(|_| FluxConnectionError::Handshake)?.map_err(|_| FluxConnectionError::Handshake)?.ok_or(FluxConnectionError::Handshake)?,
    };
    let Some(control_message::Message::Welcome(welcome)) = welcome.message else {
        return Err(FluxConnectionError::Handshake);
    };
    if welcome.protocol_version < assignment.protocol_min()
        || welcome.protocol_version > assignment.protocol_max()
        || welcome.connection_id.is_empty()
    {
        return Err(FluxConnectionError::Handshake);
    }
    tracing::info!(connection_id = %welcome.connection_id, protocol_version = welcome.protocol_version, transport = ?transport, "Sentinel connected to Flux");
    let _flux_link = FluxLinkGuard::set(FluxLink {
        channel: link_channel,
        credential: assignment.credential().to_string(),
    });
    let interval =
        Duration::from_secs(u64::from(welcome.heartbeat_interval_seconds).clamp(10, 120));
    let mut ticker = tokio::time::interval(interval);
    let refresh_after = credential_refresh_delay(
        assignment.credential_expires_at(),
        time::OffsetDateTime::now_utc(),
    );
    let refresh = tokio::time::sleep(refresh_after);
    tokio::pin!(refresh);
    let accepted_capabilities = welcome.accepted_capabilities.clone();
    let capability_accepted = |required: &str| {
        accepted_capabilities
            .iter()
            .any(|capability| capability == required)
    };
    let terminal_outbound = capability_accepted(CAPABILITY_WORKLOAD_TERMINAL)
        .then(|| crate::terminal::attach(sender.clone()));
    let (runtime_shutdown, runtime_shutdown_receiver) = watch::channel(false);
    let _runtime_watcher = RuntimeWatcherGuard(runtime_shutdown);
    tokio::spawn(watch_runtime_changes(
        sender.clone(),
        runtime_shutdown_receiver,
    ));
    // Commands run on a blocking thread, in arrival order, so this loop keeps
    // sending heartbeats while a long command (an image pull, a network
    // reconcile) runs. Flux drops a connection that stays silent. Read-only
    // commands have a second lane with their own executor.
    let (command_sender, command_receiver) = mpsc::channel(COMMAND_QUEUE);
    tokio::spawn(run_commands(
        command_receiver,
        command_executor,
        sender.clone(),
    ));
    let (read_sender, read_receiver) = mpsc::channel(COMMAND_QUEUE);
    tokio::spawn(run_commands(read_receiver, read_executor, sender.clone()));
    if capability_accepted(CAPABILITY_WORKLOAD_RECONCILE) {
        tokio::spawn(send_workload_statuses(workload_set.clone(), sender.clone()));
    }
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            _ = &mut refresh => {
                tracing::info!("Sentinel is refreshing its Flux credential");
                return Ok(());
            }
            _ = ticker.tick() => {
                let (workload_generation, workload_set_hash) = workload_set.reported_state();
                sender
                    .send(AgentMessage {
                        message: Some(agent_message::Message::Heartbeat(Heartbeat {
                            connection_id: welcome.connection_id.clone(),
                            sent_at_unix_ms: now_millis(),
                            workload_generation,
                            workload_set_hash,
                        })),
                    })
                    .await
                    .map_err(|_| FluxConnectionError::Connection)?;
            }
            message = inbound.message() => match message {
                Ok(Some(message)) => {
                    match message.message {
                        Some(control_message::Message::ShutdownHint(_)) => return Ok(()),
                        Some(control_message::Message::EventAck(ack)) => {
                            workload_set.acknowledge(&ack.event_id);
                        }
                        Some(control_message::Message::TerminalInput(frame)) if terminal_outbound.is_some() => {
                            crate::terminal::input(frame);
                        }
                        Some(control_message::Message::Command(command)) => {
                            let command_capability_accepted = capability_accepted(&command.command_type);
                            let lane = if is_read_only(&command.command_type) { &read_sender } else { &command_sender };
                            lane.send((command, command_capability_accepted)).await.map_err(|_| FluxConnectionError::Connection)?;
                        }
                        _ => {}
                    }
                }
                _ => return Err(FluxConnectionError::Connection),
            }
        }
    }
}

/// Executes the commands of one lane of a connection in order and sends their results.
/// It stops when the connection closes; a command that already started still
/// finishes and is journaled, so a redelivery returns its stored result.
pub(crate) async fn run_commands(
    mut commands: mpsc::Receiver<(Command, bool)>,
    command_executor: Arc<tokio::sync::Mutex<CommandExecutor>>,
    sender: mpsc::Sender<AgentMessage>,
) {
    while let Some((command, capability_accepted)) = commands.recv().await {
        let command_id = command.command_id.clone();
        let executor = command_executor.clone().lock_owned().await;
        let execution = match tokio::task::spawn_blocking(move || {
            let mut executor = executor;
            executor.execute(command, capability_accepted)
        })
        .await
        {
            Ok(execution) => execution,
            Err(_) => {
                tracing::warn!(%command_id, "the command execution task failed");
                continue;
            }
        };
        if execution.accepted
            && sender
                .send(AgentMessage {
                    message: Some(agent_message::Message::CommandAccepted(CommandAccepted {
                        command_id,
                        accepted_at_unix_ms: now_millis(),
                    })),
                })
                .await
                .is_err()
        {
            return;
        }
        if sender
            .send(AgentMessage {
                message: Some(agent_message::Message::CommandResult(execution.result)),
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

/// Sends the workload statuses that Flux did not acknowledge, at once after
/// a change and again until Flux acknowledges them. It stops when the
/// connection closes.
async fn send_workload_statuses(
    workload_set: crate::workload_set::WorkloadSet,
    sender: mpsc::Sender<AgentMessage>,
) {
    let changed = workload_set.status_changed();
    loop {
        for status in workload_set.unreported() {
            if sender
                .send(AgentMessage {
                    message: Some(agent_message::Message::WorkloadStatus(status)),
                })
                .await
                .is_err()
            {
                return;
            }
        }
        tokio::select! {
            _ = changed.notified() => {}
            _ = tokio::time::sleep(STATUS_RESEND_INTERVAL) => {}
        }
        if sender.is_closed() {
            return;
        }
    }
}

pub(crate) fn credential_refresh_delay(
    expires_at: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Duration {
    std::time::Duration::try_from(expires_at - time::Duration::seconds(60) - now)
        .unwrap_or(Duration::from_secs(1))
        .max(Duration::from_secs(1))
}

async fn watch_runtime_changes(
    sender: mpsc::Sender<AgentMessage>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let mut child = match TokioCommand::new("podman")
            .args(podman_event_args())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                tracing::warn!(%error, "Sentinel could not watch Podman events");
                if wait_for_runtime_retry(&mut shutdown).await {
                    return;
                }
                continue;
            }
        };
        let Some(stdout) = child.stdout.take() else {
            if wait_for_runtime_retry(&mut shutdown).await {
                return;
            }
            continue;
        };
        let mut lines = BufReader::new(stdout).lines();
        let mut last_sent = tokio::time::Instant::now() - Duration::from_secs(1);
        loop {
            let line = tokio::select! {
                _ = shutdown.changed() => return,
                line = lines.next_line() => line,
            };
            match line {
                Ok(Some(line)) if !line.trim().is_empty() => {
                    if last_sent.elapsed() < Duration::from_millis(250) {
                        continue;
                    }
                    last_sent = tokio::time::Instant::now();
                    let observed_at_unix_ms = now_millis();
                    if sender
                        .send(runtime_changed_message(observed_at_unix_ms))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        if wait_for_runtime_retry(&mut shutdown).await {
            return;
        }
    }
}

pub(crate) fn podman_event_args() -> [&'static str; 5] {
    [
        "events",
        "--filter",
        "type=container",
        "--format",
        "{{json .}}",
    ]
}

pub(crate) fn runtime_changed_message(observed_at_unix_ms: i64) -> AgentMessage {
    let sequence = RUNTIME_EVENT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    AgentMessage {
        message: Some(agent_message::Message::RuntimeChanged(RuntimeChanged {
            event_id: format!("runtime-{observed_at_unix_ms}-{sequence}"),
            observed_at_unix_ms,
        })),
    }
}

async fn wait_for_runtime_retry(shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = shutdown.changed() => true,
        _ = tokio::time::sleep(Duration::from_secs(2)) => false,
    }
}

pub(crate) async fn connect_endpoint(
    url: &Url,
    control_tls: &ControlTlsConfig,
) -> Result<tonic::transport::Channel, FluxConnectionError> {
    install_crypto_provider();
    let transport = FluxTransport::from_url(url, control_tls.allow_plaintext)?;
    let mut endpoint = Endpoint::from_shared(url.to_string())
        .map_err(|_| FluxConnectionError::InvalidEndpoint)?
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(CONNECT_TIMEOUT);
    if transport == FluxTransport::Tls {
        // Read on every connection so an installed trust bundle update applies
        // to the next connection without restarting Sentinel.
        let ca = std::fs::read(&control_tls.ca_path).map_err(|_| FluxConnectionError::MissingCa)?;
        if ca.is_empty() {
            return Err(FluxConnectionError::MissingCa);
        }
        let certificates = rustls_pemfile::certs(&mut std::io::BufReader::new(ca.as_slice()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| FluxConnectionError::InvalidCa)?;
        if certificates.is_empty() {
            return Err(FluxConnectionError::InvalidCa);
        }
        for certificate in certificates {
            let (remaining, _) = x509_parser::parse_x509_certificate(certificate.as_ref())
                .map_err(|_| FluxConnectionError::InvalidCa)?;
            if !remaining.is_empty() {
                return Err(FluxConnectionError::InvalidCa);
            }
        }
        let domain_name = url
            .host_str()
            .map(|host| host.trim_matches(['[', ']']))
            .ok_or(FluxConnectionError::InvalidEndpoint)?;
        endpoint = endpoint
            .tls_config(
                ClientTlsConfig::new()
                    .domain_name(domain_name)
                    .ca_certificate(Certificate::from_pem(ca)),
            )
            .map_err(|_| FluxConnectionError::InvalidCa)?;
    }
    endpoint
        .connect()
        .await
        .map_err(|_| FluxConnectionError::Connection)
}

pub(crate) fn install_crypto_provider() {
    static CRYPTO_PROVIDER: OnceLock<()> = OnceLock::new();
    CRYPTO_PROVIDER.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
