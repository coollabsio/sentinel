use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::Stream;
use sentinel_protocol::control::v1::agent_message;
use sentinel_protocol::control::v1::agent_server::Agent;
use sentinel_protocol::control::v1::{
    AgentMessage, ControlMessage, DownloadChunk, DownloadRequest, EventAck, Welcome,
    control_message,
};
use sentinel_protocol::{
    CAPABILITY_DATABASE_IMPORT, CAPABILITY_VOLUME_IMPORT, CAPABILITY_WORKLOAD_RECONCILE,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::{
    ConnectedEvent, ConnectionRegistry, CredentialVerifier, EventReporter, WorkloadSetState,
    negotiate, now_millis,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// The size of a `DownloadChunk`.
const DOWNLOAD_CHUNK_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
pub struct AgentService {
    verifier: Arc<CredentialVerifier>,
    registry: ConnectionRegistry,
    reporter: EventReporter,
    transport: &'static str,
}

impl AgentService {
    pub fn new(
        verifier: CredentialVerifier,
        registry: ConnectionRegistry,
        reporter: EventReporter,
        transport: &'static str,
    ) -> Self {
        Self {
            verifier: Arc::new(verifier),
            registry,
            reporter,
            transport,
        }
    }

    pub fn into_server(self) -> sentinel_protocol::control::v1::agent_server::AgentServer<Self> {
        sentinel_protocol::control::v1::agent_server::AgentServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl Agent for AgentService {
    type StreamStream = Pin<Box<dyn Stream<Item = Result<ControlMessage, Status>> + Send>>;
    type DownloadStream = Pin<Box<dyn Stream<Item = Result<DownloadChunk, Status>> + Send>>;

    /// Serves a transfer one time to the Node that it names (decision 0034).
    /// A transfer of another Node is "not found", so a Node learns nothing
    /// about the transfers of other Nodes.
    async fn download(
        &self,
        request: Request<DownloadRequest>,
    ) -> Result<Response<Self::DownloadStream>, Status> {
        let credential = bearer_token(request.metadata())
            .ok_or_else(|| Status::unauthenticated("missing credential"))?;
        let claims = self
            .verifier
            .verify(credential)
            .ok()
            .filter(|claims| !self.registry.is_revoked(&claims.subject, claims.issued_at))
            .ok_or_else(|| Status::unauthenticated("invalid credential"))?;
        if !claims.capabilities.iter().any(|capability| {
            capability == CAPABILITY_DATABASE_IMPORT || capability == CAPABILITY_VOLUME_IMPORT
        }) {
            return Err(Status::permission_denied(
                "the credential does not grant downloads",
            ));
        }
        let transfer_id = request.into_inner().transfer_id;
        let transfer = self
            .registry
            .transfers()
            .take(&transfer_id, &claims.subject)
            .ok_or_else(|| Status::not_found("the transfer does not exist"))?;
        let file = std::fs::File::open(&transfer.path)
            .map_err(|_| Status::not_found("the transfer does not exist"))?;
        tracing::info!(%transfer_id, server_id = %claims.subject, "a file transfer started");
        let (sender, receiver) = mpsc::channel(4);
        tokio::task::spawn_blocking(move || {
            send_file(file, transfer.size_bytes, &sender);
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }

    async fn stream(
        &self,
        request: Request<tonic::Streaming<AgentMessage>>,
    ) -> Result<Response<Self::StreamStream>, Status> {
        let credential = bearer_token(request.metadata())
            .ok_or_else(|| Status::unauthenticated("missing credential"))?;
        let claims = self
            .verifier
            .verify(credential)
            .ok()
            .filter(|claims| !self.registry.is_revoked(&claims.subject, claims.issued_at))
            .ok_or_else(|| Status::unauthenticated("invalid credential"))?;
        let mut inbound = request.into_inner();
        let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, inbound.message())
            .await
            .map_err(|_| Status::deadline_exceeded("Hello timeout"))?
            .map_err(|_| Status::invalid_argument("invalid first message"))?
            .ok_or_else(|| Status::invalid_argument("Hello is required"))?;
        let Some(agent_message::Message::Hello(hello)) = first.message else {
            return Err(Status::invalid_argument("Hello must be the first message"));
        };
        let negotiated = negotiate(&claims, &hello).map_err(Status::failed_precondition)?;
        let connection_id = Uuid::new_v4().to_string();
        let heartbeat_interval = 30_u32;
        let (sender, receiver) = mpsc::channel(32);
        self.registry
            .insert(
                &hello.server_id,
                &connection_id,
                sender.clone(),
                negotiated.protocol_version,
                negotiated.capabilities.clone(),
            )
            .await;
        sender
            .send(ControlMessage {
                message: Some(control_message::Message::Welcome(Welcome {
                    connection_id: connection_id.clone(),
                    protocol_version: negotiated.protocol_version,
                    heartbeat_interval_seconds: heartbeat_interval,
                    accepted_capabilities: negotiated.capabilities.clone(),
                    server_time_unix_ms: now_millis(),
                })),
            })
            .await
            .map_err(|_| Status::unavailable("stream closed"))?;
        let reconciles = negotiated
            .capabilities
            .iter()
            .any(|capability| capability == CAPABILITY_WORKLOAD_RECONCILE);
        self.reporter
            .connected(
                ConnectedEvent {
                    server_id: &hello.server_id,
                    connection_id: &connection_id,
                    sentinel_version: &hello.sentinel_version,
                    protocol_version: negotiated.protocol_version,
                    trust_bundle_version: hello.trust_bundle_version,
                    transport: self.transport,
                    capabilities: &negotiated.capabilities,
                },
                reconciles.then_some(WorkloadSetState {
                    generation: hello.workload_generation,
                    set_hash: &hello.workload_set_hash,
                }),
            )
            .await;

        let registry = self.registry.clone();
        let reporter = self.reporter.clone();
        let server_id = hello.server_id;
        let task_connection_id = connection_id.clone();
        let event_sender = sender.clone();
        let credential_lifetime = Duration::from_secs(
            claims
                .expires_at
                .saturating_sub(now_millis() / 1_000)
                .max(0) as u64,
        );
        tokio::spawn(async move {
            let timeout = Duration::from_secs(u64::from(heartbeat_interval) * 3);
            let credential_expiry = tokio::time::sleep(credential_lifetime);
            tokio::pin!(credential_expiry);
            loop {
                let message = tokio::select! {
                    _ = &mut credential_expiry => break,
                    result = tokio::time::timeout(timeout, inbound.message()) => match result {
                        Ok(Ok(Some(message))) => message,
                        _ => break,
                    },
                };
                match message.message {
                    Some(agent_message::Message::Heartbeat(heartbeat))
                        if heartbeat.connection_id == task_connection_id =>
                    {
                        if !registry.heartbeat(&server_id, &task_connection_id).await {
                            break;
                        }
                        reporter
                            .heartbeat(
                                &server_id,
                                &task_connection_id,
                                now_millis(),
                                reconciles.then_some(WorkloadSetState {
                                    generation: heartbeat.workload_generation,
                                    set_hash: &heartbeat.workload_set_hash,
                                }),
                            )
                            .await;
                    }
                    Some(agent_message::Message::CommandAccepted(_)) => {}
                    Some(agent_message::Message::TerminalOutput(frame)) => {
                        registry.terminals().deliver(&server_id, frame);
                    }
                    Some(agent_message::Message::CommandResult(result)) => {
                        registry.complete(&server_id, result).await;
                    }
                    Some(agent_message::Message::RuntimeChanged(event)) => {
                        reporter
                            .runtime_changed(
                                &server_id,
                                &task_connection_id,
                                &event.event_id,
                                event.observed_at_unix_ms,
                            )
                            .await;
                        if event_sender
                            .send(ControlMessage {
                                message: Some(control_message::Message::EventAck(EventAck {
                                    event_id: event.event_id,
                                })),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Some(agent_message::Message::WorkloadStatus(status)) if reconciles => {
                        // Acknowledged only after Coolify stored it, so
                        // Sentinel sends it again after a failure.
                        if reporter
                            .workload_status(&server_id, &task_connection_id, &status)
                            .await
                            && event_sender
                                .send(ControlMessage {
                                    message: Some(control_message::Message::EventAck(EventAck {
                                        event_id: status.event_id,
                                    })),
                                })
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Some(agent_message::Message::WorkloadStatus(_)) => {}
                    // A message type that a newer Sentinel sends and this Flux
                    // does not know decodes as `None`; skip it instead of
                    // dropping the connection.
                    None => {}
                    Some(agent_message::Message::Hello(_))
                    | Some(agent_message::Message::Heartbeat(_)) => break,
                }
            }
            registry.remove(&server_id, &task_connection_id).await;
            reporter.disconnected(&server_id, &task_connection_id).await;
        });

        Ok(Response::new(Box::pin(
            ReceiverStream::new(receiver).map(Ok),
        )))
    }
}

/// Sends `size_bytes` of `file` in chunks. Stops when the receiver closes.
fn send_file(
    file: std::fs::File,
    size_bytes: u64,
    sender: &mpsc::Sender<Result<DownloadChunk, Status>>,
) {
    use std::io::Read;
    let mut file = file.take(size_bytes);
    loop {
        let mut data = vec![0; DOWNLOAD_CHUNK_BYTES];
        let read = match file.read(&mut data) {
            Ok(0) => return,
            Ok(read) => read,
            Err(_) => {
                let _ = sender.blocking_send(Err(Status::internal("the file could not be read")));
                return;
            }
        };
        data.truncate(read);
        if sender.blocking_send(Ok(DownloadChunk { data })).is_err() {
            return;
        }
    }
}

fn bearer_token(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    metadata
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

use tokio_stream::StreamExt;
