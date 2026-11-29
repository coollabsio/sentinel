use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sentinel_protocol::control::v1::{
    Command, CommandResult, ControlMessage, ShutdownHint, control_message,
};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub connection_id: String,
    pub protocol_version: u32,
    pub capabilities: Vec<String>,
    pub connected_at_unix_ms: i64,
    pub last_heartbeat_unix_ms: i64,
}

struct Connection {
    info: ConnectionInfo,
    sender: mpsc::Sender<ControlMessage>,
}

#[derive(Clone, Default)]
pub struct ConnectionRegistry {
    connections: Arc<RwLock<HashMap<String, Connection>>>,
    pending: Arc<Mutex<HashMap<String, PendingCommand>>>,
    terminals: crate::terminal::TerminalSessions,
    transfers: crate::transfer::Transfers,
    /// The Unix time of the last revocation of each server. Credentials of the
    /// server issued at or before it are refused (see `revoke`).
    revocations: Arc<std::sync::Mutex<HashMap<String, i64>>>,
}

struct PendingCommand {
    server_id: String,
    /// The connection that got the command. Its result cannot come when that
    /// stream ends.
    connection_id: String,
    result: oneshot::Sender<CommandResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CommandDispatchError {
    #[error("server is not connected")]
    Offline,
    #[error("Sentinel does not support this command")]
    Unsupported,
    #[error("command could not be sent")]
    Send,
    #[error("connection command queue is full")]
    QueueFull,
    #[error("command timed out")]
    Timeout,
    #[error("a command with this ID is already running")]
    Duplicate,
    #[error("the connection closed before the result")]
    Disconnected,
}

impl ConnectionRegistry {
    pub async fn insert(
        &self,
        server_id: &str,
        connection_id: &str,
        sender: mpsc::Sender<ControlMessage>,
        protocol_version: u32,
        capabilities: Vec<String>,
    ) {
        let now = now_millis();
        let connection = Connection {
            info: ConnectionInfo {
                connection_id: connection_id.into(),
                protocol_version,
                capabilities,
                connected_at_unix_ms: now,
                last_heartbeat_unix_ms: now,
            },
            sender,
        };
        let old = self
            .connections
            .write()
            .await
            .insert(server_id.into(), connection);
        if let Some(old) = old {
            let _ = old.sender.try_send(ControlMessage {
                message: Some(control_message::Message::ShutdownHint(ShutdownHint {
                    reason: "replaced".into(),
                    reconnect_after_seconds: 0,
                })),
            });
        }
    }

    /// Records a heartbeat at Flux's own clock; the timestamp that Sentinel
    /// sends is not trusted for liveness.
    pub async fn heartbeat(&self, server_id: &str, connection_id: &str) -> bool {
        let mut connections = self.connections.write().await;
        let Some(connection) = connections.get_mut(server_id) else {
            return false;
        };
        if connection.info.connection_id != connection_id {
            return false;
        }
        connection.info.last_heartbeat_unix_ms = now_millis();
        true
    }

    /// Called when the stream of a connection ends, also after a newer
    /// connection replaced it. The commands sent on it get no result, so
    /// their callers stop waiting now instead of at the timeout.
    pub async fn remove(&self, server_id: &str, connection_id: &str) {
        {
            let mut connections = self.connections.write().await;
            if connections
                .get(server_id)
                .is_some_and(|connection| connection.info.connection_id == connection_id)
            {
                connections.remove(server_id);
            }
        }
        // Dropping the result sender ends the wait in `dispatch`.
        self.pending.lock().await.retain(|_, command| {
            command.server_id != server_id || command.connection_id != connection_id
        });
    }

    /// Refuses the credentials that Coolify issued to `server_id` until now and
    /// closes its connection. Coolify calls it when it rotates the Sentinel
    /// token or deletes the Node. A Sentinel with the current token gets a new
    /// credential from its next assignment. The entry is kept for the longest
    /// credential lifetime only; it is lost when Flux restarts.
    pub async fn revoke(&self, server_id: &str) {
        let now = now_millis() / 1_000;
        if let Ok(mut revocations) = self.revocations.lock() {
            revocations.retain(|_, revoked_at| *revoked_at > now - REVOCATION_TTL_SECONDS);
            revocations.insert(server_id.to_string(), now);
        }
        // A removed connection gets no commands, and its next heartbeat ends it.
        if let Some(connection) = self.connections.write().await.remove(server_id) {
            let _ = connection.sender.try_send(ControlMessage {
                message: Some(control_message::Message::ShutdownHint(ShutdownHint {
                    reason: "revoked".into(),
                    reconnect_after_seconds: 0,
                })),
            });
            self.pending
                .lock()
                .await
                .retain(|_, command| command.server_id != server_id);
        }
    }

    /// Whether `revoke` refused the credential of `server_id` issued at `issued_at`.
    pub fn is_revoked(&self, server_id: &str, issued_at: i64) -> bool {
        self.revocations.lock().map_or(true, |revocations| {
            revocations
                .get(server_id)
                .is_some_and(|revoked_at| issued_at <= *revoked_at)
        })
    }

    /// Asks every connected Sentinel to close its stream, so a graceful
    /// shutdown does not wait for long-lived streams.
    pub async fn shutdown_all(&self, reconnect_after_seconds: u32) {
        for connection in self.connections.read().await.values() {
            let _ = connection.sender.try_send(ControlMessage {
                message: Some(control_message::Message::ShutdownHint(ShutdownHint {
                    reason: "shutdown".into(),
                    reconnect_after_seconds,
                })),
            });
        }
    }

    pub async fn get(&self, server_id: &str) -> Option<ConnectionInfo> {
        self.connections
            .read()
            .await
            .get(server_id)
            .map(|connection| connection.info.clone())
    }

    pub async fn dispatch(
        &self,
        server_id: &str,
        command: Command,
        timeout: std::time::Duration,
    ) -> Result<CommandResult, CommandDispatchError> {
        let command_id = command.command_id.clone();
        let (result_sender, result_receiver) = oneshot::channel();
        // The connection lock is held until the command is pending, so a
        // stream that ends meanwhile also ends this wait.
        let connections = self.connections.read().await;
        let Some(connection) = connections.get(server_id) else {
            return Err(CommandDispatchError::Offline);
        };
        if !connection.info.capabilities.contains(&command.command_type) {
            return Err(CommandDispatchError::Unsupported);
        }
        {
            let mut pending = self.pending.lock().await;
            if pending.contains_key(&command_id) {
                return Err(CommandDispatchError::Duplicate);
            }
            pending.insert(
                command_id.clone(),
                PendingCommand {
                    server_id: server_id.into(),
                    connection_id: connection.info.connection_id.clone(),
                    result: result_sender,
                },
            );
        }
        let send_result = connection.sender.try_send(ControlMessage {
            message: Some(control_message::Message::Command(command)),
        });
        drop(connections);
        if let Err(error) = send_result {
            self.pending.lock().await.remove(&command_id);
            return Err(match error {
                mpsc::error::TrySendError::Full(_) => CommandDispatchError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => CommandDispatchError::Send,
            });
        }
        match tokio::time::timeout(timeout, result_receiver).await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(_)) => Err(CommandDispatchError::Disconnected),
            Err(_) => {
                self.pending.lock().await.remove(&command_id);
                Err(CommandDispatchError::Timeout)
            }
        }
    }

    pub fn terminals(&self) -> &crate::terminal::TerminalSessions {
        &self.terminals
    }

    /// The one-time file transfers of `Agent.Download` (decision 0034).
    pub fn transfers(&self) -> &crate::transfer::Transfers {
        &self.transfers
    }

    /// Sends a non-command message, such as a terminal frame, to the current
    /// connection of `server_id` when it accepted `capability`. Waits while
    /// the connection's queue is full.
    pub async fn send_message(
        &self,
        server_id: &str,
        capability: &str,
        message: ControlMessage,
    ) -> bool {
        let sender = {
            let connections = self.connections.read().await;
            match connections.get(server_id) {
                Some(connection)
                    if connection
                        .info
                        .capabilities
                        .iter()
                        .any(|accepted| accepted == capability) =>
                {
                    connection.sender.clone()
                }
                _ => return false,
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), sender.send(message))
            .await
            .is_ok_and(|sent| sent.is_ok())
    }

    pub async fn complete(&self, server_id: &str, result: CommandResult) -> bool {
        let mut pending = self.pending.lock().await;
        let matches = pending
            .get(&result.command_id)
            .is_some_and(|command| command.server_id == server_id);
        if !matches {
            return false;
        }
        let Some(command) = pending.remove(&result.command_id) else {
            return false;
        };
        command.result.send(result).is_ok()
    }
}

/// Longer than the longest credential lifetime of `CredentialVerifier` (15 minutes).
const REVOCATION_TTL_SECONDS: i64 = 16 * 60;

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
