//! One `podman events` watcher for each Sentinel process (decision 0038 of
//! Coolify). It wakes the converger when a workload container changes, and
//! sends `RuntimeChanged` on the open Flux connection when any container
//! changes. Events within 250 ms make one wake-up and one message at the end
//! of the burst. The pass of the converger each 15 s stays as the fallback
//! for a lost event.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sentinel_protocol::control::v1::{AgentMessage, RuntimeChanged, agent_message};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

pub(crate) const WATCHING: &str = "watching";
pub(crate) const UNAVAILABLE: &str = "unavailable";

const COALESCE: Duration = Duration::from_millis(250);
/// `podman events` that runs this long without an error counts as watching.
const STARTED_AFTER: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_secs(2);
/// The statuses of a workload container that wake the converger.
const CONVERGER_STATUSES: [&str; 7] = [
    "died",
    "exited",
    "stop",
    "start",
    "remove",
    "oom",
    "health_status",
];

static IS_WATCHING: AtomicBool = AtomicBool::new(false);
static EVENT_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static SUBSCRIBER: Mutex<Option<(u64, mpsc::Sender<AgentMessage>)>> = Mutex::new(None);
static SUBSCRIBER_GENERATION: AtomicU64 = AtomicU64::new(0);

/// `watching` or `unavailable`, for `system.info`.
pub(crate) fn status() -> &'static str {
    if IS_WATCHING.load(Ordering::Relaxed) {
        WATCHING
    } else {
        UNAVAILABLE
    }
}

/// Sends `RuntimeChanged` to this connection until the guard drops.
pub(crate) struct Subscription(u64);

pub(crate) fn subscribe(sender: mpsc::Sender<AgentMessage>) -> Subscription {
    let generation = SUBSCRIBER_GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    *SUBSCRIBER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((generation, sender));
    Subscription(generation)
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut current = SUBSCRIBER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current
            .as_ref()
            .is_some_and(|(generation, _)| *generation == self.0)
        {
            *current = None;
        }
    }
}

fn subscriber() -> Option<mpsc::Sender<AgentMessage>> {
    SUBSCRIBER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(|(_, sender)| sender.clone())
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
    let sequence = EVENT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    AgentMessage {
        message: Some(agent_message::Message::RuntimeChanged(RuntimeChanged {
            event_id: format!("runtime-{observed_at_unix_ms}-{sequence}"),
            observed_at_unix_ms,
        })),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relevance {
    /// Not a change, for example a health check with the same result.
    Ignored,
    /// A container changed: Flux gets `RuntimeChanged`.
    Runtime,
    /// A workload container changed: the converger wakes too.
    Workload,
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(default)]
    health_status: Option<String>,
    #[serde(rename = "Attributes", default)]
    attributes: HashMap<String, String>,
}

/// Keeps the last health status of each container, because Podman sends a
/// `health_status` event for each health check.
#[derive(Default)]
pub(crate) struct EventFilter {
    health: HashMap<String, String>,
}

impl EventFilter {
    pub(crate) fn classify(&mut self, line: &str) -> Relevance {
        let line = line.trim();
        if line.is_empty() {
            return Relevance::Ignored;
        }
        let Ok(event) = serde_json::from_str::<Event>(line) else {
            return Relevance::Runtime;
        };
        match event.status.as_str() {
            "health_status" => {
                let health = event.health_status.unwrap_or_default();
                if self.health.get(&event.id) == Some(&health) {
                    return Relevance::Ignored;
                }
                self.health.insert(event.id.clone(), health);
            }
            "remove" => {
                self.health.remove(&event.id);
            }
            _ => {}
        }
        if event.attributes.contains_key("coolify.workload")
            && CONVERGER_STATUSES.contains(&event.status.as_str())
        {
            Relevance::Workload
        } else {
            Relevance::Runtime
        }
    }
}

enum Ended {
    Shutdown,
    /// The watcher ran and then ended, for example after a Podman restart.
    Stopped,
    /// The watcher did not start.
    Failed(String),
}

pub(crate) async fn run(wake: Arc<Notify>, mut shutdown: watch::Receiver<bool>) {
    let mut filter = EventFilter::default();
    let mut reported: Option<String> = None;
    loop {
        match watch_once(&wake, &mut filter, &mut shutdown).await {
            Ended::Shutdown => return,
            Ended::Stopped => {
                tracing::info!("Podman events ended, Sentinel watches them again");
            }
            Ended::Failed(reason) => {
                IS_WATCHING.store(false, Ordering::Relaxed);
                if reported.as_deref() != Some(reason.as_str()) {
                    tracing::warn!(%reason, "Sentinel cannot watch Podman events; crash detection waits for the pass of each 15 s");
                    reported = Some(reason);
                }
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(RETRY) => {}
        }
        if IS_WATCHING.load(Ordering::Relaxed) {
            reported = None;
        }
    }
}

async fn watch_once(
    wake: &Notify,
    filter: &mut EventFilter,
    shutdown: &mut watch::Receiver<bool>,
) -> Ended {
    let mut child = match TokioCommand::new("podman")
        .args(podman_event_args())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return Ended::Failed(format!("podman events did not start: {error}")),
    };
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Ended::Failed("podman events has no output".into());
    };
    let last_error = Arc::new(Mutex::new(String::new()));
    let error_reader = {
        let last_error = last_error.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    *last_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        line.chars().take(500).collect();
                }
            }
        })
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut started = false;
    let started_timer = tokio::time::sleep(STARTED_AFTER);
    tokio::pin!(started_timer);
    let mut burst = Burst::default();
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ended::Shutdown,
            _ = &mut started_timer, if !started => {
                started = true;
                mark_watching();
            }
            _ = sleep_until(burst.deadline), if burst.deadline.is_some() => {
                burst.flush(wake).await;
            }
            line = lines.next_line() => match line {
                Ok(Some(line)) => {
                    if !started {
                        started = true;
                        mark_watching();
                    }
                    burst.add(filter.classify(&line));
                }
                Ok(None) | Err(_) => break,
            },
        }
    }
    burst.flush(wake).await;
    let _ = child.wait().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), error_reader).await;
    if started {
        return Ended::Stopped;
    }
    let error = last_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Ended::Failed(if error.is_empty() {
        "podman events ended at once".into()
    } else {
        error
    })
}

fn mark_watching() {
    if !IS_WATCHING.swap(true, Ordering::Relaxed) {
        tracing::info!("Sentinel watches Podman events");
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    }
}

/// The events of one coalescing window. The window opens at its first
/// event and is sent 250 ms later, so the last event of a burst is never
/// dropped.
#[derive(Default)]
struct Burst {
    deadline: Option<Instant>,
    runtime: bool,
    workload: bool,
}

impl Burst {
    fn add(&mut self, relevance: Relevance) {
        match relevance {
            Relevance::Ignored => return,
            Relevance::Runtime => self.runtime = true,
            Relevance::Workload => {
                self.runtime = true;
                self.workload = true;
            }
        }
        self.deadline
            .get_or_insert_with(|| Instant::now() + COALESCE);
    }

    async fn flush(&mut self, wake: &Notify) {
        let burst = std::mem::take(self);
        if burst.workload {
            wake.notify_one();
        }
        if burst.runtime
            && let Some(sender) = subscriber()
        {
            let _ = sender
                .send(runtime_changed_message(crate::volume_transfer::now_millis()))
                .await;
        }
    }
}
