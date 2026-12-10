//! Volume backups to S3 and restores from S3 (decision 0009).
//!
//! `volume.backup.v1` reads a volume with `tar`, compresses the stream with
//! `zstd`, and uploads it as an S3 multipart upload. Coolify creates the
//! upload, gives presigned UploadPart URLs, and completes the upload with the
//! ETags that Sentinel reports. The Node never gets an S3 key.
//!
//! `volume.restore.v1` downloads an archive from a presigned GetObject URL into
//! a volume and checks its SHA-256 (`download`), and exchanges the data of two
//! volumes (`switch`), so a workload gets the restored data under the name of
//! its volume.
//!
//! `volume.import.v1` (decision 0041) unpacks a `tar` stream of a v4 volume
//! into an empty volume, from a Flux transfer or a presigned URL, compressed
//! with gzip, zstd, or not at all.
//!
//! The requests hold presigned URLs, so they are never journaled, state is in
//! memory only, and no error contains a URL.
//!
//! Database dumps (decision 0010) use the same upload and download with
//! another source and sink, see `database_dump`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use sentinel_protocol::control::v1::{
    VolumeBackupPart, VolumeBackupPartUrl, VolumeBackupRequest, VolumeBackupResult,
    VolumeRestoreRequest, VolumeRestoreResult,
};
use sha2::{Digest, Sha256};

use crate::commands::valid_container_name;
use crate::database_dump::{Compression, Source};
use crate::network::output_with_timeout;
use crate::volume_transfer::used_bytes;
use crate::volumes::{containers_using, ensure_volumes, mountpoint, valid_volume_name};

const MIB: u64 = 1024 * 1024;
/// S3 needs at least 5 MiB for every part but the last.
pub(crate) const PART_SIZE_MIN: u64 = 16 * MIB;
pub(crate) const PART_SIZE_MAX: u64 = 5 * 1024 * MIB;
/// The S3 limit.
const MAX_PARTS: u32 = 10_000;
/// The part size makes the used size fit in this many parts. The rest of the
/// S3 limit is for a volume that grows during the backup.
const PLANNED_PARTS: u64 = 8_000;
const MAX_URLS_PER_REQUEST: usize = 1_000;
const URL_MAX_CHARS: usize = 8_192;
/// A backup fails when Coolify sends no URL for the next part in this time,
/// for example after Coolify stopped polling.
const URL_WAIT: Duration = Duration::from_secs(10 * 60);
const PART_ATTEMPTS: u32 = 3;
const PART_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const READ_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PODMAN_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// A finished backup or restore stays readable this long.
const RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_ENTRIES: usize = 64;
const ERROR_MAX_CHARS: usize = 2_000;
/// The same flags for both directions, so a restore keeps owners, modes, and
/// extended attributes.
const TAR_FLAGS: [&str; 3] = ["--numeric-owner", "--xattrs", "--xattrs-include=*"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Running,
    Succeeded,
    Failed,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

pub(crate) fn valid_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

pub(crate) fn valid_url(value: &str) -> bool {
    value.len() <= URL_MAX_CHARS
        && (value.starts_with("https://") || value.starts_with("http://"))
        && !value.chars().any(char::is_control)
}

pub(crate) fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}

pub(crate) fn truncate(message: &str) -> String {
    message.chars().take(ERROR_MAX_CHARS).collect()
}

/// A reqwest error without the URL, which holds the presigned signature.
pub(crate) fn http_error(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    if message.contains("X-Amz-") {
        return "The request to the S3 storage failed.".into();
    }
    truncate(&message)
}

/// The `<Code>` of an S3 error response. The rest of the body can repeat the
/// signature of the URL.
fn s3_error_code(body: &str) -> Option<&str> {
    let start = body.find("<Code>")? + "<Code>".len();
    let end = start + body[start..].find("</Code>")?;
    let code = &body[start..end];
    (code.len() <= 64
        && code
            .chars()
            .all(|character| character.is_ascii_alphanumeric()))
    .then_some(code)
}

pub(crate) async fn rejected(response: reqwest::Response, what: &str) -> String {
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    match s3_error_code(&body) {
        Some(code) => format!("The S3 storage rejected {what} with HTTP {status} ({code})."),
        None => format!("The S3 storage rejected {what} with HTTP {status}."),
    }
}

pub(crate) fn http_client() -> Result<(tokio::runtime::Runtime, reqwest::Client), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "The HTTP runtime could not be started.".to_string())?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        .map_err(|_| "The HTTP client could not be created.".to_string())?;
    Ok((runtime, client))
}

pub(crate) fn spawn(command: &mut Command, program: &str) -> Result<Child, String> {
    command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("{program} is not installed on this Node.")
        } else {
            format!("{program} could not be started.")
        }
    })
}

/// Reads stderr in the background, so a full pipe never blocks the process.
pub(crate) fn drain(stderr: Option<ChildStderr>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut output = Vec::new();
        if let Some(mut stderr) = stderr {
            let _ = stderr.read_to_end(&mut output);
        }
        let text = String::from_utf8_lossy(&output).trim().to_string();
        let characters = text.chars().count();
        text.chars()
            .skip(characters.saturating_sub(ERROR_MAX_CHARS))
            .collect()
    })
}

pub(crate) fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Removes everything inside `path`, but not `path` itself.
fn empty_directory(path: &Path) -> Result<(), String> {
    let entries =
        std::fs::read_dir(path).map_err(|_| "The volume directory is not readable.".to_string())?;
    for entry in entries.flatten() {
        let entry_path = entry.path();
        let directory = entry
            .file_type()
            .is_ok_and(|file_type| file_type.is_dir() && !file_type.is_symlink());
        let removed = if directory {
            std::fs::remove_dir_all(&entry_path)
        } else {
            std::fs::remove_file(&entry_path)
        };
        removed.map_err(|_| "The volume could not be emptied.".to_string())?;
    }
    Ok(())
}

fn prune<T>(entries: &mut BTreeMap<String, T>, finished: impl Fn(&T) -> Option<Instant>) {
    entries.retain(|_, entry| finished(entry).is_none_or(|at| at.elapsed() < RETENTION));
    while entries.len() > MAX_ENTRIES {
        let oldest = entries
            .iter()
            .filter_map(|(key, entry)| finished(entry).map(|at| (at, key.clone())))
            .min_by_key(|(at, _)| *at)
            .map(|(_, key)| key);
        match oldest {
            Some(key) => {
                entries.remove(&key);
            }
            None => break,
        }
    }
}

// ---------------------------------------------------------------------------
// volume.backup.v1

pub(crate) struct Backup {
    /// What the backup reads; a repeated ID must name the same source.
    identity: String,
    state: State,
    used_bytes: u64,
    part_size: u64,
    next_part: u32,
    urls: BTreeMap<u32, String>,
    parts: Vec<VolumeBackupPart>,
    bytes_done: u64,
    archive_bytes: u64,
    sha256: String,
    error: String,
    abort: bool,
    finished_at: Option<Instant>,
}

pub(crate) type SharedBackup = Arc<(Mutex<Backup>, Condvar)>;
/// Runs the backup in the background and returns the size and the SHA-256
/// of the archive.
pub(crate) type BackupRunner =
    Box<dyn FnOnce(&SharedBackup) -> Result<(u64, String), String> + Send>;

static BACKUPS: Mutex<BTreeMap<String, SharedBackup>> = Mutex::new(BTreeMap::new());

pub(crate) fn validate_backup(request: &VolumeBackupRequest) -> Result<(), String> {
    if !valid_id(&request.backup_id) {
        return Err("The backup ID is invalid.".into());
    }
    if !valid_volume_name(&request.volume_name) {
        return Err("The volume name is invalid.".into());
    }
    if !request.stop_container.is_empty()
        && (!valid_container_name(&request.stop_container)
            || !(1..=600).contains(&request.stop_timeout_seconds))
    {
        return Err("The container to stop is invalid.".into());
    }
    if !valid_part_urls(&request.part_urls) {
        return Err("A part URL is invalid.".into());
    }
    Ok(())
}

pub(crate) fn valid_part_urls(part_urls: &[VolumeBackupPartUrl]) -> bool {
    part_urls.len() <= MAX_URLS_PER_REQUEST
        && part_urls
            .iter()
            .all(|part| (1..=MAX_PARTS).contains(&part.part_number) && valid_url(&part.url))
}

fn add_urls(backup: &mut Backup, part_urls: &[VolumeBackupPartUrl]) {
    for part in part_urls {
        // Parts that are uploaded need no URL any more.
        if part.part_number >= backup.next_part.max(1) {
            backup.urls.insert(part.part_number, part.url.clone());
        }
    }
}

fn backup_snapshot(backup: &Backup) -> VolumeBackupResult {
    VolumeBackupResult {
        state: backup.state.as_str().into(),
        used_bytes: backup.used_bytes,
        part_size_bytes: backup.part_size,
        next_part_number: if backup.state == State::Running {
            backup.next_part
        } else {
            0
        },
        parts: backup.parts.clone(),
        bytes_done: backup.bytes_done,
        archive_bytes: backup.archive_bytes,
        sha256: backup.sha256.clone(),
        error: backup.error.clone(),
    }
}

/// The part size for a volume: the used size in [`PLANNED_PARTS`] parts,
/// rounded up to a MiB, within the S3 limits.
fn part_size(used_bytes: u64) -> u64 {
    used_bytes
        .div_ceil(PLANNED_PARTS)
        .div_ceil(MIB)
        .saturating_mul(MIB)
        .clamp(PART_SIZE_MIN, PART_SIZE_MAX)
}

pub(crate) fn backup(
    podman: &Path,
    request: &VolumeBackupRequest,
) -> Result<VolumeBackupResult, String> {
    validate_backup(request)?;
    let podman = podman.to_path_buf();
    let volume_name = request.volume_name.clone();
    let container = request.stop_container.clone();
    let stop_timeout = request.stop_timeout_seconds;
    start_or_poll_backup(
        &request.backup_id,
        format!("volume {volume_name} {container}"),
        &request.part_urls,
        request.abort,
        move || {
            let mount = PathBuf::from(mountpoint(&podman, &volume_name)?);
            Ok(Box::new(move |shared: &SharedBackup| {
                run_backup(&podman, &mount, &container, stop_timeout, shared)
            }))
        },
    )
}

/// Adds part URLs to the backup `backup_id` and returns its state. The first
/// call runs `prepare`, which fails the call or returns the runner that the
/// backup thread runs.
pub(crate) fn start_or_poll_backup(
    backup_id: &str,
    identity: String,
    part_urls: &[VolumeBackupPartUrl],
    abort: bool,
    prepare: impl FnOnce() -> Result<BackupRunner, String>,
) -> Result<VolumeBackupResult, String> {
    let existing = BACKUPS
        .lock()
        .map_err(|_| "The backup state is unavailable.")?
        .get(backup_id)
        .cloned();
    if let Some(shared) = existing {
        let (lock, signal) = &*shared;
        let mut backup = lock
            .lock()
            .map_err(|_| "The backup state is unavailable.")?;
        if backup.identity != identity {
            return Err("The backup ID is already used for another backup.".into());
        }
        add_urls(&mut backup, part_urls);
        if abort && backup.state == State::Running {
            backup.abort = true;
        }
        signal.notify_all();
        return Ok(backup_snapshot(&backup));
    }
    if abort {
        return Ok(VolumeBackupResult {
            state: State::Failed.as_str().into(),
            error: "The backup is not running.".into(),
            ..Default::default()
        });
    }

    let runner = prepare()?;
    let mut backup = Backup {
        identity,
        state: State::Running,
        used_bytes: 0,
        part_size: 0,
        next_part: 1,
        urls: BTreeMap::new(),
        parts: Vec::new(),
        bytes_done: 0,
        archive_bytes: 0,
        sha256: String::new(),
        error: String::new(),
        abort: false,
        finished_at: None,
    };
    add_urls(&mut backup, part_urls);
    let snapshot = backup_snapshot(&backup);
    let shared: SharedBackup = Arc::new((Mutex::new(backup), Condvar::new()));
    {
        let mut backups = BACKUPS
            .lock()
            .map_err(|_| "The backup state is unavailable.")?;
        prune(&mut backups, |shared| {
            shared.0.lock().ok().and_then(|backup| backup.finished_at)
        });
        backups.insert(backup_id.to_string(), shared.clone());
    }
    let backup_id = backup_id.to_string();
    std::thread::spawn(move || {
        let outcome = runner(&shared);
        let (lock, signal) = &*shared;
        if let Ok(mut backup) = lock.lock() {
            match outcome {
                Ok((archive_bytes, sha256)) => {
                    backup.state = State::Succeeded;
                    backup.archive_bytes = archive_bytes;
                    backup.sha256 = sha256;
                }
                Err(error) => {
                    backup.state = State::Failed;
                    backup.error = truncate(&error);
                    tracing::warn!(backup_id, error = %backup.error, "a backup failed");
                }
            }
            backup.urls.clear();
            backup.finished_at = Some(Instant::now());
        }
        signal.notify_all();
    });
    Ok(snapshot)
}

fn run_backup(
    podman: &Path,
    mount: &Path,
    container: &str,
    stop_timeout: u32,
    shared: &SharedBackup,
) -> Result<(u64, String), String> {
    let used = used_bytes(mount);
    let size = part_size(used);
    if let Ok(mut backup) = shared.0.lock() {
        backup.used_bytes = used;
        backup.part_size = size;
    }
    // The converger of the desired set must not start the container while
    // the backup reads its volume.
    let _hold = (!container.is_empty()).then(|| crate::convergence::hold(container));
    let stopped = if container.is_empty() {
        Ok(false)
    } else {
        stop_if_running(podman, container, stop_timeout)
    };
    let mut outcome = match &stopped {
        Ok(_) => upload_compressed(
            Command::new("tar")
                .args(TAR_FLAGS)
                .args(["-cf", "-", "-C"])
                .arg(mount)
                .arg("."),
            "tar",
            // GNU tar exits with 1 when a file changed while it was read. The
            // archive is still valid: the backup of a running container is
            // crash-consistent.
            &[0, 1],
            |_| size,
            shared,
        ),
        Err(error) => Err(error.clone()),
    };
    if matches!(stopped, Ok(true))
        && let Err(error) = start_container(podman, container)
    {
        outcome = Err(match outcome {
            Ok(_) => error,
            Err(earlier) => format!("{earlier} {error}"),
        });
    }
    outcome
}

/// Stops the container when it runs. Returns whether it was stopped.
fn stop_if_running(podman: &Path, name: &str, timeout: u32) -> Result<bool, String> {
    let output = output_with_timeout(
        Command::new(podman).args([
            "container",
            "inspect",
            "--format",
            "{{.State.Running}}",
            name,
        ]),
        PODMAN_TIMEOUT,
    )
    .map_err(|_| "Podman could not inspect the container.".to_string())?;
    if !output.status.success() {
        // A container that does not exist does not run.
        return Ok(false);
    }
    if String::from_utf8_lossy(&output.stdout).trim() != "true" {
        return Ok(false);
    }
    let output = output_with_timeout(
        Command::new(podman).args(["stop", "--time", &timeout.to_string(), name]),
        PODMAN_TIMEOUT + Duration::from_secs(u64::from(timeout)),
    )
    .map_err(|_| "Podman could not stop the container.".to_string())?;
    if !output.status.success() {
        return Err(format!(
            "The container could not be stopped: {}",
            truncate(String::from_utf8_lossy(&output.stderr).trim())
        ));
    }
    tracing::info!(container = %name, "stopped the container for a volume backup");
    Ok(true)
}

fn start_container(podman: &Path, name: &str) -> Result<(), String> {
    let output = output_with_timeout(Command::new(podman).args(["start", name]), PODMAN_TIMEOUT)
        .map_err(|_| "Podman could not start the container again.".to_string())?;
    if !output.status.success() {
        return Err(format!(
            "The container could not be started again: {}",
            truncate(String::from_utf8_lossy(&output.stderr).trim())
        ));
    }
    tracing::info!(container = %name, "started the container after a volume backup");
    Ok(())
}

/// Reads up to `size` bytes; fewer only at the end of the stream.
fn read_part(reader: &mut impl Read, size: u64) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();
    reader
        .take(size)
        .read_to_end(&mut buffer)
        .map_err(|_| "The archive could not be read.".to_string())?;
    Ok(buffer)
}

/// Streams the stdout of `source` through `zstd` as parts of
/// `part_size(part_number)` bytes. Returns the size and the SHA-256 of the
/// archive. `program` names the source in errors.
pub(crate) fn upload_compressed(
    source: &mut Command,
    program: &str,
    accepted_exit_codes: &[i32],
    part_size: impl Fn(u32) -> u64,
    shared: &SharedBackup,
) -> Result<(u64, String), String> {
    let (runtime, client) = http_client()?;
    let mut tar = spawn(
        source
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        program,
    )?;
    let tar_errors = drain(tar.stderr.take());
    let Some(tar_output) = tar.stdout.take() else {
        kill(&mut tar);
        return Err(format!("{program} could not be started."));
    };
    let mut zstd = match spawn(
        Command::new("zstd")
            .args(["-q", "-3", "-T0", "-c"])
            .stdin(Stdio::from(tar_output))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        "zstd",
    ) {
        Ok(zstd) => zstd,
        Err(error) => {
            kill(&mut tar);
            return Err(error);
        }
    };
    let zstd_errors = drain(zstd.stderr.take());
    let mut archive = zstd.stdout.take();

    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let uploaded = (|| -> Result<(), String> {
        let archive = archive
            .as_mut()
            .ok_or("zstd could not be started.".to_string())?;
        for part_number in 1..=MAX_PARTS {
            let size = part_size(part_number);
            let buffer = read_part(archive, size)?;
            if buffer.is_empty() {
                if part_number == 1 {
                    return Err("The archive is empty.".into());
                }
                return Ok(());
            }
            let last = (buffer.len() as u64) < size;
            hasher.update(&buffer);
            let etag = upload_part(&runtime, &client, shared, part_number, buffer.clone())?;
            total += buffer.len() as u64;
            if let Ok(mut backup) = shared.0.lock() {
                backup.parts.push(VolumeBackupPart {
                    part_number,
                    etag,
                    size_bytes: buffer.len() as u64,
                });
                backup.bytes_done = total;
                backup.next_part = part_number + 1;
                backup.urls.retain(|number, _| *number > part_number);
            }
            if last {
                return Ok(());
            }
        }
        // The stream goes on after the last part S3 allows.
        if read_part(archive, 1)?.is_empty() {
            Ok(())
        } else {
            Err(format!("The archive needs more than {MAX_PARTS} parts."))
        }
    })();
    drop(archive);
    if uploaded.is_err() {
        kill(&mut tar);
        kill(&mut zstd);
    }
    let tar_status = tar.wait();
    let zstd_status = zstd.wait();
    let tar_errors = tar_errors.join().unwrap_or_default();
    let zstd_errors = zstd_errors.join().unwrap_or_default();
    uploaded?;
    if !tar_status.is_ok_and(|status| {
        status
            .code()
            .is_some_and(|code| accepted_exit_codes.contains(&code))
    }) {
        return Err(format!("{program} failed: {tar_errors}"));
    }
    if !zstd_status.is_ok_and(|status| status.success()) {
        return Err(format!("zstd failed: {zstd_errors}"));
    }
    Ok((total, hex(&hasher.finalize())))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn wait_for_url(shared: &SharedBackup, part_number: u32) -> Result<String, String> {
    let (lock, signal) = &**shared;
    let deadline = Instant::now() + URL_WAIT;
    let mut backup = lock
        .lock()
        .map_err(|_| "The backup state is unavailable.")?;
    loop {
        if backup.abort {
            return Err("The backup was stopped.".into());
        }
        if let Some(url) = backup.urls.remove(&part_number) {
            return Ok(url);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(format!(
                "Coolify sent no upload URL for part {part_number} in time."
            ));
        }
        backup = signal
            .wait_timeout(backup, deadline - now)
            .map_err(|_| "The backup state is unavailable.")?
            .0;
    }
}

/// Uploads one part and returns its ETag. A failed attempt waits for a new
/// URL, because Coolify signs new URLs on every poll.
fn upload_part(
    runtime: &tokio::runtime::Runtime,
    client: &reqwest::Client,
    shared: &SharedBackup,
    part_number: u32,
    buffer: Vec<u8>,
) -> Result<String, String> {
    let mut last_error = String::new();
    for attempt in 1..=PART_ATTEMPTS {
        let url = wait_for_url(shared, part_number)?;
        let length = buffer.len();
        let body = buffer.clone();
        let outcome = runtime.block_on(async {
            let response = client
                .put(url)
                .header(reqwest::header::CONTENT_LENGTH, length)
                .timeout(PART_TIMEOUT)
                .body(body)
                .send()
                .await
                .map_err(http_error)?;
            if !response.status().is_success() {
                return Err(rejected(response, &format!("part {part_number}")).await);
            }
            response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty() && value.len() <= 256)
                .map(str::to_string)
                .ok_or_else(|| format!("The S3 storage returned no ETag for part {part_number}."))
        });
        match outcome {
            Ok(etag) => return Ok(etag),
            Err(error) => {
                last_error = error;
                if attempt < PART_ATTEMPTS {
                    std::thread::sleep(Duration::from_secs(2 * u64::from(attempt)));
                }
            }
        }
    }
    Err(last_error)
}

// ---------------------------------------------------------------------------
// volume.restore.v1

pub(crate) struct Restore {
    /// What the restore writes; a repeated ID must name the same target.
    identity: String,
    state: State,
    pub(crate) bytes_total: u64,
    pub(crate) bytes_done: u64,
    error: String,
    finished_at: Option<Instant>,
    /// A failure was returned to Coolify; the next request starts again.
    failure_reported: bool,
}

pub(crate) type SharedRestore = Arc<Mutex<Restore>>;
pub(crate) type RestoreRunner = Box<dyn FnOnce(&SharedRestore) -> Result<(), String> + Send>;

static RESTORES: Mutex<BTreeMap<String, SharedRestore>> = Mutex::new(BTreeMap::new());

pub(crate) fn validate_restore(request: &VolumeRestoreRequest) -> Result<(), String> {
    if !valid_id(&request.restore_id) {
        return Err("The restore ID is invalid.".into());
    }
    if !valid_volume_name(&request.volume_name) {
        return Err("The volume name is invalid.".into());
    }
    match request.step.as_str() {
        "download" => {
            if !valid_url(&request.url) {
                return Err("The download URL is invalid.".into());
            }
            if !valid_sha256(&request.sha256) {
                return Err("The checksum is invalid.".into());
            }
            Ok(())
        }
        "switch" => {
            if !valid_volume_name(&request.target_volume_name)
                || request.target_volume_name == request.volume_name
            {
                return Err("The target volume name is invalid.".into());
            }
            Ok(())
        }
        _ => Err("The restore step is invalid.".into()),
    }
}

/// Validates a `volume.import.v1` request: the step "download" from one
/// source, a URL or a Flux transfer.
pub(crate) fn validate_import(request: &VolumeRestoreRequest) -> Result<(), String> {
    import_plan(request).map(|_| ())
}

fn import_plan(request: &VolumeRestoreRequest) -> Result<(Source, Compression), String> {
    if !valid_id(&request.restore_id) {
        return Err("The import ID is invalid.".into());
    }
    if !valid_volume_name(&request.volume_name) {
        return Err("The volume name is invalid.".into());
    }
    if !matches!(request.step.as_str(), "" | "download") || !request.target_volume_name.is_empty() {
        return Err("An import has only the download step.".into());
    }
    if !valid_sha256(&request.sha256) {
        return Err("The checksum is invalid.".into());
    }
    let compression =
        Compression::parse(&request.compression).ok_or("The compression is not supported.")?;
    let source = match (request.url.is_empty(), request.transfer_id.is_empty()) {
        (false, true) if valid_url(&request.url) => Source::Url(request.url.clone()),
        (false, true) => return Err("The download URL is invalid.".into()),
        (true, false) if valid_id(&request.transfer_id) => {
            Source::Transfer(request.transfer_id.clone())
        }
        (true, false) => return Err("The transfer ID is invalid.".into()),
        _ => return Err("An import needs a download URL or a transfer, not both.".into()),
    };
    Ok((source, compression))
}

fn restore_snapshot(restore: &mut Restore) -> VolumeRestoreResult {
    if restore.state == State::Failed {
        restore.failure_reported = true;
    }
    VolumeRestoreResult {
        state: restore.state.as_str().into(),
        bytes_total: restore.bytes_total,
        bytes_done: restore.bytes_done,
        error: restore.error.clone(),
    }
}

pub(crate) fn restore(
    podman: &Path,
    request: &VolumeRestoreRequest,
) -> Result<VolumeRestoreResult, String> {
    validate_restore(request)?;
    if request.step == "switch" {
        switch(podman, request)?;
        return Ok(VolumeRestoreResult {
            state: State::Succeeded.as_str().into(),
            ..Default::default()
        });
    }

    unpack(
        podman,
        request,
        Source::Url(request.url.clone()),
        Compression::Zstd,
    )
}

/// Runs `volume.import.v1`.
pub(crate) fn import(
    podman: &Path,
    request: &VolumeRestoreRequest,
) -> Result<VolumeRestoreResult, String> {
    let (source, compression) = import_plan(request)?;
    unpack(podman, request, source, compression)
}

/// Downloads an archive into the emptied volume `volume_name` in the
/// background, and returns the state of the download.
fn unpack(
    podman: &Path,
    request: &VolumeRestoreRequest,
    source: Source,
    compression: Compression,
) -> Result<VolumeRestoreResult, String> {
    let podman = podman.to_path_buf();
    let volume_name = request.volume_name.clone();
    let sha256 = request.sha256.clone();
    let archive_bytes = request.archive_bytes;
    start_or_poll_restore(
        &request.restore_id,
        format!("volume {volume_name} {sha256} {compression:?}"),
        archive_bytes,
        move || {
            // The download empties the volume, so it never writes into live data.
            let users = containers_using(&podman, &volume_name, true)?;
            if !users.is_empty() {
                return Err(format!(
                    "The volume is used by the container {}.",
                    users.join(", ")
                ));
            }
            ensure_volumes(&podman, [volume_name.as_str()])?;
            let mount = PathBuf::from(mountpoint(&podman, &volume_name)?);
            Ok(Box::new(move |shared: &SharedRestore| {
                let outcome =
                    download(&mount, &source, compression, &sha256, archive_bytes, shared);
                if outcome.is_err() {
                    let _ = empty_directory(&mount);
                }
                outcome
            }))
        },
    )
}

/// Returns the state of the restore `restore_id`. The first call, and the
/// first call after a reported failure, runs `prepare` and then its runner in
/// the background.
pub(crate) fn start_or_poll_restore(
    restore_id: &str,
    identity: String,
    archive_bytes: u64,
    prepare: impl FnOnce() -> Result<RestoreRunner, String>,
) -> Result<VolumeRestoreResult, String> {
    let mut restores = RESTORES
        .lock()
        .map_err(|_| "The restore state is unavailable.")?;
    prune(&mut restores, |restore| {
        restore.lock().ok().and_then(|restore| restore.finished_at)
    });
    if let Some(existing) = restores.get(restore_id) {
        let mut restore = existing
            .lock()
            .map_err(|_| "The restore state is unavailable.")?;
        if restore.identity != identity {
            return Err("The restore ID is already used for another restore.".into());
        }
        if !(restore.state == State::Failed && restore.failure_reported) {
            return Ok(restore_snapshot(&mut restore));
        }
    }
    let runner = prepare()?;
    let shared: SharedRestore = Arc::new(Mutex::new(Restore {
        identity,
        state: State::Running,
        bytes_total: archive_bytes,
        bytes_done: 0,
        error: String::new(),
        finished_at: None,
        failure_reported: false,
    }));
    restores.insert(restore_id.to_string(), shared.clone());
    drop(restores);

    let restore_id = restore_id.to_string();
    let snapshot = shared
        .lock()
        .map(|mut restore| restore_snapshot(&mut restore))
        .map_err(|_| "The restore state is unavailable.")?;
    std::thread::spawn(move || {
        let outcome = runner(&shared);
        if let Err(error) = &outcome {
            tracing::warn!(restore_id, %error, "a restore failed");
        }
        if let Ok(mut restore) = shared.lock() {
            match outcome {
                Ok(()) => restore.state = State::Succeeded,
                Err(error) => {
                    restore.state = State::Failed;
                    restore.error = truncate(&error);
                }
            }
            restore.finished_at = Some(Instant::now());
        }
    });
    Ok(snapshot)
}

/// Downloads the archive into the empty volume through the decompressor of
/// `compression` and `tar -x`, and checks its size and SHA-256 at the end.
fn download(
    mount: &Path,
    source: &Source,
    compression: Compression,
    sha256: &str,
    archive_bytes: u64,
    shared: &SharedRestore,
) -> Result<(), String> {
    empty_directory(mount)?;
    let (runtime, client) = http_client()?;
    let decoder: Option<(&str, &[&str])> = match compression {
        Compression::None => None,
        Compression::Gzip => Some(("gzip", &["-d", "-c"])),
        Compression::Zstd => Some(("zstd", &["-d", "-q", "-c"])),
    };
    let mut decompress = match decoder {
        Some((program, arguments)) => {
            let mut child = spawn(
                Command::new(program)
                    .args(arguments)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
                program,
            )?;
            let errors = drain(child.stderr.take());
            Some((child, errors, program))
        }
        None => None,
    };
    let tar_input = match decompress.as_mut() {
        Some((child, _, program)) => match child.stdout.take() {
            Some(output) => Stdio::from(output),
            None => {
                kill(child);
                return Err(format!("{program} could not be started."));
            }
        },
        None => Stdio::piped(),
    };
    let mut tar = match spawn(
        Command::new("tar")
            .args(TAR_FLAGS)
            .args(["-xf", "-", "-C"])
            .arg(mount)
            .stdin(tar_input)
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        "tar",
    ) {
        Ok(tar) => tar,
        Err(error) => {
            if let Some((child, _, _)) = decompress.as_mut() {
                kill(child);
            }
            return Err(error);
        }
    };
    let tar_errors = drain(tar.stderr.take());
    let mut input = match decompress.as_mut() {
        Some((child, _, _)) => child.stdin.take(),
        None => tar.stdin.take(),
    };

    let mut hasher = Sha256::new();
    let downloaded = runtime.block_on(async {
        let input = input
            .as_mut()
            .ok_or("The archive could not be unpacked.".to_string())?;
        let mut done = 0u64;
        let mut write = |chunk: &[u8]| -> Result<(), String> {
            hasher.update(chunk);
            input
                .write_all(chunk)
                .map_err(|_| "The archive could not be unpacked.".to_string())?;
            done += chunk.len() as u64;
            if let Ok(mut restore) = shared.lock() {
                restore.bytes_done = done;
            }
            Ok(())
        };
        match source {
            Source::Url(url) => {
                let mut response = client.get(url).send().await.map_err(http_error)?;
                if !response.status().is_success() {
                    return Err(rejected(response, "the download").await);
                }
                if let Some(length) = response.content_length()
                    && let Ok(mut restore) = shared.lock()
                {
                    restore.bytes_total = length;
                }
                while let Some(chunk) = response.chunk().await.map_err(http_error)? {
                    write(&chunk)?;
                }
            }
            Source::Transfer(transfer_id) => {
                let mut stream = crate::database_dump::flux_download(transfer_id).await?;
                while let Some(chunk) = stream.message().await.map_err(|status| {
                    format!("The download from Flux failed: {}", status.message())
                })? {
                    write(&chunk.data)?;
                }
            }
        }
        Ok(done)
    });
    drop(input);
    if downloaded.is_err() {
        if let Some((child, _, _)) = decompress.as_mut() {
            kill(child);
        }
        kill(&mut tar);
    }
    let decompressed = decompress.map(|(mut child, errors, program)| {
        let status = child.wait();
        (status, errors.join().unwrap_or_default(), program)
    });
    let tar_status = tar.wait();
    let tar_errors = tar_errors.join().unwrap_or_default();
    let done = downloaded?;
    if archive_bytes > 0 && done != archive_bytes {
        return Err(format!(
            "The archive has {done} bytes, but the backup recorded {archive_bytes}."
        ));
    }
    if hex(&hasher.finalize()) != sha256 {
        return Err("The checksum of the archive does not match the backup.".into());
    }
    if let Some((status, errors, program)) = decompressed
        && !status.is_ok_and(|status| status.success())
    {
        return Err(format!("{program} failed: {errors}"));
    }
    if !tar_status.is_ok_and(|status| status.success()) {
        return Err(format!("tar failed: {tar_errors}"));
    }
    Ok(())
}

/// Exchanges the data directories of two volumes on the same file system, so
/// `target_volume_name` gets the restored data and `volume_name` the old data.
/// Each step can run again after a crash: the marker file in the target
/// volume records that the target has the restored data.
fn switch(podman: &Path, request: &VolumeRestoreRequest) -> Result<(), String> {
    for name in [&request.volume_name, &request.target_volume_name] {
        let users = containers_using(podman, name, false)?;
        if !users.is_empty() {
            return Err(format!(
                "The volume {name} is used by the running container {}.",
                users.join(", ")
            ));
        }
    }
    let source = PathBuf::from(mountpoint(podman, &request.volume_name)?);
    let target = PathBuf::from(mountpoint(podman, &request.target_volume_name)?);
    let target_volume = target
        .parent()
        .filter(|_| target.file_name().is_some_and(|name| name == "_data"))
        .ok_or("The target volume has an unexpected mountpoint.")?;
    let marker = target_volume.join(format!("restored-{}", request.restore_id));
    let parked = target_volume.join(format!("_data.restore-{}", request.restore_id));
    let rename = |from: &Path, to: &Path| {
        std::fs::rename(from, to).map_err(|_| "The volume data could not be switched.".to_string())
    };

    if !marker.exists() {
        if !parked.exists() {
            if !source.exists() {
                return Err("The restored volume has no data.".into());
            }
            rename(&target, &parked)?;
        }
        if !target.exists() {
            rename(&source, &target)?;
        }
        std::fs::File::create(&marker)
            .and_then(|file| file.sync_all())
            .map_err(|_| "The volume switch could not be recorded.".to_string())?;
    }
    if parked.exists() {
        if source.exists() {
            return Err("The restored volume still has data.".into());
        }
        rename(&parked, &source)?;
    }
    Ok(())
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    fn import_request() -> VolumeRestoreRequest {
        VolumeRestoreRequest {
            restore_id: "move-1".into(),
            step: "download".into(),
            volume_name: "coolify-vol-data".into(),
            sha256: "a".repeat(64),
            archive_bytes: 10,
            transfer_id: "transfer-1".into(),
            compression: "gzip".into(),
            ..Default::default()
        }
    }

    #[test]
    fn volume_import_accepts_one_source_and_fixed_compressions() {
        let request = import_request();
        assert!(validate_import(&request).is_ok());
        let from_url = VolumeRestoreRequest {
            url: "https://s3.example/volume".into(),
            transfer_id: String::new(),
            compression: String::new(),
            step: String::new(),
            ..request.clone()
        };
        assert!(validate_import(&from_url).is_ok());
        for invalid in [
            VolumeRestoreRequest {
                url: "https://s3.example/volume".into(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                transfer_id: String::new(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                transfer_id: "../x".into(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                compression: "bzip2".into(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                step: "switch".into(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                target_volume_name: "coolify-vol-other".into(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                volume_name: "../etc".into(),
                ..request.clone()
            },
            VolumeRestoreRequest {
                sha256: "x".into(),
                ..request
            },
        ] {
            assert!(validate_import(&invalid).is_err(), "{invalid:?}");
        }
    }

    /// Serves `body` one time over HTTP and returns its URL.
    fn serve_once(body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
        });
        format!("http://{address}/volume")
    }

    fn shared_restore() -> SharedRestore {
        Arc::new(Mutex::new(Restore {
            identity: String::new(),
            state: State::Running,
            bytes_total: 0,
            bytes_done: 0,
            error: String::new(),
            finished_at: None,
            failure_reported: false,
        }))
    }

    #[test]
    fn volume_import_unpacks_an_uncompressed_and_a_gzip_tar() {
        let source = tempfile::tempdir().unwrap();
        std::fs::create_dir(source.path().join("nested")).unwrap();
        std::fs::write(source.path().join("nested/data.txt"), b"v4 data").unwrap();
        let archive = Command::new("tar")
            .args(["-cf", "-", "-C"])
            .arg(source.path())
            .arg(".")
            .output()
            .unwrap()
            .stdout;
        let mut gzip = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        gzip.stdin.take().unwrap().write_all(&archive).unwrap();
        let gzipped = gzip.wait_with_output().unwrap().stdout;

        for (body, compression) in [(archive, Compression::None), (gzipped, Compression::Gzip)] {
            let mount = tempfile::tempdir().unwrap();
            std::fs::write(mount.path().join("stale"), b"old").unwrap();
            let sha256 = hex(&Sha256::digest(&body));
            let size = body.len() as u64;
            let url = serve_once(body);
            download(
                mount.path(),
                &Source::Url(url),
                compression,
                &sha256,
                size,
                &shared_restore(),
            )
            .unwrap();
            assert_eq!(
                std::fs::read(mount.path().join("nested/data.txt")).unwrap(),
                b"v4 data"
            );
            assert!(!mount.path().join("stale").exists());
        }

        let mount = tempfile::tempdir().unwrap();
        let url = serve_once(b"not a tar".to_vec());
        let error = download(
            mount.path(),
            &Source::Url(url),
            Compression::None,
            &"0".repeat(64),
            0,
            &shared_restore(),
        )
        .unwrap_err();
        assert!(
            error.contains("checksum") || error.contains("tar"),
            "{error}"
        );
    }
}
