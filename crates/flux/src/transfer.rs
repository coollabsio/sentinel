//! One-time file transfers to a Node (decision 0034). Coolify registers a file
//! of an upload on the internal API; the Sentinel of one Node downloads it one
//! time with `Agent.Download` on the public port. Flux serves only files in
//! `FLUX_TRANSFER_ROOT`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_TRANSFERS: usize = 256;
pub(crate) const MAX_EXPIRY_SECONDS: u64 = 3600;

#[derive(Debug, Clone)]
pub(crate) struct Transfer {
    pub(crate) server_id: String,
    pub(crate) path: PathBuf,
    pub(crate) size_bytes: u64,
    expires_at: Instant,
}

#[derive(Default)]
struct State {
    root: Option<PathBuf>,
    transfers: HashMap<String, Transfer>,
}

#[derive(Clone, Default)]
pub struct Transfers {
    state: Arc<Mutex<State>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RegisterError {
    /// `FLUX_TRANSFER_ROOT` is not set.
    Disabled,
    Invalid(&'static str),
    Full,
}

pub(crate) fn valid_transfer_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| matches!(character, '0'..='9' | 'a'..='f'))
}

impl Transfers {
    /// Sets the directory of the files that Flux may serve. `None` refuses
    /// every transfer.
    pub fn set_root(&self, root: Option<PathBuf>) {
        if let Ok(mut state) = self.state.lock() {
            state.root = root.filter(|root| !root.as_os_str().is_empty());
        }
    }

    /// Registers or replaces a transfer of the file `path` for one Node.
    pub(crate) fn register(
        &self,
        transfer_id: &str,
        server_id: &str,
        path: &str,
        size_bytes: u64,
        sha256: &str,
        expires_in: Duration,
    ) -> Result<(), RegisterError> {
        if !valid_transfer_id(transfer_id) {
            return Err(RegisterError::Invalid("invalid transfer ID"));
        }
        if server_id.is_empty() {
            return Err(RegisterError::Invalid("invalid server ID"));
        }
        if !valid_sha256(sha256) {
            return Err(RegisterError::Invalid("invalid checksum"));
        }
        if expires_in.is_zero() || expires_in > Duration::from_secs(MAX_EXPIRY_SECONDS) {
            return Err(RegisterError::Invalid("invalid expiry"));
        }
        let root = self
            .state
            .lock()
            .map_err(|_| RegisterError::Disabled)?
            .root
            .clone()
            .ok_or(RegisterError::Disabled)?;
        let path = confined_file(&root, Path::new(path), size_bytes)?;
        let mut state = self.state.lock().map_err(|_| RegisterError::Disabled)?;
        prune(&mut state.transfers);
        if !state.transfers.contains_key(transfer_id) && state.transfers.len() >= MAX_TRANSFERS {
            return Err(RegisterError::Full);
        }
        state.transfers.insert(
            transfer_id.to_string(),
            Transfer {
                server_id: server_id.to_string(),
                path,
                size_bytes,
                expires_at: Instant::now() + expires_in,
            },
        );
        Ok(())
    }

    pub(crate) fn remove(&self, transfer_id: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.transfers.remove(transfer_id);
            prune(&mut state.transfers);
        }
    }

    /// Takes the transfer for the Node `server_id`, so it is served one time.
    /// A transfer of another Node stays and gives `None`, like a missing one.
    pub(crate) fn take(&self, transfer_id: &str, server_id: &str) -> Option<Transfer> {
        let mut state = self.state.lock().ok()?;
        prune(&mut state.transfers);
        if state.transfers.get(transfer_id)?.server_id != server_id {
            return None;
        }
        state.transfers.remove(transfer_id)
    }
}

fn prune(transfers: &mut HashMap<String, Transfer>) {
    let now = Instant::now();
    transfers.retain(|_, transfer| transfer.expires_at > now);
}

/// The canonical path of a regular file in `root` with `size_bytes`.
fn confined_file(root: &Path, path: &Path, size_bytes: u64) -> Result<PathBuf, RegisterError> {
    if !path.is_absolute() {
        return Err(RegisterError::Invalid("the path must be absolute"));
    }
    let root = root
        .canonicalize()
        .map_err(|_| RegisterError::Invalid("the transfer directory does not exist"))?;
    let path = path
        .canonicalize()
        .map_err(|_| RegisterError::Invalid("the file does not exist"))?;
    if !path.starts_with(&root) || path == root {
        return Err(RegisterError::Invalid(
            "the file is outside the transfer directory",
        ));
    }
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| RegisterError::Invalid("the file does not exist"))?;
    if !metadata.file_type().is_file() {
        return Err(RegisterError::Invalid("the path is not a regular file"));
    }
    if metadata.len() != size_bytes {
        return Err(RegisterError::Invalid("the file size does not match"));
    }
    Ok(path)
}
