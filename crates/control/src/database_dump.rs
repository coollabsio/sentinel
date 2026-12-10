//! Database dumps to S3, restores from S3 (decision 0010), and imports of
//! uploaded files (decision 0034).
//!
//! `database.dump.v1` runs the fixed dump command of an engine in a workload
//! container and uploads its output like a volume backup. `database.restore.v1`
//! downloads a dump, checks it, and streams it into the fixed restore command
//! of the engine. `database.import.v1` also accepts a gzip or an uncompressed
//! file, an SQL file for `psql`, `mysql` or `mariadb`, and a download from
//! Flux (`Agent.Download`). A request names the engine, the database, the
//! compression, and the format, never a command; the commands read the
//! credentials from the environment and the secret files of the container,
//! so no credential passes through Sentinel.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use sentinel_protocol::control::v1::{
    DatabaseDumpRequest, DatabaseRestoreRequest, VolumeBackupResult, VolumeRestoreResult,
};
use sha2::{Digest, Sha256};

use crate::commands::valid_container_name;
use crate::network::output_with_timeout;
use crate::volume_backup::{
    PART_SIZE_MAX, PART_SIZE_MIN, SharedBackup, SharedRestore, drain, hex, http_client, http_error,
    kill, rejected, spawn, start_or_poll_backup, start_or_poll_restore, upload_compressed,
    valid_id, valid_part_urls, valid_sha256, valid_url,
};

/// Dumps wait in this directory until their checksum is verified, relative to
/// the root of the host.
const RESTORE_DIRECTORY: &str = "var/lib/coolify/database-restores";
/// The free space that stays on the file system of the restore directory.
const RESTORE_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;
/// The largest `DownloadChunk` that Sentinel accepts from Flux.
const DOWNLOAD_MESSAGE_LIMIT: usize = 2 * 1024 * 1024;
const INSPECT_TIMEOUT: Duration = Duration::from_secs(20);
/// The part size doubles every this many parts, so a small dump uses small
/// parts and the S3 limit of 10000 parts still holds about 970 GiB.
const PARTS_PER_SIZE: u32 = 2_000;

/// Reads the password of `$1` (a variable name) from `$1_FILE` or `$1`.
const SECRET: &str = r#"secret() { eval "file=\${${1}_FILE:-}"; if [ -n "$file" ]; then cat "$file"; else eval "printf '%s' \"\${${1}:-}\""; fi; }
"#;

const POSTGRES: &str = r#"set -e
user="${POSTGRES_USER:-postgres}"
PGPASSWORD="$(secret POSTGRES_PASSWORD)"
export PGPASSWORD
"#;
const POSTGRES_DUMP: &str =
    r#"exec pg_dump --format=custom --no-acl --no-owner --username="$user" --dbname="$1""#;
const POSTGRES_DUMP_ALL: &str = r#"exec pg_dumpall --clean --if-exists --username="$user""#;
const POSTGRES_RESTORE: &str = r#"createdb --username="$user" "$1" 2>/dev/null || true
exec pg_restore --clean --if-exists --no-acl --no-owner --username="$user" --dbname="$1""#;
const POSTGRES_RESTORE_ALL: &str = r#"exec psql --quiet --username="$user" --dbname=postgres"#;
/// An SQL file of one database. It stops at the first error, like v4.
const POSTGRES_SQL: &str = r#"createdb --username="$user" "$1" 2>/dev/null || true
exec psql --quiet -v ON_ERROR_STOP=1 --username="$user" --dbname="$1""#;

const MYSQL: &str = r#"set -e
MYSQL_PWD="$(secret MYSQL_ROOT_PASSWORD)"
export MYSQL_PWD
"#;
const MARIADB: &str = r#"set -e
MYSQL_PWD="$(secret MARIADB_ROOT_PASSWORD)"
export MYSQL_PWD
"#;
const MYSQL_DUMP_FLAGS: &str = "--user=root --single-transaction --routines --events --triggers";

const MONGODB: &str = r#"set -e
user="${MONGO_INITDB_ROOT_USERNAME:-}"
config="password: \"$(secret MONGO_INITDB_ROOT_PASSWORD | sed 's/[\\"]/\\&/g')\""
database="${1:-}"
set --
# A database with SSL (decision 0034) can refuse plain connections and ask for
# a client certificate, so the tools connect with TLS and the certificate of
# the server as the client certificate. The tools have no option that only
# skips the host name check, and localhost is not a name of the certificate:
# `--tlsInsecure` is safe here because the connection stays in the container.
if [ -f /run/secrets/coolify-ssl-server.pem ] && [ -f /run/secrets/coolify-ca.crt ]; then
  set -- --ssl --sslCAFile=/run/secrets/coolify-ca.crt --sslPEMKeyFile=/run/secrets/coolify-ssl-server.pem --tlsInsecure
fi
"#;
const MONGODB_DUMP: &str = r#"if [ -n "$database" ]; then set -- "$@" --db="$database"; fi
exec mongodump --quiet --archive --authenticationDatabase=admin --username="$user" --config=/dev/fd/3 "$@" 3<<CONFIG
$config
CONFIG"#;
const MONGODB_RESTORE: &str = r#"if [ -n "$database" ]; then set -- "$@" --nsInclude="$database.*"; fi
exec mongorestore --quiet --archive --drop --authenticationDatabase=admin --username="$user" --config=/dev/fd/3 "$@" 3<<CONFIG
$config
CONFIG"#;

/// `$1` is the client of the engine: `redis-cli` or `keydb-cli`.
const REDIS: &str = r#"set -e
REDISCLI_AUTH="${REDIS_PASSWORD:-}"
export REDISCLI_AUTH
client="$1"
cli() { "$client" --no-auth-warning "$@"; }
check() { if [ "$1" != OK ]; then echo "$1" >&2; exit 1; fi; }
"#;
const REDIS_DUMP: &str = r#"exec "$client" --no-auth-warning --rdb -"#;
/// Loads the dump without a restart. Redis 7 needs `enable-debug-command
/// local`. With AOF, a rewrite makes the restored data durable.
const REDIS_RESTORE: &str = r#"dir="$(cli CONFIG GET dir | sed -n 2p)"
file="$(cli CONFIG GET dbfilename | sed -n 2p)"
cat > "$dir/$file.coolify-restore"
mv "$dir/$file.coolify-restore" "$dir/$file"
check "$(cli DEBUG RELOAD NOSAVE)"
if [ "$(cli CONFIG GET appendonly | sed -n 2p)" = yes ]; then
  cli BGREWRITEAOF >/dev/null
  while cli INFO persistence | grep -Eq '^aof_rewrite_(in_progress|scheduled):1'; do sleep 1; done
  if ! cli INFO persistence | grep -q '^aof_last_bgrewrite_status:ok'; then echo "The AOF rewrite failed." >&2; exit 1; fi
fi"#;
const DRAGONFLY: &str = r#"set -e
REDISCLI_AUTH="${REDIS_PASSWORD:-}"
export REDISCLI_AUTH
cli() { redis-cli --no-auth-warning "$@"; }
check() { if [ "$1" != OK ]; then echo "$1" >&2; exit 1; fi; }
dir="$(cli CONFIG GET dir | sed -n 2p)"
dir="${dir:-.}"
"#;
const DRAGONFLY_DUMP: &str = r#"name="coolify-dump-$$"
trap 'rm -f "$dir/$name.rdb"' EXIT
check "$(cli SAVE RDB "$name")"
cat "$dir/$name.rdb""#;
const DRAGONFLY_RESTORE: &str = r#"name="coolify-restore-$$.rdb"
trap 'rm -f "$dir/$name"' EXIT
cat > "$dir/$name"
check "$(cli DFLY LOAD "$name")""#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Engine {
    Postgresql,
    Mysql,
    Mariadb,
    Mongodb,
    Redis,
    Keydb,
    Dragonfly,
}

impl Engine {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "postgresql" => Self::Postgresql,
            "mysql" => Self::Mysql,
            "mariadb" => Self::Mariadb,
            "mongodb" => Self::Mongodb,
            "redis" => Self::Redis,
            "keydb" => Self::Keydb,
            "dragonfly" => Self::Dragonfly,
            _ => return None,
        })
    }

    /// Whether a dump can name one database.
    fn has_databases(self) -> bool {
        !matches!(self, Self::Redis | Self::Keydb | Self::Dragonfly)
    }

    /// The `sh -c` script and its arguments. `database` is empty or valid.
    fn script(self, restore: bool, database: &str) -> (String, Vec<String>) {
        let all = database.is_empty();
        let mysql = |prefix: &str, dump: &str, client: &str| {
            if restore {
                format!("{SECRET}{prefix}exec {client} --user=root")
            } else if all {
                format!("{SECRET}{prefix}exec {dump} {MYSQL_DUMP_FLAGS} --all-databases")
            } else {
                format!("{SECRET}{prefix}exec {dump} {MYSQL_DUMP_FLAGS} --databases \"$1\"")
            }
        };
        let script = match (self, restore) {
            (Self::Postgresql, false) => format!(
                "{SECRET}{POSTGRES}{}",
                if all {
                    POSTGRES_DUMP_ALL
                } else {
                    POSTGRES_DUMP
                }
            ),
            (Self::Postgresql, true) => format!(
                "{SECRET}{POSTGRES}{}",
                if all {
                    POSTGRES_RESTORE_ALL
                } else {
                    POSTGRES_RESTORE
                }
            ),
            (Self::Mysql, _) => mysql(MYSQL, "mysqldump", "mysql"),
            (Self::Mariadb, _) => mysql(MARIADB, "mariadb-dump", "mariadb"),
            (Self::Mongodb, false) => format!("{SECRET}{MONGODB}{MONGODB_DUMP}"),
            (Self::Mongodb, true) => format!("{SECRET}{MONGODB}{MONGODB_RESTORE}"),
            (Self::Redis | Self::Keydb, false) => format!("{REDIS}{REDIS_DUMP}"),
            (Self::Redis | Self::Keydb, true) => format!("{REDIS}{REDIS_RESTORE}"),
            (Self::Dragonfly, false) => format!("{DRAGONFLY}{DRAGONFLY_DUMP}"),
            (Self::Dragonfly, true) => format!("{DRAGONFLY}{DRAGONFLY_RESTORE}"),
        };
        let arguments = match self {
            Self::Redis => vec!["redis-cli".to_string()],
            Self::Keydb => vec!["keydb-cli".to_string()],
            Self::Dragonfly => Vec::new(),
            _ if all => Vec::new(),
            _ => vec![database.to_string()],
        };
        (script, arguments)
    }

    /// The `sh -c` script and its arguments of an SQL file. Only Postgres,
    /// MySQL, and MariaDB accept SQL.
    fn sql_script(self, database: &str) -> (String, Vec<String>) {
        let all = database.is_empty();
        let mysql = |prefix: &str, client: &str| {
            if all {
                format!("{SECRET}{prefix}exec {client} --user=root")
            } else {
                format!(
                    "{SECRET}{prefix}{client} --user=root -e \"CREATE DATABASE IF NOT EXISTS \\`$1\\`\"\nexec {client} --user=root \"$1\""
                )
            }
        };
        let script = match self {
            Self::Postgresql if all => format!("{SECRET}{POSTGRES}{POSTGRES_RESTORE_ALL}"),
            Self::Postgresql => format!("{SECRET}{POSTGRES}{POSTGRES_SQL}"),
            Self::Mysql => mysql(MYSQL, "mysql"),
            Self::Mariadb => mysql(MARIADB, "mariadb"),
            Self::Mongodb | Self::Redis | Self::Keydb | Self::Dragonfly => {
                return self.script(true, database);
            }
        };
        let arguments = if all {
            Vec::new()
        } else {
            vec![database.to_string()]
        };
        (script, arguments)
    }

    /// Whether the engine accepts a file of `format`.
    fn accepts(self, format: Format) -> bool {
        match self {
            Self::Postgresql => true,
            Self::Mysql | Self::Mariadb => format == Format::Sql,
            Self::Mongodb | Self::Redis | Self::Keydb | Self::Dragonfly => format == Format::Dump,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Compression {
    None,
    Gzip,
    Zstd,
}

impl Compression {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "none" => Self::None,
            "gzip" => Self::Gzip,
            "" | "zstd" => Self::Zstd,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Format {
    /// The restore command of `database.dump.v1`.
    Dump,
    /// `psql`, `mysql` or `mariadb`.
    Sql,
}

impl Format {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "" | "dump" => Self::Dump,
            "sql" => Self::Sql,
            _ => return None,
        })
    }
}

/// Where the archive comes from.
#[derive(Clone)]
pub(crate) enum Source {
    /// A presigned GetObject URL.
    Url(String),
    /// A one-time transfer of Flux.
    Transfer(String),
}

/// A validated restore or import.
struct Plan {
    engine: Engine,
    compression: Compression,
    format: Format,
    source: Source,
}

fn valid_database(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && !value.starts_with('-')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

fn validate_target(container: &str, engine: &str, database: &str) -> Result<Engine, String> {
    if !valid_container_name(container) {
        return Err("The container name is invalid.".into());
    }
    let engine = Engine::parse(engine).ok_or("The database engine is not supported.")?;
    if !database.is_empty() && (!engine.has_databases() || !valid_database(database)) {
        return Err("The database name is invalid.".into());
    }
    Ok(engine)
}

pub(crate) fn validate_dump(request: &DatabaseDumpRequest) -> Result<(), String> {
    if !valid_id(&request.dump_id) {
        return Err("The dump ID is invalid.".into());
    }
    validate_target(&request.container_name, &request.engine, &request.database)?;
    if !valid_part_urls(&request.part_urls) {
        return Err("A part URL is invalid.".into());
    }
    Ok(())
}

pub(crate) fn validate_restore(request: &DatabaseRestoreRequest) -> Result<(), String> {
    plan(request, false).map(|_| ())
}

pub(crate) fn validate_import(request: &DatabaseRestoreRequest) -> Result<(), String> {
    plan(request, true).map(|_| ())
}

/// Validates a `database.restore.v1` request, or a `database.import.v1`
/// request when `import` is set.
fn plan(request: &DatabaseRestoreRequest, import: bool) -> Result<Plan, String> {
    if !valid_id(&request.restore_id) {
        return Err("The restore ID is invalid.".into());
    }
    let engine = validate_target(&request.container_name, &request.engine, &request.database)?;
    if !valid_sha256(&request.sha256) {
        return Err("The checksum is invalid.".into());
    }
    let compression =
        Compression::parse(&request.compression).ok_or("The compression is not supported.")?;
    let format = Format::parse(&request.format).ok_or("The file format is not supported.")?;
    let source = if import {
        match (request.url.is_empty(), request.transfer_id.is_empty()) {
            (false, true) if valid_url(&request.url) => Source::Url(request.url.clone()),
            (false, true) => return Err("The download URL is invalid.".into()),
            (true, false) if valid_id(&request.transfer_id) => {
                Source::Transfer(request.transfer_id.clone())
            }
            (true, false) => return Err("The transfer ID is invalid.".into()),
            _ => return Err("An import needs a download URL or a transfer, not both.".into()),
        }
    } else {
        if !request.transfer_id.is_empty()
            || compression != Compression::Zstd
            || format != Format::Dump
        {
            return Err(
                "A restore accepts only a zstd dump from a URL. An import needs database.import.v1."
                    .into(),
            );
        }
        if !valid_url(&request.url) {
            return Err("The download URL is invalid.".into());
        }
        Source::Url(request.url.clone())
    };
    if !engine.accepts(format) {
        return Err("The database engine does not accept this file format.".into());
    }
    if import
        && engine == Engine::Postgresql
        && format == Format::Dump
        && request.database.is_empty()
    {
        return Err("A Postgres dump needs the name of its database.".into());
    }
    Ok(Plan {
        engine,
        compression,
        format,
        source,
    })
}

/// Deletes the archives that an earlier Sentinel process left. No restore
/// runs when Sentinel starts.
pub(crate) fn remove_leftovers(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root.join(RESTORE_DIRECTORY)) else {
        return;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_file())
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(
            removed,
            "Sentinel deleted the database archives of an earlier process"
        );
    }
}

/// The ID of a running workload container: it carries `coolify.managed=true`
/// and `coolify.workload`, and is not one of Sentinel's own containers. The
/// dump and the restore use the ID, so a container that is replaced under the
/// same name is never used.
fn running_workload(podman: &Path, name: &str) -> Result<String, String> {
    let output = output_with_timeout(
        Command::new(podman).args(["container", "inspect", name]),
        INSPECT_TIMEOUT,
    )
    .map_err(|_| "Podman could not inspect the container.".to_string())?;
    if !output.status.success() {
        return Err("The database container does not exist.".into());
    }
    let containers: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
        .map_err(|_| "Podman returned invalid container data.".to_string())?;
    let container = containers
        .first()
        .ok_or("The database container does not exist.")?;
    let label = |key: &str| {
        container
            .pointer("/Config/Labels")
            .and_then(|labels| labels.get(key))
            .and_then(serde_json::Value::as_str)
    };
    if label("coolify.managed") != Some("true")
        || label("coolify.workload").is_none_or(str::is_empty)
        || label("coolify.service").is_some()
    {
        return Err("The container is not a workload that Coolify manages.".into());
    }
    if container.pointer("/State/Running") != Some(&serde_json::Value::Bool(true)) {
        return Err("The database container is not running.".into());
    }
    container
        .get("Id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty() && id.chars().all(|character| character.is_ascii_hexdigit()))
        .map(str::to_string)
        .ok_or_else(|| "Podman returned invalid container data.".to_string())
}

/// The part size doubles every [`PARTS_PER_SIZE`] parts.
fn dump_part_size(part_number: u32) -> u64 {
    PART_SIZE_MIN
        .saturating_mul(1 << ((part_number.saturating_sub(1)) / PARTS_PER_SIZE).min(16))
        .min(PART_SIZE_MAX)
}

pub(crate) fn dump(
    podman: &Path,
    request: &DatabaseDumpRequest,
) -> Result<VolumeBackupResult, String> {
    validate_dump(request)?;
    let engine = validate_target(&request.container_name, &request.engine, &request.database)?;
    let podman = podman.to_path_buf();
    let container = request.container_name.clone();
    let database = request.database.clone();
    start_or_poll_backup(
        &request.dump_id,
        format!("database {container} {} {database}", request.engine),
        &request.part_urls,
        request.abort,
        move || {
            let id = running_workload(&podman, &container)?;
            Ok(Box::new(move |shared: &SharedBackup| {
                let (script, arguments) = engine.script(false, &database);
                upload_compressed(
                    Command::new(&podman)
                        .args(["exec", &id, "sh", "-c", &script, "sh"])
                        .args(&arguments),
                    "The dump command",
                    &[0],
                    dump_part_size,
                    shared,
                )
            }))
        },
    )
}

/// Runs `database.restore.v1`, or `database.import.v1` when `import` is set.
pub(crate) fn restore(
    podman: &Path,
    request: &DatabaseRestoreRequest,
    import: bool,
) -> Result<VolumeRestoreResult, String> {
    let Plan {
        engine,
        compression,
        format,
        source,
    } = plan(request, import)?;
    let podman = podman.to_path_buf();
    let container = request.container_name.clone();
    let database = request.database.clone();
    let sha256 = request.sha256.clone();
    let archive_bytes = request.archive_bytes;
    let file = Path::new("/")
        .join(RESTORE_DIRECTORY)
        .join(format!("{}.download", request.restore_id));
    start_or_poll_restore(
        &request.restore_id,
        format!(
            "database {container} {} {database} {sha256} {compression:?} {format:?}",
            request.engine
        ),
        archive_bytes,
        move || {
            let id = running_workload(&podman, &container)?;
            Ok(Box::new(move |shared: &SharedRestore| {
                let outcome = download_to_file(&source, &sha256, archive_bytes, &file, shared)
                    .and_then(|()| {
                        let (script, arguments) = match format {
                            Format::Dump => engine.script(true, &database),
                            Format::Sql => engine.sql_script(&database),
                        };
                        apply(&podman, &id, &script, &arguments, &file, compression)
                    });
                let _ = std::fs::remove_file(&file);
                outcome
            }))
        },
    )
}

/// Refuses a download that does not fit with 1 GiB that stays free.
fn ensure_free_space(directory: &Path, archive_bytes: u64) -> Result<(), String> {
    if archive_bytes == 0 {
        return Ok(());
    }
    let Some(available) = crate::image_transfer::available_bytes(directory) else {
        return Ok(());
    };
    let needed = archive_bytes.saturating_add(RESTORE_RESERVE_BYTES);
    if available >= needed {
        return Ok(());
    }
    Err(format!(
        "The Node has {} free, but the file needs {} (its size and 1 GiB that stays free). Free disk space, then try again.",
        crate::image_transfer::human_bytes(available),
        crate::image_transfer::human_bytes(needed)
    ))
}

/// Downloads the archive to `file` and checks its size and SHA-256, so a
/// wrong or damaged archive never reaches the database.
fn download_to_file(
    source: &Source,
    sha256: &str,
    archive_bytes: u64,
    file: &Path,
    shared: &SharedRestore,
) -> Result<(), String> {
    let directory = file.parent().ok_or("The restore directory is invalid.")?;
    std::fs::create_dir_all(directory)
        .map_err(|_| "The restore directory could not be created.".to_string())?;
    ensure_free_space(directory, archive_bytes)?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(file)
        .map_err(|_| "The restore file could not be created.".to_string())?;
    let (runtime, client) = http_client()?;
    let mut hasher = Sha256::new();
    let mut done = 0u64;
    let mut write = |chunk: &[u8]| -> Result<(), String> {
        hasher.update(chunk);
        output
            .write_all(chunk)
            .map_err(|_| "The archive could not be written to the Node.".to_string())?;
        done += chunk.len() as u64;
        if let Ok(mut restore) = shared.lock() {
            restore.bytes_done = done;
        }
        Ok(())
    };
    runtime.block_on(async {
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
                Ok(())
            }
            Source::Transfer(transfer_id) => {
                let mut stream = flux_download(transfer_id).await?;
                while let Some(chunk) = stream.message().await.map_err(|status| {
                    format!("The download from Flux failed: {}", status.message())
                })? {
                    write(&chunk.data)?;
                }
                Ok(())
            }
        }
    })?;
    output
        .sync_all()
        .map_err(|_| "The archive could not be written to the Node.".to_string())?;
    if archive_bytes > 0 && done != archive_bytes {
        return Err(format!(
            "The archive has {done} bytes, but the backup recorded {archive_bytes}."
        ));
    }
    if hex(&hasher.finalize()) != sha256 {
        return Err("The checksum of the archive does not match the backup.".into());
    }
    Ok(())
}

/// Opens the stream of a Flux transfer on the current connection.
pub(crate) async fn flux_download(
    transfer_id: &str,
) -> Result<tonic::Streaming<sentinel_protocol::control::v1::DownloadChunk>, String> {
    let link = crate::connection::current_flux_link()
        .ok_or_else(|| "Sentinel is not connected to Flux.".to_string())?;
    let mut client = sentinel_protocol::control::v1::agent_client::AgentClient::new(link.channel)
        .max_decoding_message_size(DOWNLOAD_MESSAGE_LIMIT);
    let mut request = tonic::Request::new(sentinel_protocol::control::v1::DownloadRequest {
        transfer_id: transfer_id.to_string(),
    });
    let authorization =
        tonic::metadata::MetadataValue::try_from(format!("Bearer {}", link.credential))
            .map_err(|_| "The Flux credential is invalid.".to_string())?;
    request
        .metadata_mut()
        .insert("authorization", authorization);
    client
        .download(request)
        .await
        .map(tonic::Response::into_inner)
        .map_err(|status| format!("Flux refused the download: {}", status.message()))
}

/// The program that decompresses the archive to its stdout, if any.
fn decompressor(compression: Compression, file: &Path) -> Option<(Command, &'static str)> {
    let (program, arguments): (&'static str, &[&str]) = match compression {
        Compression::None => return None,
        Compression::Gzip => ("gzip", &["-d", "-c"]),
        Compression::Zstd => ("zstd", &["-d", "-q", "-c"]),
    };
    let mut command = Command::new(program);
    command.args(arguments).arg(file);
    Some((command, program))
}

/// Streams the archive, decompressed by `compression`, into the restore
/// command in the container.
fn apply(
    podman: &Path,
    id: &str,
    script: &str,
    arguments: &[String],
    file: &Path,
    compression: Compression,
) -> Result<(), String> {
    let (mut decompress, input) = match decompressor(compression, file) {
        Some((mut command, program)) => {
            let mut child = spawn(
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped()),
                program,
            )?;
            let errors = drain(child.stderr.take());
            let Some(archive) = child.stdout.take() else {
                kill(&mut child);
                return Err(format!("{program} could not be started."));
            };
            (Some((child, errors, program)), Stdio::from(archive))
        }
        None => (
            None,
            Stdio::from(
                std::fs::File::open(file)
                    .map_err(|_| "The archive could not be read.".to_string())?,
            ),
        ),
    };
    let mut restore = match spawn(
        Command::new(podman)
            .args(["exec", "-i", id, "sh", "-c", script, "sh"])
            .args(arguments)
            .stdin(input)
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        "podman",
    ) {
        Ok(restore) => restore,
        Err(error) => {
            if let Some((child, _, _)) = decompress.as_mut() {
                kill(child);
            }
            return Err(error);
        }
    };
    let restore_errors = drain(restore.stderr.take());
    let restore_status = restore.wait();
    if let Some((mut child, errors, program)) = decompress {
        let status = child.wait();
        let errors = errors.join().unwrap_or_default();
        if !status.is_ok_and(|status| status.success()) {
            return Err(format!("{program} failed: {errors}"));
        }
    }
    let restore_errors = restore_errors.join().unwrap_or_default();
    if !restore_status.is_ok_and(|status| status.success()) {
        return Err(format!("The restore command failed: {restore_errors}"));
    }
    Ok(())
}
