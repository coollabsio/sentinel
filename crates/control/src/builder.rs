//! Image builds on this Node (decision 0006).
//!
//! `builder.reconcile.v1` runs rootless BuildKit as the `coolify-buildkitd`
//! container. Its uid range starts at [`UID_BASE`], so no process of a build
//! runs as a real host user. `image.build.v1` starts one `coolify-build-<id>`
//! container with the same uid range; it clones the commit and builds through
//! the BuildKit socket. Coolify follows it with `container.list` and
//! `container.logs`, so a build never holds the command executor.
//!
//! A build targets a `localhost/` image or a tag in an external registry. For
//! a `localhost/` image, the build writes a docker archive to a per-build
//! directory, and `image.load.v1` loads it into the Podman store. Other Nodes
//! fetch it from there (`image_transfer.rs`).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use sentinel_protocol::control::v1::{
    BuilderReconcileRequest, BuilderReconcileResult, ImageBuildRequest, ImageBuildResult,
    ImageLoadRequest, ImageLoadResult,
};

use crate::commands::{PODMAN_DEPLOY_TIMEOUT, PODMAN_QUERY_TIMEOUT, podman_failure};
use crate::network::{hash, output_with_timeout, write_if_changed};
use crate::registry::{
    CONFIG_HASH_LABEL, SERVICE_LABEL, remove_container_and_volume, running_with_hash, stderr_or,
};

/// BuildKit v0.34.1, rootless, multi-architecture index.
pub(crate) const BUILDKIT_IMAGE: &str = "docker.io/moby/buildkit:v0.34.1-rootless@sha256:f68752a5a94acfcdad2d07867b7075601a421638e17fc5f28efc1c814d0c4f89";
pub(crate) const BUILDKIT_CONTAINER: &str = "coolify-buildkitd";
pub(crate) const BUILD_LABEL: &str = "coolify.build";
const BUILDKIT_VOLUME: &str = "coolify-buildkit";
/// Container uid 0 is host uid 2,000,000,000. The rootless BuildKit user
/// (container uid 1000) and its sub-uids stay far away from host users.
pub(crate) const UID_BASE: u32 = 2_000_000_000;
pub(crate) const UID_COUNT: u32 = 262_144;
const BUILD_USER: u32 = 1_000;
const BUILDER_DIR: &str = "etc/coolify/builder";
/// Persistent, so the socket mount exists again after a reboot.
const SOCKET_DIR: &str = "var/lib/coolify/builder/run";
/// Host tmpfs for the inputs of a running build that must not reach the disk:
/// the Git credential (decision 0011), the push login, the build-time
/// variables (decision 0012), and an inline Dockerfile.
const BUILD_INPUT_DIR: &str = "run/coolify-build-git";
/// Where the build container sees the credential file, read-only.
const GIT_CREDENTIAL_MOUNT: &str = "/run/coolify-git";
/// Where the build container sees the variables and an inline Dockerfile,
/// read-only. Matches the entrypoint.
const BUILD_INPUT_MOUNT: &str = "/run/coolify-build";
const BUILD_ARGS: &str = "args";
const BUILD_SECRETS: &str = "secrets";
const INLINE_DOCKERFILE: &str = "dockerfile";
const MAX_BUILD_VARIABLES: usize = 128;
const MAX_BUILD_VARIABLE_BYTES: usize = 64 * 1024;
const MAX_INLINE_DOCKERFILE_BYTES: usize = 128 * 1024;
const APPARMOR_PROFILE: &str = "coolify-buildkit";
const APPARMOR_PROFILE_PATH: &str = "etc/apparmor.d/coolify-buildkit";
const DEFAULT_CACHE_PERCENT: u64 = 20;
/// BuildKit gets this share of the memory of the Node when Coolify sends no
/// limit (decision 0035 of Coolify).
const DEFAULT_MEMORY_PERCENT: u64 = 50;
const MIN_MEMORY_LIMIT: u64 = 256 * 1024 * 1024;
/// Half of the default CPU weight: builds use idle CPU, and workloads get the
/// CPU first when the Node is busy.
const BUILDKIT_CPU_SHARES: &str = "512";
const BUILDKIT_PIDS_LIMIT: &str = "4096";
/// The build container only clones, prepares, and calls `buildctl`. The `RUN`
/// steps run in BuildKit.
const BUILD_CONTAINER_MEMORY: &str = "1g";
const BUILD_CONTAINER_CPUS: &str = "1";
const BUILD_CONTAINER_PIDS_LIMIT: &str = "1024";
pub(crate) const BUILDER_BUSY: &str = "The builder is busy.";
/// One directory per local build. It holds the docker archive until
/// `image.load.v1` loads it.
const OUTPUT_DIR: &str = "var/lib/coolify/builder/out";
/// Where the build container writes the archive. Matches the entrypoint.
const OUTPUT_MOUNT: &str = "/coolify/out";
const ARCHIVE_FILE: &str = "image.tar";
/// A build output that no build loaded after this time is removed.
const STALE_OUTPUT_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// A build image with this prefix stays on the builder Node.
pub(crate) const LOCAL_IMAGE_PREFIX: &str = "localhost/";

fn builder_dir(root: &Path) -> PathBuf {
    root.join(BUILDER_DIR)
}

fn socket_dir(root: &Path) -> PathBuf {
    root.join(SOCKET_DIR)
}

fn output_dir(root: &Path, build_id: &str) -> PathBuf {
    root.join(OUTPUT_DIR).join(build_id)
}

fn is_local_image(image: &str) -> bool {
    image.starts_with(LOCAL_IMAGE_PREFIX)
}

fn valid_build_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

/// The part after `localhost/`: `<repository>:<tag>`, without a digest.
fn build_target(image: &str) -> Option<&str> {
    let target = image.strip_prefix(LOCAL_IMAGE_PREFIX)?;
    let valid = !target.is_empty()
        && !target.starts_with('-')
        && target.len() <= 2_048
        && target
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-/:".contains(character))
        && target.contains(':');
    valid.then_some(target)
}

/// "localhost/<repository>:<tag>".
pub(crate) fn valid_local_image(image: &str) -> bool {
    build_target(image).is_some()
}

fn uid_map() -> [String; 4] {
    let map = format!("0:{UID_BASE}:{UID_COUNT}");
    ["--uidmap".into(), map.clone(), "--gidmap".into(), map]
}

pub(crate) fn buildkitd_config(max_used_space_bytes: u64) -> String {
    let reserved = (max_used_space_bytes / 4).min(10 * 1024 * 1024 * 1024);
    // BuildKit removes cache until 10% of the disk is free, so the cache never
    // fills the disk of the workloads.
    format!(
        "[worker.oci]\n  gc = true\n  maxUsedSpace = \"{max_used_space_bytes}\"\n  reservedSpace = \"{reserved}\"\n  minFreeSpace = \"10%\"\n"
    )
}

/// Ubuntu 24.04 blocks unprivileged user namespaces through AppArmor. The
/// profile allows them for BuildKit only; it does not change the host sysctl.
/// Returns whether the container must use the profile.
fn ensure_apparmor_profile(root: &Path) -> Result<bool, String> {
    if !root.join("sys/kernel/security/apparmor").exists() {
        return Ok(false);
    }
    let profile = format!(
        "abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile {APPARMOR_PROFILE} flags=(unconfined) {{\n  userns,\n}}\n"
    );
    let path = root.join(APPARMOR_PROFILE_PATH);
    let changed = write_if_changed(&path, profile.as_bytes(), 0o644)?;
    let loaded = std::fs::read_to_string(root.join("sys/kernel/security/apparmor/profiles"))
        .is_ok_and(|profiles| {
            profiles
                .lines()
                .any(|line| line.starts_with(&format!("{APPARMOR_PROFILE} ")))
        });
    if changed || !loaded {
        crate::network::run(
            Command::new("apparmor_parser").arg("-r").arg(&path),
            "AppArmor could not load the BuildKit profile.",
        )?;
    }
    Ok(true)
}

fn remove_apparmor_profile(root: &Path) {
    let path = root.join(APPARMOR_PROFILE_PATH);
    if path.exists() {
        let _ = output_with_timeout(
            Command::new("apparmor_parser").arg("-R").arg(&path),
            PODMAN_QUERY_TIMEOUT,
        );
        let _ = std::fs::remove_file(path);
    }
}

fn root_disk_bytes() -> u64 {
    sysinfo::Disks::new_with_refreshed_list()
        .list()
        .iter()
        .find(|disk| disk.mount_point() == Path::new("/"))
        .map_or(0, |disk| disk.total_space())
}

fn host_memory_bytes() -> u64 {
    let mut system = sysinfo::System::new();
    system.refresh_memory();
    system.total_memory()
}

/// The memory limit of BuildKit: the requested value, or 50% of the Node.
pub(crate) fn buildkit_memory_limit(requested: u64, host_memory: u64) -> Result<u64, String> {
    let limit = match requested {
        0 => host_memory * DEFAULT_MEMORY_PERCENT / 100,
        value => value,
    };
    if limit < MIN_MEMORY_LIMIT || (host_memory > 0 && limit > host_memory) {
        return Err(
            "The memory limit of the builder must be between 256 MiB and the memory of the Node."
                .into(),
        );
    }
    Ok(limit)
}

/// `--cpus` of BuildKit, or None without a limit.
pub(crate) fn buildkit_cpus(millis: u32, host_cpus: usize) -> Result<Option<String>, String> {
    if millis == 0 {
        return Ok(None);
    }
    if millis < 100 || u64::from(millis) > host_cpus as u64 * 1000 {
        return Err(
            "The CPU limit of the builder must be between 0.1 and the CPUs of the Node.".into(),
        );
    }
    Ok(Some(format!("{}.{:03}", millis / 1000, millis % 1000)))
}

/// The arguments of `podman run` that limit `coolify-buildkitd`.
pub(crate) fn buildkit_limit_arguments(memory_limit: u64, cpus: Option<&str>) -> Vec<String> {
    let mut arguments: Vec<String> = vec![
        "--memory".into(),
        memory_limit.to_string(),
        // No swap above the limit: the kernel stops BuildKit instead of
        // slowing down the workloads of the Node.
        "--memory-swap".into(),
        memory_limit.to_string(),
        "--cpu-shares".into(),
        BUILDKIT_CPU_SHARES.into(),
        "--pids-limit".into(),
        BUILDKIT_PIDS_LIMIT.into(),
    ];
    if let Some(cpus) = cpus {
        arguments.extend(["--cpus".into(), cpus.into()]);
    }
    arguments
}

/// The names of the build containers that run now.
fn running_builds(podman: &Path) -> Result<Vec<String>, String> {
    let output = output_with_timeout(
        Command::new(podman).args([
            "ps",
            "--filter",
            &format!("label={BUILD_LABEL}"),
            "--format",
            "{{.Names}}",
        ]),
        PODMAN_QUERY_TIMEOUT,
    )
    .map_err(|error| podman_failure(&error))?;
    if !output.status.success() {
        return Err(stderr_or(
            &output.stderr,
            "Podman could not list the builds.",
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect())
}

/// Whether a build may start: fewer than `max` other builds run. 0 does not check.
pub(crate) fn builder_has_slot(running: &[String], own_name: &str, max: u32) -> bool {
    max == 0
        || running
            .iter()
            .filter(|name| name.as_str() != own_name)
            .count()
            < max as usize
}

fn container_running(podman: &Path, name: &str) -> bool {
    output_with_timeout(
        Command::new(podman).args([
            "container",
            "inspect",
            "--format",
            "{{.State.Running}}",
            name,
        ]),
        PODMAN_QUERY_TIMEOUT,
    )
    .is_ok_and(|output| {
        output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "true"
    })
}

fn own_by_build_user(path: &Path) -> Result<(), String> {
    std::os::unix::fs::chown(
        path,
        Some(UID_BASE + BUILD_USER),
        Some(UID_BASE + BUILD_USER),
    )
    .map_err(|_| "The builder files could not be given to the build user.".to_string())
}

pub(crate) fn reconcile(
    root: &Path,
    podman: &Path,
    request: &BuilderReconcileRequest,
) -> Result<BuilderReconcileResult, String> {
    if !request.enabled {
        remove_container_and_volume(podman, BUILDKIT_CONTAINER, BUILDKIT_VOLUME)?;
        remove_apparmor_profile(root);
        for dir in [builder_dir(root), socket_dir(root)] {
            match std::fs::remove_dir_all(dir) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("The builder files could not be removed.".into()),
            }
        }
        return Ok(BuilderReconcileResult {
            enabled: false,
            running: false,
            apparmor_profile: false,
            replace_pending: false,
            memory_limit_bytes: 0,
        });
    }

    let apparmor_profile = ensure_apparmor_profile(root)?;
    let max_used_space = match request.max_used_space_bytes {
        0 => root_disk_bytes() * DEFAULT_CACHE_PERCENT / 100,
        value => value,
    };
    if max_used_space < 1024 * 1024 * 1024 {
        return Err("The build cache limit must be at least 1 GiB.".into());
    }

    let memory_limit = buildkit_memory_limit(request.memory_limit_bytes, host_memory_bytes())?;
    let host_cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let cpus = buildkit_cpus(request.cpu_limit_millis, host_cpus)?;
    let limits = buildkit_limit_arguments(memory_limit, cpus.as_deref());

    let dir = builder_dir(root);
    let config = buildkitd_config(max_used_space);
    write_if_changed(&dir.join("buildkitd.toml"), config.as_bytes(), 0o644)?;
    let sockets = socket_dir(root);
    std::fs::create_dir_all(&sockets)
        .map_err(|_| "The BuildKit socket directory could not be created.")?;
    own_by_build_user(&sockets)?;

    let mut fingerprint = config.into_bytes();
    fingerprint.extend_from_slice(BUILDKIT_IMAGE.as_bytes());
    fingerprint.push(u8::from(apparmor_profile));
    fingerprint.extend_from_slice(limits.join(" ").as_bytes());
    let config_hash = hash(&fingerprint);
    if !running_with_hash(podman, BUILDKIT_CONTAINER, &config_hash) {
        // A replace stops every build in BuildKit. A running BuildKit keeps
        // its old settings until its builds end; Coolify starts no new build
        // on this Node meanwhile and reconciles again.
        if container_running(podman, BUILDKIT_CONTAINER) && !running_builds(podman)?.is_empty() {
            return Ok(BuilderReconcileResult {
                enabled: true,
                running: true,
                apparmor_profile,
                replace_pending: true,
                memory_limit_bytes: memory_limit,
            });
        }
        let mut arguments: Vec<String> = vec![
            "run".into(),
            "--detach".into(),
            "--replace".into(),
            "--pull".into(),
            "missing".into(),
            "--name".into(),
            BUILDKIT_CONTAINER.into(),
            "--restart".into(),
            "always".into(),
            "--label".into(),
            "coolify.managed=true".into(),
            "--label".into(),
            format!("{SERVICE_LABEL}=buildkitd"),
            "--label".into(),
            format!("{CONFIG_HASH_LABEL}={config_hash}"),
            // Pulls of base images use the resolver and routes of the host.
            "--network".into(),
            "host".into(),
        ];
        arguments.extend(uid_map());
        arguments.extend(limits);
        arguments.extend([
            "--security-opt".into(),
            "seccomp=unconfined".into(),
            "--security-opt".into(),
            "systempaths=unconfined".into(),
            "--device".into(),
            "/dev/fuse".into(),
        ]);
        if apparmor_profile {
            arguments.extend([
                "--security-opt".into(),
                format!("apparmor={APPARMOR_PROFILE}"),
            ]);
        }
        arguments.extend([
            "--volume".into(),
            format!("{BUILDKIT_VOLUME}:/home/user/.local/share/buildkit"),
            "--volume".into(),
            format!("{}:/run/buildkit", sockets.display()),
            "--volume".into(),
            format!(
                "{}:/etc/coolify/buildkitd.toml:ro",
                dir.join("buildkitd.toml").display()
            ),
            BUILDKIT_IMAGE.into(),
            "--addr".into(),
            "unix:///run/buildkit/buildkitd.sock".into(),
            "--config".into(),
            "/etc/coolify/buildkitd.toml".into(),
        ]);
        let output =
            output_with_timeout(Command::new(podman).args(arguments), PODMAN_DEPLOY_TIMEOUT)
                .map_err(|error| podman_failure(&error))?;
        if !output.status.success() {
            return Err(stderr_or(
                &output.stderr,
                "Podman could not start BuildKit.",
            ));
        }
    }
    Ok(BuilderReconcileResult {
        enabled: true,
        running: true,
        apparmor_profile,
        replace_pending: false,
        memory_limit_bytes: memory_limit,
    })
}

pub(crate) fn build_container_name(build_id: &str) -> String {
    format!("coolify-build-{build_id}")
}

fn valid_relative_path(value: &str) -> bool {
    value.len() <= 512
        && !value.starts_with('/')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-/".contains(character))
        && value
            .split('/')
            .all(|segment| segment != ".." && !segment.starts_with('-'))
}

/// The Git credential of one build (decision 0011).
#[derive(Clone, Copy)]
enum GitCredential<'a> {
    None,
    /// An empty username is "x-access-token".
    HttpsToken {
        token: &'a str,
        username: &'a str,
    },
    SshKey(&'a str),
}

impl<'a> GitCredential<'a> {
    fn of(request: &'a ImageBuildRequest) -> Result<Self, String> {
        let username = request.git_https_username.as_str();
        if !username.is_empty() {
            if request.git_https_token.is_empty() {
                return Err("A Git HTTPS username needs a Git HTTPS token.".into());
            }
            if !valid_https_username(username) {
                return Err(
                    "The Git HTTPS username must be 1 to 64 ASCII letters, digits, `.`, `_`, or `-`."
                        .into(),
                );
            }
        }
        match (
            request.git_https_token.as_str(),
            request.git_ssh_private_key.as_str(),
        ) {
            ("", "") => Ok(Self::None),
            (token, "") if valid_https_token(token) => Ok(Self::HttpsToken { token, username }),
            ("", key) if valid_ssh_private_key(key) => Ok(Self::SshKey(key)),
            ("", _) => Err("The Git SSH private key is invalid.".into()),
            (_, "") => Err("The Git HTTPS token is invalid.".into()),
            _ => Err("A build takes at most one Git credential.".into()),
        }
    }

    /// The file names under [`GIT_CREDENTIAL_MOUNT`] and their contents; the
    /// entrypoint picks the Git transport by the file that exists.
    fn files(self) -> Vec<(&'static str, String)> {
        match self {
            Self::None => vec![],
            Self::HttpsToken { token, username } => {
                let mut files = vec![("token", token.to_string())];
                if !username.is_empty() {
                    files.push(("username", username.to_string()));
                }
                files
            }
            // OpenSSH needs the final newline and no carriage returns.
            Self::SshKey(key) => vec![("ssh-key", format!("{}\n", key.replace('\r', "").trim()))],
        }
    }
}

/// The helper of the entrypoint prints it after `username=`, so no character
/// may end the line or reach the shell.
fn valid_https_username(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
}

fn valid_https_token(value: &str) -> bool {
    (1..=1_024).contains(&value.len())
        && value.chars().all(|character| character.is_ascii_graphic())
}

fn valid_ssh_private_key(value: &str) -> bool {
    let key = value.trim();
    key.len() <= 16_384
        && key.starts_with("-----BEGIN ")
        && key
            .lines()
            .next()
            .is_some_and(|line| line.ends_with("PRIVATE KEY-----"))
        && key.ends_with("PRIVATE KEY-----")
        && key
            .chars()
            .all(|character| character.is_ascii_graphic() || " \r\n".contains(character))
}

fn valid_url_path(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._~/%+".contains(character))
}

fn valid_ssh_user(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._".contains(character))
}

fn valid_ssh_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.starts_with(['-', '.'])
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-.".contains(character))
}

/// `https://host/path` without user info. Only these characters, so no
/// newline and no `-` prefix reaches Git.
fn valid_repository_url(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    value.len() <= 2_048
        && !host.is_empty()
        && !host.contains('@')
        && rest.contains('/')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._~/:%+".contains(character))
}

/// `ssh://[user@]host[:port]/path` or the scp-like `user@host:path`.
fn valid_ssh_repository_url(value: &str) -> bool {
    if value.len() > 2_048 {
        return false;
    }
    if let Some(rest) = value.strip_prefix("ssh://") {
        let Some((authority, path)) = rest.split_once('/') else {
            return false;
        };
        let host_port = match authority.split_once('@') {
            Some((user, host_port)) if valid_ssh_user(user) => host_port,
            Some(_) => return false,
            None => authority,
        };
        let host = match host_port.split_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok_and(|port| port > 0) => host,
            Some(_) => return false,
            None => host_port,
        };
        return valid_ssh_host(host) && valid_url_path(path);
    }
    let Some((user, rest)) = value.split_once('@') else {
        return false;
    };
    let Some((host, path)) = rest.split_once(':') else {
        return false;
    };
    valid_ssh_user(user) && valid_ssh_host(host) && valid_url_path(path)
}

pub(crate) fn validate_build(request: &ImageBuildRequest) -> Result<(), String> {
    let image_valid = |value: &str| {
        !value.is_empty()
            && !value.starts_with('-')
            && value.len() <= 2_048
            && value
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "._-/:@".contains(character))
    };
    if !valid_build_id(&request.build_id) {
        return Err("The build ID is invalid.".into());
    }
    if !image_valid(&request.builder_image) {
        return Err("The builder image is invalid.".into());
    }
    validate_variables(request)?;
    validate_target_stage(request)?;
    validate_static_root(request)?;
    if !request.dockerfile_content.is_empty() {
        validate_inline_dockerfile(request)?;
    } else {
        validate_git_source(request)?;
    }
    let external = is_external_tag(&request.image);
    if build_target(&request.image).is_none() && !external {
        return Err("The build image must be a localhost/ image or a tag in a registry.".into());
    }
    if crate::registry::validate_login(&request.image_username, &request.image_password)?
        && !external
    {
        return Err("An image login needs an image in a registry.".into());
    }
    validate_push(request)
}

/// A tag in a registry, not in the local store.
fn is_external_tag(image: &str) -> bool {
    let repository_end = image.rfind('/').map_or(0, |slash| slash + 1);
    !image.starts_with('-')
        && image.len() <= 2_048
        && image
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-/:".contains(character))
        && image[repository_end..].contains(':')
        && !is_local_image(image)
}

/// An inline Dockerfile has no repository, so no Git field may be set.
fn validate_inline_dockerfile(request: &ImageBuildRequest) -> Result<(), String> {
    if request.dockerfile_content.len() > MAX_INLINE_DOCKERFILE_BYTES
        || request.dockerfile_content.contains('\0')
    {
        return Err("The Dockerfile must be text of at most 128 KiB.".into());
    }
    let git_fields = [
        &request.repository_url,
        &request.commit_sha,
        &request.base_directory,
        &request.dockerfile_path,
        &request.git_https_token,
        &request.git_https_username,
        &request.git_ssh_private_key,
    ];
    if request.source_type != "dockerfile" || git_fields.iter().any(|field| !field.is_empty()) {
        return Err("A build from an inline Dockerfile takes no repository.".into());
    }
    Ok(())
}

/// The stage becomes a BuildKit option value, so only this set.
fn validate_target_stage(request: &ImageBuildRequest) -> Result<(), String> {
    let stage = request.target.as_str();
    if stage.is_empty() {
        return Ok(());
    }
    if request.source_type != "dockerfile" {
        return Err("A build target needs the dockerfile source type.".into());
    }
    let valid = stage.len() <= 128
        && stage.starts_with(|character: char| character.is_ascii_alphanumeric())
        && stage
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_.-".contains(character));
    if !valid {
        return Err(format!(
            "The build target {stage:?} is invalid. Use at most 128 letters, digits, _, ., and -, starting with a letter or digit."
        ));
    }
    Ok(())
}

/// The publish directory of a build that serves files only. The same path
/// rules as `base_directory`.
fn validate_static_root(request: &ImageBuildRequest) -> Result<(), String> {
    let root = request.static_root.as_str();
    if root.is_empty() {
        return Ok(());
    }
    if request.source_type != "railpack" {
        return Err("A static build needs the railpack source type.".into());
    }
    if !valid_relative_path(root) {
        return Err(format!(
            "The publish directory {root:?} is invalid. Use . or a relative path without .. or a leading -."
        ));
    }
    Ok(())
}

fn valid_build_variable_key(key: &str) -> bool {
    (1..=255).contains(&key.len())
        && !key.starts_with(|character: char| character.is_ascii_digit())
        && key
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// The keys become file names and BuildKit option values, so only this set.
/// A build arg is a command argument inside the build container, so no NUL.
fn validate_variables(request: &ImageBuildRequest) -> Result<(), String> {
    for (variables, kind) in [
        (&request.build_args, "build arg"),
        (&request.build_secrets, "build secret"),
    ] {
        if variables.len() > MAX_BUILD_VARIABLES {
            return Err(format!(
                "A build takes at most {MAX_BUILD_VARIABLES} of each build-time variable kind."
            ));
        }
        for (key, value) in variables {
            if !valid_build_variable_key(key) {
                return Err(format!(
                    "The {kind} name {key:?} is invalid. Use letters, digits, and _, not starting with a digit."
                ));
            }
            if value.len() > MAX_BUILD_VARIABLE_BYTES {
                return Err(format!("The {kind} {key} is larger than 64 KiB."));
            }
            if kind == "build arg" && value.contains('\0') {
                return Err(format!("The build arg {key} contains a NUL character."));
            }
        }
    }
    if let Some(key) = request
        .build_args
        .keys()
        .find(|key| request.build_secrets.contains_key(*key))
    {
        return Err(format!("{key} is both a build arg and a build secret."));
    }
    Ok(())
}

fn validate_git_source(request: &ImageBuildRequest) -> Result<(), String> {
    match GitCredential::of(request)? {
        GitCredential::None if !valid_repository_url(&request.repository_url) => {
            return Err(
                "The repository URL must be a public https:// URL without credentials.".into(),
            );
        }
        GitCredential::HttpsToken { .. } if !valid_repository_url(&request.repository_url) => {
            return Err("The repository URL must be an https:// URL without credentials.".into());
        }
        GitCredential::SshKey(_)
            if !valid_repository_url(&request.repository_url)
                && !valid_ssh_repository_url(&request.repository_url) =>
        {
            return Err(
                "The repository URL must be an https://, ssh://, or user@host:path URL without a password.".into(),
            );
        }
        _ => {}
    }
    if !matches!(request.commit_sha.len(), 40 | 64)
        || !request
            .commit_sha
            .chars()
            .all(|character| matches!(character, '0'..='9' | 'a'..='f'))
    {
        return Err("The commit SHA is invalid.".into());
    }
    match request.source_type.as_str() {
        "dockerfile" => {}
        "railpack" if request.dockerfile_path.is_empty() => {}
        _ => return Err("The build source type is invalid.".into()),
    }
    if !valid_relative_path(&request.base_directory)
        || !valid_relative_path(&request.dockerfile_path)
    {
        return Err("A build path is invalid.".into());
    }
    Ok(())
}

/// The optional external target (`image.build.external_push.v1`): a tag in a
/// registry, with an optional login for that registry.
fn validate_push(request: &ImageBuildRequest) -> Result<(), String> {
    let has_login =
        crate::registry::validate_login(&request.push_username, &request.push_password)?;
    let image = request.push_image.as_str();
    if image.is_empty() {
        return if has_login {
            Err("A push login needs a push image.".into())
        } else {
            Ok(())
        };
    }
    if !is_external_tag(image) {
        return Err("The push image must be a tag in a registry.".into());
    }
    Ok(())
}

const PUSH_LOGIN_FILE: &str = "push-config.json";
const PUSH_LOGIN_MOUNT: &str = "/run/coolify-push";
const IMAGE_LOGIN_FILE: &str = "image-config.json";
const IMAGE_LOGIN_MOUNT: &str = "/run/coolify-image";

/// One directory per build under the host `/run` (tmpfs), so an input never
/// reaches the disk and is gone after a reboot.
fn build_input_dir(root: &Path, build_id: &str) -> PathBuf {
    root.join(BUILD_INPUT_DIR).join(build_id)
}

/// Creates the 0700 input directory of root, or one of its subdirectories,
/// which the build container mounts and so belongs to the build user.
fn create_input_dir(path: &Path, owned_by_build_user: bool) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|_| "The build inputs could not be written.".to_string())?;
    if owned_by_build_user {
        own_by_build_user(path)?;
    }
    Ok(())
}

/// Writes one new file, 0600 and owned by the build user.
fn write_input_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let error = || "The build inputs could not be written.".to_string();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| error())?;
    file.write_all(contents).map_err(|_| error())?;
    own_by_build_user(path)
}

/// Writes every input of a build to its directory on tmpfs. Returns whether
/// the build has one, so the caller deletes them when the build ends.
fn write_build_inputs(root: &Path, request: &ImageBuildRequest) -> Result<bool, String> {
    remove_build_inputs(root, &request.build_id);
    let dir = build_input_dir(root, &request.build_id);
    let credential = GitCredential::of(request)?;
    let mut wrote = false;
    let mut write = |relative: &str, contents: &[u8]| -> Result<(), String> {
        create_input_dir(&dir, false)?;
        wrote = true;
        write_input_file(&dir.join(relative), contents)
    };
    for (file_name, contents) in credential.files() {
        write(file_name, contents.as_bytes())?;
    }
    if !request.push_username.is_empty() {
        write(
            PUSH_LOGIN_FILE,
            &crate::registry::login_auth_file(
                &crate::registry::image_registry_host(&request.push_image),
                &request.push_username,
                &request.push_password,
            ),
        )?;
    }
    if !request.image_username.is_empty() {
        write(
            IMAGE_LOGIN_FILE,
            &crate::registry::login_auth_file(
                &crate::registry::image_registry_host(&request.image),
                &request.image_username,
                &request.image_password,
            ),
        )?;
    }
    for (subdir, variables) in [
        (BUILD_ARGS, &request.build_args),
        (BUILD_SECRETS, &request.build_secrets),
    ] {
        if variables.is_empty() {
            continue;
        }
        create_input_dir(&dir, false)?;
        create_input_dir(&dir.join(subdir), true)?;
        for (key, value) in variables {
            write(&format!("{subdir}/{key}"), value.as_bytes())?;
        }
    }
    if !request.dockerfile_content.is_empty() {
        create_input_dir(&dir, false)?;
        create_input_dir(&dir.join(INLINE_DOCKERFILE), true)?;
        write(
            &format!("{INLINE_DOCKERFILE}/Dockerfile"),
            request.dockerfile_content.as_bytes(),
        )?;
    }
    Ok(wrote)
}

fn remove_build_inputs(root: &Path, build_id: &str) {
    match std::fs::remove_dir_all(build_input_dir(root, build_id)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(%error, build_id, "could not remove the Git credential of a build")
        }
    }
}

/// Deletes the credential of a build once its container is no longer running:
/// it exited, was stopped (a cancel), or was removed. `podman wait` returns at
/// once for a container that is already gone.
fn remove_build_inputs_after_build(root: &Path, podman: &Path, build_id: &str) {
    let (root, podman, build_id) = (
        root.to_path_buf(),
        podman.to_path_buf(),
        build_id.to_string(),
    );
    std::thread::spawn(move || {
        let _ = Command::new(&podman)
            .args(["wait", &build_container_name(&build_id)])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        remove_build_inputs(&root, &build_id);
    });
}

/// Watches the credentials that an earlier Sentinel process wrote, so they
/// are deleted when their builds end.
pub(crate) fn remove_build_inputs_after_builds(root: &Path, podman: &Path) {
    let Ok(entries) = std::fs::read_dir(root.join(BUILD_INPUT_DIR)) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(build_id) = entry.file_name().to_str() {
            remove_build_inputs_after_build(root, podman, build_id);
        }
    }
}

pub(crate) fn build_arguments(root: &Path, request: &ImageBuildRequest) -> Vec<String> {
    let name = build_container_name(&request.build_id);
    let mut arguments: Vec<String> = vec![
        "run".into(),
        "--detach".into(),
        "--pull".into(),
        "missing".into(),
        "--name".into(),
        name,
        "--restart".into(),
        "no".into(),
        "--label".into(),
        format!("{BUILD_LABEL}={}", request.build_id),
        "--memory".into(),
        BUILD_CONTAINER_MEMORY.into(),
        "--cpus".into(),
        BUILD_CONTAINER_CPUS.into(),
        "--pids-limit".into(),
        BUILD_CONTAINER_PIDS_LIMIT.into(),
    ];
    arguments.extend(uid_map());
    arguments.extend([
        "--user".into(),
        format!("{BUILD_USER}:{BUILD_USER}"),
        "--cap-drop".into(),
        "all".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--env".into(),
        "BUILDKIT_HOST=unix:///run/buildkit/buildkitd.sock".into(),
        // No login: a build without `image_username` or `push_username`
        // pulls and pushes anonymously. BuildKit creates this directory, so it
        // must be writable. The entrypoint reads this variable under `set -u`.
        "--env".into(),
        "DOCKER_CONFIG=/home/build/.docker".into(),
        "--volume".into(),
        format!("{}:/run/buildkit", socket_dir(root).display()),
    ]);
    for (file_name, _) in GitCredential::of(request)
        .map(GitCredential::files)
        .unwrap_or_default()
    {
        arguments.extend([
            "--volume".into(),
            format!(
                "{}:{GIT_CREDENTIAL_MOUNT}/{file_name}:ro",
                build_input_dir(root, &request.build_id)
                    .join(file_name)
                    .display()
            ),
        ]);
    }
    if !request.push_username.is_empty() {
        arguments.extend([
            "--volume".into(),
            format!(
                "{}:{PUSH_LOGIN_MOUNT}/config.json:ro",
                build_input_dir(root, &request.build_id)
                    .join(PUSH_LOGIN_FILE)
                    .display()
            ),
        ]);
    }
    if !request.image_username.is_empty() {
        arguments.extend([
            "--volume".into(),
            format!(
                "{}:{IMAGE_LOGIN_MOUNT}/config.json:ro",
                build_input_dir(root, &request.build_id)
                    .join(IMAGE_LOGIN_FILE)
                    .display()
            ),
        ]);
    }
    for (subdir, present) in [
        (BUILD_ARGS, !request.build_args.is_empty()),
        (BUILD_SECRETS, !request.build_secrets.is_empty()),
        (INLINE_DOCKERFILE, !request.dockerfile_content.is_empty()),
    ] {
        if present {
            arguments.extend([
                "--volume".into(),
                format!(
                    "{}:{BUILD_INPUT_MOUNT}/{subdir}:ro",
                    build_input_dir(root, &request.build_id)
                        .join(subdir)
                        .display()
                ),
            ]);
        }
    }
    if is_local_image(&request.image) {
        arguments.extend([
            "--volume".into(),
            format!(
                "{}:{OUTPUT_MOUNT}",
                output_dir(root, &request.build_id).display()
            ),
        ]);
    }
    arguments.push(request.builder_image.clone());
    if request.dockerfile_content.is_empty() {
        arguments.extend([
            "--repository".into(),
            request.repository_url.clone(),
            "--commit".into(),
            request.commit_sha.clone(),
        ]);
    }
    arguments.extend([
        "--type".into(),
        request.source_type.clone(),
        "--base-directory".into(),
        request.base_directory.clone(),
        "--dockerfile".into(),
        request.dockerfile_path.clone(),
        "--image".into(),
        request.image.clone(),
    ]);
    if !request.push_image.is_empty() {
        arguments.extend(["--push-image".into(), request.push_image.clone()]);
    }
    if !request.target.is_empty() {
        arguments.extend(["--target".into(), request.target.clone()]);
    }
    if !request.static_root.is_empty() {
        arguments.extend(["--static-root".into(), request.static_root.clone()]);
    }
    if request.untrusted_source {
        arguments.push("--untrusted-source".into());
    }
    if request.skip_submodules {
        arguments.push("--skip-submodules".into());
    }
    if request.skip_lfs {
        arguments.push("--skip-lfs".into());
    }
    if request.full_history {
        arguments.push("--full-history".into());
    }
    arguments
}

/// Starts the build container. A repeated request for the same build returns
/// the existing container instead of a second build.
pub(crate) fn start(
    root: &Path,
    podman: &Path,
    request: &ImageBuildRequest,
) -> Result<ImageBuildResult, String> {
    validate_build(request)?;
    let name = build_container_name(&request.build_id);
    let existing = output_with_timeout(
        Command::new(podman).args(["container", "inspect", "--format", "{{.Id}}", &name]),
        PODMAN_QUERY_TIMEOUT,
    )
    .map_err(|error| podman_failure(&error))?;
    if existing.status.success() {
        return Ok(ImageBuildResult {
            runtime_id: String::from_utf8_lossy(&existing.stdout).trim().into(),
            name,
        });
    }
    if !socket_dir(root).join("buildkitd.sock").exists() {
        return Err("BuildKit is not running on this Node.".into());
    }
    // The second check of the limit (decision 0035 of Coolify): Coolify
    // claims a slot first and puts the build back in its queue on this error.
    if request.max_concurrent_builds > 0
        && !builder_has_slot(
            &running_builds(podman)?,
            &name,
            request.max_concurrent_builds,
        )
    {
        return Err(BUILDER_BUSY.into());
    }
    let local = is_local_image(&request.image);
    if local {
        let dir = output_dir(root, &request.build_id);
        // Only the output of this build: another build on this Node can have
        // an archive that waits for its `image.load`.
        let _ = std::fs::remove_dir_all(&dir);
        remove_stale_outputs(root, podman, SystemTime::now());
        std::fs::create_dir_all(&dir)
            .map_err(|_| "The build output directory could not be created.")?;
        own_by_build_user(&dir)?;
    }
    let has_inputs = write_build_inputs(root, request).inspect_err(|_| {
        remove_build_inputs(root, &request.build_id);
    })?;
    let started = run_build(root, podman, request, name);
    if local && started.is_err() {
        let _ = std::fs::remove_dir_all(output_dir(root, &request.build_id));
    }
    if has_inputs {
        match &started {
            Ok(_) => remove_build_inputs_after_build(root, podman, &request.build_id),
            Err(_) => remove_build_inputs(root, &request.build_id),
        }
    }
    started
}

fn run_build(
    root: &Path,
    podman: &Path,
    request: &ImageBuildRequest,
    name: String,
) -> Result<ImageBuildResult, String> {
    let output = output_with_timeout(
        Command::new(podman).args(build_arguments(root, request)),
        PODMAN_DEPLOY_TIMEOUT,
    )
    .map_err(|error| podman_failure(&error))?;
    if !output.status.success() {
        return Err(stderr_or(
            &output.stderr,
            "Podman could not start the build.",
        ));
    }
    let runtime_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if runtime_id.is_empty() {
        return Err("Podman did not return a container ID.".into());
    }
    Ok(ImageBuildResult { runtime_id, name })
}

/// Deletes the output of builds that ended more than a day ago and were
/// never loaded: they failed, were cancelled, or Coolify did not load them.
/// A build runs at most a few hours and Coolify loads it right after, so the
/// age keeps every archive that waits for its load, also when several builds
/// run on this Node.
fn remove_stale_outputs(root: &Path, podman: &Path, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(root.join(OUTPUT_DIR)) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_stale_output(&entry.path(), now) {
            continue;
        }
        let Some(build_id) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let exists = output_with_timeout(
            Command::new(podman).args(["container", "exists", &build_container_name(&build_id)]),
            PODMAN_QUERY_TIMEOUT,
        )
        .is_ok_and(|output| output.status.success());
        if !exists {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn is_stale_output(path: &Path, now: SystemTime) -> bool {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|modified| {
            now.duration_since(modified)
                .is_ok_and(|age| age >= STALE_OUTPUT_AGE)
        })
}

pub(crate) fn validate_load(request: &ImageLoadRequest) -> Result<(), String> {
    if !valid_build_id(&request.build_id) {
        return Err("The build ID is invalid.".into());
    }
    if !valid_local_image(&request.image) {
        return Err("The image must be a localhost/ image.".into());
    }
    if !(1..=100).contains(&request.keep_tags) {
        return Err("keep_tags must be 1 to 100.".into());
    }
    Ok(())
}

/// The Podman image ID of `image`, `sha256:...`.
pub(crate) fn image_id(podman: &Path, image: &str) -> Option<String> {
    let output = output_with_timeout(
        Command::new(podman).args(["image", "inspect", "--format", "{{.Id}}", image]),
        PODMAN_QUERY_TIMEOUT,
    )
    .ok()?;
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && !id.is_empty()).then(|| format!("sha256:{id}"))
}

/// Loads the archive of a local build, then keeps the newest `keep_tags`
/// tags of its repository.
pub(crate) fn load(
    root: &Path,
    podman: &Path,
    request: &ImageLoadRequest,
) -> Result<ImageLoadResult, String> {
    validate_load(request)?;
    let dir = output_dir(root, &request.build_id);
    let archive = dir.join(ARCHIVE_FILE);
    if archive.is_file() {
        let output = output_with_timeout(
            Command::new(podman)
                .arg("load")
                .arg("--input")
                .arg(&archive),
            PODMAN_DEPLOY_TIMEOUT,
        )
        .map_err(|error| podman_failure(&error))?;
        if !output.status.success() {
            return Err(stderr_or(
                &output.stderr,
                "Podman could not load the build.",
            ));
        }
    }
    let Some(image_id) = image_id(podman, &request.image) else {
        return Err("The build left no image to load.".into());
    };
    let _ = std::fs::remove_dir_all(&dir);
    remove_old_tags(podman, &request.image, request.keep_tags as usize);
    Ok(ImageLoadResult {
        image: request.image.clone(),
        image_id,
    })
}

/// `podman rmi` without `--force`: a tag that a container uses stays.
fn remove_old_tags(podman: &Path, image: &str, keep: usize) {
    let Some((repository, _)) = image.rsplit_once(':') else {
        return;
    };
    let Ok(output) = output_with_timeout(
        Command::new(podman).args(["images", "--format", "json"]),
        PODMAN_QUERY_TIMEOUT,
    ) else {
        return;
    };
    let Ok(images) = serde_json::from_slice::<Vec<serde_json::Value>>(&output.stdout) else {
        return;
    };
    for name in old_tags(&images, repository, image, keep) {
        let _ = output_with_timeout(
            Command::new(podman).args(["rmi", &name]),
            PODMAN_QUERY_TIMEOUT,
        );
    }
}

/// The tags of `repository` beyond the newest `keep`, by creation time. The
/// image that was just loaded is never one of them.
pub(crate) fn old_tags(
    images: &[serde_json::Value],
    repository: &str,
    current: &str,
    keep: usize,
) -> Vec<String> {
    let prefix = format!("{repository}:");
    let mut tags: Vec<(i64, String)> = images
        .iter()
        .flat_map(|image| {
            let created = image["Created"].as_i64().unwrap_or(0);
            image["Names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .filter(|name| name.starts_with(&prefix))
                .map(move |name| (created, name.to_string()))
        })
        .collect();
    tags.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    tags.into_iter()
        .map(|(_, name)| name)
        .filter(|name| name != current)
        .skip(keep.saturating_sub(1))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dockerfile_build(target: &str) -> ImageBuildRequest {
        ImageBuildRequest {
            build_id: "b1".into(),
            builder_image: "ghcr.io/coollabsio/coolify-builder:1.0.0".into(),
            repository_url: "https://github.com/acme/api.git".into(),
            commit_sha: "a".repeat(40),
            source_type: "dockerfile".into(),
            image: "localhost/api:1".into(),
            target: target.into(),
            ..Default::default()
        }
    }

    #[test]
    fn limits_buildkit_and_the_build_container() {
        let gib = 1024 * 1024 * 1024;
        assert_eq!(buildkit_memory_limit(0, 8 * gib), Ok(4 * gib));
        assert_eq!(buildkit_memory_limit(2 * gib, 8 * gib), Ok(2 * gib));
        assert!(buildkit_memory_limit(9 * gib, 8 * gib).is_err());
        assert!(buildkit_memory_limit(1024, 8 * gib).is_err());
        assert_eq!(buildkit_cpus(0, 4), Ok(None));
        assert_eq!(buildkit_cpus(1500, 4), Ok(Some("1.500".into())));
        assert!(buildkit_cpus(5000, 4).is_err());
        assert!(buildkit_cpus(50, 4).is_err());
        let arguments = buildkit_limit_arguments(4 * gib, Some("1.500"));
        for pair in [
            ["--memory", "4294967296"],
            ["--memory-swap", "4294967296"],
            ["--cpu-shares", "512"],
            ["--pids-limit", "4096"],
            ["--cpus", "1.500"],
        ] {
            assert!(
                arguments.windows(2).any(|window| window == pair),
                "{pair:?}"
            );
        }
        assert!(!buildkit_limit_arguments(gib, None).contains(&"--cpus".to_string()));
        let build = build_arguments(Path::new("/"), &dockerfile_build(""));
        for pair in [
            ["--memory", "1g"],
            ["--cpus", "1"],
            ["--pids-limit", "1024"],
        ] {
            assert!(build.windows(2).any(|window| window == pair), "{pair:?}");
        }
        assert!(buildkitd_config(2 * gib).contains("minFreeSpace = \"10%\""));
    }

    #[test]
    fn refuses_a_build_at_the_limit() {
        let running = vec!["coolify-build-a".to_string(), "coolify-build-b".to_string()];
        assert!(builder_has_slot(&running, "coolify-build-c", 0));
        assert!(builder_has_slot(&running, "coolify-build-c", 3));
        assert!(!builder_has_slot(&running, "coolify-build-c", 2));
        // A retry of a running build does not count itself.
        assert!(builder_has_slot(&running, "coolify-build-b", 2));
        assert!(builder_has_slot(&[], "coolify-build-a", 1));
    }

    #[test]
    fn passes_an_untrusted_source_to_the_builder() {
        let trusted = dockerfile_build("");
        assert!(
            !build_arguments(Path::new("/"), &trusted).contains(&"--untrusted-source".to_string())
        );
        let untrusted = ImageBuildRequest {
            untrusted_source: true,
            ..dockerfile_build("")
        };
        assert_eq!(validate_build(&untrusted), Ok(()));
        assert_eq!(
            build_arguments(Path::new("/"), &untrusted)
                .last()
                .map(String::as_str),
            Some("--untrusted-source")
        );
    }

    #[test]
    fn passes_the_git_options_to_the_builder() {
        let flags = ["--skip-submodules", "--skip-lfs", "--full-history"];
        let defaults = build_arguments(Path::new("/"), &dockerfile_build(""));
        assert!(
            !defaults
                .iter()
                .any(|argument| flags.contains(&argument.as_str()))
        );
        let options = ImageBuildRequest {
            skip_submodules: true,
            skip_lfs: true,
            full_history: true,
            ..dockerfile_build("")
        };
        assert_eq!(
            build_arguments(Path::new("/"), &options)[defaults.len()..],
            flags
        );
    }

    /// Runs the Git steps of the builder entrypoint with a fake `git` that
    /// only records its calls, except `git config`, which the real Git writes
    /// to a temporary home. Its checkout writes a `.gitmodules`, and the
    /// source lists one Git LFS file. Returns the log, the output, and the
    /// home.
    fn run_entrypoint_git_steps(
        credential: (&str, &str),
        flags: &[&str],
    ) -> (String, String, tempfile::TempDir) {
        let home = tempfile::tempdir().unwrap();
        let credentials = home.path().join("git-credential");
        std::fs::create_dir(&credentials).unwrap();
        std::fs::write(credentials.join(credential.0), credential.1).unwrap();
        let real_git = String::from_utf8(
            Command::new("sh")
                .args(["-c", "command -v git"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        let bin = home.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let log = home.path().join("git.log");
        let source = home.path().join("source");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(
            bin.join("git"),
            format!(
                "#!/bin/sh\nprintf '%s | %s\\n' \"${{GIT_SSH_COMMAND:-}}\" \"$*\" >> '{}'\n[ \"$1\" = config ] && exec '{}' \"$@\"\ncase \"$*\" in *' checkout '*) : > '{}/.gitmodules' ;; *' lfs ls-files '*) echo big.bin ;; esac\nexit 0\n",
                log.display(),
                real_git.trim(),
                source.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            bin.join("git"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let mut arguments = vec![
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../scripts/builder-entrypoint.sh"
            )
            .to_string(),
            "--repository".into(),
            if credential.0 == "token" {
                "https://git.example.com/acme/api.git".into()
            } else {
                "git@git.example.com:acme/api.git".into()
            },
            "--commit".into(),
            "a".repeat(40),
            "--type".into(),
            "dockerfile".into(),
            "--image".into(),
            "localhost/api:1".into(),
        ];
        arguments.extend(flags.iter().map(|flag| flag.to_string()));
        // The script stops later at the missing BuildKit, after the Git steps.
        let output = Command::new("sh")
            .args(&arguments)
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("COOLIFY_GIT_CREDENTIALS", &credentials)
            .env("COOLIFY_BUILD_SOURCE", &source)
            .output()
            .unwrap();
        (
            std::fs::read_to_string(&log).unwrap_or_default(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            home,
        )
    }

    /// The answer of `git credential fill` in the home for a URL.
    fn credential_fill(home: &Path, url: &str) -> String {
        let mut child = Command::new("git")
            .args(["credential", "fill"])
            .env("HOME", home)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "/bin/false")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::io::Write::write_all(
            child.stdin.as_mut().unwrap(),
            format!("url={url}\n\n").as_bytes(),
        )
        .unwrap();
        String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).into_owned()
    }

    /// Whether `git credential fill` gives the token of the home for a URL.
    fn token_for(home: &Path, url: &str) -> bool {
        credential_fill(home, url).contains("password=t0ken")
    }

    #[test]
    fn the_git_https_username_replaces_x_access_token() {
        let url = "https://git.example.com/acme/api.git";
        let (_, _, home) = run_entrypoint_git_steps(("token", "t0ken"), &[]);
        let answer = credential_fill(home.path(), url);
        assert!(answer.contains("username=x-access-token\n"), "{answer}");

        std::fs::write(home.path().join("git-credential/username"), "oauth2").unwrap();
        let answer = credential_fill(home.path(), url);
        assert!(answer.contains("username=oauth2\n"), "{answer}");
        assert!(answer.contains("password=t0ken\n"), "{answer}");
    }

    #[test]
    fn mounts_a_valid_git_https_username_and_rejects_others() {
        let build = |token: &str, username: &str| ImageBuildRequest {
            git_https_token: token.into(),
            git_https_username: username.into(),
            ..dockerfile_build("")
        };
        let request = build("t0ken", "oauth2");
        assert_eq!(validate_build(&request), Ok(()));
        let arguments = build_arguments(Path::new("/"), &request);
        for file in ["token", "username"] {
            assert!(
                arguments.iter().any(|argument| argument
                    .ends_with(&format!("/b1/{file}:/run/coolify-git/{file}:ro"))),
                "{file}"
            );
        }
        assert!(
            !build_arguments(Path::new("/"), &build("t0ken", ""))
                .iter()
                .any(|argument| argument.contains("/run/coolify-git/username"))
        );

        for username in ["a b", "oauth2\nx", "a'b", "a$(id)", "a=b", &"a".repeat(65)] {
            assert_eq!(
                validate_build(&build("t0ken", username)),
                Err(
                    "The Git HTTPS username must be 1 to 64 ASCII letters, digits, `.`, `_`, or `-`."
                        .into()
                ),
                "{username}"
            );
        }
        assert_eq!(
            validate_build(&build("", "oauth2")),
            Err("A Git HTTPS username needs a Git HTTPS token.".into())
        );
    }

    #[test]
    fn an_untrusted_source_gets_the_token_only_for_its_repository() {
        let parent = "https://git.example.com/acme/api.git";
        let other = "https://git.example.com/acme/private.git";
        let (_, _, trusted) = run_entrypoint_git_steps(("token", "t0ken"), &[]);
        assert!(token_for(trusted.path(), parent));
        assert!(token_for(trusted.path(), other));

        let (_, _, untrusted) =
            run_entrypoint_git_steps(("token", "t0ken"), &["--untrusted-source"]);
        for url in [
            parent,
            "https://git.example.com/acme/api",
            "https://git.example.com/acme/api.git/info/lfs",
        ] {
            assert!(token_for(untrusted.path(), url), "{url}");
        }
        for url in [
            other,
            "https://git.example.com/acme/api-other.git",
            "https://git.example.com/acme/api.git/../private.git",
            "https://other.example.com/acme/api.git",
        ] {
            assert!(!token_for(untrusted.path(), url), "{url}");
        }
    }

    #[test]
    fn an_untrusted_source_uses_the_ssh_key_only_for_the_commit() {
        let calls = |flags: &[&str]| {
            let (log, output, home) = run_entrypoint_git_steps(("ssh-key", "key"), flags);
            let key = format!("-i {}/git-credential/ssh-key", home.path().display());
            let calls = log
                .lines()
                .filter(|line| line.contains(" fetch ") || line.contains(" lfs pull"))
                .map(|line| (line.contains(" fetch "), line.contains(&key)))
                .collect::<Vec<_>>();
            (calls, output)
        };
        assert_eq!(calls(&[]).0, [(true, true), (false, true)]);
        // The LFS objects need the key, so the builder does not pull them.
        let (untrusted, output) = calls(&["--untrusted-source"]);
        assert_eq!(untrusted, [(true, true)]);
        assert!(output.contains("Skipping Git LFS objects (the source is not trusted"));
    }

    #[test]
    fn the_git_options_change_the_git_steps() {
        let git_steps = |flags: &[&str]| {
            let (log, output, _home) = run_entrypoint_git_steps(("token", "t0ken"), flags);
            let calls = log
                .lines()
                .filter(|line| !line.contains(" | config "))
                .map(|line| line.split(" | ").nth(1).unwrap().to_string())
                .collect::<Vec<_>>();
            (calls, output)
        };
        let allow =
            "-c protocol.allow=never -c protocol.https.allow=always -c protocol.ssh.allow=always";
        let (calls, output) = git_steps(&[]);
        assert!(calls.iter().any(|call| call.ends_with(&format!(
            "{allow} fetch --quiet --depth=1 origin {}",
            "a".repeat(40)
        ))));
        assert!(calls.iter().any(|call| call.ends_with(&format!(
            "{allow} submodule update --quiet --init --recursive --depth=1"
        ))));
        assert!(
            calls
                .iter()
                .any(|call| call.ends_with(&format!("{allow} lfs pull")))
        );
        assert!(output.contains("(depth 1)"));

        let (calls, output) = git_steps(&["--skip-submodules", "--skip-lfs", "--full-history"]);
        assert!(calls.iter().any(|call| {
            call.ends_with(&format!("{allow} fetch --quiet origin {}", "a".repeat(40)))
        }));
        assert!(!calls.iter().any(|call| call.contains(" submodule ")));
        assert!(!calls.iter().any(|call| call.contains(" lfs pull")));
        assert!(output.contains("(full history)"));
        assert!(output.contains("Skipping submodules (turned off)"));
        assert!(output.contains("Skipping Git LFS objects (turned off)"));

        let (calls, _) = git_steps(&["--full-history"]);
        assert!(calls.iter().any(|call| call.ends_with(&format!(
            "{allow} submodule update --quiet --init --recursive"
        ))));
    }

    #[test]
    fn keeps_the_outputs_of_other_builds_for_a_day() {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join(OUTPUT_DIR).join("waits-for-load");
        std::fs::create_dir_all(&output).unwrap();
        // `false` reports every build container as gone, like a build that
        // ended and waits for its `image.load`.
        remove_stale_outputs(root.path(), Path::new("/bin/false"), SystemTime::now());
        assert!(output.exists());
        remove_stale_outputs(
            root.path(),
            Path::new("/bin/false"),
            SystemTime::now() + STALE_OUTPUT_AGE,
        );
        assert!(!output.exists());
    }

    #[test]
    fn builds_a_valid_target_stage_and_rejects_others() {
        let request = dockerfile_build("prod");
        assert_eq!(validate_build(&request), Ok(()));
        let arguments = build_arguments(Path::new("/"), &request);
        assert_eq!(arguments[arguments.len() - 2..], ["--target", "prod"]);
        assert!(
            !build_arguments(Path::new("/"), &dockerfile_build(""))
                .contains(&"--target".to_string())
        );

        for stage in ["a b", "-prod", "prod;x", &"a".repeat(129)] {
            assert!(validate_build(&dockerfile_build(stage)).is_err(), "{stage}");
        }
        let railpack = ImageBuildRequest {
            source_type: "railpack".into(),
            ..dockerfile_build("prod")
        };
        assert_eq!(
            validate_build(&railpack),
            Err("A build target needs the dockerfile source type.".into())
        );
    }

    #[test]
    fn builds_a_valid_static_root_and_rejects_others() {
        let static_build = |root: &str| ImageBuildRequest {
            source_type: "railpack".into(),
            static_root: root.into(),
            ..dockerfile_build("")
        };
        for root in [".", "dist", "apps/web/dist"] {
            let request = static_build(root);
            assert_eq!(validate_build(&request), Ok(()), "{root}");
            let arguments = build_arguments(Path::new("/"), &request);
            assert_eq!(arguments[arguments.len() - 2..], ["--static-root", root]);
        }
        assert!(
            !build_arguments(Path::new("/"), &static_build(""))
                .contains(&"--static-root".to_string())
        );

        for root in ["/dist", "../dist", "a/../../b", "-dist", "dist;x", "a b"] {
            assert!(validate_build(&static_build(root)).is_err(), "{root}");
        }
        let dockerfile = ImageBuildRequest {
            static_root: "dist".into(),
            ..dockerfile_build("")
        };
        assert_eq!(
            validate_build(&dockerfile),
            Err("A static build needs the railpack source type.".into())
        );
    }
}
