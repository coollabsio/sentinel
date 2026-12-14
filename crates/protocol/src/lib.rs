#![forbid(unsafe_code)]

use std::collections::HashSet;

pub const PROTOCOL_MIN: u32 = 1;
pub const PROTOCOL_MAX: u32 = 1;
pub const CAPABILITY_SYSTEM_PING: &str = "system.ping.v1";
pub const CAPABILITY_SYSTEM_INFO: &str = "system.info.v1";
pub const CAPABILITY_CONTAINER_LIST: &str = "container.list.v1";
pub const CAPABILITY_CONTAINER_LOGS: &str = "container.logs.v1";
pub const CAPABILITY_LOGS_READ: &str = "logs.read.v1";
pub const CAPABILITY_TRUST_BUNDLE_UPDATE: &str = "trust.bundle.update.v1";
pub const CAPABILITY_WORKLOAD_DEPLOY: &str = "workload.deploy.v1";
pub const CAPABILITY_WORKLOAD_RESOURCES: &str = "workload.resources.v1";
pub const CAPABILITY_WORKLOAD_LIFECYCLE: &str = "workload.lifecycle.v1";
/// `workload.deploy.v1` accepts `health_check`. Not a command: an older
/// Sentinel ignores the field and would run the container without the check.
pub const CAPABILITY_WORKLOAD_HEALTHCHECK: &str = "workload.healthcheck.v1";
pub const CAPABILITY_CLUSTER_LEAVE: &str = "network.cluster.leave.v1";
pub const CAPABILITY_WIREGUARD_KEY_ENSURE: &str = "network.wireguard.key.ensure.v1";
pub const CAPABILITY_WIREGUARD_INSPECT: &str = "network.wireguard.inspect.v1";
pub const CAPABILITY_WIREGUARD_RECONCILE: &str = "network.wireguard.reconcile.v1";
pub const CAPABILITY_FIREWALL_INSPECT: &str = "network.firewall.inspect.v1";
pub const CAPABILITY_FIREWALL_RECONCILE: &str = "network.firewall.reconcile.v1";
pub const CAPABILITY_CORROSION_INSPECT: &str = "discovery.corrosion.inspect.v1";
pub const CAPABILITY_CORROSION_RECONCILE: &str = "discovery.corrosion.reconcile.v1";
pub const CAPABILITY_INGRESS_RECONCILE: &str = "ingress.reconcile.v1";
/// `ingress.reconcile.v1` accepts `tls_enabled` and `tls_key`. Not a command:
/// it only tells Coolify that this Sentinel can serve HTTPS.
pub const CAPABILITY_INGRESS_TLS: &str = "ingress.tls.v1";
/// `ingress.reconcile.v1` accepts `tls_previous_key`, and `system.info.v1`
/// reports `ingress_tls_key_id`. Not a command.
pub const CAPABILITY_INGRESS_TLS_ROTATION: &str = "ingress.tls_rotation.v1";
/// `ingress.reconcile.v1` accepts the route fields path, redirect_host,
/// http_only, allow_http, temporary_redirect, noindex, and strip_path. Not a
/// command.
pub const CAPABILITY_INGRESS_ROUTES_V2: &str = "ingress.routes.v2";
/// `ingress.reconcile.v1` accepts the route options basic auth, IP allow
/// list, request and response headers, and compression (decision 0031 of
/// Coolify). Not a command: an older Sentinel ignores the fields and would
/// serve the route without its protection.
pub const CAPABILITY_INGRESS_ROUTE_OPTIONS: &str = "ingress.route_options.v1";
/// `network.firewall.reconcile.v1` accepts `published_ports`, translated in
/// `table ip coolify_cluster_nat` (decision 0016). Not a command.
pub const CAPABILITY_FIREWALL_PUBLISHED_PORTS: &str = "network.firewall.published_ports.v1";
/// `network.firewall.reconcile.v1` accepts `ingress_process_rules`: only the
/// Caddy ingress process of the Node can connect to those workload ports. Not
/// a command: an older Sentinel ignores the field and would not allow Caddy
/// to reach the ports.
pub const CAPABILITY_FIREWALL_INGRESS_PROCESS: &str = "network.firewall.ingress_process.v1";
/// `network.firewall.reconcile.v1` accepts `outbound_blocked_ips`: the
/// workloads at those addresses cannot open connections outside the workload
/// networks. Not a command: an older Sentinel ignores the field and would let
/// the workloads connect out.
pub const CAPABILITY_FIREWALL_OUTBOUND: &str = "network.firewall.outbound.v1";
/// The desired set entries accept `published_ports`: Sentinel owns the rule
/// of a published port on the Node that runs the workload, and switches it in
/// a rolling deploy. `published_ports` of `network.firewall.reconcile.v1`
/// accepts the mesh address of another Node with the same port (decision
/// 0037 of Coolify). Not a command.
pub const CAPABILITY_PUBLISHED_PORTS_LOCAL: &str = "network.published_ports.local.v1";
pub const CAPABILITY_IMAGE_BUILD: &str = "image.build.v1";
pub const CAPABILITY_BUILDER_RECONCILE: &str = "builder.reconcile.v1";
/// `image.build.v1` accepts `git_https_token` and `git_ssh_private_key`
/// (decision 0011). Not a command: an older Sentinel ignores the fields and
/// would clone without the credential.
pub const CAPABILITY_IMAGE_BUILD_PRIVATE_GIT: &str = "image.build.private_git.v1";
/// Loads a local build into the Podman store. It also tells Coolify that
/// `image.build.v1` accepts a `localhost/` image, so a single-Node cluster
/// needs no registry.
pub const CAPABILITY_IMAGE_LOAD: &str = "image.load.v1";
/// Serves a local image to one peer Node (decision 0030 of Coolify).
pub const CAPABILITY_IMAGE_SERVE: &str = "image.serve.v1";
/// Fetches a local image from a peer Node that serves it (decision 0030 of
/// Coolify).
pub const CAPABILITY_IMAGE_FETCH: &str = "image.fetch.v1";
/// `image.build.v1` accepts `push_image`, `push_username`, and
/// `push_password`. Not a command: an older Sentinel ignores the fields and
/// would not push the image.
pub const CAPABILITY_IMAGE_BUILD_EXTERNAL_PUSH: &str = "image.build.external_push.v1";
/// `image.build.v1` accepts an `image` in a registry, with
/// `image_username` and `image_password`, so a cluster can store its builds
/// in an external registry. Not a command: an older Sentinel rejects the image.
pub const CAPABILITY_IMAGE_BUILD_EXTERNAL_IMAGE: &str = "image.build.external_image.v1";
/// `workload.deploy.v1` accepts `registry_username` and `registry_password`.
/// Not a command: an older Sentinel ignores the fields and would pull without
/// the login.
pub const CAPABILITY_WORKLOAD_REGISTRY_AUTH: &str = "workload.registry_auth.v1";
/// `image.build.v1` accepts `build_args` and `build_secrets` (decision 0012).
/// Not a command: an older Sentinel ignores the fields and would build
/// without the variables.
pub const CAPABILITY_IMAGE_BUILD_VARIABLES: &str = "image.build.variables.v1";
/// `image.build.v1` accepts `dockerfile_content` without a repository. Not a
/// command: an older Sentinel rejects the request for its empty repository.
pub const CAPABILITY_IMAGE_BUILD_INLINE_DOCKERFILE: &str = "image.build.inline_dockerfile.v1";
/// `image.build.v1` accepts `target`, a Dockerfile stage. Not a command: an
/// older Sentinel ignores the field and would build the last stage.
pub const CAPABILITY_IMAGE_BUILD_TARGET: &str = "image.build.target.v1";
/// `image.build.v1` accepts `static_root`, a Railpack build that serves files
/// only. Not a command: an older Sentinel ignores the field and would let
/// Railpack detect the provider, for example Node.
pub const CAPABILITY_IMAGE_BUILD_STATIC: &str = "image.build.static.v1";
/// `image.build.v1` accepts `untrusted_source`: the Git credential opens only
/// the repository of the build. Not a command: an older Sentinel ignores the
/// field and would give the credential to every repository on the host.
pub const CAPABILITY_IMAGE_BUILD_UNTRUSTED_SOURCE: &str = "image.build.untrusted_source.v1";
/// `image.build.v1` accepts `max_concurrent_builds` and refuses a build at the
/// limit, and `builder.reconcile.v1` accepts the memory and CPU limits of
/// BuildKit (decision 0035 of Coolify). Not a command: an older Sentinel
/// ignores the fields.
pub const CAPABILITY_IMAGE_BUILD_CONCURRENT: &str = "image.build.concurrent.v1";
/// `image.build.v1` accepts `skip_submodules`, `skip_lfs`, and
/// `full_history`, and a failed Git LFS pull fails the build (decision 0033
/// of Coolify). Not a command: an older Sentinel ignores the fields.
pub const CAPABILITY_IMAGE_BUILD_GIT_OPTIONS: &str = "image.build.git_options.v1";
/// `image.build.v1` accepts `git_https_username`, the username that Git sends
/// with `git_https_token`. Not a command: an older Sentinel ignores the field
/// and would send "x-access-token".
pub const CAPABILITY_IMAGE_BUILD_GIT_HTTPS_USERNAME: &str = "image.build.git_https_username.v1";
/// Removes unused images and ended build containers, except a keep list
/// (decision 0027 of Coolify).
pub const CAPABILITY_IMAGE_PRUNE: &str = "image.prune.v1";
/// Sentinel stores the desired set of the workloads of its Node and converges
/// the containers to it (decision 0026 of Coolify). `Hello` and `Heartbeat`
/// carry the generation and the hash of the set, and Sentinel sends
/// `WorkloadStatus` events.
pub const CAPABILITY_WORKLOAD_RECONCILE: &str = "workload.reconcile.v1";
pub const BUILD_CAPABILITIES: [&str; 18] = [
    CAPABILITY_IMAGE_BUILD,
    CAPABILITY_IMAGE_BUILD_PRIVATE_GIT,
    CAPABILITY_IMAGE_LOAD,
    CAPABILITY_IMAGE_SERVE,
    CAPABILITY_IMAGE_FETCH,
    CAPABILITY_IMAGE_BUILD_EXTERNAL_PUSH,
    CAPABILITY_IMAGE_BUILD_EXTERNAL_IMAGE,
    CAPABILITY_IMAGE_BUILD_VARIABLES,
    CAPABILITY_IMAGE_BUILD_INLINE_DOCKERFILE,
    CAPABILITY_IMAGE_BUILD_TARGET,
    CAPABILITY_IMAGE_BUILD_STATIC,
    CAPABILITY_IMAGE_BUILD_UNTRUSTED_SOURCE,
    CAPABILITY_IMAGE_BUILD_CONCURRENT,
    CAPABILITY_IMAGE_BUILD_GIT_OPTIONS,
    CAPABILITY_IMAGE_BUILD_GIT_HTTPS_USERNAME,
    CAPABILITY_WORKLOAD_REGISTRY_AUTH,
    CAPABILITY_BUILDER_RECONCILE,
    CAPABILITY_IMAGE_PRUNE,
];
/// `workload.deploy.v1` accepts `mounts`. Not a command: an older Sentinel
/// ignores the field and would run the container without its data.
pub const CAPABILITY_VOLUME_MOUNTS: &str = "volume.mounts.v1";
pub const CAPABILITY_VOLUME_DELETE: &str = "volume.delete.v1";
pub const CAPABILITY_VOLUME_SERVE: &str = "volume.serve.v1";
pub const CAPABILITY_VOLUME_RECEIVE: &str = "volume.receive.v1";
/// This Sentinel serves and receives volumes for a move (decision 0007). Not a
/// command.
pub const CAPABILITY_VOLUME_TRANSFER: &str = "volume.transfer.v1";
/// `volume.receive.v1` accepts the `verify` pass. Not a command.
pub const CAPABILITY_VOLUME_VERIFY: &str = "volume.verify.v1";
/// `workload.lifecycle.v1` accepts `stop_timeout_seconds`, so a move can give
/// the source time for a clean shutdown. Not a command.
pub const CAPABILITY_WORKLOAD_STOP_TIMEOUT: &str = "workload.stop_timeout.v1";
/// Backs up a volume to S3 with presigned multipart part URLs (decision 0009).
pub const CAPABILITY_VOLUME_BACKUP: &str = "volume.backup.v1";
/// Restores a volume backup from a presigned URL (decision 0009).
pub const CAPABILITY_VOLUME_RESTORE: &str = "volume.restore.v1";
/// Imports a `tar` stream of a v4 volume into an empty volume, from a Flux
/// transfer (`Agent.Download`) or a presigned URL (decision 0041).
pub const CAPABILITY_VOLUME_IMPORT: &str = "volume.import.v1";
/// Dumps a database with the fixed command of its engine to S3 (decision 0010).
pub const CAPABILITY_DATABASE_DUMP: &str = "database.dump.v1";
/// Restores a database dump from a presigned URL (decision 0010).
pub const CAPABILITY_DATABASE_RESTORE: &str = "database.restore.v1";
/// Imports an uploaded file or an S3 object with a chosen compression and
/// format (decision 0034). The download of an upload comes from Flux
/// (`Agent.Download`).
pub const CAPABILITY_DATABASE_IMPORT: &str = "database.import.v1";
pub const DATABASE_CAPABILITIES: [&str; 3] = [
    CAPABILITY_DATABASE_DUMP,
    CAPABILITY_DATABASE_RESTORE,
    CAPABILITY_DATABASE_IMPORT,
];
/// `workload.deploy.v1` accepts `secrets`, mounted as files at
/// `/run/secrets/<key>`, and `workload.lifecycle.v1` with `remove` deletes the
/// secrets of the container (decision 0008). Not a command: an older Sentinel
/// ignores the field and would start the container without its secrets.
pub const CAPABILITY_WORKLOAD_SECRETS: &str = "workload.secrets.v1";
/// A workload secret accepts `uid`, `gid`, and `mode`, the owner and the
/// permission bits of its file (decision 0008). Not a command: an older
/// Sentinel ignores the fields and mounts the file as root with mode 0444.
pub const CAPABILITY_WORKLOAD_SECRETS_OWNER: &str = "workload.secrets.owner.v1";
/// `workload.lifecycle.v1` with `stop` or `remove` drains the endpoint from
/// ingress and internal DNS whenever another endpoint of the workload serves,
/// so Coolify can start a second container of a workload and then remove the
/// old one without failed requests (decision 0022). Not a command.
pub const CAPABILITY_WORKLOAD_ROLLING_DEPLOY: &str = "workload.rolling_deploy.v1";
/// Sentinel publishes the endpoint of a container with the label
/// `coolify.replica-of` under that workload ID instead of `coolify.workload`,
/// also for the drain, so more than one instance of a workload on one Node
/// (set ID `<uuid>-<n>`) serves as the same workload (decision 0042). Not a
/// command.
pub const CAPABILITY_WORKLOAD_INSTANCES: &str = "workload.instances.v1";
/// `workload.deploy.v1` accepts `dns_search`, passed as `--dns-search`
/// (decision 0023). Not a command.
pub const CAPABILITY_WORKLOAD_DNS_SEARCH: &str = "workload.dns_search.v1";
/// `workload.deploy.v1` accepts `files`, written on the host and bind-mounted
/// into the container, and `workload.lifecycle.v1` with `remove` deletes them
/// (decision 0023). Not a command.
pub const CAPABILITY_WORKLOAD_FILES: &str = "workload.files.v1";
/// `network.firewall.reconcile.v1` accepts `stack_rules`: all protocols and
/// ports between two workload addresses (decision 0023). Not a command.
pub const CAPABILITY_FIREWALL_STACK_RULES: &str = "network.firewall.stack_rules.v1";
/// `ingress.reconcile.v1` accepts `_` inside the internal names of a stack
/// namespace (not `default`, `nodes`, or `cluster`), and the discovery DNS
/// answers them, for Compose service names such as `app_db`. Not a command.
pub const CAPABILITY_DISCOVERY_NAMES_UNDERSCORE: &str = "discovery.names.underscore.v1";
/// The health check `command` of `workload.deploy.v1` can be a JSON array, the
/// exec form of the Compose `CMD` test, which runs without `/bin/sh` (decision
/// 0023). Not a command.
pub const CAPABILITY_WORKLOAD_HEALTHCHECK_EXEC: &str = "workload.healthcheck.exec.v1";
/// `workload.deploy.v1` accepts `container_socket_paths`: Sentinel bind-mounts
/// the host Podman socket at each path. The socket gives the container root on
/// the Node, so Coolify permits it only for admins. Not a command: an older
/// Sentinel ignores the field and would start the container without the socket.
pub const CAPABILITY_WORKLOAD_CONTAINER_SOCKET: &str = "workload.container_socket.v1";
/// `workload.deploy.v1` accepts `user`: the container process runs as this user
/// (`podman run --user`), the Compose `user:`. Not a command: an older Sentinel
/// ignores the field and would start the container as the user of the image.
pub const CAPABILITY_WORKLOAD_USER: &str = "workload.user.v1";
/// `workload.deploy.v1` accepts `shm_size_bytes`, `ulimits`, `tmpfs`,
/// `stop_timeout_seconds`, `tty`, and `stdin_open` (decision 0028). Not a
/// command: an older Sentinel ignores the fields and would start the container
/// with the Podman defaults.
pub const CAPABILITY_WORKLOAD_RUNTIME_OPTIONS: &str = "workload.runtime_options.v1";
/// `workload.deploy.v1` accepts `user_labels`, `init`, `read_only`,
/// `pids_limit`, `hostname`, `entrypoint`, `extra_hosts`, `cap_add`,
/// `cap_drop`, `no_new_privileges`, and `sysctls` (decision 0032). Not a
/// command: an older Sentinel ignores the fields.
pub const CAPABILITY_WORKLOAD_RUNTIME_OPTIONS_V2: &str = "workload.runtime_options.v2";
/// `system.info.v1` reports the CDI devices of the kind `nvidia.com/gpu`, and
/// `workload.deploy.v1` accepts `cdi_devices` from that inventory (decision
/// 0032). Not a command.
pub const CAPABILITY_WORKLOAD_GPU: &str = "workload.gpu.v1";
pub const STACK_CAPABILITIES: [&str; 10] = [
    CAPABILITY_WORKLOAD_DNS_SEARCH,
    CAPABILITY_WORKLOAD_FILES,
    CAPABILITY_FIREWALL_STACK_RULES,
    CAPABILITY_DISCOVERY_NAMES_UNDERSCORE,
    CAPABILITY_WORKLOAD_HEALTHCHECK_EXEC,
    CAPABILITY_WORKLOAD_CONTAINER_SOCKET,
    CAPABILITY_WORKLOAD_USER,
    CAPABILITY_WORKLOAD_RUNTIME_OPTIONS,
    CAPABILITY_WORKLOAD_RUNTIME_OPTIONS_V2,
    CAPABILITY_WORKLOAD_GPU,
];
pub const VOLUME_CAPABILITIES: [&str; 10] = [
    CAPABILITY_VOLUME_MOUNTS,
    CAPABILITY_VOLUME_DELETE,
    CAPABILITY_VOLUME_SERVE,
    CAPABILITY_VOLUME_RECEIVE,
    CAPABILITY_VOLUME_TRANSFER,
    CAPABILITY_VOLUME_VERIFY,
    CAPABILITY_WORKLOAD_STOP_TIMEOUT,
    CAPABILITY_VOLUME_BACKUP,
    CAPABILITY_VOLUME_RESTORE,
    CAPABILITY_VOLUME_IMPORT,
];
/// Runs one command in a managed container (decision 0018).
pub const CAPABILITY_WORKLOAD_EXEC: &str = "workload.exec.v1";
/// Opens an interactive shell in a managed container (decision 0018).
pub const CAPABILITY_WORKLOAD_TERMINAL: &str = "workload.terminal.v1";
pub const EXEC_CAPABILITIES: [&str; 2] = [CAPABILITY_WORKLOAD_EXEC, CAPABILITY_WORKLOAD_TERMINAL];
pub const NETWORK_CAPABILITIES: [&str; 17] = [
    CAPABILITY_CLUSTER_LEAVE,
    CAPABILITY_WIREGUARD_KEY_ENSURE,
    CAPABILITY_WIREGUARD_INSPECT,
    CAPABILITY_WIREGUARD_RECONCILE,
    CAPABILITY_FIREWALL_INSPECT,
    CAPABILITY_FIREWALL_RECONCILE,
    CAPABILITY_CORROSION_INSPECT,
    CAPABILITY_CORROSION_RECONCILE,
    CAPABILITY_INGRESS_RECONCILE,
    CAPABILITY_INGRESS_TLS,
    CAPABILITY_INGRESS_TLS_ROTATION,
    CAPABILITY_INGRESS_ROUTES_V2,
    CAPABILITY_INGRESS_ROUTE_OPTIONS,
    CAPABILITY_FIREWALL_PUBLISHED_PORTS,
    CAPABILITY_FIREWALL_INGRESS_PROCESS,
    CAPABILITY_FIREWALL_OUTBOUND,
    CAPABILITY_PUBLISHED_PORTS_LOCAL,
];

pub mod control {
    pub mod v1 {
        tonic::include_proto!("coolify.sentinel.control.v1");

        impl std::fmt::Debug for ImageBuildRequest {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let redacted = |value: &str| if value.is_empty() { "" } else { "[redacted]" };
                formatter
                    .debug_struct("ImageBuildRequest")
                    .field("build_id", &self.build_id)
                    .field("builder_image", &self.builder_image)
                    .field("repository_url", &self.repository_url)
                    .field("commit_sha", &self.commit_sha)
                    .field("source_type", &self.source_type)
                    .field("base_directory", &self.base_directory)
                    .field("dockerfile_path", &self.dockerfile_path)
                    .field("image", &self.image)
                    .field("git_https_username", &self.git_https_username)
                    .field("git_https_token", &redacted(&self.git_https_token))
                    .field("git_ssh_private_key", &redacted(&self.git_ssh_private_key))
                    .field("push_image", &self.push_image)
                    .field("push_username", &self.push_username)
                    .field("push_password", &redacted(&self.push_password))
                    .field("image_username", &self.image_username)
                    .field("image_password", &redacted(&self.image_password))
                    .field(
                        "build_arg_keys",
                        &self.build_args.keys().collect::<Vec<_>>(),
                    )
                    .field(
                        "build_secret_keys",
                        &self.build_secrets.keys().collect::<Vec<_>>(),
                    )
                    .field("dockerfile_content_bytes", &self.dockerfile_content.len())
                    .field("target", &self.target)
                    .field("static_root", &self.static_root)
                    .field("untrusted_source", &self.untrusted_source)
                    .field("max_concurrent_builds", &self.max_concurrent_builds)
                    .field("skip_submodules", &self.skip_submodules)
                    .field("skip_lfs", &self.skip_lfs)
                    .field("full_history", &self.full_history)
                    .finish()
            }
        }

        impl std::fmt::Debug for WorkloadDeployRequest {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let redacted = |value: &str| if value.is_empty() { "" } else { "[redacted]" };
                formatter
                    .debug_struct("WorkloadDeployRequest")
                    .field("name", &self.name)
                    .field("image", &self.image)
                    .field("environment_count", &self.environment.len())
                    .field("secret_count", &self.secrets.len())
                    .field("mount_count", &self.mounts.len())
                    .field("file_count", &self.files.len())
                    .field("dns_search", &self.dns_search)
                    .field("network_name", &self.network_name)
                    .field("container_ip", &self.container_ip)
                    .field("registry_username", &self.registry_username)
                    .field("registry_password", &redacted(&self.registry_password))
                    .field("cdi_devices", &self.cdi_devices)
                    .field("user_label_count", &self.user_labels.len())
                    .field("cap_add", &self.cap_add)
                    .field("cap_drop", &self.cap_drop)
                    .finish_non_exhaustive()
            }
        }

        impl std::fmt::Debug for IngressRoute {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let redacted = |value: &str| if value.is_empty() { "" } else { "[redacted]" };
                formatter
                    .debug_struct("IngressRoute")
                    .field("host", &self.host)
                    .field("path", &self.path)
                    .field("workload_id", &self.workload_id)
                    .field("namespace", &self.namespace)
                    .field("port", &self.port)
                    .field("redirect_host", &self.redirect_host)
                    .field("basic_auth_username", &self.basic_auth_username)
                    .field(
                        "basic_auth_password_hash",
                        &redacted(&self.basic_auth_password_hash),
                    )
                    .field("allowed_ips", &self.allowed_ips)
                    .finish_non_exhaustive()
            }
        }

        impl std::fmt::Debug for ImageServeRequest {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct("ImageServeRequest")
                    .field("transfer_id", &self.transfer_id)
                    .field("image", &self.image)
                    .field("peer_ip", &self.peer_ip)
                    .field("secret", &"[redacted]")
                    .field("expires_at_unix_ms", &self.expires_at_unix_ms)
                    .field("stop", &self.stop)
                    .finish()
            }
        }

        impl std::fmt::Debug for ImageFetchRequest {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct("ImageFetchRequest")
                    .field("transfer_id", &self.transfer_id)
                    .field("source_address", &self.source_address)
                    .field("source_port", &self.source_port)
                    .field("secret", &"[redacted]")
                    .field("repository", &self.repository)
                    .field("digest", &self.digest)
                    .field("image", &self.image)
                    .field("image_id", &self.image_id)
                    .finish()
            }
        }

        impl std::fmt::Debug for VolumeBackupPartUrl {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct("VolumeBackupPartUrl")
                    .field("part_number", &self.part_number)
                    .field("url", &"[redacted]")
                    .finish()
            }
        }

        impl std::fmt::Debug for DatabaseRestoreRequest {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct("DatabaseRestoreRequest")
                    .field("restore_id", &self.restore_id)
                    .field("container_name", &self.container_name)
                    .field("engine", &self.engine)
                    .field("database", &self.database)
                    .field(
                        "url",
                        &if self.url.is_empty() {
                            ""
                        } else {
                            "[redacted]"
                        },
                    )
                    .field("sha256", &self.sha256)
                    .field("archive_bytes", &self.archive_bytes)
                    .field("compression", &self.compression)
                    .field("format", &self.format)
                    .field("transfer_id", &self.transfer_id)
                    .finish()
            }
        }

        impl std::fmt::Debug for VolumeRestoreRequest {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct("VolumeRestoreRequest")
                    .field("restore_id", &self.restore_id)
                    .field("step", &self.step)
                    .field("volume_name", &self.volume_name)
                    .field(
                        "url",
                        &if self.url.is_empty() {
                            ""
                        } else {
                            "[redacted]"
                        },
                    )
                    .field("sha256", &self.sha256)
                    .field("archive_bytes", &self.archive_bytes)
                    .field("target_volume_name", &self.target_volume_name)
                    .field("transfer_id", &self.transfer_id)
                    .field("compression", &self.compression)
                    .finish()
            }
        }
    }
}

/// Container names that Podman accepts and that Sentinel also uses for file
/// names: 1 to 128 ASCII letters, digits, `.`, `-` or `_`, starting with a
/// letter or digit (so never `.` or `..`).
pub fn valid_container_name(name: &str) -> bool {
    name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".-_".contains(character))
}

pub fn select_protocol(
    local_min: u32,
    local_max: u32,
    remote_min: u32,
    remote_max: u32,
) -> Option<u32> {
    if local_min == 0 || remote_min == 0 || local_min > local_max || remote_min > remote_max {
        return None;
    }

    let minimum = local_min.max(remote_min);
    let maximum = local_max.min(remote_max);
    (minimum <= maximum).then_some(maximum)
}

pub fn intersect_capabilities(
    granted: &[String],
    advertised: &[String],
    supported: &[&str],
) -> Vec<String> {
    let granted: HashSet<&str> = granted.iter().map(String::as_str).collect();
    let advertised: HashSet<&str> = advertised.iter().map(String::as_str).collect();
    let mut selected = HashSet::new();

    supported
        .iter()
        .copied()
        .filter(|capability| {
            granted.contains(capability)
                && advertised.contains(capability)
                && selected.insert(*capability)
        })
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests;
