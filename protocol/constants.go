// Package protocol holds the versions, capability names, and helpers of the
// Sentinel control protocol. The generated messages live in controlv1.
//
// Coolify imports this package. Keep the exported names, and do not import
// packages of internal/ here.
package protocol

// MaxMessageBytes is the limit of one gRPC message in both directions, on the
// side of Sentinel and on the side of Coolify.
const MaxMessageBytes = 16 * 1024 * 1024

const (
	ProtocolMin                 uint32 = 1
	ProtocolMax                 uint32 = 1
	CapabilitySystemPing               = "system.ping.v1"
	CapabilitySystemInfo               = "system.info.v1"
	CapabilityContainerList            = "container.list.v1"
	CapabilityContainerLogs            = "container.logs.v1"
	CapabilityLogsRead                 = "logs.read.v1"
	CapabilityTrustBundleUpdate        = "trust.bundle.update.v1"
	CapabilityWorkloadDeploy           = "workload.deploy.v1"
	CapabilityWorkloadResources        = "workload.resources.v1"
	CapabilityWorkloadLifecycle        = "workload.lifecycle.v1"
	// `workload.deploy.v1` accepts `health_check`. Not a command: an older
	// Sentinel ignores the field and would run the container without the check.
	CapabilityWorkloadHealthcheck = "workload.healthcheck.v1"
	CapabilityClusterLeave        = "network.cluster.leave.v1"
	CapabilityWireguardKeyEnsure  = "network.wireguard.key.ensure.v1"
	CapabilityWireguardInspect    = "network.wireguard.inspect.v1"
	CapabilityWireguardReconcile  = "network.wireguard.reconcile.v1"
	CapabilityFirewallInspect     = "network.firewall.inspect.v1"
	CapabilityFirewallReconcile   = "network.firewall.reconcile.v1"
	CapabilityCorrosionInspect    = "discovery.corrosion.inspect.v1"
	CapabilityCorrosionReconcile  = "discovery.corrosion.reconcile.v1"
	CapabilityIngressReconcile    = "ingress.reconcile.v1"
	// `ingress.reconcile.v1` accepts `tls_enabled` and `tls_key`. Not a command:
	// it only tells Coolify that this Sentinel can serve HTTPS.
	CapabilityIngressTLS = "ingress.tls.v1"
	// `ingress.reconcile.v1` accepts `tls_previous_key`, and `system.info.v1`
	// reports `ingress_tls_key_id`. Not a command.
	CapabilityIngressTLSRotation = "ingress.tls_rotation.v1"
	// `ingress.reconcile.v1` accepts the route fields path, redirect_host,
	// http_only, allow_http, temporary_redirect, noindex, and strip_path. Not a
	// command.
	CapabilityIngressRoutesV2 = "ingress.routes.v2"
	// `ingress.reconcile.v1` accepts the route options basic auth, IP allow
	// list, request and response headers, and compression (decision 0031 of
	// Coolify). Not a command: an older Sentinel ignores the fields and would
	// serve the route without its protection.
	CapabilityIngressRouteOptions = "ingress.route_options.v1"
	// `ingress.reconcile.v1` accepts the route fields
	// sticky_session_cookie_name, sticky_session_max_age_seconds, and
	// sticky_session_secret: Caddy keeps a visitor on one upstream with a
	// cookie (decision 0051 of Coolify). Not a command: an older Sentinel
	// ignores the fields and serves round robin.
	CapabilityIngressStickySessions = "ingress.sticky_sessions.v1"
	// `ingress.reconcile.v1` accepts the route fields maintenance and
	// maintenance_page: Caddy answers the route with 503 and a maintenance
	// page (decision 0052 of Coolify). Not a command: an older Sentinel
	// ignores the fields and would serve the workload.
	CapabilityIngressMaintenance = "ingress.maintenance.v1"
	// Stores a certificate that another proxy obtained on the certificate
	// issuer (decision 0041 of Coolify).
	CapabilityIngressCertificateImport = "ingress.certificate.import.v1"
	// `ingress.reconcile.v1` accepts trusted_forward_ips: Caddy reads the
	// client address from X-Forwarded-For only when the request comes from one
	// of them (decision 0041 of Coolify). Not a command: an older Sentinel
	// ignores the field, and the workload sees the address of the forwarding
	// v4 server.
	CapabilityIngressTrustedForwards = "ingress.trusted_forwards.v1"
	// `network.firewall.reconcile.v1` accepts `published_ports`, translated in
	// `table ip coolify_cluster_nat` (decision 0016). Not a command.
	CapabilityFirewallPublishedPorts = "network.firewall.published_ports.v1"
	// `network.firewall.reconcile.v1` accepts `ingress_process_rules`: only the
	// Caddy ingress process of the Node can connect to those workload ports.
	// Not a command: an older Sentinel ignores the field and would not allow
	// Caddy to reach the ports.
	CapabilityFirewallIngressProcess = "network.firewall.ingress_process.v1"
	// `network.firewall.reconcile.v1` accepts `outbound_blocked_ips`: the
	// workloads at those addresses cannot open connections outside the
	// workload networks. Not a command: an older Sentinel ignores the field and
	// would let the workloads connect out.
	CapabilityFirewallOutbound = "network.firewall.outbound.v1"
	// The desired set entries accept `published_ports`: Sentinel owns the rule
	// of a published port on the Node that runs the workload, and switches it in
	// a rolling deploy. `published_ports` of `network.firewall.reconcile.v1`
	// accepts the mesh address of another Node with the same port (decision
	// 0037 of Coolify). Not a command.
	CapabilityPublishedPortsLocal = "network.published_ports.local.v1"
	CapabilityImageBuild          = "image.build.v1"
	CapabilityBuilderReconcile    = "builder.reconcile.v1"
	// `image.build.v1` accepts `git_https_token` and `git_ssh_private_key`
	// (decision 0011). Not a command: an older Sentinel ignores the fields and
	// would clone without the credential.
	CapabilityImageBuildPrivateGit = "image.build.private_git.v1"
	// Loads a local build into the Podman store. It also tells Coolify that
	// `image.build.v1` accepts a `localhost/` image, so a single-Node cluster
	// needs no registry.
	CapabilityImageLoad = "image.load.v1"
	// Serves a local image to one peer Node (decision 0030 of Coolify).
	CapabilityImageServe = "image.serve.v1"
	// Fetches a local image from a peer Node that serves it (decision 0030 of
	// Coolify).
	CapabilityImageFetch = "image.fetch.v1"
	// `image.build.v1` accepts `push_image`, `push_username`, and
	// `push_password`. Not a command: an older Sentinel ignores the fields and
	// would not push the image.
	CapabilityImageBuildExternalPush = "image.build.external_push.v1"
	// `image.build.v1` accepts an `image` in a registry, with
	// `image_username` and `image_password`, so a cluster can store its builds
	// in an external registry. Not a command: an older Sentinel rejects the image.
	CapabilityImageBuildExternalImage = "image.build.external_image.v1"
	// `workload.deploy.v1` accepts `registry_username` and `registry_password`.
	// Not a command: an older Sentinel ignores the fields and would pull without
	// the login.
	CapabilityWorkloadRegistryAuth = "workload.registry_auth.v1"
	// `image.build.v1` accepts `build_args` and `build_secrets` (decision 0012).
	// Not a command: an older Sentinel ignores the fields and would build
	// without the variables.
	CapabilityImageBuildVariables = "image.build.variables.v1"
	// `image.build.v1` accepts `dockerfile_content` without a repository. Not a
	// command: an older Sentinel rejects the request for its empty repository.
	CapabilityImageBuildInlineDockerfile = "image.build.inline_dockerfile.v1"
	// `image.build.v1` accepts `target`, a Dockerfile stage. Not a command: an
	// older Sentinel ignores the field and would build the last stage.
	CapabilityImageBuildTarget = "image.build.target.v1"
	// `image.build.v1` accepts `static_root`, a Railpack build that serves files
	// only. Not a command: an older Sentinel ignores the field and would let
	// Railpack detect the provider, for example Node.
	CapabilityImageBuildStatic = "image.build.static.v1"
	// `image.build.v1` accepts `untrusted_source`: the Git credential opens only
	// the repository of the build. Not a command: an older Sentinel ignores the
	// field and would give the credential to every repository on the host.
	CapabilityImageBuildUntrustedSource = "image.build.untrusted_source.v1"
	// `image.build.v1` accepts `max_concurrent_builds` and refuses a build at the
	// limit, and `builder.reconcile.v1` accepts the memory and CPU limits of
	// BuildKit (decision 0035 of Coolify). Not a command: an older Sentinel
	// ignores the fields.
	CapabilityImageBuildConcurrent = "image.build.concurrent.v1"
	// `image.build.v1` accepts `skip_submodules`, `skip_lfs`, and
	// `full_history`, and a failed Git LFS pull fails the build (decision 0033
	// of Coolify). Not a command: an older Sentinel ignores the fields.
	CapabilityImageBuildGitOptions = "image.build.git_options.v1"
	// `image.build.v1` accepts `git_https_username`, the username that Git sends
	// with `git_https_token`. Not a command: an older Sentinel ignores the field
	// and would send "x-access-token".
	CapabilityImageBuildGitHTTPSUsername = "image.build.git_https_username.v1"
	// Removes unused images and ended build containers, except a keep list
	// (decision 0027 of Coolify).
	CapabilityImagePrune = "image.prune.v1"
	// Sentinel stores the desired set of the workloads of its Node and converges
	// the containers to it (decision 0026 of Coolify). `Hello` and `Heartbeat`
	// carry the generation and the hash of the set, and Sentinel sends
	// `WorkloadStatus` events.
	CapabilityWorkloadReconcile = "workload.reconcile.v1"
	// `workload.deploy.v1` accepts `mounts`. Not a command: an older Sentinel
	// ignores the field and would run the container without its data.
	CapabilityVolumeMounts  = "volume.mounts.v1"
	CapabilityVolumeDelete  = "volume.delete.v1"
	CapabilityVolumeServe   = "volume.serve.v1"
	CapabilityVolumeReceive = "volume.receive.v1"
	// This Sentinel serves and receives volumes for a move (decision 0007). Not a
	// command.
	CapabilityVolumeTransfer = "volume.transfer.v1"
	// `volume.receive.v1` accepts the `verify` pass. Not a command.
	CapabilityVolumeVerify = "volume.verify.v1"
	// `workload.lifecycle.v1` accepts `stop_timeout_seconds`, so a move can give
	// the source time for a clean shutdown. Not a command.
	CapabilityWorkloadStopTimeout = "workload.stop_timeout.v1"
	// Backs up a volume to S3 with presigned multipart part URLs (decision 0009).
	CapabilityVolumeBackup = "volume.backup.v1"
	// Restores a volume backup from a presigned URL (decision 0009).
	CapabilityVolumeRestore = "volume.restore.v1"
	// CapabilityVolumeImport imports a `tar` stream of a v4 volume into an
	// empty volume, from a Flux transfer or a presigned URL (decision 0041).
	CapabilityVolumeImport = "volume.import.v1"
	// Dumps a database with the fixed command of its engine to S3 (decision 0010).
	CapabilityDatabaseDump = "database.dump.v1"
	// Restores a database dump from a presigned URL (decision 0010).
	CapabilityDatabaseRestore = "database.restore.v1"
	// Imports an uploaded file or an S3 object with a chosen compression and
	// format (decision 0034). The download of an upload comes from Flux
	// (`Agent.Download`).
	CapabilityDatabaseImport = "database.import.v1"
	// The command type of `database.import` with `host_path`, a file on the
	// Node host, and of `database.import.inspect`, which returns the size and
	// the first 1 MiB of a host file (decision 0034).
	CapabilityDatabaseImportHostFile = "database.import.host_file.v1"
	// `workload.deploy.v1` accepts `secrets`, mounted as files at
	// `/run/secrets/<key>`, and `workload.lifecycle.v1` with `remove` deletes the
	// secrets of the container (decision 0008). Not a command: an older Sentinel
	// ignores the field and would start the container without its secrets.
	CapabilityWorkloadSecrets = "workload.secrets.v1"
	// A workload secret accepts `uid`, `gid`, and `mode`, the owner and the
	// permission bits of its file (decision 0008). Not a command: an older
	// Sentinel ignores the fields and mounts the file as root with mode 0444.
	CapabilityWorkloadSecretsOwner = "workload.secrets.owner.v1"
	// `workload.lifecycle.v1` with `stop` or `remove` drains the endpoint from
	// ingress and internal DNS whenever another endpoint of the workload serves,
	// so Coolify can start a second container of a workload and then remove the
	// old one without failed requests (decision 0022). Not a command.
	CapabilityWorkloadRollingDeploy = "workload.rolling_deploy.v1"
	// Sentinel publishes the endpoint of a container with the label
	// `coolify.replica-of` under that workload ID instead of `coolify.workload`,
	// also for the drain, so more than one instance of a workload on one Node
	// (set ID `<uuid>-<n>`) serves as the same workload (decision 0042). Not a
	// command.
	CapabilityWorkloadInstances = "workload.instances.v1"
	// `workload.deploy.v1` accepts `dns_search`, passed as `--dns-search`
	// (decision 0023). Not a command.
	CapabilityWorkloadDNSSearch = "workload.dns_search.v1"
	// `workload.deploy.v1` accepts `files`, written on the host and bind-mounted
	// into the container, and `workload.lifecycle.v1` with `remove` deletes them
	// (decision 0023). Not a command.
	CapabilityWorkloadFiles = "workload.files.v1"
	// `network.firewall.reconcile.v1` accepts `stack_rules`: all protocols and
	// ports between two workload addresses (decision 0023). Not a command.
	CapabilityFirewallStackRules = "network.firewall.stack_rules.v1"
	// `ingress.reconcile.v1` accepts `_` inside the internal names of a stack
	// namespace (not `default`, `nodes`, or `cluster`), and the discovery DNS
	// answers them, for Compose service names such as `app_db`. Not a command.
	CapabilityDiscoveryNamesUnderscore = "discovery.names.underscore.v1"
	// The health check `command` of `workload.deploy.v1` can be a JSON array, the
	// exec form of the Compose `CMD` test, which runs without `/bin/sh` (decision
	// 0023). Not a command.
	CapabilityWorkloadHealthcheckExec = "workload.healthcheck.exec.v1"
	// `workload.deploy.v1` accepts `container_socket_paths`: Sentinel bind-mounts
	// the host Podman socket at each path. The socket gives the container root on
	// the Node, so Coolify permits it only for admins. Not a command: an older
	// Sentinel ignores the field and would start the container without the socket.
	CapabilityWorkloadContainerSocket = "workload.container_socket.v1"
	// `workload.deploy.v1` accepts `user`: the container process runs as this user
	// (`podman run --user`), the Compose `user:`. Not a command: an older Sentinel
	// ignores the field and would start the container as the user of the image.
	CapabilityWorkloadUser = "workload.user.v1"
	// `workload.deploy.v1` accepts `shm_size_bytes`, `ulimits`, `tmpfs`,
	// `stop_timeout_seconds`, `tty`, and `stdin_open` (decision 0028). Not a
	// command: an older Sentinel ignores the fields and would start the container
	// with the Podman defaults.
	CapabilityWorkloadRuntimeOptions = "workload.runtime_options.v1"
	// `workload.deploy.v1` accepts `user_labels`, `init`, `read_only`,
	// `pids_limit`, `hostname`, `entrypoint`, `extra_hosts`, `cap_add`,
	// `cap_drop`, `no_new_privileges`, and `sysctls` (decision 0032). Not a
	// command: an older Sentinel ignores the fields.
	CapabilityWorkloadRuntimeOptionsV2 = "workload.runtime_options.v2"
	// `system.info.v1` reports the CDI devices of the kind `nvidia.com/gpu`, and
	// `workload.deploy.v1` accepts `cdi_devices` from that inventory (decision
	// 0032). Not a command.
	CapabilityWorkloadGPU = "workload.gpu.v1"
	// Runs one command in a managed container (decision 0018).
	CapabilityWorkloadExec = "workload.exec.v1"
	// Opens an interactive shell in a managed container (decision 0018).
	CapabilityWorkloadTerminal = "workload.terminal.v1"
)

var BuildCapabilities = [18]string{
	CapabilityImageBuild,
	CapabilityImageBuildPrivateGit,
	CapabilityImageLoad,
	CapabilityImageServe,
	CapabilityImageFetch,
	CapabilityImageBuildExternalPush,
	CapabilityImageBuildExternalImage,
	CapabilityImageBuildVariables,
	CapabilityImageBuildInlineDockerfile,
	CapabilityImageBuildTarget,
	CapabilityImageBuildStatic,
	CapabilityImageBuildUntrustedSource,
	CapabilityImageBuildConcurrent,
	CapabilityImageBuildGitOptions,
	CapabilityImageBuildGitHTTPSUsername,
	CapabilityWorkloadRegistryAuth,
	CapabilityBuilderReconcile,
	CapabilityImagePrune,
}

var DatabaseCapabilities = [4]string{
	CapabilityDatabaseDump,
	CapabilityDatabaseRestore,
	CapabilityDatabaseImport,
	CapabilityDatabaseImportHostFile,
}

var StackCapabilities = [10]string{
	CapabilityWorkloadDNSSearch,
	CapabilityWorkloadFiles,
	CapabilityFirewallStackRules,
	CapabilityDiscoveryNamesUnderscore,
	CapabilityWorkloadHealthcheckExec,
	CapabilityWorkloadContainerSocket,
	CapabilityWorkloadUser,
	CapabilityWorkloadRuntimeOptions,
	CapabilityWorkloadRuntimeOptionsV2,
	CapabilityWorkloadGPU,
}

var VolumeCapabilities = [10]string{
	CapabilityVolumeMounts,
	CapabilityVolumeDelete,
	CapabilityVolumeServe,
	CapabilityVolumeReceive,
	CapabilityVolumeTransfer,
	CapabilityVolumeVerify,
	CapabilityWorkloadStopTimeout,
	CapabilityVolumeBackup,
	CapabilityVolumeRestore,
	CapabilityVolumeImport,
}

var ExecCapabilities = [2]string{
	CapabilityWorkloadExec,
	CapabilityWorkloadTerminal,
}

var NetworkCapabilities = [21]string{
	CapabilityClusterLeave,
	CapabilityWireguardKeyEnsure,
	CapabilityWireguardInspect,
	CapabilityWireguardReconcile,
	CapabilityFirewallInspect,
	CapabilityFirewallReconcile,
	CapabilityCorrosionInspect,
	CapabilityCorrosionReconcile,
	CapabilityIngressReconcile,
	CapabilityIngressTLS,
	CapabilityIngressTLSRotation,
	CapabilityIngressRoutesV2,
	CapabilityIngressRouteOptions,
	CapabilityIngressStickySessions,
	CapabilityIngressMaintenance,
	CapabilityIngressCertificateImport,
	CapabilityIngressTrustedForwards,
	CapabilityFirewallPublishedPorts,
	CapabilityFirewallIngressProcess,
	CapabilityFirewallOutbound,
	CapabilityPublishedPortsLocal,
}
