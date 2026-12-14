# Split of `crates/control` for the Go port

`crates/control` is the Sentinel side of the gRPC control channel to Flux:
about 21,000 production lines in 34 modules and 262 tests. Wave 2 ports the
core and the shared leaf packages. Wave 3 ports five feature units in
parallel. Each unit owns one Go directory and never imports another unit.

## Why the Rust modules cannot map one to one

The Rust modules call each other freely. `network`, `discovery` and `ingress`
call each other in a cycle. `commands` (the dispatcher) calls every feature.
Go packages cannot form a cycle, and parallel workers cannot compile against
a package that does not exist yet. The design removes each cross-unit edge in
one of two ways:

1. **Shared code moves down** into a leaf package that wave 2 ports now
   (`host`, `corrosion`, `registry`, `volumes`, `trust`, `logs`).
2. **A cross-unit call becomes a port.** A port is a function field on
   `control.Ports`. The unit that implements the call fills the field. The
   unit that makes the call reads the field. `internal/control/all` builds
   every unit and fills the ports.

## Package layers

Each layer imports only the layers below it.

```
internal/control/all          wiring: builds every unit, fills control.Ports
  |
internal/control/{net,ingress,workload,transfer,images}   wave 3 feature units
  |
internal/control              core: executor, journal, connection, assignment,
  |                           Node/Features/Ports, system.ping/info, container.list
  |
internal/control/{corrosion,registry,volumes,trust,logs}  shared leaves
  |
internal/control/host         processes, files, podman helpers, shared constants
```

Tests for units use `internal/control/controltest` (see "Test harness").

## Core API used by the feature units

The core is in `internal/control`. The exact signatures are in the Go code.
This list names the parts that units use:

- `control.Handler`: one command type. The fields are `Type`, `Journaled`,
  `ReadOnly` (runs in the read lane), `Validate(cmd) error`, `NamesRefusal`
  (the refusal message of `Validate` goes to Flux, as for deploy and
  lifecycle), `FailureCode`, and `Run(ctx, cmd, result) error`. `Run` sets
  `result.Payload` when it succeeds. It returns `control.Fail(code, msg)` for
  a failure with a code other than `FailureCode`, or any other error to fail
  with `FailureCode` and `err.Error()`.
- `control.Node`: the host context for one process. The fields are `Root`
  (`/` in production, a temporary directory in tests), `Podman`, `Version`,
  `ControlTLS`, the `Discovery`, `Ingress` and `RuntimeChanged` triggers,
  `Commands` (the serial lane, through `Commands.Exclusive(fn)`), and
  `Ports`.
- `control.Features`: the parts a unit gives to the core. The fields are
  `Handlers`, `Cleanup` (startup cleanup that runs before the services),
  `Services` (background loops that stop when their context ends),
  `SystemInfo` (functions that fill fields of `system.info`), `Workloads`
  (the `WorkloadState` that Hello, heartbeats and event acks use),
  `Terminal` (attaches to each connection and receives `TerminalInput`), and
  `RuntimeEvents` (attaches to each connection).
- `control.Outbox`: sends an `AgentMessage` on the open connection. Use
  `Send(msg) bool`.
- `control.CurrentFluxLink()`: the gRPC connection and credential of the
  current Flux connection. `database.import` uses it for `Agent.Download`.
- `control.Trigger`: a wake-up signal with one stored permit, like
  `tokio::sync::Notify::notify_one`.

## Ports

| Port | Called by | Filled by | Rust today |
|---|---|---|---|
| `DrainEndpoint(name) (release, wait)` | workload (lifecycle stop/remove) | net | `discovery::drain_endpoint` |
| `ApplyLocalPorts([]LocalPort) error` | workload (converger) | net | `CommandExecutor::apply_local_ports` + `network::*local_ports*` |
| `RestoreNetwork() bool` | workload (boot restore) | net | `restore_once` network half: `read_applied_network`, `restore_plan`, `apply_restore_step` |
| `ClusterMesh() (ClusterMesh, error)` | transfer (volume and image transfer) | net | `volume_transfer::Mesh::read` |
| `RenderIngress() error` | net (drain wait) | ingress | `ingress::render_once` |
| `Ingress` (`IngressUnit`: `Lock`, `Enabled`, `Unit`, `Remove`) | net (cluster leave, boot restore, inspect) | ingress | `ingress::{ingress_lock, enabled, ingress_unit, remove}` |
| `HoldConvergence(container) release` | transfer (volume backup) | workload | `convergence::hold` |
| `DesiredImages() []string` | images (image prune) | workload | `WorkloadSet::images` |
| `RestoreTransferFirewall()` | net (firewall load) | transfer | `volume_transfer::restore_firewall` + `image_transfer::restore_firewall` |

A port is nil until `all` fills it. A unit that calls a port in a test sets
the port itself.

## Units

Sizes count Rust production lines without the `#[cfg(test)]` modules.
Test counts include the tests from `tests.rs` that each unit owns.

| Unit | Go dir | Rust modules | Rust prod lines | Rust tests | Wave |
|---|---|---|---|---|---|
| core | `internal/control` + leaves | `connection`, `assignment`, `commands` (dispatch, journal, ping, info, container list), `trust`, `logs`, `registry`, `volumes`, corrosion client from `discovery`/`ingress`/`network`, helpers from `network`/`builder`/`image_transfer`/`volume_transfer` | about 4,100 | 56 | 2 |
| net | `internal/control/net` | `network`, `discovery` | about 3,500 | 55 | 3 |
| ingress | `internal/control/ingress` | `ingress`, `ingress_options`, `ingress_tls`, `acme` | 2,960 | 31 | 3 |
| workload | `internal/control/workload` | `commands` (deploy, lifecycle, podman args), `workload_set`, `convergence`, `restore`, `runtime_events`, `secrets`, `files`, `container_socket`, `runtime_options`, `isolation`, `cdi`, `workload_user` | about 4,050 | 77 | 3 |
| transfer | `internal/control/transfer` | `volume_transfer`, `volume_backup`, `database_dump`, `image_transfer`, plus the `volume.delete` handler | 4,230 | 16 | 3 |
| images | `internal/control/images` | `builder`, `image_prune`, `container_logs`, `exec`, `terminal` | 2,690 | 27 | 3 |

Total: 262 tests.

### core (wave 2)

- Rust tests in modules (2), ported in `corrosion` because the functions
  they test moved there: `discovery.rs`
  `identity_is_absent_until_both_cluster_files_exist` and `network.rs`
  `corrosion_schema_declares_the_ingress_route_table_and_is_rewritten_when_outdated`.
- Tests from `tests.rs` (54):
  `a_read_only_command_does_not_wait_behind_the_serial_lane`,
  `executes_and_deduplicates_system_ping_commands`,
  `executes_system_info_commands`,
  `system_info_prefers_podman_when_a_docker_compatibility_command_is_also_present`,
  `rejects_a_command_type_and_payload_mismatch`,
  `rejects_expired_system_ping_commands`, `rejects_system_ping_without_a_nonce`,
  `rejects_a_duplicate_command_id_with_a_different_payload`, the 15
  assignment tests (`polls_again_after_a_disabled_assignment` to
  `rejects_invalid_client_configuration_without_exposing_token`), the 6
  transport and TLS tests (`selects_flux_transport_from_assignment_url_scheme`
  to `rejects_plaintext_flux_urls_outside_development`),
  `rejects_assignment_with_a_different_trust_bundle_version_before_connecting`,
  `refreshes_flux_credentials_before_they_expire`, the 3 podman inventory
  tests, the 5 journal tests (`command_results_replay_from_the_durable_journal_after_restart`,
  `command_recovery_ignores_dispatch_timestamps`,
  `the_coolify_driven_endpoint_reconcile_command_is_no_longer_accepted`,
  `interrupted_durable_commands_are_not_executed_again`,
  `completed_commands_replay_after_the_request_expired`), the 8 logs tests
  (`executes_sentinel_logs_read_commands` to
  `logs_read_commands_are_not_journaled_but_other_commands_are`), and the 7
  trust tests (`validates_trust_bundles_as_bounded_lists_of_ca_certificates`
  to `reconnects_with_an_updated_trust_bundle_without_a_restart`).
- Leaf packages:
  - `host`: `output_with_timeout`, `network::run`, `hash`, `atomic_write`,
    `write_if_changed`, `unix_seconds`, `now_millis`, `state_path`,
    `ipv4_network`, `ipv4_in_cidr`, `valid_stack_service_name`,
    `valid_discovery_label`, `sha512_file`, `human_bytes`, `available_bytes`,
    `podman_failure`, the podman timeouts, `boot_id`,
    `parse_podman_containers`, `valid_local_image`, `image_id`, and the
    constants that other units read (`UID_BASE`, `UID_COUNT`, `BUILD_LABEL`,
    `BUILDKIT_IMAGE`, `LOCAL_IMAGE_PREFIX`, volume transfer `PORTS`,
    `COOLIFY_NFT_TABLE`, `INGRESS_UNIT`, `INGRESS_UNIT_FILE`).
  - `corrosion`: `corrosion_api`, `post_transaction`, `read_identity`,
    `parse_query_events`, `ensure_corrosion_schema`, `corrosion_schema`
    (also used by `cmd/sentinel` discovery DNS), and the identity file
    constants.
  - `registry`: all of `registry.rs`.
  - `volumes`: all of `volumes.rs`.
  - `trust`: all of `trust.rs`.
  - `logs`: all of `logs.rs` (the log buffer, the `slog` handler for
    `cmd/sentinel`, and journald reads).

### net (wave 3)

- Rust modules: `network.rs` (3,100), `discovery.rs` (646). The corrosion
  client and the helpers listed under `host` are already ported.
- Rust tests (55): 42 in `network.rs`, 10 in `discovery.rs` (one test of
  each moved to core with the corrosion client), and from
  `tests.rs`: `executes_typed_wireguard_inspection_without_exposing_a_private_key`,
  `corrosion_reconcile_command_writes_the_node_dns_name`,
  `corrosion_reconcile_command_rejects_a_missing_or_invalid_node_dns_name`.
- Handlers: `cluster.leave`, `wireguard.key.ensure`, `wireguard.inspect`,
  `wireguard.reconcile`, `firewall.inspect`, `firewall.reconcile`,
  `corrosion.inspect`, `corrosion.reconcile`.
- Services: the discovery publisher (`discovery::run`).
- Fills: `DrainEndpoint`, `ApplyLocalPorts`, `RestoreNetwork`, `ClusterMesh`.
- Uses: `Ingress`, `RenderIngress`, `RestoreTransferFirewall`, `Node.Discovery`,
  `Node.Ingress`, and `host.StatePath` (the converger reads
  `firewall.state` through it).

### ingress (wave 3)

- Rust modules: `ingress.rs` (1,410), `ingress_options.rs` (339),
  `ingress_tls.rs` (561), `acme.rs` (656).
- Rust tests (31): all in those modules (21 + 6 + 1 + 2), and from `tests.rs`:
  `executes_capability_gated_ingress_reconciles_and_wakes_the_renderer`.
- Handlers: `ingress.reconcile` (notifies `Node.Ingress` after it succeeds).
- Services: the ingress renderer (`ingress::run`) and the certificate issuer
  (`acme::run`).
- SystemInfo: `ingress_certificates`, `ingress_tls_key_id`.
- Fills: `RenderIngress`, `Ingress`.

### workload (wave 3)

- Rust modules: from `commands.rs`, the deploy and lifecycle half:
  `workload_deploy`, `workload_lifecycle`, `podman_deploy_args`,
  `podman_lifecycle_args`, `podman_health_args`, `podman_runtime_variable`,
  `ensure_workload_network`, `network_inspect_has_subnet`,
  `container_mac_address`, `valid_dns_search_domain`, `TemporaryAuthFile`,
  `converge_*`, `applied_firewall_revision`, `drain_before_stopping`
  (about 700 lines). Also `workload_set.rs` (608), `convergence.rs` (780),
  `restore.rs` (388), `runtime_events.rs` (328), `secrets.rs` (216),
  `files.rs` (202), `container_socket.rs` (68), `runtime_options.rs` (246),
  `isolation.rs` (217), `cdi.rs` (312), `workload_user.rs` (34).
- Rust tests (77): all in those modules (12 convergence, 9 restore, 4
  secrets, 4 files, 3 container_socket, 12 runtime_options, 4 isolation, 6
  cdi, 3 workload_user), and 20 from `tests.rs`:
  `podman_events_wake_the_converger_only_for_workload_changes`,
  `watches_container_runtime_events_and_builds_typed_notifications`,
  `passes_dns_search_domains_of_the_coolify_zone`,
  `deploy_writes_workload_files_and_remove_deletes_them`,
  `builds_shell_free_podman_deploy_arguments`,
  `gives_the_runtime_options_v2_in_a_fixed_order`,
  `refuses_podman_label_keys_in_the_labels`,
  `validates_the_existing_podman_network_subnet`,
  `rejects_unsafe_or_oversized_deploy_requests`,
  `uses_the_requested_image_pull_policy`,
  `rejects_invalid_workload_resource_settings`,
  `builds_shell_free_podman_lifecycle_arguments`,
  `rejects_unsafe_workload_lifecycle_requests`,
  `workload_commands_keep_a_durable_stop_marker`,
  `failed_workload_commands_leave_the_prior_stop_intent`,
  `workload_commands_reject_names_that_cannot_be_a_stop_marker`,
  `container_mac_addresses_are_stable_locally_administered_and_unique_per_address`,
  `passes_any_podman_environment_variable_and_rejects_unpassable_ones`,
  `health_check_accepts_the_shell_form_and_the_exec_form`,
  `names_the_refused_field_of_an_invalid_deploy`.
- Handlers: `workload.deploy` and `workload.lifecycle` (both with
  `NamesRefusal`, and both notify `Node.Discovery` and `Node.Ingress` after
  they succeed), and `workload.reconcile` (`ReadOnly`, not journaled).
- Services: the boot restore (`restore::run`, which holds
  `Node.Commands.Exclusive` for each pass), the runtime events watcher, and
  the converger.
- `Workloads`: the `WorkloadSet`. `RuntimeEvents`: the runtime events
  subscriber. SystemInfo: `gpu_cdi_devices`, `gpu_cdi_check`,
  `runtime_events`.
- Fills: `HoldConvergence`, `DesiredImages`. Uses: `DrainEndpoint`,
  `ApplyLocalPorts`, `RestoreNetwork`.
- `restore.rs` tests that read network state (`read_applied_network`,
  `state_path`) set the `RestoreNetwork` port in the test or use
  `host.StatePath`.

### transfer (wave 3)

- Rust modules: `volume_transfer.rs` (1,157), `volume_backup.rs` (1,027),
  `database_dump.rs` (743), `image_transfer.rs` (1,307). `volumes.rs` is
  already in the `volumes` leaf.
- Rust tests (16): 14 in `image_transfer.rs`, and from `tests.rs`:
  `database_import_accepts_only_fixed_compressions_formats_and_one_source`,
  `database_restore_leftovers_are_deleted_at_start`.
- Handlers: `volume.delete`, `volume.serve`, `volume.receive`,
  `volume.backup`, `volume.restore`, `database.dump`, `database.restore`,
  `database.import`, `database.import.host_file` (an import from a file on
  the host, and `database.import.inspect`), `image.serve`, `image.fetch`.
  Only `volume.delete` is journaled.
- Cleanup: the `remove_leftovers` functions of `volume_transfer`,
  `image_transfer` and `database_dump`.
- Fills: `RestoreTransferFirewall`. Uses: `ClusterMesh`, `HoldConvergence`,
  `control.CurrentFluxLink`.

### images (wave 3)

- Rust modules: `builder.rs` (1,344), `image_prune.rs` (338),
  `container_logs.rs` (256), `exec.rs` (346), `terminal.rs` (406).
- Rust tests (27): 12 in `builder.rs`, 7 in `image_prune.rs`, and 8 from
  `tests.rs`: `validates_container_logs_requests`,
  `rejects_invalid_or_ungranted_container_logs_commands`,
  `builds_podman_container_logs_arguments_without_a_shell`,
  `only_reads_logs_of_containers_managed_by_coolify`,
  `container_logs_truncation_keeps_the_newest_whole_lines`,
  `reads_managed_container_logs_with_stdout_and_stderr_in_order`,
  `refuses_to_read_logs_of_unmanaged_or_missing_containers`,
  `container_logs_commands_are_not_journaled`.
- Handlers: `image.build`, `builder.reconcile`, `image.load`, `image.prune`,
  `container.logs` (`ReadOnly`, not journaled), `workload.exec` and
  `workload.terminal` (not journaled).
- Cleanup: `remove_builtin_registry` (in the `registry` leaf) and
  `remove_build_inputs_after_builds`.
- `Terminal`: the terminal sessions. Uses: `DesiredImages`.

## Rules for wave 3 workers

- Each unit exports `New(node *control.Node) control.Features`. `all.Build`
  calls every `New` and fills `node.Ports`.
- Keep the journaling and lane flags from Rust. The core reads them from the
  `Handler`. Rust's list is in `CommandExecutor::execute` and
  `connection::READ_ONLY_COMMANDS`.
- A handler that wakes the discovery publisher or the ingress renderer
  calls `node.Discovery.Notify()` or `node.Ingress.Notify()` only after it
  succeeds. The Rust executor does this from the result payload type.
- Do not edit `internal/control/all`. The lead adds one line for each unit
  after wave 3.

## Core behavior that does not match Rust exactly

- The journal request drops unknown proto fields (prost drops them on
  decode) and encodes maps in key order. Rust map order was random, so a
  replayed command with a map could conflict in Rust and does not in Go.
- The assignment `flux_url` is parsed with `net/url` and normalized the way
  the `url` crate does for common forms: an empty path becomes `/`, the host
  is lowercased, and the default port is dropped. Exotic forms such as IDNA
  hosts or percent-encoded hosts can differ.
- `credential_expires_at` uses Go RFC 3339 parsing.
- `available_parallelism` reads the cgroup v2 quota of the process's own
  cgroup only. It does not read the cgroup v1 quota or parent quotas.
- A lane send also stops when the connection context ends.
- grpc-go reports stream errors at `Recv`. They map to the same
  `FluxConnectionError` (handshake) as in Rust.
- The assignment JSON decoder replaces lone surrogates instead of rejecting
  them. HTTP and TLS error texts come from the Go stack.
- Leaves: Go x509 rejects CA certificates with a negative serial. Corrosion
  numbers outside the f64 range and JSON nested deeper than 128 levels are
  accepted.
