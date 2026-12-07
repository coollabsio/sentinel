# Control-channel differential test

`scripts/go-port/diff-control.sh` runs real `sentinel` and `flux` binaries
that talk over the gRPC control channel. It sends the same commands through
the flux internal API for each pairing and compares every pairing with the
Rust baseline.

## Usage

Put the Rust binaries in `/tmp/rust/sentinel` and `/tmp/rust/flux`. "Get a
Rust baseline binary" in [`../oracles.md`](../oracles.md) says how to copy
them from the `1.1.11` release images or build them from commit `a20f070`.

```bash
go build -o /tmp/xe/ ./cmd/sentinel ./cmd/flux
scripts/go-port/diff-control.sh
```

Run it as root. Each sentinel runs in its own mount namespace with overlayfs
on top of `/etc`, `/var`, `/data`, `/run` and `/usr/local`. It needs
`python3` (stdlib only), `openssl`, `unshare` and overlayfs.

| Option | Effect |
|---|---|
| `--pairings LIST` | `sentinel+flux` pairs, comma separated. The first one is the baseline. Default: `rust+rust,go+go,go+rust,rust+go`. Use `rust+rust,rust+rust` to check that the script is deterministic. |
| `--plant container.logs` | The fake `podman logs` prints one extra line in every pairing except the baseline. Use it to prove that the comparison fails. |
| `--keep` | Keeps the workdir after a passing run. The workdir is always kept after a failure. |
| `--rust-sentinel`, `--rust-flux`, `--go-sentinel`, `--go-flux` | Binary paths. Defaults: `/tmp/rust/*` and `/tmp/xe/*`. |

The script prints one row per step and one column per pairing. A cell shows
`PASS` or `FAIL(kinds)`. After the table it prints the first difference of
each failure, with the baseline value first. The exit code is 1 if any cell
fails. The workdir has `<n>-<pairing>/` for each pairing, with
`sentinel.log`, `flux.log`, `argv.jsonl`, the overlay upper dirs and the
data dir. `<pairing>.raw.json` holds everything the script recorded, and
`<pairing>.rendered.json` holds the normalized form that it compared.

## What one pairing run does

1. Makes a test CA and a flux server certificate for `localhost` and
   `127.0.0.1` (P-256). It also makes an Ed25519 signing key for
   credentials. Every pairing uses the same PKI.
2. Starts a fake Coolify on a local port. It serves
   `POST /api/v1/sentinel/control/assignment`. Each answer has a fresh
   EdDSA credential signed with `openssl pkeyutl` (`sub` is `srv-diff-1`,
   `caps` are the advertised capabilities, and the lifetime is 10 minutes).
   It echoes the protocol range and the `trust_bundle_version` of the
   request. The fake Coolify also records `POST /flux/events`, the flux
   webhook.
3. Starts flux with its environment contract: `FLUX_LISTEN_ADDR`,
   `FLUX_INTERNAL_LISTEN_ADDR`, `FLUX_INTERNAL_EVENTS_URL`,
   `FLUX_INTERNAL_TOKEN`, `FLUX_ISSUER`, `FLUX_SIGNING_KEY_ID`,
   `FLUX_SIGNING_PUBLIC_KEY`, `FLUX_TLS_CERT_PATH` and `FLUX_TLS_KEY_PATH`.
4. Starts sentinel with `CONTROL_PLANE_ENABLED=true`,
   `PUSH_ENDPOINT=<fake Coolify>`, `FLUX_CA_PATH=<workdir copy of the CA>`
   and `FLUX_TRUST_BUNDLE_VERSION=1`. Push, the collector, storage, the log
   archive, GeoIP and traffic are off. `DOCKER_HOST` points at a fake Docker
   Engine that answers only `/_ping` and `/version`.
5. Waits for the `connected` event and then runs the steps below. Before a
   step ends, the script waits until no event and no tool call has arrived
   for 0.6 s.
6. Stops sentinel with SIGTERM, then flux, then any fake tool that is still
   running. It reads `commands.sqlite`.

`PATH` starts with a directory of fake tools: `podman`, `docker`,
`journalctl`, `systemctl`, `nft`, `ip`, `wg`, `wg-quick`, `resolvectl` and
`useradd`. Each one appends its argv to `argv.jsonl`. `podman` and
`journalctl` answer from the fixtures in `diff-control.py`. `nft` succeeds,
so the converger does not retry every 2 s. The others fail with
`fake <tool>: not available`. `podman events` blocks until its parent exits.
`podman exec --interactive` runs a small shell on the PTY that answers
`hello`, `size` and `exit`.

## Steps

| Step | What it checks |
|---|---|
| startup + connected | The assignment and `connected` event. Tool calls of the startup cleanup and services, compared sorted because these tasks run at the same time. |
| `system.ping`, `system.info`, `container.list` | Read-only lane. Journaled with a command ID that flux generates. |
| `logs.read` corrosion, discovery_dns | Read-only and not journaled. Reads the fake `journalctl`. `discovery_dns` with `limit` 1 is `truncated`. |
| `container.logs` managed, since, unmanaged, missing | `container inspect`, then `logs --timestamps --tail N [--since S] <id>`. Refusal texts. |
| invalid (flux): `lines=0`, malformed JSON, wrong bearer, unknown server | 422, 400 with the serde text, 401 and 404 from flux. Sentinel gets nothing. |
| `image.prune` | Serial lane, journaled with a caller command ID. Calls `ps`, `images`, `ps`, and `rmi` of the one unused image. |
| `image.prune` resend with the same ID | The journal replays the stored result and podman is not called. |
| `image.prune` with the same ID and another payload | `Command ID was already used for another request.` |
| invalid (sentinel): `image.prune` with a bad `keep` | `Command is invalid or expired.`, and nothing is journaled. |
| `workload.reconcile`, resend, stale generation, bad set hash | Desired set with one stopped workload. The converger runs `podman stop`, which fails, so a `workload_status` event follows. Not journaled. |
| `workload.exec` | The first poll answers `running`. The last poll has the exit code and the combined output of `podman exec <id> echo 'hello world'`. |
| invalid (sentinel): `workload.exec` on an unmanaged container | `The container is not a workload that Coolify manages.` |
| `workload.terminal` | `POST /v1/terminals`, then a WebSocket attach with the ticket. Sends `hello`, a resize to 100x30, `size` and `exit`. Compares the output, the `{"exit_code":7,...}` text message and the close frame. |
| `trust.bundle.update`, resend, same ID with another payload | Journaled. Writes `flux-ca.pem` and `flux-ca.version` next to `FLUX_CA_PATH`. |
| invalid (sentinel): `trust.bundle.update` that is not a CA | Journaled as a failure with `trust_bundle_update_failed`. |
| `servers.revoke`, then reconnect with bundle v2 | Flux sends `ShutdownHint`. The next assignment request and the next `connected` event carry `trust_bundle_version` 2. |
| `system.ping` after reconnect | Commands work on the new connection. |
| heartbeat | Waits up to 45 s for a heartbeat. Flux sets the interval to 30 s. The heartbeat carries `workload_generation` and `workload_set_hash`. |
| shutdown (SIGTERM) | `disconnected` of the last connection and the tool calls during shutdown. |

For each step the script compares four kinds of artifact:

- `http`: the status, the content type and the body of every flux answer.
- `events`: the webhook events that arrived during the step, with their
  bearer check and content type.
- `argv`: the fake tool calls during the step, in order.
- `journal`: the `command_executions` rows of the command IDs of the step.

It also compares these artifacts across the whole run:

- All assignment requests.
- The full journal.
- Every file below `/` that the sentinel wrote, from the overlay upper
  dirs. It compares the mode and a SHA-256 of each file. It compares
  `.pb` files decoded.
- The trust files.
- The `disconnected` events of replaced connections (see "Known
  differences").

The journal keeps `SHA-256(encoded Command)` as `request`, with
`created_at_unix_ms` and `expires_at_unix_ms` set to 0. For a command ID that
the caller chose, the digest is compared byte for byte. A Go sentinel must
encode a command exactly as prost does. Otherwise a resend after an upgrade
from Rust would be refused as a conflict. The `result` blob is decoded without
a schema and compared by field number.

## Normalization

Only these values are normalized. Everything else is compared exactly,
including JSON key order.

| Value | Where | Why |
|---|---|---|
| UUIDs | all strings | Numbered in order of first sight (`<uuid#n>`): command IDs that flux generates, the ping nonce, `connection_id`, the terminal `session_id`, and `boot_id`. Equal runs give equal numbers. |
| `ticket` | `/v1/terminals` answer | A random 64-character hex secret. |
| `observed_at_unix_ms`, `sentinel_time_unix_ms`, `timestamp_unix_ms` | JSON | Wall clock. |
| Journal `started_at`, `completed_at` | journal rows | Wall clock. Null stays null. |
| `CommandResult.observed_at_unix_ms` (4), `SystemPingResult.sentinel_time_unix_ms` (10.2), `WorkloadStatus.observed_at_unix_ms` (40.4.8), `LogEvent.timestamp_unix_ms` (25.2.1) | journal result | Wall clock. |
| `workload-<id>-<unix ms>-<n>` | status `event_id` | The ID holds the time in milliseconds. |
| `put_at_unix_ms` (3.9), status `observed_at_unix_ms` (3.2.8) | `desired-set.pb` | Wall clock. |
| `disk_total_bytes`, `disk_available_bytes`, `uptime_seconds`, `cpu_usage_percent`, `memory_used_bytes`, `memory_available_bytes`, `load_average_*`, `freed_bytes` | JSON | Live host readings. Only the JSON type is compared. |
| `SystemInfoResult` fields 9, 12, 15 to 20 and `ImagePruneResult.disk_available_bytes` | journal result | The same live readings. These fields are proto3 `optional`, so their presence is still compared. |
| `ImagePruneResult.freed_bytes` | journal result | Dropped. It is a plain proto3 scalar, so a 0 is not encoded. |
| `labels`, `fields` | JSON and the protobuf maps `ContainerObservation.labels`, `VolumeObservation.labels` and `LogEvent.fields` | Compared sorted. Rust `HashMap` order is random. |

Host values that are equal on one machine, such as `hostname`,
`kernel_version`, `cpu_count`, `memory_bytes` and `boot_id`, are compared.

## Known differences

- **Replaced connection streams.** On `ShutdownHint` or a credential
  refresh, the Rust sentinel returns from `connect` but leaves the old gRPC
  stream open. `send_workload_statuses`
  (`crates/control/src/connection.rs:264`) holds a clone of the request
  sender and exits only when the sender is closed, and that happens only
  after flux drops the stream. Flux therefore reports `disconnected` for the
  old connection after its 90 s heartbeat timeout or at sentinel exit. The
  Go sentinel cancels the stream when `connect` returns, so the event comes
  at once. This is a Rust bug, and the Go port does not reproduce it. The
  script compares the `disconnected` events of every connection except the
  last one across the whole run, not per step. Each one must appear exactly
  once.

## Proof runs

| Run | Result |
|---|---|
| `--pairings rust+rust,rust+rust` | All 33 steps and all 5 whole-run artifacts PASS. Earlier runs found the nondeterminism that the table above normalizes: label order, the terminal ticket, the startup call order, the status `event_id` and `desired-set.pb` times. |
| All four pairings, before the flux fix | `shutdown` events FAIL for `go+go`, `go+rust` and `rust+go`, and the revoke step FAILs for `go+rust`. The cause was the Go flux bug below. |
| All four pairings, after the fix | 33 steps x 3 pairings PASS, and all whole-run artifacts PASS. Two clean runs. Exit 0. |
| `--plant container.logs` | `container.logs managed` and `container.logs since` FAIL(http) in all three pairings, with `$[0].body.logs` showing the planted line. Exit 1. |

Bug found and fixed: `internal/flux/service.go`, `Stream`. The reader
goroutine dropped the error of `stream.Recv` when the stream context ended
at the same time. That happens when a sentinel resets the stream or exits.
`serve` then waited for the 90 s heartbeat timeout before it reported
`disconnected`. The Rust Flux reports it at once. The reader now sends the
end of the stream on a buffered `ended` channel.
`TestStreamReportsDisconnectedAtOnceWhenTheSentinelResetsTheStream` covers
it with 20 resets in a row.

## What the script does not exercise

| Gap | Reason |
|---|---|
| `workload.deploy`, `workload.lifecycle`, a converger deploy that succeeds | The fake `podman ps` never changes, so a started container never shows up and the converger retries. The workload unit compares the podman argv line by line (`notes/workload.md`). |
| network, wireguard, firewall, corrosion and ingress commands | They change host networking (`nft`, `wg-quick`, `systemctl`) and need corrosion. The net and ingress units cover them with oracles. |
| image build, load, serve and fetch, volume and database transfers, `Agent.Download` | They need buildkit, rsync, S3 or a second node. |
| `runtime_changed` events | `podman events` blocks and prints nothing. |
| `logs.read` source `sentinel` | Rust logs with `tracing` and Go logs with `slog`. The events differ in count and text by design (`notes/sentinel.md`). |
| Credential refresh | It happens a few minutes before expiry, and the run is shorter. The core unit tests cover it. |
| Flux restart while sentinel keeps running | Not scripted. The revoke step covers a reconnect. |
