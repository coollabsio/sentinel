# transfer unit (wave 3)

`internal/control/transfer`: volume_transfer, volume_backup, database_dump,
image_transfer and the `volume.delete` handler. 16/16 Rust tests ported, none
skipped.

## Evidence

- `testdata/scripts.golden` is printed by the Rust script constants
  (`testdata/scripts_oracle.sh` at commit `a20f070`, needs rustc; see
  `docs/go-port/oracles.md`). `TestDatabaseScriptsMatchTheRustScripts`
  compares all 42 engine/mode/database scripts and arguments byte for byte.
- `TestFirewallCommandsMatchRust` logs the nft argument vectors of a fake `nft`.
- `TestBacksUpAVolumeToS3AndRestoresItIntoAnotherVolume` runs real tar and
  zstd against a fake S3 through the executor: parts, ETag, SHA-256, restore
  of contents and modes.
- `TestARefusedFluxDownloadNamesTheRefusal` runs `Agent.Download` against the
  controltest Flux over a real gRPC connection.

## Behavior that does not match Rust exactly

- HTTP transport error texts come from net/http, not reqwest (the URL is
  still stripped, and "X-Amz-" still collapses to the generic message).
  reqwest's per-read timeout is a per-read deadline on the connection.
- gRPC status messages of transport failures come from grpc-go.
- Cleanup and the database restore file use `node.Root` instead of a fixed
  `/`. Production is identical (Root is `/`).
- Unit state lives on one struct per process instead of module statics.

## Port contract

`ClusterMesh` must return what Rust's `Mesh::read` returns: its errors
("The cluster firewall is not applied on this Node.", "The cluster
WireGuard interface is not applied on this Node.") and `Address` without
the `/32` suffix. Transfer parses `Address` as plain IPv4 and fails with
"The cluster WireGuard address is invalid." otherwise.
