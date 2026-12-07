# workload unit (wave 3)

`internal/control/workload` ports the workload half of
`crates/control/src/commands.rs` (deploy, lifecycle, the Podman arguments),
`workload_set.rs`, `convergence.rs`, `restore.rs`, `runtime_events.rs`,
`secrets.rs`, `files.rs`, `container_socket.rs`, `runtime_options.rs`,
`isolation.rs`, `cdi.rs` and `workload_user.rs`. All 77 workload tests are
ported and none are skipped.

## Wiring

`workload.New(node)` returns the unit's `control.Features`: the
`workload.deploy`, `workload.lifecycle` and `workload.reconcile` handlers,
the boot restore, the `podman events` watcher and the converger services,
the GPU and runtime-events fields of `system.info`, and the `Workloads` and
`RuntimeEvents` hooks. It also sets the ports this unit owns:
`Ports.HoldConvergence` and `Ports.DesiredImages`. At call time it uses
`Ports.DrainEndpoint`, `Ports.ApplyLocalPorts` and `Ports.RestoreNetwork`.
When one of them is nil, its step is skipped. `all.Build` adds
`features.Merge(workload.New(node))`.

## Behavior that does not match Rust exactly

- Podman runs from `node.Podman` and paths are under `node.Root`. Rust uses
  the literal `podman` and `/`. Both are the same in production. CDI specs
  are also read under `node.Root`.
- The boot restore calls `Ports.RestoreNetwork` for its network half. Rust
  calls the network module directly.
- The CDI JSON decoder and the `podman events` decoder accept only the
  object form. serde also accepts a struct written as a JSON array. A
  duplicate key in a `podman events` line keeps the last value; serde
  refuses the line, which makes it a runtime change instead of a workload
  change.
- Podman gets the workload environment in the order of the request. Rust
  passes it through a sorted map. The values are the same, and a later
  duplicate wins in both.
- `rustDebug` decides which characters to escape with Go's
  `unicode.IsPrint`, and Rust uses its own grapheme tables. They differ only
  for rare code points in error texts.
- `ioErrorKind` maps the common errno values to the Rust `ErrorKind` text.
  Other values give `uncategorized error`.
- A panic in a converger or restore pass is recovered and logged, like the
  JoinError of Rust's `spawn_blocking`.
