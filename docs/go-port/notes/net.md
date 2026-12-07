# net unit (wave 3)

`internal/control/net` ports `crates/control/src/network.rs` and
`discovery.rs`: WireGuard, the nftables firewall and the local rules of
published ports, Corrosion and the discovery DNS resolver, the boot restore,
cluster leave, and the discovery endpoint publisher. All 55 net tests are
ported and none are skipped. Two more Rust names in these files
(`corrosion_schema_*` and `identity_is_absent_*`) are ported in core.

## Evidence

- `TestRenderingMatchesTheRustOracle` runs `testdata/cases.json` (559 seeded
  cases) through the Go functions. It compares each result as JSON with
  `testdata/oracle-results.json`, which the Rust functions produced. The
  cases cover the firewall, WireGuard and Corrosion renders, the DNS unit,
  the cluster ID, local ports, the nft transaction, reverse zones, resolver
  commands, the firewall snapshot and wg-quick parsers, conntrack, Corrosion
  membership and `wg show dump`. They include valid inputs and inputs with
  one odd value. A firewall or WireGuard render must match byte for byte,
  because a Rust Node stored its hash.
- To regenerate the goldens, run these commands in `testdata/oracle` of a
  checkout of commit `a20f070` (see `docs/go-port/oracles.md`).

  ```sh
  python3 gen_cases.py
  python3 extract.py ../../../../../crates/control/src/network.rs
  cargo run --offline --release
  rm -rf target src/extracted.rs
  ```

  `extract.py` copies the pure functions out of `network.rs` verbatim, so
  the oracle is the Rust code itself.
- `nft_test.go` ports Rust's nft evaluator, so the firewall tests check
  packet verdicts and not only the rendered text.

## Behavior that does not match Rust exactly

- The boot restore log names the step by its Rust variant name, such as
  `LoadFirewall`, without the fields that Rust's `Debug` output adds.
- When the Ingress, RenderIngress or RestoreTransferFirewall port is nil,
  the step that uses it is skipped. Rust calls the module directly.
- Cluster leave removes `var/lib/corrosion` with `os.RemoveAll`, which also
  removes it when it is a file. Rust's `remove_dir_all` fails on a file and
  ignores the error.
- If writing the private key to `wg pubkey` fails, Go reaps the child in
  the background. Rust drops the `Child` without waiting for it. The error
  text is the same.
- The drained endpoint test checks `drainDuration` against 5 seconds, not
  against ingress's `RENDER_INTERVAL`. The ingress unit owns the endpoint
  SQL assertion.
- The unit state (publisher lock, draining set, applied local rules) lives
  on one struct per process, not in module statics.

## Port contract

`New` fills `DrainEndpoint`, `ApplyLocalPorts`, `RestoreNetwork` and
`ClusterMesh`. It reads `Ingress`, `RenderIngress` and
`RestoreTransferFirewall` when it calls them, so the order of `New` calls in
`all.Build` does not matter. `ClusterMesh.Address` has no `/32` suffix, and
the errors use Rust's texts.
