# Rust oracle goldens

Several Go tests compare their output with golden files that the Rust
implementation wrote. The Rust code was removed after commit `a20f070`, the last
Rust commit. The goldens stay in the tree, and the tests read them. The
generators that need the Rust sources were removed with the Rust code. They
still exist at `a20f070`.

## Goldens and their generators

| Golden files | Generator at `a20f070` | Test |
|---|---|---|
| `internal/collector/testdata/sysinfo/*.golden` | `internal/collector/testdata/sysinfo/oracle/` (`main.rs.txt`, `Cargo.toml.txt`, `run.sh`) runs `collector::HostSampler` over fake `/proc` files | `internal/collector/host_test.go` |
| `internal/control/net/testdata/cases.json`, `oracle-results.json` | `internal/control/net/testdata/oracle/`: `extract.py`, `gen_cases.py`, then `cargo run --offline --release` | `TestRenderingMatchesTheRustOracle` |
| `internal/control/ingress/testdata/rust/*` | `internal/control/ingress/testdata/rust/go_oracle.rs.txt`, steps in the `README.md` next to it | `internal/control/ingress/golden_test.go` |
| `internal/control/transfer/testdata/scripts.golden` | `internal/control/transfer/testdata/scripts_oracle.sh` | `TestDatabaseScriptsMatchTheRustScripts` |
| `internal/traffic/parser/testdata/corpus.txt.gz`, `corpus.rust.jsonl.gz` | `internal/traffic/parser/testdata/gen_corpus.py`, then `internal/traffic/testdata/rustoracle/gen.sh` | `TestRustCorpusParity` |
| `internal/traffic/testdata/pipeline_*.jsonl.gz` | `internal/traffic/testdata/gen_pipeline_input.py`, then `rustoracle/gen.sh` | `TestPipelineMatchesRustOracle` |
| `internal/traffic/sketches/testdata/rust_sketches.json.gz`, `latency_pre_buffer_1000.hex` | `internal/traffic/testdata/rustoracle/gen.sh` | `internal/traffic/sketches/rustoracle_test.go` |
| `internal/traffic/woothee/testdata/rust_corpus.jsonl.gz` | `internal/traffic/testdata/rustoracle/gen.sh` | `internal/traffic/woothee/woothee_test.go` |

The input generators (`gen_corpus.py`, `gen_pipeline_input.py`, and
`gen_cases.py`) went too. A new input without a new Rust golden fails its test.

## Regenerate a golden

1. Check out the last Rust commit in a separate worktree:

   ```bash
   git worktree add /tmp/sentinel-rust a20f070
   ```

2. If you changed an input file, copy it into the same path in
   `/tmp/sentinel-rust`.
3. Run the generator from the table in `/tmp/sentinel-rust`. The comment at the
   top of each generator says how. The Rust oracles need the Rust toolchain
   from `rust-toolchain.toml` at that commit.
4. Copy the new golden files back into this tree.
5. Remove the worktree:

   ```bash
   git worktree remove /tmp/sentinel-rust
   ```

## Generators that still run

These generators do not read the Rust sources. They stay in the tree.

- `internal/traffic/woothee/testdata/gencrate` and `gendataset` read the
  published `woothee` 0.13.0 crate. Cargo keeps it under
  `~/.cargo/registry/src/index.crates.io-*/woothee-0.13.0/` after any build that
  uses it. You can also download the crate from
  <https://crates.io/api/v1/crates/woothee/0.13.0/download> and extract it.
- `internal/flux/testdata/capture_rust_rejections.py` takes a Rust `flux`
  binary.
- `cmd/sentinel/testdata/gen-cli-golden.py` and
  `cmd/sentinel/testdata/e2e/upgrade.sh` take a Rust `sentinel` binary.
- `scripts/go-port/diff-http.sh harvest` takes a Rust `sentinel` binary.

## Get a Rust baseline binary

The release images ship static musl binaries with the traffic feature. Copy
them out of the last Rust release, `1.1.11`:

```bash
id=$(docker create coollabsio/sentinel:1.1.11)
docker cp "$id:/app/sentinel" ./sentinel-rust
docker rm "$id"
id=$(docker create ghcr.io/coollabsio/flux:1.1.11)
docker cp "$id:/usr/local/bin/flux" ./flux-rust
docker rm "$id"
```

Release `1.1.11` is two commits older than `a20f070`. Both commits change the
control agent (Corrosion install and discovery DNS). For the exact baseline
that the port was compared with, build `a20f070` in the worktree from
"Regenerate a golden":

```bash
cargo build --release --locked -p sentinel -p flux --features sentinel/traffic
```

The binaries are in `target/release/`.
