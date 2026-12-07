# traffic

`crates/traffic` is now `internal/traffic`, with five subpackages:

- `woothee`: a port of Rust woothee 0.13.
- `geoip`: the MaxMind and DB-IP download, cache, and lookup.
- `sketches`: the t-digest, HLL++ and TopN blobs.
- `parser`: the Caddy and Traefik access-log parsers.
- The package itself holds enrich, aggregator, compaction, tailer and
  service.

`scripts/go-port/test-parity.sh traffic` reports 195 Rust and 195 Go tests,
with none skipped and none missing. Rust has 196 test functions, because
`json_escaped_fields_still_parse_and_decode` appears in two modules.

## Checked against Rust

The generators lived in `internal/traffic/testdata/rustoracle` and were removed
with the Rust code. They are at commit `a20f070` (see `docs/go-port/oracles.md`):
one cargo project with its own `[workspace]`, a copy of the crate's `Cargo.lock`, and
`gen.sh`. They link the real crate, and their goldens are committed, so the Go
tests keep comparing against Rust without a Rust toolchain.

- **woothee**: `woothee-go` differs from Rust woothee 0.13 on 436 of 30,778
  real user agents. The Go package is therefore a port of the Rust rules and
  dataset (`dataset.go` is generated). It matches Rust on all fields for
  30,778 of 30,778 user agents (`testdata/rust_corpus.jsonl.gz`). Rust `\d` is
  written as `\p{Nd}`, because Go `\d` matches ASCII only. Traffic no longer
  uses the `woothee-go` module in `go.mod`.
- **sketches**: the goldens in `sketches/testdata/rust_sketches.json.gz` cover:
  - 6 SipHash values.
  - 19 latency digests. Each is byte-identical, re-encodes to the same bytes,
    and gives the same 12 quantiles bit for bit.
  - 4 digest merges.
  - 16 HLL states. Each decodes, gives the same count, and re-encodes to the
    same bytes. Then come 8 pairwise merges, a `MergeBytes` fold, and the
    IPv4-mapped case.
  - TopN encode, decode and cap.

  All Rust-written blobs decode and merge in Go.
- **parser**: all 1,027 corpus lines (`parser/testdata/corpus.txt.gz`) give
  the same event or the same rejection. The oracle enables the serde_json
  `raw_value` feature, as the shipped binary does.
- **pipeline**: `TestPipelineMatchesRustOracle` sends log lines through parse,
  enrich (with a fixed fake GeoIP), aggregate, the store, and both compaction
  steps. It also runs `IPValueAllowed`. At each step it compares every
  value with Rust, including sketch bytes, quantile bits, unique counts,
  stored tiers and city coordinates. The cases:
  - `full`, `anonymized` and `off`: 2,612 values each.
  - `capped_topn2` and `capped_topn5`: 935 values each. They cover the window
    cap.
  - `recap_topn5`: 1,745 values. It covers a soft-cap eviction that a later
    key recovers from, and the 1m to 1h re-cap to 200.

  Every value is identical. Mutation checks confirm the test notices each of
  the following changes:
  - the IPv6 anonymize prefix;
  - the window `Cap`;
  - the `AddBounded` bound for paths;
  - the `AddBounded` bound for breakdowns;
  - both compaction `Cap` calls.

## Differences

- Rust serializes HLL `tmpset` (a `HashSet<u32>`) and TopN maps in random hash
  order, so its bytes vary from run to run. Go writes them sorted. The decoded
  value is the same, and the oracle sorts Rust output before comparing.
- `TopN.Cap`: Rust breaks count ties in hash order, which is random. Go breaks
  them by key. The capped goldens use distinct counts at every cap boundary,
  because Rust is not deterministic there otherwise.
- Go `math.Log` is 1 ulp off glibc `ln` on some inputs. No rounded HLL count
  changes. The sketches use explicit `float64()` conversions so that Go does
  not fuse multiply-adds on arm64 or amd64 v3.
- A corrupt HLL blob fails at decode. Rust accepts it and panics later.
- The parser does not use `encoding/json`. It has its own decoder with the
  serde_json 1.x rules: the RFC 8259 grammar, valid UTF-8 with paired surrogate
  escapes, and serde_json's number conversion. `encoding/json` accepts input
  that Rust rejects.
- `geoip`: errors keep the Rust prefixes, but the detail text after them comes
  from Go. Connect and TLS timeouts are set separately. The meta JSON is read
  case-insensitively. Download tests run only with
  `SENTINEL_NETWORK_TESTS=1`.
- `Service.Run(ctx)` takes the place of the Rust shutdown watch channel, and a
  dropped sender is the same as a cancelled `ctx`. As with tokio intervals,
  both tickers fire once at start.
- `Aggregator.TakeRollup` returns rows sorted by key. Rust returns them in
  hash order. The store does not depend on row order.
