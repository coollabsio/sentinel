#!/usr/bin/env bash
# Regenerates the Rust-oracle golden files under internal/traffic. Needs the
# Rust workspace (crates/traffic) and a cargo toolchain; run from anywhere.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/traffic-oracle-target}"
cargo build --release --offline --manifest-path "$here/Cargo.toml"
bin="$CARGO_TARGET_DIR/release"
# woothee: user-agent corpus -> Rust woothee 0.13 results.
zcat "$here/../../woothee/testdata/rust_corpus.jsonl.gz" | python3 -I -c '
import json, sys
for l in sys.stdin: print(json.loads(l)["ua"])' | "$bin/woothee" | gzip -9n > "$here/../../woothee/testdata/rust_corpus.jsonl.gz.new"
mv "$here/../../woothee/testdata/rust_corpus.jsonl.gz.new" "$here/../../woothee/testdata/rust_corpus.jsonl.gz"
# sketches: t-digest / HyperLogLog++ / TopN blobs, quantiles and counts.
"$bin/sketches" | gzip -9n > "$here/../../sketches/testdata/rust_sketches.json.gz"
cp "$here/../../../../crates/traffic/tests/fixtures/latency_pre_buffer_1000.hex" "$here/../../sketches/testdata/"
# parser: access-log corpus -> Rust detect/parse_line results.
parser="$here/../../parser/testdata"
zcat "$parser/corpus.txt.gz" | "$bin/parse" | gzip -9n > "$parser/corpus.rust.jsonl.gz.new"
mv "$parser/corpus.rust.jsonl.gz.new" "$parser/corpus.rust.jsonl.gz"
# pipeline: parse -> enrich -> aggregate -> store -> compaction, per IP mode.
traffic="$here/.."
(cd "$traffic" && python3 -I gen_pipeline_input.py)
for mode in full anonymized off; do
  zcat "$traffic/pipeline_input.jsonl.gz" | "$bin/pipeline" "$mode" 1000 | gzip -9n > "$traffic/pipeline_$mode.rust.jsonl.gz"
done
# Capped scenario: distinct counts per group keep the Rust cap deterministic.
for n in 2 5; do
  zcat "$traffic/pipeline_capped_input.jsonl.gz" | "$bin/pipeline" full "$n" | gzip -9n > "$traffic/pipeline_capped_topn$n.rust.jsonl.gz"
done
zcat "$traffic/pipeline_recap_input.jsonl.gz" | "$bin/pipeline" full 5 | gzip -9n > "$traffic/pipeline_recap_topn5.rust.jsonl.gz"
