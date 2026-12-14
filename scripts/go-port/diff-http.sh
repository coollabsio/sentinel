#!/usr/bin/env bash
# HTTP differential harness for the Go port: diff-http.sh <binA> <binB> [options]
# Runs both sentinel binaries on copies of one seeded database and compares
# every openapi.json route. See docs/go-port/notes/diff-http.md.
#   diff-http.sh harvest <rust-binary>   regenerates diff-http-traffic-sample.json
# To get a Rust binary as a baseline, see "Get a Rust baseline binary" in
# docs/go-port/oracles.md.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1:-}" == "harvest" ]]; then
  shift
  exec python3 -I "$here/diff-http.py" harvest "$@"
fi
exec python3 -I "$here/diff-http.py" run "$@"
