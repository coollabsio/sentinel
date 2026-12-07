#!/usr/bin/env bash
# gRPC control-channel differential harness for the Go port.
#   diff-control.sh [--pairings rust+rust,go+go,go+rust,rust+go] [--plant container.logs] [--keep]
#                   [--rust-sentinel P] [--rust-flux P] [--go-sentinel P] [--go-flux P]
# Runs real sentinel and flux binaries per pairing, drives commands through
# flux's internal API, and compares every pairing with the first (baseline).
# Needs root (mount namespace + overlayfs), python3, openssl.
# See docs/go-port/notes/diff-control.md. Default binaries: /tmp/rust/{sentinel,flux}
# and /tmp/xe/{sentinel,flux}. To get the Rust ones, see "Get a Rust baseline
# binary" in docs/go-port/oracles.md.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I "$here/diff-control.py" run "$@"
