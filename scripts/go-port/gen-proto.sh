#!/usr/bin/env bash
# Regenerates internal/protocol/controlv1 from crates/protocol/proto/control.proto.
# Downloads protoc and builds the Go plugins into a temp dir outside the repo;
# the .proto file is used unchanged (go_package comes from the M option).
set -euo pipefail

PROTOC_VERSION=36.2
PROTOC_GEN_GO_VERSION=v1.36.12      # keep equal to google.golang.org/protobuf in go.mod
PROTOC_GEN_GO_GRPC_VERSION=v1.6.2

repo="$(cd "$(dirname "$0")/../.." && pwd)"
module=github.com/coollabsio/sentinel
pkg="$module/internal/protocol/controlv1"
proto_dir="$repo/crates/protocol/proto"
out="$repo/internal/protocol/controlv1"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) asset=linux-x86_64 ;;
  Linux-aarch64 | Linux-arm64) asset=linux-aarch_64 ;;
  Darwin-x86_64) asset=osx-x86_64 ;;
  Darwin-arm64) asset=osx-aarch_64 ;;
  *) echo "unsupported platform $(uname -sm)" >&2; exit 1 ;;
esac

curl -fsSL -o "$tmp/protoc.zip" \
  "https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-${asset}.zip"
mkdir "$tmp/protoc"
(cd "$tmp/protoc" && unzip -q "$tmp/protoc.zip")

GOBIN="$tmp/bin" go install "google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION}"
GOBIN="$tmp/bin" go install "google.golang.org/grpc/cmd/protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION}"

rm -f "$out"/*.pb.go
mkdir -p "$out"
PATH="$tmp/bin:$PATH" "$tmp/protoc/bin/protoc" \
  -I "$proto_dir" \
  --go_out="$repo" --go_opt="module=$module" --go_opt="Mcontrol.proto=$pkg;controlv1" \
  --go-grpc_out="$repo" --go-grpc_opt="module=$module" --go-grpc_opt="Mcontrol.proto=$pkg;controlv1" \
  control.proto

echo "generated: $(cd "$repo" && ls internal/protocol/controlv1/*.pb.go | tr '\n' ' ')"
