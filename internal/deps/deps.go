//go:build tools

// Package deps pins every third-party module the Go port uses, so go mod tidy
// keeps them in go.mod before the ported packages import them. Port workers
// may not edit go.mod; see docs/go-port/deps.md. Delete this file once every
// module here has a real importer.
package deps

import (
	_ "github.com/coder/websocket"
	_ "github.com/creack/pty"
	_ "github.com/hashicorp/golang-lru/v2"
	_ "github.com/joho/godotenv"
	_ "github.com/moby/moby/api/types/container"
	_ "github.com/moby/moby/client"
	_ "github.com/oschwald/maxminddb-golang/v2"
	_ "github.com/woothee/woothee-go"
	_ "golang.org/x/crypto/acme"
	_ "golang.org/x/crypto/chacha20poly1305"
	_ "golang.org/x/sys/unix"
	_ "google.golang.org/grpc"
	_ "google.golang.org/grpc/health"
	_ "google.golang.org/protobuf/proto"
	_ "modernc.org/sqlite"
)
