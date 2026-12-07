# Flux and protocol port notes

Unit: `crates/protocol` (the hand-written part) is ported to
`internal/protocol`, and `crates/flux` to `internal/flux` and `cmd/flux`.
`internal/protocol/controlv1` is generated code and was not edited.

## External contracts

Coolify (`app/Services/Flux*`, `terminal-server.js`) uses Flux through these
surfaces. All of them are kept byte-compatible:

- **Process start:** Coolify starts Flux with `pcntl_exec` and environment
  variables only, with no flags. The variables are `FLUX_LISTEN_ADDR`,
  `FLUX_INTERNAL_LISTEN_ADDR`, `FLUX_INTERNAL_EVENTS_URL`,
  `FLUX_INTERNAL_TOKEN`, `FLUX_ISSUER`, `FLUX_SIGNING_KEY_ID`,
  `FLUX_SIGNING_PUBLIC_KEY`, the optional `FLUX_PREVIOUS_*` pair,
  `FLUX_TLS_CERT_PATH` and `FLUX_TLS_KEY_PATH`, `FLUX_TRANSFER_ROOT`,
  `FLUX_DEVELOPMENT_ALLOW_PLAINTEXT`, and `RUST_LOG`. A set-but-empty
  variable behaves as it does in Rust. For example, an empty events URL is
  used and fails.
- **Internal API (`127.0.0.1:7080`):** Requests carry a Bearer token and a JSON
  body. Responses keep the same status codes and plain-text error bodies.
  Coolify matches some body texts, such as `already running` (409). JSON
  responses keep serde field order and number formatting. Floats are written
  as serde_json 1.0.151 writes them, with `1e+16` for positive exponents.
- **Events webhook:** Flux sends `POST` requests with
  `Content-Type: application/json` and the same keys, key order, and omissions.
  Any 2xx answer counts as success. The `connected` event is retried 3 times,
  after 1 s and then 2 s.
- **Terminal WebSocket:** The client attaches with a Bearer ticket. Stdin
  arrives as binary messages, and resize as `{"resize":{...}}` text. The last
  text message is `{"exit_code":N,"reason":...}`, followed by a close frame
  with no status code.
- **gRPC for Sentinel:** Status codes and messages are the same, including the
  `Download` grants. The `""` health service reports serving. Any other
  service gets `NotFound "service not registered"`, as with tonic-health.

## How parity was checked against the Rust binary

The Rust Flux was built with `cargo build -p flux --bin flux` and run next to
the Go Flux with the same environment:

- **Request bodies:** 133 malformed and edge-case bodies are covered: syntax
  errors, serde type, value, length, and duplicate errors, flatten, untagged,
  enum map form, recursion limit, surrogates, invalid UTF-8, and float display.
  The Rust status and body for each one are stored in
  `internal/flux/testdata/rust_json_rejections.json`.
  `TestInternalAPIRejectsBodiesLikeTheRustFlux` requires the Go Flux to answer
  each one byte for byte. To add a case, put it in the fixture and run
  `internal/flux/testdata/capture_rust_rejections.py target/debug/flux`.
- **Routing and headers:** 404 and 405 answers, the `Allow` header, percent
  decoding, content-type variants, and WebSocket upgrade refusals were
  compared with curl. They match, apart from header name case (HTTP headers
  are case-insensitive).
- **Startup errors:** The Go Flux prints the same `Error: <Debug>` line and
  exits with 1 for 14 misconfigurations, such as `NotPresent`,
  `InvalidLastSymbol(2, 100)`, `AddrParseError(Socket)`, and
  `Os { code: 98, kind: AddrInUse, ... }`.
- **gRPC:** A probe client checked health, the credential checks (missing,
  garbage, lowercase `bearer`, wrong key ID, expired, too long, not yet
  valid), the Hello errors, Welcome, a second Hello, and the `Download`
  refusals. The answers are the same.
- **Commands and results:** A fake Sentinel connected to each binary with
  every capability. It then posted a valid body to all 35 POST routes. For
  each route it answered once with FAILED, once with an empty SUCCEEDED
  result, and once with a SUCCEEDED result whose every field was filled. The
  command sent to Sentinel (in protojson form, with the expiry offset from
  the request time) and the HTTP status, content type, and body are the same
  for every case. The command ID, nonce, and creation time were normalized
  before comparing.

## Behavior that differs

- **Logs:** Logs use `log/slog` text on stdout, not the tracing format.
  `RUST_LOG` accepts only a bare level (`debug`, `warn`, ...); per-target
  directives fall back to info.
- **Transport stack:** grpc-go and net/http replace tonic, hyper, and rustls.
  Status codes and messages that Flux returns are the same. Texts that the
  stack generates differ, such as "message larger than max" and HTTP/2 or TLS
  protocol errors. The internal API does not serve h2c (HTTP/2 without TLS);
  Coolify uses HTTP/1.1. A failure while reading a request body is still
  a 400, but its text comes from Go.
- **Unknown protobuf fields:** The Go protobuf runtime keeps unknown fields.
  Flux never re-encodes Sentinel messages, so this cannot be seen from
  outside.
- **TLS keys:** crypto/tls loads P-521 ECDSA keys, which rustls refuses. PEM
  blocks that are not certificates or keys are skipped.
- **Startup errors:** Startup errors that were not compared fall back to the
  Go error text, for example other I/O errors or non-UTF-8 variables.
- **Unprintable characters:** serde prints an unexpected string with Rust
  `Debug`. Escaping for unprintable characters uses Go's Unicode tables, plus
  Mn/Me and U+200C as grapheme extenders. The probed characters match.
- **WebSocket accept failure:** When the WebSocket accept fails after a valid
  ticket, the session is removed right away. Rust left it until the 30 s
  attach deadline.
- **WebSocket close:** After the exit status, coder/websocket waits up to 5 s
  for the client's close reply. A Go client replied at once in the test. A
  client that never replies delays the TCP close by up to 5 s; the exit
  status is still delivered first.

## Go API that other packages call

`internal/protocol`:

- `ProtocolMin`, `ProtocolMax` (`uint32`), and every `Capability*` string
  constant. Go initialisms are used, for example `CapabilityIngressTLS`,
  `CapabilityWorkloadDNSSearch`, `CapabilityImageBuildGitHTTPSUsername`, and
  `CapabilityWorkloadGPU`.
- The arrays `BuildCapabilities`, `DatabaseCapabilities`, `StackCapabilities`,
  `VolumeCapabilities`, `ExecCapabilities`, and `NetworkCapabilities`.
- `ValidContainerName(string) bool`
- `SelectProtocol(localMin, localMax, remoteMin, remoteMax uint32) (uint32, bool)`
- `IntersectCapabilities(granted, advertised, supported []string) []string`
- `Redact(proto.Message) proto.Message`: a copy with secret fields set to
  `[redacted]`, for logging. It replaces the redacting `Debug` impls.

`internal/flux`, used by `cmd/flux`:

- `NewCredentialVerifier(keyID string, key [32]byte, issuer string, maxLifetime time.Duration) *CredentialVerifier`
- `(*CredentialVerifier).WithAdditionalKey(keyID string, key [32]byte) *CredentialVerifier`
- `(*CredentialVerifier).Verify(token string) (CredentialClaims, error)`
- `NewConnectionRegistry() *ConnectionRegistry`, with `Transfers().SetRoot`
  and `ShutdownAll(uint32)`
- `NewEventReporter(endpoint, token *string) *EventReporter`, where nil means
  the variable is unset
- `NewAgentService(verifier, registry, reporter, transport string) *AgentService`,
  which implements `controlv1.AgentServer`
- `LoadServerTLS(certPath, keyPath *string, allowPlaintext bool) (*tls.Config, error)`
  and the `ErrTLS*` errors
- `NewInternalAPI(registry, token) http.Handler` and
  `ServeInternalAPI(net.Listener, registry, token) error`
- `MaxMessageBytes` and `TLSHandshakeTimeout`
