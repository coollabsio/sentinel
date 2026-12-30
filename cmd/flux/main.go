// Command flux is the control server that Sentinels connect to over gRPC,
// with the internal command API that Coolify calls.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"

	"github.com/coollabsio/sentinel/internal/flux"
	"github.com/coollabsio/sentinel/protocol"
	v1 "github.com/coollabsio/sentinel/protocol/controlv1"
)

const (
	shutdownGrace                 = 5 * time.Second
	shutdownReconnectAfterSeconds = 5
	credentialMaxLifetime         = 15 * time.Minute
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel(os.Getenv("RUST_LOG"))})))
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", debugError(err))
		os.Exit(1)
	}
}

// Startup errors are printed like the Debug form of the Rust error that
// `main` returned.
type (
	// messageError is a Rust `Box<dyn Error>` from a string.
	messageError string
	// notPresentError is std::env::VarError::NotPresent.
	notPresentError struct{}
	// addrParseError is std::net::AddrParseError.
	addrParseError struct{}
	// base64Error is base64::DecodeError.
	base64Error string
)

func (e messageError) Error() string  { return string(e) }
func (notPresentError) Error() string { return "environment variable not found" }
func (addrParseError) Error() string  { return "invalid socket address syntax" }
func (e base64Error) Error() string   { return string(e) }

var tlsErrorNames = map[error]string{
	flux.ErrTLSIncompleteConfiguration: "IncompleteConfiguration",
	flux.ErrTLSPlaintextNotAllowed:     "PlaintextNotAllowed",
	flux.ErrTLSCertificateRead:         "CertificateRead",
	flux.ErrTLSPrivateKeyRead:          "PrivateKeyRead",
	flux.ErrTLSInvalidCertificate:      "InvalidCertificate",
	flux.ErrTLSInvalidPrivateKey:       "InvalidPrivateKey",
	flux.ErrTLSCertificateNotValidNow:  "CertificateNotCurrentlyValid",
	flux.ErrTLSCertificateKeyMismatch:  "CertificateKeyMismatch",
}

// osErrorKinds are the std::io::ErrorKind and strerror text of the errors
// that a listener can fail with.
var osErrorKinds = map[syscall.Errno][2]string{
	syscall.EADDRINUSE:    {"AddrInUse", "Address already in use"},
	syscall.EADDRNOTAVAIL: {"AddrNotAvailable", "Cannot assign requested address"},
	syscall.EACCES:        {"PermissionDenied", "Permission denied"},
}

func debugError(err error) string {
	var message messageError
	var decode base64Error
	var errno syscall.Errno
	switch {
	case errors.As(err, &message):
		return strconv.Quote(string(message))
	case errors.As(err, &notPresentError{}):
		return "NotPresent"
	case errors.As(err, &addrParseError{}):
		return "AddrParseError(Socket)"
	case errors.As(err, &decode):
		return string(decode)
	case errors.As(err, &errno):
		if kind, ok := osErrorKinds[errno]; ok {
			return fmt.Sprintf("Os { code: %d, kind: %s, message: %q }", int(errno), kind[0], kind[1])
		}
	}
	for tlsErr, name := range tlsErrorNames {
		if errors.Is(err, tlsErr) {
			return name
		}
	}
	return err.Error()
}

// logLevel reads a bare level of RUST_LOG, which Coolify passes on; the
// default is info.
func logLevel(filter string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(filter)) {
	case "trace", "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error", "off":
		return slog.LevelError
	}
	return slog.LevelInfo
}

func run() error {
	listen, err := socketAddress("FLUX_LISTEN_ADDR", "0.0.0.0:7443")
	if err != nil {
		return err
	}
	tlsConfig, err := flux.LoadServerTLS(lookup("FLUX_TLS_CERT_PATH"), lookup("FLUX_TLS_KEY_PATH"), os.Getenv("FLUX_DEVELOPMENT_ALLOW_PLAINTEXT") == "true")
	if err != nil {
		return err
	}
	keyID, err := required("FLUX_SIGNING_KEY_ID")
	if err != nil {
		return err
	}
	encodedKey, err := required("FLUX_SIGNING_PUBLIC_KEY")
	if err != nil {
		return err
	}
	publicKey, err := decodeKey(encodedKey)
	if err != nil {
		return err
	}
	issuer, err := required("FLUX_ISSUER")
	if err != nil {
		return err
	}
	verifier := flux.NewCredentialVerifier(keyID, publicKey, issuer, credentialMaxLifetime)
	// Optional second key for a signing key rotation: set it to the old key
	// until every credential signed with it has expired (15 minutes).
	previousKeyID, previousKey := optional("FLUX_PREVIOUS_SIGNING_KEY_ID"), optional("FLUX_PREVIOUS_SIGNING_PUBLIC_KEY")
	switch {
	case previousKeyID != "" && previousKey != "":
		decoded, err := decodeKey(previousKey)
		if err != nil {
			return err
		}
		verifier.WithAdditionalKey(previousKeyID, decoded)
	case previousKeyID != "" || previousKey != "":
		return messageError("FLUX_PREVIOUS_SIGNING_KEY_ID and FLUX_PREVIOUS_SIGNING_PUBLIC_KEY must be set together")
	}
	reporter := flux.NewEventReporter(lookup("FLUX_INTERNAL_EVENTS_URL"), lookup("FLUX_INTERNAL_TOKEN"))
	registry := flux.NewConnectionRegistry()
	// The uploads that Coolify registers for `Agent.Download` (decision 0034).
	registry.Transfers().SetRoot(optional("FLUX_TRANSFER_ROOT"))
	transport := "plaintext"
	if tlsConfig != nil {
		transport = "tls"
	}
	service := flux.NewAgentService(verifier, registry, reporter, transport)
	internalListen, err := socketAddress("FLUX_INTERNAL_LISTEN_ADDR", "127.0.0.1:7080")
	if err != nil {
		return err
	}
	internalToken, err := required("FLUX_INTERNAL_TOKEN")
	if err != nil {
		return err
	}
	internalListener, err := net.Listen("tcp", internalListen.String())
	if err != nil {
		return err
	}
	internalAPI := make(chan error, 1)
	go func() { internalAPI <- flux.ServeInternalAPI(internalListener, registry, internalToken) }()

	options := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(protocol.MaxMessageBytes),
		grpc.MaxSendMsgSize(protocol.MaxMessageBytes),
		grpc.ConnectionTimeout(flux.TLSHandshakeTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		// The h2 server of the Rust Flux never refused client pings.
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: time.Nanosecond, PermitWithoutStream: true}),
	}
	if tlsConfig != nil {
		options = append(options, grpc.Creds(credentials.NewTLS(tlsConfig)))
		slog.Info("Flux is listening with TLS", "listen", listen.String())
	} else {
		slog.Warn("Flux is listening without TLS", "listen", listen.String())
	}
	server := grpc.NewServer(options...)
	healthpb.RegisterHealthServer(server, healthServer{})
	v1.RegisterAgentServer(server, service)
	listener, err := (&net.ListenConfig{KeepAlive: 60 * time.Second}).Listen(context.Background(), "tcp", listen.String())
	if err != nil {
		return err
	}
	grpcDone := make(chan error, 1)
	go func() { grpcDone <- server.Serve(listener) }()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	// A failed listener exits non-zero so the supervisor restarts Flux.
	select {
	case err := <-grpcDone:
		return err
	case err := <-internalAPI:
		if err != nil {
			return err
		}
		return messageError("Flux internal command API stopped")
	case received := <-signals:
		if received == syscall.SIGTERM {
			slog.Info("received SIGTERM")
		} else {
			slog.Info("received interrupt")
		}
	}
	registry.ShutdownAll(shutdownReconnectAfterSeconds)
	go server.GracefulStop()
	select {
	case err := <-grpcDone:
		return err
	case err := <-internalAPI:
		if err != nil {
			return err
		}
		return messageError("Flux internal command API stopped")
	case <-time.After(shutdownGrace):
		slog.Warn("Flux shutdown grace period elapsed, exiting anyway")
		return nil
	}
}

func socketAddress(name, fallback string) (netip.AddrPort, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		value = fallback
	}
	address, err := netip.ParseAddrPort(value)
	if err != nil {
		return netip.AddrPort{}, addrParseError{}
	}
	return address, nil
}

func required(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		return "", notPresentError{}
	}
	if value == "" {
		return "", messageError(name + " is empty")
	}
	return value, nil
}

func lookup(name string) *string {
	if value, ok := os.LookupEnv(name); ok {
		return &value
	}
	return nil
}

func optional(name string) string {
	return os.Getenv(name)
}

// decodeKey reads an Ed25519 public key in padded standard or unpadded
// URL-safe base64.
func decodeKey(value string) ([32]byte, error) {
	bytes, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		bytes, err = base64.RawURLEncoding.Strict().DecodeString(value)
	}
	if err != nil {
		return [32]byte{}, urlSafeDecodeError(value)
	}
	if len(bytes) != 32 {
		return [32]byte{}, messageError("a Flux signing public key must contain 32 bytes")
	}
	return [32]byte(bytes), nil
}

// urlSafeDecodeError names the first problem of a value that is not
// unpadded URL-safe base64, like the Debug form of base64::DecodeError.
func urlSafeDecodeError(value string) base64Error {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for index := range len(value) {
		if value[index] == '=' {
			return "InvalidPadding"
		}
		if strings.IndexByte(alphabet, value[index]) < 0 {
			return base64Error(fmt.Sprintf("InvalidByte(%d, %d)", index, value[index]))
		}
	}
	if len(value)%4 == 1 {
		return base64Error(fmt.Sprintf("InvalidLength(%d)", len(value)))
	}
	last := len(value) - 1
	return base64Error(fmt.Sprintf("InvalidLastSymbol(%d, %d)", last, value[last]))
}
