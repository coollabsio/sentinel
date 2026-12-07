package controltest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// Timeout bounds every wait of the fake Flux.
const Timeout = 5 * time.Second

// FluxOptions configure a fake Flux.
type FluxOptions struct {
	// TLS serves TLS with this material; nil serves plaintext.
	TLS *TLSMaterial
	// Address to listen on; "127.0.0.1:0" when empty.
	Address string
	// Accepted are the capabilities of Welcome; nil accepts every
	// capability of the Hello.
	Accepted []string
	// HeartbeatSeconds of Welcome; 10 when zero.
	HeartbeatSeconds uint32
	// NoWelcome holds the stream without answering the Hello.
	NoWelcome bool
}

// Flux is a fake Flux: a gRPC server with the Agent service and the health
// service, which hands each agent stream to the test as a Session.
type Flux struct {
	controlv1.UnimplementedAgentServer
	t        testing.TB
	options  FluxOptions
	url      *url.URL
	sessions chan *Session
	server   *grpc.Server
}

// StartFlux serves a fake Flux until the test ends.
func StartFlux(t testing.TB, options FluxOptions) *Flux {
	t.Helper()
	address := options.Address
	if address == "" {
		address = "127.0.0.1:0"
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var serverOptions []grpc.ServerOption
	scheme := "http"
	if options.TLS != nil {
		serverOptions = append(serverOptions, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{options.TLS.ServerCert}})))
		scheme = "https"
	}
	f := &Flux{
		t:        t,
		options:  options,
		url:      &url.URL{Scheme: scheme, Host: listener.Addr().String(), Path: "/"},
		sessions: make(chan *Session, 8),
		server:   grpc.NewServer(serverOptions...),
	}
	controlv1.RegisterAgentServer(f.server, f)
	healthpb.RegisterHealthServer(f.server, health.NewServer())
	go f.server.Serve(listener)
	t.Cleanup(f.server.Stop)
	return f
}

// URL is the Flux URL of an assignment.
func (f *Flux) URL() *url.URL {
	u := *f.url
	return &u
}

// Assignment is an enabled assignment for this Flux with protocol 1, trust
// bundle version 1 and a credential that expires in an hour.
func (f *Flux) Assignment() *control.Assignment {
	return &control.Assignment{
		ServerID:            "server-uuid",
		FluxURL:             f.URL(),
		Credential:          "test-credential",
		CredentialExpiresAt: time.Now().Add(time.Hour),
		ProtocolMin:         1,
		ProtocolMax:         1,
		HeartbeatInterval:   30 * time.Second,
		TrustBundleVersion:  1,
	}
}

// Session is one agent stream that sent its Hello.
type Session struct {
	t             testing.TB
	Hello         *controlv1.Hello
	Authorization string
	ConnectionID  string
	stream        controlv1.Agent_StreamServer
	received      chan *controlv1.AgentMessage
	end           chan struct{}
	endOnce       sync.Once
}

// Stream implements the Agent service.
func (f *Flux) Stream(stream controlv1.Agent_StreamServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "expected Hello")
	}
	var authorization string
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok && len(md.Get("authorization")) > 0 {
		authorization = md.Get("authorization")[0]
	}
	session := &Session{
		t:             f.t,
		Hello:         hello,
		Authorization: authorization,
		ConnectionID:  fmt.Sprintf("connection-%d", time.Now().UnixNano()),
		stream:        stream,
		received:      make(chan *controlv1.AgentMessage, 256),
		end:           make(chan struct{}),
	}
	if !f.options.NoWelcome {
		accepted := f.options.Accepted
		if accepted == nil {
			accepted = slices.Clone(hello.GetCapabilities())
		}
		heartbeat := f.options.HeartbeatSeconds
		if heartbeat == 0 {
			heartbeat = 10
		}
		if err := stream.Send(&controlv1.ControlMessage{Message: &controlv1.ControlMessage_Welcome{Welcome: &controlv1.Welcome{
			ConnectionId:             session.ConnectionID,
			ProtocolVersion:          1,
			HeartbeatIntervalSeconds: heartbeat,
			AcceptedCapabilities:     accepted,
		}}}); err != nil {
			return err
		}
	}
	f.sessions <- session
	go func() {
		defer close(session.received)
		for {
			message, err := stream.Recv()
			if err != nil {
				return
			}
			session.received <- message
		}
	}()
	select {
	case <-session.end:
	case <-stream.Context().Done():
	}
	return nil
}

// Accept waits for the next agent stream.
func (f *Flux) Accept(t testing.TB) *Session {
	t.Helper()
	select {
	case session := <-f.sessions:
		return session
	case <-time.After(Timeout):
		t.Fatal("no agent connected to the fake Flux")
		return nil
	}
}

// Send sends a control message to the agent.
func (s *Session) Send(message *controlv1.ControlMessage) {
	s.t.Helper()
	if err := s.stream.Send(message); err != nil {
		s.t.Fatalf("send to agent: %v", err)
	}
}

// ErrClosed is the error of Recv after the agent closed the stream.
var ErrClosed = errors.New("the agent closed the stream")

// Recv is the next message from the agent.
func (s *Session) Recv(ctx context.Context) (*controlv1.AgentMessage, error) {
	select {
	case message, ok := <-s.received:
		if !ok {
			return nil, ErrClosed
		}
		return message, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Next is the next message from the agent that matches keep.
func (s *Session) Next(keep func(*controlv1.AgentMessage) bool) *controlv1.AgentMessage {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	for {
		message, err := s.Recv(ctx)
		if err != nil {
			s.t.Fatalf("waiting for an agent message: %v", err)
		}
		if keep(message) {
			return message
		}
	}
}

// Execute sends cmd and waits for its result. accepted is whether a
// CommandAccepted came first.
func (s *Session) Execute(cmd *controlv1.Command) (accepted bool, result *controlv1.CommandResult) {
	s.t.Helper()
	s.Send(&controlv1.ControlMessage{Message: &controlv1.ControlMessage_Command{Command: cmd}})
	for {
		message := s.Next(func(m *controlv1.AgentMessage) bool {
			return m.GetCommandAccepted().GetCommandId() == cmd.GetCommandId() ||
				m.GetCommandResult().GetCommandId() == cmd.GetCommandId()
		})
		if message.GetCommandAccepted() != nil {
			accepted = true
			continue
		}
		return accepted, message.GetCommandResult()
	}
}

// Close ends the stream from the Flux side.
func (s *Session) Close() { s.endOnce.Do(func() { close(s.end) }) }

// Connect runs agent.Connect against assignment in the background. The
// returned function stops it and returns its error.
func Connect(t testing.TB, agent *control.Agent, assignment *control.Assignment) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.Connect(ctx, assignment) }()
	var once sync.Once
	var result error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-done:
			case <-time.After(Timeout):
				t.Error("the agent did not stop")
			}
		})
		return result
	}
	t.Cleanup(func() { stop() })
	return stop
}
