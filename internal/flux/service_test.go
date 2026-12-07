package flux

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// serveAgent runs the Agent service on a local port and returns a client.
func serveAgent(t *testing.T, registry *ConnectionRegistry, reporter *EventReporter) v1.AgentClient {
	t.Helper()
	server := grpc.NewServer()
	v1.RegisterAgentServer(server, NewAgentService(testVerifier(), registry, reporter, "plaintext"))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	connection, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	return v1.NewAgentClient(connection)
}

func withCredential(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

func download(ctx context.Context, client v1.AgentClient, transferID string) ([]byte, error) {
	stream, err := client.Download(ctx, &v1.DownloadRequest{TransferId: transferID})
	if err != nil {
		return nil, err
	}
	var data []byte
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return data, nil
		}
		if err != nil {
			return data, err
		}
		data = append(data, chunk.Data...)
	}
}

func assertCode(t *testing.T, err error, code codes.Code, message string) {
	t.Helper()
	if status.Code(err) != code || status.Convert(err).Message() != message {
		t.Fatalf("got %v, want %s %q", err, code, message)
	}
}

func TestDownloadNeedsACredentialThatGrantsImports(t *testing.T) {
	client := serveAgent(t, NewConnectionRegistry(), NewEventReporter(nil, nil))
	ctx := context.Background()
	key := signingKey()

	_, err := download(withCredential(ctx, credential(key, "dev-key", "server-1", 15*60, -1)), client, "transfer-1")
	assertCode(t, err, codes.PermissionDenied, "the credential does not grant downloads")
	_, err = download(ctx, client, "transfer-1")
	assertCode(t, err, codes.Unauthenticated, "missing credential")
	_, err = download(withCredential(ctx, "not-a-token"), client, "transfer-1")
	assertCode(t, err, codes.Unauthenticated, "invalid credential")
}

func TestDownloadServesTheTransferOnceToItsNode(t *testing.T) {
	registry := NewConnectionRegistry()
	root := t.TempDir()
	content := []byte(strings.Repeat("dump", 300_000))
	file := filepath.Join(root, "restore")
	if err := os.WriteFile(file, content, 0o600); err != nil {
		t.Fatal(err)
	}
	registry.Transfers().SetRoot(root)
	if err := registry.Transfers().register("transfer-1", "server-1", file, uint64(len(content)), strings.Repeat("a", 64), 60); err != nil {
		t.Fatal(err)
	}
	client := serveAgent(t, registry, NewEventReporter(nil, nil))
	key := signingKey()
	grant := func(subject string) context.Context {
		return withCredential(context.Background(), credential(key, "dev-key", subject, 15*60, -1, protocol.CapabilityDatabaseImport))
	}

	_, err := download(grant("server-2"), client, "transfer-1")
	assertCode(t, err, codes.NotFound, "the transfer does not exist")
	data, err := download(grant("server-1"), client, "transfer-1")
	if err != nil || string(data) != string(content) {
		t.Fatalf("got %d bytes, %v", len(data), err)
	}
	_, err = download(grant("server-1"), client, "transfer-1")
	assertCode(t, err, codes.NotFound, "the transfer does not exist")
}

// The control stream: Hello, Welcome, the connected event, a command and
// its result, a runtime change with its ack, and the disconnected event.
func TestStreamConnectsASentinelAndRelaysCommands(t *testing.T) {
	events := make(chan map[string]any, 16)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer events-token" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var event map[string]any
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		events <- event
	}))
	t.Cleanup(webhook.Close)
	nextEvent := func(name string) map[string]any {
		t.Helper()
		select {
		case event := <-events:
			if event["event"] != name {
				t.Fatalf("got event %v, want %s", event, name)
			}
			return event
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s event", name)
			return nil
		}
	}
	registry := NewConnectionRegistry()
	eventsToken := "events-token"
	client := serveAgent(t, registry, NewEventReporter(&webhook.URL, &eventsToken))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	token := credential(signingKey(), "dev-key", "server-1", 15*60, -1, protocol.CapabilitySystemPing)

	stream, err := client.Stream(withCredential(ctx, token))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_Hello{Hello: &v1.Hello{
		ServerId: "server-1", SentinelVersion: "1.2.3", BootId: "boot-1", ProtocolMin: protocol.ProtocolMin, ProtocolMax: protocol.ProtocolMax,
		Capabilities: []string{protocol.CapabilitySystemPing, "unknown.v1"}, TrustBundleVersion: 4,
	}}}); err != nil {
		t.Fatal(err)
	}
	message, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	welcome := message.GetWelcome()
	if welcome == nil || welcome.ProtocolVersion != 1 || welcome.HeartbeatIntervalSeconds != 30 ||
		len(welcome.AcceptedCapabilities) != 1 || welcome.AcceptedCapabilities[0] != protocol.CapabilitySystemPing {
		t.Fatalf("unexpected welcome %v", message)
	}
	connected := nextEvent("connected")
	if connected["connection_id"] != welcome.ConnectionId || connected["sentinel_version"] != "1.2.3" ||
		connected["transport"] != "plaintext" || connected["trust_bundle_version"] != float64(4) {
		t.Fatalf("unexpected connected event %v", connected)
	}

	results := make(chan error, 1)
	go func() {
		result, err := registry.Dispatch(ctx, "server-1", &v1.Command{CommandId: "command-1", CommandType: protocol.CapabilitySystemPing}, 5*time.Second)
		if err == nil && result.Status != v1.CommandStatus_COMMAND_STATUS_SUCCEEDED {
			err = errors.New(result.Status.String())
		}
		results <- err
	}()
	message, err = stream.Recv()
	if err != nil || message.GetCommand().GetCommandId() != "command-1" {
		t.Fatal(message, err)
	}
	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_CommandResult{CommandResult: succeeded(message.GetCommand(), 1)}}); err != nil {
		t.Fatal(err)
	}
	if err := <-results; err != nil {
		t.Fatal(err)
	}

	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_RuntimeChanged{RuntimeChanged: &v1.RuntimeChanged{EventId: "event-1", ObservedAtUnixMs: 5}}}); err != nil {
		t.Fatal(err)
	}
	changed := nextEvent("runtime_changed")
	if changed["event_id"] != "event-1" || changed["observed_at_unix_ms"] != float64(5) {
		t.Fatalf("unexpected runtime event %v", changed)
	}
	message, err = stream.Recv()
	if err != nil || message.GetEventAck().GetEventId() != "event-1" {
		t.Fatal(message, err)
	}

	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_Heartbeat{Heartbeat: &v1.Heartbeat{ConnectionId: welcome.ConnectionId}}}); err != nil {
		t.Fatal(err)
	}
	nextEvent("heartbeat")

	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("got %v, want the stream to end", err)
	}
	nextEvent("disconnected")
	if _, ok := registry.Get("server-1"); ok {
		t.Fatal("the connection is still registered")
	}
}

func TestStreamRefusesAStreamThatDoesNotStartWithHello(t *testing.T) {
	client := serveAgent(t, NewConnectionRegistry(), NewEventReporter(nil, nil))
	token := credential(signingKey(), "dev-key", "server-1", 15*60, -1)
	stream, err := client.Stream(withCredential(context.Background(), token))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_Heartbeat{Heartbeat: &v1.Heartbeat{}}}); err != nil {
		t.Fatal(err)
	}
	_, err = stream.Recv()
	assertCode(t, err, codes.InvalidArgument, "Hello must be the first message")

	stream, err = client.Stream(withCredential(context.Background(), token))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_Hello{Hello: &v1.Hello{
		ServerId: "server-2", ProtocolMin: 1, ProtocolMax: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	_, err = stream.Recv()
	assertCode(t, err, codes.FailedPrecondition, "invalid identity")
}

// A stream ends when its credential expires, so a revoked Node cannot keep
// an old connection.
func TestStreamEndsWhenTheCredentialExpires(t *testing.T) {
	registry := NewConnectionRegistry()
	client := serveAgent(t, registry, NewEventReporter(nil, nil))
	token := credential(signingKey(), "dev-key", "server-1", 2, -1)
	stream, err := client.Stream(withCredential(context.Background(), token))
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_Hello{Hello: &v1.Hello{
		ServerId: "server-1", SentinelVersion: "1.2.3", BootId: "boot-1", ProtocolMin: 1, ProtocolMax: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	if message, err := stream.Recv(); err != nil || message.GetWelcome() == nil {
		t.Fatal(message, err)
	}
	start := time.Now()
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("got %v, want the stream to end", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("the stream ended after %s", elapsed)
	}
	if _, ok := registry.Get("server-1"); ok {
		t.Fatal("the connection is still registered")
	}
}

// A Sentinel that resets its stream (a cancelled call, a killed process)
// gets its disconnected event at once, as with the Rust Flux, not after the
// heartbeat timeout. Several streams, because the end of a stream and its
// context race.
func TestStreamReportsDisconnectedAtOnceWhenTheSentinelResetsTheStream(t *testing.T) {
	events := make(chan map[string]any, 64)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event map[string]any
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		events <- event
	}))
	t.Cleanup(webhook.Close)
	registry := NewConnectionRegistry()
	eventsToken := "events-token"
	client := serveAgent(t, registry, NewEventReporter(&webhook.URL, &eventsToken))
	token := credential(signingKey(), "dev-key", "server-1", 15*60, -1, protocol.CapabilitySystemPing)
	for attempt := range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		stream, err := client.Stream(withCredential(ctx, token))
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Send(&v1.AgentMessage{Message: &v1.AgentMessage_Hello{Hello: &v1.Hello{
			ServerId: "server-1", SentinelVersion: "1.2.3", BootId: "boot-1", ProtocolMin: 1, ProtocolMax: 1,
			Capabilities: []string{protocol.CapabilitySystemPing},
		}}}); err != nil {
			t.Fatal(err)
		}
		message, err := stream.Recv()
		if err != nil || message.GetWelcome() == nil {
			t.Fatal(message, err)
		}
		connectionID := message.GetWelcome().GetConnectionId()
		cancel()
		for _, want := range []string{"connected", "disconnected"} {
			select {
			case event := <-events:
				if event["event"] != want || event["connection_id"] != connectionID {
					t.Fatalf("attempt %d: got event %v, want %s of %s", attempt, event, want, connectionID)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("attempt %d: no %s event within 5 s", attempt, want)
			}
		}
		if _, ok := registry.Get("server-1"); ok {
			t.Fatalf("attempt %d: the connection is still registered", attempt)
		}
	}
}
