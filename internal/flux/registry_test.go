package flux

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestRegistryReplacesThePreviousConnection(t *testing.T) {
	registry := NewConnectionRegistry()
	first := NewOutbound(1)
	registry.Insert("server-1", "connection-1", first, 1, nil)
	registry.Insert("server-1", "connection-2", NewOutbound(1), 1, nil)

	if hint := receive(t, first).GetShutdownHint(); hint == nil || hint.Reason != "replaced" {
		t.Fatalf("expected a replaced hint, got %v", hint)
	}
	if info, _ := registry.Get("server-1"); info.ConnectionID != "connection-2" {
		t.Fatal(info.ConnectionID)
	}
}

func TestRevokingAServerRefusesItsEarlierCredentialsAndClosesItsConnection(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1")
	now := NowMillis() / 1_000
	if api.registry.IsRevoked("server-1", now) {
		t.Fatal("revoked before the revoke")
	}
	revoke := func(token string) testResponse {
		return api.post("/v1/servers/revoke", token, map[string]any{"server_id": "server-1"})
	}
	assertStatus(t, revoke("wrong"), 401)
	if _, ok := api.registry.Get("server-1"); !ok {
		t.Fatal("an unauthorized revoke removed the connection")
	}
	response := revoke(internalSecret)
	assertStatus(t, response, 204)
	if len(response.body) != 0 {
		t.Fatalf("204 with a body: %q", response.body)
	}

	if hint := receive(t, outbound).GetShutdownHint(); hint == nil || hint.Reason != "revoked" {
		t.Fatalf("expected a revoked hint, got %v", hint)
	}
	if _, ok := api.registry.Get("server-1"); ok {
		t.Fatal("the connection stayed")
	}
	// The revoke reads its own clock, which can be a second after `now`.
	after := NowMillis() / 1_000
	if !api.registry.IsRevoked("server-1", now) ||
		api.registry.IsRevoked("server-1", after+1) ||
		api.registry.IsRevoked("server-2", now) {
		t.Fatal("wrong revocation window")
	}
}

func TestRegistryRoutesAPingResultToTheWaitingRequest(t *testing.T) {
	registry := NewConnectionRegistry()
	outbound := NewOutbound(1)
	registry.Insert("server-1", "connection-1", outbound, 1, []string{protocol.CapabilitySystemPing})
	command := &v1.Command{
		CommandId:       "command-1",
		CommandType:     protocol.CapabilitySystemPing,
		PayloadVersion:  1,
		CreatedAtUnixMs: NowMillis(),
		Payload:         &v1.Command_SystemPing{SystemPing: &v1.SystemPingRequest{Nonce: "nonce-1"}},
		ExpiresAtUnixMs: NowMillis() + 10_000,
	}
	type outcome struct {
		result *v1.CommandResult
		err    error
	}
	waiter := make(chan outcome, 1)
	go func() {
		result, err := registry.Dispatch(context.Background(), "server-1", command, time.Second)
		waiter <- outcome{result, err}
	}()
	receive(t, outbound)
	registry.Complete("server-1", &v1.CommandResult{
		EventId:          "event-1",
		CommandId:        "command-1",
		Status:           v1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
		ObservedAtUnixMs: NowMillis(),
	})
	got := <-waiter
	if got.err != nil || got.result.CommandId != "command-1" {
		t.Fatalf("%+v", got)
	}
}

func TestRegistryReportsAnOfflineServerWithoutWaiting(t *testing.T) {
	_, err := NewConnectionRegistry().Dispatch(context.Background(), "offline", &v1.Command{}, time.Second)
	if !errors.Is(err, DispatchOffline) {
		t.Fatal(err)
	}
}

func TestRegistryTimesOutWhenSentinelDoesNotReturnAResult(t *testing.T) {
	registry := NewConnectionRegistry()
	outbound := NewOutbound(1)
	registry.Insert("server-1", "connection-1", outbound, 1, []string{protocol.CapabilitySystemPing})
	_, err := registry.Dispatch(context.Background(), "server-1", &v1.Command{
		CommandId:   "command-timeout",
		CommandType: protocol.CapabilitySystemPing,
	}, time.Millisecond)
	receive(t, outbound)
	if !errors.Is(err, DispatchTimeout) {
		t.Fatal(err)
	}
}

func TestRegistryEndsTheWaitWhenTheConnectionCloses(t *testing.T) {
	registry := NewConnectionRegistry()
	outbound := NewOutbound(1)
	registry.Insert("server-1", "connection-1", outbound, 1, []string{protocol.CapabilitySystemPing})
	errs := make(chan error, 1)
	go func() {
		_, err := registry.Dispatch(context.Background(), "server-1", &v1.Command{
			CommandId:   "command-1",
			CommandType: protocol.CapabilitySystemPing,
		}, time.Minute)
		errs <- err
	}()
	receive(t, outbound)
	registry.Remove("server-1", "connection-1")
	if err := <-errs; !errors.Is(err, DispatchDisconnected) {
		t.Fatal(err)
	}
}

func TestRegistryRefusesADuplicateAndAFullOrClosedQueue(t *testing.T) {
	registry := NewConnectionRegistry()
	outbound := NewOutbound(1)
	registry.Insert("server-1", "connection-1", outbound, 1, []string{protocol.CapabilitySystemPing})
	command := func(id string) *v1.Command {
		return &v1.Command{CommandId: id, CommandType: protocol.CapabilitySystemPing}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _, _ = registry.Dispatch(ctx, "server-1", command("one"), time.Minute) }()
	receiveDeadline := time.Now().Add(5 * time.Second)
	for len(outbound.queue) == 0 && time.Now().Before(receiveDeadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	// A caller that stopped waiting leaves the command pending, like a
	// dropped Rust future.
	if _, err := registry.Dispatch(context.Background(), "server-1", command("one"), time.Second); !errors.Is(err, DispatchDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := registry.Dispatch(context.Background(), "server-1", command("two"), time.Second); !errors.Is(err, DispatchQueueFull) {
		t.Fatalf("full: %v", err)
	}
	outbound.Close()
	if _, err := registry.Dispatch(context.Background(), "server-1", command("three"), time.Second); !errors.Is(err, DispatchSend) {
		t.Fatalf("closed: %v", err)
	}
}
