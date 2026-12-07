// Package controltest helps the tests of the control core and its feature
// units: a node in a temporary root, executors with an in-memory journal,
// valid command envelopes, TLS material, and a fake Flux that holds real
// gRPC connections from the agent.
package controltest

import (
	"math"
	"testing"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/store"
)

// Version is the Sentinel version of test nodes.
const Version = "dev"

// NewNode is a node whose root is a temporary directory. It has no control
// TLS configuration and runs "podman" from PATH.
func NewNode(t testing.TB) *control.Node {
	t.Helper()
	return control.NewNode(t.TempDir(), "podman", Version, nil)
}

// Journal is an in-memory command journal with the production limits.
func Journal(t testing.TB) *store.CommandJournal {
	t.Helper()
	journal, err := store.OpenCommandJournalInMemory(7, 100_000)
	if err != nil {
		t.Fatalf("in-memory command journal: %v", err)
	}
	t.Cleanup(func() { journal.Close() })
	return journal
}

// NewAgent builds an agent for node with an in-memory journal, the core
// handlers and features. node.Commands is the serial lane afterwards.
func NewAgent(t testing.TB, node *control.Node, features control.Features) *control.Agent {
	t.Helper()
	return control.NewAgent(node, Journal(t), features)
}

// NewExecutor is the serial executor of an agent with the core handlers and
// handlers, like Rust's CommandExecutor::new("dev").
func NewExecutor(t testing.TB, node *control.Node, handlers ...control.Handler) *control.Executor {
	t.Helper()
	NewAgent(t, node, control.Features{Handlers: handlers})
	return node.Commands
}

// Command is a valid envelope of commandType that never expires. The test
// sets its Payload.
func Command(id, commandType string) *controlv1.Command {
	return &controlv1.Command{
		CommandId:       id,
		CommandType:     commandType,
		PayloadVersion:  1,
		ExpiresAtUnixMs: math.MaxInt64,
	}
}

// Error is the error payload of a failed result, or nil.
func Error(result *controlv1.CommandResult) *controlv1.CommandError {
	return result.GetError()
}
