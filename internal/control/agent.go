package control

import (
	"context"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
)

// NewNode is the host context of a Sentinel process with fresh triggers.
func NewNode(root, podman, version string, controlTLS *config.ControlTLSConfig) *Node {
	return &Node{
		Root:           root,
		Podman:         podman,
		Version:        version,
		ControlTLS:     controlTLS,
		Discovery:      NewTrigger(),
		Ingress:        NewTrigger(),
		RuntimeChanged: NewTrigger(),
	}
}

// Agent is the control runtime of one Sentinel process: the two command
// lanes and the features of every unit.
type Agent struct {
	node     *Node
	read     *Executor
	features Features
}

// NewAgent builds the executors of both lanes with the core handlers and
// the handlers of features, and sets node.Commands to the serial lane. The
// lanes share journal.
func NewAgent(node *Node, journal *store.CommandJournal, features Features) *Agent {
	handlers := append(CoreHandlers(node, features.SystemInfo), features.Handlers...)
	node.Commands = NewExecutor(journal, handlers)
	return &Agent{node: node, read: NewExecutor(journal, handlers), features: features}
}

// Node is the host context of the agent.
func (a *Agent) Node() *Node { return a.node }

// ReadExecutor is the executor of the read lane.
func (a *Agent) ReadExecutor() *Executor { return a.read }

// Start runs the startup cleanup, then starts the services. They stop when
// ctx ends.
func (a *Agent) Start(ctx context.Context) {
	for _, cleanup := range a.features.Cleanup {
		cleanup()
	}
	for _, service := range a.features.Services {
		go service(ctx)
	}
}
