// Package control is the Sentinel side of the gRPC control channel to Flux:
// the assignment poll, the Flux connection, and the command executor with
// its journal. Feature packages under internal/control give it command
// handlers, background services and per-connection streams through
// Features; internal/control/all wires them.
package control

import (
	"context"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// Node is the host context that every unit of one Sentinel process shares.
type Node struct {
	// Root is the host root: "/" in production, a temporary directory in
	// tests.
	Root string
	// Podman is the podman binary.
	Podman  string
	Version string
	// ControlTLS is the Flux trust configuration. Nil means this Sentinel
	// has no trust bundle to update.
	ControlTLS *config.ControlTLSConfig
	// Discovery wakes the discovery publisher after local workloads change.
	Discovery *Trigger
	// Ingress wakes the ingress renderer after routes or workloads change.
	Ingress *Trigger
	// RuntimeChanged wakes the converger after a Podman event of a workload.
	RuntimeChanged *Trigger
	// Commands is the executor of the serial lane. The boot restore and the
	// converger hold it with Exclusive so they never race a command.
	Commands *Executor
	// Ports are the calls one unit makes into another.
	Ports Ports
}

// Features is what one unit gives to the core.
type Features struct {
	Handlers []Handler
	// Cleanup runs once at startup, before the services start.
	Cleanup []func()
	// Services run in the background until their context ends.
	Services []func(ctx context.Context)
	// SystemInfo functions fill their fields of a system.info result.
	SystemInfo []func(*controlv1.SystemInfoResult)
	// Workloads is the desired workload set that Hello, heartbeats and
	// event acks report on.
	Workloads WorkloadState
	// Terminal attaches to a connection that accepted workload.terminal.v1
	// and receives its TerminalInput frames.
	Terminal Terminal
	// RuntimeEvents attaches to every connection.
	RuntimeEvents Stream
}

// Merge appends the parts of other to f. A unit sets at most one of
// Workloads, Terminal and RuntimeEvents.
func (f *Features) Merge(other Features) {
	f.Handlers = append(f.Handlers, other.Handlers...)
	f.Cleanup = append(f.Cleanup, other.Cleanup...)
	f.Services = append(f.Services, other.Services...)
	f.SystemInfo = append(f.SystemInfo, other.SystemInfo...)
	if other.Workloads != nil {
		f.Workloads = other.Workloads
	}
	if other.Terminal != nil {
		f.Terminal = other.Terminal
	}
	if other.RuntimeEvents != nil {
		f.RuntimeEvents = other.RuntimeEvents
	}
}

// WorkloadState is the desired workload set as the connection sees it.
type WorkloadState interface {
	// ConnectionChanged is called before each Hello: Coolify confirms the
	// stored generation again on each connection.
	ConnectionChanged()
	ReportedState() (generation uint64, hash string)
	Acknowledge(eventID string)
	// Unreported are the statuses that Flux did not acknowledge yet.
	Unreported() []*controlv1.WorkloadStatus
	// StatusChanged receives after a status changed.
	StatusChanged() <-chan struct{}
}

// Stream sends messages on a Flux connection while it is open.
type Stream interface {
	// Attach is called after Welcome. detach is called when the connection
	// ends.
	Attach(out *Outbox) (detach func())
}

// Terminal is the terminal session manager.
type Terminal interface {
	Stream
	// Input handles a frame from Flux. It must not block.
	Input(frame *controlv1.TerminalInput)
}

// LocalPort is a local rule of a published port: this Node translates the
// port to the active slot of its container.
type LocalPort struct {
	Protocol      string
	HostPort      uint32
	ContainerIP   string
	ContainerPort uint32
	// SourceCIDRs are network addresses with their prefix. Empty allows
	// every source.
	SourceCIDRs []string
	// NetworkSubnet is the workload network of the container. A connection
	// from it is masqueraded, so the reply comes back here.
	NetworkSubnet string
}

// ClusterMesh is this Node's place in the cluster mesh, from the applied
// network state.
type ClusterMesh struct {
	Interface     string
	Address       string
	PeerCIDRs     []string
	WorkloadCIDRs []string
}

// IngressUnit is the systemd unit of the Caddy ingress.
type IngressUnit interface {
	// Lock serializes changes of the ingress. Call unlock when done.
	Lock() (unlock func())
	Enabled() bool
	// Unit is the current unit file text.
	Unit() string
	Remove() error
}

// Ports are the calls that one unit makes into another. The unit named in
// each comment fills the field; internal/control/all builds the units and
// connects them. A field is nil until then.
type Ports struct {
	// DrainEndpoint takes the endpoint of a stopping container out of
	// service. Call release after the container stopped. (net)
	DrainEndpoint func(container string) (release func(), wait time.Duration)
	// ApplyLocalPorts sets the local rules of the published ports. (net)
	ApplyLocalPorts func(ports []LocalPort) error
	// RestoreNetwork re-activates the applied cluster network after a boot
	// and reports whether every step succeeded. (net)
	RestoreNetwork func() (complete bool)
	// ClusterMesh reads this Node's place in the mesh. (net)
	ClusterMesh func() (ClusterMesh, error)
	// RenderIngress renders the Caddy configuration once. (ingress)
	RenderIngress func() error
	// Ingress is the ingress systemd unit. (ingress)
	Ingress IngressUnit
	// HoldConvergence keeps the converger away from a container until
	// release. (workload)
	HoldConvergence func(container string) (release func())
	// DesiredImages are the images of the desired workload set. (workload)
	DesiredImages func() []string
	// RestoreTransferFirewall adds the firewall elements of running volume
	// and image transfers again after the firewall was loaded. (transfer)
	RestoreTransferFirewall func()
}

// Trigger wakes one waiter. A Notify without a waiter is kept until the
// next wait, like tokio's Notify::notify_one.
type Trigger struct{ c chan struct{} }

func NewTrigger() *Trigger { return &Trigger{c: make(chan struct{}, 1)} }

// Notify wakes the waiter. It never blocks, and a nil Trigger ignores it.
func (t *Trigger) Notify() {
	if t == nil {
		return
	}
	select {
	case t.c <- struct{}{}:
	default:
	}
}

// C receives once per Notify.
func (t *Trigger) C() <-chan struct{} { return t.c }

// Outbox sends messages on the open Flux connection.
type Outbox struct {
	messages chan<- *controlv1.AgentMessage
	closed   <-chan struct{}
}

// Send queues message for Flux. It blocks while the queue is full and
// returns false once the connection closed.
func (o *Outbox) Send(message *controlv1.AgentMessage) bool {
	select {
	case <-o.closed:
		return false
	default:
	}
	select {
	case o.messages <- message:
		return true
	case <-o.closed:
		return false
	}
}

// Closed is closed when the connection ends.
func (o *Outbox) Closed() <-chan struct{} { return o.closed }
