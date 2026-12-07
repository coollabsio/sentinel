package flux

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// ConnectionInfo describes the current connection of one server.
type ConnectionInfo struct {
	ConnectionID        string
	ProtocolVersion     uint32
	Capabilities        []string
	ConnectedAtUnixMs   int64
	LastHeartbeatUnixMs int64
}

// Outbound is the bounded queue of the messages to one Sentinel stream.
// Closing it refuses further messages; the stream writer drains what is
// queued.
type Outbound struct {
	queue     chan *v1.ControlMessage
	mutex     sync.Mutex
	closed    bool
	closedSig chan struct{}
}

func NewOutbound(capacity int) *Outbound {
	return &Outbound{queue: make(chan *v1.ControlMessage, capacity), closedSig: make(chan struct{})}
}

// Messages is the queue that the stream writer reads.
func (o *Outbound) Messages() <-chan *v1.ControlMessage { return o.queue }

// Close refuses further messages. It is safe to call more than once.
func (o *Outbound) Close() {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if !o.closed {
		o.closed = true
		close(o.closedSig)
	}
}

var (
	errOutboundFull   = errors.New("full")
	errOutboundClosed = errors.New("closed")
)

func (o *Outbound) trySend(message *v1.ControlMessage) error {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if o.closed {
		return errOutboundClosed
	}
	select {
	case o.queue <- message:
		return nil
	default:
		return errOutboundFull
	}
}

// send waits up to timeout for room in the queue.
func (o *Outbound) send(message *v1.ControlMessage, timeout time.Duration) bool {
	if err := o.trySend(message); !errors.Is(err, errOutboundFull) {
		return err == nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case o.queue <- message:
		return true
	case <-o.closedSig:
		return false
	case <-timer.C:
		return false
	}
}

// CommandDispatchError is why a command got no result.
type CommandDispatchError int

const (
	DispatchOffline CommandDispatchError = iota + 1
	DispatchUnsupported
	DispatchSend
	DispatchQueueFull
	DispatchTimeout
	DispatchDuplicate
	DispatchDisconnected
)

func (e CommandDispatchError) Error() string {
	switch e {
	case DispatchOffline:
		return "server is not connected"
	case DispatchUnsupported:
		return "Sentinel does not support this command"
	case DispatchSend:
		return "command could not be sent"
	case DispatchQueueFull:
		return "connection command queue is full"
	case DispatchTimeout:
		return "command timed out"
	case DispatchDuplicate:
		return "a command with this ID is already running"
	case DispatchDisconnected:
		return "the connection closed before the result"
	}
	return "unknown dispatch error"
}

// Longer than the longest credential lifetime of CredentialVerifier (15 minutes).
const revocationTTLSeconds = 16 * 60

type connection struct {
	info     ConnectionInfo
	outbound *Outbound
}

type pendingCommand struct {
	serverID string
	// The connection that got the command. Its result cannot come when that
	// stream ends.
	connectionID string
	result       chan *v1.CommandResult
	dropped      chan struct{}
}

// ConnectionRegistry holds the current connection of each server, the
// commands that wait for a result, the terminal sessions, the file
// transfers, and the revocations.
type ConnectionRegistry struct {
	connectionsMutex sync.RWMutex
	connections      map[string]*connection
	pendingMutex     sync.Mutex
	pending          map[string]*pendingCommand
	terminals        TerminalSessions
	transfers        Transfers
	// The Unix time of the last revocation of each server. Credentials of the
	// server issued at or before it are refused (see Revoke).
	revocationsMutex sync.Mutex
	revocations      map[string]int64
}

func NewConnectionRegistry() *ConnectionRegistry {
	return &ConnectionRegistry{
		connections: make(map[string]*connection),
		pending:     make(map[string]*pendingCommand),
		terminals:   TerminalSessions{entries: make(map[string]*terminalEntry)},
		revocations: make(map[string]int64),
	}
}

func shutdownHint(reason string, reconnectAfterSeconds uint32) *v1.ControlMessage {
	return &v1.ControlMessage{Message: &v1.ControlMessage_ShutdownHint{ShutdownHint: &v1.ShutdownHint{
		Reason:                reason,
		ReconnectAfterSeconds: reconnectAfterSeconds,
	}}}
}

// Insert makes this the current connection of serverID. A replaced
// connection gets a "replaced" shutdown hint.
func (r *ConnectionRegistry) Insert(serverID, connectionID string, outbound *Outbound, protocolVersion uint32, capabilities []string) {
	now := NowMillis()
	r.connectionsMutex.Lock()
	old := r.connections[serverID]
	r.connections[serverID] = &connection{
		info: ConnectionInfo{
			ConnectionID:        connectionID,
			ProtocolVersion:     protocolVersion,
			Capabilities:        capabilities,
			ConnectedAtUnixMs:   now,
			LastHeartbeatUnixMs: now,
		},
		outbound: outbound,
	}
	r.connectionsMutex.Unlock()
	if old != nil {
		_ = old.outbound.trySend(shutdownHint("replaced", 0))
	}
}

// Heartbeat records a heartbeat at Flux's own clock; the timestamp that
// Sentinel sends is not trusted for liveness.
func (r *ConnectionRegistry) Heartbeat(serverID, connectionID string) bool {
	r.connectionsMutex.Lock()
	defer r.connectionsMutex.Unlock()
	current, ok := r.connections[serverID]
	if !ok || current.info.ConnectionID != connectionID {
		return false
	}
	current.info.LastHeartbeatUnixMs = NowMillis()
	return true
}

// Remove is called when the stream of a connection ends, also after a newer
// connection replaced it. The commands sent on it get no result, so their
// callers stop waiting now instead of at the timeout.
func (r *ConnectionRegistry) Remove(serverID, connectionID string) {
	r.connectionsMutex.Lock()
	if current, ok := r.connections[serverID]; ok && current.info.ConnectionID == connectionID {
		delete(r.connections, serverID)
	}
	r.connectionsMutex.Unlock()
	r.dropPending(func(command *pendingCommand) bool {
		return command.serverID == serverID && command.connectionID == connectionID
	})
}

func (r *ConnectionRegistry) dropPending(matches func(*pendingCommand) bool) {
	r.pendingMutex.Lock()
	defer r.pendingMutex.Unlock()
	for id, command := range r.pending {
		if matches(command) {
			delete(r.pending, id)
			close(command.dropped)
		}
	}
}

// Revoke refuses the credentials that Coolify issued to serverID until now
// and closes its connection. Coolify calls it when it rotates the Sentinel
// token or deletes the Node. A Sentinel with the current token gets a new
// credential from its next assignment. The entry is kept for the longest
// credential lifetime only; it is lost when Flux restarts.
func (r *ConnectionRegistry) Revoke(serverID string) {
	now := NowMillis() / 1_000
	r.revocationsMutex.Lock()
	for id, revokedAt := range r.revocations {
		if revokedAt <= now-revocationTTLSeconds {
			delete(r.revocations, id)
		}
	}
	r.revocations[serverID] = now
	r.revocationsMutex.Unlock()

	// A removed connection gets no commands, and its next heartbeat ends it.
	r.connectionsMutex.Lock()
	removed, ok := r.connections[serverID]
	delete(r.connections, serverID)
	r.connectionsMutex.Unlock()
	if ok {
		_ = removed.outbound.trySend(shutdownHint("revoked", 0))
		r.dropPending(func(command *pendingCommand) bool { return command.serverID == serverID })
	}
}

// IsRevoked reports whether Revoke refused the credential of serverID issued
// at issuedAt.
func (r *ConnectionRegistry) IsRevoked(serverID string, issuedAt int64) bool {
	r.revocationsMutex.Lock()
	defer r.revocationsMutex.Unlock()
	revokedAt, ok := r.revocations[serverID]
	return ok && issuedAt <= revokedAt
}

// ShutdownAll asks every connected Sentinel to close its stream, so a
// graceful shutdown does not wait for long-lived streams.
func (r *ConnectionRegistry) ShutdownAll(reconnectAfterSeconds uint32) {
	r.connectionsMutex.RLock()
	defer r.connectionsMutex.RUnlock()
	for _, current := range r.connections {
		_ = current.outbound.trySend(shutdownHint("shutdown", reconnectAfterSeconds))
	}
}

// Get returns the current connection of serverID.
func (r *ConnectionRegistry) Get(serverID string) (ConnectionInfo, bool) {
	r.connectionsMutex.RLock()
	defer r.connectionsMutex.RUnlock()
	current, ok := r.connections[serverID]
	if !ok {
		return ConnectionInfo{}, false
	}
	info := current.info
	info.Capabilities = slices.Clone(info.Capabilities)
	return info, true
}

// Dispatch sends command to the current connection of serverID and waits for
// its result. A caller that stops waiting (ctx) leaves the command pending
// until its result comes or its connection ends, so the same command ID is
// refused as a duplicate meanwhile.
func (r *ConnectionRegistry) Dispatch(ctx context.Context, serverID string, command *v1.Command, timeout time.Duration) (*v1.CommandResult, error) {
	commandID := command.CommandId
	pending := &pendingCommand{
		serverID: serverID,
		result:   make(chan *v1.CommandResult, 1),
		dropped:  make(chan struct{}),
	}
	// The connection lock is held until the command is pending, so a stream
	// that ends meanwhile also ends this wait.
	r.connectionsMutex.RLock()
	current, ok := r.connections[serverID]
	if !ok {
		r.connectionsMutex.RUnlock()
		return nil, DispatchOffline
	}
	if !slices.Contains(current.info.Capabilities, command.CommandType) {
		r.connectionsMutex.RUnlock()
		return nil, DispatchUnsupported
	}
	pending.connectionID = current.info.ConnectionID
	r.pendingMutex.Lock()
	if _, exists := r.pending[commandID]; exists {
		r.pendingMutex.Unlock()
		r.connectionsMutex.RUnlock()
		return nil, DispatchDuplicate
	}
	r.pending[commandID] = pending
	r.pendingMutex.Unlock()
	sendErr := current.outbound.trySend(&v1.ControlMessage{Message: &v1.ControlMessage_Command{Command: command}})
	r.connectionsMutex.RUnlock()
	if sendErr != nil {
		r.forget(commandID, pending)
		if errors.Is(sendErr, errOutboundFull) {
			return nil, DispatchQueueFull
		}
		return nil, DispatchSend
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-pending.result:
		return result, nil
	case <-pending.dropped:
		return nil, DispatchDisconnected
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		r.forget(commandID, pending)
		return nil, DispatchTimeout
	}
}

func (r *ConnectionRegistry) forget(commandID string, pending *pendingCommand) {
	r.pendingMutex.Lock()
	defer r.pendingMutex.Unlock()
	if r.pending[commandID] == pending {
		delete(r.pending, commandID)
	}
}

// Terminals are the terminal sessions of `workload.terminal.v1`.
func (r *ConnectionRegistry) Terminals() *TerminalSessions { return &r.terminals }

// Transfers are the one-time file transfers of `Agent.Download` (decision 0034).
func (r *ConnectionRegistry) Transfers() *Transfers { return &r.transfers }

// SendMessage sends a non-command message, such as a terminal frame, to the
// current connection of serverID when it accepted capability. It waits up to
// 10 seconds while the connection's queue is full.
func (r *ConnectionRegistry) SendMessage(serverID, capability string, message *v1.ControlMessage) bool {
	r.connectionsMutex.RLock()
	current, ok := r.connections[serverID]
	r.connectionsMutex.RUnlock()
	if !ok || !slices.Contains(current.info.Capabilities, capability) {
		return false
	}
	return current.outbound.send(message, 10*time.Second)
}

// Complete hands result to the command that waits for it, when serverID
// got that command.
func (r *ConnectionRegistry) Complete(serverID string, result *v1.CommandResult) bool {
	r.pendingMutex.Lock()
	defer r.pendingMutex.Unlock()
	command, ok := r.pending[result.CommandId]
	if !ok || command.serverID != serverID {
		return false
	}
	delete(r.pending, result.CommandId)
	command.result <- result
	return true
}

func NowMillis() int64 {
	return time.Now().UnixMilli()
}
