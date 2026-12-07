package flux

// Terminal sessions (decision 0018). A session is registered before Flux
// asks Sentinel to open it, so output that Sentinel sends before its command
// result is kept. The output waits in a bounded channel until the terminal
// server attaches with the session's one-time ticket; Sentinel's output
// window keeps it far below the channel size.

import (
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"uuid"

	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	// Above Sentinel's window of 256 frames, so a full channel means a broken
	// peer, and the session ends.
	terminalOutputQueue = 1024
	maxTerminalSessions = 256
)

// terminalEvent is stdout data or, when exit is set, the end of the shell.
type terminalEvent struct {
	stdout []byte
	exit   *v1.TerminalExit
}

type terminalEntry struct {
	serverID string
	ticket   string
	// Closed when the entry is removed, which ends the session's stream.
	output   chan terminalEvent
	attached bool
}

// TerminalSessions routes terminal output from Sentinel to the attached
// terminal server.
type TerminalSessions struct {
	mutex   sync.Mutex
	entries map[string]*terminalEntry
}

func (s *TerminalSessions) register(serverID string) (sessionID, ticket string, ok bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if len(s.entries) >= maxTerminalSessions {
		return "", "", false
	}
	sessionID = uuid.New().String()
	first, second := uuid.New(), uuid.New()
	ticket = hex.EncodeToString(first[:]) + hex.EncodeToString(second[:])
	s.entries[sessionID] = &terminalEntry{
		serverID: serverID,
		ticket:   ticket,
		output:   make(chan terminalEvent, terminalOutputQueue),
	}
	return sessionID, ticket, true
}

// attach hands the output to the first caller with the right ticket.
func (s *TerminalSessions) attach(sessionID, ticket string) (serverID string, output <-chan terminalEvent, ok bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	entry, found := s.entries[sessionID]
	if !found || subtle.ConstantTimeCompare([]byte(entry.ticket), []byte(ticket)) != 1 || entry.attached {
		return "", nil, false
	}
	entry.attached = true
	return entry.serverID, entry.output, true
}

func (s *TerminalSessions) isAttached(sessionID string) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	entry, ok := s.entries[sessionID]
	return ok && entry.attached
}

func (s *TerminalSessions) remove(sessionID string) (serverID string, ok bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.removeLocked(sessionID)
}

func (s *TerminalSessions) removeLocked(sessionID string) (string, bool) {
	entry, ok := s.entries[sessionID]
	if !ok {
		return "", false
	}
	delete(s.entries, sessionID)
	close(entry.output)
	return entry.serverID, true
}

// Deliver routes a frame from the Sentinel of serverID. A session of another
// server is never reached.
func (s *TerminalSessions) Deliver(serverID string, frame *v1.TerminalOutput) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	entry, ok := s.entries[frame.SessionId]
	if !ok || entry.serverID != serverID {
		return
	}
	var event terminalEvent
	switch payload := frame.Frame.(type) {
	case *v1.TerminalOutput_Stdout:
		event.stdout = payload.Stdout
	case *v1.TerminalOutput_Exit:
		event.exit = payload.Exit
	default:
		return
	}
	select {
	case entry.output <- event:
	default:
		s.removeLocked(frame.SessionId)
	}
}
