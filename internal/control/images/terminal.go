package images

// The workload.terminal.v1 command (decision 0018) opens an interactive
// shell in a workload container that Coolify manages, streamed through Flux.
//
// The command opens the session: `podman exec -it` runs on a PTY that
// Sentinel allocates, under `setsid --ctty`, so a resize of the PTY reaches
// Podman as SIGWINCH. After that, TerminalInput frames from Flux carry
// keyboard input, resizes, acknowledgements, keepalives and the close, and
// TerminalOutput frames carry the PTY output and the exit.
//
// Backpressure: at most windowBytes and windowFrames of output wait for an
// acknowledgement from Flux. When the window is full, the reader stops
// reading the PTY, so the shell blocks on its writes instead of filling
// memory. Sessions outlive a reconnect to Flux: output goes to the current
// connection, and the window starts empty on each connection, because
// frames on the old one are delivered or lost.

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	windowBytes      = 256 * 1024
	windowFrames     = 256
	outputFrameBytes = 32 * 1024
	inputFrameBytes  = 16 * 1024
	// inputQueue is the number of input frames that wait for the shell to
	// read them. A shell that does not read its input for this long is
	// ended.
	inputQueue  = 256
	maxSessions = 16
	// orphanAfter: Flux sends a keepalive every minute; a session without
	// any frame from Flux for this long has lost its browser.
	orphanAfter   = 3 * time.Minute
	watchInterval = 10 * time.Second
	// terminalShell is the shell that v4 starts with `docker exec -it`: the
	// login profile, then $SHELL, bash or sh.
	terminalShell = "PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin && " +
		"if [ -f ~/.profile ]; then . ~/.profile; fi && " +
		"if [ -n \"$SHELL\" ] && [ -x \"$SHELL\" ] && [ \"${SHELL##*/}\" != nologin ] && [ \"${SHELL##*/}\" != false ]; then exec $SHELL; " +
		"elif command -v bash >/dev/null 2>&1; then exec bash; else sh; fi"
)

var errNoTerminal = errors.New("Sentinel could not open a terminal.")

type session struct {
	id     string
	master *os.File
	cmd    *exec.Cmd
	// exited is closed after cmd.Wait returned.
	exited chan struct{}
	input  chan []byte
	// writerDone is closed when the PTY no longer takes input.
	writerDone chan struct{}

	mu             sync.Mutex
	inFlightBytes  int
	inFlightFrames int
	lastFrame      time.Time
	// ending is why the session ends; set once.
	ending string
	// changed is closed and replaced when the flow state changes.
	changed chan struct{}
	ended   chan struct{}
}

func (s *session) notifyLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *session) end(reason string) {
	s.mu.Lock()
	if s.ending == "" {
		s.ending = reason
		close(s.ended)
	}
	s.notifyLocked()
	s.mu.Unlock()
	_ = s.cmd.Process.Kill()
}

func (s *session) endingReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ending
}

// terminals are the open terminal sessions of this process.
type terminals struct {
	mu       sync.Mutex
	sessions map[string]*session
	// outbox is the current Flux connection, or nil.
	outbox *control.Outbox
	// Tests shorten these.
	orphanAfter   time.Duration
	watchInterval time.Duration
}

func newTerminals() *terminals {
	return &terminals{sessions: map[string]*session{}, orphanAfter: orphanAfter, watchInterval: watchInterval}
}

func validDimension(value uint32) bool { return value >= 1 && value <= 1000 }

func validateTerminal(request *controlv1.WorkloadTerminalRequest) error {
	if !validID(request.GetSessionId()) {
		return errors.New("The session ID is invalid.")
	}
	if !protocol.ValidContainerName(request.GetContainer()) {
		return errors.New("The container name is invalid.")
	}
	if !validDimension(request.GetCols()) || !validDimension(request.GetRows()) {
		return errors.New("The terminal size is invalid.")
	}
	return nil
}

func podmanTerminalArgs(podman, containerID string) []string {
	return []string{
		"--ctty", podman, "exec", "--interactive", "--tty",
		"--env", "TERM=xterm-256color", containerID, "sh", "-c", terminalShell,
	}
}

func winsize(cols, rows uint32) *pty.Winsize {
	return &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}
}

// open starts a session. Its output goes to the connection that Attach set.
func (t *terminals) open(podman string, request *controlv1.WorkloadTerminalRequest) (*controlv1.WorkloadTerminalResult, error) {
	if err := validateTerminal(request); err != nil {
		return nil, err
	}
	id := request.GetSessionId()
	t.mu.Lock()
	_, used := t.sessions[id]
	full := len(t.sessions) >= maxSessions
	t.mu.Unlock()
	if used {
		return nil, errors.New("The session ID is already in use.")
	}
	if full {
		return nil, errors.New("Too many terminal sessions are open on this server.")
	}
	containerID, err := runningWorkloadContainer(podman, request.GetContainer())
	if err != nil {
		return nil, err
	}

	master, peer, err := pty.Open()
	if err != nil {
		return nil, errNoTerminal
	}
	if err := pty.Setsize(master, winsize(request.GetCols(), request.GetRows())); err != nil {
		master.Close()
		peer.Close()
		return nil, errNoTerminal
	}
	cmd := exec.Command("setsid", podmanTerminalArgs(podman, containerID)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = peer, peer, peer
	err = cmd.Start()
	// The child holds the PTY peer now; the reader gets EIO once every
	// process on it exited.
	peer.Close()
	if err != nil {
		master.Close()
		return nil, errors.New("Sentinel could not start the terminal.")
	}
	s := &session{
		id:         id,
		master:     master,
		cmd:        cmd,
		exited:     make(chan struct{}),
		input:      make(chan []byte, inputQueue),
		writerDone: make(chan struct{}),
		lastFrame:  time.Now(),
		changed:    make(chan struct{}),
		ended:      make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(s.exited)
	}()
	t.mu.Lock()
	if _, used := t.sessions[id]; used || len(t.sessions) >= maxSessions {
		t.mu.Unlock()
		s.end("closed")
		<-s.exited
		master.Close()
		return nil, errors.New("The session ID is already in use.")
	}
	t.sessions[id] = s
	t.mu.Unlock()
	go s.writeInput()
	go t.pumpOutput(s)
	slog.Info("terminal session opened", "session_id", id, "container", request.GetContainer())
	return &controlv1.WorkloadTerminalResult{SessionId: id}, nil
}

func (s *session) writeInput() {
	defer close(s.writerDone)
	for {
		select {
		case data := <-s.input:
			if _, err := s.master.Write(data); err != nil {
				return
			}
		case <-s.ended:
			return
		case <-s.exited:
			return
		}
	}
}

func (t *terminals) pumpOutput(s *session) {
	chunk := make([]byte, outputFrameBytes)
	for {
		// EIO: every process on the PTY has exited.
		n, err := s.master.Read(chunk)
		if n > 0 {
			if !s.waitForWindow(n) {
				break
			}
			frame := &controlv1.TerminalOutput{SessionId: s.id, Frame: &controlv1.TerminalOutput_Stdout{Stdout: append([]byte(nil), chunk[:n]...)}}
			if !t.send(frame, s) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = s.cmd.Process.Kill()
	<-s.exited
	var exitCode *int32
	if state := s.cmd.ProcessState; state != nil && state.Exited() {
		code := int32(state.ExitCode())
		exitCode = &code
	}
	reason := s.endingReason()
	if reason == "" {
		reason = "exited"
	}
	t.mu.Lock()
	delete(t.sessions, s.id)
	t.mu.Unlock()
	s.master.Close()
	slog.Info("terminal session ended", "session_id", s.id, "reason", reason)
	if reason != "exited" {
		exitCode = nil
	}
	t.send(&controlv1.TerminalOutput{
		SessionId: s.id,
		Frame:     &controlv1.TerminalOutput_Exit{Exit: &controlv1.TerminalExit{ExitCode: exitCode, Reason: reason}},
	}, nil)
}

// waitForWindow waits until bytes fit in the output window. False when the
// session ends.
func (s *session) waitForWindow(bytes int) bool {
	for {
		s.mu.Lock()
		if s.ending != "" {
			s.mu.Unlock()
			return false
		}
		if s.inFlightFrames < windowFrames && s.inFlightBytes+bytes <= max(windowBytes, bytes) {
			s.inFlightBytes += bytes
			s.inFlightFrames++
			s.mu.Unlock()
			return true
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-time.After(time.Second):
		}
	}
}

// send sends a frame on the current connection, and waits for a connection
// while there is none. False when the session (if any) ends first or no
// connection takes the frame within orphanAfter.
func (t *terminals) send(output *controlv1.TerminalOutput, s *session) bool {
	message := &controlv1.AgentMessage{Message: &controlv1.AgentMessage_TerminalOutput{TerminalOutput: output}}
	deadline := time.Now().Add(t.orphanAfter)
	for {
		t.mu.Lock()
		outbox := t.outbox
		t.mu.Unlock()
		if outbox != nil && outbox.Send(message) {
			return true
		}
		if (s != nil && s.endingReason() != "") || !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// watchOrphans ends sessions that got no frame from Flux for orphanAfter.
func (t *terminals) watchOrphans(ctx context.Context) {
	ticker := time.NewTicker(t.watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		t.mu.Lock()
		sessions := make([]*session, 0, len(t.sessions))
		for _, s := range t.sessions {
			sessions = append(sessions, s)
		}
		t.mu.Unlock()
		for _, s := range sessions {
			s.mu.Lock()
			orphaned := time.Since(s.lastFrame) >= t.orphanAfter
			s.mu.Unlock()
			if orphaned {
				s.end("idle")
			}
		}
	}
}

// Attach routes the output of every session to out, and resets the output
// windows: frames on an earlier connection are delivered or lost.
func (t *terminals) Attach(out *control.Outbox) (detach func()) {
	t.mu.Lock()
	t.outbox = out
	for _, s := range t.sessions {
		s.mu.Lock()
		s.inFlightBytes, s.inFlightFrames = 0, 0
		s.notifyLocked()
		s.mu.Unlock()
	}
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		if t.outbox == out {
			t.outbox = nil
		}
		t.mu.Unlock()
	}
}

// Input handles a frame from Flux. It never blocks the connection loop.
func (t *terminals) Input(frame *controlv1.TerminalInput) {
	t.mu.Lock()
	s := t.sessions[frame.GetSessionId()]
	t.mu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	s.lastFrame = time.Now()
	s.mu.Unlock()
	switch f := frame.GetFrame().(type) {
	case *controlv1.TerminalInput_Stdin:
		if len(f.Stdin) > inputFrameBytes {
			s.end("input frame is too large")
			return
		}
		select {
		case <-s.writerDone:
			s.end("closed")
			return
		default:
		}
		select {
		case s.input <- f.Stdin:
		default:
			s.end("the shell does not read its input")
		}
	case *controlv1.TerminalInput_Resize:
		size := f.Resize
		if validDimension(size.GetCols()) && validDimension(size.GetRows()) {
			_ = pty.Setsize(s.master, winsize(size.GetCols(), size.GetRows()))
		}
	case *controlv1.TerminalInput_Ack:
		s.mu.Lock()
		s.inFlightBytes = max(s.inFlightBytes-int(f.Ack), 0)
		s.inFlightFrames = max(s.inFlightFrames-1, 0)
		s.notifyLocked()
		s.mu.Unlock()
	case *controlv1.TerminalInput_Close:
		s.end("closed")
	}
}
