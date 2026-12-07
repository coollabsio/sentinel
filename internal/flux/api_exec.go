package flux

// Commands and terminals in workload containers (decision 0018).
//
// `workload.exec` forwards one poll of a command; Sentinel runs it in the
// background. A terminal is opened with `POST /v1/terminals` (internal
// token), which returns a one-time ticket. The terminal server then attaches
// a WebSocket at `GET /v1/terminals/{session_id}/attach` with the ticket as
// the bearer token: binary messages are keyboard input, a text message
// `{"resize":{"cols":C,"rows":R}}` resizes, binary messages back are the
// output, and a last text message `{"exit_code":N|null,"reason":"..."}`
// comes before the close.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/serdejson"
)

const (
	// One poll; Sentinel answers at once, unless an earlier command of the
	// connection is still running.
	execPollTimeout     = 30 * time.Second
	terminalOpenTimeout = 30 * time.Second
	// A session whose terminal server does not attach in this time is closed.
	attachTimeout             = 30 * time.Second
	terminalKeepaliveInterval = 60 * time.Second
	stdinFrameBytes           = 16 * 1024
	maxWebSocketMessageBytes  = 1024 * 1024
)

type workloadExecRequest struct {
	ServerID       string   `json:"server_id"`
	CommandID      string   `json:"command_id"`
	ExecID         string   `json:"exec_id"`
	Container      string   `json:"container"`
	Argv           []string `json:"argv"`
	TimeoutSeconds uint32   `json:"timeout_seconds"`
}

func workloadExec(ctx context.Context, a *internalAPI, header http.Header, request *workloadExecRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityWorkloadExec,
		&v1.Command{Payload: &v1.Command_WorkloadExec{WorkloadExec: &v1.WorkloadExecRequest{
			ExecId:         request.ExecID,
			Container:      request.Container,
			Argv:           request.Argv,
			TimeoutSeconds: request.TimeoutSeconds,
		}}}, execPollTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetWorkloadExec()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"state":               value.State,
		"exit_code":           value.ExitCode,
		"output":              serdejson.LossyString(value.Output),
		"truncated":           value.Truncated,
		"timed_out":           value.TimedOut,
		"error":               value.Error,
	}, nil
}

type terminalOpenRequest struct {
	ServerID  string `json:"server_id"`
	CommandID string `json:"command_id"`
	Container string `json:"container"`
	Cols      uint32 `json:"cols"`
	Rows      uint32 `json:"rows"`
}

func terminalOpen(ctx context.Context, a *internalAPI, header http.Header, request *terminalOpenRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	terminals := a.registry.Terminals()
	sessionID, ticket, ok := terminals.register(request.ServerID)
	if !ok {
		return nil, newAPIError(http.StatusServiceUnavailable, "too many terminal sessions")
	}
	_, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityWorkloadTerminal,
		&v1.Command{Payload: &v1.Command_WorkloadTerminal{WorkloadTerminal: &v1.WorkloadTerminalRequest{
			SessionId: sessionID,
			Container: request.Container,
			Cols:      request.Cols,
			Rows:      request.Rows,
		}}}, terminalOpenTimeout)
	if err != nil {
		terminals.remove(sessionID)
		// A timed out open can still start on Sentinel.
		a.closeTerminal(request.ServerID, sessionID)
		return nil, err
	}
	go func() {
		time.Sleep(attachTimeout)
		if !terminals.isAttached(sessionID) {
			if _, removed := terminals.remove(sessionID); removed {
				a.closeTerminal(request.ServerID, sessionID)
			}
		}
	}()
	return map[string]any{"session_id": sessionID, "ticket": ticket}, nil
}

// webSocketUpgradeError checks the upgrade request as axum does, before the
// ticket.
func webSocketUpgradeError(request *http.Request) (int, string) {
	switch {
	case request.Method != http.MethodGet:
		return http.StatusMethodNotAllowed, "Request method must be `GET`"
	case !headerContainsToken(request.Header, "Connection", "upgrade"):
		return http.StatusBadRequest, "Connection header did not include 'upgrade'"
	case !headerContainsToken(request.Header, "Upgrade", "websocket"):
		return http.StatusBadRequest, "`Upgrade` header did not include 'websocket'"
	case request.Header.Get("Sec-WebSocket-Version") != "13":
		return http.StatusBadRequest, "`Sec-WebSocket-Version` header did not include '13'"
	case request.Header.Get("Sec-WebSocket-Key") == "":
		return http.StatusBadRequest, "`Sec-WebSocket-Key` header missing"
	}
	return 0, ""
}

func headerContainsToken(header http.Header, name, token string) bool {
	for _, value := range header.Values(name) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func (a *internalAPI) terminalAttach(writer http.ResponseWriter, request *http.Request, sessionID string) {
	if status, message := webSocketUpgradeError(request); status != 0 {
		writeText(writer, status, message)
		return
	}
	ticket, ok := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
	if !ok {
		ticket = ""
	}
	serverID, output, ok := a.registry.Terminals().attach(sessionID, ticket)
	if !ok {
		writeText(writer, http.StatusUnauthorized, "unauthorized")
		return
	}
	socket, err := websocket.Accept(writer, request, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		a.registry.Terminals().remove(sessionID)
		a.closeTerminal(serverID, sessionID)
		return
	}
	socket.SetReadLimit(maxWebSocketMessageBytes)
	a.relay(socket, serverID, sessionID, output)
}

type socketMessage struct {
	kind websocket.MessageType
	data []byte
}

func (a *internalAPI) relay(socket *websocket.Conn, serverID, sessionID string, output <-chan terminalEvent) {
	defer socket.CloseNow()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	incoming := make(chan socketMessage)
	go func() {
		defer close(incoming)
		for {
			kind, data, err := socket.Read(ctx)
			if err != nil {
				return
			}
			select {
			case incoming <- socketMessage{kind: kind, data: data}:
			case <-ctx.Done():
				return
			}
		}
	}()
	keepalive := time.NewTicker(terminalKeepaliveInterval)
	defer keepalive.Stop()
	exited := false
loop:
	for {
		select {
		case event, open := <-output:
			if !open {
				a.finishTerminal(ctx, socket, map[string]any{"exit_code": nil, "reason": "the terminal output stopped"})
				break loop
			}
			if event.exit != nil {
				exited = true
				a.finishTerminal(ctx, socket, map[string]any{"exit_code": event.exit.ExitCode, "reason": event.exit.Reason})
				break loop
			}
			if socket.Write(ctx, websocket.MessageBinary, event.stdout) != nil {
				break loop
			}
			a.sendTerminalInput(serverID, &v1.TerminalInput{SessionId: sessionID, Frame: &v1.TerminalInput_Ack{Ack: uint32(len(event.stdout))}})
		case message, open := <-incoming:
			if !open {
				break loop
			}
			if message.kind == websocket.MessageBinary {
				for chunk := range slicesChunk(message.data, stdinFrameBytes) {
					a.sendTerminalInput(serverID, &v1.TerminalInput{SessionId: sessionID, Frame: &v1.TerminalInput_Stdin{Stdin: chunk}})
				}
			} else if size, ok := terminalResize(message.data); ok {
				a.sendTerminalInput(serverID, &v1.TerminalInput{SessionId: sessionID, Frame: &v1.TerminalInput_Resize{Resize: size}})
			}
		case <-keepalive.C:
			a.sendTerminalInput(serverID, &v1.TerminalInput{SessionId: sessionID, Frame: &v1.TerminalInput_Keepalive{Keepalive: true}})
		}
	}
	a.registry.Terminals().remove(sessionID)
	if !exited {
		a.closeTerminal(serverID, sessionID)
	}
}

// finishTerminal sends the last status and a close frame without a code.
func (a *internalAPI) finishTerminal(ctx context.Context, socket *websocket.Conn, status map[string]any) {
	text, _ := serdejson.Marshal(status)
	_ = socket.Write(ctx, websocket.MessageText, text)
	_ = socket.Close(websocket.StatusNoStatusRcvd, "")
}

func slicesChunk(data []byte, size int) func(func([]byte) bool) {
	return func(yield func([]byte) bool) {
		for len(data) > 0 {
			end := min(size, len(data))
			if !yield(data[:end]) {
				return
			}
			data = data[end:]
		}
	}
}

// terminalResize reads `{"resize":{"cols":C,"rows":R}}` with both sizes in
// 1..=1000.
func terminalResize(text []byte) (*v1.TerminalSize, bool) {
	var message map[string]json.RawMessage
	var size map[string]json.RawMessage
	if json.Unmarshal(text, &message) != nil || json.Unmarshal(message["resize"], &size) != nil {
		return nil, false
	}
	dimension := func(key string) (uint32, bool) {
		parsed, err := strconv.ParseUint(string(size[key]), 10, 64)
		return uint32(parsed), err == nil && parsed >= 1 && parsed <= 1000
	}
	cols, colsOK := dimension("cols")
	rows, rowsOK := dimension("rows")
	if !colsOK || !rowsOK {
		return nil, false
	}
	return &v1.TerminalSize{Cols: cols, Rows: rows}, true
}

// sendTerminalInput sends a terminal frame to the Sentinel of serverID.
func (a *internalAPI) sendTerminalInput(serverID string, input *v1.TerminalInput) {
	a.registry.SendMessage(serverID, protocol.CapabilityWorkloadTerminal,
		&v1.ControlMessage{Message: &v1.ControlMessage_TerminalInput{TerminalInput: input}})
}

func (a *internalAPI) closeTerminal(serverID, sessionID string) {
	a.sendTerminalInput(serverID, &v1.TerminalInput{SessionId: sessionID, Frame: &v1.TerminalInput_Close{Close: true}})
}
