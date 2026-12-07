package flux

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func receiveTerminalInput(t *testing.T, outbound *Outbound) *v1.TerminalInput {
	t.Helper()
	input := receive(t, outbound).GetTerminalInput()
	if input == nil {
		t.Fatal("expected a terminal input")
	}
	return input
}

// openTerminal opens a terminal like Coolify does and returns the session.
func openTerminal(t *testing.T, api *testAPI, outbound *Outbound) (sessionID, ticket string) {
	t.Helper()
	responses := api.postAsync("/v1/terminals", object{
		"server_id": "server-1", "command_id": "terminal-1", "container": "coolify-app", "cols": 80, "rows": 24,
	})
	command := receiveCommand(t, outbound, responses)
	open := command.GetWorkloadTerminal()
	if command.CommandType != protocol.CapabilityWorkloadTerminal || open.Container != "coolify-app" || open.Cols != 80 || open.Rows != 24 {
		t.Fatalf("unexpected command %v", command)
	}
	api.registry.Complete("server-1", succeeded(command, 1))
	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	var body struct {
		SessionID string `json:"session_id"`
		Ticket    string `json:"ticket"`
	}
	if err := json.Unmarshal(response.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.SessionID != open.SessionId || len(body.Ticket) != 64 || len(body.SessionID) != 36 {
		t.Fatalf("unexpected session %s", response.body)
	}
	return body.SessionID, body.Ticket
}

func dialTerminal(ctx context.Context, api *testAPI, sessionID, ticket string) (*websocket.Conn, *http.Response, error) {
	url := "ws" + strings.TrimPrefix(api.url, "http") + "/v1/terminals/" + sessionID + "/attach"
	return websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + ticket}}})
}

// The terminal of Coolify's terminal server: stdout and its ack, stdin,
// resize, and the exit status as the last text message.
func TestTerminalRelaysTheSessionOverAWebSocket(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityWorkloadTerminal)
	sessionID, ticket := openTerminal(t, api, outbound)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, response, err := dialTerminal(ctx, api, sessionID, strings.Repeat("0", 64)); err == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong ticket attached: %v", err)
	}
	socket, _, err := dialTerminal(ctx, api, sessionID, ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.CloseNow()
	if _, response, err := dialTerminal(ctx, api, sessionID, ticket); err == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the ticket attached twice: %v", err)
	}

	api.registry.Terminals().Deliver("server-2", &v1.TerminalOutput{SessionId: sessionID, Frame: &v1.TerminalOutput_Stdout{Stdout: []byte("other")}})
	api.registry.Terminals().Deliver("server-1", &v1.TerminalOutput{SessionId: sessionID, Frame: &v1.TerminalOutput_Stdout{Stdout: []byte("$ ")}})
	kind, data, err := socket.Read(ctx)
	if err != nil || kind != websocket.MessageBinary || string(data) != "$ " {
		t.Fatal(kind, string(data), err)
	}
	want := func(frame *v1.TerminalInput) {
		t.Helper()
		frame.SessionId = sessionID
		if got := receiveTerminalInput(t, outbound); !proto.Equal(got, frame) {
			t.Fatalf("got %v, want %v", got, frame)
		}
	}
	want(&v1.TerminalInput{Frame: &v1.TerminalInput_Ack{Ack: 2}})

	if err := socket.Write(ctx, websocket.MessageBinary, []byte("ls\n")); err != nil {
		t.Fatal(err)
	}
	want(&v1.TerminalInput{Frame: &v1.TerminalInput_Stdin{Stdin: []byte("ls\n")}})
	for _, invalid := range []string{`{"resize":{"cols":0,"rows":24}}`, `{"resize":{"cols":80}}`, `hello`} {
		if err := socket.Write(ctx, websocket.MessageText, []byte(invalid)); err != nil {
			t.Fatal(err)
		}
	}
	if err := socket.Write(ctx, websocket.MessageText, []byte(`{"resize":{"cols":120,"rows":40}}`)); err != nil {
		t.Fatal(err)
	}
	want(&v1.TerminalInput{Frame: &v1.TerminalInput_Resize{Resize: &v1.TerminalSize{Cols: 120, Rows: 40}}})

	code := int32(3)
	api.registry.Terminals().Deliver("server-1", &v1.TerminalOutput{SessionId: sessionID, Frame: &v1.TerminalOutput_Exit{Exit: &v1.TerminalExit{ExitCode: &code, Reason: "exited"}}})
	kind, data, err = socket.Read(ctx)
	if err != nil || kind != websocket.MessageText || string(data) != `{"exit_code":3,"reason":"exited"}` {
		t.Fatal(kind, string(data), err)
	}
	start := time.Now()
	_, _, err = socket.Read(ctx)
	var closeErr websocket.CloseError
	if !errors.As(err, &closeErr) || closeErr.Code != websocket.StatusNoStatusRcvd {
		t.Fatalf("got %v, want a close frame without a code", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the close took %s", elapsed)
	}
	// An exited session is not closed again on Sentinel.
	select {
	case message := <-outbound.Messages():
		t.Fatalf("unexpected message %v", message)
	case <-time.After(100 * time.Millisecond):
	}
}

// A client that goes away closes the session on Sentinel.
func TestTerminalClosesTheSessionWhenTheClientLeaves(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityWorkloadTerminal)
	sessionID, ticket := openTerminal(t, api, outbound)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	socket, _, err := dialTerminal(ctx, api, sessionID, ticket)
	if err != nil {
		t.Fatal(err)
	}
	if err := socket.Close(websocket.StatusNormalClosure, ""); err != nil {
		t.Fatal(err)
	}
	input := receiveTerminalInput(t, outbound)
	if input.SessionId != sessionID || !input.GetClose() {
		t.Fatalf("unexpected input %v", input)
	}
}

func TestTerminalAttachChecksTheUpgradeBeforeTheTicket(t *testing.T) {
	api := newTestAPI(t)
	for _, test := range []struct {
		method string
		header http.Header
		status int
		body   string
	}{
		{http.MethodGet, http.Header{}, http.StatusBadRequest, "Connection header did not include 'upgrade'"},
		{http.MethodGet, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}}, http.StatusBadRequest, "`Sec-WebSocket-Key` header missing"},
		{http.MethodGet, http.Header{"Connection": {"keep-alive, Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}, http.StatusUnauthorized, "unauthorized"},
		{http.MethodPost, http.Header{}, http.StatusMethodNotAllowed, ""},
	} {
		request, err := http.NewRequest(test.method, api.url+"/v1/terminals/00000000-0000-0000-0000-000000000000/attach", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header = test.header
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 256)
		read, _ := response.Body.Read(body)
		response.Body.Close()
		if response.StatusCode != test.status || string(body[:read]) != test.body {
			t.Fatalf("%v: got %d %q, want %d %q", test.header, response.StatusCode, body[:read], test.status, test.body)
		}
	}
}
