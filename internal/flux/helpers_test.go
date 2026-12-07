package flux

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const internalSecret = "internal-secret"

// testAPI is the internal API on a local port with a registry that tests
// fill with fake connections.
type testAPI struct {
	t        *testing.T
	registry *ConnectionRegistry
	url      string
}

func newTestAPI(t *testing.T) *testAPI {
	t.Helper()
	registry := NewConnectionRegistry()
	server := httptest.NewServer(NewInternalAPI(registry, internalSecret))
	t.Cleanup(server.Close)
	return &testAPI{t: t, registry: registry, url: server.URL}
}

// connect registers a Sentinel connection whose queue holds one message.
func (api *testAPI) connect(serverID, connectionID string, capabilities ...string) *Outbound {
	outbound := NewOutbound(1)
	api.registry.Insert(serverID, connectionID, outbound, 1, append([]string{}, capabilities...))
	return outbound
}

type testResponse struct {
	status int
	body   []byte
	header http.Header
}

func (r testResponse) String() string { return fmt.Sprintf("%d %s", r.status, r.body) }

func (api *testAPI) send(method, path, token string, body any) testResponse {
	api.t.Helper()
	response, err := api.do(method, path, token, body)
	if err != nil {
		api.t.Fatal(err)
	}
	return response
}

func (api *testAPI) do(method, path, token string, body any) (testResponse, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return testResponse{}, err
		}
		reader = bytes.NewReader(encoded)
	}
	// The request ends with the test, like an aborted Rust task, so the
	// server does not wait for a result that never comes.
	request, err := http.NewRequestWithContext(api.t.Context(), method, api.url+path, reader)
	if err != nil {
		return testResponse{}, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return testResponse{}, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return testResponse{}, err
	}
	return testResponse{status: response.StatusCode, body: data, header: response.Header}, nil
}

func (api *testAPI) post(path, token string, body any) testResponse {
	api.t.Helper()
	return api.send(http.MethodPost, path, token, body)
}

// postAsync sends the request in the background, for a route that waits for
// the Sentinel result. A failed request is a response with status 0.
func (api *testAPI) postAsync(path string, body any) <-chan testResponse {
	responses := make(chan testResponse, 1)
	go func() {
		response, err := api.do(http.MethodPost, path, internalSecret, body)
		if err != nil {
			response.body = []byte(err.Error())
		}
		responses <- response
	}()
	return responses
}

func waitResponse(t *testing.T, responses <-chan testResponse) testResponse {
	t.Helper()
	select {
	case response := <-responses:
		return response
	case <-time.After(5 * time.Second):
		t.Fatal("no response")
		return testResponse{}
	}
}

func receive(t *testing.T, outbound *Outbound) *v1.ControlMessage {
	t.Helper()
	select {
	case message := <-outbound.Messages():
		return message
	case <-time.After(5 * time.Second):
		t.Fatal("no message for the Sentinel")
		return nil
	}
}

// receiveCommand waits for a command, or fails with the response of a
// request that ended without one.
func receiveCommand(t *testing.T, outbound *Outbound, responses <-chan testResponse) *v1.Command {
	t.Helper()
	select {
	case message := <-outbound.Messages():
		command := message.GetCommand()
		if command == nil {
			t.Fatalf("expected a command, got %v", message)
		}
		return command
	case response := <-responses:
		t.Fatalf("no dispatch: %s", response)
	case <-time.After(5 * time.Second):
		t.Fatal("no command for the Sentinel")
	}
	return nil
}

func succeeded(command *v1.Command, observedAtUnixMs int64) *v1.CommandResult {
	return &v1.CommandResult{
		EventId:          command.CommandId + ":result",
		CommandId:        command.CommandId,
		Status:           v1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
		ObservedAtUnixMs: observedAtUnixMs,
	}
}

func assertStatus(t *testing.T, response testResponse, status int, context ...any) {
	t.Helper()
	if response.status != status {
		t.Fatalf("status %d, want %d (%v): %s", response.status, status, fmt.Sprint(context...), response.body)
	}
}

// assertJSON compares the response body with expected as JSON values.
func assertJSON(t *testing.T, body []byte, expected string) {
	t.Helper()
	var got, want any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("invalid JSON %s: %v", body, err)
	}
	if err := json.Unmarshal([]byte(expected), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %s\nwant %s", body, expected)
	}
}

func jsonField(t *testing.T, body []byte, path ...any) any {
	t.Helper()
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatalf("invalid JSON %s: %v", body, err)
	}
	for _, key := range path {
		switch key := key.(type) {
		case string:
			value = value.(map[string]any)[key]
		case int:
			value = value.([]any)[key]
		}
	}
	return value
}

func signingKey() ed25519.PrivateKey {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(seed)
}

func publicKey(key ed25519.PrivateKey) [32]byte {
	return [32]byte(key.Public().(ed25519.PublicKey))
}

func testVerifier() *CredentialVerifier {
	return NewCredentialVerifier("dev-key", publicKey(signingKey()), "coolify-dev", 15*time.Minute)
}

// credential signs a token like Coolify's IssueFluxCredential.
func credential(key ed25519.PrivateKey, kid, subject string, expiresDelta, notBeforeDelta int64, capabilities ...string) string {
	if len(capabilities) == 0 {
		capabilities = []string{protocol.CapabilitySystemPing}
	}
	now := time.Now().Unix()
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			panic(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	header := encode(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	claims := encode(map[string]any{
		"iss": "coolify-dev", "aud": "flux", "purpose": "node-control-channel",
		"sub": subject, "jti": "token-id", "iat": now, "nbf": now + notBeforeDelta,
		"exp": now + expiresDelta, "caps": capabilities,
		"pmin": protocol.ProtocolMin, "pmax": protocol.ProtocolMax,
	})
	input := header + "." + claims
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func ed25519Key(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func ed25519Sign(key ed25519.PrivateKey, input string) []byte {
	return ed25519.Sign(key, []byte(input))
}

// statusCase is a request to a route and the status it gets.
type statusCase struct {
	token  string
	body   any
	status int
}

func (api *testAPI) assertStatuses(path string, cases []statusCase) {
	api.t.Helper()
	for _, c := range cases {
		response := api.post(path, c.token, c.body)
		if response.status != c.status {
			encoded, _ := json.Marshal(c.body)
			api.t.Fatalf("%s %s: status %d, want %d: %s", path, encoded, response.status, c.status, response.body)
		}
	}
}

// object is a JSON object in a test request.
type object = map[string]any
