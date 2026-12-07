package flux

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol"
)

func (api *testAPI) raw(method, path, contentType, token, body string) testResponse {
	api.t.Helper()
	request, err := http.NewRequest(method, api.url+path, strings.NewReader(body))
	if err != nil {
		api.t.Fatal(err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		api.t.Fatal(err)
	}
	defer response.Body.Close()
	var data bytes.Buffer
	if _, err := data.ReadFrom(response.Body); err != nil {
		api.t.Fatal(err)
	}
	return testResponse{status: response.StatusCode, body: data.Bytes(), header: response.Header}
}

// The axum Json extractor refuses a body before the handler checks the
// token, with these statuses and texts.
func TestInternalAPIRefusesABodyLikeAxum(t *testing.T) {
	api := newTestAPI(t)
	const ping = "/v1/commands/system.ping"
	for _, test := range []struct {
		contentType, body string
		status            int
		prefix            string
	}{
		{"", `{"server_id":"s"}`, http.StatusUnsupportedMediaType, "Expected request with `Content-Type: application/json`"},
		{"text/plain", `{"server_id":"s"}`, http.StatusUnsupportedMediaType, "Expected request with `Content-Type: application/json`"},
		{"application/json", `{"server_id":`, http.StatusBadRequest, "Failed to parse the request body as JSON: "},
		{"application/json", `{}`, http.StatusUnprocessableEntity, "Failed to deserialize the JSON body into the target type: "},
		{"application/json", `{"server_id":"s"}`, http.StatusUnauthorized, "unauthorized"},
		{"application/vnd.api+json; charset=utf-8", `{"server_id":"s"}`, http.StatusUnauthorized, "unauthorized"},
		{"application/json", `{"server_id":"` + strings.Repeat("a", 2*1024*1024) + `"}`, http.StatusRequestEntityTooLarge, "Failed to buffer the request body: length limit exceeded"},
	} {
		response := api.raw(http.MethodPost, ping, test.contentType, "wrong", test.body)
		if response.status != test.status || !strings.HasPrefix(string(response.body), test.prefix) ||
			response.header.Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Errorf("%s %.40s: got %d %q", test.contentType, test.body, response.status, response.body)
		}
	}
}

func TestInternalAPIRoutesLikeAxum(t *testing.T) {
	api := newTestAPI(t)
	for _, test := range []struct {
		method, path string
		status       int
		allow        string
	}{
		{http.MethodGet, "/v1/commands/system.ping", http.StatusMethodNotAllowed, "POST"},
		{http.MethodPost, "/v1/commands/unknown", http.StatusNotFound, ""},
		{http.MethodPost, "/v1/commands/system.ping/", http.StatusNotFound, ""},
		{http.MethodGet, "/", http.StatusNotFound, ""},
		{http.MethodPost, "/v1/transfers/transfer-1", http.StatusMethodNotAllowed, "DELETE"},
		{http.MethodPost, "/v1/terminals/session/attach", http.StatusMethodNotAllowed, "GET,HEAD"},
		{http.MethodDelete, "/v1/transfers/transfer-1", http.StatusUnauthorized, ""},
	} {
		response := api.raw(test.method, test.path, "", "", "")
		if response.status != test.status || response.header.Get("Allow") != test.allow {
			t.Errorf("%s %s: got %d allow %q", test.method, test.path, response.status, response.header.Get("Allow"))
		}
	}
	response := api.raw(http.MethodDelete, "/v1/transfers/transfer-1", "", internalSecret, "")
	if response.status != http.StatusNoContent || len(response.body) != 0 {
		t.Fatalf("got %s", response)
	}
}

// The texts that Coolify matches on.
func TestDispatchErrorsKeepTheTextsCoolifyMatches(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityContainerLogs)
	body := object{"server_id": "server-1", "command_id": "logs-1", "name": "coolify-app", "lines": 10}
	responses := api.postAsync(containerLogsPath, body)
	receiveCommand(t, outbound, responses)
	// The first request still waits, so the same command ID is a duplicate.
	response := api.post(containerLogsPath, internalSecret, body)
	assertStatus(t, response, http.StatusConflict)
	if string(response.body) != "command is already running" {
		t.Fatalf("got %s", response)
	}
	body["server_id"] = "offline"
	assertStatus(t, api.post(containerLogsPath, internalSecret, body), http.StatusNotFound)
}

// testdata/rust_json_rejections.json holds the responses of the Rust Flux
// (target/debug/flux) to malformed and edge-case bodies, captured with the
// token "t". The Go Flux must answer each one byte for byte.
func TestInternalAPIRejectsBodiesLikeTheRustFlux(t *testing.T) {
	data, err := os.ReadFile("testdata/rust_json_rejections.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Path       string `json:"path"`
		BodyBase64 string `json:"body_base64"`
		Status     int    `json:"status"`
		Response   string `json:"response"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	registry := NewConnectionRegistry()
	server := httptest.NewServer(NewInternalAPI(registry, "t"))
	defer server.Close()
	for _, c := range cases {
		body, err := base64.StdEncoding.DecodeString(c.BodyBase64)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPost, server.URL+c.Path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer t")
		request.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != c.Status || string(got) != c.Response {
			t.Errorf("%s %q:\n got  %d %s\n want %d %s", c.Path, body, response.StatusCode, got, c.Status, c.Response)
		}
	}
}
