package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
)

type reply struct {
	status     int
	body       any
	retryAfter string
}

type capturedRequest struct {
	method, path, authorization string
	body                        map[string]any
}

func startServer(t *testing.T, r reply) (string, func() capturedRequest) {
	var mu sync.Mutex
	var captured capturedRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		data, _ := io.ReadAll(req.Body)
		var body map[string]any
		_ = json.Unmarshal(data, &body)
		mu.Lock()
		captured = capturedRequest{req.Method, req.URL.Path, req.Header.Get("Authorization"), body}
		mu.Unlock()
		if r.retryAfter != "" {
			w.Header().Set("Retry-After", r.retryAfter)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(r.status)
		encoded, _ := json.Marshal(r.body)
		w.Write(encoded)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() capturedRequest {
		mu.Lock()
		defer mu.Unlock()
		return captured
	}
}

func enabledResponse() map[string]any {
	return map[string]any{
		"enabled":                    true,
		"server_id":                  "server-uuid",
		"flux_url":                   "https://agent.coolify.example.com",
		"credential":                 "secret-flux-credential",
		"credential_expires_at":      "2099-09-11T15:00:00Z",
		"protocol_min":               1,
		"protocol_max":               1,
		"heartbeat_interval_seconds": 30,
		"trust_bundle_version":       1,
	}
}

func testControlTLS() config.ControlTLSConfig {
	return config.ControlTLSConfig{CaPath: "/tmp/sentinel-test-ca.pem", TrustBundleVersion: 1}
}

func newClient(t *testing.T, endpoint, token string) *AssignmentClient {
	t.Helper()
	client, err := NewAssignmentClient(endpoint, token, "1.0.1", testControlTLS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// pollingClient skips the podman of the host in the startup cleanup.
func pollingClient(t *testing.T, endpoint string) *AssignmentClient {
	client := newClient(t, endpoint, "token")
	client.podman = "/nonexistent/podman"
	return client
}

func countingServer(t *testing.T, handler func(http.ResponseWriter)) (string, *atomic.Int64) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w)
	}))
	t.Cleanup(func() {
		server.CloseClientConnections()
		server.Close()
	})
	return server.URL, &requests
}

func disabledServer(t *testing.T, retryAfterSeconds int) (string, *atomic.Int64) {
	return countingServer(t, func(w http.ResponseWriter) {
		fmt.Fprintf(w, `{"enabled":false,"retry_after_seconds":%d}`, retryAfterSeconds)
	})
}

func waitFor(t *testing.T, timeout time.Duration, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// runUntilShutdown runs the client, waits for ready, shuts it down and
// checks that Run returns within a second.
func runUntilShutdown(t *testing.T, client *AssignmentClient, ready func() bool, readyTimeout time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		client.Run(ctx, nil)
		close(finished)
	}()
	waitFor(t, readyTimeout, ready)
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after shutdown")
	}
}

func TestPollsAgainAfterADisabledAssignment(t *testing.T) {
	endpoint, requests := disabledServer(t, 1)
	runUntilShutdown(t, pollingClient(t, endpoint), func() bool { return requests.Load() >= 2 }, 3*time.Second)
}

func TestShutdownInterruptsTheAssignmentRetryDelay(t *testing.T) {
	endpoint, requests := disabledServer(t, 3600)
	runUntilShutdown(t, pollingClient(t, endpoint), func() bool { return requests.Load() > 0 }, time.Second)
}

func TestShutdownInterruptsAnAssignmentRequest(t *testing.T) {
	release := make(chan struct{})
	endpoint, requests := countingServer(t, func(http.ResponseWriter) { <-release })
	defer close(release)
	runUntilShutdown(t, pollingClient(t, endpoint), func() bool { return requests.Load() > 0 }, time.Second)
}

func TestAssignmentErrorsUseTheDocumentedRetryDelays(t *testing.T) {
	seventyFive := 75 * time.Second
	for _, c := range []struct {
		err  *AssignmentError
		want time.Duration
	}{
		{&AssignmentError{Kind: Authentication}, 15 * time.Minute},
		{&AssignmentError{Kind: Unsupported}, time.Hour},
		{&AssignmentError{Kind: Incompatible}, time.Hour},
		{&AssignmentError{Kind: RateLimited, RetryAfter: &seventyFive}, 75 * time.Second},
	} {
		if got := retryDelay(c.err, 0, 0); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}

func TestTemporaryAssignmentErrorsUseBoundedFullJitter(t *testing.T) {
	for _, c := range []struct {
		attempt uint32
		seed    uint64
		want    time.Duration
	}{{0, 0, time.Second}, {3, 7, 8 * time.Second}, {20, math.MaxUint64, 16 * time.Second}} {
		if got := retryDelay(errTemporary, c.attempt, c.seed); got != c.want {
			t.Errorf("attempt %d seed %d: %v, want %v", c.attempt, c.seed, got, c.want)
		}
	}
}

func TestSendsAssignmentRequestWithExistingIdentityAndProtocolContract(t *testing.T) {
	endpoint, captured := startServer(t, reply{status: http.StatusOK, body: enabledResponse()})
	client := newClient(t, endpoint+"/custom/base/", "existing-token")

	outcome, err := client.Request(context.Background())
	if err != nil || outcome.Assignment == nil {
		t.Fatalf("outcome = %+v, err = %v", outcome, err)
	}
	request := captured()
	if request.method != "POST" || request.path != "/custom/base/api/v1/sentinel/control/assignment" || request.authorization != "Bearer existing-token" {
		t.Fatalf("request = %+v", request)
	}
	if request.body["sentinel_version"] != "1.0.1" || request.body["protocol_min"] != 1.0 ||
		request.body["protocol_max"] != 1.0 || request.body["trust_bundle_version"] != 1.0 {
		t.Fatalf("body = %v", request.body)
	}
	var capabilities []string
	for _, c := range request.body["capabilities"].([]any) {
		capabilities = append(capabilities, c.(string))
	}
	want := strings.Fields(`system.ping.v1 system.info.v1 container.list.v1 workload.deploy.v1 workload.resources.v1
		workload.lifecycle.v1 workload.healthcheck.v1 workload.secrets.v1 workload.secrets.owner.v1 workload.rolling_deploy.v1 workload.instances.v1
		logs.read.v1 container.logs.v1 trust.bundle.update.v1 workload.reconcile.v1 network.cluster.leave.v1
		network.wireguard.key.ensure.v1 network.wireguard.inspect.v1 network.wireguard.reconcile.v1 network.firewall.inspect.v1
		network.firewall.reconcile.v1 discovery.corrosion.inspect.v1 discovery.corrosion.reconcile.v1 ingress.reconcile.v1
		ingress.tls.v1 ingress.tls_rotation.v1 ingress.routes.v2 ingress.route_options.v1 ingress.sticky_sessions.v1 ingress.maintenance.v1 ingress.certificate.import.v1 ingress.trusted_forwards.v1 network.firewall.published_ports.v1
		network.firewall.ingress_process.v1 network.firewall.outbound.v1
		network.published_ports.local.v1 image.build.v1 image.build.private_git.v1 image.load.v1 image.serve.v1 image.fetch.v1
		image.build.external_push.v1 image.build.external_image.v1 image.build.variables.v1 image.build.inline_dockerfile.v1
		image.build.target.v1 image.build.static.v1 image.build.untrusted_source.v1 image.build.concurrent.v1
		image.build.git_options.v1 image.build.git_https_username.v1 workload.registry_auth.v1 builder.reconcile.v1
		image.prune.v1 volume.mounts.v1 volume.delete.v1 volume.serve.v1 volume.receive.v1 volume.transfer.v1 volume.verify.v1
		workload.stop_timeout.v1 volume.backup.v1 volume.restore.v1 volume.import.v1 database.dump.v1 database.restore.v1 database.import.v1 database.import.host_file.v1
		workload.dns_search.v1 workload.files.v1 network.firewall.stack_rules.v1 discovery.names.underscore.v1
		workload.healthcheck.exec.v1 workload.container_socket.v1 workload.user.v1 workload.runtime_options.v1
		workload.runtime_options.v2 workload.gpu.v1 workload.exec.v1 workload.terminal.v1`)
	if !slices.Equal(capabilities, want) {
		t.Fatalf("capabilities =\n%v\nwant\n%v", capabilities, want)
	}
}

func TestParsesEnabledAssignmentAndRedactsCredentials(t *testing.T) {
	endpoint, _ := startServer(t, reply{status: http.StatusOK, body: enabledResponse()})
	client := newClient(t, endpoint, "existing-token")

	outcome, err := client.Request(context.Background())
	if err != nil || outcome.Assignment == nil {
		t.Fatalf("outcome = %+v, err = %v", outcome, err)
	}
	a := outcome.Assignment
	if a.ServerID != "server-uuid" || a.FluxURL.String() != "https://agent.coolify.example.com/" ||
		a.Credential != "secret-flux-credential" || a.ProtocolMin != 1 || a.ProtocolMax != 1 ||
		a.HeartbeatInterval != 30*time.Second {
		t.Fatalf("assignment = %+v", *a)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(verb, a), "secret-flux-credential") {
			t.Errorf("%s leaks the credential", verb)
		}
		if strings.Contains(fmt.Sprintf(verb, client), "existing-token") {
			t.Errorf("%s leaks the token", verb)
		}
	}
}

func TestParsesDisabledAssignment(t *testing.T) {
	endpoint, _ := startServer(t, reply{status: http.StatusOK, body: map[string]any{"enabled": false, "retry_after_seconds": 3600}})
	outcome, err := newClient(t, endpoint, "token").Request(context.Background())
	if err != nil || outcome.Assignment != nil || outcome.RetryAfter != time.Hour {
		t.Fatalf("outcome = %+v, err = %v", outcome, err)
	}
}

func requireKind(t *testing.T, err error, kind AssignmentErrorKind, context string) {
	t.Helper()
	var assignmentErr *AssignmentError
	if !errors.As(err, &assignmentErr) || assignmentErr.Kind != kind {
		t.Errorf("%s: err = %v, want kind %d", context, err, kind)
	}
}

func TestRejectsInvalidEnabledAssignments(t *testing.T) {
	for _, c := range []struct {
		name, field string
		value       any
	}{
		{"empty server", "server_id", ""},
		{"empty credential", "credential", ""},
		{"invalid flux URL", "flux_url", "file:///tmp/flux"},
		{"invalid expiry", "credential_expires_at", "tomorrow"},
		{"zero protocol", "protocol_min", 0},
		{"inverted protocol", "protocol_min", 2},
		{"short heartbeat", "heartbeat_interval_seconds", 9},
		{"long heartbeat", "heartbeat_interval_seconds", 121},
		{"missing trust bundle version", "trust_bundle_version", nil},
		{"zero trust bundle version", "trust_bundle_version", 0},
	} {
		body := enabledResponse()
		body[c.field] = c.value
		endpoint, _ := startServer(t, reply{status: http.StatusOK, body: body})
		_, err := newClient(t, endpoint, "token").Request(context.Background())
		requireKind(t, err, InvalidResponse, c.name)
	}
}

func TestRejectsInvalidDisabledAssignment(t *testing.T) {
	endpoint, _ := startServer(t, reply{status: http.StatusOK, body: map[string]any{"enabled": false, "retry_after_seconds": 0}})
	_, err := newClient(t, endpoint, "token").Request(context.Background())
	requireKind(t, err, InvalidResponse, "zero retry")
}

func TestRejectsAssignmentResponseLargerThan64Kib(t *testing.T) {
	endpoint, _ := startServer(t, reply{status: http.StatusOK, body: map[string]any{
		"enabled": false, "retry_after_seconds": 60, "padding": strings.Repeat("x", 65*1024),
	}})
	_, err := newClient(t, endpoint, "token").Request(context.Background())
	requireKind(t, err, InvalidResponse, "65 KiB")
}

func TestMapsResponseStatusesToStableErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		kind   AssignmentErrorKind
	}{
		{http.StatusUnauthorized, Authentication},
		{http.StatusForbidden, Authentication},
		{http.StatusNotFound, Unsupported},
		{http.StatusConflict, Incompatible},
		{http.StatusInternalServerError, Temporary},
	} {
		endpoint, _ := startServer(t, reply{status: c.status, body: map[string]any{"secret": "must-not-leak"}})
		_, err := newClient(t, endpoint, "token").Request(context.Background())
		requireKind(t, err, c.kind, http.StatusText(c.status))
		if err != nil && strings.Contains(err.Error(), "must-not-leak") {
			t.Errorf("%d leaks the body", c.status)
		}
	}
}

func TestParsesRateLimitRetryAfterSeconds(t *testing.T) {
	endpoint, _ := startServer(t, reply{status: http.StatusTooManyRequests, body: map[string]any{}, retryAfter: "75"})
	_, err := newClient(t, endpoint, "token").Request(context.Background())
	var assignmentErr *AssignmentError
	if !errors.As(err, &assignmentErr) || assignmentErr.Kind != RateLimited || assignmentErr.RetryAfter == nil || *assignmentErr.RetryAfter != 75*time.Second {
		t.Fatalf("err = %#v", err)
	}
}

func TestMapsNetworkFailureToTemporaryWithoutExposingToken(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + listener.Addr().String()
	listener.Close()

	_, err = newClient(t, endpoint, "very-secret-token").Request(context.Background())
	requireKind(t, err, Temporary, "closed port")
	if err != nil && strings.Contains(err.Error(), "very-secret-token") {
		t.Fatal("the error leaks the token")
	}
}

func TestRejectsInvalidClientConfigurationWithoutExposingToken(t *testing.T) {
	for _, endpoint := range []string{
		"file:///tmp/coolify",
		"https://user:password@example.com",
		"https://example.com?query=1",
		"https://example.com#fragment",
	} {
		_, err := NewAssignmentClient(endpoint, "very-secret-token", "1.0.1", testControlTLS(), nil)
		requireKind(t, err, InvalidConfiguration, endpoint)
		if err != nil && strings.Contains(err.Error(), "very-secret-token") {
			t.Errorf("%s leaks the token", endpoint)
		}
	}
}

func TestDecodesAssignmentResponsesLikeSerde(t *testing.T) {
	for body, valid := range map[string]bool{
		`{"enabled":false,"retry_after_seconds":5}`:                        true,
		`{"enabled":false,"retry_after_seconds":5,"extra":[1,{"a":null}]}`: true,
		`{"ENABLED":false,"retry_after_seconds":5}`:                        false,
		`{"enabled":false,"enabled":false,"retry_after_seconds":5}`:        false,
		`{"enabled":null,"retry_after_seconds":5}`:                         false,
		`{"enabled":false,"retry_after_seconds":5.0}`:                      false,
		`{"enabled":false,"retry_after_seconds":5} x`:                      false,
		`[]`: false,
	} {
		if _, err := decodeAssignmentResponse([]byte(body)); (err == nil) != valid {
			t.Errorf("%s: err = %v", body, err)
		}
	}
}
