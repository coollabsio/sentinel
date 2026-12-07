package flux

import (
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const testBundle = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"

func TestTrustBundleUpdateRouteForwardsTheBundleAndReturnsTheInstalledVersion(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityTrustBundleUpdate)
	responses := api.postAsync("/v1/commands/trust.bundle.update", object{
		"server_id": "server-1", "command_id": "trust-bundle-3", "version": 3, "bundle_pem": testBundle,
	})

	command := receiveCommand(t, outbound, responses)
	if command.CommandId != "trust-bundle-3" || command.CommandType != protocol.CapabilityTrustBundleUpdate ||
		!proto.Equal(command.GetTrustBundleUpdate(), &v1.TrustBundleUpdateRequest{Version: 3, BundlePem: testBundle}) {
		t.Fatalf("unexpected command %v", command)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_TrustBundleUpdate{TrustBundleUpdate: &v1.TrustBundleUpdateResult{InstalledVersion: 3, Changed: true}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{"command_id":"trust-bundle-3","observed_at_unix_ms":1700000000500,"installed_version":3,"changed":true}`)
}

func TestTrustBundleUpdateRouteValidatesTheRequestAndCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-1", "connection-1", protocol.CapabilitySystemPing)
	body := func(serverID, commandID string, version uint64, bundle string) object {
		return object{"server_id": serverID, "command_id": commandID, "version": version, "bundle_pem": bundle}
	}
	api.assertStatuses("/v1/commands/trust.bundle.update", []statusCase{
		{"wrong", body("server-1", "trust-1", 2, testBundle), http.StatusUnauthorized},
		{"wrong", body("server-1", "trust-1", 0, testBundle), http.StatusUnauthorized},
		{internalSecret, body("server-1", "trust-1", 0, testBundle), http.StatusUnprocessableEntity},
		{internalSecret, body("server-1", "trust-1", 2, " "), http.StatusUnprocessableEntity},
		{internalSecret, body("server-1", "trust-1", 2, strings.Repeat("A", 64*1024+1)), http.StatusUnprocessableEntity},
		{internalSecret, body("server-1", "bad id!", 2, testBundle), http.StatusUnprocessableEntity},
		{internalSecret, body("offline", "trust-1", 2, testBundle), http.StatusNotFound},
		{internalSecret, body("server-1", "trust-1", 2, testBundle), http.StatusConflict},
	})
}

const containerLogsPath = "/v1/commands/container.logs"

func TestContainerLogsRouteReturnsTheContainerOutput(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityContainerLogs)
	responses := api.postAsync(containerLogsPath, object{
		"server_id": "server-1", "command_id": "container-logs-1", "name": "coolify-app",
		"lines": 200, "since_unix_seconds": 1_700_000_000,
	})

	command := receiveCommand(t, outbound, responses)
	since := int64(1_700_000_000)
	if command.CommandId != "container-logs-1" || command.CommandType != protocol.CapabilityContainerLogs || command.PayloadVersion != 1 ||
		!proto.Equal(command.GetContainerLogs(), &v1.ContainerLogsRequest{Name: "coolify-app", Lines: 200, SinceUnixSeconds: &since}) {
		t.Fatalf("unexpected command %v", command)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_ContainerLogs{ContainerLogs: &v1.ContainerLogsResult{
		Name: "coolify-app", Logs: "2026-10-06T10:00:00.000000001Z ready\n", Truncated: true,
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{
		"command_id": "container-logs-1", "observed_at_unix_ms": 1700000000500, "name": "coolify-app",
		"logs": "2026-10-06T10:00:00.000000001Z ready\n", "truncated": true
	}`)
}

func TestContainerLogsRouteOmitsSinceAndReportsSentinelErrors(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityContainerLogs)
	responses := api.postAsync(containerLogsPath, object{
		"server_id": "server-1", "command_id": "container-logs-2", "name": "unmanaged", "lines": 10,
	})

	request := receiveCommand(t, outbound, responses).GetContainerLogs()
	if request.SinceUnixSeconds != nil || request.Lines != 10 {
		t.Fatalf("unexpected request %v", request)
	}
	api.registry.Complete("server-1", &v1.CommandResult{
		EventId: "container-logs-2:result", CommandId: "container-logs-2",
		Status: v1.CommandStatus_COMMAND_STATUS_FAILED, ObservedAtUnixMs: 1,
		Payload: &v1.CommandResult_Error{Error: &v1.CommandError{
			Code: "container_logs_failed", Message: "The container is not managed by Coolify.",
		}},
	})

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusBadGateway)
	if string(response.body) != "The container is not managed by Coolify." {
		t.Fatalf("unexpected body %q", response.body)
	}
}

func TestContainerLogsRouteValidatesAuthTheRequestAndTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-1", "connection-1", protocol.CapabilitySystemPing)
	with := func(field string, value any) object {
		body := object{"server_id": "server-1", "command_id": "container-logs-1", "name": "coolify-app", "lines": 100}
		if field != "" {
			body[field] = value
		}
		return body
	}
	api.assertStatuses(containerLogsPath, []statusCase{
		{"wrong", with("", nil), http.StatusUnauthorized},
		{internalSecret, with("name", ""), http.StatusUnprocessableEntity},
		{internalSecret, with("name", ".hidden"), http.StatusUnprocessableEntity},
		{internalSecret, with("name", "a;rm -rf /"), http.StatusUnprocessableEntity},
		{internalSecret, with("name", strings.Repeat("a", 129)), http.StatusUnprocessableEntity},
		{internalSecret, with("lines", 0), http.StatusUnprocessableEntity},
		{internalSecret, with("lines", 10_001), http.StatusUnprocessableEntity},
		{internalSecret, with("since_unix_seconds", 0), http.StatusUnprocessableEntity},
		{internalSecret, with("since_unix_seconds", -5), http.StatusUnprocessableEntity},
		{internalSecret, with("command_id", "bad id!"), http.StatusUnprocessableEntity},
		{internalSecret, with("server_id", "offline"), http.StatusNotFound},
		{internalSecret, with("", nil), http.StatusConflict},
	})
}

func TestSystemInfoRouteReturnsTheGpuInventory(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilitySystemInfo)
	responses := api.postAsync("/v1/commands/system.info", object{"server_id": "server-1"})

	command := receiveCommand(t, outbound, responses)
	runtimeEvents := "unavailable"
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_SystemInfo{SystemInfo: &v1.SystemInfoResult{
		SentinelVersion: "1.0.0",
		GpuCdiDevices:   []string{"nvidia.com/gpu=0", "nvidia.com/gpu=all"},
		GpuCdiCheck:     "Found 1 NVIDIA GPU device (2 CDI names) in /etc/cdi/nvidia.yaml.",
		RuntimeEvents:   &runtimeEvents,
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	// The bytes of serde_json with the Rust field order.
	want := `{"command_id":"` + command.CommandId + `","observed_at_unix_ms":1700000000500,"hostname":null,"operating_system":null,"operating_system_version":null,"kernel_version":null,"architecture":null,"cpu_count":null,"memory_bytes":null,"disk_total_bytes":null,"disk_available_bytes":null,"sentinel_version":"1.0.0","boot_id":null,"uptime_seconds":null,"container_runtime":null,"container_runtime_version":null,"cpu_usage_percent":null,"memory_used_bytes":null,"memory_available_bytes":null,"load_average_one":null,"load_average_five":null,"load_average_fifteen":null,"ingress_certificates":[],"ingress_tls_key_id":"","gpu_cdi_devices":["nvidia.com/gpu=0","nvidia.com/gpu=all"],"gpu_cdi_check":"Found 1 NVIDIA GPU device (2 CDI names) in /etc/cdi/nvidia.yaml.","runtime_events":"unavailable"}`
	if string(response.body) != want {
		t.Fatalf("got  %s\nwant %s", response.body, want)
	}
}
