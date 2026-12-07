package flux

import (
	"net/http"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestLogsReadRouteReturnsSentinelLogEvents(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityLogsRead)
	responses := api.postAsync("/v1/commands/logs.read", object{"server_id": "server-1", "source": "discovery_dns", "limit": 50})

	command := receiveCommand(t, outbound, responses)
	if command.CommandType != protocol.CapabilityLogsRead ||
		!proto.Equal(command.GetLogsRead(), &v1.LogsReadRequest{Source: v1.LogSource_LOG_SOURCE_DISCOVERY_DNS, Limit: 50}) {
		t.Fatalf("unexpected command %v", command)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_LogsRead{LogsRead: &v1.LogsReadResult{
		Source: v1.LogSource_LOG_SOURCE_DISCOVERY_DNS,
		Events: []*v1.LogEvent{{
			TimestampUnixMs: 1_700_000_000_000,
			Level:           "warn",
			Component:       "coolify-discovery-dns",
			Message:         "query failed",
			Fields:          map[string]string{"_PID": "42"},
		}},
		Truncated: true,
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{
		"command_id": "`+command.CommandId+`",
		"observed_at_unix_ms": 1700000000500,
		"source": "discovery_dns",
		"truncated": true,
		"events": [{
			"timestamp_unix_ms": 1700000000000,
			"level": "warn",
			"component": "coolify-discovery-dns",
			"message": "query failed",
			"fields": {"_PID": "42"}
		}]
	}`)
}

func TestLogsReadRouteValidatesTheRequestAndCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-1", "connection-1", protocol.CapabilitySystemPing)
	valid := func(serverID string) object { return object{"server_id": serverID, "source": "sentinel", "limit": 10} }
	api.assertStatuses("/v1/commands/logs.read", []statusCase{
		{"wrong", valid("server-1"), http.StatusUnauthorized},
		{internalSecret, object{"server_id": "server-1", "source": "sentinel", "limit": 0}, http.StatusUnprocessableEntity},
		{internalSecret, object{"server_id": "server-1", "source": "sentinel", "limit": 501}, http.StatusUnprocessableEntity},
		{internalSecret, object{"server_id": "server-1", "source": "syslog", "limit": 10}, http.StatusUnprocessableEntity},
		{internalSecret, valid("offline"), http.StatusNotFound},
		{internalSecret, valid("server-1"), http.StatusConflict},
	})
}
