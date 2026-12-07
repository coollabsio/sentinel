package flux

import (
	"testing"

	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/serdejson"
)

func eventJSON(t *testing.T, payload *event) string {
	t.Helper()
	body, err := serdejson.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestSerializesWorkloadStatusEventsForLaravel(t *testing.T) {
	status := &v1.WorkloadStatus{
		EventId:          "status-1",
		WorkloadId:       "workload-1",
		RevisionId:       "revision-1",
		OperationId:      "operation-1",
		Status:           v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_FAILED,
		Reason:           "The health check failed.",
		Generation:       7,
		ObservedAtUnixMs: 1_700_000_000_000,
		ContainerName:    "coolify-app",
		RuntimeId:        "abc",
	}
	got := eventJSON(t, workloadStatusEventFor("node-1", "connection-1", status))
	want := `{"event":"workload_status","server_id":"node-1","connection_id":"connection-1","observed_at_unix_ms":1700000000000,"event_id":"status-1","workload":{"workload_id":"workload-1","revision_id":"revision-1","operation_id":"operation-1","status":"failed","reason":"The health check failed.","generation":7,"container_name":"coolify-app","runtime_id":"abc","autonomous":false}}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSerializesRuntimeChangeEventsForLaravel(t *testing.T) {
	observedAt, eventID := int64(1_700_000_000_000), "runtime-1"
	got := eventJSON(t, &event{
		Event: "runtime_changed", ServerID: "node-1", ConnectionID: "connection-1",
		ObservedAtUnixMs: &observedAt, EventID: &eventID,
	})
	want := `{"event":"runtime_changed","server_id":"node-1","connection_id":"connection-1","observed_at_unix_ms":1700000000000,"event_id":"runtime-1"}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSerializesNegotiatedCapabilitiesForLaravel(t *testing.T) {
	version, protocolVersion, bundle, transport := "main", uint32(1), uint64(1), "tls"
	for _, test := range []struct {
		capabilities []string
		json         string
	}{
		{[]string{"container.list.v1", "workload.deploy.v1"}, `["container.list.v1","workload.deploy.v1"]`},
		{nonNil[string](nil), `[]`},
	} {
		got := eventJSON(t, &event{
			Event: "connected", ServerID: "node-1", ConnectionID: "connection-1",
			SentinelVersion: &version, ProtocolVersion: &protocolVersion, TrustBundleVersion: &bundle,
			Transport: &transport, Capabilities: &test.capabilities,
		})
		want := `{"event":"connected","server_id":"node-1","connection_id":"connection-1","sentinel_version":"main","protocol_version":1,"trust_bundle_version":1,"transport":"tls","capabilities":` + test.json + `}`
		if got != want {
			t.Fatalf("got  %s\nwant %s", got, want)
		}
	}
}
