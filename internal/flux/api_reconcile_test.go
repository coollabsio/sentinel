package flux

import (
	"net/http"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestWorkloadReconcileRouteSendsTheSetChangeAndReturnsTheState(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityWorkloadReconcile)
	api.connect("server-old", "connection-2", protocol.CapabilitySystemPing)
	hash := strings.Repeat("a", 64)
	body := func(serverID, commandID, desiredState string) object {
		return object{
			"server_id": serverID, "command_id": commandID, "generation": 4, "set_hash": hash,
			"puts": []object{{
				"workload_id": "workload-1", "revision_id": "revision-2", "configuration_hash": "config",
				"desired_state": desiredState, "network_revision": 9, "replaces": "coolify-workload-1",
				"operation_id": "operation-1", "entry_hash": "entry",
				"deploy": object{
					"name": "coolify-workload-1-b", "image": "nginx:alpine", "restart_policy": "unless-stopped",
					"environment": object{"B": "2", "A": "1"},
					"secrets":     object{"token": "secret-value"},
				},
			}},
			"removes": []string{"workload-old"},
		}
	}
	api.assertStatuses("/v1/commands/workload.reconcile", []statusCase{
		{internalSecret, body("server-old", "reconcile-1", "running"), http.StatusConflict},
		{internalSecret, body("server-1", "reconcile-2", "removed"), http.StatusUnprocessableEntity},
	})
	responses := api.postAsync("/v1/commands/workload.reconcile", body("server-1", "reconcile-3", "running"))

	command := receiveCommand(t, outbound, responses)
	change := command.GetWorkloadReconcile()
	if command.CommandType != protocol.CapabilityWorkloadReconcile || change.GetGeneration() != 4 || change.GetFull() {
		t.Fatalf("unexpected command %v", protocol.Redact(command))
	}
	assertStrings(t, change.Removes, "workload-old")
	entry := change.Puts[0]
	deploy := entry.GetDeploy()
	if entry.DesiredState != v1.WorkloadDesiredState_WORKLOAD_DESIRED_STATE_RUNNING || entry.NetworkRevision != 9 ||
		entry.Replaces != "coolify-workload-1" || deploy.GetName() != "coolify-workload-1-b" ||
		deploy.Environment[0].Key != "A" || deploy.Secrets[0].Value != "secret-value" {
		t.Fatalf("unexpected entry %v", entry)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_WorkloadReconcile{WorkloadReconcile: &v1.WorkloadReconcileResult{
		Generation: 4, SetHash: hash, Accepted: true,
		Statuses: []*v1.WorkloadStatus{{
			WorkloadId: "workload-1", RevisionId: "revision-2", Status: v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_PROGRESSING,
		}},
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	if jsonField(t, response.body, "accepted") != true || jsonField(t, response.body, "generation") != float64(4) ||
		jsonField(t, response.body, "statuses", 0, "status") != "progressing" {
		t.Fatalf("unexpected body %s", response.body)
	}
}
