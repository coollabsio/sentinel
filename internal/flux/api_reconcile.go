package flux

// The desired set of the workloads of one Node (decision 0026 of Coolify).
// Flux only maps the JSON from Coolify and stores nothing. Sentinel
// validates each deploy when it converges.

import (
	"context"
	"net/http"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	// A full set of a Node with many workloads stays below the gRPC message
	// limit of 16 MiB.
	reconcileBodyLimit = 15 * 1024 * 1024
	maxSetEntries      = 1_000
)

type workloadReconcileRequest struct {
	ServerID   string            `json:"server_id"`
	CommandID  string            `json:"command_id"`
	Generation uint64            `json:"generation"`
	SetHash    string            `json:"set_hash"`
	Full       bool              `json:"full,default"`
	Puts       []setEntryRequest `json:"puts,default"`
	Removes    []string          `json:"removes,default"`
	Releases   []string          `json:"releases,default"`
}

type setEntryRequest struct {
	WorkloadID          string                 `json:"workload_id"`
	RevisionID          string                 `json:"revision_id"`
	ConfigurationHash   string                 `json:"configuration_hash,default"`
	DesiredState        string                 `json:"desired_state"`
	NetworkRevision     uint64                 `json:"network_revision,default"`
	Deploy              workloadDeploySpec     `json:"deploy"`
	Replaces            string                 `json:"replaces,default"`
	OperationID         string                 `json:"operation_id,default"`
	StopTimeoutSeconds  *uint32                `json:"stop_timeout_seconds"`
	EntryHash           string                 `json:"entry_hash"`
	Redeploy            bool                   `json:"redeploy,default"`
	PublishedPorts      []publishedPortRequest `json:"published_ports,default"`
	ReplacesContainerIP string                 `json:"replaces_container_ip,default"`
}

type publishedPortRequest struct {
	Protocol      string   `json:"protocol"`
	HostPort      uint32   `json:"host_port"`
	ContainerPort uint32   `json:"container_port"`
	SourceCIDRs   []string `json:"source_cidrs,default"`
}

func validSetID(value string) bool {
	return len(value) <= 64 && validCommandID(value)
}

var desiredStates = map[string]v1.WorkloadDesiredState{
	"running": v1.WorkloadDesiredState_WORKLOAD_DESIRED_STATE_RUNNING,
	"stopped": v1.WorkloadDesiredState_WORKLOAD_DESIRED_STATE_STOPPED,
}

// workloadReconcile stores a change of the desired set on one Node. A
// Sentinel without `workload.reconcile.v1` gets 409.
func workloadReconcile(ctx context.Context, a *internalAPI, header http.Header, request *workloadReconcileRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if len(request.Puts)+len(request.Removes)+len(request.Releases) > maxSetEntries || len(request.SetHash) != 64 {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid workload set")
	}
	for _, id := range append(append([]string{}, request.Removes...), request.Releases...) {
		if !validSetID(id) {
			return nil, newAPIError(http.StatusUnprocessableEntity, "invalid workload set")
		}
	}
	var needed []string
	puts := make([]*v1.WorkloadSetEntry, 0, len(request.Puts))
	for index := range request.Puts {
		put := &request.Puts[index]
		desiredState, ok := desiredStates[put.DesiredState]
		if !ok {
			return nil, newAPIError(http.StatusUnprocessableEntity, "invalid desired state")
		}
		if !validSetID(put.WorkloadID) ||
			!validSetID(put.RevisionID) ||
			(put.OperationID != "" && !validSetID(put.OperationID)) ||
			put.EntryHash == "" ||
			len(put.EntryHash) > 128 ||
			len(put.ConfigurationHash) > 128 {
			return nil, newAPIError(http.StatusUnprocessableEntity, "invalid workload set entry")
		}
		deploy, deployNeeds, err := deployRequest(&put.Deploy)
		if err != nil {
			return nil, err
		}
		needed = append(needed, deployNeeds...)
		// An older Sentinel would ignore the ports, and the Node would not
		// translate them (decision 0037 of Coolify).
		if len(put.PublishedPorts) > 0 || put.ReplacesContainerIP != "" {
			needed = append(needed, protocol.CapabilityPublishedPortsLocal)
		}
		entry := &v1.WorkloadSetEntry{
			WorkloadId:          put.WorkloadID,
			RevisionId:          put.RevisionID,
			ConfigurationHash:   put.ConfigurationHash,
			DesiredState:        desiredState,
			NetworkRevision:     put.NetworkRevision,
			Deploy:              deploy,
			Replaces:            put.Replaces,
			OperationId:         put.OperationID,
			StopTimeoutSeconds:  put.StopTimeoutSeconds,
			EntryHash:           put.EntryHash,
			Redeploy:            put.Redeploy,
			ReplacesContainerIp: put.ReplacesContainerIP,
		}
		for _, port := range put.PublishedPorts {
			entry.PublishedPorts = append(entry.PublishedPorts, &v1.WorkloadPublishedPort{
				Protocol:      port.Protocol,
				HostPort:      port.HostPort,
				ContainerPort: port.ContainerPort,
				SourceCidrs:   port.SourceCIDRs,
			})
		}
		puts = append(puts, entry)
	}
	// An older Sentinel ignores unknown deploy fields, as for workload.deploy.
	if err := a.requireCapabilities(request.ServerID, needed); err != nil {
		return nil, err
	}
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityWorkloadReconcile,
		&v1.Command{Payload: &v1.Command_WorkloadReconcile{WorkloadReconcile: &v1.WorkloadReconcileRequest{
			Generation: request.Generation,
			SetHash:    request.SetHash,
			Full:       request.Full,
			Puts:       puts,
			Removes:    request.Removes,
			Releases:   request.Releases,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetWorkloadReconcile()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	statuses := make([]map[string]any, 0, len(value.Statuses))
	for _, status := range value.Statuses {
		statuses = append(statuses, map[string]any{
			"workload_id":         status.WorkloadId,
			"revision_id":         status.RevisionId,
			"operation_id":        status.OperationId,
			"status":              workloadStatusName(status.Status),
			"reason":              status.Reason,
			"generation":          status.Generation,
			"container_name":      status.ContainerName,
			"runtime_id":          status.RuntimeId,
			"observed_at_unix_ms": status.ObservedAtUnixMs,
		})
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"generation":          value.Generation,
		"set_hash":            value.SetHash,
		"accepted":            value.Accepted,
		"statuses":            statuses,
	}, nil
}
