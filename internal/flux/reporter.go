package flux

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/serdejson"
)

// Attempts to deliver a `connected` event, with a backoff of 1 s and 2 s.
const connectedAttempts = 3

// EventReporter posts connection events to Coolify.
type EventReporter struct {
	client   *http.Client
	endpoint *string
	token    *string
}

// NewEventReporter reports to endpoint with token. A nil endpoint or token
// turns reporting off; an empty one is used, and fails, like the Rust Flux.
func NewEventReporter(endpoint, token *string) *EventReporter {
	return &EventReporter{
		client:   &http.Client{Timeout: 5 * time.Second},
		endpoint: endpoint,
		token:    token,
	}
}

// ConnectedEvent describes a new connection.
type ConnectedEvent struct {
	ServerID           string
	ConnectionID       string
	SentinelVersion    string
	ProtocolVersion    uint32
	TrustBundleVersion uint64
	Transport          string
	Capabilities       []string
}

// WorkloadSetState is the generation and the hash of the desired set of a
// Sentinel with `workload.reconcile.v1`.
type WorkloadSetState struct {
	Generation uint64
	SetHash    string
}

type event struct {
	Event              string               `json:"event"`
	ServerID           string               `json:"server_id"`
	ConnectionID       string               `json:"connection_id"`
	SentinelVersion    *string              `json:"sentinel_version,omitempty"`
	ProtocolVersion    *uint32              `json:"protocol_version,omitempty"`
	ObservedAtUnixMs   *int64               `json:"observed_at_unix_ms,omitempty"`
	TrustBundleVersion *uint64              `json:"trust_bundle_version,omitempty"`
	Transport          *string              `json:"transport,omitempty"`
	EventID            *string              `json:"event_id,omitempty"`
	Capabilities       *[]string            `json:"capabilities,omitempty"`
	WorkloadGeneration *uint64              `json:"workload_generation,omitempty"`
	WorkloadSetHash    *string              `json:"workload_set_hash,omitempty"`
	Workload           *workloadStatusEvent `json:"workload,omitempty"`
}

func (e *event) setWorkloadSet(state *WorkloadSetState) {
	if state != nil {
		e.WorkloadGeneration = &state.Generation
		e.WorkloadSetHash = &state.SetHash
	}
}

// workloadStatusEvent is a WorkloadStatus of Sentinel for Coolify.
type workloadStatusEvent struct {
	WorkloadID    string `json:"workload_id"`
	RevisionID    string `json:"revision_id"`
	OperationID   string `json:"operation_id"`
	Status        string `json:"status"`
	Reason        string `json:"reason"`
	Generation    uint64 `json:"generation"`
	ContainerName string `json:"container_name"`
	RuntimeID     string `json:"runtime_id"`
	Autonomous    bool   `json:"autonomous"`
}

func workloadStatusName(status v1.WorkloadStatusValue) string {
	switch status {
	case v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_PROGRESSING:
		return "progressing"
	case v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_HEALTHY:
		return "healthy"
	case v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_FAILED:
		return "failed"
	case v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_STOPPED:
		return "stopped"
	case v1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_REMOVED:
		return "removed"
	}
	return "unknown"
}

func (r *EventReporter) configured() bool {
	return r.endpoint != nil && r.token != nil
}

// Connected reports a new connection. Coolify sees the connection only
// through this event, so a lost one is sent again. The stream waits, which
// keeps it ahead of the heartbeats and the `disconnected` event of this
// connection.
func (r *EventReporter) Connected(connection ConnectedEvent, workloadSet *WorkloadSetState) {
	capabilities := nonNil(connection.Capabilities)
	payload := event{
		Event:              "connected",
		ServerID:           connection.ServerID,
		ConnectionID:       connection.ConnectionID,
		SentinelVersion:    &connection.SentinelVersion,
		ProtocolVersion:    &connection.ProtocolVersion,
		TrustBundleVersion: &connection.TrustBundleVersion,
		Transport:          &connection.Transport,
		Capabilities:       &capabilities,
	}
	payload.setWorkloadSet(workloadSet)
	delay := time.Second
	for attempt := 1; attempt <= connectedAttempts; attempt++ {
		if r.send(&payload) || attempt == connectedAttempts || !r.configured() {
			return
		}
		time.Sleep(delay)
		delay *= 2
	}
}

func (r *EventReporter) Heartbeat(serverID, connectionID string, observedAtUnixMs int64, workloadSet *WorkloadSetState) {
	payload := event{
		Event:            "heartbeat",
		ServerID:         serverID,
		ConnectionID:     connectionID,
		ObservedAtUnixMs: &observedAtUnixMs,
	}
	payload.setWorkloadSet(workloadSet)
	r.send(&payload)
}

func (r *EventReporter) Disconnected(serverID, connectionID string) {
	r.send(&event{Event: "disconnected", ServerID: serverID, ConnectionID: connectionID})
}

func (r *EventReporter) RuntimeChanged(serverID, connectionID, eventID string, observedAtUnixMs int64) {
	r.send(&event{
		Event:            "runtime_changed",
		ServerID:         serverID,
		ConnectionID:     connectionID,
		ObservedAtUnixMs: &observedAtUnixMs,
		EventID:          &eventID,
	})
}

// WorkloadStatus reports a workload status. It returns true when Coolify
// stored it, so Flux can acknowledge it to Sentinel; Sentinel sends it again
// otherwise.
func (r *EventReporter) WorkloadStatus(serverID, connectionID string, status *v1.WorkloadStatus) bool {
	return r.send(workloadStatusEventFor(serverID, connectionID, status))
}

func workloadStatusEventFor(serverID, connectionID string, status *v1.WorkloadStatus) *event {
	return &event{
		Event:            "workload_status",
		ServerID:         serverID,
		ConnectionID:     connectionID,
		ObservedAtUnixMs: &status.ObservedAtUnixMs,
		EventID:          &status.EventId,
		Workload: &workloadStatusEvent{
			WorkloadID:    status.WorkloadId,
			RevisionID:    status.RevisionId,
			OperationID:   status.OperationId,
			Status:        workloadStatusName(status.Status),
			Reason:        status.Reason,
			Generation:    status.Generation,
			ContainerName: status.ContainerName,
			RuntimeID:     status.RuntimeId,
			Autonomous:    status.Autonomous,
		},
	}
}

func (r *EventReporter) send(payload *event) bool {
	if !r.configured() {
		return false
	}
	if err := r.post(payload); err != nil {
		slog.Warn("Flux could not report connection event", "error", err)
		return false
	}
	return true
}

func (r *EventReporter) post(payload *event) error {
	body, err := serdejson.Marshal(payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, *r.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+*r.token)
	response, err := r.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("HTTP status %s for url (%s)", response.Status, *r.endpoint)
	}
	return nil
}
