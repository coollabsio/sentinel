package flux

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/serdejson"
)

const (
	// Sentinel stops reading container logs after 20 seconds.
	containerLogsTimeout = 30 * time.Second
	// Matches Sentinel's `container.logs.v1` limit.
	containerLogsMaxLines = 10_000
	// Matches Sentinel's limit. A CA certificate is about 1 KiB.
	maxTrustBundleBytes = 64 * 1024
)

var errInvalidServerID = newAPIError(http.StatusUnprocessableEntity, "invalid server ID")

type serverRevokeRequest struct {
	ServerID string `json:"server_id"`
}

// serverRevoke refuses the earlier credentials of a server and closes its
// connection (ConnectionRegistry.Revoke).
func serverRevoke(ctx context.Context, a *internalAPI, header http.Header, request *serverRevokeRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if !validServerID(request.ServerID) {
		return nil, errInvalidServerID
	}
	a.registry.Revoke(request.ServerID)
	slog.Info("the credentials of a server were revoked", "server_id", request.ServerID)
	return noContent{}, nil
}

type pingRequest struct {
	ServerID string `json:"server_id"`
}

type pingResponse struct {
	CommandID          string `json:"command_id"`
	Nonce              string `json:"nonce"`
	SentinelTimeUnixMs int64  `json:"sentinel_time_unix_ms"`
	SentinelVersion    string `json:"sentinel_version"`
	BootID             string `json:"boot_id"`
}

func ping(ctx context.Context, a *internalAPI, header http.Header, request *pingRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if !validServerID(request.ServerID) {
		return nil, errInvalidServerID
	}
	commandID := uuid.New().String()
	nonce := uuid.New().String()
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   commandID,
		CommandType: protocol.CapabilitySystemPing,
		Payload:     &v1.Command_SystemPing{SystemPing: &v1.SystemPingRequest{Nonce: nonce}},
	}, commandTimeout)
	if err != nil {
		return nil, err
	}
	pong := result.GetSystemPing()
	if pong == nil {
		return nil, errInvalidSentinelResponse
	}
	if pong.Nonce != nonce {
		return nil, newAPIError(http.StatusBadGateway, "invalid Sentinel nonce")
	}
	return pingResponse{
		CommandID:          commandID,
		Nonce:              nonce,
		SentinelTimeUnixMs: pong.SentinelTimeUnixMs,
		SentinelVersion:    pong.SentinelVersion,
		BootID:             pong.BootId,
	}, nil
}

type systemInfoRequest struct {
	ServerID string `json:"server_id"`
}

type systemInfoResponse struct {
	CommandID               string                             `json:"command_id"`
	ObservedAtUnixMs        int64                              `json:"observed_at_unix_ms"`
	Hostname                *string                            `json:"hostname"`
	OperatingSystem         *string                            `json:"operating_system"`
	OperatingSystemVersion  *string                            `json:"operating_system_version"`
	KernelVersion           *string                            `json:"kernel_version"`
	Architecture            *string                            `json:"architecture"`
	CPUCount                *uint32                            `json:"cpu_count"`
	MemoryBytes             *uint64                            `json:"memory_bytes"`
	DiskTotalBytes          *uint64                            `json:"disk_total_bytes"`
	DiskAvailableBytes      *uint64                            `json:"disk_available_bytes"`
	SentinelVersion         string                             `json:"sentinel_version"`
	BootID                  *string                            `json:"boot_id"`
	UptimeSeconds           *uint64                            `json:"uptime_seconds"`
	ContainerRuntime        *string                            `json:"container_runtime"`
	ContainerRuntimeVersion *string                            `json:"container_runtime_version"`
	CPUUsagePercent         *serdejson.Float64                 `json:"cpu_usage_percent"`
	MemoryUsedBytes         *uint64                            `json:"memory_used_bytes"`
	MemoryAvailableBytes    *uint64                            `json:"memory_available_bytes"`
	LoadAverageOne          *serdejson.Float64                 `json:"load_average_one"`
	LoadAverageFive         *serdejson.Float64                 `json:"load_average_five"`
	LoadAverageFifteen      *serdejson.Float64                 `json:"load_average_fifteen"`
	IngressCertificates     []ingressCertificateStatusResponse `json:"ingress_certificates"`
	IngressTLSKeyID         string                             `json:"ingress_tls_key_id"`
	GPUCDIDevices           []string                           `json:"gpu_cdi_devices"`
	GPUCDICheck             string                             `json:"gpu_cdi_check"`
	RuntimeEvents           *string                            `json:"runtime_events"`
}

type ingressCertificateStatusResponse struct {
	Host          string `json:"host"`
	Status        string `json:"status"`
	NotAfter      int64  `json:"not_after"`
	Error         string `json:"error"`
	NextAttemptAt int64  `json:"next_attempt_at"`
}

func systemInfo(ctx context.Context, a *internalAPI, header http.Header, request *systemInfoRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if !validServerID(request.ServerID) {
		return nil, errInvalidServerID
	}
	commandID := uuid.New().String()
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   commandID,
		CommandType: protocol.CapabilitySystemInfo,
		Payload:     &v1.Command_SystemInfo{SystemInfo: &v1.SystemInfoRequest{}},
	}, commandTimeout)
	if err != nil {
		return nil, err
	}
	info := result.GetSystemInfo()
	if info == nil {
		return nil, errInvalidSentinelResponse
	}
	certificates := make([]ingressCertificateStatusResponse, 0, len(info.IngressCertificates))
	for _, certificate := range info.IngressCertificates {
		certificates = append(certificates, ingressCertificateStatusResponse{
			Host:          certificate.Host,
			Status:        certificate.Status,
			NotAfter:      certificate.NotAfter,
			Error:         certificate.Error,
			NextAttemptAt: certificate.NextAttemptAt,
		})
	}
	return systemInfoResponse{
		CommandID:               commandID,
		ObservedAtUnixMs:        result.ObservedAtUnixMs,
		Hostname:                info.Hostname,
		OperatingSystem:         info.OperatingSystem,
		OperatingSystemVersion:  info.OperatingSystemVersion,
		KernelVersion:           info.KernelVersion,
		Architecture:            info.Architecture,
		CPUCount:                info.CpuCount,
		MemoryBytes:             info.MemoryBytes,
		DiskTotalBytes:          info.DiskTotalBytes,
		DiskAvailableBytes:      info.DiskAvailableBytes,
		SentinelVersion:         info.SentinelVersion,
		BootID:                  info.BootId,
		UptimeSeconds:           info.UptimeSeconds,
		ContainerRuntime:        info.ContainerRuntime,
		ContainerRuntimeVersion: info.ContainerRuntimeVersion,
		CPUUsagePercent:         optionalFloat(info.CpuUsagePercent),
		MemoryUsedBytes:         info.MemoryUsedBytes,
		MemoryAvailableBytes:    info.MemoryAvailableBytes,
		LoadAverageOne:          optionalFloat(info.LoadAverageOne),
		LoadAverageFive:         optionalFloat(info.LoadAverageFive),
		LoadAverageFifteen:      optionalFloat(info.LoadAverageFifteen),
		IngressCertificates:     certificates,
		IngressTLSKeyID:         info.IngressTlsKeyId,
		GPUCDIDevices:           nonNil(info.GpuCdiDevices),
		GPUCDICheck:             info.GpuCdiCheck,
		RuntimeEvents:           info.RuntimeEvents,
	}, nil
}

type containerListRequest struct {
	ServerID string `json:"server_id"`
}

type containerListResponse struct {
	CommandID        string              `json:"command_id"`
	ObservedAtUnixMs int64               `json:"observed_at_unix_ms"`
	Containers       []containerResponse `json:"containers"`
	Volumes          []volumeResponse    `json:"volumes"`
}

type containerResponse struct {
	RuntimeID       string                  `json:"runtime_id"`
	Name            string                  `json:"name"`
	Image           string                  `json:"image"`
	State           string                  `json:"state"`
	HealthStatus    *string                 `json:"health_status"`
	RestartCount    *uint32                 `json:"restart_count"`
	Ports           []containerPortResponse `json:"ports"`
	Labels          map[string]string       `json:"labels"`
	CreatedAtUnixMs *int64                  `json:"created_at_unix_ms"`
	StartedAtUnixMs *int64                  `json:"started_at_unix_ms"`
	ExitCode        *int32                  `json:"exit_code"`
}

type containerPortResponse struct {
	HostIP        *string `json:"host_ip"`
	HostPort      *uint32 `json:"host_port"`
	ContainerPort uint32  `json:"container_port"`
	Protocol      string  `json:"protocol"`
}

type volumeResponse struct {
	Name            string            `json:"name"`
	Labels          map[string]string `json:"labels"`
	CreatedAtUnixMs *int64            `json:"created_at_unix_ms"`
}

func containerList(ctx context.Context, a *internalAPI, header http.Header, request *containerListRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if !validServerID(request.ServerID) {
		return nil, errInvalidServerID
	}
	commandID := uuid.New().String()
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   commandID,
		CommandType: protocol.CapabilityContainerList,
		Payload:     &v1.Command_ContainerList{ContainerList: &v1.ContainerListRequest{}},
	}, commandTimeout)
	if err != nil {
		return nil, err
	}
	list := result.GetContainerList()
	if list == nil {
		return nil, errInvalidSentinelResponse
	}
	containers := make([]containerResponse, 0, len(list.Containers))
	for _, container := range list.Containers {
		ports := make([]containerPortResponse, 0, len(container.Ports))
		for _, port := range container.Ports {
			ports = append(ports, containerPortResponse{
				HostIP:        port.HostIp,
				HostPort:      port.HostPort,
				ContainerPort: port.ContainerPort,
				Protocol:      port.Protocol,
			})
		}
		containers = append(containers, containerResponse{
			RuntimeID:       container.RuntimeId,
			Name:            container.Name,
			Image:           container.Image,
			State:           container.State,
			HealthStatus:    container.HealthStatus,
			RestartCount:    container.RestartCount,
			Ports:           ports,
			Labels:          nonNilMap(container.Labels),
			CreatedAtUnixMs: container.CreatedAtUnixMs,
			StartedAtUnixMs: container.StartedAtUnixMs,
			ExitCode:        container.ExitCode,
		})
	}
	volumes := make([]volumeResponse, 0, len(list.Volumes))
	for _, volume := range list.Volumes {
		volumes = append(volumes, volumeResponse{
			Name:            volume.Name,
			Labels:          nonNilMap(volume.Labels),
			CreatedAtUnixMs: volume.CreatedAtUnixMs,
		})
	}
	return containerListResponse{
		CommandID:        commandID,
		ObservedAtUnixMs: result.ObservedAtUnixMs,
		Containers:       containers,
		Volumes:          volumes,
	}, nil
}

// logsReadSource is the `source` of logs.read.
type logsReadSource string

var logsReadSources = map[logsReadSource]v1.LogSource{
	"sentinel":      v1.LogSource_LOG_SOURCE_SENTINEL,
	"corrosion":     v1.LogSource_LOG_SOURCE_CORROSION,
	"discovery_dns": v1.LogSource_LOG_SOURCE_DISCOVERY_DNS,
}

func (logsReadSource) enumVariants() []string {
	return []string{"sentinel", "corrosion", "discovery_dns"}
}

type logsReadRequest struct {
	ServerID string         `json:"server_id"`
	Source   logsReadSource `json:"source"`
	Limit    uint32         `json:"limit"`
}

type logsReadResponse struct {
	CommandID        string             `json:"command_id"`
	ObservedAtUnixMs int64              `json:"observed_at_unix_ms"`
	Source           logsReadSource     `json:"source"`
	Truncated        bool               `json:"truncated"`
	Events           []logEventResponse `json:"events"`
}

type logEventResponse struct {
	TimestampUnixMs int64             `json:"timestamp_unix_ms"`
	Level           string            `json:"level"`
	Component       string            `json:"component"`
	Message         string            `json:"message"`
	Fields          map[string]string `json:"fields"`
}

func logsRead(ctx context.Context, a *internalAPI, header http.Header, request *logsReadRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if !validServerID(request.ServerID) {
		return nil, errInvalidServerID
	}
	if request.Limit < 1 || request.Limit > 500 {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid limit")
	}
	source := logsReadSources[request.Source]
	commandID := uuid.New().String()
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   commandID,
		CommandType: protocol.CapabilityLogsRead,
		Payload:     &v1.Command_LogsRead{LogsRead: &v1.LogsReadRequest{Source: source, Limit: request.Limit}},
	}, commandTimeout)
	if err != nil {
		return nil, err
	}
	logs := result.GetLogsRead()
	if logs == nil || logs.Source != source {
		return nil, errInvalidSentinelResponse
	}
	events := make([]logEventResponse, 0, len(logs.Events))
	for _, event := range logs.Events {
		events = append(events, logEventResponse{
			TimestampUnixMs: event.TimestampUnixMs,
			Level:           event.Level,
			Component:       event.Component,
			Message:         event.Message,
			Fields:          nonNilMap(event.Fields),
		})
	}
	return logsReadResponse{
		CommandID:        commandID,
		ObservedAtUnixMs: result.ObservedAtUnixMs,
		Source:           request.Source,
		Truncated:        logs.Truncated,
		Events:           events,
	}, nil
}

type containerLogsRequest struct {
	ServerID         string `json:"server_id"`
	CommandID        string `json:"command_id"`
	Name             string `json:"name"`
	Lines            uint32 `json:"lines"`
	SinceUnixSeconds *int64 `json:"since_unix_seconds"`
}

type containerLogsResponse struct {
	CommandID        string `json:"command_id"`
	ObservedAtUnixMs int64  `json:"observed_at_unix_ms"`
	Name             string `json:"name"`
	Logs             string `json:"logs"`
	Truncated        bool   `json:"truncated"`
}

// containerLogs reads the newest output of one Coolify-managed container.
// Sentinel checks the `coolify.managed` label; Flux validates the request
// shape. Like logs.read, the command is not journaled, so a repeated ID
// reads again.
func containerLogs(ctx context.Context, a *internalAPI, header http.Header, request *containerLogsRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if err := validCommandRequest(request.ServerID, request.CommandID); err != nil {
		return nil, err
	}
	if !protocol.ValidContainerName(request.Name) {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid container name")
	}
	if request.Lines < 1 || request.Lines > containerLogsMaxLines {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid lines")
	}
	if request.SinceUnixSeconds != nil && *request.SinceUnixSeconds <= 0 {
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid since")
	}
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   request.CommandID,
		CommandType: protocol.CapabilityContainerLogs,
		Payload: &v1.Command_ContainerLogs{ContainerLogs: &v1.ContainerLogsRequest{
			Name:             request.Name,
			Lines:            request.Lines,
			SinceUnixSeconds: request.SinceUnixSeconds,
		}},
	}, containerLogsTimeout)
	if err != nil {
		return nil, err
	}
	logs := result.GetContainerLogs()
	if logs == nil || logs.Name != request.Name {
		return nil, errInvalidSentinelResponse
	}
	return containerLogsResponse{
		CommandID:        request.CommandID,
		ObservedAtUnixMs: result.ObservedAtUnixMs,
		Name:             logs.Name,
		Logs:             logs.Logs,
		Truncated:        logs.Truncated,
	}, nil
}

type trustBundleUpdateRequest struct {
	ServerID  string `json:"server_id"`
	CommandID string `json:"command_id"`
	Version   uint64 `json:"version"`
	BundlePEM string `json:"bundle_pem"`
}

// trustBundleUpdate forwards a Flux CA trust bundle to Sentinel. The bundle
// holds public CA certificates only; Sentinel validates it before
// installing.
func trustBundleUpdate(ctx context.Context, a *internalAPI, header http.Header, request *trustBundleUpdateRequest) (any, error) {
	if request.Version == 0 || strings.TrimSpace(request.BundlePEM) == "" || len(request.BundlePEM) > maxTrustBundleBytes {
		if err := a.authorize(header); err != nil {
			return nil, err
		}
		return nil, newAPIError(http.StatusUnprocessableEntity, "invalid trust bundle")
	}
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityTrustBundleUpdate,
		&v1.Command{Payload: &v1.Command_TrustBundleUpdate{TrustBundleUpdate: &v1.TrustBundleUpdateRequest{
			Version:   request.Version,
			BundlePem: request.BundlePEM,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetTrustBundleUpdate()
	if value == nil || value.InstalledVersion != request.Version {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"installed_version":   value.InstalledVersion,
		"changed":             value.Changed,
	}, nil
}

type clusterLeaveRequest struct {
	ServerID      string   `json:"server_id"`
	CommandID     string   `json:"command_id"`
	Interface     string   `json:"interface"`
	OwnerNodeIP   string   `json:"owner_node_ip"`
	WorkloadCIDRs []string `json:"workload_cidrs,default"`
}

func clusterLeave(ctx context.Context, a *internalAPI, header http.Header, request *clusterLeaveRequest) (any, error) {
	result, err := a.dispatchNetwork(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityClusterLeave,
		&v1.Command{Payload: &v1.Command_ClusterLeave{ClusterLeave: &v1.ClusterLeaveRequest{
			Interface:     request.Interface,
			OwnerNodeIp:   request.OwnerNodeIP,
			WorkloadCidrs: request.WorkloadCIDRs,
		}}})
	if err != nil {
		return nil, err
	}
	value := result.GetClusterLeave()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"wireguard_removed":   value.WireguardRemoved,
		"firewall_removed":    value.FirewallRemoved,
		"discovery_removed":   value.DiscoveryRemoved,
		"resolver_reverted":   value.ResolverReverted,
	}, nil
}

// lifecycleAction is the `action` of workload.lifecycle.
type lifecycleAction string

var lifecycleActions = map[lifecycleAction]v1.WorkloadLifecycleAction{
	"start":   v1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_START,
	"stop":    v1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_STOP,
	"restart": v1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_RESTART,
	"remove":  v1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_REMOVE,
}

func (lifecycleAction) enumVariants() []string {
	return []string{"start", "stop", "restart", "remove"}
}

type workloadLifecycleRequest struct {
	ServerID           string          `json:"server_id"`
	CommandID          string          `json:"command_id"`
	Name               string          `json:"name"`
	Action             lifecycleAction `json:"action"`
	StopTimeoutSeconds *uint32         `json:"stop_timeout_seconds"`
}

type workloadLifecycleResponse struct {
	CommandID        string          `json:"command_id"`
	ObservedAtUnixMs int64           `json:"observed_at_unix_ms"`
	Name             string          `json:"name"`
	Action           lifecycleAction `json:"action"`
}

func workloadLifecycle(ctx context.Context, a *internalAPI, header http.Header, request *workloadLifecycleRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if err := validCommandRequest(request.ServerID, request.CommandID); err != nil {
		return nil, err
	}
	stopTimeout := uint32(0)
	if request.StopTimeoutSeconds != nil {
		stopTimeout = *request.StopTimeoutSeconds
		if stopTimeout < 1 || stopTimeout > 600 {
			return nil, newAPIError(http.StatusUnprocessableEntity, "invalid stop timeout")
		}
	}
	action := lifecycleActions[request.Action]
	// The command waits for the stop timeout, so the wait for its result grows with it.
	timeout := max(lifecycleTimeout, secondsDuration(uint64(stopTimeout)+60))
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   request.CommandID,
		CommandType: protocol.CapabilityWorkloadLifecycle,
		Payload: &v1.Command_WorkloadLifecycle{WorkloadLifecycle: &v1.WorkloadLifecycleRequest{
			Name:               request.Name,
			Action:             action,
			StopTimeoutSeconds: request.StopTimeoutSeconds,
		}},
	}, timeout)
	if err != nil {
		return nil, err
	}
	changed := result.GetWorkloadLifecycle()
	if changed == nil || changed.Action != action {
		return nil, errInvalidSentinelResponse
	}
	return workloadLifecycleResponse{
		CommandID:        request.CommandID,
		ObservedAtUnixMs: result.ObservedAtUnixMs,
		Name:             changed.Name,
		Action:           request.Action,
	}, nil
}
