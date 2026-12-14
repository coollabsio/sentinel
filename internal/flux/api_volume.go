package flux

// Node volumes (decision 0007), database dumps and restores (decision 0010),
// and file transfers (decision 0034). Sentinel validates every field; these
// handlers only map the JSON from Coolify.

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

type volumeDeleteRequest struct {
	ServerID  string   `json:"server_id"`
	CommandID string   `json:"command_id"`
	Names     []string `json:"names"`
}

func volumeDelete(ctx context.Context, a *internalAPI, header http.Header, request *volumeDeleteRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityVolumeDelete,
		&v1.Command{Payload: &v1.Command_VolumeDelete{VolumeDelete: &v1.VolumeDeleteRequest{Names: request.Names}}},
		lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetVolumeDelete()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"deleted":             nonNil(value.Deleted),
		"missing":             nonNil(value.Missing),
	}, nil
}

type volumeServeRequest struct {
	ServerID        string   `json:"server_id"`
	CommandID       string   `json:"command_id"`
	TransferID      string   `json:"transfer_id"`
	Names           []string `json:"names,default"`
	PeerIP          string   `json:"peer_ip,default"`
	Secret          string   `json:"secret,default"`
	ExpiresAtUnixMs int64    `json:"expires_at_unix_ms,default"`
	Stop            bool     `json:"stop,default"`
}

// volumeServe starts, repeats or stops the rsync daemon of a transfer on the
// source Node. Measuring the used size walks every file, so it can take a
// while.
func volumeServe(ctx context.Context, a *internalAPI, header http.Header, request *volumeServeRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityVolumeServe,
		&v1.Command{Payload: &v1.Command_VolumeServe{VolumeServe: &v1.VolumeServeRequest{
			TransferId:      request.TransferID,
			Names:           request.Names,
			PeerIp:          request.PeerIP,
			Secret:          request.Secret,
			ExpiresAtUnixMs: request.ExpiresAtUnixMs,
			Stop:            request.Stop,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetVolumeServe()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	volumes := make([]map[string]any, 0, len(value.Volumes))
	for _, volume := range value.Volumes {
		volumes = append(volumes, map[string]any{"name": volume.Name, "used_bytes": volume.UsedBytes})
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"address":             value.Address,
		"port":                value.Port,
		"volumes":             volumes,
	}, nil
}

type volumeReceiveRequest struct {
	ServerID      string   `json:"server_id"`
	CommandID     string   `json:"command_id"`
	TransferID    string   `json:"transfer_id"`
	Pass          string   `json:"pass"`
	SourceAddress string   `json:"source_address"`
	SourcePort    uint32   `json:"source_port"`
	Secret        string   `json:"secret"`
	Names         []string `json:"names"`
}

// volumeReceive starts a copy pass on the target Node, or reads its state.
// It never waits for the copy.
func volumeReceive(ctx context.Context, a *internalAPI, header http.Header, request *volumeReceiveRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityVolumeReceive,
		&v1.Command{Payload: &v1.Command_VolumeReceive{VolumeReceive: &v1.VolumeReceiveRequest{
			TransferId:    request.TransferID,
			Pass:          request.Pass,
			SourceAddress: request.SourceAddress,
			SourcePort:    request.SourcePort,
			Secret:        request.Secret,
			Names:         request.Names,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetVolumeReceive()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"state":               value.State,
		"bytes_total":         value.BytesTotal,
		"bytes_done":          value.BytesDone,
		"error":               value.Error,
	}, nil
}

type partURL struct {
	PartNumber uint32 `json:"part_number"`
	URL        string `json:"url"`
}

func partURLs(parts []partURL) []*v1.VolumeBackupPartUrl {
	var result []*v1.VolumeBackupPartUrl
	for _, part := range parts {
		result = append(result, &v1.VolumeBackupPartUrl{PartNumber: part.PartNumber, Url: part.URL})
	}
	return result
}

type volumeBackupRequest struct {
	ServerID           string    `json:"server_id"`
	CommandID          string    `json:"command_id"`
	BackupID           string    `json:"backup_id"`
	VolumeName         string    `json:"volume_name"`
	StopContainer      string    `json:"stop_container,default"`
	StopTimeoutSeconds uint32    `json:"stop_timeout_seconds,default"`
	PartURLs           []partURL `json:"part_urls,default"`
	Abort              bool      `json:"abort,default"`
}

// volumeBackup starts a volume backup on the Node, adds part URLs, or reads
// its state (decision 0009). It never waits for the backup.
func volumeBackup(ctx context.Context, a *internalAPI, header http.Header, request *volumeBackupRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityVolumeBackup,
		&v1.Command{Payload: &v1.Command_VolumeBackup{VolumeBackup: &v1.VolumeBackupRequest{
			BackupId:           request.BackupID,
			VolumeName:         request.VolumeName,
			StopContainer:      request.StopContainer,
			StopTimeoutSeconds: request.StopTimeoutSeconds,
			PartUrls:           partURLs(request.PartURLs),
			Abort:              request.Abort,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetVolumeBackup()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return backupJSON(request.CommandID, result.ObservedAtUnixMs, value), nil
}

// backupJSON is the state of a volume backup or a database dump.
func backupJSON(commandID string, observedAtUnixMs int64, value *v1.VolumeBackupResult) map[string]any {
	parts := make([]map[string]any, 0, len(value.Parts))
	for _, part := range value.Parts {
		parts = append(parts, map[string]any{
			"part_number": part.PartNumber,
			"etag":        part.Etag,
			"size_bytes":  part.SizeBytes,
		})
	}
	return map[string]any{
		"command_id":          commandID,
		"observed_at_unix_ms": observedAtUnixMs,
		"state":               value.State,
		"used_bytes":          value.UsedBytes,
		"part_size_bytes":     value.PartSizeBytes,
		"next_part_number":    value.NextPartNumber,
		"parts":               parts,
		"bytes_done":          value.BytesDone,
		"archive_bytes":       value.ArchiveBytes,
		"sha256":              value.Sha256,
		"error":               value.Error,
	}
}

type volumeRestoreRequest struct {
	ServerID         string `json:"server_id"`
	CommandID        string `json:"command_id"`
	RestoreID        string `json:"restore_id"`
	Step             string `json:"step"`
	VolumeName       string `json:"volume_name"`
	URL              string `json:"url,default"`
	SHA256           string `json:"sha256,default"`
	ArchiveBytes     uint64 `json:"archive_bytes,default"`
	TargetVolumeName string `json:"target_volume_name,default"`
}

// volumeRestore starts or reads a restore download, or switches the data of
// two volumes (decision 0009).
func volumeRestore(ctx context.Context, a *internalAPI, header http.Header, request *volumeRestoreRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityVolumeRestore,
		&v1.Command{Payload: &v1.Command_VolumeRestore{VolumeRestore: &v1.VolumeRestoreRequest{
			RestoreId:        request.RestoreID,
			Step:             request.Step,
			VolumeName:       request.VolumeName,
			Url:              request.URL,
			Sha256:           request.SHA256,
			ArchiveBytes:     request.ArchiveBytes,
			TargetVolumeName: request.TargetVolumeName,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetVolumeRestore()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return restoreJSON(request.CommandID, result.ObservedAtUnixMs, value), nil
}

type volumeImportRequest struct {
	ServerID     string `json:"server_id"`
	CommandID    string `json:"command_id"`
	RestoreID    string `json:"restore_id"`
	VolumeName   string `json:"volume_name"`
	URL          string `json:"url,default"`
	SHA256       string `json:"sha256"`
	ArchiveBytes uint64 `json:"archive_bytes,default"`
	TransferID   string `json:"transfer_id,default"`
	Compression  string `json:"compression,default"`
}

// volumeImport starts an import of a v4 volume on the Node or reads its
// state (decision 0041). The `tar` stream comes from a transfer of
// `POST /v1/transfers` or from a presigned URL.
func volumeImport(ctx context.Context, a *internalAPI, header http.Header, request *volumeImportRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityVolumeImport,
		&v1.Command{Payload: &v1.Command_VolumeRestore{VolumeRestore: &v1.VolumeRestoreRequest{
			RestoreId:    request.RestoreID,
			Step:         "download",
			VolumeName:   request.VolumeName,
			Url:          request.URL,
			Sha256:       request.SHA256,
			ArchiveBytes: request.ArchiveBytes,
			TransferId:   request.TransferID,
			Compression:  request.Compression,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetVolumeRestore()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return restoreJSON(request.CommandID, result.ObservedAtUnixMs, value), nil
}

// restoreJSON is the state of a volume restore or a database restore.
func restoreJSON(commandID string, observedAtUnixMs int64, value *v1.VolumeRestoreResult) map[string]any {
	return map[string]any{
		"command_id":          commandID,
		"observed_at_unix_ms": observedAtUnixMs,
		"state":               value.State,
		"bytes_total":         value.BytesTotal,
		"bytes_done":          value.BytesDone,
		"error":               value.Error,
	}
}

type databaseDumpRequest struct {
	ServerID      string    `json:"server_id"`
	CommandID     string    `json:"command_id"`
	DumpID        string    `json:"dump_id"`
	ContainerName string    `json:"container_name"`
	Engine        string    `json:"engine"`
	Database      string    `json:"database,default"`
	PartURLs      []partURL `json:"part_urls,default"`
	Abort         bool      `json:"abort,default"`
}

// databaseDump starts a dump on the Node, adds part URLs, or reads its
// state. It never waits for the dump.
func databaseDump(ctx context.Context, a *internalAPI, header http.Header, request *databaseDumpRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityDatabaseDump,
		&v1.Command{Payload: &v1.Command_DatabaseDump{DatabaseDump: &v1.DatabaseDumpRequest{
			DumpId:        request.DumpID,
			ContainerName: request.ContainerName,
			Engine:        request.Engine,
			Database:      request.Database,
			PartUrls:      partURLs(request.PartURLs),
			Abort:         request.Abort,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetDatabaseDump()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return backupJSON(request.CommandID, result.ObservedAtUnixMs, value), nil
}

type databaseRestoreRequest struct {
	ServerID      string `json:"server_id"`
	CommandID     string `json:"command_id"`
	RestoreID     string `json:"restore_id"`
	ContainerName string `json:"container_name"`
	Engine        string `json:"engine"`
	Database      string `json:"database,default"`
	URL           string `json:"url"`
	SHA256        string `json:"sha256"`
	ArchiveBytes  uint64 `json:"archive_bytes,default"`
}

// databaseRestore starts a restore on the Node or reads its state.
func databaseRestore(ctx context.Context, a *internalAPI, header http.Header, request *databaseRestoreRequest) (any, error) {
	return a.restoreDatabase(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityDatabaseRestore, &v1.DatabaseRestoreRequest{
		RestoreId:     request.RestoreID,
		ContainerName: request.ContainerName,
		Engine:        request.Engine,
		Database:      request.Database,
		Url:           request.URL,
		Sha256:        request.SHA256,
		ArchiveBytes:  request.ArchiveBytes,
	})
}

func (a *internalAPI) restoreDatabase(ctx context.Context, header http.Header, serverID, commandID, capability string, restore *v1.DatabaseRestoreRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, serverID, commandID, capability,
		&v1.Command{Payload: &v1.Command_DatabaseRestore{DatabaseRestore: restore}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetDatabaseRestore()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return restoreJSON(commandID, result.ObservedAtUnixMs, value), nil
}

type databaseImportRequest struct {
	ServerID      string `json:"server_id"`
	CommandID     string `json:"command_id"`
	RestoreID     string `json:"restore_id"`
	ContainerName string `json:"container_name"`
	Engine        string `json:"engine"`
	Database      string `json:"database,default"`
	URL           string `json:"url,default"`
	SHA256        string `json:"sha256"`
	ArchiveBytes  uint64 `json:"archive_bytes,default"`
	TransferID    string `json:"transfer_id,default"`
	Compression   string `json:"compression,default"`
	Format        string `json:"format,default"`
	HostPath      string `json:"host_path,default"`
}

// databaseImport starts an import on the Node or reads its state (decision
// 0034). The file comes from a presigned URL, from a transfer of
// `POST /v1/transfers`, or from `host_path` on the Node host. An import from
// the host needs `database.import.host_file.v1`, so a Node or a credential
// without it refuses the command.
func databaseImport(ctx context.Context, a *internalAPI, header http.Header, request *databaseImportRequest) (any, error) {
	capability := protocol.CapabilityDatabaseImport
	if request.HostPath != "" {
		capability = protocol.CapabilityDatabaseImportHostFile
	}
	return a.restoreDatabase(ctx, header, request.ServerID, request.CommandID, capability, &v1.DatabaseRestoreRequest{
		RestoreId:     request.RestoreID,
		ContainerName: request.ContainerName,
		Engine:        request.Engine,
		Database:      request.Database,
		Url:           request.URL,
		Sha256:        request.SHA256,
		ArchiveBytes:  request.ArchiveBytes,
		Compression:   request.Compression,
		Format:        request.Format,
		TransferId:    request.TransferID,
		HostPath:      request.HostPath,
	})
}

type databaseImportInspectRequest struct {
	ServerID  string `json:"server_id"`
	CommandID string `json:"command_id"`
	Path      string `json:"path"`
}

// databaseImportInspect returns the size and the first 1 MiB of a file on
// the Node host, so Coolify can check it before an import from `host_path`.
func databaseImportInspect(ctx context.Context, a *internalAPI, header http.Header, request *databaseImportInspectRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityDatabaseImportHostFile,
		&v1.Command{Payload: &v1.Command_DatabaseImportInspect{DatabaseImportInspect: &v1.DatabaseImportInspectRequest{
			Path: request.Path,
		}}}, commandTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetDatabaseImportInspect()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"size_bytes":          value.SizeBytes,
		"head_base64":         base64.StdEncoding.EncodeToString(value.Head),
	}, nil
}

type transferRequest struct {
	TransferID       string `json:"transfer_id"`
	ServerID         string `json:"server_id"`
	Path             string `json:"path"`
	SizeBytes        uint64 `json:"size_bytes"`
	SHA256           string `json:"sha256"`
	ExpiresInSeconds uint64 `json:"expires_in_seconds"`
}

// transferRegister registers a one-time download of a file for one Node
// (decision 0034).
func transferRegister(ctx context.Context, a *internalAPI, header http.Header, request *transferRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	err := a.registry.Transfers().register(request.TransferID, request.ServerID, request.Path,
		request.SizeBytes, request.SHA256, request.ExpiresInSeconds)
	var invalid invalidTransferError
	switch {
	case errors.Is(err, errTransfersDisabled):
		return nil, newAPIError(http.StatusServiceUnavailable, "file transfers are not configured")
	case errors.As(err, &invalid):
		return nil, newAPIError(http.StatusUnprocessableEntity, invalid.Error())
	case errors.Is(err, errTransfersFull):
		return nil, newAPIError(http.StatusTooManyRequests, "too many file transfers")
	case err != nil:
		return nil, err
	}
	slog.Info("a file transfer is registered", "transfer_id", request.TransferID, "server_id", request.ServerID)
	return map[string]any{
		"transfer_id":        request.TransferID,
		"expires_at_unix_ms": NowMillis() + int64(request.ExpiresInSeconds)*1000,
	}, nil
}

// transferDelete deletes a transfer. A missing transfer is not an error.
func (a *internalAPI) transferDelete(writer http.ResponseWriter, request *http.Request, transferID string) {
	if err := a.authorize(request.Header); err != nil {
		writeAPIError(writer, err)
		return
	}
	a.registry.Transfers().remove(transferID)
	writer.WriteHeader(http.StatusNoContent)
}
