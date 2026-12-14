package flux

import (
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func databaseImportBody(hostPath string) object {
	body := object{
		"server_id": "server-1", "command_id": "import-1", "restore_id": "import-1",
		"container_name": "db-1", "engine": "postgresql", "database": "app",
		"sha256": "", "archive_bytes": 9, "compression": "gzip", "format": "sql",
	}
	if hostPath != "" {
		body["host_path"] = hostPath
	}
	return body
}

func TestDatabaseImportFromAHostPathNeedsTheHostFileCapability(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityDatabaseImport, protocol.CapabilityDatabaseImportHostFile)
	responses := api.postAsync("/v1/commands/database.import", databaseImportBody("/root/backup.sql.gz"))

	command := receiveCommand(t, outbound, responses)
	want := &v1.DatabaseRestoreRequest{
		RestoreId: "import-1", ContainerName: "db-1", Engine: "postgresql", Database: "app",
		ArchiveBytes: 9, Compression: "gzip", Format: "sql", HostPath: "/root/backup.sql.gz",
	}
	if command.CommandType != protocol.CapabilityDatabaseImportHostFile || !proto.Equal(command.GetDatabaseRestore(), want) {
		t.Fatalf("unexpected command %v", command)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_DatabaseRestore{DatabaseRestore: &v1.VolumeRestoreResult{State: "running", BytesTotal: 9, BytesDone: 9}}
	api.registry.Complete("server-1", result)
	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{"command_id":"import-1","observed_at_unix_ms":1700000000500,"state":"running","bytes_total":9,"bytes_done":9,"error":""}`)

	// A Node without the capability refuses an import from the host, but
	// still takes an upload.
	api = newTestAPI(t)
	outbound = api.connect("server-1", "connection-1", protocol.CapabilityDatabaseImport)
	assertStatus(t, api.post("/v1/commands/database.import", internalSecret, databaseImportBody("/root/backup.sql.gz")), http.StatusConflict)
	upload := databaseImportBody("")
	upload["transfer_id"] = "transfer-1"
	responses = api.postAsync("/v1/commands/database.import", upload)
	if command := receiveCommand(t, outbound, responses); command.CommandType != protocol.CapabilityDatabaseImport || command.GetDatabaseRestore().GetHostPath() != "" {
		t.Fatalf("unexpected command %v", command)
	}
}

func TestDatabaseImportInspectRouteReturnsTheSizeAndTheHeadInBase64(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityDatabaseImportHostFile)
	responses := api.postAsync("/v1/commands/database.import.inspect", object{
		"server_id": "server-1", "command_id": "inspect-1", "path": "/root/backup.sql",
	})

	command := receiveCommand(t, outbound, responses)
	if command.CommandId != "inspect-1" || command.CommandType != protocol.CapabilityDatabaseImportHostFile ||
		!proto.Equal(command.GetDatabaseImportInspect(), &v1.DatabaseImportInspectRequest{Path: "/root/backup.sql"}) {
		t.Fatalf("unexpected command %v", command)
	}
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_DatabaseImportInspect{DatabaseImportInspect: &v1.DatabaseImportInspectResult{SizeBytes: 2048, Head: []byte("-- SQL\n")}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{"command_id":"inspect-1","observed_at_unix_ms":1700000000500,"size_bytes":2048,"head_base64":"LS0gU1FMCg=="}`)
}

func TestDatabaseImportInspectRouteValidatesTheRequestAndCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-1", "connection-1", protocol.CapabilityDatabaseImport)
	body := func(serverID, commandID string) object {
		return object{"server_id": serverID, "command_id": commandID, "path": "/root/backup.sql"}
	}
	api.assertStatuses("/v1/commands/database.import.inspect", []statusCase{
		{"wrong", body("server-1", "inspect-1"), http.StatusUnauthorized},
		{internalSecret, object{"server_id": "server-1", "command_id": "inspect-1"}, http.StatusUnprocessableEntity},
		{internalSecret, body("server-1", "bad id!"), http.StatusUnprocessableEntity},
		{internalSecret, body("offline", "inspect-1"), http.StatusNotFound},
		{internalSecret, body("server-1", "inspect-1"), http.StatusConflict},
	})
}
