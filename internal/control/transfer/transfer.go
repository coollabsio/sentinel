// Package transfer moves data in and out of a Node: volume moves between
// Nodes with rsync (decision 0007), local image moves with a small OCI
// registry (decision 0030 of Coolify), volume backups and restores through
// S3 (decision 0009), database dumps, restores and imports (decisions 0010
// and 0034), and `volume.delete.v1`.
//
// Every command but `volume.delete` carries a transfer secret or presigned
// URLs, so it is not journaled and its state lives in memory only. At start
// Sentinel removes the daemons, exports, files and firewall elements that an
// earlier process left behind.
package transfer

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/volumes"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// unit is the transfer state of one Sentinel process.
type unit struct {
	node *control.Node
	// generation tells a stopped serve from a newer serve of the same ID.
	generation atomic.Uint64

	volumeServes struct {
		sync.Mutex
		m map[string]*volumeServe
	}
	receives struct {
		sync.Mutex
		m map[receiveKey]*receive
	}
	backups struct {
		sync.Mutex
		m map[string]*backup
	}
	restores struct {
		sync.Mutex
		m map[string]*restore
	}
	exports struct {
		sync.Mutex
		m map[string]*exportEntry
	}
	imageServes struct {
		sync.Mutex
		m map[string]*imageServe
	}
	fetches struct {
		sync.Mutex
		m map[string]*fetch
	}
}

func newUnit(node *control.Node) *unit {
	u := &unit{node: node}
	u.volumeServes.m = make(map[string]*volumeServe)
	u.receives.m = make(map[receiveKey]*receive)
	u.backups.m = make(map[string]*backup)
	u.restores.m = make(map[string]*restore)
	u.exports.m = make(map[string]*exportEntry)
	u.imageServes.m = make(map[string]*imageServe)
	u.fetches.m = make(map[string]*fetch)
	return u
}

// New builds the transfer unit of node and fills
// node.Ports.RestoreTransferFirewall.
func New(node *control.Node) control.Features {
	u := newUnit(node)
	node.Ports.RestoreTransferFirewall = u.restoreFirewall
	return control.Features{
		Handlers: u.handlers(),
		Cleanup: []func(){
			// The image cleanup runs after the volume cleanup flushed the
			// shared firewall sets.
			u.removeVolumeTransferLeftovers,
			u.removeImageTransferLeftovers,
			func() { removeDatabaseLeftovers(u.node.Root) },
		},
	}
}

// restoreFirewall adds the firewall elements of the running volume and image
// transfers again after the cluster firewall table was replaced.
func (u *unit) restoreFirewall() {
	u.restoreVolumeFirewall()
	u.restoreImageFirewall()
}

func (u *unit) host() bool { return u.node.Root == "/" }

// check turns a validation of one payload type into a Handler.Validate.
func check[T any](get func(*controlv1.Command) *T, validate func(*T) error) func(*controlv1.Command) error {
	return func(cmd *controlv1.Command) error {
		request := get(cmd)
		if request == nil {
			return control.ErrWrongPayload
		}
		return validate(request)
	}
}

func (u *unit) handlers() []control.Handler {
	podman := u.node.Podman
	return []control.Handler{
		{
			Type:        protocol.CapabilityVolumeDelete,
			Journaled:   true,
			Validate:    check((*controlv1.Command).GetVolumeDelete, volumes.ValidateDelete),
			FailureCode: "volume_delete_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				deleted, err := volumes.Delete(podman, cmd.GetVolumeDelete())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_VolumeDelete{VolumeDelete: deleted}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityVolumeServe,
			Validate:    check((*controlv1.Command).GetVolumeServe, validateVolumeServe),
			FailureCode: "volume_serve_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				served, err := u.serveVolumes(cmd.GetVolumeServe())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_VolumeServe{VolumeServe: served}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityVolumeReceive,
			Validate:    check((*controlv1.Command).GetVolumeReceive, validateReceive),
			FailureCode: "volume_receive_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				received, err := u.receive(cmd.GetVolumeReceive())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_VolumeReceive{VolumeReceive: received}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityVolumeBackup,
			Validate:    check((*controlv1.Command).GetVolumeBackup, validateBackup),
			FailureCode: "volume_backup_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				backedUp, err := u.backupVolume(cmd.GetVolumeBackup())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_VolumeBackup{VolumeBackup: backedUp}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityVolumeRestore,
			Validate:    check((*controlv1.Command).GetVolumeRestore, validateVolumeRestore),
			FailureCode: "volume_restore_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				restored, err := u.restoreVolume(cmd.GetVolumeRestore())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_VolumeRestore{VolumeRestore: restored}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityVolumeImport,
			Validate:    check((*controlv1.Command).GetVolumeRestore, validateVolumeImport),
			FailureCode: "volume_restore_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				imported, err := u.importVolume(cmd.GetVolumeRestore())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_VolumeRestore{VolumeRestore: imported}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityDatabaseDump,
			Validate:    check((*controlv1.Command).GetDatabaseDump, validateDump),
			FailureCode: "database_dump_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				dumped, err := u.dump(cmd.GetDatabaseDump())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_DatabaseDump{DatabaseDump: dumped}
				return nil
			},
		},
		u.databaseRestoreHandler(protocol.CapabilityDatabaseRestore, modeRestore),
		u.databaseRestoreHandler(protocol.CapabilityDatabaseImport, modeImport),
		u.databaseImportHostFileHandler(),
		{
			Type:        protocol.CapabilityImageServe,
			Validate:    check((*controlv1.Command).GetImageServe, validateImageServe),
			FailureCode: "image_serve_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				served, err := u.serveImage(cmd.GetImageServe())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_ImageServe{ImageServe: served}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityImageFetch,
			Validate:    check((*controlv1.Command).GetImageFetch, validateFetch),
			FailureCode: "image_fetch_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				fetched, err := u.fetchImage(cmd.GetImageFetch())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_ImageFetch{ImageFetch: fetched}
				return nil
			},
		},
	}
}

func (u *unit) databaseRestoreHandler(commandType string, mode restoreMode) control.Handler {
	validate := validateDatabaseRestore
	if mode == modeImport {
		validate = validateImport
	}
	return control.Handler{
		Type:        commandType,
		Validate:    check((*controlv1.Command).GetDatabaseRestore, validate),
		FailureCode: "database_restore_failed",
		Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
			restored, err := u.restoreDatabase(cmd.GetDatabaseRestore(), mode)
			if err != nil {
				return err
			}
			result.Payload = &controlv1.CommandResult_DatabaseRestore{DatabaseRestore: restored}
			return nil
		},
	}
}

// databaseImportHostFileHandler runs the two commands of
// `database.import.host_file.v1`: an import with `host_path`
// (DatabaseRestoreRequest) and `database.import.inspect`
// (DatabaseImportInspectRequest).
func (u *unit) databaseImportHostFileHandler() control.Handler {
	return control.Handler{
		Type: protocol.CapabilityDatabaseImportHostFile,
		Validate: func(cmd *controlv1.Command) error {
			if request := cmd.GetDatabaseImportInspect(); request != nil {
				return validateImportInspect(request)
			}
			return check((*controlv1.Command).GetDatabaseRestore, validateHostFileImport)(cmd)
		},
		FailureCode: "database_restore_failed",
		Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
			if request := cmd.GetDatabaseImportInspect(); request != nil {
				inspected, err := u.inspectImport(request)
				if err != nil {
					return control.Fail("database_import_inspect_failed", err.Error())
				}
				result.Payload = &controlv1.CommandResult_DatabaseImportInspect{DatabaseImportInspect: inspected}
				return nil
			}
			restored, err := u.restoreDatabase(cmd.GetDatabaseRestore(), modeImportHostFile)
			if err != nil {
				return err
			}
			result.Payload = &controlv1.CommandResult_DatabaseRestore{DatabaseRestore: restored}
			return nil
		},
	}
}
