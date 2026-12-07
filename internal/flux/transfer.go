package flux

// One-time file transfers to a Node (decision 0034). Coolify registers a file
// of an upload on the internal API; the Sentinel of one Node downloads it one
// time with `Agent.Download` on the public port. Flux serves only files in
// FLUX_TRANSFER_ROOT.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxTransfers             = 256
	maxTransferExpirySeconds = 3600
)

type transfer struct {
	serverID  string
	path      string
	sizeBytes uint64
	expiresAt time.Time
}

// Transfers are the registered one-time downloads.
type Transfers struct {
	mutex     sync.Mutex
	root      string
	transfers map[string]transfer
}

// errTransfersDisabled means FLUX_TRANSFER_ROOT is not set.
var errTransfersDisabled = errors.New("file transfers are not configured")

var errTransfersFull = errors.New("too many file transfers")

// invalidTransferError is a registration that Flux refuses; the message
// reaches Coolify.
type invalidTransferError string

func (e invalidTransferError) Error() string { return string(e) }

func validTransferID(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIAlphanumeric(value[i]) && value[i] != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !(value[i] >= '0' && value[i] <= '9' || value[i] >= 'a' && value[i] <= 'f') {
			return false
		}
	}
	return true
}

// SetRoot sets the directory of the files that Flux may serve. An empty root
// refuses every transfer.
func (t *Transfers) SetRoot(root string) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.root = root
}

// register registers or replaces a transfer of the file path for one Node.
func (t *Transfers) register(transferID, serverID, path string, sizeBytes uint64, sha256 string, expiresInSeconds uint64) error {
	if !validTransferID(transferID) {
		return invalidTransferError("invalid transfer ID")
	}
	if serverID == "" {
		return invalidTransferError("invalid server ID")
	}
	if !validSHA256(sha256) {
		return invalidTransferError("invalid checksum")
	}
	if expiresInSeconds == 0 || expiresInSeconds > maxTransferExpirySeconds {
		return invalidTransferError("invalid expiry")
	}
	t.mutex.Lock()
	root := t.root
	t.mutex.Unlock()
	if root == "" {
		return errTransfersDisabled
	}
	confined, err := confinedFile(root, path, sizeBytes)
	if err != nil {
		return err
	}
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.prune()
	if t.transfers == nil {
		t.transfers = make(map[string]transfer)
	}
	if _, exists := t.transfers[transferID]; !exists && len(t.transfers) >= maxTransfers {
		return errTransfersFull
	}
	t.transfers[transferID] = transfer{
		serverID:  serverID,
		path:      confined,
		sizeBytes: sizeBytes,
		expiresAt: time.Now().Add(time.Duration(expiresInSeconds) * time.Second),
	}
	return nil
}

func (t *Transfers) remove(transferID string) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	delete(t.transfers, transferID)
	t.prune()
}

// take takes the transfer for the Node serverID, so it is served one time.
// A transfer of another Node stays and is reported missing.
func (t *Transfers) take(transferID, serverID string) (transfer, bool) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.prune()
	found, ok := t.transfers[transferID]
	if !ok || found.serverID != serverID {
		return transfer{}, false
	}
	delete(t.transfers, transferID)
	return found, true
}

func (t *Transfers) prune() {
	now := time.Now()
	for id, found := range t.transfers {
		if !found.expiresAt.After(now) {
			delete(t.transfers, id)
		}
	}
}

// confinedFile returns the canonical path of a regular file in root with
// sizeBytes.
func confinedFile(root, path string, sizeBytes uint64) (string, error) {
	if !filepath.IsAbs(path) {
		return "", invalidTransferError("the path must be absolute")
	}
	canonicalRoot, err := canonicalize(root)
	if err != nil {
		return "", invalidTransferError("the transfer directory does not exist")
	}
	canonicalPath, err := canonicalize(path)
	if err != nil {
		return "", invalidTransferError("the file does not exist")
	}
	if canonicalPath == canonicalRoot || !strings.HasPrefix(canonicalPath, strings.TrimSuffix(canonicalRoot, "/")+"/") {
		return "", invalidTransferError("the file is outside the transfer directory")
	}
	info, err := os.Lstat(canonicalPath)
	if err != nil {
		return "", invalidTransferError("the file does not exist")
	}
	if !info.Mode().IsRegular() {
		return "", invalidTransferError("the path is not a regular file")
	}
	if uint64(info.Size()) != sizeBytes {
		return "", invalidTransferError("the file size does not match")
	}
	return canonicalPath, nil
}

// canonicalize is realpath(3): an absolute path without symbolic links, of a
// file that exists.
// A `..` applies to the resolved parent, so the path is not cleaned first.
func canonicalize(path string) (string, error) {
	if !filepath.IsAbs(path) {
		directory, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = directory + string(filepath.Separator) + path
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}
