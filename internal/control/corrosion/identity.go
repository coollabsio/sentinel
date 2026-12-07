// Package corrosion is the client of this Node's Corrosion agent: the cluster
// identity files, the HTTP API (through curl), query results, and the schema
// that Sentinel installs.
package corrosion

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
)

const (
	// OwnerFile holds the Node WireGuard IP that owns this Node's discovery
	// rows and serves its Corrosion API.
	OwnerFile = "etc/corrosion/coolify-owner"
	// NodeNameFile holds the Node DNS label published as
	// `<name>.nodes.coolify.internal`.
	NodeNameFile = "etc/corrosion/coolify-node-name"
)

// NodeIdentity is the cluster identity that `corrosion.reconcile` writes.
type NodeIdentity struct {
	OwnerNodeIP string
	NodeName    string
}

// ReadIdentity reads the cluster identity under root. It returns nil and no
// error when this Node is not in a cluster.
func ReadIdentity(root string) (*NodeIdentity, error) {
	owner, ok, err := readOptional(filepath.Join(root, OwnerFile))
	if err != nil || !ok {
		return nil, err
	}
	nodeName, ok, err := readOptional(filepath.Join(root, NodeNameFile))
	if err != nil || !ok {
		return nil, err
	}
	address, valid := host.ParseIPv4(owner)
	if !valid || address.IsUnspecified() {
		return nil, errors.New("The Corrosion owner address is invalid.")
	}
	if !host.ValidDiscoveryLabel(nodeName) {
		return nil, errors.New("The Corrosion Node DNS name is invalid.")
	}
	return &NodeIdentity{OwnerNodeIP: address.String(), NodeName: nodeName}, nil
}

// readOptional is the trimmed text of path, or false when it does not exist.
func readOptional(path string) (string, bool, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil || !utf8.Valid(contents) {
		return "", false, errors.New("The Corrosion identity could not be read.")
	}
	return strings.TrimSpace(string(contents)), true, nil
}
