package workload

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// The host Podman socket in a workload (`workload.container_socket.v1`), for
// Compose services that mount the Docker socket, such as Dozzle or
// Portainer.
//
// SECURITY: The socket gives the container root on the Node. Rootful Podman
// starts any container that the socket client asks for, also with host
// mounts. Coolify permits it only for admins.
const (
	// hostSocket is where podman.socket listens; PrepareNodeHost of Coolify
	// enables it.
	hostSocket     = "/run/podman/podman.sock"
	maxSocketPaths = 4
)

// socketMountArgs validates the socket paths of the request and returns
// their --volume arguments. The mount is read-write, because the API clients
// must write to the socket.
func socketMountArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	paths := request.GetContainerSocketPaths()
	if len(paths) > maxSocketPaths {
		return nil, errors.New("The workload has too many container socket paths.")
	}
	used := usedPaths(request, true, false)
	seen := make(map[string]bool, len(paths))
	var args []string
	for _, path := range paths {
		// `:` separates the parts of a --volume value.
		if !validFilePath(path) || strings.Contains(path, ":") {
			return nil, errors.New("A container socket path is invalid.")
		}
		if seen[path] || used[path] {
			return nil, fmt.Errorf("The path %s is used twice.", path)
		}
		seen[path] = true
		args = append(args, "--volume", hostSocket+":"+path)
	}
	return args, nil
}

// ensureHostSocket makes sure that the host socket is available when the
// request needs it. Without the socket, Podman would create an empty
// directory at the host path and the container would start without the API.
func ensureHostSocket(root string, request *controlv1.WorkloadDeployRequest) error {
	if len(request.GetContainerSocketPaths()) == 0 {
		return nil
	}
	info, err := os.Stat(filepath.Join(root, strings.TrimLeft(hostSocket, "/")))
	if err == nil && info.Mode()&os.ModeSocket != 0 {
		return nil
	}
	return fmt.Errorf("The Podman socket %s is not available on this server.", hostSocket)
}
