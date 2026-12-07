// Package registry holds registry logins and the Podman helpers that the
// BuildKit service shares.
//
// Sentinel has no registry of its own. Builds load into the local Podman
// store or push to an external registry with a login from Coolify; other
// Nodes fetch local images from a peer. The built-in zot registry of earlier
// versions is removed when Sentinel starts (RemoveBuiltinRegistry).
package registry

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/coollabsio/sentinel/internal/control/host"
)

const (
	ServiceLabel    = "coolify.service"
	ConfigHashLabel = "coolify.config-hash"
)

// What the built-in registry (`registry.reconcile.v1`) of earlier versions
// left on a Node: the zot container and its data volume, its files, the CA
// that Podman trusted for it, and the copies of that CA and of the push login
// in the BuildKit files.
const (
	oldRegistryContainer = "coolify-registry"
	oldRegistryVolume    = "coolify-registry"
)

var oldRegistryPaths = [4]string{
	"etc/coolify/registry",
	"etc/containers/certs.d/registry.cluster.coolify.internal:5443",
	"etc/coolify/builder/registry-ca.crt",
	"etc/coolify/builder/docker",
}

// RemoveBuiltinRegistry removes the built-in registry of an earlier version.
// Best effort and idempotent; runs when Sentinel starts.
func RemoveBuiltinRegistry(root, podman string) {
	removedAny := false
	for _, relative := range oldRegistryPaths {
		path := filepath.Join(root, relative)
		var err error
		if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
			err = os.RemoveAll(path)
		} else {
			err = os.Remove(path)
		}
		switch {
		case err == nil:
			removedAny = true
		case errors.Is(err, fs.ErrNotExist):
		default:
			slog.Warn("could not remove a file of the old registry", "error", err, "path", path)
		}
	}
	container := podmanSucceeds(podman, "container", "exists", oldRegistryContainer)
	volume := podmanSucceeds(podman, "volume", "exists", oldRegistryVolume)
	if container || volume {
		if err := RemoveContainerAndVolume(podman, oldRegistryContainer, oldRegistryVolume); err != nil {
			slog.Warn("could not remove the old registry", "error", err)
			return
		}
	}
	if container || volume || removedAny {
		slog.Info("removed the built-in registry of an earlier version")
	}
}

func podmanSucceeds(podman string, args ...string) bool {
	output, err := host.OutputWithTimeout(exec.Command(podman, args...), host.PodmanQueryTimeout)
	return err == nil && output.Success
}

const dockerHub = "docker.io"

// LoginAuthFile is a Docker-format auth file with one login that only
// registryHost gets. Docker Hub also gets the legacy key that BuildKit looks
// up.
func LoginAuthFile(registryHost, username, password string) []byte {
	token := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	auths := map[string]map[string]string{registryHost: {"auth": token}}
	if registryHost == dockerHub {
		auths["https://index.docker.io/v1/"] = map[string]string{"auth": token}
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(map[string]any{"auths": auths})
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

// ImageRegistryHost is the registry host of an image reference, the way
// Podman reads it: the first path part is a host only when it has a `.` or a
// `:`, or is `localhost`.
func ImageRegistryHost(image string) string {
	first, _, found := strings.Cut(image, "/")
	if !found || !strings.ContainsAny(first, ".:") && first != "localhost" {
		return dockerHub
	}
	name := asciiLower(first)
	switch name {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return dockerHub
	}
	return name
}

// ValidateLogin reports whether a login is set: both fields empty means no
// login. A partial or unsafe login is an error.
func ValidateLogin(username, password string) (bool, error) {
	if username == "" && password == "" {
		return false, nil
	}
	if username == "" ||
		len(username) > 255 ||
		strings.Contains(username, ":") ||
		!printable(username) ||
		password == "" ||
		len(password) > 8_192 ||
		!printable(password) {
		return false, errors.New("The registry login is invalid.")
	}
	return true, nil
}

func printable(value string) bool {
	return !strings.ContainsFunc(value, unicode.IsControl)
}

// RunningWithHash reports whether a container runs and was started with this
// configuration hash.
func RunningWithHash(podman, name, configHash string) bool {
	format := `{{.State.Running}} {{index .Config.Labels "` + ConfigHashLabel + `"}}`
	output, err := host.OutputWithTimeout(
		exec.Command(podman, "container", "inspect", "--format", format, name),
		host.PodmanQueryTimeout,
	)
	return err == nil && output.Success && host.TrimmedLossy(output.Stdout) == "true "+configHash
}

// RemoveContainerAndVolume force-removes a container and a volume; missing
// ones are not an error.
func RemoveContainerAndVolume(podman, container, volume string) error {
	for _, args := range [][]string{
		{"rm", "--force", "--ignore", container},
		{"volume", "rm", "--force", volume},
	} {
		output, err := host.OutputWithTimeout(exec.Command(podman, args...), host.PodmanQueryTimeout)
		if err != nil {
			return errors.New(host.PodmanFailure(err))
		}
		missing := strings.Contains(host.Lossy(output.Stderr), "no such volume")
		if !output.Success && !missing {
			return errors.New(StderrOr(output.Stderr, "Podman could not remove the service."))
		}
	}
	return nil
}

// StderrOr is the trimmed stderr of a command (at most 2,000 characters), or
// fallback when it is empty.
func StderrOr(stderr []byte, fallback string) string {
	if message := host.TruncateChars(host.TrimmedLossy(stderr), 2_000); message != "" {
		return message
	}
	return fallback
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
