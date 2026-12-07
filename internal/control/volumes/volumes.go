// Package volumes manages the named Podman volumes of Coolify (decision
// 0007): deploy mounts, the volume inventory, and `volume.delete.v1`.
package volumes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	// Prefix starts the name of every Coolify volume.
	Prefix = "coolify-vol-"
	// MaxVolumes bounds the volumes of one request.
	MaxVolumes   = 32
	managedLabel = "coolify.managed"
	volumeLabel  = "coolify.volume"
)

// ValidVolumeName reports whether name is `coolify-vol-<uuid>`, where the
// UUID is a Coolify CUID2: 1 to 64 lowercase ASCII letters or digits.
func ValidVolumeName(name string) bool {
	uuid, ok := strings.CutPrefix(name, Prefix)
	if !ok || len(uuid) < 1 || len(uuid) > 64 {
		return false
	}
	for i := 0; i < len(uuid); i++ {
		if c := uuid[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// ValidateNames checks a list of 1 to MaxVolumes distinct volume names.
func ValidateNames(names []string) error {
	if len(names) == 0 || len(names) > MaxVolumes {
		return errors.New("The number of volumes is invalid.")
	}
	if slices.ContainsFunc(names, func(name string) bool { return !ValidVolumeName(name) }) {
		return errors.New("A volume name is invalid.")
	}
	if len(slices.Compact(slices.Sorted(slices.Values(names)))) != len(names) {
		return errors.New("A volume is listed twice.")
	}
	return nil
}

func validContainerPath(path string) bool {
	if len(path) > 4_096 ||
		!strings.HasPrefix(path, "/") ||
		path == "/" ||
		strings.HasSuffix(path, "/") ||
		strings.Contains(path, "//") ||
		strings.ContainsFunc(path, func(r rune) bool { return r == ',' || unicode.IsControl(r) }) {
		return false
	}
	// Rust's Path::components drops "." parts, so only ".." is refused.
	return !slices.Contains(strings.Split(path, "/"), "..")
}

// MountArgs validates the mounts and returns their `--mount` arguments.
func MountArgs(mounts []*controlv1.WorkloadVolumeMount) ([]string, error) {
	if len(mounts) > MaxVolumes {
		return nil, errors.New("The workload has too many volume mounts.")
	}
	paths := make([]string, 0, len(mounts))
	args := make([]string, 0, len(mounts)*2)
	for _, mount := range mounts {
		if !ValidVolumeName(mount.GetVolumeName()) {
			return nil, errors.New("A volume name is invalid.")
		}
		if !validContainerPath(mount.GetContainerPath()) {
			return nil, errors.New("A volume mount path is invalid.")
		}
		if slices.Contains(paths, mount.GetContainerPath()) {
			return nil, errors.New("Two volume mounts use the same path.")
		}
		paths = append(paths, mount.GetContainerPath())
		readOnly := ""
		if mount.GetReadOnly() {
			readOnly = ",ro"
		}
		args = append(args, "--mount", fmt.Sprintf("type=volume,source=%s,target=%s%s", mount.GetVolumeName(), mount.GetContainerPath(), readOnly))
	}
	return args, nil
}

func podmanQuery(podman string, args ...string) (*host.Output, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, args...), host.PodmanQueryTimeout)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	return output, nil
}

func stderrMessage(output *host.Output, fallback string) error {
	if message := host.TruncateChars(host.TrimmedLossy(output.Stderr), 2_000); message != "" {
		return errors.New(message)
	}
	return errors.New(fallback)
}

func volumeExists(podman, name string) (bool, error) {
	output, err := podmanQuery(podman, "volume", "exists", name)
	if err != nil {
		return false, err
	}
	switch output.ExitCode {
	case 0:
		return true, nil
	case 1:
		return false, nil
	}
	return false, stderrMessage(output, "Podman could not check the volume.")
}

// ContainersUsing is the names of the containers that use a volume: every
// container with all, else only the running ones.
func ContainersUsing(podman, name string, all bool) ([]string, error) {
	args := []string{"ps", "--filter", "volume=" + name, "--format", "{{.Names}}"}
	if all {
		args = append(args, "--all")
	}
	output, err := podmanQuery(podman, args...)
	if err != nil {
		return nil, err
	}
	if !output.Success {
		return nil, stderrMessage(output, "Podman could not list the containers of the volume.")
	}
	names := []string{}
	for line := range strings.SplitSeq(host.Lossy(output.Stdout), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// EnsureVolumes creates each volume that does not exist yet. Podman cannot
// change the labels of an existing volume, so an existing volume stays as it
// is.
func EnsureVolumes(podman string, names []string) error {
	for _, name := range names {
		exists, err := volumeExists(podman, name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		uuid := strings.TrimPrefix(name, Prefix)
		output, err := podmanQuery(podman, "volume", "create",
			"--label", managedLabel+"=true", "--label", volumeLabel+"="+uuid, name)
		if err != nil {
			return err
		}
		if output.Success {
			continue
		}
		// Another command can create the same volume in between.
		if exists, err := volumeExists(podman, name); err != nil {
			return err
		} else if !exists {
			return stderrMessage(output, "Podman could not create the volume.")
		}
	}
	return nil
}

// Mountpoint is the host directory of a volume: its `_data` directory.
func Mountpoint(podman, name string) (string, error) {
	output, err := podmanQuery(podman, "volume", "inspect", "--format", "{{.Mountpoint}}", name)
	if err != nil {
		return "", err
	}
	if !output.Success {
		return "", stderrMessage(output, "Podman could not inspect the volume.")
	}
	path := host.TrimmedLossy(output.Stdout)
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "\n") {
		return "", errors.New("Podman returned an invalid volume mountpoint.")
	}
	return path, nil
}

// List is the inventory of the volumes that Coolify manages.
func List(podman string) ([]*controlv1.VolumeObservation, error) {
	output, err := host.OutputWithTimeout(
		exec.Command(podman, "volume", "ls", "--filter", "label="+managedLabel+"=true", "--format", "json"),
		host.PodmanQueryTimeout,
	)
	if err != nil {
		return nil, errors.New("Podman is unavailable or did not answer.")
	}
	if !output.Success {
		return nil, errors.New("Podman could not list volumes.")
	}
	return ParseVolumes(output.Stdout)
}

// ParseVolumes parses `podman volume ls --format json` and keeps the volumes
// with the managed label.
func ParseVolumes(output []byte) ([]*controlv1.VolumeObservation, error) {
	// Podman prints nothing instead of `[]` in some versions.
	if len(bytes.TrimLeft(output, " \t\n\f\r")) == 0 {
		return []*controlv1.VolumeObservation{}, nil
	}
	values, ok := decodeArray(output)
	if !ok {
		return nil, errors.New("Podman returned invalid volume data.")
	}
	if len(values) > 10_000 {
		return nil, errors.New("Podman returned too many volumes.")
	}
	volumes := make([]*controlv1.VolumeObservation, 0, len(values))
	for _, value := range values {
		object, _ := value.(map[string]any)
		name, _ := object["Name"].(string)
		if name == "" {
			return nil, errors.New("Podman returned a volume without a name.")
		}
		labels := map[string]string{}
		if raw, ok := object["Labels"].(map[string]any); ok {
			for key, value := range raw {
				if text, ok := value.(string); ok {
					labels[key] = text
				}
			}
		}
		// The filter already selects these; this keeps the contract if it ever does not.
		if labels[managedLabel] != "true" {
			continue
		}
		volume := &controlv1.VolumeObservation{Name: name, Labels: labels}
		if created, ok := object["CreatedAt"].(string); ok {
			if at, err := time.Parse(time.RFC3339, created); err == nil {
				if millis := at.UnixMilli(); millis > 0 {
					volume.CreatedAtUnixMs = &millis
				}
			}
		}
		volumes = append(volumes, volume)
	}
	return volumes, nil
}

// decodeArray decodes a whole JSON array the way serde_json::from_slice
// decodes a Vec: valid UTF-8, an array (not null), and nothing after it but
// white space.
func decodeArray(output []byte) ([]any, bool) {
	if !utf8.Valid(output) || !bytes.HasPrefix(bytes.TrimLeft(output, " \t\n\r"), []byte("[")) {
		return nil, false
	}
	var values []any
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.UseNumber()
	if decoder.Decode(&values) != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return values, true
}

// ValidateDelete checks a `volume.delete` request.
func ValidateDelete(request *controlv1.VolumeDeleteRequest) error {
	return ValidateNames(request.GetNames())
}

// Delete deletes volumes that no container uses. It checks every volume
// first, so a rejected request deletes nothing.
func Delete(podman string, request *controlv1.VolumeDeleteRequest) (*controlv1.VolumeDeleteResult, error) {
	if err := ValidateDelete(request); err != nil {
		return nil, err
	}
	var existing, missing []string
	for _, name := range request.GetNames() {
		exists, err := volumeExists(podman, name)
		if err != nil {
			return nil, err
		}
		if !exists {
			missing = append(missing, name)
			continue
		}
		users, err := podmanQuery(podman, "ps", "--all", "--filter", "volume="+name, "--format", "{{.Names}}")
		if err != nil {
			return nil, err
		}
		if !users.Success {
			return nil, stderrMessage(users, "Podman could not list the containers of the volume.")
		}
		if names := host.TrimmedLossy(users.Stdout); names != "" {
			lines := strings.Split(names, "\n")
			for i, line := range lines {
				lines[i] = strings.TrimSuffix(line, "\r")
			}
			return nil, fmt.Errorf("The volume %s is used by the container %s.", name, strings.Join(lines, ", "))
		}
		existing = append(existing, name)
	}
	var deleted []string
	for _, name := range existing {
		// Without `--force`: Podman refuses a volume that a container started using in between.
		output, err := podmanQuery(podman, "volume", "rm", name)
		if err != nil {
			return nil, err
		}
		if output.Success {
			deleted = append(deleted, name)
			continue
		}
		exists, err := volumeExists(podman, name)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, stderrMessage(output, "Podman could not delete the volume.")
		}
		missing = append(missing, name)
	}
	return &controlv1.VolumeDeleteResult{Deleted: deleted, Missing: missing}, nil
}
