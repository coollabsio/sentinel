package workload

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// Runtime options of a workload (`workload.runtime_options.v1`, decision
// 0028): the Compose shm_size, ulimits, tmpfs, stop_grace_period, tty, and
// stdin_open. And `workload.runtime_options.v2` (decision 0032): user labels,
// init, read_only, pids_limit, hostname, entrypoint, and extra_hosts. Each
// value becomes a fixed `podman run` option.
const (
	// maxMemoryBytes (16 GiB) is the largest /dev/shm and tmpfs size.
	maxMemoryBytes        uint64 = 16 * 1024 * 1024 * 1024
	maxUlimits                   = 16
	maxTmpfs                     = 8
	maxStopTimeoutSeconds uint32 = 600
	maxUserLabels                = 64
	maxPidsLimit          int64  = 4_194_304
	maxEntrypointWords           = 64
	maxExtraHosts                = 32
)

var ulimitNames = []string{"nofile", "nproc", "memlock", "core", "stack", "msgqueue", "sigpending", "rtprio"}

// runtimeArgs validates the runtime options of the request and returns their
// arguments. A field that is not set adds nothing, so the Podman default
// stays.
func runtimeArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	var args []string
	if request.ShmSizeBytes != nil {
		bytes := request.GetShmSizeBytes()
		if err := memorySize(bytes, request, "The shared memory size"); err != nil {
			return nil, err
		}
		args = append(args, "--shm-size", fmt.Sprintf("%db", bytes))
	}
	if len(request.GetUlimits()) > maxUlimits {
		return nil, errors.New("The workload has too many ulimits.")
	}
	names := make(map[string]bool, len(request.GetUlimits()))
	for _, ulimit := range request.GetUlimits() {
		name := ulimit.GetName()
		if !slices.Contains(ulimitNames, name) {
			return nil, errors.New("A ulimit name is invalid.")
		}
		if names[name] {
			return nil, fmt.Errorf("The ulimit %s is set twice.", name)
		}
		names[name] = true
		soft, hard := ulimit.GetSoft(), ulimit.GetHard()
		var valid bool
		switch {
		case soft == -1 && hard == -1:
			valid = true
		case hard == -1:
			valid = soft >= 0
		default:
			valid = soft >= 0 && hard >= 0 && soft <= hard
		}
		if !valid {
			return nil, fmt.Errorf("The ulimit %s is invalid.", name)
		}
		args = append(args, "--ulimit", fmt.Sprintf("%s=%d:%d", name, soft, hard))
	}
	if len(request.GetTmpfs()) > maxTmpfs {
		return nil, errors.New("The workload has too many tmpfs mounts.")
	}
	used := usedPaths(request, true, true)
	paths := make(map[string]bool, len(request.GetTmpfs()))
	for _, tmpfs := range request.GetTmpfs() {
		path := tmpfs.GetPath()
		// `:` separates the path from the options of a --tmpfs value.
		if !validFilePath(path) || strings.Contains(path, ":") {
			return nil, errors.New("A tmpfs path is invalid.")
		}
		if paths[path] || used[path] {
			return nil, fmt.Errorf("The path %s is used twice.", path)
		}
		paths[path] = true
		if tmpfs.GetSizeBytes() == 0 {
			args = append(args, "--tmpfs", path)
			continue
		}
		if err := memorySize(tmpfs.GetSizeBytes(), request, "A tmpfs size"); err != nil {
			return nil, err
		}
		args = append(args, "--tmpfs", fmt.Sprintf("%s:size=%d", path, tmpfs.GetSizeBytes()))
	}
	if request.StopTimeoutSeconds != nil {
		seconds := request.GetStopTimeoutSeconds()
		if seconds < 1 || seconds > maxStopTimeoutSeconds {
			return nil, errors.New("The stop timeout must be 1 to 600 seconds.")
		}
		args = append(args, "--stop-timeout", strconv.FormatUint(uint64(seconds), 10))
	}
	if request.GetTty() {
		args = append(args, "--tty")
	}
	if request.GetStdinOpen() {
		args = append(args, "--interactive")
	}
	return args, nil
}

// usedPaths are the container paths of the volume mounts, and of the files
// and the container socket paths when asked for.
func usedPaths(request *controlv1.WorkloadDeployRequest, files, sockets bool) map[string]bool {
	used := make(map[string]bool)
	for _, mount := range request.GetMounts() {
		used[mount.GetContainerPath()] = true
	}
	if files {
		for _, file := range request.GetFiles() {
			used[file.GetPath()] = true
		}
	}
	if sockets {
		for _, path := range request.GetContainerSocketPaths() {
			used[path] = true
		}
	}
	return used
}

// containerArgs validates the options of `workload.runtime_options.v2` and
// returns their arguments: --init, --read-only, --pids-limit, --hostname,
// --add-host, and --entrypoint, in this order.
func containerArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	var args []string
	if request.GetInit() {
		args = append(args, "--init")
	}
	if request.GetReadOnly() {
		args = append(args, "--read-only")
	}
	if request.PidsLimit != nil {
		limit := request.GetPidsLimit()
		if limit != -1 && (limit < 1 || limit > maxPidsLimit) {
			return nil, errors.New("The process limit must be -1 or 1 to 4194304.")
		}
		args = append(args, "--pids-limit", strconv.FormatInt(limit, 10))
	}
	if hostname := request.GetHostname(); hostname != "" {
		if !validDNSLabel(hostname) {
			return nil, errors.New("The hostname is invalid.")
		}
		args = append(args, "--hostname", hostname)
	}
	if len(request.GetExtraHosts()) > maxExtraHosts {
		return nil, errors.New("The workload has too many extra hosts.")
	}
	for _, extra := range request.GetExtraHosts() {
		if extra.GetIp() == "host-gateway" {
			return nil, errors.New("An extra host cannot point to host-gateway.")
		}
		if !validDNSName(extra.GetName()) {
			return nil, errors.New("The name of an extra host is invalid.")
		}
		ip, ok := parseIP(extra.GetIp())
		if !ok {
			return nil, fmt.Errorf("The address of the extra host %s is invalid.", extra.GetName())
		}
		// Podman splits at the first `:`, so an IPv6 address needs no brackets.
		args = append(args, "--add-host", extra.GetName()+":"+ip.String())
	}
	if entrypoint := request.GetEntrypoint(); len(entrypoint) > 0 {
		if len(entrypoint) > maxEntrypointWords || entrypoint[0] == "" ||
			slices.ContainsFunc(entrypoint, func(word string) bool { return len(word) > 4_096 || strings.Contains(word, "\x00") }) {
			return nil, errors.New("The entrypoint is invalid.")
		}
		args = append(args, "--entrypoint", jsonStrings(entrypoint))
	}
	return args, nil
}

// podmanLabelKey reports a label key that a user may not set, in
// user_labels or in labels: Podman reads io.containers.*, io.podman.*, and
// PODMAN_SYSTEMD_UNIT.
func podmanLabelKey(key string) bool {
	lower := asciiLower(key)
	return strings.HasPrefix(lower, "io.containers.") ||
		strings.HasPrefix(lower, "io.podman.") ||
		lower == "podman_systemd_unit"
}

// userLabelArgs validates the labels of the user and returns their --label
// arguments. Their keys differ from the keys of labels and never start with
// `coolify.`, the prefix of the labels that Sentinel reads for ownership.
func userLabelArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	if len(request.GetUserLabels()) > maxUserLabels {
		return nil, errors.New("The workload has too many user labels.")
	}
	own := make(map[string]bool, len(request.GetLabels()))
	for _, label := range request.GetLabels() {
		own[label.GetKey()] = true
	}
	keys := make(map[string]bool, len(request.GetUserLabels()))
	var args []string
	for _, label := range request.GetUserLabels() {
		key, value := label.GetKey(), label.GetValue()
		valid := key != "" && len(key) <= 255 && isASCIIAlphanumeric(key[0])
		for i := 0; valid && i < len(key); i++ {
			c := key[i]
			valid = isASCIIAlphanumeric(c) || strings.IndexByte("._/-", c) >= 0
		}
		if !valid || len(value) > 4_096 || strings.Contains(value, "\x00") {
			return nil, errors.New("A user label is invalid.")
		}
		if strings.HasPrefix(asciiLower(key), "coolify.") || podmanLabelKey(key) {
			return nil, fmt.Errorf("The label key %s is reserved.", key)
		}
		if own[key] || keys[key] {
			return nil, fmt.Errorf("The label %s is set twice.", key)
		}
		keys[key] = true
		args = append(args, "--label", key+"="+value)
	}
	return args, nil
}

// validDNSLabel is 1 to 63 of [A-Za-z0-9-], without `-` at the start or the
// end.
func validDNSLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		if c := label[i]; !isASCIIAlphanumeric(c) && c != '-' {
			return false
		}
	}
	return true
}

// validDNSName is a DNS name of at most 253 characters, without a trailing
// dot.
func validDNSName(name string) bool {
	return len(name) <= 253 && !slices.ContainsFunc(strings.Split(name, "."), func(label string) bool { return !validDNSLabel(label) })
}

// memorySize checks a size in memory of the Node: 1 byte to 16 GiB, and at
// most the memory limit of the container when it has one.
func memorySize(bytes uint64, request *controlv1.WorkloadDeployRequest, what string) error {
	if bytes == 0 || bytes > maxMemoryBytes {
		return fmt.Errorf("%s must be 1 byte to 16 GiB.", what)
	}
	if request.MemoryLimitBytes != nil && bytes > request.GetMemoryLimitBytes() {
		return fmt.Errorf("%s must not be larger than the memory limit of the container.", what)
	}
	return nil
}
