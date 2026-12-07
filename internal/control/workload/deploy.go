package workload

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/registry"
	"github.com/coollabsio/sentinel/internal/control/volumes"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	maxDNSSearchDomains = 6
	dnsSearchZone       = ".coolify.internal"
	registryLoginDir    = "run/coolify-registry-login"
)

// podmanDeploy is a `podman run` invocation. Workload environment values
// travel in the child's process environment, not in its argument list,
// because /proc/<pid>/cmdline is readable by every local user.
type podmanDeploy struct {
	arguments []string
	// environment holds "KEY=VALUE" entries.
	environment []string
}

// workloadDeploy runs a workload.deploy.v1 request.
func workloadDeploy(root, podman string, request *controlv1.WorkloadDeployRequest) (*controlv1.WorkloadDeployResult, error) {
	deploy, err := podmanDeployArgs(root, request)
	if err != nil {
		return nil, err
	}
	if err := ensureHostSocket(root, request); err != nil {
		return nil, err
	}
	if request.GetRegistryUsername() != "" {
		// The file lives until `podman run` has pulled the image.
		login, err := writeTemporaryAuthFile(root, request.GetName(), registry.LoginAuthFile(
			registry.ImageRegistryHost(request.GetImage()),
			request.GetRegistryUsername(),
			request.GetRegistryPassword(),
		))
		if err != nil {
			return nil, err
		}
		defer removeTemporaryAuthFile(login)
		deploy.arguments = slices.Insert(deploy.arguments, 1, "--authfile", login)
	}
	if request.GetNetworkName() != "" {
		if err := ensureWorkloadNetwork(podman, request.GetNetworkName(), request.GetNetworkSubnet()); err != nil {
			return nil, err
		}
	}
	// `podman run` would create a missing volume itself, without the Coolify
	// labels.
	names := make([]string, 0, len(request.GetMounts()))
	for _, mount := range request.GetMounts() {
		names = append(names, mount.GetVolumeName())
	}
	if err := volumes.EnsureVolumes(podman, names); err != nil {
		return nil, err
	}
	if err := createSecrets(podman, request); err != nil {
		return nil, err
	}
	if err := writeFiles(root, request); err != nil {
		return nil, err
	}
	command := exec.Command(podman, deploy.arguments...)
	command.Env = append(podmanEnvironment(), deploy.environment...)
	output, err := host.OutputWithTimeout(command, host.PodmanDeployTimeout)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	if !output.Success {
		return nil, stderrOr(output.Stderr, "Podman could not deploy the workload.")
	}
	runtimeID := host.TrimmedLossy(output.Stdout)
	if runtimeID == "" {
		return nil, errors.New("Podman did not return a container ID.")
	}
	// A deploy means "run": the workload must come back after a reboot.
	if err := clearStopped(root, request.GetName()); err != nil {
		return nil, err
	}
	// The new container runs, so the secrets of older revisions are unused. A
	// failure leaves them until the next deploy or remove.
	if err := deleteUnusedSecrets(podman, request); err != nil {
		slog.Warn("could not delete unused workload secrets", "error", err, "container", request.GetName())
	}
	return &controlv1.WorkloadDeployResult{
		RuntimeId: runtimeID,
		Name:      request.GetName(),
		Image:     request.GetImage(),
	}, nil
}

// stderrOr is the trimmed stderr of Podman (at most 2,000 characters), or
// fallback when it is empty.
func stderrOr(stderr []byte, fallback string) error {
	if message := host.TruncateChars(host.TrimmedLossy(stderr), 2_000); message != "" {
		return errors.New(message)
	}
	return errors.New(fallback)
}

func ensureWorkloadNetwork(podman, name, subnet string) error {
	inspected, err := host.OutputWithTimeout(exec.Command(podman, "network", "inspect", name), host.PodmanQueryTimeout)
	if err != nil {
		return errors.New(host.PodmanFailure(err))
	}
	if inspected.Success {
		if networkInspectHasSubnet(inspected.Stdout, subnet) {
			return nil
		}
		return errors.New("The existing workload network uses a different subnet.")
	}
	created, err := host.OutputWithTimeout(exec.Command(podman, "network", "create", "--subnet", subnet, name), host.PodmanQueryTimeout)
	if err != nil {
		return errors.New(host.PodmanFailure(err))
	}
	if created.Success {
		return nil
	}
	raced, err := host.OutputWithTimeout(exec.Command(podman, "network", "inspect", name), host.PodmanQueryTimeout)
	if err == nil && raced.Success && networkInspectHasSubnet(raced.Stdout, subnet) {
		return nil
	}
	return stderrOr(created.Stderr, "Podman could not create the workload network.")
}

// networkInspectHasSubnet reports whether the first network of `podman
// network inspect` output has subnet.
func networkInspectHasSubnet(output []byte, subnet string) bool {
	var networks []any
	if json.Unmarshal(output, &networks) != nil || len(networks) == 0 {
		return false
	}
	// A present key is used even when its value has the wrong type, as in
	// Rust's `get(..).or_else(..)`.
	field := func(value any, names ...string) any {
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		for _, name := range names {
			if found, ok := object[name]; ok {
				return found
			}
		}
		return nil
	}
	subnets, ok := field(networks[0], "subnets", "Subnets").([]any)
	if !ok {
		return false
	}
	for _, value := range subnets {
		if found, ok := field(value, "subnet", "Subnet").(string); ok && found == subnet {
			return true
		}
	}
	return false
}

func validNetworkName(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && strings.IndexByte(".-_", c) < 0 {
			return false
		}
	}
	return true
}

func validIPv4SubnetAndAddress(subnet, address string) bool {
	networkText, prefixText, found := strings.Cut(subnet, "/")
	if !found {
		return false
	}
	network, ok := host.ParseIPv4(networkText)
	if !ok {
		return false
	}
	addr, ok := host.ParseIPv4(address)
	if !ok {
		return false
	}
	prefix, ok := parseU32(prefixText)
	if !ok || prefix > 30 {
		return false
	}
	// A release build of Rust masks the shift, so /0 keeps every bit set.
	mask := uint32(math.MaxUint32) << ((32 - prefix) & 31)
	n, a := ipv4Uint(network), ipv4Uint(addr)
	return n&mask == n && a&mask == n && a != n
}

func ipv4Uint(addr netip.Addr) uint32 {
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// containerMACAddress is a stable, locally administered MAC for a workload
// address, derived from it like Docker does. The workload keeps its address
// across restarts and redeploys; a random MAC per start would leave the host
// and other containers with a stale neighbor entry, so traffic to the
// address fails for up to a minute until the entry expires.
func containerMACAddress(address netip.Addr) string {
	b := address.As4()
	return fmt.Sprintf("02:42:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3])
}

// podmanRuntimeVariable reports the environment variables that Podman or its
// helpers read themselves. Sentinel passes these from its own environment to
// Podman. A workload variable with such a name stays in the argument list,
// so it cannot change how Podman runs.
func podmanRuntimeVariable(name string) bool {
	switch name {
	case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TZ", "TMPDIR",
		"NOTIFY_SOCKET", "DBUS_SESSION_BUS_ADDRESS", "REGISTRY_AUTH_FILE",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "STORAGE_DRIVER", "STORAGE_OPTS",
		"GODEBUG", "GOMAXPROCS", "GOMEMLIMIT":
		return true
	}
	for _, prefix := range []string{"LC_", "XDG_", "CONTAINERS_", "CONTAINER_", "PODMAN_", "BUILDAH_", "DOCKER_", "NETAVARK_", "AARDVARK_", "_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	switch asciiUpper(name) {
	case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY":
		return true
	}
	return false
}

func asciiUpper(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, s)
}

// podmanHealthArgs are the `podman run` flags of a health check. Podman runs
// a command that is not a JSON array with /bin/sh -c, like the CMD-SHELL
// form of HEALTHCHECK, and a JSON array of arguments without a shell, like
// the CMD form, for images that have no shell.
func podmanHealthArgs(check *controlv1.WorkloadHealthCheck) ([]string, error) {
	command, ok := healthCommand(strings.TrimSpace(check.GetCommand()))
	if !ok {
		return nil, errors.New("The health check command is invalid.")
	}
	seconds := func(value, minimum uint32) bool { return value >= minimum && value <= 3_600 }
	if !seconds(check.GetIntervalSeconds(), 1) ||
		!seconds(check.GetTimeoutSeconds(), 1) ||
		!seconds(check.GetStartPeriodSeconds(), 0) ||
		check.GetRetries() < 1 || check.GetRetries() > 100 {
		return nil, errors.New("The health check timing is invalid.")
	}
	return []string{
		"--health-cmd", command,
		"--health-interval", fmt.Sprintf("%ds", check.GetIntervalSeconds()),
		"--health-timeout", fmt.Sprintf("%ds", check.GetTimeoutSeconds()),
		"--health-retries", strconv.FormatUint(uint64(check.GetRetries()), 10),
		"--health-start-period", fmt.Sprintf("%ds", check.GetStartPeriodSeconds()),
	}, nil
}

// healthCommand accepts a shell command, or a JSON array of at most 64
// non-empty arguments without NUL, written back in a canonical form so
// Podman reads it as the exec form.
func healthCommand(command string) (string, bool) {
	if command == "" || len(command) > 4_096 || strings.ContainsAny(command, "\x00\n\r") {
		return "", false
	}
	if !strings.HasPrefix(command, "[") {
		return command, true
	}
	var arguments []string
	if hasLoneSurrogate(command) || json.Unmarshal([]byte(command), &arguments) != nil {
		return "", false
	}
	if len(arguments) == 0 || len(arguments) > 64 ||
		slices.ContainsFunc(arguments, func(argument string) bool { return argument == "" || strings.Contains(argument, "\x00") }) {
		return "", false
	}
	return jsonStrings(arguments), true
}

// writeTemporaryAuthFile writes the registry login of one deploy on the host
// /run (tmpfs), 0600 in a 0700 directory of root, so it never reaches the
// disk. removeTemporaryAuthFile deletes it.
func writeTemporaryAuthFile(root, name string, contents []byte) (string, error) {
	failure := errors.New("The registry login could not be written.")
	dir := filepath.Join(root, registryLoginDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", failure
	}
	path := filepath.Join(dir, name+".json")
	_ = os.Remove(path)
	if err := writeNewFile(path, contents, 0o600); err != nil {
		removeTemporaryAuthFile(path)
		return "", failure
	}
	return path, nil
}

func removeTemporaryAuthFile(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("could not remove a registry login file", "error", err)
	}
}

// podmanDeployArgs validates a deploy and builds its `podman run`. root is
// the host root under which the workload files of the request live.
func podmanDeployArgs(root string, request *controlv1.WorkloadDeployRequest) (*podmanDeploy, error) {
	if !protocol.ValidContainerName(request.GetName()) {
		return nil, errors.New("The container name is invalid.")
	}
	login, err := registry.ValidateLogin(request.GetRegistryUsername(), request.GetRegistryPassword())
	if err != nil {
		return nil, err
	}
	image := request.GetImage()
	if login && strings.HasPrefix(image, host.LocalImagePrefix) {
		return nil, errors.New("A registry login is not used for a local image.")
	}
	if image == "" || image[0] == '-' || len(image) > 2_048 ||
		strings.ContainsFunc(image, func(r rune) bool {
			return r >= 0x80 || !isASCIIAlphanumeric(byte(r)) && !strings.ContainsRune("._-/:@", r)
		}) {
		return nil, errors.New("The image reference is invalid.")
	}
	switch request.GetRestartPolicy() {
	case "no", "always", "on-failure", "unless-stopped":
	default:
		return nil, errors.New("The restart policy is invalid.")
	}
	var pullPolicy string
	switch request.GetPullPolicy() {
	case "", "missing":
		pullPolicy = "missing"
	case "newer", "always":
		pullPolicy = request.GetPullPolicy()
	default:
		return nil, errors.New("The image pull policy is invalid.")
	}
	if len(request.GetCommand()) > 64 || len(request.GetLabels()) > 128 || len(request.GetPorts()) > 128 {
		return nil, errors.New("The workload configuration is too large.")
	}
	managedNetwork := request.GetNetworkName() != "" || request.GetNetworkSubnet() != "" || request.GetContainerIp() != ""
	if managedNetwork && (!validNetworkName(request.GetNetworkName()) ||
		!validIPv4SubnetAndAddress(request.GetNetworkSubnet(), request.GetContainerIp())) {
		return nil, errors.New("The workload network configuration is invalid.")
	}
	if request.GetDnsServer() != "" {
		if _, ok := host.ParseIPv4(request.GetDnsServer()); !ok {
			return nil, errors.New("The workload DNS server is invalid.")
		}
	}
	if invalidResources(request) {
		return nil, errors.New("The workload resource configuration is invalid.")
	}
	args := []string{
		"run", "--detach", "--replace",
		"--pull", pullPolicy,
		"--name", request.GetName(),
		"--restart", request.GetRestartPolicy(),
	}
	if managedNetwork {
		args = append(args, "--network", request.GetNetworkName(), "--ip", request.GetContainerIp())
		if address, ok := host.ParseIPv4(request.GetContainerIp()); ok {
			args = append(args, "--mac-address", containerMACAddress(address))
		}
	}
	if request.GetDnsServer() != "" {
		args = append(args, "--dns", request.GetDnsServer())
	}
	if len(request.GetDnsSearch()) > maxDNSSearchDomains || slices.ContainsFunc(request.GetDnsSearch(), func(domain string) bool { return !validDNSSearchDomain(domain) }) {
		return nil, errors.New("The workload DNS search domains are invalid.")
	}
	for _, domain := range request.GetDnsSearch() {
		args = append(args, "--dns-search", domain)
	}
	if request.CpuLimit != nil {
		args = append(args, "--cpus", strconv.FormatFloat(request.GetCpuLimit(), 'f', -1, 64))
	}
	if request.CpuReservation != nil {
		shares := math.Min(math.Max(math.Round(request.GetCpuReservation()*1_024), 2), 262_144)
		args = append(args, "--cpu-shares", strconv.FormatUint(uint64(shares), 10))
	}
	if request.MemoryLimitBytes != nil {
		args = append(args, "--memory", fmt.Sprintf("%db", request.GetMemoryLimitBytes()))
	}
	if request.MemoryReservationBytes != nil {
		args = append(args, "--memory-reservation", fmt.Sprintf("%db", request.GetMemoryReservationBytes()))
	}
	if check := request.GetHealthCheck(); check != nil {
		health, err := podmanHealthArgs(check)
		if err != nil {
			return nil, err
		}
		args = append(args, health...)
	}
	var environment []string
	for _, variable := range request.GetEnvironment() {
		key, value := variable.GetKey(), variable.GetValue()
		// Podman accepts any name and value; only `=` in a name and null
		// bytes can be passed neither as `--env KEY=VALUE` nor in a process
		// environment.
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.Contains(value, "\x00") {
			return nil, errors.New("An environment variable is invalid.")
		}
		// `--env KEY` reads the value from Podman's environment. A `*` in the
		// name is a Podman wildcard import, so such names stay inline.
		if strings.Contains(key, "*") || podmanRuntimeVariable(key) {
			args = append(args, "--env", key+"="+value)
		} else {
			args = append(args, "--env", key)
			environment = append(environment, key+"="+value)
		}
	}
	// The labels of the user come first, so they never hide a label below.
	userLabels, err := userLabelArgs(request)
	if err != nil {
		return nil, err
	}
	args = append(args, userLabels...)
	for _, label := range request.GetLabels() {
		key, value := label.GetKey(), label.GetValue()
		if key == "" || len(key) > 255 || len(value) > 4_096 ||
			strings.ContainsAny(key, "=\x00") || strings.Contains(value, "\x00") {
			return nil, errors.New("A container label is invalid.")
		}
		// Podman reads these keys itself, for example for auto-update.
		if podmanLabelKey(key) {
			return nil, fmt.Errorf("The label key %s is reserved.", key)
		}
		args = append(args, "--label", key+"="+value)
	}
	for _, port := range request.GetPorts() {
		if port.GetContainerPort() == 0 || port.GetContainerPort() > 65_535 ||
			port.HostPort != nil && (port.GetHostPort() == 0 || port.GetHostPort() > 65_535) {
			return nil, errors.New("A published port is invalid.")
		}
		switch port.GetProtocol() {
		case "tcp", "udp", "sctp":
		default:
			return nil, errors.New("A published port is invalid.")
		}
		published := ""
		if port.HostIp != nil {
			if _, ok := parseIP(port.GetHostIp()); !ok {
				return nil, errors.New("A published port host IP is invalid.")
			}
			published += port.GetHostIp() + ":"
		}
		if port.HostPort != nil {
			published += strconv.FormatUint(uint64(port.GetHostPort()), 10) + ":"
		}
		published += fmt.Sprintf("%d/%s", port.GetContainerPort(), port.GetProtocol())
		args = append(args, "--publish", published)
	}
	if slices.ContainsFunc(request.GetCommand(), func(value string) bool { return len(value) > 4_096 || strings.Contains(value, "\x00") }) {
		return nil, errors.New("A command argument is invalid.")
	}
	for _, part := range []func() ([]string, error){
		func() ([]string, error) { return volumes.MountArgs(request.GetMounts()) },
		func() ([]string, error) { return secretMountArgs(request) },
		func() ([]string, error) { return fileMountArgs(root, request) },
		func() ([]string, error) { return socketMountArgs(request) },
		func() ([]string, error) { return userArgs(request) },
		func() ([]string, error) { return runtimeArgs(request) },
		func() ([]string, error) { return containerArgs(request) },
		func() ([]string, error) { return isolationArgs(request) },
		// Last: it reads the CDI specs of the Node.
		func() ([]string, error) { return deviceArgs(root, request.GetCdiDevices()) },
	} {
		extra, err := part()
		if err != nil {
			return nil, err
		}
		args = append(args, extra...)
	}
	args = append(args, image)
	args = append(args, request.GetCommand()...)
	return &podmanDeploy{arguments: args, environment: environment}, nil
}

func invalidResources(request *controlv1.WorkloadDeployRequest) bool {
	invalidCPU := func(value *float64) bool {
		return value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value <= 0 || *value > 1_024)
	}
	return invalidCPU(request.CpuLimit) || invalidCPU(request.CpuReservation) ||
		request.CpuLimit != nil && request.CpuReservation != nil && request.GetCpuReservation() > request.GetCpuLimit() ||
		request.MemoryLimitBytes != nil && request.GetMemoryLimitBytes() == 0 ||
		request.MemoryReservationBytes != nil && request.GetMemoryReservationBytes() == 0 ||
		request.MemoryLimitBytes != nil && request.MemoryReservationBytes != nil && request.GetMemoryReservationBytes() > request.GetMemoryLimitBytes()
}

// validDNSSearchDomain is a lowercase DNS name with at least one label
// before .coolify.internal.
func validDNSSearchDomain(domain string) bool {
	labels, ok := strings.CutSuffix(domain, dnsSearchZone)
	if len(domain) > 253 || !ok || labels == "" {
		return false
	}
	for _, label := range strings.Split(labels, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
