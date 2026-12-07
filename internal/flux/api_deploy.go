package flux

import (
	"context"
	"encoding/base64"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// The files of one deploy are at most 4 MiB, about 5.4 MiB as base64.
const workloadDeployBodyLimit = 8 * 1024 * 1024

// workloadDeploySpec is the container of a deploy, also the `deploy` of a
// desired set entry.
type workloadDeploySpec struct {
	Name                   string                  `json:"name"`
	Image                  string                  `json:"image"`
	Command                []string                `json:"command,default"`
	Environment            map[string]string       `json:"environment,default"`
	Ports                  []deployPort            `json:"ports,default"`
	Labels                 map[string]string       `json:"labels,default"`
	RestartPolicy          string                  `json:"restart_policy"`
	NetworkName            string                  `json:"network_name,default"`
	NetworkSubnet          string                  `json:"network_subnet,default"`
	ContainerIP            string                  `json:"container_ip,default"`
	DNSServer              string                  `json:"dns_server,default"`
	CPULimit               *float64                `json:"cpu_limit"`
	CPUReservation         *float64                `json:"cpu_reservation"`
	MemoryLimitBytes       *uint64                 `json:"memory_limit_bytes"`
	MemoryReservationBytes *uint64                 `json:"memory_reservation_bytes"`
	PullPolicy             string                  `json:"pull_policy,default"`
	Mounts                 []deployMount           `json:"mounts,default"`
	HealthCheck            *deployHealthCheck      `json:"health_check"`
	Secrets                map[string]deploySecret `json:"secrets,default"`
	RegistryUsername       string                  `json:"registry_username,default"`
	RegistryPassword       string                  `json:"registry_password,default"`
	DNSSearch              []string                `json:"dns_search,default"`
	Files                  []deployFile            `json:"files,default"`
	// Paths of `workload.container_socket.v1`. Sentinel validates them. The
	// socket gives the container root on the Node.
	ContainerSocketPaths []string `json:"container_socket_paths,default"`
	// The `user` of `workload.user.v1`. Sentinel validates it.
	User string `json:"user,default"`
	// The runtime options of `workload.runtime_options.v1` (decision 0028).
	// Sentinel validates them.
	ShmSizeBytes       *uint64        `json:"shm_size_bytes"`
	Ulimits            []deployUlimit `json:"ulimits,default"`
	Tmpfs              []deployTmpfs  `json:"tmpfs,default"`
	StopTimeoutSeconds *uint32        `json:"stop_timeout_seconds"`
	TTY                bool           `json:"tty,default"`
	StdinOpen          bool           `json:"stdin_open,default"`
	// CDI names of `workload.gpu.v1` (decision 0032). Sentinel checks them
	// against its CDI inventory.
	CDIDevices []string `json:"cdi_devices,default"`
	// The options of `workload.runtime_options.v2` (decision 0032). Sentinel
	// validates them.
	UserLabels      []deployUserLabel `json:"user_labels,default"`
	Init            bool              `json:"init,default"`
	ReadOnly        bool              `json:"read_only,default"`
	PidsLimit       *int64            `json:"pids_limit"`
	Hostname        string            `json:"hostname,default"`
	Entrypoint      []string          `json:"entrypoint,default"`
	ExtraHosts      []deployHost      `json:"extra_hosts,default"`
	CapAdd          []string          `json:"cap_add,default"`
	CapDrop         []string          `json:"cap_drop,default"`
	NoNewPrivileges bool              `json:"no_new_privileges,default"`
	Sysctls         []deploySysctl    `json:"sysctls,default"`
}

// deployUserLabel is a user label of `workload.runtime_options.v2`, in the
// given order.
type deployUserLabel struct {
	Key   string `json:"key"`
	Value string `json:"value,default"`
}

type deployHost struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

type deploySysctl struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// deployUlimit is a ulimit of `workload.runtime_options.v1`; -1 is unlimited.
type deployUlimit struct {
	Name string `json:"name"`
	Soft int64  `json:"soft"`
	Hard int64  `json:"hard"`
}

// deployTmpfs is a tmpfs mount; a size of 0 keeps the Podman default.
type deployTmpfs struct {
	Path      string `json:"path"`
	SizeBytes uint64 `json:"size_bytes,default"`
}

// deployFile is a file of `workload.files.v1`. Sentinel validates the path,
// mode, and sizes.
type deployFile struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64,default"`
	Mode          string `json:"mode,default"`
	Directory     bool   `json:"directory,default"`
}

type deployMount struct {
	VolumeName    string `json:"volume_name"`
	ContainerPath string `json:"container_path"`
	ReadOnly      bool   `json:"read_only,default"`
}

type deployHealthCheck struct {
	Command            string `json:"command"`
	IntervalSeconds    uint32 `json:"interval_seconds"`
	TimeoutSeconds     uint32 `json:"timeout_seconds"`
	Retries            uint32 `json:"retries"`
	StartPeriodSeconds uint32 `json:"start_period_seconds"`
}

type deployPort struct {
	HostIP        *string `json:"host_ip"`
	HostPort      *uint32 `json:"host_port"`
	ContainerPort uint32  `json:"container_port"`
	Protocol      string  `json:"protocol"`
}

// deploySecret is the value of a secret file, or the value with the owner
// and the mode of the file (`workload.secrets.owner.v1`). An unset field
// keeps the Podman default.
type deploySecret struct {
	Value string  `json:"value"`
	UID   *uint32 `json:"uid"`
	GID   *uint32 `json:"gid"`
	Mode  *uint32 `json:"mode"`
}

func (*deploySecret) untaggedName() string { return "DeploySecret" }

// decodeUntagged takes a string or an object; serde does not match the
// struct variant of an untagged enum to an array.
func (s *deploySecret) decodeUntagged(raw []byte) bool {
	if raw[0] == '[' {
		return false
	}
	if raw[0] == '"' {
		*s = deploySecret{}
		return decodeContent(raw, reflect.ValueOf(&s.Value).Elem()) == nil
	}
	type file deploySecret
	var decoded file
	if decodeContent(raw, reflect.ValueOf(&decoded).Elem()) != nil {
		return false
	}
	*s = deploySecret(decoded)
	return true
}

// workloadPullPolicy validates a workload image pull policy. The default
// (`missing`) is canonicalized to an empty string so default deploy commands
// encode exactly as they did before the field existed, keeping command
// journal replay stable.
func workloadPullPolicy(value string) (string, error) {
	switch value {
	case "", "missing":
		return "", nil
	case "newer", "always":
		return value, nil
	}
	return "", newAPIError(http.StatusUnprocessableEntity, "invalid pull policy")
}

// deployFiles decodes the files of a deploy. A file is at most 1 MiB, so a
// longer encoding is refused before it is decoded.
func deployFiles(files []deployFile) ([]*v1.WorkloadFile, error) {
	const maxFiles = 64
	const maxEncodedBytes = (1024*1024 + 2) / 3 * 4
	if len(files) > maxFiles {
		return nil, newAPIError(http.StatusUnprocessableEntity, "too many files")
	}
	result := make([]*v1.WorkloadFile, 0, len(files))
	for _, file := range files {
		if len(file.ContentBase64) > maxEncodedBytes {
			return nil, newAPIError(http.StatusUnprocessableEntity, "a file is too large")
		}
		content, err := decodeBase64Strict(base64.StdEncoding, file.ContentBase64)
		if err != nil {
			return nil, newAPIError(http.StatusUnprocessableEntity, "invalid file content")
		}
		result = append(result, &v1.WorkloadFile{
			Path:      file.Path,
			Content:   content,
			Mode:      file.Mode,
			Directory: file.Directory,
		})
	}
	return result, nil
}

// deployRequest converts the container of a deploy to the protocol, with the
// capabilities that its fields need on top of `workload.deploy.v1`.
func deployRequest(spec *workloadDeploySpec) (*v1.WorkloadDeployRequest, []string, error) {
	pullPolicy, err := workloadPullPolicy(spec.PullPolicy)
	if err != nil {
		return nil, nil, err
	}
	files, err := deployFiles(spec.Files)
	if err != nil {
		return nil, nil, err
	}
	secrets := make([]*v1.WorkloadSecret, 0, len(spec.Secrets))
	secretOwners := false
	for _, key := range sortedKeys(spec.Secrets) {
		secret := spec.Secrets[key]
		secrets = append(secrets, &v1.WorkloadSecret{Key: key, Value: secret.Value, Uid: secret.UID, Gid: secret.GID, Mode: secret.Mode})
		secretOwners = secretOwners || secret.UID != nil || secret.GID != nil || secret.Mode != nil
	}
	var needed []string
	need := func(condition bool, capability string) {
		if condition {
			needed = append(needed, capability)
		}
	}
	need(len(spec.DNSSearch) > 0, protocol.CapabilityWorkloadDNSSearch)
	need(len(files) > 0, protocol.CapabilityWorkloadFiles)
	need(len(spec.ContainerSocketPaths) > 0, protocol.CapabilityWorkloadContainerSocket)
	need(spec.User != "", protocol.CapabilityWorkloadUser)
	need(spec.ShmSizeBytes != nil || len(spec.Ulimits) > 0 || len(spec.Tmpfs) > 0 ||
		spec.StopTimeoutSeconds != nil || spec.TTY || spec.StdinOpen,
		protocol.CapabilityWorkloadRuntimeOptions)
	need(len(spec.UserLabels) > 0 || spec.Init || spec.ReadOnly || spec.PidsLimit != nil ||
		spec.Hostname != "" || len(spec.Entrypoint) > 0 || len(spec.ExtraHosts) > 0 ||
		len(spec.CapAdd) > 0 || len(spec.CapDrop) > 0 || spec.NoNewPrivileges || len(spec.Sysctls) > 0,
		protocol.CapabilityWorkloadRuntimeOptionsV2)
	need(len(spec.CDIDevices) > 0, protocol.CapabilityWorkloadGPU)
	need(secretOwners, protocol.CapabilityWorkloadSecretsOwner)

	deploy := &v1.WorkloadDeployRequest{
		Name:                   spec.Name,
		Image:                  spec.Image,
		Command:                spec.Command,
		RestartPolicy:          spec.RestartPolicy,
		NetworkName:            spec.NetworkName,
		NetworkSubnet:          spec.NetworkSubnet,
		ContainerIp:            spec.ContainerIP,
		DnsServer:              spec.DNSServer,
		CpuLimit:               spec.CPULimit,
		CpuReservation:         spec.CPUReservation,
		MemoryLimitBytes:       spec.MemoryLimitBytes,
		MemoryReservationBytes: spec.MemoryReservationBytes,
		PullPolicy:             pullPolicy,
		Secrets:                secrets,
		RegistryUsername:       spec.RegistryUsername,
		RegistryPassword:       spec.RegistryPassword,
		DnsSearch:              spec.DNSSearch,
		Files:                  files,
		ContainerSocketPaths:   spec.ContainerSocketPaths,
		User:                   spec.User,
		ShmSizeBytes:           spec.ShmSizeBytes,
		StopTimeoutSeconds:     spec.StopTimeoutSeconds,
		Tty:                    spec.TTY,
		StdinOpen:              spec.StdinOpen,
		CdiDevices:             spec.CDIDevices,
		Init:                   spec.Init,
		ReadOnly:               spec.ReadOnly,
		PidsLimit:              spec.PidsLimit,
		Hostname:               spec.Hostname,
		Entrypoint:             spec.Entrypoint,
		CapAdd:                 spec.CapAdd,
		CapDrop:                spec.CapDrop,
		NoNewPrivileges:        spec.NoNewPrivileges,
	}
	for _, key := range sortedKeys(spec.Environment) {
		deploy.Environment = append(deploy.Environment, &v1.WorkloadEnvironmentVariable{Key: key, Value: spec.Environment[key]})
	}
	for _, key := range sortedKeys(spec.Labels) {
		deploy.Labels = append(deploy.Labels, &v1.WorkloadLabel{Key: key, Value: spec.Labels[key]})
	}
	for _, port := range spec.Ports {
		deploy.Ports = append(deploy.Ports, &v1.ContainerPort{
			HostIp:        port.HostIP,
			HostPort:      port.HostPort,
			ContainerPort: port.ContainerPort,
			Protocol:      port.Protocol,
		})
	}
	for _, mount := range spec.Mounts {
		deploy.Mounts = append(deploy.Mounts, &v1.WorkloadVolumeMount{
			VolumeName:    mount.VolumeName,
			ContainerPath: mount.ContainerPath,
			ReadOnly:      mount.ReadOnly,
		})
	}
	if check := spec.HealthCheck; check != nil {
		deploy.HealthCheck = &v1.WorkloadHealthCheck{
			Command:            check.Command,
			IntervalSeconds:    check.IntervalSeconds,
			TimeoutSeconds:     check.TimeoutSeconds,
			Retries:            check.Retries,
			StartPeriodSeconds: check.StartPeriodSeconds,
		}
	}
	for _, ulimit := range spec.Ulimits {
		deploy.Ulimits = append(deploy.Ulimits, &v1.WorkloadUlimit{Name: ulimit.Name, Soft: ulimit.Soft, Hard: ulimit.Hard})
	}
	for _, tmpfs := range spec.Tmpfs {
		deploy.Tmpfs = append(deploy.Tmpfs, &v1.WorkloadTmpfs{Path: tmpfs.Path, SizeBytes: tmpfs.SizeBytes})
	}
	for _, label := range spec.UserLabels {
		deploy.UserLabels = append(deploy.UserLabels, &v1.WorkloadLabel{Key: label.Key, Value: label.Value})
	}
	for _, host := range spec.ExtraHosts {
		deploy.ExtraHosts = append(deploy.ExtraHosts, &v1.WorkloadHost{Name: host.Name, Ip: host.IP})
	}
	for _, sysctl := range spec.Sysctls {
		deploy.Sysctls = append(deploy.Sysctls, &v1.WorkloadSysctl{Name: sysctl.Name, Value: sysctl.Value})
	}
	return deploy, needed, nil
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, strings.Compare)
	return keys
}

type workloadDeployRequest struct {
	ServerID  string             `json:"server_id"`
	CommandID string             `json:"command_id"`
	Spec      workloadDeploySpec `json:",flatten"`
}

type workloadDeployResponse struct {
	CommandID        string `json:"command_id"`
	ObservedAtUnixMs int64  `json:"observed_at_unix_ms"`
	RuntimeID        string `json:"runtime_id"`
	Name             string `json:"name"`
	Image            string `json:"image"`
}

func workloadDeploy(ctx context.Context, a *internalAPI, header http.Header, request *workloadDeployRequest) (any, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if err := validCommandRequest(request.ServerID, request.CommandID); err != nil {
		return nil, err
	}
	deploy, needed, err := deployRequest(&request.Spec)
	if err != nil {
		return nil, err
	}
	// An older Sentinel ignores the fields and would start the container
	// without its files, search domains, secret file owners, or socket.
	if err := a.requireCapabilities(request.ServerID, needed); err != nil {
		return nil, err
	}
	result, err := a.dispatch(ctx, request.ServerID, &v1.Command{
		CommandId:   request.CommandID,
		CommandType: protocol.CapabilityWorkloadDeploy,
		Payload:     &v1.Command_WorkloadDeploy{WorkloadDeploy: deploy},
	}, deployTimeout)
	if err != nil {
		return nil, err
	}
	deployed := result.GetWorkloadDeploy()
	if deployed == nil {
		return nil, errInvalidSentinelResponse
	}
	return workloadDeployResponse{
		CommandID:        request.CommandID,
		ObservedAtUnixMs: result.ObservedAtUnixMs,
		RuntimeID:        deployed.RuntimeId,
		Name:             deployed.Name,
		Image:            deployed.Image,
	}, nil
}
