package workload

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	succeeded        = controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED
	failed           = controlv1.CommandStatus_COMMAND_STATUS_FAILED
	lifecycleRestart = controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_RESTART
)

// fakePodman logs the first argument of each call and whether the stop
// marker of the last argument existed, fails while root/podman-fails exists,
// and prints a container ID for `run`.
func fakePodman(t *testing.T, root string) string {
	t.Helper()
	script := filepath.Join(root, "fake-podman")
	writeScript(t, script, fmt.Sprintf("#!/bin/sh\nfor last in \"$@\"; do :; done\nif [ -e '%[1]s/var/lib/coolify/workloads/stopped/'\"$last\"'.stopped' ]; then marker=present; else marker=absent; fi\necho \"$1 $marker\" >> '%[1]s/podman.log'\nif [ -e '%[1]s/podman-fails' ]; then echo 'podman failed' >&2; exit 125; fi\nif [ \"$1\" = run ]; then echo 0123abcd; fi\n", root))
	return script
}

func writeScript(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

// workloadExecutor is the serial executor of a node in a temporary root
// that runs podman, with the workload handlers.
func workloadExecutor(t *testing.T, podman func(root string) string) (*control.Executor, string) {
	t.Helper()
	node := controltest.NewNode(t)
	if podman != nil {
		node.Podman = podman(node.Root)
	}
	controltest.NewAgent(t, node, newUnit(node).features())
	return node.Commands, node.Root
}

func lifecycleCommand(id, name string, action controlv1.WorkloadLifecycleAction) *controlv1.Command {
	command := controltest.Command(id, protocol.CapabilityWorkloadLifecycle)
	command.CreatedAtUnixMs = 1
	command.Payload = &controlv1.Command_WorkloadLifecycle{WorkloadLifecycle: &controlv1.WorkloadLifecycleRequest{Name: name, Action: action}}
	return command
}

func deployCommand(id string, request *controlv1.WorkloadDeployRequest) *controlv1.Command {
	command := controltest.Command(id, protocol.CapabilityWorkloadDeploy)
	command.CreatedAtUnixMs = 1
	command.Payload = &controlv1.Command_WorkloadDeploy{WorkloadDeploy: request}
	return command
}

func alpineDeploy(name string) *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{Name: name, Image: "docker.io/library/alpine:latest", RestartPolicy: "unless-stopped"}
}

func podmanLog(t *testing.T, root string) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(root, "podman.log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	lines := rustLines(string(content))
	if lines == nil {
		lines = []string{}
	}
	return lines
}

func stopMarker(root, name string) string {
	return filepath.Join(root, "var/lib/coolify/workloads/stopped", name+".stopped")
}

func deployArguments(t *testing.T, root string, request *controlv1.WorkloadDeployRequest) []string {
	t.Helper()
	deploy, err := podmanDeployArgs(root, request)
	if err != nil {
		t.Fatal(err)
	}
	return deploy.arguments
}

func refusedDeploy(t *testing.T, root string, request *controlv1.WorkloadDeployRequest) string {
	t.Helper()
	_, err := podmanDeployArgs(root, request)
	if err == nil {
		t.Fatalf("%v is accepted", request)
	}
	return err.Error()
}

func TestPassesDnsSearchDomainsOfTheCoolifyZone(t *testing.T) {
	deploy := func(domains ...string) (*podmanDeploy, error) {
		return podmanDeployArgs("/", &controlv1.WorkloadDeployRequest{
			Name:          "coolify-web",
			Image:         "alpine",
			RestartPolicy: "no",
			DnsServer:     "10.240.0.2",
			DnsSearch:     domains,
		})
	}
	result, err := deploy("shop.coolify.internal", "a.b-c.coolify.internal")
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"--dns-search", "shop.coolify.internal"}, {"--dns-search", "a.b-c.coolify.internal"}, {"--restart", "no"}} {
		if !hasPair(result.arguments, pair[0], pair[1]) {
			t.Fatal(pair, result.arguments)
		}
	}
	if without, _ := deploy(); slices.Contains(without.arguments, "--dns-search") {
		t.Fatal(without.arguments)
	}
	if _, err := deploy(repeat("s1.coolify.internal", 6)...); err != nil {
		t.Fatal(err)
	}
	if _, err := deploy(repeat("s1.coolify.internal", 7)...); err == nil {
		t.Fatal("seven search domains are accepted")
	}
	for _, invalid := range []string{
		"coolify.internal",
		".coolify.internal",
		"shop.example.com",
		"Shop.coolify.internal",
		"-shop.coolify.internal",
		"shop-.coolify.internal",
		"sh op.coolify.internal",
		"a..coolify.internal",
		"shop.coolify.internal.",
		"--privileged.coolify.internal",
		strings.Repeat("a", 64) + ".coolify.internal",
		"",
	} {
		if _, err := deploy(invalid); err == nil {
			t.Fatalf("%q must be rejected", invalid)
		}
	}
}

func TestDeployWritesWorkloadFilesAndRemoveDeletesThem(t *testing.T) {
	executor, root := workloadExecutor(t, func(root string) string {
		script := filepath.Join(root, "fake-podman")
		writeScript(t, script, fmt.Sprintf("#!/bin/sh\necho \"$@\" >> '%s/podman.log'\nif [ \"$1\" = run ]; then echo 0123abcd; fi\n", root))
		return script
	})
	request := alpineDeploy("coolify-p1test-main")
	request.RestartPolicy = "no"
	request.Files = []*controlv1.WorkloadFile{
		{Path: "/etc/app.conf", Content: []byte("secret=value"), Mode: "0600"},
		{Path: "/data", Directory: true},
	}
	execution := executor.Execute(deployCommand("deploy-files", request), true)
	assertEqual(t, execution.Result.GetStatus(), succeeded, execution.Result)
	base := filepath.Join(root, "var/lib/coolify/workload-files/coolify-p1test-main")
	assertEqual(t, readFile(t, filepath.Join(base, "etc/app.conf")), "secret=value")
	if info, err := os.Stat(filepath.Join(base, "data")); err != nil || !info.IsDir() {
		t.Fatal("the directory is missing", err)
	}
	log := readFile(t, filepath.Join(root, "podman.log"))
	if !strings.Contains(log, fmt.Sprintf("--mount type=bind,source=%s/etc/app.conf,target=/etc/app.conf", base)) {
		t.Fatal(log)
	}
	if strings.Contains(log, "secret=value") {
		t.Fatal("the file content is in the arguments")
	}

	execution = executor.Execute(lifecycleCommand("remove-files", "coolify-p1test-main", lifecycleRemove), true)
	assertEqual(t, execution.Result.GetStatus(), succeeded, execution.Result)
	if exists(base) {
		t.Fatal("the files are not removed")
	}
}

func TestBuildsShellFreePodmanDeployArguments(t *testing.T) {
	request := &controlv1.WorkloadDeployRequest{
		Name:                   "coolify-test-web",
		Image:                  "docker.io/library/alpine:latest",
		Command:                []string{"sleep", "3600"},
		Environment:            []*controlv1.WorkloadEnvironmentVariable{{Key: "APP_ENV", Value: "production"}},
		Ports:                  []*controlv1.ContainerPort{{HostIp: ptr("127.0.0.1"), HostPort: ptr(uint32(18080)), ContainerPort: 8080, Protocol: "tcp"}},
		Labels:                 []*controlv1.WorkloadLabel{workloadLabel("coolify.managed", "true")},
		RestartPolicy:          "unless-stopped",
		NetworkName:            "coolify-node-1",
		NetworkSubnet:          "100.64.0.0/24",
		ContainerIp:            "100.64.0.2",
		DnsServer:              "10.240.0.2",
		CpuLimit:               ptr(2.5),
		CpuReservation:         ptr(1.25),
		MemoryLimitBytes:       ptr(uint64(1_073_741_824)),
		MemoryReservationBytes: ptr(uint64(536_870_912)),
		PullPolicy:             "newer",
		DnsSearch:              []string{"web.coolify.internal"},
	}
	deploy, err := podmanDeployArgs("/", request)
	if err != nil {
		t.Fatal(err)
	}
	arguments := deploy.arguments
	assertEqual(t, arguments[0], "run")
	for _, pair := range [][2]string{
		{"--name", "coolify-test-web"},
		{"--network", "coolify-node-1"},
		{"--pull", "newer"},
		{"--ip", "100.64.0.2"},
		// The MAC follows the address, so neighbor caches stay valid across restarts.
		{"--mac-address", "02:42:64:40:00:02"},
		{"--dns", "10.240.0.2"},
		{"--cpus", "2.5"},
		{"--cpu-shares", "1280"},
		{"--memory", "1073741824b"},
		{"--memory-reservation", "536870912b"},
		{"--env", "APP_ENV"},
		{"--publish", "127.0.0.1:18080:8080/tcp"},
		{"--label", "coolify.managed=true"},
	} {
		if !hasPair(arguments, pair[0], pair[1]) {
			t.Fatal(pair, arguments)
		}
	}
	for _, argument := range arguments {
		if strings.Contains(argument, "production") {
			t.Fatal("the value is in the arguments")
		}
	}
	assertEqual(t, deploy.environment, []string{"APP_ENV=production"})
	assertEqual(t, arguments[len(arguments)-3:], []string{"docker.io/library/alpine:latest", "sleep", "3600"})
}

func TestGivesTheRuntimeOptionsV2InAFixedOrder(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/cdi/nvidia.yaml"), "kind: nvidia.com/gpu\ndevices:\n- name: \"0\"\n- name: all\n")
	base := func() *controlv1.WorkloadDeployRequest {
		return &controlv1.WorkloadDeployRequest{
			Name:               "coolify-test-web",
			Image:              "docker.io/library/alpine:latest",
			Command:            []string{"serve"},
			RestartPolicy:      "no",
			Labels:             []*controlv1.WorkloadLabel{workloadLabel("coolify.managed", "true")},
			UserLabels:         []*controlv1.WorkloadLabel{workloadLabel("traefik.enable", "true"), workloadLabel("com.example/team", "web")},
			StopTimeoutSeconds: ptr(uint32(30)),
			Init:               true,
			ReadOnly:           true,
			PidsLimit:          ptr(int64(-1)),
			Hostname:           "web-1",
			ExtraHosts:         []*controlv1.WorkloadHost{extraHost("db.example.com", "10.0.0.5"), extraHost("v6.example.com", "2001:db8:0:0::1")},
			Entrypoint:         []string{"/bin/sh", "-c", `echo "a b"`},
			CapDrop:            []string{"ALL"},
			CapAdd:             []string{"NET_BIND_SERVICE"},
			NoNewPrivileges:    true,
			Sysctls:            []*controlv1.WorkloadSysctl{sysctl("net.core.somaxconn", "4096")},
			CdiDevices:         []string{"nvidia.com/gpu=0"},
		}
	}
	arguments := deployArguments(t, root, base())
	start := slices.Index(arguments, "--label")
	assertEqual(t, arguments[start:start+6], []string{
		"--label", "traefik.enable=true",
		"--label", "com.example/team=web",
		"--label", "coolify.managed=true",
	})
	start = slices.Index(arguments, "--stop-timeout")
	assertEqual(t, arguments[start:], []string{
		"--stop-timeout", "30",
		"--init",
		"--read-only",
		"--pids-limit", "-1",
		"--hostname", "web-1",
		"--add-host", "db.example.com:10.0.0.5",
		"--add-host", "v6.example.com:2001:db8::1",
		"--entrypoint", `["/bin/sh","-c","echo \"a b\""]`,
		"--cap-drop", "ALL",
		"--cap-add", "NET_BIND_SERVICE",
		"--security-opt", "no-new-privileges",
		"--sysctl", "net.core.somaxconn=4096",
		"--device", "nvidia.com/gpu=0",
		"docker.io/library/alpine:latest",
		"serve",
	})

	refused := func(change func(*controlv1.WorkloadDeployRequest)) string {
		request := base()
		change(request)
		return refusedDeploy(t, root, request)
	}
	assertEqual(t, refused(func(r *controlv1.WorkloadDeployRequest) { r.CapAdd = []string{"SYS_ADMIN"} }), "The capability SYS_ADMIN is not allowed.")
	assertEqual(t, refused(func(r *controlv1.WorkloadDeployRequest) { r.CdiDevices = []string{"nvidia.com/gpu=1"} }), "The GPU device nvidia.com/gpu=1 is not in the CDI specs of the Node.")
	assertEqual(t, refused(func(r *controlv1.WorkloadDeployRequest) {
		r.UserLabels = []*controlv1.WorkloadLabel{workloadLabel("coolify.workload", "other")}
	}), "The label key coolify.workload is reserved.")
}

func TestRefusesPodmanLabelKeysInTheLabels(t *testing.T) {
	for _, key := range []string{"io.containers.autoupdate", "IO.Containers.autoupdate", "io.podman.annotations.label", "PODMAN_SYSTEMD_UNIT"} {
		request := &controlv1.WorkloadDeployRequest{
			Name:          "coolify-test-web",
			Image:         "alpine",
			RestartPolicy: "no",
			Labels:        []*controlv1.WorkloadLabel{workloadLabel(key, "x")},
		}
		assertEqual(t, refusedDeploy(t, "/", request), "The label key "+key+" is reserved.")
	}
}

func TestValidatesTheExistingPodmanNetworkSubnet(t *testing.T) {
	correct := `[{"name":"coolify-node-1","subnets":[{"subnet":"100.64.0.0/24","gateway":"100.64.0.1"}]}]`
	wrong := `[{"name":"coolify-node-1","subnets":[{"subnet":"100.65.0.0/24"}]}]`
	if !networkInspectHasSubnet([]byte(correct), "100.64.0.0/24") {
		t.Fatal("the correct subnet is refused")
	}
	if networkInspectHasSubnet([]byte(wrong), "100.64.0.0/24") || networkInspectHasSubnet([]byte("not-json"), "100.64.0.0/24") {
		t.Fatal("a wrong subnet is accepted")
	}
}

func TestRejectsUnsafeOrOversizedDeployRequests(t *testing.T) {
	request := func(name, image string) *controlv1.WorkloadDeployRequest {
		return &controlv1.WorkloadDeployRequest{Name: name, Image: image, RestartPolicy: "unless-stopped"}
	}
	refusedDeploy(t, "/", request("bad name", "alpine"))
	refusedDeploy(t, "/", request("safe-name", ""))
	refusedDeploy(t, "/", request("safe-name", "alpine;rm"))
}

func TestUsesTheRequestedImagePullPolicy(t *testing.T) {
	request := func(pullPolicy string) *controlv1.WorkloadDeployRequest {
		return &controlv1.WorkloadDeployRequest{
			Name:          "safe-name",
			Image:         "docker.io/library/nginx:latest",
			RestartPolicy: "unless-stopped",
			PullPolicy:    pullPolicy,
		}
	}
	pull := func(pullPolicy string) string {
		arguments := deployArguments(t, "/", request(pullPolicy))
		count := 0
		for _, argument := range arguments {
			if argument == "--pull" {
				count++
			}
		}
		assertEqual(t, count, 1)
		return arguments[slices.Index(arguments, "--pull")+1]
	}
	assertEqual(t, pull(""), "missing")
	assertEqual(t, pull("missing"), "missing")
	assertEqual(t, pull("newer"), "newer")
	assertEqual(t, pull("always"), "always")
	for _, invalid := range []string{"never", "Newer", "newer --privileged", " always"} {
		refusedDeploy(t, "/", request(invalid))
	}
}

func TestRejectsInvalidWorkloadResourceSettings(t *testing.T) {
	request := func(cpuLimit, cpuReservation *float64, memoryLimit, memoryReservation *uint64) *controlv1.WorkloadDeployRequest {
		return &controlv1.WorkloadDeployRequest{
			Name:                   "safe-name",
			Image:                  "docker.io/library/alpine:latest",
			RestartPolicy:          "unless-stopped",
			CpuLimit:               cpuLimit,
			CpuReservation:         cpuReservation,
			MemoryLimitBytes:       memoryLimit,
			MemoryReservationBytes: memoryReservation,
		}
	}
	refusedDeploy(t, "/", request(ptr(0.0), nil, nil, nil))
	refusedDeploy(t, "/", request(ptr(math.NaN()), nil, nil, nil))
	refusedDeploy(t, "/", request(ptr(1.0), ptr(2.0), nil, nil))
	refusedDeploy(t, "/", request(nil, nil, ptr(uint64(1024)), ptr(uint64(2048))))
	refusedDeploy(t, "/", request(nil, nil, ptr(uint64(0)), nil))
}

func TestBuildsShellFreePodmanLifecycleArguments(t *testing.T) {
	args := func(action controlv1.WorkloadLifecycleAction, timeout *uint32) []string {
		arguments, err := podmanLifecycleArgs(&controlv1.WorkloadLifecycleRequest{Name: "coolify-test-web", Action: action, StopTimeoutSeconds: timeout})
		if err != nil {
			t.Fatal(err)
		}
		return arguments
	}
	assertEqual(t, args(lifecycleStart, nil), []string{"start", "coolify-test-web"})
	assertEqual(t, args(lifecycleStop, nil), []string{"stop", "coolify-test-web"})
	assertEqual(t, args(lifecycleRestart, nil), []string{"restart", "coolify-test-web"})
	assertEqual(t, args(lifecycleRemove, nil), []string{"rm", "--force", "coolify-test-web"})
	// An explicit stop timeout applies to stop, restart, and remove. Without
	// one, Podman uses the stop timeout of the container.
	thirty := ptr(uint32(30))
	assertEqual(t, args(lifecycleStop, thirty), []string{"stop", "--time", "30", "coolify-test-web"})
	assertEqual(t, args(lifecycleRestart, thirty), []string{"restart", "--time", "30", "coolify-test-web"})
	assertEqual(t, args(lifecycleRemove, thirty), []string{"rm", "--force", "--time", "30", "coolify-test-web"})
}

func TestRejectsUnsafeWorkloadLifecycleRequests(t *testing.T) {
	if _, err := podmanLifecycleArgs(&controlv1.WorkloadLifecycleRequest{Name: "bad name", Action: lifecycleStart}); err == nil {
		t.Fatal("an unsafe name is accepted")
	}
	if _, err := podmanLifecycleArgs(&controlv1.WorkloadLifecycleRequest{Name: "coolify-safe"}); err == nil {
		t.Fatal("an unspecified action is accepted")
	}
}

func TestWorkloadCommandsKeepADurableStopMarker(t *testing.T) {
	executor, root := workloadExecutor(t, func(root string) string { return fakePodman(t, root) })
	marker := stopMarker(root, "coolify-web")
	run := func(command *controlv1.Command) {
		t.Helper()
		execution := executor.Execute(command, true)
		assertEqual(t, execution.Result.GetStatus(), succeeded, execution.Result)
	}

	run(lifecycleCommand("stop-1", "coolify-web", lifecycleStop))
	if !exists(marker) {
		t.Fatal("a stop writes the marker")
	}
	run(lifecycleCommand("start-1", "coolify-web", lifecycleStart))
	if exists(marker) {
		t.Fatal("a start removes the marker")
	}

	run(lifecycleCommand("stop-2", "coolify-web", lifecycleStop))
	run(lifecycleCommand("restart-1", "coolify-web", lifecycleRestart))
	if exists(marker) {
		t.Fatal("a restart removes the marker")
	}

	run(lifecycleCommand("stop-3", "coolify-web", lifecycleStop))
	run(lifecycleCommand("remove-1", "coolify-web", lifecycleRemove))
	if exists(marker) {
		t.Fatal("a remove removes the marker")
	}

	run(lifecycleCommand("stop-4", "coolify-web", lifecycleStop))
	run(deployCommand("deploy-1", alpineDeploy("coolify-web")))
	if exists(marker) {
		t.Fatal("a deploy removes the marker")
	}

	// The marker exists while Podman stops the workload, and is removed only
	// after Podman started, restarted or removed it.
	assertEqual(t, podmanLog(t, root), []string{
		"stop present",
		"start present",
		"stop present",
		"restart present",
		"stop present",
		"rm present",
		// A remove also deletes the secrets of the container.
		"secret absent",
		"stop present",
		"run absent",
		// A deploy deletes the secrets that the new revision does not use.
		"secret absent",
	})

	// Other workloads keep their own markers.
	run(lifecycleCommand("stop-5", "coolify-api", lifecycleStop))
	run(lifecycleCommand("start-2", "coolify-web", lifecycleStart))
	if !exists(stopMarker(root, "coolify-api")) {
		t.Fatal("the marker of another workload is removed")
	}
}

func TestFailedWorkloadCommandsLeaveThePriorStopIntent(t *testing.T) {
	executor, root := workloadExecutor(t, func(root string) string { return fakePodman(t, root) })
	marker := stopMarker(root, "coolify-web")
	fails := filepath.Join(root, "podman-fails")
	status := func(command *controlv1.Command) controlv1.CommandStatus {
		return executor.Execute(command, true).Result.GetStatus()
	}

	// A failed stop of a running workload removes the marker it created.
	writeFile(t, fails, "")
	assertEqual(t, status(lifecycleCommand("stop-1", "coolify-web", lifecycleStop)), failed)
	if exists(marker) {
		t.Fatal("a failed stop keeps the marker it created")
	}
	assertEqual(t, podmanLog(t, root), []string{"stop present"})

	// A failed stop of a workload already stopped on purpose keeps the marker.
	if err := os.Remove(fails); err != nil {
		t.Fatal(err)
	}
	status(lifecycleCommand("stop-2", "coolify-web", lifecycleStop))
	writeFile(t, fails, "")
	assertEqual(t, status(lifecycleCommand("stop-3", "coolify-web", lifecycleStop)), failed)
	if !exists(marker) {
		t.Fatal("a failed stop removes the prior marker")
	}

	// Failed starts and deploys keep it too.
	assertEqual(t, status(lifecycleCommand("start-1", "coolify-web", lifecycleStart)), failed)
	assertEqual(t, status(deployCommand("deploy-1", alpineDeploy("coolify-web"))), failed)
	if !exists(marker) {
		t.Fatal("a failed start or deploy removes the marker")
	}
}

func TestWorkloadCommandsRejectNamesThatCannotBeAStopMarker(t *testing.T) {
	executor, root := workloadExecutor(t, func(root string) string { return fakePodman(t, root) })
	for index, name := range []string{"..", ".", ".hidden", "-web", "a/b", "", "bad name"} {
		stop := executor.Execute(lifecycleCommand("stop-"+strconv.Itoa(index), name, lifecycleStop), true)
		deploy := executor.Execute(deployCommand("deploy-"+strconv.Itoa(index), alpineDeploy(name)), true)
		if stop.Result.GetStatus() == succeeded || deploy.Result.GetStatus() == succeeded {
			t.Fatalf("%q is accepted", name)
		}
	}
	assertEqual(t, podmanLog(t, root), []string{})
	if exists(filepath.Join(root, "var/lib/coolify/workloads")) {
		t.Fatal("a refused command wrote state")
	}
}

func TestContainerMacAddressesAreStableLocallyAdministeredAndUniquePerAddress(t *testing.T) {
	mac := containerMACAddress(netip.MustParseAddr("100.64.3.254"))
	assertEqual(t, mac, "02:42:64:40:03:fe")
	assertEqual(t, mac, containerMACAddress(netip.MustParseAddr("100.64.3.254")))
	if mac == containerMACAddress(netip.MustParseAddr("100.64.3.253")) {
		t.Fatal("two addresses share a MAC")
	}
	// Locally administered unicast: bit 1 of the first octet set, bit 0 clear.
	first, err := strconv.ParseUint(mac[:2], 16, 8)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, first&0b11, uint64(0b10))
}

func TestPassesAnyPodmanEnvironmentVariableAndRejectsUnpassableOnes(t *testing.T) {
	variable := func(key, value string) *controlv1.WorkloadEnvironmentVariable {
		return &controlv1.WorkloadEnvironmentVariable{Key: key, Value: value}
	}
	request := func(environment ...*controlv1.WorkloadEnvironmentVariable) *controlv1.WorkloadDeployRequest {
		return &controlv1.WorkloadDeployRequest{
			Name:          "coolify-test-web",
			Image:         "docker.io/library/alpine:latest",
			RestartPolicy: "unless-stopped",
			Environment:   environment,
		}
	}
	longValue := strings.Repeat("x", 10_000)
	environment := []*controlv1.WorkloadEnvironmentVariable{
		variable("app.name", "demo"),
		variable("1BAD", longValue),
		variable("PATH", "/app/bin"),
		variable("http_proxy", "http://proxy:3128"),
		variable("SECRET*", "literal"),
	}
	for index := range 300 {
		environment = append(environment, variable(fmt.Sprintf("VAR_%d", index), "value"))
	}
	deploy, err := podmanDeployArgs("/", request(environment...))
	if err != nil {
		t.Fatal(err)
	}

	// Values go to Podman's process environment, not to its world-readable argument list.
	if !hasPair(deploy.arguments, "--env", "app.name") || !hasPair(deploy.arguments, "--env", "1BAD") {
		t.Fatal(deploy.arguments)
	}
	for _, argument := range deploy.arguments {
		if strings.Contains(argument, longValue) {
			t.Fatal("the value is in the arguments")
		}
	}
	if !slices.Contains(deploy.environment, "app.name=demo") || !slices.Contains(deploy.environment, "1BAD="+longValue) {
		t.Fatal("the values are not in the environment")
	}
	// Names that Podman reads itself, and wildcard names, stay inline.
	for _, inline := range []string{"PATH=/app/bin", "http_proxy=http://proxy:3128", "SECRET*=literal"} {
		if !hasPair(deploy.arguments, "--env", inline) {
			t.Fatal(inline, deploy.arguments)
		}
	}
	for _, entry := range deploy.environment {
		key, _, _ := strings.Cut(entry, "=")
		if slices.Contains([]string{"PATH", "http_proxy", "SECRET*"}, key) {
			t.Fatal(entry, "is in the environment")
		}
	}
	for _, invalid := range []*controlv1.WorkloadEnvironmentVariable{
		variable("", "x"),
		variable("A=B", "x"),
		variable("A\x00B", "x"),
		variable("A", "x\x00y"),
	} {
		refusedDeploy(t, "/", request(invalid))
	}
}

func TestHealthCheckAcceptsTheShellFormAndTheExecForm(t *testing.T) {
	commandOf := func(command string) (string, error) {
		arguments, err := podmanHealthArgs(&controlv1.WorkloadHealthCheck{Command: command, IntervalSeconds: 10, TimeoutSeconds: 5, Retries: 3})
		if err != nil {
			return "", err
		}
		return arguments[1], nil
	}
	shell, err := commandOf("curl -f http://localhost/")
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, shell, "curl -f http://localhost/")
	// The exec form runs without a shell; it is passed in a canonical form.
	exec, err := commandOf(`[ "/app/vikunja", "healthcheck" ]`)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, exec, `["/app/vikunja","healthcheck"]`)
	for _, invalid := range []string{"", "[]", `["/bin/x", ""]`, "[not json", `["a\u0000b"]`, "a\nb"} {
		if _, err := commandOf(invalid); err == nil {
			t.Fatalf("%q must be rejected", invalid)
		}
	}
	tooMany, _ := json.Marshal(repeat("x", 65))
	if _, err := commandOf(string(tooMany)); err == nil {
		t.Fatal("65 arguments are accepted")
	}
}

func TestNamesTheRefusedFieldOfAnInvalidDeploy(t *testing.T) {
	executor, _ := workloadExecutor(t, nil)
	request := &controlv1.WorkloadDeployRequest{
		Name:          "coolify-test-web",
		Image:         "docker.io/library/nginx:latest",
		RestartPolicy: "no",
		Ulimits:       []*controlv1.WorkloadUlimit{ulimit("nofiles", 1, 1)},
	}
	execution := executor.Execute(deployCommand("deploy-invalid", request), true)
	if execution.Accepted {
		t.Fatal("an invalid deploy is accepted")
	}
	assertEqual(t, controltest.Error(execution.Result).GetMessage(), "A ulimit name is invalid.")
}
