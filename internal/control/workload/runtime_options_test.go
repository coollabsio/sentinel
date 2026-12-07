package workload

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func optionsBase() *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{Name: "coolify-p1test-main"}
}

func ulimit(name string, soft, hard int64) *controlv1.WorkloadUlimit {
	return &controlv1.WorkloadUlimit{Name: name, Soft: soft, Hard: hard}
}

func tmpfs(path string, size uint64) *controlv1.WorkloadTmpfs {
	return &controlv1.WorkloadTmpfs{Path: path, SizeBytes: size}
}

func extraHost(name, ip string) *controlv1.WorkloadHost {
	return &controlv1.WorkloadHost{Name: name, Ip: ip}
}

func workloadLabel(key, value string) *controlv1.WorkloadLabel {
	return &controlv1.WorkloadLabel{Key: key, Value: value}
}

func TestAddsNothingWithoutAValue(t *testing.T) {
	if args, err := runtimeArgs(optionsBase()); err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
}

func TestGivesFixedPodmanOptions(t *testing.T) {
	request := optionsBase()
	request.ShmSizeBytes = ptr(uint64(256 * 1024 * 1024))
	request.Ulimits = []*controlv1.WorkloadUlimit{ulimit("nofile", 65_535, 65_535), ulimit("memlock", -1, -1)}
	request.Tmpfs = []*controlv1.WorkloadTmpfs{tmpfs("/tmp", 0), tmpfs("/var/cache/app", 64*1024*1024)}
	request.StopTimeoutSeconds = ptr(uint32(120))
	request.Tty = true
	request.StdinOpen = true
	args, err := runtimeArgs(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{
		"--shm-size", "268435456b",
		"--ulimit", "nofile=65535:65535",
		"--ulimit", "memlock=-1:-1",
		"--tmpfs", "/tmp",
		"--tmpfs", "/var/cache/app:size=67108864",
		"--stop-timeout", "120",
		"--tty",
		"--interactive",
	})
}

func TestLimitsMemorySizes(t *testing.T) {
	for _, bytes := range []uint64{0, maxMemoryBytes + 1} {
		request := optionsBase()
		request.ShmSizeBytes = ptr(bytes)
		_, err := runtimeArgs(request)
		assertError(t, err, "The shared memory size must be 1 byte to 16 GiB.")
	}
	request := optionsBase()
	request.MemoryLimitBytes = ptr(uint64(512 * 1024 * 1024))
	request.ShmSizeBytes = ptr(uint64(1024 * 1024 * 1024))
	_, err := runtimeArgs(request)
	assertError(t, err, "The shared memory size must not be larger than the memory limit of the container.")
	request = optionsBase()
	request.MemoryLimitBytes = ptr(uint64(512 * 1024 * 1024))
	request.Tmpfs = []*controlv1.WorkloadTmpfs{tmpfs("/tmp", 1024*1024*1024)}
	_, err = runtimeArgs(request)
	assertError(t, err, "A tmpfs size must not be larger than the memory limit of the container.")
}

func TestRejectsInvalidUlimits(t *testing.T) {
	var many []*controlv1.WorkloadUlimit
	for range 17 {
		many = append(many, ulimit("core", 0, 0))
	}
	for _, test := range []struct {
		ulimits []*controlv1.WorkloadUlimit
		err     string
	}{
		{[]*controlv1.WorkloadUlimit{ulimit("nofiles", 1, 1)}, "A ulimit name is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("as", 1, 1)}, "A ulimit name is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("", 1, 1)}, "A ulimit name is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("nofile=1:1 --privileged", 1, 1)}, "A ulimit name is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("nofile", 2, 1)}, "The ulimit nofile is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("nofile", -1, 10)}, "The ulimit nofile is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("nofile", -2, -1)}, "The ulimit nofile is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("nofile", 1, -5)}, "The ulimit nofile is invalid."},
		{[]*controlv1.WorkloadUlimit{ulimit("nofile", 1, 1), ulimit("nofile", 2, 2)}, "The ulimit nofile is set twice."},
		{many, "The workload has too many ulimits."},
	} {
		request := optionsBase()
		request.Ulimits = test.ulimits
		_, err := runtimeArgs(request)
		assertError(t, err, test.err)
	}
	request := optionsBase()
	request.Ulimits = []*controlv1.WorkloadUlimit{ulimit("nproc", 1024, -1)}
	args, err := runtimeArgs(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{"--ulimit", "nproc=1024:-1"})
}

func TestRejectsInvalidTmpfsMounts(t *testing.T) {
	for _, path := range []string{"tmp", "/", "/tmp/", "/tmp/../etc", "/dev/shm", "/proc/x", "/run/secrets", "/tmp:rw,exec", "/tmp,exec", "/tm\np"} {
		request := optionsBase()
		request.Tmpfs = []*controlv1.WorkloadTmpfs{tmpfs(path, 0)}
		_, err := runtimeArgs(request)
		assertError(t, err, "A tmpfs path is invalid.", path)
	}
	request := optionsBase()
	request.Tmpfs = []*controlv1.WorkloadTmpfs{tmpfs("/tmp", 0), tmpfs("/tmp", 0)}
	_, err := runtimeArgs(request)
	assertError(t, err, "The path /tmp is used twice.")
	request = optionsBase()
	request.Files = []*controlv1.WorkloadFile{{Path: "/etc/app", Directory: true}}
	request.Tmpfs = []*controlv1.WorkloadTmpfs{tmpfs("/etc/app", 0)}
	_, err = runtimeArgs(request)
	assertError(t, err, "The path /etc/app is used twice.")
	request = optionsBase()
	for index := range 9 {
		request.Tmpfs = append(request.Tmpfs, tmpfs(fmt.Sprintf("/t%d", index), 0))
	}
	_, err = runtimeArgs(request)
	assertError(t, err, "The workload has too many tmpfs mounts.")
}

func TestLimitsTheStopTimeout(t *testing.T) {
	for _, seconds := range []uint32{0, 601} {
		request := optionsBase()
		request.StopTimeoutSeconds = ptr(seconds)
		_, err := runtimeArgs(request)
		assertError(t, err, "The stop timeout must be 1 to 600 seconds.")
	}
	for _, seconds := range []uint32{1, 600} {
		request := optionsBase()
		request.StopTimeoutSeconds = ptr(seconds)
		args, err := runtimeArgs(request)
		if err != nil {
			t.Fatal(err)
		}
		assertEqual(t, args, []string{"--stop-timeout", strconv.Itoa(int(seconds))})
	}
}

func TestContainerArgsAddNothingWithoutAValue(t *testing.T) {
	if args, err := containerArgs(optionsBase()); err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
	if args, err := userLabelArgs(optionsBase()); err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
}

func TestLimitsTheProcesses(t *testing.T) {
	for _, limit := range []int64{-1, 1, maxPidsLimit} {
		request := optionsBase()
		request.PidsLimit = ptr(limit)
		args, err := containerArgs(request)
		if err != nil {
			t.Fatal(err)
		}
		assertEqual(t, args, []string{"--pids-limit", strconv.FormatInt(limit, 10)})
	}
	for _, limit := range []int64{0, -2, maxPidsLimit + 1} {
		request := optionsBase()
		request.PidsLimit = ptr(limit)
		_, err := containerArgs(request)
		assertError(t, err, "The process limit must be -1 or 1 to 4194304.")
	}
}

func TestChecksTheHostname(t *testing.T) {
	for _, hostname := range []string{"web", "Web-1", "1", strings.Repeat("a", 63)} {
		request := optionsBase()
		request.Hostname = hostname
		args, err := containerArgs(request)
		if err != nil {
			t.Fatal(err)
		}
		assertEqual(t, args, []string{"--hostname", hostname})
	}
	for _, hostname := range []string{"-web", "web-", "web.example.com", "we_b", "web 1", strings.Repeat("a", 64)} {
		request := optionsBase()
		request.Hostname = hostname
		_, err := containerArgs(request)
		assertError(t, err, "The hostname is invalid.", hostname)
	}
}

func TestChecksTheExtraHosts(t *testing.T) {
	request := optionsBase()
	request.ExtraHosts = []*controlv1.WorkloadHost{extraHost("db", "192.0.2.1"), extraHost("v6.local", "::1")}
	args, err := containerArgs(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{"--add-host", "db:192.0.2.1", "--add-host", "v6.local:::1"})
	request = optionsBase()
	request.ExtraHosts = []*controlv1.WorkloadHost{extraHost("db", "host-gateway")}
	_, err = containerArgs(request)
	assertError(t, err, "An extra host cannot point to host-gateway.")
	for _, name := range []string{"", "db.", "-db", "a;b", "db:1", "a..b", strings.Repeat("a", 254)} {
		request := optionsBase()
		request.ExtraHosts = []*controlv1.WorkloadHost{extraHost(name, "192.0.2.1")}
		_, err := containerArgs(request)
		assertError(t, err, "The name of an extra host is invalid.", name)
	}
	for _, ip := range []string{"", "192.0.2", "[::1]", "fe80::1%eth0", "example.com", "192.0.2.1/32"} {
		request := optionsBase()
		request.ExtraHosts = []*controlv1.WorkloadHost{extraHost("db", ip)}
		_, err := containerArgs(request)
		assertError(t, err, "The address of the extra host db is invalid.", ip)
	}
	request = optionsBase()
	for range 33 {
		request.ExtraHosts = append(request.ExtraHosts, extraHost("db", "192.0.2.1"))
	}
	_, err = containerArgs(request)
	assertError(t, err, "The workload has too many extra hosts.")
}

func TestChecksTheEntrypoint(t *testing.T) {
	request := optionsBase()
	request.Entrypoint = []string{"tini", "--", ""}
	args, err := containerArgs(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{"--entrypoint", `["tini","--",""]`})
	for _, entrypoint := range [][]string{{""}, {"a\x00"}, {strings.Repeat("a", 4_097)}, repeat("a", 65)} {
		request := optionsBase()
		request.Entrypoint = entrypoint
		_, err := containerArgs(request)
		assertError(t, err, "The entrypoint is invalid.")
	}
}

func TestChecksTheUserLabels(t *testing.T) {
	request := optionsBase()
	request.Labels = []*controlv1.WorkloadLabel{workloadLabel("coolify.managed", "true")}
	request.UserLabels = []*controlv1.WorkloadLabel{workloadLabel("com.example/app", "a=b"), workloadLabel("9tier", "")}
	args, err := userLabelArgs(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{"--label", "com.example/app=a=b", "--label", "9tier="})
	for _, key := range []string{"coolify.managed", "Coolify.workload", "io.containers.autoupdate", "IO.PODMAN.x", "PODMAN_SYSTEMD_UNIT"} {
		request := optionsBase()
		request.UserLabels = []*controlv1.WorkloadLabel{workloadLabel(key, "x")}
		_, err := userLabelArgs(request)
		assertError(t, err, fmt.Sprintf("The label key %s is reserved.", key))
	}
	for _, key := range []string{"", ".app", "-app", "a=b", "a b", "a\x00", strings.Repeat("a", 256)} {
		request := optionsBase()
		request.UserLabels = []*controlv1.WorkloadLabel{workloadLabel(key, "x")}
		_, err := userLabelArgs(request)
		assertError(t, err, "A user label is invalid.", key)
	}
	for _, value := range []string{"a\x00", strings.Repeat("a", 4_097)} {
		request := optionsBase()
		request.UserLabels = []*controlv1.WorkloadLabel{workloadLabel("app", value)}
		_, err := userLabelArgs(request)
		assertError(t, err, "A user label is invalid.")
	}
	request = optionsBase()
	request.Labels = []*controlv1.WorkloadLabel{workloadLabel("app", "1")}
	request.UserLabels = []*controlv1.WorkloadLabel{workloadLabel("app", "2")}
	_, err = userLabelArgs(request)
	assertError(t, err, "The label app is set twice.")
	request = optionsBase()
	request.UserLabels = []*controlv1.WorkloadLabel{workloadLabel("app", "1"), workloadLabel("app", "2")}
	_, err = userLabelArgs(request)
	assertError(t, err, "The label app is set twice.")
	request = optionsBase()
	for index := range 65 {
		request.UserLabels = append(request.UserLabels, workloadLabel(fmt.Sprintf("l%d", index), ""))
	}
	_, err = userLabelArgs(request)
	assertError(t, err, "The workload has too many user labels.")
}
