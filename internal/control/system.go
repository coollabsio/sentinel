package control

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/logs"
	"github.com/coollabsio/sentinel/internal/control/trust"
	"github.com/coollabsio/sentinel/internal/control/volumes"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// CoreHandlers are the commands that the core runs itself.
func CoreHandlers(node *Node, contributors []func(*controlv1.SystemInfoResult)) []Handler {
	cpu := newCPUUsage()
	return []Handler{
		{
			Type:      protocol.CapabilitySystemPing,
			Journaled: true,
			ReadOnly:  true,
			Validate: func(cmd *controlv1.Command) error {
				ping := cmd.GetSystemPing()
				if ping == nil {
					return ErrWrongPayload
				}
				if ping.GetNonce() == "" {
					return errors.New("The ping nonce is empty.")
				}
				return nil
			},
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				result.Payload = &controlv1.CommandResult_SystemPing{SystemPing: &controlv1.SystemPingResult{
					Nonce:              cmd.GetSystemPing().GetNonce(),
					SentinelTimeUnixMs: host.NowMillis(),
					SentinelVersion:    node.Version,
					BootId:             host.BootID(),
				}}
				return nil
			},
		},
		{
			Type:      protocol.CapabilitySystemInfo,
			Journaled: true,
			ReadOnly:  true,
			Validate:  payload((*controlv1.Command).GetSystemInfo),
			Run: func(_ context.Context, _ *controlv1.Command, result *controlv1.CommandResult) error {
				result.Payload = &controlv1.CommandResult_SystemInfo{SystemInfo: systemInfo(node.Version, cpu, contributors)}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityContainerList,
			Journaled:   true,
			ReadOnly:    true,
			Validate:    payload((*controlv1.Command).GetContainerList),
			FailureCode: "container_list_failed",
			Run: func(_ context.Context, _ *controlv1.Command, result *controlv1.CommandResult) error {
				containers, err := containerList()
				if err != nil {
					return err
				}
				vols, err := volumes.List(node.Podman)
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_ContainerList{ContainerList: &controlv1.ContainerListResult{
					Containers: containers,
					Volumes:    vols,
				}}
				return nil
			},
		},
		{
			Type:     protocol.CapabilityLogsRead,
			ReadOnly: true,
			Validate: func(cmd *controlv1.Command) error {
				request := cmd.GetLogsRead()
				if request == nil {
					return ErrWrongPayload
				}
				switch request.GetSource() {
				case controlv1.LogSource_LOG_SOURCE_SENTINEL, controlv1.LogSource_LOG_SOURCE_CORROSION, controlv1.LogSource_LOG_SOURCE_DISCOVERY_DNS:
				default:
					return errors.New("The log source is invalid.")
				}
				if request.GetLimit() < 1 || request.GetLimit() > logs.ReadMaxLimit {
					return errors.New("The log limit is invalid.")
				}
				return nil
			},
			FailureCode: "logs_read_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				request := cmd.GetLogsRead()
				events, truncated, err := logs.Read(request.GetSource(), request.GetLimit())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_LogsRead{LogsRead: &controlv1.LogsReadResult{
					Source:    request.GetSource(),
					Events:    events,
					Truncated: truncated,
				}}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityTrustBundleUpdate,
			Journaled: true,
			Validate: func(cmd *controlv1.Command) error {
				request := cmd.GetTrustBundleUpdate()
				if request == nil {
					return ErrWrongPayload
				}
				if request.GetVersion() == 0 || request.GetBundlePem() == "" || len(request.GetBundlePem()) > trust.MaxBundleBytes {
					return errors.New("The trust bundle update is invalid.")
				}
				return nil
			},
			FailureCode: "trust_bundle_update_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				if node.ControlTLS == nil {
					return Fail("trust_bundle_unavailable", "This Sentinel has no Flux trust bundle to update.")
				}
				request := cmd.GetTrustBundleUpdate()
				update, err := trust.Install(*node.ControlTLS, request.GetVersion(), request.GetBundlePem())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_TrustBundleUpdate{TrustBundleUpdate: &controlv1.TrustBundleUpdateResult{
					InstalledVersion: update.InstalledVersion,
					Changed:          update.Changed,
				}}
				return nil
			},
		},
	}
}

// payload is a Validate that only checks the payload type, for commands
// whose payload has nothing to validate.
func payload[T any](get func(*controlv1.Command) *T) func(*controlv1.Command) error {
	return func(cmd *controlv1.Command) error {
		if get(cmd) == nil {
			return ErrWrongPayload
		}
		return nil
	}
}

// containerList runs `podman ps` from PATH, as Rust does, also when a test
// sets another podman binary.
func containerList() ([]*controlv1.ContainerObservation, error) {
	output, err := host.OutputWithTimeout(exec.Command("podman", "ps", "--all", "--no-trunc", "--format", "json"), host.PodmanQueryTimeout)
	if err != nil {
		return nil, errors.New("Podman is unavailable or did not answer.")
	}
	if !output.Success {
		return nil, errors.New("Podman could not list containers.")
	}
	return host.ParsePodmanContainers(output.Stdout)
}

func systemInfo(version string, cpu *cpuUsage, contributors []func(*controlv1.SystemInfoResult)) *controlv1.SystemInfoResult {
	usage := float64(cpu.refresh())
	usage = min(max(usage, 0), 100)
	memory := readMemory()
	var rootDisk *host.Disk
	for _, disk := range host.Disks() {
		if disk.MountPoint == "/" {
			rootDisk = &disk
			break
		}
	}
	runtimeName, runtimeVersion := containerRuntime()
	one, five, fifteen := loadAverage()
	info := &controlv1.SystemInfoResult{
		Hostname:                hostName(),
		OperatingSystem:         osRelease("NAME=", "DISTRIB_ID="),
		OperatingSystemVersion:  osRelease("VERSION_ID=", "DISTRIB_RELEASE="),
		KernelVersion:           kernelVersion(),
		Architecture:            ptr(cpuArch()),
		CpuCount:                availableParallelism(),
		MemoryBytes:             ptr(memory.total),
		SentinelVersion:         version,
		BootId:                  ptr(host.BootID()),
		UptimeSeconds:           ptr(uptime()),
		ContainerRuntime:        runtimeName,
		ContainerRuntimeVersion: runtimeVersion,
		CpuUsagePercent:         ptr(usage),
		MemoryUsedBytes:         ptr(memory.total - memory.available),
		MemoryAvailableBytes:    ptr(memory.available),
		LoadAverageOne:          ptr(one),
		LoadAverageFive:         ptr(five),
		LoadAverageFifteen:      ptr(fifteen),
	}
	if rootDisk != nil {
		info.DiskTotalBytes = ptr(rootDisk.Total)
		info.DiskAvailableBytes = ptr(rootDisk.Available)
	}
	for _, contribute := range contributors {
		contribute(info)
	}
	return info
}

func ptr[T any](value T) *T { return &value }

// containerRuntime is the first runtime of host.ContainerRuntimes that
// reports a server version.
func containerRuntime() (*string, *string) {
	for _, name := range host.ContainerRuntimes {
		output, err := host.OutputWithTimeout(exec.Command(name, "version", "--format", "{{.Server.Version}}"), 30*time.Second)
		if err != nil || !output.Success {
			continue
		}
		if version := host.TrimmedLossy(output.Stdout); version != "" {
			return ptr(name), ptr(version)
		}
	}
	return nil, nil
}

// The reads below follow sysinfo 0.39 on Linux.

type memory struct{ total, available uint64 }

func readMemory() memory {
	var total, free, available, buffers, cached, shmem, reclaimable uint64
	availableFound := false
	data, _ := os.ReadFile("/proc/meminfo")
	for line := range strings.Lines(string(data)) {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kib, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		value := saturatingMul(kib, 1024)
		switch key {
		case "MemTotal":
			total = value
		case "MemFree":
			free = value
		case "MemAvailable":
			available, availableFound = value, true
		case "Buffers":
			buffers = value
		case "Cached":
			cached = value
		case "Shmem":
			shmem = value
		case "SReclaimable":
			reclaimable = value
		}
	}
	if !availableFound {
		available = saturatingSub(saturatingAdd(saturatingAdd(saturatingAdd(free, buffers), cached), reclaimable), shmem)
	}
	if available > total {
		available = total
	}
	return memory{total: total, available: available}
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > ^uint64(0)/a {
		return ^uint64(0)
	}
	return a * b
}

func saturatingAdd(a, b uint64) uint64 {
	if a+b < a {
		return ^uint64(0)
	}
	return a + b
}

func saturatingSub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// cpuUsage is the global CPU usage between two reads of /proc/stat, at most
// one read per 200 ms.
type cpuUsage struct {
	mu       sync.Mutex
	previous cpuTimes
	percent  float32
	read     time.Time
}

type cpuTimes struct {
	user, nice, system, idle, iowait, irq, softirq, steal, guest, guestNice uint64
}

func (t cpuTimes) systemTime() uint64  { return t.system + t.irq + t.softirq }
func (t cpuTimes) virtualTime() uint64 { return t.guest + t.guestNice }
func (t cpuTimes) total() uint64 {
	return t.user + t.nice + t.systemTime() + t.idle + t.iowait + t.virtualTime() + t.steal
}

func newCPUUsage() *cpuUsage {
	usage := &cpuUsage{}
	usage.refresh()
	return usage
}

func (c *cpuUsage) refresh() float32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.read.IsZero() && time.Since(c.read) < 200*time.Millisecond {
		return c.percent
	}
	c.read = time.Now()
	current, ok := readCPUTimes()
	if !ok {
		return c.percent
	}
	old := c.previous
	c.previous = current
	total := float32(1)
	if current.total() > old.total() {
		total = float32(current.total() - old.total())
	}
	period := func(now, before uint64) float32 { return float32(saturatingSub(now, before)) }
	percent := (period(current.nice, old.nice)/total +
		period(current.user, old.user)/total +
		period(current.systemTime(), old.systemTime())/total +
		float32(saturatingSub(current.steal, old.steal)+saturatingSub(current.virtualTime(), old.virtualTime()))/total) * 100
	c.percent = min(percent, 100)
	return c.percent
}

func readCPUTimes() (cpuTimes, bool) {
	file, err := os.Open("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	defer file.Close()
	line, err := bufio.NewReader(file).ReadBytes('\n')
	if err != nil && len(line) == 0 || !bytes.HasPrefix(line, []byte("cpu ")) {
		return cpuTimes{}, false
	}
	fields := strings.Fields(string(line))[1:]
	value := func(i int) uint64 {
		if i >= len(fields) {
			return 0
		}
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		return v
	}
	guest, guestNice := value(8), value(9)
	return cpuTimes{
		user:      saturatingSub(value(0), guest),
		nice:      saturatingSub(value(1), guestNice),
		system:    value(2),
		idle:      value(3),
		iowait:    value(4),
		irq:       value(5),
		softirq:   value(6),
		steal:     value(7),
		guest:     guest,
		guestNice: guestNice,
	}, true
}

func loadAverage() (one, five, fifteen float64) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	var loads []float64
	for i, part := range strings.Split(strings.TrimSpace(string(data)), " ") {
		if i == 3 {
			break
		}
		if v, err := strconv.ParseFloat(part, 64); err == nil {
			loads = append(loads, v)
		}
	}
	loads = append(loads, 0, 0, 0)
	return loads[0], loads[1], loads[2]
}

func uptime() uint64 {
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		whole, _, _ := strings.Cut(string(data), ".")
		if v, err := strconv.ParseUint(whole, 10, 64); err == nil {
			return v
		}
	}
	var info unix.Sysinfo_t
	if unix.Sysinfo(&info) != nil || info.Uptime < 1 {
		return 0
	}
	return uint64(info.Uptime)
}

func hostName() *string {
	name, err := os.Hostname()
	if err != nil {
		return nil
	}
	return &name
}

func kernelVersion() *string {
	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return nil
	}
	return ptr(unix.ByteSliceToString(uts.Release[:]))
}

func cpuArch() string {
	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return ""
	}
	return unix.ByteSliceToString(uts.Machine[:])
}

// osRelease reads key from /etc/os-release, else fallback from
// /etc/lsb-release, without quotes.
func osRelease(key, fallback string) *string {
	for _, source := range []struct{ path, key string }{{"/etc/os-release", key}, {"/etc/lsb-release", fallback}} {
		data, err := os.ReadFile(source.path)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			if value, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), source.key); ok {
				return ptr(strings.ReplaceAll(value, `"`, ""))
			}
		}
	}
	return nil
}

// availableParallelism follows std::thread::available_parallelism: the CPUs
// of the affinity mask, limited by the cgroup v2 CPU quota of this process,
// rounded down.
func availableParallelism() *uint32 {
	count := runtime.NumCPU()
	if quota := cgroupCPUQuota(); quota > 0 && quota < count {
		count = quota
	}
	if count < 1 {
		return nil
	}
	return ptr(uint32(count))
}

func cgroupCPUQuota() int {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(data)) {
		path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
		if !ok {
			continue
		}
		limit, err := os.ReadFile("/sys/fs/cgroup" + path + "/cpu.max")
		if err != nil {
			return 0
		}
		fields := strings.Fields(string(limit))
		if len(fields) != 2 || fields[0] == "max" {
			return 0
		}
		quota, err1 := strconv.ParseUint(fields[0], 10, 64)
		period, err2 := strconv.ParseUint(fields[1], 10, 64)
		if err1 != nil || err2 != nil || period == 0 {
			return 0
		}
		return max(int(quota/period), 1)
	}
	return 0
}
