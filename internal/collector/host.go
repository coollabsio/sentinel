package collector

import (
	"math"
	"os"
	"strings"
	"time"

	"github.com/coollabsio/sentinel/internal/store"
)

// netDevPaths lists the host network counter files in order of preference.
// Coolify runs Sentinel with `--pid host` in its own network namespace, so
// /proc/net/dev only sees Sentinel's own interface; /proc/1 is the host init
// process, so its net/dev is the host's. The path is picked once, so two
// samples never compare counters from different namespaces.
var netDevPaths = []string{"/proc/1/net/dev", "/proc/net/dev"}

// virtualIfacePrefixes are interfaces left out of the host total: loopback,
// plus interfaces whose traffic is also counted on the physical NIC it leaves
// through (bridges, bonds, teams, veths, overlays, tunnels, VPNs). VLAN
// sub-interfaces (`enp7s0.4000`) are skipped by the '.' check in parseNetDev.
var virtualIfacePrefixes = []string{
	"lo", "veth", "docker", "br", "virbr", "vmbr", "lxdbr", "incusbr", "podman",
	"bond", "team", "vlan", "cni", "flannel", "cali", "vxlan", "vnet", "tap",
	"tun", "tailscale", "wg", "zt",
}

// netCounters maps an interface to its cumulative (rx, tx) bytes.
type netCounters map[string][2]uint64

// NetworkSample is host network throughput in bytes/sec.
type NetworkSample struct {
	RxBytesPerSec float64
	TxBytesPerSec float64
}

// HostSampler samples host CPU, memory, network, load and uptime. CPU usage is
// the delta between two refreshes, so the sampler is long-lived. The
// constructor does not wait for a CPU interval: a first SampleCPU within 200 ms
// returns the reading taken at construction (the average since boot). A
// HostSampler is not safe for concurrent use.
type HostSampler struct {
	cpu            cpuUsage
	mem            memInfo
	netDevPath     string
	netCounters    netCounters
	lastNetRefresh time.Time
}

func NewHostSampler() *HostSampler {
	s := &HostSampler{}
	s.cpu.refresh(time.Now())
	s.mem.refresh()
	for _, p := range netDevPaths {
		if f, err := os.Open(p); err == nil {
			f.Close()
			s.netDevPath = p
			break
		}
	}
	s.netCounters = readNetCounters(s.netDevPath)
	s.lastNetRefresh = time.Now()
	return s
}

// SampleCPU returns global CPU usage since the previous refresh, in [0, 100].
func (s *HostSampler) SampleCPU() float64 {
	s.cpu.refresh(time.Now())
	return min(max(float64(s.cpu.percent), 0), 100)
}

// SampleNetwork returns host throughput since the previous call, summed over
// physical interfaces. A window under 100 ms (the first call right after
// construction) reports 0 rather than a wild rate.
func (s *HostSampler) SampleNetwork() NetworkSample {
	cur := readNetCounters(s.netDevPath)
	prev := s.netCounters
	s.netCounters = cur
	elapsed := time.Since(s.lastNetRefresh).Seconds()
	s.lastNetRefresh = time.Now()
	if elapsed < 0.1 {
		return NetworkSample{}
	}
	rx, tx := counterDelta(prev, cur)
	return NetworkSample{RxBytesPerSec: float64(rx) / elapsed, TxBytesPerSec: float64(tx) / elapsed}
}

// SampleLoad returns the 1, 5 and 15 minute load averages.
func (s *HostSampler) SampleLoad() (float64, float64, float64) {
	return loadAverage()
}

// SampleHostStatus returns uptime and swap; the caller passes the cycle time.
func (s *HostSampler) SampleHostStatus(time int64) store.HostStatusRow {
	s.mem.refresh()
	return store.HostStatusRow{
		UptimeSeconds:   uptime(),
		SwapTotal:       s.mem.swapTotal,
		SwapUsed:        s.mem.swapUsed(),
		SwapFree:        s.mem.swapFree,
		SwapUsedPercent: percent2(s.mem.swapUsed(), s.mem.swapTotal),
		Time:            time,
	}
}

// SampleMemory returns host memory with Time left at 0; the caller stamps it
// so every metric in a cycle shares one timestamp.
//
// Used is MemTotal - MemAvailable, the kernel's estimate of memory obtainable
// without swapping. The old Go agent (gopsutil: Total - Free - Buffers -
// Cached) under-reported pressure on cache-heavy hosts; do not switch back.
func (s *HostSampler) SampleMemory() store.MemRow {
	s.mem.refresh()
	return store.MemRow{
		Total:       s.mem.total,
		Available:   s.mem.available,
		Used:        s.mem.used(),
		UsedPercent: percent2(s.mem.used(), s.mem.total),
		Free:        s.mem.free,
	}
}

func percent2(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return round2(float64(part) / float64(total) * 100)
}

func readNetCounters(path string) netCounters {
	if path == "" {
		return netCounters{}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return netCounters{}
	}
	return parseNetDev(string(b))
}

// parseNetDev parses /proc/net/dev (two header lines, then `iface: rx_bytes
// <7 more rx fields> tx_bytes ...`) and drops virtual interfaces.
func parseNetDev(s string) netCounters {
	out := netCounters{}
	ls := lines(s)
	if len(ls) < 2 {
		return out
	}
	for _, line := range ls[2:] {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if strings.Contains(name, ".") || isVirtualIface(name) {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, ok1 := parseU64(fields[0])
		tx, ok2 := parseU64(fields[8])
		if !ok1 || !ok2 {
			continue
		}
		out[name] = [2]uint64{rx, tx}
	}
	return out
}

func isVirtualIface(name string) bool {
	for _, p := range virtualIfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// counterDelta sums bytes moved between two reads. Only interfaces present in
// both count, and a counter that went backwards (interface re-created) adds
// nothing, so a removed or reset interface never produces a phantom rate.
func counterDelta(prev, cur netCounters) (uint64, uint64) {
	var rx, tx uint64
	for name, c := range cur {
		p, ok := prev[name]
		if !ok {
			continue
		}
		rx = saturatingAdd(rx, saturatingSub(c[0], p[0]))
		tx = saturatingAdd(tx, saturatingSub(c[1], p[1]))
	}
	return rx, tx
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
