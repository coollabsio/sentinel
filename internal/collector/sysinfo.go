package collector

// Linux host reads with the formulas of the Rust sysinfo crate 0.39.6
// (src/unix/linux), which the Rust collector used. gopsutil computes CPU
// percent and memory differently, so the reads are reproduced here.

import (
	"errors"
	"math/bits"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// minimumCPUUpdateInterval is sysinfo's MINIMUM_CPU_UPDATE_INTERVAL on Linux:
// a CPU refresh sooner than this after the last one keeps the old reading.
const minimumCPUUpdateInterval = 200 * time.Millisecond

var (
	procStat    = "/proc/stat"
	procMeminfo = "/proc/meminfo"
	procLoadavg = "/proc/loadavg"
	procUptime  = "/proc/uptime"
	procMounts  = "/proc/mounts"
)

// readUTF8 mirrors Rust's read_to_string: content that is not valid UTF-8 is
// an error.
func readUTF8(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", errors.New("stream did not contain valid UTF-8")
	}
	return string(b), nil
}

func saturatingSub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

func saturatingAdd(a, b uint64) uint64 {
	s, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return ^uint64(0)
	}
	return s
}

func saturatingMul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return ^uint64(0)
	}
	return lo
}

// parseU64 is Rust's u64::from_str: an optional leading '+', then decimal
// digits only.
func parseU64(s string) (uint64, bool) {
	s = strings.TrimPrefix(s, "+")
	if strings.HasPrefix(s, "+") {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

// cpuValues is sysinfo's CpuValues: guest time is removed from user and nice,
// where the kernel already counts it.
type cpuValues struct {
	user, nice, system, idle, iowait, irq, softirq, steal, guest, guestNice uint64
}

func newCPUValues(f [10]uint64) cpuValues {
	return cpuValues{
		user:      saturatingSub(f[0], f[8]),
		nice:      saturatingSub(f[1], f[9]),
		system:    f[2],
		idle:      f[3],
		iowait:    f[4],
		irq:       f[5],
		softirq:   f[6],
		steal:     f[7],
		guest:     f[8],
		guestNice: f[9],
	}
}

func (v cpuValues) systemTime() uint64 {
	return saturatingAdd(saturatingAdd(v.system, v.irq), v.softirq)
}

func (v cpuValues) virtualTime() uint64 { return saturatingAdd(v.guest, v.guestNice) }

func (v cpuValues) totalTime() uint64 {
	t := saturatingAdd(v.user, v.nice)
	t = saturatingAdd(t, v.systemTime())
	t = saturatingAdd(t, saturatingAdd(v.idle, v.iowait))
	t = saturatingAdd(t, v.virtualTime())
	return saturatingAdd(t, v.steal)
}

// cpuUsage is sysinfo's global CpuUsage. The percent is computed in float32,
// as sysinfo does, so the stored value matches bit for bit.
type cpuUsage struct {
	percent    float32
	newValues  cpuValues
	lastUpdate time.Time
}

func (c *cpuUsage) set(f [10]uint64) {
	old := c.newValues
	c.newValues = newCPUValues(f)
	cur := c.newValues
	totalTime, oldTotalTime := cur.totalTime(), old.totalTime()

	nicePeriod := saturatingSub(cur.nice, old.nice)
	userPeriod := saturatingSub(cur.user, old.user)
	stealPeriod := saturatingSub(cur.steal, old.steal)
	guestPeriod := saturatingSub(cur.virtualTime(), old.virtualTime())
	systemPeriod := saturatingSub(cur.systemTime(), old.systemTime())

	total := float32(1)
	if totalTime > oldTotalTime {
		total = float32(totalTime - oldTotalTime)
	}
	nice := float32(float32(nicePeriod) / total)
	user := float32(float32(userPeriod) / total)
	system := float32(float32(systemPeriod) / total)
	irq := float32(float32(stealPeriod+guestPeriod) / total)

	c.percent = float32(float32(float32(float32(nice+user)+system)+irq) * 100)
	if c.percent > 100 {
		c.percent = 100
	}
}

// refresh is CpusWrapper::refresh for the global CPU: at most one /proc/stat
// read per minimumCPUUpdateInterval.
func (c *cpuUsage) refresh(now time.Time) {
	if !c.lastUpdate.IsZero() && now.Sub(c.lastUpdate) < minimumCPUUpdateInterval {
		return
	}
	c.lastUpdate = now
	b, err := os.ReadFile(procStat)
	if err != nil {
		return
	}
	if f, ok := parseGlobalCPULine(b); ok {
		c.set(f)
	}
}

// parseGlobalCPULine reads the aggregate `cpu ` line of /proc/stat. Missing
// fields are 0; digits are folded like sysinfo's to_u64 (wrapping, no checks).
func parseGlobalCPULine(stat []byte) ([10]uint64, bool) {
	var f [10]uint64
	line := stat
	if i := strings.IndexByte(string(stat), '\n'); i >= 0 {
		line = stat[:i]
	}
	if len(line) < 4 || string(line[:4]) != "cpu " {
		return f, false
	}
	n := 0
	for i, part := range strings.Split(string(line), " ") {
		if part == "" || i == 0 {
			continue
		}
		if n == len(f) {
			break
		}
		var x uint64
		for j := 0; j < len(part); j++ {
			x = x*10 + uint64(part[j]-'0')
		}
		f[n] = x
		n++
	}
	return f, true
}

// memInfo is the memory part of sysinfo's SystemInner. Fields keep their last
// value when /proc/meminfo cannot be read, as in sysinfo.
type memInfo struct {
	total, free, available, buffers, pageCache, shmem, slabReclaimable uint64
	swapTotal, swapFree                                                uint64
}

func (m *memInfo) refresh() {
	content, err := readUTF8(procMeminfo)
	if err != nil {
		content = ""
	}
	m.parse(content)
}

// parse is read_table("/proc/meminfo", ':') with sysinfo's field mapping;
// values are KiB.
func (m *memInfo) parse(content string) {
	availableFound := false
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}
		value0, _, _ := strings.Cut(strings.TrimLeftFunc(parts[1], unicode.IsSpace), " ")
		kib, ok := parseU64(value0)
		if !ok {
			continue
		}
		var field *uint64
		switch parts[0] {
		case "MemTotal":
			field = &m.total
		case "MemFree":
			field = &m.free
		case "MemAvailable":
			availableFound = true
			field = &m.available
		case "Buffers":
			field = &m.buffers
		case "Cached":
			field = &m.pageCache
		case "Shmem":
			field = &m.shmem
		case "SReclaimable":
			field = &m.slabReclaimable
		case "SwapTotal":
			field = &m.swapTotal
		case "SwapFree":
			field = &m.swapFree
		default:
			continue
		}
		*field = saturatingMul(kib, 1024)
	}
	if !availableFound {
		a := saturatingAdd(m.free, m.buffers)
		a = saturatingAdd(a, m.pageCache)
		a = saturatingAdd(a, m.slabReclaimable)
		m.available = saturatingSub(a, m.shmem)
	}
}

func (m *memInfo) used() uint64     { return m.total - m.available }
func (m *memInfo) swapUsed() uint64 { return m.swapTotal - m.swapFree }

// loadAverage is sysinfo's System::load_average.
func loadAverage() (float64, float64, float64) {
	b, err := os.ReadFile(procLoadavg)
	if err != nil || !utf8.Valid(b) {
		return 0, 0, 0
	}
	return parseLoadavg(string(b))
}

func parseLoadavg(s string) (float64, float64, float64) {
	var loads []float64
	for i, part := range strings.Split(strings.TrimSpace(s), " ") {
		if i == 3 {
			break
		}
		if v, err := strconv.ParseFloat(part, 64); err == nil {
			loads = append(loads, v)
		}
	}
	for len(loads) < 3 {
		loads = append(loads, 0)
	}
	return loads[0], loads[1], loads[2]
}

// uptime is sysinfo's System::uptime: whole seconds from /proc/uptime, else
// sysinfo(2).
func uptime() uint64 {
	if content, err := readUTF8(procUptime); err == nil {
		if v, ok := parseUptime(content); ok {
			return v
		}
	}
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) != nil || si.Uptime < 1 {
		return 0
	}
	return uint64(si.Uptime)
}

func parseUptime(content string) (uint64, bool) {
	secs, _, _ := strings.Cut(content, ".")
	return parseU64(secs)
}

// disk is one entry of sysinfo's Disks list.
type disk struct {
	fileSystem string
	mountPoint string
	total      uint64
	available  uint64
}

// listDisks is Disks::new_with_refreshed_list: /proc/mounts entries without
// the filesystems and mount points sysinfo ignores (default features, so tmpfs
// and network filesystems are ignored), sized with statvfs. A disk whose
// statvfs fails or reports no blocks keeps a total of 0.
func listDisks() []disk {
	content, err := readUTF8(procMounts)
	if err != nil {
		content = ""
	}
	entries := parseProcMounts(content)
	out := make([]disk, 0, len(entries))
	for _, e := range entries {
		e.total, e.available = statvfs(e.mountPoint)
		out = append(out, e)
	}
	return out
}

type mountKey struct{ spec, file, vfstype string }

func parseProcMounts(content string) []disk {
	var out []disk
	seen := map[mountKey]bool{}
	for _, line := range lines(content) {
		fields := strings.Fields(strings.TrimLeftFunc(line, unicode.IsSpace))
		field := func(i int) string {
			if i < len(fields) {
				return fields[i]
			}
			return ""
		}
		spec, vfstype := field(0), field(2)
		file := field(1)
		file = strings.ReplaceAll(file, `\134`, `\`)
		file = strings.ReplaceAll(file, `\040`, " ")
		file = strings.ReplaceAll(file, `\011`, "\t")
		file = strings.ReplaceAll(file, `\012`, "\n")
		if sysinfoIgnoresMount(spec, file, vfstype) {
			continue
		}
		k := mountKey{spec, file, vfstype}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, disk{fileSystem: vfstype, mountPoint: file})
	}
	return out
}

func sysinfoIgnoresMount(spec, file, vfstype string) bool {
	switch vfstype {
	case "rootfs", "sysfs", "proc", "devtmpfs", "cgroup", "cgroup2", "pstore", "squashfs",
		"rpc_pipefs", "iso9660", "devpts", "hugetlbfs", "mqueue",
		"tmpfs", "cifs", "nfs", "nfs4", "autofs":
		return true
	}
	return strings.HasPrefix(file, "/sys") ||
		strings.HasPrefix(file, "/proc") ||
		(strings.HasPrefix(file, "/run") && !strings.HasPrefix(file, "/run/media")) ||
		strings.HasPrefix(spec, "sunrpc")
}

// statvfs returns sysinfo's (total, available): fragment size times total and
// unprivileged-available blocks, or zeros on failure.
func statvfs(path string) (uint64, uint64) {
	var st unix.Statfs_t
	for {
		err := unix.Statfs(path, &st)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, 0
		}
		break
	}
	frsize := uint64(st.Frsize)
	if frsize == 0 {
		frsize = uint64(st.Bsize)
	}
	total := saturatingMul(frsize, st.Blocks)
	if total == 0 {
		return 0, 0
	}
	return total, saturatingMul(frsize, st.Bavail)
}

// lines is Rust's str::lines: split on '\n', drop one trailing '\r' per line
// and a final empty line.
func lines(s string) []string {
	if s == "" {
		return nil
	}
	out := strings.Split(s, "\n")
	if out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	for i, l := range out {
		out[i] = strings.TrimSuffix(l, "\r")
	}
	return out
}
