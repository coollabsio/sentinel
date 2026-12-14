package collector

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const netDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0
  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
docker0: 700 7 0 0 0 0 0 0 800 8 0 0 0 0 0 0
vethab12: 300 3 0 0 0 0 0 0 400 4 0 0 0 0 0 0
br-1a2b3c: 300 3 0 0 0 0 0 0 400 4 0 0 0 0 0 0
enp7s0.4000: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
 bond0: 900 9 0 0 0 0 0 0 900 9 0 0 0 0 0 0
  eth1: 10 1 0 0 0 0 0 0 20 2 0 0 0 0 0 0
`

func TestParseKeepsOnlyPhysicalInterfaces(t *testing.T) {
	want := netCounters{"eth0": {1000, 2000}, "eth1": {10, 20}}
	if got := parseNetDev(netDev); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestDeltaIgnoresNewRemovedAndResetInterfaces(t *testing.T) {
	prev := netCounters{"eth0": {1000, 2000}, "eth1": {5000, 5000}, "gone": {9000, 9000}}
	cur := netCounters{
		"eth0": {1500, 2600},
		"eth1": {10, 10}, // re-created interface: counters went backwards
		"new0": {7000, 7000},
	}
	if rx, tx := counterDelta(prev, cur); rx != 500 || tx != 600 {
		t.Fatalf("got %d %d", rx, tx)
	}
}

// The *.golden files are the output of the Rust collector::HostSampler (sysinfo
// 0.39.6) on the same fixtures, bind-mounted over /proc; see
// docs/go-port/oracles.md. Floats are compared as bits.

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sysinfo", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func goldenLines(t *testing.T, name string) []string {
	return lines(readFixture(t, name))
}

func bitsOf(v float64) string { return fmt.Sprintf("%016x", math.Float64bits(v)) }

func TestSysinfoCPUMatchesRust(t *testing.T) {
	var c cpuUsage
	var got []string
	for _, f := range strings.Fields("stat0 stat1 stat2 stat3 stat4 stat5 stat6 stat0 stat7 stat8") {
		fields, ok := parseGlobalCPULine([]byte(readFixture(t, f)))
		if !ok {
			t.Fatalf("%s: no cpu line", f)
		}
		c.set(fields)
		got = append(got, "cpu "+bitsOf(min(max(float64(c.percent), 0), 100)))
	}
	if want := goldenLines(t, "cpu.golden"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSysinfoCPURefreshIsThrottled(t *testing.T) {
	dir := t.TempDir()
	old := procStat
	t.Cleanup(func() { procStat = old })
	procStat = filepath.Join(dir, "stat")
	write := func(f string) {
		if err := os.WriteFile(procStat, []byte(readFixture(t, f)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var c cpuUsage
	write("stat0")
	now := time.Now()
	c.refresh(now)
	first := c.percent
	write("stat1")
	c.refresh(now.Add(minimumCPUUpdateInterval - 1))
	if c.percent != first {
		t.Fatalf("refresh inside the interval changed the reading: %v -> %v", first, c.percent)
	}
	c.refresh(now.Add(minimumCPUUpdateInterval))
	if c.percent == first {
		t.Fatal("refresh after the interval kept the old reading")
	}
}

func TestSysinfoMemoryMatchesRust(t *testing.T) {
	var m memInfo
	var got []string
	for _, f := range strings.Fields("meminfo0 meminfo1 meminfo2 meminfo0") {
		m.parse(readFixture(t, f))
		got = append(got, fmt.Sprintf("mem %d %d %d %s %d swap %d %d %d %s",
			m.total, m.available, m.used(), bitsOf(percent2(m.used(), m.total)), m.free,
			m.swapTotal, m.swapUsed(), m.swapFree, bitsOf(percent2(m.swapUsed(), m.swapTotal))))
	}
	if want := goldenLines(t, "mem.golden"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSysinfoLoadMatchesRust(t *testing.T) {
	var got []string
	for _, f := range strings.Fields("loadavg0 loadavg1 loadavg2 loadavg3 loadavg4") {
		a, b, c := parseLoadavg(readFixture(t, f))
		got = append(got, "load "+bitsOf(a)+" "+bitsOf(b)+" "+bitsOf(c))
	}
	if want := goldenLines(t, "load.golden"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSysinfoUptimeMatchesRust(t *testing.T) {
	var got []string
	for _, f := range strings.Fields("uptime0 uptime1 uptime2") {
		v, ok := parseUptime(readFixture(t, f))
		if !ok {
			t.Fatalf("%s: no uptime", f)
		}
		got = append(got, fmt.Sprintf("uptime %d", v))
	}
	if want := goldenLines(t, "uptime.golden"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSysinfoMountFilter(t *testing.T) {
	mounts := `/dev/vda1 / ext4 rw 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/sdb1 /run/media/usb vfat rw 0 0
/dev/sdc1 /run/other ext4 rw 0 0
/dev/vda1 / ext4 rw 0 0
/dev/vdb1 /mnt/a\040b\134c xfs rw 0 0
server:/x /mnt/nfs nfs4 rw 0 0
sunrpc /mnt/rpc ext4 rw 0 0
/dev/vdc1 /sys/x ext4 rw 0 0
`
	got := parseProcMounts(mounts)
	want := []disk{
		{fileSystem: "ext4", mountPoint: "/"},
		{fileSystem: "vfat", mountPoint: "/run/media/usb"},
		{fileSystem: "xfs", mountPoint: `/mnt/a b\c`},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}
