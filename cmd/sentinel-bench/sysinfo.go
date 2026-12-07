package main

// Host and environment snapshot printed at the start of every run, so results
// files always include the machine configuration that produced the numbers.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/coollabsio/sentinel/internal/version"
)

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

func readTrimmed(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// cmdStdout is the trimmed stdout of a command, "" when it could not run or
// printed nothing.
func cmdStdout(bin string, args ...string) string {
	out, err := exec.Command(bin, args...).Output()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func osPrettyName() string {
	if raw, ok := readTrimmed("/etc/os-release"); ok {
		for line := range strings.Lines(raw) {
			if v, ok := strings.CutPrefix(strings.TrimRight(line, "\n"), "PRETTY_NAME="); ok {
				return strings.Trim(v, `"`)
			}
		}
	}
	return "unknown"
}

func cpuModel() string {
	if raw, ok := readTrimmed("/proc/cpuinfo"); ok {
		for line := range strings.Lines(raw) {
			line = strings.TrimRight(line, "\n")
			// aarch64 often reports "Hardware" instead of "model name".
			for _, key := range []string{"model name", "Hardware"} {
				if v, ok := strings.CutPrefix(line, key); ok {
					return strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(v), ":"))
				}
			}
		}
	}
	return cmp.Or(cmdStdout("uname", "-p"), "unknown")
}

func meminfoKB(key string) (uint64, bool) {
	raw, ok := readTrimmed("/proc/meminfo")
	if !ok {
		return 0, false
	}
	for line := range strings.Lines(raw) {
		if rest, ok := strings.CutPrefix(line, key); ok {
			fields := strings.Fields(strings.TrimLeft(rest, ":"))
			if len(fields) == 0 {
				return 0, false
			}
			n, err := strconv.ParseUint(fields[0], 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

func fmtBytesFromKB(kb uint64, ok bool) string {
	if !ok {
		return "n/a"
	}
	mib := float64(kb) / 1024
	if mib >= 1024 {
		return fmt.Sprintf("%.2f GiB (%d kB)", mib/1024, kb)
	}
	return fmt.Sprintf("%.0f MiB (%d kB)", mib, kb)
}

// logicalCPUs is the parallelism available to this process: the CPU
// affinity set, capped by a cgroup CPU quota.
func logicalCPUs() string {
	n := runtime.NumCPU()
	if quota := readCgroupFile("cpu.max"); quota != "" {
		if limit, period, ok := strings.Cut(quota, " "); ok && limit != "max" {
			l, err1 := strconv.ParseUint(limit, 10, 64)
			p, err2 := strconv.ParseUint(period, 10, 64)
			if err1 == nil && err2 == nil && p > 0 {
				n = min(n, max(int(l/p), 1))
			}
		}
	}
	return strconv.Itoa(n)
}

func cgroupV2() bool {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		return true
	}
	fs, ok := readTrimmed("/proc/filesystems")
	return ok && strings.Contains(fs, "cgroup2")
}

// readCgroupFile is the trimmed content of a cgroup v2 control file, "" when
// absent.
func readCgroupFile(name string) string {
	// The unified root first (containers with full cgroup access).
	if v, ok := readTrimmed("/sys/fs/cgroup/" + name); ok {
		return v
	}
	// Then the relative path from /proc/self/cgroup (cgroup v2: "0::/path").
	cg, ok := readTrimmed("/proc/self/cgroup")
	if !ok {
		return ""
	}
	for line := range strings.Lines(cg) {
		_, p, found := strings.Cut(line, "::")
		if !found {
			continue
		}
		p = strings.TrimSpace(p)
		full := "/sys/fs/cgroup" + p + "/" + name
		if p == "/" {
			full = "/sys/fs/cgroup/" + name
		}
		if v, ok := readTrimmed(full); ok {
			return v
		}
	}
	return ""
}

func loadavg() string {
	raw, ok := readTrimmed("/proc/loadavg")
	if !ok {
		return "n/a"
	}
	f := strings.Fields(raw)
	return strings.Join(f[:min(3, len(f))], " ")
}

func hostname() string {
	if h, ok := readTrimmed("/etc/hostname"); ok {
		return h
	}
	return cmp.Or(cmdStdout("hostname"), "unknown")
}

func virt() string {
	if v := cmdStdout("systemd-detect-virt"); v != "" {
		return v
	}
	if env, err := os.ReadFile("/proc/1/environ"); err == nil {
		s := string(env)
		if strings.Contains(s, "container=lxc") {
			return "lxc"
		}
		if strings.Contains(s, "container=docker") {
			return "docker"
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	return "unknown"
}

// printSystemConfig prints a markdown-friendly key=value block of the host
// configuration.
func printSystemConfig(w io.Writer) {
	uname := cmp.Or(cmdStdout("uname", "-srm"), "unknown")
	arch := cmp.Or(cmdStdout("uname", "-m"), "unknown")
	dockerVer := cmp.Or(cmdStdout("docker", "version", "--format", "{{.Server.Version}}"), "n/a")
	dockerInfo := cmp.Or(cmdStdout("docker", "info", "--format",
		"driver={{.Driver}} cgroup_driver={{.CgroupDriver}} cgroup_version={{.CgroupVersion}} ncpu={{.NCPU}} mem_total={{.MemTotal}}"), "n/a")
	memTotal := fmtBytesFromKB(meminfoKB("MemTotal"))
	memAvail := fmtBytesFromKB(meminfoKB("MemAvailable"))
	cpuMax := cmp.Or(readCgroupFile("cpu.max"), "n/a")
	memMax := cmp.Or(readCgroupFile("memory.max"), "n/a")
	date := cmp.Or(cmdStdout("date", "-u", "+%Y-%m-%dT%H:%M:%SZ"), fmt.Sprintf("unix:%d", time.Now().Unix()))

	fmt.Fprintln(w, "=== System configuration ===")
	fmt.Fprintf(w, "date_utc=%s\n", date)
	fmt.Fprintf(w, "hostname=%s\n", firstLine(hostname()))
	fmt.Fprintf(w, "uname=%s\n", uname)
	fmt.Fprintf(w, "os=%s\n", osPrettyName())
	fmt.Fprintf(w, "arch=%s\n", arch)
	fmt.Fprintf(w, "virt=%s\n", firstLine(virt()))
	fmt.Fprintf(w, "cpu_model=%s\n", cpuModel())
	fmt.Fprintf(w, "cpu_logical=%s\n", logicalCPUs())
	if online, ok := readTrimmed("/sys/devices/system/cpu/online"); ok {
		fmt.Fprintf(w, "cpu_online=%s\n", online)
	}
	fmt.Fprintf(w, "mem_total=%s\n", memTotal)
	fmt.Fprintf(w, "mem_available=%s\n", memAvail)
	fmt.Fprintf(w, "loadavg=%s\n", loadavg())
	fmt.Fprintf(w, "cgroup_v2=%t\n", cgroupV2())
	fmt.Fprintf(w, "cgroup_cpu_max=%s\n", cpuMax)
	fmt.Fprintf(w, "cgroup_memory_max=%s\n", memMax)
	fmt.Fprintf(w, "docker_server=%s\n", dockerVer)
	fmt.Fprintf(w, "docker_info=%s\n", dockerInfo)
	fmt.Fprintf(w, "harness=sentinel-bench %s\n", version.Package)
	fmt.Fprintln(w, "============================")
}
