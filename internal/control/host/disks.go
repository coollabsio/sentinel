package host

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Disk is a mounted file system, as Rust's sysinfo lists it.
type Disk struct {
	Device     string
	MountPoint string
	FileSystem string
	Total      uint64
	Available  uint64
}

// Disks lists the mounted file systems from /proc/mounts with the filter of
// sysinfo 0.39: pseudo, tmpfs and network file systems and mounts under
// /sys, /proc and /run (except /run/media) are left out.
func Disks() []Disk {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	var disks []Disk
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		field := func(i int) string {
			if i < len(fields) {
				return fields[i]
			}
			return ""
		}
		spec, vfstype := field(0), field(2)
		file := strings.NewReplacer(`\134`, `\`, `\040`, " ", `\011`, "\t", `\012`, "\n").Replace(field(1))
		if ignoredFileSystem(vfstype) ||
			strings.HasPrefix(file, "/sys") ||
			strings.HasPrefix(file, "/proc") ||
			(strings.HasPrefix(file, "/run") && !strings.HasPrefix(file, "/run/media")) ||
			strings.HasPrefix(spec, "sunrpc") {
			continue
		}
		duplicate := false
		for _, d := range disks {
			if d.MountPoint == file && d.Device == spec && d.FileSystem == vfstype {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		disk := Disk{Device: spec, MountPoint: file, FileSystem: vfstype}
		var stat unix.Statfs_t
		if unix.Statfs(file, &stat) == nil {
			frsize := uint64(stat.Frsize)
			if total := saturatingMul(frsize, stat.Blocks); total != 0 {
				disk.Total = total
				disk.Available = saturatingMul(frsize, stat.Bavail)
			}
		}
		disks = append(disks, disk)
	}
	return disks
}

func ignoredFileSystem(vfstype string) bool {
	switch vfstype {
	case "rootfs", "sysfs", "proc", "devtmpfs", "cgroup", "cgroup2", "pstore", "squashfs",
		"rpc_pipefs", "iso9660", "devpts", "hugetlbfs", "mqueue", "tmpfs",
		"cifs", "nfs", "nfs4", "autofs":
		return true
	}
	return false
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > ^uint64(0)/a {
		return ^uint64(0)
	}
	return a * b
}

// AvailableBytes is the free space of the file system of path: the disk with
// the longest mount point that contains it.
func AvailableBytes(path string) (uint64, bool) {
	best, found := -1, false
	var available uint64
	for _, disk := range Disks() {
		if !pathHasPrefix(path, disk.MountPoint) || len(disk.MountPoint) < best {
			continue
		}
		best, available, found = len(disk.MountPoint), disk.Available, true
	}
	return available, found
}

// pathHasPrefix compares whole path components, like Rust's Path::starts_with.
func pathHasPrefix(path, prefix string) bool {
	pc, qc := components(path), components(prefix)
	if len(qc) > len(pc) {
		return false
	}
	for i := range qc {
		if pc[i] != qc[i] {
			return false
		}
	}
	return true
}

func components(path string) []string {
	var out []string
	if strings.HasPrefix(path, "/") {
		out = append(out, "/")
	}
	for i, part := range strings.Split(path, "/") {
		if part == "" || (part == "." && i > 0) {
			continue
		}
		out = append(out, part)
	}
	return out
}

// HumanBytes formats bytes as "1.5 GiB" from 1 GiB up, else as "12 MiB".
func HumanBytes(bytes uint64) string {
	const gib, mib = 1024.0 * 1024.0 * 1024.0, 1024.0 * 1024.0
	if value := float64(bytes); value >= gib {
		return fmt.Sprintf("%.1f GiB", value/gib)
	}
	return fmt.Sprintf("%.0f MiB", float64(bytes)/mib)
}
