package collector

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/store"
)

// StorageCollector records per-mount filesystem usage every
// StorageRefreshRateSeconds, and per-container writable layer and volume sizes
// every StorageVolumesRefreshRateSeconds.
type StorageCollector struct {
	config *config.Config
	store  *store.Store
	docker *docker.Client
}

func NewStorageCollector(cfg *config.Config, st *store.Store, dc *docker.Client) *StorageCollector {
	return &StorageCollector{config: cfg, store: st, docker: dc}
}

// Run collects until ctx is cancelled. Each ticker first fires one full period
// after start. A collection that has started runs to completion.
func (c *StorageCollector) Run(ctx context.Context) {
	slog.Info("starting storage collector",
		"disk_refresh_seconds", c.config.StorageRefreshRateSeconds,
		"volumes_refresh_seconds", c.config.StorageVolumesRefreshRateSeconds,
		"volumes_enabled", c.config.StorageVolumesEnabled)

	disk := time.NewTicker(time.Duration(c.config.StorageRefreshRateSeconds) * time.Second)
	defer disk.Stop()
	vol := time.NewTicker(time.Duration(c.config.StorageVolumesRefreshRateSeconds) * time.Second)
	defer vol.Stop()
	work := context.WithoutCancel(ctx)
	for {
		select {
		case <-ctx.Done():
			slog.Info("stopping storage collector")
			return
		case <-disk.C:
			c.collectDisk(NowMillis())
		case <-vol.C:
			c.collectContainerStorage(work, NowMillis())
		}
	}
}

func (c *StorageCollector) collectDisk(t int64) {
	if err := c.store.InsertDiskBatch(t, SampleDisks()); err != nil {
		slog.Warn("failed to record disk usage", "error", err)
	}
}

// collectContainerStorage sizes each container's writable layer and mounts.
// Named volumes are sized by the Docker daemon; bind mounts are walked
// (sequentially, to bound I/O) only when HOST_MOUNT_PREFIX says where host
// paths are mounted.
func (c *StorageCollector) collectContainerStorage(ctx context.Context, t int64) {
	volumesEnabled := c.config.StorageVolumesEnabled
	containers, err := c.docker.ListContainerSizes(ctx)
	if err != nil {
		slog.Warn("failed to list container sizes", "error", err)
		return
	}
	if len(containers) == 0 {
		return
	}
	volumeSizes := map[string]uint64{}
	if volumesEnabled {
		if volumeSizes, err = c.docker.VolumeSizes(ctx); err != nil {
			slog.Warn("failed to get volume sizes", "error", err)
			return
		}
	}

	prefix := c.config.HostMountPrefix
	// A host source shared by several containers is walked once per cycle.
	measured := map[string]uint64{}
	samples := make([]store.ContainerDiskSample, 0, len(containers))
	for _, ct := range containers {
		var volumesTotal uint64
		if volumesEnabled {
			// One source mounted at several targets counts once.
			seen := map[string]bool{}
			for _, src := range ct.MountSources {
				if seen[src] {
					continue
				}
				seen[src] = true
				size, ok := volumeSizes[src]
				switch {
				case ok:
				case prefix == "":
					size = 0
				default:
					if size, ok = measured[src]; !ok {
						size = DirSize(resolveHostPath(prefix, src))
						measured[src] = size
					}
				}
				volumesTotal += size
			}
		}
		samples = append(samples, store.ContainerDiskSample{
			ContainerID:   ct.ID,
			WritableLayer: ct.WritableLayer,
			VolumesTotal:  volumesTotal,
		})
	}
	if err := c.store.InsertContainerDiskBatch(t, samples); err != nil {
		slog.Warn("failed to record container storage", "error", err)
	}
}

// resolveHostPath prefixes an absolute mount source with HOST_MOUNT_PREFIX.
func resolveHostPath(prefix, source string) string {
	return prefix + source
}

// maxWalkEntries caps the entries one DirSize walk visits, so a bind mount of
// `/` or a home directory cannot stall the storage loop. Past it the walk logs
// and returns the partial sum.
const maxWalkEntries = 2_000_000

// missingSourceWarned makes a missing bind mount source warn once per process
// with the fix; later misses log at debug.
var missingSourceWarned atomic.Bool

// DirSize sums on-disk block usage under path, like `du`. Symlinks are never
// followed and filesystem boundaries are crossed. Errors degrade to 0 (or skip
// the entry) with a log line; the walk never fails.
func DirSize(path string) uint64 {
	return dirSizeBounded(path, maxWalkEntries)
}

func dirSizeBounded(path string, maxEntries uint64) uint64 {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if missingSourceWarned.Swap(true) {
			slog.Debug("storage: mount source not found", "path", path)
		} else {
			slog.Warn("storage: bind mount source not found under HOST_MOUNT_PREFIX, its size "+
				"will be 0 (mount the host path read-only under the prefix); further "+
				"misses are logged at debug", "path", path)
		}
		return 0
	}
	if err != nil {
		slog.Warn("storage: cannot stat mount source", "path", path, "error", err)
		return 0
	}
	mode := info.Mode()
	if mode.IsRegular() {
		return diskBytes(info)
	}
	if !mode.IsDir() {
		return 0
	}

	total := diskBytes(info)
	var seen uint64
	stack := []string{path}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := readDir(dir)
		if err != nil {
			slog.Warn("storage: cannot read directory", "path", dir, "error", err)
			continue
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			switch {
			case info.IsDir():
				total += diskBytes(info)
				stack = append(stack, filepath.Join(dir, e.Name()))
			case info.Mode().IsRegular():
				total += diskBytes(info)
			}
			seen++
			if seen >= maxEntries {
				slog.Warn("storage: mount source walk exceeded entry budget, recording partial size "+
					"(a large bind mount? unset HOST_MOUNT_PREFIX to skip bind mounts)",
					"path", path, "entries", seen)
				return total
			}
		}
	}
	return total
}

// readDir lists dir unsorted; entries read before a mid-listing error are
// still returned, like iterating Rust's read_dir and skipping failed entries.
func readDir(dir string) ([]fs.DirEntry, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, _ := f.ReadDir(-1)
	return entries, nil
}

func diskBytes(info fs.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Blocks) * 512
	}
	return 0
}

// SampleDisks snapshots every real filesystem, one DiskSample per unique mount
// point, skipping pseudo filesystems and zero-capacity devices.
//
// In a container the samples are the host filesystems that Sentinel's own
// mounts are on, named by their host mount point (see hostMountLabels).
func SampleDisks() []store.DiskSample {
	var labels map[string]string
	own, err1 := readUTF8("/proc/self/mountinfo")
	host, err2 := readUTF8("/proc/1/mountinfo")
	if err1 == nil && err2 == nil {
		labels = hostMountLabels(own, host)
	}
	return disksToSamples(listDisks(), labels)
}

func disksToSamples(disks []disk, labels map[string]string) []store.DiskSample {
	out := []store.DiskSample{}
	seen := map[string]bool{}
	for _, d := range disks {
		if isPseudoFS(d.fileSystem) || d.total == 0 {
			continue
		}
		mount := d.mountPoint
		if labels != nil {
			hostMount, ok := labels[mount]
			if !ok {
				continue
			}
			mount = hostMount
		}
		if seen[mount] {
			continue
		}
		seen[mount] = true
		used := saturatingSub(d.total, d.available)
		out = append(out, store.DiskSample{
			Mount:       mount,
			Total:       d.total,
			Used:        used,
			Available:   d.available,
			UsedPercent: float64(used) / float64(d.total) * 100,
		})
	}
	return out
}

// hostMountLabels maps each of Sentinel's own mount points to the host mount
// point of the same filesystem, or returns nil when Sentinel shares the host
// mount table (on the host, or without `--pid host`). A device mounted at
// several host paths is named by the shortest one, so the root disk is `/`.
func hostMountLabels(own, host string) map[string]string {
	if own == host {
		return nil
	}
	hostMounts := map[string]string{}
	for _, line := range lines(host) {
		device, mountPoint, fsType, ok := parseMountinfoLine(line)
		if !ok || isPseudoFS(fsType) {
			continue
		}
		if shortest, ok := hostMounts[device]; !ok || len(mountPoint) < len(shortest) {
			hostMounts[device] = mountPoint
		}
	}
	labels := map[string]string{}
	for _, line := range lines(own) {
		device, mountPoint, _, ok := parseMountinfoLine(line)
		if !ok {
			continue
		}
		if hostMount, ok := hostMounts[device]; ok {
			labels[mountPoint] = hostMount
		}
	}
	return labels
}

// parseMountinfoLine returns the major:minor, unescaped mount point and
// filesystem type of one /proc/<pid>/mountinfo line (proc(5)).
func parseMountinfoLine(line string) (device, mountPoint, fsType string, ok bool) {
	left, right, found := strings.Cut(line, " - ")
	if !found {
		return "", "", "", false
	}
	fields := strings.Split(left, " ")
	if len(fields) < 5 {
		return "", "", "", false
	}
	fsType, _, _ = strings.Cut(right, " ")
	return fields[2], unescapeMountPath(fields[4]), fsType, true
}

// unescapeMountPath decodes `\ooo` octal escapes (`\040` is a space). Like
// Rust's u8::from_str_radix, the three characters may start with '+'.
func unescapeMountPath(path string) string {
	out := make([]byte, 0, len(path))
	for i := 0; i < len(path); {
		if path[i] == '\\' && i+4 <= len(path) {
			if b, ok := parseOctalByte(path[i+1 : i+4]); ok {
				out = append(out, b)
				i += 4
				continue
			}
		}
		out = append(out, path[i])
		i++
	}
	return strings.ToValidUTF8(string(out), "�")
}

func parseOctalByte(s string) (byte, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" {
		return 0, false
	}
	var v uint
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return 0, false
		}
		v = v*8 + uint(s[i]-'0')
	}
	if v > 255 {
		return 0, false
	}
	return byte(v), true
}

// isPseudoFS reports kernel and virtual filesystems with no meaningful
// capacity for a server storage view.
func isPseudoFS(fs string) bool {
	switch fs {
	case "", "tmpfs", "devtmpfs", "overlay", "overlayfs", "squashfs", "proc", "sysfs",
		"cgroup", "cgroup2", "mqueue", "devpts", "ramfs", "nsfs", "tracefs", "debugfs",
		"autofs", "binfmt_misc", "fusectl", "configfs", "securityfs", "pstore", "bpf",
		"hugetlbfs":
		return true
	}
	return false
}
