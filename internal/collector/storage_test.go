package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolvesHostPathWithAndWithoutPrefix(t *testing.T) {
	if got := resolveHostPath("", "/var/lib/docker/volumes/x/_data"); got != "/var/lib/docker/volumes/x/_data" {
		t.Fatalf("got %q", got)
	}
	if got := resolveHostPath("/host", "/var/lib/docker/volumes/x/_data"); got != "/host/var/lib/docker/volumes/x/_data" {
		t.Fatalf("got %q", got)
	}
}

func TestPseudoFilesystemsAreSkipped(t *testing.T) {
	for _, fs := range []string{"tmpfs", "overlay", "cgroup2", ""} {
		if !isPseudoFS(fs) {
			t.Errorf("%q should be pseudo", fs)
		}
	}
	for _, fs := range []string{"ext4", "xfs", "btrfs"} {
		if isPseudoFS(fs) {
			t.Errorf("%q should not be pseudo", fs)
		}
	}
}

// Host mount table as Sentinel reads it through `--pid host` (/proc/1/mountinfo).
const hostMountinfo = `29 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
30 29 253:2 / /data rw,relatime shared:2 - xfs /dev/vdb1 rw
31 29 0:25 / /run rw,nosuid shared:3 - tmpfs tmpfs rw
90 29 0:42 / /var/lib/docker/rootfs/overlayfs/abc rw shared:40 - overlay overlay rw
91 29 253:1 /var/lib/docker /mnt/docker\040copy rw shared:1 - ext4 /dev/vda1 rw
`

// The Sentinel container's own mount table (/proc/self/mountinfo).
const containerMountinfo = `600 500 0:42 / / rw,relatime - overlay overlay rw,lowerdir=/x
601 600 253:1 /data/coolify/sentinel /app/db rw,relatime - ext4 /dev/vda1 rw
602 600 253:1 /var/lib/docker/containers/x/hosts /etc/hosts rw,relatime - ext4 /dev/vda1 rw
603 600 253:2 /coolify/proxy /data/coolify/proxy ro,relatime - xfs /dev/vdb1 rw
604 600 0:25 /docker.sock /run/docker.sock rw - tmpfs tmpfs rw
`

func TestContainerMountsAreNamedByTheirHostFilesystem(t *testing.T) {
	labels := hostMountLabels(containerMountinfo, hostMountinfo)
	if labels == nil {
		t.Fatal("want labels")
	}
	for mount, want := range map[string]string{"/app/db": "/", "/etc/hosts": "/", "/data/coolify/proxy": "/data"} {
		if got, ok := labels[mount]; !ok || got != want {
			t.Errorf("%s: got %q %v, want %q", mount, got, ok, want)
		}
	}
	for _, mount := range []string{"/", "/run/docker.sock"} {
		if got, ok := labels[mount]; ok {
			t.Errorf("%s: got %q, want no label", mount, got)
		}
	}
}

func TestNoLabelsWhenSentinelSharesTheHostMountTable(t *testing.T) {
	if labels := hostMountLabels(hostMountinfo, hostMountinfo); labels != nil {
		t.Fatalf("got %v", labels)
	}
}

func TestMountinfoPathsAreUnescaped(t *testing.T) {
	labels := hostMountLabels("1 0 253:1 / /mnt/a\\040b rw - ext4 /dev/vda1 rw\n", hostMountinfo)
	if got := labels["/mnt/a b"]; got != "/" {
		t.Fatalf("got %q", got)
	}
}

func TestDirSizeMissingPathIsZero(t *testing.T) {
	if got := DirSize("/nonexistent/sentinel/storage/path"); got != 0 {
		t.Fatalf("got %d", got)
	}
}

func TestDirSizeSumsFileBlocks(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeZeros(t, filepath.Join(dir, "a.bin"), 8192)
	writeZeros(t, filepath.Join(dir, "sub", "b.bin"), 4096)
	if got := DirSize(dir); got < 12*1024 {
		t.Fatalf("got %d, want at least the two files' blocks", got)
	}
}

func TestDirSizeBoundedStopsAtEntryCap(t *testing.T) {
	dir := t.TempDir()
	for i := range 10 {
		writeZeros(t, filepath.Join(dir, "f"+string(rune('0'+i))+".bin"), 4096)
	}
	full := dirSizeBounded(dir, ^uint64(0))
	capped := dirSizeBounded(dir, 3)
	if capped >= full {
		t.Fatalf("capped=%d full=%d", capped, full)
	}
}

func TestDiskSamplesUseHostLabelsAndSkipPseudo(t *testing.T) {
	disks := []disk{
		{fileSystem: "overlay", mountPoint: "/", total: 100, available: 50},
		{fileSystem: "ext4", mountPoint: "/app/db", total: 1000, available: 250},
		{fileSystem: "ext4", mountPoint: "/etc/hosts", total: 1000, available: 250},
		{fileSystem: "xfs", mountPoint: "/data/coolify/proxy", total: 0, available: 0},
		{fileSystem: "ext4", mountPoint: "/unlabelled", total: 10, available: 1},
	}
	got := disksToSamples(disks, hostMountLabels(containerMountinfo, hostMountinfo))
	if len(got) != 1 || got[0].Mount != "/" || got[0].Used != 750 || got[0].UsedPercent != 75 {
		t.Fatalf("got %+v", got)
	}
}

func writeZeros(t *testing.T, path string, n int) {
	t.Helper()
	if err := os.WriteFile(path, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}
