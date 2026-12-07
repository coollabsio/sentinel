package workload

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func socketRequest(paths ...string) *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{Name: "coolify-p1test-main", ContainerSocketPaths: paths}
}

func TestMountsTheHostSocketReadWriteAtEachPath(t *testing.T) {
	args, err := socketMountArgs(socketRequest("/var/run/docker.sock", "/run/podman.sock"))
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{
		"--volume", "/run/podman/podman.sock:/var/run/docker.sock",
		"--volume", "/run/podman/podman.sock:/run/podman.sock",
	})
	if args, err := socketMountArgs(socketRequest()); err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
}

func TestRejectsInvalidAndDuplicatePaths(t *testing.T) {
	for _, path := range []string{"", "relative.sock", "/", "/var/run/", "/var//run/docker.sock", "/var/../docker.sock", "/a,b", "/a:b", "/a:/b:ro", "/a\nb", "/proc/docker.sock", "/sys/docker.sock", "/dev/docker.sock", "/run/secrets/docker.sock"} {
		_, err := socketMountArgs(socketRequest(path))
		assertError(t, err, "A container socket path is invalid.", path)
	}
	if _, err := socketMountArgs(socketRequest(repeat("/a.sock", 5)...)); err == nil {
		t.Fatal("five paths must be refused")
	}
	_, err := socketMountArgs(socketRequest("/docker.sock", "/docker.sock"))
	assertError(t, err, "The path /docker.sock is used twice.")
	withMount := socketRequest("/data")
	withMount.Mounts = []*controlv1.WorkloadVolumeMount{{ContainerPath: "/data"}}
	if _, err := socketMountArgs(withMount); err == nil {
		t.Fatal("a volume path must be refused")
	}
	withFile := socketRequest("/etc/app.sock")
	withFile.Files = []*controlv1.WorkloadFile{{Path: "/etc/app.sock"}}
	if _, err := socketMountArgs(withFile); err == nil {
		t.Fatal("a file path must be refused")
	}
}

func TestFailsWithoutTheHostSocket(t *testing.T) {
	root := t.TempDir()
	if err := ensureHostSocket(root, socketRequest()); err != nil {
		t.Fatal(err)
	}
	assertError(t, ensureHostSocket(root, socketRequest("/var/run/docker.sock")), "The Podman socket /run/podman/podman.sock is not available on this server.")
	dir := filepath.Join(root, "run/podman")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "podman.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := ensureHostSocket(root, socketRequest("/var/run/docker.sock")); err != nil {
		t.Fatal(err)
	}
}
