package workload

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func workloadFile(path, content string) *controlv1.WorkloadFile {
	return &controlv1.WorkloadFile{Path: path, Content: []byte(content)}
}

func workloadDirectory(path string) *controlv1.WorkloadFile {
	return &controlv1.WorkloadFile{Path: path, Directory: true}
}

func filesRequest(files ...*controlv1.WorkloadFile) *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{Name: "coolify-p1test-main", Files: files}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestAcceptsFilesAndDirectoriesAndMountsEachOne(t *testing.T) {
	args, err := fileMountArgs("/", filesRequest(workloadFile("/etc/app/config.yml", "a: 1"), workloadDirectory("/data")))
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{
		"--mount",
		"type=bind,source=/var/lib/coolify/workload-files/coolify-p1test-main/etc/app/config.yml,target=/etc/app/config.yml",
		"--mount",
		"type=bind,source=/var/lib/coolify/workload-files/coolify-p1test-main/data,target=/data",
	})
	if args, err := fileMountArgs("/", filesRequest()); err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
}

func TestRejectsInvalidPaths(t *testing.T) {
	for _, path := range []string{"", "relative", "/", "/etc/", "/etc//app", "/etc/../shadow", "/etc/./app", "/a,b", "/a\x00b", "/a\nb", "/proc", "/proc/self", "/sys/kernel", "/dev/null", "/run/secrets", "/run/secrets/key"} {
		if _, err := fileMountArgs("/", filesRequest(workloadFile(path, "x"))); err == nil {
			t.Fatalf("%q must be rejected", path)
		}
	}
	for _, path := range []string{"/a:b", "/process", "/devices/x", "/run/secretsx", "/run/app.sock"} {
		if _, err := fileMountArgs("/", filesRequest(workloadFile(path, "x"))); err != nil {
			t.Fatalf("%q must be accepted: %v", path, err)
		}
	}
}

func TestRejectsDuplicatesLimitsAndInvalidModes(t *testing.T) {
	refused := func(request *controlv1.WorkloadDeployRequest) bool {
		_, err := fileMountArgs("/", request)
		return err != nil
	}
	if !refused(filesRequest(workloadFile("/a", ""), workloadDirectory("/a"))) {
		t.Fatal("a path twice")
	}
	withVolume := filesRequest(workloadFile("/data", ""))
	withVolume.Mounts = append(withVolume.Mounts, &controlv1.WorkloadVolumeMount{VolumeName: "coolify-vol-x", ContainerPath: "/data"})
	if !refused(withVolume) {
		t.Fatal("a volume path")
	}
	if !refused(filesRequest(workloadFile("/a", ""), workloadFile("/a/b", ""))) {
		t.Fatal("a file below a file")
	}
	if refused(filesRequest(workloadDirectory("/a"), workloadFile("/a/b", ""))) {
		t.Fatal("a file below a directory")
	}
	withContent := workloadDirectory("/a")
	withContent.Content = []byte("x")
	if !refused(filesRequest(withContent)) {
		t.Fatal("a directory with content")
	}
	files := func(count int, content string) *controlv1.WorkloadDeployRequest {
		request := filesRequest()
		for i := range count {
			request.Files = append(request.Files, workloadFile(fmt.Sprintf("/f%d", i), content))
		}
		return request
	}
	if !refused(files(maxFiles+1, "")) || refused(files(maxFiles, "")) {
		t.Fatal("the file count limit")
	}
	mib := string(make([]byte, maxFileBytes))
	if refused(filesRequest(workloadFile("/big", mib))) || !refused(filesRequest(workloadFile("/big", mib+"x"))) {
		t.Fatal("the file size limit")
	}
	if refused(files(4, mib)) || !refused(files(5, mib)) {
		t.Fatal("the total size limit")
	}
	for _, test := range []struct {
		mode     string
		accepted bool
	}{{"0644", true}, {"600", true}, {"0777", true}, {"4755", false}, {"0888", false}, {"644 ", false}, {"12", false}, {"00644", false}} {
		entry := workloadFile("/a", "")
		entry.Mode = test.mode
		if refused(filesRequest(entry)) == test.accepted {
			t.Fatal(test.mode)
		}
	}
}

func TestWritesRewritesAndRemovesTheFilesOfAContainer(t *testing.T) {
	root := t.TempDir()
	script := workloadFile("/usr/local/bin/init.sh", "#!/bin/sh\necho hi\n")
	script.Mode = "0755"
	first := filesRequest(workloadFile("/etc/app/config.yml", "a: 1"), script, workloadDirectory("/data"), workloadFile("/data/seed.txt", "seed"))
	if _, err := fileMountArgs(root, first); err != nil {
		t.Fatal(err)
	}
	if err := writeFiles(root, first); err != nil {
		t.Fatal(err)
	}
	base := filesContainerDir(root, "coolify-p1test-main")
	assertEqual(t, modeOf(t, filepath.Join(root, filesDir)), os.FileMode(0o700))
	assertEqual(t, modeOf(t, base), os.FileMode(0o700))
	assertEqual(t, readFile(t, filepath.Join(base, "etc/app/config.yml")), "a: 1")
	assertEqual(t, modeOf(t, filepath.Join(base, "etc/app/config.yml")), os.FileMode(0o644))
	assertEqual(t, modeOf(t, filepath.Join(base, "etc/app")), os.FileMode(0o755))
	assertEqual(t, modeOf(t, filepath.Join(base, "usr/local/bin/init.sh")), os.FileMode(0o755))
	assertEqual(t, modeOf(t, filepath.Join(base, "data")), os.FileMode(0o755))
	assertEqual(t, readFile(t, filepath.Join(base, "data/seed.txt")), "seed")

	// A second deploy of the same name replaces every file.
	writeFile(t, filepath.Join(base, "data/written-by-app"), "x")
	if err := writeFiles(root, filesRequest(workloadFile("/etc/app/config.yml", "a: 2"))); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readFile(t, filepath.Join(base, "etc/app/config.yml")), "a: 2")
	if exists(filepath.Join(base, "data")) || exists(filepath.Join(base, "usr")) {
		t.Fatal("old files remain")
	}

	// The other slot of the workload keeps its own files.
	other := filesRequest(workloadFile("/etc/app/config.yml", "a: 3"))
	other.Name = "coolify-p1test-next"
	if err := writeFiles(root, other); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, readFile(t, filepath.Join(base, "etc/app/config.yml")), "a: 2")

	// A deploy without files deletes the directory, and so does remove.
	if err := writeFiles(root, filesRequest()); err != nil {
		t.Fatal(err)
	}
	if exists(base) {
		t.Fatal("the directory remains")
	}
	if err := removeFiles(root, "coolify-p1test-next"); err != nil {
		t.Fatal(err)
	}
	if exists(filesContainerDir(root, "coolify-p1test-next")) {
		t.Fatal("the other directory remains")
	}
	if err := removeFiles(root, "coolify-p1test-next"); err != nil {
		t.Fatal(err)
	}
}
