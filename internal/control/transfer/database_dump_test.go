package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func databaseImportRequest() *controlv1.DatabaseRestoreRequest {
	return &controlv1.DatabaseRestoreRequest{
		RestoreId:     "import-1",
		ContainerName: "db-1",
		Engine:        "postgresql",
		Database:      "app",
		Sha256:        strings.Repeat("a", 64),
		ArchiveBytes:  10,
		TransferId:    "transfer-1",
		Compression:   "gzip",
		Format:        "sql",
	}
}

func with(request *controlv1.DatabaseRestoreRequest, change func(*controlv1.DatabaseRestoreRequest)) *controlv1.DatabaseRestoreRequest {
	changed := proto.Clone(request).(*controlv1.DatabaseRestoreRequest)
	change(changed)
	return changed
}

func TestDatabaseImportAcceptsOnlyFixedCompressionsFormatsAndOneSource(t *testing.T) {
	request := databaseImportRequest()
	if err := validateImport(request); err != nil {
		t.Fatal(err)
	}
	// A restore keeps its old rules: a zstd dump from a URL.
	if validateDatabaseRestore(request) == nil {
		t.Fatal("a restore accepted an import")
	}
	restore := with(request, func(r *controlv1.DatabaseRestoreRequest) {
		r.Url, r.TransferId, r.Compression, r.Format = "https://s3.example/dump", "", "", ""
	})
	if err := validateDatabaseRestore(restore); err != nil {
		t.Fatal(err)
	}
	if err := validateImport(restore); err != nil {
		t.Fatal(err)
	}
	if validateImport(with(request, func(r *controlv1.DatabaseRestoreRequest) { r.Url = "https://s3.example/dump" })) == nil {
		t.Fatal("an import with two sources passed")
	}
	for _, c := range []struct {
		engine, format, database string
		valid                    bool
	}{
		{"mysql", "dump", "app", false},
		{"mysql", "sql", "", true},
		{"mariadb", "sql", "app", true},
		{"mongodb", "sql", "", false},
		{"mongodb", "dump", "", true},
		{"redis", "dump", "", true},
		{"postgresql", "dump", "", false},
		{"postgresql", "sql", "", true},
	} {
		candidate := with(request, func(r *controlv1.DatabaseRestoreRequest) {
			r.Engine, r.Format, r.Database = c.engine, c.format, c.database
		})
		if got := validateImport(candidate) == nil; got != c.valid {
			t.Errorf("%s %s: valid %v, want %v", c.engine, c.format, got, c.valid)
		}
	}
	if validateImport(with(request, func(r *controlv1.DatabaseRestoreRequest) { r.Compression = "bzip2" })) == nil {
		t.Fatal("bzip2 passed")
	}
	if validateImport(with(request, func(r *controlv1.DatabaseRestoreRequest) { r.TransferId = "../x" })) == nil {
		t.Fatal("an invalid transfer ID passed")
	}
}

func TestDatabaseRestoreLeftoversAreDeletedAtStart(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "var/lib/coolify/database-restores")
	if err := os.MkdirAll(filepath.Join(directory, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "old.download"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	removeDatabaseLeftovers(root)
	if _, err := os.Stat(filepath.Join(directory, "old.download")); err == nil {
		t.Fatal("the leftover archive stayed")
	}
	if info, err := os.Stat(filepath.Join(directory, "keep")); err != nil || !info.IsDir() {
		t.Fatal("a directory was deleted")
	}
}

// The scripts match testdata/scripts.golden, which the Rust oracle printed
// with the Rust constants (docs/go-port/oracles.md).
func TestDatabaseScriptsMatchTheRustScripts(t *testing.T) {
	golden, err := os.ReadFile("testdata/scripts.golden")
	if err != nil {
		t.Fatal(err)
	}
	var printed strings.Builder
	for _, name := range []string{"postgresql", "mysql", "mariadb", "mongodb", "redis", "keydb", "dragonfly"} {
		e := engines[name]
		for _, database := range []string{"", "app"} {
			for _, mode := range []string{"dump", "restore", "sql"} {
				var script string
				var arguments []string
				switch mode {
				case "dump":
					script, arguments = e.script(false, database)
				case "restore":
					script, arguments = e.script(true, database)
				default:
					script, arguments = e.sqlScript(database)
				}
				fmt.Fprintf(&printed, "=== %s %s [%s]\n%s\n--- %s\n", name, mode, database, script, strings.Join(arguments, "\x00"))
			}
		}
	}
	if printed.String() != string(golden) {
		t.Fatalf("the scripts differ from the Rust scripts:\n%s", printed.String())
	}
}

func hostFileImportRequest() *controlv1.DatabaseRestoreRequest {
	return with(databaseImportRequest(), func(r *controlv1.DatabaseRestoreRequest) {
		r.TransferId, r.Sha256, r.HostPath = "", "", "/backups/dump.sql.gz"
	})
}

func TestDatabaseImportFromAHostPathNeedsOneSourceAndACleanAbsolutePath(t *testing.T) {
	if err := validateHostFileImport(hostFileImportRequest()); err != nil {
		t.Fatal(err)
	}
	if err := validateHostFileImport(databaseImportRequest()); err != nil {
		t.Fatalf("an upload under the host file capability: %v", err)
	}
	if err := validateHostFileImport(with(hostFileImportRequest(), func(r *controlv1.DatabaseRestoreRequest) { r.Sha256 = strings.Repeat("b", 64) })); err != nil {
		t.Fatalf("a host path with a checksum: %v", err)
	}
	for _, c := range []struct {
		name   string
		change func(*controlv1.DatabaseRestoreRequest)
		want   string
	}{
		{"with a URL", func(r *controlv1.DatabaseRestoreRequest) { r.Url = "https://s3.example/dump" }, "An import needs a download URL, a transfer, or a host path."},
		{"with a transfer", func(r *controlv1.DatabaseRestoreRequest) { r.TransferId = "transfer-1" }, "An import needs a download URL, a transfer, or a host path."},
		{"no source", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath, r.Sha256 = "", strings.Repeat("a", 64) }, "An import needs a download URL, a transfer, or a host path."},
		{"relative", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "backups/dump.sql" }, "The host path is invalid."},
		{"dot dot", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "/backups/../etc/shadow" }, "The host path is invalid."},
		{"trailing slash", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "/backups/" }, "The host path is invalid."},
		{"double slash", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "//backups/dump.sql" }, "The host path is invalid."},
		{"NUL", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "/backups/dump\x00.sql" }, "The host path is invalid."},
		{"too long", func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "/" + strings.Repeat("a", 4096) }, "The host path is invalid."},
		{"bad checksum", func(r *controlv1.DatabaseRestoreRequest) { r.Sha256 = "XYZ" }, "The checksum is invalid."},
	} {
		err := validateHostFileImport(with(hostFileImportRequest(), c.change))
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	if err := validateHostFileImport(with(hostFileImportRequest(), func(r *controlv1.DatabaseRestoreRequest) { r.HostPath = "/" + strings.Repeat("a", 4095) })); err != nil {
		t.Fatalf("a path of 4096 bytes: %v", err)
	}
	// Only the host file capability reads host files.
	if validateImport(hostFileImportRequest()) == nil {
		t.Fatal("database.import.v1 accepted a host path")
	}
	restore := with(hostFileImportRequest(), func(r *controlv1.DatabaseRestoreRequest) {
		r.Compression, r.Format, r.Sha256 = "", "", strings.Repeat("a", 64)
	})
	if validateDatabaseRestore(restore) == nil {
		t.Fatal("database.restore.v1 accepted a host path")
	}
}

// hostFileExecutor is the serial executor of a node whose podman reports a
// running workload `db-1` and writes the stdin of `exec -i` to
// root/imported.
func hostFileExecutor(t *testing.T) (*control.Executor, string) {
	t.Helper()
	node := controltest.NewNode(t)
	node.Podman = filepath.Join(node.Root, "podman")
	script := fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
"container inspect") echo '[{"Id":"0123abcd","Config":{"Labels":{"coolify.managed":"true","coolify.workload":"db"}},"State":{"Running":true}}]';;
"exec -i") cat > '%s/imported';;
esac
exit 0
`, node.Root)
	if err := os.WriteFile(node.Podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return controltest.NewExecutor(t, node, New(node).Handlers...), node.Root
}

func executeHostFileCommand(t *testing.T, executor *control.Executor, id string, payload any) *controlv1.CommandResult {
	t.Helper()
	cmd := controltest.Command(id, protocol.CapabilityDatabaseImportHostFile)
	switch p := payload.(type) {
	case *controlv1.DatabaseRestoreRequest:
		cmd.Payload = &controlv1.Command_DatabaseRestore{DatabaseRestore: p}
	case *controlv1.DatabaseImportInspectRequest:
		cmd.Payload = &controlv1.Command_DatabaseImportInspect{DatabaseImportInspect: p}
	}
	execution := executor.Execute(cmd, true)
	if !execution.Accepted {
		t.Fatalf("%s was refused: %v", id, execution.Result)
	}
	return execution.Result
}

func writeHostFile(t *testing.T, root, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, path), content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseImportReadsAHostFileInPlaceAndKeepsIt(t *testing.T) {
	executor, root := hostFileExecutor(t)
	content := []byte("CREATE TABLE users (id int);\n")
	writeHostFile(t, root, "/backups/dump.sql", content)
	sum := sha256.Sum256(content)

	for _, checksum := range []string{"", hex.EncodeToString(sum[:])} {
		_ = os.Remove(filepath.Join(root, "imported"))
		request := with(hostFileImportRequest(), func(r *controlv1.DatabaseRestoreRequest) {
			r.RestoreId, r.HostPath, r.Compression, r.Sha256, r.ArchiveBytes = "import-"+checksum[:min(len(checksum), 8)]+"x", "/backups/dump.sql", "none", checksum, uint64(len(content))
			if checksum == "" {
				// The size is unknown: Sentinel reports the size of the file.
				r.ArchiveBytes = 0
			}
		})
		restored := executeHostFileCommand(t, executor, "poll-0", request).GetDatabaseRestore()
		for i := 1; restored.GetState() == "running" && i < 100; i++ {
			time.Sleep(20 * time.Millisecond)
			restored = executeHostFileCommand(t, executor, fmt.Sprintf("poll-%d", i), request).GetDatabaseRestore()
		}
		if restored.GetState() != "succeeded" || restored.GetBytesTotal() != uint64(len(content)) || restored.GetBytesDone() != uint64(len(content)) {
			t.Fatalf("checksum %q: %v", checksum, restored)
		}
		imported, err := os.ReadFile(filepath.Join(root, "imported"))
		if err != nil || !bytes.Equal(imported, content) {
			t.Fatalf("checksum %q: imported %q, %v", checksum, imported, err)
		}
		if !exists(filepath.Join(root, "/backups/dump.sql")) {
			t.Fatal("the host file was deleted")
		}
	}

	wrongSum := with(hostFileImportRequest(), func(r *controlv1.DatabaseRestoreRequest) {
		r.RestoreId, r.HostPath, r.Compression, r.Sha256, r.ArchiveBytes = "import-wrong-sum", "/backups/dump.sql", "none", strings.Repeat("0", 64), 0
	})
	restored := executeHostFileCommand(t, executor, "wrong-0", wrongSum).GetDatabaseRestore()
	for i := 1; restored.GetState() == "running" && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
		restored = executeHostFileCommand(t, executor, fmt.Sprintf("wrong-%d", i), wrongSum).GetDatabaseRestore()
	}
	if restored.GetState() != "failed" || !strings.Contains(restored.GetError(), "checksum") {
		t.Fatalf("wrong checksum: %v", restored)
	}
}

func TestDatabaseImportRefusesAMissingChangedOrNonRegularHostFile(t *testing.T) {
	executor, root := hostFileExecutor(t)
	writeHostFile(t, root, "/backups/dump.sql", []byte("SELECT 1;\n"))
	if err := os.MkdirAll(filepath.Join(root, "backups/directory"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "backups/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "backups/directory"), filepath.Join(root, "backups/link")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path  string
		bytes uint64
		want  string
	}{
		{"/backups/missing.sql", 0, "The file does not exist on the server."},
		{"/backups/dump.sql", 11, "The file changed since it was checked. Check it again."},
		{"/backups/directory", 0, "The host path is not a regular file."},
		{"/backups/fifo", 0, "The host path is not a regular file."},
		{"/backups/link", 0, "The host path is not a regular file."},
	} {
		request := with(hostFileImportRequest(), func(r *controlv1.DatabaseRestoreRequest) {
			r.RestoreId, r.HostPath, r.ArchiveBytes = "import-refused", c.path, c.bytes
		})
		failure := controltest.Error(executeHostFileCommand(t, executor, "refused", request))
		if failure == nil || failure.GetMessage() != c.want {
			t.Errorf("%s: got %v, want %q", c.path, failure, c.want)
		}
	}
	if exists(filepath.Join(root, "imported")) {
		t.Fatal("a refused import ran")
	}
}

func TestDatabaseImportInspectReturnsTheSizeAndTheFirstMebibyte(t *testing.T) {
	executor, root := hostFileExecutor(t)
	small := []byte("-- PostgreSQL database dump\n")
	large := bytes.Repeat([]byte("0123456789abcdef"), 70_000) // 1.07 MiB
	writeHostFile(t, root, "/backups/small.sql", small)
	writeHostFile(t, root, "/backups/large.sql", large)
	writeHostFile(t, root, "/backups/empty.sql", nil)
	if err := os.Symlink(filepath.Join(root, "backups/small.sql"), filepath.Join(root, "backups/link.sql")); err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string][]byte{
		"/backups/small.sql": small,
		"/backups/link.sql":  small,
		"/backups/large.sql": large[:1024*1024],
	} {
		result := executeHostFileCommand(t, executor, "inspect", &controlv1.DatabaseImportInspectRequest{Path: path})
		inspected := result.GetDatabaseImportInspect()
		size := uint64(len(small))
		if path == "/backups/large.sql" {
			size = uint64(len(large))
		}
		if failure := controltest.Error(result); failure != nil || inspected.GetSizeBytes() != size || !bytes.Equal(inspected.GetHead(), want) {
			t.Errorf("%s: %v size %d head %d bytes", path, failure, inspected.GetSizeBytes(), len(inspected.GetHead()))
		}
	}

	if err := os.MkdirAll(filepath.Join(root, "backups/directory"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "backups/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/backups/missing.sql": "The file does not exist on the server.",
		"/backups/empty.sql":   "The file is empty.",
		"/backups/directory":   "The host path is not a regular file.",
		"/backups/fifo":        "The host path is not a regular file.",
	} {
		failure := controltest.Error(executeHostFileCommand(t, executor, "inspect", &controlv1.DatabaseImportInspectRequest{Path: path}))
		if failure == nil || failure.GetMessage() != want || failure.GetCode() != "database_import_inspect_failed" {
			t.Errorf("%s: got %v, want %q", path, failure, want)
		}
	}

	// An invalid path is refused before it runs.
	for _, path := range []string{"backups/small.sql", "/backups/../backups/small.sql", ""} {
		cmd := controltest.Command("inspect", protocol.CapabilityDatabaseImportHostFile)
		cmd.Payload = &controlv1.Command_DatabaseImportInspect{DatabaseImportInspect: &controlv1.DatabaseImportInspectRequest{Path: path}}
		if executor.Execute(cmd, true).Accepted {
			t.Errorf("%q was accepted", path)
		}
	}
}
