package transfer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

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
