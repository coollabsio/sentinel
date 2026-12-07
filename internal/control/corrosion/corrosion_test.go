package corrosion

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, root, relative, contents string) {
	t.Helper()
	path := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityIsAbsentUntilBothClusterFilesExist(t *testing.T) {
	root := t.TempDir()
	if identity, err := ReadIdentity(root); identity != nil || err != nil {
		t.Fatalf("got %v, %v", identity, err)
	}
	write(t, root, OwnerFile, "10.240.0.2\n")
	if identity, err := ReadIdentity(root); identity != nil || err != nil {
		t.Fatalf("got %v, %v", identity, err)
	}
	write(t, root, NodeNameFile, "worker-1\n")
	identity, err := ReadIdentity(root)
	if err != nil || *identity != (NodeIdentity{OwnerNodeIP: "10.240.0.2", NodeName: "worker-1"}) {
		t.Fatalf("got %v, %v", identity, err)
	}
	write(t, root, NodeNameFile, "bad.name\n")
	if _, err := ReadIdentity(root); err == nil || err.Error() != "The Corrosion Node DNS name is invalid." {
		t.Fatalf("got %v", err)
	}
}

func TestReadIdentityRejectsInvalidFiles(t *testing.T) {
	for owner, want := range map[string]string{
		"0.0.0.0\n":    "The Corrosion owner address is invalid.",
		"010.240.0.2":  "The Corrosion owner address is invalid.",
		"10.240.0.2/8": "The Corrosion owner address is invalid.",
		"10.240.\xff":  "The Corrosion identity could not be read.",
	} {
		root := t.TempDir()
		write(t, root, OwnerFile, owner)
		write(t, root, NodeNameFile, "worker-1")
		if _, err := ReadIdentity(root); err == nil || err.Error() != want {
			t.Errorf("owner %q: got %v, want %q", owner, err, want)
		}
	}
}

func TestParseQueryEvents(t *testing.T) {
	output := `{"columns":["host","path","workload_id","namespace","port","redirect_host","http_only","allow_http","temporary_redirect","noindex","strip_path","revision"]}
{"row":[1,["a.example.com","","web","default",3000,"",0,0,0,0,0,7,""]]}
{"row":[2,["b.example.com","","api","default",18446744073709551615,"",-1,1.0,1e2,-0,null,7,""]]}
{"eoq":{"time":0.001}}
`
	rows, err := ParseQueryEvents([]byte(output))
	if err != nil || len(rows) != 2 {
		t.Fatalf("got %v, %v", rows, err)
	}
	if host, ok := rows[0].Str(0); !ok || host != "a.example.com" {
		t.Errorf("host %q %v", host, ok)
	}
	if port, ok := rows[0].U64(4); !ok || port != 3000 {
		t.Errorf("port %d %v", port, ok)
	}
	if _, ok := rows[0].Str(4); ok {
		t.Error("a number is not a string")
	}
	if _, ok := rows[0].U64(13); ok {
		t.Error("a missing cell has no value")
	}
	if value, ok := rows[1].U64(4); !ok || value != 18446744073709551615 {
		t.Errorf("the largest u64 is exact: %d %v", value, ok)
	}
	if _, ok := rows[1].I64(4); ok {
		t.Error("a u64 above i64 is not an i64")
	}
	if value, ok := rows[1].I64(6); !ok || value != -1 {
		t.Errorf("i64 %d %v", value, ok)
	}
	if _, ok := rows[1].U64(6); ok {
		t.Error("a negative number is not a u64")
	}
	for _, index := range []int{7, 8, 9, 10} {
		if _, ok := rows[1].I64(index); ok {
			t.Errorf("cell %d is not an integer", index)
		}
	}

	empty, err := ParseQueryEvents([]byte("{\"columns\":[]}\n{\"eoq\":{\"time\":0.0}}\n"))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("got %v, %v", empty, err)
	}

	for input, want := range map[string]string{
		"{\"columns\":[]}\n{\"row\":[1,[\"a\"]]}\n": "Corrosion returned an incomplete query result.",
		"":                "Corrosion returned an incomplete query result.",
		"[1]\n\"text\"\n": "Corrosion returned an incomplete query result.",
		"{\"error\":\"no such table: ingress_http_routes\"}\n": "Corrosion could not run the query: no such table: ingress_http_routes",
		"{\"error\":{\"code\":1}}\n":                           "Corrosion could not run the query: unknown error",
		"{\"eoq\":{}}\n{\"error\":null}\n":                     "Corrosion could not run the query: unknown error",
		"{\"error\":\"" + strings.Repeat("é", 600) + "\"}":     "Corrosion could not run the query: " + strings.Repeat("é", 500),
		"not json": "Corrosion returned invalid query data.",
		"{\"eoq\":{}}\n{\"row\":[1,[\"\xff\"]]}\n": "Corrosion returned invalid query data.",
		"{\"eoq\":{}} x":                              "Corrosion returned invalid query data.",
		"{\"row\":[1]}\n{\"eoq\":{}}\n":               "Corrosion returned an invalid query row.",
		"{\"row\":[1,{\"0\":\"a\"}]}\n{\"eoq\":{}}\n": "Corrosion returned an invalid query row.",
		"{\"row\":null}\n{\"eoq\":{}}\n":              "Corrosion returned an invalid query row.",
		"{\"error\":\"first\"}\n\xff":                 "Corrosion could not run the query: first",
	} {
		if _, err := ParseQueryEvents([]byte(input)); err == nil || err.Error() != want {
			t.Errorf("input %q: got %v, want %q", input, err, want)
		}
	}

	nested, err := ParseQueryEvents([]byte(`{"row":[1,[[1,2],{"a":"b"}]]}{"eoq":null}{"row":[2,[]]}`))
	want := []Row{{[]any{json.Number("1"), json.Number("2")}, map[string]any{"a": "b"}}, {}}
	if err != nil || !reflect.DeepEqual(nested, want) {
		t.Fatalf("got %#v, %v", nested, err)
	}
}

func TestCorrosionSchemaDeclaresTheIngressRouteTableAndIsRewrittenWhenOutdated(t *testing.T) {
	if !strings.HasPrefix(Schema(), "CREATE TABLE IF NOT EXISTS workload_endpoints") ||
		!strings.Contains(Schema(), "CREATE TABLE IF NOT EXISTS ingress_route_options (host TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', options TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (host, path));") ||
		!strings.Contains(Schema(), "CREATE TABLE IF NOT EXISTS ingress_http_routes (host TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', workload_id TEXT NOT NULL DEFAULT '', namespace TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 0, redirect_host TEXT NOT NULL DEFAULT '', http_only INTEGER NOT NULL DEFAULT 0, allow_http INTEGER NOT NULL DEFAULT 0, temporary_redirect INTEGER NOT NULL DEFAULT 0, noindex INTEGER NOT NULL DEFAULT 0, strip_path INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (host, path));") {
		t.Fatal("the schema lacks a table")
	}
	root := t.TempDir()
	path := filepath.Join(root, "etc/corrosion/schemas/coolify.sql")
	write(t, root, "etc/corrosion/schemas/coolify.sql", "CREATE TABLE IF NOT EXISTS workload_endpoints (old);\n")
	if changed, err := EnsureSchema(root); !changed || err != nil {
		t.Fatalf("got %v, %v", changed, err)
	}
	contents, _ := os.ReadFile(path)
	info, _ := os.Stat(path)
	if string(contents) != Schema() || info.Mode().Perm() != 0o644 {
		t.Fatalf("schema file %q mode %v", contents, info.Mode())
	}
	if changed, err := EnsureSchema(root); changed || err != nil {
		t.Fatalf("got %v, %v", changed, err)
	}
}
