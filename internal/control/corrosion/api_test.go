package corrosion

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fakeCurl puts a `curl` on PATH that records its arguments and stdin in dir,
// prints stdout and stderr, and exits with code.
func fakeCurl(t *testing.T, stdout, stderr string, code int) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"" + dir + "/args\"\n" +
		"cat > \"" + dir + "/stdin\"\n" +
		"printf '%s' '" + stdout + "'\n" +
		"printf '%s' '" + stderr + "' >&2\n" +
		"exit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return dir
}

func read(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

func TestAPIPostsTheBodyThroughCurlStdin(t *testing.T) {
	dir := fakeCurl(t, `{"ok":true}`, "", 0)
	output, err := API("10.240.0.2", "queries", []byte(`"SELECT 1"`))
	if err != nil || string(output) != `{"ok":true}` {
		t.Fatalf("got %q, %v", output, err)
	}
	wantArgs := []string{
		"--fail-with-body", "--silent", "--show-error", "--connect-timeout", "5",
		"--max-time", "20", "--header", "Content-Type: application/json",
		"--data-binary", "@-", "http://10.240.0.2:8080/v1/queries",
	}
	if args := read(t, dir+"/args"); args != strings.Join(wantArgs, "\n")+"\n" {
		t.Errorf("args %q", args)
	}
	if stdin := read(t, dir+"/stdin"); stdin != `"SELECT 1"` {
		t.Errorf("stdin %q", stdin)
	}
}

func TestAPIFailures(t *testing.T) {
	fakeCurl(t, " rejected \n", "curl: (22) The requested URL returned error: 500\n", 2)
	if _, err := API("10.240.0.2", "transactions", nil); err == nil ||
		err.Error() != "rejected curl: (22) The requested URL returned error: 500" {
		t.Errorf("got %v", err)
	}
	fakeCurl(t, "", "", 7)
	if _, err := API("10.240.0.2", "transactions", nil); err == nil || err.Error() != "Corrosion rejected the request." {
		t.Errorf("got %v", err)
	}
	if _, err := API("10.240.0.02", "transactions", nil); err == nil || err.Error() != "The Node owner address is invalid." {
		t.Errorf("got %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := API("10.240.0.2", "transactions", nil); err == nil || err.Error() != "curl is unavailable." {
		t.Errorf("got %v", err)
	}
}

func TestBodiesAreEncodedLikeSerdeJSON(t *testing.T) {
	dir := fakeCurl(t, "", "", 0)
	err := PostTransaction("10.240.0.2", []Statement{
		{SQL: "DELETE FROM workload_endpoints WHERE owner_node_ip = ? AND updated_at < ?", Params: []any{"10.240.0.2", int64(1700000000)}},
		{SQL: "UPDATE t SET a = ?, b = ?, c = ?", Params: []any{"q\"\\<>&\u2028\b\f\n\r\t\x01\x1f\x7fé", true, uint16(443)}},
		{SQL: "DELETE FROM t"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `[["DELETE FROM workload_endpoints WHERE owner_node_ip = ? AND updated_at < ?",["10.240.0.2",1700000000]],` +
		`["UPDATE t SET a = ?, b = ?, c = ?",["q\"\\<>&` + "\u2028" + `\b\f\n\r\t\u0001\u001f` + "\x7fé" + `",true,443]],` +
		`["DELETE FROM t",[]]]`
	if stdin := read(t, dir+"/stdin"); stdin != want {
		t.Errorf("transaction\n got %s\nwant %s", stdin, want)
	}

	for _, query := range []struct {
		sql    string
		params []any
		want   string
	}{
		{"SELECT COUNT(*) FROM ingress_http_routes", nil, `"SELECT COUNT(*) FROM ingress_http_routes"`},
		{"SELECT 1 WHERE a < ?", []any{"web"}, `["SELECT 1 WHERE a < ?",["web"]]`},
	} {
		dir := fakeCurl(t, `{"eoq":{}}`, "", 0)
		rows, err := Query("10.240.0.2", query.sql, query.params...)
		if err != nil || len(rows) != 0 {
			t.Fatalf("got %v, %v", rows, err)
		}
		if stdin := read(t, dir+"/stdin"); stdin != query.want {
			t.Errorf("query got %s want %s", stdin, query.want)
		}
	}
}
