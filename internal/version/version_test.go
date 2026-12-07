package version

import (
	"os"
	"regexp"
	"testing"
)

// Cargo.toml is the bump location until the Rust code is removed; delete this
// test in the swap wave.
func TestPackageMatchesCargoWorkspaceVersion(t *testing.T) {
	data, err := os.ReadFile("../../Cargo.toml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\[workspace\.package\]\s*\nversion = "([^"]+)"`).FindSubmatch(data)
	if m == nil {
		t.Fatal("no [workspace.package] version in Cargo.toml")
	}
	if got := string(m[1]); got != Package {
		t.Fatalf("Cargo.toml version %q, version.Package %q", got, Package)
	}
}
