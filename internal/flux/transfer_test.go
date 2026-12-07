package flux

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransfersServeAConfinedFileOneTimeToItsNode(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(filepath.Join(root, "imports"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "imports/restore"), []byte("dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "imports/link")); err != nil {
		t.Fatal(err)
	}
	transfers := &Transfers{}
	sha256 := strings.Repeat("a", 64)
	register := func(path string, size uint64) error {
		return transfers.register("transfer-1", "server-1", path, size, sha256, 60)
	}
	file := filepath.Join(root, "imports/restore")
	if err := register(file, 4); !errors.Is(err, errTransfersDisabled) {
		t.Fatalf("got %v, want disabled", err)
	}
	transfers.SetRoot(root)
	for _, refused := range []struct {
		path string
		size uint64
	}{
		{file, 5},
		{filepath.Join(root, "imports/link"), 4},
		{root + "/imports/../../etc/passwd", 4},
		{filepath.Join(root, "imports"), 4},
	} {
		if err := register(refused.path, refused.size); err == nil {
			t.Fatalf("registered %s with size %d", refused.path, refused.size)
		}
	}
	if err := register(file, 4); err != nil {
		t.Fatal(err)
	}
	if _, ok := transfers.take("transfer-1", "server-2"); ok {
		t.Fatal("another node took the transfer")
	}
	taken, ok := transfers.take("transfer-1", "server-1")
	if !ok || taken.sizeBytes != 4 {
		t.Fatal(taken, ok)
	}
	if _, ok := transfers.take("transfer-1", "server-1"); ok {
		t.Fatal("the transfer was served twice")
	}
	if err := register(file, 4); err != nil {
		t.Fatal(err)
	}
	transfers.remove("transfer-1")
	if _, ok := transfers.take("transfer-1", "server-1"); ok {
		t.Fatal("a removed transfer was served")
	}
}
