package logarchive

import (
	"os"
	"path/filepath"
	"testing"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeLines(t *testing.T, w *archiveWriter, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if err := w.writeLine([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
}

func TestRotatesPastTheSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner/c.0123456789ab.log")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rotatedPath(path), []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := openArchiveWriter(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	writeLines(t, w, "0123456789\n", "second\n", "third\n")
	if got := readFile(t, rotatedPath(path)); got != "0123456789\n" {
		t.Errorf("rotated = %q", got)
	}
	if got := readFile(t, path); got != "second\nthird\n" {
		t.Errorf("current = %q", got)
	}
}

func TestCreatesFilesAndDirectoriesReadableByTheOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root/owner/c.0123456789ab.log")
	w, err := openArchiveWriter(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	writeLines(t, w, "one\n", "two\n")
	mode := func(p string) os.FileMode {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	for p, want := range map[string]os.FileMode{
		filepath.Join(dir, "root"): 0o700,
		filepath.Dir(path):         0o700,
		path:                       0o600,
		rotatedPath(path):          0o600,
	} {
		if got := mode(p); got != want {
			t.Errorf("%s mode = %o, want %o", p, got, want)
		}
	}
}

func TestAppendsToAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.log")
	if err := os.WriteFile(path, []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := openArchiveWriter(path, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	writeLines(t, w, "two\n")
	if got := readFile(t, path); got != "one\ntwo\n" {
		t.Errorf("%q", got)
	}
}

func TestResumesFromTheRotatedFileWhenTheCurrentOneIsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.log")
	if _, ok := readResumePoint(path); ok {
		t.Fatal("resume point without files")
	}
	os.WriteFile(rotatedPath(path), []byte("2026-10-27T10:15:30.5Z old\n"), 0o644)
	os.WriteFile(path, nil, 0o644)
	if at, ok := readResumePoint(path); !ok || at != ts(t, "2026-10-27T10:15:30.5Z") {
		t.Errorf("resume point = %v, %v", at, ok)
	}
	os.WriteFile(path, []byte("2026-10-27T10:15:31Z new\n"), 0o644)
	if at, ok := readResumePoint(path); !ok || at != ts(t, "2026-10-27T10:15:31Z") {
		t.Errorf("resume point = %v, %v", at, ok)
	}
}
