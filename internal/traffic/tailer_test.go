package traffic

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func appendFile(t *testing.T, path string, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

func openTailer(t *testing.T) (string, string, *Tailer) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	ok(t, os.WriteFile(path, nil, 0o644))
	tl, err := OpenTailer(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tl.Close() })
	return dir, path, tl
}

func poll(t *testing.T, tl *Tailer) []string {
	t.Helper()
	lines, err := tl.PollLines(nil)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, l := range lines {
		out = append(out, string(l))
	}
	return out
}

func eqLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestYieldsCompleteLinesAppendedAfterOpen(t *testing.T) {
	_, path, tl := openTailer(t)
	appendFile(t, path, "line one\nline two\n")
	eqLines(t, poll(t, tl), "line one", "line two")
}

func TestOpenStartsAtEofAndSkipsExistingLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	ok(t, os.WriteFile(path, []byte("history line\n"), 0o644))
	tl, err := OpenTailer(path)
	ok(t, err)
	defer tl.Close()
	appendFile(t, path, "new line\n")
	eqLines(t, poll(t, tl), "new line")
}

func TestOpenFromStartYieldsExistingLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	ok(t, os.WriteFile(path, []byte("first\nsecond\n"), 0o644))
	tl, err := OpenTailerFromStart(path)
	ok(t, err)
	defer tl.Close()
	appendFile(t, path, "third\n")
	eqLines(t, poll(t, tl), "first", "second", "third")
}

func TestBuffersPartialLineUntilNewlineArrives(t *testing.T) {
	_, path, tl := openTailer(t)
	appendFile(t, path, "incomplete line without newline yet")
	eqLines(t, poll(t, tl))
	appendFile(t, path, "\n")
	eqLines(t, poll(t, tl), "incomplete line without newline yet")
}

func TestSurvivesRotationAndReadsNewFileFromStart(t *testing.T) {
	dir, path, tl := openTailer(t)
	appendFile(t, path, "old file line\n")
	eqLines(t, poll(t, tl), "old file line")

	ok(t, os.Rename(path, filepath.Join(dir, "access.log.1")))
	ok(t, os.WriteFile(path, []byte("new file line\n"), 0o644))
	eqLines(t, poll(t, tl), "new file line")
}

func TestSurvivesTruncationAndReadsFromStart(t *testing.T) {
	_, path, tl := openTailer(t)
	appendFile(t, path, "a long line that will be truncated away\n")
	eqLines(t, poll(t, tl), "a long line that will be truncated away")

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	ok(t, err)
	_, err = f.WriteString("short\n")
	ok(t, err)
	ok(t, f.Close())
	eqLines(t, poll(t, tl), "short")
}
