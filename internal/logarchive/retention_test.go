package logarchive

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const day = 24 * time.Hour

func file(name string, size uint64, ageDays int, now time.Time) archivedFile {
	return archivedFile{path: name, size: size, modified: now.Add(-time.Duration(ageDays) * day)}
}

func weekLimits(maxTotalBytes uint64) limits {
	return limits{maxAge: 7 * day, maxTotalBytes: maxTotalBytes}
}

func TestDeletesExpiredFiles(t *testing.T) {
	now := time.Now()
	files := []archivedFile{file("old", 1, 8, now), file("new", 1, 1, now)}
	if got := selectForDeletion(files, nil, now, weekLimits(100)); !slices.Equal(got, []string{"old"}) {
		t.Errorf("%v", got)
	}
}

func TestCapsTheTotalOldestFirst(t *testing.T) {
	now := time.Now()
	files := []archivedFile{file("c", 10, 1, now), file("a", 10, 3, now), file("b", 10, 2, now)}
	if got := selectForDeletion(files, nil, now, weekLimits(15)); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("%v", got)
	}
}

func TestNeverDeletesFollowedFiles(t *testing.T) {
	now := time.Now()
	followed := map[string]bool{"live": true}
	files := []archivedFile{file("live", 10, 9, now), file("other", 10, 1, now)}
	if got := selectForDeletion(files, followed, now, weekLimits(10)); !slices.Equal(got, []string{"other"}) {
		t.Errorf("%v", got)
	}
	if got := selectForDeletion(files, followed, now, weekLimits(5)); !slices.Equal(got, []string{"other"}) {
		t.Errorf("%v", got)
	}
	if got := selectForDeletion(files, followed, now, weekLimits(100)); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestSweepDeletesFilesAndEmptyOwnerDirs(t *testing.T) {
	root := t.TempDir()
	gone, live := filepath.Join(root, "gone"), filepath.Join(root, "live")
	os.MkdirAll(gone, 0o755)
	os.MkdirAll(live, 0o755)
	tenX := []byte("xxxxxxxxxx")
	os.WriteFile(filepath.Join(gone, "a.0123456789ab.log"), tenX, 0o644)
	os.WriteFile(filepath.Join(gone, "a.0123456789ab.log.1"), tenX, 0o644)
	os.WriteFile(filepath.Join(gone, "notes.txt"), []byte("keep"), 0o644)
	livePath := filepath.Join(live, "b.0123456789ab.log")
	os.WriteFile(livePath, tenX, 0o644)

	deleted, err := sweep(root, map[string]bool{livePath: true}, weekLimits(10))
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 2 {
		t.Errorf("deleted = %d", deleted)
	}
	if exists(filepath.Join(gone, "a.0123456789ab.log")) {
		t.Error("archive file kept")
	}
	if !exists(filepath.Join(gone, "notes.txt")) {
		t.Error("only archive files are touched")
	}
	if !exists(livePath) {
		t.Error("followed file deleted")
	}

	os.Remove(filepath.Join(gone, "notes.txt"))
	if _, err := sweep(root, nil, weekLimits(100)); err != nil {
		t.Fatal(err)
	}
	if exists(gone) {
		t.Error("empty owner dir kept")
	}
	if !exists(live) {
		t.Error("non-empty owner dir removed")
	}
}
