package logarchive

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type archivedFile struct {
	path     string
	size     uint64
	modified time.Time
}

type limits struct {
	maxAge        time.Duration
	maxTotalBytes uint64
}

// selectForDeletion returns the files a sweep deletes, in order. First every
// file older than maxAge, then the oldest files until the rest fit in
// maxTotalBytes. Followed files are never deleted: a follower writes to its
// open file, so the lines would be lost. Rotation bounds each of them to the
// file limit.
func selectForDeletion(files []archivedFile, followed map[string]bool, now time.Time, l limits) []string {
	var total uint64
	candidates := make([]archivedFile, 0, len(files))
	for _, f := range files {
		total += f.size
		if !followed[f.path] {
			candidates = append(candidates, f)
		}
	}
	slices.SortStableFunc(candidates, func(a, b archivedFile) int { return a.modified.Compare(b.modified) })

	var deleted []string
	for _, f := range candidates {
		if now.Sub(f.modified) > l.maxAge || total > l.maxTotalBytes {
			total -= f.size
			deleted = append(deleted, f.path)
		}
	}
	return deleted
}

// sweep applies retention under root (`<root>/<owner>/<file>.log[.1]`), then
// removes owner directories that are left empty and hold no followed file.
// It returns the number of deleted files.
func sweep(root string, followed map[string]bool, l limits) (int, error) {
	var files []archivedFile
	var ownerDirs []string
	owners, err := readDirUnsorted(root)
	if err != nil {
		return 0, err
	}
	for _, owner := range owners {
		if !owner.IsDir() {
			continue
		}
		ownerPath := filepath.Join(root, owner.Name())
		entries, err := readDirUnsorted(ownerPath)
		if err != nil {
			return 0, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".log") && !strings.HasSuffix(name, ".log.1") {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				return 0, err
			}
			if info.Mode().IsRegular() {
				files = append(files, archivedFile{
					path:     filepath.Join(ownerPath, name),
					size:     uint64(info.Size()),
					modified: info.ModTime(),
				})
			}
		}
		ownerDirs = append(ownerDirs, ownerPath)
	}

	doomed := selectForDeletion(files, followed, time.Now(), l)
	for _, path := range doomed {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
	}

	followedDirs := make(map[string]bool, len(followed))
	for p := range followed {
		followedDirs[filepath.Dir(p)] = true
	}
	for _, dir := range ownerDirs {
		if !followedDirs[dir] {
			// Fails, as intended, while the directory still holds files.
			_ = os.Remove(dir)
		}
	}
	return len(doomed), nil
}

// readDirUnsorted lists dir in directory order, like Rust's read_dir, so
// files with equal modification times are deleted in the same order.
func readDirUnsorted(dir string) ([]fs.DirEntry, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}
