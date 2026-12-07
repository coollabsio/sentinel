package logarchive

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
)

// tailBytes is how much of the end of an archive is read to find its resume
// point.
const tailBytes = 64 * 1024

// archiveWriter is an archive file opened for buffered appends, rotated to
// `<path>.1` once it grows past maxBytes.
type archiveWriter struct {
	path     string
	file     *os.File
	out      *bufio.Writer
	size     uint64
	maxBytes uint64
}

func openArchiveWriter(path string, maxBytes uint64) (*archiveWriter, error) {
	if err := createPrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	file, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &archiveWriter{
		path:     path,
		file:     file,
		out:      bufio.NewWriterSize(file, 8*1024),
		size:     uint64(info.Size()),
		maxBytes: maxBytes,
	}, nil
}

func (w *archiveWriter) writeLine(line []byte) error {
	if needsRotation(w.size, w.maxBytes) {
		if err := w.rotate(); err != nil {
			return err
		}
	}
	if _, err := w.out.Write(line); err != nil {
		return err
	}
	w.size += uint64(len(line))
	return nil
}

func (w *archiveWriter) flush() error { return w.out.Flush() }

// close does not flush: callers flush where the Rust code does.
func (w *archiveWriter) close() error { return w.file.Close() }

func (w *archiveWriter) rotate() error {
	if err := w.out.Flush(); err != nil {
		return err
	}
	if err := os.Rename(w.path, rotatedPath(w.path)); err != nil {
		return err
	}
	file, err := openAppend(w.path)
	if err != nil {
		return err
	}
	w.file.Close()
	w.file = file
	w.out.Reset(file)
	w.size = 0
	return nil
}

func needsRotation(size, maxBytes uint64) bool { return size > maxBytes }

func rotatedPath(path string) string { return path + ".1" }

// readResumePoint is the timestamp of the last line already archived for
// path, looking at the rotated file when the current one has none (missing,
// or just rotated).
func readResumePoint(path string) (Timestamp, bool) {
	for _, candidate := range []string{path, rotatedPath(path)} {
		if tail, err := readTail(candidate); err == nil {
			if at, ok := resumePoint(tail); ok {
				return at, true
			}
		}
	}
	return Timestamp{}, false
}

func readTail(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(max(info.Size()-tailBytes, 0), io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// createPrivateDir makes dir and its missing parents 0700: archived logs can
// hold secrets, like the json logs Docker keeps for root only. Files are 0600.
func createPrivateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}
