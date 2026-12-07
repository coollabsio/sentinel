package traffic

import (
	"bytes"
	"io"
	"os"
	"syscall"
)

// Tailer follows one file at a fixed path across rename/recreate and
// copytruncate rotation, yielding complete raw-byte lines.
type Tailer struct {
	path string
	file *os.File
	// inode of the open file: a different inode at path means rotation.
	inode uint64
	// pos is the offset already consumed (yielded, or held in partial).
	pos int64
	// partial holds bytes after the last newline, prepended to the next read.
	partial []byte
}

// OpenTailer opens path at EOF, so only lines appended afterwards are
// yielded.
func OpenTailer(path string) (*Tailer, error) {
	return openTailerAt(path, io.SeekEnd)
}

// OpenTailerFromStart opens path at offset 0, for a file that did not exist
// a moment ago: everything in it is new.
func OpenTailerFromStart(path string) (*Tailer, error) {
	return openTailerAt(path, io.SeekStart)
}

func openTailerAt(path string, whence int) (*Tailer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	inode, err := inodeOf(f.Stat())
	if err != nil {
		f.Close()
		return nil, err
	}
	pos, err := f.Seek(0, whence)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Tailer{path: path, file: f, inode: inode, pos: pos}, nil
}

func inodeOf(fi os.FileInfo, err error) (uint64, error) {
	if err != nil {
		return 0, err
	}
	return fi.Sys().(*syscall.Stat_t).Ino, nil
}

// Close releases the open file.
func (t *Tailer) Close() error { return t.file.Close() }

// PollLines appends the new complete lines, without their '\n', to out. A
// path that is momentarily missing (mid-rotation) reads as nothing new.
func (t *Tailer) PollLines(out [][]byte) ([][]byte, error) {
	fi, err := os.Stat(t.path)
	if err != nil {
		return out, nil
	}
	inode, _ := inodeOf(fi, nil)
	if inode != t.inode {
		f, err := os.Open(t.path)
		if err != nil {
			return out, err
		}
		t.file.Close()
		t.file, t.inode, t.pos = f, inode, 0
		t.partial = t.partial[:0]
	} else if fi.Size() < t.pos {
		t.pos = 0
		t.partial = t.partial[:0]
	}

	if _, err := t.file.Seek(t.pos, io.SeekStart); err != nil {
		return out, err
	}
	chunk, err := io.ReadAll(t.file)
	if err != nil {
		return out, err
	}
	if len(chunk) == 0 {
		return out, nil
	}
	t.partial = append(t.partial, chunk...)
	t.pos += int64(len(chunk))

	rest := t.partial
	for {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		out = append(out, bytes.Clone(rest[:i]))
		rest = rest[i+1:]
	}
	t.partial = append(t.partial[:0], rest...)
	return out, nil
}
