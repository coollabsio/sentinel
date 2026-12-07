package host

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// Hash is the lowercase hex SHA-256 of contents.
func Hash(contents []byte) string {
	sum := sha256.Sum256(contents)
	return hex.EncodeToString(sum[:])
}

// Sha512File is the lowercase hex SHA-512 of the file at path.
func Sha512File(path string) (string, error) {
	failure := errors.New("The Caddy archive could not be read.")
	file, err := os.Open(path)
	if err != nil {
		return "", failure
	}
	defer file.Close()
	hasher := sha512.New()
	if _, err := io.CopyBuffer(hasher, file, make([]byte, 64*1024)); err != nil {
		return "", failure
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// AtomicWrite replaces path with contents through a synced "<path>.tmp" file
// with the given mode, then syncs the directory so the rename persists.
func AtomicWrite(path string, contents []byte, mode os.FileMode) error {
	parent := filepath.Dir(path)
	if path == "" || strings.HasSuffix(path, "/") {
		return errors.New("The target path is invalid.")
	}
	if err := os.MkdirAll(parent, 0o777); err != nil {
		return errors.New("The target directory could not be created.")
	}
	staged := path + ".tmp"
	file, err := os.OpenFile(staged, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return errors.New("The staged file could not be created.")
	}
	_, err = file.Write(contents)
	if err == nil {
		err = file.Sync()
	}
	file.Close()
	if err != nil {
		return errors.New("The staged file could not be written.")
	}
	if err := os.Chmod(staged, mode); err != nil {
		return errors.New("The staged file permissions could not be set.")
	}
	if err := os.Rename(staged, path); err != nil {
		return errors.New("The staged file could not be activated.")
	}
	if dir, err := os.Open(parent); err == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}

// WriteIfChanged writes contents with AtomicWrite only when the file differs.
// It reports whether the file changed.
func WriteIfChanged(path string, contents []byte, mode os.FileMode) (bool, error) {
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, contents) {
		return false, nil
	}
	if err := AtomicWrite(path, contents, mode); err != nil {
		return false, err
	}
	return true, nil
}

// StatePath is the file name in the network state directory under root.
func StatePath(root, name string) string {
	return filepath.Join(root, "var/lib/coolify/network", name)
}

// UnixSeconds is the current Unix time in seconds.
func UnixSeconds() int64 { return time.Now().Unix() }

// NowMillis is the current Unix time in milliseconds.
func NowMillis() int64 { return time.Now().UnixMilli() }

// BootID is the kernel boot ID, or "unknown".
func BootID() string {
	value, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || !utf8.Valid(value) {
		return "unknown"
	}
	return strings.TrimSpace(string(value))
}
