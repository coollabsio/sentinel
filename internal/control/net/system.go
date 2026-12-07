package net

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
)

// isHost reports whether root is the host root. Every other root is a test
// root, where no host command runs.
func isHost(root string) bool { return filepath.Clean(root) == "/" }

// run runs a command with host.CommandTimeout; see host.Run.
func run(fallback, name string, args ...string) error {
	return host.Run(exec.Command(name, args...), fallback)
}

// runBestEffort runs a cleanup command whose result does not matter.
func runBestEffort(name string, args ...string) {
	_, _ = host.OutputWithTimeout(exec.Command(name, args...), host.CommandTimeout)
}

// status runs a command like Rust's Command::status: stdin, stdout and stderr
// are Sentinel's, and there is no timeout. It reports success.
func status(name string, args ...string) bool {
	cmd := exec.Command(name, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run() == nil
}

// quietStatus is status with stdout and stderr discarded.
func quietStatus(name string, args ...string) bool {
	cmd := exec.Command(name, args...)
	cmd.Stdin = os.Stdin
	return cmd.Run() == nil
}

// output runs a command like Rust's Command::output: stdout and stderr are
// collected, and there is no timeout. An exit status other than 0 is not an
// error.
func output(name string, args ...string) (*host.Output, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return nil, err
	}
	return &host.Output{
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		ExitCode: cmd.ProcessState.ExitCode(),
		Success:  cmd.ProcessState.Success(),
	}, nil
}

// errInvalidUTF8 is the error of readString for a file that is not UTF-8,
// like Rust's fs::read_to_string.
var errInvalidUTF8 = errors.New("the file is not valid UTF-8")

// readString reads a UTF-8 text file like Rust's fs::read_to_string.
func readString(path string) (string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(contents) {
		return "", errInvalidUTF8
	}
	return string(contents), nil
}

// fileEquals reports whether path can be read and holds exactly contents.
func fileEquals(path string, contents []byte) bool {
	current, err := os.ReadFile(path)
	return err == nil && bytes.Equal(current, contents)
}

// exists is Rust's Path::exists: the path resolves to a file or directory.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// removeFile removes path. A missing file is not an error.
func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// lines splits s like Rust's str::lines: on "\n", without a trailing "\r",
// and without an empty last line.
func lines(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, part := range parts {
		parts[i] = strings.TrimSuffix(part, "\r")
	}
	return parts
}

// parseUint parses an unsigned decimal like Rust's u8/u16/u32/u64 FromStr:
// an optional "+", then at least one digit.
func parseUint(s string, bits int) (uint64, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, false
	}
	value, err := strconv.ParseUint(s, 10, bits)
	return value, err == nil
}

// parseInt parses a signed decimal like Rust's i64 FromStr.
func parseInt(s string) (int64, bool) {
	digits := strings.TrimPrefix(strings.TrimPrefix(s, "+"), "-")
	if len(s)-len(digits) > 1 || digits == "" || digits[0] < '0' || digits[0] > '9' {
		return 0, false
	}
	value, err := strconv.ParseInt(s, 10, 64)
	return value, err == nil
}

// validIPv4 is Rust's `value.parse::<Ipv4Addr>().is_ok()`.
func validIPv4(value string) bool {
	_, ok := host.ParseIPv4(value)
	return ok
}

// validIPv4CIDR is "a.b.c.d/n" with n at most 32.
func validIPv4CIDR(value string) bool {
	address, prefix, found := strings.Cut(value, "/")
	if !found || !validIPv4(address) {
		return false
	}
	bits, ok := parseUint(prefix, 8)
	return ok && bits <= 32
}

// inAnyCIDR reports whether address is inside one of cidrs.
func inAnyCIDR(address string, cidrs []string) bool {
	for _, cidr := range cidrs {
		if host.IPv4InCIDR(address, cidr) {
			return true
		}
	}
	return false
}

// sortedUnique sorts values and drops repeats, like Rust's sort + dedup.
func sortedUnique(values []string) []string {
	sorted := append([]string(nil), values...)
	slices.Sort(sorted)
	out := sorted[:0]
	for i, value := range sorted {
		if i == 0 || value != sorted[i-1] {
			out = append(out, value)
		}
	}
	return out
}
