// Package host holds the process, file and Podman helpers that every part of
// the control channel shares, and the constants that one unit owns but
// another reads.
package host

import (
	"bytes"
	"errors"
	"os/exec"
	"time"
)

const (
	// PodmanDeployTimeout stops a stalled pull or runtime from holding the
	// command executor forever. Pulls of large images can take long.
	PodmanDeployTimeout = 30 * time.Minute
	// PodmanQueryTimeout bounds a Podman call that only reads.
	PodmanQueryTimeout = 2 * time.Minute
	// CommandTimeout bounds the system commands of network changes.
	CommandTimeout = 600 * time.Second
)

// ContainerRuntimes are the runtimes that system.info probes, in order.
var ContainerRuntimes = [2]string{"podman", "docker"}

// ErrTimedOut is the error of OutputWithTimeout when the command did not
// finish in time.
var ErrTimedOut = errors.New("the command timed out")

// Output is the result of a command that ran to its end.
type Output struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Success  bool
}

// OutputWithTimeout runs cmd with stdin from /dev/null and collects stdout
// and stderr. A command that is still running after timeout is killed and
// ErrTimedOut is returned. An exit status other than 0 is not an error.
func OutputWithTimeout(cmd *exec.Cmd, timeout time.Duration) (*Output, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdin = nil
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			return nil, err
		}
		state := cmd.ProcessState
		return &Output{
			Stdout:   stdout.Bytes(),
			Stderr:   stderr.Bytes(),
			ExitCode: state.ExitCode(),
			Success:  state.Success(),
		}, nil
	case <-timer.C:
		// A child that keeps the pipes open would block Wait; the waiting
		// goroutine finishes on its own.
		_ = cmd.Process.Kill()
		return nil, ErrTimedOut
	}
}

// Run runs cmd with CommandTimeout. A failure returns the trimmed stderr (at
// most 2,000 characters), or fallback when stderr is empty or the command
// could not run.
func Run(cmd *exec.Cmd, fallback string) error {
	output, err := OutputWithTimeout(cmd, CommandTimeout)
	if errors.Is(err, ErrTimedOut) {
		return errors.New(fallback + " The command timed out.")
	}
	if err != nil {
		return errors.New(fallback)
	}
	if output.Success {
		return nil
	}
	if message := TruncateChars(TrimmedLossy(output.Stderr), 2_000); message != "" {
		return errors.New(message)
	}
	return errors.New(fallback)
}

// PodmanFailure is the message of a Podman call that could not run.
func PodmanFailure(err error) string {
	if errors.Is(err, ErrTimedOut) {
		return "Podman did not finish in time."
	}
	return "Podman is unavailable."
}
