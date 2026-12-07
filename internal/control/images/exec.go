package images

// The workload.exec.v1 command (decision 0018) runs one command in a
// workload container that Coolify manages, like `docker exec <container>
// <argv...>`. The argv goes to Podman as arguments; no host shell runs it.
//
// The first call for an exec_id starts the command in the background and
// returns; every call returns the current state, so a command that runs for
// an hour never holds the command lane. State is in memory only: the
// arguments and the output can hold secrets.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	execOutputMaxBytes    = 1024 * 1024
	execTimeoutMaxSeconds = 36_000
	argvMax               = 256
	argvMaxBytes          = 64 * 1024
	// execRetention keeps a finished command readable, so Coolify can poll
	// it after a restart of its worker.
	execRetention  = time.Hour
	execMaxEntries = 64
	inspectTimeout = 20 * time.Second
	workloadLabel  = "coolify.workload"
	// serviceLabel is set on Sentinel's own containers (BuildKit, the
	// registry), which also carry coolify.managed=true but are not
	// workloads.
	serviceLabel = "coolify.service"
)

type execState string

const (
	execRunning   execState = "running"
	execSucceeded execState = "succeeded"
	execFailed    execState = "failed"
)

type execEntry struct {
	mu         sync.Mutex
	container  string
	argv       []string
	state      execState
	exitCode   *int32
	output     []byte
	truncated  bool
	timedOut   bool
	err        string
	finishedAt time.Time
}

// result must be called with mu held.
func (e *execEntry) result() *controlv1.WorkloadExecResult {
	return &controlv1.WorkloadExecResult{
		State:     string(e.state),
		ExitCode:  e.exitCode,
		Output:    slices.Clone(e.output),
		Truncated: e.truncated,
		TimedOut:  e.timedOut,
		Error:     e.err,
	}
}

func (e *execEntry) finished() (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.finishedAt, !e.finishedAt.IsZero()
}

type execs struct {
	mu      sync.Mutex
	entries map[string]*execEntry
}

func newExecs() *execs { return &execs{entries: map[string]*execEntry{}} }

func validID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && c != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func validateExec(request *controlv1.WorkloadExecRequest) error {
	if !validID(request.GetExecId()) {
		return errors.New("The exec ID is invalid.")
	}
	if !protocol.ValidContainerName(request.GetContainer()) {
		return errors.New("The container name is invalid.")
	}
	argv := request.GetArgv()
	total := 0
	for _, argument := range argv {
		total += len(argument)
	}
	if len(argv) == 0 || len(argv) > argvMax || total > argvMaxBytes || argv[0] == "" ||
		slices.ContainsFunc(argv, func(argument string) bool { return strings.Contains(argument, "\x00") }) {
		return errors.New("The command is invalid.")
	}
	if request.GetTimeoutSeconds() < 1 || request.GetTimeoutSeconds() > execTimeoutMaxSeconds {
		return errors.New("The timeout is invalid.")
	}
	return nil
}

// runningWorkloadContainer returns the ID of a running workload container.
// Exec and terminal sessions use the ID, so a container that is replaced
// under the same name in between is never used.
func runningWorkloadContainer(podman, name string) (string, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, "container", "inspect", name), inspectTimeout)
	if err != nil {
		return "", errors.New("Podman could not inspect the container.")
	}
	if !output.Success {
		if strings.Contains(strings.ToLower(host.Lossy(output.Stderr)), "no such container") {
			return "", errNoContainer
		}
		return "", errors.New("Podman could not inspect the container.")
	}
	return workloadContainerID(output.Stdout)
}

// workloadContainerID accepts a container that carries coolify.managed=true
// and coolify.workload, is not one of Sentinel's own service containers,
// and runs.
func workloadContainerID(inspectOutput []byte) (string, error) {
	container, err := inspectedContainer(inspectOutput)
	if err != nil {
		return "", err
	}
	managed, _ := containerLabel(container, managedLabel)
	workload, _ := containerLabel(container, workloadLabel)
	_, service := containerLabel(container, serviceLabel)
	if managed != "true" || workload == "" || service {
		return "", errors.New("The container is not a workload that Coolify manages.")
	}
	state, _ := container["State"].(map[string]any)
	if running, _ := state["Running"].(bool); !running {
		return "", errors.New("The container is not running.")
	}
	return containerID(container)
}

func podmanExecArgs(containerID string, argv []string) []string {
	return append([]string{"exec", containerID}, argv...)
}

func (x *execs) exec(podman string, request *controlv1.WorkloadExecRequest) (*controlv1.WorkloadExecResult, error) {
	if err := validateExec(request); err != nil {
		return nil, err
	}
	x.mu.Lock()
	existing := x.entries[request.GetExecId()]
	x.mu.Unlock()
	if existing != nil {
		existing.mu.Lock()
		defer existing.mu.Unlock()
		if existing.container != request.GetContainer() || !slices.Equal(existing.argv, request.GetArgv()) {
			return nil, errors.New("The exec ID was used for another command.")
		}
		return existing.result(), nil
	}

	id, err := runningWorkloadContainer(podman, request.GetContainer())
	if err != nil {
		return nil, err
	}
	entry := &execEntry{
		container: request.GetContainer(),
		argv:      slices.Clone(request.GetArgv()),
		state:     execRunning,
	}
	x.mu.Lock()
	for key, other := range x.entries {
		if at, done := other.finished(); done && time.Since(at) >= execRetention {
			delete(x.entries, key)
		}
	}
	if len(x.entries) >= execMaxEntries {
		oldest, oldestAt := "", time.Time{}
		for key, other := range x.entries {
			if at, done := other.finished(); done && (oldest == "" || at.Before(oldestAt)) {
				oldest, oldestAt = key, at
			}
		}
		if oldest == "" {
			x.mu.Unlock()
			return nil, errors.New("Too many commands run on this server.")
		}
		delete(x.entries, oldest)
	}
	if raced := x.entries[request.GetExecId()]; raced != nil {
		x.mu.Unlock()
		raced.mu.Lock()
		defer raced.mu.Unlock()
		return raced.result(), nil
	}
	x.entries[request.GetExecId()] = entry
	x.mu.Unlock()

	entry.mu.Lock()
	result := entry.result()
	entry.mu.Unlock()
	timeout := time.Duration(request.GetTimeoutSeconds()) * time.Second
	go runExec(podman, podmanExecArgs(id, request.GetArgv()), timeout, entry)
	return result, nil
}

func runExec(podman string, args []string, timeout time.Duration, entry *execEntry) {
	run, err := runCapturing(podman, args, timeout)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if err != nil {
		entry.state = execFailed
		entry.err = host.TruncateChars(err.Error(), errorMaxChars)
	} else {
		entry.exitCode = run.exitCode
		entry.output = run.output
		entry.truncated = run.truncated
		entry.timedOut = run.timedOut
		entry.state = execFailed
		if run.exitCode != nil && *run.exitCode == 0 && !run.timedOut {
			entry.state = execSucceeded
		}
		if run.timedOut {
			entry.err = fmt.Sprintf("The command did not finish in %d seconds.", int64(timeout/time.Second))
		}
	}
	entry.finishedAt = time.Now()
}

type execRun struct {
	exitCode  *int32
	output    []byte
	truncated bool
	timedOut  bool
}

type headResult struct {
	data      []byte
	truncated bool
}

// runCapturing runs Podman with stdout and stderr in one pipe, so the
// output keeps the order of the writes, and keeps the first
// execOutputMaxBytes.
func runCapturing(podman string, args []string, timeout time.Duration) (*execRun, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, errPodmanUnavailable
	}
	cmd := exec.Command(podman, args...)
	cmd.Stdout = writer
	cmd.Stderr = writer
	err = cmd.Start()
	writer.Close()
	if err != nil {
		reader.Close()
		return nil, errPodmanUnavailable
	}
	head := make(chan headResult, 1)
	go func() {
		defer reader.Close()
		data, truncated := readHead(reader, execOutputMaxBytes)
		head <- headResult{data, truncated}
	}()
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	run := &execRun{}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-exited:
	case <-timer.C:
		run.timedOut = true
		_ = cmd.Process.Kill()
		<-exited
	}
	if state := cmd.ProcessState; state != nil && state.Exited() {
		code := int32(state.ExitCode())
		run.exitCode = &code
	}
	// A process in the container can keep the pipe open after Podman ended.
	select {
	case result := <-head:
		run.output, run.truncated = result.data, result.truncated
	case <-time.After(5 * time.Second):
		run.output = []byte{}
	}
	return run, nil
}

// readHead reads all of reader and keeps its first maxBytes.
func readHead(reader io.Reader, maxBytes int) ([]byte, bool) {
	output := []byte{}
	truncated := false
	chunk := make([]byte, 64*1024)
	for {
		n, err := reader.Read(chunk)
		room := max(maxBytes-len(output), 0)
		output = append(output, chunk[:min(n, room)]...)
		truncated = truncated || n > room
		if err != nil {
			return output, truncated
		}
	}
}
