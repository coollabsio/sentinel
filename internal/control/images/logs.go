package images

// The container.logs.v1 command reads the newest output of one container
// that Coolify manages, like `docker logs --timestamps --tail <lines>`.
// Podman writes the container's stdout and stderr lines to its own stdout
// and stderr with one write per line. Both go into one pipe, so the result
// keeps the order in which Podman wrote them (2>&1).

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	containerLogsMaxLines = 10_000
	containerLogsMaxBytes = 4 * 1024 * 1024
	containerLogsTimeout  = 20 * time.Second
	managedLabel          = "coolify.managed"
	errorMaxChars         = 2_000
	stderrMaxBytes        = 64 * 1024
)

var (
	errNoContainer          = errors.New("The container does not exist.")
	errInvalidContainerData = errors.New("Podman returned invalid container data.")
	errPodmanUnavailable    = errors.New("Podman is unavailable.")
)

func validateLogs(request *controlv1.ContainerLogsRequest) error {
	if !protocol.ValidContainerName(request.GetName()) {
		return errors.New("The container name is invalid.")
	}
	if request.GetLines() < 1 || request.GetLines() > containerLogsMaxLines {
		return errors.New("The number of log lines is invalid.")
	}
	if request.SinceUnixSeconds != nil && *request.SinceUnixSeconds <= 0 {
		return errors.New("The log start time is invalid.")
	}
	return nil
}

// podmanInspectArgs only match containers, never an image, pod or volume
// with the same name.
func podmanInspectArgs(name string) []string {
	return []string{"container", "inspect", name}
}

// podmanLogsArgs: Podman 4.9 accepts a Unix timestamp for --since.
func podmanLogsArgs(container string, lines uint32, since *int64) []string {
	args := []string{"logs", "--timestamps", "--tail", strconv.FormatUint(uint64(lines), 10)}
	if since != nil {
		args = append(args, "--since", strconv.FormatInt(*since, 10))
	}
	return append(args, container)
}

// inspectedContainer is the first container of `podman container inspect`
// output, as a JSON object (nil when it is not one).
func inspectedContainer(output []byte) (map[string]any, error) {
	var parsed any
	if !utf8.Valid(output) || json.Unmarshal(output, &parsed) != nil {
		return nil, errInvalidContainerData
	}
	containers, ok := parsed.([]any)
	if !ok {
		return nil, errInvalidContainerData
	}
	if len(containers) == 0 {
		return nil, errNoContainer
	}
	container, _ := containers[0].(map[string]any)
	return container, nil
}

func containerLabel(container map[string]any, key string) (string, bool) {
	config, _ := container["Config"].(map[string]any)
	labels, _ := config["Labels"].(map[string]any)
	value, ok := labels[key].(string)
	return value, ok
}

// containerID is the hex ID of an inspected container.
func containerID(container map[string]any) (string, error) {
	id, _ := container["Id"].(string)
	if id == "" || len(id) > 128 {
		return "", errInvalidContainerData
	}
	for i := 0; i < len(id); i++ {
		if !isHexDigit(id[i]) {
			return "", errInvalidContainerData
		}
	}
	return id, nil
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// managedContainerID returns the full ID of the inspected container when
// Coolify owns it: it carries coolify.managed=true (a workload) or
// coolify.build (a build container). Logs are then read by ID, so a
// container that is replaced under the same name in between is never read.
func managedContainerID(inspectOutput []byte) (string, error) {
	container, err := inspectedContainer(inspectOutput)
	if err != nil {
		return "", err
	}
	managed, _ := containerLabel(container, managedLabel)
	buildID, _ := containerLabel(container, host.BuildLabel)
	if managed != "true" && buildID == "" {
		return "", errors.New("The container is not managed by Coolify.")
	}
	return containerID(container)
}

// keepNewest keeps the newest maxBytes of output. When older output is
// dropped, the cut moves forward to the next line start so no partial line
// is returned. A single line longer than the limit keeps its newest bytes.
func keepNewest(output []byte, maxBytes int) ([]byte, bool) {
	if len(output) <= maxBytes {
		return output, false
	}
	start := len(output) - maxBytes
	if output[start-1] != '\n' {
		if newline := bytes.IndexByte(output[start:], '\n'); newline >= 0 {
			start += newline + 1
		}
	}
	return output[start:], true
}

// readNewest reads all of reader but keeps only enough of the newest bytes
// for keepNewest (maxBytes plus the byte before them), so memory stays
// bounded however much a container logged.
func readNewest(reader io.Reader, maxBytes int) ([]byte, error) {
	keep := maxBytes + 1
	var output []byte
	chunk := make([]byte, 64*1024)
	for {
		n, err := reader.Read(chunk)
		output = append(output, chunk[:n]...)
		if len(output) > keep*2 {
			output = append(output[:0], output[len(output)-keep:]...)
		}
		if err == io.EOF {
			return output, nil
		}
		if err != nil {
			return output, err
		}
	}
}

func readLogs(podman string, request *controlv1.ContainerLogsRequest) (*controlv1.ContainerLogsResult, error) {
	if err := validateLogs(request); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(containerLogsTimeout)

	inspected, err := runCaptured(podman, podmanInspectArgs(request.GetName()), false, deadline)
	if err != nil {
		return nil, err
	}
	if !inspected.success {
		message := host.Lossy(inspected.stderr)
		if strings.Contains(strings.ToLower(message), "no such container") {
			return nil, errNoContainer
		}
		return nil, errors.New(podmanError(message, "Podman could not inspect the container."))
	}
	id, err := managedContainerID(inspected.output)
	if err != nil {
		return nil, err
	}

	logs, err := runCaptured(podman, podmanLogsArgs(id, request.GetLines(), request.SinceUnixSeconds), true, deadline)
	if err != nil {
		return nil, err
	}
	if !logs.success {
		message := host.Lossy(logs.output)
		if strings.Contains(strings.ToLower(message), "no such container") {
			return nil, errNoContainer
		}
		return nil, errors.New(podmanError(message, "Podman could not read the container logs."))
	}
	output, truncated := keepNewest(logs.output, containerLogsMaxBytes)
	return &controlv1.ContainerLogsResult{
		Name:      request.GetName(),
		Logs:      host.Lossy(output),
		Truncated: truncated,
	}, nil
}

// podmanError is the newest part of Podman's message, since its error is
// printed last.
func podmanError(message, fallback string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return fallback
	}
	runes := []rune(message)
	return string(runes[max(len(runes)-errorMaxChars, 0):])
}

type captured struct {
	success bool
	// output is stdout, or stdout and stderr together when combined.
	output []byte
	// stderr is stderr when it was read on its own.
	stderr []byte
}

type readResult struct {
	data []byte
	err  error
}

// runCaptured runs Podman directly (never through a shell) until deadline.
// With combine, stdout and stderr share one pipe, so their lines keep the
// order in which Podman wrote them.
func runCaptured(podman string, args []string, combine bool, deadline time.Time) (*captured, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, errPodmanUnavailable
	}
	defer reader.Close()
	cmd := exec.Command(podman, args...)
	cmd.Stdout = writer
	var stderrReader, stderrWriter *os.File
	if combine {
		cmd.Stderr = writer
	} else {
		if stderrReader, stderrWriter, err = os.Pipe(); err != nil {
			writer.Close()
			return nil, errPodmanUnavailable
		}
		defer stderrReader.Close()
		cmd.Stderr = stderrWriter
	}
	err = cmd.Start()
	// The child has its own copies of the write ends; the readers see the
	// end of the output only once ours are closed.
	writer.Close()
	if stderrWriter != nil {
		stderrWriter.Close()
	}
	if err != nil {
		return nil, errPodmanUnavailable
	}

	// Each stream is drained on its own so a full pipe never blocks Podman
	// while the other one is read.
	outputDone := make(chan readResult, 1)
	go func() {
		data, err := readNewest(reader, containerLogsMaxBytes)
		outputDone <- readResult{data, err}
	}()
	var stderrDone chan readResult
	if stderrReader != nil {
		stderrDone = make(chan readResult, 1)
		go func() {
			data, err := readNewest(stderrReader, stderrMaxBytes)
			stderrDone <- readResult{data, err}
		}()
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	stop := func(message string) (*captured, error) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New(message)
	}
	var output readResult
	select {
	case output = <-outputDone:
	case <-timer.C:
		return stop("Podman timed out reading the container logs.")
	}
	var stderr []byte
	if stderrDone != nil {
		select {
		case result := <-stderrDone:
			if result.err == nil {
				stderr = result.data
			}
		case <-timer.C:
			return stop("Podman timed out reading the container logs.")
		}
	}
	if output.err != nil {
		return stop("Podman output could not be read.")
	}
	var exitErr *exec.ExitError
	if err := cmd.Wait(); err != nil && !errors.As(err, &exitErr) {
		return nil, errPodmanUnavailable
	}
	return &captured{success: cmd.ProcessState.Success(), output: output.data, stderr: stderr}, nil
}
