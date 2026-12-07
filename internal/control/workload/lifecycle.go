package workload

import (
	"errors"
	"log/slog"
	"os/exec"
	"strconv"
	"time"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const podmanLifecycleTimeout = 5 * time.Minute

// workloadLifecycle runs a lifecycle action and keeps the durable stop marker
// in step with it.
//
// A stop writes the marker before Podman runs, so a crash in between never
// leaves a stopped workload without one. If the stop fails, the marker goes
// back to its prior state: it is removed only when this stop created it.
// Start, restart and remove clear the marker only after Podman succeeded.
func workloadLifecycle(root, podman string, request *controlv1.WorkloadLifecycleRequest) (*controlv1.WorkloadLifecycleResult, error) {
	arguments, err := podmanLifecycleArgs(request)
	if err != nil {
		return nil, err
	}
	stopping := request.GetAction() == controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_STOP
	previouslyMarked := false
	if stopping {
		if previouslyMarked, err = markStopped(root, request.GetName()); err != nil {
			return nil, err
		}
	}
	// Podman needs the stop timeout plus the time to remove the container.
	seconds := maxStopTimeoutSeconds
	if request.StopTimeoutSeconds != nil {
		seconds = request.GetStopTimeoutSeconds()
	}
	timeout := max(podmanLifecycleTimeout, time.Duration(seconds+60)*time.Second)
	output, err := host.OutputWithTimeout(exec.Command(podman, arguments...), timeout)
	var failure error
	switch {
	case err != nil:
		failure = errors.New(host.PodmanFailure(err))
	case !output.Success:
		failure = stderrOr(output.Stderr, "Podman could not change the workload state.")
	}
	if failure != nil {
		if stopping && !previouslyMarked {
			if err := clearStopped(root, request.GetName()); err != nil {
				slog.Warn("could not remove the stop marker after a failed stop", "error", err, "container", request.GetName())
			}
		}
		return nil, failure
	}
	if !stopping {
		if err := clearStopped(root, request.GetName()); err != nil {
			return nil, err
		}
	}
	if request.GetAction() == controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_REMOVE {
		if err := deleteAllSecrets(podman, request.GetName()); err != nil {
			return nil, err
		}
		if err := removeFiles(root, request.GetName()); err != nil {
			return nil, err
		}
	}
	return &controlv1.WorkloadLifecycleResult{Name: request.GetName(), Action: request.GetAction()}, nil
}

// stopTimeoutSeconds is the stop timeout of the request, 0 without one.
// Without one, Podman uses the stop timeout of the container (--stop-timeout
// of its deploy, else 10 s), which can be up to the maximum.
func stopTimeoutSeconds(request *controlv1.WorkloadLifecycleRequest) (uint32, error) {
	if request.StopTimeoutSeconds == nil {
		return 0, nil
	}
	seconds := request.GetStopTimeoutSeconds()
	if seconds < 1 || seconds > maxStopTimeoutSeconds {
		return 0, errors.New("The stop timeout must be 1 to 600 seconds.")
	}
	return seconds, nil
}

func podmanLifecycleArgs(request *controlv1.WorkloadLifecycleRequest) ([]string, error) {
	name := request.GetName()
	if !protocol.ValidContainerName(name) {
		return nil, errors.New("The container name is invalid.")
	}
	seconds, err := stopTimeoutSeconds(request)
	if err != nil {
		return nil, err
	}
	withTime := func(action ...string) []string {
		if seconds > 0 {
			action = append(action, "--time", strconv.FormatUint(uint64(seconds), 10))
		}
		return append(action, name)
	}
	switch request.GetAction() {
	case controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_START:
		return []string{"start", name}, nil
	case controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_STOP:
		return withTime("stop"), nil
	case controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_RESTART:
		return withTime("restart"), nil
	case controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_REMOVE:
		return withTime("rm", "--force"), nil
	}
	return nil, errors.New("The workload lifecycle action is invalid.")
}
