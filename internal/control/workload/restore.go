package workload

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
)

// One restore pass per boot brings back the Node state Coolify already
// approved: the cluster network (through the RestoreNetwork port) and the
// managed workloads that a reboot stopped. It reads only state that Sentinel
// keeps on disk, so it needs neither Coolify nor Flux.
const (
	podmanStartTimeout  = 5 * time.Minute
	bootIDFile          = "boot-restore.boot-id"
	stoppedMarkerDir    = "var/lib/coolify/workloads/stopped"
	stoppedMarkerSuffix = ".stopped"
	managedLabel        = "coolify.managed"
	maxContainers       = 10_000
	retryInitialDelay   = 5 * time.Second
	retryMaxDelay       = 60 * time.Second
)

var (
	restartingPolicies = []string{"always", "unless-stopped"}
	activeStates       = []string{"running", "paused", "restarting", "stopping", "removing"}
)

type restoreReport struct {
	// complete is true when every step succeeded or had nothing to do.
	complete          bool
	startedContainers int
}

func knownBootID(bootID string) bool {
	return bootID != "" && bootID != "unknown"
}

func bootIDPath(root string) string {
	return host.StatePath(root, bootIDFile)
}

// restoreDue reports whether this boot still needs a restore pass. An
// unknown boot ID always restores, since it cannot be told apart from the
// previous boot.
func restoreDue(root, bootID string) bool {
	if !knownBootID(bootID) {
		return true
	}
	stored, err := os.ReadFile(bootIDPath(root))
	return err != nil || !utf8.Valid(stored) || strings.TrimSpace(string(stored)) != bootID
}

func recordRestored(root, bootID string) error {
	if !knownBootID(bootID) {
		return nil
	}
	return host.AtomicWrite(bootIDPath(root), []byte(bootID+"\n"), 0o600)
}

// stoppedMarkerPath is the durable "stopped on purpose" marker of a
// container name.
//
// Podman resets State.StoppedByUser on reboot, so it cannot tell a workload
// Coolify stopped from one the reboot stopped. workload.lifecycle.v1 and
// workload.deploy.v1 keep these markers instead. An operator's out-of-band
// `podman stop` writes no marker, so it is not durable across a reboot: the
// boot restore starts such a workload again.
func stoppedMarkerPath(root, name string) (string, error) {
	if !protocol.ValidContainerName(name) {
		return "", errors.New("The container name is invalid.")
	}
	return filepath.Join(root, stoppedMarkerDir, name+stoppedMarkerSuffix), nil
}

// markStopped records that name was stopped on purpose. It returns whether
// it already was.
func markStopped(root, name string) (bool, error) {
	path, err := stoppedMarkerPath(root, name)
	if err != nil {
		return false, err
	}
	_, statErr := os.Stat(path)
	if host.AtomicWrite(path, []byte("stopped\n"), 0o600) != nil {
		return false, errors.New("The workload stop marker could not be written.")
	}
	return statErr == nil, nil
}

func clearStopped(root, name string) error {
	path, err := stoppedMarkerPath(root, name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("The workload stop marker could not be removed.")
	}
	return nil
}

func stoppedMarkers(root string) (map[string]bool, error) {
	entries, err := os.ReadDir(filepath.Join(root, stoppedMarkerDir))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, errors.New("The workload stop markers could not be read.")
	}
	markers := map[string]bool{}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), stoppedMarkerSuffix)
		if ok && utf8.ValidString(entry.Name()) && protocol.ValidContainerName(name) {
			markers[name] = true
		}
	}
	return markers, nil
}

// restore runs the boot restore if this boot has not completed one yet. An
// incomplete pass, for example when Podman or the network is not ready yet
// at boot, runs again with backoff until it completes, so a Node recovers
// without Coolify.
func (u *unit) restore(ctx context.Context) {
	u.restoreUntilComplete(ctx, host.BootID(), retryInitialDelay, retryMaxDelay)
}

func (u *unit) restoreUntilComplete(ctx context.Context, bootID string, retryDelay, maxRetryDelay time.Duration) restoreReport {
	if !restoreDue(u.node.Root, bootID) {
		slog.Debug("Node state was already restored during this boot")
		return restoreReport{complete: true}
	}
	for {
		report := u.restorePass()
		if report.complete {
			if err := recordRestored(u.node.Root, bootID); err != nil {
				slog.Warn("could not record the completed Node boot restore", "error", err)
			} else {
				slog.Info("Node boot restore completed", "started_containers", report.startedContainers)
			}
			return report
		}
		slog.Warn("Node boot restore was incomplete; it runs again",
			"started_containers", report.startedContainers, "retry_in_seconds", retryDelay.Seconds())
		select {
		case <-ctx.Done():
			return report
		case <-time.After(retryDelay):
		}
		retryDelay = min(retryDelay*2, maxRetryDelay)
	}
}

// restorePass holds the serial command lane for the whole pass, so it cannot
// race a cluster leave or a WireGuard, firewall or Corrosion reconcile, and
// releases it between passes.
func (u *unit) restorePass() restoreReport {
	var report restoreReport
	u.node.Commands.Exclusive(func() {
		defer func() {
			if recover() != nil {
				slog.Warn("the Node boot restore task failed")
				report = restoreReport{}
			}
		}()
		report = u.restoreOnce()
	})
	if report.startedContainers > 0 {
		u.node.Discovery.Notify()
	}
	return report
}

func (u *unit) restoreOnce() restoreReport {
	complete := true
	if restoreNetwork := u.node.Ports.RestoreNetwork; restoreNetwork != nil {
		complete = restoreNetwork()
	}
	started, failed, err := u.restoreContainers()
	if err != nil {
		slog.Warn("could not restore the managed workloads", "error", err)
		return restoreReport{complete: false}
	}
	return restoreReport{complete: complete && failed == 0, startedContainers: started}
}

// restoreContainers starts every managed workload that a reboot stopped.
func (u *unit) restoreContainers() (started, failed int, err error) {
	if u.node.Root != "/" {
		return 0, 0, nil
	}
	// Read the markers first: if they are unreadable, start nothing.
	stopped, err := stoppedMarkers(u.node.Root)
	if err != nil {
		return 0, 0, err
	}
	podman := u.node.Podman
	listed, err := host.OutputWithTimeout(exec.Command(podman, "ps", "--all", "--no-trunc", "--format", "json"), host.PodmanQueryTimeout)
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, errors.New("Podman is unavailable.")
	}
	if !listed.Success {
		return 0, 0, errors.New("Podman could not list containers.")
	}
	containers, err := host.ParsePodmanContainers(listed.Stdout)
	if err != nil {
		return 0, 0, err
	}
	var candidates []string
	for _, container := range containers {
		if container.GetLabels()[managedLabel] == "true" && !strings.EqualFold(container.GetState(), "running") {
			candidates = append(candidates, container.GetRuntimeId())
		}
	}
	if len(candidates) == 0 {
		return 0, 0, nil
	}
	inspected, err := host.OutputWithTimeout(exec.Command(podman, append([]string{"inspect", "--format", "json"}, candidates...)...), host.PodmanQueryTimeout)
	if err != nil {
		return 0, 0, errors.New("Podman is unavailable or did not answer.")
	}
	// A container removed after `ps` makes inspect exit non-zero while still
	// printing the others, so use any parseable output.
	restartable, err := restartableContainers(inspected.Stdout, stopped)
	if err != nil {
		if !inspected.Success {
			return 0, 0, errors.New("Podman could not inspect the managed containers.")
		}
		return 0, 0, err
	}
	for _, id := range restartable {
		output, err := host.OutputWithTimeout(exec.Command(podman, "start", id), podmanStartTimeout)
		switch {
		case err != nil:
			slog.Warn("could not restart a managed workload after boot; Podman is unavailable", "container", id)
			failed++
		case output.Success:
			slog.Info("restarted a managed workload after boot", "container", id)
			started++
		default:
			slog.Warn("could not restart a managed workload after boot", "container", id,
				"error", host.TruncateChars(host.TrimmedLossy(output.Stderr), 2_000))
			failed++
		}
	}
	return started, failed, nil
}

// restartableContainers selects the IDs of managed containers that a reboot
// left stopped, from `podman inspect --format json` output. A container
// qualifies only when it is not running, its restart policy is always or
// unless-stopped, its name has no durable stop marker in stopped, and
// State.StoppedByUser is not set. Podman clears that flag on reboot, but it
// still catches a `podman stop` earlier in the same boot when only Sentinel
// restarted.
func restartableContainers(output []byte, stopped map[string]bool) ([]string, error) {
	var values []any
	if json.Unmarshal(output, &values) != nil {
		return nil, errors.New("Podman returned invalid inspect data.")
	}
	if len(values) > maxContainers {
		return nil, errors.New("Podman returned too many containers.")
	}
	ids := []string{}
	for _, value := range values {
		if id, ok := restartableContainer(value, stopped); ok {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func restartableContainer(value any, stopped map[string]bool) (string, bool) {
	id, _ := jsonField(value, "Id").(string)
	if id == "" || len(id) > 128 || strings.ContainsFunc(id, func(r rune) bool { return r >= 0x80 || !isASCIIAlphanumeric(byte(r)) }) {
		return "", false
	}
	// Without a name the stop marker cannot be checked, so never start it.
	name, _ := jsonField(value, "Name").(string)
	if name == "" || stopped[strings.TrimLeft(name, "/")] {
		return "", false
	}
	labels := jsonField(value, "Config", "Labels")
	if labels == nil {
		return "", false
	}
	if managed, _ := jsonField(labels, managedLabel).(string); managed != "true" {
		return "", false
	}
	policy, ok := jsonField(value, "HostConfig", "RestartPolicy", "Name").(string)
	if !ok || !slices.Contains(restartingPolicies, policy) {
		return "", false
	}
	state := jsonField(value, "State")
	if state == nil {
		return "", false
	}
	if stoppedByUser, _ := jsonField(state, "StoppedByUser").(bool); stoppedByUser {
		return "", false
	}
	running, hasRunning := jsonField(state, "Running").(bool)
	status, hasStatus := jsonField(state, "Status").(string)
	if !hasRunning && !hasStatus {
		return "", false
	}
	paused, _ := jsonField(state, "Paused").(bool)
	active := running || paused || hasStatus && slices.Contains(activeStates, asciiLower(status))
	return id, !active
}

// jsonField follows object keys through decoded JSON. It is nil when a key is
// missing or a value on the way is not an object; a present null is also
// nil, which serde_json's `get` and `pointer` treat the same way here.
func jsonField(value any, keys ...string) any {
	for _, key := range keys {
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = object[key]
	}
	return value
}
