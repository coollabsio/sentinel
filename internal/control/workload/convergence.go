package workload

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// The converger converges the containers of this Node to the desired set
// (decision 0026 of Coolify), also while Flux or Coolify is down.
//
// Without a confirmed connection, Sentinel only keeps the containers of the
// stored set running: it starts a stopped one with a backoff. A deploy, a
// stop, and a removal wait until Coolify confirmed the current generation on
// the connection, so a Node that was offline cannot run a workload that
// Coolify moved away. A pull also waits, because the registry login is only
// in the change from Coolify.
//
// A deploy runs as workload.deploy.v1 does. A rolling deploy (decision 0022)
// starts the new container beside the old one and removes the old one after
// the new one is healthy. A new container that restarts, gets unhealthy, or
// does not get healthy in time fails its revision; the new container of a
// rolling deploy is then removed and the old one keeps serving. A failed
// revision is not tried again while an older container of the workload runs.
const (
	// settleMillis is how long a container without a health check must keep
	// running after the start, so a crash right after the start is not a
	// success.
	settleMillis int64 = 10_000
	// maxHealthWaitMillis is the longest wait for a health check to pass.
	maxHealthWaitMillis int64 = 300_000
	// failedRetryMillis is the time after which a failed revision without an
	// older running container is tried again.
	failedRetryMillis         int64 = 10 * 60_000
	startBackoffInitialMillis int64 = 10_000
	startBackoffMaxMillis     int64 = 10 * 60_000
	stableRunMillis           int64 = 60_000
	busyInterval                    = 2 * time.Second
	idleInterval                    = 15 * time.Second
	lifecycleStart                  = controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_START
	lifecycleStop                   = controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_STOP
	lifecycleRemove                 = controlv1.WorkloadLifecycleAction_WORKLOAD_LIFECYCLE_ACTION_REMOVE
	statusProgressing               = controlv1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_PROGRESSING
	statusHealthy                   = controlv1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_HEALTHY
	statusFailed                    = controlv1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_FAILED
	statusStopped                   = controlv1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_STOPPED
)

var runningStates = []string{"running", "restarting", "paused"}

// converge runs a pass over the set, then waits for a change of the set, a
// Podman event of a workload, or the interval.
func (u *unit) converge(ctx context.Context) {
	for {
		busy := true
		u.node.Commands.Exclusive(func() {
			defer func() { recover() }()
			busy = convergeOnce(u.set, nodeRuntime{u}, &u.holds, host.NowMillis())
		})
		interval := idleInterval
		if busy {
			interval = busyInterval
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-u.set.changed.C():
		// A workload container changed (decision 0038 of Coolify).
		case <-u.node.RuntimeChanged.C():
		case <-timer.C:
		}
		timer.Stop()
	}
}

// runtime is what the converger does with Podman. nodeRuntime implements it;
// the tests use a fake.
type runtime interface {
	containers() ([]*controlv1.ContainerObservation, error)
	deploy(request *controlv1.WorkloadDeployRequest) (runtimeID string, err error)
	lifecycle(request *controlv1.WorkloadLifecycleRequest) error
	// networkRevision is the network revision that this Node applied (the
	// firewall state).
	networkRevision() uint64
	// localPorts sets the local rules of the published ports (decision 0037
	// of Coolify) in one change. An unchanged list changes nothing.
	localPorts(ports []control.LocalPort) error
}

// holds are the containers that a one-shot command stopped for a while, for
// example a volume backup with stop_container. The converger does not start
// them.
type holds struct {
	mu     sync.Mutex
	counts map[string]int
}

// hold keeps the converger away from a container until release.
func (h *holds) hold(name string) (release func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.counts == nil {
		h.counts = map[string]int{}
	}
	h.counts[name]++
	return sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.counts[name]--; h.counts[name] <= 0 {
			delete(h.counts, name)
		}
	})
}

func (h *holds) held(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[name] > 0
}

func hasLabel(container *controlv1.ContainerObservation, key, value string) bool {
	found, ok := container.GetLabels()[key]
	return ok && found == value
}

func isRunning(container *controlv1.ContainerObservation) bool {
	return slices.Contains(runningStates, container.GetState())
}

// convergeOnce makes one pass over the set. It is true when an entry is
// still in progress, so the next pass comes soon.
func convergeOnce(set *workloadSet, runtime runtime, holds *holds, now int64) bool {
	snapshot := set.snapshot()
	if len(snapshot.entries) == 0 && len(snapshot.removing) == 0 {
		// The last workload with a published port can be gone.
		if err := runtime.localPorts([]control.LocalPort{}); err != nil {
			slog.Warn("Sentinel could not remove the local rules of the published ports", "error", err)
			return true
		}
		return false
	}
	containers, err := runtime.containers()
	if err != nil {
		slog.Warn("Sentinel could not list the containers of the desired set", "error", err)
		return true
	}
	busy := false
	if snapshot.confirmed {
		for _, workloadID := range snapshot.removing {
			busy = removeWorkload(set, runtime, containers, workloadID) || busy
		}
	}
	networkRevision := runtime.networkRevision()
	for _, stored := range snapshot.entries {
		entry := stored.GetEntry()
		if entry == nil {
			continue
		}
		var own []*controlv1.ContainerObservation
		for _, container := range containers {
			if hasLabel(container, "coolify.workload", entry.GetWorkloadId()) {
				own = append(own, container)
			}
		}
		// A one-shot command stopped the container for a while (a backup).
		if entry.GetDeploy() != nil && holds.held(entry.GetDeploy().GetName()) {
			busy = true
			continue
		}
		s := step{
			set:             set,
			runtime:         runtime,
			snapshot:        &snapshot,
			stored:          stored,
			entry:           entry,
			own:             own,
			containers:      containers,
			now:             now,
			networkRevision: networkRevision,
		}
		if entry.GetDesiredState() == desiredStopped {
			busy = s.stopped() || busy
		} else {
			busy = s.running() || busy
		}
	}
	// After the passes of the entries: a new container that got healthy in
	// this pass has its rule already (see retireReplaced).
	after := set.snapshot()
	if err := runtime.localPorts(localPorts(&after, containers)); err != nil {
		slog.Warn("Sentinel could not set the local rules of the published ports", "error", err)
		busy = true
	}
	return busy
}

// localPorts are the local rules of the published ports of the set (decision
// 0037 of Coolify). Coolify puts a port in the entry only on a Node whose
// container has the desired state running, so a stopped entry has none. The
// rule points to the container of the entry after it is healthy. Before
// that, in a rolling deploy, it points to the running container of replaces,
// so a new container that fails never gets traffic. A port that 2 entries
// use is kept for the first workload ID.
func localPorts(snapshot *setSnapshot, containers []*controlv1.ContainerObservation) []control.LocalPort {
	ports := []control.LocalPort{}
	type portKey struct {
		protocol string
		port     uint32
	}
	seen := map[portKey]bool{}
	for _, stored := range snapshot.entries {
		entry := stored.GetEntry()
		deploy := entry.GetDeploy()
		if entry == nil || deploy == nil || len(entry.GetPublishedPorts()) == 0 || entry.GetDesiredState() != desiredRunning {
			continue
		}
		replacedRuns := entry.GetReplaces() != "" && entry.GetReplacesContainerIp() != "" &&
			slices.ContainsFunc(containers, func(container *controlv1.ContainerObservation) bool {
				return container.GetName() == entry.GetReplaces() &&
					hasLabel(container, "coolify.workload", entry.GetWorkloadId()) &&
					isRunning(container)
			})
		containerIP := deploy.GetContainerIp()
		if !stored.GetApplied() && replacedRuns {
			containerIP = entry.GetReplacesContainerIp()
		}
		for _, port := range entry.GetPublishedPorts() {
			key := portKey{port.GetProtocol(), port.GetHostPort()}
			if seen[key] {
				slog.Warn("Sentinel skips a published port that another workload of the set uses", "workload", entry.GetWorkloadId(), "port", port.GetHostPort())
				continue
			}
			seen[key] = true
			var sources []string
			for _, cidr := range port.GetSourceCidrs() {
				if network, ok := host.IPv4Network(cidr); ok {
					sources = append(sources, network)
				}
			}
			slices.Sort(sources)
			ports = append(ports, control.LocalPort{
				Protocol:      port.GetProtocol(),
				HostPort:      port.GetHostPort(),
				ContainerIP:   containerIP,
				ContainerPort: port.GetContainerPort(),
				SourceCIDRs:   slices.Compact(sources),
				NetworkSubnet: deploy.GetNetworkSubnet(),
			})
		}
	}
	slices.SortStableFunc(ports, func(a, b control.LocalPort) int {
		if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		return int(a.HostPort) - int(b.HostPort)
	})
	return ports
}

func removeWorkload(set *workloadSet, runtime runtime, containers []*controlv1.ContainerObservation, workloadID string) bool {
	failed := false
	for _, container := range containers {
		if !hasLabel(container, "coolify.workload", workloadID) {
			continue
		}
		if err := runtime.lifecycle(lifecycle(container.GetName(), lifecycleRemove, nil)); err != nil {
			slog.Warn("Sentinel could not remove a container of a removed workload", "error", err, "container", container.GetName())
			failed = true
		}
	}
	if !failed {
		set.finishRemoval(workloadID)
	}
	return failed
}

func lifecycle(name string, action controlv1.WorkloadLifecycleAction, stopTimeoutSeconds *uint32) *controlv1.WorkloadLifecycleRequest {
	return &controlv1.WorkloadLifecycleRequest{Name: name, Action: action, StopTimeoutSeconds: stopTimeoutSeconds}
}

// step converges one entry of the set.
type step struct {
	set      *workloadSet
	runtime  runtime
	snapshot *setSnapshot
	stored   *controlv1.StoredWorkloadEntry
	entry    *controlv1.WorkloadSetEntry
	own      []*controlv1.ContainerObservation
	// containers are every container of the Node, for the local rules.
	containers      []*controlv1.ContainerObservation
	now             int64
	networkRevision uint64
}

func (s *step) deploy() *controlv1.WorkloadDeployRequest { return s.entry.GetDeploy() }

func (s *step) named(name string) *controlv1.ContainerObservation {
	for _, container := range s.own {
		if container.GetName() == name {
			return container
		}
	}
	return nil
}

func (s *step) status(status controlv1.WorkloadStatusValue, reason, runtimeID string, autonomous bool) {
	s.set.setStatus(s.entry, status, reason, runtimeID, autonomous)
}

func (s *step) update(update func(*controlv1.StoredWorkloadEntry)) {
	s.set.updateEntry(s.entry.GetWorkloadId(), s.entry.GetRevisionId(), s.deploy().GetName(), update)
}

func (s *step) stopped() bool {
	if !s.snapshot.confirmed {
		return false
	}
	var failure error
	for _, container := range s.own {
		if !isRunning(container) {
			continue
		}
		if err := s.runtime.lifecycle(lifecycle(container.GetName(), lifecycleStop, s.entry.StopTimeoutSeconds)); err != nil {
			failure = err
		}
	}
	if failure != nil {
		s.status(statusFailed, failure.Error(), "", false)
		return true
	}
	s.status(statusStopped, "", "", false)
	return false
}

func (s *step) running() bool {
	current := s.named(s.deploy().GetName())
	if current != nil && !hasLabel(current, "coolify.revision", s.entry.GetRevisionId()) {
		current = nil
	}
	switch {
	case s.stored.GetRedeployPending():
		return s.startNew()
	case current != nil && isRunning(current):
		return s.verify(current)
	case current != nil:
		return s.exited(current)
	}
	return s.startNew()
}

// startedAt is the start of the container, or now when Podman did not
// report it.
func (s *step) startedAt(container *controlv1.ContainerObservation) int64 {
	if container.StartedAtUnixMs != nil {
		return container.GetStartedAtUnixMs()
	}
	return s.now
}

// verify judges a new container of the entry that runs, or keeps an applied
// one.
func (s *step) verify(container *controlv1.ContainerObservation) bool {
	if s.stored.GetApplied() {
		if s.snapshot.confirmed {
			s.retireReplaced()
		}
		if s.stored.GetStartAttempts() > 0 && s.now-s.startedAt(container) >= stableRunMillis {
			s.update(func(stored *controlv1.StoredWorkloadEntry) { stored.StartAttempts = 0 })
		}
		// A start that Sentinel made alone is also reported as its own.
		autonomous := s.stored.GetStatus().GetAutonomous()
		if s.stored.GetStartRequested() {
			s.update(func(stored *controlv1.StoredWorkloadEntry) { stored.StartRequested = false })
		}
		reason := ""
		if autonomous {
			reason = "Sentinel started the container again, and it runs."
		}
		s.status(statusHealthy, reason, container.GetRuntimeId(), autonomous)
		return false
	}
	started := s.startedAt(container)
	elapsed := s.now - started
	health := container.HealthStatus
	is := func(value string) bool { return health != nil && *health == value }
	// Podman reports the start in whole seconds.
	if started < s.stored.GetPutAtUnixMs()/1_000*1_000 && !is("unhealthy") {
		// The container ran before Coolify put this entry, for example a
		// workload of the command path: adopt it.
		s.update(func(stored *controlv1.StoredWorkloadEntry) { stored.Applied = true })
		s.status(statusHealthy, "", container.GetRuntimeId(), false)
		return false
	}
	if container.GetRestartCount() > 0 {
		return s.fail("The application stopped right after the start, and Podman restarted it. Check the logs of the application: its start command or its configuration can be wrong.", container)
	}
	if is("unhealthy") {
		return s.fail("The application is unhealthy: its health check failed."+s.healthCheckNote(), container)
	}
	// With a Coolify health check, only healthy counts.
	healthy := !is("starting")
	if s.deploy().GetHealthCheck() != nil {
		healthy = is("healthy")
	}
	if healthy && elapsed >= settleMillis {
		s.update(func(stored *controlv1.StoredWorkloadEntry) {
			stored.Applied = true
			stored.Failed = false
		})
		// Without a confirmed connection, the applied branch removes it
		// later.
		if s.snapshot.confirmed {
			s.retireReplaced()
		}
		s.status(statusHealthy, "", container.GetRuntimeId(), false)
		return false
	}
	if elapsed >= healthWaitMillis(s.deploy()) {
		return s.fail("The health check did not pass in time."+s.healthCheckNote(), container)
	}
	s.status(statusProgressing, "Sentinel waits until the new container is healthy.", container.GetRuntimeId(), false)
	return true
}

func (s *step) healthCheckNote() string {
	check := s.deploy().GetHealthCheck()
	if check == nil {
		return ""
	}
	return fmt.Sprintf(" Health check (inside the container): %s.", host.TruncateChars(check.GetCommand(), 200))
}

// exited handles a container of the entry that exists but does not run.
func (s *step) exited(container *controlv1.ContainerObservation) bool {
	oneTime := s.deploy().GetRestartPolicy() == "no"
	if oneTime && container.ExitCode != nil && container.GetExitCode() == 0 {
		s.update(func(stored *controlv1.StoredWorkloadEntry) { stored.Applied = true })
		s.status(statusHealthy, "The one-time container finished.", container.GetRuntimeId(), false)
		return false
	}
	if !s.stored.GetApplied() {
		if s.stored.GetFailed() {
			return false
		}
		code := ""
		if container.ExitCode != nil {
			code = fmt.Sprintf(" with exit code %d", container.GetExitCode())
		}
		return s.fail(fmt.Sprintf("The application stopped right after the start%s. Check the logs of the application.", code), container)
	}
	if oneTime {
		return false
	}
	// An applied container stopped: a crash that Podman did not restart, a
	// kill, or a reboot. Start it again with a backoff, also without a
	// connection.
	autonomous := !s.stored.GetStartRequested()
	backoff := min(startBackoffInitialMillis<<min(s.stored.GetStartAttempts(), 16), startBackoffMaxMillis)
	if s.stored.GetStartAttempts() > 0 && s.now-s.stored.GetLastStartUnixMs() < backoff {
		// Coolify then lets the other Nodes forward the published ports of
		// the workload to a Node that runs it (decision 0037 of Coolify).
		s.status(statusStopped, "The container stopped again. Sentinel starts it again after a backoff.", container.GetRuntimeId(), true)
		return true
	}
	now := s.now
	s.update(func(stored *controlv1.StoredWorkloadEntry) {
		if stored.StartAttempts < ^uint32(0) {
			stored.StartAttempts++
		}
		stored.LastStartUnixMs = now
	})
	if err := s.runtime.lifecycle(lifecycle(container.GetName(), lifecycleStart, nil)); err != nil {
		s.status(statusFailed, "Sentinel could not start the container: "+err.Error(), container.GetRuntimeId(), autonomous)
		return true
	}
	reason := "Sentinel started the container."
	if autonomous {
		reason = "The container stopped. Sentinel started it again."
	}
	s.status(statusProgressing, reason, container.GetRuntimeId(), autonomous)
	return true
}

// startNew handles an entry without a container of this revision in its
// slot.
func (s *step) startNew() bool {
	olderRuns := slices.ContainsFunc(s.own, isRunning)
	if s.stored.GetFailed() {
		// Like v4, a failed revision is not tried again while an older
		// container serves.
		if olderRuns || s.now-s.stored.GetFailedAtUnixMs() < failedRetryMillis {
			return false
		}
	}
	if !s.snapshot.confirmed {
		s.status(statusProgressing, "Sentinel waits for Coolify before it deploys the revision.", "", false)
		return false
	}
	if s.networkRevision < s.entry.GetNetworkRevision() {
		s.status(statusProgressing, fmt.Sprintf("Sentinel waits for network revision %d.", s.entry.GetNetworkRevision()), "", false)
		return true
	}
	payload, ok := s.snapshot.payloads[s.entry.GetWorkloadId()]
	if !ok {
		// The secret values and the registry login are only in the change
		// from Coolify. The reported hash makes Coolify send it again.
		s.update(func(stored *controlv1.StoredWorkloadEntry) { stored.Applied = false })
		s.status(statusProgressing, "Sentinel waits for Coolify to send the revision again.", "", false)
		return false
	}
	if s.entry.GetReplaces() != "" {
		if leftover := s.named(s.deploy().GetName()); leftover != nil {
			// A leftover of an earlier deploy can still get traffic, so it is
			// drained and removed before the new container takes its name.
			if err := s.runtime.lifecycle(lifecycle(leftover.GetName(), lifecycleRemove, nil)); err != nil {
				return s.fail(err.Error(), nil)
			}
		}
	}
	s.status(statusProgressing, "Sentinel deploys the revision.", "", false)
	runtimeID, err := s.runtime.deploy(payload)
	if err != nil {
		return s.fail(err.Error(), nil)
	}
	s.update(func(stored *controlv1.StoredWorkloadEntry) {
		stored.Applied = false
		stored.Failed = false
		stored.RedeployPending = false
	})
	s.status(statusProgressing, "Sentinel started the new container and waits until it is healthy.", runtimeID, false)
	return true
}

// fail fails the revision. The new container of a rolling deploy is removed
// when the old one still runs.
func (s *step) fail(reason string, container *controlv1.ContainerObservation) bool {
	replaced := s.named(s.entry.GetReplaces())
	replacedRuns := s.entry.GetReplaces() != "" && replaced != nil && isRunning(replaced)
	switch {
	case container != nil && replacedRuns && s.snapshot.confirmed:
		if err := s.runtime.lifecycle(lifecycle(container.GetName(), lifecycleRemove, nil)); err != nil {
			slog.Warn("Sentinel could not remove the new container of a failed revision", "error", err, "container", container.GetName())
		} else {
			reason += " The previous version keeps running."
		}
	case replacedRuns:
		reason += " The previous version keeps running."
	}
	now := s.now
	s.update(func(stored *controlv1.StoredWorkloadEntry) {
		stored.Failed = true
		stored.Applied = false
		stored.FailedAtUnixMs = now
	})
	s.status(statusFailed, reason, container.GetRuntimeId(), false)
	return false
}

// retireReplaced removes the container that a rolling deploy replaced. A
// failure leaves it: the next pass tries again. A published port first
// points to the new container, in one nftables change (decision 0037 of
// Coolify).
func (s *step) retireReplaced() {
	if s.entry.GetReplaces() == "" {
		return
	}
	replaced := s.named(s.entry.GetReplaces())
	if replaced == nil {
		return
	}
	if len(s.entry.GetPublishedPorts()) > 0 {
		snapshot := s.set.snapshot()
		if err := s.runtime.localPorts(localPorts(&snapshot, s.containers)); err != nil {
			slog.Warn("Sentinel keeps the replaced container, because the published ports could not switch to the new one", "error", err, "container", replaced.GetName())
			return
		}
	}
	if err := s.runtime.lifecycle(lifecycle(replaced.GetName(), lifecycleRemove, s.entry.StopTimeoutSeconds)); err != nil {
		slog.Warn("Sentinel could not remove the replaced container", "error", err, "container", replaced.GetName())
	}
}

// healthWaitMillis is the time that the health check may take: the start
// period and every retry, as Coolify waits for a deploy of the command path.
func healthWaitMillis(deploy *controlv1.WorkloadDeployRequest) int64 {
	check := deploy.GetHealthCheck()
	if check == nil {
		return maxHealthWaitMillis
	}
	seconds := int64(check.GetStartPeriodSeconds()) +
		(int64(check.GetIntervalSeconds())+int64(check.GetTimeoutSeconds()))*int64(check.GetRetries()) + 30
	return min(max(seconds*1_000, settleMillis), maxHealthWaitMillis)
}

// nodeRuntime runs the converger's Podman calls as the commands do.
type nodeRuntime struct{ u *unit }

func (r nodeRuntime) containers() ([]*controlv1.ContainerObservation, error) {
	return r.u.listContainers()
}

func (r nodeRuntime) deploy(request *controlv1.WorkloadDeployRequest) (string, error) {
	result, err := workloadDeploy(r.u.node.Root, r.u.node.Podman, request)
	r.u.workloadsChanged()
	if err != nil {
		return "", err
	}
	return result.GetRuntimeId(), nil
}

// lifecycle drains the endpoint before a stop or a removal, as
// workload.lifecycle.v1 does.
func (r nodeRuntime) lifecycle(request *controlv1.WorkloadLifecycleRequest) error {
	release := r.u.drainBeforeStopping(request)
	defer release()
	_, err := workloadLifecycle(r.u.node.Root, r.u.node.Podman, request)
	r.u.workloadsChanged()
	return err
}

// networkRevision is the network revision that this Node applied: the
// revision of the firewall state, which the network reconcile writes last.
func (r nodeRuntime) networkRevision() uint64 {
	contents, err := os.ReadFile(host.StatePath(r.u.node.Root, "firewall.state"))
	if err != nil || !utf8.Valid(contents) {
		return 0
	}
	fields := strings.Fields(string(contents))
	if len(fields) == 0 {
		return 0
	}
	revision, _ := parseU64(fields[0])
	return revision
}

func (r nodeRuntime) localPorts(ports []control.LocalPort) error {
	if apply := r.u.node.Ports.ApplyLocalPorts; apply != nil {
		return apply(ports)
	}
	return nil
}
