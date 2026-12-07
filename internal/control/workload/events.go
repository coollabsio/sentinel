package workload

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// One `podman events` watcher for each Sentinel process (decision 0038 of
// Coolify). It wakes the converger when a workload container changes, and
// sends RuntimeChanged on the open Flux connection when any container
// changes. Events within 250 ms make one wake-up and one message at the end
// of the burst. The pass of the converger each 15 s stays as the fallback for
// a lost event.
const (
	eventsWatching    = "watching"
	eventsUnavailable = "unavailable"
	eventsCoalesce    = 250 * time.Millisecond
	// eventsStartedAfter is how long `podman events` runs without an error
	// before it counts as watching.
	eventsStartedAfter = 2 * time.Second
	eventsRetry        = 2 * time.Second
)

// converger statuses are the statuses of a workload container that wake the
// converger.
var convergerStatuses = []string{"died", "exited", "stop", "start", "remove", "oom", "health_status"}

type relevance int

const (
	// ignored is not a change, for example a health check with the same
	// result.
	ignored relevance = iota
	// runtimeChange is a container change: Flux gets RuntimeChanged.
	runtimeChange
	// workloadChange is a change of a workload container: the converger wakes
	// too.
	workloadChange
)

// runtimeEvents is the watcher's state and the connection it sends to.
type runtimeEvents struct {
	watching atomic.Bool
	sequence atomic.Uint64

	mu         sync.Mutex
	generation uint64
	out        *control.Outbox
}

func newRuntimeEvents() *runtimeEvents {
	e := &runtimeEvents{}
	e.sequence.Store(1)
	return e
}

// status is watching or unavailable, for system.info.
func (e *runtimeEvents) status() string {
	if e.watching.Load() {
		return eventsWatching
	}
	return eventsUnavailable
}

// Attach sends RuntimeChanged to out until detach.
func (e *runtimeEvents) Attach(out *control.Outbox) (detach func()) {
	e.mu.Lock()
	e.generation++
	generation := e.generation
	e.out = out
	e.mu.Unlock()
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.generation == generation {
			e.out = nil
		}
	}
}

func (e *runtimeEvents) subscriber() *control.Outbox {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.out
}

func podmanEventArgs() []string {
	return []string{"events", "--filter", "type=container", "--format", "{{json .}}"}
}

func (e *runtimeEvents) runtimeChangedMessage(observedAtUnixMs int64) *controlv1.AgentMessage {
	sequence := e.sequence.Add(1) - 1
	return &controlv1.AgentMessage{Message: &controlv1.AgentMessage_RuntimeChanged{RuntimeChanged: &controlv1.RuntimeChanged{
		EventId:          fmt.Sprintf("runtime-%d-%d", observedAtUnixMs, sequence),
		ObservedAtUnixMs: observedAtUnixMs,
	}}}
}

// podmanEvent is one line of `podman events`, decoded like serde: keys match
// exactly, and ID, Status and the attributes must be strings.
type podmanEvent struct {
	id           string
	status       string
	healthStatus string
	attributes   map[string]string
}

func parsePodmanEvent(line string) (podmanEvent, bool) {
	var event podmanEvent
	var fields map[string]json.RawMessage
	if hasLoneSurrogate(line) || json.Unmarshal([]byte(line), &fields) != nil || fields == nil {
		return event, false
	}
	text := func(name string, target *string, nullable bool) bool {
		raw, ok := fields[name]
		if !ok || nullable && string(raw) == "null" {
			return true
		}
		return string(raw) != "null" && json.Unmarshal(raw, target) == nil
	}
	if !text("ID", &event.id, false) || !text("Status", &event.status, false) || !text("health_status", &event.healthStatus, true) {
		return event, false
	}
	if raw, ok := fields["Attributes"]; ok {
		if string(raw) == "null" {
			return event, false
		}
		var attributes map[string]json.RawMessage
		if json.Unmarshal(raw, &attributes) != nil {
			return event, false
		}
		event.attributes = make(map[string]string, len(attributes))
		for key, value := range attributes {
			var s string
			if string(value) == "null" || json.Unmarshal(value, &s) != nil {
				return event, false
			}
			event.attributes[key] = s
		}
	}
	return event, true
}

// eventFilter keeps the last health status of each container, because
// Podman sends a health_status event for each health check.
type eventFilter struct {
	health map[string]string
}

func (f *eventFilter) classify(line string) relevance {
	line = strings.TrimSpace(line)
	if line == "" {
		return ignored
	}
	event, ok := parsePodmanEvent(line)
	if !ok {
		return runtimeChange
	}
	if f.health == nil {
		f.health = map[string]string{}
	}
	switch event.status {
	case "health_status":
		if last, ok := f.health[event.id]; ok && last == event.healthStatus {
			return ignored
		}
		f.health[event.id] = event.healthStatus
	case "remove":
		delete(f.health, event.id)
	}
	if _, ok := event.attributes["coolify.workload"]; ok && slices.Contains(convergerStatuses, event.status) {
		return workloadChange
	}
	return runtimeChange
}

// watch runs `podman events` and starts it again after it ended.
func (e *runtimeEvents) watch(ctx context.Context, podman string, wake *control.Trigger) {
	var filter eventFilter
	reported := ""
	for {
		failure, shutdown := e.watchOnce(ctx, podman, wake, &filter)
		switch {
		case shutdown:
			return
		case failure == "":
			slog.Info("Podman events ended, Sentinel watches them again")
		default:
			e.watching.Store(false)
			if reported != failure {
				slog.Warn("Sentinel cannot watch Podman events; crash detection waits for the pass of each 15 s", "reason", failure)
				reported = failure
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(eventsRetry):
		}
		if e.watching.Load() {
			reported = ""
		}
	}
}

// watchOnce runs one `podman events`. failure is empty when the watcher ran
// and then ended, for example after a Podman restart.
func (e *runtimeEvents) watchOnce(ctx context.Context, podman string, wake *control.Trigger, filter *eventFilter) (failure string, shutdown bool) {
	command := exec.Command(podman, podmanEventArgs()...)
	stderr := &lastLine{}
	command.Stderr = stderr
	command.WaitDelay = time.Second
	stdout, err := command.StdoutPipe()
	if err != nil {
		return "podman events has no output", false
	}
	if err := command.Start(); err != nil {
		return "podman events did not start: " + err.Error(), false
	}
	lines := make(chan string)
	go func() {
		defer close(lines)
		reader := bufio.NewReader(stdout)
		for {
			line, err := reader.ReadString('\n')
			if line != "" {
				lines <- line
			}
			if err != nil {
				return
			}
		}
	}()
	started := false
	startedTimer := time.NewTimer(eventsStartedAfter)
	defer startedTimer.Stop()
	var burst eventBurst
	for running := true; running; {
		select {
		case <-ctx.Done():
			_ = command.Process.Kill()
			go func() {
				for range lines {
				}
				_ = command.Wait()
			}()
			return "", true
		case <-startedTimer.C:
			if !started {
				started = true
				e.markWatching()
			}
		case <-burst.deadline():
			e.flush(&burst, wake)
		case line, ok := <-lines:
			if !ok {
				running = false
				break
			}
			if !started {
				started = true
				e.markWatching()
			}
			burst.add(filter.classify(line))
		}
	}
	e.flush(&burst, wake)
	_ = command.Wait()
	if started {
		return "", false
	}
	if last := stderr.last(); last != "" {
		return last, false
	}
	return "podman events ended at once", false
}

func (e *runtimeEvents) markWatching() {
	if !e.watching.Swap(true) {
		slog.Info("Sentinel watches Podman events")
	}
}

func (e *runtimeEvents) flush(burst *eventBurst, wake *control.Trigger) {
	ended := *burst
	*burst = eventBurst{}
	if ended.workload {
		wake.Notify()
	}
	if ended.runtime {
		if out := e.subscriber(); out != nil {
			out.Send(e.runtimeChangedMessage(host.NowMillis()))
		}
	}
}

// eventBurst is the events of one coalescing window. The window opens at its
// first event and is sent 250 ms later, so the last event of a burst is never
// dropped.
type eventBurst struct {
	timer    *time.Timer
	runtime  bool
	workload bool
}

func (b *eventBurst) add(relevance relevance) {
	switch relevance {
	case ignored:
		return
	case runtimeChange:
		b.runtime = true
	case workloadChange:
		b.runtime = true
		b.workload = true
	}
	if b.timer == nil {
		b.timer = time.NewTimer(eventsCoalesce)
	}
}

// deadline fires when the window ends; nil without a window.
func (b *eventBurst) deadline() <-chan time.Time {
	if b.timer == nil {
		return nil
	}
	return b.timer.C
}

// lastLine keeps the last line of a stream that is not blank, at most 500
// characters.
type lastLine struct {
	mu      sync.Mutex
	pending string
	line    string
}

func (l *lastLine) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending += string(p)
	for {
		line, rest, found := strings.Cut(l.pending, "\n")
		if !found {
			break
		}
		l.keep(line)
		l.pending = rest
	}
	return len(p), nil
}

func (l *lastLine) keep(line string) {
	if strings.TrimSpace(line) != "" {
		l.line = host.TruncateChars(strings.TrimSuffix(line, "\r"), 500)
	}
}

func (l *lastLine) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending != "" {
		l.keep(l.pending)
		l.pending = ""
	}
	return l.line
}
