package workload

import (
	"fmt"
	"strings"
	"testing"
)

func TestPodmanEventsWakeTheConvergerOnlyForWorkloadChanges(t *testing.T) {
	event := func(status, labels, extra string) string {
		return fmt.Sprintf(`{"ID":"c1","Name":"coolify-w-main","Status":"%s","Type":"container"%s,"Attributes":{%s}}`, status, extra, labels)
	}
	workload := `"coolify.workload":"w","coolify.managed":"true"`
	var filter eventFilter
	for _, status := range []string{"died", "exited", "stop", "start", "remove", "oom"} {
		assertEqual(t, filter.classify(event(status, workload, "")), workloadChange, status)
	}
	for _, status := range []string{"exec", "attach", "create", "init", "exec_died"} {
		assertEqual(t, filter.classify(event(status, workload, "")), runtimeChange, status)
	}
	// A container without the workload label never wakes the converger.
	buildkit := `"coolify.managed":"true","coolify.service":"buildkitd"`
	assertEqual(t, filter.classify(event("died", buildkit, "")), runtimeChange)
	// Podman sends health_status for each check: only a change counts.
	health := func(value string) string {
		return event("health_status", workload, fmt.Sprintf(`,"health_status":"%s"`, value))
	}
	assertEqual(t, filter.classify(health("starting")), workloadChange)
	assertEqual(t, filter.classify(health("healthy")), workloadChange)
	assertEqual(t, filter.classify(health("healthy")), ignored)
	assertEqual(t, filter.classify(health("unhealthy")), workloadChange)
	// A removed container forgets its health, so a new one with the same ID counts again.
	filter.classify(event("remove", workload, ""))
	assertEqual(t, filter.classify(health("unhealthy")), workloadChange)
	assertEqual(t, filter.classify("not json"), runtimeChange)
	assertEqual(t, filter.classify("  "), ignored)
}

func TestWatchesContainerRuntimeEventsAndBuildsTypedNotifications(t *testing.T) {
	assertEqual(t, podmanEventArgs(), []string{"events", "--filter", "type=container", "--format", "{{json .}}"})
	event := newRuntimeEvents().runtimeChangedMessage(1_700_000_000_000).GetRuntimeChanged()
	if event.GetObservedAtUnixMs() != 1_700_000_000_000 || !strings.HasPrefix(event.GetEventId(), "runtime-1700000000000-") {
		t.Fatal(event)
	}
}
