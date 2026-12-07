package workload

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/control/host"
)

func inspected(id string, managed, policy *string, state map[string]any) map[string]any {
	labels := map[string]any{}
	if managed != nil {
		labels[managedLabel] = *managed
	}
	value := map[string]any{"Id": id, "Name": id, "Config": map[string]any{"Labels": labels}, "State": state}
	if policy != nil {
		value["HostConfig"] = map[string]any{"RestartPolicy": map[string]any{"Name": *policy}}
	}
	return value
}

func exitedState() map[string]any {
	return map[string]any{"Status": "exited", "Running": false, "StoppedByUser": false}
}

func selectRestartable(t *testing.T, containers []any, stopped ...string) []string {
	t.Helper()
	markers := map[string]bool{}
	for _, name := range stopped {
		markers[name] = true
	}
	encoded, err := json.Marshal(containers)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := restartableContainers(encoded, markers)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestSelectsOnlyManagedRebootStoppedContainersWithARestartingPolicy(t *testing.T) {
	yes := ptr("true")
	selected := selectRestartable(t, []any{
		inspected("unlessstopped", yes, ptr("unless-stopped"), exitedState()),
		inspected("always", yes, ptr("always"), exitedState()),
		inspected("running", yes, ptr("unless-stopped"), map[string]any{"Status": "running", "Running": true}),
		inspected("paused", yes, ptr("unless-stopped"), map[string]any{"Status": "paused", "Running": false, "Paused": true}),
		inspected("stoppedbyuser", yes, ptr("unless-stopped"), map[string]any{"Status": "exited", "Running": false, "StoppedByUser": true}),
		inspected("policyno", yes, ptr("no"), exitedState()),
		inspected("policyonfailure", yes, ptr("on-failure"), exitedState()),
		inspected("policyempty", yes, ptr(""), exitedState()),
		inspected("unmanaged", nil, ptr("unless-stopped"), exitedState()),
		inspected("notmanaged", ptr("false"), ptr("always"), exitedState()),
	})
	assertEqual(t, selected, []string{"unlessstopped", "always"})
}

func TestMissingFieldsNeverStartAContainerExceptAnAbsentStopMarker(t *testing.T) {
	yes := ptr("true")
	selected := selectRestartable(t, []any{
		// A reboot leaves StoppedByUser absent on some Podman versions.
		inspected("nomarker", yes, ptr("unless-stopped"), map[string]any{"Status": "exited", "Running": false}),
		inspected("statusonly", yes, ptr("unless-stopped"), map[string]any{"Status": "exited"}),
		inspected("nopolicy", yes, nil, exitedState()),
		inspected("nostate", yes, ptr("unless-stopped"), map[string]any{}),
		map[string]any{"Id": "nolabels", "HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": "always"}}, "State": exitedState()},
		map[string]any{"Config": map[string]any{"Labels": map[string]any{managedLabel: "true"}}, "HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": "always"}}, "State": exitedState()},
		inspected("--all", yes, ptr("always"), exitedState()),
	})
	assertEqual(t, selected, []string{"nomarker", "statusonly"})
	nameless := map[string]any{"Id": "nameless", "Config": map[string]any{"Labels": map[string]any{managedLabel: "true"}}, "HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": "always"}}, "State": exitedState()}
	unnamed := map[string]any{"Name": ""}
	for key, value := range nameless {
		unnamed[key] = value
	}
	if selected := selectRestartable(t, []any{nameless, unnamed}); len(selected) != 0 {
		t.Fatal(selected)
	}
	if _, err := restartableContainers([]byte("not json"), nil); err == nil {
		t.Fatal("invalid JSON")
	}
	if ids, err := restartableContainers([]byte("[]"), nil); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
}

func TestSelectionSkipsContainersWithADurableStopMarker(t *testing.T) {
	// After a reboot Podman reports StoppedByUser=false even for a workload
	// Coolify stopped; only the marker remembers it.
	dockerStyle := inspected("web2", ptr("true"), ptr("always"), exitedState())
	dockerStyle["Name"] = "/web2"
	selected := selectRestartable(t, []any{
		inspected("web1", ptr("true"), ptr("unless-stopped"), exitedState()),
		dockerStyle,
		inspected("web3", ptr("true"), ptr("unless-stopped"), exitedState()),
	}, "web1", "web2")
	assertEqual(t, selected, []string{"web3"})
}

func TestStopMarkersAreDurablePrivateAndKeyedByValidNames(t *testing.T) {
	root := t.TempDir()
	markers, err := stoppedMarkers(root)
	if err != nil || len(markers) != 0 {
		t.Fatal(markers, err)
	}
	mark := func(name string) bool {
		t.Helper()
		existed, err := markStopped(root, name)
		if err != nil {
			t.Fatal(err)
		}
		return existed
	}
	if mark("coolify-web") || !mark("coolify-web") || mark("api.v2") {
		t.Fatal("markStopped reports whether the marker existed")
	}
	path := filepath.Join(root, stoppedMarkerDir, "coolify-web.stopped")
	assertEqual(t, modeOf(t, path), os.FileMode(0o600))
	// Leftover staging files and foreign files are not markers.
	writeFile(t, filepath.Join(root, stoppedMarkerDir, "other.stopped.tmp"), "")
	writeFile(t, filepath.Join(root, stoppedMarkerDir, "README"), "")
	markers, _ = stoppedMarkers(root)
	assertEqual(t, markers, map[string]bool{"coolify-web": true, "api.v2": true})

	for range 2 {
		if err := clearStopped(root, "coolify-web"); err != nil {
			t.Fatal(err)
		}
	}
	markers, _ = stoppedMarkers(root)
	assertEqual(t, markers, map[string]bool{"api.v2": true})

	for _, invalid := range []string{"", ".", "..", "../etc", "a/b", "-web", ".hidden", "bad name", strings.Repeat("a", 129)} {
		if _, err := markStopped(root, invalid); err == nil {
			t.Fatalf("%q", invalid)
		}
		if err := clearStopped(root, invalid); err == nil {
			t.Fatalf("%q", invalid)
		}
	}
	if exists(filepath.Join(root, "var/lib/coolify/workloads/stopped.stopped")) {
		t.Fatal("an empty name wrote a marker")
	}
}

func TestBootRestoreIsDueOncePerBootId(t *testing.T) {
	root := t.TempDir()
	if !restoreDue(root, "boot-a") {
		t.Fatal("a new boot is due")
	}
	if err := recordRestored(root, "boot-a"); err != nil {
		t.Fatal(err)
	}
	if restoreDue(root, "boot-a") || !restoreDue(root, "boot-b") {
		t.Fatal("the recorded boot is done, another one is due")
	}
	assertEqual(t, readFile(t, bootIDPath(root)), "boot-a\n")

	// An unreadable boot ID never suppresses a restore and is never recorded.
	if err := recordRestored(root, "unknown"); err != nil {
		t.Fatal(err)
	}
	if !restoreDue(root, "unknown") || !restoreDue(root, "") {
		t.Fatal("an unknown boot is always due")
	}
	assertEqual(t, readFile(t, bootIDPath(root)), "boot-a\n")
}

// restoreUnit is a unit with a serial lane in a temporary root.
func restoreUnit(t *testing.T) *unit {
	t.Helper()
	node := controltest.NewNode(t)
	controltest.NewExecutor(t, node)
	return newUnit(node)
}

func TestRestoreWithoutAnAppliedNetworkCompletesAndRecordsTheBoot(t *testing.T) {
	u := restoreUnit(t)
	report := u.restoreUntilComplete(context.Background(), "boot-a", retryInitialDelay, retryMaxDelay)
	assertEqual(t, report, restoreReport{complete: true})
	if restoreDue(u.node.Root, "boot-a") {
		t.Fatal("the boot is recorded")
	}
	// No network state was created by the no-op pass.
	if exists(filepath.Join(u.node.Root, "etc")) {
		t.Fatal("the pass created network configuration")
	}
	state, err := os.ReadDir(host.StatePath(u.node.Root, ""))
	if err != nil || len(state) != 1 || state[0].Name() != bootIDFile {
		t.Fatal("the pass created network state", state, err)
	}
}

// holdLane holds the serial lane of node until the returned function runs.
func holdLane(node *control.Node) (release func()) {
	held, done := make(chan struct{}), make(chan struct{})
	go node.Commands.Exclusive(func() {
		close(held)
		<-done
	})
	<-held
	return func() { close(done) }
}

func TestRestoreWaitsForARunningCommandAndReleasesTheLock(t *testing.T) {
	u := restoreUnit(t)
	release := holdLane(u.node)
	reports := make(chan restoreReport, 1)
	go func() {
		reports <- u.restoreUntilComplete(context.Background(), "boot-a", retryInitialDelay, retryMaxDelay)
	}()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-reports:
		t.Fatal("the restore ran beside a command")
	default:
	}
	if !restoreDue(u.node.Root, "boot-a") {
		t.Fatal("the restore finished early")
	}
	release()
	select {
	case report := <-reports:
		if !report.complete {
			t.Fatal(report)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the restore did not finish")
	}
	holdLane(u.node)()
}

func TestAnIncompleteRestoreRunsAgainWithoutASentinelRestart(t *testing.T) {
	u := restoreUnit(t)
	// The network half (the net unit) reports an incomplete restore while
	// the applied interface config cannot be restored.
	config := filepath.Join(u.node.Root, "etc/wireguard/coolify0.conf")
	writeFile(t, config, "[Interface]\nListenPort = 51820\n")
	u.node.Ports.RestoreNetwork = func() bool { return !exists(config) }
	if u.restoreOnce().complete {
		t.Fatal("the pass is incomplete")
	}
	reports := make(chan restoreReport, 1)
	go func() {
		reports <- u.restoreUntilComplete(context.Background(), "boot-a", 10*time.Millisecond, 20*time.Millisecond)
	}()
	time.Sleep(100 * time.Millisecond)
	select {
	case <-reports:
		t.Fatal("the restore finished early")
	default:
	}
	if !restoreDue(u.node.Root, "boot-a") {
		t.Fatal("the incomplete restore was recorded")
	}
	// Commands still run between passes.
	locked := make(chan struct{})
	go func() {
		u.node.Commands.Exclusive(func() {})
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("the lane stayed held between passes")
	}

	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	select {
	case report := <-reports:
		if !report.complete {
			t.Fatal(report)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the restore did not finish")
	}
	if restoreDue(u.node.Root, "boot-a") {
		t.Fatal("the completed restore is recorded")
	}
}

func TestRestoreIsSkippedAfterItCompletedForThisBoot(t *testing.T) {
	u := restoreUnit(t)
	if err := recordRestored(u.node.Root, "boot-a"); err != nil {
		t.Fatal(err)
	}
	// Holding the lane proves a completed boot never waits on commands.
	release := holdLane(u.node)
	defer release()
	reports := make(chan restoreReport, 1)
	go func() {
		reports <- u.restoreUntilComplete(context.Background(), "boot-a", retryInitialDelay, retryMaxDelay)
	}()
	select {
	case report := <-reports:
		if !report.complete {
			t.Fatal(report)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the restore waited")
	}
}
