package net

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func testIdentity() *corrosion.NodeIdentity {
	return &corrosion.NodeIdentity{OwnerNodeIP: "10.240.0.2", NodeName: "worker-1"}
}

func observation(id, state string, labels map[string]string) *controlv1.ContainerObservation {
	return &controlv1.ContainerObservation{
		RuntimeId: id,
		Name:      "container-" + id,
		Image:     "docker.io/library/nginx:latest",
		State:     state,
		Labels:    labels,
	}
}

func inspectedAs(ip, health string) inspectedContainer {
	var observed inspectedContainer
	if ip != "" {
		observed.ip = &ip
	}
	if health != "" {
		observed.health = &health
	}
	return observed
}

func managed(workloadID string) map[string]string {
	return map[string]string{"coolify.managed": "true", "coolify.workload": workloadID}
}

func TestInspectParsingUsesTheFirstCoolifyNetworkIpv4AndHealth(t *testing.T) {
	out := []byte(`[
	  {
	    "Id": "aaa",
	    "State": {"Status": "running", "Health": {"Status": "healthy"}},
	    "NetworkSettings": {"Networks": {
	      "bridge": {"IPAddress": "10.88.0.5"},
	      "coolify-empty": {"IPAddress": ""},
	      "coolify-project": {"IPAddress": "100.64.0.7"},
	      "coolify-zzz": {"IPAddress": "100.64.9.9"}
	    }}
	  },
	  {
	    "Id": "bbb",
	    "State": {"Status": "exited", "Healthcheck": {"Status": "unhealthy"}},
	    "NetworkSettings": {"Networks": {"coolify-project": {"IPAddress": ""}}}
	  },
	  {
	    "Id": "ccc",
	    "State": {"Status": "running"},
	    "NetworkSettings": {"Networks": {
	      "podman": {"IPAddress": "10.88.0.9"},
	      "coolify-bad": {"IPAddress": "not-an-ip"},
	      "coolify-v6": {"IPAddress": "fd00::1"}
	    }}
	  },
	  {"State": {"Status": "running"}}
	]`)
	parsed, err := parsePodmanInspect(out)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]inspectedContainer{
		"aaa": inspectedAs("100.64.0.7", "healthy"),
		"bbb": inspectedAs("", "unhealthy"),
		"ccc": inspectedAs("", ""),
	}
	if !reflect.DeepEqual(parsed, want) {
		t.Fatalf("parsed = %+v", parsed)
	}
	if _, err := parsePodmanInspect([]byte("not json")); err == nil {
		t.Fatal("accepted invalid JSON")
	}
	if parsed, err := parsePodmanInspect([]byte("[]")); err != nil || len(parsed) != 0 {
		t.Fatalf("empty = %v, %v", parsed, err)
	}
}

func TestRowsIncludeTheNodeAndOnlyPublishedWorkloadsWithAnIp(t *testing.T) {
	containers := []*controlv1.ContainerObservation{
		observation("web", "running", managed("web")),
		observation("bad", "running", managed("bad.name")),
		observation("unmanaged", "running", map[string]string{"coolify.workload": "unmanaged"}),
		observation("not-true", "running", map[string]string{"coolify.managed": "false", "coolify.workload": "nope"}),
		observation("no-label", "running", map[string]string{"coolify.managed": "true"}),
		observation("stopped", "exited", managed("stopped-app")),
		observation("missing", "running", managed("missing")),
	}
	observed := map[string]inspectedContainer{
		"web":       inspectedAs("100.64.0.7", "healthy"),
		"bad":       inspectedAs("100.64.0.8", ""),
		"unmanaged": inspectedAs("100.64.0.9", ""),
		"not-true":  inspectedAs("100.64.0.10", ""),
		"no-label":  inspectedAs("100.64.0.11", ""),
		"stopped":   inspectedAs("", ""),
	}
	rows := endpointRows(testIdentity(), containers, observed, 1_700_000_000)
	want := []workloadEndpoint{
		{workloadID: "web", namespace: "default", ownerNodeIP: "10.240.0.2", containerIP: "100.64.0.7", state: "running", health: "healthy", updatedAtUnixSeconds: 1_700_000_000, expiresAtUnixSeconds: 1_700_000_120},
		{workloadID: "worker-1", namespace: "nodes", ownerNodeIP: "10.240.0.2", containerIP: "10.240.0.2", state: "running", health: "healthy", updatedAtUnixSeconds: 1_700_000_000, expiresAtUnixSeconds: 1_700_000_120},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestRowsPublishAnInstanceUnderItsReplicaOfLabel(t *testing.T) {
	instance := func(workload, replicaOf string) map[string]string {
		labels := managed(workload)
		labels["coolify.replica-of"] = replicaOf
		return labels
	}
	containers := []*controlv1.ContainerObservation{
		observation("first", "running", managed("web")),
		observation("second", "running", instance("web-2", "web")),
		observation("invalid", "running", instance("api-2", "bad.name")),
		observation("empty", "running", instance("db", "")),
	}
	observed := map[string]inspectedContainer{
		"first":   inspectedAs("100.64.0.7", ""),
		"second":  inspectedAs("100.64.0.8", ""),
		"invalid": inspectedAs("100.64.0.9", ""),
		"empty":   inspectedAs("100.64.0.10", ""),
	}
	var published [][2]string
	for _, row := range endpointRows(testIdentity(), containers, observed, 1_700_000_000) {
		if row.namespace == "default" {
			published = append(published, [2]string{row.workloadID, row.containerIP})
		}
	}
	want := [][2]string{{"db", "100.64.0.10"}, {"web", "100.64.0.7"}, {"web", "100.64.0.8"}}
	if !reflect.DeepEqual(published, want) {
		t.Fatalf("published = %v", published)
	}
}

func TestTheDrainUsesTheReplicaOfLabelOfTheContainer(t *testing.T) {
	for output, want := range map[string]string{
		"web-2\nweb\n":      "web",
		"web\n\n":           "web",
		"web\n":             "web",
		"api-2\nbad.name\n": "",
		"bad.name\nweb\n":   "",
		"\nweb\n":           "",
		"":                  "",
	} {
		got, ok := inspectedEndpointWorkloadID(output)
		if got != want || ok != (want != "") {
			t.Errorf("inspectedEndpointWorkloadID(%q) = %q, %v; want %q", output, got, ok, want)
		}
	}
}

func TestADrainingContainerIsPublishedAsRemovingUntilTheDrainEnds(t *testing.T) {
	u := newUnit(control.NewNode("/nonexistent-root", "podman", "dev", nil))
	containers := []*controlv1.ContainerObservation{
		observation("drained-1", "running", nil),
		observation("kept-1", "running", nil),
	}
	release, wait := u.drainEndpoint("container-drained-1")
	if wait != 0 {
		t.Fatalf("wait = %s", wait)
	}
	u.markDraining(containers)
	if containers[0].State != "removing" || containers[1].State != "running" {
		t.Fatalf("states = %s, %s", containers[0].State, containers[1].State)
	}

	release()
	containers = []*controlv1.ContainerObservation{observation("drained-1", "running", nil)}
	u.markDraining(containers)
	if containers[0].State != "running" {
		t.Fatalf("state = %s", containers[0].State)
	}
}

func TestADrainedEndpointLeavesIngressAndWaitsOnlyWhenAnotherEndpointServes(t *testing.T) {
	if !strings.Contains(strings.Join(allowedStates, " "), "removing") {
		t.Fatal("removing is not an allowed state")
	}
	for _, part := range []string{"workload_id = ?", "state = 'running'", "health NOT IN ('unhealthy', 'starting')", "expires_at > unixepoch()"} {
		if !strings.Contains(servingElsewhereSQL, part) {
			t.Fatalf("the serving query misses %q", part)
		}
	}
	if drainWait(0) != 0 || drainWait(1) != drainDuration {
		t.Fatal("only another serving endpoint makes the drain wait")
	}
	// The ingress renderer runs every 5 s (ingress RENDER_INTERVAL).
	if drainDuration <= 5*time.Second {
		t.Fatal("the drain must outlast one ingress render interval")
	}
}

func TestRowsNormalizeStateAndHealth(t *testing.T) {
	text := func(value string) *string { return &value }
	for _, c := range []struct {
		state                 string
		inspectHealth         *string
		psHealth              *string
		wantState, wantHealth string
	}{
		{"running", nil, nil, "running", "unknown"},
		{"Running", text("Healthy"), nil, "running", "healthy"},
		{"paused", text(""), nil, "paused", "unknown"},
		{"initialized", text("none"), nil, "stopped", "unknown"},
		{"unknown", nil, text("starting"), "stopped", "starting"},
		{"exited", text("unhealthy"), text("healthy"), "exited", "unhealthy"},
	} {
		container := observation("web", c.state, managed("web"))
		container.HealthStatus = c.psHealth
		observed := map[string]inspectedContainer{"web": {ip: text("100.64.0.7"), health: c.inspectHealth}}
		var workload *workloadEndpoint
		rows := endpointRows(testIdentity(), []*controlv1.ContainerObservation{container}, observed, 10)
		for i := range rows {
			if rows[i].namespace == "default" {
				workload = &rows[i]
			}
		}
		if workload.state != c.wantState || workload.health != c.wantHealth {
			t.Fatalf("%s: %s/%s", c.state, workload.state, workload.health)
		}
		if err := validateWorkloadEndpoint(*workload, "10.240.0.2"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRowsAreDeduplicatedOnThePrimaryKeyPreferringRunning(t *testing.T) {
	containers := []*controlv1.ContainerObservation{
		observation("old", "exited", managed("web")),
		observation("new", "running", managed("web")),
		observation("later", "created", managed("web")),
		observation("api-1", "running", managed("api")),
		observation("api-2", "running", managed("api")),
		// A workload named like the Node must not collide with the Node row.
		observation("named-like-node", "running", managed("worker-1")),
	}
	observed := map[string]inspectedContainer{
		"old":             inspectedAs("100.64.0.7", ""),
		"new":             inspectedAs("100.64.0.7", "healthy"),
		"later":           inspectedAs("100.64.0.7", ""),
		"api-1":           inspectedAs("100.64.0.8", ""),
		"api-2":           inspectedAs("100.64.0.9", ""),
		"named-like-node": inspectedAs("10.240.0.2", ""),
	}
	rows := endpointRows(testIdentity(), containers, observed, 10)
	seen := map[[4]string]bool{}
	for _, row := range rows {
		if seen[row.key()] {
			t.Fatalf("duplicate %v", row.key())
		}
		seen[row.key()] = true
	}
	if len(rows) != 5 {
		t.Fatalf("rows = %+v", rows)
	}
	var api int
	var workerNamespaces []string
	for _, row := range rows {
		switch row.workloadID {
		case "web":
			if row.state != "running" || row.health != "healthy" {
				t.Fatalf("web = %+v", row)
			}
		case "api":
			api++
		case "worker-1":
			workerNamespaces = append(workerNamespaces, row.namespace)
		}
	}
	if api != 2 || !reflect.DeepEqual(workerNamespaces, []string{"default", "nodes"}) {
		t.Fatalf("api = %d, worker namespaces = %v", api, workerNamespaces)
	}
}

func TestTransactionUpsertsEveryRowThenDeletesStaleOwnedRows(t *testing.T) {
	containers := []*controlv1.ContainerObservation{observation("web", "running", managed("web"))}
	observed := map[string]inspectedContainer{"web": inspectedAs("100.64.0.7", "")}
	rows := endpointRows(testIdentity(), containers, observed, 1_700_000_000)
	transaction, err := publishTransaction("10.240.0.2", rows, 1_700_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(transaction) != 3 {
		t.Fatalf("transaction = %v", transaction)
	}
	for _, statement := range transaction[:2] {
		if !strings.HasPrefix(statement.SQL, "INSERT INTO workload_endpoints (workload_id, namespace, owner_node_ip, container_ip, state, health, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)") ||
			!strings.HasSuffix(statement.SQL, "ON CONFLICT (namespace, workload_id, owner_node_ip, container_ip) DO UPDATE SET state = excluded.state, health = excluded.health, updated_at = excluded.updated_at, expires_at = excluded.expires_at") ||
			strings.Contains(statement.SQL, "DELETE") {
			t.Fatalf("sql = %s", statement.SQL)
		}
	}
	wantParams := []any{"web", "default", "10.240.0.2", "100.64.0.7", "running", "unknown", int64(1_700_000_000), int64(1_700_000_120)}
	if !reflect.DeepEqual(transaction[0].Params, wantParams) {
		t.Fatalf("params = %v", transaction[0].Params)
	}
	wantDelete := corrosion.Statement{
		SQL:    "DELETE FROM workload_endpoints WHERE owner_node_ip = ? AND updated_at < ?",
		Params: []any{"10.240.0.2", int64(1_700_000_000)},
	}
	if !reflect.DeepEqual(transaction[2], wantDelete) {
		t.Fatalf("delete = %v", transaction[2])
	}
}

func TestTransactionRejectsForeignInvalidOrOversizedSnapshots(t *testing.T) {
	rows := endpointRows(testIdentity(), nil, nil, 10)
	for _, owner := range []string{"10.240.0.3", "not-an-ip"} {
		if _, err := publishTransaction(owner, rows, 10); err == nil {
			t.Fatalf("accepted owner %s", owner)
		}
	}
	invalid := append([]workloadEndpoint(nil), rows...)
	invalid[0].health = "bogus"
	if _, err := publishTransaction("10.240.0.2", invalid, 10); err == nil {
		t.Fatal("accepted an invalid health")
	}
	oversized := make([]workloadEndpoint, maxEndpoints+1)
	for i := range oversized {
		oversized[i] = rows[0]
	}
	if _, err := publishTransaction("10.240.0.2", oversized, 10); err == nil {
		t.Fatal("accepted an oversized snapshot")
	}
	if _, err := publishTransaction("10.240.0.2", rows, 10); err != nil {
		t.Fatal(err)
	}
}

func TestPublishesAgainSoonWhileAHealthCheckIsStarting(t *testing.T) {
	published := func(starting bool) publishOutcome {
		return publishOutcome{published: true, endpoints: 1, starting: starting}
	}
	if nextPublishDelay(published(true), nil) != startingPublishInterval ||
		nextPublishDelay(published(false), nil) != publishInterval ||
		nextPublishDelay(publishOutcome{skipped: "not in a cluster"}, nil) != publishInterval ||
		nextPublishDelay(publishOutcome{}, errors.New("failed")) != publishInterval {
		t.Fatal("only a starting health check publishes again soon")
	}
}

func TestPublisherStopsOnShutdown(t *testing.T) {
	u := newUnit(control.NewNode(t.TempDir(), "podman", "dev", nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		u.runPublisher(ctx)
		close(done)
	}()
	u.node.Discovery.Notify()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the publisher did not stop")
	}
}
