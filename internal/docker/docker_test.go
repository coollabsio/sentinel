package docker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/volume"
)

// fakeDaemon serves Docker API routes on a Unix socket and points DOCKER_HOST
// at it. routes maps a path suffix (after the /vX.Y prefix) to a JSON body.
type fakeDaemon struct {
	apiVersion string
	routes     map[string]string
	mu         sync.Mutex
	queries    map[string][]string
}

func startFakeDaemon(t *testing.T, apiVersion string, routes map[string]string) *fakeDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDaemon{apiVersion: apiVersion, routes: routes, queries: map[string][]string{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(d.serve))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	t.Setenv("DOCKER_HOST", "unix://"+sock)
	return d
}

func (d *fakeDaemon) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Api-Version", d.apiVersion)
	path := r.URL.Path
	if strings.HasPrefix(path, "/v") {
		if i := strings.Index(path[1:], "/"); i >= 0 {
			path = path[i+1:]
		}
	}
	d.mu.Lock()
	d.queries[path] = append(d.queries[path], r.URL.RawQuery)
	d.mu.Unlock()
	if path == "/_ping" {
		w.Write([]byte("OK"))
		return
	}
	body, ok := d.routes[path]
	if !ok {
		http.Error(w, `{"message":"no route"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(body))
}

func (d *fakeDaemon) queriesFor(path string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries[path]
}

func newClient(t *testing.T) *Client {
	t.Helper()
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestContainerDiskKeysOnDisplayNameNotRawId(t *testing.T) {
	disk := containerDiskFromSummary(container.Summary{
		ID:     strings.Repeat("a", 64),
		Names:  []string{"/some-generated-name"},
		Labels: map[string]string{"coolify.name": "postgres-db"},
		SizeRw: 2048,
		Mounts: []container.MountPoint{{Source: "/var/lib/docker/volumes/x/_data"}},
	})
	want := ContainerDisk{ID: "postgres-db", WritableLayer: 2048, MountSources: []string{"/var/lib/docker/volumes/x/_data"}}
	if !reflect.DeepEqual(disk, want) {
		t.Fatalf("got %+v", disk)
	}
}

func TestContainerDiskFallsBackToTruncatedIdNotFullHash(t *testing.T) {
	if got := containerDiskFromSummary(container.Summary{ID: "abcdef0123456789deadbeef"}).ID; got != "abcdef012345" {
		t.Fatalf("got %q", got)
	}
}

func TestContainerDiskEmptySourceMountsAreDropped(t *testing.T) {
	disk := containerDiskFromSummary(container.Summary{
		ID:     "id",
		Mounts: []container.MountPoint{{Source: ""}, {}, {Source: "/data"}},
	})
	if !reflect.DeepEqual(disk.MountSources, []string{"/data"}) {
		t.Fatalf("got %v", disk.MountSources)
	}
}

// Coolify keys container status on these exact lowercase strings, including
// "" for the empty state.
func TestContainerStateWireStringsMatchDocker(t *testing.T) {
	states := []string{"created", "running", "paused", "restarting", "exited", "removing", "dead", ""}
	var items []map[string]any
	for i, s := range states {
		items = append(items, map[string]any{"Id": strings.Repeat(string(rune('a'+i)), 64), "State": s})
	}
	body, _ := json.Marshal(items)
	startFakeDaemon(t, "1.53", map[string]string{"/containers/json": string(body)})

	got, err := newClient(t).ListContainers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range got {
		if c.State != states[i] {
			t.Errorf("state %d: got %q, want %q", i, c.State, states[i])
		}
		if c.Labels == nil || c.Names == nil {
			t.Errorf("labels/names must be empty, not nil")
		}
	}
}

func TestHealthStatusWireStringsMatchDocker(t *testing.T) {
	cases := map[string]string{
		"none":      `{"State":{"Health":{"Status":"none"}},"RestartCount":0}`,
		"starting":  `{"State":{"Health":{"Status":"starting"}},"RestartCount":0}`,
		"healthy":   `{"State":{"Health":{"Status":"healthy"}},"RestartCount":3}`,
		"unhealthy": `{"State":{"Health":{"Status":"unhealthy"}},"RestartCount":-1}`,
		"empty":     `{"State":{"Health":{"Status":""}},"RestartCount":0}`,
		"nohealth":  `{"State":{"Status":"running"},"RestartCount":0}`,
	}
	routes := map[string]string{}
	for id, body := range cases {
		routes["/containers/"+id+"/json"] = body
	}
	startFakeDaemon(t, "1.53", routes)
	c := newClient(t)
	want := map[string]struct {
		health   string
		restarts uint64
	}{
		"none": {"none", 0}, "starting": {"starting", 0}, "healthy": {"healthy", 3},
		"unhealthy": {"unhealthy", 0}, "empty": {"", 0}, "nohealth": {"unknown", 0},
	}
	for id, w := range want {
		h, n, err := c.HealthAndRestartCount(context.Background(), id, "running")
		if err != nil {
			t.Fatal(err)
		}
		if h != w.health || n != w.restarts {
			t.Errorf("%s: got (%q, %d), want (%q, %d)", id, h, n, w.health, w.restarts)
		}
	}
}

func TestVolumeSizesSkipUnavailableAndMalformedItems(t *testing.T) {
	var items []volume.Volume
	err := json.Unmarshal([]byte(`[
		{"Name":"db","Mountpoint":"/var/lib/docker/volumes/db/_data","UsageData":{"RefCount":1,"Size":4096}},
		{"Name":"remote","Mountpoint":"/mnt/remote","UsageData":{"RefCount":1,"Size":-1}},
		{"Name":"no-usage","Mountpoint":"/var/lib/docker/volumes/x/_data"}
	]`), &items)
	if err != nil {
		t.Fatal(err)
	}
	got := volumeSizesFromItems(items)
	if !reflect.DeepEqual(got, map[string]uint64{"/var/lib/docker/volumes/db/_data": 4096}) {
		t.Fatalf("got %v", got)
	}
}

// Without type=volume every /system/df call also makes dockerd size all
// images, layers, containers and the build cache (coollabsio/coolify#12518).
func TestSystemDfRequestsOnlyVolumeUsage(t *testing.T) {
	d := startFakeDaemon(t, "1.53", map[string]string{
		"/version":         `{"ApiVersion":"1.53"}`,
		"/system/df":       `{"VolumeUsage":{"Items":[{"Name":"db","Mountpoint":"/v/db","UsageData":{"RefCount":1,"Size":7}}]}}`,
		"/containers/json": `[]`,
	})
	c := newClient(t)
	sizes, err := c.VolumeSizes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sizes, map[string]uint64{"/v/db": 7}) {
		t.Fatalf("got %v", sizes)
	}
	if _, err := c.ListContainerSizes(context.Background()); err != nil {
		t.Fatal(err)
	}
	q := d.queriesFor("/system/df")
	if len(q) != 1 || !strings.Contains(q[0], "type=volume") || !strings.Contains(q[0], "verbose=") {
		t.Fatalf("/system/df queries: %v", q)
	}
	if strings.Contains(strings.Join(q, "&"), "type=image") {
		t.Fatalf("asked for more than volumes: %v", q)
	}
	if cq := d.queriesFor("/containers/json"); len(cq) != 1 || strings.Contains(cq[0], "type=") {
		t.Fatalf("/containers/json queries: %v", cq)
	}
}

// Docker 27 (API 1.46) answers /system/df in the legacy shape, so Sentinel must
// not ask it to walk the volumes.
func TestVolumeUsageNeedsApi152(t *testing.T) {
	for v, want := range map[string]bool{
		"1.52": true, "1.56": true, "2.0": true,
		"1.46": false, "1.9": false, "garbage": false, "": false,
	} {
		if got := hasVolumeUsage(v); got != want {
			t.Errorf("%q: got %v, want %v", v, got, want)
		}
	}

	d := startFakeDaemon(t, "1.46", map[string]string{"/version": `{"ApiVersion":"1.46"}`})
	sizes, err := newClient(t).VolumeSizes(context.Background())
	if err != nil || len(sizes) != 0 || sizes == nil {
		t.Fatalf("got %v, %v", sizes, err)
	}
	if q := d.queriesFor("/system/df"); len(q) != 0 {
		t.Fatalf("legacy daemon was asked for /system/df: %v", q)
	}
}

// cgroup v1 reports total_inactive_file; cgroup v2 only inactive_file, and a
// zero total_inactive_file falls through to it.
func TestStatsInactiveFileCgroupFallback(t *testing.T) {
	startFakeDaemon(t, "1.53", map[string]string{
		"/containers/v1/stats": `{"cpu_stats":{"cpu_usage":{"total_usage":200,"percpu_usage":[1,2]},"system_cpu_usage":2000},
			"precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":1000},
			"memory_stats":{"usage":1000,"limit":4000,"stats":{"total_inactive_file":300,"inactive_file":100}},
			"networks":{"eth0":{"rx_bytes":10,"tx_bytes":20},"eth1":{"rx_bytes":1,"tx_bytes":2}}}`,
		"/containers/v2/stats": `{"cpu_stats":{"cpu_usage":{"total_usage":5},"system_cpu_usage":50,"online_cpus":8},
			"memory_stats":{"usage":1000,"limit":4000,"stats":{"total_inactive_file":0,"inactive_file":100}}}`,
		"/containers/empty/stats": ``,
	})
	c := newClient(t)
	ctx := context.Background()

	v1, err := c.Stats(ctx, "v1")
	if err != nil {
		t.Fatal(err)
	}
	want1 := ContainerStats{CPUTotal: 200, PreCPUTotal: 100, SystemUsage: 2000, PreSystemUsage: 1000,
		PercpuUsageLen: 2, MemUsage: 1000, MemLimit: 4000, InactiveFile: 300, NetRx: 11, NetTx: 22}
	if v1 != want1 {
		t.Fatalf("v1: got %+v", v1)
	}
	if !near(CPUPercent(v1), 20) || MemoryUsed(v1) != 700 || !near(MemoryPercent(v1), 17.5) {
		t.Fatalf("v1 calc: %v %v %v", CPUPercent(v1), MemoryUsed(v1), MemoryPercent(v1))
	}

	v2, err := c.Stats(ctx, "v2")
	if err != nil {
		t.Fatal(err)
	}
	want2 := ContainerStats{CPUTotal: 5, SystemUsage: 50, OnlineCPUs: 8, MemUsage: 1000, MemLimit: 4000, InactiveFile: 100}
	if v2 != want2 {
		t.Fatalf("v2: got %+v", v2)
	}

	if _, err := c.Stats(ctx, "empty"); err == nil || err.Error() != "docker returned no stats for empty" {
		t.Fatalf("empty: got %v", err)
	}
}
