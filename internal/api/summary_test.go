package api

import (
	"net/http"
	"testing"

	"github.com/coollabsio/sentinel/internal/store"
)

func smMemRow(time int64, used uint64) store.MemRow {
	return store.MemRow{Time: time, Total: 100, Available: 100 - used, Used: used, UsedPercent: float64(used), Free: 100 - used}
}

func smDisk(mount string, used uint64) store.DiskSample {
	return store.DiskSample{Mount: mount, Total: 100, Used: used, Available: 100 - used, UsedPercent: float64(used)}
}

func smContainer(id string, cpu float64, memUsed uint64) store.ContainerSample {
	return store.ContainerSample{
		ContainerID: id, CPUPercent: cpu, MemTotal: 100, MemAvailable: 100 - memUsed,
		MemUsed: memUsed, MemUsedPercent: float64(memUsed), MemFree: 100 - memUsed,
	}
}

func smContainerDisk(id string, writable uint64) store.ContainerDiskSample {
	return store.ContainerDiskSample{ContainerID: id, WritableLayer: writable, VolumesTotal: writable * 2}
}

func smIsNull(t *testing.T, v any, what string) {
	t.Helper()
	if v != nil {
		t.Errorf("%s = %v, want null", what, v)
	}
}

// /api/summary returns the latest row of each host series in the shapes the
// standalone current endpoints use, nested under cpu / memory / disk.
func TestSummaryReturnsTheLatestOfEachSeries(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertCPU(1000, 10.0))
	trMust(t, st.InsertCPU(2000, 42.5))
	trMust(t, st.InsertMemory(smMemRow(1000, 20)))
	trMust(t, st.InsertMemory(smMemRow(3000, 55)))
	// Two mounts share the newest cycle timestamp; an older cycle must not leak.
	trMust(t, st.InsertDiskBatch(500, []store.DiskSample{smDisk("/", 5)}))
	trMust(t, st.InsertDiskBatch(4000, []store.DiskSample{smDisk("/", 30), smDisk("/data", 70)}))

	s, j := getJSON(t, testState(t, st, nil), "/api/summary")
	trStatus(t, s, http.StatusOK)

	trStr(t, trAt(j, "cpu", "time"), "2000")
	trFloat(t, trAt(j, "cpu", "percent"), 42.5)

	trStr(t, trAt(j, "memory", "time"), "3000")
	trInt(t, trAt(j, "memory", "used"), 55)
	trFloat(t, trAt(j, "memory", "usedPercent"), 55.0)

	disks := trArr(t, trAt(j, "disk"))
	if len(disks) != 2 {
		t.Fatalf("%d disks, want 2: only the newest cycle's mounts", len(disks))
	}
	trStr(t, trAt(disks[0], "mount"), "/")
	trStr(t, trAt(disks[0], "time"), "4000")
	trStr(t, trAt(disks[1], "mount"), "/data")
	trInt(t, trAt(disks[1], "used"), 70)
}

func TestSummaryNullsEmptySeries(t *testing.T) {
	s, j := getJSON(t, testState(t, memoryStore(t), nil), "/api/summary")
	trStatus(t, s, http.StatusOK)
	for _, k := range []string{"cpu", "memory", "disk"} {
		if !trHas(j, k) {
			t.Errorf("%s key missing", k)
		}
		smIsNull(t, trAt(j, k), k)
	}
}

func TestContainersCurrentReturnsLatestPerContainer(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertContainerBatch(1000, []store.ContainerSample{smContainer("alpha", 5.0, 10), smContainer("beta", 1.0, 2)}))
	trMust(t, st.InsertContainerBatch(2000, []store.ContainerSample{smContainer("alpha", 88.0, 40), smContainer("beta", 3.0, 6)}))
	trMust(t, st.InsertContainerDiskBatch(3000, []store.ContainerDiskSample{smContainerDisk("alpha", 12)}))

	s, j := getJSON(t, testState(t, st, nil), "/api/containers/current")
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 2 {
		t.Fatalf("%d rows, want 2: one row per container, sorted by id", len(rows))
	}

	alpha := rows[0]
	trStr(t, trAt(alpha, "id"), "alpha")
	trStr(t, trAt(alpha, "cpu", "time"), "2000")
	trStr(t, trAt(alpha, "cpu", "percent"), "88.00")
	trStr(t, trAt(alpha, "memory", "time"), "2000")
	trInt(t, trAt(alpha, "memory", "used"), 40)
	trStr(t, trAt(alpha, "disk", "time"), "3000")
	trInt(t, trAt(alpha, "disk", "writableLayer"), 12)
	trInt(t, trAt(alpha, "disk", "volumesTotal"), 24)
	trStr(t, trAt(alpha, "time"), "3000")

	beta := rows[1]
	trStr(t, trAt(beta, "id"), "beta")
	trStr(t, trAt(beta, "cpu", "percent"), "3.00")
	smIsNull(t, trAt(beta, "disk"), "beta.disk")
	trStr(t, trAt(beta, "time"), "2000")
}

func TestContainersCurrentIncludesDiskOnlyContainer(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertContainerDiskBatch(1500, []store.ContainerDiskSample{smContainerDisk("lonely", 7)}))

	s, j := getJSON(t, testState(t, st, nil), "/api/containers/current")
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 1 {
		t.Fatalf("%d rows, want 1", len(rows))
	}
	trStr(t, trAt(rows[0], "id"), "lonely")
	smIsNull(t, trAt(rows[0], "cpu"), "cpu")
	smIsNull(t, trAt(rows[0], "memory"), "memory")
	trInt(t, trAt(rows[0], "disk", "writableLayer"), 7)
	trStr(t, trAt(rows[0], "time"), "1500")
}

func TestContainersCurrentEmptyDbIsEmptyArray(t *testing.T) {
	s, j := getJSON(t, testState(t, memoryStore(t), nil), "/api/containers/current")
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `[]`)
}

func TestBulkEndpointsRequireAuth(t *testing.T) {
	for _, uri := range []string{
		"/api/summary",
		"/api/containers/current",
		"/api/network/current",
		"/api/network/history",
		"/api/load/current",
		"/api/load/history",
	} {
		rec := do(Router(testState(t, memoryStore(t), nil)), http.MethodGet, uri, nil)
		trStatus(t, rec.Code, http.StatusUnauthorized, uri)
	}
}

func TestSummaryIncludesNetworkLoadAndHost(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertNetwork(1000, 100.0, 50.0))
	trMust(t, st.InsertNetwork(2000, 123.5, 67.25))
	trMust(t, st.InsertLoad(2000, 0.75, 1.5, 2.25))
	trMust(t, st.UpsertHostStatus(store.HostStatusRow{
		UptimeSeconds: 86_400, SwapTotal: 2_000_000_000, SwapUsed: 500_000_000,
		SwapFree: 1_500_000_000, SwapUsedPercent: 25.0, Time: 2000,
	}))

	s, j := getJSON(t, testState(t, st, nil), "/api/summary")
	trStatus(t, s, http.StatusOK)
	trStr(t, trAt(j, "network", "time"), "2000")
	trFloat(t, trAt(j, "network", "rxBytesPerSec"), 123.5)
	trFloat(t, trAt(j, "network", "txBytesPerSec"), 67.25)
	trFloat(t, trAt(j, "load", "load1"), 0.75)
	trFloat(t, trAt(j, "load", "load15"), 2.25)
	trInt(t, trAt(j, "host", "uptimeSeconds"), 86_400)
	trFloat(t, trAt(j, "host", "swapUsedPercent"), 25.0)
	trInt(t, trAt(j, "host", "swapUsed"), 500_000_000)
}

func TestSummaryNullsNewSeriesWhenEmpty(t *testing.T) {
	s, j := getJSON(t, testState(t, memoryStore(t), nil), "/api/summary")
	trStatus(t, s, http.StatusOK)
	for _, k := range []string{"network", "load", "host"} {
		if !trHas(j, k) {
			t.Errorf("%s key missing", k)
		}
		smIsNull(t, trAt(j, k), k)
	}
}

func TestContainersCurrentIncludesNetworkAndStatus(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertContainerBatch(2000, []store.ContainerSample{smContainer("alpha", 5.0, 10)}))
	trMust(t, st.InsertContainerNetworkBatch(1000, []store.ContainerNetworkSample{
		{ContainerID: "alpha", RxBytesPerSec: 10.0, TxBytesPerSec: 20.0},
	}))
	trMust(t, st.InsertContainerNetworkBatch(3000, []store.ContainerNetworkSample{
		{ContainerID: "alpha", RxBytesPerSec: 111.0, TxBytesPerSec: 222.0},
	}))
	trMust(t, st.UpsertContainerStatusBatch(2000, []store.ContainerStatusSample{
		{ContainerID: "alpha", State: "running", HealthStatus: "healthy", RestartCount: 3},
		// status-only container (never produced a metric sample).
		{ContainerID: "ghost", State: "exited", HealthStatus: "", RestartCount: 0},
	}))

	s, j := getJSON(t, testState(t, st, nil), "/api/containers/current")
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 2 {
		t.Fatalf("%d rows, want 2: alpha + ghost", len(rows))
	}

	alpha := rows[0]
	trStr(t, trAt(alpha, "id"), "alpha")
	trStr(t, trAt(alpha, "network", "time"), "3000", "latest rate wins")
	trFloat(t, trAt(alpha, "network", "rxBytesPerSec"), 111.0)
	trStr(t, trAt(alpha, "status", "state"), "running")
	trStr(t, trAt(alpha, "status", "health"), "healthy")
	trInt(t, trAt(alpha, "status", "restartCount"), 3)
	// Top-level time is the newest metric sample (network 3000), not status.
	trStr(t, trAt(alpha, "time"), "3000")

	ghost := rows[1]
	trStr(t, trAt(ghost, "id"), "ghost")
	smIsNull(t, trAt(ghost, "cpu"), "ghost.cpu")
	smIsNull(t, trAt(ghost, "network"), "ghost.network")
	trStr(t, trAt(ghost, "status", "state"), "exited")
	trStr(t, trAt(ghost, "time"), "0")
}

func TestNetworkAndLoadEndpoints(t *testing.T) {
	rec := do(Router(testState(t, memoryStore(t), nil)), http.MethodGet, "/api/network/current", bearer(testToken))
	trStatus(t, rec.Code, http.StatusOK)
	if body := rec.Body.String(); body != "null" {
		t.Errorf("empty network body %q, want null", body)
	}

	st := memoryStore(t)
	trMust(t, st.InsertNetwork(1000, 10.0, 20.0))
	trMust(t, st.InsertNetwork(2000, 30.0, 40.0))
	trMust(t, st.InsertLoad(1000, 0.1, 0.2, 0.3))
	trMust(t, st.InsertLoad(2000, 0.4, 0.5, 0.6))
	state := testState(t, st, nil)

	s, j := getJSON(t, state, "/api/network/current")
	trStatus(t, s, http.StatusOK)
	trFloat(t, trAt(j, "rxBytesPerSec"), 30.0)
	trFloat(t, trAt(j, "txBytesPerSec"), 40.0)

	s, j = getJSON(t, state, "/api/network/history")
	trStatus(t, s, http.StatusOK)
	rows := trArr(t, j)
	if len(rows) != 2 {
		t.Fatalf("%d network rows, want 2", len(rows))
	}
	trStr(t, trAt(rows[0], "time"), "1000")
	trFloat(t, trAt(rows[1], "rxBytesPerSec"), 30.0)

	s, j = getJSON(t, state, "/api/load/current")
	trStatus(t, s, http.StatusOK)
	trFloat(t, trAt(j, "load1"), 0.4)

	s, j = getJSON(t, state, "/api/load/history")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 2 {
		t.Errorf("%d load rows, want 2", n)
	}
}
