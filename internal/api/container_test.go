package api

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/coollabsio/sentinel/internal/store"
)

func ctSample(id string, cpu float64, total, avail, used uint64, usedPct float64, free uint64) store.ContainerSample {
	return store.ContainerSample{
		ContainerID: id, CPUPercent: cpu, MemTotal: total, MemAvailable: avail,
		MemUsed: used, MemUsedPercent: usedPct, MemFree: free,
	}
}

// ctState is container.rs's state(): one "web" sample at 1_700_000_000_000.
func ctState(t *testing.T) *State {
	t.Helper()
	st := memoryStore(t)
	trMust(t, st.InsertContainerBatch(1_700_000_000_000, []store.ContainerSample{
		ctSample("web", 12.5, 1_000, 400, 600, 60.0, 400),
	}))
	return testState(t, st, nil)
}

func TestContainerCpuHistoryReturnsRowsWithoutContainerId(t *testing.T) {
	s, j := getJSON(t, ctState(t), "/api/container/web/cpu/history")
	trStatus(t, s, http.StatusOK)
	row := trAt(j, 0)
	trStr(t, trAt(row, "time"), "1700000000000")
	trStr(t, trAt(row, "percent"), "12.50")
	if trHas(row, "container_id") {
		t.Error("container_id is not part of the response")
	}
}

func TestContainerMemoryHistoryReturnsNumericFields(t *testing.T) {
	s, j := getJSON(t, ctState(t), "/api/container/web/memory/history")
	trStatus(t, s, http.StatusOK)
	row := trAt(j, 0)
	trInt(t, trAt(row, "used"), 600)
	trFloat(t, trAt(row, "usedPercent"), 60.0)
}

func TestDistinctPunctuatedContainerNamesKeepSeparateHistories(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertContainerBatch(1_700_000_000_000, []store.ContainerSample{
		ctSample("postgres-db", 7.0, 1, 1, 1, 1.0, 1),
		ctSample("postgres_db", 9.0, 1, 1, 1, 1.0, 1),
	}))
	state := testState(t, st, nil)
	for _, c := range []struct{ name, expected string }{
		{"postgres-db", "7.00"}, {"postgres_db", "9.00"},
	} {
		s, j := getJSON(t, state, fmt.Sprintf("/api/container/%s/cpu/history", c.name))
		trStatus(t, s, http.StatusOK)
		if n := len(trArr(t, j)); n != 1 {
			t.Errorf("%s: %d rows, want 1", c.name, n)
		}
		trStr(t, trAt(j, 0, "percent"), c.expected, c.name)
	}
}

func TestUnknownContainerReturnsEmptyArray(t *testing.T) {
	s, j := getJSON(t, ctState(t), "/api/container/nosuch/cpu/history")
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `[]`)
}

func TestContainerHistoryRejectsBadDates(t *testing.T) {
	s, _ := getJSON(t, ctState(t), "/api/container/web/cpu/history?from=bogus")
	trStatus(t, s, http.StatusBadRequest)
}

// The container endpoints default from to 1970-01-01T00:00:01Z (1000ms), the
// host endpoints to :00Z. A row at 500ms is excluded, one at 1000ms included.
func TestContainerHistoryDefaultFromIsOneSecondNotZero(t *testing.T) {
	st := memoryStore(t)
	for _, r := range []struct {
		time int64
		id   string
	}{{500, "before"}, {1_000, "atboundary"}} {
		trMust(t, st.InsertContainerBatch(r.time, []store.ContainerSample{
			ctSample(r.id, 1.0, 1, 1, 1, 1.0, 1),
		}))
	}
	state := testState(t, st, nil)

	_, before := getJSON(t, state, "/api/container/before/cpu/history")
	if n := len(trArr(t, before)); n != 0 {
		t.Errorf("a row at 500ms must be excluded by the :01Z default (1000ms), got %d rows", n)
	}
	_, at := getJSON(t, state, "/api/container/atboundary/cpu/history")
	if n := len(trArr(t, at)); n != 1 {
		t.Errorf("a row at exactly 1000ms must be included (inclusive lower bound), got %d rows", n)
	}
}

func TestStatsRouteIsAbsentUnlessDebug(t *testing.T) {
	s, _ := getJSON(t, ctState(t), "/api/stats")
	trStatus(t, s, http.StatusNotFound)
}

func TestStatsRouteReportsRowCountsAndLiveMemoryWhenDebug(t *testing.T) {
	st := memoryStore(t)
	trMust(t, st.InsertCPU(1_000, 1.0))
	trMust(t, st.InsertCPU(2_000, 2.0))
	state := testState(t, st, nil)
	state.Config.Debug = true

	s, j := getJSON(t, state, "/api/stats")
	trStatus(t, s, http.StatusOK)
	trInt(t, trAt(j, "row_count"), 2, "the two inserted cpu_usage rows must be counted")
	if _, isStr := trAt(j, "storage_usage_kb").(string); !isStr {
		t.Errorf("storage_usage_kb is not a string: %v", trAt(j, "storage_usage_kb"))
	}
	if _, isStr := trAt(j, "storage_usage_mb").(string); !isStr {
		t.Errorf("storage_usage_mb is not a string: %v", trAt(j, "storage_usage_mb"))
	}
	if trUint(t, trAt(j, "memory_usage", "total")) == 0 {
		t.Error("memory_usage.total must come from the live sampler")
	}
	trF64(t, trAt(j, "memory_usage", "usedPercent"))
	var cpuTable any
	for _, tbl := range trArr(t, trAt(j, "table_sizes")) {
		if trAt(tbl, "table_name") == "cpu_usage" {
			cpuTable = tbl
		}
	}
	if cpuTable == nil {
		t.Fatal("cpu_usage must appear in table_sizes")
	}
	trInt(t, trAt(cpuTable, "row_count"), 2)
}
