package store

import (
	"os"
	"reflect"
	"testing"
)

func mem(time int64) MemRow {
	return MemRow{Time: time, Total: 16_000_000_000, Available: 8_000_000_000, Used: 7_000_000_000, UsedPercent: 43.75, Free: 1_000_000_000}
}

func TestRoundTripsCpu(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertCPU(1_000, 12.34))
	ok(t, s.InsertCPU(2_000, 56.78))
	rows := must(s.CPUHistory(0, maxI64, 0))
	if len(rows) != 2 || rows[0].Time != 1_000 || rows[0].Percent != 12.34 {
		t.Fatalf("%+v", rows)
	}
}

func TestCpuHistoryIsOrderedAscendingAndRangeFiltered(t *testing.T) {
	s := memStore(t)
	for _, tm := range []int64{3_000, 1_000, 2_000} {
		ok(t, s.InsertCPU(tm, 1))
	}
	rows := must(s.CPUHistory(1_500, 3_000, 0))
	var times []int64
	for _, r := range rows {
		times = append(times, r.Time)
	}
	if !reflect.DeepEqual(times, []int64{2_000, 3_000}) {
		t.Fatalf("%v", times)
	}
}

func TestCpuInsertIsUpsertOnTime(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertCPU(1_000, 1))
	ok(t, s.InsertCPU(1_000, 9))
	rows := must(s.CPUHistory(0, maxI64, 0))
	if len(rows) != 1 || rows[0].Percent != 9 {
		t.Fatalf("%+v", rows)
	}
}

func TestRoundTripsMemory(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertMemory(mem(1_000)))
	rows := must(s.MemoryHistory(0, maxI64, 0))
	if len(rows) != 1 || rows[0].Total != 16_000_000_000 || rows[0].UsedPercent != 43.75 {
		t.Fatalf("%+v", rows)
	}
}

func TestContainerBatchWritesCpuAndMemory(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertContainerBatch(5_000, []ContainerSample{
		{ContainerID: "web", CPUPercent: 10, MemTotal: 100, MemAvailable: 40, MemUsed: 60, MemUsedPercent: 60, MemFree: 40},
		{ContainerID: "db", CPUPercent: 20, MemTotal: 200, MemAvailable: 100, MemUsed: 100, MemUsedPercent: 50, MemFree: 100},
	}))
	web := must(s.ContainerCPUHistory("web", 0, maxI64, 0))
	if len(web) != 1 || web[0].Percent != 10 {
		t.Fatalf("%+v", web)
	}
	db := must(s.ContainerMemoryHistory("db", 0, maxI64, 0))
	if len(db) != 1 || db[0].Used != 100 {
		t.Fatalf("%+v", db)
	}
	if r := must(s.ContainerCPUHistory("nope", 0, maxI64, 0)); len(r) != 0 {
		t.Fatalf("container scoping leaked: %+v", r)
	}
}

func TestEmptyBatchIsANoop(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertContainerBatch(1_000, nil))
	if r := must(s.ContainerCPUHistory("x", 0, maxI64, 0)); len(r) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestOpeningTwiceIsIdempotent(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	s := must(Open(path))
	ok(t, s.InsertCPU(1_000, 1))
	ok(t, s.Close())
	s = must(Open(path))
	defer s.Close()
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 1 {
		t.Fatalf("rows: %d", n)
	}
}

// A path with no directory component must not trip the parent directory
// handling.
func TestOpensABareFilenameWithNoDirectoryComponent(t *testing.T) {
	t.Chdir(t.TempDir())
	s, err := Open("sentinel-test-bare.sqlite")
	if err != nil {
		t.Fatalf("Open must accept a bare filename: %v", err)
	}
	s.Close()
	if _, err := os.Stat("sentinel-test-bare.sqlite"); err != nil {
		t.Fatal(err)
	}
}

// A container that Docker no longer lists loses its status row; listed
// containers keep theirs.
func TestPruneContainerStatusDropsUnlistedContainers(t *testing.T) {
	s := memStore(t)
	status := func(id string) ContainerStatusSample {
		return ContainerStatusSample{ContainerID: id, State: "running", HealthStatus: "healthy"}
	}
	ok(t, s.UpsertContainerStatusBatch(1000, []ContainerStatusSample{status("keep"), status("gone")}))

	if n := must(s.PruneContainerStatus([]string{"keep"})); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	got := must(s.LatestContainerMetrics())
	if len(got) != 1 || got[0].ContainerID != "keep" || got[0].Status == nil {
		t.Fatalf("%+v", got)
	}
	if n := must(s.PruneContainerStatus(nil)); n != 1 {
		t.Fatalf("empty listing pruned %d", n)
	}
	if got := must(s.LatestContainerMetrics()); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestHistoryAveragesPerEpochAlignedBucket(t *testing.T) {
	s := memStore(t)
	for _, p := range []CPURow{{1_000, 10}, {1_500, 20}, {2_100, 30}} {
		ok(t, s.InsertCPU(p.Time, p.Percent))
	}
	rows := must(s.CPUHistory(0, maxI64, 1_000))
	if !reflect.DeepEqual(rows, []CPURow{{1_000, 15}, {2_000, 30}}) {
		t.Fatalf("%+v", rows)
	}

	// Byte columns stay integers after averaging, rounded like downsampling.
	ok(t, s.InsertMemory(mem(1_000)))
	m := mem(1_999)
	m.Used = 8_000_000_001
	ok(t, s.InsertMemory(m))
	mrows := must(s.MemoryHistory(0, maxI64, 1_000))
	if len(mrows) != 1 || mrows[0].Time != 1_000 || mrows[0].Used != 7_500_000_001 {
		t.Fatalf("%+v", mrows)
	}
}

func TestContainerHistoryBucketsStayScopedToOneContainer(t *testing.T) {
	s := memStore(t)
	sample := func(id string, cpu float64) ContainerSample {
		return ContainerSample{ContainerID: id, CPUPercent: cpu, MemTotal: 100, MemAvailable: 40, MemUsed: 60, MemUsedPercent: 60, MemFree: 40}
	}
	ok(t, s.InsertContainerBatch(5_000, []ContainerSample{sample("web", 10), sample("db", 90)}))
	ok(t, s.InsertContainerBatch(5_500, []ContainerSample{sample("web", 30), sample("db", 90)}))
	web := must(s.ContainerCPUHistory("web", 0, maxI64, 1_000))
	if len(web) != 1 || web[0].Time != 5_000 || web[0].Percent != 20 {
		t.Fatalf("%+v", web)
	}
}
