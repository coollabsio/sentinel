package store

import (
	"os"
	"reflect"
	"testing"
)

const day = int64(86_400_000)

func cpuTimes(t *testing.T, rows []CPURow, base int64) []int64 {
	t.Helper()
	out := []int64{}
	for _, r := range rows {
		out = append(out, r.Time-base)
	}
	return out
}

func TestDeletesRowsOlderThanRetention(t *testing.T) {
	s := memStore(t)
	now := 100 * day
	for d := int64(0); d < 20; d++ {
		ok(t, s.InsertCPU(now-d*day, float64(d)))
	}
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 20 {
		t.Fatalf("before: %d", n)
	}
	must(s.Cleanup(7, now))
	after := must(s.CPUHistory(0, maxI64, 0))
	if len(after) != 10 {
		t.Fatalf("after cleanup the top 10 stay: %d", len(after))
	}
	for _, r := range after {
		if r.Time < now-10*day {
			t.Fatalf("row %d outside the top 10", r.Time)
		}
	}
}

func TestAlwaysPreservesTheTenMostRecentRows(t *testing.T) {
	s := memStore(t)
	now := 100 * day
	for i := int64(0); i < 10; i++ {
		ok(t, s.InsertCPU(1_000+i, float64(i)))
	}
	must(s.Cleanup(7, now))
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 10 {
		t.Fatalf("%d", n)
	}
}

func TestCleanupCoversEveryTable(t *testing.T) {
	s := memStore(t)
	now := 100 * day
	old := now - 30*day
	for i := int64(0); i < 15; i++ {
		ok(t, s.InsertCPU(old+i, 1))
		ok(t, s.InsertMemory(MemRow{Time: old + i, Total: 1, Available: 1, Used: 1, UsedPercent: 1, Free: 1}))
		ok(t, s.InsertContainerBatch(old+i, []ContainerSample{{ContainerID: "web", CPUPercent: 1, MemTotal: 1, MemAvailable: 1, MemUsed: 1, MemUsedPercent: 1, MemFree: 1}}))
	}
	must(s.Cleanup(7, now))
	for name, n := range map[string]int{
		"cpu":              len(must(s.CPUHistory(0, maxI64, 0))),
		"memory":           len(must(s.MemoryHistory(0, maxI64, 0))),
		"container cpu":    len(must(s.ContainerCPUHistory("web", 0, maxI64, 0))),
		"container memory": len(must(s.ContainerMemoryHistory("web", 0, maxI64, 0))),
	} {
		if n != 10 {
			t.Errorf("%s: %d rows", name, n)
		}
	}
}

func TestDownsampleCollapsesOldSamplesIntoOneMinuteAverages(t *testing.T) {
	s := memStore(t)
	now := 10 * day
	old := now - 2*day
	bucket := old - old%BucketMs
	for i := int64(0); i < 12; i++ {
		ok(t, s.InsertCPU(bucket+i*5_000, 10+float64(i)))
	}
	// The raw rows rolled up, not the one bucket row written.
	if n := must(s.Downsample(now)); n != 12 {
		t.Fatalf("collapsed %d", n)
	}
	rows := must(s.CPUHistory(bucket, bucket+BucketMs-1, 0))
	if len(rows) != 1 || rows[0].Time != bucket {
		t.Fatalf("%+v", rows)
	}
	expected := 0.0
	for v := 10; v < 22; v++ {
		expected += float64(v)
	}
	expected /= 12
	if !approx(rows[0].Percent, expected, 1e-9) {
		t.Fatalf("mean %v, want %v", rows[0].Percent, expected)
	}
}

func TestDownsampleRoundsPercentagesToTwoDecimals(t *testing.T) {
	s := memStore(t)
	now := 10 * day
	bucket := now - 2*day
	bucket -= bucket % BucketMs
	for i, v := range []float64{10.01, 10.02, 10.02} {
		ok(t, s.InsertCPU(bucket+int64(i)*5_000, v))
	}
	must(s.Downsample(now))
	rows := must(s.CPUHistory(bucket, bucket, 0))
	if rows[0].Percent != 10.02 {
		t.Fatalf("%v", rows[0].Percent)
	}
}

// The REAL rate and load columns keep their fractions through downsampling.
func TestDownsamplePreservesRealNetworkAndLoadDecimals(t *testing.T) {
	s := memStore(t)
	now := 10 * day
	bucket := now - 2*day
	bucket -= bucket % BucketMs
	for i := int64(0); i < 3; i++ {
		tm := bucket + i*5_000
		ok(t, s.InsertNetwork(tm, 12.5, 6.25))
		ok(t, s.InsertLoad(tm, 0.75, 1.5, 2.25))
	}
	must(s.Downsample(now))

	net := must(s.NetworkHistory(bucket, bucket, 0))
	if len(net) != 1 || net[0].RxBytesPerSec != 12.5 || net[0].TxBytesPerSec != 6.25 {
		t.Fatalf("%+v", net)
	}
	load := must(s.LoadHistory(bucket, bucket, 0))
	if load[0].Load1 != 0.75 || load[0].Load5 != 1.5 || load[0].Load15 != 2.25 {
		t.Fatalf("%+v", load)
	}
}

func TestCleanupCoversNewSeriesAndContainerStatus(t *testing.T) {
	s := memStore(t)
	now := 100 * day
	old := now - 30*day
	for i := int64(0); i < 20; i++ {
		tm := old + i
		ok(t, s.InsertNetwork(tm, 1, 1))
		ok(t, s.InsertLoad(tm, 1, 1, 1))
		ok(t, s.InsertContainerNetworkBatch(tm, []ContainerNetworkSample{{ContainerID: "c", RxBytesPerSec: 1, TxBytesPerSec: 1}}))
	}
	ok(t, s.UpsertContainerStatusBatch(old, []ContainerStatusSample{{ContainerID: "gone", State: "exited"}}))

	must(s.Cleanup(7, now))

	if n := len(must(s.NetworkHistory(0, maxI64, 0))); n != 10 {
		t.Fatalf("network %d", n)
	}
	if n := len(must(s.LoadHistory(0, maxI64, 0))); n != 10 {
		t.Fatalf("load %d", n)
	}
	if n := len(must(s.ContainerNetworkHistory("c", 0, maxI64, 0))); n != 10 {
		t.Fatalf("container network %d", n)
	}
	for _, m := range must(s.LatestContainerMetrics()) {
		if m.ContainerID == "gone" {
			t.Fatal("stale container_status row should be cleaned up")
		}
	}
}

func TestSecondDownsampleOnlyProcessesNewlyAgedRows(t *testing.T) {
	s := memStore(t)
	firstNow := 10 * day
	firstBucket := firstNow - 2*day
	firstBucket -= firstBucket % BucketMs
	for i := int64(0); i < 12; i++ {
		ok(t, s.InsertCPU(firstBucket+i*5_000, 10))
	}
	if n := must(s.Downsample(firstNow)); n != 12 {
		t.Fatalf("first %d", n)
	}
	if n := must(s.Downsample(firstNow + day)); n != 0 {
		t.Fatalf("second %d", n)
	}
}

// A cutoff in the middle of a bucket must not split that bucket across two
// passes.
func TestDownsamplePreservesABucketThatStraddlesTheCutoff(t *testing.T) {
	s := memStore(t)
	bucket := 100 * BucketMs
	ok(t, s.InsertCPU(bucket+10_000, 10))
	ok(t, s.InsertCPU(bucket+40_000, 20))

	must(s.Downsample(bucket + 30_000 + DownsampleAfterMs))
	must(s.Downsample(bucket + BucketMs + DownsampleAfterMs))

	rows := must(s.CPUHistory(bucket, bucket, 0))
	if len(rows) != 1 || rows[0].Percent != 15 {
		t.Fatalf("both halves must be averaged, not overwritten: %+v", rows)
	}
}

func TestDownsampleLeavesRecentSamplesAtFullResolution(t *testing.T) {
	s := memStore(t)
	now := 10 * day
	recent := now - 3_600_000
	for i := int64(0); i < 12; i++ {
		ok(t, s.InsertCPU(recent+i*5_000, 1))
	}
	must(s.Downsample(now))
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 12 {
		t.Fatalf("%d", n)
	}
}

func TestDownsampleIsIdempotent(t *testing.T) {
	s := memStore(t)
	now := 10 * day
	old := now - 2*day
	bucket := old - old%BucketMs
	for i := int64(0); i < 12; i++ {
		ok(t, s.InsertCPU(bucket+i*5_000, 5))
	}
	must(s.Downsample(now))
	first := must(s.CPUHistory(0, maxI64, 0))
	must(s.Downsample(now))
	if second := must(s.CPUHistory(0, maxI64, 0)); !reflect.DeepEqual(first, second) {
		t.Fatalf("%+v != %+v", first, second)
	}
}

func TestDownsampleKeepsContainerSeriesSeparate(t *testing.T) {
	s := memStore(t)
	now := 10 * day
	old := now - 2*day
	bucket := old - old%BucketMs
	for i := int64(0); i < 6; i++ {
		ok(t, s.InsertContainerBatch(bucket+i*5_000, []ContainerSample{
			{ContainerID: "web", CPUPercent: 10, MemTotal: 1, MemAvailable: 1, MemUsed: 1, MemUsedPercent: 1, MemFree: 1},
			{ContainerID: "db", CPUPercent: 20, MemTotal: 1, MemAvailable: 1, MemUsed: 1, MemUsedPercent: 1, MemFree: 1},
		}))
	}
	must(s.Downsample(now))
	web := must(s.ContainerCPUHistory("web", 0, maxI64, 0))
	db := must(s.ContainerCPUHistory("db", 0, maxI64, 0))
	if len(web) != 1 || len(db) != 1 || !approx(web[0].Percent, 10, 1e-9) || !approx(db[0].Percent, 20, 1e-9) {
		t.Fatalf("web %+v db %+v", web, db)
	}
}

// The cleanup guard keeps the 10 newest times of the whole table, also when
// they are spread over containers with different histories.
func TestCleanupKeepsTheTenNewestTimesAcrossContainers(t *testing.T) {
	s := memStore(t)
	now := 100 * day
	old := now - 30*day
	sample := func(id string) []ContainerSample {
		return []ContainerSample{{ContainerID: id, CPUPercent: 1, MemTotal: 1, MemAvailable: 1, MemUsed: 1, MemUsedPercent: 1, MemFree: 1}}
	}
	for i := int64(0); i < 5; i++ {
		ok(t, s.InsertContainerBatch(old+i, sample("web")))
	}
	for i := int64(3); i < 12; i++ {
		ok(t, s.InsertContainerBatch(old+i, sample("db")))
	}
	must(s.Cleanup(7, now))
	// Distinct times are old+0..=old+11, so old+2..=old+11 are kept.
	if got := cpuTimes(t, must(s.ContainerCPUHistory("web", 0, maxI64, 0)), old); !reflect.DeepEqual(got, []int64{2, 3, 4}) {
		t.Fatalf("web %v", got)
	}
	if got := cpuTimes(t, must(s.ContainerCPUHistory("db", 0, maxI64, 0)), old); !reflect.DeepEqual(got, []int64{3, 4, 5, 6, 7, 8, 9, 10, 11}) {
		t.Fatalf("db %v", got)
	}
}

func TestReleaseFreePagesShrinksTheFileAfterCleanup(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	s := must(Open(path))
	defer s.Close()
	now := 100 * day
	for i := int64(0); i < 20_000; i++ {
		ok(t, s.InsertCPU(now-30*day+i, 1))
	}
	rawExec(t, path, "PRAGMA wal_checkpoint(TRUNCATE)")
	full := must(os.Stat(path)).Size()

	must(s.Cleanup(7, now))
	if n := must(s.ReleaseFreePages()); n == 0 {
		t.Fatal("no pages released")
	}
	if size := must(os.Stat(path)).Size(); size >= full/2 {
		t.Fatalf("size %d, before %d", size, full)
	}
}
