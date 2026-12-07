package store

import (
	"math"
	"reflect"
	"testing"
)

func disk(mount string, usedPercent float64) DiskSample {
	return DiskSample{Mount: mount, Total: 100, Used: 60, Available: 40, UsedPercent: usedPercent}
}

func TestRoundTripsDiskAndReportsLatestPerMount(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertDiskBatch(1_000, []DiskSample{disk("/", 10), disk("/data", 20)}))
	ok(t, s.InsertDiskBatch(2_000, []DiskSample{disk("/", 30), disk("/data", 40)}))

	hist := must(s.DiskHistory(0, maxI64, 0, nil))
	if len(hist) != 4 || hist[0].Time != 1_000 || hist[0].Mount != "/" {
		t.Fatalf("history: %+v", hist)
	}

	latest := must(s.DiskLatest())
	if len(latest) != 2 {
		t.Fatalf("latest: %+v", latest)
	}
	var root *DiskRow
	for i := range latest {
		if latest[i].Time != 2_000 {
			t.Fatalf("latest: %+v", latest)
		}
		if latest[i].Mount == "/" {
			root = &latest[i]
		}
	}
	if root == nil || math.Abs(root.UsedPercent-30) >= 1e-15 || root.Total != 100 || root.Used != 60 || root.Available != 40 {
		t.Fatalf("root: %+v", root)
	}
}

func TestDiskInsertIsUpsertOnTimeAndMount(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertDiskBatch(1_000, []DiskSample{disk("/", 10)}))
	ok(t, s.InsertDiskBatch(1_000, []DiskSample{disk("/", 99)}))
	rows := must(s.DiskHistory(0, maxI64, 0, nil))
	if len(rows) != 1 || rows[0].UsedPercent != 99 {
		t.Fatalf("%+v", rows)
	}
}

func TestRoundTripsContainerDiskAndScopesById(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertContainerDiskBatch(1_000, []ContainerDiskSample{
		{ContainerID: "web", WritableLayer: 1_000, VolumesTotal: 5_000},
		{ContainerID: "db", WritableLayer: 2_000, VolumesTotal: 9_000},
	}))
	ok(t, s.InsertContainerDiskBatch(2_000, []ContainerDiskSample{
		{ContainerID: "web", WritableLayer: 1_500, VolumesTotal: 6_000},
	}))

	web := must(s.ContainerDiskHistory("web", 0, maxI64, 0))
	if len(web) != 2 || web[0].WritableLayer != 1_000 || web[1].VolumesTotal != 6_000 {
		t.Fatalf("%+v", web)
	}
	latestWeb := must(s.ContainerDiskLatestOne("web"))
	if latestWeb == nil || latestWeb.Time != 2_000 || latestWeb.WritableLayer != 1_500 {
		t.Fatalf("%+v", latestWeb)
	}
	latest := must(s.ContainerDiskLatest())
	if len(latest) != 1 || latest[0].ContainerID != "web" {
		t.Fatalf("%+v", latest)
	}
	if r := must(s.ContainerDiskLatestOne("nope")); r != nil {
		t.Fatalf("%+v", r)
	}
	if r := must(s.ContainerDiskHistory("nope", 0, maxI64, 0)); len(r) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestEmptyDiskBatchesAreNoops(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertDiskBatch(1_000, nil))
	ok(t, s.InsertContainerDiskBatch(1_000, nil))
	if len(must(s.DiskLatest())) != 0 || len(must(s.ContainerDiskLatest())) != 0 {
		t.Fatal("expected no rows")
	}
}

func TestDownsamplingCollapsesAgedStorageRowsPerEntity(t *testing.T) {
	s := memStore(t)
	now := int64(100 * 24 * 60 * 60 * 1_000)
	agedA := now - 40*24*60*60*1_000
	agedB := agedA + 1_000

	ok(t, s.InsertDiskBatch(agedA, []DiskSample{disk("/", 10)}))
	ok(t, s.InsertDiskBatch(agedB, []DiskSample{disk("/", 20)}))
	ok(t, s.InsertContainerDiskBatch(agedA, []ContainerDiskSample{{ContainerID: "web", WritableLayer: 100, VolumesTotal: 1_000}}))
	ok(t, s.InsertContainerDiskBatch(agedB, []ContainerDiskSample{{ContainerID: "web", WritableLayer: 300, VolumesTotal: 3_000}}))

	must(s.Downsample(now))

	disks := must(s.DiskHistory(0, maxI64, 0, nil))
	if len(disks) != 1 || !approx(disks[0].UsedPercent, 15, 0.01) {
		t.Fatalf("two aged disk rows collapse to one averaged bucket: %+v", disks)
	}
	cds := must(s.ContainerDiskHistory("web", 0, maxI64, 0))
	if len(cds) != 1 || cds[0].WritableLayer != 200 || cds[0].VolumesTotal != 2_000 {
		t.Fatalf("container rows collapse to one integer average: %+v", cds)
	}
}

func TestDiskHistoryBucketsKeepOneRowPerMount(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertDiskBatch(1_000, []DiskSample{disk("/", 10), disk("/data", 20)}))
	ok(t, s.InsertDiskBatch(1_500, []DiskSample{disk("/", 30), disk("/data", 40)}))
	rows := must(s.DiskHistory(0, maxI64, 1_000, nil))
	type got struct {
		time  int64
		mount string
		pct   float64
		used  uint64
	}
	var g []got
	for _, r := range rows {
		g = append(g, got{r.Time, r.Mount, r.UsedPercent, r.Used})
	}
	want := []got{{1_000, "/", 20, 60}, {1_000, "/data", 30, 60}}
	if !reflect.DeepEqual(g, want) {
		t.Fatalf("got %+v want %+v", g, want)
	}
}

func TestDiskHistoryFiltersByMount(t *testing.T) {
	s := memStore(t)
	all := []DiskSample{disk("/", 10), disk("/data", 20), disk("/boot", 30)}
	ok(t, s.InsertDiskBatch(1_000, all))
	ok(t, s.InsertDiskBatch(1_500, all))
	mounts := []string{"/", "/data"}
	type pair struct {
		time  int64
		mount string
	}
	pairs := func(rows []DiskRow) []pair {
		var out []pair
		for _, r := range rows {
			out = append(out, pair{r.Time, r.Mount})
		}
		return out
	}

	got := pairs(must(s.DiskHistory(0, maxI64, 0, mounts)))
	want := []pair{{1_000, "/"}, {1_000, "/data"}, {1_500, "/"}, {1_500, "/data"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if n := len(must(s.DiskHistory(0, maxI64, 0, nil))); n != 6 {
		t.Fatalf("all mounts: %d", n)
	}
	got = pairs(must(s.DiskHistory(0, maxI64, 1_000, mounts)))
	if !reflect.DeepEqual(got, []pair{{1_000, "/"}, {1_000, "/data"}}) {
		t.Fatalf("bucketed: %+v", got)
	}
	if rows := must(s.DiskHistory(0, maxI64, 0, []string{"/missing"})); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
}
